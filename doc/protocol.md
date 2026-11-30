# REDP2P protocol and security requirements

This document defines the requirements and the agreed design for the rewrite.
It does not describe an implemented wire protocol. Use the native behavior and
security contracts of the
[previous implementation](https://github.com/kaisarcode/libredp2p-bkp) as the
behavioral reference. The public API is defined in `src/libredp2p.h`; the wire
encoding below is specified but not yet implemented.

## Topology

- The index provides HTTP signaling and discovery, with optional TLS.
- A publisher registers a service and remains available for new connections.
- Multiple consumers connect independently to the same publisher ID.
- Each connection has independent transport, cryptographic and lifecycle state.
- Application traffic travels directly between peers over UDP.
- TCP streams use librstrm (KCP). UDP preserves datagram boundaries.

A consumer disconnecting must not terminate the publisher or other consumers.
The index does not relay application traffic. TURN, WebRTC, PHP, SQLite and
JavaScript are outside the scope of this implementation.

## Index transport

HTTP and HTTPS are supported. Native TLS is optional on the index listener;
NGINX, Cloudflare Tunnel or another intermediary can terminate HTTPS and
forward HTTP to the index. Clients select the transport through the URL
scheme. Configure TLS credentials only when using native TLS. Do not
silently downgrade HTTPS to HTTP.

Apply the same index authorization and resource policies in both modes.
Preserve control credential protection independently of TLS. Plain HTTP
does not provide transport confidentiality or server authentication.
External TLS protects only the path up to the termination point; deployment
configuration defines the protection of the remaining hop. Only explicitly
trusted proxies may supply client address information for source-based
policies; never trust arbitrary forwarded headers.

## Index security

Preserve the relevant native security and lifecycle guarantees of the
previous implementation:

- Optional native TLS with server certificate and hostname verification.
- External TLS termination with an independent HTTP listener.
- Expiring proof-of-work challenges using the public libpow API.
- Admission passwords, VIP reservations and bounded registration seats.
- Protection against replacement of an active publisher by an unauthorized
    client.
- Private control credentials and monotonic control sequences.
- Authenticated heartbeat, endpoint updates, pending connection retrieval and
    deregistration.
- Publisher and pending connection expiration.
- Public lookup and listing of active publishers.
- Rate limiting by trusted source and target publisher.
- Global and per-publisher pending connection limits.
- Bounded request sizes and strict validation of identifiers and candidates.
- Atomic authorization and state transitions, replay rejection and cleanup.
- Cryptographically secure randomness; failure to obtain entropy must fail
    closed.

Do not expose private control credentials or pending connection data to
unauthorized clients. A public publisher identifier is discovery information,
not a control credential.

## Design decisions

This section fixes the design before implementation. REDP2P owns policy,
sequencing, replay handling and cleanup; each dependency supplies only its
public, stated mechanism. The native JSON/HMAC and control-secret encryption
format is not reproduced and no compatibility with it is claimed.

### Bounded port selection

libnetl 1.1.0 rejects `options.port == 0` with `KC_NETL_EINVAL` before it
binds, and exposes no public accessor for an interface's bound port. REDP2P
therefore never passes zero to `kc_netl_open`:

1. An explicit listen or bind port is used in exactly one open attempt.
2. For zero, REDP2P draws a candidate from the IANA dynamic range
    49152-65535 using OS cryptographic randomness and opens with that value.
3. A bind failure (`KC_NETL_ENET`) selects a fresh candidate. At most 16
    attempts are made. `KC_NETL_EINVAL`, `KC_NETL_ENOMEM` and unexpected
    statuses abort immediately.
4. The selected value is stored on the handle before it is published, stays
    fixed for the handle lifetime and is reported by `kc_redp2p_index_port`
    or carried in the registration intent. Application callbacks are gated
    until the open completes.
5. Exhausting the attempts fails the open with `KC_REDP2P_ENET` and no handle.

No `socket`, `bind`, `getsockname` or private libnetl state is used. The same
procedure selects the local UDP port of publishers and consumers; a selected
port is not by itself proof of public reachability.

### Handle lifetime and termination

Each public handle carries a mutex, a state flag, an external reference count
and counters for in-flight calls and callbacks. Entry into a public function
validates the state and takes a reference; exit releases it. Callbacks run
under a library-held reference, one at a time per handle or client, and never
while the handle mutex is held. Calls on one handle are serialized by the
library.

`close` marks the handle closing under the mutex, stops its sources and waits
outside the mutex for in-flight calls and callbacks to finish before freeing.
A second or concurrent close returns immediately and never frees twice. A
close made from a callback marks the handle and defers the final release to
the callback epilogue; the application must not use the handle after the close
call returns. Terminal transport events, timeouts and fatal errors mark the
handle terminal, deliver the final disconnect or error callback with a
borrowed handle, then release it. No callback starts after close begins and
no callback observes freed state. Client handles borrow their publisher's
lifetime; `publisher_close` closes every client.

### State machines

| Publication | Meaning and next states |
| --- | --- |
| NEW | Options validated; no index state. Moves to REGISTERING. |
| REGISTERING | Challenge solved, intent sent, enrollment pending. Moves to ACTIVE or FAILED. |
| ACTIVE | Registration and enrollment accepted, lease running, consumers admitted. Moves to RENEWING or RECOVERING. |
| RENEWING | Heartbeat in flight; externally still ACTIVE. Returns to ACTIVE or moves to RECOVERING. |
| RECOVERING | Lease response lost or expired; re-registers only when the index confirms the ID is free. Moves to ACTIVE with a fresh credential, or FAILED on conflict. |
| DEREGISTERING | Orderly delete attempted best effort. Moves to CLOSED. |
| FAILED / CLOSED | No further callbacks; resources released. |

| Pending connection | Meaning and next states |
| --- | --- |
| RECEIVED | Rate, policy and live-publication checks pass. Moves to QUEUED or CLOSED. |
| QUEUED | One bounded slot with unguessable connection ID and TTL, scoped to one publisher. Moves to DELIVERED or EXPIRED. |
| DELIVERED | Retrieved once by the owning publisher. Moves to AUTHORIZED or CLOSED. |
| AUTHORIZED | Enrollment and candidate exchange bound to that ID. Moves to CLOSED when the channel is established. |
| EXPIRED / CLOSED | One-use ID consumed, slot freed; no usable work remains. |

| Connection and channel | Meaning and next states |
| --- | --- |
| DISCOVERING | Lookup pending; consumer only. Moves to REQUESTING. |
| REQUESTING | Punch request sent; consumer only. Moves to WAITING. |
| WAITING | Bounded poll for the pending slot; consumer only. Moves to ENROLLING or FAILED. |
| ENROLLING | Pact invite/join/confirm through authorized signaling. Moves to PROBING or FAILED. |
| PROBING | Bounded authenticated candidate checks. Moves to ESTABLISHED or FAILED. |
| ESTABLISHED | OPEN on both sides; send, receive, drain and EOF callbacks are live. |
| WRITE_SHUT | Local write direction closed; queued output preserved, receive remains. TCP only. |
| READ_EOF | Remote EOF reported; local writes remain until shutdown or close. TCP only. |
| CLOSED / FAILED | Final disconnect delivered before release; timeout, cancellation, transport failure or peer close. |

`consumer_open` returns only from ESTABLISHED. Failure of one connection never
changes the publication or another client. UDP channels have OPEN and CLOSED
only; `shutdown_write` is rejected.

### Index operations and bounded encoding

All operations use HTTP/1.1 POST requests to `/v1/<operation>`, with bodies
built by `kc_http_request` and responses by `kc_http_response`. One incremental
`kc_http_parser_t` and, for native HTTPS, one `kc_tls_t` session serve each TCP
connection.

Every body starts with a ten-octet envelope: version (1), operation (1..9),
flags (1), reserved (0), sequence (4, big-endian) and payload length (4,
big-endian). All other integers are big-endian and strings are length-prefixed.
A payload larger than `max_request_bytes` minus the envelope is rejected before
allocation; chunked requests and unknown operations are rejected. Responses
repeat the operation and sequence, carry a public status and a payload under
the same bound. `kc_pow_size` and `kc_pact_size` determine complete opaque
entities before verification or decryption.

| Operation | Payload and effect |
| --- | --- |
| challenge | Requested operation and context; returns one opaque libpow challenge bound in index state. |
| register | Registration intent, PoW solution and admission data; atomically checks policy and ID availability and starts enrollment. |
| lookup | Publication ID; returns only a live public descriptor and candidates. |
| list | No payload; returns live public IDs only. |
| heartbeat | Sealed control frame with updated candidates; renews the lease. |
| punch_req | Publication ID and new connection ID; admits one bounded pending slot. |
| punch_poll | Sealed control frame; returns only pending work owned by that publisher. |
| signaling | Connection ID and enrollment or candidate record; one-use exchange scoped to that connection. |
| deregister | Sealed control frame; removes the publication and all associated state. |

Payload fields are validated before allocation: IDs follow the 1..63
alphanumeric grammar, candidates use the registration codec, connection IDs
are at most 63 characters and opaque blobs are capped by the request bound.
Default limits preserve the native scale: 65536-byte request body, 8
candidates, 4096 pending requests globally, 32 per publisher, 4 items per poll
and 32 as the maximum PoW effort. HTTP status carries the transport-level
outcome; the body carries the public REDP2P status.

### Control credentials and replay protection

Admission and control authority are separate. The global password and VIP
passes are admission policy; a public ID is never a credential. Reusable
admission secrets require a protected signaling path (native HTTPS or HTTPS
terminated by an explicitly trusted proxy). On plain HTTP, registrations use
PoW and ID policy only; VIP passwords are not admitted on that path.

Challenges are issued with `kc_pow_challenge_with_backend`, expire after 60
seconds and are bound in index state to the operation and registration data
before `kc_pow_verify`. A valid solution is consumed once; issuance is bounded
per source and globally, and expired entries are pruned. An unavailable
explicit backend fails instead of falling back.

On an accepted registration the index calls `kc_pact_invite` and returns the
one-use invitation code in the register response. The publisher calls
`kc_pact_join`, delivers the confirmation through a control operation and the
index calls `kc_pact_confirm`. Until confirmation succeeds there is no control
authority. `publisher_open` returns only after registration, enrollment and
the first authenticated heartbeat succeed.

Every control frame (heartbeat, poll, signaling writes and deregister) is
protected with `kc_pact_seal` for the UID bound to that registration. The
receiver uses `kc_pact_size` and `kc_pact_unseal` with the UID bound to the
target registration; plaintext control fields are never accepted. The sealed
plaintext contains the publication ID, a monotonically increasing 64-bit
sequence, a fresh random 64-bit nonce and the operation payload. The envelope
sequence only correlates a response; the sealed sequence is authoritative for
replay. The index rejects UID or ID mismatch, stale sequences and repeated
nonces. A bounded
cache of the latest 64 sequence/nonce pairs and their responses makes retries
idempotent: an exact repeat returns the stored response without a second
mutation; a stale or altered repeat fails. No HMAC format is claimed and no
cryptographic primitive is implemented locally.

The invitation code is a bearer secret with no built-in expiry. The index
bounds outstanding invitations by registration count and lease and revokes
them with `kc_pact_revoke` on expiry, failure or deregistration. On plain HTTP
the one-time delivery is not confidential; deployments that require that
guarantee must protect the signaling hop. After enrollment, control frames
are authenticated and encrypted by Pact on every transport.

### Lease, timeout, retry, cancellation and cleanup

- The default lease is 120 seconds and a heartbeat is sent every 15 seconds or
    at half a shorter configured lease, with at most three retries inside the
    remaining lease. Candidate changes are carried by the next accepted
    heartbeat.
- A lost lease response moves the publisher to RECOVERING. Re-registration uses
    the same ID only when the index confirms it is free; a conflict fails the
    publisher without taking over another owner.
- Pending requests have a 30-second TTL, are polled every 500 milliseconds and
    are returned four at a time. Enrollment and candidate probes are also
    bounded by `connect_timeout_ms`. Expired slots are pruned, connection IDs
    are one-use and repeated signaling returns the stored result.
- `close` cancels timers, pending calls and all clients. In-flight work
    observes `KC_REDP2P_ECANCELED`; the final disconnect is delivered before
    release. Callback-driven termination follows the same path.
- A publisher restart never resumes an old credential. The index keeps
    registration state in bounded memory, so an index restart invalidates
    registrations; clients re-register explicitly and old control sequences
    are rejected. No silent takeover or replay is allowed.
- Expiry, deregistration and failure remove registrations, challenges, pending
    slots, Pact records, streams, peers and timers. Allocation failure fails
    closed without leaving partially installed state.

### Transport independence

libtls is inserted only between libnetl bytes and libhttp plaintext when a
native HTTPS listener or client is configured. HTTPS clients verify host and
CA through `kc_tls_open`; a failed HTTPS connection is never retried as HTTP.
External TLS termination uses an HTTP listener with an explicit trusted-proxy
policy. Pact seals peer records independently for each connection and
direction; session binding, bounded framing and replay checks remain REDP2P
policy. TLS never replaces peer encryption on the direct path.

The registration intent codec in `src/registration.c` is unchanged and remains
the payload of registration and candidate-update operations. Its exact
bounded encoding is specified below.

## Peer security

Use libpact for implicit invitation, join and confirmation. Keep enrollment
details opaque to the application and establish independent relationships for
each peer connection. Authenticate and encrypt peer records; enforce replay
protection and session binding in REDP2P. Manage invitation expiry, revocation
and relationship cleanup explicitly.

Use libstun for UDP mapping discovery and direct connectivity. Preserve
relevant candidate validation and selection behavior from the native
implementation. Compose reliable streams through the public librstrm API.

## Trust levels

When used, HTTPS protects signaling up to the TLS termination point. Plain
HTTP provides no equivalent transport protection. Pact authenticates the
established cryptographic relationship and protects peer messages in both
modes. Implicit enrollment requires confidential and authenticated delivery
of its bearer invitations for that delivery to be protected.
The first contact does not by itself establish the real-world identity of
the remote application or exclude a malicious signaling intermediary.

Application admission and independent identity verification belong to the
application. A public feed can accept any established channel. A private
application may verify a secret exchanged through an independent trusted
channel, a signed credential or another application-specific identity
mechanism before exposing protected data.

REDP2P must not require or expose application-level secrets, manual
invitations, confirmation codes or QR pairing. The application determines
the required level of trust.

## Validation

Reconstruct the relevant native contract tests from the previous
implementation. Cover index authorization and abuse controls, concurrent
consumers, isolation of sessions, direct connectivity, TCP and UDP
round trips, graceful stream shutdown, failure handling and resource
cleanup. Include independent CLI process integration tests.

## Registration intent encoding

A publisher proposes its routing information as an exact binary message.
The six initial octets contain version (1), mode (TCP 1 or UDP 2), UDP port
(two octets, big-endian), ID length and candidate count. The ID consists of
1 to 63 ASCII letters or digits. Up to eight candidates follow in probe
order. Each contains kind (host 1 or server-reflexive 2), family (4 or 6),
nonzero big-endian UDP port and four or sixteen network-order address bytes.

The decoder rejects duplicate destinations, trailing bytes, loopback,
unspecified, IPv4 multicast and class E, IPv6 multicast, IPv4-compatible
and mapped IPv6, and IPv6 link-local addresses lacking a scope. Use native
IPv4 encoding for an IPv4 candidate. Private LAN unicast addresses are valid.
An index-observed candidate can only be derived locally from trusted source
information. The declared UDP port and the source of a TCP request alone
do not establish reachability. This message identifies an intent only.
Admission, possession of the control credential and publication creation
require additional authenticated operations.
