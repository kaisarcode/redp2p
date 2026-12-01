# REDP2P protocol and security requirements

This document defines the requirements and the agreed design for the rewrite,
and records which parts are implemented. Use the native behavior and security
contracts of the
[previous implementation](https://github.com/kaisarcode/libredp2p-bkp) as the
behavioral reference. The public API is defined in `src/libredp2p.h`. The
private binary envelope, bounded field codec, HTTP/TLS transport, index
operations and authenticated rendezvous are implemented. Publisher and
consumer public runtimes remain future work. The private STUN contract
below supersedes the previously implemented optional STUN and activation
behavior; the existing implementation is pending reconciliation.

## Topology

- The index provides HTTP signaling and discovery, with optional TLS,
    and an authenticated private UDP STUN responder.
- A publisher registers a service and remains available for new connections.
- Multiple consumers connect independently to the same publisher ID.
- Each connection has independent transport, cryptographic and lifecycle state.
- Application traffic travels directly between peers over UDP.
- TCP streams use librstrm (KCP). UDP preserves datagram boundaries.

A consumer disconnecting must not terminate the publisher or other consumers.
The index does not relay application traffic. TURN, WebRTC, PHP, SQLite and
JavaScript are outside the scope of this implementation.

## Index transport

Native TLS is optional on the index listener; NGINX, Cloudflare Tunnel or
another intermediary can terminate HTTPS and forward HTTP to the index.
Publisher and consumer clients always use verified HTTPS. A bare index
host or authority implies HTTPS and port 443 if omitted. Reject explicit
HTTP client URLs and never downgrade HTTPS to HTTP. Configure certificates
and keys only when using native index TLS.

Apply the same admission and resource policies in both modes. Credential-bearing
operations require protected signaling independently of which mode carries
them. Plain HTTP does not provide transport confidentiality or server
authentication, so it carries only public reads and challenges. External TLS
protects only the path up to the termination point; deployment configuration
defines the protection of the remaining hop. Only explicitly trusted proxies
may supply client address information for source-based policies; never trust
arbitrary forwarded headers.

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

### Verified local endpoints and private STUN

libnetl 1.2.1 provides strict UDP bind and an actual local endpoint query.
The existing TCP index uses its bounded random-port selection for zero
and records the successful port. Explicit TCP LISTEN also supports zero
directly in the new dependency.

For publisher and consumer roles, libnetl owns one UDP socket configured
with `KC_NETL_UDP_BIND`. A zero port requests an OS-assigned port;
`kc_netl_local()` returns the actual address and port. A failed bind is
terminal. The requested port and a remote peer's port are never used as
proof of a bound local endpoint.

STUN is provided exclusively by the index. libstun uses a borrowed transport
that sends on this same socket. The owning runtime dispatches authenticated,
correlated responses and drives polling and refresh. A failed mapping does
not close the local socket, but initial activation requires a valid mapping. The private UDP transport bounds its
receive queue to 16 datagrams and its output queue to 1 MiB. Non-STUN
datagrams are untrusted runtime input, not application messages.

Host candidates use eligible numeric local addresses and the actual
bound port. Wildcard addresses are not advertised; server-reflexive
candidates require a successful Binding transaction. A TCP index source
address and a declared UDP port are not proof of UDP reachability.
Session authentication and direct candidate checks precede delivery.

### Private STUN authorization and activation

The index binds a separate UDP listener through libnetl and passes a borrowed
transport to kc_stun_server. The authenticated control response advertises
its public UDP endpoint, independently of HTTP/TLS termination. For direct
deployments the public index host and numeric TCP/UDP port may coincide;
the index can configure a different UDP bind and advertised endpoint.
Clients never configure an external STUN server or manual credentials.
The public index options and readiness contract are defined in
`src/libredp2p.h`; zero UDP bind port selects the effective TCP port, not
an independently assigned port. A NULL advertised host uses the public
index URL host and zero advertised port uses the actual UDP port. The
index must open both listeners or fail and release partial state.
The index-owned UDP listener and borrowed responder are implemented;
no separate process or manual STUN startup is needed. UDP input is
bounded and authenticated before responder dispatch; credentials are
issued through sealed grant-bound HashWX challenge and authorize handlers.
The sealed authorization reply includes the advertised host and port. Closing the index joins both transport workers before freeing
responder and registry state.

1. Register with zero candidates or request rendezvous. Reserve bounded
    inactive state and complete Pact enrollment through protected HTTPS.
    Reserved IDs count against seats; inactive connections count against
    pending limits. Neither is discoverable or pollable.
2. Send sealed stun_challenge for issuance or renewal. Bind the opaque
    HashWX challenge to the grant, role, publication/connection, purpose
    and credential generation; expire it within the grant lifetime.
3. Send sealed stun_authorize with the challenge and proof. Verify and
    consume once. Return the advertised endpoint, random independent
    username and key, and bounded credential lifetime through sealed
    control. STUN effort has a mandatory positive minimum independent of
    registration effort. Entropy failure leaves no usable credential.
4. Perform authenticated Binding from the actual bound peer UDP socket.
    Accept only a verified response from the advertised endpoint with the
    matching transaction ID and HMAC-SHA256. The server records the observed
    endpoint as evidence scoped to the current credential.
5. Send sealed activate with the candidate snapshot. Require a current
    confirmed grant, valid STUN authorization and successful Binding
    evidence matching the reflexive candidate. Atomically activate the
    publication or make the pending connection eligible for publisher
    polling. Reject all pre-activation signaling and candidate admission.

Use kc_stun_decode, kc_stun_verify_integrity and the public message
attributes to require exactly one username and SHA256 integrity attribute
and reject SHA1-only or ambiguous authentication. Verify the complete
request before dispatch to kc_stun_server_receive; configure
KC_STUN_HMAC_SHA256 and resolve credentials only from live grant state.
The borrowed send callback permits responses only to the admitted source.
Unauthenticated, malformed, expired, revoked or rate-limited requests
produce no datagram, including errors. Bound input bytes before decoding,
state allocation, response bytes and per-source, per-credential and global
traffic. Do not create state for unknown usernames.

Replay state is bounded by count, bytes and TTL and keyed by credential
generation and 96-bit transaction ID. A byte-identical authenticated retry
from the same source IP and UDP port may receive the cached response under
the traffic limits; a changed request or source for the same transaction
is discarded. Do not evict live replay entries to accept more transactions;
fail closed at capacity. Recheck credential validity before sending a
cached response. No new proof is needed for Binding retransmissions.

Renew credentials using a new sealed challenge and proof; exact control
retries return the same sealed response without rotating twice. Replace
the previous generation atomically; cancel its transactions, clear its
replay state and reject its datagrams. Obtain fresh Binding evidence before
using a renewed credential for activation or candidate updates. Renewal
does not extend the grant or pending deadline. Retire credential, mapping
evidence, challenges and replay state on grant cancellation, deregistration,
expiry or index restart; release all state on close. Synchronize grant
revocation and UDP admission so no response can be authorized after removal.

The publisher maintains its authorization and mapping while its publication
lives. On loss, suspend new discovery/pending work until refreshed and
reactivated; established authenticated routes remain independent. The
consumer's original pending deadline includes authorization and Binding.
Retiring the consumer rendezvous at establishment revokes its STUN
credential. Established consumer paths rely on direct peer traffic; a
replacement mapping requires a new authorized rendezvous. STUN activity
never renews a publication lease or pending deadline.

### Private STUN wire contract

Operations stun_challenge (10), stun_authorize (11) and activate (12)
require CONTROL, a confirmed grant and protected HTTPS. The outer fields
remain sender UID, recipient UID, connection ID and sealed record. A
publisher uses an empty connection ID; a consumer uses its own ID.
The existing sealed response envelope and status values remain unchanged.
Inner bodies use the existing field codec in exactly the listed order.
Integers are big-endian. Reject unknown, duplicate, missing, out-of-order
or trailing fields and invalid types or lengths. Non-success responses
have empty inner bodies.

| Operation | Request inner fields | Success response inner fields |
| --- | --- | --- |
| stun_challenge | 1 U8 purpose (1 issue, 2 renew) | 1 U64 generation, 2 bytes opaque challenge, 3 U32 remaining milliseconds |
| stun_authorize | 1 U8 purpose, 2 U64 generation, 3 bytes opaque challenge, 4 bytes opaque proof | 1 U64 generation, 2 bytes username, 3 bytes key, 4 bytes host, 5 U16 port, 6 U32 remaining milliseconds |
| activate | 1 U64 generation, 2 bytes registration snapshot | 1 U32 remaining grant milliseconds |

Generation begins at 1 and increments on successful authorization, never
wrapping. Issue requires no previous credential; renewal requires a
previous issued generation, even if expired, while the grant remains live.
Bind the challenge to the grant, purpose and next generation. At most one
outstanding challenge per grant; a new challenge replaces the previous
one. Exact retries reuse the original result. Verify exact opaque entity
lengths with kc_pow_size; challenge and proof are each bounded to 512
octets. Require KC_POW_BACKEND_HASHWX and a byte-identical stored challenge.
Verify with kc_pow_verify and consume once at successful authorization.

Use 16 OS-random octets encoded as 32 lowercase hexadecimal ASCII
characters for USERNAME, without a terminator on the wire. Generate an
independent 32-octet binary key for short-term KC_STUN_HMAC_SHA256.
Resolve username uniqueness globally across live credentials; fail closed
on collision or entropy failure. No realm, nonce negotiation or SHA1
fallback. Advertised host is 1-255 ASCII octets, a DNS hostname or
unbracketed numeric IPv4/IPv6 address without scheme, path, zone or NUL.
Port is 1-65535. Resolve before Binding; verify the exact selected numeric
response source endpoint.

The existing registration intent encoding remains. Initial registration
carries zero candidates and the actual nonzero local UDP port. Activation
requires a valid snapshot with reserved ID and mode and exactly one
reflexive candidate matching current Binding evidence. Host candidates
retain existing destination and duplicate validation. Consumer snapshots
use the target publication ID and mode. Empty or mismatched snapshots
cannot activate. Initial confirmation, heartbeat and sealed punch_req
cannot perform initial activation; only activate can. Signaling candidate
snapshots must agree with the activated reflexive endpoint and role.

### Private STUN bounds and timing

| Limit | Policy |
| --- | --- |
| STUN PoW effort | Default 64 expected nonce attempts; explicit values below 2 rejected. Zero selects the default. |
| Credential lifetime | Default 120000 ms; configurable 15000-600000 ms, capped at current grant deadline. |
| Challenge lifetime | At most 30000 ms, capped at current grant deadline. |
| Initial publisher reservation | 30000 ms from reservation. |
| Consumer slot | 30000 ms from reservation. |
| Mapping evidence | At most 45000 ms since latest distinct authenticated Binding, capped at credential expiry. |
| UDP request and response | At most 512 octets each; response no larger than request. |
| Credential state | One current credential and one outstanding challenge per grant; at most 256 outstanding STUN challenges globally. |
| UDP replay | At most 32 transactions per credential, 32768 globally and 16 MiB total stored request/response bytes. |
| Source table | At most 4096 numeric IP entries, expiring after 60000 ms idle. |
| Global UDP rate | 512-token burst, refill 256 tokens per second. |
| Source UDP rate | 32-token burst, refill 16 tokens per second. |
| Credential UDP rate | 8-token burst, refill 4 tokens per second. |

Every UDP datagram consumes global capacity before parsing; existing
source buckets also apply before decoding. New source entries and
credential buckets are charged only after successful authentication.
Unknown usernames never allocate state. Charge every retransmission.
Reject silently on exhaustion. Retain replay entries until credential
expiry or rotation, without eviction of live entries. Exact retries
do not extend mapping evidence. A distinct successful Binding records
evidence; a changed observed endpoint invalidates activation until
explicit reactivation.

Use index monotonic time for deadlines. Clients compute conservative
local expiry from returned remaining durations relative to request start,
not a remote absolute clock. Registration and consumer reservation
deadlines are never extended by confirmation or STUN. An issued
credential remains capped at the grant deadline at issue time even if
a later heartbeat extends the lease. Refresh with authenticated Binding
at least every 15 seconds while the grant is needed. Renew by half the
returned credential lifetime. First publisher activation returns the new
lease duration; subsequent activation returns the existing remaining
grant duration. Consumer activation never extends the original deadline.

### STUN control retries and cleanup

Prepare mutation and sealed response, then reserve replay-cache capacity
before committing authorization, generation rotation or activation.
Exact retries never create another generation, reset activation or
consume another proof. Cached authorization results must not return
usable retired credentials; invalidate them on rotation, expiry or grant
removal. Cached challenge results remain usable only while their original
challenge is outstanding. Cached activation replies cannot restore
expired or suspended state. A lost response after commit is uncertain;
retry exact bytes once within the original deadline, then recover or
cancel through the confirmed grant. Never resubmit a consumed proof
with a new sequence. On expiry of a challenge, request a fresh one.

Credential rotation atomically removes prior credential, evidence and
UDP replay state, suspends activation and requires fresh Binding and
activate. Revocation, expiry, deregistration, cancellation and index
restart remove associated credentials, challenges and replay entries;
clear secret bytes before release. Pending slots owned by a removed
publisher are removed with it. Already established peer channels retain
their independent peer credentials. Synchronize authorization and
revocation at the index; no response may be newly queued for a revoked
credential. Datagrams already handed to the network cannot be recalled.
Failed local cleanup remains retryable. No automatic recovery extends
an expired reservation; a replacement uses fresh grant and connection ID
as applicable.

The envelope codec and HTTP route tables include operations 10-12 and
reject unsealed requests for them. The index activation gate validates
current credential generation and mapping evidence; registration reserves
zero-candidate inactive state, and heartbeat and sealed punch_req cannot
activate it. Authenticated cancellation remains available while inactive.
Lookup, list, polling, rendezvous and signaling require a current eligible
grant; pending work additionally requires an eligible publisher. Maintenance
clears activation on invalid mapping without resetting pending delivery or
extending any deadline. Successful cached work responses are withheld if
any referenced grant is no longer eligible. STUN credential issuance is implemented.
UDP admission, replay/rate limits and Binding evidence are implemented.
Shared client and private publication/rendezvous integration are present.
Full native and Wine validation remains pending.
The historical implemented request table describes
the pre-STUN revision.

### Handle lifetime and termination

An owned handle returned by `*_open` remains valid until the application calls
its matching `close`. Terminal transport events, timeouts, fatal errors and
callbacks never free or invalidate an owned handle. Callback handles are
borrowed: a publisher client remains valid until it is explicitly closed or
its publisher closes it, and the final disconnect callback receives it while
still valid.

The application must serialize calls on one handle and synchronize `close`
with those calls; the library does not make concurrent calls or a concurrent
close safe. The library guarantees only that callbacks for one channel do not
overlap. `close` is the sole operation that invalidates an owned handle, and
the handle must not be used after it returns. Closing from a callback is
allowed; the borrowed handle remains valid until that callback returns. No
callback observes freed state.

### State machines

Index state separates confirmed Pact ownership, current STUN credential,
fresh Binding evidence and activation. Pact confirmation grants control
authority only. Reservations count against capacity until removal, including
while inactive or suspended.

| Publication | Meaning and next states |
| --- | --- |
| NEW | Options validated; no index state. Moves to REGISTERING. |
| REGISTERING | ID and seat reserved with zero candidates; Pact enrollment pending. Moves to INACTIVE or FAILED. |
| INACTIVE | Confirmed grant; obtain STUN authorization and mapping before the original reservation expires. Moves to ACTIVE on activate, or FAILED. |
| ACTIVE | Activation accepted; lease and mapping current. May renew, suspend, recover or deregister. |
| RENEWING | Heartbeat or STUN renewal in progress; discoverable only while activation remains valid. |
| SUSPENDED | Grant and seat retained; no discovery, new rendezvous or polling. Restore valid mapping and activate before lease expiry, or recover. |
| RECOVERING | Retry uncertain operations exactly; acquire a fresh grant only after the old ID is free. Moves through INACTIVE or FAILED on conflict. |
| DEREGISTERING | Authenticated deletion even while inactive or suspended. Moves to CLOSED. |
| FAILED / CLOSED | No further callbacks; an owned handle stays valid until close. |

First activation starts the publication lease. Subsequent activation does
not extend it. Heartbeat before first activation is rejected. After initial
activation an empty heartbeat may renew the lease even while suspended,
but never reactivates the grant. Candidate-bearing heartbeats require
current mapping evidence and cannot replace explicit activation.

| Pending connection | Meaning and next states |
| --- | --- |
| RECEIVED | Rate, capacity and active-publication checks pass. Moves to RESERVED or CLOSED. |
| RESERVED | Slot and ID reserved; consumer Pact enrollment incomplete. Moves to INACTIVE or EXPIRED. |
| INACTIVE | Confirmed consumer grant; obtain authorization and mapping and activate before the original deadline. Moves to QUEUED or EXPIRED. |
| QUEUED | Activated slot eligible for publisher polling. Moves to DELIVERED, CLOSED or EXPIRED. |
| DELIVERED | Retrieved once by the owning publisher. Moves to AUTHORIZED, CLOSED or EXPIRED. |
| AUTHORIZED | Scoped candidate exchange and peer enrollment. Retire the grant on establishment or failure. |
| EXPIRED / CLOSED | Slot freed, control/STUN credentials and mailboxes revoked. |

The pending phase is independent of current eligibility. Both grants must
be active for polling and signaling posts/takes. A suspended publication
hides its queued slots without resetting delivery state or deadlines.
The publisher also gates pending admission and pauses index signaling
while its local lease or STUN authorization is suspended or expired.
Close blocks new work and retires the local STUN client before attempting
authenticated deregistration. Remote cleanup failure is reported; grant
expiry bounds residual index state. Failed local revocation is retryable.
A consumer may restore eligibility with the same snapshot. A changed
local mapping after posting a candidate snapshot cancels the attempt;
a fresh rendezvous and ID are required. Reactivation never resets delivery
or mailbox state. Authenticated cancellation is permitted in any confirmed
phase, even while suspended, including by the owner.

| Connection and channel | Meaning and next states |
| --- | --- |
| DISCOVERING | Lookup pending; consumer only. Moves to REQUESTING. |
| REQUESTING | Reserve consumer slot and confirm index Pact grant. Moves to MAPPING or FAILED. |
| MAPPING | Obtain private STUN authorization, map actual UDP socket and activate. Moves to WAITING or FAILED. |
| WAITING | Exchange candidate snapshots through scoped signaling. Moves to ENROLLING or FAILED. |
| ENROLLING | Peer Pact invite/join/confirm. Moves to PROBING or FAILED. |
| PROBING | Bounded authenticated candidate checks. Moves to ESTABLISHED or FAILED. |
| ESTABLISHED | Verified route; retire consumer grant. Application admission precedes receive callbacks. |
| WRITE_SHUT | Local write direction closed; queued output preserved, receive remains. TCP only. |
| READ_EOF | Remote EOF reported; local writes remain until shutdown or close. TCP only. |
| CLOSED / FAILED | Final disconnect delivered before release; timeout, cancellation, transport failure or peer close. |

`consumer_open` returns only from ESTABLISHED. Failure of one connection never
changes the publication or another client. UDP channels have OPEN and CLOSED
only; `shutdown_write` is rejected.

Consumer discovery accepts the advertised publisher mode when the requested
mode is zero; an explicit mode must match. Each pending consumer generates a
fresh 128-bit random connection identifier encoded as 32 hexadecimal digits.
The rendezvous layer uses a local monotonic deadline bounded by the configured
connection timeout and the 30-second pending lifetime. It checks that deadline
before and after network operations. The HTTPS transport has its own connection
and response deadlines; blocking DNS and in-flight calls are not preempted by
the rendezvous timer. Canceling a pending slot does not deregister its publisher.

Signaling authorization is per participant. A consumer presents the live
lookup result, its unguessable connection ID and its own Pact enrollment
record for that connection, and may read or write only its own slot. The
publisher presents an authenticated control credential for the target
publication and may access only pending slots owned by that publication.
Neither a public publication ID nor a connection ID alone authorizes
signaling, and one consumer cannot drain, replace or confirm another
consumer's session. Candidate records carried by signaling are data, not proof
of UDP reachability.

### Index operations and bounded encoding

All operations use HTTP/1.1 POST requests to `/v1/<operation>`, with bodies
built by `kc_http_request` and responses by `kc_http_response`. One incremental
`kc_http_parser_t` and, for native HTTPS, one `kc_tls_t` session serve each TCP
connection.

The envelope is exactly 12 octets before the payload. It is implemented by
`src/protocol.c` and `src/protocol.h`:

| Offset | Size | Field | Exact rule |
| --- | --- | --- | --- |
| 0 | 1 | version | Must be 1. |
| 1 | 1 | operation | One of the identifiers below. |
| 2 | 1 | flags | Request: bit 0 is `CONTROL`, bits 1-7 zero. Response: zero. |
| 3 | 1 | status | Request: 0 (`NONE`). Response: one of the status identifiers below. |
| 4 | 4 | sequence | Unsigned 32-bit big-endian; echoed in the response. |
| 8 | 4 | payload length | Unsigned 32-bit big-endian. |
| 12 | n | payload | Exactly the declared number of octets. |

The complete message is at most 65536 octets, so the payload is at most 65524
octets. The decoder rejects a short header, an unknown version, an unknown
operation, an undefined status, invalid flags, a declared length above the
payload bound, an arithmetic overflow, any truncation and any trailing octet.

| Operation | Identifier |
| --- | --- |
| challenge | 1 |
| register | 2 |
| lookup | 3 |
| list | 4 |
| heartbeat | 5 |
| punch_req | 6 |
| punch_poll | 7 |
| signaling | 8 |
| deregister | 9 |
| stun_challenge | 10 |
| stun_authorize | 11 |
| activate | 12 |

| Wire status | Public status | Wire status | Public status |
| --- | --- | --- | --- |
| 1 | OK | 9 | EPROTO |
| 2 | NOT_FOUND | 10 | EBUSY |
| 3 | EINVAL | 11 | ECLOSED |
| 4 | ENOMEM | 12 | EEXIST |
| 5 | EAUTH | 13 | ECANCELED |
| 6 | EFULL | 14 | EVERIFY |
| 7 | ETIMEOUT | 15 | ETOOBIG |
| 8 | ENET | | |

A payload is zero or more fields, at most 64. Each field has a nonzero one-octet
identifier, a one-octet type, a two-octet big-endian value length and exactly
that many value octets. Types 1-4 are unsigned integers of 1, 2, 4 and 8
octets in big-endian order with matching declared lengths; type 5 is an opaque
byte string of 0-65535 octets. Unknown types, zero identifiers, fixed-length
mismatches, truncation and extra octets are rejected. Operation handlers will
validate field order and semantics; the codec only enforces these structural
bounds. `kc_pow_size` and `kc_pact_size` determine complete opaque entities
before verification or decryption.

| Operation | Payload and effect |
| --- | --- |
| challenge | Requested operation and context; returns one opaque libpow challenge bound in index state. |
| register | Registration intent, PoW solution and admission data; atomically checks policy and ID availability and starts enrollment. |
| lookup | Publication ID; returns only a live public descriptor and candidates. |
| list | No payload; returns live public IDs only. |
| heartbeat | Sealed control frame with updated candidates; renews the lease and returns its duration as an unsigned 32-bit big-endian millisecond value inside the authenticated response. |
| punch_req | Publication ID and new connection ID; admits one bounded pending slot. |
| punch_poll | Sealed control frame; returns only pending work owned by that publisher. |
| signaling | Connection ID and enrollment or candidate record; one-use exchange scoped to that connection. |
| deregister | Sealed control frame; removes the publication and all associated state. |
| stun_challenge | Sealed control frame; returns a grant-bound HashWX challenge. |
| stun_authorize | Sealed control frame; consumes proof and issues or renews STUN credentials. |
| activate | Sealed control frame; verifies mapping evidence and activates the grant with validated candidates. |

Payload fields are validated before allocation: IDs follow the 1..63
alphanumeric grammar, candidates use the registration codec, connection IDs
are at most 63 characters and opaque blobs are capped by the request bound.
Default limits preserve the native scale: a 65536-octet request including the
envelope, 8 candidates, 4096 pending requests globally, 32 per publisher and 4
items per poll. `pow_effort` is the `uint64_t` expected nonce-attempt count
defined by the public libpow API, not a difficulty-bit count; zero disables
challenges and no conversion is performed. HTTP status carries the
transport-level outcome; the body status field carries the public REDP2P
status.

### Implemented index behavior (before private STUN)

The index listener accepts one bounded HTTP/1.1 request per TCP connection,
rejects conflicting, chunked, oversized and truncated framing, and closes the
connection after the response. Native TLS is inserted between libnetl and
libhttp only when a certificate and private key are configured. A listener with
an `https://` public URL and no native TLS terminates externally forwarded
HTTPS: `X-Forwarded-Proto: https` is required for protected operations and
`X-Forwarded-For` is used only when the socket peer is a configured trusted
proxy. A native TLS peer remains protected even when its address is also a
configured proxy and it sends no forwarded headers. Everything else uses the
socket peer address for source accounting and is unprotected unless it is a
verified native TLS session.

The implemented request fields are:

| Operation | Request fields | Reply |
| --- | --- | --- |
| challenge | 1 operation ID, 2 registration intent | One opaque challenge entity. |
| register | 1 intent, 2 password, 3 challenge entity, 4 proof | Remote Pact UID and one-use invitation. |
| register confirmation | 5 remote UID, 6 local UID, 7 confirmation, 8 bind proof | Status only. |
| punch_req | 1 publication ID, 2 connection ID | Remote Pact UID and one-use invitation. |
| punch_req confirmation | 5 remote UID, 6 local UID, 7 confirmation, 8 bind proof | Status only. |
| lookup | 1 publication ID | One live registration intent. |
| list | none | Length-prefixed live publication IDs. |
| control (heartbeat, punch_poll, signaling, deregister) | 1 sender UID, 2 recipient UID, 3 publication/connection ID, 4 sealed control record | One sealed control record. |

The bind proof is an authenticated control record with field id `8`, payload
`bind`, request sequence and operation context. It is consumed before a grant
becomes locally bound. A control record carries the request sequence, a fresh
random nonce, both UIDs, publication and connection identifiers, operation,
direction and payload length. Exact retries return the cached sealed response;
a stale sequence, repeated nonce or altered context is rejected.

Signaling uses a one-byte record prefix followed by the opaque message: type
`1` posts into the target's mailbox, type `2` takes one message, and type `3`
closes the scoped connection. Each participant has one bounded mailbox per
connection, so neither side can read or replace the other's pending record.

Native defaults are a 120-second lease, 30-second pending and replay lifetime,
60-second challenge lifetime, at most eight outstanding challenges per source
and 256 globally, four pending results per poll, 32 consumers per publisher,
4096 pending requests globally, and a 64-entry, 65536-byte replay cache with
4096 bytes per response. Plain HTTP rejects credential-bearing operations with
`KC_REDP2P_EAUTH` before modifying state.

### Admission, credentials and replay protection

Admission and control authority are separate. The global password, VIP
reservations and reserved seats are enforced identically for native HTTPS,
externally terminated HTTPS with a trusted proxy, and any registration; the
transport never bypasses or relaxes that policy. A public publication or
connection ID is discovery information, not a credential.

Reusable credentials require protected signaling. The protected forms are a
verified native TLS session through `kc_tls_open`, or HTTPS terminated by an
explicitly trusted proxy whose backend hop is also protected and whose client
address information is trusted only for source policy. Protected signaling
is required for register, punch_req, heartbeat, punch_poll, signaling and
deregister, stun_challenge, stun_authorize and activate, including every
Pact-sealed control frame. Unprotected HTTP
supports only unsealed challenge, lookup and list. Reject unprotected
control frames with KC_REDP2P_EAUTH and no sealed response before control
authentication, replay-cache lookup or command mutation. An exact retry
must also arrive over a protected path. Pact sealing remains mandatory
for authenticated control independently of HTTPS.

Challenges are issued with `kc_pow_challenge_with_backend` using
`KC_POW_BACKEND_HASHWX` exclusively. Clients must reject other challenge
backends. `effort` is the
public libpow expected nonce-attempt count and is passed without bit
conversion. A challenge expires after 60 seconds, is bound in index state to
the requested operation and registration context, and is consumed once by
`kc_pow_verify`. Issuance is bounded per source and globally, expired entries
are pruned, and unavailable HashWX fails without fallback when PoW is enabled.

Credential establishment uses Pact only inside protected signaling:

1. After admission succeeds, the index calls `kc_pact_invite` and sends the
    invitation through protected signaling. The invitation is a bearer secret;
    sending it in plaintext is not protected delivery and is forbidden.
2. The publisher calls `kc_pact_join` and returns the confirmation through the
    same protected signaling context. The index calls `kc_pact_confirm`
    with the expected remote UID of the selected grant.
    Until confirmation succeeds there is no control authority.
3. The index calls `kc_pact_seal` for responses and the publisher calls it for
    requests. Receivers use `kc_pact_size` and `kc_pact_unseal`; plaintext
    control records are never accepted. `publisher_open` returns only after
    registration, enrollment, private STUN authorization, successful mapping,
    activation and the first authenticated heartbeat.

UID direction is explicit. The index is the inviter: the UID returned by
`kc_pact_invite` is the remote publisher UID at the index and the local UID at
the publisher. The UID returned by the publisher's `kc_pact_join` is the
remote index UID at the publisher and the local UID at the index. The index
seals to the remote publisher UID and unseals from it; the publisher seals to
the remote index UID and unseals from it. Peer connections use the same
inviter/invitee distinction with a fresh UID pair per connection. A public ID
is never used as a Pact UID.

Each sealed control record binds context explicitly. Its canonical plaintext
is the literal `REDP2P-CTRL-v1`, operation identifier, direction (1 request, 2
response), 64-bit big-endian sequence, length-prefixed publication ID,
length-prefixed session or connection ID, both fixed 36-octet Pact UIDs
(sender then receiver), a 32-bit big-endian payload length, and the payload.
The index authenticates every control response with the same context and the
request sequence; the publisher rejects an unsealed, stale, altered or
cross-context response before caching or applying its result. The envelope
sequence only correlates transport messages; the sealed sequence is
authoritative for replay. A fresh random 64-bit nonce accompanies each
mutating request.

The index rejects UID, operation, direction, publication, session, sequence or
nonce mismatches. A cache of at most 64 entries and 65536 total bytes, with at
most 4096 bytes per stored sealed response, makes exact retries idempotent.
The oldest entry is evicted when either bound would be exceeded; an
oversized response is rejected rather than stored. A stale or altered repeat
fails. No HMAC format is claimed and no cryptographic primitive is implemented
locally.

The invitation code has no built-in expiry. The index bounds outstanding
invitations by registration count and lease and calls `kc_pact_revoke` on
expiry, failure or deregistration. If protected signaling ends, the
registration is expired and its credential is revoked.

### Lease, timeout, retry, cancellation and cleanup

- The default lease is 120 seconds. A successful authenticated heartbeat
    returns the actual lease duration as four big-endian bytes. The publisher
    schedules renewal every 15 seconds or at half a shorter lease. It uses
    bounded retries and verified discovery before attempting recovery.
    Host candidate changes are carried by the next accepted heartbeat.
    A changed reflexive mapping requires explicit activation. The publisher
    suspends local admission on mapping loss or expiry and renews private
    authorization on the bound socket. Discovery is gated by the index's
    credential and evidence lifetime. If both authorization responses are
    lost and the generation cannot be reconciled, retire the confirmed
    grant and verify availability before enrolling again.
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

Authenticated control and grant confirmation retry the exact encoded
request at most once after a network error or timeout. The index returns
the cached authenticated control response, so a destructive poll or
mailbox read is not executed again. An initial invitation request is not
automatically repeated: if its response is lost, no client grant is
installed, and the unactivated reservation expires at the index. An
operation may have committed even when both response attempts fail.
Do not blindly retry a destructive operation with a new sequence.

### Transport independence

libtls is inserted only between libnetl bytes and libhttp plaintext when a
native HTTPS listener is configured or a client is connected. Clients verify host and
CA through `kc_tls_open`; a failed HTTPS connection is never retried as HTTP.
External TLS termination uses an HTTP listener with an explicit trusted-proxy
policy. Pact seals peer records independently for each connection and
direction; session binding, bounded framing and replay checks remain REDP2P
policy. TLS never replaces peer encryption on the direct path.

### Dependency limitations

These limits are explicit; none is silently weakened or fixed by modifying a
dependency:

- libnetl 1.2.1 exposes strict UDP bind, assigned ports and bounded UDP
    queues. REDP2P owns candidate selection, session dispatch and retries.
    UDP AUTO fallback is not used by the direct transport.
- libpow 1.0.1 supplies opaque proof of work only. It does not authenticate a
    client, establish freshness or bind a challenge to an operation; REDP2P
    does that in bounded index state. Its `effort` is expected nonce attempts.
- libpact provides enrollment and sealed messages, but invitations are
    unexpiring bearer secrets and Pact has no replay, ordering, transport or
    protected invitation-delivery policy. REDP2P supplies those policies and
    requires protected signaling for enrollment. Pact records do not provide
    forward secrecy against later compromise of a recipient static key.
- libtls 1.0.1 moves ciphertext and has no sockets or application protocol. It
    protects signaling only to its termination point; external TLS has an
    explicit proxy trust boundary.
- libhttp 1.0.1 parses one byte stream and borrows parsed values; it does not
    listen, own sockets or bound input by itself.
- libkv 1.0.1 has no public capacity or value-size options. REDP2P enforces
    all collection bounds.
- librstrm 1.0.1 supplies framing and reliable ordering, not authentication,
    encryption or replay protection.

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

## Candidate signaling

A candidate snapshot is a signaling record of type 1 (one octet), followed
by the exact registration intent above. Its ID denotes the target
publication for either sender, and its mode must match the selected
publication mode. The port and candidate records describe the sender's
own bound UDP transport. Both participants can post a snapshot to the
other participant's scoped mailbox. The receiver checks the type, length,
publication, mode and candidate validity before accepting the snapshot.
The consumer respects its pending rendezvous deadline.

UDP sources observed locally are not encoded as advertised candidates.
An authorized pending session can retain up to eight distinct eligible
numeric source endpoints as provisional evidence. The collection neither
authenticates a source nor authorizes a reply. Only authenticated checks
with replay protection can select a usable established path.

## Provisional UDP probes and session dispatch

The initial UDP probe is exactly 36 octets: magic 0x80, domain 0x52,
version 1, sender role (publisher 1 or consumer 2), and the 32 ASCII
lowercase hexadecimal connection-ID octets. It contains no payload.
The receiver requires an existing owner-created pending session, the
opposite role, the exact wire length and an unexpired local deadline.
Unknown, malformed and expired probes cannot allocate sessions.

The owner drives a bounded pending table (at most 32 slots) on its
borrowed UDP transport. Each session probes only validated advertised
targets matching the bound address family, cycling through candidates
with at least 250 ms between sweeps. A service call attempts at most
16 sends and advances each eligible session at most once, round-robin.
Queue pressure delays retry by 25 ms. The owner removes expired slots.
A received probe never triggers a reply or adds a probe destination.

Provisional selection prefers an observed source matching an advertised
endpoint in probe order, then the first eligible observation. This is
untrusted evidence only. Stage 5 must authenticate the route and reject
replay before using it as a peer channel. No application bytes are
delivered by the pending-session module.

## Mapping maintenance

The transport owner calls maintenance after servicing the shared socket.
For an authorized grant, a successful Binding schedules another
authenticated Binding after 15 seconds.
Renew the credential before expiry using sealed control and fresh HashWX
proof. Do not use anonymous indications or external STUN. While a refresh is pending the previous successful mapping
is retained provisionally. A failed transaction withdraws it and schedules
a retry after five seconds. Keepalive send failure brings refresh forward.
Mapping failure alone does not close or rebind the transport. Suspend
publisher discovery and new pending work when current authorization or
mapping is invalid. The pending consumer controller drives mapping-only service and renews
its scoped credential when due within the original deadline. A failed or
revoked mapping cancels the pending attempt and releases its owned state.
Publisher controllers consume the snapshot maintained by their owning
publication runtime and pause while its grant is suspended. A changed
snapshot after posting cancels an obsolete attempt; before posting it
replaces provisional evidence. Both controllers check the original deadline
before completing route establishment. Consumer mapping maintenance ends
when the grant is retired; established routes remain independent.

Candidate maintenance gathers host addresses at most every five seconds
unless the mapping changes sooner. It reports candidate snapshot changes
for staging through the publication heartbeat and scoped signaling.
A failed host collection withdraws stale candidates and reports the error.
A changed remote snapshot clears provisional observations, replaces targets
and resumes probing without extending the pending deadline. A local change
can invalidate all provisional routes on the same transport. Authenticated
route recovery remains part of secure-channel integration.

## Confirmation binding

The index passes the remote Pact UID assigned to the selected grant to
`kc_pact_confirm(trust, uid, confirmation)`. The scoped API verifies the
expected UID under its store lock before mutating a relationship.
Mismatches are rejected without consuming either invitation. The index
then authenticates the existing publication and connection bind proof.
The same scoped operation is required for future peer enrollment.

### Peer join ownership

Peer enrollment requires a join that creates a fresh local relationship.
The pinned libpact 1.1.0 release rejects occupied UIDs under the store
lock without allocating outputs or modifying the existing relationship.
The caller retains the first confirmation for signaling retries.
REDP2P owns invitation expiry and abandoned enrollment cleanup.
The private enrollment implementation is described below; integration
validation remains pending.

## Peer enrollment exchange

After both candidate snapshots are consumed, the owner initializes one
enrollment per authorized pending connection. The publisher invites and
the consumer joins. The signaling header contains the type byte, one
publication-length byte, the publication identifier, and the exact 32
lowercase hexadecimal connection bytes.

- Type 2: invited endpoint UID (36 bytes) followed by the opaque code.
- Type 3: inviter UID (36 bytes), two-byte big-endian confirmation length,
    opaque confirmation, and Pact-sealed confirmation proof.
- Type 4: Pact-sealed acknowledgment proof.

The sealed proof contains the ASCII domain REDP2P-ENROLL-v1, the same
canonical signaling header, sender UID and recipient UID. The publisher
confirms against the remote UID it owns, validates the confirmation proof,
then seals the acknowledgment for that remote UID. The consumer verifies
the acknowledgment before reporting readiness. Exact framing, kind and
context are checked before processing opaque Pact values. The index remains
the trusted signaling intermediary. No private Pact encoding is inspected.

The caller supplies the original monotonic pending deadline; enrollment
caps it at 30 seconds from opening and never extends it. Check before
and after mailbox operations, including before processing received data.
Mailbox pressure retains the original outgoing record. Transport errors,
malformed or unauthenticated records and expiry terminate the attempt,
wipe buffered messages and revoke the owned peer credential. Closing
revokes established or pending credentials; failed revocation retains
ownership for retry. The owner separately retires the index relationship.
No invitation TTL is exposed in the public API. Credential readiness is
not direct route establishment. Authenticated path checks and payload
framing follow in later increments.

## Authenticated peer records

The private record codec uses a distinct clear dispatch header: bytes
0x81, 0x52, version 1, and the 32-byte connection identifier. The header
only locates an already enrolled peer and never authorizes a route.

The Pact-sealed plaintext contains the ASCII domain REDP2P-RECORD-v1,
the complete dispatch header, sender role (publisher 1 or consumer 2),
one publication-length byte and publication identifier, sender and
recipient UIDs (36 bytes each), one record type byte, eight-byte
big-endian sequence, four-byte big-endian payload length, and the payload.

- Type 1: payload (UDP datagram or reliable stream transport segment).
- Type 2: path challenge, exactly 16 bytes.
- Type 3: path response, exactly 16 bytes.
- Type 4: close, no payload.

The maximum record payload is 65000 bytes and the complete datagram
cannot exceed 65507 bytes. Verify the exact Pact entity and authenticated
context, type and size before updating freshness state or returning
plaintext. Each enrollment owns independent outbound sequence and inbound
64-record sliding replay window. Sequence zero, duplicates and sequences
outside the window are rejected. Out-of-order unseen records within the
window are accepted. A successful seal consumes one sequence; a failed
seal returns no datagram. Exhausted counters never wrap. Retransmitted
transport segments must be sealed as new records.

The ready peer retains a borrowed trust context independently of its
index grant; the owner can retire the index rendezvous while retaining
the peer credential. Closing the enrollment revokes that credential.
The record codec does not itself authenticate the source address, generate
path challenge tokens, or authorize application traffic. The runtime must
apply those checks before delivering any payload or transport control.

## Authenticated direct path

The route verifier borrows a ready peer credential and the same bound
UDP socket used for provisional probes. Its owner selects an advertised
or observed candidate and queues a protected challenge with a fresh
16-byte token from the operating system. Keep at most sixteen outstanding
checks, one per canonical destination. Each expires after one second or
the original pending deadline, whichever is sooner. Failure to obtain
entropy aborts the operation without sending a token.

A protected challenge is answered at its observed source, but does not
select that source as the route. Only a protected response matching a
live challenge and its exact numeric address and port selects the path.
Reject payload and close before verification, and reject records from
other sources once a path is selected. Rejected source or path semantics
do not advance the inbound replay window. An established route remains
valid after the pending deadline; route teardown does not reset peer
sequence state. The runtime owns candidate scheduling, dispatch,
credential revocation and application-level admission.

## Secure session dispatch

A ready enrollment attaches only to its existing authorized slot with
matching connection, publication and local role. The earlier pending
deadline prevails. Before attachment, the session table sends provisional
probes; afterward it schedules authenticated checks across the bounded
deduplicated union of advertised and observed destinations. Authenticated
control received before selection can add provisional source evidence.
The UDP receive dispatcher locates protected records by the clear
connection identifier without creating state. Only the corresponding
credential and verified source can deliver a payload or close callback.

The owner may query a selected authenticated endpoint and send through
it. An established path survives the initial pending deadline; it is
not replaced by an unverified candidate snapshot. Invalidation of a
pending path clears challenges and observations without resetting replay.
Established-path recovery is a later integration task. Per-session
terminal protection errors do not terminate unrelated sessions. The
table borrows enrollment state, and removal releases the route without
revoking the relationship or closing the shared socket. The runtime must
serialize access and keep application admission separate from path proof.

## Connection establishment controller

The private connection controller composes the existing index and UDP
components without owning the shared transport. The consumer discovers
the publisher, creates an inactive pending rendezvous, obtains private STUN authorization,
maps and activates it, and reserves a session slot. The publisher reserves an ID delivered by authenticated
polling before consuming its mailbox. The consumer posts its candidate
snapshot, the publisher consumes it and posts its own, and both progress
to the enrollment exchange. The publisher's invitation can only occupy
the mailbox once the candidate record has been consumed.

The owner supplies the publisher's original local deadline at poll
receipt, capped by the connection timeout and 30 seconds. The index
retains its independent authoritative pending deadline. Consumer
establishment uses the original rendezvous deadline. The controller
paces signaling separately from the shared UDP service; the latter
schedules authenticated checks once enrollment is attached. Send is
available only after a verified endpoint exists. The consumer retires
its index credential at establishment; the publisher retains the shared
publication grant for other connections. A cancellation or failure
detaches the session before revoking its owned peer credential. Failed
local revocation remains retryable; remote cancellation is best effort
and bounded by a short cleanup timeout.

The controller captures the initial local candidate snapshot. Refresh
or migration during establishment requires the later runtime to
coordinate candidate changes without mixing mailbox phases. The owner
also controls receive admission, transport framing and callback lifetime.

A changed local snapshot may replace the controller's initial snapshot
until it is posted. After posting, cancel the obsolete pending attempt
and revoke owned credentials instead of mixing candidate records with
enrollment messages. A replacement attempt requires a new rendezvous
and connection identifier. Established routes are not migrated by this
operation. The readiness query allows the owning runtime to gate
application callbacks; the application itself decides which protected
messages constitute proof of admission and when to send sensitive data.

## Reliable stream composition

Each established TCP connection is paired with one private stream using
librstrm's public API. The stream worker copies emitted datagrams and
ordered receive, EOF and drain events into a bounded queue. The owning
runtime services that queue and sends each output datagram as one protected
payload on the matching connection. Only authenticated incoming payloads
for that connection are passed to librstrm input. Output saturation may
lose datagrams, which reliability recovers; receive-event overflow is
terminal rather than silently losing ordered bytes. Worker errors are
latched for the owner. Shutdown preserves the reverse direction and uses
the library's shutdown-complete query. Close the stream before releasing
its borrowed connection. UDP connections do not instantiate a stream.

### Local TCP lifecycle

The public REDP2P library owns local TCP/UDP endpoint bridging when used
in bridge mode. Direct channel callbacks remain available for applications
that handle bytes themselves. Configure libnetl directional mode and
bounded queues.
On EBUSY retain the unsent bytes and retry on drain; never resend bytes
already accepted. Forward ordered receive data into the matching stream
and propagate local remote-EOF to stream shutdown. Forward stream EOF to
kc_netl_peer_shutdown_write only after preceding bytes have been queued.
Keep the reverse direction open until its independent EOF. Use peer queue
accounting, deadlines, disconnect_ex and abort for bounded lifecycle and
failure handling. Do not retain a peer beyond its final disconnect callback.
The TCP integration fixture exercises this composition with real sockets.
Production endpoint ownership and multiplexing are Stage 6 library tasks.
The publisher bridge opens a separate local service association per remote
channel; the consumer bridge binds a local endpoint and opens independent
remote channels per local TCP connection or UDP peer. The library owns
association lifetime, backpressure, deadlines and cleanup. The CLI only
configures and invokes public bridge operations. Define their exact public
API and readiness contracts before implementation.

### UDP datagram delivery

A UDP connection sends each application datagram as one protected payload
record, including an empty payload. An oversized payload is rejected
without fragmentation. Authenticated datagrams are delivered individually
in arrival order if their sequence remains fresh within the replay window.
Missing sequences do not delay later delivery. Duplicates and stale records
are discarded, and neither retransmission nor ordered stream composition
is performed for UDP. The owning runtime preserves the record boundary
when invoking the public receive callback or forwarding to a local UDP
endpoint.

## Public endpoint bridge API

`kc_redp2p_bridge_open` selects a publisher or consumer role through its
options. The publisher owns a local service interface for each remote
channel. The consumer binds a listener and reserves independent channel
slots for TCP peers or UDP source endpoints. Consumer bridge readiness is
verified discovery plus a bound listener; each local peer establishes its
own authenticated channel afterward. The direct channel API retains its
synchronous establishment contract. Consumer bridge port zero requests an
assigned listener port, and the actual port is returned by the bridge port
query. Local endpoints default to loopback. Bridge mode uses the role error
callback but no direct application receive or admission callbacks. The CLI
uses only the public bridge operations and never manages individual sockets.

The runtime copies accepted outgoing bytes to bounded per-channel queues.
Reliable streams additionally retain their own bounded protocol buffers.
A drain notification allows retry after the rejected write fits. Local TCP
output waits for libnetl's drain callback and retains the original bytes.
Local TCP receive overflow terminates the affected association because the
pinned libnetl API cannot pause reads; UDP overflow may lose datagrams.
UDP close records are best effort on the unreliable transport. The owner
joins its workers and releases network state while retaining owned public
handles until their explicit close. The bridge API supports concurrent
independent local peers and owns every endpoint it opens.

After both stream directions finish and librstrm confirms the local FIN,
the runtime retains the route and services the stream for a bounded final
drain interval. Local shutdown completion alone does not establish that
the peer has received its own FIN acknowledgment. This interval allows
pending acknowledgment output and retransmission before releasing the
channel; it does not make indefinite network loss recoverable.
