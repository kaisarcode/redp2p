# REDP2P implementation plan

## Objective

Rebuild REDP2P as a compact native C library and CLI for direct encrypted
peer-to-peer communication. A publisher exposes a service under a stable
identifier for the lifetime of its publication. Independent consumers can
connect concurrently without replacing the publication or each other.

The index coordinates discovery and connection establishment over HTTP, with
optional TLS supplied by REDP2P or an external reverse proxy or tunnel.
The index also provides a private authenticated UDP STUN service.
Application traffic travels directly between peers over UDP. TCP stream
semantics are provided by librstrm (KCP); UDP retains datagram semantics.

## References and scope

- [Native backup](https://github.com/kaisarcode/libredp2p-bkp/tree/master):
    functional and security reference, including native tests.
- [Kaiman](https://gitlab.com/kaisarcode/kaiman.c): source layout, build,
    artifact composition and dependency conventions.
- [KCS](https://gitlab.com/kaisarcode/kcs): mandatory authoring standard.
- [Protocol requirements](doc/protocol.md): security and topology constraints.
- [Build contract](doc/build.md): build and distribution requirements.
- [Tasks](TASKS.md): implementation progress and acceptance evidence.

Work exclusively on the existing slave branch. Keep the clean project
structure and build infrastructure. Write new source; do not restore the
discarded implementation, API or one-to-one rendezvous architecture. Use
the backup to recover observable behavior and guarantees rather than copy
its infrastructure code or preserve its wire format.

TURN, relaying, WebRTC, PHP, SQLite, JavaScript and WASM are outside scope.
No GUI, installer, agent framework or unrelated service is required.
Compatibility with the previous wire protocol or ABI is not required.

## Composition

| Dependency | Baseline | Responsibility |
| --- | --- | --- |
| libnetl.c | 1.2.1 | Bounded persistent TCP/UDP interfaces, directional shutdown and queue accounting. |
| libhttp.c | 1.0.1 | Incremental HTTP parsing and serialization. |
| libtls.c | 1.0.1 | Optional authenticated TLS sessions. |
| libkv.c | 1.0.1 | Bounded index and session state where appropriate. |
| libpow.c | 1.0.1 | Opaque proof-of-work challenges and solutions. |
| libpact.c | 1.1.0 | Noise enrollment and protected messages. |
| libstun.c | 1.0.1 | Authenticated STUN Binding client and server over borrowed UDP transport. |
| librstrm.c | 1.1.0 | Reliable ordered full-duplex KCP streams. |
| libb64.c | 1.0.1 | Binary encoding only if directly required. |

Declare each direct Git dependency in `manifest.json` with its repository
URL, exact release tag or full commit ID, and project-relative checkout
path. `make deps` synchronizes those revisions and reports their status;
ordinary builds invoke the same resolver automatically. Keep independent
Git checkouts and preserve their metadata under ignored dependency paths.
Reject dirty or mismatched checkouts. Change a dependency revision only
by editing the manifest; never select a newer revision automatically.
Verify public headers, relevant tests and target support. Compose through
public contracts; never read private binary layouts, call private symbols
or duplicate existing algorithms. When a dependency contract is
insufficient, implement and validate the extension in its own repository
and publish a new version before changing REDP2P's manifest.

REDP2P owns publication policy, rendezvous, session dispatch, authenticated
control, resource limits, application-facing channels and their lifecycle.
Use OS cryptographic randomness for required identifiers and credentials,
with explicit failure. Do not implement cryptographic primitives.

## Public contract

`src/libredp2p.h` is the authority for the public API. It preserves the native
backup's useful abstractions with opaque index, publisher, consumer and
publisher-client handles and one operation per action. The role operations are
index open, bound-port query, list and close; publisher open and close;
consumer open, send, shutdown write and close; and client send, shutdown write
and close. Free, strerror and version are the only shared utilities.

Opening is synchronous. `publisher_open` succeeds only after registration and
readiness to accept consumers; it does not establish a consumer channel. The
connect callback is the application admission point and precedes receive
callbacks for that client. Opened handles are owned by the caller and remain
valid until their matching `close`; terminal events and callbacks never free
or invalidate them. Callback handles are borrowed. The application must
serialize calls on one handle and synchronize `close` with those calls;
the library only guarantees that callbacks for one channel do not overlap.
Receive buffers are borrowed for the callback duration.

TCP send accepts bytes into a bounded queue and reports renewed capacity
through drain. Temporary fullness returns `KC_REDP2P_EBUSY`; a payload that
cannot fit an empty queue returns `KC_REDP2P_ETOOBIG`. UDP preserves one
datagram per send and receive. Directional shutdown preserves queued output
and reports peer EOF separately. The application synchronizes close with
calls on the same handle; the library prevents new callbacks and invalidates
the handle on return.

Index options cover listener and public URL separation, admission password,
VIP reservations, publication and pending limits, request bounds, lease, PoW
effort, trusted proxies, private STUN bind and advertised UDP endpoint,
positive STUN PoW effort, credential lifetime and optional index TLS.
STUN traffic and replay bounds are enforced by the index. `kc_redp2p_index_port` exposes the
effective listener port when zero requests an ephemeral port. Publisher and
consumer options cover the index URL, publication ID, transport, admission
password, local bind address, queue limits, connect timeout,
TLS verification and the callbacks above. The shared TLS option supplies an index certificate and key
for native HTTPS or CA and host verification for HTTPS clients; no HTTPS
connection is downgraded to HTTP.

Errors are explicit: unavailable publication, authorization, capacity,
timeout, transport failure, protocol failure, backpressure, oversized sends,
closed or canceled channels and TLS verification have distinct statuses. Asynchronous failures
arrive through an error callback and final channel state through a disconnect
callback with a reason. Pact enrollment, STUN transactions, KCP streams and
signaling operations have no public representation.

## Index

Compose libnetl and libhttp for HTTP. Insert libtls between the socket and
HTTP parser only when TLS is configured. Use one HTTP parser and, when
applicable, one TLS context per TCP connection. Configure libnetl's pending
and active connection limits, queue bounds and timeouts for these listeners;
`kc_netl_disconnect_ex_fn` reports the peer termination reason. Keep the same
index protocol, state and authorization rules in both modes.

The current index selects a dynamic port with bounded `kc_netl_open`
attempts. libnetl 1.2.1 also supports port zero in explicit TCP LISTEN.
Record the actual bound port before publishing the handle.

Support native HTTPS and external TLS termination (for example,
NGINX or Cloudflare Tunnel forwarding to an HTTP listener). Configure the
listener independently of the public index URL. Clients always use HTTPS;
a bare index authority implies HTTPS and port 443. Clients verify the server name and
configured CA or native trust store. Require a certificate and private key
only for a native HTTPS listener. Never downgrade a failed HTTPS connection
to HTTP or embed a shared production private key.

Plain HTTP supplies no transport confidentiality or server authentication.
Do not assume that HTTP is confidential merely because a proxy is deployed.
Document the trust boundary of the proxy-to-index hop and protect that hop
as required by the deployment. An HTTP listener needs no local certificate or
private key and serves challenge, lookup and list; credential-bearing
operations require protected signaling as described below.

Maintain independent bounded state for registrations, admission challenges,
pending connections and source/target rate accounting. Use libkv for suitable
keyed collections. Serialize compound checks and updates. Never hold state
locks across network I/O or application callbacks.

Implement the following logical operations. Their bounded wire encoding,
control credential establishment, replay policy, state machines and timeout
rules are specified in [Design decisions](doc/protocol.md#design-decisions).

| Operation | Required behavior |
| --- | --- |
| challenge | Issue a bounded, expiring, server-originated PoW challenge. |
| register | Verify challenge, admission policy and ID availability; reserve an inactive publication. |
| lookup | Resolve only a live publication and its transport/candidates. |
| list | Return live public publication IDs without private state. |
| heartbeat | Authenticate owner, reject replay, renew lease and update candidates. |
| punch request | Reserve an inactive bounded connection for a live publisher. |
| punch poll | Authenticate the publisher and retrieve only its pending work. |
| signaling | Exchange enrollment and connection data scoped to one request. |
| deregister | Authenticate owner, remove publication and associated pending state. |
| stun_challenge | Issue a grant-bound HashWX challenge through sealed control. |
| stun_authorize | Consume the challenge and issue or renew a scoped STUN credential. |
| activate | Verify the grant, current STUN authorization and successful mapping before activating publication or rendezvous. |

Use public libpow challenge, solve and verify operations; keep challenge
entities opaque. Always explicitly select HashWX; never accept SHA-256 or AUTO
as a REDP2P backend. Fail when enabled proof of work cannot use HashWX. `pow_effort` is the public API's expected nonce-attempt
count, not a difficulty-bit count; it is passed unchanged and zero disables
registration challenges only. STUN issuance and renewal always require
positive HashWX effort. Bind issuance to its intended operation and relevant registration
data in index state, enforce configured effort and expiration, and atomically
consume valid challenges once. Bound challenge issuance by source and
globally; prune expired entries and reject capacity exhaustion. Preserve any
stronger relevant backup admission guarantee without inventing private libpow
formats.

Retain global admission passwords, VIP ID reservations and reserved seats and
enforce them for every registration regardless of signaling transport. A
public ID never grants control privileges. Credential-bearing operations
require protected signaling: verified native TLS or an explicitly trusted
HTTPS terminator with a protected backend hop. Public reads may use HTTP.
Enrollment, confirmation and all Pact-sealed control frames require a
protected path, including exact retries. Unprotected HTTP accepts only
unsealed challenge, lookup and list requests. Production clients always
use verified HTTPS. Never expose bearer invitations or passwords over
unprotected HTTP.

Establish control credentials with Pact invite, join and confirm inside that
protected signaling path. A Pact invitation is a bearer secret, never itself
protected delivery. Keep local and remote UIDs explicit: the index's returned
invitation UID is the remote publisher UID, and the publisher's returned join
UID is the remote index UID. Seal both requests and responses with Pact. Bind
each sealed record to operation, direction, publication, session, both UIDs
and sequence; authenticate responses before applying or caching them. Bound
the replay cache by entry count, total bytes and stored response size. Define
retry, restart and lost-response behavior so legitimate publishers are not
silently invalidated and replay is rejected. Do not claim support for the old
HMAC format.

Bound registration count, pending requests per publisher and globally,
signaling messages and bytes, source/target token buckets, HTTP input,
response sizes and concurrent connection resources. Validate numeric ranges,
IDs, address families, candidates and endpoint provenance; observed
addresses are derived from the connection or an explicitly trusted proxy.
Ignore forwarded client addresses from untrusted peers. For external TLS
termination, define an explicit trusted-proxy policy for source rate limits
and index-observed candidates; otherwise use the socket peer address for
rate accounting and omit proxy-derived candidate addresses. Preserve
relevant destination restrictions from the backup. Define TTL, cleanup,
idempotency and failure behavior for every temporary state transition.
An expired or removed registration must not leave usable pending work.

## Private index STUN service

The index owns the UDP listener through libnetl and composes the libstun
server over borrowed transport. Advertise a reachable UDP host and port
through the authenticated index response; HTTP reverse proxies and tunnels
are independent of the UDP listener. Direct deployments may use the public
index host and the same numeric TCP/UDP port; deployments with different
public UDP routing configure the advertised endpoint at the index.
The public index options use `stun_bind_host` and `stun_bind_port` for the UDP
listener, `stun_public_host` and `stun_public_port` for the advertised endpoint,
`stun_pow_effort` and `stun_credential_ms` for authorization policy. A NULL bind
host uses the effective signaling listen host; zero bind port uses its actual
TCP port. A NULL public host uses the public URL host; zero public port uses
the bound UDP port. Zero STUN effort or credential lifetime selects positive
library defaults. The index open operation succeeds only when both listeners
are ready. The existing index port query continues to return the TCP port. No external
STUN server, manual client credential or client STUN endpoint is supported.

A confirmed publisher or consumer Pact grant can request a
bounded, expiring HashWX challenge scoped to that grant and STUN issuance
or renewal. Consume a valid proof once and return an independent random
short-term username and key through sealed control over verified HTTPS.
The positive STUN effort is independent of registration PoW. The index
records credential expiry, successful Binding evidence and grant ownership.
Revoke credentials, challenges and replay state on grant removal or expiry.
Renewal rotates credentials without creating another grant or extending a
pending connection deadline. Rotation suspends the grant until fresh Binding
and explicit activation. The exact wire fields, numeric defaults, bounds and
state transitions are fixed in [protocol](doc/protocol.md). Exact authenticated control retries are
idempotent and do not consume another proof.

Accept only authenticated STUN Binding requests with HMAC-SHA256 and a
live scoped credential. Use libstun public decoding and integrity APIs
before dispatching to the server. REDP2P enforces bounded per-source,
per-credential and global rate/capacity limits, strict request size and
silent discard of malformed, anonymous, unauthorized or replayed traffic.
Permit exact same-endpoint retransmissions within bounded replay state;
reject a reused transaction ID with a different endpoint or request. No
credential is issued or renewed over UDP. Do not implement cryptography or
extend libstun unless an actual public API limitation is demonstrated.

Activation requires the grant's current authorization and a successful
Binding on its actual peer UDP socket. Validate its advertised reflexive
candidate against the index's observed endpoint. A failed initial mapping
leaves the reservation inactive until bounded retry or cleanup. Loss of a
publisher's valid mapping or authorization suspends discovery and new work
until refreshed; existing authenticated direct channels remain independent.
A consumer grant is retired at channel establishment, revoking its STUN
credential; the established path uses direct peer traffic, with a fresh
rendezvous required for a replacement mapping. No grant lifetime is extended
solely by STUN traffic.

## Publisher and consumer lifecycle

A publisher reserves its ID with an empty candidate set, confirms Pact,
obtains STUN authorization, maps its bound socket and activates with valid
candidates before becoming discoverable. A publisher owns the registration,
control credential, heartbeat and
signaling runtime, UDP transport and independent client sessions. Its ID
must remain available while existing consumers are connected. Renew before
expiry, recover registration when possible without taking over another
owner's ID, update mappings and deregister on orderly close. The publication,
pending connection and channel state machines are specified in
[Design decisions](doc/protocol.md#design-decisions).

A consumer resolves the publisher ID, reserves an inactive connection,
confirms its independent Pact grant, obtains STUN authorization, maps its
bound socket and activates the rendezvous before candidate exchange or
publisher polling. All steps share the original bounded timeout.
The consumer does not consume a publisher registration seat.

Use a distinct unguessable connection identifier and bounded handshake
state for every attempt. A consumer must prove it owns that connection with
its Pact enrollment record; a publisher must present an authenticated control
credential for the target publication. A public publication ID or connection
ID alone is insufficient authorization. Scope signaling reads and writes to
the intended participant; another consumer must not drain, replace or confirm
its neighbor's pending session. Separate pending and established state.
Failure or closure of one connection does not close other clients or stop the
publication.

## UDP path and session dispatch

Use libnetl 1.2.1 as the sole UDP socket owner in explicit bind mode.
Query the actual local endpoint with `kc_netl_local()`. Compose authenticated
libstun mapping transactions through borrowed transport on this socket.
Initial activation requires private STUN authorization and mapping; host
candidates supplement the reflexive candidate. Filter wildcard and other
ineligible addresses before advertising candidates. Support host,
server-reflexive and index-observed candidates without TURN. Select viable
direct routes using bounded, authenticated connection checks and
retry/timeouts. Do not treat an observed IP and declared port as proof of a
public UDP mapping.

Use a shared publisher UDP mapping with explicit session dispatch.
Each librstrm instance receives only its own datagrams. Distinguish STUN
messages from peer records and validate framing, source/path, session and
integrity before delivery. Unknown session IDs must not allocate sessions.
Maintain live mappings and clean expired attempts.

Stage 4 implements the transport, candidate collection and exchange,
bounded probing schedules, provisional route state and session dispatch.
Only authorized signaling creates a pending session. Stage 5 supplies
peer Pact enrollment, authenticated probes and replay protection before
a route can become established. No unauthenticated probe may establish a
channel, select a trusted route or deliver application bytes. An observed
UDP source is local provisional path evidence; the registration intent
codec represents host and server-reflexive candidates only.

## Peer security and trust

Perform Pact invite, join and confirm implicitly for each connection.
Convey enrollment only through its authorized signaling context. Pact
invitations are bearer secrets: confidential and authenticated delivery
requires a protected signaling path, whether native TLS, external TLS over
a trusted backend hop, or another independently protected transport. Plain
HTTP over an untrusted path does not provide that protection.
Keep invitation and confirmation details out of the public application API
and CLI. Enforce one-use enrollment, timeout, confirmation binding and
revocation on failed or completed lifecycles as appropriate. Limit the
invitation to the original pending connection deadline, capped at 30 seconds;
no separate invitation TTL setting. Manage Pact's
persistent scoped records explicitly; do not leave unbounded abandoned
invitations or per-connection trust state.

Authenticate the established relationship and bind protected records to the
connection and direction. Implement freshness and replay policy in REDP2P;
Pact itself does not reject replay. Validate bounded record lengths before
allocation and reject invalid or unauthenticated input without exposing it
to the application. Protect stream control traffic as well as payloads.

When HTTPS is used, TLS authenticates and protects the signaling connection
up to its termination point. Direct HTTP has no equivalent transport
protection. Pact authenticates the established cryptographic relationship
and encrypts peer traffic regardless of the index transport. The initial
enrollment does not independently authenticate a human, device or
application identity against a malicious intermediary.

The application chooses its own trust level. A public service can accept any
established channel. A private service can validate an independently
exchanged secret, signature or credential inside the protected channel
before exposing data. REDP2P never requires, generates, exposes or validates
that application-level secret. The library must allow the application to
perform this check before forwarding sensitive application traffic.

## Transport semantics

For TCP, compose one librstrm stream per logical connection over its
authenticated datagram path. Use its send, input, EOF, shutdown and
disconnect contracts. Preserve ordered full-duplex bytes, bounded resource
acceptance, graceful directional EOF and abortive close. The stream
completion event follows prior owner-side output, without a fixed delay. Do not
reimplement KCP or assume send boundaries are preserved.

For UDP, preserve one application datagram per send and receive, with
authenticated framing, bounded datagram size and replay rejection. Do not
force unreliable datagrams through a reliable ordered byte stream.

libnetl 1.2.1 supplies the TCP lifecycle directly: `directional` enables
`kc_netl_peer_shutdown_write` and `kc_netl_remote_eof_fn`, `disconnect_ex`
reports termination reasons, and `drain`, deadlines, abort and queue counters
bound output. REDP2P owns the local endpoint composition through libnetl's
public API. Preserve local EOF and half-close with those contracts, without
native socket workarounds or changes to libnetl.

Expose local TCP and UDP service bridging through the public REDP2P API.
The publisher bridge connects each admitted remote channel to the configured
local service. The consumer bridge binds a local endpoint and establishes
an independent remote channel for each local TCP connection or UDP peer.
The library owns endpoint lifetimes, bounded queues, backpressure, peer
association, deadlines, directional shutdown and failure cleanup. Preserve
the existing callback-based channel API for applications that handle bytes
directly or apply their own admission policy. Define explicit bridge ownership
and readiness contracts before implementing the public bridge API.

## Source and build

Keep src/libredp2p.h, src/libredp2p.c, src/registration.c/h,
src/protocol.c/h, src/redp2p.c and src/test.c. Use short
responsibility-specific filenames such as index.c, publisher.c, consumer.c
and session.c only when needed. Prefer one-word domain filenames; use
compound names only to distinguish modules of the same domain. Keep private
helpers local; introduce private headers only for real shared contracts.
No duplicate libredp2p prefixes in private filenames or generic framework.

Retain Make, CMake, Ninja, manifest version authority, platform/architecture
targets and project-local dependency acquisition. Remove the rewrite guard
when real source exists. Keep src/.gitkeep only until the directory contains
tracked source. Update the manifest and build dependency list together.

Produce self-contained libredp2p.a and the platform shared library.
Both incorporate every required dependency object or archive; the CLI and
tests consume the composed static library. No separately installed kclibs
are required at runtime. Preserve permitted platform system dependencies.
Validate archive contents, actual exported symbols and dynamic dependencies;
avoid accidental private dependency ABI exposure where the platform permits.

## CLI

Provide idx, pub and con commands as consumers of the public library.
The index command configures an HTTP or HTTPS listener, certificate and key
only for native TLS,
admission policy, seats, TTL and PoW. Use `--stun-bind HOST:PORT` and
`--stun-public HOST:PORT` for independent UDP routing, `--stun-pow N`
for positive HashWX effort and `--stun-lease MS` for credential lifetime.
Publisher and consumer commands accept
a compact `id@host[:port]` address, implicit verified HTTPS, trust configuration
and no client STUN settings. Use `--tcp PORT` or `--udp PORT` for local endpoints,
also accepting `HOST:PORT` and bracketed IPv6. Bare local ports bind or connect
to loopback. Use `--ca FILE` for a private trust anchor, `--pass PASS` for publisher
admission and `--timeout MS` for connection timeout.
The CLI passes the local service or listener configuration to the public
REDP2P library. The library performs all endpoint bridging, independent
connection management and protocol operations. The CLI is a thin wrapper
limited to argument parsing, configuration, diagnostics and process lifetime;
it does not implement its own network or channel runtime.

Expose help, version, clear status and meaningful exit codes. The CLI syntax
is `idx HOST:PORT [options]`, `pub ID@INDEX --tcp ENDPOINT [options]` and
`con ID@INDEX --tcp ENDPOINT [options]`, with `--udp` for datagrams. Application-specific
identity verification is outside the generic CLI protocol.

## Implementation sequence

The baseline, public API, protocol codec, build and distribution foundation
precede the eight functional stages. TASKS.md records their detailed
acceptance conditions and implementation evidence.

1. **Index.** Implement the index, admission policy, bounded signaling,
    HTTPS index client and authenticated index control, private UDP STUN,
    grant-bound PoW authorization and inactive-to-active gates. Test
    transport, authorization, capacity, leases and retries.
2. **Publisher.** Implement the private publication lifecycle:
    inactive registration, authorization, activation, renewal, recovery,
    candidate updates, pending work and deregistration. Validate independently of direct channels.
3. **Consumer.** Implement discovery, protocol selection, independent
    inactive grants, STUN authorization, activation, scoped rendezvous
    signaling, deadlines and cancellation.
    Validate independently of direct channels.
4. **Direct connectivity.** Compose strict UDP bind and authenticated
    index STUN on the same socket; gather and exchange validated candidates, implement
    bounded UDP hole punching, provisional route selection and session
    multiplexing. Keep mapping maintenance and receive resources bounded.
    Establishment remains gated on the authenticated checks in stage 5.
5. **Secure channels.** Compose peer Pact enrollment, authenticated and
    encrypted records, connection/direction binding and replay rejection.
    Authenticate candidate probes before selecting an established route.
    Validate admission, isolation and cleanup.
6. **Transport.** Compose TCP streams through librstrm, UDP datagrams,
    flow control and directional shutdown. Integrate the publisher and
    consumer building blocks into their public handles with independent
    channel lifetimes and bounded resources. Define and implement public
    local TCP/UDP bridges with independent connections and test them directly.
7. **CLI.** Implement pub and con as thin wrappers over the public library,
    preserving the compact syntax and existing idx command. No endpoint
    composition or protocol logic belongs to the CLI.
8. **Integration.** Exercise real independent idx, pub and con processes,
    concurrent consumers and application traffic; complete retry, failure,
    lifecycle, artifact and documentation acceptance.

Each increment must have a meaningful contract test. A later milestone
must not conceal missing security guarantees in an earlier one. Stages 2
and 3 cover private building blocks; public role integration belongs to
stage 6. The cross-stage authentication gate between stages 4 and 5 is
explicit. Completion of a foundation task does not imply release readiness.

## Acceptance

Reconstruct relevant native tests from the backup, excluding removed
platforms and transports. Verify hostile index inputs, replay, capacity,
authorization, expiry, registration recovery, parallel consumers, session
isolation, NAT mapping, cryptographic failures, TCP and UDP semantics,
backpressure, half-close, concurrency and cleanup.

Exercise direct HTTP, native HTTPS and external TLS termination over an
HTTP backend, including trusted-proxy handling and rejection of spoofed
forwarding headers. Use the local private index STUN responder, test TLS credentials and isolated
Pact state to make local integration tests reproducible. Test independent
idx, pub and con processes. Local tests are not evidence of interoperability
across all NAT configurations; record actual network and platform results.

Run the actual KCS validator and build/test commands where available.
Record executed commands, results and remaining failures in TASKS.md.
Never claim release readiness, successful builds or tests without evidence.
