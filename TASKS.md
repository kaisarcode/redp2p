# REDP2P implementation tasks

Track the reconstruction defined in [PLAN.md](PLAN.md). Complete each task
in order and check it when its required implementation or test coverage is
complete, without waiting for local validation. Record commit references,
actual validation results, pending checks and blockers separately in the
corresponding milestone. Correct failures reported during local validation.
Treat the user's instruction to continue as confirmation of validation.

## Baseline

- [x] Preserve the repository structure and self-contained build infrastructure.
- [x] Remove the discarded implementation from slave.
- [x] Preserve the agreed protocol, security and build requirements.
- [x] Inspect the native backup and public contracts of relevant kclibs.
- [x] Verify exact dependency revisions, direct dependencies and target support
    before implementing.
- [x] Review the applicable workspace instructions, KCS and Kaiman precedent.

## Contract

- [x] Define index, publisher, consumer and publisher-client public handles.
- [x] Reconcile options and readiness with index-owned private STUN; remove
    client STUN configuration and preserve errors, ownership and concurrency.
- [x] Define bound index port query, publisher registration success and
    backpressure versus oversized-send statuses.
- [x] Reconcile publication, pending connection and channel state machines
    with inactive grants, STUN authorization and activation.
- [x] Freeze exact sealed STUN operation fields, credential format, endpoint
    encoding, numeric limits, TTLs, rate policy and activation invariants
    in the protocol before implementing.
- [x] Reconcile retry, renewal, restart, timeout, cancellation and cleanup
    with STUN credential generations and grant revocation.
- [x] Verify public contracts against the native backup and agreed exclusions.

## Protocol codec

- [x] Define the exact 12-octet envelope, operation identifiers and status
    identifiers before implementation.
- [x] Define bounded payload field types and a 64-field cap.
- [x] Implement envelope and field encode/decode with big-endian integers,
    exact message length checks and overflow rejection.
- [x] Implement operation, status, flag, version and payload validation.
- [x] Cover exact bytes, round trips, malformed input, truncation, trailing
    octets, oversized bodies, oversized fields and capacity failures.
- [x] Extend operation validation and codec tests for the three new sealed
    operations; verify zero-candidate inactive registration encoding.

## Build foundation

- [x] Introduce the new public header, library implementation and test entry.
- [x] Restore compilation using the retained build system and remove the guard.
- [x] Stop `make test wine` before running stale binaries when Windows test
    compilation fails.
- [x] Align manifest dependencies, includes and archive composition.
- [x] Verify static and shared artifacts and the statically composed CLI build.

## Distribution

- [x] Provide `make dist` for existing native artifacts and `make dist all`
    for every built supported target.
- [x] Use Kaiman's platform-architecture ZIP naming under `dist/` with the
    version reported from `manifest.json`.
- [x] Package the CLI, static library, shared library and public header, with
    the Windows import library and iOS app bundle where applicable.
- [x] Ignore generated distribution artifacts in Git.

## 1. Index

- [x] Compose TCP and incremental HTTP per connection with optional TLS.
- [x] Support independent listener configuration and public HTTP/HTTPS URLs.
- [x] Require certificates and keys only for native TLS; verify HTTPS clients.
- [x] Support external TLS termination over an HTTP backend.
- [x] Define trusted proxy handling for source limits and observed candidates.
- [x] Reject unsealed enrollment and confirmation on unprotected HTTP;
    require verified HTTPS in production index clients.
- [x] Review the HTTP policy for authenticated Pact-sealed control frames
    and reconcile the protocol documentation with the accepted contract.
- [x] Bound connection count, request size, parser resources and timeouts.
- [x] Implement expiring server-issued libpow challenges using public APIs.
- [x] Enforce HashWX-only effort policy, operation binding and single consumption.
- [x] Bound challenge issuance and replay state; prune expired entries.
- [x] Implement registration, global password and VIP admission.
- [x] Enforce total and reserved seats and active-ID replacement protection.
- [x] Implement private control credentials and monotonic sequences.
- [x] Gate publication and rendezvous activity on private STUN authorization
    and activation; preserve authenticated heartbeat and deregistration.
- [x] Restrict lookup/list and publisher polling to activated grants; suspend
    new work on invalid publisher authorization or mapping.
- [x] Implement per-source and per-publisher connection rate limiting.
- [x] Enforce per-publisher/global pending limits and signaling byte bounds.
- [x] Implement scoped pending request retrieval and enrollment signaling.
- [x] Compose index UDP listener and borrowed libstun server; resolve the
    configured public endpoint and own the responder lifecycle.
- [x] Advertise the public endpoint through the sealed stun_authorize response
    when issuing a grant-scoped credential.
- [x] Implement grant-scoped positive HashWX STUN challenge and credential
    issuance/renewal with OS entropy and exact sealed retries.
- [x] Enforce HMAC-SHA256, silent discard, transaction/source replay policy,
    bounded per-IP/credential/global traffic and capacity.
- [x] Record Binding evidence and verify activation and candidate updates.
- [x] Implement expiry, atomic rotation, revocation and cleanup of credentials,
    challenges, evidence and replay state on every grant removal path.
- [x] Test inactive grants, proof policy with registration PoW disabled,
    credential isolation, invalid HMAC, replay, rate/capacity, entropy failure,
    rotation, lost responses, activation and cleanup in native and Wine.
- [x] Test direct HTTP, native HTTPS, external TLS termination, invalid
    certificates, no insecure downgrade and spoofed forwarding headers.
- [x] Test malformed requests, admission, capacity, authorization, replay,
    cross-publisher access, rate limits and expiry; native TLS, HTTP and
    externally terminated HTTPS are exercised by the named cases below.

### Shared index client

- [x] Implement private HTTPS authority parsing and bounded HTTP/TLS exchanges.
- [x] Implement HashWX challenge handling and Pact grant enrollment.
- [x] Implement monotonic authenticated commands and exact transport retries.
- [x] Implement sealed STUN challenge, authorize and activate client exchanges,
    including endpoint decoding and exact retry/rotation behavior.
- [x] Validate native HTTPS and external TLS termination, invalid authorities,
    hostname verification and rejection of non-HashWX challenges locally.
- [x] Revalidate loss of responses and retry behavior through the production
    client, including STUN issuance, renewal and activation.

## 2. Publisher

- [x] Implement inactive publisher registration and implicit STUN authorization,
    authenticated mapping and activation before discovery.
- [x] Reconcile lease maintenance, recovery, credential renewal and candidate
    refresh, suspending discovery when required.
- [x] Reconcile bounded authenticated pending-work retrieval and deregistration
    with activation and STUN revocation.
- [x] Validate publisher lease renewal, updates, recovery and replacement
    rejection with the local native and Wine test suites.

## 3. Consumer

- [x] Implement private consumer discovery and transport selection by ID.
- [x] Implement inactive consumer grants, implicit STUN authorization, mapping
    and activation within the original deadline before scoped signaling.
- [x] Validate consumer discovery, signaling isolation, cancellation and
    timeout cases in the local native and Wine suites.

## 4. Direct connectivity

- [x] Open a persistent strictly bound UDP socket and query its actual endpoint.
- [x] Compose authenticated index STUN mapping and datagram transport on that
    socket; remove anonymous/external STUN paths from production clients.
- [x] Bound socket output and the callback-to-runtime receive queue.
- [x] Provide authenticated mapping poll, keepalive, renewal and refresh on
    the same socket with grant-scoped credential replacement.
- [x] Test strict binding, multidestination sends, source-port preservation,
    authenticated private index mapping, refresh and mapping timeout.
- [x] Collect and validate eligible host and authenticated server-reflexive
    candidates; require mapping evidence for initial activation.
- [x] Exchange bounded candidate sets only after activation and maintain
    observed UDP sources as provisional path evidence in private session state.
- [x] Implement bounded UDP hole punching, probe scheduling, timeouts and
    provisional route selection. Authentication is required in stage 5.
- [x] Implement shared publisher transport and bounded per-session dispatch;
    only authorized signaling may create a session.
- [x] Reconcile runtime-owned mapping keepalive, refresh scheduling and
    mapping/path failure handling with credential expiry and revocation.
- [x] Test candidate rejection, concurrent routes, unknown session traffic,
    mapping changes and failed establishment with the private index responder.

## 5. Secure channels

- [x] Implement implicit invite, join and confirm through authorized signaling.
- [x] Bind enrollment and confirmation to the intended connection.
- [x] Enforce invitation expiry, single use and cleanup of abandoned state.
- [x] Implement authenticated peer record framing and session/direction binding.
- [x] Implement replay rejection and bounded peer record framing.
- [x] Verify secure path challenge generation and source-bound expiry.
- [x] Exercise OS entropy failure without weakening production behavior.
- [x] Protect payload and transport-control records.
- [x] Revalidate rendezvous activation with peer enrollment and authenticated direct
    candidate checks; reject unauthenticated route establishment.
- [x] Expose established channels without application-specific trust policy.
- [x] Test tampering, replay, cross-session substitution, unauthorized signaling,
    failed enrollment, revocation and independent concurrent sessions.
- [x] Verify that application admission can occur before sensitive data is sent.

## 6. Transport and public runtimes

- [x] Compose librstrm per TCP connection using its public callbacks and API.
- [x] Validate backpressure, ordered byte delivery, EOF and directional shutdown
    composition through libnetl's public options, callbacks and peer operations.
- [x] Preserve UDP datagram boundaries and unreliable delivery semantics.
- [x] Implement bounded send/receive resources and transport error propagation.
- [x] Integrate the publication lifecycle with the running UDP transport and
    public publisher handle; drive service from its owning runtime.
- [x] Integrate consumer rendezvous and established channels into the public
    consumer handle; preserve synchronous open and application admission.
- [x] Keep the publisher active while accepting multiple consumers.
- [x] Implement orderly deregistration and failure cleanup.
- [x] Implement independent client response, close and publisher-wide shutdown.
- [x] Test TCP and UDP bidirectional transfer, packet loss and reordering,
    backpressure, half-close, timeouts, isolation and close races.
- [x] Test concurrent consumers, renewal, replacement rejection, reconnection
    and independence of client lifetimes.
- [x] Define the public local endpoint bridge API, ownership, readiness and
    failure contracts while retaining callback-based direct channels.
- [x] Implement library-owned publisher TCP/UDP service bridging, including
    independent local service connections, bounded queues and half-close.
- [x] Implement library-owned consumer TCP/UDP listener bridging, including
    independent local peer associations, rendezvous and cleanup.
- [x] Test public endpoint bridges directly without the CLI, including
    backpressure, directional EOF, datagram boundaries and concurrent peers.

## 7. CLI

- [x] Extend idx with private STUN bind/advertised endpoint and positive PoW
    policy; preserve HTTP/HTTPS and native TLS identity rules.
- [x] Implement pub and con commands using the public library only, with
    `id@host[:port]`, implicit verified HTTPS and `--tcp` or `--udp` endpoints.
- [x] Reject non-HTTPS index client transports and non-HashWX challenges in
    the shared client.
- [x] Verify pub/con argument handling preserves those client requirements
    and needs no manual STUN endpoint or credentials.
- [x] Verify the CLI delegates endpoint bridging and channel lifetime to the
    public REDP2P API without direct networking or protocol composition.
- [x] Implement help, version, argument validation and meaningful exit status.
- [x] Test a separate idx process and HTTP request against its bound port.

## 8. Integration and delivery

- [x] Test separate idx/pub/con processes, multiple consumers and actual
    TCP/UDP service traffic through local endpoints.
- [x] Reconcile relevant native backup tests with the new implementation.
- [x] Verify bounded state, failure cleanup and callback lifetime under load.
- [x] Implement native end-to-end tests over native HTTPS and externally
    terminated HTTPS, with private index STUN and isolated Pact state.
- [x] Validate the Stage 8 native and Wine test matrices and distribution
    artifacts locally; record the actual results.
- [x] Verify self-contained static archive, shared library and CLI dependencies.
- [x] Run KCS and resolve introduced violations.
- [x] Build and test applicable platform targets; record actual results.
- [x] Update README, protocol and build docs to describe implemented behavior.
- [x] Review the trust model and confirm no unsupported guarantees are claimed
    for the implemented index.
- [x] Remove obsolete rewrite-status documentation only after acceptance.
- [x] Record unresolved limitations and complete the implementation review.

## Evidence

### Final acceptance

The user confirmed the complete local validation at `8a174c96`:
KCS, all configured builds, 67 native tests, 67 Wine tests and
distribution packaging passed. The confirmation is user-reported;
individual command logs were not supplied for this checkpoint.
All implementation tasks are closed. The subsequent documentation
cleanup removes this checklist, the plan and the handover from the
working tree; their completed records remain available in Git history.
No release, version change or tag operation is included.


### Stage 8 integration and review

The native process fixture launches the actual idx, pub and two con
executables with separate Pact stores. It waits for reported readiness,
uses an eligible local STUN endpoint, sends distinct binary TCP streams
with directional EOF over native HTTPS and UDP datagrams through a local
HTTPS terminator forwarding to the HTTP index. It checks exact bytes,
independent service associations, publication retention and deregistration,
orderly process exit and store cleanup. Both native and Wine runners
execute the same process tests and assertions. At `48691475`, the Wine
runner passed 64 cases and failed both process cases during consumer
shutdown and the final store cleanup. The supervised CLI now supports
`--exit-on-eof` on both platforms. The test closes a private input pipe
and requires successful exit, retains child diagnostics, and uses
bounded forced cleanup only on failure. Console shutdown remains
supported independently. The updated matrix requires local execution.

The public callback load test covers admission-time output, deterministic
queue saturation versus oversized messages, drain resumption, rejected
transport mode, two independent clients, consumer and publisher self-close
from callbacks, surviving-client delivery and final callback counts.

The historical native [test suite](https://github.com/kaisarcode/libredp2p-bkp/blob/d6171c1b61cc1a856ee6fdeebdc240f897ffaa96/tests/test.c)
contains 18 groups. Registration, index, wait/connect, heartbeat, TTL,
deregistration, listing, TCP/UDP tunnel and normalized direct API behavior
map to the current registration, activation, index, publication, rendezvous,
connection, public runtime, bridge and process cases. The legacy context,
setters and state directory API is replaced by explicit handle options and
isolated Pact stores. The RTC and TURN groups, PHP/browser tests, old
wire formats and private fault hooks for superseded port-selection and
concurrent same-handle close contracts are outside the agreed architecture.
The current API requires serialization on each handle; callback-owned
close and independent client lifetime are exercised without those hooks.

Implementation review: the CLI includes only the public REDP2P header.
The manifest keeps exact dependency pins. Direct traffic is authenticated
and encrypted but application identity remains application-owned. No relay,
universal NAT traversal, exactly-once UDP delivery or final acknowledgment
delivery is promised. TCP bridge queue overflow terminates the affected
association; UDP can lose datagrams. CLI bridge error notifications do not
distinguish association errors from terminal runtime errors, so an already
opened process remains until interrupted. No public API change is included
to resolve that distinction. Local loopback and LAN fixtures cannot certify
external NAT traversal. The distribution and updated test matrices require
local execution; final acceptance and removal of obsolete work status
documentation remain open.

### Stage 6 reliable-stream integration

Local validation at `df68aaa0` passed KCS and all configured targets;
62 of 63 native tests passed, with public TCP directional EOF failing.
The provisional fixed drain interval was rejected. The user released
librstrm v1.1.0 (commit `2a12628c`) and authorized integration. Its final
disconnect callback replaces the local FIN polling and drain callback.
The manifest pins v1.1.0. The private stream component queues completion
after previous output and retains temporarily rejected transport output
for retry. The public runtime waits for the completion event and local
endpoint termination when bridging. The stream fixture now verifies both
disconnect events after ordered EOF and packet loss. Public REDP2P
contracts remain unchanged. The completion event is local; a final
datagram may still be lost, and libnetl accepts UDP output asynchronously.
The user confirmed KCS, all builds and native and Wine tests passed at
`be1b8c72`. Stage 6 is complete.

### Stage 7 index CLI

The standalone index accepts private STUN bind and advertised endpoints,
positive HashWX effort and credential lifetime through its existing public
options. Zero registration effort remains independent. HTTP/HTTPS and
native certificate/key handling are unchanged. The existing process test
covers valid settings and rejects invalid endpoint and policy arguments.
Implementation is complete; local validation is pending.

### Stage 7 publisher and consumer CLI

Both commands parse the compact publication address and one local TCP or
UDP endpoint. They pass the authority to the existing verified HTTPS
client through the public bridge API. Optional CA, publisher admission
password and connection timeout configure the existing public options.
No client STUN, credentials, PoW backend or insecure TLS options exist.
Source review confirms the CLI includes only the public REDP2P header
and delegates bridge open, bound port and close to the library. The
process test checks invalid authorities, endpoint bounds, exclusive modes,
forbidden options and runtime failure after valid argument parsing.
Shared client tests already cover native TLS verification and HashWX.
Association errors are reported without stopping other associations.
Stage 7 implementation and test coverage are complete. The user requested
continuation to Stage 8 at `c14e0554`; no individual test output was
provided. Stage 8 owns separate-process application traffic tests.

### Stage 6 KCS correction

Local validation at `225953c7` stopped at KCS with two missing function
DocBlocks and a numeric address format diagnostic. Added the missing
POSIX worker and test entry-point DocBlocks and used the existing
host/port formatting convention. Runtime behavior is unchanged. Build
and both test runners have not yet been reached.

### Public runtime and bridge implementation checkpoint

Added a public publisher and consumer runtime, bounded per-channel queues,
independent connection and stream ownership, callback admission, directional
shutdown, final disconnect and library-owned local TCP/UDP bridges. The
publisher drives its shared publication and session table; each consumer
association owns an independent direct socket and rendezvous. Local peer
callbacks copy bytes and clear borrowed peer references; the owner advances
protocol state and callbacks. Bridge readiness and close operations are
available through the public API. Added public native/Wine integration cases for TCP and UDP direct channels
and library-owned bridges. The public tests exercise independent concurrent
consumers, replacement rejection, reconnect, callback-close, directional EOF,
queue limits and publisher-wide shutdown. The bridge tests drive real local
TCP and UDP peers, separate service associations and local drain/EOF.
The private TCP test deliberately loses protected traffic before dispatch;
existing UDP, renewal, timeout and replay cases remain. Stage 6 implementation
and coverage are complete; local compilation and validation of the 63-case
suite are pending. Local TCP receive overflow is terminal because libnetl
1.2.1 exposes no public receive-pause operation. UDP close is best effort;
consumer close gives the network worker a bounded opportunity to send it.

### Unreliable datagram semantics

The existing UDP path sends one protected payload per connection send
and dispatches each verified record independently. UDP does not open a
reliable stream or wait for missing record sequences; the replay window
accepts fresh out-of-order records without reordering delivery. The
connection integration case now exercises an empty datagram, oversized
send rejection, intentionally missing and delayed protected records,
reversed arrival order, duplicate rejection and exact payload boundaries
on the actual established private-STUN sockets. No production transport
changes or additional test fixture are required. The updated 59-case
suite was user-confirmed at `ba524a35` by the request to continue;
public runtime integration follows.

### Library-owned endpoint bridge contract

The user clarified that CLI functionality must be available through the
library and the CLI must be a thin wrapper. Local TCP/UDP service and
listener composition, endpoint ownership, per-peer associations, flow
control and cleanup therefore belong to the public REDP2P library.
Stage 6 now includes the public bridge contract, implementation and direct
library tests. Stage 7 only configures and invokes those public operations.
The existing direct callback-based channel API remains useful for embedding
applications. The earlier TCP composition test is retained as evidence;
no production bridge is claimed complete. No source or dependency change.

### Local TCP lifecycle composition

The authenticated reliable stream remains independent of local TCP sockets.
The existing TCP integration
case now composes a real directional libnetl listener and outbound peer
with the two authenticated reliable streams, using only public APIs.
A bounded queue rejects a second send without discarding the first; the
drain callback retries the retained bytes. Actual TCP EOF is propagated
to stream shutdown, and the reverse stream response reaches the local
TCP peer before its write shutdown. The test checks byte order, queue
accounting, post-shutdown rejection, EOF, shutdown completion and final
peer reasons. Callback peer lifetime is protected until disconnect.
The user confirmed continuation after the 59-case TCP composition
checkpoint at `dca10db6`. This is composition evidence,
not a production endpoint bridge. The revised contract requires library-owned
endpoint wiring and multi-peer lifecycle in Stage 6.

### Reliable stream composition

Added the private stream component using the pinned librstrm 1.0.1 public
API. Each established TCP connection owns one reliable stream and feeds
its authenticated payload datagrams into that stream. The worker copies
outgoing datagrams and ordered receive, EOF and drain events into a bounded
queue; only the serialized connection owner protects and sends datagrams
or delivers notifications. Temporary output saturation is datagram loss,
which librstrm retransmits. Ordered receive overflow and worker failures
are terminal. Shutdown and shutdown-complete use librstrm directly; close
joins the worker before releasing the queue and borrowed connection.
The TCP controller integration case exercises ordered bytes and reverse
traffic after directional EOF over actual private-STUN-established sockets.
Public handles, configurable queue limits and libnetl TCP integration
remain subsequent tasks. The user confirmed local validation of the
59-case suite at `2c0c8683` by requesting continuation.

### Application-owned admission

Reviewed `connection_case` and its successful controller scenario at the
user-validated `8e26dd39` checkpoint. Sending before establishment fails;
no application records are delivered while the controller establishes the
route. After both controllers report readiness, the consumer sends an
application-selected proof. The publisher test checks its connection,
record kind, length and exact proof bytes before sending its response
payload. The consumer verifies that response on the established channel.
This demonstrates that the application can defer sensitive data until its
own admission check, independently of REDP2P enrollment and path proof.
No application-specific trust policy is added to the library. Stage 5 is
complete; public callback admission ordering remains part of Stage 6.

### Secure channel security and isolation coverage

Reviewed the existing tests at the user-validated `8e26dd39` checkpoint.
`peer_records_case` rejects altered and truncated records, wrong direction,
wrong connection, substituted connection identifiers, duplicate records
and records outside the replay window. `peer_route_case` rejects premature
payloads and wrong-source, expired and replayed path responses.
`enrollment_cross_case` rejects unauthorized cross-slot signaling and
substituted confirmation, revokes the failed enrollment and leaves the
other relationship usable. `enrollment_expiry_case` verifies expiry and
credential revocation. `consumer_rendezvous_case` rejects cross-grant
mailbox access and cancellation. `secure_sessions_case` exercises concurrent
authenticated routes on the actual private-STUN-activated sockets, rejects
cross-session traffic and verifies independent session removal. The
connection timeout, obsolete candidate and revoked mapping cases verify
owned credential cleanup without stopping the publication. The private
STUN security case verifies credential isolation, rotation and revocation.
All required coverage is present in the validated 58-case suite; no
additional test cases or source changes are required.

### Established channel exposure

Reviewed the private connection and session APIs against the validated
source checkpoint `8e26dd39`. The connection controller exposes readiness
and protected record sends after peer enrollment and authenticated route
selection. The session table delivers authenticated payload and close
records to the owning runtime through its per-connection callback. The
controller retires consumer index credentials while preserving the peer
relationship, and detaches established publisher connections from their
publication lifecycle. Neither the route nor the connection layer imposes
an application identity or secret policy. The validated connection case
exchanges application-selected proof and response bytes over this channel.
These existing private interfaces satisfy Stage 5 channel exposure.
Public handle integration and callback ordering remain Stage 6 work;
application admission validation remains a separate Stage 5 task.

### Secure route revalidation

The user confirmed the native and Wine validation checkpoint at `8e26dd39`
by requesting continuation. Reviewed the activated rendezvous, enrollment,
connection controller and route contracts against that 58-case suite.
The concurrent secure-session fixture exchanges candidates through live
activated grants and attaches scoped peer credentials to the same sockets
used for private STUN. The connection controller waits for confirmed
peer enrollment and an authenticated selected route before establishment.
The private session table isolates raw source observations from protected
route state; attaching the wrong peer fails, and payloads are rejected
before path authentication. The route tests reject wrong-source, expired
and replayed responses and require a protected live challenge response
from the exact destination. The connection tests cover renewed credentials,
failed establishment, mapping revocation and consumer grant retirement.
Revalidation is complete using existing source and user-confirmed evidence.

### Private index direct connectivity integration

The concurrent secure-session fixture now uses the actual three activated
UDP sockets, exchanges both validated candidate snapshots through scoped
mailboxes, and injects an unknown connection probe alongside authenticated
route traffic. Existing independent route and cross-session assertions
remain. The private mapping test now also obtains a consumer credential,
posts its verified snapshot and performs a distinct authenticated Binding
from a second socket using that credential. The changed observed port
retires the old pending grant; stale candidate reads and posts fail while
the publication remains visible. The validated rejection, timeout and
pending cleanup tests complement these cases. Stage 4 coverage is complete;
the modified 58-case suite was validated by the user at `8e26dd39`,
as confirmed by the request to continue.

### Pending connection mapping maintenance

The consumer controller now drives authenticated mapping-only service and
candidate maintenance until its original pending deadline. Due credential
renewal uses the same bound socket and reactivation path. Missing, expired
or failed mapping evidence cancels the attempt and releases owned peer and
index state. Publisher controllers use the publication's maintained snapshot
and gate pending route completion on its current grant and readiness.
Snapshot changes before posting replace provisional evidence; changes after
posting cancel the obsolete attempt. Established channels are unaffected.
The connection integration test forces consumer credential renewal and
checks the original deadline, socket port, snapshot and retirement. A new
case revokes a pending consumer mapping after peer credentials exist and
checks independent cleanup and continued publication availability. The
58-case suite (56 without entropy wrappers) was validated by the user
at `536cde6b`, as confirmed by the request to continue.

### Scoped candidate exchange and provisional observations

Reviewed the existing candidate exchange, index and session contracts.
The index gates signaling reads and writes on live activated grants for
both participants and checks candidate records against the sender's verified
mapping. The candidate codec bounds snapshots and validates publication,
mode and candidate fields. The private session table accepts observations
only for existing pending slots, deduplicates canonical eligible endpoints
and bounds them independently of the advertised snapshot. Observations
remain provisional; authenticated record and path checks govern establishment.
The validated consumer rendezvous, candidate observation and session dispatch
cases cover the required behavior. No duplicate tests or source changes
are required. Runtime mapping and path failure reconciliation follows.

### Authenticated candidate collection

Reviewed the existing candidate collection and activation contracts at
`6d2a1635`. Host candidates use the actual bound port and eligible addresses
of the socket family. Collection bounds and deduplicates destinations,
reserves room for the verified reflexive candidate and retains reflexive
provenance when it matches a host candidate. Production activation first
obtains the scoped credential, completes authenticated Binding on the
bound socket and requires exactly one valid reflexive candidate. The index
checks the credential generation, live Binding evidence and exact reflexive
endpoint before activation. The validated candidate collection, inactive
registration, private STUN security and role fixtures cover these contracts.
The implementation task is complete without source or dependency changes.

### Private mapping refresh and timeout

Added a real private index test that opens an activated publication, refreshes
its authenticated mapping through keepalive and explicit Binding, rotates the
grant credential and verifies the old client times out on the same socket.
The case checks mapping withdrawal and peer datagram delivery with the
original source port after timeout. Existing strict bind, multidestination,
source-port and borrowed mapping tests remain intact. Coverage is complete;
the 57-case suite (55 without entropy wrappers) was validated by the user
at `6d2a1635`, as confirmed by the request to continue.

### Authenticated mapping operations

Reviewed the existing bound transport and grant composition at `7aee36f4`.
Mapping poll uses the borrowed libstun client and accepts canonical SHA256
Binding responses. Authenticated keepalive schedules a Binding refresh
instead of an anonymous indication. Maintenance schedules authenticated
refresh on the same socket, retaining the last completed mapping during
an in-flight transaction and withdrawing it on failure. Grant renewal
obtains a fresh scoped credential through sealed HTTPS control, retires the
previous mapping client and activates with new Binding evidence without
rebinding. The validated publisher rotation case verifies the unchanged
socket, generation changes and recovery after lost authorization responses.
The implementation task is complete using existing source and evidence.
Dedicated private mapping refresh and timeout coverage is the next task.

### Publisher and consumer validation

The user confirmed local validation of the 56-case suite at `7aee36f4`.
The existing publication cases cover lease renewal, candidate updates,
recovery, replacement rejection, STUN rotation and deregistration.
The consumer rendezvous and deadline cases cover discovery, mode selection,
independent activated grants, scoped signaling, cancellation, surviving
consumers and expired operations. Both role validation tasks are complete
using this evidence. No duplicate tests or source changes are required.
No separate command output was supplied.

### Publisher lease and STUN maintenance

The publisher now services authenticated mapping and recollects the bound
socket candidates, stages host changes for heartbeat, and suspends local
admission for invalid, expired or changed mapping evidence. A changed
verified mapping is explicitly reactivated; due or missing credentials
are renewed on the same socket. Recovery retains the grant until it can
retire the owned reservation, then checks discovery before enrolling
again. A lost committed rotation can recover without taking another
owner's ID. The index independently gates discovery on its current
credential and Binding evidence; unreachable index evidence expires by
its existing deadline. A new integration case exercises forced rotation,
withdrawal and recovery after both authorization responses are lost,
checking the original socket and exact discovered snapshot. The suite
now declares 55 cases (53 without entropy wrappers). User confirmed
native and Wine validation at `5add692d`.

### Publisher pending work and deregistration

Pending batches and new publisher connection admission require a live
local lease and credential, in addition to the index activation gate.
Pending index signaling pauses during suspension without resetting
its original deadline. Close blocks new work immediately, revokes local
STUN before network cleanup and attempts authenticated deregistration
while suspended. Local Pact cleanup remains retryable; remote loss is
reported and index expiry bounds residual state. The integration case
covers five activated consumers plus one inactive reservation, four-item
batch capacity, no redelivery after rotation, cancellation while suspended,
local mapping retirement, consumer STUN and control revocation, and ID
reuse after deregistration. Task complete. The user confirmed native and Wine validation of the
56-case suite (54 without entropy wrappers) at `7aee36f4`.

### Private STUN security validation increment

Added a real UDP case for mandatory positive STUN proof policy when
registration PoW is disabled, unique credentials, wrong-key silence,
source-bound exact retransmission, activation without evidence rejection,
credential isolation, rotation, revoked credential silence and independent
surviving grant activation. The case uses bounded short receive waits and
public libstun encoding and verification. Existing tests remain intact.
The user confirmed validation of the 50-case suite at `360eb633`.
Added a bounded real UDP burst and per-credential transaction capacity
case. It fills 32 distinct transactions, rejects a new transaction at
capacity, preserves an exact cached response and verifies that rotation
clears the capacity restriction. Pacing follows the production refill
rate; no artificial long timeout or production policy change is used.
The suite now declares 51 cases (50 without entropy wrappers).
The user confirmed validation of the 51-case suite at `9b3c8727`.
Extracted the unchanged traffic admission policy into a private module.
Added deterministic coverage of the global budget, per-source budget,
refill boundaries, unknown-source nonallocation, source table exhaustion
and expired slot reuse. The tests call the same functions as the index,
with explicit monotonic timestamps and no artificial sleeps. The suite
now declares 52 cases (51 without entropy wrappers). User confirmed
validation at `6d880a8f`. Extracted the unchanged STUN entropy routine to
a private translation unit so the test linker can arm native failures
only within the index worker's credential read. The new case exercises
both username and key failure, Linux open and short read failures,
Windows BCrypt failure, unchanged generation and lifetime, no credential
output, and preservation of active mapping on failed rotation. Successful
issuance and rotation afterward are checked. No test hook is compiled
into production. The suite now declares 53 cases (51 without entropy
wrappers). The user confirmed validation at `2c084ffe`.
Added the remaining private STUN response-loss case with the production
client and existing short-delay TLS termination fixture. It checks exact
sealed challenge, initial authorization, renewal and activation retries,
identical Binding responses after discarding the first response, and
exhausted authorization retries without exposing a credential or leaving
the publication discoverable. The suspended grant can still deregister.
All planned index security cases are implemented. The suite now declares
54 cases (52 without entropy wrappers). The Index security testing item
is checked because its test coverage is complete. The user confirmed
validation of the 54-case suite at `3fd1fd2a`.

### Shared index client response-loss validation

The validated `response_loss_case` and `index_stun_loss_case` exercise the
production client against the real index through verified HTTPS termination.
They compare the exact request and sealed response bytes, confirm bounded
retry counts, cover initial STUN authorization, renewal, activation and
exhausted retries, and verify grant state and cleanup. The user confirmed
native and Wine validation at `3fd1fd2a`. The shared client task is checked
using this existing evidence; no duplicate test is required. Stage 1 and
its shared client subsection are complete.

### Private STUN positive-path migration

Migrated manual and production-client positive index cases to real
private STUN authorization, Binding and activation. The TLS termination,
admission, concurrency, expiry, polling and signaling assertions remain.
Standalone publication and rendezvous tests now use actual UDP sockets;
connection cases retain their original shared transport. The prior
in-place port mutation is rejected and the valid snapshot is renewed.
The expiry test uses a one-second lease to accommodate real activation.
Local fixtures bind STUN to an eligible non-loopback interface while TLS
remains on loopback. Explicit security and response-loss validation for
the new STUN operations remains open. No tests have been skipped or
counted as successful without running them.
At `5b9734e7`, native validation passed 48 of 49 cases. The atomic
concurrent registration case alone failed. Restore concurrent enrollment
through the original trusted termination fixture and keep verified HTTPS
for activation and heartbeat. Also verify that all confirmed reservations
remain invisible before activation. The user confirmed the final failing
case passed at `0dac8ac3`, completing native validation of all 49 cases.
Reduce artificial response-loss timeout from 3000 to 750 ms and delay
from 4000 to 900 ms, retaining all exact retry and failure assertions.
The user confirmed validation of the shorter timing at `838de2df`.

### Private STUN role activation checkpoint

Publisher and consumer now borrow the owning runtime UDP transport, obtain
private STUN authorization and activate the actual socket before discovery
or signaling. Mapping-only servicing preserves queued peer traffic during
activation and renewal. Publisher renewal and recovery now use the bound
mapping, while the consumer cancels and retires STUN even on partial open.
Standalone role fixtures own real UDP sockets; connection tests use their
existing session sockets. Positive low-level test migration and full
maintenance/rotation validation remain pending.

### Private STUN bound transport checkpoint

Added authenticated borrowed-socket client creation and replacement, strict
SHA256 response layout checks and private Binding keepalive scheduling.
The candidate helper performs authorization, verified mapping and activation
under a bounded deadline. Identical local and reflexive destinations retain
verified reflexive provenance. The old private test fixture API still permits
anonymous local fixture mapping; production roles must use the authenticated
helper. Publisher and consumer call-site integration, asynchronous mapping
maintenance and explicit security tests remain open.

### Private STUN client exchange checkpoint

The shared HTTPS client sends inactive registration, solves the sealed
HashWX STUN challenge, validates credential response fields and tracks
the generation and conservative monotonic lifetime. Explicit activate
sends the sealed registration snapshot. The existing exact transport
retry path is used for all new operations. The bound UDP integration,
publisher/consumer lifecycle and test migration remain pending.

### Private STUN UDP admission checkpoint

Added global, source and credential traffic budgets, bounded transaction
storage, exact source-bound retransmission and successful-response-only
send gating. Distinct authenticated Binding responses establish numeric
mapping evidence; stale or changed evidence suspends activation. Candidate
signaling validates the current reflexive endpoint. A consumer changing
its posted mapping loses its pending grant. Credential rotation, expiry
and grant removal release replay state and clear secret bytes. Cached
work is checked against the current participant UIDs and generations.
Explicit native/Wine STUN security validation remains open. Client
integration is required for positive end-to-end cases. No local execution
is claimed.

### Private STUN credential checkpoint

Sealed challenge and authorize handlers issue bounded grant-specific HashWX
proofs and independent OS-random credentials. The sealed reply contains
username, key, generation, advertised host/port and remaining lifetime.
Policy is enforced independently of registration PoW. Rotation and expiry
invalidate mapping and cached credentials; proof consumption and issuance
commit after the sealed result is allocated. The UDP listener lifecycle
passed locally at `404ac245`; 28 of 49 native cases passed, 21 failed, Wine
not reached. New credential code is pending local validation. UDP replay,
traffic limits and mapping evidence remain open, followed by client integration.

### Private STUN listener checkpoint

The index starts and closes its owned UDP listener and borrowed libstun
responder with the TCP listener. Both must be ready before open succeeds.
The default UDP bind uses the actual TCP port; explicit bind and public
host/port overrides are copied and resolved separately. UDP reception
uses bounded decoding and grant-scoped HMAC-SHA256 admission; the send
callback restricts output to the admitted origin. No credentials are yet
issued. Endpoint advertisement remains open in the next task, together
with credential issuance; traffic/replay limits and mapping evidence
also remain pending. Added lifecycle, bind conflict and anonymous silence
coverage. The suite declares 49 cases on Linux/Wine (48 elsewhere).
At `a3498af5`, KCS rejected the numeric literal in the snprintf format
of the lifecycle test. Use the existing host and port format convention.
All-target build and test execution remain pending.

### Private STUN eligibility checkpoint

Lookup, HTTP and public API lists, new rendezvous, polling and signaling
now use the same eligibility predicate. It requires explicit activation,
current authorization and matching mapping; pending work also requires an
eligible owner. Maintenance suspends invalid local activation without
resetting delivery state, extending TTL or freeing the reserved ID.
Successful cached poll and signaling responses are withheld when their
actor or referenced pending grants are no longer eligible. Exact retries
never repeat the underlying mutation. Cancellation remains independent.
Extended the inactive-grant case and changed the cross-confirmation case
to verify both legitimate grants using authenticated deregistration,
which does not depend on active mapping. The suite remains 48 cases.
At `65117320`, the user confirmed KCS and all 21 build targets passed.
Native test compilation failed because the added signaling call supplied
an extra argument. Corrected the connection parameter in that test; no
production changes or weakened assertions. At `42c65f3e`, the user confirmed KCS and all 21 builds passed. Native
execution reported 27 passes and 21 failures out of 48. The inactive
and cross-grant confirmation regressions passed. Positive activation
paths remain dependent on credential issuance and mapping. Wine was
not reached.

### Private STUN activation gate checkpoint

The index requires zero initial candidates and a confirmed grant. Heartbeat
and sealed punch_req no longer activate grants. Only sealed activate can
transition a grant after checking generation, expiry and matching Binding
evidence. Heartbeat renewal is independent of activation and cancellation
and deregistration remain available without a current mapping. A new
inactive-grant test exercises denial, visibility and cleanup. The credential
issuer and UDP evidence producer remain pending; the gate fails closed.
Existing positive rendezvous tests still use the old activation sequence
and cannot pass until the private STUN path and test fixtures are migrated.
User reported 48 native cases at `278d2f80`: 26 passed and 22 failed.
All codec tests, inactive-grant denial, HTTP/TLS framing and isolated store
cleanup passed. Existing activation-dependent paths failed; Wine was not
reached by the chained command. No per-target build logs were supplied.

### Private STUN codec checkpoint

Extended the existing 12-octet codec with operation IDs 10-12 and mandatory
CONTROL on requests for these operations. Response flags remain zero.
Updated all HTTP route tables to cover the expanded operation range.
Added exact request/response, missing control flag, truncation and trailing
byte regressions, and an exact zero-candidate registration intent case.
The existing registration codec is unchanged. Unknown operation tests now
reject 13 and 255. The index handlers and client command support remain
pending in their ordered stages; no STUN authorization is implemented yet.
The suite declares 47 cases on Linux and Wine (46 elsewhere); local KCS,
all-target build and test validation remain pending.

### Private STUN contract completion

Defined the reserved, inactive, active and suspended grant transitions,
publication lease start, independent pending phases, authenticated cancellation,
wire fields for operations 10-12, credential generation and format, endpoint
encoding, positive effort, TTL, traffic and replay bounds, and atomic
rotation and cleanup. The three Contract items are complete as design work.
No production behavior or test harness has changed in this checkpoint.
The first remaining task is the Protocol codec extension. Prior native
failures at 72047352 remain pending a rebuilt artifact run.

### Private STUN public API checkpoint

The public header now places UDP bind, advertised endpoint, positive PoW
and credential lifetime options exclusively on the index. Zero-initialized
options select the effective signaling host/port and positive STUN defaults.
Publisher and consumer options no longer expose a STUN endpoint. The open
contracts require both index listeners and role authorization/activation
before success. Existing status, ownership and callback contracts remain.
This is an API declaration change; the index and private role implementations
still follow the preceding behavior until their ordered tasks are completed.
The public API task and the implemented entropy regression at `29b9d271`
are checked as implemented. KCS passed on `72047352`. The user's native run reported 45 cases, 24
failures; Wine did not run because the native command failed. The test
harness was rebuilt against the changed public header while the existing
static archive and CLI were not rebuilt. This can produce mismatched
index option offsets and explains the shared index failure pattern.
Rebuild native and Windows x86_64 artifacts before repeating validation;
confirmation of the diagnosis remains pending.

### Private STUN contract revision

The accepted private STUN design supersedes the optional external STUN
path and immediate grant activation. PLAN.md and doc/protocol.md record the
new contract. Reopened tasks require implementation and validation in order;
prior evidence remains historical. The public libstun 1.0.1 header exposes
borrowed client/server transport, decode, integrity verification, credentials
and SHA256 mode. No dependency extension or production implementation is
included in this revision. The OS entropy fault test at 29b9d271 remains
pending native and Wine confirmation (45 tests expected); no validation is
claimed here. The implementation checkbox is now checked independently.

The checkpoints below are historical evidence. Earlier dependency acquisition
and socket workarounds are superseded by the manifest resolver and libnetl
1.2.0. Earlier test and distribution results apply to their recorded
revisions, not automatically to later source changes.

Baseline: [e411db57](https://gitlab.com/kaisarcode/redp2p/-/commit/e411db57c1a57234918bb2a40a8e617169e4778c)
removed the discarded source while retaining the build infrastructure and
rewrite requirements. The dependency and backup review was static.
The optional TLS correction was synchronized at `2b868d1`.

### Registration intent checkpoint

The public header declares separate index, publisher, consumer and client
lifecycle and channel operations. Version and status descriptions are the only
implemented calls; opening or using a network role is still pending. The
private registration codec rejects an
invalid ID, disallowed destination, forged candidate origin, duplicate
endpoint, length mismatch or excess candidates before admission. The CLI
supports help and manifest version only.

With the cloned Linux x86_64 dependencies, `make`, `kcs` and `make test`
passed (2 registration and destination cases). The baseline backup revision
is `d6171c1` and the structural reference is Kaiman `59e3d8b`.

| Dependency | Manifest | Local source reference |
| --- | --- | --- |
| b64 | 1.0.0 | 9defdabf0d9a0740218f413b9ff08a6965e5f6e5 |
| http | 1.0.0 | ac4725ce84646e4e794fcc262bd9dae22ac3552d |
| kv | 1.0.0 | f0c0546fbf530112e436faba6ed168ae2dfe5918 |
| netl | 1.1.0 | f3a935a3c47334effa50b0a6a0314218ec92035a |
| pact | 1.0.1 | 05338027d2ef1e2e801518f56a9b4b8249e3fac9 |
| pow | 1.0.0 | fd875caf3816fd34b68af93df530f2054d52c948 |
| rstrm | 1.0.0 | 296125462da25f2bd3bb957ccbe3bd67a157543a |
| stun | 1.0.0 | 405cabd0a8aa4f2752b1d0fed1a8495b5d549dcc |
| tls | 1.0.0 | 93f77d631fe184b29bdfd67220026d13d5f28c6b |

All nine dependencies are direct clones under `lib/kaisarcode/` with their Git
metadata preserved; the staging and source-copy mechanism was removed. Builds
only clone a missing dependency directory from `KCLIB_REMOTE` at
`KCLIB_BRANCH` (default `master`) and never fetch, pull, checkout or overwrite
an existing checkout. The full target matrix remains open.

### Dependency acquisition checkpoint

The local dependencies were populated from a `KCLIB_REMOTE` checkout using
`master`. libnetl was acquired at manifest version 1.1.0, revision
`f3a935a3c47334effa50b0a6a0314218ec92035a`, with directional TCP shutdown,
remote EOF notification, connection/queue bounds and peer lifecycle controls.
Its obsolete consumer-owned TCP adapter task was removed from the CLI plan.
A second `make` with the default remote succeeded without cloning or changing
any dependency. `make`, `make test` (2 tests, 0 failed) and `kcs .` passed.
No additional REDP2P functionality was implemented.

### Public API checkpoint

Reviewed [PLAN.md](PLAN.md), [TASKS.md](TASKS.md),
[protocol requirements](doc/protocol.md) and the native backup's public
header. `src/libredp2p.h` now declares the complete role API with one function
per operation: index open/list/close, publisher open/close, consumer
open/send/shutdown-write/close, client send/shutdown-write/close, plus free,
strerror and version. Options handle listener and public URL separation,
admission policy, STUN endpoint, bind address, TLS verification, queue bounds
and callbacks. The contract defines synchronous opening, borrowed callback
data, connect-time admission, TCP queue acceptance versus delivery, drain,
directional shutdown, remote EOF, close-from-callback behavior and explicit
statuses including cancellation and TLS verification failure.

Pact enrollment, STUN transactions, KCP streams and signaling internals remain
outside the public API. The registration codec and its two tests are unchanged;
no role, network or signaling implementation was added. `kc_redp2p_strerror`
covers the two added statuses. With this declaration, `make`, `make test`
(2 tests, 0 failed) and `kcs .` passed. Wire encoding, complete state machines,
retry and restart policy and role implementations remain open.

### Distribution checkpoint

Aligned the Makefile distribution block with Kaiman. `make dist` packages the
native target, `make dist linux/x86_64` packages one explicit target and
`make dist all` packages every built target. Archive names follow
`redp2p-<platform>-<architecture>.zip`; the manifest version is reported when
packaging and is not embedded in the Kaiman-style name. Generated `dist/`
output is ignored by Git.

`kcs .`, `make all`, `make test`, `make test wine` and `make dist all` passed.
All 21 target archives were inspected. Each contains one `redp2p/` root with
the CLI, `libredp2p.a`, the platform shared library and `libredp2p.h`.
Windows also includes `libredp2p.dll.a` and iOS includes the `redp2p.app`
bundle. No GUI, installer, updater or other repository was changed.

### Public API review checkpoint

Reworked `src/libredp2p.h` after review. `kc_redp2p_index_port` exposes the
effective listener port when zero requests an ephemeral port. `publisher_open`
succeeds only after registration and readiness to accept consumers, without
establishing a consumer channel. The contract now states handle ownership,
serialized calls on one handle, callback lifetimes and invalid handles after
close. `KC_REDP2P_ETOOBIG` separates a permanently oversized send from temporary
`KC_REDP2P_EBUSY` backpressure; `kc_redp2p_strerror` and the artifact test cover
the new status.

`test-wine` now runs under `set -e`, compiles to a temporary executable and
promotes it only after success, so failed compilation cannot execute a stale
test binary. No index networking, signaling or role implementation was added.

`kcs .`, `make all`, `make test`, `make test wine` and `make dist all` passed.
Tests: 3 run, 0 failed in both native and Wine runs. All 21 Kaiman-style
packages were regenerated.

### Protocol and lifecycle design checkpoint

Reviewed `PLAN.md`, `TASKS.md`, `doc/protocol.md` and the native backup. Added
a `Design decisions` section to `doc/protocol.md` before any implementation:

- Zero `listen_port` or `bind_port` no longer implies passing zero to
    `kc_netl_open`, which rejects it with `KC_NETL_EINVAL`. The design selects
    dynamic candidates with OS entropy and at most 16 public-API binding
    attempts; the selected port is recorded and exposed by
    `kc_redp2p_index_port` or the registration intent.
- Handle lifetime, close behavior, callback-driven termination and borrowed
    client lifetimes were defined here; the later codec checkpoint changed the
    contract to require application synchronization of calls and close.
- Publication, pending connection and connection/channel state machines are
    explicit, including recovery without ID takeover.
- Nine bounded HTTP operations were given a strict request bound and the
    unchanged registration intent codec. The stated ten-octet envelope was a
    counting error corrected to 12 octets in the codec checkpoint.
- Control credentials use one-use Pact invitation, join and confirm, then
    Pact-sealed control frames with publication ID, monotonic sequence, fresh
    nonce and a bounded 64-entry idempotent replay cache. No new cryptographic
    primitive or HMAC compatibility is claimed; HTTPS and independent Pact peer
    encryption remain separate.
- Lease renewal, bounded retries, idempotent signaling, cancellation, restart,
    expiry and resource cleanup are specified. Default limits preserve the
    backup's scale (120-second lease, 15-second heartbeat, 30-second pending
    TTL, 500-millisecond poll, four results, 32 per publisher and 4096 global).

No network role, signaling or state machine was implemented. `kcs .`,
`make all`, `make test`, `make test wine` and `make dist all` passed again.
Tests: 3 run, 0 failed in both native and Wine runs. All 21 packages were
regenerated with one `redp2p/` root and the expected artifacts.

### Protocol codec checkpoint

Resolved the design review findings in `PLAN.md`, `TASKS.md`,
`doc/protocol.md` and `src/libredp2p.h`:

- The envelope is 12 octets with exact offsets, nine operation identifiers and
    fifteen response status identifiers. Requests use status zero; responses
    use a nonzero status and no flags.
- `pow_effort` is the public libpow expected nonce-attempt count, not a
    difficulty-bit count; no conversion is performed.
- Admission, password and VIP policies apply to every registration.
    Credential-bearing operations require protected signaling; plain HTTP is
    limited to public reads. Pact invitation delivery is never treated as
    protected by itself.
- Local and remote Pact UIDs are explicit for control and peer relationships.
- Sealed control records bind operation, direction, publication, session, UIDs
    and sequence; responses are authenticated with the same context.
- The replay cache is bounded by 64 entries, 65536 total bytes and 4096 bytes
    per response.
- Both signaling participants are authorized; publication and connection IDs
    are not credentials.
- UDP local ports come from libstun's owned transport and
    `kc_stun_client_local()`; libnetl's requested port is never advertised.
- Handle lifetime requires application synchronization. Owned handles remain
    valid until explicitly closed.
- Dependency limitations are documented without modifying dependencies or
    weakening the security contract.

Implemented only `src/protocol.c` and `src/protocol.h`: envelope and field
codecs, operation/status validation, bounded fields, exact length checks and
integer overflow rejection. `src/registration.c` and its tests are unchanged.
No listener, signaling operation or peer connection was added.

`kcs .`, `make all`, `make test`, `make test wine` and `make dist all` passed.
Tests: 7 run, 0 failed in both native and Wine runs. All 21 Kaiman-style
packages were regenerated and inspected for one `redp2p/` root and the
expected artifacts.

### Index checkpoint

Implemented `src/listener.c`, `src/control.c` and `src/index.c` on top of the
existing bounded codec. The index supports one-request HTTP/HTTPS connections,
optional native TLS, explicit trusted termination, Pact invitation and bind
proof, Pact-sealed control records with authenticated status and nonce,
single-use proof of work, admission policy with VIP seats, atomic capacity
checks, expiring leases, lookup/list, heartbeat, punch, scoped signaling,
deregistration and bounded replay/idempotency state. The standalone `idx`
command uses only the public API and exposes all index policy options.

Named artifact tests now cover the exact codec, registration validation,
framing, spoofed forwarding headers, certificate verification and failure,
native HTTPS, terminated HTTPS, admission and replay, activation,
rendezvous isolation and cancellation, bounded challenge issuance, malformed
control input, lease expiry, atomic concurrent registration, the independent
CLI process and Pact store cleanup. Publisher/consumer runtimes, STUN mapping,
peer transports and `pub`/`con` commands remain explicitly open; no result
below claims them.

`kcs .`, `make all`, `make test` and `make test wine` passed with 16 named
cases, 0 failed in both native and Wine runs. `make test wasm` is not
applicable because this project publishes no WASM target. `make dist all`
regenerated 21 Kaiman-style ZIPs for inspection.

### Manifest dependency and runtime checkpoint

At `55869b0`, the user confirmed `make deps`, `kcs .`, `make all`,
`make test` and `make test wine` passed after migrating temporary local
origins to the canonical repository URLs. All 21 build targets succeeded;
24 named tests passed in both native and Wine runs. Distribution was not
rerun in this validation. The manifest now declares exact Git refs, URLs
and checkout paths; `make deps` synchronizes independent Git checkouts.
Direct UDP remains blocked on the planned libnetl extension.

### Direct UDP foundation checkpoint

The user published libnetl `v1.2.0` at
`1c07001bd91fb266f347fbee9f91765df6ed458c` after local validation.
REDP2P now requests that exact tag. The private direct transport uses
strict UDP bind, the actual local endpoint, bounded output and receive
queues, optional borrowed STUN, and runtime-owned dispatch.
Three tests exercise no-STUN multidestination sends, local STUN mapping
and refresh, and mapping timeout without closing the socket.
Candidate enumeration, authenticated session routing and runtime-owned
mapping schedules remain open.

The user supplied successful dependency synchronization, KCS, all 21 target
builds and 27 native tests with zero failures. The Wine compilation failure
was resolved by renaming the private module to `transport.c/.h`, avoiding
MinGW's `direct.h` header collision. The user confirmed completion of the
validation sequence at `d8eafc6`. No separate distribution run was requested
at this checkpoint. The exact manifest revisions, direct Git checkouts,
manifest-derived build paths and static/shared/CLI composition satisfy the
remaining baseline and build foundation tasks. The same-socket STUN
composition task is complete; candidate gathering, authenticated routing,
full mapping lifecycle and public runtime integration remain open.

### Sequence review

The eight functional stages in PLAN.md and this checklist now correspond.
Stages 2 and 3 are complete as private building blocks. Stage 4 is in
progress; its remaining work is candidate collection, scoped exchange,
bounded hole punching, provisional route selection, session dispatch and
mapping maintenance. Stage 5 authenticates the direct route before any
application delivery. Stage 6 integrates the public runtimes. Production
client HTTPS and HashWX rejection are already tested; pub/con CLI
integration is still pending. The existing index HTTP sealed-control policy
and response-loss verification remain open review items.

### Candidate collection checkpoint

Added the private candidate module and shared registration validation.
Candidates are numeric, deduplicated and limited to eight entries.
Wildcard binds enumerate active interfaces of the socket family; explicit
binds contribute only their actual eligible address. All host candidates
use the actual bound port. A valid STUN result reserves capacity and uses
its mapped port. Pending, failed or ineligible mappings are omitted.
Android API 21-23 uses an IPv4 interface-query fallback; later versions
use getifaddrs when available. IPv6 wildcard enumeration on the legacy
fallback is unavailable. Windows uses GetAdaptersAddresses and iphlpapi.
Two additional contract cases bring the suite to 29. Validation remains
pending; candidate collection is not marked complete until it passes.

At `e4d1017`, the user confirmed the validation sequence after enabling
Darwin interface flags. The candidate collection task is complete.

### Candidate signaling checkpoint

The candidate signal consists of a type octet followed by an exact
registration intent. Both participants exchange bounded snapshots through
the existing scoped index mailbox. The receiver validates the type,
publication ID, mode, exact length and candidate policy before replacing
its remote snapshot. Consumer wrappers preserve rendezvous deadlines.
Observed numeric UDP sources are kept in a separate bounded per-session
collection and cannot establish routes or enter the advertised snapshot.
The existing two-consumer rendezvous test now exercises candidate
exchange and malformed-mode rejection; one additional test covers
observation bounds, canonical deduplication and session isolation.
The suite declares 30 cases. The user confirmed the validation checkpoint
at `b044dce` and requested updating TASKS.md and HANDOVER.md.
No separate command output or per-target results were supplied for this
checkpoint. The candidate exchange and bounded observation building blocks
are complete. Runtime dispatch, hole punching, provisional route selection,
mapping maintenance and authenticated path establishment remain open.

Next: implement bounded UDP hole punching and per-session dispatch in
stage 4. Allocate pending sessions only from authorized signaling, drop
unknown IDs without allocating state, and keep observed source endpoints
provisional until authenticated checks in stage 5.

### Pending session and hole-punch checkpoint

Added `session.c/.h` with owner-created bounded pending sessions, a fixed
36-octet provisional probe, exact connection ID and direction checks,
round-robin dispatch and a 16-send budget per service call. At most 32
pending sessions share a transport; each uses at most eight advertised
targets compatible with the bound family. Probes are sent only to
advertised targets, with a 250 ms interval between sweeps and bounded
pending deadlines. Incoming probes never allocate state or trigger replies.
A provisional route prefers an observed advertised endpoint, otherwise
the first eligible observation. None of these observations authorizes data
or a trusted route before stage 5. The owner removes expired slots.

Two cases exercise malformed/unknown/expired probes, capacity, provisional
selection and concurrent real local UDP probing. The real socket test
requires an eligible non-loopback local IPv4 address. The suite declares
32 cases. The user confirmed all requested validation passed at `67561c5`.
No separate command output was supplied. The hole-punch and dispatch tasks
are complete.

### Mapping maintenance checkpoint

The owner can now call direct maintenance after polling the shared UDP
socket. Keepalive is scheduled every 15 seconds and refresh every 60
seconds after a completed binding. Failure withdraws the mapping and
retries after five seconds; a pending refresh preserves its last verified
endpoint. No-STUN remains supported. Candidate maintenance periodically
rebuilds host snapshots and reports actual changes for heartbeat and
scoped signaling. Remote updates and local invalidation clear provisional
session evidence without extending pending deadlines. Public role
integration and authenticated route recovery belong to stages 5 and 6.

Extended the session dispatch test and added a local controllable STUN
responder test for keepalive, changed mapping, timeout, withdrawal and
recovery without rebinding. The suite declares 33 cases. The user reported
KCS failures at `e101040`; the candidate DocBlock was corrected at
`19eeb8b`. The user confirmed the subsequent validation checkpoint and
requested continuing. No separate command output was supplied for that
successful run. All stage 4 private connectivity tasks are complete.

Next: stage 5, implicit peer Pact enrollment through authorized signaling,
connection binding, invitation expiry and cleanup. Authenticated route
establishment and public role integration remain pending.

### Secure enrollment dependency review

Stage 5 preflight verified the pinned libpact v1.0.1 public API and
implementation at `05338027d2ef1e2e801518f56a9b4b8249e3fac9`.
The public confirmation operation takes an opaque code and returns the
remote UID only after establishing the relationship and consuming the
pending invitation. It cannot require the expected remote UID before
mutation. A valid confirmation for another pending relationship in the
same store can therefore consume that invitation before REDP2P detects
the mismatch. The index confirmation path has the same open review issue.

Peer enrollment requires a Pact confirmation operation scoped to the
remote UID returned by invite. It must reject mismatches without consuming
either invitation or modifying either relationship, under the same lock
as confirmation. Parsing Pact's private encoding, revoking a different
relationship after confirmation, and changing the shared store per
connection are not acceptable composition contracts.

Dependency work requires separate authorization. No source, dependency
pin, release or stage 5 acceptance status changed. Once the scoped
operation is independently implemented, validated and released in
libpact, update the manifest and use it for both index and peer enrollment.

The user authorized independent libpact work and required preserving the
public API surface without adding operations. libpact slave commit
`55a7efce670b8a3a11e1364f1e73aa4dcae0fa98` changes the existing
confirmation signature to `kc_pact_confirm(trust, uid, confirmation)`.
It checks the expected remote UID under the store lock before mutation,
adapts the CLI and JavaScript projection, and adds a cross-invitation
isolation test. The change is not backward compatible. Local validation
and release authorization remain pending. The libpact manifest now declares
2.0.0 at `1c5b8d8` because the confirmation signature breaks the API and ABI.
Its CHANGELOG.md records the contract and build-output changes. REDP2P
stays pinned to v1.0.1 until a validated release is available.

The user published libpact v2.0.0 and authorized resuming REDP2P. The
tag resolves to `1c5b8d8fdd43d46ab4fc306825f9952160e50361`.
Updated the manifest pin and migrated index confirmation to the existing
UID-scoped API. The cross-grant regression attempts both swapped
confirmations and then completes and activates both original grants.
The suite declares 34 cases. The user confirmed the validation checkpoint
at `59579b1` and requested continuing. No separate output was supplied.
The scoped index confirmation regression is validated. Peer enrollment
has not started; no stage 5 task is checked yet.

### Peer enrollment ownership review

The pinned Pact join operation returns KC_PACT_OK and the same remote UID
for both a newly created relationship and a reused relationship. It can
therefore return an existing credential to a second pending connection.
A caller cannot distinguish ownership on success using public APIs.
Revoking an abandoned second enrollment could remove the first session's
credential, including a relationship owned by another process sharing the
store. A per-runtime UID table cannot guarantee store-wide ownership.

Require fresh-only join semantics under the existing Pact store lock:
an occupied relationship must return KC_PACT_CONFLICT without modifying
state or allocating outputs. A transport retry must retain and resend the
original confirmation, not create or join a second relationship. Preserve
the existing public function set and keep the library change independent.
Peer enrollment is blocked until the ownership contract is resolved.

Libpact slave implements fresh-only join at
`5f39d46a3717550cc905586a2d9c5c1983ad637d`. The user requested keeping
patch releases in the 2.x series; version 2.0.1 is set at `642480d`.
Existing
relationships are rejected without mutation or allocated outputs.
The public function signatures are unchanged. Updated enrollment
regression tests and CHANGELOG.md. Local validation and release are
pending; REDP2P remains pinned to v2.0.0.

### Version correction

The user requested restoring libpact to the 1.x series. The former
v2.0.0 tag and release no longer exist; the latest remaining tag is
v1.0.1. Libpact consolidates scoped confirmation and fresh-only join
into version 1.1.0 at `cdf0500bf5cbaa9bb118a148a9259794c38a7f95`.
The changelog no longer contains 2.x entries. The new version awaits
independent local validation and publication. REDP2P temporarily pins
the exact previously validated commit `1c5b8d8fdd43d46ab4fc306825f9952160e50361`
instead of the removed tag, without changing the dependency source.
Update to v1.1.0 after release validation. REDP2P owns invitation TTL
and cleanup. No stage 5 acceptance item has changed.

The user published libpact v1.1.0 and master. Both resolve to
`cdf0500bf5cbaa9bb118a148a9259794c38a7f95`. Updated the REDP2P
manifest from the temporary exact commit to v1.1.0. The dependency
ownership blocker is resolved at the release level. No separate
libpact test output was supplied for this release. The consumer
integration gate remains pending (34 declared cases); no stage 5
acceptance item has changed.

### KCLIB patch release synchronization

The user completed the KCLIB changelog and patch release batch and
requested updating REDP2P to the latest published dependency tags.
Eight pins advance; libpact remains at v1.1.0.

- libb64: v1.0.0 to v1.0.1 (`2d21e51`).
- libhttp: v1.0.0 to v1.0.1 (`720ff24`).
- libkv: v1.0.0 to v1.0.1 (`af85a47`).
- libnetl: v1.2.0 to v1.2.1 (`5371014`).
- libpow: v1.0.0 to v1.0.1 (`3e1b8ca`).
- librstrm: v1.0.0 to v1.0.1 (`1ac298e`).
- libstun: v1.0.0 to v1.0.1 (`d4261ef`).
- libtls: v1.0.0 to v1.0.1 (`8f5509f`).

The manifest, plan dependency baseline and handover reflect the exact
published tags. No REDP2P implementation or acceptance item changed.
Consumer integration validation remains pending (34 declared cases).

### Private peer enrollment

Implemented a private enrollment state machine after candidate exchange.
Publisher invite, consumer join and scoped confirmation, and publisher
ack use the existing authorized index mailbox. Records carry the exact
publication and connection context; confirmation and ack contain
Pact-sealed domain-separated proofs of context, direction and both UIDs.
The state retains one invite or confirmation for a busy mailbox retry,
uses the original monotonic pending deadline capped at 30 seconds,
and revokes only its own credential on failure, expiry or close.
No public API or dependency contract changes. The owner must preserve
one enrollment per pending connection, serialize grant access, retire
the index slot separately and retry failed local revocation.

Added three artifact cases for concurrent peer credentials, cross-session
confirmation with unauthorized mailbox use, and expiry before confirmation.
The suite declares 37 cases. The prior dependency-only checkpoint has no
separate test evidence. Local KCS, build and test validation of this
increment remain pending. Direct route authentication, peer record framing,
replay and public runtime composition remain open.

### Private authenticated peer records

Added record.c/.h with a distinct UDP dispatch header, sealed publication,
connection, direction and both Pact UIDs, protected record type, sequence
and exact body length. Payload and path challenge/response/close records
use the same authentication boundary. Bound plaintext payloads to 65000
bytes and require an exact encrypted entity within the UDP maximum.
A 64-record sliding replay window accepts unseen reordered records and
rejects duplicates, too-old sequences, zero and counter exhaustion.
Encryption failure does not advance the outbound counter. Pact supplies
fresh ephemeral entropy for sealing; an error produces no output.

Replay state is owned by the enrollment and never reset during the
relationship. Copy the publication, role and trust reference at opening;
release the borrowed index grant on readiness. Established peer
credentials and records survive retiring the index rendezvous. The owner
still controls admission, path verification and eventual revocation.

Added a real enrolled-session regression covering index retirement,
tampering, truncated packets, wrong direction, cross-session substitution,
out-of-order delivery, duplicate and old sequences, protected controls,
empty payload, size bounds and sequence exhaustion. The suite declares 38
cases. The preceding 37-case checkpoint has not been explicitly validated
by the user; all new acceptance items remain open until local validation.
Source-bound authenticated route checks and their entropy policy follow.

### Authenticated direct route checks

The user confirmed the preceding enrollment and record checkpoint at
`84b70cf` and requested continuing. The 38-case checkpoint is accepted
on user confirmation; no separate output was supplied.

Added route.c/.h as a private per-peer path verifier over a borrowed
UDP transport and the already enrolled credential. Queue a fresh
128-bit OS-random challenge for an explicit candidate. Limit outstanding
checks to sixteen, retain one live challenge per endpoint, and expire
each after one second or the original enrollment deadline, whichever
comes first. A response establishes a route only when its protected
token and canonical numeric source match that live check. A challenge
alone never selects a route. Reject payload and close until the selected
endpoint is verified, and reject records from other endpoints afterward.
Discard replay mutations when source or path semantics reject a record.
No weak entropy fallback; no public API changes.

Added an artifact case with two actual UDP sockets and enrolled peers,
pre-route payload rejection, wrong-source response, expiry, fresh
challenge, mutual verification and wrong-source/replayed payload.
The suite declares 39 cases. KCS, build and tests remain pending for
this increment. The next increment composes the verifier with pending
session dispatch and candidate scheduling; public role admission and
runtime integration remain open.

### Secure session dispatch

The user confirmed validation of the 39-case checkpoint at `c58cbae`
and requested continuing. No separate test output was supplied.

Composed the existing pending session table with ready enrollment and
the route verifier. Attaching a credential requires the exact authorized
connection, publication and role, and preserves the earlier deadline.
The shared UDP service dispatches protected records only to matching
enrolled slots. Candidate scheduling sweeps a bounded deduplicated union
of compatible advertised and provisional observed endpoints. A valid
challenge can supply additional provisional source evidence. The selected
authenticated route is distinct from provisional observations and survives
the pending deadline. Candidate updates and local invalidation clear
pending challenge state without replacing a selected route or resetting
replay state. Per-peer sealing/entropy failures are retained in the slot
without stopping unrelated sessions. The owner retains credential lifetime
and controls application admission; removal never revokes borrowed state.

Added one artifact case with two independently enrolled consumers and a
shared publisher UDP socket. It exercises wrong enrollment binding,
pre-route payload rejection, automatic mutual path verification,
cross-session substitution, wrong-source payload, post-deadline traffic,
and independent session removal. The suite declares 40 cases. Local KCS,
build and test validation remain pending. OS entropy failure injection,
full rendezvous orchestration, application admission and public runtime
integration remain open.

### CLI help format

The user requested matching the established KCLIB and Kaiman help format.
The global and index help now use aligned Usage, Commands and Options
sections where applicable, with one descriptive row per option. Existing
command syntax and argument handling remain unchanged. Extended the CLI
case to exercise short and long help/version aliases. The 40-case suite
and the prior secure-dispatch checkpoint remain pending local validation.

### Private connection lifecycle

Composed connection.c/.h with the existing rendezvous, publication,
candidate, enrollment and session contracts. A consumer discovers and
reserves its slot; a publisher reserves a polled ID before consuming its
mailbox. Candidate exchange precedes enrollment. Each service step
performs at most one signaling exchange, with a 50 ms pacing interval.
All pending phases share the original local deadline; the publisher
deadline begins at poll receipt, and the index retains its own earlier
authoritative pending expiry. No invitation renewal or TTL setting.
Once enrolled, the connection waits for a verified route before send.
The consumer retires its index relationship after route establishment;
the publisher keeps its shared publication grant. Local revocation
failures retain ownership for retry. Remote cancellation errors are
retained separately from local credential cleanup.

Added an artifact case with verified TLS, real candidate snapshots,
independent credential stores and actual UDP sockets. It exercises
implicit mode selection, duplicate reservation rejection, pre-route
send rejection, complete enrollment, route establishment, consumer
index retirement, protected transfer and independent cleanup. The
suite declares 41 cases. The preceding secure-dispatch and help
checkpoint has no explicit test confirmation. KCS, build and tests
remain pending. Mid-enrollment candidate refresh, entropy failure
injection, failure/admission coverage and public runtimes remain open.

Local validation stopped at KCS: src/test.c:2437 classified the literal
numeric IPv4 format string as a numbered message. Use the established
host/port formatting pattern from the other CLI and TLS fixtures.
Build and tests were not reached; validation remains pending.

### Connection failure and application admission

The user confirmed the 41-case connection checkpoint after the KCS
formatting correction at `3f5f73c` and requested continuing. No separate
test output was supplied.

Added a private readiness query for the owning runtime. The controller
continues to expose authenticated records without imposing application
identity or admission policy. The full connection regression now
exchanges an application-owned proof before the publisher sends its
response payload.

A local candidate change before posting replaces the snapshot and
invalidates provisional checks. After posting, a changed snapshot
cancels the pending attempt and releases its owned state rather than
mixing candidate and enrollment mailbox records. The owner may create
a fresh rendezvous with a new connection ID; the old deadline is never
extended. Established routes are unchanged by local snapshot updates.

Added controller regressions for expiry and candidate cancellation
after enrollment credentials have been allocated. Check removal of the
session, revocation of the publisher peer credential, consumer cleanup,
and continued publication availability. The suite declares 43 cases.
KCS, build and tests remain pending for this increment. OS entropy
failure injection and public-runtime admission/callback ordering
remain outstanding.

The user reported successful KCS and all 21 builds at `780576c`.
Native tests passed 41 of 43; the expiry and obsolete candidate
cancellation cases failed. Wine tests were not reached. Both cases
expected a successful second remote cancellation after the publisher
had already retired the consumer's index grant. The index rejects a
command for a removed grant with EAUTH; rendezvous close still revokes
its local credential and clears the state. Preserve this diagnostic.
The corrected fixture checks NOT_FOUND from the publisher's subsequent
cancel, EAUTH from consumer close, and removal of both consumer-side
credentials as well as the publisher peer credential. Validation of
the corrected fixture is pending.

### HTTPS-only authenticated index control

The user requested continuing after the corrected 43-case checkpoint at
`9215191`; no separate final test output was supplied. KCS and all 21
builds were confirmed by the earlier output at `780576c`.

The user explicitly approved requiring protected signaling for every
Pact-sealed control request, not only enrollment. The dispatcher now
rejects unprotected control before entering authentication and the
replay cache. Unsealed public challenge, lookup and list remain usable
over HTTP. Native TLS and trusted HTTPS termination retain the same
control behavior; client HTTPS and Pact binding remain unchanged.

Updated PLAN.md and doc/protocol.md to state the accepted contract.
The admission fixture now sends the exact same valid heartbeat and
deregistration frames over bare HTTP before and after successful
protected execution, requiring EAUTH and an empty response. It verifies
protected retries through the actual HTTPS terminator and preserves
the native HTTPS and untrusted-forwarding regressions. The suite still
declares 43 cases. The HTTP policy task remains unchecked until local
validation succeeds. No public API or dependency changes.

### Production client response loss

Added a TLS-terminating test proxy forwarding to the actual index.
For selected requests it first obtains the real backend response and
then withholds delivery beyond the production client's transport
timeout. Compare repeated operation, correlation, complete request
payload and cached response bytes. Verify successful confirmation,
heartbeat, destructive pending poll, destructive signaling read and
deregistration after one lost response. Verify the poll and mailbox
cannot be consumed twice. Lose both heartbeat responses and require
transport failure after exactly two attempts. Lose the initial
registration invitation and require no automatic retry, no local
grant, no active publication and a reserved ID until pending expiry.

The test does not change production transport or dependency code.
It uses actual verified HTTPS, a trusted HTTP backend, real Pact
state and the production index client. The suite declares 44 cases.
The approved HTTPS-only control correction and response-loss test
remain pending local validation. The two acceptance tasks remain
unchecked until the tests pass. Cache aging beyond its bounded retry
window is a separate lifecycle review.

The user explicitly confirmed validation of the 44-case checkpoint at
`61dc09b`. Both Stage 1 acceptance items are complete. No separate
command output was supplied. Cache aging beyond the bounded retry window
remains a separate lifecycle review.

### OS entropy failure

Resumed Stage 5 at its first unchecked task, as requested by the user.
Added artifact-level fault injection through the test executable linker
only. The Linux wrapper fails the actual /dev/urandom open or supplies
an empty stream to exercise the actual short-read check. The Windows
wrapper returns a failed BCryptGenRandom status for the armed test
thread, including calls through the imported function pointer.
Normal calls delegate to the real operating system. No production
source, compile flags, fallback generator, configuration or API
changes are introduced.

The regression uses enrolled peers and actual UDP sockets. It requires
ENET, no challenge slot, no emitted datagram, no sequence consumption
and no selected route after each injected failure. A failed session
retains ENET and rejects send; removal leaves the shared socket usable,
and a normal probe then produces a valid protected challenge. The test
is enabled for Linux and the existing Windows/Wine artifact runner.
Other native runners do not use GNU link wrapping and retain 44 cases.

The suite declares 45 cases for the requested native and Wine matrix.
The entropy acceptance item remains unchecked until local validation.
The next unchecked Stage 5 item is exposure of established channels
without application-specific trust policy.
