# Connectivity

REDP2P establishes a direct UDP route between the publisher and consumer.
TCP service traffic uses the reliable stream composition on that route.
The index provides private authenticated STUN to verify observed endpoints.
A reachable HTTPS endpoint alone is insufficient.

NAT and firewall behavior determines whether a usable path exists.
REDP2P gathers host and authenticated server-reflexive candidates,
then verifies a route cryptographically. It has no relay fallback.
See [deployment](../deployment.md) for the network requirements and
[protocol](protocol.md) for the internal record encodings.

## Bound endpoints

libnetl provides strict UDP bind and an actual local endpoint query.
The TCP index records its effective listener port for the UDP bind default.

For publisher and consumer roles, libnetl owns one UDP socket configured
with `KC_NETL_UDP_BIND`. A zero port requests an OS-assigned port;
`kc_netl_local()` returns the actual address and port. A failed bind is
terminal. The requested port and a remote peer's port are never used as
proof of a bound local endpoint.

STUN is provided exclusively by the index. libstun uses a borrowed transport
that sends on this same socket. The owning runtime dispatches authenticated,
correlated responses and drives polling and refresh. A failed mapping does
not close the local socket, but initial activation requires a valid
mapping. Each UDP socket bounds its incoming queue to 256 datagrams
and 1 MiB of storage, and its outgoing queue to 1 MiB. Non-STUN
datagrams are untrusted runtime input, not application messages.

Host candidates use eligible numeric local addresses and the actual
bound port. Wildcard addresses are not advertised; server-reflexive
candidates require a successful Binding transaction. A TCP index source
address and a declared UDP port are not proof of UDP reachability.
Session authentication and direct candidate checks precede delivery.
Peer UDP is silent before enrollment, apart from independent private
STUN transactions with the index.

Host advertisements contain only private or shared local-network addresses
and use the declared socket port. Public advertisements require the exact
index-observed reflexive mapping. Before probing a local destination, the
receiver checks its current active interface prefixes and selected on-link
route, rejecting gateway routes and IPv4 subnet network/broadcast edges.
The same policy applies to observed sources and challenge responses.
Only authenticated challenges introduce observations; these may use
another port on the index-verified public IP. The sender checks
eligibility again at each pre-verification transmission. A failed local
route lookup denies the private destination rather than relaxing policy.
LAN selection requires no REDP2P configuration. Linux and Android use
kernel route queries, Windows uses the IP Helper route API, and macOS
uses routing sockets. Apple mobile SDKs use the public
SystemConfiguration direct-route flag together with a UDP source
selection check on the matching interface. The temporary socket sends
no UDP payload. Both the selected source and its direct route must
agree with the current interface snapshot; an ambiguous source or an
unavailable route is rejected. The application remains subject to the
operating system's local network permission policy. As with other
platforms, these checks describe the current route and do not guarantee
that the network will remain unchanged after the check.

Before route verification, the peer runtime applies cumulative attempt
limits and shared packet and byte budgets to Pact-protected challenges
and responses. Source and identity rotation do
not reset the destination IP or process limits. See [security](security.md)
for the concrete limits and their scope.

## Private STUN authorization and activation

The index binds a separate UDP listener through libnetl and passes a borrowed
transport to kc_stun_server. The authenticated control response advertises
its public UDP endpoint, independently of HTTP/TLS termination. For direct
deployments the public index host and numeric TCP/UDP port may coincide;
the index can configure a different UDP bind and advertised endpoint.
Clients never configure an external STUN server or manual credentials.
The public index options and readiness contract are defined in
[libredp2p.h](../../src/libredp2p.h); zero UDP bind port selects the effective TCP port, not
an independently assigned port. A NULL advertised host uses the public
index URL host and zero advertised port uses the actual UDP port. The
index must open both listeners or fail and release partial state.
The index-owned UDP listener and borrowed responder are implemented;
no separate process or manual STUN startup is needed. UDP input is
bounded and authenticated before responder dispatch; credentials are
issued through sealed grant-bound HashWX challenge and authorize handlers.
The sealed authorization reply includes the advertised host and port. Closing the index joins both transport workers before freeing
responder and registry state.

1. Register with zero candidates, resume retained publisher ownership
    or request rendezvous. Reserve bounded inactive state and complete
    Pact authentication through protected HTTPS.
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

## Private STUN bounds and timing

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

## STUN control retries and cleanup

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
as applicable. Durable publisher ownership and confirmed peer trust
remain separate from those transient grants.

The envelope codec and HTTP route tables include operations 10-12 and
reject unsealed requests for them. The index activation gate validates
current credential generation and mapping evidence; registration reserves
zero-candidate inactive state, and heartbeat and sealed punch_req cannot
activate it. Authenticated cancellation remains available while inactive.
Lookup, list, polling, rendezvous and signaling require a current eligible
grant; pending work additionally requires an eligible publisher. Maintenance
clears activation on invalid mapping without resetting pending delivery or
extending any deadline. Successful cached work responses are withheld if
any referenced grant is no longer eligible. Credential issuance,
UDP admission, replay and rate limits, and Binding evidence are enforced
by the index. The shared client and publication/rendezvous components
use these operations for explicit activation.

## Authenticated path scheduling

The owner drives a bounded pending table (at most 32 slots) on its
borrowed UDP transport. Candidate exchange reserves a silent slot.
No peer datagram is sent or accepted until the Pact enrollment is ready
and attached to that slot. The private STUN mapping runs independently.

Both peers cycle through eligible advertised and authenticated observed
destinations with 250 ms between completed sweeps. A newly authenticated
source can wake the next pending check earlier. A service call attempts
at most 16 checks and advances each eligible session at most once,
round-robin. Allocation pressure delays retry by 25 ms. The owner removes
expired slots. Unknown, malformed or unenrolled records cannot create a
session, add a destination or trigger a reply.

A successfully authenticated and answered challenge may introduce an
eligible source endpoint for another protected check. This permits a
different NAT source port to be discovered without a separate probe.
Only a matching protected response proves return reachability.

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
can invalidate all provisional routes on the same transport. Established routes are not automatically migrated.

## Authenticated direct path

The route verifier borrows a ready peer credential and the same bound
UDP socket used for private STUN. Its owner selects an advertised
or authenticated observed candidate and queues a protected challenge with a fresh
16-byte token from the operating system. Keep at most sixteen outstanding
checks, one per canonical destination. Each expires after one second or
the original pending deadline, whichever is sooner. Failure to obtain
entropy aborts the operation without sending a token.

A protected challenge is answered at its observed source, but does not
select that source as the route. Only a protected response matching a
live challenge and its exact numeric address and port selects the path.
Reject payload and close before verification, and reject records from
other sources once a path is selected. Source eligibility and exhausted
probe budgets are checked before opening the record. A record that
authenticates is never made fresh again by rolling back replay state.
An established route remains
independent of the pending deadline but requires current consent; route
teardown does not reset peer sequence state. The runtime owns candidate scheduling, dispatch,
credential revocation and application-level admission.

## Continuous route consent

Initial exact-source challenge verification grants consent for 15000 ms.
Each owner independently sends a fresh protected challenge to the selected
endpoint after 5000 ms. Only a matching response from that exact endpoint
before the 1000 ms challenge deadline and current consent deadline renews
consent. One renewal challenge may be outstanding; loss permits another
challenge when it expires. Temporary queue pressure delays retry by
250 ms. Incoming application records and incoming challenges do not
renew consent. No index or STUN transaction is required. The owner
includes time spent in earlier receive callbacks when checking expiry.

Expiry is terminal for that channel. No automatic migration or revival
is attempted. Both directions must independently maintain consent.
Pending-path updates do not affect established routes.

Pending challenges and responses also carry immutable output deadlines:
the earlier of the one-second check lifetime and the pending attempt's
expiry. libnetl rejects expired admissions and discards expired queued
control before transmission. Quota charges are not refunded.

Every established payload, reliable-stream segment, retransmission and
close is submitted with an immutable deadline equal to the current
consent expiry. Protected renewal control has the earlier of its own
challenge deadline and consent expiry. libnetl discards expired UDP
output before socket transmission, even after queue pressure or worker
delay. Renewal never extends the deadline of an already queued datagram;
TCP may retransmit with fresh consent, and UDP may lose the datagram.
Packets already submitted to the OS are outside the library queue.

## Secure session dispatch

A ready enrollment attaches only to its existing authorized slot with
matching connection, publication and local role. The earlier pending
deadline prevails. Before attachment, the session table remains silent;
afterward it schedules authenticated checks across the bounded
deduplicated union of advertised and authenticated observed destinations.
Only a successfully answered pending challenge can add source evidence.
The UDP receive dispatcher locates protected records by the clear
connection identifier without creating state. Only the corresponding
credential and verified source can deliver a payload or close callback.

The owner may query a selected authenticated endpoint and send through
it while consent is current. An established path survives the initial
pending deadline; it is not replaced by an unverified candidate snapshot. Invalidation of a
pending path clears challenges and observations without resetting replay.
Established routes are not migrated by pending-path updates. Per-session
terminal protection errors do not terminate unrelated sessions. The
table borrows enrollment state, and removal releases the route without
revoking the relationship or closing the shared socket. The runtime must
serialize access and keep application admission separate from path proof.

## Connection establishment controller

The private connection controller composes the existing index and UDP
components without owning the shared transport. The consumer discovers
the publisher, creates an inactive pending rendezvous, obtains private STUN authorization,
maps and activates it, and reserves a session slot. A WebSocket notice
prompts the publisher to fetch pending IDs through authenticated
control. The publisher reserves an ID before consuming its mailbox.
The consumer posts its candidate
snapshot, the publisher consumes it and posts its own, and both progress
to the enrollment exchange. The publisher's invitation can only occupy
the mailbox once the candidate record has been consumed.

The owner supplies the publisher's original local deadline when it
fetches the pending work, capped by the connection timeout and 30 seconds. The index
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

The controller captures the initial local candidate snapshot. The owning runtime coordinates candidate changes without mixing
mailbox phases. The owner
also controls receive admission, transport framing and callback lifetime.

A changed local snapshot may replace the controller's initial snapshot
until it is posted. After posting, cancel the obsolete pending attempt
and revoke owned credentials instead of mixing candidate records with
enrollment messages. A replacement attempt requires a new rendezvous
and connection identifier. Established routes are not migrated by this
operation. The runtime gates application callbacks on readiness; application-level
admission remains separate from path proof.

[Architecture](architecture.md) | [Security](security.md)
