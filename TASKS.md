# Tasks

## Persistent identities and contract management

- [x] Implement secure role-scoped metadata persistence using libpact
    v1.3.0. Compose typed records, bounded restore, role isolation and
    prepared/ready/revoking reconciliation over the validated Pact storage
    and inspection API. Cover portable restore, malformed records,
    interrupted enrollment and revocation, and unrelated relationship
    preservation. Pact's validated native/Wine suite covers storage
    concurrency, failed writes and unsafe paths. REDP2P integration
    suite validated by the user at `a96a95c4` (native and Wine).
    The Base36 and case-insensitive identifier changes at `78d0763d`
    were subsequently validated by the user.
- [x] Separate persistent index ownership and VIP reservations from active
    publication leases. Implement index-assigned ordinary IDs, atomic
    admission, durable confirmed enrollment, replay-safe resume and
    separate capacity. Test rejection of arbitrary names, collisions,
    entropy failure, VIP credentials, lost responses, concurrent owners,
    offline expiry and index restart. Implement configurable ordinary
    identity retention (180 days by default, explicit disable), durable
    lease activity, startup and periodic expiration, safe reclamation
    after revocation, and indefinite VIP retention. Test expiration
    boundaries, renewal, restart, disabled policy, clock rollback,
    failed revocation and rejection of expired ownership.
    The private ownership registry and versioned activity metadata are
    implemented with real Pact storage tests and locally validated by
    the user at `06316975` (KCS, build, native and Wine). Index admission,
    lease integration, exclusive runtime ownership and authenticated
    resume were validated by the user at `ab74bda7`. Unclaimed VIP
    definitions persist separately from Pact ownership, with bounded
    restore, credential conflict rejection and atomic replacement.
    The user accepted the reservation increment at `3eb8acb6`.
- [x] Implement persistent publisher contracts, explicit resume by
    address and immutable address queries for publisher and bridge
    handles. Test multiple identities, close, restart, lost lease,
    mapping changes, stale credentials and remote revocation.
    Publisher ownership persists on close, ambiguous confirmation remains
    recoverable, automatic recovery is resume-only, and publisher and
    bridge handles expose immutable canonical addresses. At `11176f33`,
    KCS and all target builds passed; native tests 67 and 68 failed.
    Hostname normalization fixes the uppercase fixture trust mismatch.
    The default-role UDP failure needs the precise opening status.
    The user directed continuation after `2e920f92`. Both cases passed
    in the final native suite; Wine validation also passed.
- [x] Persist consumer and publisher peer relationships independently of
    rendezvous and channels. Implement authenticated peer resume with
    fresh channel context. Test TCP and UDP, restart on either endpoint,
    concurrent peers, unilateral revocation, replay and trust mismatch.
    The enrollment and record domains bind a fresh publisher challenge
    and rendezvous ID. A consumer-store lock serializes first-use
    selection; completed and uncertain confirmed relationships survive
    channel closure. Native and Wine artifact validation passed.
- [x] Implement independent local index instances keyed by canonical
    listening endpoint. Isolate Pact stores, ownership, VIP reservations,
    runtime locks and administration channels. Discover running local
    indexes without reporting stopped or stale registrations. Implement
    endpoint-qualified index list and delete and local publisher and
    consumer list and delete, including offline management, local
    authorization, deterministic snapshots and coordinated deletion of
    active resources. Test concurrent indexes, restart isolation, equal
    publication IDs across indexes, offline and online listings,
    revocation, VIP reservation retention, role isolation, unknown
    endpoints and IDs, and cross-process concurrency.
    libpact v1.4.0 is published and pinned for explicit path initialization.
    Instance-specific Pact stores, live-owner discovery, private local
    request dispatch, offline administration, deterministic C snapshots
    and address-specific runtime retirement are implemented. Tests cover
    simultaneous indexes, restart isolation, equal VIP IDs, offline
    deletion, cross-process operations, stale registrations and unsafe
    administrative records. Native and Wine validation passed.
- [x] Implement local close by index endpoint and publisher/consumer
    address, preserving persistent state. Implement full index instance
    deletion, distinct from deletion of a publisher ID within an index.
    Coordinate shutdown, startup, deletion and concurrent administration
    using stable private locks and recoverable deletion intent. Test
    online and offline close/delete, restart with preserved contracts,
    complete index removal, fresh initialization and isolation.
    Public C close-local operations preserve retained trust. Full index
    deletion serializes through an endpoint gate outside the removable
    directory and persists deletion intent before shutdown. Recovery
    completes interrupted removal before fresh startup. The index worker
    retires its resources while retaining the caller-owned handle.
    Added cross-process lifecycle and interrupted deletion cases.
    At `45804044`, the user validated KCS, all 21 builds and all 86
    native tests. Wine reported 85 failed cases, including pure
    serialization tests affected by common fixture cleanup. Windows
    coordination files now use explicit private creation descriptors.
    Subsequent Wine validation passed 85 of 86 tests; only the
    nonprivate-record security case failed. Its Windows fixture now
    applies an explicit Everyone read ACE through the same kernel
    security API as production and restores the original descriptor.
    The native security case passed and the user confirmed Wine passed.
- [x] Integrate nonblocking CLI startup and readiness output, all list,
    close and delete forms, C ownership and errors, and the JavaScript
    host projection. Detach only CLI owners after a bounded successful
    startup handshake on POSIX and Windows. Verify startup errors,
    terminal-independent lifetime, resource cleanup, all three roles,
    short and long management options, exact address reuse, malformed
    syntax, public and VIP publication and independent endpoint traffic.
    CLI uses a bounded readiness and acknowledgement exchange, a new
    POSIX session or detached Windows process, and public C management.
    The native bridge status query supports owner shutdown without
    exposing runtime internals. JavaScript exposes immutable publisher
    addresses and handle-independent management namespaces. Real CLI
    traffic tests exercise detached starts, address reuse and management;
    JavaScript tests cover ordinary and VIP identities and lifecycle.
    KCS, all cross-builds, native, Wine and both JavaScript suites passed.
- [x] Reconcile README, CLI, C API, JavaScript, examples, deployment,
    architecture, protocol, lifecycle, security and troubleshooting with
    the implemented contract. Verify examples against real artifacts.
    Public guides and advanced references now describe persistent
    identities, detached CLI owners, local administration and fresh
    authenticated resume. Examples were compared with public headers,
    CLI dispatch, the JavaScript module and existing native artifact
    tests (including the reported Wine CLI and lifecycle passes).
    The final artifact matrix passed as recorded below.
- [x] Run KCS and the complete cross-build, native, Wine, JavaScript,
    Wine JavaScript and distribution validation matrix. Record the
    tested revision and actual results.
    User-validated matrix completed at `34c38baf` using the same
    production source and dependency pins as `7494b2d5`.
    KCS: passed at `34c38baf`. Cross-build: 21 of 21 at `7494b2d5`.
    Native: 86 of 86 at `142a7586`. Wine: passed, confirmed by the
    user after `52a29d43`. Native and Wine JavaScript: 5 of 5 each
    at `34c38baf`. Distribution: 21 of 21 ZIP archives at `34c38baf`,
    all version 0.1.0. Subsequent changes after the cross-build affect
    only test fixtures, test recipes and documentation.
