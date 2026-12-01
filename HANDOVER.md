# REDP2P handover

Checkpoint: 2026-12-01. The approved private index STUN design reopens
Contract, Protocol codec and affected stages 1-4. The public API declaration
is revised and its implementation item checked. Local validation is recorded
separately in TASKS.md. Earlier direct connectivity and secure-session
evidence remains historical. Contract and Protocol codec are complete.
Index STUN issuance, UDP replay/rates, Binding evidence and revocation
are implemented. Shared client sealed STUN exchanges are implemented.
Bound-socket activation is integrated into publication and rendezvous.
Positive index and runtime test fixtures are migrated to the private
STUN path. The user confirmed the 56-case local validation checkpoint.
Stages 1-3 are complete. Authenticated mapping poll, keepalive, renewal
and refresh are implemented. Private mapping refresh and timeout coverage
is complete and the 57-case suite is user-validated. Host and authenticated
server-reflexive candidate collection and activation evidence are complete.
Scoped candidate exchange and provisional observations are complete.
Runtime-owned mapping maintenance and path failure handling are complete.
The user validated the 58-case maintenance suite. Stage 4 implementation
and coverage are complete and the updated private index integration tests
are user-validated at `8e26dd39`. Stage 5 rendezvous, peer enrollment and
authenticated route revalidation is complete. Existing private channel
exposure satisfies the application-independent trust contract. Stage 5
security and isolation coverage is complete using the validated suite.
Application-owned admission before sensitive data transmission is verified.
Stage 5 is complete. Stage 6 reliable stream composition is implemented;
the user validated the 59-case stream checkpoint. Directional libnetl
composition is exercised through the real TCP integration case. Local
validation of the updated suite is pending. The user clarified that local
endpoint bridging belongs to the library, with a thin CLI wrapper.
Stage 6 now owns the public bridge contract, publisher and consumer endpoint
composition and direct library tests. UDP datagram semantics are complete;
the 59-case suite was user-confirmed at `ba524a35`. A public runtime
and bridge implementation is now present. Stage 6 implementation and
coverage are complete with 63 named tests; local build and validation are
pending. At `df68aaa0`, KCS and all 21 build targets passed; 62 of 63
native tests passed. The public TCP directional EOF test failed and Wine
was not reached. Added a bounded final stream drain after both EOFs and
local shutdown acknowledgment, with phase diagnostics in the test.
The user rejected the provisional final drain timer. REDP2P is blocked
on independent librstrm close semantics. Validate its slave checkpoint
[c3f5e19e](https://gitlab.com/kaisarcode/librstrm.c/-/commit/c3f5e19ed0bdb0880169e4a8a6072574fe303b33),
then release and update the pin only with authorization. Replace the
provisional timer with the public completion state and account for local
transport queues; a deadline is failure, not graceful completion.
Do not start Stage 7 until the REDP2P test matrix passes.

## Repository and scope

- Repository: [redp2p](https://gitlab.com/kaisarcode/redp2p).
- Local project: `/home/kaisar/work/kaisarcode/kcbin/redp2p`.
- Development branch: `slave`. Do not change `master` during reconstruction.
- Validated source checkpoint: [ba524a35](https://gitlab.com/kaisarcode/redp2p/-/commit/ba524a3515adcbf5f0df1b97e50e3eae031d10fb).
- Current source: `slave`, public runtime and bridge implementation.
    User confirmed continuation after `ba524a35` (59-case suite).
    Publisher and consumer validation tasks are closed.
    Validate Stage 6 before proceeding to the thin CLI wrapper in Stage 7. Check each
    completed task immediately and record local validation separately.
    The user's instruction to continue confirms the preceding increment.
- Manifest version: 0.1.0. This is an unfinished reconstruction.
- Read the workspace AGENTS.md and applicable engineering instructions first.
- Authoritative project requirements: [PLAN.md](PLAN.md),
    [TASKS.md](TASKS.md), [protocol](doc/protocol.md) and [build](doc/build.md).
- Historical native reference: [libredp2p-bkp](https://github.com/kaisarcode/libredp2p-bkp),
    master revision `d6171c1b61cc1a856ee6fdeebdc240f897ffaa96`.

This is a reconstruction of the original native service-publication model,
not a continuation of the discarded one-to-one implementation. The original
backup is a behavioral reference, not a source or wire compatibility target.
The historical CLI was part of kccli, not the backup repository.

## Settled requirements

- A named publisher remains registered while serving multiple independent
    consumers. Each connection has independent state and lifetime.
- The index is a signaling and discovery service, never a data relay.
- Application traffic is direct UDP. TCP service semantics use librstrm;
    UDP service semantics preserve datagram boundaries.
- Publisher and consumer clients always use verified HTTPS for index access.
    Bare authorities imply HTTPS and port 443. No downgrade or insecure
    certificate verification mode. The index may listen over HTTP behind
    an explicitly trusted HTTPS terminator, or serve native TLS itself.
- Registration proof of work, when enabled, uses HashWX exclusively.
    Zero registration effort disables registration challenges only.
    Private STUN issuance and renewal always require positive HashWX effort.
    No SHA-256 fallback or backend option.
- Pact enrollment is implicit through authorized signaling. Peer encryption,
    session binding and replay protection belong to REDP2P. The application
    determines whether the authenticated interlocutor is trusted and may
    perform independent identity verification before sharing sensitive data.
- Preserve index admission passwords, VIP/reserved capacity, source and
    target rate limits, active-ID protection, leases, bounded state,
    authenticated control, independent signaling and deterministic cleanup.
- The index owns authenticated private STUN. Reserve inactive grants,
    confirm Pact, acquire scoped credentials through positive HashWX proof,
    map the bound UDP socket and activate before discovery or signaling.
    No external STUN or manual client STUN configuration. The public header
    defines index-only options; the responder and activation are pending.
    No TURN, relay, WebRTC, PHP, SQLite, JavaScript, WASM, GUI, installer,
    updater or legacy wire/ABI compatibility.
- Keep all KCLIBs independent. Compose public APIs rather than accessing
    private library structures or copying their implementations.
- Follow KCS, C11, existing layout and cross-platform build conventions.
    All code and documentation are English. Do not add internal comments.
    Functions require DocBlocks with summaries and return tags; DocBlock
    lines must fit 80 characters.
- Prefer one-word domain filenames; use compound names only to distinguish
    modules of the same domain.

## Implemented checkpoints

| Commit | Scope |
| --- | --- |
| `e411db57` | Remove discarded source; retain build structure. |
| `060cd2a8` | Rewrite plan and task list. |
| `ddf34a56` | Registration intent codec and validation. |
| `81c9126e` | Acquire independent dependency clones. |
| `4cb7866d` | Public role and channel declarations. |
| `b4fb56e2` | Self-contained archive composition. |
| `19c3e9ed` | Kaiman-style distribution archives. |
| `0b2927b3` | API contract and Wine build fixes. |
| `2ac05f9a` | Protocol and lifecycle design. |
| `8cd583ce` | Bounded binary envelope and field codec. |
| `9004d4b2` | Index, listener, authenticated control and CLI. |
| `6125d0d0` | Idempotent Pact confirmation. |
| `ff530f5f`, `74b7d17d` | Correct index limit test and KCS violation. |
| `3a0161f1` | Silence child CLI output in tests. |
| `8aeb4ebc` | Positional index CLI endpoint. |
| `a5f72bd1`, `e5c32f63` | HTTPS-first contract, HashWX policy, CLI and KCS fixes. |
| `c8e5326a`, `16d43f18` | Shared HTTPS index client and integration tests. |
| `e2c5583e`, `dcc9be46` | Publisher lease lifecycle and integration tests. |
| `cd33d12a`, `5fa179b2` | Consumer discovery, rendezvous and integration tests. |
| `55869b0`, `d686f24` | Exact manifest dependency resolver and validation checkpoint. |
| `196f8df`, `d8eafc6` | Strict UDP transport, optional borrowed STUN and build fixes. |
| `7395cd2` | Completed dependency and UDP foundation tasks. |
| `ddf63f4` | Align PLAN.md and TASKS.md with eight functional stages. |
| `ae32678`, `e4d1017` | Host and reflexive candidate collection; Darwin fix. |
| `b044dce` | Scoped candidate exchange and bounded observed endpoints. |
| `67561c5` | Bounded pending sessions and concurrent UDP hole punching. |
| `687a9fe`, `e101040`, `19eeb8b` | Mapping maintenance, responder fixture and KCS fix. |

### Current source structure

| Files | Responsibility |
| --- | --- |
| `libredp2p.h`, `libredp2p.c` | Public API declarations, status, version and free. |
| `registration.c/.h` | Registration intent and candidate validation. |
| `protocol.c/.h` | Exact 12-byte envelope, bounded binary TLV fields. |
| `control.c/.h` | Pact-sealed index control request and response context. |
| `listener.c/.h` | One bounded HTTP request per TCP connection, optional TLS. |
| `index.c` | Public index API and in-memory admission/signaling registry. |
| `index-client.c/.h` | Shared HTTPS transport, HashWX, Pact grant enrollment and commands. |
| `publication.c/.h` | Private registration, activation, renewal, recovery and pending polling. |
| `rendezvous.c/.h` | Private discovery, independent consumer grants and mailbox operations. |
| `transport.c/.h` | Persistent strictly bound UDP socket, bounded queues and optional borrowed STUN. |
| `candidate.c/.h` | Candidate snapshots, scoped exchange, observations and maintenance. |
| `session.c/.h` | Pending session dispatch, probes and provisional routes. |
| `enrollment.c/.h` | Scoped peer invitation, confirmation, ack and cleanup. |
| `record.c/.h` | Authenticated peer records and bounded replay window. |
| `route.c/.h` | Expiring endpoint checks and authenticated path admission. |
| `connection.c/.h` | Scoped rendezvous, candidate exchange and peer establishment. |
| `redp2p.c` | CLI: idx, help, version. |
| `test.c` | Artifact and integration contract tests. |

The index is implemented and exposes its public open, port, list and close
operations. Publisher and consumer public open/close/channel declarations
are not implemented. The private publication and rendezvous modules are
building blocks, not finished runtimes.

The shared index client uses one explicit TCP connection per operation with
libnetl, libtls and libhttp. It checks HTTPS authority, certificate identity,
operation and correlation; HashWX challenges are solved through libpow.
Each grant has separate Pact UIDs and monotonic sequence state. Authenticated
commands and confirmation retry the exact sealed request after transport loss.

The publisher lifecycle is driven by its owner through
`redp2p_publication_service`; it has no autonomous runtime worker yet.
Heartbeat replies contain the actual lease duration as four big-endian bytes.
Renewal is scheduled every 15 seconds or at half a shorter lease. Candidate
changes are staged for heartbeat, recovery verifies discovery before a new
registration, and pending polls return at most four connection IDs.

The rendezvous module resolves a publisher and checks its advertised mode;
protocol zero selects that mode. Each consumer creates a random 128-bit
connection ID encoded as 32 lowercase hexadecimal digits, enrolls and
activates a separate index grant. The mailbox limit is 2048 payload bytes.
Post, take and cancel are scoped to the connection and grant. Local deadlines
are checked around operations; in-flight calls and blocking DNS are not
preempted. No direct peer relationship is created yet.

## Current implementation status

| Stage | Status |
| --- | --- |
| 1. Index | Complete; HTTPS-only control and production retry regressions validated. |
| 2. Publisher | Complete; private lifecycle validated. |
| 3. Consumer | Complete; private rendezvous validated. |
| 4. Direct connectivity | Complete; local validation confirmed. |
| 5. Secure channels | Complete; local validation confirmed. |
| 6. Transport and public runtimes | Blocked on librstrm graceful-close contract and local validation. |
| 7. CLI | idx implemented; pub and con pending. |
| 8. Integration | Pending. |

### Direct connectivity

libnetl 1.2.0 is released at
`1c07001bd91fb266f347fbee9f91765df6ed458c`. The previous UDP bind
dependency blocker is resolved. `transport.c/.h` uses
`KC_NETL_UDP_BIND`, `kc_netl_local`, a 16-datagram receive queue and a
1 MiB output queue. The actual bound address and port are copied into
the private transport. Production mapping uses private authenticated
STUN through libstun's borrowed transport. Poll, refresh and authenticated
Binding keepalive share the bound socket. Grant renewal replaces the client
and requires fresh Binding evidence before activation. The owning runtime
drives these operations; STUN responses are dispatched separately from
untrusted raw datagrams. No separate data socket is opened for mapping.

`candidate.c/.h` collects eligible numeric addresses of the bound socket
family. Explicit binds advertise only their eligible bound address;
wildcard binds enumerate active interfaces. Host candidates use the
actual local port. A valid STUN result reserves capacity and uses the
mapped port. The registration policy rejects disallowed addresses and
duplicates; at most eight candidates are advertised. Android API 21-23
uses an IPv4 interface-query fallback; legacy IPv6 wildcard enumeration
is unavailable. Windows uses GetAdaptersAddresses with iphlpapi.

Candidate signals use a type octet followed by the exact registration
intent. Both participants exchange their own snapshots in the existing
scoped mailbox. The decoder verifies the publication ID, negotiated
mode, record length and candidate validity before replacing the remote
snapshot. Consumer calls preserve pending deadlines. Per-session
observations keep up to eight eligible numeric source endpoints in a
separate collection. They are deduplicated and never advertised or
trusted merely because a packet arrived from them.

### Private interfaces for the next increment

- `redp2p_direct_open/local/send/service/close`: shared UDP transport.
- `redp2p_direct_mapping/refresh/keepalive`: explicit mapping operations.
- `redp2p_candidates_collect`: refresh local registration candidates.
- `redp2p_direct_maintain` and `redp2p_candidates_maintain`: scheduled mapping
    operations and changed candidate snapshots after socket service.
- `redp2p_sessions_add/service/paths/route/remove`: bounded pending probes.
- `redp2p_sessions_update/invalidate`: replace remote candidates or clear
    provisional evidence after a local change without extending deadlines.
- `redp2p_candidates_post/take`: publisher-side scoped candidate exchange.
- `redp2p_candidates_consumer_post/take`: deadline-aware consumer exchange.
- `redp2p_candidate_paths`: advertised registration plus bounded observed
    endpoints; `redp2p_candidates_observe` stores provisional sources.
- `redp2p_publication_service`: authenticated pending IDs and lease work.
- `redp2p_rendezvous_open/post/take/close`: independent consumer grant
    and pending signaling lifetime.

## Next implementation milestone

Index confirmation calls `kc_pact_confirm(trust, uid, confirmation)`
with the selected grant UID. The user confirmed cross-grant regression
validation at `59579b1`. Fresh-only join rejects occupied relationships
without granting ownership to a second session. Both enrollment changes
are included in libpact v1.1.0 at
`cdf0500bf5cbaa9bb118a148a9259794c38a7f95`. The user published the tag
and master, and both refs have been verified. The manifest now pins
v1.1.0 and the latest published patch releases of the other eight
libraries. The user confirmed the 39-case route verification checkpoint
at `c58cbae`. The session table now attaches ready enrollment by exact
connection, publication and role, schedules protected candidate probes,
dispatches only verified peer traffic, and retains selected routes after
the pending deadline. The private connection controller now reserves an
authorized slot, exchanges candidate snapshots, enrolls the peer, and
waits for an authenticated route before exposing send. It owns peer and
consumer index credentials, but borrows the session table and publication.
The user confirmed the 41-case checkpoint at `3f5f73c`. The controller
now supports local snapshot replacement before posting and cancels an
obsolete pending attempt after posting without extending its deadline.
Application-owned proof exchange and controller cleanup regressions
bring the suite to 43 cases. The user confirmed the corrected tests at
`9215191` by requesting continuation. Before resuming Stage 5, the user
approved requiring HTTPS for every sealed control frame. Validate the
updated 44-case suite. The user confirmed that suite at `61dc09b`.
Resumed Stage 5 in checklist order. Test-only linker interception of
Linux entropy opens/reads and Windows BCryptGenRandom exercises the
actual route and session failure paths. Validate 45 cases in Linux and
Wine before checking the entropy task. Next, verify the remaining
channel exposure, security regressions and application admission tasks
in their declared order.
REDP2P owns invitation expiration policy.
The private connectivity components are complete. The future public role
runtime must compose socket/session service, candidate maintenance,
publication updates and scoped candidate exchange. Local candidate
changes invalidate provisional routes; remote updates preserve deadlines.
Real NAT traversal remains a later integration acceptance condition.

Stage 5 also supplies session and
direction binding, authenticated record framing and replay protection.
A provisional path cannot become established, authorize sensitive traffic
or deliver application payloads before authenticated connection checks.

Stage 6 integrates the private building blocks into public publisher,
consumer and client handles, composes librstrm for TCP, preserves UDP
datagrams, implements backpressure, EOF, half-close, independent close and
callback-safe lifetime. Stage 6 also implements library-owned local TCP/UDP
bridges and direct public API tests. Stage 7 implements thin pub and con
wrappers without networking logic; stage 8 exercises
independent processes and multiple simultaneous consumers.

## CLI contract

The implemented command is:

```sh
redp2p idx 127.0.0.1:9876
```

CLI help follows the KCLIB Usage, Commands and Options layout with
aligned descriptions and implemented commands only. Use `redp2p --help`
and `redp2p idx --help` for the respective syntax.

Index options include `--url`, `--proxy`, `--cert`, `--key`,
`--pass`, `--vip`, `--reserved`, `--max-pub`, `--max-pending`,
`--max-request`, `--lease` and `--pow`. No pow-backend option.

Planned, not implemented:

```sh
redp2p pub myserv@example.com --tcp 8080
redp2p con myserv@example.com --tcp 9000
```

Preserve the compact positional authority syntax. Support TCP and UDP local
endpoints; a bare local service port means loopback. The network client
always uses verified HTTPS regardless of the index backend configuration.

## Dependencies and build

`manifest.json` is the current revision authority. All nine dependencies
are independent direct Git checkouts under ignored project-relative paths.

| Library | Exact ref |
| --- | --- |
| libb64 | v1.0.1 |
| libhttp | v1.0.1 |
| libkv | v1.0.1 |
| libnetl | v1.2.1 |
| libpact | v1.1.0 |
| libpow | v1.0.1 |
| librstrm | v1.0.1 |
| libstun | v1.0.1 |
| libtls | v1.0.1 |

Each dependency declares its repository, ref and path. `make deps`
synchronizes the exact declared revision and reports status; ordinary
builds invoke the same resolver automatically. Change a dependency
version only by editing its manifest ref. Dirty checkouts, invalid paths
and mismatched origins fail rather than being overwritten. Do not move
existing release tags or stage source copies outside the project.
Preserve Git metadata and dependency independence. Any necessary library
extension is implemented and released in its own repository first.

Preserve the existing CMakeLists.txt and Makefile. Do not introduce a root
cmake directory or auxiliary build infrastructure. Generated output stays
under .build, bin and dist. Package the CLI, self-contained static/shared
library and public header using the established Kaiman-style ZIP layout;
Windows import library and iOS bundle are included where applicable.

## Validation and unresolved review

TASKS.md retains historical validation evidence. The current test suite
declares 63 named cases in Linux and Wine (61 without entropy wrappers).
Local validation of the public runtime and bridge cases is pending.
The user confirmed local validation of 58 cases at `8e26dd39` by
requesting continuation. Separate command output was not supplied.
Positive rendezvous cases use private STUN activation.

- `55869b0`: user-confirmed dependency synchronization, KCS, all 21 build
    targets, 24 native tests and 24 Wine tests.
- `196f8df` through `d8eafc6`: UDP foundation. KCS and all 21 targets
    succeeded; 27 native tests passed with zero failures. The Wine
    compilation collision with MinGW's direct.h was resolved by renaming
    the private module to transport.c/.h. User confirmed completion.
- `e4d1017`: user confirmed the candidate collection checkpoint after
    the Darwin interface flag fix; suite contains 29 cases.
- `b044dce`: user confirmed the candidate exchange checkpoint and requested
    updating the documentation; suite contains 30 cases. No separate
    command output or per-target results were supplied for this checkpoint.
- `67561c5`: user confirmed all requested validation passed for the
    32-case suite. No separate command output was supplied.
- `19eeb8b`: after the KCS fix, the user confirmed the requested validation
    checkpoint for the 33-case suite. No separate successful command output
    was supplied. Stage 4 private connectivity was accepted before the private STUN revision.
- Scoped Pact confirmation: validated against the former v2.0.0 commit.
    The replacement v1.1.0 release and master resolve to `cdf0500`.
    The new pin includes fresh-only join; consumer validation is pending.
    The user confirmed REDP2P validation at `59579b1` for 34 declared cases.
    No separate command output was supplied.

At `72047352`, KCS passed and the native test runner reported 24 failures
out of 45 cases. Wine was not reached. The public options layout changed,
but the test command links existing artifacts without rebuilding them.
Build all configured targets before repeating validation. The diagnosis
is based on the build contract and changed ABI; a successful rerun is
still required.

Run after synchronizing each new source increment:

```sh
git pull --ff-only origin slave
kcs . && make all && make test && make test wine
```

Use `make deps` when the manifest changes or explicit dependency status is
needed. Run `make dist all` for artifact acceptance; distribution was not
rerun in the latest validation checkpoints. Record actual output when
available, and do not claim execution by the remote editing assistant.

Review items that remain open:

- Review cache aging beyond the bounded retry window. Production-client
    response-loss regressions are validated.
- Index confirmation supplies its expected remote UID before mutation.
    The cross-grant isolation regression is user-validated. Fresh-only
    peer join ownership remains a separate dependency blocker.
- Check publisher recovery, lease deadlines under slow requests, consumer
    cancellation on partial activation, persistent Pact cleanup and callback
    lifetime before exposing public channel runtimes.
- Verify mapping maintenance, bounded session dispatch, authenticated route
    establishment and real multi-peer data transfer before release.

No release readiness or end-to-end peer transport is claimed.

The user explicitly confirmed the 44-case validation checkpoint at
`61dc09b`. Both remaining Stage 1 acceptance items are closed. No
separate command output was supplied.
