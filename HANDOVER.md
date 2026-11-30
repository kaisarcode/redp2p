# REDP2P handover

Checkpoint: 2026-11-30. Development is paused at the direct UDP transport
milestone while libnetl is extended and the KCLIB version tags are established.

## Repository and scope

- Repository: [redp2p](https://gitlab.com/kaisarcode/redp2p).
- Local project: `/home/kaisar/work/kaisarcode/kcbin/redp2p`.
- Development branch: `slave`. Do not change `master` during reconstruction.
- Source checkpoint: [5fa179b2](https://gitlab.com/kaisarcode/redp2p/-/commit/5fa179b259845a75b4159deeac5282c08f26daa6).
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
    Zero effort disables challenges. No SHA-256 fallback or backend option.
- Pact enrollment is implicit through authorized signaling. Peer encryption,
    session binding and replay protection belong to REDP2P. The application
    determines whether the authenticated interlocutor is trusted and may
    perform independent identity verification before sharing sensitive data.
- Preserve index admission passwords, VIP/reserved capacity, source and
    target rate limits, active-ID protection, leases, bounded state,
    authenticated control, independent signaling and deterministic cleanup.
- STUN is optional. No TURN, relay, WebRTC, PHP, SQLite, JavaScript, WASM,
    GUI, installer, updater or legacy wire/ABI compatibility.
- Keep all KCLIBs independent. Compose public APIs rather than accessing
    private library structures or copying their implementations.
- Follow KCS, C11, existing layout and cross-platform build conventions.
    All code and documentation are English. Do not add internal comments.
    Functions require DocBlocks with summaries and return tags; DocBlock
    lines must fit 80 characters.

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

## Immediate blocker: libnetl UDP bind contract

The direct UDP implementation has not been committed. There is no direct
transport source module in the checkpoint tree. Do not assume a draft from
the interrupted conversation exists in the repository.

Current libnetl 1.1.0, revision
`f3a935a3c47334effa50b0a6a0314218ec92035a`, has these limitations:

- Public open rejects port zero.
- UDP AUTO first attempts to bind the configured address and may silently
    fall back to a wildcard ephemeral socket.
- There is no public accessor for the effective local endpoint.
- Per-datagram destinations already work on the same UDP socket.
- UDP output queue limits need review; TCP limits already exist.

libstun 1.0.0 supports borrowed transport via `kc_stun_transport_t`,
`kc_stun_client_receive`, poll, refresh and keepalive. Its owned client
requires a STUN server and therefore cannot supply the desired general
host-only UDP bind contract.

The old protocol document describes an owned libstun socket and fail-closed
registration without successful STUN. That was an interim workaround and
must be replaced after the dependency extension. The settled requirement is
optional STUN with a verified UDP socket even when STUN is disabled.

### Dependency work before resuming REDP2P

Work on [libnetl.c](https://gitlab.com/kaisarcode/libnetl.c) separately.
The proposed next version is 1.2.0; the plan has been discussed but the new
API is not implemented or released at this checkpoint.

Proposed contract, subject to the final validated libnetl API:

- Add `KC_NETL_UDP_AUTO` and `KC_NETL_UDP_BIND`, selected by a new
    `udp_mode` field in the existing zero-initialized options structure.
- Preserve UDP AUTO compatibility. BIND is a strict local bind without
    silent fallback or an implicit remote destination.
- Allow port zero in explicit UDP bind and TCP listen mode.
- Expose the actual local address and port through `kc_netl_local`, using
    the existing endpoint type and documented pointer lifetime.
- Preserve same-socket explicit destination sends and callback semantics.
- Review bounded UDP output queues and error handling without breaking TCP.
- Validate IPv4, IPv6, ephemeral/fixed ports, bind conflicts, multiple
    destinations, actual source ports, queue bounds and all old regressions.
- Complete KCS, all supported builds, native tests and Wine tests before
    bumping and publishing the validated libnetl version on master.

A separate batch operation is reconstructing historical KCLIB version tags.
Tags identify the final published master commit of each historical version.
Do not move an existing release tag. The eventual dependency-resolution
mechanism is a separate task; do not invent its manifest format here.

After libnetl is released, explicitly update REDP2P's local dependency
checkout to the selected validated version and verify the actual header.
Builds must never silently update an existing clone. Reconcile the
dependency manifest/build contract once version resolution is agreed.

## Next implementation milestone

Resume the direct UDP path only after the dependency gate above.

Use libnetl as the sole owner of the UDP socket. Attach libstun as a borrowed
transport when configured, dispatch STUN responses separately, and send
STUN transactions and peer datagrams from the same local endpoint. Drive
STUN polling, refresh and keepalive with serialized lifetime and bounded
queues. With no STUN server, host-only candidate gathering must still work.

Use the actual bound port, never the requested or remote peer port. A
wildcard address is not a usable advertised candidate: gather eligible
numeric local interface addresses, or use the explicit local bind address.
Filter and deduplicate host and server-reflexive candidates using the
registration codec policy. Treat observed source endpoints as candidates,
not authenticated routes; a TCP index source address is not proof of a UDP
mapping.

Build bounded per-session routing over the shared socket. Drop unknown IDs
without allocating sessions. Match candidate probes only after peer
authentication and replay checks. Do not deliver application payloads or
select a path solely from an unauthenticated packet or connection ID.

Keep the callback-to-runtime queue bounded and ensure the transport worker
cannot block the publication heartbeat or peer state machine indefinitely.
Use real local STUN responder tests, explicit no-STUN tests, same-socket
source-port checks, concurrent routes, malformed datagrams, unknown IDs,
timeouts and mapping refresh.

Then implement peer Pact invite/join/confirm through the scoped mailboxes,
authenticated record framing, session and direction binding, replay
protection, secure direct probes and path selection. Integrate the private
modules into public publisher, consumer and client handles. Compose
librstrm for TCP, preserve UDP datagrams, implement backpressure, EOF,
half-close, independent close and callback-safe lifetime. Finally implement
pub/con CLI and real multi-process end-to-end tests.

## CLI contract

The implemented command is:

```sh
redp2p idx 127.0.0.1:9876
```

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

The last recorded dependency revisions are in TASKS.md. These are historical
checkpoint references, not proof of current local checkout state.

| Library | Recorded version |
| --- | --- |
| libb64 | 1.0.0 |
| libhttp | 1.0.0 |
| libkv | 1.0.0 |
| libnetl | 1.1.0 |
| libpact | 1.0.1 |
| libpow | 1.0.0 |
| librstrm | 1.0.0 |
| libstun | 1.0.0 |
| libtls | 1.0.0 |

Dependencies are independent direct Git clones under ignored
`lib/kaisarcode/`, with their .git metadata preserved. The current Makefile
clones only missing directories from the configured remote and branch
(default master). Existing clones are not fetched, pulled, checked out or
overwritten by builds. No staging copies, Git metadata removal, dependency
submodule conversion or cross-repository source edits.

Preserve the existing CMakeLists.txt and Makefile. Do not introduce a root
cmake directory or auxiliary build infrastructure. Generated output stays
under .build, bin and dist. Package the CLI, self-contained static/shared
library and public header using the established Kaiman-style ZIP layout;
Windows import library and iOS bundle are included where applicable.

## Validation and unresolved review

The user confirmed that the complete local validation passed after the
KCS fixes at `e5c32f63`. The index-era suite had 16 named cases and the
earlier build checkpoints produced 21 target archives. No exact output
for the later 20-, 22- or 24-case suites was supplied in the conversation.
Those commits were written remotely; do not mark their validation complete
without checking actual local results.

At the current source checkpoint, test.c declares 24 named cases. The
additional eight cover HTTPS client authority, native and proxied TLS,
HashWX rejection, publication renewal and recovery, independent consumer
signaling and pending deadlines.

Run from the local REDP2P repository after synchronizing slave:

```sh
git pull --ff-only origin slave
kcs . && make all && make test && make test wine && make dist all
```

Record actual results and dependency revisions. Resolve every failure before
continuing; do not weaken checks or silently change dependencies.

Review items that remain open:

- Exercise response loss and exact replay through the production client;
    initial invitation loss, destructive poll retries and cache expiry need
    explicit lifecycle tests.
- Review confirmation binding before consuming a Pact invitation. The index
    currently calls kc_pact_confirm before comparing its returned remote UID
    with the selected grant. Verify cross-grant isolation and failure cleanup.
- Reconcile documentation that describes all unprotected HTTP controls as
    rejected: the current index permits sealed controls over HTTP after
    protected enrollment. Production clients must continue to use HTTPS.
- Check publisher recovery, lease deadlines under slow requests, consumer
    cancellation on partial activation, persistent Pact cleanup and callback
    lifetime before exposing public channel runtimes.
- Review all newly added files against KCS and the actual dependency headers;
    no local execution was performed by the remote editing assistant.

No release readiness or end-to-end peer transport is claimed. The immediate
next step remains the validated libnetl release, followed by direct UDP
transport in REDP2P.

## Subsequent dependency and validation checkpoint

The manifest-based resolver was integrated after the original handover.
All nine dependencies now have explicit repository, ref and path fields.
`make deps` synchronizes the declared exact Git revisions automatically
and preserves independent clones; builds invoke it before compiling.
This supersedes the original master-branch acquisition policy above.
The historical KCLIB tags have been created. The required libnetl tag is
still `v1.1.0` until the UDP bind extension is released.

At `55869b0`, the user confirmed `make deps`, `kcs .`, all 21 build targets,
24 native tests and 24 Wine tests succeeded (zero failures). Distribution
was not run in this validation. The direct UDP milestone remains next.

## Direct UDP foundation checkpoint

The dependency blocker is resolved: libnetl `v1.2.0` is published at
`1c07001bd91fb266f347fbee9f91765df6ed458c`, and REDP2P pins that tag.
The private `transport.c/.h` module owns one strictly bound libnetl UDP
socket, copies its verified endpoint, bounds input/output resources,
and composes optional STUN through borrowed transport. STUN polling,
refresh and keepalive are driven by the owning runtime; raw datagrams
are untrusted and never application payloads. Three new integration
cases bring the suite to 27. At `6345f1e`, KCS and all 21 target builds had passed at the preceding
checkpoint, and the user confirmed 27 native tests with zero failures.
Wine compilation exposed a collision between the private direct.h and
MinGW's system header; the private module was renamed. The user confirmed completion of the validation sequence at `d8eafc6`.
The baseline dependency, build foundation and same-socket STUN composition
tasks are now marked complete in TASKS.md.

Next: collect validated host and reflexive candidates, then establish
authenticated per-session routing and candidate checks with Pact.

## Candidate collection checkpoint

Added `candidate.c/.h` for bounded local candidate snapshots using
`transport.c` and the shared registration validation policy. Host addresses
come from the actual bind or active interfaces of its address family;
a successful eligible STUN mapping reserves a candidate slot. All host
ports are actual bound ports. Invalid, duplicate and wildcard destinations
are not advertised. Android API 21-23 uses an IPv4 interface-query fallback;
legacy IPv6 wildcard enumeration is unavailable. Windows adds the native
iphlpapi system dependency. The suite now declares 29 cases; validation
is pending. Next: scoped candidate exchange and provisional path state.

## Candidate signaling checkpoint

Candidate collection was validated by the user at `e4d1017`. Typed
candidate snapshots now travel through the scoped index mailbox, using
the registration intent codec and publication/mode validation.
Provisional observed sources are stored separately and bounded per
existing session; they do not authenticate paths. Tests cover exchange
between two independent pending consumers and bounded observations.
The 30-case suite requires local validation before marking the exchange
task complete. Next: bounded session dispatch and hole-punch scheduling,
followed by Pact-authenticated probes.
