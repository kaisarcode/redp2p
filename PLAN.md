# REDP2P remediation plan

## Objective

Keep established direct channels responsive during slow or unavailable index
signaling. Document the Linux x86_64 runtime requirement and resolve the discrepancies
in the consumer C API documentation and repository metadata.

The review baseline is `be6ea55bbadf354441cc78a0f0418c66318dd461` on `slave`.
The manifest version is `0.1.0`. Confirm the current `slave` head before
implementation. The findings apply to the reviewed revision and artifacts.

## Scope

Preserve the C ABI, CLI and JavaScript interfaces, wire encodings, dependency
pins and existing build entry points. Peers use verified HTTPS for signaling
and Pact for direct channel protection. Keep the present index, private STUN
and direct UDP deployment model. Preserve per-channel admission, queue limits,
TCP ordering and directional EOF, UDP datagram boundaries and callback lifetime.
Any incompatible API change or release operation requires its own decision.

## Keep signaling delays out of established channels

The publisher worker runs `publication_service()` before servicing the shared
UDP socket and active channels. Polling, lease renewal and recovery can wait
synchronously for the index. Per-channel establishment and retirement also
run on the runtime worker. Trace those paths in [runtime](src/runtime.c),
[publication](src/publication.c), [connection](src/connection.c) and
[index client](src/index-client.c) before choosing where to move the waits.

1. Add a regression in [the shared test suite](src/test.c) using a local HTTPS
    terminator that holds an ordinary signaling response. Establish two
    channels before holding the response. Exchange and verify bidirectional
    TCP data while the response remains held. Exercise UDP separately with
    a fixture-controlled receive deadline. Use a fixture signal to confirm
    each phase and bounded timeouts to fail the test. Confirm that the
    baseline reaches the held response and fails the channel assertion.
2. Move blocking signaling off the path that services established channels.
    Keep index requests serialized for each grant and continue to use the
    existing client for request authentication and exact retries. Keep one
    owner for the shared UDP socket, route state, streams and callbacks. Bound
    work queues, completion queues and worker count. Preserve existing
    deadlines and define which owner retires each pending operation, grant
    and channel. Discard stale completions after cancellation or replacement.
3. Check every index wait on the publisher and consumer bridge, including
    signaling for a new local peer and cancellation or cleanup of another
    peer. Keep initial direct consumer open synchronous. During shutdown,
    prevent new work, retire pending work through the existing cancellation
    and expiry rules, and join workers before releasing borrowed state.
4. Exercise both a delayed response that eventually succeeds and an index
    interruption that triggers recovery. Verify that existing TCP and UDP
    channels deliver traffic while signaling is pending and that new
    channels establish after recovery. Close one channel and the owning
    role with signaling in flight. Verify independent channel lifetime,
    final callbacks and credential cleanup. Keep admission gated by current
    lease and mapping evidence throughout.

**Acceptance.** A slow poll or a stalled rendezvous for another consumer
cannot hold established peer I/O until the signaling deadline. Recovery and
shutdown preserve the current public behavior and leave no orphaned work.
Run the same regression cases in native and Wine suites.

## Linux x86_64 runtime requirement

The reviewed Linux x86_64 CLI and shared library require glibc 2.38.
Document that runtime requirement in [the build guide](doc/build.md).
The existing build toolchain determines the requirements of future
artifacts. Older glibc compatibility is outside the remediation scope.
No toolchain changes, special sysroots or compatibility rebuilds are
required.

**Acceptance.** The build guide states the requirement of the reviewed
artifacts and the existing build and distribution workflow is preserved.

## Clarify the consumer options contract

`kc_redp2p_consumer_options_t.password` is present in
[the public header](src/libredp2p.h) and unused by the runtime. The CLI and
JavaScript already expose an index authentication password only to publishers.

Keep the field at its current offset and document it in the header and
[API reference](doc/api.md) as reserved and ignored. Specify that callers
should leave it unset. If removal is approved separately, treat it as a
C API and ABI change and classify it as a minor version change.

**Acceptance.** The header and API reference agree, existing binaries keep
the same struct layout and publisher authentication behaves as documented.

## Correct repository metadata

Set the top-level `repository` in [manifest.json](manifest.json) to
[the canonical REDP2P GitLab URL](https://gitlab.com/kaisarcode/redp2p).

**Acceptance.** The URL resolves to REDP2P and the manifest still parses
with the same version, license and dependency entries.

## Validate the remediation

Run the existing artifact matrix from the repository root after the changes.
Use a host that permits local TCP and UDP sockets and can start Wine.

```sh
kcs . && make all && make test && make test wine && \
    make test js && make test wine js && make dist all
```

Record the validated commit, test counts and packaged runtimes. Report
cross-compilation and runtime execution separately. On two representative
peer networks, run the [deployment verification](doc/deployment.md#verify-the-deployment)
with the intended index topology and verify a real TCP and UDP exchange.
Record the network conditions and any path establishment failure.

The review passed KCS and checked ZIP integrity. Loopback restrictions and
Wine startup blocked integration validation in the review environment. Keep
those prior checks distinct from remediation acceptance.
