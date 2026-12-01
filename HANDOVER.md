# REDP2P remediation handover

## Current checkpoint

- Repository: [REDP2P](https://gitlab.com/kaisarcode/redp2p).
- Development branch: `slave`.
- Reviewed source revision: `be6ea55bbadf354441cc78a0f0418c66318dd461`.
- Planning revision: `9e02e1ee2fb2b50ec1f9c87bf3013a52898270a2`.
- Validated regression revision: `c4a0caad77ffe89feaca305a91abe0c3dae9bca5`.
- Manifest version: `0.1.0`.
- State: held-poll TCP and UDP regression cases implemented in src/test.c.
    Runtime source remains unchanged. Baseline regression is confirmed.
    The default suite temporarily excludes the two failing reproducers.

Confirm the current branch head before making changes. The current tracking
documents are [PLAN.md](PLAN.md) and [TASKS.md](TASKS.md). Update TASKS.md and
this handover with each completed increment and subsequent validation result.

## Preserved contracts

Preserve the C ABI, CLI, JavaScript interfaces, wire encodings, dependency
pins and build entry points. Peers use verified HTTPS for index signaling
and Pact for direct channels. Preserve the private STUN and direct UDP
deployment model, admission and queue bounds, TCP ordering and directional
EOF, UDP datagram boundaries and callback lifetime.

The manifest pins libb64 v1.0.1, libhttp v1.0.1, libkv v1.0.1,
libnetl v1.2.1, libpact v1.1.0, libpow v1.0.1, librstrm v1.1.0,
libstun v1.0.1 and libtls v1.0.2.

## Findings and pending decisions

- Blocking signaling delays established channel I/O in both native and
    Wine. The worker and ownership design remains to be established from
    the implementation.
- Reviewed Linux x86_64 artifacts reference GLIBC_2.38. The supported minimum
    runtime and corresponding toolchain remain to be selected.
- The unused consumer password field requires documentation while preserving
    the existing ABI.
- The manifest repository URL requires correction.

## Next increment

Implement signaling isolation, following the next unchecked task in
TASKS.md. Trace src/runtime.c, src/publication.c, src/connection.c and
src/index-client.c. Preserve single ownership of channel state and UDP
I/O, serialize grant requests and bound workers and queues. Preserve
deadlines, cancellation and stale completion handling.

Restore the two held-poll cases to the default suite in the same commit
that implements signaling isolation. Keep the regression cases unchanged. They require both channels to
deliver distinct echoes within 2000 ms while a real authenticated poll
response remains held by the HTTPS fixture. The fixture releases the
response before cleanup and has a bounded 4500 ms watchdog.

## Validation

Local validation at the regression revision recorded above passed KCS
and all 21 build targets. Native and Wine each ran 71 tests: 69 passed
and both new held-poll cases failed as expected. Both reported the
channel exchange phase with state=2 and bytes=3/3. The baseline defect
is confirmed. Final acceptance requires both regression cases to pass.

Until the fix is implemented, the native Linux and Wine default suites
run the original 69 cases. The runner retains the held-poll TCP and UDP
reproducers as individually selectable cases 70 and 71. These cases still
fail on the unchanged runtime. Their assertions have not been altered.
The default suite selection change is pending local validation.

The earlier review passed KCS and checked ZIP integrity. Its integration
checks were blocked by loopback restrictions and Wine startup.

The final remediation matrix is:

```sh
kcs . && make all && make test && make test wine && \
    make test js && make test wine js && make dist all
```

Record actual results against the tested revision, distinguishing build
success from runtime execution. Real-network deployment verification is
also pending.
