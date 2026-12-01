# REDP2P remediation handover

## Current checkpoint

- Repository: [REDP2P](https://gitlab.com/kaisarcode/redp2p).
- Development branch: `slave`.
- Reviewed source revision: `be6ea55bbadf354441cc78a0f0418c66318dd461`.
- Planning revision: `9e02e1ee2fb2b50ec1f9c87bf3013a52898270a2`.
- Manifest version: `0.1.0`.
- State: remediation plan and tracking documents established. No remediation
    implementation has started.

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

- Blocking signaling can delay established channel I/O. The worker and
    ownership design remains to be established from the implementation.
- Reviewed Linux x86_64 artifacts reference GLIBC_2.38. The supported minimum
    runtime and corresponding toolchain remain to be selected.
- The unused consumer password field requires documentation while preserving
    the existing ABI.
- The manifest repository URL requires correction.

## Next increment

Start with the first unchecked task in TASKS.md. Inspect src/runtime.c,
src/publication.c, src/connection.c, src/index-client.c and src/test.c.
Implement the local HTTPS delayed-response regression before changing runtime
ownership. Establish two channels, hold an ordinary signaling response,
verify bidirectional TCP and separate UDP traffic using bounded deadlines,
and demonstrate the baseline failure after the fixture confirms the held
response.

Keep the regression isolated and deterministic. Record the implementation
revision and actual native and Wine results before proceeding with the
signaling isolation implementation.

## Validation

The earlier review passed KCS and checked ZIP integrity. Loopback
restrictions and Wine startup prevented integration validation. No new
runtime checks have been executed for this checkpoint.

The final remediation matrix is:

```sh
kcs . && make all && make test && make test wine && \
    make test js && make test wine js && make dist all
```

Record actual results against the tested revision, distinguishing build
success from runtime execution. Real-network deployment verification is
also pending.
