# REDP2P remediation handover

## Current checkpoint

- Repository: [REDP2P](https://gitlab.com/kaisarcode/redp2p).
- Development branch: `slave`.
- Reviewed source revision: `be6ea55bbadf354441cc78a0f0418c66318dd461`.
- Planning revision: `9e02e1ee2fb2b50ec1f9c87bf3013a52898270a2`.
- Validated regression revision: `c4a0caad77ffe89feaca305a91abe0c3dae9bca5`.
- Manifest version: `0.1.0`.
- State: signaling isolation implemented, full 71-case suite restored,
    consumer options contract and manifest corrected. Recovery and
    shutdown coverage is implemented. Local validation remains pending.

Confirm the current branch head before changing files. The current
tracking documents are [PLAN.md](PLAN.md) and [TASKS.md](TASKS.md).

## Preserved contracts

Preserve the C ABI, CLI, JavaScript interfaces, wire encodings, dependency
pins and build entry points. Peers use verified HTTPS for index signaling
and Pact for direct channels. Preserve the private STUN and direct UDP
deployment model, admission and queue bounds, TCP ordering and directional
EOF, UDP datagram boundaries and callback lifetime.

The manifest pins libb64 v1.0.1, libhttp v1.0.1, libkv v1.0.1,
libnetl v1.2.1, libpact v1.1.0, libpow v1.0.1, librstrm v1.1.0,
libstun v1.0.1 and libtls v1.0.2.

## Signaling isolation

The private index client runs blocking HTTPS exchanges and proof solving
in one joined job at a time. The runtime owner continues established
peer I/O and callbacks while the job is active. STUN mapping waits use
the same progress callback without moving socket ownership. The current
pending channel is excluded from nested service. The owner serializes
grant operations and consumes each completion before issuing another
operation. There is no unbounded job queue or late independent completion.
Initial direct consumer open remains synchronous. Runtime teardown stops
progress and joins active work before releasing owned state.

## Pending work and validation

Local validation at the baseline regression revision passed KCS and all
21 build targets. Native and Wine each ran 71 cases: 69 passed and both
new held-poll cases failed as expected, with state=2 and bytes=3/3.

The new revision must pass both held-poll cases without weakening the
original assertions. Both cases also close one channel while a poll is
held, interrupt the HTTPS listener, restart the index, recover the
publication, open another channel and close the publisher during signaling.
The tests check survivor traffic, admission, final callbacks and the empty
index after retirement. Existing bridge and grant cleanup cases remain
part of the full suite.

The consumer password field is reserved and ignored at its existing ABI
offset. The manifest repository URL is canonical, with all other entries
unchanged. The reviewed Linux x86_64 artifacts require glibc 2.38; this is
the provisional baseline pending symbol and runtime verification described
in [doc/build.md](doc/build.md). Verify the actual compiler and sysroot.

Run the full remediation matrix:

```sh
kcs . && make all && make test && make test wine && \
    make test js && make test wine js && make dist all
```

Record actual results against the tested revision. Cross-compilation
does not establish runtime compatibility. Real-network deployment
verification and execution on the selected glibc runtime are pending.
