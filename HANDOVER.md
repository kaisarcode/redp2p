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
    shutdown coverage is implemented. The user confirmed the full local
    validation matrix passed. Public deployment TCP and UDP echoes passed
    across separate peer networks. All planned acceptance checks passed.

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

## Validation

Local validation at the baseline regression revision passed KCS and all
21 build targets. Native and Wine each ran 71 cases: 69 passed and both
new held-poll cases failed as expected, with state=2 and bytes=3/3.

The full remediation matrix at
`5e2618af21306939c846ff6878d720b4ee1a2efc` passed as confirmed by the user.
Both native and Wine suites contain 71 cases, including the held-poll
regressions. Both cases also close one channel while a poll is
held, interrupt the HTTPS listener, restart the index, recover the
publication, open another channel and close the publisher during signaling.
The tests check survivor traffic, admission, final callbacks and the empty
index after retirement. Existing bridge and grant cleanup cases remain
part of the full suite.

The consumer password field is reserved and ignored at its existing ABI
offset. Its struct declaration is identical to the reviewed source
revision. Publisher password acceptance and rejection and password-free
consumer enrollment are covered by the passing index client cases.
The manifest repository URL is canonical, with all other entries unchanged.

The user confirmed successful completion of the full remediation matrix:

```sh
kcs . && make all && make test && make test wine && \
    make test js && make test wine js && make dist all
```

The command covers KCS, 21 build targets, the native and Wine suites,
JavaScript integration on both runtimes and all distribution targets.
Detailed output and package information were not supplied for this run.

## Deployment verification

On December 1, 2026, the user exercised the public VPS index through
redp2p.com, with Cloudflare Tunnel terminating HTTPS and forwarding
HTTP to 127.0.0.1:8001. Private STUN used the public VPS UDP port 3478.

- TCP: three successful echo exchanges of 5, 1 and 8 bytes.
- UDP: two successful echo exchanges of 13 and 20 bytes.
- The initial echo in each transport took approximately six seconds,
    including channel establishment. Subsequent exchanges succeeded
    on the established channel.
- Initial index startup failed because a Pact store ancestor permitted
    group writes. Correcting its permissions resolved the failure.
- Publisher registration initially failed because the configured trusted
    proxy address did not match the loopback origin of cloudflared.
- Private STUN initially timed out because the VPS firewall dropped
    inbound UDP on port 8001. Using the allowed UDP port 3478 resolved it.
- The first UDP discovery returned publication not found. The next
    attempt succeeded; the reason for the transient failure is unknown.

Both application transports passed between separate peer machines on
different Wi-Fi networks. The initial run had Tailscale enabled on the
consumer, so the user disabled it there and repeated both transports:

- TCP: TestTCP returned the complete 7-byte echo in about one second.
- UDP: TestUDP2 returned the complete 9-byte echo in about ten seconds.
- The consumer's initial network error was traced to EADDRINUSE on
    127.0.0.1:9000, held by the previous consumer. Stopping that process
    resolved the error. The CLI reported a generic network error.
- Discovery intermittently reported publication not found while a
    publisher attempt for the same identifier reported publication
    already active. Restarting the TCP publisher and using a fresh UDP
    identifier allowed the tests to proceed. The cause remains unknown.

The second run confirms application exchanges without Tailscale on the
consumer. IPv4 egress checks on both peers returned distinct public
addresses, and the publisher address matched the earlier VPS capture.
The representative separate-network deployment acceptance check passed.
The selected peer candidate addresses and deployed binary revision were
not recorded. The transient discovery failure and generic error
diagnostics remain documented observations.

## Automatic credential storage

The follow-up change pins libpact v1.2.0 and uses application-scoped
stores for the index, publisher and consumer. Opposing roles require
separate stores when running under one account. No environment variable
is required for standard use. The explicit libpact override remains
available for isolated tests and deployments.

A local store initialization failure now returns KC_REDP2P_ESTORE
rather than KC_REDP2P_EAUTH. The existing wire status identifiers remain
unchanged. The public UDP integration case exercises all three default
role stores with an isolated platform data base. A separate case checks
initialization failures in every role.

The libpact dependency passed KCS, all 21 builds, 17 native cases,
15 Wine cases and 15 WASM/JavaScript cases before publication. REDP2P
validation of this follow-up is pending.
