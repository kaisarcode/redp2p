# Handover

## Current objective

The libnetl v1.4.1 wakeup change is validated on the same-host RTX
bridge. The complete functional matrix passed for the librstrm v1.2.1
integration at `ff15db70`. The same-host performance comparison is
complete, including the operator's subsequent privileged live trace.
The event-driven runtime owner scheduler is implemented in this
checkpoint. Functional validation and the same-host scheduler A/B
are complete on RTX. Owner handoff tracing was not performed.
Preserve bounded resource use, authenticated direct routes,
consent deadlines, the public API and wire protocol. Work on
`slave`. Any implementation change in a dependency needs separate
authorization. Do not change KCP parameters, the protocol or the
security mechanism without its own scope.

## Repository state

- REDP2P version: 0.2.0.
- Previous performance checkpoint: `57df45c` with libnetl v1.4.1
    and librstrm v1.2.0. The integration at `ff15db70` changes only
    the librstrm pin and the handover.
- The libnetl v1.4.1 integration at `fdd1438` is now validated live.
    The documented checkpoint is `7cd3f38`; the measured executable is
    `c354f5954e991d7bdf4c14ef81362fa2da832d4228e6055676a5887b4c7a1283`.
    The same-host receiver goodput is 6.01-6.29 Mbps over 15 seconds
    and 7.70-8.39 Mbps sustained, versus 2.84-3.22 Mbps at baseline.
    Seal-to-wire p95 fell from 23.83 ms to 0.044 ms, real data-to-ACK
    p95 from 87.08 ms to 59.69 ms, and matched RTT p50 from 58 ms to
    22 ms. See [Performance diagnosis](PERFORMANCE.md#libnetl-v141-validation).
- At the previous checkpoint, dependency resolution (10), KCS, all
    21 builds, 100 native tests, 100 Wine tests and all 21 distributions
    passed. Logs are `/var/tmp/redp2p-validation-*.log`.
- libnetl v1.4.1 (`3dee742`) and librstrm v1.2.1 are published and
    pinned. The operator confirmed the complete functional validation
    matrix at `ff15db70`.
- librstrm `dc2d05da` passed KCS, all 21 builds and 20 tests each
    on native Linux and Wine. Its isolated A/B benchmark recorded
    24 exact graceful transfers, no lossless retransmissions, and
    goodput improvements of 14.6x, 3.48x, 1.83x and 1.75x for
    immediate delivery, 25 ms RTT, 50 ms RTT and 25 ms RTT with 1%
    loss, respectively. Immediate receiver ACK p95 fell from
    20.233 ms to 4.199 ms. Protocol overhead per byte remained
    approximately unchanged. The full report remains in the
    [librstrm benchmark commit](https://gitlab.com/kaisarcode/librstrm.c/-/blob/f46b9441a8479ec2e58a73596c4978bda9f9b31d/PERFORMANCE.md).
    These are isolated library results, not REDP2P throughput.
- No separate JavaScript test target is required. Native adapter coverage
    is included in the regular suite.

## Live environment

- RTX: publisher and local iperf3 server; Wi-Fi address 192.168.0.252.
- L15: consumer; Wi-Fi address 192.168.0.56.
- Both hosts are on the same LAN. RTX uses a slower 2.4 GHz USB adapter.
    Ethernet is not available for these tests.
- Index: https://index.redp2p.com, with private STUN at
    190.105.227.97:3478.
- The index is already running on the VPS. The current changes do not
    alter its wire contract.
- REDP2P is installed on PATH on the test hosts.

The original test setup uses these commands in separate terminals.

RTX:

```sh
iperf3 -s -p 5202
```

```sh
redp2p pub w476uv9p@index.redp2p.com --tcp 5202
```

L15:

```sh
redp2p con w476uv9p@index.redp2p.com --tcp 5203
```

The same-host consumer on RTX uses port 5204. Both existing RTX
peers survived the diagnostic runs. Port 5202 needs a dedicated
iperf3 server; the diagnostic instance was temporary. Retain the
publication identity across deployments.

## Observations before the latest integration

Browser traffic through REDP2P delivered only part of a working website.
Several fonts, scripts and an SVG failed to load. Network responsiveness
also degraded during the original transfers.

| Test | Result |
| --- | --- |
| Direct TCP RTX to L15 | 5.30 Mbps received |
| Direct TCP L15 to RTX | 11.3 Mbps received |
| Direct UDP RTX to L15 at 2 Mbps | 0.032% loss |
| Direct UDP RTX to L15 at 4 Mbps | 0.11% loss |
| Direct UDP RTX to L15 at 8 Mbps | 7.36 Mbps received, 0.36% loss |
| REDP2P RTX to L15 at 1 Mbps | 489 Kbps received |
| REDP2P L15 to RTX at 1 Mbps | 482 Kbps received |
| REDP2P within RTX at 1 Mbps | 1.05 Mbps received |
| REDP2P within RTX without rate limit | Control socket closed; consumer exited |

The two cross-host REDP2P measurements are from the pre-integration
revision. They measure delivered bytes during the test interval, not
directly measured UDP packet loss. The local TCP sender reported zero
TCP retransmissions, which does not measure KCP retransmissions.

The L15 UDP socket samples showed zero kernel drops and empty socket
queues. Publisher CPU sampling showed low use, but sustained transfer
activity was not established for the whole CPU capture. CPU saturation
has not been demonstrated or conclusively excluded.

## Completed changes

### UDP transport

- `834a5669`, `d891364b`: account for encrypted record overhead when
    configuring the reliable-stream MTU. Cap protected TCP datagrams at
    1232 bytes of UDP payload. Preserve application UDP datagram limits.
- A real capture after this change showed zero IPv4 fragments, compared
    with 925 fragmented datagrams before it. Throughput was still poor.
- `8ac3a797`: replace fixed-size ingress slots with a bounded FIFO
    of actual-sized datagrams. Limit the queue to 256 datagrams and 1 MiB
    of allocated storage, and dispatch at most 128 per service call.
    Add ingress burst and authenticated bidirectional bulk tests.

### Dependencies

- libnetl v1.4.0: `kc_netl_peer_set_read_credit` and
    `kc_netl_peer_grant_read` bound local TCP input. Zero credit suspends
    reads while writes and lifecycle operations remain active.
- librstrm v1.2.0: `kc_rstrm_set_read_credit` and
    `kc_rstrm_grant_read` bound application delivery. Pending records
    remain in the reliable receive window, apart from at most one
    partially consumed record. EOF follows ordered data.
- Both libraries preserve unlimited reception by default. Their
    application-facing credit operations do not change the wire format.

### REDP2P integration validated locally

- `d336ab9a`: add a private circular byte FIFO and integrate the new
    dependency APIs. TCP bridge queues are bounded by bytes rather than
    callback count. Preserve UDP datagram queues and public send semantics.
- Restore local input credit only after the reliable stream accepts bytes.
    Restore stream receive credit only after libnetl accepts destination
    output. Keep protocol datagram output separate from ordered byte
    delivery. Datagram saturation permits reliable retransmission.
- Add a bridge regression that sends and echoes 1 MiB using 16 KiB queues,
    delays the reader and checks reuse of the same consumer listener.
- `a35b15c9`: preserve explicit PAKE confirmation rejection through
    enrollment cleanup. A failed channel or canceled rendezvous must not
    terminate the whole consumer. Preserve automatic listener release
    for an explicitly rejected shared secret.
- The exact cause of the previously observed process exit was not
    captured. The credit changes address confirmed queue limitations;
    the authentication change addresses an independent failure path.

## Confirmed live diagnosis

RTX reverse TCP delivered about 2.8-3.1 Mbps over 15 seconds, rising
to about 5.24 Mbps in the final second. Bulk UDP used the Tailscale
address via the Linux local route on `lo`. The KCP congestion window
grew from one segment to around 60, then the configured 64-segment
send window became limiting. Real data-to-ACK feedback took around
65-74 ms median. In a steady trace, sealing-to-UDP-send delay alone
was 15.64 ms median and 23.82 ms p95, versus 0.012 ms median for
loopback transfer into the receiving UDP worker. The isolated
libnetl experiment reduced enqueue-to-wire p95 from about 24 ms
to 0.10 ms by supplying a separate readable wakeup. An unchanged
librstrm pair reproduces the rate difference when controlled
delivery delay is added to the harness.

The measured send/receive gap is primarily buffered accepted bytes.
At timed receiver reset the bridge discarded data that could no
longer drain to that receiver, including a full 1 MiB ring and
about 4 MiB in librstrm admission. Finite 8 MiB transfers with
directional EOF verified exact delivery in both directions. The
early control closures and timeout outliers remain open.

Pact still does persistent lookup and a Noise K exchange per
record. `b7e9116` removed the duplicate `kc_pact_size` call in
REDP2P's datagram receive path. X25519 dominates the owners'
on-CPU samples; total protection occupied about 21-25% of their
wall-time budgets during the steady sample. A Pact session is
an unvalidated alternative, not the next implementation objective.

## Next implementation and validation

The authorized libnetl wakeup change is published as v1.4.1.
The isolated RTX UDP benchmark measured p95 of 0.130-0.136 ms
across three runs of 150 samples, versus 23.42-24.17 ms before.
TCP output p95 fell from 23.887 to 0.226 ms and credit resumption
p95 from 20.286 to 0.106 ms. Two seconds of idle process CPU time
rounded to 0.000 s, versus 0.002 s before.

The private RTX bridge A/B between `57df45c` and `ff15db70`
completed three 15 s single-stream runs in each direction and one
60 s reverse run per pin. Median 15 s receiver goodput rose from
6.205 to 13.014 Mbps forward and from 6.151 to 13.141 Mbps reverse.
The 60 s reverse rate rose from 8.319 to 13.876 Mbps. Combined peer
CPU in the matched steady window rose from 0.823 to 0.840 CPU s/MiB.
All eight finite 8 MiB trials delivered the exact payload and
directional EOF. See the [librstrm v1.2.1 integration checkpoint](PERFORMANCE.md#librstrm-v121-integration-checkpoint).

The subsequent [operator trace](PERFORMANCE.md#live-v121-operator-trace)
confirmed ACK generation p95 of 4.738 ms (formerly 31.70 ms),
complete feedback p95 of 37.681 ms (formerly 59.69 ms), emit to
seal p95 of 21.864 ms and ACK return p95 of 28.620 ms. Both
owners still sleep approximately 5.054 ms per periodic wait.
Their CPU utilization is 72.3% and 63.5%. No duplicate KCP data
sequence was observed among 50,073 emissions. Shaped loss and
cross-host validation remain open.

## Authorized implementation

The scheduler implementation is based on source checkpoint `8ec245ec`
(documented at `e013ae90`). The private wake event coalesces worker
notifications, and the owner waits for the earliest actionable deadline.
The steady periodic sleep is removed; synchronous establishment and
final close drains retain their previous cadence. The scope below is
implemented and validated with the functional matrix and same-host A/B.

- Replace unconditional steady owner sleeps in src/runtime.c
    with coalesced event notifications and deadline-driven waits.
    Preserve synchronous open and close-drain behavior.
- Inspect src/stream.c and src/transport.c for worker-to-owner
    notifications. Cover transport ingress/errors, stream output,
    receive, EOF, disconnect, local endpoint callbacks and public
    send/shutdown/close. Use private interfaces only.
- Handle bounded batch continuation (runtime 16, stream 64,
    ingress 128), backpressure and blocked output retries without
    busy loops. Maintain fairness across channels.
- Preserve monotonic deadlines for publication renewal/recovery,
    index polling, STUN, rendezvous, probes, consent, management
    and UDP idle expiry. Inspect the corresponding module contracts.
- Preserve signaling_progress established-channel service,
    reentrancy guard and active-channel exclusion during signaling.
- Prevent lost wakeups, lock inversion and lifetime races.
    local_output holds the runtime mutex across stream/netl calls;
    avoid reverse lock acquisition in worker notifications.
    Join callback producers before destroying notification state.
- Keep Pact, KCP configuration, dependencies, API/ABI, wire
    protocol, security policy and queue limits unchanged.
- Add portable regression coverage for wakeups, bounded work,
    backpressure, concurrency, maintenance and safe shutdown.
    Keep existing tests and standard test output intact.

The existing 5 ms service cadence is retained only for pending STUN
transactions and blocked output without a dependency readiness event,
including reliable-stream send admission and UDP output. The pinned
libraries do not expose those deadlines or capacity notifications.
TCP destination pressure resumes from the existing drain callbacks.
A full runtime, stream or ingress batch requests another bounded pass;
channel traversal rotates between passes. Notification state is released
after callback producers have joined. Two regression cases exercise
coalescing, monotonic waits, idle publication renewal, concurrent
transfer and graceful shutdown. The ingress burst case also verifies
128-datagram continuation and FIFO delivery. Existing pressure, consent,
management, held-signaling and self-close tests remain in the suite.

KCS, all builds, both test suites and distributions passed on RTX.
The private same-host A/B against ff15db70 measured 13.144 to 18.012
Mbps forward and 13.211 to 17.545 Mbps reverse (15 s medians). The
60 s reverse rate went from 13.911 to 17.756 Mbps (+27.6%).
Sustained reverse CPU cost was 0.832 to 0.821 CPU s/MiB. Established
idle CPU for both peers was 0.58 to 0.39 s in 30 s. Exact 8 MiB
delivery with both EOFs was 4/4 at baseline and 3/4 with the
scheduler in the timed fixture; the candidate's first forward trial
reset. The independent finite recheck passed 8/8. See
[Runtime scheduler A/B on RTX](PERFORMANCE.md#runtime-scheduler-ab-on-rtx).
No handoff latency, KCP retransmissions or WAN behavior was measured.

Local checkout: /home/kaisar/work/kaisarcode/kcbin/redp2p.
The private scheduler A/B used unprivileged measurement and did
not require tracefs. The operator can run the existing privileged
trace separately if packet-level handoff measurements are needed.
Retain publication w476uv9p@index.redp2p.com and leave other
publications alone. Verify peer executable hashes before tracing.

```sh
git pull --ff-only origin slave
kcs . && make all && make test && make test wine && make dist all
```

Use make deps when dependency resolution is needed. Optional
make test valgrind exists but has no reported result here.

## Scheduler fixture follow-up

The operator's first RTX run at 3d81161 passed KCS and all 21 builds,
then failed the Linux management and TCP bridge pressure cases. A
repeat of the original full native suite passed the management case
and reproduced only the bridge pressure case. The management case
also passed isolated reruns before edits; the precise original
failure was not captured.

The bridge reproduced after the 1 MiB echo and directional EOF, during
the second channel's signaling. Tracing showed that the slow transfer
placed that attempt at the publisher's first private STUN rotation
(about 15 seconds from startup). The second connection also failed in
a diagnostic run using the previous periodic runtime loop. Configure
the same small receive buffer before connect, so window negotiation
sees it, rather than shrinking the buffer after the handshake. Keep
the payload, bridge limits, delayed reader and same-listener reuse.
Five isolated trials with this fixture passed in about four seconds
each on RTX.

The management fixture now waits for both publisher admission
callbacks before sending its first best-effort UDP datagrams. It
retains the original payload and management assertions and reports
separate phases for consumer open, snapshots, admission and exchange.
These adjustments are test-only. Production scheduler, dependencies,
wire protocol, authentication and route consent are unchanged.

RTX validation with the fixture changes passed three isolated repeats
each of cases 86 and 92. The first complete native run with the changes
passed both cases but failed unchanged case 80 (concurrent UDP
transfer). Case 80 then passed 15 isolated diagnostic runs and an
instrumented full native run. Its earlier intermittent failure was
not reproduced or assigned a cause, and the case was left unchanged.

The final standard gate passed: KCS, all 21 builds, 102/102 native
tests, 102/102 Wine tests and all 21 distributions. All distribution
ZIPs passed their integrity check. No production code, dependency,
release or tag changed. These runs were functional validation; the
same-host A/B is documented separately in PERFORMANCE.md.

Evidence on RTX: final-build.log, final-native.log, final-wine.log,
final-dist.log and final-artifacts.log in the redp2p-scheduler-PGwozp
subdirectory of the operator's Codex dump directory.

## Working conventions

Commit directly to the authorized repository and branch. Do not deliver
patch files or change unrelated dependencies, branches, tags or releases.
The operator validates builds on their local environment. Maintain this
handover with verified progress and explicitly distinguish hypotheses,
implemented changes and validated results.
