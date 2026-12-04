# Handover

## Current objective

Reduce TCP feedback delay, starting with the measured libnetl UDP
output wakeup gap. Preserve bounded resource use, authenticated direct
routes, consent deadlines, the public API and wire protocol. Work on
`slave`. Any implementation change in a dependency needs separate
authorization.

## Repository state

- REDP2P version: 0.2.0.
- Last fully validated implementation: `a35b15c9`. Native and Wine
    suites passed 100 tests each on 2026-12-03, including the sustained TCP
    pressure and listener reuse regression. KCS, all 21 builds and all
    21 distributions passed.
- The live diagnostic checkpoint is `b7e91169025624b5e28ae5a476d025becdb43785`;
    the installed RTX peers and a scratch native rebuild matched byte for
    byte. See [Performance diagnosis](PERFORMANCE.md) for the measurements,
    dependency commits, and remaining gaps.
- libnetl v1.4.1 and librstrm v1.2.0 are published and pinned in the
    REDP2P manifest. The libnetl wakeup implementation passed 30 native
    and 30 Wine cases and the 21-target build matrix before versioning.
    REDP2P integration at `fdd14380` passed dependency resolution,
    KCS, all 21 builds, 100 native tests, 100 Wine tests and all 21
    distributions. Live performance validation remains pending.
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

Validate the dependency-only REDP2P integration and repeat the
original same-host reverse iperf3 test. Measure receiver goodput,
KCP feedback delay and remaining owner-pass and ACK timing before
changing any REDP2P runtime or KCP defaults. Keep graceful-drain and abort
accounting independent of throughput acceptance. See
[implementation objectives and acceptance criteria](PERFORMANCE.md#implementation-objectives-and-acceptance-criteria).

The original full native/Wine matrix passed at `a35b15c9`. The
current checkpoint is runtime diagnostic and documentation evidence,
not a new release validation. Repeat the build/test matrix before
any release and validate RTT, loss and concurrency between RTX
and L15 once a change is under test.

## Working conventions

Commit directly to the authorized repository and branch. Do not deliver
patch files or change unrelated dependencies, branches, tags or releases.
The operator validates builds on their local environment. Maintain this
handover with verified progress and explicitly distinguish hypotheses,
implemented changes and validated results.
