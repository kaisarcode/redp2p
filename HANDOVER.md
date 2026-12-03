# Handover

## Current objective

Resolve TCP bridge throughput degradation and connection termination under
load. Preserve bounded resource use, authenticated direct routes, consent
deadlines, the existing public API and the wire protocol. Work on the
`slave` branch. Do not publish a new REDP2P release until validated.

## Repository state

- REDP2P version: 0.2.0.
- Last fully validated implementation: `a35b15c9`. Native and Wine
    suites passed 100 tests each on 2026-12-03, including the sustained TCP
    pressure and listener reuse regression. KCS, all 21 builds and all
    21 distributions passed.
- Live throughput validation of the new integration remains pending.
- libnetl v1.4.0 and librstrm v1.2.0 have been validated, pushed and tagged
    by the operator. Their new versions are pinned in the REDP2P manifest.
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

The same-host consumer on RTX uses port 5204. It terminated during
the unlimited throughput test and must be restarted before reuse.
Check and stop any surviving old processes before installing and
starting the updated binaries. Retain the same publication identity.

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

## Live validation after backpressure integration

Both hosts have the rebuilt binaries installed. RTX publisher and local
consumer were restarted. Unlimited reverse iperf3 transfers through port
5204 now complete and the listener accepts subsequent connections.

| RTX reverse transfer | Receiver bitrate |
| --- | --- |
| REDP2P, 15 seconds | 2.87 Mbps |
| REDP2P, 60 seconds | 3.83 Mbps |
| REDP2P, 20 seconds with CPU sampling | 3.46 Mbps |
| Direct TCP, 15 seconds, port 5202 | 51.3 Gbps |

The REDP2P transfer ramps up and reaches 5.24 Mbps, with occasional
drops and recovery in the 60-second run. It remains far below direct
TCP performance. The local process termination was not reproduced.

CPU sampling during the 20-second run showed two principal threads
reaching 27.5% and 20.5% of one core, with other workers around 1%
or less during the observed transfer. Sampling ended early relative
to the transfer because rendezvous preceded the iperf3 interval.
No CPU saturation was demonstrated. The record path calls Pact seal
for each outgoing record and Pact size and unseal for each incoming
record. Profile actual hot functions before changing cryptography,
KCP or transport timing.

## Confirmed per-datagram Pact overhead

A 40-second syscall capture during a 30-second reverse transfer
recorded 294936 openat, 294125 close, 325053 fstat, 286742 geteuid
and 213 clone3 calls, with 6985 sendto calls. Instrumented receiver
throughput was 1.15 Mbps. A separate openat capture confirmed repeated
directory traversal of both Pact stores and their peer/local UID files,
plus 3359 opens of /dev/urandom. The latter transfer received 2 MiB
in 15 seconds. Instrumentation affects throughput.

Source inspection confirmed that the existing Pact message API reloads
persistent credentials and performs a fresh Noise K exchange per message.
REDP2P also called kc_pact_size before kc_pact_unseal on complete UDP
datagrams, duplicating authenticated length processing and X25519 work.
The latter operation already rejects any mismatch between the authenticated
length and the exact supplied protected size.

The REDP2P record decoder now calls only kc_pact_unseal. Extend the record
regression to reject appended bytes before accepting the original record.
This optimization preserves wire compatibility and persistent revocation
semantics. It has not yet been validated locally.

The remaining architectural issue requires a distinct Pact session
facility: authenticate fresh ephemeral session keys using confirmed
contracts, retain directional symmetric keys in an explicitly owned
session and protect independent datagrams without persistent storage
or asymmetric cryptography in the hot path. Define nonce uniqueness,
replay handling, transcript binding, expiry, revocation and secure
key disposal before implementation. Keep the existing message API
for standalone messages and index signaling. No libpact changes yet.

## Next validation

Local validation completed successfully at `a35b15c9` using:

```sh
git pull --ff-only origin slave
make deps && kcs . && make all && make test && make test wine && make dist all
```

All 100 tests passed in both native and Wine environments. The new
bridge bulk regression passed in both suites.

Then deploy the rebuilt binary to RTX and L15. Restart the publisher and
consumers using the same publication address. Run diagnostics one at a
time, specifying the host for each command.

1. First repeat the previously failing unlimited TCP transfer within RTX.

    ```sh
    iperf3 -c 127.0.0.1 -p 5204 -t 15 -R
    ```

2. Confirm the consumer survives and accepts subsequent connections.
3. Repeat both directions between RTX and L15 at 1 Mbps.

    ```sh
    iperf3 -c 127.0.0.1 -p 5203 -t 15 -R -b 1M
    ```

    ```sh
    iperf3 -c 127.0.0.1 -p 5203 -t 15 -b 1M
    ```

4. Measure unrestricted transfer across the LAN, then retry the website
    and its concurrent resource requests.

If throughput remains low, inspect actual KCP RTT, window utilization,
retransmission counts, queue occupancy and service timing under load.
The 20 ms KCP update interval, 25 ms network poll timeout, runtime
scheduling, per-record Pact cost and concurrent rendezvous operations
are investigation candidates, not established causes. Compare captures
against the direct LAN baseline. Add realistic latency and loss tests
before changing transport scheduling or increasing queue limits.

## Working conventions

Commit directly to the authorized repository and branch. Do not deliver
patch files or change unrelated dependencies, branches, tags or releases.
The operator validates builds on their local environment. Maintain this
handover with verified progress and explicitly distinguish hypotheses,
implemented changes and validated results.
