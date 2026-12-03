# REDP2P performance diagnosis

## Findings

The RTX same-host TCP bridge is limited by KCP's effective flight
window and the time it takes to recycle that window. During startup,
KCP runs in congestion avoidance almost immediately and grows its
window slowly. Late in the run, the configured 64-segment send window
becomes the limit. Both limits are amplified by userspace feedback
delay: bulk UDP traveled on Linux `lo`, but data and ACKs waited for
REDP2P owner passes, libnetl polling, and KCP flushes.

- A 15-second reverse run delivered **2.936 Mbps**, increasing from
    **0.70 Mbps** in the first three seconds to **4.89 Mbps** in the
    last three, with a final second at about **5.24 Mbps**. The sender's
    KCP window grew from 1 to about 60 segments, with no KCP
    retransmissions in that run. The receive window did not close.
- In a 35-second reverse run, the median full-size datagram waited
    **15.64 ms** from record sealing to `sendto`, versus **0.012 ms**
    from `sendto` to the receiving `recvfrom`. The median data-to-ACK
    feedback time was **73.7 ms** in the 20-second steady sample.
- Pact is substantial serialized work, about **25% of the publisher
    owner's wall-time budget** and **21% of the consumer owner's** in
    the steady sample, including ACKs. Neither owner saturated. Over
    70% of on-CPU samples on each owner landed in X25519 field
    arithmetic. Persistent credential lookup is measurable, but a warm
    ext4-to-tmpfs comparison barely changed the isolated cost.
- The sender's iperf3 count includes bytes accepted by its local TCP
    socket. A large backlog is spread across the two local TCP sockets,
    the REDP2P byte ring and librstrm's admission FIFO. When the
    time-limited reverse iperf3 client stopped, its data socket reset
    and the bridge closed with accepted bytes still pending. A
    separate finite 8 MiB transfer with directional EOF delivered
    every byte and the correct digest, twice in each direction.

## Build and environment

Measured on RTX on 2026-12-03, Debian 13.8, Linux
`6.12.118+deb13-amd64`, x86-64, Ryzen 7 5700 (8 cores, 16 logical
CPUs), GCC 14.2.0, CMake/Ninja Release, `-fPIC -O3 -DNDEBUG`.
iperf3 was 3.18. The executable is an unstripped PIE, using a merged
static archive for REDP2P and its dependencies and dynamically linked
to the system C runtime. The test peers ran at nice 0 with the CLI
defaults and `amd-pstate-epp` in `powersave`. Linux TCP used CUBIC,
with `tcp_rmem` 4096/131072/6291456
and `tcp_wmem` 4096/16384/4194304 bytes; sampled UDP socket receive
and transmit limits were 212992 bytes each.

The clean source was `b7e91169025624b5e28ae5a476d025becdb43785` on
`slave`, version 0.2.0. A scratch native rebuild from those source
files and the staged dependency archives matched both running process
images and the CLI on `PATH` byte for byte:
`2f22dbd9d3dd9864f1d0e4e8d7bc4e4cc11c29f812ffb68ee155bbad187fdf54`.
Each staged archive matched the native artifact in its clean,
tag-matched checkout. Independently replaying the Release Ninja
compiler and archive commands with all outputs redirected to a
scratch directory reproduced all ten staged dependency archives
byte for byte (`rebuild-deps.sha256`).

| Dependency | Pin | Checkout commit |
| --- | --- | --- |
| libb64 | v1.0.1 | `2d21e514bf0ae74c23c9b47c2db708f0ce609b1c` |
| libhttp | v1.0.1 | `720ff246e5a94253ac0920eb99aeff3ef84a3a82` |
| libkv | v1.0.1 | `af85a47914022a265f6ffed7c856e3711085b937` |
| libnetl | v1.4.0 | `4355a89f881edc1c79cc41251219e34867ad09f9` |
| libpake | v0.1.1 | `1abff4ea08643404d354f9ba90fc11fe314b8419` |
| libpact | v1.4.0 | `1739c3d428cf1c20d66afcaa3160e7d566632d4c` |
| libpow | v1.0.1 | `3e1b8ca5ad2b4aa6fd7017fa58cd179d1d44f20c` |
| librstrm | v1.2.0 | `53f51f1eeb3f9721c52fec5de2cf36cd0019638d` |
| libstun | v1.0.1 | `d4261ef20c870ab9cdbfeaa08328c8e83617391b` |
| libtls | v1.0.3 | `9f94821cfa1161d97cc80730019a707ed590fa88` |

KCP and Monocypher are vendored in the pinned librstrm and libpact
trees, respectively (`0df87924b5819b3422ee48b2c890b1797376178f` and
`da7016e5bd7a0f8325db4321a2ac950c6d18d8fe`).

## Baseline and network path

The publisher (PID 3165) and consumer (3176) were already serving
`w476uv9p@index.redp2p.com`, with the consumer bound to `127.0.0.1:5204`.
The only existing iperf3 server listened on 5201; the measurements used
a temporary iperf3 server on `127.0.0.1:5202`. Forward means consumer
to publisher. Use receiver goodput for comparison. With iperf3
reverse mode the client JSON reports receiver-side intervals; use
server output for forward receiver-side intervals.

```sh
iperf3 -s -B 127.0.0.1 -p 5202
iperf3 -J -c 127.0.0.1 -p 5202 -t 5
iperf3 -J -c 127.0.0.1 -p 5202 -u -l 1000 -b 1G -t 5 -R
iperf3 -J -c 127.0.0.1 -p 5204 -t 15 -R
iperf3 -J -c 127.0.0.1 -p 5204 -t 35 --get-server-output
iperf3 -J -c 127.0.0.1 -p 5204 -t 15 -P 4 -R
ss -tinmp '( sport = :5202 or dport = :5202 or sport = :5204 or dport = :5204 )'
ss -uanmp
ip route get 100.124.100.115
sudo tcpdump -i any -s 80 -w route.pcap 'udp port 56175 or tcp port 5202 or tcp port 5204'
```

| TCP path, data duration and streams | Forward receiver goodput | Reverse receiver goodput |
| --- | --- | --- |
| Direct, 5 s, one | 44.49-48.08 Gbps (3/3) | 44.20-46.71 Gbps (3/3) |
| Direct, 5 s, four | 157.46-185.27 Gbps (3/3) | 167.71-177.21 Gbps (3/3) |
| REDP2P, 3 s, one | 1.01-1.03 Mbps (3/3) | 0.70-1.05 Mbps (3/3) |
| REDP2P, 15 s, one | 2.91-3.20 Mbps (2/3) | 2.66-3.01 Mbps (4/6) |
| REDP2P, 35 s, one | 4.21-4.57 Mbps (3/3) | 3.80-4.58 Mbps (3/3) |
| REDP2P, 15 s, four | 8.40-9.06 Mbps (3/3) | 7.13-7.76 Mbps (2/3) |

Ranges are min-max, with successful runs over attempts. Reverse
35 s values in the table are uninstrumented; profiler runs are
reported separately. Failures included unexpected
control closure and client timeouts; they are recorded in the JSON,
not averaged in as zero-goodput runs. Some timed-out bridge attempts
left the iperf3 server busy, so the direct TCP repetitions used a
fresh instance on 5202 after the bridge series. The earlier 51.3
Gbps direct result is from the previous RTX checkpoint. Higher
aggregate goodput with four streams is consistent with independent
KCP windows sharing the owners and sockets.

The 15-second capture run took **40.92 s** end to end. Control and
bulk use separate TCP sockets and separate rendezvous; the bulk SYN
to the consumer was answered in **11 us**, but the publisher did not
open its corresponding local service socket for **12.81 s**. Across
the 15-second capture and lighter probe runs, wall time less the
receiver interval was **25.92 s** and **9.98 s**, respectively; that
difference includes both rendezvous, iperf negotiation and teardown.
It is excluded from iperf's receiver bitrate. The steady trace also
excludes early window growth.

The bulk protected flow in `route.pcap` was
`100.124.100.115:56175` (publisher) and `100.124.100.115:55729`
(consumer). Capture on `any` recorded 6,334 publisher-to-consumer
datagrams (7,714,792 UDP payload bytes) and 667 in the other direction
(341,989 bytes) on `lo`; the separate control channel used consumer
port 56110. `ip route get` reported a `local` route through `lo` for
the selected Tailscale address, so payload traversed neither Wi-Fi nor
the Tailscale tunnel. Candidate probes also tried the LAN address on
`lo` and showed the public-candidate hairpin on Wi-Fi. STUN and
public index traffic used the external path. The capture ended near the
end of the data test and does not account for all teardown traffic.

Direct UDP delivered 8.00 Mbps at an 8 Mbps offer in both directions
with zero loss. At a 1 Gbps offer, three forward runs delivered
999.49-999.67 Mbps with 0.027-0.042% loss; reverse delivered
999.11-1000.00 Mbps with 0-0.089% loss. The TCP publication rejects
UDP bridge use; iperf3 UDP also requires a separate TCP control
connection. For native REDP2P UDP, the scratch harness
`bridge-fixture.c` reuses `src/test.c`'s private TLS/index/STUN
fixture and opens a real publisher and consumer with the same native
archive and default limits. `bridge-experiment.mjs udp` sends paced
1,000-byte datagrams in both directions and counts arrivals at the end
of the offer and after 500 ms of drain. It also runs the same raw UDP
workload directly on loopback. This compares native UDP forwarding
without changing the TCP publication.

| Native UDP offer | Forward on-time goodput | Reverse on-time goodput | Loss after drain |
| --- | --- | --- | --- |
| 2 Mbps | 1.98-1.99 Mbps | 1.98-1.99 Mbps | 0% both ways |
| 8 Mbps | 7.88-7.92 Mbps | 7.90-7.93 Mbps | 0% both ways |
| 16 Mbps | 11.63-11.81 Mbps | 11.62-11.68 Mbps | 16.05-16.54% forward; 16.33-16.71% reverse |

Three 3.5-second runs per cell. The direct raw UDP reference
delivered the offered rates with zero loss after drain. In the
three 15-second 8 Mbps repeats, delivery was 7.98-7.99 Mbps forward
and 7.97-7.98 Mbps reverse, with no loss after drain. In the
fixture, the first response arrived after 1.50 s of setup. The
fixture's final cleanup of its temporary credential directory
reported an error after the UDP trials; the data counts were
obtained before shutdown.

## Bidirectional data path

Publisher and consumer roles exchange sender and receiver duties when
the test reverses. On each side the CLI main thread supervises; the
runtime owner serializes channel, route and Pact work; a libnetl
worker runs each network interface; and each admitted TCP channel
has its own librstrm worker. Publisher UDP is shared by its channels;
the consumer uses one UDP socket and worker per rendezvous/channel
and one TCP listener worker. The publisher opens one local TCP
connection/worker per admitted channel. Callback arguments and socket
peers are borrowed; queues copy their data before the caller releases
it. Paths below beginning `lib/` refer to the pinned checkouts.

| Boundary and source | Owner, limits and wakeup | Backpressure, waiting and failure |
| --- | --- | --- |
| Source kernel TCP to libnetl: `lib/kaisarcode/libnetl.c/src/libnetl.c`, `kc_netl_worker`, `kc_netl_receive_tcp`, `kc_netl_read_credit` | Local libnetl worker; nonblocking `recv`, up to 64 KiB under the socket mutex and limited by read credit. Callback runs outside the mutex. Linux TCP advertises its own receive window independently. | No credit means no `POLLIN`. The publisher's outbound TCP worker sleeps 25 ms with no interests; the consumer listener can already be in a 25 ms poll without the peer/interests. Grant changes state under the mutex without waking the worker. EAGAIN/EINTR retry, directional EOF is reported, and a reset fails the local leg. |
| libnetl callback to REDP2P send ring: `src/runtime.c`, `bridge_tcp_peer`, `service_receive`, `listener_receive`, `local_input`, `bridge_tcp_send` | Callback copies into the 1 MiB `tcp_outgoing` ring under the runtime mutex; initial credit matches ring capacity. Owner submits contiguous chunks of at most 32 KiB, at most 16 per pass, and grants credit only after successful admission. | Owner has no callback-driven wakeup. A full admission FIFO keeps the ring and credit occupied; admission is retried on later passes even when the next 32 KiB cannot fit. Output is not popped on `EBUSY`. EOF sets `write_closed`; normal FIN waits for ring drain. Disconnect can mark the channel failed before drain. |
| librstrm admission and KCP TX: `lib/kaisarcode/librstrm.c/src/librstrm.c`, `kc_rstrm_send`, `rstrm_worker`, `rstrm_feed_send_locked`; `lib/kaisarcode/librstrm.c/lib/kcp/ikcp.c`, `ikcp_send`, `ikcp_update`, `ikcp_flush` | Admission copies into a 4 MiB/4096-item FIFO, signals the librstrm condition variable. The worker owns KCP under its mutex, admits a data record of up to 32 KiB plus its type byte when `ikcp_waitsnd < 128` (can overshoot by a record), then segments at MSS 923. | Admission limit is checked before copying. KCP holds unsent and unacknowledged segments separately. Its 20 ms flush gate and effective window control emission even if there is pending work. Allocation or terminal protocol errors fail the stream; FIN and FIN_ACK are ordered KCP records. |
| KCP emits to REDP2P owner: `rstrm_kcp_output`, `rstrm_dispatch_emits`, `src/stream.c`, `output`, `redp2p_stream_service` | librstrm builds/copies an emit batch and dispatches callbacks outside its mutex. REDP2P copies into a 1 MiB/1024-datagram queue under the stream mutex; owner drains up to 64 per pass. | A full emit queue drops datagrams for KCP to recover. On route/output `EBUSY`, the owner puts the datagram back at the head. Otherwise the owner sends synchronously; errors can fail the stream. Even with downstream space, the next owner pass and preceding seals delay a queued emission. |
| Pact and UDP TX: `src/route.c`, `send_record`; `src/record.c`, `redp2p_record_seal`; `src/transport.c`, `redp2p_direct_send_until`; libnetl `kc_netl_send_until`, `kc_netl_flush_udp` | Owner seals in order and copies into the libnetl UDP output queue (1 MiB barrier). Socket worker snapshots `POLLIN` and optional `POLLOUT` before poll, then sends nonblocking under its mutex. | Pact does synchronous lookup, entropy and cryptography. Enqueue does not notify an existing poll. Poll may wait for an unrelated read or for its 25 ms timer. UDP outputs can expire against an immutable consent deadline; flush drops expired entries, retries appropriate transient failures and handles socket errors. Saturation can propagate to the stream emit retry. |
| Kernel UDP to REDP2P ingress: libnetl `kc_netl_receive_udp`; `src/transport.c`, `received`, `take`, `service` | Kernel routes on `lo` and uses normal UDP socket queues. The network worker receives one datagram per poll dispatch and copies it into a shared FIFO with 256 slots and 1 MiB allocation budget. Owner dispatches up to 128 per transport service. | No ingress callback wakeup for owner. Datagram boundaries and numeric source are retained. Oversize, full FIFO, invalid source, allocation failure and kernel receive overflow can drop UDP; KCP may recover a lost data segment. STUN can share the socket and FIFO. |
| Route/authentication to KCP RX: `src/session.c`, `redp2p_sessions_service`; `src/route.c`, `redp2p_route_input`; `src/record.c`, `redp2p_record_read`; `src/runtime.c`, `payload`; librstrm `kc_rstrm_input`, `rstrm_feed_input_locked` | Owner dispatches by clear connection ID, verifies endpoint/consent, unseals once, checks authenticated context and the 64-record replay window, and copies to the librstrm input FIFO. FIFO limit is 4 MiB/4096 items. Condition signal wakes worker; it drains input before updating KCP. | Unknown route, authentication, shape and replay failures are not forwarded. FIFO overflow silently drops an input datagram. KCP handles input, RTT updates, ACKs, send-window release and receive reassembly. ACKs wait for flush and follow the same UDP/Pact path back. |
| Reliable delivery to bridge receive rings: librstrm `rstrm_collect_receive_locked`, `rstrm_dispatch_events`; `src/stream.c`, `received`, `redp2p_stream_service`; `src/runtime.c`, `stream_event` | Delivery uses a 256 KiB credit window (or smaller configured bridge limit), including at most one partially delivered librstrm message outside KCP. Worker callbacks copy into stream byte ring; owner moves ordered data to `tcp_incoming` (1 MiB) in chunks up to 32 KiB. | Incomplete messages can wait in KCP even when the application has credit. Zero credit eventually stops draining KCP and shrinks the advertised window. Events wait for owner service; `redp2p_stream_service` handles datagram output first. EOF follows delivery of preceding records. |
| Destination TCP: `src/runtime.c`, `local_output`, `service_drain`, `listener_drain`; libnetl `kc_netl_peer_send`, `kc_netl_flush_tcp` | Owner admits up to 16 chunks of at most 32 KiB per pass into the libnetl output FIFO (1 MiB + 1 KiB per TCP peer here), then restores librstrm credit. libnetl owns the copies and drains to kernel TCP via `POLLOUT` under its mutex. | An already sleeping poll can delay the new output. Kernel short writes stay queued; `EAGAIN` waits for writability. On admission `EBUSY`, `local_blocked` waits for the drain callback. Credit reflects acceptance by libnetl, not the destination read. Socket errors or abort drop remaining output. Normal directional shutdown orders local FIN after output. |

`src/runtime.c:worker` sleeps for 5 ms after a pass; it services
publication, UDP ingress, then per-channel stream and local I/O.
`src/index-client.c:run_job` moves index exchanges/PoW to temporary
workers and calls `signaling_progress` between 5 ms sleeps. The
publisher progresses admitted channels inside long index polls; the
progress callback skips the outer active channel to avoid reentry.
Do not charge the inclusive wall time of `publication_service` on top
of the work already measured in these nested service calls.
`src/route.c` schedules consent every 5 s, with a 15 s validity
deadline and 250 ms retry; STUN mapping refresh and startup jobs are
separate from payload. Mutex handoffs serialize state and copies.
The observed steady-state delays were intentional sleeps and
poll timeout waits, not waiting to be scheduled on a runnable CPU.

## Window, feedback and scheduling measurements

The configured KCP mode is `ikcp_nodelay(kcp, 0, 20, 2, 0)`: 20 ms
interval, normal RTO (100 ms minimum), fast retransmit threshold 2,
congestion control enabled. `ikcp_flush` limits sequence span by
`min(cwnd, snd_wnd, rmt_wnd)`. `ikcp_input` grows `cwnd` on an
advancing send UNA; the initial slow-start threshold is 2.
`ikcp_update` may run often, but normally only a due flush emits data
or ACKs. RTT estimates use the KCP clock value last set by update;
the integration calls input before update. Use timestamped data and
ACK events for real feedback time, alongside the smoothed estimator.

| Seconds of 15 s reverse trace | Mean `cwnd` sampled at flush | `cwnd` at end of slice | Receiver Mbps |
| --- | ---: | ---: | ---: |
| 0-3 | 11.8 | 20 | 0.70 |
| 3-6 | 26.0 | 32 | 2.45 |
| 6-9 | 36.3 | 42 | 3.15 |
| 9-12 | 46.3 | 52 | 3.50 |
| 12-15 | 56.1 | 60 | 4.89 |

There was data queued for KCP throughout the 35-second reverse run.
In seconds 15-35, median unsent KCP queue was 97 segments at flush
(p95 144, max 162), and unacknowledged send buffer was median 49,
p95/max 64. `cwnd` median was 66, max 84 in that sample; advertised
receive window had median 110 and never reached zero. The receiver
had median 18, max 36 queued receive segments and zero out-of-order
receive-buffer entries at sampled flushes. There were no zero-window
probes. The 15-second trace had 6,319 first `PUSH` sequence numbers
and no repeats. The longer trace had 10 repeats (8,771 KCP payload
bytes); the KCP timeout `xmit` counter reached 10. No additional
fast retransmissions were observed in the trace. Retransmission is
therefore not needed to explain the initial ramp. The long run's
timeout was a delayed ACK: original segments 9854-9863 reached
the consumer after about 51-54 ms. The consumer emitted their
cumulative ACK after another 21 ms. That ACK took about 48 ms
to reach sender KCP, arriving 122 ms after segment 9854 was
emitted and about 6 ms after the timeout resend. The next flush
sample showed `cwnd=4`, down from 80 immediately before the
retransmissions. This demonstrates a throughput dip driven by the
feedback-delay tail without loss of those original data packets.
Over 20 seconds the
receiving worker emitted about 49 ACK-led UDP datagrams/s; KCP packs
multiple 24-byte ACKs per datagram, with median 5 and p95 48 ACKs
pending at flush. Timing matches involving ACKs use the first member
of each datagram, so they do not characterize every member.

All latency entries below are p50 / p95 / p99 / max, in ms, for the
35-second kernel trace's 20-second steady sample unless specified.
Full-size data stages were matched in FIFO order; mismatched or
incomplete tails at teardown are excluded. KCP data and ACK events
were separately matched by header fields. Percentiles across stages
must not be added.

| Boundary or timer | Distribution (ms) |
| --- | --- |
| Publisher / consumer `ikcp_update` gaps | 3.31 / 20.36 / 20.43 / 20.68; 0.29 / 10.67 / 20.33 / 20.72 |
| Publisher / consumer `ikcp_flush` gaps | 20.39 / 28.68 / 31.98 / 36.26; 21.79 / 29.87 / 37.10 / 39.42 |
| KCP emit to start of seal | 7.77 / 17.15 / 20.96 / 26.99 |
| Seal to UDP send (from seal return) | 15.64 / 23.82 / 24.91 / 25.57 |
| UDP `sendto` entry to receiver `recvfrom` completion | 0.012 / 0.135 / 0.297 / 0.416 |
| UDP receive to start of unseal | 7.30 / 16.16 / 18.86 / 23.50 |
| Unseal return to receiver KCP input | 0.008 / 0.030 / 0.188 / 0.605 |
| Full data path, KCP emit to remote KCP input | 32.45 / 42.80 / 46.61 / 55.10 |
| Remote data input to ACK flush | 20.68 / 27.95 / 36.50 / 39.15 |
| ACK emit to sender KCP input | 25.79 / 35.06 / 46.90 / 49.07 |
| Data emit to its ACK input | 73.70 / 92.47 / 103.32 / 122.00 |
| Smoothed sender RTT / deviation / RTO | 62 / 74 / 82 / 86; 8 / 20 / 29 / 39; 100 / 142 / 175 / 213 |
| Source credit leaves zero to next observed read | 12.75 / 23.75 / 24.72 / 25.08 (whole transfer) |
| Destination libnetl admission to TCP `sendto` | 11.71 / 23.49 / 25.03 / 25.40 |

The KCP stream MSS is 923 B (947 B KCP datagram, 1232 B protected
UDP payload). At 64 full segments and 74 ms real feedback the
idealized ceiling is **6.39 Mbps**. Using 92 ms gives **5.14 Mbps**.
Actual sustained intervals commonly deliver about 4-6 Mbps, with
one-second batching spikes. These ceilings assume full use at ACK
arrival; with a flush-period refill delay, several flushes per
feedback round can be idle even when KCP has queued work. For
example, 36 segments at 65-85 ms imply 3.1-4.1 Mbps before refill
and partial-segment/record costs, versus 3.15 Mbps measured in the
middle of the ramp. The first slice includes startup and message
reassembly; there is no single steady-state window for a 15-second
average.

The `kernel.trace` sample includes TIDs 3173 and 3180 (owners),
3166 and 10317 (data UDP), 10414 and 10413 (data librstrm),
10415 (source TCP) and 3179 (destination TCP). In the 20-second
window, the following CPU fractions are for individual logical
CPUs, with per-thread competing waits rather than additive totals.

| Thread | CPU time | Switches out | Off-CPU p50 / p95 (ms) | Runnable delay p50 / p95 / p99 (us) |
| --- | ---: | ---: | --- | --- |
| Publisher owner | 5.166 s (25.8%) | 3720 | 5.07 / 5.38 | 4 / 11 / 19 |
| Consumer owner | 4.433 s (22.2%) | 3167 | 5.07 / 5.40 | 5 / 11 / 21 |
| Publisher / consumer UDP | 0.130 / 0.109 s | 953 / 4345 | 25.07 / 25.36; 0.004 / 25.08 | 4 / 11 / 18; 2 / 7 / 11 |
| Publisher / consumer librstrm | 0.086 / 0.163 s | 1915 / 13788 | 8.56 / 20.34; 0.28 / 12.59 | 4 / 9 / 12; 2 / 5 / 9 |
| Source / destination TCP | 0.019 / 0.029 s | 799 / 798 | 25.07 / 25.35; 25.07 / 25.37 | 4 / 9 / 16; 5 / 11 / 11 |

Publisher ingress service ran 144 passes/s and stream service
288 calls/s across the control and bulk channels; consumer ingress
and stream each ran 302 calls/s across those channels. The
publisher's stream-service p50/p95/p99/max were
0.002/5.92/16.78/22.73 ms; consumer ingress was
0.002/4.20/14.32/19.14 ms. Owner nanosleep elapsed about 5.08 ms
median on both sides. In the steady sample, publisher UDP made
2,397 polls in 20 s, accumulating 19.84 s of poll elapsed;
consumer UDP made 14,257, accumulating 19.89 s. The publisher's
12,888 UDP sends totaled 15.70 MB; the consumer's 991 reverse
sends totaled 0.591 MB. Bulk wire payload is consequently about
6.28 Mbps outbound plus 0.24 Mbps return in that window, versus
about 4.71 Mbps of data passed to destination TCP. On the
destination, 359 32 KiB writes were accepted and sent in full,
with no application-level send rejection in that sample. Remaining
reliable delivery credit observed immediately before each grant
was 192-224 KiB. TCP output
syscall median was 34 us; time in `sendto` was about 13 ms total
over 20 s. These worker budgets overlap.

The independent 25 s `queues.trace` trial delivered 3.355 Mbps.
Post-enqueue record counts, measured inside the queue locks,
were p50/p95/p99/max 12/40/49/61 on the publisher emit queue and
12/40/48/56 on the consumer ingress queue; high-water bytes were
57,308 and 76,138, respectively. On the ACK path, the consumer
emit and publisher ingress peaks were 3 and 4 records. The owner
dispatched at most 61 emits and 56 received route records in any
observed pass, below the respective 64 and 128 budgets. No enqueue
drop at these two REDP2P queues or libnetl output rejection was
observed. Route returns were delivery or expected non-payload
handling; no error return was observed in the bulk slice. UDP
`RcvbufErrors` and `SndbufErrors` did not increase over that run.
Local socket samples were usually empty for UDP; this leaves
short bursts and behavior in other runs possible.

At the two main queue insertion sites, publisher emit lock
acquisition was 1/2/3/17 us and in-lock work 2/3/5/16 us;
consumer ingress was 1/2/3/84 us to acquire and 2/4/6/25 us
held (p50/p95/p99/max). These measurements include breakpoint
collection overhead and bracket lock entry to the unlock path
only. They explain neither the millisecond-scale handoff delays
nor a hard dispatch ceiling at these rates.

## Byte accounting and shutdown

The 15-second light trace recorded 18,612,224 bytes accepted by the
iperf3 sender (17.75 MiB) and 5,505,024 delivered to the receiver
(5.25 MiB). The capture run had 19,136,512 vs 5,767,168 bytes.
In the capture run, the source kernel's receive queue was about
4.18 MB with about 4.13 MB still `notsent` or unacknowledged on the
iperf3 sender socket near the end. Earlier samples showed
99.7% receiver-window-limited time, zero advertised TCP window on
the wire, 17 receiver socket drops and seven sender DSACK
duplicates in the same sampled connection. Those retransmissions
are on local TCP: source-side application backpressure closes its
local receive window, and the capture shows sequence repeats and
zero-window probes on `lo`. There is no measured UDP link loss
needed to explain the TCP retransmissions. The exact Linux
classification of each retry (persist probe, dropped data or duplicate
after a window update) was not assigned.

The 35-second reverse run enables a tighter reconciliation. Exact
useful-data counts exclude the separate iperf3 control channel, KCP
headers and librstrm type bytes. `account.mjs` reconstructs the
original fragmentation from successful `kc_rstrm_send` sizes;
all 19,016 first sequence lengths match the observed KCP output.
The final cumulative UNA is a lower bound on KCP acknowledgements
because selective ACKs, if any, can precede UNA.

| Boundary | Useful application bytes |
| --- | ---: |
| iperf3 sender accepted by local TCP | 30,408,704 |
| Publisher libnetl read/callback | 22,609,920 |
| librstrm admission succeeded | 21,561,344 |
| First emitted by KCP | 17,308,887 |
| Cumulatively acknowledged by KCP | 17,251,658 |
| Consumer netl accepted and wrote to destination kernel | 17,235,968 |
| iperf3 receiver reported | 17,039,360 |

At stop, the **13,369,344-byte** difference decomposes to 7,798,784
upstream of the publisher read boundary (combined source TCP
backlog by subtraction), 1,048,576 in `tcp_outgoing`,
4,161,536 in librstrm's pending FIFO at close, 90,921 still
unemitted in KCP by subtraction, 57,229 emitted without a
cumulative ACK, 15,690 between the cumulatively acknowledged
prefix and TCP output, and 196,608 between destination kernel
acceptance and the receiver's test report. The last two differences
are cross-stage residuals, not further identified queue high-water
marks; the iperf measurement cutoff precedes bridge closure, and
KCP ACKs acknowledge transport reception, not delivery to TCP.
The 8,771 retransmitted payload bytes are counted separately from
useful bytes. KCP emission is upstream of actual UDP transmission;
43 full-size records still had not appeared in the `sendto` prefix
at the 1276.03 trace cutoff near teardown. Do not treat every
unacknowledged byte as a permanent wire drop.

Source read credit was zero for **29.37 s of 35.33 s**, and about
9 in 10 owner admission attempts hit the librstrm limit. Source
reads were 32 KiB median and 64 KiB p95/max while transferring.
This establishes upstream backpressure, which moves where bytes
wait. It does not explain the downstream throughput ceiling:
the KCP sender still had a continuous supply of bytes and the
destination libnetl accepted all traced output.

At monotonic 1275.992044 s the consumer's bulk local TCP fd returned
`ECONNRESET`. The consumer hit `channel_close` with transport failure
at 1275.996283; the publisher received a protected remote-close
before destroying the nonempty librstrm stream at 1276.046703.
`src/runtime.c:listener_disconnect` and `channel_close` implement
the abort path. In contrast, in the private fixture
`bridge-experiment.mjs tcp`, 8,388,608 bytes plus directional EOF
arrived exactly in each of four tests; bulk delivery took
17.85-18.40 s after first byte, with no application socket error.
The fixture reported a temporary credential-directory cleanup
error after all trials.
This distinguishes abort at a time-limited receiver from failure
of ordinary ordered drain. The early control failures and timeout
outliers in the live matrix are separate from this measured
end-of-test reset; their full cause remains open.

## Pact cost

`src/record.c` uses `kc_pact_seal` on send and `kc_pact_unseal` on
receive. This revision does not call `kc_pact_size` in the record
receive path. In `lib/kaisarcode/libpact.c/src/libpact.c`, seal
reads a peer credential and runs `kc_pact_k_write`; unseal reads
the local UID mapping and peer credential before `kc_pact_k_read`.
A seal performs two X25519 public-key derivations and two DH
operations, an unseal one derivation and two DH operations.
Seal opens, reads and closes `/dev/urandom` once; unseal does not
obtain entropy on this path. Both use Noise K/BLAKE2b and three
AEAD invocations for the handshake tag, logical length and body in
these record sizes.

`pact-bench.c` links the same Pact archive, establishes real
invite/join/confirm contracts and alternates direction. It measures
1,500 operations per size and phase after 50 warmups. Sizes are
186, 426 and 1,109 plaintext bytes (274, 514 and 1,197 protected
Pact bytes, excluding REDP2P's clear header). These span single
ACK records, bundled ACKs and full data records. At 1,109 B and
warm ext4, representative seal CPU p50/p95/p99/max was
328/332/336/391 us, unseal 264/268/271/297 us (rounded).
Per-run mean wall cost was about 328 us to seal and 264 us to
unseal. Across all sizes the means stayed within a few us.
CPU measurement includes the clock-call envelope; differences
of less than a microsecond from wall time are within that cost.

- Wrapped X25519 primitives accounted for about 289 us per
    seal and 216 us per unseal. The three AEAD calls together
    cost about 1-3 us, excluding the hash and key schedule outside
    them. Entropy accounted for about 12 us wall per seal
    (about 3 us open/close, 9 us buffered read).
- Private lookups measured with tracefs on the isolated executable
    were about 21 us each at p50, 22 us p95, 25 us p99,
    73 us max for peer and 46 us max for local. One lookup
    per seal, two per unseal; these are nested elapsed times.
    A single-operation audit with syscall markers counted seven
    credential/path `openat` calls, eight credential/path
    `fstat` calls and one record `read` per seal (plus the
    entropy open, stat, read and close); unseal made fourteen
    `openat`, sixteen `fstat` and two record `read` calls.
    `strace -c` counted 139,881 `openat`, 158,484 `fstat` and
    139,881 `close` over 9,300 seal calls and 4,650 unseal calls,
    including setup and teardown, consistent with those per-call
    counts. The ext4-to-tmpfs
    comparison shifted full-record means by roughly 0-2 us.
    Cached path traversal still incurs CPU cost on either medium.
- Wrapper measurements increased wall cost by about 1-2%;
    function probes on the isolated executable raised the means
    to 340 us seal and 276 us unseal (about 4-5%).
    The full live path spent 4.95 s in record protection on the
    publisher and 4.28 s on the consumer during the same 20 s.
    Relative to 11.76 MB transferred to destination TCP this is
    about 0.42 and 0.36 us/useful byte on the separate owners,
    or 0.78 us of combined owner work per useful byte.
    Publisher rates were about 644 seals + 50 unseals/s;
    consumer rates about 50 seals + 647 unseals/s. The live
    record-layer p50/p95/p99/max were 0.339/0.442/0.586/0.851 ms
    for publisher seal and 0.283/0.400/0.494/0.771 ms for
    consumer unseal. Publisher unseal and consumer seal p50
    were 0.398 and 0.349 ms, respectively. The two owners each
    processed about 0.79 MB/s of protected Pact bytes counting
    both directions, based on record lengths and excluding the
    35-byte clear header. UDP payload accounting above includes
    ACKs, control records and record overhead.
- In isolation, 1,109 B calls yield about 3,050 seals or 3,780
    unseals per second on one core, or about 25.7 and 32.0 Mbps
    of protected Pact bytes. With the measured ACK mix, a
    continuously busy owner doing the same work could handle
    roughly 20 Mbps of useful 923 B TCP segments on the sending
    side; this is a processing capacity estimate, not an
    end-to-end rate. Pact serializes and lengthens bursts and
    ACK handling but did not run out of CPU at 3-5 Mbps.

## Controlled tests and attribution

1. `rstrm-link.c` runs two real pinned librstrm instances at MTU 947
    with their existing defaults and saturated admission. The
    harness changes only the delay of delivery between outgoing
    callbacks and the peer input; it has no encryption, network
    worker, or added loss. Three runs per condition:

    | Additional data/ACK delay | Mean goodput over 15 s | Fifteenth second |
    | --- | --- | --- |
    | 0 / 0 ms | 5.121 Mbps in all runs | 8.389 Mbps |
    | 25 / 0 ms | 2.936-2.953 Mbps | 4.719 Mbps |
    | 25 / 25 ms | 1.957 Mbps in all runs | 3.146 Mbps |

    This isolates feedback delay as a cause of the measured
    magnitude and the gradual growth. The actual timers phase
    across independent loops, so the synthetic delays should not
    be read as a reconstruction of the live RTT distribution.
    Even the no-delay fixture retains KCP flush and congestion
    behavior. It does not predict a post-change bridge rate.
2. `netl-wake.c` queues one UDP message through the pinned libnetl
    using default settings. Alternate trials add one independent
    incoming byte to wake the same socket after enqueue. Three
    sets of 150 trials per condition, with varied enqueue phase:
    no wake p50 12.08-12.82 ms, p95 23.42-24.17 ms;
    readable wake p50 0.047-0.070 ms, p95 0.093-0.103 ms.
    This directly isolates the poll-interest wakeup without
    changing a dependency. The live seal-to-wire distribution and
    source-credit-to-read tail are consistent with that mechanism.
3. The rate sweep on the native UDP bridge shows that two real
    Pact owners and the same style of poll/queue composition
    deliver about 8 Mbps without KCP. At 16 Mbps offered, there
    is loss and a backlog; those runs do not isolate the next
    bottleneck. Warm ext4 versus tmpfs and component timings
    separately reject storage latency alone as the primary TCP
    bottleneck.
4. The exact finite TCP transfers isolate receiver lifetime:
    ordered half-close and continued draining preserve all bytes;
    iperf3's timed receiver reset does not. This is an accounting
    and channel-lifecycle concern distinct from steady-state
    goodput.

## Profiling method and limits

Evidence and scratch harness sources are on RTX under
`/var/tmp/redp2p-performance-b7e9116`. `first.ss` and `route.pcap`
show the socket queues and selected route; `flow.trace.gz` is
the 15 s ramp; `kernel.trace.gz`, `kernel-waits.txt` and
`byte-accounting.txt` cover the 35 s run; `queues.trace.gz` and
`queues-summary.txt` cover the queue-lock trial. Baseline trials
are in `direct-*.json`, `udp-5202-*.json`, `tcp-5204-*.json` and
`clean-rev-*.json`. `rebuild.log` records the local artifact
comparison. The evidence directory contains no Pact stores.

No `perf` or `pidstat` executable was installed. A narrow
`perf_event_open` software CPU-clock sampler collected 22 seconds
of per-TID instruction pointers and kernel/user callchain records
on a separate sustained run (`cpu-live.txt`, `cpu-threads.txt`).
It ran with sudo on a host with `perf_event_paranoid=3`.
The optimized binary omits frame pointers, so leaf attribution and
kernel frames are useful; full user unwinds are incomplete. The
publisher owner's 495 samples included 409 in scalar multiplication
and its field arithmetic; the consumer owner's 421 included at
least 314. Network and KCP worker sample counts were too small to
rank individual functions. The parallel tracefs run captured
function timing, scheduler wakeups, system calls, and KCP state
from the running executable without relinking or modifying it.
Linux monotonic timestamps align the events on both peers. Ring
statistics recorded no overruns. Source and destination socket
sampling was separate from CPU profiling. `ss` snapshots had
usually empty UDP queues; a sampled queue cannot rule out short
bursts. Tcpdump reported zero capture drops on the first run,
which is not a UDP socket-drop counter.

Trace measurements include probe and scheduler-event collection
cost. The 15 s light-probe run delivered 2.936 Mbps, versus 3.076
Mbps with the capture and `ss` and 2.66-3.01 Mbps in the successful
untraced reverse attempts. The 35 s kernel-traced run delivered
3.895 Mbps; the independent CPU sampler run delivered 3.955 Mbps.
Both fall within the untraced reverse range of 3.80-4.58 Mbps.
Run-to-run variation prevents assigning a precise slowdown to
the low-overhead instruments from those comparisons.
The high-overhead syscall run is treated separately.
During a 20 s `strace -f -c -w` attachment to both PIDs (including
threads), the enclosing 35 s reverse run delivered 2.037 Mbps,
about 48% below the two lighter runs. The trace saw 162,261
`openat`, 178,705 `fstat`, 161,655 `close`, 155,665 `geteuid`,
5,983 `sendto`, 6,014 `recvfrom`, 10,954 `poll` and 26,485 `futex`
calls. The `futex` aggregate includes timed condition waits and
does not measure mutex contention alone. Filesystem call elapsed
means under ptrace were about 6-8 us per lookup syscall. The
105 s of inclusive poll elapsed is summed over concurrent threads
and must not be interpreted as 105 s on the critical path. This
sample is useful for syscall mix; the tracefs and microbenchmark
figures are better for cost attribution.

The timed kernel schedule trace rules out sustained runnable-CPU
starvation. Insertion-side lock measurements cover the two
REDP2P datagram queues, not every acquisition or hold in the
runtime, libnetl and librstrm. The successful run does not
enumerate every reason for drops under saturation, consent expiry
or failure on other paths. Those cases would require tracing
the expiry branches and collecting state at each socket close.
The largest uncertainty in the lifecycle accounting is the split
between kernel socket buffers and near-close delivery at the exact
iperf cutoff; the aggregate upstream residual is exact for the
sampled end-to-end accounting window. The UDP fixture uses a
private index, so its startup latency is not comparable to the
public-index TCP measurements.

### Reproduce the isolated experiments

Run from the repository root with the existing native artifacts
and pinned checkout headers. Scratch executables and stores are
outside the repository. The harness arguments below reproduce
one iteration of each experiment; repeat as in the tables.

```sh
evidence=/var/tmp/redp2p-performance-b7e9116
scratch=$(mktemp -d /var/tmp/redp2p-repro.XXXXXX)
archives=.build/deps/linux/x86_64

cc -O2 -pthread -Ilib/kaisarcode/librstrm.c/src \
    "$evidence/rstrm-link.c" "$archives/librstrm.a" -o "$scratch/rstrm-link"
"$scratch/rstrm-link" 0 0 18
"$scratch/rstrm-link" 25 0 18
"$scratch/rstrm-link" 25 25 18

cc -O2 -pthread -Ilib/kaisarcode/libnetl.c/src \
    "$evidence/netl-wake.c" "$archives/libnetl.a" -o "$scratch/netl-wake"
"$scratch/netl-wake"

pact=lib/kaisarcode/libpact.c
cc -O3 -I"$pact/src" -I"$pact/lib/monocypher" \
    "$evidence/pact-bench.c" "$archives/libpact.a" -o "$scratch/pact-bench"
"$scratch/pact-bench" "$(mktemp -d /var/tmp/redp2p-store.XXXXXX)"
strace -c "$scratch/pact-bench" "$(mktemp -d /var/tmp/redp2p-store.XXXXXX)"

set -- -Isrc
for include in lib/kaisarcode/*/src; do set -- "$@" -I"$include"; done
cc -std=c11 -O2 "$@" "$evidence/bridge-fixture.c" \
    bin/linux/x86_64/libredp2p.a -pthread -ldl -lm \
    -Wl,--wrap=kc_tls_open -o "$scratch/bridge-fixture"
cp "$evidence/bridge-experiment.mjs" "$scratch/"
node "$scratch/bridge-experiment.mjs" udp
node "$scratch/bridge-experiment.mjs" udp sustained
node "$scratch/bridge-experiment.mjs" tcp
```

`probes.sh` uses tracefs uprobes on the symbol table and, for
queue lock sites, offsets specific to the verified ELF. Its
kernel mode uses the RTX PIDs above; adjust those PIDs for a
different session. `cpu-sample.c` takes duration and a list of
TIDs (enumerate with `ps -L` during transfer). To reproduce
the analysis of the saved trace without attaching to any process:

```sh
gzip -dc "$evidence/kernel.trace.gz" > "$scratch/kernel.trace"
node "$evidence/summarize.mjs" "$scratch/kernel.trace" 1255.7 1275.7
node "$evidence/kernel-summary.mjs" "$scratch/kernel.trace" \
    1255.7 1275.7 3173 3180 3166 3179 10317 10413 10414 10415
node "$evidence/account.mjs" "$scratch/kernel.trace" \
    1240.69 1276.05 10415 0x7fb0e8033080 0x7fb0e8065f00 0x7f32e80072b0
```

## Implementation objectives and acceptance criteria

1. **Reduce wakeup and feedback latency first.** Start with netl
    UDP output readiness and measure REDP2P emit/ingress owner
    handoffs separately. Preserve queue bounds, consent deadlines,
    authentication and wire bytes. Require default-configuration
    A/B runs with a p95 enqueue-to-wire time below 5 ms on the
    same host, a clear drop in matched RTT and a receiver-goodput
    improvement consistent with the measured effective window.
    Check 3/15/35 s, both directions, `-P 4`, and a shaped lossy
    link. Confirm ACK traffic gets timely service under concurrent
    publication work. A dependency change requires its own scope.
2. **Validate end-of-transfer behavior independently.** Retain
    exact 8 MiB/EOF and pressure/reuse tests in each direction.
    Add synchronized accounting at both FIN and abort. Require
    orderly EOF after verified byte-for-byte delivery, and make
    abrupt reset visible as abort with no success claim for queued
    bytes. Investigate premature control closure and timeouts
    separately before interpreting failed iperf attempts as
    low-throughput samples.
3. **Re-evaluate KCP after delay falls.** Recompute the ceiling
    from measured windows, ACK cadence and feedback delay. Any
    proposal affecting congestion or timing needs controlled
    evidence that it improves startup or steady goodput under
    loss and concurrency while preserving bounded queues and
    reliability. No KCP parameter change was evaluated here.
4. **Re-profile Pact at the improved rate.** Compare real
    seal/unseal capacity, ACK workload and loop budget. Consider
    a separately designed alternative only if the residual cost
    justifies it; require a measured CPU/byte reduction and full
    authentication, replay, expiry and revocation validation. No
    Pact session mechanism was tested or validated.
