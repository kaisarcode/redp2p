# REDP2P remediation tasks

Track the ordered work defined in [PLAN.md](PLAN.md). Mark each task when its
implementation is complete, and record runtime validation separately against
the tested revision. Keep failed acceptance checks open. Update
[HANDOVER.md](HANDOVER.md) at every checkpoint.

## Signaling isolation

- [x] Add the deterministic delayed HTTPS signaling regression for two
    established channels, including bidirectional TCP and separate UDP
    coverage.
- [x] Confirm the baseline reaches the held response and fails the channel
    assertion in native and Wine runs.
- [x] Isolate blocking index signaling from established channel I/O with
    bounded workers and queues, serialized grant requests, single ownership
    of channel state and stale completion rejection. Restore both held-poll
    cases to the default suite in the same implementation commit.
- [x] Cover remaining publisher and consumer bridge index waits, including
    new peers, cancellation, retirement and shutdown. Preserve synchronous
    initial direct consumer open and join workers before releasing state.
- [x] Add recovery and shutdown regression coverage for delayed responses,
    index interruptions, new channels, independent channel closure, final
    callbacks, credential cleanup and admission evidence.
- [x] Validate signaling isolation in native and Wine suites, including
    established TCP and UDP traffic while signaling is pending.

## Consumer options contract

- [x] Document the consumer password field as reserved and ignored in the
    public header and doc/api.md. Preserve the existing struct layout.
- [x] Validate publisher authentication and the consumer options ABI.

## Repository metadata

- [x] Correct the repository URL in manifest.json and verify that the
    manifest parses with unchanged version, license and dependency entries.

## Final validation

- [x] Run KCS, all builds, native and Wine tests, JavaScript tests and all
    distribution targets using the matrix in PLAN.md. Record the revision,
    test counts, packaged runtimes and execution evidence.
- [x] Verify real TCP and UDP exchanges between two representative peer
    networks using the intended index topology. Record network conditions
    and any path establishment failures.

## Validation record

The held-poll TCP and UDP regression cases are implemented in src/test.c.
Local validation of `c4a0caad77ffe89feaca305a91abe0c3dae9bca5`:

- KCS passed and all 21 build targets completed.
- Native and Wine each ran 71 tests with 69 passes and two expected failures.
- Both held-poll cases failed at the channel exchange phase with state=2
    and bytes=3/3, confirming that established channel traffic stalls while
    the HTTPS response remains held.

The full suite is restored to 71 cases, including both held-poll
regressions. The runtime now isolates HTTPS and proof work in a joined
single-job worker per active runtime operation, servicing established
channels on their original owner while each job or STUN mapping is pending.
No grant, route, callback or UDP socket ownership is transferred.
The held-poll cases also exercise independent closure, a real index
transport interruption, index restart, recovery, new admission and final
callbacks and publication retirement during in-flight signaling.
The consumer options contract and manifest URL are corrected.
Local validation of the full remediation matrix at
`5e2618af21306939c846ff6878d720b4ee1a2efc` was confirmed by the user:
KCS, all builds, native and Wine suites (71 cases each), both JavaScript
suites and all distribution targets passed. The full command completed
successfully according to the user; individual output and package details
were not supplied for this run.

The consumer options declaration is identical to the reviewed source
revision. Publisher password acceptance and rejection and password-free
consumer enrollment are covered by the passing index client cases.
The real deployment exchanges passed across distinct public IPv4 egress
addresses with Tailscale disabled on the consumer.

The earlier review passed KCS and checked ZIP integrity. Its integration
checks were blocked by loopback restrictions and Wine startup. Final
remediation acceptance is complete.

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
