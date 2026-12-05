# Security validation

## Scope

The fixtures exercise the production private policy, sealed records,
route and transport code. Numeric test-only addresses are never used
as remote traffic targets. Live packet tests send exclusively between
sockets owned by the fixture. Synthetic monotonic time avoids waiting
for entire lease or rate retention intervals.

| Requirement | Regression coverage |
| --- | --- |
| Candidate provenance | Index activation and heartbeat reject forged public HOST, wrong HOST port, extra reflexive mapping and cross-grant evidence. |
| LAN and route selection | Live local socket and interface collection; pure policy evaluator with overlapping IPv4 LAN/VPN prefixes, explicit source bind, gateway selection, subnet edges, point-to-point peers and IPv6 route selection. |
| NAT source change | Two enrolled consumers; one uses a fixture-owned advertised port distinct from its observed source port. |
| Shared admission and traffic budgets | Deterministic token, byte, burst, lifetime and key retention boundaries; independent source, identity and publication rotation. |
| Actual traffic ceilings | UDP send fixture counts accepted packets and charged bytes near packet and byte lifetime exhaustion, including expired submissions; authenticated challenge fixture counts actual protected replies under repeated challenges, replay and rotating source ports. |
| Unauthorized delivery | Pending payload rejection, cross-session substitution, wrong source and replay rejection; no delivery before exact path selection. |
| Consent | Fresh response renewal, expired/wrong-source responses, replay, terminal expiry and queued TCP/UDP gating with index outage and mapping invalidation. |
| Lifecycle | Existing native and JavaScript ownership, resume, revocation, private STUN, publisher watch recovery, direct and bridge regression suites. |

The interface fixture verifies the same policy evaluation used by native
enumeration, with a deterministic selected-route callback. It does not
verify OS-specific route APIs against actual VPN hardware. The translated
port fixture simulates a changed NAT source port, not every NAT type.
Live multi-interface, VPN and physical iOS validation require an
appropriate environment. The native and Wine suites include the
JavaScript host adapter cases.

## Validation matrix

Run from the repository checkout:

```sh
make deps && kcs . && make all && make test && make test wine && make dist all
```

### Latest recorded validation

The WebSocket implementation for 0.5.0 at commit `1d44c32` passed
KCS, all 21 builds, 102 Linux tests and 102 Wine tests on RTX.
The suites covered established TCP and UDP channels during an index
outage and later watch recovery. A live VPS-to-RTX UDP echo through a
test Cloudflare Tunnel also completed with WSS signaling and a
separately reachable STUN listener. These checks do not validate 0.5.0
distribution archives.

### Version 0.4.0 validation

The version 0.4.0 code at commit `77aa576` passed KCS, all 21 builds,
102 Linux tests, 102 Wine tests and integrity checks for all 21
distribution archives on RTX. The release uses published dependency
tags that resolve to the same library source tested in that run.

Live TCP transfers completed in both directions between L15 and RTX
and between L15 and a VPS. These checks confirm connectivity on the
tested paths, not throughput on a different network or coverage of
every NAT configuration.

### Historical automated validation

The operator validated commit `d5ee4ad71f477ce468db3acf6108abd88ff828b5`
in the local checkout. Dependency resolution had already completed
successfully with all nine pinned dependencies, including libnetl
v1.3.0, during the preceding Stage 4 validation. The final run reused
those dependencies.

| Check | Recorded result |
| --- | --- |
| make deps | PASS (preceding run, nine dependencies ready). |
| kcs . | PASS. |
| make all | PASS (21 targets). |
| make test | PASS (94 tests, zero failures). |
| make test wine | PASS (94 tests, zero failures). |
| Historical JavaScript integration (native) | PASS (five cases). |
| Historical JavaScript integration (Wine) | PASS (five cases). |
| make dist all | PASS (21 archives, version 0.1.0). |

All 198 automated cases passed in that historical run, including ten
JavaScript integration cases from the former standalone test harness.
The current native and Wine suites include the host adapter cases.
Build and distribution targets:
12 Linux architectures, two Windows architectures, two macOS
architectures, one iOS device target, two iOS simulator targets,
and two Android architectures.

The native and Wine suites passed the adversarial packet and byte
budget fixtures, authenticated challenge abuse and port rotation,
overlapping interface and VPN policy, LAN and translated-port dispatch,
consent expiry for TCP and UDP, private STUN, ownership, resume and
revocation regressions. Both JavaScript integration runs passed.

## Live deployment validation

The operator started the index on a VPS with external HTTPS termination
at `https://index.redp2p.com` and reachable private STUN over UDP.
The index reported port 8002 and appeared in the local index list.
An initial credential-store startup failure was resolved by correcting
the ownership of the account's existing data directories.

The publisher ran on RTX with a local HTTP service on port 8080.
The consumer ran on L15 with a local TCP listener on port 9000.
The operator verified the following results:

| Scenario | Result |
| --- | --- |
| RTX and L15 on the same LAN | PASS: HTTP response received from RTX. |
| L15 on a separate mobile hotspot network | PASS: HTTP response received from RTX. |
| Public HTTPS signaling and private STUN activation | PASS: index, publisher and consumer started successfully. |
| Overlapping private networks, multiple interfaces and VPN routing | PASS in deterministic policy fixtures; no separate physical tests performed. |

Both live HTTP requests returned the expected test content. The initial
HTTP attempt failed because no service was listening on the publisher's
target port; the test passed after starting that service.

The operator accepted the live LAN/NAT results together with the
automated matrix and route-policy fixtures as sufficient for completion
of the remediation plan. Physical multi-interface/VPN and iOS runtime
tests were not performed. No universal NAT traversal or platform
runtime coverage is claimed.

The results come from the operator's local validation log and reported
live deployment checks. The editing environment did not independently
execute them.
