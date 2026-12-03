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
| Lifecycle | Existing native and JavaScript ownership, resume, revocation, private STUN, held index poll, direct and bridge regression suites. |

The interface fixture verifies the same policy evaluation used by native
enumeration, with a deterministic selected-route callback. It does not
verify OS-specific route APIs against actual VPN hardware. The translated
port fixture simulates a changed NAT source port, not every NAT type.
Live multi-interface, VPN, physical iOS and cross-network NAT validation
require an appropriate environment. All native/Wine/JavaScript suites
passed as recorded below.

## Validation matrix

Run from the repository checkout:

```sh
make deps && kcs . && make all && make test && make test wine && make test js && make test wine js && make dist all
```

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
| make test js | PASS (five cases). |
| make test wine js | PASS (five cases). |
| make dist all | PASS (21 archives, version 0.1.0). |

All 198 automated cases passed. Build and distribution targets:
12 Linux architectures, two Windows architectures, two macOS
architectures, one iOS device target, two iOS simulator targets,
and two Android architectures.

The native and Wine suites passed the adversarial packet and byte
budget fixtures, authenticated challenge abuse and port rotation,
overlapping interface and VPN policy, LAN and translated-port dispatch,
consent expiry for TCP and UDP, private STUN, ownership, resume and
revocation regressions. Both JavaScript integration runs passed.

## Remaining physical network validation

The automated matrix is complete. The actual multi-device LAN and
cross-network NAT tests, live overlapping interface/VPN routing and
physical iOS runtime checks have not been executed or reported.
Cross-compilation and synthetic route fixtures are not evidence of
these runtime scenarios. Keep the physical connectivity verification
task open until the relevant deployment results are recorded.

The results above come from the operator's local validation log.
The editing environment did not independently execute the matrix.
