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
require an appropriate environment. The native/Wine/JavaScript suites
remain required.

## Validation matrix

Run from the repository checkout:

```sh
make deps && kcs . && make all && make test && make test wine && make test js && make test wine js && make dist all
```

| Check | Result for Stage 5 |
| --- | --- |
| make deps | Not executed in the editing environment. |
| kcs . | Not executed; KCS is unavailable in the editing environment. |
| make all | Not executed; checkout and cross toolchains unavailable. |
| make test | Not executed; checkout and pinned build artifacts unavailable. |
| make test wine | Not executed; Wine and Windows build artifacts unavailable. |
| make test js | Not executed; native runner unavailable. |
| make test wine js | Not executed; Wine/native runner unavailable. |
| make dist all | Not executed; built target artifacts unavailable. |

The remote repository is accessible through the GitLab connector.
The editing environment has no operator checkout and cannot resolve
gitlab.com for a direct clone. No test result is inferred from source
review. Record the actual command results and any remaining environment
limitations before marking the validation task complete.
