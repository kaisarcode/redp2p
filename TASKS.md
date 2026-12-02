# Tasks

## Stage 1 - Security contract and candidate admission

- [x] Audit candidate collection, encoding, activation, heartbeat,
    signaling, enrollment, route checks and all UDP send paths. Record
    the trust boundaries, current limits and threat model.
- [x] Define and implement a common address classification and candidate
    admission policy. Require index-observed public mappings and close
    host-type bypasses across activation, heartbeat and signaling.
    Cover malformed, special-use, duplicate and forged candidates.
- [ ] Implement receiver-side destination eligibility using actual local
    interface prefixes and on-link routing context. Preserve automatic
    LAN connectivity and handle multiple interfaces, overlapping LANs,
    VPNs, directed broadcasts and interface changes. Test allowed and
    denied destinations for supported address families.
    Remaining: provide an equivalent supported on-link route check for
    iOS and its simulators; the missing macOS route header is handled
    fail-closed pending that implementation.
- [x] Apply the destination policy to advertised and observed endpoints
    at every pre-verification UDP transmission boundary. Verify that
    observation and candidate updates cannot bypass the policy.

## Stage 2 - Pre-verification traffic budgets

- [ ] Define concrete packet, byte, burst, rate, lifetime and capacity
    limits with a documented rationale and measurable worst-case local
    traffic bounds for concurrent sessions and identity rotation.
- [ ] Implement bounded peer-side traffic accounting per attempt,
    identity, destination IP and runtime. Include probes, challenges,
    responses and retransmissions, with fail-closed exhaustion, bounded
    limiter storage and fair scheduling.
- [ ] Review and strengthen index admission and rendezvous limits against
    repeated and concurrent attempts. Preserve authenticated STUN PoW,
    lease semantics and cancellation. Test shared budget persistence,
    identity/port rotation, cleanup and capacity exhaustion.

## Stage 3 - Authenticated hole punching

- [ ] Reorder enrollment and direct checks so Pact credentials are
    available before UDP probing. Remove redundant unauthenticated
    provisional probes, observation paths and obsolete wire definitions.
    Preserve simultaneous direct checks, pending deadlines and retry
    behavior; update protocol tests.
- [ ] Verify authenticated source observation and exact endpoint
    challenge/response selection. Reject unknown sessions, malformed
    records, spoofed sources, replay, expired challenges and application
    traffic before route verification. Test LAN and NAT establishment
    without provisional probes.

## Stage 4 - Continuous route consent

- [ ] Define and implement periodic Pact-protected consent checks with
    bounded outstanding challenges, monotonic expiry and replay-safe
    exact-source validation. Keep established routes independent of
    index and STUN state.
- [ ] Gate all application transmission on current route consent,
    including queued data and reliable-stream retransmissions. Define
    bounded recovery or terminal failure consistent with existing
    lifecycle, backpressure and callback contracts.
- [ ] Test consent renewal, loss, expiry, replay, wrong sources, peer
    disappearance, queued traffic, mapping changes and index outage for
    TCP and UDP channels.

## Stage 5 - Adversarial validation and documentation

- [ ] Exercise forged public and local candidates, cross-session and
    cross-identity abuse, destination/port rotation, repeated failures,
    authenticated challenge abuse and resource exhaustion using
    isolated deterministic fixtures. Assert actual packet/byte ceilings
    and absence of unauthorized application delivery.
- [ ] Verify transparent LAN and NAT connectivity, overlapping private
    networks, multiple interfaces and VPN scenarios. Verify existing
    publication ownership, resume, revocation, private STUN and
    native/JavaScript lifecycle regressions.
- [ ] Reconcile architecture, security, connectivity, protocol,
    lifecycle and deployment documentation with implemented behavior.
    Document internal limits and residual initial-probe risks without
    adding public configuration.
- [ ] Run `make deps`, `kcs .`, `make all`, `make test`,
    `make test wine`, `make test js`, `make test wine js` and
    `make dist all`. Record actual results and any unavailable checks.
