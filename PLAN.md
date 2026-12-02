# Plan

## Candidate and route security

### Objective

Prevent authenticated or malicious participants from using REDP2P peers
as UDP traffic generators toward unrelated public or local endpoints.
Preserve automatic direct connectivity over LAN and NAT, including
multiple interfaces, without new user configuration.

### Baseline

The current index verifies one server-reflexive candidate against its
grant-scoped authenticated STUN observation. Host candidates are
client-reported and the registration codec checks their numeric form
but not their provenance. Public addresses can therefore be announced
as host candidates.

The session controller schedules provisional UDP probes before Pact
enrollment completes. The route controller subsequently authenticates
protected challenges and verifies the exact response source before
allowing application traffic. Existing scheduling and capacity limits
bound individual operations but require review as cumulative security
controls across attempts, identities and destinations.

### Scope and constraints

- Keep index-provided authenticated STUN, mandatory STUN PoW, grant
  activation, authenticated signaling and verified reflexive mappings.
- Preserve persistent ownership, leases, pending deadlines, Pact
  enrollment and independent established peer channels.
- Retain automatic LAN and Internet connectivity, TCP and UDP services,
  and existing CLI, C and JavaScript public configuration.
- Do not introduce external STUN, relays, user-selectable security
  policies or unrelated dependency changes.
- Compose the pinned dependencies through their existing public
  contracts. Report any missing dependency capability separately.

### 1. Candidate admission and destination policy

Distinguish candidate provenance from address classification. A type
declared by a peer is not proof of address ownership.

Require index-observed evidence for advertised public destinations.
Prevent host candidates from bypassing reflexive mapping checks; a
globally addressed host may use its verified reflexive endpoint when
identical. Validate every candidate record at activation, heartbeat
and signaling boundaries, and independently enforce the destination
policy at the receiving runtime before transmission.

Permit private LAN host candidates automatically when they are on-link
according to the receiving peer's actual interface prefixes and routing
context. Do not infer LAN membership from equal public mappings or
matching private address strings. Reevaluate eligibility on interface
and route changes. Handle overlapping LANs and VPN interfaces without
allowing arbitrary routed private destinations. Exclude non-unicast,
broadcast (including directed broadcast), unspecified, loopback and
other ineligible special-use destinations. Respect the supported
address families and scope semantics; do not silently extend them.

Treat peer-observed sources as untrusted until their exact endpoint
passes a Pact-protected reachability check. An observation must not
bypass destination safety or traffic limits.

### 2. Bound all traffic before route verification

Define one internal policy for packet and byte accounting, burst and
sustained rates, and total pre-verification traffic. Establish concrete
finite limits and justify them against supported connection timing and
resource constraints before implementation.

Enforce limits per attempt, authenticated identity, destination IP
(independent of port) and owning runtime. Bound index-side admission
and pending work as well as peer-side UDP traffic. Prevent new sessions,
identity changes, candidate updates and retries from resetting shared
budgets. Bound limiter state, expiry, eviction and cleanup; exhaustion
must not create an unlimited fallback.

Account for all pre-verification transmissions, including provisional
probes, authenticated challenges, responses and retransmissions.
Preserve fair scheduling and avoid allowing repeated failed attempts
to monopolize capacity.

### 3. Authenticate before direct probing

Complete peer enrollment through existing authenticated signaling
before initiating direct route checks. Review ordering dependencies
and eliminate provisional unauthenticated UDP probes and their
observation path where redundant. Retain simultaneous outbound
Pact-protected checks so UDP hole punching continues to work.

Accept only bounded, authenticated records for existing live sessions.
Verify the exact source endpoint using a fresh protected challenge and
response; authenticated input alone does not prove return reachability.
Never admit application traffic on an unverified route.

### 4. Maintain consent on established routes

Reuse Pact-protected route checks for periodic proof of continued
return reachability and consent, with fresh tokens and bounded
outstanding state. Specify refresh timing, expiry, replay behavior,
send gating and failure lifecycle. Keep the mechanism independent of
index availability and STUN credential expiry once a route is
established.

Suspend application transmission when consent expires. Preserve
existing TCP/UDP delivery and callback contracts, and define recovery
or terminal failure without silently migrating to an unverified path.

### 5. Verification and documentation

Use deterministic local adversarial fixtures to verify destination
admission, traffic ceilings, authenticated probing and consent.
Exercise normal LAN, multiple interfaces, overlapping private networks,
VPN routes, NAT and mapping changes. Keep existing private STUN,
ownership, lifecycle and native/JavaScript regressions.

Run the established repository validation matrix on native and Wine
targets. Document the policy, wire behavior, limits and remaining
security guarantees accurately.

### Acceptance criteria

- An advertised unverified public endpoint cannot become a probe target
  merely by changing its candidate type.
- Private destinations outside the receiver's eligible on-link
  networks are not probed; LAN connections require no extra options.
- Unverified UDP traffic has measurable finite packet and byte bounds
  even across concurrent attempts, rotating identities, ports and
  failed sessions.
- No unauthenticated provisional packet can create state, trigger
  responses or introduce new destinations after the probing refactor.
- No application data is sent over an unverified route or after consent
  expires. Valid established routes remain independent of the index.
- Normal direct connectivity and existing public APIs remain usable
  without additional configuration.
- No external STUN work is included.

Initial reachability checks necessarily precede proof of control of
their destination. The security goal is to restrict those destinations
and strictly bound their traffic, not to claim that all initial traffic
to unrelated endpoints can be eliminated. Local network eligibility
does not itself prove that a remote peer owns a LAN address.
