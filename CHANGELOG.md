# Changelog

## Version 0.4.0

REDP2P establishes authenticated sessions and encrypts their datagrams
with directional traffic keys.

- Bind public sessions with Noise KK and protected sessions with
    Noise KKpsk2 after CPace confirmation.
- Rotate traffic keys in place, bound replay state and keep path consent
    independent from application traffic.
- Replace the previous per-datagram Pact exchange with a compact
    versioned record and one symmetric authentication operation.
- Adapt reliable-stream credit and pace outgoing segments. Reduce
    repeated address resolution and work per UDP datagram.
- Reuse authenticated routes for independent TCP bridge flows. Keep
    stream lifetimes separate and apply admission limits to active flows.
- Preserve C, CLI and JavaScript application interfaces. The direct peer
    wire format requires both endpoints to use the new version.

## Version 0.3.0

REDP2P adds optional shared-secret authentication and improves TCP
bridge throughput and flow control.

- Authenticate protected peer enrollment and resume with CPace,
    without sending the shared secret to the index.
- Schedule runtime work from events and monotonic deadlines.
    Same-host TCP goodput improved 27.6% in the 60-second reverse
    test compared with ff15db70, with nearly unchanged CPU per MiB.
- Bound TCP bridge queues with read credit and protect reliable-stream
    datagrams from avoidable IP fragmentation.
- Upgrade to libnetl 1.4.1 and librstrm 1.2.1 for transport wakeups
    and faster stream feedback.

## Version 0.2.0

- Restrict advertised host candidates to eligible local addresses and
    require index-verified reflexive mappings. Check current interface
    prefixes and selected routes before direct probing.
- Bound pre-verification UDP traffic by attempt, authenticated peer UID,
    destination IP and process, including packet and byte quotas.
    Harden index admission and rendezvous limits.
- Complete Pact enrollment before direct UDP path checks. Remove
    unauthenticated provisional probes and require exact-source
    challenge responses before admitting application traffic.
- Renew established route consent through periodic protected challenges.
    Terminate expired routes and discard queued UDP output at its
    monotonic deadline using libnetl 1.3.0.
- Preserve automatic LAN and NAT connectivity without additional
    public configuration.
- Cover adversarial candidates, replay, port rotation, quota exhaustion,
    consent expiry and overlapping interface routing. Validate native
    and Wine tests, JavaScript integration, cross-platform builds and
    live LAN and NAT connections.

## Version 0.1.0

- Establish the native REDP2P library, CLI and cross-platform build
    contracts for authenticated direct UDP peer channels.
- Provide HTTPS index signaling, bounded rendezvous and grant-scoped
    authenticated private STUN with mandatory proof of work.
- Compose persistent Pact peer relationships, authenticated records,
    replay protection and direct route verification.
- Support TCP reliable streams through librstrm, UDP datagrams and
    library-owned local endpoint bridges.
- Provide persistent publisher identities, VIP reservations, ownership
    recovery, independent index stores and local lifecycle management.
- Expose canonical publication addresses, detached CLI owners and
    native JavaScript integration.
- Cover independent peer channels, persistence, credential isolation,
    restart, revocation, backpressure and graceful close.
