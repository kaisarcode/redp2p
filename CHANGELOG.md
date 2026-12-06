# Changelog

## Version 0.6.0

REDP2P simplifies configuration of the integrated STUN listener.

- Use `--stun HOST[:PORT]` to set the address advertised to peers and
    select the local UDP port. The default UDP port is 3478.
- Listen on all IPv4 interfaces by default for STUN. The index TCP
    listener is unchanged.
- Keep accepting the legacy STUN options for existing deployments.
    `--stun` configures the integrated listener, not an external server.
- Keep the existing `--url` and `--proxy` options when HTTPS terminates
    at a reverse proxy.

## Version 0.5.1

REDP2P updates its ten pinned KCLib dependencies to newer patch releases.

- Update libb64, libhttp, libkv, libpow, and libstun to 1.0.2.
- Update libnetl to 1.4.3, libpact to 1.5.1, libpake to 0.1.2,
    librstrm to 1.2.3, and libtls to 1.0.4.

## Version 0.5.0

REDP2P publishers receive rendezvous notifications over an authenticated
WebSocket instead of polling the index every 500 milliseconds.

- Open one notification connection per publisher. Reconnect and check
    for pending work when the connection returns.
- Use a short-lived, single-use ticket issued over the existing
    authenticated index control channel. Fetch pending requests over
    that same control channel after a notification.
- Keep private STUN and application traffic on their existing paths.
    The index does not relay application data. No dependencies added.
- Upgrade the index before publishers. Reverse proxies and tunnels
    must forward WebSocket upgrades for `/v1/watch`. The index still
    accepts polling requests from older publishers.

## Version 0.4.0

REDP2P reuses authenticated peer links for concurrent TCP connections
and reduces the work required to move data through a direct connection.

- Establish ephemeral Noise KK sessions for public publications and
    Noise KKpsk2 sessions after CPace confirmation for protected ones.
- Encrypt application datagrams with directional session keys. Rotate
    keys in place, bound replay state and renew route consent separately
    from application traffic.
- Reuse a verified peer link across TCP bridge flows while keeping
    stream ordering, read credit and directional close independent.
- Update libnetl to 1.4.2 for UDP I/O and scheduling, libpact to
    1.5.0 for authenticated sessions and key rotation, and librstrm
    to 1.2.2 for adaptive credit and pacing.
- Preserve the C, CLI and JavaScript interfaces. Upgrade both publisher
    and consumer: the direct peer protocol is incompatible with 0.3.x.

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
