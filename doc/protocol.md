# REDP2P protocol and security requirements

This document defines the requirements for the rewrite. It does not describe
an implemented wire protocol. Use the native behavior and security contracts
of the [previous implementation](https://github.com/kaisarcode/libredp2p-bkp)
as the behavioral reference. Define the public API and wire encoding during
the new implementation.

## Topology

- The index provides HTTPS signaling and discovery only.
- A publisher registers a service and remains available for new connections.
- Multiple consumers connect independently to the same publisher ID.
- Each connection has independent transport, cryptographic and lifecycle state.
- Application traffic travels directly between peers over UDP.
- TCP streams use librstrm (KCP). UDP preserves datagram boundaries.

A consumer disconnecting must not terminate the publisher or other consumers.
The index does not relay application traffic. TURN, WebRTC, PHP, SQLite and
JavaScript are outside the scope of this implementation.

## Index security

Preserve the relevant native security and lifecycle guarantees of the
previous implementation:

- HTTPS with server certificate and hostname verification.
- Expiring proof-of-work challenges using the public libpow API.
- Admission passwords, VIP reservations and bounded registration seats.
- Protection against replacement of an active publisher by an unauthorized
    client.
- Private control credentials and monotonic control sequences.
- Authenticated heartbeat, endpoint updates, pending connection retrieval and
    deregistration.
- Publisher and pending connection expiration.
- Public lookup and listing of active publishers.
- Rate limiting by trusted source and target publisher.
- Global and per-publisher pending connection limits.
- Bounded request sizes and strict validation of identifiers and candidates.
- Atomic authorization and state transitions, replay rejection and cleanup.
- Cryptographically secure randomness; failure to obtain entropy must fail
    closed.

Do not expose private control credentials or pending connection data to
unauthorized clients. A public publisher identifier is discovery information,
not a control credential.

## Peer security

Use libpact for implicit invitation, join and confirmation. Keep enrollment
details opaque to the application and establish independent relationships for
each peer connection. Authenticate and encrypt peer records; enforce replay
protection and session binding in REDP2P. Manage invitation expiry, revocation
and relationship cleanup explicitly.

Use libstun for UDP mapping discovery and direct connectivity. Preserve
relevant candidate validation and selection behavior from the native
implementation. Compose reliable streams through the public librstrm API.

## Trust levels

HTTPS protects the signaling connection to the index. Pact authenticates
the established cryptographic relationship and protects peer messages.
The first contact does not by itself establish the real-world identity of
the remote application or exclude a malicious signaling intermediary.

Application admission and independent identity verification belong to the
application. A public feed can accept any established channel. A private
application may verify a secret exchanged through an independent trusted
channel, a signed credential or another application-specific identity
mechanism before exposing protected data.

REDP2P must not require or expose application-level secrets, manual
invitations, confirmation codes or QR pairing. The application determines
the required level of trust.

## Validation

Reconstruct the relevant native contract tests from the previous
implementation. Cover index authorization and abuse controls, concurrent
consumers, isolation of sessions, direct connectivity, TCP and UDP
round trips, graceful stream shutdown, failure handling and resource
cleanup. Include independent CLI process integration tests.
