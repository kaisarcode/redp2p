# REDP2P protocol and security requirements

This document defines the requirements for the rewrite. It does not describe
an implemented wire protocol. Use the native behavior and security contracts
of the [previous implementation](https://github.com/kaisarcode/libredp2p-bkp)
as the behavioral reference. The public API is defined in
`src/libredp2p.h`; the wire encoding remains to be specified.

## Topology

- The index provides HTTP signaling and discovery, with optional TLS.
- A publisher registers a service and remains available for new connections.
- Multiple consumers connect independently to the same publisher ID.
- Each connection has independent transport, cryptographic and lifecycle state.
- Application traffic travels directly between peers over UDP.
- TCP streams use librstrm (KCP). UDP preserves datagram boundaries.

A consumer disconnecting must not terminate the publisher or other consumers.
The index does not relay application traffic. TURN, WebRTC, PHP, SQLite and
JavaScript are outside the scope of this implementation.

## Index transport

HTTP and HTTPS are supported. Native TLS is optional on the index listener;
NGINX, Cloudflare Tunnel or another intermediary can terminate HTTPS and
forward HTTP to the index. Clients select the transport through the URL
scheme. Configure TLS credentials only when using native TLS. Do not
silently downgrade HTTPS to HTTP.

Apply the same index authorization and resource policies in both modes.
Preserve control credential protection independently of TLS. Plain HTTP
does not provide transport confidentiality or server authentication.
External TLS protects only the path up to the termination point; deployment
configuration defines the protection of the remaining hop. Only explicitly
trusted proxies may supply client address information for source-based
policies; never trust arbitrary forwarded headers.

## Index security

Preserve the relevant native security and lifecycle guarantees of the
previous implementation:

- Optional native TLS with server certificate and hostname verification.
- External TLS termination with an independent HTTP listener.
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

When used, HTTPS protects signaling up to the TLS termination point. Plain
HTTP provides no equivalent transport protection. Pact authenticates the
established cryptographic relationship and protects peer messages in both
modes. Implicit enrollment requires confidential and authenticated delivery
of its bearer invitations for that delivery to be protected.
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

## Registration intent encoding

A publisher proposes its routing information as an exact binary message.
The six initial octets contain version (1), mode (TCP 1 or UDP 2), UDP port
(two octets, big-endian), ID length and candidate count. The ID consists of
1 to 63 ASCII letters or digits. Up to eight candidates follow in probe
order. Each contains kind (host 1 or server-reflexive 2), family (4 or 6),
nonzero big-endian UDP port and four or sixteen network-order address bytes.

The decoder rejects duplicate destinations, trailing bytes, loopback,
unspecified, IPv4 multicast and class E, IPv6 multicast, IPv4-compatible
and mapped IPv6, and IPv6 link-local addresses lacking a scope. Use native
IPv4 encoding for an IPv4 candidate. Private LAN unicast addresses are valid.
An index-observed candidate can only be derived locally from trusted source
information. The declared UDP port and the source of a TCP request alone
do not establish reachability. This message identifies an intent only.
Admission, possession of the control credential and publication creation
require additional authenticated operations.
