# Architecture

REDP2P is a native C library with a thin CLI. The public library owns
registration, discovery, direct channel establishment, authentication,
transport framing and resource lifetime. The CLI translates role and
endpoint arguments into library options and detaches successful CLI
owners after readiness. Local management delegates directly to C.

## Roles and paths

```text
                       HTTPS signaling
Publisher -------------------------------- Index
    |                                         |
    |                     HTTPS signaling     |
    |                     Consumer -----------+
    |                        |
    +---- encrypted UDP ----+

Local service            Local client
    |                        |
Publisher bridge         Consumer bridge
```

Each index owns a persistent registry of publisher identities and VIP
reservations, with bounded in-memory grants, admission, authenticated
control and scoped rendezvous mailboxes. Its private UDP STUN responder
records verified mappings for activation. An authenticated WebSocket
notifies each publisher of new rendezvous work. The publisher fetches
the work through sealed index control. Application bytes do not pass
through the index.

A publisher owns a shared direct UDP transport and separate peer
relationships. Direct consumers own a channel each. A consumer bridge
owns a local listener and creates independent channels for local TCP
connections or UDP source endpoints.

## Establish a channel

1. The publisher obtains an assigned ordinary ID or enrolls a reserved
    VIP, or authenticates a saved ownership contract through HTTPS.
2. It obtains temporary private STUN credentials, proves its UDP
    mapping from its actual bound socket and activates the publication.
3. A consumer discovers the active publication, reserves a scoped
    rendezvous and obtains its own authenticated mapping.
4. Both peers exchange candidate snapshots. They enroll on first use
    or authenticate retained peer trust against a fresh channel context
    through the index's scoped mailboxes.
5. The pending peer socket remains silent until enrollment completes.
    Eligible on-link host or verified reflexive destinations are tested
    with budgeted Pact-protected challenges. An exact-source response
    verifies the route. The consumer retires its rendezvous grant.
6. Application data travels in authenticated protected records while
    direct consent is current. TCP adds a reliable stream over those
    records; UDP retains datagrams. Both peers renew consent independently
    and the socket worker discards expired queued records.

The publisher keeps its index grant for new consumers. Each channel
has independent lifetime and protection state.

## Local state and management

The canonical numeric listening endpoint selects an independent index
store, regardless of its advertised HTTPS authority. Publisher and
consumer stores contain typed Pact metadata scoped by canonical address
and relationship UID. Prepared, ready and revoking phases distinguish
recoverable enrollment, usable trust and committed deletion.

A stable endpoint gate outside each index store coordinates startup
and administration. The live owner answers private local requests
under its registry lock. Offline administration opens the same store
under exclusive ownership. Runtime generations distinguish current
owners from stale registrations. Role address gates and live locks
coordinate shutdown before revocation. Local administration has no
HTTP route. Durable trust remains separate from transient grants,
rendezvous and record sequence windows.

## Composition

| Capability | Owning dependency or component |
| --- | --- |
| Socket transport and UDP output expiry | libnetl |
| HTTP framing | libhttp |
| TLS signaling | libtls |
| Proof of work | libpow |
| Private STUN mapping | libstun |
| Scoped trust, sealed messages and authenticated sessions | libpact |
| Optional shared-secret peer authentication | libpake |
| Reliable stream framing and ordering | librstrm |
| Policy, authorization, state, routing and lifetime | REDP2P |

Other direct build dependencies are declared in
[manifest.json](../../manifest.json). The public header does not expose
dependency types. REDP2P composes the dependencies through their public
contracts and provides the policies they deliberately leave to callers.

## Implementation boundaries

The index and listener own HTTP/TLS framing, grants and private STUN.
The shared index client owns verified requests and exact control retries.
Publication and rendezvous controllers own their respective grants.
Transport and candidate modules own the bound UDP endpoint and mapping
evidence. Enrollment, record, route and session modules own scoped
relationships and direct dispatch. Pact owns the session keys and
the transport replay window. The consumer locks trust creation and
recovery, then releases the lock once the durable relationship is ready.
Independent peer sessions use separate keys and finish in parallel.
When both endpoints are TCP bridges, one verified peer link can carry
multiple local streams. The runtime separately bounds peer links and
active streams, and discards idle links. A stream has its own reliable
transport state, read credit and directional EOF; it does not own the
session keys or route. The connection
controller coordinates establishment; the runtime owns application
channels, local bridges and callbacks. The stream adapter connects
authenticated peer records to librstrm.

Each runtime owner wakes on transport and stream events, local endpoint
callbacks and public operations. It services bounded batches and waits
until the next actionable monotonic deadline. A bounded retry interval
covers pending STUN transactions and output paths that do not provide
readiness notifications.

Private modules and wire formats are implementation details. The
supported interfaces are [the C API](../api.md), [CLI](../cli.md) and
[JavaScript API](../javascript.md). The JavaScript module projects the
same native implementation through an explicit host adapter, without
reimplementing the wire protocol or depending on WASM.

## Further reading

- [Connectivity](connectivity.md): endpoint and path establishment.
- [Lifecycle](lifecycle.md): independent channels and cleanup.
- [Protocol](protocol.md): internal binary records.
- [Security](security.md): trust boundaries and protected state.
