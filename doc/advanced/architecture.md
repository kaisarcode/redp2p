# Architecture

REDP2P is a native C library with a thin CLI. The public library owns
registration, discovery, direct channel establishment, authentication,
transport framing and resource lifetime. The CLI translates role and
endpoint arguments into library options.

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

The index manages a bounded in-memory registry, admission, authenticated
control and scoped rendezvous mailboxes. Its private UDP STUN responder
records verified mappings for activation. Application bytes do not pass
through it.

A publisher owns a shared direct UDP transport and separate peer
relationships. Direct consumers own a channel each. A consumer bridge
owns a local listener and creates independent channels for local TCP
connections or UDP source endpoints.

## Establish a channel

1. The publisher reserves an identifier through verified HTTPS and
    enrolls its index control relationship.
2. It obtains temporary private STUN credentials, proves its UDP
    mapping from its actual bound socket and activates the publication.
3. A consumer discovers the active publication, reserves a scoped
    rendezvous and obtains its own authenticated mapping.
4. Both peers exchange candidate snapshots and establish a fresh
    cryptographic relationship through the index's scoped mailboxes.
5. Authenticated challenges verify a direct UDP path. The consumer
    retires its rendezvous grant; the peer relationship remains.
6. Application data travels in authenticated protected records. TCP
    adds a reliable stream over those records; UDP retains datagrams.

The publisher keeps its index grant for new consumers. Each channel
has independent lifetime and protection state.

## Composition

| Capability | Owning dependency or component |
| --- | --- |
| Socket transport | libnetl |
| HTTP framing | libhttp |
| TLS signaling | libtls |
| Proof of work | libpow |
| Private STUN mapping | libstun |
| Scoped trust and sealed records | libpact |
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
relationships, replay checks and direct dispatch. The connection
controller coordinates establishment; the runtime owns application
channels, local bridges and callbacks. The stream adapter connects
authenticated peer records to librstrm.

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
