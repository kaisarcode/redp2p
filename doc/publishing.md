# Publish services

A publisher makes a local TCP or UDP service available under an identifier.
It stays available while independent consumers connect and disconnect.

## Choose an address

Use `ID@HOST[:PORT]`, where the ID contains 1 to 63 ASCII letters or
digits. The host identifies the HTTPS index, with port 443 by default.

## Publish TCP

Start a service on the publisher's loopback port 8080:

```sh
redp2p pub web@index.example.com --tcp 8080
```

The publication is active when the command prints `port=8080`. Each
remote channel opens a separate local service connection. TCP bytes
are delivered in order, including directional end of stream.

To publish a service reachable on another address from the publisher:

```sh
redp2p pub web@index.example.com --tcp 192.168.1.20:8080
```

The target address is local to the publisher's network. Consumers use
the publication ID rather than that private service address.

## Publish UDP

For an existing UDP service listening on port 5353:

```sh
redp2p pub datagrams@index.example.com --udp 5353
```

Each remote association has an independent local service endpoint.
Datagram boundaries are preserved. UDP does not guarantee delivery or
ordering.

Choose a different ID for each service. The consumer transport must
match the publication.

## Admission and operation

Supply `--pass` when the index requires a global or VIP registration
credential. Supply `--ca ca.pem` when the index uses a private CA.
Registration and private STUN authorization renew automatically.

Mapping or authorization loss can temporarily suspend discovery and new
connections. Established channels have independent peer state.

A ready publication does not establish a connection to its service
until a consumer arrives. Verify that the local service is listening.

Stop the publisher with Ctrl+C or an orderly supervisor shutdown.
REDP2P closes the associations and attempts deregistration. If the
index is unreachable, the remaining registration expires.

Publication credentials do not authenticate consumers to the service.
See [security](advanced/security.md) for the trust model.

## Next step

[Consume the publication](consuming.md) from another machine.
