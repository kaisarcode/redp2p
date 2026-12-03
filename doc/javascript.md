# JavaScript API

Use REDP2P from JavaScript in an application with access to its native C
library. The ES module implements the same publication, channel and
endpoint bridge semantics as the [C API](api.md). It works independently
of WebAssembly, Node.js, the DOM and a specific WebView engine.

## Connect the native host

Import the module and bind it to the native host's request function.
The following example assumes the embedding application exposes an
authorized `NativeBridge.redp2p` method.

```js
import { createRedp2p } from "./libredp2p.js";

const redp2p = createRedp2p((method, args) =>
    NativeBridge.redp2p({method, args}));
```

The host must implement that method using the native adapter distributed
with the library. The [host integration](advanced/javascript-host.md)
guide defines the mapping. The module does not create a native host or
grant WebView content native access on its own.

## Run an index

```js
const index = await redp2p.index({
    host: "0.0.0.0",
    port: 9876,
    publicUrl: "https://index.example.com:9876",
    tls: {certificate, privateKey}
});

const publications = await index.list();
console.log(index.port, publications);

await index.close();
```

Certificate and private key values accept UTF-8 PEM strings,
ArrayBuffers or typed array views. The index starts both signaling and
private STUN listeners. Port zero selects an available TCP port.

## Publish and consume endpoints

```js
const publisher = await redp2p.publish({
    index: "index.example.com",
    tcp: 8080
});

const [id, authority] = publisher.address.split("@");
const consumer = await redp2p.consume({
    id,
    index: authority,
    tcp: 9000
});

await consumer.close();
await publisher.close();
```

A bare endpoint port selects loopback. An object such as
`{host: "192.168.1.20", port: 8080}` selects a specific endpoint.
Choose `tcp` or `udp`, never both. A consumer endpoint can use port
zero; its effective port is available through `consumer.port`.

## Handle application bytes directly

Omit the endpoint option and select a transport. The publisher receives
one independent client object for each connected consumer.

```js
const publisher = await redp2p.publish({
    index: "index.example.com",
    protocol: "tcp",
    onConnect(client) {
        client.onReceive(data => client.send(data));
        client.onRemoteEof(() => client.shutdownWrite());
    },
    onError(error) {
        console.error(error.code, error.message);
    }
});

const [id, authority] = publisher.address.split("@");
const consumer = await redp2p.consume({
    id,
    index: authority,
    protocol: "tcp",
    onReceive(data) {
        console.log(new TextDecoder().decode(data));
    },
    onRemoteEof() {
        console.log("The peer finished sending");
    }
});

await consumer.send("hello");
await consumer.shutdownWrite();
```

After the final disconnect, release the owned consumer and publisher
with their `close()` methods. Direct consumer open completes after
channel establishment. Omitting the consumer's `protocol` selects the
publication's advertised mode.

Each channel exposes:

| Member | Meaning |
| --- | --- |
| `protocol` | Effective "tcp" or "udp" mode. |
| `send(data)` | Accept a binary value or UTF-8 string for sending. |
| `shutdownWrite()` | End the TCP write direction; continue receiving. |
| `onReceive(fn)` | Install a callback receiving an independent Uint8Array. |
| `onRemoteEof(fn)` | Install a callback for the peer's TCP write shutdown. |
| `onDisconnect(fn)` | Install the final channel callback. |
| `close()` | Close the channel independently. |

Send accepts an ArrayBuffer, a typed array view or a string. It copies
the value and resolves on native acceptance, not remote delivery.
TCP write boundaries are not message boundaries; UDP preserves
datagram boundaries. TCP temporary capacity rejection is handled
internally by the module. One write may be pending per channel;
a concurrent write rejects with EBUSY. UDP capacity rejection is
reported immediately. A permanently oversized write rejects with
ETOOBIG. Await each send before issuing another write.

## Retained addresses and local management

Every publishing handle exposes its immutable `address`. Save it
before closing. Reopen with the ID and authority from that address
for authenticated resume. New ordinary publications omit `id`; VIP
first enrollment supplies the reserved `id` and `password`.

```js
const addresses = await redp2p.publisher.list();
const peers = await redp2p.consumer.list();
const indexes = await redp2p.index.list();
const identities = await redp2p.index.list("0.0.0.0:9876");
```

Role listings return address strings; index instance listings return
endpoint strings. Index identity listings return `{id, online, vip}`
objects. Handle `index.list()` remains an active-publication listing.

```js
const address = "a1b2c3d4@index.example.com";
const endpoint = "0.0.0.0:9876";
await redp2p.publisher.close(address);
await redp2p.consumer.close(address);
await redp2p.index.close(endpoint);
```

Substitute the actual address and endpoint for the examples above.
Run each operation on the host owning the corresponding role.
These operations stop local runtimes, retaining trust. Replace
`close` with `delete` to revoke the corresponding local contract
or complete index store. `redp2p.index.delete(endpoint, id)` revokes
only that publisher ownership. Management needs no open handle.
Release any owned handles using their own `close()` afterward.

## Options

The common peer options are `id`, `index`, `bindHost`, `bindPort`,
`maxQueuedBytes`, `connectTimeoutMs` and `secret`. Set the same nonempty
`secret` string at both endpoints to authenticate every channel; omit it
for public access. The native host must copy the UTF-8 secret into the
role's `secret` field. Publishers add `password`
for index authentication and `maxClients`. Direct publishers accept `protocol`, `onConnect`
and `onError`; direct consumers accept `protocol`, `onReceive`,
`onRemoteEof`, `onDisconnect` and `onError`.

Endpoint bridges accept `tcp` or `udp`, `maxPeers`, `idleTimeoutMs`
and `onError` instead of direct channel callbacks. The consumer
bridge's direct bind port must remain unset.

Index options use `host`, `port`, `publicUrl`, `password`,
`vips` (array of `{id, password}`), `reservedSeats`,
`maxPublications`, `maxIdentities`, `identityTtlSeconds`,
`identityTtlDisabled`, `maxPending`, `maxRequestBytes`, `leaseMs`,
`powEffort`, `stunBindHost`, `stunBindPort`, `stunPublicHost`,
`stunPublicPort`, `stunPowEffort`, `stunCredentialMs`,
`trustedProxies`, `tls` and `onError`. Defaults and native bounds
are specified in the [C API](api.md) and [CLI reference](cli.md).

## Errors and ownership

Native failures reject promises with an Error containing the symbolic
`code` and numeric `status`. A host transport failure may also reject
with its own Error. Asynchronous native runtime errors are passed
to `onError` and do not necessarily close every channel.

Callbacks can return promises. Application callbacks for one client
are invoked in order, with each callback completed before the next
begins. Native events can continue arriving while a callback awaits
a send. A publisher may reject a client in `onConnect` using
`await client.close()`. No receive callback for that client runs
before its connect callback completes. Closing discards unprocessed
receive events for that channel.

Disconnect reasons are "remoteClose", "localClose", "abort",
"timeout" or "transportFailure". A disconnected direct consumer
still owns its session and must be closed. Closing a publisher
closes all its clients. Closing a client leaves other clients and
the publisher independent. Close is idempotent. It waits for native
cleanup; application callback promises are not joined, so an
application can close from its own callback without deadlock.

Keep callback processing bounded. If either native or JavaScript
event capacity is exhausted, the adapter reports a terminal error
and the JavaScript session closes. Host destruction must release
any remaining native sessions.

[Documentation](readme.md) | [Host integration](advanced/javascript-host.md)
