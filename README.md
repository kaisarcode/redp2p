# redp2p - authenticated peer channels

`redp2p` creates one-to-one channels between two peers. Peers exchange data
directly over UDP; with an HTTPS signaling index that is used only for
bootstrap and discovery point between peers,
without taking part in traffic between them. Communication is E2E encrypted.

## Topology

- `idx` is an HTTPS-only signaling index. It assigns a public UID to each
    published endpoint, stores `UID -> endpoint` records with a TTL, and holds
    opaque signaling mailboxes. It never sees application data or Pact state.
- `pub` publishes an endpoint and prints the UID assigned by the index. It then
    accepts one implicit Pact bootstrap through its mailbox.
- `con` publishes its own endpoint, resolves the publisher UID, and completes
    the same implicit Pact bootstrap. `pub` and `con` are interchangeable roles
    from the caller's point of view.
- Both peers discover the mapped endpoint through the index, punch the UDP path,
    then complete a sealed nonce/rendezvous handshake before application data is
    handed to the bridge.
- UDP is the only peer transport. `librstrm` supplies the ordered reliable
    stream over UDP. TCP exists only on the local machine at bridge endpoints.

Independent indexes do not communicate with each other. Both peers must use the
same index and the UID it assigned to rendezvous.

## Quick start

Start one index with a server certificate and private key:

```sh
redp2p idx 127.0.0.1:19000 -c cert.pem -k key.pem -a my-index
```

Publish from machine A. The printed UID is the only value the consumer needs:

```sh
redp2p pub 127.0.0.1:19000 --stun stun.example.org:3478 \
      --ca ca.pem --authority my-index \
      --service 127.0.0.1:9000 --tcp
# uid 4f4d4b2e-8d1a-4f3b-9c22-7a1e6d5b0c31
```

Pass that UID to machine B out of band, for example in a message:

```sh
redp2p con 127.0.0.1:19000 4f4d4b2e-8d1a-4f3b-9c22-7a1e6d5b0c31 \
      --stun stun.example.org:3478 \
      --ca ca.pem --authority my-index \
      --listen 127.0.0.1:9001 --tcp
```

Use `--udp` instead of `--tcp` to bridge UDP datagrams. The peer transport
remains UDP in both modes.

### CLI options

```text
redp2p idx <host:port> -c cert -k key [-t ttl_ms] [-s seats] [-p pow] [-a authority]
redp2p pub <index> --stun <host:port> [options]
redp2p con <index> <uid> --stun <host:port> [options]

-t MS           Registration TTL for idx (default 60000)
-s N            Seats for idx (default 64)
-p N            Minimum HashWX effort (default 256)
-a NAME         Public proof authority (default host:port)
-c FILE         Server certificate for idx (PEM or DER)
-k FILE         Server private key for idx
--ca FILE       CA certificate used to verify the index
--stun          STUN server endpoint
--pow           Client HashWX effort (default 256)
--authority     Public proof authority
--listen        Local endpoint to expose (default 127.0.0.1:8080)
--service       Local service to expose remotely
--tcp           Local TCP endpoint (default)
--udp           Local UDP endpoint
-h, --help      Show help
-v, --version   Show the library version
```

`-h`/`--help` and `-v`/`--version` exit successfully.

## Library surface

`libredp2p.h` exposes index, client, channel and bridge handles. Inputs that a
handle must retain are copied. HTTP requests are built with `libhttp`, TLS
sessions with `libtls`, byte transport with `libnetl`, in-memory index state
with `libkv`, transport mapping with `libstun`, reliable delivery with
`librstrm`, identity and encryption with `libpact`, and admission proofs with
`libpow`.

Every index operation carries a HashWX proof bound to the exact HTTP method,
target and body, under the configured public authority. The index keeps a
bounded, windowed replay registry and a bounded number of live registration
seats. A rejected proof yields `KC_REDP2P_EAUTH`; a full index yields
`KC_REDP2P_EFULL`.

The UID is a public rendezvous handle, not an application credential. Anyone who
learns it can attempt to join the publisher's channel. The Pact bootstrap still
prevents the index or a network attacker from impersonating the other endpoint,
but the UID alone does not assert who the human or application is.

## Trust levels

`redp2p` gives every channel the same transport guarantees: HTTPS signaling,
one-use Pact bootstrap and sealed peer records. It does not impose one
application admission policy. That decision depends on what the application
publishes.

| Application | Admission after the channel is ready |
| --- | --- |
| Public, read-only feed | No additional check. Accept every completed channel. The data is public, so an identity check would only reduce the number of readers. |
| Private feed or direct messages | Check an application identity over the sealed channel before exposing data. |
| Write endpoint or paired device | Require an application credential or signature bound to the account or device. |

For a public microblog feed, maximizing readers is the goal. The UID is a public
address, not a credential, and anyone who learns it can open a channel. That is
acceptable when the published information is meant for everyone. The channel
still authenticates the Pact exchange and protects records in transit, so
skipping an application check is a policy choice, not a weaker transport.

For private data, the same channel can carry an application-level check. If the
first handshake must be bound to a known account or device, the application
performs that check after `kc_redp2p_channel_wait()` and before enabling its
data path. The application can use an app-generated secret shown as a QR code,
a signed token, a device key, or an out-of-band identity check. That data stays
inside the sealed channel and never reaches the index.

`redp2p` does not generate, print, transport or verify those application
secrets. They are not part of the library API or the CLI.

## Documentation

- [Protocol and security contract](doc/protocol.md) - wire layout, bootstrap flow, PoW binding and trust boundaries.
- [Build and validation](doc/build.md) - dependency model and available targets.

## Build

From this project directory:

```sh
make
make test
```

`make all` builds the configured cross-platform targets when their toolchains
are installed. WASM is not configured because `libnetl` does not support it.
Build state in `bin/` and `.build/` is generated and is left in place.

## License

[![LGPLv3](https://www.gnu.org/graphics/lgplv3-147x51.png)](https://www.gnu.org/licenses/lgpl-3.0.html)

This project is distributed under the **GNU Lesser General Public License version 3 (LGPLv3)**.
