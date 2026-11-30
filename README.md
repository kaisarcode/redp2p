# redp2p - Peer-to-peer transport

REDP2P is a native library and CLI for publishing services and establishing
direct encrypted peer-to-peer channels through an HTTPS signaling index with
native or externally terminated TLS.
A publisher remains available to multiple independent consumers.

## Development status

The index is implemented in the public library and the standalone
`redp2p idx` command. It supports HTTP public discovery, native HTTPS,
externally terminated HTTPS through explicitly trusted proxies, admission
policy, proof of work, Pact-authenticated control, rendezvous, leases and
cleanup. Publisher and consumer runtimes and direct peer transports are not
implemented yet. See [implementation progress](TASKS.md) for tested behavior.

## Index command

```
redp2p idx 127.0.0.1:9876
```

Syntax: `redp2p idx [HOST:PORT] [options]`. Use `[::1]:9876` for IPv6.
Omitting the endpoint selects loopback and a dynamically chosen port; port
`0` also selects a dynamic port.

Options are `--url URL`,
`--cert FILE`, `--key FILE`, `--proxy IP` (repeatable), `--pass PASS`,
`--vip ID:PASS` (repeatable), `--reserved N`, `--max-pub N`,
`--max-pending N`, `--max-request N`, `--lease N`, `--pow N`
(expected nonce attempts; zero disables proof of work). Enabled proof of work
always uses HashWX. A certificate and key enable native
HTTPS; without them the listener is HTTP. The command prints `port=N` when
ready, waits for `SIGINT` or `SIGTERM`, and exits nonzero on an asynchronous
listener or credential-store failure.

Plain HTTP serves only challenge, lookup and list. Credential-bearing
operations require verified native TLS or an explicitly trusted HTTPS
terminator that forwards `X-Forwarded-Proto: https`. The proxy-to-index hop
must be protected by the deployment; forwarded client addresses are accepted
only from configured trusted proxies.

## Planned publisher and consumer commands

```sh
redp2p pub myserv@example.com --tcp 8080
redp2p con myserv@example.com --tcp 9000
```

The address is `id@host[:port]`, using verified HTTPS and port 443 by default.
A local TCP or UDP endpoint accepts `PORT` or `HOST:PORT`; a bare port uses
loopback. These commands are not implemented yet.

## Documentation

- [Protocol and security requirements](doc/protocol.md).
- [Build contract](doc/build.md).

## License

[![LGPLv3](https://www.gnu.org/graphics/lgplv3-147x51.png)](https://www.gnu.org/licenses/lgpl-3.0.html)

This project is distributed under the **GNU Lesser General Public License version 3 (LGPLv3)**.
