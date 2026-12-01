# redp2p - Peer-to-peer transport

REDP2P is a native library and CLI for publishing services and establishing
direct encrypted peer-to-peer channels through an HTTPS signaling index with
native or externally terminated TLS.
A publisher remains available to multiple independent consumers.

## Capabilities

The index supports HTTP public discovery, native HTTPS, externally
terminated HTTPS through explicitly trusted proxies, private authenticated
STUN, admission policy, proof of work, Pact-authenticated control,
rendezvous, leases and cleanup. The public publisher and consumer
runtimes support independent direct peer channels and endpoint bridging.
The index never relays application traffic. See
[implementation progress](TASKS.md) for validation evidence.

## Index command

```
redp2p idx 127.0.0.1:9876
```

Syntax: `redp2p idx [HOST:PORT] [options]`. Run `redp2p idx --help`
for the full index option reference. Use `[::1]:9876` for IPv6.
Omitting the endpoint selects loopback and a dynamically chosen port; port
`0` also selects a dynamic port.

Options are `--url URL`,
`--cert FILE`, `--key FILE`, `--proxy IP` (repeatable), `--pass PASS`,
`--vip ID:PASS` (repeatable), `--reserved N`, `--max-pub N`,
`--max-pending N`, `--max-request N`, `--lease N`, `--pow N`
(expected nonce attempts; zero disables registration proof of work only).
Private STUN authorization always requires positive HashWX effort.
Use `--stun-bind HOST:PORT` for the private UDP listener and
`--stun-public HOST:PORT` for its advertised endpoint. Zero bind port uses
the signaling TCP port; zero public port uses the bound UDP port.
Omitting these options uses the signaling bind host and public URL host,
respectively. `--stun-pow N` accepts effort of at least 2 (default 64);
`--stun-lease MS` accepts 15000 to 600000 milliseconds.
A certificate and key enable native
HTTPS; without them the listener is HTTP. The command prints `port=N` when
ready, waits for an orderly shutdown signal, and exits nonzero on an
asynchronous listener or credential-store failure. POSIX supports
SIGINT and SIGTERM; Windows supports console Ctrl+C and Ctrl+Break.
All three commands also accept `--exit-on-eof` for supervised execution
with a standard input pipe. Closing the pipe requests orderly shutdown;
without this option, standard input does not control process lifetime.

Plain HTTP serves only challenge, lookup and list. Credential-bearing
operations require verified native TLS or an explicitly trusted HTTPS
terminator that forwards `X-Forwarded-Proto: https`. The proxy-to-index hop
must be protected by the deployment; forwarded client addresses are accepted
only from configured trusted proxies.

## Publisher and consumer commands

```sh
redp2p pub myserv@example.com --tcp 8080
redp2p con myserv@example.com --tcp 9000
```

The address is `id@host[:port]`, using verified HTTPS and port 443 by default.
A local TCP or UDP endpoint accepts `PORT` or `HOST:PORT`; a bare port uses
loopback. Use exactly one of `--tcp` or `--udp`. The publisher connects
to the local service; the consumer listens locally and opens independent
channels for local peers. Consumer port zero selects an available port.
Use `--ca FILE` to trust a private CA, `--pass PASS` for publisher
admission and `--timeout MS` for connection timeout. Native certificate
verification remains enabled. STUN endpoints and credentials are obtained
from the index, and HashWX is selected by the library.

Each command prints `port=N` after successful open. It releases its bridge
on an orderly shutdown signal. Association errors are reported without closing other
channels; open failures and reported errors result in nonzero exit status.
Invalid arguments return status 2. The library owns the entire bridge
and channel lifecycle.

## Deployment and transport

The index's advertised UDP endpoint must be reachable independently of
its HTTPS endpoint. An HTTP-only reverse proxy or tunnel does not forward
UDP automatically. Peer paths depend on their networks and NAT behavior;
no relay fallback is provided. UDP preserves datagram boundaries but
does not guarantee delivery. TCP bridges preserve ordered bytes and
directional EOF; resource exhaustion can terminate an association.
The application decides whether its authenticated interlocutor is trusted.

## Documentation

- [Protocol and security requirements](doc/protocol.md).
- [Build contract](doc/build.md).

## Dependencies

Git dependencies are declared in `manifest.json` with a repository URL,
an exact Git tag or full commit ID, and a project-relative checkout path.
`make deps` synchronizes the declared revisions; ordinary builds do this
automatically before compiling dependencies for the selected target.

The resolver requires Git and host CMake 3.19 or later for JSON parsing.
It preserves independent Git repositories and does not fetch when the
requested revision is already available locally. A different revision
is selected with a detached checkout. Existing local changes, a different
origin, invalid paths and non-Git directories cause an error without
overwriting existing files.

To change a dependency version, edit its `ref` in the manifest and run
`make` or `make deps`. There is no automatic update to newer releases.
Move any old dependency source directory without Git metadata out of
the declared path before installing; the resolver never deletes it.

## License

[![LGPLv3](https://www.gnu.org/graphics/lgplv3-147x51.png)](https://www.gnu.org/licenses/lgpl-3.0.html)

This project is distributed under the **GNU Lesser General Public License version 3 (LGPLv3)**.
