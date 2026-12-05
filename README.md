# REDP2P

REDP2P makes local services available across networks through direct,
encrypted peer-to-peer connections. Publish a TCP or UDP service under
a persistent address and let independent consumers access it through
their own local endpoints.

![redp2p logo](assets/logo.svg)

## Features

- Publish and consume existing TCP and UDP services.
- Connect multiple consumers to one publication independently.
- Host independent indexes with integrated private STUN.
- Retain identities and peer trust across restarts.
- Optionally require shared-secret authentication independently of the index.
- Embed direct channels or endpoint bridges in C and JavaScript applications.
- Build for Linux, Windows, macOS, Android and iOS targets.

## Security model

REDP2P provides authenticated, encrypted peer transport over a
self-hostable discovery and rendezvous infrastructure. The index
coordinates connection establishment; application data travels directly
between peers.

Public publications rely on the index for first-contact enrollment.
Protected publications use an independently shared secret to authenticate
the Pact relationship on every connection, including resume. Set
`--secret` on both endpoints, or use the `secret` API option. The index
never receives this credential.

Applications choose their own confidentiality, identity and authorization
requirements. A public microblog may use the transport directly, while a
private messaging application may authenticate its peers and encrypt
messages independently of REDP2P. Independent indexes and application-owned
trust policies avoid requiring a common identity authority.

See the [security model](doc/advanced/security.md#trust-model) for the
initial enrollment trust boundary, application-level protection and
cryptographic limitations.

## Quick start

Use the same REDP2P version at both ends. A current publisher needs
a WebSocket-capable index. When upgrading, update the index first and
check [proxy configuration](doc/deployment.md#external-https-termination).

With a running HTTPS index at `index.example.com` and a web service on
port 8080, publish the service:

```sh
redp2p pub index.example.com --tcp 8080
```

The command prints its assigned address and returns. On another
machine, use the actual returned address, for example:

```sh
redp2p con a1b2c3d4@index.example.com --tcp 9000
```

Open [http://127.0.0.1:9000](http://127.0.0.1:9000) on the consumer
machine to access the published service. CLI owners continue in the
background. Use local list, close and delete commands to manage them.
For restricted access, see [protected publications](doc/publishing.md#protected-publications).

## Build

From the project directory, with the required toolchain installed:

```sh
make
```

The [build guide](doc/build.md) covers dependencies, target selection
and distribution.

## Documentation

Follow the [quickstart](doc/quickstart.md) for a first connection, or
browse the [documentation](doc/readme.md) for self-hosting, everyday use,
C integration and advanced implementation details.

## License

[![LGPLv3](https://www.gnu.org/graphics/lgplv3-147x51.png)](https://www.gnu.org/licenses/lgpl-3.0.html)

This project is distributed under the **GNU Lesser General Public License version 3 (LGPLv3)**.
