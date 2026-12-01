# REDP2P

REDP2P makes local services available across networks through direct,
encrypted peer-to-peer connections. Publish a TCP or UDP service under
a name and let independent consumers access it through their own local
endpoints.

A shared index coordinates discovery and connection establishment.
Application traffic travels directly between peers. REDP2P is a native
C library and command-line tool, with integrated connection management,
authenticated UDP hole punching and reliable stream transport.

## Features

- Publish and consume existing TCP and UDP services.
- Connect multiple consumers to one publication independently.
- Host your own index with integrated private STUN.
- Embed direct channels or endpoint bridges in C and JavaScript applications.
- Build for Linux, Windows, macOS, Android and iOS targets.

## Quick start

With a running HTTPS index at `index.example.com` and a web service on
port 8080, publish the service:

```sh
redp2p pub web@index.example.com --tcp 8080
```

On another machine, consume it:

```sh
redp2p con web@index.example.com --tcp 9000
```

Open [http://127.0.0.1:9000](http://127.0.0.1:9000) on the consumer
machine to access the published service.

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
