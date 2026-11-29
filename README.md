# redp2p - Peer-to-peer transport

REDP2P is a native library and CLI for publishing services and establishing
direct encrypted peer-to-peer channels through an HTTP signaling index with
optional native or externally terminated TLS.
A publisher remains available to multiple independent consumers.

## Development status

The reconstruction builds a library and CLI. The CLI currently provides
help and version reporting. Network roles are under development.
See [implementation progress](TASKS.md) for tested behavior.

## Documentation

- [Protocol and security requirements](doc/protocol.md).
- [Build contract](doc/build.md).

## License

[![LGPLv3](https://www.gnu.org/graphics/lgplv3-147x51.png)](https://www.gnu.org/licenses/lgpl-3.0.html)

This project is distributed under the **GNU Lesser General Public License version 3 (LGPLv3)**.
