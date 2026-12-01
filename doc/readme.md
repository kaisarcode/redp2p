# Documentation

Use REDP2P from the command line to connect existing services, or embed
the C library in an application. You can operate your own index or use
one that is already available.

## Getting started

- [Quickstart](quickstart.md): establish a first connection.
- [Run an index](index.md): operate an HTTPS signaling index.

## Everyday use

- [Consume services](consuming.md): connect local clients to a publication.
- [Publish services](publishing.md): make TCP and UDP endpoints available.

## Integration and reference

- [API reference](api.md): C types, options, operations and status codes.
- [CLI reference](cli.md): commands, arguments and process behavior.
- [Integration](integration.md): embed endpoint bridges and direct channels.

## Operations

- [Build and distribution](build.md): compile, test and package the software.
- [Deployment](deployment.md): configure TLS, network access and state.
- [Troubleshooting](troubleshooting.md): diagnose and resolve common failures.

## Advanced

These documents explain the current native implementation. The public
interfaces are the C library and CLI.

- [Architecture](advanced/architecture.md): responsibilities and data flow.
- [Connectivity](advanced/connectivity.md): STUN, NAT and authenticated paths.
- [Lifecycle](advanced/lifecycle.md): states, queues, callbacks and cleanup.
- [Protocol](advanced/protocol.md): internal signaling and peer record formats.
- [Security](advanced/security.md): trust, admission and protected state.

[Project README](../README.md)
