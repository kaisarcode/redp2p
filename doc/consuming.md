# Consume services

A consumer exposes a remote publication through a local listener.
Existing applications connect using their normal TCP or UDP protocol.

## Connect to a publication

For a TCP publication named `web`:

```sh
redp2p con web@index.example.com --tcp 9000
```

Wait for `port=9000`, then connect the local application. For an HTTP
service, open [http://127.0.0.1:9000](http://127.0.0.1:9000).

Readiness means the publication was discovered and the local listener
is bound. Each local TCP connection establishes a separate remote
channel. The listener remains active when a connection ends.

## Consume UDP

```sh
redp2p con datagrams@index.example.com --udp 9001
```

Send datagrams to local port 9001 using a client for the published
service. Separate local UDP source endpoints map to independent remote
associations. Idle associations expire; later traffic can establish
another one.

## Select a listener address

A bare port binds loopback. Choose a specific local address when another
application on the network needs access:

```sh
redp2p con web@index.example.com --tcp 192.168.1.30:9000
```

The address must belong to the consumer machine. Applications able to
reach this listener can use it.

Use port zero to select an available port:

```sh
redp2p con web@index.example.com --tcp 0
```

Read the actual port from the readiness line.

## TLS and timeout

Use `--ca ca.pem` to trust a private index CA. HTTPS verification remains
enabled. Use `--timeout MS` to limit channel establishment, subject to
the library's 30-second maximum. The CLI requires an explicit TCP or UDP
mode matching the publisher.

## Close

Stop the local application to end its connection. Stop REDP2P with
Ctrl+C to close the listener and all its associations. The publisher
and other consumers remain independent.

For discovery or connection failures, see
[troubleshooting](troubleshooting.md). For the complete command syntax,
see [CLI reference](cli.md).
