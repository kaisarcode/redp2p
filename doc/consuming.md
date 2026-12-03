# Consume services

A consumer exposes a remote publication through a local listener.
Existing applications connect using their normal TCP or UDP protocol.

## Connect to a publication

Use the exact publisher address, for example:

```sh
redp2p con a1b2c3d4@index.example.com --tcp 9000
```

Wait for `port=9000`, then connect the local application. For an HTTP
service, open [http://127.0.0.1:9000](http://127.0.0.1:9000).

Readiness means the publication was discovered and the local listener
is bound. Each local TCP connection establishes a separate remote
channel. The listener remains active when a connection ends.

## Consume a protected publication

When a publisher requires a shared secret, supply the matching secret:

```sh
redp2p con a1b2c3d4@index.example.com --tcp 9000 --secret example-secret
```

The secret is never sent to the index. Missing, incorrect or unexpected
secrets fail authentication; there is no automatic public fallback.
The same option works with UDP. Listener readiness only indicates that
the local endpoint is bound and the publication was discovered. Each
remote channel authenticates separately when local traffic arrives.

## Consume UDP

```sh
redp2p con e5f6g7h8@index.example.com --udp 9001
```

Send datagrams to local port 9001 using a client for the published
service. Separate local UDP source endpoints map to independent remote
associations. Idle associations expire; later traffic can establish
another one.

## Select a listener address

A bare port binds loopback. Choose a specific local address when another
application on the network needs access:

```sh
redp2p con a1b2c3d4@index.example.com --tcp 192.168.1.30:9000
```

The address must belong to the consumer machine. Applications able to
reach this listener can use it.

Use port zero to select an available port:

```sh
redp2p con a1b2c3d4@index.example.com --tcp 0
```

Read the actual port from the readiness line.

## Connection timeout

Use `--timeout MS` to limit channel establishment, subject to
the library's 30-second maximum. The CLI requires an explicit TCP or UDP
mode matching the publisher.

## Close

Stop the local application to end its connection. To stop all local
consumers of the selected address:

```sh
redp2p con a1b2c3d4@index.example.com --close
```

Use `con --list` to list retained peer contracts, including offline
ones. A listener without an established peer may have no contract.
Close preserves trust; `--delete` revokes it. The publisher and other
addresses remain independent.

For discovery or connection failures, see
[troubleshooting](troubleshooting.md). For the complete command syntax,
see [CLI reference](cli.md).
