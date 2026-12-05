# Quickstart

Connect to an existing HTTP service through REDP2P without modifying the
service or its client. This example uses TCP. The same roles apply to UDP.

## Requirements

- The same REDP2P version on both machines. See [build](build.md)
    if you need an executable.
- An HTTPS REDP2P index that supports publisher WebSockets, with a
    reachable advertised UDP endpoint. See [run an index](index.md)
    or [upgrade an existing index](deployment.md#upgrade-an-index).
- An HTTP service listening on the publisher machine at port 8080.
- Networks that permit direct UDP communication.

The examples assume `redp2p` is on the executable search path. On Windows
the executable is `redp2p.exe`. Replace `index.example.com` with your
index authority, including its port if different from 443.

## Publish the service

On the publisher machine, verify that the service responds:

```sh
curl http://127.0.0.1:8080/
```

Start the publisher:

```sh
redp2p pub index.example.com --tcp 8080
```

The command prints a complete address, such as
`a1b2c3d4@index.example.com`, and returns. The owner remains active
in the background. Save the actual output.

If the index requires authentication, add `--pass` with the appropriate
index authentication password to the publisher command.

## Consume the service

On the other machine, substitute the address printed by the publisher:

```sh
redp2p con a1b2c3d4@index.example.com --tcp 9000
```

Wait for `port=9000`. The consumer has discovered the publication and
bound a local listener. A local application connection establishes the
actual peer channel.

Open [http://127.0.0.1:9000](http://127.0.0.1:9000) or run:

```sh
curl http://127.0.0.1:9000/
```

The response comes from the original service. Try another request or
start another consumer with a different local port. The publication
remains available to independent clients.

## Finish

On the consumer machine, run:

```sh
redp2p con a1b2c3d4@index.example.com --close
```

On the publisher machine, run:

```sh
redp2p pub a1b2c3d4@index.example.com --close
```

Both preserve their retained contracts. Start the publisher with its
complete address to resume the identity. Use `--delete` to revoke
local trust instead.

If the remote request fails, see [troubleshooting](troubleshooting.md).

## Next step

Learn to [publish other services](publishing.md), including UDP and
services on a different local address.
