# Quickstart

Connect to an existing HTTP service through REDP2P without modifying the
service or its client. This example uses TCP. The same roles apply to UDP.

## Requirements

- REDP2P on both machines. See [build](build.md) if you need an executable.
- An HTTPS REDP2P index with a reachable advertised UDP endpoint. If you
    do not have one, [run an index](index.md) first.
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

Start the publisher in a separate terminal:

```sh
redp2p pub web@index.example.com --tcp 8080
```

Wait for `port=8080`. The publication named `web` is active. Keep the
process running.

For an index using a private CA, add `--ca ca.pem` to both peer commands.
If the index requires a publication password, add `--pass` with the
appropriate credential to the publisher command.

## Consume the service

On the other machine:

```sh
redp2p con web@index.example.com --tcp 9000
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

Stop the consumer with Ctrl+C. The publisher remains available.
Stop the publisher when you want to withdraw the service.

If the remote request fails, see [troubleshooting](troubleshooting.md).

## Next step

Learn to [publish other services](publishing.md), including UDP and
services on a different local address.
