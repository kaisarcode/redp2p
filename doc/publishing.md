# Publish services

A publisher makes a TCP or UDP service available under a persistent
address. Independent consumers use that address.

## Create a publication

For an existing TCP service on loopback port 8080:

```sh
redp2p pub index.example.com --tcp 8080
```

The index assigns an eight-character lowercase Base36 ID. The command
prints a complete address, such as `a1b2c3d4@index.example.com`, and
returns. Save the actual address. The background owner opens a separate
local service connection per remote channel.

For a UDP service at another address:

```sh
redp2p pub index.example.com --udp 192.168.1.20:5353
```

UDP preserves datagram boundaries without guaranteeing delivery or
order. Each remote association has an independent service endpoint.

## Protected publications

Require a shared secret to access the service:

```sh
redp2p pub index.example.com --tcp 8080 --secret example-secret
```

Share the returned address and the secret with authorized consumers
through a trusted channel independent of the index. The consumer sets
the same `--secret` value. The option works for both TCP and UDP, and
with ordinary or VIP publications. It is separate from `--pass`, the
index admission password.

The secret is kept in the endpoint runtime, not the index or the
persistent Pact store. Supply it again when restarting a protected
publisher. Omitting it explicitly selects public access. Every protected
channel authenticates before any application traffic or direct path
checks, including when it resumes retained peer trust.

See [Security](advanced/security.md#optional-shared-secret-authentication).

## Publish a VIP

If the index operator reserved the ID `web` with a VIP credential:

```sh
redp2p pub web@index.example.com --tcp 8080 --pass examplepassword
```

Replace the password with the configured credential. Ordinary
publication uses the global index password when required.

## Resume a retained address

```sh
redp2p pub --list
redp2p pub a1b2c3d4@index.example.com --tcp 8080
```

Use the actual address returned by the first start. A valid saved
contract authenticates resume without the initial password. The local
service target may change. Lost or revoked ownership cannot reclaim
an ordinary ID.

Leases and private STUN authorization renew automatically. Mapping
loss can suspend discovery and new connections while established
channels retain their independent peer state.

## Close or delete

```sh
redp2p pub a1b2c3d4@index.example.com --close
```

Close stops the publisher and its channels, retaining local trust.
If deregistration fails, the active lease expires at the index.
Use `--delete` instead to revoke the local publication contract and
dependent peer trust. Revoking retained index ownership is a separate
index administration operation.

Index passwords control publication admission. The optional endpoint
secret controls protected channel admission. Applications may enforce
additional authorization. See [security](advanced/security.md).

## Next step

[Consume the publication](consuming.md) from another machine.
