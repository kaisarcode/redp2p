# Troubleshooting

Diagnose a failed connection in order: local process readiness, HTTPS
signaling, private STUN authorization, peer establishment and application
traffic. The CLI prints errors through standard error using public status
descriptions.

## Index does not become ready

- Confirm the TCP and UDP bind addresses exist locally and the ports
    are available.
- Check that certificate and key are supplied together, readable and
    compatible.
- Check the public URL and advertised STUN hostname. A wildcard bind
    is not a usable remote destination.
- Confirm the Pact store can be opened and written by the process account.
- Review numeric option ranges in the [CLI reference](cli.md).

Retry after correcting the configuration. Both listeners must open
before the index prints its readiness line.

## Certificate verification failed

Check the index authority, server certificate validity and certificate
identity. For native TLS or external termination, the certificate must
match the index hostname and chain to a root trusted by the system.
Correct the index certificate or the system trust configuration.
Direct peer encryption is independent of the index certificate.

## Cannot initialize credential store

Check the process account and default base directory described in
[deployment](deployment.md). On POSIX, verify directory ownership,
absence of symbolic links and absence of writable non-sticky ancestors.
If an explicit store override is present, check that path instead.

On Linux, the default data directory may already exist but belong to
root, for example after a previous installation run with elevated
privileges. Inspect the directory chain for the index store:

```sh
namei -l "${XDG_DATA_HOME:-$HOME/.local/share}/redp2p-index/pact"
```

A missing store directory is normal before the first successful start.
The process account must be able to create it in the data directory.
If the account's own default data directories are incorrectly owned
by root, correct their ownership while logged in as that account:

```sh
sudo chown "$USER:$(id -gn)" "$HOME/.local" "$HOME/.local/share"
```

Apply this correction only to the affected personal directories.
Retry REDP2P; it creates the missing store with private permissions.

## Authentication failed

For a publisher, check the index registration password or named VIP
credential. For all roles, confirm protected signaling is available.

With external TLS termination, verify that the backend sees a configured
trusted proxy address and that the proxy sends
`X-Forwarded-Proto: https`. Check that the public URL uses HTTPS.
A plaintext connection to the backend cannot perform protected operations.

Private STUN authorization is also authenticated. Check the reachability
of the advertised UDP endpoint and the index's credential policy.
See [deployment](deployment.md).

## Publication not found or already active

A missing publication may be stopped, expired, inactive during initial
registration or temporarily suspended while mapping is renewed. Check
that the publisher printed its readiness line and remains running.
Verify the exact ID and index authority.

An occupied ID cannot be replaced. Close or lease expiry withdraws
the active publication but retains ownership. Resume with the saved
address and local contract. Revoked ownership requires administrative
resolution or a new ordinary publication. Invalid retained peer trust
fails authentication instead of silently enrolling again.

## Publication is visible but new connections time out

A publication can remain discoverable even when its publisher cannot
receive rendezvous notifications. Check that the index was upgraded
before the publisher. Behind a proxy or tunnel, verify that
`/v1/watch` passes the HTTP/1.1 WebSocket upgrade and authorization
header to the index. Ordinary HTTPS requests can succeed even when
the upgrade fails. See [deployment](deployment.md#external-https-termination).

## Capacity exhausted or deadline expired

The index and peer runtimes enforce separate bounds. A full index or
publisher cannot immediately accept another association. Release unused
connections or adjust appropriate index limits.

A connection deadline can expire during discovery, authentication,
mapping, enrollment or direct path checks. A larger timeout up to the
configured maximum may accommodate slow establishment, but cannot make
an unreachable network path usable. An existing publisher can stay
available while an individual consumer attempt fails.

## Publication succeeds but application traffic fails

1. Verify the service responds locally on the publisher's configured
    host and port.
2. Verify the publisher and consumer use the same TCP or UDP mode.
3. Confirm the consumer's listener port and local bind address.
4. Check whether the peer networks permit UDP exchange, including
    replies to the mapped addresses.
5. Check the selected index's online listing and retained local addresses.

A consumer readiness line confirms discovery and listener binding, not
a completed remote channel. The first application connection initiates
the remote path. A published service can also fail independently of
REDP2P.

If a direct path is blocked by NAT or firewall policy, change the network
configuration or use reachable networks. REDP2P does not relay traffic
through the index.

## Data stalls or an association closes

TCP runtime queues are bounded. Bridge receive overflow terminates
the affected association, while other connections remain independent.
For direct C channels, handle `KC_REDP2P_EBUSY` by retaining rejected
bytes and retrying on the drain event. `KC_REDP2P_ETOOBIG` requires a
smaller write. UDP can lose datagrams under pressure or during
establishment. See [API reference](api.md) and
[lifecycle](advanced/lifecycle.md).

## Transfer is slower than expected

Measure TCP directly between the same two endpoints, in both
directions, and compare the receiver's rate with the REDP2P rate.
Loopback and emulated tests do not measure the physical LAN or
Internet link. Check the chosen network interface and current link
conditions before attributing a difference to the transport.

## Process shutdown or store cleanup fails

Use the matching local `--close` command and check its exit status.
Use the actual bound index endpoint, not its public authority. If
startup used a store override, use the same override for management.
Close preserves contracts; delete revokes them. Full index deletion
recovers interrupted cleanup without manual directory removal.
A forced stop may leave an active publication until its lease expires.

[Documentation](readme.md)
