# Deployment

A REDP2P deployment has two index-facing transports: HTTPS signaling
over TCP, including secure WebSocket notifications for publishers, and
authenticated private STUN over UDP. Publishers and consumers exchange
application data directly with one another.

## Public endpoints

Choose a DNS name and signaling port for the index. Make its advertised
STUN address and UDP port reachable from the peer networks. The HTTPS
and STUN endpoints may have different hosts or ports.

For native HTTPS, see [run an index](index.md). For independent UDP
routing, configure the bind and advertised endpoint separately:

```sh
redp2p idx 0.0.0.0:9876 --url https://index.example.com:9876 --cert cert.pem --key key.pem --stun-bind 0.0.0.0:3478 --stun-public stun.example.com:3478
```

Here the host accepts TCP 9876 and UDP 3478. The peers use
`index.example.com:9876` for signaling and automatically obtain
`stun.example.com:3478` from the index.

If the index is behind NAT, forward the corresponding public UDP port
to its private listener. Set `--stun-public` to the endpoint peers
actually reach, not the private bind address.

## External HTTPS termination

A reverse proxy can terminate TLS on port 443 and forward HTTP to an
index bound to loopback. The private UDP listener remains separate:

```sh
redp2p idx 127.0.0.1:9876 --url https://index.example.com --proxy 127.0.0.1 --stun-bind 0.0.0.0:3478 --stun-public stun.example.com:3478
```

Configure the proxy to serve the certificate for `index.example.com`.
Allow HTTP/1.1 WebSocket upgrades on `/v1/watch` and preserve the
`Authorization` header without logging its value. With NGINX, add the
following map to the `http` context and the location to the HTTPS
`server` block. See [NGINX WebSocket proxying](https://nginx.org/en/docs/http/websocket.html).

```nginx
map $http_upgrade $redp2p_connection {
    default upgrade;
    '' close;
}
```

```nginx
location /v1/ {
    proxy_pass http://127.0.0.1:9876;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $redp2p_connection;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

The index accepts forwarded HTTPS only from an explicitly trusted
numeric socket peer and with the HTTPS public URL configured.
`X-Forwarded-For` must be a single numeric client address, not an
appended chain. The proxy should overwrite incoming forwarding headers.
Protect the proxy-to-index hop and restrict backend access to trusted
infrastructure. Disable proxy caching of signaling responses.

An HTTP tunnel such as Cloudflare Tunnel can carry HTTPS signaling and
WebSocket notifications. It does not expose the private STUN listener
in this configuration. Provide a separately reachable UDP endpoint.
If that endpoint is inaccessible, the publication cannot activate.

## Upgrade an index

Update the index and confirm that any proxy or tunnel passes WebSocket
upgrades before updating publishers. Keep the listening endpoint and
credential store to retain publication ownership. The index still
accepts polling from older publishers, but a 0.5.0 publisher requires
WebSocket support and does not fall back to polling. No additional
TCP listener is needed.

## Peer networks

Peers need verified HTTPS access to the index, UDP access to its private
STUN endpoint, and a usable direct UDP path to each other. The
published TCP service does not require a public inbound TCP port.
Network policies and NAT behavior may still prevent direct establishment.
There is no relay fallback. Private candidates are selected automatically
from the actual local interfaces and selected on-link route, not just
matching subnet strings. Overlapping VPN and LAN routes must allow the
direct path through the appropriate interface. Apple mobile platforms
also require the operating system's local network permission.

Once established, peers independently renew authenticated consent over
the selected UDP endpoint. Index or STUN interruption does not end a
channel whose direct path remains live. A changed NAT mapping or route
that prevents renewal terminates that channel after its remaining
consent lease. There is no automatic migration of an established
connection. See [connectivity](advanced/connectivity.md).

## Credential storage

REDP2P automatically creates persistent Pact stores for each role.
No credential directory configuration is required.

| Platform | Default base |
| --- | --- |
| POSIX with XDG_DATA_HOME | `$XDG_DATA_HOME` |
| macOS without XDG_DATA_HOME | `$HOME/Library/Application Support` |
| Other POSIX | `$HOME/.local/share` |
| Windows | `%LOCALAPPDATA%`, falling back to `%APPDATA%`. |

The index uses `redp2p-index/pact` as a private parent. Each canonical
numeric listening endpoint has its own `instance-<hex-encoded-endpoint>`
child store. Publishers use `redp2p-publisher/pact` and consumers use
`redp2p-consumer/pact`, relative to the base. Stable endpoint locks
and deletion markers live outside the removable instance store.

The base directory must satisfy the Pact storage security rules.
On POSIX, writable non-sticky ancestors and symbolic links are rejected.
Windows administrative state uses account-private ACLs and protected
file creation descriptors. The library creates missing
directories automatically. A failure to initialize the store reports
`cannot initialize credential store`.

`KC_PACT_DIR` remains an optional advanced libpact override of the complete
store path, intended for controlled deployments and tests. If explicitly
used, assign separate absolute paths to opposing roles. For indexes
this selects the parent of endpoint-specific stores. Existing
unqualified index stores are not imported automatically. Retained
ownership, VIPs and peer trust survive close; leases, mappings and
rendezvous state do not.

Protect the stores and backups; records are not encrypted at rest.
Do not remove a live store. See the
[libpact integration guide](https://gitlab.com/kaisarcode/libpact.c/-/blob/v1.4.0/doc/integration.md)
for storage restrictions.

## Operate and supervise

CLI starts return after readiness. Use `redp2p idx --list` for
running indexes and an endpoint-qualified list for retained ownership.
Restart the same listening endpoint to restore its identity registry.
Live publishers attempt authenticated resume. Established peer
channels remain independent of the index.

Use local `--close` for orderly shutdown and `--delete` for
revocation. Index endpoint-only deletion removes the entire store,
including VIPs. Forced termination leaves durable state intact;
lease expiry bounds residual remote activity. See the
[CLI reference](cli.md#local-management).

## Verify the deployment

Run [quickstart](quickstart.md) with the actual public authority and
repeat from the intended networks. Verify the TLS identity, publication
activation and application traffic, not just a TCP port check.

[CLI reference](cli.md) | [Troubleshooting](troubleshooting.md)
