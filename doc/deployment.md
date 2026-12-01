# Deployment

A REDP2P deployment has two index-facing transports: HTTPS signaling
over TCP and authenticated private STUN over UDP. Publishers and
consumers also exchange UDP directly with one another.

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
For an NGINX HTTPS server on the same host, the following location
forwards the signaling requests:

```nginx
location /v1/ {
    proxy_pass http://127.0.0.1:9876;
    proxy_http_version 1.1;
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

An HTTP tunnel such as Cloudflare Tunnel can carry the HTTPS signaling
requests, but does not automatically expose the private STUN UDP
listener. Provide a separately reachable UDP endpoint. If the UDP
endpoint is inaccessible, the publication cannot activate.

## Peer networks

Peers need verified HTTPS access to the index, UDP access to its private
STUN endpoint, and a usable direct UDP path to each other. The
published TCP service does not require a public inbound TCP port.
Network policies and NAT behavior may still prevent direct establishment.
There is no relay fallback. See [connectivity](advanced/connectivity.md).

## Credential storage

REDP2P automatically creates persistent Pact stores for each role.
No credential directory configuration is required.

| Platform | Default base |
| --- | --- |
| POSIX with XDG_DATA_HOME | `$XDG_DATA_HOME` |
| macOS without XDG_DATA_HOME | `$HOME/Library/Application Support` |
| Other POSIX | `$HOME/.local/share` |
| Windows | `%LOCALAPPDATA%`, falling back to `%APPDATA%`. |

The index uses `redp2p-index/pact`, publishers use
`redp2p-publisher/pact`, and consumers use `redp2p-consumer/pact`,
relative to the default base. Role separation allows local peers and the
index to run under the same account without sharing opposing trust
records.

The base directory must satisfy the Pact storage security rules.
On POSIX, writable non-sticky ancestors and symbolic links are rejected.
Windows inherits the user profile ACLs. The library creates missing
directories automatically. A failure to initialize the store reports
`cannot initialize credential store`.

`KC_PACT_DIR` remains an optional advanced libpact override of the complete
store path, intended for controlled deployments and tests. If explicitly
used, assign separate paths to opposing roles. Existing stores are not
imported automatically. The index registry remains in memory; normal
enrollment establishes new scoped relationships after restart.

Protect the stores and backups; records are not encrypted at rest.
Do not remove a live store. See the
[libpact integration guide](https://gitlab.com/kaisarcode/libpact.c/-/blob/v1.2.0/doc/integration.md)
for storage restrictions.

## Operate and supervise

Monitor the readiness line, error output and exit status. Keep the index
running while accepting new publications. Restarting it invalidates
its in-memory grants; live publishers attempt recovery when their ID
is available. Established peer channels have independent credentials.

Use the platform's orderly shutdown signals to stop the process.
Allow it to release local resources and attempt authenticated
deregistration. Forced termination cannot perform that cleanup;
lease expiry bounds residual index state.

## Verify the deployment

Run [quickstart](quickstart.md) with the actual public authority and
repeat from the intended networks. Verify the TLS identity, publication
activation and application traffic, not just a TCP port check.

[CLI reference](cli.md) | [Troubleshooting](troubleshooting.md)
