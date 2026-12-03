# CLI reference

The executable implements three roles using the public C library.
Run the help command for the installed version to inspect accepted
options.

## Synopsis

```text
redp2p idx [HOST:PORT] [options]
redp2p idx -l|--list
redp2p idx HOST:PORT -l|--list
redp2p idx HOST:PORT -c|--close
redp2p idx HOST:PORT -d|--delete
redp2p idx HOST:PORT PUBLISHER_ID -d|--delete
redp2p pub HOST[:PORT] (--tcp ENDPOINT | --udp ENDPOINT) [options]
redp2p pub ID@HOST[:PORT] (--tcp ENDPOINT | --udp ENDPOINT) [options]
redp2p pub -l|--list
redp2p pub ID@HOST[:PORT] -c|--close
redp2p pub ID@HOST[:PORT] -d|--delete
redp2p con ID@HOST[:PORT] (--tcp ENDPOINT | --udp ENDPOINT) [options]
redp2p con -l|--list
redp2p con ID@HOST[:PORT] -c|--close
redp2p con ID@HOST[:PORT] -d|--delete
redp2p --help
redp2p --version
```

Use `-h` or `--help` globally or with a command; `-v` and `--version`
print the global version. For publisher or consumer help, place the
help option immediately after the command.

## Addresses

| Value | Meaning |
| --- | --- |
| ID | 1 to 63 ASCII letters or digits, case-insensitive. |
| HOST[:PORT] | Index authority; default port 443. |
| [IPv6]:PORT | Bracketed IPv6 address with an explicit port. |
| ENDPOINT | Local PORT or HOST:PORT; a bare port selects loopback. |

A new ordinary publisher supplies only the authority. The index assigns
an eight-character lowercase Base36 ID. A complete address selects
a retained publisher identity or a reserved VIP with its credential.
Consumers always use a complete address. CLI authorities have no
scheme or path. Canonical addresses omit the default HTTPS port. All index client requests use verified HTTPS. A service
target requires a nonzero port. An index or consumer listener accepts
zero to request an available port.

## Index options

Omitting the positional endpoint selects loopback and an assigned TCP
port.

| Option | Meaning |
| --- | --- |
| `--url URL` | Public HTTP or HTTPS authority; supplies the advertised STUN host. |
| `--cert FILE` | Native TLS server certificate. |
| `--key FILE` | Matching private key, required with the certificate. |
| `--proxy IP` | Trusted numeric proxy address; repeatable. |
| `--stun-bind HOST:PORT` | Private UDP listener; defaults to the signaling bind host and actual TCP port. |
| `--stun-public HOST:PORT` | Advertised UDP endpoint; defaults to the public URL host or listen host, and actual UDP port. |
| `--pass PASS` | Global index authentication password for publishers; omitted means no global password. |
| `--vip ID:PASS` | Named publication credential; repeatable, with unique IDs. |
| `--reserved N` | Seats reserved from ordinary admission; zero selects the VIP count. |
| `--max-pub N` | Publication capacity; default 512, maximum 65536. |
| `--max-ids N` | Persistent identity capacity; default 4096. |
| `--id-ttl SECONDS` | Inactivity retention for ordinary identities; default 15552000 (180 days), zero disables expiry. |
| `--max-pending N` | Global pending connection capacity; default 4096, maximum 65536. |
| `--max-request N` | Maximum binary request size in bytes; default and maximum 65536. |
| `--lease MS` | Publication lease; default 120000 milliseconds. |
| `--pow N` | Registration HashWX effort; zero disables registration challenges. |
| `--stun-pow N` | Mandatory STUN HashWX effort; minimum 2, default 64 when omitted. |
| `--stun-lease MS` | STUN credential lifetime; 15000 to 600000, default 120000 milliseconds. |

Numeric options accept unsigned decimal values. For STUN bind, port zero
uses the actual TCP port; for the advertised endpoint, zero uses the
actual UDP port. Use an explicit reachable hostname or address when
binding a wildcard.

Without a certificate and key, the index listens on HTTP. External
HTTPS requires an HTTPS public URL and explicitly trusted proxies.
See [deployment](deployment.md).

The index reserves ordinary seats independently of VIP credentials.
Registration passwords have a 255-byte limit; VIP passwords must be
nonempty. Reserved seats cannot exceed the publication limit. The
index enforces additional fixed per-publication and source bounds
described in [security](advanced/security.md).

## Publisher and consumer options

| Option | Roles | Meaning |
| --- | --- | --- |
| `--tcp ENDPOINT` | pub, con | Select TCP stream service or listener. |
| `--udp ENDPOINT` | pub, con | Select UDP datagram service or listener. |
| `--pass PASS` | pub | Index authentication password (global or named VIP credential). |
| `--secret SECRET` | pub, con | Require the same nonempty endpoint secret (up to 1024 bytes). |
| `--timeout MS` | pub, con | Positive establishment timeout; default and effective maximum 30000 milliseconds. |

Exactly one transport option is required. Clients obtain the STUN
endpoint and temporary credentials automatically. HTTPS access to the
index uses system trust and verifies its hostname. Direct peer traffic
uses Pact protection. Set `--secret` on both endpoints to authenticate
new and resumed channels independently of the index. Omit it on both
for public access. The secret is never sent to the index or persisted by
REDP2P. Repeat it when restarting a protected publication. A mismatch
in the advertised authentication mode fails during discovery, before
binding the consumer listener. A peer authentication failure after startup
stops the consumer bridge and releases its port.

The publisher's endpoint is the service target. The consumer's endpoint
is the local listener. A publisher connects to its service per channel;
a consumer establishes a channel per local peer.

## Local management

Management runs under the local account, independently of remote
signaling. Do not mix management and transport options.

| Command | Effect |
| --- | --- |
| `idx --list` | List running local listening endpoints. |
| `idx HOST:PORT --list` | List retained identities and VIP reservations. |
| `idx HOST:PORT --close` | Stop the index, preserving its store. |
| `idx HOST:PORT --delete` | Stop and remove the complete instance store. |
| `idx HOST:PORT ID --delete` | Revoke one publisher ownership, retaining the index and any VIP reservation. |
| `pub --list`, `con --list` | List retained local addresses. |
| `pub ADDRESS --close`, `con ADDRESS --close` | Stop matching local runtimes, retaining contracts. |
| `pub ADDRESS --delete`, `con ADDRESS --delete` | Stop matching runtimes and revoke their local contracts. |

The corresponding short options are `-l`, `-c` and `-d`. Lists
are sorted and print one entry per line. Index identity entries
contain ID, online/offline and public/vip, separated by spaces.
Empty lists succeed without output. Select an index by its actual
numeric listening endpoint, rather than its public HTTPS authority.
Known offline targets can be closed; unknown targets fail. Closing
a consumer address stops all matching local consumers. Deletion
affects only the selected local store, not remote contracts.

## Process behavior

On desktop POSIX and Windows, startup returns after a bounded
readiness and acknowledgement exchange. The owner remains active
independently of the invoking terminal and standard streams. Native
and JavaScript handles stay in their embedding process. Detached
CLI startup is unavailable on iOS.

| Role | Standard output |
| --- | --- |
| idx | `port=N`: both signaling and private UDP listeners ready. |
| pub | Canonical `ID@HOST[:PORT]`: publication active. |
| con | `port=N`: discovery and local listener ready. |

Exit status 0 denotes success, 1 operation failure and 2 invalid
arguments. Startup and management diagnostics go to standard error.
A successful startup does not report subsequent runtime health.
Use local management commands for orderly shutdown.

## Environment

No environment variable is required. REDP2P creates separate persistent
credential stores for each role. See [deployment](deployment.md) for the
default paths, access restrictions and advanced storage override.

[Documentation](readme.md)
