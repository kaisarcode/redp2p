# CLI reference

The executable implements three roles using the public C library.
Run the help command for the installed version to inspect accepted
options.

## Synopsis

```text
redp2p idx [HOST:PORT] [options]
redp2p pub ID@HOST[:PORT] (--tcp ENDPOINT | --udp ENDPOINT) [options]
redp2p con ID@HOST[:PORT] (--tcp ENDPOINT | --udp ENDPOINT) [options]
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

Publisher and consumer addresses take an authority without a scheme
or path. All index client requests use verified HTTPS. A service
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
| `--timeout MS` | pub, con | Positive establishment timeout; default and effective maximum 30000 milliseconds. |

Exactly one transport option is required. Clients obtain the STUN
endpoint and temporary credentials automatically. HTTPS access to the
index uses system trust and verifies its hostname. Direct peer traffic
uses Pact protection.

The publisher's endpoint is the service target. The consumer's endpoint
is the local listener. A publisher connects to its service per channel;
a consumer establishes a channel per local peer.

## Process behavior

Successful open prints one `port=N` readiness line on standard output.

| Role | Readiness |
| --- | --- |
| idx | Signaling and private UDP listeners open; N is the TCP port. |
| pub | Active publication; N is the configured local service port. |
| con | Publication discovered and local listener bound; N is the actual local port. |

Diagnostics go to standard error. Exit status 0 indicates successful
help, version or orderly operation; 1 indicates an open or reported
runtime failure; 2 indicates invalid arguments. Association errors can
be reported while the bridge continues serving other connections.
They contribute to its final exit status.

POSIX supports SIGINT and SIGTERM; Windows supports console Ctrl+C and
Ctrl+Break. These request orderly shutdown and resource cleanup.

## Environment

No environment variable is required. REDP2P creates separate persistent
credential stores for each role. See [deployment](deployment.md) for the
default paths, access restrictions and advanced storage override.

[Documentation](readme.md)
