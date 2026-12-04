# API reference

The public C interface is declared in
[libredp2p.h](../src/libredp2p.h). Include that header and link the
matching library. Its declarations and DocBlocks are the canonical
signatures and ownership contract.

## Handles and operations

All names in the following table have the prefix `kc_redp2p_`.
Open operations return a status and set the output handle on success.
A failed open leaves no owned handle. Close operations accept NULL.

| Handle type suffix | Operations | Purpose |
| --- | --- | --- |
| `index_t` | `index_open`, `index_port`, `index_list`, `index_close` | Own an index, inspect its bound TCP port and list active IDs. |
| `publisher_t` | `publisher_open`, `publisher_address`, `publisher_close` | Own an active publication and its clients. |
| `client_t` | `client_send`, `client_shutdown_write`, `client_close` | Operate on one borrowed publisher client. |
| `consumer_t` | `consumer_open`, `consumer_send`, `consumer_shutdown_write`, `consumer_close` | Own one established direct channel. |
| `bridge_t` | `bridge_open`, `bridge_address`, `bridge_port`, `bridge_status`, `bridge_close` | Own a publication or listener and its endpoint associations. |

`kc_redp2p_free` releases library-owned allocations returned to the
caller, including the index listing. `kc_redp2p_strerror` returns a
static status description; `kc_redp2p_version` returns a static
manifest version string. Do not free these strings.

## Local administration

All operations use the `kc_redp2p_` prefix and require no live handle.

| Operation | Effect |
| --- | --- |
| `index_instances(out, count)` | List running local endpoints. |
| `index_contracts(endpoint, out, count)` | List retained identities with online and VIP flags. |
| `index_close_local(endpoint)` | Stop the selected index, retaining its store. |
| `index_delete_instance(endpoint)` | Stop and remove the complete index store. |
| `index_delete(endpoint, id)` | Revoke one publisher ownership, preserving any VIP reservation. |
| `publisher_list(out, count)`, `consumer_list(out, count)` | List retained local addresses. |
| `publisher_close_local(address)`, `consumer_close_local(address)` | Stop matching local runtimes without revocation. |
| `publisher_delete(address)`, `consumer_delete(address)` | Stop and revoke matching local contracts. |

Snapshots use `kc_redp2p_instance_entry_t`, `kc_redp2p_identity_entry_t`
or `kc_redp2p_contract_entry_t` and are sorted by endpoint, ID or
address. Release them with `kc_redp2p_free`. Empty results are NULL
with count zero. Local close preserves owned handles until their
matching handle close. Do not invoke synchronous local management
from a callback of a runtime it must stop.

## Index configuration

Initialize `kc_redp2p_index_options_t` to zero.

| Fields | Meaning |
| --- | --- |
| `listen_host`, `listen_port` | TCP bind; NULL selects loopback, zero requests a port. |
| `public_url` | Advertised HTTP or HTTPS authority, used for default STUN host and external HTTPS policy. |
| `password` | Global index authentication password for publishers. |
| `vips`, `vip_count` | Array of `kc_redp2p_vip_t` ID/password entries and count. |
| `reserved_seats` | Seats reserved from ordinary admission; zero uses VIP count. |
| `max_publications`, `max_pending`, `max_request_bytes` | Bounded index capacities. |
| `max_identities` | Retained identity capacity; zero selects default. |
| `identity_ttl_seconds`, `identity_ttl_disabled` | Ordinary inactivity retention; zero seconds selects default unless disabled. |
| `lease_ms`, `pow_effort` | Lease duration and registration HashWX effort. Zero effort disables only registration challenges. |
| `stun_bind_host`, `stun_bind_port` | UDP bind; defaults to effective TCP bind host and port. |
| `stun_public_host`, `stun_public_port` | Advertised UDP endpoint; defaults to public URL host or listen host and effective UDP port. |
| `stun_pow_effort`, `stun_credential_ms` | Positive STUN proof policy and credential lifetime; zero selects defaults. |
| `trusted_proxies`, `trusted_proxy_count` | Numeric trusted proxy addresses and count. |
| `tls` | Optional native server identity. |
| `error`, `userdata` | Asynchronous failure callback and context. |

The [CLI reference](cli.md#index-options) defines the equivalent
configuration defaults and ranges. Open requires both listeners to be
ready. `index_port` returns the bound TCP port in host byte order.
`index_list` returns an owned snapshot of active `kc_redp2p_index_entry_t`
records, each containing an ID. Release the array with
`kc_redp2p_free`. An empty snapshot is NULL with count zero.

## Peer configuration

Both `kc_redp2p_publisher_options_t` and
`kc_redp2p_consumer_options_t` share these fields:

| Field | Meaning |
| --- | --- |
| `index` | HTTPS URL with authority only, or bare authority with implicit HTTPS and port 443. |
| `id` | Consumer target or publisher resume/VIP ID. NULL or empty selects a new ordinary publisher. IDs contain 1 to 63 ASCII letters or digits. |
| `protocol` | `KC_REDP2P_TCP` or `KC_REDP2P_UDP`; consumer zero selects the advertised mode. |
| `bind_host`, `bind_port` | Direct UDP transport bind; NULL is wildcard, zero requests an assigned port. |
| `max_queued_bytes` | Per-channel output bound; default 1 MiB, maximum 64 MiB. |
| `connect_timeout_ms` | Establishment timeout; default and effective maximum 30000 ms. |
| `secret` | Optional shared endpoint secret (1 to 1024 bytes); NULL selects public access. |
| `error`, `userdata` | Asynchronous error callback and application context. |

The publisher adds `password` for index authentication, `max_clients` for concurrent
clients (default 8, maximum 32) and `connect` for admission. The consumer
structure also contains `password`, which is reserved and ignored.
Both roles accept `secret` independently of index admission. A configured
secret must match at both endpoints, including on retained peer resume.
The index never receives it. The role options structures gained a trailing
field; rebuild C consumers against the updated header.

Publisher and publishing bridge address queries return borrowed
immutable canonical strings valid until handle close. Copy an address
before releasing the handle. `bridge_status` returns OK while active,
ECLOSED after shutdown or the terminal runtime error.

## Index TLS configuration

`kc_redp2p_tls_options_t` contains the index certificate and private key
byte pointers and sizes. Set `certificate`, `certificate_size`,
`private_key` and `private_key_size` together for native HTTPS.
Publishers and consumers verify the index hostname against system trust
automatically. Their direct peer channels use Pact protection.

Configuration strings and byte buffers are copied during open.
The application owns callback context throughout the handle lifetime.

## Bridge configuration

`kc_redp2p_bridge_options_t` contains exactly one of `publisher`
or `consumer`, plus local `host` and `port`. A NULL host selects
loopback. The publisher service port must be nonzero. Consumer port zero
selects an available listener; only a consumer bridge supports
`bridge_port`.

`max_peers` sets the association limit, up to 32. Zero uses the
publisher's client capacity or the default consumer capacity of 8.
A TCP listener can hold up to that many additional unopened sockets
with reads suspended while its active associations finish. The same
bounded connect deadline applies to these sockets.
`idle_timeout_ms` defaults to 60000 for UDP associations.
A consumer bridge must leave the role's direct `bind_port` zero.
All direct channel callbacks must be NULL in bridge mode; configure
`error` and `userdata` for runtime notifications.

Publisher bridge open means active publication. Consumer bridge open
means successful discovery and listener binding. Remote channels are
created on local peer activity. Direct consumer open instead means
an authenticated channel has already been established.

## Callbacks

Publisher callbacks receive a borrowed `kc_redp2p_client_t`;
consumer callbacks receive the consumer handle. All include the
configured `userdata`.

| Field | Event |
| --- | --- |
| `connect` | Publisher only: channel established; application admission before receive. |
| `receive` | Borrowed application bytes and length. |
| `drain` | TCP output has capacity for the rejected write. |
| `remote_eof` | TCP peer ended its write direction; local writing remains possible. |
| `disconnect` | Final channel notification, with reason. |
| `error` | Runtime status notification; not necessarily the end of all channels. |

Callbacks execute on library threads and can start before open returns.
Callbacks for one channel do not overlap. Different channels may
execute concurrently. See [lifecycle](advanced/lifecycle.md) for
ownership and callback-driven close.

## Sending and closing

A successful send accepts the whole payload into a bounded queue.
TCP sends preserve byte order, while receive callbacks may split or
coalesce writes. A zero-length TCP write is a no-op. UDP sends one
datagram per write, including an empty datagram; its payload limit is
65000 bytes, additionally subject to the configured queue bound.

For TCP, `KC_REDP2P_EBUSY` signals temporary backpressure. Retry the
rejected bytes after drain; `KC_REDP2P_ETOOBIG` is a permanent size
failure for that configuration. UDP does not provide TCP's drain
notification. Successful enqueue does not guarantee remote delivery.

`shutdown_write` applies only to TCP, preserves accepted output and
keeps the reverse direction open. Further writes fail with
`KC_REDP2P_ECLOSED`. Close releases the handle or client and may
cancel unfinished traffic.

## Status codes

The names below have the prefix `KC_REDP2P_`.

| Status | Value | Meaning |
| --- | --- | --- |
| OK | 0 | Success. |
| NOT_FOUND | 1 | Publication or selected local target not found. |
| EINVAL | -1 | Invalid argument or incompatible mode. |
| ENOMEM | -2 | Allocation failure. |
| EAUTH | -3 | Authentication or authorization failure. |
| EFULL | -4 | Capacity exhausted. |
| ETIMEOUT | -5 | Deadline expired. |
| ENET | -6 | Network failure. |
| EPROTO | -7 | Invalid protocol message. |
| EBUSY | -8 | Temporary pressure or conflicting local ownership. |
| ECLOSED | -9 | Channel closed or local writes ended. |
| EEXIST | -10 | Publication already active or conflicting identity. |
| ECANCELED | -11 | Operation canceled. |
| EVERIFY | -12 | Certificate verification failed. |
| ETOOBIG | -13 | Payload exceeds the allowed size. |
| ESTORE | -14 | Local credential store or persistence operation failed. |

ESTORE is a local storage status and has no wire encoding.

Check for success with `rc == KC_REDP2P_OK`, rather than testing only
for negative values: `NOT_FOUND` is positive.

Disconnect reasons are separate from status codes:

| Reason suffix (KC_REDP2P_REASON_) | Value |
| --- | --- |
| REMOTE_CLOSE | 1 |
| LOCAL_CLOSE | 2 |
| ABORT | 3 |
| TIMEOUT | 4 |
| TRANSPORT_FAILURE | 5 |

The final callback receives a reason while its handle is still valid.
Close the owned consumer afterward. A publisher client is borrowed
and becomes invalid when its final callback returns.

[Integration examples](integration.md) | [JavaScript API](javascript.md) |
[Lifecycle](advanced/lifecycle.md)
