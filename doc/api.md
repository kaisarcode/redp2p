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
| `publisher_t` | `publisher_open`, `publisher_close` | Own an active publication and its clients. |
| `client_t` | `client_send`, `client_shutdown_write`, `client_close` | Operate on one borrowed publisher client. |
| `consumer_t` | `consumer_open`, `consumer_send`, `consumer_shutdown_write`, `consumer_close` | Own one established direct channel. |
| `bridge_t` | `bridge_open`, `bridge_port`, `bridge_close` | Own a publication or listener and its endpoint associations. |

`kc_redp2p_free` releases library-owned allocations returned to the
caller, including the index listing. `kc_redp2p_strerror` returns a
static status description; `kc_redp2p_version` returns a static
manifest version string. Do not free these strings.

## Index configuration

Initialize `kc_redp2p_index_options_t` to zero.

| Fields | Meaning |
| --- | --- |
| `listen_host`, `listen_port` | TCP bind; NULL selects loopback, zero requests a port. |
| `public_url` | Advertised HTTP or HTTPS authority, used for default STUN host and external HTTPS policy. |
| `password` | Global publication admission credential. |
| `vips`, `vip_count` | Array of `kc_redp2p_vip_t` ID/password entries and count. |
| `reserved_seats` | Seats reserved from ordinary admission; zero uses VIP count. |
| `max_publications`, `max_pending`, `max_request_bytes` | Bounded index capacities. |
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
| `id` | Publication ID, 1 to 63 ASCII letters or digits. |
| `protocol` | `KC_REDP2P_TCP` or `KC_REDP2P_UDP`; consumer zero selects the advertised mode. |
| `bind_host`, `bind_port` | Direct UDP transport bind; NULL is wildcard, zero requests an assigned port. |
| `max_queued_bytes` | Per-channel output bound; default 1 MiB, maximum 64 MiB. |
| `connect_timeout_ms` | Establishment timeout; default and effective maximum 30000 ms. |
| `tls` | Optional HTTPS verification configuration. |
| `error`, `userdata` | Asynchronous error callback and application context. |

The publisher adds `password` for admission, `max_clients` for concurrent
clients (default 8, maximum 32) and `connect` for admission. The consumer
structure also contains `password`, but the current consumer runtime
does not use it for admission. Leave it unset.

## TLS configuration

`kc_redp2p_tls_options_t` contains byte pointers and sizes.
For an index, set `certificate`, `certificate_size`, `private_key`
and `private_key_size` together. For publisher and consumer HTTPS
verification, set `ca` and `ca_size` together for a custom CA. NULL CA
uses the native trust store. The optional `host` overrides the identity
to verify. It does not change the address used for the connection.
Client configurations must not include server certificate or key fields.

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
| NOT_FOUND | 1 | Publication not found. |
| EINVAL | -1 | Invalid argument or incompatible mode. |
| ENOMEM | -2 | Allocation failure. |
| EAUTH | -3 | Authentication or authorization failure. |
| EFULL | -4 | Capacity exhausted. |
| ETIMEOUT | -5 | Deadline expired. |
| ENET | -6 | Network failure. |
| EPROTO | -7 | Invalid protocol message. |
| EBUSY | -8 | Temporary pressure; retry when ready. |
| ECLOSED | -9 | Channel closed or local writes ended. |
| EEXIST | -10 | Publication already active or conflicting identity. |
| ECANCELED | -11 | Operation canceled. |
| EVERIFY | -12 | Certificate verification failed. |
| ETOOBIG | -13 | Payload exceeds the allowed size. |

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
