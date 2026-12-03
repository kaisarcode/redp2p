# JavaScript host integration

The public scripting module is [libredp2p.js](../../src/libredp2p.js).
It calls an explicit request function supplied by the embedding
application. The native adapter in
[libredp2p-js.h](../../src/libredp2p-js.h) is compiled into both native
library artifacts. It owns native role handles, bounded event storage
and independent publisher client identities. It calls the public C
library for network operations.

This adapter is a host ABI. Application JavaScript uses the semantic
[JavaScript API](../javascript.md), not the adapter operations.

## Host responsibilities

Link the appropriate native library into the host. Allocate an opaque
session identifier for every successful native open and map it to the
returned `kc_redp2p_js_t`. Never expose native pointer values to a
document. Validate the calling document or execution context and its
allowed capabilities before dispatching requests.

The same adapter can be called from a libwvw application method,
a KCAPK extension backed by native code, or another native embedding.
Neither host is a REDP2P dependency. Their existing projects are not
modified by REDP2P; the embedding application supplies its bridge
method and marshals requests to the adapter.

Run potentially blocking open, stop and close operations outside the
UI thread. Serialize requests for a session and keep its native
handle alive until all requests complete. On page navigation or host
destruction, stop and release all sessions owned by that document.
Do not deliver an old document's results or events to a new one.

## Request contract

The function passed to `createRedp2p` receives `method` and `args` and
returns a Promise resolving to `{status, value, message}`. A status of
zero indicates success. Nonzero statuses are native REDP2P values;
include the text from `kc_redp2p_strerror` in `message` when available.
`next` returns NOT_FOUND (1) for an empty event queue.

For session operations other than open, `args.handle` is the
host's opaque string identifier. Client identifiers are unsigned
32-bit tokens scoped to one publisher session; zero selects a
direct consumer. They must never be converted to native addresses.

| Method | Native operation and result |
| --- | --- |
| open | `kc_redp2p_js_open`, returns `{handle, port, protocol, address}`; address is required only for publishing roles. |
| list | `kc_redp2p_js_list`, returns an array of ID strings; free the native listing. |
| next | `kc_redp2p_js_next`, returns `{type, client, status, data}`; copy data into a byte array and free it. |
| send | `kc_redp2p_js_send`, accepts `client` and `data` byte array. |
| shutdownWrite | `kc_redp2p_js_shutdown_write`, accepts `client`. |
| closeClient | `kc_redp2p_js_client_close`, accepts `client`. |
| stop | `kc_redp2p_js_stop`, stops the native role and retains final events. |
| release | `kc_redp2p_js_close`, releases the native adapter; retire the host identifier. |
| version | `kc_redp2p_version`, returns a string. |

Open receives `{role, options}`. Roles are INDEX (1), PUBLISHER (2),
CONSUMER (3) and BRIDGE (4), matching the native header. Convert
`options` to the corresponding C options struct. Field names match
the native fields; lengths and counts for arrays and index TLS bytes
are derived during marshalling. Leave callback fields and userdata
unset. For a bridge, convert the nested `publisher` or `consumer`
descriptor and its endpoint options. Validate types, lengths,
integer ranges and embedded NUL before calling C. The library copies
configuration on open. The host may release the temporary C buffers
when it returns.
For publisher and consumer roles, the optional `secret` field is a
nonempty UTF-8 string of at most 1024 bytes with no embedded NUL.
Pass it as the corresponding C string for the duration of open; the
library owns a copy. Do not include it in index configuration or logs.

The open result uses `kc_redp2p_js_port` for index and bridge port
metadata and `kc_redp2p_js_protocol` for the effective direct
transport (1 TCP, 2 UDP). For roles where those values do not apply,
return zero. If host-side registration or marshalling fails after
native open, close the adapter before reporting failure.

## Local management requests

These requests do not accept a session handle. Authorize local
administration separately from session ownership. Run the potentially
blocking operations outside the UI thread.

| Method and arguments | Public C dispatch |
| --- | --- |
| localList, role index, no endpoint | `kc_redp2p_index_instances` |
| localList, role index, endpoint | `kc_redp2p_index_contracts` |
| localList, role publisher or consumer | Corresponding role list. |
| localClose, role, target | Corresponding role close_local. |
| localDelete, role index, target | `kc_redp2p_index_delete_instance` |
| localDelete, role index, target, id | `kc_redp2p_index_delete` |
| localDelete, role publisher or consumer, target | Corresponding role delete. |

Return endpoint or address strings, or index identity objects with
`id`, boolean `online` and boolean `vip`. Copy snapshots and free
them with `kc_redp2p_free`. Preserve the native status, including
NOT_FOUND. For successful publisher open, use
`kc_redp2p_js_address` and copy the borrowed string into the response.
Local shutdown leaves session handles owned by the host until release.

## Events and lifetime

Event codes are CONNECT (1), RECEIVE (2), DRAIN (3), EOF (4),
DISCONNECT (5) and ERROR (6). The event status contains a disconnect
reason or native error as appropriate. Supply an empty data array
for a receive event with zero bytes. Every event buffer belongs to
the host after a successful next; copy it and release it using
`kc_redp2p_free`.

The adapter captures events before native callbacks return and
protects borrowed client identity until final disconnect. Client
tokens are never reused within a session. The scripting module
delivers connect before application receive, tracks pending sends
and consumes capacity events internally. JavaScript admission
happens after native establishment; closing a client from connect
prevents its queued receive events from reaching application callbacks.

The module consumes native events through its internal asynchronous
event pump. The host's next method is nonblocking. An empty queue
causes the module to yield before requesting again. The native and
JavaScript event queues each enforce 1024 events and 4 MiB of queued
payload. On overflow the session fails instead of silently losing
accepted TCP bytes or disconnect notifications. Stop joins native
workers and leaves final events readable. Release frees anything
remaining. Host teardown may directly close all owned adapters.

No production IPC service, standalone JavaScript engine, WASM module
or host-specific native extension is required or included.

## Test

Run the real JavaScript module against a private host fixture linked
to the native library:

```sh
make test js
make test wine js
```

Node.js is needed only for these tests. The fixture is a mode of the
test executable, not an additional product command. It uses isolated
Pact stores and native TLS/STUN fixtures. Both runners exercise the
same JavaScript assertions and actual native TCP, UDP and endpoint
bridge operations.

[JavaScript API](../javascript.md) | [Architecture](architecture.md)
