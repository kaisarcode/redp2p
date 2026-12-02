# Integration

The native C library supports two ways to use REDP2P. Endpoint bridges
connect existing services and clients. Direct channels deliver application
bytes through callbacks. Both use the same index and peer establishment
runtime.

Include [libredp2p.h](../src/libredp2p.h) and link the library built for
the application target. See [build](build.md) for linking details.
All options structures are initialized to zero before setting fields.

## Open an endpoint bridge

This complete example publishes a TCP service on loopback port 8080.
It assumes a running HTTPS index and an existing service. Replace the
index authority with your deployment's value.

```c
#include "libredp2p.h"
#include <stdio.h>

/**
 * Report asynchronous bridge failures.
 * @return void.
 */
static void failure(int status, void *context) {
    (void)context;
    fprintf(stderr, "%s\n", kc_redp2p_strerror(status));
}

/**
 * Publish a local TCP service until the operator presses Enter.
 * @return Zero on successful open and shutdown, otherwise one.
 */
int main(void) {
    kc_redp2p_publisher_options_t publisher = {0};
    publisher.index = "index.example.com";
    publisher.protocol = KC_REDP2P_TCP;
    publisher.error = failure;

    kc_redp2p_bridge_options_t options = {0};
    options.publisher = &publisher;
    options.port = 8080;

    kc_redp2p_bridge_t *bridge = NULL;
    int rc = kc_redp2p_bridge_open(&bridge, &options);
    if (rc) {
        fprintf(stderr, "%s\n", kc_redp2p_strerror(rc));
        return 1;
    }

    const char *address = NULL;
    rc = kc_redp2p_bridge_address(bridge, &address);
    if (!rc) {
        puts(address);
        getchar();
    }
    kc_redp2p_bridge_close(bridge);
    return rc ? 1 : 0;
}
```

The library owns the service connections and all remote channel lifetime.
Index HTTPS verification is handled automatically by the library.

For a consumer bridge, use a `kc_redp2p_consumer_options_t` in
`options.consumer` instead of `options.publisher`. Set the desired
local listener port, or zero for an assigned port. The following fragment
shows the consumer configuration and port query. Substitute the ID
and authority returned by the publisher:

```c
kc_redp2p_consumer_options_t consumer = {0};
consumer.index = "index.example.com";
consumer.id = "a1b2c3d4";
consumer.protocol = KC_REDP2P_TCP;

kc_redp2p_bridge_options_t options = {0};
options.consumer = &consumer;
options.port = 0;

kc_redp2p_bridge_t *bridge = NULL;
uint16_t port = 0;
int rc = kc_redp2p_bridge_open(&bridge, &options);
if (!rc) {
    rc = kc_redp2p_bridge_port(bridge, &port);
}
```

Use `port` for the lifetime of the consumer listener, and close the
bridge on every exit path. Each local peer has its own channel.
Bridge role options must leave direct channel callbacks unset; only
`error` and `userdata` are used for notifications.

## Use direct channels

Use `kc_redp2p_publisher_open` and `kc_redp2p_consumer_open` when your
application owns the bytes rather than forwarding a local service.

A publisher receives a borrowed client handle on each connection. This
example callback accepts a channel and ends its local write direction
after a short greeting:

```c
/**
 * Send one greeting and finish the local TCP write direction.
 * @return void.
 */
static void greet(kc_redp2p_client_t *client, void *context) {
    (void)context;
    int rc = kc_redp2p_client_send(client, "hello", 5);
    if (!rc) rc = kc_redp2p_client_shutdown_write(client);
    if (rc) kc_redp2p_client_close(client);
}
```

Set `publisher.connect = greet` and use
`kc_redp2p_publisher_open(&publisher_handle, &publisher)` with the
publisher options above. Leave the publisher open while accepting
clients. The greeting is five bytes, not a message frame; a TCP consumer
may receive it in multiple callbacks.

For a direct consumer, set `receive`, `remote_eof`, `disconnect` and
`error` according to the application's needs, then call
`kc_redp2p_consumer_open`. A successful return means the channel itself
has been established. Consumer callbacks may start before open returns;
initialize their context beforehand.

Call `kc_redp2p_consumer_send` to send application bytes. On TCP, call
`kc_redp2p_consumer_shutdown_write` when the application has no more
bytes to send. Continue receiving until remote EOF and the final
disconnect. Release the owned handle with `kc_redp2p_consumer_close`
afterward. When closing from a callback, do not access the handle
after the callback returns.

## Manage application data

Receive buffers are borrowed for the duration of their callback. Copy
them if they must outlive it. Successful sends copy accepted bytes.
TCP preserves order, not write boundaries. UDP preserves datagram
boundaries but can lose or reorder datagrams.

Retain data rejected with `KC_REDP2P_EBUSY`. For TCP, retry the rejected
write when the drain callback indicates capacity. A payload returning
`KC_REDP2P_ETOOBIG` must be reduced or split at the application level.
Never resend bytes already accepted.

## Admit and terminate clients

For direct publisher channels, the connect callback is the application
admission point. Closing that client from connect rejects it before
receive callbacks begin. Applications that require authenticated user
identity can restrict application data until their own handshake
succeeds. The index publication ID is discovery information.

Serialize application calls on each handle and coordinate close with
any other callers. Use independent application state for independent
clients. Callback context must remain valid through final notification
and cleanup. See [lifecycle](advanced/lifecycle.md).

## Embed an index

The index uses `kc_redp2p_index_options_t` with
`kc_redp2p_index_open` and `kc_redp2p_index_close`. Configure native TLS
certificate and key bytes or use an explicitly trusted HTTPS proxy.
The index owns both its listeners. Query the actual signaling port
using `kc_redp2p_index_port`. Local publication snapshots returned by
`kc_redp2p_index_list` are released with `kc_redp2p_free`.

## Manage local contracts

```c
kc_redp2p_contract_entry_t *entries = NULL;
size_t count = 0;
int rc = kc_redp2p_publisher_list(&entries, &count);
if (!rc) {
    for (size_t i = 0; i < count; ++i) puts(entries[i].address);
}
kc_redp2p_free(entries);
```

Use the address-qualified close and delete operations from the
[API reference](api.md#local-administration) to manage retained
contracts without opening a handle. Handle owners still release their
handles explicitly. C does not detach processes.

## Next step

Use the [API reference](api.md) for all operations, callbacks and
configuration fields.
