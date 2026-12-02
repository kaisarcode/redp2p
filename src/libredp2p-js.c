/**
 * libredp2p-js.c - Native scripting adaptation.
 * Summary: Own ordered events and safe native client identities for hosts.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "libredp2p-js.h"
#include "runtime.h"
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

#define EVENT_LIMIT 1024u
#define BYTE_LIMIT (4u * 1024u * 1024u)
#define CLIENT_LIMIT 32u

typedef struct event_node {
    struct event_node *next;
    kc_redp2p_js_event_t event;
} event_node;

typedef struct {
    uint32_t id;
    kc_redp2p_client_t *handle;
} client_slot;

struct kc_redp2p_js {
    kc_redp2p_index_t *index;
    kc_redp2p_publisher_t *publisher;
    kc_redp2p_consumer_t *consumer;
    kc_redp2p_bridge_t *bridge;
    client_slot clients[CLIENT_LIMIT];
    event_node *head;
    event_node *tail;
    size_t count;
    size_t bytes;
    uint32_t serial;
    uint16_t port;
    int role;
    int protocol;
    int failure;
    int stopped;
#ifdef _WIN32
    CRITICAL_SECTION mutex;
#else
    pthread_mutex_t mutex;
#endif
};

/**
 * Serialize native callbacks and scripting client access.
 * @return void.
 */
static void lock(kc_redp2p_js_t *s) {
#ifdef _WIN32
    EnterCriticalSection(&s->mutex);
#else
    pthread_mutex_lock(&s->mutex);
#endif
}

/**
 * Release adapter state.
 * @return void.
 */
static void unlock(kc_redp2p_js_t *s) {
#ifdef _WIN32
    LeaveCriticalSection(&s->mutex);
#else
    pthread_mutex_unlock(&s->mutex);
#endif
}

/**
 * Store an event and copy its borrowed data with the lock held.
 * @return void.
 */
static void enqueue(kc_redp2p_js_t *s, int type, uint32_t client,
    int status, const void *data, size_t size) {
    if (s->failure) return;
    if (s->count >= EVENT_LIMIT || size > BYTE_LIMIT - s->bytes) {
        s->failure = KC_REDP2P_EFULL;
        return;
    }
    event_node *node = calloc(1, sizeof(*node));
    void *copy = size ? malloc(size) : NULL;
    if (!node || (size && !copy)) {
        free(node);
        free(copy);
        s->failure = KC_REDP2P_ENOMEM;
        return;
    }
    if (size) memcpy(copy, data, size);
    node->event = (kc_redp2p_js_event_t){type, client, status, copy, size};
    if (s->tail) s->tail->next = node;
    else s->head = node;
    s->tail = node;
    ++s->count;
    s->bytes += size;
}

/**
 * Locate a still-borrowed native client with the adapter lock held.
 * @return Client slot or NULL.
 */
static client_slot *by_handle(kc_redp2p_js_t *s,
    kc_redp2p_client_t *client) {
    for (size_t i = 0; i < CLIENT_LIMIT; ++i)
        if (s->clients[i].handle == client) return &s->clients[i];
    return NULL;
}

/**
 * Resolve a scripting token without exposing native pointer identity.
 * @return Client handle or NULL.
 */
static kc_redp2p_client_t *by_id(kc_redp2p_js_t *s, uint32_t id) {
    if (!id) return NULL;
    for (size_t i = 0; i < CLIENT_LIMIT; ++i)
        if (s->clients[i].id == id) return s->clients[i].handle;
    return NULL;
}

/**
 * Assign a fresh token before any application receive event.
 * @return void.
 */
static void connected(kc_redp2p_client_t *client, void *context) {
    kc_redp2p_js_t *s = context;
    lock(s);
    client_slot *slot = NULL;
    for (size_t i = 0; i < CLIENT_LIMIT; ++i) {
        if (!s->clients[i].handle) {
            slot = &s->clients[i];
            break;
        }
    }
    if (!slot || s->serial == UINT32_MAX) s->failure = KC_REDP2P_EFULL;
    if (!s->failure) {
        slot->id = ++s->serial;
        slot->handle = client;
        enqueue(s, KC_REDP2P_JS_CONNECT, slot->id, 0, NULL, 0);
    }
    int failed = s->failure;
    unlock(s);
    if (failed) kc_redp2p_client_close(client);
}

/**
 * Preserve ordered publisher client events and invalidate final tokens.
 * @return void.
 */
static void client_event(kc_redp2p_client_t *client, void *context,
    int type, int status, const void *data, size_t size) {
    kc_redp2p_js_t *s = context;
    lock(s);
    client_slot *slot = by_handle(s, client);
    if (slot) {
        enqueue(s, type, slot->id, status, data, size);
        if (type == KC_REDP2P_JS_DISCONNECT) {
            slot->id = 0;
            slot->handle = NULL;
        }
    }
    unlock(s);
}

/**
 * Copy one incoming publisher payload.
 * @return void.
 */
static void received(kc_redp2p_client_t *client, const void *data,
    size_t size, void *context) {
    client_event(client, context, KC_REDP2P_JS_RECEIVE, 0, data, size);
}

/**
 * Record renewed publisher output capacity.
 * @return void.
 */
static void drained(kc_redp2p_client_t *client, void *context) {
    client_event(client, context, KC_REDP2P_JS_DRAIN, 0, NULL, 0);
}

/**
 * Record publisher directional EOF.
 * @return void.
 */
static void eof(kc_redp2p_client_t *client, void *context) {
    client_event(client, context, KC_REDP2P_JS_EOF, 0, NULL, 0);
}

/**
 * Record the publisher's final callback before native release.
 * @return void.
 */
static void disconnected(kc_redp2p_client_t *client, int reason,
    void *context) {
    client_event(client, context, KC_REDP2P_JS_DISCONNECT, reason, NULL, 0);
}

/**
 * Retain one consumer or role event.
 * @return void.
 */
static void role_event(void *context, int type, int status,
    const void *data, size_t size) {
    kc_redp2p_js_t *s = context;
    lock(s);
    enqueue(s, type, 0, status, data, size);
    unlock(s);
}

/**
 * Copy one direct consumer payload.
 * @return void.
 */
static void consumer_received(kc_redp2p_consumer_t *consumer,
    const void *data, size_t size, void *context) {
    (void)consumer;
    role_event(context, KC_REDP2P_JS_RECEIVE, 0, data, size);
}

/**
 * Record renewed consumer output capacity.
 * @return void.
 */
static void consumer_drained(kc_redp2p_consumer_t *consumer, void *context) {
    (void)consumer;
    role_event(context, KC_REDP2P_JS_DRAIN, 0, NULL, 0);
}

/**
 * Record consumer directional EOF.
 * @return void.
 */
static void consumer_eof(kc_redp2p_consumer_t *consumer, void *context) {
    (void)consumer;
    role_event(context, KC_REDP2P_JS_EOF, 0, NULL, 0);
}

/**
 * Record the consumer's final notification.
 * @return void.
 */
static void consumer_disconnected(kc_redp2p_consumer_t *consumer,
    int reason, void *context) {
    (void)consumer;
    role_event(context, KC_REDP2P_JS_DISCONNECT, reason, NULL, 0);
}

/**
 * Record a native runtime failure.
 * @return void.
 */
static void failed(int status, void *context) {
    role_event(context, KC_REDP2P_JS_ERROR, status, NULL, 0);
}

/**
 * Configure the callback-owned publisher or its bridge.
 * @return Public status.
 */
static int publisher_options(kc_redp2p_js_t *s,
    kc_redp2p_publisher_options_t *out,
    const kc_redp2p_publisher_options_t *in, int direct) {
    if (!in || in->connect || in->receive || in->drain || in->remote_eof ||
        in->disconnect || in->error || in->userdata) return KC_REDP2P_EINVAL;
    *out = *in;
    out->error = failed;
    out->userdata = s;
    if (direct) {
        out->connect = connected;
        out->receive = received;
        out->drain = drained;
        out->remote_eof = eof;
        out->disconnect = disconnected;
    }
    s->protocol = in->protocol;
    return KC_REDP2P_OK;
}

/**
 * Configure the callback-owned consumer or its bridge.
 * @return Public status.
 */
static int consumer_options(kc_redp2p_js_t *s,
    kc_redp2p_consumer_options_t *out,
    const kc_redp2p_consumer_options_t *in, int direct) {
    if (!in || in->receive || in->drain || in->remote_eof ||
        in->disconnect || in->error || in->userdata) return KC_REDP2P_EINVAL;
    *out = *in;
    out->error = failed;
    out->userdata = s;
    if (direct) {
        out->receive = consumer_received;
        out->drain = consumer_drained;
        out->remote_eof = consumer_eof;
        out->disconnect = consumer_disconnected;
    }
    s->protocol = in->protocol;
    return KC_REDP2P_OK;
}

/**
 * Compose the selected native role with adapter-owned callbacks.
 * @return Public status.
 */
static int start(kc_redp2p_js_t *s, const kc_redp2p_js_options_t *o) {
    kc_redp2p_publisher_options_t p;
    kc_redp2p_consumer_options_t c;
    int rc = KC_REDP2P_EINVAL;
    if (o->role == KC_REDP2P_JS_INDEX && o->index) {
        kc_redp2p_index_options_t index = *o->index;
        if (index.error || index.userdata) return rc;
        index.error = failed;
        index.userdata = s;
        rc = kc_redp2p_index_open(&s->index, &index);
        if (!rc) rc = kc_redp2p_index_port(s->index, &s->port);
    } else if (o->role == KC_REDP2P_JS_PUBLISHER) {
        rc = publisher_options(s, &p, o->publisher, 1);
        if (!rc) rc = kc_redp2p_publisher_open(&s->publisher, &p);
    } else if (o->role == KC_REDP2P_JS_CONSUMER) {
        rc = consumer_options(s, &c, o->consumer, 1);
        if (!rc) rc = kc_redp2p_consumer_open(&s->consumer, &c);
        if (!rc && !s->protocol)
            s->protocol = redp2p_consumer_protocol(s->consumer);
    } else if (o->role == KC_REDP2P_JS_BRIDGE && o->bridge) {
        kc_redp2p_bridge_options_t bridge = *o->bridge;
        if (!!bridge.publisher == !!bridge.consumer) return rc;
        if (bridge.publisher) {
            rc = publisher_options(s, &p, bridge.publisher, 0);
            bridge.publisher = &p;
        } else {
            rc = consumer_options(s, &c, bridge.consumer, 0);
            bridge.consumer = &c;
        }
        if (!rc) rc = kc_redp2p_bridge_open(&s->bridge, &bridge);
        if (!rc && bridge.consumer)
            rc = kc_redp2p_bridge_port(s->bridge, &s->port);
        else if (!rc) s->port = bridge.port;
    }
    return rc;
}

/**
 * Allocate a session before any native callbacks may arrive.
 * @return Public status.
 */
int kc_redp2p_js_open(kc_redp2p_js_t **out,
    const kc_redp2p_js_options_t *options) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!options || (!!options->index + !!options->publisher +
        !!options->consumer + !!options->bridge) != 1) return KC_REDP2P_EINVAL;
    kc_redp2p_js_t *s = calloc(1, sizeof(*s));
    if (!s) return KC_REDP2P_ENOMEM;
#ifdef _WIN32
    InitializeCriticalSection(&s->mutex);
#else
    if (pthread_mutex_init(&s->mutex, NULL)) {
        free(s);
        return KC_REDP2P_ENOMEM;
    }
#endif
    s->role = options->role;
    int rc = start(s, options);
    if (rc) kc_redp2p_js_close(s);
    else *out = s;
    return rc;
}

/**
 * Return the effective local port stored at open.
 * @return Public status.
 */
int kc_redp2p_js_port(kc_redp2p_js_t *s, uint16_t *port) {
    if (!s || !port || s->stopped || (!s->index && !s->bridge))
        return KC_REDP2P_EINVAL;
    *port = s->port;
    return KC_REDP2P_OK;
}

/**
 * Return a borrowed immutable publisher address for the host.
 * @return Public status.
 */
int kc_redp2p_js_address(kc_redp2p_js_t *s, const char **address) {
    if (!address) return KC_REDP2P_EINVAL;
    *address = NULL;
    if (!s || s->stopped) return KC_REDP2P_EINVAL;
    if (s->publisher) return kc_redp2p_publisher_address(s->publisher, address);
    if (s->bridge) return kc_redp2p_bridge_address(s->bridge, address);
    return KC_REDP2P_EINVAL;
}

/**
 * Return the selected channel mode.
 * @return Protocol or zero.
 */
int kc_redp2p_js_protocol(kc_redp2p_js_t *s) {
    return s && !s->stopped ? s->protocol : 0;
}

/**
 * Copy active publication identifiers.
 * @return Public status.
 */
int kc_redp2p_js_list(kc_redp2p_js_t *s,
    kc_redp2p_index_entry_t **entries, size_t *count) {
    if (!s || !s->index || s->stopped) return KC_REDP2P_EINVAL;
    return kc_redp2p_index_list(s->index, entries, count);
}

/**
 * Transfer the oldest complete event to the host.
 * @return Public status.
 */
int kc_redp2p_js_next(kc_redp2p_js_t *s, kc_redp2p_js_event_t *event) {
    if (!s || !event) return KC_REDP2P_EINVAL;
    memset(event, 0, sizeof(*event));
    lock(s);
    int rc = s->failure;
    if (!rc && !s->head) rc = KC_REDP2P_NOT_FOUND;
    if (!rc) {
        event_node *node = s->head;
        *event = node->event;
        s->head = node->next;
        if (!s->head) s->tail = NULL;
        --s->count;
        s->bytes -= event->size;
        free(node);
    }
    unlock(s);
    return rc;
}

/**
 * Send through a live opaque client token or the direct consumer.
 * @return Public status.
 */
int kc_redp2p_js_send(kc_redp2p_js_t *s, uint32_t client,
    const void *data, size_t size) {
    if (!s) return KC_REDP2P_EINVAL;
    lock(s);
    int rc = s->failure ? s->failure : KC_REDP2P_ECLOSED;
    if (!s->failure && !s->stopped) {
        kc_redp2p_client_t *handle = by_id(s, client);
        if (handle) rc = kc_redp2p_client_send(handle, data, size);
        else if (!client && s->consumer)
            rc = kc_redp2p_consumer_send(s->consumer, data, size);
    }
    unlock(s);
    return rc;
}

/**
 * End one live TCP write direction.
 * @return Public status.
 */
int kc_redp2p_js_shutdown_write(kc_redp2p_js_t *s, uint32_t client) {
    if (!s) return KC_REDP2P_EINVAL;
    lock(s);
    int rc = s->failure ? s->failure : KC_REDP2P_ECLOSED;
    if (!s->failure && !s->stopped) {
        kc_redp2p_client_t *handle = by_id(s, client);
        if (handle) rc = kc_redp2p_client_shutdown_write(handle);
        else if (!client && s->consumer)
            rc = kc_redp2p_consumer_shutdown_write(s->consumer);
    }
    unlock(s);
    return rc;
}

/**
 * Request closure without waiting while the final callback is pinned.
 * @return Public status.
 */
int kc_redp2p_js_client_close(kc_redp2p_js_t *s, uint32_t client) {
    if (!s || !client) return KC_REDP2P_EINVAL;
    lock(s);
    kc_redp2p_client_t *handle = by_id(s, client);
    int rc = KC_REDP2P_ECLOSED;
    if (!s->stopped && handle) {
        redp2p_client_request_close(handle);
        rc = KC_REDP2P_OK;
    }
    unlock(s);
    return rc;
}

/**
 * Join native workers before releasing callback context.
 * @return void.
 */
void kc_redp2p_js_stop(kc_redp2p_js_t *s) {
    if (!s || s->stopped) return;
    lock(s);
    s->stopped = 1;
    unlock(s);
    kc_redp2p_bridge_close(s->bridge);
    kc_redp2p_consumer_close(s->consumer);
    kc_redp2p_publisher_close(s->publisher);
    kc_redp2p_index_close(s->index);
    s->bridge = NULL;
    s->consumer = NULL;
    s->publisher = NULL;
    s->index = NULL;
}

/**
 * Release the session and every undelivered event.
 * @return void.
 */
void kc_redp2p_js_close(kc_redp2p_js_t *s) {
    if (!s) return;
    kc_redp2p_js_stop(s);
    while (s->head) {
        event_node *node = s->head;
        s->head = node->next;
        free(node->event.data);
        free(node);
    }
#ifdef _WIN32
    DeleteCriticalSection(&s->mutex);
#else
    pthread_mutex_destroy(&s->mutex);
#endif
    free(s);
}
