/**
 * runtime.c - Public peer and endpoint runtimes.
 * Summary: Own publication, channels, queues and local service composition.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "runtime.h"
#include "connection.h"
#include "stream.h"
#include "byte-queue.h"
#include "wake.h"
#include "libnetl.h"
#include "management.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#include <time.h>
#endif

#define QUEUE_DEFAULT (1024u * 1024u)
#define QUEUE_PACKETS 1024u
#define IO_CHUNK 32768u
#define SERVICE_BUDGET 16u
#define CONNECT_DEFAULT 30000u
#define IDLE_DEFAULT 60000u
#define CLIENT_DEFAULT 8u
#define FLOW_RETRY_MS 80u
#define LINK_IDLE_MS 60000u

typedef struct runtime runtime;

typedef struct packet {
    struct packet *next;
    size_t size;
    size_t offset;
    uint8_t data[];
} packet;

typedef struct {
    packet *head;
    packet *tail;
    size_t bytes;
    size_t count;
} queue;

typedef struct {
    kc_netl_peer_t *peer;
    uint64_t deadline;
} waiting_peer;

struct kc_redp2p_publisher {
    runtime *owner;
};

struct kc_redp2p_consumer {
    runtime *owner;
};

struct kc_redp2p_bridge {
    runtime *owner;
};

struct kc_redp2p_client {
    runtime *owner;
    redp2p_connection connection;
    redp2p_direct *direct;
    redp2p_sessions *sessions;
    redp2p_stream *stream;
    kc_redp2p_client_t *link;
    uint32_t flow_id;
    uint32_t flow_high;
    uint64_t flow_seen;
    uint64_t flow_due;
    uint64_t flow_deadline;
    uint64_t flow_reset_due;
    uint32_t aborted_flows[64];
    kc_netl_t *local;
    kc_netl_peer_t *peer;
    char host[256];
    uint16_t port;
    queue outgoing;
    queue incoming;
    redp2p_byte_queue tcp_outgoing;
    redp2p_byte_queue tcp_incoming;
    size_t rejected;
    uint64_t activity;
    uint64_t send_retry_at;
    uint64_t local_retry_at;
    int started;
    int admitted;
    int write_closed;
    int shutdown_sent;
    int stream_ended;
    int remote_eof;
    int local_shutdown;
    int local_blocked;
    int local_ended;
    int graceful;
    int reason;
    int failure;
};

struct runtime {
    kc_redp2p_publisher_t publisher;
    kc_redp2p_consumer_t consumer;
    kc_redp2p_bridge_t bridge;
    kc_redp2p_publisher_options_t pub;
    kc_redp2p_consumer_options_t con;
    redp2p_index_target target;
    redp2p_registration registration;
    redp2p_publication publication;
    char address[KC_REDP2P_ID_MAX + 1 + REDP2P_STORE_AUTHORITY];
    kc_pact_t *trust;
    char directory[4096];
    redp2p_role_guard management;
    uint64_t management_at;
    uint64_t publication_retry_at;
    redp2p_wake *wake;
    redp2p_direct *direct;
    redp2p_sessions *sessions;
    kc_netl_t *listener;
    kc_redp2p_client_t *clients[REDP2P_SESSION_LIMIT];
    kc_redp2p_client_t *links[REDP2P_SESSION_LIMIT];
    int share_mode;
    waiting_peer waiting[REDP2P_SESSION_LIMIT];
    size_t waiting_count;
    char *password;
    char *secret;
    char bind_host[256];
    char host[256];
    uint16_t port;
    size_t limit;
    size_t capacity;
    size_t service_cursor;
    unsigned timeout;
    unsigned idle;
    int publishing;
    int bridging;
    int stop;
    int self_release;
    int launched;
    int failure;
    int index_error;
    int progressing;
    kc_redp2p_client_t *active_channel;
#ifdef _WIN32
    CRITICAL_SECTION mutex;
    HANDLE worker;
    DWORD worker_id;
#else
    pthread_mutex_t mutex;
    pthread_t worker;
#endif
};

/**
 * Read the monotonic runtime clock.
 * @return Milliseconds.
 */
static uint64_t now_ms(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
}

/**
 * Preserve the synchronous open and final transport drain cadence.
 * @return void.
 */
static void pause_owner(void) {
#ifdef _WIN32
    Sleep(5);
#else
    struct timespec delay = {0, 5000000};
    nanosleep(&delay, NULL);
#endif
}

/**
 * Serialize public operations and local endpoint callback state.
 * @return void.
 */
static void lock(runtime *r) {
#ifdef _WIN32
    EnterCriticalSection(&r->mutex);
#else
    pthread_mutex_lock(&r->mutex);
#endif
}

/**
 * Release the runtime state lock.
 * @return void.
 */
static void unlock(runtime *r) {
#ifdef _WIN32
    LeaveCriticalSection(&r->mutex);
#else
    pthread_mutex_unlock(&r->mutex);
#endif
}

/**
 * Determine whether the caller is the runtime worker.
 * @return Nonzero on the worker.
 */
static int on_owner(runtime *r) {
#ifdef _WIN32
    return r->launched && GetCurrentThreadId() == r->worker_id;
#else
    return r->launched && pthread_equal(pthread_self(), r->worker);
#endif
}

/**
 * Translate public network status codes.
 * @return Status.
 */
static int net_status(int rc) {
    switch (rc) {
        case KC_NETL_OK: return KC_REDP2P_OK;
        case KC_NETL_EBUSY: return KC_REDP2P_EBUSY;
        case KC_NETL_ECLOSED: return KC_REDP2P_ECLOSED;
        case KC_NETL_ENOMEM: return KC_REDP2P_ENOMEM;
        case KC_NETL_ETIMEDOUT: return KC_REDP2P_ETIMEOUT;
        case KC_NETL_EINVAL: return KC_REDP2P_EINVAL;
        default: return KC_REDP2P_ENET;
    }
}

/**
 * Copy one bounded queued payload without changing accepted bytes on failure.
 * @return Status.
 */
static int append(queue *q, size_t limit, const void *data, size_t size) {
    if (size > limit) return KC_REDP2P_ETOOBIG;
    if (size > limit - q->bytes || q->count >= QUEUE_PACKETS)
        return KC_REDP2P_EBUSY;
    packet *p = malloc(sizeof(*p) + size);
    if (!p) return KC_REDP2P_ENOMEM;
    p->next = NULL;
    p->size = size;
    p->offset = 0;
    if (size) memcpy(p->data, data, size);
    if (q->tail) q->tail->next = p;
    else q->head = p;
    q->tail = p;
    q->bytes += size;
    ++q->count;
    return KC_REDP2P_OK;
}

/**
 * Release the first completed payload.
 * @return void.
 */
static void pop(queue *q) {
    packet *p = q->head;
    q->head = p->next;
    if (!q->head) q->tail = NULL;
    q->bytes -= p->size;
    --q->count;
    free(p);
}

/**
 * Release queued data.
 * @return void.
 */
static void clear(queue *q) {
    while (q->head) pop(q);
}

/**
 * Allocate one stable channel slot with the runtime lock held.
 * @return New channel or NULL.
 */
static kc_redp2p_client_t *reserve(runtime *r) {
    if (r->stop) return NULL;
    for (size_t i = 0; i < r->capacity; ++i) {
        if (r->clients[i]) continue;
        kc_redp2p_client_t *c = calloc(1, sizeof(*c));
        if (!c) return NULL;
        c->owner = r;
        c->activity = now_ms();
        r->clients[i] = c;
        return c;
    }
    return NULL;
}

/**
 * Find a live local TCP peer or UDP association with the lock held.
 * @return Channel or NULL.
 */
static kc_redp2p_client_t *local_find(runtime *r, kc_netl_peer_t *peer) {
    int tcp = r->registration.mode == KC_REDP2P_TCP;
    for (size_t i = 0; i < r->capacity; ++i) {
        kc_redp2p_client_t *c = r->clients[i];
        if (!c || c->reason || c->failure) continue;
        if (tcp ? c->peer == peer : c->port == kc_netl_peer_port(peer) &&
            !strcmp(c->host, kc_netl_peer_host(peer))) return c;
    }
    return NULL;
}

/**
 * Retain the first channel failure with the lock held.
 * @return void.
 */
static void channel_fail(kc_redp2p_client_t *c, int rc) {
    if (!c->failure) c->failure = rc;
}

/**
 * Reserve local TCP input capacity before the first socket read.
 * The runtime lock is held by the connection callback.
 * @return void.
 */
static void bridge_tcp_peer(kc_redp2p_client_t *c, kc_netl_peer_t *peer) {
    c->peer = peer;
    int rc = redp2p_byte_queue_open(&c->tcp_outgoing, c->owner->limit);
    if (!rc) rc = net_status(kc_netl_peer_set_read_credit(peer,
        c->tcp_outgoing.capacity));
    if (rc) {
        channel_fail(c, rc);
        kc_netl_peer_abort(peer);
    }
}

/**
 * Copy local service or listener input into the matching outgoing queue.
 * @return void.
 */
static void local_input(kc_redp2p_client_t *c, const void *data, size_t size) {
    runtime *r = c->owner;
    if (c->reason || c->failure || c->write_closed) return;
    if (r->registration.mode == KC_REDP2P_UDP && size > REDP2P_RECORD_MAX)
        return;
    int rc = r->registration.mode == KC_REDP2P_TCP ?
        redp2p_byte_queue_append(&c->tcp_outgoing, data, size) :
        append(&c->outgoing, r->limit, data, size);
    if (rc && (r->registration.mode == KC_REDP2P_TCP ||
        rc == KC_REDP2P_ENOMEM)) channel_fail(c, rc);
    c->activity = now_ms();
}

/**
 * Publish a local service peer before it can receive bytes.
 * @return void.
 */
static void service_connect(kc_netl_peer_t *peer, void *context) {
    kc_redp2p_client_t *c = context;
    lock(c->owner);
    bridge_tcp_peer(c, peer);
    redp2p_wake_notify(c->owner->wake);
    unlock(c->owner);
}

/**
 * Queue bytes from one publisher-side local service.
 * @return void.
 */
static void service_receive(kc_netl_peer_t *peer, const void *data,
    size_t size, void *context) {
    (void)peer;
    kc_redp2p_client_t *c = context;
    lock(c->owner);
    local_input(c, data, size);
    redp2p_wake_notify(c->owner->wake);
    unlock(c->owner);
}

/**
 * Resume local service output when its rejected write fits.
 * @return void.
 */
static void service_drain(kc_netl_peer_t *peer, void *context) {
    (void)peer;
    kc_redp2p_client_t *c = context;
    lock(c->owner);
    c->local_blocked = 0;
    redp2p_wake_notify(c->owner->wake);
    unlock(c->owner);
}

/**
 * Record local service EOF after its previously received bytes.
 * @return void.
 */
static void service_eof(kc_netl_peer_t *peer, void *context) {
    (void)peer;
    kc_redp2p_client_t *c = context;
    lock(c->owner);
    c->write_closed = 1;
    redp2p_wake_notify(c->owner->wake);
    unlock(c->owner);
}

/**
 * Remove the borrowed local service peer before libnetl releases it.
 * @return void.
 */
static void service_disconnect(kc_netl_peer_t *peer, int reason,
    void *context) {
    kc_redp2p_client_t *c = context;
    lock(c->owner);
    if (c->peer == peer) c->peer = NULL;
    c->local_ended = 1;
    if (reason != KC_NETL_REASON_REMOTE_CLOSE || !c->write_closed ||
        !c->local_shutdown) channel_fail(c, KC_REDP2P_ENET);
    redp2p_wake_notify(c->owner->wake);
    unlock(c->owner);
}

/**
 * Record an asynchronous failure of one local service.
 * @return void.
 */
static void service_error(int status, void *context) {
    kc_redp2p_client_t *c = context;
    lock(c->owner);
    channel_fail(c, net_status(status));
    redp2p_wake_notify(c->owner->wake);
    unlock(c->owner);
}

/**
 * Remove one local socket from the bounded, unread admission queue.
 * The runtime mutex is held by each caller.
 * @return Removed socket and its original deadline.
 */
static waiting_peer waiting_remove(runtime *r, size_t i) {
    waiting_peer result = r->waiting[i];
    --r->waiting_count;
    memmove(r->waiting + i, r->waiting + i + 1,
        (r->waiting_count - i) * sizeof(*r->waiting));
    return result;
}

/**
 * Move local TCP sockets into available channel slots in arrival order.
 * @return void.
 */
static void promote_tcp(runtime *r) {
    lock(r);
    while (r->waiting_count && !r->stop && !r->failure) {
        if (now_ms() >= r->waiting[0].deadline) {
            waiting_peer expired = waiting_remove(r, 0);
            kc_netl_peer_abort(expired.peer);
            continue;
        }
        kc_redp2p_client_t *c = reserve(r);
        if (!c) break;
        waiting_peer waiting = waiting_remove(r, 0);
        c->flow_deadline = waiting.deadline;
        bridge_tcp_peer(c, waiting.peer);
    }
    unlock(r);
}

/**
 * Admit a local TCP peer without performing index operations on its worker.
 * @return void.
 */
static void listener_connect(kc_netl_peer_t *peer, void *context) {
    runtime *r = context;
    lock(r);
    kc_redp2p_client_t *c = r->waiting_count ? NULL : reserve(r);
    uint64_t expires = redp2p_deadline_after(now_ms(), r->timeout);
    if (c) {
        c->flow_deadline = expires;
        bridge_tcp_peer(c, peer);
    } else if (r->waiting_count < r->capacity &&
        !kc_netl_peer_set_read_credit(peer, 0)) {
        r->waiting[r->waiting_count++] = (waiting_peer){peer, expires};
    } else kc_netl_peer_abort(peer);
    redp2p_wake_notify(r->wake);
    unlock(r);
}

/**
 * Queue local input, creating bounded UDP associations on first use.
 * @return void.
 */
static void listener_receive(kc_netl_peer_t *peer, const void *data,
    size_t size, void *context) {
    runtime *r = context;
    lock(r);
    kc_redp2p_client_t *c = local_find(r, peer);
    if (!c && r->registration.mode == KC_REDP2P_UDP) {
        const char *host = kc_netl_peer_host(peer);
        if (host && strlen(host) < sizeof(r->host) &&
            kc_netl_peer_port(peer)) {
            c = reserve(r);
            if (c) {
                strcpy(c->host, host);
                c->port = kc_netl_peer_port(peer);
            }
        }
    }
    if (c) local_input(c, data, size);
    redp2p_wake_notify(r->wake);
    unlock(r);
}

/**
 * Resume one listener peer after its output queue drains.
 * @return void.
 */
static void listener_drain(kc_netl_peer_t *peer, void *context) {
    runtime *r = context;
    lock(r);
    kc_redp2p_client_t *c = local_find(r, peer);
    if (c) c->local_blocked = 0;
    redp2p_wake_notify(r->wake);
    unlock(r);
}

/**
 * Record a local listener peer's directional EOF.
 * @return void.
 */
static void listener_eof(kc_netl_peer_t *peer, void *context) {
    runtime *r = context;
    lock(r);
    kc_redp2p_client_t *c = local_find(r, peer);
    if (c) c->write_closed = 1;
    redp2p_wake_notify(r->wake);
    unlock(r);
}

/**
 * Clear a listener peer reference before it is released.
 * @return void.
 */
static void listener_disconnect(kc_netl_peer_t *peer, int reason,
    void *context) {
    runtime *r = context;
    lock(r);
    for (size_t i = 0; i < r->capacity; ++i) {
        kc_redp2p_client_t *c = r->clients[i];
        if (!c || c->peer != peer) continue;
        c->peer = NULL;
        c->local_ended = 1;
        if (reason != KC_NETL_REASON_REMOTE_CLOSE || !c->write_closed ||
            !c->local_shutdown) channel_fail(c, KC_REDP2P_ENET);
        break;
    }
    for (size_t i = 0; i < r->waiting_count; i++) {
        if (r->waiting[i].peer != peer) continue;
        (void)waiting_remove(r, i);
        break;
    }
    redp2p_wake_notify(r->wake);
    unlock(r);
}

/**
 * Latch a shared listener failure.
 * @return void.
 */
static void listener_error(int status, void *context) {
    runtime *r = context;
    lock(r);
    if (!r->failure) r->failure = net_status(status);
    redp2p_wake_notify(r->wake);
    unlock(r);
}

/**
 * Configure bounded local endpoints through libnetl's public API.
 * @return Options.
 */
static kc_netl_options_t local_options(runtime *r) {
    kc_netl_options_t o = {0};
    o.host = r->host;
    o.port = r->port;
    o.protocol = r->registration.mode == KC_REDP2P_TCP ?
        KC_NETL_TCP : KC_NETL_UDP;
    o.directional = 1;
    o.max_active_connections = r->capacity;
    o.max_queued_bytes = r->limit + 1024;
    o.max_total_queued_bytes = (r->limit + 1024) * r->capacity;
    o.connect_timeout_ms = r->timeout;
    return o;
}

/**
 * Open one local service for an admitted publisher channel.
 * @return Status.
 */
static int service_open(kc_redp2p_client_t *c) {
    kc_netl_options_t o = local_options(c->owner);
    o.tcp_mode = KC_NETL_TCP_CONNECT;
    o.connect = service_connect;
    o.remote_eof = service_eof;
    o.drain = service_drain;
    o.disconnect_ex = service_disconnect;
    o.max_total_queued_bytes = o.max_queued_bytes;
    return net_status(kc_netl_open(&c->local, &o, service_receive, NULL,
        service_error, c));
}

/**
 * Bind a consumer bridge listener before reporting readiness.
 * @return Status.
 */
static int listener_open(runtime *r) {
    kc_netl_options_t o = local_options(r);
    if (r->registration.mode == KC_REDP2P_TCP)
        o.max_active_connections = 2u * r->capacity;
    o.tcp_mode = KC_NETL_TCP_LISTEN;
    o.udp_mode = KC_NETL_UDP_BIND;
    o.connect = listener_connect;
    o.remote_eof = listener_eof;
    o.drain = listener_drain;
    o.disconnect_ex = listener_disconnect;
    int rc = net_status(kc_netl_open(&r->listener, &o, listener_receive,
        NULL, listener_error, r));
    kc_netl_endpoint_t endpoint = {0};
    if (!rc) rc = net_status(kc_netl_local(r->listener, &endpoint));
    if (!rc) r->port = endpoint.port;
    return rc;
}

/**
 * Scope shared peer links to TCP bridges only.
 * @return Nonzero when the runtime separates links and local flows.
 */
static int bridge_links(const runtime *r) {
    return r->bridging && r->registration.mode == KC_REDP2P_TCP;
}

static int link_used(runtime *r, const kc_redp2p_client_t *link);
static void link_close(runtime *r, size_t slot, int failure);

/**
 * Reserve a link independently of the aggregate local flow budget.
 * The runtime owner serializes link creation and release.
 * @return Owned link slot, or NULL when full.
 */
static kc_redp2p_client_t *reserve_link(runtime *r) {
    size_t slot = r->capacity, idle = r->capacity;
    for (size_t i = 0; i < r->capacity; i++) {
        kc_redp2p_client_t *link = r->links[i];
        if (!link) {
            slot = i;
            break;
        }
        if (link->admitted && link->connection.peer.mux && !link_used(r, link) &&
            (idle == r->capacity || link->activity < r->links[idle]->activity))
            idle = i;
    }
    if (slot == r->capacity && idle < r->capacity) {
        link_close(r, idle, KC_REDP2P_ECLOSED);
        slot = idle;
    }
    if (slot == r->capacity) return NULL;
    kc_redp2p_client_t *link = calloc(1, sizeof(*link));
    if (!link) return NULL;
    link->owner = r;
    link->activity = now_ms();
    link->connection.share = 1;
    r->links[slot] = link;
    return link;
}

/**
 * Submit flow control over the existing consent-checked route.
 * @return Status.
 */
static int flow_control(kc_redp2p_client_t *link, uint8_t kind, uint32_t id) {
    uint8_t wire[REDP2P_RECORD_FLOW_ID];
    redp2p_stream_flow_id(wire, id);
    return redp2p_connection_send(&link->connection, kind, wire, sizeof(wire));
}

/**
 * Start one consumer rendezvous with its own bound UDP socket.
 * @return Status.
 */
static int consumer_start(kc_redp2p_client_t *c) {
    runtime *r = c->owner;
    int rc = redp2p_direct_open(&c->direct, r->con.bind_host,
        r->con.bind_port, NULL, 0);
    if (!rc) redp2p_direct_set_wake(c->direct, r->wake);
    redp2p_registration local = r->registration;
    if (!rc) rc = redp2p_candidates_collect(c->direct, &local);
    if (!rc) rc = redp2p_sessions_open(&c->sessions, c->direct,
        REDP2P_SESSION_CONSUMER, 1);
    if (!rc) rc = redp2p_connection_consumer_open(&c->connection,
        c->sessions, &r->target, r->trust, &local, r->directory, r->secret);
    if (!rc) c->started = 1;
    return rc;
}

/**
 * Queue a public send or reject it without losing previously accepted bytes.
 * @return Status.
 */
static int send_locked(kc_redp2p_client_t *c, const void *data, size_t size) {
    runtime *r = c->owner;
    if (r->stop || !c->admitted || c->reason || c->failure ||
        c->write_closed) return KC_REDP2P_ECLOSED;
    if (!data && size) return KC_REDP2P_EINVAL;
    int tcp = c->connection.local.mode == KC_REDP2P_TCP;
    if (!tcp && size > REDP2P_RECORD_MAX) return KC_REDP2P_ETOOBIG;
    if (tcp && !size) return KC_REDP2P_OK;
    int rc = append(&c->outgoing, r->limit, data, size);
    if (rc == KC_REDP2P_EBUSY && tcp) c->rejected = size;
    if (!rc) redp2p_wake_notify(r->wake);
    return rc;
}

/**
 * Mark directional shutdown after previously accepted bytes.
 * @return Status.
 */
static int shutdown_locked(kc_redp2p_client_t *c) {
    if (!c->admitted || c->reason || c->failure || c->owner->stop)
        return KC_REDP2P_ECLOSED;
    if (c->connection.local.mode != KC_REDP2P_TCP) return KC_REDP2P_EINVAL;
    c->write_closed = 1;
    redp2p_wake_notify(c->owner->wake);
    return KC_REDP2P_OK;
}

/**
 * Notify an admitted channel without holding its queue lock.
 * @return void.
 */
static void notify_data(kc_redp2p_client_t *c, const void *data, size_t size) {
    runtime *r = c->owner;
    if (r->publishing) {
        if (r->pub.receive) r->pub.receive(c, data, size, r->pub.userdata);
    } else if (r->con.receive)
        r->con.receive(&r->consumer, data, size, r->con.userdata);
}

/**
 * Deliver ordered EOF without closing the reverse write direction.
 * @return void.
 */
static void notify_eof(kc_redp2p_client_t *c) {
    runtime *r = c->owner;
    if (r->publishing) {
        if (r->pub.remote_eof) r->pub.remote_eof(c, r->pub.userdata);
    } else if (r->con.remote_eof)
        r->con.remote_eof(&r->consumer, r->con.userdata);
}

/**
 * Notify restored queue capacity.
 * @return void.
 */
static void notify_drain(kc_redp2p_client_t *c) {
    runtime *r = c->owner;
    if (r->publishing) {
        if (r->pub.drain) r->pub.drain(c, r->pub.userdata);
    } else if (r->con.drain)
        r->con.drain(&r->consumer, r->con.userdata);
}

/**
 * Admit a completed authenticated channel before delivering any payload.
 * @return Status.
 */
static int admit(kc_redp2p_client_t *c) {
    runtime *r = c->owner;
    int rc = KC_REDP2P_OK;
    redp2p_connection *connection = c->link ? &c->link->connection :
        &c->connection;
    if (connection->local.mode == KC_REDP2P_TCP)
        rc = c->flow_id ? redp2p_stream_open_flow(&c->stream, connection,
            c->flow_id) : redp2p_stream_open(&c->stream, connection);
    if (!rc && c->stream) redp2p_stream_set_wake(c->stream, r->wake);
    if (!rc && r->bridging && c->stream) {
        rc = redp2p_byte_queue_open(&c->tcp_incoming, r->limit);
        if (!rc) rc = redp2p_stream_limit(c->stream, r->limit);
    }
    if (!rc && r->bridging && r->publishing) rc = service_open(c);
    if (rc) return rc;
    lock(r);
    if (r->stop || r->failure || c->reason || c->failure) {
        unlock(r);
        return KC_REDP2P_OK;
    }
    c->admitted = 1;
    unlock(r);
    if (!r->bridging && r->publishing && r->pub.connect)
        r->pub.connect(c, r->pub.userdata);
    return KC_REDP2P_OK;
}

/**
 * Deliver protected datagrams to the correct stream or application.
 * @return void.
 */
static void payload(kc_redp2p_client_t *c, uint8_t kind,
    const void *data, size_t size) {
    runtime *r = c->owner;
    lock(r);
    int live = c->admitted && !c->reason && !c->failure && !r->stop;
    if (live && kind == REDP2P_RECORD_CLOSE)
        c->reason = KC_REDP2P_REASON_REMOTE_CLOSE;
    unlock(r);
    if (!live || kind != REDP2P_RECORD_PAYLOAD) return;
    if (c->stream) {
        int rc = redp2p_stream_input(c->stream, data, size);
        if (rc) {
            lock(r);
            channel_fail(c, rc);
            unlock(r);
        }
        return;
    }
    if (!r->bridging) notify_data(c, data, size);
    else {
        lock(r);
        int rc = append(&c->incoming, r->limit, data, size);
        if (rc == KC_REDP2P_ENOMEM) channel_fail(c, rc);
        c->activity = now_ms();
        unlock(r);
    }
}

/**
 * Find one active logical flow in the authenticated link namespace.
 * @return Flow, or NULL.
 */
static kc_redp2p_client_t *find_flow(runtime *r, kc_redp2p_client_t *link,
    uint32_t id) {
    kc_redp2p_client_t *result = NULL;
    lock(r);
    for (size_t i = 0; i < r->capacity; i++) {
        kc_redp2p_client_t *c = r->clients[i];
        if (c && c->link == link && c->flow_id == id) {
            result = c;
            break;
        }
    }
    unlock(r);
    return result;
}

/**
 * Accept each remote flow ID at most once, including rejected openings.
 * @return Nonzero for an unseen ID in a bounded reorder window.
 */
static int new_flow(kc_redp2p_client_t *link, uint32_t id) {
    if (!id) return 0;
    if (id > link->flow_high) {
        uint32_t gap = id - link->flow_high;
        if (gap > 64) return 0;
        link->flow_seen = gap == 64 ? 1u : (link->flow_seen << gap) | 1u;
        link->flow_high = id;
        return 1;
    }
    uint32_t gap = link->flow_high - id;
    if (gap >= 64 || (link->flow_seen & (UINT64_C(1) << gap))) return 0;
    link->flow_seen |= UINT64_C(1) << gap;
    return 1;
}

/**
 * Dispatch authenticated flow control after exact-source route admission.
 * @return void.
 */
static void link_input(const char *id, uint8_t kind, const void *data,
    size_t size, void *context) {
    kc_redp2p_client_t *link = context;
    runtime *r = link->owner;
    if (strcmp(id, link->connection.id) || !link->admitted ||
        link->failure) return;
    if (kind == REDP2P_RECORD_CLOSE) {
        link->failure = KC_REDP2P_ECLOSED;
        return;
    }
    if (!link->connection.peer.mux) {
        kc_redp2p_client_t *c = find_flow(r, link, 0);
        if (c && kind == REDP2P_RECORD_PAYLOAD) payload(c, kind, data, size);
        return;
    }
    if (kind < REDP2P_RECORD_FLOW_OPEN || kind > REDP2P_RECORD_FLOW_RESET ||
        size < REDP2P_RECORD_FLOW_ID) return;
    const uint8_t *bytes = data;
    uint32_t flow = 0;
    for (size_t i = 0; i < REDP2P_RECORD_FLOW_ID; i++)
        flow = (flow << 8) | bytes[i];
    if (!flow) return;
    kc_redp2p_client_t *c = find_flow(r, link, flow);
    if (kind == REDP2P_RECORD_FLOW_OPEN && r->publishing) {
        uint32_t previous_high = link->flow_high;
        uint64_t previous_seen = link->flow_seen;
        if (!c && new_flow(link, flow)) {
            lock(r);
            c = reserve(r);
            unlock(r);
            if (!c) {
                link->flow_high = previous_high;
                link->flow_seen = previous_seen;
                return;
            }
            c->link = link;
            c->flow_id = flow;
            c->started = 1;
            int rc = admit(c);
            if (rc) {
                lock(r);
                channel_fail(c, rc);
                unlock(r);
            }
        }
        lock(r);
        int accepted = c && c->admitted && !c->failure && !c->reason;
        unlock(r);
        (void)flow_control(link, accepted ? REDP2P_RECORD_FLOW_ACCEPT :
            REDP2P_RECORD_FLOW_RESET, flow);
    } else if (c && kind == REDP2P_RECORD_FLOW_ACCEPT && !r->publishing) {
        if (!c->admitted) {
            int rc = admit(c);
            if (rc) {
                lock(r);
                channel_fail(c, rc);
                unlock(r);
            }
        }
    } else if (kind == REDP2P_RECORD_FLOW_DATA) {
        if (c) payload(c, REDP2P_RECORD_PAYLOAD, bytes + REDP2P_RECORD_FLOW_ID,
            size - REDP2P_RECORD_FLOW_ID);
        else if (link->aborted_flows[flow % 64u] == flow) {
            uint64_t now = now_ms();
            if (now >= link->flow_reset_due) {
                link->flow_reset_due = redp2p_deadline_after(now, FLOW_RETRY_MS);
                (void)flow_control(link, REDP2P_RECORD_FLOW_RESET, flow);
            }
        }
    } else if (c && kind == REDP2P_RECORD_FLOW_RESET) {
        lock(r);
        c->reason = KC_REDP2P_REASON_REMOTE_CLOSE;
        unlock(r);
    }
}

/**
 * Dispatch one publisher record without creating or replacing a session.
 * @return void.
 */
static void publisher_input(const char *id, uint8_t kind, const void *data,
    size_t size, void *context) {
    runtime *r = context;
    if (bridge_links(r)) {
        for (size_t i = 0; i < r->capacity; i++) {
            kc_redp2p_client_t *link = r->links[i];
            if (link && !strcmp(link->connection.id, id)) {
                link_input(id, kind, data, size, link);
                return;
            }
        }
        return;
    }
    for (size_t i = 0; i < r->capacity; ++i) {
        kc_redp2p_client_t *c = r->clients[i];
        if (c && !strcmp(c->connection.id, id)) {
            payload(c, kind, data, size);
            break;
        }
    }
}

/**
 * Dispatch one consumer record to its exclusive channel.
 * @return void.
 */
static void consumer_input(const char *id, uint8_t kind, const void *data,
    size_t size, void *context) {
    kc_redp2p_client_t *c = context;
    if (!strcmp(c->connection.id, id)) payload(c, kind, data, size);
}

/**
 * Deliver reliable stream events on the runtime owner.
 * @return void.
 */
static void stream_event(unsigned event, const void *data, size_t size,
    void *context) {
    kc_redp2p_client_t *c = context;
    runtime *r = c->owner;
    lock(r);
    int live = c->admitted && !c->reason && !c->failure && !r->stop;
    if (live && event == REDP2P_STREAM_EOF) c->remote_eof = 1;
    if (live && event == REDP2P_STREAM_DISCONNECT) c->stream_ended = 1;
    if (live && r->bridging && event == REDP2P_STREAM_DATA) {
        int rc = redp2p_byte_queue_append(&c->tcp_incoming, data, size);
        if (rc) channel_fail(c, rc);
    }
    unlock(r);
    if (!live || r->bridging) return;
    if (event == REDP2P_STREAM_DATA) notify_data(c, data, size);
    else if (event == REDP2P_STREAM_EOF) notify_eof(c);
}

/**
 * Drain local TCP input into the reliable stream and restore read credit.
 * @return Status.
 */
static int bridge_tcp_send(kc_redp2p_client_t *c) {
    runtime *r = c->owner;
    if (now_ms() < c->send_retry_at) return KC_REDP2P_OK;
    c->send_retry_at = 0;
    for (unsigned i = 0; i < SERVICE_BUDGET; ++i) {
        const uint8_t *data;
        lock(r);
        int live = !c->reason && !c->failure && !r->stop;
        size_t size = redp2p_byte_queue_peek(&c->tcp_outgoing, &data);
        int shutdown = live && !size && c->write_closed &&
            !c->shutdown_sent;
        unlock(r);
        if (!live) return KC_REDP2P_OK;
        if (shutdown) {
            int rc = redp2p_stream_shutdown(c->stream);
            if (!rc) c->shutdown_sent = 1;
            return rc;
        }
        if (!size) return KC_REDP2P_OK;
        if (size > IO_CHUNK) size = IO_CHUNK;
        int rc = redp2p_stream_send(c->stream, data, size);
        if (rc == KC_REDP2P_EBUSY) {
            c->send_retry_at = redp2p_deadline_after(now_ms(),
                REDP2P_WAKE_RETRY_MS);
            return KC_REDP2P_OK;
        }
        if (rc) return rc;
        lock(r);
        redp2p_byte_queue_pop(&c->tcp_outgoing, size);
        if (c->peer && !c->write_closed && !c->reason && !c->failure) {
            rc = net_status(kc_netl_peer_grant_read(c->peer, size));
            if (rc == KC_REDP2P_ECLOSED) rc = KC_REDP2P_OK;
        }
        unlock(r);
        if (rc) return rc;
    }
    redp2p_wake_notify(r->wake);
    return KC_REDP2P_OK;
}

/**
 * Transfer accepted output in bounded chunks on the runtime owner.
 * @return Status.
 */
static int send_queue(kc_redp2p_client_t *c) {
    runtime *r = c->owner;
    if (r->bridging && c->stream) return bridge_tcp_send(c);
    if (now_ms() < c->send_retry_at) return KC_REDP2P_OK;
    c->send_retry_at = 0;
    for (unsigned i = 0; i < SERVICE_BUDGET; ++i) {
        lock(r);
        packet *p = c->outgoing.head;
        int live = !c->reason && !c->failure && !r->stop;
        int shutdown = live && !p && c->write_closed &&
            !c->shutdown_sent && c->stream;
        unlock(r);
        if (!live) return KC_REDP2P_OK;
        if (shutdown) {
            int rc = redp2p_stream_shutdown(c->stream);
            if (!rc) c->shutdown_sent = 1;
            return rc;
        }
        if (!p) return KC_REDP2P_OK;
        size_t n = p->size - p->offset;
        if (c->stream && n > IO_CHUNK) n = IO_CHUNK;
        int rc = c->stream ? redp2p_stream_send(c->stream,
            p->data + p->offset, n) : redp2p_connection_send(&c->connection,
            REDP2P_RECORD_PAYLOAD, p->data, p->size);
        if (rc == KC_REDP2P_EBUSY && c->stream) {
            c->send_retry_at = redp2p_deadline_after(now_ms(),
                REDP2P_WAKE_RETRY_MS);
            return KC_REDP2P_OK;
        }
        if (rc && rc != KC_REDP2P_EBUSY) return rc;
        lock(r);
        p->offset += n;
        if (p->offset == p->size) pop(&c->outgoing);
        int drain = c->rejected &&
            c->rejected <= r->limit - c->outgoing.bytes &&
            c->outgoing.count < QUEUE_PACKETS;
        if (drain) c->rejected = 0;
        unlock(r);
        if (drain && !r->bridging) notify_drain(c);
    }
    redp2p_wake_notify(r->wake);
    return KC_REDP2P_OK;
}

/**
 * Forward remote data to a bounded local socket without losing TCP bytes.
 * @return Status.
 */
static int local_output(kc_redp2p_client_t *c) {
    runtime *r = c->owner;
    if (now_ms() < c->local_retry_at) return KC_REDP2P_OK;
    c->local_retry_at = 0;
    for (unsigned i = 0; i < SERVICE_BUDGET; ++i) {
        lock(r);
        if (c->reason || c->failure || r->stop) {
            unlock(r);
            return KC_REDP2P_OK;
        }
        packet *p = c->incoming.head;
        int had_data = p != NULL;
        int rc = KC_REDP2P_OK;
        if (c->stream) {
            if (!c->peer || c->local_blocked) {
                unlock(r);
                return KC_REDP2P_OK;
            }
            const uint8_t *data;
            size_t n = redp2p_byte_queue_peek(&c->tcp_incoming, &data);
            had_data = n != 0;
            if (n) {
                if (n > IO_CHUNK) n = IO_CHUNK;
                rc = net_status(kc_netl_peer_send(c->peer, data, n));
                if (rc == KC_REDP2P_EBUSY) c->local_blocked = 1;
                if (!rc) {
                    redp2p_byte_queue_pop(&c->tcp_incoming, n);
                    rc = redp2p_stream_grant(c->stream, n);
                }
            } else if (c->remote_eof && !c->local_shutdown) {
                rc = net_status(kc_netl_peer_shutdown_write(c->peer));
                if (!rc) c->local_shutdown = 1;
            }
        } else if (p) {
            kc_netl_endpoint_t target = {c->host, c->port};
            rc = net_status(kc_netl_send(r->publishing ? c->local :
                r->listener, p->data, p->size,
                r->publishing ? NULL : &target));
            if (!rc || rc == KC_REDP2P_EBUSY) pop(&c->incoming);
        }
        int blocked = c->local_blocked;
        unlock(r);
        if (rc == KC_REDP2P_EBUSY) {
            if (!blocked) c->local_retry_at = redp2p_deadline_after(now_ms(),
                REDP2P_WAKE_RETRY_MS);
            return KC_REDP2P_OK;
        }
        if (rc) return rc;
        if (!had_data) return KC_REDP2P_OK;
    }
    redp2p_wake_notify(r->wake);
    return KC_REDP2P_OK;
}

/**
 * Claim an existing consumer link or start the sole cold handshake.
 * @return Status without exposing an unconfirmed flow.
 */
static int consumer_flow_start(kc_redp2p_client_t *c) {
    runtime *r = c->owner;
    if (!c->link) {
        if (r->share_mode >= 0) {
            for (size_t i = 0; i < r->capacity; i++) {
                kc_redp2p_client_t *link = r->links[i];
                if (!link || link->failure) continue;
                if (!link->admitted) return KC_REDP2P_OK;
                if (link->connection.peer.mux) {
                    c->link = link;
                    break;
                }
            }
        }
        if (!c->link) {
            c->link = reserve_link(r);
            if (!c->link) return KC_REDP2P_EFULL;
        }
        c->started = 1;
        if (!c->flow_deadline)
            c->flow_deadline = redp2p_deadline_after(now_ms(), r->timeout);
    }
    kc_redp2p_client_t *link = c->link;
    if (link->failure) return link->failure;
    uint64_t now = now_ms();
    if (now >= c->flow_deadline) return KC_REDP2P_ETIMEOUT;
    if (!link->admitted) return KC_REDP2P_OK;
    if (!link->connection.peer.mux) return admit(c);
    if (c->flow_due && now < c->flow_due) return KC_REDP2P_OK;
    if (!c->flow_id) {
        if (link->flow_high == UINT32_MAX) return KC_REDP2P_ECLOSED;
        c->flow_id = ++link->flow_high;
    }
    int rc = flow_control(link, REDP2P_RECORD_FLOW_OPEN, c->flow_id);
    c->flow_due = redp2p_deadline_after(now, FLOW_RETRY_MS);
    return rc == KC_REDP2P_EBUSY ? KC_REDP2P_OK : rc;
}

/**
 * Advance one connection without exposing unadmitted payloads.
 * @return Status.
 */
static int channel_service(kc_redp2p_client_t *c) {
    runtime *r = c->owner;
    if (bridge_links(r) && !c->admitted)
        return r->publishing ? KC_REDP2P_OK : consumer_flow_start(c);
    if (!c->started) {
        int rc = consumer_start(c);
        if (rc) return rc;
    }
    lock(r);
    int stopped = r->stop || r->failure || c->reason || c->failure;
    unlock(r);
    if (stopped) return KC_REDP2P_OK;
    if (!c->admitted) {
        int rc = redp2p_connection_service(&c->connection);
        if (rc && rc != KC_REDP2P_NOT_FOUND) return rc;
        if (!rc) {
            rc = admit(c);
            if (rc) return rc;
        }
    }
    if (!r->publishing && !c->link) {
        int rc = redp2p_sessions_service(c->sessions, now_ms(),
            consumer_input, c);
        if (rc) return rc;
    }
    if (!c->admitted) return KC_REDP2P_OK;
    int rc = redp2p_connection_status(c->link ? &c->link->connection :
        &c->connection);
    if (!rc && c->stream)
        rc = redp2p_stream_service(c->stream, stream_event, c);
    if (!rc) rc = send_queue(c);
    if (!rc && r->bridging) rc = local_output(c);
    if (!rc && c->stream_ended) {
        lock(r);
        if (!c->reason && !c->failure &&
            (!r->bridging || (c->local_ended && !c->tcp_incoming.size))) {
            c->graceful = 1;
            c->reason = KC_REDP2P_REASON_LOCAL_CLOSE;
        }
        unlock(r);
    }
    return rc;
}

/**
 * Notify a runtime error outside its lock.
 * @return void.
 */
static void report(runtime *r, int rc) {
    if (!rc) return;
    kc_redp2p_error_fn fn = r->publishing ? r->pub.error : r->con.error;
    if (fn) fn(rc, r->publishing ? r->pub.userdata : r->con.userdata);
}

/**
 * Remove a channel, revoke its owned credentials and deliver final callback.
 * @return void.
 */
static void channel_close(runtime *r, size_t i, int reason) {
    lock(r);
    kc_redp2p_client_t *c = r->clients[i];
    if (!c) {
        unlock(r);
        return;
    }
    c->reason = reason;
    if (r->bridging && c->peer && !r->publishing)
        kc_netl_peer_abort(c->peer);
    unlock(r);
    if (c->link) {
        kc_redp2p_client_t *link = c->link;
        link->activity = now_ms();
        if (c->flow_id) {
            if (!c->graceful && reason != KC_REDP2P_REASON_REMOTE_CLOSE) {
                link->aborted_flows[c->flow_id % 64u] = c->flow_id;
                (void)flow_control(link, REDP2P_RECORD_FLOW_RESET, c->flow_id);
            }
        } else if (link->admitted && !link->connection.peer.mux) {
            if (c->admitted && !c->graceful &&
                reason != KC_REDP2P_REASON_REMOTE_CLOSE)
                (void)redp2p_connection_send(&link->connection,
                    REDP2P_RECORD_CLOSE, NULL, 0);
            link->failure = KC_REDP2P_ECLOSED;
        }
    }
    if (!c->link && c->admitted && !c->graceful &&
        reason != KC_REDP2P_REASON_REMOTE_CLOSE) {
        int sent = redp2p_connection_send(&c->connection,
            REDP2P_RECORD_CLOSE, NULL, 0);
        if (!sent && !r->publishing)
            for (unsigned n = 0; n < 10; ++n) pause_owner();
    }
    kc_netl_close(c->local);
    redp2p_stream_close(c->stream);
    int rc = redp2p_connection_close(&c->connection);
    if (c->connection.peer.remote || c->connection.pending.grant.remote)
        rc = redp2p_connection_close(&c->connection);
    if (rc && rc != KC_REDP2P_EAUTH) report(r, rc);
    kc_pact_free(c->connection.peer.remote);
    kc_pact_free(c->connection.pending.grant.remote);
    redp2p_sessions_close(c->sessions);
    redp2p_direct_close(c->direct);
    if (c->admitted && !r->bridging) {
        if (r->publishing && r->pub.disconnect)
            r->pub.disconnect(c, reason, r->pub.userdata);
        if (!r->publishing && r->con.disconnect)
            r->con.disconnect(&r->consumer, reason, r->con.userdata);
    }
    lock(r);
    r->clients[i] = NULL;
    clear(&c->outgoing);
    clear(&c->incoming);
    redp2p_byte_queue_close(&c->tcp_outgoing);
    redp2p_byte_queue_close(&c->tcp_incoming);
    if (r->waiting_count) redp2p_wake_notify(r->wake);
    unlock(r);
    free(c);
}

/**
 * Stop a shared link and invalidate every borrowed flow before freeing it.
 * @return void.
 */
static void link_close(runtime *r, size_t slot, int failure) {
    kc_redp2p_client_t *link = r->links[slot];
    if (!link) return;
    lock(r);
    for (size_t i = 0; i < r->capacity; i++) {
        kc_redp2p_client_t *c = r->clients[i];
        if (c && c->link == link) {
            c->link = NULL;
            channel_fail(c, failure);
        }
    }
    unlock(r);
    if (link->admitted && !link->failure)
        (void)redp2p_connection_send(&link->connection,
            REDP2P_RECORD_CLOSE, NULL, 0);
    int rc = redp2p_connection_close(&link->connection);
    if (link->connection.peer.remote || link->connection.pending.grant.remote)
        rc = redp2p_connection_close(&link->connection);
    if (rc && rc != KC_REDP2P_EAUTH) report(r, rc);
    if (link->connection.peer.resumed) free(link->connection.peer.remote);
    else kc_pact_free(link->connection.peer.remote);
    kc_pact_free(link->connection.pending.grant.remote);
    redp2p_sessions_close(link->sessions);
    redp2p_direct_close(link->direct);
    r->links[slot] = NULL;
    free(link);
}

/**
 * Check whether application flows still borrow one link.
 * @return Nonzero when the link cannot idle out.
 */
static int link_used(runtime *r, const kc_redp2p_client_t *link) {
    int used = 0;
    lock(r);
    for (size_t i = 0; i < r->capacity && !used; i++)
        used = r->clients[i] && r->clients[i]->link == link;
    unlock(r);
    return used;
}

/**
 * Drive scoped links separately from the bounded local flow scheduler.
 * @return void.
 */
static void service_links(runtime *r) {
    if (!bridge_links(r)) return;
    for (size_t i = 0; i < r->capacity; i++) {
        kc_redp2p_client_t *link = r->links[i];
        if (!link) continue;
        int rc = link->failure;
        if (!rc && !link->started && !r->publishing) rc = consumer_start(link);
        if (!rc && !link->admitted) {
            rc = redp2p_connection_service(&link->connection);
            if (!rc) {
                link->admitted = 1;
                link->activity = now_ms();
                if (!r->publishing)
                    r->share_mode = link->connection.peer.mux ? 1 : -1;
                else if (!link->connection.peer.mux) {
                    lock(r);
                    kc_redp2p_client_t *c = reserve(r);
                    unlock(r);
                    if (!c) rc = KC_REDP2P_EFULL;
                    else {
                        c->link = link;
                        c->started = 1;
                        rc = admit(c);
                    }
                }
            } else if (rc == KC_REDP2P_NOT_FOUND) rc = KC_REDP2P_OK;
        }
        if (!rc && !r->publishing)
            rc = redp2p_sessions_service(link->sessions, now_ms(),
                link_input, link);
        if (!rc && link->admitted)
            rc = redp2p_connection_status(&link->connection);
        if (!rc) rc = link->failure;
        if (rc) {
            if (!r->publishing && link->connection.secret_rejected) {
                lock(r);
                if (!r->failure) r->failure = rc;
                unlock(r);
            } else if (rc != KC_REDP2P_ECLOSED) report(r, rc);
            link_close(r, i, rc);
        } else if (link->admitted && !link_used(r, link) &&
            now_ms() - link->activity >= LINK_IDLE_MS) {
            link_close(r, i, KC_REDP2P_ECLOSED);
        }
    }
}

/**
 * Advance publication readiness and reserve independent pending channels.
 * @return void.
 */
static void publication_service(runtime *r) {
    redp2p_pending_batch batch;
    if (r->publication.terminal || now_ms() < r->publication_retry_at)
        return;
    r->publication_retry_at = 0;
    int rc = redp2p_publication_service(&r->publication, &batch);
    lock(r);
    int stopped = r->stop || r->failure;
    unlock(r);
    if (stopped) return;
    if (rc) {
        if (r->index_error != rc) report(r, rc);
        r->index_error = rc;
        r->publication_retry_at = redp2p_deadline_after(now_ms(),
            REDP2P_WAKE_RETRY_MS);
        return;
    }
    r->index_error = 0;
    for (size_t i = 0; i < batch.count; ++i) {
        int seen = 0;
        lock(r);
        for (size_t j = 0; j < r->capacity; ++j) {
            kc_redp2p_client_t *open = bridge_links(r) ? r->links[j] : r->clients[j];
            if (open && !strcmp(open->connection.id, batch.ids[i])) {
                seen = 1;
                break;
            }
        }
        unlock(r);
        if (seen) continue;
        kc_redp2p_client_t *c;
        if (bridge_links(r)) c = reserve_link(r);
        else {
            lock(r);
            c = reserve(r);
            unlock(r);
        }
        if (!c) {
            redp2p_index_target target = r->target;
            if (target.timeout > 1000) target.timeout = 1000;
            (void)redp2p_signal_cancel(&target, &r->publication.grant,
                batch.ids[i]);
            continue;
        }
        rc = redp2p_connection_publisher_open(&c->connection, r->sessions,
            &r->publication, batch.ids[i], now_ms() + r->timeout, r->secret);
        c->started = !rc;
        if (rc) {
            lock(r);
            channel_fail(c, rc);
            unlock(r);
        }
    }
}

/**
 * Stop network resources while preserving the caller-owned handle.
 * @return void.
 */
static void release_runtime(runtime *r) {
    lock(r);
    r->stop = 1;
    unlock(r);
    r->target.progress = NULL;
    r->target.progress_context = NULL;
    kc_netl_close(r->listener);
    r->listener = NULL;
    if (r->bridging && !r->publishing) {
        lock(r);
        for (size_t i = 0; i < r->capacity; ++i)
            if (r->clients[i]) r->clients[i]->peer = NULL;
        unlock(r);
    }
    for (size_t i = 0; i < r->capacity; ++i)
        channel_close(r, i, r->failure ?
            KC_REDP2P_REASON_TRANSPORT_FAILURE : KC_REDP2P_REASON_LOCAL_CLOSE);
    for (size_t i = 0; i < r->capacity; i++)
        link_close(r, i, KC_REDP2P_ECLOSED);
    if (r->publication.target) {
        if (r->target.timeout > 1000) r->target.timeout = 1000;
        int rc = redp2p_publication_close(&r->publication);
        if (r->publication.grant.remote)
            rc = redp2p_publication_close(&r->publication);
        if (rc && rc != KC_REDP2P_EAUTH) report(r, rc);
        if (r->publication.grant.resumed)
            free(r->publication.grant.remote);
        else kc_pact_free(r->publication.grant.remote);
        memset(&r->publication, 0, sizeof(r->publication));
    }
    redp2p_sessions_close(r->sessions);
    r->sessions = NULL;
    if (r->publishing && r->direct)
        for (unsigned n = 0; n < 10; ++n) pause_owner();
    redp2p_direct_close(r->direct);
    r->direct = NULL;
    kc_pact_close(r->trust);
    r->trust = NULL;
    redp2p_role_guard_close(&r->management);
}

/**
 * Release configuration and the caller-owned runtime allocation.
 * @return void.
 */
static void destroy(runtime *r) {
    if (!r) return;
    release_runtime(r);
    if (r->password) {
        volatile char *p = r->password;
        for (size_t i = 0, n = strlen(r->password); i < n; ++i) p[i] = 0;
        free(r->password);
    }
    if (r->secret) {
        volatile char *p = r->secret;
        for (size_t i = 0, n = strlen(r->secret); i < n; ++i) p[i] = 0;
        free(r->secret);
    }
    redp2p_wake_close(r->wake);
#ifdef _WIN32
    DeleteCriticalSection(&r->mutex);
#else
    pthread_mutex_destroy(&r->mutex);
#endif
    free(r);
}

/**
 * Service the publisher's shared socket on the owning runtime.
 * @return Transport status.
 */
static int publisher_service(runtime *r) {
    if (!r->publishing) return KC_REDP2P_OK;
    int rc = redp2p_sessions_service(r->sessions, now_ms(),
        publisher_input, r);
    if (rc) {
        lock(r);
        r->failure = rc;
        unlock(r);
    }
    return rc;
}

/**
 * Advance channel I/O and retire finished channels on their sole owner.
 * During signaling, exclude pending channels and the outer active channel.
 * @return void.
 */
static void service_channels(runtime *r, int established_only) {
    size_t start = r->service_cursor;
    if (r->capacity && !established_only)
        r->service_cursor = (start + 1) % r->capacity;
    for (size_t n = 0; n < r->capacity; ++n) {
        size_t i = (start + n) % r->capacity;
        lock(r);
        kc_redp2p_client_t *c = r->clients[i];
        int stop = r->stop || r->failure;
        int skip = !c || (established_only &&
            (!c->admitted || c == r->active_channel));
        int reason = c ? c->reason : 0;
        int rc = c ? c->failure : 0;
        if (!skip && !reason && !rc && r->bridging &&
            r->registration.mode == KC_REDP2P_UDP &&
            now_ms() - c->activity >= r->idle)
            reason = KC_REDP2P_REASON_TIMEOUT;
        unlock(r);
        if (stop) break;
        if (skip) continue;
        if (!established_only) r->active_channel = c;
        if (!reason && !rc) rc = channel_service(c);
        lock(r);
        if (!rc) rc = c->failure;
        if (!reason) reason = c->reason;
        unlock(r);
        if (rc && !reason) {
            reason = rc == KC_REDP2P_ETIMEOUT ?
                KC_REDP2P_REASON_TIMEOUT : KC_REDP2P_REASON_TRANSPORT_FAILURE;
            if (r->bridging && !r->publishing && !c->admitted &&
                rc == KC_REDP2P_EAUTH && c->connection.secret_rejected) {
                lock(r);
                if (!r->failure) r->failure = rc;
                unlock(r);
            } else if (r->bridging) report(r, rc);
        }
        if (reason) channel_close(r, i, reason);
        if (!established_only) r->active_channel = NULL;
    }
}

/**
 * Observe coordinated local deletion before doing further runtime work.
 * @return Nonzero when the runtime must stop.
 */
static int management_stop(runtime *r) {
    uint64_t now = now_ms();
    if (now < r->management_at) return 0;
    r->management_at = now + 100;
    int rc = redp2p_role_guard_status(&r->management);
    if (!rc) return 0;
    lock(r);
    r->stop = 1;
    if (!r->failure && rc != KC_REDP2P_NOT_FOUND) r->failure = rc;
    unlock(r);
    return 1;
}

/**
 * Service only established channels while the outer signaling job waits.
 * Grant state and pending connection transitions remain on the outer stack.
 * @return void.
 */
static void signaling_progress(void *context) {
    runtime *r = context;
    lock(r);
    int stopped = r->stop || r->failure;
    unlock(r);
    if (stopped || r->progressing || management_stop(r)) return;
    r->progressing = 1;
    if (!publisher_service(r)) service_channels(r, 1);
    r->progressing = 0;
}

/**
 * Select the next owner deadline after a bounded fair pass.
 * Asynchronous queue changes are independently retained by the wake event.
 * @return Absolute monotonic deadline.
 */
static uint64_t runtime_deadline(runtime *r) {
    uint64_t now = now_ms();
    uint64_t at = r->management_at;
    if (r->publishing) {
        uint64_t pub = redp2p_publication_deadline(&r->publication, now);
        if (pub < r->publication_retry_at) pub = r->publication_retry_at;
        at = redp2p_deadline_min(at, pub);
        at = redp2p_deadline_min(at,
            redp2p_sessions_deadline(r->sessions, now));
    }
    int links = bridge_links(r);
    int has_link = 0;
    if (links) for (size_t i = 0; i < r->capacity; i++) {
        kc_redp2p_client_t *link = r->links[i];
        if (!link) continue;
        has_link = 1;
        if (!link->started || link->failure) at = now;
        else if (!link->admitted) at = redp2p_deadline_min(at,
            redp2p_connection_deadline(&link->connection, now));
        else if (!link_used(r, link)) at = redp2p_deadline_min(at,
            redp2p_deadline_after(link->activity, LINK_IDLE_MS));
        if (!r->publishing && link->sessions)
            at = redp2p_deadline_min(at,
                redp2p_sessions_deadline(link->sessions, now));
    }
    lock(r);
    if (r->waiting_count)
        at = redp2p_deadline_min(at, r->waiting[0].deadline);
    if (r->stop || r->failure) at = now;
    for (size_t i = 0; i < r->capacity; ++i) {
        kc_redp2p_client_t *c = r->clients[i];
        if (!c) continue;
        if (c->reason || c->failure || (!c->started &&
            (!links || !has_link || r->share_mode < 0))) {
            at = now;
            continue;
        }
        if (links && !c->admitted) {
            if (c->link && c->link->admitted)
                at = redp2p_deadline_min(at, c->flow_due ? c->flow_due : now);
            if (c->flow_deadline)
                at = redp2p_deadline_min(at, c->flow_deadline);
            continue;
        }
        if (!c->admitted)
            at = redp2p_deadline_min(at,
                redp2p_connection_deadline(&c->connection, now));
        if (!r->publishing)
            at = redp2p_deadline_min(at,
                redp2p_sessions_deadline(c->sessions, now));
        if (r->bridging && r->registration.mode == KC_REDP2P_UDP)
            at = redp2p_deadline_min(at,
                redp2p_deadline_after(c->activity, r->idle));
        if (c->send_retry_at)
            at = redp2p_deadline_min(at, c->send_retry_at);
        if (c->local_retry_at)
            at = redp2p_deadline_min(at, c->local_retry_at);
        at = redp2p_deadline_min(at, redp2p_stream_deadline(c->stream));
    }
    unlock(r);
    return at;
}

/**
 * Run the owning runtime, serializing channel state and callbacks.
 * @return Platform thread result.
 */
#ifdef _WIN32
static DWORD WINAPI worker(void *context) {
#else
/**
 * Run the owning runtime, serializing channel state and callbacks.
 * @return Platform thread result.
 */
static void *worker(void *context) {
#endif
    runtime *r = context;
    for (;;) {
        lock(r);
        int launched = r->launched;
        unlock(r);
        if (launched) break;
        int rc = redp2p_wake_wait(r->wake,
            redp2p_deadline_after(now_ms(), 100));
        if (rc != KC_REDP2P_OK && rc != KC_REDP2P_NOT_FOUND) pause_owner();
    }
    r->target.progress = signaling_progress;
    r->target.progress_context = r;
    for (;;) {
        management_stop(r);
        lock(r);
        int stop = r->stop, failure = r->failure;
        unlock(r);
        if (stop || failure) {
            if (failure) report(r, failure);
            break;
        }
        if (r->publishing) publication_service(r);
        else if (bridge_links(r)) promote_tcp(r);
        if (!publisher_service(r)) {
            service_links(r);
            service_channels(r, 0);
        }
        int rc = redp2p_wake_wait(r->wake, runtime_deadline(r));
        if (rc != KC_REDP2P_OK && rc != KC_REDP2P_NOT_FOUND) {
            lock(r);
            if (!r->failure) r->failure = rc;
            unlock(r);
        }
    }
    lock(r);
    r->stop = 1;
    unlock(r);
    release_runtime(r);
    lock(r);
    int self = r->self_release;
    unlock(r);
    if (self) {
#ifdef _WIN32
        CloseHandle(r->worker);
#else
        pthread_detach(pthread_self());
#endif
        destroy(r);
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

/**
 * Start a worker after synchronous initialization.
 * @return Status.
 */
static int launch(runtime *r) {
#ifdef _WIN32
    r->worker = CreateThread(NULL, 0, worker, r, 0, &r->worker_id);
    if (!r->worker) return KC_REDP2P_ENOMEM;
#else
    if (pthread_create(&r->worker, NULL, worker, r)) return KC_REDP2P_ENOMEM;
#endif
    lock(r);
    r->launched = 1;
    redp2p_wake_notify(r->wake);
    unlock(r);
    return KC_REDP2P_OK;
}

/**
 * Stop and join the owning runtime, deferring self-close past callbacks.
 * @return void.
 */
static void stop_runtime(runtime *r) {
    if (!r) return;
    lock(r);
    r->stop = 1;
    int self = on_owner(r);
    if (self) r->self_release = 1;
    redp2p_wake_notify(r->wake);
    unlock(r);
    if (self) return;
    if (r->launched) {
#ifdef _WIN32
        WaitForSingleObject(r->worker, INFINITE);
        CloseHandle(r->worker);
#else
        pthread_join(r->worker, NULL);
#endif
    }
    destroy(r);
}

/**
 * Copy target settings used after the public open returns.
 * @return Status.
 */
static int configure(runtime *r, const char *index, const char *id,
    int mode, const char *password, const char *secret,
    size_t limit, unsigned timeout) {
    if ((!r->publishing && (!id || !*id)) ||
        (id && strlen(id) > KC_REDP2P_ID_MAX) ||
        (mode && mode != KC_REDP2P_TCP && mode != KC_REDP2P_UDP) ||
        (r->publishing && !mode) || limit > 64u * QUEUE_DEFAULT ||
        (secret && (!*secret || strlen(secret) > KC_REDP2P_SECRET_MAX)))
        return KC_REDP2P_EINVAL;
    r->limit = limit ? limit : QUEUE_DEFAULT;
    r->timeout = timeout ? timeout : CONNECT_DEFAULT;
    if (r->timeout > CONNECT_DEFAULT) r->timeout = CONNECT_DEFAULT;
    if (id && *id && redp2p_id_normalize(r->registration.id, id, strlen(id)))
        return KC_REDP2P_EINVAL;
    r->registration.mode = (uint8_t)mode;
    r->registration.requires_secret = !!secret;
    r->registration.port = 1;
    int rc = redp2p_index_target_init(&r->target, index, r->timeout);
    if (rc) return rc;
    if (password) {
        size_t n = strlen(password) + 1;
        r->password = malloc(n);
        if (!r->password) return KC_REDP2P_ENOMEM;
        memcpy(r->password, password, n);
    }
    if (secret) {
        size_t n = strlen(secret) + 1;
        r->secret = malloc(n);
        if (!r->secret) return KC_REDP2P_ENOMEM;
        memcpy(r->secret, secret, n);
    }
    r->pub.secret = r->con.secret = r->secret;
    const char *scope = r->publishing ? "redp2p-publisher" : "redp2p-consumer";
    rc = redp2p_store_directory(scope, r->directory, sizeof(r->directory));
    if (rc) return rc;
    if (kc_pact_init_path(&r->trust, r->directory))
        return KC_REDP2P_ESTORE;
    rc = redp2p_local_secure(r->directory);
    if (!rc && !r->publishing) {
        char address[KC_REDP2P_ADDRESS_MAX + 1];
        rc = redp2p_role_address(r->registration.id, r->target.authority,
            address);
        if (!rc) rc = redp2p_role_guard_open(&r->management, r->directory,
            REDP2P_STORE_CONSUMER, address);
    }
    return rc;
}

/**
 * Allocate and initialize one role runtime.
 * @return Runtime or NULL.
 */
static runtime *allocate(void) {
    runtime *r = calloc(1, sizeof(*r));
    if (!r) return NULL;
#ifdef _WIN32
    InitializeCriticalSection(&r->mutex);
#else
    if (pthread_mutex_init(&r->mutex, NULL)) {
        free(r);
        return NULL;
    }
#endif
    if (redp2p_wake_open(&r->wake)) {
#ifdef _WIN32
        DeleteCriticalSection(&r->mutex);
#else
        pthread_mutex_destroy(&r->mutex);
#endif
        free(r);
        return NULL;
    }
    r->publisher.owner = r;
    r->consumer.owner = r;
    r->bridge.owner = r;
    return r;
}

/**
 * Retire unfinished password authentication from a previous publication.
 * The publisher owns the active canonical address before calling this.
 * @return Public status.
 */
static int recover_peer_authentication(runtime *r) {
    char authority[REDP2P_STORE_AUTHORITY];
    int rc = redp2p_store_authority(r->target.authority, authority);
    redp2p_contract *items = NULL;
    size_t count = 0;
    if (!rc) rc = redp2p_store_list(r->trust, REDP2P_STORE_PUBLISHER,
        &items, &count);
    for (size_t i = 0; i < count && !rc; ++i) {
        const redp2p_contract *c = &items[i];
        if (c->kind == REDP2P_CONTRACT_PEER &&
            c->phase == REDP2P_CONTRACT_AUTHENTICATING &&
            !strcmp(c->authority, authority) &&
            !strcmp(c->id, r->registration.id))
            rc = redp2p_store_revoke(r->trust, REDP2P_STORE_PUBLISHER,
                c->uid);
    }
    free(items);
    return rc;
}

/**
 * Wake the publisher owner on a watch notice or disconnect.
 * @return void.
 */
static void publisher_notice(void *context) {
    runtime *r = context;
    redp2p_wake_notify(r->wake);
}

/**
 * Initialize the publisher's shared socket, session table and publication.
 * @return Status.
 */
static int publisher_start(runtime *r) {
    void *guard = NULL;
    int rc = redp2p_publisher_guard(r->directory, &guard);
    if (!rc && r->registration.id[0]) {
        char address[KC_REDP2P_ADDRESS_MAX + 1];
        rc = redp2p_role_address(r->registration.id, r->target.authority,
            address);
        if (!rc) rc = redp2p_role_guard_open(&r->management, r->directory,
            REDP2P_STORE_PUBLISHER, address);
    }
    if (!rc) rc = redp2p_direct_open(&r->direct, r->pub.bind_host,
        r->pub.bind_port, NULL, 0);
    if (!rc) redp2p_direct_set_wake(r->direct, r->wake);
    if (!rc) rc = redp2p_candidates_collect(r->direct, &r->registration);
    if (!rc) rc = redp2p_sessions_open(&r->sessions, r->direct,
        REDP2P_SESSION_PUBLISHER, r->capacity);
    if (!rc) rc = redp2p_publication_open(&r->publication, &r->target,
        r->trust, r->direct, &r->registration, r->password);
    if (!rc) {
        r->registration = r->publication.registration;
        char authority[REDP2P_STORE_AUTHORITY];
        rc = redp2p_store_authority(r->target.authority, authority);
        if (!rc) {
            int n = snprintf(r->address, sizeof(r->address), "%s@%s",
                r->registration.id, authority);
            if (n <= 0 || (size_t)n >= sizeof(r->address))
                rc = KC_REDP2P_EPROTO;
        }
    }
    if (!rc && !r->management.holder)
        rc = redp2p_role_guard_open(&r->management, r->directory,
            REDP2P_STORE_PUBLISHER, r->address);
    if (!rc) {
        r->publication.watch_wake = publisher_notice;
        r->publication.watch_context = r;
        rc = recover_peer_authentication(r);
    }
    redp2p_owner_unlock(guard);
    return rc;
}

/**
 * Finish a direct consumer open before returning its public handle.
 * @return Status.
 */
static int consumer_open(runtime *r) {
    kc_redp2p_client_t *c = reserve(r);
    if (!c) return KC_REDP2P_ENOMEM;
    int rc = consumer_start(c);
    while (!rc) {
        if (management_stop(r)) return KC_REDP2P_ECLOSED;
        rc = redp2p_connection_service(&c->connection);
        if (!rc) {
            r->registration.mode = c->connection.local.mode;
            return admit(c);
        }
        if (rc != KC_REDP2P_NOT_FOUND) break;
        rc = redp2p_sessions_service(c->sessions, now_ms(), NULL, NULL);
        if (!rc) pause_owner();
    }
    return rc;
}

/**
 * Copy and validate role configuration.
 * @return Status.
 */
static int role_config(runtime *r, const kc_redp2p_publisher_options_t *pub,
    const kc_redp2p_consumer_options_t *con) {
    r->publishing = pub != NULL;
    if (pub) {
        r->pub = *pub;
        r->capacity = pub->max_clients ? pub->max_clients : CLIENT_DEFAULT;
        if (r->capacity > REDP2P_SESSION_LIMIT) {
            r->capacity = 0;
            return KC_REDP2P_EINVAL;
        }
        return configure(r, pub->index, pub->id, pub->protocol,
            pub->password, pub->secret, pub->max_queued_bytes,
            pub->connect_timeout_ms);
    }
    r->con = *con;
    r->capacity = 1;
    if (con->bind_host) {
        if (strlen(con->bind_host) >= sizeof(r->bind_host))
            return KC_REDP2P_EINVAL;
        strcpy(r->bind_host, con->bind_host);
        r->con.bind_host = r->bind_host;
    }
    return configure(r, con->index, con->id, con->protocol,
        NULL, con->secret, con->max_queued_bytes, con->connect_timeout_ms);
}

/**
 * Register one public publisher and start its owner worker.
 * @return Status.
 */
int kc_redp2p_publisher_open(kc_redp2p_publisher_t **out,
    const kc_redp2p_publisher_options_t *options) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!options) return KC_REDP2P_EINVAL;
    runtime *r = allocate();
    if (!r) return KC_REDP2P_ENOMEM;
    int rc = role_config(r, options, NULL);
    if (!rc) rc = publisher_start(r);
    if (!rc) {
        *out = &r->publisher;
        rc = launch(r);
    }
    if (rc) {
        *out = NULL;
        destroy(r);
    }
    return rc;
}

/**
 * Return the immutable canonical address of an opened publisher.
 * @return Public status.
 */
int kc_redp2p_publisher_address(kc_redp2p_publisher_t *publisher,
    const char **address) {
    if (!address) return KC_REDP2P_EINVAL;
    *address = NULL;
    if (!publisher || !publisher->owner->address[0])
        return KC_REDP2P_EINVAL;
    *address = publisher->owner->address;
    return KC_REDP2P_OK;
}

/**
 * Stop publication and all its independent channels.
 * @return void.
 */
void kc_redp2p_publisher_close(kc_redp2p_publisher_t *publisher) {
    if (publisher) stop_runtime(publisher->owner);
}

/**
 * Establish one public consumer synchronously.
 * @return Status.
 */
int kc_redp2p_consumer_open(kc_redp2p_consumer_t **out,
    const kc_redp2p_consumer_options_t *options) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!options) return KC_REDP2P_EINVAL;
    runtime *r = allocate();
    if (!r) return KC_REDP2P_ENOMEM;
    int rc = role_config(r, NULL, options);
    if (!rc) rc = consumer_open(r);
    if (!rc) {
        *out = &r->consumer;
        rc = launch(r);
    }
    if (rc) {
        *out = NULL;
        destroy(r);
    }
    return rc;
}

/**
 * Queue consumer bytes with a stable owned handle.
 * @return Status.
 */
int kc_redp2p_consumer_send(kc_redp2p_consumer_t *consumer,
    const void *data, size_t size) {
    if (!consumer) return KC_REDP2P_EINVAL;
    runtime *r = consumer->owner;
    lock(r);
    int rc = r->clients[0] ? send_locked(r->clients[0], data, size) :
        KC_REDP2P_ECLOSED;
    unlock(r);
    return rc;
}

/**
 * End the consumer write direction.
 * @return Status.
 */
int kc_redp2p_consumer_shutdown_write(kc_redp2p_consumer_t *consumer) {
    if (!consumer) return KC_REDP2P_EINVAL;
    runtime *r = consumer->owner;
    lock(r);
    int rc = r->clients[0] ? shutdown_locked(r->clients[0]) :
        KC_REDP2P_ECLOSED;
    unlock(r);
    return rc;
}

/**
 * Stop one owned consumer handle.
 * @return void.
 */
void kc_redp2p_consumer_close(kc_redp2p_consumer_t *consumer) {
    if (consumer) stop_runtime(consumer->owner);
}

/**
 * Queue bytes for one borrowed publisher client.
 * @return Status.
 */
int kc_redp2p_client_send(kc_redp2p_client_t *client,
    const void *data, size_t size) {
    if (!client) return KC_REDP2P_EINVAL;
    runtime *r = client->owner;
    lock(r);
    int rc = send_locked(client, data, size);
    unlock(r);
    return rc;
}

/**
 * End one publisher client's write direction.
 * @return Status.
 */
int kc_redp2p_client_shutdown_write(kc_redp2p_client_t *client) {
    if (!client) return KC_REDP2P_EINVAL;
    runtime *r = client->owner;
    lock(r);
    int rc = shutdown_locked(client);
    unlock(r);
    return rc;
}

/**
 * Close one client, deferring removal while its own callback is active.
 * @return void.
 */
void kc_redp2p_client_close(kc_redp2p_client_t *client) {
    if (!client) return;
    runtime *r = client->owner;
    lock(r);
    size_t i;
    for (i = 0; i < r->capacity; ++i)
        if (r->clients[i] == client) break;
    if (i == r->capacity) {
        unlock(r);
        return;
    }
    if (!client->reason) client->reason = KC_REDP2P_REASON_LOCAL_CLOSE;
    redp2p_wake_notify(r->wake);
    int self = on_owner(r);
    unlock(r);
    if (self) return;
    for (;;) {
        lock(r);
        int present = r->clients[i] == client;
        unlock(r);
        if (!present) return;
        pause_owner();
    }
}

/**
 * Request client closure while the adapter pins callback lifetime.
 * @return void.
 */
void redp2p_client_request_close(kc_redp2p_client_t *client) {
    runtime *r = client->owner;
    lock(r);
    if (!client->reason) client->reason = KC_REDP2P_REASON_LOCAL_CLOSE;
    redp2p_wake_notify(r->wake);
    unlock(r);
}

/**
 * Read the negotiated mode before the adapter publishes the handle.
 * @return Protocol or zero if the channel has already ended.
 */
int redp2p_consumer_protocol(kc_redp2p_consumer_t *consumer) {
    runtime *r = consumer->owner;
    lock(r);
    int mode = r->registration.mode;
    unlock(r);
    return mode;
}

/**
 * Open one publisher or consumer local endpoint bridge.
 * @return Status.
 */
int kc_redp2p_bridge_open(kc_redp2p_bridge_t **out,
    const kc_redp2p_bridge_options_t *options) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!options || (!!options->publisher == !!options->consumer) ||
        (options->publisher && !options->port)) return KC_REDP2P_EINVAL;
    const kc_redp2p_publisher_options_t *p = options->publisher;
    const kc_redp2p_consumer_options_t *c = options->consumer;
    if ((p && (p->connect || p->receive || p->drain || p->remote_eof ||
        p->disconnect)) || (c && (c->receive || c->drain || c->remote_eof ||
        c->disconnect || c->bind_port))) return KC_REDP2P_EINVAL;
    const char *host = options->host ? options->host : "127.0.0.1";
    if (!*host || strlen(host) >= 256) return KC_REDP2P_EINVAL;
    runtime *r = allocate();
    if (!r) return KC_REDP2P_ENOMEM;
    r->bridging = 1;
    strcpy(r->host, host);
    r->port = options->port;
    r->idle = options->idle_timeout_ms ? options->idle_timeout_ms : IDLE_DEFAULT;
    int rc = role_config(r, p, c);
    if (!rc) {
        if (options->max_peers) r->capacity = options->max_peers;
        else if (!p) r->capacity = CLIENT_DEFAULT;
        if (r->capacity > REDP2P_SESSION_LIMIT) {
            r->capacity = 0;
            rc = KC_REDP2P_EINVAL;
        }
    }
    if (!rc && p) rc = publisher_start(r);
    if (!rc && c) {
        redp2p_registration remote;
        rc = redp2p_discover(&r->target, r->registration.id,
            r->registration.mode, &remote);
        if (!rc && remote.requires_secret != !!r->secret)
            rc = KC_REDP2P_EAUTH;
        if (!rc) {
            r->registration.mode = remote.mode;
            rc = listener_open(r);
        }
    }
    if (!rc) {
        *out = &r->bridge;
        rc = launch(r);
    }
    if (rc) {
        *out = NULL;
        destroy(r);
    }
    return rc;
}

/**
 * Return the immutable canonical address of a publishing bridge.
 * @return Public status.
 */
int kc_redp2p_bridge_address(kc_redp2p_bridge_t *bridge,
    const char **address) {
    if (!address) return KC_REDP2P_EINVAL;
    *address = NULL;
    if (!bridge || !bridge->owner->publishing || !bridge->owner->address[0])
        return KC_REDP2P_EINVAL;
    *address = bridge->owner->address;
    return KC_REDP2P_OK;
}

/**
 * Return a bound local bridge listener port.
 * @return Status.
 */
int kc_redp2p_bridge_port(kc_redp2p_bridge_t *bridge, uint16_t *port) {
    if (!bridge || !port || bridge->owner->publishing)
        return KC_REDP2P_EINVAL;
    *port = bridge->owner->port;
    return KC_REDP2P_OK;
}

/**
 * Inspect the lifetime of an owned bridge without changing its state.
 * @return OK while active, ECLOSED after shutdown, or the terminal error.
 */
int kc_redp2p_bridge_status(kc_redp2p_bridge_t *bridge) {
    if (!bridge) return KC_REDP2P_EINVAL;
    runtime *r = bridge->owner;
    lock(r);
    int rc = r->failure ? r->failure : r->stop ?
        KC_REDP2P_ECLOSED : KC_REDP2P_OK;
    unlock(r);
    return rc;
}

/**
 * Stop a bridge and all its endpoint associations.
 * @return void.
 */
void kc_redp2p_bridge_close(kc_redp2p_bridge_t *bridge) {
    if (bridge) stop_runtime(bridge->owner);
}
