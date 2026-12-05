/**
 * watch-client.c - Private publisher notification connection.
 * Summary: Compose verified TLS and bounded WebSocket notification input.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "watch-client.h"
#include "websocket.h"
#include "libnetl.h"
#include "libtls.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <time.h>
#endif

#define HEADER_LIMIT 8192u
#define WATCH_IDLE_MS 45000u

struct redp2p_watch {
    const redp2p_index_target *target;
    kc_netl_t *net;
    kc_netl_peer_t *peer;
    kc_tls_t *tls;
    redp2p_ws_input ws;
    char header[HEADER_LIMIT + 1];
    size_t header_size;
    char request[512];
    char accept[REDP2P_WS_ACCEPT];
    atomic_int gate;
    atomic_int status;
    atomic_int pending;
    void (*wake)(void *);
    void *context;
};

/**
 * Serialize the TLS state between the owner and its receive callbacks.
 * @return void.
 */
static void lock(redp2p_watch *w) {
    while (atomic_exchange(&w->gate, 1)) {
#ifdef _WIN32
        Sleep(1);
#else
        struct timespec delay = {0, 1000000};
        nanosleep(&delay, NULL);
#endif
    }
}

/**
 * Release the TLS state gate.
 * @return void.
 */
static void unlock(redp2p_watch *w) {
    atomic_store(&w->gate, 0);
}

/**
 * Publish a closed transport or handshake failure to the owner.
 * @return void.
 */
static void fail(redp2p_watch *w, int status) {
    if (atomic_load(&w->status) < 0) return;
    atomic_store(&w->status, status);
    if (w->wake) w->wake(w->context);
}

/**
 * Queue masked control traffic through the already verified TLS session.
 * @return Nonzero on success.
 */
static int send_frame(redp2p_watch *w, unsigned opcode,
    const uint8_t *data, size_t size) {
    uint8_t wire[REDP2P_WS_FRAME];
    size_t n = redp2p_ws_frame(wire, opcode, 1, data, size);
    return n && w->tls && !kc_tls_send(w->tls, wire, n);
}

/**
 * Validate the standard HTTP upgrade before accepting any notice.
 * @return Nonzero on success.
 */
static int upgraded(redp2p_watch *w) {
    char header[128];
    if (strncmp(w->header, "HTTP/1.1 101 ", 13) ||
        redp2p_ws_header(w->header, "connection", header, sizeof(header)) != 1 ||
        !redp2p_ws_token(header, "upgrade") ||
        redp2p_ws_header(w->header, "upgrade", header, sizeof(header)) != 1 ||
        !redp2p_ws_token(header, "websocket") ||
        redp2p_ws_header(w->header, "sec-websocket-accept", header,
            sizeof(header)) != 1 || strcmp(header, w->accept) ||
        redp2p_ws_header(w->header, "sec-websocket-extensions", header,
            sizeof(header)) != 0 ||
        redp2p_ws_header(w->header, "sec-websocket-protocol", header,
            sizeof(header)) != 0 ||
        kc_netl_peer_set_deadline(w->peer, WATCH_IDLE_MS)) return 0;
    atomic_store(&w->status, KC_REDP2P_OK);
    if (w->wake) w->wake(w->context);
    return 1;
}

/**
 * Parse the bounded upgrade and accept only notification and control frames.
 * @return void.
 */
static void plaintext(const void *input, size_t size, void *context) {
    redp2p_watch *w = context;
    const uint8_t *data = input;
    while (size && atomic_load(&w->status) == KC_REDP2P_NOT_FOUND) {
        if (w->header_size == HEADER_LIMIT || !*data) {
            fail(w, KC_REDP2P_EPROTO);
            return;
        }
        w->header[w->header_size++] = (char)*data++;
        --size;
        if (w->header_size < 4 ||
            memcmp(w->header + w->header_size - 4, "\r\n\r\n", 4)) continue;
        if (!upgraded(w)) {
            fail(w, KC_REDP2P_EPROTO);
            return;
        }
    }
    while (size && atomic_load(&w->status) == KC_REDP2P_OK) {
        unsigned op;
        const uint8_t *body;
        size_t length;
        int rc = redp2p_ws_read(&w->ws, &data, &size, 0, &op, &body, &length);
        if (!rc) return;
        if (rc < 0) { fail(w, KC_REDP2P_EPROTO); return; }
        if (op == 8) {
            (void)send_frame(w, 8, body, length);
            fail(w, KC_REDP2P_ENET);
        } else if (op == 9 && !send_frame(w, 10, body, length)) {
            fail(w, KC_REDP2P_ENET);
        } else if (op == 2) {
            if (length != 1 || body[0] != 1) { fail(w, KC_REDP2P_EPROTO); return; }
            atomic_store(&w->pending, 1);
            if (w->wake) w->wake(w->context);
        }
        if (kc_netl_peer_set_deadline(w->peer, WATCH_IDLE_MS))
            fail(w, KC_REDP2P_ENET);
    }
}

/**
 * Send encrypted bytes without exposing the upgrade ticket to a clear socket.
 * @return void.
 */
static void ciphertext(const void *data, size_t size, void *context) {
    redp2p_watch *w = context;
    if (!w->peer || kc_netl_peer_send(w->peer, data, size))
        fail(w, KC_REDP2P_ENET);
}

/**
 * Create and verify the TLS client before transmitting the upgrade.
 * @return void.
 */
static void connected(kc_netl_peer_t *peer, void *context) {
    redp2p_watch *w = context;
    lock(w);
    w->peer = peer;
    kc_tls_options_t options = {0};
    options.role = KC_TLS_CLIENT;
    options.host = w->target->host;
    int rc = kc_netl_peer_set_deadline(peer, 15000u);
    if (!rc) rc = kc_tls_open(&w->tls, &options, plaintext, ciphertext, w);
    if (!rc) rc = kc_tls_send(w->tls, w->request, strlen(w->request));
    memset(w->request, 0, sizeof(w->request));
    if (rc) fail(w, rc == KC_TLS_EVERIFY ? KC_REDP2P_EVERIFY : KC_REDP2P_ENET);
    unlock(w);
}

/**
 * Feed encrypted input on the TLS gate shared with the owner.
 * @return void.
 */
static void received(kc_netl_peer_t *peer, const void *data, size_t size,
    void *context) {
    redp2p_watch *w = context;
    (void)peer;
    lock(w);
    if (w->tls && atomic_load(&w->status) >= 0) {
        int rc = kc_tls_receive(w->tls, data, size);
        if (rc) fail(w, rc == KC_TLS_EVERIFY ? KC_REDP2P_EVERIFY : KC_REDP2P_ENET);
    }
    unlock(w);
}

/**
 * End the watch and wake its owner for a bounded reconnect.
 * @return void.
 */
static void disconnected(kc_netl_peer_t *peer, int reason, void *context) {
    redp2p_watch *w = context;
    (void)peer;
    lock(w);
    w->peer = NULL;
    fail(w, reason == KC_NETL_REASON_DEADLINE || reason == KC_NETL_REASON_IDLE_TIMEOUT ?
        KC_REDP2P_ETIMEOUT : KC_REDP2P_ENET);
    unlock(w);
}

/**
 * Relay terminal transport failure to the owner.
 * @return void.
 */
static void error(int status, void *context) {
    redp2p_watch *w = context;
    (void)status;
    lock(w);
    fail(w, KC_REDP2P_ENET);
    unlock(w);
}

/**
 * Dial from the borrowed index job, not from the runtime's event stack.
 * @return Public status.
 */
static int dial_watch(void *context) {
    redp2p_watch *w = context;
    kc_netl_options_t options = {0};
    options.host = w->target->host;
    options.port = w->target->port;
    options.protocol = KC_NETL_TCP;
    options.tcp_mode = KC_NETL_TCP_CONNECT;
    options.max_active_connections = 1;
    options.connect_timeout_ms = w->target->timeout;
    options.idle_timeout_ms = WATCH_IDLE_MS;
    options.max_queued_bytes = 8192u;
    options.max_total_queued_bytes = 8192u;
    options.connect = connected;
    options.disconnect_ex = disconnected;
    int rc = kc_netl_open(&w->net, &options, received, NULL, error, w);
    return rc ? KC_REDP2P_ENET : KC_REDP2P_OK;
}

/**
 * Open the outgoing socket with one short-lived upgrade ticket.
 * @return Public status.
 */
int redp2p_watch_open(redp2p_watch **out, const redp2p_index_target *target,
    const char *ticket, void (*wake)(void *), void *context) {
    *out = NULL;
    redp2p_watch *w = calloc(1, sizeof(*w));
    if (!w) return KC_REDP2P_ENOMEM;
    w->target = target;
    w->wake = wake;
    w->context = context;
    atomic_init(&w->status, KC_REDP2P_NOT_FOUND);
    atomic_init(&w->gate, 0);
    atomic_init(&w->pending, 0);
    char key[REDP2P_WS_KEY];
    if (!redp2p_ws_key(key) || !redp2p_ws_accept(key, w->accept)) {
        free(w);
        return KC_REDP2P_ENET;
    }
    int n = snprintf(w->request, sizeof(w->request),
        "GET /v1/watch HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: %s\r\nAuthorization: Bearer %s\r\n\r\n",
        target->authority, key, ticket);
    if (n < 0 || (size_t)n >= sizeof(w->request)) {
        redp2p_watch_close(w);
        return KC_REDP2P_EINVAL;
    }
    int rc = redp2p_index_job(target, dial_watch, w);
    if (rc) redp2p_watch_close(w);
    else *out = w;
    return rc;
}

/**
 * Keep the idle control socket alive without querying the index.
 * @return Public status.
 */
int redp2p_watch_ping(redp2p_watch *w) {
    lock(w);
    int status = atomic_load(&w->status);
    if (!status && !send_frame(w, 9, NULL, 0)) status = KC_REDP2P_ENET;
    unlock(w);
    return status;
}

/**
 * Read the handshake or connection outcome.
 * @return Public status.
 */
int redp2p_watch_status(redp2p_watch *w) {
    return atomic_load(&w->status);
}

/**
 * Inspect notification readiness without consuming it.
 * @return Nonzero when a notification is pending.
 */
int redp2p_watch_pending(redp2p_watch *w) {
    return atomic_load(&w->pending);
}

/**
 * Take one coalesced notification without overlooking concurrent input.
 * @return Nonzero when an authenticated lookup should be made.
 */
int redp2p_watch_take(redp2p_watch *w) {
    return atomic_exchange(&w->pending, 0);
}

/**
 * Stop callbacks, then release the verified transport.
 * @return void.
 */
void redp2p_watch_close(redp2p_watch *w) {
    if (!w) return;
    kc_netl_close(w->net);
    w->peer = NULL;
    kc_tls_close(w->tls);
    memset(w->request, 0, sizeof(w->request));
    free(w);
}
