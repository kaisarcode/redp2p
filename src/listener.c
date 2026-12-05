/**
 * listener.c - Bounded index listener.
 * Summary: Compose HTTP parsing, optional TLS and TCP peer lifetimes.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "listener.h"
#include "websocket.h"
#include "libnetl.h"
#include "libhttp.h"
#include "libtls.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <bcrypt.h>
#else
#include <arpa/inet.h>
#endif

#define HEADER_LIMIT 8192u
#define HTTP_PEERS 64u
#define WATCH_PEERS 512u
#define PEER_LIMIT (HTTP_PEERS + WATCH_PEERS)
#define WATCH_MS 60000u
#define TLS_LIMIT (3u * REDP2P_MESSAGE_MAX)

typedef struct {
    int family;
    uint8_t bytes[16];
} source_address;

typedef struct {
    redp2p_listener *listener;
    kc_netl_peer_t *peer;
    kc_tls_t *tls;
    kc_http_parser_t *http;
    size_t remaining;
    int framed;
    size_t encrypted;
    size_t header_size;
    uint8_t header[HEADER_LIMIT + 1];
    redp2p_ws_input ws;
    char owner[KC_PACT_UID_SIZE + 1];
    int done;
} connection;

struct redp2p_listener {
    kc_netl_t *net;
    kc_tls_options_t tls;
    source_address *proxies;
    size_t proxy_count;
    size_t maximum;
    int terminated;
    redp2p_dispatch_fn dispatch;
    redp2p_watch_fn watch;
    size_t http_peers;
    size_t watch_peers;
    void *context;
    kc_redp2p_error_fn error;
    void *userdata;
    connection peers[PEER_LIMIT];
};

/**
 * Compare an ASCII field name without using the process locale.
 * @return Nonzero for equal names.
 */
static int header_is(const char *value, const char *lowercase) {
    while (*value && *lowercase) {
        unsigned char c = (unsigned char)*value++;
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c != (unsigned char)*lowercase++) return 0;
    }
    return !*value && !*lowercase;
}

/**
 * Parse a single numerical address; hostnames and forwarding lists fail.
 * @return Nonzero on success.
 */
static int parse_address(source_address *out, const char *text) {
    if (!text) return 0;
    memset(out, 0, sizeof(*out));
    out->family = AF_INET;
    if (inet_pton(AF_INET, text, out->bytes) == 1) return 1;
    out->family = AF_INET6;
    return inet_pton(AF_INET6, text, out->bytes) == 1;
}

/**
 * Derive the rate-limit source and enrollment transport from trusted input.
 * @return Nonzero for a usable source.
 */
static int request_source(const connection *c, const kc_http_request_t *r,
    char *host, int *protected_path) {
    const redp2p_listener *listener = c->listener;
    const char *forwarded = NULL;
    const char *scheme = NULL;
    source_address address;
    if (!parse_address(&address, kc_netl_peer_host(c->peer))) return 0;
    *protected_path = c->tls != NULL;
    for (size_t i = 0; i < listener->proxy_count; ++i) {
        if (address.family != listener->proxies[i].family ||
            memcmp(address.bytes, listener->proxies[i].bytes, 16)) continue;
        for (size_t j = 0; j < r->header_count; ++j) {
            const kc_http_field_t *f = &r->headers[j];
            if (header_is(f->name, "x-forwarded-for")) {
                if (forwarded) return 0;
                forwarded = f->value;
            } else if (header_is(f->name, "x-forwarded-proto")) {
                if (scheme) return 0;
                scheme = f->value;
            }
        }
        if (forwarded && !parse_address(&address, forwarded)) return 0;
        if (!*protected_path)
            *protected_path = listener->terminated && scheme &&
                !strcmp(scheme, "https");
        break;
    }
    return inet_ntop(address.family, address.bytes, host, INET6_ADDRSTRLEN)
        != NULL;
}

/**
 * Send one serialized HTTP response and finish this connection.
 * @return void.
 */
static void respond(connection *c, int status, const void *body, size_t size) {
    kc_http_field_t headers[] = {{"Connection", "close"},
        {"Content-Type", "application/octet-stream"}, {"Cache-Control", "no-store"}};
    kc_http_response_build_t r = {0};
    void *wire = NULL;
    size_t length;
    if (c->done) return;
    c->done = 1;
    r.status = &status;
    r.headers = headers;
    r.header_count = sizeof(headers) / sizeof(headers[0]);
    r.body = body;
    r.body_size = size;
    if (kc_http_response(&r, &wire, &length) ||
        (c->tls ? kc_tls_send(c->tls, wire, length) :
        kc_netl_peer_send(c->peer, wire, length))) {
        kc_netl_peer_abort(c->peer);
    } else if (!c->tls) {
        kc_netl_peer_close(c->peer);
    }
    kc_http_free(wire);
}

/**
 * Dispatch only a request whose target, direction and envelope agree.
 * @return void.
 */
static void request_ready(const kc_http_request_t *r, void *context) {
    static const char *const routes[] = {NULL, "/v1/challenge", "/v1/register",
        "/v1/lookup", "/v1/list", "/v1/heartbeat", "/v1/punch_req",
        "/v1/punch_poll", "/v1/signaling", "/v1/deregister",
        "/v1/stun_challenge", "/v1/stun_authorize", "/v1/activate"};
    connection *c = context;
    redp2p_listener *listener = c->listener;
    redp2p_message request, response;
    uint8_t *reply, *payload;
    size_t size = 0, wire_size = 0;
    char source[INET6_ADDRSTRLEN];
    int status, protected_path;
    if (c->done) return;
    if (strcmp(r->method, "POST") || strcmp(r->version, "1.1") ||
        r->chunked || r->body_size > listener->maximum ||
        redp2p_protocol_decode(&request, r->body, r->body_size) ||
        request.status || strcmp(r->target, routes[request.operation]) ||
        !request_source(c, r, source, &protected_path)) {
        respond(c, 400, NULL, 0);
        return;
    }
    reply = malloc(listener->maximum);
    payload = malloc(listener->maximum);
    if (!reply || !payload) {
        respond(c, 503, NULL, 0);
    } else {
        size_t capacity = listener->maximum - REDP2P_HEADER_SIZE;
        status = listener->dispatch(listener->context, source, protected_path,
            &request, payload, capacity, &size);
        response = request;
        response.flags = 0;
        response.payload_size = size;
        response.payload = payload;
        if (size > capacity ||
            redp2p_protocol_status_from_public(status, &response.status) ||
            redp2p_protocol_encode(reply, listener->maximum, &response,
            &wire_size)) respond(c, 500, NULL, 0);
        else respond(c, 200, reply, wire_size);
    }
    free(reply);
    free(payload);
}

/**
 * Reject a malformed stream while the connection is still active.
 * @return void.
 */
static void parser_error(int error, void *context) {
    connection *c = context;
    (void)error;
    respond(c, 400, NULL, 0);
}

/**
 * Require unambiguous fixed-length framing before invoking libhttp.
 * @return Nonzero when the complete header satisfies the index limits.
 */
static int frame_request(connection *c) {
    const uint8_t *p = c->header, *end = p + c->header_size;
    int length_seen = 0, host_seen = 0;
    p = memchr(p, '\n', (size_t)(end - p));
    if (!p) return 0;
    ++p;
    while (end - p > 2) {
        const uint8_t *eol = memchr(p, '\r', (size_t)(end - p));
        const uint8_t *colon;
        char name[128];
        if (!eol || end - eol < 2 || eol[1] != '\n') return 0;
        colon = memchr(p, ':', (size_t)(eol - p));
        if (!colon || colon == p || (size_t)(colon - p) >= sizeof(name)) return 0;
        for (const uint8_t *q = p; q < colon; ++q)
            if (*q <= 32 || *q >= 127) return 0;
        memcpy(name, p, (size_t)(colon - p));
        name[colon - p] = 0;
        const uint8_t *v = colon + 1, *last = eol;
        while (v < last && (*v == ' ' || *v == '\t')) ++v;
        while (last > v && (last[-1] == ' ' || last[-1] == '\t')) --last;
        if (header_is(name, "transfer-encoding")) return 0;
        if (header_is(name, "content-length")) {
            if (length_seen++ || v == last) return 0;
            size_t n = 0;
            for (; v != last; ++v) {
                if (*v < '0' || *v > '9') return 0;
                n = 10 * n + (*v - '0');
                if (n > c->listener->maximum) return 0;
            }
            if (n < REDP2P_HEADER_SIZE) return 0;
            c->remaining = n;
        } else if (header_is(name, "host") && (host_seen++ || v == last)) {
            return 0;
        }
        p = eol + 2;
    }
    return length_seen && host_seen;
}

/**
 * Queue one response over the listener's existing protected transport.
 * @return Nonzero on successful enqueue.
 */
static int send_raw(connection *c, const void *data, size_t size) {
    return !(c->tls ? kc_tls_send(c->tls, data, size) :
        kc_netl_peer_send(c->peer, data, size));
}

/**
 * Send one notification or WebSocket control response.
 * @return Nonzero on successful enqueue.
 */
static int send_frame(connection *c, unsigned op, const uint8_t *data,
    size_t size) {
    uint8_t wire[REDP2P_WS_FRAME];
    size_t n = redp2p_ws_frame(wire, op, 0, data, size);
    return n && send_raw(c, wire, n);
}

/**
 * Send a notice to the current socket for one authenticated publisher.
 * @return void.
 */
void redp2p_listener_notify(redp2p_listener *listener, const char *owner) {
    if (!listener || !owner) return;
    const uint8_t notice = 1;
    for (size_t i = 0; i < PEER_LIMIT; ++i) {
        connection *c = &listener->peers[i];
        if (!c->peer || c->done || strcmp(c->owner, owner)) continue;
        if (!send_frame(c, 2, &notice, 1)) {
            c->done = 1;
            kc_netl_peer_abort(c->peer);
        }
        break;
    }
}

/**
 * Adopt one authenticated watch without consuming another HTTP slot.
 * @return Nonzero once the HTTP upgrade response is queued.
 */
static int upgrade(connection *c) {
    const char *http = (const char *)c->header;
    char key[REDP2P_WS_KEY], accept[REDP2P_WS_ACCEPT];
    char version[8], option[128], ticket[REDP2P_WS_TICKET + 7];
    char host[264], identity[KC_PACT_UID_SIZE + 1], forwarded[16];
    char length[8];
    source_address source;
    if (!c->listener->watch || strncmp(http, "GET /v1/watch HTTP/1.1\r\n", 24) ||
        redp2p_ws_header(http, "host", host, sizeof(host)) != 1 ||
        redp2p_ws_header(http, "connection", option, sizeof(option)) != 1 ||
        !redp2p_ws_token(option, "upgrade") ||
        redp2p_ws_header(http, "upgrade", option, sizeof(option)) != 1 ||
        !redp2p_ws_token(option, "websocket") ||
        redp2p_ws_header(http, "sec-websocket-version", version, sizeof(version)) != 1 ||
        strcmp(version, "13") ||
        redp2p_ws_header(http, "sec-websocket-key", key, sizeof(key)) != 1 ||
        !redp2p_ws_accept(key, accept) ||
        redp2p_ws_header(http, "authorization", ticket, sizeof(ticket)) != 1 ||
        strncmp(ticket, "Bearer ", 7) || strlen(ticket + 7) != REDP2P_WS_TICKET - 1 ||
        redp2p_ws_header(http, "transfer-encoding", option, sizeof(option)) != 0)
        return 0;
    int has_length = redp2p_ws_header(http, "content-length", length, sizeof(length));
    if (has_length < 0 || (has_length && strcmp(length, "0"))) return 0;
    if (!c->tls) {
        int trusted = 0;
        if (!c->listener->terminated ||
            !parse_address(&source, kc_netl_peer_host(c->peer)) ||
            redp2p_ws_header(http, "x-forwarded-proto", forwarded,
                sizeof(forwarded)) != 1 || strcmp(forwarded, "https")) return 0;
        for (size_t i = 0; i < c->listener->proxy_count; ++i)
            if (source.family == c->listener->proxies[i].family &&
                !memcmp(source.bytes, c->listener->proxies[i].bytes, 16))
                trusted = 1;
        if (!trusted) return 0;
    }
    if (c->listener->watch_peers >= WATCH_PEERS ||
        !c->listener->watch(c->listener->context, ticket + 7, identity))
        return 0;
    for (size_t i = 0; i < PEER_LIMIT; ++i) {
        connection *old = &c->listener->peers[i];
        if (old->peer && !old->done && !strcmp(old->owner, identity)) {
            old->done = 1;
            kc_netl_peer_close(old->peer);
            break;
        }
    }
    char response[256];
    int n = snprintf(response, sizeof(response),
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept);
    if (n < 0 || (size_t)n >= sizeof(response) ||
        kc_netl_peer_set_deadline(c->peer, WATCH_MS) ||
        !send_raw(c, response, (size_t)n)) return 0;
    strcpy(c->owner, identity);
    --c->listener->http_peers;
    ++c->listener->watch_peers;
    redp2p_listener_notify(c->listener, identity);
    return 1;
}

/**
 * Process only masked control input after a publisher subscribes.
 * @return void.
 */
static void watcher_input(connection *c, const uint8_t *data, size_t size) {
    while (size && !c->done) {
        unsigned op;
        const uint8_t *body;
        size_t length;
        int rc = redp2p_ws_read(&c->ws, &data, &size, 1, &op, &body, &length);
        if (!rc) return;
        if (rc < 0 || op == 2 || (op == 9 && !send_frame(c, 10, body, length)) ||
            kc_netl_peer_set_deadline(c->peer, WATCH_MS)) {
            c->done = 1;
            kc_netl_peer_abort(c->peer);
        } else if (op == 8) {
            (void)send_frame(c, 8, body, length);
            c->done = 1;
            kc_netl_peer_close(c->peer);
        }
    }
}

/**
 * Enforce HTTP/1 header and body budgets before feeding the HTTP parser.
 * @return void.
 */
static void plaintext(const void *data, size_t size, void *context) {
    connection *c = context;
    const uint8_t *bytes = data;
    if (c->done) return;
    if (c->owner[0]) {
        watcher_input(c, bytes, size);
        return;
    }
    if (!c->http) return;
    while (size && !c->framed) {
        uint8_t ch = *bytes++;
        --size;
        if (c->header_size == HEADER_LIMIT || (!c->header_size && ch != 'P' && ch != 'G') ||
            (ch < 32 && ch != '\r' && ch != '\n' && ch != '\t')) {
            respond(c, 400, NULL, 0);
            return;
        }
        c->header[c->header_size++] = ch;
        if (c->header_size == 5 && memcmp(c->header, "POST ", 5) &&
            memcmp(c->header, "GET /", 5)) {
            respond(c, 400, NULL, 0);
            return;
        }
        if (ch == '\n' && (c->header_size < 2 ||
            c->header[c->header_size - 2] != '\r')) {
            respond(c, 400, NULL, 0);
            return;
        }
        if (c->header_size < 4 || memcmp(c->header + c->header_size - 4,
            "\r\n\r\n", 4)) continue;
        if (c->header[0] == 'G') {
            c->header[c->header_size] = 0;
            if (size || !upgrade(c)) respond(c, 403, NULL, 0);
            return;
        }
        if (!frame_request(c)) {
            respond(c, 400, NULL, 0);
            return;
        }
        c->framed = 1;
        if (kc_http_parser_write(c->http, c->header, c->header_size)) {
            respond(c, 400, NULL, 0);
            return;
        }
    }
    if (!size || c->done) return;
    if (size > c->remaining) {
        respond(c, 413, NULL, 0);
        return;
    }
    c->remaining -= size;
    if (kc_http_parser_write(c->http, bytes, size)) respond(c, 400, NULL, 0);
}

/**
 * Queue TLS records within the peer and interface budgets.
 * @return void.
 */
static void ciphertext(const void *data, size_t size, void *context) {
    connection *c = context;
    if (c->peer && kc_netl_peer_send(c->peer, data, size))
        kc_netl_peer_abort(c->peer);
}

/**
 * Locate one connection slot on the netl worker.
 * @return Matching slot or NULL.
 */
static connection *slot(redp2p_listener *listener, kc_netl_peer_t *peer) {
    for (size_t i = 0; i < PEER_LIMIT; ++i)
        if (listener->peers[i].peer == peer) return &listener->peers[i];
    return NULL;
}

/**
 * Allocate parser and optional TLS state before any bytes are accepted.
 * @return void.
 */
static void connected(kc_netl_peer_t *peer, void *context) {
    redp2p_listener *listener = context;
    connection *c = slot(listener, NULL);
    if (!c || listener->http_peers >= HTTP_PEERS) {
        kc_netl_peer_abort(peer);
        return;
    }
    c->listener = listener;
    c->peer = peer;
    ++listener->http_peers;
    if (kc_netl_peer_set_deadline(peer, 5000) ||
        kc_http_parser_open(&c->http, request_ready, NULL, parser_error, c) ||
        (listener->tls.role && kc_tls_open(&c->tls, &listener->tls,
        plaintext, ciphertext, c))) kc_netl_peer_abort(peer);
}

/**
 * Consume bytes only on the worker that owns this peer's parser.
 * @return void.
 */
static void received(kc_netl_peer_t *peer, const void *data, size_t size,
    void *context) {
    connection *c = slot(context, peer);
    if (!c || c->done) return;
    if (!c->tls) {
        plaintext(data, size, c);
        return;
    }
    if (!c->owner[0] && size > TLS_LIMIT - c->encrypted) {
        kc_netl_peer_abort(peer);
        return;
    }
    if (!c->owner[0]) c->encrypted += size;
    int rc = kc_tls_receive(c->tls, data, size);
    if (c->done) {
        kc_tls_close(c->tls);
        c->tls = NULL;
        kc_netl_peer_close(peer);
    } else if (rc) kc_netl_peer_abort(peer);
}

/**
 * Release a connection without callbacks into a closing transport.
 * @return void.
 */
static void clear_connection(connection *c) {
    if (c->owner[0]) --c->listener->watch_peers;
    else --c->listener->http_peers;
    c->peer = NULL;
    c->done = 1;
    kc_tls_close(c->tls);
    kc_http_parser_close(c->http);
    memset(c, 0, sizeof(*c));
}

/**
 * Recycle the disconnected worker's slot.
 * @return void.
 */
static void disconnected(kc_netl_peer_t *peer, int reason, void *context) {
    connection *c = slot(context, peer);
    (void)reason;
    if (c) clear_connection(c);
}

/**
 * Notify the owner of a terminal listener failure.
 * @return void.
 */
static void failed(int status, void *context) {
    redp2p_listener *listener = context;
    if (listener->error) listener->error(status == KC_NETL_ENOMEM ?
        KC_REDP2P_ENOMEM : KC_REDP2P_ENET, listener->userdata);
}

/**
 * Select a dynamic port candidate with operating-system entropy.
 * @return Nonzero on success.
 */
static int dynamic_port(uint16_t *port) {
    uint16_t bits;
#ifdef _WIN32
    if (BCryptGenRandom(NULL, (PUCHAR)&bits, sizeof(bits),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG)) return 0;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return 0;
    size_t n = fread(&bits, 1, sizeof(bits), f);
    fclose(f);
    if (n != sizeof(bits)) return 0;
#endif
    *port = (uint16_t)(49152u + (bits & 16383u));
    return 1;
}

/**
 * Copy and validate the server identity before announcing a bound port.
 * @return Public status.
 */
static int copy_identity(redp2p_listener *listener,
    const kc_redp2p_tls_options_t *options) {
    kc_tls_t *test = NULL;
    connection probe = {0};
    void *cert, *key;
    if (!options) return KC_REDP2P_OK;
    if (!options->certificate || !options->certificate_size ||
        !options->private_key || !options->private_key_size)
        return KC_REDP2P_EINVAL;
    cert = malloc(options->certificate_size);
    key = malloc(options->private_key_size);
    listener->tls.certificate = cert;
    listener->tls.private_key = key;
    if (!cert || !key) return KC_REDP2P_ENOMEM;
    memcpy(cert, options->certificate, options->certificate_size);
    memcpy(key, options->private_key, options->private_key_size);
    listener->tls.certificate_size = options->certificate_size;
    listener->tls.private_key_size = options->private_key_size;
    listener->tls.role = KC_TLS_SERVER;
    if (kc_tls_open(&test, &listener->tls, plaintext, ciphertext, &probe))
        return KC_REDP2P_EVERIFY;
    kc_tls_close(test);
    return KC_REDP2P_OK;
}

/**
 * Bind the configured TCP endpoint with no client-mode fallback.
 * @return Public status.
 */
int redp2p_listener_open_watch(redp2p_listener **out, uint16_t *port,
    const kc_redp2p_index_options_t *options, redp2p_dispatch_fn dispatch,
    redp2p_watch_fn watch, void *context) {
    kc_netl_options_t net = {0};
    redp2p_listener *listener;
    int status;
    if (!out || !port) return KC_REDP2P_EINVAL;
    *out = NULL;
    *port = 0;
    if (!options || !dispatch || options->trusted_proxy_count > 256 ||
        (options->trusted_proxy_count && !options->trusted_proxies) ||
        options->max_request_bytes > REDP2P_MESSAGE_MAX ||
        (options->max_request_bytes && options->max_request_bytes <
        REDP2P_HEADER_SIZE)) return KC_REDP2P_EINVAL;
    listener = calloc(1, sizeof(*listener));
    if (!listener) return KC_REDP2P_ENOMEM;
    listener->dispatch = dispatch;
    listener->watch = watch;
    listener->context = context;
    listener->error = options->error;
    listener->userdata = options->userdata;
    listener->maximum = options->max_request_bytes ?
        options->max_request_bytes : REDP2P_MESSAGE_MAX;
    listener->terminated = options->public_url &&
        !strncmp(options->public_url, "https://", 8);
    listener->proxy_count = options->trusted_proxy_count;
    if (listener->proxy_count) {
        listener->proxies = calloc(listener->proxy_count, sizeof(source_address));
        if (!listener->proxies) {
            free(listener);
            return KC_REDP2P_ENOMEM;
        }
        for (size_t i = 0; i < listener->proxy_count; ++i) {
            if (!parse_address(&listener->proxies[i], options->trusted_proxies[i])) {
                redp2p_listener_close(listener);
                return KC_REDP2P_EINVAL;
            }
        }
    }
    status = copy_identity(listener, options->tls);
    net.protocol = KC_NETL_TCP;
    net.tcp_mode = KC_NETL_TCP_LISTEN;
    net.host = options->listen_host ? options->listen_host : "127.0.0.1";
    net.max_active_connections = watch ? PEER_LIMIT : HTTP_PEERS;
    net.max_queued_bytes = TLS_LIMIT;
    net.max_total_queued_bytes = 4u * 1024u * 1024u;
    net.idle_timeout_ms = watch ? WATCH_MS : 5000;
    net.connect = connected;
    net.disconnect_ex = disconnected;
    for (unsigned i = 0; !status && i < 16; ++i) {
        net.port = options->listen_port;
        if (!net.port && !dynamic_port(&net.port)) {
            status = KC_REDP2P_ENET;
            break;
        }
        int rc = kc_netl_open(&listener->net, &net, received, NULL, failed, listener);
        if (!rc) {
            *port = net.port;
            *out = listener;
            return KC_REDP2P_OK;
        }
        if (rc == KC_NETL_EINVAL) status = KC_REDP2P_EINVAL;
        else if (rc == KC_NETL_ENOMEM) status = KC_REDP2P_ENOMEM;
        else if (options->listen_port || rc != KC_NETL_ENET)
            status = KC_REDP2P_ENET;
    }
    redp2p_listener_close(listener);
    return status ? status : KC_REDP2P_ENET;
}

/**
 * Open a request-only listener for HTTP transport fixtures.
 * @return Public status.
 */
int redp2p_listener_open(redp2p_listener **out, uint16_t *port,
    const kc_redp2p_index_options_t *options, redp2p_dispatch_fn dispatch,
    void *context) {
    return redp2p_listener_open_watch(out, port, options, dispatch, NULL, context);
}

/**
 * Copy the actual numeric host bound by the signaling transport.
 * @return Public status.
 */
int redp2p_listener_host(redp2p_listener *listener, char out[64]) {
    kc_netl_endpoint_t endpoint = {0};
    if (!listener || !out || kc_netl_local(listener->net, &endpoint) ||
        !endpoint.host || strlen(endpoint.host) >= 64) return KC_REDP2P_ENET;
    strcpy(out, endpoint.host);
    return KC_REDP2P_OK;
}

/**
 * Join the worker before freeing parser, TLS or dispatcher context.
 * @return void.
 */
void redp2p_listener_close(redp2p_listener *listener) {
    if (!listener) return;
    kc_netl_close(listener->net);
    for (size_t i = 0; i < PEER_LIMIT; ++i)
        if (listener->peers[i].peer) clear_connection(&listener->peers[i]);
    volatile uint8_t *key = (volatile uint8_t *)listener->tls.private_key;
    for (size_t i = 0; i < listener->tls.private_key_size; ++i) key[i] = 0;
    free((void *)listener->tls.private_key);
    free((void *)listener->tls.certificate);
    free(listener->proxies);
    free(listener);
}
