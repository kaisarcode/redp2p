/**
 * index.c - Signaling index server and client.
 * Summary: HTTP registration, lookup and opaque signaling mailbox.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

/* Windows defines interface as struct; load libnetl.h before helper headers. */
#include <libnetl.h>

#include "clock.h"
#include "identity.h"
#include "pow.h"
#include "threads.h"
#include "wire.h"

#include <libhttp.h>
#include <libkv.h>
#include <libtls.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RP_DEFAULT_SEATS 64U
#define RP_DEFAULT_POW 256U
#define RP_POW_REPLAY_MAX 4096U

static const char rp_pow_authority_header[] = "X-RedP2P-PoW-Authority";
static const char rp_pow_window_header[] = "X-RedP2P-PoW-Window";
static const char rp_pow_nonce_header[] = "X-RedP2P-PoW-Nonce";
static const char rp_pow_challenge_header[] = "X-RedP2P-PoW-Challenge";
static const char rp_pow_solution_header[] = "X-RedP2P-PoW-Solution";

struct kc_redp2p_index {
    kc_netl_t *net;
    kc_kv_t *kv;
    kc_kv_t *claims;
    kc_redp2p_mutex_t mutex;
    kc_redp2p_endpoint_t endpoint;
    char authority[KC_REDP2P_ENDPOINT_SIZE];
    unsigned char *certificate;
    unsigned char *private_key;
    struct index_peer *peers;
    uint64_t ttl_ms;
    uint64_t pow;
    uint64_t claim_window;
    size_t certificate_size;
    size_t private_key_size;
    size_t seats;
    size_t claim_count;
};

typedef struct index_peer {
    char key[KC_REDP2P_ENDPOINT_SIZE];
    kc_http_parser_t *parser;
    struct index_http *context;
    struct index_peer *next;
} index_peer_t;

typedef struct index_http {
    kc_redp2p_index_t *index;
    index_peer_t *peer;
    kc_netl_peer_t *net_peer;
    kc_tls_t *tls;
} index_http_t;

struct kc_redp2p_client {
    char host[KC_REDP2P_HOST_SIZE];
    char authority[KC_REDP2P_ENDPOINT_SIZE];
    unsigned char *ca;
    unsigned short port;
    uint64_t timeout_ms;
    uint64_t pow;
    size_t ca_size;
};

typedef struct {
    kc_redp2p_mutex_t mutex;
    int done;
    int status;
    unsigned char *body;
    size_t body_size;
    size_t capacity;
} client_result_t;

typedef struct {
    kc_http_parser_t *parser;
    client_result_t *result;
    kc_netl_t *net;
    kc_tls_t *tls;
} client_net_t;

/**
 * Handles append_body.
 * @return None.
 */
static void append_body(client_result_t *result,
    const void *data, size_t size)
{
    unsigned char *next;
    size_t capacity;

    kc_redp2p_mutex_lock(&result->mutex);
    if (!result->done && size <= KC_REDP2P_MESSAGE_SIZE &&
        result->body_size <= KC_REDP2P_MESSAGE_SIZE - size) {
        if (size > 0U) {
            if (result->body_size + size > result->capacity) {
                capacity = result->capacity ? result->capacity : 1024U;
                while (capacity < result->body_size + size)
                    capacity *= 2U;
                next = realloc(result->body, capacity);
                if (next) {
                    result->body = next;
                    result->capacity = capacity;
                }
            }
            if (result->body && result->body_size + size <= result->capacity) {
                memcpy(result->body + result->body_size, data, size);
                result->body_size += size;
            }
        }
    }
    kc_redp2p_mutex_unlock(&result->mutex);
}

/**
 * Handles response_handler.
 * @return None.
 */
static void response_handler(const kc_http_response_t *response,
    void *userdata)
{
    client_result_t *result = userdata;

    if (!response || !result) return;
    append_body(result, response->body, response->body_size);
    kc_redp2p_mutex_lock(&result->mutex);
    result->status = response->status;
    result->done = 1;
    kc_redp2p_mutex_unlock(&result->mutex);
}

/**
 * Handles error_handler.
 * @return None.
 */
static void error_handler(int status, void *userdata)
{
    client_result_t *result = userdata;

    if (!result) return;
    kc_redp2p_mutex_lock(&result->mutex);
    if (!result->done) {
        result->status = status;
        result->done = 1;
    }
    kc_redp2p_mutex_unlock(&result->mutex);
}

/**
 * Feeds authenticated HTTPS plaintext into the client HTTP parser.
 * @param data Authenticated plaintext bytes.
 * @param size Plaintext byte count.
 * @param userdata Owning client network context.
 * @return None.
 */
static void client_tls_plaintext(const void *data, size_t size,
    void *userdata)
{
    client_net_t *context = userdata;

    if (context && context->parser && size)
        kc_http_parser_write(context->parser, data, size);
}

/**
 * Queues TLS wire bytes on the client transport.
 * @param data TLS wire bytes.
 * @param size Ciphertext byte count.
 * @param userdata Owning client network context.
 * @return None.
 */
static void client_tls_ciphertext(const void *data, size_t size,
    void *userdata)
{
    client_net_t *context = userdata;

    if (context && context->net && size)
        kc_netl_send(context->net, data, size, NULL);
}

/**
 * Handles client_receive.
 * @return None.
 */
static void client_receive(kc_netl_peer_t *peer,
    const void *data, size_t size, void *userdata)
{
    client_net_t *context = userdata;

    (void)peer;
    if (!context || !size) return;
    if (context->tls)
        kc_tls_receive(context->tls, data, size);
    else if (context->parser)
        kc_http_parser_write(context->parser, data, size);
}

/**
 * Handles client_disconnect.
 * @return None.
 */
static void client_disconnect(kc_netl_peer_t *peer, void *userdata)
{
    client_net_t *context = userdata;

    (void)peer;
    if (!context || !context->result) return;
    kc_redp2p_mutex_lock(&context->result->mutex);
    context->result->done = 1;
    kc_redp2p_mutex_unlock(&context->result->mutex);
}

/**
 * Copies one immutable byte range into a private allocation.
 * @param data Source bytes.
 * @param size Source byte count.
 * @return Owned copy, or NULL when invalid or out of memory.
 */
static unsigned char *copy_bytes(const void *data, size_t size)
{
    unsigned char *copy;

    if (!data || !size) return NULL;
    copy = malloc(size);
    if (!copy) return NULL;
    memcpy(copy, data, size);
    return copy;
}

/**
 * Handles index_error_handler.
 * @return None.
 */
static void index_error_handler(int status, void *userdata)
{
    (void)status;
    (void)userdata;
}

/**
 * Finds one HTTP header by name without regard to letter case.
 * @param request Borrowed parsed request.
 * @param name Header name to find.
 * @return Borrowed header value, or NULL when absent.
 */
static const char *pow_header(const kc_http_request_t *request,
    const char *name)
{
    size_t index;

    if (!request) return NULL;
    for (index = 0U; index < request->header_count; index++) {
        const char *field = request->headers[index].name;
        size_t offset = 0U;
        if (!field) continue;
        while (field[offset] && name[offset]) {
            if (tolower((unsigned char)field[offset]) !=
                tolower((unsigned char)name[offset])) break;
            offset++;
        }
        if (!field[offset] && !name[offset])
            return request->headers[index].value;
    }
    return NULL;
}

/**
 * Builds the canonical proof payload for one index request.
 * @param method HTTP method.
 * @param target Exact HTTP target.
 * @param body Request body bytes.
 * @param body_size Request body byte count.
 * @param out Receives an allocated payload buffer.
 * @param out_size Receives the payload byte count.
 * @return KC_REDP2P_OK or a negative status.
 */
static int pow_payload(const char *method, const char *target,
    const void *body, size_t body_size, unsigned char **out,
    size_t *out_size)
{
    size_t method_size;
    size_t target_size;
    unsigned char *payload;

    if (!out || !out_size || !method || !target ||
        (body_size && !body)) return KC_REDP2P_EINVAL;
    *out = NULL;
    *out_size = 0U;
    method_size = strlen(method);
    target_size = strlen(target);
    if (method_size + target_size + 1U + body_size >
        KC_REDP2P_POW_MAX_PAYLOAD) return KC_REDP2P_EINVAL;
    payload = malloc(method_size + target_size + 2U + body_size);
    if (!payload) return KC_REDP2P_ENOMEM;
    memcpy(payload, method, method_size);
    payload[method_size] = ' ';
    memcpy(payload + method_size + 1U, target, target_size);
    payload[method_size + target_size + 1U] = '\n';
    if (body_size)
        memcpy(payload + method_size + target_size + 2U, body, body_size);
    *out = payload;
    *out_size = method_size + target_size + 2U + body_size;
    return KC_REDP2P_OK;
}

/**
 * Claims one proof challenge identity exactly once.
 * @param challenge Proof challenge bytes.
 * @param size Challenge byte count.
 * @param userdata Index handle.
 * @return Zero on first claim, nonzero otherwise.
 */
static int pow_claim(const unsigned char *challenge, size_t size,
    void *userdata)
{
    kc_redp2p_index_t *index = userdata;
    char key[KC_REDP2P_POW_CHALLENGE_SIZE * 2U + 1U];
    const void *value = NULL;
    size_t value_size = 0U;
    uint64_t window = kc_redp2p_now_ms() / 1000U /
        KC_REDP2P_POW_WINDOW_SECONDS;
    int rc;

    if (!index || size != KC_REDP2P_POW_CHALLENGE_SIZE ||
        kc_redp2p_hex_encode(challenge, size, key, sizeof(key)) !=
            KC_REDP2P_OK) return -1;
    kc_redp2p_mutex_lock(&index->mutex);
    if (window != index->claim_window) {
        kc_kv_close(index->claims);
        index->claims = NULL;
        if (kc_kv_open(&index->claims, NULL) != KC_KV_OK) {
            index->claim_count = 0U;
            kc_redp2p_mutex_unlock(&index->mutex);
            return -1;
        }
        index->claim_window = window;
        index->claim_count = 0U;
    }
    if (index->claim_count >= RP_POW_REPLAY_MAX ||
        kc_kv_get(index->claims, key, &value, &value_size) == KC_KV_OK) {
        kc_redp2p_mutex_unlock(&index->mutex);
        return -1;
    }
    rc = kc_kv_set(index->claims, key, "1", 1U) == KC_KV_OK ? 0 : -1;
    if (rc == 0) index->claim_count++;
    kc_redp2p_mutex_unlock(&index->mutex);
    return rc;
}

/**
 * Verifies the proof attached to one recognized index request.
 * @param index Index handle.
 * @param request Parsed HTTP request.
 * @param operation Canonical operation name.
 * @return KC_REDP2P_OK or a negative status.
 */
static int pow_admit(kc_redp2p_index_t *index,
    const kc_http_request_t *request, const char *operation)
{
    kc_redp2p_pow_ticket_t ticket;
    const char *authority;
    const char *window;
    const char *nonce;
    const char *challenge;
    const char *solution;
    unsigned char *payload = NULL;
    size_t payload_size = 0U;
    int rc;

    if (!index || !request || !operation) return KC_REDP2P_EAUTH;
    authority = pow_header(request, rp_pow_authority_header);
    window = pow_header(request, rp_pow_window_header);
    nonce = pow_header(request, rp_pow_nonce_header);
    challenge = pow_header(request, rp_pow_challenge_header);
    solution = pow_header(request, rp_pow_solution_header);
    if (!authority || strcmp(authority, index->authority) != 0 ||
        !window || !nonce || !challenge || !solution) return KC_REDP2P_EAUTH;
    memset(&ticket, 0, sizeof(ticket));
    ticket.window = strtoull(window, NULL, 10);
    if (strlen(nonce) != sizeof(ticket.nonce) * 2U ||
        strlen(challenge) != sizeof(ticket.challenge) * 2U ||
        strlen(solution) != sizeof(ticket.solution) * 2U ||
        kc_redp2p_hex_decode(nonce, strlen(nonce), ticket.nonce,
            sizeof(ticket.nonce)) != KC_REDP2P_OK ||
        kc_redp2p_hex_decode(challenge, strlen(challenge),
            ticket.challenge, sizeof(ticket.challenge)) != KC_REDP2P_OK ||
        kc_redp2p_hex_decode(solution, strlen(solution), ticket.solution,
            sizeof(ticket.solution)) != KC_REDP2P_OK)
        return KC_REDP2P_EAUTH;
    rc = pow_payload(request->method, request->target, request->body,
        request->body_size, &payload, &payload_size);
    if (rc != KC_REDP2P_OK) return rc;
    rc = kc_redp2p_pow_verify(index->authority, operation, payload,
        payload_size, kc_redp2p_now_ms() / 1000U, index->pow,
        &ticket, pow_claim, index);
    free(payload);
    return rc == KC_REDP2P_POW_OK ? KC_REDP2P_OK : KC_REDP2P_EAUTH;
}

/**
 * Removes expired registrations from one index.
 * @param index Index handle.
 * @return None.
 */
static void index_prune(kc_redp2p_index_t *index)
{
    size_t position = 0U;

    for (;;) {
        const char *key = NULL;
        const void *value = NULL;
        size_t value_size = 0U;
        char copy[KC_REDP2P_ENDPOINT_SIZE];

        if (kc_kv_at(index->kv, position, &key, &value, &value_size) !=
            KC_KV_OK) break;
        if (!key || strncmp(key, "sig:", 4U) == 0 ||
            value_size < 8U ||
            kc_redp2p_get64(value) > kc_redp2p_now_ms()) {
            position++;
            continue;
        }
        snprintf(copy, sizeof(copy), "%s", key);
        kc_kv_del(index->kv, copy);
    }
}

/**
 * Reports whether one index has room for another registration.
 * @param index Index handle.
 * @return Nonzero when a seat is available, zero when full.
 */
static int index_seat_available(kc_redp2p_index_t *index)
{
    size_t position = 0U;
    size_t count = 0U;
    int available;

    kc_redp2p_mutex_lock(&index->mutex);
    index_prune(index);
    for (;;) {
        const char *key = NULL;
        const void *value = NULL;
        size_t value_size = 0U;

        if (kc_kv_at(index->kv, position, &key, &value, &value_size) !=
            KC_KV_OK) break;
        if (key && strncmp(key, "sig:", 4U) != 0) count++;
        position++;
    }
    available = count < index->seats;
    kc_redp2p_mutex_unlock(&index->mutex);
    return available;
}

/**
 * Handles query_value.
 * @return Function result.
 */
static int query_value(const char *query, const char *name,
    char *out, size_t out_size)
{
    const char *cursor = query;
    size_t index = 0U;
    size_t written = 0U;
    size_t name_size = strlen(name);

    if (!query || !name || !out || out_size == 0U) return KC_REDP2P_EINVAL;
    while (cursor && *cursor) {
        const char *end = strchr(cursor, '&');
        size_t length = end ? (size_t)(end - cursor) : strlen(cursor);
        if (length > name_size && cursor[name_size] == '=' &&
            strncmp(cursor, name, name_size) == 0) {
            cursor += name_size + 1U;
            length -= name_size + 1U;
            if (length >= out_size) return KC_REDP2P_EFORMAT;
            for (index = 0U; index < length; index++) {
                if (cursor[index] == '%' && index + 2U < length) {
                    char hex[3];
                    unsigned char decoded;
                    hex[0] = cursor[index + 1U];
                    hex[1] = cursor[index + 2U];
                    hex[2] = '\0';
                    if (kc_redp2p_hex_decode(hex, 2U, &decoded, 1U) !=
                        KC_REDP2P_OK) return KC_REDP2P_EFORMAT;
                    out[written++] = (char)decoded;
                    index += 2U;
                } else {
                    out[written++] = cursor[index];
                }
            }
            out[written] = '\0';
            return KC_REDP2P_OK;
        }
        cursor = end ? end + 1 : NULL;
    }
    return KC_REDP2P_NOT_FOUND;
}

/**
 * Feeds authenticated HTTPS plaintext into the owning HTTP parser.
 * @param data Authenticated plaintext bytes.
 * @param size Plaintext byte count.
 * @param userdata Owning index HTTP context.
 * @return None.
 */
static void index_tls_plaintext(const void *data, size_t size,
    void *userdata)
{
    index_http_t *context = userdata;

    if (context && context->peer && context->peer->parser)
        kc_http_parser_write(context->peer->parser, data, size);
}

/**
 * Queues TLS wire bytes on the owning TCP peer.
 * @param data TLS wire bytes.
 * @param size Ciphertext byte count.
 * @param userdata Owning index HTTP context.
 * @return None.
 */
static void index_tls_ciphertext(const void *data, size_t size,
    void *userdata)
{
    index_http_t *context = userdata;

    if (context && context->net_peer && size)
        kc_netl_peer_send(context->net_peer, data, size);
}

/**
 * Handles send_response.
 * @return None.
 */
static void send_response(index_http_t *context, int status,
    const char *reason, const void *body, size_t body_size)
{
    char length[32];
    kc_http_field_t fields[2];
    kc_http_response_build_t build;
    void *wire = NULL;
    size_t wire_size = 0U;
    int rc;

    if (!context || !context->peer) return;
    snprintf(length, sizeof(length), "%u", (unsigned)body_size);
    fields[0].name = "Content-Length";
    fields[0].value = length;
    fields[1].name = "Connection";
    fields[1].value = "close";
    memset(&build, 0, sizeof(build));
    build.status = &status;
    build.reason = reason;
    build.headers = fields;
    build.header_count = 2U;
    build.body = body;
    build.body_size = body_size;
    if (kc_http_response(&build, &wire, &wire_size) != KC_HTTP_OK) return;
    if (context->tls)
        rc = kc_tls_send(context->tls, wire, wire_size);
    else
        rc = kc_netl_peer_send(context->net_peer, wire, wire_size);
    (void)rc;
    kc_http_free(wire);
}

/**
 * Handles request_handler.
 * @return None.
 */
static void request_handler(const kc_http_request_t *request,
    void *userdata)
{
    index_http_t *context = userdata;
    kc_redp2p_index_t *index;
    char id[KC_REDP2P_ENDPOINT_SIZE];
    char key[KC_REDP2P_ENDPOINT_SIZE];
    const char *body = request ? request->body : NULL;
    size_t body_size = request ? request->body_size : 0U;
    const void *value = NULL;
    size_t value_size = 0U;
    uint64_t expiry;
    const char *operation = NULL;
    int rc;

    if (!context || !context->index || !request) return;
    index = context->index;
    if (request->method && request->path) {
        if (strcmp(request->method, "POST") == 0 &&
            strcmp(request->path, "/publish") == 0)
            operation = "publish";
        else if (strcmp(request->method, "GET") == 0 &&
            strcmp(request->path, "/lookup") == 0)
            operation = "lookup";
        else if (strcmp(request->method, "POST") == 0 &&
            strcmp(request->path, "/signal") == 0)
            operation = "signal.post";
        else if (strcmp(request->method, "GET") == 0 &&
            strcmp(request->path, "/signal") == 0)
            operation = "signal.get";
    }
    if (!operation) {
        send_response(context, 404, "Not Found", NULL, 0U);
        return;
    }
    if (pow_admit(index, request, operation) != KC_REDP2P_OK) {
        send_response(context, 403, "Forbidden", NULL, 0U);
        return;
    }
    if (request->method && strcmp(request->method, "POST") == 0 &&
        request->path && strcmp(request->path, "/publish") == 0) {
        unsigned char stored[KC_REDP2P_ENDPOINT_SIZE + 10U];
        char uid[KC_REDP2P_UID_SIZE + 1U];

        if (!body_size || body_size >= KC_REDP2P_ENDPOINT_SIZE ||
            !index_seat_available(index) ||
            kc_redp2p_uid_generate(uid, sizeof(uid)) != KC_REDP2P_OK) {
            send_response(context, 503, "Service Unavailable", NULL, 0U);
            return;
        }
        kc_redp2p_put64(stored, kc_redp2p_now_ms() + index->ttl_ms);
        kc_redp2p_put16(stored + 8, (uint16_t)body_size);
        memcpy(stored + 10, body, body_size);
        kc_redp2p_mutex_lock(&index->mutex);
        rc = kc_kv_set(index->kv, uid, stored, 10U + body_size);
        kc_redp2p_mutex_unlock(&index->mutex);
        if (rc != KC_KV_OK) {
            send_response(context, 500, "Internal Server Error", NULL, 0U);
            return;
        }
        send_response(context, 200, "OK", uid, strlen(uid));
        return;
    }

    rc = query_value(request->query, "id", id, sizeof(id));
    if (rc != KC_REDP2P_OK) {
        send_response(context, 400, "Bad Request", NULL, 0U);
        return;
    }

    if (request->method && strcmp(request->method, "GET") == 0 &&
        request->path && strcmp(request->path, "/lookup") == 0) {
        kc_redp2p_mutex_lock(&index->mutex);
        rc = kc_kv_get(index->kv, id, &value, &value_size);
        if (rc == KC_KV_OK && value_size >= 10U) {
            expiry = kc_redp2p_get64(value);
            if (expiry <= kc_redp2p_now_ms()) {
                kc_kv_del(index->kv, id);
                rc = KC_KV_NOT_FOUND;
            }
        }
        kc_redp2p_mutex_unlock(&index->mutex);
        if (rc != KC_KV_OK || value_size < 10U) {
            send_response(context, 404, "Not Found", NULL, 0U);
            return;
        }
        send_response(context, 200, "OK",
            (const unsigned char *)value + 10, value_size - 10U);
        return;
    }

    if (request->method && strcmp(request->method, "POST") == 0 &&
        request->path && strcmp(request->path, "/signal") == 0) {
        unsigned char record[4];
        unsigned char *next;
        const void *old = NULL;
        size_t old_size = 0U;

        if (!body_size || body_size > KC_REDP2P_MESSAGE_SIZE) {
            send_response(context, 400, "Bad Request", NULL, 0U);
            return;
        }
        snprintf(key, sizeof(key), "sig:%s", id);
        kc_redp2p_put32(record, (uint32_t)body_size);
        kc_redp2p_mutex_lock(&index->mutex);
        kc_kv_get(index->kv, key, &old, &old_size);
        next = malloc(old_size + 4U + body_size);
        if (next) {
            size_t offset = 0U;
            if (old_size) memcpy(next, old, old_size);
            offset = old_size;
            memcpy(next + offset, record, 4U);
            memcpy(next + offset + 4U, body, body_size);
            rc = kc_kv_set(index->kv, key, next,
                old_size + 4U + body_size);
            free(next);
        } else {
            rc = KC_KV_ENOMEM;
        }
        kc_redp2p_mutex_unlock(&index->mutex);
        send_response(context, rc == KC_KV_OK ? 200 : 500,
            rc == KC_KV_OK ? "OK" : "Internal Server Error", NULL, 0U);
        return;
    }

    if (request->method && strcmp(request->method, "GET") == 0 &&
        request->path && strcmp(request->path, "/signal") == 0) {
        const unsigned char *cursor;
        size_t offset = 0U;
        unsigned char *copy = NULL;

        snprintf(key, sizeof(key), "sig:%s", id);
        kc_redp2p_mutex_lock(&index->mutex);
        kc_kv_get(index->kv, key, &value, &value_size);
        if (value_size) {
            copy = malloc(value_size);
            if (copy) memcpy(copy, value, value_size);
            kc_kv_del(index->kv, key);
        }
        kc_redp2p_mutex_unlock(&index->mutex);
        if (!copy && value_size) {
            send_response(context, 500, "Internal Server Error", NULL, 0U);
            return;
        }
        cursor = copy;
        while (cursor && offset + 4U <= value_size) {
            uint32_t length = kc_redp2p_get32(cursor);
            if (length == 0U || length > value_size - offset - 4U) {
                free(copy);
                send_response(context, 500, "Internal Server Error",
                    NULL, 0U);
                return;
            }
            offset += 4U + length;
            cursor += 4U + length;
        }
        send_response(context, 200, "OK", copy, value_size);
        free(copy);
        return;
    }

    send_response(context, 404, "Not Found", NULL, 0U);
}

/**
 * Handles index_receive.
 * @return None.
 */
static void index_receive(kc_netl_peer_t *peer,
    const void *data, size_t size, void *userdata)
{
    kc_redp2p_index_t *index = userdata;
    index_peer_t *item;
    char key[KC_REDP2P_ENDPOINT_SIZE];
    int pending = 0;
    int rc;

    if (!index || !peer || !size) return;
    snprintf(key, sizeof(key), "%s:%u",
        kc_netl_peer_host(peer), kc_netl_peer_port(peer));
    kc_redp2p_mutex_lock(&index->mutex);
    for (item = index->peers; item; item = item->next) {
        if (strcmp(item->key, key) == 0) {
            pending = 1;
            break;
        }
    }
    if (!pending) {
        index_http_t *context = malloc(sizeof(*context));
        item = malloc(sizeof(*item));
        if (context && item) {
            memset(item, 0, sizeof(*item));
            snprintf(item->key, sizeof(item->key), "%s", key);
            context->index = index;
            context->peer = item;
            context->net_peer = NULL;
            item->context = context;
            rc = kc_http_parser_open(&item->parser,
                request_handler, NULL, index_error_handler, context);
            if (rc == KC_HTTP_OK) {
                kc_tls_options_t tls_options;
                memset(&tls_options, 0, sizeof(tls_options));
                tls_options.role = KC_TLS_SERVER;
                tls_options.certificate = index->certificate;
                tls_options.certificate_size = index->certificate_size;
                tls_options.private_key = index->private_key;
                tls_options.private_key_size = index->private_key_size;
                rc = kc_tls_open(&context->tls, &tls_options,
                    index_tls_plaintext, index_tls_ciphertext, context);
            }
            if (rc == KC_HTTP_OK) {
                item->next = index->peers;
                index->peers = item;
            } else {
                kc_http_parser_close(item->parser);
                free(context);
                free(item);
                item = NULL;
            }
        } else {
            free(context);
            free(item);
            item = NULL;
        }
    }
    kc_redp2p_mutex_unlock(&index->mutex);
    if (!item || !item->parser || !item->context) return;
    item->context->net_peer = peer;
    if (item->context->tls)
        kc_tls_receive(item->context->tls, data, size);
    else
        kc_http_parser_write(item->parser, data, size);
    item->context->net_peer = NULL;
}

/**
 * Handles index_disconnect.
 * @return None.
 */
static void index_disconnect(kc_netl_peer_t *peer, void *userdata)
{
    kc_redp2p_index_t *index = userdata;
    index_peer_t **link;
    char key[KC_REDP2P_ENDPOINT_SIZE];

    if (!index || !peer) return;
    snprintf(key, sizeof(key), "%s:%u",
        kc_netl_peer_host(peer), kc_netl_peer_port(peer));
    kc_redp2p_mutex_lock(&index->mutex);
    link = &index->peers;
    while (*link) {
        if (strcmp((*link)->key, key) == 0) {
            index_peer_t *remove = *link;
            *link = remove->next;
            kc_tls_close(remove->context->tls);
            kc_http_parser_close(remove->parser);
            free(remove->context);
            free(remove);
            break;
        }
        link = &(*link)->next;
    }
    kc_redp2p_mutex_unlock(&index->mutex);
}

/**
 * Handles kc_redp2p_index_open.
 * @return Function result.
 */
int kc_redp2p_index_open(kc_redp2p_index_t **out,
    const kc_redp2p_index_options_t *options)
{
    kc_redp2p_index_t *index;
    kc_netl_options_t net_options;
    int pending = 16;
    int rc;

    if (!out || !options || !options->port || !options->certificate ||
        !options->certificate_size || !options->private_key ||
        !options->private_key_size) return KC_REDP2P_EINVAL;
    *out = NULL;
    index = calloc(1, sizeof(*index));
    if (!index) return KC_REDP2P_ENOMEM;
    if (kc_redp2p_mutex_init(&index->mutex) != KC_REDP2P_OK) {
        free(index);
        return KC_REDP2P_EIO;
    }
    index->certificate = copy_bytes(options->certificate,
        options->certificate_size);
    index->private_key = copy_bytes(options->private_key,
        options->private_key_size);
    if (!index->certificate || !index->private_key) {
        free(index->certificate);
        free(index->private_key);
        kc_redp2p_mutex_destroy(&index->mutex);
        free(index);
        return KC_REDP2P_ENOMEM;
    }
    index->certificate_size = options->certificate_size;
    index->private_key_size = options->private_key_size;
    if (kc_kv_open(&index->kv, NULL) != KC_KV_OK) {
        free(index->certificate);
        free(index->private_key);
        kc_redp2p_mutex_destroy(&index->mutex);
        free(index);
        return KC_REDP2P_ENOMEM;
    }
    if (kc_kv_open(&index->claims, NULL) != KC_KV_OK) {
        kc_kv_close(index->kv);
        free(index->certificate);
        free(index->private_key);
        kc_redp2p_mutex_destroy(&index->mutex);
        free(index);
        return KC_REDP2P_ENOMEM;
    }
    memset(&net_options, 0, sizeof(net_options));
    net_options.host = options->host ? options->host : "0.0.0.0";
    net_options.port = options->port;
    net_options.protocol = KC_NETL_TCP;
    net_options.max_pending_connections = &pending;
    rc = kc_netl_open(&index->net, &net_options, index_receive,
        index_disconnect, NULL, index);
    if (rc != KC_NETL_OK) {
        kc_kv_close(index->claims);
        kc_kv_close(index->kv);
        free(index->certificate);
        free(index->private_key);
        kc_redp2p_mutex_destroy(&index->mutex);
        free(index);
        return KC_REDP2P_EIO;
    }
    snprintf(index->endpoint.host, sizeof(index->endpoint.host), "%s",
        net_options.host);
    index->endpoint.port = options->port;
    index->ttl_ms = options->ttl_ms ? options->ttl_ms : 60000U;
    index->seats = options->seats ? options->seats : RP_DEFAULT_SEATS;
    index->pow = options->pow ? options->pow : RP_DEFAULT_POW;
    if (options->authority && options->authority[0])
        snprintf(index->authority, sizeof(index->authority), "%s",
            options->authority);
    else
        snprintf(index->authority, sizeof(index->authority), "%s:%u",
            net_options.host, (unsigned)options->port);
    *out = index;
    return KC_REDP2P_OK;
}

/**
 * Handles kc_redp2p_index_endpoint.
 * @return Function result.
 */
const kc_redp2p_endpoint_t *kc_redp2p_index_endpoint(
    const kc_redp2p_index_t *index)
{
    return index ? &index->endpoint : NULL;
}

/**
 * Handles kc_redp2p_index_close.
 * @return None.
 */
void kc_redp2p_index_close(kc_redp2p_index_t *index)
{
    index_peer_t *item;
    index_peer_t *next;

    if (!index) return;
    kc_netl_close(index->net);
    kc_redp2p_mutex_lock(&index->mutex);
    item = index->peers;
    while (item) {
        next = item->next;
        kc_tls_close(item->context->tls);
        kc_http_parser_close(item->parser);
        free(item->context);
        free(item);
        item = next;
    }
    index->peers = NULL;
    kc_redp2p_mutex_unlock(&index->mutex);
    kc_kv_close(index->claims);
    kc_kv_close(index->kv);
    kc_redp2p_mutex_destroy(&index->mutex);
    free(index->certificate);
    free(index->private_key);
    free(index);
}

/**
 * Handles kc_redp2p_client_open.
 * @return Function result.
 */
int kc_redp2p_client_open(kc_redp2p_client_t **out,
    const kc_redp2p_client_options_t *options)
{
    kc_redp2p_client_t *client;

    if (!out || !options || !options->host || !options->port)
        return KC_REDP2P_EINVAL;
    *out = NULL;
    client = calloc(1, sizeof(*client));
    if (!client) return KC_REDP2P_ENOMEM;
    snprintf(client->host, sizeof(client->host), "%s", options->host);
    client->port = options->port;
    client->timeout_ms = options->timeout_ms ? options->timeout_ms : 5000U;
    client->pow = options->pow ? options->pow : RP_DEFAULT_POW;
    if (options->authority && options->authority[0])
        snprintf(client->authority, sizeof(client->authority), "%s",
            options->authority);
    else
        snprintf(client->authority, sizeof(client->authority), "%s:%u",
            options->host, (unsigned)options->port);
    if (options->ca && options->ca_size) {
        client->ca = copy_bytes(options->ca, options->ca_size);
        if (!client->ca) {
            free(client);
            return KC_REDP2P_ENOMEM;
        }
        client->ca_size = options->ca_size;
    }
    *out = client;
    return KC_REDP2P_OK;
}

/**
 * Handles kc_redp2p_client_close.
 * @return None.
 */
void kc_redp2p_client_close(kc_redp2p_client_t *client)
{
    if (!client) return;
    free(client->ca);
    free(client);
}

/**
 * Handles client_request.
 * @return Function result.
 */
static int client_request(kc_redp2p_client_t *client,
    const char *operation, const char *method, const char *target,
    const void *body, size_t body_size,
    int *out_status, char **out_body, size_t *out_size)
{
    kc_netl_options_t net_options;
    kc_tls_options_t tls_options;
    kc_netl_t *net = NULL;
    kc_tls_t *tls = NULL;
    kc_http_parser_t *parser = NULL;
    kc_http_request_build_t build;
    kc_http_field_t fields[6];
    kc_redp2p_pow_ticket_t ticket;
    client_result_t result;
    client_net_t net_context;
    unsigned char *payload = NULL;
    size_t payload_size = 0U;
    char length[32];
    char window[32];
    char nonce[sizeof(ticket.nonce) * 2U + 1U];
    char challenge[sizeof(ticket.challenge) * 2U + 1U];
    char solution[sizeof(ticket.solution) * 2U + 1U];
    void *wire = NULL;
    size_t wire_size = 0U;
    uint64_t deadline;
    int rc;

    if (!client || !operation || !method || !target ||
        !out_status || !out_body || !out_size) return KC_REDP2P_EINVAL;
    *out_status = 0;
    *out_body = NULL;
    *out_size = 0U;
    rc = pow_payload(method, target, body, body_size,
        &payload, &payload_size);
    if (rc != KC_REDP2P_OK) return rc;
    rc = kc_redp2p_pow_issue(client->authority, operation, payload,
        payload_size, kc_redp2p_now_ms() / 1000U, client->pow, &ticket);
    free(payload);
    if (rc != KC_REDP2P_POW_OK) return KC_REDP2P_EAUTH;
    snprintf(window, sizeof(window), "%llu",
        (unsigned long long)ticket.window);
    kc_redp2p_hex_encode(ticket.nonce, sizeof(ticket.nonce),
        nonce, sizeof(nonce));
    kc_redp2p_hex_encode(ticket.challenge, sizeof(ticket.challenge),
        challenge, sizeof(challenge));
    kc_redp2p_hex_encode(ticket.solution, sizeof(ticket.solution),
        solution, sizeof(solution));
    snprintf(length, sizeof(length), "%u", (unsigned)body_size);
    fields[0].name = rp_pow_authority_header;
    fields[0].value = client->authority;
    fields[1].name = rp_pow_window_header;
    fields[1].value = window;
    fields[2].name = rp_pow_nonce_header;
    fields[2].value = nonce;
    fields[3].name = rp_pow_challenge_header;
    fields[3].value = challenge;
    fields[4].name = rp_pow_solution_header;
    fields[4].value = solution;
    fields[5].name = "Content-Length";
    fields[5].value = length;

    memset(&result, 0, sizeof(result));
    if (kc_redp2p_mutex_init(&result.mutex) != KC_REDP2P_OK)
        return KC_REDP2P_EIO;

    rc = kc_http_parser_open(&parser, NULL, response_handler,
        error_handler, &result);
    if (rc != KC_HTTP_OK) {
        kc_redp2p_mutex_destroy(&result.mutex);
        return KC_REDP2P_EFORMAT;
    }
    memset(&net_context, 0, sizeof(net_context));
    net_context.parser = parser;
    net_context.result = &result;
    memset(&net_options, 0, sizeof(net_options));
    net_options.host = client->host;
    net_options.port = client->port;
    net_options.protocol = KC_NETL_TCP;
    rc = kc_netl_open(&net, &net_options, client_receive,
        client_disconnect, NULL, &net_context);
    if (rc != KC_NETL_OK) {
        kc_http_parser_close(parser);
        kc_redp2p_mutex_destroy(&result.mutex);
        return KC_REDP2P_EIO;
    }
    net_context.net = net;
    memset(&tls_options, 0, sizeof(tls_options));
    tls_options.role = KC_TLS_CLIENT;
    tls_options.host = client->host;
    tls_options.ca = client->ca;
    tls_options.ca_size = client->ca_size;
    rc = kc_tls_open(&tls, &tls_options, client_tls_plaintext,
        client_tls_ciphertext, &net_context);
    if (rc != KC_TLS_OK) {
        kc_netl_close(net);
        kc_http_parser_close(parser);
        kc_redp2p_mutex_destroy(&result.mutex);
        return KC_REDP2P_EAUTH;
    }
    net_context.tls = tls;
    memset(&build, 0, sizeof(build));
    build.method = method;
    build.target = target;
    build.headers = fields;
    build.header_count = sizeof(fields) / sizeof(fields[0]);
    build.body = body;
    build.body_size = body_size;
    rc = kc_http_request(&build, &wire, &wire_size);
    if (rc == KC_HTTP_OK)
        rc = kc_tls_send(tls, wire, wire_size);
    kc_http_free(wire);

    deadline = kc_redp2p_now_ms() + client->timeout_ms;
    for (;;) {
        int done;
        kc_redp2p_mutex_lock(&result.mutex);
        done = result.done;
        kc_redp2p_mutex_unlock(&result.mutex);
        if (done || kc_redp2p_now_ms() >= deadline) break;
        kc_redp2p_sleep_ms(2U);
    }

    kc_tls_close(tls);
    kc_netl_close(net);
    kc_http_parser_close(parser);
    kc_redp2p_mutex_lock(&result.mutex);
    *out_status = result.status;
    if (result.body_size && result.body) {
        *out_body = malloc(result.body_size + 1U);
        if (*out_body) {
            memcpy(*out_body, result.body, result.body_size);
            (*out_body)[result.body_size] = '\0';
            *out_size = result.body_size;
        }
    }
    kc_redp2p_mutex_unlock(&result.mutex);
    free(result.body);
    kc_redp2p_mutex_destroy(&result.mutex);

    if (rc != KC_NETL_OK) return KC_REDP2P_EIO;
    if (*out_status == 404) return KC_REDP2P_NOT_FOUND;
    if (*out_status == 403) return KC_REDP2P_EAUTH;
    if (*out_status == 503) return KC_REDP2P_EFULL;
    if (*out_status < 200 || *out_status >= 300) return KC_REDP2P_EPEER;
    return KC_REDP2P_OK;
}

/**
 * Handles kc_redp2p_client_publish.
 * @return Function result.
 */
int kc_redp2p_client_publish(kc_redp2p_client_t *client,
    const char *endpoint, char *out, size_t size)
{
    char *response = NULL;
    size_t response_size = 0U;
    int status = 0;
    int rc;

    if (!client || !endpoint || !out || size == 0U)
        return KC_REDP2P_EINVAL;
    rc = client_request(client, "publish", "POST", "/publish",
        endpoint, strlen(endpoint), &status, &response, &response_size);
    if (rc != KC_REDP2P_OK || response_size == 0U ||
        response_size >= KC_REDP2P_UID_SIZE + 1U ||
        response_size >= size) {
        free(response);
        return rc == KC_REDP2P_OK ? KC_REDP2P_EFORMAT : rc;
    }
    memcpy(out, response, response_size);
    out[response_size] = '\0';
    free(response);
    return KC_REDP2P_OK;
}

/**
 * Handles client_query.
 * @return Function result.
 */
static int client_query(kc_redp2p_client_t *client,
    const char *path, const char *id,
    const void *body, size_t body_size,
    char **out_response, size_t *out_size)
{
    char target[KC_REDP2P_ENDPOINT_SIZE * 3U];
    size_t index = 0U;
    size_t cursor;
    static const char hex[] = "0123456789ABCDEF";
    const char *operation = strcmp(path, "/lookup") == 0 ? "lookup" :
        body ? "signal.post" : "signal.get";
    int status = 0;
    int rc;

    if (snprintf(target, sizeof(target), "%s?id=", path) >=
        (int)sizeof(target)) return KC_REDP2P_EINVAL;
    index = strlen(target);
    for (cursor = 0U; id[cursor] && index + 3U < sizeof(target); cursor++) {
        unsigned char value = (unsigned char)id[cursor];
        target[index++] = '%';
        target[index++] = hex[(value >> 4) & 0x0FU];
        target[index++] = hex[value & 0x0FU];
    }
    target[index] = '\0';
    rc = client_request(client, operation, body ? "POST" : "GET", target,
        body, body_size, &status, out_response, out_size);
    return rc;
}

/**
 * Handles kc_redp2p_client_lookup.
 * @return Function result.
 */
int kc_redp2p_client_lookup(kc_redp2p_client_t *client,
    const char *id, char *out, size_t size)
{
    char *response = NULL;
    size_t response_size = 0U;
    int rc;

    if (!client || !id || !out || size == 0U) return KC_REDP2P_EINVAL;
    rc = client_query(client, "/lookup", id, NULL, 0U,
        &response, &response_size);
    if (rc != KC_REDP2P_OK) {
        free(response);
        return rc;
    }
    if (response_size == 0U || response_size >= size) {
        free(response);
        return KC_REDP2P_EFORMAT;
    }
    memcpy(out, response, response_size);
    out[response_size] = '\0';
    free(response);
    return KC_REDP2P_OK;
}

/**
 * Handles kc_redp2p_client_signal.
 * @return Function result.
 */
int kc_redp2p_client_signal(kc_redp2p_client_t *client,
    const char *id, const void *data, size_t size)
{
    char *response = NULL;
    size_t response_size = 0U;
    int rc;

    if (!client || !id || !data || !size) return KC_REDP2P_EINVAL;
    rc = client_query(client, "/signal", id, data, size,
        &response, &response_size);
    free(response);
    return rc;
}

/**
 * Handles kc_redp2p_client_signals.
 * @return Function result.
 */
int kc_redp2p_client_signals(kc_redp2p_client_t *client,
    const char *id, kc_redp2p_signal_fn fn, void *userdata)
{
    char *response = NULL;
    size_t response_size = 0U;
    size_t offset = 0U;
    int rc;

    if (!client || !id || !fn) return KC_REDP2P_EINVAL;
    rc = client_query(client, "/signal", id, NULL, 0U,
        &response, &response_size);
    if (rc != KC_REDP2P_OK) {
        free(response);
        return rc;
    }
    while (offset + 4U <= response_size) {
        uint32_t length = kc_redp2p_get32(
            (const unsigned char *)response + offset);
        if (length == 0U || length > response_size - offset - 4U) {
            free(response);
            return KC_REDP2P_EFORMAT;
        }
        rc = fn(response + offset + 4U, length, userdata);
        if (rc != KC_REDP2P_OK) {
            free(response);
            return rc;
        }
        offset += 4U + length;
    }
    free(response);
    return KC_REDP2P_OK;
}
