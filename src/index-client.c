/**
 * index-client.c - Private HTTPS index client.
 * Summary: Compose verified TLS, HTTP and Pact index control operations.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "index-client.h"
#include "store.h"
#include "libnetl.h"
#include "libhttp.h"
#include "libtls.h"
#include "libpow.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <bcrypt.h>
#else
#include <pthread.h>
#include <time.h>
#endif

#define HTTP_LIMIT (2u * REDP2P_MESSAGE_MAX + 8192u)
#define CIPHER_LIMIT (4u * HTTP_LIMIT)

typedef struct {
    const redp2p_index_target *target;
    kc_netl_peer_t *peer;
    kc_tls_t *tls;
    kc_http_parser_t *http;
    const void *request;
    size_t request_size;
    size_t received;
    size_t encrypted;
    redp2p_index_reply *reply;
    uint8_t operation;
    uint32_t correlation;
    atomic_int done;
    int status;
} index_exchange;

/**
 * Check a bounded ASCII identifier.
 * @return Nonzero for a valid identifier.
 */
static int identifier(const char *s, size_t minimum) {
    if (!s) return 0;
    size_t n = strlen(s);
    if (n < minimum || n > KC_REDP2P_ID_MAX) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') &&
            !(c >= 'a' && c <= 'z')) return 0;
    }
    return 1;
}

/**
 * Read a nonzero decimal TCP port.
 * @return Nonzero on success.
 */
static int port_number(const char *s, uint16_t *out) {
    unsigned n = 0;
    if (!*s) return 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') return 0;
        n = n * 10u + (unsigned)(*s - '0');
        if (n > 65535u) return 0;
    }
    if (!n) return 0;
    *out = (uint16_t)n;
    return 1;
}

/**
 * Validate an authority host without accepting URL paths or userinfo.
 * @return Nonzero for a syntactically usable host.
 */
static int host_valid(const char *host, size_t n, int ipv6) {
    if (!n || n > 255) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)host[i];
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') || c == '.' || c == '-' ||
            (ipv6 && c == ':')) continue;
        return 0;
    }
    return 1;
}

/**
 * Normalize an HTTPS authority for automatic identity verification.
 * @return Public status.
 */
int redp2p_index_target_init(redp2p_index_target *out, const char *address,
    unsigned timeout) {
    if (!out) return KC_REDP2P_EINVAL;
    memset(out, 0, sizeof(*out));
    if (!address) return KC_REDP2P_EINVAL;
    if (!strncmp(address, "https://", 8)) address += 8;
    if (!*address || strlen(address) >= sizeof(out->authority))
        return KC_REDP2P_EINVAL;
    const char *host = address, *end, *port = NULL;
    int ipv6 = *host == '[';
    if (ipv6) {
        ++host;
        end = strchr(host, ']');
        if (!end || (end[1] && end[1] != ':')) return KC_REDP2P_EINVAL;
        if (end[1]) port = end + 2;
    } else {
        end = strchr(host, ':');
        if (end) port = end + 1;
        else end = host + strlen(host);
    }
    size_t n = (size_t)(end - host);
    if (!host_valid(host, n, ipv6)) return KC_REDP2P_EINVAL;
    out->port = 443;
    if (port && !port_number(port, &out->port)) return KC_REDP2P_EINVAL;
    memcpy(out->host, host, n);
    strcpy(out->authority, address);
    for (char *p = out->host; *p; ++p)
        if (*p >= 'A' && *p <= 'Z') *p += 'a' - 'A';
    for (char *p = out->authority; *p; ++p)
        if (*p >= 'A' && *p <= 'Z') *p += 'a' - 'A';
    out->timeout = timeout ? timeout : 15000;
    return KC_REDP2P_OK;
}

/**
 * Map a transport status to the REDP2P contract.
 * @return Public status.
 */
static int net_status(int status) {
    if (status == KC_NETL_ENOMEM) return KC_REDP2P_ENOMEM;
    if (status == KC_NETL_ETIMEDOUT) return KC_REDP2P_ETIMEOUT;
    return KC_REDP2P_ENET;
}

/**
 * Map a TLS failure without permitting a downgrade.
 * @return Public status.
 */
static int tls_status(int status) {
    if (status == KC_TLS_EVERIFY) return KC_REDP2P_EVERIFY;
    if (status == KC_TLS_ENOMEM) return KC_REDP2P_ENOMEM;
    return KC_REDP2P_ENET;
}

/**
 * Publish the first terminal exchange result from the transport worker.
 * @return void.
 */
static void finish(index_exchange *x, int status) {
    if (atomic_load(&x->done)) return;
    x->status = status;
    atomic_store(&x->done, 1);
}

/**
 * Accept only one correlated bounded binary HTTP response.
 * @return void.
 */
static void response(const kc_http_response_t *r, void *context) {
    index_exchange *x = context;
    redp2p_message msg;
    if (atomic_load(&x->done)) return;
    if (r->status != 200 || r->body_size > REDP2P_MESSAGE_MAX ||
        redp2p_protocol_decode(&msg, r->body, r->body_size) ||
        msg.flags || !msg.status || msg.operation != x->operation ||
        msg.sequence != x->correlation) {
        finish(x, KC_REDP2P_EPROTO);
        return;
    }
    x->reply->status = msg.status;
    x->reply->size = msg.payload_size;
    if (msg.payload_size) memcpy(x->reply->body, msg.payload, msg.payload_size);
    finish(x, KC_REDP2P_OK);
}

/**
 * Feed authenticated plaintext under a fixed aggregate input budget.
 * @return void.
 */
static void plaintext(const void *data, size_t size, void *context) {
    index_exchange *x = context;
    if (atomic_load(&x->done)) return;
    if (size > HTTP_LIMIT - x->received) {
        finish(x, KC_REDP2P_ETOOBIG);
        return;
    }
    x->received += size;
    if (kc_http_parser_write(x->http, data, size))
        finish(x, KC_REDP2P_EPROTO);
}

/**
 * Queue TLS wire bytes on the currently admitted TCP peer.
 * @return void.
 */
static void ciphertext(const void *data, size_t size, void *context) {
    index_exchange *x = context;
    if (!x->peer || atomic_load(&x->done)) return;
    int rc = kc_netl_peer_send(x->peer, data, size);
    if (rc) finish(x, net_status(rc));
}

/**
 * Start TLS only after the outbound TCP peer is admitted.
 * @return void.
 */
static void connected(kc_netl_peer_t *peer, void *context) {
    index_exchange *x = context;
    kc_tls_options_t tls = {0};
    x->peer = peer;
    if (kc_netl_peer_set_deadline(peer, x->target->timeout)) {
        finish(x, KC_REDP2P_ENET);
        return;
    }
    tls.role = KC_TLS_CLIENT;
    tls.host = x->target->host;
    int rc = kc_tls_open(&x->tls, &tls, plaintext, ciphertext, x);
    if (!rc && !atomic_load(&x->done))
        rc = kc_tls_send(x->tls, x->request, x->request_size);
    if (rc) finish(x, tls_status(rc));
}

/**
 * Deliver bounded encrypted TCP input to the TLS session.
 * @return void.
 */
static void receive(kc_netl_peer_t *peer, const void *data, size_t size,
    void *context) {
    index_exchange *x = context;
    (void)peer;
    if (atomic_load(&x->done)) return;
    if (size > CIPHER_LIMIT - x->encrypted || !x->tls) {
        finish(x, KC_REDP2P_EPROTO);
        return;
    }
    x->encrypted += size;
    int rc = kc_tls_receive(x->tls, data, size);
    if (rc) finish(x, tls_status(rc));
}

/**
 * End an incomplete exchange when its peer disappears.
 * @return void.
 */
static void disconnected(kc_netl_peer_t *peer, int reason, void *context) {
    index_exchange *x = context;
    (void)peer;
    x->peer = NULL;
    finish(x, reason == KC_NETL_REASON_IDLE_TIMEOUT ||
        reason == KC_NETL_REASON_DEADLINE ? KC_REDP2P_ETIMEOUT : KC_REDP2P_ENET);
}

/**
 * Translate a terminal interface failure.
 * @return void.
 */
static void network_error(int status, void *context) {
    finish(context, net_status(status));
}

/**
 * Yield to the socket worker while waiting for a terminal exchange.
 * @return void.
 */
static void pause_worker(void) {
#ifdef _WIN32
    Sleep(5);
#else
    struct timespec delay = {0, 5000000};
    nanosleep(&delay, NULL);
#endif
}

typedef struct {
    int (*run)(void *context);
    void *context;
    atomic_int done;
    int status;
} index_job;

/**
 * Execute one borrowed job without touching its owner's runtime state.
 * @return Platform thread result.
 */
#ifdef _WIN32
static DWORD WINAPI job_worker(void *context) {
#else
/**
 * Execute one borrowed job without touching its owner's runtime state.
 * @return Platform thread result.
 */
static void *job_worker(void *context) {
#endif
    index_job *job = context;
    job->status = job->run(job->context);
    atomic_store(&job->done, 1);
    return 0;
}

/**
 * Run one blocking operation while its caller services established channels.
 * Join before exposing the completion or releasing any borrowed arguments.
 * @return Operation status.
 */
int redp2p_index_job(const redp2p_index_target *target,
    int (*run)(void *context), void *context) {
    if (!target || !target->progress) return run(context);
    index_job job = {.run = run, .context = context};
    atomic_init(&job.done, 0);
#ifdef _WIN32
    HANDLE thread = CreateThread(NULL, 0, job_worker, &job, 0, NULL);
    if (!thread) return KC_REDP2P_ENOMEM;
#else
    pthread_t thread;
    if (pthread_create(&thread, NULL, job_worker, &job))
        return KC_REDP2P_ENOMEM;
#endif
    while (!atomic_load(&job.done)) {
        target->progress(target->progress_context);
        pause_worker();
    }
#ifdef _WIN32
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
#else
    pthread_join(thread, NULL);
#endif
    return job.status;
}

typedef struct {
    const void *challenge;
    size_t size;
    void **proof;
    size_t *proof_size;
} proof_job;

/**
 * Solve a validated challenge without accessing the owner or grant.
 * @return Public status.
 */
static int solve_job(void *context) {
    proof_job *job = context;
    return kc_pow_solve(job->challenge, job->size, job->proof,
        job->proof_size) ? KC_REDP2P_EAUTH : KC_REDP2P_OK;
}

/**
 * Solve a proof while keeping the established-channel owner responsive.
 * @return Public status.
 */
static int solve(const redp2p_index_target *target, const void *challenge,
    size_t size, void **proof, size_t *proof_size) {
    proof_job job = {challenge, size, proof, proof_size};
    return redp2p_index_job(target, solve_job, &job);
}

/**
 * Exchange a serialized request on one explicit outbound TCP interface.
 * @return Transport or protocol status.
 */
static int exchange(void *context) {
    index_exchange *x = context;
    kc_netl_t *net = NULL;
    kc_netl_options_t options = {0};
    atomic_init(&x->done, 0);
    if (kc_http_parser_open(&x->http, NULL, response, NULL, x))
        return KC_REDP2P_ENOMEM;
    options.host = x->target->host;
    options.port = x->target->port;
    options.protocol = KC_NETL_TCP;
    options.tcp_mode = KC_NETL_TCP_CONNECT;
    options.max_active_connections = 1;
    options.connect_timeout_ms = x->target->timeout;
    options.idle_timeout_ms = x->target->timeout;
    options.max_queued_bytes = CIPHER_LIMIT;
    options.max_total_queued_bytes = CIPHER_LIMIT;
    options.connect = connected;
    options.disconnect_ex = disconnected;
    int rc = kc_netl_open(&net, &options, receive, NULL, network_error, x);
    if (!rc) {
        while (!atomic_load(&x->done)) pause_worker();
    }
    kc_netl_close(net);
    x->peer = NULL;
    kc_tls_close(x->tls);
    kc_http_parser_close(x->http);
    return rc ? net_status(rc) : x->status;
}

/**
 * Encode one request and validate its HTTPS response.
 * @return Transport or protocol status.
 */
int redp2p_index_request(const redp2p_index_target *target, uint8_t operation,
    uint8_t flags, uint32_t correlation, const redp2p_field *fields,
    size_t count, redp2p_index_reply *reply) {
    static const char *const routes[] = {NULL, "/v1/challenge", "/v1/register",
        "/v1/lookup", "/v1/list", "/v1/heartbeat", "/v1/punch_req",
        "/v1/punch_poll", "/v1/signaling", "/v1/deregister",
        "/v1/stun_challenge", "/v1/stun_authorize", "/v1/activate"};
    if (!reply) return KC_REDP2P_EINVAL;
    reply->size = 0;
    reply->status = 0;
    if (!target || !target->port || !target->host[0] || !target->timeout ||
        !redp2p_protocol_operation_valid(operation)) return KC_REDP2P_EINVAL;
    uint8_t *wire = malloc(REDP2P_MESSAGE_MAX);
    uint8_t *payload = malloc(REDP2P_PAYLOAD_MAX);
    if (!wire || !payload) {
        free(wire);
        free(payload);
        return KC_REDP2P_ENOMEM;
    }
    redp2p_message msg = {REDP2P_PROTOCOL_VERSION, operation, flags, 0,
        correlation, payload, 0};
    size_t size;
    int rc = redp2p_payload_encode(payload, REDP2P_PAYLOAD_MAX, fields, count,
        &msg.payload_size);
    if (!rc) rc = redp2p_protocol_encode(wire, REDP2P_MESSAGE_MAX, &msg, &size);
    free(payload);
    void *request = NULL;
    size_t request_size = 0;
    if (!rc) {
        kc_http_field_t headers[] = {{"Host", target->authority},
            {"Connection", "close"}, {"Content-Type", "application/octet-stream"}};
        kc_http_request_build_t http = {0};
        http.method = "POST";
        http.target = routes[operation];
        http.headers = headers;
        http.header_count = sizeof(headers) / sizeof(headers[0]);
        http.body = wire;
        http.body_size = size;
        if (kc_http_request(&http, &request, &request_size))
            rc = KC_REDP2P_ENOMEM;
    }
    free(wire);
    if (!rc) {
        index_exchange x = {0};
        x.target = target;
        x.operation = operation;
        x.correlation = correlation;
        x.request = request;
        x.request_size = request_size;
        x.reply = reply;
        rc = redp2p_index_job(target, exchange, &x);
    }
    kc_http_free(request);
    if (rc) {
        reply->status = 0;
        reply->size = 0;
    }
    return rc;
}

/**
 * Construct a borrowed binary field.
 * @return Field descriptor.
 */
static redp2p_field bytes(uint8_t id, const void *data, size_t size) {
    redp2p_field f = {id, REDP2P_FIELD_BYTES, data, size};
    return f;
}

/**
 * Send a request and optionally retry exact fields after a transport loss.
 * @return Transport or protocol status.
 */
static int request_retry(const redp2p_index_target *target, uint8_t operation,
    uint8_t flags, uint32_t sequence, const redp2p_field *f, size_t n,
    int retry, redp2p_index_reply *reply) {
    int rc = redp2p_index_request(target, operation, flags, sequence, f, n, reply);
    if (retry && (rc == KC_REDP2P_ENET || rc == KC_REDP2P_ETIMEOUT))
        rc = redp2p_index_request(target, operation, flags, sequence, f, n, reply);
    return rc;
}

/**
 * Decode a successful or unsuccessful unauthenticated envelope status.
 * @return Public status.
 */
static int reply_status(const redp2p_index_reply *reply) {
    int status;
    if (redp2p_protocol_status_to_public(reply->status, &status))
        return KC_REDP2P_EPROTO;
    return status;
}

/**
 * Request and solve the index's HashWX registration challenge.
 * @return Public status.
 */
static int register_request(const redp2p_index_target *target,
    const redp2p_registration *reg, const char *password,
    redp2p_index_reply *reply) {
    uint8_t op = REDP2P_OP_REGISTER, wire[REDP2P_INTENT_MAX];
    size_t size, count, proof_size = 0;
    void *proof = NULL;
    redp2p_field challenge = {0};
    int rc = redp2p_intent_encode(reg, wire, sizeof(wire), &size);
    if (rc) return rc;
    redp2p_field fields[] = {bytes(1, &op, 1), bytes(2, wire, size)};
    rc = redp2p_index_request(target, REDP2P_OP_CHALLENGE, 0, 1,
        fields, 2, reply);
    if (!rc) rc = reply_status(reply);
    if (rc) return rc;
    if (reply->size) {
        kc_pow_backend_t backend;
        if (redp2p_payload_decode(&challenge, 1, reply->body, reply->size,
            &count) || count != 1 || challenge.id != 1 ||
            challenge.type != REDP2P_FIELD_BYTES ||
            kc_pow_get_backend(challenge.value, challenge.size, &backend) ||
            backend != KC_POW_BACKEND_HASHWX)
            return KC_REDP2P_EAUTH;
        rc = solve(target, challenge.value, challenge.size, &proof,
            &proof_size);
        if (rc) return rc;
    }
    if (!password) password = "";
    redp2p_field intent[] = {bytes(1, wire, size),
        bytes(2, password, strlen(password)),
        bytes(3, challenge.value, challenge.size), bytes(4, proof, proof_size)};
    rc = redp2p_index_request(target, op, 0, 2, intent, 4, reply);
    kc_pow_free(proof);
    return rc ? rc : reply_status(reply);
}

/**
 * Obtain the independent consumer invitation scoped to one publication.
 * @return Public status.
 */
static int punch_request(const redp2p_index_target *target, const char *id,
    const char *connection, redp2p_index_reply *reply) {
    redp2p_field f[] = {bytes(1, id, strlen(id)),
        bytes(2, connection, strlen(connection))};
    int rc = redp2p_index_request(target, REDP2P_OP_PUNCH_REQ, 0, 2, f, 2, reply);
    return rc ? rc : reply_status(reply);
}

/**
 * Obtain fresh control nonce bytes from operating-system entropy.
 * @return Public status.
 */
static int nonce(uint64_t *out) {
#ifdef _WIN32
    if (BCryptGenRandom(NULL, (PUCHAR)out, sizeof(*out),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG)) return KC_REDP2P_ENET;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return KC_REDP2P_ENET;
    size_t n = fread(out, 1, sizeof(*out), f);
    fclose(f);
    if (n != sizeof(*out)) return KC_REDP2P_ENET;
#endif
    return *out ? KC_REDP2P_OK : KC_REDP2P_ENET;
}

/**
 * Confirm one invitation using the exact bound sealed record.
 * @return Public status.
 */
static int confirm(const redp2p_index_target *target, redp2p_index_grant *grant,
    uint8_t op, redp2p_index_reply *reply) {
    redp2p_field fields[3];
    size_t n;
    int publisher = op == REDP2P_OP_REGISTER;
    if (redp2p_payload_decode(fields, 3, reply->body, reply->size, &n) ||
        n != (publisher ? 3u : 2u) ||
        fields[0].id != 1 || fields[1].id != 2 ||
        fields[0].type != REDP2P_FIELD_BYTES ||
        fields[1].type != REDP2P_FIELD_BYTES ||
        fields[0].size != KC_PACT_UID_SIZE ||
        memchr(fields[0].value, 0, fields[0].size) ||
        !fields[1].size || fields[1].size > 1024 ||
        memchr(fields[1].value, 0, fields[1].size)) return KC_REDP2P_EPROTO;
    int vip = publisher && grant->publication[0];
    if (publisher) {
        char id[KC_REDP2P_ID_MAX + 1];
        if (fields[2].id != 3 || fields[2].type != REDP2P_FIELD_BYTES ||
            redp2p_id_normalize(id, (const char *)fields[2].value,
                fields[2].size) ||
            (vip && strcmp(grant->publication, id)) ||
            (!vip && strlen(id) != REDP2P_ASSIGNED_ID_SIZE))
            return KC_REDP2P_EPROTO;
        strcpy(grant->publication, id);
    }
    char code[1025] = {0}, *confirmation = NULL;
    memcpy(grant->local, fields[0].value, KC_PACT_UID_SIZE);
    memcpy(code, fields[1].value, fields[1].size);
    if (kc_pact_join(grant->trust, code, &grant->remote, &confirmation))
        return KC_REDP2P_EAUTH;
    redp2p_control bind = {grant->local, grant->remote, grant->publication,
        grant->connection, 1, 0, 3, op, 0};
    void *sealed = NULL;
    int rc = nonce(&bind.nonce);
    if (!rc && publisher) {
        redp2p_contract contract = {0};
        contract.role = REDP2P_STORE_PUBLISHER;
        contract.kind = REDP2P_CONTRACT_PUBLICATION;
        contract.phase = REDP2P_CONTRACT_PREPARED;
        contract.vip = vip;
        strcpy(contract.uid, grant->remote);
        strcpy(contract.id, grant->publication);
        rc = redp2p_store_authority(target->authority, contract.authority);
        if (!rc) rc = redp2p_store_prepare(grant->trust, &contract);
        if (!rc) grant->persistent = 1;
    }
    if (!rc) rc = redp2p_control_seal(grant->trust, &bind, "bind", 4, &sealed, &n);
    if (!rc) {
        redp2p_field f[] = {bytes(5, grant->local, KC_PACT_UID_SIZE),
            bytes(6, grant->remote, KC_PACT_UID_SIZE),
            bytes(7, confirmation, strlen(confirmation)), bytes(8, sealed, n)};
        rc = request_retry(target, op, 0, 3, f, 4, 1, reply);
        if (!rc) rc = reply_status(reply);
        if (!rc && reply->size) rc = KC_REDP2P_EPROTO;
        if (!rc && publisher) rc = redp2p_store_commit(grant->trust,
            REDP2P_STORE_PUBLISHER, grant->remote);
    }
    kc_pact_free(sealed);
    kc_pact_free(confirmation);
    return rc;
}

/**
 * Locate the persistent local contract of an explicit publisher address.
 * @return Public status.
 */
static int owner_contract(const redp2p_index_target *target, kc_pact_t *trust,
    const char *id, redp2p_contract *out) {
    char authority[REDP2P_STORE_AUTHORITY];
    int rc = redp2p_store_authority(target->authority, authority);
    if (rc) return rc;
    redp2p_contract *items = NULL;
    size_t count = 0;
    rc = redp2p_store_list(trust, REDP2P_STORE_PUBLISHER, &items, &count);
    if (rc) return rc;
    rc = KC_REDP2P_NOT_FOUND;
    for (size_t i = 0; i < count; ++i) {
        redp2p_contract *c = &items[i];
        if (c->kind != REDP2P_CONTRACT_PUBLICATION ||
            strcmp(c->id, id) || strcmp(c->authority, authority)) continue;
        if (rc != KC_REDP2P_NOT_FOUND ||
            (c->phase != REDP2P_CONTRACT_READY &&
                c->phase != REDP2P_CONTRACT_PREPARED) ||
            c->pact_state != KC_PACT_CONFIRMED) {
            rc = KC_REDP2P_ESTORE;
            break;
        }
        *out = *c;
        rc = KC_REDP2P_OK;
    }
    free(items);
    return rc;
}

/**
 * Authenticate persistent ownership in a new lease context.
 * @return Public status.
 */
static int resume_owner(const redp2p_index_target *target,
    redp2p_index_grant *grant, const redp2p_registration *reg,
    const redp2p_contract *owner, redp2p_index_reply *reply) {
    uint8_t wire[REDP2P_INTENT_MAX];
    size_t size, count;
    int rc = redp2p_intent_encode(reg, wire, sizeof(wire), &size);
    if (rc) return rc;
    redp2p_field fields[] = {bytes(9, wire, size),
        bytes(10, owner->local, KC_PACT_UID_SIZE),
        bytes(11, owner->uid, KC_PACT_UID_SIZE), {0}};
    rc = redp2p_index_request(target, REDP2P_OP_REGISTER, 0, 4,
        fields, 3, reply);
    if (!rc) rc = reply_status(reply);
    if (rc) return rc;
    redp2p_field challenge;
    if (redp2p_payload_decode(&challenge, 1, reply->body, reply->size,
        &count) || count != 1 || challenge.id != 1 ||
        challenge.type != REDP2P_FIELD_BYTES ||
        challenge.size != sizeof(grant->session)) return KC_REDP2P_EPROTO;
    memcpy(grant->session, challenge.value, sizeof(grant->session));
    redp2p_control record = {owner->local, owner->uid, owner->id, "",
        1, 0, 5, REDP2P_OP_REGISTER, 0};
    void *sealed = NULL;
    size_t length = 0;
    rc = nonce(&record.nonce);
    if (!rc) rc = redp2p_control_seal_session(grant->trust, &record,
        grant->session, wire, size, &sealed, &length);
    if (!rc) {
        fields[3] = bytes(12, sealed, length);
        rc = request_retry(target, REDP2P_OP_REGISTER, 0, 5,
            fields, 4, 1, reply);
    }
    kc_pact_free(sealed);
    if (!rc) rc = reply_status(reply);
    if (rc) return rc;
    redp2p_field response;
    if (redp2p_payload_decode(&response, 1, reply->body, reply->size,
        &count) || count != 1 || response.id != 1 ||
        response.type != REDP2P_FIELD_BYTES) return KC_REDP2P_EPROTO;
    record.sender = owner->uid;
    record.recipient = owner->local;
    record.status = REDP2P_WIRE_OK;
    void *proof = NULL;
    rc = redp2p_control_read_session(grant->trust, &record, grant->session,
        response.value, response.size, &proof, &length);
    if (!rc && (length != 6 || memcmp(proof, "resume", 6)))
        rc = KC_REDP2P_EAUTH;
    kc_pact_free(proof);
    if (rc) return rc;
    grant->remote = malloc(KC_PACT_UID_SIZE + 1);
    if (!grant->remote) return KC_REDP2P_ENOMEM;
    strcpy(grant->remote, owner->uid);
    strcpy(grant->local, owner->local);
    grant->resumed = grant->persistent = 1;
    return redp2p_store_commit(grant->trust, REDP2P_STORE_PUBLISHER,
        owner->uid);
}

/**
 * Establish one index relationship without activating its remote grant.
 * @return Public status.
 */
static int enroll(const redp2p_index_target *target, kc_pact_t *trust,
    const redp2p_registration *registration, const char *connection,
    const char *password, redp2p_index_grant *grant, int resume_only) {
    if (!target || !trust || !registration || !grant || grant->remote ||
        (registration->id[0] && !identifier(registration->id, 1)) ||
        (connection && *connection &&
        (!registration->id[0] || !identifier(connection, 32))))
        return KC_REDP2P_EINVAL;
    memset(grant, 0, sizeof(*grant));
    grant->trust = trust;
    if (registration->id[0] && redp2p_id_normalize(grant->publication,
        registration->id, strlen(registration->id))) return KC_REDP2P_EINVAL;
    if (connection) strcpy(grant->connection, connection);
    redp2p_index_reply *reply = malloc(sizeof(*reply));
    if (!reply) return KC_REDP2P_ENOMEM;
    int consumer = grant->connection[0] != 0;
    redp2p_registration intent = *registration;
    intent.count = 0;
    memset(intent.candidates, 0, sizeof(intent.candidates));
    redp2p_contract owner;
    int rc = !consumer && grant->publication[0] ?
        owner_contract(target, trust, grant->publication, &owner) :
        KC_REDP2P_NOT_FOUND;
    if (!rc) rc = resume_owner(target, grant, &intent, &owner, reply);
    else if (rc == KC_REDP2P_NOT_FOUND && !resume_only) {
        rc = consumer ? punch_request(target, grant->publication,
            grant->connection, reply) : register_request(target, &intent,
            password, reply);
        if (!rc) rc = confirm(target, grant,
            consumer ? REDP2P_OP_PUNCH_REQ : REDP2P_OP_REGISTER, reply);
    }
    free(reply);
    if (rc) {
        int cleanup = redp2p_index_grant_close(grant);
        if (cleanup) return cleanup;
    }
    return rc;
}

/**
 * Enroll a new identity or resume an explicitly selected contract.
 * @return Public status.
 */
int redp2p_index_enroll(const redp2p_index_target *target, kc_pact_t *trust,
    const redp2p_registration *registration, const char *connection,
    const char *password, redp2p_index_grant *grant) {
    return enroll(target, trust, registration, connection, password,
        grant, 0);
}

/**
 * Resume only a saved publisher contract.
 * @return Public status; absence never initiates registration.
 */
int redp2p_index_resume(const redp2p_index_target *target, kc_pact_t *trust,
    const redp2p_registration *registration, redp2p_index_grant *grant) {
    if (!registration || !registration->id[0]) return KC_REDP2P_EINVAL;
    return enroll(target, trust, registration, "", NULL, grant, 1);
}

/**
 * Authenticate an index response against the exact request context.
 * @return Verified status or authentication failure.
 */
static int command_reply(redp2p_index_grant *grant, redp2p_control *record,
    const redp2p_index_reply *reply, void **body, size_t *length) {
    redp2p_field field;
    size_t count;
    if (redp2p_payload_decode(&field, 1, reply->body, reply->size, &count) ||
        count != 1 || field.id != 1 || field.type != REDP2P_FIELD_BYTES)
        return KC_REDP2P_EAUTH;
    record->sender = grant->remote;
    record->recipient = grant->local;
    record->status = reply->status;
    int rc = redp2p_control_read_session(grant->trust, record,
        grant->resumed ? grant->session : NULL, field.value, field.size,
        body, length);
    return rc ? rc : reply_status(reply);
}

/**
 * Seal one monotonic command and verify the correlated sealed response.
 * @return Public status.
 */
int redp2p_index_command(const redp2p_index_target *target,
    redp2p_index_grant *grant, uint8_t operation, const char *connection,
    const void *data, size_t size, void **body, size_t *length) {
    if (!body || !length) return KC_REDP2P_EINVAL;
    *body = NULL;
    *length = 0;
    if (!target || !grant || !grant->trust || !grant->remote ||
        !connection || (*connection && !identifier(connection, 32)) ||
        grant->sequence == UINT32_MAX || (!data && size) ||
        operation < REDP2P_OP_HEARTBEAT || operation > REDP2P_OP_ACTIVATE)
        return KC_REDP2P_EINVAL;
    uint32_t sequence = ++grant->sequence;
    redp2p_control record = {grant->local, grant->remote, grant->publication,
        connection, sequence, 0, sequence, operation, 0};
    void *sealed = NULL;
    size_t n;
    int rc = nonce(&record.nonce);
    if (!rc) rc = redp2p_control_seal_session(grant->trust, &record,
        grant->resumed ? grant->session : NULL, data, size, &sealed, &n);
    if (rc) return rc;
    redp2p_index_reply *reply = malloc(sizeof(*reply));
    if (!reply) {
        kc_pact_free(sealed);
        return KC_REDP2P_ENOMEM;
    }
    redp2p_field f[] = {bytes(1, grant->local, KC_PACT_UID_SIZE),
        bytes(2, grant->remote, KC_PACT_UID_SIZE),
        bytes(3, connection, strlen(connection)), bytes(4, sealed, n)};
    rc = request_retry(target, operation, REDP2P_FLAG_CONTROL, sequence,
        f, 4, 1, reply);
    if (!rc) rc = command_reply(grant, &record, reply, body, length);
    kc_pact_free(sealed);
    free(reply);
    return rc;
}

/**
 * Read monotonic milliseconds for conservative credential lifetimes.
 * @return Monotonic timestamp.
 */
static uint64_t stun_now(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
}

/**
 * Decode one validated big-endian field.
 * @return Unsigned integer.
 */
static uint64_t stun_number(const redp2p_field *field) {
    uint64_t n = 0;
    for (size_t i = 0; i < field->size; ++i)
        n = (n << 8) | field->value[i];
    return n;
}

/**
 * Verify the canonical field order and types in a sealed STUN reply.
 * @return Nonzero for the required layout.
 */
static int stun_layout(const redp2p_field *f, size_t count,
    const uint8_t *types, size_t expected) {
    if (count != expected) return 0;
    for (size_t i = 0; i < count; ++i)
        if (f[i].id != i + 1 || f[i].type != types[i]) return 0;
    return 1;
}

/**
 * Clear a returned temporary credential, including binary secret bytes.
 * @return void.
 */
void redp2p_index_stun_clear(redp2p_stun_credential *credential) {
    if (!credential) return;
    volatile uint8_t *p = (volatile uint8_t *)credential;
    for (size_t i = 0; i < sizeof(*credential); ++i) p[i] = 0;
}

/**
 * Decode the verified authorization response and publish a new generation.
 * @return Public status.
 */
static int stun_credential_read(redp2p_index_grant *grant,
    redp2p_stun_credential *credential, const void *body, size_t size,
    uint64_t sent) {
    static const uint8_t types[] = {REDP2P_FIELD_U64, REDP2P_FIELD_BYTES,
        REDP2P_FIELD_BYTES, REDP2P_FIELD_BYTES, REDP2P_FIELD_U16,
        REDP2P_FIELD_U32};
    redp2p_field f[6];
    size_t count;
    if (redp2p_payload_decode(f, 6, body, size, &count) ||
        !stun_layout(f, count, types, 6) || f[1].size != 32 ||
        f[2].size != 32 || !f[3].size || f[3].size > 255)
        return KC_REDP2P_EPROTO;
    uint64_t generation = stun_number(&f[0]);
    uint64_t duration = stun_number(&f[5]);
    uint16_t port = (uint16_t)stun_number(&f[4]);
    if (grant->stun_generation == UINT64_MAX ||
        generation != grant->stun_generation + 1 || !port ||
        !duration || duration > 600000) return KC_REDP2P_EPROTO;
    if (sent + duration <= stun_now()) return KC_REDP2P_ETIMEOUT;
    for (size_t i = 0; i < f[1].size; ++i) {
        uint8_t c = f[1].value[i];
        if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f'))
            return KC_REDP2P_EPROTO;
    }
    if (!host_valid((const char *)f[3].value, f[3].size,
        memchr(f[3].value, ':', f[3].size) != NULL)) return KC_REDP2P_EPROTO;
    memcpy(credential->username, f[1].value, f[1].size);
    memcpy(credential->key, f[2].value, f[2].size);
    memcpy(credential->host, f[3].value, f[3].size);
    credential->port = port;
    grant->stun_generation = generation;
    grant->stun_expires_at = sent + duration;
    grant->stun_renew_at = sent + duration / 2;
    return KC_REDP2P_OK;
}

/**
 * Solve a grant-bound HashWX challenge and obtain private STUN credentials.
 * @return Public status; output is cleared on failure.
 */
int redp2p_index_stun_authorize(const redp2p_index_target *target,
    redp2p_index_grant *grant, redp2p_stun_credential *credential) {
    if (!credential) return KC_REDP2P_EINVAL;
    redp2p_index_stun_clear(credential);
    if (!target || !grant || !grant->remote ||
        grant->stun_generation == UINT64_MAX) return KC_REDP2P_EINVAL;
    uint8_t purpose = grant->stun_generation ? 2 : 1;
    uint8_t wire[2 * 512 + 32];
    redp2p_field first = {1, REDP2P_FIELD_U8, &purpose, 1};
    size_t size, length = 0, count;
    void *body = NULL, *proof = NULL;
    size_t proof_size = 0;
    int rc = redp2p_payload_encode(wire, sizeof(wire), &first, 1, &size);
    uint64_t sent = stun_now();
    if (!rc) rc = redp2p_index_command(target, grant,
        REDP2P_OP_STUN_CHALLENGE, grant->connection, wire, size,
        &body, &length);
    if (rc) goto done;
    static const uint8_t types[] = {REDP2P_FIELD_U64, REDP2P_FIELD_BYTES,
        REDP2P_FIELD_U32};
    redp2p_field f[3];
    kc_pow_backend_t backend;
    size_t expected;
    if (redp2p_payload_decode(f, 3, body, length, &count) ||
        !stun_layout(f, count, types, 3) ||
        stun_number(&f[0]) != grant->stun_generation + 1 ||
        !f[1].size || f[1].size > 512 ||
        kc_pow_size(f[1].value, f[1].size, &expected) ||
        expected != f[1].size ||
        kc_pow_get_backend(f[1].value, f[1].size, &backend) ||
        backend != KC_POW_BACKEND_HASHWX) {
        rc = KC_REDP2P_EAUTH;
        goto done;
    }
    uint64_t ttl = stun_number(&f[2]);
    if (!ttl || ttl > 30000) {
        rc = KC_REDP2P_EPROTO;
        goto done;
    }
    rc = solve(target, f[1].value, f[1].size, &proof, &proof_size);
    if (rc || !proof_size || proof_size > 512) {
        if (!rc) rc = KC_REDP2P_EAUTH;
        goto done;
    }
    if (sent + ttl <= stun_now()) {
        rc = KC_REDP2P_ETIMEOUT;
        goto done;
    }
    redp2p_field fields[] = {first, {2, REDP2P_FIELD_U64, f[0].value, 8},
        bytes(3, f[1].value, f[1].size), bytes(4, proof, proof_size)};
    rc = redp2p_payload_encode(wire, sizeof(wire), fields, 4, &size);
    kc_pact_free(body);
    body = NULL;
    length = 0;
    sent = stun_now();
    if (!rc) rc = redp2p_index_command(target, grant,
        REDP2P_OP_STUN_AUTHORIZE, grant->connection, wire, size,
        &body, &length);
    if (!rc) rc = stun_credential_read(grant, credential, body, length, sent);
done:
    if (body) {
        volatile uint8_t *p = body;
        for (size_t i = 0; i < length; ++i) p[i] = 0;
    }
    kc_pact_free(body);
    kc_pow_free(proof);
    if (rc) redp2p_index_stun_clear(credential);
    return rc;
}

/**
 * Request explicit activation of the current authenticated mapping.
 * @return Public status and remaining grant milliseconds.
 */
int redp2p_index_activate(const redp2p_index_target *target,
    redp2p_index_grant *grant, const redp2p_registration *registration,
    unsigned *duration) {
    if (!duration) return KC_REDP2P_EINVAL;
    *duration = 0;
    if (!target || !grant || !grant->stun_generation ||
        grant->stun_expires_at <= stun_now()) return KC_REDP2P_EAUTH;
    uint8_t generation[8], snapshot[REDP2P_INTENT_MAX];
    uint8_t wire[REDP2P_INTENT_MAX + 16];
    size_t size, length, count;
    uint64_t n = grant->stun_generation;
    for (size_t i = sizeof(generation); i; n >>= 8)
        generation[--i] = (uint8_t)n;
    int rc = redp2p_registration_encode(registration, snapshot,
        sizeof(snapshot), &size);
    if (rc) return rc;
    redp2p_field fields[] = {{1, REDP2P_FIELD_U64, generation, 8},
        bytes(2, snapshot, size)};
    rc = redp2p_payload_encode(wire, sizeof(wire), fields, 2, &size);
    void *body = NULL;
    if (!rc) rc = redp2p_index_command(target, grant, REDP2P_OP_ACTIVATE,
        grant->connection, wire, size, &body, &length);
    redp2p_field field;
    if (!rc && (redp2p_payload_decode(&field, 1, body, length, &count) ||
        count != 1 || field.id != 1 || field.type != REDP2P_FIELD_U32 ||
        !stun_number(&field))) rc = KC_REDP2P_EPROTO;
    if (!rc) *duration = (unsigned)stun_number(&field);
    kc_pact_free(body);
    return rc;
}

/**
 * Release the local Pact relationship after its owner stops using it.
 * @return Public status.
 */
int redp2p_index_grant_close(redp2p_index_grant *grant) {
    if (!grant) return KC_REDP2P_EINVAL;
    if (grant->remote && !grant->persistent) {
        int rc = kc_pact_revoke(grant->trust, grant->remote);
        if (rc != KC_PACT_OK && rc != KC_PACT_NOT_FOUND)
            return KC_REDP2P_ESTORE;
    }
    if (grant->resumed) free(grant->remote);
    else kc_pact_free(grant->remote);
    memset(grant, 0, sizeof(*grant));
    return KC_REDP2P_OK;
}
