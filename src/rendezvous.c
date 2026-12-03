/**
 * rendezvous.c - Consumer discovery and index signaling.
 * Summary: Discover publishers and manage bounded authenticated pending work.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "rendezvous.h"
#include "candidate.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <time.h>
#endif

/**
 * Read monotonic time for pending relationship deadlines.
 * @return Milliseconds on the monotonic clock.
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
 * Check one publication or connection identifier.
 * @return Nonzero if the identifier uses the bounded ASCII grammar.
 */
static int valid_id(const char *id, size_t minimum) {
    if (!id) return 0;
    size_t n = strlen(id);
    if (n < minimum || n > KC_REDP2P_ID_MAX) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)id[i];
        if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') &&
            !(c >= 'A' && c <= 'Z')) return 0;
    }
    return 1;
}

/**
 * Generate an independent 128-bit connection identifier.
 * @return Public status; entropy failure is fatal to this attempt.
 */
static int connection_id(char out[33]) {
    uint8_t bits[16];
    static const char hex[] = "0123456789abcdef";
#ifdef _WIN32
    if (BCryptGenRandom(NULL, bits, sizeof(bits),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG)) return KC_REDP2P_ENET;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return KC_REDP2P_ENET;
    size_t n = fread(bits, 1, sizeof(bits), f);
    fclose(f);
    if (n != sizeof(bits)) return KC_REDP2P_ENET;
#endif
    for (size_t i = 0; i < sizeof(bits); ++i) {
        out[i * 2] = hex[bits[i] >> 4];
        out[i * 2 + 1] = hex[bits[i] & 15];
    }
    out[32] = 0;
    return KC_REDP2P_OK;
}

/**
 * Read the live registration of the requested publication.
 * @return Public status.
 */
int redp2p_discover(const redp2p_index_target *target, const char *id,
    int protocol, redp2p_registration *publisher) {
    if (!publisher) return KC_REDP2P_EINVAL;
    memset(publisher, 0, sizeof(*publisher));
    if (!target || !valid_id(id, 1) || (protocol &&
        protocol != KC_REDP2P_TCP && protocol != KC_REDP2P_UDP))
        return KC_REDP2P_EINVAL;
    char canonical[KC_REDP2P_ID_MAX + 1];
    if (redp2p_id_normalize(canonical, id, strlen(id)))
        return KC_REDP2P_EINVAL;
    redp2p_index_reply *reply = malloc(sizeof(*reply));
    if (!reply) return KC_REDP2P_ENOMEM;
    redp2p_field query = {1, REDP2P_FIELD_BYTES,
        (const uint8_t *)canonical, strlen(canonical)};
    int rc = redp2p_index_request(target, REDP2P_OP_LOOKUP, 0, 1,
        &query, 1, reply);
    int status = KC_REDP2P_EPROTO;
    if (!rc) rc = redp2p_protocol_status_to_public(reply->status, &status);
    if (!rc) rc = status;
    if (!rc) {
        redp2p_field field;
        redp2p_registration found;
        size_t count;
        if (redp2p_payload_decode(&field, 1, reply->body, reply->size,
            &count) || count != 1 || field.id != 1 ||
            field.type != REDP2P_FIELD_BYTES ||
            redp2p_registration_decode(&found, field.value, field.size) ||
            strcmp(found.id, canonical)) rc = KC_REDP2P_EPROTO;
        else if (protocol && found.mode != protocol) rc = KC_REDP2P_EINVAL;
        else *publisher = found;
    }
    free(reply);
    return rc;
}

/**
 * Limit the next operation to the remaining rendezvous budget.
 * @return Public status.
 */
static int remaining(redp2p_rendezvous *pending) {
    uint64_t now = now_ms();
    if (now >= pending->expires_at) return KC_REDP2P_ETIMEOUT;
    uint64_t duration = pending->expires_at - now;
    pending->target.timeout = duration < pending->timeout ?
        (unsigned)duration : pending->timeout;
    return KC_REDP2P_OK;
}

/**
 * Post, take or cancel one scoped mailbox record.
 * @return Public status.
 */
static int signaling(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection,
    const void *data, size_t size, void **body, size_t *length) {
    if (!target || !grant || !valid_id(connection, 32))
        return KC_REDP2P_EINVAL;
    return redp2p_index_command(target, grant, REDP2P_OP_SIGNALING,
        connection, data, size, body, length);
}

/**
 * Write an opaque record to the other participant's bounded mailbox.
 * @return Public status.
 */
int redp2p_signal_post(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection,
    const void *data, size_t size) {
    if (!data || !size) return KC_REDP2P_EINVAL;
    if (size > REDP2P_SIGNAL_MAX) return KC_REDP2P_ETOOBIG;
    uint8_t wire[REDP2P_SIGNAL_MAX + 1];
    wire[0] = 1;
    memcpy(wire + 1, data, size);
    void *body = NULL;
    size_t length = 0;
    int rc = signaling(target, grant, connection, wire, size + 1,
        &body, &length);
    kc_pact_free(body);
    return !rc && length ? KC_REDP2P_EPROTO : rc;
}

/**
 * Consume one record from the participant's own mailbox.
 * @return Public status.
 */
int redp2p_signal_take(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection,
    void **body, size_t *length) {
    if (!body || !length) return KC_REDP2P_EINVAL;
    *body = NULL;
    *length = 0;
    uint8_t op = 2;
    int rc = signaling(target, grant, connection, &op, 1, body, length);
    if (!rc && (!*length || *length > REDP2P_SIGNAL_MAX))
        rc = KC_REDP2P_EPROTO;
    if (rc) {
        kc_pact_free(*body);
        *body = NULL;
        *length = 0;
    }
    return rc;
}

/**
 * Close a pending relationship without affecting its publication.
 * @return Public status.
 */
int redp2p_signal_cancel(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection) {
    uint8_t op = 3;
    void *body = NULL;
    size_t length = 0;
    int rc = signaling(target, grant, connection, &op, 1, &body, &length);
    kc_pact_free(body);
    return !rc && length ? KC_REDP2P_EPROTO : rc;
}

/**
 * Create a distinct consumer relationship after verified discovery.
 * @return Public status.
 */
int redp2p_rendezvous_open(redp2p_rendezvous *pending,
    const redp2p_index_target *target, kc_pact_t *trust,
    redp2p_direct *direct, const char *id, int protocol, int has_secret) {
    if (!pending || !target || !trust || !direct || !target->timeout ||
        pending->grant.remote || pending->active) return KC_REDP2P_EINVAL;
    memset(pending, 0, sizeof(*pending));
    pending->target = *target;
    pending->direct = direct;
    pending->timeout = target->timeout;
    unsigned budget = pending->timeout < REDP2P_PENDING_MS ?
        pending->timeout : REDP2P_PENDING_MS;
    pending->expires_at = now_ms() + budget;
    int rc = remaining(pending);
    if (!rc) rc = redp2p_discover(&pending->target, id, protocol,
        &pending->publisher);
    if (!rc && pending->publisher.requires_secret != !!has_secret)
        rc = KC_REDP2P_EAUTH;
    if (!rc) rc = connection_id(pending->connection);
    if (!rc) rc = remaining(pending);
    if (!rc) rc = redp2p_index_enroll(&pending->target, trust,
        &pending->publisher, pending->connection, NULL, &pending->grant);
    if (!rc) rc = remaining(pending);
    if (!rc) {
        unsigned duration;
        pending->local = pending->publisher;
        pending->local.count = 0;
        memset(pending->local.candidates, 0,
            sizeof(pending->local.candidates));
        rc = redp2p_candidates_activate(&pending->target, &pending->grant,
            direct, &pending->local, pending->expires_at, &duration);
        if (!rc) pending->active = 1;
    }
    if (!rc) rc = remaining(pending);
    if (rc) {
        int cleanup = redp2p_rendezvous_close(pending);
        if (cleanup && pending->grant.remote) return cleanup;
    }
    return rc;
}

/**
 * Post a consumer record within its local pending lifetime.
 * @return Public status.
 */
int redp2p_rendezvous_post(redp2p_rendezvous *pending,
    const void *data, size_t size) {
    if (!pending || !pending->active) return KC_REDP2P_ECLOSED;
    int rc = remaining(pending);
    if (!rc) rc = redp2p_signal_post(&pending->target, &pending->grant,
        pending->connection, data, size);
    return rc ? rc : remaining(pending);
}

/**
 * Consume a consumer record within its local pending lifetime.
 * @return Public status.
 */
int redp2p_rendezvous_take(redp2p_rendezvous *pending,
    void **body, size_t *length) {
    if (!body || !length) return KC_REDP2P_EINVAL;
    *body = NULL;
    *length = 0;
    if (!pending || !pending->active) return KC_REDP2P_ECLOSED;
    int rc = remaining(pending);
    if (!rc) rc = redp2p_signal_take(&pending->target, &pending->grant,
        pending->connection, body, length);
    if (!rc) rc = remaining(pending);
    if (rc) {
        kc_pact_free(*body);
        *body = NULL;
        *length = 0;
    }
    return rc;
}

/**
 * Retire the pending slot and release its local credential.
 * @return Public status.
 */
int redp2p_rendezvous_close(redp2p_rendezvous *pending) {
    if (!pending) return KC_REDP2P_EINVAL;
    int rc = KC_REDP2P_OK;
    if (pending->grant.remote) {
        pending->target.timeout = pending->timeout;
        rc = redp2p_signal_cancel(&pending->target, &pending->grant,
            pending->connection);
    }
    pending->active = 0;
    redp2p_direct_revoke(pending->direct);
    int cleanup = redp2p_index_grant_close(&pending->grant);
    if (cleanup) return cleanup;
    memset(pending, 0, sizeof(*pending));
    return rc;
}
