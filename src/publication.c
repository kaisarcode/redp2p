/**
 * publication.c - Publisher registration lifecycle.
 * Summary: Manage authenticated leases and scoped pending requests.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "publication.h"
#include "candidate.h"
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#define RENEW_MS 15000u
#define POLL_MS 500u
#define RETRY_MS 100u

/**
 * Read monotonic time for lease and poll scheduling.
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
 * Validate a registration without changing publication state.
 * @return Public status.
 */
static int validate(const redp2p_registration *registration) {
    uint8_t wire[REDP2P_INTENT_MAX];
    size_t size;
    return redp2p_registration_encode(registration, wire, sizeof(wire), &size);
}

/**
 * Renew a lease and accept its duration only from an authenticated response.
 * @return Public status.
 */
static int heartbeat(redp2p_publication *pub) {
    uint8_t wire[REDP2P_INTENT_MAX];
    size_t size = 0;
    int rc = pub->dirty && !pub->suspended ?
        redp2p_registration_encode(&pub->registration,
        wire, sizeof(wire), &size) : KC_REDP2P_OK;
    if (rc) return rc;
    uint64_t sent = now_ms();
    void *body = NULL;
    size_t length;
    rc = redp2p_index_command(pub->target, &pub->grant, REDP2P_OP_HEARTBEAT,
        "", size ? wire : NULL, size, &body, &length);
    uint32_t lease = 0;
    if (!rc && length == 4) {
        const uint8_t *p = body;
        for (size_t i = 0; i < 4; ++i) lease = (lease << 8) | p[i];
    }
    kc_pact_free(body);
    if (rc) return rc;
    if (!lease) return KC_REDP2P_EPROTO;
    uint64_t interval = lease / 2;
    if (!interval) interval = 1;
    if (interval > RENEW_MS) interval = RENEW_MS;
    pub->renew_at = sent + interval;
    pub->expires_at = sent + lease;
    if (!pub->suspended) pub->dirty = 0;
    pub->failures = 0;
    return KC_REDP2P_OK;
}

/**
 * Enroll and map a fresh relationship before the first heartbeat.
 * @return Public status.
 */
static int activate(redp2p_publication *pub) {
    uint64_t deadline = now_ms() + pub->target->timeout;
    int rc = redp2p_candidates_collect(pub->direct, &pub->registration);
    if (!rc) rc = redp2p_index_enroll(pub->target, pub->trust,
        &pub->registration, "", pub->password, &pub->grant);
    unsigned duration;
    if (!rc) rc = redp2p_candidates_activate(pub->target, &pub->grant,
        pub->direct, &pub->registration, deadline, &duration);
    if (rc) return rc;
    pub->suspended = 0;
    pub->dirty = 0;
    rc = heartbeat(pub);
    if (!rc) pub->poll_at = now_ms();
    return rc;
}

/**
 * Query whether the publication identifier currently has an active owner.
 * @return Public status from verified HTTPS discovery.
 */
static int lookup(redp2p_publication *pub) {
    redp2p_index_reply *reply = malloc(sizeof(*reply));
    if (!reply) return KC_REDP2P_ENOMEM;
    redp2p_field id = {1, REDP2P_FIELD_BYTES,
        (const uint8_t *)pub->registration.id, strlen(pub->registration.id)};
    int rc = redp2p_index_request(pub->target, REDP2P_OP_LOOKUP, 0, 1,
        &id, 1, reply);
    int status = KC_REDP2P_EPROTO;
    if (!rc) rc = redp2p_protocol_status_to_public(reply->status, &status);
    free(reply);
    return rc ? rc : status;
}

/**
 * Recover only after discovery confirms that the identifier is available.
 * @return Public status.
 */
static int recover(redp2p_publication *pub, int lost) {
    int rc = lookup(pub);
    if (rc == KC_REDP2P_OK) {
        if (lost) pub->terminal = KC_REDP2P_EEXIST;
        return lost ? pub->terminal : KC_REDP2P_EBUSY;
    }
    if (rc != KC_REDP2P_NOT_FOUND) return rc;
    rc = redp2p_index_grant_close(&pub->grant);
    if (rc) return rc;
    rc = activate(pub);
    if (rc == KC_REDP2P_EEXIST) pub->terminal = rc;
    return rc;
}

/**
 * Decode a batch of bounded distinct connection identifiers.
 * @return Public status.
 */
static int decode_batch(redp2p_pending_batch *batch, const void *body,
    size_t length) {
    redp2p_pending_batch result = {0};
    redp2p_field fields[REDP2P_POLL_MAX];
    if (redp2p_payload_decode(fields, REDP2P_POLL_MAX, body, length,
        &result.count)) return KC_REDP2P_EPROTO;
    for (size_t i = 0; i < result.count; ++i) {
        const redp2p_field *f = &fields[i];
        if (f->id != i + 1 || f->type != REDP2P_FIELD_BYTES ||
            f->size < 32 || f->size > KC_REDP2P_ID_MAX)
            return KC_REDP2P_EPROTO;
        for (size_t j = 0; j < f->size; ++j) {
            uint8_t c = f->value[j];
            if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') &&
                !(c >= 'A' && c <= 'Z')) return KC_REDP2P_EPROTO;
        }
        memcpy(result.ids[i], f->value, f->size);
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(result.ids[j], result.ids[i])) return KC_REDP2P_EPROTO;
    }
    *batch = result;
    return KC_REDP2P_OK;
}

/**
 * Retrieve one bounded batch under the publisher's own control grant.
 * @return Public status.
 */
static int poll_pending(redp2p_publication *pub, redp2p_pending_batch *batch) {
    void *body = NULL;
    size_t length;
    int rc = redp2p_index_command(pub->target, &pub->grant,
        REDP2P_OP_PUNCH_POLL, "", NULL, 0, &body, &length);
    if (!rc) rc = decode_batch(batch, body, length);
    kc_pact_free(body);
    pub->poll_at = now_ms() + POLL_MS;
    return rc;
}

/**
 * Open an authenticated lease with the supplied transport registration.
 * @return Public status.
 */
int redp2p_publication_open(redp2p_publication *pub,
    const redp2p_index_target *target, kc_pact_t *trust,
    redp2p_direct *direct, const redp2p_registration *registration,
    const char *password) {
    if (!pub || !target || !trust || !direct || pub->target || !registration)
        return KC_REDP2P_EINVAL;
    int rc = validate(registration);
    if (rc) return rc;
    pub->target = target;
    pub->trust = trust;
    pub->direct = direct;
    pub->password = password;
    pub->registration = *registration;
    rc = activate(pub);
    if (rc) {
        int cleanup = redp2p_publication_close(pub);
        if (cleanup && pub->grant.remote) return cleanup;
    }
    return rc;
}

/**
 * Accept a candidate refresh without allowing an ID or protocol change.
 * @return Public status.
 */
int redp2p_publication_update(redp2p_publication *pub,
    const redp2p_registration *registration) {
    if (!pub || !pub->target || !registration) return KC_REDP2P_EINVAL;
    if (pub->terminal) return pub->terminal;
    int rc = validate(registration);
    if (rc) return rc;
    if (strcmp(pub->registration.id, registration->id) ||
        pub->registration.mode != registration->mode ||
        pub->registration.port != registration->port) return KC_REDP2P_EINVAL;
    redp2p_registration current = pub->registration;
    rc = redp2p_candidates_collect(pub->direct, &current);
    if (rc) return rc;
    size_t matched = 0, reflexive = 0;
    for (size_t i = 0; i < registration->count; ++i) {
        const redp2p_candidate *a = &registration->candidates[i];
        if (a->type != REDP2P_REFLEXIVE) continue;
        ++reflexive;
        for (size_t j = 0; j < current.count; ++j) {
            const redp2p_candidate *b = &current.candidates[j];
            if (b->type == REDP2P_REFLEXIVE && a->family == b->family &&
                a->port == b->port && !memcmp(a->address, b->address, 16))
                ++matched;
        }
    }
    if (matched != 1 || reflexive != 1) return KC_REDP2P_EAUTH;
    pub->registration = *registration;
    pub->dirty = 1;
    return KC_REDP2P_OK;
}

/**
 * Renew authorization and reactivate without rebinding or draining peer data.
 * @return Status.
 */
static int renew_mapping(redp2p_publication *pub) {
    uint64_t now = now_ms();
    uint64_t deadline = now + pub->target->timeout;
    if (deadline > pub->expires_at) deadline = pub->expires_at;
    unsigned duration;
    pub->suspended = 1;
    int rc = redp2p_candidates_activate(pub->target, &pub->grant,
        pub->direct, &pub->registration, deadline, &duration);
    pub->stun_retry_at = now_ms() + RETRY_MS;
    if (!rc) {
        pub->suspended = 0;
        pub->dirty = 0;
        pub->poll_at = now_ms();
    }
    return rc;
}

/**
 * Advance renewal and discovery work without exposing unauthenticated peers.
 * @return Public status.
 */
int redp2p_publication_service(redp2p_publication *pub,
    redp2p_pending_batch *batch) {
    if (!batch) return KC_REDP2P_EINVAL;
    memset(batch, 0, sizeof(*batch));
    if (!pub || !pub->target) return KC_REDP2P_EINVAL;
    if (pub->terminal) return pub->terminal;
    uint64_t now = now_ms();
    if (!pub->grant.remote) return recover(pub, 0);
    int rc = redp2p_direct_service_mapping(pub->direct);
    if (rc) return rc;
    redp2p_udp_endpoint mapped;
    int mapping = redp2p_direct_maintain(pub->direct, now, &mapped);
    if (mapping || now >= pub->grant.stun_expires_at) pub->suspended = 1;
    if ((!pub->suspended && pub->dirty) || now >= pub->renew_at) {
        rc = heartbeat(pub);
        if (rc == KC_REDP2P_EAUTH && pub->dirty && !pub->suspended) {
            pub->suspended = 1;
            rc = heartbeat(pub);
        }
        if (rc) {
            if (rc == KC_REDP2P_EAUTH) return recover(pub, 1);
            if (rc == KC_REDP2P_EVERIFY || rc == KC_REDP2P_EPROTO) {
                pub->terminal = rc;
                return rc;
            }
            if (++pub->failures >= 3 || now_ms() >= pub->expires_at) {
                pub->failures = 0;
                return recover(pub, 0);
            }
            pub->renew_at = now_ms() + RETRY_MS;
            return rc;
        }
    }
    now = now_ms();
    if ((pub->suspended || now >= pub->grant.stun_renew_at) &&
        now >= pub->stun_retry_at) {
        rc = renew_mapping(pub);
        if (rc == KC_REDP2P_EAUTH) {
            rc = heartbeat(pub);
            if (rc == KC_REDP2P_EAUTH) return recover(pub, 1);
        }
        if (rc) return rc;
    }
    if (pub->suspended) return KC_REDP2P_OK;
    if (now_ms() >= pub->poll_at) {
        rc = poll_pending(pub, batch);
        if (rc == KC_REDP2P_EAUTH) {
            pub->suspended = 1;
            rc = heartbeat(pub);
            if (rc == KC_REDP2P_EAUTH) return recover(pub, 1);
            if (!rc) rc = renew_mapping(pub);
        }
        return rc;
    }
    return KC_REDP2P_OK;
}

/**
 * Retire the publication and revoke its local Pact credential.
 * @return Public status.
 */
int redp2p_publication_close(redp2p_publication *pub) {
    if (!pub) return KC_REDP2P_EINVAL;
    int rc = KC_REDP2P_OK;
    if (pub->grant.remote && pub->target) {
        void *body = NULL;
        size_t length;
        rc = redp2p_index_command(pub->target, &pub->grant,
            REDP2P_OP_DEREGISTER, "", NULL, 0, &body, &length);
        kc_pact_free(body);
    }
    redp2p_direct_revoke(pub->direct);
    int cleanup = redp2p_index_grant_close(&pub->grant);
    if (cleanup) return cleanup;
    memset(pub, 0, sizeof(*pub));
    return rc;
}
