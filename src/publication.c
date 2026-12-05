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
#include "watch-client.h"
#include "websocket.h"
#include "entropy.h"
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
    if (!registration->id[0]) {
        redp2p_registration intent = *registration;
        intent.count = 0;
        return redp2p_intent_encode(&intent, wire, sizeof(wire), &size);
    }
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
 * Close the old subscription before replacing its grant or credentials.
 * @return void.
 */
static void stop_watch(redp2p_publication *pub) {
    redp2p_watch_close(pub->watch);
    pub->watch = NULL;
    pub->watch_drain = 0;
}

/**
 * Enroll and map a fresh relationship before the first heartbeat.
 * @return Public status.
 */
static int activate(redp2p_publication *pub, int resume_only) {
    stop_watch(pub);
    pub->watch_at = 0;
    uint64_t deadline = now_ms() + pub->target->timeout;
    int rc = redp2p_candidates_collect(pub->direct, &pub->registration);
    if (!rc) {
        if (resume_only) rc = redp2p_index_resume(pub->target, pub->trust,
            &pub->registration, &pub->grant);
        else rc = redp2p_index_enroll(pub->target, pub->trust,
            &pub->registration, "", pub->password, &pub->grant);
    }
    if (!rc) strcpy(pub->registration.id, pub->grant.publication);
    unsigned duration;
    if (!rc) rc = redp2p_candidates_activate(pub->target, &pub->grant,
        pub->direct, &pub->registration, deadline, &duration);
    if (rc) return rc;
    pub->suspended = 0;
    pub->dirty = 0;
    pub->candidates = (redp2p_candidate_state){0};
    rc = heartbeat(pub);
    if (!rc) {
        pub->poll_at = now_ms();
        pub->recovering = 0;
        pub->recover_at = 0;
        pub->stun_retry_at = 0;
    }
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
 * Retire only a locally owned grant, even while its mapping is suspended.
 * @return Public status; transport failure retains ownership for retry.
 */
static int retire_grant(redp2p_publication *pub) {
    if (pub->grant.remote) {
        void *body = NULL;
        size_t length;
        int rc = redp2p_index_command(pub->target, &pub->grant,
            REDP2P_OP_DEREGISTER, "", NULL, 0, &body, &length);
        kc_pact_free(body);
        if (rc && rc != KC_REDP2P_EAUTH && rc != KC_REDP2P_NOT_FOUND)
            return rc;
    }
    redp2p_direct_revoke(pub->direct);
    pub->candidates = (redp2p_candidate_state){0};
    return redp2p_index_grant_close(&pub->grant);
}

/**
 * Recover after verified discovery without abandoning an owned reservation.
 * @return Public status.
 */
static int recover(redp2p_publication *pub, int lost) {
    pub->suspended = 1;
    pub->recover_at = now_ms() + RETRY_MS;
    int rc;
    if (!pub->recovering) {
        rc = lookup(pub);
        if (rc == KC_REDP2P_OK) {
            if (lost || !pub->grant.remote)
                pub->terminal = KC_REDP2P_EEXIST;
            pub->renew_at = pub->recover_at;
            return pub->terminal ? pub->terminal : KC_REDP2P_EBUSY;
        }
        if (rc != KC_REDP2P_NOT_FOUND) return rc;
        pub->recovering = 1;
    }
    rc = retire_grant(pub);
    if (rc) return rc;
    rc = lookup(pub);
    if (!rc) rc = KC_REDP2P_EEXIST;
    else if (rc == KC_REDP2P_NOT_FOUND) {
        rc = activate(pub, 1);
        if (rc == KC_REDP2P_NOT_FOUND || rc == KC_REDP2P_EAUTH ||
            rc == KC_REDP2P_ESTORE) pub->terminal = rc;
    }
    if (rc == KC_REDP2P_EEXIST || rc == KC_REDP2P_EVERIFY ||
        rc == KC_REDP2P_EPROTO) pub->terminal = rc;
    if (rc) {
        pub->suspended = 1;
        pub->recover_at = now_ms() + RETRY_MS;
    }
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
 * Require an active local lease and current private STUN authorization.
 * @return Nonzero when pending work may be admitted.
 */
int redp2p_publication_ready(const redp2p_publication *pub, uint64_t now) {
    return pub && pub->target && pub->grant.remote && !pub->closing &&
        !pub->terminal && !pub->recovering && !pub->suspended &&
        now < pub->expires_at && now < pub->grant.stun_expires_at;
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
    if (!rc && !redp2p_publication_ready(pub, now_ms()))
        rc = KC_REDP2P_EAUTH;
    if (!rc) rc = decode_batch(batch, body, length);
    kc_pact_free(body);
    pub->poll_at = now_ms() + POLL_MS;
    return rc;
}

/**
 * Obtain a fresh sealed ticket and start the WebSocket handshake.
 * @return Public status.
 */
static int start_watch(redp2p_publication *pub) {
    const uint8_t subscribe = 1;
    void *body = NULL;
    size_t size;
    int rc = redp2p_index_command(pub->target, &pub->grant,
        REDP2P_OP_PUNCH_POLL, "", &subscribe, 1, &body, &size);
    if (!rc) {
        char ticket[REDP2P_WS_TICKET] = {0};
        if (size != sizeof(ticket) - 1) rc = KC_REDP2P_EPROTO;
        else {
            memcpy(ticket, body, size);
            for (size_t i = 0; !rc && i < size; ++i)
                if (!strchr("0123456789abcdef", ticket[i]) || !ticket[i])
                    rc = KC_REDP2P_EPROTO;
            if (!rc) rc = redp2p_watch_open(&pub->watch, pub->target, ticket,
                pub->watch_wake, pub->watch_context);
        }
    }
    kc_pact_free(body);
    return rc;
}

/**
 * Back off failed subscriptions without delaying existing peer traffic.
 * @return Original index status, when there is a failure to report.
 */
static int retry_watch(redp2p_publication *pub, int status) {
    stop_watch(pub);
    unsigned step = pub->watch_failures;
    if (step < 5) ++pub->watch_failures;
    uint64_t delay = 500u << step;
    uint8_t jitter = 0;
    (void)redp2p_stun_random(&jitter, 1);
    pub->watch_at = now_ms() + delay + jitter;
    return status;
}

/**
 * Service the notification socket and fetch the pending queue only on notice.
 * @return Public status.
 */
static int service_watch(redp2p_publication *pub, redp2p_pending_batch *batch,
    uint64_t now) {
    if (!pub->watch) {
        if (now < pub->watch_at) return KC_REDP2P_OK;
        int rc = start_watch(pub);
        if (rc) return retry_watch(pub, rc);
        pub->watch_at = now_ms() + 20000u;
        return KC_REDP2P_OK;
    }
    int rc = redp2p_watch_status(pub->watch);
    if (rc == KC_REDP2P_NOT_FOUND)
        return now < pub->watch_at ? KC_REDP2P_OK : retry_watch(pub, KC_REDP2P_ETIMEOUT);
    if (rc) return retry_watch(pub, rc);
    pub->watch_failures = 0;
    if (now >= pub->watch_at) {
        rc = redp2p_watch_ping(pub->watch);
        if (rc) return retry_watch(pub, rc);
        pub->watch_at = now_ms() + 20000u;
    }
    int notice = redp2p_watch_take(pub->watch);
    if (!notice && !pub->watch_drain) return KC_REDP2P_OK;
    rc = poll_pending(pub, batch);
    if (rc) return retry_watch(pub, rc);
    pub->watch_drain = batch->count == REDP2P_POLL_MAX;
    return KC_REDP2P_OK;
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
    if (registration->id[0] && redp2p_id_normalize(pub->registration.id,
        registration->id, strlen(registration->id))) return KC_REDP2P_EINVAL;
    rc = activate(pub, 0);
    pub->password = NULL;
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
    if (pub->closing) return KC_REDP2P_ECLOSED;
    if (pub->terminal) return pub->terminal;
    int rc = validate(registration);
    if (rc) return rc;
    if (!redp2p_id_equal(pub->registration.id, registration->id) ||
        pub->registration.mode != registration->mode ||
        pub->registration.requires_secret != registration->requires_secret ||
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
    if (redp2p_id_normalize(pub->registration.id, registration->id,
        strlen(registration->id))) return KC_REDP2P_EINVAL;
    pub->dirty = 1;
    return KC_REDP2P_OK;
}

/**
 * Return the single reflexive candidate in a verified snapshot.
 * @return Borrowed candidate, or NULL when absent.
 */
static const redp2p_candidate *reflexive(
    const redp2p_registration *registration) {
    for (size_t i = 0; i < registration->count; ++i)
        if (registration->candidates[i].type == REDP2P_REFLEXIVE)
            return &registration->candidates[i];
    return NULL;
}

/**
 * Compare reflexive endpoints independently of host candidate ordering.
 * @return Nonzero when both snapshots have the same verified mapping.
 */
static int same_mapping(const redp2p_registration *a,
    const redp2p_registration *b) {
    const redp2p_candidate *x = reflexive(a), *y = reflexive(b);
    return x && y && x->family == y->family && x->port == y->port &&
        !memcmp(x->address, y->address, sizeof(x->address));
}

/**
 * Refresh the local snapshot and suspend stale or changed mapping evidence.
 * @return Status of the bound transport and candidate collection.
 */
static int refresh_candidates(redp2p_publication *pub, uint64_t now) {
    int rc = redp2p_direct_service_mapping(pub->direct);
    if (rc) {
        pub->suspended = 1;
        return rc;
    }
    redp2p_registration previous = pub->registration;
    int changed;
    rc = redp2p_candidates_maintain(pub->direct, &pub->candidates,
        &pub->registration, now, &changed);
    if (rc || pub->candidates.mapping_status ||
        !same_mapping(&previous, &pub->registration) ||
        now >= pub->grant.stun_expires_at) pub->suspended = 1;
    if (changed) pub->dirty = 1;
    return rc;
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
    int rc;
    if (now < pub->grant.stun_renew_at &&
        !pub->candidates.mapping_status && reflexive(&pub->registration)) {
        redp2p_index_target bounded = *pub->target;
        if (deadline <= now) return KC_REDP2P_ETIMEOUT;
        if (deadline - now < bounded.timeout)
            bounded.timeout = (unsigned)(deadline - now);
        rc = redp2p_index_activate(&bounded, &pub->grant,
            &pub->registration, &duration);
        if (rc == KC_REDP2P_EAUTH) {
            redp2p_direct_revoke(pub->direct);
            pub->candidates = (redp2p_candidate_state){0};
            rc = redp2p_candidates_activate(pub->target, &pub->grant,
                pub->direct, &pub->registration, deadline, &duration);
        }
    } else rc = redp2p_candidates_activate(pub->target, &pub->grant,
        pub->direct, &pub->registration, deadline, &duration);
    pub->stun_retry_at = now_ms() + RETRY_MS;
    pub->candidates = (redp2p_candidate_state){0};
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
    if (pub->closing) return KC_REDP2P_ECLOSED;
    if (pub->terminal) return pub->terminal;
    uint64_t now = now_ms();
    if (pub->recovering || !pub->grant.remote) {
        if (now < pub->recover_at) return KC_REDP2P_OK;
        return recover(pub, 0);
    }
    int rc = refresh_candidates(pub, now);
    if (rc) return rc;
    if (now >= pub->expires_at) pub->suspended = 1;
    if ((!pub->suspended && pub->dirty) || now >= pub->renew_at) {
        rc = heartbeat(pub);
        if (rc == KC_REDP2P_EAUTH && pub->dirty && !pub->suspended) {
            pub->suspended = 1;
            rc = heartbeat(pub);
        }
        if (rc) {
            pub->suspended = 1;
            if (rc == KC_REDP2P_EAUTH) return recover(pub, 1);
            if (rc == KC_REDP2P_EVERIFY || rc == KC_REDP2P_EPROTO) {
                pub->terminal = rc;
                return rc;
            }
            pub->renew_at = now_ms() + RETRY_MS;
            if (++pub->failures >= 3 || now_ms() >= pub->expires_at) {
                pub->failures = 0;
                return recover(pub, 0);
            }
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
            if (!rc) {
                pub->recovering = 1;
                return recover(pub, 0);
            }
        }
        if (rc) return rc;
    }
    if (!redp2p_publication_ready(pub, now_ms())) return KC_REDP2P_OK;
    if (pub->watch_wake || now_ms() >= pub->poll_at) {
        rc = pub->watch_wake ? service_watch(pub, batch, now_ms()) :
            poll_pending(pub, batch);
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
 * Select the next actionable publication deadline without repeating expired
 * conditions already represented by suspended or recovering state.
 * @return Absolute monotonic deadline.
 */
uint64_t redp2p_publication_deadline(const redp2p_publication *pub,
    uint64_t now) {
    if (!pub || !pub->target || pub->terminal || pub->closing)
        return UINT64_MAX;
    if (pub->recovering || !pub->grant.remote) return pub->recover_at;
    uint64_t at = pub->renew_at;
    if (!pub->suspended) {
        if (pub->dirty) return now;
        at = redp2p_deadline_min(at, pub->expires_at);
        at = redp2p_deadline_min(at, pub->grant.stun_expires_at);
        if (pub->watch_wake) {
            if (pub->watch && (pub->watch_drain ||
                redp2p_watch_pending(pub->watch) ||
                redp2p_watch_status(pub->watch) < 0)) return now;
            at = redp2p_deadline_min(at, pub->watch_at);
        } else at = redp2p_deadline_min(at, pub->poll_at);
    }
    uint64_t stun = pub->suspended ? now : pub->grant.stun_renew_at;
    if (stun < pub->stun_retry_at) stun = pub->stun_retry_at;
    at = redp2p_deadline_min(at, stun);
    at = redp2p_deadline_min(at, pub->candidates.ready ?
        pub->candidates.collect_at : now);
    return redp2p_deadline_min(at, redp2p_direct_deadline(pub->direct, now));
}

/**
 * Retire the live publication while retaining persistent ownership.
 * @return Public status.
 */
int redp2p_publication_close(redp2p_publication *pub) {
    if (!pub) return KC_REDP2P_EINVAL;
    int rc = KC_REDP2P_OK;
    int first = !pub->closing;
    pub->closing = 1;
    stop_watch(pub);
    pub->suspended = 1;
    redp2p_direct_revoke(pub->direct);
    pub->candidates = (redp2p_candidate_state){0};
    if (first && pub->grant.remote && pub->target) {
        void *body = NULL;
        size_t length;
        rc = redp2p_index_command(pub->target, &pub->grant,
            REDP2P_OP_DEREGISTER, "", NULL, 0, &body, &length);
        if (!rc && length) rc = KC_REDP2P_EPROTO;
        kc_pact_free(body);
    }
    int cleanup = redp2p_index_grant_close(&pub->grant);
    if (cleanup) return cleanup;
    memset(pub, 0, sizeof(*pub));
    return rc;
}
