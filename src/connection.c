/**
 * connection.c - Private peer establishment controller.
 * Summary: Drive one authorized connection to an authenticated route.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "connection.h"
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#define SIGNAL_INTERVAL 50u
#define CLEANUP_TIMEOUT 1000u

enum {
    CON_POST = 1,
    CON_TAKE,
    PUB_TAKE,
    PUB_POST,
    ENROLL,
    ROUTE,
    ESTABLISHED,
    FAILED
};

/**
 * Read the monotonic clock for all local establishment operations.
 * @return Status.
 */
static int clock_ms(uint64_t *now) {
#ifdef _WIN32
    *now = GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return KC_REDP2P_ENET;
    *now = (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
    return KC_REDP2P_OK;
}

/**
 * Identify the exact publisher grant that accepted the pending request.
 * @return Nonzero while the borrowed grant is still current.
 */
static int same_grant(const redp2p_connection *connection) {
    const redp2p_publication *pub = connection->publication;
    return pub && pub->target && pub->grant.remote &&
        !strcmp(pub->grant.local, connection->grant_uid);
}

/**
 * Bound a signaling operation to the original local pending deadline.
 * @return Status.
 */
static int budget(redp2p_connection *connection, uint64_t *now,
    redp2p_index_target *target) {
    int rc = clock_ms(now);
    if (rc) return rc;
    if (*now >= connection->expires_at) return KC_REDP2P_ETIMEOUT;
    if (connection->publication) {
        if (!same_grant(connection) || connection->publication->closing ||
            connection->publication->terminal) return KC_REDP2P_ECANCELED;
        *target = *connection->publication->target;
    } else *target = connection->pending.target;
    uint64_t left = connection->expires_at - *now;
    if (left < target->timeout) target->timeout = (unsigned)left;
    return KC_REDP2P_OK;
}

/**
 * Retire index state without revoking a publisher's shared grant.
 * @return Status; local consumer credential failures retain ownership.
 */
static int retire(redp2p_connection *connection) {
    int rc = KC_REDP2P_OK;
    if (connection->publication) {
        if (connection->slot && same_grant(connection)) {
            redp2p_index_target target = *connection->publication->target;
            if (target.timeout > CLEANUP_TIMEOUT)
                target.timeout = CLEANUP_TIMEOUT;
            rc = redp2p_signal_cancel(&target,
                &connection->publication->grant, connection->id);
        }
        connection->publication = NULL;
    } else if (connection->pending.grant.remote) {
        if (connection->pending.timeout > CLEANUP_TIMEOUT)
            connection->pending.timeout = CLEANUP_TIMEOUT;
        rc = redp2p_rendezvous_close(&connection->pending);
    }
    if (rc == KC_REDP2P_NOT_FOUND) rc = KC_REDP2P_OK;
    if (rc) connection->retirement = rc;
    return rc;
}

/**
 * Revoke the owned relationship after detaching its borrowed session.
 * @return Status; remaining local ownership can be cleaned up again.
 */
static int release(redp2p_connection *connection) {
    int rc = KC_REDP2P_OK;
    if (connection->slot) {
        rc = redp2p_sessions_remove(connection->sessions, connection->id);
        if (rc && rc != KC_REDP2P_NOT_FOUND) return rc;
    }
    int cleanup = retire(connection);
    connection->slot = 0;
    rc = redp2p_enrollment_close(&connection->peer);
    return rc ? rc : cleanup;
}

/**
 * Make a failed attempt terminal and discard its owned state.
 * @return Failure status.
 */
static int fail(redp2p_connection *connection, int status) {
    connection->phase = FAILED;
    connection->failure = status;
    connection->secret_rejected = connection->peer.secret_rejected;
    int rc = release(connection);
    if (connection->peer.remote || connection->pending.grant.remote)
        return rc ? rc : status;
    return status;
}

/**
 * Validate one local candidate snapshot without publishing it.
 * @return Status.
 */
static int validate(const redp2p_registration *registration) {
    uint8_t wire[REDP2P_INTENT_MAX];
    size_t size;
    return redp2p_registration_encode(registration, wire, sizeof(wire),
        &size);
}

/**
 * Begin signaling with a silent consumer slot and its discovery snapshot.
 * @return Status.
 */
int redp2p_connection_consumer_open(redp2p_connection *connection,
    redp2p_sessions *sessions, const redp2p_index_target *target,
    kc_pact_t *trust, const redp2p_registration *local,
    const char *directory, const char *secret) {
    if (!connection || connection->phase || connection->sessions ||
        !sessions || !target || !trust || !local || !directory ||
        !*directory) return KC_REDP2P_EINVAL;
    redp2p_registration snapshot = *local;
    if (!snapshot.mode) snapshot.mode = KC_REDP2P_UDP;
    int rc = validate(&snapshot);
    if (rc) return rc;
    connection->sessions = sessions;
    connection->directory = directory;
    connection->secret = secret;
    rc = redp2p_rendezvous_open(&connection->pending, target, trust,
        redp2p_sessions_direct(sessions), local->id, local->mode, !!secret);
    if (rc) return fail(connection, rc);
    connection->local = connection->pending.local;
    connection->expires_at = connection->pending.expires_at;
    memcpy(connection->id, connection->pending.connection, 33);
    uint64_t now;
    rc = clock_ms(&now);
    if (rc) return fail(connection, rc);
    if (now >= connection->expires_at)
        return fail(connection, KC_REDP2P_ETIMEOUT);
    rc = redp2p_sessions_add(sessions, connection->id,
        &connection->pending.publisher, now,
        (unsigned)(connection->expires_at - now));
    if (rc) return fail(connection, rc);
    connection->slot = 1;
    connection->phase = CON_POST;
    return KC_REDP2P_OK;
}

/**
 * Reserve a silent publisher slot before consuming its candidate mailbox.
 * @return Status.
 */
int redp2p_connection_publisher_open(redp2p_connection *connection,
    redp2p_sessions *sessions, redp2p_publication *publication,
    const char *id, uint64_t deadline, const char *secret) {
    if (!connection || connection->phase || connection->sessions ||
        !sessions || !publication || !publication->target ||
        !publication->grant.remote || publication->terminal ||
        !id || strlen(id) != 32) return KC_REDP2P_EINVAL;
    uint64_t now;
    int rc = clock_ms(&now);
    if (rc) return rc;
    if (deadline <= now) return KC_REDP2P_ETIMEOUT;
    if (!redp2p_publication_ready(publication, now)) return KC_REDP2P_EBUSY;
    uint64_t limit = deadline - now;
    if (limit > REDP2P_PENDING_MS) limit = REDP2P_PENDING_MS;
    if (limit > publication->target->timeout)
        limit = publication->target->timeout;
    redp2p_registration placeholder = publication->registration;
    placeholder.count = 0;
    memset(placeholder.candidates, 0, sizeof(placeholder.candidates));
    rc = redp2p_sessions_add(sessions, id, &placeholder, now,
        (unsigned)limit);
    if (rc) return rc;
    connection->sessions = sessions;
    connection->publication = publication;
    connection->secret = secret;
    connection->local = publication->registration;
    memcpy(connection->id, id, 33);
    memcpy(connection->grant_uid, publication->grant.local,
        sizeof(connection->grant_uid));
    connection->expires_at = now + limit;
    connection->slot = 1;
    connection->phase = PUB_TAKE;
    return KC_REDP2P_OK;
}

/**
 * Open peer enrollment only after the preceding candidate exchange.
 * @return Status.
 */
static int enroll(redp2p_connection *connection,
    const redp2p_index_target *target) {
    redp2p_index_grant *grant = connection->publication ?
        &connection->publication->grant : &connection->pending.grant;
    connection->peer.share = connection->share;
    int rc = redp2p_enrollment_open(&connection->peer, target, grant,
        connection->id, connection->expires_at, connection->directory,
        connection->secret);
    if (!rc) connection->phase = ENROLL;
    return rc;
}

/**
 * Take a scoped snapshot and replace the pending slot's remote candidates.
 * @return Status.
 */
static int take_candidates(redp2p_connection *connection,
    const redp2p_index_target *target) {
    redp2p_registration remote;
    int rc;
    if (connection->publication)
        rc = redp2p_candidates_take(target, &connection->publication->grant,
            connection->id, connection->local.mode, &remote);
    else rc = redp2p_candidates_consumer_take(&connection->pending, &remote);
    if (rc) return rc;
    uint64_t now;
    redp2p_index_target bounded;
    rc = budget(connection, &now, &bounded);
    if (!rc) rc = redp2p_sessions_update(connection->sessions,
        connection->id, &remote, now);
    if (!rc) {
        if (connection->publication) connection->phase = PUB_POST;
        else rc = enroll(connection, &bounded);
    }
    return rc;
}

/**
 * Post the local snapshot without overwriting an undrained mailbox.
 * @return Status.
 */
static int post_candidates(redp2p_connection *connection,
    const redp2p_index_target *target) {
    int rc;
    if (connection->publication)
        rc = redp2p_candidates_post(target, &connection->publication->grant,
            connection->id, &connection->local);
    else rc = redp2p_candidates_consumer_post(&connection->pending,
        &connection->local);
    if (rc) return rc == KC_REDP2P_NOT_FOUND ? KC_REDP2P_ECANCELED : rc;
    uint64_t now;
    redp2p_index_target bounded;
    rc = budget(connection, &now, &bounded);
    if (!rc) {
        if (connection->publication) rc = enroll(connection, &bounded);
        else connection->phase = CON_TAKE;
    }
    return rc;
}

/**
 * Attach the verified credential and begin authenticated path selection.
 * @return Status.
 */
static int advance_enrollment(redp2p_connection *connection) {
    int rc = redp2p_enrollment_service(&connection->peer);
    if (rc) return rc;
    uint64_t now;
    rc = clock_ms(&now);
    if (!rc) rc = redp2p_sessions_attach(connection->sessions,
        connection->id, &connection->peer, now);
    if (!rc) connection->phase = ROUTE;
    return rc;
}

/**
 * Finish only after the session table has selected a protected route.
 * @return Status.
 */
static int establish(redp2p_connection *connection, uint64_t now) {
    redp2p_udp_endpoint endpoint;
    int rc = redp2p_sessions_endpoint(connection->sessions,
        connection->id, now, &endpoint);
    if (rc) return rc;
    if (connection->publication) connection->publication = NULL;
    else {
        rc = retire(connection);
        if (connection->pending.grant.remote)
            return rc ? rc : KC_REDP2P_EAUTH;
    }
    connection->phase = ESTABLISHED;
    return KC_REDP2P_OK;
}

/**
 * Refresh a not-yet-posted snapshot or cancel an obsolete attempt.
 * @return Status.
 */
int redp2p_connection_update(redp2p_connection *connection,
    const redp2p_registration *local) {
    if (!connection || !local || !connection->phase)
        return KC_REDP2P_EINVAL;
    if (connection->phase == FAILED) return connection->failure;
    if (connection->phase == ESTABLISHED) return KC_REDP2P_OK;
    redp2p_registration next = *local;
    if (!next.mode) next.mode = connection->local.mode;
    int rc = validate(&next);
    if (rc) return rc;
    if (strcmp(next.id, connection->local.id) ||
        next.mode != connection->local.mode ||
        next.requires_secret != connection->local.requires_secret)
        return KC_REDP2P_EINVAL;
    uint64_t now;
    rc = clock_ms(&now);
    if (rc) return fail(connection, rc);
    if (now >= connection->expires_at)
        return fail(connection, KC_REDP2P_ETIMEOUT);
    if (redp2p_candidates_equal(&connection->local, &next))
        return KC_REDP2P_OK;
    if (connection->phase != CON_POST && connection->phase != PUB_TAKE &&
        connection->phase != PUB_POST)
        return fail(connection, KC_REDP2P_ECANCELED);
    connection->local = next;
    redp2p_sessions_invalidate(connection->sessions, now);
    return KC_REDP2P_OK;
}

/**
 * Maintain a consumer mapping until its original rendezvous deadline.
 * @return Status; invalid mapping terminates this pending attempt.
 */
static int maintain_consumer(redp2p_connection *connection, uint64_t now,
    const redp2p_index_target *target) {
    redp2p_rendezvous *pending = &connection->pending;
    if (!pending->active || !pending->grant.remote ||
        now >= pending->grant.stun_expires_at) return KC_REDP2P_EAUTH;
    int rc = redp2p_direct_service_mapping(pending->direct);
    int changed;
    if (!rc) rc = redp2p_candidates_maintain(pending->direct,
        &connection->mapping, &pending->local, now, &changed);
    if (rc) return rc;
    rc = connection->mapping.mapping_status;
    if (rc) return rc == KC_REDP2P_NOT_FOUND ? KC_REDP2P_EAUTH : rc;
    if (now >= pending->grant.stun_renew_at) {
        unsigned duration;
        rc = redp2p_candidates_activate(target, &pending->grant,
            pending->direct, &pending->local, connection->expires_at,
            &duration);
        connection->mapping = (redp2p_candidate_state){0};
    }
    return rc;
}

/**
 * Advance the current bounded signaling or route phase.
 * @return Status.
 */
int redp2p_connection_service(redp2p_connection *connection) {
    if (!connection || !connection->phase) return KC_REDP2P_ECLOSED;
    if (connection->phase == FAILED) return connection->failure;
    if (connection->phase == ESTABLISHED)
        return redp2p_connection_status(connection);
    uint64_t now;
    redp2p_index_target target;
    int rc = budget(connection, &now, &target);
    if (rc) return fail(connection, rc);
    if (connection->publication) {
        rc = redp2p_connection_update(connection,
            &connection->publication->registration);
        if (rc) return rc;
        if (!redp2p_publication_ready(connection->publication, now))
            return KC_REDP2P_NOT_FOUND;
    } else {
        rc = maintain_consumer(connection, now, &target);
        if (rc) return fail(connection, rc);
        rc = redp2p_connection_update(connection, &connection->pending.local);
        if (rc) return rc;
    }
    rc = budget(connection, &now, &target);
    if (rc) return fail(connection, rc);
    if (connection->phase == ROUTE) {
        rc = establish(connection, now);
        if (!rc) return KC_REDP2P_OK;
        if (rc == KC_REDP2P_NOT_FOUND) return rc;
        return fail(connection, rc);
    }
    if (now < connection->next_at) return KC_REDP2P_NOT_FOUND;
    connection->next_at = now + SIGNAL_INTERVAL;
    if (connection->phase == CON_POST || connection->phase == PUB_POST) {
        rc = post_candidates(connection, &target);
        if (rc == KC_REDP2P_EBUSY) return KC_REDP2P_NOT_FOUND;
    } else if (connection->phase == CON_TAKE ||
        connection->phase == PUB_TAKE) {
        rc = take_candidates(connection, &target);
        if (rc == KC_REDP2P_EBUSY) return KC_REDP2P_NOT_FOUND;
    } else if (connection->phase == ENROLL) rc = advance_enrollment(connection);
    else rc = KC_REDP2P_EPROTO;
    if (rc && rc != KC_REDP2P_NOT_FOUND) return fail(connection, rc);
    return KC_REDP2P_NOT_FOUND;
}

/**
 * Schedule pending signaling and mapping without spinning on a route that
 * still awaits authenticated observations or a suspended publication.
 * @return Absolute monotonic deadline.
 */
uint64_t redp2p_connection_deadline(const redp2p_connection *connection,
    uint64_t now) {
    if (!connection || connection->phase == ESTABLISHED) return UINT64_MAX;
    if (!connection->phase || connection->phase == FAILED) return now;
    uint64_t at = connection->expires_at;
    if (connection->publication) {
        if (!redp2p_publication_ready(connection->publication, now))
            return at;
    } else {
        const redp2p_rendezvous *pending = &connection->pending;
        at = redp2p_deadline_min(at, pending->grant.stun_expires_at);
        at = redp2p_deadline_min(at, pending->grant.stun_renew_at);
        at = redp2p_deadline_min(at, connection->mapping.ready ?
            connection->mapping.collect_at : now);
        at = redp2p_deadline_min(at,
            redp2p_direct_deadline(pending->direct, now));
    }
    if (connection->phase == ROUTE) {
        redp2p_udp_endpoint endpoint;
        int rc = redp2p_sessions_endpoint(connection->sessions,
            connection->id, now, &endpoint);
        if (rc != KC_REDP2P_NOT_FOUND) return now;
    } else at = redp2p_deadline_min(at, connection->next_at);
    return at;
}

/**
 * Check the authenticated controller state without advancing it.
 * @return Nonzero when established.
 */
int redp2p_connection_ready(const redp2p_connection *connection) {
    return connection && connection->phase == ESTABLISHED &&
        connection->slot && redp2p_enrollment_ready(&connection->peer);
}

/**
 * Check live consent without touching signaling or STUN.
 * @return Status.
 */
int redp2p_connection_status(const redp2p_connection *connection) {
    if (!redp2p_connection_ready(connection)) return KC_REDP2P_ECLOSED;
    uint64_t now;
    int rc = clock_ms(&now);
    redp2p_udp_endpoint endpoint;
    return rc ? rc : redp2p_sessions_endpoint(connection->sessions,
        connection->id, now, &endpoint);
}

/**
 * Gate outgoing protected traffic on establishment and current consent.
 * @return Status.
 */
int redp2p_connection_send(redp2p_connection *connection, uint8_t kind,
    const void *body, size_t length) {
    if (!redp2p_connection_ready(connection)) return KC_REDP2P_ECLOSED;
    uint64_t now;
    int rc = clock_ms(&now);
    return rc ? rc : redp2p_sessions_send(connection->sessions,
        connection->id, kind, body, length, now);
}

/**
 * Release controller-owned state without closing shared resources.
 * @return Status.
 */
int redp2p_connection_close(redp2p_connection *connection) {
    if (!connection) return KC_REDP2P_EINVAL;
    int rc = release(connection);
    if (!connection->slot && !connection->peer.remote &&
        !connection->pending.grant.remote) {
        if (!rc) rc = connection->retirement;
        memset(connection, 0, sizeof(*connection));
    } else {
        connection->phase = FAILED;
        connection->failure = rc ? rc : KC_REDP2P_EAUTH;
    }
    return rc;
}
