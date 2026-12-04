/**
 * session.c - Pending direct session dispatch.
 * Summary: Schedule authenticated path checks and isolate pending routes.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "session.h"
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#define PROBE_INTERVAL 250u
#define PROBE_RETRY 25u
#define PROBE_BUDGET 16u

typedef struct {
    char connection[33];
    redp2p_candidate_paths paths;
    redp2p_udp_endpoint targets[REDP2P_CANDIDATES];
    size_t count;
    size_t cursor;
    uint64_t expires;
    uint64_t next;
    redp2p_route route;
    int failure;
} pending_session;

struct redp2p_sessions {
    redp2p_direct *direct;
    uint8_t role;
    uint8_t family;
    size_t capacity;
    size_t cursor;
    pending_session items[];
};

typedef struct {
    redp2p_sessions *sessions;
    uint64_t now;
    uint64_t started;
    redp2p_session_fn receive;
    void *context;
} dispatch_context;

/**
 * Check the exact lowercase hexadecimal connection identifier.
 * @return Nonzero for a valid connection ID.
 */
static int valid_id(const char *connection) {
    if (!connection || strlen(connection) != 32) return 0;
    for (size_t i = 0; i < 32; ++i) {
        char c = connection[i];
        if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f'))
            return 0;
    }
    return connection[32] == 0;
}

/**
 * Add a bounded delay without overflowing the timestamp.
 * @return Saturated deadline.
 */
static uint64_t deadline(uint64_t now, unsigned delay) {
    return UINT64_MAX - now < delay ? UINT64_MAX : now + delay;
}

/**
 * Read monotonic time for elapsed dispatch accounting.
 * @return Status.
 */
static int dispatch_clock(uint64_t *now) {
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
 * Include time spent in earlier receive callbacks in the owner's timestamp.
 * @return Status.
 */
static int dispatch_now(const dispatch_context *dispatch, uint64_t *now) {
    uint64_t current;
    int rc = dispatch_clock(&current);
    if (rc) return rc;
    if (current < dispatch->started) return KC_REDP2P_ENET;
    uint64_t elapsed = current - dispatch->started;
    *now = UINT64_MAX - dispatch->now < elapsed ?
        UINT64_MAX : dispatch->now + elapsed;
    return KC_REDP2P_OK;
}

/**
 * Find an existing slot without allocating or changing state.
 * @return Slot index, or table capacity when absent.
 */
static size_t find(const redp2p_sessions *sessions, const char *connection) {
    for (size_t i = 0; i < sessions->capacity; ++i) {
        const pending_session *item = &sessions->items[i];
        if (item->connection[0] &&
            !strcmp(item->connection, connection)) return i;
    }
    return sessions->capacity;
}

/**
 * Compare canonical numeric endpoints.
 * @return Nonzero for the same endpoint.
 */
static int same_endpoint(const redp2p_udp_endpoint *a,
    const redp2p_udp_endpoint *b) {
    return a->port == b->port && !strcmp(a->host, b->host);
}

/**
 * Allocate only the owner-selected bounded table.
 * @return Status.
 */
int redp2p_sessions_open(redp2p_sessions **out, redp2p_direct *direct,
    uint8_t role, size_t capacity) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!direct || !capacity || capacity > REDP2P_SESSION_LIMIT ||
        (role != REDP2P_SESSION_PUBLISHER &&
        role != REDP2P_SESSION_CONSUMER)) return KC_REDP2P_EINVAL;
    redp2p_udp_endpoint local;
    int status = redp2p_direct_local(direct, &local);
    if (status) return status;
    redp2p_sessions *sessions = calloc(1, sizeof(*sessions) +
        capacity * sizeof(pending_session));
    if (!sessions) return KC_REDP2P_ENOMEM;
    sessions->direct = direct;
    sessions->role = role;
    sessions->family = strchr(local.host, ':') ? 6 : 4;
    sessions->capacity = capacity;
    *out = sessions;
    return KC_REDP2P_OK;
}

/**
 * Return the session owner's borrowed UDP transport.
 * @return Borrowed socket or NULL.
 */
redp2p_direct *redp2p_sessions_direct(redp2p_sessions *sessions) {
    return sessions ? sessions->direct : NULL;
}

/**
 * Restrict advertised and authenticated observed destinations to local
 * addresses or the verified public IP. A changed UDP source port on
 * that IP can be tested only after a protected challenge.
 * @return Nonzero when eligible for pre-verification traffic.
 */
static int destination_provenance(const pending_session *item,
    const redp2p_udp_endpoint *endpoint) {
    redp2p_registration address = {0};
    if (redp2p_candidate_add(&address, endpoint, REDP2P_HOST)) return 0;
    const redp2p_candidate *source = &address.candidates[0];
    if (redp2p_candidate_local(source)) return 1;
    const redp2p_registration *remote = &item->paths.advertised;
    for (size_t i = 0; i < remote->count; ++i) {
        const redp2p_candidate *candidate = &remote->candidates[i];
        if (candidate->type == REDP2P_REFLEXIVE &&
            candidate->family == source->family &&
            !memcmp(candidate->address, source->address, 16)) return 1;
    }
    return 0;
}

/**
 * Check provenance and current local eligibility before accepting evidence.
 * The transport independently checks eligibility immediately before send.
 * @return Nonzero when eligible.
 */
static int destination_allowed(const redp2p_sessions *sessions,
    const pending_session *item, const redp2p_udp_endpoint *endpoint) {
    return destination_provenance(item, endpoint) &&
        redp2p_candidate_destination(sessions->direct, endpoint);
}

/**
 * Validate and prepare a snapshot without mutating an existing session.
 * @return Status.
 */
static int prepare(const redp2p_sessions *sessions,
    const redp2p_registration *remote, pending_session *next) {
    uint8_t wire[REDP2P_INTENT_MAX];
    size_t size;
    int status = redp2p_registration_encode(remote, wire, sizeof(wire),
        &size);
    if (status) return status;
    next->paths.advertised = *remote;
    for (size_t i = 0; i < remote->count; ++i) {
        const redp2p_candidate *candidate = &remote->candidates[i];
        if (candidate->family != sessions->family) continue;
        if (candidate->type == REDP2P_HOST &&
            (!redp2p_candidate_local(candidate) ||
                candidate->port != remote->port)) continue;
        status = redp2p_candidate_endpoint(candidate,
            &next->targets[next->count]);
        if (status) return status;
        ++next->count;
    }
    return KC_REDP2P_OK;
}

/**
 * Install one authorized pending snapshot and its compatible targets.
 * @return Status.
 */
int redp2p_sessions_add(redp2p_sessions *sessions, const char *connection,
    const redp2p_registration *remote, uint64_t now, unsigned timeout) {
    if (!sessions || !valid_id(connection) || !remote || !timeout ||
        timeout > REDP2P_PENDING_MS) return KC_REDP2P_EINVAL;
    if (find(sessions, connection) != sessions->capacity)
        return KC_REDP2P_EEXIST;
    size_t slot = sessions->capacity;
    for (size_t i = 0; i < sessions->capacity; ++i) {
        if (!sessions->items[i].connection[0]) {
            slot = i;
            break;
        }
    }
    if (slot == sessions->capacity) return KC_REDP2P_EFULL;
    pending_session next = {0};
    int status = prepare(sessions, remote, &next);
    if (status) return status;
    memcpy(next.connection, connection, sizeof(next.connection));
    next.expires = deadline(now, timeout);
    next.next = now;
    sessions->items[slot] = next;
    return KC_REDP2P_OK;
}

/**
 * Attach the ready credential to its authorized pending slot.
 * @return Status.
 */
int redp2p_sessions_attach(redp2p_sessions *sessions, const char *connection,
    redp2p_enrollment *peer, uint64_t now) {
    if (!sessions || !valid_id(connection) ||
        !redp2p_enrollment_ready(peer)) return KC_REDP2P_EINVAL;
    size_t slot = find(sessions, connection);
    if (slot == sessions->capacity) return KC_REDP2P_NOT_FOUND;
    pending_session *item = &sessions->items[slot];
    if (item->failure) return item->failure;
    if (now >= item->expires || now >= peer->expires_at)
        return KC_REDP2P_ETIMEOUT;
    if (item->route.peer) return KC_REDP2P_EEXIST;
    if (strcmp(peer->connection, connection) ||
        strcmp(peer->publication, item->paths.advertised.id) ||
        peer->role != sessions->role) return KC_REDP2P_EAUTH;
    int rc = redp2p_route_open(&item->route, sessions->direct, peer, now);
    if (rc) return rc;
    if (peer->expires_at < item->expires) item->expires = peer->expires_at;
    item->route.expires = item->expires;
    item->cursor = 0;
    item->next = now;
    return KC_REDP2P_OK;
}

/**
 * Replace an authorized remote snapshot without extending its deadline.
 * @return Status.
 */
int redp2p_sessions_update(redp2p_sessions *sessions, const char *connection,
    const redp2p_registration *remote, uint64_t now) {
    if (!sessions || !valid_id(connection) || !remote ||
        !memchr(remote->id, 0, sizeof(remote->id))) return KC_REDP2P_EINVAL;
    size_t slot = find(sessions, connection);
    if (slot == sessions->capacity) return KC_REDP2P_NOT_FOUND;
    pending_session *item = &sessions->items[slot];
    if (item->failure) return item->failure;
    if (item->route.endpoint.port) return KC_REDP2P_EEXIST;
    if (now >= item->expires) return KC_REDP2P_ETIMEOUT;
    if (strcmp(item->paths.advertised.id, remote->id) ||
        item->paths.advertised.mode != remote->mode) return KC_REDP2P_EINVAL;
    if (redp2p_candidates_equal(&item->paths.advertised, remote))
        return KC_REDP2P_OK;
    pending_session next = {0};
    int status = prepare(sessions, remote, &next);
    if (status) return status;
    memcpy(next.connection, item->connection, sizeof(next.connection));
    next.expires = item->expires;
    next.next = now;
    next.route = item->route;
    memset(next.route.checks, 0, sizeof(next.route.checks));
    *item = next;
    return KC_REDP2P_OK;
}

/**
 * Clear provisional evidence after a local mapping or interface change.
 * @return void.
 */
void redp2p_sessions_invalidate(redp2p_sessions *sessions, uint64_t now) {
    if (!sessions) return;
    for (size_t i = 0; i < sessions->capacity; ++i) {
        pending_session *item = &sessions->items[i];
        if (!item->connection[0] || item->failure ||
            item->route.endpoint.port || now >= item->expires) continue;
        memset(item->route.checks, 0, sizeof(item->route.checks));
        item->paths.observed_count = 0;
        memset(item->paths.observed, 0, sizeof(item->paths.observed));
        item->cursor = 0;
        item->next = now;
    }
}

/**
 * Release one slot for reuse by authorized signaling.
 * @return Status.
 */
int redp2p_sessions_remove(redp2p_sessions *sessions,
    const char *connection) {
    if (!sessions || !valid_id(connection)) return KC_REDP2P_EINVAL;
    size_t slot = find(sessions, connection);
    if (slot == sessions->capacity) return KC_REDP2P_NOT_FOUND;
    memset(&sessions->items[slot], 0, sizeof(sessions->items[slot]));
    return KC_REDP2P_OK;
}

/**
 * Dispatch only an authenticated record belonging to an enrolled slot.
 * A successful pending challenge can introduce an eligible source for
 * a subsequent exact-endpoint check, but cannot select the route.
 * @return Status; NOT_FOUND also denotes consumed route control.
 */
int redp2p_sessions_input(redp2p_sessions *sessions,
    const redp2p_udp_endpoint *source, const void *data, size_t size,
    uint64_t now, redp2p_session_fn receive, void *context) {
    if (!sessions || !source || !data) return KC_REDP2P_EINVAL;
    char connection[33];
    int rc = redp2p_record_connection(data, size, connection);
    if (rc) return rc;
    size_t slot = find(sessions, connection);
    if (slot == sessions->capacity) return KC_REDP2P_NOT_FOUND;
    pending_session *item = &sessions->items[slot];
    if (item->failure) return item->failure;
    if (!item->route.endpoint.port && now >= item->expires)
        return KC_REDP2P_ETIMEOUT;
    if (!redp2p_enrollment_ready(item->route.peer)) return KC_REDP2P_EAUTH;
    if (!item->route.endpoint.port &&
        (size > REDP2P_PROBE_PACKET_MAX ||
            !destination_allowed(sessions, item, source)))
        return KC_REDP2P_EAUTH;
    uint8_t kind, scratch[REDP2P_RECORD_SAFE_UDP];
    void *body = NULL;
    size_t length = 0;
    rc = redp2p_route_input_into(&item->route, source, data, size,
        now, &kind, &body, &length, scratch, sizeof(scratch));
    if (!rc && receive)
        receive(item->connection, kind, body, length, context);
    if (rc == KC_REDP2P_NOT_FOUND && !item->route.endpoint.port) {
        size_t count = item->paths.observed_count;
        if (!redp2p_candidates_observe(&item->paths, source) &&
            item->paths.observed_count > count && now < item->next)
            item->next = now;
    }
    if (body != scratch) free(body);
    return rc;
}

/**
 * Ignore all non-record traffic and dispatch protected peer datagrams.
 * @return void.
 */
static void receive_record(const redp2p_udp_endpoint *source,
    const void *data, size_t size, void *context) {
    dispatch_context *dispatch = context;
    uint64_t now;
    if (dispatch_now(dispatch, &now)) return;
    (void)redp2p_sessions_input(dispatch->sessions, source, data, size,
        now, dispatch->receive, dispatch->context);
}

/**
 * Select an advertised or observed destination without duplicate probes.
 * @return Number of compatible distinct endpoints.
 */
static size_t destinations(const pending_session *item,
    redp2p_udp_endpoint out[REDP2P_ROUTE_LIMIT]) {
    size_t count = 0;
    for (size_t i = 0; i < item->count; ++i) out[count++] = item->targets[i];
    for (size_t i = 0; i < item->paths.observed_count; ++i) {
        const redp2p_udp_endpoint *source = &item->paths.observed[i];
        size_t j = 0;
        while (j < count && !same_endpoint(source, &out[j])) ++j;
        if (j == count && count < REDP2P_ROUTE_LIMIT) out[count++] = *source;
    }
    return count;
}

/**
 * Advance each eligible session at most once within the send budget.
 * @return Shared transport status.
 */
int redp2p_sessions_service(redp2p_sessions *sessions, uint64_t now,
    redp2p_session_fn receive, void *context) {
    if (!sessions) return KC_REDP2P_EINVAL;
    dispatch_context dispatch = {sessions, now, 0, receive, context};
    int status = dispatch_clock(&dispatch.started);
    if (status) return status;
    status = redp2p_direct_service(sessions->direct,
        receive_record, &dispatch);
    if (status) return status;
    status = dispatch_now(&dispatch, &now);
    if (status) return status;
    for (size_t i = 0; i < sessions->capacity; ++i) {
        pending_session *item = &sessions->items[i];
        if (!item->connection[0] || item->failure ||
            !item->route.endpoint.port) continue;
        int rc = redp2p_route_service(&item->route, now);
        if (rc) item->failure = rc;
    }
    size_t sent = 0;
    for (size_t i = 0; i < sessions->capacity && sent < PROBE_BUDGET; ++i) {
        pending_session *item = &sessions->items[sessions->cursor];
        sessions->cursor = (sessions->cursor + 1) % sessions->capacity;
        if (!item->connection[0] || item->failure ||
            !redp2p_enrollment_ready(item->route.peer) ||
            item->route.endpoint.port || now >= item->expires ||
            now < item->next) continue;
        redp2p_udp_endpoint candidates[REDP2P_ROUTE_LIMIT];
        size_t count = destinations(item, candidates);
        if (!count) continue;
        item->cursor %= count;
        ++sent;
        const redp2p_udp_endpoint *destination = &candidates[item->cursor];
        if (!destination_provenance(item, destination)) {
            item->cursor = (item->cursor + 1) % count;
            item->next = item->cursor ? now : deadline(now, PROBE_INTERVAL);
            continue;
        }
        status = redp2p_route_probe(&item->route, destination, now);
        if (status == KC_REDP2P_ENET || status == KC_REDP2P_EAUTH ||
            status == KC_REDP2P_ECLOSED) {
            item->failure = status;
            continue;
        }
        if (status == KC_REDP2P_ENOMEM) {
            item->next = deadline(now, PROBE_RETRY);
            continue;
        }
        item->cursor = (item->cursor + 1) % count;
        item->next = item->cursor ? now : deadline(now, PROBE_INTERVAL);
    }
    return KC_REDP2P_OK;
}

/**
 * Schedule remaining round-robin probes and active consent checks.
 * Pending connection expiry is handled by its owning controller.
 * @return Absolute monotonic deadline.
 */
uint64_t redp2p_sessions_deadline(const redp2p_sessions *sessions,
    uint64_t now) {
    uint64_t at = UINT64_MAX;
    if (!sessions) return at;
    for (size_t i = 0; i < sessions->capacity; ++i) {
        const pending_session *item = &sessions->items[i];
        if (!item->connection[0] || item->failure) continue;
        if (item->route.endpoint.port) {
            uint64_t due = item->route.consent_due;
            if (due < item->route.checks[0].expires)
                due = item->route.checks[0].expires;
            at = redp2p_deadline_min(at, due);
            at = redp2p_deadline_min(at, item->route.consent_until);
        } else if (now < item->expires &&
            redp2p_enrollment_ready(item->route.peer) &&
            (item->count || item->paths.observed_count)) {
            at = redp2p_deadline_min(at, item->next);
        }
    }
    return at;
}

/**
 * Copy the advertised and authenticated source evidence.
 * @return Status.
 */
int redp2p_sessions_paths(const redp2p_sessions *sessions,
    const char *connection, uint64_t now, redp2p_candidate_paths *out) {
    if (!out) return KC_REDP2P_EINVAL;
    memset(out, 0, sizeof(*out));
    if (!sessions || !valid_id(connection)) return KC_REDP2P_EINVAL;
    size_t slot = find(sessions, connection);
    if (slot == sessions->capacity) return KC_REDP2P_NOT_FOUND;
    const pending_session *item = &sessions->items[slot];
    if (now >= item->expires) return KC_REDP2P_ETIMEOUT;
    *out = item->paths;
    return KC_REDP2P_OK;
}

/**
 * Return the selected authenticated endpoint, never a provisional source.
 * @return Status.
 */
int redp2p_sessions_endpoint(const redp2p_sessions *sessions,
    const char *connection, uint64_t now, redp2p_udp_endpoint *out) {
    if (!out) return KC_REDP2P_EINVAL;
    memset(out, 0, sizeof(*out));
    if (!sessions || !valid_id(connection)) return KC_REDP2P_EINVAL;
    size_t slot = find(sessions, connection);
    if (slot == sessions->capacity) return KC_REDP2P_NOT_FOUND;
    const pending_session *item = &sessions->items[slot];
    if (item->failure) return item->failure;
    if (!item->route.endpoint.port && now >= item->expires)
        return KC_REDP2P_ETIMEOUT;
    if (!item->route.peer) return KC_REDP2P_NOT_FOUND;
    int rc = redp2p_route_status(&item->route, now);
    return rc ? rc : redp2p_route_endpoint(&item->route, out);
}

/**
 * Send only through the authenticated route of an existing session.
 * @return Status.
 */
int redp2p_sessions_send(redp2p_sessions *sessions, const char *connection,
    uint8_t kind, const void *body, size_t length, uint64_t now) {
    if (!sessions || !valid_id(connection)) return KC_REDP2P_EINVAL;
    size_t slot = find(sessions, connection);
    if (slot == sessions->capacity) return KC_REDP2P_NOT_FOUND;
    pending_session *item = &sessions->items[slot];
    if (item->failure) return item->failure;
    if (!item->route.endpoint.port) return KC_REDP2P_EAUTH;
    int rc = redp2p_route_send(&item->route, kind, body, length, now);
    if (rc == KC_REDP2P_ETIMEOUT) item->failure = rc;
    return rc;
}

/**
 * Release all pending state without owning the UDP transport.
 * @return void.
 */
void redp2p_sessions_close(redp2p_sessions *sessions) {
    free(sessions);
}
