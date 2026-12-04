/**
 * route.c - Authenticated direct peer paths.
 * Summary: Bind protected challenge responses to their UDP destinations.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "route.h"
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <stdio.h>
#endif

/**
 * Obtain a fresh challenge from the operating system.
 * @return Status.
 */
static int random_token(uint8_t token[REDP2P_RECORD_TOKEN]) {
#ifdef _WIN32
    if (BCryptGenRandom(NULL, token, REDP2P_RECORD_TOKEN,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG)) return KC_REDP2P_ENET;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return KC_REDP2P_ENET;
    size_t n = fread(token, 1, REDP2P_RECORD_TOKEN, f);
    fclose(f);
    if (n != REDP2P_RECORD_TOKEN) return KC_REDP2P_ENET;
#endif
    return KC_REDP2P_OK;
}

/**
 * Compare numeric endpoints already in canonical form.
 * @return Nonzero for the same endpoint.
 */
static int same(const redp2p_udp_endpoint *a,
    const redp2p_udp_endpoint *b) {
    return a->port == b->port && !strncmp(a->host, b->host, sizeof(a->host));
}

/**
 * Validate and canonicalize an eligible endpoint on the socket family.
 * @return Status.
 */
static int canonical(redp2p_route *route, const redp2p_udp_endpoint *in,
    redp2p_udp_endpoint *out) {
    redp2p_registration address = {0};
    redp2p_udp_endpoint local;
    int rc = redp2p_candidate_add(&address, in, REDP2P_HOST);
    if (rc) return rc;
    rc = redp2p_candidate_endpoint(&address.candidates[0], out);
    if (rc) return rc;
    rc = redp2p_direct_local(route->direct, &local);
    if (rc) return rc;
    if (!!strchr(local.host, ':') != !!strchr(out->host, ':'))
        return KC_REDP2P_EINVAL;
    return KC_REDP2P_OK;
}

/**
 * Check whether the borrowed credential remains usable.
 * @return Status.
 */
static int live(const redp2p_route *route) {
    return route && route->direct && redp2p_enrollment_ready(route->peer) ?
        KC_REDP2P_OK : KC_REDP2P_ECLOSED;
}

/**
 * Compute a bounded monotonic deadline.
 * @return Saturated timestamp.
 */
static uint64_t deadline(uint64_t now, unsigned duration) {
    return UINT64_MAX - now < duration ? UINT64_MAX : now + duration;
}

/**
 * Query current consent, independent of the original enrollment deadline.
 * @return Status.
 */
int redp2p_route_status(const redp2p_route *route, uint64_t now) {
    int rc = live(route);
    if (rc) return rc;
    if (route->failure) return route->failure;
    if (!route->endpoint.port)
        return now >= route->expires ? KC_REDP2P_ETIMEOUT :
            KC_REDP2P_NOT_FOUND;
    return now < route->consent_until ? KC_REDP2P_OK : KC_REDP2P_ETIMEOUT;
}

/**
 * Latch terminal consent expiry before any further route operation.
 * @return Status.
 */
static int consent(redp2p_route *route, uint64_t now) {
    int rc = redp2p_route_status(route, now);
    if (rc == KC_REDP2P_ETIMEOUT && route && route->endpoint.port) {
        route->failure = rc;
        memset(route->checks, 0, sizeof(route->checks));
    }
    return rc;
}

/**
 * Protect and queue one datagram on the existing shared socket.
 * @return Status.
 */
static int send_record(redp2p_route *route,
    const redp2p_udp_endpoint *destination, uint8_t kind,
    const void *body, size_t length, uint64_t expires) {
    if (!route->endpoint.port &&
        (route->budget.packets >= REDP2P_PROBE_ATTEMPT_PACKETS ||
            route->budget.bytes >= REDP2P_PROBE_ATTEMPT_BYTES))
        return KC_REDP2P_EBUSY;
    uint8_t buffer[REDP2P_RECORD_SAFE_UDP];
    void *wire = buffer;
    size_t size = 0;
    int rc;
    if (length <= redp2p_record_stream_mtu(route->peer))
        rc = redp2p_record_pack(route->peer, kind, body, length,
            wire, sizeof(buffer), &size);
    else rc = redp2p_record_seal(route->peer, kind, body, length,
        &wire, &size);
    if (!rc) {
        if (route->endpoint.port)
            rc = redp2p_direct_send_until(route->direct, destination,
                wire, size, expires);
        else
            rc = redp2p_direct_probe(route->direct, destination, wire, size,
                &route->budget, route->peer->remote, expires);
    }
    if (wire != buffer) free(wire);
    return rc;
}

/**
 * Check the durable relationship at route authorization boundaries.
 * @return Status; fail closed on a removed or unreadable relationship.
 */
static int relationship_live(const redp2p_enrollment *peer) {
    kc_pact_entry_t relationship;
    return kc_pact_get(peer->trust, peer->remote, &relationship) ==
        KC_PACT_OK && relationship.state == KC_PACT_CONFIRMED &&
        !strcmp(relationship.local_uid, peer->local) ?
        KC_REDP2P_OK : KC_REDP2P_EAUTH;
}

/**
 * Initialize a pending route without trusting any candidate.
 * @return Status.
 */
int redp2p_route_open(redp2p_route *route, redp2p_direct *direct,
    redp2p_enrollment *peer, uint64_t now) {
    if (!route || route->direct || !direct ||
        !redp2p_enrollment_ready(peer)) return KC_REDP2P_EINVAL;
    if (now >= peer->expires_at) return KC_REDP2P_ETIMEOUT;
    if (relationship_live(peer)) return KC_REDP2P_EAUTH;
    memset(route, 0, sizeof(*route));
    route->direct = direct;
    route->peer = peer;
    route->expires = peer->expires_at;
    return KC_REDP2P_OK;
}

/**
 * Queue an independent expiring challenge to one candidate.
 * @return Status.
 */
int redp2p_route_probe(redp2p_route *route,
    const redp2p_udp_endpoint *destination, uint64_t now) {
    int rc = live(route);
    if (rc) return rc;
    if (route->endpoint.port) return KC_REDP2P_EEXIST;
    if (now >= route->expires) return KC_REDP2P_ETIMEOUT;
    redp2p_route_check next = {0};
    rc = canonical(route, destination, &next.endpoint);
    if (rc) return rc;
    if (!redp2p_candidate_destination(route->direct, &next.endpoint))
        return KC_REDP2P_EINVAL;
    size_t slot = REDP2P_ROUTE_LIMIT;
    for (size_t i = 0; i < REDP2P_ROUTE_LIMIT; ++i) {
        redp2p_route_check *check = &route->checks[i];
        if (check->expires > now) {
            if (same(&check->endpoint, &next.endpoint))
                return KC_REDP2P_EBUSY;
        } else if (slot == REDP2P_ROUTE_LIMIT) slot = i;
    }
    if (slot == REDP2P_ROUTE_LIMIT) return KC_REDP2P_EFULL;
    rc = random_token(next.token);
    if (rc) return rc;
    uint64_t left = route->expires - now;
    next.expires = now + (left < REDP2P_ROUTE_CHALLENGE_MS ?
        left : REDP2P_ROUTE_CHALLENGE_MS);
    rc = send_record(route, &next.endpoint, REDP2P_RECORD_CHALLENGE,
        next.token, sizeof(next.token), next.expires);
    if (!rc) route->checks[slot] = next;
    return rc;
}

/**
 * Maintain one outstanding consent challenge on the selected endpoint.
 * Temporary pressure or loss permits retry within the current lease.
 * @return Status.
 */
int redp2p_route_service(redp2p_route *route, uint64_t now) {
    int rc = consent(route, now);
    if (rc) return rc;
    if (now < route->consent_due || route->checks[0].expires > now)
        return KC_REDP2P_OK;
    rc = relationship_live(route->peer);
    if (rc) {
        route->failure = rc;
        return rc;
    }
    redp2p_route_check next = {0};
    next.endpoint = route->endpoint;
    next.expires = deadline(now, REDP2P_ROUTE_CHALLENGE_MS);
    if (next.expires > route->consent_until)
        next.expires = route->consent_until;
    rc = random_token(next.token);
    if (!rc) rc = send_record(route, &next.endpoint,
        REDP2P_RECORD_CHALLENGE, next.token, sizeof(next.token),
        next.expires);
    if (rc == KC_REDP2P_EBUSY || rc == KC_REDP2P_ENOMEM ||
        rc == KC_REDP2P_ETIMEOUT) {
        route->consent_due = deadline(now, REDP2P_CONSENT_RETRY);
        return KC_REDP2P_OK;
    }
    if (rc) {
        route->failure = rc;
        return rc;
    }
    route->checks[0] = next;
    route->consent_due = next.expires;
    return KC_REDP2P_OK;
}

/**
 * Check a response against the exact destination and its live token.
 * @return Status.
 */
static int response(redp2p_route *route,
    const redp2p_udp_endpoint *source, const void *token, uint64_t now) {
    if (route->endpoint.port &&
        (!same(&route->endpoint, source) || now >= route->consent_until))
        return KC_REDP2P_EAUTH;
    for (size_t i = 0; i < REDP2P_ROUTE_LIMIT; ++i) {
        redp2p_route_check *check = &route->checks[i];
        if (check->expires > now && same(&check->endpoint, source) &&
            !memcmp(check->token, token, REDP2P_RECORD_TOKEN)) {
            int rc = relationship_live(route->peer);
            if (rc) {
                route->failure = rc;
                return rc;
            }
            route->endpoint = *source;
            route->consent_until = deadline(now, REDP2P_CONSENT_MS);
            route->consent_due = deadline(now, REDP2P_CONSENT_INTERVAL);
            memset(route->checks, 0, sizeof(route->checks));
            return KC_REDP2P_OK;
        }
    }
    return KC_REDP2P_EAUTH;
}

/**
 * Authenticate traffic and require return reachability before delivery.
 * @return Status.
 */
int redp2p_route_input_into(redp2p_route *route,
    const redp2p_udp_endpoint *source, const void *wire, size_t size,
    uint64_t now, uint8_t *kind, void **body, size_t *length,
    void *scratch, size_t capacity) {
    if (!kind || !body || !length) return KC_REDP2P_EINVAL;
    *kind = 0;
    *body = NULL;
    *length = 0;
    int rc = consent(route, now);
    if (rc && rc != KC_REDP2P_NOT_FOUND) return rc;
    if (!route->endpoint.port && size > REDP2P_PROBE_PACKET_MAX)
        return KC_REDP2P_ETOOBIG;
    redp2p_udp_endpoint endpoint;
    if (route->endpoint.port && source && same(&route->endpoint, source))
        endpoint = route->endpoint;
    else {
        rc = canonical(route, source, &endpoint);
        if (rc) return rc;
        if (route->endpoint.port && !same(&route->endpoint, &endpoint))
            return KC_REDP2P_EAUTH;
    }
    if (!route->endpoint.port &&
        !redp2p_candidate_destination(route->direct, &endpoint))
        return KC_REDP2P_EAUTH;
    if (!wire || size < REDP2P_RECORD_HEADER + KC_PACT_SESSION_OVERHEAD)
        return KC_REDP2P_EPROTO;
    uint8_t candidate_type = ((const uint8_t *)wire)[REDP2P_RECORD_HEADER - 1];
    if (candidate_type >= REDP2P_RECORD_FLOW_OPEN &&
        candidate_type <= REDP2P_RECORD_FLOW_RESET && !route->peer->mux)
        return KC_REDP2P_EAUTH;
    if (!route->endpoint.port) {
        if (candidate_type == REDP2P_RECORD_CHALLENGE &&
            (route->budget.packets >= REDP2P_PROBE_ATTEMPT_PACKETS ||
                route->budget.bytes >= REDP2P_PROBE_ATTEMPT_BYTES))
            return KC_REDP2P_EBUSY;
        if (candidate_type != REDP2P_RECORD_CHALLENGE &&
            candidate_type != REDP2P_RECORD_RESPONSE) return KC_REDP2P_EAUTH;
    }
    if (candidate_type == REDP2P_RECORD_RESPONSE) {
        int pending = 0;
        for (size_t i = 0; i < REDP2P_ROUTE_LIMIT; ++i)
            if (route->checks[i].expires > now &&
                same(&route->checks[i].endpoint, &endpoint)) pending = 1;
        if (!pending) return KC_REDP2P_EAUTH;
    }
    uint8_t type = 0;
    void *plain = NULL;
    size_t n = 0;
    rc = redp2p_record_read_into(route->peer, wire, size, &type, &plain, &n,
        scratch, capacity);
    if (rc) return rc;
    if (type == REDP2P_RECORD_CHALLENGE) {
        uint64_t expires = deadline(now, REDP2P_ROUTE_CHALLENGE_MS);
        uint64_t limit = route->endpoint.port ? route->consent_until :
            route->expires;
        if (expires > limit) expires = limit;
        rc = send_record(route, &endpoint, REDP2P_RECORD_RESPONSE,
            plain, n, expires);
    } else if (type == REDP2P_RECORD_RESPONSE)
        rc = response(route, &endpoint, plain, now);
    else if (route->endpoint.port) {
        *kind = type;
        *body = plain;
        *length = n;
        return KC_REDP2P_OK;
    } else rc = KC_REDP2P_EAUTH;
    if (plain != scratch) free(plain);
    return rc ? rc : KC_REDP2P_NOT_FOUND;
}

/**
 * Open route traffic into independently owned storage when applicable.
 * @return Status.
 */
int redp2p_route_input(redp2p_route *route,
    const redp2p_udp_endpoint *source, const void *wire, size_t size,
    uint64_t now, uint8_t *kind, void **body, size_t *length) {
    return redp2p_route_input_into(route, source, wire, size, now, kind,
        body, length, NULL, 0);
}

/**
 * Return only a path that passed the authenticated response check.
 * @return Status.
 */
int redp2p_route_endpoint(const redp2p_route *route,
    redp2p_udp_endpoint *out) {
    if (!out) return KC_REDP2P_EINVAL;
    memset(out, 0, sizeof(*out));
    int rc = live(route);
    if (rc) return rc;
    if (!route->endpoint.port) return KC_REDP2P_NOT_FOUND;
    *out = route->endpoint;
    return KC_REDP2P_OK;
}

/**
 * Send only permitted application or close records to the verified path.
 * @return Status.
 */
int redp2p_route_send(redp2p_route *route, uint8_t kind,
    const void *body, size_t length, uint64_t now) {
    int rc = consent(route, now);
    if (rc == KC_REDP2P_NOT_FOUND) return KC_REDP2P_EAUTH;
    if (rc) return rc;
    if (kind != REDP2P_RECORD_PAYLOAD && kind != REDP2P_RECORD_CLOSE &&
        (kind < REDP2P_RECORD_FLOW_OPEN || kind > REDP2P_RECORD_FLOW_RESET ||
            !route->peer->mux))
        return KC_REDP2P_EINVAL;
    rc = send_record(route, &route->endpoint, kind, body, length,
        route->consent_until);
    if (rc == KC_REDP2P_ETIMEOUT) route->failure = rc;
    return rc;
}

/**
 * Discard route state without changing borrowed resource ownership.
 * @return void.
 */
void redp2p_route_close(redp2p_route *route) {
    if (route) memset(route, 0, sizeof(*route));
}
