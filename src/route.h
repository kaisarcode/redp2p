/**
 * route.h - Authenticated direct peer paths.
 * Summary: Verify endpoint reachability before accepting peer traffic.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_ROUTE_H
#define REDP2P_ROUTE_H

#include "candidate.h"
#include "record.h"

#define REDP2P_ROUTE_LIMIT (2u * REDP2P_CANDIDATES)
#define REDP2P_ROUTE_CHALLENGE_MS 1000u
#define REDP2P_CONSENT_MS 15000u
#define REDP2P_CONSENT_INTERVAL 5000u
#define REDP2P_CONSENT_RETRY 250u

typedef struct {
    redp2p_udp_endpoint endpoint;
    uint64_t expires;
    uint8_t token[REDP2P_RECORD_TOKEN];
} redp2p_route_check;

typedef struct {
    redp2p_direct *direct;
    redp2p_enrollment *peer;
    redp2p_probe_attempt budget;
    uint64_t expires;
    uint64_t consent_until;
    uint64_t consent_due;
    int failure;
    redp2p_udp_endpoint endpoint;
    redp2p_route_check checks[REDP2P_ROUTE_LIMIT];
} redp2p_route;

/**
 * Initialize one route on a borrowed transport and ready enrollment.
 * The owner supplies monotonic timestamps and serializes all peer access.
 * The original enrollment deadline bounds establishment.
 * @return Status.
 */
int redp2p_route_open(redp2p_route *route, redp2p_direct *direct,
    redp2p_enrollment *peer, uint64_t now);

/**
 * Queue a fresh challenge to one advertised or authenticated source.
 * A live outstanding challenge to the same endpoint is not replaced.
 * @return Status; an entropy failure never queues a challenge.
 */
int redp2p_route_probe(redp2p_route *route,
    const redp2p_udp_endpoint *destination, uint64_t now);

/**
 * Handle a protected record on the exact observed numeric source.
 * Only a matching live response establishes a route. A successfully
 * answered challenge or selected response returns NOT_FOUND; payload
 * and close return OK only from the verified endpoint. Release returned
 * bodies with kc_pact_free.
 * @return Status.
 */
int redp2p_route_input(redp2p_route *route,
    const redp2p_udp_endpoint *source, const void *wire, size_t size,
    uint64_t now, uint8_t *kind, void **body, size_t *length);

/**
 * Deliver lawful traffic using caller scratch space for ordinary records.
 * @return Status; free a non-NULL body only if it differs from scratch.
 */
int redp2p_route_input_into(redp2p_route *route,
    const redp2p_udp_endpoint *source, const void *wire, size_t size,
    uint64_t now, uint8_t *kind, void **body, size_t *length,
    void *scratch, size_t capacity);

/**
 * Query the selected route's current consent without sending.
 * @return OK, NOT_FOUND while pending, or terminal status.
 */
int redp2p_route_status(const redp2p_route *route, uint64_t now);

/**
 * Advance periodic consent checks on the selected endpoint only.
 * An expired consent is terminal and cannot be renewed.
 * @return Status.
 */
int redp2p_route_service(redp2p_route *route, uint64_t now);

/**
 * Copy the selected endpoint; callers check current consent separately.
 * @return Status.
 */
int redp2p_route_endpoint(const redp2p_route *route,
    redp2p_udp_endpoint *out);

/**
 * Send a protected payload or close to the verified endpoint.
 * Application admission remains the owning runtime's responsibility.
 * @return Status.
 */
int redp2p_route_send(redp2p_route *route, uint8_t kind,
    const void *body, size_t length, uint64_t now);

/**
 * Discard outstanding challenges and the selected endpoint.
 * Does not close the transport, revoke the peer or reset replay counters.
 * @return void.
 */
void redp2p_route_close(redp2p_route *route);

#endif
