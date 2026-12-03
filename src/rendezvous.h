/**
 * rendezvous.h - Consumer discovery and index signaling.
 * Summary: Manage independent pending consumer relationships.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_RENDEZVOUS_H
#define REDP2P_RENDEZVOUS_H

#include "index-client.h"
#include "transport.h"

#define REDP2P_SIGNAL_MAX 2048u
#define REDP2P_PENDING_MS 30000u

typedef struct {
    redp2p_index_target target;
    redp2p_registration publisher;
    redp2p_registration local;
    redp2p_direct *direct;
    redp2p_index_grant grant;
    char connection[33];
    uint64_t expires_at;
    unsigned timeout;
    int active;
} redp2p_rendezvous;

/**
 * Resolve an active publisher and validate its returned descriptor.
 * Protocol zero accepts the advertised mode; other values must match it.
 * @return Public status.
 */
int redp2p_discover(const redp2p_index_target *target, const char *id,
    int protocol, redp2p_registration *publisher);

/**
 * Discover and activate an independent pending consumer relationship.
 * Initialize pending to zero. Trust, direct and CA bytes remain borrowed.
 * @return Public status; no direct peer channel has been established.
 */
int redp2p_rendezvous_open(redp2p_rendezvous *pending,
    const redp2p_index_target *target, kc_pact_t *trust,
    redp2p_direct *direct, const char *id, int protocol, int has_secret);

/**
 * Post one opaque signaling record using either participant's grant.
 * @return Public status; EBUSY means the mailbox has not been drained.
 */
int redp2p_signal_post(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection,
    const void *data, size_t size);

/**
 * Take one opaque signaling record using either participant's grant.
 * Release successful output with kc_pact_free.
 * @return Public status; NOT_FOUND means no record is available.
 */
int redp2p_signal_take(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection,
    void **body, size_t *length);

/**
 * Retire one pending slot using its own or its publisher's grant.
 * @return Public status.
 */
int redp2p_signal_cancel(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection);

/**
 * Send an opaque record before the consumer rendezvous deadline.
 * @return Public status.
 */
int redp2p_rendezvous_post(redp2p_rendezvous *pending,
    const void *data, size_t size);

/**
 * Receive an available record before the consumer rendezvous deadline.
 * Release successful output with kc_pact_free.
 * @return Public status.
 */
int redp2p_rendezvous_take(redp2p_rendezvous *pending,
    void **body, size_t *length);

/**
 * Retire the pending slot and revoke its local index credential.
 * Call after peer establishment, cancellation or failure.
 * @return Public status; failed local revocation can be retried.
 */
int redp2p_rendezvous_close(redp2p_rendezvous *pending);

#endif
