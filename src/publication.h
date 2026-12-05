/**
 * publication.h - Publisher registration lifecycle.
 * Summary: Maintain one publication and retrieve independent pending work.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_PUBLICATION_H
#define REDP2P_PUBLICATION_H

#include "index-client.h"
#include "watch-client.h"
#include "transport.h"
#include "candidate.h"

#define REDP2P_POLL_MAX 4

typedef struct {
    size_t count;
    char ids[REDP2P_POLL_MAX][KC_REDP2P_ID_MAX + 1];
} redp2p_pending_batch;

typedef struct {
    const redp2p_index_target *target;
    const char *password;
    kc_pact_t *trust;
    redp2p_direct *direct;
    redp2p_registration registration;
    redp2p_candidate_state candidates;
    redp2p_index_grant grant;
    uint64_t renew_at;
    uint64_t expires_at;
    uint64_t poll_at;
    uint64_t watch_at;
    unsigned watch_failures;
    redp2p_watch *watch;
    void (*watch_wake)(void *);
    void *watch_context;
    int watch_drain;
    uint64_t stun_retry_at;
    uint64_t recover_at;
    unsigned failures;
    int recovering;
    int closing;
    int suspended;
    int dirty;
    int terminal;
} redp2p_publication;

/**
 * Register and activate a publication using already bound UDP candidates.
 * Target, trust and direct remain borrowed until close. Password is used only
 * during open. Serialize calls from the owning runtime. Initialize to zero.
 * @return Public status; close also releases partially opened state.
 */
int redp2p_publication_open(redp2p_publication *pub,
    const redp2p_index_target *target, kc_pact_t *trust,
    redp2p_direct *direct, const redp2p_registration *registration,
    const char *password);

/**
 * Stage updated candidates for the next authenticated heartbeat.
 * @return Public status.
 */
int redp2p_publication_update(redp2p_publication *pub,
    const redp2p_registration *registration);

/**
 * Check local eligibility for admitting or servicing index pending work.
 * @return Nonzero while the publication is active and its grant is live.
 */
int redp2p_publication_ready(const redp2p_publication *pub, uint64_t now);

/**
 * Renew when due, recover lost registrations and poll for pending requests.
 * The owning runtime calls this periodically and consumes the returned batch.
 * @return Public status; a terminal conflict prevents further operations.
 */
int redp2p_publication_service(redp2p_publication *pub,
    redp2p_pending_batch *batch);

/**
 * Return the next publication, mapping or index polling deadline.
 * @return Absolute deadline or UINT64_MAX for a terminal publication.
 */
uint64_t redp2p_publication_deadline(const redp2p_publication *pub,
    uint64_t now);

/**
 * Stop pending work, revoke the local STUN client and attempt deregistration.
 * @return Public status; failed local revocation can be retried.
 */
int redp2p_publication_close(redp2p_publication *pub);

#endif
