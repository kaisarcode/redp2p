/**
 * candidate.h - Local UDP candidate collection.
 * Summary: Collect and validate numeric host and reflexive endpoints.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_CANDIDATE_H
#define REDP2P_CANDIDATE_H

#include "registration.h"
#include "transport.h"

/**
 * Append an eligible numeric endpoint, ignoring duplicate destinations.
 * @return OK, EINVAL for an invalid endpoint, or EFULL at capacity.
 */
int redp2p_candidate_add(redp2p_registration *registration,
    const redp2p_udp_endpoint *endpoint, uint8_t type);

/**
 * Convert one validated candidate to a numeric transport destination.
 * @return Status.
 */
int redp2p_candidate_endpoint(const redp2p_candidate *candidate,
    redp2p_udp_endpoint *endpoint);

/**
 * Replace candidate data with a snapshot of the actual bound UDP socket.
 * Preserve the publication ID and mode. A pending or failed STUN mapping
 * is omitted; an eligible mapping reserves one slot before host collection.
 * An empty eligible set is valid. A wildcard never becomes a candidate.
 * @return Status. The registration remains unchanged on failure.
 */
int redp2p_candidates_collect(const redp2p_direct *direct,
    redp2p_registration *registration);

#endif
