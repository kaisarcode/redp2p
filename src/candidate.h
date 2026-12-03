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
#include "rendezvous.h"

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
 * Compare one numeric destination with a local interface prefix.
 * @return One for a unicast match, zero outside, minus one for a
 *         directed IPv4 broadcast or network address.
 */
int redp2p_candidate_prefix(const redp2p_candidate *candidate,
    const uint8_t *address, unsigned prefix);

typedef struct {
    redp2p_candidate candidate;
    uint8_t bound[16];
    int wildcard;
    int local;
    int allowed;
    int forbidden;
} redp2p_destination_policy;

typedef int (*redp2p_on_link_fn)(const redp2p_candidate *candidate,
    const uint8_t *bound, int wildcard, unsigned index, void *context);

/**
 * Initialize the private policy from a validated numeric destination and
 * bound address of the same family.
 * @return Nonzero for valid input.
 */
int redp2p_candidate_policy_init(redp2p_destination_policy *policy,
    const redp2p_candidate *candidate, const uint8_t *bound);

/**
 * Evaluate one active interface and optional point-to-point peer using
 * the supplied selected-route lookup. A subnet edge vetoes other matches.
 * @return void.
 */
void redp2p_candidate_policy_interface(redp2p_destination_policy *policy,
    const uint8_t *address, unsigned prefix, unsigned index,
    const uint8_t *peer, redp2p_on_link_fn lookup, void *context);

/**
 * Resolve the policy after successful interface enumeration.
 * @return Nonzero when the destination is eligible.
 */
int redp2p_candidate_policy_allowed(const redp2p_destination_policy *policy);

/**
 * Check numeric destination safety against the current bound socket,
 * interface prefixes and operating system route. Private destinations
 * require an on-link path; public destinations need separate provenance.
 * @return Nonzero when eligible.
 */
int redp2p_candidate_destination(const redp2p_direct *direct,
    const redp2p_udp_endpoint *endpoint);

/**
 * Replace candidate data with a snapshot of the actual bound UDP socket.
 * Preserve the publication ID and mode. A pending or failed STUN mapping
 * is omitted; an eligible mapping reserves one slot before host collection.
 * An empty eligible set is valid. A wildcard never becomes a candidate.
 * @return Status. The registration remains unchanged on failure.
 */
int redp2p_candidates_collect(const redp2p_direct *direct,
    redp2p_registration *registration);

typedef struct {
    redp2p_udp_endpoint mapped;
    uint64_t collect_at;
    int mapping_status;
    int collection_status;
    int ready;
} redp2p_candidate_state;

/**
 * Authorize private STUN, obtain mapping on the actual bound socket,
 * collect the verified snapshot and activate the confirmed grant.
 * The deadline is a monotonic absolute timestamp.
 * @return Status and remaining grant lifetime on success.
 */
int redp2p_candidates_activate(const redp2p_index_target *target,
    redp2p_index_grant *grant, redp2p_direct *direct,
    redp2p_registration *registration, uint64_t deadline,
    unsigned *duration);

/**
 * Compare exact validated registration snapshots in probe order.
 * @return Nonzero if identical.
 */
int redp2p_candidates_equal(const redp2p_registration *a,
    const redp2p_registration *b);

/**
 * Maintain STUN and refresh candidates after servicing the shared socket.
 * Initialize state to zero for one local registration and transport.
 * A changed snapshot can be staged for heartbeat and scoped signaling.
 * A collection failure withdraws stale candidates. Mapping errors are
 * reported in state and do not prevent collecting eligible host addresses.
 * @return Candidate collection status.
 */
int redp2p_candidates_maintain(redp2p_direct *direct,
    redp2p_candidate_state *state, redp2p_registration *registration,
    uint64_t now, int *changed);

#define REDP2P_CANDIDATE_SIGNAL_MAX (REDP2P_INTENT_MAX + 1)

typedef struct {
    redp2p_registration advertised;
    size_t observed_count;
    redp2p_udp_endpoint observed[REDP2P_CANDIDATES];
} redp2p_candidate_paths;

/**
 * Post a publisher candidate snapshot to one authorized pending consumer.
 * @return Status; EBUSY leaves the existing mailbox record intact.
 */
int redp2p_candidates_post(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection,
    const redp2p_registration *local);

/**
 * Take and validate a consumer candidate snapshot for the publication.
 * @return Status; output remains unchanged on failure.
 */
int redp2p_candidates_take(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection, int mode,
    redp2p_registration *remote);

/**
 * Post a consumer snapshot within its pending rendezvous deadline.
 * @return Status.
 */
int redp2p_candidates_consumer_post(redp2p_rendezvous *pending,
    const redp2p_registration *local);

/**
 * Take a publisher snapshot within the pending rendezvous deadline.
 * @return Status; output remains unchanged on failure.
 */
int redp2p_candidates_consumer_take(redp2p_rendezvous *pending,
    redp2p_registration *remote);

/**
 * Retain one eligible source after authenticating a pending challenge.
 * The session owner checks provenance, credential and current route policy.
 * This never authenticates a source or authorizes a reply. Observations
 * are not included in the advertised candidate record.
 * @return Status; duplicates are ignored and storage is bounded.
 */
int redp2p_candidates_observe(redp2p_candidate_paths *paths,
    const redp2p_udp_endpoint *source);

#endif
