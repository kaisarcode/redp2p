/**
 * store.h - Persistent REDP2P contract metadata.
 * Summary: Compose durable ownership and peer records over Pact.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_STORE_H
#define REDP2P_STORE_H

#include "index-client.h"

#define REDP2P_STORE_INDEX 1
#define REDP2P_STORE_PUBLISHER 2
#define REDP2P_STORE_CONSUMER 3
#define REDP2P_STORE_KEYS 65536u
#define REDP2P_STORE_AUTHORITY 264

#define REDP2P_CONTRACT_OWNER 1
#define REDP2P_CONTRACT_PUBLICATION 2
#define REDP2P_CONTRACT_PEER 3

#define REDP2P_CONTRACT_PREPARED 1
#define REDP2P_CONTRACT_READY 2
#define REDP2P_CONTRACT_REVOKING 3
#define REDP2P_CONTRACT_AUTHENTICATING 4

typedef struct {
    char uid[KC_PACT_UID_SIZE + 1];
    char local[KC_PACT_UID_SIZE + 1];
    char id[KC_REDP2P_ID_MAX + 1];
    char authority[REDP2P_STORE_AUTHORITY];
    uint8_t role;
    uint8_t kind;
    uint8_t phase;
    uint8_t vip;
    uint32_t pact_state;
    uint64_t last_activity;
} redp2p_contract;

/**
 * Normalize an index authority for persistent address comparison.
 * @return Public status.
 */
int redp2p_store_authority(const char *address,
    char out[REDP2P_STORE_AUTHORITY]);

/**
 * Persist a prepared or authenticating peer contract for a Pact.
 * Caller serializes role mutations and owns the selected trust context.
 * @return Public status; existing metadata is never overwritten.
 */
int redp2p_store_prepare(kc_pact_t *trust, const redp2p_contract *contract);

/**
 * Promote a provisional peer after successful PAKE.
 * Only a confirmed authenticating Pact may be promoted.
 * @return Public status.
 */
int redp2p_store_authenticated(kc_pact_t *trust, int role, const char *uid);

/**
 * Inspect a role-owned contract, including incomplete relationships.
 * @return Public status; absent and unmanaged UIDs return NOT_FOUND.
 */
int redp2p_store_get(kc_pact_t *trust, int role, const char *uid,
    redp2p_contract *out);

/**
 * Obtain an owned, UID-sorted snapshot of all managed role contracts.
 * Free with free(). Untagged transient relationships are excluded.
 * @return Public status; outputs reset on failure.
 */
int redp2p_store_list(kc_pact_t *trust, int role,
    redp2p_contract **out, size_t *count);

/**
 * Commit prepared ownership after authenticated enrollment is complete.
 * A confirmed Pact is required. Repeating a committed transition is safe.
 * @return Public status.
 */
int redp2p_store_commit(kc_pact_t *trust, int role, const char *uid);

/**
 * Commit confirmed index ownership with its initial inactivity timestamp.
 * Repeating a ready commit preserves the existing activity timestamp.
 * @return Public status.
 */
int redp2p_store_owner_commit(kc_pact_t *trust, const char *uid,
    uint64_t now);

/**
 * Persist successful lease activity for confirmed index ownership.
 * A backward clock movement never moves the timestamp backward.
 * @return Public status.
 */
int redp2p_store_owner_touch(kc_pact_t *trust, const char *uid,
    uint64_t now);

/**
 * Determine ordinary identity expiration independently of live leases.
 * Zero retention disables expiration. All times are UTC seconds.
 * @return Nonzero when the retained ordinary identity is expired.
 */
int redp2p_store_owner_expired(const redp2p_contract *contract,
    uint64_t now, uint64_t retention);

/**
 * Mark a contract revoking and remove its local Pact relationship.
 * A partial or interrupted deletion remains recoverable.
 * @return Public status; verified absence is a successful retry.
 */
int redp2p_store_revoke(kc_pact_t *trust, int role, const char *uid);

/**
 * Retire prepared and revoking records under exclusive role ownership.
 * Confirmed ready records remain intact; damaged ready records fail closed.
 * @return Public status.
 */
int redp2p_store_recover(kc_pact_t *trust, int role);

#endif
