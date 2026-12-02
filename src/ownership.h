/**
 * ownership.h - Persistent index ownership registry.
 * Summary: Separate allocated identities from transient publication leases.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_OWNERSHIP_H
#define REDP2P_OWNERSHIP_H

#include "store.h"

#define REDP2P_OWNER_LIMIT 4096u
#define REDP2P_OWNER_RETENTION (180ull * 24 * 60 * 60)

typedef struct redp2p_owners redp2p_owners;

#define REDP2P_VIP_PASSWORD_MAX 255u

typedef struct {
    char id[KC_REDP2P_ID_MAX + 1];
    char pass[REDP2P_VIP_PASSWORD_MAX + 1];
} redp2p_reservation;

/**
 * Merge durable reservations with explicit administrator configuration.
 * Existing passwords must match. The returned array is owned by the caller.
 * @return Public status.
 */
int redp2p_reservations_load(void *lock, redp2p_reservation **items,
    size_t *count, size_t limit);

/**
 * Atomically persist the merged administrator reservation definitions.
 * @return Public status.
 */
int redp2p_reservations_save(void *lock, const redp2p_reservation *items,
    size_t count);

/**
 * Restore confirmed owners and reserve configured VIP names.
 * The caller holds exclusive index-store ownership and serializes operations.
 * Trust remains borrowed. Zero retention explicitly disables expiration.
 * @return Public status; out is NULL on failure.
 */
int redp2p_owners_open(redp2p_owners **out, kc_pact_t *trust,
    const kc_redp2p_vip_t *vips, size_t vip_count, size_t limit,
    uint64_t retention);

/**
 * Allocate an ordinary ID or reserve a password-authorized VIP name.
 * The caller has verified admission policy and obtained a Pact invitation.
 * Prepared identities consume capacity and are unavailable to other owners.
 * @return Public status; the assigned canonical record on success.
 */
int redp2p_owners_prepare(redp2p_owners *owners, const char *uid,
    const char *requested, redp2p_contract *out);

/**
 * Confirm durable ownership after Pact and binding proof verification.
 * @return Public status.
 */
int redp2p_owners_commit(redp2p_owners *owners, const char *uid,
    uint64_t now);

/**
 * Look up an available confirmed owner by canonical publication ID.
 * Expired, prepared and revoking records cannot authorize resume.
 * @return Public status; a copied contract on success.
 */
int redp2p_owners_get(redp2p_owners *owners, const char *id, uint64_t now,
    redp2p_contract *out);

/**
 * Record successful authenticated activation or renewal.
 * @return Public status.
 */
int redp2p_owners_touch(redp2p_owners *owners, const char *uid,
    uint64_t now);

/**
 * Revoke an exact ownership relationship, retaining the ID on failure.
 * The caller first retires dependent live grants and pending rendezvous.
 * @return Public status.
 */
int redp2p_owners_revoke(redp2p_owners *owners, const char *uid);

/**
 * Reclaim expired ordinary IDs and retry interrupted revocations.
 * The callback returns nonzero for an identity with a valid live lease.
 * NULL means all owners are offline, as during startup.
 * @return Public status; failed revocations retain their allocations.
 */
int redp2p_owners_expire(redp2p_owners *owners, uint64_t now,
    int (*live)(const char *id, void *context), void *context);

/**
 * Release only the in-memory registry, preserving its Pact relationships.
 * @return void.
 */
void redp2p_owners_close(redp2p_owners *owners);

/**
 * Resolve the initialized role directory using the pinned Pact policy.
 * @return Public status.
 */
int redp2p_store_directory(const char *scope, char *out, size_t size);

/**
 * Acquire a nonblocking enrollment lock in the captured consumer directory.
 * Release with redp2p_owner_unlock.
 * @return Public status.
 */
int redp2p_peer_lock(const char *directory, void **out);

/**
 * Acquire exclusive runtime ownership of the initialized index store.
 * @return Public status; output is NULL on failure.
 */
int redp2p_owner_lock(void **out);

/**
 * Release the runtime ownership lock.
 * @return void.
 */
void redp2p_owner_unlock(void *owner);

/**
 * Secure a designated existing local administration directory.
 * @return Public status.
 */
int redp2p_local_secure(const char *directory);

/**
 * Delete an exact private child directory tree under external ownership.
 * @return Public status.
 */
int redp2p_local_purge(const char *directory, const char *name);

/**
 * Verify an existing private directory without changing permissions.
 * @return Public status.
 */
int redp2p_local_check(const char *directory);

/**
 * Lock one private coordination file; shared holders may coexist.
 * @return Public status.
 */
int redp2p_local_lock(const char *directory, const char *name,
    int shared, void **out);

/**
 * Read one bounded private coordination record.
 * @return Public status.
 */
int redp2p_local_read(const char *directory, const char *name,
    void *data, size_t capacity, size_t *length);

/**
 * Atomically replace a private coordination record.
 * @return Public status.
 */
int redp2p_local_write(const char *directory, const char *name,
    const void *data, size_t length);

/**
 * Remove a private coordination record.
 * @return Public status.
 */
int redp2p_local_remove(const char *directory, const char *name);

/**
 * Return owned matching directory names; release with free.
 * @return Public status.
 */
int redp2p_local_names(const char *directory, const char *prefix,
    char (**out)[256], size_t *count);

/**
 * Find an allocated owner without applying admission policy.
 * @return Public status.
 */
int redp2p_owners_find(redp2p_owners *owners, const char *id,
    redp2p_contract *out);

/**
 * Copy a sorted snapshot of ownership and reserved identities.
 * @return Public status.
 */
int redp2p_owners_snapshot(redp2p_owners *owners,
    int (*live)(const char *, void *), void *context,
    kc_redp2p_identity_entry_t **out, size_t *count);

#endif
