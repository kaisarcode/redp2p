/**
 * ownership.c - Persistent index ownership registry.
 * Summary: Bound admission and reclaim inactive ordinary identities.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "ownership.h"
#include <stdlib.h>
#include <string.h>

struct redp2p_owners {
    kc_pact_t *trust;
    redp2p_contract *items;
    char (*vips)[KC_REDP2P_ID_MAX + 1];
    size_t count;
    size_t vip_count;
    size_t limit;
    uint64_t retention;
};

/**
 * Find a reserved VIP name, independent of its current owner.
 * @return Nonzero for a configured name.
 */
static int reserved(const redp2p_owners *o, const char *id) {
    for (size_t i = 0; i < o->vip_count; ++i)
        if (!strcmp(o->vips[i], id)) return 1;
    return 0;
}

/**
 * Locate a canonical allocated identity including incomplete records.
 * @return Borrowed record or NULL.
 */
static redp2p_contract *by_id(redp2p_owners *o, const char *id) {
    for (size_t i = 0; i < o->count; ++i)
        if (!strcmp(o->items[i].id, id)) return &o->items[i];
    return NULL;
}

/**
 * Locate an existing allocation by its exact Pact UID.
 * @return Borrowed record or NULL.
 */
static redp2p_contract *by_uid(redp2p_owners *o, const char *uid) {
    if (!uid) return NULL;
    for (size_t i = 0; i < o->count; ++i)
        if (!strcmp(o->items[i].uid, uid)) return &o->items[i];
    return NULL;
}

/**
 * Count allocated identities and unclaimed reserved VIP names.
 * @return Number of occupied or reserved identity seats.
 */
static size_t occupied(redp2p_owners *o) {
    size_t used = o->count;
    for (size_t i = 0; i < o->vip_count; ++i)
        if (!by_id(o, o->vips[i])) ++used;
    return used;
}

/**
 * Restore a bounded ownership registry before accepting requests.
 * @return Public status.
 */
int redp2p_owners_open(redp2p_owners **out, kc_pact_t *trust,
    const kc_redp2p_vip_t *vips, size_t vip_count, size_t limit,
    uint64_t retention) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!trust || (vip_count && !vips)) return KC_REDP2P_EINVAL;
    if (!limit) limit = REDP2P_OWNER_LIMIT;
    if (limit > REDP2P_STORE_KEYS || vip_count > limit)
        return KC_REDP2P_EINVAL;
    redp2p_owners *o = calloc(1, sizeof(*o));
    if (!o) return KC_REDP2P_ENOMEM;
    o->trust = trust;
    o->limit = limit;
    o->retention = retention;
    o->vips = vip_count ? calloc(vip_count, sizeof(*o->vips)) : NULL;
    o->items = calloc(limit, sizeof(*o->items));
    int rc = !o->items || (vip_count && !o->vips) ?
        KC_REDP2P_ENOMEM : KC_REDP2P_OK;
    for (size_t i = 0; i < vip_count && !rc; ++i) {
        const char *id = vips[i].id;
        if (!id || redp2p_id_normalize(o->vips[i], id, strlen(id)) ||
            reserved(o, o->vips[i])) rc = KC_REDP2P_EINVAL;
        else ++o->vip_count;
    }
    if (!rc) rc = redp2p_store_recover(trust, REDP2P_STORE_INDEX);
    redp2p_contract *restored = NULL;
    size_t count = 0;
    if (!rc) rc = redp2p_store_list(trust, REDP2P_STORE_INDEX,
        &restored, &count);
    if (!rc && count > limit) rc = KC_REDP2P_EFULL;
    for (size_t i = 0; i < count && !rc; ++i) {
        redp2p_contract *c = &restored[i];
        if (by_id(o, c->id) || (!c->vip && reserved(o, c->id)) ||
            c->phase != REDP2P_CONTRACT_READY ||
            c->pact_state != KC_PACT_CONFIRMED || !c->last_activity)
            rc = KC_REDP2P_ESTORE;
        else o->items[o->count++] = *c;
    }
    free(restored);
    if (!rc && occupied(o) > limit) rc = KC_REDP2P_EFULL;
    if (rc) redp2p_owners_close(o);
    else *out = o;
    return rc;
}

/**
 * Allocate a free ordinary identifier or an unclaimed VIP reservation.
 * @return Public status.
 */
int redp2p_owners_prepare(redp2p_owners *o, const char *uid,
    const char *requested, redp2p_contract *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!o || !uid || strlen(uid) != KC_PACT_UID_SIZE || !out)
        return KC_REDP2P_EINVAL;
    if (by_uid(o, uid)) return KC_REDP2P_EEXIST;
    redp2p_contract c = {0};
    c.role = REDP2P_STORE_INDEX;
    c.kind = REDP2P_CONTRACT_OWNER;
    c.phase = REDP2P_CONTRACT_PREPARED;
    strcpy(c.uid, uid);
    if (requested && *requested) {
        if (redp2p_id_normalize(c.id, requested, strlen(requested)) ||
            !reserved(o, c.id)) return KC_REDP2P_EAUTH;
        if (by_id(o, c.id)) return KC_REDP2P_EEXIST;
        c.vip = 1;
    } else {
        if (occupied(o) >= o->limit) return KC_REDP2P_EFULL;
        for (unsigned i = 0; i < 64; ++i) {
            int rc = redp2p_id_generate(c.id);
            if (rc) return rc;
            if (!reserved(o, c.id) && !by_id(o, c.id)) break;
            c.id[0] = 0;
        }
        if (!c.id[0]) return KC_REDP2P_EFULL;
    }
    if (o->count >= o->limit) return KC_REDP2P_EFULL;
    int rc = redp2p_store_prepare(o->trust, &c);
    if (rc) return rc;
    c.pact_state = KC_PACT_PENDING;
    o->items[o->count++] = c;
    *out = c;
    return KC_REDP2P_OK;
}

/**
 * Commit a verified allocation and initialize its retention baseline.
 * @return Public status.
 */
int redp2p_owners_commit(redp2p_owners *o, const char *uid, uint64_t now) {
    if (!o || !now) return KC_REDP2P_EINVAL;
    redp2p_contract *c = by_uid(o, uid);
    if (!c || c->phase == REDP2P_CONTRACT_REVOKING)
        return KC_REDP2P_EAUTH;
    int rc = redp2p_store_owner_commit(o->trust, uid, now);
    redp2p_contract committed;
    if (!rc) rc = redp2p_store_get(o->trust, REDP2P_STORE_INDEX, uid,
        &committed);
    if (!rc) *c = committed;
    return rc;
}

/**
 * Resolve a current confirmed owner without extending retention.
 * @return Public status.
 */
int redp2p_owners_get(redp2p_owners *o, const char *id, uint64_t now,
    redp2p_contract *out) {
    if (out) memset(out, 0, sizeof(*out));
    char canonical[KC_REDP2P_ID_MAX + 1];
    if (!o || !id || !out || !now ||
        redp2p_id_normalize(canonical, id, strlen(id)))
        return KC_REDP2P_EINVAL;
    redp2p_contract *c = by_id(o, canonical);
    if (!c || c->phase != REDP2P_CONTRACT_READY ||
        redp2p_store_owner_expired(c, now, o->retention))
        return KC_REDP2P_NOT_FOUND;
    *out = *c;
    return KC_REDP2P_OK;
}

/**
 * Record a successful live lease before its acknowledgment.
 * @return Public status.
 */
int redp2p_owners_touch(redp2p_owners *o, const char *uid, uint64_t now) {
    if (!o || !now) return KC_REDP2P_EINVAL;
    redp2p_contract *c = by_uid(o, uid);
    if (!c || c->phase != REDP2P_CONTRACT_READY)
        return KC_REDP2P_EAUTH;
    int rc = redp2p_store_owner_touch(o->trust, uid, now);
    if (!rc && now > c->last_activity) c->last_activity = now;
    return rc;
}

/**
 * Revoke a durable allocation before releasing its namespace entry.
 * @return Public status.
 */
int redp2p_owners_revoke(redp2p_owners *o, const char *uid) {
    if (!o || !uid) return KC_REDP2P_EINVAL;
    redp2p_contract *c = by_uid(o, uid);
    if (!c) return KC_REDP2P_NOT_FOUND;
    c->phase = REDP2P_CONTRACT_REVOKING;
    int rc = redp2p_store_revoke(o->trust, REDP2P_STORE_INDEX, c->uid);
    if (rc) return rc;
    size_t i = (size_t)(c - o->items);
    o->items[i] = o->items[--o->count];
    memset(&o->items[o->count], 0, sizeof(*c));
    return KC_REDP2P_OK;
}

/**
 * Sweep expired offline ownership while preserving valid active leases.
 * @return First revocation failure or success.
 */
int redp2p_owners_expire(redp2p_owners *o, uint64_t now,
    int (*live)(const char *id, void *context), void *context) {
    if (!o || !now) return KC_REDP2P_EINVAL;
    int status = KC_REDP2P_OK;
    for (size_t i = 0; i < o->count;) {
        redp2p_contract *c = &o->items[i];
        if (c->phase != REDP2P_CONTRACT_REVOKING &&
            (!redp2p_store_owner_expired(c, now, o->retention) ||
            (live && live(c->id, context)))) {
            ++i;
            continue;
        }
        int rc = redp2p_owners_revoke(o, c->uid);
        if (rc) {
            if (!status) status = rc;
            ++i;
        }
    }
    return status;
}

/**
 * Release the borrowed trust registry without revoking ownership.
 * @return void.
 */
void redp2p_owners_close(redp2p_owners *o) {
    if (!o) return;
    free(o->items);
    free(o->vips);
    free(o);
}
