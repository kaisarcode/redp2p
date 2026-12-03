/**
 * store.c - Persistent REDP2P contract metadata.
 * Summary: Validate and reconcile durable records through Pact.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "store.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#define STORE_HEADER_V1 11u
#define STORE_HEADER 19u
#define STORE_WIRE_MAX (STORE_HEADER + KC_REDP2P_ID_MAX + \
    REDP2P_STORE_AUTHORITY - 1u)

/**
 * Validate one role independently of any configured application identity.
 * @return Nonzero for a supported role.
 */
static int role_valid(int role) {
    return role == REDP2P_STORE_INDEX ||
        role == REDP2P_STORE_PUBLISHER || role == REDP2P_STORE_CONSUMER;
}

/**
 * Normalize the parsed authority while retaining nondefault ports.
 * @return Public status.
 */
int redp2p_store_authority(const char *address,
    char out[REDP2P_STORE_AUTHORITY]) {
    redp2p_index_target target;
    char host[256];
    uint8_t bytes[16];
    if (!out) return KC_REDP2P_EINVAL;
    if (redp2p_index_target_init(&target, address, 0)) {
        out[0] = 0;
        return KC_REDP2P_EINVAL;
    }
    int ipv6 = target.authority[0] == '[';
    int family = ipv6 ? AF_INET6 : AF_INET;
    if (inet_pton(family, target.host, bytes) == 1) {
        if (!inet_ntop(family, bytes, host, sizeof(host)))
            return KC_REDP2P_EINVAL;
    } else {
        if (ipv6) return KC_REDP2P_EINVAL;
        strcpy(host, target.host);
        for (char *p = host; *p; ++p)
            if (*p >= 'A' && *p <= 'Z') *p += 'a' - 'A';
    }
    int n;
    if (target.port == 443)
        n = snprintf(out, REDP2P_STORE_AUTHORITY,
            ipv6 ? "[%s]" : "%s", host);
    else n = snprintf(out, REDP2P_STORE_AUTHORITY,
        ipv6 ? "[%s]:%u" : "%s:%u", host, (unsigned)target.port);
    return n > 0 && n < REDP2P_STORE_AUTHORITY ?
        KC_REDP2P_OK : KC_REDP2P_EINVAL;
}

/**
 * Validate the semantic and bounded contents of a contract.
 * @return Nonzero for a portable contract record.
 */
static int contract_valid(const redp2p_contract *c) {
    char id[KC_REDP2P_ID_MAX + 1];
    if (!c || !role_valid(c->role) || c->vip > 1 ||
        c->phase < REDP2P_CONTRACT_PREPARED ||
        c->phase > REDP2P_CONTRACT_AUTHENTICATING ||
        (c->phase == REDP2P_CONTRACT_AUTHENTICATING &&
            c->kind != REDP2P_CONTRACT_PEER) ||
        !memchr(c->id, 0, sizeof(c->id)) ||
        !memchr(c->authority, 0, sizeof(c->authority)) ||
        redp2p_id_normalize(id, c->id, strlen(c->id))) return 0;
    if (c->role == REDP2P_STORE_INDEX)
        return c->kind == REDP2P_CONTRACT_OWNER && !c->authority[0];
    if (c->last_activity) return 0;
    if (c->role == REDP2P_STORE_CONSUMER &&
        c->kind != REDP2P_CONTRACT_PEER) return 0;
    if (c->role == REDP2P_STORE_PUBLISHER &&
        c->kind != REDP2P_CONTRACT_PUBLICATION &&
        c->kind != REDP2P_CONTRACT_PEER) return 0;
    if (c->kind == REDP2P_CONTRACT_PEER && c->vip) return 0;
    char canonical[REDP2P_STORE_AUTHORITY];
    return !redp2p_store_authority(c->authority, canonical) &&
        !strcmp(canonical, c->authority);
}

/**
 * Serialize fields without native padding, endianness or pointers.
 * @return Public status.
 */
static int encode(const redp2p_contract *c, uint8_t *wire, size_t *size) {
    if (!contract_valid(c)) return KC_REDP2P_EINVAL;
    size_t id = strlen(c->id), authority = strlen(c->authority);
    char canonical[KC_REDP2P_ID_MAX + 1];
    if (redp2p_id_normalize(canonical, c->id, id))
        return KC_REDP2P_EINVAL;
    memcpy(wire, "RDP2", 4);
    wire[4] = c->role;
    wire[5] = c->kind;
    wire[6] = c->phase;
    wire[7] = c->vip;
    wire[8] = (uint8_t)id;
    wire[9] = (uint8_t)(authority >> 8);
    wire[10] = (uint8_t)authority;
    for (size_t i = 0; i < 8; ++i)
        wire[11 + i] = (uint8_t)(c->last_activity >> (56 - 8 * i));
    memcpy(wire + STORE_HEADER, canonical, id);
    memcpy(wire + STORE_HEADER + id, c->authority, authority);
    *size = STORE_HEADER + id + authority;
    return KC_REDP2P_OK;
}

/**
 * Decode exactly one versioned metadata record and bind its Pact identity.
 * @return Public status.
 */
static int decode(const kc_pact_entry_t *entry, const uint8_t *wire,
    size_t size, redp2p_contract *out) {
    if (size < STORE_HEADER_V1 || size > STORE_WIRE_MAX)
        return KC_REDP2P_ESTORE;
    size_t header;
    if (!memcmp(wire, "RDP1", 4)) header = STORE_HEADER_V1;
    else if (!memcmp(wire, "RDP2", 4)) header = STORE_HEADER;
    else return KC_REDP2P_ESTORE;
    size_t id = wire[8], authority = ((size_t)wire[9] << 8) | wire[10];
    if (id > KC_REDP2P_ID_MAX || authority >= REDP2P_STORE_AUTHORITY ||
        size != header + id + authority ||
        memchr(wire + header, 0, id + authority))
        return KC_REDP2P_ESTORE;
    redp2p_contract c = {0};
    c.role = wire[4];
    c.kind = wire[5];
    c.phase = wire[6];
    c.vip = wire[7];
    if (header == STORE_HEADER) {
        for (size_t i = 0; i < 8; ++i)
            c.last_activity = (c.last_activity << 8) | wire[11 + i];
    } else if (c.role == REDP2P_STORE_INDEX) {
        c.last_activity = entry->timestamp;
    }
    if (redp2p_id_normalize(c.id, (const char *)wire + header, id))
        return KC_REDP2P_ESTORE;
    memcpy(c.authority, wire + header + id, authority);
    memcpy(c.uid, entry->uid, sizeof(c.uid));
    memcpy(c.local, entry->local_uid, sizeof(c.local));
    c.pact_state = entry->state;
    if (!contract_valid(&c)) return KC_REDP2P_ESTORE;
    *out = c;
    return KC_REDP2P_OK;
}

/**
 * Map an inspection or mutation result without hiding storage failures.
 * @return Public status.
 */
static int pact_status(int status) {
    if (status == KC_PACT_OK) return KC_REDP2P_OK;
    if (status == KC_PACT_NOT_FOUND) return KC_REDP2P_NOT_FOUND;
    return KC_REDP2P_ESTORE;
}

/**
 * Read one application record through the public Pact metadata interface.
 * @return Public status.
 */
static int read_contract(kc_pact_t *trust, const kc_pact_entry_t *entry,
    redp2p_contract *out) {
    void *data = NULL;
    size_t size = 0;
    int rc = pact_status(kc_pact_metadata_get(trust, entry->uid, &data, &size));
    if (!rc) rc = decode(entry, data, size, out);
    kc_pact_free(data);
    return rc;
}

/**
 * Persist one complete metadata record using the Pact atomic replacement.
 * @return Public status.
 */
static int write_contract(kc_pact_t *trust, const redp2p_contract *c) {
    uint8_t wire[STORE_WIRE_MAX];
    size_t size;
    int rc = encode(c, wire, &size);
    if (!rc) rc = pact_status(kc_pact_metadata_set(trust, c->uid, wire, size));
    return rc;
}

/**
 * Associate a new prepared record with an existing Pact relationship.
 * @return Public status.
 */
int redp2p_store_prepare(kc_pact_t *trust, const redp2p_contract *c) {
    if (!trust || !contract_valid(c) ||
        (c->phase != REDP2P_CONTRACT_PREPARED &&
            c->phase != REDP2P_CONTRACT_AUTHENTICATING) ||
        !memchr(c->uid, 0, sizeof(c->uid))) return KC_REDP2P_EINVAL;
    kc_pact_entry_t entry;
    int rc = pact_status(kc_pact_get(trust, c->uid, &entry));
    if (rc) return rc;
    if (entry.state != KC_PACT_PENDING && entry.state != KC_PACT_CONFIRMED)
        return KC_REDP2P_ESTORE;
    void *existing = NULL;
    size_t size = 0;
    rc = pact_status(kc_pact_metadata_get(trust, entry.uid, &existing, &size));
    kc_pact_free(existing);
    if (!rc) return KC_REDP2P_EEXIST;
    if (rc != KC_REDP2P_NOT_FOUND) return rc;
    return write_contract(trust, c);
}

/**
 * Inspect the contract selected by role and remote UID.
 * @return Public status.
 */
int redp2p_store_get(kc_pact_t *trust, int role, const char *uid,
    redp2p_contract *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!trust || !role_valid(role) || !uid || !out) return KC_REDP2P_EINVAL;
    kc_pact_entry_t entry;
    int rc = pact_status(kc_pact_get(trust, uid, &entry));
    if (rc) return rc;
    redp2p_contract c;
    rc = read_contract(trust, &entry, &c);
    if (rc) return rc;
    if (c.role != role) return KC_REDP2P_NOT_FOUND;
    *out = c;
    return KC_REDP2P_OK;
}

/**
 * Restore a bounded role snapshot without copying cryptographic material.
 * @return Public status.
 */
int redp2p_store_list(kc_pact_t *trust, int role,
    redp2p_contract **out, size_t *count) {
    if (out) *out = NULL;
    if (count) *count = 0;
    if (!trust || !role_valid(role) || !out || !count) return KC_REDP2P_EINVAL;
    kc_pact_entry_t *entries = NULL;
    size_t n = 0;
    int rc = pact_status(kc_pact_list(trust, &entries, &n));
    if (rc) return rc;
    if (n > REDP2P_STORE_KEYS) {
        kc_pact_free(entries);
        return KC_REDP2P_EFULL;
    }
    redp2p_contract *items = n ? calloc(n, sizeof(*items)) : NULL;
    if (n && !items) {
        kc_pact_free(entries);
        return KC_REDP2P_ENOMEM;
    }
    size_t used = 0;
    for (size_t i = 0; i < n; ++i) {
        redp2p_contract c;
        rc = read_contract(trust, &entries[i], &c);
        if (rc == KC_REDP2P_NOT_FOUND) {
            rc = KC_REDP2P_OK;
            continue;
        }
        if (rc) break;
        if (c.role == role) items[used++] = c;
    }
    kc_pact_free(entries);
    if (rc || !used) free(items);
    else {
        *out = items;
        *count = used;
    }
    return rc;
}

/**
 * Promote a confirmed provisional peer after password authentication.
 * @return Public status.
 */
int redp2p_store_authenticated(kc_pact_t *trust, int role, const char *uid) {
    redp2p_contract c;
    int rc = redp2p_store_get(trust, role, uid, &c);
    if (rc) return rc;
    if (c.kind != REDP2P_CONTRACT_PEER ||
        c.phase != REDP2P_CONTRACT_AUTHENTICATING ||
        c.pact_state != KC_PACT_CONFIRMED) return KC_REDP2P_EAUTH;
    c.phase = REDP2P_CONTRACT_PREPARED;
    return write_contract(trust, &c);
}

/**
 * Make a prepared contract durable only after confirmation succeeds.
 * @return Public status.
 */
int redp2p_store_commit(kc_pact_t *trust, int role, const char *uid) {
    redp2p_contract c;
    int rc = redp2p_store_get(trust, role, uid, &c);
    if (rc) return rc;
    if (c.pact_state != KC_PACT_CONFIRMED ||
        (c.phase != REDP2P_CONTRACT_PREPARED &&
            c.phase != REDP2P_CONTRACT_READY)) return KC_REDP2P_EAUTH;
    if (c.phase == REDP2P_CONTRACT_READY) return KC_REDP2P_OK;
    c.phase = REDP2P_CONTRACT_READY;
    return write_contract(trust, &c);
}

/**
 * Commit a confirmed index owner with a durable inactivity baseline.
 * @return Public status.
 */
int redp2p_store_owner_commit(kc_pact_t *trust, const char *uid,
    uint64_t now) {
    if (!now) return KC_REDP2P_EINVAL;
    redp2p_contract c;
    int rc = redp2p_store_get(trust, REDP2P_STORE_INDEX, uid, &c);
    if (rc) return rc;
    if (c.pact_state != KC_PACT_CONFIRMED ||
        c.phase == REDP2P_CONTRACT_REVOKING) return KC_REDP2P_EAUTH;
    if (c.phase == REDP2P_CONTRACT_READY && c.last_activity)
        return KC_REDP2P_OK;
    c.phase = REDP2P_CONTRACT_READY;
    c.last_activity = now > c.last_activity ? now : c.last_activity;
    return write_contract(trust, &c);
}

/**
 * Persist the newest successful lease activity without shortening retention.
 * @return Public status.
 */
int redp2p_store_owner_touch(kc_pact_t *trust, const char *uid,
    uint64_t now) {
    if (!now) return KC_REDP2P_EINVAL;
    redp2p_contract c;
    int rc = redp2p_store_get(trust, REDP2P_STORE_INDEX, uid, &c);
    if (rc) return rc;
    if (c.phase != REDP2P_CONTRACT_READY ||
        c.pact_state != KC_PACT_CONFIRMED) return KC_REDP2P_EAUTH;
    if (now <= c.last_activity) return KC_REDP2P_OK;
    c.last_activity = now;
    return write_contract(trust, &c);
}

/**
 * Compare durable activity against the configured inactivity interval.
 * @return Nonzero for an expired ordinary ready contract.
 */
int redp2p_store_owner_expired(const redp2p_contract *c,
    uint64_t now, uint64_t retention) {
    return c && c->role == REDP2P_STORE_INDEX && !c->vip &&
        c->phase == REDP2P_CONTRACT_READY && retention &&
        c->last_activity && now >= c->last_activity &&
        now - c->last_activity >= retention;
}

/**
 * Retire one managed local relationship with recoverable deletion intent.
 * @return Public status.
 */
int redp2p_store_revoke(kc_pact_t *trust, int role, const char *uid) {
    redp2p_contract c;
    int rc = redp2p_store_get(trust, role, uid, &c);
    if (rc == KC_REDP2P_NOT_FOUND) {
        kc_pact_entry_t entry;
        rc = pact_status(kc_pact_get(trust, uid, &entry));
        return rc == KC_REDP2P_NOT_FOUND ? KC_REDP2P_OK :
            rc ? rc : KC_REDP2P_NOT_FOUND;
    }
    if (rc) return rc;
    if (c.phase != REDP2P_CONTRACT_REVOKING &&
        c.pact_state != KC_PACT_PARTIAL) {
        c.phase = REDP2P_CONTRACT_REVOKING;
        rc = write_contract(trust, &c);
        if (rc) return rc;
    }
    rc = pact_status(kc_pact_revoke(trust, c.uid));
    return rc == KC_REDP2P_NOT_FOUND ? KC_REDP2P_OK : rc;
}

/**
 * Reconcile incomplete managed transactions without resetting ready trust.
 * @return Public status.
 */
int redp2p_store_recover(kc_pact_t *trust, int role) {
    redp2p_contract *items = NULL;
    size_t count = 0;
    int rc = redp2p_store_list(trust, role, &items, &count);
    if (rc) return rc;
    for (size_t i = 0; i < count; ++i) {
        if (items[i].phase == REDP2P_CONTRACT_READY &&
            items[i].pact_state != KC_PACT_CONFIRMED) {
            rc = KC_REDP2P_ESTORE;
            break;
        }
    }
    for (size_t i = 0; i < count && !rc; ++i) {
        if (items[i].phase != REDP2P_CONTRACT_READY)
            rc = redp2p_store_revoke(trust, role, items[i].uid);
    }
    free(items);
    return rc;
}
