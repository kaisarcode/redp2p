/**
 * index.c - Index admission, leases and rendezvous.
 * Summary: Own bounded grants and serialize authorization with state changes.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "listener.h"
#include "websocket.h"
#include "control.h"
#include "registration.h"
#include "candidate.h"
#include "rate.h"
#include "entropy.h"
#include "libpow.h"
#include "libnetl.h"
#include "libstun.h"
#include "index-client.h"
#include "management.h"
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#include <time.h>
#endif

#define CACHE_LIMIT 65536u
#define RESPONSE_LIMIT 4096u
#define SIGNAL_LIMIT 2048u
#define PENDING_MS 30000u
#define CHALLENGE_MS 60000u
#define PASSWORD_LIMIT 255u
#define STUN_CHALLENGES 256u
#define STUN_ENTITY_MAX 512u
#define STUN_CHALLENGE_MS 30000u
#define STUN_CREDENTIAL_MS 120000u
#define STUN_MAPPING_MS 45000u
#define STUN_PACKET_MAX 512u
#define STUN_REPLAY_MAX 32u
#define STUN_REPLAY_TOTAL 32768u
#define STUN_REPLAY_BYTES (16u * 1024u * 1024u)

typedef struct {
    void *bytes;
    size_t size;
} buffer;

typedef struct stun_replay {
    struct stun_replay *next;
    char host[48];
    uint16_t port;
    size_t request_size;
    size_t response_size;
    uint8_t data[];
} stun_replay;

typedef struct grant {
    struct grant *next;
    struct grant *owner;
    struct grant *children;
    struct grant *sibling;
    redp2p_registration registration;
    char connection[KC_REDP2P_ID_MAX + 1];
    char remote[KC_PACT_UID_SIZE + 1];
    char local[KC_PACT_UID_SIZE + 1];
    uint64_t deadline;
    uint64_t sequence;
    char stun_username[33];
    uint8_t stun_key[32];
    uint64_t stun_generation;
    uint64_t stun_deadline;
    buffer stun_challenge;
    uint64_t stun_challenge_deadline;
    uint64_t stun_challenge_sequence;
    uint8_t stun_purpose;
    stun_replay *stun_replays;
    size_t stun_replay_count;
    redp2p_bucket stun_rate;
    uint64_t mapping_deadline;
    redp2p_candidate mapped;
    int activated;
    int active;
    int activated_once;
    int delivered;
    int claimed;
    int snapshot_posted;
    int vip;
    int managed;
    int confirmed;
    int resumed;
    uint8_t session[REDP2P_CONTROL_SESSION];
    char watch_ticket[REDP2P_WS_TICKET];
    uint64_t watch_until;
    char admission_source[48];
    buffer mail[2];
} grant;

typedef struct {
    char host[48];
    uint8_t context[REDP2P_INTENT_MAX];
    size_t length;
    buffer entity;
    uint64_t deadline;
} challenge;

typedef struct {
    char remote[KC_PACT_UID_SIZE + 1];
    char source[48];
    uint8_t intent[REDP2P_INTENT_MAX];
    size_t size;
    uint8_t session[REDP2P_CONTROL_SESSION];
    uint64_t deadline;
} resume_challenge;

typedef struct {
    char remote[KC_PACT_UID_SIZE + 1];
    uint64_t expires;
    uint64_t nonce;
    uint32_t correlation;
    uint8_t operation;
    uint8_t status;
    int gated;
    uint64_t stun_generation;
    uint64_t stun_challenge_sequence;
    size_t connection_count;
    char connections[4][KC_REDP2P_ID_MAX + 1];
    char connection_uids[4][KC_PACT_UID_SIZE + 1];
    uint64_t connection_generations[4];
    buffer request;
    buffer response;
} cached;

struct kc_redp2p_index {
    redp2p_listener *listener;
    kc_netl_t *udp;
    kc_stun_server_t *stun;
    kc_netl_peer_t *stun_peer;
    grant *stun_actor;
    stun_replay *stun_entry;
    size_t stun_replay_count;
    size_t stun_replay_bytes;
    redp2p_stun_rate stun_rate;
    char stun_public_host[256];
    uint16_t stun_public_port;
    uint16_t port;
    atomic_int ready;
    atomic_int failed;
    kc_pact_t *trust;
    redp2p_owners *owners;
    redp2p_instance instance;
    uint64_t owner_sweep;
    resume_challenge resumes[256];
    grant *grants;
    challenge challenges[256];
    redp2p_admission_rate admission;
    cached cache[64];
    size_t cache_next;
    size_t cache_bytes;
    size_t publications;
    size_t pending;
    size_t max_publications;
    size_t max_pending;
    size_t reserved;
    unsigned lease;
    unsigned effort;
    unsigned stun_effort;
    unsigned stun_credential_ms;
    char password[PASSWORD_LIMIT + 1];
    redp2p_reservation *vips;
    size_t vip_count;
    atomic_int stopping;
    atomic_int error_status;
    kc_redp2p_error_fn error;
    void *userdata;
    int self_close;
#ifdef _WIN32
    CRITICAL_SECTION mutex;
    HANDLE worker;
    DWORD worker_id;
#else
    pthread_mutex_t mutex;
    pthread_t worker;
#endif
};

/**
 * Read monotonic time for expiring grants and refill budgets.
 * @return Milliseconds on the monotonic clock.
 */
static uint64_t now_ms(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (unsigned long)ts.tv_nsec / 1000000;
#endif
}

/**
 * Read the durable activity clock in UTC seconds.
 * @return Timestamp or zero on failure.
 */
static uint64_t wall_time(void) {
    time_t now = time(NULL);
    return now > 0 ? (uint64_t)now : 0;
}

/**
 * Serialize a registry snapshot or state transition.
 * @return void.
 */
static void lock(kc_redp2p_index_t *index) {
#ifdef _WIN32
    EnterCriticalSection(&index->mutex);
#else
    pthread_mutex_lock(&index->mutex);
#endif
}

/**
 * Release the registry before transport I/O or an application callback.
 * @return void.
 */
static void unlock(kc_redp2p_index_t *index) {
#ifdef _WIN32
    LeaveCriticalSection(&index->mutex);
#else
    pthread_mutex_unlock(&index->mutex);
#endif
}

/**
 * Wipe copied admission credentials before release.
 * @return void.
 */
static void erase(void *ptr, size_t size) {
    volatile unsigned char *p = ptr;
    while (size--) *p++ = 0;
}

/**
 * Compare bounded fields without a secret-dependent early exit.
 * @return Nonzero for equal bytes.
 */
static int password_matches(const char *password, const redp2p_field *f) {
    size_t length = strlen(password);
    unsigned diff = (unsigned)(length ^ f->size);
    if (f->size > PASSWORD_LIMIT) return 0;
    for (size_t i = 0; i < f->size; ++i)
        diff |= (uint8_t)password[i] ^ f->value[i];
    return diff == 0;
}

/**
 * Validate an alphanumeric identifier from a bounded field.
 * @return Nonzero for a valid ID.
 */
static int identifier(const uint8_t *p, size_t n) {
    if (!n || n > KC_REDP2P_ID_MAX) return 0;
    for (size_t i = 0; i < n; ++i)
        if (!(p[i] >= '0' && p[i] <= '9') && !(p[i] >= 'A' && p[i] <= 'Z') &&
            !(p[i] >= 'a' && p[i] <= 'z')) return 0;
    return 1;
}

/**
 * Compare one nonterminated field with a stored string.
 * @return Nonzero for an exact match.
 */
static int matches(const redp2p_field *f, const char *s) {
    return f->size == strlen(s) && (!f->size || !memcmp(s, f->value, f->size));
}

/**
 * Require sequential opaque field IDs starting at first.
 * @return Nonzero for a canonical field sequence.
 */
static int layout(const redp2p_field *fields, size_t n, unsigned first) {
    for (size_t i = 0; i < n; ++i) {
        if (fields[i].id != first + i || fields[i].type != REDP2P_FIELD_BYTES)
            return 0;
    }
    return 1;
}

/**
 * Dispose of one cached request and response.
 * @return void.
 */
static void evict(kc_redp2p_index_t *idx, cached *item) {
    idx->cache_bytes -= item->request.size + item->response.size;
    free(item->request.bytes);
    free(item->response.bytes);
    memset(item, 0, sizeof(*item));
}

/**
 * Store an already bounded retry record, evicting entries within the budget.
 * @return void.
 */
static void remember(kc_redp2p_index_t *idx, const cached *item) {
    size_t charge = item->request.size + item->response.size;
    do {
        evict(idx, &idx->cache[idx->cache_next]);
        if (idx->cache_bytes <= CACHE_LIMIT - charge) break;
        idx->cache_next = (idx->cache_next + 1) % 64;
    } while (1);
    idx->cache[idx->cache_next] = *item;
    idx->cache_next = (idx->cache_next + 1) % 64;
    idx->cache_bytes += charge;
}

/**
 * Discard cached STUN replies that refer to superseded grant state.
 * @return void.
 */
static void forget_stun_challenge(kc_redp2p_index_t *idx, const grant *g) {
    for (size_t i = 0; i < 64; ++i) {
        cached *item = &idx->cache[i];
        if (strcmp(item->remote, g->remote)) continue;
        if (item->operation == REDP2P_OP_STUN_CHALLENGE)
            evict(idx, item);
    }
}

/**
 * Release the pending proof challenge without changing the issued generation.
 * @return void.
 */
static void clear_challenge(kc_redp2p_index_t *idx, grant *g) {
    kc_pow_free(g->stun_challenge.bytes);
    g->stun_challenge = (buffer){0};
    g->stun_challenge_deadline = 0;
    g->stun_challenge_sequence = 0;
    g->stun_purpose = 0;
    forget_stun_challenge(idx, g);
}

/**
 * Retire a credential and its mapping without resetting the generation.
 * @return void.
 */
static void clear_credential(kc_redp2p_index_t *idx, grant *g) {
    while (g->stun_replays) {
        stun_replay *entry = g->stun_replays;
        g->stun_replays = entry->next;
        --idx->stun_replay_count;
        idx->stun_replay_bytes -= entry->request_size * 2;
        free(entry);
    }
    g->stun_replay_count = 0;
    g->stun_rate = (redp2p_bucket){0};
    erase(g->stun_key, sizeof(g->stun_key));
    memset(g->stun_username, 0, sizeof(g->stun_username));
    g->stun_deadline = 0;
    g->mapping_deadline = 0;
    g->mapped = (redp2p_candidate){0};
    g->active = 0;
    for (size_t i = 0; i < 64; ++i) {
        cached *item = &idx->cache[i];
        if (!strcmp(item->remote, g->remote) &&
            (item->operation == REDP2P_OP_STUN_AUTHORIZE ||
                item->operation == REDP2P_OP_ACTIVATE || item->gated))
            evict(idx, item);
    }
}

/**
 * Unlink a pending grant from its publisher's bounded list.
 * @return void.
 */
static void detach_pending(grant *g) {
    if (!g->owner) return;
    grant **link = &g->owner->children;
    while (*link && *link != g) link = &(*link)->sibling;
    if (*link) *link = g->sibling;
    g->owner = NULL;
    g->sibling = NULL;
}

/**
 * Remove a grant and its cached responses, retaining revocation failures.
 * @return Nonzero when the record was removed.
 */
static int remove_grant(kc_redp2p_index_t *idx, grant **link) {
    grant *g = *link;
    g->active = 0;
    g->deadline = 0;
    detach_pending(g);
    while (g->children) {
        g->children->deadline = 0;
        detach_pending(g->children);
    }
    clear_challenge(idx, g);
    clear_credential(idx, g);
    int rc = KC_REDP2P_OK;
    if (g->remote[0] && g->managed && !g->confirmed)
        rc = redp2p_owners_revoke(idx->owners, g->remote);
    else if (g->remote[0] && !g->managed) {
        int status = kc_pact_revoke(idx->trust, g->remote);
        if (status != KC_PACT_OK && status != KC_PACT_NOT_FOUND)
            rc = KC_REDP2P_ESTORE;
    }
    if (rc) {
        atomic_store(&idx->error_status, rc);
        return 0;
    }
    for (size_t i = 0; i < 64; ++i)
        if (!strcmp(g->remote, idx->cache[i].remote)) evict(idx, &idx->cache[i]);
    if (g->connection[0]) --idx->pending;
    else --idx->publications;
    *link = g->next;
    free(g->mail[0].bytes);
    free(g->mail[1].bytes);
    erase(g->stun_key, sizeof(g->stun_key));
    free(g);
    return 1;
}

/**
 * Check current authorization and mapping evidence for a confirmed grant.
 * @return Nonzero when both deadlines and the observed endpoint are valid.
 */
static int mapping_current(const grant *g, uint64_t now) {
    return g && g->local[0] && g->deadline > now && g->stun_generation &&
        g->stun_deadline > now && g->mapping_deadline > now &&
        g->mapped.type == REDP2P_REFLEXIVE && redp2p_candidate_valid(&g->mapped);
}

/**
 * Validate a snapshot against the grant and its observed UDP endpoint.
 * @return Nonzero for exactly one matching reflexive candidate.
 */
static int mapping_matches(const grant *g, const redp2p_registration *r) {
    size_t reflexive = 0;
    if (strcmp(r->id, g->registration.id) ||
        r->mode != g->registration.mode ||
        r->requires_secret != g->registration.requires_secret) return 0;
    for (size_t i = 0; i < r->count; ++i) {
        const redp2p_candidate *candidate = &r->candidates[i];
        if (candidate->type == REDP2P_HOST) {
            if (!redp2p_candidate_local(candidate) ||
                candidate->port != r->port) return 0;
            continue;
        }
        if (candidate->family != g->mapped.family ||
            candidate->port != g->mapped.port ||
            memcmp(candidate->address, g->mapped.address, 16)) return 0;
        ++reflexive;
    }
    return reflexive == 1;
}

/**
 * Check local activation independently of a pending slot's owner.
 * @return Nonzero when the grant's current snapshot remains eligible.
 */
static int activated(const grant *g, uint64_t now) {
    return g && g->active && mapping_current(g, now) &&
        mapping_matches(g, &g->registration);
}

/**
 * Require live activation of both participants for pending work.
 * @return Nonzero for a visible publication or eligible pending slot.
 */
static int eligible(const grant *g, uint64_t now) {
    return activated(g, now) &&
        (!g->connection[0] || activated(g->owner, now));
}

/**
 * Recognize a bounded remapping pause for a previously activated grant.
 * Never authorize mailbox operations while the grant is in this state.
 * @return Nonzero when a fresh credential can reestablish activation.
 */
static int remapping(const grant *g, uint64_t now) {
    return g && g->activated_once && g->deadline > now &&
        g->stun_generation && g->stun_deadline > now;
}

/**
 * Check whether a retained owner has a valid active lease.
 * @return Nonzero for an eligible publication.
 */
static int owner_live(const char *id, void *context) {
    kc_redp2p_index_t *idx = context;
    for (grant *g = idx->grants; g; g = g->next)
        if (!g->connection[0] && !strcmp(g->registration.id, id) &&
            eligible(g, now_ms())) return 1;
    return 0;
}

/**
 * Retire expired grants and suspend invalid activation without extending TTL.
 * @return void.
 */
static void prune(kc_redp2p_index_t *idx, uint64_t now) {
    for (grant *g = idx->grants; g; g = g->next) {
        if (g->stun_challenge.bytes && g->stun_challenge_deadline <= now)
            clear_challenge(idx, g);
        if (g->stun_deadline && g->stun_deadline <= now)
            clear_credential(idx, g);
        if (g->active && !activated(g, now)) g->active = 0;
        if (g->mapping_deadline && g->mapping_deadline <= now) {
            g->mapping_deadline = 0;
            g->mapped = (redp2p_candidate){0};
        }
        if (g->owner && g->owner->deadline <= now) {
            g->deadline = 0;
            detach_pending(g);
        }
    }
    grant **link = &idx->grants;
    while (*link) {
        if ((*link)->deadline <= now && remove_grant(idx, link)) continue;
        link = &(*link)->next;
    }
    for (size_t i = 0; i < 256; ++i) {
        challenge *c = &idx->challenges[i];
        if (c->entity.bytes && c->deadline <= now) {
            kc_pow_free(c->entity.bytes);
            memset(c, 0, sizeof(*c));
        }
    }
    for (size_t i = 0; i < 64; ++i)
        if (idx->cache[i].expires && idx->cache[i].expires <= now)
            evict(idx, &idx->cache[i]);
    for (size_t i = 0; i < 256; ++i)
        if (idx->resumes[i].deadline <= now)
            memset(&idx->resumes[i], 0, sizeof(idx->resumes[i]));
    if (idx->owners && now >= idx->owner_sweep) {
        uint64_t wall = wall_time();
        idx->owner_sweep = now + 1000;
        for (grant *g = idx->grants; g; g = g->next) {
            redp2p_contract owner;
            if (g->managed && g->confirmed && !eligible(g, now) &&
                redp2p_owners_get(idx->owners, g->registration.id,
                    wall, &owner) == KC_REDP2P_NOT_FOUND)
                g->deadline = 0;
        }
        for (grant *g = idx->grants; g; g = g->next)
            if (g->owner && !g->owner->deadline) {
                detach_pending(g);
                g->deadline = 0;
            }
        grant **expired = &idx->grants;
        while (*expired) {
            if (!(*expired)->deadline && remove_grant(idx, expired)) continue;
            expired = &(*expired)->next;
        }
        int rc = redp2p_owners_expire(idx->owners, wall, owner_live, idx);
        if (rc) atomic_store(&idx->error_status, rc);
    }
}

/**
 * Find an active or enrolling publisher/consumer by its bounded identity.
 * @return Matching grant or NULL.
 */
static grant *find_grant(kc_redp2p_index_t *idx, const char *id,
    const char *conn) {
    for (grant *g = idx->grants; g; g = g->next) {
        if (!strcmp(g->registration.id, id) && !strcmp(g->connection, conn))
            return g;
    }
    return NULL;
}

/**
 * Issue one source-limited challenge bound to register and its exact intent.
 * @return Public status.
 */
static int issue(kc_redp2p_index_t *idx, const char *source,
    const redp2p_field *f, size_t n, uint8_t *reply, size_t cap, size_t *size) {
    redp2p_registration r;
    challenge *available = NULL;
    size_t issued = 0;
    if (n != 2 || !layout(f, n, 1) || f[0].size != 1 ||
        f[0].value[0] != REDP2P_OP_REGISTER ||
        redp2p_intent_decode(&r, f[1].value, f[1].size))
        return KC_REDP2P_EPROTO;
    if (!idx->effort) return KC_REDP2P_OK;
    if (!redp2p_admission_take(&idx->admission, source, now_ms()))
        return KC_REDP2P_EBUSY;
    for (size_t i = 0; i < 256; ++i) {
        challenge *c = &idx->challenges[i];
        if (!c->entity.bytes) available = c;
        else if (!strcmp(c->host, source)) ++issued;
    }
    if (!available || issued >= 8) return KC_REDP2P_EFULL;
    buffer entity = {0};
    if (kc_pow_challenge_with_backend(KC_POW_BACKEND_HASHWX, idx->effort,
        &entity.bytes, &entity.size)) return KC_REDP2P_ENET;
    redp2p_field field = {1, REDP2P_FIELD_BYTES, entity.bytes, entity.size};
    int rc = redp2p_payload_encode(reply, cap, &field, 1, size);
    if (rc) {
        kc_pow_free(entity.bytes);
        return rc;
    }
    available->entity = entity;
    available->deadline = now_ms() + CHALLENGE_MS;
    strcpy(available->host, source);
    memcpy(available->context, f[1].value, f[1].size);
    available->length = f[1].size;
    return KC_REDP2P_OK;
}

/**
 * Verify the solution against the issued challenge and consume exactly once.
 * @return Public status.
 */
static int consume(kc_redp2p_index_t *idx, const char *source,
    const redp2p_field *intent, const redp2p_field *proof) {
    if (!idx->effort) return (proof[0].size || proof[1].size) ?
        KC_REDP2P_EAUTH : KC_REDP2P_OK;
    size_t expected;
    if (kc_pow_size(proof[1].value, proof[1].size, &expected) ||
        expected != proof[1].size) return KC_REDP2P_EAUTH;
    for (size_t i = 0; i < 256; ++i) {
        challenge *c = &idx->challenges[i];
        if (!c->entity.bytes || strcmp(c->host, source) ||
            c->entity.size != proof[0].size || c->length != intent->size ||
            memcmp(c->context, intent->value, c->length) ||
            memcmp(c->entity.bytes, proof[0].value, c->entity.size)) continue;
        if (kc_pow_verify(c->entity.bytes, c->entity.size, proof[1].value,
            proof[1].size)) break;
        kc_pow_free(c->entity.bytes);
        memset(c, 0, sizeof(*c));
        return KC_REDP2P_OK;
    }
    return KC_REDP2P_EAUTH;
}

/**
 * Count still-live pending admissions from one original signaling source.
 * Active publications retain their normal lease and do not occupy this
 * provisional source quota.
 * @return Nonzero when another provisional grant can be allocated.
 */
static int source_capacity(kc_redp2p_index_t *idx, const char *source) {
    size_t count = 0;
    for (grant *g = idx->grants; g; g = g->next) {
        if (!strcmp(g->admission_source, source) &&
            (g->connection[0] || !g->activated) && ++count >= 64)
            return 0;
    }
    return 1;
}

/**
 * Allocate an expiring grant and deliver its invitation on a protected path.
 * @return Public status.
 */
static int invite(kc_redp2p_index_t *idx, grant *g, uint8_t *reply,
    size_t cap, size_t *size) {
    char *remote = NULL, *code = NULL;
    if (kc_pact_invite(idx->trust, &remote, &code)) {
        free(g);
        return KC_REDP2P_EAUTH;
    }
    memcpy(g->remote, remote, sizeof(g->remote));
    int publisher = !g->connection[0];
    int rc = KC_REDP2P_OK;
    if (publisher) {
        redp2p_contract owner;
        rc = redp2p_owners_prepare(idx->owners, remote,
            g->registration.id, &owner);
        if (rc) {
            kc_pact_revoke(idx->trust, remote);
            kc_pact_free(remote);
            kc_pact_free(code);
            free(g);
            return rc;
        }
        strcpy(g->registration.id, owner.id);
        g->vip = owner.vip;
        g->managed = 1;
    }
    redp2p_field fields[] = {
        {1, REDP2P_FIELD_BYTES, (uint8_t *)remote, strlen(remote)},
        {2, REDP2P_FIELD_BYTES, (uint8_t *)code, strlen(code)},
        {3, REDP2P_FIELD_BYTES, (uint8_t *)g->registration.id,
            strlen(g->registration.id)}
    };
    rc = redp2p_payload_encode(reply, cap, fields, publisher ? 3 : 2, size);
    g->deadline = now_ms() + PENDING_MS;
    g->next = idx->grants;
    idx->grants = g;
    if (g->owner) {
        g->sibling = g->owner->children;
        g->owner->children = g;
        ++idx->pending;
    } else ++idx->publications;
    if (rc) remove_grant(idx, &idx->grants);
    kc_pact_free(remote);
    kc_pact_free(code);
    return rc;
}

/**
 * Reserve one publisher seat after verifying credential, challenge and ID.
 * @return Public status.
 */
static int register_intent(kc_redp2p_index_t *idx, const char *source,
    const redp2p_field *f, size_t n, uint8_t *reply, size_t cap, size_t *size) {
    redp2p_registration intent;
    const char *password = idx->password;
    int vip = 0;
    size_t ordinary = 0;
    if (n != 4 || !layout(f, n, 1) ||
        redp2p_intent_decode(&intent, f[0].value, f[0].size))
        return KC_REDP2P_EPROTO;
    if (!redp2p_admission_take(&idx->admission, source, now_ms()))
        return KC_REDP2P_EBUSY;
    if (!source_capacity(idx, source)) return KC_REDP2P_EFULL;
    for (size_t i = 0; i < idx->vip_count; ++i) {
        if (!strcmp(idx->vips[i].id, intent.id)) {
            password = idx->vips[i].pass;
            vip = 1;
            break;
        }
    }
    if (intent.id[0] && !vip) return KC_REDP2P_EAUTH;
    if (!password_matches(password, &f[1])) return KC_REDP2P_EAUTH;
    int rc = consume(idx, source, f, f + 2);
    if (rc) return rc;
    if (find_grant(idx, intent.id, "")) return KC_REDP2P_EEXIST;
    for (grant *g = idx->grants; g; g = g->next)
        if (!g->connection[0] && !g->vip) ++ordinary;
    if (idx->publications >= idx->max_publications || (!vip &&
        ordinary >= idx->max_publications - idx->reserved)) return KC_REDP2P_EFULL;
    grant *g = calloc(1, sizeof(*g));
    if (!g) return KC_REDP2P_ENOMEM;
    g->vip = vip;
    g->registration = intent;
    strcpy(g->admission_source, source);
    return invite(idx, g, reply, cap, size);
}

/**
 * Reserve an independent consumer slot and issue its private credential.
 * @return Public status.
 */
static int punch(kc_redp2p_index_t *idx, const char *source,
    const redp2p_field *f, size_t n, uint8_t *reply, size_t cap, size_t *size) {
    char id[KC_REDP2P_ID_MAX + 1] = {0}, conn[KC_REDP2P_ID_MAX + 1] = {0};
    if (n != 2 || !layout(f, n, 1) || !identifier(f[0].value, f[0].size) ||
        !identifier(f[1].value, f[1].size) || f[1].size < 32)
        return KC_REDP2P_EPROTO;
    if (redp2p_id_normalize(id, (const char *)f[0].value, f[0].size))
        return KC_REDP2P_EPROTO;
    memcpy(conn, f[1].value, f[1].size);
    uint64_t now = now_ms();
    if (!redp2p_admission_take(&idx->admission, source, now))
        return KC_REDP2P_EBUSY;
    grant *pub = find_grant(idx, id, "");
    if (!eligible(pub, now)) return KC_REDP2P_NOT_FOUND;
    if (!redp2p_admission_punch(&idx->admission, source, id, now))
        return KC_REDP2P_EBUSY;
    if (!source_capacity(idx, source)) return KC_REDP2P_EFULL;
    if (find_grant(idx, id, conn)) return KC_REDP2P_EEXIST;
    size_t count = 0;
    for (grant *g = idx->grants; g; g = g->next)
        if (g->connection[0] && !strcmp(g->registration.id, id)) ++count;
    if (count >= 32 || idx->pending >= idx->max_pending) return KC_REDP2P_EFULL;
    grant *g = calloc(1, sizeof(*g));
    if (!g) return KC_REDP2P_ENOMEM;
    strcpy(g->registration.id, id);
    g->registration.mode = pub->registration.mode;
    g->registration.requires_secret = pub->registration.requires_secret;
    strcpy(g->connection, conn);
    g->owner = pub;
    strcpy(g->admission_source, source);
    return invite(idx, g, reply, cap, size);
}

/**
 * Match the UID proved by Pact before accepting a confirmation.
 * @return Public status.
 */
static int confirm(kc_redp2p_index_t *idx, const redp2p_message *request,
    const redp2p_field *f, size_t n) {
    if (n != 4 || !layout(f, n, 5) || f[0].size != KC_PACT_UID_SIZE ||
        f[1].size != KC_PACT_UID_SIZE || memchr(f[1].value, 0, f[1].size) ||
        !f[2].size || f[2].size > 1024 || memchr(f[2].value, 0, f[2].size))
        return KC_REDP2P_EPROTO;
    grant *g = NULL;
    for (grant *p = idx->grants; p; p = p->next) {
        if (matches(f, p->remote)) g = p;
        else if (matches(&f[1], p->local)) return KC_REDP2P_EAUTH;
    }
    if (!g || !g->deadline || g->resumed ||
        (g->connection[0] != 0) != (request->operation == REDP2P_OP_PUNCH_REQ))
        return KC_REDP2P_EAUTH;
    if (g->local[0]) {
        if (!matches(&f[1], g->local)) return KC_REDP2P_EAUTH;
        for (size_t i = 0; i < 64; ++i) {
            cached *c = &idx->cache[i];
            if (c->request.bytes && !strcmp(c->remote, g->remote) &&
                c->operation == request->operation &&
                c->correlation == request->sequence &&
                c->request.size == request->payload_size &&
                !memcmp(c->request.bytes, request->payload, c->request.size))
                return KC_REDP2P_OK;
        }
        return KC_REDP2P_EAUTH;
    }
    if (request->payload_size > RESPONSE_LIMIT) return KC_REDP2P_ETOOBIG;
    cached item = {0};
    item.request.bytes = malloc(request->payload_size);
    if (!item.request.bytes) return KC_REDP2P_ENOMEM;
    item.request.size = request->payload_size;
    memcpy(item.request.bytes, request->payload, item.request.size);
    char confirmation[1025];
    memcpy(confirmation, f[2].value, f[2].size);
    confirmation[f[2].size] = 0;
    int rc = kc_pact_confirm(idx->trust, g->remote, confirmation);
    erase(confirmation, sizeof(confirmation));
    if (rc) rc = KC_REDP2P_EAUTH;
    else {
        char local[KC_PACT_UID_SIZE + 1] = {0};
        memcpy(local, f[1].value, KC_PACT_UID_SIZE);
        redp2p_control expected = {g->remote, local, g->registration.id,
            g->connection, 0, 0, request->sequence, request->operation, 0};
        void *proof;
        size_t length;
        rc = redp2p_control_read(idx->trust, &expected, f[3].value, f[3].size,
            &proof, &length);
        if (!rc && (length != 4 || memcmp(proof, "bind", 4))) rc = KC_REDP2P_EAUTH;
        kc_pact_free(proof);
        if (!rc && g->managed)
            rc = redp2p_owners_commit(idx->owners, g->remote, wall_time());
        if (!rc) {
            memcpy(g->local, local, sizeof(local));
            g->confirmed = g->managed;
        } else g->deadline = 0;
    }
    if (rc) free(item.request.bytes);
    else {
        strcpy(item.remote, g->remote);
        item.operation = request->operation;
        item.correlation = request->sequence;
        item.status = REDP2P_WIRE_OK;
        item.expires = now_ms() + PENDING_MS;
        remember(idx, &item);
    }
    return rc;
}

/**
 * Reopen persistent ownership using a fresh Pact-bound challenge.
 * @return Public status.
 */
static int resume(kc_redp2p_index_t *idx, const char *source,
    const redp2p_message *request, const redp2p_field *f, size_t n,
    uint8_t *reply, size_t cap, size_t *size) {
    redp2p_registration intent;
    redp2p_contract owner;
    if ((n != 3 && n != 4) || !layout(f, n, 9) ||
        f[1].size != KC_PACT_UID_SIZE || f[2].size != KC_PACT_UID_SIZE ||
        redp2p_intent_decode(&intent, f[0].value, f[0].size) || !intent.id[0])
        return KC_REDP2P_EPROTO;
    int rc = redp2p_owners_get(idx->owners, intent.id, wall_time(), &owner);
    if (rc) return rc;
    if (!matches(f + 1, owner.uid) || !matches(f + 2, owner.local))
        return KC_REDP2P_EAUTH;
    if (n == 4) {
        for (size_t i = 0; i < 64; ++i) {
            cached *c = &idx->cache[i];
            if (c->request.bytes && c->operation == request->operation &&
                c->correlation == request->sequence &&
                !strcmp(c->remote, owner.uid) &&
                c->request.size == request->payload_size &&
                !memcmp(c->request.bytes, request->payload, c->request.size)) {
                if (c->response.size > cap) return KC_REDP2P_EFULL;
                memcpy(reply, c->response.bytes, c->response.size);
                *size = c->response.size;
                return KC_REDP2P_OK;
            }
        }
    }
    if (!redp2p_admission_take(&idx->admission, source, now_ms()))
        return KC_REDP2P_EBUSY;
    if (!source_capacity(idx, source)) return KC_REDP2P_EFULL;
    if (find_grant(idx, intent.id, "")) return KC_REDP2P_EEXIST;
    if (idx->publications >= idx->max_publications) return KC_REDP2P_EFULL;
    if (!owner.vip) {
        size_t ordinary = 0;
        for (grant *g = idx->grants; g; g = g->next)
            if (!g->connection[0] && !g->vip) ++ordinary;
        if (ordinary >= idx->max_publications - idx->reserved)
            return KC_REDP2P_EFULL;
    }
    resume_challenge *slot = NULL, *available = NULL;
    size_t issued = 0;
    uint64_t now = now_ms();
    for (size_t i = 0; i < 256; ++i) {
        resume_challenge *c = &idx->resumes[i];
        if (c->deadline <= now) available = c;
        else {
            if (!strcmp(c->source, source)) ++issued;
            if (!strcmp(c->remote, owner.uid)) slot = c;
        }
    }
    if (n == 3) {
        if (slot && (strcmp(slot->source, source) ||
            slot->size != f[0].size ||
            memcmp(slot->intent, f[0].value, slot->size)))
            return KC_REDP2P_EBUSY;
        if (!slot) {
            if (!available || issued >= 8) return KC_REDP2P_EFULL;
            slot = available;
            memset(slot, 0, sizeof(*slot));
            rc = redp2p_stun_random(slot->session, sizeof(slot->session));
            if (rc) return rc;
            strcpy(slot->remote, owner.uid);
            strcpy(slot->source, source);
            memcpy(slot->intent, f[0].value, f[0].size);
            slot->size = f[0].size;
            slot->deadline = now + PENDING_MS;
        }
        redp2p_field field = {1, REDP2P_FIELD_BYTES,
            slot->session, sizeof(slot->session)};
        return redp2p_payload_encode(reply, cap, &field, 1, size);
    }
    if (!slot || strcmp(slot->source, source) || slot->size != f[0].size ||
        memcmp(slot->intent, f[0].value, slot->size))
        return KC_REDP2P_EAUTH;
    redp2p_control record = {owner.uid, owner.local, owner.id, "",
        0, 0, request->sequence, REDP2P_OP_REGISTER, 0};
    void *proof = NULL;
    size_t length = 0;
    rc = redp2p_control_read_session(idx->trust, &record, slot->session,
        f[3].value, f[3].size, &proof, &length);
    if (!rc && (record.sequence != 1 || length != slot->size ||
        memcmp(proof, slot->intent, length))) rc = KC_REDP2P_EAUTH;
    kc_pact_free(proof);
    if (rc) return rc;
    if (!redp2p_admission_resume(&idx->admission, owner.uid, now))
        return KC_REDP2P_EBUSY;
    record.sender = owner.local;
    record.recipient = owner.uid;
    record.status = REDP2P_WIRE_OK;
    void *sealed = NULL;
    rc = redp2p_control_seal_session(idx->trust, &record, slot->session,
        "resume", 6, &sealed, &length);
    if (!rc) {
        redp2p_field field = {1, REDP2P_FIELD_BYTES, sealed, length};
        rc = redp2p_payload_encode(reply, cap, &field, 1, size);
    }
    kc_pact_free(sealed);
    if (rc) return rc;
    if (request->payload_size + *size > CACHE_LIMIT)
        return KC_REDP2P_ETOOBIG;
    cached item = {0};
    grant *g = calloc(1, sizeof(*g));
    item.request.bytes = malloc(request->payload_size);
    item.response.bytes = malloc(*size);
    if (!g || !item.request.bytes || !item.response.bytes) {
        free(g);
        free(item.request.bytes);
        free(item.response.bytes);
        return KC_REDP2P_ENOMEM;
    }
    g->registration = intent;
    g->managed = g->confirmed = g->resumed = 1;
    g->vip = owner.vip;
    strcpy(g->admission_source, source);
    g->deadline = now + PENDING_MS;
    strcpy(g->remote, owner.uid);
    strcpy(g->local, owner.local);
    memcpy(g->session, slot->session, sizeof(g->session));
    memset(slot, 0, sizeof(*slot));
    for (size_t i = 0; i < 64; ++i)
        if (!strcmp(idx->cache[i].remote, owner.uid))
            evict(idx, &idx->cache[i]);
    g->next = idx->grants;
    idx->grants = g;
    ++idx->publications;
    strcpy(item.remote, g->remote);
    item.operation = request->operation;
    item.correlation = request->sequence;
    item.status = REDP2P_WIRE_OK;
    item.expires = g->deadline;
    memcpy(item.request.bytes, request->payload, request->payload_size);
    item.request.size = request->payload_size;
    memcpy(item.response.bytes, reply, *size);
    item.response.size = *size;
    remember(idx, &item);
    return KC_REDP2P_OK;
}

typedef struct {
    grant *actor;
    grant *target;
    char watch_ticket[REDP2P_WS_TICKET];
    grant *polled[4];
    size_t poll_count;
    redp2p_registration update;
    buffer post;
    unsigned mailbox;
    int take;
    int close;
    int renew;
    int activate;
    buffer stun_challenge;
    uint64_t stun_generation;
    uint64_t stun_deadline;
    uint8_t stun_purpose;
    char stun_username[33];
    uint8_t stun_key[32];
    int issue_stun;
    int authorize_stun;
    int candidate_post;
} mutation;

/**
 * Read one unsigned integer from a validated big-endian field.
 * @return Integer value.
 */
static uint64_t field_number(const redp2p_field *field) {
    uint64_t value = 0;
    for (size_t i = 0; i < field->size; ++i)
        value = (value << 8) | field->value[i];
    return value;
}

/**
 * Serialize one bounded unsigned integer in big-endian order.
 * @return void.
 */
static void number_bytes(uint8_t *out, size_t size, uint64_t value) {
    while (size) {
        out[--size] = (uint8_t)value;
        value >>= 8;
    }
}

/**
 * Bound a STUN lifetime to its owning grant.
 * @return Absolute monotonic deadline.
 */
static uint64_t stun_expiry(const grant *g, uint64_t now, unsigned duration) {
    uint64_t deadline = now + duration;
    return deadline < g->deadline ? deadline : g->deadline;
}

/**
 * Check the requested issuance purpose against the last issued generation.
 * @return Nonzero for a valid next generation.
 */
static int stun_purpose_valid(const grant *g, uint8_t purpose) {
    return g->stun_generation != UINT64_MAX &&
        purpose == (g->stun_generation ? 2 : 1);
}

/**
 * Validate one complete opaque proof-of-work entity.
 * @return Nonzero for a bounded, complete entity.
 */
static int pow_entity(const redp2p_field *f) {
    size_t expected;
    return f->type == REDP2P_FIELD_BYTES && f->size &&
        f->size <= STUN_ENTITY_MAX &&
        !kc_pow_size(f->value, f->size, &expected) && expected == f->size;
}

/**
 * Prepare a new grant-bound challenge with mandatory positive HashWX effort.
 * @return Public status.
 */
static int prepare_stun_challenge(kc_redp2p_index_t *idx, mutation *m,
    const uint8_t *body, size_t length, uint8_t *reply, size_t *size) {
    grant *g = m->actor;
    redp2p_field field;
    size_t count, outstanding = 0;
    uint64_t now = now_ms();
    if (redp2p_payload_decode(&field, 1, body, length, &count) ||
        count != 1 || field.id != 1 || field.type != REDP2P_FIELD_U8)
        return KC_REDP2P_EPROTO;
    if (g->deadline <= now || !stun_purpose_valid(g, field.value[0]))
        return KC_REDP2P_EAUTH;
    for (grant *p = idx->grants; p; p = p->next)
        if (p != g && p->stun_challenge.bytes) ++outstanding;
    if (outstanding >= STUN_CHALLENGES) return KC_REDP2P_EFULL;
    if (kc_pow_challenge_with_backend(KC_POW_BACKEND_HASHWX,
        idx->stun_effort, &m->stun_challenge.bytes, &m->stun_challenge.size))
        return KC_REDP2P_ENET;
    if (!m->stun_challenge.size || m->stun_challenge.size > STUN_ENTITY_MAX)
        return KC_REDP2P_EPROTO;
    m->stun_generation = g->stun_generation + 1;
    m->stun_purpose = field.value[0];
    m->stun_deadline = stun_expiry(g, now, STUN_CHALLENGE_MS);
    uint8_t generation[8], duration[4];
    number_bytes(generation, sizeof(generation), m->stun_generation);
    number_bytes(duration, sizeof(duration), m->stun_deadline - now);
    redp2p_field fields[] = {
        {1, REDP2P_FIELD_U64, generation, sizeof(generation)},
        {2, REDP2P_FIELD_BYTES, m->stun_challenge.bytes,
            m->stun_challenge.size},
        {3, REDP2P_FIELD_U32, duration, sizeof(duration)}
    };
    int rc = redp2p_payload_encode(reply, SIGNAL_LIMIT, fields, 3, size);
    if (!rc) m->issue_stun = 1;
    return rc;
}

/**
 * Verify the proof and prepare an independent temporary STUN credential.
 * @return Public status.
 */
static int prepare_stun_authorize(kc_redp2p_index_t *idx, mutation *m,
    const uint8_t *body, size_t length, uint8_t *reply, size_t *size) {
    grant *g = m->actor;
    redp2p_field f[4];
    size_t count;
    uint64_t now = now_ms();
    if (redp2p_payload_decode(f, 4, body, length, &count) || count != 4 ||
        f[0].id != 1 || f[0].type != REDP2P_FIELD_U8 ||
        f[1].id != 2 || f[1].type != REDP2P_FIELD_U64 ||
        f[2].id != 3 || !pow_entity(&f[2]) ||
        f[3].id != 4 || !pow_entity(&f[3])) return KC_REDP2P_EPROTO;
    if (g->deadline <= now || !g->stun_challenge.bytes ||
        g->stun_challenge_deadline <= now ||
        !stun_purpose_valid(g, f[0].value[0]) ||
        g->stun_purpose != f[0].value[0] ||
        field_number(&f[1]) != g->stun_generation + 1 ||
        f[2].size != g->stun_challenge.size ||
        memcmp(f[2].value, g->stun_challenge.bytes, f[2].size) ||
        kc_pow_verify(f[2].value, f[2].size, f[3].value, f[3].size))
        return KC_REDP2P_EAUTH;
    uint8_t random[16];
    static const char hex[] = "0123456789abcdef";
    int rc = redp2p_stun_random(random, sizeof(random));
    if (!rc) rc = redp2p_stun_random(m->stun_key, sizeof(m->stun_key));
    if (!rc) {
        for (size_t i = 0; i < sizeof(random); ++i) {
            m->stun_username[i * 2] = hex[random[i] >> 4];
            m->stun_username[i * 2 + 1] = hex[random[i] & 15];
        }
    }
    erase(random, sizeof(random));
    if (rc) return rc;
    for (grant *p = idx->grants; p; p = p->next)
        if (p->stun_deadline > now &&
            !strcmp(p->stun_username, m->stun_username))
            return KC_REDP2P_EAUTH;
    m->stun_generation = g->stun_generation + 1;
    m->stun_deadline = stun_expiry(g, now, idx->stun_credential_ms);
    uint8_t generation[8], duration[4], port[2];
    number_bytes(generation, sizeof(generation), m->stun_generation);
    number_bytes(duration, sizeof(duration), m->stun_deadline - now);
    number_bytes(port, sizeof(port), idx->stun_public_port);
    redp2p_field fields[] = {
        {1, REDP2P_FIELD_U64, generation, sizeof(generation)},
        {2, REDP2P_FIELD_BYTES, (const uint8_t *)m->stun_username, 32},
        {3, REDP2P_FIELD_BYTES, m->stun_key, sizeof(m->stun_key)},
        {4, REDP2P_FIELD_BYTES, (const uint8_t *)idx->stun_public_host,
            strlen(idx->stun_public_host)},
        {5, REDP2P_FIELD_U16, port, sizeof(port)},
        {6, REDP2P_FIELD_U32, duration, sizeof(duration)}
    };
    rc = redp2p_payload_encode(reply, SIGNAL_LIMIT, fields, 6, size);
    if (!rc) m->authorize_stun = 1;
    return rc;
}

/**
 * Release temporary mutation allocations and secret bytes.
 * @return void.
 */
static void mutation_clear(mutation *m) {
    free(m->post.bytes);
    kc_pow_free(m->stun_challenge.bytes);
    erase(m->stun_key, sizeof(m->stun_key));
}

/**
 * Decode one activation request and prepare a grant-scoped transition.
 * @return Authenticated operation status.
 */
static int activation(kc_redp2p_index_t *idx, mutation *m,
    const uint8_t *body, size_t length, uint8_t *reply, size_t *size) {
    grant *g = m->actor;
    redp2p_field fields[2];
    size_t count;
    uint64_t generation = 0, now = now_ms();
    if (redp2p_payload_decode(fields, 2, body, length, &count) ||
        count != 2 || fields[0].id != 1 ||
        fields[0].type != REDP2P_FIELD_U64 || fields[1].id != 2 ||
        fields[1].type != REDP2P_FIELD_BYTES ||
        redp2p_registration_decode(&m->update, fields[1].value,
            fields[1].size)) return KC_REDP2P_EPROTO;
    for (size_t i = 0; i < 8; ++i)
        generation = (generation << 8) | fields[0].value[i];
    if (!generation || generation != g->stun_generation ||
        !mapping_current(g, now) || !mapping_matches(g, &m->update))
        return KC_REDP2P_EAUTH;
    if (g->connection[0] && !eligible(g->owner, now))
        return KC_REDP2P_EAUTH;
    if (!g->connection[0] && !g->activated) m->renew = 1;
    uint32_t remaining = m->renew ? idx->lease :
        (uint32_t)(g->deadline - now);
    uint8_t duration[] = {(uint8_t)(remaining >> 24),
        (uint8_t)(remaining >> 16), (uint8_t)(remaining >> 8),
        (uint8_t)remaining};
    redp2p_field field = {1, REDP2P_FIELD_U32, duration, sizeof(duration)};
    int rc = redp2p_payload_encode(reply, SIGNAL_LIMIT, &field, 1, size);
    if (!rc) m->activate = 1;
    return rc;
}

/**
 * Mint a short-lived opaque ticket over the existing sealed control path.
 * @return Public status.
 */
static int watch_ticket(mutation *m, uint8_t *reply, size_t *size) {
    static const char hex[] = "0123456789abcdef";
    uint8_t random[32];
    int rc = redp2p_stun_random(random, sizeof(random));
    if (rc) return rc;
    for (size_t i = 0; i < sizeof(random); ++i) {
        m->watch_ticket[2 * i] = hex[random[i] >> 4];
        m->watch_ticket[2 * i + 1] = hex[random[i] & 15u];
    }
    erase(random, sizeof(random));
    *size = REDP2P_WS_TICKET - 1;
    memcpy(reply, m->watch_ticket, *size);
    return KC_REDP2P_OK;
}

/**
 * Plan a control operation without changing state before sealing its reply.
 * @return Operation status for the authenticated response.
 */
static int prepare(kc_redp2p_index_t *idx, mutation *m,
    const redp2p_control *r, const uint8_t *body, size_t length,
    uint8_t *reply, size_t *size) {
    grant *g = m->actor;
    int consumer = !!g->connection[0];
    if (consumer && strcmp(g->connection, r->connection)) return KC_REDP2P_EAUTH;
    switch (r->operation) {
        case REDP2P_OP_STUN_CHALLENGE:
            if (!consumer && r->connection[0]) return KC_REDP2P_EAUTH;
            return prepare_stun_challenge(idx, m, body, length, reply, size);
        case REDP2P_OP_STUN_AUTHORIZE:
            if (!consumer && r->connection[0]) return KC_REDP2P_EAUTH;
            return prepare_stun_authorize(idx, m, body, length, reply, size);
        case REDP2P_OP_ACTIVATE:
            if (!consumer && r->connection[0]) return KC_REDP2P_EAUTH;
            return activation(idx, m, body, length, reply, size);
        case REDP2P_OP_HEARTBEAT:
            if (consumer || r->connection[0] || !g->activated)
                return KC_REDP2P_EAUTH;
            m->update = g->registration;
            if (length && (redp2p_registration_decode(&m->update, body, length) ||
                strcmp(m->update.id, g->registration.id) ||
                m->update.mode != g->registration.mode)) return KC_REDP2P_EPROTO;
            if (length && (!mapping_current(g, now_ms()) ||
                !mapping_matches(g, &m->update))) return KC_REDP2P_EAUTH;
            reply[0] = (uint8_t)(idx->lease >> 24);
            reply[1] = (uint8_t)(idx->lease >> 16);
            reply[2] = (uint8_t)(idx->lease >> 8);
            reply[3] = (uint8_t)idx->lease;
            *size = 4;
            m->renew = 1;
            return KC_REDP2P_OK;
        case REDP2P_OP_PUNCH_REQ:
            if (!consumer || length) return KC_REDP2P_EPROTO;
            return KC_REDP2P_EAUTH;
        case REDP2P_OP_PUNCH_POLL: {
            uint64_t now = now_ms();
            if (!eligible(g, now) || consumer || r->connection[0])
                return KC_REDP2P_EAUTH;
            if (length == 1 && body[0] == 1) return watch_ticket(m, reply, size);
            if (length) return KC_REDP2P_EPROTO;
            redp2p_field fields[4];
            for (grant *p = g->children; p && m->poll_count < 4; p = p->sibling) {
                if (p->delivered || !eligible(p, now)) continue;
                size_t i = m->poll_count++;
                fields[i] = (redp2p_field){(uint8_t)(i + 1), REDP2P_FIELD_BYTES,
                    (const uint8_t *)p->connection, strlen(p->connection)};
                m->polled[i] = p;
            }
            return redp2p_payload_encode(reply, SIGNAL_LIMIT, fields,
                m->poll_count, size);
        }
        case REDP2P_OP_SIGNALING: {
            if (!r->connection[0] || !length) return KC_REDP2P_EAUTH;
            grant *p = find_grant(idx, r->publication, r->connection);
            if (!p || p->deadline <= now_ms()) return KC_REDP2P_NOT_FOUND;
            if ((consumer && p != g) || (!consumer && p->owner != g))
                return KC_REDP2P_EAUTH;
            m->target = p;
            if (body[0] == 3 && length == 1) {
                m->close = 1;
                return KC_REDP2P_OK;
            }
            uint64_t now = now_ms();
            if (!eligible(g, now) || !eligible(p, now)) {
                if (remapping(p, now) && remapping(p->owner, now))
                    return KC_REDP2P_EBUSY;
                return KC_REDP2P_EAUTH;
            }
            if (body[0] == 1 && length > 1) {
                if (length - 1 > SIGNAL_LIMIT) return KC_REDP2P_ETOOBIG;
                if (body[1] == 1) {
                    redp2p_registration snapshot;
                    if (redp2p_registration_decode(&snapshot, body + 2,
                        length - 2) || !mapping_matches(g, &snapshot))
                        return KC_REDP2P_EAUTH;
                    m->candidate_post = consumer;
                }
                m->mailbox = !consumer;
                if (p->mail[m->mailbox].bytes) return KC_REDP2P_EBUSY;
                m->post.size = length - 1;
                m->post.bytes = malloc(m->post.size);
                if (!m->post.bytes) return KC_REDP2P_ENOMEM;
                memcpy(m->post.bytes, body + 1, m->post.size);
                return KC_REDP2P_OK;
            }
            if (body[0] != 2 || length != 1) return KC_REDP2P_EPROTO;
            m->mailbox = consumer;
            if (!p->mail[m->mailbox].bytes) return KC_REDP2P_NOT_FOUND;
            *size = p->mail[m->mailbox].size;
            memcpy(reply, p->mail[m->mailbox].bytes, *size);
            m->take = 1;
            return KC_REDP2P_OK;
        }
        case REDP2P_OP_DEREGISTER:
            if (consumer || r->connection[0] || length) return KC_REDP2P_EAUTH;
            m->target = g;
            m->close = 1;
            return KC_REDP2P_OK;
        default: return KC_REDP2P_EPROTO;
    }
}

/**
 * Publish an authorized change only after the retry result fits in memory.
 * @return void.
 */
static void apply(kc_redp2p_index_t *idx, mutation *m, uint64_t now) {
    grant *g = m->actor;
    if (m->watch_ticket[0]) {
        memcpy(g->watch_ticket, m->watch_ticket, sizeof(g->watch_ticket));
        g->watch_until = now + 15000u;
    }
    if (m->issue_stun) {
        clear_challenge(idx, g);
        g->stun_challenge = m->stun_challenge;
        m->stun_challenge = (buffer){0};
        g->stun_challenge_deadline = m->stun_deadline;
        g->stun_challenge_sequence = g->sequence;
        g->stun_purpose = m->stun_purpose;
    }
    if (m->authorize_stun) {
        clear_challenge(idx, g);
        clear_credential(idx, g);
        memcpy(g->stun_username, m->stun_username, sizeof(g->stun_username));
        memcpy(g->stun_key, m->stun_key, sizeof(g->stun_key));
        g->stun_generation = m->stun_generation;
        g->stun_deadline = m->stun_deadline;
    }
    if (m->renew) {
        m->actor->registration = m->update;
        m->actor->deadline = now + idx->lease;
    }
    if (m->activate) {
        m->actor->registration = m->update;
        m->actor->activated = 1;
        m->actor->active = 1;
        m->actor->activated_once = 1;
        if (g->owner) redp2p_listener_notify(idx->listener, g->owner->remote);
    }
    for (size_t i = 0; i < m->poll_count; ++i) m->polled[i]->delivered = 1;
    if (m->take) {
        if (!g->connection[0]) m->target->claimed = 1;
        free(m->target->mail[m->mailbox].bytes);
        m->target->mail[m->mailbox] = (buffer){0};
    }
    if (m->post.bytes) {
        m->target->mail[m->mailbox] = m->post;
        m->post.bytes = NULL;
        if (m->candidate_post) m->target->snapshot_posted = 1;
    }
    if (m->close) {
        m->target->deadline = 0;
        prune(idx, now);
    }
}

/**
 * Check cached work against current grant eligibility before returning it.
 * @return Nonzero when the response may still be delivered.
 */
static int cache_eligible(kc_redp2p_index_t *idx, const cached *item) {
    if (!item->gated && !item->stun_generation &&
        !item->stun_challenge_sequence) return 1;
    grant *g = idx->grants;
    uint64_t now = now_ms();
    while (g && strcmp(g->remote, item->remote)) g = g->next;
    if (!g || g->deadline <= now) return 0;
    if (item->stun_challenge_sequence)
        return g->stun_challenge.bytes && g->stun_challenge_deadline > now &&
            g->stun_challenge_sequence == item->stun_challenge_sequence;
    if (item->stun_generation && (g->stun_generation != item->stun_generation ||
        g->stun_deadline <= now)) return 0;
    if (!item->gated) return 1;
    if (!eligible(g, now)) return 0;
    for (size_t i = 0; i < item->connection_count; ++i) {
        grant *p = find_grant(idx, g->registration.id, item->connections[i]);
        if (!eligible(p, now) || (p != g && p->owner != g) ||
            strcmp(p->remote, item->connection_uids[i]) ||
            p->stun_generation != item->connection_generations[i]) return 0;
    }
    return 1;
}

/**
 * Return an exact cached retry or authenticate, plan and commit a new request.
 * @return Public status; only a sealed reply conveys an operation result.
 */
static int control(kc_redp2p_index_t *idx, const redp2p_message *req,
    const redp2p_field *f, size_t n, uint8_t *reply, size_t cap, size_t *size) {
    if (n != 4 || !layout(f, n, 1) || f[0].size != KC_PACT_UID_SIZE ||
        f[1].size != KC_PACT_UID_SIZE || (f[2].size &&
        !identifier(f[2].value, f[2].size))) return KC_REDP2P_EPROTO;
    for (size_t i = 0; i < 64; ++i) {
        cached *c = &idx->cache[i];
        if (!c->request.bytes || c->operation != req->operation ||
            c->correlation != req->sequence || c->request.size != req->payload_size ||
            memcmp(c->request.bytes, req->payload, c->request.size)) continue;
        if (!cache_eligible(idx, c)) return KC_REDP2P_EAUTH;
        if (c->response.size > cap) return KC_REDP2P_EFULL;
        memcpy(reply, c->response.bytes, c->response.size);
        *size = c->response.size;
        int status;
        redp2p_protocol_status_to_public(c->status, &status);
        return status;
    }
    grant *g = idx->grants;
    while (g && (!g->deadline || !matches(f, g->remote) ||
        !matches(f + 1, g->local))) g = g->next;
    if (!g) return KC_REDP2P_EAUTH;
    char conn[KC_REDP2P_ID_MAX + 1] = {0};
    if (f[2].size) memcpy(conn, f[2].value, f[2].size);
    redp2p_control record = {g->remote, g->local, g->registration.id, conn,
        0, 0, req->sequence, req->operation, 0};
    void *body;
    size_t length;
    int rc = redp2p_control_read_session(idx->trust, &record,
        g->resumed ? g->session : NULL, f[3].value, f[3].size,
        &body, &length);
    if (rc) return rc;
    int fresh = record.sequence > g->sequence;
    for (size_t i = 0; fresh && i < 64; ++i) {
        cached *c = &idx->cache[i];
        if (!strcmp(g->remote, c->remote) && record.nonce == c->nonce) fresh = 0;
    }
    uint8_t result[SIGNAL_LIMIT];
    size_t result_size = 0;
    mutation m = {0};
    m.actor = g;
    int status = fresh ? prepare(idx, &m, &record, body, length, result,
        &result_size) : KC_REDP2P_EAUTH;
    kc_pact_free(body);
    if (!status && g->managed && (m.activate || m.renew))
        status = redp2p_owners_touch(idx->owners, g->remote, wall_time());
    if (status) result_size = 0;
    redp2p_protocol_status_from_public(status, &record.status);
    record.sender = g->local;
    record.recipient = g->remote;
    buffer sealed = {0};
    rc = redp2p_control_seal_session(idx->trust, &record,
        g->resumed ? g->session : NULL, result, result_size,
        &sealed.bytes, &sealed.size);
    erase(result, sizeof(result));
    if (!rc) {
        redp2p_field field = {1, REDP2P_FIELD_BYTES, sealed.bytes, sealed.size};
        size_t limit = cap < RESPONSE_LIMIT ? cap : RESPONSE_LIMIT;
        rc = redp2p_payload_encode(reply, limit, &field, 1, size);
    }
    kc_pact_free(sealed.bytes);
    if (rc || !fresh) {
        mutation_clear(&m);
        return rc ? rc : status;
    }
    cached item = {0};
    size_t charge = req->payload_size + *size;
    if (charge > CACHE_LIMIT) rc = KC_REDP2P_ETOOBIG;
    else {
        item.request.bytes = malloc(req->payload_size);
        item.response.bytes = malloc(*size);
        if (!item.request.bytes || !item.response.bytes) rc = KC_REDP2P_ENOMEM;
    }
    if (rc) {
        *size = 0;
        free(item.request.bytes);
        free(item.response.bytes);
        mutation_clear(&m);
        return rc;
    }
    memcpy(item.request.bytes, req->payload, req->payload_size);
    memcpy(item.response.bytes, reply, *size);
    item.request.size = req->payload_size;
    item.response.size = *size;
    strcpy(item.remote, g->remote);
    item.operation = req->operation;
    item.correlation = req->sequence;
    item.nonce = record.nonce;
    item.status = record.status;
    if (!status && m.issue_stun)
        item.stun_challenge_sequence = record.sequence;
    if (!status && m.authorize_stun)
        item.stun_generation = m.stun_generation;
    if (!status && m.activate) {
        item.stun_generation = g->stun_generation;
        item.gated = 1;
    }
    if (!status && req->operation == REDP2P_OP_PUNCH_POLL) {
        item.gated = 1;
        item.stun_generation = g->stun_generation;
        item.connection_count = m.poll_count;
        for (size_t i = 0; i < m.poll_count; ++i) {
            strcpy(item.connections[i], m.polled[i]->connection);
            strcpy(item.connection_uids[i], m.polled[i]->remote);
            item.connection_generations[i] = m.polled[i]->stun_generation;
        }
    } else if (!status && req->operation == REDP2P_OP_SIGNALING && !m.close) {
        item.gated = 1;
        item.stun_generation = g->stun_generation;
        item.connection_count = 1;
        strcpy(item.connections[0], m.target->connection);
        strcpy(item.connection_uids[0], m.target->remote);
        item.connection_generations[0] = m.target->stun_generation;
    }
    uint64_t now = now_ms();
    item.expires = now + PENDING_MS;
    g->sequence = record.sequence;
    if (!status) apply(idx, &m, now);
    mutation_clear(&m);
    remember(idx, &item);
    return status;
}

/**
 * Write public discovery data without copying any grant credential.
 * @return Public status.
 */
static int discover(kc_redp2p_index_t *idx, uint8_t op, const redp2p_field *f,
    size_t n, uint8_t *reply, size_t cap, size_t *size) {
    uint64_t now = now_ms();
    if (op == REDP2P_OP_LOOKUP) {
        if (n != 1 || !layout(f, n, 1) || !identifier(f->value, f->size))
            return KC_REDP2P_EPROTO;
        char id[KC_REDP2P_ID_MAX + 1] = {0};
        if (redp2p_id_normalize(id, (const char *)f->value, f->size))
            return KC_REDP2P_EPROTO;
        grant *g = find_grant(idx, id, "");
        if (!eligible(g, now)) return KC_REDP2P_NOT_FOUND;
        uint8_t wire[REDP2P_INTENT_MAX];
        size_t length;
        int rc = redp2p_registration_encode(&g->registration, wire, sizeof(wire),
            &length);
        redp2p_field field = {1, REDP2P_FIELD_BYTES, wire, length};
        return rc ? rc : redp2p_payload_encode(reply, cap, &field, 1, size);
    }
    if (n) return KC_REDP2P_EPROTO;
    size_t pos = 4;
    for (grant *g = idx->grants; g; g = g->next) {
        if (!eligible(g, now) || g->connection[0]) continue;
        size_t length = strlen(g->registration.id);
        if (pos + 1 + length > cap) return KC_REDP2P_EFULL;
        reply[pos++] = (uint8_t)length;
        memcpy(reply + pos, g->registration.id, length);
        pos += length;
    }
    if (pos == 4) return KC_REDP2P_OK;
    reply[0] = 1;
    reply[1] = REDP2P_FIELD_BYTES;
    reply[2] = (uint8_t)((pos - 4) >> 8);
    reply[3] = (uint8_t)(pos - 4);
    *size = pos;
    return KC_REDP2P_OK;
}

/**
 * Authorize and execute one index request on a bounded transport.
 * @return Public status.
 */
static int dispatch(void *context, const char *source, int protected_path,
    const redp2p_message *req, uint8_t *reply, size_t cap, size_t *size) {
    kc_redp2p_index_t *idx = context;
    if (!atomic_load(&idx->ready) || atomic_load(&idx->failed) ||
        atomic_load(&idx->stopping)) return KC_REDP2P_ECLOSED;
    redp2p_field fields[8];
    size_t n;
    int rc = redp2p_payload_decode(fields, 8, req->payload, req->payload_size, &n);
    if (rc) return KC_REDP2P_EPROTO;
    lock(idx);
    if (!atomic_load(&idx->ready) || atomic_load(&idx->failed) ||
        atomic_load(&idx->stopping)) {
        unlock(idx);
        return KC_REDP2P_ECLOSED;
    }
    prune(idx, now_ms());
    if (req->flags == REDP2P_FLAG_CONTROL)
        rc = protected_path ?
            control(idx, req, fields, n, reply, cap, size) : KC_REDP2P_EAUTH;
    else if (req->operation == REDP2P_OP_CHALLENGE)
        rc = issue(idx, source, fields, n, reply, cap, size);
    else if (req->operation == REDP2P_OP_LOOKUP || req->operation == REDP2P_OP_LIST)
        rc = discover(idx, req->operation, fields, n, reply, cap, size);
    else if (!protected_path) rc = KC_REDP2P_EAUTH;
    else if (req->operation == REDP2P_OP_REGISTER || req->operation == REDP2P_OP_PUNCH_REQ) {
        if (n && fields[0].id == 5) rc = confirm(idx, req, fields, n);
        else if (req->operation == REDP2P_OP_REGISTER && n &&
            fields[0].id == 9)
            rc = resume(idx, source, req, fields, n, reply, cap, size);
        else if (req->operation == REDP2P_OP_REGISTER)
            rc = register_intent(idx, source, fields, n, reply, cap, size);
        else rc = punch(idx, source, fields, n, reply, cap, size);
    } else rc = KC_REDP2P_EAUTH;
    unlock(idx);
    return rc;
}

/**
 * Consume one live publisher's ticket on the same listener worker.
 * @return Nonzero when this watch belongs to a currently eligible publisher.
 */
static int subscribe_watch(void *context, const char *ticket,
    char owner[KC_PACT_UID_SIZE + 1]) {
    kc_redp2p_index_t *idx = context;
    uint64_t now = now_ms();
    int ok = 0;
    lock(idx);
    if (atomic_load(&idx->ready) && !atomic_load(&idx->stopping)) {
        for (grant *g = idx->grants; g; g = g->next) {
            if (g->owner || !g->watch_ticket[0] || g->watch_until <= now)
                continue;
            unsigned mismatch = 0;
            for (size_t i = 0; i < REDP2P_WS_TICKET - 1; ++i)
                mismatch |= (unsigned char)ticket[i] ^ (unsigned char)g->watch_ticket[i];
            if (mismatch || !eligible(g, now)) continue;
            erase(g->watch_ticket, sizeof(g->watch_ticket));
            g->watch_until = 0;
            for (grant *p = g->children; p; p = p->sibling)
                if (!p->claimed) p->delivered = 0;
            strcpy(owner, g->remote);
            ok = 1;
            break;
        }
    }
    unlock(idx);
    return ok;
}

/**
 * Retain the asynchronous error for delivery outside the transport worker.
 * @return void.
 */
static void on_error(int status, void *context) {
    kc_redp2p_index_t *idx = context;
    atomic_store(&idx->failed, 1);
    atomic_store(&idx->error_status, status);
}

/**
 * Resolve only the credential already admitted under the registry lock.
 * @return Zero for the current admitted username.
 */
static int stun_credentials(void *context, const char *username,
    kc_stun_credentials_t *out) {
    kc_redp2p_index_t *idx = context;
    grant *g = idx->stun_actor;
    uint64_t now = now_ms();
    if (!g || !g->local[0] || g->deadline <= now ||
        g->stun_deadline <= now || strcmp(username, g->stun_username))
        return -1;
    *out = (kc_stun_credentials_t){g->stun_username, g->stun_key,
        sizeof(g->stun_key), KC_STUN_HMAC_SHA256};
    return 0;
}

/**
 * Permit only a bounded successful response to the admitted UDP origin.
 * @return Zero when the datagram is queued.
 */
static int stun_send(void *context, const kc_stun_endpoint_t *destination,
    const void *data, size_t size) {
    kc_redp2p_index_t *idx = context;
    kc_netl_peer_t *peer = idx->stun_peer;
    stun_replay *entry = idx->stun_entry;
    const uint8_t *wire = data;
    grant *g = idx->stun_actor;
    uint64_t now = now_ms();
    if (!peer || !g || !entry || !destination || !destination->host ||
        g->deadline <= now || g->stun_deadline <= now ||
        size < 20 || size > STUN_PACKET_MAX || size > entry->request_size ||
        wire[0] != 1 || wire[1] != 1 ||
        strcmp(destination->host, kc_netl_peer_host(peer)) ||
        destination->port != kc_netl_peer_port(peer) ||
        atomic_load(&idx->failed) || atomic_load(&idx->stopping)) return -1;
    int rc = kc_netl_peer_send(peer, data, size);
    if (!rc) {
        memcpy(entry->data + entry->request_size, data, size);
        entry->response_size = size;
    }
    return rc;
}

/**
 * Find a current credential only after checking the request layout.
 * @return Admitted grant or NULL.
 */
static grant *stun_admit(kc_redp2p_index_t *idx, const void *data,
    size_t size) {
    kc_stun_message_t msg = {0};
    grant *actor = NULL;
    const kc_stun_attribute_t *user = NULL;
    int integrity = 0, valid = 1;
    if (kc_stun_decode(data, size, &msg)) return NULL;
    if (msg.type != KC_STUN_REQUEST) valid = 0;
    for (size_t i = 0; valid && i < msg.attribute_count; ++i) {
        const kc_stun_attribute_t *a = &msg.attributes[i];
        if (a->type == KC_STUN_USERNAME && !user && !integrity &&
            a->size == 32 && !memchr(a->data, 0, a->size)) user = a;
        else if (a->type == KC_STUN_MESSAGE_INTEGRITY_SHA256 && !integrity &&
            user && a->size == 32) integrity = 1;
        else if (a->type != KC_STUN_FINGERPRINT || !integrity ||
            a->size != 4 || i + 1 != msg.attribute_count) valid = 0;
    }
    if (valid && user && integrity && !kc_stun_verify_fingerprint(data, size)) {
        uint64_t now = now_ms();
        for (grant *g = idx->grants; g; g = g->next) {
            if (!g->local[0] || !g->stun_generation || g->deadline <= now ||
                g->stun_deadline <= now || !g->stun_username[0] ||
                memcmp(user->data, g->stun_username, 32)) continue;
            if (!kc_stun_verify_integrity(data, size, g->stun_key,
                sizeof(g->stun_key))) actor = g;
            break;
        }
    }
    kc_stun_message_free(&msg);
    return actor;
}

/**
 * Record the numeric origin of a newly answered Binding transaction.
 * @return void.
 */
static void stun_mapping(grant *g, const char *host, uint16_t port) {
    redp2p_udp_endpoint endpoint = {0};
    redp2p_registration snapshot = {0};
    uint64_t now = now_ms();
    if (g->deadline <= now || g->stun_deadline <= now ||
        strlen(host) >= sizeof(endpoint.host)) return;
    strcpy(endpoint.host, host);
    endpoint.port = port;
    if (redp2p_candidate_add(&snapshot, &endpoint, REDP2P_REFLEXIVE)) {
        g->active = 0;
        g->mapping_deadline = 0;
        g->mapped = (redp2p_candidate){0};
        return;
    }
    if (g->active && !activated(g, now)) g->active = 0;
    g->mapped = snapshot.candidates[0];
    if (g->activated && !mapping_matches(g, &g->registration)) {
        g->active = 0;
        if (g->connection[0] && g->snapshot_posted) {
            g->deadline = 0;
            return;
        }
    }
    g->mapping_deadline = stun_expiry(g, now, STUN_MAPPING_MS);
    if (g->mapping_deadline > g->stun_deadline)
        g->mapping_deadline = g->stun_deadline;
}

/**
 * Match or reserve one non-evictable transaction in a credential generation.
 * @return Existing or new entry, or NULL when the transaction is inadmissible.
 */
static stun_replay *stun_transaction(kc_redp2p_index_t *idx, grant *g,
    const char *host, uint16_t port, const uint8_t *data, size_t size,
    int *repeated) {
    *repeated = 0;
    for (stun_replay *e = g->stun_replays; e; e = e->next) {
        if (memcmp(e->data + 8, data + 8, 12)) continue;
        if (e->port != port || strcmp(e->host, host) ||
            e->request_size != size || memcmp(e->data, data, size))
            return NULL;
        *repeated = 1;
        return e;
    }
    if (g->stun_replay_count >= STUN_REPLAY_MAX ||
        idx->stun_replay_count >= STUN_REPLAY_TOTAL ||
        size * 2 > STUN_REPLAY_BYTES - idx->stun_replay_bytes) return NULL;
    stun_replay *entry = calloc(1, sizeof(*entry) + size * 2);
    if (!entry) return NULL;
    strcpy(entry->host, host);
    entry->port = port;
    entry->request_size = size;
    memcpy(entry->data, data, size);
    entry->next = g->stun_replays;
    g->stun_replays = entry;
    ++g->stun_replay_count;
    ++idx->stun_replay_count;
    idx->stun_replay_bytes += size * 2;
    return entry;
}

/**
 * Admit and dispatch one rate-limited authenticated UDP Binding.
 * @return void.
 */
static void stun_dispatch(kc_redp2p_index_t *idx, kc_netl_peer_t *peer,
    const void *data, size_t size) {
    uint64_t now = now_ms();
    const char *host = kc_netl_peer_host(peer);
    uint16_t port = kc_netl_peer_port(peer);
    redp2p_stun_admission admission;
    if (!redp2p_stun_rate_begin(&idx->stun_rate, host, port, now,
        &admission)) return;
    if (size < 20 || size > STUN_PACKET_MAX) return;
    grant *g = stun_admit(idx, data, size);
    if (!g || !redp2p_stun_rate_accept(&admission, &g->stun_rate, host,
        now)) return;
    int repeated;
    stun_replay *entry = stun_transaction(idx, g, host, port, data, size,
        &repeated);
    now = now_ms();
    if (!entry || g->deadline <= now || g->stun_deadline <= now ||
        atomic_load(&idx->failed) || atomic_load(&idx->stopping)) return;
    if (repeated) {
        if (entry->response_size)
            kc_netl_peer_send(peer, entry->data + entry->request_size,
                entry->response_size);
        return;
    }
    kc_stun_endpoint_t endpoint = {host, port};
    idx->stun_peer = peer;
    idx->stun_actor = g;
    idx->stun_entry = entry;
    kc_stun_server_receive(idx->stun, &endpoint, data, size);
    idx->stun_peer = NULL;
    idx->stun_actor = NULL;
    idx->stun_entry = NULL;
    if (entry->response_size) stun_mapping(g, host, port);
}

/**
 * Serialize UDP admission with grant mutation, expiry and revocation.
 * @return void.
 */
static void stun_received(kc_netl_peer_t *peer, const void *data,
    size_t size, void *context) {
    kc_redp2p_index_t *idx = context;
    if (!atomic_load(&idx->ready) || atomic_load(&idx->failed) ||
        atomic_load(&idx->stopping)) return;
    lock(idx);
    if (!atomic_load(&idx->failed) && !atomic_load(&idx->stopping))
        stun_dispatch(idx, peer, data, size);
    unlock(idx);
}

/**
 * Report terminal UDP transport failure through the index worker.
 * @return void.
 */
static void stun_failed(int status, void *context) {
    on_error(status == KC_NETL_ENOMEM ? KC_REDP2P_ENOMEM :
        KC_REDP2P_ENET, context);
}

/**
 * Resolve the advertised host independently of the UDP bind address.
 * @return Public status.
 */
static int stun_host(kc_redp2p_index_t *idx,
    const kc_redp2p_index_options_t *o) {
    redp2p_index_target target;
    const char *host = o->stun_public_host;
    char authority[264];
    if (!host && o->public_url) {
        host = o->public_url;
        if (!strncmp(host, "http://", 7)) host += 7;
        else if (strncmp(host, "https://", 8)) return KC_REDP2P_EINVAL;
        if (redp2p_index_target_init(&target, host, 0))
            return KC_REDP2P_EINVAL;
    } else {
        if (!host) host = o->listen_host ? o->listen_host : "127.0.0.1";
        if (!*host || strlen(host) > 255) return KC_REDP2P_EINVAL;
        int n = snprintf(authority, sizeof(authority),
            strchr(host, ':') ? "[%s]" : "%s", host);
        if (n <= 0 || (size_t)n >= sizeof(authority) ||
            redp2p_index_target_init(&target, authority, 0) ||
            strcmp(target.host, host)) return KC_REDP2P_EINVAL;
    }
    strcpy(idx->stun_public_host, target.host);
    return KC_REDP2P_OK;
}

/**
 * Bind the index-owned UDP socket and compose a borrowed STUN responder.
 * @return Public status; the index destructor owns partial state.
 */
static int stun_open(kc_redp2p_index_t *idx,
    const kc_redp2p_index_options_t *o) {
    kc_netl_options_t net = {0};
    kc_netl_endpoint_t local = {0};
    int rc = stun_host(idx, o);
    if (rc) return rc;
    net.host = o->stun_bind_host;
    if (!net.host) net.host = o->listen_host && strchr(o->listen_host, ':') ?
        o->listen_host : "0.0.0.0";
    net.port = o->stun_bind_port ? o->stun_bind_port : idx->port;
    net.protocol = KC_NETL_UDP;
    net.udp_mode = KC_NETL_UDP_BIND;
    net.max_total_queued_bytes = 1024u * 1024u;
    rc = kc_netl_open(&idx->udp, &net, stun_received, NULL, stun_failed, idx);
    if (rc) return rc == KC_NETL_ENOMEM ? KC_REDP2P_ENOMEM :
        (rc == KC_NETL_EINVAL ? KC_REDP2P_EINVAL : KC_REDP2P_ENET);
    if (kc_netl_local(idx->udp, &local) || !local.port)
        return KC_REDP2P_ENET;
    idx->stun_public_port = o->stun_public_port ? o->stun_public_port :
        local.port;
    kc_stun_transport_t transport = {idx, stun_send};
    kc_stun_server_options_t options = {0};
    options.port = local.port;
    options.transport = &transport;
    options.credentials = stun_credentials;
    options.context = idx;
    rc = kc_stun_server(&idx->stun, &options);
    if (rc) return rc == KC_STUN_ENOMEM ? KC_REDP2P_ENOMEM : KC_REDP2P_ENET;
    return KC_REDP2P_OK;
}

/**
 * Stop both listeners and release runtime state, retaining the handle.
 * @return void.
 */
static void release_index(kc_redp2p_index_t *idx) {
    lock(idx);
    atomic_store(&idx->ready, 0);
    unlock(idx);
    kc_netl_close(idx->udp);
    idx->udp = NULL;
    kc_stun_server_close(idx->stun);
    idx->stun = NULL;
    redp2p_listener_close(idx->listener);
    idx->listener = NULL;
    while (idx->grants) {
        if (!remove_grant(idx, &idx->grants)) {
            grant *g = idx->grants;
            idx->grants = g->next;
            free(g->mail[0].bytes);
            free(g->mail[1].bytes);
            kc_pow_free(g->stun_challenge.bytes);
            erase(g->stun_key, sizeof(g->stun_key));
            free(g);
        }
    }
    for (size_t i = 0; i < 64; ++i) evict(idx, &idx->cache[i]);
    for (size_t i = 0; i < 256; ++i) {
        kc_pow_free(idx->challenges[i].entity.bytes);
        idx->challenges[i].entity.bytes = NULL;
    }
    redp2p_owners_close(idx->owners);
    idx->owners = NULL;
    kc_pact_close(idx->trust);
    idx->trust = NULL;
    erase(idx->password, sizeof(idx->password));
    if (idx->vips) erase(idx->vips, idx->vip_count * sizeof(*idx->vips));
    free(idx->vips);
    idx->vips = NULL;
    idx->vip_count = 0;
    redp2p_instance_close(&idx->instance);
}

/**
 * Release the caller-owned index handle after its owner stops.
 * @return void.
 */
static void destroy(kc_redp2p_index_t *idx) {
    release_index(idx);
#ifdef _WIN32
    DeleteCriticalSection(&idx->mutex);
#else
    pthread_mutex_destroy(&idx->mutex);
#endif
    free(idx);
}

#ifdef _WIN32
#define WORKER_RESULT DWORD WINAPI
#else
#define WORKER_RESULT void *
#endif

/**
 * Retire every dependent grant and revoke the exact durable owner.
 * @return Public status.
 */
static int delete_identity(const char *id, void *context) {
    kc_redp2p_index_t *idx = context;
    redp2p_contract owner;
    int rc = redp2p_owners_find(idx->owners, id, &owner);
    if (rc) return rc;
    for (grant *g = idx->grants; g; g = g->next) {
        if (strcmp(g->registration.id, id)) continue;
        g->active = 0;
        g->deadline = 0;
        detach_pending(g);
        clear_challenge(idx, g);
        clear_credential(idx, g);
    }
    for (size_t j = 0; j < 256; ++j)
        if (!strcmp(idx->resumes[j].remote, owner.uid))
            memset(&idx->resumes[j], 0, sizeof(idx->resumes[j]));
    for (size_t j = 0; j < 64; ++j)
        if (!strcmp(idx->cache[j].remote, owner.uid))
            evict(idx, &idx->cache[j]);
    rc = redp2p_owners_revoke(idx->owners, owner.uid);
    if (rc) return rc;
    grant **link = &idx->grants;
    while (*link) {
        grant *g = *link;
        if (!strcmp(g->registration.id, id)) {
            if (g->managed) g->confirmed = 1;
            if (remove_grant(idx, link)) continue;
            rc = KC_REDP2P_ESTORE;
        }
        link = &g->next;
    }
    return rc;
}

/**
 * Expire idle state even when no requests arrive.
 * @return Zero at shutdown.
 */
static WORKER_RESULT maintain(void *context) {
    kc_redp2p_index_t *idx = context;
    while (!atomic_load(&idx->stopping)) {
        lock(idx);
        if (atomic_load(&idx->ready)) {
            int status = redp2p_instance_stop_requested(&idx->instance);
            if (status) {
                atomic_store(&idx->stopping, 1);
                if (status != KC_REDP2P_NOT_FOUND)
                    atomic_store(&idx->error_status, status);
            }
        }
        if (!atomic_load(&idx->stopping)) prune(idx, now_ms());
        if (atomic_load(&idx->ready) && !atomic_load(&idx->failed) &&
            !atomic_load(&idx->stopping)) {
            int rc = redp2p_instance_service(&idx->instance, idx->owners,
                owner_live, delete_identity, idx);
            if (rc) atomic_store(&idx->error_status, rc);
        }
        unlock(idx);
        int error = atomic_exchange(&idx->error_status, 0);
        if (error && idx->error) idx->error(error, idx->userdata);
        if (atomic_load(&idx->stopping)) break;
#ifdef _WIN32
        Sleep(100);
#else
        struct timespec pause = {0, 100000000};
        nanosleep(&pause, NULL);
#endif
    }
    release_index(idx);
    if (idx->self_close) destroy(idx);
    return 0;
}

/**
 * Copy and bound the admission configuration before listening.
 * @return Public status.
 */
static int configure(kc_redp2p_index_t *idx, const kc_redp2p_index_options_t *o) {
    idx->max_publications = o->max_publications ? o->max_publications : 512;
    idx->max_pending = o->max_pending ? o->max_pending : 4096;
    idx->reserved = o->reserved_seats ? o->reserved_seats :
        o->vip_count < idx->max_publications ? o->vip_count :
        idx->max_publications;
    idx->effort = o->pow_effort;
    idx->stun_effort = o->stun_pow_effort ? o->stun_pow_effort : 64;
    idx->stun_credential_ms = o->stun_credential_ms ?
        o->stun_credential_ms : STUN_CREDENTIAL_MS;
    if (idx->stun_effort < 2 || idx->stun_credential_ms < 15000 ||
        idx->stun_credential_ms > 600000 ||
        !kc_pow_backend_available(KC_POW_BACKEND_HASHWX))
        return KC_REDP2P_EINVAL;
    idx->lease = o->lease_ms ? o->lease_ms : 120000;
    idx->error = o->error;
    idx->userdata = o->userdata;
    if (idx->max_pending > 65536 || idx->max_publications > 65536 ||
        idx->reserved > idx->max_publications ||
        (o->vip_count && !o->vips) ||
        (o->password && strlen(o->password) > PASSWORD_LIMIT)) return KC_REDP2P_EINVAL;
    if (o->password) strcpy(idx->password, o->password);
    if (o->vip_count > REDP2P_STORE_KEYS ||
        (o->max_identities && o->vip_count > o->max_identities))
        return KC_REDP2P_EINVAL;
    idx->vip_count = o->vip_count;
    if (!idx->vip_count) return KC_REDP2P_OK;
    idx->vips = calloc(idx->vip_count, sizeof(*idx->vips));
    if (!idx->vips) return KC_REDP2P_ENOMEM;
    for (size_t i = 0; i < idx->vip_count; ++i) {
        const kc_redp2p_vip_t *v = &o->vips[i];
        if (!v->id || !identifier((const uint8_t *)v->id, strlen(v->id)) ||
            !v->pass || !*v->pass || strlen(v->pass) > PASSWORD_LIMIT)
            return KC_REDP2P_EINVAL;
        if (redp2p_id_normalize(idx->vips[i].id, v->id, strlen(v->id)))
            return KC_REDP2P_EINVAL;
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(idx->vips[j].id, idx->vips[i].id))
                return KC_REDP2P_EINVAL;
        strcpy(idx->vips[i].pass, v->pass);
    }
    return KC_REDP2P_OK;
}

/**
 * Start the index and its idle-state cleanup worker.
 * @return Public status.
 */
int kc_redp2p_index_open(kc_redp2p_index_t **out,
    const kc_redp2p_index_options_t *options) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!options) return KC_REDP2P_EINVAL;
    kc_redp2p_index_t *idx = calloc(1, sizeof(*idx));
    if (!idx) return KC_REDP2P_ENOMEM;
    atomic_init(&idx->ready, 0);
    atomic_init(&idx->failed, 0);
    atomic_init(&idx->stopping, 0);
    atomic_init(&idx->error_status, 0);
#ifdef _WIN32
    InitializeCriticalSection(&idx->mutex);
#else
    if (pthread_mutex_init(&idx->mutex, NULL)) {
        free(idx);
        return KC_REDP2P_ENOMEM;
    }
#endif
    int rc = configure(idx, options);
    kc_redp2p_index_options_t transport = *options;
    transport.error = on_error;
    transport.userdata = idx;
    char host[64];
    if (!rc) rc = redp2p_listener_open_watch(&idx->listener, &idx->port, &transport,
        dispatch, subscribe_watch, idx);
    if (!rc) rc = redp2p_listener_host(idx->listener, host);
    if (!rc) rc = redp2p_instance_open(&idx->instance, &idx->trust,
        host, idx->port);
    if (!rc) rc = redp2p_reservations_load(idx->instance.owner, &idx->vips,
        &idx->vip_count, options->max_identities);
    kc_redp2p_vip_t *vips = NULL;
    if (!rc && idx->vip_count) {
        vips = calloc(idx->vip_count, sizeof(*vips));
        if (!vips) rc = KC_REDP2P_ENOMEM;
        else for (size_t i = 0; i < idx->vip_count; ++i) {
            vips[i].id = idx->vips[i].id;
            vips[i].pass = idx->vips[i].pass;
        }
    }
    if (!rc && !options->reserved_seats)
        idx->reserved = idx->vip_count < idx->max_publications ?
            idx->vip_count : idx->max_publications;
    if (!rc) rc = redp2p_owners_open(&idx->owners, idx->trust,
        vips, idx->vip_count, options->max_identities,
        options->identity_ttl_disabled ? 0 : options->identity_ttl_seconds ?
        options->identity_ttl_seconds : REDP2P_OWNER_RETENTION);
    free(vips);
    if (!rc) rc = redp2p_owners_expire(idx->owners, wall_time(), NULL, NULL);
    if (!rc) rc = stun_open(idx, options);
    if (!rc && atomic_load(&idx->failed)) rc = KC_REDP2P_ENET;
    if (!rc) rc = redp2p_reservations_save(idx->instance.owner, idx->vips,
        idx->vip_count);
    if (!rc) rc = redp2p_instance_ready(&idx->instance);
    if (!rc) {
#ifdef _WIN32
        idx->worker = CreateThread(NULL, 0, maintain, idx, 0, &idx->worker_id);
        if (!idx->worker) rc = KC_REDP2P_ENOMEM;
#else
        if (pthread_create(&idx->worker, NULL, maintain, idx)) rc = KC_REDP2P_ENOMEM;
#endif
    }
    if (rc) destroy(idx);
    else {
        lock(idx);
        atomic_store(&idx->ready, 1);
        redp2p_instance_started(&idx->instance);
        unlock(idx);
        *out = idx;
    }
    return rc;
}

/**
 * Return the verified TCP listener port.
 * @return Public status.
 */
int kc_redp2p_index_port(kc_redp2p_index_t *idx, uint16_t *port) {
    if (!idx || !port) return KC_REDP2P_EINVAL;
    if (!atomic_load(&idx->ready) || atomic_load(&idx->stopping) ||
        atomic_load(&idx->failed)) return KC_REDP2P_ECLOSED;
    *port = idx->port;
    return KC_REDP2P_OK;
}

/**
 * Copy a consistent snapshot of live publisher IDs.
 * @return Public status.
 */
int kc_redp2p_index_list(kc_redp2p_index_t *idx, kc_redp2p_index_entry_t **out,
    size_t *count) {
    if (!idx || !out || !count) return KC_REDP2P_EINVAL;
    *out = NULL;
    *count = 0;
    if (atomic_load(&idx->failed) || atomic_load(&idx->stopping))
        return KC_REDP2P_ECLOSED;
    lock(idx);
    if (!atomic_load(&idx->ready) || atomic_load(&idx->stopping) ||
        atomic_load(&idx->failed)) {
        unlock(idx);
        return KC_REDP2P_ECLOSED;
    }
    uint64_t now = now_ms();
    prune(idx, now);
    size_t n = 0;
    for (grant *g = idx->grants; g; g = g->next)
        if (eligible(g, now) && !g->connection[0]) ++n;
    kc_redp2p_index_entry_t *ids = n ? calloc(n, sizeof(*ids)) : NULL;
    if (ids) {
        for (grant *g = idx->grants; g; g = g->next)
            if (eligible(g, now) && !g->connection[0])
                strcpy(ids[(*count)++].id, g->registration.id);
        *out = ids;
    }
    unlock(idx);
    return n && !ids ? KC_REDP2P_ENOMEM : KC_REDP2P_OK;
}

/**
 * Stop an index or defer its release to the current callback epilogue.
 * @return void.
 */
void kc_redp2p_index_close(kc_redp2p_index_t *idx) {
    if (!idx) return;
    atomic_store(&idx->stopping, 1);
#ifdef _WIN32
    if (GetCurrentThreadId() == idx->worker_id) {
        idx->self_close = 1;
        CloseHandle(idx->worker);
        return;
    }
    WaitForSingleObject(idx->worker, INFINITE);
    CloseHandle(idx->worker);
#else
    if (pthread_equal(pthread_self(), idx->worker)) {
        idx->self_close = 1;
        pthread_detach(idx->worker);
        return;
    }
    pthread_join(idx->worker, NULL);
#endif
    destroy(idx);
}
