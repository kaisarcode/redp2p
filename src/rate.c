/**
 * rate.c - Private peer and index traffic budgets.
 * Summary: Apply token buckets and bounded UDP source tracking.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "rate.h"
#include <stdatomic.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif
#include <stddef.h>
#include <string.h>

/**
 * Compute available rate credit using monotonic time.
 * @return Credit in thousandths of a token.
 */
unsigned redp2p_rate_credit(redp2p_bucket b, uint64_t now,
    unsigned max, unsigned rate) {
    if (!b.updated || now - b.updated >= (max - b.credit + rate - 1) / rate)
        return max;
    return b.credit + (unsigned)(now - b.updated) * rate;
}

/**
 * Debit a token bucket before spending its protected resources.
 * @return Nonzero when one datagram is admitted.
 */
static int debit(redp2p_bucket *b, uint64_t now, unsigned max,
    unsigned rate) {
    unsigned available = redp2p_rate_credit(*b, now, max, rate);
    if (available < 1000) return 0;
    *b = (redp2p_bucket){available - 1000, now};
    return 1;
}

/**
 * Charge global traffic and live source budgets before authentication.
 * @return Nonzero when the packet may proceed to authentication.
 */
int redp2p_stun_rate_begin(redp2p_stun_rate *rate, const char *host,
    uint16_t port, uint64_t now, redp2p_stun_admission *admission) {
    *admission = (redp2p_stun_admission){0};
    if (!debit(&rate->global, now, 512000, 256) || !host ||
        strlen(host) >= sizeof(rate->sources[0].host) || !port) return 0;
    for (size_t i = 0; i < REDP2P_STUN_SOURCE_MAX; ++i) {
        redp2p_source_rate *s = &rate->sources[i];
        if (!s->host[0] || now - s->rate.updated >= 60000) {
            if (!admission->available) admission->available = s;
        } else if (!strcmp(s->host, host)) {
            admission->known = s;
            return debit(&s->rate, now, 32000, 16);
        }
    }
    return 1;
}

/**
 * Charge an authenticated credential and reserve its source if needed.
 * @return Nonzero when the packet may reach transaction admission.
 */
int redp2p_stun_rate_accept(redp2p_stun_admission *admission,
    redp2p_bucket *credential, const char *host, uint64_t now) {
    if (!debit(credential, now, 8000, 4)) return 0;
    if (!admission->known) {
        if (!admission->available) return 0;
        strcpy(admission->available->host, host);
        admission->available->rate = (redp2p_bucket){31000, now};
    }
    return 1;
}

typedef struct {
    unsigned packets;
    unsigned packet_rate;
    unsigned bytes;
    unsigned byte_rate;
} quota_limits;

static const quota_limits attempt_limits = {24, 12, 12u * 1024u, 6u * 1024u};
static const quota_limits identity_limits = {64, 16, 32u * 1024u, 8u * 1024u};
static const quota_limits destination_limits = {128, 32, 64u * 1024u, 16u * 1024u};
static const quota_limits process_limits = {512, 128, 256u * 1024u, 64u * 1024u};

static redp2p_probe_rate process_probes;
static atomic_flag process_guard = ATOMIC_FLAG_INIT;

/**
 * Refill one bounded milliunit balance without overflowing elapsed time.
 * @return Available credit.
 */
static unsigned refill(unsigned credit, unsigned maximum,
    unsigned rate, uint64_t elapsed) {
    if (credit >= maximum || elapsed >=
        (uint64_t)(maximum - credit + rate - 1u) / rate) return maximum;
    return credit + (unsigned)elapsed * rate;
}

/**
 * Prepare one packet and byte debit without mutating the caller's quota.
 * @return Nonzero when both balances cover the requested charge.
 */
static int quota_take(redp2p_quota *quota, const quota_limits *limit,
    unsigned bytes, uint64_t now) {
    if (quota->active && now < quota->updated) return 0;
    unsigned packets = limit->packets * 1000u;
    unsigned credit = limit->bytes * 1000u;
    if (quota->active) {
        uint64_t elapsed = now - quota->updated;
        packets = refill(quota->packets, packets, limit->packet_rate,
            elapsed);
        credit = refill(quota->bytes, credit, limit->byte_rate, elapsed);
    }
    if (packets < 1000u || credit < bytes * 1000u) return 0;
    *quota = (redp2p_quota){now, packets - 1000u,
        credit - bytes * 1000u, 1};
    return 1;
}

/**
 * Find a stable key or an unused or fully aged slot without changing it.
 * Prefer an existing exact key even when an earlier slot is reusable.
 * @return Borrowed slot or NULL when bounded storage is full.
 */
static redp2p_rate_key *rate_slot(redp2p_rate_key *table,
    const char *key, uint64_t now) {
    if (!key || !*key || strlen(key) >= REDP2P_RATE_KEY_SIZE) return NULL;
    redp2p_rate_key *available = NULL;
    for (size_t i = 0; i < REDP2P_RATE_KEYS; ++i) {
        redp2p_rate_key *entry = &table[i];
        if (!strcmp(entry->key, key)) return entry;
        if (!available && (!entry->key[0] ||
            (now >= entry->quota.updated &&
                now - entry->quota.updated >= REDP2P_RATE_RETAIN_MS)))
            available = entry;
    }
    return available;
}

/**
 * Copy the existing balance only when the slot belongs to the exact key.
 * @return Existing or initially empty quota.
 */
static redp2p_quota rate_snapshot(const redp2p_rate_key *entry,
    const char *key) {
    return !strcmp(entry->key, key) ? entry->quota : (redp2p_quota){0};
}

/**
 * Commit one successful debit and retain its exact key.
 * @return void.
 */
static void rate_commit(redp2p_rate_key *entry, const char *key,
    redp2p_quota quota) {
    strcpy(entry->key, key);
    entry->quota = quota;
}

/**
 * Enforce the lifetime, burst and sustained bounds at every pending send.
 * @return Nonzero when all scopes can be charged together.
 */
int redp2p_probe_rate_take(redp2p_probe_rate *rate,
    redp2p_probe_attempt *attempt, const char *identity, const char *host,
    size_t size, uint64_t now) {
    if (!rate || !attempt || !size || size > REDP2P_PROBE_PACKET_MAX)
        return 0;
    unsigned charge = (unsigned)size + REDP2P_PROBE_IP_OVERHEAD;
    if (attempt->packets >= REDP2P_PROBE_ATTEMPT_PACKETS ||
        attempt->bytes > REDP2P_PROBE_ATTEMPT_BYTES - charge) return 0;
    redp2p_quota local = attempt->quota, global = rate->global;
    if (!quota_take(&local, &attempt_limits, charge, now) ||
        !quota_take(&global, &process_limits, charge, now)) return 0;
    redp2p_rate_key *destination = rate_slot(rate->destinations, host, now);
    redp2p_rate_key *peer = identity ?
        rate_slot(rate->identities, identity, now) : NULL;
    if (!destination || (identity && !peer)) return 0;
    redp2p_quota ip = rate_snapshot(destination, host);
    redp2p_quota uid = peer ? rate_snapshot(peer, identity) :
        (redp2p_quota){0};
    if (!quota_take(&ip, &destination_limits, charge, now) ||
        (peer && !quota_take(&uid, &identity_limits, charge, now))) return 0;
    attempt->quota = local;
    ++attempt->packets;
    attempt->bytes += charge;
    rate->global = global;
    rate_commit(destination, host, ip);
    if (peer) rate_commit(peer, identity, uid);
    return 1;
}

/**
 * Serialize the process-wide budget independently of socket lifetime.
 * Use actual monotonic time even if a test supplies a synthetic deadline.
 * @return Nonzero when the protected send may be attempted.
 */
int redp2p_probe_charge(redp2p_probe_attempt *attempt,
    const char *identity, const char *host, size_t size) {
    if (atomic_flag_test_and_set_explicit(&process_guard,
        memory_order_acquire)) return 0;
    uint64_t now;
#ifdef _WIN32
    now = GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) {
        atomic_flag_clear_explicit(&process_guard, memory_order_release);
        return 0;
    }
    now = (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
#endif
    int ok = redp2p_probe_rate_take(&process_probes, attempt,
        identity, host, size, now);
    atomic_flag_clear_explicit(&process_guard, memory_order_release);
    return ok;
}

/**
 * Bound index invitation and challenge work independently of grants.
 * @return Nonzero when both source and global admission are available.
 */
int redp2p_admission_take(redp2p_admission_rate *rate,
    const char *host, uint64_t now) {
    static const quota_limits global_limits = {256, 64, 256, 64};
    static const quota_limits source_limits = {64, 16, 64, 16};
    redp2p_quota global = rate->global;
    if (!quota_take(&global, &global_limits, 1, now)) return 0;
    redp2p_rate_key *entry = rate_slot(rate->sources, host, now);
    if (!entry) return 0;
    redp2p_quota source = rate_snapshot(entry, host);
    if (!quota_take(&source, &source_limits, 1, now)) return 0;
    rate->global = global;
    rate_commit(entry, host, source);
    return 1;
}

/**
 * Keep rendezvous limits independent of publisher grant replacement.
 * @return Nonzero when both scopes admit an attempt.
 */
int redp2p_admission_punch(redp2p_admission_rate *rate,
    const char *host, const char *publication, uint64_t now) {
    static const quota_limits source_limits = {20, 5, 20, 5};
    static const quota_limits publication_limits = {40, 10, 40, 10};
    redp2p_rate_key *source = rate_slot(rate->punch_sources, host, now);
    redp2p_rate_key *pub = rate_slot(rate->publications, publication, now);
    if (!source || !pub) return 0;
    redp2p_quota a = rate_snapshot(source, host);
    redp2p_quota b = rate_snapshot(pub, publication);
    if (!quota_take(&a, &source_limits, 1, now) ||
        !quota_take(&b, &publication_limits, 1, now)) return 0;
    rate_commit(source, host, a);
    rate_commit(pub, publication, b);
    return 1;
}

/**
 * Limit fresh resume work independently of the old or new grant.
 * @return Nonzero when the retained identity can make an attempt.
 */
int redp2p_admission_resume(redp2p_admission_rate *rate,
    const char *identity, uint64_t now) {
    static const quota_limits limits = {8, 2, 8, 2};
    redp2p_rate_key *entry = rate_slot(rate->identities, identity, now);
    if (!entry) return 0;
    redp2p_quota quota = rate_snapshot(entry, identity);
    if (!quota_take(&quota, &limits, 1, now)) return 0;
    rate_commit(entry, identity, quota);
    return 1;
}
