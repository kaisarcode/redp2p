/**
 * rate.h - Private peer and index traffic budgets.
 * Summary: Apply token buckets and bounded UDP source tracking.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_RATE_H
#define REDP2P_RATE_H

#include <stdint.h>
#include <stddef.h>

#define REDP2P_STUN_SOURCE_MAX 4096u

typedef struct {
    unsigned credit;
    uint64_t updated;
} redp2p_bucket;

typedef struct {
    char host[48];
    redp2p_bucket rate;
} redp2p_source_rate;

typedef struct {
    redp2p_bucket global;
    redp2p_source_rate sources[REDP2P_STUN_SOURCE_MAX];
} redp2p_stun_rate;

typedef struct {
    redp2p_source_rate *known;
    redp2p_source_rate *available;
} redp2p_stun_admission;

/**
 * Compute available credit using monotonic time.
 * @return Credit in thousandths of a token.
 */
unsigned redp2p_rate_credit(redp2p_bucket b, uint64_t now,
    unsigned max, unsigned rate);

/**
 * Charge global and known-source budgets before packet authentication.
 * @return Nonzero when the packet may proceed to authentication.
 */
int redp2p_stun_rate_begin(redp2p_stun_rate *rate, const char *host,
    uint16_t port, uint64_t now, redp2p_stun_admission *admission);

/**
 * Charge the credential and reserve a source only after authentication.
 * @return Nonzero when the authenticated packet is admitted.
 */
int redp2p_stun_rate_accept(redp2p_stun_admission *admission,
    redp2p_bucket *credential, const char *host, uint64_t now);

#define REDP2P_RATE_KEY_SIZE 64u
#define REDP2P_RATE_KEYS 4096u
#define REDP2P_RATE_RETAIN_MS 120000u
#define REDP2P_PROBE_PACKET_MAX 1024u
#define REDP2P_PROBE_ATTEMPT_PACKETS 256u
#define REDP2P_PROBE_ATTEMPT_BYTES (128u * 1024u)
#define REDP2P_PROBE_IP_OVERHEAD 48u

typedef struct {
    uint64_t updated;
    unsigned packets;
    unsigned bytes;
    int active;
} redp2p_quota;

typedef struct {
    char key[REDP2P_RATE_KEY_SIZE];
    redp2p_quota quota;
} redp2p_rate_key;

typedef struct {
    unsigned packets;
    unsigned bytes;
    redp2p_quota quota;
} redp2p_probe_attempt;

typedef struct {
    redp2p_quota global;
    redp2p_rate_key destinations[REDP2P_RATE_KEYS];
    redp2p_rate_key identities[REDP2P_RATE_KEYS];
} redp2p_probe_rate;

typedef struct {
    redp2p_quota global;
    redp2p_rate_key sources[REDP2P_RATE_KEYS];
    redp2p_rate_key punch_sources[REDP2P_RATE_KEYS];
    redp2p_rate_key publications[REDP2P_RATE_KEYS];
    redp2p_rate_key identities[REDP2P_RATE_KEYS];
} redp2p_admission_rate;

/**
 * Charge packet and byte limits atomically across one pending attempt,
 * destination IP, authenticated peer UID and process budget.
 * Caller serializes access; use canonical numeric addresses and UIDs.
 * @return Nonzero on admission; denied charges leave budgets unchanged.
 */
int redp2p_probe_rate_take(redp2p_probe_rate *rate,
    redp2p_probe_attempt *attempt, const char *identity, const char *host,
    size_t size, uint64_t now);

/**
 * Charge the shared process budgets with the actual monotonic clock.
 * Raw probes pass NULL identity; authenticated records pass the peer UID.
 * @return Nonzero on admission.
 */
int redp2p_probe_charge(redp2p_probe_attempt *attempt,
    const char *identity, const char *host, size_t size);

/**
 * Charge source and index-wide admission work before allocating state.
 * @return Nonzero on admission.
 */
int redp2p_admission_take(redp2p_admission_rate *rate,
    const char *host, uint64_t now);

/**
 * Charge a rendezvous against its source and durable publication name.
 * @return Nonzero on admission.
 */
int redp2p_admission_punch(redp2p_admission_rate *rate,
    const char *host, const char *publication, uint64_t now);

/**
 * Charge authenticated publisher resume attempts by durable Pact UID.
 * @return Nonzero on admission.
 */
int redp2p_admission_resume(redp2p_admission_rate *rate,
    const char *identity, uint64_t now);

#endif
