/**
 * rate.h - Private index traffic budgets.
 * Summary: Apply token buckets and bounded UDP source tracking.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_RATE_H
#define REDP2P_RATE_H

#include <stdint.h>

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

#endif
