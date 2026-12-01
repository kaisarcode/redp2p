/**
 * rate.c - Private index traffic budgets.
 * Summary: Apply token buckets and bounded UDP source tracking.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "rate.h"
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
