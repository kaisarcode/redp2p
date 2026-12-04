/**
 * wake.h - Coalesced runtime owner notification.
 * Summary: Wait for worker events or an absolute monotonic deadline.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_WAKE_H
#define REDP2P_WAKE_H

#include "libredp2p.h"

typedef struct redp2p_wake redp2p_wake;

/* Preserve the service cadence only for dependencies without readiness. */
#define REDP2P_WAKE_RETRY_MS 5u

/**
 * Allocate an initially unsignaled notification for one owner.
 * @return Status.
 */
int redp2p_wake_open(redp2p_wake **out);

/**
 * Publish one coalesced notification from any producer.
 * NULL is allowed. Never acquires the runtime or callback queue lock.
 * @return void.
 */
void redp2p_wake_notify(redp2p_wake *wake);

/**
 * Consume a notification or wait until the monotonic deadline.
 * Only the owning waiter may call this operation.
 * @return OK for a notification, NOT_FOUND at timeout, or ENET.
 */
int redp2p_wake_wait(redp2p_wake *wake, uint64_t deadline);

/**
 * Release notification state after the waiter and all producers stop.
 * @return void.
 */
void redp2p_wake_close(redp2p_wake *wake);

/**
 * Read the monotonic notification clock.
 * @return Milliseconds.
 */
uint64_t redp2p_wake_now(void);

/**
 * Choose the earlier of two absolute deadlines.
 * @return Earliest deadline.
 */
static inline uint64_t redp2p_deadline_min(uint64_t a, uint64_t b) {
    return a < b ? a : b;
}

/**
 * Calculate a saturated deadline relative to monotonic time.
 * @return Absolute deadline.
 */
static inline uint64_t redp2p_deadline_after(uint64_t now, unsigned delay) {
    return UINT64_MAX - now < delay ? UINT64_MAX : now + delay;
}

#endif
