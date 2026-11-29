/**
 * clock.h - Monotonic deadlines and bounded waits.
 * Summary: Wall-clock timestamps and short cooperative waits.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_CLOCK_H
#define KC_REDP2P_CLOCK_H

#include "libredp2p.h"

void kc_redp2p_sleep_ms(uint64_t milliseconds);
uint64_t kc_redp2p_now_ms(void);

#endif
