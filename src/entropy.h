/**
 * entropy.h - Private STUN credential entropy.
 * Summary: Read independent operating-system credential bytes.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_ENTROPY_H
#define REDP2P_ENTROPY_H

#include "libredp2p.h"

/**
 * Obtain independent credential bytes from operating-system entropy.
 * @return Public status.
 */
int redp2p_stun_random(uint8_t *out, size_t size);

#endif
