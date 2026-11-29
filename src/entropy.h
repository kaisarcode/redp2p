/**
 * entropy.h - Cryptographic random bytes.
 * Summary: Portable entropy source for nonces and identifiers.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_ENTROPY_H
#define KC_REDP2P_ENTROPY_H

#include "libredp2p.h"

int kc_redp2p_random(void *data, size_t size);

#endif
