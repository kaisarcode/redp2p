/**
 * entropy.c - Private STUN credential entropy.
 * Summary: Read independent operating-system credential bytes.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "entropy.h"
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <stdio.h>
#endif

/**
 * Obtain independent credential bytes from operating-system entropy.
 * @return Public status.
 */
int redp2p_stun_random(uint8_t *out, size_t size) {
#ifdef _WIN32
    return BCryptGenRandom(NULL, out, (ULONG)size,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG) ? KC_REDP2P_ENET : KC_REDP2P_OK;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return KC_REDP2P_ENET;
    size_t n = fread(out, 1, size, f);
    fclose(f);
    return n == size ? KC_REDP2P_OK : KC_REDP2P_ENET;
#endif
}
