/**
 * libredp2p.c - Library version and diagnostics.
 * Summary: Library version and diagnostics.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "libredp2p.h"
#include <stdlib.h>

/**
 * Release caller-owned index listings.
 * @return void.
 */
void kc_redp2p_free(void *ptr) {
    free(ptr);
}

/**
 * Read the build version.
 * @return Static semantic version.
 */
const char *kc_redp2p_version(void) {
    return KC_REDP2P_VERSION;
}

/**
 * Describe a status without allocating.
 * @return Static diagnostic string.
 */
const char *kc_redp2p_strerror(int status) {
    switch (status) {
        case KC_REDP2P_OK: return "ok";
        case KC_REDP2P_NOT_FOUND: return "publication not found";
        case KC_REDP2P_EINVAL: return "invalid argument";
        case KC_REDP2P_ENOMEM: return "out of memory";
        case KC_REDP2P_EAUTH: return "authentication failed";
        case KC_REDP2P_EFULL: return "capacity exhausted";
        case KC_REDP2P_ETIMEOUT: return "deadline expired";
        case KC_REDP2P_ENET: return "network error";
        case KC_REDP2P_EPROTO: return "invalid protocol message";
        case KC_REDP2P_EBUSY: return "retry when ready";
        case KC_REDP2P_ECLOSED: return "channel closed";
        case KC_REDP2P_EEXIST: return "publication already active";
        case KC_REDP2P_ECANCELED: return "operation canceled";
        case KC_REDP2P_EVERIFY: return "certificate verification failed";
        case KC_REDP2P_ETOOBIG: return "send exceeds maximum size";
        case KC_REDP2P_ESTORE: return "cannot initialize credential store";
        default: return "unknown status";
    }
}
