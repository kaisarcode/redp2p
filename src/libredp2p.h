/**
 * libredp2p.h - REDP2P public types and status codes.
 * Summary: REDP2P public types and status codes.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_H
#define KC_REDP2P_H

#include <stddef.h>
#include <stdint.h>

#if defined(KC_REDP2P_SHARED) && defined(_WIN32)
#define KC_REDP2P_API __declspec(dllexport)
#elif defined(KC_REDP2P_SHARED) && defined(__GNUC__)
#define KC_REDP2P_API __attribute__((visibility("default")))
#else
#define KC_REDP2P_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct kc_redp2p_index kc_redp2p_index_t;
typedef struct kc_redp2p_publisher kc_redp2p_publisher_t;
typedef struct kc_redp2p_consumer kc_redp2p_consumer_t;
typedef struct kc_redp2p_client kc_redp2p_client_t;

#define KC_REDP2P_OK 0
#define KC_REDP2P_NOT_FOUND 1
#define KC_REDP2P_EINVAL -1
#define KC_REDP2P_ENOMEM -2
#define KC_REDP2P_EAUTH -3
#define KC_REDP2P_EFULL -4
#define KC_REDP2P_ETIMEOUT -5
#define KC_REDP2P_ENET -6
#define KC_REDP2P_EPROTO -7
#define KC_REDP2P_EBUSY -8
#define KC_REDP2P_ECLOSED -9
#define KC_REDP2P_EEXIST -10

#define KC_REDP2P_TCP 1
#define KC_REDP2P_UDP 2
#define KC_REDP2P_ID_MAX 63

/**
 * Read the library version from the build manifest.
 * @return Static semantic version string.
 */
KC_REDP2P_API const char *kc_redp2p_version(void);

/**
 * Describe a library status.
 * @return Static diagnostic string.
 */
KC_REDP2P_API const char *kc_redp2p_strerror(int status);

#ifdef __cplusplus
}
#endif

#endif
