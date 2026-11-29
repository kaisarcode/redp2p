/**
 * enrollment.h - Pact enrollment envelope records.
 * Summary: Encode, decode and release Pact enrollment records.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_ENROLLMENT_H
#define KC_REDP2P_ENROLLMENT_H

#include "libredp2p.h"

int kc_redp2p_enrollment_encode(const char *uid, const char *confirmation,
    char **out, size_t *out_size);
int kc_redp2p_enrollment_decode(const void *data, size_t size,
    char *uid, size_t uid_size, char **out_confirmation);
void kc_redp2p_enrollment_free(void *value);

#endif
