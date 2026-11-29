/**
 * enrollment.c - Pact enrollment envelope records.
 * Summary: Encodes the consumer response delivered through an index mailbox.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "enrollment.h"

#include <stdlib.h>
#include <string.h>

/**
 * Handles kc_redp2p_enrollment_encode.
 * @return Function result.
 */
int kc_redp2p_enrollment_encode(const char *uid, const char *confirmation,
    char **out, size_t *out_size)
{
    size_t confirmation_size;
    char *record;

    if (!uid || !confirmation || !out || !out_size ||
        strlen(uid) != KC_REDP2P_UID_SIZE) return KC_REDP2P_EINVAL;
    confirmation_size = strlen(confirmation);
    if (!confirmation_size) return KC_REDP2P_EINVAL;
    *out = NULL;
    *out_size = 0U;
    record = malloc(KC_REDP2P_UID_SIZE + confirmation_size);
    if (!record) return KC_REDP2P_ENOMEM;
    memcpy(record, uid, KC_REDP2P_UID_SIZE);
    memcpy(record + KC_REDP2P_UID_SIZE,
        confirmation, confirmation_size);
    *out = record;
    *out_size = KC_REDP2P_UID_SIZE + confirmation_size;
    return KC_REDP2P_OK;
}

/**
 * Handles kc_redp2p_enrollment_decode.
 * @return Function result.
 */
int kc_redp2p_enrollment_decode(const void *data, size_t size,
    char *uid, size_t uid_size, char **out_confirmation)
{
    const unsigned char *cursor = data;
    size_t confirmation_size;
    size_t index;
    char *confirmation;

    if (!data || !uid || !out_confirmation ||
        uid_size < KC_REDP2P_UID_SIZE + 1U ||
        size <= KC_REDP2P_UID_SIZE + 1U) return KC_REDP2P_EINVAL;
    *out_confirmation = NULL;
    for (index = KC_REDP2P_UID_SIZE; index < size; index++) {
        if (cursor[index] == '\0') break;
    }
    if (index == KC_REDP2P_UID_SIZE ||
        (index != size && index + 1U != size))
        return KC_REDP2P_EFORMAT;
    confirmation_size = index - KC_REDP2P_UID_SIZE;
    confirmation = malloc(confirmation_size + 1U);
    if (!confirmation) return KC_REDP2P_ENOMEM;
    memcpy(uid, cursor, KC_REDP2P_UID_SIZE);
    uid[KC_REDP2P_UID_SIZE] = '\0';
    memcpy(confirmation, cursor + KC_REDP2P_UID_SIZE, confirmation_size);
    confirmation[confirmation_size] = '\0';
    *out_confirmation = confirmation;
    return KC_REDP2P_OK;
}

/**
 * Handles kc_redp2p_enrollment_free.
 * @return None.
 */
void kc_redp2p_enrollment_free(void *value)
{
    free(value);
}
