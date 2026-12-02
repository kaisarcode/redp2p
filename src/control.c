/**
 * control.c - Authenticated index control records.
 * Summary: Verify the complete Pact entity before exposing its payload.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "control.h"
#include "registration.h"
#include <stdlib.h>
#include <string.h>

#define DOMAIN "REDP2P-CTRL-v1"
#define PREFIX_MAX (sizeof(DOMAIN) + 2 * KC_PACT_UID_SIZE + 200)

/**
 * Encode a fixed-width unsigned integer in network order.
 * @return void.
 */
static void number(uint8_t *p, uint64_t value, size_t width) {
    while (width) {
        p[--width] = (uint8_t)value;
        value >>= 8;
    }
}

/**
 * Read an authenticated 64-bit integer in network order.
 * @return Integer value.
 */
static uint64_t read_number(const uint8_t *p) {
    uint64_t n = 0;
    for (unsigned i = 0; i < 8; ++i) n = (n << 8) | p[i];
    return n;
}

/**
 * Encode context supplied by the grant, request, and envelope.
 * @return Number of bytes or zero on invalid input.
 */
static size_t prefix(uint8_t *p, const redp2p_control *r,
    const uint8_t *session) {
    if (!r || !r->publication || !r->connection || !r->sender || !r->recipient ||
        strlen(r->sender) != KC_PACT_UID_SIZE ||
        strlen(r->recipient) != KC_PACT_UID_SIZE ||
        !redp2p_protocol_operation_valid(r->operation) ||
        (r->status && !redp2p_protocol_status_valid(r->status))) return 0;
    char canonical[KC_REDP2P_ID_MAX + 1];
    size_t pub = strlen(r->publication), conn = strlen(r->connection);
    if (redp2p_id_normalize(canonical, r->publication, pub) ||
        conn > KC_REDP2P_ID_MAX) return 0;
    size_t pos = sizeof(DOMAIN) - 1;
    memcpy(p, DOMAIN, pos);
    if (session) p[pos - 1] = '2';
    p[pos++] = r->operation;
    p[pos++] = r->status ? 2 : 1;
    p[pos++] = r->status;
    number(p + pos, r->correlation, 4);
    pos += 4;
    memcpy(p + pos, r->sender, KC_PACT_UID_SIZE);
    pos += KC_PACT_UID_SIZE;
    memcpy(p + pos, r->recipient, KC_PACT_UID_SIZE);
    pos += KC_PACT_UID_SIZE;
    p[pos++] = (uint8_t)pub;
    memcpy(p + pos, canonical, pub);
    pos += pub;
    p[pos++] = (uint8_t)conn;
    memcpy(p + pos, r->connection, conn);
    pos += conn;
    if (session) {
        memcpy(p + pos, session, REDP2P_CONTROL_SESSION);
        pos += REDP2P_CONTROL_SESSION;
    }
    return pos;
}

/**
 * Seal the canonical context and payload for the remote destination.
 * @return Public status.
 */
int redp2p_control_seal_session(kc_pact_t *trust,
    const redp2p_control *record, const uint8_t *session,
    const void *body, size_t length, void **wire, size_t *size) {
    uint8_t head[PREFIX_MAX];
    size_t n = prefix(head, record, session);
    if (!wire || !size) return KC_REDP2P_EINVAL;
    *wire = NULL;
    *size = 0;
    if (!trust || !n || !record->sequence || (!body && length))
        return KC_REDP2P_EINVAL;
    if (length > REDP2P_PAYLOAD_MAX - n - 20) return KC_REDP2P_ETOOBIG;
    uint8_t *plain = malloc(n + 20 + length);
    if (!plain) return KC_REDP2P_ENOMEM;
    memcpy(plain, head, n);
    number(plain + n, record->sequence, 8);
    number(plain + n + 8, record->nonce, 8);
    number(plain + n + 16, length, 4);
    if (length) memcpy(plain + n + 20, body, length);
    int rc = kc_pact_seal(trust, record->recipient, plain, n + 20 + length,
        wire, size);
    volatile uint8_t *wipe = plain;
    for (size_t i = 0; i < n + 20 + length; ++i) wipe[i] = 0;
    free(plain);
    if (rc) return KC_REDP2P_EAUTH;
    if (*size <= REDP2P_PAYLOAD_MAX) return KC_REDP2P_OK;
    kc_pact_free(*wire);
    *wire = NULL;
    *size = 0;
    return KC_REDP2P_ETOOBIG;
}

/**
 * Unseal with the local UID, checking the caller's expected context.
 * @return Public status.
 */
int redp2p_control_read_session(kc_pact_t *trust, redp2p_control *expected,
    const uint8_t *session, const void *wire, size_t size,
    void **body, size_t *length) {
    uint8_t head[PREFIX_MAX], encoded[4];
    size_t n = prefix(head, expected, session), total;
    void *plain = NULL;
    if (!body || !length) return KC_REDP2P_EINVAL;
    *body = NULL;
    *length = 0;
    if (!trust || !n || !wire) return KC_REDP2P_EINVAL;
    if (size > REDP2P_PAYLOAD_MAX ||
        kc_pact_size(trust, expected->recipient, wire, size, &total) ||
        total != size || kc_pact_unseal(trust, expected->recipient, wire,
        size, &plain, &total)) return KC_REDP2P_EAUTH;
    uint8_t *p = plain;
    if (total >= n + 20 && !memcmp(plain, head, n)) {
        size_t payload = total - n - 20;
        uint64_t seq = read_number(p + n), nonce = read_number(p + n + 8);
        number(encoded, payload, 4);
        if (seq && !memcmp(encoded, p + n + 16, 4) && (!expected->status ||
            (expected->sequence == seq && expected->nonce == nonce))) {
            expected->sequence = seq;
            expected->nonce = nonce;
            memmove(plain, p + n + 20, payload);
            *body = plain;
            *length = payload;
            return KC_REDP2P_OK;
        }
    }
    kc_pact_free(plain);
    return KC_REDP2P_EAUTH;
}

/**
 * Seal a record for an initial one-use relationship.
 * @return Public status.
 */
int redp2p_control_seal(kc_pact_t *trust, const redp2p_control *record,
    const void *body, size_t length, void **wire, size_t *size) {
    return redp2p_control_seal_session(trust, record, NULL,
        body, length, wire, size);
}

/**
 * Read a record for an initial one-use relationship.
 * @return Public status.
 */
int redp2p_control_read(kc_pact_t *trust, redp2p_control *record,
    const void *wire, size_t size, void **body, size_t *length) {
    return redp2p_control_read_session(trust, record, NULL,
        wire, size, body, length);
}
