/**
 * registration.c - Registration intent and candidate validation.
 * Summary: Registration intent and candidate validation.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "registration.h"
#include <string.h>

/**
 * Check the identifier against the native alphanumeric grammar.
 * @return Nonzero for one valid publisher identifier.
 */
static int valid_id(const char *id, size_t length) {
    if (!length || length > KC_REDP2P_ID_MAX) return 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)id[i];
        if ((c < 'a' || c > 'z') && (c < 'A' || c > 'Z') &&
            (c < '0' || c > '9')) return 0;
    }
    return 1;
}

/**
 * Check the address and port before allowing any peer to probe them.
 * @return Nonzero for an admissible numeric unicast destination.
 */
int redp2p_candidate_valid(const redp2p_candidate *candidate) {
    static const uint8_t zero[16] = {0};
    if (!candidate) return 0;
    const uint8_t *address = candidate->address;
    if (!candidate->port || (candidate->type != REDP2P_HOST &&
        candidate->type != REDP2P_REFLEXIVE)) return 0;
    if (candidate->family == 4)
        return address[0] && address[0] != 127 && address[0] < 224 &&
            memcmp(address + 4, zero, 12) == 0;
    if (candidate->family != 6 || address[0] == 255) return 0;
    if (!memcmp(address, zero, 12)) return 0;
    if (!memcmp(address, zero, 10) && address[10] == 255 &&
        address[11] == 255) return 0;
    return address[0] != 0xfe || (address[1] & 0xc0) != 0x80;
}

/**
 * Reject duplicate destinations irrespective of the claimed origin.
 * @return Nonzero if this endpoint is new and valid.
 */
static int unique_candidate(const redp2p_registration *registration,
    size_t index) {
    const redp2p_candidate *current = &registration->candidates[index];
    if (!redp2p_candidate_valid(current)) return 0;
    for (size_t i = 0; i < index; ++i) {
        const redp2p_candidate *other = &registration->candidates[i];
        if (other->family == current->family && other->port == current->port &&
            memcmp(other->address, current->address, 16) == 0) return 0;
    }
    return 1;
}

/**
 * Encode each field independently of native alignment and byte order.
 * @return Status and the exact size on success.
 */
int redp2p_registration_encode(const redp2p_registration *r, uint8_t *out,
    size_t capacity, size_t *size) {
    size_t n = 0;
    if (!size) return KC_REDP2P_EINVAL;
    *size = 0;
    if (!r || !out || !r->port || (r->mode != KC_REDP2P_TCP &&
        r->mode != KC_REDP2P_UDP) || r->count > REDP2P_CANDIDATES)
        return KC_REDP2P_EINVAL;
    while (n < sizeof(r->id) && r->id[n]) ++n;
    if (!valid_id(r->id, n)) return KC_REDP2P_EINVAL;
    size_t required = 6 + n;
    for (size_t i = 0; i < r->count; ++i) {
        if (!unique_candidate(r, i)) return KC_REDP2P_EINVAL;
        required += r->candidates[i].family == 4 ? 8 : 20;
    }
    if (required > capacity) return KC_REDP2P_EFULL;
    out[0] = 1;
    out[1] = r->mode;
    out[2] = (uint8_t)(r->port >> 8);
    out[3] = (uint8_t)r->port;
    out[4] = (uint8_t)n;
    out[5] = (uint8_t)r->count;
    memcpy(out + 6, r->id, n);
    size_t pos = 6 + n;
    for (size_t i = 0; i < r->count; ++i) {
        const redp2p_candidate *c = &r->candidates[i];
        size_t width = c->family == 4 ? 4 : 16;
        out[pos++] = c->type;
        out[pos++] = c->family;
        out[pos++] = (uint8_t)(c->port >> 8);
        out[pos++] = (uint8_t)c->port;
        memcpy(out + pos, c->address, width);
        pos += width;
    }
    *size = pos;
    return KC_REDP2P_OK;
}

/**
 * Decode one complete message and publish its fields after validation.
 * @return Status.
 */
int redp2p_registration_decode(redp2p_registration *out,
    const uint8_t *wire, size_t size) {
    redp2p_registration r = {0};
    if (!out || !wire) return KC_REDP2P_EINVAL;
    if (size < 6 || size > REDP2P_INTENT_MAX || wire[0] != 1 ||
        (wire[1] != KC_REDP2P_TCP && wire[1] != KC_REDP2P_UDP) ||
        !(wire[2] | wire[3]) || wire[4] > size - 6 ||
        !valid_id((const char *)wire + 6, wire[4]) ||
        wire[5] > REDP2P_CANDIDATES) return KC_REDP2P_EPROTO;
    r.mode = wire[1];
    r.port = (uint16_t)((wire[2] << 8) | wire[3]);
    r.count = wire[5];
    memcpy(r.id, wire + 6, wire[4]);
    size_t pos = 6 + wire[4];
    for (size_t i = 0; i < r.count; ++i) {
        redp2p_candidate *c = &r.candidates[i];
        if (size - pos < 4) return KC_REDP2P_EPROTO;
        c->type = wire[pos++];
        c->family = wire[pos++];
        c->port = (uint16_t)((wire[pos] << 8) | wire[pos + 1]);
        pos += 2;
        size_t width = c->family == 4 ? 4 : 16;
        if (width > size - pos) return KC_REDP2P_EPROTO;
        memcpy(c->address, wire + pos, width);
        pos += width;
        if (!unique_candidate(&r, i)) return KC_REDP2P_EPROTO;
    }
    if (pos != size) return KC_REDP2P_EPROTO;
    *out = r;
    return KC_REDP2P_OK;
}
