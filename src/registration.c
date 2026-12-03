/**
 * registration.c - Registration intent and candidate validation.
 * Summary: Registration intent and candidate validation.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "registration.h"
#include "entropy.h"
#include <string.h>

#define SECRET_REQUIRED 0x80u
#define MODE_MASK 0x7fu

/**
 * Validate one identifier and copy its canonical ASCII representation.
 * @return Public status.
 */
int redp2p_id_normalize(char out[KC_REDP2P_ID_MAX + 1],
    const char *id, size_t length) {
    char canonical[KC_REDP2P_ID_MAX + 1];
    if (!out || !id || !length || length > KC_REDP2P_ID_MAX)
        return KC_REDP2P_EINVAL;
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)id[i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if ((c < 'a' || c > 'z') && (c < '0' || c > '9'))
            return KC_REDP2P_EINVAL;
        canonical[i] = (char)c;
    }
    canonical[length] = 0;
    memcpy(out, canonical, length + 1);
    return KC_REDP2P_OK;
}

/**
 * Compare two valid publication identifiers in their canonical form.
 * @return Nonzero when they identify the same publication.
 */
int redp2p_id_equal(const char *a, const char *b) {
    char first[KC_REDP2P_ID_MAX + 1], second[KC_REDP2P_ID_MAX + 1];
    return a && b && !redp2p_id_normalize(first, a, strlen(a)) &&
        !redp2p_id_normalize(second, b, strlen(b)) &&
        !strcmp(first, second);
}

/**
 * Generate a bounded, unbiased Base36 identifier from system entropy.
 * @return Public status.
 */
int redp2p_id_generate(char out[REDP2P_ASSIGNED_ID_SIZE + 1]) {
    static const char alphabet[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    char id[REDP2P_ASSIGNED_ID_SIZE + 1];
    uint8_t bytes[16];
    size_t count = 0;
    if (!out) return KC_REDP2P_EINVAL;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        int rc = redp2p_stun_random(bytes, sizeof(bytes));
        if (rc) return rc;
        for (size_t i = 0; i < sizeof(bytes); ++i) {
            if (bytes[i] >= 252) continue;
            id[count++] = alphabet[bytes[i] % 36];
            if (count == REDP2P_ASSIGNED_ID_SIZE) {
                id[count] = 0;
                memcpy(out, id, sizeof(id));
                return KC_REDP2P_OK;
            }
        }
    }
    return KC_REDP2P_ENET;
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
 * Classify local-network address ranges independently of candidate type.
 * @return Nonzero for an eligible local address class.
 */
int redp2p_candidate_local(const redp2p_candidate *candidate) {
    if (!redp2p_candidate_valid(candidate)) return 0;
    const uint8_t *a = candidate->address;
    if (candidate->family == 4)
        return a[0] == 10 || (a[0] == 172 && (a[1] & 0xf0) == 16) ||
            (a[0] == 192 && a[1] == 168) ||
            (a[0] == 100 && (a[1] & 0xc0) == 64) ||
            (a[0] == 169 && a[1] == 254);
    return (a[0] & 0xfe) == 0xfc;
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
        r->mode != KC_REDP2P_UDP) || r->count > REDP2P_CANDIDATES ||
        r->requires_secret > 1)
        return KC_REDP2P_EINVAL;
    char canonical[KC_REDP2P_ID_MAX + 1];
    while (n < sizeof(r->id) && r->id[n]) ++n;
    if (redp2p_id_normalize(canonical, r->id, n))
        return KC_REDP2P_EINVAL;
    size_t required = 6 + n;
    for (size_t i = 0; i < r->count; ++i) {
        if (!unique_candidate(r, i)) return KC_REDP2P_EINVAL;
        required += r->candidates[i].family == 4 ? 8 : 20;
    }
    if (required > capacity) return KC_REDP2P_EFULL;
    out[0] = 1;
    out[1] = r->mode | (r->requires_secret ? SECRET_REQUIRED : 0);
    out[2] = (uint8_t)(r->port >> 8);
    out[3] = (uint8_t)r->port;
    out[4] = (uint8_t)n;
    out[5] = (uint8_t)r->count;
    memcpy(out + 6, canonical, n);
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
        ((wire[1] & MODE_MASK) != KC_REDP2P_TCP &&
        (wire[1] & MODE_MASK) != KC_REDP2P_UDP) ||
        !(wire[2] | wire[3]) || wire[4] > size - 6 ||
        redp2p_id_normalize(r.id, (const char *)wire + 6, wire[4]) ||
        wire[5] > REDP2P_CANDIDATES) return KC_REDP2P_EPROTO;
    r.mode = wire[1] & MODE_MASK;
    r.requires_secret = !!(wire[1] & SECRET_REQUIRED);
    r.port = (uint16_t)((wire[2] << 8) | wire[3]);
    r.count = wire[5];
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

/**
 * Encode an empty ID only for a new publisher admission.
 * @return Public status.
 */
int redp2p_intent_encode(const redp2p_registration *r, uint8_t *out,
    size_t capacity, size_t *size) {
    if (!size) return KC_REDP2P_EINVAL;
    *size = 0;
    if (!r || !out || r->count) return KC_REDP2P_EINVAL;
    if (r->id[0]) return redp2p_registration_encode(r, out, capacity, size);
    if (!r->port || r->requires_secret > 1 ||
        (r->mode != KC_REDP2P_TCP && r->mode != KC_REDP2P_UDP))
        return KC_REDP2P_EINVAL;
    if (capacity < 6) return KC_REDP2P_EFULL;
    out[0] = 1;
    out[1] = r->mode | (r->requires_secret ? SECRET_REQUIRED : 0);
    out[2] = (uint8_t)(r->port >> 8);
    out[3] = (uint8_t)r->port;
    out[4] = out[5] = 0;
    *size = 6;
    return KC_REDP2P_OK;
}

/**
 * Decode exactly one inactive intent.
 * @return Public status.
 */
int redp2p_intent_decode(redp2p_registration *out, const uint8_t *wire,
    size_t size) {
    if (!out || !wire) return KC_REDP2P_EINVAL;
    if (size == 6 && !wire[4] && !wire[5] && wire[0] == 1 &&
        ((wire[1] & MODE_MASK) == KC_REDP2P_TCP ||
        (wire[1] & MODE_MASK) == KC_REDP2P_UDP) &&
        (wire[2] || wire[3])) {
        *out = (redp2p_registration){0};
        out->mode = wire[1] & MODE_MASK;
        out->requires_secret = !!(wire[1] & SECRET_REQUIRED);
        out->port = (uint16_t)((wire[2] << 8) | wire[3]);
        return KC_REDP2P_OK;
    }
    int rc = redp2p_registration_decode(out, wire, size);
    return rc ? rc : out->count ? KC_REDP2P_EPROTO : KC_REDP2P_OK;
}
