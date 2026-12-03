/**
 * record.c - Authenticated peer datagram records.
 * Summary: Bind encrypted traffic to one connection and direction.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "record.h"
#include "transport.h"
#include <stdlib.h>
#include <string.h>

#define DOMAIN "REDP2P-RECORD-v2"
#define PREFIX_MAX (sizeof(DOMAIN) + REDP2P_RECORD_HEADER + 2u + \
    KC_REDP2P_ID_MAX + 2u * KC_PACT_UID_SIZE + REDP2P_PEER_CONTEXT)
#define RECORD_FIELDS 13u
/* Pact v1.4.0: Noise K (48), protected length (24), one MAC (16). */
#define RECORD_PACT_OVERHEAD 88u

/**
 * Encode one fixed-width unsigned integer in network byte order.
 * @return void.
 */
static void number(uint8_t *out, uint64_t value, size_t width) {
    while (width) {
        out[--width] = (uint8_t)value;
        value >>= 8;
    }
}

/**
 * Decode an unsigned network-order integer of at most eight bytes.
 * @return Decoded value.
 */
static uint64_t read_number(const uint8_t *wire, size_t width) {
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i) value = (value << 8) | wire[i];
    return value;
}

/**
 * Build the clear dispatch header used only to locate an existing peer.
 * @return void.
 */
static void header(const redp2p_enrollment *peer, uint8_t *wire) {
    wire[0] = 0x81;
    wire[1] = 0x52;
    wire[2] = 1;
    memcpy(wire + 3, peer->connection, 32);
}

/**
 * Encode the authenticated domain and exact session and direction.
 * @return Prefix length.
 */
static size_t prefix(const redp2p_enrollment *peer, int incoming,
    uint8_t *out) {
    size_t n = sizeof(DOMAIN) - 1;
    memcpy(out, DOMAIN, n);
    header(peer, out + n);
    n += REDP2P_RECORD_HEADER;
    memcpy(out + n, peer->context, sizeof(peer->context));
    n += sizeof(peer->context);
    out[n++] = (uint8_t)(incoming ? 3u - peer->role : peer->role);
    size_t publication = strlen(peer->publication);
    out[n++] = (uint8_t)publication;
    memcpy(out + n, peer->publication, publication);
    n += publication;
    memcpy(out + n, incoming ? peer->remote : peer->local, KC_PACT_UID_SIZE);
    n += KC_PACT_UID_SIZE;
    memcpy(out + n, incoming ? peer->local : peer->remote, KC_PACT_UID_SIZE);
    return n + KC_PACT_UID_SIZE;
}

/**
 * Reserve the complete protected envelope within an IPv6 minimum-MTU
 * packet (1280 bytes minus 40 bytes IP and 8 bytes UDP).
 * @return Maximum reliable-stream datagram size.
 */
size_t redp2p_record_stream_mtu(const redp2p_enrollment *peer) {
    uint8_t context[PREFIX_MAX];
    size_t overhead = REDP2P_RECORD_HEADER + prefix(peer, 0, context) +
        RECORD_FIELDS + RECORD_PACT_OVERHEAD;
    return REDP2P_RECORD_SAFE_UDP - overhead;
}

/**
 * Validate exact body sizes for each protected record kind.
 * @return Status.
 */
static int shape(uint8_t kind, size_t size) {
    if (size > REDP2P_RECORD_MAX) return KC_REDP2P_ETOOBIG;
    if (kind == REDP2P_RECORD_PAYLOAD) return KC_REDP2P_OK;
    if ((kind == REDP2P_RECORD_CHALLENGE ||
        kind == REDP2P_RECORD_RESPONSE) && size == REDP2P_RECORD_TOKEN)
        return KC_REDP2P_OK;
    if (kind == REDP2P_RECORD_CLOSE && !size) return KC_REDP2P_OK;
    return KC_REDP2P_EPROTO;
}

/**
 * Accept an unseen sequence in a 64-record sliding replay window.
 * @return Status; duplicate or old sequences leave state unchanged.
 */
static int accept(redp2p_enrollment *peer, uint64_t seq) {
    if (!seq) return KC_REDP2P_EAUTH;
    if (seq > peer->received) {
        uint64_t gap = seq - peer->received;
        peer->replay = gap >= 64 ? 1u : (peer->replay << gap) | 1u;
        peer->received = seq;
        return KC_REDP2P_OK;
    }
    uint64_t gap = peer->received - seq;
    if (gap >= 64 || (peer->replay & (UINT64_C(1) << gap)))
        return KC_REDP2P_EAUTH;
    peer->replay |= UINT64_C(1) << gap;
    return KC_REDP2P_OK;
}

/**
 * Extract an untrusted bounded dispatch identifier from a datagram.
 * @return Status.
 */
int redp2p_record_connection(const void *data, size_t size, char out[33]) {
    if (!out) return KC_REDP2P_EINVAL;
    out[0] = 0;
    const uint8_t *wire = data;
    if (!wire || size <= REDP2P_RECORD_HEADER || size > REDP2P_UDP_MAX ||
        wire[0] != 0x81 || wire[1] != 0x52 || wire[2] != 1)
        return KC_REDP2P_EPROTO;
    for (size_t i = 3; i < REDP2P_RECORD_HEADER; ++i) {
        uint8_t c = wire[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return KC_REDP2P_EPROTO;
    }
    memcpy(out, wire + 3, 32);
    out[32] = 0;
    return KC_REDP2P_OK;
}

/**
 * Seal one record without committing a sequence on encryption failure.
 * @return Status.
 */
int redp2p_record_seal(redp2p_enrollment *peer, uint8_t kind,
    const void *body, size_t length, void **wire, size_t *size) {
    if (!wire || !size) return KC_REDP2P_EINVAL;
    *wire = NULL;
    *size = 0;
    if (!redp2p_enrollment_ready(peer) || peer->sent == UINT64_MAX)
        return KC_REDP2P_ECLOSED;
    if (!body && length) return KC_REDP2P_EINVAL;
    int status = shape(kind, length);
    if (status) return status;
    uint8_t context[PREFIX_MAX];
    size_t n = prefix(peer, 0, context);
    size_t total = n + RECORD_FIELDS + length;
    uint8_t *plain = malloc(total);
    if (!plain) return KC_REDP2P_ENOMEM;
    memcpy(plain, context, n);
    plain[n] = kind;
    number(plain + n + 1, peer->sent + 1, 8);
    number(plain + n + 9, length, 4);
    if (length) memcpy(plain + n + RECORD_FIELDS, body, length);
    void *sealed = NULL;
    size_t sealed_size = 0;
    status = kc_pact_seal(peer->trust, peer->remote, plain, total,
        &sealed, &sealed_size) ? KC_REDP2P_EAUTH : KC_REDP2P_OK;
    volatile uint8_t *wipe = plain;
    for (size_t i = 0; i < total; ++i) wipe[i] = 0;
    free(plain);
    if (!status && (!sealed_size ||
        sealed_size > REDP2P_UDP_MAX - REDP2P_RECORD_HEADER))
        status = KC_REDP2P_ETOOBIG;
    if (!status) {
        uint8_t *packet = malloc(REDP2P_RECORD_HEADER + sealed_size);
        if (!packet) status = KC_REDP2P_ENOMEM;
        else {
            header(peer, packet);
            memcpy(packet + REDP2P_RECORD_HEADER, sealed, sealed_size);
            *wire = packet;
            *size = REDP2P_RECORD_HEADER + sealed_size;
            ++peer->sent;
        }
    }
    kc_pact_free(sealed);
    return status;
}

/**
 * Authenticate context, body shape and sequence before exposing plaintext.
 * @return Status.
 */
int redp2p_record_read(redp2p_enrollment *peer, const void *wire,
    size_t size, uint8_t *kind, void **body, size_t *length) {
    if (!kind || !body || !length) return KC_REDP2P_EINVAL;
    *kind = 0;
    *body = NULL;
    *length = 0;
    if (!redp2p_enrollment_ready(peer)) return KC_REDP2P_ECLOSED;
    char connection[33];
    int status = redp2p_record_connection(wire, size, connection);
    if (status) return status;
    if (strcmp(connection, peer->connection)) return KC_REDP2P_EAUTH;
    const uint8_t *sealed = (const uint8_t *)wire + REDP2P_RECORD_HEADER;
    size -= REDP2P_RECORD_HEADER;
    size_t total = 0;
    void *plain = NULL;
    if (kc_pact_size(peer->trust, peer->local, sealed, size, &total) ||
        total != size || kc_pact_unseal(peer->trust, peer->local,
            sealed, size, &plain, &total)) return KC_REDP2P_EAUTH;
    uint8_t expected[PREFIX_MAX];
    size_t n = prefix(peer, 1, expected);
    uint8_t *p = plain;
    status = KC_REDP2P_EAUTH;
    if (total >= n + RECORD_FIELDS && !memcmp(p, expected, n)) {
        size_t payload = total - n - RECORD_FIELDS;
        uint8_t type = p[n];
        uint64_t seq = read_number(p + n + 1, 8);
        if (read_number(p + n + 9, 4) == payload &&
            !shape(type, payload) && !accept(peer, seq)) {
            memmove(p, p + n + RECORD_FIELDS, payload);
            *kind = type;
            *body = plain;
            *length = payload;
            return KC_REDP2P_OK;
        }
    }
    kc_pact_free(plain);
    return status;
}
