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

static const char HEX[] = "0123456789abcdef";

/**
 * Write the clear dispatch and kind bytes, authenticated as a single header.
 * @return void.
 */
static void header(const redp2p_enrollment *peer, uint8_t kind,
    uint8_t *wire) {
    wire[0] = 0x81;
    wire[1] = 0x52;
    wire[2] = 2;
    memcpy(wire + 3, peer->dispatch, sizeof(peer->dispatch));
    wire[REDP2P_RECORD_HEADER - 1] = kind;
}

/**
 * Reserve the sealed record overhead within the IPv6 minimum MTU.
 * @return Maximum reliable-stream datagram size.
 */
size_t redp2p_record_stream_mtu(const redp2p_enrollment *peer) {
    (void)peer;
    return REDP2P_RECORD_SAFE_UDP - REDP2P_RECORD_HEADER -
        KC_PACT_SESSION_OVERHEAD;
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
    if (kind == REDP2P_RECORD_FLOW_DATA && size > REDP2P_RECORD_FLOW_ID)
        return KC_REDP2P_OK;
    if ((kind == REDP2P_RECORD_FLOW_OPEN || kind == REDP2P_RECORD_FLOW_ACCEPT ||
        kind == REDP2P_RECORD_FLOW_RESET) && size == REDP2P_RECORD_FLOW_ID)
        return KC_REDP2P_OK;
    return KC_REDP2P_EPROTO;
}

/**
 * Check framing before dispatch or record authentication.
 * @return Nonzero for the supported direct record version and length.
 */
static int valid_record(const uint8_t *wire, size_t size) {
    return wire && size >= REDP2P_RECORD_HEADER + KC_PACT_SESSION_OVERHEAD &&
        size <= REDP2P_UDP_MAX && wire[0] == 0x81 && wire[1] == 0x52 &&
        wire[2] == 2;
}

/**
 * Extract an untrusted bounded dispatch identifier from a datagram.
 * @return Status.
 */
int redp2p_record_connection(const void *data, size_t size, char out[33]) {
    if (!out) return KC_REDP2P_EINVAL;
    out[0] = 0;
    const uint8_t *wire = data;
    if (!valid_record(wire, size)) return KC_REDP2P_EPROTO;
    for (size_t i = 0; i < 16; i++) {
        uint8_t c = wire[3 + i];
        out[2 * i] = HEX[c >> 4];
        out[2 * i + 1] = HEX[c & 15];
    }
    out[32] = 0;
    return KC_REDP2P_OK;
}

/**
 * Seal one record directly into a bounded wire buffer.
 * @return Status.
 */
int redp2p_record_pack(redp2p_enrollment *peer, uint8_t kind,
    const void *body, size_t length, void *wire, size_t capacity,
    size_t *size) {
    if (!wire || !size) return KC_REDP2P_EINVAL;
    *size = 0;
    if (!redp2p_enrollment_ready(peer)) return KC_REDP2P_ECLOSED;
    if (!body && length) return KC_REDP2P_EINVAL;
    int rc = shape(kind, length);
    if (rc) return rc;
    size_t sealed = length + KC_PACT_SESSION_OVERHEAD;
    size_t total = REDP2P_RECORD_HEADER + sealed;
    if (total > REDP2P_UDP_MAX || total > capacity) return KC_REDP2P_ETOOBIG;
    uint8_t *packet = wire;
    header(peer, kind, packet);
    if (kc_pact_session_seal(peer->crypto, packet, REDP2P_RECORD_HEADER,
        body, length, packet + REDP2P_RECORD_HEADER, sealed))
        return KC_REDP2P_ECLOSED;
    *size = total;
    ++peer->sent;
    return KC_REDP2P_OK;
}

/**
 * Seal one record into owned storage.
 * @return Status.
 */
int redp2p_record_seal(redp2p_enrollment *peer, uint8_t kind,
    const void *body, size_t length, void **wire, size_t *size) {
    if (!wire || !size) return KC_REDP2P_EINVAL;
    *wire = NULL;
    *size = 0;
    int rc = shape(kind, length);
    if (rc) return rc;
    size_t capacity = REDP2P_RECORD_HEADER + KC_PACT_SESSION_OVERHEAD + length;
    void *packet = malloc(capacity);
    if (!packet) return KC_REDP2P_ENOMEM;
    rc = redp2p_record_pack(peer, kind, body, length, packet, capacity, size);
    if (rc) free(packet);
    else *wire = packet;
    return rc;
}

/**
 * Authenticate the header and deliver the exact payload once.
 * @return Status.
 */
int redp2p_record_read_into(redp2p_enrollment *peer, const void *wire,
    size_t size, uint8_t *kind, void **body, size_t *length,
    void *scratch, size_t capacity) {
    if (!kind || !body || !length) return KC_REDP2P_EINVAL;
    *kind = 0;
    *body = NULL;
    *length = 0;
    if (!redp2p_enrollment_ready(peer)) return KC_REDP2P_ECLOSED;
    const uint8_t *packet = wire;
    if (!valid_record(packet, size)) return KC_REDP2P_EPROTO;
    if (memcmp(packet + 3, peer->dispatch, sizeof(peer->dispatch)))
        return KC_REDP2P_EAUTH;
    uint8_t type = packet[REDP2P_RECORD_HEADER - 1];
    size_t sealed = size - REDP2P_RECORD_HEADER;
    size_t payload = sealed - KC_PACT_SESSION_OVERHEAD;
    if (shape(type, payload)) return KC_REDP2P_EAUTH;
    void *plain = NULL;
    if (payload) plain = scratch && capacity >= payload ? scratch :
        malloc(payload);
    if (payload && !plain) return KC_REDP2P_ENOMEM;
    if (kc_pact_session_open(peer->crypto, packet, REDP2P_RECORD_HEADER,
        packet + REDP2P_RECORD_HEADER, sealed, plain, payload)) {
        if (plain != scratch) free(plain);
        return KC_REDP2P_EAUTH;
    }
    *kind = type;
    *body = plain;
    *length = payload;
    return KC_REDP2P_OK;
}

/**
 * Open into independent storage for callers without reusable space.
 * @return Status.
 */
int redp2p_record_read(redp2p_enrollment *peer, const void *wire,
    size_t size, uint8_t *kind, void **body, size_t *length) {
    return redp2p_record_read_into(peer, wire, size, kind, body, length,
        NULL, 0);
}
