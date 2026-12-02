/**
 * protocol.c - Private bounded index message codec.
 * Summary: Envelope, status and payload field encoding and validation.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "protocol.h"
#include <string.h>

/**
 * Decode one big-endian unsigned 32-bit integer.
 * @return Integer value.
 */
static uint32_t read_u32(const uint8_t *wire) {
    return ((uint32_t)wire[0] << 24) | ((uint32_t)wire[1] << 16) |
        ((uint32_t)wire[2] << 8) | (uint32_t)wire[3];
}

/**
 * Encode one big-endian unsigned 32-bit integer.
 * @return void.
 */
static void write_u32(uint8_t *wire, uint32_t value) {
    wire[0] = (uint8_t)(value >> 24);
    wire[1] = (uint8_t)(value >> 16);
    wire[2] = (uint8_t)(value >> 8);
    wire[3] = (uint8_t)value;
}

/**
 * Check that flags are defined and valid for the message direction.
 * @return Nonzero for a valid request or response flag field.
 */
static int valid_flags(uint8_t operation, uint8_t flags, uint8_t status) {
    if (flags & (uint8_t)~REDP2P_FLAG_MASK) return 0;
    if (status != REDP2P_WIRE_NONE && flags) return 0;
    if (status == REDP2P_WIRE_NONE && operation >= REDP2P_OP_STUN_CHALLENGE &&
        flags != REDP2P_FLAG_CONTROL) return 0;
    return 1;
}

/**
 * Return the required value width of one payload field type.
 * @return Width, or zero for a variable-length byte field.
 */
static size_t field_width(uint8_t type) {
    switch (type) {
        case REDP2P_FIELD_U8: return 1;
        case REDP2P_FIELD_U16: return 2;
        case REDP2P_FIELD_U32: return 4;
        case REDP2P_FIELD_U64: return 8;
        case REDP2P_FIELD_BYTES: return 0;
        default: return SIZE_MAX;
    }
}

/**
 * Validate one payload field declaration before copying its value.
 * @return Nonzero for a valid field type and value size.
 */
static int valid_field(uint8_t type, size_t size) {
    size_t width = field_width(type);
    if (width == SIZE_MAX) return 0;
    if (size > REDP2P_FIELD_VALUE_MAX) return 0;
    return width == 0 || width == size;
}

/**
 * Validate a wire operation identifier.
 * @return Nonzero for a defined operation.
 */
int redp2p_protocol_operation_valid(uint8_t operation) {
    return operation >= REDP2P_OP_CHALLENGE && operation <= REDP2P_OP_ACTIVATE;
}

/**
 * Validate a response status identifier.
 * @return Nonzero for a defined response status.
 */
int redp2p_protocol_status_valid(uint8_t status) {
    return status >= REDP2P_WIRE_OK && status <= REDP2P_WIRE_ESTORE;
}

/**
 * Map a public status to a wire response status.
 * @return Status. Wire status is written only on success.
 */
int redp2p_protocol_status_from_public(int status, uint8_t *out) {
    static const int values[] = {
        KC_REDP2P_OK,
        KC_REDP2P_NOT_FOUND,
        KC_REDP2P_EINVAL,
        KC_REDP2P_ENOMEM,
        KC_REDP2P_EAUTH,
        KC_REDP2P_EFULL,
        KC_REDP2P_ETIMEOUT,
        KC_REDP2P_ENET,
        KC_REDP2P_EPROTO,
        KC_REDP2P_EBUSY,
        KC_REDP2P_ECLOSED,
        KC_REDP2P_EEXIST,
        KC_REDP2P_ECANCELED,
        KC_REDP2P_EVERIFY,
        KC_REDP2P_ETOOBIG,
        KC_REDP2P_ESTORE
    };
    if (!out) return KC_REDP2P_EINVAL;
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        if (status != values[i]) continue;
        *out = (uint8_t)(i + 1u);
        return KC_REDP2P_OK;
    }
    return KC_REDP2P_EINVAL;
}

/**
 * Map a wire response status to a public status.
 * @return Status. Public status is written only on success.
 */
int redp2p_protocol_status_to_public(uint8_t status, int *out) {
    static const int values[] = {
        KC_REDP2P_OK,
        KC_REDP2P_NOT_FOUND,
        KC_REDP2P_EINVAL,
        KC_REDP2P_ENOMEM,
        KC_REDP2P_EAUTH,
        KC_REDP2P_EFULL,
        KC_REDP2P_ETIMEOUT,
        KC_REDP2P_ENET,
        KC_REDP2P_EPROTO,
        KC_REDP2P_EBUSY,
        KC_REDP2P_ECLOSED,
        KC_REDP2P_EEXIST,
        KC_REDP2P_ECANCELED,
        KC_REDP2P_EVERIFY,
        KC_REDP2P_ETOOBIG,
        KC_REDP2P_ESTORE
    };
    if (!out) return KC_REDP2P_EINVAL;
    if (!redp2p_protocol_status_valid(status)) return KC_REDP2P_EPROTO;
    *out = values[status - REDP2P_WIRE_OK];
    return KC_REDP2P_OK;
}

/**
 * Encode one exact envelope into a bounded caller buffer.
 * @return Status. Size is reset on failure.
 */
int redp2p_protocol_encode(uint8_t *out, size_t capacity,
    const redp2p_message *message, size_t *size) {
    size_t total;
    if (!size) return KC_REDP2P_EINVAL;
    *size = 0;
    if (!out || !message || message->version != REDP2P_PROTOCOL_VERSION ||
        !redp2p_protocol_operation_valid(message->operation) ||
        message->status > REDP2P_WIRE_ESTORE ||
        !valid_flags(message->operation, message->flags, message->status) ||
        (message->payload_size && !message->payload)) return KC_REDP2P_EINVAL;
    if (message->payload_size > REDP2P_PAYLOAD_MAX) return KC_REDP2P_ETOOBIG;
    if (message->payload_size > SIZE_MAX - REDP2P_HEADER_SIZE)
        return KC_REDP2P_ETOOBIG;
    total = REDP2P_HEADER_SIZE + message->payload_size;
    if (total > capacity) return KC_REDP2P_EFULL;
    out[0] = message->version;
    out[1] = message->operation;
    out[2] = message->flags;
    out[3] = message->status;
    write_u32(out + 4, message->sequence);
    write_u32(out + 8, (uint32_t)message->payload_size);
    if (message->payload_size) memcpy(out + REDP2P_HEADER_SIZE, message->payload,
        message->payload_size);
    *size = total;
    return KC_REDP2P_OK;
}

/**
 * Decode one complete envelope and reject any extra or missing octet.
 * @return Status. Output is reset on failure.
 */
int redp2p_protocol_decode(redp2p_message *out, const uint8_t *wire,
    size_t size) {
    uint32_t declared;
    if (!out || !wire) return KC_REDP2P_EINVAL;
    memset(out, 0, sizeof(*out));
    if (size < REDP2P_HEADER_SIZE) return KC_REDP2P_EPROTO;
    if (wire[0] != REDP2P_PROTOCOL_VERSION ||
        !redp2p_protocol_operation_valid(wire[1]) ||
        wire[3] > REDP2P_WIRE_ESTORE ||
        !valid_flags(wire[1], wire[2], wire[3])) return KC_REDP2P_EPROTO;
    declared = read_u32(wire + 8);
    if (declared > REDP2P_PAYLOAD_MAX) return KC_REDP2P_EPROTO;
    if (declared != size - REDP2P_HEADER_SIZE) return KC_REDP2P_EPROTO;
    out->version = wire[0];
    out->operation = wire[1];
    out->flags = wire[2];
    out->status = wire[3];
    out->sequence = read_u32(wire + 4);
    out->payload_size = declared;
    out->payload = declared ? wire + REDP2P_HEADER_SIZE : NULL;
    return KC_REDP2P_OK;
}

/**
 * Encode one bounded payload field.
 * @return Status. Size is reset on failure.
 */
int redp2p_field_encode(uint8_t *out, size_t capacity,
    const redp2p_field *field, size_t *size) {
    size_t total;
    if (!size) return KC_REDP2P_EINVAL;
    *size = 0;
    if (!out || !field || !field->id ||
        (field->size && !field->value)) return KC_REDP2P_EINVAL;
    if (!valid_field(field->type, field->size)) return KC_REDP2P_ETOOBIG;
    if (field->size > SIZE_MAX - 4u) return KC_REDP2P_ETOOBIG;
    total = 4u + field->size;
    if (total > capacity) return KC_REDP2P_EFULL;
    out[0] = field->id;
    out[1] = field->type;
    out[2] = (uint8_t)(field->size >> 8);
    out[3] = (uint8_t)field->size;
    if (field->size) memcpy(out + 4, field->value, field->size);
    *size = total;
    return KC_REDP2P_OK;
}

/**
 * Decode one complete payload field.
 * @return Status. Output is reset on failure.
 */
int redp2p_field_decode(redp2p_field *out, const uint8_t *wire, size_t size,
    size_t *consumed) {
    size_t length;
    size_t total;
    if (!out || !wire || !consumed) return KC_REDP2P_EINVAL;
    memset(out, 0, sizeof(*out));
    *consumed = 0;
    if (size < 4 || !wire[0]) return KC_REDP2P_EPROTO;
    length = ((size_t)wire[2] << 8) | (size_t)wire[3];
    if (!valid_field(wire[1], length)) return KC_REDP2P_EPROTO;
    total = 4u + length;
    if (total > size) return KC_REDP2P_EPROTO;
    out->id = wire[0];
    out->type = wire[1];
    out->size = length;
    out->value = length ? wire + 4 : NULL;
    *consumed = total;
    return KC_REDP2P_OK;
}

/**
 * Encode a bounded sequence of payload fields.
 * @return Status. Size is reset on failure.
 */
int redp2p_payload_encode(uint8_t *out, size_t capacity,
    const redp2p_field *fields, size_t count, size_t *size) {
    size_t pos = 0;
    if (!size) return KC_REDP2P_EINVAL;
    *size = 0;
    if (!out || (count && !fields)) return KC_REDP2P_EINVAL;
    if (count > REDP2P_FIELD_MAX_COUNT) return KC_REDP2P_EFULL;
    for (size_t i = 0; i < count; ++i) {
        size_t used;
        size_t remaining = REDP2P_PAYLOAD_MAX - pos;
        if (remaining < 4u || fields[i].size > remaining - 4u)
            return KC_REDP2P_ETOOBIG;
        int status = redp2p_field_encode(out + pos, capacity - pos, &fields[i],
            &used);
        if (status) return status;
        pos += used;
    }
    *size = pos;
    return KC_REDP2P_OK;
}

/**
 * Decode an exact bounded sequence of payload fields.
 * @return Status. Count is reset on failure.
 */
int redp2p_payload_decode(redp2p_field *out, size_t capacity,
    const uint8_t *payload, size_t size, size_t *count) {
    size_t pos = 0;
    size_t n = 0;
    size_t limit;
    if (!count) return KC_REDP2P_EINVAL;
    *count = 0;
    if (!out || (size && !payload)) return KC_REDP2P_EINVAL;
    if (size > REDP2P_PAYLOAD_MAX) return KC_REDP2P_EPROTO;
    limit = capacity < REDP2P_FIELD_MAX_COUNT ? capacity :
        REDP2P_FIELD_MAX_COUNT;
    while (pos < size) {
        redp2p_field field;
        size_t used;
        int status;
        status = redp2p_field_decode(&field, payload + pos, size - pos, &used);
        if (status) return status;
        if (n >= limit) return KC_REDP2P_EFULL;
        out[n++] = field;
        pos += used;
    }
    if (pos != size) return KC_REDP2P_EPROTO;
    *count = n;
    return KC_REDP2P_OK;
}
