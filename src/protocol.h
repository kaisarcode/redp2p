/**
 * protocol.h - Private bounded index message codec.
 * Summary: Private bounded index message codec.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_PROTOCOL_H
#define REDP2P_PROTOCOL_H

#include "libredp2p.h"

#define REDP2P_PROTOCOL_VERSION 1u
#define REDP2P_HEADER_SIZE 12u
#define REDP2P_MESSAGE_MAX 65536u
#define REDP2P_PAYLOAD_MAX (REDP2P_MESSAGE_MAX - REDP2P_HEADER_SIZE)

#define REDP2P_OP_CHALLENGE 1u
#define REDP2P_OP_REGISTER 2u
#define REDP2P_OP_LOOKUP 3u
#define REDP2P_OP_LIST 4u
#define REDP2P_OP_HEARTBEAT 5u
#define REDP2P_OP_PUNCH_REQ 6u
#define REDP2P_OP_PUNCH_POLL 7u
#define REDP2P_OP_SIGNALING 8u
#define REDP2P_OP_DEREGISTER 9u
#define REDP2P_OP_STUN_CHALLENGE 10u
#define REDP2P_OP_STUN_AUTHORIZE 11u
#define REDP2P_OP_ACTIVATE 12u

#define REDP2P_WIRE_NONE 0u
#define REDP2P_WIRE_OK 1u
#define REDP2P_WIRE_NOT_FOUND 2u
#define REDP2P_WIRE_EINVAL 3u
#define REDP2P_WIRE_ENOMEM 4u
#define REDP2P_WIRE_EAUTH 5u
#define REDP2P_WIRE_EFULL 6u
#define REDP2P_WIRE_ETIMEOUT 7u
#define REDP2P_WIRE_ENET 8u
#define REDP2P_WIRE_EPROTO 9u
#define REDP2P_WIRE_EBUSY 10u
#define REDP2P_WIRE_ECLOSED 11u
#define REDP2P_WIRE_EEXIST 12u
#define REDP2P_WIRE_ECANCELED 13u
#define REDP2P_WIRE_EVERIFY 14u
#define REDP2P_WIRE_ETOOBIG 15u
#define REDP2P_WIRE_ESTORE 16u

#define REDP2P_FLAG_CONTROL 0x01u
#define REDP2P_FLAG_MASK 0x01u

#define REDP2P_FIELD_U8 1u
#define REDP2P_FIELD_U16 2u
#define REDP2P_FIELD_U32 3u
#define REDP2P_FIELD_U64 4u
#define REDP2P_FIELD_BYTES 5u
#define REDP2P_FIELD_MAX_COUNT 64u
#define REDP2P_FIELD_VALUE_MAX 65535u

typedef struct {
    uint8_t version;
    uint8_t operation;
    uint8_t flags;
    uint8_t status;
    uint32_t sequence;
    const uint8_t *payload;
    size_t payload_size;
} redp2p_message;

typedef struct {
    uint8_t id;
    uint8_t type;
    const uint8_t *value;
    size_t size;
} redp2p_field;

/**
 * Encode one exact envelope into a bounded caller buffer.
 * @return Status. Size is reset on failure.
 */
int redp2p_protocol_encode(uint8_t *out, size_t capacity,
    const redp2p_message *message, size_t *size);

/**
 * Decode one complete envelope and reject any extra or missing octet.
 * @return Status. Output is reset on failure.
 */
int redp2p_protocol_decode(redp2p_message *out, const uint8_t *wire,
    size_t size);

/**
 * Validate a wire operation identifier.
 * @return Nonzero for a defined operation.
 */
int redp2p_protocol_operation_valid(uint8_t operation);

/**
 * Validate a response status identifier.
 * @return Nonzero for a defined response status.
 */
int redp2p_protocol_status_valid(uint8_t status);

/**
 * Map a public status to a wire response status.
 * @return Status. Wire status is written only on success.
 */
int redp2p_protocol_status_from_public(int status, uint8_t *out);

/**
 * Map a wire response status to a public status.
 * @return Status. Public status is written only on success.
 */
int redp2p_protocol_status_to_public(uint8_t status, int *out);

/**
 * Encode one bounded payload field.
 * @return Status. Size is reset on failure.
 */
int redp2p_field_encode(uint8_t *out, size_t capacity,
    const redp2p_field *field, size_t *size);

/**
 * Decode one complete payload field.
 * @return Status. Output is reset on failure.
 */
int redp2p_field_decode(redp2p_field *out, const uint8_t *wire, size_t size,
    size_t *consumed);

/**
 * Encode a bounded sequence of payload fields.
 * @return Status. Size is reset on failure.
 */
int redp2p_payload_encode(uint8_t *out, size_t capacity,
    const redp2p_field *fields, size_t count, size_t *size);

/**
 * Decode an exact bounded sequence of payload fields.
 * @return Status. Count is reset on failure.
 */
int redp2p_payload_decode(redp2p_field *out, size_t capacity,
    const uint8_t *payload, size_t size, size_t *count);

#endif
