/**
 * test.c - REDP2P artifact contract tests.
 * Summary: REDP2P artifact contract tests.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "protocol.h"
#include "registration.h"
#include <stdio.h>
#include <string.h>

/**
 * Exercise the native publisher identifier and endpoint wire contract.
 * @return Nonzero on success.
 */
static int registration_case(void) {
    uint8_t wire[REDP2P_INTENT_MAX];
    const uint8_t expected[] = {1, 2, 0x12, 0x34, 2, 1, 'A', '9',
        1, 4, 0xab, 0xcd, 10, 1, 2, 3};
    redp2p_registration r = {"A9", KC_REDP2P_UDP, 0x1234, 1,
        {{REDP2P_HOST, 4, 0xabcd, {10, 1, 2, 3}}}};
    redp2p_registration parsed = {0};
    size_t size = 0;
    if (redp2p_registration_encode(&r, wire, sizeof(wire), &size) ||
        size != sizeof(expected) || memcmp(expected, wire, size)) return 0;
    if (redp2p_registration_decode(&parsed, wire, size) ||
        strcmp(parsed.id, r.id) || parsed.port != r.port ||
        parsed.candidates[0].port != 0xabcd) return 0;
    for (size_t n = 0; n < size; ++n) {
        if (redp2p_registration_decode(&parsed, wire, n) != KC_REDP2P_EPROTO ||
            strcmp(parsed.id, "A9")) return 0;
    }
    wire[size] = 0;
    if (!redp2p_registration_decode(&parsed, wire, size + 1)) return 0;
    wire[6] = 0;
    if (!redp2p_registration_decode(&parsed, wire, size)) return 0;
    return redp2p_registration_encode(&r, wire, sizeof(expected) - 1,
        &size) == KC_REDP2P_EFULL && size == 0;
}

/**
 * Reject disallowed addresses, duplicate routes and false observed origins.
 * @return Nonzero on success.
 */
static int destination_case(void) {
    uint8_t wire[REDP2P_INTENT_MAX];
    uint8_t forbidden[] = {0, 127, 224, 239, 240, 255};
    size_t size;
    redp2p_registration r = {"publisher", KC_REDP2P_TCP, 1234, 1,
        {{REDP2P_HOST, 4, 9000, {10, 0, 0, 1}}}};
    for (size_t i = 0; i < sizeof(forbidden); ++i) {
        r.candidates[0].address[0] = forbidden[i];
        if (!redp2p_registration_encode(&r, wire, sizeof(wire), &size)) return 0;
    }
    r.candidates[0].address[0] = 10;
    r.candidates[0].type = 3;
    if (!redp2p_registration_encode(&r, wire, sizeof(wire), &size)) return 0;
    r.candidates[0].type = REDP2P_REFLEXIVE;
    r.count = 2;
    r.candidates[1] = r.candidates[0];
    r.candidates[1].type = REDP2P_HOST;
    if (!redp2p_registration_encode(&r, wire, sizeof(wire), &size)) return 0;
    r.count = 1;
    r.candidates[0].family = 6;
    memset(r.candidates[0].address, 0, 16);
    r.candidates[0].address[15] = 1;
    if (!redp2p_registration_encode(&r, wire, sizeof(wire), &size)) return 0;
    r.candidates[0].address[10] = 255;
    r.candidates[0].address[11] = 255;
    if (!redp2p_registration_encode(&r, wire, sizeof(wire), &size)) return 0;
    r.candidates[0].address[0] = 0x20;
    r.candidates[0].address[1] = 1;
    return redp2p_registration_encode(&r, wire, sizeof(wire), &size) == 0;
}

/**
 * Verify distinct diagnostics for backpressure and oversized sends.
 * @return Nonzero on success.
 */
static int status_case(void) {
    const char *busy = kc_redp2p_strerror(KC_REDP2P_EBUSY);
    const char *large = kc_redp2p_strerror(KC_REDP2P_ETOOBIG);
    return busy && large && strcmp(busy, large) != 0 &&
        strcmp(large, "unknown status") != 0;
}

/**
 * Verify exact envelope offsets for requests and authenticated responses.
 * @return Nonzero on success.
 */
static int protocol_envelope_case(void) {
    const uint8_t request_payload[] = {9, 8, 7};
    const uint8_t expected_request[] = {1, 2, 1, 0, 1, 2, 3, 4,
        0, 0, 0, 3, 9, 8, 7};
    const uint8_t response_payload[] = {6};
    const uint8_t expected_response[] = {1, 2, 0, 1, 1, 2, 3, 4,
        0, 0, 0, 1, 6};
    redp2p_message request = {REDP2P_PROTOCOL_VERSION, REDP2P_OP_REGISTER,
        REDP2P_FLAG_CONTROL, REDP2P_WIRE_NONE, 0x01020304u, request_payload,
        sizeof(request_payload)};
    redp2p_message response = {REDP2P_PROTOCOL_VERSION, REDP2P_OP_REGISTER,
        0, REDP2P_WIRE_OK, 0x01020304u, response_payload,
        sizeof(response_payload)};
    redp2p_message parsed = {0};
    uint8_t wire[REDP2P_MESSAGE_MAX];
    size_t size = 0;
    if (redp2p_protocol_encode(wire, sizeof(wire), &request, &size) ||
        size != sizeof(expected_request) ||
        memcmp(expected_request, wire, size)) return 0;
    if (redp2p_protocol_decode(&parsed, wire, size) ||
        parsed.operation != REDP2P_OP_REGISTER ||
        parsed.flags != REDP2P_FLAG_CONTROL ||
        parsed.status != REDP2P_WIRE_NONE ||
        parsed.sequence != request.sequence ||
        parsed.payload_size != sizeof(request_payload) ||
        !parsed.payload || memcmp(parsed.payload, request_payload,
        sizeof(request_payload))) return 0;
    if (redp2p_protocol_encode(wire, sizeof(wire), &response, &size) ||
        size != sizeof(expected_response) ||
        memcmp(expected_response, wire, size)) return 0;
    return !redp2p_protocol_decode(&parsed, wire, size) &&
        parsed.status == REDP2P_WIRE_OK && !parsed.flags &&
        parsed.payload_size == sizeof(response_payload) &&
        parsed.payload[0] == response_payload[0];
}

/**
 * Verify operation identifiers and reversible public status identifiers.
 * @return Nonzero on success.
 */
static int protocol_validation_case(void) {
    static const int statuses[] = {
        KC_REDP2P_OK, KC_REDP2P_NOT_FOUND, KC_REDP2P_EINVAL,
        KC_REDP2P_ENOMEM, KC_REDP2P_EAUTH, KC_REDP2P_EFULL,
        KC_REDP2P_ETIMEOUT, KC_REDP2P_ENET, KC_REDP2P_EPROTO,
        KC_REDP2P_EBUSY, KC_REDP2P_ECLOSED, KC_REDP2P_EEXIST,
        KC_REDP2P_ECANCELED, KC_REDP2P_EVERIFY, KC_REDP2P_ETOOBIG
    };
    uint8_t wire_status = 0;
    int public_status = 0;
    if (!redp2p_protocol_operation_valid(REDP2P_OP_CHALLENGE) ||
        !redp2p_protocol_operation_valid(REDP2P_OP_DEREGISTER) ||
        redp2p_protocol_operation_valid(0) ||
        redp2p_protocol_operation_valid(10)) return 0;
    if (!redp2p_protocol_status_valid(REDP2P_WIRE_OK) ||
        !redp2p_protocol_status_valid(REDP2P_WIRE_ETOOBIG) ||
        redp2p_protocol_status_valid(REDP2P_WIRE_NONE) ||
        redp2p_protocol_status_valid(16)) return 0;
    for (size_t i = 0; i < sizeof(statuses) / sizeof(statuses[0]); ++i) {
        if (redp2p_protocol_status_from_public(statuses[i], &wire_status) ||
            wire_status != i + 1u ||
            redp2p_protocol_status_to_public(wire_status, &public_status) ||
            public_status != statuses[i]) return 0;
    }
    if (!redp2p_protocol_status_from_public(100, &wire_status) ||
        redp2p_protocol_status_to_public(REDP2P_WIRE_NONE, &public_status) !=
        KC_REDP2P_EPROTO) return 0;
    return 1;
}

/**
 * Reject malformed, truncated, trailing, oversized and overflowing messages.
 * @return Nonzero on success.
 */
static int protocol_malformed_case(void) {
    const uint8_t payload[] = {9, 8, 7};
    const uint8_t expected[] = {1, 2, 1, 0, 1, 2, 3, 4,
        0, 0, 0, 3, 9, 8, 7};
    redp2p_message message = {REDP2P_PROTOCOL_VERSION, REDP2P_OP_REGISTER,
        REDP2P_FLAG_CONTROL, REDP2P_WIRE_NONE, 0x01020304u, payload,
        sizeof(payload)};
    redp2p_message oversized = message;
    redp2p_message parsed = {0};
    uint8_t wire[REDP2P_MESSAGE_MAX + 1];
    size_t size = 0;
    memcpy(wire, expected, sizeof(expected));
    if (redp2p_protocol_encode(wire, sizeof(expected) - 1, &message, &size) !=
        KC_REDP2P_EFULL) return 0;
    if (size) return 0;
    oversized.payload_size = SIZE_MAX;
    if (redp2p_protocol_encode(wire, sizeof(wire), &oversized, &size) !=
        KC_REDP2P_ETOOBIG) return 0;
    if (size) return 0;
    if (redp2p_protocol_decode(&parsed, wire, REDP2P_HEADER_SIZE - 1) !=
        KC_REDP2P_EPROTO) return 0;
    wire[0] = 2;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[0] = 1;
    wire[1] = 0;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[1] = 10;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[1] = REDP2P_OP_REGISTER;
    wire[2] = 0x80;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[2] = REDP2P_FLAG_CONTROL;
    wire[3] = REDP2P_WIRE_OK;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[2] = 0;
    wire[11] = 4;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[11] = 3;
    wire[sizeof(expected)] = 0;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected) + 1) !=
        KC_REDP2P_EPROTO) return 0;
    wire[8] = 0;
    wire[9] = 1;
    wire[10] = 0;
    wire[11] = 1;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[8] = 255;
    wire[9] = 255;
    wire[10] = 255;
    wire[11] = 255;
    return redp2p_protocol_decode(&parsed, wire,
        sizeof(expected)) == KC_REDP2P_EPROTO;
}

/**
 * Verify bounded payload field encoding and exact field sequence length.
 * @return Nonzero on success.
 */
static int protocol_fields_case(void) {
    const uint8_t value[] = {0, 0, 0, 1};
    const uint8_t expected[] = {7, 3, 0, 4, 0, 0, 0, 1};
    const uint8_t bytes[] = {10, 11, 12};
    uint8_t one = 1;
    redp2p_field field = {7, REDP2P_FIELD_U32, value, sizeof(value)};
    redp2p_field fields[2] = {{1, REDP2P_FIELD_U8, &one, 1},
        {2, REDP2P_FIELD_BYTES, bytes, sizeof(bytes)}};
    redp2p_field parsed[REDP2P_FIELD_MAX_COUNT] = {0};
    redp2p_field oversized = field;
    uint8_t wire[64];
    size_t size = 0;
    size_t used = 0;
    size_t count = 0;
    if (redp2p_field_encode(wire, sizeof(wire), &field, &size) ||
        size != sizeof(expected) || memcmp(wire, expected, size)) return 0;
    if (redp2p_field_decode(parsed, wire, size, &used) || used != size ||
        parsed->id != 7 || parsed->type != REDP2P_FIELD_U32 ||
        parsed->size != sizeof(value) ||
        memcmp(parsed->value, value, sizeof(value))) return 0;
    if (redp2p_field_decode(parsed, wire, size - 1, &used) !=
        KC_REDP2P_EPROTO) return 0;
    wire[3] = 3;
    if (redp2p_field_decode(parsed, wire, size, &used) !=
        KC_REDP2P_EPROTO) return 0;
    wire[3] = 4;
    wire[0] = 0;
    if (redp2p_field_decode(parsed, wire, size, &used) !=
        KC_REDP2P_EPROTO) return 0;
    wire[0] = 7;
    wire[1] = 6;
    if (redp2p_field_decode(parsed, wire, size, &used) !=
        KC_REDP2P_EPROTO) return 0;
    oversized.size = REDP2P_FIELD_VALUE_MAX + 1u;
    if (redp2p_field_encode(wire, sizeof(wire), &oversized, &size) !=
        KC_REDP2P_ETOOBIG) return 0;
    if (size) return 0;
    if (redp2p_payload_encode(wire, sizeof(wire), fields, 2, &size) ||
        redp2p_payload_decode(parsed, 2, wire, size, &count) || count != 2 ||
        parsed[0].id != 1 || parsed[1].id != 2 ||
        parsed[1].size != sizeof(bytes) ||
        memcmp(parsed[1].value, bytes, sizeof(bytes))) return 0;
    if (redp2p_payload_decode(parsed, 1, wire, size, &count) !=
        KC_REDP2P_EFULL) return 0;
    if (count) return 0;
    wire[size] = 0;
    return redp2p_payload_decode(parsed, 2, wire, size + 1, &count) ==
        KC_REDP2P_EPROTO;
}

/**
 * Run each named contract once against the composed static artifact.
 * @return One if any case fails.
 */
int main(void) {
    const struct {
        const char *name;
        int (*run)(void);
    } cases[] = {
        {"registration: exact bounded wire representation", registration_case},
        {"candidates: destination and provenance checks", destination_case},
        {"status: backpressure and oversized sends are distinct", status_case},
        {"protocol: exact request and response envelope", protocol_envelope_case},
        {"protocol: operation and status validation", protocol_validation_case},
        {"protocol: malformed and oversized rejection", protocol_malformed_case},
        {"protocol: bounded payload fields", protocol_fields_case}
    };
    size_t count = sizeof(cases) / sizeof(cases[0]);
    size_t failed = 0;
    for (size_t i = 0; i < count; ++i) {
        int ok = cases[i].run();
        printf("[%zu/%zu] [%s] %s\n", i + 1, count, ok ? "PASS" : "FAIL",
            cases[i].name);
        if (!ok) ++failed;
    }
    printf("%zu tests run, %zu failed\n", count, failed);
    return failed != 0;
}
