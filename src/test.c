/**
 * test.c - REDP2P artifact contract tests.
 * Summary: REDP2P artifact contract tests.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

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
        {"status: backpressure and oversized sends are distinct", status_case}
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
