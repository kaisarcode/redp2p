/**
 * registration.h - Bounded publication intent encoding.
 * Summary: Bounded publication intent encoding.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_REGISTRATION_H
#define REDP2P_REGISTRATION_H

#include "libredp2p.h"

#define REDP2P_HOST 1
#define REDP2P_REFLEXIVE 2
#define REDP2P_CANDIDATES 8
#define REDP2P_ASSIGNED_ID_SIZE 8
#define REDP2P_INTENT_MAX (6 + KC_REDP2P_ID_MAX + REDP2P_CANDIDATES * 20)

typedef struct {
    uint8_t type;
    uint8_t family;
    uint16_t port;
    uint8_t address[16];
} redp2p_candidate;

typedef struct {
    char id[KC_REDP2P_ID_MAX + 1];
    uint8_t mode;
    uint16_t port;
    size_t count;
    redp2p_candidate candidates[REDP2P_CANDIDATES];
    uint8_t requires_secret;
} redp2p_registration;

/**
 * Validate and normalize one bounded ASCII publication identifier.
 * Input and output may overlap. Empty identifiers are invalid.
 * @return Public status; output is written only on success.
 */
int redp2p_id_normalize(char out[KC_REDP2P_ID_MAX + 1],
    const char *id, size_t length);

/**
 * Compare publication identifiers without locale-dependent case folding.
 * @return Nonzero for equal valid identifiers.
 */
int redp2p_id_equal(const char *a, const char *b);

/**
 * Generate one unbiased lowercase eight-character Base36 candidate.
 * The owning registry must check allocation and reservation collisions.
 * @return Public status; output is written only on success.
 */
int redp2p_id_generate(char out[REDP2P_ASSIGNED_ID_SIZE + 1]);

/**
 * Check one numeric candidate using the registration wire policy.
 * @return Nonzero for an eligible unicast endpoint.
 */
int redp2p_candidate_valid(const redp2p_candidate *candidate);

/**
 * Classify a valid candidate as a private or shared local-network address.
 * This does not establish that the endpoint is on-link or peer-owned.
 * @return Nonzero for an eligible local address class.
 */
int redp2p_candidate_local(const redp2p_candidate *candidate);

/**
 * Serialize a publisher's proposed endpoints in caller-selected probe order.
 * @return Status. Size is reset on failure.
 */
int redp2p_registration_encode(const redp2p_registration *registration,
    uint8_t *out, size_t capacity, size_t *size);

/**
 * Validate an exact registration intent before allocating admission state.
 * @return Status. The destination is written only on success.
 */
int redp2p_registration_decode(redp2p_registration *out,
    const uint8_t *wire, size_t size);

/**
 * Encode an inactive admission intent, allowing an unassigned identifier.
 * @return Public status.
 */
int redp2p_intent_encode(const redp2p_registration *registration,
    uint8_t *out, size_t capacity, size_t *size);

/**
 * Decode an inactive admission intent, allowing an unassigned identifier.
 * @return Public status.
 */
int redp2p_intent_decode(redp2p_registration *out, const uint8_t *wire,
    size_t size);

#endif
