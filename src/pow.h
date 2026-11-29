/**
 * pow.h - Request-bound index admission proofs.
 * Summary: HashWX tickets bound to one exact index operation.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_POW_H
#define KC_REDP2P_POW_H

#include <stddef.h>
#include <stdint.h>

#define KC_REDP2P_POW_OK 0
#define KC_REDP2P_POW_ERROR -1
#define KC_REDP2P_POW_UNAVAILABLE -2
#define KC_REDP2P_POW_WINDOW_SECONDS 60U
#define KC_REDP2P_POW_INITIAL_EFFORT 256U
#define KC_REDP2P_POW_MAX_PAYLOAD 65536U
#define KC_REDP2P_POW_CHALLENGE_SIZE 48U

typedef struct {
    uint64_t window;
    unsigned char nonce[16];
    unsigned char challenge[48];
    unsigned char solution[16];
} kc_redp2p_pow_ticket_t;

/** Callback that atomically claims one proof challenge identity. */
typedef int (*kc_redp2p_pow_claim_fn)(const unsigned char *challenge,
    size_t size, void *userdata);

/**
 * Creates one proof bound to an exact operation and request payload.
 * @param authority Canonical index authority.
 * @param operation Canonical operation name.
 * @param payload Exact canonical operation payload bytes.
 * @param payload_size Payload byte count.
 * @param epoch_seconds Current Unix time in seconds.
 * @param effort Expected number of nonce attempts.
 * @param out_ticket Receives the generated proof ticket.
 * @return KC_REDP2P_POW_OK or a negative status.
 */
int kc_redp2p_pow_issue(const char *authority, const char *operation,
    const void *payload, size_t payload_size, uint64_t epoch_seconds,
    uint64_t effort, kc_redp2p_pow_ticket_t *out_ticket);

/**
 * Validates one proof and atomically claims its challenge identity.
 * @param authority Canonical index authority.
 * @param operation Requested operation name.
 * @param payload Exact request payload bytes.
 * @param payload_size Payload byte count.
 * @param epoch_seconds Current Unix time in seconds.
 * @param minimum_effort Index minimum effort.
 * @param ticket Proof ticket received from the client.
 * @param claim One-time challenge admission callback.
 * @param userdata Callback context.
 * @return KC_REDP2P_POW_OK or a negative status.
 */
int kc_redp2p_pow_verify(const char *authority, const char *operation,
    const void *payload, size_t payload_size, uint64_t epoch_seconds,
    uint64_t minimum_effort, const kc_redp2p_pow_ticket_t *ticket,
    kc_redp2p_pow_claim_fn claim, void *userdata);

#endif
