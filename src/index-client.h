/**
 * index-client.h - Private HTTPS index client.
 * Summary: Bounded exchanges and authenticated index relationships.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_INDEX_CLIENT_H
#define REDP2P_INDEX_CLIENT_H

#include "control.h"
#include "registration.h"

typedef struct {
    char host[256];
    char authority[264];
    uint16_t port;
    unsigned timeout;
    void (*progress)(void *context);
    void *progress_context;
} redp2p_index_target;

typedef struct {
    uint8_t status;
    size_t size;
    uint8_t body[REDP2P_PAYLOAD_MAX];
} redp2p_index_reply;

typedef struct {
    kc_pact_t *trust;
    char *remote;
    char local[KC_PACT_UID_SIZE + 1];
    char publication[KC_REDP2P_ID_MAX + 1];
    char connection[KC_REDP2P_ID_MAX + 1];
    uint32_t sequence;
    uint8_t session[REDP2P_CONTROL_SESSION];
    int resumed;
    int persistent;
    uint64_t stun_generation;
    uint64_t stun_expires_at;
    uint64_t stun_renew_at;
} redp2p_index_grant;

typedef struct {
    char host[256];
    uint16_t port;
    char username[33];
    uint8_t key[32];
} redp2p_stun_credential;

/**
 * Parse an HTTPS authority for automatic identity verification.
 * @return Public status.
 */
int redp2p_index_target_init(redp2p_index_target *out, const char *address,
    unsigned timeout);

/**
 * Run bounded index I/O while established runtime channels can progress.
 * @return Public status.
 */
int redp2p_index_job(const redp2p_index_target *target,
    int (*run)(void *context), void *context);

/**
 * Send one request over HTTPS and return its correlated response envelope.
 * @return Transport or protocol status; wire status is separate.
 */
int redp2p_index_request(const redp2p_index_target *target, uint8_t operation,
    uint8_t flags, uint32_t correlation, const redp2p_field *fields,
    size_t count, redp2p_index_reply *reply);

/**
 * Register and confirm a publisher or create and confirm a consumer slot.
 * The caller owns trust and provides a zero-initialized grant. Activation
 * requires a subsequent private STUN Binding and sealed activate.
 * @return Public status.
 */
int redp2p_index_enroll(const redp2p_index_target *target, kc_pact_t *trust,
    const redp2p_registration *registration, const char *connection,
    const char *password, redp2p_index_grant *grant);

/**
 * Resume an existing publisher contract without initial admission.
 * @return Public status.
 */
int redp2p_index_resume(const redp2p_index_target *target, kc_pact_t *trust,
    const redp2p_registration *registration, redp2p_index_grant *grant);

/**
 * Send one sealed command, retrying the identical request on transport loss.
 * The caller serializes access to the grant. Free body with kc_pact_free.
 * @return Verified public status or local transport/authentication failure.
 */
int redp2p_index_command(const redp2p_index_target *target,
    redp2p_index_grant *grant, uint8_t operation, const char *connection,
    const void *data, size_t size, void **body, size_t *length);

/**
 * Acquire or rotate one grant-scoped private STUN credential.
 * @return Public status. Clear the returned secret after starting Binding.
 */
int redp2p_index_stun_authorize(const redp2p_index_target *target,
    redp2p_index_grant *grant, redp2p_stun_credential *credential);

/**
 * Activate an authenticated mapping using the current credential generation.
 * @return Public status and remaining grant milliseconds.
 */
int redp2p_index_activate(const redp2p_index_target *target,
    redp2p_index_grant *grant, const redp2p_registration *registration,
    unsigned *duration);

/**
 * Clear a temporary returned STUN secret and endpoint.
 * @return void.
 */
void redp2p_index_stun_clear(redp2p_stun_credential *credential);

/**
 * Release local lease state; retain persistent publisher ownership.
 * @return Public status; a failed revocation leaves the grant for retry.
 */
int redp2p_index_grant_close(redp2p_index_grant *grant);

#endif
