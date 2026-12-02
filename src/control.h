/**
 * control.h - Authenticated index control records.
 * Summary: Bind Pact ciphertext to one request or correlated response.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_CONTROL_H
#define REDP2P_CONTROL_H

#include "protocol.h"
#include "libpact.h"

#define REDP2P_CONTROL_SESSION 32u

typedef struct {
    const char *sender;
    const char *recipient;
    const char *publication;
    const char *connection;
    uint64_t sequence;
    uint64_t nonce;
    uint32_t correlation;
    uint8_t operation;
    uint8_t status;
} redp2p_control;

/**
 * Encrypt one bounded record and its full routing context for a remote UID.
 * @return Status. Release a successful output with kc_pact_free.
 */
int redp2p_control_seal(kc_pact_t *trust, const redp2p_control *record,
    const void *body, size_t length, void **wire, size_t *size);

/**
 * Authenticate one record against externally bound routing and status.
 * Sequence and nonce are returned only on success, for freshness checks.
 * @return Status. Release the returned body with kc_pact_free.
 */
int redp2p_control_read(kc_pact_t *trust, redp2p_control *expected,
    const void *wire, size_t size, void **body, size_t *length);

/**
 * Seal a record bound to one authenticated lease session.
 * @return Public status.
 */
int redp2p_control_seal_session(kc_pact_t *trust,
    const redp2p_control *record, const uint8_t *session,
    const void *body, size_t length, void **wire, size_t *size);

/**
 * Read a record bound to the expected authenticated lease session.
 * @return Public status.
 */
int redp2p_control_read_session(kc_pact_t *trust, redp2p_control *record,
    const uint8_t *session, const void *wire, size_t size,
    void **body, size_t *length);

#endif
