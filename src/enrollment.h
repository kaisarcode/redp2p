/**
 * enrollment.h - Scoped peer Pact enrollment.
 * Summary: Authenticate durable peer trust for one fresh channel.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_ENROLLMENT_H
#define REDP2P_ENROLLMENT_H

#include "rendezvous.h"
#include "libpake.h"

#define REDP2P_PEER_CONTEXT 16u

typedef struct {
    redp2p_index_target target;
    redp2p_index_grant *grant;
    kc_pact_t *trust;
    char publication[KC_REDP2P_ID_MAX + 1];
    char connection[33];
    uint8_t dispatch[16];
    char local[KC_PACT_UID_SIZE + 1];
    char *remote;
    char authority[264];
    const char *directory;
    const char *secret;
    kc_pake_t *pake;
    kc_pact_session_t *crypto;
    uint8_t session_key[32];
    uint8_t *binding;
    size_t binding_size;
    unsigned binding_count;
    void *guard;
    uint8_t context[REDP2P_PEER_CONTEXT];
    int share;
    int offered;
    int mux;
    int resumed;
    int persistent;
    uint64_t expires_at;
    unsigned phase;
    unsigned role;
    int failure;
    int secret_rejected;
    uint64_t sent;
    size_t size;
    uint8_t wire[REDP2P_SIGNAL_MAX];
} redp2p_enrollment;

/**
 * Start one authorized enrollment after both candidate mailboxes drain.
 * Borrow trust for the peer lifetime and the grant until enrollment ends.
 * Consumer directory is captured at store initialization; publisher uses NULL.
 * The owner serializes access to each grant and enrollment.
 * Supply the original absolute monotonic deadline, never a renewed one.
 * Borrow the optional endpoint secret until enrollment closes.
 * Zero-initialize state and close it even if initialization fails.
 * @return Status.
 */
int redp2p_enrollment_open(redp2p_enrollment *peer,
    const redp2p_index_target *target, redp2p_index_grant *grant,
    const char *connection, uint64_t deadline, const char *directory,
    const char *secret);

/**
 * Drive one scoped mailbox operation and its local transition.
 * OK means enrolled, NOT_FOUND means pending; other errors are terminal.
 * Ready credentials remain owned until close. Direct route checks follow.
 * @return Status.
 */
int redp2p_enrollment_service(redp2p_enrollment *peer);

/**
 * Determine whether enrollment has completed and still owns a credential.
 * @return Nonzero when ready.
 */
int redp2p_enrollment_ready(const redp2p_enrollment *peer);

/**
 * Release channel state while retaining confirmed or uncertain durable trust.
 * Revoke only an unfinished invitation that cannot have been confirmed.
 * The owner separately retires the index rendezvous.
 * @return Status.
 */
int redp2p_enrollment_close(redp2p_enrollment *peer);

#endif
