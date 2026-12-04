/**
 * connection.h - Private peer establishment controller.
 * Summary: Compose signaling, enrollment and authenticated UDP sessions.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_CONNECTION_H
#define REDP2P_CONNECTION_H

#include "publication.h"
#include "session.h"

typedef struct {
    redp2p_sessions *sessions;
    redp2p_publication *publication;
    redp2p_rendezvous pending;
    redp2p_enrollment peer;
    redp2p_registration local;
    redp2p_candidate_state mapping;
    const char *directory;
    const char *secret;
    char id[33];
    char grant_uid[KC_PACT_UID_SIZE + 1];
    uint64_t expires_at;
    uint64_t next_at;
    unsigned phase;
    int slot;
    int share;
    int failure;
    int secret_rejected;
    int retirement;
} redp2p_connection;

/**
 * Discover and request a consumer channel using the local UDP snapshot.
 * Mode zero selects the discovered mode. Initialize state to zero.
 * Borrow the session table, trust and optional endpoint secret.
 * @return Status; close the state even after a failed open.
 */
int redp2p_connection_consumer_open(redp2p_connection *connection,
    redp2p_sessions *sessions, const redp2p_index_target *target,
    kc_pact_t *trust, const redp2p_registration *local,
    const char *directory, const char *secret);

/**
 * Reserve a publisher slot for an authorized ID returned by polling.
 * The supplied deadline begins at receipt of the pending request.
 * Borrow publication and optional endpoint secret until cleanup.
 * @return Status; a rejected reservation leaves mailbox ownership unchanged.
 */
int redp2p_connection_publisher_open(redp2p_connection *connection,
    redp2p_sessions *sessions, redp2p_publication *publication,
    const char *id, uint64_t deadline, const char *secret);

/**
 * Replace the local snapshot before posting it to the peer.
 * A changed snapshot after posting cancels the pending attempt; the
 * owner can initiate another rendezvous without reusing credentials.
 * Established routes are unaffected. Mode zero preserves discovery.
 * @return Status.
 */
int redp2p_connection_update(redp2p_connection *connection,
    const redp2p_registration *local);

/**
 * Advance pending mapping and one signaling or route phase per call.
 * Consumer renewal may require a bounded authorization and activation.
 * Drive the publisher lifecycle and shared session table separately.
 * Serialize all calls.
 * @return OK when established, NOT_FOUND while pending, or terminal error.
 */
int redp2p_connection_service(redp2p_connection *connection);

/**
 * Return the next pending signaling or mapping maintenance deadline.
 * Established route consent is scheduled by the session table.
 * @return Absolute deadline or UINT64_MAX for established connections.
 */
uint64_t redp2p_connection_deadline(const redp2p_connection *connection,
    uint64_t now);

/**
 * Check whether the controller has completed authenticated establishment.
 * This query does not service signaling or impose application trust.
 * @return Nonzero when established.
 */
int redp2p_connection_ready(const redp2p_connection *connection);

/**
 * Query current established-route consent with the local monotonic clock.
 * @return Status.
 */
int redp2p_connection_status(const redp2p_connection *connection);

/**
 * Send a protected record only after establishment.
 * The caller owns application admission and transport semantics.
 * @return Status.
 */
int redp2p_connection_send(redp2p_connection *connection, uint8_t kind,
    const void *body, size_t length);

/**
 * Remove the session and transient index credentials, retaining peer trust.
 * Retry close if a failed local revocation retains state.
 * Does not close the borrowed table, publication or transport.
 * @return Status.
 */
int redp2p_connection_close(redp2p_connection *connection);

#endif
