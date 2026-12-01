/**
 * session.h - Pending direct session dispatch.
 * Summary: Bound provisional UDP probes and per-session observations.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_SESSION_H
#define REDP2P_SESSION_H

#include "route.h"

#define REDP2P_SESSION_PUBLISHER 1u
#define REDP2P_SESSION_CONSUMER 2u
#define REDP2P_SESSION_LIMIT 32u
#define REDP2P_PROBE_SIZE 36u

typedef struct redp2p_sessions redp2p_sessions;

/**
 * Receive a verified payload or close on the owning runtime.
 * The connection and body are borrowed until this callback returns.
 * Do not mutate the session table or recursively service it here.
 * @return void.
 */
typedef void (*redp2p_session_fn)(const char *connection, uint8_t kind,
    const void *body, size_t length, void *context);

/**
 * Create a bounded pending-session table on a borrowed UDP transport.
 * The owner serializes calls and supplies monotonic millisecond timestamps.
 * @return Status.
 */
int redp2p_sessions_open(redp2p_sessions **out, redp2p_direct *direct,
    uint8_t role, size_t capacity);

/**
 * Return the transport borrowed by the session table.
 * @return Borrowed socket or NULL.
 */
redp2p_direct *redp2p_sessions_direct(redp2p_sessions *sessions);

/**
 * Add a pending session from an authorized signaling relationship only.
 * The remote snapshot must have passed scoped candidate validation.
 * An existing identifier is never replaced or assigned a new deadline.
 * @return Status.
 */
int redp2p_sessions_add(redp2p_sessions *sessions, const char *connection,
    const redp2p_registration *remote, uint64_t now, unsigned timeout);

/**
 * Attach a ready enrollment to its existing authorized pending session.
 * Borrow the peer until removal; the owner retains credential ownership.
 * The connection, publication, role and original deadline must agree.
 * @return Status.
 */
int redp2p_sessions_attach(redp2p_sessions *sessions, const char *connection,
    redp2p_enrollment *peer, uint64_t now);

/**
 * Replace a validated remote snapshot received through scoped signaling.
 * Changed candidates clear provisional evidence and restart probes.
 * Preserve identity, protocol and the original deadline.
 * A selected authenticated route is not replaced by a snapshot.
 * @return Status.
 */
int redp2p_sessions_update(redp2p_sessions *sessions, const char *connection,
    const redp2p_registration *remote, uint64_t now);

/**
 * Clear provisional paths after a local candidate change and restart probes.
 * Existing deadlines and authorized remote targets remain unchanged.
 * @return void.
 */
void redp2p_sessions_invalidate(redp2p_sessions *sessions, uint64_t now);

/**
 * Remove one pending session without closing the shared UDP transport.
 * @return Status.
 */
int redp2p_sessions_remove(redp2p_sessions *sessions,
    const char *connection);

/**
 * Dispatch an untrusted probe to an existing pending session.
 * No receive operation allocates a session, sends a reply or authenticates
 * a path. Expired sessions reject input until their owner removes them.
 * @return Status; NOT_FOUND denotes an unknown connection.
 */
int redp2p_sessions_input(redp2p_sessions *sessions,
    const redp2p_udp_endpoint *source, const void *data, size_t size,
    uint64_t now);

/**
 * Drive the shared socket and a bounded round-robin probe budget.
 * Dispatch protected traffic only from selected authenticated routes.
 * A NULL receive drops verified payloads. Per-peer errors are isolated.
 * @return Shared transport status.
 */
int redp2p_sessions_service(redp2p_sessions *sessions, uint64_t now,
    redp2p_session_fn receive, void *context);

/**
 * Copy a pending session's provisional path evidence.
 * @return OK, NOT_FOUND for an unknown ID, or ETIMEOUT after expiry.
 */
int redp2p_sessions_paths(const redp2p_sessions *sessions,
    const char *connection, uint64_t now, redp2p_candidate_paths *out);

/**
 * Return a provisional observed endpoint, preferring an advertised match.
 * This is evidence only, never an authenticated route or send authority.
 * @return OK, NOT_FOUND while absent, or ETIMEOUT after expiry.
 */
int redp2p_sessions_route(const redp2p_sessions *sessions,
    const char *connection, uint64_t now, redp2p_udp_endpoint *out);

/**
 * Return only the selected authenticated endpoint for a live session.
 * NOT_FOUND means pending; terminal errors are retained per session.
 * Established paths survive expiration of the original pending deadline.
 * @return Status.
 */
int redp2p_sessions_endpoint(const redp2p_sessions *sessions,
    const char *connection, uint64_t now, redp2p_udp_endpoint *out);

/**
 * Send one protected payload or close through an authenticated route.
 * The owner controls application-level admission and peer lifetime.
 * @return Status.
 */
int redp2p_sessions_send(redp2p_sessions *sessions, const char *connection,
    uint8_t kind, const void *body, size_t length);

/**
 * Release pending session state without closing the borrowed transport.
 * @return void.
 */
void redp2p_sessions_close(redp2p_sessions *sessions);

#endif
