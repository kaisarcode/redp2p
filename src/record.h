/**
 * record.h - Authenticated peer datagram records.
 * Summary: Protect bounded peer traffic with session-scoped replay state.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_RECORD_H
#define REDP2P_RECORD_H

#include "enrollment.h"

#define REDP2P_RECORD_HEADER 20u
#define REDP2P_RECORD_MAX 65000u
#define REDP2P_RECORD_PAYLOAD 1u
#define REDP2P_RECORD_CHALLENGE 2u
#define REDP2P_RECORD_RESPONSE 3u
#define REDP2P_RECORD_CLOSE 4u
#define REDP2P_RECORD_FLOW_OPEN 5u
#define REDP2P_RECORD_FLOW_ACCEPT 6u
#define REDP2P_RECORD_FLOW_DATA 7u
#define REDP2P_RECORD_FLOW_RESET 8u
#define REDP2P_RECORD_FLOW_ID 4u
#define REDP2P_RECORD_TOKEN 16u
#define REDP2P_RECORD_SAFE_UDP 1232u

/**
 * Compute the reliable-stream MTU within the protected UDP budget.
 * @return Maximum stream datagram size for this peer.
 */
size_t redp2p_record_stream_mtu(const redp2p_enrollment *peer);

/**
 * Extract only the untrusted connection dispatch identifier.
 * No peer state is allocated or authenticated by this operation.
 * @return Status.
 */
int redp2p_record_connection(const void *wire, size_t size, char out[33]);

/**
 * Seal into owner-provided storage.
 * @return Status.
 */
int redp2p_record_pack(redp2p_enrollment *peer, uint8_t kind,
    const void *body, size_t length, void *packet, size_t capacity,
    size_t *size);

/**
 * Open into scratch when it fits; otherwise return an owned body.
 * @return Status; free a non-NULL body only if it differs from scratch.
 */
int redp2p_record_read_into(redp2p_enrollment *peer, const void *wire,
    size_t size, uint8_t *kind, void **body, size_t *length,
    void *scratch, size_t capacity);

/**
 * Protect a payload or control record with the next outgoing sequence.
 * Serialize access to the enrollment; do not copy its replay state.
 * @return Status; release a successful wire buffer with free.
 */
int redp2p_record_seal(redp2p_enrollment *peer, uint8_t kind,
    const void *body, size_t length, void **wire, size_t *size);

/**
 * Authenticate one complete datagram before accepting its replay sequence.
 * Output kind and payload only after authentication and freshness checks.
 * This operation does not authenticate a source endpoint or admit payloads.
 * @return Status; release a successful payload with free.
 */
int redp2p_record_read(redp2p_enrollment *peer, const void *wire,
    size_t size, uint8_t *kind, void **body, size_t *length);

#endif
