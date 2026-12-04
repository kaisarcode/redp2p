/**
 * stream.h - Reliable TCP channel composition.
 * Summary: Compose one reliable stream with one authenticated connection.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_STREAM_H
#define REDP2P_STREAM_H

#include "connection.h"

typedef struct redp2p_stream redp2p_stream;

#define REDP2P_STREAM_DATA 1u
#define REDP2P_STREAM_EOF 2u
#define REDP2P_STREAM_DISCONNECT 3u

/**
 * Deliver ordered bytes or a stream notification on the owning runtime.
 * Data is borrowed. Do not close or recursively service the stream here.
 * @return void.
 */
typedef void (*redp2p_stream_fn)(unsigned event, const void *data,
    size_t size, void *context);

/**
 * Open one stream on an established TCP connection.
 * The owner serializes operations and closes the stream before the borrowed
 * connection. The stream worker never calls the connection directly.
 * @return Status.
 */
int redp2p_stream_open(redp2p_stream **out, redp2p_connection *connection);

/**
 * Open one independent reliable flow over a borrowed shared connection.
 * @return Status.
 */
int redp2p_stream_open_flow(redp2p_stream **out,
    redp2p_connection *connection, uint32_t id);

/**
 * Encode a nonzero flow identifier in its authenticated payload prefix.
 * @return void.
 */
void redp2p_stream_flow_id(uint8_t out[4], uint32_t id);

/**
 * Borrow an owner notification until the stream worker is joined.
 * @return void.
 */
void redp2p_stream_set_wake(redp2p_stream *stream, redp2p_wake *wake);

/**
 * Return the deadline of an output retry without a transport drain event.
 * @return Absolute deadline or UINT64_MAX when not blocked.
 */
uint64_t redp2p_stream_deadline(const redp2p_stream *stream);

/**
 * Limit delivery before supplying input, using explicit owner credit.
 * @return Status.
 */
int redp2p_stream_limit(redp2p_stream *stream, size_t bytes);

/**
 * Replenish credit after downstream consumption.
 * @return Status.
 */
int redp2p_stream_grant(redp2p_stream *stream, size_t bytes);

/**
 * Queue ordered application bytes through librstrm.
 * @return Status; EBUSY means temporary output saturation.
 */
int redp2p_stream_send(redp2p_stream *stream, const void *data, size_t size);

/**
 * Supply one authenticated payload datagram from the matching session.
 * @return Status.
 */
int redp2p_stream_input(redp2p_stream *stream, const void *data, size_t size);

/**
 * Drain bounded worker events and protect outgoing stream datagrams.
 * Call on the connection owner. Disconnect follows all prior output events.
 * @return Status; terminal errors remain latched.
 */
int redp2p_stream_service(redp2p_stream *stream, redp2p_stream_fn receive,
    void *context);

/**
 * End the local write direction after queued bytes.
 * @return Status.
 */
int redp2p_stream_shutdown(redp2p_stream *stream);

/**
 * Abort the stream and join its worker before releasing queued events.
 * The borrowed authenticated connection remains owned by the caller.
 * @return void.
 */
void redp2p_stream_close(redp2p_stream *stream);

#endif
