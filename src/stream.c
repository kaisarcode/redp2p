/**
 * stream.c - Reliable TCP channel composition.
 * Summary: Bridge reliable-stream workers and authenticated peer records.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "stream.h"
#include "byte-queue.h"
#include "librstrm.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

#define STREAM_QUEUE_BYTES (1024u * 1024u)
#define STREAM_QUEUE_COUNT 1024u
#define STREAM_BUDGET 64u
#define STREAM_INPUT_MAX 1200u
#define STREAM_READ_BYTES (256u * 1024u)
#define STREAM_READ_CHUNK 32768u

typedef struct stream_event {
    struct stream_event *next;
    size_t size;
    uint8_t data[];
} stream_event;

struct redp2p_stream {
    redp2p_connection *connection;
    uint32_t flow_id;
    kc_rstrm_t *reliable;
    redp2p_wake *wake;
    uint64_t retry_at;
#ifdef _WIN32
    CRITICAL_SECTION mutex;
#else
    pthread_mutex_t mutex;
#endif
    stream_event *head;
    stream_event *tail;
    size_t bytes;
    size_t count;
    redp2p_byte_queue incoming;
    int manual_credit;
    atomic_int failure;
    int remote_eof;
    int ended;
    int eof_delivered;
    int disconnected;
};

/**
 * Serialize worker event publication and owner consumption.
 * @return void.
 */
static void lock(redp2p_stream *stream) {
#ifdef _WIN32
    EnterCriticalSection(&stream->mutex);
#else
    pthread_mutex_lock(&stream->mutex);
#endif
}

/**
 * Release the event queue lock.
 * @return void.
 */
static void unlock(redp2p_stream *stream) {
#ifdef _WIN32
    LeaveCriticalSection(&stream->mutex);
#else
    pthread_mutex_unlock(&stream->mutex);
#endif
}

/**
 * Translate reliable stream statuses to REDP2P statuses.
 * @return Status.
 */
static int status(int rc) {
    switch (rc) {
        case KC_RSTRM_OK: return KC_REDP2P_OK;
        case KC_RSTRM_EINVAL: return KC_REDP2P_EINVAL;
        case KC_RSTRM_ECLOSED: return KC_REDP2P_ECLOSED;
        case KC_RSTRM_ELIMIT: return KC_REDP2P_EBUSY;
        case KC_RSTRM_EPROTO: return KC_REDP2P_EPROTO;
        case KC_RSTRM_ENOMEM: return KC_REDP2P_ENOMEM;
        default: return KC_REDP2P_ENET;
    }
}

/**
 * Retain the first terminal error for owner-side reporting.
 * @return Status.
 */
static int failed(redp2p_stream *stream, int rc) {
    lock(stream);
    if (!stream->failure) {
        stream->failure = rc;
        redp2p_wake_notify(stream->wake);
    }
    rc = stream->failure;
    unlock(stream);
    return rc;
}

/**
 * Read the worker failure without accessing reliable-stream internals.
 * @return Status.
 */
static int failure(redp2p_stream *stream) {
    lock(stream);
    int rc = stream->failure;
    unlock(stream);
    return rc;
}

/**
 * Queue an emitted datagram. Saturation is ordinary transport loss.
 * @return Zero when accepted or dropped for reliable retransmission.
 */
static int output(const void *data, size_t size, void *context) {
    redp2p_stream *stream = context;
    lock(stream);
    int rc = stream->failure;
    if (!rc && size <= STREAM_QUEUE_BYTES - stream->bytes &&
        stream->count < STREAM_QUEUE_COUNT) {
        stream_event *event = malloc(sizeof(*event) + size);
        if (!event) rc = KC_REDP2P_ENOMEM;
        else {
            event->next = NULL;
            event->size = size;
            memcpy(event->data, data, size);
            if (stream->tail) stream->tail->next = event;
            else stream->head = event;
            stream->tail = event;
            stream->bytes += size;
            ++stream->count;
            redp2p_wake_notify(stream->wake);
        }
    }
    if (rc && !stream->failure) {
        stream->failure = rc;
        redp2p_wake_notify(stream->wake);
    }
    unlock(stream);
    return rc;
}

/**
 * Store ordered bytes in the reserved receive-credit window.
 * @return void.
 */
static void received(const void *data, size_t size, void *context) {
    redp2p_stream *stream = context;
    lock(stream);
    if (!stream->failure)
        stream->failure = redp2p_byte_queue_append(&stream->incoming,
            data, size);
    redp2p_wake_notify(stream->wake);
    unlock(stream);
}

/**
 * Record remote EOF after all preceding data.
 * @return void.
 */
static void eof(void *context) {
    redp2p_stream *stream = context;
    lock(stream);
    stream->remote_eof = 1;
    redp2p_wake_notify(stream->wake);
    unlock(stream);
}

/**
 * Publish final outcome after all earlier worker callbacks.
 * @return void.
 */
static void disconnected(int rc, void *context) {
    redp2p_stream *stream = context;
    if (rc) (void)failed(stream, status(rc));
    else {
        lock(stream);
        stream->ended = 1;
        redp2p_wake_notify(stream->wake);
        unlock(stream);
    }
}

/**
 * Create one reliable stream over an established TCP channel.
 * @return Status.
 */
static int stream_open(redp2p_stream **out, redp2p_connection *connection,
    uint32_t id) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!connection || connection->local.mode != KC_REDP2P_TCP)
        return KC_REDP2P_EINVAL;
    if (!redp2p_connection_ready(connection)) return KC_REDP2P_ECLOSED;
    redp2p_stream *stream = calloc(1, sizeof(*stream));
    if (!stream) return KC_REDP2P_ENOMEM;
    atomic_init(&stream->failure, 0);
#ifdef _WIN32
    InitializeCriticalSection(&stream->mutex);
#else
    if (pthread_mutex_init(&stream->mutex, NULL)) {
        free(stream);
        return KC_REDP2P_ENET;
    }
#endif
    stream->connection = connection;
    stream->flow_id = id;
    kc_rstrm_options_t options = {0};
    options.mtu = redp2p_record_stream_mtu(&connection->peer);
    if (id) options.mtu -= REDP2P_RECORD_FLOW_ID;
    int rc = redp2p_byte_queue_open(&stream->incoming, STREAM_READ_BYTES);
    if (!rc) rc = status(kc_rstrm_open(&stream->reliable, &options, received,
        output, eof, disconnected, stream));
    if (!rc) rc = status(kc_rstrm_set_read_credit(stream->reliable,
        stream->incoming.capacity));
    if (rc) {
        redp2p_stream_close(stream);
        return rc;
    }
    *out = stream;
    return KC_REDP2P_OK;
}

/**
 * Keep a standalone reliable stream on its original record type.
 * @return Status.
 */
int redp2p_stream_open(redp2p_stream **out, redp2p_connection *connection) {
    return stream_open(out, connection, 0);
}

/**
 * Use a logical flow within a shared authenticated route.
 * @return Status.
 */
int redp2p_stream_open_flow(redp2p_stream **out,
    redp2p_connection *connection, uint32_t id) {
    if (!id) return KC_REDP2P_EINVAL;
    return stream_open(out, connection, id);
}

/**
 * Write the canonical network-order flow ID.
 * @return void.
 */
void redp2p_stream_flow_id(uint8_t out[4], uint32_t id) {
    for (size_t i = 0; i < 4; i++) out[3 - i] = (uint8_t)(id >> (8 * i));
}

/**
 * Protect one reliable datagram, optionally addressing a logical flow.
 * @return Status.
 */
static int wire_send(redp2p_stream *stream, const void *data, size_t size) {
    if (!stream->flow_id) return redp2p_connection_send(stream->connection,
        REDP2P_RECORD_PAYLOAD, data, size);
    uint8_t wire[REDP2P_RECORD_SAFE_UDP];
    if (size > sizeof(wire) - REDP2P_RECORD_FLOW_ID) return KC_REDP2P_ETOOBIG;
    redp2p_stream_flow_id(wire, stream->flow_id);
    memcpy(wire + REDP2P_RECORD_FLOW_ID, data, size);
    return redp2p_connection_send(stream->connection,
        REDP2P_RECORD_FLOW_DATA, wire, size + REDP2P_RECORD_FLOW_ID);
}

/**
 * Attach the notification under the callback queue lock.
 * @return void.
 */
void redp2p_stream_set_wake(redp2p_stream *stream, redp2p_wake *wake) {
    if (!stream) return;
    lock(stream);
    stream->wake = wake;
    if (stream->head || stream->incoming.size || stream->remote_eof ||
        stream->ended || stream->failure) redp2p_wake_notify(wake);
    unlock(stream);
}

/**
 * Return the owner-only transport retry deadline.
 * @return Absolute monotonic deadline.
 */
uint64_t redp2p_stream_deadline(const redp2p_stream *stream) {
    return stream && stream->retry_at ? stream->retry_at : UINT64_MAX;
}

/**
 * Limit receive credit before input and make the owner replenish it.
 * @return Status.
 */
int redp2p_stream_limit(redp2p_stream *stream, size_t bytes) {
    if (!stream || !bytes) return KC_REDP2P_EINVAL;
    if (bytes > stream->incoming.capacity) bytes = stream->incoming.capacity;
    int rc = status(kc_rstrm_set_read_credit(stream->reliable, bytes));
    if (!rc) stream->manual_credit = 1;
    return rc;
}

/**
 * Restore credit after downstream acceptance.
 * @return Status.
 */
int redp2p_stream_grant(redp2p_stream *stream, size_t bytes) {
    if (!stream) return KC_REDP2P_EINVAL;
    int rc = status(kc_rstrm_grant_read(stream->reliable, bytes));
    return rc == KC_REDP2P_ECLOSED ? failure(stream) : rc;
}

/**
 * Queue bytes without exposing reliable-stream implementation details.
 * @return Status.
 */
int redp2p_stream_send(redp2p_stream *stream, const void *data, size_t size) {
    if (!stream || (!data && size)) return KC_REDP2P_EINVAL;
    int rc = failure(stream);
    if (rc) return rc;
    if (size > STREAM_QUEUE_BYTES) return KC_REDP2P_ETOOBIG;
    rc = redp2p_connection_status(stream->connection);
    if (rc) return failed(stream, rc);
    return status(kc_rstrm_send(stream->reliable, data, size));
}

/**
 * Forward an authenticated datagram to the reliable-stream input queue.
 * @return Status.
 */
int redp2p_stream_input(redp2p_stream *stream, const void *data, size_t size) {
    if (!stream || !data || !size || size > STREAM_INPUT_MAX)
        return KC_REDP2P_EINVAL;
    int rc = failure(stream);
    if (rc) return rc;
    return status(kc_rstrm_input(stream->reliable, data, size));
}

/**
 * Deliver a bounded outgoing prefix without locking around each datagram.
 *
 * Keep detached events charged until sent. On socket backpressure, place
 * the unsent suffix in front of arrivals from the worker.
 * @return Status.
 */
static int stream_send_batch(redp2p_stream *stream) {
    stream_event *batch[STREAM_BUDGET];
    unsigned count = 0, consumed = 0;
    size_t bytes = 0;
    lock(stream);
    int rc = stream->failure;
    while (!rc && count < STREAM_BUDGET && stream->head) {
        batch[count] = stream->head;
        stream->head = stream->head->next;
        ++count;
    }
    if (!stream->head) stream->tail = NULL;
    unlock(stream);
    if (!count) return rc;
    for (; consumed < count; consumed++) {
        stream_event *event = batch[consumed];
        rc = atomic_load_explicit(&stream->failure, memory_order_relaxed);
        if (!rc) rc = wire_send(stream, event->data, event->size);
        if (rc) break;
        bytes += event->size;
        free(event);
    }
    lock(stream);
    stream->bytes -= bytes;
    stream->count -= consumed;
    if (consumed < count) {
        batch[count - 1]->next = stream->head;
        stream->head = batch[consumed];
        if (!stream->tail) stream->tail = batch[count - 1];
    }
    unlock(stream);
    if (rc == KC_REDP2P_EBUSY) {
        stream->retry_at = redp2p_deadline_after(redp2p_wake_now(),
            REDP2P_WAKE_RETRY_MS);
        return KC_REDP2P_OK;
    }
    if (!rc && count == STREAM_BUDGET) redp2p_wake_notify(stream->wake);
    return rc;
}

/**
 * Advance bounded worker events on the serialized connection owner.
 * @return Status.
 */
int redp2p_stream_service(redp2p_stream *stream, redp2p_stream_fn receive,
    void *context) {
    if (!stream || !receive) return KC_REDP2P_EINVAL;
    int consent = redp2p_connection_status(stream->connection);
    if (consent) return failed(stream, consent);
    unsigned i;
    uint64_t now = redp2p_wake_now();
    if (!stream->retry_at || now >= stream->retry_at) {
        stream->retry_at = 0;
        int rc = stream_send_batch(stream);
        if (rc) return failed(stream, rc);
    }
    for (i = 0; i < STREAM_BUDGET; ++i) {
        const uint8_t *data;
        lock(stream);
        int rc = stream->failure;
        size_t size = redp2p_byte_queue_peek(&stream->incoming, &data);
        int eof = !size && stream->remote_eof && !stream->eof_delivered;
        int end = !size && !eof && stream->ended && !stream->head &&
            !stream->disconnected;
        if (eof) stream->eof_delivered = 1;
        if (end) stream->disconnected = 1;
        unlock(stream);
        if (rc) return rc;
        if (size) {
            if (size > STREAM_READ_CHUNK) size = STREAM_READ_CHUNK;
            receive(REDP2P_STREAM_DATA, data, size, context);
            lock(stream);
            redp2p_byte_queue_pop(&stream->incoming, size);
            unlock(stream);
            if (!stream->manual_credit) {
                rc = redp2p_stream_grant(stream, size);
                if (rc) return failed(stream, rc);
            }
        } else if (eof) receive(REDP2P_STREAM_EOF, NULL, 0, context);
        else if (end) receive(REDP2P_STREAM_DISCONNECT, NULL, 0, context);
        else break;
    }
    if (i == STREAM_BUDGET) redp2p_wake_notify(stream->wake);
    return failure(stream);
}

/**
 * Gracefully end the local reliable-stream write direction.
 * @return Status.
 */
int redp2p_stream_shutdown(redp2p_stream *stream) {
    if (!stream) return KC_REDP2P_EINVAL;
    int rc = failure(stream);
    if (!rc) rc = redp2p_connection_status(stream->connection);
    return rc ? rc : status(kc_rstrm_shutdown(stream->reliable));
}

/**
 * Join the reliable-stream worker before destroying its callback context.
 * @return void.
 */
void redp2p_stream_close(redp2p_stream *stream) {
    if (!stream) return;
    kc_rstrm_close(stream->reliable);
    redp2p_byte_queue_close(&stream->incoming);
    while (stream->head) {
        stream_event *event = stream->head;
        stream->head = event->next;
        free(event);
    }
#ifdef _WIN32
    DeleteCriticalSection(&stream->mutex);
#else
    pthread_mutex_destroy(&stream->mutex);
#endif
    free(stream);
}
