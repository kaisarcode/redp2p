/**
 * stream.c - Reliable TCP channel composition.
 * Summary: Bridge reliable-stream workers and authenticated peer records.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "stream.h"
#include "librstrm.h"
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

#define STREAM_OUTPUT 4u
#define STREAM_QUEUE_BYTES (1024u * 1024u)
#define STREAM_QUEUE_COUNT 1024u
#define STREAM_BUDGET 64u
#define STREAM_INPUT_MAX 1200u

typedef struct stream_event {
    struct stream_event *next;
    size_t size;
    unsigned kind;
    uint8_t data[];
} stream_event;

struct redp2p_stream {
    redp2p_connection *connection;
    kc_rstrm_t *reliable;
#ifdef _WIN32
    CRITICAL_SECTION mutex;
#else
    pthread_mutex_t mutex;
#endif
    stream_event *head;
    stream_event *tail;
    size_t bytes;
    size_t count;
    int failure;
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
    if (!stream->failure) stream->failure = rc;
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
 * Copy a worker callback into the bounded runtime event queue.
 * @return Status; saturation is a terminal association error.
 */
static int enqueue(redp2p_stream *stream, unsigned kind,
    const void *data, size_t size) {
    lock(stream);
    int rc = stream->failure;
    if (!rc && (size > STREAM_QUEUE_BYTES - stream->bytes ||
        stream->count == STREAM_QUEUE_COUNT)) rc = KC_REDP2P_EFULL;
    if (!rc) {
        stream_event *event = malloc(sizeof(*event) + size);
        if (!event) rc = KC_REDP2P_ENOMEM;
        else {
            event->next = NULL;
            event->size = size;
            event->kind = kind;
            if (size) memcpy(event->data, data, size);
            if (stream->tail) stream->tail->next = event;
            else stream->head = event;
            stream->tail = event;
            stream->bytes += size;
            ++stream->count;
        }
    }
    if (rc && !stream->failure) stream->failure = rc;
    unlock(stream);
    return rc;
}

/**
 * Copy an emitted reliable-stream datagram for owner-side protection.
 * @return Zero when accepted by the owner queue.
 */
static int output(const void *data, size_t size, void *context) {
    return enqueue(context, STREAM_OUTPUT, data, size);
}

/**
 * Queue ordered received bytes without calling application code.
 * @return void.
 */
static void received(const void *data, size_t size, void *context) {
    (void)enqueue(context, REDP2P_STREAM_DATA, data, size);
}

/**
 * Queue remote EOF after the preceding ordered bytes.
 * @return void.
 */
static void eof(void *context) {
    (void)enqueue(context, REDP2P_STREAM_EOF, NULL, 0);
}

/**
 * Publish the final connection outcome after all earlier stream events.
 * @return void.
 */
static void disconnected(int rc, void *context) {
    if (rc) (void)failed(context, status(rc));
    else (void)enqueue(context, REDP2P_STREAM_DISCONNECT, NULL, 0);
}

/**
 * Create one reliable stream over an established TCP channel.
 * @return Status.
 */
int redp2p_stream_open(redp2p_stream **out, redp2p_connection *connection) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!connection || connection->local.mode != KC_REDP2P_TCP)
        return KC_REDP2P_EINVAL;
    if (!redp2p_connection_ready(connection)) return KC_REDP2P_ECLOSED;
    redp2p_stream *stream = calloc(1, sizeof(*stream));
    if (!stream) return KC_REDP2P_ENOMEM;
#ifdef _WIN32
    InitializeCriticalSection(&stream->mutex);
#else
    if (pthread_mutex_init(&stream->mutex, NULL)) {
        free(stream);
        return KC_REDP2P_ENET;
    }
#endif
    stream->connection = connection;
    kc_rstrm_options_t options = {0};
    options.mtu = redp2p_record_stream_mtu(&connection->peer);
    int rc = status(kc_rstrm_open(&stream->reliable, &options, received,
        output, eof, disconnected, stream));
    if (rc) {
        redp2p_stream_close(stream);
        return rc;
    }
    *out = stream;
    return KC_REDP2P_OK;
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
 * Advance bounded worker events on the serialized connection owner.
 * @return Status.
 */
int redp2p_stream_service(redp2p_stream *stream, redp2p_stream_fn receive,
    void *context) {
    if (!stream || !receive) return KC_REDP2P_EINVAL;
    int consent = redp2p_connection_status(stream->connection);
    if (consent) return failed(stream, consent);
    for (unsigned i = 0; i < STREAM_BUDGET; ++i) {
        lock(stream);
        int rc = stream->failure;
        stream_event *event = rc ? NULL : stream->head;
        if (event) {
            stream->head = event->next;
            if (!stream->head) stream->tail = NULL;
        }
        unlock(stream);
        if (!event) return rc;
        if (event->kind == STREAM_OUTPUT) {
            rc = redp2p_connection_send(stream->connection,
                REDP2P_RECORD_PAYLOAD, event->data, event->size);
            if (rc == KC_REDP2P_EBUSY) {
                lock(stream);
                event->next = stream->head;
                stream->head = event;
                if (!stream->tail) stream->tail = event;
                unlock(stream);
                return KC_REDP2P_OK;
            }
        } else if (event->kind == REDP2P_STREAM_DISCONNECT) {
            stream->disconnected = 1;
            receive(event->kind, event->data, event->size, context);
        } else if (!stream->disconnected)
            receive(event->kind, event->data, event->size, context);
        lock(stream);
        stream->bytes -= event->size;
        --stream->count;
        unlock(stream);
        free(event);
        if (rc) return failed(stream, rc);
    }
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
