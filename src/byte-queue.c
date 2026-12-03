/**
 * byte-queue.c - Bounded byte FIFO.
 * Summary: Store ordered TCP bytes in fixed-capacity circular storage.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "byte-queue.h"
#include "libredp2p.h"
#include <stdlib.h>
#include <string.h>

/**
 * Allocate one bounded byte queue.
 * @return Status.
 */
int redp2p_byte_queue_open(redp2p_byte_queue *queue, size_t capacity) {
    if (!queue || queue->data || !capacity) return KC_REDP2P_EINVAL;
    queue->data = malloc(capacity);
    if (!queue->data) return KC_REDP2P_ENOMEM;
    queue->capacity = capacity;
    return KC_REDP2P_OK;
}

/**
 * Copy one complete write into the circular storage.
 * @return Status.
 */
int redp2p_byte_queue_append(redp2p_byte_queue *queue,
    const void *data, size_t size) {
    if (!queue || !queue->data || (!data && size)) return KC_REDP2P_EINVAL;
    if (size > queue->capacity - queue->size) return KC_REDP2P_EBUSY;
    if (!size) return KC_REDP2P_OK;
    size_t tail = (queue->head + queue->size) % queue->capacity;
    size_t first = queue->capacity - tail;
    if (first > size) first = size;
    memcpy(queue->data + tail, data, first);
    if (first < size)
        memcpy(queue->data, (const uint8_t *)data + first, size - first);
    queue->size += size;
    return KC_REDP2P_OK;
}

/**
 * Borrow the first contiguous readable region.
 * @return Byte count.
 */
size_t redp2p_byte_queue_peek(const redp2p_byte_queue *queue,
    const uint8_t **data) {
    *data = NULL;
    if (!queue->size) return 0;
    *data = queue->data + queue->head;
    size_t first = queue->capacity - queue->head;
    return first < queue->size ? first : queue->size;
}

/**
 * Consume a previously borrowed readable prefix.
 * @return void.
 */
void redp2p_byte_queue_pop(redp2p_byte_queue *queue, size_t size) {
    if (!size || size > queue->size) return;
    queue->head = (queue->head + size) % queue->capacity;
    queue->size -= size;
}

/**
 * Release storage and reset the queue.
 * @return void.
 */
void redp2p_byte_queue_close(redp2p_byte_queue *queue) {
    free(queue->data);
    memset(queue, 0, sizeof(*queue));
}
