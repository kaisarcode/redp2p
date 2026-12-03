/**
 * byte-queue.h - Bounded byte FIFO.
 * Summary: Store ordered TCP bytes in fixed-capacity circular storage.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_BYTE_QUEUE_H
#define REDP2P_BYTE_QUEUE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *data;
    size_t capacity;
    size_t head;
    size_t size;
} redp2p_byte_queue;

/**
 * Allocate one bounded byte queue. The caller serializes access.
 * @return Status.
 */
int redp2p_byte_queue_open(redp2p_byte_queue *queue, size_t capacity);

/**
 * Copy bytes atomically into available space.
 * @return Status.
 */
int redp2p_byte_queue_append(redp2p_byte_queue *queue,
    const void *data, size_t size);

/**
 * Borrow the first contiguous readable region without consuming it.
 * @return Byte count.
 */
size_t redp2p_byte_queue_peek(const redp2p_byte_queue *queue,
    const uint8_t **data);

/**
 * Release bytes previously consumed from the head.
 * @return void.
 */
void redp2p_byte_queue_pop(redp2p_byte_queue *queue, size_t size);

/**
 * Release storage and reset the queue.
 * @return void.
 */
void redp2p_byte_queue_close(redp2p_byte_queue *queue);

#endif
