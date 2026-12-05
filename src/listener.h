/**
 * listener.h - Index HTTP transport.
 * Summary: Dispatch one bounded index message per TCP connection.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_LISTENER_H
#define REDP2P_LISTENER_H

#include "protocol.h"
#include "libpact.h"

typedef struct redp2p_listener redp2p_listener;

/**
 * Handle a decoded request. All inputs and the reply buffer are borrowed.
 * @return Public status corresponding to the response payload.
 */
typedef int (*redp2p_dispatch_fn)(void *context, const char *source,
    int protected_path, const redp2p_message *request, uint8_t *reply,
    size_t capacity, size_t *size);

/**
 * Bind a bounded listener and start its transport worker.
 * @return Public status; outputs are published only after successful bind.
 */
int redp2p_listener_open(redp2p_listener **out, uint16_t *port,
    const kc_redp2p_index_options_t *options, redp2p_dispatch_fn dispatch,
    void *context);

typedef int (*redp2p_watch_fn)(void *context, const char *ticket,
    char owner[KC_PACT_UID_SIZE + 1]);

int redp2p_listener_open_watch(redp2p_listener **out, uint16_t *port,
    const kc_redp2p_index_options_t *options, redp2p_dispatch_fn dispatch,
    redp2p_watch_fn watch, void *context);

/**
 * Notify one subscribed publisher from the listener worker.
 * @return void.
 */
void redp2p_listener_notify(redp2p_listener *listener, const char *owner);

/**
 * Copy the actual numeric host bound by the signaling transport.
 * @return Public status.
 */
int redp2p_listener_host(redp2p_listener *listener, char out[64]);

/**
 * Stop the listener from its owning thread and release connection state.
 * @return void.
 */
void redp2p_listener_close(redp2p_listener *listener);

#endif
