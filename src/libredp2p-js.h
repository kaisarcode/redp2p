/**
 * libredp2p-js.h - Native adaptation for the JavaScript interface.
 * Summary: Translate owned roles and borrowed clients into opaque sessions.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_JS_H
#define KC_REDP2P_JS_H

#include "libredp2p.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct kc_redp2p_js kc_redp2p_js_t;

#define KC_REDP2P_JS_INDEX 1
#define KC_REDP2P_JS_PUBLISHER 2
#define KC_REDP2P_JS_CONSUMER 3
#define KC_REDP2P_JS_BRIDGE 4

#define KC_REDP2P_JS_CONNECT 1
#define KC_REDP2P_JS_RECEIVE 2
#define KC_REDP2P_JS_DRAIN 3
#define KC_REDP2P_JS_EOF 4
#define KC_REDP2P_JS_DISCONNECT 5
#define KC_REDP2P_JS_ERROR 6

/**
 * Host-only configuration. Supply the options matching the selected role.
 * Native callbacks are installed by the adapter; leave caller callbacks NULL.
 * The host serializes operations and owns the session until close.
 */
typedef struct {
    int role;
    const kc_redp2p_index_options_t *index;
    const kc_redp2p_publisher_options_t *publisher;
    const kc_redp2p_consumer_options_t *consumer;
    const kc_redp2p_bridge_options_t *bridge;
} kc_redp2p_js_options_t;

/**
 * Owned event snapshot. Client zero denotes the direct consumer or role.
 * status holds a disconnect reason or runtime error when appropriate.
 * Release data with kc_redp2p_free after copying it to the scripting host.
 */
typedef struct {
    int type;
    uint32_t client;
    int status;
    void *data;
    size_t size;
} kc_redp2p_js_event_t;

/**
 * Open a native role with buffered scripting events.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_js_open(kc_redp2p_js_t **out,
    const kc_redp2p_js_options_t *options);

/**
 * Read the effective index or bridge port.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_js_port(kc_redp2p_js_t *session, uint16_t *port);

/**
 * Read a publishing session's immutable borrowed canonical address.
 * Copy the address into the host result before releasing the session.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_js_address(kc_redp2p_js_t *session,
    const char **address);

/**
 * Read the direct channel's effective transport mode.
 * @return KC_REDP2P_TCP, KC_REDP2P_UDP, or zero when not applicable.
 */
KC_REDP2P_API int kc_redp2p_js_protocol(kc_redp2p_js_t *session);

/**
 * Copy the index publication snapshot for the host.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_js_list(kc_redp2p_js_t *session,
    kc_redp2p_index_entry_t **entries, size_t *count);

/**
 * Take one ordered event without blocking; transfer ownership of its data.
 * @return OK, NOT_FOUND when empty, or a terminal queue error.
 */
KC_REDP2P_API int kc_redp2p_js_next(kc_redp2p_js_t *session,
    kc_redp2p_js_event_t *event);

/**
 * Send bytes to a direct consumer or a publisher client token.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_js_send(kc_redp2p_js_t *session,
    uint32_t client, const void *data, size_t size);

/**
 * Finish the write direction of one TCP channel.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_js_shutdown_write(kc_redp2p_js_t *session,
    uint32_t client);

/**
 * Request independent publisher client closure; observe the final event.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_js_client_close(kc_redp2p_js_t *session,
    uint32_t client);

/**
 * Stop the native role and retain queued final events for the host.
 * @return void.
 */
KC_REDP2P_API void kc_redp2p_js_stop(kc_redp2p_js_t *session);

/**
 * Stop the role and free all remaining event and adapter state.
 * @return void.
 */
KC_REDP2P_API void kc_redp2p_js_close(kc_redp2p_js_t *session);

#ifdef __cplusplus
}
#endif

#endif
