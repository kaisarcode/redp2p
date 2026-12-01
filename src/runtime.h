/**
 * runtime.h - Internal scripting adaptation operations.
 * Summary: Safe deferred client closure and effective consumer mode.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_RUNTIME_H
#define REDP2P_RUNTIME_H

#include "libredp2p.h"

/**
 * Request client closure without waiting for the disconnect callback.
 * @return void.
 */
void redp2p_client_request_close(kc_redp2p_client_t *client);

/**
 * Return the established consumer's transport mode.
 * @return Protocol or zero when the channel has ended.
 */
int redp2p_consumer_protocol(kc_redp2p_consumer_t *consumer);

#endif
