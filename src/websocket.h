/**
 * websocket.h - Private WebSocket signaling framing.
 * Summary: Encode bounded control frames and validate the HTTP upgrade.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_WEBSOCKET_H
#define REDP2P_WEBSOCKET_H

#include <stddef.h>
#include <stdint.h>

#define REDP2P_WS_KEY 25u
#define REDP2P_WS_ACCEPT 29u
#define REDP2P_WS_FRAME 131u
#define REDP2P_WS_TICKET 65u

typedef struct {
    uint8_t data[REDP2P_WS_FRAME];
    size_t size;
} redp2p_ws_input;

int redp2p_ws_key(char key[REDP2P_WS_KEY]);
int redp2p_ws_accept(const char *key, char accept[REDP2P_WS_ACCEPT]);
int redp2p_ws_header(const char *http, const char *name, char *out, size_t cap);
int redp2p_ws_token(const char *value, const char *token);
size_t redp2p_ws_frame(uint8_t out[REDP2P_WS_FRAME], unsigned opcode,
    int mask, const uint8_t *data, size_t size);
int redp2p_ws_read(redp2p_ws_input *in, const uint8_t **data, size_t *size,
    int mask, unsigned *opcode, const uint8_t **body, size_t *length);

#endif
