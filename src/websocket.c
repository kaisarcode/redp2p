/**
 * websocket.c - Private WebSocket signaling framing.
 * Summary: Encode and decode the RFC 6455 notification subset.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "websocket.h"
#include "entropy.h"
#include "libb64.h"
#include "mbedtls/sha1.h"
#include <string.h>

/**
 * Generate the challenge for one outbound HTTP upgrade.
 * @return Nonzero on success.
 */
int redp2p_ws_key(char key[REDP2P_WS_KEY]) {
    uint8_t nonce[16];
    if (redp2p_stun_random(nonce, sizeof(nonce))) return 0;
    char *wire = kc_b64_encode(nonce, sizeof(nonce));
    if (!wire) return 0;
    memcpy(key, wire, REDP2P_WS_KEY);
    kc_b64_free(wire);
    return 1;
}

/**
 * Derive the RFC 6455 handshake marker, not an authentication credential.
 * @return Nonzero on success.
 */
int redp2p_ws_accept(const char *key, char accept[REDP2P_WS_ACCEPT]) {
    static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    if (strlen(key) != REDP2P_WS_KEY - 1) return 0;
    size_t size;
    void *nonce = kc_b64_decode(key, &size);
    if (!nonce) return 0;
    kc_b64_free(nonce);
    if (size != 16) return 0;
    uint8_t value[REDP2P_WS_KEY - 1 + sizeof(guid) - 1], digest[20];
    memcpy(value, key, REDP2P_WS_KEY - 1);
    memcpy(value + REDP2P_WS_KEY - 1, guid, sizeof(guid) - 1);
    if (mbedtls_sha1(value, sizeof(value), digest)) return 0;
    char *wire = kc_b64_encode(digest, sizeof(digest));
    if (!wire) return 0;
    memcpy(accept, wire, REDP2P_WS_ACCEPT);
    kc_b64_free(wire);
    return 1;
}

/**
 * Compare a bounded header name or HTTP option token.
 * @return Nonzero for an ASCII case-insensitive match.
 */
static int equal(const char *a, size_t n, const char *b) {
    if (strlen(b) != n) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x >= 'A' && x <= 'Z') x += 'a' - 'A';
        if (y >= 'A' && y <= 'Z') y += 'a' - 'A';
        if (x != y) return 0;
    }
    return 1;
}

/**
 * Read one unambiguous HTTP field from a bounded terminated header.
 * @return One for present, zero for absent or negative for invalid.
 */
int redp2p_ws_header(const char *http, const char *name, char *out, size_t cap) {
    const char *line = strstr(http, "\r\n");
    int found = 0;
    if (!line || !cap) return -1;
    *out = 0;
    for (line += 2; ; line += 2) {
        const char *end = strstr(line, "\r\n");
        if (!end) return -1;
        if (end == line) return found;
        const char *colon = memchr(line, ':', (size_t)(end - line));
        if (!colon || colon == line) return -1;
        for (const char *p = line; p < colon; ++p)
            if ((unsigned char)*p <= 32 || (unsigned char)*p >= 127) return -1;
        if (equal(line, (size_t)(colon - line), name)) {
            const char *v = colon + 1, *tail = end;
            while (v < tail && (*v == ' ' || *v == '\t')) ++v;
            while (tail > v && (tail[-1] == ' ' || tail[-1] == '\t')) --tail;
            if (found || v == tail || (size_t)(tail - v) >= cap) return -1;
            for (const char *p = v; p < tail; ++p)
                if ((unsigned char)*p < 32 && *p != '\t') return -1;
            memcpy(out, v, (size_t)(tail - v));
            out[tail - v] = 0;
            found = 1;
        }
        line = end;
    }
}

/**
 * Match a token in a comma-separated HTTP options field.
 * @return Nonzero when present.
 */
int redp2p_ws_token(const char *value, const char *token) {
    while (*value) {
        const char *e = strchr(value, ','), *tail = e ? e : value + strlen(value);
        while (value < tail && (*value == ' ' || *value == '\t')) ++value;
        while (tail > value && (tail[-1] == ' ' || tail[-1] == '\t')) --tail;
        if (equal(value, (size_t)(tail - value), token)) return 1;
        if (!e) break;
        value = e + 1;
    }
    return 0;
}

/**
 * Encode one small frame without negotiated extensions.
 * @return Encoded length, or zero on failure.
 */
size_t redp2p_ws_frame(uint8_t out[REDP2P_WS_FRAME], unsigned opcode,
    int mask, const uint8_t *data, size_t size) {
    if (size > 125 || (mask && redp2p_stun_random(out + 2, 4))) return 0;
    out[0] = (uint8_t)(0x80u | opcode);
    out[1] = (uint8_t)(size | (mask ? 0x80u : 0));
    size_t start = mask ? 6 : 2;
    for (size_t i = 0; i < size; ++i)
        out[start + i] = data[i] ^ (mask ? out[2 + (i & 3u)] : 0);
    return start + size;
}

/**
 * Consume one bounded notification or control frame across TCP boundaries.
 * @return One when complete, zero when more bytes are needed, or negative.
 */
int redp2p_ws_read(redp2p_ws_input *in, const uint8_t **data, size_t *size,
    int mask, unsigned *opcode, const uint8_t **body, size_t *length) {
    if (in->size < 2) {
        size_t n = 2 - in->size;
        if (n > *size) n = *size;
        memcpy(in->data + in->size, *data, n);
        in->size += n;
        *data += n;
        *size -= n;
        if (in->size < 2) return 0;
    }
    unsigned op = in->data[0] & 15u;
    size_t len = in->data[1] & 127u;
    if ((in->data[0] & 0xf0u) != 0x80u || !!(in->data[1] & 0x80u) != mask ||
        len > 125 || (op != 2 && op != 8 && op != 9 && op != 10) ||
        (op == 8 && len == 1)) return -1;
    size_t start = mask ? 6 : 2, left = start + len - in->size;
    if (left > *size) left = *size;
    memcpy(in->data + in->size, *data, left);
    in->size += left;
    *data += left;
    *size -= left;
    if (in->size != start + len) return 0;
    if (mask) for (size_t i = 0; i < len; ++i)
        in->data[start + i] ^= in->data[2 + (i & 3u)];
    *opcode = op;
    *body = in->data + start;
    *length = len;
    in->size = 0;
    return 1;
}
