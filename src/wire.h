/**
 * wire.h - Protocol value encodings.
 * Summary: Integer, hexadecimal and endpoint text representations.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_WIRE_H
#define KC_REDP2P_WIRE_H

#include "libredp2p.h"

void kc_redp2p_put16(unsigned char *out, uint16_t value);
void kc_redp2p_put32(unsigned char *out, uint32_t value);
void kc_redp2p_put64(unsigned char *out, uint64_t value);
uint16_t kc_redp2p_get16(const unsigned char *in);
uint32_t kc_redp2p_get32(const unsigned char *in);
uint64_t kc_redp2p_get64(const unsigned char *in);
int kc_redp2p_hex_encode(const unsigned char *in, size_t size,
    char *out, size_t out_size);
int kc_redp2p_hex_decode(const char *in, size_t size,
    unsigned char *out, size_t out_size);
int kc_redp2p_endpoint_parse(const char *text,
    char *host, size_t host_size, unsigned short *port);
void kc_redp2p_endpoint_format(const char *host, unsigned short port,
    char *out, size_t out_size);

#endif
