/**
 * internal.h - Shared portable helpers for redp2p.
 * Summary: Byte encoding, endpoint parsing, synchronization and keys.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_INTERNAL_H
#define KC_REDP2P_INTERNAL_H

#include "libredp2p.h"

#if defined(_WIN32)
#include <windows.h>
typedef CRITICAL_SECTION kc_redp2p_mutex_t;
typedef HANDLE kc_redp2p_thread_t;
typedef DWORD (WINAPI *kc_redp2p_thread_fn)(void *);
#else
#include <pthread.h>
typedef pthread_mutex_t kc_redp2p_mutex_t;
typedef pthread_t kc_redp2p_thread_t;
typedef void *(*kc_redp2p_thread_fn)(void *);
#endif

int kc_redp2p_mutex_init(kc_redp2p_mutex_t *mutex);
void kc_redp2p_mutex_destroy(kc_redp2p_mutex_t *mutex);
void kc_redp2p_mutex_lock(kc_redp2p_mutex_t *mutex);
void kc_redp2p_mutex_unlock(kc_redp2p_mutex_t *mutex);
int kc_redp2p_thread_start(kc_redp2p_thread_t *thread,
    kc_redp2p_thread_fn fn, void *userdata);
void kc_redp2p_thread_join(kc_redp2p_thread_t thread);
void kc_redp2p_sleep_ms(uint64_t milliseconds);
uint64_t kc_redp2p_now_ms(void);
int kc_redp2p_random(void *data, size_t size);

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
int kc_redp2p_uid_generate(char *out, size_t out_size);
int kc_redp2p_uid_key(const char *uid, unsigned char *out, size_t out_size);
int kc_redp2p_bootstrap_encode(const char *uid, const char *confirmation,
    char **out, size_t *out_size);
int kc_redp2p_bootstrap_decode(const void *data, size_t size,
    char *uid, size_t uid_size, char **out_confirmation);
void kc_redp2p_bootstrap_free(void *value);
int kc_redp2p_endpoint_parse(const char *text,
    char *host, size_t host_size, unsigned short *port);
void kc_redp2p_endpoint_format(const char *host, unsigned short port,
    char *out, size_t out_size);

#endif
