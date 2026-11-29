/**
 * libredp2p.c - Common library implementation.
 * Summary: Status reporting and portable primitive helpers.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "enrollment.h"
#include "clock.h"
#include "entropy.h"
#include "identity.h"
#include "threads.h"
#include "wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <sys/timeb.h>
#else
#include <time.h>
#include <unistd.h>
#endif

#ifndef KC_REDP2P_VERSION
#define KC_REDP2P_VERSION "0.1.0"
#endif

/**
 * Returns the library semantic version.
 * @return Static version string.
 */
const char *kc_redp2p_version(void)
{
    return KC_REDP2P_VERSION;
}

/**
 * Handles kc_redp2p_strerror.
 * @return Function result.
 */
const char *kc_redp2p_strerror(int status)
{
    switch (status) {
    case KC_REDP2P_OK: return "ok";
    case KC_REDP2P_NOT_FOUND: return "not found";
    case KC_REDP2P_EINVAL: return "invalid argument";
    case KC_REDP2P_ENOMEM: return "out of memory";
    case KC_REDP2P_EIO: return "input/output failure";
    case KC_REDP2P_EFORMAT: return "invalid format";
    case KC_REDP2P_ESTATE: return "invalid state";
    case KC_REDP2P_ETIMEOUT: return "timeout";
    case KC_REDP2P_EPEER: return "peer rejected";
    case KC_REDP2P_EAUTH: return "proof of work rejected";
    case KC_REDP2P_EFULL: return "index is full";
    default: return "unknown status";
    }
}

/**
 * Handles kc_redp2p_mutex_init.
 * @return Function result.
 */
int kc_redp2p_mutex_init(kc_redp2p_mutex_t *mutex)
{
#if defined(_WIN32)
    if (!mutex) return KC_REDP2P_EINVAL;
    InitializeCriticalSection(mutex);
    return KC_REDP2P_OK;
#else
    if (!mutex) return KC_REDP2P_EINVAL;
    return pthread_mutex_init(mutex, NULL) == 0 ?
        KC_REDP2P_OK : KC_REDP2P_EIO;
#endif
}

/**
 * Handles kc_redp2p_mutex_destroy.
 * @return None.
 */
void kc_redp2p_mutex_destroy(kc_redp2p_mutex_t *mutex)
{
    if (!mutex) return;
#if defined(_WIN32)
    DeleteCriticalSection(mutex);
#else
    pthread_mutex_destroy(mutex);
#endif
}

/**
 * Handles kc_redp2p_mutex_lock.
 * @return None.
 */
void kc_redp2p_mutex_lock(kc_redp2p_mutex_t *mutex)
{
    if (!mutex) return;
#if defined(_WIN32)
    EnterCriticalSection(mutex);
#else
    pthread_mutex_lock(mutex);
#endif
}

/**
 * Handles kc_redp2p_mutex_unlock.
 * @return None.
 */
void kc_redp2p_mutex_unlock(kc_redp2p_mutex_t *mutex)
{
    if (!mutex) return;
#if defined(_WIN32)
    LeaveCriticalSection(mutex);
#else
    pthread_mutex_unlock(mutex);
#endif
}

/**
 * Handles kc_redp2p_thread_start.
 * @return Function result.
 */
int kc_redp2p_thread_start(kc_redp2p_thread_t *thread,
    kc_redp2p_thread_fn fn, void *userdata)
{
    if (!thread || !fn) return KC_REDP2P_EINVAL;
#if defined(_WIN32)
    *thread = CreateThread(NULL, 0, fn, userdata, 0, NULL);
    return *thread ? KC_REDP2P_OK : KC_REDP2P_EIO;
#else
    return pthread_create(thread, NULL, fn, userdata) == 0 ?
        KC_REDP2P_OK : KC_REDP2P_EIO;
#endif
}

/**
 * Handles kc_redp2p_thread_join.
 * @return None.
 */
void kc_redp2p_thread_join(kc_redp2p_thread_t thread)
{
#if defined(_WIN32)
    if (!thread) return;
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
#else
    pthread_join(thread, NULL);
#endif
}

/**
 * Handles kc_redp2p_sleep_ms.
 * @return None.
 */
void kc_redp2p_sleep_ms(uint64_t milliseconds)
{
#if defined(_WIN32)
    Sleep((DWORD)(milliseconds > 0xFFFFFFFFULL ?
        0xFFFFFFFFUL : (unsigned long)milliseconds));
#else
    struct timespec request;
    request.tv_sec = (time_t)(milliseconds / 1000U);
    request.tv_nsec = (long)((milliseconds % 1000U) * 1000000UL);
    nanosleep(&request, NULL);
#endif
}

/**
 * Handles kc_redp2p_now_ms.
 * @return Function result.
 */
uint64_t kc_redp2p_now_ms(void)
{
#if defined(_WIN32)
    struct _timeb value;
    _ftime(&value);
    return (uint64_t)value.time * 1000U + (uint64_t)value.millitm;
#else
    struct timespec value;
    clock_gettime(CLOCK_REALTIME, &value);
    return (uint64_t)value.tv_sec * 1000U +
        (uint64_t)(value.tv_nsec / 1000000L);
#endif
}

/**
 * Handles kc_redp2p_random.
 * @return Function result.
 */
int kc_redp2p_random(void *data, size_t size)
{
    static uint64_t state = 0;
    unsigned char *cursor = data;
    size_t index;
    FILE *source;

    if (!data) return KC_REDP2P_EINVAL;
#if !defined(_WIN32)
    source = fopen("/dev/urandom", "rb");
    if (source) {
        if (fread(cursor, 1, size, source) == size) {
            fclose(source);
            return KC_REDP2P_OK;
        }
        fclose(source);
    }
#endif
    if (state == 0) {
        state = kc_redp2p_now_ms() ^ (uint64_t)(uintptr_t)data;
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
    }
    for (index = 0; index < size; index++) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        cursor[index] = (unsigned char)(state >> 24);
    }
    return KC_REDP2P_OK;
}

/**
 * Handles kc_redp2p_put16.
 * @return None.
 */
void kc_redp2p_put16(unsigned char *out, uint16_t value)
{
    out[0] = (unsigned char)(value & 0xFFU);
    out[1] = (unsigned char)((value >> 8) & 0xFFU);
}

/**
 * Handles kc_redp2p_put32.
 * @return None.
 */
void kc_redp2p_put32(unsigned char *out, uint32_t value)
{
    out[0] = (unsigned char)(value & 0xFFU);
    out[1] = (unsigned char)((value >> 8) & 0xFFU);
    out[2] = (unsigned char)((value >> 16) & 0xFFU);
    out[3] = (unsigned char)((value >> 24) & 0xFFU);
}

/**
 * Handles kc_redp2p_put64.
 * @return None.
 */
void kc_redp2p_put64(unsigned char *out, uint64_t value)
{
    unsigned int index;
    for (index = 0; index < 8; index++)
        out[index] = (unsigned char)((value >> (index * 8)) & 0xFFU);
}

/**
 * Handles kc_redp2p_get16.
 * @return Function result.
 */
uint16_t kc_redp2p_get16(const unsigned char *in)
{
    return (uint16_t)((uint16_t)in[0] | ((uint16_t)in[1] << 8));
}

/**
 * Handles kc_redp2p_get32.
 * @return Function result.
 */
uint32_t kc_redp2p_get32(const unsigned char *in)
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
        ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

/**
 * Handles kc_redp2p_get64.
 * @return Function result.
 */
uint64_t kc_redp2p_get64(const unsigned char *in)
{
    uint64_t value = 0;
    unsigned int index;
    for (index = 0; index < 8; index++)
        value |= ((uint64_t)in[index]) << (index * 8);
    return value;
}

/**
 * Handles kc_redp2p_hex_encode.
 * @return Function result.
 */
int kc_redp2p_hex_encode(const unsigned char *in, size_t size,
    char *out, size_t out_size)
{
    static const char digits[] = "0123456789abcdef";
    size_t index;

    if (!in || !out || size > (out_size - 1U) / 2U) return KC_REDP2P_EINVAL;
    for (index = 0; index < size; index++) {
        out[index * 2U] = digits[(in[index] >> 4) & 0x0FU];
        out[index * 2U + 1U] = digits[in[index] & 0x0FU];
    }
    out[size * 2U] = '\0';
    return KC_REDP2P_OK;
}

/**
 * Handles kc_redp2p_hex_decode.
 * @return Function result.
 */
int kc_redp2p_hex_decode(const char *in, size_t size,
    unsigned char *out, size_t out_size)
{
    size_t index;

    if (!in || !out || (size % 2U) != 0U || size / 2U > out_size)
        return KC_REDP2P_EINVAL;
    for (index = 0; index < size / 2U; index++) {
        char high = in[index * 2U];
        char low = in[index * 2U + 1U];
        int a = -1;
        int b = -1;
        if (high >= '0' && high <= '9') a = high - '0';
        else if (high >= 'a' && high <= 'f') a = high - 'a' + 10;
        else if (high >= 'A' && high <= 'F') a = high - 'A' + 10;
        if (low >= '0' && low <= '9') b = low - '0';
        else if (low >= 'a' && low <= 'f') b = low - 'a' + 10;
        else if (low >= 'A' && low <= 'F') b = low - 'A' + 10;
        if (a < 0 || b < 0) return KC_REDP2P_EFORMAT;
        out[index] = (unsigned char)((a << 4) | b);
    }
    return KC_REDP2P_OK;
}

/**
 * Generates one canonical version 4 UID.
 * @param out Destination UID string buffer.
 * @param out_size Capacity of out including the terminator.
 * @return KC_REDP2P_OK or a negative status.
 */
int kc_redp2p_uid_generate(char *out, size_t out_size)
{
    unsigned char bytes[16];
    int written;

    if (!out || out_size < KC_REDP2P_UID_SIZE + 1U)
        return KC_REDP2P_EINVAL;
    if (kc_redp2p_random(bytes, sizeof(bytes)) != KC_REDP2P_OK)
        return KC_REDP2P_EIO;
    bytes[6U] = (unsigned char)((bytes[6U] & 0x0FU) | 0x40U);
    bytes[8U] = (unsigned char)((bytes[8U] & 0x3FU) | 0x80U);
    written = snprintf(out, out_size,
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
        "%02x%02x%02x%02x%02x%02x",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
        bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        bytes[12], bytes[13], bytes[14], bytes[15]);
    return written > 0 && (size_t)written < out_size ?
        KC_REDP2P_OK : KC_REDP2P_EINVAL;
}

/**
 * Converts one canonical UID into its 16-byte rendezvous key.
 * @param uid Canonical UID string.
 * @param out Destination key buffer.
 * @param out_size Capacity of out.
 * @return KC_REDP2P_OK or a negative status.
 */
int kc_redp2p_uid_key(const char *uid, unsigned char *out, size_t out_size)
{
    char hex[KC_REDP2P_RELATION_SIZE * 2U + 1U];
    size_t count = 0U;
    size_t index;

    if (!uid || !out || out_size < KC_REDP2P_RELATION_SIZE)
        return KC_REDP2P_EINVAL;
    if (strlen(uid) != KC_REDP2P_UID_SIZE) return KC_REDP2P_EFORMAT;
    for (index = 0U; uid[index]; index++) {
        if (uid[index] == '-') continue;
        if (count >= KC_REDP2P_RELATION_SIZE * 2U)
            return KC_REDP2P_EFORMAT;
        hex[count++] = uid[index];
    }
    if (count != KC_REDP2P_RELATION_SIZE * 2U) return KC_REDP2P_EFORMAT;
    hex[count] = '\0';
    return kc_redp2p_hex_decode(hex, count, out, out_size);
}

/**
 * Handles kc_redp2p_endpoint_parse.
 * @return Function result.
 */
int kc_redp2p_endpoint_parse(const char *text,
    char *host, size_t host_size, unsigned short *port)
{
    const char *begin = text;
    const char *colon = NULL;
    const char *cursor;
    size_t length;
    unsigned long value;

    if (!text || !host || !port || host_size == 0U) return KC_REDP2P_EINVAL;
    cursor = text + strlen(text);
    while (cursor > begin && cursor[-1] != ':') cursor--;
    if (cursor == begin) return KC_REDP2P_EFORMAT;
    colon = cursor - 1;
    if (*begin == '[' && colon > begin && colon[-1] == ']') {
        begin++;
        colon--;
    }
    length = (size_t)(colon - begin);
    if (length == 0U || length >= host_size) return KC_REDP2P_EFORMAT;
    memcpy(host, begin, length);
    host[length] = '\0';
    value = strtoul(cursor, NULL, 10);
    if (value == 0UL || value > 65535UL) return KC_REDP2P_EFORMAT;
    *port = (unsigned short)value;
    return KC_REDP2P_OK;
}

/**
 * Handles kc_redp2p_endpoint_format.
 * @return None.
 */
void kc_redp2p_endpoint_format(const char *host, unsigned short port,
    char *out, size_t out_size)
{
    if (!out || out_size == 0U) return;
    if (strchr(host, ':') != NULL)
        snprintf(out, out_size, "[%s]:%u", host, (unsigned)port);
    else
        snprintf(out, out_size, "%s:%u", host, (unsigned)port);
}
