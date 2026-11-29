/**
 * pow.c - Request-bound HashWX admission proofs.
 * Summary: Constructs libpow v2 challenges from canonical request digests.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "pow.h"
#include "libpow.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t state[8];
    uint64_t length;
    unsigned char block[64];
    size_t used;
} kc_redp2p_digest_t;

static const uint32_t redp2p_digest_constants[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

/**
 * Rotates a 32-bit word to the right.
 * @param value Input value.
 * @param bits Rotation amount.
 * @return Rotated word.
 */
static uint32_t digest_rotate(uint32_t value, unsigned bits) {
    return (value >> bits) | (value << (32U - bits));
}

/**
 * Reads a big-endian 32-bit word.
 * @param value Source bytes.
 * @return Decoded word.
 */
static uint32_t digest_read32(const unsigned char *value) {
    return ((uint32_t)value[0] << 24) | ((uint32_t)value[1] << 16) |
        ((uint32_t)value[2] << 8) | value[3];
}

/**
 * Writes a big-endian 64-bit word.
 * @param value Destination bytes.
 * @param number Input word.
 * @return void.
 */
static void digest_write64(unsigned char *value, uint64_t number) {
    int i;
    for (i = 7; i >= 0; --i) {
        value[i] = (unsigned char)number;
        number >>= 8;
    }
}

/**
 * Processes one SHA-256 message block for transcript binding.
 * @param digest Digest context.
 * @param block Block of exactly 64 bytes.
 * @return void.
 */
static void digest_block(kc_redp2p_digest_t *digest,
    const unsigned char *block) {
    uint32_t words[64], state[8];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t s0, s1, ch, maj, temp1, temp2;
    size_t i;
    for (i = 0; i < 16; ++i) words[i] = digest_read32(block + i * 4U);
    for (i = 16; i < 64; ++i) {
        s0 = digest_rotate(words[i - 15], 7) ^
            digest_rotate(words[i - 15], 18) ^ (words[i - 15] >> 3);
        s1 = digest_rotate(words[i - 2], 17) ^
            digest_rotate(words[i - 2], 19) ^ (words[i - 2] >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }
    memcpy(state, digest->state, sizeof(state));
    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];
    for (i = 0; i < 64; ++i) {
        s1 = digest_rotate(e, 6) ^ digest_rotate(e, 11) ^
            digest_rotate(e, 25);
        ch = (e & f) ^ (~e & g);
        temp1 = h + s1 + ch + redp2p_digest_constants[i] + words[i];
        s0 = digest_rotate(a, 2) ^ digest_rotate(a, 13) ^
            digest_rotate(a, 22);
        maj = (a & b) ^ (a & c) ^ (b & c);
        temp2 = s0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    digest->state[0] += a; digest->state[1] += b;
    digest->state[2] += c; digest->state[3] += d;
    digest->state[4] += e; digest->state[5] += f;
    digest->state[6] += g; digest->state[7] += h;
}

/**
 * Initializes one request-binding digest.
 * @param digest Output context.
 * @return void.
 */
static void digest_open(kc_redp2p_digest_t *digest) {
    static const uint32_t initial[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    memset(digest, 0, sizeof(*digest));
    memcpy(digest->state, initial, sizeof(initial));
}

/**
 * Feeds bounded canonical request bytes to SHA-256.
 * @param digest Active context.
 * @param data Input bytes.
 * @param size Input byte count.
 * @return void.
 */
static void digest_update(kc_redp2p_digest_t *digest,
    const void *data, size_t size) {
    const unsigned char *input = (const unsigned char *)data;
    size_t count;
    digest->length += (uint64_t)size;
    while (size) {
        count = 64U - digest->used;
        if (count > size) count = size;
        memcpy(digest->block + digest->used, input, count);
        input += count;
        size -= count;
        digest->used += count;
        if (digest->used == 64U) {
            digest_block(digest, digest->block);
            digest->used = 0;
        }
    }
}

/**
 * Adds one length-prefixed field to an unambiguous transcript.
 * @param digest Active context.
 * @param data Field bytes.
 * @param size Field byte count.
 * @return void.
 */
static void digest_field(kc_redp2p_digest_t *digest,
    const void *data, size_t size) {
    unsigned char length[8];
    digest_write64(length, (uint64_t)size);
    digest_update(digest, length, sizeof(length));
    if (size) digest_update(digest, data, size);
}

/**
 * Finalizes one SHA-256 transcript hash.
 * @param digest Context.
 * @param output Destination for 32 bytes.
 * @return void.
 */
static void digest_finish(kc_redp2p_digest_t *digest,
    unsigned char output[32]) {
    unsigned char padding[64] = { 0x80 };
    unsigned char length[8];
    uint64_t bits = digest->length * 8U;
    size_t fill = digest->used < 56U ?
        56U - digest->used : 120U - digest->used;
    size_t i;
    digest_write64(length, bits);
    digest_update(digest, padding, fill);
    digest_update(digest, length, sizeof(length));
    for (i = 0; i < 8; ++i) {
        output[i * 4] = (unsigned char)(digest->state[i] >> 24);
        output[i * 4 + 1] = (unsigned char)(digest->state[i] >> 16);
        output[i * 4 + 2] = (unsigned char)(digest->state[i] >> 8);
        output[i * 4 + 3] = (unsigned char)digest->state[i];
    }
    memset(digest, 0, sizeof(*digest));
}

/**
 * Derives the exact puzzle seed from the complete operation transcript.
 * @param authority Canonical index authority.
 * @param operation Canonical operation.
 * @param payload Canonical payload.
 * @param payload_size Payload length.
 * @param ticket Ticket with nonce and time window.
 * @param digest_output Output seed of 32 bytes.
 * @return void.
 */
static void pow_transcript(const char *authority, const char *operation,
    const void *payload, size_t payload_size,
    const kc_redp2p_pow_ticket_t *ticket,
    unsigned char digest_output[32]) {
    static const char domain[] = "redp2p/index-pow/v1";
    unsigned char window[8];
    kc_redp2p_digest_t digest;
    digest_write64(window, ticket->window);
    digest_open(&digest);
    digest_field(&digest, domain, sizeof(domain) - 1U);
    digest_field(&digest, authority, strlen(authority));
    digest_field(&digest, operation, strlen(operation));
    digest_field(&digest, window, sizeof(window));
    digest_field(&digest, ticket->nonce, sizeof(ticket->nonce));
    digest_field(&digest, payload, payload_size);
    digest_finish(&digest, digest_output);
}

/**
 * Builds the documented libpow v2 HashWX challenge from a request seed.
 * @param ticket Output ticket holding the 48-byte challenge.
 * @param seed Request transcript hash.
 * @param effort Required expected attempts.
 * @return void.
 */
static void pow_challenge(kc_redp2p_pow_ticket_t *ticket,
    const unsigned char seed[32], uint64_t effort) {
    uint64_t target = UINT64_MAX / effort;
    unsigned char *challenge = ticket->challenge;
    memcpy(challenge, "KPW", 3);
    challenge[3] = 2;
    challenge[4] = 1;
    challenge[5] = (unsigned char)KC_POW_BACKEND_HASHWX;
    challenge[6] = 0;
    challenge[7] = 48;
    digest_write64(challenge + 8, target);
    memcpy(challenge + 16, seed, 32);
}

/**
 * Checks shared operation and payload bounds before HashWX work.
 * @param authority Canonical authority.
 * @param operation Operation name.
 * @param payload Payload bytes.
 * @param payload_size Payload size.
 * @return Nonzero when valid.
 */
static int pow_request_valid(const char *authority, const char *operation,
    const void *payload, size_t payload_size) {
    size_t i;
    if (!authority || !authority[0] || !operation || !operation[0] ||
        strlen(authority) > 1024U || strlen(operation) > 64U ||
        payload_size > KC_REDP2P_POW_MAX_PAYLOAD ||
        (payload_size && !payload)) return 0;
    for (i = 0; operation[i]; ++i) {
        unsigned char c = (unsigned char)operation[i];
        if (!((c >= 'a' && c <= 'z') || c == '.' || c == '-'))
            return 0;
    }
    return 1;
}

/**
 * Mints a proof for the exact operation without contacting the index.
 * @param authority Canonical index authority.
 * @param operation Operation name.
 * @param payload Canonical operation payload.
 * @param payload_size Payload size.
 * @param epoch_seconds Client Unix time.
 * @param effort Configured expected attempts.
 * @param out_ticket Output ticket.
 * @return KC_REDP2P_POW_OK or a negative error.
 */
int kc_redp2p_pow_issue(const char *authority, const char *operation,
    const void *payload, size_t payload_size, uint64_t epoch_seconds,
    uint64_t effort, kc_redp2p_pow_ticket_t *out_ticket) {
    void *random_challenge = NULL, *solution = NULL;
    size_t challenge_size = 0, solution_size = 0;
    unsigned char seed[32];
    int result = KC_REDP2P_POW_ERROR;
    if (!out_ticket || !pow_request_valid(authority, operation, payload,
        payload_size) || effort < 2) return result;
    memset(out_ticket, 0, sizeof(*out_ticket));
    if (!kc_pow_backend_available(KC_POW_BACKEND_HASHWX))
        return KC_REDP2P_POW_UNAVAILABLE;
    if (kc_pow_challenge_with_backend(KC_POW_BACKEND_HASHWX, effort,
        &random_challenge, &challenge_size) != KC_POW_OK) return result;
    if (challenge_size != 48U) goto finish;
    memcpy(out_ticket->nonce, (unsigned char *)random_challenge + 16, 16);
    out_ticket->window = epoch_seconds / KC_REDP2P_POW_WINDOW_SECONDS;
    pow_transcript(authority, operation, payload, payload_size,
        out_ticket, seed);
    pow_challenge(out_ticket, seed, effort);
    if (kc_pow_solve(out_ticket->challenge, 48, &solution,
        &solution_size) != KC_POW_OK || solution_size != 16U) goto finish;
    memcpy(out_ticket->solution, solution, solution_size);
    result = KC_REDP2P_POW_OK;
finish:
    if (result != KC_REDP2P_POW_OK) memset(out_ticket, 0, sizeof(*out_ticket));
    kc_pow_free(solution);
    kc_pow_free(random_challenge);
    memset(seed, 0, sizeof(seed));
    return result;
}

/**
 * Validates operation binding, cost, time, and one-time proof consumption.
 * @param authority Canonical index authority.
 * @param operation Actual requested operation.
 * @param payload Exact canonical payload.
 * @param payload_size Payload size.
 * @param epoch_seconds Server Unix time.
 * @param minimum_effort Index minimum cost.
 * @param ticket Presented ticket.
 * @param claim One-time replay admission function.
 * @param userdata Callback state.
 * @return KC_REDP2P_POW_OK or a negative error.
 */
int kc_redp2p_pow_verify(const char *authority, const char *operation,
    const void *payload, size_t payload_size, uint64_t epoch_seconds,
    uint64_t minimum_effort, const kc_redp2p_pow_ticket_t *ticket,
    kc_redp2p_pow_claim_fn claim, void *userdata) {
    kc_redp2p_pow_ticket_t expected;
    unsigned char seed[32], difference = 0;
    uint64_t current, target = 0;
    size_t i;
    if (!ticket || !claim || minimum_effort < 2 ||
        !pow_request_valid(authority, operation, payload, payload_size))
        return KC_REDP2P_POW_ERROR;
    if (!kc_pow_backend_available(KC_POW_BACKEND_HASHWX))
        return KC_REDP2P_POW_UNAVAILABLE;
    current = epoch_seconds / KC_REDP2P_POW_WINDOW_SECONDS;
    if (ticket->window > current + 1U ||
        (current > 0 && ticket->window < current - 1U))
        return KC_REDP2P_POW_ERROR;
    if (memcmp(ticket->challenge, "KPW", 3) ||
        ticket->challenge[3] != 2 || ticket->challenge[4] != 1 ||
        ticket->challenge[5] != KC_POW_BACKEND_HASHWX ||
        ticket->challenge[6] != 0 || ticket->challenge[7] != 48)
        return KC_REDP2P_POW_ERROR;
    for (i = 0; i < 8; ++i)
        target = (target << 8) | ticket->challenge[i + 8];
    if (!target || target > UINT64_MAX / minimum_effort)
        return KC_REDP2P_POW_ERROR;
    memset(&expected, 0, sizeof(expected));
    expected.window = ticket->window;
    memcpy(expected.nonce, ticket->nonce, sizeof(expected.nonce));
    pow_transcript(authority, operation, payload, payload_size,
        &expected, seed);
    for (i = 0; i < 32; ++i) difference |=
        (unsigned char)(seed[i] ^ ticket->challenge[i + 16]);
    memset(seed, 0, sizeof(seed));
    if (difference || kc_pow_verify(ticket->challenge,
        sizeof(ticket->challenge), ticket->solution,
        sizeof(ticket->solution)) != KC_POW_OK)
        return KC_REDP2P_POW_ERROR;
    return claim(ticket->challenge, sizeof(ticket->challenge),
        userdata) == 0 ? KC_REDP2P_POW_OK : KC_REDP2P_POW_ERROR;
}
