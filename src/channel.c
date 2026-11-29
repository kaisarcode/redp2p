/**
 * channel.c - Authenticated peer channel.
 * Summary: UDP mapping, Pact enrollment and protected stream messages.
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

#include <libpact.h>
#include <libstun.h>
#include <librstrm.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RP_RECORD_MAX (KC_REDP2P_MESSAGE_SIZE + 4096U)
#define RP_HANDSHAKE_WAIT_MS 30000U

struct kc_redp2p_channel {
    kc_pact_t *pact;
    kc_stun_client_t *stun;
    kc_rstrm_t *stream;
    kc_redp2p_client_t *directory;
    unsigned char relation[KC_REDP2P_RELATION_SIZE];
    char uid[KC_REDP2P_UID_SIZE + 1U];
    char local_uid[KC_REDP2P_UID_SIZE + 1U];
    char peer_uid[KC_REDP2P_UID_SIZE + 1U];
    char peer_index_uid[KC_REDP2P_UID_SIZE + 1U];
    kc_redp2p_endpoint_t peer;
    kc_redp2p_receive_fn receive;
    void *userdata;
    kc_redp2p_mutex_t mutex;
    kc_redp2p_thread_t thread;
    unsigned char nonce[KC_REDP2P_NONCE_SIZE];
    unsigned char peer_nonce[KC_REDP2P_NONCE_SIZE];
    unsigned char buffer[RP_RECORD_MAX];
    size_t buffered;
    uint64_t timeout_ms;
    int running;
    int ready;
    int failed;
};

typedef struct {
    char uid[KC_REDP2P_UID_SIZE + 1U];
    char *confirmation;
} channel_confirmation_t;

/**
 * Handles channel_send_sealed.
 * @return Function result.
 */
static int channel_send_sealed(kc_redp2p_channel_t *channel,
    unsigned char kind, const void *payload, size_t size)
{
    unsigned char *plain = NULL;
    unsigned char *framed = NULL;
    void *sealed = NULL;
    size_t plain_size;
    size_t sealed_size = 0U;
    size_t framed_size;
    int rc = KC_REDP2P_EIO;

    if (!channel || (size && !payload)) return KC_REDP2P_EINVAL;
    if (size > KC_REDP2P_MESSAGE_SIZE - 1U) return KC_REDP2P_EINVAL;
    plain_size = 1U + size;
    plain = malloc(plain_size);
    if (!plain) return KC_REDP2P_ENOMEM;
    plain[0] = kind;
    if (size) memcpy(plain + 1U, payload, size);

    kc_redp2p_mutex_lock(&channel->mutex);
    if (kc_pact_seal(channel->pact, channel->peer_uid,
        plain, plain_size, &sealed, &sealed_size) == KC_PACT_OK) {
        framed_size = KC_PACT_UID_SIZE + sealed_size;
        if (framed_size <= RP_RECORD_MAX) {
            framed = malloc(framed_size);
            if (framed) {
                memcpy(framed, channel->peer_uid, KC_PACT_UID_SIZE);
                memcpy(framed + KC_PACT_UID_SIZE, sealed, sealed_size);
                rc = kc_rstrm_send(channel->stream, framed, framed_size) ==
                    KC_RSTRM_OK ? KC_REDP2P_OK : KC_REDP2P_EIO;
            }
        }
    }
    kc_redp2p_mutex_unlock(&channel->mutex);

    kc_pact_free(sealed);
    free(framed);
    free(plain);
    return rc;
}

/**
 * Handles channel_emit.
 * @return Function result.
 */
static int channel_emit(const void *data, size_t size, void *userdata)
{
    kc_redp2p_channel_t *channel = userdata;
    kc_stun_endpoint_t peer;
    int rc;

    if (!channel) return 1;
    peer.host = channel->peer.host;
    peer.port = channel->peer.port;
    kc_redp2p_mutex_lock(&channel->mutex);
    rc = kc_stun_client_send(channel->stun, &peer, data, size);
    kc_redp2p_mutex_unlock(&channel->mutex);
    return rc == KC_STUN_OK ? 0 : 1;
}

/**
 * Handles channel_process.
 * @return Function result.
 */
static int channel_process(kc_redp2p_channel_t *channel,
    const void *plain, size_t size)
{
    const unsigned char *data = plain;
    unsigned char reply[KC_REDP2P_NONCE_SIZE + KC_REDP2P_RELATION_SIZE];

    if (!channel || !data || size == 0U) return KC_REDP2P_EINVAL;
    if (data[0] == 'N') {
        if (size != 1U + KC_REDP2P_NONCE_SIZE) return KC_REDP2P_EFORMAT;
        memcpy(channel->peer_nonce, data + 1U, KC_REDP2P_NONCE_SIZE);
        memcpy(reply, channel->nonce, KC_REDP2P_NONCE_SIZE);
        memcpy(reply + KC_REDP2P_NONCE_SIZE, channel->relation,
            KC_REDP2P_RELATION_SIZE);
        return channel_send_sealed(channel, 'P', reply, sizeof(reply));
    }
    if (data[0] == 'P') {
        if (size != 1U + KC_REDP2P_NONCE_SIZE + KC_REDP2P_RELATION_SIZE)
            return KC_REDP2P_EFORMAT;
        if (memcmp(data + 1U, channel->peer_nonce, KC_REDP2P_NONCE_SIZE) != 0 ||
            memcmp(data + 1U + KC_REDP2P_NONCE_SIZE, channel->relation,
                KC_REDP2P_RELATION_SIZE) != 0)
            return KC_REDP2P_EPEER;
        kc_redp2p_mutex_lock(&channel->mutex);
        channel->ready = 1;
        kc_redp2p_mutex_unlock(&channel->mutex);
        return KC_REDP2P_OK;
    }
    if (data[0] == 'D') {
        int ready;
        kc_redp2p_mutex_lock(&channel->mutex);
        ready = channel->ready;
        kc_redp2p_mutex_unlock(&channel->mutex);
        if (!ready) return KC_REDP2P_ESTATE;
        if (channel->receive)
            channel->receive(data + 1U, size - 1U, channel->userdata);
        return KC_REDP2P_OK;
    }
    return KC_REDP2P_EFORMAT;
}

/**
 * Handles channel_stream_receive.
 * @return None.
 */
static void channel_stream_receive(const void *data,
    size_t size, void *userdata)
{
    kc_redp2p_channel_t *channel = userdata;
    void *messages[16];
    size_t sizes[16];
    size_t count = 0U;
    size_t index;

    if (!channel || !data) return;
    kc_redp2p_mutex_lock(&channel->mutex);
    if (size > sizeof(channel->buffer) - channel->buffered) {
        channel->failed = 1;
        kc_redp2p_mutex_unlock(&channel->mutex);
        return;
    }
    if (size) {
        memcpy(channel->buffer + channel->buffered, data, size);
        channel->buffered += size;
    }
    while (channel->buffered >= KC_PACT_UID_SIZE) {
        char uid[KC_PACT_UID_SIZE + 1U];
        size_t sealed_size = 0U;
        size_t record_size;
        int rc;

        memcpy(uid, channel->buffer, KC_PACT_UID_SIZE);
        uid[KC_PACT_UID_SIZE] = '\0';
        if (memcmp(uid, channel->local_uid, KC_PACT_UID_SIZE) != 0) {
            channel->failed = 1;
            break;
        }
        rc = kc_pact_size(channel->pact, uid,
            channel->buffer + KC_PACT_UID_SIZE,
            channel->buffered - KC_PACT_UID_SIZE, &sealed_size);
        if (rc == KC_PACT_INCOMPLETE) break;
        if (rc != KC_PACT_OK) {
            channel->failed = 1;
            break;
        }
        record_size = KC_PACT_UID_SIZE + sealed_size;
        if (record_size > RP_RECORD_MAX ||
            count == sizeof(messages) / sizeof(messages[0])) {
            channel->failed = 1;
            break;
        }
        if (channel->buffered < record_size) break;
        rc = kc_pact_unseal(channel->pact, uid,
            channel->buffer + KC_PACT_UID_SIZE,
            sealed_size, &messages[count], &sizes[count]);
        if (rc != KC_PACT_OK) {
            channel->failed = 1;
            break;
        }
        count++;
        if (channel->buffered > record_size) {
            memmove(channel->buffer,
                channel->buffer + record_size,
                channel->buffered - record_size);
        }
        channel->buffered -= record_size;
    }
    kc_redp2p_mutex_unlock(&channel->mutex);

    for (index = 0U; index < count; index++) {
        if (channel_process(channel, messages[index], sizes[index]) !=
            KC_REDP2P_OK) channel->failed = 1;
        kc_pact_free(messages[index]);
    }
}

/**
 * Handles channel_stream_error.
 * @return None.
 */
static void channel_stream_error(int status, void *userdata)
{
    kc_redp2p_channel_t *channel = userdata;

    (void)status;
    if (channel) channel->failed = 1;
}

/**
 * Handles channel_string_collect.
 * @return Function result.
 */
static int channel_string_collect(const void *data, size_t size,
    void *userdata)
{
    char **holder = userdata;
    char *copy;

    if (!holder || *holder || !data || !size) return KC_REDP2P_OK;
    copy = malloc(size + 1U);
    if (!copy) return KC_REDP2P_OK;
    memcpy(copy, data, size);
    copy[size] = '\0';
    *holder = copy;
    return KC_REDP2P_OK;
}

/**
 * Handles channel_confirm_collect.
 * @return Function result.
 */
static int channel_confirm_collect(const void *data, size_t size,
    void *userdata)
{
    channel_confirmation_t *state = userdata;
    char uid[KC_REDP2P_UID_SIZE + 1U];
    char *inner = NULL;
    char *record;

    if (!state || state->confirmation || !data || !size) return KC_REDP2P_OK;
    record = malloc(size + 1U);
    if (!record) return KC_REDP2P_OK;
    memcpy(record, data, size);
    record[size] = '\0';
    if (kc_redp2p_enrollment_decode(record, size, uid, sizeof(uid),
        &inner) != KC_REDP2P_OK) {
        free(record);
        return KC_REDP2P_OK;
    }
    kc_redp2p_enrollment_free(inner);
    state->confirmation = record;
    memcpy(state->uid, uid, sizeof(state->uid));
    return KC_REDP2P_OK;
}

/**
 * Waits for one opaque text blob in an index mailbox.
 * @param client Index client.
 * @param id Mailbox identifier.
 * @param timeout_ms Maximum wait in milliseconds.
 * @param out Receives the allocated blob text.
 * @return KC_REDP2P_OK or a negative status.
 */
static int channel_wait_string(kc_redp2p_client_t *client, const char *id,
    uint64_t timeout_ms, char **out)
{
    uint64_t deadline = kc_redp2p_now_ms() + timeout_ms;
    int rc;

    for (;;) {
        rc = kc_redp2p_client_signals(client, id,
            channel_string_collect, out);
        if (rc < 0) return rc;
        if (*out) return KC_REDP2P_OK;
        if (kc_redp2p_now_ms() >= deadline) return KC_REDP2P_ETIMEOUT;
        kc_redp2p_sleep_ms(100U);
    }
}

/**
 * Waits for the confirmation addressed to one joining UID.
 * @param client Index client.
 * @param id Publisher mailbox identifier.
 * @param expected_uid UID of the expected joining peer.
 * @param timeout_ms Maximum wait in milliseconds.
 * @param confirmation Receives the allocated confirmation text.
 * @return KC_REDP2P_OK or a negative status.
 */
static int channel_wait_confirmation(kc_redp2p_client_t *client,
    const char *id, const char *expected_uid, uint64_t timeout_ms,
    char **confirmation)
{
    uint64_t deadline = kc_redp2p_now_ms() + timeout_ms;
    channel_confirmation_t state;

    memset(&state, 0, sizeof(state));
    for (;;) {
        int rc = kc_redp2p_client_signals(client, id,
            channel_confirm_collect, &state);
        if (rc < 0) {
            kc_redp2p_enrollment_free(state.confirmation);
            return rc;
        }
        if (state.confirmation &&
            strcmp(state.uid, expected_uid) == 0) {
            *confirmation = state.confirmation;
            return KC_REDP2P_OK;
        }
        kc_redp2p_enrollment_free(state.confirmation);
        state.confirmation = NULL;
        if (kc_redp2p_now_ms() >= deadline) return KC_REDP2P_ETIMEOUT;
        kc_redp2p_sleep_ms(100U);
    }
}

/**
 * Publishes the local endpoint and completes the implicit invitation.
 * @param channel Owning channel.
 * @param endpoint Local UDP endpoint.
 * @param uid_fn Callback for the index-assigned UID.
 * @param uid_userdata Callback context.
 * @return KC_REDP2P_OK or a negative status.
 */
static int channel_enrollment_publish(kc_redp2p_channel_t *channel,
    const char *endpoint, kc_redp2p_uid_fn uid_fn, void *uid_userdata)
{
    char decoded_uid[KC_REDP2P_UID_SIZE + 1U];
    char own_uid[KC_PACT_UID_SIZE + 1U];
    char *join_uid = NULL;
    char *invited_uid = NULL;
    char *invitation = NULL;
    char *envelope = NULL;
    char *confirmation = NULL;
    char *inner = NULL;
    char *pact_confirmation = NULL;
    char *confirmed_uid = NULL;
    size_t envelope_size = 0U;
    int rc;

    rc = kc_redp2p_client_publish(channel->directory, endpoint,
        channel->uid, sizeof(channel->uid));
    if (rc != KC_REDP2P_OK) goto done;
    rc = kc_redp2p_uid_key(channel->uid, channel->relation,
        sizeof(channel->relation));
    if (rc != KC_REDP2P_OK) goto done;
    if (uid_fn) uid_fn(channel->uid, uid_userdata);
    rc = channel_wait_string(channel->directory, channel->uid,
        channel->timeout_ms, &join_uid);
    if (rc != KC_REDP2P_OK) goto done;
    if (strlen(join_uid) != KC_REDP2P_UID_SIZE) {
        rc = KC_REDP2P_EFORMAT;
        goto done;
    }
    snprintf(channel->peer_index_uid, sizeof(channel->peer_index_uid),
        "%s", join_uid);
    rc = kc_pact_invite(channel->pact, &invited_uid, &invitation);
    if (rc != KC_PACT_OK || !invited_uid || !invitation) {
        rc = KC_REDP2P_ESTATE;
        goto done;
    }
    rc = kc_redp2p_enrollment_encode(invited_uid, invitation,
        &envelope, &envelope_size);
    if (rc != KC_REDP2P_OK) goto done;
    rc = kc_redp2p_client_signal(channel->directory, join_uid,
        envelope, envelope_size);
    if (rc != KC_REDP2P_OK) goto done;
    rc = channel_wait_confirmation(channel->directory, channel->uid,
        join_uid, channel->timeout_ms, &confirmation);
    if (rc != KC_REDP2P_OK) goto done;
    if (kc_redp2p_enrollment_decode(confirmation, strlen(confirmation),
        decoded_uid, sizeof(decoded_uid), &inner) != KC_REDP2P_OK ||
        strcmp(decoded_uid, join_uid) != 0) {
        rc = KC_REDP2P_ESTATE;
        goto done;
    }
    if (kc_redp2p_enrollment_decode(inner, strlen(inner), own_uid,
        sizeof(own_uid), &pact_confirmation) != KC_REDP2P_OK) {
        rc = KC_REDP2P_ESTATE;
        goto done;
    }
    rc = kc_pact_confirm(channel->pact, pact_confirmation, &confirmed_uid);
    if (rc != KC_PACT_OK || !confirmed_uid || !invited_uid ||
        strcmp(confirmed_uid, invited_uid) != 0) {
        rc = KC_REDP2P_ESTATE;
        goto done;
    }
    snprintf(channel->local_uid, sizeof(channel->local_uid), "%s", own_uid);
    snprintf(channel->peer_uid, sizeof(channel->peer_uid), "%s", invited_uid);
    rc = KC_REDP2P_OK;

done:
    kc_pact_free(confirmed_uid);
    kc_redp2p_enrollment_free(pact_confirmation);
    kc_redp2p_enrollment_free(inner);
    kc_redp2p_enrollment_free(confirmation);
    kc_redp2p_enrollment_free(envelope);
    free(join_uid);
    kc_pact_free(invitation);
    kc_pact_free(invited_uid);
    return rc;
}

/**
 * Resolves a publisher and completes the implicit join.
 * @param channel Owning channel.
 * @param endpoint Local UDP endpoint.
 * @param uid Publisher UID.
 * @param peer_endpoint Receives the publisher endpoint.
 * @return KC_REDP2P_OK or a negative status.
 */
static int channel_enrollment_connect(kc_redp2p_channel_t *channel,
    const char *endpoint, const char *uid, char *peer_endpoint,
    size_t peer_endpoint_size)
{
    char own_uid[KC_REDP2P_UID_SIZE + 1U];
    char local_uid[KC_PACT_UID_SIZE + 1U];
    char *envelope_text = NULL;
    char *invitation = NULL;
    char *joined_uid = NULL;
    char *confirmation = NULL;
    char *inner = NULL;
    char *record = NULL;
    size_t inner_size = 0U;
    size_t record_size = 0U;
    uint64_t deadline = kc_redp2p_now_ms() + channel->timeout_ms;
    int rc;

    rc = kc_redp2p_client_publish(channel->directory, endpoint,
        own_uid, sizeof(own_uid));
    if (rc != KC_REDP2P_OK) return rc;
    for (;;) {
        rc = kc_redp2p_client_lookup(channel->directory, uid,
            peer_endpoint, peer_endpoint_size);
        if (rc == KC_REDP2P_OK) break;
        if (rc < 0 || kc_redp2p_now_ms() >= deadline)
            return rc < 0 ? rc : KC_REDP2P_ETIMEOUT;
        kc_redp2p_sleep_ms(100U);
    }
    rc = kc_redp2p_client_signal(channel->directory, uid,
        own_uid, strlen(own_uid));
    if (rc != KC_REDP2P_OK) goto done;
    rc = channel_wait_string(channel->directory, own_uid,
        channel->timeout_ms, &envelope_text);
    if (rc != KC_REDP2P_OK) goto done;
    if (kc_redp2p_enrollment_decode(envelope_text, strlen(envelope_text),
        local_uid, sizeof(local_uid), &invitation) != KC_REDP2P_OK) {
        rc = KC_REDP2P_EFORMAT;
        goto done;
    }
    rc = kc_pact_join(channel->pact, invitation, &joined_uid,
        &confirmation);
    if (rc != KC_PACT_OK || !joined_uid || !confirmation) {
        rc = KC_REDP2P_ESTATE;
        goto done;
    }
    rc = kc_redp2p_enrollment_encode(joined_uid, confirmation,
        &inner, &inner_size);
    if (rc != KC_REDP2P_OK) goto done;
    rc = kc_redp2p_enrollment_encode(own_uid, inner,
        &record, &record_size);
    if (rc != KC_REDP2P_OK) goto done;
    rc = kc_redp2p_client_signal(channel->directory, uid,
        record, record_size);
    if (rc != KC_REDP2P_OK) goto done;
    rc = kc_redp2p_uid_key(uid, channel->relation,
        sizeof(channel->relation));
    if (rc != KC_REDP2P_OK) goto done;
    snprintf(channel->uid, sizeof(channel->uid), "%s", uid);
    snprintf(channel->local_uid, sizeof(channel->local_uid), "%s", local_uid);
    snprintf(channel->peer_uid, sizeof(channel->peer_uid), "%s", joined_uid);
    snprintf(channel->peer_index_uid, sizeof(channel->peer_index_uid),
        "%s", uid);
    rc = KC_REDP2P_OK;

done:
    kc_redp2p_enrollment_free(record);
    kc_redp2p_enrollment_free(inner);
    kc_pact_free(confirmation);
    kc_pact_free(joined_uid);
    kc_redp2p_enrollment_free(invitation);
    free(envelope_text);
    return rc;
}

/**
 * Sends one STUN indication to the mapped peer to open the UDP path.
 * @param channel Owning channel.
 * @return None.
 */
static void channel_punch(kc_redp2p_channel_t *channel)
{
    unsigned char transaction[12];
    unsigned char packet[256];
    kc_stun_attribute_t attribute;
    kc_stun_message_t message;
    kc_stun_endpoint_t peer;
    size_t size = sizeof(packet);

    if (!channel || kc_redp2p_random(transaction,
        sizeof(transaction)) != KC_REDP2P_OK) return;
    attribute.type = KC_STUN_USE_CANDIDATE;
    attribute.data = NULL;
    attribute.size = 0U;
    memset(&message, 0, sizeof(message));
    message.type = KC_STUN_INDICATION;
    memcpy(message.transaction_id, transaction, sizeof(transaction));
    message.attributes = &attribute;
    message.attribute_count = 1U;
    if (kc_stun_encode(&message, NULL, packet, &size) != KC_STUN_OK) return;
    peer.host = channel->peer.host;
    peer.port = channel->peer.port;
    kc_stun_client_send(channel->stun, &peer, packet, size);
}

#if defined(_WIN32)

/**
 * Handles channel_reader.
 * @return Function result.
 */
static DWORD WINAPI channel_reader(void *userdata)
#else
static void *channel_reader(void *userdata)
#endif
{
    kc_redp2p_channel_t *channel = userdata;
    uint64_t deadline;
    int ready;

    if (!channel) return 0;
    deadline = kc_redp2p_now_ms() + channel->timeout_ms;
    while (channel->running && !channel->failed) {
        kc_stun_datagram_t datagram;
        int rc;

        memset(&datagram, 0, sizeof(datagram));
        rc = kc_stun_client_read(channel->stun, &datagram, 20U);
        if (rc == KC_STUN_OK && datagram.data_size && datagram.host) {
            if (strcmp(datagram.host, channel->peer.host) == 0 &&
                datagram.port == channel->peer.port &&
                !kc_stun_is_message(datagram.data, datagram.data_size)) {
                kc_rstrm_input(channel->stream,
                    datagram.data, datagram.data_size);
            }
        }
        kc_stun_datagram_free(&datagram);
        kc_redp2p_mutex_lock(&channel->mutex);
        ready = channel->ready;
        kc_redp2p_mutex_unlock(&channel->mutex);
        if (!ready && kc_redp2p_now_ms() >= deadline) break;
    }
    return 0;
}

/**
 * Handles kc_redp2p_channel_open.
 * @return Function result.
 */
int kc_redp2p_channel_open(kc_redp2p_channel_t **out,
    const kc_redp2p_channel_options_t *options,
    kc_redp2p_receive_fn receive, void *userdata)
{
    kc_redp2p_channel_t *channel;
    kc_stun_client_options_t stun_options;
    kc_redp2p_client_options_t client_options;
    char local[KC_REDP2P_ENDPOINT_SIZE];
    char remote[KC_REDP2P_ENDPOINT_SIZE];
    char index_host[KC_REDP2P_HOST_SIZE];
    const kc_stun_endpoint_t *mapped;
    uint64_t deadline;
    int rc;

    if (!out || !options || !options->index ||
        !options->stun_host || !options->stun_port) return KC_REDP2P_EINVAL;
    if (options->uid && strlen(options->uid) != KC_REDP2P_UID_SIZE)
        return KC_REDP2P_EFORMAT;
    *out = NULL;
    channel = calloc(1, sizeof(*channel));
    if (!channel) return KC_REDP2P_ENOMEM;
    channel->receive = receive;
    channel->userdata = userdata;
    channel->timeout_ms = options->timeout_ms ? options->timeout_ms :
        RP_HANDSHAKE_WAIT_MS;
    if (kc_redp2p_mutex_init(&channel->mutex) != KC_REDP2P_OK) {
        free(channel);
        return KC_REDP2P_EIO;
    }

    if (kc_pact_init(&channel->pact) != KC_PACT_OK) {
        rc = KC_REDP2P_ESTATE;
        goto fail;
    }
    memset(&stun_options, 0, sizeof(stun_options));
    stun_options.peer.host = options->stun_host;
    stun_options.peer.port = options->stun_port;
    stun_options.host = options->local_host;
    stun_options.port = options->local_port;
    stun_options.timeout_ms = 1000U;
    rc = kc_stun_client(&channel->stun, &stun_options);
    if (rc != KC_STUN_OK) {
        rc = KC_REDP2P_EIO;
        goto fail;
    }
    deadline = kc_redp2p_now_ms() + channel->timeout_ms;
    for (;;) {
        rc = kc_stun_client_poll(channel->stun, 50U);
        if (rc == KC_STUN_OK) break;
        if (rc < 0 || kc_redp2p_now_ms() >= deadline) {
            rc = KC_REDP2P_ETIMEOUT;
            goto fail;
        }
    }
    mapped = kc_stun_client_mapped(channel->stun);
    if (!mapped || !mapped->host) {
        rc = KC_REDP2P_EIO;
        goto fail;
    }
    kc_redp2p_endpoint_format(mapped->host, mapped->port,
        local, sizeof(local));

    memset(&client_options, 0, sizeof(client_options));
    if (kc_redp2p_endpoint_parse(options->index, index_host,
        sizeof(index_host), &client_options.port) != KC_REDP2P_OK) {
        rc = KC_REDP2P_EFORMAT;
        goto fail;
    }
    client_options.host = index_host;
    client_options.authority = options->authority;
    client_options.pow = options->pow;
    client_options.ca = options->ca;
    client_options.ca_size = options->ca_size;
    client_options.timeout_ms = 5000U;
    rc = kc_redp2p_client_open(&channel->directory, &client_options);
    if (rc != KC_REDP2P_OK) goto fail;

    if (options->uid) {
        rc = channel_enrollment_connect(channel, local, options->uid,
            remote, sizeof(remote));
    } else {
        rc = channel_enrollment_publish(channel, local,
            options->uid_fn, options->uid_userdata);
        if (rc == KC_REDP2P_OK) {
            deadline = kc_redp2p_now_ms() + channel->timeout_ms;
            for (;;) {
                rc = kc_redp2p_client_lookup(channel->directory,
                    channel->peer_index_uid, remote, sizeof(remote));
                if (rc == KC_REDP2P_OK) break;
                if (rc < 0 || kc_redp2p_now_ms() >= deadline) {
                    rc = rc < 0 ? rc : KC_REDP2P_ETIMEOUT;
                    break;
                }
                kc_redp2p_sleep_ms(100U);
            }
        }
    }
    if (rc != KC_REDP2P_OK) goto fail;
    rc = kc_redp2p_endpoint_parse(remote, channel->peer.host,
        sizeof(channel->peer.host), &channel->peer.port);
    if (rc != KC_REDP2P_OK) goto fail;
    channel_punch(channel);

    rc = kc_rstrm_open(&channel->stream, NULL,
        channel_stream_receive, channel_emit, NULL, NULL,
        channel_stream_error, channel);
    if (rc != KC_RSTRM_OK) {
        rc = KC_REDP2P_EIO;
        goto fail;
    }
    if (kc_redp2p_random(channel->nonce, sizeof(channel->nonce)) !=
        KC_REDP2P_OK) {
        rc = KC_REDP2P_EIO;
        goto fail;
    }
    rc = channel_send_sealed(channel, 'N', channel->nonce,
        sizeof(channel->nonce));
    if (rc != KC_REDP2P_OK) goto fail;

    channel->running = 1;
    if (kc_redp2p_thread_start(&channel->thread,
        channel_reader, channel) != KC_REDP2P_OK) {
        channel->running = 0;
        rc = KC_REDP2P_EIO;
        goto fail;
    }
    *out = channel;
    return KC_REDP2P_OK;

fail:
    channel->running = 0;
    kc_redp2p_client_close(channel->directory);
    kc_rstrm_close(channel->stream);
    kc_stun_client_close(channel->stun);
    kc_pact_close(channel->pact);
    kc_redp2p_mutex_destroy(&channel->mutex);
    free(channel);
    return rc;
}

/**
 * Handles kc_redp2p_channel_wait.
 * @return Function result.
 */
int kc_redp2p_channel_wait(kc_redp2p_channel_t *channel,
    uint64_t timeout_ms)
{
    uint64_t deadline;

    if (!channel) return KC_REDP2P_EINVAL;
    deadline = kc_redp2p_now_ms() + timeout_ms;
    for (;;) {
        int ready;
        int failed;
        kc_redp2p_mutex_lock(&channel->mutex);
        ready = channel->ready;
        failed = channel->failed;
        kc_redp2p_mutex_unlock(&channel->mutex);
        if (ready) return KC_REDP2P_OK;
        if (failed) return KC_REDP2P_EPEER;
        if (kc_redp2p_now_ms() >= deadline) return KC_REDP2P_ETIMEOUT;
        kc_redp2p_sleep_ms(5U);
    }
}

/**
 * Handles kc_redp2p_channel_send.
 * @return Function result.
 */
int kc_redp2p_channel_send(kc_redp2p_channel_t *channel,
    const void *message, size_t size)
{
    if (!channel || (!message && size)) return KC_REDP2P_EINVAL;
    if (!kc_redp2p_channel_ready(channel)) return KC_REDP2P_ESTATE;
    return channel_send_sealed(channel, 'D', message, size);
}

/**
 * Handles kc_redp2p_channel_ready.
 * @return Function result.
 */
int kc_redp2p_channel_ready(const kc_redp2p_channel_t *channel)
{
    kc_redp2p_channel_t *owned = (kc_redp2p_channel_t *)channel;
    int ready;

    if (!channel) return 0;
    kc_redp2p_mutex_lock(&owned->mutex);
    ready = owned->ready;
    kc_redp2p_mutex_unlock(&owned->mutex);
    return ready;
}

/**
 * Handles kc_redp2p_channel_peer.
 * @return Function result.
 */
const char *kc_redp2p_channel_peer(const kc_redp2p_channel_t *channel)
{
    return channel && channel->peer_uid[0] ?
        channel->peer_uid : NULL;
}

/**
 * Handles kc_redp2p_channel_uid.
 * @return Function result.
 */
const char *kc_redp2p_channel_uid(const kc_redp2p_channel_t *channel)
{
    return channel && channel->uid[0] ? channel->uid : NULL;
}

/**
 * Handles kc_redp2p_channel_set_receive.
 * @return None.
 */
void kc_redp2p_channel_set_receive(kc_redp2p_channel_t *channel,
    kc_redp2p_receive_fn receive, void *userdata)
{
    if (!channel) return;
    kc_redp2p_mutex_lock(&channel->mutex);
    channel->receive = receive;
    channel->userdata = userdata;
    kc_redp2p_mutex_unlock(&channel->mutex);
}

/**
 * Handles kc_redp2p_channel_close.
 * @return None.
 */
void kc_redp2p_channel_close(kc_redp2p_channel_t *channel)
{
    if (!channel) return;
    channel->running = 0;
    kc_redp2p_thread_join(channel->thread);
    kc_rstrm_close(channel->stream);
    kc_stun_client_close(channel->stun);
    kc_redp2p_client_close(channel->directory);
    kc_pact_close(channel->pact);
    kc_redp2p_mutex_destroy(&channel->mutex);
    free(channel);
}
