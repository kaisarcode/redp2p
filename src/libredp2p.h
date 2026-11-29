/**
 * libredp2p.h - Authenticated peer channel library.
 * Summary: Public API for signaling indexes and authenticated channels.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_H
#define KC_REDP2P_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KC_REDP2P_OK 0
#define KC_REDP2P_NOT_FOUND 1
#define KC_REDP2P_EINVAL -1
#define KC_REDP2P_ENOMEM -2
#define KC_REDP2P_EIO -3
#define KC_REDP2P_EFORMAT -4
#define KC_REDP2P_ESTATE -5
#define KC_REDP2P_ETIMEOUT -6
#define KC_REDP2P_EPEER -7
#define KC_REDP2P_EAUTH -8
#define KC_REDP2P_EFULL -9

#define KC_REDP2P_HOST_SIZE 96
#define KC_REDP2P_ENDPOINT_SIZE 128
#define KC_REDP2P_CODE_SIZE 8192
#define KC_REDP2P_MESSAGE_SIZE (64 * 1024)
#define KC_REDP2P_UID_SIZE 36
#define KC_REDP2P_RELATION_SIZE 16
#define KC_REDP2P_NONCE_SIZE 32

typedef struct kc_redp2p_index kc_redp2p_index_t;
typedef struct kc_redp2p_client kc_redp2p_client_t;
typedef struct kc_redp2p_channel kc_redp2p_channel_t;
typedef struct kc_redp2p_bridge kc_redp2p_bridge_t;

/** Local endpoint transport used by a bridge. */
#define KC_REDP2P_TCP 1
#define KC_REDP2P_UDP 2

/** Bridge direction relative to the local machine. */
#define KC_REDP2P_BRIDGE_LISTEN 1
#define KC_REDP2P_BRIDGE_SERVICE 2

/**
 * Numeric host and port of one visible endpoint.
 */
typedef struct {
    char host[KC_REDP2P_HOST_SIZE];
    unsigned short port;
} kc_redp2p_endpoint_t;

/**
 * Return the library semantic version.
 * @return Semantic version string.
 */
const char *kc_redp2p_version(void);

/**
 * Describe one public status code.
 * @param status Status to describe.
 * @return Static status description.
 */
const char *kc_redp2p_strerror(int status);

/**
 * Options for one signaling index instance.
 */
typedef struct {
    const char *host;
    unsigned short port;
    uint64_t ttl_ms;
    const char *authority;
    size_t seats;
    uint64_t pow;
    const void *certificate;
    size_t certificate_size;
    const void *private_key;
    size_t private_key_size;
} kc_redp2p_index_options_t;

/**
 * Open one signaling index over HTTPS. Registrations expire after the
 * configured TTL. Every application operation requires a request-bound HashWX
 * proof. The optional seats value bounds live registrations; zero selects 64.
 * The optional pow value sets the minimum proof effort; zero selects 256.
 * Certificate and private key are copied; PEM or DER inputs are accepted.
 * @param out Receives the index handle.
 * @param options Bind address, TLS material, authority, seats, effort and TTL.
 * @return KC_REDP2P_OK or a negative status.
 */
int kc_redp2p_index_open(kc_redp2p_index_t **out,
    const kc_redp2p_index_options_t *options);

/**
 * Return the effective bound endpoint of an index.
 * @param index Index handle.
 * @return Borrowed endpoint, or NULL when unavailable.
 */
const kc_redp2p_endpoint_t *kc_redp2p_index_endpoint(
    const kc_redp2p_index_t *index);

/**
 * Close one index and release its resources.
 * @param index Index handle, or NULL.
 * @return None.
 */
void kc_redp2p_index_close(kc_redp2p_index_t *index);

/**
 * Options for one synchronous index client.
 */
typedef struct {
    const char *host;
    unsigned short port;
    uint64_t timeout_ms;
    const char *authority;
    uint64_t pow;
    const void *ca;
    size_t ca_size;
} kc_redp2p_client_options_t;

/**
 * Open one HTTPS index client.
 * Every request carries a HashWX proof bound to its exact method, target and
 * body. The authority names the public index identity in that proof. Zero pow
 * selects the default effort of 256; it must match the index policy. The CA is
 * copied and used to verify the index certificate; NULL selects native trust.
 * @param out Receives the client handle.
 * @param options Index address, CA, authority, proof effort and timeout.
 * @return KC_REDP2P_OK or a negative status.
 */
int kc_redp2p_client_open(kc_redp2p_client_t **out,
    const kc_redp2p_client_options_t *options);

/**
 * Publish one endpoint and receive the UID assigned by the index.
 * @param client Index client.
 * @param endpoint Opaque endpoint string.
 * @param out Receives the assigned canonical UID string.
 * @param size Capacity of out including the terminator.
 * @return KC_REDP2P_OK or a negative status.
 */
int kc_redp2p_client_publish(kc_redp2p_client_t *client,
    const char *endpoint, char *out, size_t size);

/**
 * Resolve the current endpoint for one identifier.
 * @param client Index client.
 * @param id Rendezvous identifier.
 * @param out Receives the borrowed endpoint string.
 * @param size Capacity of out including the terminator.
 * @return KC_REDP2P_OK, KC_REDP2P_NOT_FOUND, or a negative status.
 */
int kc_redp2p_client_lookup(kc_redp2p_client_t *client,
    const char *id, char *out, size_t size);

/**
 * Leave one opaque signaling blob for an identifier.
 * @param client Index client.
 * @param id Target rendezvous identifier.
 * @param data Blob bytes.
 * @param size Blob byte count.
 * @return KC_REDP2P_OK or a negative status.
 */
int kc_redp2p_client_signal(kc_redp2p_client_t *client,
    const char *id, const void *data, size_t size);

/**
 * Receives one borrowed signaling blob delivered by the index.
 * @param data Borrowed blob bytes.
 * @param size Blob byte count.
 * @param userdata Callback context.
 * @return KC_REDP2P_OK to continue, or a negative status to stop.
 */
typedef int (*kc_redp2p_signal_fn)(
    const void *data, size_t size, void *userdata);

/**
 * Drain the signaling mailbox of one identifier.
 * @param client Index client.
 * @param id Mailbox identifier.
 * @param fn Callback invoked once per pending blob.
 * @param userdata Callback context.
 * @return KC_REDP2P_OK or a negative status.
 */
int kc_redp2p_client_signals(kc_redp2p_client_t *client,
    const char *id, kc_redp2p_signal_fn fn, void *userdata);

/**
 * Close one index client.
 * @param client Client handle, or NULL.
 * @return None.
 */
void kc_redp2p_client_close(kc_redp2p_client_t *client);

/**
 * Receive the UID assigned by the index after a successful publication.
 * @param uid Assigned canonical UID string.
 * @param userdata Callback context.
 * @return None.
 */
typedef void (*kc_redp2p_uid_fn)(const char *uid, void *userdata);

/**
 * Options for one authenticated peer channel.
 * A NULL uid publishes a new rendezvous; a uid connects to that publisher.
 */
typedef struct {
    const char *index;
    const char *uid;
    const char *stun_host;
    unsigned short stun_port;
    const char *local_host;
    unsigned short local_port;
    const char *authority;
    uint64_t pow;
    const void *ca;
    size_t ca_size;
    uint64_t timeout_ms;
    kc_redp2p_uid_fn uid_fn;
    void *uid_userdata;
} kc_redp2p_channel_options_t;

/**
 * Receive one protected application message.
 * The bytes are borrowed for the callback duration.
 * @param message Plaintext message bytes.
 * @param size Message byte count.
 * @param userdata Callback context.
 * @return None.
 */
typedef void (*kc_redp2p_receive_fn)(
    const void *message, size_t size, void *userdata);

/**
 * Establish one authenticated channel through an HTTPS index.
 * Publishing peers receive a UID from the index; connecting peers supply that
 * UID. Both sides exchange Pact credentials through index mailboxes, punch the
 * UDP path and complete a sealed mutual handshake before returning.
 *
 * This authenticates the Pact enrollment and protects channel records. It does
 * not decide application admission. An application with public data may accept
 * any completed channel. An application that must bind the peer to an
 * out-of-band identity performs its own authorization over this channel before
 * enabling its data path.
 * @param out Receives the channel handle.
 * @param options Index, role, transport and timeout settings.
 * @param receive Callback for protected application messages.
 * @param userdata Callback context.
 * @return KC_REDP2P_OK or a negative status.
 */
int kc_redp2p_channel_open(kc_redp2p_channel_t **out,
    const kc_redp2p_channel_options_t *options,
    kc_redp2p_receive_fn receive, void *userdata);

/**
 * Wait until the mutual handshake completes.
 * @param channel Channel handle.
 * @param timeout_ms Maximum wait in milliseconds.
 * @return KC_REDP2P_OK, KC_REDP2P_ETIMEOUT, or a negative status.
 */
int kc_redp2p_channel_wait(kc_redp2p_channel_t *channel,
    uint64_t timeout_ms);

/**
 * Send one protected application message.
 * @param channel Channel handle.
 * @param message Plaintext bytes.
 * @param size Message byte count.
 * @return KC_REDP2P_OK or a negative status.
 */
int kc_redp2p_channel_send(kc_redp2p_channel_t *channel,
    const void *message, size_t size);

/**
 * Report whether the channel completed its mutual handshake.
 * @param channel Channel handle.
 * @return Nonzero when ready, zero otherwise.
 */
int kc_redp2p_channel_ready(const kc_redp2p_channel_t *channel);

/**
 * Return the remote UID proven for this channel.
 * @param channel Channel handle.
 * @return Borrowed UID string, or NULL when unavailable.
 */
const char *kc_redp2p_channel_peer(const kc_redp2p_channel_t *channel);

/**
 * Return the public rendezvous UID used by this channel.
 * @param channel Channel handle.
 * @return Borrowed UID string, or NULL when unavailable.
 */
const char *kc_redp2p_channel_uid(const kc_redp2p_channel_t *channel);

/**
 * Replace the protected-message receive callback of an open channel.
 * @param channel Channel handle.
 * @param receive New callback, or NULL to stop delivery.
 * @param userdata Callback context.
 * @return None.
 */
void kc_redp2p_channel_set_receive(kc_redp2p_channel_t *channel,
    kc_redp2p_receive_fn receive, void *userdata);

/**
 * Close one channel and release its resources.
 * @param channel Channel handle, or NULL.
 * @return None.
 */
void kc_redp2p_channel_close(kc_redp2p_channel_t *channel);

/**
 * Options for one local bridge over an authenticated channel.
 */
typedef struct {
    kc_redp2p_channel_t *channel;
    int protocol;
    int role;
    const char *local_host;
    unsigned short local_port;
    const char *service_host;
    unsigned short service_port;
    uint64_t timeout_ms;
} kc_redp2p_bridge_options_t;

/**
 * Open a local TCP or UDP endpoint bridged to a protected channel.
 *
 * KC_REDP2P_BRIDGE_LISTEN exposes a local endpoint to applications.
 * KC_REDP2P_BRIDGE_SERVICE connects to a local service and exposes it to the
 * remote peer. The P2P transport remains UDP in both roles.
 *
 * @param out Receives the bridge handle.
 * @param options Channel, endpoint and role settings.
 * @return KC_REDP2P_OK or a negative status.
 */
int kc_redp2p_bridge_open(kc_redp2p_bridge_t **out,
    const kc_redp2p_bridge_options_t *options);

/**
 * Return the effective local endpoint of a bridge.
 * @param bridge Bridge handle.
 * @return Borrowed endpoint, or NULL when unavailable.
 */
const kc_redp2p_endpoint_t *kc_redp2p_bridge_endpoint(
    const kc_redp2p_bridge_t *bridge);

/**
 * Report whether the bridge has an active local peer.
 * @param bridge Bridge handle.
 * @return Nonzero when connected, zero otherwise.
 */
int kc_redp2p_bridge_connected(const kc_redp2p_bridge_t *bridge);

/**
 * Close one bridge and release its resources.
 * @param bridge Bridge handle, or NULL.
 * @return None.
 */
void kc_redp2p_bridge_close(kc_redp2p_bridge_t *bridge);

#ifdef __cplusplus
}
#endif

#endif
