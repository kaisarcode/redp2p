/**
 * libredp2p.h - REDP2P public API.
 * Summary: Publish and consume direct encrypted peer channels.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_H
#define KC_REDP2P_H

#include <stddef.h>
#include <stdint.h>

#if defined(KC_REDP2P_SHARED) && defined(_WIN32)
#define KC_REDP2P_API __declspec(dllexport)
#elif defined(KC_REDP2P_SHARED) && defined(__GNUC__)
#define KC_REDP2P_API __attribute__((visibility("default")))
#else
#define KC_REDP2P_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct kc_redp2p_index kc_redp2p_index_t;
typedef struct kc_redp2p_publisher kc_redp2p_publisher_t;
typedef struct kc_redp2p_consumer kc_redp2p_consumer_t;
typedef struct kc_redp2p_client kc_redp2p_client_t;
typedef struct kc_redp2p_bridge kc_redp2p_bridge_t;

#define KC_REDP2P_OK 0
#define KC_REDP2P_NOT_FOUND 1
#define KC_REDP2P_EINVAL -1
#define KC_REDP2P_ENOMEM -2
#define KC_REDP2P_EAUTH -3
#define KC_REDP2P_EFULL -4
#define KC_REDP2P_ETIMEOUT -5
#define KC_REDP2P_ENET -6
#define KC_REDP2P_EPROTO -7
#define KC_REDP2P_EBUSY -8
#define KC_REDP2P_ECLOSED -9
#define KC_REDP2P_EEXIST -10
#define KC_REDP2P_ECANCELED -11
#define KC_REDP2P_EVERIFY -12
#define KC_REDP2P_ETOOBIG -13
#define KC_REDP2P_ESTORE -14

#define KC_REDP2P_TCP 1
#define KC_REDP2P_UDP 2
#define KC_REDP2P_ID_MAX 63
#define KC_REDP2P_ENDPOINT_MAX 63
#define KC_REDP2P_ADDRESS_MAX 327
#define KC_REDP2P_SECRET_MAX 1024

#define KC_REDP2P_REASON_REMOTE_CLOSE 1
#define KC_REDP2P_REASON_LOCAL_CLOSE 2
#define KC_REDP2P_REASON_ABORT 3
#define KC_REDP2P_REASON_TIMEOUT 4
#define KC_REDP2P_REASON_TRANSPORT_FAILURE 5

/**
 * Contract overview.
 *
 * Opening an index, publisher or consumer is synchronous. A successful open
 * returns an owned handle that the caller releases with the matching close
 * function. Handles passed to callbacks are borrowed and must not be released
 * unless the callback explicitly closes them.
 *
 * Configuration strings and byte buffers are copied during open. Callback data
 * is borrowed and valid only for the callback duration. An index listing is
 * owned by the caller and released with kc_redp2p_free.
 *
 * A successful TCP send means the bytes were accepted by a bounded queue, not
 * that the remote peer received them. A temporarily full queue returns
 * KC_REDP2P_EBUSY; wait for the drain callback and retry. A payload that cannot
 * fit an empty configured queue returns KC_REDP2P_ETOOBIG; retrying the same
 * size will never succeed. UDP emits one datagram per send and each receive
 * callback carries exactly one datagram; an oversized datagram returns
 * KC_REDP2P_ETOOBIG.
 *
 * Callbacks run on library threads. Callbacks for one consumer or one
 * publisher client do not overlap; callbacks for different clients may run
 * concurrently. The application must serialize calls on one handle and
 * synchronize close with those calls; concurrent calls or a concurrent close
 * are not supported. An owned handle remains valid until its matching close,
 * including after terminal transport events, timeouts and fatal errors.
 * Those events deliver a final callback while the handle is still valid but
 * do not release it. Close is the only operation that invalidates an owned
 * handle; after it returns, the handle must not be used. A close from a
 * callback leaves the borrowed handle valid only until that callback returns.
 * No callback may observe a released handle.
 *
 * The publisher connect callback is the application admission point. Receive
 * callbacks for that client begin only after connect returns; closing the
 * client from connect rejects it before application data is exposed. Client
 * handles are borrowed from the publisher, close independently and are all
 * closed by publisher_close. The final disconnect callback delivers the client
 * while it is still valid.
 *
 * TLS configuration is optional. An index TLS configuration with a certificate
 * and private key enables a native HTTPS listener. Without it the listener is
 * HTTP, including when the public URL is HTTPS behind a trusted terminator.
 * Publishers and consumers always connect to the index using verified HTTPS.
 * HTTPS verification uses the index hostname and system trust store.
 * Direct peer traffic is protected by Pact, independently of HTTPS.
 * Each role opens its own default persistent Pact store. Failure to
 * initialize that local store returns KC_REDP2P_ESTORE.
 *
 * UDP mapping uses only the index's private STUN service. Publishers and
 * consumers obtain scoped credentials through authenticated index control.
 * No application-supplied STUN credentials or endpoints are needed.
 */

/**
 * Receives an asynchronous runtime failure.
 * @param status Public status describing the failure.
 * @param userdata Consumer data supplied when opening the handle.
 * @return void.
 */
typedef void (*kc_redp2p_error_fn)(int status, void *userdata);

/**
 * Receives notification that one publisher client channel is established.
 * The client is borrowed and valid until it is closed or its disconnect
 * callback returns. This callback is the application admission point for that
 * channel.
 * @param client Established publisher client.
 * @param userdata Consumer data supplied when opening the publisher.
 * @return void.
 */
typedef void (*kc_redp2p_connect_fn)(
    kc_redp2p_client_t *client,
    void *userdata
);

/**
 * Receives application bytes from one publisher client.
 * TCP bytes may be split or coalesced while remaining ordered. UDP delivers
 * one datagram per call. Data is borrowed for the callback duration.
 * @param client Sending publisher client.
 * @param data Borrowed received bytes.
 * @param size Byte count.
 * @param userdata Consumer data supplied when opening the publisher.
 * @return void.
 */
typedef void (*kc_redp2p_receive_fn)(
    kc_redp2p_client_t *client,
    const void *data,
    size_t size,
    void *userdata
);

/**
 * Receives notification that a publisher client output queue has drained.
 * @param client Publisher client with renewed output capacity.
 * @param userdata Consumer data supplied when opening the publisher.
 * @return void.
 */
typedef void (*kc_redp2p_client_drain_fn)(
    kc_redp2p_client_t *client,
    void *userdata
);

/**
 * Receives notification that a publisher client reached remote EOF.
 * The local write direction remains usable. This callback is TCP only.
 * @param client Publisher client whose peer stopped sending.
 * @param userdata Consumer data supplied when opening the publisher.
 * @return void.
 */
typedef void (*kc_redp2p_client_eof_fn)(
    kc_redp2p_client_t *client,
    void *userdata
);

/**
 * Receives the final notification for one publisher client.
 * No further callback is delivered for that client after this returns.
 * @param client Terminating publisher client.
 * @param reason One of the KC_REDP2P_REASON values.
 * @param userdata Consumer data supplied when opening the publisher.
 * @return void.
 */
typedef void (*kc_redp2p_client_disconnect_fn)(
    kc_redp2p_client_t *client,
    int reason,
    void *userdata
);

/**
 * Receives application bytes from an established consumer channel.
 * TCP bytes may be split or coalesced while remaining ordered. UDP delivers
 * one datagram per call. Data is borrowed for the callback duration.
 * @param consumer Receiving consumer handle.
 * @param data Borrowed received bytes.
 * @param size Byte count.
 * @param userdata Consumer data supplied when opening the consumer.
 * @return void.
 */
typedef void (*kc_redp2p_consumer_receive_fn)(
    kc_redp2p_consumer_t *consumer,
    const void *data,
    size_t size,
    void *userdata
);

/**
 * Receives notification that a consumer output queue has drained.
 * @param consumer Consumer with renewed output capacity.
 * @param userdata Consumer data supplied when opening the consumer.
 * @return void.
 */
typedef void (*kc_redp2p_consumer_drain_fn)(
    kc_redp2p_consumer_t *consumer,
    void *userdata
);

/**
 * Receives notification that the consumer reached remote EOF.
 * The local write direction remains usable. This callback is TCP only.
 * @param consumer Consumer whose peer stopped sending.
 * @param userdata Consumer data supplied when opening the consumer.
 * @return void.
 */
typedef void (*kc_redp2p_consumer_eof_fn)(
    kc_redp2p_consumer_t *consumer,
    void *userdata
);

/**
 * Receives the final notification for one consumer channel.
 * No further callback is delivered after this returns.
 * @param consumer Terminating consumer handle.
 * @param reason One of the KC_REDP2P_REASON values.
 * @param userdata Consumer data supplied when opening the consumer.
 * @return void.
 */
typedef void (*kc_redp2p_consumer_disconnect_fn)(
    kc_redp2p_consumer_t *consumer,
    int reason,
    void *userdata
);

/**
 * Optional native HTTPS index identity. Initialize all fields to zero.
 * Supply a certificate chain and matching private key; bytes are copied
 * during open.
 */
typedef struct {
    const void *certificate;
    size_t certificate_size;
    const void *private_key;
    size_t private_key_size;
} kc_redp2p_tls_options_t;

/**
 * One reserved publisher identifier and its admission credential.
 */
typedef struct {
    const char *id;
    const char *pass;
} kc_redp2p_vip_t;

/**
 * Index listener and admission policy. Initialize all fields to zero.
 * A NULL listen_host selects 127.0.0.1 and zero listen_port selects an
 * ephemeral port; kc_redp2p_index_port returns the bound port. A NULL
 * public_url is derived from the listener as HTTP.
 * A NULL password disables the global admission password. Zero sizes, counts
 * and durations select library defaults; zero pow_effort disables only
 * registration challenges. Zero stun_pow_effort selects a positive default.
 * Proof of work uses HashWX without backend fallback.
 * Only listed trusted proxies may supply forwarded client addresses.
 * A NULL stun_bind_host uses 0.0.0.0 for IPv4 or the IPv6 listen host.
 * Zero stun_bind_port uses the effective TCP listener port.
 * A NULL stun_public_host uses the
 * public URL host; zero stun_public_port uses the bound UDP port.
 * stun_credential_ms bounds each temporary STUN credential's lifetime;
 * no credential outlives its grant. Zero selects the library default.
 */
typedef struct {
    const char *listen_host;
    uint16_t listen_port;
    const char *public_url;
    const char *password;
    const kc_redp2p_vip_t *vips;
    size_t vip_count;
    size_t reserved_seats;
    size_t max_publications;
    size_t max_identities;
    uint64_t identity_ttl_seconds;
    int identity_ttl_disabled;
    size_t max_pending;
    size_t max_request_bytes;
    unsigned lease_ms;
    unsigned pow_effort;
    const char *stun_bind_host;
    uint16_t stun_bind_port;
    const char *stun_public_host;
    uint16_t stun_public_port;
    unsigned stun_pow_effort;
    unsigned stun_credential_ms;
    const char *const *trusted_proxies;
    size_t trusted_proxy_count;
    const kc_redp2p_tls_options_t *tls;
    kc_redp2p_error_fn error;
    void *userdata;
} kc_redp2p_index_options_t;

/**
 * Publisher registration and channel callbacks. Initialize all fields to zero.
 * The index is an HTTPS URL or an authority with implicit HTTPS and port 443.
 * A NULL or empty id requests a new ordinary identity. An explicit id resumes
 * its saved contract, or claims an unowned configured VIP using its password.
 * A revoked or invalid saved contract never falls back to initial admission.
 * A NULL bind_host uses the wildcard address and zero bind_port selects an
 * ephemeral port. The index supplies private STUN authorization and mapping
 * configuration implicitly. max_queued_bytes bounds each TCP output queue;
 * a send larger than that bound returns KC_REDP2P_ETOOBIG. Zero sizes and
 * durations select library defaults. A nonempty secret requires mutual
 * password-authenticated peer enrollment for every connection, including
 * resume. NULL selects public access. The secret is copied during open,
 * never sent to the index, and limited to KC_REDP2P_SECRET_MAX bytes.
 */
typedef struct {
    const char *index;
    const char *id;
    int protocol;
    const char *password;
    const char *bind_host;
    uint16_t bind_port;
    size_t max_clients;
    size_t max_queued_bytes;
    unsigned connect_timeout_ms;
    kc_redp2p_connect_fn connect;
    kc_redp2p_receive_fn receive;
    kc_redp2p_client_drain_fn drain;
    kc_redp2p_client_eof_fn remote_eof;
    kc_redp2p_client_disconnect_fn disconnect;
    kc_redp2p_error_fn error;
    void *userdata;
    const char *secret;
} kc_redp2p_publisher_options_t;

/**
 * Consumer channel configuration and callbacks. Initialize all fields to zero.
 * Protocol zero selects the advertised publisher mode; an explicit TCP or UDP
 * mode must match that publication. password is reserved and ignored;
 * leave it NULL. A nonempty secret requires mutual password-authenticated
 * peer enrollment, including resume. NULL selects public access.
 * The secret is copied during open and never sent to the index.
 * The index is an HTTPS URL or an authority with implicit HTTPS and port 443.
 * A NULL bind_host uses the wildcard address and zero bind_port selects an
 * ephemeral port. The index supplies private STUN authorization and mapping
 * configuration implicitly. max_queued_bytes bounds each TCP output queue;
 * a send larger than that bound returns KC_REDP2P_ETOOBIG. Zero sizes and
 * durations select library defaults.
 */
typedef struct {
    const char *index;
    const char *id;
    int protocol;
    const char *password;
    const char *bind_host;
    uint16_t bind_port;
    size_t max_queued_bytes;
    unsigned connect_timeout_ms;
    kc_redp2p_consumer_receive_fn receive;
    kc_redp2p_consumer_drain_fn drain;
    kc_redp2p_consumer_eof_fn remote_eof;
    kc_redp2p_consumer_disconnect_fn disconnect;
    kc_redp2p_error_fn error;
    void *userdata;
    const char *secret;
} kc_redp2p_consumer_options_t;

/**
 * Local service or listener bridge. Exactly one role must be supplied.
 * Publisher mode connects each remote channel to host:port. Consumer mode
 * binds host:port and creates a separate channel per local TCP/UDP peer.
 * NULL host selects loopback; zero port is allowed only for a listener.
 * Role callbacks other than error and userdata must be NULL. Configuration
 * is copied. Zero max_peers and idle_timeout_ms select bounded defaults.
 * UDP associations expire after idle_timeout_ms without traffic; TCP
 * associations use directional EOF and independent channel lifetime.
 */
typedef struct {
    const kc_redp2p_publisher_options_t *publisher;
    const kc_redp2p_consumer_options_t *consumer;
    const char *host;
    uint16_t port;
    size_t max_peers;
    unsigned idle_timeout_ms;
} kc_redp2p_bridge_options_t;

/**
 * One live public publication identifier.
 */
typedef struct {
    char id[KC_REDP2P_ID_MAX + 1];
} kc_redp2p_index_entry_t;

/**
 * One running local index identified by its bound listening endpoint.
 */
typedef struct {
    char endpoint[KC_REDP2P_ENDPOINT_MAX + 1];
} kc_redp2p_instance_entry_t;

/**
 * One retained index identity or unclaimed VIP reservation.
 */
typedef struct {
    char id[KC_REDP2P_ID_MAX + 1];
    uint8_t online;
    uint8_t vip;
} kc_redp2p_identity_entry_t;

/**
 * One canonical retained publication or consumer address.
 */
typedef struct {
    char address[KC_REDP2P_ADDRESS_MAX + 1];
} kc_redp2p_contract_entry_t;

/**
 * Start one index listener with its admission policy.
 *
 * Both the signaling listener and private UDP STUN responder must be ready
 * when this returns. Failure leaves no handle or listener active. Callbacks
 * may begin before the return. TLS options with a certificate and private
 * key enable native HTTPS.
 *
 * @param out Destination index handle.
 * @param options Signaling, STUN, admission policy and TLS configuration.
 * @return KC_REDP2P_OK on success, otherwise a negative status.
 */
KC_REDP2P_API int kc_redp2p_index_open(
    kc_redp2p_index_t **out,
    const kc_redp2p_index_options_t *options
);

/**
 * Return the effective TCP signaling port bound by one index.
 *
 * The value equals listen_port unless zero requested an ephemeral port. It is
 * fixed for the lifetime of the handle and uses host-order numeric form.
 *
 * @param index Live index handle.
 * @param out_port Destination bound port.
 * @return KC_REDP2P_OK on success, otherwise a negative status.
 */
KC_REDP2P_API int kc_redp2p_index_port(
    kc_redp2p_index_t *index,
    uint16_t *out_port
);

/**
 * List active public publication identifiers known by one index.
 *
 * The returned array is a snapshot and may be stale immediately. An empty
 * index returns NULL with count zero. Release the array with kc_redp2p_free.
 *
 * @param index Live index handle.
 * @param out_entries Destination array pointer.
 * @param out_count Destination entry count.
 * @return KC_REDP2P_OK on success, otherwise a negative status.
 */
KC_REDP2P_API int kc_redp2p_index_list(
    kc_redp2p_index_t *index,
    kc_redp2p_index_entry_t **out_entries,
    size_t *out_count
);

/**
 * List running local index instances, sorted by listening endpoint.
 * Empty snapshots are NULL with count zero. Release with kc_redp2p_free.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_index_instances(
    kc_redp2p_instance_entry_t **out_entries, size_t *out_count);

/**
 * List retained identities and VIP reservations of a local index endpoint.
 * Offline instances report offline identities. Release with kc_redp2p_free.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_index_contracts(const char *endpoint,
    kc_redp2p_identity_entry_t **out_entries, size_t *out_count);

/**
 * Revoke one local index identity, retaining its VIP reservation.
 * @return Public status; NOT_FOUND for an unknown endpoint or owner.
 */
KC_REDP2P_API int kc_redp2p_index_delete(const char *endpoint,
    const char *id);

/**
 * Stop the selected local index, retaining ownership and VIP reservations.
 * An offline known endpoint succeeds; an unknown endpoint is NOT_FOUND.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_index_close_local(const char *endpoint);

/**
 * Stop and delete the selected index instance and all persistent state.
 * Does not delete publisher or consumer stores or other index instances.
 * @return Public status; NOT_FOUND for an unknown endpoint.
 */
KC_REDP2P_API int kc_redp2p_index_delete_instance(const char *endpoint);

/**
 * List retained local publisher addresses. Release with kc_redp2p_free.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_publisher_list(
    kc_redp2p_contract_entry_t **out_entries, size_t *out_count);

/**
 * Close the local publisher of an address without revoking its contracts.
 * An offline known address succeeds; an unknown address is NOT_FOUND.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_publisher_close_local(const char *address);

/**
 * Delete one local publisher and retire its dependent live resources.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_publisher_delete(const char *address);

/**
 * List retained local consumer addresses. Release with kc_redp2p_free.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_consumer_list(
    kc_redp2p_contract_entry_t **out_entries, size_t *out_count);

/**
 * Close all local consumers of an address without revoking peer trust.
 * An offline known address succeeds; an unknown address is NOT_FOUND.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_consumer_close_local(const char *address);

/**
 * Delete one local consumer relationship and retire its live channels.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_consumer_delete(const char *address);

/**
 * Stop one index and release its resources. NULL is a safe no-op. After the
 * call returns the handle is invalid. Synchronize close with public calls.
 * @param index Index handle, or NULL.
 * @return void.
 */
KC_REDP2P_API void kc_redp2p_index_close(kc_redp2p_index_t *index);

/**
 * Register one publisher and prepare it to accept independent clients.
 *
 * Registration, control enrollment, private STUN authorization, successful
 * mapping, activation and the first authenticated heartbeat must complete
 * before this returns. A failure returns no handle. A successful publisher
 * is ready to accept consumers. Loss of current mapping or authorization
 * suspends new work without closing established channels. This call does not
 * establish a consumer channel. Callbacks may begin before the return. The
 * connect callback is the application admission point for each client.
 *
 * @param out Destination publisher handle.
 * @param options Identity, index, transport, TLS and callback configuration.
 * @return KC_REDP2P_OK on success, otherwise a negative status.
 */
KC_REDP2P_API int kc_redp2p_publisher_open(
    kc_redp2p_publisher_t **out,
    const kc_redp2p_publisher_options_t *options
);

/**
 * Return the immutable canonical ID@index address.
 * The string is borrowed and remains valid until publisher close, including
 * during lease loss, recovery and terminal errors. Never modify or free it.
 * @param publisher Open publisher handle.
 * @param address Destination borrowed address; NULL on failure.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_publisher_address(
    kc_redp2p_publisher_t *publisher,
    const char **address
);

/**
 * Stop publication, deregister when possible and release resources.
 * The persistent publisher contract is retained for explicit resume.
 * NULL is a safe no-op. All clients of this publisher are closed and the
 * publisher handle is invalid after the call returns.
 * @param publisher Publisher handle, or NULL.
 * @return void.
 */
KC_REDP2P_API void kc_redp2p_publisher_close(
    kc_redp2p_publisher_t *publisher
);

/**
 * Resolve one publication and establish one authenticated channel.
 *
 * The channel is established when this returns. The original connection
 * timeout includes rendezvous enrollment, private STUN authorization,
 * mapping, activation and authenticated peer establishment. Consumer
 * callbacks may begin before the return. A failure returns a negative
 * status and no handle.
 *
 * @param out Destination consumer handle.
 * @param options Target, index, transport, TLS and callback configuration.
 * @return KC_REDP2P_OK on success, otherwise a negative status.
 */
KC_REDP2P_API int kc_redp2p_consumer_open(
    kc_redp2p_consumer_t **out,
    const kc_redp2p_consumer_options_t *options
);

/**
 * Send bytes through one established consumer channel.
 *
 * TCP queues bytes in order; success does not mean remote delivery. UDP emits
 * one datagram per call. A temporarily full TCP queue returns KC_REDP2P_EBUSY;
 * wait for the drain callback and retry. A payload that cannot fit an empty
 * configured queue returns KC_REDP2P_ETOOBIG and can never be sent on this
 * channel. An oversized UDP datagram returns KC_REDP2P_ETOOBIG. Sending after
 * local write shutdown returns KC_REDP2P_ECLOSED.
 *
 * @param consumer Established consumer handle.
 * @param data Bytes to send.
 * @param size Byte count.
 * @return KC_REDP2P_OK on success, otherwise a negative status.
 */
KC_REDP2P_API int kc_redp2p_consumer_send(
    kc_redp2p_consumer_t *consumer,
    const void *data,
    size_t size
);

/**
 * End the local TCP write direction of one consumer channel.
 *
 * Previously queued bytes are preserved. The peer may continue sending until
 * it independently shuts down, which produces the remote EOF callback. The
 * handle remains valid. UDP channels reject this operation.
 *
 * @param consumer Established consumer handle.
 * @return KC_REDP2P_OK on success, otherwise a negative status.
 */
KC_REDP2P_API int kc_redp2p_consumer_shutdown_write(
    kc_redp2p_consumer_t *consumer
);

/**
 * Close one consumer channel and release its resources. NULL is a safe no-op.
 * The handle is invalid after the call returns.
 * @param consumer Consumer handle, or NULL.
 * @return void.
 */
KC_REDP2P_API void kc_redp2p_consumer_close(
    kc_redp2p_consumer_t *consumer
);

/**
 * Send bytes to one publisher client.
 *
 * TCP queues bytes in order; success does not mean remote delivery. UDP emits
 * one datagram per call. A temporarily full TCP queue returns KC_REDP2P_EBUSY;
 * wait for the drain callback and retry. A payload that cannot fit an empty
 * configured queue returns KC_REDP2P_ETOOBIG and can never be sent on this
 * channel. An oversized UDP datagram returns KC_REDP2P_ETOOBIG. Sending after
 * local write shutdown returns KC_REDP2P_ECLOSED.
 *
 * @param client Publisher client from the connect or receive callback.
 * @param data Bytes to send.
 * @param size Byte count.
 * @return KC_REDP2P_OK on success, otherwise a negative status.
 */
KC_REDP2P_API int kc_redp2p_client_send(
    kc_redp2p_client_t *client,
    const void *data,
    size_t size
);

/**
 * End the local TCP write direction of one publisher client.
 *
 * Previously queued bytes are preserved. The peer may continue sending until
 * it independently shuts down, which produces the remote EOF callback. The
 * client remains valid. UDP clients reject this operation.
 *
 * @param client Publisher client from the connect or receive callback.
 * @return KC_REDP2P_OK on success, otherwise a negative status.
 */
KC_REDP2P_API int kc_redp2p_client_shutdown_write(
    kc_redp2p_client_t *client
);

/**
 * Close one publisher client independently. NULL is a safe no-op. The client
 * is invalid after the call returns and the disconnect callback, when enabled,
 * is the final callback for that client.
 * @param client Publisher client, or NULL.
 * @return void.
 */
KC_REDP2P_API void kc_redp2p_client_close(kc_redp2p_client_t *client);

/**
 * Open a library-owned local TCP/UDP bridge synchronously.
 * Publisher readiness means the publication is active; the local service
 * is contacted per remote channel. Consumer readiness means the target
 * has been discovered and the local listener is bound; remote channels
 * are opened independently on local peer activity. A consumer authentication
 * failure during establishment stops the listener and its associations.
 * @param out Destination bridge handle.
 * @param options Role and local endpoint configuration.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_bridge_open(
    kc_redp2p_bridge_t **out,
    const kc_redp2p_bridge_options_t *options
);

/**
 * Return the immutable canonical ID@index address of a publishing bridge.
 * The borrowed string remains valid until bridge close. Consumer bridges
 * return KC_REDP2P_EINVAL.
 * @param bridge Open publishing bridge handle.
 * @param address Destination borrowed address; NULL on failure.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_bridge_address(
    kc_redp2p_bridge_t *bridge,
    const char **address
);

/**
 * Return the actual consumer bridge listener port.
 * @param bridge Consumer bridge.
 * @param port Destination numeric port.
 * @return Public status.
 */
KC_REDP2P_API int kc_redp2p_bridge_port(
    kc_redp2p_bridge_t *bridge,
    uint16_t *port
);

/**
 * Inspect the owned bridge lifetime without changing persistent state.
 * @return OK while active, ECLOSED after shutdown, or the terminal error.
 */
KC_REDP2P_API int kc_redp2p_bridge_status(kc_redp2p_bridge_t *bridge);

/**
 * Close all endpoint associations and the owned publication or listener.
 * A publishing bridge retains its persistent contract for explicit resume.
 * @param bridge Bridge handle, or NULL.
 * @return void.
 */
KC_REDP2P_API void kc_redp2p_bridge_close(kc_redp2p_bridge_t *bridge);

/**
 * Release memory returned by REDP2P. NULL is a safe no-op.
 * @param ptr Memory returned by REDP2P, or NULL.
 * @return void.
 */
KC_REDP2P_API void kc_redp2p_free(void *ptr);

/**
 * Describe one public status with a stable static string.
 * @param status Public status code.
 * @return Static diagnostic string.
 */
KC_REDP2P_API const char *kc_redp2p_strerror(int status);

/**
 * Read the library version from the build manifest.
 * @return Static semantic version string.
 */
KC_REDP2P_API const char *kc_redp2p_version(void);

#ifdef __cplusplus
}
#endif

#endif
