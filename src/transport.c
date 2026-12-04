/**
 * transport.c - Private shared UDP transport.
 * Summary: Compose libnetl UDP and borrowed libstun transactions.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "transport.h"
#include "candidate.h"
#include "libnetl.h"
#include "libstun.h"
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <pthread.h>
#endif

#define OUTPUT_LIMIT (1024u * 1024u)
#define INPUT_BUDGET 128u
#define STUN_TIMEOUT 5000u
#define STUN_KEEPALIVE 15000u
#define STUN_REFRESH 60000u
#define STUN_RETRY 5000u

typedef struct {
    redp2p_udp_endpoint source;
    size_t size;
    uint8_t bytes[];
} datagram;

struct redp2p_direct {
    kc_netl_t *net;
    redp2p_wake *wake;
    kc_stun_client_t *stun;
    redp2p_udp_endpoint local;
    int stun_status;
    int authenticated;
    unsigned stun_timeout;
    redp2p_udp_endpoint maintained;
    uint64_t refresh_at;
    uint64_t keepalive_at;
    int maintenance_ready;
    int maintenance_pending;
    int maintenance_status;
    int failure;
#ifdef _WIN32
    CRITICAL_SECTION mutex;
#else
    pthread_mutex_t mutex;
#endif
    size_t head;
    size_t count;
    size_t bytes;
    datagram *queue[REDP2P_UDP_QUEUE];
};

/**
 * Acquire the callback queue lock.
 * @return void.
 */
static void lock(redp2p_direct *direct) {
#ifdef _WIN32
    EnterCriticalSection(&direct->mutex);
#else
    pthread_mutex_lock(&direct->mutex);
#endif
}

/**
 * Release the callback queue lock.
 * @return void.
 */
static void unlock(redp2p_direct *direct) {
#ifdef _WIN32
    LeaveCriticalSection(&direct->mutex);
#else
    pthread_mutex_unlock(&direct->mutex);
#endif
}

/**
 * Convert network library statuses to the transport contract.
 * @return REDP2P status.
 */
static int net_status(int status) {
    switch (status) {
        case KC_NETL_OK: return KC_REDP2P_OK;
        case KC_NETL_EINVAL: return KC_REDP2P_EINVAL;
        case KC_NETL_ENOMEM: return KC_REDP2P_ENOMEM;
        case KC_NETL_EBUSY: return KC_REDP2P_EBUSY;
        case KC_NETL_ECLOSED: return KC_REDP2P_ECLOSED;
        case KC_NETL_ETIMEDOUT: return KC_REDP2P_ETIMEOUT;
        default: return KC_REDP2P_ENET;
    }
}

/**
 * Convert mapping library statuses to the transport contract.
 * @return REDP2P status.
 */
static int stun_status(int status) {
    switch (status) {
        case KC_STUN_OK: return KC_REDP2P_OK;
        case KC_STUN_PENDING: return KC_REDP2P_NOT_FOUND;
        case KC_STUN_EINVAL: return KC_REDP2P_EINVAL;
        case KC_STUN_ENOMEM: return KC_REDP2P_ENOMEM;
        case KC_STUN_ETIMEOUT: return KC_REDP2P_ETIMEOUT;
        case KC_STUN_EPROTO: return KC_REDP2P_EPROTO;
        case KC_STUN_EAUTH:
        case KC_STUN_EREJECTED: return KC_REDP2P_EAUTH;
        case KC_STUN_ECLOSED: return KC_REDP2P_ECLOSED;
        default: return KC_REDP2P_ENET;
    }
}

/**
 * Copy an endpoint without retaining a borrowed address.
 * @return Status.
 */
static int copy_endpoint(redp2p_udp_endpoint *out, const char *host,
    uint16_t port) {
    if (!out) return KC_REDP2P_EINVAL;
    memset(out, 0, sizeof(*out));
    if (!host || !*host || strlen(host) >= sizeof(out->host) || !port)
        return KC_REDP2P_EINVAL;
    memcpy(out->host, host, strlen(host) + 1);
    out->port = port;
    return KC_REDP2P_OK;
}

/**
 * Copy received bytes into the bounded worker-to-runtime queue.
 * @return void.
 */
static void received(kc_netl_peer_t *peer, const void *data, size_t size,
    void *context) {
    redp2p_direct *direct = context;
    if (size > REDP2P_UDP_MAX) return;
    lock(direct);
    size_t allocation = sizeof(datagram) + size;
    if (direct->count < REDP2P_UDP_QUEUE && !direct->failure &&
        allocation <= REDP2P_UDP_QUEUE_BYTES - direct->bytes) {
        datagram *entry = malloc(allocation);
        if (entry) {
            if (!copy_endpoint(&entry->source, kc_netl_peer_host(peer),
                kc_netl_peer_port(peer))) {
                size_t index = (direct->head + direct->count) %
                    REDP2P_UDP_QUEUE;
                entry->size = size;
                if (size) memcpy(entry->bytes, data, size);
                direct->queue[index] = entry;
                direct->bytes += allocation;
                ++direct->count;
                redp2p_wake_notify(direct->wake);
            } else free(entry);
        }
    }
    unlock(direct);
}

/**
 * Publish an asynchronous transport failure to the owning runtime.
 * @return void.
 */
static void failed(int status, void *context) {
    redp2p_direct *direct = context;
    lock(direct);
    direct->failure = net_status(status);
    redp2p_wake_notify(direct->wake);
    unlock(direct);
}

/**
 * Send a STUN request through the existing libnetl socket.
 * @return Zero on success.
 */
static int stun_send(void *context, const kc_stun_endpoint_t *peer,
    const void *data, size_t size) {
    redp2p_direct *direct = context;
    kc_netl_endpoint_t destination = {peer->host, peer->port};
    return kc_netl_send(direct->net, data, size, &destination);
}

/**
 * Open the transport and prepare an optional borrowed STUN client.
 * @return Status.
 */
int redp2p_direct_open(redp2p_direct **out, const char *host, uint16_t port,
    const char *stun, unsigned timeout) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (stun && !*stun) return KC_REDP2P_EINVAL;
    redp2p_direct *direct = calloc(1, sizeof(*direct));
    if (!direct) return KC_REDP2P_ENOMEM;
#ifdef _WIN32
    InitializeCriticalSection(&direct->mutex);
#else
    if (pthread_mutex_init(&direct->mutex, NULL)) {
        free(direct);
        return KC_REDP2P_ENET;
    }
#endif
    kc_netl_options_t options = {0};
    options.host = host;
    options.port = port;
    options.protocol = KC_NETL_UDP;
    options.udp_mode = KC_NETL_UDP_BIND;
    options.max_total_queued_bytes = OUTPUT_LIMIT;
    int status = net_status(kc_netl_open(&direct->net, &options, received,
        NULL, failed, direct));
    if (status) goto error;
    kc_netl_endpoint_t local = {0};
    status = net_status(kc_netl_local(direct->net, &local));
    if (status) goto error;
    status = copy_endpoint(&direct->local, local.host, local.port);
    if (status) goto error;
    direct->stun_status = KC_STUN_PENDING;
    direct->stun_timeout = timeout ? timeout : STUN_TIMEOUT;
    if (stun) {
        kc_stun_transport_t transport = {direct, stun_send};
        kc_stun_client_options_t mapping = {0};
        mapping.peer.host = stun;
        mapping.transport = &transport;
        mapping.timeout_ms = direct->stun_timeout;
        status = stun_status(kc_stun_client(&direct->stun, &mapping));
        if (status) goto error;
    }
    *out = direct;
    return KC_REDP2P_OK;
error:
    redp2p_direct_close(direct);
    return status;
}

/**
 * Register a notification without missing input queued before attachment.
 * @return void.
 */
void redp2p_direct_set_wake(redp2p_direct *direct, redp2p_wake *wake) {
    if (!direct) return;
    lock(direct);
    direct->wake = wake;
    if (direct->count || direct->failure) redp2p_wake_notify(wake);
    unlock(direct);
}

/**
 * Retire the current mapping client and invalidate maintained evidence.
 * @return void.
 */
void redp2p_direct_revoke(redp2p_direct *direct) {
    if (!direct) return;
    kc_stun_client_close(direct->stun);
    direct->stun = NULL;
    direct->stun_status = KC_STUN_PENDING;
    direct->authenticated = 0;
    direct->maintenance_ready = 0;
    direct->maintenance_pending = 0;
    direct->maintenance_status = KC_REDP2P_NOT_FOUND;
    direct->maintained = (redp2p_udp_endpoint){0};
    direct->refresh_at = 0;
    direct->keepalive_at = 0;
}

/**
 * Compose an authenticated STUN client on the existing borrowed transport.
 * @return Status.
 */
int redp2p_direct_authorize(redp2p_direct *direct, const char *host,
    uint16_t port, const char *username, const uint8_t key[32],
    unsigned timeout) {
    if (!direct || !host || !*host || !port || !username ||
        strlen(username) != 32 || !key) return KC_REDP2P_EINVAL;
    redp2p_direct_revoke(direct);
    kc_stun_transport_t transport = {direct, stun_send};
    kc_stun_client_options_t options = {0};
    options.peer.host = host;
    options.peer.port = port;
    options.transport = &transport;
    options.credentials = (kc_stun_credentials_t){username, key, 32,
        KC_STUN_HMAC_SHA256};
    options.timeout_ms = timeout ? timeout : STUN_TIMEOUT;
    int rc = stun_status(kc_stun_client(&direct->stun, &options));
    if (!rc) {
        direct->authenticated = 1;
        direct->stun_timeout = (unsigned)options.timeout_ms;
    }
    return rc;
}

/**
 * Return the verified bound address and port.
 * @return Status.
 */
int redp2p_direct_local(const redp2p_direct *direct,
    redp2p_udp_endpoint *endpoint) {
    if (!endpoint) return KC_REDP2P_EINVAL;
    memset(endpoint, 0, sizeof(*endpoint));
    if (!direct) return KC_REDP2P_EINVAL;
    *endpoint = direct->local;
    return KC_REDP2P_OK;
}

/**
 * Queue a datagram without creating another socket.
 * @return Status.
 */
int redp2p_direct_send(redp2p_direct *direct,
    const redp2p_udp_endpoint *destination, const void *data, size_t size) {
    if (!direct || !destination || !destination->host[0] ||
        !memchr(destination->host, 0, sizeof(destination->host)) ||
        !destination->port || (!data && size)) return KC_REDP2P_EINVAL;
    if (size > REDP2P_UDP_MAX) return KC_REDP2P_ETOOBIG;
    kc_netl_endpoint_t target = {destination->host, destination->port};
    return net_status(kc_netl_send(direct->net, data, size, &target));
}

/**
 * Transfer the immutable deadline to the actual UDP output queue.
 * @return Status.
 */
int redp2p_direct_send_until(redp2p_direct *direct,
    const redp2p_udp_endpoint *destination, const void *data, size_t size,
    uint64_t expires) {
    if (!direct || !destination || !destination->host[0] ||
        !memchr(destination->host, 0, sizeof(destination->host)) ||
        !destination->port || (!data && size) || !expires)
        return KC_REDP2P_EINVAL;
    if (size > REDP2P_UDP_MAX) return KC_REDP2P_ETOOBIG;
    kc_netl_endpoint_t target = {destination->host, destination->port};
    return net_status(kc_netl_send_until(direct->net, data, size,
        &target, expires));
}

/**
 * Apply numeric destination policy and account for every pending send.
 * @return Status.
 */
int redp2p_direct_probe(redp2p_direct *direct,
    const redp2p_udp_endpoint *destination, const void *data, size_t size,
    redp2p_probe_attempt *attempt, const char *identity,
    uint64_t expires) {
    redp2p_registration address = {0};
    redp2p_udp_endpoint canonical;
    if (!direct || !attempt || !data || !identity || !*identity || !expires ||
        redp2p_candidate_add(&address, destination, REDP2P_HOST) ||
        redp2p_candidate_endpoint(&address.candidates[0], &canonical) ||
        !redp2p_candidate_destination(direct, &canonical))
        return KC_REDP2P_EINVAL;
    if (!size || size > REDP2P_PROBE_PACKET_MAX) return KC_REDP2P_ETOOBIG;
    if (!redp2p_probe_charge(attempt, identity, canonical.host, size))
        return KC_REDP2P_EBUSY;
    return redp2p_direct_send_until(direct, &canonical, data, size, expires);
}

/**
 * Take one queued datagram and release its slot before dispatch.
 * @return Owned datagram, or NULL when none is available.
 */
static datagram *take(redp2p_direct *direct, int mapping_only) {
    lock(direct);
    size_t offset = 0;
    for (; mapping_only && offset < direct->count; ++offset) {
        datagram *entry = direct->queue[(direct->head + offset) %
            REDP2P_UDP_QUEUE];
        if (kc_stun_is_message(entry->bytes, entry->size)) break;
    }
    datagram *packet = NULL;
    if (offset < direct->count) {
        packet = direct->queue[(direct->head + offset) % REDP2P_UDP_QUEUE];
        direct->bytes -= sizeof(datagram) + packet->size;
        while (offset) {
            size_t to = (direct->head + offset) % REDP2P_UDP_QUEUE;
            size_t from = (direct->head + --offset) % REDP2P_UDP_QUEUE;
            direct->queue[to] = direct->queue[from];
        }
        direct->queue[direct->head] = NULL;
        direct->head = (direct->head + 1) % REDP2P_UDP_QUEUE;
        --direct->count;
    }
    unlock(direct);
    return packet;
}

/**
 * Read the ingress queue length without consuming any datagram.
 * @return Queued datagram count.
 */
size_t redp2p_direct_pending(redp2p_direct *direct) {
    if (!direct) return 0;
    lock(direct);
    size_t count = direct->count;
    unlock(direct);
    return count;
}

/**
 * Reject ambiguous integrity and mapping attributes in private responses.
 * @return Nonzero for a canonical SHA256 Binding success.
 */
static int private_response(const void *data, size_t size) {
    kc_stun_message_t message = {0};
    if (size > 512 || kc_stun_decode(data, size, &message)) return 0;
    int valid = message.type == KC_STUN_SUCCESS_RESPONSE &&
        message.attribute_count == 3 &&
        message.attributes[0].type == KC_STUN_XOR_MAPPED_ADDRESS &&
        message.attributes[1].type == KC_STUN_MESSAGE_INTEGRITY_SHA256 &&
        message.attributes[1].size == 32 &&
        message.attributes[2].type == KC_STUN_FINGERPRINT &&
        message.attributes[2].size == 4;
    kc_stun_message_free(&message);
    return valid;
}

/**
 * Dispatch STUN separately from untrusted peer traffic.
 * @return Transport status.
 */
static int service(redp2p_direct *direct, redp2p_datagram_fn receive,
    void *context, int mapping_only) {
    if (!direct) return KC_REDP2P_EINVAL;
    lock(direct);
    int failure = direct->failure;
    unlock(direct);
    if (failure) return failure;
    for (size_t i = 0; i < INPUT_BUDGET; ++i) {
        datagram *packet = take(direct, mapping_only);
        if (!packet) break;
        if (kc_stun_is_message(packet->bytes, packet->size)) {
            if (direct->stun && (!direct->authenticated ||
                private_response(packet->bytes, packet->size))) {
                kc_stun_endpoint_t source = {packet->source.host,
                    packet->source.port};
                direct->stun_status = kc_stun_client_receive(direct->stun,
                    &source, packet->bytes, packet->size);
            }
        } else if (receive) {
            receive(&packet->source, packet->bytes, packet->size, context);
        }
        free(packet);
    }
    if (direct->stun)
        direct->stun_status = kc_stun_client_poll(direct->stun, 0);
    if (!mapping_only && redp2p_direct_pending(direct))
        redp2p_wake_notify(direct->wake);
    return KC_REDP2P_OK;
}

/**
 * Service both mapping and peer traffic on the owning runtime.
 * @return Transport status.
 */
int redp2p_direct_service(redp2p_direct *direct,
    redp2p_datagram_fn receive, void *context) {
    return service(direct, receive, context, 0);
}

/**
 * Service mapping without consuming queued direct peer traffic.
 * @return Transport status.
 */
int redp2p_direct_service_mapping(redp2p_direct *direct) {
    return service(direct, NULL, NULL, 1);
}

/**
 * Copy the current mapping only after a successful Binding transaction.
 * @return Status.
 */
int redp2p_direct_mapping(const redp2p_direct *direct,
    redp2p_udp_endpoint *endpoint) {
    if (!endpoint) return KC_REDP2P_EINVAL;
    memset(endpoint, 0, sizeof(*endpoint));
    if (!direct) return KC_REDP2P_EINVAL;
    if (!direct->stun) return KC_REDP2P_NOT_FOUND;
    int status = stun_status(direct->stun_status);
    if (status) return status;
    const kc_stun_endpoint_t *mapped = kc_stun_client_mapped(direct->stun);
    if (!mapped) return KC_REDP2P_EPROTO;
    return copy_endpoint(endpoint, mapped->host, mapped->port);
}

/**
 * Refresh the STUN mapping through the borrowed transport.
 * @return Status.
 */
int redp2p_direct_refresh(redp2p_direct *direct, unsigned timeout) {
    if (!direct) return KC_REDP2P_EINVAL;
    if (!direct->stun) return KC_REDP2P_NOT_FOUND;
    if (direct->stun_status == KC_STUN_PENDING) return KC_REDP2P_EBUSY;
    int status = kc_stun_client_refresh(direct->stun,
        timeout ? timeout : STUN_TIMEOUT);
    if (!status) {
        direct->stun_status = KC_STUN_PENDING;
        direct->maintenance_pending = 1;
    }
    return stun_status(status);
}

/**
 * Send a keepalive without changing the socket or mapping transaction.
 * @return Status.
 */
int redp2p_direct_keepalive(redp2p_direct *direct) {
    if (!direct) return KC_REDP2P_EINVAL;
    if (!direct->stun) return KC_REDP2P_NOT_FOUND;
    if (direct->authenticated) return redp2p_direct_refresh(direct, 0);
    return stun_status(kc_stun_client_keepalive(direct->stun));
}

/**
 * Calculate a saturated maintenance deadline.
 * @return Deadline in monotonic milliseconds.
 */
static uint64_t maintenance_deadline(uint64_t now, unsigned delay) {
    return UINT64_MAX - now < delay ? UINT64_MAX : now + delay;
}

/**
 * Maintain the last completed mapping while scheduling bounded transactions.
 * @return Mapping status, independent of the direct transport status.
 */
int redp2p_direct_maintain(redp2p_direct *direct, uint64_t now,
    redp2p_udp_endpoint *endpoint) {
    if (!endpoint) return KC_REDP2P_EINVAL;
    memset(endpoint, 0, sizeof(*endpoint));
    if (!direct) return KC_REDP2P_EINVAL;
    if (!direct->stun) return KC_REDP2P_NOT_FOUND;
    if (direct->stun_status == KC_STUN_PENDING) {
        if (!direct->maintenance_ready) return KC_REDP2P_NOT_FOUND;
        if (!direct->maintenance_status) *endpoint = direct->maintained;
        return direct->maintenance_status;
    }
    if (!direct->maintenance_ready || direct->maintenance_pending) {
        direct->maintenance_status = redp2p_direct_mapping(direct,
            &direct->maintained);
        direct->maintenance_ready = 1;
        direct->maintenance_pending = 0;
        direct->refresh_at = maintenance_deadline(now,
            direct->maintenance_status ? STUN_RETRY :
            (direct->authenticated ? STUN_KEEPALIVE : STUN_REFRESH));
        direct->keepalive_at = maintenance_deadline(now, STUN_KEEPALIVE);
    }
    if (now >= direct->refresh_at) {
        int status = redp2p_direct_refresh(direct, direct->stun_timeout);
        if (status) {
            direct->maintenance_status = status;
            memset(&direct->maintained, 0, sizeof(direct->maintained));
            direct->refresh_at = maintenance_deadline(now, STUN_RETRY);
        }
    } else if (!direct->authenticated && !direct->maintenance_status &&
        now >= direct->keepalive_at) {
        int status = redp2p_direct_keepalive(direct);
        direct->keepalive_at = maintenance_deadline(now, STUN_KEEPALIVE);
        if (status) {
            uint64_t retry = maintenance_deadline(now, STUN_RETRY);
            if (retry < direct->refresh_at) direct->refresh_at = retry;
        }
    }
    if (!direct->maintenance_status) *endpoint = direct->maintained;
    return direct->maintenance_status;
}

/**
 * Schedule only live mapping work; libstun does not expose its next retry.
 * Preserve the former poll cadence while a transaction is pending.
 * @return Absolute monotonic deadline.
 */
uint64_t redp2p_direct_deadline(const redp2p_direct *direct, uint64_t now) {
    if (!direct || !direct->stun) return UINT64_MAX;
    if (direct->stun_status == KC_STUN_PENDING)
        return redp2p_deadline_after(now, REDP2P_WAKE_RETRY_MS);
    if (!direct->maintenance_ready || direct->maintenance_pending) return now;
    uint64_t at = direct->refresh_at;
    if (!direct->authenticated && !direct->maintenance_status)
        at = redp2p_deadline_min(at, direct->keepalive_at);
    return at;
}

/**
 * Release the worker, borrowed mapping and bounded queue.
 * @return void.
 */
void redp2p_direct_close(redp2p_direct *direct) {
    if (!direct) return;
    kc_netl_close(direct->net);
    kc_stun_client_close(direct->stun);
    for (size_t i = 0; i < REDP2P_UDP_QUEUE; ++i)
        free(direct->queue[i]);
#ifdef _WIN32
    DeleteCriticalSection(&direct->mutex);
#else
    pthread_mutex_destroy(&direct->mutex);
#endif
    free(direct);
}
