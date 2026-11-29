/**
 * bridge.c - Local TCP/UDP endpoints over a protected channel.
 * Summary: Exposes or consumes local byte streams through redp2p.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

/* Windows defines interface as struct; load libnetl.h before helper headers. */
#include <libnetl.h>

#include "threads.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct kc_redp2p_bridge {
    kc_redp2p_channel_t *channel;
    kc_netl_t *net;
    kc_netl_peer_t *peer;
    kc_redp2p_endpoint_t endpoint;
    kc_redp2p_mutex_t mutex;
    char udp_host[KC_REDP2P_HOST_SIZE];
    unsigned short udp_port;
    int protocol;
    int role;
    int connected;
};

/**
 * Handles bridge_channel_receive.
 * @return None.
 */
static void bridge_channel_receive(const void *message,
    size_t size, void *userdata)
{
    kc_redp2p_bridge_t *bridge = userdata;
    kc_netl_peer_t *peer = NULL;
    kc_netl_endpoint_t destination;
    char host[KC_REDP2P_HOST_SIZE];
    unsigned short port = 0U;
    int role;

    if (!bridge || !message || !size) return;
    kc_redp2p_mutex_lock(&bridge->mutex);
    role = bridge->role;
    if (role == KC_REDP2P_BRIDGE_LISTEN) {
        peer = bridge->peer;
        snprintf(host, sizeof(host), "%s", bridge->udp_host);
        port = bridge->udp_port;
    }
    kc_redp2p_mutex_unlock(&bridge->mutex);

    if (role == KC_REDP2P_BRIDGE_SERVICE) {
        (void)kc_netl_send(bridge->net, message, size, NULL);
        return;
    }
    if (bridge->protocol == KC_REDP2P_TCP) {
        if (peer) (void)kc_netl_peer_send(peer, message, size);
        return;
    }
    if (!host[0] || !port) return;
    destination.host = host;
    destination.port = port;
    (void)kc_netl_send(bridge->net, message, size, &destination);
}

/**
 * Handles bridge_local_receive.
 * @return None.
 */
static void bridge_local_receive(kc_netl_peer_t *peer,
    const void *data, size_t size, void *userdata)
{
    kc_redp2p_bridge_t *bridge = userdata;

    if (!bridge || !data || !size) return;
    kc_redp2p_mutex_lock(&bridge->mutex);
    if (bridge->role == KC_REDP2P_BRIDGE_LISTEN) {
        if (bridge->protocol == KC_REDP2P_TCP) {
            bridge->peer = peer;
            bridge->connected = 1;
        } else if (peer) {
            snprintf(bridge->udp_host, sizeof(bridge->udp_host), "%s",
                kc_netl_peer_host(peer));
            bridge->udp_port = kc_netl_peer_port(peer);
            bridge->connected = 1;
        }
    }
    kc_redp2p_mutex_unlock(&bridge->mutex);
    (void)kc_redp2p_channel_send(bridge->channel, data, size);
}

/**
 * Handles bridge_local_disconnect.
 * @return None.
 */
static void bridge_local_disconnect(kc_netl_peer_t *peer, void *userdata)
{
    kc_redp2p_bridge_t *bridge = userdata;

    if (!bridge) return;
    kc_redp2p_mutex_lock(&bridge->mutex);
    if (bridge->peer == peer) bridge->peer = NULL;
    bridge->connected = 0;
    kc_redp2p_mutex_unlock(&bridge->mutex);
}

/**
 * Handles kc_redp2p_bridge_open.
 * @return Function result.
 */
int kc_redp2p_bridge_open(kc_redp2p_bridge_t **out,
    const kc_redp2p_bridge_options_t *options)
{
    kc_redp2p_bridge_t *bridge;
    kc_netl_options_t net_options;
    int pending = 1;
    int rc;

    if (!out || !options || !options->channel ||
        (options->protocol != KC_REDP2P_TCP &&
            options->protocol != KC_REDP2P_UDP) ||
        (options->role != KC_REDP2P_BRIDGE_LISTEN &&
            options->role != KC_REDP2P_BRIDGE_SERVICE))
        return KC_REDP2P_EINVAL;
    *out = NULL;
    bridge = calloc(1, sizeof(*bridge));
    if (!bridge) return KC_REDP2P_ENOMEM;
    if (kc_redp2p_mutex_init(&bridge->mutex) != KC_REDP2P_OK) {
        free(bridge);
        return KC_REDP2P_EIO;
    }
    bridge->channel = options->channel;
    bridge->protocol = options->protocol;
    bridge->role = options->role;
    bridge->endpoint.port = options->role == KC_REDP2P_BRIDGE_LISTEN ?
        options->local_port : options->service_port;

    memset(&net_options, 0, sizeof(net_options));
    net_options.protocol = options->protocol == KC_REDP2P_TCP ?
        KC_NETL_TCP : KC_NETL_UDP;
    if (options->role == KC_REDP2P_BRIDGE_LISTEN) {
        net_options.host = options->local_host ?
            options->local_host : "127.0.0.1";
        net_options.port = options->local_port;
        net_options.max_pending_connections = &pending;
        snprintf(bridge->endpoint.host, sizeof(bridge->endpoint.host), "%s",
            net_options.host);
    } else {
        net_options.host = options->service_host;
        net_options.port = options->service_port;
        snprintf(bridge->endpoint.host, sizeof(bridge->endpoint.host), "%s",
            net_options.host ? net_options.host : "");
        bridge->connected = 1;
    }
    if (!net_options.host || !net_options.port) {
        rc = KC_REDP2P_EINVAL;
        goto fail;
    }
    rc = kc_netl_open(&bridge->net, &net_options,
        bridge_local_receive, bridge_local_disconnect, NULL, bridge);
    if (rc != KC_NETL_OK) {
        rc = KC_REDP2P_EIO;
        goto fail;
    }
    kc_redp2p_channel_set_receive(bridge->channel,
        bridge_channel_receive, bridge);
    *out = bridge;
    return KC_REDP2P_OK;

fail:
    kc_redp2p_mutex_destroy(&bridge->mutex);
    free(bridge);
    return rc;
}

/**
 * Handles kc_redp2p_bridge_endpoint.
 * @return Function result.
 */
const kc_redp2p_endpoint_t *kc_redp2p_bridge_endpoint(
    const kc_redp2p_bridge_t *bridge)
{
    return bridge ? &bridge->endpoint : NULL;
}

/**
 * Handles kc_redp2p_bridge_connected.
 * @return Function result.
 */
int kc_redp2p_bridge_connected(const kc_redp2p_bridge_t *bridge)
{
    int value;

    if (!bridge) return 0;
    kc_redp2p_mutex_lock((kc_redp2p_mutex_t *)&bridge->mutex);
    value = bridge->connected;
    kc_redp2p_mutex_unlock((kc_redp2p_mutex_t *)&bridge->mutex);
    return value;
}

/**
 * Handles kc_redp2p_bridge_close.
 * @return None.
 */
void kc_redp2p_bridge_close(kc_redp2p_bridge_t *bridge)
{
    if (!bridge) return;
    kc_redp2p_channel_set_receive(bridge->channel, NULL, NULL);
    kc_netl_close(bridge->net);
    kc_redp2p_mutex_destroy(&bridge->mutex);
    free(bridge);
}
