/**
 * transport.h - Private shared UDP transport.
 * Summary: Own one bound UDP socket with optional borrowed STUN.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_TRANSPORT_H
#define REDP2P_TRANSPORT_H

#include "libredp2p.h"
#include "rate.h"
#include "wake.h"

#define REDP2P_UDP_MAX 65507u
#define REDP2P_UDP_QUEUE 256u
#define REDP2P_UDP_QUEUE_BYTES (1024u * 1024u)
#define REDP2P_UDP_HOST 128u

typedef struct redp2p_direct redp2p_direct;

typedef struct {
    char host[REDP2P_UDP_HOST];
    uint16_t port;
} redp2p_udp_endpoint;

/**
 * Receive one untrusted non-STUN datagram on the owning runtime.
 * The endpoint and data are borrowed for this callback only.
 * The callback must not close or recursively service the transport.
 * @return void.
 */
typedef void (*redp2p_datagram_fn)(const redp2p_udp_endpoint *source,
    const void *data, size_t size, void *context);

/**
 * Bind one persistent UDP socket, optionally starting a STUN transaction.
 * A NULL host selects the IPv4 wildcard; zero port is assigned by the OS.
 * The STUN authority must resolve to the same family as the bound socket.
 * All operations are serialized by the owning runtime.
 * @return Status.
 */
int redp2p_direct_open(redp2p_direct **out, const char *host, uint16_t port,
    const char *stun, unsigned timeout);

/**
 * Borrow an owner notification until the transport worker is joined.
 * Set on the owner before steady service, including queued early input.
 * @return void.
 */
void redp2p_direct_set_wake(redp2p_direct *direct, redp2p_wake *wake);

/**
 * Return the next mapping maintenance or pending STUN poll deadline.
 * Call on the owner after servicing and maintaining the mapping.
 * @return Absolute deadline or UINT64_MAX when disabled.
 */
uint64_t redp2p_direct_deadline(const redp2p_direct *direct, uint64_t now);

/**
 * Start authenticated private STUN on the already bound UDP socket.
 * Copies the credential into the borrowed libstun client.
 * @return Status. Replaces and retires the old mapping transaction.
 */
int redp2p_direct_authorize(redp2p_direct *direct, const char *host,
    uint16_t port, const char *username, const uint8_t key[32],
    unsigned timeout);

/**
 * Stop STUN transactions without closing the underlying UDP socket.
 * @return void.
 */
void redp2p_direct_revoke(redp2p_direct *direct);

/**
 * Copy the verified numeric local endpoint.
 * @return Status.
 */
int redp2p_direct_local(const redp2p_direct *direct,
    redp2p_udp_endpoint *endpoint);

/**
 * Queue one datagram to an explicit destination on the bound socket.
 * @return Status.
 */
int redp2p_direct_send(redp2p_direct *direct,
    const redp2p_udp_endpoint *destination, const void *data, size_t size);

/**
 * Queue a datagram with the owning route's absolute monotonic deadline.
 * The transport worker discards output that expires before socket send.
 * @return Status.
 */
int redp2p_direct_send_until(redp2p_direct *direct,
    const redp2p_udp_endpoint *destination, const void *data, size_t size,
    uint64_t expires);

/**
 * Admit and queue a protected path-check datagram through shared budgets.
 * Charge every attempted queue operation, including backpressure failures.
 * A nonzero monotonic deadline bounds the actual socket transmission.
 * @return Status; EBUSY indicates exhausted temporary or lifetime credit.
 */
int redp2p_direct_probe(redp2p_direct *direct,
    const redp2p_udp_endpoint *destination, const void *data, size_t size,
    redp2p_probe_attempt *attempt, const char *identity,
    uint64_t expires);

/**
 * Query the current bounded ingress queue length without draining it.
 * @return Queued datagram count.
 */
size_t redp2p_direct_pending(redp2p_direct *direct);

/**
 * Drive STUN and dispatch a bounded batch of untrusted datagrams.
 * NULL receive drops non-STUN traffic. STUN status is queried separately.
 * @return Transport status.
 */
int redp2p_direct_service(redp2p_direct *direct,
    redp2p_datagram_fn receive, void *context);

/**
 * Drive only STUN while leaving queued peer traffic for the owning runtime.
 * @return Transport status.
 */
int redp2p_direct_service_mapping(redp2p_direct *direct);

/**
 * Copy the current server-reflexive endpoint.
 * @return OK, NOT_FOUND while disabled or pending, or a mapping error.
 */
int redp2p_direct_mapping(const redp2p_direct *direct,
    redp2p_udp_endpoint *endpoint);

/**
 * Start another mapping transaction without rebinding the socket.
 * @return Status.
 */
int redp2p_direct_refresh(redp2p_direct *direct, unsigned timeout);

/**
 * Send one STUN Binding Indication through the existing socket.
 * @return Status.
 */
int redp2p_direct_keepalive(redp2p_direct *direct);

/**
 * Schedule mapping refresh and keepalive after servicing the transport.
 * Use monotonic milliseconds. Retain the last successful mapping during
 * refresh; remove it on failure and retry without closing the socket.
 * The owner calls this periodically, without blocking or rebinding.
 * @return OK with a mapping, NOT_FOUND, or the last mapping error.
 */
int redp2p_direct_maintain(redp2p_direct *direct, uint64_t now,
    redp2p_udp_endpoint *endpoint);

/**
 * Join the socket worker and release all transport resources.
 * @return void.
 */
void redp2p_direct_close(redp2p_direct *direct);

#endif
