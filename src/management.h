/**
 * management.h - Local role administration.
 * Summary: Coordinate instance discovery and contract mutations.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_MANAGEMENT_H
#define REDP2P_MANAGEMENT_H

#include "ownership.h"

#define REDP2P_LOCAL_PATH 4096u
#define REDP2P_INSTANCE_PREFIX "instance-"

typedef struct {
    char directory[REDP2P_LOCAL_PATH];
    char endpoint[KC_REDP2P_ENDPOINT_MAX + 1];
    uint8_t generation[16];
    uint8_t previous[16];
    void *owner;
    void *gate;
} redp2p_instance;

typedef struct {
    const char *directory;
    char address[KC_REDP2P_ADDRESS_MAX + 1];
    char gate[80];
    char live[80];
    char request[80];
    char close_request[80];
    void *holder;
} redp2p_role_guard;

/**
 * Format the numeric listening endpoint, including its actual port.
 * @return Public status.
 */
int redp2p_endpoint_format(const char *host, uint16_t port,
    char out[KC_REDP2P_ENDPOINT_MAX + 1]);

/**
 * Resolve the persistent index directory for a local listening endpoint.
 * @return Public status.
 */
int redp2p_instance_path(const char *endpoint,
    char out[REDP2P_LOCAL_PATH]);

/**
 * Initialize one endpoint-owned store and take its runtime lock.
 * @return Public status.
 */
int redp2p_instance_open(redp2p_instance *instance, kc_pact_t **trust,
    const char *host, uint16_t port);

/**
 * Publish instance readiness after all network and storage setup succeeds.
 * @return Public status.
 */
int redp2p_instance_ready(redp2p_instance *instance);

/**
 * Release the stable startup gate after publishing readiness.
 * @return void.
 */
void redp2p_instance_started(redp2p_instance *instance);

/**
 * Check for an authenticated local shutdown request.
 * @return Public status; NOT_FOUND means shutdown was requested.
 */
int redp2p_instance_stop_requested(const redp2p_instance *instance);

/**
 * Remove runtime registration and release ownership.
 * @return void.
 */
void redp2p_instance_close(redp2p_instance *instance);

/**
 * Dispatch at most one local request on the registry-owning worker.
 * @return Public status.
 */
int redp2p_instance_service(redp2p_instance *instance,
    redp2p_owners *owners, int (*live)(const char *, void *),
    int (*remove)(const char *, void *), void *context);

/**
 * Canonicalize a local publication address.
 * @return Public status.
 */
int redp2p_role_address(const char *id, const char *authority,
    char out[KC_REDP2P_ADDRESS_MAX + 1]);

/**
 * Register a live role runtime against its canonical address.
 * @return Public status.
 */
int redp2p_role_guard_open(redp2p_role_guard *guard,
    const char *directory, int role, const char *address);

/**
 * Detect a pending coordinated revocation.
 * @return Public status; NOT_FOUND when a deletion was requested.
 */
int redp2p_role_guard_status(const redp2p_role_guard *guard);

/**
 * Release a live runtime registration after its resources close.
 * @return void.
 */
void redp2p_role_guard_close(redp2p_role_guard *guard);

/**
 * Acquire the publisher admission lock, shared with local management.
 * @return Public status.
 */
int redp2p_publisher_guard(const char *directory, void **out);

#endif
