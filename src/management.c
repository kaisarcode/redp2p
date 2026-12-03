/**
 * management.c - Local role administration.
 * Summary: Isolate index instances and coordinate local contract deletion.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "management.h"
#include "index-client.h"
#include "entropy.h"
#include "registration.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <time.h>
#endif

#define INSTANCE_LOCK ".index-owner.lock"
#define INSTANCE_ENDPOINT ".index-endpoint"
#define INSTANCE_LIVE ".index-live"
#define INSTANCE_ADMIN ".index-admin.lock"
#define INSTANCE_REQUEST ".index-request"
#define INSTANCE_REPLY ".index-reply"
#define INSTANCE_CLOSE ".index-close"
#define INSTANCE_GATE_PREFIX ".index-gate-"
#define INSTANCE_DELETE_PREFIX ".index-delete-"
#define REQUEST_SIZE (37u + KC_REDP2P_ID_MAX + 1u)
#define REPLY_HEAD 44u
#define ENTRY_SIZE (KC_REDP2P_ID_MAX + 3u)
#define ADMIN_PING 1u
#define ADMIN_LIST 2u
#define ADMIN_DELETE 3u
#define ADMIN_CLOSE 4u
#define ADMIN_PURGE 5u
#define WAIT_STEPS 4000u

/**
 * Yield while another local owner makes progress.
 * @return void.
 */
static void pause_local(void) {
#ifdef _WIN32
    Sleep(10);
#else
    struct timespec delay = {0, 10000000};
    nanosleep(&delay, NULL);
#endif
}

/**
 * Acquire a bounded local mutation lock without blocking indefinitely.
 * @return Public status.
 */
static int wait_lock(const char *directory, const char *name, int shared,
    void **out) {
    for (unsigned i = 0; i < WAIT_STEPS; ++i) {
        int rc = redp2p_local_lock(directory, name, shared, out);
        if (rc != KC_REDP2P_EBUSY) return rc;
        pause_local();
    }
    return KC_REDP2P_ETIMEOUT;
}

/**
 * Canonicalize a numeric address and retain the explicit local port.
 * @return Public status.
 */
int redp2p_endpoint_format(const char *host, uint16_t port,
    char out[KC_REDP2P_ENDPOINT_MAX + 1]) {
    uint8_t bytes[16];
    char numeric[64];
    if (!host || !*host || !port || !out) return KC_REDP2P_EINVAL;
    int family = strchr(host, ':') ? AF_INET6 : AF_INET;
    if (inet_pton(family, host, bytes) != 1 ||
        !inet_ntop(family, bytes, numeric, sizeof(numeric)))
        return KC_REDP2P_EINVAL;
    int n = snprintf(out, KC_REDP2P_ENDPOINT_MAX + 1,
        family == AF_INET6 ? "[%s]:%u" : "%s:%u", numeric,
        (unsigned)port);
    return n > 0 && n <= KC_REDP2P_ENDPOINT_MAX ?
        KC_REDP2P_OK : KC_REDP2P_EINVAL;
}

/**
 * Parse an explicit local endpoint and normalize its numeric host.
 * @return Public status.
 */
static int endpoint_normalize(const char *input,
    char out[KC_REDP2P_ENDPOINT_MAX + 1]) {
    redp2p_index_target target;
    if (!input || strstr(input, "://") || !strchr(input, ':') ||
        (input[0] == '[' && (!strchr(input, ']') ||
            strchr(input, ']')[1] != ':')) ||
        redp2p_index_target_init(&target, input, 0)) return KC_REDP2P_EINVAL;
    int rc = redp2p_endpoint_format(target.host, target.port, out);
    if (!rc) return rc;
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) return KC_REDP2P_ENET;
#endif
    struct addrinfo hints = {0}, *addresses = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (!getaddrinfo(target.host, NULL, &hints, &addresses)) {
        for (struct addrinfo *item = addresses; item; item = item->ai_next) {
            char host[64];
            const void *bytes = NULL;
            if (item->ai_family == AF_INET)
                bytes = &((struct sockaddr_in *)item->ai_addr)->sin_addr;
            else if (item->ai_family == AF_INET6)
                bytes = &((struct sockaddr_in6 *)item->ai_addr)->sin6_addr;
            if (bytes && inet_ntop(item->ai_family, bytes, host,
                sizeof(host))) {
                rc = redp2p_endpoint_format(host, target.port, out);
                if (!rc) break;
            }
        }
        freeaddrinfo(addresses);
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return rc;
}

/**
 * Encode an endpoint without filesystem separators or reserved characters.
 * @return Public status.
 */
int redp2p_instance_path(const char *endpoint,
    char out[REDP2P_LOCAL_PATH]) {
    char root[REDP2P_LOCAL_PATH], normalized[KC_REDP2P_ENDPOINT_MAX + 1];
    char key[2 * KC_REDP2P_ENDPOINT_MAX + 1];
    const char hex[] = "0123456789abcdef";
    int rc = endpoint_normalize(endpoint, normalized);
    if (rc) return rc;
    rc = redp2p_store_directory("redp2p-index", root, sizeof(root));
    if (rc) return rc;
    size_t n = strlen(normalized);
    for (size_t i = 0; i < n; ++i) {
        unsigned char ch = (unsigned char)normalized[i];
        key[2 * i] = hex[ch >> 4];
        key[2 * i + 1] = hex[ch & 15];
    }
    key[2 * n] = 0;
    int written = snprintf(out, REDP2P_LOCAL_PATH, "%s/%s%s",
        root, REDP2P_INSTANCE_PREFIX, key);
    return written > 0 && (size_t)written < REDP2P_LOCAL_PATH ?
        KC_REDP2P_OK : KC_REDP2P_ESTORE;
}

/**
 * Read a private exact endpoint registration.
 * @return Public status; NOT_FOUND for an uninitialized instance.
 */
static int known_instance(const char *directory, const char *endpoint) {
    char saved[KC_REDP2P_ENDPOINT_MAX + 2] = {0};
    size_t size = 0;
    int rc = redp2p_local_read(directory, INSTANCE_ENDPOINT, saved,
        sizeof(saved), &size);
    if (rc) return rc;
    if (!size) return KC_REDP2P_NOT_FOUND;
    return size == strlen(endpoint) && !memcmp(saved, endpoint, size) ?
        KC_REDP2P_OK : KC_REDP2P_ESTORE;
}

/**
 * Derive stable gate and deletion marker names outside the removable store.
 * @return Public status.
 */
static int instance_names(const char *directory, char gate[128],
    char marker[128], const char **name) {
    const char *child = strrchr(directory, '/');
    if (!child || strncmp(++child, REDP2P_INSTANCE_PREFIX,
        sizeof(REDP2P_INSTANCE_PREFIX) - 1)) return KC_REDP2P_EINVAL;
    const char *key = child + sizeof(REDP2P_INSTANCE_PREFIX) - 1;
    int n = snprintf(gate, 128, "%s%s", INSTANCE_GATE_PREFIX, key);
    int k = snprintf(marker, 128, "%s%s", INSTANCE_DELETE_PREFIX, key);
    if (n <= 0 || n >= 124 || k <= 0 || k >= 124)
        return KC_REDP2P_ESTORE;
    *name = child;
    return KC_REDP2P_OK;
}

/**
 * Check the exact endpoint of a durable deletion or shutdown request.
 * @return Public status; NOT_FOUND means a request is present.
 */
static int endpoint_request(const char *directory, const char *name,
    const char *endpoint) {
    char saved[KC_REDP2P_ENDPOINT_MAX + 2] = {0};
    size_t size = 0;
    int rc = redp2p_local_read(directory, name, saved, sizeof(saved), &size);
    if (rc || !size) return rc;
    return size == strlen(endpoint) && !memcmp(saved, endpoint, size) ?
        KC_REDP2P_NOT_FOUND : KC_REDP2P_ESTORE;
}

/**
 * Ensure that the index parent exists before locking stable coordination.
 * @return Public status.
 */
static int ensure_parent(const char *root) {
    int rc = redp2p_local_secure(root);
    if (rc != KC_REDP2P_NOT_FOUND) return rc;
    kc_pact_t *parent = NULL;
    if (kc_pact_init_path(&parent, root)) return KC_REDP2P_ESTORE;
    kc_pact_close(parent);
    return redp2p_local_secure(root);
}

/**
 * Stop a live index and wait until the exact store is exclusively idle.
 * The caller holds the stable endpoint gate throughout the operation.
 * @return Public status.
 */
static int shutdown_instance(const char *directory, const char *endpoint) {
    void *owner = NULL;
    int rc = redp2p_local_lock(directory, INSTANCE_LOCK, 0, &owner);
    if (rc == KC_REDP2P_EBUSY) {
        rc = redp2p_local_write(directory, INSTANCE_CLOSE, endpoint,
            strlen(endpoint));
        if (!rc) rc = wait_lock(directory, INSTANCE_LOCK, 0, &owner);
    }
    if (!rc) rc = redp2p_local_remove(directory, INSTANCE_CLOSE);
    redp2p_owner_unlock(owner);
    return rc;
}

/**
 * Complete a durably committed full deletion under the stable gate.
 * @return Public status.
 */
static int finish_deletion(const char *root, const char *directory,
    const char *name, const char *marker, const char *endpoint) {
    int rc = redp2p_local_check(directory);
    if (!rc) rc = shutdown_instance(directory, endpoint);
    if (rc == KC_REDP2P_NOT_FOUND) rc = KC_REDP2P_OK;
    if (!rc) rc = redp2p_local_purge(root, name);
    if (!rc) rc = redp2p_local_remove(root, marker);
    return rc;
}

/**
 * Open a store dedicated to the actual bound endpoint.
 * @return Public status.
 */
int redp2p_instance_open(redp2p_instance *instance, kc_pact_t **trust,
    const char *host, uint16_t port) {
    if (!instance || !trust) return KC_REDP2P_EINVAL;
    *trust = NULL;
    int rc = redp2p_endpoint_format(host, port, instance->endpoint);
    if (!rc) rc = redp2p_instance_path(instance->endpoint,
        instance->directory);
    char root[REDP2P_LOCAL_PATH], gate[128], marker[128];
    const char *name = NULL;
    if (!rc) rc = redp2p_store_directory("redp2p-index", root, sizeof(root));
    if (!rc) rc = instance_names(instance->directory, gate, marker, &name);
    if (!rc) rc = ensure_parent(root);
    if (!rc) rc = wait_lock(root, gate, 0, &instance->gate);
    if (!rc) {
        int status = endpoint_request(root, marker, instance->endpoint);
        if (status == KC_REDP2P_NOT_FOUND)
            rc = finish_deletion(root, instance->directory, name, marker,
                instance->endpoint);
        else rc = status;
    }
    if (!rc && kc_pact_init_path(trust, instance->directory))
        rc = KC_REDP2P_ESTORE;
    if (!rc) rc = redp2p_local_secure(instance->directory);
    if (!rc) rc = redp2p_local_lock(instance->directory, INSTANCE_LOCK,
        0, &instance->owner);
    if (rc) return rc;
    rc = redp2p_local_remove(instance->directory, INSTANCE_LIVE);
    if (!rc) rc = redp2p_local_remove(instance->directory, INSTANCE_REQUEST);
    if (!rc) rc = redp2p_local_remove(instance->directory, INSTANCE_REPLY);
    if (!rc) rc = redp2p_local_remove(instance->directory, INSTANCE_CLOSE);
    if (!rc) {
        int status = known_instance(instance->directory, instance->endpoint);
        if (status != KC_REDP2P_NOT_FOUND) rc = status;
    }
    return rc;
}

/**
 * Publish a fresh per-runtime generation and the durable endpoint.
 * @return Public status.
 */
int redp2p_instance_ready(redp2p_instance *instance) {
    if (!instance || !instance->owner) return KC_REDP2P_EINVAL;
    int rc = redp2p_stun_random(instance->generation,
        sizeof(instance->generation));
    if (!rc) rc = redp2p_local_write(instance->directory, INSTANCE_ENDPOINT,
        instance->endpoint, strlen(instance->endpoint));
    if (!rc) rc = redp2p_local_write(instance->directory, INSTANCE_LIVE,
        instance->generation, sizeof(instance->generation));
    return rc;
}

/**
 * Allow administrative operations only after startup is fully published.
 * @return void.
 */
void redp2p_instance_started(redp2p_instance *instance) {
    if (!instance) return;
    redp2p_owner_unlock(instance->gate);
    instance->gate = NULL;
}

/**
 * Check whether the selected live owner must gracefully stop.
 * @return Public status; NOT_FOUND means shutdown was requested.
 */
int redp2p_instance_stop_requested(const redp2p_instance *instance) {
    if (!instance || !instance->owner) return KC_REDP2P_EINVAL;
    return endpoint_request(instance->directory, INSTANCE_CLOSE,
        instance->endpoint);
}

/**
 * Remove live registration while still holding exclusive ownership.
 * @return void.
 */
void redp2p_instance_close(redp2p_instance *instance) {
    if (!instance) return;
    if (instance->owner) {
        redp2p_local_remove(instance->directory, INSTANCE_LIVE);
        redp2p_local_remove(instance->directory, INSTANCE_REQUEST);
        redp2p_local_remove(instance->directory, INSTANCE_REPLY);
        redp2p_owner_unlock(instance->owner);
        instance->owner = NULL;
    }
    redp2p_instance_started(instance);
}

/**
 * Encode an unsigned administrative wire integer.
 * @return void.
 */
static void put32(uint8_t *out, uint32_t n) {
    for (unsigned i = 0; i < 4; ++i)
        out[i] = (uint8_t)(n >> (24 - 8 * i));
}

/**
 * Decode an unsigned administrative wire integer.
 * @return Decoded value.
 */
static uint32_t get32(const uint8_t *in) {
    uint32_t n = 0;
    for (unsigned i = 0; i < 4; ++i) n = (n << 8) | in[i];
    return n;
}

/**
 * Execute a local administrative request on the owning index worker.
 * @return Public status.
 */
int redp2p_instance_service(redp2p_instance *instance,
    redp2p_owners *owners, int (*live)(const char *, void *),
    int (*remove)(const char *, void *), void *context) {
    uint8_t request[REQUEST_SIZE + 1] = {0};
    size_t length = 0;
    int rc = redp2p_local_read(instance->directory, INSTANCE_REQUEST,
        request, sizeof(request), &length);
    if (rc || !length) return rc;
    if (length != REQUEST_SIZE || memcmp(request, "RMA1", 4) ||
        memcmp(request + 4, instance->generation, 16) ||
        !memcmp(request + 20, instance->previous, 16)) return KC_REDP2P_OK;
    uint8_t op = request[36];
    const char *id = (const char *)request + 37;
    char canonical[KC_REDP2P_ID_MAX + 1];
    kc_redp2p_identity_entry_t *items = NULL;
    size_t count = 0;
    int status = KC_REDP2P_EINVAL;
    if (op == ADMIN_PING && !*id) status = KC_REDP2P_OK;
    else if (op == ADMIN_LIST && !*id)
        status = redp2p_owners_snapshot(owners, live, context, &items,
            &count);
    else if (op == ADMIN_DELETE &&
        memchr(id, 0, KC_REDP2P_ID_MAX + 1) &&
        !redp2p_id_normalize(canonical, id, strlen(id)) &&
        !strcmp(canonical, id)) status = remove(id, context);
    size_t size = REPLY_HEAD + count * ENTRY_SIZE;
    uint8_t *reply = calloc(1, size);
    if (!reply) {
        free(items);
        return KC_REDP2P_ENOMEM;
    }
    memcpy(reply, "RMR1", 4);
    memcpy(reply + 4, request + 4, 32);
    put32(reply + 36, (uint32_t)(status + 32));
    put32(reply + 40, (uint32_t)count);
    for (size_t i = 0; i < count; ++i) {
        uint8_t *entry = reply + REPLY_HEAD + i * ENTRY_SIZE;
        memcpy(entry, items[i].id, KC_REDP2P_ID_MAX + 1);
        entry[KC_REDP2P_ID_MAX + 1] = items[i].online;
        entry[KC_REDP2P_ID_MAX + 2] = items[i].vip;
    }
    memcpy(instance->previous, request + 20, sizeof(instance->previous));
    rc = redp2p_local_write(instance->directory, INSTANCE_REPLY, reply, size);
    free(reply);
    free(items);
    return rc;
}

/**
 * Decode an exact reply correlated to the current runtime and request.
 * @return Public status; NOT_FOUND means no matching reply yet.
 */
static int decode_reply(const uint8_t *reply, size_t length,
    const uint8_t *request, kc_redp2p_identity_entry_t **out, size_t *count,
    int *matched) {
    *matched = 0;
    if (!length) return KC_REDP2P_OK;
    if (length < REPLY_HEAD || memcmp(reply, "RMR1", 4))
        return KC_REDP2P_EPROTO;
    if (memcmp(reply + 4, request + 4, 32)) return KC_REDP2P_OK;
    *matched = 1;
    uint32_t encoded = get32(reply + 36), n = get32(reply + 40);
    if (encoded < 18 || encoded > 33 || n > REDP2P_STORE_KEYS ||
        length != REPLY_HEAD + (size_t)n * ENTRY_SIZE ||
        (encoded != 32 && n) || (n && (!out || !count)))
        return KC_REDP2P_EPROTO;
    if (encoded != 32) return (int)encoded - 32;
    if (!n) return KC_REDP2P_OK;
    kc_redp2p_identity_entry_t *items = calloc(n, sizeof(*items));
    if (!items) return KC_REDP2P_ENOMEM;
    for (size_t i = 0; i < n; ++i) {
        const uint8_t *entry = reply + REPLY_HEAD + i * ENTRY_SIZE;
        char id[KC_REDP2P_ID_MAX + 1];
        if (!memchr(entry, 0, sizeof(id)) ||
            redp2p_id_normalize(id, (const char *)entry,
                strlen((const char *)entry)) ||
            strcmp(id, (const char *)entry) ||
            entry[sizeof(id)] > 1 || entry[sizeof(id) + 1] > 1 ||
            (i && strcmp(items[i - 1].id, id) >= 0)) {
            free(items);
            return KC_REDP2P_EPROTO;
        }
        strcpy(items[i].id, id);
        items[i].online = entry[sizeof(id)];
        items[i].vip = entry[sizeof(id) + 1];
    }
    *out = items;
    *count = n;
    return KC_REDP2P_OK;
}

/**
 * Deliver one bounded local request to a currently locked index instance.
 * @return Public status.
 */
static int online_request(const char *directory, uint8_t op, const char *id,
    kc_redp2p_identity_entry_t **out, size_t *count) {
    void *guard = NULL;
    int rc = wait_lock(directory, INSTANCE_ADMIN, 0, &guard);
    if (rc) return rc;
    uint8_t request[REQUEST_SIZE] = {0}, generation[17] = {0};
    size_t size = 0;
    rc = redp2p_local_read(directory, INSTANCE_LIVE, generation,
        sizeof(generation), &size);
    if (!rc && size != 16) rc = KC_REDP2P_EBUSY;
    if (!rc) {
        memcpy(request, "RMA1", 4);
        memcpy(request + 4, generation, 16);
        rc = redp2p_stun_random(request + 20, 16);
    }
    request[36] = op;
    if (id) strcpy((char *)request + 37, id);
    size_t capacity = REPLY_HEAD + REDP2P_STORE_KEYS * ENTRY_SIZE + 1;
    uint8_t *reply = !rc ? malloc(capacity) : NULL;
    if (!rc && !reply) rc = KC_REDP2P_ENOMEM;
    if (!rc) rc = redp2p_local_write(directory, INSTANCE_REQUEST,
        request, sizeof(request));
    int matched = 0;
    for (unsigned i = 0; !rc && !matched && i < WAIT_STEPS; ++i) {
        rc = redp2p_local_read(directory, INSTANCE_REPLY, reply,
            capacity, &size);
        if (!rc) rc = decode_reply(reply, size, request, out, count,
            &matched);
        if (rc || matched) break;
        void *owner = NULL;
        int held = redp2p_local_lock(directory, INSTANCE_LOCK, 0, &owner);
        if (!held) {
            redp2p_owner_unlock(owner);
            rc = KC_REDP2P_ECLOSED;
        } else if (held != KC_REDP2P_EBUSY) rc = held;
        if (!rc) pause_local();
    }
    if (!rc && !matched) rc = KC_REDP2P_ETIMEOUT;
    redp2p_local_remove(directory, INSTANCE_REQUEST);
    free(reply);
    redp2p_owner_unlock(guard);
    return rc;
}

/**
 * Restore an offline index under the same exclusive ownership discipline.
 * @return Public status.
 */
static int offline_request(const char *directory, void *owner, uint8_t op,
    const char *id, kc_redp2p_identity_entry_t **out, size_t *count) {
    kc_pact_t *trust = NULL;
    redp2p_reservation *reserved = NULL;
    kc_redp2p_vip_t *vips = NULL;
    redp2p_owners *owners = NULL;
    size_t n = 0;
    int rc = kc_pact_init_path(&trust, directory) ?
        KC_REDP2P_ESTORE : KC_REDP2P_OK;
    if (!rc) rc = redp2p_reservations_load(owner, &reserved, &n,
        REDP2P_STORE_KEYS);
    if (!rc && n) {
        vips = calloc(n, sizeof(*vips));
        if (!vips) rc = KC_REDP2P_ENOMEM;
        else for (size_t i = 0; i < n; ++i) {
            vips[i].id = reserved[i].id;
            vips[i].pass = reserved[i].pass;
        }
    }
    if (!rc) rc = redp2p_owners_open(&owners, trust, vips, n,
        REDP2P_STORE_KEYS, 0);
    if (!rc && op == ADMIN_LIST)
        rc = redp2p_owners_snapshot(owners, NULL, NULL, out, count);
    else if (!rc && op == ADMIN_DELETE) {
        redp2p_contract item;
        rc = redp2p_owners_find(owners, id, &item);
        if (!rc) rc = redp2p_owners_revoke(owners, item.uid);
    }
    redp2p_owners_close(owners);
    if (reserved) {
        volatile uint8_t *bytes = (volatile uint8_t *)reserved;
        for (size_t i = 0; i < n * sizeof(*reserved); ++i) bytes[i] = 0;
    }
    free(reserved);
    free(vips);
    kc_pact_close(trust);
    return rc;
}

/**
 * Route management to a live owner or its exclusively locked offline store.
 * @return Public status.
 */
static int index_request(const char *input, uint8_t op, const char *id,
    kc_redp2p_identity_entry_t **out, size_t *count) {
    char endpoint[KC_REDP2P_ENDPOINT_MAX + 1], directory[REDP2P_LOCAL_PATH];
    char root[REDP2P_LOCAL_PATH], gate[128], marker[128];
    const char *name = NULL;
    int rc = endpoint_normalize(input, endpoint);
    if (!rc) rc = redp2p_store_directory("redp2p-index", root, sizeof(root));
    if (!rc) rc = redp2p_local_check(root);
    if (!rc) rc = redp2p_instance_path(endpoint, directory);
    if (!rc) rc = instance_names(directory, gate, marker, &name);
    if (rc) return rc;
    void *stable = NULL, *owner = NULL;
    rc = wait_lock(root, gate, 0, &stable);
    if (rc) return rc;
    int pending = endpoint_request(root, marker, endpoint);
    if (pending == KC_REDP2P_NOT_FOUND) {
        rc = finish_deletion(root, directory, name, marker, endpoint);
        if (!rc && op != ADMIN_PURGE) rc = KC_REDP2P_NOT_FOUND;
        goto done;
    }
    rc = pending;
    if (!rc) rc = known_instance(directory, endpoint);
    if (rc) goto done;
    if (op == ADMIN_PURGE) {
        rc = redp2p_local_write(root, marker, endpoint, strlen(endpoint));
        if (!rc) rc = finish_deletion(root, directory, name, marker, endpoint);
    } else if (op == ADMIN_CLOSE) {
        rc = shutdown_instance(directory, endpoint);
    } else {
        rc = redp2p_local_lock(directory, INSTANCE_LOCK, 0, &owner);
        if (rc == KC_REDP2P_EBUSY)
            rc = online_request(directory, op, id, out, count);
        else if (!rc) rc = op == ADMIN_PING ? KC_REDP2P_NOT_FOUND :
            offline_request(directory, owner, op, id, out, count);
    }
done:
    redp2p_owner_unlock(owner);
    redp2p_owner_unlock(stable);
    return rc;
}

/**
 * Decode a canonical instance directory name without inspecting its store.
 * @return Public status.
 */
static int instance_endpoint(const char *name,
    char endpoint[KC_REDP2P_ENDPOINT_MAX + 1]) {
    const char *key = name + sizeof(REDP2P_INSTANCE_PREFIX) - 1;
    const char hex[] = "0123456789abcdef";
    size_t length = strlen(key);
    if (!length || length % 2 || length / 2 > KC_REDP2P_ENDPOINT_MAX)
        return KC_REDP2P_ESTORE;
    for (size_t i = 0; i < length / 2; ++i) {
        const char *hi = strchr(hex, key[2 * i]);
        const char *lo = strchr(hex, key[2 * i + 1]);
        if (!hi || !lo || (hi == hex && lo == hex)) return KC_REDP2P_ESTORE;
        endpoint[i] = (char)((hi - hex) * 16 + (lo - hex));
    }
    endpoint[length / 2] = 0;
    char canonical[KC_REDP2P_ENDPOINT_MAX + 1];
    return !endpoint_normalize(endpoint, canonical) &&
        !strcmp(endpoint, canonical) ? KC_REDP2P_OK : KC_REDP2P_ESTORE;
}

/**
 * Compare numeric listening endpoint strings.
 * @return Lexical ordering.
 */
static int compare_instance(const void *a, const void *b) {
    const kc_redp2p_instance_entry_t *left = a, *right = b;
    return strcmp(left->endpoint, right->endpoint);
}

/**
 * Enumerate only registered instances that respond from their live owner.
 * @return Public status.
 */
int kc_redp2p_index_instances(kc_redp2p_instance_entry_t **out,
    size_t *count) {
    if (!out || !count) return KC_REDP2P_EINVAL;
    *out = NULL;
    *count = 0;
    char root[REDP2P_LOCAL_PATH];
    int rc = redp2p_store_directory("redp2p-index", root, sizeof(root));
    char (*names)[256] = NULL;
    size_t n = 0;
    if (!rc) rc = redp2p_local_names(root, REDP2P_INSTANCE_PREFIX, &names,
        &n);
    if (rc) return rc;
    kc_redp2p_instance_entry_t *items = n ? calloc(n, sizeof(*items)) : NULL;
    if (n && !items) rc = KC_REDP2P_ENOMEM;
    size_t used = 0;
    for (size_t i = 0; i < n && !rc; ++i) {
        char endpoint[KC_REDP2P_ENDPOINT_MAX + 1];
        rc = instance_endpoint(names[i], endpoint);
        if (rc) break;
        int status = index_request(endpoint, ADMIN_PING, NULL, NULL, NULL);
        if (status == KC_REDP2P_NOT_FOUND || status == KC_REDP2P_ECLOSED ||
            status == KC_REDP2P_EBUSY || status == KC_REDP2P_ETIMEOUT)
            continue;
        if (status) rc = status;
        else strcpy(items[used++].endpoint, endpoint);
    }
    free(names);
    if (rc || !used) free(items);
    else {
        qsort(items, used, sizeof(*items), compare_instance);
        *out = items;
        *count = used;
    }
    return rc;
}

/**
 * List retained identities from the selected local instance.
 * @return Public status.
 */
int kc_redp2p_index_contracts(const char *endpoint,
    kc_redp2p_identity_entry_t **out, size_t *count) {
    if (!out || !count) return KC_REDP2P_EINVAL;
    *out = NULL;
    *count = 0;
    return index_request(endpoint, ADMIN_LIST, NULL, out, count);
}

/**
 * Delete one exact index owner while retaining a reserved VIP name.
 * @return Public status.
 */
int kc_redp2p_index_delete(const char *endpoint, const char *id) {
    char canonical[KC_REDP2P_ID_MAX + 1];
    if (!id || redp2p_id_normalize(canonical, id, strlen(id)))
        return KC_REDP2P_EINVAL;
    return index_request(endpoint, ADMIN_DELETE, canonical, NULL, NULL);
}

/**
 * Close the selected index without revoking persistent ownership.
 * @return Public status.
 */
int kc_redp2p_index_close_local(const char *endpoint) {
    return index_request(endpoint, ADMIN_CLOSE, NULL, NULL, NULL);
}

/**
 * Close and remove the entire selected index store and its VIP policy.
 * @return Public status.
 */
int kc_redp2p_index_delete_instance(const char *endpoint) {
    return index_request(endpoint, ADMIN_PURGE, NULL, NULL, NULL);
}

/**
 * Compose a canonical publisher address from its independently parsed parts.
 * @return Public status.
 */
int redp2p_role_address(const char *id, const char *authority,
    char out[KC_REDP2P_ADDRESS_MAX + 1]) {
    char canonical[KC_REDP2P_ID_MAX + 1], host[REDP2P_STORE_AUTHORITY];
    if (!id || redp2p_id_normalize(canonical, id, strlen(id)) ||
        redp2p_store_authority(authority, host)) return KC_REDP2P_EINVAL;
    int n = snprintf(out, KC_REDP2P_ADDRESS_MAX + 1, "%s@%s",
        canonical, host);
    return n > 0 && n <= KC_REDP2P_ADDRESS_MAX ?
        KC_REDP2P_OK : KC_REDP2P_EINVAL;
}

/**
 * Parse one exact local contract address and normalize its identity.
 * @return Public status.
 */
static int parse_address(const char *input,
    char out[KC_REDP2P_ADDRESS_MAX + 1]) {
    if (!input) return KC_REDP2P_EINVAL;
    const char *at = strchr(input, '@');
    if (!at || at == input || at - input > KC_REDP2P_ID_MAX ||
        strchr(at + 1, '@')) return KC_REDP2P_EINVAL;
    char id[KC_REDP2P_ID_MAX + 1] = {0};
    memcpy(id, input, (size_t)(at - input));
    return redp2p_role_address(id, at + 1, out);
}

/**
 * Resolve a role's store without opening another role.
 * @return Public status.
 */
static int role_directory(int role, char out[REDP2P_LOCAL_PATH]) {
    return redp2p_store_directory(role == REDP2P_STORE_PUBLISHER ?
        "redp2p-publisher" : "redp2p-consumer", out, REDP2P_LOCAL_PATH);
}

/**
 * Derive bounded coordination names from a canonical address.
 * @return void.
 */
static void guard_names(redp2p_role_guard *guard, int role) {
    uint64_t a = UINT64_C(14695981039346656037);
    uint64_t b = UINT64_C(7809847782465536322);
    for (const unsigned char *p = (const unsigned char *)guard->address;
        *p; ++p) {
        a = (a ^ *p) * UINT64_C(1099511628211);
        b = (b ^ *p) * UINT64_C(14029467366897019727);
    }
    snprintf(guard->gate, sizeof(guard->gate), ".role-%d-%016llx%016llx-gate",
        role, (unsigned long long)a, (unsigned long long)b);
    snprintf(guard->live, sizeof(guard->live), ".role-%d-%016llx%016llx-live",
        role, (unsigned long long)a, (unsigned long long)b);
    snprintf(guard->request, sizeof(guard->request),
        ".role-%d-%016llx%016llx-delete", role, (unsigned long long)a,
        (unsigned long long)b);
    snprintf(guard->close_request, sizeof(guard->close_request),
        ".role-%d-%016llx%016llx-close", role, (unsigned long long)a,
        (unsigned long long)b);
}

/**
 * Read an exact-address local lifecycle request.
 * @return Public status; NOT_FOUND when a request is present.
 */
static int role_request_status(const redp2p_role_guard *guard,
    const char *name) {
    char address[KC_REDP2P_ADDRESS_MAX + 2];
    size_t size = 0;
    int rc = redp2p_local_read(guard->directory, name, address,
        sizeof(address), &size);
    if (rc || !size) return rc;
    return size == strlen(guard->address) &&
        !memcmp(address, guard->address, size) ?
        KC_REDP2P_NOT_FOUND : KC_REDP2P_ESTORE;
}

/**
 * Read the exact local shutdown or revocation request.
 * @return Public status; NOT_FOUND when this runtime must stop.
 */
int redp2p_role_guard_status(const redp2p_role_guard *guard) {
    if (!guard || !guard->directory || !guard->request[0])
        return KC_REDP2P_OK;
    int rc = role_request_status(guard, guard->request);
    return rc ? rc : role_request_status(guard, guard->close_request);
}

/**
 * Acquire a shared live registration under an address-specific gate.
 * @return Public status.
 */
int redp2p_role_guard_open(redp2p_role_guard *guard,
    const char *directory, int role, const char *address) {
    if (!guard || !directory || guard->holder) return KC_REDP2P_EINVAL;
    int rc = parse_address(address, guard->address);
    if (rc) return rc;
    guard->directory = directory;
    guard_names(guard, role);
    void *gate = NULL;
    rc = redp2p_local_lock(directory, guard->gate, 0, &gate);
    if (!rc) rc = role_request_status(guard, guard->request);
    if (!rc) {
        int status = role_request_status(guard, guard->close_request);
        if (status == KC_REDP2P_NOT_FOUND) {
            void *idle = NULL;
            rc = wait_lock(directory, guard->live, 0, &idle);
            if (!rc) rc = redp2p_local_remove(directory, guard->close_request);
            redp2p_owner_unlock(idle);
        } else rc = status;
    }
    if (!rc) rc = redp2p_local_lock(directory, guard->live, 1,
        &guard->holder);
    redp2p_owner_unlock(gate);
    return rc;
}

/**
 * Release the live registration only after dependent resources close.
 * @return void.
 */
void redp2p_role_guard_close(redp2p_role_guard *guard) {
    if (!guard) return;
    redp2p_owner_unlock(guard->holder);
    memset(guard, 0, sizeof(*guard));
}

/**
 * Serialize new publisher admission and local publication snapshots.
 * @return Public status.
 */
int redp2p_publisher_guard(const char *directory, void **out) {
    return wait_lock(directory, ".publisher-admin.lock", 0, out);
}

/**
 * Select a role's public contract kind.
 * @return Store contract kind.
 */
static int contract_kind(int role) {
    return role == REDP2P_STORE_PUBLISHER ?
        REDP2P_CONTRACT_PUBLICATION : REDP2P_CONTRACT_PEER;
}

/**
 * Open an existing role store, or return NOT_FOUND without creating one.
 * @return Public status.
 */
static int open_role(int role, char directory[REDP2P_LOCAL_PATH],
    kc_pact_t **trust) {
    int rc = role_directory(role, directory);
    char unused[2];
    size_t size = 0;
    if (!rc) rc = redp2p_local_read(directory, ".role-presence", unused,
        sizeof(unused), &size);
    if (!rc && kc_pact_init_path(trust, directory)) rc = KC_REDP2P_ESTORE;
    return rc;
}

/**
 * Serialize consumer enrollment and publisher initial admission.
 * @return Public status.
 */
static int role_mutation_lock(const char *directory, int role, void **out) {
    return role == REDP2P_STORE_PUBLISHER ?
        redp2p_publisher_guard(directory, out) :
        wait_lock(directory, ".peer-enrollment.lock", 0, out);
}

/**
 * Compare canonical local contract addresses.
 * @return Lexical ordering.
 */
static int compare_contract(const void *a, const void *b) {
    const kc_redp2p_contract_entry_t *left = a, *right = b;
    return strcmp(left->address, right->address);
}

/**
 * Copy a role-filtered, sorted snapshot of retained public contracts.
 * @return Public status.
 */
static int role_list(int role, kc_redp2p_contract_entry_t **out,
    size_t *count) {
    if (!out || !count) return KC_REDP2P_EINVAL;
    *out = NULL;
    *count = 0;
    kc_pact_t *trust = NULL;
    char directory[REDP2P_LOCAL_PATH];
    int rc = open_role(role, directory, &trust);
    if (rc == KC_REDP2P_NOT_FOUND) return KC_REDP2P_OK;
    if (rc) return rc;
    void *guard = NULL;
    rc = role_mutation_lock(directory, role, &guard);
    redp2p_contract *items = NULL;
    size_t n = 0;
    if (!rc) rc = redp2p_store_list(trust, role, &items, &n);
    kc_redp2p_contract_entry_t *entries = !rc && n ?
        calloc(n, sizeof(*entries)) : NULL;
    if (!rc && n && !entries) rc = KC_REDP2P_ENOMEM;
    size_t used = 0;
    for (size_t i = 0; i < n && !rc; ++i) {
        if (items[i].kind != contract_kind(role) ||
            items[i].phase == REDP2P_CONTRACT_AUTHENTICATING) continue;
        rc = redp2p_role_address(items[i].id, items[i].authority,
            entries[used].address);
        if (!rc) ++used;
    }
    if (!rc && used) {
        qsort(entries, used, sizeof(*entries), compare_contract);
        for (size_t i = 1; i < used; ++i)
            if (!strcmp(entries[i - 1].address, entries[i].address))
                rc = KC_REDP2P_ESTORE;
    }
    if (rc || !used) free(entries);
    else {
        *out = entries;
        *count = used;
    }
    free(items);
    redp2p_owner_unlock(guard);
    kc_pact_close(trust);
    return rc;
}

/**
 * Identify a contract belonging to the exact selected public address.
 * @return Nonzero for a matching contract.
 */
static int contract_matches(const redp2p_contract *item, const char *address) {
    char canonical[KC_REDP2P_ADDRESS_MAX + 1];
    return !redp2p_role_address(item->id, item->authority, canonical) &&
        !strcmp(address, canonical);
}

/**
 * Revoke dependent peer contracts first and the publication identity last.
 * @return Public status.
 */
static int revoke_address(kc_pact_t *trust, int role, const char *address) {
    redp2p_contract *items = NULL;
    size_t count = 0;
    int rc = redp2p_store_list(trust, role, &items, &count);
    const redp2p_contract *selected = NULL;
    for (size_t i = 0; i < count && !rc; ++i) {
        if (items[i].kind != contract_kind(role) ||
            !contract_matches(&items[i], address)) continue;
        if (selected) rc = KC_REDP2P_ESTORE;
        selected = &items[i];
    }
    if (!rc && !selected) rc = KC_REDP2P_NOT_FOUND;
    if (!rc && role == REDP2P_STORE_PUBLISHER)
        for (size_t i = 0; i < count && !rc; ++i)
            if (items[i].kind == REDP2P_CONTRACT_PEER &&
                contract_matches(&items[i], address))
                rc = redp2p_store_revoke(trust, role, items[i].uid);
    if (!rc) rc = redp2p_store_revoke(trust, role, selected->uid);
    free(items);
    return rc;
}

/**
 * Confirm the target exists before requesting closure of live resources.
 * @return Public status.
 */
static int address_exists(kc_pact_t *trust, int role, const char *address) {
    redp2p_contract *items = NULL;
    size_t count = 0, matches = 0;
    int rc = redp2p_store_list(trust, role, &items, &count);
    for (size_t i = 0; i < count && !rc; ++i)
        if (items[i].kind == contract_kind(role) &&
            contract_matches(&items[i], address)) ++matches;
    free(items);
    return rc ? rc : matches == 1 ? KC_REDP2P_OK :
        matches ? KC_REDP2P_ESTORE : KC_REDP2P_NOT_FOUND;
}

/**
 * Coordinate exact-address deletion with all running local role owners.
 * @return Public status.
 */
static int role_delete(int role, const char *input) {
    char directory[REDP2P_LOCAL_PATH];
    redp2p_role_guard guard = {0};
    int rc = parse_address(input, guard.address);
    if (rc) return rc;
    kc_pact_t *trust = NULL;
    rc = open_role(role, directory, &trust);
    if (rc) return rc;
    guard.directory = directory;
    guard_names(&guard, role);
    void *mutation = NULL, *gate = NULL, *exclusive = NULL;
    if (role == REDP2P_STORE_PUBLISHER)
        rc = role_mutation_lock(directory, role, &mutation);
    if (!rc) rc = wait_lock(directory, guard.gate, 0, &gate);
    if (!rc && !mutation) rc = role_mutation_lock(directory, role, &mutation);
    int had_live = 0;
    if (!rc) {
        rc = address_exists(trust, role, guard.address);
        if (rc == KC_REDP2P_NOT_FOUND) {
            void *idle = NULL;
            int status = redp2p_local_lock(directory, guard.live, 0, &idle);
            redp2p_owner_unlock(idle);
            if (status == KC_REDP2P_EBUSY) {
                had_live = 1;
                rc = KC_REDP2P_OK;
            } else if (status) rc = status;
            else if (role_request_status(&guard, guard.request) ==
                KC_REDP2P_NOT_FOUND) {
                rc = redp2p_local_remove(directory, guard.request);
                if (!rc) rc = KC_REDP2P_NOT_FOUND;
            }
        }
    }
    if (!rc) {
        int status = role_request_status(&guard, guard.request);
        if (status != KC_REDP2P_OK && status != KC_REDP2P_NOT_FOUND)
            rc = status;
    }
    if (!rc) rc = redp2p_local_write(directory, guard.request, guard.address,
        strlen(guard.address));
    if (role == REDP2P_STORE_CONSUMER) {
        redp2p_owner_unlock(mutation);
        mutation = NULL;
    }
    if (!rc) rc = wait_lock(directory, guard.live, 0, &exclusive);
    if (!rc && !mutation) rc = role_mutation_lock(directory, role, &mutation);
    if (!rc) {
        rc = revoke_address(trust, role, guard.address);
        if (had_live && rc == KC_REDP2P_NOT_FOUND) rc = KC_REDP2P_OK;
    }
    if (!rc) rc = redp2p_local_remove(directory, guard.close_request);
    if (!rc) rc = redp2p_local_remove(directory, guard.request);
    redp2p_owner_unlock(exclusive);
    redp2p_owner_unlock(gate);
    redp2p_owner_unlock(mutation);
    kc_pact_close(trust);
    return rc;
}

/**
 * Close all matching local runtimes without mutating persistent trust.
 * @return Public status.
 */
static int role_close(int role, const char *input) {
    char directory[REDP2P_LOCAL_PATH];
    redp2p_role_guard guard = {0};
    int rc = parse_address(input, guard.address);
    if (rc) return rc;
    kc_pact_t *trust = NULL;
    rc = open_role(role, directory, &trust);
    if (rc) return rc;
    guard.directory = directory;
    guard_names(&guard, role);
    void *mutation = NULL, *gate = NULL, *idle = NULL;
    if (role == REDP2P_STORE_PUBLISHER)
        rc = role_mutation_lock(directory, role, &mutation);
    if (!rc) rc = wait_lock(directory, guard.gate, 0, &gate);
    if (!rc) {
        int status = role_request_status(&guard, guard.request);
        rc = status == KC_REDP2P_NOT_FOUND ? KC_REDP2P_EBUSY : status;
    }
    if (!rc) {
        rc = redp2p_local_lock(directory, guard.live, 0, &idle);
        if (rc == KC_REDP2P_EBUSY) {
            rc = redp2p_local_write(directory, guard.close_request,
                guard.address, strlen(guard.address));
            if (!rc) rc = wait_lock(directory, guard.live, 0, &idle);
        } else if (!rc) {
            if (!mutation)
                rc = role_mutation_lock(directory, role, &mutation);
            if (!rc) rc = address_exists(trust, role, guard.address);
        }
    }
    if (!rc || rc == KC_REDP2P_NOT_FOUND) {
        int status = redp2p_local_remove(directory, guard.close_request);
        if (status) rc = status;
    }
    redp2p_owner_unlock(idle);
    redp2p_owner_unlock(gate);
    redp2p_owner_unlock(mutation);
    kc_pact_close(trust);
    return rc;
}

/**
 * Stop the selected local publisher, retaining its persistent contracts.
 * @return Public status.
 */
int kc_redp2p_publisher_close_local(const char *address) {
    return role_close(REDP2P_STORE_PUBLISHER, address);
}

/**
 * Stop all local consumers of the selected address, retaining peer trust.
 * @return Public status.
 */
int kc_redp2p_consumer_close_local(const char *address) {
    return role_close(REDP2P_STORE_CONSUMER, address);
}

/**
 * List local publisher contracts.
 * @return Public status.
 */
int kc_redp2p_publisher_list(kc_redp2p_contract_entry_t **out,
    size_t *count) {
    return role_list(REDP2P_STORE_PUBLISHER, out, count);
}

/**
 * Delete one local publisher identity and its dependent peer contracts.
 * @return Public status.
 */
int kc_redp2p_publisher_delete(const char *address) {
    return role_delete(REDP2P_STORE_PUBLISHER, address);
}

/**
 * List local consumer relationships.
 * @return Public status.
 */
int kc_redp2p_consumer_list(kc_redp2p_contract_entry_t **out, size_t *count) {
    return role_list(REDP2P_STORE_CONSUMER, out, count);
}

/**
 * Delete one local consumer relationship and its dependent live channels.
 * @return Public status.
 */
int kc_redp2p_consumer_delete(const char *address) {
    return role_delete(REDP2P_STORE_CONSUMER, address);
}
