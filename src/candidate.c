/**
 * candidate.c - Local UDP candidate collection.
 * Summary: Gather eligible addresses from the bound socket and STUN.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#endif

#include "candidate.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#ifdef __ANDROID__
#include <dlfcn.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif
#endif

#define ADAPTER_LIMIT (1024u * 1024u)

/**
 * Identify a numeric address without resolving a hostname.
 * @return Native address family or AF_UNSPEC.
 */
static int address_parse(const char *host, uint8_t address[16]) {
    memset(address, 0, 16);
    if (inet_pton(AF_INET, host, address) == 1) return AF_INET;
    if (inet_pton(AF_INET6, host, address) == 1) return AF_INET6;
    return AF_UNSPEC;
}

/**
 * Append one candidate after applying the shared wire validation policy.
 * @return Status.
 */
int redp2p_candidate_add(redp2p_registration *registration,
    const redp2p_udp_endpoint *endpoint, uint8_t type) {
    if (!registration || registration->count > REDP2P_CANDIDATES ||
        !endpoint || !memchr(endpoint->host, 0, sizeof(endpoint->host)))
        return KC_REDP2P_EINVAL;
    redp2p_candidate candidate = {0};
    int family = address_parse(endpoint->host, candidate.address);
    if (family == AF_UNSPEC) return KC_REDP2P_EINVAL;
    candidate.type = type;
    candidate.family = family == AF_INET ? 4 : 6;
    candidate.port = endpoint->port;
    if (!redp2p_candidate_valid(&candidate)) return KC_REDP2P_EINVAL;
    for (size_t i = 0; i < registration->count; ++i) {
        const redp2p_candidate *other = &registration->candidates[i];
        if (other->family == candidate.family &&
            other->port == candidate.port &&
            !memcmp(other->address, candidate.address, 16))
            return KC_REDP2P_OK;
    }
    if (registration->count == REDP2P_CANDIDATES) return KC_REDP2P_EFULL;
    registration->candidates[registration->count++] = candidate;
    return KC_REDP2P_OK;
}

/**
 * Convert an eligible binary address into a numeric UDP destination.
 * @return Status.
 */
int redp2p_candidate_endpoint(const redp2p_candidate *candidate,
    redp2p_udp_endpoint *endpoint) {
    if (!endpoint) return KC_REDP2P_EINVAL;
    memset(endpoint, 0, sizeof(*endpoint));
    if (!redp2p_candidate_valid(candidate)) return KC_REDP2P_EINVAL;
    int family = candidate->family == 4 ? AF_INET : AF_INET6;
    if (!inet_ntop(family, candidate->address, endpoint->host,
        sizeof(endpoint->host))) return KC_REDP2P_ENET;
    endpoint->port = candidate->port;
    return KC_REDP2P_OK;
}

/**
 * Collect an interface address only when it matches the socket family.
 * @return void.
 */
static void append_address(redp2p_registration *registration,
    const struct sockaddr *address, int family, size_t limit) {
    if (!address || address->sa_family != family ||
        registration->count >= limit) return;
    const void *bytes;
    if (family == AF_INET)
        bytes = &((const struct sockaddr_in *)address)->sin_addr;
    else
        bytes = &((const struct sockaddr_in6 *)address)->sin6_addr;
    redp2p_udp_endpoint endpoint = {0};
    if (!inet_ntop(family, bytes, endpoint.host, sizeof(endpoint.host)))
        return;
    endpoint.port = registration->port;
    (void)redp2p_candidate_add(registration, &endpoint, REDP2P_HOST);
}

#ifdef _WIN32
/**
 * Enumerate active adapter unicast addresses in a bounded buffer.
 * @return Status.
 */
static int collect_hosts(redp2p_registration *registration,
    int family, size_t limit) {
    ULONG size = 16384;
    IP_ADAPTER_ADDRESSES *adapters = NULL;
    ULONG status = ERROR_BUFFER_OVERFLOW;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        if (!size || size > ADAPTER_LIMIT) break;
        adapters = malloc(size);
        if (!adapters) return KC_REDP2P_ENOMEM;
        status = GetAdaptersAddresses((ULONG)family,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
            GAA_FLAG_SKIP_DNS_SERVER, NULL, adapters, &size);
        if (status != ERROR_BUFFER_OVERFLOW) break;
        free(adapters);
        adapters = NULL;
    }
    if (status == ERROR_NO_DATA) {
        free(adapters);
        return KC_REDP2P_OK;
    }
    if (status != NO_ERROR || !adapters) {
        free(adapters);
        return KC_REDP2P_ENET;
    }
    for (IP_ADAPTER_ADDRESSES *adapter = adapters; adapter &&
        registration->count < limit; adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp) continue;
        for (IP_ADAPTER_UNICAST_ADDRESS *item = adapter->FirstUnicastAddress;
            item && registration->count < limit; item = item->Next) {
            if (item->DadState != IpDadStatePreferred &&
                item->DadState != IpDadStateDeprecated) continue;
            append_address(registration, item->Address.lpSockaddr,
                family, limit);
        }
    }
    free(adapters);
    return KC_REDP2P_OK;
}
#else
#ifdef __ANDROID__
/**
 * Enumerate IPv4 interfaces on Android versions without getifaddrs.
 * The temporary descriptor is used only for interface queries.
 * @return Status.
 */
static int collect_legacy(redp2p_registration *registration,
    int family, size_t limit) {
    if (family != AF_INET) return KC_REDP2P_OK;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return KC_REDP2P_ENET;
    struct ifreq *entries = malloc(65536);
    if (!entries) {
        close(fd);
        return KC_REDP2P_ENOMEM;
    }
    struct ifconf config = {0};
    config.ifc_len = 65536;
    config.ifc_req = entries;
    int status = KC_REDP2P_ENET;
    if (!ioctl(fd, SIOCGIFCONF, &config) && config.ifc_len >= 0 &&
        config.ifc_len <= 65536) {
        size_t count = (size_t)config.ifc_len / sizeof(*entries);
        for (size_t i = 0; i < count && registration->count < limit; ++i) {
            struct ifreq flags = entries[i];
            if (ioctl(fd, SIOCGIFFLAGS, &flags) ||
                !(flags.ifr_flags & IFF_UP)) continue;
            append_address(registration, &entries[i].ifr_addr,
                family, limit);
        }
        status = KC_REDP2P_OK;
    }
    free(entries);
    close(fd);
    return status;
}
#endif

/**
 * Enumerate active local interface addresses using the platform API.
 * @return Status.
 */
static int collect_hosts(redp2p_registration *registration,
    int family, size_t limit) {
    struct ifaddrs *addresses = NULL;
#ifdef __ANDROID__
    int (*get_addresses)(struct ifaddrs **) = NULL;
    void (*free_addresses)(struct ifaddrs *) = NULL;
    void *get_symbol = dlsym(RTLD_DEFAULT, "getifaddrs");
    void *free_symbol = dlsym(RTLD_DEFAULT, "freeifaddrs");
    if (!get_symbol || !free_symbol)
        return collect_legacy(registration, family, limit);
    memcpy(&get_addresses, &get_symbol, sizeof(get_addresses));
    memcpy(&free_addresses, &free_symbol, sizeof(free_addresses));
    if (get_addresses(&addresses))
        return collect_legacy(registration, family, limit);
#else
    if (getifaddrs(&addresses)) return KC_REDP2P_ENET;
#endif
    for (struct ifaddrs *item = addresses; item &&
        registration->count < limit; item = item->ifa_next) {
        if (!(item->ifa_flags & IFF_UP)) continue;
        append_address(registration, item->ifa_addr, family, limit);
    }
#ifdef __ANDROID__
    free_addresses(addresses);
#else
    freeifaddrs(addresses);
#endif
    return KC_REDP2P_OK;
}
#endif

/**
 * Build a fresh bounded snapshot without advertising wildcard addresses.
 * @return Status.
 */
static int collect(const redp2p_direct *direct,
    redp2p_registration *registration, const redp2p_udp_endpoint *mapped) {
    if (!direct || !registration) return KC_REDP2P_EINVAL;
    redp2p_udp_endpoint local;
    int status = redp2p_direct_local(direct, &local);
    if (status) return status;
    uint8_t address[16];
    int family = address_parse(local.host, address);
    if (family == AF_UNSPEC) return KC_REDP2P_EPROTO;
    redp2p_registration next = *registration;
    next.port = local.port;
    next.count = 0;
    memset(next.candidates, 0, sizeof(next.candidates));

    redp2p_registration reflexive = {0};
    if (mapped &&
        !redp2p_candidate_add(&reflexive, mapped, REDP2P_REFLEXIVE) &&
        reflexive.candidates[0].family != (family == AF_INET ? 4 : 6))
        reflexive.count = 0;
    size_t limit = REDP2P_CANDIDATES - reflexive.count;
    static const uint8_t zero[16] = {0};
    if (!memcmp(address, zero, 16)) {
        status = collect_hosts(&next, family, limit);
        if (status && !reflexive.count) return status;
    } else {
        (void)redp2p_candidate_add(&next, &local, REDP2P_HOST);
    }
    size_t kept = 0;
    for (size_t i = 0; i < next.count; ++i) {
        if (redp2p_candidate_local(&next.candidates[i]))
            next.candidates[kept++] = next.candidates[i];
    }
    next.count = kept;
    if (reflexive.count) {
        size_t i;
        const redp2p_candidate *r = &reflexive.candidates[0];
        for (i = 0; i < next.count; ++i) {
            redp2p_candidate *c = &next.candidates[i];
            if (c->family == r->family && c->port == r->port &&
                !memcmp(c->address, r->address, 16)) {
                c->type = REDP2P_REFLEXIVE;
                break;
            }
        }
        if (i == next.count)
            (void)redp2p_candidate_add(&next, mapped, REDP2P_REFLEXIVE);
    }
    *registration = next;
    return KC_REDP2P_OK;
}

/**
 * Collect eligible hosts and the latest completed mapping.
 * @return Status.
 */
int redp2p_candidates_collect(const redp2p_direct *direct,
    redp2p_registration *registration) {
    redp2p_udp_endpoint mapped;
    int status = redp2p_direct_mapping(direct, &mapped);
    return collect(direct, registration, status ? NULL : &mapped);
}

/**
 * Read monotonic time for the activation deadline.
 * @return Milliseconds.
 */
static uint64_t activation_now(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
}

/**
 * Yield while the borrowed UDP worker completes a mapping transaction.
 * @return void.
 */
static void activation_pause(void) {
#ifdef _WIN32
    Sleep(5);
#else
    struct timespec delay = {0, 5000000};
    nanosleep(&delay, NULL);
#endif
}

/**
 * Cap one operation to the original activation deadline.
 * @return Public status.
 */
static int activation_budget(redp2p_index_target *target,
    uint64_t deadline) {
    uint64_t now = activation_now();
    if (now >= deadline) return KC_REDP2P_ETIMEOUT;
    uint64_t remaining = deadline - now;
    if (remaining < target->timeout) target->timeout = (unsigned)remaining;
    return KC_REDP2P_OK;
}

/**
 * Complete grant-scoped authorization, Binding and explicit activation.
 * @return Status; the UDP socket remains owned by the caller.
 */
int redp2p_candidates_activate(const redp2p_index_target *target,
    redp2p_index_grant *grant, redp2p_direct *direct,
    redp2p_registration *registration, uint64_t deadline,
    unsigned *duration) {
    if (!target || !grant || !direct || !registration || !duration)
        return KC_REDP2P_EINVAL;
    *duration = 0;
    redp2p_index_target bounded = *target;
    redp2p_stun_credential credential = {0};
    int rc = activation_budget(&bounded, deadline);
    if (!rc) rc = redp2p_index_stun_authorize(&bounded, grant, &credential);
    if (!rc) {
        if (grant->stun_expires_at < deadline)
            deadline = grant->stun_expires_at;
        rc = activation_budget(&bounded, deadline);
    }
    if (!rc) rc = redp2p_direct_authorize(direct, credential.host,
        credential.port, credential.username, credential.key,
        bounded.timeout);
    redp2p_index_stun_clear(&credential);
    if (rc) goto done;
    redp2p_udp_endpoint mapped;
    do {
        rc = activation_budget(&bounded, deadline);
        if (rc) break;
        rc = redp2p_direct_service_mapping(direct);
        if (rc) break;
        rc = redp2p_direct_mapping(direct, &mapped);
        if (rc == KC_REDP2P_NOT_FOUND) {
            if (bounded.progress) bounded.progress(bounded.progress_context);
            activation_pause();
        }
    } while (rc == KC_REDP2P_NOT_FOUND);
    if (!rc) rc = redp2p_candidates_collect(direct, registration);
    if (!rc) {
        size_t reflexive = 0;
        for (size_t i = 0; i < registration->count; ++i)
            if (registration->candidates[i].type == REDP2P_REFLEXIVE)
                ++reflexive;
        if (reflexive != 1) rc = KC_REDP2P_EAUTH;
    }
    if (!rc) rc = activation_budget(&bounded, deadline);
    if (!rc) rc = redp2p_index_activate(&bounded, grant, registration,
        duration);
    if (!rc) rc = activation_budget(&bounded, deadline);
done:
    if (rc) redp2p_direct_revoke(direct);
    return rc;
}

/**
 * Compare exact canonical registration snapshots.
 * @return Nonzero for identical valid snapshots.
 */
int redp2p_candidates_equal(const redp2p_registration *a,
    const redp2p_registration *b) {
    uint8_t first[REDP2P_INTENT_MAX], second[REDP2P_INTENT_MAX];
    size_t na, nb;
    return !redp2p_registration_encode(a, first, sizeof(first), &na) &&
        !redp2p_registration_encode(b, second, sizeof(second), &nb) &&
        na == nb && !memcmp(first, second, na);
}

/**
 * Maintain mapping and periodically rebuild the local candidate snapshot.
 * @return Candidate collection status; mapping errors are separate.
 */
int redp2p_candidates_maintain(redp2p_direct *direct,
    redp2p_candidate_state *state, redp2p_registration *registration,
    uint64_t now, int *changed) {
    if (!changed) return KC_REDP2P_EINVAL;
    *changed = 0;
    if (!direct || !state || !registration) return KC_REDP2P_EINVAL;
    redp2p_udp_endpoint mapped;
    state->mapping_status = redp2p_direct_maintain(direct, now, &mapped);
    int same = mapped.port == state->mapped.port &&
        !strcmp(mapped.host, state->mapped.host);
    if (state->ready && same && now < state->collect_at)
        return state->collection_status;
    redp2p_registration next = *registration;
    int status = collect(direct, &next,
        state->mapping_status ? NULL : &mapped);
    if (status) {
        next.count = 0;
        memset(next.candidates, 0, sizeof(next.candidates));
        redp2p_udp_endpoint local;
        if (!redp2p_direct_local(direct, &local)) next.port = local.port;
    }
    *changed = !redp2p_candidates_equal(registration, &next);
    *registration = next;
    state->mapped = mapped;
    state->collection_status = status;
    state->ready = 1;
    state->collect_at = UINT64_MAX - now < 5000u ? UINT64_MAX : now + 5000u;
    return status;
}

#define CANDIDATE_SIGNAL 1u

/**
 * Encode a typed signaling record using the registration intent codec.
 * @return Status.
 */
static int encode_signal(const redp2p_registration *local,
    const char *publication, uint8_t *wire, size_t *size) {
    *size = 0;
    if (!local || !publication ||
        !memchr(local->id, 0, sizeof(local->id)) ||
        !redp2p_id_equal(local->id, publication)) return KC_REDP2P_EINVAL;
    size_t length;
    int status = redp2p_registration_encode(local, wire + 1,
        REDP2P_INTENT_MAX, &length);
    if (status) return status;
    wire[0] = CANDIDATE_SIGNAL;
    *size = length + 1;
    return KC_REDP2P_OK;
}

/**
 * Validate the signal type, publication identity and negotiated protocol.
 * @return Status; output is committed only after successful validation.
 */
static int decode_signal(redp2p_registration *remote,
    const char *publication, int mode, const void *body, size_t length) {
    const uint8_t *wire = body;
    if (!remote || !publication || (mode != KC_REDP2P_TCP &&
        mode != KC_REDP2P_UDP)) return KC_REDP2P_EINVAL;
    if (!wire || length < 2 || length > REDP2P_CANDIDATE_SIGNAL_MAX ||
        wire[0] != CANDIDATE_SIGNAL) return KC_REDP2P_EPROTO;
    redp2p_registration next;
    if (redp2p_registration_decode(&next, wire + 1, length - 1) ||
        !redp2p_id_equal(next.id, publication) || next.mode != mode)
        return KC_REDP2P_EPROTO;
    *remote = next;
    return KC_REDP2P_OK;
}

/**
 * Send one candidate snapshot through the publisher's scoped grant.
 * @return Status.
 */
int redp2p_candidates_post(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection,
    const redp2p_registration *local) {
    if (!grant || grant->connection[0]) return KC_REDP2P_EINVAL;
    uint8_t wire[REDP2P_CANDIDATE_SIGNAL_MAX];
    size_t size;
    int status = encode_signal(local, grant->publication, wire, &size);
    if (status) return status;
    return redp2p_signal_post(target, grant, connection, wire, size);
}

/**
 * Consume a scoped consumer candidate snapshot.
 * @return Status.
 */
int redp2p_candidates_take(const redp2p_index_target *target,
    redp2p_index_grant *grant, const char *connection, int mode,
    redp2p_registration *remote) {
    if (!grant || grant->connection[0] || !remote ||
        (mode != KC_REDP2P_TCP && mode != KC_REDP2P_UDP))
        return KC_REDP2P_EINVAL;
    void *body = NULL;
    size_t length = 0;
    int status = redp2p_signal_take(target, grant, connection,
        &body, &length);
    if (!status)
        status = decode_signal(remote, grant->publication, mode,
            body, length);
    kc_pact_free(body);
    return status;
}

/**
 * Send a consumer snapshot through its deadline-aware rendezvous.
 * @return Status.
 */
int redp2p_candidates_consumer_post(redp2p_rendezvous *pending,
    const redp2p_registration *local) {
    if (!pending || !pending->active) return KC_REDP2P_ECLOSED;
    if (!local || local->mode != pending->publisher.mode)
        return KC_REDP2P_EINVAL;
    uint8_t wire[REDP2P_CANDIDATE_SIGNAL_MAX];
    size_t size;
    int status = encode_signal(local, pending->publisher.id, wire, &size);
    if (status) return status;
    return redp2p_rendezvous_post(pending, wire, size);
}

/**
 * Consume a publisher snapshot within the consumer rendezvous deadline.
 * @return Status.
 */
int redp2p_candidates_consumer_take(redp2p_rendezvous *pending,
    redp2p_registration *remote) {
    if (!pending || !pending->active) return KC_REDP2P_ECLOSED;
    if (!remote) return KC_REDP2P_EINVAL;
    void *body = NULL;
    size_t length = 0;
    int status = redp2p_rendezvous_take(pending, &body, &length);
    if (!status)
        status = decode_signal(remote, pending->publisher.id,
            pending->publisher.mode, body, length);
    kc_pact_free(body);
    return status;
}

/**
 * Preserve bounded numeric source observations separately from signaling.
 * @return Status.
 */
int redp2p_candidates_observe(redp2p_candidate_paths *paths,
    const redp2p_udp_endpoint *source) {
    if (!paths || paths->observed_count > REDP2P_CANDIDATES ||
        !source || !memchr(source->host, 0, sizeof(source->host)))
        return KC_REDP2P_EINVAL;
    redp2p_candidate candidate = {0};
    int family = address_parse(source->host, candidate.address);
    if (family == AF_UNSPEC) return KC_REDP2P_EINVAL;
    candidate.type = REDP2P_HOST;
    candidate.family = family == AF_INET ? 4 : 6;
    candidate.port = source->port;
    if (!redp2p_candidate_valid(&candidate)) return KC_REDP2P_EINVAL;
    redp2p_udp_endpoint endpoint;
    int status = redp2p_candidate_endpoint(&candidate, &endpoint);
    if (status) return status;
    for (size_t i = 0; i < paths->observed_count; ++i) {
        const redp2p_udp_endpoint *other = &paths->observed[i];
        if (other->port == endpoint.port &&
            !strcmp(other->host, endpoint.host)) return KC_REDP2P_OK;
    }
    if (paths->observed_count == REDP2P_CANDIDATES)
        return KC_REDP2P_EFULL;
    paths->observed[paths->observed_count++] = endpoint;
    return KC_REDP2P_OK;
}
