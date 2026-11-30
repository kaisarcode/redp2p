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
int redp2p_candidates_collect(const redp2p_direct *direct,
    redp2p_registration *registration) {
    if (!direct || !registration) return KC_REDP2P_EINVAL;
    redp2p_udp_endpoint local, mapped;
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
    if (!redp2p_direct_mapping(direct, &mapped) &&
        !redp2p_candidate_add(&reflexive, &mapped, REDP2P_REFLEXIVE) &&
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
    if (reflexive.count)
        (void)redp2p_candidate_add(&next, &mapped, REDP2P_REFLEXIVE);
    *registration = next;
    return KC_REDP2P_OK;
}
