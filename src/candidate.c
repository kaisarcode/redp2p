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
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#elif defined(__APPLE__)
#include <TargetConditionals.h>
#if TARGET_OS_OSX && __has_include(<net/route.h>)
#include <net/route.h>
#define REDP2P_DARWIN_ROUTE 1
#else
#include <fcntl.h>
#include <SystemConfiguration/SCNetworkReachability.h>
#define REDP2P_DARWIN_REACHABILITY 1
#endif
#endif
#ifdef __ANDROID__
#include <dlfcn.h>
#include <sys/ioctl.h>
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
 * Compare an interface prefix without trusting the remote candidate type.
 * @return One for a match, zero outside, minus one for IPv4 subnet edges.
 */
int redp2p_candidate_prefix(const redp2p_candidate *candidate,
    const uint8_t *address, unsigned prefix) {
    if (!address || !redp2p_candidate_valid(candidate)) return 0;
    unsigned bits = candidate->family == 4 ? 32 : 128;
    if (!prefix || prefix > bits) return 0;
    int first = 1, last = 1;
    for (unsigned i = 0; i < bits; ++i) {
        unsigned mask = 0x80u >> (i % 8);
        unsigned bit = candidate->address[i / 8] & mask;
        if (i < prefix) {
            if (bit != (address[i / 8] & mask)) return 0;
        } else {
            if (bit) first = 0;
            else last = 0;
        }
    }
    if (candidate->family == 4 && prefix < 31 && (first || last))
        return -1;
    return 1;
}

#ifdef _WIN32
/**
 * Confirm that the selected system route uses the matching interface
 * without a next-hop gateway.
 * @return Nonzero for a direct route.
 */
static int on_link(const redp2p_candidate *candidate, const uint8_t *bound,
    int wildcard, unsigned index) {
    if (!index) return 0;
    if (candidate->family == 4) {
        DWORD destination, source = 0;
        MIB_IPFORWARDROW row = {0};
        memcpy(&destination, candidate->address, 4);
        if (!wildcard) memcpy(&source, bound, 4);
        return !GetBestRoute(destination, source, &row) &&
            row.dwForwardIfIndex == index &&
            row.dwForwardType == MIB_IPROUTE_TYPE_DIRECT;
    }
    SOCKADDR_INET destination = {0}, source = {0}, selected = {0};
    MIB_IPFORWARD_ROW2 row = {0};
    destination.si_family = source.si_family = AF_INET6;
    memcpy(&destination.Ipv6.sin6_addr, candidate->address, 16);
    memcpy(&source.Ipv6.sin6_addr, bound, 16);
    static const uint8_t zero[16] = {0};
    return !GetBestRoute2(NULL, 0, wildcard ? NULL : &source,
        &destination, 0, &row, &selected) && row.InterfaceIndex == index &&
        row.NextHop.si_family == AF_INET6 &&
        !memcmp(&row.NextHop.Ipv6.sin6_addr, zero, 16);
}
#elif defined(__linux__)
/**
 * Append a bounded address attribute to the kernel route lookup.
 * @return Nonzero on success.
 */
static int route_attribute(struct nlmsghdr *header, size_t capacity,
    unsigned type, const uint8_t *address, size_t width) {
    size_t offset = NLMSG_ALIGN(header->nlmsg_len);
    size_t length = RTA_LENGTH(width);
    if (offset + RTA_ALIGN(length) > capacity) return 0;
    struct rtattr *attribute = (struct rtattr *)((uint8_t *)header + offset);
    attribute->rta_type = (uint16_t)type;
    attribute->rta_len = (uint16_t)length;
    memcpy(RTA_DATA(attribute), address, width);
    header->nlmsg_len = (uint32_t)(offset + RTA_ALIGN(length));
    return 1;
}

/**
 * Query the kernel-selected route, excluding gateway and multipath routes.
 * @return Nonzero for a direct route through the matching interface.
 */
static int on_link(const redp2p_candidate *candidate, const uint8_t *bound,
    int wildcard, unsigned index) {
    if (!index) return 0;
    struct {
        struct nlmsghdr header;
        struct rtmsg route;
        uint8_t attributes[64];
    } request = {0};
    size_t width = candidate->family == 4 ? 4 : 16;
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(request.route));
    request.header.nlmsg_type = RTM_GETROUTE;
    request.header.nlmsg_flags = NLM_F_REQUEST;
    request.header.nlmsg_seq = 1;
    request.route.rtm_family = candidate->family == 4 ? AF_INET : AF_INET6;
    request.route.rtm_dst_len = (uint8_t)(width * 8);
    if (!route_attribute(&request.header, sizeof(request), RTA_DST,
        candidate->address, width)) return 0;
    if (!wildcard) {
        request.route.rtm_src_len = (uint8_t)(width * 8);
        if (!route_attribute(&request.header, sizeof(request), RTA_SRC,
            bound, width)) return 0;
    }
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) return 0;
    struct timeval timeout = {0, 50000};
    struct sockaddr_nl kernel = {0}, sender = {0};
    kernel.nl_family = AF_NETLINK;
    socklen_t length = sizeof(sender);
    union {
        struct nlmsghdr align;
        uint8_t bytes[8192];
    } reply;
    int allowed = 0;
    if (!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) &&
        sendto(fd, &request, request.header.nlmsg_len, 0,
            (struct sockaddr *)&kernel, sizeof(kernel)) ==
            (ssize_t)request.header.nlmsg_len) {
        ssize_t n = recvfrom(fd, reply.bytes, sizeof(reply.bytes), 0,
            (struct sockaddr *)&sender, &length);
        if (n > 0 && length == sizeof(sender) && !sender.nl_pid) {
            int remaining = (int)n;
            for (struct nlmsghdr *h = (struct nlmsghdr *)reply.bytes;
                NLMSG_OK(h, remaining); h = NLMSG_NEXT(h, remaining)) {
                if (h->nlmsg_seq != 1 || h->nlmsg_type != RTM_NEWROUTE ||
                    h->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) continue;
                struct rtmsg *route = NLMSG_DATA(h);
                if (route->rtm_family != request.route.rtm_family ||
                    route->rtm_type != RTN_UNICAST) continue;
                int left = RTM_PAYLOAD(h);
                unsigned output = 0;
                int gateway = 0;
                for (struct rtattr *a = RTM_RTA(route); RTA_OK(a, left);
                    a = RTA_NEXT(a, left)) {
                    if (a->rta_type == RTA_OIF &&
                        RTA_PAYLOAD(a) == sizeof(output))
                        memcpy(&output, RTA_DATA(a), sizeof(output));
                    if (a->rta_type == RTA_GATEWAY ||
                        a->rta_type == RTA_MULTIPATH ||
                        a->rta_type == RTA_VIA) gateway = 1;
                }
                allowed = !left && !gateway && output == index;
                break;
            }
        }
    }
    close(fd);
    return allowed;
}
#elif defined(REDP2P_DARWIN_ROUTE)
/**
 * Query the selected Darwin route without transmitting a peer datagram.
 * @return Nonzero for a direct route through the matching interface.
 */
static int on_link(const redp2p_candidate *candidate, const uint8_t *bound,
    int wildcard, unsigned index) {
    (void)bound;
    (void)wildcard;
    if (!index) return 0;
    struct {
        struct rt_msghdr header;
        union {
            struct sockaddr_in v4;
            struct sockaddr_in6 v6;
        } destination;
    } request = {0};
    size_t width;
    if (candidate->family == 4) {
        request.destination.v4.sin_len = sizeof(struct sockaddr_in);
        request.destination.v4.sin_family = AF_INET;
        memcpy(&request.destination.v4.sin_addr, candidate->address, 4);
        width = sizeof(struct sockaddr_in);
    } else {
        request.destination.v6.sin6_len = sizeof(struct sockaddr_in6);
        request.destination.v6.sin6_family = AF_INET6;
        memcpy(&request.destination.v6.sin6_addr, candidate->address, 16);
        width = sizeof(struct sockaddr_in6);
    }
    request.header.rtm_msglen = (unsigned short)(sizeof(request.header) + width);
    request.header.rtm_version = RTM_VERSION;
    request.header.rtm_type = RTM_GET;
    request.header.rtm_addrs = RTA_DST;
    request.header.rtm_pid = getpid();
    request.header.rtm_seq = 1;
    int fd = socket(PF_ROUTE, SOCK_RAW, 0);
    if (fd < 0) return 0;
    struct timeval timeout = {0, 50000};
    union {
        struct rt_msghdr align;
        uint8_t bytes[4096];
    } reply;
    int allowed = 0;
    if (!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) &&
        write(fd, &request, request.header.rtm_msglen) ==
            (ssize_t)request.header.rtm_msglen) {
        for (unsigned i = 0; i < 4; ++i) {
            ssize_t n = read(fd, reply.bytes, sizeof(reply.bytes));
            if (n < (ssize_t)sizeof(struct rt_msghdr)) break;
            struct rt_msghdr *h = (struct rt_msghdr *)reply.bytes;
            if (h->rtm_version != RTM_VERSION || h->rtm_type != RTM_GET ||
                h->rtm_pid != request.header.rtm_pid || h->rtm_seq != 1)
                continue;
            allowed = h->rtm_msglen <= n && !h->rtm_errno &&
                h->rtm_index == index && (h->rtm_flags & RTF_UP) &&
                !(h->rtm_flags & (RTF_GATEWAY | RTF_REJECT | RTF_BLACKHOLE));
            break;
        }
    }
    close(fd);
    return allowed;
}
#elif defined(REDP2P_DARWIN_REACHABILITY)
/**
 * Fill a numeric socket address without resolving names.
 * @return Socket address length.
 */
static socklen_t apple_address(struct sockaddr_storage *storage,
    int family, const uint8_t *bytes, uint16_t port) {
    memset(storage, 0, sizeof(*storage));
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)storage;
        a->sin_len = sizeof(*a);
        a->sin_family = AF_INET;
        a->sin_port = htons(port);
        memcpy(&a->sin_addr, bytes, 4);
        return sizeof(*a);
    }
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)storage;
    a->sin6_len = sizeof(*a);
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(port);
    memcpy(&a->sin6_addr, bytes, 16);
    return sizeof(*a);
}

/**
 * Confirm direct routing with the public SystemConfiguration address API.
 * Use numeric addresses only; no name resolution or peer payload is sent.
 * The SDK deprecates the general reachability preflight API but exposes
 * its direct-route flag; the newer public path API has no equivalent flag.
 * @return Nonzero for a reachable route without a gateway.
 */
static int apple_direct(const struct sockaddr *source,
    const struct sockaddr *destination) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    SCNetworkReachabilityRef query = source ?
        SCNetworkReachabilityCreateWithAddressPair(NULL, source, destination) :
        SCNetworkReachabilityCreateWithAddress(NULL, destination);
    if (!query) return 0;
    SCNetworkReachabilityFlags flags = 0;
    Boolean ok = SCNetworkReachabilityGetFlags(query, &flags);
    CFRelease(query);
#pragma clang diagnostic pop
    const SCNetworkReachabilityFlags required =
        kSCNetworkReachabilityFlagsReachable | kSCNetworkReachabilityFlagsIsDirect;
    const SCNetworkReachabilityFlags forbidden =
        kSCNetworkReachabilityFlagsConnectionRequired |
        kSCNetworkReachabilityFlagsInterventionRequired;
    return ok && (flags & required) == required && !(flags & forbidden);
}

/**
 * Require the kernel-selected source address to identify the same active
 * interface that matched the destination prefix. Reject ambiguous sources.
 * @return Nonzero for the selected interface.
 */
static int apple_source_interface(const struct sockaddr_storage *source,
    unsigned index) {
    struct ifaddrs *addresses = NULL;
    if (getifaddrs(&addresses)) return 0;
    int family = source->ss_family;
    const void *selected = family == AF_INET ?
        (const void *)&((const struct sockaddr_in *)source)->sin_addr :
        (const void *)&((const struct sockaddr_in6 *)source)->sin6_addr;
    size_t width = family == AF_INET ? 4 : 16;
    unsigned found = 0;
    int ambiguous = 0;
    for (struct ifaddrs *a = addresses; a; a = a->ifa_next) {
        if (!(a->ifa_flags & IFF_UP) || !a->ifa_addr ||
            a->ifa_addr->sa_family != family) continue;
        const void *bytes = family == AF_INET ?
            (const void *)&((const struct sockaddr_in *)a->ifa_addr)->sin_addr :
            (const void *)&((const struct sockaddr_in6 *)a->ifa_addr)->sin6_addr;
        if (memcmp(bytes, selected, width)) continue;
        unsigned current = if_nametoindex(a->ifa_name);
        if (!current || (found && current != found)) {
            ambiguous = 1;
            break;
        }
        found = current;
    }
    freeifaddrs(addresses);
    return !ambiguous && found == index;
}

/**
 * Resolve the current UDP source without sending data and require a
 * direct route through the interface whose prefix admitted the candidate.
 * @return Nonzero for an eligible on-link route on Apple mobile SDKs.
 */
static int on_link(const redp2p_candidate *candidate, const uint8_t *bound,
    int wildcard, unsigned index) {
    if (!index) return 0;
    int family = candidate->family == 4 ? AF_INET : AF_INET6;
    struct sockaddr_storage destination, source;
    socklen_t length = apple_address(&destination, family,
        candidate->address, candidate->port);
    socklen_t source_length = apple_address(&source, family, bound, 0);
    const struct sockaddr *remote = (const struct sockaddr *)&destination;
    if (!apple_direct(wildcard ? NULL :
        (const struct sockaddr *)&source, remote)) return 0;
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    int allowed = 0;
    if (!fcntl(fd, F_SETFL, O_NONBLOCK) &&
        (wildcard || !bind(fd, (const struct sockaddr *)&source,
            source_length)) &&
        !connect(fd, remote, length)) {
        source_length = sizeof(source);
        if (!getsockname(fd, (struct sockaddr *)&source, &source_length) &&
            source.ss_family == family &&
            source_length == length &&
            apple_source_interface(&source, index)) {
            if (family == AF_INET)
                ((struct sockaddr_in *)&source)->sin_port = 0;
            else
                ((struct sockaddr_in6 *)&source)->sin6_port = 0;
            allowed = apple_direct((const struct sockaddr *)&source, remote);
        }
    }
    close(fd);
    return allowed;
}
#else
/**
 * Fail closed on systems without a supported route query.
 * @return Zero.
 */
static int on_link(const redp2p_candidate *candidate, const uint8_t *bound,
    int wildcard, unsigned index) {
    (void)candidate;
    (void)bound;
    (void)wildcard;
    (void)index;
    return 0;
}
#endif

/**
 * Initialize a destination evaluation without granting a route.
 * @return Nonzero on valid numeric input.
 */
int redp2p_candidate_policy_init(redp2p_destination_policy *policy,
    const redp2p_candidate *candidate, const uint8_t *bound) {
    if (!policy || !bound || !redp2p_candidate_valid(candidate)) return 0;
    memset(policy, 0, sizeof(*policy));
    policy->candidate = *candidate;
    size_t width = candidate->family == 4 ? 4 : 16;
    memcpy(policy->bound, bound, width);
    static const uint8_t zero[16] = {0};
    policy->wildcard = !memcmp(policy->bound, zero, sizeof(zero));
    policy->local = redp2p_candidate_local(candidate);
    return 1;
}

/**
 * Check one interface without accepting an arbitrary routed private address.
 * @return void.
 */
void redp2p_candidate_policy_interface(redp2p_destination_policy *policy,
    const uint8_t *address, unsigned prefix, unsigned index,
    const uint8_t *peer, redp2p_on_link_fn lookup, void *context) {
    if (!policy || !address) return;
    int match = redp2p_candidate_prefix(&policy->candidate, address, prefix);
    if (match < 0) {
        policy->forbidden = 1;
        return;
    }
    size_t width = policy->candidate.family == 4 ? 4 : 16;
    if (!policy->local || policy->allowed || !index ||
        (!policy->wildcard && memcmp(policy->bound, address, width))) return;
    if (match && !memcmp(policy->candidate.address, address, width)) {
        policy->allowed = 1;
        return;
    }
    if ((match || (peer && !memcmp(peer, policy->candidate.address, width))) &&
        lookup && lookup(&policy->candidate, policy->bound, policy->wildcard,
            index, context)) policy->allowed = 1;
}

/**
 * Apply the aggregate interface decision including subnet-edge vetoes.
 * @return Nonzero when the destination is eligible.
 */
int redp2p_candidate_policy_allowed(const redp2p_destination_policy *policy) {
    return policy && !policy->forbidden && (!policy->local || policy->allowed);
}

/**
 * Adapt the native selected-route lookup to the private policy evaluator.
 * @return Nonzero for a direct route on the requested interface.
 */
static int system_on_link(const redp2p_candidate *candidate,
    const uint8_t *bound, int wildcard, unsigned index, void *context) {
    (void)context;
    return on_link(candidate, bound, wildcard, index);
}

#if defined(_WIN32) || defined(__ANDROID__)
/**
 * Check one interface using the real system route.
 * @return void.
 */
static void check_interface(redp2p_destination_policy *policy,
    const uint8_t *address, unsigned prefix, unsigned index) {
    redp2p_candidate_policy_interface(policy, address, prefix, index, NULL,
        system_on_link, NULL);
}
#endif

#ifndef _WIN32
/**
 * Convert an interface netmask into a contiguous prefix length.
 * @return Zero for an invalid or empty prefix.
 */
static unsigned mask_prefix(const uint8_t *mask, unsigned width) {
    unsigned prefix = 0;
    int end = 0;
    for (unsigned i = 0; i < width * 8; ++i) {
        if (mask[i / 8] & (0x80u >> (i % 8))) {
            if (end) return 0;
            ++prefix;
        } else end = 1;
    }
    return prefix;
}

/**
 * Borrow the numeric bytes of an interface address.
 * @return Address bytes or NULL.
 */
static const uint8_t *interface_bytes(const struct sockaddr *address,
    int family) {
    if (!address || address->sa_family != family) return NULL;
    if (family == AF_INET)
        return (const uint8_t *)&((const struct sockaddr_in *)address)->sin_addr;
    return (const uint8_t *)&((const struct sockaddr_in6 *)address)->sin6_addr;
}
#endif

#ifdef __ANDROID__
/**
 * Inspect IPv4 interface prefixes on older Android without getifaddrs.
 * @return Nonzero when enumeration succeeded.
 */
static int check_legacy(redp2p_destination_policy *policy, int family) {
    if (family != AF_INET) return 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    struct ifreq *entries = malloc(65536);
    if (!entries) {
        close(fd);
        return 0;
    }
    struct ifconf config = {0};
    config.ifc_len = 65536;
    config.ifc_req = entries;
    int ok = !ioctl(fd, SIOCGIFCONF, &config) && config.ifc_len >= 0 &&
        config.ifc_len < 65536;
    if (ok) {
        size_t count = (size_t)config.ifc_len / sizeof(*entries);
        for (size_t i = 0; i < count; ++i) {
            struct ifreq flags = entries[i], mask = entries[i];
            struct ifreq index = entries[i];
            if (ioctl(fd, SIOCGIFFLAGS, &flags) ||
                !(flags.ifr_flags & IFF_UP) ||
                ioctl(fd, SIOCGIFNETMASK, &mask) ||
                ioctl(fd, SIOCGIFINDEX, &index)) continue;
            const uint8_t *a = interface_bytes(&entries[i].ifr_addr, family);
            const uint8_t *m = interface_bytes(&mask.ifr_netmask, family);
            if (a && m) check_interface(policy, a, mask_prefix(m, 4),
                (unsigned)index.ifr_ifindex);
        }
    }
    free(entries);
    close(fd);
    return ok;
}
#endif

/**
 * Evaluate the current local interface and route context for a destination.
 * @return Nonzero for an eligible numeric destination.
 */
int redp2p_candidate_destination(const redp2p_direct *direct,
    const redp2p_udp_endpoint *endpoint) {
    redp2p_destination_policy policy;
    redp2p_candidate candidate = {0};
    uint8_t bound[16] = {0};
    redp2p_udp_endpoint local;
    if (!endpoint || !memchr(endpoint->host, 0, sizeof(endpoint->host)) ||
        redp2p_direct_local(direct, &local)) return 0;
    int family = address_parse(endpoint->host, candidate.address);
    if (family == AF_UNSPEC || address_parse(local.host, bound) != family)
        return 0;
    candidate.family = family == AF_INET ? 4 : 6;
    candidate.type = REDP2P_HOST;
    candidate.port = endpoint->port;
    if (!redp2p_candidate_policy_init(&policy, &candidate, bound)) return 0;
#ifdef _WIN32
    ULONG size = 16384, status = ERROR_BUFFER_OVERFLOW;
    IP_ADAPTER_ADDRESSES *adapters = NULL;
    for (unsigned i = 0; i < 3 && size && size <= ADAPTER_LIMIT; ++i) {
        adapters = malloc(size);
        if (!adapters) return 0;
        status = GetAdaptersAddresses((ULONG)family,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
            GAA_FLAG_SKIP_DNS_SERVER, NULL, adapters, &size);
        if (status != ERROR_BUFFER_OVERFLOW) break;
        free(adapters);
        adapters = NULL;
    }
    if (status != NO_ERROR || !adapters) {
        free(adapters);
        return 0;
    }
    for (IP_ADAPTER_ADDRESSES *a = adapters; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        unsigned index = family == AF_INET ? a->IfIndex : a->Ipv6IfIndex;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress;
            u; u = u->Next) {
            if (u->DadState != IpDadStatePreferred &&
                u->DadState != IpDadStateDeprecated) continue;
            const struct sockaddr *sa = u->Address.lpSockaddr;
            if (!sa || sa->sa_family != family) continue;
            const uint8_t *bytes = family == AF_INET ?
                (const uint8_t *)&((const struct sockaddr_in *)sa)->sin_addr :
                (const uint8_t *)&((const struct sockaddr_in6 *)sa)->sin6_addr;
            check_interface(&policy, bytes, u->OnLinkPrefixLength, index);
        }
    }
    free(adapters);
#else
    struct ifaddrs *addresses = NULL;
#ifdef __ANDROID__
    int (*get_addresses)(struct ifaddrs **) = NULL;
    void (*free_addresses)(struct ifaddrs *) = NULL;
    void *get_symbol = dlsym(RTLD_DEFAULT, "getifaddrs");
    void *free_symbol = dlsym(RTLD_DEFAULT, "freeifaddrs");
    if (get_symbol && free_symbol) {
        memcpy(&get_addresses, &get_symbol, sizeof(get_addresses));
        memcpy(&free_addresses, &free_symbol, sizeof(free_addresses));
    }
    if (!get_addresses || get_addresses(&addresses)) {
        if (!check_legacy(&policy, family)) return 0;
        return redp2p_candidate_policy_allowed(&policy);
    }
#else
    if (getifaddrs(&addresses)) return 0;
#endif
    for (struct ifaddrs *a = addresses; a; a = a->ifa_next) {
        if (!(a->ifa_flags & IFF_UP)) continue;
        const uint8_t *address = interface_bytes(a->ifa_addr, family);
        const uint8_t *mask = interface_bytes(a->ifa_netmask, family);
        if (!address || !mask) continue;
        unsigned index = if_nametoindex(a->ifa_name);
        const uint8_t *peer = (a->ifa_flags & IFF_POINTOPOINT) ?
            interface_bytes(a->ifa_dstaddr, family) : NULL;
        redp2p_candidate_policy_interface(&policy, address,
            mask_prefix(mask, family == AF_INET ? 4 : 16), index, peer,
            system_on_link, NULL);
    }
#ifdef __ANDROID__
    free_addresses(addresses);
#else
    freeifaddrs(addresses);
#endif
#endif
    return redp2p_candidate_policy_allowed(&policy);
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
    size_t count = registration->count;
    if (!redp2p_candidate_add(registration, &endpoint, REDP2P_HOST) &&
        registration->count > count &&
        !redp2p_candidate_local(&registration->candidates[count]))
        registration->count = count;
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
 * Preserve bounded authenticated source evidence separately from signaling.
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
