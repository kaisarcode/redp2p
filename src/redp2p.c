/**
 * redp2p.c - Command line frontend for libredp2p.
 * Summary: Signaling index, peer channels and local bridges.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "index-identity.h"
#include "libredp2p.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#endif

#ifndef KC_REDP2P_VERSION
#define KC_REDP2P_VERSION "0.1.0"
#endif

/**
 * Sleeps briefly while a foreground command waits for peers.
 * @return None.
 */
static void cli_sleep(void)
{
#if defined(_WIN32)
    Sleep(50);
#else
    struct timespec request;
    request.tv_sec = 0;
    request.tv_nsec = 50000000L;
    nanosleep(&request, NULL);
#endif
}

/**
 * Prints the public rendezvous UID assigned by an index.
 * @param uid Assigned UID.
 * @param userdata Unused callback context.
 * @return None.
 */
static void print_uid(const char *uid, void *userdata)
{
    (void)userdata;
    if (!uid) return;
    printf("uid %s\n", uid);
    fflush(stdout);
}

/**
 * Prints command usage.
 * @param out Output stream.
 * @return None.
 */
static void usage(FILE *out)
{
    fprintf(out,
        "Usage:\n"
        "  redp2p idx <host:port> [options]\n"
        "  redp2p pub <index> --stun <host:port> [options]\n"
        "  redp2p con <index> <uid> --stun <host:port> [options]\n"
        "\nOptions:\n"
        "  -t MS, --ttl MS        Registration TTL for idx (default 60000)\n"
        "  -s N, --seats N        Seats for idx (default 64)\n"
        "  -p N, --pow N          HashWX effort (default 256)\n"
        "      --stun            STUN server endpoint\n"
        "      --listen          Local endpoint to expose (default 127.0.0.1:8080)\n"
        "      --service         Local service to expose remotely\n"
        "      --tcp             Local TCP endpoint (default)\n"
        "      --udp             Local UDP endpoint\n"
        "  -h, --help            Show this help\n"
        "  -v, --version         Show the library version\n");
}

/**
 * Runs one HTTPS signaling index until interrupted.
 * @param argc Argument count.
 * @param argv Argument vector.
 * @return Zero on success, one on failure.
 */
static int command_idx(int argc, char **argv)
{
    kc_redp2p_index_options_t options;
    kc_redp2p_index_t *index = NULL;
    char host[KC_REDP2P_HOST_SIZE];
    unsigned short port = 0U;
    int rc;
    int arg = 2;

    if (argc <= 2) {
        usage(stderr);
        return 1;
    }
    memset(&options, 0, sizeof(options));
    if (sscanf(argv[arg++], "%95[^:]:%hu", host, &port) != 2 || !port)
        return KC_REDP2P_EFORMAT;
    while (arg < argc) {
        if ((strcmp(argv[arg], "-t") == 0 ||
            strcmp(argv[arg], "--ttl") == 0) && arg + 1 < argc) {
            options.ttl_ms = strtoull(argv[++arg], NULL, 10);
        } else if ((strcmp(argv[arg], "-s") == 0 ||
            strcmp(argv[arg], "--seats") == 0) && arg + 1 < argc) {
            options.seats = (size_t)strtoull(argv[++arg], NULL, 10);
        } else if ((strcmp(argv[arg], "-p") == 0 ||
            strcmp(argv[arg], "--pow") == 0) && arg + 1 < argc) {
            options.pow = strtoull(argv[++arg], NULL, 10);
        } else {
            return KC_REDP2P_EINVAL;
        }
        arg++;
    }
    options.host = host;
    options.port = port;
    options.certificate =
        (const unsigned char *)kc_redp2p_index_certificate;
    options.certificate_size = strlen(kc_redp2p_index_certificate);
    options.private_key =
        (const unsigned char *)kc_redp2p_index_private_key;
    options.private_key_size = strlen(kc_redp2p_index_private_key);
    rc = kc_redp2p_index_open(&index, &options);
    if (rc != KC_REDP2P_OK) {
        fprintf(stderr, "redp2p: %s\n", kc_redp2p_strerror(rc));
        return 1;
    }
    printf("index %s:%u\n", host, (unsigned)port);
    fflush(stdout);
    for (;;) cli_sleep();
}

/**
 * Runs one publisher or consumer channel with a local bridge.
 * @param argc Argument count.
 * @param argv Argument vector.
 * @param role Zero for publisher, nonzero for consumer.
 * @return Zero on success, one on failure.
 */
static int command_session(int argc, char **argv, int role)
{
    kc_redp2p_channel_options_t channel_options;
    kc_redp2p_bridge_options_t bridge_options;
    kc_redp2p_channel_t *channel = NULL;
    kc_redp2p_bridge_t *bridge = NULL;
    char stun_host[KC_REDP2P_HOST_SIZE];
    char endpoint[KC_REDP2P_ENDPOINT_SIZE];
    unsigned short stun_port = 0U;
    const char *index = NULL;
    const char *uid = NULL;
    const char *listen = "127.0.0.1:8080";
    const char *service = NULL;
    uint64_t pow = 0U;
    int protocol = KC_REDP2P_TCP;
    char host[KC_REDP2P_HOST_SIZE];
    unsigned short port = 0U;
    int rc;
    int arg = role ? 4 : 3;

    if (argc <= arg) {
        usage(stderr);
        return 1;
    }
    index = argv[2];
    if (role) uid = argv[3];
    memset(&channel_options, 0, sizeof(channel_options));
    memset(&bridge_options, 0, sizeof(bridge_options));
    while (arg < argc) {
        if (strcmp(argv[arg], "--stun") == 0 && arg + 1 < argc) {
            if (sscanf(argv[++arg], "%95[^:]:%hu", stun_host,
                &stun_port) != 2) return KC_REDP2P_EFORMAT;
        } else if (strcmp(argv[arg], "--listen") == 0 && arg + 1 < argc) {
            listen = argv[++arg];
        } else if (strcmp(argv[arg], "--service") == 0 && arg + 1 < argc) {
            service = argv[++arg];
        } else if (strcmp(argv[arg], "--pow") == 0 && arg + 1 < argc) {
            pow = strtoull(argv[++arg], NULL, 10);
        } else if (strcmp(argv[arg], "--tcp") == 0) {
            protocol = KC_REDP2P_TCP;
        } else if (strcmp(argv[arg], "--udp") == 0) {
            protocol = KC_REDP2P_UDP;
        } else {
            return KC_REDP2P_EINVAL;
        }
        arg++;
    }
    if (!stun_port) return KC_REDP2P_EINVAL;
    channel_options.index = index;
    channel_options.uid = uid;
    channel_options.stun_host = stun_host;
    channel_options.stun_port = stun_port;
    channel_options.pow = pow;
    channel_options.ca =
        (const unsigned char *)kc_redp2p_index_certificate;
    channel_options.ca_size = strlen(kc_redp2p_index_certificate);
    channel_options.timeout_ms = 30000U;
    if (!role) {
        channel_options.uid_fn = print_uid;
    }
    rc = kc_redp2p_channel_open(&channel, &channel_options, NULL, NULL);
    if (rc != KC_REDP2P_OK) {
        fprintf(stderr, "redp2p: %s\n", kc_redp2p_strerror(rc));
        return 1;
    }
    rc = kc_redp2p_channel_wait(channel, 30000U);
    if (rc != KC_REDP2P_OK) {
        fprintf(stderr, "redp2p: %s\n", kc_redp2p_strerror(rc));
        kc_redp2p_channel_close(channel);
        return 1;
    }
    printf("peer %s\n", kc_redp2p_channel_peer(channel));
    if (service) {
        if (sscanf(service, "%95[^:]:%hu", host, &port) != 2)
            port = 0U;
        bridge_options.role = KC_REDP2P_BRIDGE_SERVICE;
        bridge_options.service_host = host;
        bridge_options.service_port = port;
        snprintf(endpoint, sizeof(endpoint), "%s:%u", host, (unsigned)port);
    } else {
        if (sscanf(listen, "%95[^:]:%hu", host, &port) != 2)
            port = 0U;
        bridge_options.role = KC_REDP2P_BRIDGE_LISTEN;
        bridge_options.local_host = host;
        bridge_options.local_port = port;
        snprintf(endpoint, sizeof(endpoint), "%s:%u", host, (unsigned)port);
    }
    if (!port) {
        kc_redp2p_channel_close(channel);
        return 1;
    }
    bridge_options.channel = channel;
    bridge_options.protocol = protocol;
    rc = kc_redp2p_bridge_open(&bridge, &bridge_options);
    if (rc != KC_REDP2P_OK) {
        fprintf(stderr, "redp2p: %s\n", kc_redp2p_strerror(rc));
        kc_redp2p_channel_close(channel);
        return 1;
    }
    printf("bridge %s %s\n", endpoint,
        protocol == KC_REDP2P_TCP ? "tcp" : "udp");
    fflush(stdout);
    for (;;) cli_sleep();
}

/**
 * Dispatches one command-line invocation.
 * @param argc Argument count.
 * @param argv Argument vector.
 * @return Zero on success, one on failure.
 */
int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(stderr);
        return 1;
    }
    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "-v") == 0 || strcmp(argv[1], "--version") == 0) {
        printf("%s\n", KC_REDP2P_VERSION);
        return 0;
    }
    if (strcmp(argv[1], "idx") == 0) return command_idx(argc, argv);
    if (strcmp(argv[1], "pub") == 0) return command_session(argc, argv, 0);
    if (strcmp(argv[1], "con") == 0) return command_session(argc, argv, 1);
    usage(stderr);
    return 1;
}
