/**
 * redp2p.c - Command line interface to REDP2P.
 * Summary: Command line interface to REDP2P.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "libredp2p.h"
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

static volatile sig_atomic_t stopped;
static atomic_int listener_error;

/**
 * Report a terminal listener or credential store error to the main loop.
 * @return void.
 */
static void runtime_error(int status, void *unused) {
    (void)unused;
    atomic_store(&listener_error, status);
}

/**
 * Request orderly shutdown from an operating-system signal.
 * @return void.
 */
static void stop(int sig) {
    (void)sig;
    stopped = 1;
}

/**
 * Parse unsigned decimal without accepting signs, suffixes or overflow.
 * @return Nonzero for a valid value within the supplied maximum.
 */
static int numeric(const char *s, size_t maximum, size_t *out) {
    size_t n = 0;
    if (!*s) return 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') return 0;
        unsigned digit = (unsigned)(*s - '0');
        if (digit > maximum || n > (maximum - digit) / 10) return 0;
        n = 10 * n + digit;
    }
    *out = n;
    return 1;
}

/**
 * Parse a positional host and port, including bracketed IPv6.
 * @return Nonzero for a valid endpoint.
 */
static int endpoint(char *value, const char **out_host, uint16_t *out_port) {
    char *host = value, *separator;
    size_t port;
    if (*host == '[') {
        ++host;
        separator = strchr(host, ']');
        if (!separator || separator[1] != ':' ||
            !numeric(separator + 2, UINT16_MAX, &port)) return 0;
    } else {
        separator = strchr(host, ':');
        if (!separator || !numeric(separator + 1, UINT16_MAX, &port))
            return 0;
    }
    if (separator == host) return 0;
    for (const char *p = host; p < separator; ++p)
        if ((unsigned char)*p <= 32 || *p == '/' || *p == '[' || *p == ']')
            return 0;
    *separator = 0;
    *out_host = host;
    *out_port = (uint16_t)port;
    return 1;
}

/**
 * Read a bounded TLS identity file with a trailing PEM terminator.
 * @return Owned bytes or NULL.
 */
static void *identity_file(const char *path, size_t *size) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    long length = -1;
    if (!fseek(fp, 0, SEEK_END)) length = ftell(fp);
    void *data = NULL;
    if (length > 0 && length <= 1024 * 1024 && !fseek(fp, 0, SEEK_SET)) {
        data = calloc((size_t)length + 1, 1);
        if (data && fread(data, 1, (size_t)length, fp) != (size_t)length) {
            free(data);
            data = NULL;
        }
    }
    fclose(fp);
    if (data) *size = (size_t)length;
    return data;
}

/**
 * Print the public command and global options.
 * @return void.
 */
static void usage(void) {
    puts("Usage: redp2p <command> [arguments] [options]");
    puts("\nCommands:");
    puts("  idx [<host>:<port>]     Run the signaling index");
    puts("\nOptions:");
    puts("  -h, --help              Show this help");
    puts("  -v, --version           Show version");
    puts("\nRun 'redp2p idx --help' for index options.");
}

/**
 * Print the standalone index command's supported arguments.
 * @return void.
 */
static void idx_help(void) {
    puts("Usage: redp2p idx [<host>:<port>] [options]");
    puts("\nOptions:");
    puts("  --url <url>               Public index URL");
    puts("  --cert <file>             TLS certificate file");
    puts("  --key <file>              TLS private key file");
    puts("  --proxy <ip>              Trusted proxy address (repeatable)");
    puts("  --pass <pass>             Publication password");
    puts("  --vip <id>:<pass>         Reserved publication credentials (repeatable)");
    puts("  --reserved <n>            Number of reserved publication slots");
    puts("  --max-pub <n>             Maximum active publications");
    puts("  --max-pending <n>         Maximum pending connections");
    puts("  --max-request <n>         Maximum request size in bytes");
    puts("  --lease <ms>              Publication lease in milliseconds");
    puts("  --pow <n>                 Registration HashWX effort (0 disables it)");
    puts("  --stun-bind <endpoint>    Private UDP bind host and port");
    puts("  --stun-public <endpoint>  Advertised UDP host and port");
    puts("  --stun-pow <n>            STUN HashWX effort (minimum 2)");
    puts("  --stun-lease <ms>         STUN credential lifetime in milliseconds");
    puts("  -h, --help                Show this help");
    puts("\nOmit the endpoint for loopback with an ephemeral port.");
    puts("Use [::1]:9876 for IPv6.");
    puts("STUN defaults to the signaling host and port, with positive PoW.");
}

/**
 * Run the standalone index using only its public library operations.
 * @return Zero for orderly shutdown, one for runtime and two for usage errors.
 */
static int run_index(int argc, char **argv) {
    kc_redp2p_index_options_t options = {0};
    kc_redp2p_tls_options_t tls = {0};
    kc_redp2p_index_t *idx = NULL;
    const char *cert = NULL, *key = NULL;
    kc_redp2p_vip_t *vips = calloc((size_t)argc, sizeof(*vips));
    const char **proxies = calloc((size_t)argc, sizeof(*proxies));
    int result = 2;
    uint16_t port = 0;
    if (!vips || !proxies) {
        result = 1;
        goto done;
    }
    options.vips = vips;
    options.trusted_proxies = proxies;
    options.error = runtime_error;
    int first = 2;
    if (first < argc && argv[first][0] != '-') {
        if (!endpoint(argv[first], &options.listen_host,
            &options.listen_port)) goto done;
        ++first;
    }
    for (int i = first; i < argc; ++i) {
        const char *name = argv[i];
        if (!strcmp(name, "--help") || !strcmp(name, "-h")) {
            idx_help();
            result = 0;
            goto done;
        }
        if (++i >= argc) goto done;
        char *value = argv[i];
        size_t n;
        if (!strcmp(name, "--url")) options.public_url = value;
        else if (!strcmp(name, "--pass")) options.password = value;
        else if (!strcmp(name, "--cert")) cert = value;
        else if (!strcmp(name, "--key")) key = value;
        else if (!strcmp(name, "--stun-bind")) {
            if (!endpoint(value, &options.stun_bind_host,
                &options.stun_bind_port)) goto done;
        } else if (!strcmp(name, "--stun-public")) {
            if (!endpoint(value, &options.stun_public_host,
                &options.stun_public_port)) goto done;
        }
        else if (!strcmp(name, "--proxy"))
            proxies[options.trusted_proxy_count++] = value;
        else if (!strcmp(name, "--vip")) {
            char *separator = strchr(value, ':');
            if (!separator || separator == value || !separator[1]) goto done;
            *separator = 0;
            vips[options.vip_count++] = (kc_redp2p_vip_t){value, separator + 1};
        } else if (!numeric(value, UINT_MAX, &n)) goto done;
        else if (!strcmp(name, "--reserved")) options.reserved_seats = n;
        else if (!strcmp(name, "--max-pub")) options.max_publications = n;
        else if (!strcmp(name, "--max-pending")) options.max_pending = n;
        else if (!strcmp(name, "--max-request")) options.max_request_bytes = n;
        else if (!strcmp(name, "--lease")) options.lease_ms = (unsigned)n;
        else if (!strcmp(name, "--pow")) options.pow_effort = (unsigned)n;
        else if (!strcmp(name, "--stun-pow") && n >= 2)
            options.stun_pow_effort = (unsigned)n;
        else if (!strcmp(name, "--stun-lease") && n >= 15000 && n <= 600000)
            options.stun_credential_ms = (unsigned)n;
        else goto done;
    }
    if (!!cert != !!key) goto done;
    result = 1;
    if (cert) {
        tls.certificate = identity_file(cert, &tls.certificate_size);
        tls.private_key = identity_file(key, &tls.private_key_size);
        if (!tls.certificate || !tls.private_key) {
            fputs("redp2p idx: cannot read TLS identity\n", stderr);
            goto done;
        }
        options.tls = &tls;
    }
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    int rc = kc_redp2p_index_open(&idx, &options);
    if (!rc) rc = kc_redp2p_index_port(idx, &port);
    if (rc) {
        fprintf(stderr, "redp2p idx: %s\n", kc_redp2p_strerror(rc));
        goto done;
    }
    printf("port=%u\n", (unsigned)port);
    fflush(stdout);
    while (!stopped && !atomic_load(&listener_error)) {
#ifdef _WIN32
        Sleep(100);
#else
        struct timespec delay = {0, 100000000};
        nanosleep(&delay, NULL);
#endif
    }
    rc = atomic_load(&listener_error);
    if (rc) fprintf(stderr, "redp2p idx: %s\n", kc_redp2p_strerror(rc));
    result = rc != 0;
done:
    if (result == 2) fputs("redp2p idx: invalid options; see idx --help\n", stderr);
    kc_redp2p_index_close(idx);
    free((void *)tls.certificate);
    volatile unsigned char *p = (volatile unsigned char *)tls.private_key;
    for (size_t i = 0; i < tls.private_key_size; ++i) p[i] = 0;
    free((void *)tls.private_key);
    free(proxies);
    free(vips);
    return result;
}

/**
 * Print CLI metadata or diagnose an unavailable operation.
 * @return Zero for help or version and two for invalid arguments.
 */
int main(int argc, char **argv) {
    if (argc == 2 && (!strcmp(argv[1], "-v") || !strcmp(argv[1], "--version"))) {
        puts(kc_redp2p_version());
        return 0;
    }
    if (argc == 2 && (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help"))) {
        usage();
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "idx")) return run_index(argc, argv);
    fputs("redp2p: unsupported command; see --help\n", stderr);
    return 2;
}
