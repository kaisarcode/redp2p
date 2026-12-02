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
#include <errno.h>
#include <poll.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

static volatile sig_atomic_t stopped;
static atomic_int listener_error;
static int input_error;
#ifdef _WIN32
static atomic_int console_stopped;
#endif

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

#ifdef _WIN32

/**
 * Request orderly shutdown from a Windows console control event.
 * @return TRUE for handled console events.
 */
static BOOL WINAPI console_stop(DWORD event) {
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) return FALSE;
    atomic_store(&console_stopped, 1);
    return TRUE;
}
#endif

/**
 * Register the platform's orderly process shutdown handlers.
 * @return void.
 */
static void setup_stop(void) {
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
#ifdef _WIN32
    SetConsoleCtrlHandler(console_stop, TRUE);
#endif
}

/**
 * Check whether standard input supports pipe-based process supervision.
 * @return Nonzero for an input pipe.
 */
static int input_pipe(void) {
#ifdef _WIN32
    return GetFileType(GetStdHandle(STD_INPUT_HANDLE)) == FILE_TYPE_PIPE;
#else
    struct stat info;
    return !fstat(STDIN_FILENO, &info) && S_ISFIFO(info.st_mode);
#endif
}

/**
 * Read the internal process supervision setting.
 * @return Nonzero when pipe supervision is explicitly enabled.
 */
static int input_supervised(void) {
    const char *value = getenv("KC_REDP2P_SUPERVISED");
    return value && !strcmp(value, "1");
}

/**
 * Detect closure of the supervisor's input pipe without blocking.
 * @return Nonzero on EOF or an input failure.
 */
static int input_closed(void) {
    char data[256];
#ifdef _WIN32
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD available = 0, count = 0;
    if (PeekNamedPipe(input, NULL, 0, NULL, &available, NULL)) {
        if (!available) return 0;
        DWORD size = available < sizeof(data) ? available : sizeof(data);
        if (ReadFile(input, data, size, &count, NULL)) return !count;
    }
    DWORD error = GetLastError();
    if (error == ERROR_BROKEN_PIPE || error == ERROR_HANDLE_EOF ||
        error == ERROR_NO_DATA) return 1;
#else
    struct pollfd probe = {STDIN_FILENO, POLLIN, 0};
    int ready = poll(&probe, 1, 0);
    if (!ready || (ready < 0 && errno == EINTR)) return 0;
    if (ready > 0 && (probe.revents & (POLLIN | POLLHUP))) {
        ssize_t n = read(STDIN_FILENO, data, sizeof(data));
        if (n >= 0) return n == 0;
        if (errno == EINTR || errno == EAGAIN) return 0;
    }
#endif
    fputs("redp2p: input pipe failed\n", stderr);
    input_error = 1;
    return 1;
}

/**
 * Check whether the process received an orderly shutdown request.
 * @return Nonzero after a shutdown request.
 */
static int stop_requested(int exit_on_eof) {
#ifdef _WIN32
    if (atomic_load(&console_stopped)) return 1;
#endif
    return stopped || (exit_on_eof && input_closed());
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
        if ((unsigned char)*p <= 32 || *p == '/' || *p == '[' ||
            *p == ']' || *p == '@' || *p == '?' || *p == '#') return 0;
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
    puts("  idx [<host>:<port>]  Run the signaling index");
    puts("  pub <id>@<index>     Publish a local service");
    puts("  con <id>@<index>     Consume a published service");
    puts("\nOptions:");
    puts("  -h, --help           Show this help");
    puts("  -v, --version        Show version");
    puts("\nRun 'redp2p <command> --help' for command options.");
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
    puts("  --pass <pass>             Global index authentication password");
    puts("  --vip <id>:<pass>         Reserved publication credentials (repeatable)");
    puts("  --reserved <n>            Number of reserved publication slots");
    puts("  --max-pub <n>             Maximum active publications");
    puts("  --max-ids <n>             Maximum persistent identities (4096)");
    puts("  --id-ttl <seconds>        Inactivity retention (15552000; 0 disables)");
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
    int result = 2, exit_on_eof = input_supervised();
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
        } else if (!strcmp(name, "--proxy"))
            proxies[options.trusted_proxy_count++] = value;
        else if (!strcmp(name, "--vip")) {
            char *separator = strchr(value, ':');
            if (!separator || separator == value || !separator[1]) goto done;
            *separator = 0;
            vips[options.vip_count++] = (kc_redp2p_vip_t){value, separator + 1};
        } else if (!numeric(value, UINT_MAX, &n)) goto done;
        else if (!strcmp(name, "--reserved")) options.reserved_seats = n;
        else if (!strcmp(name, "--max-pub")) options.max_publications = n;
        else if (!strcmp(name, "--max-ids") && n) options.max_identities = n;
        else if (!strcmp(name, "--id-ttl")) {
            options.identity_ttl_seconds = n;
            options.identity_ttl_disabled = !n;
        }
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
    if (exit_on_eof && !input_pipe()) {
        fputs("redp2p: supervised input must be a pipe\n", stderr);
        goto done;
    }
    if (cert) {
        tls.certificate = identity_file(cert, &tls.certificate_size);
        tls.private_key = identity_file(key, &tls.private_key_size);
        if (!tls.certificate || !tls.private_key) {
            fputs("redp2p idx: cannot read TLS identity\n", stderr);
            goto done;
        }
        options.tls = &tls;
    }
    setup_stop();
    int rc = kc_redp2p_index_open(&idx, &options);
    if (!rc) rc = kc_redp2p_index_port(idx, &port);
    if (rc) {
        fprintf(stderr, "redp2p idx: %s\n", kc_redp2p_strerror(rc));
        goto done;
    }
    printf("port=%u\n", (unsigned)port);
    fflush(stdout);
    while (!stop_requested(exit_on_eof) && !atomic_load(&listener_error)) {
#ifdef _WIN32
        Sleep(100);
#else
        struct timespec delay = {0, 100000000};
        nanosleep(&delay, NULL);
#endif
    }
    rc = atomic_load(&listener_error);
    if (rc) fprintf(stderr, "redp2p idx: %s\n", kc_redp2p_strerror(rc));
    result = rc != 0 || input_error;
done:
    if (result == 2) fputs("redp2p idx: invalid options; see idx --help\n", stderr);
    kc_redp2p_index_close(idx);
    if (!result && atomic_load(&listener_error)) result = 1;
    free((void *)tls.certificate);
    volatile unsigned char *p = (volatile unsigned char *)tls.private_key;
    for (size_t i = 0; i < tls.private_key_size; ++i) p[i] = 0;
    free((void *)tls.private_key);
    free(proxies);
    free(vips);
    return result;
}

/**
 * Validate the compact publication and HTTPS authority syntax.
 * @return Nonzero for a valid publication address.
 */
static int publication_address(char *value, const char **id,
    const char **index) {
    char *at = strchr(value, '@');
    if (!at || at == value || (size_t)(at - value) > KC_REDP2P_ID_MAX)
        return 0;
    for (const char *p = value; p < at; ++p)
        if ((*p < 'a' || *p > 'z') && (*p < 'A' || *p > 'Z') &&
            (*p < '0' || *p > '9')) return 0;
    const char *host = at + 1, *end, *port = NULL;
    int ipv6 = *host == '[';
    if (ipv6) {
        ++host;
        end = strchr(host, ']');
        if (!end || (end[1] && end[1] != ':')) return 0;
        if (end[1]) port = end + 2;
    } else {
        end = strchr(host, ':');
        if (end) port = end + 1;
        else end = host + strlen(host);
    }
    if (end == host || end - host > 255) return 0;
    for (const char *p = host; p < end; ++p)
        if ((*p < 'a' || *p > 'z') && (*p < 'A' || *p > 'Z') &&
            (*p < '0' || *p > '9') && *p != '.' && *p != '-' &&
            (!ipv6 || *p != ':')) return 0;
    size_t n;
    if (port && (!numeric(port, UINT16_MAX, &n) || !n)) return 0;
    *at = 0;
    *id = value;
    *index = at + 1;
    return 1;
}

/**
 * Parse a local service or listener endpoint with a loopback default.
 * @return Nonzero for a valid local endpoint.
 */
static int local_endpoint(char *value, const char **host, uint16_t *port) {
    size_t n;
    if (numeric(value, UINT16_MAX, &n)) {
        *host = NULL;
        *port = (uint16_t)n;
        return 1;
    }
    return endpoint(value, host, port);
}

/**
 * Print the endpoint command's supported arguments.
 * @return void.
 */
static void bridge_help(int publishing) {
    printf("Usage: redp2p %s <id>@<host>[:<port>] [options]\n",
        publishing ? "pub" : "con");
    puts("\nOptions:");
    puts("  --tcp <endpoint>  Local TCP endpoint");
    puts("  --udp <endpoint>  Local UDP endpoint");
    if (publishing)
        puts("  --pass <pass>     Index authentication password");
    puts("  --timeout <ms>    Connection timeout in milliseconds");
    puts("  -h, --help        Show this help");
    puts("\nChoose exactly one of --tcp or --udp.");
    puts("Endpoints accept PORT or HOST:PORT; bare ports use loopback.");
    puts("Index access uses verified HTTPS, with port 443 by default.");
    if (!publishing) puts("Use local port 0 to select an available port.");
}

/**
 * Report an association or runtime error without closing other channels.
 * @return void.
 */
static void bridge_error(int status, void *context) {
    const char *role = context;
    fprintf(stderr, "redp2p %s: %s\n", role, kc_redp2p_strerror(status));
    atomic_store(&listener_error, status);
}

/**
 * Run a local service or listener using the public bridge contract.
 * @return Zero on orderly shutdown, one on failure or two on invalid input.
 */
static int run_bridge(int argc, char **argv, int publishing) {
    kc_redp2p_bridge_t *bridge = NULL;
    kc_redp2p_bridge_options_t options = {0};
    kc_redp2p_publisher_options_t pub = {0};
    kc_redp2p_consumer_options_t con = {0};
    const char *role = publishing ? "pub" : "con";
    const char *id = NULL, *index = NULL, *pass = NULL;
    unsigned timeout = 0;
    int mode = 0, result = 2, exit_on_eof = input_supervised();
    if (argc == 3 && (!strcmp(argv[2], "--help") ||
        !strcmp(argv[2], "-h"))) {
        bridge_help(publishing);
        return 0;
    }
    if (argc < 3 || !publication_address(argv[2], &id, &index)) goto done;
    for (int i = 3; i < argc; ++i) {
        const char *name = argv[i];
        if (++i >= argc) goto done;
        char *value = argv[i];
        if (!strcmp(name, "--tcp") || !strcmp(name, "--udp")) {
            if (mode || !local_endpoint(value, &options.host,
                &options.port)) goto done;
            mode = !strcmp(name, "--tcp") ? KC_REDP2P_TCP : KC_REDP2P_UDP;
        } else if (publishing && !strcmp(name, "--pass") && !pass && *value)
            pass = value;
        else if (!strcmp(name, "--timeout") && !timeout) {
            size_t n;
            if (!numeric(value, UINT_MAX, &n) || !n) goto done;
            timeout = (unsigned)n;
        } else goto done;
    }
    if (!mode || (publishing && !options.port)) goto done;
    result = 1;
    if (exit_on_eof && !input_pipe()) {
        fputs("redp2p: supervised input must be a pipe\n", stderr);
        goto done;
    }
    if (publishing) {
        pub.index = index;
        pub.id = id;
        pub.protocol = mode;
        pub.password = pass;
        pub.connect_timeout_ms = timeout;
        pub.error = bridge_error;
        pub.userdata = (void *)role;
        options.publisher = &pub;
    } else {
        con.index = index;
        con.id = id;
        con.protocol = mode;
        con.connect_timeout_ms = timeout;
        con.error = bridge_error;
        con.userdata = (void *)role;
        options.consumer = &con;
    }
    setup_stop();
    int rc = kc_redp2p_bridge_open(&bridge, &options);
    uint16_t port = options.port;
    if (!rc && !publishing) rc = kc_redp2p_bridge_port(bridge, &port);
    if (rc) {
        fprintf(stderr, "redp2p %s: %s\n", role, kc_redp2p_strerror(rc));
        goto done;
    }
    printf("port=%u\n", (unsigned)port);
    fflush(stdout);
    while (!stop_requested(exit_on_eof)) {
#ifdef _WIN32
        Sleep(100);
#else
        struct timespec delay = {0, 100000000};
        nanosleep(&delay, NULL);
#endif
    }
    result = atomic_load(&listener_error) != 0 || input_error;
done:
    if (result == 2)
        fprintf(stderr, "redp2p %s: invalid options; see %s --help\n",
            role, role);
    kc_redp2p_bridge_close(bridge);
    if (!result && atomic_load(&listener_error)) result = 1;
    return result;
}

/**
 * Dispatch one command or print global metadata.
 * @return Zero for success, one on failure or two on invalid input.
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
    if (argc >= 2 && !strcmp(argv[1], "pub")) return run_bridge(argc, argv, 1);
    if (argc >= 2 && !strcmp(argv[1], "con")) return run_bridge(argc, argv, 0);
    fputs("redp2p: unsupported command; see --help\n", stderr);
    return 2;
}
