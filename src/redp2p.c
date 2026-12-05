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
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <TargetConditionals.h>
#endif
#endif

static volatile sig_atomic_t stopped;
static atomic_int listener_error;
static int startup_child;
static int startup_sent;
static int startup_status = KC_REDP2P_ENET;
#define STARTUP_LIMIT 120000u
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
 * Check whether the process received an orderly shutdown request.
 * @return Nonzero after a shutdown request.
 */
static int stop_requested(void) {
#ifdef _WIN32
    if (atomic_load(&console_stopped)) return 1;
#endif
    return stopped;
}

/**
 * Read a monotonic timestamp for bounded startup.
 * @return Milliseconds.
 */
static uint64_t startup_now(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
#endif
}

/**
 * Wait for the invoking command to acknowledge successful readiness.
 * @return Nonzero only for a complete startup acknowledgement.
 */
static int startup_ack(void) {
    uint64_t deadline = startup_now() + 10000u;
#ifdef _WIN32
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    while (startup_now() < deadline) {
        DWORD available = 0, count = 0;
        char ack;
        if (!PeekNamedPipe(input, NULL, 0, NULL, &available, NULL)) return 0;
        if (available)
            return ReadFile(input, &ack, 1, &count, NULL) && count == 1 &&
                ack == 'Y';
        Sleep(10);
    }
#else
    while (startup_now() < deadline) {
        struct pollfd probe = {STDIN_FILENO, POLLIN, 0};
        int rc = poll(&probe, 1, 100);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) return 0;
        if (rc) {
            char ack;
            return read(STDIN_FILENO, &ack, 1) == 1 && ack == 'Y';
        }
    }
#endif
    return 0;
}

/**
 * Publish readiness and disconnect the startup channel from the owner.
 * @return Nonzero when the invoking command received a complete line.
 */
static int ready(const char *line) {
    if (startup_child && fputs("OK ", stdout) == EOF) return 0;
    if (puts(line) == EOF || fflush(stdout)) return 0;
    startup_sent = 1;
    if (startup_child) {
        if (!startup_ack()) return 0;
#ifdef _WIN32
        if (!freopen("NUL", "w", stdout) || !freopen("NUL", "r", stdin))
            return 0;
#else
        if (!freopen("/dev/null", "w", stdout) ||
            !freopen("/dev/null", "r", stdin)) return 0;
#endif
    }
    return 1;
}

/**
 * Format and publish one actual listener port.
 * @return Nonzero on success.
 */
static int ready_port(uint16_t port) {
    char line[32];
    snprintf(line, sizeof(line), "port=%u", (unsigned)port);
    return ready(line);
}

/**
 * Report failed startup to the invoking command after native cleanup.
 * @return void.
 */
static void startup_failed(int result) {
    if (startup_child && !startup_sent) {
        printf("ERR %d %d\n", result, startup_status);
        fflush(stdout);
    }
}

/**
 * Decode the private readiness line without exposing bootstrap details.
 * @return CLI exit status.
 */
static int startup_result(char *line) {
    size_t length = strlen(line);
    if (!length || line[length - 1] != '\n') return 1;
    if (!strncmp(line, "OK ", 3) && length > 4) {
        if (fputs(line + 3, stdout) == EOF || fflush(stdout)) return 1;
        return 0;
    }
    int result, status;
    if (sscanf(line, "ERR %d %d", &result, &status) == 2) {
        if (result == 2) fputs("redp2p: invalid options; see --help\n", stderr);
        else fprintf(stderr, "redp2p: %s\n", kc_redp2p_strerror(status));
        return result == 2 ? 2 : 1;
    }
    return 1;
}

/**
 * Start the selected owner and wait for its private readiness handshake.
 * @return CLI status, or negative in the detached owner.
 */
static int detach_owner(void) {
    char line[KC_REDP2P_ADDRESS_MAX + 64] = {0};
    size_t n = 0;
    uint64_t deadline = startup_now() + STARTUP_LIMIT;
#ifdef _WIN32
    SECURITY_ATTRIBUTES attrs = {sizeof(attrs), NULL, TRUE};
    HANDLE reader = NULL, writer = NULL, ack_read = NULL, ack_write = NULL;
    HANDLE sink = INVALID_HANDLE_VALUE;
    STARTUPINFOEXA info = {0};
    PROCESS_INFORMATION child = {0};
    SIZE_T attributes_size = 0;
    int attributes_ready = 0;
    char *command = NULL;
    int rc = 1;
    if (!CreatePipe(&reader, &writer, &attrs, 0) ||
        !CreatePipe(&ack_read, &ack_write, &attrs, 0) ||
        !SetHandleInformation(reader, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(ack_write, HANDLE_FLAG_INHERIT, 0)) goto done;
    sink = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &attrs, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (sink == INVALID_HANDLE_VALUE) goto done;
    const char *original = GetCommandLineA();
    command = malloc(strlen(original) + 1);
    if (!command) goto done;
    strcpy(command, original);
    info.StartupInfo.cb = sizeof(info);
    info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    info.StartupInfo.hStdInput = ack_read;
    info.StartupInfo.hStdOutput = writer;
    info.StartupInfo.hStdError = sink;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attributes_size);
    if (!attributes_size) goto done;
    info.lpAttributeList = malloc(attributes_size);
    if (!info.lpAttributeList ||
        !InitializeProcThreadAttributeList(info.lpAttributeList, 1, 0,
            &attributes_size)) goto done;
    attributes_ready = 1;
    HANDLE inherited[] = {ack_read, writer, sink};
    if (!UpdateProcThreadAttribute(info.lpAttributeList, 0,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited),
        NULL, NULL)) goto done;
    if (!SetEnvironmentVariableA("KC_REDP2P_BOOTSTRAP", "1")) goto done;
    BOOL launched = CreateProcessA(NULL, command, NULL, NULL, TRUE,
        DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP |
        EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &info.StartupInfo, &child);
    SetEnvironmentVariableA("KC_REDP2P_BOOTSTRAP", NULL);
    if (!launched) goto done;
    CloseHandle(writer);
    writer = NULL;
    CloseHandle(ack_read);
    ack_read = NULL;
    while (n < sizeof(line) - 1 && startup_now() < deadline) {
        DWORD available = 0, count = 0;
        if (!PeekNamedPipe(reader, NULL, 0, NULL, &available, NULL)) break;
        if (!available) {
            if (WaitForSingleObject(child.hProcess, 0) != WAIT_TIMEOUT)
                break;
            Sleep(10);
            continue;
        }
        if (!ReadFile(reader, line + n, 1, &count, NULL) || count != 1)
            break;
        if (line[n] == '\r') continue;
        if (line[n++] == '\n') break;
    }
    rc = startup_result(line);
    if (!rc) {
        DWORD written = 0;
        if (!WriteFile(ack_write, "Y", 1, &written, NULL) || written != 1)
            rc = 1;
    }
    if (rc && WaitForSingleObject(child.hProcess, 1000) == WAIT_TIMEOUT) {
        TerminateProcess(child.hProcess, 1);
        WaitForSingleObject(child.hProcess, INFINITE);
    }
done:
    if (child.hThread) CloseHandle(child.hThread);
    if (child.hProcess) CloseHandle(child.hProcess);
    if (reader) CloseHandle(reader);
    if (writer) CloseHandle(writer);
    if (ack_read) CloseHandle(ack_read);
    if (ack_write) CloseHandle(ack_write);
    if (sink != INVALID_HANDLE_VALUE) CloseHandle(sink);
    if (attributes_ready) DeleteProcThreadAttributeList(info.lpAttributeList);
    free(info.lpAttributeList);
    free(command);
#elif defined(__APPLE__) && TARGET_OS_IPHONE
    (void)line;
    (void)deadline;
    int rc = 1;
    fputs("redp2p: detached CLI owners are unavailable on this platform\n",
        stderr);
#else
    int channel[2], acknowledgement[2];
    if (pipe(channel)) return 1;
    if (pipe(acknowledgement)) {
        close(channel[0]);
        close(channel[1]);
        return 1;
    }
    fflush(NULL);
    signal(SIGPIPE, SIG_IGN);
    pid_t child = fork();
    if (!child) {
        close(channel[0]);
        close(acknowledgement[1]);
        if (setsid() < 0) _exit(1);
        int sink = open("/dev/null", O_RDWR);
        if (sink < 0 || dup2(acknowledgement[0], STDIN_FILENO) < 0 ||
            dup2(sink, STDERR_FILENO) < 0 ||
            dup2(channel[1], STDOUT_FILENO) < 0) _exit(1);
        if (acknowledgement[0] > STDERR_FILENO) close(acknowledgement[0]);
        if (sink > STDERR_FILENO) close(sink);
        if (channel[1] > STDERR_FILENO) close(channel[1]);
        signal(SIGHUP, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        startup_child = 1;
        return -1;
    }
    close(channel[1]);
    close(acknowledgement[0]);
    if (child < 0) {
        close(acknowledgement[1]);
        close(channel[0]);
        return 1;
    }
    while (n < sizeof(line) - 1 && startup_now() < deadline) {
        struct pollfd probe = {channel[0], POLLIN, 0};
        int available = poll(&probe, 1, 100);
        if (available < 0 && errno == EINTR) continue;
        if (available < 0) break;
        if (!available) continue;
        if (read(channel[0], line + n, 1) != 1) break;
        if (line[n++] == '\n') break;
    }
    close(channel[0]);
    int rc = startup_result(line);
    if (!rc && write(acknowledgement[1], "Y", 1) != 1) rc = 1;
    close(acknowledgement[1]);
    if (rc) {
        if (strncmp(line, "ERR ", 4)) kill(child, SIGTERM);
        uint64_t end = startup_now() + 1000;
        pid_t waited = 0;
        while (startup_now() < end) {
            waited = waitpid(child, NULL, WNOHANG);
            if (waited == child || (waited < 0 && errno != EINTR)) break;
            struct timespec delay = {0, 10000000};
            nanosleep(&delay, NULL);
        }
        if (waited != child) {
            kill(child, SIGKILL);
            while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
        }
    }
#endif
    if (rc && !n) fputs("redp2p: startup handshake failed\n", stderr);
    return rc;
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
static int parse_endpoint(char *value, const char **out_host, uint16_t *out_port,
    uint16_t default_port) {
    char *host = value, *separator;
    size_t port = default_port;
    if (*host == '[') {
        ++host;
        separator = strchr(host, ']');
        if (!separator) return 0;
        if (separator[1]) {
            if (separator[1] != ':' ||
                !numeric(separator + 2, UINT16_MAX, &port)) return 0;
        } else if (!default_port) return 0;
    } else {
        separator = strchr(host, ':');
        if (separator) {
            if (!numeric(separator + 1, UINT16_MAX, &port)) return 0;
        } else {
            if (!default_port) return 0;
            separator = host + strlen(host);
        }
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
 * Parse a listener endpoint with a required explicit port.
 * @return Nonzero for a valid endpoint.
 */
static int endpoint(char *value, const char **out_host, uint16_t *out_port) {
    return parse_endpoint(value, out_host, out_port, 0);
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
    puts("  pub <index>          Publish a new local service");
    puts("  pub <id>@<index>     Resume a retained publication");
    puts("  con <id>@<index>     Consume a published service");
    puts("\nStarts return after readiness; use --list, --close or --delete.");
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
    puts("       redp2p idx --list");
    puts("       redp2p idx <host>:<port> --list|--close|--delete");
    puts("       redp2p idx <host>:<port> <id> --delete");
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
    puts("  --stun <host>[:<port>]    Advertised integrated STUN endpoint");
    puts("  -l, --list                List local indexes or retained identities");
    puts("  -c, --close               Stop an index without deleting state");
    puts("  -d, --delete              Delete an index or its selected identity");
    puts("  -h, --help                Show this help");
    puts("\nOmit the endpoint for loopback with an ephemeral port.");
    puts("Use [::1]:9876 for IPv6.");
    puts("Integrated STUN uses UDP port 3478 unless specified.");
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
    int stun = 0, legacy_stun_address = 0;
    int first = 2;
    if (first < argc && argv[first][0] != '-') {
        if (!endpoint(argv[first], &options.listen_host,
            &options.listen_port)) goto done;
        ++first;
    }
    for (int i = first; i < argc; ++i) {
        const char *name = argv[i];
        if (!strcmp(name, "--help") || !strcmp(name, "-h")) {
            if (argc == 3) {
                idx_help();
                result = 0;
            }
            goto done;
        }
        if (++i >= argc) goto done;
        char *value = argv[i];
        size_t n;
        if (!strcmp(name, "--url")) options.public_url = value;
        else if (!strcmp(name, "--pass")) options.password = value;
        else if (!strcmp(name, "--cert")) cert = value;
        else if (!strcmp(name, "--key")) key = value;
        else if (!strcmp(name, "--stun")) {
            if (stun || legacy_stun_address) goto done;
            if (!strncmp(value, "stun://", 7)) value += 7;
            if (!parse_endpoint(value, &options.stun_public_host,
                &options.stun_public_port, 3478) ||
                !options.stun_public_port) goto done;
            options.stun_bind_port = options.stun_public_port;
            stun = 1;
        } else if (!strcmp(name, "--stun-bind")) {
            if (stun || !endpoint(value, &options.stun_bind_host,
                &options.stun_bind_port)) goto done;
            legacy_stun_address = 1;
        } else if (!strcmp(name, "--stun-public")) {
            if (stun || !endpoint(value, &options.stun_public_host,
                &options.stun_public_port)) goto done;
            legacy_stun_address = 1;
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
    if (!stun && !legacy_stun_address) options.stun_bind_port = 3478;
    if (!!cert != !!key) goto done;
    result = 1;
    if (cert) {
        tls.certificate = identity_file(cert, &tls.certificate_size);
        tls.private_key = identity_file(key, &tls.private_key_size);
        if (!tls.certificate || !tls.private_key) {
            startup_status = KC_REDP2P_ESTORE;
            fputs("redp2p idx: cannot read TLS identity\n", stderr);
            goto done;
        }
        options.tls = &tls;
    }
    setup_stop();
    int rc = kc_redp2p_index_open(&idx, &options);
    if (!rc) rc = kc_redp2p_index_port(idx, &port);
    if (rc) {
        startup_status = rc;
        fprintf(stderr, "redp2p idx: %s\n", kc_redp2p_strerror(rc));
        goto done;
    }
    if (!ready_port(port)) goto done;
    while (!stop_requested() && !atomic_load(&listener_error) &&
        !kc_redp2p_index_port(idx, &port)) {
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
    if (at && (at == value || (size_t)(at - value) > KC_REDP2P_ID_MAX))
        return 0;
    if (at) for (const char *p = value; p < at; ++p)
        if ((*p < 'a' || *p > 'z') && (*p < 'A' || *p > 'Z') &&
            (*p < '0' || *p > '9')) return 0;
    const char *host = at ? at + 1 : value, *end, *port = NULL;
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
    if (at) *at = 0;
    *id = at ? value : NULL;
    *index = at ? at + 1 : value;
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
    const char *role = publishing ? "pub" : "con";
    if (publishing) puts("Usage: redp2p pub <host>[:<port>] [options]");
    printf("Usage: redp2p %s <id>@<host>[:<port>] [options]\n", role);
    printf("       redp2p %s --list\n", role);
    printf("       redp2p %s <id>@<host>[:<port>] --close|--delete\n", role);
    puts("\nOptions:");
    puts("  --tcp <endpoint>  Local TCP endpoint");
    puts("  --udp <endpoint>  Local UDP endpoint");
    if (publishing)
        puts("  --pass <pass>     Index authentication password");
    puts("  --secret <secret> Require shared peer secret");
    puts("  --timeout <ms>    Connection timeout in milliseconds");
    puts("  -l, --list        List retained local addresses");
    puts("  -c, --close       Stop the selected local address");
    puts("  -d, --delete      Stop and revoke the selected local address");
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
    const char *id = NULL, *index = NULL, *pass = NULL, *secret = NULL;
    unsigned timeout = 0;
    int mode = 0, result = 2;
    if (argc == 3 && (!strcmp(argv[2], "--help") ||
        !strcmp(argv[2], "-h"))) {
        bridge_help(publishing);
        return 0;
    }
    if (argc < 3 || argv[2][0] == '-' ||
        !publication_address(argv[2], &id, &index) ||
        (!publishing && !id)) goto done;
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
        else if (!strcmp(name, "--secret") && !secret && *value &&
            strlen(value) <= KC_REDP2P_SECRET_MAX) secret = value;
        else if (!strcmp(name, "--timeout") && !timeout) {
            size_t n;
            if (!numeric(value, UINT_MAX, &n) || !n) goto done;
            timeout = (unsigned)n;
        } else goto done;
    }
    if (!mode || (publishing && !options.port)) goto done;
    result = 1;
    if (publishing) {
        pub.index = index;
        pub.id = id;
        pub.protocol = mode;
        pub.password = pass;
        pub.secret = secret;
        pub.connect_timeout_ms = timeout;
        pub.error = bridge_error;
        pub.userdata = (void *)role;
        options.publisher = &pub;
    } else {
        con.index = index;
        con.id = id;
        con.protocol = mode;
        con.secret = secret;
        con.connect_timeout_ms = timeout;
        con.error = bridge_error;
        con.userdata = (void *)role;
        options.consumer = &con;
    }
    setup_stop();
    int rc = kc_redp2p_bridge_open(&bridge, &options);
    uint16_t port = options.port;
    if (!rc && !publishing) rc = kc_redp2p_bridge_port(bridge, &port);
    const char *address = NULL;
    if (!rc && publishing) rc = kc_redp2p_bridge_address(bridge, &address);
    if (rc) {
        startup_status = rc;
        fprintf(stderr, "redp2p %s: %s\n", role, kc_redp2p_strerror(rc));
        goto done;
    }
    if (!(publishing ? ready(address) : ready_port(port))) goto done;
    while (!stop_requested() &&
        !kc_redp2p_bridge_status(bridge)) {
#ifdef _WIN32
        Sleep(100);
#else
        struct timespec delay = {0, 100000000};
        nanosleep(&delay, NULL);
#endif
    }
    result = atomic_load(&listener_error) != 0;
done:
    if (result == 2)
        fprintf(stderr, "redp2p %s: invalid options; see %s --help\n",
            role, role);
    kc_redp2p_bridge_close(bridge);
    if (!result && atomic_load(&listener_error)) result = 1;
    return result;
}

/**
 * Recognize the public management options without parsing startup values.
 * @return Operation number or zero.
 */
static int management_option(const char *value) {
    if (!strcmp(value, "-l") || !strcmp(value, "--list")) return 1;
    if (!strcmp(value, "-c") || !strcmp(value, "--close")) return 2;
    if (!strcmp(value, "-d") || !strcmp(value, "--delete")) return 3;
    return 0;
}

/**
 * Delegate one exact management form to the public C API.
 * @return CLI status, or negative when no management form was requested.
 */
static int management(int argc, char **argv) {
    if (argc < 3) return -1;
    int op = management_option(argv[argc - 1]);
    if (!op) return -1;
    int idx = !strcmp(argv[1], "idx"), pub = !strcmp(argv[1], "pub");
    if (!idx && !pub && strcmp(argv[1], "con")) return 2;
    int rc = KC_REDP2P_EINVAL;
    if (idx && argc == 3 && op == 1) {
        kc_redp2p_instance_entry_t *entries = NULL;
        size_t count = 0;
        rc = kc_redp2p_index_instances(&entries, &count);
        if (!rc) for (size_t i = 0; i < count; ++i) puts(entries[i].endpoint);
        kc_redp2p_free(entries);
    } else if (idx && argc == 4 && op == 1) {
        kc_redp2p_identity_entry_t *entries = NULL;
        size_t count = 0;
        rc = kc_redp2p_index_contracts(argv[2], &entries, &count);
        if (!rc) for (size_t i = 0; i < count; ++i)
            printf("%s %s %s\n", entries[i].id,
                entries[i].online ? "online" : "offline",
                entries[i].vip ? "vip" : "public");
        kc_redp2p_free(entries);
    } else if (idx && argc == 4 && op == 2)
        rc = kc_redp2p_index_close_local(argv[2]);
    else if (idx && argc == 4 && op == 3)
        rc = kc_redp2p_index_delete_instance(argv[2]);
    else if (idx && argc == 5 && op == 3)
        rc = kc_redp2p_index_delete(argv[2], argv[3]);
    else if (!idx && argc == 3 && op == 1) {
        kc_redp2p_contract_entry_t *entries = NULL;
        size_t count = 0;
        rc = pub ? kc_redp2p_publisher_list(&entries, &count) :
            kc_redp2p_consumer_list(&entries, &count);
        if (!rc) for (size_t i = 0; i < count; ++i) puts(entries[i].address);
        kc_redp2p_free(entries);
    } else if (!idx && argc == 4 && op == 2)
        rc = pub ? kc_redp2p_publisher_close_local(argv[2]) :
            kc_redp2p_consumer_close_local(argv[2]);
    else if (!idx && argc == 4 && op == 3)
        rc = pub ? kc_redp2p_publisher_delete(argv[2]) :
            kc_redp2p_consumer_delete(argv[2]);
    if (rc) fprintf(stderr, "redp2p %s: %s\n", argv[1],
        kc_redp2p_strerror(rc));
    return rc == KC_REDP2P_EINVAL ? 2 : rc ? 1 : 0;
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
    if (argc < 2 || (strcmp(argv[1], "idx") && strcmp(argv[1], "pub") &&
        strcmp(argv[1], "con"))) {
        fputs("redp2p: unsupported command; see --help\n", stderr);
        return 2;
    }
    int result = management(argc, argv);
    if (result >= 0) return result;
    int help = argc == 3 && (!strcmp(argv[2], "--help") ||
        !strcmp(argv[2], "-h"));
#ifdef _WIN32
    const char *bootstrap = getenv("KC_REDP2P_BOOTSTRAP");
    startup_child = bootstrap && !strcmp(bootstrap, "1");
    if (startup_child) SetEnvironmentVariableA("KC_REDP2P_BOOTSTRAP", NULL);
#endif
    if (!help && !startup_child) {
        result = detach_owner();
        if (result >= 0) return result;
    }
    result = !strcmp(argv[1], "idx") ? run_index(argc, argv) :
        run_bridge(argc, argv, !strcmp(argv[1], "pub"));
    startup_failed(result);
    return result;
}
