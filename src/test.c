/**
 * test.c - REDP2P artifact contract tests.
 * Summary: REDP2P artifact contract tests.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "libredp2p-js.h"
#include "control.h"
#include "index-client.h"
#include "publication.h"
#include "rendezvous.h"
#include "transport.h"
#include "candidate.h"
#include "rate.h"
#include "entropy.h"
#include "store.h"
#include "management.h"
#include "session.h"
#include "enrollment.h"
#include "record.h"
#include "route.h"
#include "connection.h"
#include "stream.h"
#include "wake.h"
#include "libstun.h"
#include "libnetl.h"
#include "registration.h"
#include "libhttp.h"
#include "libtls.h"
#include "libpow.h"
#include "listener.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <errno.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <direct.h>
typedef SOCKET test_socket;
#define BAD_SOCKET INVALID_SOCKET
#define close_socket closesocket
#define remove_dir _rmdir
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <pthread.h>
#include <poll.h>
#include <unistd.h>
#include <time.h>
typedef int test_socket;
#define BAD_SOCKET (-1)
#define close_socket close
#define remove_dir rmdir
#endif

static const char test_ca[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBhDCCASugAwIBAgIUdAI09dCzLbvdoEMrJ3iVBLNlZpowCgYIKoZIzj0EAwIw\n"
    "GDEWMBQGA1UEAwwNdGxzaW8gdGVzdCBDQTAeFw0yNjEwMTYyMDE2MzBaFw0zNjEw\n"
    "MTMyMDE2MzBaMBgxFjAUBgNVBAMMDXRsc2lvIHRlc3QgQ0EwWTATBgcqhkjOPQIB\n"
    "BggqhkjOPQMBBwNCAARTGdP+upd/n2xdVJ4xu1mzuOXXc7jkuhnjKoW1vYuQK9UW\n"
    "WaK8VcTDl0XXjy4G31/vgkmMje37zq7pElRQjYYRo1MwUTAdBgNVHQ4EFgQUl/Pu\n"
    "LHzP5SwKhyiLo/NKMoXhivwwHwYDVR0jBBgwFoAUl/PuLHzP5SwKhyiLo/NKMoXh\n"
    "ivwwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBOjtAkbM2JevQx\n"
    "wYGaJloVN1Up1MPrn2KSHs60Kt2TjgIgXIzD6xz5mT2H7r8Ey7Pg1wONq12bB2No\n"
    "H9c5uRLOXME=\n"
    "-----END CERTIFICATE-----\n";

static atomic_int fixture_trust = 1;

extern int __real_kc_tls_open(kc_tls_t **out,
    const kc_tls_options_t *options, kc_tls_plaintext_fn plaintext,
    kc_tls_ciphertext_fn ciphertext, void *userdata);

/**
 * Supply the isolated test root while preserving native hostname checks.
 * @return Native TLS status.
 */
int __wrap_kc_tls_open(kc_tls_t **out, const kc_tls_options_t *options,
    kc_tls_plaintext_fn plaintext, kc_tls_ciphertext_fn ciphertext,
    void *userdata) {
    if (options && options->role == KC_TLS_CLIENT && options->host &&
        !options->ca && !options->ca_size && atomic_load(&fixture_trust) &&
        (!strcmp(options->host, "localhost") ||
        !strcmp(options->host, "127.0.0.1"))) {
        kc_tls_options_t fixture = *options;
        fixture.ca = test_ca;
        fixture.ca_size = sizeof(test_ca) - 1;
        return __real_kc_tls_open(out, &fixture, plaintext, ciphertext,
            userdata);
    }
    return __real_kc_tls_open(out, options, plaintext, ciphertext, userdata);
}

#ifndef REDP2P_TEST_CLI_FIXTURE

/**
 * Select fixture or unmodified system trust for the next handshake.
 * @return void.
 */
static void redp2p_test_trust(int enabled) {
    atomic_store(&fixture_trust, enabled);
}

#ifdef REDP2P_TEST_ENTROPY_WRAP
static _Thread_local unsigned entropy_fault;
static _Thread_local unsigned entropy_calls;
static _Thread_local size_t stun_entropy_size;
static atomic_uint stun_entropy_fault;
static atomic_uint stun_entropy_calls;
#ifdef _WIN32
extern NTSTATUS WINAPI __real_BCryptGenRandom(BCRYPT_ALG_HANDLE algorithm,
    PUCHAR buffer, ULONG length, ULONG flags);

/**
 * Fail the armed caller's system-preferred random request.
 * @return Native BCrypt status.
 */
NTSTATUS WINAPI __wrap_BCryptGenRandom(BCRYPT_ALG_HANDLE algorithm,
    PUCHAR buffer, ULONG length, ULONG flags) {
    if (entropy_fault && !algorithm &&
        length == (stun_entropy_size ? stun_entropy_size : REDP2P_RECORD_TOKEN) &&
        flags == BCRYPT_USE_SYSTEM_PREFERRED_RNG) {
        ++entropy_calls;
        return (NTSTATUS)0xC0000001L;
    }
    return __real_BCryptGenRandom(algorithm, buffer, length, flags);
}

NTSTATUS (WINAPI *__wrap___imp_BCryptGenRandom)(BCRYPT_ALG_HANDLE,
    PUCHAR, ULONG, ULONG) = __wrap_BCryptGenRandom;
#else
extern FILE *__real_fopen(const char *path, const char *mode);

/**
 * Fail opening entropy or supply an empty stream to force a short read.
 * @return Stream or NULL.
 */
FILE *__wrap_fopen(const char *path, const char *mode) {
    if (entropy_fault && !strcmp(path, "/dev/urandom")) {
        ++entropy_calls;
        if (entropy_fault == 2) return __real_fopen("/dev/null", mode);
        errno = EIO;
        return NULL;
    }
    return __real_fopen(path, mode);
}
#endif

extern int __real_redp2p_stun_random(uint8_t *out, size_t size);

/**
 * Scope an armed failure to the index credential entropy call.
 * @return Status from the real operating-system entropy implementation.
 */
int __wrap_redp2p_stun_random(uint8_t *out, size_t size) {
    unsigned fault = atomic_load(&stun_entropy_fault);
    if (!fault || size != fault / 4)
        return __real_redp2p_stun_random(out, size);
    unsigned before = entropy_calls;
    stun_entropy_size = size;
    entropy_fault = fault % 4;
    int rc = __real_redp2p_stun_random(out, size);
    entropy_fault = 0;
    stun_entropy_size = 0;
    atomic_fetch_add(&stun_entropy_calls, entropy_calls - before);
    return rc;
}
#endif

static const char test_cert[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBnDCCAUGgAwIBAgIUP4nY0m5PvQwX/EDP6fYUATc6TCwwCgYIKoZIzj0EAwIw\n"
    "GDEWMBQGA1UEAwwNdGxzaW8gdGVzdCBDQTAeFw0yNjEwMTYyMDE2MzFaFw0zNjEw\n"
    "MTMyMDE2MzFaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqG\n"
    "SM49AwEHA0IABFwKGLENj+lCLXfWFedw2TUCHn09mrEJlAH3+3X+EnFS9Zukf71A\n"
    "JFO4LoTmxMA5K6A9EtXNofxVM+Lv74nGZn6jbTBrMBQGA1UdEQQNMAuCCWxvY2Fs\n"
    "aG9zdDATBgNVHSUEDDAKBggrBgEFBQcDATAdBgNVHQ4EFgQUUYVjC9eJnrfUbkHt\n"
    "9sDQxGr2GiEwHwYDVR0jBBgwFoAUl/PuLHzP5SwKhyiLo/NKMoXhivwwCgYIKoZI\n"
    "zj0EAwIDSQAwRgIhAOVk87TY0Rdz+5iyLgaMJhGgK1InQaxCJDH/VtyAQIuEAiEA\n"
    "9t0jx9dvAmb4B0qZOzTvcRqCKwt86OpiHx9RDpE6dfc=\n"
    "-----END CERTIFICATE-----\n";

static const char test_key[] =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIDSENh4UYsMXDPv2XF6cF6+3O3vHcwReaeUNuRX25Ez9oAoGCCqGSM49\n"
    "AwEHoUQDQgAEXAoYsQ2P6UItd9YV53DZNQIefT2asQmUAff7df4ScVL1m6R/vUAk\n"
    "U7guhObEwDkroD0S1c2h/FUz4u/vicZmfg==\n"
    "-----END EC PRIVATE KEY-----\n";

static const kc_redp2p_tls_options_t identity = {
    test_cert, sizeof(test_cert) - 1, test_key, sizeof(test_key) - 1};
static char test_root[512];
static const char *test_program;

#ifdef _WIN32
static CRITICAL_SECTION store_lock;
typedef HANDLE child_process;
typedef HANDLE test_thread;
#define CHILD_NONE NULL
#define THREAD_RESULT DWORD WINAPI
#else
static pthread_mutex_t store_lock = PTHREAD_MUTEX_INITIALIZER;
typedef pid_t child_process;
typedef pthread_t test_thread;
#define CHILD_NONE (-1)
#define THREAD_RESULT void *
#endif

/**
 * Lock mutation of the process-wide Pact environment.
 * @return void.
 */
static void lock_store(void) {
#ifdef _WIN32
    EnterCriticalSection(&store_lock);
#else
    pthread_mutex_lock(&store_lock);
#endif
}

/**
 * Release the Pact environment lock.
 * @return void.
 */
static void unlock_store(void) {
#ifdef _WIN32
    LeaveCriticalSection(&store_lock);
#else
    pthread_mutex_unlock(&store_lock);
#endif
}

/**
 * Wait without consuming CPU during bounded integration timing.
 * @return void.
 */
static void pause_ms(unsigned ms) {
#ifdef _WIN32
    Sleep(ms);
#else
    struct timespec delay = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&delay, NULL);
#endif
}

/**
 * Resolve the independently built CLI used by the process test.
 * @return Borrowed executable path.
 */
static const char *cli(void) {
    const char *path = getenv("REDP2P_CLI");
    if (path && *path) return path;
#ifdef _WIN32
    return "bin\\windows\\x86_64\\redp2p.exe";
#else
    return "bin/linux/x86_64/redp2p";
#endif
}

/**
 * Resolve the CLI fixture linked with the isolated test root.
 * @return Borrowed executable path.
 */
static const char *fixture_cli(void) {
    const char *path = getenv("REDP2P_TEST_CLI");
    return path && *path ? path : cli();
}

/**
 * Start one child process with bounded, quoted arguments.
 * @return Nonzero when the process started.
 */
static int start_child(char *const args[], child_process *child) {
#ifdef _WIN32
    char command[2048];
    size_t pos = 0;
    STARTUPINFO info = {0};
    PROCESS_INFORMATION process = {0};
    for (size_t i = 0; args[i]; ++i) {
        int n = snprintf(command + pos, sizeof(command) - pos, "%s\"%s\"",
            pos ? " " : "", args[i]);
        if (n <= 0 || (size_t)n >= sizeof(command) - pos) return 0;
        pos += (size_t)n;
    }
    SECURITY_ATTRIBUTES attributes = {sizeof(attributes), NULL, TRUE};
    HANDLE sink = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (sink == INVALID_HANDLE_VALUE) return 0;
    info.cb = sizeof(info);
    info.dwFlags = STARTF_USESTDHANDLES;
    info.hStdInput = sink;
    info.hStdOutput = sink;
    info.hStdError = sink;
    BOOL started = CreateProcessA(NULL, command, NULL, NULL, TRUE,
        CREATE_NO_WINDOW, NULL, NULL, &info, &process);
    CloseHandle(sink);
    if (!started) return 0;
    *child = process.hProcess;
    CloseHandle(process.hThread);
    return 1;
#else
    *child = fork();
    if (*child == (child_process)-1) return 0;
    if (!*child) {
        int sink = open("/dev/null", O_RDWR);
        if (sink < 0 || dup2(sink, STDOUT_FILENO) < 0 ||
            dup2(sink, STDERR_FILENO) < 0) _exit(127);
        if (sink > STDERR_FILENO) close(sink);
        execv(args[0], args);
        _exit(127);
    }
    return 1;
#endif
}

/**
 * Wait for a child and read its exit status.
 * @return Nonzero for a reaped process.
 */
static int wait_child(child_process *child, int *code) {
#ifdef _WIN32
    DWORD value = 0;
    if (!*child || WaitForSingleObject(*child, INFINITE) != WAIT_OBJECT_0)
        return 0;
    if (!GetExitCodeProcess(*child, &value)) {
        CloseHandle(*child);
        *child = CHILD_NONE;
        return 0;
    }
    CloseHandle(*child);
    *child = CHILD_NONE;
    *code = (int)value;
    return 1;
#else
    int status = 0;
    if (*child <= 0 || waitpid(*child, &status, 0) != *child) return 0;
    *child = CHILD_NONE;
    *code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return 1;
#endif
}

/**
 * Terminate and reap a live child process.
 * @return void.
 */
static void stop_child(child_process *child) {
#ifdef _WIN32
    if (!*child) return;
    TerminateProcess(*child, 1);
    WaitForSingleObject(*child, INFINITE);
    CloseHandle(*child);
    *child = CHILD_NONE;
#else
    if (*child <= 0) return;
    kill(*child, SIGTERM);
    waitpid(*child, NULL, 0);
    *child = CHILD_NONE;
#endif
}

/**
 * Run one short-lived CLI invocation and check its exit code.
 * @return Nonzero for the expected status.
 */
static int run_cli(char *const args[], int expected) {
    child_process child = CHILD_NONE;
    int code = -1;
    if (!start_child(args, &child) || !wait_child(&child, &code)) return 0;
    if (code != expected)
        fprintf(stderr, "Child %s: expected %d, got %d\n",
            args[1] ? args[1] : args[0], expected, code);
    return code == expected;
}

/**
 * Start one test thread using the host's native API.
 * @return Nonzero when the thread started.
 */
static int start_thread(test_thread *thread, THREAD_RESULT (*run)(void *),
    void *context) {
#ifdef _WIN32
    *thread = CreateThread(NULL, 0, run, context, 0, NULL);
    return *thread != NULL;
#else
    return !pthread_create(thread, NULL, run, context);
#endif
}

/**
 * Join one test thread and release its host handle.
 * @return void.
 */
static void join_thread(test_thread *thread) {
#ifdef _WIN32
    WaitForSingleObject(*thread, INFINITE);
    CloseHandle(*thread);
#else
    pthread_join(*thread, NULL);
#endif
}

/**
 * Use a private Pact store for each side of the integration tests.
 * @return Nonzero on success.
 */
static int use_store(const char *side) {
    char path[600];
    snprintf(path, sizeof(path), "%s/%s", test_root, side);
#ifdef _WIN32
    for (char *p = path; *p; ++p) if (*p == '/') *p = '\\';
    return !_putenv_s("KC_PACT_DIR", path);
#else
    return !setenv("KC_PACT_DIR", path, 1);
#endif
}

/**
 * Reject an inaccessible local store without reporting remote authentication.
 * @return Nonzero on success.
 */
static int store_error_case(void) {
    char path[600];
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_publisher_t *pub = NULL;
    kc_redp2p_consumer_t *con = NULL;
    kc_redp2p_index_options_t i = {0};
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    p.index = c.index = "localhost:443";
    p.id = c.id = "store";
    p.protocol = c.protocol = KC_REDP2P_UDP;
    snprintf(path, sizeof(path), "%s/invalid-store", test_root);
    FILE *file = fopen(path, "wb");
    if (!file) return 0;
    if (fclose(file)) {
        remove(path);
        return 0;
    }
    int ok = use_store("invalid-store") &&
        kc_redp2p_index_open(&idx, &i) == KC_REDP2P_ESTORE && !idx &&
        kc_redp2p_publisher_open(&pub, &p) == KC_REDP2P_ESTORE && !pub &&
        kc_redp2p_consumer_open(&con, &c) == KC_REDP2P_ESTORE && !con &&
        !strcmp(kc_redp2p_strerror(KC_REDP2P_ESTORE),
            "cannot initialize credential store");
    kc_redp2p_consumer_close(con);
    kc_redp2p_publisher_close(pub);
    kc_redp2p_index_close(idx);
    int restored = use_store("index");
    return !remove(path) && restored && ok;
}

/**
 * Verify durable Pact-backed contracts, role isolation and recovery.
 * @return Nonzero on success.
 */
static int metadata_store_case(void) {
    kc_pact_t *a = NULL, *b = NULL;
    char *uid = NULL, *code = NULL, *remote = NULL, *confirmation = NULL;
    char *pending = NULL, *invite = NULL;
    char *revoking = NULL, *revoking_code = NULL;
    char *unmanaged = NULL, *unmanaged_code = NULL;
    char *foreign = NULL, *foreign_code = NULL;
    redp2p_contract c = {0}, read = {0}, *list = NULL;
    size_t count = 0;
    int ok = 0;
    char canonical[REDP2P_STORE_AUTHORITY];
    if (redp2p_store_authority("https://EXAMPLE.COM:0443", canonical) ||
        strcmp(canonical, "example.com") ||
        redp2p_store_authority("[0:0:0:0:0:0:0:1]:8443", canonical) ||
        strcmp(canonical, "[::1]:8443") ||
        redp2p_store_authority("example.com:0", canonical) !=
            KC_REDP2P_EINVAL ||
        !use_store("metadata-a") || kc_pact_init(&a) ||
        !use_store("metadata-b") || kc_pact_init(&b) ||
        kc_pact_invite(a, &uid, &code)) goto done;
    c.role = REDP2P_STORE_INDEX;
    c.kind = REDP2P_CONTRACT_OWNER;
    c.phase = REDP2P_CONTRACT_PREPARED;
    strcpy(c.uid, uid);
    strcpy(c.id, "OwNeR");
    if (redp2p_store_prepare(a, &c) ||
        redp2p_store_prepare(a, &c) != KC_REDP2P_EEXIST ||
        redp2p_store_commit(a, c.role, uid) != KC_REDP2P_EAUTH ||
        redp2p_store_get(b, c.role, uid, &read) != KC_REDP2P_NOT_FOUND ||
        redp2p_store_get(a, REDP2P_STORE_CONSUMER, uid, &read) !=
            KC_REDP2P_NOT_FOUND ||
        kc_pact_join(b, code, &remote, &confirmation) ||
        kc_pact_confirm(a, uid, confirmation) ||
        redp2p_store_commit(a, c.role, uid) ||
        redp2p_store_commit(a, c.role, uid)) goto done;
    redp2p_contract peer = {0};
    peer.role = REDP2P_STORE_PUBLISHER;
    peer.kind = REDP2P_CONTRACT_PUBLICATION;
    peer.phase = REDP2P_CONTRACT_PREPARED;
    strcpy(peer.uid, remote);
    strcpy(peer.id, "owner");
    strcpy(peer.authority, "EXAMPLE.COM:443");
    if (redp2p_store_prepare(b, &peer) != KC_REDP2P_EINVAL) goto done;
    strcpy(peer.authority, "example.com");
    if (redp2p_store_prepare(b, &peer) ||
        redp2p_store_commit(b, peer.role, remote) ||
        redp2p_store_get(b, peer.role, remote, &read) ||
        strcmp(read.local, uid) || strcmp(read.authority, "example.com"))
        goto done;
    if (kc_pact_invite(a, &pending, &invite) ||
        kc_pact_invite(a, &revoking, &revoking_code) ||
        kc_pact_invite(a, &unmanaged, &unmanaged_code) ||
        kc_pact_invite(a, &foreign, &foreign_code)) goto done;
    strcpy(c.uid, pending);
    strcpy(c.id, "interrupted");
    if (redp2p_store_prepare(a, &c)) goto done;
    strcpy(c.uid, revoking);
    strcpy(c.id, "deleting");
    if (redp2p_store_prepare(a, &c)) goto done;
    void *wire = NULL;
    size_t size = 0;
    if (kc_pact_metadata_get(a, revoking, &wire, &size) || size < 11) {
        kc_pact_free(wire);
        goto done;
    }
    ((uint8_t *)wire)[6] = REDP2P_CONTRACT_REVOKING;
    int status = kc_pact_metadata_set(a, revoking, wire, size);
    kc_pact_free(wire);
    if (status) goto done;
    strcpy(peer.uid, foreign);
    strcpy(peer.id, "foreign");
    if (redp2p_store_prepare(a, &peer)) goto done;
    kc_pact_close(a);
    a = NULL;
    if (!use_store("metadata-a") || kc_pact_init(&a) ||
        redp2p_store_list(a, REDP2P_STORE_INDEX, &list, &count) ||
        count != 3 || !list ||
        strcmp(list[0].uid, list[1].uid) >= 0 ||
        strcmp(list[1].uid, list[2].uid) >= 0) goto done;
    free(list);
    list = NULL;
    if (redp2p_store_revoke(a, REDP2P_STORE_INDEX, foreign) !=
            KC_REDP2P_NOT_FOUND ||
        redp2p_store_recover(a, REDP2P_STORE_INDEX) ||
        redp2p_store_get(a, REDP2P_STORE_INDEX, pending, &read) !=
            KC_REDP2P_NOT_FOUND ||
        redp2p_store_get(a, REDP2P_STORE_INDEX, revoking, &read) !=
            KC_REDP2P_NOT_FOUND ||
        redp2p_store_get(a, REDP2P_STORE_INDEX, uid, &read) ||
        read.phase != REDP2P_CONTRACT_READY || strcmp(read.id, "owner") ||
        read.pact_state != KC_PACT_CONFIRMED || strcmp(read.local, remote) ||
        redp2p_store_get(a, REDP2P_STORE_PUBLISHER, foreign, &read))
        goto done;
    kc_pact_entry_t transient;
    if (kc_pact_get(a, unmanaged, &transient) ||
        kc_pact_metadata_set(a, foreign, "invalid", 7) ||
        redp2p_store_list(a, REDP2P_STORE_INDEX, &list, &count) !=
            KC_REDP2P_ESTORE || list || count ||
        redp2p_store_recover(a, REDP2P_STORE_INDEX) != KC_REDP2P_ESTORE ||
        redp2p_store_get(a, REDP2P_STORE_INDEX, uid, &read) ||
        kc_pact_revoke(a, foreign) ||
        redp2p_store_revoke(a, REDP2P_STORE_INDEX, uid) ||
        redp2p_store_revoke(a, REDP2P_STORE_INDEX, uid) ||
        redp2p_store_list(a, REDP2P_STORE_INDEX, &list, &count) ||
        list || count) goto done;
    ok = 1;
done:
    if (a && uid) kc_pact_revoke(a, uid);
    if (a && pending) kc_pact_revoke(a, pending);
    if (a && revoking) kc_pact_revoke(a, revoking);
    if (a && unmanaged) kc_pact_revoke(a, unmanaged);
    if (a && foreign) kc_pact_revoke(a, foreign);
    if (b && remote) kc_pact_revoke(b, remote);
    kc_pact_free(uid);
    kc_pact_free(code);
    kc_pact_free(remote);
    kc_pact_free(confirmation);
    kc_pact_free(pending);
    kc_pact_free(invite);
    kc_pact_free(revoking);
    kc_pact_free(revoking_code);
    kc_pact_free(unmanaged);
    kc_pact_free(unmanaged_code);
    kc_pact_free(foreign);
    kc_pact_free(foreign_code);
    free(list);
    kc_pact_close(a);
    kc_pact_close(b);
    return use_store("index") && ok;
}

/**
 * Join and confirm a real Pact invitation for registry tests.
 * @return Public status.
 */
static int ownership_confirm(kc_pact_t *a, kc_pact_t *b,
    const char *uid, const char *code) {
    char *remote = NULL, *confirmation = NULL;
    int rc = kc_pact_join(b, code, &remote, &confirmation);
    if (!rc) rc = kc_pact_confirm(a, uid, confirmation);
    if (remote) kc_pact_revoke(b, remote);
    kc_pact_free(remote);
    kc_pact_free(confirmation);
    return rc ? KC_REDP2P_EAUTH : KC_REDP2P_OK;
}

/**
 * Retain one named owner during an offline expiration sweep.
 * @return Nonzero for the active fixture publication.
 */
static int ownership_live(const char *id, void *context) {
    return !strcmp(id, (const char *)context);
}

/**
 * Exercise bounded allocation and durable ordinary identity retention.
 * @return Nonzero on success.
 */
static int ownership_case(void) {
    kc_pact_t *a = NULL, *b = NULL;
    redp2p_owners *owners = NULL;
    const kc_redp2p_vip_t vips[] = {{"Storage", "fixture"}};
    const kc_redp2p_vip_t duplicate[] = {
        {"Storage", "fixture"}, {"STORAGE", "fixture"}};
    char *uid = NULL, *code = NULL, *vip = NULL, *vip_code = NULL;
    char *other = NULL, *other_code = NULL;
    redp2p_contract ordinary = {0}, named = {0}, found;
    uint64_t start = 100000, retention = REDP2P_OWNER_RETENTION;
    int ok = 0;
    if (!use_store("ownership-a") || kc_pact_init(&a) ||
        !use_store("ownership-b") || kc_pact_init(&b) ||
        redp2p_owners_open(&owners, a, duplicate, 2, 3, retention) !=
            KC_REDP2P_EINVAL || owners ||
        redp2p_owners_open(&owners, a, vips, 1, 2, retention) ||
        kc_pact_invite(a, &uid, &code) ||
        kc_pact_invite(a, &vip, &vip_code) ||
        kc_pact_invite(a, &other, &other_code)) goto done;
    if (redp2p_owners_prepare(owners, uid, "chosen", &found) !=
            KC_REDP2P_EAUTH ||
        redp2p_owners_prepare(owners, uid, NULL, &ordinary) ||
        strlen(ordinary.id) != REDP2P_ASSIGNED_ID_SIZE || ordinary.vip ||
        redp2p_owners_get(owners, ordinary.id, start, &found) !=
            KC_REDP2P_NOT_FOUND ||
        redp2p_owners_commit(owners, uid, start) != KC_REDP2P_EAUTH ||
        redp2p_owners_prepare(owners, other, NULL, &found) !=
            KC_REDP2P_EFULL ||
        redp2p_owners_prepare(owners, vip, "STORAGE", &named) ||
        !named.vip || strcmp(named.id, "storage") ||
        redp2p_owners_prepare(owners, other, "Storage", &found) !=
            KC_REDP2P_EEXIST ||
        ownership_confirm(a, b, uid, code) ||
        ownership_confirm(a, b, vip, vip_code) ||
        redp2p_owners_commit(owners, uid, start) ||
        redp2p_owners_commit(owners, vip, start) ||
        redp2p_owners_commit(owners, uid, start + 500) ||
        redp2p_owners_get(owners, ordinary.id, start, &found) ||
        found.last_activity != start ||
        redp2p_owners_touch(owners, uid, start + 10) ||
        redp2p_owners_touch(owners, uid, start - 1)) goto done;
    redp2p_owners_close(owners);
    owners = NULL;
    kc_pact_close(a);
    a = NULL;
    if (!use_store("ownership-a") || kc_pact_init(&a) ||
        redp2p_owners_open(&owners, a, vips, 1, 2, retention) ||
        redp2p_owners_get(owners, ordinary.id, start + retention + 9,
            &found) || found.last_activity != start + 10 ||
        redp2p_owners_get(owners, ordinary.id, start + retention + 10,
            &found) != KC_REDP2P_NOT_FOUND ||
        redp2p_owners_expire(owners, start + retention + 10,
            ownership_live, ordinary.id) ||
        kc_pact_get(a, uid, &(kc_pact_entry_t){0}) ||
        redp2p_owners_touch(owners, uid, start + retention + 10) ||
        redp2p_owners_get(owners, ordinary.id, start - 10, &found) ||
        found.last_activity != start + retention + 10) goto done;
    redp2p_owners_close(owners);
    owners = NULL;
    uint64_t expired = start + 2 * retention + 10;
    if (redp2p_owners_open(&owners, a, vips, 1, 2, 0) ||
        redp2p_owners_expire(owners, expired, NULL, NULL) ||
        redp2p_owners_get(owners, ordinary.id, expired, &found)) goto done;
    redp2p_owners_close(owners);
    owners = NULL;
    if (redp2p_owners_open(&owners, a, vips, 1, 2, retention) ||
        redp2p_owners_expire(owners, expired, NULL, NULL) ||
        kc_pact_get(a, uid, &(kc_pact_entry_t){0}) != KC_PACT_NOT_FOUND ||
        redp2p_owners_get(owners, ordinary.id, expired, &found) !=
            KC_REDP2P_NOT_FOUND ||
        redp2p_owners_get(owners, "STORAGE", expired, &found) ||
        !found.vip || strcmp(found.uid, vip) ||
        redp2p_owners_prepare(owners, other, NULL, &found) ||
        redp2p_owners_revoke(owners, other) ||
        redp2p_owners_revoke(owners, vip)) goto done;
    ok = 1;
done:
    redp2p_owners_close(owners);
    if (a && uid) kc_pact_revoke(a, uid);
    if (a && vip) kc_pact_revoke(a, vip);
    if (a && other) kc_pact_revoke(a, other);
    kc_pact_free(uid);
    kc_pact_free(code);
    kc_pact_free(vip);
    kc_pact_free(vip_code);
    kc_pact_free(other);
    kc_pact_free(other_code);
    kc_pact_close(a);
    kc_pact_close(b);
    return use_store("index") && ok;
}

/**
 * Select input supervision for subsequently launched CLI processes.
 * @return Nonzero on success.
 */
static int supervise_children(int enabled) {
#ifdef _WIN32
    return !_putenv_s("KC_REDP2P_SUPERVISED", enabled ? "1" : "");
#else
    return enabled ? !setenv("KC_REDP2P_SUPERVISED", "1", 1) :
        !unsetenv("KC_REDP2P_SUPERVISED");
#endif
}

/**
 * Create an isolated temp directory and initialize platform sockets.
 * @return Nonzero on success.
 */
static int setup(void) {
    if (!supervise_children(0)) return 0;
#ifdef _WIN32
    char temp[MAX_PATH];
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) || !GetTempPathA(sizeof(temp), temp))
        return 0;
    InitializeCriticalSection(&store_lock);
    snprintf(test_root, sizeof(test_root), "%sredp2p-%lu-%llu", temp,
        (unsigned long)GetCurrentProcessId(), (unsigned long long)GetTickCount64());
    return CreateDirectoryA(test_root, NULL) &&
        !redp2p_local_secure(test_root) && use_store("index");
#else
    signal(SIGPIPE, SIG_IGN);
    strcpy(test_root, "/tmp/redp2p-index-XXXXXX");
    return mkdtemp(test_root) && use_store("index");
#endif
}

/**
 * Remove private coordination files in an isolated test store.
 * @return Nonzero on success.
 */
static int fixture_remove_names(const char *directory, const char *prefix) {
    char (*names)[256] = NULL;
    size_t count = 0;
    int ok = !redp2p_local_names(directory, prefix, &names, &count);
    for (size_t i = 0; i < count; ++i)
        if (redp2p_local_remove(directory, names[i])) ok = 0;
    free(names);
    return ok;
}

/**
 * Revoke retained owners and remove only empty generated index stores.
 * @return Nonzero on success.
 */
static int fixture_release_indexes(const char *root) {
    int status = redp2p_local_secure(root);
    if (status == KC_REDP2P_NOT_FOUND) return 1;
    if (status) return 0;
    char (*names)[256] = NULL;
    size_t count = 0;
    int ok = !redp2p_local_names(root, REDP2P_INSTANCE_PREFIX, &names,
        &count);
    for (size_t i = 0; i < count; ++i) {
        char directory[4096], path[4096];
        int n = snprintf(directory, sizeof(directory), "%s/%s", root,
            names[i]);
        if (n <= 0 || (size_t)n >= sizeof(directory)) {
            ok = 0;
            continue;
        }
        kc_pact_t *trust = NULL;
        redp2p_contract *items = NULL;
        size_t used = 0;
        if (kc_pact_init_path(&trust, directory) ||
            redp2p_store_list(trust, REDP2P_STORE_INDEX, &items, &used))
            ok = 0;
        for (size_t j = 0; j < used; ++j)
            if (redp2p_store_revoke(trust, REDP2P_STORE_INDEX, items[j].uid))
                ok = 0;
        free(items);
        kc_pact_close(trust);
        if (!fixture_remove_names(directory, ".index-")) ok = 0;
        if (redp2p_local_remove(directory, ".lock")) ok = 0;
        const char *dirs[] = {"pending", "peers", "local", "metadata"};
        for (size_t j = 0; j < sizeof(dirs) / sizeof(dirs[0]); ++j) {
            n = snprintf(path, sizeof(path), "%s/%s", directory, dirs[j]);
            if (n <= 0 || (size_t)n >= sizeof(path) || remove_dir(path))
                ok = 0;
        }
        if (remove_dir(directory)) ok = 0;
    }
    free(names);
    if (!fixture_remove_names(root, ".index-gate-") ||
        !fixture_remove_names(root, ".index-delete-")) ok = 0;
    return ok;
}

/**
 * Revoke the intentionally persistent fixture contracts between cases.
 * @return Nonzero on success.
 */
static int fixture_release_contracts(void) {
    const char *sides[] = {"index", "client", "publisher", "consumer",
        "cli-index", "cli-publisher", "cli-consumer-a", "cli-consumer-b",
        "redp2p-index/pact", "redp2p-publisher/pact", "redp2p-consumer/pact"};
    int ok = 1;
    for (size_t i = 0; i < sizeof(sides) / sizeof(sides[0]); ++i) {
        kc_pact_t *trust = NULL;
        char root[600];
        snprintf(root, sizeof(root), "%s/%s", test_root, sides[i]);
        if (!fixture_release_indexes(root)) {
            fprintf(stderr, "Fixture index cleanup failed: %s\n", sides[i]);
            ok = 0;
        }
        if (!use_store(sides[i]) || kc_pact_init(&trust)) {
            ok = 0;
            continue;
        }
        for (int role = REDP2P_STORE_INDEX; role <= REDP2P_STORE_CONSUMER;
            ++role) {
            redp2p_contract *items = NULL;
            size_t count = 0;
            if (redp2p_store_list(trust, role, &items, &count)) ok = 0;
            for (size_t j = 0; j < count; ++j)
                if (redp2p_store_revoke(trust, role, items[j].uid)) ok = 0;
            free(items);
        }
        kc_pact_close(trust);
        int secured = redp2p_local_secure(root);
        if (secured || !fixture_remove_names(root, ".role-") ||
            redp2p_local_remove(root, ".publisher-admin.lock")) {
            fprintf(stderr, "Fixture role cleanup failed: %s (%s)\n",
                sides[i], kc_redp2p_strerror(secured));
            ok = 0;
        }
        char path[600];
        snprintf(path, sizeof(path), "%s/%s/.index-vips", test_root, sides[i]);
        if (remove(path) && errno != ENOENT) ok = 0;
        snprintf(path, sizeof(path), "%s/%s/.index-vips.new",
            test_root, sides[i]);
        if (remove(path) && errno != ENOENT) ok = 0;
    }
    return use_store("index") && ok;
}

/**
 * Remove only known empty test stores; leftover records fail cleanup.
 * @return Nonzero for clean state.
 */
static int cleanup(void) {
    const char *sides[] = {"index", "client", "publisher", "consumer",
        "metadata-a", "metadata-b", "ownership-a", "ownership-b",
        "cli-index", "cli-publisher",
        "cli-consumer-a", "cli-consumer-b",
        "redp2p-index/pact", "redp2p-publisher/pact", "redp2p-consumer/pact"};
    const char *dirs[] = {"pending", "peers", "local", "metadata"};
    char path[600];
    for (size_t i = 0; i < sizeof(sides) / sizeof(sides[0]); ++i) {
        for (size_t j = 0; j < sizeof(dirs) / sizeof(dirs[0]); ++j) {
            snprintf(path, sizeof(path), "%s/%s/%s", test_root, sides[i], dirs[j]);
            remove_dir(path);
        }
        snprintf(path, sizeof(path), "%s/%s/.index-owner.lock", test_root,
            sides[i]);
        remove(path);
        snprintf(path, sizeof(path), "%s/%s/.peer-enrollment.lock", test_root,
            sides[i]);
        remove(path);
        snprintf(path, sizeof(path), "%s/%s/.lock", test_root, sides[i]);
        remove(path);
        snprintf(path, sizeof(path), "%s/%s", test_root, sides[i]);
        remove_dir(path);
    }
    const char *scopes[] = {"redp2p-index", "redp2p-publisher",
        "redp2p-consumer"};
    for (size_t i = 0; i < sizeof(scopes) / sizeof(scopes[0]); ++i) {
        snprintf(path, sizeof(path), "%s/%s", test_root, scopes[i]);
        remove_dir(path);
    }
#ifdef _WIN32
    DeleteCriticalSection(&store_lock);
    WSACleanup();
#endif
    if (!remove_dir(test_root)) return 1;
    fprintf(stderr, "credential store cleanup failed: %s\n", test_root);
    return 0;
}

typedef struct {
    uint16_t port;
    const char *tls_host;
    const char *forwarded;
} endpoint;

typedef struct {
    test_socket socket;
    int error;
    int status;
    kc_http_parser_t *parser;
    uint8_t body[REDP2P_MESSAGE_MAX];
    size_t length;
} exchange;

/**
 * Open a real loopback TCP client with bounded blocking operations.
 * @return Connected socket or BAD_SOCKET.
 */
static test_socket dial_buffered(uint16_t port, int receive_buffer) {
    struct sockaddr_in addr = {0};
    test_socket fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == BAD_SOCKET) return fd;
#ifdef _WIN32
    DWORD timeout = 4000;
#else
    struct timeval timeout = {4, 0};
#endif
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
        sizeof(timeout)) || setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
        (const char *)&timeout, sizeof(timeout)) ||
        (receive_buffer && setsockopt(fd, SOL_SOCKET, SO_RCVBUF,
            (const char *)&receive_buffer, sizeof(receive_buffer))) ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        close_socket(fd);
        return BAD_SOCKET;
    }
    return fd;
}

/**
 * Open a loopback TCP client with the default receive buffer.
 * @return Connected socket or BAD_SOCKET.
 */
static test_socket dial(uint16_t port) {
    return dial_buffered(port, 0);
}

/**
 * Deliver all HTTP or TLS bytes to the actual index.
 * @return void.
 */
static void send_bytes(const void *data, size_t size, void *ctx) {
    exchange *x = ctx;
    const char *p = data;
    while (size && !x->error) {
        int sent = (int)send(x->socket, p, (int)size, 0);
        if (sent <= 0) x->error = 1;
        else {
            p += sent;
            size -= (size_t)sent;
        }
    }
}

/**
 * Capture the index's parsed response.
 * @return void.
 */
static void got_response(const kc_http_response_t *r, void *ctx) {
    exchange *x = ctx;
    if (r->body_size > sizeof(x->body) || x->status) x->error = 1;
    else {
        x->status = r->status;
        x->length = r->body_size;
        if (r->body_size) memcpy(x->body, r->body, r->body_size);
    }
}

/**
 * Parse response bytes only after TLS verification where configured.
 * @return void.
 */
static void read_plain(const void *data, size_t size, void *ctx) {
    exchange *x = ctx;
    if (kc_http_parser_write(x->parser, data, size)) x->error = 1;
}

/**
 * Exchange an exact HTTP request over an actual clear or TLS socket.
 * @return Zero for a parsed response, or an error including TLS verification.
 */
static int transact(endpoint ep, const void *data, size_t size, exchange *x) {
    kc_tls_t *tls = NULL;
    int rc = 0;
    memset(x, 0, sizeof(*x));
    x->socket = dial(ep.port);
    if (x->socket == BAD_SOCKET) return -1;
    if (kc_http_parser_open(&x->parser, NULL, got_response, NULL, x)) rc = -1;
    if (!rc && ep.tls_host) {
        kc_tls_options_t opt = {0};
        opt.role = KC_TLS_CLIENT;
        opt.host = ep.tls_host;
        opt.ca = test_ca;
        opt.ca_size = sizeof(test_ca) - 1;
        rc = kc_tls_open(&tls, &opt, read_plain, send_bytes, x);
        if (!rc) rc = kc_tls_send(tls, data, size);
    } else if (!rc) send_bytes(data, size, x);
    while (!rc && !x->status && !x->error) {
        char chunk[4096];
        int n = (int)recv(x->socket, chunk, sizeof(chunk), 0);
        if (n <= 0) break;
        if (tls) rc = kc_tls_receive(tls, chunk, (size_t)n);
        else read_plain(chunk, (size_t)n, x);
    }
    kc_tls_close(tls);
    kc_http_parser_close(x->parser);
    close_socket(x->socket);
    if (x->status && !x->error && (!rc || rc == KC_TLS_CLOSED)) return 0;
    return rc ? rc : -1;
}

/**
 * Send one encoded index request, validating the correlated response.
 * @return Public wire status or an out-of-band test failure.
 */
static int request(endpoint ep, uint8_t op, uint8_t flags, uint32_t seq,
    const redp2p_field *fields, size_t n, exchange *x) {
    static const char *const routes[] = {NULL, "/v1/challenge", "/v1/register",
        "/v1/lookup", "/v1/list", "/v1/heartbeat", "/v1/punch_req",
        "/v1/punch_poll", "/v1/signaling", "/v1/deregister",
        "/v1/stun_challenge", "/v1/stun_authorize", "/v1/activate"};
    uint8_t wire[REDP2P_MESSAGE_MAX], payload[REDP2P_PAYLOAD_MAX];
    kc_http_field_t headers[] = {{"Host", "localhost"},
        {"X-Forwarded-For", ep.forwarded}, {"X-Forwarded-Proto", "https"}};
    kc_http_request_build_t http = {0};
    redp2p_message msg = {1, op, flags, 0, seq, payload, 0};
    size_t size;
    void *data;
    if (redp2p_payload_encode(payload, sizeof(payload), fields, n, &msg.payload_size) ||
        redp2p_protocol_encode(wire, sizeof(wire), &msg, &size)) return -100;
    http.method = "POST";
    http.target = routes[op];
    http.body = wire;
    http.body_size = size;
    http.headers = headers;
    http.header_count = ep.forwarded ? 3 : 1;
    if (kc_http_request(&http, &data, &size)) return -100;
    int rc = transact(ep, data, size, x);
    kc_http_free(data);
    if (rc == KC_TLS_EVERIFY && ep.tls_host) return KC_REDP2P_EVERIFY;
    if (rc || x->status != 200 || redp2p_protocol_decode(&msg, x->body, x->length) ||
        msg.operation != op || msg.sequence != seq ||
        redp2p_protocol_status_to_public(msg.status, &rc)) return -100;
    x->length = msg.payload_size;
    if (x->length) memmove(x->body, msg.payload, x->length);
    return rc;
}

/**
 * Exercise the native publisher identifier and endpoint wire contract.
 * @return Nonzero on success.
 */
static int registration_case(void) {
    uint8_t wire[REDP2P_INTENT_MAX];
    const uint8_t expected[] = {1, 2, 0x12, 0x34, 2, 1, 'a', '9',
        1, 4, 0xab, 0xcd, 10, 1, 2, 3};
    redp2p_registration r = {"A9", KC_REDP2P_UDP, 0x1234, 1,
        {{REDP2P_HOST, 4, 0xabcd, {10, 1, 2, 3}}}, 0};
    redp2p_registration parsed = {0};
    size_t size = 0;
    if (redp2p_registration_encode(&r, wire, sizeof(wire), &size) ||
        size != sizeof(expected) || memcmp(expected, wire, size)) return 0;
    if (redp2p_registration_decode(&parsed, wire, size) ||
        strcmp(parsed.id, "a9") || parsed.port != r.port ||
        parsed.candidates[0].port != 0xabcd) return 0;
    for (size_t n = 0; n < size; ++n) {
        if (redp2p_registration_decode(&parsed, wire, n) != KC_REDP2P_EPROTO ||
            strcmp(parsed.id, "a9")) return 0;
    }
    wire[size] = 0;
    if (!redp2p_registration_decode(&parsed, wire, size + 1)) return 0;
    r.requires_secret = 1;
    if (redp2p_registration_encode(&r, wire, sizeof(wire), &size) ||
        wire[1] != 0x82 ||
        redp2p_registration_decode(&parsed, wire, size) ||
        parsed.mode != r.mode || !parsed.requires_secret) return 0;
    wire[1] = 0xc2;
    if (redp2p_registration_decode(&parsed, wire, size) !=
        KC_REDP2P_EPROTO) return 0;
    wire[1] = 0x82;
    wire[6] = 0;
    if (!redp2p_registration_decode(&parsed, wire, size)) return 0;
    return redp2p_registration_encode(&r, wire, sizeof(expected) - 1,
        &size) == KC_REDP2P_EFULL && size == 0;
}

/**
 * Verify publication normalization and bounded random identifier format.
 * @return Nonzero on success.
 */
static int publication_identifier_case(void) {
    char canonical[KC_REDP2P_ID_MAX + 1];
    char id[REDP2P_ASSIGNED_ID_SIZE + 1];
    if (redp2p_id_normalize(canonical, "A7K2xB9M", 8) ||
        strcmp(canonical, "a7k2xb9m") ||
        !redp2p_id_equal("A7K2xB9M", "a7k2xb9m") ||
        redp2p_id_equal("a7k2xb9m", "a7k2xb9n") ||
        redp2p_id_equal("", "") ||
        redp2p_id_normalize(canonical, "a-b", 3) != KC_REDP2P_EINVAL ||
        redp2p_id_normalize(canonical, "", 0) != KC_REDP2P_EINVAL ||
        redp2p_id_normalize(canonical, "a", KC_REDP2P_ID_MAX + 1u) !=
            KC_REDP2P_EINVAL ||
        strcmp(canonical, "a7k2xb9m")) return 0;
    for (unsigned i = 0; i < 32; ++i) {
        if (redp2p_id_generate(id) ||
            strlen(id) != REDP2P_ASSIGNED_ID_SIZE ||
            redp2p_id_normalize(canonical, id, strlen(id)) ||
            strcmp(canonical, id)) return 0;
    }
#ifdef REDP2P_TEST_ENTROPY_WRAP
    strcpy(id, "a7k2xb9m");
    atomic_store(&stun_entropy_calls, 0);
    atomic_store(&stun_entropy_fault, 16 * 4 + 1);
    int status = redp2p_id_generate(id);
    atomic_store(&stun_entropy_fault, 0);
    if (status != KC_REDP2P_ENET || strcmp(id, "a7k2xb9m") ||
        !atomic_load(&stun_entropy_calls)) return 0;
#endif
    return 1;
}

/**
 * Verify exact inactive registration encoding with no advertised candidates.
 * @return Nonzero on success.
 */
static int inactive_registration_case(void) {
    const uint8_t expected[] = {1, 2, 0x12, 0x34, 2, 0, 'a', '9'};
    redp2p_registration r = {"A9", KC_REDP2P_UDP, 0x1234, 0, {{0}}, 0};
    redp2p_registration parsed = {0};
    uint8_t wire[REDP2P_INTENT_MAX];
    size_t size = 0;
    if (redp2p_registration_encode(&r, wire, sizeof(wire), &size) ||
        size != sizeof(expected) || memcmp(wire, expected, size) ||
        redp2p_registration_decode(&parsed, wire, size) ||
        strcmp(parsed.id, "a9") || parsed.mode != r.mode ||
        parsed.port != r.port || parsed.count) return 0;
    wire[size] = 0;
    if (redp2p_registration_decode(&parsed, wire, size + 1) !=
        KC_REDP2P_EPROTO) return 0;
    wire[5] = 1;
    if (redp2p_registration_decode(&parsed, wire, size) !=
        KC_REDP2P_EPROTO) return 0;
    wire[5] = 0;
    wire[2] = 0;
    wire[3] = 0;
    if (redp2p_registration_decode(&parsed, wire, size) !=
        KC_REDP2P_EPROTO) return 0;
    r.port = 0;
    return redp2p_registration_encode(&r, wire, sizeof(wire), &size) ==
        KC_REDP2P_EINVAL && !size;
}

/**
 * Reject disallowed addresses, duplicate routes and false observed origins.
 * @return Nonzero on success.
 */
static int destination_case(void) {
    uint8_t wire[REDP2P_INTENT_MAX];
    uint8_t forbidden[] = {0, 127, 224, 239, 240, 255};
    size_t size;
    redp2p_registration r = {"publisher", KC_REDP2P_TCP, 1234, 1,
        {{REDP2P_HOST, 4, 9000, {10, 0, 0, 1}}}, 0};
    for (size_t i = 0; i < sizeof(forbidden); ++i) {
        r.candidates[0].address[0] = forbidden[i];
        if (!redp2p_registration_encode(&r, wire, sizeof(wire), &size)) return 0;
    }
    r.candidates[0].address[0] = 10;
    if (!redp2p_candidate_local(&r.candidates[0])) return 0;
    r.candidates[0].address[0] = 8;
    if (redp2p_candidate_local(&r.candidates[0])) return 0;
    r.candidates[0].address[0] = 10;
    r.candidates[0].type = 3;
    if (!redp2p_registration_encode(&r, wire, sizeof(wire), &size)) return 0;
    r.candidates[0].type = REDP2P_REFLEXIVE;
    r.count = 2;
    r.candidates[1] = r.candidates[0];
    r.candidates[1].type = REDP2P_HOST;
    if (!redp2p_registration_encode(&r, wire, sizeof(wire), &size)) return 0;
    r.count = 1;
    r.candidates[0].family = 6;
    memset(r.candidates[0].address, 0, 16);
    r.candidates[0].address[15] = 1;
    if (!redp2p_registration_encode(&r, wire, sizeof(wire), &size)) return 0;
    r.candidates[0].address[10] = 255;
    r.candidates[0].address[11] = 255;
    if (!redp2p_registration_encode(&r, wire, sizeof(wire), &size)) return 0;
    r.candidates[0].address[0] = 0x20;
    r.candidates[0].address[1] = 1;
    return redp2p_registration_encode(&r, wire, sizeof(wire), &size) == 0;
}

/**
 * Verify distinct diagnostics for backpressure and oversized sends.
 * @return Nonzero on success.
 */
static int status_case(void) {
    const char *busy = kc_redp2p_strerror(KC_REDP2P_EBUSY);
    const char *large = kc_redp2p_strerror(KC_REDP2P_ETOOBIG);
    return busy && large && strcmp(busy, large) != 0 &&
        strcmp(large, "unknown status") != 0;
}

/**
 * Verify exact envelope offsets for requests and authenticated responses.
 * @return Nonzero on success.
 */
static int protocol_envelope_case(void) {
    const uint8_t request_payload[] = {9, 8, 7};
    const uint8_t expected_request[] = {1, 2, 1, 0, 1, 2, 3, 4,
        0, 0, 0, 3, 9, 8, 7};
    const uint8_t response_payload[] = {6};
    const uint8_t expected_response[] = {1, 2, 0, 1, 1, 2, 3, 4,
        0, 0, 0, 1, 6};
    redp2p_message request = {REDP2P_PROTOCOL_VERSION, REDP2P_OP_REGISTER,
        REDP2P_FLAG_CONTROL, REDP2P_WIRE_NONE, 0x01020304u, request_payload,
        sizeof(request_payload)};
    redp2p_message response = {REDP2P_PROTOCOL_VERSION, REDP2P_OP_REGISTER,
        0, REDP2P_WIRE_OK, 0x01020304u, response_payload,
        sizeof(response_payload)};
    redp2p_message parsed = {0};
    uint8_t wire[REDP2P_MESSAGE_MAX];
    size_t size = 0;
    if (redp2p_protocol_encode(wire, sizeof(wire), &request, &size) ||
        size != sizeof(expected_request) ||
        memcmp(expected_request, wire, size)) return 0;
    if (redp2p_protocol_decode(&parsed, wire, size) ||
        parsed.operation != REDP2P_OP_REGISTER ||
        parsed.flags != REDP2P_FLAG_CONTROL ||
        parsed.status != REDP2P_WIRE_NONE ||
        parsed.sequence != request.sequence ||
        parsed.payload_size != sizeof(request_payload) ||
        !parsed.payload || memcmp(parsed.payload, request_payload,
        sizeof(request_payload))) return 0;
    if (redp2p_protocol_encode(wire, sizeof(wire), &response, &size) ||
        size != sizeof(expected_response) ||
        memcmp(expected_response, wire, size)) return 0;
    return !redp2p_protocol_decode(&parsed, wire, size) &&
        parsed.status == REDP2P_WIRE_OK && !parsed.flags &&
        parsed.payload_size == sizeof(response_payload) &&
        parsed.payload[0] == response_payload[0];
}

/**
 * Verify STUN operation envelope identifiers and mandatory request sealing.
 * @return Nonzero on success.
 */
static int stun_protocol_case(void) {
    const uint8_t ops[] = {REDP2P_OP_STUN_CHALLENGE,
        REDP2P_OP_STUN_AUTHORIZE, REDP2P_OP_ACTIVATE};
    const uint8_t payload[] = {1, 5, 0, 1, 42};
    uint8_t expected[] = {1, 10, 1, 0, 1, 2, 3, 4, 0, 0, 0, 5,
        1, 5, 0, 1, 42};
    uint8_t wire[sizeof(expected) + 1];
    redp2p_message parsed;
    for (size_t i = 0; i < sizeof(ops); ++i) {
        redp2p_message msg = {1, ops[i], REDP2P_FLAG_CONTROL,
            REDP2P_WIRE_NONE, 0x01020304u, payload, sizeof(payload)};
        size_t size = 0;
        expected[1] = (uint8_t)(10 + i);
        expected[2] = 1;
        expected[3] = 0;
        if (redp2p_protocol_encode(wire, sizeof(wire), &msg, &size) ||
            size != sizeof(expected) || memcmp(wire, expected, size) ||
            redp2p_protocol_decode(&parsed, wire, size) ||
            parsed.operation != ops[i] || parsed.flags != REDP2P_FLAG_CONTROL ||
            parsed.status || parsed.sequence != msg.sequence ||
            parsed.payload_size != sizeof(payload) ||
            memcmp(parsed.payload, payload, sizeof(payload))) return 0;
        if (redp2p_protocol_decode(&parsed, wire, size - 1) !=
            KC_REDP2P_EPROTO) return 0;
        wire[size] = 0;
        if (redp2p_protocol_decode(&parsed, wire, size + 1) !=
            KC_REDP2P_EPROTO) return 0;
        wire[2] = 0;
        if (redp2p_protocol_decode(&parsed, wire, size) !=
            KC_REDP2P_EPROTO) return 0;
        msg.flags = 0;
        if (redp2p_protocol_encode(wire, sizeof(wire), &msg, &size) !=
            KC_REDP2P_EINVAL || size) return 0;
        msg.status = REDP2P_WIRE_OK;
        expected[2] = 0;
        expected[3] = 1;
        if (redp2p_protocol_encode(wire, sizeof(wire), &msg, &size) ||
            size != sizeof(expected) || memcmp(wire, expected, size) ||
            redp2p_protocol_decode(&parsed, wire, size) ||
            parsed.operation != ops[i] || parsed.flags ||
            parsed.status != REDP2P_WIRE_OK) return 0;
        wire[2] = REDP2P_FLAG_CONTROL;
        if (redp2p_protocol_decode(&parsed, wire, size) !=
            KC_REDP2P_EPROTO) return 0;
        msg.flags = REDP2P_FLAG_CONTROL;
        if (redp2p_protocol_encode(wire, sizeof(wire), &msg, &size) !=
            KC_REDP2P_EINVAL || size) return 0;
    }
    return 1;
}

/**
 * Verify operation identifiers and reversible public status identifiers.
 * @return Nonzero on success.
 */
static int protocol_validation_case(void) {
    static const int statuses[] = {
        KC_REDP2P_OK, KC_REDP2P_NOT_FOUND, KC_REDP2P_EINVAL,
        KC_REDP2P_ENOMEM, KC_REDP2P_EAUTH, KC_REDP2P_EFULL,
        KC_REDP2P_ETIMEOUT, KC_REDP2P_ENET, KC_REDP2P_EPROTO,
        KC_REDP2P_EBUSY, KC_REDP2P_ECLOSED, KC_REDP2P_EEXIST,
        KC_REDP2P_ECANCELED, KC_REDP2P_EVERIFY, KC_REDP2P_ETOOBIG,
        KC_REDP2P_ESTORE
    };
    uint8_t wire_status = 0;
    int public_status = 0;
    if (!redp2p_protocol_operation_valid(REDP2P_OP_CHALLENGE) ||
        !redp2p_protocol_operation_valid(REDP2P_OP_DEREGISTER) ||
        redp2p_protocol_operation_valid(0) ||
        !redp2p_protocol_operation_valid(REDP2P_OP_STUN_CHALLENGE) ||
        !redp2p_protocol_operation_valid(REDP2P_OP_STUN_AUTHORIZE) ||
        !redp2p_protocol_operation_valid(REDP2P_OP_ACTIVATE) ||
        redp2p_protocol_operation_valid(13) ||
        redp2p_protocol_operation_valid(255)) return 0;
    if (!redp2p_protocol_status_valid(REDP2P_WIRE_OK) ||
        !redp2p_protocol_status_valid(REDP2P_WIRE_ETOOBIG) ||
        redp2p_protocol_status_valid(REDP2P_WIRE_NONE) ||
        !redp2p_protocol_status_valid(16) ||
        redp2p_protocol_status_valid(17)) return 0;
    for (size_t i = 0; i < sizeof(statuses) / sizeof(statuses[0]); ++i) {
        if (redp2p_protocol_status_from_public(statuses[i], &wire_status) ||
            wire_status != i + 1u ||
            redp2p_protocol_status_to_public(wire_status, &public_status) ||
            public_status != statuses[i]) return 0;
    }
    if (!redp2p_protocol_status_from_public(100, &wire_status) ||
        redp2p_protocol_status_to_public(REDP2P_WIRE_NONE, &public_status) !=
        KC_REDP2P_EPROTO) return 0;
    return 1;
}

/**
 * Reject malformed, truncated, trailing, oversized and overflowing messages.
 * @return Nonzero on success.
 */
static int protocol_malformed_case(void) {
    const uint8_t payload[] = {9, 8, 7};
    const uint8_t expected[] = {1, 2, 1, 0, 1, 2, 3, 4,
        0, 0, 0, 3, 9, 8, 7};
    redp2p_message message = {REDP2P_PROTOCOL_VERSION, REDP2P_OP_REGISTER,
        REDP2P_FLAG_CONTROL, REDP2P_WIRE_NONE, 0x01020304u, payload,
        sizeof(payload)};
    redp2p_message oversized = message;
    redp2p_message parsed = {0};
    uint8_t wire[REDP2P_MESSAGE_MAX + 1];
    size_t size = 0;
    memcpy(wire, expected, sizeof(expected));
    if (redp2p_protocol_encode(wire, sizeof(expected) - 1, &message, &size) !=
        KC_REDP2P_EFULL) return 0;
    if (size) return 0;
    oversized.payload_size = SIZE_MAX;
    if (redp2p_protocol_encode(wire, sizeof(wire), &oversized, &size) !=
        KC_REDP2P_ETOOBIG) return 0;
    if (size) return 0;
    if (redp2p_protocol_decode(&parsed, wire, REDP2P_HEADER_SIZE - 1) !=
        KC_REDP2P_EPROTO) return 0;
    wire[0] = 2;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[0] = 1;
    wire[1] = 0;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[1] = 13;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[1] = REDP2P_OP_REGISTER;
    wire[2] = 0x80;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[2] = REDP2P_FLAG_CONTROL;
    wire[3] = REDP2P_WIRE_OK;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[2] = 0;
    wire[11] = 4;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[11] = 3;
    wire[sizeof(expected)] = 0;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected) + 1) !=
        KC_REDP2P_EPROTO) return 0;
    wire[8] = 0;
    wire[9] = 1;
    wire[10] = 0;
    wire[11] = 1;
    if (redp2p_protocol_decode(&parsed, wire, sizeof(expected)) !=
        KC_REDP2P_EPROTO) return 0;
    wire[8] = 255;
    wire[9] = 255;
    wire[10] = 255;
    wire[11] = 255;
    return redp2p_protocol_decode(&parsed, wire,
        sizeof(expected)) == KC_REDP2P_EPROTO;
}

/**
 * Verify bounded payload field encoding and exact field sequence length.
 * @return Nonzero on success.
 */
static int protocol_fields_case(void) {
    const uint8_t value[] = {0, 0, 0, 1};
    const uint8_t expected[] = {7, 3, 0, 4, 0, 0, 0, 1};
    const uint8_t bytes[] = {10, 11, 12};
    uint8_t one = 1;
    redp2p_field field = {7, REDP2P_FIELD_U32, value, sizeof(value)};
    redp2p_field fields[2] = {{1, REDP2P_FIELD_U8, &one, 1},
        {2, REDP2P_FIELD_BYTES, bytes, sizeof(bytes)}};
    redp2p_field parsed[REDP2P_FIELD_MAX_COUNT] = {0};
    redp2p_field oversized = field;
    uint8_t wire[64];
    size_t size = 0;
    size_t used = 0;
    size_t count = 0;
    if (redp2p_field_encode(wire, sizeof(wire), &field, &size) ||
        size != sizeof(expected) || memcmp(wire, expected, size)) return 0;
    if (redp2p_field_decode(parsed, wire, size, &used) || used != size ||
        parsed->id != 7 || parsed->type != REDP2P_FIELD_U32 ||
        parsed->size != sizeof(value) ||
        memcmp(parsed->value, value, sizeof(value))) return 0;
    if (redp2p_field_decode(parsed, wire, size - 1, &used) !=
        KC_REDP2P_EPROTO) return 0;
    wire[3] = 3;
    if (redp2p_field_decode(parsed, wire, size, &used) !=
        KC_REDP2P_EPROTO) return 0;
    wire[3] = 4;
    wire[0] = 0;
    if (redp2p_field_decode(parsed, wire, size, &used) !=
        KC_REDP2P_EPROTO) return 0;
    wire[0] = 7;
    wire[1] = 6;
    if (redp2p_field_decode(parsed, wire, size, &used) !=
        KC_REDP2P_EPROTO) return 0;
    oversized.size = REDP2P_FIELD_VALUE_MAX + 1u;
    if (redp2p_field_encode(wire, sizeof(wire), &oversized, &size) !=
        KC_REDP2P_ETOOBIG) return 0;
    if (size) return 0;
    if (redp2p_payload_encode(wire, sizeof(wire), fields, 2, &size) ||
        redp2p_payload_decode(parsed, 2, wire, size, &count) || count != 2 ||
        parsed[0].id != 1 || parsed[1].id != 2 ||
        parsed[1].size != sizeof(bytes) ||
        memcmp(parsed[1].value, bytes, sizeof(bytes))) return 0;
    if (redp2p_payload_decode(parsed, 1, wire, size, &count) !=
        KC_REDP2P_EFULL) return 0;
    if (count) return 0;
    wire[size] = 0;
    return redp2p_payload_decode(parsed, 2, wire, size + 1, &count) ==
        KC_REDP2P_EPROTO;
}

/**
 * Check the aggregate payload limit including all field headers.
 * @return Nonzero on success.
 */
static int payload_limit_case(void) {
    static const uint8_t value[REDP2P_PAYLOAD_MAX] = {0};
    uint8_t wire[REDP2P_PAYLOAD_MAX + 1];
    redp2p_field fields[2] = {
        {1, REDP2P_FIELD_BYTES, value, REDP2P_PAYLOAD_MAX - 8},
        {2, REDP2P_FIELD_BYTES, value, 0}
    };
    redp2p_field decoded[2];
    size_t size, count;
    if (redp2p_payload_encode(wire, sizeof(wire), fields, 2, &size) ||
        size != REDP2P_PAYLOAD_MAX ||
        redp2p_payload_decode(decoded, 2, wire, size, &count) || count != 2)
        return 0;
    fields[1].size = 1;
    wire[size - 1] = 1;
    wire[size] = 0;
    if (redp2p_payload_decode(decoded, 2, wire, size + 1, &count) !=
        KC_REDP2P_EPROTO || count) return 0;
    return redp2p_payload_encode(wire, sizeof(wire), fields, 2, &size) ==
        KC_REDP2P_ETOOBIG && !size;
}

/**
 * Bind the private test index UDP service to an eligible local interface.
 * TLS still uses the explicit loopback endpoint and test identity.
 * @return Public status.
 */
static int fixture_named_index(kc_redp2p_index_t **idx,
    const kc_redp2p_index_options_t *options) {
    static const char *names[] = {
        "inactive",
        "first",
        "second",
        "retry",
        "client",
        "site",
        "limit",
        "expire",
        "lifecycle",
        "pubrotation",
        "recovery",
        "rendezvous",
        "route",
        "controller",
        "enroll",
        "stuna",
        "stunb",
        "stunentropy",
        "stunlimit",
        "stunretry",
        "pending",
        "privatemapping",
        "session",
        "mapping",
        "public",
        "heldpoll",
        "scheduler",
        "load",
        "bridge",
        "script",
        "scripttcp",
        "scriptudp",
        "bridgejs",
        "process",
        "r0",
        "r1",
        "r2",
        "r3",
        "r4",
        "r5",
        "r6",
        "r7"
    };
    kc_redp2p_vip_t vips[sizeof(names) / sizeof(names[0])];
    kc_redp2p_index_options_t opt = *options;
    if (!opt.vip_count) {
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
            vips[i].id = names[i];
            vips[i].pass = opt.password ? opt.password : "fixture";
        }
        opt.vips = vips;
        opt.vip_count = sizeof(names) / sizeof(names[0]);
        if (!opt.reserved_seats) opt.reserved_seats = 1;
    }
    return kc_redp2p_index_open(idx, &opt);
}

/**
 * Open an index with a real private STUN endpoint.
 * @return Public status.
 */
static int fixture_index_open(kc_redp2p_index_t **idx,
    const kc_redp2p_index_options_t *options) {
    redp2p_direct *direct = NULL;
    redp2p_registration snapshot = {"fixture", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_udp_endpoint endpoint;
    int rc = redp2p_direct_open(&direct, NULL, 0, NULL, 0);
    if (!rc) rc = redp2p_candidates_collect(direct, &snapshot);
    if (!rc && !snapshot.count) rc = KC_REDP2P_ENET;
    if (!rc) rc = redp2p_candidate_endpoint(&snapshot.candidates[0], &endpoint);
    redp2p_direct_close(direct);
    if (rc) return rc;
    kc_redp2p_index_options_t opt = *options;
    opt.stun_bind_host = endpoint.host;
    opt.stun_public_host = endpoint.host;
    if (!opt.stun_pow_effort) opt.stun_pow_effort = 2;
    return fixture_named_index(idx, &opt);
}

/**
 * Read monotonic milliseconds for real private STUN fixtures.
 * @return Timestamp.
 */
static uint64_t fixture_now(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
}

typedef struct {
    redp2p_wake *wake;
    atomic_int done;
} wake_job;

/**
 * Publish a burst while the owner independently consumes notifications.
 * @return Platform thread result.
 */
static THREAD_RESULT wake_producer(void *context) {
    wake_job *job = context;
    for (unsigned i = 0; i < 128; ++i) redp2p_wake_notify(job->wake);
    atomic_store(&job->done, 1);
    redp2p_wake_notify(job->wake);
    return 0;
}

/**
 * Verify pre-wait coalescing, concurrent notification and monotonic timeout.
 * @return Nonzero on success.
 */
static int wake_case(void) {
    redp2p_wake *wake = NULL;
    wake_job jobs[2] = {0};
    test_thread threads[2];
    unsigned started = 0;
    int ok = 0;
    if (redp2p_wake_open(&wake)) return 0;
    for (unsigned i = 0; i < 128; ++i) redp2p_wake_notify(wake);
    if (redp2p_wake_wait(wake, fixture_now()) ||
        redp2p_wake_wait(wake, fixture_now()) != KC_REDP2P_NOT_FOUND)
        goto done;
    for (unsigned i = 0; i < 2; ++i) {
        jobs[i].wake = wake;
        atomic_init(&jobs[i].done, 0);
        if (!start_thread(&threads[i], wake_producer, &jobs[i])) goto done;
        ++started;
    }
    uint64_t deadline = fixture_now() + 2000;
    while (!atomic_load(&jobs[0].done) || !atomic_load(&jobs[1].done)) {
        if (redp2p_wake_wait(wake, deadline)) goto done;
        if (fixture_now() >= deadline) goto done;
    }
    for (unsigned i = 0; i < started; ++i) join_thread(&threads[i]);
    started = 0;
    int rc = redp2p_wake_wait(wake, fixture_now());
    if (rc != KC_REDP2P_OK && rc != KC_REDP2P_NOT_FOUND) goto done;
    deadline = fixture_now() + 30;
    ok = redp2p_wake_wait(wake, deadline) == KC_REDP2P_NOT_FOUND &&
        fixture_now() >= deadline;
done:
    for (unsigned i = 0; i < started; ++i) join_thread(&threads[i]);
    redp2p_wake_close(wake);
    return ok;
}

/**
 * Bind a real socket and populate its actual registration port.
 * @return Public status.
 */
static int fixture_socket(redp2p_direct **direct, redp2p_registration *reg) {
    int rc = *direct ? KC_REDP2P_OK :
        redp2p_direct_open(direct, NULL, 0, NULL, 0);
    redp2p_udp_endpoint local;
    if (!rc) rc = redp2p_direct_local(*direct, &local);
    if (!rc) {
        reg->port = local.port;
        reg->count = 0;
        memset(reg->candidates, 0, sizeof(reg->candidates));
    }
    return rc;
}

/**
 * Activate an already confirmed fixture grant on its actual UDP socket.
 * @return Public status.
 */
static int fixture_map(const redp2p_index_target *target,
    redp2p_index_grant *grant, redp2p_direct **direct,
    const redp2p_registration *registration) {
    redp2p_registration snapshot = *registration;
    unsigned duration;
    int rc = fixture_socket(direct, &snapshot);
    if (!rc) rc = redp2p_candidates_activate(target, grant, *direct,
        &snapshot, fixture_now() + 30000, &duration);
    return rc;
}

/**
 * Open a real UDP socket for a standalone publication fixture.
 * @return Public status.
 */
static int fixture_publication_open(redp2p_publication *pub,
    const redp2p_index_target *target, kc_pact_t *trust,
    redp2p_registration *reg, const char *password) {
    redp2p_direct *direct = NULL;
    int rc = redp2p_direct_open(&direct, NULL, 0, NULL, 0);
    if (!rc) rc = redp2p_publication_open(pub, target, trust, direct, reg,
        password ? password : "fixture");
    if (!rc) *reg = pub->registration;
    else if (!pub->direct) redp2p_direct_close(direct);
    return rc;
}

/**
 * Release a standalone publication fixture and its owned socket.
 * @return Public status.
 */
static int fixture_publication_close(redp2p_publication *pub) {
    redp2p_direct *direct = pub->direct;
    int rc = redp2p_publication_close(pub);
    if (!pub->direct) redp2p_direct_close(direct);
    return rc;
}

/**
 * Open a real UDP socket for a standalone rendezvous fixture.
 * @return Public status.
 */
static int fixture_rendezvous_open(redp2p_rendezvous *pending,
    const redp2p_index_target *target, kc_pact_t *trust, const char *id,
    int protocol) {
    redp2p_direct *direct = NULL;
    int rc = redp2p_direct_open(&direct, NULL, 0, NULL, 0);
    if (!rc) rc = redp2p_rendezvous_open(pending, target, trust, direct, id,
        protocol, 0);
    if (rc && !pending->direct) redp2p_direct_close(direct);
    return rc;
}

/**
 * Release a standalone rendezvous fixture and its owned socket.
 * @return Public status.
 */
static int fixture_rendezvous_close(redp2p_rendezvous *pending) {
    redp2p_direct *direct = pending->direct;
    int rc = redp2p_rendezvous_close(pending);
    if (!pending->direct) redp2p_direct_close(direct);
    return rc;
}

typedef struct {
    kc_pact_t *trust;
    char client_uid[KC_PACT_UID_SIZE + 1];
    char *index_uid;
    const char *publication;
    char assigned[KC_REDP2P_ID_MAX + 1];
    const char *connection;
    redp2p_direct *direct;
    redp2p_registration snapshot;
    uint32_t sequence_base;
} participant;

/**
 * Construct an opaque field for the wire codec.
 * @return Borrowed field.
 */
static redp2p_field bytes(unsigned id, const void *data, size_t size) {
    return (redp2p_field){(uint8_t)id, REDP2P_FIELD_BYTES, data, size};
}

/**
 * Obtain and join one pending invitation from the bound index.
 * @return Status; release the confirmation with kc_pact_free.
 */
static int enroll_begin(endpoint ep, participant *p, const char *password,
    int pow, char **confirmation) {
    uint8_t op = REDP2P_OP_REGISTER;
    redp2p_registration reg = {"", KC_REDP2P_TCP, 12345, 0, {{0}}, 0};
    uint8_t wire[REDP2P_INTENT_MAX];
    size_t length, n;
    redp2p_field args[4], parsed[3];
    exchange x;
    void *proof = NULL;
    *confirmation = NULL;
    int rc = -100;
    strcpy(reg.id, p->publication);
    if (fixture_socket(&p->direct, &reg) ||
        redp2p_intent_encode(&reg, wire, sizeof(wire), &length))
        return -100;
    if (!*p->connection) {
        if (!*password && reg.id[0]) password = "fixture";
        uint8_t entity[512];
        size_t proof_size = 0, entity_size = 0;
        if (pow) {
            args[0] = bytes(1, &op, 1);
            args[1] = bytes(2, wire, length);
            rc = request(ep, REDP2P_OP_CHALLENGE, 0, 1, args, 2, &x);
            if (rc) return rc;
            if (redp2p_payload_decode(parsed, 1, x.body, x.length, &n) || n != 1 ||
                parsed[0].size > sizeof(entity)) return -100;
            entity_size = parsed[0].size;
            memcpy(entity, parsed[0].value, entity_size);
            kc_pow_backend_t backend;
            if (kc_pow_get_backend(entity, entity_size, &backend) ||
                backend != KC_POW_BACKEND_HASHWX ||
                kc_pow_solve(entity, entity_size, &proof, &proof_size)) return -100;
        }
        args[0] = bytes(1, wire, length);
        args[1] = bytes(2, password, strlen(password));
        args[2] = bytes(3, entity, entity_size);
        args[3] = bytes(4, proof, proof_size);
        rc = request(ep, op, 0, 2, args, 4, &x);
        if (!rc && pow) {
            exchange retry;
            if (request(ep, op, 0, 2, args, 4, &retry) != KC_REDP2P_EAUTH)
                return -100;
        }
        kc_pow_free(proof);
    } else {
        op = REDP2P_OP_PUNCH_REQ;
        args[0] = bytes(1, p->publication, strlen(p->publication));
        args[1] = bytes(2, p->connection, strlen(p->connection));
        rc = request(ep, op, 0, 2, args, 2, &x);
    }
    if (rc) return rc;
    if (redp2p_payload_decode(parsed, 3, x.body, x.length, &n) ||
        n != (*p->connection ? 2u : 3u) ||
        parsed[0].size != KC_PACT_UID_SIZE || parsed[1].size > 1024) return -100;
    if (!*p->connection) {
        if (parsed[2].id != 3 ||
            redp2p_id_normalize(p->assigned, (const char *)parsed[2].value,
                parsed[2].size)) return -100;
        p->publication = p->assigned;
        strcpy(reg.id, p->assigned);
    }
    memcpy(p->client_uid, parsed[0].value, KC_PACT_UID_SIZE);
    char code[1025] = {0};
    memcpy(code, parsed[1].value, parsed[1].size);
    lock_store();
    int ready = !use_store("client") || kc_pact_init(&p->trust);
    unlock_store();
    if (ready || kc_pact_join(p->trust, code, &p->index_uid, confirmation))
        return -100;
    p->snapshot = reg;
    return KC_REDP2P_OK;
}

/**
 * Confirm the selected participant with the supplied confirmation.
 * @return Status from the index.
 */
static int enroll_confirm(endpoint ep, participant *p,
    const char *confirmation) {
    uint8_t op = *p->connection ? REDP2P_OP_PUNCH_REQ : REDP2P_OP_REGISTER;
    redp2p_field args[4];
    exchange x;
    size_t length;
    args[0] = bytes(5, p->client_uid, KC_PACT_UID_SIZE);
    args[1] = bytes(6, p->index_uid, KC_PACT_UID_SIZE);
    args[2] = bytes(7, confirmation, strlen(confirmation));
    redp2p_control bind = {p->client_uid, p->index_uid, p->publication,
        p->connection, 1, 4321, 3, op, 0};
    void *sealed = NULL;
    int rc = redp2p_control_seal(p->trust, &bind, "bind", 4, &sealed, &length);
    if (!rc) {
        args[3] = bytes(8, sealed, length);
        rc = request(ep, op, 0, 3, args, 4, &x);
        if (!rc) {
            exchange retry;
            if (request(ep, op, 0, 3, args, 4, &retry) ||
                request(ep, op, 0, 4, args, 4, &retry) != KC_REDP2P_EAUTH)
                rc = -100;
        }
    }
    kc_pact_free(sealed);
    return rc;
}

/**
 * Complete an invitation exchange against the bound index.
 * @return Status.
 */
static int enroll(endpoint ep, participant *p, const char *password, int pow) {
    char *confirmation = NULL;
    int rc = enroll_begin(ep, p, password, pow, &confirmation);
    if (!rc) rc = enroll_confirm(ep, p, confirmation);
    kc_pact_free(confirmation);
    return rc;
}

/**
 * Release the test participant's local half of the relationship.
 * @return void.
 */
static void leave(participant *p) {
    if (p->index_uid) kc_pact_revoke(p->trust, p->index_uid);
    kc_pact_free(p->index_uid);
    kc_pact_close(p->trust);
    p->index_uid = NULL;
    p->trust = NULL;
    redp2p_direct_close(p->direct);
    p->direct = NULL;
    p->sequence_base = 0;
}

/**
 * Activate the manually enrolled participant using real sealed exchanges.
 * @return Public status.
 */
static int participant_activate(endpoint ep, participant *p) {
    redp2p_index_target target;
    redp2p_index_grant grant = {0};
    char address[64];
    unsigned duration;
    if (!ep.tls_host || !p->index_uid || !p->direct) return KC_REDP2P_EINVAL;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)ep.port);
    int rc = redp2p_index_target_init(&target, address, 15000);
    if (rc) return rc;
    grant.trust = p->trust;
    grant.remote = p->index_uid;
    strcpy(grant.local, p->client_uid);
    strcpy(grant.publication, p->publication);
    strcpy(grant.connection, p->connection);
    grant.sequence = p->sequence_base;
    rc = redp2p_candidates_activate(&target, &grant, p->direct,
        &p->snapshot, fixture_now() + 30000, &duration);
    if (!rc) p->sequence_base = grant.sequence;
    return rc;
}

/**
 * Check sealed responses and optionally reject the same frame over HTTP.
 * @return Verified status, or a test failure.
 */
static int command_checked(endpoint ep, participant *p, const char *conn,
    uint8_t op, uint64_t seq, const void *data, size_t size, int retry,
    const endpoint *plain, exchange *result) {
    seq += p->sequence_base;
    redp2p_control r = {p->client_uid, p->index_uid, p->publication, conn,
        seq, seq + 1234, (uint32_t)seq, op, 0};
    void *sealed = NULL, *body = NULL;
    size_t length, count;
    if (redp2p_control_seal(p->trust, &r, data, size, &sealed, &length)) return -100;
    redp2p_field fields[] = {bytes(1, r.sender, KC_PACT_UID_SIZE),
        bytes(2, r.recipient, KC_PACT_UID_SIZE), bytes(3, conn, strlen(conn)),
        bytes(4, sealed, length)};
    exchange rejected;
    if (plain && (request(*plain, op, REDP2P_FLAG_CONTROL, r.correlation,
        fields, 4, &rejected) != KC_REDP2P_EAUTH || rejected.length)) {
        kc_pact_free(sealed);
        return -100;
    }
    int rc = request(ep, op, REDP2P_FLAG_CONTROL, r.correlation, fields, 4, result);
    if (retry) {
        exchange repeated;
        int again = request(ep, op, REDP2P_FLAG_CONTROL, r.correlation, fields,
            4, &repeated);
        if (again != rc || repeated.length != result->length ||
            memcmp(repeated.body, result->body, repeated.length)) rc = -100;
    }
    if (plain && (request(*plain, op, REDP2P_FLAG_CONTROL, r.correlation,
        fields, 4, &rejected) != KC_REDP2P_EAUTH || rejected.length))
        rc = -100;
    kc_pact_free(sealed);
    redp2p_field field;
    if (redp2p_protocol_status_from_public(rc, &r.status) ||
        redp2p_payload_decode(&field, 1, result->body, result->length, &count) ||
        count != 1) return -100;
    r.sender = p->index_uid;
    r.recipient = p->client_uid;
    redp2p_control wrong = r;
    wrong.status = r.status == REDP2P_WIRE_OK ? REDP2P_WIRE_EAUTH : REDP2P_WIRE_OK;
    if (!redp2p_control_read(p->trust, &wrong, field.value, field.size, &body,
        &length)) {
        kc_pact_free(body);
        return -100;
    }
    wrong = r;
    ++wrong.nonce;
    if (!redp2p_control_read(p->trust, &wrong, field.value, field.size, &body,
        &length)) {
        kc_pact_free(body);
        return -100;
    }
    if (redp2p_control_read(p->trust, &r, field.value, field.size, &body, &length))
        return -100;
    if (length) memcpy(result->body, body, length);
    result->length = length;
    kc_pact_free(body);
    return rc;
}

/**
 * Check protected sealed responses, including exact retries.
 * @return Verified status, or a test failure.
 */
static int command(endpoint ep, participant *p, const char *conn, uint8_t op,
    uint64_t seq, const void *data, size_t size, int retry, exchange *result) {
    return command_checked(ep, p, conn, op, seq, data, size, retry, NULL,
        result);
}

/**
 * Confirmed ownership alone cannot publish or admit a rendezvous.
 * @return Nonzero on success.
 */
static int inactive_grant_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_index_entry_t *entries = NULL;
    endpoint ep = {0};
    participant pub = {.publication = "inactive", .connection = ""};
    participant con = {.publication = "inactive",
        .connection = "0123456789abcdef0123456789abcdef"};
    redp2p_registration reg = {"inactive", KC_REDP2P_TCP, 12345, 1,
        {{REDP2P_REFLEXIVE, 4, 12345, {10, 1, 2, 3}}}, 0};
    uint8_t generation[8] = {0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t intent[REDP2P_INTENT_MAX], body[REDP2P_INTENT_MAX + 16];
    size_t length, size, count;
    exchange x;
    int ok = 0;
    opt.tls = &identity;
    ep.tls_host = "localhost";
    redp2p_field id = bytes(1, pub.publication, strlen(pub.publication));
    if (redp2p_registration_encode(&reg, intent, sizeof(intent), &length))
        goto done;
    redp2p_field fields[] = {
        {1, REDP2P_FIELD_U64, generation, sizeof(generation)},
        {2, REDP2P_FIELD_BYTES, intent, length}
    };
    if (redp2p_payload_encode(body, sizeof(body), fields, 2, &size) ||
        !use_store("index") || fixture_named_index(&idx, &opt) ||
        kc_redp2p_index_port(idx, &ep.port) ||
        enroll(ep, &pub, "", 0) ||
        kc_redp2p_index_list(idx, &entries, &count) || count || entries ||
        request(ep, REDP2P_OP_LIST, 0, 8, NULL, 0, &x) || x.length ||
        request(ep, REDP2P_OP_LOOKUP, 0, 9, &id, 1, &x) !=
            KC_REDP2P_NOT_FOUND ||
        enroll(ep, &con, "", 0) != KC_REDP2P_NOT_FOUND ||
        command(ep, &pub, "", REDP2P_OP_HEARTBEAT, 1, NULL, 0, 1, &x) !=
            KC_REDP2P_EAUTH ||
        command(ep, &pub, "", REDP2P_OP_ACTIVATE, 2, body, size, 1, &x) !=
            KC_REDP2P_EAUTH ||
        command(ep, &pub, "", REDP2P_OP_PUNCH_POLL, 3, NULL, 0, 1, &x) !=
            KC_REDP2P_EAUTH ||
        command(ep, &pub, con.connection, REDP2P_OP_SIGNALING, 4,
            "\x01x", 2, 1, &x) != KC_REDP2P_NOT_FOUND ||
        command(ep, &pub, "", REDP2P_OP_DEREGISTER, 5, NULL, 0, 1, &x) ||
        request(ep, REDP2P_OP_LOOKUP, 0, 10, &id, 1, &x) !=
            KC_REDP2P_NOT_FOUND) goto done;
    ok = 1;
done:
    kc_redp2p_free(entries);
    kc_redp2p_index_close(idx);
    leave(&con);
    leave(&pub);
    return ok;
}

/**
 * Verify cross-grant confirmation cannot consume either invitation.
 * @return Nonzero on success.
 */
static int confirmation_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    endpoint ep = {0};
    participant a = {.publication = "first", .connection = ""};
    participant b = {.publication = "second", .connection = ""};
    char *first = NULL, *second = NULL;
    exchange x;
    int ok = 0;
    opt.tls = &identity;
    ep.tls_host = "localhost";
    if (!use_store("index") || fixture_named_index(&idx, &opt) ||
        kc_redp2p_index_port(idx, &ep.port) ||
        enroll_begin(ep, &a, "", 0, &first) ||
        enroll_begin(ep, &b, "", 0, &second) ||
        enroll_confirm(ep, &a, second) != KC_REDP2P_EAUTH ||
        enroll_confirm(ep, &b, first) != KC_REDP2P_EAUTH ||
        enroll_confirm(ep, &a, first) ||
        enroll_confirm(ep, &b, second) ||
        command(ep, &a, "", REDP2P_OP_DEREGISTER, 1, NULL, 0, 1, &x) ||
        command(ep, &b, "", REDP2P_OP_DEREGISTER, 1, NULL, 0, 1, &x))
        goto done;
    ok = 1;
done:
    kc_pact_free(first);
    kc_pact_free(second);
    kc_redp2p_index_close(idx);
    leave(&a);
    leave(&b);
    return ok;
}

/**
 * Exercise HTTP framing, spoofed proxy metadata, TLS and certificate errors.
 * @return Nonzero on success.
 */
static int transport_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    endpoint ep = {0};
    exchange x;
    int ok = 0;
    opt.public_url = "https://public.example";
    opt.max_request_bytes = 1024;
    if (!use_store("index") || fixture_named_index(&idx, &opt) ||
        kc_redp2p_index_port(idx, &ep.port) || !ep.port ||
        request(ep, REDP2P_OP_LIST, 0, 1, NULL, 0, &x) || x.length) goto done;
    ep.forwarded = "192.0.2.1";
    if (request(ep, REDP2P_OP_REGISTER, 0, 2, NULL, 0, &x) != KC_REDP2P_EAUTH)
        goto done;
    const char *invalid[] = {
        "POST /v1/list HTTP/1.1\r\nHost: x\r\nContent-Length: 1025\r\n\r\n",
        "POST /v1/list HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST /v1/list HTTP/1.1\r\nHost: x\r\nContent-Length: 12\r\nContent-Length: 12\r\n\r\n",
        "POST /v1/list HTTP/1.1\r\nHost: x\r\nContent-Length: 12\r\n\r\nbad envelope"
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        if (transact(ep, invalid[i], strlen(invalid[i]), &x) || x.status != 400)
            goto done;
    kc_redp2p_index_close(idx);
    idx = NULL;
    opt.tls = &identity;
    ep.tls_host = "localhost";
    if (fixture_named_index(&idx, &opt) || kc_redp2p_index_port(idx, &ep.port) ||
        request(ep, REDP2P_OP_LIST, 0, 1, NULL, 0, &x)) goto done;
    ep.tls_host = "wrong.example";
    if (request(ep, REDP2P_OP_LIST, 0, 2, NULL, 0, &x) != KC_REDP2P_EVERIFY)
        goto done;
    kc_redp2p_index_close(idx);
    idx = NULL;
    kc_redp2p_tls_options_t bad = identity;
    bad.certificate = "invalid";
    bad.certificate_size = 7;
    opt.tls = &bad;
    ok = fixture_named_index(&idx, &opt) == KC_REDP2P_EVERIFY && !idx;
done:
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Exchange a verified request from a real TLS terminator to its HTTP backend.
 * @return Backend status.
 */
static int forward_request(void *ctx, const char *source, int verified,
    const redp2p_message *msg, uint8_t *reply, size_t cap, size_t *size) {
    endpoint backend = *(endpoint *)ctx;
    redp2p_field fields[8];
    exchange x;
    size_t n;
    if (!verified || redp2p_payload_decode(fields, 8, msg->payload,
        msg->payload_size, &n)) return KC_REDP2P_EPROTO;
    backend.forwarded = source;
    int rc = request(backend, msg->operation, msg->flags, msg->sequence,
        fields, n, &x);
    if (x.length > cap) return KC_REDP2P_EFULL;
    memcpy(reply, x.body, x.length);
    *size = x.length;
    return rc;
}

#define LOSS_TIMEOUT_MS 750u
#define LOSS_DELAY_MS 900u
#define LOSS_RECORD_MAX 4096u

typedef struct {
    endpoint backend;
    atomic_uint armed;
    atomic_uint attempts;
    atomic_uint finished;
    atomic_int failure;
    unsigned losses;
    uint32_t match_sequence;
    uint32_t sequence;
    size_t request_size;
    size_t response_size;
    uint8_t request[LOSS_RECORD_MAX];
    uint8_t response[LOSS_RECORD_MAX];
} loss_fixture;

/**
 * Arm one operation after the previous client exchange has returned.
 * @return void.
 */
static void loss_arm(loss_fixture *fixture, uint8_t op, uint8_t flags,
    unsigned losses, uint32_t sequence) {
    atomic_store(&fixture->armed, 0);
    fixture->losses = losses;
    fixture->match_sequence = sequence;
    atomic_store(&fixture->attempts, 0);
    atomic_store(&fixture->finished, 0);
    atomic_store(&fixture->failure, 0);
    atomic_store(&fixture->armed, ((unsigned)op << 8) | flags);
}

/**
 * Check the exact retry count and backend result before disarming.
 * @return Nonzero when the requested loss behavior was observed.
 */
static int loss_check(loss_fixture *fixture, unsigned attempts) {
    for (unsigned i = 0; i < 100 &&
        atomic_load(&fixture->finished) < attempts; ++i) pause_ms(10);
    atomic_store(&fixture->armed, 0);
    return atomic_load(&fixture->attempts) == attempts &&
        atomic_load(&fixture->finished) == attempts &&
        !atomic_load(&fixture->failure);
}

/**
 * Execute at the real index before withholding the selected response.
 * Compare the repeated request and cached response as exact wire bytes.
 * A delayed response outlives the client's transport timeout.
 * @return Backend status.
 */
static int loss_forward(void *context, const char *source, int verified,
    const redp2p_message *msg, uint8_t *reply, size_t cap, size_t *size) {
    loss_fixture *fixture = context;
    unsigned key = ((unsigned)msg->operation << 8) | msg->flags;
    unsigned armed = atomic_load(&fixture->armed);
    int rc = forward_request(&fixture->backend, source, verified,
        msg, reply, cap, size);
    if (armed != key || (fixture->match_sequence &&
        fixture->match_sequence != msg->sequence)) return rc;
    unsigned attempt = atomic_load(&fixture->attempts);
    unsigned losses = fixture->losses;
    if (rc || msg->payload_size > sizeof(fixture->request) ||
        *size > sizeof(fixture->response)) {
        atomic_store(&fixture->failure, 1);
    } else if (!attempt) {
        fixture->sequence = msg->sequence;
        fixture->request_size = msg->payload_size;
        fixture->response_size = *size;
        memcpy(fixture->request, msg->payload, msg->payload_size);
        memcpy(fixture->response, reply, *size);
    } else if (fixture->sequence != msg->sequence ||
        fixture->request_size != msg->payload_size ||
        fixture->response_size != *size ||
        memcmp(fixture->request, msg->payload, msg->payload_size) ||
        memcmp(fixture->response, reply, *size)) {
        atomic_store(&fixture->failure, 1);
    }
    atomic_fetch_add(&fixture->attempts, 1);
    if (attempt < losses) pause_ms(LOSS_DELAY_MS);
    atomic_fetch_add(&fixture->finished, 1);
    return rc;
}

/**
 * Identify an exhausted transport exchange without accepting other errors.
 * @return Nonzero for a transport failure.
 */
static int transport_failed(int status) {
    return status == KC_REDP2P_ETIMEOUT || status == KC_REDP2P_ENET;
}

/**
 * Exercise real client retries after the index commits a lost response.
 * @return Nonzero on success.
 */
static int response_loss_case(void) {
    const char *trusted[] = {"127.0.0.1"};
    kc_redp2p_index_options_t opt = {0}, proxy = {0};
    kc_redp2p_index_t *idx = NULL;
    redp2p_listener *terminator = NULL;
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_index_grant pub = {0}, con = {0}, abandoned = {0};
    redp2p_direct *dp = NULL, *dc = NULL;
    redp2p_registration reg = {"retry", KC_REDP2P_UDP, 12345, 1,
        {{REDP2P_HOST, 4, 12345, {10, 1, 2, 3}}}, 0};
    const char *id = "0123456789abcdef0123456789abcdef";
    const uint8_t post[] = {1, 7, 0, 9};
    const uint8_t take = 2, cancel = 3;
    redp2p_field field;
    void *body = NULL;
    size_t length = 0, count = 0;
    loss_fixture fixture = {0};
    char address[64];
    uint16_t port;
    int ok = 0;
    atomic_init(&fixture.armed, 0);
    atomic_init(&fixture.attempts, 0);
    atomic_init(&fixture.finished, 0);
    atomic_init(&fixture.failure, 0);
    opt.public_url = "https://localhost";
    opt.trusted_proxies = trusted;
    opt.trusted_proxy_count = 1;
    proxy.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &fixture.backend.port) ||
        redp2p_listener_open(&terminator, &port, &proxy, loss_forward,
            &fixture) ||
        !use_store("client") || kc_pact_init(&trust)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)port);
    if (redp2p_index_target_init(&target, address, LOSS_TIMEOUT_MS))
        goto done;
    if (fixture_socket(&dp, &reg)) goto done;
    loss_arm(&fixture, REDP2P_OP_REGISTER, 0, 1, 3);
    if (redp2p_index_enroll(&target, trust, &reg, "", "fixture", &pub) ||
        !loss_check(&fixture, 2) || fixture_map(&target, &pub, &dp, &reg))
        goto done;
    uint32_t heartbeat_sequence = pub.sequence + 1;
    loss_arm(&fixture, REDP2P_OP_HEARTBEAT, REDP2P_FLAG_CONTROL, 1, 0);
    if (redp2p_index_command(&target, &pub, REDP2P_OP_HEARTBEAT, "",
            NULL, 0, &body, &length) || length != 4 ||
        !loss_check(&fixture, 2) || pub.sequence != heartbeat_sequence)
        goto done;
    kc_pact_free(body);
    body = NULL;
    if (redp2p_index_enroll(&target, trust, &reg, id, NULL, &con) ||
        fixture_map(&target, &con, &dc, &reg)) goto done;
    kc_pact_free(body);
    body = NULL;
    loss_arm(&fixture, REDP2P_OP_PUNCH_POLL, REDP2P_FLAG_CONTROL, 1, 0);
    if (redp2p_index_command(&target, &pub, REDP2P_OP_PUNCH_POLL, "",
            NULL, 0, &body, &length) ||
        !loss_check(&fixture, 2) ||
        redp2p_payload_decode(&field, 1, body, length, &count) ||
        count != 1 || field.id != 1 || field.size != strlen(id) ||
        memcmp(field.value, id, field.size)) goto done;
    kc_pact_free(body);
    body = NULL;
    if (redp2p_index_command(&target, &pub, REDP2P_OP_PUNCH_POLL, "",
            NULL, 0, &body, &length) || length) goto done;
    kc_pact_free(body);
    body = NULL;
    if (redp2p_index_command(&target, &con, REDP2P_OP_SIGNALING, id,
            post, sizeof(post), &body, &length) || length) goto done;
    kc_pact_free(body);
    body = NULL;
    loss_arm(&fixture, REDP2P_OP_SIGNALING, REDP2P_FLAG_CONTROL, 1, 0);
    if (redp2p_index_command(&target, &pub, REDP2P_OP_SIGNALING, id,
            &take, 1, &body, &length) || !loss_check(&fixture, 2) ||
        length != sizeof(post) - 1 || memcmp(body, post + 1, length))
        goto done;
    kc_pact_free(body);
    body = NULL;
    if (redp2p_index_command(&target, &pub, REDP2P_OP_SIGNALING, id,
            &take, 1, &body, &length) != KC_REDP2P_NOT_FOUND || length)
        goto done;
    kc_pact_free(body);
    body = NULL;
    if (redp2p_index_command(&target, &con, REDP2P_OP_SIGNALING, id,
            &cancel, 1, &body, &length) || length) goto done;
    kc_pact_free(body);
    body = NULL;
    loss_arm(&fixture, REDP2P_OP_HEARTBEAT, REDP2P_FLAG_CONTROL, 2, 0);
    int status = redp2p_index_command(&target, &pub, REDP2P_OP_HEARTBEAT, "",
        NULL, 0, &body, &length);
    if (!transport_failed(status) || body || length ||
        !loss_check(&fixture, 2)) goto done;
    loss_arm(&fixture, REDP2P_OP_DEREGISTER, REDP2P_FLAG_CONTROL, 1, 0);
    if (redp2p_index_command(&target, &pub, REDP2P_OP_DEREGISTER, "",
            NULL, 0, &body, &length) || length ||
        !loss_check(&fixture, 2)) goto done;
    kc_pact_free(body);
    body = NULL;
    redp2p_registration fresh = reg;
    fresh.id[0] = 0;
    loss_arm(&fixture, REDP2P_OP_REGISTER, 0, 1, 2);
    status = redp2p_index_enroll(&target, trust, &fresh, "", NULL, &abandoned);
    if (!transport_failed(status) || abandoned.remote ||
        !loss_check(&fixture, 1)) goto done;
    redp2p_registration found;
    if (redp2p_discover(&target, reg.id, 0, &found) != KC_REDP2P_NOT_FOUND ||
        redp2p_index_enroll(&target, trust, &reg, "", "fixture", &abandoned) ||
        !abandoned.resumed) goto done;
    ok = 1;
done:
    kc_pact_free(body);
    if (redp2p_index_grant_close(&abandoned)) ok = 0;
    if (redp2p_index_grant_close(&con)) ok = 0;
    if (redp2p_index_grant_close(&pub)) ok = 0;
    redp2p_direct_close(dp);
    redp2p_direct_close(dc);
    kc_pact_close(trust);
    redp2p_listener_close(terminator);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Check protected admission, reserved capacity, activation and revocation.
 * @return Nonzero on success.
 */
static int admission_case(void) {
    const char *trusted[] = {"127.0.0.1"};
    kc_redp2p_vip_t vip = {"GoLd", "vip-pass"};
    kc_redp2p_index_options_t opt = {0}, proxy = {0};
    kc_redp2p_index_t *idx = NULL;
    redp2p_listener *terminator = NULL;
    endpoint backend = {0}, front = {0};
    participant ordinary = {.publication = "", .connection = ""};
    participant reserved = {.publication = "gold", .connection = ""};
    participant other = {.publication = "", .connection = ""};
    exchange x;
    kc_redp2p_index_entry_t *ids = NULL;
    size_t count;
    int ok = 0;
    opt.max_publications = 2;
    opt.password = "global";
    opt.vip_count = 1;
    opt.vips = &vip;
    opt.pow_effort = 2;
    opt.public_url = "https://localhost";
    opt.trusted_proxies = trusted;
    opt.trusted_proxy_count = 1;
    proxy.tls = &identity;
    front.tls_host = "localhost";
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &backend.port) ||
        redp2p_listener_open(&terminator, &front.port, &proxy, forward_request,
        &backend)) goto done;
    if (enroll(backend, &ordinary, "global", 0) != KC_REDP2P_EAUTH ||
        enroll(front, &reserved, "global", 1) != KC_REDP2P_EAUTH ||
        enroll(front, &ordinary, "global", 0) != KC_REDP2P_EAUTH ||
        enroll(front, &ordinary, "global", 1) ||
        kc_redp2p_index_list(idx, &ids, &count) || count || ids ||
        participant_activate(front, &ordinary) ||
        command_checked(front, &ordinary, "", REDP2P_OP_HEARTBEAT, 1,
            NULL, 0, 1, &backend, &x) ||
        enroll(front, &other, "global", 1) != KC_REDP2P_EFULL ||
        enroll(front, &reserved, "vip-pass", 1) ||
        participant_activate(front, &reserved) ||
        command(front, &reserved, "", REDP2P_OP_HEARTBEAT, 1, NULL, 0, 0, &x) ||
        enroll(front, &other, "global", 1) != KC_REDP2P_EFULL ||
        enroll(front, &ordinary, "global", 1) != KC_REDP2P_EAUTH ||
        kc_redp2p_index_list(idx, &ids, &count) || count != 2) goto done;
    redp2p_field id = bytes(1, ordinary.publication,
        strlen(ordinary.publication)), field;
    redp2p_registration reg;
    size_t n;
    if (request(backend, REDP2P_OP_LOOKUP, 0, 9, &id, 1, &x) ||
        redp2p_payload_decode(&field, 1, x.body, x.length, &n) || n != 1 ||
        redp2p_registration_decode(&reg, field.value, field.size) ||
        !redp2p_candidates_equal(&reg, &ordinary.snapshot) ||
        command(front, &ordinary, "", REDP2P_OP_HEARTBEAT, 1, NULL, 0, 0,
            &x) != KC_REDP2P_EAUTH ||
        command_checked(front, &ordinary, "", REDP2P_OP_DEREGISTER, 2,
            NULL, 0, 1, &backend, &x) ||
        request(backend, REDP2P_OP_LOOKUP, 0, 10, &id, 1, &x) != KC_REDP2P_NOT_FOUND)
        goto done;
    ok = 1;
done:
    kc_redp2p_free(ids);
    redp2p_listener_close(terminator);
    kc_redp2p_index_close(idx);
    leave(&ordinary);
    leave(&reserved);
    leave(&other);
    return ok;
}

/**
 * Verify assigned ownership, restart resume and stale-session rejection.
 * @return Nonzero on success.
 */
static int persistent_index_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL, *duplicate = NULL;
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_index_grant first = {0}, resumed = {0}, rejected = {0};
    redp2p_registration reg = {"", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_direct *direct = NULL;
    redp2p_udp_endpoint mapping;
    char address[64], uid[KC_PACT_UID_SIZE + 1];
    uint16_t port;
    void *body = NULL, *stale = NULL;
    size_t length = 0, stale_size = 0;
    unsigned duration;
    int ok = 0;
    const char *phase = "private STUN endpoint";
    opt.tls = &identity;
    opt.stun_pow_effort = 2;
    opt.max_identities = 2;
    if (fixture_socket(&direct, &reg) ||
        redp2p_candidates_collect(direct, &reg) || !reg.count ||
        redp2p_candidate_endpoint(&reg.candidates[0], &mapping)) goto done;
    opt.stun_bind_host = opt.stun_public_host = mapping.host;
    phase = "exclusive index ownership";
    if (!use_store("index") || kc_redp2p_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    opt.listen_port = port;
    int conflict = kc_redp2p_index_open(&duplicate, &opt);
    if ((conflict != KC_REDP2P_EBUSY && conflict != KC_REDP2P_ENET) ||
        duplicate || !use_store("client") || kc_pact_init(&trust)) goto done;
    snprintf(address, sizeof(address), "localhost:%u", (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000)) goto done;
    phase = "reject arbitrary ID";
    strcpy(reg.id, "chosen");
    if (redp2p_index_enroll(&target, trust, &reg, "", NULL, &rejected) !=
        KC_REDP2P_EAUTH) goto done;
    phase = "assigned ownership";
    reg.id[0] = 0;
    if (redp2p_index_enroll(&target, trust, &reg, "", NULL, &first) ||
        strlen(first.publication) != REDP2P_ASSIGNED_ID_SIZE) goto done;
    strcpy(reg.id, first.publication);
    strcpy(uid, first.remote);
    phase = "first lease activation";
    if (redp2p_candidates_activate(&target, &first, direct, &reg,
        fixture_now() + 15000, &duration)) goto done;
    phase = "close initial lease";
    redp2p_control record = {first.local, first.remote, reg.id, "",
        UINT32_MAX - 1u, 123, 99, REDP2P_OP_HEARTBEAT, 0};
    if (redp2p_control_seal(trust, &record, NULL, 0, &stale, &stale_size) ||
        redp2p_index_command(&target, &first, REDP2P_OP_DEREGISTER, "",
            NULL, 0, &body, &length) ||
        redp2p_index_grant_close(&first)) goto done;
    kc_pact_free(body);
    body = NULL;
    kc_redp2p_index_close(idx);
    idx = NULL;
    opt.listen_port = port;
    phase = "restart and resume";
    if (!use_store("index") || kc_redp2p_index_open(&idx, &opt) ||
        redp2p_index_enroll(&target, trust, &reg, "", NULL, &resumed) ||
        !resumed.resumed || strcmp(resumed.remote, uid)) goto done;
    phase = "resumed lease activation";
    if (redp2p_candidates_activate(&target, &resumed, direct, &reg,
            fixture_now() + 15000, &duration)) goto done;
    phase = "reject stale session";
    redp2p_field fields[] = {bytes(1, resumed.local, KC_PACT_UID_SIZE),
        bytes(2, resumed.remote, KC_PACT_UID_SIZE), bytes(3, "", 0),
        bytes(4, stale, stale_size)};
    redp2p_index_reply *reply = malloc(sizeof(*reply));
    if (!reply) goto done;
    int rc = redp2p_index_request(&target, REDP2P_OP_HEARTBEAT,
        REDP2P_FLAG_CONTROL, 99, fields, 4, reply);
    int replay_rejected = !rc && reply->status == REDP2P_WIRE_EAUTH;
    free(reply);
    if (!replay_rejected ||
        redp2p_index_command(&target, &resumed, REDP2P_OP_HEARTBEAT, "",
            NULL, 0, &body, &length) || length != 4) goto done;
    kc_pact_free(body);
    body = NULL;
    phase = "reject concurrent owner";
    if (redp2p_index_enroll(&target, trust, &reg, "", NULL, &rejected) !=
        KC_REDP2P_EEXIST ||
        redp2p_index_command(&target, &resumed, REDP2P_OP_DEREGISTER, "",
            NULL, 0, &body, &length)) goto done;
    ok = 1;
done:
    if (!ok) fprintf(stderr, "persistent index failure: %s\n", phase);
    kc_pact_free(body);
    kc_pact_free(stale);
    redp2p_index_grant_close(&first);
    redp2p_index_grant_close(&resumed);
    redp2p_index_grant_close(&rejected);
    redp2p_direct_close(direct);
    kc_pact_close(trust);
    kc_redp2p_index_close(duplicate);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Retain unclaimed reservations and refuse silent credential replacement.
 * @return Nonzero on success.
 */
static int vip_persistence_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_pact_t *trust = NULL;
    kc_redp2p_vip_t vip = {"Storage", "secret"};
    kc_redp2p_vip_t conflict = {"STORAGE", "replacement"};
    redp2p_index_target target;
    redp2p_index_grant grant = {0}, rejected = {0};
    redp2p_registration reg = {"storage", KC_REDP2P_TCP, 12345, 0, {{0}}, 0};
    uint16_t port;
    char address[64];
    int ok = 0;
    opt.tls = &identity;
    opt.vips = &vip;
    opt.vip_count = 1;
    opt.max_identities = 1;
    if (!use_store("index") || kc_redp2p_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    kc_redp2p_index_close(idx);
    idx = NULL;
    opt.listen_port = port;
    opt.vips = &conflict;
    if (kc_redp2p_index_open(&idx, &opt) != KC_REDP2P_EAUTH || idx)
        goto done;
    opt.vips = NULL;
    opt.vip_count = 0;
    if (kc_redp2p_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port) ||
        !use_store("client") || kc_pact_init(&trust)) goto done;
    snprintf(address, sizeof(address), "localhost:%u", (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000)) goto done;
    if (redp2p_index_enroll(&target, trust, &reg, "", "replacement",
        &rejected) != KC_REDP2P_EAUTH) goto done;
    reg.id[0] = 0;
    if (redp2p_index_enroll(&target, trust, &reg, "", NULL, &rejected) !=
        KC_REDP2P_EFULL) goto done;
    strcpy(reg.id, "storage");
    if (redp2p_index_enroll(&target, trust, &reg, "", "secret", &grant) ||
        strcmp(grant.publication, "storage")) goto done;
    ok = 1;
done:
    redp2p_index_grant_close(&grant);
    redp2p_index_grant_close(&rejected);
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Exercise the shared client against a native or proxied HTTPS index.
 * @return Nonzero on success.
 */
static int index_client_case(int proxied) {
    const char *trusted[] = {"127.0.0.1"};
    kc_redp2p_index_options_t opt = {0}, proxy = {0};
    kc_redp2p_index_t *idx = NULL;
    redp2p_listener *terminator = NULL;
    endpoint backend = {0};
    uint16_t port;
    char address[64];
    const char *connection = "0123456789abcdef0123456789abcdef";
    redp2p_index_target target;
    redp2p_index_grant pub = {0}, con = {0};
    redp2p_direct *dp = NULL, *dc = NULL;
    redp2p_index_reply *reply = malloc(sizeof(*reply));
    kc_pact_t *trust = NULL;
    redp2p_registration reg = {"client", KC_REDP2P_TCP, 12345, 1,
        {{REDP2P_HOST, 4, 12345, {10, 1, 2, 3}}}, 0};
    redp2p_registration found;
    redp2p_field id = bytes(1, reg.id, strlen(reg.id)), field;
    void *body = NULL;
    size_t length, count;
    const uint8_t post[] = {1, 17, 18, 19};
    const uint8_t take = 2, cancel = 3;
    int ok = 0, status = 0;
    const char *phase = "index setup";
    opt.password = "client-pass";
    opt.pow_effort = 2;
    if (proxied) {
        opt.public_url = "https://localhost";
        opt.trusted_proxies = trusted;
        opt.trusted_proxy_count = 1;
        proxy.tls = &identity;
    } else opt.tls = &identity;
    if (!reply || !use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &backend.port)) goto done;
    phase = "HTTPS terminator setup";
    port = backend.port;
    if (proxied && redp2p_listener_open(&terminator, &port, &proxy,
        forward_request, &backend)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)port);
    phase = "client setup";
    if ((status = redp2p_index_target_init(&target, address, 5000)) ||
        !use_store("client") || (status = kc_pact_init(&trust)) ||
        (status = fixture_socket(&dp, &reg))) goto done;
    phase = "reject incorrect index password";
    status = redp2p_index_enroll(&target, trust, &reg, "", "wrong", &pub);
    if (status != KC_REDP2P_EAUTH) goto done;
    phase = "publisher enrollment";
    if ((status = redp2p_index_enroll(&target, trust, &reg, "",
        "client-pass", &pub))) goto done;
    phase = "list inactive publication";
    if ((status = redp2p_index_request(&target, REDP2P_OP_LIST, 0, 10,
        NULL, 0, reply)) || reply->status != REDP2P_WIRE_OK || reply->size)
        goto done;
    phase = "publisher mapping";
    if ((status = fixture_map(&target, &pub, &dp, &reg))) goto done;
    phase = "publisher heartbeat";
    if ((status = redp2p_index_command(&target, &pub, REDP2P_OP_HEARTBEAT,
        "", NULL, 0, &body, &length)) || length != 4 ||
        memcmp(body, (const uint8_t[]){0, 1, 212, 192}, 4)) goto done;
    kc_pact_free(body);
    body = NULL;
    phase = "publication lookup";
    if ((status = redp2p_index_request(&target, REDP2P_OP_LOOKUP, 0, 11,
        &id, 1, reply)) ||
        reply->status != REDP2P_WIRE_OK ||
        redp2p_payload_decode(&field, 1, reply->body, reply->size, &count) ||
        count != 1 || field.id != 1 ||
        redp2p_registration_decode(&found, field.value, field.size) ||
        strcmp(found.id, reg.id) || found.mode != reg.mode) goto done;
    phase = "consumer enrollment";
    if ((status = redp2p_index_enroll(&target, trust, &reg, connection,
        NULL, &con))) goto done;
    phase = "consumer mapping";
    if ((status = fixture_map(&target, &con, &dc, &reg))) goto done;
    kc_pact_free(body);
    body = NULL;
    phase = "punch poll";
    if ((status = redp2p_index_command(&target, &pub, REDP2P_OP_PUNCH_POLL,
        "", NULL, 0, &body, &length)) ||
        redp2p_payload_decode(&field, 1, body, length, &count) ||
        count != 1 || field.size != strlen(connection) ||
        memcmp(field.value, connection, field.size)) goto done;
    kc_pact_free(body);
    body = NULL;
    phase = "post signaling";
    if ((status = redp2p_index_command(&target, &con, REDP2P_OP_SIGNALING,
        connection, post, sizeof(post), &body, &length)) || length) goto done;
    kc_pact_free(body);
    body = NULL;
    phase = "take signaling";
    if ((status = redp2p_index_command(&target, &pub, REDP2P_OP_SIGNALING,
        connection, &take, 1, &body, &length)) || length != sizeof(post) - 1 ||
        memcmp(body, post + 1, length)) goto done;
    kc_pact_free(body);
    body = NULL;
    phase = "empty signaling queue";
    status = redp2p_index_command(&target, &pub, REDP2P_OP_SIGNALING,
        connection, &take, 1, &body, &length);
    if (status != KC_REDP2P_NOT_FOUND || length) goto done;
    kc_pact_free(body);
    body = NULL;
    phase = "cancel signaling";
    if ((status = redp2p_index_command(&target, &con, REDP2P_OP_SIGNALING,
        connection, &cancel, 1, &body, &length)) || length) goto done;
    kc_pact_free(body);
    body = NULL;
    phase = "deregister publication";
    if ((status = redp2p_index_command(&target, &pub, REDP2P_OP_DEREGISTER,
        "", NULL, 0, &body, &length)) || length) goto done;
    phase = "lookup deregistered publication";
    if ((status = redp2p_index_request(&target, REDP2P_OP_LOOKUP, 0, 12,
        &id, 1, reply)) || reply->status != REDP2P_WIRE_NOT_FOUND) goto done;
    snprintf(address, sizeof(address), "%s:%u", "127.0.0.1", (unsigned)port);
    phase = "reject mismatched TLS hostname";
    if ((status = redp2p_index_target_init(&target, address, 5000))) goto done;
    status = redp2p_index_request(&target, REDP2P_OP_LIST, 0, 13, NULL, 0,
        reply);
    if (status != KC_REDP2P_EVERIFY) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)port);
    phase = "reject untrusted TLS certificate";
    if ((status = redp2p_index_target_init(&target, address, 5000))) goto done;
    redp2p_test_trust(0);
    status = redp2p_index_request(&target, REDP2P_OP_LIST,
        0, 14, NULL, 0, reply);
    redp2p_test_trust(1);
    if (status != KC_REDP2P_EVERIFY) goto done;
    ok = 1;
done:
    kc_pact_free(body);
    if (!ok) fprintf(stderr, "HTTPS client failure (%s): %s (status %d)\n",
        proxied ? "proxy" : "native", phase, status);
    int pub_close = redp2p_index_grant_close(&pub);
    int con_close = redp2p_index_grant_close(&con);
    if (pub_close || con_close) {
        fprintf(stderr, "HTTPS client grant cleanup failure: %d, %d\n",
            pub_close, con_close);
        ok = 0;
    }
    redp2p_direct_close(dp);
    redp2p_direct_close(dc);
    kc_pact_close(trust);
    free(reply);
    redp2p_listener_close(terminator);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Exercise native verified HTTPS through the production client.
 * @return Nonzero on success.
 */
static int native_client_case(void) {
    return index_client_case(0);
}

/**
 * Exercise an HTTP backend through a verified HTTPS terminator.
 * @return Nonzero on success.
 */
static int proxy_client_case(void) {
    return index_client_case(1);
}

/**
 * Reject invalid authorities and require implicit HTTPS defaults.
 * @return Nonzero on success.
 */
static int client_target_case(void) {
    redp2p_index_target target;
    const char *invalid[] = {"", "http://example.com", "ftp://example.com",
        "example.com:0", "example.com:65536", "example.com/path",
        "user@example.com", "example.com?x", "example.com#x", "example.com:",
        "example.com:443/path", "[::1", "::1:443", "[]:443"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        if (redp2p_index_target_init(&target, invalid[i], 0)
            != KC_REDP2P_EINVAL) return 0;
    if (redp2p_index_target_init(&target, "example.com", 0) ||
        target.port != 443 || strcmp(target.host, "example.com") ||
        strcmp(target.authority, "example.com")) return 0;
    if (redp2p_index_target_init(&target, "https://example.com:8443", 0) ||
        target.port != 8443 || strcmp(target.host, "example.com") ||
        strcmp(target.authority, "example.com:8443")) return 0;
    if (redp2p_index_target_init(&target, "LOCALHOST:8443", 0) ||
        target.port != 8443 || strcmp(target.host, "localhost") ||
        strcmp(target.authority, "localhost:8443")) return 0;
    return !redp2p_index_target_init(&target, "[::1]:443", 0) &&
        !strcmp(target.host, "::1") && target.port == 443;
}

/**
 * Return a SHA-256 challenge to a client that must reject it.
 * @return Public status.
 */
static int weak_challenge(void *ctx, const char *source, int verified,
    const redp2p_message *msg, uint8_t *reply, size_t cap, size_t *size) {
    (void)ctx;
    (void)source;
    if (!verified || msg->operation != REDP2P_OP_CHALLENGE)
        return KC_REDP2P_EPROTO;
    void *challenge = NULL;
    size_t length;
    if (kc_pow_challenge_with_backend(KC_POW_BACKEND_SHA256, 1,
        &challenge, &length)) return KC_REDP2P_ENET;
    redp2p_field field = bytes(1, challenge, length);
    int rc = redp2p_payload_encode(reply, cap, &field, 1, size);
    kc_pow_free(challenge);
    return rc;
}

/**
 * Reject a valid but disallowed PoW backend before sending admission.
 * @return Nonzero on success.
 */
static int client_pow_case(void) {
    redp2p_listener *listener = NULL;
    kc_redp2p_index_options_t opt = {0};
    redp2p_index_target target;
    redp2p_index_grant grant = {0};
    kc_pact_t *trust = NULL;
    redp2p_registration reg = {"client", KC_REDP2P_TCP, 12345, 1,
        {{REDP2P_HOST, 4, 12345, {10, 1, 2, 3}}}, 0};
    uint16_t port;
    char address[64];
    int ok = 0;
    opt.tls = &identity;
    if (!use_store("client") || kc_pact_init(&trust) ||
        redp2p_listener_open(&listener, &port, &opt, weak_challenge, NULL))
        goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000) ||
        redp2p_index_enroll(&target, trust, &reg, "", "secret", &grant)
            != KC_REDP2P_EAUTH || grant.remote) goto done;
    ok = 1;
done:
    if (redp2p_index_grant_close(&grant)) ok = 0;
    kc_pact_close(trust);
    redp2p_listener_close(listener);
    return ok;
}

/**
 * Check pending isolation, destructive reads, cancellation and limits.
 * @return Nonzero on success.
 */
static int rendezvous_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    endpoint ep = {0};
    participant pub = {.publication = "site", .connection = ""};
    participant a = {.publication = "site",
        .connection = "0123456789abcdef0123456789abcdef"};
    participant b = {.publication = "site",
        .connection = "1123456789abcdef0123456789abcdef"};
    participant c = {.publication = "site",
        .connection = "2123456789abcdef0123456789abcdef"};
    const uint8_t post[] = {1, 17, 18, 19};
    const uint8_t take = 2, cancel = 3;
    exchange x;
    int ok = 0;
    opt.max_pending = 2;
    opt.tls = &identity;
    ep.tls_host = "localhost";
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &ep.port) || enroll(ep, &pub, "", 0) ||
        participant_activate(ep, &pub) ||
        command(ep, &pub, "", REDP2P_OP_HEARTBEAT, 1, NULL, 0, 0, &x) ||
        enroll(ep, &a, "", 0) || enroll(ep, &b, "", 0) ||
        enroll(ep, &c, "", 0) != KC_REDP2P_EFULL ||
        participant_activate(ep, &a) || participant_activate(ep, &b) ||
        command(ep, &pub, "", REDP2P_OP_PUNCH_POLL, 2, NULL, 0, 1, &x) ||
        x.length != 72 ||
        command(ep, &pub, "", REDP2P_OP_PUNCH_POLL, 3, NULL, 0, 0, &x) || x.length ||
        command(ep, &a, a.connection, REDP2P_OP_SIGNALING, 2, post,
        sizeof(post), 1, &x) ||
        command(ep, &b, a.connection, REDP2P_OP_SIGNALING, 2, &take, 1, 0,
        &x) != KC_REDP2P_EAUTH ||
        command(ep, &pub, a.connection, REDP2P_OP_SIGNALING, 4, &take, 1, 1, &x) ||
        x.length != 3 || memcmp(x.body, post + 1, 3) ||
        command(ep, &pub, a.connection, REDP2P_OP_SIGNALING, 5, &take, 1, 0,
        &x) != KC_REDP2P_NOT_FOUND ||
        command(ep, &a, a.connection, REDP2P_OP_SIGNALING, 3, &cancel, 1, 1, &x) ||
        enroll(ep, &c, "", 0) || participant_activate(ep, &c)) goto done;
    ok = 1;
done:
    kc_redp2p_index_close(idx);
    leave(&pub);
    leave(&a);
    leave(&b);
    leave(&c);
    return ok;
}

/**
 * Reserve a loopback port before launching the standalone index process.
 * @return Nonzero on success.
 */
static int free_port(uint16_t *port) {
    struct sockaddr_in addr = {0};
#ifdef _WIN32
    int length = sizeof(addr);
#else
    socklen_t length = sizeof(addr);
#endif
    test_socket fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == BAD_SOCKET) return 0;
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
        getsockname(fd, (struct sockaddr *)&addr, &length)) {
        close_socket(fd);
        return 0;
    }
    close_socket(fd);
    *port = ntohs(addr.sin_port);
    return *port != 0;
}

/**
 * Exercise the independently executable index CLI over a real HTTP request.
 * @return Nonzero on success.
 */
static int cli_case(void) {
    char *help[] = {(char *)cli(), (char *)"--help", NULL};
    char *short_help[] = {(char *)cli(), (char *)"-h", NULL};
    char *version[] = {(char *)cli(), (char *)"--version", NULL};
    char *short_version[] = {(char *)cli(), (char *)"-v", NULL};
    char *subhelp[] = {(char *)cli(), (char *)"idx", (char *)"--help", NULL};
    char *short_subhelp[] = {(char *)cli(), (char *)"idx", (char *)"-h", NULL};
    char *invalid[] = {(char *)cli(), (char *)"idx", (char *)"--unknown",
        (char *)"1", NULL};
    char *bad_endpoint[] = {(char *)cli(), (char *)"idx", NULL, NULL};
    const char *invalid_endpoints[] = {"127.0.0.1", "127.0.0.1:",
        "127.0.0.1:65536", ":9876", "::1:9876", "[::1]9876",
        "[::1]:-1", "[]:9876"};
    char portarg[32];
    char *obsolete[] = {(char *)cli(), (char *)"idx", (char *)"--pow-backend",
        (char *)"sha256", NULL};
    char *old_supervision[] = {(char *)cli(), (char *)"idx",
        (char *)"--exit-on-eof", NULL};
    char *invalid_stun[] = {(char *)cli(), (char *)"idx", NULL, NULL, NULL};
    const char *invalid_stun_options[][2] = {
        {"--stun-bind", "127.0.0.1:65536"},
        {"--stun-public", "[::1]9876"},
        {"--stun-pow", "0"},
        {"--stun-pow", "1"},
        {"--stun-lease", "14999"},
        {"--stun-lease", "600001"}
    };
    char *server[] = {(char *)cli(), (char *)"idx", portarg,
        (char *)"--max-pub", (char *)"64",
        (char *)"--pow", (char *)"0",
        (char *)"--stun-bind", (char *)"127.0.0.1:0",
        (char *)"--stun-public", (char *)"127.0.0.1:3478",
        (char *)"--stun-pow", (char *)"2",
        (char *)"--stun-lease", (char *)"30000", NULL};
    endpoint ep = {0};
    exchange x;
    int ok = 0, started = 0;
    if (!run_cli(help, 0) || !run_cli(short_help, 0) ||
        !run_cli(version, 0) || !run_cli(short_version, 0) ||
        !run_cli(subhelp, 0) || !run_cli(short_subhelp, 0) ||
        !run_cli(invalid, 2) ||
        !run_cli(obsolete, 2) || !run_cli(old_supervision, 2) ||
        !free_port(&ep.port))
        goto done;
    for (size_t i = 0; i < sizeof(invalid_endpoints) / sizeof(invalid_endpoints[0]);
        ++i) {
        bad_endpoint[2] = (char *)invalid_endpoints[i];
        if (!run_cli(bad_endpoint, 2)) goto done;
    }
    for (size_t i = 0; i < sizeof(invalid_stun_options) /
        sizeof(invalid_stun_options[0]); ++i) {
        invalid_stun[2] = (char *)invalid_stun_options[i][0];
        invalid_stun[3] = (char *)invalid_stun_options[i][1];
        if (!run_cli(invalid_stun, 2)) goto done;
    }
    snprintf(portarg, sizeof(portarg), "%s:%u", "127.0.0.1",
        (unsigned)ep.port);
    if (!run_cli(server, 0)) goto done;
    started = 1;
    char *list[] = {(char *)cli(), (char *)"idx", (char *)"-l", NULL};
    char *contracts[] = {(char *)cli(), (char *)"idx", portarg,
        (char *)"--list", NULL};
    char *mixed[] = {(char *)cli(), (char *)"idx", portarg,
        (char *)"--pow", (char *)"0", (char *)"-c", NULL};
    if (!run_cli(list, 0) || !run_cli(contracts, 0) ||
        !run_cli(mixed, 2) || !run_cli(server, 1) ||
        request(ep, REDP2P_OP_LIST, 0, 7, NULL, 0, &x) || x.length)
        goto done;
    ok = 1;
done:
    if (started) {
        char *close_args[] = {(char *)cli(), (char *)"idx", portarg,
            (char *)"-c", NULL};
        char *delete_args[] = {(char *)cli(), (char *)"idx", portarg,
            (char *)"--delete", NULL};
        if (!run_cli(close_args, 0) || !run_cli(delete_args, 0) ||
            !run_cli(close_args, 1)) ok = 0;
    }
    return ok;
}

/**
 * Verify bridge CLI syntax and dispatch to verified HTTPS open.
 * @return Nonzero on success.
 */
static int cli_bridge_case(void) {
    char *pub_help[] = {(char *)cli(), (char *)"pub", (char *)"--help", NULL};
    char *con_help[] = {(char *)cli(), (char *)"con", (char *)"-h", NULL};
    const char *invalid[][6] = {
        {"pub", "id@http://localhost", "--tcp", "8080", NULL, NULL},
        {"pub", "--list", "--tcp", "8080", NULL, NULL},
        {"con", "localhost", "--tcp", "8080", NULL, NULL},
        {"pub", "id@localhost", "--close", "--tcp", "8080", NULL},
        {"con", "id@localhost", "--delete", "--list", NULL, NULL},
        {"con", "id@https://localhost", "--udp", "8080", NULL, NULL},
        {"pub", "@localhost", "--tcp", "8080", NULL, NULL},
        {"con", "id@localhost:0", "--udp", "8080", NULL, NULL},
        {"pub", "id@localhost", "--tcp", "0", NULL, NULL},
        {"con", "id@localhost", "--tcp", "65536", NULL, NULL},
        {"pub", "id@localhost", "--tcp", "8080", "--udp", "8080"},
        {"con", "id@localhost", NULL, NULL, NULL, NULL},
        {"pub", "id@localhost", "--tcp", "8080", "--stun", "localhost"},
        {"con", "id@localhost", "--udp", "8080", "--stun-user", "user"},
        {"con", "id@localhost", "--tcp", "8080", "--insecure", NULL},
        {"pub", "id@localhost", "--tcp", "8080", "--secret", ""},
        {"con", "id@localhost", "--udp", "8080", "--secret", NULL},
        {"pub", "id@localhost", "--tcp", "8080", "--pow-backend", "sha256"},
        {"pub", "id@localhost", "--tcp", "8080", "--ca", "ca.pem"},
        {"con", "id@localhost", "--tcp", "8080", "--ca", "ca.pem"},
        {"pub", "id@localhost", "--tcp", "8080", "--exit-on-eof", NULL},
        {"con", "id@localhost", "--tcp", "8080", "--exit-on-eof", NULL}
    };
    uint16_t port = 0;
    char address[64];
    if (!run_cli(pub_help, 0) || !run_cli(con_help, 0)) return 0;
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        char *args[8] = {(char *)cli()};
        for (size_t j = 0; j < 6; ++j)
            args[j + 1] = (char *)invalid[i][j];
        if (!run_cli(args, 2)) return 0;
    }
    if (!free_port(&port)) return 0;
    snprintf(address, sizeof(address), "%s:%u", "id@127.0.0.1",
        (unsigned)port);
    char *pub[] = {(char *)cli(), (char *)"pub", address,
        (char *)"--tcp", (char *)"8080", (char *)"--timeout",
        (char *)"1000", NULL};
    char *con[] = {(char *)cli(), (char *)"con", address,
        (char *)"--udp", (char *)"127.0.0.1:0", (char *)"--timeout",
        (char *)"1000", NULL};
    return run_cli(pub, 1) && run_cli(con, 1);
}

/**
 * Check bounded challenge issuance, malformed authenticated control records
 * and per-source connection rate limiting.
 * @return Nonzero on success.
 */
static int limits_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    endpoint ep = {0};
    participant pub = {.publication = "limit", .connection = ""};
    uint8_t op = REDP2P_OP_REGISTER;
    uint8_t wire[REDP2P_INTENT_MAX], uid[KC_PACT_UID_SIZE] = {0};
    redp2p_registration reg = {"", KC_REDP2P_TCP, 12345, 0, {{0}}, 0};
    redp2p_field args[2], control[4], punch[2];
    char connection[48];
    size_t length;
    exchange x;
    int rc, ok = 0;
    opt.tls = &identity;
    opt.pow_effort = 2;
    ep.tls_host = "localhost";
    strcpy(reg.id, "limit");
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &ep.port) ||
        redp2p_registration_encode(&reg, wire, sizeof(wire), &length) ||
        enroll(ep, &pub, "", 0) != KC_REDP2P_EAUTH ||
        enroll(ep, &pub, "", 1) || participant_activate(ep, &pub) ||
        command(ep, &pub, "", REDP2P_OP_HEARTBEAT, 1, NULL, 0, 0, &x))
        goto done;
    args[0] = bytes(1, &op, 1);
    args[1] = bytes(2, wire, length);
    for (unsigned i = 0; i < 8; ++i)
        if (request(ep, REDP2P_OP_CHALLENGE, 0, i + 1, args, 2, &x)) goto done;
    if (request(ep, REDP2P_OP_CHALLENGE, 0, 9, args, 2, &x) != KC_REDP2P_EFULL)
        goto done;
    control[0] = bytes(1, uid, sizeof(uid));
    control[1] = bytes(2, uid, sizeof(uid));
    control[2] = bytes(3, "", 0);
    control[3] = bytes(4, "junk", 4);
    if (request(ep, REDP2P_OP_HEARTBEAT, REDP2P_FLAG_CONTROL, 10, control, 4,
        &x) != KC_REDP2P_EAUTH) goto done;
    punch[0] = bytes(1, pub.publication, strlen(pub.publication));
    for (unsigned i = 0; i < 20; ++i) {
        snprintf(connection, sizeof(connection), "consumer%02u000000000000000000000000", i);
        punch[1] = bytes(2, connection, strlen(connection));
        rc = request(ep, REDP2P_OP_PUNCH_REQ, 0, 11 + i, punch, 2, &x);
        if (rc) goto done;
    }
    for (unsigned i = 0; i < 128; ++i) {
        rc = request(ep, REDP2P_OP_PUNCH_REQ, 0, 31 + i, punch, 2, &x);
        if (rc == KC_REDP2P_EBUSY) {
            ok = 1;
            break;
        }
        if (rc != KC_REDP2P_EEXIST) goto done;
    }
done:
    kc_redp2p_index_close(idx);
    leave(&pub);
    return ok;
}

/**
 * Check lease expiry, revocation and cleanup of live discovery state.
 * @return Nonzero on success.
 */
static int expiry_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    endpoint ep = {0};
    participant pub = {.publication = "expire", .connection = ""};
    redp2p_field id = bytes(1, "expire", 6);
    exchange x;
    int ok = 0;
    opt.tls = &identity;
    opt.lease_ms = 1000;
    ep.tls_host = "localhost";
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &ep.port) || enroll(ep, &pub, "", 0) ||
        participant_activate(ep, &pub) ||
        command(ep, &pub, "", REDP2P_OP_HEARTBEAT, 1, NULL, 0, 0, &x))
        goto done;
    pause_ms(1200);
    if (request(ep, REDP2P_OP_LOOKUP, 0, 2, &id, 1, &x) != KC_REDP2P_NOT_FOUND ||
        request(ep, REDP2P_OP_LIST, 0, 3, NULL, 0, &x) || x.length) goto done;
    redp2p_control stale = {pub.client_uid, pub.index_uid, pub.publication, "",
        4, 91, 4, REDP2P_OP_HEARTBEAT, 0};
    void *sealed = NULL;
    size_t length;
    if (redp2p_control_seal(pub.trust, &stale, NULL, 0, &sealed, &length))
        goto done;
    redp2p_field fields[] = {bytes(1, pub.client_uid, KC_PACT_UID_SIZE),
        bytes(2, pub.index_uid, KC_PACT_UID_SIZE), bytes(3, "", 0),
        bytes(4, sealed, length)};
    if (request(ep, REDP2P_OP_HEARTBEAT, REDP2P_FLAG_CONTROL, 4, fields, 4,
        &x) != KC_REDP2P_EAUTH) goto done;
    kc_pact_free(sealed);
    ok = 1;
done:
    kc_redp2p_index_close(idx);
    leave(&pub);
    return ok;
}

typedef struct {
    endpoint ep;
    participant *person;
    int result;
} enrollment_job;

/**
 * Run one independent registration attempt on its own thread.
 * @return Thread result.
 */
static THREAD_RESULT enroll_thread(void *context) {
    enrollment_job *job = context;
    job->result = enroll(job->ep, job->person, "", 0);
    return 0;
}

/**
 * Check atomic capacity enforcement under concurrent registrations.
 * @return Nonzero on success.
 */
static int concurrent_case(void) {
    enum { ATTEMPTS = 8, SEATS = 3 };
    kc_redp2p_index_options_t opt = {0}, proxy = {0};
    kc_redp2p_index_t *idx = NULL;
    redp2p_listener *terminator = NULL;
    endpoint ep = {0}, backend = {0}, registration = {0};
    const char *proxies[] = {"127.0.0.1"};
    participant people[ATTEMPTS];
    enrollment_job jobs[ATTEMPTS];
    test_thread threads[ATTEMPTS];
    kc_redp2p_index_entry_t *ids = NULL;
    char names[ATTEMPTS][8];
    exchange x;
    size_t started = 0, live = 0, count = 0;
    int ok = 0;
    opt.public_url = "https://localhost";
    opt.trusted_proxies = proxies;
    opt.trusted_proxy_count = 1;
    opt.max_publications = SEATS;
    proxy.tls = &identity;
    ep.tls_host = "localhost";
    memset(people, 0, sizeof(people));
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &backend.port) ||
        redp2p_listener_open(&terminator, &ep.port, &proxy,
            forward_request, &backend)) goto done;
    registration.port = backend.port;
    registration.forwarded = "127.0.0.1";
    for (size_t i = 0; i < ATTEMPTS; ++i) {
        snprintf(names[i], sizeof(names[i]), "r%u", (unsigned)i);
        people[i].publication = names[i];
        people[i].connection = "";
        jobs[i].ep = registration;
        jobs[i].person = &people[i];
        jobs[i].result = -100;
        if (!start_thread(&threads[i], enroll_thread, &jobs[i])) goto done;
        ++started;
    }
    for (size_t i = 0; i < started; ++i) join_thread(&threads[i]);
    started = 0;
    if (kc_redp2p_index_list(idx, &ids, &count) || count || ids) goto done;
    for (size_t i = 0; i < ATTEMPTS; ++i) {
        if (jobs[i].result == KC_REDP2P_OK) {
            ++live;
            if (participant_activate(ep, &people[i]) ||
                command(ep, &people[i], "", REDP2P_OP_HEARTBEAT, 1, NULL, 0,
                    0, &x)) goto done;
        } else if (jobs[i].result != KC_REDP2P_EFULL) goto done;
    }
    if (live != SEATS || kc_redp2p_index_list(idx, &ids, &count) ||
        count != SEATS) goto done;
    ok = 1;
done:
    for (size_t i = 0; i < started; ++i) join_thread(&threads[i]);
    kc_redp2p_free(ids);
    redp2p_listener_close(terminator);
    kc_redp2p_index_close(idx);
    for (size_t i = 0; i < ATTEMPTS; ++i) leave(&people[i]);
    return ok;
}

/**
 * Check publication lookup and its current registered transport port.
 * @return Nonzero on success.
 */
static int publication_visible(const redp2p_index_target *target,
    const redp2p_registration *registration) {
    redp2p_index_reply *reply = malloc(sizeof(*reply));
    if (!reply) return 0;
    redp2p_field id = bytes(1, registration->id, strlen(registration->id));
    redp2p_field field;
    redp2p_registration found;
    size_t count;
    int ok = !redp2p_index_request(target, REDP2P_OP_LOOKUP, 0, 1, &id, 1,
        reply) && reply->status == REDP2P_WIRE_OK &&
        !redp2p_payload_decode(&field, 1, reply->body, reply->size, &count) &&
        count == 1 && field.id == 1 &&
        !redp2p_registration_decode(&found, field.value, field.size) &&
        !strcmp(found.id, registration->id) &&
        found.mode == registration->mode && found.port == registration->port;
    free(reply);
    return ok;
}

/**
 * Keep one publisher live while receiving independent pending requests.
 * @return Nonzero on success.
 */
static int publication_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_publication pub = {0}, duplicate = {0};
    redp2p_index_grant a = {0}, b = {0};
    redp2p_direct *da = NULL, *db = NULL;
    redp2p_registration reg = {"lifecycle", KC_REDP2P_TCP, 12345, 1,
        {{REDP2P_HOST, 4, 12345, {10, 1, 2, 3}}}, 0};
    const char *first = "0123456789abcdef0123456789abcdef";
    const char *second = "1123456789abcdef0123456789abcdef";
    redp2p_pending_batch batch;
    uint16_t port;
    char address[64];
    int ok = 0;
    opt.tls = &identity;
    opt.lease_ms = 4000;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000) ||
        !use_store("client") || kc_pact_init(&trust) ||
        fixture_publication_open(&pub, &target, trust, &reg, NULL) ||
        !publication_visible(&target, &reg) ||
        fixture_publication_open(&duplicate, &target, trust, &reg, NULL)
            != KC_REDP2P_EEXIST) goto done;
    for (unsigned i = 0; i < 12; ++i) {
        pause_ms(400);
        if (redp2p_publication_service(&pub, &batch) || batch.count) goto done;
    }
    if (!publication_visible(&target, &reg)) goto done;
    redp2p_registration invalid = reg;
    ++invalid.port;
    if (redp2p_publication_update(&pub, &invalid) != KC_REDP2P_EINVAL ||
        redp2p_publication_update(&pub, &reg) ||
        redp2p_publication_service(&pub, &batch) ||
        !publication_visible(&target, &reg) ||
        redp2p_index_enroll(&target, trust, &reg, first, NULL, &a) ||
        fixture_map(&target, &a, &da, &reg)) goto done;
    if (redp2p_index_enroll(&target, trust, &reg, second, NULL, &b) ||
        fixture_map(&target, &b, &db, &reg)) goto done;
    pub.poll_at = 0;
    if (redp2p_publication_service(&pub, &batch) || batch.count != 2 ||
        !((!strcmp(batch.ids[0], first) && !strcmp(batch.ids[1], second)) ||
        (!strcmp(batch.ids[0], second) && !strcmp(batch.ids[1], first))))
        goto done;
    pub.poll_at = 0;
    if (redp2p_publication_service(&pub, &batch) || batch.count ||
        !publication_visible(&target, &reg) ||
        fixture_publication_close(&pub)) goto done;
    kc_redp2p_index_entry_t *entries = NULL;
    size_t count;
    if (kc_redp2p_index_list(idx, &entries, &count) || count) {
        kc_redp2p_free(entries);
        goto done;
    }
    kc_redp2p_free(entries);
    ok = 1;
done:
    redp2p_direct_close(da);
    redp2p_direct_close(db);
    if (fixture_publication_close(&pub)) ok = 0;
    if (fixture_publication_close(&duplicate)) ok = 0;
    if (redp2p_index_grant_close(&a)) ok = 0;
    if (redp2p_index_grant_close(&b)) ok = 0;
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Verify recovery never replaces a missing local VIP contract.
 * @return Nonzero on success.
 */
static int publication_stale_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_publication pub = {0};
    redp2p_registration reg = {"recovery", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_pending_batch batch;
    uint16_t port;
    char address[64], uid[KC_PACT_UID_SIZE + 1];
    int ok = 0;
    opt.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "localhost:%u", (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000) ||
        !use_store("client") || kc_pact_init(&trust) ||
        fixture_publication_open(&pub, &target, trust, &reg, NULL))
        goto done;
    strcpy(uid, pub.grant.remote);
    kc_redp2p_index_close(idx);
    idx = NULL;
    if (redp2p_store_revoke(trust, REDP2P_STORE_PUBLISHER, uid))
        goto done;
    opt.listen_port = port;
    if (!use_store("index") || fixture_index_open(&idx, &opt)) goto done;
    pub.renew_at = 0;
    int rc = redp2p_publication_service(&pub, &batch);
    ok = rc == KC_REDP2P_NOT_FOUND &&
        pub.terminal == KC_REDP2P_NOT_FOUND && !pub.grant.remote &&
        redp2p_publication_service(&pub, &batch) == KC_REDP2P_NOT_FOUND &&
        !publication_visible(&target, &reg);
done:
    fixture_publication_close(&pub);
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Recover a committed but lost rotation without rebinding the publisher.
 * @return Nonzero on success.
 */
static int publication_rotation_case(void) {
    const char *trusted[] = {"127.0.0.1"};
    kc_redp2p_index_options_t opt = {0}, proxy = {0};
    kc_redp2p_index_t *idx = NULL;
    redp2p_listener *terminator = NULL;
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_publication pub = {0};
    redp2p_registration reg = {"pubrotation", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_registration found;
    redp2p_udp_endpoint local, after;
    redp2p_pending_batch batch;
    loss_fixture fixture = {0};
    char address[64], original[KC_PACT_UID_SIZE + 1];
    uint16_t port;
    int ok = 0;
    atomic_init(&fixture.armed, 0);
    atomic_init(&fixture.attempts, 0);
    atomic_init(&fixture.finished, 0);
    atomic_init(&fixture.failure, 0);
    opt.public_url = "https://localhost";
    opt.trusted_proxies = trusted;
    opt.trusted_proxy_count = 1;
    proxy.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &fixture.backend.port) ||
        redp2p_listener_open(&terminator, &port, &proxy, loss_forward,
            &fixture) || !use_store("client") || kc_pact_init(&trust))
        goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost",
        (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000) ||
        fixture_publication_open(&pub, &target, trust, &reg, NULL) ||
        redp2p_direct_local(pub.direct, &local) ||
        !publication_visible(&target, &reg)) goto done;
    strcpy(original, pub.grant.remote);
    pub.grant.stun_renew_at = 0;
    if (redp2p_publication_service(&pub, &batch) || batch.count ||
        pub.grant.stun_generation != 2 || pub.suspended ||
        strcmp(pub.grant.remote, original) ||
        redp2p_direct_local(pub.direct, &after) || local.port != after.port ||
        !publication_visible(&target, &reg)) goto done;
    redp2p_direct_revoke(pub.direct);
    pub.stun_retry_at = 0;
    if (redp2p_publication_service(&pub, &batch) || batch.count ||
        pub.grant.stun_generation != 3 || pub.suspended ||
        strcmp(pub.grant.remote, original) ||
        !publication_visible(&target, &reg)) goto done;
    target.timeout = LOSS_TIMEOUT_MS;
    pub.grant.stun_renew_at = 0;
    pub.stun_retry_at = 0;
    loss_arm(&fixture, REDP2P_OP_STUN_AUTHORIZE, REDP2P_FLAG_CONTROL, 2, 0);
    int status = redp2p_publication_service(&pub, &batch);
    if (!transport_failed(status) || !loss_check(&fixture, 2) ||
        batch.count || !pub.suspended || pub.grant.stun_generation != 3 ||
        redp2p_discover(&target, reg.id, 0, &found) != KC_REDP2P_NOT_FOUND)
        goto done;
    target.timeout = 5000;
    pub.stun_retry_at = 0;
    if (redp2p_publication_service(&pub, &batch) || batch.count ||
        pub.suspended || pub.grant.stun_generation != 1 ||
        strcmp(pub.grant.remote, original) || !pub.grant.resumed ||
        redp2p_direct_local(pub.direct, &after) || local.port != after.port ||
        redp2p_discover(&target, reg.id, 0, &found) ||
        !redp2p_candidates_equal(&pub.registration, &found) ||
        fixture_publication_close(&pub)) goto done;
    ok = 1;
done:
    fixture_publication_close(&pub);
    kc_pact_close(trust);
    redp2p_listener_close(terminator);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Recover a lost registration without replacing another publisher.
 * @return Nonzero on success.
 */
static int publication_recovery_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_publication pub = {0}, other = {0};
    redp2p_registration reg = {"recovery", KC_REDP2P_TCP, 12345, 1,
        {{REDP2P_HOST, 4, 12345, {10, 1, 2, 3}}}, 0};
    redp2p_pending_batch batch;
    uint16_t port;
    char address[64], original[KC_PACT_UID_SIZE + 1];
    int ok = 0;
    opt.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000) ||
        !use_store("client") || kc_pact_init(&trust) ||
        fixture_publication_open(&pub, &target, trust, &reg, NULL)) goto done;
    strcpy(original, pub.grant.remote);
    kc_redp2p_index_close(idx);
    idx = NULL;
    opt.listen_port = port;
    if (!use_store("index") || fixture_index_open(&idx, &opt)) goto done;
    pub.renew_at = 0;
    if (redp2p_publication_service(&pub, &batch) ||
        !pub.grant.remote || strcmp(pub.grant.remote, original) ||
        !pub.grant.resumed ||
        !publication_visible(&target, &reg)) goto done;
    kc_redp2p_index_close(idx);
    idx = NULL;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        fixture_publication_open(&other, &target, trust, &reg, NULL)) goto done;
    pub.renew_at = 0;
    if (redp2p_publication_service(&pub, &batch) != KC_REDP2P_EEXIST ||
        redp2p_publication_service(&pub, &batch) != KC_REDP2P_EEXIST ||
        fixture_publication_close(&pub) != KC_REDP2P_EAUTH ||
        !publication_visible(&target, &reg) ||
        fixture_publication_close(&other)) goto done;
    ok = 1;
done:
    fixture_publication_close(&pub);
    fixture_publication_close(&other);
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Verify independent consumer enrollment and bidirectional signaling.
 * @return Nonzero on success.
 */
static int consumer_rendezvous_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_publication pub = {0};
    redp2p_rendezvous a = {0}, b = {0}, invalid = {0};
    redp2p_registration reg = {"rendezvous", KC_REDP2P_UDP, 12345, 1,
        {{REDP2P_HOST, 4, 12345, {10, 1, 2, 3}}}, 0};
    redp2p_registration found;
    redp2p_pending_batch batch;
    uint16_t port;
    char address[64];
    const uint8_t first[] = {17, 0, 19};
    const uint8_t second[] = {23, 24};
    void *body = NULL;
    size_t length = 0;
    int ok = 0;
    opt.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)port);
    if (redp2p_index_target_init(&target, address, 15000) ||
        !use_store("client") || kc_pact_init(&trust) ||
        redp2p_discover(&target, reg.id, 0, &found) != KC_REDP2P_NOT_FOUND ||
        fixture_publication_open(&pub, &target, trust, &reg, NULL) ||
        fixture_rendezvous_open(&invalid, &target, trust, reg.id,
            KC_REDP2P_TCP) != KC_REDP2P_EINVAL ||
        fixture_rendezvous_open(&a, &target, trust, reg.id, 0) ||
        fixture_rendezvous_open(&b, &target, trust, reg.id, KC_REDP2P_UDP) ||
        a.publisher.mode != KC_REDP2P_UDP ||
        b.publisher.mode != KC_REDP2P_UDP ||
        a.publisher.port != reg.port || b.publisher.port != reg.port ||
        strlen(a.connection) != 32 || strlen(b.connection) != 32 ||
        !strcmp(a.connection, b.connection) ||
        !strcmp(a.grant.remote, b.grant.remote)) goto done;
    pub.poll_at = 0;
    if (redp2p_publication_service(&pub, &batch) || batch.count != 2 ||
        !((!strcmp(batch.ids[0], a.connection) &&
            !strcmp(batch.ids[1], b.connection)) ||
            (!strcmp(batch.ids[0], b.connection) &&
            !strcmp(batch.ids[1], a.connection)))) goto done;
    redp2p_registration local_a = a.local, local_b = b.local, wrong = reg;
    redp2p_registration remote_a = {0}, remote_b = {0};
    redp2p_registration forged = local_a;
    for (size_t i = 0; i < forged.count; ++i) {
        if (forged.candidates[i].type == REDP2P_REFLEXIVE)
            forged.candidates[i].port = forged.candidates[i].port == 65535 ?
                65534 : forged.candidates[i].port + 1;
    }
    redp2p_registration arbitrary = local_a;
    if (arbitrary.count == REDP2P_CANDIDATES) {
        for (size_t i = 0; i < arbitrary.count; ++i) {
            if (arbitrary.candidates[i].type != REDP2P_HOST) continue;
            arbitrary.candidates[i] = arbitrary.candidates[--arbitrary.count];
            break;
        }
    }
    redp2p_udp_endpoint third_party = {"198.51.100.99", local_a.port};
    if (redp2p_candidate_add(&arbitrary, &third_party, REDP2P_HOST) ||
        redp2p_candidates_consumer_post(&a, &arbitrary) != KC_REDP2P_EAUTH)
        goto done;
    wrong.mode = KC_REDP2P_TCP;
    if (redp2p_candidates_consumer_post(&a, &wrong)
            != KC_REDP2P_EINVAL ||
        redp2p_candidates_consumer_post(&a, &forged)
            != KC_REDP2P_EAUTH ||
        redp2p_candidates_consumer_post(&a, &local_a) ||
        redp2p_candidates_consumer_post(&a, &local_a)
            != KC_REDP2P_EBUSY ||
        redp2p_candidates_consumer_post(&b, &local_b) ||
        redp2p_candidates_take(&target, &pub.grant, a.connection,
            reg.mode, &remote_a) ||
        redp2p_candidates_take(&target, &pub.grant, b.connection,
            reg.mode, &remote_b) ||
        !redp2p_candidates_equal(&remote_a, &local_a) ||
        !redp2p_candidates_equal(&remote_b, &local_b) ||
        local_a.port == local_b.port ||
        redp2p_candidates_post(&target, &pub.grant, b.connection, &reg) ||
        redp2p_candidates_consumer_take(&a, &remote_a)
            != KC_REDP2P_NOT_FOUND || remote_a.port != local_a.port ||
        redp2p_candidates_consumer_take(&b, &remote_b) ||
        remote_b.port != reg.port ||
        redp2p_candidates_post(&target, &pub.grant, a.connection, &wrong)
            != KC_REDP2P_EAUTH ||
        redp2p_candidates_consumer_take(&a, &remote_a)
            != KC_REDP2P_NOT_FOUND || remote_a.port != local_a.port ||
        redp2p_candidates_post(&target, &pub.grant, a.connection, &reg) ||
        redp2p_candidates_consumer_take(&a, &remote_a) ||
        remote_a.port != reg.port) goto done;
    if (redp2p_rendezvous_post(&a, first, sizeof(first)) ||
        redp2p_rendezvous_post(&a, second, sizeof(second)) != KC_REDP2P_EBUSY ||
        redp2p_rendezvous_post(&b, second, sizeof(second)) ||
        redp2p_signal_post(&target, &a.grant, b.connection,
            first, sizeof(first)) != KC_REDP2P_EAUTH ||
        redp2p_signal_take(&target, &a.grant, b.connection,
            &body, &length) != KC_REDP2P_EAUTH || body || length ||
        redp2p_signal_cancel(&target, &a.grant, b.connection)
            != KC_REDP2P_EAUTH ||
        redp2p_signal_take(&target, &pub.grant, a.connection,
            &body, &length) || length != sizeof(first) ||
        memcmp(body, first, length)) goto done;
    kc_pact_free(body);
    body = NULL;
    if (redp2p_signal_take(&target, &pub.grant, b.connection,
        &body, &length) || length != sizeof(second) ||
        memcmp(body, second, length)) goto done;
    kc_pact_free(body);
    body = NULL;
    if (redp2p_signal_post(&target, &pub.grant, b.connection,
        first, sizeof(first)) ||
        redp2p_rendezvous_take(&a, &body, &length)
            != KC_REDP2P_NOT_FOUND || body || length ||
        redp2p_rendezvous_take(&b, &body, &length) ||
        length != sizeof(first) || memcmp(body, first, length)) goto done;
    kc_pact_free(body);
    body = NULL;
    if (redp2p_rendezvous_post(&a, first, REDP2P_SIGNAL_MAX + 1)
            != KC_REDP2P_ETOOBIG ||
        fixture_rendezvous_close(&a) ||
        redp2p_rendezvous_take(&a, &body, &length) != KC_REDP2P_ECLOSED ||
        redp2p_signal_post(&target, &pub.grant, b.connection,
            second, sizeof(second)) ||
        redp2p_rendezvous_take(&b, &body, &length) ||
        length != sizeof(second) || memcmp(body, second, length)) goto done;
    kc_pact_free(body);
    body = NULL;
    if (fixture_rendezvous_close(&b) ||
        !publication_visible(&target, &reg) ||
        fixture_publication_close(&pub)) goto done;
    ok = 1;
done:
    kc_pact_free(body);
    if (fixture_rendezvous_close(&a)) ok = 0;
    if (fixture_rendezvous_close(&b)) ok = 0;
    if (fixture_rendezvous_close(&invalid)) ok = 0;
    if (fixture_publication_close(&pub)) ok = 0;
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Reject expired pending operations before attempting network access.
 * @return Nonzero on success.
 */
static int consumer_deadline_case(void) {
    redp2p_rendezvous pending = {0};
    uint8_t value = 1;
    void *body = NULL;
    size_t length = 0;
    pending.active = 1;
    if (redp2p_rendezvous_post(&pending, &value, 1) != KC_REDP2P_ETIMEOUT ||
        redp2p_rendezvous_take(&pending, &body, &length)
            != KC_REDP2P_ETIMEOUT || body || length ||
        redp2p_rendezvous_close(&pending)) return 0;
    return redp2p_rendezvous_take(&pending, &body, &length)
        == KC_REDP2P_ECLOSED && !body && !length;
}

/**
 * Check that two enrolled credentials encrypt and decrypt in both directions.
 * @return Nonzero on success.
 */
static int peer_message(redp2p_enrollment *from, redp2p_enrollment *to) {
    const uint8_t payload[] = {5, 0, 7};
    void *sealed = NULL, *plain = NULL;
    size_t size = 0, length = 0;
    int ok = from->remote && to->remote &&
        !strcmp(from->remote, to->local) &&
        !strcmp(from->local, to->remote) &&
        !kc_pact_seal(from->trust, from->remote,
            payload, sizeof(payload), &sealed, &size) &&
        !kc_pact_unseal(to->trust, to->local, sealed, size,
            &plain, &length) && length == sizeof(payload) &&
        !memcmp(plain, payload, length);
    kc_pact_free(sealed);
    kc_pact_free(plain);
    return ok;
}

/**
 * Verify a protected record yields exactly its authenticated body.
 * @return Nonzero on success.
 */
static int record_body(redp2p_enrollment *to, const void *wire, size_t size,
    uint8_t kind, const void *data, size_t length) {
    void *body = NULL;
    size_t n = 0;
    uint8_t type = 0;
    int ok = !redp2p_record_read(to, wire, size, &type, &body, &n) &&
        type == kind && n == length && (!n || !memcmp(body, data, n));
    free(body);
    return ok;
}

/**
 * Reject unauthenticated or repeated input without exposing its payload.
 * @return Nonzero on success.
 */
static int record_reject(redp2p_enrollment *to, const void *wire,
    size_t size) {
    void *body = NULL;
    size_t length = 0;
    uint8_t kind = 0;
    int rc = redp2p_record_read(to, wire, size, &kind, &body, &length);
    int ok = rc && !body && !length && !kind;
    free(body);
    return ok;
}

/**
 * Check the complete encrypted stream datagram in both directions.
 * @return Nonzero on success.
 */
static int stream_record_budget(redp2p_enrollment *a, redp2p_enrollment *b) {
    uint8_t payload[REDP2P_RECORD_SAFE_UDP] = {0};
    size_t mtu = redp2p_record_stream_mtu(a);
    size_t size = 0;
    void *wire = NULL;
    int ok = mtu >= 512u && mtu <= sizeof(payload) &&
        mtu == redp2p_record_stream_mtu(b) &&
        !redp2p_record_seal(a, REDP2P_RECORD_PAYLOAD, payload, mtu,
            &wire, &size) && size == REDP2P_RECORD_SAFE_UDP &&
        record_body(b, wire, size, REDP2P_RECORD_PAYLOAD, payload, mtu);
    free(wire);
    return ok;
}

/**
 * Exercise protected control, out-of-order input and replay isolation.
 * @return Nonzero on success.
 */
static int records_check(redp2p_enrollment *a, redp2p_enrollment *b,
    redp2p_enrollment *other) {
    void *w[4] = {0};
    size_t sizes[4] = {0};
    uint8_t token[REDP2P_RECORD_TOKEN] = {1, 2, 3};
    const uint8_t payload[] = {5, 0, 7};
    char connection[33];
    void *wire = NULL;
    size_t size = 0;
    int ok = 0;
    if (a->grant || b->grant || other->grant ||
        !stream_record_budget(a, b) || !stream_record_budget(b, a) ||
        redp2p_record_seal(a, REDP2P_RECORD_PAYLOAD, payload,
            sizeof(payload), &w[0], &sizes[0]) ||
        redp2p_record_seal(a, REDP2P_RECORD_CHALLENGE, token,
            sizeof(token), &w[1], &sizes[1]) ||
        redp2p_record_seal(a, REDP2P_RECORD_CLOSE, NULL, 0,
            &w[2], &sizes[2]) ||
        redp2p_record_connection(w[0], sizes[0], connection) ||
        strcmp(connection, a->connection) ||
        !record_reject(b, w[0], sizes[0] - 1) ||
        !record_reject(a, w[0], sizes[0]) ||
        !record_reject(other, w[0], sizes[0])) goto done;
    wire = malloc(sizes[0] + 1);
    if (!wire) goto done;
    memcpy(wire, w[0], sizes[0]);
    ((uint8_t *)wire)[sizes[0]] = 0;
    if (!record_reject(b, wire, sizes[0] + 1)) goto done;
    free(wire);
    wire = NULL;
    ((uint8_t *)w[0])[REDP2P_RECORD_HEADER - 1] ^= 1;
    if (!record_reject(b, w[0], sizes[0])) goto done;
    ((uint8_t *)w[0])[REDP2P_RECORD_HEADER - 1] ^= 1;
    ((uint8_t *)w[0])[sizes[0] - 1] ^= 1;
    if (!record_reject(b, w[0], sizes[0])) goto done;
    ((uint8_t *)w[0])[sizes[0] - 1] ^= 1;
    if (!record_body(b, w[2], sizes[2], REDP2P_RECORD_CLOSE, NULL, 0) ||
        !record_body(b, w[0], sizes[0], REDP2P_RECORD_PAYLOAD,
            payload, sizeof(payload)) ||
        !record_body(b, w[1], sizes[1], REDP2P_RECORD_CHALLENGE,
            token, sizeof(token)) ||
        !record_reject(b, w[0], sizes[0]) ||
        redp2p_record_seal(b, REDP2P_RECORD_RESPONSE, token,
            sizeof(token), &wire, &size) ||
        !record_body(a, wire, size, REDP2P_RECORD_RESPONSE,
            token, sizeof(token))) goto done;
    free(wire);
    wire = NULL;
    if (redp2p_record_seal(a, REDP2P_RECORD_PAYLOAD, NULL, 0,
        &w[3], &sizes[3])) goto done;
    if (redp2p_record_seal(a, REDP2P_RECORD_PAYLOAD, NULL, 0,
        &wire, &size) ||
        !record_body(b, wire, size, REDP2P_RECORD_PAYLOAD, NULL, 0) ||
        !record_body(b, w[3], sizes[3], REDP2P_RECORD_PAYLOAD, NULL, 0) ||
        !record_reject(b, w[3], sizes[3])) goto done;
    free(wire);
    wire = NULL;
    if (redp2p_record_seal(a, REDP2P_RECORD_CHALLENGE, token, 1,
            &wire, &size) != KC_REDP2P_EPROTO || wire || size ||
        redp2p_record_seal(a, REDP2P_RECORD_PAYLOAD, payload,
            REDP2P_RECORD_MAX + 1, &wire, &size) != KC_REDP2P_ETOOBIG ||
        wire || size) goto done;
    ok = 1;
done:
    for (size_t i = 0; i < 4; ++i) free(w[i]);
    free(wire);
    return ok;
}

typedef struct {
    redp2p_udp_endpoint source;
    size_t size;
    uint8_t wire[2048];
} route_packet;

/**
 * Capture a complete protected datagram on the test's owning runtime.
 * @return void.
 */
static void capture_route(const redp2p_udp_endpoint *source,
    const void *wire, size_t size, void *context) {
    route_packet *packet = context;
    if (size <= sizeof(packet->wire) && !packet->size) {
        packet->source = *source;
        packet->size = size;
        memcpy(packet->wire, wire, size);
    }
}

/**
 * Wait for one actual local UDP datagram with a bounded poll.
 * @return Nonzero on success.
 */
static int route_receive(redp2p_direct *direct, route_packet *packet) {
    memset(packet, 0, sizeof(*packet));
    for (unsigned i = 0; i < 200; ++i) {
        if (redp2p_direct_service(direct, capture_route, packet)) return 0;
        if (packet->size) return 1;
        pause_ms(10);
    }
    return 0;
}

typedef struct {
    redp2p_enrollment *peer;
    size_t packets;
    size_t bytes;
    int invalid;
} response_counter;

/**
 * Measure actual protected response datagrams and their charged sizes.
 * @return void.
 */
static void count_response(const redp2p_udp_endpoint *source,
    const void *wire, size_t size, void *context) {
    response_counter *result = context;
    uint8_t kind = 0;
    void *body = NULL;
    size_t length = 0;
    (void)source;
    ++result->packets;
    result->bytes += size + REDP2P_PROBE_IP_OVERHEAD;
    if (redp2p_record_read(result->peer, wire, size, &kind, &body, &length) ||
        kind != REDP2P_RECORD_RESPONSE || length != REDP2P_RECORD_TOKEN)
        result->invalid = 1;
    free(body);
}

/**
 * Flood an enrolled pending route from fixture-owned rotating UDP ports.
 * Seed the lifetime ceiling near exhaustion, then measure all actual
 * replies and ensure fresh or repeated records cannot bypass that ceiling.
 * @return Nonzero on success.
 */
static int pending_abuse_check(redp2p_enrollment *sender,
    redp2p_enrollment *receiver) {
    redp2p_direct *direct = NULL, *first = NULL, *second = NULL;
    redp2p_route route = {0};
    redp2p_registration local = {"budget", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_udp_endpoint host, sources[2], selected;
    response_counter result = {sender, 0, 0, 0};
    uint8_t token[REDP2P_RECORD_TOKEN] = {0};
    void *wire = NULL, *body = NULL;
    size_t size = 0, length = 0;
    uint8_t kind = 0;
    uint64_t now = receiver->expires_at - 5000;
    int ok = 0;
    if (redp2p_direct_open(&direct, NULL, 0, NULL, 0) ||
        redp2p_candidates_collect(direct, &local) || !local.count ||
        redp2p_candidate_endpoint(&local.candidates[0], &host) ||
        redp2p_direct_open(&first, host.host, 0, NULL, 0) ||
        redp2p_direct_open(&second, host.host, 0, NULL, 0) ||
        redp2p_direct_local(first, &sources[0]) ||
        redp2p_direct_local(second, &sources[1]) ||
        redp2p_route_open(&route, direct, receiver, now)) goto done;
    route.budget.packets = REDP2P_PROBE_ATTEMPT_PACKETS - 2u;
    for (unsigned i = 0; i < 12; ++i) {
        token[0] = (uint8_t)i;
        if (redp2p_record_seal(sender, REDP2P_RECORD_CHALLENGE, token,
            sizeof(token), &wire, &size)) goto done;
        int rc = redp2p_route_input(&route, &sources[i % 2], wire, size,
            now, &kind, &body, &length);
        if (rc != (i < 2 ? KC_REDP2P_NOT_FOUND : KC_REDP2P_EBUSY) ||
            kind || body || length) goto done;
        rc = redp2p_route_input(&route, &sources[(i + 1) % 2], wire,
            size, now, &kind, &body, &length);
        if (rc != (!i ? KC_REDP2P_EAUTH : KC_REDP2P_EBUSY) ||
            kind || body || length) goto done;
        free(wire);
        wire = NULL;
    }
    if (redp2p_route_endpoint(&route, &selected) != KC_REDP2P_NOT_FOUND ||
        route.budget.packets != REDP2P_PROBE_ATTEMPT_PACKETS ||
        redp2p_record_seal(sender, REDP2P_RECORD_PAYLOAD, "denied", 6,
            &wire, &size) ||
        redp2p_route_input(&route, &sources[0], wire, size, now,
            &kind, &body, &length) != KC_REDP2P_EAUTH ||
        kind || body || length) goto done;
    for (unsigned i = 0; i < 200 && result.packets < 2; ++i) {
        if (redp2p_direct_service(first, count_response, &result) ||
            redp2p_direct_service(second, count_response, &result)) goto done;
        pause_ms(5);
    }
    for (unsigned i = 0; i < 20; ++i) {
        if (redp2p_direct_service(first, count_response, &result) ||
            redp2p_direct_service(second, count_response, &result)) goto done;
        pause_ms(5);
    }
    ok = !result.invalid && result.packets == 2 &&
        result.bytes == route.budget.bytes &&
        result.bytes <= REDP2P_PROBE_ATTEMPT_BYTES;
done:
    free(body);
    free(wire);
    redp2p_route_close(&route);
    redp2p_direct_close(second);
    redp2p_direct_close(first);
    redp2p_direct_close(direct);
    return ok;
}

/**
 * Exercise protected challenge traffic and exact-source payload admission.
 * @return Nonzero on success.
 */
static int routes_check(redp2p_enrollment *a, redp2p_enrollment *b) {
    redp2p_direct *da = NULL, *db = NULL;
    redp2p_route ra = {0}, rb = {0};
    redp2p_registration reg = {"route", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_udp_endpoint host, ea, eb, wrong, selected;
    route_packet packet;
    uint64_t now = a->expires_at - 5000;
    uint8_t kind = 0;
    void *body = NULL, *wire = NULL;
    size_t length = 0, size = 0;
    const uint8_t payload[] = {3, 0, 4};
    int ok = 0;
    if (redp2p_direct_open(&da, NULL, 0, NULL, 0) ||
        redp2p_candidates_collect(da, &reg) || !reg.count ||
        redp2p_candidate_endpoint(&reg.candidates[0], &ea) ||
        redp2p_direct_open(&db, ea.host, 0, NULL, 0) ||
        redp2p_direct_local(db, &eb) ||
        redp2p_route_open(&ra, da, a, now) ||
        redp2p_route_open(&rb, db, b, now) ||
        redp2p_route_endpoint(&ra, &selected) != KC_REDP2P_NOT_FOUND ||
        redp2p_route_send(&ra, REDP2P_RECORD_PAYLOAD, payload,
            sizeof(payload), now) != KC_REDP2P_EAUTH ||
        redp2p_record_seal(b, REDP2P_RECORD_PAYLOAD, payload,
            sizeof(payload), &wire, &size) ||
        redp2p_route_input(&ra, &eb, wire, size, now,
            &kind, &body, &length) != KC_REDP2P_EAUTH ||
        body || kind || length) goto done;
    free(wire);
    wire = NULL;
    ra.budget.packets = REDP2P_PROBE_ATTEMPT_PACKETS;
    if (redp2p_route_probe(&ra, &eb, now) != KC_REDP2P_EBUSY ||
        ra.checks[0].expires) goto done;
    ra.budget = (redp2p_probe_attempt){0};
    if (redp2p_route_probe(&ra, &eb, now) ||
        redp2p_route_probe(&ra, &eb, now) != KC_REDP2P_EBUSY ||
        !route_receive(db, &packet) || packet.source.port != ea.port ||
        ra.budget.packets != 1 ||
        ra.budget.bytes != packet.size + REDP2P_PROBE_IP_OVERHEAD)
        goto done;
    rb.budget.packets = REDP2P_PROBE_ATTEMPT_PACKETS;
    if (redp2p_route_input(&rb, &packet.source, packet.wire,
        packet.size, now, &kind, &body, &length) != KC_REDP2P_EBUSY ||
        body || kind || length) goto done;
    rb.budget = (redp2p_probe_attempt){0};
    if (redp2p_route_input(&rb, &packet.source, packet.wire,
            packet.size, now, &kind, &body, &length)
            != KC_REDP2P_NOT_FOUND || body || kind || length ||
        redp2p_route_endpoint(&rb, &selected) != KC_REDP2P_NOT_FOUND ||
        !route_receive(da, &packet) || rb.budget.packets != 1 ||
        rb.budget.bytes != packet.size + REDP2P_PROBE_IP_OVERHEAD)
        goto done;
    wrong = packet.source;
    wrong.port = wrong.port == 65535 ? 65534 : wrong.port + 1;
    if (redp2p_route_input(&ra, &wrong, packet.wire, packet.size, now,
            &kind, &body, &length) != KC_REDP2P_EAUTH ||
        redp2p_route_endpoint(&ra, &selected) != KC_REDP2P_NOT_FOUND ||
        redp2p_route_input(&ra, &packet.source, packet.wire, packet.size,
            now + REDP2P_ROUTE_CHALLENGE_MS, &kind, &body, &length)
            != KC_REDP2P_EAUTH ||
        redp2p_route_endpoint(&ra, &selected) != KC_REDP2P_NOT_FOUND)
        goto done;
    now += REDP2P_ROUTE_CHALLENGE_MS;
    if (redp2p_route_probe(&ra, &eb, now) ||
        !route_receive(db, &packet) ||
        redp2p_route_input(&rb, &packet.source, packet.wire, packet.size,
            now, &kind, &body, &length) != KC_REDP2P_NOT_FOUND ||
        !route_receive(da, &packet) ||
        redp2p_route_input(&ra, &packet.source, packet.wire, packet.size,
            now, &kind, &body, &length) != KC_REDP2P_NOT_FOUND ||
        redp2p_route_endpoint(&ra, &selected) || selected.port != eb.port ||
        strcmp(selected.host, eb.host) ||
        redp2p_route_input(&ra, &packet.source, packet.wire, packet.size,
            now, &kind, &body, &length) != KC_REDP2P_EAUTH ||
        redp2p_route_probe(&rb, &ea, now) ||
        !route_receive(da, &packet) ||
        redp2p_route_input(&ra, &packet.source, packet.wire, packet.size,
            now, &kind, &body, &length) != KC_REDP2P_NOT_FOUND ||
        !route_receive(db, &packet) ||
        redp2p_route_input(&rb, &packet.source, packet.wire, packet.size,
            now, &kind, &body, &length) != KC_REDP2P_NOT_FOUND ||
        redp2p_route_endpoint(&rb, &host) || host.port != ea.port ||
        redp2p_route_send(&ra, REDP2P_RECORD_PAYLOAD, payload,
            sizeof(payload), now) || !route_receive(db, &packet)) goto done;
    wrong = packet.source;
    wrong.port = wrong.port == 65535 ? 65534 : wrong.port + 1;
    if (redp2p_route_input(&rb, &wrong, packet.wire, packet.size, now,
            &kind, &body, &length) != KC_REDP2P_EAUTH ||
        body || kind || length ||
        redp2p_route_input(&rb, &packet.source, packet.wire, packet.size,
            now, &kind, &body, &length) ||
        kind != REDP2P_RECORD_PAYLOAD || length != sizeof(payload) ||
        memcmp(body, payload, length)) goto done;
    free(body);
    body = NULL;
    if (redp2p_route_input(&rb, &packet.source, packet.wire, packet.size,
        now, &kind, &body, &length) != KC_REDP2P_EAUTH ||
        body || kind || length) goto done;
    uint64_t original = ra.consent_until;
    now = ra.consent_due;
    if (redp2p_route_service(&ra, now) ||
        !route_receive(db, &packet) ||
        redp2p_route_input(&rb, &packet.source, packet.wire, packet.size,
            now, &kind, &body, &length) != KC_REDP2P_NOT_FOUND ||
        !route_receive(da, &packet)) goto done;
    wrong = packet.source;
    wrong.port = wrong.port == 65535 ? 65534 : wrong.port + 1;
    if (redp2p_route_input(&ra, &wrong, packet.wire, packet.size,
            now, &kind, &body, &length) != KC_REDP2P_EAUTH ||
        ra.consent_until != original ||
        redp2p_route_input(&ra, &packet.source, packet.wire, packet.size,
            now + REDP2P_ROUTE_CHALLENGE_MS, &kind, &body, &length)
            != KC_REDP2P_EAUTH ||
        ra.consent_until != original) goto done;
    now += REDP2P_ROUTE_CHALLENGE_MS;
    if (redp2p_route_service(&ra, now) ||
        !route_receive(db, &packet) ||
        redp2p_route_input(&rb, &packet.source, packet.wire, packet.size,
            now, &kind, &body, &length) != KC_REDP2P_NOT_FOUND ||
        !route_receive(da, &packet) ||
        redp2p_route_input(&ra, &packet.source, packet.wire, packet.size,
            now, &kind, &body, &length) != KC_REDP2P_NOT_FOUND ||
        ra.consent_until != now + REDP2P_CONSENT_MS ||
        ra.consent_until <= original ||
        redp2p_route_input(&ra, &packet.source, packet.wire, packet.size,
            now, &kind, &body, &length) != KC_REDP2P_EAUTH ||
        redp2p_route_status(&ra, original)) goto done;
    uint64_t expiry = ra.consent_until;
    if (redp2p_route_service(&ra, ra.consent_due) ||
        !route_receive(db, &packet) ||
        redp2p_route_service(&ra, expiry) != KC_REDP2P_ETIMEOUT ||
        redp2p_route_send(&ra, REDP2P_RECORD_PAYLOAD, payload,
            sizeof(payload), expiry) != KC_REDP2P_ETIMEOUT ||
        redp2p_route_send(&ra, REDP2P_RECORD_CLOSE, NULL, 0, expiry)
            != KC_REDP2P_ETIMEOUT ||
        redp2p_route_status(&ra, now) != KC_REDP2P_ETIMEOUT)
        goto done;
    if (kc_pact_revoke(b->trust, b->remote) ||
        redp2p_route_service(&rb, rb.consent_due) != KC_REDP2P_EAUTH ||
        redp2p_route_status(&rb, rb.consent_due) != KC_REDP2P_EAUTH)
        goto done;
    ok = 1;
done:
    free(body);
    free(wire);
    redp2p_route_close(&ra);
    redp2p_route_close(&rb);
    redp2p_direct_close(da);
    redp2p_direct_close(db);
    return ok;
}

typedef struct {
    size_t count;
    char connection[33];
    uint8_t kind;
    size_t length;
    uint8_t body[8];
} secure_result;

/**
 * Capture the verified session and its borrowed protected payload.
 * @return void.
 */
static void capture_secure(const char *connection, uint8_t kind,
    const void *body, size_t length, void *context) {
    secure_result *result = context;
    ++result->count;
    memcpy(result->connection, connection, 33);
    result->kind = kind;
    result->length = length;
    if (length && length <= sizeof(result->body))
        memcpy(result->body, body, length);
}

/**
 * Replace the compact clear dispatch ID while retaining the tag.
 * @return void.
 */
static void fixture_dispatch_id(void *packet, const char *id) {
    uint8_t *wire = packet;
    char pair[3] = {0};
    for (size_t i = 0; i < 16; i++) {
        memcpy(pair, id + i * 2, 2);
        wire[3 + i] = (uint8_t)strtoul(pair, NULL, 16);
    }
}

/**
 * Compose two independently enrolled consumers on one publisher socket.
 * @return Nonzero on success.
 */
static int secure_sessions_check(redp2p_enrollment *pa,
    redp2p_enrollment *pb, redp2p_enrollment *ca, redp2p_enrollment *cb,
    redp2p_publication *publication, redp2p_rendezvous *one_pending,
    redp2p_rendezvous *two_pending) {
    redp2p_direct *pub = publication->direct;
    redp2p_direct *a = one_pending->direct, *b = two_pending->direct;
    redp2p_sessions *publisher = NULL, *one = NULL, *two = NULL;
    redp2p_registration rp = publication->registration, lan = rp;
    redp2p_registration ra = one_pending->local, rb = two_pending->local;
    redp2p_udp_endpoint host, ea, eb, first, second, mapped;
    redp2p_udp_endpoint forged = {"198.51.100.99", 1234};
    redp2p_direct *translated = NULL;
    redp2p_candidate_paths paths;
    uint8_t token[REDP2P_RECORD_TOKEN] = {0};
    secure_result received = {0}, ar = {0}, br = {0};
    const uint8_t payload[] = {9, 0, 8};
    void *wire = NULL;
    size_t size = 0;
    int ok = 0, established = 0;
    uint64_t limit = pa->expires_at < pb->expires_at ?
        pa->expires_at : pb->expires_at;
    uint64_t start = limit - 5000;
    uint8_t legacy[36] = {0x80, 0x52, 1, 2};
    char unknown[33] = "00000000000000000000000000000000";
    while (!strcmp(unknown, pa->connection) ||
        !strcmp(unknown, pb->connection)) ++unknown[0];
    memcpy(legacy + 4, pa->connection, 32);
    if (redp2p_direct_mapping(pub, &host) || host.port != rp.port ||
        redp2p_direct_mapping(a, &ea) || ea.port != ra.port ||
        redp2p_direct_mapping(b, &eb) || eb.port != rb.port ||
        redp2p_direct_open(&translated, eb.host, 0, NULL, 0) ||
        redp2p_direct_local(translated, &mapped)) goto done;
    ra.count = rb.count = rp.count = lan.count = 0;
    memset(ra.candidates, 0, sizeof(ra.candidates));
    memset(rb.candidates, 0, sizeof(rb.candidates));
    memset(rp.candidates, 0, sizeof(rp.candidates));
    memset(lan.candidates, 0, sizeof(lan.candidates));
    if (redp2p_candidate_add(&ra, &ea, REDP2P_HOST) ||
        redp2p_candidate_add(&lan, &host, REDP2P_HOST) ||
        redp2p_candidate_add(&rp, &host, REDP2P_REFLEXIVE) ||
        redp2p_candidate_add(&rb, &mapped, REDP2P_REFLEXIVE) ||
        redp2p_sessions_open(&publisher, pub, REDP2P_SESSION_PUBLISHER, 2) ||
        redp2p_sessions_open(&one, a, REDP2P_SESSION_CONSUMER, 1) ||
        redp2p_sessions_open(&two, b, REDP2P_SESSION_CONSUMER, 1) ||
        redp2p_sessions_add(publisher, pa->connection, &ra, start, 5000) ||
        redp2p_sessions_add(publisher, pb->connection, &rb, start, 5000) ||
        redp2p_sessions_add(one, ca->connection, &lan, start, 5000) ||
        redp2p_sessions_add(two, cb->connection, &rp, start, 5000) ||
        redp2p_record_seal(cb, REDP2P_RECORD_CHALLENGE, token,
            sizeof(token), &wire, &size) ||
        redp2p_sessions_input(publisher, &eb, wire, size, start,
            capture_secure, &received) != KC_REDP2P_EAUTH ||
        redp2p_sessions_paths(publisher, pb->connection, start, &paths) ||
        paths.observed_count ||
        redp2p_sessions_attach(publisher, pa->connection, pb, start)
            != KC_REDP2P_EAUTH ||
        redp2p_sessions_attach(publisher, pa->connection, pa, start) ||
        redp2p_sessions_attach(publisher, pb->connection, pb, start) ||
        redp2p_sessions_attach(one, ca->connection, ca, start) ||
        redp2p_sessions_attach(two, cb->connection, cb, start) ||
        redp2p_sessions_attach(one, ca->connection, ca, start)
            != KC_REDP2P_EEXIST ||
        redp2p_sessions_input(publisher, &forged, wire, size, start,
            NULL, NULL) != KC_REDP2P_EAUTH ||
        redp2p_sessions_input(publisher, &eb, wire, size, limit + 1,
            NULL, NULL) != KC_REDP2P_ETIMEOUT ||
        redp2p_sessions_paths(publisher, pb->connection, start, &paths) ||
        paths.observed_count) goto done;
    fixture_dispatch_id(wire, unknown);
    if (redp2p_sessions_input(publisher, &eb, wire, size, start,
        NULL, NULL) != KC_REDP2P_NOT_FOUND) goto done;
    fixture_dispatch_id(wire, pb->connection);
    ((uint8_t *)wire)[size - 1] ^= 1;
    if (redp2p_sessions_input(publisher, &eb, wire, size, start,
            NULL, NULL) != KC_REDP2P_EAUTH ||
        redp2p_sessions_paths(publisher, pb->connection, start, &paths) ||
        paths.observed_count) goto done;
    free(wire);
    wire = NULL;
    if (redp2p_record_seal(ca, REDP2P_RECORD_CHALLENGE, token,
            sizeof(token), &wire, &size) ||
        redp2p_sessions_input(publisher, &ea, wire, size, start,
            NULL, NULL) != KC_REDP2P_NOT_FOUND ||
        redp2p_sessions_paths(publisher, pa->connection, start, &paths) ||
        paths.observed_count != 1 ||
        paths.observed[0].port != ea.port ||
        strcmp(paths.observed[0].host, ea.host)) goto done;
    redp2p_udp_endpoint replay_source = ea;
    replay_source.port = ea.port == 65535 ? 65534 : ea.port + 1;
    if (redp2p_sessions_input(publisher, &replay_source, wire, size, start,
            NULL, NULL) != KC_REDP2P_EAUTH ||
        redp2p_sessions_paths(publisher, pa->connection, start, &paths) ||
        paths.observed_count != 1) goto done;
    redp2p_sessions_invalidate(publisher, start);
    if (redp2p_sessions_input(publisher, &ea, wire, size, start,
            NULL, NULL) != KC_REDP2P_EAUTH ||
        redp2p_sessions_paths(publisher, pa->connection, start, &paths) ||
        paths.observed_count) goto done;
    free(wire);
    wire = NULL;
    if (redp2p_sessions_endpoint(publisher, pa->connection, start, &first)
            != KC_REDP2P_NOT_FOUND ||
        redp2p_sessions_send(publisher, pa->connection, REDP2P_RECORD_PAYLOAD,
            payload, sizeof(payload), start) != KC_REDP2P_EAUTH ||
        redp2p_record_seal(ca, REDP2P_RECORD_PAYLOAD, payload,
            sizeof(payload), &wire, &size) ||
        redp2p_sessions_input(publisher, &ea, wire, size, start,
            capture_secure, &received) != KC_REDP2P_EAUTH ||
        redp2p_direct_send(a, &host, legacy, sizeof(legacy))) goto done;
    for (unsigned i = 0; i < 400; ++i) {
        uint64_t now = start + (uint64_t)i * 10;
        if (redp2p_sessions_service(publisher, now, capture_secure, &received) ||
            redp2p_sessions_service(one, now, capture_secure, &ar) ||
            redp2p_sessions_service(two, now, capture_secure, &br) ||
            received.count || ar.count || br.count) goto done;
        if (!redp2p_sessions_endpoint(publisher, pa->connection, now, &first) &&
            !redp2p_sessions_endpoint(publisher, pb->connection, now, &second) &&
            !redp2p_sessions_endpoint(one, ca->connection, now, &host) &&
            !redp2p_sessions_endpoint(two, cb->connection, now, &host)) {
            established = first.port == ea.port && second.port == eb.port &&
                first.port != second.port;
            break;
        }
        pause_ms(10);
    }
    if (!established || second.port == mapped.port ||
        redp2p_sessions_paths(publisher, pb->connection, start, &paths) ||
        !paths.observed_count ||
        redp2p_sessions_endpoint(publisher, unknown, start, &first) !=
            KC_REDP2P_NOT_FOUND) goto done;
    free(wire);
    wire = NULL;
    if (redp2p_record_seal(ca, REDP2P_RECORD_PAYLOAD, payload,
        sizeof(payload), &wire, &size)) goto done;
    fixture_dispatch_id(wire, pb->connection);
    if (redp2p_direct_send(a, &host, wire, size)) goto done;
    fixture_dispatch_id(wire, pa->connection);
    if (redp2p_direct_send(b, &host, wire, size) ||
        redp2p_sessions_send(publisher, pa->connection, REDP2P_RECORD_PAYLOAD,
            payload, sizeof(payload), start)) goto done;
    uint64_t later = limit + 1000;
    for (unsigned i = 0; i < 200 && !ar.count; ++i) {
        if (redp2p_sessions_service(publisher, later, capture_secure, &received) ||
            redp2p_sessions_service(one, later, capture_secure, &ar) ||
            redp2p_sessions_service(two, later, capture_secure, &br) ||
            received.count || br.count) goto done;
        pause_ms(10);
    }
    if (ar.count != 1 || strcmp(ar.connection, ca->connection) ||
        ar.kind != REDP2P_RECORD_PAYLOAD || ar.length != sizeof(payload) ||
        memcmp(ar.body, payload, sizeof(payload)) ||
        redp2p_sessions_remove(publisher, pa->connection) ||
        redp2p_sessions_remove(one, ca->connection) ||
        redp2p_sessions_endpoint(publisher, pa->connection, later, &first)
            != KC_REDP2P_NOT_FOUND ||
        redp2p_sessions_send(two, cb->connection, REDP2P_RECORD_PAYLOAD,
            payload, sizeof(payload), later)) goto done;
    for (unsigned i = 0; i < 200 && !received.count; ++i) {
        if (redp2p_sessions_service(publisher, later, capture_secure, &received) ||
            redp2p_sessions_service(two, later, capture_secure, &br))
            goto done;
        pause_ms(10);
    }
    ok = received.count == 1 && !strcmp(received.connection, pb->connection) &&
        received.kind == REDP2P_RECORD_PAYLOAD &&
        received.length == sizeof(payload) &&
        !memcmp(received.body, payload, sizeof(payload));
done:
    free(wire);
    redp2p_sessions_close(publisher);
    redp2p_sessions_close(one);
    redp2p_sessions_close(two);
    redp2p_direct_close(translated);
    return ok;
}

/**
 * Read the same monotonic clock used by the connection controller.
 * @return Milliseconds.
 */
static uint64_t connection_now(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
}

#define TCP_CHUNK 2048u

typedef struct {
    atomic_flag guard;
    atomic_int failed;
    atomic_int eof;
    atomic_int reason;
    atomic_int drained;
    kc_netl_peer_t *peer;
    int client;
    size_t size;
    uint8_t bytes[2 * TCP_CHUNK];
} tcp_side;

/**
 * Keep a TCP peer valid until its final callback clears the pointer.
 * @return void.
 */
static void tcp_lock(tcp_side *side) {
    while (atomic_flag_test_and_set(&side->guard)) {}
}

/**
 * Release the peer reference guard.
 * @return void.
 */
static void tcp_unlock(tcp_side *side) {
    atomic_flag_clear(&side->guard);
}

/**
 * Queue the first chunk and arm backpressure on the worker.
 * @return void.
 */
static void tcp_connected(kc_netl_peer_t *peer, void *context) {
    tcp_side *side = context;
    tcp_lock(side);
    side->peer = peer;
    tcp_unlock(side);
    if (kc_netl_peer_set_deadline(peer, 5000)) {
        atomic_store(&side->failed, 1);
        return;
    }
    if (!side->client) return;
    uint8_t chunk[TCP_CHUNK];
    memset(chunk, 'a', sizeof(chunk));
    if (kc_netl_peer_send(peer, chunk, sizeof(chunk)) ||
        kc_netl_peer_queued(peer) != sizeof(chunk) ||
        kc_netl_peer_send(peer, chunk, sizeof(chunk)) != KC_NETL_EBUSY ||
        kc_netl_peer_queued(peer) != sizeof(chunk))
        atomic_store(&side->failed, 1);
}

/**
 * Retry the unsent chunk only after libnetl reports capacity.
 * @return void.
 */
static void tcp_drained(kc_netl_peer_t *peer, void *context) {
    tcp_side *side = context;
    uint8_t chunk[TCP_CHUNK];
    memset(chunk, 'b', sizeof(chunk));
    if (!side->client || atomic_fetch_add(&side->drained, 1) ||
        kc_netl_peer_send(peer, chunk, sizeof(chunk)) ||
        kc_netl_peer_shutdown_write(peer) ||
        kc_netl_peer_send(peer, chunk, 1) != KC_NETL_ECLOSED)
        atomic_store(&side->failed, 1);
}

/**
 * Collect bounded ordered bytes before publishing the EOF notification.
 * @return void.
 */
static void tcp_received(kc_netl_peer_t *peer, const void *data,
    size_t size, void *context) {
    tcp_side *side = context;
    if (kc_netl_peer_protocol(peer) != KC_NETL_TCP ||
        atomic_load(&side->eof) || size > sizeof(side->bytes) - side->size) {
        atomic_store(&side->failed, 1);
        return;
    }
    memcpy(side->bytes + side->size, data, size);
    side->size += size;
}

/**
 * Publish EOF without closing the reverse direction.
 * @return void.
 */
static void tcp_eof(kc_netl_peer_t *peer, void *context) {
    tcp_side *side = context;
    if (kc_netl_peer_protocol(peer) != KC_NETL_TCP ||
        atomic_fetch_add(&side->eof, 1))
        atomic_store(&side->failed, 1);
}

/**
 * Clear the borrowed peer before its final callback returns.
 * @return void.
 */
static void tcp_disconnected(kc_netl_peer_t *peer, int reason, void *context) {
    tcp_side *side = context;
    tcp_lock(side);
    if (side->peer == peer) side->peer = NULL;
    else atomic_store(&side->failed, 1);
    tcp_unlock(side);
    atomic_store(&side->reason, reason);
}

/**
 * Publish asynchronous interface failure to the test owner.
 * @return void.
 */
static void tcp_failed(int status, void *context) {
    tcp_side *side = context;
    atomic_store(&side->failed, status ? status : 1);
}

/**
 * Return stream bytes to the local TCP peer and propagate directional EOF.
 * @return Status.
 */
static int tcp_reply(tcp_side *side, const void *data, size_t size) {
    tcp_lock(side);
    int rc = side->peer ? kc_netl_peer_send(side->peer, data, size) :
        KC_NETL_ECLOSED;
    if (!rc) rc = kc_netl_peer_shutdown_write(side->peer);
    if (!rc && kc_netl_peer_send(side->peer, data, size) != KC_NETL_ECLOSED)
        rc = KC_NETL_EINVAL;
    tcp_unlock(side);
    return rc;
}

/**
 * Verify the two chunks survived backpressure in their original order.
 * @return Nonzero on success.
 */
static int tcp_ordered(const uint8_t *bytes, size_t size) {
    if (size != 2 * TCP_CHUNK) return 0;
    for (size_t i = 0; i < size; ++i)
        if (bytes[i] != (i < TCP_CHUNK ? 'a' : 'b')) return 0;
    return 1;
}

typedef struct {
    redp2p_stream *stream;
    const char *id;
    size_t size;
    uint8_t bytes[2 * TCP_CHUNK];
    int failure;
    int eof;
    int disconnected;
} stream_result;

/**
 * Forward one protected payload to its owning reliable stream.
 * @return void.
 */
static void stream_input(const char *id, uint8_t kind, const void *data,
    size_t size, void *context) {
    stream_result *result = context;
    if (strcmp(id, result->id) || kind != REDP2P_RECORD_PAYLOAD ||
        redp2p_stream_input(result->stream, data, size))
        result->failure = 1;
}

/**
 * Collect ordered bytes and the following EOF on the runtime owner.
 * @return void.
 */
static void stream_receive(unsigned event, const void *data, size_t size,
    void *context) {
    stream_result *result = context;
    if (event == REDP2P_STREAM_DATA) {
        if (result->eof || size > sizeof(result->bytes) - result->size)
            result->failure = 1;
        else {
            memcpy(result->bytes + result->size, data, size);
            result->size += size;
        }
    } else if (event == REDP2P_STREAM_EOF) ++result->eof;
    else if (event == REDP2P_STREAM_DISCONNECT) {
        if (result->eof != 1 || result->disconnected)
            result->failure = 1;
        ++result->disconnected;
    }
}

/**
 * Deliberately lose protected traffic before reliable-stream dispatch.
 * @return void.
 */
static void drop_stream_packet(const redp2p_udp_endpoint *source,
    const void *data, size_t size, void *context) {
    (void)source;
    const uint8_t *wire = data;
    int *dropped = context;
    if (size && wire[0] == 0x81) {
        if (size > REDP2P_RECORD_SAFE_UDP) *dropped = -1;
        else if (*dropped >= 0) ++*dropped;
    }
}

/**
 * Exercise reliable bytes and directional EOF on authenticated TCP paths.
 * @return Nonzero on success.
 */
static int stream_check(redp2p_connection *p, redp2p_connection *c) {
    stream_result a = {0}, b = {0};
    tcp_side server = {.guard = ATOMIC_FLAG_INIT};
    tcp_side client = {.guard = ATOMIC_FLAG_INIT, .client = 1};
    kc_netl_t *listener = NULL, *local = NULL;
    kc_netl_endpoint_t endpoint = {0};
    kc_netl_options_t options = {0};
    a.id = p->id;
    b.id = c->id;
    int ok = 0, forwarded = 0, replied = 0, returned = 0, dropped = 0;
    options.host = "127.0.0.1";
    options.protocol = KC_NETL_TCP;
    options.tcp_mode = KC_NETL_TCP_LISTEN;
    options.directional = 1;
    options.max_active_connections = 1;
    options.max_queued_bytes = 2 * TCP_CHUNK - 1;
    options.max_total_queued_bytes = 2 * TCP_CHUNK - 1;
    options.connect_timeout_ms = 2000;
    options.connect = tcp_connected;
    options.remote_eof = tcp_eof;
    options.drain = tcp_drained;
    options.disconnect_ex = tcp_disconnected;
    if (redp2p_stream_open(&a.stream, p) ||
        redp2p_stream_open(&b.stream, c) ||
        kc_netl_open(&listener, &options, tcp_received, NULL,
            tcp_failed, &server) ||
        kc_netl_local(listener, &endpoint) || !endpoint.port)
        goto done;
    options.tcp_mode = KC_NETL_TCP_CONNECT;
    options.port = endpoint.port;
    if (kc_netl_open(&local, &options, tcp_received, NULL,
        tcp_failed, &client)) goto done;
    for (unsigned i = 0; i < 400; ++i) {
        uint64_t now = connection_now();
        int rc = forwarded && !dropped ? redp2p_direct_service(
            redp2p_sessions_direct(p->sessions), drop_stream_packet,
            &dropped) : redp2p_sessions_service(p->sessions, now,
                stream_input, &a);
        if (atomic_load(&server.failed) || atomic_load(&client.failed) ||
            rc ||
            redp2p_sessions_service(c->sessions, now, stream_input, &b) ||
            redp2p_stream_service(a.stream, stream_receive, &a) ||
            redp2p_stream_service(b.stream, stream_receive, &b) ||
            a.failure || b.failure || dropped < 0) goto done;
        if (!forwarded && atomic_load(&server.eof)) {
            if (atomic_load(&server.eof) != 1 ||
                atomic_load(&client.drained) != 1 ||
                !tcp_ordered(server.bytes, server.size) ||
                redp2p_stream_send(b.stream, server.bytes, TCP_CHUNK) ||
                redp2p_stream_send(b.stream, server.bytes + TCP_CHUNK,
                    TCP_CHUNK) || redp2p_stream_shutdown(b.stream) ||
                redp2p_stream_send(b.stream, "x", 1) != KC_REDP2P_ECLOSED)
                goto done;
            forwarded = 1;
        }
        if (a.eof && !replied) {
            if (!forwarded || a.eof != 1 || !tcp_ordered(a.bytes, a.size) ||
                redp2p_stream_send(a.stream, "reply", 5) ||
                redp2p_stream_shutdown(a.stream)) goto done;
            replied = 1;
        }
        if (b.eof && !returned) {
            if (!replied || b.eof != 1 || b.size != 5 ||
                memcmp(b.bytes, "reply", 5) ||
                tcp_reply(&server, b.bytes, b.size)) goto done;
            returned = 1;
        }
        if (returned && atomic_load(&client.eof) &&
            atomic_load(&server.reason) && atomic_load(&client.reason) &&
            a.disconnected == 1 && b.disconnected == 1) {
            ok = dropped && atomic_load(&client.eof) == 1 && client.size == 5 &&
                !memcmp(client.bytes, "reply", 5) &&
                atomic_load(&server.reason) == KC_NETL_REASON_REMOTE_CLOSE &&
                atomic_load(&client.reason) == KC_NETL_REASON_REMOTE_CLOSE;
            break;
        }
        pause_ms(10);
    }
done:
    kc_netl_close(local);
    kc_netl_close(listener);
    redp2p_stream_close(a.stream);
    redp2p_stream_close(b.stream);
    return ok && !atomic_load(&server.failed) && !atomic_load(&client.failed);
}

#define BULK_CHUNK (128u * 1024u)
#define BULK_ROUNDS 4u

typedef struct {
    redp2p_stream *stream;
    const char *id;
    size_t received;
    int failure;
} bulk_result;

/**
 * Pass an authenticated transport segment to its bulk stream.
 * @return void.
 */
static void bulk_input(const char *id, uint8_t kind, const void *data,
    size_t size, void *context) {
    bulk_result *result = context;
    if (strcmp(id, result->id) || kind != REDP2P_RECORD_PAYLOAD ||
        redp2p_stream_input(result->stream, data, size))
        result->failure = 1;
}

/**
 * Check every received byte against the original repeated payload.
 * @return void.
 */
static void bulk_receive(unsigned event, const void *data, size_t size,
    void *context) {
    bulk_result *result = context;
    if (event != REDP2P_STREAM_DATA ||
        size > BULK_CHUNK * BULK_ROUNDS - result->received) {
        result->failure = 1;
        return;
    }
    const uint8_t *bytes = data;
    for (size_t i = 0; i < size; ++i)
        if (bytes[i] != (uint8_t)((result->received + i) % 251u)) {
            result->failure = 1;
            return;
        }
    result->received += size;
}

/**
 * Transfer repeated 128 KiB writes in both directions over real UDP.
 * @return Nonzero on success.
 */
static int bulk_stream_check(redp2p_connection *p, redp2p_connection *c) {
    bulk_result a = {0}, b = {0};
    uint8_t *payload = malloc(BULK_CHUNK);
    unsigned rounds = 0;
    int ok = 0;
    a.id = p->id;
    b.id = c->id;
    if (!payload || redp2p_stream_open(&a.stream, p) ||
        redp2p_stream_open(&b.stream, c)) goto done;
    uint64_t deadline = connection_now() + 20000u;
    while (connection_now() < deadline) {
        uint64_t now = connection_now();
        if (redp2p_sessions_service(p->sessions, now, bulk_input, &a) ||
            redp2p_sessions_service(c->sessions, now, bulk_input, &b) ||
            redp2p_stream_service(a.stream, bulk_receive, &a) ||
            redp2p_stream_service(b.stream, bulk_receive, &b) ||
            a.failure || b.failure) goto done;
        if (a.received == rounds * BULK_CHUNK &&
            b.received == rounds * BULK_CHUNK) {
            if (rounds == BULK_ROUNDS) {
                ok = 1;
                break;
            }
            for (size_t i = 0; i < BULK_CHUNK; ++i)
                payload[i] = (uint8_t)((rounds * BULK_CHUNK + i) % 251u);
            if (redp2p_stream_send(a.stream, payload, BULK_CHUNK) ||
                redp2p_stream_send(b.stream, payload, BULK_CHUNK)) goto done;
            ++rounds;
        }
        pause_ms(5);
    }
done:
    redp2p_stream_close(a.stream);
    redp2p_stream_close(b.stream);
    free(payload);
    return ok;
}

/**
 * Receive exactly one protected application datagram on the owning runtime.
 * @return Nonzero when its boundary and contents match.
 */
static int udp_expect(redp2p_connection *connection,
    const void *data, size_t size) {
    secure_result received = {0};
    for (unsigned i = 0; i < 200 && !received.count; ++i) {
        if (redp2p_sessions_service(connection->sessions, connection_now(),
            capture_secure, &received)) return 0;
        if (!received.count) pause_ms(10);
    }
    return received.count == 1 && !strcmp(received.connection, connection->id)
        && received.kind == REDP2P_RECORD_PAYLOAD &&
        received.length == size && size <= sizeof(received.body) &&
        (!size || !memcmp(received.body, data, size));
}

/**
 * Verify UDP boundaries, missing sequences and out-of-order delivery.
 * @return Nonzero on success.
 */
static int udp_check(redp2p_connection *publisher,
    redp2p_connection *consumer, const redp2p_udp_endpoint *destination) {
    redp2p_direct *direct = redp2p_sessions_direct(consumer->sessions);
    void *missing = NULL, *late = NULL, *next = NULL;
    size_t missing_size = 0, late_size = 0, next_size = 0;
    const uint8_t first[] = {1, 0, 2};
    const uint8_t second[] = {3, 4};
    int ok = 0;
    if (redp2p_connection_send(consumer, REDP2P_RECORD_PAYLOAD, NULL, 0) ||
        !udp_expect(publisher, NULL, 0) ||
        redp2p_connection_send(consumer, REDP2P_RECORD_PAYLOAD,
            first, REDP2P_RECORD_MAX + 1) != KC_REDP2P_ETOOBIG ||
        redp2p_record_seal(&consumer->peer, REDP2P_RECORD_PAYLOAD, "lost", 4,
            &missing, &missing_size) ||
        redp2p_record_seal(&consumer->peer, REDP2P_RECORD_PAYLOAD,
            first, sizeof(first), &late, &late_size) ||
        redp2p_record_seal(&consumer->peer, REDP2P_RECORD_PAYLOAD,
            second, sizeof(second), &next, &next_size) ||
        redp2p_direct_send(direct, destination, next, next_size) ||
        !udp_expect(publisher, second, sizeof(second)) ||
        redp2p_direct_send(direct, destination, late, late_size) ||
        !udp_expect(publisher, first, sizeof(first)) ||
        redp2p_direct_send(direct, destination, next, next_size) ||
        redp2p_connection_send(consumer, REDP2P_RECORD_PAYLOAD, "end", 3) ||
        !udp_expect(publisher, "end", 3)) goto done;
    ok = 1;
done:
    free(missing);
    free(late);
    free(next);
    return ok;
}

/**
 * Verify established TCP or UDP output stops after lost consent.
 * The synthetic owner timestamp crosses the lease without a long wait.
 * @return Nonzero on success.
 */
static int consent_loss_check(redp2p_connection *p, redp2p_connection *c) {
    stream_result stream = {0};
    route_packet packet;
    int ok = 0;
    uint64_t now = connection_now();
    stream.id = c->id;
    redp2p_direct_revoke(redp2p_sessions_direct(p->sessions));
    redp2p_sessions_invalidate(p->sessions, now);
    if (redp2p_connection_status(p) || redp2p_connection_status(c))
        goto done;
    uint64_t renewal = now + REDP2P_CONSENT_INTERVAL + 1000u;
    uint64_t original = now + REDP2P_CONSENT_MS;
    int renewed = 0;
    redp2p_udp_endpoint endpoint;
    for (unsigned i = 0; i < 200; ++i) {
        uint64_t tick = renewal + (uint64_t)i * 10u;
        if (redp2p_sessions_service(p->sessions, tick, NULL, NULL) ||
            redp2p_sessions_service(c->sessions, tick, NULL, NULL))
            goto done;
        if (!redp2p_sessions_endpoint(p->sessions, p->id, original,
                &endpoint) &&
            !redp2p_sessions_endpoint(c->sessions, c->id, original,
                &endpoint)) {
            renewed = 1;
            break;
        }
        pause_ms(10);
    }
    if (!renewed) goto done;
    if (c->local.mode == KC_REDP2P_TCP &&
        (redp2p_stream_open(&stream.stream, c) ||
            redp2p_stream_send(stream.stream, "queued", 6))) goto done;
    if (redp2p_sessions_service(c->sessions,
            renewal + REDP2P_CONSENT_MS + 3000u, NULL, NULL) ||
        redp2p_connection_status(c) != KC_REDP2P_ETIMEOUT ||
        redp2p_connection_service(c) != KC_REDP2P_ETIMEOUT ||
        redp2p_connection_send(c, REDP2P_RECORD_PAYLOAD, "lost", 4)
            != KC_REDP2P_ETIMEOUT ||
        redp2p_connection_send(c, REDP2P_RECORD_CLOSE, NULL, 0)
            != KC_REDP2P_ETIMEOUT) goto done;
    if (stream.stream &&
        (redp2p_stream_service(stream.stream, stream_receive, &stream)
            != KC_REDP2P_ETIMEOUT ||
            redp2p_stream_send(stream.stream, "late", 4)
            != KC_REDP2P_ETIMEOUT)) goto done;
    for (unsigned i = 0; i < 20; ++i) {
        memset(&packet, 0, sizeof(packet));
        if (redp2p_direct_service(redp2p_sessions_direct(p->sessions),
            capture_route, &packet)) goto done;
        if (packet.size) {
            uint8_t kind;
            void *body = NULL;
            size_t length;
            int rc = redp2p_record_read(&p->peer, packet.wire,
                packet.size, &kind, &body, &length);
            free(body);
            if (!rc && kind == REDP2P_RECORD_PAYLOAD) goto done;
        }
        pause_ms(5);
    }
    ok = 1;
done:
    redp2p_stream_close(stream.stream);
    return ok;
}

/**
 * Exercise complete rendezvous and path establishment on actual sockets.
 * @return Nonzero on success.
 */
static int connection_check(int scenario, int mode) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_pact_t *publisher = NULL, *consumer = NULL;
    redp2p_direct *dp = NULL, *dc = NULL;
    redp2p_sessions *ps = NULL, *cs = NULL;
    redp2p_publication pub = {0};
    redp2p_connection p = {0}, c = {0}, duplicate = {0};
    redp2p_index_target target;
    redp2p_registration rp = {"controller", mode, 1, 0, {{0}}, 0};
    redp2p_registration rc = rp;
    redp2p_pending_batch batch;
    redp2p_udp_endpoint host, pe, ce;
    secure_result received = {0};
    char address[64], directory[4096];
    uint16_t port;
    const uint8_t payload[] = {1, 0, 2};
    int ok = 0, ready = 0;
    char retired[KC_PACT_UID_SIZE + 1] = {0};
    opt.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)port);
    if (redp2p_index_target_init(&target, address, 30000) ||
        redp2p_direct_open(&dp, NULL, 0, NULL, 0) ||
        redp2p_candidates_collect(dp, &rp) || !rp.count ||
        redp2p_candidate_endpoint(&rp.candidates[0], &host) ||
        redp2p_direct_open(&dc, host.host, 0, NULL, 0) ||
        redp2p_candidates_collect(dc, &rc) || !rc.count ||
        redp2p_sessions_open(&ps, dp, REDP2P_SESSION_PUBLISHER, 2) ||
        redp2p_sessions_open(&cs, dc, REDP2P_SESSION_CONSUMER, 1) ||
        !use_store("publisher") || kc_pact_init(&publisher) ||
        redp2p_publication_open(&pub, &target, publisher, dp, &rp,
            "fixture") ||
        !use_store("consumer") || kc_pact_init(&consumer)) goto done;
    rp = pub.registration;
    rc.mode = 0;
    if (redp2p_store_directory("redp2p-consumer", directory,
            sizeof(directory)) ||
        redp2p_connection_consumer_open(&c, cs, &target, consumer, &rc,
            directory, NULL) ||
        c.local.mode != mode || redp2p_connection_ready(&c))
        goto done;
    rc = c.local;
    if (redp2p_connection_update(&c, &rc) ||
        redp2p_connection_send(&c, REDP2P_RECORD_PAYLOAD, payload,
            sizeof(payload)) != KC_REDP2P_ECLOSED) goto done;
    if (!scenario) {
        uint64_t expires = c.expires_at;
        uint64_t generation = c.pending.grant.stun_generation;
        c.pending.grant.stun_renew_at = 0;
        if (redp2p_connection_service(&c) != KC_REDP2P_NOT_FOUND ||
            c.pending.grant.stun_generation != generation + 1 ||
            c.expires_at != expires || c.pending.expires_at != expires ||
            !redp2p_candidates_equal(&c.local, &rc) ||
            redp2p_direct_local(dc, &ce) || ce.port != rc.port) goto done;
    }
    pub.poll_at = 0;
    if (redp2p_publication_service(&pub, &batch) || batch.count != 1 ||
        strcmp(batch.ids[0], c.id) ||
        redp2p_connection_publisher_open(&p, ps, &pub, batch.ids[0],
            c.expires_at, NULL) ||
        redp2p_connection_publisher_open(&duplicate, ps, &pub, batch.ids[0],
            c.expires_at, NULL) != KC_REDP2P_EEXIST ||
        p.expires_at != c.expires_at ||
        redp2p_connection_update(&p, &rp)) goto done;
    for (unsigned i = 0; i < 400; ++i) {
        int a = redp2p_connection_service(&p);
        int b = redp2p_connection_service(&c);
        uint64_t now = connection_now();
        if ((a && a != KC_REDP2P_NOT_FOUND) ||
            (b && b != KC_REDP2P_NOT_FOUND) ||
            redp2p_sessions_service(ps, now, capture_secure, &received) ||
            redp2p_sessions_service(cs, now, NULL, NULL) ||
            received.count) goto done;
        if (scenario >= 1 && scenario <= 3 && p.peer.remote &&
            c.peer.remote &&
            !p.peer.persistent && !c.peer.persistent &&
            !redp2p_connection_ready(&p) && !redp2p_connection_ready(&c)) {
            strcpy(retired, p.peer.remote);
            char consumer_peer[KC_PACT_UID_SIZE + 1];
            char consumer_index[KC_PACT_UID_SIZE + 1];
            strcpy(consumer_peer, c.peer.remote);
            strcpy(consumer_index, c.pending.grant.remote);
            char id[33];
            memcpy(id, p.id, sizeof(id));
            int status;
            if (scenario == 3) {
                redp2p_direct_revoke(dc);
                status = redp2p_connection_service(&c);
                if (status != KC_REDP2P_EAUTH || c.slot ||
                    c.peer.remote || c.pending.grant.remote ||
                    redp2p_connection_ready(&c) ||
                    redp2p_sessions_endpoint(cs, id, now, &ce) !=
                        KC_REDP2P_NOT_FOUND ||
                    !kc_pact_revoke(consumer, consumer_peer) ||
                    !kc_pact_revoke(consumer, consumer_index) ||
                    redp2p_connection_close(&p) ||
                    !kc_pact_revoke(publisher, retired) ||
                    !publication_visible(&target, &rp)) goto done;
                ok = 1;
                goto done;
            }
            if (scenario == 1) {
                p.expires_at = 0;
                status = redp2p_connection_service(&p);
                if (status != KC_REDP2P_ETIMEOUT) goto done;
            } else {
                redp2p_registration changed = rp;
                changed.count = 0;
                memset(changed.candidates, 0, sizeof(changed.candidates));
                status = redp2p_connection_update(&p, &changed);
                if (status != KC_REDP2P_ECANCELED) goto done;
            }
            if (p.peer.remote || p.slot || redp2p_connection_ready(&p) ||
                !kc_pact_revoke(publisher, retired) ||
                redp2p_sessions_endpoint(ps, id, now, &pe)
                    != KC_REDP2P_NOT_FOUND ||
                redp2p_signal_cancel(&target, &pub.grant, id)
                    != KC_REDP2P_NOT_FOUND ||
                redp2p_connection_close(&c) != KC_REDP2P_EAUTH ||
                c.peer.remote || c.pending.grant.remote ||
                c.slot || redp2p_connection_ready(&c) ||
                !kc_pact_revoke(consumer, consumer_peer) ||
                !kc_pact_revoke(consumer, consumer_index) ||
                !publication_visible(&target, &rp)) goto done;
            ok = 1;
            goto done;
        }
        if (!a && !b) {
            ready = 1;
            break;
        }
        pause_ms(10);
    }
    if ((scenario >= 1 && scenario <= 3) || !ready ||
        !redp2p_connection_ready(&p) ||
        !redp2p_connection_ready(&c) ||
        c.pending.grant.remote || p.publication ||
        c.retirement || !p.peer.remote || !c.peer.remote ||
        redp2p_direct_mapping(dc, &ce) != KC_REDP2P_NOT_FOUND ||
        redp2p_sessions_endpoint(ps, p.id, connection_now(), &pe) ||
        redp2p_sessions_endpoint(cs, c.id, connection_now(), &ce) ||
        pe.port != rc.port || ce.port != rp.port) goto done;
    if (scenario == 4) {
        if (redp2p_publication_close(&pub)) goto done;
        kc_redp2p_index_close(idx);
        idx = NULL;
        ok = consent_loss_check(&p, &c);
        goto done;
    }
    if (mode == KC_REDP2P_TCP) {
        ok = scenario == 5 ? bulk_stream_check(&p, &c) :
            stream_check(&p, &c);
        goto done;
    }
    if (redp2p_connection_send(&c, REDP2P_RECORD_PAYLOAD, "proof", 5))
        goto done;
    for (unsigned i = 0; i < 200 && !received.count; ++i) {
        if (redp2p_sessions_service(ps, connection_now(),
            capture_secure, &received)) goto done;
        pause_ms(10);
    }
    if (received.count != 1 || strcmp(received.connection, p.id) ||
        received.kind != REDP2P_RECORD_PAYLOAD || received.length != 5 ||
        memcmp(received.body, "proof", 5)) goto done;
    secure_result response = {0};
    if (redp2p_connection_send(&p, REDP2P_RECORD_PAYLOAD, payload,
        sizeof(payload))) goto done;
    for (unsigned i = 0; i < 200 && !response.count; ++i) {
        if (redp2p_sessions_service(cs, connection_now(),
            capture_secure, &response)) goto done;
        pause_ms(10);
    }
    if (response.count != 1 || strcmp(response.connection, c.id) ||
        response.kind != REDP2P_RECORD_PAYLOAD ||
        response.length != sizeof(payload) ||
        memcmp(response.body, payload, sizeof(payload)) ||
        !udp_check(&p, &c, &ce) ||
        redp2p_connection_close(&p) ||
        redp2p_connection_close(&c) ||
        !publication_visible(&target, &rp)) goto done;
    ok = 1;
done:
    if (redp2p_connection_close(&duplicate)) ok = 0;
    if (redp2p_connection_close(&p)) ok = 0;
    if (redp2p_connection_close(&c)) ok = 0;
    redp2p_sessions_close(ps);
    redp2p_sessions_close(cs);
    if (redp2p_publication_close(&pub)) ok = 0;
    redp2p_direct_close(dp);
    redp2p_direct_close(dc);
    kc_pact_close(publisher);
    kc_pact_close(consumer);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Verify established channels permit application-owned admission.
 * @return Nonzero on success.
 */
static int connection_case(void) {
    return connection_check(0, KC_REDP2P_UDP);
}

/**
 * Verify expiry releases an invitation and leaves the publisher active.
 * @return Nonzero on success.
 */
static int connection_timeout_case(void) {
    return connection_check(1, KC_REDP2P_UDP);
}

/**
 * Verify changed posted candidates cancel without reusing credentials.
 * @return Nonzero on success.
 */
static int connection_refresh_case(void) {
    return connection_check(2, KC_REDP2P_UDP);
}

/**
 * Verify revoked consumer mapping cancels only its pending connection.
 * @return Nonzero on success.
 */
static int connection_mapping_case(void) {
    return connection_check(3, KC_REDP2P_UDP);
}

/**
 * Verify reliable stream composition over the actual authenticated route.
 * @return Nonzero on success.
 */
static int connection_stream_case(void) {
    return connection_check(0, KC_REDP2P_TCP);
}

/**
 * Verify sustained reliable-stream transfer in both directions.
 * @return Nonzero on success.
 */
static int connection_bulk_case(void) {
    return connection_check(5, KC_REDP2P_TCP);
}

/**
 * Verify expiry blocks queued reliable-stream transmission.
 * @return Nonzero on success.
 */
static int consent_tcp_case(void) {
    return connection_check(4, KC_REDP2P_TCP);
}

/**
 * Verify expiry blocks UDP transmission and close records.
 * @return Nonzero on success.
 */
static int consent_udp_case(void) {
    return connection_check(4, KC_REDP2P_UDP);
}

#ifdef REDP2P_TEST_ENTROPY_WRAP
/**
 * Confirm no packet reaches the destination after an entropy failure.
 * @return Nonzero if the socket remains silent.
 */
static int route_silent(redp2p_direct *direct) {
    route_packet packet = {0};
    for (unsigned i = 0; i < 20; ++i) {
        if (redp2p_direct_service(direct, capture_route, &packet) ||
            packet.size) return 0;
        pause_ms(10);
    }
    return 1;
}

/**
 * Fail the OS entropy call without replacing the production route code.
 * @return Nonzero on success.
 */
static int entropy_check(redp2p_enrollment *a, redp2p_enrollment *b) {
    redp2p_direct *da = NULL, *db = NULL;
    redp2p_sessions *sessions = NULL;
    redp2p_route route = {0};
    redp2p_registration ra = {"enroll", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_registration rb = ra;
    redp2p_udp_endpoint host, destination, selected;
    route_packet packet;
    uint64_t now = a->expires_at - 5000;
    uint64_t sent = a->sent;
    int ok = 0;
    if (redp2p_direct_open(&da, NULL, 0, NULL, 0) ||
        redp2p_candidates_collect(da, &ra) || !ra.count ||
        redp2p_candidate_endpoint(&ra.candidates[0], &host) ||
        redp2p_direct_open(&db, host.host, 0, NULL, 0) ||
        redp2p_candidates_collect(db, &rb) || !rb.count ||
        redp2p_direct_local(db, &destination) ||
        redp2p_route_open(&route, da, a, now)) goto done;
#ifdef _WIN32
    unsigned modes = 1;
#else
    unsigned modes = 2;
#endif
    for (unsigned mode = 1; mode <= modes; ++mode) {
        entropy_calls = 0;
        entropy_fault = mode;
        int status = redp2p_route_probe(&route, &destination, now);
        entropy_fault = 0;
        if (status != KC_REDP2P_ENET || entropy_calls != 1 ||
            a->sent != sent || redp2p_route_endpoint(&route, &selected)
                != KC_REDP2P_NOT_FOUND || !route_silent(db)) goto done;
        for (size_t i = 0; i < REDP2P_ROUTE_LIMIT; ++i)
            if (route.checks[i].expires) goto done;
    }
    if (redp2p_sessions_open(&sessions, da, REDP2P_SESSION_PUBLISHER, 1) ||
        redp2p_sessions_add(sessions, a->connection, &rb, now, 5000) ||
        redp2p_sessions_attach(sessions, a->connection, a, now)) goto done;
    entropy_calls = 0;
    entropy_fault = 1;
    int status = redp2p_sessions_service(sessions, now, NULL, NULL);
    entropy_fault = 0;
    if (status || entropy_calls != 1 || a->sent != sent ||
        redp2p_sessions_endpoint(sessions, a->connection, now, &selected)
            != KC_REDP2P_ENET ||
        redp2p_sessions_send(sessions, a->connection, REDP2P_RECORD_CLOSE,
            NULL, 0, now) != KC_REDP2P_ENET || !route_silent(db) ||
        redp2p_sessions_remove(sessions, a->connection) ||
        redp2p_route_probe(&route, &destination, now) ||
        a->sent != sent + 1 || !route_receive(db, &packet)) goto done;
    uint8_t kind = 0;
    void *body = NULL;
    size_t length = 0;
    status = redp2p_record_read(b, packet.wire, packet.size, &kind,
        &body, &length);
    ok = !status && kind == REDP2P_RECORD_CHALLENGE &&
        length == REDP2P_RECORD_TOKEN;
    free(body);
done:
    entropy_fault = 0;
    redp2p_sessions_close(sessions);
    redp2p_route_close(&route);
    redp2p_direct_close(da);
    redp2p_direct_close(db);
    return ok;
}
#endif

/**
 * Drive both endpoints until their authenticated session is ready.
 * @return Nonzero on success.
 */
static int finish_peer_enrollment(redp2p_enrollment *p,
    redp2p_enrollment *c) {
    for (unsigned i = 0; i < 16; i++) {
        int pr = redp2p_enrollment_service(p);
        int cr = redp2p_enrollment_service(c);
        if (!pr && !cr) return 1;
        if ((pr && pr != KC_REDP2P_NOT_FOUND) ||
            (cr && cr != KC_REDP2P_NOT_FOUND)) return 0;
    }
    return 0;
}

/**
 * Reopen one saved peer and reject old records and enrollment proofs.
 * @return Nonzero on success.
 */
static int peer_resume_check(redp2p_enrollment *p, redp2p_enrollment *c,
    redp2p_publication *pub, redp2p_rendezvous *pending,
    const char *directory) {
    const redp2p_index_target *target = pub->target;
    kc_pact_t *consumer = c->trust;
    char uid[KC_PACT_UID_SIZE + 1], local[KC_PACT_UID_SIZE + 1];
    char previous[33];
    uint8_t context[REDP2P_PEER_CONTEXT];
    void *record = NULL, *proof = NULL, *fresh = NULL;
    size_t record_size = 0, proof_size = 0, fresh_size = 0;
    int ok = 0;
    strcpy(uid, c->remote);
    strcpy(local, c->local);
    strcpy(previous, c->connection);
    memcpy(context, c->context, sizeof(context));
    if (redp2p_record_seal(p, REDP2P_RECORD_PAYLOAD, "old", 3,
            &record, &record_size) ||
        redp2p_enrollment_close(p) || redp2p_enrollment_close(c) ||
        fixture_rendezvous_close(pending) ||
        fixture_rendezvous_open(pending, target, consumer,
            pub->registration.id, 0) ||
        redp2p_enrollment_open(p, target, &pub->grant,
            pending->connection, pending->expires_at, NULL, NULL) ||
        redp2p_enrollment_open(c, target, &pending->grant,
            pending->connection, pending->expires_at, directory, NULL) ||
        redp2p_enrollment_service(p) != KC_REDP2P_NOT_FOUND ||
        redp2p_enrollment_service(c) != KC_REDP2P_NOT_FOUND ||
        !c->resumed || strcmp(c->remote, uid) || strcmp(c->local, local) ||
        !strcmp(c->connection, previous) ||
        !memcmp(c->context, context, sizeof(context)) ||
        redp2p_enrollment_service(c) != KC_REDP2P_NOT_FOUND ||
        redp2p_signal_take(target, &pub->grant, pending->connection,
            &proof, &proof_size) ||
        proof_size <= 2 + strlen(pub->registration.id) + 32 ||
        redp2p_signal_post(target, &pending->grant, pending->connection,
            proof, proof_size) ||
        redp2p_enrollment_service(p) != KC_REDP2P_NOT_FOUND ||
        !p->resumed || !finish_peer_enrollment(p, c) || p->sent ||
        !record_reject(c, record, record_size) ||
        redp2p_record_seal(p, REDP2P_RECORD_PAYLOAD, "new", 3,
            &fresh, &fresh_size) || fresh_size < REDP2P_RECORD_HEADER)
        goto done;
    memcpy(record, fresh, REDP2P_RECORD_HEADER);
    if (!record_reject(c, record, record_size) ||
        !peer_message(p, c) || !peer_message(c, p)) goto done;
    memcpy(context, c->context, sizeof(context));
    if (redp2p_enrollment_close(p) || redp2p_enrollment_close(c) ||
        fixture_rendezvous_close(pending) ||
        fixture_rendezvous_open(pending, target, consumer,
            pub->registration.id, 0) ||
        redp2p_enrollment_open(p, target, &pub->grant,
            pending->connection, pending->expires_at, NULL, NULL) ||
        redp2p_enrollment_open(c, target, &pending->grant,
            pending->connection, pending->expires_at, directory, NULL) ||
        redp2p_enrollment_service(p) != KC_REDP2P_NOT_FOUND ||
        redp2p_enrollment_service(c) != KC_REDP2P_NOT_FOUND ||
        !memcmp(c->context, context, sizeof(context))) goto done;
    memcpy((uint8_t *)proof + 2 + strlen(pub->registration.id),
        pending->connection, 32);
    if (redp2p_signal_post(target, &pending->grant, pending->connection,
            proof, proof_size) ||
        redp2p_enrollment_service(p) != KC_REDP2P_EAUTH ||
        redp2p_enrollment_ready(p) || redp2p_enrollment_ready(c))
        goto done;
    redp2p_contract retained;
    if (redp2p_store_get(pub->trust, REDP2P_STORE_PUBLISHER, local,
            &retained) || retained.phase != REDP2P_CONTRACT_READY ||
        redp2p_store_get(consumer, REDP2P_STORE_CONSUMER, uid,
            &retained) || retained.phase != REDP2P_CONTRACT_READY)
        goto done;
    ok = 1;
done:
    free(fresh);
    free(record);
    kc_pact_free(proof);
    return ok;
}

/**
 * Exercise real scoped enrollment, cross-confirmation and local expiry.
 * @return Nonzero on success.
 */
static int enrollment_case(int scenario) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_pact_t *publisher = NULL, *consumer = NULL, *other = NULL;
    redp2p_index_target target;
    redp2p_publication pub = {0};
    redp2p_rendezvous a = {0}, b = {0};
    redp2p_enrollment pa = {0}, pb = {0}, ca = {0}, cb = {0};
    redp2p_registration reg = {"enroll", KC_REDP2P_UDP, 12345, 1,
        {{REDP2P_HOST, 4, 12345, {10, 1, 2, 3}}}, 0};
    kc_redp2p_vip_t vip = {reg.id, "fixture"};
    redp2p_pending_batch batch;
    uint16_t port;
    char address[64], retired[KC_PACT_UID_SIZE + 1] = {0};
    char directory[4096], other_directory[4096];
    void *body = NULL;
    size_t length = 0;
    int ok = 0;
    opt.tls = &identity;
    if (scenario == 3) {
        memset(reg.id, 'a', KC_REDP2P_ID_MAX);
        reg.id[KC_REDP2P_ID_MAX] = 0;
        opt.vips = &vip;
        opt.vip_count = 1;
    }
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)port);
    if (redp2p_index_target_init(&target, address, 30000) ||
        !use_store("publisher") || kc_pact_init(&publisher) ||
        fixture_publication_open(&pub, &target, publisher, &reg, NULL) ||
        !use_store("consumer") || kc_pact_init(&consumer) ||
        fixture_rendezvous_open(&a, &target, consumer, reg.id, 0) ||
        redp2p_store_directory("redp2p-consumer", directory,
            sizeof(directory)) ||
        !use_store("client") || kc_pact_init(&other) ||
        redp2p_store_directory("redp2p-consumer", other_directory,
            sizeof(other_directory)) ||
        fixture_rendezvous_open(&b, &target, other, reg.id, 0))
        goto done;
    if (scenario == 5) {
        redp2p_registration remote;
        if (redp2p_candidates_consumer_post(&a, &a.local) ||
            redp2p_candidates_consumer_post(&b, &b.local) ||
            redp2p_candidates_take(&target, &pub.grant, a.connection,
                reg.mode, &remote) ||
            !redp2p_candidates_equal(&remote, &a.local) ||
            redp2p_candidates_take(&target, &pub.grant, b.connection,
                reg.mode, &remote) ||
            !redp2p_candidates_equal(&remote, &b.local) ||
            redp2p_candidates_post(&target, &pub.grant, a.connection, &reg) ||
            redp2p_candidates_post(&target, &pub.grant, b.connection, &reg) ||
            redp2p_candidates_consumer_take(&a, &remote) ||
            !redp2p_candidates_equal(&remote, &reg) ||
            redp2p_candidates_consumer_take(&b, &remote) ||
            !redp2p_candidates_equal(&remote, &reg)) goto done;
    }
    pub.poll_at = 0;
    if (redp2p_publication_service(&pub, &batch) || batch.count != 2 ||
        redp2p_enrollment_open(&pa, &target, &pub.grant, a.connection,
            a.expires_at, NULL, NULL) ||
        redp2p_enrollment_open(&pb, &target, &pub.grant, b.connection,
            b.expires_at, NULL, NULL) ||
        redp2p_enrollment_open(&ca, &target, &a.grant, a.connection,
            a.expires_at, directory, NULL) ||
        redp2p_enrollment_open(&cb, &target, &b.grant, b.connection,
            b.expires_at, other_directory, NULL) ||
        pa.expires_at != a.expires_at || ca.expires_at != a.expires_at)
        goto done;
    redp2p_enrollment *steps[] = {&pa, &ca, &ca, &pa, &pa, &ca, &ca,
        &pb, &cb, &cb, &pb, &pb, &cb, &cb};
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); ++i)
        if (redp2p_enrollment_service(steps[i]) != KC_REDP2P_NOT_FOUND)
            goto done;
    if (!pa.remote || !pb.remote || !strcmp(pa.remote, pb.remote)) goto done;
    if (!scenario) {
        redp2p_stun_credential credential = {0};
        unsigned duration;
        int suspended = redp2p_index_stun_authorize(&target, &pub.grant,
            &credential);
        redp2p_index_stun_clear(&credential);
        if (suspended || redp2p_signal_take(&target, &pub.grant,
            a.connection, &body, &length) != KC_REDP2P_EBUSY ||
            body || length ||
            redp2p_enrollment_service(&pa) != KC_REDP2P_NOT_FOUND ||
            !pa.remote || redp2p_enrollment_ready(&pa) ||
            redp2p_candidates_activate(&target, &pub.grant, pub.direct,
                &pub.registration, a.expires_at, &duration))
            goto done;
    }
    if (scenario == 1) {
        if (redp2p_signal_take(&target, &pub.grant, a.connection,
            &body, &length) || length <= 2 + strlen(reg.id) + 32)
            goto done;
        if (redp2p_signal_post(&target, &a.grant, b.connection,
            body, length) != KC_REDP2P_EAUTH ||
            redp2p_signal_post(&target, &a.grant, a.connection,
                body, length)) goto done;
        void *original = NULL;
        size_t n = 0;
        if (redp2p_signal_take(&target, &pub.grant, b.connection,
            &original, &n)) {
            kc_pact_free(original);
            goto done;
        }
        kc_pact_free(original);
        memcpy((uint8_t *)body + 2 + strlen(reg.id), b.connection, 32);
        strcpy(retired, pb.remote);
        if (redp2p_signal_post(&target, &b.grant, b.connection,
            body, length) ||
            redp2p_enrollment_service(&pb) != KC_REDP2P_EAUTH ||
            pb.remote || !kc_pact_revoke(publisher, retired))
            goto done;
    } else if (scenario == 2) {
        strcpy(retired, pb.remote);
        pb.expires_at = 0;
        if (redp2p_enrollment_service(&pb) != KC_REDP2P_ETIMEOUT ||
            pb.remote || !kc_pact_revoke(publisher, retired)) goto done;
    } else {
        if (!finish_peer_enrollment(&pb, &cb) ||
            !peer_message(&pb, &cb) || !peer_message(&cb, &pb)) goto done;
    }
    if (!finish_peer_enrollment(&pa, &ca) ||
        !peer_message(&pa, &ca) || !peer_message(&ca, &pa)) goto done;
    if (scenario == 4 && !routes_check(&pa, &ca)) goto done;
    if (scenario == 7 && !pending_abuse_check(&ca, &pa)) goto done;
#ifdef REDP2P_TEST_ENTROPY_WRAP
    if (scenario == 6 && !entropy_check(&pa, &ca)) goto done;
#endif
    if (scenario == 5 &&
        !secure_sessions_check(&pa, &pb, &ca, &cb, &pub, &a, &b))
        goto done;
    if (scenario == 3) {
        if (fixture_rendezvous_close(&a) || fixture_rendezvous_close(&b) ||
            !records_check(&pa, &ca, &cb)) goto done;
    }
    if (!scenario) {
        char p_uid[KC_PACT_UID_SIZE + 1], c_uid[KC_PACT_UID_SIZE + 1];
        strcpy(p_uid, pb.remote);
        strcpy(c_uid, cb.remote);
        if (redp2p_enrollment_close(&pb) ||
            redp2p_enrollment_close(&cb) ||
            redp2p_store_get(publisher, REDP2P_STORE_PUBLISHER, p_uid,
                &(redp2p_contract){0}) ||
            redp2p_store_get(other, REDP2P_STORE_CONSUMER, c_uid,
                &(redp2p_contract){0}) ||
            !peer_message(&pa, &ca) || !peer_message(&ca, &pa) ||
            !peer_resume_check(&pa, &ca, &pub, &a, directory)) goto done;
    }
    ok = 1;
done:
    kc_pact_free(body);
    if (redp2p_enrollment_close(&pa)) ok = 0;
    if (redp2p_enrollment_close(&pb)) ok = 0;
    if (redp2p_enrollment_close(&ca)) ok = 0;
    if (redp2p_enrollment_close(&cb)) ok = 0;
    if (fixture_rendezvous_close(&a)) ok = 0;
    if (fixture_rendezvous_close(&b)) ok = 0;
    if (fixture_publication_close(&pub)) ok = 0;
    kc_pact_close(publisher);
    kc_pact_close(consumer);
    kc_pact_close(other);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Verify protected first contact, downgrade rejection and bound resume.
 * @return Nonzero on success.
 */
static int protected_enrollment_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_pact_t *publisher = NULL, *consumer = NULL;
    redp2p_index_target target;
    redp2p_publication pub = {0};
    redp2p_rendezvous pending = {0};
    redp2p_enrollment p = {0}, c = {0};
    redp2p_registration reg = {"enroll", KC_REDP2P_UDP, 12345, 1,
        {{REDP2P_HOST, 4, 12345, {10, 1, 2, 3}}}, 0};
    redp2p_pending_batch batch;
    char address[64], directory[4096];
    char saved_p[KC_PACT_UID_SIZE + 1] = {0};
    char saved_c[KC_PACT_UID_SIZE + 1] = {0};
    uint16_t port;
    int ok = 0, scenario = -1;
    opt.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "localhost:%u", (unsigned)port);
    if (redp2p_index_target_init(&target, address, 30000) ||
        !use_store("publisher") || kc_pact_init(&publisher) ||
        fixture_publication_open(&pub, &target, publisher, &reg, NULL) ||
        !use_store("consumer") || kc_pact_init(&consumer) ||
        redp2p_store_directory("redp2p-consumer", directory,
            sizeof(directory))) goto done;
    for (int i = 0; i < 8; ++i) {
        scenario = i;
        const char *ps = i == 7 ? NULL : "shared fixture";
        const char *cs = i == 0 || i == 6 ? NULL : i == 1 || i == 4 ?
            "wrong fixture" : "shared fixture";
        int success = i == 3 || i == 5;
        int altered = 0, provisional = 0;
        if (fixture_rendezvous_open(&pending, &target, consumer, reg.id, 0))
            goto done;
        pub.poll_at = 0;
        if (redp2p_publication_service(&pub, &batch) || batch.count != 1 ||
            redp2p_enrollment_open(&p, &target, &pub.grant,
                pending.connection, pending.expires_at, NULL, ps) ||
            redp2p_enrollment_open(&c, &target, &pending.grant,
                pending.connection, pending.expires_at, directory, cs))
            goto done;
        int pr = KC_REDP2P_NOT_FOUND, cr = KC_REDP2P_NOT_FOUND;
        for (unsigned step = 0; step < 24; ++step) {
            if (pr == KC_REDP2P_NOT_FOUND)
                pr = redp2p_enrollment_service(&p);
            if (pr < 0) break;
            if (i == 2 && !altered && p.binding_count == 2 && p.binding) {
                p.binding[p.binding_size - 1] ^= 1;
                altered = 1;
            }
            if (i == 3 && !provisional && p.binding_count == 2 &&
                p.remote && c.remote) {
                redp2p_contract pc, cc;
                if (redp2p_store_get(publisher, REDP2P_STORE_PUBLISHER,
                        p.remote, &pc) ||
                    redp2p_store_get(consumer, REDP2P_STORE_CONSUMER,
                        c.remote, &cc) ||
                    pc.phase != REDP2P_CONTRACT_AUTHENTICATING ||
                    cc.phase != REDP2P_CONTRACT_AUTHENTICATING ||
                    redp2p_store_commit(publisher, REDP2P_STORE_PUBLISHER,
                        p.remote) != KC_REDP2P_EAUTH ||
                    redp2p_store_commit(consumer, REDP2P_STORE_CONSUMER,
                        c.remote) != KC_REDP2P_EAUTH ||
                    redp2p_enrollment_ready(&p) ||
                    redp2p_enrollment_ready(&c)) goto done;
                provisional = 1;
            }
            if (cr == KC_REDP2P_NOT_FOUND)
                cr = redp2p_enrollment_service(&c);
            if (cr < 0 || (!pr && !cr)) break;
        }
        if (success) {
            if (pr || cr || !redp2p_enrollment_ready(&p) ||
                !redp2p_enrollment_ready(&c) || !peer_message(&p, &c) ||
                !peer_message(&c, &p)) goto done;
            if (i == 3) {
                if (!provisional) goto done;
                strcpy(saved_p, p.remote);
                strcpy(saved_c, c.remote);
            } else if (!p.resumed || !c.resumed ||
                strcmp(saved_p, p.remote) || strcmp(saved_c, c.remote))
                goto done;
        } else if ((pr != KC_REDP2P_EAUTH && cr != KC_REDP2P_EAUTH) ||
            redp2p_enrollment_ready(&p) || redp2p_enrollment_ready(&c) ||
            (i == 2 && !altered)) goto done;
        if (redp2p_enrollment_close(&p) || redp2p_enrollment_close(&c) ||
            fixture_rendezvous_close(&pending)) goto done;
        redp2p_contract *items = NULL;
        size_t count = 0, found = 0;
        if (redp2p_store_list(consumer, REDP2P_STORE_CONSUMER,
            &items, &count)) goto done;
        for (size_t n = 0; n < count; ++n)
            if (items[n].kind == REDP2P_CONTRACT_PEER) ++found;
        free(items);
        if (found != (size_t)(i >= 3)) goto done;
        items = NULL;
        found = count = 0;
        if (redp2p_store_list(publisher, REDP2P_STORE_PUBLISHER,
            &items, &count)) goto done;
        for (size_t n = 0; n < count; ++n)
            if (items[n].kind == REDP2P_CONTRACT_PEER) ++found;
        free(items);
        if (found != (size_t)(i >= 3)) goto done;
    }
    ok = 1;
done:
    if (redp2p_enrollment_close(&p)) ok = 0;
    if (redp2p_enrollment_close(&c)) ok = 0;
    if (fixture_rendezvous_close(&pending)) ok = 0;
    if (fixture_publication_close(&pub)) ok = 0;
    kc_pact_close(publisher);
    kc_pact_close(consumer);
    kc_redp2p_index_close(idx);
    if (!ok) fprintf(stderr, "protected enrollment scenario %d\n", scenario);
    return ok;
}

/**
 * Verify concurrent peer relationships and independent channel close.
 * @return Nonzero on success.
 */
static int enrollment_success_case(void) {
    return enrollment_case(0);
}

/**
 * Reject a substituted confirmation without consuming the other invitation.
 * @return Nonzero on success.
 */
static int enrollment_cross_case(void) {
    return enrollment_case(1);
}

/**
 * Reject a confirmation after its local invitation deadline.
 * @return Nonzero on success.
 */
static int enrollment_expiry_case(void) {
    return enrollment_case(2);
}

/**
 * Verify authenticated records survive index retirement and reject replay.
 * @return Nonzero on success.
 */
static int peer_records_case(void) {
    return enrollment_case(3);
}

/**
 * Measure protected challenge replies under lifetime quota exhaustion.
 * @return Nonzero on success.
 */
static int pending_abuse_case(void) {
    return enrollment_case(7);
}

/**
 * Verify mutual UDP reachability and authenticated source admission.
 * @return Nonzero on success.
 */
static int peer_route_case(void) {
    return enrollment_case(4);
}

#ifdef REDP2P_TEST_ENTROPY_WRAP
/**
 * Verify failure of OS challenge entropy in the actual linked artifact.
 * @return Nonzero on success.
 */
static int entropy_case(void) {
    return enrollment_case(6);
}
#endif

/**
 * Verify authenticated session dispatch for independent enrolled peers.
 * @return Nonzero on success.
 */
static int secure_sessions_case(void) {
    return enrollment_case(5);
}

typedef struct {
    size_t count;
    redp2p_udp_endpoint source;
    size_t size;
    uint8_t bytes[16];
    size_t charged;
} direct_result;

/**
 * Capture a raw datagram on the owning runtime.
 * @return void.
 */
static void capture_direct(const redp2p_udp_endpoint *source,
    const void *data, size_t size, void *context) {
    direct_result *result = context;
    ++result->count;
    result->source = *source;
    result->size = size;
    result->charged += size + REDP2P_PROBE_IP_OVERHEAD;
    if (size <= sizeof(result->bytes) && size)
        memcpy(result->bytes, data, size);
}

/**
 * Verify the index owns its UDP port and releases partial and closed state.
 * @return Nonzero on success.
 */
static int index_stun_lifecycle_case(void) {
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_index_options_t opt = {0};
    redp2p_direct *bound = NULL, *probe = NULL;
    redp2p_udp_endpoint local, mapped;
    uint16_t port;
    char authority[64];
    int ok = 0, silent = 0;
    if (!use_store("index") || fixture_named_index(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port) || !port ||
        redp2p_direct_open(&bound, "127.0.0.1", port, NULL, 0) !=
            KC_REDP2P_ENET || bound) goto done;
    snprintf(authority, sizeof(authority), "%s:%u", "127.0.0.1",
        (unsigned)port);
    if (redp2p_direct_open(&probe, "127.0.0.1", 0, authority, 100))
        goto done;
    for (unsigned i = 0; i < 200; ++i) {
        if (redp2p_direct_service(probe, NULL, NULL)) goto done;
        int status = redp2p_direct_mapping(probe, &mapped);
        if (status == KC_REDP2P_ETIMEOUT) {
            silent = 1;
            break;
        }
        if (status != KC_REDP2P_NOT_FOUND) goto done;
        pause_ms(10);
    }
    if (!silent) goto done;
    kc_redp2p_index_close(idx);
    idx = NULL;
    if (redp2p_direct_open(&bound, "127.0.0.1", port, NULL, 0) ||
        redp2p_direct_local(bound, &local)) goto done;
    opt.stun_bind_port = local.port;
    if (fixture_named_index(&idx, &opt) != KC_REDP2P_ENET || idx)
        goto done;
    redp2p_direct_close(bound);
    bound = NULL;
    if (fixture_named_index(&idx, &opt) ||
        redp2p_direct_open(&bound, "127.0.0.1", local.port, NULL, 0) !=
            KC_REDP2P_ENET || bound) goto done;
    kc_redp2p_index_close(idx);
    idx = NULL;
    ok = !redp2p_direct_open(&bound, "127.0.0.1", local.port, NULL, 0);
done:
    redp2p_direct_close(probe);
    redp2p_direct_close(bound);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Bind a raw IPv4 fixture socket for exact STUN datagram testing.
 * @return Bound socket or BAD_SOCKET.
 */
static test_socket stun_test_socket(uint16_t *port) {
    struct sockaddr_in address = {0};
#ifdef _WIN32
    int length = sizeof(address);
#else
    socklen_t length = sizeof(address);
#endif
    test_socket fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == BAD_SOCKET) return fd;
    address.sin_family = AF_INET;
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) ||
        getsockname(fd, (struct sockaddr *)&address, &length)) {
        close_socket(fd);
        return BAD_SOCKET;
    }
    *port = ntohs(address.sin_port);
    return fd;
}

/**
 * Restrict a raw fixture socket to the advertised index UDP endpoint.
 * @return Nonzero on success.
 */
static int stun_test_connect(test_socket fd,
    const redp2p_stun_credential *credential) {
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons(credential->port);
    return inet_pton(AF_INET, credential->host, &address.sin_addr) == 1 &&
        !connect(fd, (struct sockaddr *)&address, sizeof(address));
}

/**
 * Encode an exact authenticated Binding with caller-controlled identity.
 * @return Nonzero on success.
 */
static int stun_test_packet(const redp2p_stun_credential *credential,
    const uint8_t key[32], uint8_t transaction, uint8_t wire[512],
    size_t *size) {
    kc_stun_attribute_t user = {KC_STUN_USERNAME, credential->username, 32};
    kc_stun_message_t message = {0};
    kc_stun_credentials_t auth = {credential->username, key, 32,
        KC_STUN_HMAC_SHA256};
    message.type = KC_STUN_REQUEST;
    message.transaction_id[0] = transaction;
    message.attributes = &user;
    message.attribute_count = 1;
    *size = 512;
    return !kc_stun_encode(&message, &auth, wire, size);
}

/**
 * Receive one bounded STUN datagram without automatic retries.
 * @return One for a reply, zero for silence, or minus one for an error.
 */
static int stun_test_receive(test_socket fd, size_t size,
    uint8_t reply[512], size_t *length, unsigned wait_ms) {
    *length = 0;
    fd_set read_set;
    FD_ZERO(&read_set);
    FD_SET(fd, &read_set);
    struct timeval timeout = {0, (long)wait_ms * 1000};
#ifdef _WIN32
    int ready = select(0, &read_set, NULL, NULL, &timeout);
#else
    int ready = select(fd + 1, &read_set, NULL, NULL, &timeout);
#endif
    if (ready <= 0) return ready;
    int n = (int)recv(fd, (char *)reply, 512, 0);
    if (n <= 0 || (size_t)n > size) return -1;
    *length = (size_t)n;
    return 1;
}

/**
 * Send one datagram and expect a reply or bounded silence without retries.
 * @return Nonzero for the expected transport outcome.
 */
static int stun_test_exchange(test_socket fd, const uint8_t *wire,
    size_t size, uint8_t reply[512], size_t *length, int expected) {
    *length = 0;
    if (send(fd, (const char *)wire, (int)size, 0) != (int)size) return 0;
    return stun_test_receive(fd, size, reply, length,
        expected ? 750 : 150) == expected;
}

/**
 * Verify an exact successful response and collect its observed candidate.
 * @return Nonzero for a signed and correlated response.
 */
static int stun_test_mapping(const redp2p_stun_credential *credential,
    const uint8_t *request, const uint8_t *reply, size_t length,
    redp2p_registration *reg) {
    kc_stun_message_t message = {0};
    redp2p_udp_endpoint endpoint = {0};
    if (kc_stun_verify_fingerprint(reply, length) ||
        kc_stun_verify_integrity(reply, length, credential->key, 32) ||
        kc_stun_decode(reply, length, &message)) return 0;
    int ok = message.type == KC_STUN_SUCCESS_RESPONSE &&
        kc_stun_transaction_matches(&message, request + 8) &&
        message.attribute_count == 3 &&
        message.attributes[0].type == KC_STUN_XOR_MAPPED_ADDRESS &&
        message.attributes[1].type == KC_STUN_MESSAGE_INTEGRITY_SHA256 &&
        !kc_stun_decode_mapped(&message.attributes[0],
            message.transaction_id, endpoint.host, sizeof(endpoint.host),
            &endpoint.port) && endpoint.port == reg->port;
    kc_stun_message_free(&message);
    if (!ok) return 0;
    reg->count = 0;
    memset(reg->candidates, 0, sizeof(reg->candidates));
    return !redp2p_candidate_add(reg, &endpoint, REDP2P_REFLEXIVE);
}

/**
 * Check scoped STUN credentials, exact replay, rotation and revocation.
 * @return Nonzero on success.
 */
static int index_stun_security_case(void) {
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_index_options_t opt = {0};
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_index_grant a = {0}, b = {0};
    redp2p_stun_credential first = {0}, second = {0}, rotated = {0};
    redp2p_registration ra = {"stuna", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_registration rb = {"stunb", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_registration found;
    test_socket sa = BAD_SOCKET, sb = BAD_SOCKET;
    uint8_t wire[512], reply[512], cached[512];
    size_t size, length, cached_size;
    unsigned duration;
    uint16_t port;
    char address[64];
    void *body = NULL;
    int ok = 0;
    opt.tls = &identity;
    opt.stun_pow_effort = 1;
    if (!use_store("index") ||
        fixture_named_index(&idx, &opt) != KC_REDP2P_EINVAL || idx)
        goto done;
    opt.stun_pow_effort = 2;
    if (fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost",
        (unsigned)port);
    sa = stun_test_socket(&ra.port);
    sb = stun_test_socket(&rb.port);
    if (sa == BAD_SOCKET || sb == BAD_SOCKET ||
        redp2p_index_target_init(&target, address, 5000) ||
        !use_store("client") || kc_pact_init(&trust) ||
        redp2p_index_enroll(&target, trust, &ra, "", "fixture", &a) ||
        redp2p_index_enroll(&target, trust, &rb, "", "fixture", &b) ||
        redp2p_index_stun_authorize(&target, &a, &first) ||
        redp2p_index_stun_authorize(&target, &b, &second) ||
        a.stun_generation != 1 || b.stun_generation != 1 ||
        !strcmp(first.username, second.username) ||
        !memcmp(first.key, second.key, sizeof(first.key)) ||
        !stun_test_connect(sa, &first) || !stun_test_connect(sb, &second) ||
        redp2p_index_activate(&target, &a, &ra, &duration) !=
            KC_REDP2P_EAUTH ||
        !stun_test_packet(&first, second.key, 1, wire, &size) ||
        !stun_test_exchange(sa, wire, size, reply, &length, 0) ||
        !stun_test_packet(&first, first.key, 2, wire, &size) ||
        !stun_test_exchange(sa, wire, size, cached, &cached_size, 1) ||
        !stun_test_mapping(&first, wire, cached, cached_size, &ra) ||
        !stun_test_exchange(sa, wire, size, reply, &length, 1) ||
        length != cached_size || memcmp(reply, cached, length) ||
        !stun_test_exchange(sb, wire, size, reply, &length, 0) ||
        redp2p_discover(&target, ra.id, 0, &found) != KC_REDP2P_NOT_FOUND ||
        redp2p_index_activate(&target, &a, &ra, &duration) ||
        !publication_visible(&target, &ra)) goto done;
    redp2p_registration arbitrary = ra;
    uint8_t candidate_wire[REDP2P_INTENT_MAX];
    size_t candidate_size;
    redp2p_udp_endpoint third_party = {"198.51.100.99", ra.port};
    if (redp2p_candidate_add(&arbitrary, &third_party, REDP2P_HOST) ||
        redp2p_index_activate(&target, &a, &arbitrary, &duration) !=
            KC_REDP2P_EAUTH ||
        redp2p_registration_encode(&arbitrary, candidate_wire,
            sizeof(candidate_wire), &candidate_size) ||
        redp2p_index_command(&target, &a, REDP2P_OP_HEARTBEAT, "",
            candidate_wire, candidate_size, &body, &length) != KC_REDP2P_EAUTH ||
        !publication_visible(&target, &ra)) goto done;
    kc_pact_free(body);
    body = NULL;
    arbitrary = ra;
    redp2p_udp_endpoint wrong_port = {"10.254.253.252",
        ra.port == 65535 ? 65534 : (uint16_t)(ra.port + 1)};
    if (redp2p_candidate_add(&arbitrary, &wrong_port, REDP2P_HOST) ||
        redp2p_index_activate(&target, &a, &arbitrary, &duration) !=
            KC_REDP2P_EAUTH) goto done;
    arbitrary = ra;
    third_party.port = ra.candidates[0].port;
    if (redp2p_candidate_add(&arbitrary, &third_party, REDP2P_REFLEXIVE) ||
        redp2p_index_activate(&target, &a, &arbitrary, &duration)
            != KC_REDP2P_EAUTH ||
        !publication_visible(&target, &ra)) goto done;
    redp2p_registration forged = ra;
    strcpy(forged.id, rb.id);
    forged.port = rb.port;
    if (redp2p_index_activate(&target, &b, &forged, &duration) !=
        KC_REDP2P_EAUTH ||
        redp2p_index_stun_authorize(&target, &a, &rotated) ||
        a.stun_generation != 2 || !strcmp(first.username, rotated.username) ||
        !memcmp(first.key, rotated.key, sizeof(first.key)) ||
        redp2p_discover(&target, ra.id, 0, &found) != KC_REDP2P_NOT_FOUND ||
        redp2p_index_activate(&target, &a, &ra, &duration) !=
            KC_REDP2P_EAUTH ||
        !stun_test_exchange(sa, wire, size, reply, &length, 0) ||
        !stun_test_packet(&rotated, rotated.key, 2, wire, &size) ||
        !stun_test_exchange(sa, wire, size, reply, &length, 1) ||
        !stun_test_mapping(&rotated, wire, reply, length, &ra) ||
        redp2p_index_activate(&target, &a, &ra, &duration) ||
        !publication_visible(&target, &ra) ||
        redp2p_index_command(&target, &a, REDP2P_OP_DEREGISTER, "",
            NULL, 0, &body, &length) || length ||
        !stun_test_exchange(sa, wire, size, reply, &length, 0) ||
        redp2p_discover(&target, ra.id, 0, &found) != KC_REDP2P_NOT_FOUND ||
        !stun_test_packet(&second, second.key, 2, wire, &size) ||
        !stun_test_exchange(sb, wire, size, reply, &length, 1) ||
        !stun_test_mapping(&second, wire, reply, length, &rb) ||
        redp2p_index_activate(&target, &b, &rb, &duration) ||
        !publication_visible(&target, &rb)) goto done;
    ok = 1;
done:
    kc_pact_free(body);
    redp2p_index_stun_clear(&first);
    redp2p_index_stun_clear(&second);
    redp2p_index_stun_clear(&rotated);
    if (redp2p_index_grant_close(&a)) ok = 0;
    if (redp2p_index_grant_close(&b)) ok = 0;
    if (sa != BAD_SOCKET) close_socket(sa);
    if (sb != BAD_SOCKET) close_socket(sb);
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}

#ifdef REDP2P_TEST_ENTROPY_WRAP
/**
 * Reject one credential operation at the selected native entropy read.
 * @return Nonzero when no generation, lifetime or credential is published.
 */
static int stun_entropy_rejected(const redp2p_index_target *target,
    redp2p_index_grant *grant, unsigned bytes, unsigned mode) {
    redp2p_stun_credential credential;
    uint64_t generation = grant->stun_generation;
    uint64_t expiry = grant->stun_expires_at, renewal = grant->stun_renew_at;
    memset(&credential, 0xff, sizeof(credential));
    atomic_store(&stun_entropy_calls, 0);
    atomic_store(&stun_entropy_fault, bytes * 4 + mode);
    int rc = redp2p_index_stun_authorize(target, grant, &credential);
    atomic_store(&stun_entropy_fault, 0);
    const uint8_t *data = (const uint8_t *)&credential;
    for (size_t i = 0; i < sizeof(credential); ++i)
        if (data[i]) return 0;
    return rc == KC_REDP2P_ENET && atomic_load(&stun_entropy_calls) == 1 &&
        grant->stun_generation == generation &&
        grant->stun_expires_at == expiry && grant->stun_renew_at == renewal;
}

/**
 * Reject failed credential issuance and preserve state on failed rotation.
 * @return Nonzero on success.
 */
static int index_stun_entropy_case(void) {
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_index_options_t opt = {0};
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_index_grant grant = {0};
    redp2p_stun_credential credential = {0}, rotated = {0};
    redp2p_registration reg = {"stunentropy", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_registration found;
    test_socket fd = BAD_SOCKET;
    uint8_t wire[512], reply[512], cached[512];
    size_t size, length, cached_size;
    unsigned duration;
    uint16_t port;
    char address[64];
    int ok = 0;
    opt.tls = &identity;
    fd = stun_test_socket(&reg.port);
    if (fd == BAD_SOCKET || !use_store("index") ||
        fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost",
        (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000) ||
        !use_store("client") || kc_pact_init(&trust) ||
        redp2p_index_enroll(&target, trust, &reg, "", "fixture", &grant) ||
        !stun_entropy_rejected(&target, &grant, 16, 1) ||
        !stun_entropy_rejected(&target, &grant, 32, 1) ||
        redp2p_discover(&target, reg.id, 0, &found) != KC_REDP2P_NOT_FOUND)
        goto done;
#ifndef _WIN32
    if (!stun_entropy_rejected(&target, &grant, 16, 2) ||
        !stun_entropy_rejected(&target, &grant, 32, 2)) goto done;
#endif
    if (redp2p_index_stun_authorize(&target, &grant, &credential) ||
        grant.stun_generation != 1 || !stun_test_connect(fd, &credential) ||
        !stun_test_packet(&credential, credential.key, 1, wire, &size) ||
        !stun_test_exchange(fd, wire, size, cached, &cached_size, 1) ||
        !stun_test_mapping(&credential, wire, cached, cached_size, &reg) ||
        redp2p_index_activate(&target, &grant, &reg, &duration) ||
        !publication_visible(&target, &reg) ||
        !stun_entropy_rejected(&target, &grant, 32, 1) ||
        !publication_visible(&target, &reg) ||
        !stun_test_exchange(fd, wire, size, reply, &length, 1) ||
        length != cached_size || memcmp(reply, cached, length) ||
        redp2p_index_stun_authorize(&target, &grant, &rotated) ||
        grant.stun_generation != 2 ||
        !stun_test_exchange(fd, wire, size, reply, &length, 0) ||
        !stun_test_packet(&rotated, rotated.key, 1, wire, &size) ||
        !stun_test_exchange(fd, wire, size, reply, &length, 1) ||
        !stun_test_mapping(&rotated, wire, reply, length, &reg) ||
        redp2p_index_activate(&target, &grant, &reg, &duration) ||
        !publication_visible(&target, &reg)) goto done;
    ok = 1;
done:
    atomic_store(&stun_entropy_fault, 0);
    redp2p_index_stun_clear(&credential);
    redp2p_index_stun_clear(&rotated);
    if (redp2p_index_grant_close(&grant)) ok = 0;
    if (fd != BAD_SOCKET) close_socket(fd);
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}
#endif

/**
 * Exercise the credential burst, transaction capacity and rotation reset.
 * @return Nonzero on success.
 */
static int index_stun_capacity_case(void) {
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_index_options_t opt = {0};
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_index_grant grant = {0};
    redp2p_stun_credential credential = {0};
    redp2p_registration reg = {"stunlimit", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    test_socket fd = BAD_SOCKET;
    uint8_t wire[512], reply[512], cached[512], first[512];
    size_t size, length, cached_size, first_size;
    uint16_t port;
    char address[64];
    unsigned duration, replies = 0;
    int ok = 0;
    opt.tls = &identity;
    fd = stun_test_socket(&reg.port);
    if (fd == BAD_SOCKET || !use_store("index") ||
        fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost",
        (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000) ||
        !use_store("client") || kc_pact_init(&trust) ||
        redp2p_index_enroll(&target, trust, &reg, "", "fixture", &grant) ||
        redp2p_index_stun_authorize(&target, &grant, &credential) ||
        !stun_test_connect(fd, &credential) ||
        !stun_test_packet(&credential, credential.key, 1, first,
            &first_size) ||
        !stun_test_exchange(fd, first, first_size, cached, &cached_size, 1) ||
        !stun_test_mapping(&credential, first, cached, cached_size, &reg) ||
        redp2p_index_activate(&target, &grant, &reg, &duration)) goto done;
    uint64_t start = fixture_now();
    for (unsigned i = 0; i < 16; ++i)
        if (send(fd, (const char *)first, (int)first_size, 0) !=
            (int)first_size) goto done;
    for (unsigned i = 0; i < 16; ++i) {
        int rc = stun_test_receive(fd, first_size, reply, &length, 150);
        if (!rc) break;
        if (rc != 1 || length != cached_size ||
            memcmp(reply, cached, length)) goto done;
        ++replies;
    }
    uint64_t elapsed = fixture_now() - start;
    if (!replies || replies == 16 || replies > 8 + elapsed / 250)
        goto done;
    for (unsigned i = 2; i <= 32; ++i) {
        pause_ms(260);
        if (!stun_test_packet(&credential, credential.key, (uint8_t)i,
            wire, &size) ||
            !stun_test_exchange(fd, wire, size, reply, &length, 1) ||
            !stun_test_mapping(&credential, wire, reply, length, &reg))
            goto done;
    }
    pause_ms(260);
    if (!stun_test_packet(&credential, credential.key, 33, wire, &size) ||
        !stun_test_exchange(fd, wire, size, reply, &length, 0)) goto done;
    pause_ms(260);
    if (!stun_test_exchange(fd, first, first_size, reply, &length, 1) ||
        length != cached_size || memcmp(reply, cached, length) ||
        !publication_visible(&target, &reg) ||
        redp2p_index_stun_authorize(&target, &grant, &credential) ||
        grant.stun_generation != 2 ||
        !stun_test_packet(&credential, credential.key, 33, wire, &size) ||
        !stun_test_exchange(fd, wire, size, reply, &length, 1) ||
        !stun_test_mapping(&credential, wire, reply, length, &reg) ||
        redp2p_index_activate(&target, &grant, &reg, &duration) ||
        !publication_visible(&target, &reg)) goto done;
    ok = 1;
done:
    redp2p_index_stun_clear(&credential);
    if (redp2p_index_grant_close(&grant)) ok = 0;
    if (fd != BAD_SOCKET) close_socket(fd);
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Exercise global traffic admission including unauthenticated datagrams.
 * @return Nonzero when burst exhaustion and refill match policy.
 */
static int stun_global_rate(redp2p_stun_rate *rate) {
    redp2p_stun_admission admission;
    uint64_t now = 1000;
    for (unsigned i = 0; i < 512; ++i)
        if (!redp2p_stun_rate_begin(rate, "192.0.2.1", 1, now,
            &admission) || admission.known || !admission.available)
            return 0;
    if (redp2p_stun_rate_begin(rate, "192.0.2.2", 2, now, &admission) ||
        redp2p_stun_rate_begin(rate, "192.0.2.2", 2, now + 3, &admission) ||
        !redp2p_stun_rate_begin(rate, "192.0.2.2", 2, now + 4, &admission) ||
        redp2p_stun_rate_begin(rate, "192.0.2.2", 2, now + 4, &admission))
        return 0;
    for (size_t i = 0; i < REDP2P_STUN_SOURCE_MAX; ++i)
        if (rate->sources[i].host[0]) return 0;
    return 1;
}

/**
 * Exercise a shared source budget independently of ports and credentials.
 * @return Nonzero when source limits and refill match policy.
 */
static int stun_source_rate(redp2p_stun_rate *rate) {
    redp2p_stun_admission admission;
    redp2p_bucket credential = {0};
    const char *host = "192.0.2.1";
    uint64_t now = 1000;
    if (!redp2p_stun_rate_begin(rate, host, 1, now, &admission) ||
        !redp2p_stun_rate_accept(&admission, &credential, host, now))
        return 0;
    for (unsigned i = 1; i < 32; ++i)
        if (!redp2p_stun_rate_begin(rate, host, (uint16_t)(i + 1), now,
            &admission) || !admission.known) return 0;
    if (redp2p_stun_rate_begin(rate, host, 99, now, &admission) ||
        redp2p_stun_rate_begin(rate, host, 99, now + 62, &admission) ||
        !redp2p_stun_rate_begin(rate, host, 99, now + 63, &admission) ||
        redp2p_stun_rate_begin(rate, host, 99, now + 63, &admission))
        return 0;
    return redp2p_stun_rate_begin(rate, "192.0.2.2", 99, now + 63,
        &admission) && !admission.known && admission.available;
}

/**
 * Fill the source table without waiting for real clock time.
 * @return Nonzero when live entries survive exhaustion and expire in order.
 */
static int stun_source_capacity(redp2p_stun_rate *rate) {
    redp2p_stun_admission admission;
    uint64_t now = 1000;
    char host[48];
    for (unsigned i = 0; i < REDP2P_STUN_SOURCE_MAX; ++i) {
        redp2p_bucket credential = {0};
        snprintf(host, sizeof(host), "%s.%u.%u", "10.0", i / 256, i % 256);
        if (!redp2p_stun_rate_begin(rate, host, 1, now, &admission) ||
            admission.known || !admission.available ||
            !redp2p_stun_rate_accept(&admission, &credential, host, now))
            return 0;
        now += 4;
    }
    redp2p_bucket credential = {0};
    if (!redp2p_stun_rate_begin(rate, "192.0.2.1", 1, now, &admission) ||
        admission.known || admission.available ||
        redp2p_stun_rate_accept(&admission, &credential, "192.0.2.1", now))
        return 0;
    if (!redp2p_stun_rate_begin(rate, "10.0.0.1", 2, now, &admission) ||
        !admission.known) return 0;
    now = 61000;
    return redp2p_stun_rate_begin(rate, "192.0.2.1", 1, now,
        &admission) && !admission.known && admission.available &&
        !strcmp(admission.available->host, "10.0.0.0") &&
        redp2p_stun_rate_accept(&admission, &credential, "192.0.2.1", now);
}

/**
 * Verify production rate admission using deterministic monotonic timestamps.
 * @return Nonzero on success.
 */
static int index_stun_rate_case(void) {
    redp2p_stun_rate *rate = calloc(1, sizeof(*rate));
    if (!rate) return 0;
    int ok = stun_global_rate(rate);
    memset(rate, 0, sizeof(*rate));
    if (ok) ok = stun_source_rate(rate);
    memset(rate, 0, sizeof(*rate));
    if (ok) ok = stun_source_capacity(rate);
    free(rate);
    return ok;
}

/**
 * Verify exact retries of the private STUN control and Binding exchanges.
 * @return Nonzero on success.
 */
static int index_stun_loss_case(void) {
    const char *trusted[] = {"127.0.0.1"};
    kc_redp2p_index_options_t opt = {0}, proxy = {0};
    kc_redp2p_index_t *idx = NULL;
    redp2p_listener *terminator = NULL;
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_index_grant grant = {0};
    redp2p_stun_credential first = {0}, next = {0};
    redp2p_registration reg = {"stunretry", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_registration found;
    loss_fixture fixture = {0};
    test_socket fd = BAD_SOCKET;
    uint8_t wire[512], reply[512], lost[512];
    size_t size, length, lost_size;
    unsigned duration;
    uint16_t port;
    char address[64];
    void *body = NULL;
    int ok = 0;
    atomic_init(&fixture.armed, 0);
    atomic_init(&fixture.attempts, 0);
    atomic_init(&fixture.finished, 0);
    atomic_init(&fixture.failure, 0);
    opt.public_url = "https://localhost";
    opt.trusted_proxies = trusted;
    opt.trusted_proxy_count = 1;
    proxy.tls = &identity;
    fd = stun_test_socket(&reg.port);
    if (fd == BAD_SOCKET || !use_store("index") ||
        fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &fixture.backend.port) ||
        redp2p_listener_open(&terminator, &port, &proxy, loss_forward,
            &fixture) || !use_store("client") || kc_pact_init(&trust))
        goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost",
        (unsigned)port);
    if (redp2p_index_target_init(&target, address, LOSS_TIMEOUT_MS) ||
        redp2p_index_enroll(&target, trust, &reg, "", "fixture", &grant))
        goto done;
    loss_arm(&fixture, REDP2P_OP_STUN_AUTHORIZE, REDP2P_FLAG_CONTROL, 1, 0);
    if (redp2p_index_stun_authorize(&target, &grant, &first) ||
        !loss_check(&fixture, 2) || grant.stun_generation != 1 ||
        !stun_test_connect(fd, &first) ||
        !stun_test_packet(&first, first.key, 1, wire, &size) ||
        !stun_test_exchange(fd, wire, size, lost, &lost_size, 1) ||
        !stun_test_exchange(fd, wire, size, reply, &length, 1) ||
        length != lost_size || memcmp(reply, lost, length) ||
        !stun_test_mapping(&first, wire, reply, length, &reg) ||
        redp2p_discover(&target, reg.id, 0, &found) != KC_REDP2P_NOT_FOUND)
        goto done;
    loss_arm(&fixture, REDP2P_OP_ACTIVATE, REDP2P_FLAG_CONTROL, 1, 0);
    if (redp2p_index_activate(&target, &grant, &reg, &duration) ||
        !loss_check(&fixture, 2) || !publication_visible(&target, &reg))
        goto done;
    loss_arm(&fixture, REDP2P_OP_STUN_CHALLENGE, REDP2P_FLAG_CONTROL, 1, 0);
    if (redp2p_index_stun_authorize(&target, &grant, &next) ||
        !loss_check(&fixture, 2) || grant.stun_generation != 2 ||
        !strcmp(first.username, next.username) ||
        redp2p_discover(&target, reg.id, 0, &found) != KC_REDP2P_NOT_FOUND ||
        !stun_test_exchange(fd, wire, size, reply, &length, 0) ||
        !stun_test_packet(&next, next.key, 1, wire, &size) ||
        !stun_test_exchange(fd, wire, size, reply, &length, 1) ||
        !stun_test_mapping(&next, wire, reply, length, &reg) ||
        redp2p_index_activate(&target, &grant, &reg, &duration) ||
        !publication_visible(&target, &reg)) goto done;
    redp2p_index_stun_clear(&first);
    loss_arm(&fixture, REDP2P_OP_STUN_AUTHORIZE, REDP2P_FLAG_CONTROL, 1, 0);
    if (redp2p_index_stun_authorize(&target, &grant, &first) ||
        !loss_check(&fixture, 2) || grant.stun_generation != 3 ||
        !strcmp(first.username, next.username) ||
        !stun_test_exchange(fd, wire, size, reply, &length, 0) ||
        !stun_test_packet(&first, first.key, 1, wire, &size) ||
        !stun_test_exchange(fd, wire, size, reply, &length, 1) ||
        !stun_test_mapping(&first, wire, reply, length, &reg) ||
        redp2p_index_activate(&target, &grant, &reg, &duration) ||
        !publication_visible(&target, &reg)) goto done;
    loss_arm(&fixture, REDP2P_OP_STUN_AUTHORIZE, REDP2P_FLAG_CONTROL, 2, 0);
    int status = redp2p_index_stun_authorize(&target, &grant, &next);
    if (!transport_failed(status) || !loss_check(&fixture, 2) ||
        grant.stun_generation != 3 ||
        redp2p_discover(&target, reg.id, 0, &found) != KC_REDP2P_NOT_FOUND ||
        !stun_test_exchange(fd, wire, size, reply, &length, 0))
        goto done;
    const uint8_t *secret = (const uint8_t *)&next;
    for (size_t i = 0; i < sizeof(next); ++i)
        if (secret[i]) goto done;
    if (redp2p_index_command(&target, &grant, REDP2P_OP_DEREGISTER, "",
        NULL, 0, &body, &length) || length ||
        redp2p_discover(&target, reg.id, 0, &found) != KC_REDP2P_NOT_FOUND)
        goto done;
    ok = 1;
done:
    kc_pact_free(body);
    redp2p_index_stun_clear(&first);
    redp2p_index_stun_clear(&next);
    if (redp2p_index_grant_close(&grant)) ok = 0;
    if (fd != BAD_SOCKET) close_socket(fd);
    kc_pact_close(trust);
    redp2p_listener_close(terminator);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Verify bounded pending delivery without accepting suspended work.
 * @return Nonzero for distinct active slots not delivered previously.
 */
static int pending_batch_check(const redp2p_pending_batch *batch,
    char ids[6][33], unsigned *seen, size_t expected) {
    if (batch->count != expected) return 0;
    for (size_t i = 0; i < batch->count; ++i) {
        unsigned j;
        for (j = 0; j < 5; ++j)
            if (!strcmp(batch->ids[i], ids[j])) break;
        if (j == 5 || (*seen & (1u << j))) return 0;
        *seen |= 1u << j;
    }
    return 1;
}

/**
 * Exercise publisher polling, suspension, reactivation and grant cleanup.
 * @return Nonzero on success.
 */
static int publication_pending_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_publication pub = {0};
    redp2p_sessions *sessions = NULL;
    redp2p_connection blocked = {0};
    redp2p_index_grant consumers[6] = {0};
    redp2p_direct *direct[4] = {0};
    redp2p_stun_credential consumer = {0}, rotation = {0};
    redp2p_registration reg = {"pending", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_registration snapshot, found;
    redp2p_pending_batch batch;
    redp2p_udp_endpoint mapping;
    char address[64], ids[6][33];
    uint8_t wire[512], reply[512];
    size_t size, length;
    void *body = NULL;
    test_socket fd = BAD_SOCKET;
    uint16_t port;
    unsigned seen = 0, duration;
    int ok = 0;
    opt.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost",
        (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000) ||
        !use_store("client") || kc_pact_init(&trust) ||
        fixture_publication_open(&pub, &target, trust, &reg, NULL) ||
        redp2p_sessions_open(&sessions, pub.direct,
            REDP2P_SESSION_PUBLISHER, 1)) goto done;
    for (unsigned i = 0; i < 6; ++i) {
        snprintf(ids[i], sizeof(ids[i]), "%032x", i + 1);
        snapshot = reg;
        if (i == 4) {
            snapshot.count = 0;
            memset(snapshot.candidates, 0, sizeof(snapshot.candidates));
            fd = stun_test_socket(&snapshot.port);
            if (fd == BAD_SOCKET) goto done;
        }
        if (redp2p_index_enroll(&target, trust, &snapshot, ids[i], NULL,
            &consumers[i])) goto done;
        if (i < 4 && fixture_map(&target, &consumers[i], &direct[i],
            &snapshot)) goto done;
        if (i == 4 &&
            (redp2p_index_stun_authorize(&target, &consumers[i], &consumer) ||
            !stun_test_connect(fd, &consumer) ||
            !stun_test_packet(&consumer, consumer.key, 1, wire, &size) ||
            !stun_test_exchange(fd, wire, size, reply, &length, 1) ||
            !stun_test_mapping(&consumer, wire, reply, length, &snapshot) ||
            redp2p_index_activate(&target, &consumers[i], &snapshot,
                &duration))) goto done;
    }
    pub.poll_at = 0;
    if (redp2p_publication_service(&pub, &batch) ||
        !pending_batch_check(&batch, ids, &seen, 4) ||
        redp2p_index_stun_authorize(&target, &pub.grant, &rotation))
        goto done;
    redp2p_direct_revoke(pub.direct);
    pub.stun_retry_at = UINT64_MAX;
    pub.poll_at = 0;
    if (redp2p_publication_service(&pub, &batch) || batch.count ||
        !pub.suspended ||
        redp2p_discover(&target, reg.id, 0, &found) != KC_REDP2P_NOT_FOUND ||
        redp2p_index_command(&target, &pub.grant, REDP2P_OP_PUNCH_POLL, "",
            NULL, 0, &body, &length) != KC_REDP2P_EAUTH ||
        redp2p_connection_publisher_open(&blocked, sessions, &pub, ids[0],
            fixture_now() + 5000, NULL) != KC_REDP2P_EBUSY ||
        redp2p_signal_cancel(&target, &pub.grant, ids[5])) goto done;
    kc_pact_free(body);
    body = NULL;
    pub.stun_retry_at = 0;
    if (redp2p_publication_service(&pub, &batch) ||
        !pending_batch_check(&batch, ids, &seen, 1) || seen != 31 ||
        !publication_visible(&target, &reg)) goto done;
    pub.poll_at = 0;
    if (redp2p_publication_service(&pub, &batch) || batch.count ||
        redp2p_index_stun_authorize(&target, &pub.grant, &rotation))
        goto done;
    redp2p_sessions_close(sessions);
    sessions = NULL;
    redp2p_direct *socket = pub.direct;
    int rc = redp2p_publication_close(&pub);
    if (!pub.direct) {
        int mapping_status = redp2p_direct_mapping(socket, &mapping);
        redp2p_direct_close(socket);
        if (mapping_status != KC_REDP2P_NOT_FOUND) goto done;
    }
    if (rc || pub.grant.remote || pub.direct ||
        redp2p_discover(&target, reg.id, 0, &found) != KC_REDP2P_NOT_FOUND ||
        !stun_test_packet(&consumer, consumer.key, 2, wire, &size) ||
        !stun_test_exchange(fd, wire, size, reply, &length, 0) ||
        redp2p_signal_cancel(&target, &consumers[4], ids[4]) !=
            KC_REDP2P_EAUTH ||
        fixture_publication_open(&pub, &target, trust, &reg, NULL) ||
        fixture_publication_close(&pub)) goto done;
    ok = 1;
done:
    kc_pact_free(body);
    redp2p_connection_close(&blocked);
    redp2p_sessions_close(sessions);
    redp2p_index_stun_clear(&consumer);
    redp2p_index_stun_clear(&rotation);
    for (unsigned i = 0; i < 4; ++i) redp2p_direct_close(direct[i]);
    for (unsigned i = 0; i < 6; ++i)
        if (redp2p_index_grant_close(&consumers[i])) ok = 0;
    if (fd != BAD_SOCKET) close_socket(fd);
    if (fixture_publication_close(&pub)) ok = 0;
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Verify strict binding, optional STUN and independent datagram destinations.
 * @return Nonzero on success.
 */
static int direct_bind_case(void) {
    redp2p_direct *a = NULL, *b = NULL, *c = NULL, *conflict = NULL;
    redp2p_udp_endpoint local, one, two, mapped;
    direct_result first = {0}, second = {0};
    int ok = 0;
    if (redp2p_direct_open(&a, "127.0.0.1", 0, NULL, 0) ||
        redp2p_direct_open(&b, "127.0.0.1", 0, NULL, 0) ||
        redp2p_direct_open(&c, "127.0.0.1", 0, NULL, 0) ||
        redp2p_direct_local(a, &local) ||
        redp2p_direct_local(b, &one) ||
        redp2p_direct_local(c, &two)) goto done;
    if (!local.port || local.port == one.port || one.port == two.port ||
        local.port == two.port ||
        redp2p_direct_open(&conflict, "127.0.0.1", local.port, NULL, 0)
            != KC_REDP2P_ENET || conflict ||
        redp2p_direct_mapping(a, &mapped) != KC_REDP2P_NOT_FOUND ||
        redp2p_direct_send(a, &one, "one", 3) ||
        redp2p_direct_send(a, &two, "two", 3) ||
        redp2p_direct_send(a, &one, "x", REDP2P_UDP_MAX + 1)
            != KC_REDP2P_ETOOBIG) goto done;
    for (unsigned i = 0; i < 200 && (!first.count || !second.count); ++i) {
        if (redp2p_direct_service(b, capture_direct, &first) ||
            redp2p_direct_service(c, capture_direct, &second)) goto done;
        pause_ms(10);
    }
    ok = first.count == 1 && second.count == 1 &&
        first.source.port == local.port && second.source.port == local.port &&
        first.size == 3 && second.size == 3 &&
        !memcmp(first.bytes, "one", 3) && !memcmp(second.bytes, "two", 3);
done:
    redp2p_direct_close(conflict);
    redp2p_direct_close(a);
    redp2p_direct_close(b);
    redp2p_direct_close(c);
    return ok;
}

typedef struct {
    size_t count;
    int failure;
} burst_result;

/**
 * Verify datagram ordering and contents after delayed owner service.
 * @return void.
 */
static void capture_burst(const redp2p_udp_endpoint *source,
    const void *data, size_t size, void *context) {
    burst_result *result = context;
    const uint8_t *bytes = data;
    if (!source->port || size != 256u ||
        bytes[0] != (uint8_t)result->count ||
        bytes[size - 1] != (uint8_t)result->count)
        result->failure = 1;
    ++result->count;
}

/**
 * Hold a full reliable-stream window before dispatch and preserve FIFO.
 * @return Nonzero on success.
 */
static int direct_burst_case(void) {
    redp2p_direct *sender = NULL, *receiver = NULL;
    redp2p_wake *wake = NULL;
    redp2p_udp_endpoint target;
    burst_result result = {0};
    uint8_t payload[256];
    int ok = 0;
    if (redp2p_wake_open(&wake) ||
        redp2p_direct_open(&sender, "127.0.0.1", 0, NULL, 0) ||
        redp2p_direct_open(&receiver, "127.0.0.1", 0, NULL, 0) ||
        redp2p_direct_local(receiver, &target)) goto done;
    redp2p_direct_set_wake(receiver, wake);
    for (unsigned i = 0; i < 192; ++i) {
        memset(payload, (int)i, sizeof(payload));
        if (redp2p_direct_send(sender, &target, payload, sizeof(payload)))
            goto done;
        if ((i + 1) % 32) continue;
        uint64_t deadline = fixture_now() + 2000;
        while (redp2p_direct_pending(receiver) < i + 1)
            if (redp2p_wake_wait(wake, deadline)) goto done;
    }
    if (redp2p_direct_pending(receiver) != 192 ||
        redp2p_direct_service_mapping(receiver) ||
        redp2p_direct_pending(receiver) != 192) goto done;
    int rc = redp2p_wake_wait(wake, fixture_now());
    if (rc != KC_REDP2P_OK && rc != KC_REDP2P_NOT_FOUND) goto done;
    if (redp2p_direct_service(receiver, capture_burst, &result) ||
        result.count != 128 || result.failure ||
        redp2p_direct_pending(receiver) != 64 ||
        redp2p_wake_wait(wake, fixture_now()) ||
        redp2p_direct_service(receiver, capture_burst, &result)) goto done;
    ok = result.count == 192 && !result.failure &&
        !redp2p_direct_pending(receiver) &&
        redp2p_wake_wait(wake, fixture_now()) == KC_REDP2P_NOT_FOUND;
done:
    redp2p_direct_close(sender);
    redp2p_direct_close(receiver);
    redp2p_wake_close(wake);
    return ok;
}

/**
 * Drive a real borrowed STUN transaction until its mapping is available.
 * @return Nonzero on success.
 */
static int wait_mapping(redp2p_direct *direct, redp2p_udp_endpoint *mapped,
    direct_result *unexpected) {
    for (unsigned i = 0; i < 300; ++i) {
        if (redp2p_direct_service(direct, capture_direct, unexpected))
            return 0;
        int status = redp2p_direct_mapping(direct, mapped);
        if (!status) return 1;
        if (status != KC_REDP2P_NOT_FOUND) return 0;
        pause_ms(10);
    }
    return 0;
}

/**
 * Verify mapping, refresh and data sends use the same real UDP source port.
 * @return Nonzero on success.
 */
static int direct_stun_case(void) {
    kc_stun_server_t *server = NULL;
    kc_stun_server_options_t options = {0};
    redp2p_direct *direct = NULL, *peer = NULL;
    redp2p_udp_endpoint local, mapped, refreshed, target;
    direct_result unexpected = {0}, received = {0};
    char authority[64];
    int ok = 0;
    options.host = "127.0.0.1";
    if (kc_stun_server(&server, &options)) goto done;
    snprintf(authority, sizeof(authority), "%s:%u", options.host,
        (unsigned)kc_stun_server_port(server));
    if (redp2p_direct_open(&direct, "127.0.0.1", 0, authority, 2000) ||
        redp2p_direct_open(&peer, "127.0.0.1", 0, NULL, 0) ||
        redp2p_direct_local(direct, &local) ||
        redp2p_direct_local(peer, &target) ||
        !wait_mapping(direct, &mapped, &unexpected) ||
        mapped.port != local.port || strcmp(mapped.host, local.host) ||
        redp2p_direct_keepalive(direct) ||
        redp2p_direct_refresh(direct, 2000) ||
        redp2p_direct_mapping(direct, &refreshed) != KC_REDP2P_NOT_FOUND ||
        !wait_mapping(direct, &refreshed, &unexpected) ||
        refreshed.port != mapped.port || strcmp(refreshed.host, mapped.host) ||
        redp2p_direct_send(direct, &target, "peer", 4)) goto done;
    for (unsigned i = 0; i < 200 && !received.count; ++i) {
        if (redp2p_direct_service(peer, capture_direct, &received)) goto done;
        pause_ms(10);
    }
    ok = !unexpected.count && received.count == 1 &&
        received.source.port == mapped.port && received.size == 4 &&
        !memcmp(received.bytes, "peer", 4);
done:
    redp2p_direct_close(peer);
    redp2p_direct_close(direct);
    kc_stun_server_close(server);
    return ok;
}

/**
 * Verify a failed mapping does not invalidate the bound UDP socket.
 * @return Nonzero on success.
 */
static int direct_stun_timeout_case(void) {
    redp2p_direct *sink = NULL, *direct = NULL;
    redp2p_udp_endpoint target, local, mapped;
    char authority[REDP2P_UDP_HOST + 6];
    int ok = 0;
    if (redp2p_direct_open(&sink, "127.0.0.1", 0, NULL, 0) ||
        redp2p_direct_local(sink, &target)) goto done;
    snprintf(authority, sizeof(authority), "%s:%u", target.host,
        (unsigned)target.port);
    if (redp2p_direct_open(&direct, "127.0.0.1", 0, authority, 100))
        goto done;
    for (unsigned i = 0; i < 200; ++i) {
        if (redp2p_direct_service(direct, NULL, NULL)) goto done;
        int status = redp2p_direct_mapping(direct, &mapped);
        if (status == KC_REDP2P_ETIMEOUT) {
            ok = !redp2p_direct_local(direct, &local) && local.port &&
                !redp2p_direct_send(direct, &target, "x", 1);
            break;
        }
        if (status != KC_REDP2P_NOT_FOUND) goto done;
        pause_ms(10);
    }
done:
    redp2p_direct_close(direct);
    redp2p_direct_close(sink);
    return ok;
}

/**
 * Verify changed Binding evidence retires a posted consumer snapshot.
 * @return Nonzero on success.
 */
static int private_mapping_change(const redp2p_index_target *target,
    redp2p_publication *pub, kc_pact_t *trust) {
    const char *id = "0123456789abcdef0123456789abcdef";
    redp2p_index_grant grant = {0};
    redp2p_stun_credential credential = {0};
    redp2p_direct *first = NULL, *second = NULL;
    redp2p_registration snapshot = pub->registration, received;
    redp2p_udp_endpoint before, after;
    direct_result unexpected = {0};
    uint8_t wire[REDP2P_CANDIDATE_SIGNAL_MAX];
    size_t length;
    unsigned duration;
    int ok = 0;
    if (fixture_socket(&first, &snapshot) ||
        redp2p_index_enroll(target, trust, &snapshot, id, NULL, &grant) ||
        redp2p_index_stun_authorize(target, &grant, &credential) ||
        redp2p_direct_authorize(first, credential.host, credential.port,
            credential.username, credential.key, 2000) ||
        !wait_mapping(first, &before, &unexpected) ||
        redp2p_candidates_collect(first, &snapshot) ||
        redp2p_index_activate(target, &grant, &snapshot, &duration))
        goto done;
    wire[0] = 1;
    if (redp2p_registration_encode(&snapshot, wire + 1,
        sizeof(wire) - 1, &length) ||
        redp2p_signal_post(target, &grant, id, wire, length + 1) ||
        redp2p_direct_open(&second, NULL, 0, NULL, 0) ||
        redp2p_direct_authorize(second, credential.host, credential.port,
            credential.username, credential.key, 2000) ||
        !wait_mapping(second, &after, &unexpected) ||
        before.port == after.port || unexpected.count ||
        redp2p_candidates_take(target, &pub->grant, id, snapshot.mode,
            &received) != KC_REDP2P_NOT_FOUND ||
        redp2p_candidates_post(target, &pub->grant, id,
            &pub->registration) != KC_REDP2P_NOT_FOUND ||
        !publication_visible(target, &pub->registration)) goto done;
    ok = 1;
done:
    redp2p_index_stun_clear(&credential);
    redp2p_direct_close(first);
    redp2p_direct_close(second);
    if (redp2p_index_grant_close(&grant)) ok = 0;
    return ok;
}

/**
 * Verify authenticated refresh and revoked mapping timeout on one socket.
 * @return Nonzero on success.
 */
static int direct_private_stun_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_pact_t *trust = NULL;
    redp2p_index_target target;
    redp2p_publication pub = {0};
    redp2p_stun_credential rotated = {0};
    redp2p_registration reg = {"privatemapping", KC_REDP2P_UDP, 1, 0,
        {{0}}, 0};
    redp2p_direct *peer = NULL;
    redp2p_udp_endpoint local, mapped, refreshed, after, destination;
    direct_result unexpected = {0}, received = {0};
    char address[64];
    uint16_t port;
    int ok = 0, expired = 0;
    opt.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost",
        (unsigned)port);
    if (redp2p_index_target_init(&target, address, 5000) ||
        !use_store("client") || kc_pact_init(&trust) ||
        fixture_publication_open(&pub, &target, trust, &reg, NULL) ||
        redp2p_direct_local(pub.direct, &local) ||
        redp2p_direct_mapping(pub.direct, &mapped) ||
        mapped.port != local.port ||
        redp2p_direct_keepalive(pub.direct) ||
        redp2p_direct_mapping(pub.direct, &refreshed) !=
            KC_REDP2P_NOT_FOUND ||
        !wait_mapping(pub.direct, &refreshed, &unexpected) ||
        refreshed.port != mapped.port || strcmp(refreshed.host, mapped.host) ||
        redp2p_direct_refresh(pub.direct, 2000) ||
        !wait_mapping(pub.direct, &refreshed, &unexpected) ||
        refreshed.port != mapped.port || strcmp(refreshed.host, mapped.host) ||
        !private_mapping_change(&target, &pub, trust) ||
        redp2p_index_stun_authorize(&target, &pub.grant, &rotated) ||
        pub.grant.stun_generation != 2 ||
        redp2p_direct_refresh(pub.direct, 100)) goto done;
    for (unsigned i = 0; i < 200; ++i) {
        if (redp2p_direct_service(pub.direct, capture_direct, &unexpected))
            goto done;
        int status = redp2p_direct_mapping(pub.direct, &refreshed);
        if (status == KC_REDP2P_ETIMEOUT) {
            expired = 1;
            break;
        }
        if (status != KC_REDP2P_NOT_FOUND) goto done;
        pause_ms(10);
    }
    if (!expired || refreshed.port || refreshed.host[0] ||
        redp2p_direct_local(pub.direct, &after) ||
        after.port != local.port || strcmp(after.host, local.host) ||
        redp2p_direct_open(&peer, "127.0.0.1", 0, NULL, 0) ||
        redp2p_direct_local(peer, &destination) ||
        redp2p_direct_send(pub.direct, &destination, "peer", 4))
        goto done;
    for (unsigned i = 0; i < 200 && !received.count; ++i) {
        if (redp2p_direct_service(peer, capture_direct, &received)) goto done;
        pause_ms(10);
    }
    ok = !unexpected.count && received.count == 1 &&
        received.source.port == mapped.port && received.size == 4 &&
        !memcmp(received.bytes, "peer", 4);
done:
    redp2p_index_stun_clear(&rotated);
    redp2p_direct_close(peer);
    if (fixture_publication_close(&pub)) ok = 0;
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Verify numeric candidate validation, deduplication and capacity.
 * @return Nonzero on success.
 */
static int candidate_add_case(void) {
    redp2p_registration r = {0};
    redp2p_udp_endpoint host = {"10.0.0.1", 1234};
    redp2p_udp_endpoint mapped = {"198.51.100.1", 4567};
    redp2p_udp_endpoint parsed = {0};
    const char *invalid[] = {"0.0.0.0", "127.0.0.1", "224.0.0.1",
        "::", "::1", "ff02::1", "fe80::1", "::ffff:10.0.0.1",
        "localhost"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        redp2p_udp_endpoint endpoint = {0};
        memcpy(endpoint.host, invalid[i], strlen(invalid[i]) + 1);
        endpoint.port = host.port;
        if (redp2p_candidate_add(&r, &endpoint, REDP2P_HOST)
            != KC_REDP2P_EINVAL || r.count) return 0;
    }
    if (redp2p_candidate_add(&r, &host, REDP2P_HOST) ||
        redp2p_candidate_add(&r, &host, REDP2P_REFLEXIVE) ||
        r.count != 1 || r.candidates[0].type != REDP2P_HOST ||
        redp2p_candidate_add(&r, &mapped, REDP2P_REFLEXIVE) ||
        r.count != 2 ||
        redp2p_candidate_endpoint(&r.candidates[1], &parsed) ||
        strcmp(parsed.host, mapped.host) || parsed.port != mapped.port)
        return 0;
    redp2p_udp_endpoint ipv6 = {"2001:db8::1", 1234};
    if (redp2p_candidate_add(&r, &ipv6, REDP2P_HOST) ||
        redp2p_candidate_endpoint(&r.candidates[2], &parsed) ||
        strcmp(parsed.host, ipv6.host) || parsed.port != ipv6.port)
        return 0;
    while (r.count < REDP2P_CANDIDATES) {
        ++host.port;
        if (redp2p_candidate_add(&r, &host, REDP2P_HOST)) return 0;
    }
    ++host.port;
    return redp2p_candidate_add(&r, &host, REDP2P_HOST)
        == KC_REDP2P_EFULL && r.count == REDP2P_CANDIDATES &&
        !redp2p_candidate_add(&r, &mapped, REDP2P_REFLEXIVE);
}

/**
 * Check exact packet and byte credit, identity and destination sharing,
 * cumulative attempt limits and monotonic recovery.
 * @return Nonzero on success.
 */
static int probe_budget_case(void) {
    redp2p_probe_rate *rate = calloc(1, sizeof(*rate));
    if (!rate) return 0;
    redp2p_probe_attempt attempt = {0}, next = {0};
    int ok = 0;
    const char *host = "192.0.2.1";
    const char *uid = "peer-a";
    if (redp2p_probe_rate_take(rate, &attempt, NULL, host, 36, 0))
        goto done;
    for (unsigned i = 0; i < 24; ++i)
        if (!redp2p_probe_rate_take(rate, &attempt, uid, host, 36, 0))
            goto done;
    if (redp2p_probe_rate_take(rate, &attempt, uid, host, 36, 0) ||
        redp2p_probe_rate_take(rate, &attempt, uid, host, 36, 83) ||
        !redp2p_probe_rate_take(rate, &attempt, uid, host, 36, 84) ||
        attempt.packets != 25 || attempt.bytes != 25u * 84u ||
        redp2p_probe_rate_take(rate, &attempt, uid, host, 36, 83))
        goto done;
    memset(rate, 0, sizeof(*rate));
    memset(&attempt, 0, sizeof(attempt));
    for (unsigned i = 0; i < 64; ++i) {
        next = (redp2p_probe_attempt){0};
        if (!redp2p_probe_rate_take(rate, &next, uid, host, 36, 100))
            goto done;
    }
    next = (redp2p_probe_attempt){0};
    if (redp2p_probe_rate_take(rate, &next, uid, "192.0.2.2", 36, 100) ||
        !redp2p_probe_rate_take(rate, &next, uid, host, 36, 163))
        goto done;
    memset(rate, 0, sizeof(*rate));
    for (unsigned i = 0; i < 128; ++i) {
        char peer[32];
        snprintf(peer, sizeof(peer), "peer%u", i);
        next = (redp2p_probe_attempt){0};
        if (!redp2p_probe_rate_take(rate, &next, peer, host, 36, 100))
            goto done;
    }
    next = (redp2p_probe_attempt){0};
    if (redp2p_probe_rate_take(rate, &next, "rotated-peer", host, 36, 100) ||
        !redp2p_probe_rate_take(rate, &next, "rotated-peer", host, 36, 132))
        goto done;
    memset(rate, 0, sizeof(*rate));
    memset(&attempt, 0, sizeof(attempt));
    for (unsigned i = 0; i < 11; ++i)
        if (!redp2p_probe_rate_take(rate, &attempt, uid, host,
            REDP2P_PROBE_PACKET_MAX, 100)) goto done;
    if (redp2p_probe_rate_take(rate, &attempt, uid, host,
            REDP2P_PROBE_PACKET_MAX, 193) ||
        !redp2p_probe_rate_take(rate, &attempt, uid, host,
            REDP2P_PROBE_PACKET_MAX, 194)) goto done;
    memset(rate, 0, sizeof(*rate));
    memset(&attempt, 0, sizeof(attempt));
    for (unsigned i = 0; i < 256; ++i)
        if (!redp2p_probe_rate_take(rate, &attempt, uid, host, 36,
            (uint64_t)i * 1000u)) goto done;
    if (redp2p_probe_rate_take(rate, &attempt, uid, host, 36, 300000) ||
        attempt.packets != REDP2P_PROBE_ATTEMPT_PACKETS ||
        redp2p_probe_rate_take(rate, &next, uid, host,
            REDP2P_PROBE_PACKET_MAX + 1u, 300000)) goto done;
    memset(rate, 0, sizeof(*rate));
    memset(&attempt, 0, sizeof(attempt));
    unsigned count = REDP2P_PROBE_ATTEMPT_BYTES /
        (REDP2P_PROBE_PACKET_MAX + REDP2P_PROBE_IP_OVERHEAD);
    for (unsigned i = 0; i < count; ++i)
        if (!redp2p_probe_rate_take(rate, &attempt, uid, host,
            REDP2P_PROBE_PACKET_MAX, (uint64_t)i * 1000u)) goto done;
    if (redp2p_probe_rate_take(rate, &attempt, uid, host,
        REDP2P_PROBE_PACKET_MAX, 300000)) goto done;
    memset(rate, 0, sizeof(*rate));
    for (unsigned i = 0; i < 512; ++i) {
        char key[48];
        uint8_t address[4] = {198, 18, (uint8_t)(i / 256), (uint8_t)i};
        if (!inet_ntop(AF_INET, address, key, sizeof(key))) goto done;
        next = (redp2p_probe_attempt){0};
        if (!redp2p_probe_rate_take(rate, &next, key, key, 36, 100))
            goto done;
    }
    next = (redp2p_probe_attempt){0};
    if (redp2p_probe_rate_take(rate, &next, uid, host, 36, 100) ||
        !redp2p_probe_rate_take(rate, &next, uid, host, 36, 108))
        goto done;
    memset(rate, 0, sizeof(*rate));
    for (size_t i = 0; i < REDP2P_RATE_KEYS; ++i) {
        snprintf(rate->destinations[i].key,
            sizeof(rate->destinations[i].key), "key%zu", i);
        rate->destinations[i].quota.updated = 100;
        rate->destinations[i].quota.active = 1;
    }
    next = (redp2p_probe_attempt){0};
    if (redp2p_probe_rate_take(rate, &next, uid, host, 36, 120099) ||
        next.packets ||
        !redp2p_probe_rate_take(rate, &next, uid, host, 36, 120100))
        goto done;
    ok = 1;
done:
    free(rate);
    return ok;
}

/**
 * Verify admission budgets outlive grants and resist source or UID churn.
 * @return Nonzero on success.
 */
static int admission_budget_case(void) {
    redp2p_admission_rate *rate = calloc(1, sizeof(*rate));
    if (!rate) return 0;
    const char *host = "192.0.2.1";
    int ok = 0;
    for (unsigned i = 0; i < 64; ++i)
        if (!redp2p_admission_take(rate, host, 100)) goto done;
    if (redp2p_admission_take(rate, host, 100) ||
        !redp2p_admission_take(rate, host, 163)) goto done;
    for (unsigned i = 0; i < 20; ++i)
        if (!redp2p_admission_punch(rate, host, "service", 100)) goto done;
    if (redp2p_admission_punch(rate, host, "other", 100)) goto done;
    for (unsigned i = 0; i < 20; ++i)
        if (!redp2p_admission_punch(rate, "192.0.2.2", "service", 100))
            goto done;
    if (redp2p_admission_punch(rate, "192.0.2.3", "service", 100) ||
        !redp2p_admission_punch(rate, "192.0.2.3", "service", 200))
        goto done;
    for (unsigned i = 0; i < 8; ++i)
        if (!redp2p_admission_resume(rate, "persistent", 100)) goto done;
    if (redp2p_admission_resume(rate, "persistent", 599) ||
        !redp2p_admission_resume(rate, "persistent", 600)) goto done;
    char long_id[KC_REDP2P_ID_MAX + 1];
    memset(long_id, 'a', sizeof(long_id) - 1);
    long_id[sizeof(long_id) - 1] = 0;
    if (!redp2p_admission_punch(rate, "192.0.2.4", long_id, 100))
        goto done;
    memset(rate, 0, sizeof(*rate));
    for (unsigned i = 0; i < 256; ++i) {
        char key[48];
        uint8_t address[4] = {198, 18, 0, (uint8_t)i};
        if (!inet_ntop(AF_INET, address, key, sizeof(key))) goto done;
        if (!redp2p_admission_take(rate, key, 100)) goto done;
    }
    if (redp2p_admission_take(rate, host, 100) ||
        !redp2p_admission_take(rate, host, 116)) goto done;
    memset(rate, 0, sizeof(*rate));
    for (size_t i = 0; i < REDP2P_RATE_KEYS; ++i) {
        snprintf(rate->sources[i].key, sizeof(rate->sources[i].key),
            "source%zu", i);
        rate->sources[i].quota.updated = 100;
        rate->sources[i].quota.active = 1;
    }
    if (redp2p_admission_take(rate, host, 120099) ||
        !redp2p_admission_take(rate, host, 120100)) goto done;
    ok = 1;
done:
    free(rate);
    return ok;
}

/**
 * Verify that the production UDP send boundary stops exhausted attempts
 * before queueing even when the port or claimed identity changes.
 * @return Nonzero on success.
 */
static int probe_transport_case(void) {
    redp2p_direct *sender = NULL, *receiver = NULL, *other = NULL;
    redp2p_registration local = {"budget", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_udp_endpoint host, endpoint, second;
    redp2p_probe_attempt budget = {0}, bytes = {0}, expired = {0};
    direct_result result = {0}, denied = {0};
    int ok = 0;
    uint64_t expires = connection_now() + 3000u;
    budget.packets = REDP2P_PROBE_ATTEMPT_PACKETS - 1u;
    bytes.bytes = REDP2P_PROBE_ATTEMPT_BYTES -
        (5u + REDP2P_PROBE_IP_OVERHEAD);
    if (redp2p_direct_open(&sender, NULL, 0, NULL, 0) ||
        redp2p_candidates_collect(sender, &local) || !local.count ||
        redp2p_candidate_endpoint(&local.candidates[0], &host) ||
        redp2p_direct_open(&receiver, host.host, 0, NULL, 0) ||
        redp2p_direct_open(&other, host.host, 0, NULL, 0) ||
        redp2p_direct_local(receiver, &endpoint) ||
        redp2p_direct_local(other, &second) ||
        redp2p_direct_probe(sender, &endpoint, "probe", 5, &budget,
            NULL, expires) != KC_REDP2P_EINVAL ||
        redp2p_direct_probe(sender, &endpoint, "expired", 7, &expired,
            "peer", 0) != KC_REDP2P_EINVAL ||
        redp2p_direct_probe(sender, &endpoint, "expired", 7, &expired,
            "peer", connection_now()) != KC_REDP2P_ETIMEOUT ||
        expired.packets != 1 ||
        expired.bytes != 7u + REDP2P_PROBE_IP_OVERHEAD ||
        redp2p_direct_probe(sender, &endpoint, "probe", 5, &budget,
            "peer", expires) ||
        budget.packets != REDP2P_PROBE_ATTEMPT_PACKETS ||
        budget.bytes != 5u + REDP2P_PROBE_IP_OVERHEAD ||
        redp2p_direct_probe(sender, &second, "blocked", 7, &budget,
            "rotated", expires) != KC_REDP2P_EBUSY ||
        redp2p_direct_probe(sender, &endpoint, "blocked", 7, &budget,
            "peer", expires) != KC_REDP2P_EBUSY ||
        redp2p_direct_probe(sender, &second, "bytes", 5, &bytes,
            "peer", expires) ||
        bytes.bytes != REDP2P_PROBE_ATTEMPT_BYTES ||
        redp2p_direct_probe(sender, &endpoint, "blocked", 7, &bytes,
            "rotated", expires) != KC_REDP2P_EBUSY) goto done;
    for (unsigned i = 0; i < 200 && (!result.count || !denied.count); ++i) {
        if (redp2p_direct_service(receiver, capture_direct, &result) ||
            redp2p_direct_service(other, capture_direct, &denied))
            goto done;
        pause_ms(5);
    }
    for (unsigned i = 0; i < 10; ++i) {
        if (redp2p_direct_service(receiver, capture_direct, &result) ||
            redp2p_direct_service(other, capture_direct, &denied))
            goto done;
        pause_ms(5);
    }
    ok = result.count == 1 && result.size == 5 &&
        !memcmp(result.bytes, "probe", 5) &&
        result.charged == budget.bytes &&
        denied.count == 1 && denied.size == 5 &&
        !memcmp(denied.bytes, "bytes", 5) &&
        denied.charged == 5u + REDP2P_PROBE_IP_OVERHEAD;
done:
    redp2p_direct_close(other);
    redp2p_direct_close(receiver);
    redp2p_direct_close(sender);
    return ok;
}

typedef struct {
    unsigned selected;
    int direct;
    unsigned calls;
} policy_route_fixture;

/**
 * Supply one selected system route without creating interfaces or traffic.
 * @return Nonzero when the selected interface has no gateway.
 */
static int policy_route(const redp2p_candidate *candidate,
    const uint8_t *bound, int wildcard, unsigned index, void *context) {
    policy_route_fixture *fixture = context;
    (void)candidate;
    (void)bound;
    (void)wildcard;
    ++fixture->calls;
    return fixture->direct && fixture->selected == index;
}

/**
 * Exercise actual admission logic with overlapping LAN and VPN prefixes,
 * explicit binds, gateway routes, point-to-point peers and route changes.
 * @return Nonzero on success.
 */
static int interface_policy_case(void) {
    const uint8_t wildcard[16] = {0};
    const uint8_t wifi[16] = {10, 8, 1, 7};
    const uint8_t vpn[16] = {10, 8, 0, 1};
    const uint8_t peer[16] = {10, 9, 0, 2};
    const uint8_t v6lan[16] = {0xfd, 1, 2, 3};
    const uint8_t v6vpn[16] = {0xfd, 1, 2, 4};
    redp2p_candidate c = {REDP2P_HOST, 4, 1234, {10, 8, 1, 42}};
    redp2p_destination_policy policy;
    policy_route_fixture route = {2, 1, 0};
    if (!redp2p_candidate_policy_init(&policy, &c, wildcard)) return 0;
    redp2p_candidate_policy_interface(&policy, vpn, 16, 3, NULL,
        policy_route, &route);
    if (redp2p_candidate_policy_allowed(&policy)) return 0;
    redp2p_candidate_policy_interface(&policy, wifi, 24, 2, NULL,
        policy_route, &route);
    if (!redp2p_candidate_policy_allowed(&policy) || route.calls != 2)
        return 0;
    route.selected = 3;
    route.direct = 0;
    if (!redp2p_candidate_policy_init(&policy, &c, wildcard)) return 0;
    redp2p_candidate_policy_interface(&policy, wifi, 24, 2, NULL,
        policy_route, &route);
    redp2p_candidate_policy_interface(&policy, vpn, 16, 3, NULL,
        policy_route, &route);
    if (redp2p_candidate_policy_allowed(&policy)) return 0;
    route.direct = 1;
    if (!redp2p_candidate_policy_init(&policy, &c, wifi)) return 0;
    redp2p_candidate_policy_interface(&policy, wifi, 24, 2, NULL,
        policy_route, &route);
    redp2p_candidate_policy_interface(&policy, vpn, 16, 3, NULL,
        policy_route, &route);
    if (redp2p_candidate_policy_allowed(&policy)) return 0;
    if (!redp2p_candidate_policy_init(&policy, &c, wildcard)) return 0;
    redp2p_candidate_policy_interface(&policy, vpn, 16, 3, NULL,
        policy_route, &route);
    if (!redp2p_candidate_policy_allowed(&policy)) return 0;
    c.address[3] = 255;
    if (!redp2p_candidate_policy_init(&policy, &c, wildcard)) return 0;
    redp2p_candidate_policy_interface(&policy, vpn, 16, 3, NULL,
        policy_route, &route);
    if (!redp2p_candidate_policy_allowed(&policy)) return 0;
    redp2p_candidate_policy_interface(&policy, wifi, 24, 2, NULL,
        policy_route, &route);
    if (redp2p_candidate_policy_allowed(&policy)) return 0;
    memcpy(c.address, peer, sizeof(c.address));
    if (!redp2p_candidate_policy_init(&policy, &c, vpn)) return 0;
    redp2p_candidate_policy_interface(&policy, vpn, 32, 3, NULL,
        policy_route, &route);
    if (redp2p_candidate_policy_allowed(&policy)) return 0;
    redp2p_candidate_policy_interface(&policy, vpn, 32, 3, peer,
        policy_route, &route);
    if (!redp2p_candidate_policy_allowed(&policy)) return 0;
    c = (redp2p_candidate){REDP2P_HOST, 6, 1234, {0xfd, 1, 2, 3}};
    c.address[15] = 42;
    if (!redp2p_candidate_policy_init(&policy, &c, wildcard)) return 0;
    redp2p_candidate_policy_interface(&policy, v6lan, 64, 2, NULL,
        policy_route, &route);
    redp2p_candidate_policy_interface(&policy, v6vpn, 64, 3, NULL,
        policy_route, &route);
    if (redp2p_candidate_policy_allowed(&policy)) return 0;
    route.selected = 2;
    redp2p_candidate_policy_interface(&policy, v6lan, 64, 2, NULL,
        policy_route, &route);
    return redp2p_candidate_policy_allowed(&policy);
}

/**
 * Verify prefix boundaries, private destination filtering and family checks.
 * @return Nonzero on success.
 */
static int destination_policy_case(void) {
    redp2p_candidate c = {REDP2P_HOST, 4, 1234, {192, 168, 1, 42}};
    const uint8_t lan[16] = {192, 168, 1, 7};
    const uint8_t other[16] = {192, 168, 2, 7};
    if (redp2p_candidate_prefix(&c, lan, 24) != 1 ||
        redp2p_candidate_prefix(&c, other, 24) ||
        redp2p_candidate_prefix(&c, lan, 0) ||
        redp2p_candidate_prefix(&c, lan, 33)) return 0;
    c.address[3] = 255;
    if (redp2p_candidate_prefix(&c, lan, 24) != -1) return 0;
    c.address[3] = 0;
    if (redp2p_candidate_prefix(&c, lan, 24) != -1) return 0;
    c.address[3] = 6;
    if (redp2p_candidate_prefix(&c, lan, 31) != 1) return 0;
    c = (redp2p_candidate){REDP2P_HOST, 6, 1234, {0xfd, 1, 2, 3}};
    uint8_t v6[16] = {0xfd, 1, 2, 3};
    v6[15] = 2;
    if (redp2p_candidate_prefix(&c, v6, 64) != 1) return 0;
    v6[3] = 4;
    if (redp2p_candidate_prefix(&c, v6, 64) ||
        redp2p_candidate_prefix(&c, v6, 129)) return 0;
    const uint8_t vpn[16] = {10, 8, 0, 1};
    const uint8_t wifi[16] = {10, 8, 1, 1};
    c = (redp2p_candidate){REDP2P_HOST, 4, 1234, {10, 8, 1, 42}};
    if (redp2p_candidate_prefix(&c, vpn, 16) != 1 ||
        redp2p_candidate_prefix(&c, vpn, 24) ||
        redp2p_candidate_prefix(&c, wifi, 24) != 1 ||
        redp2p_candidate_prefix(&c, wifi, 32)) return 0;
    redp2p_direct *direct = NULL;
    redp2p_registration local = {"policy", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_udp_endpoint endpoint;
    redp2p_udp_endpoint loopback = {"127.0.0.1", 1234};
    redp2p_udp_endpoint multicast = {"224.0.0.1", 1234};
    redp2p_udp_endpoint wrong_family = {"fd00::1", 1234};
    int ok = !redp2p_direct_open(&direct, NULL, 0, NULL, 0) &&
        !redp2p_candidates_collect(direct, &local) && local.count &&
        !redp2p_candidate_endpoint(&local.candidates[0], &endpoint) &&
        redp2p_candidate_destination(direct, &endpoint) &&
        !redp2p_candidate_destination(direct, &loopback) &&
        !redp2p_candidate_destination(direct, &multicast) &&
        !redp2p_candidate_destination(direct, &wrong_family);
    redp2p_direct_close(direct);
    return ok;
}

/**
 * Verify candidate snapshots use the actual socket and replace stale data.
 * @return Nonzero on success.
 */
static int candidate_collect_case(void) {
    redp2p_direct *direct = NULL;
    redp2p_udp_endpoint local;
    redp2p_registration r = {"candidate", KC_REDP2P_UDP, 1, 1,
        {{REDP2P_HOST, 4, 1, {10, 0, 0, 1}}}, 0};
    uint8_t wire[REDP2P_INTENT_MAX];
    size_t size = 0;
    int ok = 0;
    if (redp2p_direct_open(&direct, NULL, 0, NULL, 0) ||
        redp2p_direct_local(direct, &local) ||
        redp2p_candidates_collect(direct, &r) ||
        strcmp(r.id, "candidate") || r.mode != KC_REDP2P_UDP ||
        r.port != local.port ||
        redp2p_registration_encode(&r, wire, sizeof(wire), &size))
        goto done;
    for (size_t i = 0; i < r.count; ++i) {
        if (r.candidates[i].port != local.port ||
            r.candidates[i].family != 4 ||
            r.candidates[i].type != REDP2P_HOST) goto done;
    }
    if (r.count) {
        redp2p_udp_endpoint endpoint;
        if (redp2p_candidate_endpoint(&r.candidates[0], &endpoint))
            goto done;
        redp2p_direct_close(direct);
        direct = NULL;
        if (redp2p_direct_open(&direct, endpoint.host, 0, NULL, 0) ||
            redp2p_direct_local(direct, &local) ||
            redp2p_candidates_collect(direct, &r) || r.count != 1 ||
            r.candidates[0].port != local.port ||
            redp2p_candidate_endpoint(&r.candidates[0], &endpoint) ||
            strcmp(endpoint.host, local.host)) goto done;
    }
    redp2p_direct_close(direct);
    direct = NULL;
    if (redp2p_direct_open(&direct, "127.0.0.1", 0, NULL, 0) ||
        redp2p_direct_local(direct, &local) ||
        redp2p_candidates_collect(direct, &r) ||
        r.count || r.port != local.port) goto done;
    ok = 1;
done:
    redp2p_direct_close(direct);
    return ok;
}

/**
 * Bound provisional observations without modifying advertised candidates.
 * @return Nonzero on success.
 */
static int candidate_observe_case(void) {
    redp2p_candidate_paths a = {0}, b = {0};
    redp2p_udp_endpoint source = {"2001:db8::1", 1234};
    redp2p_udp_endpoint alternate = {"2001:0db8:0:0:0:0:0:1", 1234};
    redp2p_udp_endpoint invalid = {"127.0.0.1", 1234};
    a.advertised.port = 12345;
    if (redp2p_candidates_observe(&a, &invalid) != KC_REDP2P_EINVAL ||
        redp2p_candidates_observe(&a, &source) ||
        redp2p_candidates_observe(&a, &alternate) ||
        a.observed_count != 1 || b.observed_count ||
        a.advertised.port != 12345 || a.advertised.count)
        return 0;
    while (a.observed_count < REDP2P_CANDIDATES) {
        ++source.port;
        if (redp2p_candidates_observe(&a, &source)) return 0;
    }
    ++source.port;
    return redp2p_candidates_observe(&a, &source) == KC_REDP2P_EFULL &&
        !redp2p_candidates_observe(&a, &alternate) &&
        !redp2p_candidates_observe(&b, &source) &&
        b.observed_count == 1 && a.observed_count == REDP2P_CANDIDATES;
}

/**
 * Verify malformed and unknown records, silent unenrolled slots,
 * unchanged deadlines and bounded session ownership.
 * @return Nonzero on success.
 */
static int session_dispatch_case(void) {
    static const char first[] = "0123456789abcdef0123456789abcdef";
    static const char second[] = "fedcba9876543210fedcba9876543210";
    uint8_t wire[REDP2P_RECORD_HEADER + KC_PACT_SESSION_OVERHEAD] = {
        0x81, 0x52, 2, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, REDP2P_RECORD_CLOSE
    };
    uint8_t legacy[36] = {0x80, 0x52, 1, 2};
    redp2p_direct *direct = NULL;
    redp2p_sessions *sessions = NULL;
    redp2p_registration remote = {"session", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_udp_endpoint source, route;
    redp2p_candidate_paths paths;
    int ok = 0;
    memcpy(legacy + 4, first, 32);
    if (redp2p_direct_open(&direct, NULL, 0, NULL, 0) ||
        redp2p_candidates_collect(direct, &remote) || !remote.count ||
        redp2p_candidate_endpoint(&remote.candidates[0], &source) ||
        redp2p_sessions_open(&sessions, direct,
            REDP2P_SESSION_PUBLISHER, 1) ||
        redp2p_sessions_input(sessions, &source, wire, sizeof(wire), 100,
            NULL, NULL) != KC_REDP2P_NOT_FOUND ||
        redp2p_sessions_add(sessions, first, &remote, 100, 500) ||
        redp2p_sessions_add(sessions, first, &remote, 200, 500)
            != KC_REDP2P_EEXIST ||
        redp2p_sessions_add(sessions, second, &remote, 100, 500)
            != KC_REDP2P_EFULL ||
        redp2p_sessions_input(sessions, &source, wire, sizeof(wire) - 1,
            100, NULL, NULL) != KC_REDP2P_EPROTO ||
        redp2p_sessions_input(sessions, &source, legacy, sizeof(legacy),
            100, NULL, NULL) != KC_REDP2P_EPROTO ||
        redp2p_sessions_input(sessions, &source, wire, sizeof(wire), 101,
            NULL, NULL) != KC_REDP2P_EAUTH ||
        redp2p_sessions_endpoint(sessions, first, 101, &route)
            != KC_REDP2P_NOT_FOUND ||
        redp2p_sessions_paths(sessions, first, 101, &paths) ||
        paths.observed_count || paths.advertised.count != remote.count)
        goto done;
    remote.port = remote.port == 65535 ? 65534 : remote.port + 1;
    for (size_t i = 0; i < remote.count; ++i)
        remote.candidates[i].port = remote.port;
    if (redp2p_sessions_update(sessions, first, &remote, 105) ||
        redp2p_sessions_paths(sessions, first, 105, &paths) ||
        paths.observed_count || paths.advertised.port != remote.port)
        goto done;
    redp2p_sessions_invalidate(sessions, 107);
    if (redp2p_sessions_input(sessions, &source, wire, sizeof(wire), 600,
            NULL, NULL) != KC_REDP2P_ETIMEOUT ||
        redp2p_sessions_endpoint(sessions, first, 600, &route)
            != KC_REDP2P_ETIMEOUT ||
        redp2p_sessions_remove(sessions, first) ||
        redp2p_sessions_add(sessions, second, &remote, 600, 500) ||
        redp2p_sessions_paths(sessions, second, 600, &paths) ||
        paths.observed_count) goto done;
    ok = 1;
done:
    redp2p_sessions_close(sessions);
    redp2p_direct_close(direct);
    return ok;
}

/**
 * Keep three real UDP sockets silent until their credentials attach.
 * @return Nonzero on success.
 */
static int session_punch_case(void) {
    static const char first[] = "0123456789abcdef0123456789abcdef";
    static const char second[] = "fedcba9876543210fedcba9876543210";
    redp2p_direct *pub = NULL, *a = NULL, *b = NULL;
    redp2p_sessions *publisher = NULL, *one = NULL, *two = NULL;
    redp2p_registration rp = {"session", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_registration ra = rp, rb = rp;
    redp2p_udp_endpoint host, pa, pb, route;
    redp2p_candidate_paths paths;
    direct_result received = {0};
    int ok = 0;
    if (redp2p_direct_open(&pub, NULL, 0, NULL, 0) ||
        redp2p_candidates_collect(pub, &rp) || !rp.count ||
        redp2p_candidate_endpoint(&rp.candidates[0], &host) ||
        redp2p_direct_open(&a, host.host, 0, NULL, 0) ||
        redp2p_direct_open(&b, host.host, 0, NULL, 0) ||
        redp2p_candidates_collect(a, &ra) ||
        redp2p_candidates_collect(b, &rb) ||
        ra.count != 1 || rb.count != 1 ||
        redp2p_sessions_open(&publisher, pub, REDP2P_SESSION_PUBLISHER, 2) ||
        redp2p_sessions_open(&one, a, REDP2P_SESSION_CONSUMER, 1) ||
        redp2p_sessions_open(&two, b, REDP2P_SESSION_CONSUMER, 1) ||
        redp2p_sessions_add(publisher, first, &ra, 0, 5000) ||
        redp2p_sessions_add(publisher, second, &rb, 0, 5000) ||
        redp2p_sessions_add(one, first, &rp, 0, 5000) ||
        redp2p_sessions_add(two, second, &rp, 0, 5000)) goto done;
    if (redp2p_direct_local(a, &pa) || redp2p_direct_local(b, &pb))
        goto done;
    for (unsigned i = 0; i < 20; ++i) {
        uint64_t now = (uint64_t)i * 250;
        if (redp2p_sessions_service(publisher, now, NULL, NULL))
            goto done;
        pause_ms(5);
        if (redp2p_direct_service(a, capture_direct, &received) ||
            redp2p_direct_service(b, capture_direct, &received) ||
            received.count ||
            redp2p_sessions_service(one, now, NULL, NULL) ||
            redp2p_sessions_service(two, now, NULL, NULL)) goto done;
        pause_ms(5);
        if (redp2p_direct_service(pub, capture_direct, &received) ||
            received.count ||
            redp2p_sessions_paths(publisher, first, now, &paths) ||
            paths.observed_count ||
            redp2p_sessions_paths(publisher, second, now, &paths) ||
            paths.observed_count ||
            redp2p_sessions_endpoint(publisher, first, now, &route)
                != KC_REDP2P_NOT_FOUND ||
            redp2p_sessions_endpoint(publisher, second, now, &route)
                != KC_REDP2P_NOT_FOUND) goto done;
    }
    ok = pa.port != pb.port;
done:
    redp2p_sessions_close(publisher);
    redp2p_sessions_close(one);
    redp2p_sessions_close(two);
    redp2p_direct_close(pub);
    redp2p_direct_close(a);
    redp2p_direct_close(b);
    return ok;
}

typedef struct {
    atomic_uint port;
    atomic_uint requests;
    atomic_uint indications;
    atomic_int failure;
} mapping_fixture;

/**
 * Respond on a local UDP socket with a controllable STUN mapping.
 * @return void.
 */
static void mapping_response(kc_netl_peer_t *peer,
    const void *data, size_t size, void *context) {
    mapping_fixture *fixture = context;
    kc_stun_message_t request = {0};
    if (kc_stun_decode(data, size, &request)) {
        atomic_store(&fixture->failure, 1);
        return;
    }
    if (request.type == KC_STUN_INDICATION)
        atomic_fetch_add(&fixture->indications, 1);
    if (request.type == KC_STUN_REQUEST) {
        atomic_fetch_add(&fixture->requests, 1);
        unsigned port = atomic_load(&fixture->port);
        if (port) {
            kc_stun_endpoint_t mapped = {"198.51.100.1", (uint16_t)port};
            uint8_t address[20], wire[128];
            size_t length = sizeof(address), count = sizeof(wire);
            kc_stun_message_t response = {0};
            response.type = KC_STUN_SUCCESS_RESPONSE;
            memcpy(response.transaction_id, request.transaction_id, 12);
            if (kc_stun_encode_mapped(&mapped,
                response.transaction_id, address, &length)) {
                atomic_store(&fixture->failure, 1);
            } else {
                kc_stun_attribute_t attribute = {
                    KC_STUN_XOR_MAPPED_ADDRESS, address, length};
                response.attributes = &attribute;
                response.attribute_count = 1;
                if (kc_stun_encode(&response, NULL, wire, &count) ||
                    kc_netl_peer_send(peer, wire, count))
                    atomic_store(&fixture->failure, 1);
            }
        }
    }
    kc_stun_message_free(&request);
}

/**
 * Drive the local responder and mapping owner until a snapshot is available.
 * @return Nonzero on success.
 */
static int mapping_wait(redp2p_direct *direct, mapping_fixture *fixture,
    redp2p_candidate_state *state, redp2p_registration *registration,
    uint64_t now, int expected, uint16_t port) {
    for (unsigned i = 0; i < 200; ++i) {
        int changed;
        if (redp2p_direct_service(direct, NULL, NULL) ||
            atomic_load(&fixture->failure) ||
            redp2p_candidates_maintain(direct, state, registration, now,
                &changed)) return 0;
        if (state->mapping_status == expected &&
            (port ? registration->count == 1 &&
                registration->candidates[0].type == REDP2P_REFLEXIVE &&
                registration->candidates[0].port == port :
                registration->count == 0)) return 1;
        pause_ms(10);
    }
    return 0;
}

/**
 * Verify scheduled keepalive, refresh, withdrawal and recovery.
 * @return Nonzero on success.
 */
static int mapping_maintenance_case(void) {
    redp2p_direct *direct = NULL, *plain = NULL;
    kc_netl_t *server = NULL;
    kc_netl_endpoint_t target = {0};
    kc_netl_options_t options = {0};
    redp2p_udp_endpoint local, after;
    redp2p_candidate_state state = {0}, disabled = {0};
    redp2p_registration registration = {"mapping", KC_REDP2P_UDP, 1, 0,
        {{0}}, 0};
    redp2p_registration host = registration;
    mapping_fixture fixture = {0};
    char authority[REDP2P_UDP_HOST + 6];
    int changed, ok = 0;
    options.host = "127.0.0.1";
    options.protocol = KC_NETL_UDP;
    options.udp_mode = KC_NETL_UDP_BIND;
    options.max_total_queued_bytes = 65536;
    atomic_init(&fixture.port, 40001);
    atomic_init(&fixture.requests, 0);
    atomic_init(&fixture.indications, 0);
    atomic_init(&fixture.failure, 0);
    if (kc_netl_open(&server, &options, mapping_response, NULL, NULL,
        &fixture) || kc_netl_local(server, &target) ||
        redp2p_direct_open(&plain, "127.0.0.1", 0, NULL, 0) ||
        redp2p_candidates_maintain(plain, &disabled, &host, 0, &changed) ||
        !changed || host.count ||
        disabled.mapping_status != KC_REDP2P_NOT_FOUND ||
        redp2p_candidates_maintain(plain, &disabled, &host, 1, &changed) ||
        changed) goto done;
    snprintf(authority, sizeof(authority), "%s:%u", options.host,
        (unsigned)target.port);
    if (redp2p_direct_open(&direct, "127.0.0.1", 0, authority, 500) ||
        redp2p_direct_local(direct, &local) ||
        !mapping_wait(direct, &fixture, &state, &registration, 0,
            KC_REDP2P_OK, 40001) ||
        redp2p_candidates_maintain(direct, &state, &registration, 15000,
            &changed) || changed) goto done;
    for (unsigned i = 0; i < 100 && !atomic_load(&fixture.indications); ++i)
        pause_ms(10);
    if (!atomic_load(&fixture.indications) || atomic_load(&fixture.failure))
        goto done;
    atomic_store(&fixture.port, 40002);
    if (redp2p_candidates_maintain(direct, &state, &registration, 60000,
        &changed) || changed || registration.candidates[0].port != 40001 ||
        !mapping_wait(direct, &fixture, &state, &registration, 60000,
            KC_REDP2P_OK, 40002)) goto done;
    atomic_store(&fixture.port, 0);
    if (redp2p_candidates_maintain(direct, &state, &registration, 120000,
        &changed) || changed ||
        !mapping_wait(direct, &fixture, &state, &registration, 120000,
            KC_REDP2P_ETIMEOUT, 0)) goto done;
    atomic_store(&fixture.port, 40003);
    if (redp2p_candidates_maintain(direct, &state, &registration, 125000,
        &changed) || changed ||
        !mapping_wait(direct, &fixture, &state, &registration, 125000,
            KC_REDP2P_OK, 40003) ||
        redp2p_direct_local(direct, &after) ||
        local.port != after.port || strcmp(local.host, after.host))
        goto done;
    ok = atomic_load(&fixture.requests) >= 4 &&
        !atomic_load(&fixture.failure);
done:
    redp2p_direct_close(plain);
    redp2p_direct_close(direct);
    kc_netl_close(server);
    return ok;
}

/**
 * Run each named contract once against the composed static artifact.
 * @return One if any case fails.
 */
typedef struct {
    atomic_int connected;
    atomic_int disconnected;
    atomic_int failed;
} public_publisher_result;

typedef struct {
    atomic_uint size;
    atomic_int eof;
    atomic_int disconnected;
    atomic_int failed;
    uint8_t bytes[64];
} public_consumer_result;

/**
 * Count public admission callbacks.
 * @return void.
 */
static void public_connect(kc_redp2p_client_t *client, void *context) {
    (void)client;
    public_publisher_result *result = context;
    atomic_fetch_add(&result->connected, 1);
}

/**
 * Echo on the same public client or close that client from its callback.
 * @return void.
 */
static void public_echo(kc_redp2p_client_t *client, const void *data,
    size_t size, void *context) {
    public_publisher_result *result = context;
    if (size == 5 && !memcmp(data, "close", 5)) {
        kc_redp2p_client_close(client);
        return;
    }
    if (kc_redp2p_client_send(client, data, size))
        atomic_store(&result->failed, 1);
}

/**
 * Preserve the reverse direction until the public peer reaches EOF.
 * @return void.
 */
static void public_eof(kc_redp2p_client_t *client, void *context) {
    public_publisher_result *result = context;
    if (kc_redp2p_client_shutdown_write(client))
        atomic_store(&result->failed, 1);
}

/**
 * Count independent final publisher client notifications.
 * @return void.
 */
static void public_disconnect(kc_redp2p_client_t *client, int reason,
    void *context) {
    (void)client;
    (void)reason;
    public_publisher_result *result = context;
    atomic_fetch_add(&result->disconnected, 1);
}

/**
 * Publish a publisher runtime error.
 * @return void.
 */
static void public_pub_error(int status, void *context) {
    public_publisher_result *result = context;
    atomic_store(&result->failed, status ? status : 1);
}

/**
 * Collect public consumer data with release/acquire visibility.
 * @return void.
 */
static void public_receive(kc_redp2p_consumer_t *consumer, const void *data,
    size_t size, void *context) {
    (void)consumer;
    public_consumer_result *result = context;
    unsigned n = atomic_load(&result->size);
    if (atomic_load(&result->eof) || size > sizeof(result->bytes) - n) {
        atomic_store(&result->failed, 1);
        return;
    }
    if (size) memcpy(result->bytes + n, data, size);
    atomic_store(&result->size, n + (unsigned)size);
}

/**
 * Publish the public consumer's directional EOF.
 * @return void.
 */
static void public_consumer_eof(kc_redp2p_consumer_t *consumer,
    void *context) {
    (void)consumer;
    public_consumer_result *result = context;
    atomic_fetch_add(&result->eof, 1);
}

/**
 * Count a final notification without releasing the owned consumer handle.
 * @return void.
 */
static void public_consumer_disconnect(kc_redp2p_consumer_t *consumer,
    int reason, void *context) {
    (void)consumer;
    (void)reason;
    public_consumer_result *result = context;
    atomic_fetch_add(&result->disconnected, 1);
}

/**
 * Publish a consumer runtime error.
 * @return void.
 */
static void public_con_error(int status, void *context) {
    public_consumer_result *result = context;
    atomic_store(&result->failed, status ? status : 1);
}

/**
 * Wait for a bounded public callback count.
 * @return Nonzero on success.
 */
static int public_count(atomic_int *value, int expected) {
    for (unsigned i = 0; i < 400; ++i) {
        if (atomic_load(value) >= expected) return 1;
        pause_ms(10);
    }
    return 0;
}

/**
 * Wait for exactly the expected ordered consumer bytes.
 * @return Nonzero on success.
 */
static int public_bytes(public_consumer_result *result, const char *data) {
    size_t size = strlen(data);
    for (unsigned i = 0; i < 400; ++i) {
        if (atomic_load(&result->failed)) return 0;
        unsigned n = atomic_load(&result->size);
        if (n >= size)
            return n == size && !memcmp(result->bytes, data, size);
        pause_ms(10);
    }
    return 0;
}

/**
 * Open an index fixture for public runtime and endpoint tests.
 * @return Status.
 */
static int public_index_configured(kc_redp2p_index_t **idx, char address[64]) {
    kc_redp2p_index_options_t options = {0};
    uint16_t port;
    options.tls = &identity;
    int rc = fixture_index_open(idx, &options);
    if (!rc) rc = kc_redp2p_index_port(*idx, &port);
    if (!rc) snprintf(address, 64, "%s:%u", "localhost", (unsigned)port);
    return rc;
}

/**
 * Open the public index with an explicit isolated test store.
 * @return Public status.
 */
static int public_index(kc_redp2p_index_t **idx, char address[64]) {
    if (!use_store("index")) return KC_REDP2P_ESTORE;
    return public_index_configured(idx, address);
}

/**
 * Check independent publisher contracts and immutable public addresses.
 * @return Nonzero on success.
 */
static int publisher_contract_case(void) {
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_publisher_t *a = NULL, *b = NULL, *vip = NULL, *bad = NULL;
    kc_redp2p_bridge_t *bridge = NULL, *listener = NULL;
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    kc_redp2p_bridge_options_t bo = {0};
    kc_pact_t *trust = NULL;
    redp2p_contract *local = NULL;
    redp2p_index_target target;
    redp2p_registration first = {0}, second = {0};
    const char *address = NULL;
    char authority[64], mixed[64], saved_a[328], saved_b[328];
    char id_a[KC_REDP2P_ID_MAX + 1], id_b[KC_REDP2P_ID_MAX + 1];
    char uid_a[KC_PACT_UID_SIZE + 1] = {0};
    char uid_vip[KC_PACT_UID_SIZE + 1] = {0};
    uint16_t port;
    size_t count = 0;
    int ok = 0, status = KC_REDP2P_OK;
    const char *phase = "index open";
    opt.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(authority, sizeof(authority), "localhost:%u", (unsigned)port);
    snprintf(mixed, sizeof(mixed), "LOCALHOST:%u", (unsigned)port);
    p.index = mixed;
    p.protocol = KC_REDP2P_UDP;
    phase = "first assigned publisher";
    if (!use_store("publisher") ||
        (status = kc_redp2p_publisher_open(&a, &p)) ||
        kc_redp2p_publisher_address(a, &address) || !address ||
        strlen(address) >= sizeof(saved_a)) goto done;
    strcpy(saved_a, address);
    char *at = strchr(saved_a, '@');
    if (!at || at - saved_a != REDP2P_ASSIGNED_ID_SIZE ||
        strcmp(at + 1, authority)) goto done;
    memcpy(id_a, saved_a, REDP2P_ASSIGNED_ID_SIZE);
    id_a[REDP2P_ASSIGNED_ID_SIZE] = 0;
    p.id = "";
    phase = "second assigned publisher";
    if ((status = kc_redp2p_publisher_open(&b, &p)) ||
        kc_redp2p_publisher_address(b, &address) || !address ||
        strlen(address) >= sizeof(saved_b) || !strcmp(address, saved_a))
        goto done;
    strcpy(saved_b, address);
    at = strchr(saved_b, '@');
    if (!at || at - saved_b != REDP2P_ASSIGNED_ID_SIZE ||
        strcmp(at + 1, authority)) goto done;
    memcpy(id_b, saved_b, REDP2P_ASSIGNED_ID_SIZE);
    id_b[REDP2P_ASSIGNED_ID_SIZE] = 0;
    p.id = "recovery";
    p.password = "fixture";
    phase = "VIP publisher";
    if ((status = kc_redp2p_publisher_open(&vip, &p)) ||
        kc_redp2p_publisher_address(vip, &address) ||
        strncmp(address, "recovery@", 9) ||
        redp2p_index_target_init(&target, authority, 5000) ||
        redp2p_discover(&target, id_a, 0, &first)) goto done;
    phase = "duplicate owner";
    p.id = id_a;
    p.password = NULL;
    if (kc_redp2p_publisher_open(&bad, &p) != KC_REDP2P_EEXIST || bad ||
        kc_redp2p_publisher_address(a, &address) ||
        strcmp(address, saved_a)) goto done;
    phase = "close and retain contracts";
    kc_redp2p_publisher_close(a);
    a = NULL;
    kc_redp2p_publisher_close(b);
    b = NULL;
    kc_redp2p_publisher_close(vip);
    vip = NULL;
    if (kc_redp2p_publisher_address(NULL, &address) != KC_REDP2P_EINVAL ||
        address || redp2p_discover(&target, id_a, 0, &second) !=
            KC_REDP2P_NOT_FOUND ||
        kc_pact_init(&trust) ||
        redp2p_store_list(trust, REDP2P_STORE_PUBLISHER, &local, &count) ||
        count != 3) goto done;
    for (size_t i = 0; i < count; ++i) {
        if (local[i].phase != REDP2P_CONTRACT_READY ||
            local[i].kind != REDP2P_CONTRACT_PUBLICATION ||
            strcmp(local[i].authority, authority)) goto done;
        if (!strcmp(local[i].id, id_a)) strcpy(uid_a, local[i].uid);
        if (!strcmp(local[i].id, "recovery")) strcpy(uid_vip, local[i].uid);
    }
    if (!uid_a[0] || !uid_vip[0]) goto done;
    free(local);
    local = NULL;
    kc_pact_close(trust);
    trust = NULL;
    kc_redp2p_index_close(idx);
    idx = NULL;
    opt.listen_port = port;
    phase = "restart and new mapping";
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        !use_store("publisher")) goto done;
    p.index = authority;
    p.id = id_a;
    bo.publisher = &p;
    bo.port = 9;
    if (kc_redp2p_bridge_open(&bridge, &bo) ||
        kc_redp2p_bridge_address(bridge, &address) ||
        strcmp(address, saved_a) ||
        redp2p_discover(&target, id_a, 0, &second)) goto done;
    p.id = id_b;
    if (kc_redp2p_publisher_open(&b, &p) ||
        kc_redp2p_publisher_address(b, &address) ||
        strcmp(address, saved_b)) goto done;
    p.id = "recovery";
    if (kc_redp2p_publisher_open(&vip, &p)) goto done;
    c.index = authority;
    c.id = id_a;
    c.protocol = KC_REDP2P_UDP;
    bo.publisher = NULL;
    bo.consumer = &c;
    bo.port = 0;
    if (!use_store("consumer") || kc_redp2p_bridge_open(&listener, &bo) ||
        kc_redp2p_bridge_address(listener, &address) != KC_REDP2P_EINVAL ||
        address) goto done;
    kc_redp2p_bridge_close(listener);
    listener = NULL;
    kc_redp2p_bridge_close(bridge);
    bridge = NULL;
    kc_redp2p_publisher_close(vip);
    vip = NULL;
    kc_redp2p_publisher_close(b);
    b = NULL;
    kc_redp2p_index_close(idx);
    idx = NULL;
    phase = "remote revocation";
    char local_endpoint[64];
    if (redp2p_endpoint_format("127.0.0.1", port, local_endpoint))
        goto done;
    if (!use_store("index") ||
        kc_redp2p_index_delete(local_endpoint, id_a) ||
        kc_redp2p_index_delete(local_endpoint, "recovery")) goto done;
    if (fixture_index_open(&idx, &opt) || !use_store("publisher"))
        goto done;
    p.id = id_a;
    if (kc_redp2p_publisher_open(&bad, &p) != KC_REDP2P_NOT_FOUND || bad)
        goto done;
    p.id = "recovery";
    p.password = "fixture";
    if (kc_redp2p_publisher_open(&bad, &p) != KC_REDP2P_NOT_FOUND || bad ||
        kc_pact_init(&trust) ||
        redp2p_store_list(trust, REDP2P_STORE_PUBLISHER, &local, &count) ||
        count != 3) goto done;
    redp2p_contract retained;
    if (redp2p_store_get(trust, REDP2P_STORE_PUBLISHER, uid_a, &retained) ||
        strcmp(retained.id, id_a) ||
        redp2p_store_get(trust, REDP2P_STORE_PUBLISHER, uid_vip, &retained) ||
        strcmp(retained.id, "recovery")) goto done;
    p.id = id_b;
    p.password = NULL;
    if (kc_redp2p_publisher_open(&b, &p) ||
        kc_redp2p_publisher_address(b, &address) ||
        strcmp(address, saved_b)) goto done;
    ok = 1;
done:
    if (!ok) fprintf(stderr, "publisher contracts: %s (%s)\n", phase,
        kc_redp2p_strerror(status));
    free(local);
    kc_pact_close(trust);
    kc_redp2p_bridge_close(listener);
    kc_redp2p_bridge_close(bridge);
    kc_redp2p_publisher_close(a);
    kc_redp2p_publisher_close(b);
    kc_redp2p_publisher_close(vip);
    kc_redp2p_publisher_close(bad);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Exercise public concurrent channels, replacement, close and reconnect.
 * @return Nonzero on success.
 */
static int public_channels_check(int mode, int scoped) {
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_publisher_t *pub = NULL, *replacement = NULL;
    kc_redp2p_consumer_t *one = NULL, *two = NULL, *three = NULL;
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    public_publisher_result publisher = {0};
    public_consumer_result a = {0}, b = {0}, z = {0};
    char address[64];
    int ok = 0;
    const char *phase = "index open";
    if (scoped ? public_index_configured(&idx, address) :
        public_index(&idx, address)) goto done;
    p.index = c.index = address;
    p.id = "PuBLiC";
    p.password = "fixture";
    c.id = "public";
    p.protocol = c.protocol = mode;
    p.max_clients = 2;
    p.max_queued_bytes = c.max_queued_bytes = 32;
    p.connect = public_connect;
    p.receive = public_echo;
    p.remote_eof = public_eof;
    p.disconnect = public_disconnect;
    p.error = public_pub_error;
    p.userdata = &publisher;
    c.receive = public_receive;
    c.remote_eof = public_consumer_eof;
    c.disconnect = public_consumer_disconnect;
    c.error = public_con_error;
    c.userdata = &a;
    phase = "publisher open";
    if (!scoped && !use_store("publisher")) goto done;
    int status = kc_redp2p_publisher_open(&pub, &p);
    if (status) {
        fprintf(stderr, "publisher open: %s (%d)\n",
            kc_redp2p_strerror(status), status);
        goto done;
    }
    phase = "duplicate publisher rejection";
    status = kc_redp2p_publisher_open(&replacement, &p);
    if (status != KC_REDP2P_EEXIST || replacement) {
        fprintf(stderr, "duplicate publisher: %s (%d)\n",
            kc_redp2p_strerror(status), status);
        goto done;
    }
    phase = "first consumer open";
    if (!scoped && !use_store("consumer")) goto done;
    status = kc_redp2p_consumer_open(&one, &c);
    if (status) {
        fprintf(stderr, "first consumer open: %s (%d)\n",
            kc_redp2p_strerror(status), status);
        goto done;
    }
    phase = "concurrent transfer and send bounds";
    c.userdata = &b;
    if (kc_redp2p_consumer_open(&two, &c) ||
        !public_count(&publisher.connected, 2) ||
        kc_redp2p_consumer_send(one, "one", 3) ||
        kc_redp2p_consumer_send(two, "two", 3) ||
        kc_redp2p_consumer_send(one, "x", 33) != KC_REDP2P_ETOOBIG ||
        !public_bytes(&a, "one") || !public_bytes(&b, "two")) goto done;
    if (mode == KC_REDP2P_TCP) {
        phase = "local write shutdown";
        if (kc_redp2p_consumer_shutdown_write(one) ||
            kc_redp2p_consumer_send(one, "x", 1) != KC_REDP2P_ECLOSED)
            goto done;
        phase = "remote EOF";
        if (!public_count(&a.eof, 1)) goto done;
        phase = "consumer graceful disconnect";
        if (!public_count(&a.disconnected, 1)) goto done;
    } else {
        phase = "UDP callback close";
        if (kc_redp2p_consumer_shutdown_write(one) != KC_REDP2P_EINVAL ||
            kc_redp2p_consumer_send(one, "close", 5) ||
            !public_count(&a.disconnected, 1)) goto done;
    }
    phase = "publisher client disconnect";
    if (!public_count(&publisher.disconnected, 1) ||
        kc_redp2p_consumer_send(one, "x", 1) != KC_REDP2P_ECLOSED)
        goto done;
    kc_redp2p_consumer_close(one);
    one = NULL;
    phase = "surviving consumer transfer";
    if (kc_redp2p_consumer_send(two, "more", 4) ||
        !public_bytes(&b, "twomore")) goto done;
    phase = "reconnection open";
    c.userdata = &z;
    int reconnect = kc_redp2p_consumer_open(&three, &c);
    if (reconnect) {
        fprintf(stderr, "reconnection open: %s (%d)\n",
            kc_redp2p_strerror(reconnect), reconnect);
        goto done;
    }
    phase = "reconnection admission";
    if (!public_count(&publisher.connected, 3)) goto done;
    phase = "reconnection send";
    reconnect = kc_redp2p_consumer_send(three, "new", 3);
    if (reconnect) {
        fprintf(stderr, "reconnection send: %s (%d)\n",
            kc_redp2p_strerror(reconnect), reconnect);
        goto done;
    }
    phase = "reconnection receive";
    if (!public_bytes(&z, "new")) goto done;
    phase = "publisher-wide shutdown";
    kc_redp2p_publisher_close(pub);
    pub = NULL;
    if (!public_count(&b.disconnected, 1) ||
        !public_count(&z.disconnected, 1)) goto done;
    phase = "publication and callback cleanup";
    kc_redp2p_index_entry_t *entries = NULL;
    size_t count = 0;
    int rc = kc_redp2p_index_list(idx, &entries, &count);
    kc_redp2p_free(entries);
    ok = !rc && !count && !atomic_load(&publisher.failed) &&
        !atomic_load(&a.failed) && !atomic_load(&b.failed) &&
        !atomic_load(&z.failed);
done:
    if (!ok) {
        fprintf(stderr, "public channel failure: %s\n", phase);
        fprintf(stderr, "publisher: connected=%d disconnected=%d error=%d\n",
            atomic_load(&publisher.connected),
            atomic_load(&publisher.disconnected), atomic_load(&publisher.failed));
        fprintf(stderr, "third consumer: bytes=%u eof=%d disconnected=%d error=%d\n",
            atomic_load(&z.size), atomic_load(&z.eof),
            atomic_load(&z.disconnected), atomic_load(&z.failed));
    }
    kc_redp2p_consumer_close(three);
    kc_redp2p_consumer_close(two);
    kc_redp2p_consumer_close(one);
    kc_redp2p_publisher_close(replacement);
    kc_redp2p_publisher_close(pub);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Verify public UDP channel isolation and callback close.
 * @return Nonzero on success.
 */
static int public_udp_case(void) {
#ifdef _WIN32
    const char *base = "LOCALAPPDATA";
#else
    const char *base = "XDG_DATA_HOME";
#endif
    const char *value = getenv(base);
    char saved[4096];
    int present = value != NULL;
    if (present && (size_t)snprintf(saved, sizeof(saved), "%s", value) >=
        sizeof(saved)) return 0;
#ifdef _WIN32
    int configured = !_putenv_s(base, test_root) &&
        !_putenv_s("KC_PACT_DIR", "");
#else
    int configured = !setenv(base, test_root, 1) &&
        !unsetenv("KC_PACT_DIR");
#endif
    int ok = configured && public_channels_check(KC_REDP2P_UDP, 1);
#ifdef _WIN32
    int restored = !_putenv_s(base, present ? saved : "");
#else
    int restored = present ? !setenv(base, saved, 1) : !unsetenv(base);
#endif
    return use_store("index") && restored && ok;
}

/**
 * Verify public TCP channel isolation and directional shutdown.
 * @return Nonzero on success.
 */
static int public_tcp_case(void) {
    return public_channels_check(KC_REDP2P_TCP, 0);
}

/**
 * Exercise idle maintenance, independent bursts past the owner budget,
 * directional shutdown and callback producer retirement.
 * @return Nonzero on success.
 */
static int public_scheduler_case(void) {
    kc_redp2p_index_options_t options = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_publisher_t *pub = NULL;
    kc_redp2p_consumer_t *one = NULL, *two = NULL;
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    public_publisher_result publisher = {0};
    public_consumer_result a = {0}, b = {0};
    char address[64], first[49], second[49];
    uint16_t port;
    int ok = 0;
    options.tls = &identity;
    options.lease_ms = 4000;
    if (!use_store("index") || fixture_index_open(&idx, &options) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    snprintf(address, sizeof(address), "localhost:%u", (unsigned)port);
    p.index = c.index = address;
    p.id = c.id = "scheduler";
    p.password = "fixture";
    p.protocol = c.protocol = KC_REDP2P_TCP;
    p.max_clients = 2;
    p.max_queued_bytes = c.max_queued_bytes = 64;
    p.connect = public_connect;
    p.receive = public_echo;
    p.remote_eof = public_eof;
    p.disconnect = public_disconnect;
    p.error = public_pub_error;
    p.userdata = &publisher;
    c.receive = public_receive;
    c.remote_eof = public_consumer_eof;
    c.disconnect = public_consumer_disconnect;
    c.error = public_con_error;
    c.userdata = &a;
    if (!use_store("publisher") || kc_redp2p_publisher_open(&pub, &p) ||
        !use_store("consumer") || kc_redp2p_consumer_open(&one, &c))
        goto done;
    c.userdata = &b;
    if (kc_redp2p_consumer_open(&two, &c) ||
        !public_count(&publisher.connected, 2)) goto done;
    pause_ms(4200);
    kc_redp2p_index_entry_t *entries = NULL;
    size_t count = 0;
    int rc = kc_redp2p_index_list(idx, &entries, &count);
    int visible = !rc && count == 1 && !strcmp(entries[0].id, p.id);
    kc_redp2p_free(entries);
    if (!visible) goto done;
    for (unsigned i = 0; i < 48; ++i) {
        first[i] = (char)('a' + i % 26);
        second[i] = (char)('A' + i % 26);
        if (kc_redp2p_consumer_send(one, first + i, 1) ||
            kc_redp2p_consumer_send(two, second + i, 1)) goto done;
    }
    first[48] = second[48] = 0;
    if (kc_redp2p_consumer_shutdown_write(one) ||
        kc_redp2p_consumer_shutdown_write(two) ||
        !public_bytes(&a, first) || !public_bytes(&b, second) ||
        !public_count(&a.eof, 1) || !public_count(&b.eof, 1) ||
        !public_count(&a.disconnected, 1) ||
        !public_count(&b.disconnected, 1) ||
        !public_count(&publisher.disconnected, 2)) goto done;
    ok = !atomic_load(&a.failed) && !atomic_load(&b.failed) &&
        !atomic_load(&publisher.failed);
done:
    kc_redp2p_consumer_close(two);
    kc_redp2p_consumer_close(one);
    kc_redp2p_publisher_close(pub);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Retrieve exactly one peer contract for the publication in this role.
 * @return Nonzero on success.
 */
static int saved_peer(const char *side, int role, const char *id,
    redp2p_contract *out) {
    kc_pact_t *trust = NULL;
    redp2p_contract *items = NULL;
    size_t count = 0, found = 0;
    int ok = use_store(side) && !kc_pact_init(&trust) &&
        !redp2p_store_list(trust, role, &items, &count);
    for (size_t i = 0; ok && i < count; ++i) {
        if (items[i].kind != REDP2P_CONTRACT_PEER ||
            strcmp(items[i].id, id)) continue;
        if (items[i].phase != REDP2P_CONTRACT_READY) ok = 0;
        *out = items[i];
        ++found;
    }
    free(items);
    kc_pact_close(trust);
    return ok && found == 1;
}

/**
 * Verify fresh channels reuse trust across both endpoint restarts.
 * @return Nonzero on success.
 */
static int persistent_peer_check(int mode, const char *secret) {
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_publisher_t *pub = NULL;
    kc_redp2p_consumer_t *con = NULL;
    kc_pact_t *trust = NULL;
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    public_publisher_result publisher = {0};
    public_consumer_result result = {0};
    redp2p_contract original = {0}, remote = {0}, current = {0};
    char address[64];
    int ok = 0;
    if (public_index(&idx, address)) goto done;
    p.index = c.index = address;
    p.id = c.id = "public";
    p.password = "fixture";
    p.secret = c.secret = secret;
    p.protocol = c.protocol = mode;
    p.connect = public_connect;
    p.receive = public_echo;
    p.userdata = &publisher;
    c.receive = public_receive;
    c.userdata = &result;
    if (!use_store("publisher") || kc_redp2p_publisher_open(&pub, &p))
        goto done;
    for (int i = 0; i < 3; ++i) {
        if (i == 2) {
            kc_redp2p_publisher_close(pub);
            pub = NULL;
            p.password = NULL;
            if (!use_store("publisher") || kc_redp2p_publisher_open(&pub, &p))
                goto done;
        }
        atomic_store(&result.size, 0);
        if (!use_store("consumer") || kc_redp2p_consumer_open(&con, &c) ||
            !public_count(&publisher.connected, i + 1) ||
            kc_redp2p_consumer_send(con, "peer", 4) ||
            !public_bytes(&result, "peer")) goto done;
        kc_redp2p_consumer_close(con);
        con = NULL;
        if (!i) {
            if (!saved_peer("consumer", REDP2P_STORE_CONSUMER, c.id,
                    &original) ||
                !saved_peer("publisher", REDP2P_STORE_PUBLISHER, p.id,
                    &remote) ||
                strcmp(original.local, remote.uid) ||
                strcmp(original.uid, remote.local)) goto done;
        } else if (!saved_peer("consumer", REDP2P_STORE_CONSUMER, c.id,
                &current) || strcmp(current.uid, original.uid) ||
            strcmp(current.local, original.local) ||
            !saved_peer("publisher", REDP2P_STORE_PUBLISHER, p.id,
                &current) || strcmp(current.uid, remote.uid)) goto done;
    }
    kc_redp2p_publisher_close(pub);
    pub = NULL;
    if (!use_store("publisher") || kc_pact_init(&trust) ||
        redp2p_store_revoke(trust, REDP2P_STORE_PUBLISHER, remote.uid))
        goto done;
    kc_pact_close(trust);
    trust = NULL;
    if (kc_redp2p_publisher_open(&pub, &p) || !use_store("consumer"))
        goto done;
    if (!kc_redp2p_consumer_open(&con, &c) || con ||
        !saved_peer("consumer", REDP2P_STORE_CONSUMER, c.id, &current) ||
        strcmp(current.uid, original.uid)) goto done;
    if (kc_pact_init(&trust) ||
        redp2p_store_revoke(trust, REDP2P_STORE_CONSUMER, original.uid))
        goto done;
    kc_pact_close(trust);
    trust = NULL;
    atomic_store(&result.size, 0);
    if (kc_redp2p_consumer_open(&con, &c) ||
        !public_count(&publisher.connected, 4) ||
        kc_redp2p_consumer_send(con, "new", 3) ||
        !public_bytes(&result, "new") ||
        !saved_peer("consumer", REDP2P_STORE_CONSUMER, c.id, &current) ||
        !strcmp(current.uid, original.uid)) goto done;
    ok = 1;
done:
    kc_redp2p_consumer_close(con);
    kc_redp2p_publisher_close(pub);
    kc_pact_close(trust);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Exercise persistent peer trust over TCP.
 * @return Nonzero on success.
 */
static int persistent_peer_tcp_case(void) {
    return persistent_peer_check(KC_REDP2P_TCP, NULL);
}

/**
 * Exercise persistent peer trust over UDP.
 * @return Nonzero on success.
 */
static int persistent_peer_udp_case(void) {
    return persistent_peer_check(KC_REDP2P_UDP, NULL);
}

/**
 * Exercise protected persistent trust over UDP through the public API.
 * @return Nonzero on success.
 */
static int protected_peer_udp_case(void) {
    return persistent_peer_check(KC_REDP2P_UDP, "shared fixture");
}

/**
 * Find an identity with exact availability and reservation classification.
 * @return Nonzero on a matching entry.
 */
static int identity_present(const char *endpoint, const char *id,
    int online, int vip, size_t expected) {
    kc_redp2p_identity_entry_t *items = NULL;
    size_t count = 0;
    int ok = !kc_redp2p_index_contracts(endpoint, &items, &count) &&
        count == expected;
    int found = 0;
    for (size_t i = 0; i < count; ++i) {
        if (i && strcmp(items[i - 1].id, items[i].id) >= 0) ok = 0;
        if (!strcmp(items[i].id, id) && items[i].online == online &&
            items[i].vip == vip) found = 1;
    }
    kc_redp2p_free(items);
    return ok && found;
}

/**
 * Check a sorted local publication or consumer snapshot.
 * @return Nonzero on success.
 */
static int role_addresses(int role, const char *a, const char *b) {
    kc_redp2p_contract_entry_t *items = NULL;
    size_t count = 0;
    int rc = role == REDP2P_STORE_PUBLISHER ?
        kc_redp2p_publisher_list(&items, &count) :
        kc_redp2p_consumer_list(&items, &count);
    size_t expected = (a != NULL) + (b != NULL);
    int ok = !rc && count == expected;
    if (ok && a && b && strcmp(a, b) > 0) {
        const char *swap = a;
        a = b;
        b = swap;
    }
    if (ok && a) ok = !strcmp(items[0].address, a);
    if (ok && b) ok = !strcmp(items[a ? 1 : 0].address, b);
    if (!ok) {
        fprintf(stderr, "Role snapshot: %s, expected %zu, got %zu\n",
            kc_redp2p_strerror(rc), expected, count);
        for (size_t i = 0; i < count; ++i)
            fprintf(stderr, "Retained address: %s\n", items[i].address);
    }
    kc_redp2p_free(items);
    return ok;
}

/**
 * Run a local administration operation in a separately launched process.
 * @return Zero on success or three for an absent contract.
 */
static int management_worker(int argc, char **argv) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) return 2;
#endif
    int rc = KC_REDP2P_EINVAL;
    if (argc == 5 && !strcmp(argv[2], "index-delete"))
        rc = kc_redp2p_index_delete(argv[3], argv[4]);
    else if (argc == 4 && !strcmp(argv[2], "consumer-delete"))
        rc = kc_redp2p_consumer_delete(argv[3]);
    else if (argc == 4 && !strcmp(argv[2], "publisher-delete"))
        rc = kc_redp2p_publisher_delete(argv[3]);
    else if (argc == 4 && !strcmp(argv[2], "index-close"))
        rc = kc_redp2p_index_close_local(argv[3]);
    else if (argc == 4 && !strcmp(argv[2], "index-purge"))
        rc = kc_redp2p_index_delete_instance(argv[3]);
    else if (argc == 4 && !strcmp(argv[2], "publisher-close"))
        rc = kc_redp2p_publisher_close_local(argv[3]);
    else if (argc == 4 && !strcmp(argv[2], "consumer-close"))
        rc = kc_redp2p_consumer_close_local(argv[3]);
    else if (argc == 3 && !strcmp(argv[2], "index")) {
        kc_redp2p_index_t *idx = NULL;
        kc_redp2p_vip_t vip = {"stale", "fixture"};
        kc_redp2p_index_options_t opt = {0};
        opt.tls = &identity;
        opt.vips = &vip;
        opt.vip_count = 1;
        rc = fixture_index_open(&idx, &opt);
        if (!rc) for (;;) pause_ms(100);
        kc_redp2p_index_close(idx);
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return !rc ? 0 : rc == KC_REDP2P_NOT_FOUND ? 3 : 2;
}

/**
 * Verify two simultaneous indexes and role deletion across processes.
 * @return Nonzero on success.
 */
static int local_management_case(void) {
    kc_redp2p_index_t *a = NULL, *b = NULL;
    kc_redp2p_publisher_t *pa = NULL, *pb = NULL, *ordinary = NULL;
    kc_redp2p_consumer_t *ca = NULL, *cb = NULL;
    kc_redp2p_instance_entry_t *instances = NULL;
    kc_redp2p_identity_entry_t *items = NULL;
    kc_redp2p_vip_t av[] = {{"storage", "first"}, {"alpha", "first"}};
    kc_redp2p_vip_t bv[] = {{"storage", "second"}, {"zeta", "second"}};
    kc_redp2p_index_options_t oa = {0}, ob = {0};
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    public_publisher_result publisher = {0};
    public_consumer_result one = {0}, two = {0};
    child_process x = CHILD_NONE, y = CHILD_NONE;
    char ae[64], be[64], ah[64], bh[64];
    char aa[KC_REDP2P_ADDRESS_MAX + 1], ba[KC_REDP2P_ADDRESS_MAX + 1];
    char assigned[KC_REDP2P_ID_MAX + 1], ordinary_address[328];
    const char *address = NULL;
    uint16_t ap, bp;
    size_t count = 0;
    int ok = 0, xc = -1, yc = -1, status = KC_REDP2P_OK;
    const char *phase = "open independent indexes";
    oa.tls = ob.tls = &identity;
    oa.vips = av;
    ob.vips = bv;
    oa.vip_count = ob.vip_count = 2;
    phase = "select index store";
    if (!use_store("index")) goto done;
    phase = "open first index";
    status = fixture_index_open(&a, &oa);
    if (status) goto done;
    phase = "open second index";
    status = fixture_index_open(&b, &ob);
    if (status) goto done;
    phase = "query distinct index ports";
    status = kc_redp2p_index_port(a, &ap);
    if (!status) status = kc_redp2p_index_port(b, &bp);
    if (status) goto done;
    if (ap == bp) {
        fprintf(stderr, "Duplicate index port: %u\n", (unsigned)ap);
        goto done;
    }
    phase = "format index endpoints";
    status = redp2p_endpoint_format("127.0.0.1", ap, ae);
    if (!status) status = redp2p_endpoint_format("127.0.0.1", bp, be);
    if (status) goto done;
    snprintf(ah, sizeof(ah), "localhost:%u", (unsigned)ap);
    snprintf(bh, sizeof(bh), "localhost:%u", (unsigned)bp);
    phase = "format publication addresses";
    status = redp2p_role_address("storage", ah, aa);
    if (!status) status = redp2p_role_address("storage", bh, ba);
    if (status) goto done;
    phase = "enumerate independent indexes";
    status = kc_redp2p_index_instances(&instances, &count);
    if (status || count != 2 ||
        strcmp(instances[0].endpoint, instances[1].endpoint) >= 0 ||
        (strcmp(instances[0].endpoint, ae) &&
            strcmp(instances[1].endpoint, ae)) ||
        (strcmp(instances[0].endpoint, be) &&
            strcmp(instances[1].endpoint, be))) {
        fprintf(stderr, "Index snapshot: expected %s and %s, got %zu\n",
            ae, be, count);
        for (size_t i = 0; instances && i < count; ++i)
            fprintf(stderr, "Index endpoint: %s\n", instances[i].endpoint);
        goto done;
    }
    phase = "first index VIP snapshot";
    if (!identity_present(ae, "alpha", 0, 1, 2)) goto done;
    phase = "second index VIP snapshot";
    if (!identity_present(be, "zeta", 0, 1, 2)) goto done;
    phase = "absent index contracts";
    status = kc_redp2p_index_contracts("127.0.0.1:1", &items, &count);
    if (status != KC_REDP2P_NOT_FOUND || items || count) goto done;
    phase = "absent index identity";
    status = kc_redp2p_index_delete(ae, "missing");
    if (status != KC_REDP2P_NOT_FOUND) goto done;
    status = KC_REDP2P_OK;
    phase = "first VIP publisher";
    p.index = ah;
    p.id = "storage";
    p.password = "first";
    p.protocol = KC_REDP2P_UDP;
    p.connect = public_connect;
    p.receive = public_echo;
    p.userdata = &publisher;
    if (!use_store("publisher")) goto done;
    status = kc_redp2p_publisher_open(&pa, &p);
    if (status) goto done;
    phase = "second VIP publisher";
    p.index = bh;
    p.password = "second";
    status = kc_redp2p_publisher_open(&pb, &p);
    if (status) goto done;
    phase = "independent publisher address snapshot";
    if (!role_addresses(REDP2P_STORE_PUBLISHER, aa, ba)) goto done;
    phase = "consumer role isolation";
    if (!role_addresses(REDP2P_STORE_CONSUMER, NULL, NULL)) goto done;
    phase = "ordinary publisher at second index";
    p.id = p.password = NULL;
    status = kc_redp2p_publisher_open(&ordinary, &p);
    if (status) goto done;
    phase = "assigned publisher address";
    status = kc_redp2p_publisher_address(ordinary, &address);
    if (status || strlen(address) >= sizeof(ordinary_address)) goto done;
    strcpy(ordinary_address, address);
    const char *at = strchr(address, '@');
    if (!at || at - address != REDP2P_ASSIGNED_ID_SIZE) goto done;
    memcpy(assigned, address, (size_t)(at - address));
    assigned[at - address] = 0;
    kc_redp2p_publisher_close(ordinary);
    ordinary = NULL;
    phase = "active peer contracts";
    c.index = ah;
    c.id = "storage";
    c.protocol = KC_REDP2P_UDP;
    c.receive = public_receive;
    c.userdata = &one;
    if (!use_store("consumer")) goto done;
    status = kc_redp2p_consumer_open(&ca, &c);
    if (status) goto done;
    phase = "open second consumer contract";
    c.index = bh;
    c.userdata = &two;
    status = kc_redp2p_consumer_open(&cb, &c);
    if (status) goto done;
    phase = "consumer contract snapshots";
    if (!role_addresses(REDP2P_STORE_CONSUMER, aa, ba) ||
        !role_addresses(REDP2P_STORE_PUBLISHER, NULL, NULL) ||
        kc_redp2p_consumer_delete("missing@localhost") !=
            KC_REDP2P_NOT_FOUND) goto done;
    phase = "admit both publisher channels";
    if (!public_count(&publisher.connected, 2)) goto done;
    phase = "exchange datagrams across both indexes";
    status = kc_redp2p_consumer_send(ca, "one", 3);
    if (!status) status = kc_redp2p_consumer_send(cb, "two", 3);
    if (status || !public_bytes(&one, "one") || !public_bytes(&two, "two"))
        goto done;
    phase = "concurrent cross-process index deletion";
    if (!use_store("index") || !identity_present(ae, "storage", 1, 1, 2) ||
        !identity_present(be, "storage", 1, 1, 3)) goto done;
    char *delete_index[] = {(char *)test_program,
        (char *)"--management-worker", (char *)"index-delete", ae,
        (char *)"STORAGE", NULL};
    if (!start_child(delete_index, &x) || !start_child(delete_index, &y) ||
        !wait_child(&x, &xc) || !wait_child(&y, &yc) ||
        !((xc == 0 && yc == 3) || (xc == 3 && yc == 0)) ||
        !identity_present(ae, "storage", 0, 1, 2) ||
        !identity_present(be, "storage", 1, 1, 3)) goto done;
    redp2p_index_target target;
    redp2p_registration found;
    if (redp2p_index_target_init(&target, ah, 5000) ||
        redp2p_discover(&target, "storage", 0, &found) !=
            KC_REDP2P_NOT_FOUND ||
        kc_redp2p_consumer_send(ca, "live", 4) ||
        !public_bytes(&one, "onelive")) goto done;
    phase = "coordinated consumer deletion";
    char *delete_consumer[] = {(char *)test_program,
        (char *)"--management-worker", (char *)"consumer-delete", aa, NULL};
    if (!use_store("consumer") || !run_cli(delete_consumer, 0) ||
        kc_redp2p_consumer_send(ca, "x", 1) != KC_REDP2P_ECLOSED ||
        !role_addresses(REDP2P_STORE_CONSUMER, ba, NULL) ||
        kc_redp2p_consumer_send(cb, "ok", 2) ||
        !public_bytes(&two, "twook")) goto done;
    phase = "coordinated publisher deletion";
    char *delete_publisher[] = {(char *)test_program,
        (char *)"--management-worker", (char *)"publisher-delete", aa, NULL};
    if (!use_store("publisher") || !run_cli(delete_publisher, 0) ||
        kc_redp2p_publisher_delete(aa) != KC_REDP2P_NOT_FOUND ||
        !role_addresses(REDP2P_STORE_PUBLISHER, ba, ordinary_address))
        goto done;
    kc_pact_t *trust = NULL;
    redp2p_contract *contracts = NULL;
    size_t n = 0;
    if (kc_pact_init(&trust) ||
        redp2p_store_list(trust, REDP2P_STORE_PUBLISHER, &contracts, &n)) {
        kc_pact_close(trust);
        goto done;
    }
    int isolated = 1;
    for (size_t i = 0; i < n; ++i)
        if (!strcmp(contracts[i].authority, ah)) isolated = 0;
    free(contracts);
    kc_pact_close(trust);
    if (!isolated || kc_redp2p_consumer_send(cb, "still", 5) ||
        !public_bytes(&two, "twookstill")) goto done;
    kc_redp2p_consumer_close(cb);
    cb = NULL;
    kc_redp2p_publisher_close(pb);
    pb = NULL;
    kc_redp2p_index_close(a);
    a = NULL;
    kc_redp2p_index_close(b);
    b = NULL;
    phase = "offline snapshots and restart isolation";
    kc_redp2p_free(instances);
    instances = NULL;
    if (!use_store("index") ||
        kc_redp2p_index_instances(&instances, &count) || count || instances ||
        !identity_present(ae, "storage", 0, 1, 2) ||
        !identity_present(be, assigned, 0, 0, 3) ||
        kc_redp2p_index_delete(be, assigned) ||
        kc_redp2p_index_delete(be, assigned) != KC_REDP2P_NOT_FOUND ||
        !identity_present(be, "storage", 0, 1, 2)) goto done;
    ob.listen_port = bp;
    ob.vips = NULL;
    ob.vip_count = 0;
    if (kc_redp2p_index_open(&b, &ob) ||
        !identity_present(be, "zeta", 0, 1, 2) ||
        !identity_present(ae, "alpha", 0, 1, 2)) goto done;
    phase = "offline role deletion";
    if (!use_store("publisher") || kc_redp2p_publisher_delete(ba) ||
        kc_redp2p_publisher_delete(ordinary_address) ||
        !role_addresses(REDP2P_STORE_PUBLISHER, NULL, NULL) ||
        !use_store("consumer") || kc_redp2p_consumer_delete(ba) ||
        !role_addresses(REDP2P_STORE_CONSUMER, NULL, NULL)) goto done;
    ok = 1;
done:
    if (!ok) fprintf(stderr, "local management: %s (%s, %d, %d)\n",
        phase, kc_redp2p_strerror(status), xc, yc);
    stop_child(&x);
    stop_child(&y);
    kc_redp2p_free(instances);
    kc_redp2p_free(items);
    kc_redp2p_consumer_close(ca);
    kc_redp2p_consumer_close(cb);
    kc_redp2p_publisher_close(pa);
    kc_redp2p_publisher_close(pb);
    kc_redp2p_publisher_close(ordinary);
    kc_redp2p_index_close(a);
    kc_redp2p_index_close(b);
    return ok;
}

/**
 * Run a C lifecycle operation from a separate local process.
 * @return Nonzero for the expected process exit status.
 */
static int lifecycle_child(const char *op, const char *address, int status) {
    char *args[] = {(char *)test_program, (char *)"--management-worker",
        (char *)op, (char *)address, NULL};
    return run_cli(args, status);
}

/**
 * Verify graceful close, authenticated restart and full isolated deletion.
 * @return Nonzero on success.
 */
static int local_lifecycle_case(void) {
    kc_redp2p_index_t *a = NULL, *b = NULL;
    kc_redp2p_publisher_t *pub = NULL;
    kc_redp2p_consumer_t *one = NULL, *two = NULL;
    kc_redp2p_index_options_t opt = {0}, other = {0};
    kc_redp2p_vip_t vip = {"storage", "fixture"};
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    public_publisher_result publisher = {0};
    public_consumer_result received = {0};
    kc_redp2p_instance_entry_t *instances = NULL;
    kc_redp2p_identity_entry_t *entries = NULL;
    redp2p_contract original = {0}, restored = {0};
    char endpoint[64], neighbor[64], authority[64], directory[4096];
    char address[KC_REDP2P_ADDRESS_MAX + 1];
    uint16_t port, other_port, ignored;
    size_t count = 0;
    int ok = 0;
    const char *phase = "open isolated instances";
    opt.tls = other.tls = &identity;
    opt.vips = other.vips = &vip;
    opt.vip_count = other.vip_count = 1;
    if (!use_store("index") || fixture_index_open(&a, &opt) ||
        fixture_index_open(&b, &other) ||
        kc_redp2p_index_port(a, &port) ||
        kc_redp2p_index_port(b, &other_port) ||
        redp2p_endpoint_format("127.0.0.1", port, endpoint) ||
        redp2p_endpoint_format("127.0.0.1", other_port, neighbor) ||
        redp2p_instance_path(endpoint, directory)) goto done;
    snprintf(authority, sizeof(authority), "localhost:%u", (unsigned)port);
    if (redp2p_role_address(vip.id, authority, address)) goto done;
    p.index = c.index = authority;
    p.id = c.id = vip.id;
    p.password = vip.pass;
    p.protocol = c.protocol = KC_REDP2P_UDP;
    p.connect = public_connect;
    p.receive = public_echo;
    p.userdata = &publisher;
    c.receive = public_receive;
    c.userdata = &received;
    phase = "open publisher and two consumers";
    if (!use_store("publisher") || kc_redp2p_publisher_open(&pub, &p) ||
        !use_store("consumer") || kc_redp2p_consumer_open(&one, &c) ||
        kc_redp2p_consumer_open(&two, &c) ||
        !saved_peer("consumer", REDP2P_STORE_CONSUMER, vip.id, &original))
        goto done;
    phase = "close all local consumers without revocation";
    if (!lifecycle_child("consumer-close", address, 0) ||
        kc_redp2p_consumer_send(one, "x", 1) != KC_REDP2P_ECLOSED ||
        kc_redp2p_consumer_send(two, "x", 1) != KC_REDP2P_ECLOSED ||
        kc_redp2p_consumer_close_local(address) ||
        !role_addresses(REDP2P_STORE_CONSUMER, address, NULL) ||
        !saved_peer("consumer", REDP2P_STORE_CONSUMER, vip.id, &restored) ||
        strcmp(original.uid, restored.uid) ||
        kc_redp2p_consumer_close_local("missing@localhost") !=
            KC_REDP2P_NOT_FOUND) goto done;
    kc_redp2p_consumer_close(one);
    one = NULL;
    kc_redp2p_consumer_close(two);
    two = NULL;
    phase = "close publisher without revocation";
    if (!use_store("publisher") ||
        !lifecycle_child("publisher-close", address, 0) ||
        kc_redp2p_publisher_close_local(address) ||
        !role_addresses(REDP2P_STORE_PUBLISHER, address, NULL) ||
        kc_redp2p_publisher_close_local("missing@localhost") !=
            KC_REDP2P_NOT_FOUND) goto done;
    kc_redp2p_publisher_close(pub);
    pub = NULL;
    phase = "select index store for close";
    if (!use_store("index")) goto done;
    phase = "cross-process index close";
    if (!lifecycle_child("index-close", endpoint, 0)) goto done;
    phase = "closed index handle";
    int status = kc_redp2p_index_port(a, &ignored);
    if (status != KC_REDP2P_ECLOSED) {
        fprintf(stderr, "Index port after close: %s\n",
            kc_redp2p_strerror(status));
        goto done;
    }
    phase = "idempotent index close";
    status = kc_redp2p_index_close_local(endpoint);
    if (status) {
        fprintf(stderr, "Index close: %s\n", kc_redp2p_strerror(status));
        goto done;
    }
    phase = "offline ownership after close";
    if (!identity_present(endpoint, vip.id, 0, 1, 1)) goto done;
    phase = "neighbor ownership after close";
    if (!identity_present(neighbor, vip.id, 0, 1, 1)) goto done;
    phase = "remaining live index snapshot";
    status = kc_redp2p_index_instances(&instances, &count);
    if (status || count != 1 ||
        strcmp(instances[0].endpoint, neighbor)) {
        fprintf(stderr, "Live index snapshot: %s, count %zu\n",
            kc_redp2p_strerror(status), count);
        goto done;
    }
    kc_redp2p_free(instances);
    instances = NULL;
    kc_redp2p_index_close(a);
    a = NULL;
    opt.listen_port = port;
    p.password = NULL;
    phase = "restart exact index, publisher and consumer";
    if (fixture_index_open(&a, &opt) || !use_store("publisher") ||
        kc_redp2p_publisher_open(&pub, &p) || !use_store("consumer") ||
        kc_redp2p_consumer_open(&one, &c) ||
        kc_redp2p_consumer_send(one, "resume", 6) ||
        !public_bytes(&received, "resume") ||
        !saved_peer("consumer", REDP2P_STORE_CONSUMER, vip.id, &restored) ||
        strcmp(original.uid, restored.uid) ||
        strcmp(original.local, restored.local)) goto done;
    phase = "delete entire running index";
    if (!use_store("index") ||
        !lifecycle_child("index-purge", endpoint, 0) ||
        kc_redp2p_index_port(a, &ignored) != KC_REDP2P_ECLOSED ||
        redp2p_local_check(directory) != KC_REDP2P_NOT_FOUND ||
        kc_redp2p_index_contracts(endpoint, &entries, &count) !=
            KC_REDP2P_NOT_FOUND || entries || count ||
        kc_redp2p_index_close_local(endpoint) != KC_REDP2P_NOT_FOUND ||
        kc_redp2p_index_delete_instance(endpoint) != KC_REDP2P_NOT_FOUND ||
        !identity_present(neighbor, vip.id, 0, 1, 1) ||
        kc_redp2p_consumer_send(one, "live", 4) ||
        !public_bytes(&received, "resumelive")) goto done;
    kc_redp2p_consumer_close(one);
    one = NULL;
    kc_redp2p_publisher_close(pub);
    pub = NULL;
    kc_redp2p_index_close(a);
    a = NULL;
    phase = "fresh instance has no prior reservations or identities";
    opt.vips = NULL;
    opt.vip_count = 0;
    if (kc_redp2p_index_open(&a, &opt) ||
        kc_redp2p_index_contracts(endpoint, &entries, &count) ||
        entries || count || !use_store("publisher") ||
        !role_addresses(REDP2P_STORE_PUBLISHER, address, NULL) ||
        !use_store("consumer") ||
        !role_addresses(REDP2P_STORE_CONSUMER, address, NULL))
        goto done;
    phase = "delete offline neighboring instance";
    if (!use_store("index") || kc_redp2p_index_close_local(neighbor) ||
        kc_redp2p_index_delete_instance(neighbor) ||
        kc_redp2p_index_contracts(neighbor, &entries, &count) !=
            KC_REDP2P_NOT_FOUND || entries || count ||
        kc_redp2p_index_contracts(endpoint, &entries, &count) ||
        entries || count || kc_redp2p_index_instances(&instances, &count) ||
        count != 1 || strcmp(instances[0].endpoint, endpoint)) goto done;
    ok = 1;
done:
    if (!ok) fprintf(stderr, "local lifecycle: %s\n", phase);
    kc_redp2p_free(entries);
    kc_redp2p_free(instances);
    kc_redp2p_consumer_close(one);
    kc_redp2p_consumer_close(two);
    kc_redp2p_publisher_close(pub);
    kc_redp2p_index_close(a);
    kc_redp2p_index_close(b);
    return ok;
}

/**
 * Recover interrupted instance deletion and serialize concurrent purges.
 * @return Nonzero on success.
 */
static int interrupted_deletion_case(void) {
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_identity_entry_t *items = NULL;
    kc_redp2p_vip_t vip = {"reserved", "fixture"};
    child_process a = CHILD_NONE, b = CHILD_NONE;
    char endpoint[64], directory[4096], root[4096], marker[128];
    uint16_t port;
    size_t count = 0;
    int first = -1, second = -1, ok = 0;
    opt.tls = &identity;
    opt.vips = &vip;
    opt.vip_count = 1;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port) ||
        redp2p_endpoint_format("127.0.0.1", port, endpoint) ||
        redp2p_instance_path(endpoint, directory) ||
        redp2p_store_directory("redp2p-index", root, sizeof(root)))
        goto done;
    kc_redp2p_index_close(idx);
    idx = NULL;
    const char *name = strrchr(directory, '/');
    if (!name) goto done;
    int n = snprintf(marker, sizeof(marker), ".index-delete-%s",
        name + sizeof(REDP2P_INSTANCE_PREFIX));
    if (n <= 0 || (size_t)n >= sizeof(marker) ||
        redp2p_local_write(root, marker, endpoint, strlen(endpoint)) ||
        redp2p_local_remove(directory, ".index-endpoint")) goto done;
    opt.listen_port = port;
    opt.vips = NULL;
    opt.vip_count = 0;
    if (kc_redp2p_index_open(&idx, &opt) ||
        kc_redp2p_index_contracts(endpoint, &items, &count) ||
        items || count) goto done;
    char *args[] = {(char *)test_program, (char *)"--management-worker",
        (char *)"index-purge", endpoint, NULL};
    if (!start_child(args, &a) || !start_child(args, &b) ||
        !wait_child(&a, &first) || !wait_child(&b, &second) ||
        !((first == 0 && second == 3) || (first == 3 && second == 0)) ||
        redp2p_local_check(directory) != KC_REDP2P_NOT_FOUND ||
        kc_redp2p_index_port(idx, &port) != KC_REDP2P_ECLOSED) goto done;
    kc_redp2p_index_close(idx);
    idx = NULL;
    if (kc_redp2p_index_open(&idx, &opt) ||
        kc_redp2p_index_contracts(endpoint, &items, &count) ||
        items || count) goto done;
    ok = 1;
done:
    stop_child(&a);
    stop_child(&b);
    kc_redp2p_free(items);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Reject an administrative record with access granted to other accounts.
 * @return Nonzero on success, after restoring the fixture permissions.
 */
static int management_security_case(void) {
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_identity_entry_t *items = NULL;
    kc_redp2p_index_options_t opt = {0};
    kc_redp2p_vip_t vip = {"private", "fixture"};
    char endpoint[64], directory[REDP2P_LOCAL_PATH], marker[4096];
    uint16_t port;
    size_t count = 0;
    int ok = 0;
    opt.tls = &identity;
    opt.vips = &vip;
    opt.vip_count = 1;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &port)) goto done;
    if (redp2p_endpoint_format("127.0.0.1", port, endpoint)) goto done;
    kc_redp2p_index_close(idx);
    idx = NULL;
    if (redp2p_instance_path(endpoint, directory)) goto done;
    int n = snprintf(marker, sizeof(marker), "%s/.index-endpoint", directory);
    if (n <= 0 || (size_t)n >= sizeof(marker)) goto done;
#ifdef _WIN32
    HANDLE file = CreateFileA(marker, READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) goto done;
    PACL acl = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    DWORD status = GetSecurityInfo(file, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, NULL, NULL, &acl, NULL, &descriptor);
    if (status != ERROR_SUCCESS || !acl) {
        if (descriptor) LocalFree(descriptor);
        CloseHandle(file);
        goto done;
    }
    BYTE world[SECURITY_MAX_SID_SIZE];
    DWORD world_size = sizeof(world);
    DWORD capacity = acl->AclSize + sizeof(ACCESS_ALLOWED_ACE) +
        sizeof(world);
    PACL exposed = malloc(capacity);
    SECURITY_DESCRIPTOR sd;
    int changed = exposed &&
        CreateWellKnownSid(WinWorldSid, NULL, world, &world_size) &&
        InitializeAcl(exposed, capacity, ACL_REVISION);
    for (DWORD i = 0; changed && i < acl->AceCount; ++i) {
        void *ace = NULL;
        changed = GetAce(acl, i, &ace) &&
            AddAce(exposed, ACL_REVISION, MAXDWORD, ace,
                ((ACE_HEADER *)ace)->AceSize);
    }
    if (changed)
        changed = AddAccessAllowedAce(exposed, ACL_REVISION,
            FILE_GENERIC_READ, world) &&
            InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
            SetSecurityDescriptorDacl(&sd, TRUE, exposed, FALSE) &&
            SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED,
                SE_DACL_PROTECTED) &&
            SetKernelObjectSecurity(file, DACL_SECURITY_INFORMATION, &sd);
    if (changed) {
        int rc = kc_redp2p_index_contracts(endpoint, &items, &count);
        ok = rc == KC_REDP2P_ESTORE && !items && !count;
        if (!ok)
            fprintf(stderr, "Nonprivate record accepted: %s\n",
                kc_redp2p_strerror(rc));
    } else {
        fprintf(stderr, "Fixture ACL update failed: %lu\n",
            (unsigned long)GetLastError());
    }
    if (!SetKernelObjectSecurity(file, DACL_SECURITY_INFORMATION,
        descriptor)) {
        fprintf(stderr, "Fixture ACL restore failed: %lu\n",
            (unsigned long)GetLastError());
        ok = 0;
    }
    free(exposed);
    LocalFree(descriptor);
    CloseHandle(file);
#else
    if (chmod(marker, 0644)) goto done;
    ok = kc_redp2p_index_contracts(endpoint, &items, &count) ==
        KC_REDP2P_ESTORE && !items && !count;
    if (chmod(marker, 0600)) ok = 0;
#endif
    if (!identity_present(endpoint, "private", 0, 1, 1)) ok = 0;
done:
    kc_redp2p_free(items);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Exclude a crashed index registration and retain its offline reservation.
 * @return Nonzero on success.
 */
static int stale_instance_case(void) {
    child_process child = CHILD_NONE;
    kc_redp2p_instance_entry_t *items = NULL;
    size_t count = 0;
    char endpoint[64] = {0};
    char *args[] = {(char *)test_program, (char *)"--management-worker",
        (char *)"index", NULL};
    int ok = 0;
    if (!use_store("index") || !start_child(args, &child)) goto done;
    for (unsigned i = 0; i < 100; ++i) {
        if (kc_redp2p_index_instances(&items, &count)) goto done;
        if (count) break;
        pause_ms(20);
    }
    if (count != 1 || !identity_present(items[0].endpoint, "stale", 0, 1, 1))
        goto done;
    strcpy(endpoint, items[0].endpoint);
    kc_redp2p_free(items);
    items = NULL;
    stop_child(&child);
    if (kc_redp2p_index_instances(&items, &count) || count || items ||
        !identity_present(endpoint, "stale", 0, 1, 1)) goto done;
    ok = 1;
done:
    stop_child(&child);
    kc_redp2p_free(items);
    return ok;
}

#define HOLD_WAIT_MS 4000u
#define HOLD_REPLY_MS 4500u
#define HOLD_IO_MS 2000u

enum {
    HOLD_IDLE,
    HOLD_ARMED,
    HOLD_PENDING,
    HOLD_RELEASED,
    HOLD_EXPIRED
};

typedef struct {
    endpoint backend;
    atomic_int state;
} hold_fixture;

/**
 * Forward a real poll and retain its response until the test releases it.
 * @return Backend status.
 */
static int hold_forward(void *context, const char *source, int verified,
    const redp2p_message *msg, uint8_t *reply, size_t cap, size_t *size) {
    hold_fixture *fixture = context;
    int rc = forward_request(&fixture->backend, source, verified,
        msg, reply, cap, size);
    int armed = HOLD_ARMED;
    if (!rc && msg->operation == REDP2P_OP_PUNCH_POLL &&
        msg->flags == REDP2P_FLAG_CONTROL &&
        atomic_compare_exchange_strong(&fixture->state, &armed,
            HOLD_PENDING)) {
        uint64_t deadline = fixture_now() + HOLD_REPLY_MS;
        while (atomic_load(&fixture->state) == HOLD_PENDING &&
            fixture_now() < deadline) pause_ms(5);
        int pending = HOLD_PENDING;
        atomic_compare_exchange_strong(&fixture->state, &pending,
            HOLD_EXPIRED);
    }
    return rc;
}

/**
 * Record exact UDP datagrams using the public consumer capture.
 * @return void.
 */
static void hold_udp_receive(kc_redp2p_consumer_t *consumer,
    const void *data, size_t size, void *context) {
    public_consumer_result *result = context;
    if (size != 3) {
        atomic_store(&result->failed, 1);
        return;
    }
    public_receive(consumer, data, size, context);
}

/**
 * Wait for both exact echoes while the signaling response remains held.
 * @return Nonzero on success.
 */
static int hold_echoes(hold_fixture *fixture, public_consumer_result *a,
    public_consumer_result *b) {
    uint64_t deadline = fixture_now() + HOLD_IO_MS;
    while (fixture_now() < deadline &&
        atomic_load(&fixture->state) == HOLD_PENDING) {
        if (atomic_load(&a->failed) || atomic_load(&b->failed) ||
            atomic_load(&a->disconnected) || atomic_load(&b->disconnected))
            return 0;
        unsigned na = atomic_load(&a->size), nb = atomic_load(&b->size);
        if (na > 6 || nb > 6) return 0;
        if (na == 6 && nb == 6)
            return !memcmp(a->bytes, "onered", 6) &&
                !memcmp(b->bytes, "twosky", 6) &&
                atomic_load(&fixture->state) == HOLD_PENDING;
        pause_ms(5);
    }
    return 0;
}

/**
 * Arm the next authenticated poll and wait for the fixture to retain it.
 * @return Nonzero when the response is held.
 */
static int hold_poll(hold_fixture *fixture) {
    atomic_store(&fixture->state, HOLD_ARMED);
    uint64_t deadline = fixture_now() + HOLD_WAIT_MS;
    while (atomic_load(&fixture->state) == HOLD_ARMED &&
        fixture_now() < deadline) pause_ms(5);
    return atomic_load(&fixture->state) == HOLD_PENDING;
}

/**
 * Wait for a single named publication to become visible again.
 * @return Nonzero when the index has the expected active publication.
 */
static int hold_recovered(kc_redp2p_index_t *idx, const char *id) {
    uint64_t deadline = fixture_now() + 15000u;
    while (fixture_now() < deadline) {
        kc_redp2p_index_entry_t *entries = NULL;
        size_t count = 0;
        int rc = kc_redp2p_index_list(idx, &entries, &count);
        int ready = !rc && count == 1 && !strcmp(entries[0].id, id);
        kc_redp2p_free(entries);
        if (ready) return 1;
        if (rc || count > 1) return 0;
        pause_ms(20);
    }
    return 0;
}

typedef struct {
    kc_redp2p_publisher_t *publisher;
    atomic_int entered;
    atomic_int done;
} hold_close_job;

/**
 * Close the publisher while its owner has an outstanding signaling job.
 * @return Platform thread result.
 */
static THREAD_RESULT hold_close_thread(void *context) {
    hold_close_job *job = context;
    atomic_store(&job->entered, 1);
    kc_redp2p_publisher_close(job->publisher);
    atomic_store(&job->done, 1);
    return 0;
}

/**
 * Verify established channels, interruption recovery and shutdown.
 * @return Nonzero on success.
 */
static int public_hold_check(int mode) {
    const char *trusted[] = {"127.0.0.1"};
    kc_redp2p_index_options_t opt = {0}, proxy = {0};
    kc_redp2p_index_t *idx = NULL;
    redp2p_listener *terminator = NULL;
    hold_fixture fixture = {0};
    kc_redp2p_publisher_t *pub = NULL;
    kc_redp2p_consumer_t *one = NULL, *two = NULL, *three = NULL;
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    public_publisher_result publisher = {0};
    public_consumer_result a = {0}, b = {0}, z = {0};
    hold_close_job closing = {0};
    test_thread closer;
    int close_started = 0;
    char address[64];
    uint16_t port;
    int ok = 0;
    const char *phase = "HTTPS terminator setup";
    atomic_init(&fixture.state, HOLD_IDLE);
    opt.public_url = "https://localhost";
    opt.trusted_proxies = trusted;
    opt.trusted_proxy_count = 1;
    proxy.tls = &identity;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        kc_redp2p_index_port(idx, &fixture.backend.port) ||
        redp2p_listener_open(&terminator, &port, &proxy, hold_forward,
            &fixture)) goto done;
    snprintf(address, sizeof(address), "%s:%u", "localhost", (unsigned)port);
    p.index = c.index = address;
    p.id = c.id = "heldpoll";
    p.password = "fixture";
    p.protocol = c.protocol = mode;
    p.max_clients = 2;
    p.connect = public_connect;
    p.receive = public_echo;
    p.disconnect = public_disconnect;
    p.error = public_pub_error;
    p.userdata = &publisher;
    c.receive = mode == KC_REDP2P_UDP ? hold_udp_receive : public_receive;
    c.disconnect = public_consumer_disconnect;
    c.error = public_con_error;
    c.userdata = &a;
    phase = "establish two channels";
    if (!use_store("publisher") || kc_redp2p_publisher_open(&pub, &p) ||
        !use_store("consumer") || kc_redp2p_consumer_open(&one, &c))
        goto done;
    c.userdata = &b;
    if (kc_redp2p_consumer_open(&two, &c) ||
        !public_count(&publisher.connected, 2)) goto done;
    phase = "verify traffic before holding poll";
    if (kc_redp2p_consumer_send(one, "one", 3) ||
        kc_redp2p_consumer_send(two, "two", 3) ||
        !public_bytes(&a, "one") || !public_bytes(&b, "two") ||
        atomic_load(&publisher.failed)) goto done;
    phase = "wait for held poll response";
    if (!hold_poll(&fixture)) goto done;
    phase = "exchange on both channels while poll is held";
    if (kc_redp2p_consumer_send(one, "red", 3) ||
        kc_redp2p_consumer_send(two, "sky", 3) ||
        !hold_echoes(&fixture, &a, &b)) goto done;
    if (atomic_load(&publisher.failed) ||
        atomic_load(&publisher.connected) != 2 ||
        atomic_load(&publisher.disconnected) ||
        atomic_load(&fixture.state) != HOLD_PENDING) goto done;
    atomic_store(&fixture.state, HOLD_RELEASED);
    phase = "close one channel during the next held poll";
    if (!hold_poll(&fixture)) goto done;
    kc_redp2p_consumer_close(one);
    one = NULL;
    if (!public_count(&publisher.disconnected, 1) ||
        atomic_load(&fixture.state) != HOLD_PENDING ||
        atomic_load(&a.disconnected) != 1 ||
        kc_redp2p_consumer_send(two, "sun", 3) ||
        !public_bytes(&b, "twoskysun") ||
        atomic_load(&fixture.state) != HOLD_PENDING) goto done;
    atomic_store(&fixture.state, HOLD_RELEASED);
    phase = "interrupt index transport with a live channel";
    redp2p_listener_close(terminator);
    terminator = NULL;
    uint64_t deadline = fixture_now() + HOLD_WAIT_MS;
    while (!atomic_load(&publisher.failed) && fixture_now() < deadline)
        pause_ms(5);
    if (!transport_failed(atomic_load(&publisher.failed)) ||
        kc_redp2p_consumer_send(two, "sea", 3) ||
        !public_bytes(&b, "twoskysunsea") ||
        atomic_load(&b.disconnected)) goto done;
    phase = "restart index and recover publication";
    kc_redp2p_index_close(idx);
    idx = NULL;
    opt.listen_port = fixture.backend.port;
    proxy.listen_port = port;
    if (!use_store("index") || fixture_index_open(&idx, &opt) ||
        redp2p_listener_open(&terminator, &port, &proxy, hold_forward,
            &fixture) || !hold_recovered(idx, p.id) ||
        !hold_poll(&fixture)) goto done;
    atomic_store(&publisher.failed, 0);
    atomic_store(&fixture.state, HOLD_RELEASED);
    phase = "admit a new channel after recovery";
    c.userdata = &z;
    if (!use_store("consumer") || kc_redp2p_consumer_open(&three, &c) ||
        !public_count(&publisher.connected, 3) ||
        kc_redp2p_consumer_send(three, "new", 3) ||
        !public_bytes(&z, "new") ||
        kc_redp2p_consumer_send(two, "old", 3) ||
        !public_bytes(&b, "twoskysunseaold")) goto done;
    phase = "close publisher during held signaling";
    if (atomic_load(&publisher.failed) || !hold_poll(&fixture)) goto done;
    closing.publisher = pub;
    if (!start_thread(&closer, hold_close_thread, &closing)) goto done;
    close_started = 1;
    pub = NULL;
    if (!public_count(&closing.entered, 1) ||
        atomic_load(&fixture.state) != HOLD_PENDING) goto done;
    atomic_store(&fixture.state, HOLD_RELEASED);
    join_thread(&closer);
    close_started = 0;
    phase = "verify final callbacks and publication retirement";
    if (!atomic_load(&closing.done) ||
        !public_count(&b.disconnected, 1) ||
        !public_count(&z.disconnected, 1)) goto done;
    kc_redp2p_index_entry_t *entries = NULL;
    size_t count = 0;
    int rc = kc_redp2p_index_list(idx, &entries, &count);
    kc_redp2p_free(entries);
    ok = !rc && !count && atomic_load(&publisher.connected) == 3 &&
        atomic_load(&publisher.disconnected) == 3 &&
        atomic_load(&b.disconnected) == 1 &&
        atomic_load(&z.disconnected) == 1 &&
        !atomic_load(&publisher.failed) && !atomic_load(&a.failed) &&
        !atomic_load(&b.failed) && !atomic_load(&z.failed);
done:
    if (!ok)
        fprintf(stderr, "held poll failure: %s (state=%d, bytes=%u/%u)\n",
            phase, atomic_load(&fixture.state), atomic_load(&a.size),
            atomic_load(&b.size));
    atomic_store(&fixture.state, HOLD_RELEASED);
    if (close_started) join_thread(&closer);
    kc_redp2p_consumer_close(three);
    kc_redp2p_consumer_close(two);
    kc_redp2p_consumer_close(one);
    kc_redp2p_publisher_close(pub);
    redp2p_listener_close(terminator);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Verify both TCP channels deliver ordered echoes during a held poll.
 * @return Nonzero on success.
 */
static int public_hold_tcp_case(void) {
    return public_hold_check(KC_REDP2P_TCP);
}

/**
 * Verify both UDP channels deliver exact datagrams during a held poll.
 * @return Nonzero on success.
 */
static int public_hold_udp_case(void) {
    return public_hold_check(KC_REDP2P_UDP);
}

typedef struct {
    public_publisher_result result;
    kc_redp2p_publisher_t *publisher;
    atomic_int drained;
    atomic_int closing;
} load_publisher;

typedef struct {
    public_consumer_result result;
    atomic_int closing;
} load_consumer;

/**
 * Exercise deterministic queue pressure from a publisher admission callback.
 * @return void.
 */
static void load_connect(kc_redp2p_client_t *client, void *context) {
    load_publisher *state = context;
    public_connect(client, &state->result);
    if (kc_redp2p_client_send(client, "abcdefghijklmnop", 16) ||
        kc_redp2p_client_send(client, "q", 1) != KC_REDP2P_EBUSY ||
        kc_redp2p_client_send(client, "abcdefghijklmnopq", 17) !=
            KC_REDP2P_ETOOBIG)
        atomic_store(&state->result.failed, 1);
}

/**
 * Send the retained second chunk when the public queue accepts it.
 * @return void.
 */
static void load_drain(kc_redp2p_client_t *client, void *context) {
    load_publisher *state = context;
    if (kc_redp2p_client_send(client, "qrstuvwxyzABCDEF", 16))
        atomic_store(&state->result.failed, 1);
    atomic_fetch_add(&state->drained, 1);
}

/**
 * Echo accepted input or release the owned publisher from its callback.
 * @return void.
 */
static void load_receive(kc_redp2p_client_t *client, const void *data,
    size_t size, void *context) {
    load_publisher *state = context;
    int armed = 1;
    if (atomic_compare_exchange_strong(&state->closing, &armed, 2))
        kc_redp2p_publisher_close(state->publisher);
    else if (kc_redp2p_client_send(client, data, size))
        atomic_store(&state->result.failed, 1);
}

/**
 * Track final publisher channel callbacks during callback-owned close.
 * @return void.
 */
static void load_disconnect(kc_redp2p_client_t *client, int reason,
    void *context) {
    load_publisher *state = context;
    public_disconnect(client, reason, &state->result);
}

/**
 * Report unexpected errors from the loaded publisher.
 * @return void.
 */
static void load_error(int status, void *context) {
    load_publisher *state = context;
    public_pub_error(status, &state->result);
}

/**
 * Collect a complete stream and release the consumer from its callback.
 * @return void.
 */
static void load_consumer_receive(kc_redp2p_consumer_t *consumer,
    const void *data, size_t size, void *context) {
    load_consumer *state = context;
    public_receive(consumer, data, size, &state->result);
    int open = 0;
    if (atomic_load(&state->result.size) == 36 &&
        !memcmp(state->result.bytes + 32, "stop", 4) &&
        atomic_compare_exchange_strong(&state->closing, &open, 1))
        kc_redp2p_consumer_close(consumer);
}

/**
 * Publish final notification for the callback-owned consumer.
 * @return void.
 */
static void load_consumer_disconnect(kc_redp2p_consumer_t *consumer,
    int reason, void *context) {
    load_consumer *state = context;
    public_consumer_disconnect(consumer, reason, &state->result);
}

/**
 * Report an unexpected error from the callback-owned consumer.
 * @return void.
 */
static void load_consumer_error(int status, void *context) {
    load_consumer *state = context;
    public_con_error(status, &state->result);
}

/**
 * Verify public capacity, admission writes and independent callback closes.
 * @return Nonzero on success.
 */
static int public_load_case(void) {
    static load_publisher publisher;
    static load_consumer a;
    public_consumer_result b = {0};
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_consumer_t *one = NULL, *two = NULL, *rejected = NULL;
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    char address[64];
    const char *greeting = "abcdefghijklmnopqrstuvwxyzABCDEF";
    int ok = 0;
    if (public_index(&idx, address)) goto done;
    p.index = c.index = address;
    p.id = c.id = "load";
    p.password = "fixture";
    p.protocol = c.protocol = KC_REDP2P_TCP;
    p.max_clients = 2;
    p.max_queued_bytes = c.max_queued_bytes = 16;
    p.connect = load_connect;
    p.receive = load_receive;
    p.drain = load_drain;
    p.disconnect = load_disconnect;
    p.error = load_error;
    p.userdata = &publisher;
    c.receive = load_consumer_receive;
    c.disconnect = load_consumer_disconnect;
    c.error = load_consumer_error;
    c.userdata = &a;
    if (!use_store("publisher") ||
        kc_redp2p_publisher_open(&publisher.publisher, &p) ||
        !use_store("consumer")) goto done;
    c.protocol = KC_REDP2P_UDP;
    if (!kc_redp2p_consumer_open(&rejected, &c) || rejected) goto done;
    c.protocol = KC_REDP2P_TCP;
    if (kc_redp2p_consumer_open(&one, &c)) goto done;
    c.receive = public_receive;
    c.disconnect = public_consumer_disconnect;
    c.error = public_con_error;
    c.userdata = &b;
    if (kc_redp2p_consumer_open(&two, &c) ||
        !public_count(&publisher.result.connected, 2) ||
        !public_count(&publisher.drained, 2) ||
        !public_bytes(&a.result, greeting) || !public_bytes(&b, greeting) ||
        kc_redp2p_consumer_send(one, "stop", 4) ||
        !public_count(&a.result.disconnected, 1) ||
        !public_count(&publisher.result.disconnected, 1)) goto done;
    one = NULL;
    if (kc_redp2p_consumer_send(two, "more", 4) ||
        !public_bytes(&b, "abcdefghijklmnopqrstuvwxyzABCDEFmore")) goto done;
    atomic_store(&publisher.closing, 1);
    if (kc_redp2p_consumer_send(two, "end", 3) ||
        !public_count(&publisher.result.disconnected, 2) ||
        !public_count(&b.disconnected, 1)) goto done;
    for (unsigned i = 0; i < 400; ++i) {
        kc_redp2p_index_entry_t *entries = NULL;
        size_t count = 0;
        int rc = kc_redp2p_index_list(idx, &entries, &count);
        kc_redp2p_free(entries);
        if (rc) goto done;
        if (!count) {
            ok = atomic_load(&publisher.closing) == 2 &&
                atomic_load(&publisher.result.connected) == 2 &&
                atomic_load(&publisher.result.disconnected) == 2 &&
                atomic_load(&publisher.drained) == 2 &&
                atomic_load(&a.result.disconnected) == 1 &&
                atomic_load(&b.disconnected) == 1 &&
                !atomic_load(&publisher.result.failed) &&
                !atomic_load(&a.result.failed) && !atomic_load(&b.failed);
            break;
        }
        pause_ms(10);
    }
done:
    kc_redp2p_consumer_close(rejected);
    if (one && !atomic_exchange(&a.closing, 1))
        kc_redp2p_consumer_close(one);
    kc_redp2p_consumer_close(two);
    if (atomic_exchange(&publisher.closing, 3) != 2)
        kc_redp2p_publisher_close(publisher.publisher);
    kc_redp2p_index_close(idx);
    return ok;
}

typedef struct {
    atomic_int failure;
    atomic_int connections;
    uint16_t ports[2];
} bridge_echo_result;

/**
 * Count independent local service TCP connections.
 * @return void.
 */
static void bridge_echo_connect(kc_netl_peer_t *peer, void *context) {
    bridge_echo_result *result = context;
    int n = atomic_load(&result->connections);
    if (n < 2) result->ports[n] = kc_netl_peer_port(peer);
    atomic_store(&result->connections, n + 1);
}

/**
 * Echo one TCP chunk or UDP datagram through the local service.
 * @return void.
 */
static void bridge_echo_receive(kc_netl_peer_t *peer, const void *data,
    size_t size, void *context) {
    bridge_echo_result *result = context;
    if (kc_netl_peer_protocol(peer) == KC_NETL_UDP) {
        uint16_t port = kc_netl_peer_port(peer);
        int n = atomic_load(&result->connections);
        if (n < 2 && (!n || result->ports[0] != port)) {
            result->ports[n] = port;
            atomic_store(&result->connections, n + 1);
        }
    }
    if (kc_netl_peer_send(peer, data, size))
        atomic_store(&result->failure, 1);
}

/**
 * End the local echo service's write direction after queued responses.
 * @return void.
 */
static void bridge_echo_eof(kc_netl_peer_t *peer, void *context) {
    bridge_echo_result *result = context;
    if (kc_netl_peer_shutdown_write(peer))
        atomic_store(&result->failure, 1);
}

/**
 * Retain the first local service failure.
 * @return void.
 */
static void bridge_echo_error(int status, void *context) {
    bridge_echo_result *result = context;
    atomic_store(&result->failure, status ? status : 1);
}

/**
 * Extend only the bridge fixture deadline for two pending peer handshakes.
 * @return void.
 */
static void bridge_tcp_connect(kc_netl_peer_t *peer, void *context) {
    tcp_connected(peer, context);
    tcp_side *side = context;
    if (kc_netl_peer_set_deadline(peer, 15000))
        atomic_store(&side->failed, 1);
}

typedef struct {
    atomic_int ready;
    atomic_int failed;
    atomic_uint size;
    uint8_t bytes[3];
} bridge_udp_result;

/**
 * Capture one exact UDP response on a local consumer peer.
 * @return void.
 */
static void bridge_udp_receive(kc_netl_peer_t *peer, const void *data,
    size_t size, void *context) {
    (void)peer;
    bridge_udp_result *result = context;
    if (size != 3) {
        atomic_store(&result->failed, 1);
        return;
    }
    if (!memcmp(data, "syn", 3)) {
        atomic_store(&result->ready, 1);
        return;
    }
    if (!atomic_load(&result->size)) {
        memcpy(result->bytes, data, size);
        atomic_store(&result->size, (unsigned)size);
    }
}

/**
 * Record local UDP socket failure.
 * @return void.
 */
static void bridge_udp_error(int status, void *context) {
    bridge_udp_result *result = context;
    atomic_store(&result->failed, status ? status : 1);
}

/**
 * Wait for one UDP association without competing setup work.
 * @return Nonzero once the local echo crosses the bridge.
 */
static int bridge_udp_ready(kc_netl_t *peer, bridge_udp_result *result,
    bridge_echo_result *echo) {
    uint64_t deadline = connection_now() + REDP2P_PENDING_MS + 1000u;
    uint64_t retry = 0;
    while (connection_now() < deadline) {
        if (atomic_load(&echo->failure) || atomic_load(&result->failed))
            return 0;
        if (atomic_load(&result->ready)) return 1;
        uint64_t now = connection_now();
        if (now >= retry) {
            retry = now + 500u;
            if (kc_netl_send(peer, "syn", 3, NULL)) return 0;
        }
        pause_ms(10);
    }
    return 0;
}

/**
 * Exercise independent local TCP or UDP peers through public bridges.
 * @return Nonzero on success.
 */
static int public_bridge_check(int mode, int proxied) {
    kc_redp2p_index_t *idx = NULL;
    redp2p_listener *terminator = NULL;
    endpoint backend = {0};
    kc_redp2p_bridge_t *pub = NULL, *con = NULL;
    kc_netl_t *service = NULL, *one = NULL, *two = NULL;
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    kc_redp2p_bridge_options_t bridge = {0};
    kc_netl_options_t local = {0};
    kc_netl_endpoint_t endpoint = {0};
    bridge_echo_result echo = {0};
    tcp_side a = {.guard = ATOMIC_FLAG_INIT, .client = 1};
    tcp_side b = {.guard = ATOMIC_FLAG_INIT, .client = 1};
    bridge_udp_result ua = {0}, ub = {0};
    char address[64];
    uint16_t port;
    int ok = 0;
    if (proxied) {
        const char *trusted[] = {"127.0.0.1"};
        kc_redp2p_index_options_t options = {0}, proxy = {0};
        options.public_url = "https://localhost";
        options.trusted_proxies = trusted;
        options.trusted_proxy_count = 1;
        proxy.tls = &identity;
        if (!use_store("index") || fixture_index_open(&idx, &options) ||
            kc_redp2p_index_port(idx, &backend.port) ||
            redp2p_listener_open(&terminator, &port, &proxy,
                forward_request, &backend)) goto done;
        snprintf(address, sizeof(address), "%s:%u", "localhost",
            (unsigned)port);
    } else if (public_index(&idx, address)) goto done;
    local.host = "127.0.0.1";
    local.protocol = mode == KC_REDP2P_TCP ? KC_NETL_TCP : KC_NETL_UDP;
    local.tcp_mode = KC_NETL_TCP_LISTEN;
    local.udp_mode = KC_NETL_UDP_BIND;
    local.directional = 1;
    local.connect = bridge_echo_connect;
    local.remote_eof = bridge_echo_eof;
    if (kc_netl_open(&service, &local, bridge_echo_receive, NULL,
        bridge_echo_error, &echo) || kc_netl_local(service, &endpoint))
        goto done;
    p.index = c.index = address;
    p.id = c.id = "bridge";
    p.password = "fixture";
    p.protocol = c.protocol = mode;
    p.error = c.error = bridge_echo_error;
    p.userdata = c.userdata = &echo;
    p.max_clients = 2;
    bridge.publisher = &p;
    bridge.port = endpoint.port;
    bridge.max_peers = 2;
    if (!use_store("publisher") || kc_redp2p_bridge_open(&pub, &bridge))
        goto done;
    bridge.publisher = NULL;
    bridge.consumer = &c;
    bridge.port = 0;
    if (!use_store("consumer") || kc_redp2p_bridge_open(&con, &bridge) ||
        kc_redp2p_bridge_port(con, &port) || !port) goto done;
    local = (kc_netl_options_t){0};
    local.host = "127.0.0.1";
    local.port = port;
    local.protocol = mode == KC_REDP2P_TCP ? KC_NETL_TCP : KC_NETL_UDP;
    local.connect_timeout_ms = 2000;
    if (mode == KC_REDP2P_TCP) {
        local.tcp_mode = KC_NETL_TCP_CONNECT;
        local.directional = 1;
        local.max_queued_bytes = 2 * TCP_CHUNK - 1;
        local.max_total_queued_bytes = 2 * TCP_CHUNK - 1;
        local.connect = bridge_tcp_connect;
        local.remote_eof = tcp_eof;
        local.drain = tcp_drained;
        local.disconnect_ex = tcp_disconnected;
        if (kc_netl_open(&one, &local, tcp_received, NULL, tcp_failed, &a) ||
            kc_netl_open(&two, &local, tcp_received, NULL, tcp_failed, &b))
            goto done;
        for (unsigned i = 0; i < 1200; ++i) {
            if (atomic_load(&echo.failure) || atomic_load(&a.failed) ||
                atomic_load(&b.failed)) goto done;
            if (atomic_load(&a.eof) && atomic_load(&b.eof) &&
                atomic_load(&a.reason) && atomic_load(&b.reason)) {
                ok = tcp_ordered(a.bytes, a.size) &&
                    tcp_ordered(b.bytes, b.size) &&
                    atomic_load(&a.drained) == 1 &&
                    atomic_load(&b.drained) == 1;
                break;
            }
            pause_ms(10);
        }
    } else {
        if (kc_netl_open(&one, &local, bridge_udp_receive, NULL,
            bridge_udp_error, &ua) ||
            kc_netl_open(&two, &local, bridge_udp_receive, NULL,
                bridge_udp_error, &ub) || !bridge_udp_ready(one, &ua, &echo) ||
            !bridge_udp_ready(two, &ub, &echo)) goto done;
        uint64_t deadline = connection_now() + 6000u;
        uint64_t retry = 0;
        while (connection_now() < deadline) {
            if (atomic_load(&echo.failure) || atomic_load(&ua.failed) ||
                atomic_load(&ub.failed)) goto done;
            if (atomic_load(&ua.size) && atomic_load(&ub.size)) {
                ok = !memcmp(ua.bytes, "one", 3) &&
                    !memcmp(ub.bytes, "two", 3);
                break;
            }
            uint64_t now = connection_now();
            if (now >= retry) {
                retry = now + 500u;
                if (!atomic_load(&ua.size) &&
                    kc_netl_send(one, "one", 3, NULL)) goto done;
                if (!atomic_load(&ub.size) &&
                    kc_netl_send(two, "two", 3, NULL)) goto done;
            }
            pause_ms(10);
        }
    }
    ok = ok && atomic_load(&echo.connections) == 2 &&
        echo.ports[0] && echo.ports[1] && echo.ports[0] != echo.ports[1];
done:
    kc_netl_close(two);
    kc_netl_close(one);
    kc_redp2p_bridge_close(con);
    kc_redp2p_bridge_close(pub);
    kc_netl_close(service);
    redp2p_listener_close(terminator);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Verify library-owned TCP endpoint composition without the CLI.
 * @return Nonzero on success.
 */
static int public_bridge_tcp_case(void) {
    return public_bridge_check(KC_REDP2P_TCP, 0);
}

/**
 * Verify library-owned UDP endpoint composition without the CLI.
 * @return Nonzero on success.
 */
static int public_bridge_udp_case(void) {
    return public_bridge_check(KC_REDP2P_UDP, 1);
}

/**
 * Write one temporary identity file used by real CLI processes.
 * @return Nonzero on success.
 */
static int process_identity(char path[600], const char *name,
    const char *data) {
    snprintf(path, 600, "%s/%s", test_root, name);
    FILE *fp = fopen(path, "wb");
    if (!fp) return 0;
    size_t n = strlen(data);
    int ok = fwrite(data, 1, n, fp) == n;
    return !fclose(fp) && ok;
}

typedef struct {
    child_process handle;
#ifdef _WIN32
    HANDLE input;
#else
    int input;
#endif
} supervised_process;

#ifdef _WIN32
#define SUPERVISED_NONE {CHILD_NONE, NULL}
#else
#define SUPERVISED_NONE {CHILD_NONE, -1}
#endif

/**
 * Start a CLI with private input and output pipes and await readiness.
 * @return Nonzero after a valid bound port is reported.
 */
static int process_ready(char *const args[], supervised_process *child,
    uint16_t *port, char *address) {
    char line[KC_REDP2P_ADDRESS_MAX + 2] = {0};
    size_t n = 0;
    uint64_t deadline = connection_now() + 30000;
#ifdef _WIN32
    char command[4096];
    size_t pos = 0;
    for (size_t i = 0; args[i]; ++i) {
        int written = snprintf(command + pos, sizeof(command) - pos,
            "%s\"%s\"", pos ? " " : "", args[i]);
        if (written <= 0 || (size_t)written >= sizeof(command) - pos)
            return 0;
        pos += (size_t)written;
    }
    SECURITY_ATTRIBUTES attributes = {sizeof(attributes), NULL, TRUE};
    HANDLE input = NULL, output = NULL, reader = NULL, writer = NULL;
    STARTUPINFO info = {0};
    PROCESS_INFORMATION process = {0};
    BOOL started = FALSE;
    if (!CreatePipe(&input, &output, &attributes, 0) ||
        !CreatePipe(&reader, &writer, &attributes, 0) ||
        !SetHandleInformation(input, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(writer, HANDLE_FLAG_INHERIT, 0)) goto launch_done;
    HANDLE diagnostic = GetStdHandle(STD_ERROR_HANDLE), error = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), diagnostic, GetCurrentProcess(),
        &error, 0, TRUE, DUPLICATE_SAME_ACCESS)) goto launch_done;
    info.cb = sizeof(info);
    info.dwFlags = STARTF_USESTDHANDLES;
    info.hStdInput = reader;
    info.hStdOutput = output;
    info.hStdError = error;
    started = CreateProcessA(NULL, command, NULL, NULL, TRUE,
        CREATE_NO_WINDOW, NULL, NULL, &info, &process);
    CloseHandle(error);
launch_done:
    if (reader) CloseHandle(reader);
    if (output) CloseHandle(output);
    if (!started) {
        if (input) CloseHandle(input);
        if (writer) CloseHandle(writer);
        fprintf(stderr, "process launch failed: %s\n", args[1]);
        return 0;
    }
    child->handle = process.hProcess;
    child->input = writer;
    CloseHandle(process.hThread);
    while (n < sizeof(line) - 1 && connection_now() < deadline) {
        DWORD available = 0, count = 0;
        if (!PeekNamedPipe(input, NULL, 0, NULL, &available, NULL)) break;
        if (!available) {
            if (WaitForSingleObject(child->handle, 0) != WAIT_TIMEOUT) break;
            pause_ms(10);
            continue;
        }
        if (!ReadFile(input, line + n, 1, &count, NULL) || count != 1)
            break;
        if (line[n] == '\r') continue;
        if (line[n++] == '\n') break;
    }
    CloseHandle(input);
#else
    int fd[2], control[2];
    if (pipe(fd)) return 0;
    if (pipe(control)) {
        close(fd[0]);
        close(fd[1]);
        return 0;
    }
    if (fcntl(control[1], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(fd[0], F_SETFD, FD_CLOEXEC) < 0) {
        close(fd[0]);
        close(fd[1]);
        close(control[0]);
        close(control[1]);
        return 0;
    }
    child->handle = fork();
    if (!child->handle) {
        close(fd[0]);
        close(control[1]);
        if (dup2(control[0], STDIN_FILENO) < 0 ||
            dup2(fd[1], STDOUT_FILENO) < 0) _exit(127);
        if (control[0] != STDIN_FILENO) close(control[0]);
        if (fd[1] != STDOUT_FILENO) close(fd[1]);
        execv(args[0], args);
        _exit(127);
    }
    close(fd[1]);
    close(control[0]);
    if (child->handle <= 0) {
        close(control[1]);
        close(fd[0]);
        return 0;
    }
    child->input = control[1];
    while (n < sizeof(line) - 1 && connection_now() < deadline) {
        struct pollfd probe = {fd[0], POLLIN, 0};
        int rc = poll(&probe, 1, 100);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) break;
        if (!rc) continue;
        if (read(fd[0], line + n, 1) != 1) break;
        if (line[n++] == '\n') break;
    }
    close(fd[0]);
#endif
    if (address) {
        if (!n || line[n - 1] != '\n' || n > KC_REDP2P_ADDRESS_MAX + 1 ||
            !strchr(line, '@')) return 0;
        line[n - 1] = 0;
        strcpy(address, line);
        return 1;
    }
    unsigned value = 0;
    char end = 0;
    if (sscanf(line, "port=%u%c", &value, &end) != 2 ||
        end != '\n' || !value || value > UINT16_MAX) {
        fprintf(stderr, "process readiness failed: %s\n", args[1]);
        return 0;
    }
    *port = (uint16_t)value;
    return 1;
}

/**
 * Close the supervisor input and require successful orderly process exit.
 * @return Nonzero only when the child exits successfully.
 */
static int process_finish(supervised_process *child, const char *role) {
#ifdef _WIN32
    if (!child->handle) return 1;
    if (child->input) CloseHandle(child->input);
    child->input = NULL;
    DWORD code = 1;
    DWORD waited = WaitForSingleObject(child->handle, 30000);
    int ok = waited == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child->handle, &code) && code == 0;
    if (waited != WAIT_OBJECT_0) {
        fprintf(stderr, "process shutdown timeout: %s\n", role);
        TerminateProcess(child->handle, 1);
        WaitForSingleObject(child->handle, INFINITE);
    } else if (!ok)
        fprintf(stderr, "process exit failed: %s (%lu)\n", role,
            (unsigned long)code);
    CloseHandle(child->handle);
    child->handle = CHILD_NONE;
    return ok;
#else
    if (child->handle <= 0) return 1;
    if (child->input >= 0) close(child->input);
    child->input = -1;
    int status = 0;
    uint64_t deadline = connection_now() + 30000;
    while (connection_now() < deadline) {
        pid_t result = waitpid(child->handle, &status, WNOHANG);
        if (result == child->handle) {
            child->handle = CHILD_NONE;
            if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 1;
            fprintf(stderr, "process exit failed: %s (%d)\n", role,
                WIFEXITED(status) ? WEXITSTATUS(status) : -1);
            return 0;
        }
        if (result < 0 && errno != EINTR) {
            child->handle = CHILD_NONE;
            return 0;
        }
        pause_ms(10);
    }
    fprintf(stderr, "process shutdown timeout: %s\n", role);
    kill(child->handle, SIGKILL);
    while (waitpid(child->handle, &status, 0) < 0 && errno == EINTR) {}
    child->handle = CHILD_NONE;
    return 0;
#endif
}

/**
 * Invoke a detached CLI start and require the invoking process to exit.
 * @return Nonzero for one readiness line followed by successful exit.
 */
static int detached_ready(char *const args[], uint16_t *port, char *address) {
    supervised_process child = SUPERVISED_NONE;
    int ok = process_ready(args, &child, port, address);
    if (!process_finish(&child, args[1])) ok = 0;
    return ok;
}

/**
 * Dispatch a management command through the actual CLI.
 * @return Nonzero for the expected exit status.
 */
static int cli_manage(const char *role, const char *target, const char *id,
    const char *flag, int status) {
    char *args[6] = {(char *)cli(), (char *)role};
    size_t n = 2;
    if (target) args[n++] = (char *)target;
    if (id) args[n++] = (char *)id;
    args[n] = (char *)flag;
    return run_cli(args, status);
}

/**
 * Select the same eligible local STUN address as the index fixtures.
 * @return Nonzero for a usable endpoint.
 */
static int process_stun(char value[300]) {
    redp2p_direct *direct = NULL;
    redp2p_registration snapshot = {"fixture", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_udp_endpoint endpoint;
    int rc = redp2p_direct_open(&direct, NULL, 0, NULL, 0);
    if (!rc) rc = redp2p_candidates_collect(direct, &snapshot);
    if (!rc && !snapshot.count) rc = KC_REDP2P_ENET;
    if (!rc) rc = redp2p_candidate_endpoint(&snapshot.candidates[0], &endpoint);
    if (!rc) snprintf(value, 300, strchr(endpoint.host, ':') ?
        "[%s]:%u" : "%s:%u", endpoint.host, 0u);
    redp2p_direct_close(direct);
    return !rc;
}

/**
 * Send all bytes on a TCP fixture and end its local write direction.
 * @return Nonzero on success.
 */
static int process_tcp_send(test_socket fd, const void *data, size_t size) {
    const uint8_t *bytes = data;
    while (size) {
        int n = (int)send(fd, (const char *)bytes, (int)size, 0);
        if (n <= 0) return 0;
        bytes += n;
        size -= (size_t)n;
    }
#ifdef _WIN32
    return !shutdown(fd, SD_SEND);
#else
    return !shutdown(fd, SHUT_WR);
#endif
}

/**
 * Read an exact ordered echo followed by directional EOF.
 * @return Nonzero when all bytes and EOF match.
 */
static int process_tcp_receive(test_socket fd, const void *data, size_t size) {
    uint8_t buf[1024];
    const uint8_t *bytes = data;
    while (size) {
        size_t limit = size < sizeof(buf) ? size : sizeof(buf);
        int n = (int)recv(fd, (char *)buf, (int)limit, 0);
        if (n <= 0 || memcmp(buf, bytes, (size_t)n)) return 0;
        bytes += n;
        size -= (size_t)n;
    }
    return recv(fd, (char *)buf, 1, 0) == 0;
}

typedef struct {
    test_socket fd;
    const uint8_t *data;
    size_t size;
    int ok;
} bridge_bulk_job;

/**
 * Feed a burst larger than the bridge queues, ending with ordered EOF.
 * @return Platform thread result.
 */
static THREAD_RESULT bridge_bulk_send(void *context) {
    bridge_bulk_job *job = context;
    job->ok = process_tcp_send(job->fd, job->data, job->size);
    return 0;
}

/**
 * Exercise bounded TCP bridges with a burst and a delayed local reader.
 * @return Nonzero on success.
 */
static int bridge_bulk_case(void) {
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_bridge_t *pub = NULL, *con = NULL;
    kc_netl_t *service = NULL;
    kc_netl_options_t local = {0};
    kc_netl_endpoint_t endpoint = {0};
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    kc_redp2p_bridge_options_t bridge = {0};
    bridge_echo_result echo = {0};
    test_socket fd = BAD_SOCKET;
    test_thread sender;
    int started = 0, ok = 0;
    char address[64];
    uint16_t port = 0;
    const size_t size = 1024u * 1024u;
    uint8_t *data = malloc(size);
    bridge_bulk_job job = {BAD_SOCKET, data, size, 0};
    if (!data || public_index(&idx, address)) goto done;
    for (size_t i = 0; i < size; ++i) data[i] = (uint8_t)(i ^ (i >> 8));
    local.host = "127.0.0.1";
    local.protocol = KC_NETL_TCP;
    local.tcp_mode = KC_NETL_TCP_LISTEN;
    local.directional = 1;
    local.connect = bridge_echo_connect;
    local.remote_eof = bridge_echo_eof;
    if (kc_netl_open(&service, &local, bridge_echo_receive, NULL,
        bridge_echo_error, &echo) || kc_netl_local(service, &endpoint))
        goto done;
    p.index = c.index = address;
    p.id = c.id = "bridge";
    p.password = "fixture";
    p.protocol = c.protocol = KC_REDP2P_TCP;
    p.max_queued_bytes = c.max_queued_bytes = 16384u;
    p.error = c.error = bridge_echo_error;
    p.userdata = c.userdata = &echo;
    bridge.publisher = &p;
    bridge.port = endpoint.port;
    if (!use_store("publisher") || kc_redp2p_bridge_open(&pub, &bridge))
        goto done;
    bridge.publisher = NULL;
    bridge.consumer = &c;
    bridge.port = 0;
    if (!use_store("consumer") || kc_redp2p_bridge_open(&con, &bridge) ||
        kc_redp2p_bridge_port(con, &port)) goto done;
    fd = dial_buffered(port, 8192);
    if (fd == BAD_SOCKET) goto done;
#ifdef _WIN32
    DWORD timeout = 20000;
#else
    struct timeval timeout = {20, 0};
#endif
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
        sizeof(timeout)) || setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
        (const char *)&timeout, sizeof(timeout))) goto done;
    job.fd = fd;
    if (!start_thread(&sender, bridge_bulk_send, &job)) goto done;
    started = 1;
    pause_ms(500);
    if (!process_tcp_receive(fd, data, size)) goto done;
    join_thread(&sender);
    started = 0;
    if (!job.ok || kc_redp2p_bridge_status(con) ||
        kc_redp2p_bridge_status(pub) || atomic_load(&echo.failure)) goto done;
    close_socket(fd);
    fd = dial(port);
    if (fd == BAD_SOCKET) goto done;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
        sizeof(timeout)) || !process_tcp_send(fd, "next", 4) ||
        !process_tcp_receive(fd, "next", 4) ||
        kc_redp2p_bridge_status(con) || kc_redp2p_bridge_status(pub) ||
        atomic_load(&echo.failure)) goto done;
    ok = 1;
done:
    if (started) {
#ifdef _WIN32
        shutdown(fd, SD_BOTH);
#else
        shutdown(fd, SHUT_RDWR);
#endif
        join_thread(&sender);
    }
    if (fd != BAD_SOCKET) close_socket(fd);
    kc_redp2p_bridge_close(con);
    kc_redp2p_bridge_close(pub);
    kc_netl_close(service);
    kc_redp2p_index_close(idx);
    free(data);
    return ok;
}

/**
 * Reject missing secrets early and release a rejected consumer listener.
 * @return Nonzero on success.
 */
static int bridge_secret_rejection_case(void) {
    kc_redp2p_index_t *idx = NULL;
    kc_redp2p_publisher_t *pub = NULL;
    kc_redp2p_bridge_t *con = NULL;
    kc_redp2p_consumer_t *direct = NULL;
    kc_redp2p_publisher_options_t p = {0};
    kc_redp2p_consumer_options_t c = {0};
    kc_redp2p_bridge_options_t bo = {0};
    public_publisher_result result = {0};
    test_socket fd = BAD_SOCKET;
    char address[64];
    uint16_t port = 0;
    int ok = 0;
    if (public_index(&idx, address)) goto done;
    p.index = c.index = address;
    p.id = c.id = "public";
    p.protocol = c.protocol = KC_REDP2P_TCP;
    p.password = "fixture";
    p.secret = "shared fixture";
    p.connect = public_connect;
    p.receive = public_echo;
    p.remote_eof = public_eof;
    p.userdata = &result;
    if (!use_store("publisher") || kc_redp2p_publisher_open(&pub, &p) ||
        !use_store("consumer")) goto done;
    bo.consumer = &c;
    if (kc_redp2p_consumer_open(&direct, &c) != KC_REDP2P_EAUTH || direct ||
        kc_redp2p_bridge_open(&con, &bo) != KC_REDP2P_EAUTH || con ||
        atomic_load(&result.connected)) goto done;
    c.secret = "wrong fixture";
    if (kc_redp2p_bridge_open(&con, &bo) ||
        kc_redp2p_bridge_port(con, &port) || !port) goto done;
    fd = dial(port);
    if (fd == BAD_SOCKET) goto done;
    uint64_t deadline = connection_now() + REDP2P_PENDING_MS + 1000u;
    int status = KC_REDP2P_OK;
    while (!(status = kc_redp2p_bridge_status(con)) &&
        connection_now() < deadline) pause_ms(10);
    if (status != KC_REDP2P_EAUTH || atomic_load(&result.connected))
        goto done;
    close_socket(fd);
    fd = BAD_SOCKET;
    int released = 0;
    deadline = connection_now() + 4000;
    while (connection_now() < deadline) {
        test_socket probe = dial(port);
        if (probe == BAD_SOCKET) {
            released = 1;
            break;
        }
        close_socket(probe);
        pause_ms(10);
    }
    if (!released) goto done;
    kc_redp2p_bridge_close(con);
    con = NULL;
    c.secret = p.secret;
    bo.port = port;
    if (kc_redp2p_bridge_open(&con, &bo)) goto done;
    fd = dial(port);
    if (fd == BAD_SOCKET) goto done;
#ifdef _WIN32
    DWORD timeout = REDP2P_PENDING_MS + 1000u;
#else
    struct timeval timeout = {REDP2P_PENDING_MS / 1000u + 1u, 0};
#endif
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
        sizeof(timeout)) || !process_tcp_send(fd, "peer", 4) ||
        !process_tcp_receive(fd, "peer", 4) ||
        atomic_load(&result.connected) != 1) goto done;
    ok = 1;
done:
    if (fd != BAD_SOCKET) close_socket(fd);
    kc_redp2p_consumer_close(direct);
    kc_redp2p_bridge_close(con);
    kc_redp2p_publisher_close(pub);
    kc_redp2p_index_close(idx);
    return ok;
}

/**
 * Open two independent local TCP peers and verify distinct binary streams.
 * @return Nonzero for exact concurrent transfers and EOF.
 */
static int process_tcp(uint16_t first, uint16_t second) {
    test_socket a = dial(first), b = dial(second);
    uint8_t one[4096], two[4096];
#ifdef _WIN32
    DWORD timeout = 15000;
#else
    struct timeval timeout = {15, 0};
#endif
    for (size_t i = 0; i < sizeof(one); ++i) {
        one[i] = (uint8_t)i;
        two[i] = (uint8_t)(i ^ 0x5a);
    }
    int ok = a != BAD_SOCKET && b != BAD_SOCKET &&
        !setsockopt(a, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
            sizeof(timeout)) &&
        !setsockopt(b, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
            sizeof(timeout)) &&
        process_tcp_send(a, one, sizeof(one)) &&
        process_tcp_send(b, two, sizeof(two)) &&
        process_tcp_receive(a, one, sizeof(one)) &&
        process_tcp_receive(b, two, sizeof(two));
    if (a != BAD_SOCKET) close_socket(a);
    if (b != BAD_SOCKET) close_socket(b);
    return ok;
}

/**
 * Open a UDP fixture bound to a single local consumer endpoint.
 * @return Connected datagram socket or BAD_SOCKET.
 */
static test_socket process_udp_socket(uint16_t port) {
    test_socket fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == BAD_SOCKET) return fd;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        close_socket(fd);
        return BAD_SOCKET;
    }
    return fd;
}

/**
 * Send distinct datagrams concurrently and validate their exact boundaries.
 * @return Nonzero when both independent echoes arrive.
 */
static int process_udp(uint16_t first, uint16_t second) {
    test_socket sockets[] = {process_udp_socket(first),
        process_udp_socket(second)};
    const uint8_t data[2][5] = {{0, 1, 2}, {3, 0, 4, 5, 6}};
    const size_t sizes[] = {3, 5};
    int received[2] = {0}, ok = 0;
    if (sockets[0] == BAD_SOCKET || sockets[1] == BAD_SOCKET) goto done;
    uint64_t deadline = connection_now() + 15000, retry = 0;
    while (connection_now() < deadline) {
        fd_set probes;
        FD_ZERO(&probes);
        FD_SET(sockets[0], &probes);
        FD_SET(sockets[1], &probes);
        struct timeval timeout = {0, 100000};
        if (connection_now() >= retry) {
            for (size_t i = 0; i < 2; ++i)
                if (!received[i] && send(sockets[i],
                    (const char *)data[i], (int)sizes[i], 0)
                    != (int)sizes[i]) goto done;
            retry = connection_now() + 500;
        }
#ifdef _WIN32
        int rc = select(0, &probes, NULL, NULL, &timeout);
        if (rc < 0 && WSAGetLastError() == WSAEINTR) continue;
#else
        int maxfd = sockets[0] > sockets[1] ? sockets[0] : sockets[1];
        int rc = select(maxfd + 1, &probes, NULL, NULL, &timeout);
        if (rc < 0 && errno == EINTR) continue;
#endif
        if (rc < 0) goto done;
        for (size_t i = 0; i < 2; ++i) {
            if (!FD_ISSET(sockets[i], &probes)) continue;
            uint8_t buf[32];
            int n = (int)recv(sockets[i], (char *)buf, sizeof(buf), 0);
            if (n != (int)sizes[i] ||
                memcmp(buf, data[i], sizes[i])) goto done;
            received[i] = 1;
        }
        if (received[0] && received[1]) {
            ok = 1;
            break;
        }
    }
done:
    for (size_t i = 0; i < 2; ++i)
        if (sockets[i] != BAD_SOCKET) close_socket(sockets[i]);
    return ok;
}

/**
 * Exercise real CLI processes with private STUN and verified TLS signaling.
 * @return Nonzero for independent data paths and orderly resource cleanup.
 */
static int process_case(int mode, int proxied) {
    redp2p_listener *terminator = NULL;
    kc_netl_t *service = NULL;
    kc_netl_options_t local = {0};
    kc_netl_endpoint_t bound = {0};
    kc_redp2p_index_options_t proxy = {0};
    bridge_echo_result echo = {0};
    endpoint backend = {0};
    exchange x;
    uint16_t port = 0, first = 0, second = 0;
    char cert[600] = {0}, key[600] = {0};
    char stun[300], address[64], service_port[16], local_index[64] = {0};
    char published[KC_REDP2P_ADDRESS_MAX + 1] = {0};
    char ordinary[KC_REDP2P_ADDRESS_MAX + 1] = {0};
    char resumed[KC_REDP2P_ADDRESS_MAX + 1] = {0};
    int publisher_live = 0, one_live = 0, two_live = 0;
    const char *phase = "identity and private STUN";
    const char *flag = mode == KC_REDP2P_TCP ? "--tcp" : "--udp";
    int ok = 0;
    if (!supervise_children(0) ||
        !process_identity(cert, "cli-cert.pem", test_cert) ||
        !process_identity(key, "cli-key.pem", test_key) ||
        !process_stun(stun) || !use_store("cli-index")) goto done;
    char *native[] = {(char *)cli(), (char *)"idx", (char *)"127.0.0.1:0",
        (char *)"--stun-bind", stun, (char *)"--stun-public", stun,
        (char *)"--stun-pow", (char *)"2",
        (char *)"--cert", cert, (char *)"--key", key,
        (char *)"--vip", (char *)"process:fixture", NULL};
    char *external[] = {(char *)cli(), (char *)"idx", (char *)"127.0.0.1:0",
        (char *)"--stun-bind", stun, (char *)"--stun-public", stun,
        (char *)"--stun-pow", (char *)"2", (char *)"--url",
        (char *)"https://localhost", (char *)"--proxy",
        (char *)"127.0.0.1", (char *)"--vip", (char *)"process:fixture", NULL};
    phase = "index readiness";
    if (!detached_ready(proxied ? external : native, &backend.port, NULL) ||
        redp2p_endpoint_format("127.0.0.1", backend.port, local_index))
        goto done;
    port = backend.port;
    if (proxied) {
        proxy.tls = &identity;
        if (redp2p_listener_open(&terminator, &port, &proxy,
            forward_request, &backend)) goto done;
    } else backend.tls_host = "localhost";
    if (request(backend, REDP2P_OP_LIST, 0, 1, NULL, 0, &x) || x.length)
        goto done;
    phase = "local service and publisher";
    local.host = "127.0.0.1";
    local.protocol = mode == KC_REDP2P_TCP ? KC_NETL_TCP : KC_NETL_UDP;
    local.tcp_mode = KC_NETL_TCP_LISTEN;
    local.udp_mode = KC_NETL_UDP_BIND;
    local.directional = 1;
    local.connect = bridge_echo_connect;
    local.remote_eof = bridge_echo_eof;
    if (kc_netl_open(&service, &local, bridge_echo_receive, NULL,
        bridge_echo_error, &echo) || kc_netl_local(service, &bound))
        goto done;
    snprintf(address, sizeof(address), "%s:%u", "process@localhost",
        (unsigned)port);
    snprintf(service_port, sizeof(service_port), "%u", (unsigned)bound.port);
    char *publisher[] = {(char *)fixture_cli(), (char *)"pub", address,
        (char *)flag, service_port, (char *)"--pass", (char *)"fixture",
        proxied ? (char *)"--secret" : NULL, (char *)"shared fixture", NULL};
    char *consumer[] = {(char *)fixture_cli(), (char *)"con", address,
        (char *)flag, (char *)"0", proxied ? (char *)"--secret" : NULL,
        (char *)"shared fixture", NULL};
    if (!use_store("cli-publisher") ||
        !detached_ready(publisher, NULL, published)) goto done;
    publisher_live = 1;
    if (strcmp(published, address) || !cli_manage("pub", NULL, NULL, "-l", 0))
        goto done;
    consumer[2] = published;
    phase = "independent consumers";
    if (!use_store("cli-consumer-a") ||
        !detached_ready(consumer, &first, NULL)) goto done;
    one_live = 1;
    if (!use_store("cli-consumer-b") ||
        !detached_ready(consumer, &second, NULL)) goto done;
    two_live = 1;
    if (first == second) goto done;
    phase = "independent endpoint traffic";
    if (!(mode == KC_REDP2P_TCP ? process_tcp(first, second) :
        process_udp(first, second))) goto done;
    if (atomic_load(&echo.failure) || atomic_load(&echo.connections) != 2 ||
        !echo.ports[0] || !echo.ports[1] || echo.ports[0] == echo.ports[1])
        goto done;
    phase = "consumer shutdown and publication retention";
    if (!use_store("cli-consumer-a") ||
        !cli_manage("con", NULL, NULL, "--list", 0) ||
        !cli_manage("con", published, NULL, "-c", 0)) goto done;
    one_live = 0;
    if (!cli_manage("con", published, NULL, "--delete", 0) ||
        !use_store("cli-consumer-b") ||
        !cli_manage("con", published, NULL, "--close", 0)) goto done;
    two_live = 0;
    if (!cli_manage("con", published, NULL, "-d", 0)) goto done;
    phase = "publication retention";
    if (request(backend, REDP2P_OP_LIST, 0, 2, NULL, 0, &x) || !x.length)
        goto done;
    phase = "publisher shutdown";
    if (!use_store("cli-publisher") ||
        !cli_manage("pub", published, NULL, "--close", 0)) goto done;
    publisher_live = 0;
    phase = "publisher deregistration";
    if (request(backend, REDP2P_OP_LIST, 0, 3, NULL, 0, &x) || x.length)
        goto done;
    char *resume[] = {(char *)fixture_cli(), (char *)"pub", published,
        (char *)flag, service_port, proxied ? (char *)"--secret" : NULL,
        (char *)"shared fixture", NULL};
    if (!detached_ready(resume, NULL, resumed)) goto done;
    publisher_live = 1;
    if (strcmp(resumed, published) ||
        !cli_manage("pub", published, NULL, "-d", 0)) goto done;
    publisher_live = 0;
    phase = "ordinary assigned publisher address";
    char *fresh[] = {(char *)fixture_cli(), (char *)"pub",
        strchr(address, '@') + 1, (char *)flag, service_port, NULL};
    if (!detached_ready(fresh, NULL, ordinary)) goto done;
    if (!strcmp(ordinary, published) ||
        !cli_manage("pub", ordinary, NULL, "-c", 0)) goto done;
    resume[2] = ordinary;
    if (!detached_ready(resume, NULL, resumed) ||
        strcmp(resumed, ordinary) ||
        !cli_manage("pub", ordinary, NULL, "--delete", 0)) goto done;
    phase = "index local management";
    if (!use_store("cli-index") ||
        !cli_manage("idx", NULL, NULL, "--list", 0) ||
        !cli_manage("idx", local_index, NULL, "-l", 0) ||
        !cli_manage("idx", local_index, "process", "-d", 0) ||
        !cli_manage("idx", local_index, NULL, "--close", 0) ||
        !cli_manage("idx", local_index, NULL, "-d", 0)) goto done;
    local_index[0] = 0;
    ok = 1;
done:
    if (one_live && (!use_store("cli-consumer-a") ||
        !cli_manage("con", published, NULL, "-c", 0))) ok = 0;
    if (two_live && (!use_store("cli-consumer-b") ||
        !cli_manage("con", published, NULL, "-c", 0))) ok = 0;
    if (publisher_live && (!use_store("cli-publisher") ||
        !cli_manage("pub", published, NULL, "-c", 0))) ok = 0;
    if (*ordinary) {
        use_store("cli-publisher");
        kc_redp2p_publisher_close_local(ordinary);
    }
    kc_netl_close(service);
    redp2p_listener_close(terminator);
    if (*local_index && (!use_store("cli-index") ||
        !cli_manage("idx", local_index, NULL, "--delete", 0))) ok = 0;
    if (!supervise_children(0)) ok = 0;
    if (*cert) remove(cert);
    if (*key) remove(key);
    if (!ok) fprintf(stderr, "process integration failure: %s\n", phase);
    return ok;
}

/**
 * Verify TCP service traffic over independent native HTTPS CLI processes.
 * @return Nonzero on success.
 */
static int process_tcp_case(void) {
    return process_case(KC_REDP2P_TCP, 0);
}

/**
 * Verify UDP service traffic through an externally terminated HTTPS index.
 * @return Nonzero on success.
 */
static int process_udp_case(void) {
    return process_case(KC_REDP2P_UDP, 1);
}

/**
 * Open a real scripting adapter role using isolated native TLS fixtures.
 * @return Public status.
 */
static int script_open(kc_redp2p_js_t **out, int role, int publishing,
    unsigned index_port, const char *id, int protocol, unsigned port,
    unsigned limit, const char *secret) {
    kc_redp2p_js_options_t options = {0};
    kc_redp2p_index_options_t index = {0};
    kc_redp2p_publisher_options_t pub = {0};
    kc_redp2p_consumer_options_t con = {0};
    kc_redp2p_bridge_options_t bridge = {0};
    redp2p_direct *direct = NULL;
    redp2p_registration snapshot = {"fixture", KC_REDP2P_UDP, 1, 0, {{0}}, 0};
    redp2p_udp_endpoint mapping;
    char address[64];
    options.role = role;
    if (role == KC_REDP2P_JS_INDEX) {
        if (!use_store("index")) return KC_REDP2P_EAUTH;
        int rc = redp2p_direct_open(&direct, NULL, 0, NULL, 0);
        if (!rc) rc = redp2p_candidates_collect(direct, &snapshot);
        if (!rc && !snapshot.count) rc = KC_REDP2P_ENET;
        if (!rc) rc = redp2p_candidate_endpoint(&snapshot.candidates[0],
            &mapping);
        redp2p_direct_close(direct);
        if (rc) return rc;
        index.listen_port = (uint16_t)port;
        index.stun_bind_host = index.stun_public_host = mapping.host;
        index.stun_pow_effort = 2;
        index.tls = &identity;
        static const kc_redp2p_vip_t vips[] = {
            {"script", "fixture"}, {"scripttcp", "fixture"},
            {"scriptudp", "fixture"}, {"bridgejs", "fixture"}};
        index.vips = vips;
        index.vip_count = sizeof(vips) / sizeof(vips[0]);
        options.index = &index;
    } else {
        if (!use_store(publishing ? "publisher" : "consumer"))
            return KC_REDP2P_EAUTH;
        snprintf(address, sizeof(address), "%s:%u", "localhost",
            index_port);
        pub.index = con.index = address;
        pub.id = con.id = !strcmp(id, "-") ? NULL : id;
        pub.password = pub.id ? "fixture" : NULL;
        pub.secret = con.secret = secret;
        pub.protocol = con.protocol = protocol;
        pub.max_queued_bytes = con.max_queued_bytes = limit;
        if (role == KC_REDP2P_JS_BRIDGE) {
            bridge.publisher = publishing ? &pub : NULL;
            bridge.consumer = publishing ? NULL : &con;
            bridge.port = (uint16_t)port;
            options.bridge = &bridge;
        } else if (role == KC_REDP2P_JS_PUBLISHER) options.publisher = &pub;
        else if (role == KC_REDP2P_JS_CONSUMER) options.consumer = &con;
        else return KC_REDP2P_EINVAL;
    }
    return kc_redp2p_js_open(out, &options);
}

/**
 * Wait for one specific ordered adapter event, ignoring capacity notices.
 * @return Nonzero on success; the caller owns the returned event data.
 */
static int script_event(kc_redp2p_js_t *session, int type,
    kc_redp2p_js_event_t *event) {
    for (unsigned i = 0; i < 1200; ++i) {
        int rc = kc_redp2p_js_next(session, event);
        if (rc == KC_REDP2P_NOT_FOUND) {
            pause_ms(10);
            continue;
        }
        if (rc) return 0;
        if (event->type == type) return 1;
        kc_redp2p_free(event->data);
        event->data = NULL;
        if (event->type != KC_REDP2P_JS_DRAIN) return 0;
    }
    return 0;
}

/**
 * Read an exact payload without assuming TCP callback boundaries.
 * @return Nonzero on success.
 */
static int script_bytes(kc_redp2p_js_t *session, uint32_t client,
    const unsigned char *data, size_t size, int protocol) {
    size_t offset = 0;
    while (offset < size) {
        kc_redp2p_js_event_t event = {0};
        int ok = script_event(session, KC_REDP2P_JS_RECEIVE, &event) &&
            event.client == client && event.size &&
            event.size <= size - offset &&
            (protocol == KC_REDP2P_TCP || event.size == size) &&
            !memcmp(event.data, data + offset, event.size);
        offset += event.size;
        kc_redp2p_free(event.data);
        if (!ok) return 0;
    }
    return 1;
}

/**
 * Verify native adapter identity, payload copies, EOF and client retirement.
 * @return Nonzero on success.
 */
static int script_case(int protocol) {
    kc_redp2p_js_t *idx = NULL, *pub = NULL, *con = NULL;
    kc_redp2p_index_entry_t *entries = NULL;
    kc_redp2p_js_event_t event = {0};
    const unsigned char data[] = {0, 1, 2, 255};
    uint16_t port = 0;
    uint32_t token = 0;
    size_t count = 0;
    int ok = 0;
    const char *phase = "index";
    if (script_open(&idx, KC_REDP2P_JS_INDEX, 0, 0, "", 0, 0, 0, NULL) ||
        kc_redp2p_js_port(idx, &port) || !port) goto done;
    phase = "publisher";
    if (script_open(&pub, KC_REDP2P_JS_PUBLISHER, 1, port,
        "script", protocol, 0, 16, NULL) ||
        kc_redp2p_js_list(idx, &entries, &count) || count != 1 ||
        strcmp(entries[0].id, "script")) goto done;
    phase = "consumer";
    if (script_open(&con, KC_REDP2P_JS_CONSUMER, 0, port,
        "script", 0, 0, 16, NULL) || kc_redp2p_js_protocol(con) != protocol ||
        !script_event(pub, KC_REDP2P_JS_CONNECT, &event) ||
        !(token = event.client)) goto done;
    phase = "send and exact receive";
    if (kc_redp2p_js_send(con, 0, data, sizeof(data)) ||
        !script_bytes(pub, token, data, sizeof(data), protocol) ||
        kc_redp2p_js_send(pub, token, data, sizeof(data)) ||
        !script_bytes(con, 0, data, sizeof(data), protocol)) goto done;
    if (kc_redp2p_js_send(pub, token, "abcdefghijklmnopq", 17) !=
        KC_REDP2P_ETOOBIG) goto done;
    phase = "channel lifetime";
    if (protocol == KC_REDP2P_TCP) {
        if (kc_redp2p_js_shutdown_write(con, 0) ||
            !script_event(pub, KC_REDP2P_JS_EOF, &event) ||
            event.client != token || kc_redp2p_js_shutdown_write(pub, token) ||
            !script_event(con, KC_REDP2P_JS_EOF, &event) ||
            !script_event(pub, KC_REDP2P_JS_DISCONNECT, &event))
            goto done;
    } else {
        if (kc_redp2p_js_shutdown_write(con, 0) != KC_REDP2P_EINVAL ||
            kc_redp2p_js_client_close(pub, token) ||
            !script_event(pub, KC_REDP2P_JS_DISCONNECT, &event))
            goto done;
    }
    if (event.client != token || kc_redp2p_js_send(pub, token, data,
        sizeof(data)) != KC_REDP2P_ECLOSED) goto done;
    phase = "deregistration";
    kc_redp2p_js_stop(con);
    kc_redp2p_js_stop(pub);
    kc_redp2p_free(entries);
    entries = NULL;
    if (kc_redp2p_js_list(idx, &entries, &count) || count || entries)
        goto done;
    ok = 1;
done:
    kc_redp2p_free(event.data);
    kc_redp2p_free(entries);
    kc_redp2p_js_close(con);
    kc_redp2p_js_close(pub);
    kc_redp2p_js_close(idx);
    if (!ok) fprintf(stderr, "native scripting adapter failure: %s\n", phase);
    return ok;
}

/**
 * Exercise the native adapter with a reliable direct channel.
 * @return Nonzero on success.
 */
static int script_tcp_case(void) {
    return script_case(KC_REDP2P_TCP);
}

/**
 * Exercise the native adapter with an independent datagram channel.
 * @return Nonzero on success.
 */
static int script_udp_case(void) {
    return script_case(KC_REDP2P_UDP);
}

/**
 * Execute the default suite or an individually selected case.
 * @return Zero when every selected case passes.
 */
int main(int argc, char **argv) {
    test_program = argv[0];
    if (argc >= 3 && !strcmp(argv[1], "--management-worker"))
        return management_worker(argc, argv);
    if (argc > 2) return 2;
    const struct {
        const char *name;
        int (*run)(void);
    } cases[] = {
        {"registration: exact bounded wire representation", registration_case},
        {"registration: canonical publication IDs and Base36 generation",
            publication_identifier_case},
        {"registration: zero-candidate inactive intent", inactive_registration_case},
        {"candidates: destination and provenance checks", destination_case},
        {"status: backpressure and oversized sends are distinct", status_case},
        {"storage: local initialization failures are distinct", store_error_case},
        {"storage: persistent Pact contracts and recovery", metadata_store_case},
        {"storage: bounded ownership and inactivity retention", ownership_case},
        {"protocol: exact request and response envelope", protocol_envelope_case},
        {"protocol: private STUN envelopes and control flag", stun_protocol_case},
        {"protocol: operation and status validation", protocol_validation_case},
        {"protocol: malformed and oversized rejection", protocol_malformed_case},
        {"protocol: bounded payload fields", protocol_fields_case},
        {"protocol: cumulative field sizes", payload_limit_case},
        {"index: HTTP framing and verified native TLS", transport_case},
        {"index: TLS termination, admission and authenticated retries", admission_case},
        {"index: independent rendezvous and cancellation", rendezvous_case},
        {"index: inactive grants reject implicit activation", inactive_grant_case},
        {"index: private STUN listener lifecycle", index_stun_lifecycle_case},
        {"index: private STUN isolation, replay and rotation", index_stun_security_case},
        {"index: private STUN rate and transaction capacity", index_stun_capacity_case},
        {"index: private STUN global and source limits", index_stun_rate_case},
        {"index: private STUN exact retries after lost responses", index_stun_loss_case},
#ifdef REDP2P_TEST_ENTROPY_WRAP
        {"index: private STUN credential entropy failure", index_stun_entropy_case},
#endif
        {"index: cross-grant confirmation isolation", confirmation_case},
        {"index: bounds, malformed control and source rate", limits_case},
        {"index: lease expiry retains persistent ownership", expiry_case},
        {"index: assigned ownership, restart resume and stale control",
            persistent_index_case},
        {"index: persistent unclaimed VIP reservations", vip_persistence_case},
        {"index: atomic concurrent registration", concurrent_case},
        {"CLI: independent idx process and argument validation", cli_case},
        {"CLI: bridge arguments and verified HTTPS dispatch", cli_bridge_case},
        {"client: implicit HTTPS authority and port", client_target_case},
        {"client: verified native HTTPS and Pact control", native_client_case},
        {"client: verified HTTPS through an HTTP proxy", proxy_client_case},
        {"client: reject non-HashWX challenges", client_pow_case},
        {"client: exact retries after lost index responses", response_loss_case},
        {"publisher: lease renewal, candidates and pending work", publication_case},
        {"publisher: recover after restart and reject replacement", publication_recovery_case},
        {"publisher: reject recovery after local contract loss",
            publication_stale_case},
        {"publisher: STUN renewal and lost rotation recovery", publication_rotation_case},
        {"publisher: bounded pending work and STUN deregistration", publication_pending_case},
        {"consumer: discovery and isolated rendezvous signaling", consumer_rendezvous_case},
        {"consumer: expired pending operations and close", consumer_deadline_case},
        {"peer enrollment: concurrent persistent relationships and replay rejection",
            enrollment_success_case},
        {"peer enrollment: cross-connection confirmation", enrollment_cross_case},
        {"peer enrollment: expired invitation revocation", enrollment_expiry_case},
        {"peer enrollment: protected binding, downgrade and resume rejection",
            protected_enrollment_case},
        {"peer records: authenticated framing and replay window", peer_records_case},
        {"peer route: expiring challenges and source binding", peer_route_case},
        {"peer traffic: authenticated challenge abuse and port rotation", pending_abuse_case},
#ifdef REDP2P_TEST_ENTROPY_WRAP
        {"peer route: OS entropy failure rejects path establishment", entropy_case},
#endif
        {"sessions: authenticated LAN and translated-port path dispatch", secure_sessions_case},
        {"connection: implicit rendezvous and application admission", connection_case},
        {"connection: expiry revokes owned credentials", connection_timeout_case},
        {"connection: obsolete candidate cancellation", connection_refresh_case},
        {"connection: revoked pending consumer mapping", connection_mapping_case},
        {"TCP: reliable stream on authenticated connection", connection_stream_case},
        {"TCP: sustained bidirectional 128 KiB writes", connection_bulk_case},
        {"TCP: expired consent blocks queued reliable stream", consent_tcp_case},
        {"UDP: expired consent blocks datagram transmission", consent_udp_case},
        {"UDP: strict binding and independent destinations", direct_bind_case},
        {"runtime: coalesced owner wakeups and monotonic timeout", wake_case},
        {"UDP: bounded ingress continuation and FIFO dispatch", direct_burst_case},
        {"UDP: borrowed STUN mapping and refresh", direct_stun_case},
        {"UDP: mapping timeout preserves the bound socket", direct_stun_timeout_case},
        {"UDP: private STUN refresh and revoked credential timeout", direct_private_stun_case},
        {"candidates: numeric validation and capacity", candidate_add_case},
        {"candidates: on-link destination policy", destination_policy_case},
        {"candidates: overlapping interface and VPN route policy", interface_policy_case},
        {"peer traffic: cumulative and shared pre-verification budgets", probe_budget_case},
        {"peer traffic: actual UDP lifetime budget enforcement", probe_transport_case},
        {"index: durable admission and rendezvous budgets", admission_budget_case},
        {"candidates: actual bound endpoint snapshots", candidate_collect_case},
        {"candidates: bounded provisional source observations", candidate_observe_case},
        {"sessions: bounded dispatch rejects unenrolled and malformed records", session_dispatch_case},
        {"sessions: concurrent pending slots remain silent before enrollment", session_punch_case},
        {"UDP: scheduled mapping renewal, withdrawal and recovery", mapping_maintenance_case},
        {"public: persistent publisher and bridge addresses",
            publisher_contract_case},
        {"public: default role stores, concurrent UDP channels and close", public_udp_case},
        {"public: concurrent TCP channels and directional EOF", public_tcp_case},
        {"runtime: idle renewal, concurrent bursts and graceful shutdown",
            public_scheduler_case},
        {"public: persistent peer trust and restart over TCP", persistent_peer_tcp_case},
        {"public: persistent peer trust and restart over UDP", persistent_peer_udp_case},
        {"public: protected peer trust and restart over UDP",
            protected_peer_udp_case},
        {"management: independent indexes, live role deletion and concurrency",
            local_management_case},
        {"management: crashed instance excluded from discovery",
            stale_instance_case},
        {"management: reject nonprivate local administration records",
            management_security_case},
        {"management: graceful close, restart and complete index deletion",
            local_lifecycle_case},
        {"management: interrupted deletion and concurrent instance removal",
            interrupted_deletion_case},
        {"bridge: concurrent TCP peers and directional EOF", public_bridge_tcp_case},
        {"bridge: sustained TCP pressure and subsequent listener reuse",
            bridge_bulk_case},
        {"bridge: concurrent UDP peers and datagram boundaries", public_bridge_udp_case},
        {"bridge: early secret rejection and automatic listener release",
            bridge_secret_rejection_case},
        {"public: bounded callback writes and owned self-close", public_load_case},
        {"CLI: independent TCP processes with native HTTPS", process_tcp_case},
        {"CLI: independent UDP processes with external HTTPS", process_udp_case},
        {"JavaScript adapter: TCP channel, EOF and opaque identity", script_tcp_case},
        {"JavaScript adapter: UDP channel and independent close", script_udp_case},
        {"public: established TCP channels during held index poll", public_hold_tcp_case},
        {"public: established UDP channels during held index poll", public_hold_udp_case},
        {"index: isolated credential stores released", cleanup}
    };
    size_t count = sizeof(cases) / sizeof(cases[0]);
    size_t first = 0, end = count, failed = 0;
    if (argc == 2) {
        char *tail;
        unsigned long selected = strtoul(argv[1], &tail, 10);
        if (*tail || !selected || selected > count) return 2;
        first = (size_t)selected - 1;
        end = first + 1;
    }
    if (!setup()) return 1;
    for (size_t i = first; i < end; ++i) {
        int ok = cases[i].run();
        if (cases[i].run != cleanup && !fixture_release_contracts()) {
            fprintf(stderr, "Fixture store cleanup failed: %s\n",
                cases[i].name);
            ok = 0;
        }
        printf("[%zu/%zu] [%s] %s\n", i + 1, count, ok ? "PASS" : "FAIL",
            cases[i].name);
        if (!ok) ++failed;
    }
    if (argc == 2 && cases[first].run != cleanup && !cleanup()) return 1;
    printf("%zu tests run, %zu failed\n", end - first, failed);
    return failed != 0;
}
#endif
