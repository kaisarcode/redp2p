/**
 * store.c - Role-scoped metadata transactions.
 * Summary: Persist bounded KV snapshots with exclusive local ownership.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#endif

#include "store.h"
#include "libkv.h"
#include "libpact.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define PATH_CAP 4096u
#define HEADER_SIZE 5u
#define SNAPSHOT "contracts.kv"
#define TEMPORARY "contracts.tmp"
#define LOCK_NAME "contracts.lock"

struct redp2p_store {
    kc_kv_t *kv;
    int role;
    int failed;
    size_t bytes;
#ifdef _WIN32
    char path[PATH_CAP];
    HANDLE directory;
    HANDLE lock;
    TOKEN_USER *user;
    ACL *acl;
    SECURITY_DESCRIPTOR descriptor;
    SECURITY_ATTRIBUTES security;
#else
    int directory;
    int lock;
#endif
};

/**
 * Select the existing Pact scope for one role.
 * @return Static scope or NULL.
 */
static const char *scope_name(int role) {
    switch (role) {
        case REDP2P_STORE_INDEX: return "redp2p-index";
        case REDP2P_STORE_PUBLISHER: return "redp2p-publisher";
        case REDP2P_STORE_CONSUMER: return "redp2p-consumer";
        default: return NULL;
    }
}

/**
 * Read an environment variable without trusting elevated execution.
 * @return Borrowed value or NULL.
 */
static const char *environment(const char *name) {
#ifdef __GLIBC__
    return secure_getenv(name);
#else
    return getenv(name);
#endif
}

/**
 * Resolve the documented Pact scope and its complete override.
 * @return Public status.
 */
static int root_path(char *path, const char *scope) {
#ifndef _WIN32
    if (geteuid() != getuid() || getegid() != getgid())
        return KC_REDP2P_ESTORE;
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    if (issetugid()) return KC_REDP2P_ESTORE;
#endif
#endif
    const char *override = environment("KC_PACT_DIR");
    int n;
    if (override && *override) n = snprintf(path, PATH_CAP, "%s", override);
    else {
#ifdef _WIN32
        const char *base = environment("LOCALAPPDATA");
        if (!base || !*base) base = environment("APPDATA");
        if (!base || !*base) return KC_REDP2P_ESTORE;
        n = snprintf(path, PATH_CAP, "%s\\%s\\pact", base, scope);
#else
        const char *base = environment("XDG_DATA_HOME");
        if (base && *base) n = snprintf(path, PATH_CAP, "%s/%s/pact",
            base, scope);
        else {
            base = environment("HOME");
            if (!base || !*base) return KC_REDP2P_ESTORE;
#ifdef __APPLE__
            n = snprintf(path, PATH_CAP,
                "%s/Library/Application Support/%s/pact", base, scope);
#else
            n = snprintf(path, PATH_CAP, "%s/.local/share/%s/pact",
                base, scope);
#endif
        }
#endif
    }
    return n < 0 || (size_t)n >= PATH_CAP ?
        KC_REDP2P_ESTORE : KC_REDP2P_OK;
}

/**
 * Validate bounded printable ASCII metadata keys.
 * @return Nonzero for a valid key.
 */
static int key_valid(const char *key) {
    if (!key || !*key) return 0;
    size_t n = 0;
    for (; *key; ++key)
        if ((unsigned char)*key < 33 || (unsigned char)*key > 126 ||
            ++n > REDP2P_STORE_KEY_MAX) return 0;
    return 1;
}

/**
 * Map KV statuses to the enclosing contract.
 * @return Public status.
 */
static int kv_status(int rc) {
    if (rc == KC_KV_OK) return KC_REDP2P_OK;
    if (rc == KC_KV_NOT_FOUND) return KC_REDP2P_NOT_FOUND;
    if (rc == KC_KV_ENOMEM) return KC_REDP2P_ENOMEM;
    return KC_REDP2P_ESTORE;
}

#ifdef _WIN32
/**
 * Construct a private security descriptor for the process account.
 * @return Public status.
 */
static int security_init(redp2p_store *s) {
    HANDLE token = NULL;
    DWORD size = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return KC_REDP2P_ESTORE;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    if (size) s->user = malloc(size);
    int ok = s->user && GetTokenInformation(token, TokenUser,
        s->user, size, &size);
    CloseHandle(token);
    if (!ok) return KC_REDP2P_ESTORE;
    DWORD acl_size = sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) -
        sizeof(DWORD) + GetLengthSid(s->user->User.Sid);
    s->acl = malloc(acl_size);
    if (!s->acl) return KC_REDP2P_ENOMEM;
    if (!InitializeAcl(s->acl, acl_size, ACL_REVISION) ||
        !AddAccessAllowedAce(s->acl, ACL_REVISION, FILE_ALL_ACCESS,
            s->user->User.Sid) ||
        !InitializeSecurityDescriptor(&s->descriptor,
            SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&s->descriptor, s->user->User.Sid, FALSE) ||
        !SetSecurityDescriptorDacl(&s->descriptor, TRUE, s->acl, FALSE) ||
        !SetSecurityDescriptorControl(&s->descriptor, SE_DACL_PROTECTED,
            SE_DACL_PROTECTED)) return KC_REDP2P_ESTORE;
    s->security.nLength = sizeof(s->security);
    s->security.lpSecurityDescriptor = &s->descriptor;
    return KC_REDP2P_OK;
}

/**
 * Require ownership and access restricted to the process account.
 * @return Nonzero for a private security descriptor.
 */
static int security_valid(redp2p_store *s, HANDLE h) {
    PSID owner = NULL;
    PACL acl = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    DWORD rc = GetSecurityInfo(h, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
        NULL, &acl, NULL, &descriptor);
    int ok = rc == ERROR_SUCCESS && owner && acl &&
        EqualSid(owner, s->user->User.Sid) && acl->AceCount == 1;
    void *entry = NULL;
    if (ok) ok = GetAce(acl, 0, &entry) != 0;
    if (ok) {
        ACCESS_ALLOWED_ACE *ace = entry;
        ok = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
            EqualSid((PSID)&ace->SidStart, s->user->User.Sid) &&
            (ace->Mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS;
    }
    if (descriptor) LocalFree(descriptor);
    return ok;
}

/**
 * Check type, link count and access policy of a metadata file.
 * @return Nonzero for a private regular file.
 */
static int file_valid(redp2p_store *s, HANDLE h) {
    BY_HANDLE_FILE_INFORMATION info;
    return GetFileInformationByHandle(h, &info) &&
        !(info.dwFileAttributes &
            (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
        info.nNumberOfLinks == 1 && security_valid(s, h);
}

/**
 * Construct a path within the held metadata directory.
 * @return Nonzero when the path fits.
 */
static int child_path(const redp2p_store *s, const char *name, char *path) {
    int n = snprintf(path, PATH_CAP, "%s\\%s", s->path, name);
    return n > 0 && (size_t)n < PATH_CAP;
}

/**
 * Reject reparse points and ambiguous absolute path components.
 * @return Nonzero for an acceptable existing root.
 */
static int root_valid(const char *path) {
    char copy[PATH_CAP];
    size_t n = strlen(path);
    if (n < 4 || n >= sizeof(copy) || path[1] != ':' ||
        (path[2] != '\\' && path[2] != '/')) return 0;
    strcpy(copy, path);
    for (char *p = copy + 3; ; ++p) {
        if (*p != '\\' && *p != '/' && *p) continue;
        if (p == copy + 3 || p[-1] == '.' || p[-1] == ' ' ||
            p[-1] == '\\' || p[-1] == '/') return 0;
        char saved = *p;
        *p = 0;
        DWORD attrs = GetFileAttributesA(copy);
        if (attrs == INVALID_FILE_ATTRIBUTES ||
            !(attrs & FILE_ATTRIBUTE_DIRECTORY) ||
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) return 0;
        *p = saved;
        if (!saved) return 1;
    }
}

/**
 * Open a private metadata directory and prevent its removal while held.
 * @return Public status.
 */
static int directory_open(redp2p_store *s, const char *root,
    const char *scope) {
    int rc = security_init(s);
    if (rc) return rc;
    if (!root_valid(root)) return KC_REDP2P_ESTORE;
    int n = snprintf(s->path, sizeof(s->path), "%s\\%s-contracts",
        root, scope);
    if (n <= 0 || (size_t)n >= sizeof(s->path)) return KC_REDP2P_ESTORE;
    if (!CreateDirectoryA(s->path, &s->security) &&
        GetLastError() != ERROR_ALREADY_EXISTS) return KC_REDP2P_ESTORE;
    s->directory = CreateFileA(s->path, READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    BY_HANDLE_FILE_INFORMATION info;
    if (s->directory == INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandle(s->directory, &info) ||
        !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        !security_valid(s, s->directory)) return KC_REDP2P_ESTORE;
    return KC_REDP2P_OK;
}

/**
 * Acquire the role lock without waiting for another writer.
 * @return Public status.
 */
static int lock_open(redp2p_store *s) {
    char path[PATH_CAP];
    if (!child_path(s, LOCK_NAME, path)) return KC_REDP2P_ESTORE;
    s->lock = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &s->security, OPEN_ALWAYS,
        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (s->lock == INVALID_HANDLE_VALUE || !file_valid(s, s->lock))
        return KC_REDP2P_ESTORE;
    OVERLAPPED overlap = {0};
    if (!LockFileEx(s->lock, LOCKFILE_EXCLUSIVE_LOCK |
        LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlap))
        return GetLastError() == ERROR_LOCK_VIOLATION ?
            KC_REDP2P_EBUSY : KC_REDP2P_ESTORE;
    return KC_REDP2P_OK;
}

/**
 * Remove only a safe abandoned temporary file under the role lock.
 * @return Public status.
 */
static int temp_remove(redp2p_store *s) {
    char path[PATH_CAP];
    if (!child_path(s, TEMPORARY, path)) return KC_REDP2P_ESTORE;
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ |
        FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND ?
            KC_REDP2P_OK : KC_REDP2P_ESTORE;
    int ok = file_valid(s, h);
    CloseHandle(h);
    return ok && DeleteFileA(path) ? KC_REDP2P_OK : KC_REDP2P_ESTORE;
}

/**
 * Load a private snapshot after verifying its physical bounds.
 * @return Public status or NOT_FOUND for a new store.
 */
static int file_read(redp2p_store *s, uint8_t **data, size_t *size) {
    char path[PATH_CAP];
    if (!child_path(s, SNAPSHOT, path)) return KC_REDP2P_ESTORE;
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND ?
            KC_REDP2P_NOT_FOUND : KC_REDP2P_ESTORE;
    LARGE_INTEGER length;
    int rc = KC_REDP2P_ESTORE;
    if (file_valid(s, h) && GetFileSizeEx(h, &length) &&
        length.QuadPart >= HEADER_SIZE &&
        length.QuadPart <= REDP2P_STORE_BYTES) {
        *size = (size_t)length.QuadPart;
        *data = malloc(*size);
        DWORD read = 0;
        if (!*data) rc = KC_REDP2P_ENOMEM;
        else if (ReadFile(h, *data, (DWORD)*size, &read, NULL) &&
            read == *size) rc = KC_REDP2P_OK;
    }
    CloseHandle(h);
    return rc;
}

/**
 * Flush a private replacement snapshot before committing it.
 * @return Public status.
 */
static int file_replace(redp2p_store *s, const uint8_t *data, size_t size) {
    char path[PATH_CAP], temp[PATH_CAP];
    if (!child_path(s, SNAPSHOT, path) ||
        !child_path(s, TEMPORARY, temp)) return KC_REDP2P_ESTORE;
    HANDLE h = CreateFileA(temp, GENERIC_WRITE | READ_CONTROL, 0,
        &s->security, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return KC_REDP2P_ESTORE;
    DWORD written = 0;
    int ok = file_valid(s, h) &&
        WriteFile(h, data, (DWORD)size, &written, NULL) &&
        written == size && FlushFileBuffers(h);
    if (!CloseHandle(h)) ok = 0;
    if (ok) ok = MoveFileExA(temp, path, MOVEFILE_REPLACE_EXISTING |
        MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) DeleteFileA(temp);
    return ok ? KC_REDP2P_OK : KC_REDP2P_ESTORE;
}

#else

/**
 * Walk an absolute private root without following symbolic links.
 * @return Owned descriptor or -1.
 */
static int root_open(const char *path) {
    char copy[PATH_CAP];
    if (path[0] != '/' || !path[1] || strlen(path) >= sizeof(copy)) return -1;
    strcpy(copy, path);
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    char *part = copy + 1;
    struct stat st;
    for (;;) {
        char *next = strchr(part, '/');
        if (next) *next = 0;
        if (!*part || !strcmp(part, ".") || !strcmp(part, "..")) goto fail;
        int child = openat(fd, part, O_RDONLY | O_DIRECTORY |
            O_NOFOLLOW | O_CLOEXEC);
        if (child < 0) goto fail;
        close(fd);
        fd = child;
        if (fstat(fd, &st) || (st.st_uid != geteuid() && st.st_uid != 0) ||
            ((st.st_mode & 0022) && !(st.st_mode & S_ISVTX))) goto fail;
        if (!next) break;
        part = next + 1;
    }
    if (st.st_uid != geteuid() || (st.st_mode & 0077)) goto fail;
    return fd;
fail:
    close(fd);
    return -1;
}

/**
 * Open the role metadata directory relative to the validated Pact root.
 * @return Public status.
 */
static int directory_open(redp2p_store *s, const char *root,
    const char *scope) {
    int fd = root_open(root);
    if (fd < 0) return KC_REDP2P_ESTORE;
    char name[64];
    snprintf(name, sizeof(name), "%s-contracts", scope);
    int rc = KC_REDP2P_ESTORE;
    if (!mkdirat(fd, name, 0700) || errno == EEXIST) {
        s->directory = openat(fd, name, O_RDONLY | O_DIRECTORY |
            O_NOFOLLOW | O_CLOEXEC);
        struct stat st;
        if (s->directory >= 0 && !fstat(s->directory, &st) &&
            st.st_uid == geteuid() && !(st.st_mode & 0077) &&
            !fsync(fd)) rc = KC_REDP2P_OK;
    }
    close(fd);
    return rc;
}

/**
 * Require private regular files with a single link.
 * @return Nonzero for an acceptable file.
 */
static int file_valid(int fd) {
    struct stat st;
    return !fstat(fd, &st) && S_ISREG(st.st_mode) &&
        st.st_uid == geteuid() && !(st.st_mode & 0077) && st.st_nlink == 1;
}

/**
 * Acquire the role lock without waiting for another writer.
 * @return Public status.
 */
static int lock_open(redp2p_store *s) {
    s->lock = openat(s->directory, LOCK_NAME, O_RDWR | O_CREAT |
        O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (s->lock < 0 || !file_valid(s->lock)) return KC_REDP2P_ESTORE;
    for (;;) {
        if (!flock(s->lock, LOCK_EX | LOCK_NB)) return KC_REDP2P_OK;
        if (errno == EINTR) continue;
        return errno == EWOULDBLOCK || errno == EAGAIN ?
            KC_REDP2P_EBUSY : KC_REDP2P_ESTORE;
    }
}

/**
 * Remove only a safe abandoned temporary file under the role lock.
 * @return Public status.
 */
static int temp_remove(redp2p_store *s) {
    int fd = openat(s->directory, TEMPORARY, O_RDONLY |
        O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ?
        KC_REDP2P_OK : KC_REDP2P_ESTORE;
    int ok = file_valid(fd);
    close(fd);
    return ok && !unlinkat(s->directory, TEMPORARY, 0) &&
        !fsync(s->directory) ? KC_REDP2P_OK : KC_REDP2P_ESTORE;
}

/**
 * Load a private snapshot after verifying its physical bounds.
 * @return Public status or NOT_FOUND for a new store.
 */
static int file_read(redp2p_store *s, uint8_t **data, size_t *size) {
    int fd = openat(s->directory, SNAPSHOT, O_RDONLY |
        O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ?
        KC_REDP2P_NOT_FOUND : KC_REDP2P_ESTORE;
    int rc = KC_REDP2P_ESTORE;
    struct stat st;
    if (!file_valid(fd) || fstat(fd, &st) ||
        st.st_size < (off_t)HEADER_SIZE ||
        st.st_size > (off_t)REDP2P_STORE_BYTES) goto done;
    *size = (size_t)st.st_size;
    *data = malloc(*size);
    if (!*data) {
        rc = KC_REDP2P_ENOMEM;
        goto done;
    }
    size_t offset = 0;
    while (offset < *size) {
        ssize_t n = read(fd, *data + offset, *size - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        offset += (size_t)n;
    }
    rc = KC_REDP2P_OK;
done:
    if (close(fd) && !rc) rc = KC_REDP2P_ESTORE;
    return rc;
}

/**
 * Flush a private replacement snapshot before committing it.
 * @return Public status.
 */
static int file_replace(redp2p_store *s, const uint8_t *data, size_t size) {
    int fd = openat(s->directory, TEMPORARY, O_WRONLY | O_CREAT |
        O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return KC_REDP2P_ESTORE;
    size_t offset = 0;
    int rc = KC_REDP2P_ESTORE;
    while (offset < size) {
        ssize_t n = write(fd, data + offset, size - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        offset += (size_t)n;
    }
    if (fsync(fd)) goto done;
    if (close(fd)) {
        fd = -1;
        goto done;
    }
    fd = -1;
    if (renameat(s->directory, TEMPORARY, s->directory, SNAPSHOT)) goto done;
    if (!fsync(s->directory)) rc = KC_REDP2P_OK;
done:
    if (fd >= 0) close(fd);
    if (rc) unlinkat(s->directory, TEMPORARY, 0);
    return rc;
}
#endif

/**
 * Validate restored metadata bounds and account for snapshot size.
 * @return Public status.
 */
static int validate(redp2p_store *s) {
    size_t count = kc_kv_count(s->kv);
    if (count > REDP2P_STORE_KEYS) return KC_REDP2P_ESTORE;
    s->bytes = 0;
    for (size_t i = 0; i < count; ++i) {
        const char *key;
        const void *value;
        size_t size;
        if (kc_kv_at(s->kv, i, &key, &value, &size) ||
            !key_valid(key) || size > REDP2P_STORE_VALUE_MAX)
            return KC_REDP2P_ESTORE;
        size_t cost = strlen(key) + size + 12;
        if (cost > REDP2P_STORE_BYTES - HEADER_SIZE - 20 - s->bytes)
            return KC_REDP2P_ESTORE;
        s->bytes += cost;
    }
    return KC_REDP2P_OK;
}

/**
 * Restore a versioned role snapshot or open an empty collection.
 * @return Public status.
 */
static int restore(redp2p_store *s) {
    uint8_t *data = NULL;
    size_t size = 0;
    int rc = file_read(s, &data, &size);
    if (rc == KC_REDP2P_NOT_FOUND)
        rc = kv_status(kc_kv_open(&s->kv, NULL));
    else if (!rc) {
        if (size <= HEADER_SIZE || memcmp(data, "RPK1", 4) ||
            data[4] != s->role) rc = KC_REDP2P_ESTORE;
        else {
            kc_kv_options_t options = {data + HEADER_SIZE, size - HEADER_SIZE};
            rc = kv_status(kc_kv_open(&s->kv, &options));
        }
    }
    free(data);
    return rc ? rc : validate(s);
}

/**
 * Open a locked role transaction within the existing Pact root.
 * @return Public status.
 */
int redp2p_store_open(redp2p_store **out, int role) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    const char *scope = scope_name(role);
    if (!scope) return KC_REDP2P_EINVAL;
    char path[PATH_CAP];
    int rc = root_path(path, scope);
    if (rc) return rc;
    kc_pact_t *trust = NULL;
    if (kc_pact_init_scoped(&trust, scope)) return KC_REDP2P_ESTORE;
    kc_pact_close(trust);
    redp2p_store *s = calloc(1, sizeof(*s));
    if (!s) return KC_REDP2P_ENOMEM;
#ifdef _WIN32
    s->directory = s->lock = INVALID_HANDLE_VALUE;
#else
    s->directory = s->lock = -1;
#endif
    s->role = role;
    rc = directory_open(s, path, scope);
    if (!rc) rc = lock_open(s);
    if (!rc) rc = temp_remove(s);
    if (!rc) rc = restore(s);
    if (rc) redp2p_store_close(s);
    else *out = s;
    return rc;
}

/**
 * Retrieve a borrowed metadata value.
 * @return Public status.
 */
int redp2p_store_get(const redp2p_store *s, const char *key,
    const void **value, size_t *size) {
    if (value) *value = NULL;
    if (size) *size = 0;
    if (!s || !key_valid(key) || !value || !size) return KC_REDP2P_EINVAL;
    if (s->failed) return KC_REDP2P_ESTORE;
    return kv_status(kc_kv_get(s->kv, key, value, size));
}

/**
 * Read the number of entries in a valid transaction.
 * @return Entry count or zero.
 */
size_t redp2p_store_count(const redp2p_store *s) {
    return s && !s->failed ? kc_kv_count(s->kv) : 0;
}

/**
 * Read a sorted metadata entry.
 * @return Public status.
 */
int redp2p_store_at(const redp2p_store *s, size_t index,
    const char **key, const void **value, size_t *size) {
    if (key) *key = NULL;
    if (value) *value = NULL;
    if (size) *size = 0;
    if (!s || !key || !value || !size) return KC_REDP2P_EINVAL;
    if (s->failed) return KC_REDP2P_ESTORE;
    return kv_status(kc_kv_at(s->kv, index, key, value, size));
}

/**
 * Stage a bounded insertion or replacement in the locked snapshot.
 * @return Public status.
 */
int redp2p_store_set(redp2p_store *s, const char *key,
    const void *value, size_t size) {
    if (!s || !key_valid(key) || (!value && size)) return KC_REDP2P_EINVAL;
    if (s->failed) return KC_REDP2P_ESTORE;
    if (size > REDP2P_STORE_VALUE_MAX) return KC_REDP2P_ETOOBIG;
    const void *old;
    size_t previous;
    int rc = redp2p_store_get(s, key, &old, &previous);
    if (rc != KC_REDP2P_OK && rc != KC_REDP2P_NOT_FOUND) return rc;
    size_t added = rc == KC_REDP2P_NOT_FOUND ? strlen(key) + 12 : 0;
    if (rc == KC_REDP2P_NOT_FOUND &&
        kc_kv_count(s->kv) >= REDP2P_STORE_KEYS) return KC_REDP2P_EFULL;
    size_t next = s->bytes - previous + added + size;
    if (next > REDP2P_STORE_BYTES - HEADER_SIZE - 20) return KC_REDP2P_EFULL;
    rc = kv_status(kc_kv_set(s->kv, key, value, size));
    if (!rc) s->bytes = next;
    return rc;
}

/**
 * Stage deletion while retaining unrelated metadata.
 * @return Public status.
 */
int redp2p_store_delete(redp2p_store *s, const char *key) {
    const void *value;
    size_t size;
    int rc = redp2p_store_get(s, key, &value, &size);
    if (rc) return rc;
    size_t cost = strlen(key) + size + 12;
    rc = kv_status(kc_kv_del(s->kv, key));
    if (!rc) s->bytes -= cost;
    return rc;
}

/**
 * Serialize and replace the complete snapshot under the transaction lock.
 * @return Public status.
 */
int redp2p_store_commit(redp2p_store *s) {
    if (!s) return KC_REDP2P_EINVAL;
    if (s->failed) return KC_REDP2P_ESTORE;
    void *snapshot = NULL;
    size_t size = 0;
    int rc = kv_status(kc_kv_export(s->kv, &snapshot, &size));
    if (rc) return rc;
    if (size > REDP2P_STORE_BYTES - HEADER_SIZE) return KC_REDP2P_EFULL;
    uint8_t *data = malloc(size + HEADER_SIZE);
    if (!data) return KC_REDP2P_ENOMEM;
    memcpy(data, "RPK1", 4);
    data[4] = (uint8_t)s->role;
    memcpy(data + HEADER_SIZE, snapshot, size);
    rc = file_replace(s, data, size + HEADER_SIZE);
    free(data);
    if (rc) s->failed = 1;
    return rc;
}

/**
 * Discard uncommitted state and release platform resources.
 * @return void.
 */
void redp2p_store_close(redp2p_store *s) {
    if (!s) return;
    kc_kv_close(s->kv);
#ifdef _WIN32
    if (s->lock != INVALID_HANDLE_VALUE) CloseHandle(s->lock);
    if (s->directory != INVALID_HANDLE_VALUE) CloseHandle(s->directory);
    free(s->acl);
    free(s->user);
#else
    if (s->lock >= 0) close(s->lock);
    if (s->directory >= 0) close(s->directory);
#endif
    free(s);
}
