/**
 * ownership.c - Persistent index ownership registry.
 * Summary: Bound admission and reclaim inactive ordinary identities.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#endif
#include "ownership.h"
#include <stdio.h>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#else
#include <fcntl.h>
#include <dirent.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#endif
#include <stdlib.h>
#include <string.h>

struct redp2p_owners {
    kc_pact_t *trust;
    redp2p_contract *items;
    char (*vips)[KC_REDP2P_ID_MAX + 1];
    size_t count;
    size_t vip_count;
    size_t limit;
    uint64_t retention;
};

/**
 * Find a reserved VIP name, independent of its current owner.
 * @return Nonzero for a configured name.
 */
static int reserved(const redp2p_owners *o, const char *id) {
    for (size_t i = 0; i < o->vip_count; ++i)
        if (!strcmp(o->vips[i], id)) return 1;
    return 0;
}

/**
 * Locate a canonical allocated identity including incomplete records.
 * @return Borrowed record or NULL.
 */
static redp2p_contract *by_id(redp2p_owners *o, const char *id) {
    for (size_t i = 0; i < o->count; ++i)
        if (!strcmp(o->items[i].id, id)) return &o->items[i];
    return NULL;
}

/**
 * Locate an existing allocation by its exact Pact UID.
 * @return Borrowed record or NULL.
 */
static redp2p_contract *by_uid(redp2p_owners *o, const char *uid) {
    if (!uid) return NULL;
    for (size_t i = 0; i < o->count; ++i)
        if (!strcmp(o->items[i].uid, uid)) return &o->items[i];
    return NULL;
}

/**
 * Count allocated identities and unclaimed reserved VIP names.
 * @return Number of occupied or reserved identity seats.
 */
static size_t occupied(redp2p_owners *o) {
    size_t used = o->count;
    for (size_t i = 0; i < o->vip_count; ++i)
        if (!by_id(o, o->vips[i])) ++used;
    return used;
}

/**
 * Restore a bounded ownership registry before accepting requests.
 * @return Public status.
 */
int redp2p_owners_open(redp2p_owners **out, kc_pact_t *trust,
    const kc_redp2p_vip_t *vips, size_t vip_count, size_t limit,
    uint64_t retention) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!trust || (vip_count && !vips)) return KC_REDP2P_EINVAL;
    if (!limit) limit = REDP2P_OWNER_LIMIT;
    if (limit > REDP2P_STORE_KEYS || vip_count > limit)
        return KC_REDP2P_EINVAL;
    redp2p_owners *o = calloc(1, sizeof(*o));
    if (!o) return KC_REDP2P_ENOMEM;
    o->trust = trust;
    o->limit = limit;
    o->retention = retention;
    o->vips = vip_count ? calloc(vip_count, sizeof(*o->vips)) : NULL;
    o->items = calloc(limit, sizeof(*o->items));
    int rc = !o->items || (vip_count && !o->vips) ?
        KC_REDP2P_ENOMEM : KC_REDP2P_OK;
    for (size_t i = 0; i < vip_count && !rc; ++i) {
        const char *id = vips[i].id;
        if (!id || redp2p_id_normalize(o->vips[i], id, strlen(id)) ||
            reserved(o, o->vips[i])) rc = KC_REDP2P_EINVAL;
        else ++o->vip_count;
    }
    if (!rc) rc = redp2p_store_recover(trust, REDP2P_STORE_INDEX);
    redp2p_contract *restored = NULL;
    size_t count = 0;
    if (!rc) rc = redp2p_store_list(trust, REDP2P_STORE_INDEX,
        &restored, &count);
    if (!rc && count > limit) rc = KC_REDP2P_EFULL;
    for (size_t i = 0; i < count && !rc; ++i) {
        redp2p_contract *c = &restored[i];
        if (by_id(o, c->id) || (!c->vip && reserved(o, c->id)) ||
            c->phase != REDP2P_CONTRACT_READY ||
            c->pact_state != KC_PACT_CONFIRMED || !c->last_activity)
            rc = KC_REDP2P_ESTORE;
        else o->items[o->count++] = *c;
    }
    free(restored);
    if (!rc && occupied(o) > limit) rc = KC_REDP2P_EFULL;
    if (rc) redp2p_owners_close(o);
    else *out = o;
    return rc;
}

/**
 * Allocate a free ordinary identifier or an unclaimed VIP reservation.
 * @return Public status.
 */
int redp2p_owners_prepare(redp2p_owners *o, const char *uid,
    const char *requested, redp2p_contract *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!o || !uid || strlen(uid) != KC_PACT_UID_SIZE || !out)
        return KC_REDP2P_EINVAL;
    if (by_uid(o, uid)) return KC_REDP2P_EEXIST;
    redp2p_contract c = {0};
    c.role = REDP2P_STORE_INDEX;
    c.kind = REDP2P_CONTRACT_OWNER;
    c.phase = REDP2P_CONTRACT_PREPARED;
    strcpy(c.uid, uid);
    if (requested && *requested) {
        if (redp2p_id_normalize(c.id, requested, strlen(requested)) ||
            !reserved(o, c.id)) return KC_REDP2P_EAUTH;
        if (by_id(o, c.id)) return KC_REDP2P_EEXIST;
        c.vip = 1;
    } else {
        if (occupied(o) >= o->limit) return KC_REDP2P_EFULL;
        for (unsigned i = 0; i < 64; ++i) {
            int rc = redp2p_id_generate(c.id);
            if (rc) return rc;
            if (!reserved(o, c.id) && !by_id(o, c.id)) break;
            c.id[0] = 0;
        }
        if (!c.id[0]) return KC_REDP2P_EFULL;
    }
    if (o->count >= o->limit) return KC_REDP2P_EFULL;
    int rc = redp2p_store_prepare(o->trust, &c);
    if (rc) return rc;
    c.pact_state = KC_PACT_PENDING;
    o->items[o->count++] = c;
    *out = c;
    return KC_REDP2P_OK;
}

/**
 * Commit a verified allocation and initialize its retention baseline.
 * @return Public status.
 */
int redp2p_owners_commit(redp2p_owners *o, const char *uid, uint64_t now) {
    if (!o || !now) return KC_REDP2P_EINVAL;
    redp2p_contract *c = by_uid(o, uid);
    if (!c || c->phase == REDP2P_CONTRACT_REVOKING)
        return KC_REDP2P_EAUTH;
    kc_pact_entry_t entry;
    if (kc_pact_get(o->trust, uid, &entry) ||
        entry.state != KC_PACT_CONFIRMED) return KC_REDP2P_EAUTH;
    int rc = redp2p_store_owner_commit(o->trust, uid, now);
    if (!rc) {
        c->phase = REDP2P_CONTRACT_READY;
        c->pact_state = entry.state;
        strcpy(c->local, entry.local_uid);
        if (!c->last_activity) c->last_activity = now;
    }
    return rc;
}

/**
 * Resolve a current confirmed owner without extending retention.
 * @return Public status.
 */
int redp2p_owners_get(redp2p_owners *o, const char *id, uint64_t now,
    redp2p_contract *out) {
    if (out) memset(out, 0, sizeof(*out));
    char canonical[KC_REDP2P_ID_MAX + 1];
    if (!o || !id || !out || !now ||
        redp2p_id_normalize(canonical, id, strlen(id)))
        return KC_REDP2P_EINVAL;
    redp2p_contract *c = by_id(o, canonical);
    if (!c || c->phase != REDP2P_CONTRACT_READY ||
        redp2p_store_owner_expired(c, now, o->retention))
        return KC_REDP2P_NOT_FOUND;
    *out = *c;
    return KC_REDP2P_OK;
}

/**
 * Record a successful live lease before its acknowledgment.
 * @return Public status.
 */
int redp2p_owners_touch(redp2p_owners *o, const char *uid, uint64_t now) {
    if (!o || !now) return KC_REDP2P_EINVAL;
    redp2p_contract *c = by_uid(o, uid);
    if (!c || c->phase != REDP2P_CONTRACT_READY)
        return KC_REDP2P_EAUTH;
    int rc = redp2p_store_owner_touch(o->trust, uid, now);
    if (!rc && now > c->last_activity) c->last_activity = now;
    return rc;
}

/**
 * Revoke a durable allocation before releasing its namespace entry.
 * @return Public status.
 */
int redp2p_owners_revoke(redp2p_owners *o, const char *uid) {
    if (!o || !uid) return KC_REDP2P_EINVAL;
    redp2p_contract *c = by_uid(o, uid);
    if (!c) return KC_REDP2P_NOT_FOUND;
    c->phase = REDP2P_CONTRACT_REVOKING;
    int rc = redp2p_store_revoke(o->trust, REDP2P_STORE_INDEX, c->uid);
    if (rc) return rc;
    size_t i = (size_t)(c - o->items);
    o->items[i] = o->items[--o->count];
    memset(&o->items[o->count], 0, sizeof(*c));
    return KC_REDP2P_OK;
}

/**
 * Sweep expired offline ownership while preserving valid active leases.
 * @return First revocation failure or success.
 */
int redp2p_owners_expire(redp2p_owners *o, uint64_t now,
    int (*live)(const char *id, void *context), void *context) {
    if (!o || !now) return KC_REDP2P_EINVAL;
    int status = KC_REDP2P_OK;
    for (size_t i = 0; i < o->count;) {
        redp2p_contract *c = &o->items[i];
        if (c->phase != REDP2P_CONTRACT_REVOKING &&
            (!redp2p_store_owner_expired(c, now, o->retention) ||
            (live && live(c->id, context)))) {
            ++i;
            continue;
        }
        int rc = redp2p_owners_revoke(o, c->uid);
        if (rc) {
            if (!status) status = rc;
            ++i;
        }
    }
    return status;
}

/**
 * Release the borrowed trust registry without revoking ownership.
 * @return void.
 */
void redp2p_owners_close(redp2p_owners *o) {
    if (!o) return;
    free(o->items);
    free(o->vips);
    free(o);
}

typedef struct {
#ifdef _WIN32
    HANDLE file;
    char directory[4096];
#else
    int file;
    int directory;
#endif
} owner_lock;

#ifdef _WIN32
/**
 * Test whether a SID is the local user or a privileged system principal.
 * @return Nonzero when the principal can administer this private store.
 */
static int trusted_sid(PSID sid, PSID user) {
    BYTE system[SECURITY_MAX_SID_SIZE], admins[SECURITY_MAX_SID_SIZE];
    DWORD system_size = sizeof(system), admins_size = sizeof(admins);
    return sid && (EqualSid(sid, user) ||
        (CreateWellKnownSid(WinLocalSystemSid, NULL, system, &system_size) &&
            EqualSid(sid, system)) ||
        (CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins,
            &admins_size) && EqualSid(sid, admins)));
}

/**
 * Verify the owner and access grants of a private local state object.
 * @return Nonzero for a user-owned object with private access.
 */
static int private_acl(HANDLE file, PSID user) {
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PSID owner = NULL;
    PACL acl = NULL;
    DWORD status = GetSecurityInfo(file, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, NULL, &acl, NULL, &descriptor);
    int ok = status == ERROR_SUCCESS && trusted_sid(owner, user) &&
        acl != NULL;
    for (DWORD i = 0; ok && i < acl->AceCount; ++i) {
        void *raw = NULL;
        if (!GetAce(acl, i, &raw)) {
            ok = 0;
            break;
        }
        ACE_HEADER *header = raw;
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            ok = 0;
            break;
        }
        ACCESS_ALLOWED_ACE *ace = raw;
        if (ace->Mask && !trusted_sid(&ace->SidStart, user)) ok = 0;
    }
    if (descriptor) LocalFree(descriptor);
    return ok;
}

/**
 * Build a private DACL with an optional directory inheritance policy.
 * @return Owned ACL, or NULL on failure.
 */
static PACL account_acl(PSID user, DWORD flags) {
    BYTE system[SECURITY_MAX_SID_SIZE];
    DWORD system_size = sizeof(system);
    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, system, &system_size))
        return NULL;
    DWORD capacity = sizeof(ACL) + 2 * (sizeof(ACCESS_ALLOWED_ACE) -
        sizeof(DWORD)) + GetLengthSid(user) + system_size;
    PACL acl = malloc(capacity);
    if (!acl) return NULL;
    if (!InitializeAcl(acl, capacity, ACL_REVISION) ||
        !AddAccessAllowedAceEx(acl, ACL_REVISION, flags, FILE_ALL_ACCESS,
            user) ||
        !AddAccessAllowedAceEx(acl, ACL_REVISION, flags, FILE_ALL_ACCESS,
            system)) {
        free(acl);
        return NULL;
    }
    return acl;
}

/**
 * Obtain the process account SID with its backing token allocation.
 * @return Owned token user information, or NULL on failure.
 */
static TOKEN_USER *account_user(void) {
    HANDLE token = NULL;
    DWORD length = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return NULL;
    GetTokenInformation(token, TokenUser, NULL, 0, &length);
    TOKEN_USER *info = length ? malloc(length) : NULL;
    if (!info || !GetTokenInformation(token, TokenUser, info, length,
        &length)) {
        free(info);
        info = NULL;
    }
    CloseHandle(token);
    return info;
}

/**
 * Apply an inheritable account-private DACL to an owned store directory.
 * @return Nonzero when the private policy has been applied.
 */
static int harden_acl(HANDLE file, PSID user) {
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PSID owner = NULL;
    DWORD status = GetSecurityInfo(file, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &descriptor);
    int allowed = status == ERROR_SUCCESS && trusted_sid(owner, user);
    if (descriptor) LocalFree(descriptor);
    if (!allowed) return 0;
    PACL acl = account_acl(user, CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE);
    if (!acl) return 0;
    SECURITY_DESCRIPTOR sd;
    int ok = InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE) &&
        SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED,
            SE_DACL_PROTECTED) &&
        SetKernelObjectSecurity(file, DACL_SECURITY_INFORMATION, &sd);
    free(acl);
    return ok;
}

/**
 * Verify account-private state and optionally harden an owned directory.
 * @return Nonzero for an authorized private state object.
 */
static int windows_private(HANDLE file, int harden) {
    TOKEN_USER *info = account_user();
    if (!info) return 0;
    int ok = private_acl(file, info->User.Sid);
    if (!ok && harden)
        ok = harden_acl(file, info->User.Sid) &&
            private_acl(file, info->User.Sid);
    free(info);
    return ok;
}

/**
 * Open a coordination file with an explicit protected creation DACL.
 * Existing files retain their security descriptor and must be verified.
 * @return Windows file handle or INVALID_HANDLE_VALUE.
 */
static HANDLE private_file(const char *path, DWORD access, DWORD sharing,
    DWORD disposition) {
    TOKEN_USER *user = account_user();
    PACL acl = user ? account_acl(user->User.Sid, 0) : NULL;
    SECURITY_DESCRIPTOR sd;
    SECURITY_ATTRIBUTES attrs = {sizeof(attrs), &sd, FALSE};
    HANDLE file = INVALID_HANDLE_VALUE;
    DWORD error = ERROR_ACCESS_DENIED;
    if (acl &&
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE) &&
        SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED,
            SE_DACL_PROTECTED)) {
        file = CreateFileA(path, access | READ_CONTROL, sharing, &attrs,
            disposition, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            NULL);
        error = GetLastError();
    }
    free(acl);
    free(user);
    SetLastError(error);
    return file;
}

/**
 * Open an existing directory and verify its local account security.
 * @return Public status; no handle remains open.
 */
static int windows_directory(const char *directory, int harden) {
    HANDLE file = CreateFileA(directory, READ_CONTROL | FILE_READ_ATTRIBUTES |
        (harden ? WRITE_DAC : 0), FILE_SHARE_READ | FILE_SHARE_WRITE |
        FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS |
        FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ?
            KC_REDP2P_NOT_FOUND : KC_REDP2P_ESTORE;
    }
    BY_HANDLE_FILE_INFORMATION info;
    int ok = GetFileInformationByHandle(file, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        windows_private(file, harden);
    CloseHandle(file);
    return ok ? KC_REDP2P_OK : KC_REDP2P_ESTORE;
}
#endif

/**
 * Secure an existing designated local administrative store directory.
 * @return Public status.
 */
int redp2p_local_secure(const char *directory) {
    if (!directory || !*directory) return KC_REDP2P_EINVAL;
#ifdef _WIN32
    return windows_directory(directory, 1);
#else
    int fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ?
        KC_REDP2P_NOT_FOUND : KC_REDP2P_ESTORE;
    struct stat st;
    int rc = fstat(fd, &st) || st.st_uid != geteuid() ||
        (st.st_mode & 0022) ? KC_REDP2P_ESTORE : KC_REDP2P_OK;
    if (!rc && (st.st_mode & 077) && fchmod(fd, 0700))
        rc = KC_REDP2P_ESTORE;
    close(fd);
    return rc;
#endif
}

/**
 * Resolve the role directory using the pinned Pact scope policy.
 * @return Public status.
 */
int redp2p_store_directory(const char *scope, char *out, size_t size) {
    if (!scope || !out || !size) return KC_REDP2P_EINVAL;
#ifndef _WIN32
    if (getuid() != geteuid() || getgid() != getegid()) return KC_REDP2P_EAUTH;
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    if (issetugid()) return KC_REDP2P_EAUTH;
#endif
#endif
    const char *base = getenv("KC_PACT_DIR");
    int n;
    if (base && *base) n = snprintf(out, size, "%s", base);
#ifdef _WIN32
    else {
        base = getenv("LOCALAPPDATA");
        if (!base || !*base) base = getenv("APPDATA");
        if (!base || !*base) return KC_REDP2P_ESTORE;
        n = snprintf(out, size, "%s\\%s\\pact", base, scope);
    }
#else
    else {
        base = getenv("XDG_DATA_HOME");
        if (base && *base)
            n = snprintf(out, size, "%s/%s/pact", base, scope);
        else {
            base = getenv("HOME");
            if (!base || !*base) return KC_REDP2P_ESTORE;
#ifdef __APPLE__
            n = snprintf(out, size,
                "%s/Library/Application Support/%s/pact", base, scope);
#else
            n = snprintf(out, size, "%s/.local/share/%s/pact", base, scope);
#endif
        }
    }
#endif
    if (n <= 0 || (size_t)n >= size) return KC_REDP2P_ESTORE;
    size_t length = (size_t)n;
    while (length > 1 && (out[length - 1] == '/' ||
        out[length - 1] == '\\')) out[--length] = 0;
#ifdef _WIN32
    if (length < 4 || out[1] != ':' || (out[2] != '\\' && out[2] != '/'))
        return KC_REDP2P_ESTORE;
#else
    if (length < 2 || out[0] != '/') return KC_REDP2P_ESTORE;
#endif
    return KC_REDP2P_OK;
}

/**
 * Acquire a nonblocking role-store lock on an independent lock inode.
 * @return Public status.
 */
int redp2p_local_lock(const char *directory, const char *name,
    int shared, void **out) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    if (!directory || !*directory || strlen(directory) >= 4096)
        return KC_REDP2P_EINVAL;
    int rc = KC_REDP2P_OK;
    owner_lock *owner = calloc(1, sizeof(*owner));
    if (!owner) return KC_REDP2P_ENOMEM;
#ifdef _WIN32
    rc = windows_directory(directory, 0);
    strcpy(owner->directory, directory);
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s\\%s", directory, name);
    if (n <= 0 || (size_t)n >= sizeof(path)) rc = KC_REDP2P_ESTORE;
    if (!rc) {
        owner->file = private_file(path, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_ALWAYS);
        if (owner->file == INVALID_HANDLE_VALUE)
            rc = GetLastError() == ERROR_SHARING_VIOLATION ?
                KC_REDP2P_EBUSY : KC_REDP2P_ESTORE;
        else {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(owner->file, &info) ||
                (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT |
                    FILE_ATTRIBUTE_DIRECTORY)) || info.nNumberOfLinks != 1 ||
                !windows_private(owner->file, 0)) {
                CloseHandle(owner->file);
                rc = KC_REDP2P_ESTORE;
            } else {
                OVERLAPPED range = {0};
                DWORD flags = LOCKFILE_FAIL_IMMEDIATELY |
                    (shared ? 0 : LOCKFILE_EXCLUSIVE_LOCK);
                if (!LockFileEx(owner->file, flags, 0, 1, 0, &range)) {
                    rc = GetLastError() == ERROR_LOCK_VIOLATION ?
                        KC_REDP2P_EBUSY : KC_REDP2P_ESTORE;
                    CloseHandle(owner->file);
                }
            }
        }
    }
#else
    int dir = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat root;
    if (dir >= 0 && (fstat(dir, &root) || root.st_uid != geteuid() ||
        (root.st_mode & 077))) {
        close(dir);
        dir = -1;
    }
    owner->directory = dir;
    owner->file = dir < 0 ? -1 : openat(dir, name,
        O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    struct stat st;
    if (owner->file < 0 || fstat(owner->file, &st) ||
        !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_nlink != 1 || (st.st_mode & 077)) rc = KC_REDP2P_ESTORE;
    else if (flock(owner->file, (shared ? LOCK_SH : LOCK_EX) | LOCK_NB))
        rc = errno == EWOULDBLOCK || errno == EAGAIN ?
            KC_REDP2P_EBUSY : KC_REDP2P_ESTORE;
    if (rc && owner->file >= 0) close(owner->file);
    if (rc && dir >= 0) close(dir);
#endif
    if (rc) free(owner);
    else *out = owner;
    return rc;
}

/**
 * Hold exclusive index-store ownership for the runtime lifetime.
 * @return Public status.
 */
int redp2p_owner_lock(void **out) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    char directory[4096];
    int rc = redp2p_store_directory("redp2p-index", directory,
        sizeof(directory));
    if (!rc) rc = redp2p_local_secure(directory);
    return rc ? rc : redp2p_local_lock(directory, ".index-owner.lock", 0, out);
}

/**
 * Serialize first-use enrollment in the selected consumer store.
 * @return Public status.
 */
int redp2p_peer_lock(const char *directory, void **out) {
    int rc = redp2p_local_secure(directory);
    return rc ? rc : redp2p_local_lock(directory, ".peer-enrollment.lock", 0,
        out);
}

/**
 * Release an exclusive owner without deleting its lock inode.
 * @return void.
 */
void redp2p_owner_unlock(void *opaque) {
    owner_lock *owner = opaque;
    if (!owner) return;
#ifdef _WIN32
    CloseHandle(owner->file);
#else
    close(owner->file);
    close(owner->directory);
#endif
    free(owner);
}

#define VIP_FILE ".index-vips"
#define VIP_TEMP ".index-vips.new"
#define VIP_RECORD_MAX (2u + KC_REDP2P_ID_MAX + REDP2P_VIP_PASSWORD_MAX)

/**
 * Clear administrative credentials before releasing temporary storage.
 * @return void.
 */
static void vip_wipe(void *data, size_t length) {
    volatile uint8_t *p = data;
    while (length--) *p++ = 0;
}

#ifdef _WIN32
/**
 * Construct a file name inside the already locked index store.
 * @return Public status.
 */
static int vip_path(const owner_lock *owner, const char *name,
    char out[4096]) {
    int n = snprintf(out, 4096, "%s\\%s", owner->directory, name);
    return n > 0 && n < 4096 ? KC_REDP2P_OK : KC_REDP2P_ESTORE;
}
#endif

/**
 * Read a bounded private configuration file without following links.
 * @return Public status; a missing configuration is empty.
 */
static int private_read(owner_lock *owner, const char *name,
    uint8_t *data, size_t capacity, size_t *length) {
    *length = 0;
#ifdef _WIN32
    char path[4096];
    if (vip_path(owner, name, path)) return KC_REDP2P_ESTORE;
    HANDLE file = INVALID_HANDLE_VALUE;
    for (unsigned attempt = 0; attempt < 20; ++attempt) {
        file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ |
            FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (file != INVALID_HANDLE_VALUE) break;
        DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND) return KC_REDP2P_OK;
        if (error != ERROR_SHARING_VIOLATION &&
            error != ERROR_LOCK_VIOLATION && error != ERROR_ACCESS_DENIED)
            return KC_REDP2P_ESTORE;
        Sleep(5);
    }
    if (file == INVALID_HANDLE_VALUE) return KC_REDP2P_ESTORE;
    BY_HANDLE_FILE_INFORMATION info;
    DWORD read_size = 0;
    int rc = KC_REDP2P_ESTORE;
    if (GetFileInformationByHandle(file, &info) &&
        !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT |
            FILE_ATTRIBUTE_DIRECTORY)) && info.nNumberOfLinks <= 1 &&
        windows_private(file, 0) && !info.nFileSizeHigh && info.nFileSizeLow < capacity &&
        ReadFile(file, data, (DWORD)capacity, &read_size, NULL) &&
        read_size == info.nFileSizeLow && read_size) {
        *length = read_size;
        rc = KC_REDP2P_OK;
    }
    CloseHandle(file);
    return rc;
#else
    int file = openat(owner->directory, name,
        O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (file < 0) return errno == ENOENT ?
        KC_REDP2P_OK : KC_REDP2P_ESTORE;
    struct stat st;
    int rc = KC_REDP2P_ESTORE;
    if (fstat(file, &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || st.st_nlink > 1 ||
        (st.st_mode & 077) || st.st_size <= 0 ||
        (uint64_t)st.st_size >= capacity) goto done;
    for (;;) {
        ssize_t n = read(file, data + *length, capacity - *length);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 || *length + (size_t)n >= capacity) goto done;
        if (!n) break;
        *length += (size_t)n;
    }
    if (*length == (size_t)st.st_size) rc = KC_REDP2P_OK;
done:
    close(file);
    return rc;
#endif
}

/**
 * Replace a private configuration with one flushed, complete snapshot.
 * @return Public status.
 */
static int private_write(owner_lock *owner, const char *name,
    const char *temporary, const uint8_t *data, size_t length) {
#ifdef _WIN32
    char path[4096], temp[4096];
    if (vip_path(owner, name, path) || vip_path(owner, temporary, temp))
        return KC_REDP2P_ESTORE;
    if (!DeleteFileA(temp) && GetLastError() != ERROR_FILE_NOT_FOUND)
        return KC_REDP2P_ESTORE;
    HANDLE file = private_file(temp, GENERIC_WRITE, 0, CREATE_NEW);
    if (file == INVALID_HANDLE_VALUE) return KC_REDP2P_ESTORE;
    DWORD written = 0;
    int ok = windows_private(file, 0) &&
        WriteFile(file, data, (DWORD)length, &written, NULL) &&
        written == length && FlushFileBuffers(file);
    if (!CloseHandle(file)) ok = 0;
    if (ok) {
        for (unsigned attempt = 0; attempt < 20; ++attempt) {
            if (MoveFileExA(temp, path,
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                return KC_REDP2P_OK;
            DWORD error = GetLastError();
            if (error != ERROR_SHARING_VIOLATION &&
                error != ERROR_LOCK_VIOLATION &&
                error != ERROR_ACCESS_DENIED) break;
            Sleep(5);
        }
    }
    DeleteFileA(temp);
    return KC_REDP2P_ESTORE;
#else
    int dir = owner->directory;
    if (unlinkat(dir, temporary, 0) && errno != ENOENT)
        return KC_REDP2P_ESTORE;
    int file = openat(dir, temporary,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (file < 0) return KC_REDP2P_ESTORE;
    size_t done = 0;
    int rc = KC_REDP2P_ESTORE;
    while (done < length) {
        ssize_t n = write(file, data + done, length - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        done += (size_t)n;
    }
    int synced = done == length && !fsync(file);
    if (close(file)) synced = 0;
    if (synced && !renameat(dir, temporary, dir, name) && !fsync(dir))
        rc = KC_REDP2P_OK;
    if (rc) unlinkat(dir, temporary, 0);
    return rc;
#endif
}

/**
 * Decode existing reservations and reconcile matching startup credentials.
 * @return Public status; the input array remains unchanged on failure.
 */
int redp2p_reservations_load(void *opaque, redp2p_reservation **items,
    size_t *count, size_t limit) {
    if (!opaque || !items || !count || (*count && !*items))
        return KC_REDP2P_EINVAL;
    if (!limit) limit = REDP2P_OWNER_LIMIT;
    if (limit > REDP2P_STORE_KEYS || *count > limit)
        return KC_REDP2P_EINVAL;
    size_t capacity = 5 + limit * VIP_RECORD_MAX, length = 0;
    uint8_t *data = malloc(capacity);
    redp2p_reservation *merged = calloc(limit, sizeof(*merged));
    if (!data || !merged) {
        free(data);
        free(merged);
        return KC_REDP2P_ENOMEM;
    }
    int rc = private_read(opaque, VIP_FILE, data, capacity, &length);
    size_t used = 0, pos = 4;
    if (!rc && length && (length < 4 || memcmp(data, "VIP1", 4)))
        rc = KC_REDP2P_ESTORE;
    while (!rc && pos < length) {
        if (length - pos < 2 || used >= limit) {
            rc = KC_REDP2P_ESTORE;
            break;
        }
        size_t id = data[pos++], pass = data[pos++];
        if (!id || !pass || id > KC_REDP2P_ID_MAX ||
            id + pass > length - pos || memchr(data + pos, 0, id + pass) ||
            redp2p_id_normalize(merged[used].id,
                (const char *)data + pos, id) ||
            memcmp(merged[used].id, data + pos, id)) {
            rc = KC_REDP2P_ESTORE;
            break;
        }
        memcpy(merged[used].pass, data + pos + id, pass);
        pos += id + pass;
        for (size_t j = 0; j < used; ++j)
            if (!strcmp(merged[j].id, merged[used].id))
                rc = KC_REDP2P_ESTORE;
        ++used;
    }
    for (size_t i = 0; i < *count && !rc; ++i) {
        size_t j = 0;
        for (; j < used; ++j)
            if (!strcmp(merged[j].id, (*items)[i].id)) break;
        if (j < used) {
            if (strcmp(merged[j].pass, (*items)[i].pass))
                rc = KC_REDP2P_EAUTH;
        } else if (used == limit) rc = KC_REDP2P_EFULL;
        else merged[used++] = (*items)[i];
    }
    vip_wipe(data, capacity);
    free(data);
    if (rc) {
        vip_wipe(merged, limit * sizeof(*merged));
        free(merged);
        return rc;
    }
    vip_wipe(*items, *count * sizeof(**items));
    free(*items);
    *items = merged;
    *count = used;
    return KC_REDP2P_OK;
}

/**
 * Publish a complete versioned reservation snapshot under the owner lock.
 * @return Public status.
 */
int redp2p_reservations_save(void *opaque, const redp2p_reservation *items,
    size_t count) {
    if (!opaque || (count && !items) || count > REDP2P_STORE_KEYS)
        return KC_REDP2P_EINVAL;
    if (!count) return KC_REDP2P_OK;
    size_t capacity = 4 + count * VIP_RECORD_MAX, pos = 4;
    uint8_t *data = malloc(capacity);
    if (!data) return KC_REDP2P_ENOMEM;
    memcpy(data, "VIP1", 4);
    int rc = KC_REDP2P_OK;
    for (size_t i = 0; i < count; ++i) {
        size_t id = strlen(items[i].id), pass = strlen(items[i].pass);
        if (!id || id > KC_REDP2P_ID_MAX ||
            !pass || pass > REDP2P_VIP_PASSWORD_MAX) {
            rc = KC_REDP2P_EINVAL;
            break;
        }
        data[pos++] = (uint8_t)id;
        data[pos++] = (uint8_t)pass;
        memcpy(data + pos, items[i].id, id);
        pos += id;
        memcpy(data + pos, items[i].pass, pass);
        pos += pass;
    }
    if (!rc) rc = private_write(opaque, VIP_FILE, VIP_TEMP, data, pos);
    vip_wipe(data, capacity);
    free(data);
    return rc;
}

/**
 * Open a private existing store directory without following its final link.
 * @return Public status.
 */
static int local_directory(const char *directory, owner_lock *owner) {
    if (!directory || !*directory) return KC_REDP2P_EINVAL;
#ifdef _WIN32
    if (strlen(directory) >= sizeof(owner->directory))
        return KC_REDP2P_EINVAL;
    int rc = windows_directory(directory, 0);
    if (rc) return rc;
    strcpy(owner->directory, directory);
#else
    owner->directory = open(directory, O_RDONLY | O_DIRECTORY |
        O_NOFOLLOW | O_CLOEXEC);
    if (owner->directory < 0) return errno == ENOENT ?
        KC_REDP2P_NOT_FOUND : KC_REDP2P_ESTORE;
    struct stat st;
    if (fstat(owner->directory, &st) || st.st_uid != geteuid() ||
        (st.st_mode & 077)) {
        close(owner->directory);
        return KC_REDP2P_ESTORE;
    }
#endif
    return KC_REDP2P_OK;
}

/**
 * Release only the directory reference of a local operation.
 * @return void.
 */
static void local_directory_close(owner_lock *owner) {
#ifdef _WIN32
    (void)owner;
#else
    close(owner->directory);
#endif
}

/**
 * Check an existing local directory without modifying its permissions.
 * @return Public status.
 */
int redp2p_local_check(const char *directory) {
    owner_lock owner = {0};
    int rc = local_directory(directory, &owner);
    if (!rc) local_directory_close(&owner);
    return rc;
}

/**
 * Read a bounded private coordination record from an existing store.
 * @return Public status; absent records have length zero.
 */
int redp2p_local_read(const char *directory, const char *name,
    void *data, size_t capacity, size_t *length) {
    if (!data || !capacity || !length || !name) return KC_REDP2P_EINVAL;
    *length = 0;
    owner_lock owner = {0};
    int rc = local_directory(directory, &owner);
    if (!rc) {
        rc = private_read(&owner, name, data, capacity, length);
        local_directory_close(&owner);
    }
    return rc;
}

/**
 * Atomically replace one private coordination record.
 * @return Public status.
 */
int redp2p_local_write(const char *directory, const char *name,
    const void *data, size_t length) {
    if (!name || !data || !length) return KC_REDP2P_EINVAL;
    char temporary[128];
    int n = snprintf(temporary, sizeof(temporary), "%s.new", name);
    if (n <= 0 || (size_t)n >= sizeof(temporary)) return KC_REDP2P_EINVAL;
    owner_lock owner = {0};
    int rc = local_directory(directory, &owner);
    if (!rc) {
        rc = private_write(&owner, name, temporary, data, length);
        local_directory_close(&owner);
    }
    return rc;
}

/**
 * Remove a private coordination record without removing its lock inode.
 * @return Public status; absence is successful.
 */
int redp2p_local_remove(const char *directory, const char *name) {
    owner_lock owner = {0};
    int rc = local_directory(directory, &owner);
    if (rc) return rc;
#ifdef _WIN32
    char path[4096];
    rc = vip_path(&owner, name, path);
    if (!rc) {
        for (unsigned attempt = 0; attempt < 20; ++attempt) {
            if (DeleteFileA(path)) break;
            DWORD error = GetLastError();
            if (error == ERROR_FILE_NOT_FOUND) break;
            if (attempt == 19 || (error != ERROR_SHARING_VIOLATION &&
                error != ERROR_LOCK_VIOLATION &&
                error != ERROR_ACCESS_DENIED)) {
                rc = KC_REDP2P_ESTORE;
                break;
            }
            Sleep(5);
        }
    }
#else
    if (unlinkat(owner.directory, name, 0)) {
        if (errno != ENOENT) rc = KC_REDP2P_ESTORE;
    } else if (fsync(owner.directory)) rc = KC_REDP2P_ESTORE;
#endif
    local_directory_close(&owner);
    return rc;
}

/**
 * Append one bounded matching directory entry to an owned name snapshot.
 * @return Public status.
 */
static int append_name(char (**names)[256], size_t *count,
    const char *prefix, const char *name) {
    if (strncmp(name, prefix, strlen(prefix))) return KC_REDP2P_OK;
    if (strlen(name) >= 256 || *count >= REDP2P_STORE_KEYS)
        return KC_REDP2P_EFULL;
    char (*next)[256] = realloc(*names, (*count + 1) * sizeof(*next));
    if (!next) return KC_REDP2P_ENOMEM;
    *names = next;
    strcpy(next[(*count)++], name);
    return KC_REDP2P_OK;
}

/**
 * Enumerate matching names; callers validate and open each selected entry.
 * @return Public status; free the returned array with free.
 */
int redp2p_local_names(const char *directory, const char *prefix,
    char (**out)[256], size_t *count) {
    if (!directory || !prefix || !out || !count) return KC_REDP2P_EINVAL;
    *out = NULL;
    *count = 0;
    owner_lock directory_ref = {0};
    int rc = local_directory(directory, &directory_ref);
    if (rc == KC_REDP2P_NOT_FOUND) return KC_REDP2P_OK;
    if (rc) return rc;
#ifdef _WIN32
    local_directory_close(&directory_ref);
    char pattern[4096];
    int n = snprintf(pattern, sizeof(pattern), "%s\\*", directory);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) return KC_REDP2P_EINVAL;
    WIN32_FIND_DATAA entry;
    HANDLE search = FindFirstFileA(pattern, &entry);
    if (search == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        return error == ERROR_PATH_NOT_FOUND || error == ERROR_FILE_NOT_FOUND ?
            KC_REDP2P_OK : KC_REDP2P_ESTORE;
    }
    do {
        rc = append_name(out, count, prefix, entry.cFileName);
    } while (!rc && FindNextFileA(search, &entry));
    if (!rc && GetLastError() != ERROR_NO_MORE_FILES) rc = KC_REDP2P_ESTORE;
    FindClose(search);
#else
    DIR *search = fdopendir(directory_ref.directory);
    if (!search) {
        local_directory_close(&directory_ref);
        return KC_REDP2P_ESTORE;
    }
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(search);
        if (!entry) {
            if (errno) rc = KC_REDP2P_ESTORE;
            break;
        }
        rc = append_name(out, count, prefix, entry->d_name);
        if (rc) break;
    }
    closedir(search);
#endif
    if (rc) {
        free(*out);
        *out = NULL;
        *count = 0;
    }
    return rc;
}

/**
 * Inspect the exact allocated owner, including an unfinished admission.
 * @return Public status.
 */
int redp2p_owners_find(redp2p_owners *owners, const char *id,
    redp2p_contract *out) {
    if (!owners || !id || !out) return KC_REDP2P_EINVAL;
    redp2p_contract *item = by_id(owners, id);
    if (!item) return KC_REDP2P_NOT_FOUND;
    *out = *item;
    return KC_REDP2P_OK;
}

/**
 * Compare canonical index IDs for deterministic output.
 * @return Lexical ordering.
 */
static int compare_identity(const void *a, const void *b) {
    const kc_redp2p_identity_entry_t *left = a, *right = b;
    return strcmp(left->id, right->id);
}

/**
 * Snapshot allocated IDs and unclaimed VIP names without credentials.
 * @return Public status.
 */
int redp2p_owners_snapshot(redp2p_owners *owners,
    int (*live)(const char *, void *), void *context,
    kc_redp2p_identity_entry_t **out, size_t *count) {
    if (!owners || !out || !count) return KC_REDP2P_EINVAL;
    *out = NULL;
    *count = 0;
    size_t capacity = occupied(owners);
    if (!capacity) return KC_REDP2P_OK;
    kc_redp2p_identity_entry_t *items = calloc(capacity, sizeof(*items));
    if (!items) return KC_REDP2P_ENOMEM;
    size_t n = 0;
    for (size_t i = 0; i < owners->count; ++i) {
        const redp2p_contract *item = &owners->items[i];
        if (item->phase == REDP2P_CONTRACT_PREPARED && !item->vip) continue;
        strcpy(items[n].id, item->id);
        items[n].vip = item->vip;
        items[n].online = item->phase == REDP2P_CONTRACT_READY &&
            live && live(item->id, context);
        ++n;
    }
    for (size_t i = 0; i < owners->vip_count; ++i) {
        if (by_id(owners, owners->vips[i])) continue;
        strcpy(items[n].id, owners->vips[i]);
        items[n++].vip = 1;
    }
    if (!n) free(items);
    else {
        qsort(items, n, sizeof(*items), compare_identity);
        *out = items;
        *count = n;
    }
    return KC_REDP2P_OK;
}

#ifdef _WIN32
/**
 * Remove a bounded private directory tree without traversing reparse points.
 * @return Public status.
 */
static int purge_tree(const char *path, unsigned depth, size_t *budget) {
    if (depth > 8 || !*budget) return KC_REDP2P_EFULL;
    --*budget;
    int rc = windows_directory(path, 1);
    if (rc) return rc;
    char pattern[4096];
    int n = snprintf(pattern, sizeof(pattern), "%s\\*", path);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) return KC_REDP2P_ESTORE;
    WIN32_FIND_DATAA entry;
    HANDLE search = FindFirstFileA(pattern, &entry);
    if (search == INVALID_HANDLE_VALUE &&
        GetLastError() != ERROR_FILE_NOT_FOUND) return KC_REDP2P_ESTORE;
    if (search != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(entry.cFileName, ".") ||
                !strcmp(entry.cFileName, "..")) continue;
            if (!*budget || (entry.dwFileAttributes &
                FILE_ATTRIBUTE_REPARSE_POINT)) {
                rc = KC_REDP2P_ESTORE;
                break;
            }
            char child[4096];
            n = snprintf(child, sizeof(child), "%s\\%s", path,
                entry.cFileName);
            if (n <= 0 || (size_t)n >= sizeof(child)) {
                rc = KC_REDP2P_ESTORE;
                break;
            }
            if (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                rc = purge_tree(child, depth + 1, budget);
            } else {
                --*budget;
                HANDLE file = CreateFileA(child, READ_CONTROL | WRITE_DAC |
                    FILE_READ_ATTRIBUTES, FILE_SHARE_READ |
                    FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                    OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
                BY_HANDLE_FILE_INFORMATION info;
                int safe = file != INVALID_HANDLE_VALUE &&
                    GetFileInformationByHandle(file, &info) &&
                    !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                        FILE_ATTRIBUTE_REPARSE_POINT)) &&
                    info.nNumberOfLinks == 1 && windows_private(file, 1);
                if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
                if (!safe || !DeleteFileA(child)) rc = KC_REDP2P_ESTORE;
            }
        } while (!rc && FindNextFileA(search, &entry));
        if (!rc && GetLastError() != ERROR_NO_MORE_FILES)
            rc = KC_REDP2P_ESTORE;
        FindClose(search);
    }
    if (!rc && !RemoveDirectoryA(path)) rc = KC_REDP2P_ESTORE;
    return rc;
}
#else
/**
 * Remove a bounded private tree relative to a verified parent descriptor.
 * @return Public status.
 */
static int purge_tree(int parent, const char *name, unsigned depth,
    size_t *budget) {
    if (depth > 8 || !*budget) return KC_REDP2P_EFULL;
    --*budget;
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY |
        O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ?
        KC_REDP2P_NOT_FOUND : KC_REDP2P_ESTORE;
    struct stat root;
    if (fstat(fd, &root) || root.st_uid != geteuid() ||
        (root.st_mode & 077)) {
        close(fd);
        return KC_REDP2P_ESTORE;
    }
    DIR *scan = fdopendir(fd);
    if (!scan) {
        close(fd);
        return KC_REDP2P_ESTORE;
    }
    int rc = KC_REDP2P_OK;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(scan);
        if (!entry) {
            if (errno) rc = KC_REDP2P_ESTORE;
            break;
        }
        if (!strcmp(entry->d_name, ".") ||
            !strcmp(entry->d_name, "..")) continue;
        struct stat st;
        if (!*budget || fstatat(fd, entry->d_name, &st,
            AT_SYMLINK_NOFOLLOW) || st.st_uid != geteuid() ||
            (st.st_mode & 077) || st.st_dev != root.st_dev) {
            rc = KC_REDP2P_ESTORE;
            break;
        }
        if (S_ISDIR(st.st_mode))
            rc = purge_tree(fd, entry->d_name, depth + 1, budget);
        else if (S_ISREG(st.st_mode) && st.st_nlink == 1) {
            --*budget;
            if (unlinkat(fd, entry->d_name, 0)) rc = KC_REDP2P_ESTORE;
        } else rc = KC_REDP2P_ESTORE;
        if (rc) break;
    }
    if (!rc && fsync(fd)) rc = KC_REDP2P_ESTORE;
    if (closedir(scan) && !rc) rc = KC_REDP2P_ESTORE;
    if (!rc && (unlinkat(parent, name, AT_REMOVEDIR) || fsync(parent)))
        rc = KC_REDP2P_ESTORE;
    return rc;
}
#endif

/**
 * Delete only the selected child of a private parent under its stable gate.
 * @return Public status; absent children are successful.
 */
int redp2p_local_purge(const char *directory, const char *name) {
    if (!directory || !name || !*name || !strcmp(name, ".") ||
        !strcmp(name, "..") || strchr(name, '/') || strchr(name, '\\') ||
        strchr(name, ':')) return KC_REDP2P_EINVAL;
    owner_lock parent = {0};
    int rc = local_directory(directory, &parent);
    if (rc) return rc;
    size_t budget = REDP2P_STORE_KEYS * 8u + 1024u;
#ifdef _WIN32
    char path[4096];
    rc = vip_path(&parent, name, path);
    if (!rc) rc = purge_tree(path, 0, &budget);
#else
    rc = purge_tree(parent.directory, name, 0, &budget);
#endif
    local_directory_close(&parent);
    return rc == KC_REDP2P_NOT_FOUND ? KC_REDP2P_OK : rc;
}
