/**
 * enrollment.c - Scoped peer Pact enrollment.
 * Summary: Bind peer relationships to authorized pending connections.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "enrollment.h"
#include "ownership.h"
#include "entropy.h"
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#define INVITE_SIGNAL 2u
#define CONFIRM_SIGNAL 3u
#define ACK_SIGNAL 4u
#define CHALLENGE_SIGNAL 5u
#define FIRST_SIGNAL 6u
#define RESUME_SIGNAL 7u
#define CODE_MAX 1024u
#define HEAD_MAX (2u + KC_REDP2P_ID_MAX + 32u)
#define PROOF_DOMAIN "REDP2P-ENROLL-v2"

enum {
    SEND_CHALLENGE = 1,
    WAIT_CHALLENGE,
    SEND_FIRST,
    SEND_RESUME,
    WAIT_REQUEST,
    SEND_INVITE,
    WAIT_INVITE,
    SEND_CONFIRM,
    WAIT_CONFIRM,
    SEND_ACK,
    WAIT_ACK,
    READY,
    FAILED
};

/**
 * Wipe a temporary bearer secret or buffered message.
 * @return void.
 */
static void erase(void *data, size_t size) {
    volatile uint8_t *p = data;
    while (size--) *p++ = 0;
}

/**
 * Read the monotonic clock used for connection deadlines.
 * @return Status.
 */
static int clock_ms(uint64_t *now) {
#ifdef _WIN32
    *now = GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return KC_REDP2P_ENET;
    *now = (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
    return KC_REDP2P_OK;
}

/**
 * Check a canonical lowercase hexadecimal connection identifier.
 * @return Nonzero for valid input.
 */
static int connection_valid(const char *id) {
    if (!id || strlen(id) != 32) return 0;
    for (size_t i = 0; i < 32; ++i)
        if (!((id[i] >= '0' && id[i] <= '9') ||
            (id[i] >= 'a' && id[i] <= 'f'))) return 0;
    return 1;
}

/**
 * Check a textual UID without decoding Pact invitation internals.
 * @return Nonzero for valid input.
 */
static int uid_valid(const char *uid) {
    if (!uid || strlen(uid) != KC_PACT_UID_SIZE) return 0;
    for (size_t i = 0; i < KC_PACT_UID_SIZE; ++i) {
        char c = uid[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return 0;
        } else if (!((c >= '0' && c <= '9') ||
            (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

/**
 * Check and apply the remaining local enrollment deadline.
 * @return Status.
 */
static int budget(const redp2p_enrollment *peer,
    redp2p_index_target *target) {
    uint64_t now;
    int rc = clock_ms(&now);
    if (rc) return rc;
    if (now >= peer->expires_at) return KC_REDP2P_ETIMEOUT;
    uint64_t left = peer->expires_at - now;
    *target = peer->target;
    if (left < target->timeout) target->timeout = (unsigned)left;
    return KC_REDP2P_OK;
}

/**
 * Encode the signal kind and exact authorized publication and connection.
 * @return Header length.
 */
static size_t header(const redp2p_enrollment *peer, uint8_t kind,
    uint8_t *out) {
    size_t n = strlen(peer->publication);
    out[0] = kind;
    out[1] = (uint8_t)n;
    memcpy(out + 2, peer->publication, n);
    memcpy(out + 2 + n, peer->connection, 32);
    return 2 + n + 32;
}

/**
 * Encode the authenticated enrollment domain, direction and two UIDs.
 * @return Proof plaintext length.
 */
static size_t proof(const redp2p_enrollment *peer, uint8_t kind,
    const char *sender, const char *recipient, uint8_t *out) {
    size_t n = sizeof(PROOF_DOMAIN) - 1;
    memcpy(out, PROOF_DOMAIN, n);
    n += header(peer, kind, out + n);
    memcpy(out + n, peer->context, sizeof(peer->context));
    n += sizeof(peer->context);
    memcpy(out + n, sender, KC_PACT_UID_SIZE);
    memcpy(out + n + KC_PACT_UID_SIZE, recipient, KC_PACT_UID_SIZE);
    return n + 2 * KC_PACT_UID_SIZE;
}

/**
 * Append a bounded cryptographic proof for the selected remote UID.
 * @return Status.
 */
static int seal(redp2p_enrollment *peer, uint8_t kind, size_t pos) {
    uint8_t plain[sizeof(PROOF_DOMAIN) + HEAD_MAX + REDP2P_PEER_CONTEXT +
        2 * KC_PACT_UID_SIZE];
    size_t n = proof(peer, kind, peer->local, peer->remote, plain);
    void *sealed = NULL;
    size_t length = 0;
    int rc = kc_pact_seal(peer->trust, peer->remote, plain, n,
        &sealed, &length) ? KC_REDP2P_EAUTH : KC_REDP2P_OK;
    if (!rc && (!length || length > sizeof(peer->wire) - pos))
        rc = KC_REDP2P_ETOOBIG;
    if (!rc) {
        memcpy(peer->wire + pos, sealed, length);
        peer->size = pos + length;
    }
    kc_pact_free(sealed);
    return rc;
}

/**
 * Authenticate one exact proof before advancing the enrollment state.
 * @return Status.
 */
static int verify(redp2p_enrollment *peer, uint8_t kind,
    const uint8_t *wire, size_t size) {
    uint8_t expected[sizeof(PROOF_DOMAIN) + HEAD_MAX + REDP2P_PEER_CONTEXT +
        2 * KC_PACT_UID_SIZE];
    size_t n = proof(peer, kind, peer->remote, peer->local, expected);
    size_t length = 0;
    void *plain = NULL;
    int rc = KC_REDP2P_EAUTH;
    if (size && size <= REDP2P_SIGNAL_MAX &&
        !kc_pact_size(peer->trust, peer->local, wire, size, &length) &&
        length == size && !kc_pact_unseal(peer->trust, peer->local,
            wire, size, &plain, &length) && length == n &&
        !memcmp(plain, expected, n)) rc = KC_REDP2P_OK;
    kc_pact_free(plain);
    return rc;
}

/**
 * Map the signaling role to its persistent contract namespace.
 * @return Store role.
 */
static int store_role(const redp2p_enrollment *peer) {
    return peer->role == 1 ? REDP2P_STORE_PUBLISHER : REDP2P_STORE_CONSUMER;
}

/**
 * Bind a newly created Pact relationship to the canonical publication.
 * @return Public status.
 */
static int prepare(redp2p_enrollment *peer) {
    redp2p_contract contract = {0};
    contract.role = (uint8_t)store_role(peer);
    contract.kind = REDP2P_CONTRACT_PEER;
    contract.phase = REDP2P_CONTRACT_PREPARED;
    strcpy(contract.uid, peer->remote);
    strcpy(contract.id, peer->publication);
    strcpy(contract.authority, peer->authority);
    return redp2p_store_prepare(peer->trust, &contract);
}

/**
 * Commit a confirmed peer only after the channel-bound proof succeeds.
 * @return Public status.
 */
static int commit(redp2p_enrollment *peer) {
    int rc = redp2p_store_commit(peer->trust, store_role(peer), peer->remote);
    if (!rc) peer->persistent = 1;
    return rc;
}

/**
 * Check the exact contract scope and usable Pact state.
 * @return Nonzero for an authenticated-resume candidate.
 */
static int matches_contract(const redp2p_enrollment *peer,
    const redp2p_contract *contract) {
    return contract->kind == REDP2P_CONTRACT_PEER &&
        !strcmp(contract->id, peer->publication) &&
        !strcmp(contract->authority, peer->authority) &&
        (contract->phase == REDP2P_CONTRACT_READY ||
            contract->phase == REDP2P_CONTRACT_PREPARED) &&
        contract->pact_state == KC_PACT_CONFIRMED;
}

/**
 * Restore identifiers without copying or recreating Pact keys.
 * @return Public status.
 */
static int restore(redp2p_enrollment *peer, const redp2p_contract *contract) {
    if (!matches_contract(peer, contract)) return KC_REDP2P_EAUTH;
    peer->remote = malloc(KC_PACT_UID_SIZE + 1);
    if (!peer->remote) return KC_REDP2P_ENOMEM;
    strcpy(peer->remote, contract->uid);
    strcpy(peer->local, contract->local);
    peer->resumed = peer->persistent = 1;
    return KC_REDP2P_OK;
}

/**
 * Select the unique consumer relationship, rejecting conflicting records.
 * @return Public status.
 */
static int consumer_contract(redp2p_enrollment *peer) {
    redp2p_contract *items = NULL;
    size_t count = 0;
    int rc = redp2p_store_list(peer->trust, REDP2P_STORE_CONSUMER,
        &items, &count);
    if (rc) return rc;
    rc = KC_REDP2P_NOT_FOUND;
    for (size_t i = 0; i < count; ++i) {
        const redp2p_contract *item = &items[i];
        if (item->kind != REDP2P_CONTRACT_PEER ||
            strcmp(item->id, peer->publication) ||
            strcmp(item->authority, peer->authority)) continue;
        if (rc != KC_REDP2P_NOT_FOUND) {
            rc = KC_REDP2P_ESTORE;
            break;
        }
        rc = restore(peer, item);
        if (rc) break;
    }
    free(items);
    return rc;
}

/**
 * Buffer first-use intent or proof of the previously saved relationship.
 * @return Public status.
 */
static int request_peer(redp2p_enrollment *peer) {
    int rc = consumer_contract(peer);
    if (rc == KC_REDP2P_NOT_FOUND) {
        peer->size = header(peer, FIRST_SIGNAL, peer->wire);
        peer->wire[peer->size++] = 0;
        peer->phase = SEND_FIRST;
        return KC_REDP2P_OK;
    }
    if (rc) return rc;
    size_t pos = header(peer, RESUME_SIGNAL, peer->wire);
    memcpy(peer->wire + pos, peer->local, KC_PACT_UID_SIZE);
    memcpy(peer->wire + pos + KC_PACT_UID_SIZE, peer->remote,
        KC_PACT_UID_SIZE);
    rc = seal(peer, RESUME_SIGNAL, pos + 2 * KC_PACT_UID_SIZE);
    if (!rc) peer->phase = SEND_RESUME;
    return rc;
}

/**
 * Authenticate the saved peer against the fresh publisher challenge.
 * @return Public status.
 */
static int resume_peer(redp2p_enrollment *peer, const uint8_t *wire,
    size_t size) {
    if (size <= 2 * KC_PACT_UID_SIZE) return KC_REDP2P_EPROTO;
    char uid[KC_PACT_UID_SIZE + 1] = {0};
    memcpy(uid, wire, KC_PACT_UID_SIZE);
    if (!uid_valid(uid)) return KC_REDP2P_EPROTO;
    redp2p_contract contract;
    int rc = redp2p_store_get(peer->trust, REDP2P_STORE_PUBLISHER, uid,
        &contract);
    if (rc == KC_REDP2P_NOT_FOUND) return KC_REDP2P_EAUTH;
    if (rc) return rc;
    if (memcmp(contract.local, wire + KC_PACT_UID_SIZE, KC_PACT_UID_SIZE))
        return KC_REDP2P_EAUTH;
    rc = restore(peer, &contract);
    if (!rc) rc = verify(peer, RESUME_SIGNAL, wire + 2 * KC_PACT_UID_SIZE,
        size - 2 * KC_PACT_UID_SIZE);
    if (!rc) rc = commit(peer);
    if (!rc) rc = seal(peer, ACK_SIGNAL,
        header(peer, ACK_SIGNAL, peer->wire));
    return rc;
}

/**
 * Buffer an opaque invitation once, retaining ownership of its remote UID.
 * @return Status.
 */
static int invite(redp2p_enrollment *peer) {
    char *code = NULL;
    int rc = KC_REDP2P_EAUTH;
    if (!kc_pact_invite(peer->trust, &peer->remote, &code) &&
        uid_valid(peer->remote) && code) {
        size_t n = strlen(code);
        size_t pos = header(peer, INVITE_SIGNAL, peer->wire);
        if (n && n <= CODE_MAX &&
            n <= sizeof(peer->wire) - pos - KC_PACT_UID_SIZE) {
            memcpy(peer->wire + pos, peer->remote, KC_PACT_UID_SIZE);
            pos += KC_PACT_UID_SIZE;
            memcpy(peer->wire + pos, code, n);
            peer->size = pos + n;
            rc = KC_REDP2P_OK;
        }
    }
    kc_pact_free(code);
    if (!rc) rc = prepare(peer);
    return rc;
}

/**
 * Join the selected invitation and buffer its unique confirmation proof.
 * @return Status.
 */
static int join(redp2p_enrollment *peer, const uint8_t *wire, size_t size) {
    char code[CODE_MAX + 1] = {0};
    char *confirmation = NULL;
    if (size <= KC_PACT_UID_SIZE ||
        size - KC_PACT_UID_SIZE > CODE_MAX ||
        memchr(wire, 0, size)) return KC_REDP2P_EPROTO;
    memcpy(peer->local, wire, KC_PACT_UID_SIZE);
    if (!uid_valid(peer->local)) return KC_REDP2P_EPROTO;
    memcpy(code, wire + KC_PACT_UID_SIZE, size - KC_PACT_UID_SIZE);
    int rc = kc_pact_join(peer->trust, code, &peer->remote,
        &confirmation) ? KC_REDP2P_EAUTH : KC_REDP2P_OK;
    erase(code, sizeof(code));
    if (!rc && (!uid_valid(peer->remote) || !confirmation))
        rc = KC_REDP2P_EAUTH;
    if (!rc) rc = prepare(peer);
    if (!rc) {
        size_t n = strlen(confirmation);
        size_t pos = header(peer, CONFIRM_SIGNAL, peer->wire);
        if (!n || n > CODE_MAX ||
            n > sizeof(peer->wire) - pos - KC_PACT_UID_SIZE - 2)
            rc = KC_REDP2P_ETOOBIG;
        else {
            memcpy(peer->wire + pos, peer->remote, KC_PACT_UID_SIZE);
            pos += KC_PACT_UID_SIZE;
            peer->wire[pos++] = (uint8_t)(n >> 8);
            peer->wire[pos++] = (uint8_t)n;
            memcpy(peer->wire + pos, confirmation, n);
            rc = seal(peer, CONFIRM_SIGNAL, pos + n);
        }
    }
    kc_pact_free(confirmation);
    return rc;
}

/**
 * Confirm only the owned invitation, verify binding and buffer its ack.
 * @return Status.
 */
static int confirm(redp2p_enrollment *peer, const uint8_t *wire,
    size_t size) {
    char code[CODE_MAX + 1] = {0};
    if (size <= KC_PACT_UID_SIZE + 2) return KC_REDP2P_EPROTO;
    memcpy(peer->local, wire, KC_PACT_UID_SIZE);
    if (!uid_valid(peer->local)) return KC_REDP2P_EPROTO;
    wire += KC_PACT_UID_SIZE;
    size -= KC_PACT_UID_SIZE;
    size_t n = ((size_t)wire[0] << 8) | wire[1];
    wire += 2;
    size -= 2;
    if (!n || n > CODE_MAX || n >= size || memchr(wire, 0, n))
        return KC_REDP2P_EPROTO;
    memcpy(code, wire, n);
    int rc = kc_pact_confirm(peer->trust, peer->remote, code) ?
        KC_REDP2P_EAUTH : KC_REDP2P_OK;
    erase(code, sizeof(code));
    if (!rc) rc = verify(peer, CONFIRM_SIGNAL, wire + n, size - n);
    if (!rc) rc = commit(peer);
    if (!rc) rc = seal(peer, ACK_SIGNAL,
        header(peer, ACK_SIGNAL, peer->wire));
    return rc;
}

/**
 * Reject an unexpected signal before using any of its opaque contents.
 * @return Status.
 */
static int receive(redp2p_enrollment *peer, const void *data, size_t size) {
    uint8_t expected[HEAD_MAX];
    if (!data || !size || size > REDP2P_SIGNAL_MAX)
        return KC_REDP2P_EPROTO;
    uint8_t kind = ((const uint8_t *)data)[0];
    if ((peer->phase == WAIT_CHALLENGE && kind != CHALLENGE_SIGNAL) ||
        (peer->phase == WAIT_REQUEST && kind != FIRST_SIGNAL &&
            kind != RESUME_SIGNAL) ||
        (peer->phase == WAIT_INVITE && kind != INVITE_SIGNAL) ||
        (peer->phase == WAIT_CONFIRM && kind != CONFIRM_SIGNAL) ||
        (peer->phase == WAIT_ACK && kind != ACK_SIGNAL))
        return KC_REDP2P_EPROTO;
    size_t pos = header(peer, kind, expected);
    if (size <= pos || memcmp(data, expected, pos)) return KC_REDP2P_EPROTO;
    const uint8_t *wire = (const uint8_t *)data + pos;
    size -= pos;
    int rc;
    if (kind == CHALLENGE_SIGNAL) {
        if (size != sizeof(peer->context)) return KC_REDP2P_EPROTO;
        memcpy(peer->context, wire, size);
        rc = request_peer(peer);
    } else if (kind == FIRST_SIGNAL) {
        if (size != 1 || wire[0]) return KC_REDP2P_EPROTO;
        rc = invite(peer);
        if (!rc) peer->phase = SEND_INVITE;
    } else if (kind == RESUME_SIGNAL) {
        rc = resume_peer(peer, wire, size);
        if (!rc) peer->phase = SEND_ACK;
    } else if (kind == INVITE_SIGNAL) {
        rc = join(peer, wire, size);
        if (!rc) peer->phase = SEND_CONFIRM;
    } else if (kind == CONFIRM_SIGNAL) {
        rc = confirm(peer, wire, size);
        if (!rc) peer->phase = SEND_ACK;
    } else {
        rc = verify(peer, ACK_SIGNAL, wire, size);
        if (!rc) rc = commit(peer);
        if (!rc) peer->phase = READY;
    }
    return rc;
}

/**
 * Release channel identifiers and revoke only unconfirmed new trust.
 * @return Status; preserve ownership if revocation fails.
 */
static int revoke(redp2p_enrollment *peer) {
    erase(peer->wire, sizeof(peer->wire));
    peer->size = 0;
    if (peer->remote && !peer->persistent) {
        int rc = kc_pact_revoke(peer->trust, peer->remote);
        if (rc != KC_PACT_OK && rc != KC_PACT_NOT_FOUND)
            return KC_REDP2P_ESTORE;
    }
    if (peer->resumed) free(peer->remote);
    else kc_pact_free(peer->remote);
    peer->remote = NULL;
    redp2p_owner_unlock(peer->guard);
    peer->guard = NULL;
    erase(peer->local, sizeof(peer->local));
    erase(peer->context, sizeof(peer->context));
    return KC_REDP2P_OK;
}

/**
 * Retire a terminal attempt without reusing another relationship.
 * @return Failure status, or local cleanup failure.
 */
static int fail(redp2p_enrollment *peer, int status) {
    peer->phase = FAILED;
    peer->grant = NULL;
    peer->failure = status;
    int rc = revoke(peer);
    return rc ? rc : status;
}

/**
 * Start a single enrollment within the existing rendezvous deadline.
 * @return Status.
 */
int redp2p_enrollment_open(redp2p_enrollment *peer,
    const redp2p_index_target *target, redp2p_index_grant *grant,
    const char *connection, uint64_t deadline, const char *directory) {
    if (!peer || peer->phase || peer->remote || !target ||
        !target->timeout || !grant || !grant->trust || !grant->remote ||
        !grant->publication[0] ||
        !memchr(grant->publication, 0, sizeof(grant->publication)) ||
        !connection_valid(connection) ||
        (grant->connection[0] && (!directory || !*directory ||
            strcmp(grant->connection, connection))))
        return KC_REDP2P_EINVAL;
    uint64_t now;
    int rc = clock_ms(&now);
    if (rc) return rc;
    if (deadline <= now) return KC_REDP2P_ETIMEOUT;
    peer->target = *target;
    peer->grant = grant;
    peer->trust = grant->trust;
    strcpy(peer->publication, grant->publication);
    peer->role = grant->connection[0] ? 2u : 1u;
    memcpy(peer->connection, connection, 33);
    peer->expires_at = deadline - now > REDP2P_PENDING_MS ?
        now + REDP2P_PENDING_MS : deadline;
    peer->directory = directory;
    peer->phase = grant->connection[0] ? WAIT_CHALLENGE : SEND_CHALLENGE;
    rc = redp2p_store_authority(target->authority, peer->authority);
    if (rc) return fail(peer, rc);
    if (peer->phase == SEND_CHALLENGE) {
        rc = redp2p_stun_random(peer->context, sizeof(peer->context));
        if (rc) return fail(peer, rc);
        size_t pos = header(peer, CHALLENGE_SIGNAL, peer->wire);
        memcpy(peer->wire + pos, peer->context, sizeof(peer->context));
        peer->size = pos + sizeof(peer->context);
    }
    redp2p_index_target bounded;
    rc = budget(peer, &bounded);
    return rc ? fail(peer, rc) : KC_REDP2P_OK;
}

/**
 * Advance a scoped exchange without recreating an invitation or join.
 * @return Status.
 */
int redp2p_enrollment_service(redp2p_enrollment *peer) {
    if (!peer || !peer->phase) return KC_REDP2P_ECLOSED;
    if (peer->phase == READY) return KC_REDP2P_OK;
    if (peer->phase == FAILED) return peer->failure;
    redp2p_index_target target;
    int rc = budget(peer, &target);
    if (rc) return fail(peer, rc);
    if (peer->phase == WAIT_CHALLENGE && !peer->guard) {
        rc = redp2p_peer_lock(peer->directory, &peer->guard);
        if (rc == KC_REDP2P_EBUSY) return KC_REDP2P_NOT_FOUND;
        if (rc) return fail(peer, rc);
    }
    if (peer->phase == SEND_CHALLENGE || peer->phase == SEND_FIRST ||
        peer->phase == SEND_RESUME || peer->phase == SEND_INVITE ||
        peer->phase == SEND_CONFIRM || peer->phase == SEND_ACK) {
        rc = redp2p_signal_post(&target, peer->grant, peer->connection,
            peer->wire, peer->size);
        if (peer->phase == SEND_CONFIRM && rc != KC_REDP2P_EBUSY)
            peer->persistent = 1;
        if (!rc) {
            erase(peer->wire, sizeof(peer->wire));
            peer->size = 0;
            switch (peer->phase) {
            case SEND_CHALLENGE: peer->phase = WAIT_REQUEST; break;
            case SEND_FIRST: peer->phase = WAIT_INVITE; break;
            case SEND_INVITE: peer->phase = WAIT_CONFIRM; break;
            case SEND_RESUME:
            case SEND_CONFIRM: peer->phase = WAIT_ACK; break;
            default: peer->phase = READY; break;
            }
        } else if (rc != KC_REDP2P_EBUSY) return fail(peer, rc);
    } else {
        void *body = NULL;
        size_t size = 0;
        rc = redp2p_signal_take(&target, peer->grant, peer->connection,
            &body, &size);
        if (!rc) {
            rc = budget(peer, &target);
            if (!rc) rc = receive(peer, body, size);
        }
        kc_pact_free(body);
        if (rc && rc != KC_REDP2P_NOT_FOUND) return fail(peer, rc);
    }
    rc = budget(peer, &target);
    if (rc) return fail(peer, rc);
    if (peer->phase == READY) {
        peer->grant = NULL;
        redp2p_owner_unlock(peer->guard);
        peer->guard = NULL;
        return KC_REDP2P_OK;
    }
    return KC_REDP2P_NOT_FOUND;
}

/**
 * Determine whether a peer credential is ready for record protection.
 * @return Nonzero when ready.
 */
int redp2p_enrollment_ready(const redp2p_enrollment *peer) {
    return peer && peer->phase == READY && peer->trust && peer->remote;
}

/**
 * Release enrollment state and reset the private channel handle.
 * @return Status.
 */
int redp2p_enrollment_close(redp2p_enrollment *peer) {
    if (!peer) return KC_REDP2P_EINVAL;
    int rc = revoke(peer);
    if (!rc) memset(peer, 0, sizeof(*peer));
    return rc;
}
