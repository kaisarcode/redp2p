/**
 * wake.c - Coalesced runtime owner notification.
 * Summary: Use a native event or a bounded readable pipe.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "wake.h"
#include <limits.h>
#include <stdlib.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#endif

struct redp2p_wake {
#ifdef _WIN32
    HANDLE event;
#else
    pthread_mutex_t mutex;
    int pipefd[2];
    int pending;
#endif
};

/**
 * Read the same monotonic clock used for runtime deadlines.
 * @return Milliseconds.
 */
uint64_t redp2p_wake_now(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
}

/**
 * Initialize the event before any callback can publish work.
 * @return Status.
 */
int redp2p_wake_open(redp2p_wake **out) {
    if (!out) return KC_REDP2P_EINVAL;
    *out = NULL;
    redp2p_wake *wake = calloc(1, sizeof(*wake));
    if (!wake) return KC_REDP2P_ENOMEM;
#ifdef _WIN32
    wake->event = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (!wake->event) {
        free(wake);
        return KC_REDP2P_ENET;
    }
#else
    if (pthread_mutex_init(&wake->mutex, NULL)) {
        free(wake);
        return KC_REDP2P_ENET;
    }
    if (pipe(wake->pipefd)) {
        pthread_mutex_destroy(&wake->mutex);
        free(wake);
        return KC_REDP2P_ENET;
    }
    for (unsigned i = 0; i < 2; ++i) {
        if (fcntl(wake->pipefd[i], F_SETFL, O_NONBLOCK) < 0 ||
            fcntl(wake->pipefd[i], F_SETFD, FD_CLOEXEC) < 0) {
            redp2p_wake_close(wake);
            return KC_REDP2P_ENET;
        }
    }
#endif
    *out = wake;
    return KC_REDP2P_OK;
}

/**
 * Retain at most one unread notification across a producer burst.
 * @return void.
 */
void redp2p_wake_notify(redp2p_wake *wake) {
    if (!wake) return;
#ifdef _WIN32
    SetEvent(wake->event);
#else
    pthread_mutex_lock(&wake->mutex);
    if (!wake->pending) {
        const unsigned char token = 1;
        ssize_t n;
        do {
            n = write(wake->pipefd[1], &token, 1);
        } while (n < 0 && errno == EINTR);
        if (n == 1) wake->pending = 1;
    }
    pthread_mutex_unlock(&wake->mutex);
#endif
}

/**
 * Consume an event without resetting a concurrently published notification.
 * Recompute relative waits from the absolute deadline after interruption.
 * @return Status.
 */
int redp2p_wake_wait(redp2p_wake *wake, uint64_t deadline) {
    if (!wake) return KC_REDP2P_EINVAL;
    for (;;) {
        uint64_t now = redp2p_wake_now();
        uint64_t left = deadline > now ? deadline - now : 0;
        int timeout = left > INT_MAX ? INT_MAX : (int)left;
#ifdef _WIN32
        DWORD rc = WaitForSingleObject(wake->event, (DWORD)timeout);
        if (rc == WAIT_OBJECT_0) return KC_REDP2P_OK;
        if (rc != WAIT_TIMEOUT) return KC_REDP2P_ENET;
#else
        struct pollfd fd = {wake->pipefd[0], POLLIN, 0};
        int rc = poll(&fd, 1, timeout);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) return KC_REDP2P_ENET;
        if (rc) {
            if (!(fd.revents & POLLIN)) return KC_REDP2P_ENET;
            pthread_mutex_lock(&wake->mutex);
            unsigned char token;
            ssize_t n;
            do {
                n = read(wake->pipefd[0], &token, 1);
            } while (n < 0 && errno == EINTR);
            if (n == 1) wake->pending = 0;
            pthread_mutex_unlock(&wake->mutex);
            return n == 1 ? KC_REDP2P_OK : KC_REDP2P_ENET;
        }
#endif
        if (redp2p_wake_now() >= deadline) return KC_REDP2P_NOT_FOUND;
    }
}

/**
 * Release the event after all borrowed references have retired.
 * @return void.
 */
void redp2p_wake_close(redp2p_wake *wake) {
    if (!wake) return;
#ifdef _WIN32
    CloseHandle(wake->event);
#else
    close(wake->pipefd[0]);
    close(wake->pipefd[1]);
    pthread_mutex_destroy(&wake->mutex);
#endif
    free(wake);
}
