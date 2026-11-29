/**
 * threads.h - Portable synchronization and worker threads.
 * Summary: Mutexes, worker threads and their lifecycle helpers.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_THREADS_H
#define KC_REDP2P_THREADS_H

#include "libredp2p.h"

#if defined(_WIN32)
#include <windows.h>
typedef CRITICAL_SECTION kc_redp2p_mutex_t;
typedef HANDLE kc_redp2p_thread_t;
typedef DWORD (WINAPI *kc_redp2p_thread_fn)(void *);
#else
#include <pthread.h>
typedef pthread_mutex_t kc_redp2p_mutex_t;
typedef pthread_t kc_redp2p_thread_t;
typedef void *(*kc_redp2p_thread_fn)(void *);
#endif

int kc_redp2p_mutex_init(kc_redp2p_mutex_t *mutex);
void kc_redp2p_mutex_destroy(kc_redp2p_mutex_t *mutex);
void kc_redp2p_mutex_lock(kc_redp2p_mutex_t *mutex);
void kc_redp2p_mutex_unlock(kc_redp2p_mutex_t *mutex);
int kc_redp2p_thread_start(kc_redp2p_thread_t *thread,
    kc_redp2p_thread_fn fn, void *userdata);
void kc_redp2p_thread_join(kc_redp2p_thread_t thread);

#endif
