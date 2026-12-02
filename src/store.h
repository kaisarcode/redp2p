/**
 * store.h - Role-scoped metadata transactions.
 * Summary: Own bounded snapshots and serialize durable mutations.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_STORE_H
#define REDP2P_STORE_H

#include "libredp2p.h"

#define REDP2P_STORE_INDEX 1
#define REDP2P_STORE_PUBLISHER 2
#define REDP2P_STORE_CONSUMER 3
#define REDP2P_STORE_KEYS 65536u
#define REDP2P_STORE_KEY_MAX 512u
#define REDP2P_STORE_VALUE_MAX 1024u
#define REDP2P_STORE_BYTES (16u * 1024u * 1024u)

typedef struct redp2p_store redp2p_store;

/**
 * Open and lock a role transaction; restore its durable snapshot.
 * @return Public status; EBUSY for a conflicting transaction.
 */
int redp2p_store_open(redp2p_store **out, int role);

/**
 * Retrieve a value borrowed until mutation or close.
 * @return Public status.
 */
int redp2p_store_get(const redp2p_store *store, const char *key,
    const void **value, size_t *size);

/**
 * Read the current number of metadata entries.
 * @return Entry count or zero for an invalid transaction.
 */
size_t redp2p_store_count(const redp2p_store *store);

/**
 * Read a sorted entry borrowed until mutation or close.
 * @return Public status.
 */
int redp2p_store_at(const redp2p_store *store, size_t index,
    const char **key, const void **value, size_t *size);

/**
 * Stage one bounded metadata insertion or replacement.
 * @return Public status. Changes remain local until commit.
 */
int redp2p_store_set(redp2p_store *store, const char *key,
    const void *value, size_t size);

/**
 * Stage deletion of one metadata entry.
 * @return Public status.
 */
int redp2p_store_delete(redp2p_store *store, const char *key);

/**
 * Durably replace the snapshot while retaining exclusive ownership.
 * After a storage failure close and reopen the transaction.
 * @return Public status.
 */
int redp2p_store_commit(redp2p_store *store);

/**
 * Release the transaction and discard uncommitted changes.
 * @return void.
 */
void redp2p_store_close(redp2p_store *store);

#endif
