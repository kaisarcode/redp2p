/**
 * watch-client.h - Private publisher notification connection.
 * Summary: Keep one verified WebSocket per active publisher.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_WATCH_CLIENT_H
#define REDP2P_WATCH_CLIENT_H

#include "index-client.h"

typedef struct redp2p_watch redp2p_watch;

int redp2p_watch_open(redp2p_watch **out, const redp2p_index_target *target,
    const char *ticket, void (*wake)(void *), void *context);
int redp2p_watch_ping(redp2p_watch *watch);
int redp2p_watch_status(redp2p_watch *watch);
int redp2p_watch_pending(redp2p_watch *watch);
int redp2p_watch_take(redp2p_watch *watch);
void redp2p_watch_close(redp2p_watch *watch);

#endif
