/**
 * identity.h - Rendezvous identities.
 * Summary: Canonical UIDs and their peer-channel rendezvous keys.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef KC_REDP2P_IDENTITY_H
#define KC_REDP2P_IDENTITY_H

#include "libredp2p.h"

int kc_redp2p_uid_generate(char *out, size_t out_size);
int kc_redp2p_uid_key(const char *uid, unsigned char *out, size_t out_size);

#endif
