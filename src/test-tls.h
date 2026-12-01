/**
 * test-tls.h - Isolated TLS fixture trust.
 * Summary: Test-only certificate authority and trust control.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#ifndef REDP2P_TEST_TLS_H
#define REDP2P_TEST_TLS_H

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

/**
 * Enable or disable the test fixture root for new client sessions.
 * @return void.
 */
void redp2p_test_trust(int enabled);

#endif
