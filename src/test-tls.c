/**
 * test-tls.c - Test-only native TLS trust adaptation.
 * Summary: Supply fixture trust without altering production verification.
 *
 * Author: KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#include "test-tls.h"
#include "libtls.h"
#include <stdatomic.h>
#include <string.h>

static atomic_int fixture_trust = 1;

extern int __real_kc_tls_open(kc_tls_t **out,
    const kc_tls_options_t *options, kc_tls_plaintext_fn plaintext,
    kc_tls_ciphertext_fn ciphertext, void *userdata);

/**
 * Select fixture or unmodified system trust for the next handshake.
 * @return void.
 */
void redp2p_test_trust(int enabled) {
    atomic_store(&fixture_trust, enabled);
}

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
