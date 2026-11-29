/**
 * test.c - Public contract tests for redp2p.
 * Summary: Version, proofs, HTTPS index, UID rendezvous and Pact enrollment.
 *
 * Author:  KaisarCode
 * Website: https://kaisarcode.com
 * License: https://www.gnu.org/licenses/lgpl-3.0.html
 */

#define _POSIX_C_SOURCE 200112L

#include "enrollment.h"
#include "clock.h"
#include "identity.h"
#include "index-identity.h"
#include "pow.h"

#include <libpact.h>

#if defined(_WIN32)
#include <windows.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define RP_TEST_TOTAL 6

static int test_case_current = 0;

typedef int (*case_fn)(void);

/**
 * Sets the process-level Pact state directory.
 * @param path Absolute directory path.
 * @return None.
 */
static void set_pact_dir(const char *path)
{
#if defined(_WIN32)
    _putenv_s("KC_PACT_DIR", path);
#else
    setenv("KC_PACT_DIR", path, 1);
#endif
}

/**
 * Checks one condition inside the current test case.
 * @param condition Condition to test.
 * @return No return value.
 */
#define CHECK(condition) do { \
    if (!(condition)) { \
        fflush(stdout); \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
            #condition); \
        rc++; \
    } \
} while (0)

/**
 * Prints one canonical contract-test result line.
 * @param fail Failure count for the case.
 * @param name Case name.
 * @param description Behavior covered by the case.
 * @return No return value.
 */
static void case_result(int fail, const char *name, const char *description)
{
    printf("[%d/%d] [%s] %s: %s\n", test_case_current, RP_TEST_TOTAL,
        fail ? "FAIL" : "PASS", name, description);
}

/**
 * Runs one grouped contract test case.
 * @param rc Result accumulator.
 * @param fn Case function.
 * @param name Case name.
 * @param description Behavior covered by the case.
 * @return No return value.
 */
static void run_case(int *rc, case_fn fn, const char *name,
    const char *description)
{
    int fail;

    test_case_current++;
    fail = fn();
    case_result(fail, name, description);
    *rc += fail;
}

typedef struct {
    unsigned char seen[16][KC_REDP2P_POW_CHALLENGE_SIZE];
    size_t count;
} claim_state_t;

typedef struct {
    char uid[KC_REDP2P_UID_SIZE + 1U];
    char inner_uid[KC_REDP2P_UID_SIZE + 1U];
    char *confirmation;
} confirmation_state_t;

/**
 * Claims one proof challenge only once.
 * @param challenge Challenge bytes.
 * @param size Challenge byte count.
 * @param userdata Replay state.
 * @return Zero when new, or -1 when replayed or invalid.
 */
static int claim_once(const unsigned char *challenge, size_t size,
    void *userdata)
{
    claim_state_t *state = userdata;
    size_t index;

    if (!state || size != KC_REDP2P_POW_CHALLENGE_SIZE) return -1;
    for (index = 0U; index < state->count; index++) {
        if (memcmp(state->seen[index], challenge, size) == 0) return -1;
    }
    if (state->count == sizeof(state->seen) /
        sizeof(state->seen[0])) return -1;
    memcpy(state->seen[state->count], challenge, size);
    state->count++;
    return 0;
}

/**
 * Tests version and status descriptions.
 * @return None.
 */
static int test_version(void)
{
    int rc = 0;

    CHECK(strcmp(kc_redp2p_version(), "0.1.0") == 0);
    CHECK(strcmp(kc_redp2p_strerror(KC_REDP2P_OK), "ok") == 0);
    CHECK(strcmp(kc_redp2p_strerror(KC_REDP2P_EAUTH),
        "proof of work rejected") == 0);
    return rc;
}

/**
 * Tests UID generation and rendezvous key derivation.
 * @return None.
 */
static int test_uid(void)
{
    int rc = 0;
    char first[KC_REDP2P_UID_SIZE + 1U];
    char second[KC_REDP2P_UID_SIZE + 1U];
    unsigned char key[KC_REDP2P_RELATION_SIZE];

    CHECK(kc_redp2p_uid_generate(first, sizeof(first)) == KC_REDP2P_OK);
    CHECK(strlen(first) == KC_REDP2P_UID_SIZE);
    CHECK(first[8U] == '-' && first[13U] == '-' &&
        first[18U] == '-' && first[23U] == '-');
    CHECK(kc_redp2p_uid_key(first, key, sizeof(key)) == KC_REDP2P_OK);
    CHECK(kc_redp2p_uid_generate(second, sizeof(second)) == KC_REDP2P_OK);
    CHECK(strcmp(first, second) != 0);
    return rc;
}

/**
 * Tests proof issue, verification, replay and domain separation.
 * @return None.
 */
static int test_pow_replay(void)
{
    int rc = 0;
    kc_redp2p_pow_ticket_t ticket;
    claim_state_t state;
    const char payload[] = "publish\nid";
    uint64_t now = 0U;

    memset(&state, 0, sizeof(state));
    now = (uint64_t)time(NULL);
    CHECK(kc_redp2p_pow_issue("test", "publish", payload,
        sizeof(payload) - 1U, now, 2U, &ticket) == KC_REDP2P_POW_OK);
    CHECK(kc_redp2p_pow_verify("test", "publish", payload,
        sizeof(payload) - 1U, now, 2U, &ticket,
        claim_once, &state) == KC_REDP2P_POW_OK);
    CHECK(kc_redp2p_pow_verify("test", "publish", payload,
        sizeof(payload) - 1U, now, 2U, &ticket,
        claim_once, &state) == KC_REDP2P_POW_ERROR);
    CHECK(kc_redp2p_pow_verify("other", "publish", payload,
        sizeof(payload) - 1U, now, 2U, &ticket,
        claim_once, &state) == KC_REDP2P_POW_ERROR);
    return rc;
}

/**
 * Tests HTTPS publish, lookup, seats and mailbox signaling.
 * @return None.
 */
static int test_index(void)
{
    int rc = 0;
    kc_redp2p_index_options_t index_options;
    kc_redp2p_client_options_t client_options;
    kc_redp2p_index_t *index = NULL;
    kc_redp2p_client_t *client = NULL;
    const kc_redp2p_endpoint_t *endpoint;
    char uid[KC_REDP2P_UID_SIZE + 1U];
    char other[KC_REDP2P_UID_SIZE + 1U];
    char value[KC_REDP2P_ENDPOINT_SIZE];

    memset(&index_options, 0, sizeof(index_options));
    index_options.host = "127.0.0.1";
    index_options.port = 19876U;
    index_options.ttl_ms = 5000U;
    index_options.certificate = kc_redp2p_index_certificate;
    index_options.certificate_size = strlen(kc_redp2p_index_certificate);
    index_options.private_key = kc_redp2p_index_private_key;
    index_options.private_key_size = strlen(kc_redp2p_index_private_key);
    index_options.authority = "test-index";
    index_options.seats = 1U;
    index_options.pow = 2U;
    CHECK(kc_redp2p_index_open(&index, &index_options) == KC_REDP2P_OK);
    if (!index) return rc;
    endpoint = kc_redp2p_index_endpoint(index);
    CHECK(endpoint && endpoint->port == 19876U);

    memset(&client_options, 0, sizeof(client_options));
    client_options.host = "127.0.0.1";
    client_options.port = 19876U;
    client_options.ca = kc_redp2p_index_certificate;
    client_options.ca_size = strlen(kc_redp2p_index_certificate);
    client_options.authority = "test-index";
    client_options.pow = 2U;
    client_options.timeout_ms = 5000U;
    CHECK(kc_redp2p_client_open(&client, &client_options) == KC_REDP2P_OK);
    if (!client) {
        kc_redp2p_index_close(index);
        return rc;
    }
    CHECK(kc_redp2p_client_publish(client, "127.0.0.1:9000",
        uid, sizeof(uid)) == KC_REDP2P_OK);
    CHECK(strlen(uid) == KC_REDP2P_UID_SIZE);
    CHECK(kc_redp2p_client_lookup(client, uid, value,
        sizeof(value)) == KC_REDP2P_OK);
    CHECK(strcmp(value, "127.0.0.1:9000") == 0);
    CHECK(kc_redp2p_client_publish(client, "127.0.0.1:9001",
        other, sizeof(other)) == KC_REDP2P_EFULL);
    CHECK(kc_redp2p_client_signal(client, uid, "hello", 5U) ==
        KC_REDP2P_OK);

    kc_redp2p_client_close(client);
    kc_redp2p_index_close(index);
    return rc;
}

/**
 * Copies one opaque mailbox blob into a text buffer.
 * @param data Blob bytes.
 * @param size Blob byte count.
 * @param userdata Destination text buffer.
 * @return KC_REDP2P_OK or KC_REDP2P_EFORMAT.
 */
static int collect(const void *data, size_t size, void *userdata)
{
    char *out = userdata;

    if (size >= 256U) return KC_REDP2P_EFORMAT;
    memcpy(out, data, size);
    out[size] = '\0';
    return KC_REDP2P_OK;
}

/**
 * Decodes one nested confirmation record from a mailbox.
 * @param data Blob bytes.
 * @param size Blob byte count.
 * @param userdata Confirmation state.
 * @return KC_REDP2P_OK.
 */
static int collect_confirmation(const void *data, size_t size,
    void *userdata)
{
    confirmation_state_t *state = userdata;
    char *inner = NULL;

    if (!state || state->confirmation || !data || !size) return KC_REDP2P_OK;
    if (kc_redp2p_enrollment_decode(data, size, state->uid,
        sizeof(state->uid), &inner) != KC_REDP2P_OK) return KC_REDP2P_OK;
    if (kc_redp2p_enrollment_decode(inner, strlen(inner), state->inner_uid,
        sizeof(state->inner_uid), &state->confirmation) != KC_REDP2P_OK) {
        kc_redp2p_enrollment_free(inner);
        return KC_REDP2P_OK;
    }
    kc_redp2p_enrollment_free(inner);
    return KC_REDP2P_OK;
}

/**
 * Tests opaque mailbox delivery.
 * @return None.
 */
static int test_signal(void)
{
    int rc = 0;
    kc_redp2p_index_options_t index_options;
    kc_redp2p_client_options_t client_options;
    kc_redp2p_index_t *index = NULL;
    kc_redp2p_client_t *client = NULL;
    char uid[KC_REDP2P_UID_SIZE + 1U];
    char value[128];

    memset(&index_options, 0, sizeof(index_options));
    index_options.host = "127.0.0.1";
    index_options.port = 19877U;
    index_options.ttl_ms = 5000U;
    index_options.certificate = kc_redp2p_index_certificate;
    index_options.certificate_size = strlen(kc_redp2p_index_certificate);
    index_options.private_key = kc_redp2p_index_private_key;
    index_options.private_key_size = strlen(kc_redp2p_index_private_key);
    index_options.authority = "test-index";
    index_options.seats = 4U;
    index_options.pow = 2U;
    CHECK(kc_redp2p_index_open(&index, &index_options) == KC_REDP2P_OK);
    memset(&client_options, 0, sizeof(client_options));
    client_options.host = "127.0.0.1";
    client_options.port = 19877U;
    client_options.ca = kc_redp2p_index_certificate;
    client_options.ca_size = strlen(kc_redp2p_index_certificate);
    client_options.authority = "test-index";
    client_options.pow = 2U;
    CHECK(kc_redp2p_client_open(&client, &client_options) == KC_REDP2P_OK);
    if (!index || !client) goto done;
    CHECK(kc_redp2p_client_publish(client, "127.0.0.1:9002",
        uid, sizeof(uid)) == KC_REDP2P_OK);
    CHECK(kc_redp2p_client_signal(client, uid, "hello", 5U) ==
        KC_REDP2P_OK);
    memset(value, 0, sizeof(value));
    CHECK(kc_redp2p_client_signals(client, uid, collect, value) ==
        KC_REDP2P_OK);
    CHECK(strcmp(value, "hello") == 0);

done:
    kc_redp2p_client_close(client);
    kc_redp2p_index_close(index);
    return rc;
}

/**
 * Tests Pact enrollment carried by index mailboxes.
 * @return None.
 */
static int test_enrollment(void)
{
    int rc = 0;
    kc_redp2p_index_options_t index_options;
    kc_redp2p_client_options_t client_options;
    kc_redp2p_index_t *index = NULL;
    kc_redp2p_client_t *publisher = NULL;
    kc_redp2p_client_t *consumer = NULL;
    kc_pact_t *publisher_pact = NULL;
    kc_pact_t *consumer_pact = NULL;
    confirmation_state_t confirmation;
    char publisher_dir[128];
    char consumer_dir[128];
    char publisher_uid[KC_REDP2P_UID_SIZE + 1U];
    char consumer_uid[KC_REDP2P_UID_SIZE + 1U];
    char join_uid[KC_REDP2P_UID_SIZE + 1U];
    char decoded_uid[KC_REDP2P_UID_SIZE + 1U];
    char peer_endpoint[KC_REDP2P_ENDPOINT_SIZE];
    char invitation_text[256];
    char *invitation = NULL;
    char *joined_invitation = NULL;
    char *invited_uid = NULL;
    char *joined_uid = NULL;
    char *pact_confirmation = NULL;
    char *envelope = NULL;
    char *inner = NULL;
    char *record = NULL;
    size_t envelope_size = 0U;
    size_t inner_size = 0U;
    size_t record_size = 0U;
    uint64_t stamp = kc_redp2p_now_ms();

    memset(&index_options, 0, sizeof(index_options));
    index_options.host = "127.0.0.1";
    index_options.port = 19878U;
    index_options.ttl_ms = 10000U;
    index_options.certificate = kc_redp2p_index_certificate;
    index_options.certificate_size = strlen(kc_redp2p_index_certificate);
    index_options.private_key = kc_redp2p_index_private_key;
    index_options.private_key_size = strlen(kc_redp2p_index_private_key);
    index_options.authority = "test-index";
    index_options.seats = 8U;
    index_options.pow = 2U;
    CHECK(kc_redp2p_index_open(&index, &index_options) == KC_REDP2P_OK);
    memset(&client_options, 0, sizeof(client_options));
    client_options.host = "127.0.0.1";
    client_options.port = 19878U;
    client_options.ca = kc_redp2p_index_certificate;
    client_options.ca_size = strlen(kc_redp2p_index_certificate);
    client_options.authority = "test-index";
    client_options.pow = 2U;
    client_options.timeout_ms = 5000U;
    CHECK(kc_redp2p_client_open(&publisher, &client_options) == KC_REDP2P_OK);
    CHECK(kc_redp2p_client_open(&consumer, &client_options) == KC_REDP2P_OK);
    if (!index || !publisher || !consumer) goto done;
    CHECK(kc_redp2p_client_publish(publisher, "127.0.0.1:9100",
        publisher_uid, sizeof(publisher_uid)) == KC_REDP2P_OK);
    CHECK(kc_redp2p_client_publish(consumer, "127.0.0.1:9101",
        consumer_uid, sizeof(consumer_uid)) == KC_REDP2P_OK);
    CHECK(kc_redp2p_client_lookup(consumer, publisher_uid,
        peer_endpoint, sizeof(peer_endpoint)) == KC_REDP2P_OK);
    CHECK(strcmp(peer_endpoint, "127.0.0.1:9100") == 0);

    memset(join_uid, 0, sizeof(join_uid));
    CHECK(kc_redp2p_client_signal(consumer, publisher_uid,
        consumer_uid, strlen(consumer_uid)) == KC_REDP2P_OK);
    CHECK(kc_redp2p_client_signals(publisher, publisher_uid,
        collect, join_uid) == KC_REDP2P_OK);
    CHECK(strcmp(join_uid, consumer_uid) == 0);

#if defined(_WIN32)
    {
        char temp[MAX_PATH];
        DWORD length = GetTempPathA((DWORD)sizeof(temp), temp);

        if (length == 0U || length >= sizeof(temp)) goto done;
        snprintf(publisher_dir, sizeof(publisher_dir),
            "%sredp2p-enrollment-%llu-pub", temp,
            (unsigned long long)stamp);
        snprintf(consumer_dir, sizeof(consumer_dir),
            "%sredp2p-enrollment-%llu-con", temp,
            (unsigned long long)stamp);
    }
#else
    snprintf(publisher_dir, sizeof(publisher_dir),
        "/tmp/redp2p-enrollment-%llu-pub",
        (unsigned long long)stamp);
    snprintf(consumer_dir, sizeof(consumer_dir),
        "/tmp/redp2p-enrollment-%llu-con",
        (unsigned long long)stamp);
#endif
    set_pact_dir(publisher_dir);
    if (kc_pact_init(&publisher_pact) != KC_PACT_OK) goto done;
    set_pact_dir(consumer_dir);
    if (kc_pact_init(&consumer_pact) != KC_PACT_OK) goto done;
    if (!publisher_pact || !consumer_pact) goto done;
    set_pact_dir(publisher_dir);
    if (kc_pact_invite(publisher_pact, &invited_uid, &invitation) !=
        KC_PACT_OK || !invited_uid || !invitation) goto done;
    CHECK(kc_redp2p_enrollment_encode(invited_uid, invitation,
        &envelope, &envelope_size) == KC_REDP2P_OK);
    CHECK(kc_redp2p_client_signal(publisher, consumer_uid,
        envelope, envelope_size) == KC_REDP2P_OK);

    memset(invitation_text, 0, sizeof(invitation_text));
    CHECK(kc_redp2p_client_signals(consumer, consumer_uid,
        collect, invitation_text) == KC_REDP2P_OK);
    CHECK(invitation_text[0] != '\0');
    if (!invitation_text[0]) goto done;
    CHECK(kc_redp2p_enrollment_decode(invitation_text,
        strlen(invitation_text), decoded_uid, sizeof(decoded_uid),
        &joined_invitation) == KC_REDP2P_OK);
    CHECK(strcmp(decoded_uid, invited_uid) == 0);
    if (!joined_invitation) goto done;
    set_pact_dir(consumer_dir);
    if (kc_pact_join(consumer_pact, joined_invitation, &joined_uid,
        &pact_confirmation) != KC_PACT_OK || !joined_uid ||
        !pact_confirmation) goto done;
    CHECK(kc_redp2p_enrollment_encode(joined_uid, pact_confirmation,
        &inner, &inner_size) == KC_REDP2P_OK);
    CHECK(kc_redp2p_enrollment_encode(consumer_uid, inner,
        &record, &record_size) == KC_REDP2P_OK);
    CHECK(kc_redp2p_client_signal(consumer, publisher_uid,
        record, record_size) == KC_REDP2P_OK);

    memset(&confirmation, 0, sizeof(confirmation));
    CHECK(kc_redp2p_client_signals(publisher, publisher_uid,
        collect_confirmation, &confirmation) == KC_REDP2P_OK);
    CHECK(confirmation.confirmation != NULL);
    CHECK(strcmp(confirmation.uid, consumer_uid) == 0);
    CHECK(strcmp(confirmation.inner_uid, joined_uid) == 0);
    if (!confirmation.confirmation) goto done;

done:
    kc_redp2p_enrollment_free(confirmation.confirmation);
    kc_redp2p_enrollment_free(record);
    kc_redp2p_enrollment_free(inner);
    kc_redp2p_enrollment_free(envelope);
    kc_redp2p_enrollment_free(joined_invitation);
    kc_pact_free(invitation);
    kc_pact_free(pact_confirmation);
    kc_pact_free(joined_uid);
    kc_pact_free(invited_uid);
    kc_pact_close(consumer_pact);
    kc_pact_close(publisher_pact);
    kc_redp2p_client_close(consumer);
    kc_redp2p_client_close(publisher);
    kc_redp2p_index_close(index);
    return rc;
}

/**
 * Runs all public contract cases.
 * @return Zero when all cases pass, or one on failure.
 */
int main(void)
{
    int rc = 0;

    run_case(&rc, test_version, "version", "Version and status descriptions");
    run_case(&rc, test_uid, "uid", "UID generation and rendezvous keys");
    run_case(&rc, test_pow_replay, "pow_replay", "Proof issue, replay and domain");
    run_case(&rc, test_index, "index", "HTTPS publish, lookup and seats");
    run_case(&rc, test_signal, "signal", "Opaque mailbox delivery");
    run_case(&rc, test_enrollment, "enrollment",
        "One-use Pact enrollment through mailboxes");
    printf("%d tests run, %d failed\n", RP_TEST_TOTAL, rc);
    return rc ? 1 : 0;
}
