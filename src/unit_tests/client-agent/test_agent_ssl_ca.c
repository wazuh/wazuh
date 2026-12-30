/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <string.h>
#include <stdlib.h>

#include "agentd.h"
#include "x509_op.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/wazuh/shared/os_utils_wrappers.h"
#include "../wrappers/wazuh/shared/os_cert_bundle_wrappers.h"

/* Two functions, one subject: what the agent decides to do about TLS.
 *
 * w_agent_resolve_ssl_posture() settles the mode from <ssl> plus whether a trust anchor is
 * on disk, and defaults <certificate_authorities> to that anchor (#39025).
 * w_agent_validate_ssl_ca() then decides whether the agent may start with what came out.
 * They share one wrapped w_is_file(), so a test that drives both queues two expectations --
 * and on the rows where the anchor was injected, both carry the same path.
 *
 * The resolver probes the anchor eagerly, exactly once per call, whatever the mode. So every
 * resolver test queues exactly one expect_anchor(), including the rows that discard it. */

static agent make_config(int verification_mode, char *ca)
{
    agent cfg = {0};

    cfg.ssl.verification_mode = verification_mode;
    cfg.ssl.certificate_authorities = ca;

    return cfg;
}

/* The resolver writes cfg.ssl.certificate_authorities, so its tests cannot hand it a string
 * literal the way the validator's can. */
static agent make_config_heap(int verification_mode, const char *ca)
{
    agent cfg = {0};

    cfg.ssl.verification_mode = verification_mode;
    /* A mode handed in by name is one the configuration named; only AGENT_VERIFY_UNSET models
     * a config that said nothing. The resolver needs the difference for 'none', where a value
     * it produced itself and one an operator wrote are otherwise indistinguishable. */
    cfg.ssl.verification_mode_explicit = (verification_mode != AGENT_VERIFY_UNSET);
    if (ca != NULL) {
        os_strdup(ca, cfg.ssl.certificate_authorities);
    }

    return cfg;
}

static void free_config(agent *cfg)
{
    os_free(cfg->ssl.certificate_authorities);
}

static void expect_ca_readable(const char *path, int readable)
{
    expect_string(__wrap_w_is_file, file, path);
    will_return(__wrap_w_is_file, readable);
}

/* The parse check w_agent_validate_ssl_ca() makes after w_is_file(): wrapped because the paths
 * in this suite are names, not files on disk, so the real loader would refuse every one of them.
 * w_x509_free_all comes along because the sentinels below are not certificates to free. */
X509 **__wrap_w_x509_load_all_pem(const char *path, size_t *count)
{
    check_expected(path);
    *count = (size_t)mock();
    return mock_ptr_type(X509 **);
}

void __wrap_w_x509_free_all(X509 **certs, size_t count)
{
    (void)certs;
    (void)count;
}

/* Non-NULL sentinels: the code only tests the array against NULL, reads the count, and hands
 * the pair straight to w_x509_free_all(). */
static X509 *PARSED_OK[2] = {(X509 *)0x1, (X509 *)0x2};

/* @param count How many certificates the loader reports; 0 means it refused the file outright,
 *              which is the only way w_x509_load_all_pem() reports a malformed block. */
static void expect_ca_parses_count(const char *path, size_t count)
{
    expect_string(__wrap_w_x509_load_all_pem, path, path);
    will_return(__wrap_w_x509_load_all_pem, count);
    will_return(__wrap_w_x509_load_all_pem, count > 0 ? PARSED_OK : NULL);
}

static void expect_ca_parses(const char *path, int ok)
{
    expect_ca_parses_count(path, ok ? 1 : 0);
}

/* The deletion guard w_agent_validate_ssl_ca() runs before it will accept an INFERRED 'none':
 * the anchor first, then the marker only when the anchor is gone -- && short-circuits, so an
 * anchor that is still there costs one probe, not two. An explicit 'none' skips both. */
static void expect_anchor_deletion_guard(int anchor_present, int marker_present)
{
    expect_string(__wrap_w_is_file, file, AGENT_ANCHOR_CA);
    will_return(__wrap_w_is_file, anchor_present);

    if (!anchor_present) {
        expect_string(__wrap_w_is_file, file, AGENT_ANCHOR_MARKER);
        will_return(__wrap_w_is_file, marker_present);
    }
}

/* With neither anchor nor marker the validator also looks for a CA an upgrade left behind. */
static void expect_delivered_ca(int present)
{
    expect_string(__wrap_IsFile, file, AGENT_DELIVERED_CA);
    will_return(__wrap_IsFile, present ? 0 : -1);

    if (present) {
        expect_string(__wrap_IsLink, file, AGENT_DELIVERED_CA);
        will_return(__wrap_IsLink, -1);
    }
}

static void expect_no_anchor_ever_committed(void)
{
    expect_anchor_deletion_guard(0, 0);
    expect_delivered_ca(0);
}

/* Same queue as expect_ca_readable(), named apart so a call site says which probe it is. */
static void expect_anchor(int present)
{
    expect_string(__wrap_w_is_file, file, AGENT_ANCHOR_CA);
    will_return(__wrap_w_is_file, present);
}

/* The enrollment token w_agent_validate_ssl_ca() looks for when a verifying mode has no CA and no
 * anchor yet: a pending token defers the check to the post-bootstrap call. */
static void expect_token(int present)
{
    expect_string(__wrap_w_is_file, file, AGENT_ENROLLMENT_TOKEN_FILE);
    will_return(__wrap_w_is_file, present);
}

/* Literal, like the expectations around it: expect_string() keeps the pointer it is given
 * rather than a copy, so a formatted buffer has to outlive the call and a local one does not. */
static void expect_none_ignores_anchor(void)
{
    expect_string(__wrap__mwarn, formatted_msg,
                  "(4122): <ssl><verification_mode> is 'none' and the trust anchor '" AGENT_ANCHOR_CA
                  "' is present: TLS verification stays disabled, as configured, and the anchor is "
                  "not used. Remove <verification_mode>none</verification_mode> to verify against it.");
}

static void expect_inferred_certificate(void)
{
    expect_string(__wrap__mwarn, formatted_msg,
                  "The '<ssl><certificate_authorities>' option is configured but "
                  "'<verification_mode>' is not; defaulting '<verification_mode>' to 'certificate'.");
}

/* --- verification_mode none: never fatal, but never silent about a bad path --- */

static void test_none_without_ca_starts_quietly(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    /* Nothing was ever committed here, so the guard finds no marker and stands aside. */
    expect_no_anchor_ever_committed();

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* Queues no expectation on purpose: under 'none' the path is inert, so the validator must not
 * probe it. cmocka fails on an unexpected call to a wrapped symbol, which is what pins that. */
static void test_none_with_readable_ca_is_not_probed(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, "etc/operator-ca.pem");

    /* Nothing was ever committed here, so the guard finds no marker and stands aside. */
    expect_no_anchor_ever_committed();

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* The case the shipped template creates: a CA path that parses cleanly and is never read.
 * It stays silent, because 'none' means the value has no effect -- it becomes a (4118)
 * refusal the moment someone turns verification on, and not before. */
static void test_none_with_unreadable_ca_is_not_probed_either(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, "PATH");

    /* Nothing was ever committed here, so the guard finds no marker and stands aside. */
    expect_no_anchor_ever_committed();

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* --- verifying modes: an unusable CA must stop the start, not be worked around --- */

static void test_full_with_readable_ca_starts(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_FULL, "etc/operator-ca.pem");

    expect_ca_readable("etc/operator-ca.pem", 1);
    expect_ca_parses("etc/operator-ca.pem", 1);

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* The case the marker exists for: an agent that has committed an anchor, and no longer has one.
 * Nobody asked for 'none' -- the resolver inferred it from the absence the deletion created --
 * so starting would mean this agent silently stopped verifying its manager. */
static void test_inferred_none_with_a_marker_but_no_anchor_refuses_to_start(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    expect_anchor_deletion_guard(0, 1);
    expect_string(__wrap__merror, formatted_msg,
                  "(4125): the trust anchor 'etc/certs/root-ca.pem' is gone but this agent has "
                  "held one ('etc/certs/.anchor-committed' is still there). Verification would "
                  "silently fall back to 'none', so the start is refused. Restore the anchor, "
                  "reinstall it with 'wazuh-agent-auth --certs-only', or set "
                  "<ssl><verification_mode> explicitly to say what was intended.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
}

/* An operator who writes 'none' has said what they want, and 4122 already warns them about an
 * anchor they are ignoring. The guard is about a 'none' nobody chose, so it does not probe at
 * all here -- an unqueued w_is_file() would fail this test, which is the point. */
static void test_explicit_none_with_a_marker_but_no_anchor_still_starts(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    cfg.ssl.verification_mode_explicit = true;

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* An upgrade that could not validate the delivered CA left it staged: still a start, but say so. */
static void test_inferred_none_with_a_pending_delivered_ca_warns(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    expect_anchor_deletion_guard(0, 0);
    expect_delivered_ca(1);
    expect_string(__wrap__mwarn, formatted_msg,
                  "(4126): TLS verification is disabled: there is no trust anchor at '" AGENT_ANCHOR_CA
                  "', but a CA delivered by the manager during a remote upgrade is waiting at '"
                  AGENT_DELIVERED_CA "' and was never installed (logs/upgrade.log says why; usually "
                  "the 'openssl' command is missing). Stop the agent and run 'wazuh-agent-auth "
                  "--certs-only' with an enrollment token to install the anchor.");

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* The installer refuses a symlinked CA, so one planted in var/incoming is not reported either. */
static void test_inferred_none_with_a_symlinked_delivered_ca_does_not_warn(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    expect_anchor_deletion_guard(0, 0);
    expect_string(__wrap_IsFile, file, AGENT_DELIVERED_CA);
    will_return(__wrap_IsFile, 0);
    expect_string(__wrap_IsLink, file, AGENT_DELIVERED_CA);
    will_return(__wrap_IsLink, 0);

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* A vanished anchor is refused before the staged CA is even looked at. */
static void test_inferred_none_with_a_marker_does_not_probe_the_delivered_ca(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    expect_anchor_deletion_guard(0, 1);
    expect_any(__wrap__merror, formatted_msg);

    assert_false(w_agent_validate_ssl_ca(&cfg));
}

/* An anchor on disk means the staged CA is moot: no probe, no warning. */
static void test_inferred_none_with_an_anchor_does_not_probe_the_delivered_ca(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    expect_anchor_deletion_guard(1, 0);

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* Readable and unusable are different failures, and only the first was caught before. A
 * truncated or corrupt anchor -- the shape an interrupted bootstrap write leaves -- passes
 * w_is_file() and would otherwise resolve to a verifying mode, then fail at the first
 * handshake with nothing pointing back here. */
static void test_full_with_unparseable_ca_fails(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_FULL, "etc/truncated-ca.pem");

    expect_ca_readable("etc/truncated-ca.pem", 1);
    expect_ca_parses("etc/truncated-ca.pem", 0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4123): <certificate_authorities> 'etc/truncated-ca.pem' is readable but holds "
                  "no certificate this agent can parse. Nothing would verify against it, so the "
                  "start is refused here rather than at the first handshake.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
}

/* A rotation hands the agent two anchors in one file. Before #39321 the check stopped at the
 * first certificate, so this passed for the wrong reason -- it never looked at the second. */
static void test_full_with_a_two_certificate_bundle_starts(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_FULL, "etc/certs/root-ca.pem");

    expect_ca_readable("etc/certs/root-ca.pem", 1);
    expect_ca_parses_count("etc/certs/root-ca.pem", 2);
    expect_string(__wrap__minfo, formatted_msg,
                  "(9503): <certificate_authorities> 'etc/certs/root-ca.pem' holds 2 certificates: "
                  "the agent will verify the manager against any of them.");

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* The case the old single-certificate check got wrong in the dangerous direction: a bundle whose
 * FIRST block is a good certificate and whose second is truncated used to start, then failed at a
 * handshake against whichever anchor the manager had rotated to. w_x509_load_all_pem() reads to
 * the end of the file and yields nothing when any block fails to decode, so it is refused here. */
static void test_full_with_a_bundle_whose_second_block_is_corrupt_fails(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_FULL, "etc/certs/root-ca.pem");

    expect_ca_readable("etc/certs/root-ca.pem", 1);
    expect_ca_parses_count("etc/certs/root-ca.pem", 0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4123): <certificate_authorities> 'etc/certs/root-ca.pem' is readable but holds "
                  "no certificate this agent can parse. Nothing would verify against it, so the "
                  "start is refused here rather than at the first handshake.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
}

/* One certificate is the ordinary case and says nothing: (9503) is reserved for a real bundle,
 * so a single-anchor start stays as quiet as it was. */
static void test_full_with_a_single_certificate_logs_nothing(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_FULL, "etc/certs/root-ca.pem");

    expect_ca_readable("etc/certs/root-ca.pem", 1);
    expect_ca_parses_count("etc/certs/root-ca.pem", 1);

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

static void test_full_with_unreadable_ca_fails(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_FULL, "PATH");

    expect_ca_readable("PATH", 0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4118): <ssl><verification_mode> is not 'none' but <certificate_authorities> "
                  "is missing or unreadable: 'PATH'.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
}

/* No CA at all under a verifying mode: reported as the empty path rather than
 * dereferenced, and still fatal. */
static void test_full_without_ca_fails(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_FULL, NULL);

    expect_anchor(0);
    expect_token(0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4118): <ssl><verification_mode> is not 'none' but <certificate_authorities> "
                  "is missing or unreadable: ''.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
}

static void test_certificate_with_unreadable_ca_fails(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_CERT, "PATH");

    expect_ca_readable("PATH", 0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4118): <ssl><verification_mode> is not 'none' but <certificate_authorities> "
                  "is missing or unreadable: 'PATH'.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
}

/* --- verification_mode system: trusts the OS store, never a configured CA --- */

static void test_system_without_ca_starts_when_bundle_found(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_SYSTEM, NULL);

    expect_os_find_ca_bundle("/etc/ssl/certs/ca-certificates.crt");
    /* #39123: the anchor is probed (and, if present, parsed) whenever <verification_mode> is
     * 'system', regardless of whether an OS bundle was found -- the runtime fallback
     * (curlPerformer.cpp) can still reach it even when the OS bundle exists but simply does
     * not vouch for this particular manager. */
    expect_anchor(0);

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* Same as above, but with the anchor present and parseable: bundle found makes it not
 * load-bearing for startup to succeed, but it is still checked whenever it is there. */
static void test_system_with_bundle_found_and_anchor_present_starts(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_SYSTEM, NULL);

    expect_os_find_ca_bundle("/etc/ssl/certs/ca-certificates.crt");
    expect_anchor(1);
    expect_ca_parses(AGENT_ANCHOR_CA, 1);

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* A corrupt/truncated anchor is caught here, at startup, exactly like an operator's own
 * <certificate_authorities> is (test_full_or_certificate_with_unparseable_ca_fails, below) --
 * checked (and, on failure, refused) before the OS bundle is even probed: whether one exists
 * is irrelevant once the anchor itself, which curlPerformer.cpp's fallback would still reach
 * whenever it is present, is known to be unusable. */
static void test_system_fails_when_anchor_is_unparseable(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_SYSTEM, NULL);

    expect_anchor(1);
    expect_ca_parses(AGENT_ANCHOR_CA, 0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4124): <ssl><verification_mode> is 'system' and the local trust anchor '"
                  AGENT_ANCHOR_CA "' is readable but holds no certificate this agent can parse. "
                  "The https_client module's fallback (#39123) would never verify against it, "
                  "so the start is refused here rather than at the first handshake that reaches it.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
}

static void test_system_without_ca_fails_when_no_bundle_and_no_anchor(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_SYSTEM, NULL);

    expect_os_find_ca_bundle(NULL);
    expect_anchor(0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4121): <ssl><verification_mode> is 'system' but no OS CA bundle was found "
                  "on this host, and no local trust anchor is present to fall back to either.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
}

/* #39123: no OS bundle alone no longer refuses to start -- the https_client module tries the
 * OS store first regardless and only falls back to AGENT_ANCHOR_CA if that store turns out
 * not to vouch for this specific manager (curlPerformer.cpp), so refusing here would never
 * give that fallback a chance to run. */
static void test_system_without_ca_starts_when_no_bundle_but_anchor_present(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_SYSTEM, NULL);

    expect_os_find_ca_bundle(NULL);
    expect_anchor(1);
    expect_ca_parses(AGENT_ANCHOR_CA, 1);

    assert_true(w_agent_validate_ssl_ca(&cfg));
}

/* A configured CA would simply go unused under 'system' -- reject rather than
 * silently ignore what looks like a real operator intent. */
static void test_system_with_ca_set_fails(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_SYSTEM, "etc/operator-ca.pem");

    expect_string(__wrap__merror, formatted_msg,
                  "(4120): <ssl><verification_mode> is 'system' but <certificate_authorities> is "
                  "set: 'etc/operator-ca.pem'. Remove it, or choose a different "
                  "verification_mode; the OS trust store is used instead.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
}

/* --- w_agent_resolve_ssl_posture(): no <verification_mode> at all --- */

/* Nothing configured and no anchor: there is no trust material, so there is nothing to
 * verify against. 'system' would only refuse to connect against a stock manager. */
static void test_resolve_unset_without_ca_without_anchor_is_none(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_UNSET, NULL);

    expect_anchor(0);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_NONE);
    assert_null(cfg.ssl.certificate_authorities);
    free_config(&cfg);
}

static void test_resolve_unset_without_ca_with_anchor_is_full_on_the_anchor(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_UNSET, NULL);

    expect_anchor(1);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_FULL);
    assert_string_equal(cfg.ssl.certificate_authorities, AGENT_ANCHOR_CA);
    free_config(&cfg);
}

/* A configured CA is the operator saying what to trust, so it settles the mode before the
 * anchor is considered -- with or without an anchor on disk. */
static void test_resolve_unset_with_ca_is_certificate_without_anchor(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_UNSET, "etc/operator-ca.pem");

    expect_anchor(0);
    expect_inferred_certificate();

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_CERT);
    assert_string_equal(cfg.ssl.certificate_authorities, "etc/operator-ca.pem");
    free_config(&cfg);
}

static void test_resolve_unset_with_ca_is_certificate_with_anchor(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_UNSET, "etc/operator-ca.pem");

    expect_anchor(1);
    expect_inferred_certificate();

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_CERT);
    assert_string_equal(cfg.ssl.certificate_authorities, "etc/operator-ca.pem");
    free_config(&cfg);
}

/* <certificate_authorities/> parses into an empty string, which is not a CA: it must not
 * infer 'certificate', and it must not block the anchor from filling the gap. */
static void test_resolve_unset_with_empty_ca_is_none(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_UNSET, "");

    expect_anchor(0);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_NONE);
    assert_string_equal(cfg.ssl.certificate_authorities, "");
    free_config(&cfg);
}

static void test_resolve_unset_with_empty_ca_and_anchor_replaces_it(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_UNSET, "");

    expect_anchor(1);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_FULL);
    assert_string_equal(cfg.ssl.certificate_authorities, AGENT_ANCHOR_CA);
    free_config(&cfg);
}

/* --- explicit verifying modes: honoured, and the anchor only fills a missing CA --- */

static void test_resolve_full_with_ca_is_untouched(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_FULL, "etc/operator-ca.pem");

    expect_anchor(1);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_FULL);
    assert_string_equal(cfg.ssl.certificate_authorities, "etc/operator-ca.pem");
    free_config(&cfg);
}

/* The state w_agent_validate_ssl_ca() turns into (4118). */
static void test_resolve_full_without_ca_without_anchor_stays_bare(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_FULL, NULL);

    expect_anchor(0);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_FULL);
    assert_null(cfg.ssl.certificate_authorities);
    free_config(&cfg);
}

static void test_resolve_full_without_ca_with_anchor_gets_the_anchor(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_FULL, NULL);

    expect_anchor(1);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_FULL);
    assert_string_equal(cfg.ssl.certificate_authorities, AGENT_ANCHOR_CA);
    free_config(&cfg);
}

/* Separate from the 'full' row above: the injection covers both verifying modes, and a
 * condition written for FULL alone is the obvious way to get this wrong. */
static void test_resolve_certificate_without_ca_with_anchor_gets_the_anchor(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_CERT, NULL);

    expect_anchor(1);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_CERT);
    assert_string_equal(cfg.ssl.certificate_authorities, AGENT_ANCHOR_CA);
    free_config(&cfg);
}

static void test_resolve_certificate_with_ca_is_untouched(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_CERT, "etc/operator-ca.pem");

    expect_anchor(1);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_CERT);
    assert_string_equal(cfg.ssl.certificate_authorities, "etc/operator-ca.pem");
    free_config(&cfg);
}

/* 'system' anchors on the OS store, and a CA set alongside it is a hard (4120) refusal --
 * so injecting the anchor here would stop every agent that holds one from starting. */
static void test_resolve_system_never_takes_the_anchor(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_SYSTEM, NULL);

    expect_anchor(1);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_SYSTEM);
    assert_null(cfg.ssl.certificate_authorities);
    free_config(&cfg);
}

/* --- an explicit 'none' with an anchor on disk: honoured, and said out loud --- */

static void test_resolve_none_without_anchor_is_kept(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_NONE, NULL);

    expect_anchor(0);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_NONE);
    assert_null(cfg.ssl.certificate_authorities);
    free_config(&cfg);
}

/* The anchor is a default, not an override: an operator who asks for 'none' gets 'none',
 * without also having to delete the file. (4122) records that the host could have verified. */
static void test_resolve_none_with_anchor_is_still_none(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_NONE, NULL);

    expect_anchor(1);
    expect_none_ignores_anchor();

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_NONE);
    assert_null(cfg.ssl.certificate_authorities);
    free_config(&cfg);
}

/* The enrollment-token bootstrap's boot: an earlier pass resolved 'none' because there was no
 * trust material yet, the bootstrap then wrote the anchor, and this pass runs against it. The
 * 'none' here is this function's own earlier answer rather than anybody's choice, so the
 * anchor is adopted -- otherwise the rest of that first boot talks to the manager unverified
 * with the anchor already on disk, and only a restart notices. */
static void test_resolve_resolved_none_with_anchor_adopts_it(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_NONE, NULL);

    cfg.ssl.verification_mode_explicit = false;

    expect_anchor(1);

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_FULL);
    assert_string_equal(cfg.ssl.certificate_authorities, AGENT_ANCHOR_CA);
    free_config(&cfg);
}

/* The shape a configuration-management default actually leaves behind: 'none' next to a CA
 * path nobody maintains, because under 'none' it was never read. Both survive untouched --
 * the resolver injects nothing into a mode that opens no CA, so a later switch to 'full'
 * verifies against the operator's own path and not against something put there for them. */
static void test_resolve_none_with_anchor_keeps_the_configured_ca(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_NONE, "etc/operator-ca.pem");

    expect_anchor(1);
    expect_none_ignores_anchor();

    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_NONE);
    assert_string_equal(cfg.ssl.certificate_authorities, "etc/operator-ca.pem");
    free_config(&cfg);
}

/* Nothing calls it twice today. A phase-2 caller that re-resolves after writing the anchor
 * will, and must not double-allocate or re-log. */
static void test_resolve_is_idempotent(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_UNSET, NULL);

    expect_anchor(1);
    w_agent_resolve_ssl_posture(&cfg);

    expect_anchor(1);
    w_agent_resolve_ssl_posture(&cfg);

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_FULL);
    assert_string_equal(cfg.ssl.certificate_authorities, AGENT_ANCHOR_CA);
    free_config(&cfg);
}

/* --- resolver and validator composed: what the agent actually does at start-up --- */

/* Both probes carry AGENT_ANCHOR_CA: the resolver's, then the validator's on the path the
 * resolver just injected. One expectation would fail on the second call. */
static void test_anchor_default_posture_starts(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_UNSET, NULL);

    expect_anchor(1);
    w_agent_resolve_ssl_posture(&cfg);

    expect_anchor(1);
    expect_ca_parses(AGENT_ANCHOR_CA, 1);
    assert_true(w_agent_validate_ssl_ca(&cfg));

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_FULL);
    free_config(&cfg);
}

/* No anchor and no enrollment token to install one: nothing can supply the CA, so the
 * validator refuses on the NULL CA without probing it. */
static void test_full_without_ca_without_anchor_refuses_to_start(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_FULL, NULL);

    expect_anchor(0);
    w_agent_resolve_ssl_posture(&cfg);

    expect_anchor(0);
    expect_token(0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4118): <ssl><verification_mode> is not 'none' but <certificate_authorities> "
                  "is missing or unreadable: ''.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
    free_config(&cfg);
}

/* #39123: an anchor now IS enough to start 'system' without an OS bundle -- the
 * https_client module tries the OS store first regardless (curlPerformer.cpp) and only
 * falls back to AGENT_ANCHOR_CA if that store turns out not to vouch for this manager;
 * refusing to start here would never give that fallback a chance to run. Still just the
 * anchor's own <certificate_authorities> is untouched (never AGENT_VERIFY_SYSTEM), matching
 * test_resolve_system_never_takes_the_anchor above. */
static void test_system_with_anchor_starts_without_an_os_bundle(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_SYSTEM, NULL);

    expect_anchor(1);
    w_agent_resolve_ssl_posture(&cfg);

    expect_os_find_ca_bundle(NULL);
    expect_anchor(1);
    expect_ca_parses(AGENT_ANCHOR_CA, 1);

    assert_true(w_agent_validate_ssl_ca(&cfg));
    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_SYSTEM);
    assert_null(cfg.ssl.certificate_authorities);
    free_config(&cfg);
}

/* An anchor on disk must not become a reason to refuse, in either direction: the agent
 * starts, and it starts with verification off, because that is what was configured. */
static void test_none_with_anchor_starts_without_verifying(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_NONE, NULL);

    expect_anchor(1);
    expect_none_ignores_anchor();
    w_agent_resolve_ssl_posture(&cfg);

    assert_true(w_agent_validate_ssl_ca(&cfg));

    assert_int_equal(cfg.ssl.verification_mode, AGENT_VERIFY_NONE);
    assert_null(cfg.ssl.certificate_authorities);
    free_config(&cfg);
}

/* The one row where the anchor deliberately does not keep the agent on the air: an explicit
 * verifying mode names a CA that cannot be opened. The named (4118) wins -- silently
 * verifying against an anchor the operator never pointed at would hide the broken path
 * instead of reporting it. */
static void test_full_with_unreadable_ca_still_refuses_with_an_anchor(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_FULL, "etc/operator-ca.pem");

    expect_anchor(1);
    w_agent_resolve_ssl_posture(&cfg);

    assert_string_equal(cfg.ssl.certificate_authorities, "etc/operator-ca.pem");

    expect_ca_readable("etc/operator-ca.pem", 0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4118): <ssl><verification_mode> is not 'none' but <certificate_authorities> "
                  "is missing or unreadable: 'etc/operator-ca.pem'.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
    free_config(&cfg);
}

/* A token install with WAZUH_SSL_VERIFICATION=full: an explicit verifying mode, no CA of its own
 * and no anchor yet, but a token waiting to install one. The first check defers instead of
 * refusing the start the bootstrap needs to run. */
static void test_full_without_ca_with_a_pending_token_defers(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_FULL, NULL);

    expect_anchor(0);
    w_agent_resolve_ssl_posture(&cfg);
    assert_null(cfg.ssl.certificate_authorities);

    expect_anchor(0);
    expect_token(1);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "TLS CA check deferred: the enrollment token will install '" AGENT_ANCHOR_CA "'.");
    assert_true(w_agent_validate_ssl_ca(&cfg));
    free_config(&cfg);
}

/* Same with 'certificate', the other mode the variable can set. */
static void test_certificate_without_ca_with_a_pending_token_defers(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_CERT, NULL);

    expect_anchor(0);
    expect_token(1);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "TLS CA check deferred: the enrollment token will install '" AGENT_ANCHOR_CA "'.");
    assert_true(w_agent_validate_ssl_ca(&cfg));
    free_config(&cfg);
}

/* After the bootstrap wrote the anchor, the second resolution makes it the CA and the second
 * check passes on it: the agent starts verifying against the token's CA. */
static void test_full_after_the_token_bootstrap_verifies_against_the_anchor(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_FULL, NULL);

    expect_anchor(1);
    w_agent_resolve_ssl_posture(&cfg);
    assert_string_equal(cfg.ssl.certificate_authorities, AGENT_ANCHOR_CA);

    expect_ca_readable(AGENT_ANCHOR_CA, 1);
    expect_ca_parses(AGENT_ANCHOR_CA, 1);
    assert_true(w_agent_validate_ssl_ca(&cfg));
    free_config(&cfg);
}

/* A token that did not deliver an anchor (the bootstrap discarded it): the second check finds
 * neither and refuses with (4118), as an install with no token would. */
static void test_full_after_a_bootstrap_without_anchor_refuses(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_FULL, NULL);

    expect_anchor(0);
    expect_token(0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4118): <ssl><verification_mode> is not 'none' but <certificate_authorities> "
                  "is missing or unreadable: ''.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
    free_config(&cfg);
}

/* An operator's own CA path is never deferred, token or not: an unreadable path is the operator's
 * error and stays a (4118). The token file is not even probed. */
static void test_full_with_unreadable_ca_and_a_pending_token_still_refuses(void **state)
{
    (void)state;
    agent cfg = make_config_heap(AGENT_VERIFY_FULL, "PATH");

    expect_ca_readable("PATH", 0);
    expect_string(__wrap__merror, formatted_msg,
                  "(4118): <ssl><verification_mode> is not 'none' but <certificate_authorities> "
                  "is missing or unreadable: 'PATH'.");

    assert_false(w_agent_validate_ssl_ca(&cfg));
    free_config(&cfg);
}

/* --- w_agent_warn_unverified_without_anchor(): an inferred 'none' says why --- */

#define AG_SSL_NONE_NO_ANCHOR_TEXT                                                                     \
    "(4129): TLS verification is disabled: <ssl><verification_mode> is not set and there is no "      \
    "readable trust anchor at '" AGENT_ANCHOR_CA "', so the manager's certificate is not checked. "   \
    "Run 'wazuh-agent-auth --certs-only' with an enrollment token to install the anchor, or set "     \
    "<verification_mode>none</verification_mode> if this is intended."

/* No anchor, no marker and nothing staged: the agent connects unverified, and now names the file. */
static void test_warn_inferred_none_without_anchor_names_it(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    expect_anchor(0);
    expect_delivered_ca(0);
    expect_string(__wrap__mwarn, formatted_msg, AG_SSL_NONE_NO_ANCHOR_TEXT);

    w_agent_warn_unverified_without_anchor(&cfg);
}

/* An operator who wrote 'none' chose it: nothing is probed and nothing is said. */
static void test_warn_explicit_none_is_silent(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);
    cfg.ssl.verification_mode_explicit = true;

    w_agent_warn_unverified_without_anchor(&cfg);
}

/* A verifying mode is not this warning's business, whatever is on disk. */
static void test_warn_verifying_mode_is_silent(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_FULL, NULL);

    w_agent_warn_unverified_without_anchor(&cfg);
}

/* An anchor on disk with an inferred 'none' cannot come out of the resolver, but if it did there
 * would be no missing file to name. */
static void test_warn_inferred_none_with_anchor_is_silent(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    expect_anchor(1);

    w_agent_warn_unverified_without_anchor(&cfg);
}

/* (4126) already named the anchor and a better fix for a CA an upgrade left staged. */
static void test_warn_inferred_none_with_a_pending_delivered_ca_is_silent(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    expect_anchor(0);
    expect_delivered_ca(1);

    w_agent_warn_unverified_without_anchor(&cfg);
}

/* --- the client certificate and its key --- */

static void test_client_pair_both_or_none_is_valid(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    assert_true(w_agent_validate_ssl_client_pair(&cfg));

    cfg.ssl.certificate = "";
    assert_true(w_agent_validate_ssl_client_pair(&cfg));

    cfg.ssl.certificate = "etc/agent.pem";
    cfg.ssl.key = "etc/agent.key";
    assert_true(w_agent_validate_ssl_client_pair(&cfg));
}

static void test_client_pair_half_set_is_refused(void **state)
{
    (void)state;
    agent cfg = make_config(AGENT_VERIFY_NONE, NULL);

    cfg.ssl.certificate = "etc/agent.pem";
    expect_string(__wrap__merror, formatted_msg,
                  "(4130): <ssl><certificate> and <ssl><key> must be set together: only <certificate> is set.");
    assert_false(w_agent_validate_ssl_client_pair(&cfg));

    cfg.ssl.certificate = "";
    cfg.ssl.key = "etc/agent.key";
    expect_string(__wrap__merror, formatted_msg,
                  "(4130): <ssl><certificate> and <ssl><key> must be set together: only <key> is set.");
    assert_false(w_agent_validate_ssl_client_pair(&cfg));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_none_without_ca_starts_quietly),
        cmocka_unit_test(test_none_with_readable_ca_is_not_probed),
        cmocka_unit_test(test_none_with_unreadable_ca_is_not_probed_either),
        cmocka_unit_test(test_full_with_readable_ca_starts),
        cmocka_unit_test(test_inferred_none_with_a_marker_but_no_anchor_refuses_to_start),
        cmocka_unit_test(test_explicit_none_with_a_marker_but_no_anchor_still_starts),
        cmocka_unit_test(test_inferred_none_with_a_pending_delivered_ca_warns),
        cmocka_unit_test(test_inferred_none_with_a_symlinked_delivered_ca_does_not_warn),
        cmocka_unit_test(test_inferred_none_with_a_marker_does_not_probe_the_delivered_ca),
        cmocka_unit_test(test_inferred_none_with_an_anchor_does_not_probe_the_delivered_ca),
        cmocka_unit_test(test_full_with_unparseable_ca_fails),
        cmocka_unit_test(test_full_with_a_two_certificate_bundle_starts),
        cmocka_unit_test(test_full_with_a_bundle_whose_second_block_is_corrupt_fails),
        cmocka_unit_test(test_full_with_a_single_certificate_logs_nothing),
        cmocka_unit_test(test_full_with_unreadable_ca_fails),
        cmocka_unit_test(test_full_without_ca_fails),
        cmocka_unit_test(test_certificate_with_unreadable_ca_fails),
        cmocka_unit_test(test_system_without_ca_starts_when_bundle_found),
        cmocka_unit_test(test_system_with_bundle_found_and_anchor_present_starts),
        cmocka_unit_test(test_system_fails_when_anchor_is_unparseable),
        cmocka_unit_test(test_system_without_ca_fails_when_no_bundle_and_no_anchor),
        cmocka_unit_test(test_system_without_ca_starts_when_no_bundle_but_anchor_present),
        cmocka_unit_test(test_system_with_ca_set_fails),

        /* Mode resolution: one per row of the <ssl> resolution matrix. An invalid
         * <verification_mode> has no row here -- Read_Agent_SSL() rejects it with (1235) and
         * ClientConf() returns before the resolver ever runs, which
         * test_client-config_https.c already covers. */
        cmocka_unit_test(test_resolve_unset_without_ca_without_anchor_is_none),
        cmocka_unit_test(test_resolve_unset_without_ca_with_anchor_is_full_on_the_anchor),
        cmocka_unit_test(test_resolve_unset_with_ca_is_certificate_without_anchor),
        cmocka_unit_test(test_resolve_unset_with_ca_is_certificate_with_anchor),
        cmocka_unit_test(test_resolve_unset_with_empty_ca_is_none),
        cmocka_unit_test(test_resolve_unset_with_empty_ca_and_anchor_replaces_it),
        cmocka_unit_test(test_resolve_full_with_ca_is_untouched),
        cmocka_unit_test(test_resolve_full_without_ca_without_anchor_stays_bare),
        cmocka_unit_test(test_resolve_full_without_ca_with_anchor_gets_the_anchor),
        cmocka_unit_test(test_resolve_certificate_without_ca_with_anchor_gets_the_anchor),
        cmocka_unit_test(test_resolve_certificate_with_ca_is_untouched),
        cmocka_unit_test(test_resolve_system_never_takes_the_anchor),
        cmocka_unit_test(test_resolve_none_without_anchor_is_kept),
        cmocka_unit_test(test_resolve_none_with_anchor_is_still_none),
        cmocka_unit_test(test_resolve_resolved_none_with_anchor_adopts_it),
        cmocka_unit_test(test_resolve_none_with_anchor_keeps_the_configured_ca),
        cmocka_unit_test(test_resolve_is_idempotent),

        /* Resolver and validator composed. */
        cmocka_unit_test(test_anchor_default_posture_starts),
        cmocka_unit_test(test_full_without_ca_without_anchor_refuses_to_start),
        cmocka_unit_test(test_full_without_ca_with_a_pending_token_defers),
        cmocka_unit_test(test_certificate_without_ca_with_a_pending_token_defers),
        cmocka_unit_test(test_full_after_the_token_bootstrap_verifies_against_the_anchor),
        cmocka_unit_test(test_full_after_a_bootstrap_without_anchor_refuses),
        cmocka_unit_test(test_full_with_unreadable_ca_and_a_pending_token_still_refuses),
        cmocka_unit_test(test_system_with_anchor_starts_without_an_os_bundle),
        cmocka_unit_test(test_none_with_anchor_starts_without_verifying),
        cmocka_unit_test(test_full_with_unreadable_ca_still_refuses_with_an_anchor),
        cmocka_unit_test(test_warn_inferred_none_without_anchor_names_it),
        cmocka_unit_test(test_warn_explicit_none_is_silent),
        cmocka_unit_test(test_warn_verifying_mode_is_silent),
        cmocka_unit_test(test_warn_inferred_none_with_anchor_is_silent),
        cmocka_unit_test(test_warn_inferred_none_with_a_pending_delivered_ca_is_silent),
        cmocka_unit_test(test_client_pair_both_or_none_is_valid),
        cmocka_unit_test(test_client_pair_half_set_is_refused),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
