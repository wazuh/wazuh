/* Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* w_mconf_*(): the libconfig layer over the manager_config library (/etc/wazuh-manager/wazuh-manager.yml).
 * Real loader, temporary YAML files in the working directory. Manager only. */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "shared.h"
#include "config.h"
#include "mconf-config.h"
#include "mconf_hook.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../../external/cJSON/cJSON.h"
#include "../../shared_modules/manager_config/include/manager_config/manager_config_c.h"

/* WAZUHCONF is absolute on the manager (WAZUH_MANAGER_CONF_DIR), a path a unit test can neither create
 * nor rely on, so the default-file load is redirected to LOCAL_DEFAULT_CONF in the working directory
 * (-Wl,--wrap,mconf_load_ex). Every other path reaches the real loader unchanged. */
#define LOCAL_DEFAULT_DIR  "etc"
#define LOCAL_DEFAULT_CONF LOCAL_DEFAULT_DIR "/wazuh-manager.yml"

int __real_mconf_load_ex(const char *path, const char *home, int check_files, mconf_t **out, char *err,
                         size_t errlen);

int __wrap_mconf_load_ex(const char *path, const char *home, int check_files, mconf_t **out, char *err,
                         size_t errlen) {
    if (path != NULL && strcmp(path, WAZUHCONF) == 0) {
        path = LOCAL_DEFAULT_CONF;
    }
    return __real_mconf_load_ex(path, home, check_files, out, err, errlen);
}

static const char *TEST_CONF = "test_mconf-config.yml";

static int write_conf(const char *body) {
    FILE *fp = fopen(TEST_CONF, "w");

    if (!fp) {
        return -1;
    }

    fputs(body, fp);
    fclose(fp);
    return 0;
}

static const char *TEST_CONF_B = "test_mconf-config-b.yml";

/* A directory holding only the previous version's file, for the conversion hint. */
#define LEGACY_DIR "legacy"
#define LEGACY_CONF LEGACY_DIR "/wazuh-manager.conf"

static int teardown_conf(void **state) {
    (void) state;
    unlink(TEST_CONF);
    unlink(TEST_CONF_B);
    unlink(LOCAL_DEFAULT_CONF);
    rmdir(LOCAL_DEFAULT_DIR);
    unlink(LEGACY_CONF);
    rmdir(LEGACY_DIR);
    w_mconf_free();
    return 0;
}

static void test_w_mconf_section_before_load_is_null(void **state) {
    (void) state;

    w_mconf_free();
    assert_null(w_mconf_section("remote"));
    assert_null(w_mconf_file());
}

static void test_w_mconf_load_and_section_from_file(void **state) {
    (void) state;

    /* Only schema defaults: the certificate files they name do not exist here, and the loader must not
     * care (start-up path) -- w_mconf_validate() is the one that checks them. */
    if (write_conf("global:\n"
                   "  agents_disconnection_time: \"10m\"\n"
                   "cluster:\n"
                   "  key: \"0123456789abcdef0123456789abcdef\"\n"
                   "indexer:\n"
                   "  hosts:\n"
                   "    - \"https://127.0.0.1:9200\"\n") != 0) {
        fail();
    }

    assert_int_equal(w_mconf_load(TEST_CONF), 0);
    assert_string_equal(w_mconf_file(), TEST_CONF);

    cJSON *remote = w_mconf_section("remote");
    assert_non_null(remote);
    assert_int_equal(cJSON_GetObjectItem(cJSON_GetObjectItem(remote, "https"), "port")->valueint, 1517); // schema default
    assert_true(cJSON_IsFalse(cJSON_GetObjectItem(cJSON_GetObjectItem(remote, "legacy"), "enabled"))); // absent block
    cJSON_Delete(remote);

    cJSON *global = w_mconf_section("global");
    assert_non_null(global);
    assert_string_equal(cJSON_GetObjectItem(global, "agents_disconnection_time")->valuestring, "10m");
    cJSON_Delete(global);

    assert_null(w_mconf_section("syscheck"));

    /* One document at a time: loading the same path again is a no-op (another path reloads, see
     * test_w_mconf_load_reloads_when_the_path_changes) */
    assert_int_equal(w_mconf_load(TEST_CONF), 0);
    assert_string_equal(w_mconf_file(), TEST_CONF);
}

static void test_w_mconf_validate_checks_files(void **state) {
    (void) state;
    const char prefix[] = "(1244): Invalid configuration at 'test_mconf-config.yml': /remote/https/certificate";

    /* Valid document naming certificate files, as relative paths, that do not exist in the working
     * directory: the loader accepts it, the -t validation does not. Every file is named explicitly so
     * that no schema default (absolute paths under /etc/wazuh-manager/certs) makes the result depend
     * on the host, and the indexer host is plain http so the check of the system CA bundle, which
     * only applies to https hosts, does not either. */
    if (write_conf("global:\n"
                   "  agents_disconnection_time: \"10m\"\n"
                   "remote:\n"
                   "  https:\n"
                   "    certificate: \"test_mconf-config-missing-cert.pem\"\n"
                   "    key: \"test_mconf-config-missing-key.pem\"\n"
                   "    ca_certificate: \"test_mconf-config-missing-ca.pem\"\n"
                   "auth:\n"
                   "  ssl_manager_cert: \"test_mconf-config-missing-manager-cert.pem\"\n"
                   "  ssl_manager_key: \"test_mconf-config-missing-manager-key.pem\"\n"
                   "cluster:\n"
                   "  key: \"0123456789abcdef0123456789abcdef\"\n"
                   "indexer:\n"
                   "  hosts:\n"
                   "    - \"http://127.0.0.1:9200\"\n") != 0) {
        fail();
    }

    assert_int_equal(w_mconf_load(TEST_CONF), 0);

    expect_memory(__wrap__merror, formatted_msg, prefix, sizeof(prefix) - 1);
    assert_int_equal(w_mconf_validate(TEST_CONF), -1);

    /* And the whole check passes once every named file exists (this file stands in for the certificates) */
    if (write_conf("remote:\n"
                   "  https:\n"
                   "    certificate: \"test_mconf-config.yml\"\n"
                   "    key: \"test_mconf-config.yml\"\n"
                   "    ca_certificate: \"test_mconf-config.yml\"\n"
                   "auth:\n"
                   "  ssl_manager_cert: \"test_mconf-config.yml\"\n"
                   "  ssl_manager_key: \"test_mconf-config.yml\"\n"
                   "cluster:\n"
                   "  key: \"0123456789abcdef0123456789abcdef\"\n"
                   "indexer:\n"
                   "  hosts:\n"
                   "    - \"http://127.0.0.1:9200\"\n") != 0) {
        fail();
    }
    assert_int_equal(w_mconf_validate(TEST_CONF), 0);
}

static void test_w_mconf_load_invalid_logs_1244(void **state) {
    (void) state;
    const char prefix[] = "(1244): Invalid configuration at 'test_mconf-config.yml': /auth/disabled";

    /* Booleans are true/false: a quoted "true" is a string and fails the schema type. */
    if (write_conf("auth:\n"
                   "  disabled: \"true\"\n"
                   "cluster:\n"
                   "  key: \"0123456789abcdef0123456789abcdef\"\n"
                   "indexer:\n"
                   "  hosts:\n"
                   "    - \"https://127.0.0.1:9200\"\n") != 0) {
        fail();
    }

    expect_memory(__wrap__merror, formatted_msg, prefix, sizeof(prefix) - 1);

    assert_int_equal(w_mconf_load(TEST_CONF), -1);
    assert_null(w_mconf_section("auth"));
    assert_null(w_mconf_file());
}

/* The provider libconfig registers in libwazuh's hook (constructor): when nothing is loaded it loads the
 * default file silently, so cluster_utils.c/debug_op.c work even before the daemon called w_mconf_load(). */
static void test_w_mconf_hook_provider_loads_default_file_silently(void **state) {
    (void) state;

    w_mconf_free();
    mkdir(LOCAL_DEFAULT_DIR, 0755);
    FILE *fp = fopen(LOCAL_DEFAULT_CONF, "w");
    assert_non_null(fp);
    fputs("cluster:\n"
          "  key: \"0123456789abcdef0123456789abcdef\"\n"
          "  node_type: \"worker\"\n"
          "indexer:\n"
          "  hosts:\n"
          "    - \"https://127.0.0.1:9200\"\n",
          fp);
    fclose(fp);

    cJSON *cluster = w_mconf_hook_section("cluster");
    assert_non_null(cluster);
    assert_string_equal(cJSON_GetObjectItem(cluster, "node_type")->valuestring, "worker");
    assert_string_equal(cJSON_GetObjectItem(cluster, "name")->valuestring, "wazuh"); // schema default
    cJSON_Delete(cluster);
    assert_string_equal(w_mconf_file(), WAZUHCONF);

    /* Invalid default file (malformed YAML): the provider stays silent and answers NULL */
    w_mconf_free();
    fp = fopen(LOCAL_DEFAULT_CONF, "w");
    fputs("cluster: [\n", fp);
    fclose(fp);
    assert_null(w_mconf_hook_section("cluster"));
    assert_null(w_mconf_file());
}

static void test_w_mconf_load_reloads_when_the_path_changes(void **state) {
    (void) state;

    if (write_conf("global:\n"
                   "  agents_disconnection_time: \"10m\"\n"
                   "cluster:\n"
                   "  key: \"0123456789abcdef0123456789abcdef\"\n"
                   "indexer:\n"
                   "  hosts:\n"
                   "    - \"https://127.0.0.1:9200\"\n") != 0) {
        fail();
    }
    FILE *fp = fopen(TEST_CONF_B, "w");
    assert_non_null(fp);
    fputs("global:\n"
          "  agents_disconnection_time: \"20m\"\n"
          "cluster:\n"
          "  key: \"0123456789abcdef0123456789abcdef\"\n"
          "indexer:\n"
          "  hosts:\n"
          "    - \"https://127.0.0.1:9200\"\n",
          fp);
    fclose(fp);

    assert_int_equal(w_mconf_load(TEST_CONF), 0);
    assert_string_equal(w_mconf_file(), TEST_CONF);

    expect_string(__wrap__mdebug1, formatted_msg,
                  "Replacing the manager configuration loaded from 'test_mconf-config.yml' with 'test_mconf-config-b.yml'.");
    assert_int_equal(w_mconf_load(TEST_CONF_B), 0);
    assert_string_equal(w_mconf_file(), TEST_CONF_B);

    cJSON *global = w_mconf_section("global");
    assert_string_equal(cJSON_GetObjectItem(global, "agents_disconnection_time")->valuestring, "20m");
    cJSON_Delete(global);

    /* Same path again: no-op */
    assert_int_equal(w_mconf_load(TEST_CONF_B), 0);
    assert_string_equal(w_mconf_file(), TEST_CONF_B);
}

/* A 5.0 installation that was never converted has only the XML file: the daemon's error says how to convert it. */
static void test_w_mconf_load_missing_names_legacy_file(void **state) {
    (void) state;
    const char expected[] = "(1244): Invalid configuration at 'legacy/wazuh-manager.yml': configuration file not "
                            "found: legacy/wazuh-manager.yml; legacy/wazuh-manager.conf is the previous version's "
                            "configuration: convert it with '/var/wazuh-manager/bin/wazuh-manager-conf -f "
                            "legacy/wazuh-manager.conf migrate-to-yml --replace'.";

    mkdir(LEGACY_DIR, 0755);
    FILE *fp = fopen(LEGACY_CONF, "w");
    assert_non_null(fp);
    fputs("<wazuh_config></wazuh_config>\n", fp);
    fclose(fp);

    expect_string(__wrap__merror, formatted_msg, expected);
    assert_int_equal(w_mconf_load(LEGACY_DIR "/wazuh-manager.yml"), -1);
    assert_null(w_mconf_file());
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_w_mconf_section_before_load_is_null),
        cmocka_unit_test_teardown(test_w_mconf_load_and_section_from_file, teardown_conf),
        cmocka_unit_test_teardown(test_w_mconf_validate_checks_files, teardown_conf),
        cmocka_unit_test_teardown(test_w_mconf_load_invalid_logs_1244, teardown_conf),
        cmocka_unit_test_teardown(test_w_mconf_hook_provider_loads_default_file_silently, teardown_conf),
        cmocka_unit_test_teardown(test_w_mconf_load_reloads_when_the_path_changes, teardown_conf),
        cmocka_unit_test_teardown(test_w_mconf_load_missing_names_legacy_file, teardown_conf),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
