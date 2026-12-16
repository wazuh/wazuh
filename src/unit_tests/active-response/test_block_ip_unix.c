/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#define _GNU_SOURCE
#include <ftw.h>
#include <setjmp.h>
#include <stdio.h>
#include <cmocka.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "active_responses.h"
#include "firewall_helpers.h"

#include "../wrappers/common.h"
#include "../wrappers/posix/unistd_wrappers.h"
#include "../wrappers/wazuh/shared/binaries_op_wrappers.h"
#include "../wrappers/wazuh/shared/exec_op_wrappers.h"

/* block-ip-unix.c is compiled into this target with its main renamed (see CMakeLists.txt) */
firewall_result_t try_iptables(const char *srcip, int action, int ip_version, const char *argv0);
int block_ip_unix_main(int argc, char **argv);
firewall_result_t try_iptables_untimed(const char *srcip, int action, int ip_version, const char *argv0);

/* The protocol with wazuh-execd, for the tests that run main() */
int __wrap_setup_and_check_message(__attribute__((unused)) char **argv, cJSON **message) {
    *message = mock_ptr_type(cJSON *);
    return mock_type(int);
}

const char *__wrap_get_srcip_from_json(__attribute__((unused)) const cJSON *input) {
    return mock_ptr_type(const char *);
}

int __wrap_send_keys_and_check_message(__attribute__((unused)) char **argv, char **keys) {
    check_expected(keys[0]);
    return mock_type(int);
}

int __wrap_acquire_ar_lock(__attribute__((unused)) lock_context_t *ctx) {
    return mock_type(int);
}

void __wrap_release_ar_lock(__attribute__((unused)) lock_context_t *ctx) {
}

/* Every iptables run, in order, as one line: try_iptables() drains each command's output before it waits
 * for it, and the stream below records the command line wpopenv() captured when that drain starts */
#define MAX_RUNS 16
static char runs[MAX_RUNS][512];
static int run_count;
static wfd_t *wfds[MAX_RUNS];
static int wfd_count;

/* What one run writes, and whether its command line is recorded */
typedef struct {
    bool recorded;
    const char *output;
    size_t pos;
} run_slot;

static run_slot slots[MAX_RUNS];

static ssize_t record_run(void *cookie, char *buf, size_t size) {
    run_slot *slot = cookie;

    if (!slot->recorded && run_count < MAX_RUNS) {
        char *line = runs[run_count++];
        line[0] = '\0';
        for (int i = 0; i < wpopenv_captured_argc(); i++) {
            strncat(line, i ? " " : "", 511 - strlen(line));
            strncat(line, wpopenv_captured_argv(i), 511 - strlen(line));
        }
        slot->recorded = true;
    }

    if (!slot->output) {
        return 0;
    }

    size_t left = strlen(slot->output) - slot->pos;
    size_t n = left < size ? left : size;
    memcpy(buf, slot->output + slot->pos, n);
    slot->pos += n;
    return n;
}

/* One iptables run that writes output and exits with code */
static void expect_run_output(int code, const char *output) {
    assert_true(wfd_count < MAX_RUNS);
    cookie_io_functions_t io = {.read = record_run};
    wfd_t *wfd = calloc(1, sizeof(wfd_t));
    slots[wfd_count] = (run_slot){.recorded = false, .output = output, .pos = 0};
    wfd->file_out = fopencookie(&slots[wfd_count], "r", io);
    wfds[wfd_count++] = wfd;

    will_return(__wrap_wpopenv, wfd);
    will_return(__wrap_wpclose, code << 8);
}

/* One iptables run that exits with code */
static void expect_run(int code) {
    expect_run_output(code, NULL);
}

static void expect_iptables(const char *name) {
    char path[64];
    snprintf(path, sizeof(path), "/usr/sbin/%s", name);
    expect_string(__wrap_get_binary_path, command, name);
    will_return(__wrap_get_binary_path, strdup(path));
    will_return(__wrap_get_binary_path, 0);
    will_return(__wrap_acquire_ar_lock, 0);
}

/* Each test runs in an installation folder of its own, where block-ip keeps the record of its timed blocks */
static char old_cwd[PATH_MAX];
static char tmp_dir[64];

static int setup(__attribute__((unused)) void **state) {
    run_count = 0;
    wfd_count = 0;
    assert_non_null(getcwd(old_cwd, sizeof(old_cwd)));
    strcpy(tmp_dir, "/tmp/test_block_ip_unix_XXXXXX");
    assert_non_null(mkdtemp(tmp_dir));
    assert_int_equal(chdir(tmp_dir), 0);
    assert_int_equal(mkdir("active-response", 0750), 0);
    return 0;
}

static int remove_entry(const char *path, __attribute__((unused)) const struct stat *st,
                        __attribute__((unused)) int flag, __attribute__((unused)) struct FTW *ftw) {
    return remove(path);
}

static int teardown(__attribute__((unused)) void **state) {
    for (int i = 0; i < wfd_count; i++) {
        fclose(wfds[i]->file_out);
        free(wfds[i]);
    }
    assert_int_equal(chdir(old_cwd), 0);
    nftw(tmp_dir, remove_entry, 8, FTW_DEPTH | FTW_PHYS);
    return 0;
}

#define RECORD "active-response/block-ip/10.0.0.1"

static void write_record(const char *content) {
    mkdir("active-response/block-ip", 0750);
    FILE *fp = fopen(RECORD, "w");
    assert_non_null(fp);
    fputs(content, fp);
    fclose(fp);
}

/* The record of 10.0.0.1, or "" if there is none */
static const char *read_record(void) {
    static char content[256];
    FILE *fp = fopen(RECORD, "r");
    size_t n = 0;

    if (fp) {
        n = fread(content, 1, sizeof(content) - 1, fp);
        fclose(fp);
    }
    content[n] = '\0';
    return content;
}

static void expect_binary(const char *name) {
    char path[64];
    snprintf(path, sizeof(path), "/usr/sbin/%s", name);
    expect_string(__wrap_get_binary_path, command, name);
    will_return(__wrap_get_binary_path, strdup(path));
    will_return(__wrap_get_binary_path, 0);
}

static void expect_no_hosts_deny(void) {
    expect_string(__wrap_access, __name, "/etc/hosts.deny");
    expect_value(__wrap_access, __type, F_OK);
    will_return(__wrap_access, -1);
}

#define NEW_CHAIN "/usr/sbin/iptables -N wazuh-active-response"
#define DROP(op) "/usr/sbin/iptables " op " wazuh-active-response -j DROP"
#define BLOCK(op, chain) "/usr/sbin/iptables " op " " chain " -s 10.0.0.1 -j wazuh-active-response"
#define CHAIN_EXISTS "iptables: Chain already exists.\n"

static void test_enable_creates_chain_and_inserts_blocks(void **state) {
    expect_iptables("iptables");
    // First block: the chain is created with its DROP, then a jump for the address on top of INPUT and FORWARD
    expect_run(0);
    expect_run(1);
    expect_run(0);
    expect_run(1);
    expect_run(0);
    expect_run(1);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 7);
    assert_string_equal(runs[0], NEW_CHAIN);
    assert_string_equal(runs[1], DROP("-C"));
    assert_string_equal(runs[2], DROP("-A"));
    assert_string_equal(runs[3], BLOCK("-C", "INPUT"));
    assert_string_equal(runs[4], BLOCK("-I", "INPUT"));
    assert_string_equal(runs[5], BLOCK("-C", "FORWARD"));
    assert_string_equal(runs[6], BLOCK("-I", "FORWARD"));
}

static void test_enable_existing_chain(void **state) {
    expect_iptables("iptables");
    // The chain is there with its DROP from another block: -N fails, the blocks are inserted
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(1);
    expect_run(0);
    expect_run(1);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[3], BLOCK("-I", "INPUT"));
    assert_string_equal(runs[5], BLOCK("-I", "FORWARD"));
}

static void test_enable_block_present_not_added_again(void **state) {
    expect_iptables("iptables");
    // Applied again after a restart, or restored with a saved rule set: block-ip's rules are there
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(0);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 4);
    assert_string_equal(runs[2], BLOCK("-C", "INPUT"));
    assert_string_equal(runs[3], BLOCK("-C", "FORWARD"));
}

static void test_enable_restores_missing_block(void **state) {
    expect_iptables("iptables");
    // INPUT has it, FORWARD was flushed
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(0);
    expect_run(1);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 5);
    assert_string_equal(runs[4], BLOCK("-I", "FORWARD"));
}

static void test_enable_restores_flushed_drop(void **state) {
    expect_iptables("iptables");
    // The chain was flushed: its DROP is appended again, the blocks still there
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(1);
    expect_run(0);
    expect_run(0);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 5);
    assert_string_equal(runs[2], DROP("-A"));
}

static void test_enable_drop_failure_inserts_nothing(void **state) {
    expect_iptables("iptables");
    // A jump to a chain that does not drop would block nothing: no block is inserted, the next method blocks
    expect_run(0);
    expect_run(1);
    expect_run(1);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 3);
    assert_string_equal(runs[2], DROP("-A"));
}

static void test_enable_drop_check_lock_busy_inserts_nothing(void **state) {
    expect_iptables("iptables");
    // Whether the chain drops is unknown while the xtables lock stays busy: no block is inserted
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 1);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 2);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 3);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 4);
    expect_run(4);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 6);
    for (int i = 1; i < run_count; i++) {
        assert_string_equal(runs[i], DROP("-C"));
    }
}

static void test_enable_check_not_run_inserts_nothing(void **state) {
    expect_iptables("iptables");
    // The INPUT check could not be run (execvp failed): no insert that could duplicate the rule; FORWARD goes on
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(127);
    expect_run(1);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 5);
    assert_string_equal(runs[3], BLOCK("-C", "FORWARD"));
    assert_string_equal(runs[4], BLOCK("-I", "FORWARD"));
}

static void test_enable_check_lock_busy_inserts_nothing(void **state) {
    expect_iptables("iptables");
    // The INPUT check keeps meeting the xtables lock; FORWARD has the rule. Nothing is inserted that could
    // duplicate a rule there; the method fails, and its reversal removes whatever of it is there
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 1);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 2);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 3);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 4);
    expect_run(4);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 8);
    assert_string_equal(runs[6], BLOCK("-C", "INPUT"));
    assert_string_equal(runs[7], BLOCK("-C", "FORWARD"));
}

static void test_enable_insert_fails(void **state) {
    expect_iptables("iptables");
    // The method fails so the next one blocks; FORWARD is still tried, as before
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(1);
    expect_run(1);
    expect_run(1);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[3], BLOCK("-I", "INPUT"));
    assert_string_equal(runs[5], BLOCK("-I", "FORWARD"));
}

static void test_enable_forward_insert_fails(void **state) {
    expect_iptables("iptables");
    // INPUT blocked, FORWARD not: the method fails so the next one blocks too
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(1);
    expect_run(0);
    expect_run(1);
    expect_run(1);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[3], BLOCK("-I", "INPUT"));
    assert_string_equal(runs[5], BLOCK("-I", "FORWARD"));
}

static void test_disable_forward_delete_fails(void **state) {
    expect_iptables("iptables");
    // A later success does not hide an earlier failure, nor the other way round: the next method is tried
    expect_run(0);
    expect_run(1);

    assert_int_equal(try_iptables("10.0.0.1", DISABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 2);
    assert_string_equal(runs[1], BLOCK("-D", "FORWARD"));
}

static void test_disable_input_delete_fails(void **state) {
    expect_iptables("iptables");
    expect_run(1);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", DISABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    // FORWARD is still cleaned up
    assert_int_equal(run_count, 2);
    assert_string_equal(runs[1], BLOCK("-D", "FORWARD"));
}

static void test_disable_removes_only_block_ip_rules(void **state) {
    expect_iptables("iptables");
    expect_run(0);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", DISABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    // The delete names block-ip's target, so an identical "-j DROP" rule of the administrator stays
    assert_int_equal(run_count, 2);
    assert_string_equal(runs[0], BLOCK("-D", "INPUT"));
    assert_string_equal(runs[1], BLOCK("-D", "FORWARD"));
}

static void test_disable_block_absent_fails(void **state) {
    expect_iptables("iptables");
    // Already gone: the delete fails as before, so the next method of the chain is tried
    expect_run(1);
    expect_run(1);

    assert_int_equal(try_iptables("10.0.0.1", DISABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 2);
}

static void test_ipv6_uses_ip6tables(void **state) {
    expect_iptables("ip6tables");
    expect_run(0);
    expect_run(0);

    assert_int_equal(try_iptables("2001:db8::1", DISABLE_COMMAND, 6, "block-ip"), FIREWALL_SUCCESS);

    assert_int_equal(run_count, 2);
    assert_string_equal(runs[0], "/usr/sbin/ip6tables -D INPUT -s 2001:db8::1 -j wazuh-active-response");
}

static void test_ipv6_enable_uses_ip6tables(void **state) {
    expect_iptables("ip6tables");
    expect_run(0);
    expect_run(1);
    expect_run(0);
    expect_run(1);
    expect_run(0);
    expect_run(1);
    expect_run(0);

    assert_int_equal(try_iptables("2001:db8::1", ENABLE_COMMAND, 6, "block-ip"), FIREWALL_SUCCESS);

    // The IPv6 chain, its DROP and the blocks all go through ip6tables
    assert_int_equal(run_count, 7);
    assert_string_equal(runs[0], "/usr/sbin/ip6tables -N wazuh-active-response");
    assert_string_equal(runs[1], "/usr/sbin/ip6tables -C wazuh-active-response -j DROP");
    assert_string_equal(runs[2], "/usr/sbin/ip6tables -A wazuh-active-response -j DROP");
    assert_string_equal(runs[4], "/usr/sbin/ip6tables -I INPUT -s 2001:db8::1 -j wazuh-active-response");
    assert_string_equal(runs[6], "/usr/sbin/ip6tables -I FORWARD -s 2001:db8::1 -j wazuh-active-response");
}

static void test_check_retried_while_xtables_lock_busy(void **state) {
    expect_iptables("iptables");
    // The INPUT check meets the xtables lock taken (4), then finds the rule
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 1);
    expect_run(0);
    expect_run(0);

    assert_int_equal(try_iptables("10.0.0.1", ENABLE_COMMAND, 4, "block-ip"), FIREWALL_SUCCESS);

    // Not taken for an absent rule: nothing is inserted
    assert_int_equal(run_count, 5);
    assert_string_equal(runs[2], BLOCK("-C", "INPUT"));
    assert_string_equal(runs[3], BLOCK("-C", "INPUT"));
    assert_string_equal(runs[4], BLOCK("-C", "FORWARD"));
}

static char *main_argv[] = {"block-ip", NULL};

/* main() gets a message of wazuh-execd (an enable sends key as the address's key), and firewalld is not
 * installed. A timeout below zero is sent as a string. */
static void expect_message(int action, const char *srcip, const char *type, int timeout, const char *key) {
    cJSON *input = cJSON_CreateObject();

    if (type) {
        cJSON *ar = cJSON_AddObjectToObject(cJSON_AddObjectToObject(input, "wazuh"), "active_response");
        cJSON_AddStringToObject(ar, "type", type);
        if (timeout < 0) {
            cJSON_AddStringToObject(ar, "stateful_timeout", "600");
        } else {
            cJSON_AddNumberToObject(ar, "stateful_timeout", timeout);
        }
    }

    will_return(__wrap_setup_and_check_message, input);
    will_return(__wrap_setup_and_check_message, action);
    will_return(__wrap_get_srcip_from_json, srcip);
    if (action == ENABLE_COMMAND) {
        expect_string(__wrap_send_keys_and_check_message, keys[0], key);
        will_return(__wrap_send_keys_and_check_message, CONTINUE_COMMAND);
    }
}

static void expect_main_action(int action, const char *srcip, const char *type, int timeout, const char *key) {
    expect_message(action, srcip, type, timeout, key);
    // A timed block looks for firewalld's rule before adding it, to know whether it was there already
    bool timed = type && strcmp(type, "stateful") == 0 && timeout > 0;
    for (int i = 0; i < (timed && action == ENABLE_COMMAND ? 2 : 1); i++) {
        expect_string(__wrap_get_binary_path, command, "firewall-cmd");
        will_return(__wrap_get_binary_path, NULL);
        will_return(__wrap_get_binary_path, -1);
    }
}

static void expect_main(const char *srcip, const char *type, int timeout, const char *key) {
    expect_main_action(ENABLE_COMMAND, srcip, type, timeout, key);
}

static void test_main_stateless_block_as_before(void **state) {
    expect_main("10.0.0.1", NULL, 0, "10.0.0.1");
    expect_iptables("iptables");
    expect_run(0);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    // Never reverted nor applied again: no check, and not the chain, so a timed block's reversal leaves it
    assert_int_equal(run_count, 2);
    assert_string_equal(runs[0], "/usr/sbin/iptables -I INPUT -s 10.0.0.1 -j DROP");
    assert_string_equal(runs[1], "/usr/sbin/iptables -I FORWARD -s 10.0.0.1 -j DROP");
    assert_string_equal(read_record(), "");
}

static void test_main_stateful_without_timeout_as_before(void **state) {
    // wazuh-execd treats it as stateless
    expect_main("10.0.0.1", "stateful", 0, "10.0.0.1");
    expect_iptables("iptables");
    expect_run(0);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 2);
    assert_string_equal(runs[0], "/usr/sbin/iptables -I INPUT -s 10.0.0.1 -j DROP");
}

static void test_main_timed_block_canonical_address(void **state) {
    // Another spelling of 2001:db8::1 gets the same key and rules, so wazuh-execd keeps one entry for both,
    // and the reversal or a block applied again after a reboot finds the rule whatever spelling it got
    expect_main("2001:0db8:0:0:0:0:0:1", "stateful", 600, "2001:db8::1");
    expect_iptables("ip6tables");
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(1);
    expect_run(0);
    expect_run(1);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 6);
    assert_string_equal(runs[3], "/usr/sbin/ip6tables -I INPUT -s 2001:db8::1 -j wazuh-active-response");
    assert_string_equal(runs[5], "/usr/sbin/ip6tables -I FORWARD -s 2001:db8::1 -j wazuh-active-response");

    // Recorded under the canonical address: iptables applied it, and owns its rules
    FILE *fp = fopen("active-response/block-ip/2001:db8::1", "r");
    assert_non_null(fp);
    char line[64] = "";
    assert_non_null(fgets(line, sizeof(line), fp));
    fclose(fp);
    assert_string_equal(line, "iptables 1\n");
}

static void test_main_untimed_block_keeps_spelling(void **state) {
    // As before: the address as received
    expect_main("2001:0db8:0:0:0:0:0:1", NULL, 0, "2001:0db8:0:0:0:0:0:1");
    expect_iptables("ip6tables");
    expect_run(0);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 2);
    assert_string_equal(runs[0], "/usr/sbin/ip6tables -I INPUT -s 2001:0db8:0:0:0:0:0:1 -j DROP");
}

static void test_main_stateless_type_as_before(void **state) {
    expect_main("10.0.0.1", "stateless", 600, "10.0.0.1");
    expect_iptables("iptables");
    expect_run(0);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 2);
    assert_string_equal(runs[0], "/usr/sbin/iptables -I INPUT -s 10.0.0.1 -j DROP");
}

static void test_main_timeout_not_a_number_as_before(void **state) {
    // wazuh-execd reads no timeout from it either: stateless
    expect_main("10.0.0.1", "stateful", -1, "10.0.0.1");
    expect_iptables("iptables");
    expect_run(0);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 2);
    assert_string_equal(runs[0], "/usr/sbin/iptables -I INPUT -s 10.0.0.1 -j DROP");
}

static void test_main_timed_unblock_same_rule(void **state) {
    // The reversal wazuh-execd stored, in another spelling, of a block with no record (an earlier version):
    // the methods are tried as before, and the rule the block added is the one removed
    expect_main_action(DISABLE_COMMAND, "2001:0db8:0:0:0:0:0:1", "stateful", 600, NULL);
    expect_iptables("ip6tables");
    expect_run(0);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 2);
    assert_string_equal(runs[0], "/usr/sbin/ip6tables -D INPUT -s 2001:db8::1 -j wazuh-active-response");
    assert_string_equal(runs[1], "/usr/sbin/ip6tables -D FORWARD -s 2001:db8::1 -j wazuh-active-response");
}

static void test_main_lock_busy_falls_back_and_records(void **state) {
    // The xtables lock stays taken: iptables may hold the block on INPUT, and route blocks it too. Both are
    // recorded, for the reversal to remove what is there of each.
    expect_main("10.0.0.1", "stateful", 600, "10.0.0.1");
    expect_iptables("iptables");
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 1);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 2);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 3);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 4);
    expect_run(4);
    expect_run(0);
    expect_no_hosts_deny();
    expect_no_hosts_deny();
    expect_binary("route");
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 9);
    assert_string_equal(runs[8], "/usr/sbin/route add 10.0.0.1 reject");
    assert_string_equal(read_record(), "iptables 1\nroute 1\n");
}

static void test_main_iptables_placing_nothing_not_recorded(void **state) {
    // No permission to change the rules: iptables placed nothing, so only route, which blocked, is recorded.
    // Recording iptables would make every reversal fail.
    expect_main("10.0.0.1", "stateful", 600, "10.0.0.1");
    expect_iptables("iptables");
    expect_run(3);
    expect_run(3);
    expect_no_hosts_deny();
    expect_no_hosts_deny();
    expect_binary("route");
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 3);
    assert_string_equal(read_record(), "route 1\n");
}

static void test_main_iptables_one_chain_recorded(void **state) {
    // INPUT blocked, FORWARD not: iptables failed but holds a rule, so it is recorded with route
    expect_main("10.0.0.1", "stateful", 600, "10.0.0.1");
    expect_iptables("iptables");
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(1);
    expect_run(0);
    expect_run(1);
    expect_run(1);
    expect_no_hosts_deny();
    expect_no_hosts_deny();
    expect_binary("route");
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_string_equal(read_record(), "iptables 1\nroute 1\n");
}

static void test_main_timed_block_applied_again_keeps_record(void **state) {
    // Applied again after a reboot: a method recorded before keeps whether the block owns its rule
    write_record("hostsdeny 0\n");
    expect_main("10.0.0.1", "stateful", 600, "10.0.0.1");
    expect_iptables("iptables");
    expect_run_output(1, CHAIN_EXISTS);
    expect_run(0);
    expect_run(1);
    expect_run(0);
    expect_run(1);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_string_equal(read_record(), "hostsdeny 0\niptables 1\n");
}

static void test_main_timed_block_own_rule_stays_owned(void **state) {
    // Applied again while firewalld still has the rule the block added: it is still the block's, for the
    // reversal to remove it
    write_record("firewalld 1\n");
    expect_message(ENABLE_COMMAND, "10.0.0.1", "stateful", 600, "10.0.0.1");
    expect_binary("firewall-cmd");
    expect_run(0);
    expect_binary("firewall-cmd");
    expect_binary("systemctl");
    expect_run_output(0, "active\n");
    will_return(__wrap_acquire_ar_lock, 0);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_string_equal(runs[0],
                        "/usr/sbin/firewall-cmd --query-rich-rule rule family=ipv4 source address=10.0.0.1 drop");
    assert_string_equal(runs[2], "/usr/sbin/firewall-cmd --add-rich-rule rule family=ipv4 source address=10.0.0.1 drop");
    assert_string_equal(read_record(), "firewalld 1\n");
}

static void test_main_timed_block_firewalld_rule_there_not_owned(void **state) {
    // firewalld had the rule before the block (a block without timeout of the address): recorded as not the
    // block's, so its reversal leaves it
    expect_message(ENABLE_COMMAND, "10.0.0.1", "stateful", 600, "10.0.0.1");
    expect_binary("firewall-cmd");
    expect_run(0);
    expect_binary("firewall-cmd");
    expect_binary("systemctl");
    expect_run_output(0, "active\n");
    will_return(__wrap_acquire_ar_lock, 0);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_string_equal(read_record(), "firewalld 0\n");
}

static void test_main_timed_unblock_removes_recorded(void **state) {
    // Only the recorded methods are run: no firewalld lookup, no hosts.deny
    write_record("iptables 1\nroute 1\n");
    expect_message(DISABLE_COMMAND, "10.0.0.1", "stateful", 600, NULL);
    expect_iptables("iptables");
    expect_run(0);
    expect_run(0);
    expect_run(1);
    expect_binary("route");
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 4);
    assert_string_equal(runs[0], BLOCK("-C", "INPUT"));
    assert_string_equal(runs[1], BLOCK("-D", "INPUT"));
    assert_string_equal(runs[2], BLOCK("-C", "FORWARD"));
    assert_string_equal(runs[3], "/usr/sbin/route del 10.0.0.1 reject");
    assert_string_equal(read_record(), "");
}

static void test_main_timed_unblock_rule_gone_tries_no_other_method(void **state) {
    // Its rules are gone (a reboot without a saved rule set): done, and hosts.deny and route are not touched,
    // an identical entry there is not the block's. An access() or a run of theirs has no expectation queued.
    write_record("iptables 1\n");
    expect_message(DISABLE_COMMAND, "10.0.0.1", "stateful", 600, NULL);
    expect_iptables("iptables");
    expect_run(1);
    expect_run(2);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 2);
    assert_string_equal(read_record(), "");
}

static void test_main_timed_unblock_lock_busy_keeps_record(void **state) {
    // Whether the rule is there is unknown: the reversal fails, for wazuh-execd to try it again
    write_record("iptables 1\nroute 1\n");
    expect_message(DISABLE_COMMAND, "10.0.0.1", "stateful", 600, NULL);
    expect_iptables("iptables");
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 1);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 2);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 3);
    expect_run(4);
    expect_value(__wrap_sleep, seconds, 4);
    expect_run(4);
    expect_run(1);
    expect_binary("route");
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_INVALID);

    // Only what is left
    assert_string_equal(read_record(), "iptables 1\n");
}

static void test_main_timed_unblock_delete_fails_keeps_record(void **state) {
    write_record("iptables 1\n");
    expect_message(DISABLE_COMMAND, "10.0.0.1", "stateful", 600, NULL);
    expect_iptables("iptables");
    expect_run(0);
    expect_run(1);
    expect_run(1);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_INVALID);

    assert_string_equal(read_record(), "iptables 1\n");
}

static void test_main_timed_unblock_leaves_rule_there_before(void **state) {
    // hosts.deny had the line before the block (an administrator's, or a block without timeout): left in place
    write_record("hostsdeny 0\n");
    expect_message(DISABLE_COMMAND, "10.0.0.1", "stateful", 600, NULL);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 0);
    assert_string_equal(read_record(), "");
}

static void test_main_timed_unblock_empty_record_as_before(void **state) {
    // A record with nothing readable says nothing: the methods are tried in order
    write_record("garbage\n");
    expect_main_action(DISABLE_COMMAND, "10.0.0.1", "stateful", 600, NULL);
    expect_iptables("iptables");
    expect_run(0);
    expect_run(0);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 2);
    assert_string_equal(runs[0], BLOCK("-D", "INPUT"));
}

static void test_main_timed_unblock_without_record_failed(void **state) {
    // No record (it could not be written): the methods are tried as before, and a failure is reported, for
    // wazuh-execd to try it again
    expect_main_action(DISABLE_COMMAND, "10.0.0.1", "stateful", 600, NULL);
    expect_iptables("iptables");
    expect_run(1);
    expect_run(1);
    expect_no_hosts_deny();
    expect_binary("route");
    expect_run(1);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_INVALID);

    assert_int_equal(run_count, 3);
}

static void test_main_timed_block_nothing_applied_recorded(void **state) {
    // No method blocked it (no permission to change the rules, no hosts.deny, route failing): recorded as such
    expect_main("10.0.0.1", "stateful", 600, "10.0.0.1");
    expect_iptables("iptables");
    expect_run(3);
    expect_run(3);
    expect_no_hosts_deny();
    expect_no_hosts_deny();
    expect_binary("route");
    expect_run(1);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_INVALID);

    assert_string_equal(read_record(), "none 1\n");
}

static void test_main_timed_unblock_nothing_applied(void **state) {
    // Its reversal removes nothing and succeeds, instead of failing at every attempt
    write_record("none 1\n");
    expect_message(DISABLE_COMMAND, "10.0.0.1", "stateful", 600, NULL);

    assert_int_equal(block_ip_unix_main(1, main_argv), OS_SUCCESS);

    assert_int_equal(run_count, 0);
    assert_string_equal(read_record(), "");
}

static void test_try_iptables_untimed_unblock(void **state) {
    expect_iptables("iptables");
    expect_run(0);
    expect_run(1);

    // Not reached from wazuh-execd, which reverts only timed blocks; deletes the plain DROP, as before
    assert_int_equal(try_iptables_untimed("10.0.0.1", DISABLE_COMMAND, 4, "block-ip"), FIREWALL_EXECUTION_FAILED);

    assert_int_equal(run_count, 2);
    assert_string_equal(runs[0], "/usr/sbin/iptables -D INPUT -s 10.0.0.1 -j DROP");
    assert_string_equal(runs[1], "/usr/sbin/iptables -D FORWARD -s 10.0.0.1 -j DROP");
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_enable_creates_chain_and_inserts_blocks, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_existing_chain, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_block_present_not_added_again, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_restores_missing_block, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_restores_flushed_drop, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_drop_failure_inserts_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_drop_check_lock_busy_inserts_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_check_not_run_inserts_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_check_lock_busy_inserts_nothing, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_insert_fails, setup, teardown),
        cmocka_unit_test_setup_teardown(test_enable_forward_insert_fails, setup, teardown),
        cmocka_unit_test_setup_teardown(test_disable_forward_delete_fails, setup, teardown),
        cmocka_unit_test_setup_teardown(test_disable_input_delete_fails, setup, teardown),
        cmocka_unit_test_setup_teardown(test_disable_removes_only_block_ip_rules, setup, teardown),
        cmocka_unit_test_setup_teardown(test_disable_block_absent_fails, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv6_uses_ip6tables, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv6_enable_uses_ip6tables, setup, teardown),
        cmocka_unit_test_setup_teardown(test_check_retried_while_xtables_lock_busy, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_stateless_block_as_before, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_stateful_without_timeout_as_before, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_block_canonical_address, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_untimed_block_keeps_spelling, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_stateless_type_as_before, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timeout_not_a_number_as_before, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_unblock_same_rule, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_unblock_without_record_failed, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_block_nothing_applied_recorded, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_unblock_nothing_applied, setup, teardown),
        cmocka_unit_test_setup_teardown(test_try_iptables_untimed_unblock, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_lock_busy_falls_back_and_records, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_iptables_placing_nothing_not_recorded, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_iptables_one_chain_recorded, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_block_applied_again_keeps_record, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_block_own_rule_stays_owned, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_block_firewalld_rule_there_not_owned, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_unblock_removes_recorded, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_unblock_rule_gone_tries_no_other_method, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_unblock_lock_busy_keeps_record, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_unblock_delete_fails_keeps_record, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_unblock_leaves_rule_there_before, setup, teardown),
        cmocka_unit_test_setup_teardown(test_main_timed_unblock_empty_record_as_before, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
