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
#include <stdio.h>
#include <string.h>

#include "shared.h"
#include "list_op.h"
#include "../../external/cJSON/cJSON.h"
#include "execd.h"

#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

static char old_cwd[PATH_MAX];
static char tmp_dir[] = "/tmp/test_execd_pending_XXXXXX";

/* Helpers */

static void write_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    assert_non_null(fp);
    assert_int_equal(fputs(content, fp) >= 0, 1);
    fclose(fp);
}

static void write_bytes(const char *path, const char *content, size_t length) {
    FILE *fp = fopen(path, "wb");
    assert_non_null(fp);
    assert_int_equal(fwrite(content, 1, length, fp), length);
    fclose(fp);
}

static char *read_file(const char *path) {
    return w_get_file_content(path, OS_SIZE_65536);
}

static timeout_data *new_entry(const char *command, const char *rkey, time_t added, int timeout) {
    timeout_data *entry;
    os_calloc(1, sizeof(timeout_data), entry);
    os_calloc(2, sizeof(char *), entry->command);
    os_strdup(command, entry->command[0]);
    os_strdup("{\"command\":\"disable\",\"source\":{\"ip\":\"10.0.0.1\"}}", entry->parameters);
    os_strdup(rkey, entry->rkey);
    entry->time_of_addition = added;
    entry->time_to_block = timeout;
    return entry;
}

static void free_list(OSList *list) {
    for (OSListNode *node = list->first_node; node; node = node->next) {
        FreeTimeoutEntry((timeout_data *)node->data);
        node->data = NULL;
    }
    OSList_Destroy(list);
}

static bool file_exists(const char *path) {
    return access(path, F_OK) == 0;
}

extern int pending_records;
extern char pending_boot[128];
extern bool pending_boot_read;

/* Setup / teardown: an installation folder with one active response executable */

static int setup(void **state) {
    pending_records = 0;
    pending_boot_read = true;
    strcpy(pending_boot, "boot-a");
    assert_non_null(getcwd(old_cwd, sizeof(old_cwd)));
    strcpy(tmp_dir, "/tmp/test_execd_pending_XXXXXX");
    assert_non_null(mkdtemp(tmp_dir));
    assert_int_equal(chdir(tmp_dir), 0);
    assert_int_equal(mkdir("active-response", 0750), 0);
    assert_int_equal(mkdir(AR_BINDIR, 0750), 0);
    write_file(AR_BINDIR "/test-ar", "#!/bin/sh\n");

    OSList *list = OSList_Create();
    assert_non_null(list);
    *state = list;
    return 0;
}

static int teardown(void **state) {
    free_list((OSList *)*state);
    unlink(EXECD_PENDING_FILE);
    unlink(EXECD_PENDING_FILE ".tmp");
    unlink(EXECD_PENDING_FILE ".invalid");
    unlink(AR_BINDIR "/test-ar");
    rmdir(AR_BINDIR);
    rmdir("active-response");
    assert_int_equal(chdir(old_cwd), 0);
    rmdir(tmp_dir);
    return 0;
}

/* Tests */

#define HEADER EXECD_PENDING_HEADER "\n"
#define ADD_BOOT(key, added, timeout, boot) "{\"op\":\"add\",\"command\":\"" AR_BINDIR "/test-ar\",\"parameters\":\"{}\"," \
                                 "\"rkey\":\"" key "\",\"added\":" #added ",\"timeout\":" #timeout ",\"boot\":\"" boot "\"}\n"
#define ADD(key, added, timeout) ADD_BOOT(key, added, timeout, "boot-a")
#define DEL(key) "{\"op\":\"del\",\"rkey\":\"" key "\"}\n"

static int count_lines(const char *path) {
    char *content = read_file(path);
    int lines = 0;
    for (char *c = content; c && *c; c++) {
        lines += *c == '\n';
    }
    os_free(content);
    return lines;
}

static void test_save_load_roundtrip(void **state) {
    OSList *list = *state;
    OSList *loaded = OSList_Create();

    OSList_AddData(list, new_entry(AR_BINDIR "/test-ar", "test-ar-10.0.0.1", 1000, 600));
    OSList_AddData(list, new_entry(AR_BINDIR "/test-ar", "test-ar-10.0.0.2", 1100, 60));

    assert_int_equal(ExecdPendingSave(list), 0);
    assert_true(file_exists(EXECD_PENDING_FILE));
    assert_false(file_exists(EXECD_PENDING_FILE ".tmp"));
    assert_int_equal(count_lines(EXECD_PENDING_FILE), 3);
    assert_int_equal(pending_records, 2);
    char *content = read_file(EXECD_PENDING_FILE);
    assert_non_null(strstr(content, "\"boot\":\"boot-a\""));
    os_free(content);

    // Created 0640 (the umask can only take more away): never writable by the group or readable by others
    struct stat st;
    assert_int_equal(stat(EXECD_PENDING_FILE, &st), 0);
    assert_int_equal(st.st_mode & 0137, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'test-ar-10.0.0.1' (500s left).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'test-ar-10.0.0.2' (60s left).");
    assert_int_equal(ExecdPendingLoad(loaded, 1100), 2);

    timeout_data *first = (timeout_data *)loaded->first_node->data;
    timeout_data *second = (timeout_data *)loaded->first_node->next->data;
    assert_string_equal(first->command[0], AR_BINDIR "/test-ar");
    assert_null(first->command[1]);
    assert_string_equal(first->parameters, "{\"command\":\"disable\",\"source\":{\"ip\":\"10.0.0.1\"}}");
    assert_string_equal(first->rkey, "test-ar-10.0.0.1");
    assert_int_equal(first->time_of_addition, 1000);
    assert_int_equal(first->time_to_block, 600);
    assert_false(first->other_boot);
    assert_string_equal(second->rkey, "test-ar-10.0.0.2");
    assert_int_equal(second->time_of_addition, 1100);
    assert_int_equal(second->time_to_block, 60);

    free_list(loaded);
}

static void test_add_delete_journal(void **state) {
    OSList *list = *state;
    OSList *loaded = OSList_Create();
    timeout_data *one = new_entry(AR_BINDIR "/test-ar", "k1", 1000, 600);
    timeout_data *two = new_entry(AR_BINDIR "/test-ar", "k2", 1000, 600);

    // Each change appends one line after the header, whatever the list holds
    OSList_AddData(list, one);
    assert_int_equal(ExecdPendingAdd(list, one), 0);
    OSList_AddData(list, two);
    assert_int_equal(ExecdPendingAdd(list, two), 0);

    // A restarted countdown is a new line for the same key
    one->time_of_addition = 1500;
    assert_int_equal(ExecdPendingAdd(list, one), 0);

    OSListNode *node = OSList_GetFirstNode(list);
    OSList_DeleteCurrentlyNode(list);
    assert_int_equal(ExecdPendingDelete(list, "k1"), 0);
    FreeTimeoutEntry(one);
    (void)node;

    assert_int_equal(count_lines(EXECD_PENDING_FILE), 5);
    assert_int_equal(pending_records, 4);

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k2' (500s left).");
    assert_int_equal(ExecdPendingLoad(loaded, 1100), 1);
    assert_string_equal(((timeout_data *)loaded->first_node->data)->rkey, "k2");
    free_list(loaded);
}

static void test_add_replaces_same_key(void **state) {
    OSList *loaded = *state;

    write_file(EXECD_PENDING_FILE, HEADER ADD("k", 1000, 60) ADD("k", 1050, 120));

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (110s left).");
    assert_int_equal(ExecdPendingLoad(loaded, 1060), 1);
    assert_int_equal(((timeout_data *)loaded->first_node->data)->time_of_addition, 1050);
    assert_int_equal(((timeout_data *)loaded->first_node->data)->time_to_block, 120);
}

static void test_delete_last_removes_file(void **state) {
    OSList *list = *state;
    timeout_data *one = new_entry(AR_BINDIR "/test-ar", "k1", 1000, 600);

    OSList_AddData(list, one);
    assert_int_equal(ExecdPendingAdd(list, one), 0);
    OSList_GetFirstNode(list);
    OSList_DeleteCurrentlyNode(list);

    assert_int_equal(ExecdPendingDelete(list, "k1"), 0);
    FreeTimeoutEntry(one);

    assert_false(file_exists(EXECD_PENDING_FILE));
    assert_int_equal(pending_records, 0);
}

static void test_add_compacts(void **state) {
    OSList *list = *state;
    timeout_data *one = new_entry(AR_BINDIR "/test-ar", "k1", 1000, 600);

    OSList_AddData(list, one);
    ExecdPendingRemove();

    // One live entry: the journal is rewritten once it passes 2 * 1 + 64 lines
    for (int i = 0; i < 66; i++) {
        assert_int_equal(ExecdPendingAdd(list, one), 0);
    }
    assert_int_equal(count_lines(EXECD_PENDING_FILE), 67);

    assert_int_equal(ExecdPendingAdd(list, one), 0);
    assert_int_equal(count_lines(EXECD_PENDING_FILE), 2);
    assert_int_equal(pending_records, 1);
}

static void test_save_keeps_list_cursor(void **state) {
    OSList *list = *state;

    OSList_AddData(list, new_entry(AR_BINDIR "/test-ar", "test-ar-10.0.0.1", 1000, 600));
    OSList_AddData(list, new_entry(AR_BINDIR "/test-ar", "test-ar-10.0.0.2", 1000, 600));
    OSListNode *cursor = OSList_GetFirstNode(list);

    assert_int_equal(ExecdPendingSave(list), 0);

    // Callers iterate with the list cursor while they save
    assert_ptr_equal(list->cur_node, cursor);
    assert_ptr_equal(OSList_GetNextNode(list), cursor->next);
}

static void test_save_empty_list_removes_file(void **state) {
    OSList *list = *state;

    write_file(EXECD_PENDING_FILE, "{}");
    write_file(EXECD_PENDING_FILE ".tmp", "{}");

    assert_int_equal(ExecdPendingSave(list), 0);

    assert_false(file_exists(EXECD_PENDING_FILE));
    assert_false(file_exists(EXECD_PENDING_FILE ".tmp"));
}

static void test_save_error_keeps_previous_file(void **state) {
    OSList *list = *state;

    write_file(EXECD_PENDING_FILE, "previous content");
    OSList_AddData(list, new_entry(AR_BINDIR "/test-ar", "test-ar-10.0.0.1", 1000, 600));

    // A folder where the temporary file goes makes the write fail
    assert_int_equal(mkdir(EXECD_PENDING_FILE ".tmp", 0750), 0);
    expect_any(__wrap__mwarn, formatted_msg);

    assert_int_equal(ExecdPendingSave(list), -1);

    rmdir(EXECD_PENDING_FILE ".tmp");
    char *content = read_file(EXECD_PENDING_FILE);
    assert_string_equal(content, "previous content");
    os_free(content);
}

static void test_write_does_not_follow_symlink(void **state) {
    OSList *list = *state;
    timeout_data *one = new_entry(AR_BINDIR "/test-ar", "test-ar-10.0.0.1", 1000, 600);

    write_file("target", "untouched");
    OSList_AddData(list, one);

    // Neither the rewrite, through the temporary file, nor an append
    assert_int_equal(symlink("target", EXECD_PENDING_FILE ".tmp"), 0);
    expect_any(__wrap__mwarn, formatted_msg);
    assert_int_equal(ExecdPendingSave(list), -1);
    unlink(EXECD_PENDING_FILE ".tmp");

    assert_int_equal(symlink("target", EXECD_PENDING_FILE), 0);
    expect_any(__wrap__mwarn, formatted_msg);
    assert_int_equal(ExecdPendingAdd(list, one), -1);

    char *content = read_file("target");
    assert_string_equal(content, "untouched");
    os_free(content);
    unlink(EXECD_PENDING_FILE);
    unlink("target");
}

static void test_load_no_file(void **state) {
    OSList *list = *state;

    // No warning: the normal state after a clean stop
    assert_int_equal(ExecdPendingLoad(list, 1000), 0);
    assert_int_equal(list->currently_size, 0);
}

static void test_load_invalid_header(void **state) {
    OSList *list = *state;
    const char *contents[] = {"not json\n" ADD("k", 1000, 60), "{\"version\":2}\n" ADD("k", 1000, 60),
                              "{\"version\":1.5}\n" ADD("k", 1000, 60), NULL};

    for (int i = 0; contents[i]; i++) {
        write_file(EXECD_PENDING_FILE, contents[i]);
        expect_string(__wrap__mwarn, formatted_msg, "Could not load the pending active responses from '"
                      EXECD_PENDING_FILE "': invalid format. Their reversals are lost; the file is kept as '"
                      EXECD_PENDING_FILE ".invalid'.");
        assert_int_equal(ExecdPendingLoad(list, 1000), -1);

        // Set aside, not deleted: a later version's file survives a downgrade for a person to handle
        assert_false(file_exists(EXECD_PENDING_FILE));
        char *content = read_file(EXECD_PENDING_FILE ".invalid");
        assert_string_equal(content, contents[i]);
        os_free(content);
    }
}

static void test_load_cut_before_first_entry(void **state) {
    OSList *list = *state;
    const char *contents[] = {"", "{\"ver", NULL};

    // Empty, or cut while the header was written: nothing was applied yet, no warning and nothing set aside
    for (int i = 0; contents[i]; i++) {
        write_file(EXECD_PENDING_FILE, contents[i]);
        expect_string(__wrap__mdebug1, formatted_msg, "The pending active responses file '" EXECD_PENDING_FILE
                      "' was cut before its first entry.");
        assert_int_equal(ExecdPendingLoad(list, 1000), 0);
        assert_false(file_exists(EXECD_PENDING_FILE ".invalid"));
    }
}

static void test_load_set_aside_fails_removes_file(void **state) {
    OSList *list = *state;

    // A directory in the way makes the rename fail
    assert_int_equal(mkdir(EXECD_PENDING_FILE ".invalid", 0750), 0);
    write_file(EXECD_PENDING_FILE, "{\"version\":2}\n" ADD("k", 1000, 60));

    expect_any(__wrap__mferror, formatted_msg);
    expect_string(__wrap__mwarn, formatted_msg, "Could not load the pending active responses from '"
                  EXECD_PENDING_FILE "': invalid format. Their reversals are lost; the file could not be set "
                  "aside, so it was removed.");
    assert_int_equal(ExecdPendingLoad(list, 1000), -1);
    rmdir(EXECD_PENDING_FILE ".invalid");

    // Removed, so this run's changes start a new journal instead of being appended to the unusable one
    assert_false(file_exists(EXECD_PENDING_FILE));
}

static void test_load_skips_line_with_nul(void **state) {
    OSList *list = *state;
    const char content[] = HEADER ADD("a", 1000, 60) "\0\0\0\n" ADD("b", 1000, 60) "x\0y\n" ADD("c", 1000, 60);

    // A line with a NUL byte (a zero-filled tail after a crash) is skipped, not taken as the end of the file
    write_bytes(EXECD_PENDING_FILE, content, sizeof(content) - 1);
    expect_string_count(__wrap__mwarn, formatted_msg, "Ignoring an invalid entry in the pending active responses "
                        "file '" EXECD_PENDING_FILE "'.", 2);
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'a' (60s left).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'b' (60s left).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'c' (60s left).");

    assert_int_equal(ExecdPendingLoad(list, 1000), 3);
}

static void test_load_other_boot(void **state) {
    OSList *list = *state;

    // Written before a reboot, or by a boot whose identifier was not known
    write_file(EXECD_PENDING_FILE, HEADER ADD_BOOT("k1", 1000, 60, "boot-z") ADD_BOOT("k2", 1000, 60, "")
                                   ADD("k3", 1000, 60));
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k1' (60s left, from before a reboot).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k2' (60s left, from before a reboot).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k3' (60s left).");

    assert_int_equal(ExecdPendingLoad(list, 1000), 3);
    assert_true(((timeout_data *)list->first_node->data)->other_boot);
    assert_true(((timeout_data *)list->first_node->next->data)->other_boot);
    assert_false(((timeout_data *)list->last_node->data)->other_boot);
}

static void test_save_keeps_other_boot(void **state) {
    OSList *list = *state;
    OSList *loaded = OSList_Create();
    timeout_data *entry = new_entry(AR_BINDIR "/test-ar", "k", 1000, 60);

    // Not applied again yet in this boot: it must still count as from another boot after a restart
    entry->other_boot = true;
    OSList_AddData(list, entry);
    assert_int_equal(ExecdPendingSave(list), 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (60s left, from before a reboot).");
    assert_int_equal(ExecdPendingLoad(loaded, 1000), 1);
    assert_true(((timeout_data *)loaded->first_node->data)->other_boot);
    free_list(loaded);
}

static void test_append_after_cut_line(void **state) {
    OSList *list = *state;
    OSList *loaded = OSList_Create();
    timeout_data *entry = new_entry(AR_BINDIR "/test-ar", "k2", 1000, 60);

    // A line cut short (unclean stop, full disk): the next one must not be glued to it
    write_file(EXECD_PENDING_FILE, HEADER ADD("k1", 1000, 60) "{\"op\":\"add\",\"comm");
    OSList_AddData(list, entry);
    assert_int_equal(ExecdPendingAdd(list, entry), 0);

    expect_string(__wrap__mwarn, formatted_msg, "Ignoring an invalid entry in the pending active responses file '"
                  EXECD_PENDING_FILE "'.");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k1' (60s left).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k2' (60s left).");
    assert_int_equal(ExecdPendingLoad(loaded, 1000), 2);
    free_list(loaded);
}

static void test_load_skips_overlong_line(void **state) {
    OSList *list = *state;
    size_t size = EXECD_PENDING_MAX_LINE + 1024;
    char *big;

    // A line past the limit is skipped whole, and the next one is read from its start
    os_calloc(size + 1, 1, big);
    memset(big, 'x', size);
    FILE *fp = fopen(EXECD_PENDING_FILE, "w");
    fputs(HEADER ADD("k1", 1000, 60), fp);
    fputs(big, fp);
    fputs("\n" ADD("k2", 1000, 60), fp);
    fclose(fp);
    os_free(big);

    expect_string(__wrap__mwarn, formatted_msg, "Ignoring an invalid entry in the pending active responses file '"
                  EXECD_PENDING_FILE "'.");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k1' (60s left).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k2' (60s left).");
    assert_int_equal(ExecdPendingLoad(list, 1000), 2);
}

static void test_load_incomplete_last_line(void **state) {
    OSList *list = *state;

    // An unclean stop while a line was being appended: only debug, the rest is loaded
    write_file(EXECD_PENDING_FILE, HEADER ADD("k", 1000, 60) "{\"op\":\"add\",\"comm");
    expect_string(__wrap__mdebug1, formatted_msg, "Ignoring an incomplete last line in the pending active responses "
                  "file '" EXECD_PENDING_FILE "'.");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (60s left).");

    assert_int_equal(ExecdPendingLoad(list, 1000), 1);
}

static void test_load_skips_invalid_entries(void **state) {
    OSList *list = *state;

    write_file(EXECD_PENDING_FILE, HEADER
        // Valid
        ADD("ok", 1000, 60)
        // Missing and mistyped fields, no timeout, unknown operation
        "{\"op\":\"add\",\"command\":\"" AR_BINDIR "/test-ar\",\"rkey\":\"no-params\",\"added\":1000,\"timeout\":60}\n"
        "{\"op\":\"add\",\"command\":\"" AR_BINDIR "/test-ar\",\"parameters\":\"{}\",\"rkey\":\"bad-added\",\"added\":\"x\",\"timeout\":60}\n"
        "{\"op\":\"add\",\"command\":\"" AR_BINDIR "/test-ar\",\"parameters\":\"{}\",\"rkey\":\"neg-added\",\"added\":-1e19,\"timeout\":60}\n"
        ADD("zero", 1000, 0)
        "{\"op\":\"run\",\"command\":\"" AR_BINDIR "/test-ar\",\"parameters\":\"{}\",\"rkey\":\"op\",\"added\":1000,\"timeout\":60}\n"
        "\"not an object\"\n"
        // Executables outside the active response folder
        "{\"op\":\"add\",\"command\":\"/bin/sh\",\"parameters\":\"{}\",\"rkey\":\"abs\",\"added\":1000,\"timeout\":60}\n"
        "{\"op\":\"add\",\"command\":\"" AR_BINDIR "/../../bin/sh\",\"parameters\":\"{}\",\"rkey\":\"up\",\"added\":1000,\"timeout\":60}\n"
        "{\"op\":\"add\",\"command\":\"" AR_BINDIR "/\",\"parameters\":\"{}\",\"rkey\":\"empty\",\"added\":1000,\"timeout\":60}\n"
        // Missing executable
        "{\"op\":\"add\",\"command\":\"" AR_BINDIR "/gone\",\"parameters\":\"{}\",\"rkey\":\"gone-1\",\"added\":1000,\"timeout\":60}\n"
        // Deleting a key never added is harmless
        DEL("never-added")
        ADD("last", 1000, 60));

    expect_string_count(__wrap__mwarn, formatted_msg, "Ignoring an invalid entry in the pending active responses file '"
                        EXECD_PENDING_FILE "'.", 9);
    expect_string(__wrap__mwarn, formatted_msg, "Pending active response 'gone-1' cannot be reverted: '"
                  AR_BINDIR "/gone' not found.");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'ok' (60s left).");
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'last' (60s left).");

    assert_int_equal(ExecdPendingLoad(list, 1000), 2);
    assert_int_equal(list->currently_size, 2);
}

static void test_load_clamps_future_addition(void **state) {
    OSList *list = *state;

    // Saved before the clock was set back: the response must not stay applied longer than its timeout
    write_file(EXECD_PENDING_FILE, HEADER ADD("k", 5000, 60));
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (60s left).");

    assert_int_equal(ExecdPendingLoad(list, 1000), 1);
    assert_int_equal(((timeout_data *)list->first_node->data)->time_of_addition, 1000);
}

static void test_load_expired_entry(void **state) {
    OSList *list = *state;

    // Loaded as is: the caller's timeout run reverts it
    write_file(EXECD_PENDING_FILE, HEADER ADD("k", 1000, 60));
    expect_string(__wrap__mdebug1, formatted_msg, "Loaded pending active response 'k' (0s left).");

    assert_int_equal(ExecdPendingLoad(list, 9000), 1);
    assert_int_equal(((timeout_data *)list->first_node->data)->time_of_addition, 1000);
}

static void test_load_skips_key_already_in_list(void **state) {
    OSList *list = *state;

    OSList_AddData(list, new_entry(AR_BINDIR "/test-ar", "k", 2000, 60));
    write_file(EXECD_PENDING_FILE, HEADER ADD("k", 1000, 60));

    assert_int_equal(ExecdPendingLoad(list, 2000), 0);
    assert_int_equal(list->currently_size, 1);
}

static void test_remove(void **state) {
    write_file(EXECD_PENDING_FILE, "{}");

    ExecdPendingRemove();
    assert_false(file_exists(EXECD_PENDING_FILE));

    // Removing what does not exist is not an error
    ExecdPendingRemove();
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_save_load_roundtrip, setup, teardown),
        cmocka_unit_test_setup_teardown(test_add_delete_journal, setup, teardown),
        cmocka_unit_test_setup_teardown(test_add_replaces_same_key, setup, teardown),
        cmocka_unit_test_setup_teardown(test_delete_last_removes_file, setup, teardown),
        cmocka_unit_test_setup_teardown(test_add_compacts, setup, teardown),
        cmocka_unit_test_setup_teardown(test_save_keeps_list_cursor, setup, teardown),
        cmocka_unit_test_setup_teardown(test_save_empty_list_removes_file, setup, teardown),
        cmocka_unit_test_setup_teardown(test_save_error_keeps_previous_file, setup, teardown),
        cmocka_unit_test_setup_teardown(test_write_does_not_follow_symlink, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_no_file, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_invalid_header, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_cut_before_first_entry, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_set_aside_fails_removes_file, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_skips_line_with_nul, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_other_boot, setup, teardown),
        cmocka_unit_test_setup_teardown(test_save_keeps_other_boot, setup, teardown),
        cmocka_unit_test_setup_teardown(test_append_after_cut_line, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_skips_overlong_line, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_incomplete_last_line, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_skips_invalid_entries, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_clamps_future_addition, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_expired_entry, setup, teardown),
        cmocka_unit_test_setup_teardown(test_load_skips_key_already_in_list, setup, teardown),
        cmocka_unit_test_setup_teardown(test_remove, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
