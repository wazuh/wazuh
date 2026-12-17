/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* agent daemon */

#include "shared.h"
#include "execd.h"
#include "startup_gate_op.h"


/* Prototypes */
static void help_execd(char * home_path) __attribute__((noreturn));


/* Print help statement */
static void help_execd(char * home_path)
{
    print_header();
    print_out("  %s: -[Vhdtf] [-g group] [-c config]", ARGV0);
    print_out("    -V          Version and license message");
    print_out("    -h          This help message");
    print_out("    -d          Execute in debug mode. This parameter");
    print_out("                can be specified multiple times");
    print_out("                to increase the debug level.");
    print_out("    -t          Test configuration");
    print_out("    -f          Run in foreground");
    print_out("    -g <group>  Group to run as (default: %s)", GROUPGLOBAL);
    print_out("    -c <config> Configuration file to use (default: %s)", WAZUHCONF);
    print_out(" ");
    os_free(home_path);
    exit(1);
}


#ifdef WAZUH_UNIT_TESTING
__attribute((weak))
#endif
int main(int argc, char **argv)
{
    int c;
    int test_config = 0, run_foreground = 0;
    gid_t gid;
    int m_queue = 0;
    int debug_level = 0;
    pthread_t wcom_thread;

    /* Set the name */
    OS_SetName(ARGV0);

    // Define current working directory
    char * home_path = w_homedir(argv[0]);
    if (chdir(home_path) == -1) {
        merror_exit(CHDIR_ERROR, home_path, errno, strerror(errno));
    }

    const char *group = GROUPGLOBAL;
    const char *cfg = WAZUHCONF;


    while ((c = getopt(argc, argv, "Vtdhfg:c:")) != -1) {
        switch (c) {
            case 'V':
                print_version();
                break;
            case 'h':
                help_execd(home_path);
                break;
            case 'd':
                debug_level = 1;
                nowDebug();
                break;
            case 'f':
                run_foreground = 1;
                break;
            case 'g':
                if (!optarg) {
                    merror_exit("-g needs an argument.");
                }
                group = optarg;
                break;
            case 'c':
                if (!optarg) {
                    merror_exit("-c needs an argument.");
                }
                cfg = optarg;
                break;
            case 't':
                test_config = 1;
                break;
            default:
                help_execd(home_path);
                break;
        }
    }

    if (debug_level == 0) {
        /* Get debug level */
        debug_level = getDefine_Int("execd", "debug", 0, 2);
        while (debug_level != 0) {
            nowDebug();
            debug_level--;
        }
    }

    mdebug1(WAZUH_HOMEDIR, home_path);
    os_free(home_path);

    /* Check if the group given is valid */
    gid = Privsep_GetGroup(group);
    if (gid == (gid_t) - 1) {
        merror_exit(USER_ERROR, "", group, strerror(errno), errno);
    }

    /* Privilege separation */
    if (Privsep_SetGroup(gid) < 0) {
        merror_exit(SETGID_ERROR, group, errno, strerror(errno));
    }

    /* Read config */
    if ((c = ExecdConfig(cfg)) < 0) {
        mlerror_exit(LOGLEVEL_ERROR, CONFIG_ERROR, cfg);
    }

    /* Exit if test_config */
    if (test_config) {
        exit(0);
    }

    /* Signal manipulation: the stop work runs in the shutdown thread, out of signal context */
    StartSIG(ARGV0);
    SetSIGShutdownFunc(ExecdShutdown);

    if (!run_foreground) {
        /* Going daemon */
        nowDaemon();
        goDaemon();
    }

    /* After the fork, which the thread would not survive. Without it a stop would exit without reverting
     * or recording the pending responses. */
    if (StartSIGShutdownThread() < 0) {
        merror_exit(EXEC_NO_SHUTDOWN_THREAD);
    }

    /* Active response disabled */
    if (c == 1) {
        minfo(EXEC_DISABLED);
    }

    /* Create the PID file */
    if (CreatePID(ARGV0, getpid()) < 0) {
        merror_exit(PID_ERROR);
    }

    // Start com request thread
    if (CreateThreadJoinable(&wcom_thread, wcom_main, NULL) < 0) {
        exit(EXIT_FAILURE);
    }

    /* If AR is disabled, do not continue */
    if (c == 1) {
        /* In its own thread, as on Windows: each reversal runs an executable, and the start does not wait for
         * them. A stop waits for the one running. */
        pthread_t revert_thread;
        bool revert_started = CreateThreadJoinable(&revert_thread, ExecdRevertAllThread, NULL) == 0;
        if (!revert_started) {
            ExecdPendingRevertAll();
        }

        // AR-disabled branch never blocks on the startup hash gate, so
        // emit STARTUP_MSG here. The active path emits it after the gate
        // releases (see below).
        minfo(STARTUP_MSG, (int)getpid());
        pthread_join(wcom_thread, NULL);
        // The request thread ends at once if it cannot bind its socket: the reversals still finish
        if (revert_started) {
            pthread_join(revert_thread, NULL);
        }
        exit(EXIT_SUCCESS);
    }

    /* Start exec queue */
    if ((m_queue = StartMQ(EXECQUEUE, READ, 0)) < 0) {
        merror_exit(QUEUE_ERROR, EXECQUEUE, strerror(errno));
    }

    /* Resume the responses a previous run left pending, and revert them as they expire while waiting
     * for the startup gate, so that their reversal does not depend on reaching the manager */
    ExecdPendingResume();

    pthread_t timeouts_thread;
    bool timeouts_started = CreateThreadJoinable(&timeouts_thread, ExecdStartupTimeouts, NULL) == 0;

    startup_gate_wait_result_t gate = startup_gate_wait_for_ready(ARGV0);

    if (timeouts_started) {
        ExecdStartupTimeoutsStop();
        pthread_join(timeouts_thread, NULL);
    }

    if (gate != STARTUP_GATE_READY) {
        mdebug1("'%s' shutdown requested while waiting for the startup gate; exiting without starting.", ARGV0);
        exit(0);
    }

    // STARTUP_MSG is emitted after the startup hash gate releases. The
    // previous order logged "wazuh-execd: INFO: Started" before the gate
    // could even be queried, making execd appear "Started" while every
    // module was in fact still blocked waiting for the manager's
    // merged.mg hash to validate (issue 36239).
    minfo(STARTUP_MSG, (int)getpid());

    ar_resolve_manager_hosts();

    /* The real daemon Now */
    ExecdStart(m_queue);

    exit(0);
}
