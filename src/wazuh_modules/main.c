/*
 * Wazuh Module Manager
 * Copyright (C) 2015, Wazuh Inc.
 * April 22, 2016.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "wmodules.h"
#include "sym_load.h"
#include <sys/types.h>
#include <poll.h>

static void wm_help();                  // Print help.
static void wm_setup();                 // Setup function. Exits on error.
static void wm_cleanup();               // Cleanup function, called on exiting.
static void wm_handler(int signum);     // Action on signal.
static void wm_signals_configure();     // Configure signal handling.
static int wm_wait_shutdown_signal();   // Wait until a shutdown signal arrives.
static void wm_shutdown(int signum);    // Stop the modules and exit.

static int flag_foreground = 0;         // Running in foreground.

/*
 * Self-pipe between wm_handler() and the main thread. The handler may run on any thread, including one that holds a
 * lock the shutdown needs (the children list, the logger), so it only records the signal and writes one byte here.
 * The main thread reads it in wm_wait_shutdown_signal() and runs the shutdown in wm_shutdown(). Both ends are
 * non-blocking: the handler never blocks on a full pipe, and the reader drains it.
 */
static int wm_shutdown_pipe[2] = {-1, -1};
static volatile sig_atomic_t wm_shutdown_signum = 0;   // First shutdown signal received.
static bool wm_shutdown_returned = false;               // The signal is handed out once; later waits keep waiting.

// Main function

int main(int argc, char **argv)
{
    int c;
    int wm_debug = 0;
    int test_config = 0;

    /* Set the name */
    OS_SetName(ARGV0);

    // Define current working directory
    char * home_path = w_homedir(argv[0]);
    if (chdir(home_path) == -1) {
        merror_exit(CHDIR_ERROR, home_path, errno, strerror(errno));
    }

    wmodule *cur_module;
    wm_debug_level = getDefine_Int("wazuh_modules", "debug", 0, 2);

    // Get command line options

    while ((c = getopt(argc, argv, "dfht")) != -1) {
        switch (c) {
        case 'd':
            nowDebug();
            wm_debug = 1;
            break;
        case 'f':
            flag_foreground = 1;
            break;
        case 'h':
            wm_help();
            break;
        case 't':
            test_config = 1;
            flag_foreground = 1;
            break;
        default:
            print_out(" ");
            wm_help();
        }
    }

    // Get default debug level

    if (wm_debug == 0) {
        wm_debug = wm_debug_level;

        while (wm_debug != 0) {
            nowDebug();
            wm_debug--;
        }
    }

    mdebug1(WAZUH_HOMEDIR, home_path);
    os_free(home_path);

    int nofile = getDefine_Int("wazuh_modules", "rlimit_nofile", 8192, 1048576);
    struct rlimit rlimit = { .rlim_cur=(rlim_t)nofile, .rlim_max=(rlim_t)nofile };

    if (setrlimit(RLIMIT_NOFILE, &rlimit) < 0) {
        merror("Could not set resource limit for file descriptors to %d: %s (%d)", (int)nofile, strerror(errno), errno);
    }

    // Setup daemon

    wm_setup();

    if (test_config)
        exit(EXIT_SUCCESS);

    minfo(STARTUP_MSG, (int)getpid());

    // Load the module libraries that carry TLS (sysinfo also brings libstdc++ and libgcc_s) before
    // creating any thread, and keep them loaded: with glibc < 2.34, a dlopen() racing pthread_create()
    // can abort the process in ld.so (glibc BZ #19329).
#ifdef __linux__
    so_get_module_handle("sysinfo");
#ifndef CLIENT
    so_get_module_handle("router");
    so_get_module_handle("content_manager");
#endif
#endif

    // Signal management. Before any thread starts, so that a command forked by a module never inherits the shutdown
    // pipe without its close-on-exec flag, and a signal received while the threads start is not lost.
    wm_signals_configure();

    // Run modules

    for (cur_module = wmodules; cur_module; cur_module = cur_module->next) {
        if (CreateThreadJoinable(&cur_module->thread, cur_module->context->start, cur_module->data) < 0) {
            merror_exit("CreateThreadJoinable() for '%s': %s", cur_module->tag, strerror(errno));
        }
        mdebug2("Created new thread for the '%s' module.", cur_module->tag);
    }

    // Start com request thread
    w_create_thread(wmcom_main, NULL);

    // Modules run until a shutdown signal arrives. The handler only wakes this thread, which then stops the modules
    // and exits. wm_shutdown() returns only for an unknown signal.
    for (;;) {
        wm_shutdown(wm_wait_shutdown_signal());
    }

    return EXIT_SUCCESS;
}

// Print help

void wm_help()
{
    print_out("Wazuh Module Manager - %s\nWazuh Inc.", __ossec_version);
    print_out(" ");
    print_out("Usage: %s -[d|f|h|t]", ARGV0);
    print_out(" ");
    print_out("    -d    Increase debug mode.");
    print_out("    -f    Run in foreground.");
    print_out("    -h    Print this help.");
    print_out("    -t    Test configuration.");

    exit(EXIT_FAILURE);
}

// Setup function. Exits on error.

void wm_setup()
{
    // Read XML settings and internal options

    if (wm_config() < 0) {
        exit(EXIT_FAILURE);
    }

    // Go daemon

    if (!flag_foreground) {
        goDaemon();
        nowDaemon();
    }

    const gid_t gid = Privsep_GetGroup(GROUPGLOBAL);
    if (gid == (gid_t) OS_INVALID) {
        merror_exit(USER_ERROR, "", GROUPGLOBAL, strerror(errno), errno);
    }

    wm_setGroupID(gid);

    if (wm_check() < 0) {
        minfo("No configuration defined. Exiting...");
        exit(EXIT_SUCCESS);
    }

    // Register cleanup function before CreatePID to avoid dangling PID files
    atexit(wm_cleanup);

    // Create PID file

    if (CreatePID(ARGV0, getpid()) < 0)
        merror_exit("Couldn't create PID file: (%s)", strerror(errno));

    // Initialize children pool
    wm_children_pool_init();
}

// Cleanup function, called on exiting.

void wm_cleanup()
{
    // Kill active child processes
    wm_kill_children();

    // Delete PID file

    if (DeletePID(ARGV0) < 0) {
        mdebug1("Couldn't delete PID file.");
    }
}

// Action on signal

void wm_signals_configure()
{
    // The self-pipe exists before any handler is installed, so wm_handler() always has a valid write end. pipe() and
    // fcntl() rather than pipe2(), which not every supported platform has.
    if (pipe(wm_shutdown_pipe) < 0) {
        merror_exit("Couldn't create the shutdown pipe: %s (%d)", strerror(errno), errno);
    }

    for (int i = 0; i < 2; i++) {
        const int fl = fcntl(wm_shutdown_pipe[i], F_GETFL);
        const int fd = fcntl(wm_shutdown_pipe[i], F_GETFD);

        if (fl < 0 || fcntl(wm_shutdown_pipe[i], F_SETFL, fl | O_NONBLOCK) < 0
            || fd < 0 || fcntl(wm_shutdown_pipe[i], F_SETFD, fd | FD_CLOEXEC) < 0) {
            merror_exit("Couldn't configure the shutdown pipe: %s (%d)", strerror(errno), errno);
        }
    }

    // The interrupted thread now resumes after the handler, so restart the calls it was blocked in (such as the
    // waitpid() of a running command) instead of failing them with EINTR.
    struct sigaction action = { .sa_handler = wm_handler, .sa_flags = SA_RESTART };
    sigemptyset(&action.sa_mask);

    sigaction(SIGTERM, &action, NULL);

    if (flag_foreground) {
        sigaction(SIGHUP, &action, NULL);
        sigaction(SIGINT, &action, NULL);
    }

    action.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &action, NULL);
}

/*
 * Async-signal-safe: it only stores into a sig_atomic_t variable and write()s one byte to the non-blocking self-pipe.
 * No mutex, logging, sleep, stop() or exit here: the shutdown runs on the main thread (wm_shutdown()).
 */
void wm_handler(int signum)
{
    const int saved_errno = errno;

    if (!wm_shutdown_signum) {
        wm_shutdown_signum = signum;
    }

    // A full pipe (EAGAIN) already holds a wake-up for the main thread.
    ssize_t r;
    do {
        r = write(wm_shutdown_pipe[1], "s", 1);
    } while (r < 0 && errno == EINTR);

    errno = saved_errno;
}

// Block until a shutdown signal has been received and return it. The signal is handed out once.

int wm_wait_shutdown_signal()
{
    bool pipe_ok = wm_shutdown_pipe[0] >= 0;

    while (pipe_ok) {
        struct pollfd pfd = { .fd = wm_shutdown_pipe[0], .events = POLLIN };
        const int rc = poll(&pfd, 1, -1);

        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            merror("Couldn't wait on the shutdown pipe: %s (%d)", strerror(errno), errno);
            break;
        }

        if (rc == 0) {
            continue;
        }

        if (!(pfd.revents & POLLIN)) {
            merror("Couldn't wait on the shutdown pipe: unexpected poll events (0x%x)", (unsigned int)pfd.revents);
            break;
        }

        // Drain every pending wake-up, so later signals only find an empty pipe.
        for (;;) {
            char buf[64];
            const ssize_t n = read(wm_shutdown_pipe[0], buf, sizeof(buf));

            if (n > 0) {
                continue;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                merror("Couldn't read the shutdown pipe: %s (%d)", strerror(errno), errno);
                pipe_ok = false;
            }
            break;
        }

        if (pipe_ok && wm_shutdown_signum && !wm_shutdown_returned) {
            wm_shutdown_returned = true;
            return wm_shutdown_signum;
        }
    }

    // Fallback without the pipe: poll the flag once per second.
    for (;;) {
        if (wm_shutdown_signum && !wm_shutdown_returned) {
            wm_shutdown_returned = true;
            return wm_shutdown_signum;
        }
        sleep(1);
    }
}

// Stop the modules and exit. Runs on the main thread, which holds no lock here. Returns only for an unknown signal.

void wm_shutdown(int signum)
{
    wmodule * cur_module;

    switch (signum) {
    case SIGHUP:
    case SIGINT:
    case SIGTERM:
        break;
    default:
        merror("unknown signal (%d)", signum);
        return;
    }

    mdebug2("Signal received: %d, handling.", signum);

    // We wait in case the modules haven't completed the initialization. Another shutdown signal can interrupt the
    // wait on this thread: resume it with the time left.
    struct timespec grace = { 1, 0 };
    while (nanosleep(&grace, &grace) < 0 && errno == EINTR) {}

    // For the moment only gracefull shutdown will be for syscollector, in the future
    // it will be modified for all wmodules, modifying the mainloop of each thread.
    minfo("Shutting down Wazuh modules.");
    for (cur_module = wmodules; cur_module && cur_module->context && cur_module->context->name; cur_module = cur_module->next) {
        if (cur_module->context->stop) {
            cur_module->context->stop(cur_module->data);
        }
    }

    exit(EXIT_SUCCESS);
}
