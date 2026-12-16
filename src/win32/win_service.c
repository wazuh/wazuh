/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifdef WIN32

#include "shared.h"
#include "os_win.h"
#include <winsvc.h>
#include "syscheckd/src/db/include/db.h"
#include "dll_load_notify.h"
#ifdef OSSECHIDS
#include "execd.h"
#endif
#ifndef ARGV0
#define ARGV0 "wazuh-agent"
#endif

#ifdef WAZUH_UNIT_TESTING
#include "unit_tests/wrappers/windows/winsvc_wrappers.h"
#include "unit_tests/wrappers/windows/fileapi_wrappers.h"
#include "unit_tests/wrappers/windows/synchapi_wrappers.h"
#include "unit_tests/wrappers/windows/errhandlingapi_wrappers.h"
#endif

/**************************************************************************************
    WARNING: all the logging functions of this file must use the plain_ variant
    to avoid calling any external library that could be loaded before the signature
    verification can be executed in local_start.
**************************************************************************************/

static LPTSTR g_lpszServiceName        = "WazuhSvc";
static LPTSTR g_lpszServiceDisplayName = "Wazuh";
static LPTSTR g_lpszServiceDescription = "Wazuh Windows Agent";

static SERVICE_STATUS          ossecServiceStatus;
static SERVICE_STATUS_HANDLE   ossecServiceStatusHandle;

#ifdef OSSECHIDS
// Set when the service is told that the system is shutting down. It is written by the control handler and read by
// os_WinMain once the dispatcher returns, and by any thread that hits a fatal error, so it is only accessed with
// interlocked operations.
static volatile LONG host_shutting_down = 0;

static bool is_host_shutting_down(void)
{
    return InterlockedCompareExchange(&host_shutting_down, 0, 0) != 0;
}
#endif

void WINAPI OssecServiceStart (DWORD argc, LPTSTR *argv);
void wm_kill_children();
extern void stop_wmodules();
extern void wm_lifecycle_lock_init(void);

/* Reports shutdown progress to the SCM so a slow stop_wmodules() (module
 * joins, each up to their own budget) doesn't read as hung (issue 38428,
 * defect #7). No-op before RegisterServiceCtrlHandler() has succeeded. */
void report_stop_progress(DWORD checkpoint, DWORD wait_hint_ms)
{
    if (!ossecServiceStatusHandle) {
        return;
    }

    ossecServiceStatus.dwCheckPoint = checkpoint;
    ossecServiceStatus.dwWaitHint = wait_hint_ms;
    SetServiceStatus(ossecServiceStatusHandle, &ossecServiceStatus);
}

/* Start the agent service */
int os_start_service()
{
    int rc = 0;
    SC_HANDLE schSCManager, schService;

    /* Start the database */
    schSCManager = OpenSCManager(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (schSCManager) {
        schService = OpenService(schSCManager, g_lpszServiceName,
                                 SC_MANAGER_ALL_ACCESS);
        if (schService) {
            if (StartService(schService, 0, NULL)) {
                rc = 1;
            } else {
                if (GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) {
                    rc = -1;
                }
            }

            CloseServiceHandle(schService);
        }

        CloseServiceHandle(schSCManager);
    }

    return (rc);
}

/* Stop the agent service */
int os_stop_service()
{
    int rc = 0;
    SC_HANDLE schSCManager, schService;

    /* Stop the service database */
    schSCManager = OpenSCManager(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (schSCManager) {
        schService = OpenService(schSCManager, g_lpszServiceName,
                                 SC_MANAGER_ALL_ACCESS);
        if (schService) {
            SERVICE_STATUS lpServiceStatus;

            if (ControlService(schService, SERVICE_CONTROL_STOP, &lpServiceStatus)) {
                rc = 1;
            }
            else if (GetLastError() == ERROR_SERVICE_NOT_ACTIVE) {
                rc = -1; /* already stopped — not a real error */
            }
            else if (GetLastError() == ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
                rc = -1; /* already stopping — wait and restart normally */
            }
            else {
                plain_mdebug1("os_stop_service(): ControlService failed (error %lu).", GetLastError());
            }

            CloseServiceHandle(schService);
        }

        CloseServiceHandle(schSCManager);
    }

    /*
    * Sleep for a short period of time to avoid possible race-conditions with
    * newer instances of wazuh-agent.
    */
    if (rc == 1 || rc == -1) {
        Sleep(300);
    }

    return (rc);
}

/* Check if the agent service is running, or in any state other
 * than fully stopped.
 *
 * Returns 1 if the service exists and is anything other than SERVICE_STOPPED
 * (this includes SERVICE_STOP_PENDING/SERVICE_START_PENDING/etc.), or 0 if
 * it's stopped or doesn't exist.
 *
 * Before issue 38428's fix this only returned 1 for SERVICE_RUNNING, which
 * made the "wait for the old process to actually die" loop in win_agent.c's
 * service-restart give up the instant the SCM reported SERVICE_STOP_PENDING
 * -- long before stop_wmodules() had actually finished -- so the new process
 * started up over the still-shutting-down old one. */
int CheckServiceRunning()
{
    int rc = 0;
    SC_HANDLE schSCManager, schService;

    /* Check service status */
    schSCManager = OpenSCManager(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (schSCManager) {
        schService = OpenService(schSCManager, g_lpszServiceName,
                                 SC_MANAGER_ALL_ACCESS);
        if (schService) {
            /* Check status */
            SERVICE_STATUS lpServiceStatus;

            if (QueryServiceStatus(schService, &lpServiceStatus)) {
                if (lpServiceStatus.dwCurrentState != SERVICE_STOPPED) {
                    rc = 1;
                }
            }
            CloseServiceHandle(schService);
        }

        CloseServiceHandle(schSCManager);
    }

    return (rc);
}

/* Takes the lock that serializes service-restart invocations: tmp\service-restart.lock, opened with no
 * sharing, so it is held exactly as long as the process that opened it and released by the system if
 * that process dies. The file is left in place: deleting it on close would leave it delete-pending while
 * another handle (an antivirus scan) stays open, and an open in that window fails with
 * ERROR_ACCESS_DENIED instead of ERROR_SHARING_VIOLATION. Only Administrators and SYSTEM can create or open files in tmp\
 * (SetWazuhPermissions), so no other account can hold it -- unlike a named object, whose name any
 * account can take first.
 *
 * Retries every 500 ms while another restart holds it. Returns the handle, or INVALID_HANDLE_VALUE with
 * *timed_out set if it was still held after wait_ms, or INVALID_HANDLE_VALUE with *timed_out clear (and
 * the error in GetLastError()) if it could not be opened for any other reason. */
HANDLE acquire_restart_lock(DWORD wait_ms, int *timed_out)
{
    const DWORD retryMs = 500;
    DWORD waited = 0;

    *timed_out = 0;

    for (;;) {
        HANDLE lock = CreateFile("tmp\\service-restart.lock", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL, NULL);

        if (lock != INVALID_HANDLE_VALUE || GetLastError() != ERROR_SHARING_VIOLATION) {
            return lock;
        }

        if (waited >= wait_ms) {
            *timed_out = 1;
            return INVALID_HANDLE_VALUE;
        }

        Sleep(retryMs);
        waited += retryMs;
    }
}

/* Install the agent service */
int InstallService(char *path)
{
    int ret;
    SC_HANDLE schSCManager, schService;
    LPCTSTR lpszBinaryPathName = NULL;
    SERVICE_DESCRIPTION sdBuf;

    /* Uninstall service (if it exists) */
    if (!UninstallService()) {
        plain_merror("Failure running UninstallService().");
        return (0);
    }

    /* Executable path -- it must be called with the full path */
    lpszBinaryPathName = path;

    /* Opening the service database */
    schSCManager = OpenSCManager(NULL, NULL, SC_MANAGER_ALL_ACCESS);

    if (schSCManager == NULL) {
        goto install_error;
    }

    /* Create the service */
    schService = CreateService(schSCManager,
                               g_lpszServiceName,
                               g_lpszServiceDisplayName,
                               SERVICE_ALL_ACCESS,
                               SERVICE_WIN32_OWN_PROCESS,
                               SERVICE_AUTO_START,
                               SERVICE_ERROR_NORMAL,
                               lpszBinaryPathName,
                               NULL, NULL, NULL, NULL, NULL);

    if (schService == NULL) {
        CloseServiceHandle(schSCManager);
        goto install_error;
    }

    /* Set description */
    sdBuf.lpDescription = g_lpszServiceDescription;
    ret = ChangeServiceConfig2(schService, SERVICE_CONFIG_DESCRIPTION, &sdBuf);

    CloseServiceHandle(schService);
    CloseServiceHandle(schSCManager);

    /* Check for errors */
    if (!ret) {
        goto install_error;
    }

    plain_minfo("Successfully added to the service database.");
    return (1);

install_error: {
        char local_msg[1025];
        LPVOID lpMsgBuf;

        memset(local_msg, 0, 1025);

        FormatMessage( FORMAT_MESSAGE_ALLOCATE_BUFFER |
                       FORMAT_MESSAGE_FROM_SYSTEM |
                       FORMAT_MESSAGE_IGNORE_INSERTS,
                       NULL,
                       GetLastError(),
                       MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                       (LPTSTR) &lpMsgBuf,
                       0,
                       NULL);

        plain_merror("Unable to create service entry: %s", (LPCTSTR)lpMsgBuf);
        return (0);
    }
}

/* Uninstall the agent service */
int UninstallService()
{
    int ret;
    int rc = 0;
    SC_HANDLE schSCManager, schService;
    SERVICE_STATUS lpServiceStatus;

    /* Remove from the service database */
    schSCManager = OpenSCManager(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (schSCManager) {
        schService = OpenService(schSCManager, g_lpszServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
        if (schService) {
            /* Query the raw state directly instead of CheckServiceRunning(): that
             * helper now treats anything but SERVICE_STOPPED as "running" (issue
             * 38428, to fix the restart-wait loop giving up too early), but here a
             * SERVICE_STOP_PENDING service can't accept a fresh SERVICE_CONTROL_STOP
             * -- ControlService() would fail with ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
             * skipping DeleteService() below and reporting the whole uninstall as
             * failed even though the service was already on its way out. */
            SERVICE_STATUS currentStatus;
            BOOL queried = QueryServiceStatus(schService, &currentStatus);
            DWORD currentState = queried ? currentStatus.dwCurrentState : SERVICE_RUNNING;

            if (queried && currentState == SERVICE_STOPPED) {
                plain_minfo("Found (%s) service is not running.", g_lpszServiceName);
                ret = 1;
            } else if (queried && currentState == SERVICE_STOP_PENDING) {
                plain_minfo("Found (%s) service is already stopping; waiting for it to finish.", g_lpszServiceName);

                const DWORD stopWaitTimeoutMs = 45000;
                DWORD waitStart = GetTickCount();
                DWORD lastCheckPoint = currentStatus.dwCheckPoint;
                ret = 1;

                while (QueryServiceStatus(schService, &currentStatus) && currentStatus.dwCurrentState != SERVICE_STOPPED) {
                    // A stop that keeps reporting progress (say, reverting many active responses) is not hung
                    if (currentStatus.dwCheckPoint != lastCheckPoint) {
                        lastCheckPoint = currentStatus.dwCheckPoint;
                        waitStart = GetTickCount();
                    }
                    if (GetTickCount() - waitStart > stopWaitTimeoutMs) {
                        plain_merror("Failure waiting for (%s) to finish stopping before removing it.", g_lpszServiceName);
                        ret = 0;
                        break;
                    }
                    Sleep(500);
                }
            } else {
                plain_minfo("Found (%s) service is running going to try and stop it.", g_lpszServiceName);
                ret = ControlService(schService, SERVICE_CONTROL_STOP, &lpServiceStatus);
                if (!ret) {
                    plain_merror("Failure stopping service (%s) before removing it (%ld).", g_lpszServiceName, GetLastError());
                } else {
                    plain_minfo("Successfully stopped (%s).", g_lpszServiceName);
                }
            }

            if (ret && DeleteService(schService)) {
                plain_minfo("Successfully removed (%s) from the service database.", g_lpszServiceName);
                rc = 1;
            }
            CloseServiceHandle(schService);
        } else {
            plain_minfo("Service does not exist (%s) nothing to remove.", g_lpszServiceName);
            rc = 1;
        }
        CloseServiceHandle(schSCManager);
    }

    if (!rc) {
        plain_merror("Failure removing (%s) from the service database.", g_lpszServiceName);
    }

    return (rc);
}

#ifdef OSSECHIDS
/* Before each active response the stop reverts: each runs an executable (netsh for block-ip), so a stop
 * with many of them still reads as making progress */
static void report_execd_stop_progress(void)
{
    report_stop_progress(ossecServiceStatus.dwCheckPoint + 1, EXECD_STOP_STEP_HINT_MS);
}
#endif

/* "Signal" handler */
VOID WINAPI OssecServiceCtrlHandler(DWORD dwOpcode)
{
    /* Re-entry guard: merror_exit() calls WinSetError() which re-enters this
     * handler. Without the guard the second pass runs stop_wmodules a second
     * time on top of the first, racing the SCM transitions. */
    static volatile LONG stop_in_progress = 0;

    if (ossecServiceStatusHandle) {
        switch (dwOpcode) {
#ifdef OSSECHIDS
            case SERVICE_CONTROL_SHUTDOWN:
                // The system is shutting down. Other services such as the Cryptographic Services stop from now on, so
                // the signature checks of modules loaded meanwhile cannot be completed and must not be reported as
                // tampering.
                dll_verification_notify_stopping();

                // The agent keeps the previous behavior and is terminated by the system, without its exit process.
                // It reports itself as stopped right away, because the system waits for every service that accepts
                // this control to stop, up to WaitToKillServiceTimeout, before it goes on with the shutdown.
                InterlockedExchange(&host_shutting_down, 1);
                ossecServiceStatus.dwWin32ExitCode          = 0;
                ossecServiceStatus.dwCheckPoint             = 0;
                ossecServiceStatus.dwWaitHint               = 0;
                ossecServiceStatus.dwCurrentState           = SERVICE_STOPPED;
                SetServiceStatus (ossecServiceStatusHandle, &ossecServiceStatus);
                break;
#endif
            case SERVICE_CONTROL_STOP:
                if (InterlockedCompareExchange(&stop_in_progress, 1, 0) != 0) {
                    return;
                }

#ifdef OSSECHIDS
                dll_verification_notify_stopping();
#endif
                ossecServiceStatus.dwWin32ExitCode          = 0;
                ossecServiceStatus.dwCheckPoint             = 0;
                /* The stop path below blocks: wm_kill_children(), stop_wmodules() and the FIM
                 * database teardown (FIM_TEARDOWN_BUDGET_MS). The wait hint provides a best-effort
                 * estimate to the SCM covering teardown and module shutdowns. */
                ossecServiceStatus.dwWaitHint               = FIM_TEARDOWN_BUDGET_MS + 10000;

                plain_minfo("Received exit signal. Starting exit process.");
#ifdef OSSECHIDS
                ossecServiceStatus.dwCurrentState           = SERVICE_STOP_PENDING;
                SetServiceStatus (ossecServiceStatusHandle, &ossecServiceStatus);
                plain_minfo("Set pending exit signal.");

                is_fim_shutdown = true;
                // Kill children processes spawned by modules, only in wazuh-agent
                wm_kill_children();
                stop_wmodules();
                // stop_wmodules()'s own join loop (win_utils.c) drives dwWaitHint down to a few
                // seconds at a time via report_stop_progress() -- appropriate while it's still
                // actively reporting every couple of seconds, but fim_db_teardown() below has no
                // progress reporting of its own and can run up to FIM_TEARDOWN_BUDGET_MS. Without
                // re-widening the hint here first, the SCM would only be covered for the last few
                // seconds stop_wmodules() reported, not this next phase (issue 38428).
                report_stop_progress(ossecServiceStatus.dwCheckPoint + 1, FIM_TEARDOWN_BUDGET_MS + 5000);
                fim_db_teardown();

                // Active responses are reverted (or recorded, with revert_on_stop disabled) before the service
                // reports itself stopped: a restart would otherwise start a new agent that resumes the
                // responses this one is still reverting.
                report_stop_progress(ossecServiceStatus.dwCheckPoint + 1, (EXECD_STOP_APPLY_WAIT + 30) * 1000);
                ExecdServiceStop(report_execd_stop_progress);
#endif
                // report_stop_progress() (called from stop_wmodules()'s join loop, above)
                // leaves dwCheckPoint/dwWaitHint at whatever it last wrote to signal an
                // in-progress stop; a terminal state has no pending operation left to
                // report, so both must go back to zero here rather than being left stale
                // (issue 38428).
                ossecServiceStatus.dwCurrentState           = SERVICE_STOPPED;
                ossecServiceStatus.dwCheckPoint              = 0;
                ossecServiceStatus.dwWaitHint                = 0;
                SetServiceStatus (ossecServiceStatusHandle, &ossecServiceStatus);
                plain_minfo("Exit completed successfully.");
                break;
        }
    }
}

/* Set the error code in the service */
void WinSetError()
{
#ifdef OSSECHIDS
    // The service already reported itself as stopped when the system began shutting down, and the system terminates
    // the process at the end of the shutdown. Running the stop sequence now would report the status again to the
    // service control manager after SERVICE_STOPPED, and the caller would then exit with the modules still running, so
    // the thread that hit the error waits for that termination instead.
    if (is_host_shutting_down()) {
        Sleep(INFINITE);
    }
#endif
    OssecServiceCtrlHandler(SERVICE_CONTROL_STOP);
}

/* Initialize the agent service dispatcher */
int os_WinMain(__attribute__((unused)) int argc, __attribute__((unused)) char **argv)
{
    SERVICE_TABLE_ENTRY   steDispatchTable[] = {
        { g_lpszServiceName, OssecServiceStart },
        { NULL,       NULL                     }
    };

    if (!StartServiceCtrlDispatcher(steDispatchTable)) {
        plain_minfo("Unable to set service information.");
        return (1);
    }

#ifdef OSSECHIDS
    // The dispatcher returns once the service reports itself as stopped. On a system shutdown the modules are still
    // running, and returning from main would run the process exit handlers under them, so wait for the system to
    // terminate the process instead.
    if (is_host_shutting_down()) {
        Sleep(INFINITE);
    }
#endif

    return (1);
}

/* Start OSSEC service */
void WINAPI OssecServiceStart (__attribute__((unused)) DWORD argc, __attribute__((unused)) LPTSTR *argv)
{
#ifdef OSSECHIDS
    /* Must run before RegisterServiceCtrlHandler() below: from that point on,
     * the SCM can invoke OssecServiceCtrlHandler() -> stop_wmodules(), which
     * takes wm_lifecycle_lock (issue 38428). wm_lifecycle_lock_init() is only
     * defined in win_utils.c (win32_common), which this file is also compiled
     * without (win32_service_rk, for the setup/UI tools) -- so this call must
     * stay inside the same OSSECHIDS guard as stop_wmodules()/local_start(). */
    wm_lifecycle_lock_init();
#endif

    ossecServiceStatus.dwServiceType            = SERVICE_WIN32;
    ossecServiceStatus.dwCurrentState           = SERVICE_START_PENDING;
#ifdef OSSECHIDS
    ossecServiceStatus.dwControlsAccepted       = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
#else
    ossecServiceStatus.dwControlsAccepted       = SERVICE_ACCEPT_STOP;
#endif
    ossecServiceStatus.dwWin32ExitCode          = 0;
    ossecServiceStatus.dwServiceSpecificExitCode = 0;
    ossecServiceStatus.dwCheckPoint             = 0;
    ossecServiceStatus.dwWaitHint               = 0;

    ossecServiceStatusHandle =
        RegisterServiceCtrlHandler(g_lpszServiceName,
                                   OssecServiceCtrlHandler);

    if (ossecServiceStatusHandle == (SERVICE_STATUS_HANDLE)0) {
        plain_minfo("RegisterServiceCtrlHandler failed.");
        return;
    }

    ossecServiceStatus.dwCurrentState = SERVICE_RUNNING;
    ossecServiceStatus.dwCheckPoint = 0;
    ossecServiceStatus.dwWaitHint = 0;

    if (!SetServiceStatus(ossecServiceStatusHandle, &ossecServiceStatus)) {
        plain_minfo("SetServiceStatus error.");
        return;
    }

#ifdef OSSECHIDS
    /* Start process */
    local_start();
#endif
}

#endif /* WIN32 */
