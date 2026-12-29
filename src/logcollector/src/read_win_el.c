/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "logcollector.h"
#include "state.h"

#ifdef WIN32

#include "utf8_winapi_wrapper.h"

#ifdef WAZUH_UNIT_TESTING
#include "../../unit_tests/wrappers/windows/eventlog_wrappers.h"
#endif

#define localtime_r(x, y) localtime_s(y, x)

#define BUFFER_SIZE 2048*256

/* Event logging local structure */
typedef struct _os_el {
    int time_of_last;
    char *name;

    EVENTLOGRECORD *er;
    HANDLE h;

    DWORD record;

} os_el;

/** Global variables **/

/* Maximum of 9 event log sources */
os_el el[9];
int el_last = 0;
void *vista_sec_id_hash = NULL;
void *dll_hash = NULL;


/* Start the event logging for each el */
int startEL(char *app, os_el *el)
{
    DWORD NumberOfRecords = 0;
    wchar_t *wide_app = auto_to_wide(app);

    /* Open the event log */
    el->h = OpenEventLogW(NULL, wide_app);
    os_free(wide_app);
    if (!el->h) {
        merror(EVTLOG_OPEN, app);
        return (-1);
    }

    el->name = app;
    if (GetOldestEventLogRecord(el->h, &el->record) == 0) {
        /* Unable to read oldest event log record */
        merror(EVTLOG_GETLAST, app);
        CloseEventLog(el->h);
        el->h = NULL;
        return (-1);
    }

    if (GetNumberOfEventLogRecords(el->h, &NumberOfRecords) == 0) {
        merror(EVTLOG_GETLAST, app);
        CloseEventLog(el->h);
        el->h = NULL;
        return (-1);
    }

    if (NumberOfRecords <= 0) {
        return (0);
    }

    return ((int)NumberOfRecords);
}

/* Returns a string that is a human readable datetime from an epoch int */
char *epoch_to_human(time_t epoch)
{
    static char buf[80];
    struct tm tm_result = { .tm_sec = 0 };

    localtime_r(&epoch, &tm_result);
    strftime(buf, sizeof(buf), "%Y %b %d %H:%M:%S", &tm_result);
    return (buf);
}

/* Returns a string related to the category id of the log */
char *el_getCategory(int category_id)
{
    char *cat;
    switch (category_id) {
        case EVENTLOG_ERROR_TYPE:
            cat = "ERROR";
            break;
        case EVENTLOG_WARNING_TYPE:
            cat = "WARNING";
            break;
        case EVENTLOG_INFORMATION_TYPE:
            cat = "INFORMATION";
            break;
        case EVENTLOG_AUDIT_SUCCESS:
            cat = "AUDIT_SUCCESS";
            break;
        case EVENTLOG_AUDIT_FAILURE:
            cat = "AUDIT_FAILURE";
            break;
        default:
            cat = "Unknown";
            break;
    }
    return (cat);
}

/* Returns the event. event must have room for MAX_PATH + 1 characters */
wchar_t *el_getEventDLL(char *evt_name, char *source, wchar_t *event)
{
    wchar_t *ret_str;
    HKEY key;
    DWORD ret;
    LONG result;
    char keyname[OS_SIZE_2048] = {'\0'};
    wchar_t *wide_keyname;
    char *skey = NULL;
    wchar_t *sval = NULL;

    snprintf(keyname, sizeof(keyname),
             "System\\CurrentControlSet\\Services\\EventLog\\%s\\%s",
             evt_name,
             source);

    /* Check if we have it in memory */
    ret_str = OSHash_Get(dll_hash, keyname + 42);
    if (ret_str) {
        return (ret_str);
    }

    /* Open Registry */
    wide_keyname = auto_to_wide(keyname);
    result = RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide_keyname, 0,
                           KEY_ALL_ACCESS, &key);
    os_free(wide_keyname);

    if (result != ERROR_SUCCESS) {
        return (NULL);
    }

    /* In bytes, unlike the size of the array */
    ret = (MAX_PATH - 1) * sizeof(wchar_t);
    if (RegQueryValueExW(key, L"EventMessageFile", NULL,
                         NULL, (LPBYTE)event, &ret) != ERROR_SUCCESS) {
        event[0] = L'\0';
        RegCloseKey(key);
        return (NULL);
    } else {
        /* Adding to memory */
        skey = strdup(keyname + 42);
        sval = wcsdup(event);

        if (skey != NULL && sval != NULL) {
            if (OSHash_Add(dll_hash, skey, sval) != 2) free(sval);
            free(skey);
        } else {
            merror(MEM_ERROR, errno, strerror(errno));
            if (skey != NULL) free(skey);
            if (sval != NULL) free(sval);
        }

        skey = NULL;
        sval = NULL;
    }

    RegCloseKey(key);
    return (event);
}

/* Converts to UTF-8, and frees, a message that FormatMessageW() allocated */
static char *el_messageToUTF8(LPWSTR message)
{
    char *utf8_message = wide_to_utf8(message);

    LocalFree(message);
    return (utf8_message);
}

/* Returns a descriptive message of the event - Vista only. The caller must free it */
char *el_vista_getMessage(int evt_id_int, LPWSTR *el_sstring)
{
    DWORD fm_flags = 0;
    LPWSTR message = NULL;
    char *desc_string;
    wchar_t *wide_desc;
    DWORD result;
    char evt_id[16];

    /* Flags for format event */
    fm_flags |= FORMAT_MESSAGE_FROM_STRING;
    fm_flags |= FORMAT_MESSAGE_ALLOCATE_BUFFER;
    fm_flags |= FORMAT_MESSAGE_ARGUMENT_ARRAY;

    /* Get descriptive message */
    evt_id[15] = '\0';
    snprintf(evt_id, 15, "%d", evt_id_int);

    desc_string = OSHash_Get(vista_sec_id_hash, evt_id);
    if (!desc_string) {
        return (NULL);
    }

    /* The descriptions file is encoded in UTF-8 */
    wide_desc = auto_to_wide(desc_string);
    if (!wide_desc) {
        return (NULL);
    }

    result = FormatMessageW(fm_flags, wide_desc, 0, 0,
                            (LPWSTR) &message, 0, (va_list *) el_sstring);
    os_free(wide_desc);

    if (!result) {
        return (NULL);
    }

    return (el_messageToUTF8(message));
}

/* Returns a descriptive message of the event. The caller must free it */
char *el_getMessage(EVENTLOGRECORD *er,  char *name,
                    char *source, LPWSTR *el_sstring)
{
    DWORD fm_flags = 0;
    wchar_t tmp_str[257] = {L'\0'};
    wchar_t event[MAX_PATH + 1] = {L'\0'};
    wchar_t *curr_str;
    wchar_t *next_str;
    LPWSTR message = NULL;

    HMODULE hevt;

    /* Flags for format event */
    fm_flags |= FORMAT_MESSAGE_FROM_HMODULE;
    fm_flags |= FORMAT_MESSAGE_ALLOCATE_BUFFER;
    fm_flags |= FORMAT_MESSAGE_ARGUMENT_ARRAY;

    /* Get the file name from the registry (stored on event) */
    if (!(curr_str = el_getEventDLL(name, source, event))) {
        return (NULL);
    }

    /* If our event has multiple libraries, try each one of them */
    while ((next_str = wcschr(curr_str, L';'))) {
        *next_str = L'\0';

        ExpandEnvironmentStringsW(curr_str, tmp_str, 255);

        /* Revert back old value */
        *next_str = L';';

        /* Load library */
        hevt = LoadLibraryExW(tmp_str, NULL,
                              DONT_RESOLVE_DLL_REFERENCES |
                              LOAD_LIBRARY_AS_DATAFILE);
        if (hevt) {
            if (!FormatMessageW(fm_flags, hevt, er->EventID, 0,
                                (LPWSTR) &message, 0, (va_list *) el_sstring)) {
                message = NULL;
            }
            FreeLibrary(hevt);

            /* If we have a message, we can return it */
            if (message) {
                return (el_messageToUTF8(message));
            }
        }

        curr_str = next_str + 1;
    }

    /* Get last value */
    ExpandEnvironmentStringsW(curr_str, tmp_str, 255);
    hevt = LoadLibraryExW(tmp_str, NULL,
                          DONT_RESOLVE_DLL_REFERENCES |
                          LOAD_LIBRARY_AS_DATAFILE);
    if (hevt) {
        int hr;
        if (hr = FormatMessageW(fm_flags, hevt, er->EventID,
                                0,
                                (LPWSTR) &message, 0, (va_list *) el_sstring), !hr) {
            message = NULL;
        }
        FreeLibrary(hevt);

        /* If we have a message, we can return it */
        if (message) {
            return (el_messageToUTF8(message));
        }
    }

    return (NULL);
}

/* Reads the event log */
void readel(os_el *el, int printit)
{
    DWORD _evtid = 65535;
    DWORD nstr;
    DWORD user_size;
    DWORD domain_size;
    DWORD read, needed;
    size_t el_string_len;
    size_t str_size;
    size_t header_len;
    int id;
    static int counter = 0;

    char mbuffer[BUFFER_SIZE + 1];
    LPWSTR sstr = NULL;

    char *utf8_str = NULL;
    char *category;
    LPWSTR wide_source;
    char *source;
    char *computer_name;
    char *descriptive_msg;
    const char *msg_body;

    wchar_t el_user[OS_FLSIZE + 1];
    wchar_t el_domain[OS_FLSIZE + 1];
    char *user;
    char *domain;
    char el_string[OS_MAXSTR + 1];
    char final_msg[OS_MAXSTR + 1];
    LPWSTR el_sstring[OS_FLSIZE + 1] = {0};

    /* Limits, in bytes, of the strings of an event put together and of the whole message */
    const size_t el_string_max = OS_MAXSTR - OS_SIZE_1024;
    const size_t final_msg_max = OS_MAXSTR - OS_LOG_HEADER - 2;

    /* er must point to the mbuffer */
    el->er = (EVENTLOGRECORD *) &mbuffer;

    /* Zero the values */
    el_string[OS_MAXSTR] = '\0';
    el_user[OS_FLSIZE] = L'\0';
    el_domain[OS_FLSIZE] = L'\0';
    final_msg[OS_MAXSTR] = '\0';

    /* Event log is not open */
    if (!el->h) {
        el->er = NULL;
        return;
    }

    /* Read the event log. The text of the records is UTF-16: the ANSI version of
     * this function loses the characters that the code page of the host lacks */
    while (ReadEventLogW(el->h,
                         EVENTLOG_FORWARDS_READ | EVENTLOG_SEQUENTIAL_READ,
                         0,
                         el->er, BUFFER_SIZE - 1, &read, &needed)) {
        if (!printit) {
            /* Set er to the beginning of the buffer */
            el->er = (EVENTLOGRECORD *)&mbuffer;
            continue;
        }


        while (read > 0) {
            /* We need to initialize every variable before the loop */
            category = el_getCategory(el->er->EventType);
            wide_source = (LPWSTR) ((LPBYTE) el->er + sizeof(EVENTLOGRECORD));
            source = wide_to_utf8(wide_source);
            computer_name = wide_to_utf8(wide_source + wcslen(wide_source) + 1);
            descriptive_msg = NULL;

            /* Get event id */
            id = (int)el->er->EventID & _evtid;

            /* Initialize domain/user size */
            user_size = 255;
            domain_size = 255;
            el_domain[0] = L'\0';
            el_user[0] = L'\0';

            /* We must have some description */
            if (el->er->NumStrings) {
                sstr = (LPWSTR)((LPBYTE)el->er + el->er->StringOffset);
                el_string[0] = '\0';
                el_string_len = 0;

                for (nstr = 0; nstr < el->er->NumStrings; nstr++) {
                    /* Each string is followed by a space, which must fit too */
                    if (el_string_len + 1 < el_string_max) {
                        utf8_str = wide_to_utf8(sstr);

                        if (utf8_str) {
                            str_size = w_utf8_truncate_len(utf8_str, el_string_max - el_string_len - 1);
                            memcpy(el_string + el_string_len, utf8_str, str_size);
                            el_string_len += str_size;
                            os_free(utf8_str);
                        }

                        el_string[el_string_len++] = ' ';
                        el_string[el_string_len] = '\0';
                    }

                    if (nstr <= 92) {
                        el_sstring[nstr] = sstr;
                        el_sstring[nstr + 1] = NULL;
                    }

                    sstr += wcslen(sstr) + 1;
                }

                /* Get a more descriptive message (if available) */
                if (strcmp(el->name, "Security") == 0) {
                    descriptive_msg = el_vista_getMessage(id, el_sstring);
                }

                else {
                    descriptive_msg = el_getMessage(el->er,
                                                    el->name,
                                                    source,
                                                    el_sstring);
                }

                if (descriptive_msg != NULL) {
                    /* format message */
                    win_format_event_string(descriptive_msg);
                }
            } else {
                strncpy(el_string, "(no message)", 128);
            }

            /* Get username */
            if (el->er->UserSidLength) {
                SID_NAME_USE account_type;
                if (!LookupAccountSidW(NULL,
                                       (SID *)((LPSTR)el->er +
                                               el->er->UserSidOffset),
                                       el_user,
                                       &user_size,
                                       el_domain,
                                       &domain_size,
                                       &account_type)) {
                    wcsncpy(el_user, L"(no user)", 255);
                    wcsncpy(el_domain, L"no domain", 255);
                }
            }

            else if (strcmp(el->name, "Security") == 0) {
                int uid_array_id = -1;

                switch (id) {
                    case 4624:
                        uid_array_id = 5;
                        break;
                    case 4634:
                        uid_array_id = 1;
                        break;
                    case 4647:
                        uid_array_id = 1;
                        break;
                    case 4769:
                        uid_array_id = 0;
                        break;
                }

                if ((uid_array_id >= 0) &&
                        el_sstring[uid_array_id] &&
                        el_sstring[uid_array_id + 1]) {
                    wcsncpy(el_user, el_sstring[uid_array_id], OS_FLSIZE);
                    wcsncpy(el_domain, el_sstring[uid_array_id + 1], OS_FLSIZE);
                } else {
                    wcsncpy(el_user, L"(no user)", 255);
                    wcsncpy(el_domain, L"no domain", 255);
                }
            }

            else {
                wcsncpy(el_user, L"(no user)", 255);
                wcsncpy(el_domain, L"no domain", 255);
            }

            if (printit) {
                DWORD _evtid = 65535;
                int id = (int)el->er->EventID & _evtid;

                user = wide_to_utf8(el_user);
                domain = wide_to_utf8(el_domain);

                snprintf(final_msg, final_msg_max + 1,
                         "%s WinEvtLog: %s: %s(%d): %s: %s: %s: %s: ",
                         epoch_to_human((int)el->er->TimeGenerated),
                         el->name,
                         category,
                         id,
                         source ? source : "",
                         user ? user : "",
                         domain ? domain : "",
                         computer_name ? computer_name : "");

                os_free(user);
                os_free(domain);

                /* Cut the message, if it does not fit, between two characters */
                msg_body = descriptive_msg != NULL ? descriptive_msg : el_string;
                header_len = strlen(final_msg);
                str_size = w_utf8_truncate_len(msg_body, final_msg_max - header_len);
                memcpy(final_msg + header_len, msg_body, str_size);
                final_msg[header_len + str_size] = '\0';

                w_logcollector_state_update_file(el->name, strlen(final_msg));

                if (SendMSG(logr_queue, final_msg, "WinEvtLog", LOCALFILE_MQ) < 0) {
                    merror(QUEUE_SEND);
                    w_logcollector_state_update_target(el->name, "agent", true);
                } else {
                    w_logcollector_state_update_target(el->name, "agent", false);
                }
            }

            os_free(descriptive_msg);
            os_free(source);
            os_free(computer_name);

            /* Change the point to the er */
            read -= el->er->Length;
            el->er = (EVENTLOGRECORD *)((LPBYTE) el->er + el->er->Length);
        }

        /* Set er to the beginning of the buffer */
        el->er = (EVENTLOGRECORD *)&mbuffer;
    }

    id = GetLastError();
    if (id == ERROR_HANDLE_EOF) {
        el->er = NULL;
        return;
    }

    /* Event log was cleared */
    else if (id == ERROR_EVENTLOG_FILE_CHANGED) {
        char msg_alert[512 + 1];
        msg_alert[512] = '\0';
        mwarn("Event log cleared: '%s'", el->name);

        /* Send message about cleared */
        snprintf(msg_alert, 512, "wazuh: Event log cleared: '%s'", el->name);
        SendMSG(logr_queue, msg_alert, "WinEvtLog", LOCALFILE_MQ);

        /* Close the event log and reopen */
        CloseEventLog(el->h);
        el->h = NULL;

        /* Reopen */
        if (startEL(el->name, el) < 0) {
            merror("Unable to reopen event log '%s'", el->name);
        }
    }


    /* Event log was closed and re-opened */
    else if (id == ERROR_INVALID_HANDLE) {
        mdebug1("The EventLog service has been restarted. Reconnecting to '%s' channel.", el->name);

        CloseEventLog(el->h);
        el->h = NULL;

        /* Reopen */
        if (startEL(el->name, el) < 0) {
            merror(
            "Could not subscribe for (%s) which returned (%d)",
            el->name,
            id);
        } else {
            counter = 0;
            minfo("'%s' channel has been reconnected succesfully.", el->name);
        }
    }

    else if (id == RPC_S_SERVER_UNAVAILABLE || id == RPC_S_UNKNOWN_IF) {
        /* Prevent message flooding when EventLog is stopped */
        el->er = NULL;
        if (counter == 0) {
            mwarn("The EventLog service is down. Unable to collect logs from its channels.");
            counter = 1;
        }
    }

    else {
        mdebug1("Error reading event log: %d", id);
    }
}

/* Read Windows Vista security description */
void win_read_vista_sec()
{
    char *p = NULL, *key = NULL, *desc = NULL;
    char buf[OS_MAXSTR + 1] = {'\0'};
    FILE *fp;

    /* Vista security */
    fp = wfopen("vista_sec.txt", "r");
    if (!fp) merror_exit("Unable to read vista security descriptions.");

    /* Creating the hash */
    vista_sec_id_hash = OSHash_Create();
    if (!vista_sec_id_hash) {
        fclose(fp);
        merror_exit("Unable to read vista security descriptions.");
    }

    /* Read the whole file and add it to memory */
    while (fgets(buf, OS_MAXSTR, fp) != NULL) {
        /* Get the last occurrence of \n */
        if ((p = strrchr(buf, '\n')) != NULL) {
            *p = '\0';
        }

        p = strchr(buf, ',');
        if (!p) {
            merror("Invalid entry on the Vista security description.");
            continue;
        }

        *p = '\0';
        p++;

        /* Remove whitespace */
        while (*p == ' ') {
            p++;
        }

        /* Allocate memory */
        key = strdup(buf);
        desc = strdup(p);

        if (!key || !desc) {
            merror("Invalid entry on the Vista security description.");
            if (key) free(key);
            if (desc) free(desc);
        } else {
            /* Insert on hash */
            if (OSHash_Add(vista_sec_id_hash, key, desc) != 2) free(desc);

            /* OSHash_Add() duplicates the key, but not the data */
            free(key);
        }

        /* Reset pointer addresses before using strdup() again */
        /* The hash will keep the needed memory references */
        key = NULL;
        desc = NULL;
    }

    fclose(fp);
}

/* Start the event logging for windows */
void win_startel(char *evt_log)
{
    int entries_count = 0;

    /* Maximum size */
    if (el_last == 9) {
        merror(EVTLOG_DUP, evt_log);
        return;
    }

    /* Create the DLL hash */
    if (!dll_hash) {
        dll_hash = OSHash_Create();
        if (!dll_hash) {
            merror("Unable to create DLL hash.");
        }
    }

    w_logcollector_state_add_file(evt_log);
    w_logcollector_state_add_target(evt_log, "agent");

    /* Start event log -- going to last available record */
    if (entries_count = startEL(evt_log, &el[el_last]), entries_count < 0) {
        merror(INV_EVTLOG, evt_log);
        return;
    } else {
        readel(&el[el_last], 0);
    }
    el_last++;
}

/* Read the event logging for windows */
void win_readel()
{
    int i = 0;

    /* Sleep plus 2 seconds before reading again */
    Sleep(2000);

    for (; i < el_last; i++) {
        readel(&el[i], 1);
    }
}

#endif
