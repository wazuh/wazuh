/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifdef WIN32
#ifdef EVENTCHANNEL_SUPPORT

/* Saying we are on Vista in order to have the API */
#define _WIN32_WINNT 0x0600

/* Using Secure APIs */
#define MINGW_HAS_SECURE_API 1

/* Bookmarks directory */
#define BOOKMARKS_DIR "bookmarks"
#define EVENT_CHANNEL_LOCATION "EventChannel"
/* SendMSGAction prepends a one-byte queue ID, two colons and the location. */
#define EVENT_CHANNEL_BUFFER_SIZE (OS_MAXSTR - (sizeof("x:" EVENT_CHANNEL_LOCATION ":") - 1))

/* Logging levels */
#define WINEVENT_AUDIT		0
#define WINEVENT_CRITICAL	1
#define WINEVENT_ERROR		2
#define WINEVENT_WARNING	3
#define WINEVENT_INFORMATION	4
#define WINEVENT_VERBOSE	5

/* Audit types */
#define WINEVENT_AUDIT_FAILURE 0x10000000000000LL
#define WINEVENT_AUDIT_SUCCESS 0x20000000000000LL

#include "shared.h"
#include "logcollector.h"
#include "state.h"

#include <stdint.h>
#include <winevt.h>
#include <sec_api/stdlib_s.h>
#include <winerror.h>
#include <sddl.h>

#ifdef WAZUH_UNIT_TESTING
#include "../unit_tests/wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../unit_tests/wrappers/windows/errhandlingapi_wrappers.h"
#include "../unit_tests/wrappers/windows/winbase_wrappers.h"
/* FormatMessage is mocked, but ConvertStringSidToSidA returns a real allocation. */
#undef LocalFree
#include "../unit_tests/wrappers/windows/winevt_wrappers.h"

// Remove static qualifier when unit testing
#define STATIC
#else
#define STATIC static
#endif

typedef struct _os_event {
    char *name;
    unsigned int id;
    char *source;
    SID *uid;
    char *user;
    char *domain;
    char *computer;
    char *message;
    ULONGLONG time_created;
    char *timestamp;
    int64_t keywords;
    int64_t level;
    char *category;
} os_event;

typedef struct _os_channel {
    char *evt_log;
    char *bookmark_name;
    char bookmark_enabled;
    char bookmark_filename[OS_MAXSTR];
    char *query;
    int reconnect_time;
    EVT_HANDLE subscription;
} os_channel;

STATIC char *get_message(EVT_HANDLE evt, LPCWSTR provider_name, DWORD flags);
STATIC EVT_HANDLE read_bookmark(os_channel *channel);

typedef struct {
    const char *start;
    size_t length;
} xml_span;

/* EvtRender supplies the XML. Keep byte spans rather than reserializing the
 * event, so namespaces, attributes and unrelated fields stay untouched. */
static const char *skip_attributes(const char *p, xml_span *name)
{
    const char *space = " \t\r\n";
    while (*p != '>' && *p != '/') {
        if (!isspace((unsigned char)*p)) {
            return NULL;
        }
        p += strspn(p, space);
        if (*p == '>' || *p == '/') {
            break;
        }
        const char *key = p;
        size_t length = strcspn(p, " \t\r\n=<>/");
        p += length;
        p += strspn(p, space);
        if (!length || *p++ != '=') {
            return NULL;
        }
        p += strspn(p, space);
        char quote = *p++;
        if (quote != '\'' && quote != '"') {
            return NULL;
        }
        const char *end = strchr(p, quote);
        if (!end) {
            return NULL;
        }
        if (name && length == 4 && !strncmp(key, "Name", length)) {
            if (name->start) {
                return NULL;
            }
            *name = (xml_span){p, end - p};
        }
        p = end + 1;
    }
    return p;
}

static bool find_member_fields(const char *xml, xml_span *name, xml_span *sid)
{
    const char *p;
    if (strncmp(xml, "<Event", 6) || !(p = skip_attributes(xml + 6, NULL)) || *p != '>') {
        return false;
    }
    p += 1 + strspn(p + 1, " \t\r\n");
    if (!strncmp(p, "<System>", 8)) {
        if (!(p = strstr(p + 8, "</System>"))) {
            return false;
        }
        p += strlen("</System>");
        p += strspn(p, " \t\r\n");
    }
    if (strncmp(p, "<EventData", 10) || !(p = skip_attributes(p + 10, NULL)) || *p != '>') {
        return false;
    }
    ++p;
    for (;;) {
        p += strspn(p, " \t\r\n");
        if (!strncmp(p, "</EventData>", 12)) {
            return name->start && sid->start;
        }
        xml_span field = {0};
        if (strncmp(p, "<Data", 5) || !(p = skip_attributes(p + 5, &field))) {
            return false;
        }
        xml_span value;
        if (!strncmp(p, "/>", 2)) {
            value = (xml_span){p, 0};
            p += 2;
        } else {
            if (*p++ != '>') {
                return false;
            }
            const char *end = strchr(p, '<');
            if (!end || strncmp(end, "</Data>", 7)) {
                return false;
            }
            value = (xml_span){p, end - p};
            p = end + 7;
        }
        if (field.length == 10 && !strncmp(field.start, "MemberName", 10)) {
            if (name->start) {
                return false;
            }
            *name = value;
        } else if (field.length == 9 && !strncmp(field.start, "MemberSid", 9)) {
            if (sid->start) {
                return false;
            }
            *sid = value;
        }
    }
}

static void append_xml_text(buffer_t *out, const char *text)
{
    for (; *text; ++text) {
        switch (*text) {
            case '&': buffer_push(out, "&amp;", 5); break;
            case '<': buffer_push(out, "&lt;", 4); break;
            case '>': buffer_push(out, "&gt;", 4); break;
            default:
                if ((unsigned char)*text < 0x20 ||
                    !strncmp(text, "\xef\xbf\xbe", 3) || !strncmp(text, "\xef\xbf\xbf", 3)) {
                    out->status = false;
                    return;
                }
                buffer_push(out, text, 1);
        }
    }
}

static char *enrich_member_name(const char *xml)
{
    xml_span name = {0}, sid = {0};
    char sid_text[256];
    PSID binary_sid;
    SID_NAME_USE type;
    char *account = NULL, *domain = NULL;
    buffer_t out = {.size = EVENT_CHANNEL_BUFFER_SIZE, .status = true};

    if (!strstr(xml, "MemberName") || !find_member_fields(xml, &name, &sid) ||
        (name.length && !(name.length == 1 && *name.start == '-')) ||
        sid.length < 3 || sid.length >= sizeof(sid_text) || strncmp(sid.start, "S-", 2)) {
        return NULL;
    }
    memcpy(sid_text, sid.start, sid.length);
    sid_text[sid.length] = '\0';
    if (!ConvertStringSidToSidA(sid_text, &binary_sid)) {
        return NULL;
    }
    if (utf8_LookupAccountSid(NULL, binary_sid, &account, NULL, &domain, NULL, &type) &&
        account && *account && domain && (out.data = malloc(out.size))) {
        buffer_push(&out, xml, name.start - xml);
        bool self_closing = *name.start == '/';
        if (self_closing) {
            buffer_push(&out, ">", 1);
        }
        if (*domain) {
            append_xml_text(&out, domain);
            buffer_push(&out, "\\", 1);
        }
        append_xml_text(&out, account);
        if (self_closing) {
            buffer_push(&out, "</Data>", 7);
        }
        const char *suffix = name.start + (self_closing ? 2 : name.length);
        buffer_push(&out, suffix, strlen(suffix));
        if (out.status) {
            out.data[out.used] = '\0';
        } else {
            os_free(out.data);
        }
    }
    LocalFree(binary_sid);
    os_free(domain);
    os_free(account);
    return out.data;
}

static char *serialize_event(cJSON *metadata, const char *xml)
{
    if (!cJSON_AddStringToObject(metadata, "Event", xml)) {
        return NULL;
    }
    char *message = cJSON_PrintUnformatted(metadata);
    cJSON_DeleteItemFromObject(metadata, "Event");
    return message;
}

STATIC char *format_channel_event(cJSON *metadata, const char *channel, const char *xml)
{
    char *enriched = !_stricmp(channel, "Security") ? enrich_member_name(xml) : NULL;
    if (enriched) {
        char *message = serialize_event(metadata, enriched);
        os_free(enriched);
        /* 4.x sends the escaped XML and the optional publisher message together. */
        if (message && strlen(message) < EVENT_CHANNEL_BUFFER_SIZE) {
            return message;
        }
        os_free(message);
    }
    return serialize_event(metadata, xml);
}

wchar_t *convert_unix_string(char *string)
{
    wchar_t *dest = NULL;
    size_t size = 0;
    int result = 0;

    if (string == NULL) {
        return (NULL);
    }

    /* Determine size required */
    size = MultiByteToWideChar(CP_UTF8,
                               MB_ERR_INVALID_CHARS,
                               string,
                               -1,
                               NULL,
                               0);

    if (size == 0) {
        merror(
            "Could not MultiByteToWideChar() when determining size which returned (%lu)",
            GetLastError());
        return (NULL);
    }

    if ((dest = calloc(size, sizeof(wchar_t))) == NULL) {
        merror(
            "Could not calloc() memory for MultiByteToWideChar() which returned [(%d)-(%s)]",
            errno,
            strerror(errno));
        return (NULL);
    }

    result = MultiByteToWideChar(CP_UTF8,
                                 MB_ERR_INVALID_CHARS,
                                 string,
                                 -1,
                                 dest,
                                 size);

    if (result == 0) {
        merror(
            "Could not MultiByteToWideChar() which returned (%lu)",
            GetLastError());
        free(dest);
        return (NULL);
    }

    return (dest);
}

STATIC char *get_message(EVT_HANDLE evt, LPCWSTR provider_name, DWORD flags)
{
    char *message = NULL;
    EVT_HANDLE publisher = NULL;
    DWORD size = 0;
    wchar_t *buffer = NULL;
    int result = 0;
    DWORD lastError;

    publisher = EvtOpenPublisherMetadata(NULL,
                                         provider_name,
                                         NULL,
                                         0,
                                         0);
    if (publisher == NULL) {
        LSTATUS err = GetLastError();
        char error_msg[OS_SIZE_1024];
        memset(error_msg, 0, OS_SIZE_1024);
        FormatMessage(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS
                | FORMAT_MESSAGE_MAX_WIDTH_MASK,
                NULL, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                (LPTSTR) &error_msg, OS_SIZE_1024, NULL);

        mdebug1(
            "Could not EvtOpenPublisherMetadata() with flags (%lu) which returned (%lu): %s",
            flags,
            err,
            error_msg);
        goto cleanup;
    }

    /* Make initial call to determine buffer size */
    result = EvtFormatMessage(publisher,
                              evt,
                              0,
                              0,
                              NULL,
                              flags,
                              0,
                              NULL,
                              &size);

    if (result) {
        // We expect failure here because the buffer is null
        merror(
            "Could not EvtFormatMessage() to determine buffer size with flags (%lu): unexpected result",
            flags);
        goto cleanup;
    }

    lastError = GetLastError();

    switch (lastError) {
    case ERROR_INSUFFICIENT_BUFFER:             // 122
        // Expected case
        break;

    case ERROR_EVT_MESSAGE_NOT_FOUND:           // 15027
    case ERROR_EVT_MESSAGE_LOCALE_NOT_FOUND:    // 15033
         mdebug1(
            "Could not EvtFormatMessage() to determine buffer size with flags (%lu) which returned (%lu)",
            flags,
            lastError);
        goto cleanup;

    default:
        merror(
            "Could not EvtFormatMessage() to determine buffer size with flags (%lu) which returned (%lu)",
            flags,
            lastError);
        goto cleanup;
    }

    /* Increase buffer size by one due to the difference in the size count between EvtFormatMessage() and
       WideCharToMultiByte() */
    size += 1;
    if ((buffer = calloc(size, sizeof(wchar_t))) == NULL) {
        merror(
            "Could not calloc() memory which returned [(%d)-(%s)]",
            errno,
            strerror(errno));
        goto cleanup;
    }

    result = EvtFormatMessage(publisher,
                              evt,
                              0,
                              0,
                              NULL,
                              flags,
                              size,
                              buffer,
                              &size);
    if (result == FALSE) {
        merror(
            "Could not EvtFormatMessage() with flags (%lu) which returned (%lu)",
            flags,
            GetLastError());
        goto cleanup;
    }

    message = convert_windows_string(buffer);

cleanup:
    free(buffer);

    if (publisher != NULL) {
        EvtClose(publisher);
    }

    return (message);
}

/* Read an existing bookmark (if one exists) */
EVT_HANDLE read_bookmark(os_channel *channel)
{
    EVT_HANDLE bookmark = NULL;
    size_t size = 0;
    FILE *fp = NULL;
    wchar_t bookmark_xml[OS_MAXSTR];

    /* If we have a stored bookmark, start from it */
    if ((fp = wfopen(channel->bookmark_filename, "r")) == NULL) {
        /* Check if the error was not because the
         * file did not exist which should be logged
         */
        if (errno != ENOENT) {
            merror(
                "Could not wfopen() existing bookmark (%s) for (%s) which returned [(%d)-(%s)]",
                channel->bookmark_filename,
                channel->evt_log,
                errno,
                strerror(errno));
        }
        return (NULL);
    }

    size = fread(bookmark_xml, sizeof(wchar_t), OS_MAXSTR - 1, fp);
    if (ferror(fp)) {
        merror(
            "Could not fread() bookmark (%s) for (%s) which returned [(%d)-(%s)]",
            channel->bookmark_filename,
            channel->evt_log,
            errno,
            strerror(errno));
        fclose(fp);
        return (NULL);
    }

    fclose(fp);

    /* Make sure bookmark data was read */
    if (size == 0) {
        return (NULL);
    }

    /* Make sure bookmark is terminated properly */
    bookmark_xml[size] = L'\0';

    /* Create bookmark from saved XML */
    if ((bookmark = EvtCreateBookmark(bookmark_xml)) == NULL) {
        merror(
            "Could not EvtCreateBookmark() bookmark (%s) for (%s) which returned (%lu)",
            channel->bookmark_filename,
            channel->evt_log,
            GetLastError());
        return (NULL);
    }

    return (bookmark);
}

/* Update the log position of a bookmark */
int update_bookmark(EVT_HANDLE evt, os_channel *channel)
{
    DWORD size = 0;
    DWORD count = 0;
    void *buffer = NULL;
    int result = 0;
    int status = 0;
    EVT_HANDLE bookmark = NULL;
    FILE *fp = NULL;

    if ((bookmark = EvtCreateBookmark(NULL)) == NULL) {
        merror(
            "Could not EvtCreateBookmark() bookmark (%s) for (%s) which returned (%lu)",
            channel->bookmark_filename,
            channel->evt_log,
            GetLastError());
        goto cleanup;
    }

    if (!EvtUpdateBookmark(bookmark, evt)) {
        merror(
            "Could not EvtUpdateBookmark() bookmark (%s) for (%s) which returned (%lu)",
            channel->bookmark_filename,
            channel->evt_log,
            GetLastError());
        goto cleanup;
    }

    /* Make initial call to determine buffer size */
    result = EvtRender(NULL,
                       bookmark,
                       EvtRenderBookmark,
                       0,
                       NULL,
                       &size,
                       &count);
    if (result != FALSE || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        merror(
            "Could not EvtRender() to get buffer size to update bookmark (%s) for (%s) which returned (%lu)",
            channel->bookmark_filename,
            channel->evt_log,
            GetLastError());
        goto cleanup;
    }

    if (buffer = calloc(size, sizeof(void)), buffer == NULL) {
        merror(
            "Could not calloc() memory to save bookmark (%s) for (%s) which returned [(%d)-(%s)]",
            channel->bookmark_filename,
            channel->evt_log,
            errno,
            strerror(errno));
        goto cleanup;
    }

    if (!EvtRender(NULL,
                   bookmark,
                   EvtRenderBookmark,
                   size,
                   buffer,
                   &size,
                   &count)) {
        merror(
            "Could not EvtRender() bookmark (%s) for (%s) which returned (%lu)",
            channel->bookmark_filename, channel->evt_log,
            GetLastError());
        goto cleanup;
    }

    if ((fp = wfopen(channel->bookmark_filename, "w")) == NULL) {
        mwarn(
            "Could not wfopen() bookmark (%s) for (%s) which returned [(%d)-(%s)]",
            channel->bookmark_filename,
            channel->evt_log,
            errno,
            strerror(errno));
        goto cleanup;
    }

    if ((fwrite(buffer, 1, size, fp)) < size) {
        merror(
            "Could not fwrite() to bookmark (%s) for (%s) which returned [(%d)-(%s)]",
            channel->bookmark_filename,
            channel->evt_log,
            errno,
            strerror(errno));
        goto cleanup;
    }

    fclose(fp);
    fp = NULL;

    /* Success */
    status = 1;

cleanup:
    free(buffer);

    if (bookmark != NULL) {
        EvtClose(bookmark);
    }

    if (fp) {
        fclose(fp);
    }

    return (status);
}


void send_channel_event(EVT_HANDLE evt, os_channel *channel)
{
    DWORD buffer_length = 0;
    PEVT_VARIANT properties_values = NULL;
    DWORD count = 0;
    int result = 0;
    wchar_t *wprovider_name = NULL;
    char *msg_sent = NULL;
    char *provider_name = NULL;
    char *msg_from_prov = NULL;
    char *xml_event = NULL;
    char *beg_prov = NULL;
    char *end_prov = NULL;
    char *find_prov = NULL;
    size_t num;

    cJSON *event_json = cJSON_CreateObject();

    os_malloc(OS_MAXSTR, provider_name);

    result = EvtRender(NULL,
                       evt,
                       EvtRenderEventXml,
                       0,
                       NULL,
                       &buffer_length,
                       &count);
    if (result != FALSE || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        merror(
            "Could not EvtRender() to determine buffer size for (%s) which returned (%lu)",
            channel->evt_log,
            GetLastError());
        goto cleanup;
    }

    if ((properties_values = malloc(buffer_length)) == NULL) {
        merror(
            "Could not malloc() memory to process event (%s) which returned [(%d)-(%s)]",
            channel->evt_log,
            errno,
            strerror(errno));
        goto cleanup;
    }

    if (!EvtRender(NULL,
                   evt,
                   EvtRenderEventXml,
                   buffer_length,
                   properties_values,
                   &buffer_length,
                   &count)) {
        merror(
            "Could not EvtRender() for (%s) which returned (%lu)",
            channel->evt_log,
            GetLastError());
        goto cleanup;
    }
    xml_event = convert_windows_string((LPCWSTR) properties_values);

    if (!xml_event) {
        goto cleanup;
    }

    find_prov = strstr(xml_event, "Provider Name=");

    if(find_prov){
        beg_prov = strchr(find_prov, '\'');
        if(beg_prov){
            end_prov = strchr(beg_prov+1, '\'');

            if (end_prov){
                num = end_prov - beg_prov - 1;

                if(num > OS_MAXSTR - 1){
                    mwarn("The event message has exceeded the maximum size.");
                    goto cleanup;
                }

                memcpy(provider_name, beg_prov+1, num);
                provider_name[num] = '\0';
                find_prov = '\0';
                beg_prov = '\0';
                end_prov = '\0';
            }
        }
    }

     if (provider_name) {
        wprovider_name = convert_unix_string(provider_name);

        if (wprovider_name && (msg_from_prov = get_message(evt, wprovider_name, EvtFormatMessageEvent)) == NULL) {
            mdebug1(
                "Could not get message for (%s)",
                channel->evt_log);
        }
        else {
            cJSON_AddStringToObject(event_json, "Message", msg_from_prov);
        }
    }

    win_format_event_string(xml_event);

    msg_sent = format_channel_event(event_json, channel->evt_log, xml_event);
    if (!msg_sent) {
        merror("Could not serialize EventChannel event for (%s).", channel->evt_log);
        goto cleanup;
    }

    w_logcollector_state_update_file(channel->evt_log, strlen(msg_sent));

    if (SendMSG(logr_queue, msg_sent, EVENT_CHANNEL_LOCATION, WIN_EVT_MQ) < 0) {
        merror(QUEUE_SEND);
        w_logcollector_state_update_target(channel->evt_log, "agent", true);
    } else {
        w_logcollector_state_update_target(channel->evt_log, "agent", false);
    }

    if (channel->bookmark_enabled) {
        update_bookmark(evt, channel);
    }

cleanup:
    os_free(msg_from_prov);
    os_free(xml_event);
    os_free(msg_sent);
    os_free(properties_values);
    os_free(provider_name);
    os_free(wprovider_name);
    cJSON_Delete(event_json);

    return;
}

/**
 * @brief Destroy os_channel structure
 *
 * This function closes the subscription and frees the tructure, including bookmark_name.
 * Nothing happens if channel is NULL.
 *
 * @param channel Pointer to an os_channel structure.
 */
void os_channel_destroy(os_channel * channel) {
    if (channel != NULL) {
        free(channel->bookmark_name);

        if (channel->subscription != NULL) {
            if (!EvtClose(channel->subscription)) {
                merror("Could not close subscription to channel '%s': %lu", channel->evt_log, GetLastError());
            }
        }

        free(channel);
    }
}

DWORD WINAPI event_channel_callback(EVT_SUBSCRIBE_NOTIFY_ACTION action, os_channel *channel, EVT_HANDLE evt)
{
    if (action == EvtSubscribeActionDeliver) {
        send_channel_event(evt, channel);
    } else {
        mwarn("The eventlog service is down. Unable to collect logs from '%s' channel.", channel->evt_log);

        while(1) {
            /* Try to restart EventChannel */
            if (win_start_event_channel(channel->evt_log, !channel->bookmark_enabled, channel->query, channel->reconnect_time) == -1) {
                mdebug1("Trying to reconnect %s channel in %i seconds.", channel->evt_log, channel->reconnect_time );
                sleep(channel->reconnect_time);
            } else {
                minfo("'%s' channel has been reconnected succesfully.", channel->evt_log);
                os_channel_destroy(channel);
                break;
            }
        }
    }

    return (0);
}

int win_start_event_channel(char *evt_log, char future, char *query, int reconnect_time)
{
    wchar_t *wchannel = NULL;
    wchar_t *wquery = NULL;
    char *filtered_query = NULL;
    os_channel *channel = NULL;
    DWORD flags = EvtSubscribeToFutureEvents;
    EVT_HANDLE bookmark = NULL;
    int status = 0;

    os_calloc(1, sizeof(os_channel), channel);

    channel->evt_log = evt_log;
    channel->reconnect_time = reconnect_time;

    /* Create copy of event log string */
    os_strdup(channel->evt_log, channel->bookmark_name);

    /* Create copy of query string */
    channel->query = query;

    /* Replace '/' with '_' */
    if (strchr(channel->bookmark_name, '/')) {
        *(strrchr(channel->bookmark_name, '/')) = '_';
    }

    /* Convert evt_log to Windows string */
    if ((wchannel = convert_unix_string(channel->evt_log)) == NULL) {
        merror(
            "Could not convert_unix_string() evt_log for (%s) which returned [(%d)-(%s)]",
            channel->evt_log,
            errno,
            strerror(errno));
        goto cleanup;
    }

    /* Convert query to Windows string */
    if (query) {
        if ((filtered_query = filter_special_chars(query)) == NULL) {
            merror(
                "Could not filter_special_chars() query for (%s) which returned [(%d)-(%s)]",
                channel->evt_log,
                errno,
                strerror(errno));
            goto cleanup;
        }

        if ((wquery = convert_unix_string(filtered_query)) == NULL) {
            merror(
                "Could not convert_unix_string() query for (%s) which returned [(%d)-(%s)]",
                channel->evt_log,
                errno,
                strerror(errno));
            goto cleanup;
        }
    }

    channel->bookmark_enabled = !future;

    if (channel->bookmark_enabled) {
        /* Create bookmark file name */
        snprintf(channel->bookmark_filename,
                 sizeof(channel->bookmark_filename), "%s/%s", BOOKMARKS_DIR,
                 channel->bookmark_name);

        /* Try to read existing bookmark */
        if ((bookmark = read_bookmark(channel)) != NULL) {
            flags = EvtSubscribeStartAfterBookmark;
        }
    }

    channel->subscription = EvtSubscribe(NULL,
                          NULL,
                          wchannel,
                          wquery,
                          bookmark,
                          channel,
                          (EVT_SUBSCRIBE_CALLBACK)event_channel_callback,
                          flags);

    if (channel->subscription == NULL && flags == EvtSubscribeStartAfterBookmark) {
        channel->subscription = EvtSubscribe(NULL,
                              NULL,
                              wchannel,
                              wquery,
                              NULL,
                              channel,
                              (EVT_SUBSCRIBE_CALLBACK)event_channel_callback,
                              EvtSubscribeToFutureEvents);
    }

    if (channel->subscription == NULL) {
        unsigned long id = GetLastError();
        if (id != RPC_S_SERVER_UNAVAILABLE && id != RPC_S_UNKNOWN_IF) {
            merror(
                "Could not EvtSubscribe() for (%s) which returned (%lu)",
                channel->evt_log,
                id);
        }
        goto cleanup;
    }

    w_logcollector_state_add_file(channel->evt_log);
    w_logcollector_state_add_target(channel->evt_log, "agent");

    /* Success */
    status = 1;

cleanup:
    free(wchannel);
    free(wquery);
    free(filtered_query);

    if (status == 0) {
        os_channel_destroy(channel);
    }

    if (bookmark != NULL) {
        EvtClose(bookmark);
    }

    return status ? 0 : -1;
}

#endif /* EVENTCHANNEL_SUPPORT */
#endif /* WIN32 */
