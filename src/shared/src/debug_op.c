/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include <cJSON.h>
#include "mconf_hook.h"

#ifdef WIN32
#define localtime_r(x, y) localtime_s(y, x)
#endif

static int dbg_flag = 0;
static int daemon_flag = 0;
static int stderr_only = 0;
static int config_test = 0;
static int pid;

/* Warnings of a configuration test, kept until an error shows that the test failed. */
typedef struct held_warning {
    char *tag;
    char *file;
    char *func;
    char *text;
    int line;
    bool plain_only;
    struct held_warning *next;
} held_warning;

static held_warning *held_warnings = NULL;

static struct{
  unsigned int log_plain:1;
  unsigned int log_json:1;
  unsigned int initialized:1;
  unsigned int mutex_initialized:1;
} flags;

static pthread_mutex_t logging_mutex;

static void _log_function(int level, const char *tag, const char * file, int line, const char * func, const char *msg, bool plain_only, va_list args) __attribute__((format(printf, 5, 0))) __attribute__((nonnull));

// Wrapper for the real _log_function
static void _log(int level, const char *tag, const char * file, int line, const char * func, const char *msg, va_list args) __attribute__((format(printf, 5, 0))) __attribute__((nonnull));
static void _log(int level, const char *tag, const char * file, int line, const char * func, const char *msg, va_list args) {
    _log_function(level, tag, file, line, func, msg, false, args);
}


#ifdef WIN32
void WinSetError();
#endif

#ifndef WIN32
/* Opens the log file at @p path for appending. logs/ is writable by the service account, so the name may
 * be a link, hard link or FIFO that account planted, and a daemon logs as root until it drops privileges:
 * the file is opened relative to its directory without following a link, and only a lone regular file is
 * written (w_openat_nofollow_vetted). A file this call creates gets its mode, and when root its group,
 * through the descriptor, never by path. */
static FILE * open_log_file(const char * path) {
    const int flags = O_WRONLY | O_APPEND | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
    const char * name = strrchr(path, '/');
    char dir[PATH_MAX + 1] = ".";
    bool created = false;
    FILE * fp;
    int fd;

    if (name) {
        if ((size_t)(name - path) >= sizeof(dir)) {
            return NULL;
        }
        memcpy(dir, path, name - path);
        dir[name - path] = '\0';
        name++;
    } else {
        name = path;
    }

    if (fd = w_openat_nofollow_vetted(dir, name, flags, 0), fd < 0 && errno == ENOENT) {
        if (fd = w_openat_nofollow_vetted(dir, name, flags | O_CREAT | O_EXCL, 0660), fd >= 0) {
            created = true;
        } else if (errno == EEXIST) {
            // Created by another process in between: append to theirs.
            fd = w_openat_nofollow_vetted(dir, name, flags, 0);
        }
    }

    if (fd < 0) {
        // EMLINK (a hard link) and EINVAL (not a regular file) mean the log was refused, not merely absent.
        // A daemon has stderr on /dev/null, so warn once to stderr so the refusal is not a silent blackout.
        if (errno == EMLINK || errno == EINVAL || errno == ELOOP) {
            static int vet_warned = 0;
            if (!vet_warned) {
                vet_warned = 1;
                (void)fprintf(stderr, "wazuh: not writing log '%s': %s; it must be a lone regular file, "
                                      "not a symlink, FIFO or hard-linked file\n", path, strerror(errno));
            }
        }
        return NULL;
    }

    if (created) {
        // The mode given to open() is filtered by the umask; fchmod sets it exactly. Failures keep the file.
        if (fchmod(fd, 0660)) {
            // Don't log anything
        }

        if (getuid() == 0) {
            gid_t group;

            if (group = Privsep_GetGroup(GROUPGLOBAL), group != (gid_t)-1) {
                if (fchown(fd, 0, group)) {
                    // Don't log anything
                }
            }
        }
    }

    if (fp = fdopen(fd, "a"), !fp) {
        close(fd);
    }

    return fp;
}
#endif

static void print_stderr_msg(char* timestamp, const char *tag, const char * file, int line, const char * func, const char* level, const char *msg, bool use_va_list, va_list args2) {
    (void)fprintf(stderr, "%s ", timestamp);

    if (dbg_flag > 0) {
        (void)fprintf(stderr, "%s[%d] %s:%d at %s(): ", tag, pid, file, line, func);
    } else {
        (void)fprintf(stderr, "%s: ", tag);
    }

    (void)fprintf(stderr, "%s: ", level);
    if (use_va_list) {
        (void)vfprintf(stderr, msg, args2);
    } else {
        (void)fprintf(stderr, "%s", msg);
    }
    (void)fprintf(stderr, "\n");
}

/* Writes the message of a plain log line. A message takes one line whatever it holds: a control character is
 * written escaped (\n, \r, \t, else \xNN) and a trailing line break is dropped. */
static void write_plain_message(FILE * fp, const char * msg, va_list args) __attribute__((format(printf, 2, 0))) __attribute__((nonnull));
static void write_plain_message(FILE * fp, const char * msg, va_list args) {
    va_list args_len;
    char * text;
    int start = 0;
    int len;

    va_copy(args_len, args);
    len = vsnprintf(NULL, 0, msg, args_len);
    va_end(args_len);

    // Not os_malloc: it logs when it fails, and the caller holds the logging mutex.
    if (len < 0 || (text = malloc((size_t)len + 1), !text)) {
        (void)fputs("(message not formatted)", fp);
        return;
    }

    (void)vsnprintf(text, (size_t)len + 1, msg, args);

    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r')) {
        len--;
    }

    for (int i = 0; i < len; i++) {
        const unsigned char c = (unsigned char)text[i];

        if (c >= 0x20 && c != 0x7f) {
            continue;
        }

        (void)fwrite(text + start, 1, (size_t)(i - start), fp);
        start = i + 1;

        switch (c) {
        case '\n':
            (void)fputs("\\n", fp);
            break;
        case '\r':
            (void)fputs("\\r", fp);
            break;
        case '\t':
            (void)fputs("\\t", fp);
            break;
        default:
            (void)fprintf(fp, "\\x%02x", c);
        }
    }

    (void)fwrite(text + start, 1, (size_t)(len - start), fp);
    free(text);
}

static void free_held_warning(held_warning * held) {
    free(held->tag);
    free(held->file);
    free(held->func);
    free(held->text);
    free(held);
}

/* Not the os_ variants: they log when they fail. A warning that cannot be kept was already printed. */
static void hold_warning(const char *tag, const char * file, int line, const char * func, const char *msg, bool plain_only, va_list args) {
    held_warning ** last = &held_warnings;
    held_warning * held = calloc(1, sizeof(held_warning));
    va_list args_len;
    int len;

    if (!held) {
        return;
    }

    va_copy(args_len, args);
    len = vsnprintf(NULL, 0, msg, args_len);
    va_end(args_len);

    held->tag = strdup(tag);
    held->file = strdup(file);
    held->func = strdup(func);
    held->text = len < 0 ? NULL : malloc((size_t)len + 1);
    held->line = line;
    held->plain_only = plain_only;

    if (!held->tag || !held->file || !held->func || !held->text) {
        free_held_warning(held);
        return;
    }

    (void)vsnprintf(held->text, (size_t)len + 1, msg, args);

    while (*last) {
        last = &(*last)->next;
    }
    *last = held;
}

static void log_held_warning(const held_warning * held, const char * msg, ...) __attribute__((format(printf, 2, 3))) __attribute__((nonnull));
static void log_held_warning(const held_warning * held, const char * msg, ...) {
    va_list args;

    va_start(args, msg);
    _log_function(LOGLEVEL_WARNING, held->tag, held->file, held->line, held->func, msg, held->plain_only, args);
    va_end(args);
}

/* The configuration test failed: from now on everything goes to the log files, starting with the warnings
 * kept so far. They are already on stderr, so they are not printed again. */
static void end_config_test(void) {
    const int daemon = daemon_flag;

    config_test = 0;
    daemon_flag = 1;

    while (held_warnings) {
        held_warning * held = held_warnings;

        held_warnings = held->next;
        log_held_warning(held, "%s", held->text);
        free_held_warning(held);
    }

    daemon_flag = daemon;
}

static void _log_function(int level, const char *tag, const char * file, int line, const char * func, const char *msg, bool plain_only, va_list args)
{
    va_list args2; /* For the stderr print */
    va_list args3; /* For the JSON output */
    FILE *fp;
    char jsonstr[OS_MAXSTR];
    char *output;
#ifdef WIN32
    char logfile[PATH_MAX + 1];
#endif
    char * filename;
    char *timestamp = w_get_timestamp(time(NULL));

    const char *strlevel[5]={
      "DEBUG",
      "INFO",
      "WARNING",
      "ERROR",
      "CRITICAL",
    };
    const char *strleveljson[5]={
      "debug",
      "info",
      "warning",
      "error",
      "critical"
    };

    /* Duplicate args */
    va_copy(args2, args);
    va_copy(args3, args);

    /* A command-line tool that reports to its caller: nothing is read from the configuration and
       nothing is written to the log files. In a configuration test, nothing is until an error. */
    if (stderr_only || (config_test && level < LOGLEVEL_ERROR)) {
        if (filename = strrchr(file, '/'), filename) {
            file = filename + 1;
        }
        print_stderr_msg(timestamp, tag, file, line, func, strlevel[level], msg, true, args2);
        if (!stderr_only && level == LOGLEVEL_WARNING) {
            hold_warning(tag, file, line, func, msg, plain_only, args);
        }
        free(timestamp);
        va_end(args2);
        va_end(args3);
        return;
    }

    if (config_test) {
        end_config_test();
    }

    if (!flags.initialized) {
        /* If not initialized and plain_only is true, we avoid reading the
           the ossec.conf file due to the call to many shared libraries (XML read, etc.).
           The module will be initialized later. */
        if(plain_only) {
            flags.log_plain = 1;
            flags.log_json = 0;
            if(!flags.mutex_initialized) {
                flags.mutex_initialized = 1;
                int error_code = pthread_mutex_init(&logging_mutex, NULL);
                if (error_code != 0 && daemon_flag == 0) {
                    char err_msg[OS_SIZE_128] = {0};
                    snprintf(err_msg, OS_SIZE_128, "Failed to initialize logging mutex (%d).", error_code);
                    print_stderr_msg(timestamp, __local_name, __FILE__, __LINE__, __func__, strlevel[LOGLEVEL_ERROR],
                                     err_msg, false, args);
                }
            }
        } else {
            w_logging_init();
            mdebug1("Logging module auto-initialized");
        }
    }

    if (filename = strrchr(file, '/'), filename) {
        file = filename + 1;
    }

    /* The plain_only flag allows to bypass the JSON output even when it's enabled to
       avoid the call to external libraries like cJSON. */
    if (!plain_only && flags.log_json) {

#ifndef WIN32
        fp = open_log_file(LOGJSONFILE);
#else
        strncpy(logfile, LOGJSONFILE, sizeof(logfile) - 1);
        logfile[sizeof(logfile) - 1] = '\0';
        fp = wfopen(logfile, "a");
#endif

        if (fp) {
            cJSON *json_log = cJSON_CreateObject();

            vsnprintf(jsonstr, OS_MAXSTR, msg, args3);

            cJSON_AddStringToObject(json_log, "timestamp", timestamp);
            cJSON_AddStringToObject(json_log, "tag", tag);

            if (dbg_flag > 0) {
                cJSON_AddNumberToObject(json_log, "pid", pid);
                cJSON_AddStringToObject(json_log, "file", file);
                cJSON_AddNumberToObject(json_log, "line", line);
                cJSON_AddStringToObject(json_log, "routine", func);
            }

            cJSON_AddStringToObject(json_log, "level", strleveljson[level]);
            cJSON_AddStringToObject(json_log, "description", jsonstr);

            output = cJSON_PrintUnformatted(json_log);

            w_mutex_lock(&logging_mutex);
            (void)fprintf(fp, "%s", output);
            (void)fprintf(fp, "\n");
            fflush(fp);
            w_mutex_unlock(&logging_mutex);

            cJSON_Delete(json_log);
            free(output);
            fclose(fp);
        }
    }

    if (flags.log_plain) {
      /* Log directly to the plain log file (LOGFILE, relative to the installation directory) */

#ifndef WIN32
        fp = open_log_file(LOGFILE);
#else
        strncpy(logfile, LOGFILE, sizeof(logfile) - 1);
        logfile[sizeof(logfile) - 1] = '\0';
        fp = wfopen(logfile, "a");
#endif

        /* Maybe log to syslog if the log file is not available */
        if (fp) {
            // Not using w_ variant to avoid calling this same method again.
            int error_code = pthread_mutex_lock(&logging_mutex);
            if (error_code != 0 && daemon_flag == 0) {
                char err_msg[OS_SIZE_128] = {0};
                snprintf(err_msg, OS_SIZE_128, "Failed to lock logging mutex (%d).", error_code);
                print_stderr_msg(timestamp, __local_name, __FILE__, __LINE__, __func__, strlevel[LOGLEVEL_ERROR],
                                 err_msg, false, args);
            }
            (void)fprintf(fp, "%s ", timestamp);

            if (dbg_flag > 0) {
                (void)fprintf(fp, "%s[%d] %s:%d at %s(): ", tag, pid, file, line, func);
            } else {
                (void)fprintf(fp, "%s: ", tag);
            }

            (void)fprintf(fp, "%s: ", strlevel[level]);
            write_plain_message(fp, msg, args);
            (void)fprintf(fp, "\n");
            fflush(fp);
            // Not using w_ variant to avoid calling this same method again.
            error_code = pthread_mutex_unlock(&logging_mutex);
            if (error_code != 0 && daemon_flag == 0) {
                char err_msg[OS_SIZE_128] = {0};
                snprintf(err_msg, OS_SIZE_128, "Failed to unlock logging mutex (%d).", error_code);
                print_stderr_msg(timestamp, __local_name, __FILE__, __LINE__, __func__, strlevel[LOGLEVEL_ERROR],
                                 err_msg, false, args);
            }

            fclose(fp);
        }
    }

    /* Only if not in daemon mode */
    if (daemon_flag == 0) {
        print_stderr_msg(timestamp, tag, file, line, func, strlevel[level], msg, true, args2);
    }

    free(timestamp);
    /* args must be ended here */
    va_end(args2);
    va_end(args3);
}

void w_logging_stderr_only(void) {
    stderr_only = 1;
}

void w_logging_init(){
    flags.initialized = 1;
    if(!flags.mutex_initialized) {
        flags.mutex_initialized = 1;
        w_mutex_init(&logging_mutex, NULL);
    }
    os_logging_config();
}

#ifndef CLIENT
/* Manager: `logging.log_format` of the effective /etc/wazuh-manager/wazuh-manager.conf, through the hook libconfig
 * registers (mconf_hook.h). Without a provider or a document (unit tests)
 * the format is plain -- not fatal: the daemon reports the configuration error when it loads
 * the file itself. The schema already restricts the list to "plain"/"json". */
void os_logging_config(){
  cJSON * logging = w_mconf_hook_section("logging");
  const cJSON * format = logging != NULL ? cJSON_GetObjectItem(logging, "log_format") : NULL;
  const cJSON * item = NULL;

  pid = (int)getpid();
  flags.log_plain = 0;
  flags.log_json = 0;

  if (cJSON_IsArray(format)) {
    cJSON_ArrayForEach(item, format) {
      if (!cJSON_IsString(item) || item->valuestring == NULL) {
        continue;
      }
      if (strcmp(item->valuestring, "plain") == 0) {
        flags.log_plain = 1;
      } else if (strcmp(item->valuestring, "json") == 0) {
        flags.log_json = 1;
      }
    }
  }

  if (!flags.log_plain && !flags.log_json) {
    flags.log_plain = 1;
  }

  cJSON_Delete(logging);
}
#else
static void read_logging_config(const char * cfg){
  OS_XML xml;
  const char * xmlf[] = {WAZUHCONFIG, "logging", "log_format", NULL};
  char * logformat;
  char ** parts = NULL;
  int i;

  pid = (int)getpid();

  if (OS_ReadXML(cfg, &xml) < 0){
    flags.log_plain = 1;
    flags.log_json = 0;
    OS_ClearXML(&xml);
    mlerror_exit(LOGLEVEL_ERROR, XML_ERROR, cfg, xml.err, xml.err_line);
  }

  logformat = OS_GetOneContentforElement(&xml, xmlf);

  if (!logformat || logformat[0] == '\0'){

    flags.log_plain = 1;
    flags.log_json = 0;

    free(logformat);
    OS_ClearXML(&xml);
    mdebug1(XML_NO_ELEM, "log_format");

  }else{

    parts = OS_StrBreak(',', logformat, 2);
    char * part;
    if (parts){
      for (i=0; parts[i]; i++){
        part = w_strtrim(parts[i]);
        if (!strcmp(part, "plain")){
          flags.log_plain = 1;
        }else if(!strcmp(part, "json")){
          flags.log_json = 1;
        }else{
          flags.log_plain = 1;
          flags.log_json = 0;
          mlerror_exit(LOGLEVEL_ERROR, XML_VALUEERR, "log_format", part);
        }
      }
      for (i=0; parts[i]; i++){
        free(parts[i]);
      }
      free(parts);
    }

    free(logformat);
    OS_ClearXML(&xml);
  }
}

void os_logging_config(){
  read_logging_config(WAZUHCONF);
}

void w_logging_config_test(const char *cfg){
  if (strcmp(cfg, WAZUHCONF) != 0) {
    stderr_only = 1;
    read_logging_config(cfg);
    return;
  }

  config_test = 1;
  w_logging_init();
}
#endif /* CLIENT */

/* Agent-only in practice: the only callers are execd's wcom handlers (os_execd/src/wcom.c), and
 * execd is built under IS_AGENT and is not one of the manager's DAEMONS. Kept -- not dead code --
 * because the agent still answers `wcom getconfig logging` with it. */
cJSON *getLoggingConfig(void) {

    cJSON *root = cJSON_CreateObject();
    cJSON *logg = cJSON_CreateObject();

    if (flags.log_plain) cJSON_AddStringToObject(logg,"plain","yes"); else cJSON_AddStringToObject(logg,"plain","no");
    if (flags.log_json) cJSON_AddStringToObject(logg,"json","yes"); else cJSON_AddStringToObject(logg,"json","no");

    cJSON_AddItemToObject(root,"logging",logg);

    return root;
}

void _mdebug1(const char * file, int line, const char * func, const char *msg, ...)
{
    if (dbg_flag >= 1) {
        va_list args;
        int level = LOGLEVEL_DEBUG;
        const char *tag = __local_name;
        va_start(args, msg);
        _log(level, tag, file, line, func, msg, args);
        va_end(args);
    }
}

void _plain_mdebug1(const char * file, int line, const char * func, const char *msg, ...)
{
    if (dbg_flag >= 1) {
        va_list args;
        int level = LOGLEVEL_DEBUG;
        const char *tag = __local_name;
        va_start(args, msg);
        _log_function(level, tag, file, line, func, msg, true, args);
        va_end(args);
    }
}

void _mtdebug1(const char *tag, const char * file, int line, const char * func, const char *msg, ...)
{
    if (dbg_flag >= 1) {
        va_list args;
        int level = LOGLEVEL_DEBUG;
        va_start(args, msg);
        _log(level, tag, file, line, func, msg, args);
        va_end(args);
    }
}

void _mdebug2(const char * file, int line, const char * func, const char *msg, ...)
{
    if (dbg_flag >= 2) {
        va_list args;
        int level = LOGLEVEL_DEBUG;
        const char *tag = __local_name;
        va_start(args, msg);
        _log(level, tag, file, line, func, msg, args);
        va_end(args);
    }
}

void _mtdebug2(const char *tag, const char * file, int line, const char * func, const char *msg, ...)
{
    if (dbg_flag >= 2) {
        va_list args;
        int level = LOGLEVEL_DEBUG;
        va_start(args, msg);
        _log(level, tag, file, line, func, msg, args);
        va_end(args);
    }
}

void _merror(const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_ERROR;
    const char *tag = __local_name;

    va_start(args, msg);
    _log(level, tag, file, line, func, msg, args);
    va_end(args);
}

void _plain_merror(const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_ERROR;
    const char *tag = __local_name;

    va_start(args, msg);
    _log_function(level, tag, file, line, func, msg, true, args);
    va_end(args);
}

void _mterror(const char *tag, const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_ERROR;

    va_start(args, msg);
    _log(level, tag, file, line, func, msg, args);
    va_end(args);
}

void _mverror(const char * file, int line, const char * func, const char *msg, va_list args)
{
    int level = LOGLEVEL_ERROR;
    const char *tag = __local_name;
    _log(level, tag, file, line, func, msg, args);
}

void _mwarn(const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_WARNING;
    const char *tag = __local_name;

    va_start(args, msg);
    _log(level, tag, file, line, func, msg, args);
    va_end(args);
}

void _plain_mwarn(const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_WARNING;
    const char *tag = __local_name;

    va_start(args, msg);
    _log_function(level, tag, file, line, func, msg, true, args);
    va_end(args);
}

void _mtwarn(const char *tag, const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_WARNING;

    va_start(args, msg);
    _log(level, tag, file, line, func, msg, args);
    va_end(args);
}

void _mvwarn(const char * file, int line, const char * func, const char *msg, va_list args)
{
    int level = LOGLEVEL_WARNING;
    const char *tag = __local_name;
    _log(level, tag, file, line, func, msg, args);
}

void _minfo(const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_INFO;
    const char *tag = __local_name;

    va_start(args, msg);
    _log(level, tag, file, line, func, msg, args);
    va_end(args);
}

void _plain_minfo(const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_INFO;
    const char *tag = __local_name;

    va_start(args, msg);
    _log_function(level, tag, file, line, func, msg, true, args);
    va_end(args);
}

void _mtinfo(const char *tag, const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_INFO;

    va_start(args, msg);
    _log(level, tag, file, line, func, msg, args);
    va_end(args);
}

void _mvinfo(const char * file, int line, const char * func, const char *msg, va_list args)
{
    int level = LOGLEVEL_INFO;
    const char *tag = __local_name;
    _log(level, tag, file, line, func, msg, args);
}

/* Only logs to a file */
void _mferror(const char * file, int line, const char * func, const char *msg, ...)
{
    int level = LOGLEVEL_ERROR;
    const char *tag = __local_name;
    int dbg_tmp;
    va_list args;
    va_start(args, msg);

    /* We set daemon flag to 1, so nothing is printed to the terminal */
    dbg_tmp = daemon_flag;
    daemon_flag = 1;
    _log(level, tag, file, line, func, msg, args);

    daemon_flag = dbg_tmp;

    va_end(args);
}

/* Only logs to a file */
void _mtferror(const char *tag, const char * file, int line, const char * func, const char *msg, ...)
{
    int level = LOGLEVEL_ERROR;
    int dbg_tmp;
    va_list args;
    va_start(args, msg);

    /* We set daemon flag to 1, so nothing is printed to the terminal */
    dbg_tmp = daemon_flag;
    daemon_flag = 1;
    _log(level, tag, file, line, func, msg, args);

    daemon_flag = dbg_tmp;

    va_end(args);
}

void _merror_exit(const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_CRITICAL;
    const char *tag = __local_name;

    va_start(args, msg);
    _log(level, tag, file, line, func, msg, args);
    va_end(args);

#ifdef WIN32
    /* If not MA */
#ifndef MA
    WinSetError();
#endif
#endif

    exit(1);
}

void _plain_merror_exit(const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_CRITICAL;
    const char *tag = __local_name;

    va_start(args, msg);
    _log_function(level, tag, file, line, func, msg, true, args);
    va_end(args);

#ifdef WIN32
    /* If not MA */
#ifndef MA
    WinSetError();
#endif
#endif

    exit(1);
}

void _mterror_exit(const char *tag, const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    int level = LOGLEVEL_CRITICAL;

    va_start(args, msg);
    _log(level, tag, file, line, func, msg, args);
    va_end(args);

#ifdef WIN32
    /* If not MA */
#ifndef MA
    WinSetError();
#endif
#endif

    exit(1);
}

void _mlerror_exit(const int level, const char * file, int line, const char * func, const char *msg, ...)
{
    va_list args;
    const char *tag = __local_name;

    va_start(args, msg);
    _log(level, tag, file, line, func, msg, args);
    va_end(args);

#ifdef WIN32
    /* If not MA */
#ifndef MA
    WinSetError();
#endif
#endif

    exit(1);
}

void nowDaemon()
{
    daemon_flag = 1;
}

void print_out(const char *msg, ...)
{
    va_list args;
    va_start(args, msg);

    /* Print to stderr */
    (void)vfprintf(stderr, msg, args);
    (void)fprintf(stderr, "\n");

    va_end(args);
}

void nowDebug()
{
    dbg_flag++;
}

int isDebug(void)
{
    return dbg_flag;
}

#ifdef WIN32
char * win_strerror(unsigned long error) {
    static TCHAR messageBuffer[4096];
    LPSTR end;

    FormatMessage(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, error, 0, messageBuffer, sizeof(messageBuffer) / sizeof(TCHAR), NULL);

    if (end = strchr(messageBuffer, '\r'), end) {
        *end = '\0';
    }

    return messageBuffer;
}
#endif

void mtLoggingFunctionsWrapper(int level, const char* tag, const char* file, int line, const char* func, const char* msg, va_list args) {
    switch(level) {
        case(LOGLEVEL_DEBUG):
            if (dbg_flag >= 1) {
                _log(level, tag, file, line, func, msg, args);
            }
            break;
        case(LOGLEVEL_DEBUG_VERBOSE):
            if (dbg_flag >= 2) {
                _log(LOGLEVEL_DEBUG, tag, file, line, func, msg, args);
            }
            break;
        case(LOGLEVEL_INFO):
        case(LOGLEVEL_WARNING):
        case(LOGLEVEL_ERROR):
            _log(level, tag, file, line, func, msg, args);
            break;
        case(LOGLEVEL_CRITICAL):
            _log(level, tag, file, line, func, msg, args);
#ifdef WIN32
            /* If not MA */
#ifndef MA
            WinSetError();
#endif
#endif
            exit(1);
            break;
        default:
            break;
    }
}
