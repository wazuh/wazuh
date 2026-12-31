/* The utmpx API of musl is a stub, and its record does not match the files that the glibc of the host writes. */
#ifndef LEGACY_UTMPX_H
#define LEGACY_UTMPX_H

#include <stdint.h>
#include <sys/types.h>

#define _PATH_UTMPX "/var/run/utmp"

#define EMPTY 0
#define RUN_LVL 1
#define BOOT_TIME 2
#define NEW_TIME 3
#define OLD_TIME 4
#define INIT_PROCESS 5
#define LOGIN_PROCESS 6
#define USER_PROCESS 7
#define DEAD_PROCESS 8
#define ACCOUNTING 9

struct utmpx
{
    int16_t ut_type;
    pid_t ut_pid;
    char ut_line[32];
    char ut_id[4];
    char ut_user[32];
    char ut_host[256];
    struct
    {
        int16_t e_termination;
        int16_t e_exit;
    } ut_exit;
    int32_t ut_session;
    struct
    {
        int32_t tv_sec;
        int32_t tv_usec;
    } ut_tv;
    int32_t ut_addr_v6[4];
    char reserved[20];
};

#ifdef __cplusplus
extern "C" {
#endif
int utmpxname(const char* file);
void setutxent(void);
struct utmpx* getutxent(void);
void endutxent(void);
#ifdef __cplusplus
}
#endif

#endif
