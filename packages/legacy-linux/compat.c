/* glibc functions that the agent uses and musl does not have, or has as stubs that find nothing. build.sh links this
 * object into every binary, where it takes precedence over the libc. */
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <paths.h>
#include <pthread.h>
#include <pwd.h>
#include <shadow.h>
#include <stdio.h>
#include <string.h>
#include <utmpx.h>

#pragma GCC visibility push(hidden)

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static char* put(char** buf, size_t* size, const char* str)
{
    const size_t len = strlen(str) + 1;
    if (len > *size)
    {
        return NULL;
    }
    char* const copy = memcpy(*buf, str, len);
    *buf += len;
    *size -= len;
    return copy;
}

static int copy_passwd(const struct passwd* src, struct passwd* dst, char* buf, size_t size)
{
    *dst = *src;
    return (dst->pw_name = put(&buf, &size, src->pw_name)) && (dst->pw_passwd = put(&buf, &size, src->pw_passwd)) &&
           (dst->pw_gecos = put(&buf, &size, src->pw_gecos)) && (dst->pw_dir = put(&buf, &size, src->pw_dir)) &&
           (dst->pw_shell = put(&buf, &size, src->pw_shell));
}

static int copy_group(const struct group* src, struct group* dst, char* buf, size_t size)
{
    size_t members = 0;
    while (src->gr_mem[members])
    {
        ++members;
    }

    const size_t padding = -(size_t)buf % sizeof(char*);
    const size_t table = (members + 1) * sizeof(char*);
    if (padding + table > size)
    {
        return 0;
    }

    *dst = *src;
    dst->gr_mem = (char**)(buf + padding);
    buf += padding + table;
    size -= padding + table;

    for (size_t i = 0; i < members; ++i)
    {
        if (!(dst->gr_mem[i] = put(&buf, &size, src->gr_mem[i])))
        {
            return 0;
        }
    }
    dst->gr_mem[members] = NULL;
    return (dst->gr_name = put(&buf, &size, src->gr_name)) && (dst->gr_passwd = put(&buf, &size, src->gr_passwd));
}

/* As in glibc: ENOENT at the end, and ERANGE keeps the entry of the get*ent_r() functions for the next call */
#define DEFINE_ENTRY_READERS(type, copy, ent_r, ent, fent_r, fent)                                                     \
    int ent_r(struct type* entry, char* buf, size_t size, struct type** result)                                        \
    {                                                                                                                  \
        static const struct type* pending;                                                                             \
        int ret = ENOENT;                                                                                              \
        *result = NULL;                                                                                                \
        pthread_mutex_lock(&lock);                                                                                     \
        if (pending || (pending = ent()))                                                                              \
        {                                                                                                              \
            ret = ERANGE;                                                                                              \
            if (copy(pending, entry, buf, size))                                                                       \
            {                                                                                                          \
                pending = NULL;                                                                                        \
                *result = entry;                                                                                       \
                ret = 0;                                                                                               \
            }                                                                                                          \
        }                                                                                                              \
        pthread_mutex_unlock(&lock);                                                                                   \
        return ret;                                                                                                    \
    }                                                                                                                  \
    int fent_r(FILE* stream, struct type* entry, char* buf, size_t size, struct type** result)                         \
    {                                                                                                                  \
        int ret = ENOENT;                                                                                              \
        *result = NULL;                                                                                                \
        pthread_mutex_lock(&lock);                                                                                     \
        const struct type* const read = fent(stream);                                                                  \
        if (read)                                                                                                      \
        {                                                                                                              \
            ret = ERANGE;                                                                                              \
            if (copy(read, entry, buf, size))                                                                          \
            {                                                                                                          \
                *result = entry;                                                                                       \
                ret = 0;                                                                                               \
            }                                                                                                          \
        }                                                                                                              \
        pthread_mutex_unlock(&lock);                                                                                   \
        return ret;                                                                                                    \
    }

DEFINE_ENTRY_READERS(passwd, copy_passwd, getpwent_r, getpwent, fgetpwent_r, fgetpwent)
DEFINE_ENTRY_READERS(group, copy_group, getgrent_r, getgrent, fgetgrent_r, fgetgrent)

static FILE* shadow;

void endspent(void)
{
    if (shadow)
    {
        fclose(shadow);
        shadow = NULL;
    }
}

void setspent(void)
{
    endspent();
    shadow = fopen(_PATH_SHADOW, "re");
}

struct spwd* getspent(void)
{
    if (!shadow)
    {
        setspent();
    }
    return shadow ? fgetspent(shadow) : NULL;
}

static const char* utmp_path = _PATH_UTMPX;
static FILE* utmp;

int utmpxname(const char* file)
{
    utmp_path = file;
    return 0;
}

void endutxent(void)
{
    if (utmp)
    {
        fclose(utmp);
        utmp = NULL;
    }
}

void setutxent(void)
{
    endutxent();
    utmp = fopen(utmp_path, "re");
}

struct utmpx* getutxent(void)
{
    static struct utmpx entry;
    if (!utmp)
    {
        setutxent();
    }
    return utmp && fread(&entry, sizeof(entry), 1, utmp) == 1 ? &entry : NULL;
}
