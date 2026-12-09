/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* Functions to handle operation with files
 */

#include "shared.h"
#include "version_op.h"

#include "../external/zlib/zlib.h"

#ifdef WAZUH_UNIT_TESTING
#ifdef WIN32
#include "unit_tests/wrappers/windows/libc/stdio_wrappers.h"
#include "unit_tests/wrappers/windows/fileapi_wrappers.h"
#include "unit_tests/wrappers/windows/handleapi_wrappers.h"
#endif
#endif

#ifndef WIN32
#include <regex.h>
#include <sys/uio.h>
#ifdef __linux__
#include <sys/vfs.h>
#endif
#else
#include <aclapi.h>
#include <wchar.h>
#include <winioctl.h>
#include <lm.h>
#endif

/* Vista product information */
#ifdef WIN32

#ifndef PRODUCT_UNLICENSED
#define PRODUCT_UNLICENSED 0xABCDABCD
#endif
#ifndef PRODUCT_UNLICENSED_C
#define PRODUCT_UNLICENSED_C "Product Unlicensed "
#endif

#ifndef PRODUCT_BUSINESS
#define PRODUCT_BUSINESS 0x00000006
#endif
#ifndef PRODUCT_BUSINESS_C
#define PRODUCT_BUSINESS_C "Business Edition "
#endif

#ifndef PRODUCT_BUSINESS_N
#define PRODUCT_BUSINESS_N 0x00000010
#endif
#ifndef PRODUCT_BUSINESS_N_C
#define PRODUCT_BUSINESS_N_C "Business Edition "
#endif

#ifndef PRODUCT_CLUSTER_SERVER
#define PRODUCT_CLUSTER_SERVER 0x00000012
#endif
#ifndef PRODUCT_CLUSTER_SERVER_C
#define PRODUCT_CLUSTER_SERVER_C "Cluster Server Edition "
#endif

#ifndef PRODUCT_CLUSTER_SERVER_V
#define PRODUCT_CLUSTER_SERVER_V 0x00000040
#endif
#ifndef PRODUCT_CLUSTER_SERVER_V_C
#define PRODUCT_CLUSTER_SERVER_V_C "Server Hyper Core V "
#endif

#ifndef PRODUCT_DATACENTER_SERVER
#define PRODUCT_DATACENTER_SERVER 0x00000008
#endif
#ifndef PRODUCT_DATACENTER_SERVER_C
#define PRODUCT_DATACENTER_SERVER_C "Datacenter Edition (full) "
#endif

#ifndef PRODUCT_DATACENTER_SERVER_CORE
#define PRODUCT_DATACENTER_SERVER_CORE 0x0000000C
#endif
#ifndef PRODUCT_DATACENTER_SERVER_CORE_C
#define PRODUCT_DATACENTER_SERVER_CORE_C "Datacenter Edition (core) "
#endif

#ifndef PRODUCT_DATACENTER_SERVER_CORE_V
#define PRODUCT_DATACENTER_SERVER_CORE_V 0x00000027
#endif
#ifndef PRODUCT_DATACENTER_SERVER_CORE_V_C
#define PRODUCT_DATACENTER_SERVER_CORE_V_C "Datacenter Edition (core) "
#endif

#ifndef PRODUCT_DATACENTER_SERVER_V
#define PRODUCT_DATACENTER_SERVER_V 0x00000025
#endif
#ifndef PRODUCT_DATACENTER_SERVER_V_C
#define PRODUCT_DATACENTER_SERVER_V_C "Datacenter Edition (full) "
#endif

#ifndef PRODUCT_ENTERPRISE
#define PRODUCT_ENTERPRISE 0x00000004
#endif
#ifndef PRODUCT_ENTERPRISE_C
#define PRODUCT_ENTERPRISE_C "Enterprise Edition "
#endif

#ifndef PRODUCT_ENTERPRISE_N
#define PRODUCT_ENTERPRISE_N 0x0000001B
#endif
#ifndef PRODUCT_ENTERPRISE_N_C
#define PRODUCT_ENTERPRISE_N_C "Enterprise Edition "
#endif

#ifndef PRODUCT_ENTERPRISE_SERVER
#define PRODUCT_ENTERPRISE_SERVER 0x0000000A
#endif
#ifndef PRODUCT_ENTERPRISE_SERVER_C
#define PRODUCT_ENTERPRISE_SERVER_C "Enterprise Edition (full) "
#endif

#ifndef PRODUCT_ENTERPRISE_SERVER_CORE
#define PRODUCT_ENTERPRISE_SERVER_CORE 0x0000000E
#endif
#ifndef PRODUCT_ENTERPRISE_SERVER_CORE_C
#define PRODUCT_ENTERPRISE_SERVER_CORE_C "Enterprise Edition (core) "
#endif

#ifndef PRODUCT_ENTERPRISE_SERVER_CORE_V
#define PRODUCT_ENTERPRISE_SERVER_CORE_V 0x00000029
#endif
#ifndef PRODUCT_ENTERPRISE_SERVER_CORE_V_C
#define PRODUCT_ENTERPRISE_SERVER_CORE_V_C "Enterprise Edition (core) "
#endif

#ifndef PRODUCT_ENTERPRISE_SERVER_IA64
#define PRODUCT_ENTERPRISE_SERVER_IA64 0x0000000F
#endif
#ifndef PRODUCT_ENTERPRISE_SERVER_IA64_C
#define PRODUCT_ENTERPRISE_SERVER_IA64_C "Enterprise Edition for Itanium-based Systems "
#endif

#ifndef PRODUCT_ENTERPRISE_SERVER_V
#define PRODUCT_ENTERPRISE_SERVER_V 0x00000026
#endif
#ifndef PRODUCT_ENTERPRISE_SERVER_V_C
#define PRODUCT_ENTERPRISE_SERVER_V_C "Enterprise Edition (full) "
#endif

#ifndef PRODUCT_HOME_BASIC
#define PRODUCT_HOME_BASIC 0x00000002
#endif
#ifndef PRODUCT_HOME_BASIC_C
#define PRODUCT_HOME_BASIC_C "Home Basic Edition "
#endif

#ifndef PRODUCT_HOME_BASIC_N
#define PRODUCT_HOME_BASIC_N 0x00000005
#endif
#ifndef PRODUCT_HOME_BASIC_N_C
#define PRODUCT_HOME_BASIC_N_C "Home Basic Edition "
#endif

#ifndef PRODUCT_HOME_PREMIUM
#define PRODUCT_HOME_PREMIUM 0x00000003
#endif
#ifndef PRODUCT_HOME_PREMIUM_C
#define PRODUCT_HOME_PREMIUM_C "Home Premium Edition "
#endif

#ifndef PRODUCT_HOME_PREMIUM_N
#define PRODUCT_HOME_PREMIUM_N 0x0000001A
#endif
#ifndef PRODUCT_HOME_PREMIUM_N_C
#define PRODUCT_HOME_PREMIUM_N_C "Home Premium Edition "
#endif

#ifndef PRODUCT_HOME_SERVER
#define PRODUCT_HOME_SERVER 0x00000013
#endif
#ifndef PRODUCT_HOME_SERVER_C
#define PRODUCT_HOME_SERVER_C "Home Server Edition "
#endif

#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT
#define PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT 0x0000001E
#endif
#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT_C
#define PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT_C "Essential Business Server Management Server "
#endif

#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING
#define PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING 0x00000020
#endif
#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING_C
#define PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING_C "Essential Business Server Messaging Server "
#endif

#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY
#define PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY 0x0000001F
#endif
#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY_C
#define PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY_C "Essential Business Server Security Server "
#endif

#ifndef PRODUCT_SERVER_FOR_SMALLBUSINESS
#define PRODUCT_SERVER_FOR_SMALLBUSINESS 0x00000018
#endif
#ifndef PRODUCT_SERVER_FOR_SMALLBUSINESS_C
#define PRODUCT_SERVER_FOR_SMALLBUSINESS_C "Small Business Edition "
#endif

#ifndef PRODUCT_SMALLBUSINESS_SERVER
#define PRODUCT_SMALLBUSINESS_SERVER 0x00000009
#endif
#ifndef PRODUCT_SMALLBUSINESS_SERVER_C
#define PRODUCT_SMALLBUSINESS_SERVER_C "Small Business Server "
#endif

#ifndef PRODUCT_SMALLBUSINESS_SERVER_PREMIUM
#define PRODUCT_SMALLBUSINESS_SERVER_PREMIUM 0x00000019
#endif
#ifndef PRODUCT_SMALLBUSINESS_SERVER_PREMIUM_C
#define PRODUCT_SMALLBUSINESS_SERVER_PREMIUM_C "Small Business Server Premium Edition "
#endif

#ifndef PRODUCT_STANDARD_SERVER
#define PRODUCT_STANDARD_SERVER 0x00000007
#endif
#ifndef PRODUCT_STANDARD_SERVER_C
#define PRODUCT_STANDARD_SERVER_C "Standard Edition "
#endif

#ifndef PRODUCT_STANDARD_SERVER_CORE
#define PRODUCT_STANDARD_SERVER_CORE 0x0000000D
#endif
#ifndef PRODUCT_STANDARD_SERVER_CORE_C
#define PRODUCT_STANDARD_SERVER_CORE_C "Standard Edition (core) "
#endif

#ifndef PRODUCT_STANDARD_SERVER_CORE_V
#define PRODUCT_STANDARD_SERVER_CORE_V 0x00000028
#endif
#ifndef PRODUCT_STANDARD_SERVER_CORE_V_C
#define PRODUCT_STANDARD_SERVER_CORE_V_C "Standard Edition "
#endif

#ifndef PRODUCT_STANDARD_SERVER_V
#define PRODUCT_STANDARD_SERVER_V 0x00000024
#endif
#ifndef PRODUCT_STANDARD_SERVER_V_C
#define PRODUCT_STANDARD_SERVER_V_C "Standard Edition "
#endif

#ifndef PRODUCT_STARTER
#define PRODUCT_STARTER 0x0000000B
#endif
#ifndef PRODUCT_STARTER_C
#define PRODUCT_STARTER_C "Starter Edition "
#endif

#ifndef PRODUCT_STORAGE_ENTERPRISE_SERVER
#define PRODUCT_STORAGE_ENTERPRISE_SERVER 0x00000017
#endif
#ifndef PRODUCT_STORAGE_ENTERPRISE_SERVER_C
#define PRODUCT_STORAGE_ENTERPRISE_SERVER_C "Storage Server Enterprise Edition "
#endif

#ifndef PRODUCT_STORAGE_EXPRESS_SERVER
#define PRODUCT_STORAGE_EXPRESS_SERVER 0x00000014
#endif
#ifndef PRODUCT_STORAGE_EXPRESS_SERVER_C
#define PRODUCT_STORAGE_EXPRESS_SERVER_C "Storage Server Express Edition "
#endif

#ifndef PRODUCT_STORAGE_STANDARD_SERVER
#define PRODUCT_STORAGE_STANDARD_SERVER 0x00000015
#endif
#ifndef PRODUCT_STORAGE_STANDARD_SERVER_C
#define PRODUCT_STORAGE_STANDARD_SERVER_C "Storage Server Standard Edition "
#endif

#ifndef PRODUCT_STORAGE_WORKGROUP_SERVER
#define PRODUCT_STORAGE_WORKGROUP_SERVER 0x00000016
#endif
#ifndef PRODUCT_STORAGE_WORKGROUP_SERVER_C
#define PRODUCT_STORAGE_WORKGROUP_SERVER_C "Storage Server Workgroup Edition "
#endif

#ifndef PRODUCT_ULTIMATE
#define PRODUCT_ULTIMATE 0x00000001
#endif
#ifndef PRODUCT_ULTIMATE_C
#define PRODUCT_ULTIMATE_C "Ultimate Edition "
#endif

#ifndef PRODUCT_ULTIMATE_N
#define PRODUCT_ULTIMATE_N 0x0000001C
#endif
#ifndef PRODUCT_ULTIMATE_N_C
#define PRODUCT_ULTIMATE_N_C "Ultimate Edition "
#endif

#ifndef PRODUCT_WEB_SERVER
#define PRODUCT_WEB_SERVER 0x00000011
#endif
#ifndef PRODUCT_WEB_SERVER_C
#define PRODUCT_WEB_SERVER_C "Web Server Edition "
#endif

#ifndef PRODUCT_WEB_SERVER_CORE
#define PRODUCT_WEB_SERVER_CORE 0x0000001D
#endif
#ifndef PRODUCT_WEB_SERVER_CORE_C
#define PRODUCT_WEB_SERVER_CORE_C "Web Server Edition "
#endif

#ifndef PRODUCT_ESSENTIALBUSINESS_SERVER_ADDL
#define PRODUCT_ESSENTIALBUSINESS_SERVER_ADDL 0x0000003C
#endif
#ifndef PRODUCT_ESSENTIALBUSINESS_SERVER_ADDL_C
#define PRODUCT_ESSENTIALBUSINESS_SERVER_ADDL_C "Essential Server Solution Additional "
#endif

#ifndef PRODUCT_ESSENTIALBUSINESS_SERVER_ADDLSVC
#define PRODUCT_ESSENTIALBUSINESS_SERVER_ADDLSVC 0x0000003E
#endif
#ifndef PRODUCT_ESSENTIALBUSINESS_SERVER_ADDLSVC_C
#define PRODUCT_ESSENTIALBUSINESS_SERVER_ADDLSVC_C "Essential Server Solution Additional SVC "
#endif

#ifndef PRODUCT_ESSENTIALBUSINESS_SERVER_MGMT
#define PRODUCT_ESSENTIALBUSINESS_SERVER_MGMT 0x0000003B
#endif
#ifndef PRODUCT_ESSENTIALBUSINESS_SERVER_MGMT_C
#define PRODUCT_ESSENTIALBUSINESS_SERVER_MGMT_C "Essential Server Solution Management "
#endif

#ifndef PRODUCT_ESSENTIALBUSINESS_SERVER_MGMTSVC
#define PRODUCT_ESSENTIALBUSINESS_SERVER_MGMTSVC 0x0000003D
#endif
#ifndef PRODUCT_ESSENTIALBUSINESS_SERVER_MGMTSVC_C
#define PRODUCT_ESSENTIALBUSINESS_SERVER_MGMTSVC_C "Essential Server Solution Management SVC "
#endif

#ifndef PRODUCT_HOME_PREMIUM_SERVER
#define PRODUCT_HOME_PREMIUM_SERVER 0x00000022
#endif
#ifndef PRODUCT_HOME_PREMIUM_SERVER_C
#define PRODUCT_HOME_PREMIUM_SERVER_C "Home Server 2011 "
#endif

#ifndef PRODUCT_HYPERV
#define PRODUCT_HYPERV 0x0000002A
#endif
#ifndef PRODUCT_HYPERV_C
#define PRODUCT_HYPERV_C "Hyper-V Server "
#endif

#ifndef PRODUCT_MULTIPOINT_PREMIUM_SERVER
#define PRODUCT_MULTIPOINT_PREMIUM_SERVER 0x0000004D
#endif
#ifndef PRODUCT_MULTIPOINT_PREMIUM_SERVER_C
#define PRODUCT_MULTIPOINT_PREMIUM_SERVER_C "MultiPoint Server Premium (full installation) "
#endif

#ifndef PRODUCT_MULTIPOINT_STANDARD_SERVER
#define PRODUCT_MULTIPOINT_STANDARD_SERVER 0x0000004C
#endif
#ifndef PRODUCT_MULTIPOINT_STANDARD_SERVER_C
#define PRODUCT_MULTIPOINT_STANDARD_SERVER_C "MultiPoint Server Standard (full installation) "
#endif

#ifndef PRODUCT_STANDARD_SERVER_SOLUTIONS
#define PRODUCT_STANDARD_SERVER_SOLUTIONS 0x00000034
#endif
#ifndef PRODUCT_STANDARD_SERVER_SOLUTIONS_C
#define PRODUCT_STANDARD_SERVER_SOLUTIONS_C "Server Solutions Premium "
#endif

#ifndef PRODUCT_STORAGE_WORKGROUP_SERVER_CORE
#define PRODUCT_STORAGE_WORKGROUP_SERVER_CORE 0x0000002D
#endif
#ifndef PRODUCT_STORAGE_WORKGROUP_SERVER_CORE_C
#define PRODUCT_STORAGE_WORKGROUP_SERVER_CORE_C "Storage Server Workgroup (core installation) "
#endif

#ifndef FIRST_BUILD_WINDOWS_11
#define FIRST_BUILD_WINDOWS_11 22000
#endif

#define mkstemp(x) 0
#define mkdir(x, y) mkdir(x)
#endif /* WIN32 */

#ifdef WIN32
int isVista;
#endif

const char *__local_name = "unset";

/* Set the name of the starting program */
void OS_SetName(const char *name)
{
    __local_name = name;
    return;
}


time_t File_DateofChange(const char *file)
{
    struct stat file_status;

    if (stat(file, &file_status) < 0) {
        return (-1);
    }

    return (file_status.st_mtime);
}


ino_t File_Inode(const char *file)
{
    struct stat buffer;
    return stat(file, &buffer) ? 0 : buffer.st_ino;
}


int IsDir(const char *file)
{
    struct stat file_status;
    if (stat(file, &file_status) < 0) {
        return (-1);
    }
    if (S_ISDIR(file_status.st_mode)) {
        return (0);
    }
    return (-1);
}


int check_path_type(const char *dir)
{
    DIR *dp;
    int retval;

    if (dp = opendir(dir), dp) {
        retval = 2;
        closedir(dp);
    } else if (errno == ENOTDIR){
        retval = 1;
    } else {
        retval = 0;
    }
    return retval;
}


int IsFile(const char *file) {
    struct stat buf;
    return (!stat(file, &buf) && S_ISREG(buf.st_mode)) ? 0 : -1;
}

#ifndef WIN32

int IsSocket(const char * file) {
    struct stat buf;
    return (!stat(file, &buf) && S_ISSOCK(buf.st_mode)) ? 0 : -1;
}


int IsLink(const char * file) {
    struct stat buf;
    return (!lstat(file, &buf) && S_ISLNK(buf.st_mode)) ? 0 : -1;
}

#endif // WIN32


off_t FileSize(const char * path) {
    struct stat buf;
    return stat(path, &buf) ? -1 : buf.st_size;
}


#ifndef WIN32

float DirSize(const char *path) {
    struct dirent *dir;
    struct stat buf;
    DIR *directory;
    float folder_size = 0.0;
    float file_size = 0.0;
    char *entry;

    if (directory = opendir(path), directory == NULL) {
        mdebug2("Couldn't open directory '%s'.", path);
        return -1;
    }

    while ((dir = readdir(directory)) != NULL) {
        // Ignore . and ..
        if (strcmp(dir->d_name, ".") == 0 || strcmp(dir->d_name, "..") == 0) {
            continue;
        }

        os_malloc(strlen(path) + strlen(dir->d_name) + 2, entry);
        snprintf(entry, strlen(path) + 2 + strlen(dir->d_name), "%s/%s", path, dir->d_name);

        if (stat(entry, &buf) == -1) {
            os_free(entry);
            closedir(directory);
            return 0;
        }

        // Recursion if the path points to a directory
        switch (buf.st_mode & S_IFMT) {
        case S_IFDIR:
            folder_size += DirSize(entry);
            break;

        case S_IFREG:
            if (file_size = FileSize(entry), file_size != -1) {
                folder_size += file_size;
            }

            break;

        default:
            break;
        }

        os_free(entry);
    }

    closedir(directory);

    return folder_size;
}

int CreatePID(const char *name, int pid)
{
    char file[256];
    FILE *fp;

    snprintf(file, 255, "%s/%s-%d.pid", OS_PIDFILE, name, pid);

    fp = wfopen(file, "a");
    if (!fp) {
        return (-1);
    }

    fprintf(fp, "%d\n", pid);
    if (chmod(file, 0640) != 0) {
        merror(CHMOD_ERROR, file, errno, strerror(errno));
        fclose(fp);
        return (-1);
    }

    if (fclose(fp)) {
        merror("Could not write PID file '%s': %s (%d)", file, strerror(errno), errno);
        return -1;
    }

    return (0);
}


char *GetRandomNoise()
{
    FILE *fp;
    char buf[2048 + 1];
    size_t n;

    /* Reading urandom */
    fp = wfopen("/dev/urandom", "r");
    if(!fp)
    {
        return(NULL);
    }

    n = fread(buf, 1, 2048, fp);
    fclose(fp);

    if (n == 2048) {
        buf[2048] = '\0';
        return(strdup(buf));
    } else {
        return NULL;
    }
}

int DeletePID(const char *name)
{
    char file[256] = {'\0'};

    snprintf(file, 255, "%s/%s-%d.pid", OS_PIDFILE, name, (int)getpid());

    if (File_DateofChange(file) < 0) {
        return (-1);
    }

    if (unlink(file)) {
        mferror(DELETE_ERROR, file, errno, strerror(errno));
        return (-1);
    }

    return (0);
}
#endif

void DeleteState() {
    char path[PATH_MAX + 1];

    if (strcmp(__local_name, "unset")) {
#ifdef WIN32
        snprintf(path, sizeof(path), "%s.state", __local_name);
#else
        snprintf(path, sizeof(path), OS_PIDFILE "/%s.state", __local_name);
#endif
        unlink(path);
    } else {
        merror("At DeleteState(): __local_name is unset.");
    }
}


int UnmergeFiles(const char *finalpath, const char *optdir, int mode, char ***unmerged_files)
{
    int ret = 1;
    int state_ok;
    int file_count = 0;
    size_t i = 0, n = 0, files_size = 0;
    char *files;
    char * copy;
    char final_name[2048 + 1];
    char buf[2048 + 1];
    char *file_name;
    FILE *fp;
    FILE *finalfp;

    finalfp = wfopen(finalpath, mode == OS_BINARY ? "rb" : "r");
    if (!finalfp) {
        merror("Unable to read merged file: '%s' due to [(%d)-(%s)].", finalpath, errno, strerror(errno));
        return (0);
    }

    /* Finds index of the last element on the list */
    if (unmerged_files != NULL) {
        for(file_count = 0; *(*unmerged_files + file_count); file_count++);
    }

    while (1) {
        /* Read header portion */
        if (fgets(buf, sizeof(buf) - 1, finalfp) == NULL) {
            break;
        }

        /* Initiator */
        if (buf[0] != '!') {
            continue;
        }

        /* Get file size and name */
        files_size = (size_t) atol(buf + 1);

        files = strchr(buf, '\n');
        if (files) {
            *files = '\0';
        }

        files = strchr(buf, ' ');
        if (!files) {
            ret = 0;
            continue;
        }
        files++;
        state_ok = 1;

        if (optdir) {
            snprintf(final_name, 2048, "%s/%s", optdir, files);

            // Check that final_name is inside optdir

            if (w_ref_parent_folder(final_name)) {
                merror("Unmerging '%s': unable to unmerge '%s' (it contains '..')", finalpath, final_name);
                state_ok = 0;
            }
        } else {
            strncpy(final_name, files, 2048);
            final_name[2048] = '\0';
        }

        // Create directory

        copy = strdup(final_name);

        if (mkdir_ex(dirname(copy))) {
            merror("Unmerging '%s': couldn't create directory '%s'", finalpath, files);
            state_ok = 0;
        }

        free(copy);

        /* Create temporary file */
        char tmp_file[strlen(final_name) + 7];
        snprintf(tmp_file, sizeof(tmp_file), "%sXXXXXX", final_name);

        if (mkstemp_ex(tmp_file) == -1) {
            merror("Unmerging '%s': could not create temporary file for '%s'", finalpath, files);
            state_ok = 0;
        }

        /* Open filename */

        if (state_ok) {
            if (fp = wfopen(tmp_file, mode == OS_BINARY ? "wb" : "w"), !fp) {
                ret = 0;
                merror("Unable to unmerge file '%s' due to [(%d)-(%s)].", tmp_file, errno, strerror(errno));
            }
        } else {
            fp = NULL;
            ret = 0;
        }

        if (files_size < sizeof(buf) - 1) {
            i = files_size;
            files_size = 0;
        } else {
            i = sizeof(buf) - 1;
            files_size -= sizeof(buf) - 1;
        }

        while ((n = fread(buf, 1, i, finalfp)) > 0) {
            buf[n] = '\0';

            if (fp) {
                fwrite(buf, n, 1, fp);
            }

            if (files_size == 0) {
                break;
            } else {
                if (files_size < sizeof(buf) - 1) {
                    i = files_size;
                    files_size = 0;
                } else {
                    i = sizeof(buf) - 1;
                    files_size -= sizeof(buf) - 1;
                }
            }
        }

        if (fp) {
            fclose(fp);
        }

        /* Mv to original name */
        if (rename_ex(tmp_file, final_name) != 0) {
            unlink(tmp_file);
            ret = 0;
            break;
        }

        if (unmerged_files != NULL) {
            /* Removes path from file name */
            file_name = strrchr(final_name, '/');
            if (file_name) {
                file_name++;
            }
            else {
                file_name = final_name;
            }

            /* Appends file name to unmerged files list */
            os_realloc(*unmerged_files, (file_count + 2) * sizeof(char *), *unmerged_files);
            os_strdup(file_name, *(*unmerged_files + file_count));
            file_count++;
        }
    }

    if (unmerged_files != NULL) {
        *(*unmerged_files + file_count) = NULL;
    }

    fclose(finalfp);
    return (ret);
}


int TestUnmergeFiles(const char *finalpath, int mode)
{
    int ret = 1;
    size_t i = 0, n = 0, files_size = 0, read_bytes = 0,data_size = 0;
    char *files;
    char buf[2048 + 1];
    FILE *finalfp;

    finalfp = wfopen(finalpath, mode == OS_BINARY ? "rb" : "r");
    if (!finalfp) {
        merror("Unable to read merged file: '%s'.", finalpath);
        return (0);
    }

    while (1) {
        /* Read header portion */
        if (fgets(buf, sizeof(buf) - 1, finalfp) == NULL) {
            break;
        }

        /* Initiator */
        switch(buf[0]) {
            case '#':
                continue;
            case '!':
                goto parse;
            default:
                ret = 0;
                goto end;
        }

parse:
        /* Get file size and name */
        files_size = (size_t) atol(buf + 1);
        data_size = files_size;

        files = strchr(buf, '\n');
        if (files) {
            *files = '\0';
        }

        files = strchr(buf, ' ');
        if (!files) {
            ret = 0;
            continue;
        }
        files++;

        /* Check for file name */
        if(*files == '\0') {
            ret = 0;
            goto end;
        }

        if (files_size < sizeof(buf) - 1) {
            i = files_size;
            files_size = 0;
        } else {
            i = sizeof(buf) - 1;
            files_size -= sizeof(buf) - 1;
        }

        read_bytes = 0;
        while ((n = fread(buf, 1, i, finalfp)) > 0) {
            buf[n] = '\0';
            read_bytes += n;

            if (files_size == 0) {
                break;
            } else {
                if (files_size < sizeof(buf) - 1) {
                    i = files_size;
                    files_size = 0;
                } else {
                    i = sizeof(buf) - 1;
                    files_size -= sizeof(buf) - 1;
                }
            }
        }

        if(read_bytes != data_size){
            ret = 0;
            goto end;
        }

    }
end:
    fclose(finalfp);
    return (ret);
}


int MergeAppendFile(FILE *finalfp, const char *files, int path_offset)
{
    size_t n = 0;
    long files_size = 0;
    long files_final_size = 0;
    char buf[2048 + 1];
    FILE *fp = NULL;

    if (path_offset < 0) {
        char filename[PATH_MAX];
        char * basedir;

        // Create default basedir

        strncpy(filename, files, sizeof(filename));
        filename[sizeof(filename) - 1] = '\0';
        basedir = dirname(filename);
        path_offset = strlen(basedir);

        if (basedir[path_offset - 1] != '/') {
            path_offset++;
        }
    }

    if (fp = wfopen(files, "r"), fp == NULL) {
        merror("Unable to open file: '%s' due to [(%d)-(%s)].", files, errno, strerror(errno));
        return (0);
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        merror("Unable to set EOF offset in file: '%s', due to [(%d)-(%s)].", files, errno, strerror(errno));
        fclose(fp);
        return (0);
    }

    files_size = ftell(fp);
    if (files_size == 0) {
        mwarn("File '%s' is empty.", files);
    }

    fprintf(finalfp, "!%ld %s\n", files_size, files + path_offset);

    if (fseek(fp, 0, SEEK_SET) != 0) {
        merror("Unable to set the offset in file: '%s', due to [(%d)-(%s)].", files, errno, strerror(errno));
        fclose(fp);
        return (0);
    }

    while ((n = fread(buf, 1, sizeof(buf) - 1, fp)) > 0) {
        buf[n] = '\0';
        fwrite(buf, n, 1, finalfp);
    }

    files_final_size = ftell(fp);

    fclose(fp);

    if (files_size != files_final_size) {
        merror("File '%s' was modified after getting its size.", files);
        return (0);
    }

    return (1);
}


int checkBinaryFile(const char *f_name) {
    FILE *fp;
    char str[OS_MAXSTR + 1];
    fpos_t fp_pos;
    int64_t offset;
    int64_t rbytes;

    str[OS_MAXSTR] = '\0';

    fp = wfopen(f_name, "r");

     if (!fp) {
        merror("Unable to open file '%s' due to [(%d)-(%s)].", f_name, errno, strerror(errno));
        return 1;
    }

    /* Get initial file location */
    fgetpos(fp, &fp_pos);

    for (offset = w_ftell(fp); fgets(str, OS_MAXSTR + 1, fp) != NULL; offset += rbytes) {
        rbytes = w_ftell(fp) - offset;

        /* Flow control */
        if (rbytes <= 0 || (rbytes > OS_MAXSTR + 1)) {
            fclose(fp);
            return 1;
        }

        /* Get the last occurrence of \n */
        if (str[rbytes - 1] == '\n') {
            str[rbytes - 1] = '\0';

            if ((long)strlen(str) != rbytes - 1)
            {
                mdebug2("Line contains some zero-bytes (valid=" FTELL_TT "/ total=" FTELL_TT ").", FTELL_INT64 strlen(str), FTELL_INT64 rbytes - 1);
                fclose(fp);
                return 1;
            }
        }
    }
    fclose(fp);
    return 0;
}


#ifndef WIN32
/* Get basename of path */
char *basename_ex(char *path)
{
    return (basename(path));
}

/* Rename file or directory */
int rename_ex(const char *source, const char *destination)
{
    if (rename(source, destination)) {
        mferror(RENAME_ERROR, source, destination, errno, strerror(errno));

        return (-1);
    }

    return (0);
}

/* Create a temporary file */
int mkstemp_ex(char *tmp_path)
{
    int fd;
    mode_t old_mask = umask(0177);

    fd = mkstemp(tmp_path);
    umask(old_mask);

    if (fd == -1) {
        mferror(MKSTEMP_ERROR, tmp_path, errno, strerror(errno));

        return (-1);
    }

    /* mkstemp() only implicitly does this in POSIX 2008 */
    if (fchmod(fd, 0600) == -1) {
        close(fd);

        mferror(CHMOD_ERROR, tmp_path, errno, strerror(errno));

        if (unlink(tmp_path)) {
            mferror(DELETE_ERROR, tmp_path, errno, strerror(errno));
        }

        return (-1);
    }

    close(fd);
    return (0);
}


/* Get uname. Memory must be freed after use */
const char *getuname()
{
    struct utsname uts_buf;
    static char muname[512] = "";
    os_info *read_version;

    if (!muname[0]){
        if (read_version = get_unix_version(), read_version){
            snprintf(muname, 512, "%s |%s |%s |%s |%s [%s|%s: %s] - %s %s",
                    read_version->sysname,
                    read_version->nodename,
                    read_version->release,
                    read_version->version,
                    read_version->machine,
                    read_version->os_name,
                    read_version->os_platform,
                    read_version->os_version,
                    __ossec_name, __ossec_version);

            free_osinfo(read_version);
        }
        else if (uname(&uts_buf) >= 0) {
            snprintf(muname, 512, "%s %s %s %s %s - %s %s",
                     uts_buf.sysname,
                     uts_buf.nodename,
                     uts_buf.release,
                     uts_buf.version,
                     uts_buf.machine,
                     __ossec_name, __ossec_version);
        } else {
            snprintf(muname, 512, "No system info available - %s %s",
                     __ossec_name, __ossec_version);
        }
    }

    return muname;
}


/* Daemonize a process without closing stdin/stdout/stderr */
void goDaemonLight()
{
    pid_t pid;

    pid = fork();

    if (pid < 0) {
        merror(FORK_ERROR, errno, strerror(errno));
        return;
    } else if (pid) {
        exit(0);
    }

    /* Become session leader */
    if (setsid() < 0) {
        merror(SETSID_ERROR, errno, strerror(errno));
        return;
    }

    /* Fork again */
    pid = fork();
    if (pid < 0) {
        merror(FORK_ERROR, errno, strerror(errno));
        return;
    } else if (pid) {
        exit(0);
    }

    dup2(1, 2);

    nowDaemon();
}

/* Daemonize a process */
void goDaemon()
{
    int fd;
    pid_t pid;

    pid = fork();
    if (pid < 0) {
        merror(FORK_ERROR, errno, strerror(errno));
        return;
    } else if (pid) {
        exit(0);
    }

    /* Become session leader */
    if (setsid() < 0) {
        merror(SETSID_ERROR, errno, strerror(errno));
        return;
    }

    /* Fork again */
    pid = fork();
    if (pid < 0) {
        merror(FORK_ERROR, errno, strerror(errno));
        return;
    } else if (pid) {
        exit(0);
    }

    /* Dup stdin, stdout and stderr to /dev/null */
    if ((fd = open("/dev/null", O_RDWR)) >= 0) {
        dup2(fd, 0);
        dup2(fd, 1);
        dup2(fd, 2);

        close(fd);
    }

    nowDaemon();
}

// Check if a program is available in the system PATH.

bool is_program_available(const char *program) {
    if (!program || !*program) {
        return false;
    }

    const char *path_env = getenv("PATH");
    if (!path_env) {
        return false;
    }

    char *path = strdup(path_env);
    if (!path) {
        return false;
    }

    bool found = false;
    char *saveptr = NULL;
    char *dir = strtok_r(path, ":", &saveptr);

    while (dir) {
        char fullpath[512];
        snprintf(fullpath, sizeof(fullpath), "%s/%s", dir, program);
        if (access(fullpath, X_OK) == 0) {
            found = true;
            break;
        }

        dir = strtok_r(NULL, ":", &saveptr);
    }

    free(path);
    return found;
}

#else /* WIN32 */

int checkVista()
{
    /* Check if the system is Vista (must be called during the startup) */
    isVista = 0;

    OSVERSIONINFOEX osvi = { .dwOSVersionInfoSize = sizeof(OSVERSIONINFOEX) };
    BOOL bOsVersionInfoEx;

    if (bOsVersionInfoEx = GetVersionEx ((OSVERSIONINFO *) &osvi), !bOsVersionInfoEx) {
        osvi.dwOSVersionInfoSize = sizeof(OSVERSIONINFO);
        if (!GetVersionEx((OSVERSIONINFO *)&osvi)) {
            merror("Cannot get Windows version number.");
            return -1;
        }
    }

    if (osvi.dwMajorVersion >= 6) {
        isVista = 1;
    }

    return (isVista);
}


int get_creation_date(char *dir, SYSTEMTIME *utc) {
    HANDLE hdle;
    FILETIME creation_date;
    int retval = 1;

    if (hdle = CreateFile(dir, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS, NULL), hdle == INVALID_HANDLE_VALUE) {
        return retval;
    }

    if (!GetFileTime(hdle, &creation_date, NULL, NULL)) {
        goto end;
    }

    FileTimeToSystemTime(&creation_date, utc);
    retval = 0;
end:
    CloseHandle(hdle);
    return retval;
}


time_t get_UTC_modification_time(const char *file){
    HANDLE hdle;
    FILETIME modification_date;
    if (hdle = CreateFile(file, GENERIC_READ, FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL), \
        hdle == INVALID_HANDLE_VALUE) {
        mferror(FIM_WARN_OPEN_HANDLE_FILE, file, GetLastError());
        return 0;
    }

    if (!GetFileTime(hdle, NULL, NULL, &modification_date)) {
        CloseHandle(hdle);
        mferror(FIM_WARN_GET_FILETIME, file, GetLastError());
        return 0;
    }

    CloseHandle(hdle);

    return (time_t) get_windows_file_time_epoch(modification_date);
}


char *basename_ex(char *path)
{
    return (PathFindFileNameA(path));
}


int rename_ex(const char *source, const char *destination)
{
    BOOL file_created = FALSE;
    DWORD dwFileAttributes = GetFileAttributes(destination);

    if (dwFileAttributes == INVALID_FILE_ATTRIBUTES) {
        // If the destination file does not exist, create it.

        const DWORD dwDesiredAccess = GENERIC_WRITE;
        const DWORD dwShareMode = FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE;
        const DWORD dwCreationDisposition = CREATE_ALWAYS;
        const DWORD dwFlagsAndAttributes = FILE_ATTRIBUTE_NORMAL;

        HANDLE hFile = CreateFile(destination, dwDesiredAccess, dwShareMode, NULL, dwCreationDisposition, dwFlagsAndAttributes, NULL);

        if (hFile == INVALID_HANDLE_VALUE) {
            mferror("Could not create file (%s) which returned (%lu)", destination, GetLastError());
            return -1;
        }

        CloseHandle(hFile);
        file_created = TRUE;
    }

    if (!ReplaceFile(destination, source, NULL, 0, NULL, NULL)) {
        mferror("Could not move (%s) to (%s) which returned (%lu)", source, destination, GetLastError());

        if (file_created) {
            // Delete the destination file as it's been created by this function.
            DeleteFile(destination);
        }

        return (-1);
    }

    return (0);
}


int mkstemp_ex(char *tmp_path)
{
    DWORD dwResult;
    int result;
    int status = -1;

    HANDLE h = NULL;
    PACL pACL = NULL;
    PSECURITY_DESCRIPTOR pSD = NULL;
    EXPLICIT_ACCESS ea[2];
    SECURITY_ATTRIBUTES sa;

    PSID pAdminGroupSID = NULL;
    PSID pSystemGroupSID = NULL;
    SID_IDENTIFIER_AUTHORITY SIDAuthNT = {SECURITY_NT_AUTHORITY};


    if (result = _mktemp_s(tmp_path, strlen(tmp_path) + 1), result) {
        mferror("Could not create temporary file (%s) which returned %d [(%d)-(%s)].", tmp_path, result, errno, strerror(errno));
        return (-1);
    }

    /* Create SID for the BUILTIN\Administrators group */
    result = AllocateAndInitializeSid(
                 &SIDAuthNT,
                 2,
                 SECURITY_BUILTIN_DOMAIN_RID,
                 DOMAIN_ALIAS_RID_ADMINS,
                 0, 0, 0, 0, 0, 0,
                 &pAdminGroupSID
             );

    if (!result) {
        mferror("Could not create BUILTIN\\Administrators group SID which returned (%lu)", GetLastError());

        goto cleanup;
    }

    /* Create SID for the SYSTEM group */
    result = AllocateAndInitializeSid(
                 &SIDAuthNT,
                 1,
                 SECURITY_LOCAL_SYSTEM_RID,
                 0, 0, 0, 0, 0, 0, 0,
                 &pSystemGroupSID
             );

    if (!result) {
        mferror("Could not create SYSTEM group SID which returned (%lu)", GetLastError());

        goto cleanup;
    }

    /* Initialize an EXPLICIT_ACCESS structure for an ACE */
    ZeroMemory(&ea, 2 * sizeof(EXPLICIT_ACCESS));

    /* Add Administrators group */
    ea[0].grfAccessPermissions = GENERIC_ALL;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = NO_INHERITANCE;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[0].Trustee.ptstrName = (LPTSTR)pAdminGroupSID;

    /* Add SYSTEM group */
    ea[1].grfAccessPermissions = GENERIC_ALL;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = NO_INHERITANCE;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[1].Trustee.ptstrName = (LPTSTR)pSystemGroupSID;

    /* Set entries in ACL */
    dwResult = SetEntriesInAcl(2, ea, NULL, &pACL);

    if (dwResult != ERROR_SUCCESS) {
        mferror("Could not set ACL entries which returned (%lu)", dwResult);

        goto cleanup;
    }

    /* Initialize security descriptor */
    pSD = (PSECURITY_DESCRIPTOR)LocalAlloc(
              LPTR,
              SECURITY_DESCRIPTOR_MIN_LENGTH
          );

    if (pSD == NULL) {
        mferror("Could not initialize SECURITY_DESCRIPTOR because of a LocalAlloc() failure which returned (%lu)", GetLastError());

        goto cleanup;
    }

    if (!InitializeSecurityDescriptor(pSD, SECURITY_DESCRIPTOR_REVISION)) {
        mferror("Could not initialize SECURITY_DESCRIPTOR because of an InitializeSecurityDescriptor() failure which returned (%lu)", GetLastError());

        goto cleanup;
    }

    /* Set owner */
    if (!SetSecurityDescriptorOwner(pSD, NULL, FALSE)) {
        mferror("Could not set owner which returned (%lu)", GetLastError());

        goto cleanup;
    }

    /* Set group owner */
    if (!SetSecurityDescriptorGroup(pSD, NULL, FALSE)) {
        mferror("Could not set group owner which returned (%lu)", GetLastError());

        goto cleanup;
    }

    /* Add ACL to security descriptor */
    if (!SetSecurityDescriptorDacl(pSD, TRUE, pACL, FALSE)) {
        mferror("Could not set SECURITY_DESCRIPTOR DACL which returned (%lu)", GetLastError());

        goto cleanup;
    }

    /* Initialize security attributes structure */
    sa.nLength = sizeof (SECURITY_ATTRIBUTES);
    sa.lpSecurityDescriptor = pSD;
    sa.bInheritHandle = FALSE;

    h = CreateFileA(
            tmp_path,
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            NULL
        );

    if (h == INVALID_HANDLE_VALUE) {
        mferror("Could not create temporary file (%s) which returned (%lu)", tmp_path, GetLastError());

        goto cleanup;
    }

    if (!CloseHandle(h)) {
        mferror("Could not close file handle to (%s) which returned (%lu)", tmp_path, GetLastError());

        goto cleanup;
    }

    /* Success */
    status = 0;

cleanup:
    if (pAdminGroupSID) {
        FreeSid(pAdminGroupSID);
    }

    if (pSystemGroupSID) {
        FreeSid(pSystemGroupSID);
    }

    if (pACL) {
        LocalFree(pACL);
    }

    if (pSD) {
        LocalFree(pSD);
    }

    return (status);
}


const char *getuname()
{
    int ret_size = OS_SIZE_1024 - 2;
    static char ret[OS_SIZE_1024 + 1] = "";
    char os_v[128 + 1];
    int add_infoEx = 1;

    typedef void (WINAPI * PGNSI)(LPSYSTEM_INFO);
    typedef BOOL (WINAPI * PGPI)(DWORD, DWORD, DWORD, DWORD, PDWORD);

    /* See http://msdn.microsoft.com/en-us/library/windows/desktop/ms724429%28v=vs.85%29.aspx */
    OSVERSIONINFOEX osvi;
    SYSTEM_INFO si = {0};
    PGNSI pGNSI;
    PGPI pGPI;
    BOOL bOsVersionInfoEx;
    DWORD dwType;

    ZeroMemory(&osvi, sizeof(OSVERSIONINFOEX));
    osvi.dwOSVersionInfoSize = sizeof(OSVERSIONINFOEX);

    if (!(bOsVersionInfoEx = GetVersionEx ((OSVERSIONINFO *) &osvi))) {
        osvi.dwOSVersionInfoSize = sizeof(OSVERSIONINFO);
        if (!GetVersionEx((OSVERSIONINFO *)&osvi)) {
            return (NULL);
        }
    }

    if (ret[0] != '\0') {
        return ret;
    }

    switch (osvi.dwPlatformId) {
        /* Test for the Windows NT product family */
        case VER_PLATFORM_WIN32_NT:
            if (osvi.dwMajorVersion == 6 && (osvi.dwMinorVersion == 0 || osvi.dwMinorVersion == 1) ) {
                if (osvi.dwMinorVersion == 0) {
                    if (osvi.wProductType == VER_NT_WORKSTATION ) {
                        strncat(ret, "Microsoft Windows Vista ", ret_size - 1);
                    } else {
                        strncat(ret, "Microsoft Windows Server 2008 ", ret_size - 1);
                    }
                } else if (osvi.dwMinorVersion == 1) {
                    if (osvi.wProductType == VER_NT_WORKSTATION ) {
                        strncat(ret, "Microsoft Windows 7 ", ret_size - 1);
                    } else {
                        strncat(ret, "Microsoft Windows Server 2008 R2 ", ret_size - 1);
                    }
                }

                ret_size -= strlen(ret) + 1;


                /* Get product version */
                pGPI = (PGPI) GetProcAddress(
                              GetModuleHandle(TEXT("kernel32.dll")),
                              "GetProductInfo");

                if (osvi.dwMajorVersion == 6 && osvi.dwMinorVersion == 0)
                    pGPI( 6, 0, 0, 0, &dwType);
                else
                    pGPI( 6, 1, 0, 0, &dwType);

                switch (dwType) {
                    case PRODUCT_UNLICENSED:
                        strncat(ret, PRODUCT_UNLICENSED_C, ret_size - 1);
                        break;
                    case PRODUCT_BUSINESS:
                        strncat(ret, PRODUCT_BUSINESS_C, ret_size - 1);
                        break;
                    case PRODUCT_BUSINESS_N:
                        strncat(ret, PRODUCT_BUSINESS_N_C, ret_size - 1);
                        break;
                    case PRODUCT_CLUSTER_SERVER:
                        strncat(ret, PRODUCT_CLUSTER_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_DATACENTER_SERVER:
                        strncat(ret, PRODUCT_DATACENTER_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_DATACENTER_SERVER_CORE:
                        strncat(ret, PRODUCT_DATACENTER_SERVER_CORE_C, ret_size - 1);
                        break;
                    case PRODUCT_DATACENTER_SERVER_CORE_V:
                        strncat(ret, PRODUCT_DATACENTER_SERVER_CORE_V_C, ret_size - 1);
                        break;
                    case PRODUCT_DATACENTER_SERVER_V:
                        strncat(ret, PRODUCT_DATACENTER_SERVER_V_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE:
                        strncat(ret, PRODUCT_ENTERPRISE_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_N:
                        strncat(ret, PRODUCT_ENTERPRISE_N_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_SERVER:
                        strncat(ret, PRODUCT_ENTERPRISE_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_SERVER_CORE:
                        strncat(ret, PRODUCT_ENTERPRISE_SERVER_CORE_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_SERVER_CORE_V:
                        strncat(ret, PRODUCT_ENTERPRISE_SERVER_CORE_V_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_SERVER_IA64:
                        strncat(ret, PRODUCT_ENTERPRISE_SERVER_IA64_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_SERVER_V:
                        strncat(ret, PRODUCT_ENTERPRISE_SERVER_V_C, ret_size - 1);
                        break;
                    case PRODUCT_HOME_BASIC:
                        strncat(ret, PRODUCT_HOME_BASIC_C, ret_size - 1);
                        break;
                    case PRODUCT_HOME_BASIC_N:
                        strncat(ret, PRODUCT_HOME_BASIC_N_C, ret_size - 1);
                        break;
                    case PRODUCT_HOME_PREMIUM:
                        strncat(ret, PRODUCT_HOME_PREMIUM_C, ret_size - 1);
                        break;
                    case PRODUCT_HOME_PREMIUM_N:
                        strncat(ret, PRODUCT_HOME_PREMIUM_N_C, ret_size - 1);
                        break;
                    case PRODUCT_HOME_SERVER:
                        strncat(ret, PRODUCT_HOME_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT:
                        strncat(ret, PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT_C, ret_size - 1);
                        break;
                    case PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING:
                        strncat(ret, PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING_C, ret_size - 1);
                        break;
                    case PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY:
                        strncat(ret, PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY_C, ret_size - 1);
                        break;
                    case PRODUCT_SERVER_FOR_SMALLBUSINESS:
                        strncat(ret, PRODUCT_SERVER_FOR_SMALLBUSINESS_C, ret_size - 1);
                        break;
                    case PRODUCT_SMALLBUSINESS_SERVER:
                        strncat(ret, PRODUCT_SMALLBUSINESS_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_SMALLBUSINESS_SERVER_PREMIUM:
                        strncat(ret, PRODUCT_SMALLBUSINESS_SERVER_PREMIUM_C, ret_size - 1);
                        break;
                    case PRODUCT_STANDARD_SERVER:
                        strncat(ret, PRODUCT_STANDARD_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_STANDARD_SERVER_CORE:
                        strncat(ret, PRODUCT_STANDARD_SERVER_CORE_C, ret_size - 1);
                        break;
                    case PRODUCT_STANDARD_SERVER_CORE_V:
                        strncat(ret, PRODUCT_STANDARD_SERVER_CORE_V_C, ret_size - 1);
                        break;
                    case PRODUCT_STANDARD_SERVER_V:
                        strncat(ret, PRODUCT_STANDARD_SERVER_V_C, ret_size - 1);
                        break;
                    case PRODUCT_STARTER:
                        strncat(ret, PRODUCT_STARTER_C, ret_size - 1);
                        break;
                    case PRODUCT_STORAGE_ENTERPRISE_SERVER:
                        strncat(ret, PRODUCT_STORAGE_ENTERPRISE_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_STORAGE_EXPRESS_SERVER:
                        strncat(ret, PRODUCT_STORAGE_EXPRESS_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_STORAGE_STANDARD_SERVER:
                        strncat(ret, PRODUCT_STORAGE_STANDARD_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_STORAGE_WORKGROUP_SERVER:
                        strncat(ret, PRODUCT_STORAGE_WORKGROUP_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_ULTIMATE:
                        strncat(ret, PRODUCT_ULTIMATE_C, ret_size - 1);
                        break;
                    case PRODUCT_ULTIMATE_N:
                        strncat(ret, PRODUCT_ULTIMATE_N_C, ret_size - 1);
                        break;
                    case PRODUCT_WEB_SERVER:
                        strncat(ret, PRODUCT_WEB_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_WEB_SERVER_CORE:
                        strncat(ret, PRODUCT_WEB_SERVER_CORE_C, ret_size - 1);
                        break;

                }
                ret_size -= strlen(ret) + 1;
            } else if (osvi.dwMajorVersion == 6 && (osvi.dwMinorVersion == 2 || osvi.dwMinorVersion == 3)) {
                // Read Windows Version from registry
                DWORD dwRet;
                HKEY RegistryKey;
                const DWORD size = 1024;
                TCHAR value[size];
                DWORD dwCount = size;
                add_infoEx = 0;

                if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, TEXT("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"), 0, KEY_READ | KEY_WOW64_64KEY , &RegistryKey) != ERROR_SUCCESS) {
                    merror("Error opening Windows registry.");
                }

                dwRet = RegQueryValueEx(RegistryKey, TEXT("ProductName"), NULL, NULL, (LPBYTE)value, &dwCount);
                if (dwRet != ERROR_SUCCESS) {
                    merror("Error reading Windows registry. (Error %u)",(unsigned int)dwRet);
                    strncat(ret, "Microsoft Windows undefined version", ret_size - 1);
                }
                else {
                    RegCloseKey(RegistryKey);
                    strncat(ret, "Microsoft ", ret_size - 1);
                    strncat(ret, value, ret_size - 1);
                }
                ret_size -= strlen(ret) + 1;
            } else if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 2) {
                pGNSI = (PGNSI)(LPSYSTEM_INFO)GetProcAddress(
                            GetModuleHandle("kernel32.dll"),
                            "GetNativeSystemInfo");
                if (NULL != pGNSI) {
                    pGNSI(&si);
                } else {
                    mwarn("It was not possible to retrieve GetNativeSystemInfo from kernek32.dll");
                }

                if ( GetSystemMetrics(89) )
                    strncat(ret, "Microsoft Windows Server 2003 R2 ",
                            ret_size - 1);
                else if (osvi.wProductType == VER_NT_WORKSTATION &&
                         si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) {
                    strncat(ret,
                            "Microsoft Windows XP Professional x64 Edition ",
                            ret_size - 1 );
                } else {
                    strncat(ret, "Microsoft Windows Server 2003, ", ret_size - 1);
                }

                ret_size -= strlen(ret) + 1;
            } else if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 1) {
                strncat(ret, "Microsoft Windows XP ", ret_size - 1);

                ret_size -= strlen(ret) + 1;
            } else if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 0) {
                strncat(ret, "Microsoft Windows 2000 ", ret_size - 1);

                ret_size -= strlen(ret) + 1;
            } else if (osvi.dwMajorVersion <= 4) {
                strncat(ret, "Microsoft Windows NT ", ret_size - 1);

                ret_size -= strlen(ret) + 1;
            } else {
                strncat(ret, "Microsoft Windows Unknown ", ret_size - 1);

                ret_size -= strlen(ret) + 1;
            }

            /* Test for specific product on Windows NT 4.0 SP6 and later */
            if (add_infoEx){
                if (bOsVersionInfoEx) {
                    /* Test for the workstation type */
                    if (osvi.wProductType == VER_NT_WORKSTATION &&
                            si.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64) {
                        if ( osvi.dwMajorVersion == 4 ) {
                            strncat(ret, "Workstation 4.0 ", ret_size - 1);
                        } else if ( osvi.wSuiteMask & VER_SUITE_PERSONAL ) {
                            strncat(ret, "Home Edition ", ret_size - 1);
                        } else {
                            strncat(ret, "Professional ", ret_size - 1);
                        }

                        /* Fix size */
                        ret_size -= strlen(ret) + 1;
                    }

                    /* Test for the server type */
                    else if ( osvi.wProductType == VER_NT_SERVER ||
                              osvi.wProductType == VER_NT_DOMAIN_CONTROLLER ) {
                        if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 2) {
                            if (si.wProcessorArchitecture ==
                                    PROCESSOR_ARCHITECTURE_IA64 ) {
                                if ( osvi.wSuiteMask & VER_SUITE_DATACENTER )
                                    strncat(ret,
                                            "Datacenter Edition for Itanium-based Systems ",
                                            ret_size - 1);
                                else if ( osvi.wSuiteMask & VER_SUITE_ENTERPRISE )
                                    strncat(ret,
                                            "Enterprise Edition for Itanium-based Systems ",
                                            ret_size - 1);

                                ret_size -= strlen(ret) + 1;
                            } else if ( si.wProcessorArchitecture ==
                                        PROCESSOR_ARCHITECTURE_AMD64 ) {
                                if ( osvi.wSuiteMask & VER_SUITE_DATACENTER )
                                    strncat(ret, "Datacenter x64 Edition ",
                                            ret_size - 1 );
                                else if ( osvi.wSuiteMask & VER_SUITE_ENTERPRISE )
                                    strncat(ret, "Enterprise x64 Edition ",
                                            ret_size - 1 );
                                else
                                    strncat(ret, "Standard x64 Edition ",
                                            ret_size - 1 );

                                ret_size -= strlen(ret) + 1;
                            } else {
                                if ( osvi.wSuiteMask & VER_SUITE_DATACENTER )
                                    strncat(ret, "Datacenter Edition ",
                                            ret_size - 1 );
                                else if ( osvi.wSuiteMask & VER_SUITE_ENTERPRISE ) {
                                    strncat(ret, "Enterprise Edition ", ret_size - 1);
                                } else if ( osvi.wSuiteMask == VER_SUITE_BLADE ) {
                                    strncat(ret, "Web Edition ", ret_size - 1 );
                                } else {
                                    strncat(ret, "Standard Edition ", ret_size - 1);
                                }

                                ret_size -= strlen(ret) + 1;
                            }
                        } else if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 0) {
                            if ( osvi.wSuiteMask & VER_SUITE_DATACENTER ) {
                                strncat(ret, "Datacenter Server ", ret_size - 1);
                            } else if ( osvi.wSuiteMask & VER_SUITE_ENTERPRISE ) {
                                strncat(ret, "Advanced Server ", ret_size - 1 );
                            } else {
                                strncat(ret, "Server ", ret_size - 1);
                            }

                            ret_size -= strlen(ret) + 1;
                        } else if (osvi.dwMajorVersion <= 4) { /* Windows NT 4.0 */
                            if ( osvi.wSuiteMask & VER_SUITE_ENTERPRISE )
                                strncat(ret, "Server 4.0, Enterprise Edition ",
                                        ret_size - 1 );
                            else {
                                strncat(ret, "Server 4.0 ", ret_size - 1);
                            }

                            ret_size -= strlen(ret) + 1;
                        }
                    }
                }
                /* Test for specific product on Windows NT 4.0 SP5 and earlier */
                else {
                    HKEY hKey;
                    char szProductType[81];
                    DWORD dwBufLen = 80;
                    LONG lRet;

                    lRet = RegOpenKeyEx( HKEY_LOCAL_MACHINE,
                                         "SYSTEM\\CurrentControlSet\\Control\\ProductOptions",
                                         0, KEY_QUERY_VALUE, &hKey );
                    if (lRet == ERROR_SUCCESS) {
                        char __wv[32];

                        lRet = RegQueryValueEx( hKey, "ProductType", NULL, NULL,
                                                (LPBYTE) szProductType, &dwBufLen);
                        RegCloseKey( hKey );

                        if ((lRet == ERROR_SUCCESS) && (dwBufLen < 80) ) {
                            if (lstrcmpi( "WINNT", szProductType) == 0 ) {
                                strncat(ret, "Workstation ", ret_size - 1);
                            } else if (lstrcmpi( "LANMANNT", szProductType) == 0 ) {
                                strncat(ret, "Server ", ret_size - 1);
                            } else if (lstrcmpi( "SERVERNT", szProductType) == 0 ) {
                                strncat(ret, "Advanced Server " , ret_size - 1);
                            }

                            ret_size -= strlen(ret) + 1;

                            memset(__wv, '\0', 32);
                            snprintf(__wv, 31,
                                     "%d.%d ",
                                     (int)osvi.dwMajorVersion,
                                     (int)osvi.dwMinorVersion);

                            strncat(ret, __wv, ret_size - 1);
                            ret_size -= strlen(__wv) + 1;
                        }
                    }
                }
            }
            /* Display service pack (if any) and build number */
            if ( osvi.dwMajorVersion == 4 &&
                    lstrcmpi( osvi.szCSDVersion, "Service Pack 6" ) == 0 ) {
                HKEY hKey;
                LONG lRet;
                char __wp[64];

                memset(__wp, '\0', 64);
                /* Test for SP6 versus SP6a */
                lRet = RegOpenKeyEx( HKEY_LOCAL_MACHINE,
                                     "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Hotfix\\Q246009",
                                     0, KEY_QUERY_VALUE, &hKey );
                if ( lRet == ERROR_SUCCESS )
                    snprintf(__wp, 63, "Service Pack 6a [Ver: %i.%i.%d]",
                             (int)osvi.dwMajorVersion,
                             (int)osvi.dwMinorVersion,
                             (int)osvi.dwBuildNumber & 0xFFFF );
                else { /* Windows NT 4.0 prior to SP6a */
                    snprintf(__wp, 63, "%s [Ver: %i.%i.%d]",
                             osvi.szCSDVersion,
                             (int)osvi.dwMajorVersion,
                             (int)osvi.dwMinorVersion,
                             (int)osvi.dwBuildNumber & 0xFFFF );
                }

                strncat(ret, __wp, ret_size - 1);
                ret_size -= strlen(__wp) + 1;
                RegCloseKey( hKey );
            } else if (osvi.dwMajorVersion == 6 && (osvi.dwMinorVersion == 2 || osvi.dwMinorVersion == 3)) {
                // Read Windows Version number from registry
                char __wp[64];
                memset(__wp, '\0', 64);
                DWORD dwRet;
                HKEY RegistryKey;
                const DWORD size = 30;
                TCHAR winver[size];
                TCHAR wincomp[size];
                DWORD winMajor = 0;
                DWORD winMinor = 0;
                DWORD buildRevision = 0;
                DWORD dwCount = size;
                unsigned long type=REG_DWORD;

                if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, TEXT("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"), 0, KEY_READ | KEY_WOW64_64KEY, &RegistryKey) != ERROR_SUCCESS) {
                    merror("Error opening Windows registry.");
                }

                // Windows 10
                dwRet = RegQueryValueEx(RegistryKey, TEXT("CurrentMajorVersionNumber"), NULL, &type, (LPBYTE)&winMajor, &dwCount);
                if (dwRet == ERROR_SUCCESS) {
                    dwCount = size;
                    dwRet = RegQueryValueEx(RegistryKey, TEXT("CurrentMinorVersionNumber"), NULL, &type, (LPBYTE)&winMinor, &dwCount);
                    if (dwRet != ERROR_SUCCESS) {
                        merror("Error reading 'CurrentMinorVersionNumber' from Windows registry. (Error %u)",(unsigned int)dwRet);
                    }
                    else {
                        dwCount = size;
                        dwRet = RegQueryValueEx(RegistryKey, TEXT("CurrentBuildNumber"), NULL, NULL, (LPBYTE)wincomp, &dwCount);
                        if (dwRet != ERROR_SUCCESS) {
                            merror("Error reading 'CurrentBuildNumber' from Windows registry. (Error %u)",(unsigned int)dwRet);
                            snprintf(__wp, 63, " [Ver: %d.%d]", (unsigned int)winMajor, (unsigned int)winMinor);
                        }
                        else {
                            dwCount = size;
                            dwRet = RegQueryValueEx(RegistryKey, TEXT("UBR"), NULL, &type, (LPBYTE)&buildRevision, &dwCount);
                            if (dwRet != ERROR_SUCCESS) {
                                snprintf(__wp,  sizeof(__wp), " [Ver: %d.%d.%s]", (unsigned int)winMajor, (unsigned int)winMinor, wincomp);
                            }
                            else {
                                snprintf(__wp,  sizeof(__wp), " [Ver: %d.%d.%s.%lu]", (unsigned int)winMajor, (unsigned int)winMinor, wincomp, buildRevision);
                            }

                            char *endptr = NULL, *osVersion = NULL;
                            const int buildNumber = (int) strtol(wincomp, &endptr, 10);

                            if ('\0' == *endptr && buildNumber >= FIRST_BUILD_WINDOWS_11) {
                                if (osVersion = strstr(ret, "Microsoft Windows 10"), osVersion != NULL) {
                                    memcpy(osVersion, "Microsoft Windows 11", strlen("Microsoft Windows 11"));
                                }
                            }
                        }
                    }
                    RegCloseKey(RegistryKey);
                }
                // Windows 6.2 or 6.3
                else {
                    dwRet = RegQueryValueEx(RegistryKey, TEXT("CurrentVersion"), NULL, NULL, (LPBYTE)winver, &dwCount);
                    if (dwRet != ERROR_SUCCESS) {
                        merror("Error reading 'Current Version' from Windows registry. (Error %u)",(unsigned int)dwRet);
                        snprintf(__wp, 63, " [Ver: 6.2]");
                    }
                    else {
                        dwCount = size;
                        dwRet = RegQueryValueEx(RegistryKey, TEXT("CurrentBuildNumber"), NULL, NULL, (LPBYTE)wincomp, &dwCount);
                        if (dwRet != ERROR_SUCCESS) {
                            merror("Error reading 'CurrentBuildNumber' from Windows registry. (Error %u)",(unsigned int)dwRet);
                            snprintf(__wp, 63, " [Ver: 6.2]");
                        }
                        else {
                            dwCount = size;
                            dwRet = RegQueryValueEx(RegistryKey, TEXT("UBR"), NULL, &type, (LPBYTE)&buildRevision, &dwCount);
                            if (dwRet != ERROR_SUCCESS) {
                                snprintf(__wp, sizeof(__wp), " [Ver: %s.%s]", winver,wincomp);
                            }
                            else {
                                snprintf(__wp, sizeof(__wp), " [Ver: %s.%s.%lu]", winver, wincomp, buildRevision);
                            }
                        }
                    }
                    RegCloseKey(RegistryKey);
                }

                strncat(ret, __wp, ret_size - 1);
                ret_size -= strlen(ret) + 1;
            } else {
                char __wp[64];

                memset(__wp, '\0', 64);

                snprintf(__wp, 63, "%s [Ver: %i.%i.%d]",
                         osvi.szCSDVersion,
                         (int)osvi.dwMajorVersion,
                         (int)osvi.dwMinorVersion,
                         (int)osvi.dwBuildNumber & 0xFFFF );

                strncat(ret, __wp, ret_size - 1);
                ret_size -= strlen(__wp) + 1;
            }
            break;

        /* Test for Windows Me/98/95 */
        case VER_PLATFORM_WIN32_WINDOWS:
            if (osvi.dwMajorVersion == 4 && osvi.dwMinorVersion == 0) {
                strncat(ret, "Microsoft Windows 95 ", ret_size - 1);
                ret_size -= strlen(ret) + 1;
            }

            if (osvi.dwMajorVersion == 4 && osvi.dwMinorVersion == 10) {
                strncat(ret, "Microsoft Windows 98 ", ret_size - 1);
                ret_size -= strlen(ret) + 1;
            }

            if (osvi.dwMajorVersion == 4 && osvi.dwMinorVersion == 90) {
                strncat(ret, "Microsoft Windows Millennium Edition",
                        ret_size - 1);

                ret_size -= strlen(ret) + 1;
            }
            break;

        case VER_PLATFORM_WIN32s:
            strncat(ret, "Microsoft Win32s", ret_size - 1);
            ret_size -= strlen(ret) + 1;
            break;
    }

    /* Add OSSEC-HIDS version */
    snprintf(os_v, 128, " - %s %s", __ossec_name, __ossec_version);
    strncat(ret, os_v, ret_size - 1);

    return (ret);
}


void w_ch_exec_dir() {
    TCHAR path[2048] = { 0 };
    DWORD last_error;
    int ret;

    /* Get full path to the directory this executable lives in */
    ret = GetModuleFileName(NULL, path, sizeof(path));

    /* Check for errors */
    if (!ret) {
        print_out(GMF_ERROR);

        /* Get last error */
        last_error = GetLastError();

        /* Look for errors */
        switch (last_error) {
        case ERROR_INSUFFICIENT_BUFFER:
            print_out(GMF_BUFF_ERROR, ret, sizeof(path));
            break;
        default:
            print_out(GMF_UNKN_ERROR, last_error);
        }

        exit(EXIT_FAILURE);
    }

    /* Remove file name from path */
    PathRemoveFileSpec(path);

    /* Move to correct directory */
    if (chdir(path)) {
        print_out(CHDIR_ERROR, path, errno, strerror(errno));
        exit(EXIT_FAILURE);
    }
}

FILE * w_fopen_r(const char *file, const char * mode, BY_HANDLE_FILE_INFORMATION * lpFileInformation) {

    FILE *fp = NULL;
    int fd;
    HANDLE h;

    h = CreateFile(file, GENERIC_READ, FILE_SHARE_DELETE|FILE_SHARE_READ|FILE_SHARE_WRITE,
                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return NULL;
    }

    if (lpFileInformation != NULL) {
        memset(lpFileInformation, 0, sizeof(BY_HANDLE_FILE_INFORMATION));
    }

    if (GetFileInformationByHandle(h, lpFileInformation) == 0) {
        merror(FILE_ERROR, file);
    }

    if (fd = _open_osfhandle((intptr_t)h, 0), fd == -1) {
        merror(FOPEN_ERROR, file, errno, strerror(errno));
        CloseHandle(h);
        return NULL;
    }

    if (fp = _fdopen(fd, mode), fp == NULL) {
        merror(FOPEN_ERROR, file, errno, strerror(errno));
        CloseHandle(h);
        return NULL;
    }

    return fp;
}

char **expand_win32_wildcards(const char *path) {
    WIN32_FIND_DATA FindFileData;
    HANDLE hFind;
    char **pending_expand = NULL;
    char **expanded_paths = NULL;
    char *pattern = NULL;
    char *next_glob = NULL;
    char *parent_path = NULL;
    int pending_expand_index = 0;
    int expanded_index = 0;
    size_t glob_pos = 0;

    os_calloc(2, sizeof(char *), pending_expand);
    os_strdup(path, pending_expand[0]);
    // Loop until there is not any directory to expand.
    while(true) {
        pattern = pending_expand[0];

        if (pattern == NULL) {
            break;
        }

        glob_pos = strcspn(pattern, "*?");
        if (glob_pos == strlen(pattern)) {
            // If there are no more patterns, exit
            expanded_paths = pending_expand;
            break;
        }

        os_calloc(2, sizeof(char *), expanded_paths);

        for (pending_expand_index = 0; pattern != NULL; pattern = pending_expand[++pending_expand_index]) {
            glob_pos = strcspn(pattern, "*?");
            next_glob = strchr(pattern + glob_pos, PATH_SEP);

            // Find the next regex to be appended in case there is an expanded folder.
            if (next_glob != NULL) {
                *next_glob = '\0';
                next_glob++;
            }
            os_strdup(pattern, parent_path);
            char *look_back = strrchr(parent_path, PATH_SEP);

            if (look_back) {
                *look_back = '\0';
            }

            hFind = FindFirstFile(pattern, &FindFileData);
            if (hFind == INVALID_HANDLE_VALUE) {
                long unsigned errcode = GetLastError();
                if (errcode == 2) {
                    mdebug2("No file that matches %s.", pattern);
                } else if (errcode == 3) {
                    mdebug2("No folder that matches %s.", pattern);
                } else {
                    mdebug2("FindFirstFile failed (%lu) - '%s'\n", errcode, pattern);
                }

                os_free(pattern);
                os_free(parent_path);
                next_glob = NULL;
                continue;
            }
            do {
                if (strcmp(FindFileData.cFileName, ".") == 0 || strcmp(FindFileData.cFileName, "..") == 0) {
                    continue;
                }

                if ((FindFileData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    continue;
                }

                if ((FindFileData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 && next_glob != NULL) {
                    continue;
                }

                os_strdup(parent_path, expanded_paths[expanded_index]);
                wm_strcat(&expanded_paths[expanded_index], FindFileData.cFileName, PATH_SEP);

                if (next_glob != NULL) {
                    wm_strcat(&expanded_paths[expanded_index], next_glob, PATH_SEP);
                }

                os_realloc(expanded_paths, (expanded_index + 2) * sizeof(char *), expanded_paths);
                expanded_index++;
                expanded_paths[expanded_index] = NULL;

            } while(FindNextFile(hFind, &FindFileData));

            FindClose(hFind);
            // Now, free the memory, as the path that needed to be expanded is no longer needed and it's expansion is
            // saved in expanded_paths vector.
            os_free(pattern);
            os_free(parent_path);
            next_glob = NULL;
        }

        expanded_index = 0;
        os_free(pending_expand);
        pending_expand = expanded_paths;
    }

    return expanded_paths;
}

#endif /* WIN32 */


int rmdir_ex(const char *name) {
    if (rmdir(name) == 0) {
        return 0;
    }

    switch (errno) {
    case ENOTDIR:   // Not a directory

#ifdef WIN32
    case EINVAL:    // Not a directory
#endif
        return unlink(name);

#if EEXIST != ENOTEMPTY
    case EEXIST:
#endif
    case ENOTEMPTY: // Directory not empty
        // Erase content and try to erase again
        return cldir_ex(name) || rmdir(name) ? -1 : 0;

    default:
        return -1;
    }
}


int cldir_ex(const char *name) {
    return cldir_ex_ignore(name, NULL);
}


int cldir_ex_ignore(const char * name, const char ** ignore) {
    DIR *dir;
    struct dirent *dirent = NULL;
    char path[PATH_MAX + 1];

    // Erase content

    dir = opendir(name);

    if (!dir) {
        return -1;
    }

    while (dirent = readdir(dir), dirent) {
        // Skip "." and ".."
        if ((dirent->d_name[0] == '.' && (dirent->d_name[1] == '\0' || (dirent->d_name[1] == '.' && dirent->d_name[2] == '\0'))) || w_str_in_array(dirent->d_name, ignore)) {
            continue;
        }

        if (snprintf(path, PATH_MAX + 1, "%s/%s", name, dirent->d_name) > PATH_MAX) {
            closedir(dir);
            return -1;
        }

        if (rmdir_ex(path) < 0) {
            closedir(dir);
            return -1;
        }
    }

    return closedir(dir);
}


int TempFile(File *file, const char *source, int copy) {
    FILE *fp_src;
    int fd;
    char template[OS_FLSIZE + 1];
    mode_t old_mask;

    snprintf(template, OS_FLSIZE, "%s.XXXXXX", source);
    old_mask = umask(0177);

    fd = mkstemp(template);
    umask(old_mask);

    if (fd < 0) {
        return -1;
    }

    fp_src = wfopen(source,"r");

#ifndef WIN32
    struct stat buf;

    if (stat(source, &buf) == 0) {
        if (fchmod(fd, buf.st_mode) < 0) {
            if (fp_src) {
                fclose(fp_src);
            }
            close(fd);
            unlink(template);
            return -1;
        }
    } else {
        mdebug1(FSTAT_ERROR, source, errno, strerror(errno));
    }

#endif

    if (file->fp = fdopen(fd, "w"), !file->fp) {
        if (fp_src) {
            fclose(fp_src);
        }
        close(fd);
        unlink(template);
        return -1;
    }

    if (copy) {
        size_t count_r;
        size_t count_w;
        char buffer[4096];

        if (fp_src) {
            while (!feof(fp_src)) {
                count_r = fread(buffer, 1, 4096, fp_src);

                if (ferror(fp_src)) {
                    fclose(fp_src);
                    fclose(file->fp);
                    unlink(template);
                    return -1;
                }

                count_w = fwrite(buffer, 1, count_r, file->fp);

                if (count_w != count_r || ferror(file->fp)) {
                    fclose(fp_src);
                    fclose(file->fp);
                    unlink(template);
                    return -1;
                }
            }
        }
    }

    if (fp_src) {
        fclose(fp_src);
    }

    file->name = strdup(template);
    return 0;
}


int OS_MoveFile(const char *src, const char *dst) {
    FILE *fp_src;
    FILE *fp_dst;
    size_t count_r;
    size_t count_w;
    char buffer[4096];
    int status = 0;

    if (rename(src, dst) == 0) {
        return 0;
    }

    mdebug1("Couldn't rename %s: %s", dst, strerror(errno));

    fp_src = wfopen(src, "r");

    if (!fp_src) {
        merror("Couldn't open file '%s'", src);
        return -1;
    }

    fp_dst = wfopen(dst, "w");

    if (!fp_dst) {
        merror("Couldn't open file '%s'", dst);
        fclose(fp_src);
        unlink(src);
        return -1;
    }

    while (!feof(fp_src)) {
        count_r = fread(buffer, 1, 4096, fp_src);

        if (ferror(fp_src)) {
            merror("Couldn't read file '%s'", src);
            status = -1;
            break;
        }

        count_w = fwrite(buffer, 1, count_r, fp_dst);

        if (count_w != count_r || ferror(fp_dst)) {
            merror("Couldn't write file '%s'", dst);
            status = -1;
            break;
        }
    }

    fclose(fp_src);
    fclose(fp_dst);
    return status ? status : unlink(src);
}


int w_copy_file(const char *src, const char *dst, char mode, char * message, int silent) {
    FILE *fp_src;
    FILE *fp_dst;
    size_t count_r;
    size_t count_w;
    char buffer[4096];
    int status = 0;

    fp_src = wfopen(src, "r");

    if (!fp_src) {
        if(!silent) {
            merror("At w_copy_file(): Couldn't open file '%s'", src);
        }
        return -1;
    }

    /* Append to file */
    if (mode == 'a') {
        fp_dst = wfopen(dst, "a");
    }
    else {
        fp_dst = wfopen(dst, "w");
    }


    if (!fp_dst) {
        if (!silent) {
            merror("At w_copy_file(): Couldn't open file '%s'", dst);
        }
        fclose(fp_src);
        return -1;
    }

    /* Write message to the destination file */
    if (message) {
        count_r = strlen(message);
        count_w = fwrite(message, 1, count_r, fp_dst);

        if (count_w != count_r || ferror(fp_dst)) {
            if (!silent) {
                merror("Couldn't write file '%s'", dst);
            }
            status = -1;
            fclose(fp_src);
            fclose(fp_dst);
            return status;
        }
    }

    while (!feof(fp_src)) {
        count_r = fread(buffer, 1, 4096, fp_src);

        if (ferror(fp_src)) {
            if (!silent) {
                merror("Couldn't read file '%s'", src);
            }
            status = -1;
            break;
        }

        count_w = fwrite(buffer, 1, count_r, fp_dst);

        if (count_w != count_r || ferror(fp_dst)) {
            if (!silent) {
                merror("Couldn't write file '%s'", dst);
            }
            status = -1;
            break;
        }
    }

    fclose(fp_src);
    fclose(fp_dst);
    return status;
}


int mkdir_ex(const char * path) {
    char sep;
    char * temp = strdup(path);
    char * psep;
    char * next;

#ifndef WIN32
    for (next = temp; psep = strchr(next, '/'), psep; next = psep + 1) {
#else
    for (next = temp; psep = strchr(next, '/'), psep || (psep = strchr(next, '\\'), psep); next = psep + 1) {
#endif

        sep = *psep;
        *psep = '\0';

        if (*temp && mkdir(temp, 0770) < 0) {
            switch (errno) {
            case EEXIST:
                if (IsDir(temp) < 0) {
                    merror("Couldn't make dir '%s': not a directory.", temp);
                    free(temp);
                    return -1;
                }

                break;

            case EISDIR:
                break;

            default:
                merror("Couldn't make dir '%s': %s", temp, strerror(errno));
                free(temp);
                return -1;
            }
        }

        *psep = sep;
    }

    free(temp);

    if (mkdir(path, 0770) < 0) {
        switch (errno) {
        case EEXIST:
            if (IsDir(path) < 0) {
                merror("Couldn't make dir '%s': not a directory.", path);
                return -1;
            }

            break;

        case EISDIR:
            break;

        default:
            merror("Couldn't make dir '%s': %s", path, strerror(errno));
            return -1;
        }
    }

    return 0;
}


int w_ref_parent_folder(const char * path) {
    const char * str;
    char * ptr;

    switch (path[0]) {
    case '\0':
        return 0;

    case '.':
        switch (path[1]) {
        case '\0':
            return 0;

        case '.':
            switch (path[2]) {
            case '\0':
                return 1;

            case '/':
#ifdef WIN32
            case '\\':
#endif
                return 1;
            }
        }
    }

#ifdef WIN32
    for (str = path; ptr = strstr(str, "/.."), ptr || (ptr = strstr(str, "\\.."), ptr); str = ptr + 3) {
        if (ptr[3] == '\0' || ptr[3] == '/' || ptr[3] == '\\') {
#else
    for (str = path; ptr = strstr(str, "/.."), ptr; str = ptr + 3) {
        if (ptr[3] == '\0' || ptr[3] == '/') {
#endif
            return 1;
        }
    }

    return 0;
}


cJSON* getunameJSON()
{
    os_info *read_info;
    cJSON* root = cJSON_CreateObject();

#ifndef WIN32
    if (read_info = get_unix_version(), read_info) {
#else
    if (read_info = get_win_version(), read_info) {
#endif
        if (read_info->os_name && (strcmp(read_info->os_name, "unknown") != 0)){
            cJSON_AddStringToObject(root, "os_name", read_info->os_name);
        }
        if (read_info->os_major){
            cJSON_AddStringToObject(root, "os_major", read_info->os_major);
        }
        if (read_info->os_minor){
            cJSON_AddStringToObject(root, "os_minor", read_info->os_minor);
        }
        if (read_info->os_patch){
            cJSON_AddStringToObject(root, "os_patch", read_info->os_patch);
        }
        if (read_info->os_build){
            cJSON_AddStringToObject(root, "os_build", read_info->os_build);
        }
        if (read_info->os_version && (strcmp(read_info->os_version, "unknown") != 0)){
            cJSON_AddStringToObject(root, "os_version", read_info->os_version);
        }
        if (read_info->os_codename){
            cJSON_AddStringToObject(root, "os_codename", read_info->os_codename);
        }
        if (read_info->os_platform){
            cJSON_AddStringToObject(root, "os_platform", read_info->os_platform);
        }
        if (read_info->sysname){
            cJSON_AddStringToObject(root, "sysname", read_info->sysname);
        }
        if (read_info->nodename && (strcmp(read_info->nodename, "unknown") != 0)){
            cJSON_AddStringToObject(root, "hostname", read_info->nodename);
        }
        if (read_info->release){
            cJSON_AddStringToObject(root, "release", read_info->release);
        }
        if (read_info->version){
            cJSON_AddStringToObject(root, "version", read_info->version);
        }
        if (read_info->machine && (strcmp(read_info->machine, "unknown") != 0)){
            cJSON_AddStringToObject(root, "architecture", read_info->machine);
        }
        if (read_info->os_release){
            cJSON_AddStringToObject(root, "os_release", read_info->os_release);
        }
        if (read_info->os_display_version){
            cJSON_AddStringToObject(root, "os_display_version", read_info->os_display_version);
        }

        free_osinfo(read_info);
        return root;
    }
    else
        return NULL;
}


wino_t get_fp_inode(FILE * fp) {
#ifdef WIN32
    int fd;
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION fileInfo;

    if (fd = _fileno(fp), fd < 0) {
        return -1;
    }

    if (h = (HANDLE)_get_osfhandle(fd), h == INVALID_HANDLE_VALUE) {
        return -1;
    }

    return GetFileInformationByHandle(h, &fileInfo) ? (wino_t)fileInfo.nFileIndexHigh << 32 | fileInfo.nFileIndexLow : (wino_t)-1;

#else

    struct stat buf;
    int fd;
    return fd = fileno(fp), fd < 0 ? (wino_t)-1 : fstat(fd, &buf) ? (wino_t)-1 : buf.st_ino;
#endif
}


#ifdef WIN32
int get_fp_file_information(FILE * fp, LPBY_HANDLE_FILE_INFORMATION fileInfo) {
    int fd;
    HANDLE h;

    if (fd = _fileno(fp), fd < 0) {
        return 0;
    }

    if (h = (HANDLE)_get_osfhandle(fd), h == INVALID_HANDLE_VALUE) {
        return 0;
    }

    return GetFileInformationByHandle(h, fileInfo);
}
#endif


long get_fp_size(FILE * fp) {
    long offset;
    long size;

    // Get initial position

    if (offset = ftell(fp), offset < 0) {
        return -1;
    }

    // Move to end

    if (fseek(fp, 0, SEEK_END) != 0) {
        return -1;
    }

    // Get ending position

    if (size = ftell(fp), size < 0) {
        return -1;
    }

    // Restore original offset

    if (fseek(fp, offset, SEEK_SET) != 0) {
        return -1;
    }

    return size;
}

static int qsort_strcmp(const void *s1, const void *s2) {
    return strcmp(*(const char **)s1, *(const char **)s2);
}


char ** wreaddir(const char * name) {
    DIR * dir;
    struct dirent * dirent = NULL;
    char ** files;
    unsigned int i = 0;

    if (dir = opendir(name), !dir) {
        return NULL;
    }

    os_malloc(sizeof(char *), files);

    while (dirent = readdir(dir), dirent) {
        // Skip "." and ".."
        if (dirent->d_name[0] == '.' && (dirent->d_name[1] == '\0' || (dirent->d_name[1] == '.' && dirent->d_name[2] == '\0'))) {
            continue;
        }

        os_realloc(files, (i + 2) * sizeof(char *), files);
        if(!files){
           merror_exit(MEM_ERROR, errno, strerror(errno));
        }
        files[i++] = strdup(dirent->d_name);
    }

    files[i] = NULL;
    qsort(files, i, sizeof(char *), qsort_strcmp);
    closedir(dir);
    return files;
}


FILE * wfopen(const char * pathname, const char * mode) {
#ifdef WIN32
    HANDLE hFile;
    DWORD dwDesiredAccess = 0;
    const DWORD dwShareMode = FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE;
    DWORD dwCreationDisposition = 0;
    const DWORD dwFlagsAndAttributes = FILE_ATTRIBUTE_NORMAL;
    int flags = _O_TEXT;
    int fd;
    FILE * fp;
    int i;

    if (pathname && strchr("\\/", pathname[0]) && strchr("\\/?\"<>|", pathname[1])) {
        errno = EINVAL;
        return NULL;
    }

    for (i = 0; mode[i]; ++i) {
        switch (mode[i]) {
        case '+':
            dwDesiredAccess |= GENERIC_WRITE | GENERIC_READ;
            flags &= ~_O_RDONLY;
            break;
        case 'a':
            dwDesiredAccess = GENERIC_WRITE;
            dwCreationDisposition = OPEN_ALWAYS;
            flags = _O_APPEND;
            break;
        case 'b':
            flags &= ~_O_TEXT;
            break;
        case 'r':
            dwDesiredAccess = GENERIC_READ;
            dwCreationDisposition = OPEN_EXISTING;
            flags |= _O_RDONLY;
            break;
        case 't':
            flags |= _O_TEXT;
            break;
        case 'w':
            dwDesiredAccess = GENERIC_WRITE;
            dwCreationDisposition = CREATE_ALWAYS;
        }
    }

    if (!(dwDesiredAccess && dwCreationDisposition)) {
        errno = EINVAL;
        return NULL;
    }

    hFile = CreateFile(pathname, dwDesiredAccess, dwShareMode, NULL, dwCreationDisposition, dwFlagsAndAttributes, NULL);

    if (hFile == INVALID_HANDLE_VALUE) {
        errno = GetLastError();
        return NULL;
    }

    if (fd = _open_osfhandle((intptr_t)hFile, flags), fd < 0) {
        errno = GetLastError();
        CloseHandle(hFile);
        return NULL;
    }

    if (fp = _fdopen(fd, mode), fp == NULL) {
        errno = GetLastError();
        CloseHandle(hFile);
        return NULL;
    }

    return fp;

#else
    return fopen(pathname, mode);
#endif
}


#ifndef WIN32
// AIX 6.1 lacks O_NOFOLLOW and the *at() calls: it takes the HP-UX walk, with O_NOFOLLOW emulated by an lstat() and
// fstat() identity check.
#if (defined(AIX) && !defined(O_NOFOLLOW)) || defined(W_VETTED_TEST_NO_O_NOFOLLOW)
#define W_VETTED_NO_O_NOFOLLOW
#ifndef W_VETTED_NO_AT_WALK
#define W_VETTED_NO_AT_WALK
#endif
#endif

// 0 where O_NOFOLLOW is emulated (AIX 6.1); O_NOFOLLOW itself stays undefined there, so a raw use fails to build
// instead of following symlinks.
#ifdef W_VETTED_NO_O_NOFOLLOW
#define W_NOFOLLOW_FLAG 0
#else
#define W_NOFOLLOW_FLAG O_NOFOLLOW
#endif
#endif

#ifdef WIN32
/**
 * Convert a path to UTF-16 with the ANSI code page. This is the conversion CreateFileA() applies in wfopen() and the
 * one FindFirstFileA() uses for expanded wildcards, so a monitored path names the same file here as in the rest of
 * logcollector.
 *
 * @return A string to free with os_free(), or NULL on error.
 */
static wchar_t * w_win_ansi_to_wide(const char * path) {
    wchar_t * wide = NULL;
    int len = MultiByteToWideChar(CP_ACP, 0, path, -1, NULL, 0);

    if (len <= 0) {
        return NULL;
    }

    os_calloc(len, sizeof(wchar_t), wide);

    if (!MultiByteToWideChar(CP_ACP, 0, path, -1, wide, len)) {
        os_free(wide);
        return NULL;
    }

    return wide;
}

/**
 * Translate a Win32 error into an errno value. Assigning GetLastError() straight into errno, as the
 * older helpers in this file do, is wrong twice over: the numbering spaces are unrelated, so strerror()
 * prints something misleading, and a raw Win32 code can collide with an errno that callers test for --
 * ERROR_INVALID_TARGET_HANDLE is 114, which is mingw's ELOOP.
 */
static int w_win32_to_errno(DWORD error) {
    switch (error) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DRIVE:
        return ENOENT;
    case ERROR_ACCESS_DENIED:
    case ERROR_NETWORK_ACCESS_DENIED:
        return EACCES;
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
        return EBUSY;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:
        return EEXIST;
    case ERROR_DIR_NOT_EMPTY:
        return ENOTEMPTY;
    case ERROR_DISK_FULL:
        return ENOSPC;
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:
        return EINVAL;
    case ERROR_TOO_MANY_OPEN_FILES:
        return EMFILE;
    default:
        return EIO;
    }
}
#endif

// Walks retried when an entry changes between its checks, as a symlink re-pointed during rotation does.
#define W_VETTED_RACE_RETRIES 3
// Retries exhausted: callers would otherwise only log this at debug level.
#define W_VETTED_GAVE_UP \
    "Could not check '%s' after %d attempts: it keeps changing, or a component name cannot be resolved."

// Same limit as Linux's MAXSYMLINKS; bounds a chain of junctions or symbolic links on either platform.
#define W_VETTED_MAX_SYMLINKS 40

#ifndef WIN32

// O_CLOEXEC is 0 on some platforms (see defs.h), so set it here to keep fds out of <localfile><command>
// children; a failure is ignored, as the descriptor stays usable. Returns fd unchanged.
static int w_fd_cloexec(int fd) {
#if O_CLOEXEC == 0
    int flags;

    if (fd >= 0 && (flags = fcntl(fd, F_GETFD), flags >= 0)) {
        fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
#endif

    return fd;
}

/**
 * A hard link can be made by anyone who can write to its directory, so an entry with more than one link
 * is trusted only when nobody but root and the entry's owner can.
 *
 * @return true if entry_stat, found in the directory described by dir_stat, can be trusted.
 */
static bool w_vet_link_count(const struct stat * entry_stat, const struct stat * dir_stat) {
    return entry_stat->st_nlink <= 1 ||
           ((dir_stat->st_uid == 0 || dir_stat->st_uid == entry_stat->st_uid) &&
            !(dir_stat->st_mode & (S_IWGRP | S_IWOTH)));
}

/**
 * Only root can add, remove or replace entries in a directory owned by root that is not writable by group or
 * others, so whoever owns an entry there, root put it there. That makes a symlink there as trusted as root's
 * own, since its target can only be changed by replacing the link, and likewise a FIFO or device.
 *
 * @return true if only root can write to the directory described by dir_stat.
 */
static bool w_vet_root_only_dir(const struct stat * dir_stat) {
    return dir_stat->st_uid == 0 && !(dir_stat->st_mode & (S_IWGRP | S_IWOTH));
}

/**
 * Unlike a regular file, a FIFO can block reads, and its owner can keep it open without writing. So a FIFO
 * or device not owned by root is trusted only in a directory only root can write to, where root placed it.
 *
 * @return true if entry_stat, found in the directory described by dir_stat, can be trusted.
 */
static bool w_vet_special_owner(const struct stat * entry_stat, const struct stat * dir_stat) {
    return entry_stat->st_uid == 0 || w_vet_root_only_dir(dir_stat);
}

/**
 * Decides whether a file opened by w_fopen_vetted_follow() may be read, from stat results alone. Split out
 * so the trust rule can be unit tested with fabricated ownership, without root or a live race.
 *
 * @param fd_stat fstat() result of the opened file.
 * @param dir_stat fstat() result of the directory holding the file's final path entry.
 * @param link_uid Owner of the symlinks followed that someone other than root could replace, or NULL if none.
 * @return 0 if the file may be read, -1 otherwise (errno EINVAL for a file type, EPERM for trust).
 *
 * Not declared in file_op.h: given external linkage only so the unit tests can reach it.
 */
int w_vet_opened_file(const struct stat * fd_stat, const struct stat * dir_stat, const uid_t * link_uid) {
    if (!S_ISREG(fd_stat->st_mode)) {
        if (!(S_ISFIFO(fd_stat->st_mode) || S_ISCHR(fd_stat->st_mode))) {
            errno = EINVAL;
            return -1;
        }

        if (!w_vet_special_owner(fd_stat, dir_stat)) {
            errno = EPERM;
            return -1;
        }
    }

    // A link its owner could re-point may only lead to that owner's own file.
    if (link_uid && *link_uid != fd_stat->st_uid) {
        errno = EPERM;
        return -1;
    }

    if (!w_vet_link_count(fd_stat, dir_stat)) {
        errno = EPERM;
        return -1;
    }

    return 0;
}

/**
 * O_NONBLOCK only matters while opening a possible FIFO; clears it so reads behave normally.
 *
 * @return fd, or -1 on error with fd closed (sets errno).
 */
static int w_clear_nonblock(int fd) {
    int saved_errno;
    int flags;

    if (flags = fcntl(fd, F_GETFL), flags == -1 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    return fd;
}

// HP-UX and AIX 6.1 lack openat(), fstatat() and readlinkat(); Solaris < 11 lacks only readlinkat() (see
// w_readlinkat()).
#if !defined(W_VETTED_NO_AT_WALK) && defined(HPUX)
#define W_VETTED_NO_AT_WALK
#endif

#if !defined(W_VETTED_NO_READLINKAT) && !defined(W_VETTED_NO_AT_WALK) && \
    (defined(SUN_MAJOR_VERSION) && SUN_MAJOR_VERSION < 11)
#define W_VETTED_NO_READLINKAT
#endif

#if defined(W_VETTED_NO_AT_WALK) || defined(W_VETTED_NO_READLINKAT)
// A forked child must not run the daemon's handlers (e.g. a SIGTERM for the whole process group): the signals are
// blocked across fork(), reset to their defaults in the child, and unblocked there and in the parent.
static const int w_fork_signals[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2};

static void w_fork_block_signals(sigset_t * previous) {
    sigset_t blocked;
    size_t i;

    sigemptyset(&blocked);

    for (i = 0; i < sizeof(w_fork_signals) / sizeof(w_fork_signals[0]); i++) {
        sigaddset(&blocked, w_fork_signals[i]);
    }

    pthread_sigmask(SIG_BLOCK, &blocked, previous);
}

static void w_fork_child_signals(const sigset_t * previous) {
    size_t i;

    for (i = 0; i < sizeof(w_fork_signals) / sizeof(w_fork_signals[0]); i++) {
        signal(w_fork_signals[i], SIG_DFL);
    }

    pthread_sigmask(SIG_SETMASK, previous, NULL);
}

// pipe/socketpair/fork failures are resource exhaustion, not a path swapped under the walk: EAGAIN would be retried
// silently and the file dropped, so report ENOMEM.
static int w_walk_resource_failed(const char * what, int err) {
    mwarn("Could not check a monitored path: %s failed: %s (%d)", what, strerror(err), err);
    return ENOMEM;
}

#endif

#ifdef W_VETTED_NO_AT_WALK
// HP-UX and AIX 6.1 have no *at() calls; the walk runs in a forked child, so fchdir() into a held descriptor can
// stand in for dirfd without changing the daemon's directory.
#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif

#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x1000
#endif

static int w_enter_dir(int dirfd) {
    return dirfd == AT_FDCWD ? 0 : fchdir(dirfd);
}

// Only the AT_SYMLINK_NOFOLLOW form is used by the walk.
static int w_emul_fstatat(int dirfd, const char * name, struct stat * buf, int flags) {
    (void) flags;
    return w_enter_dir(dirfd) < 0 ? -1 : lstat(name, buf);
}

static int w_emul_openat(int dirfd, const char * name, int oflags) {
    return w_enter_dir(dirfd) < 0 ? -1 : open(name, oflags);
}

static ssize_t w_emul_readlinkat(int dirfd, const char * name, char * buf, size_t size) {
    return w_enter_dir(dirfd) < 0 ? -1 : readlink(name, buf, size);
}

#define fstatat w_emul_fstatat
#define openat w_emul_openat
#define w_readlinkat w_emul_readlinkat
#else
// O_PATH is spelled out for the agent packages, built with headers older than glibc 2.14 that lack it; it has
// this value on these architectures, and kernels before 2.6.39 ignore it.
#if defined(O_PATH)
#define W_VETTED_O_PATH O_PATH
#elif defined(__linux__) && (defined(__x86_64__) || defined(__i386__) || defined(__aarch64__) || defined(__arm__) || \
                             defined(__powerpc__))
#define W_VETTED_O_PATH 010000000
#endif

#if defined(W_VETTED_O_PATH)
#define W_VETTED_SEARCH_ONLY W_VETTED_O_PATH
#elif defined(O_SEARCH)
#define W_VETTED_SEARCH_ONLY O_SEARCH
#endif

// Spelled out for the same reason as O_PATH; this value is the same on every Linux architecture.
#if defined(AT_EMPTY_PATH)
#define W_VETTED_AT_EMPTY_PATH AT_EMPTY_PATH
#elif defined(__linux__)
#define W_VETTED_AT_EMPTY_PATH 0x1000
#endif
#endif

/**
 * fstat() for a descriptor of the walk, which may be O_PATH. Linux 2.6.39 to 3.5 fail fstat() on those with
 * EBADF but accept fstatat() with AT_EMPTY_PATH.
 *
 * @return 0 on success, or -1 on error (sets errno).
 */
static int w_fstat_walk(int fd, struct stat * buf) {
    int ret = fstat(fd, buf);

#ifdef W_VETTED_AT_EMPTY_PATH
    if (ret < 0 && errno == EBADF) {
        ret = fstatat(fd, "", buf, W_VETTED_AT_EMPTY_PATH);
    }
#endif

    return ret;
}

/**
 * Opens a directory of the path being walked. Looking entries up in it takes only search permission, so when
 * read is denied it is opened again for search only, where the platform has a way to.
 *
 * @return Directory descriptor, or -1 on error (sets errno).
 */
static int w_open_walk_dir(int dirfd, const char * name, int flags) {
    int fd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | flags);

#ifdef W_VETTED_SEARCH_ONLY
    if (fd < 0 && errno == EACCES) {
        fd = openat(dirfd, name, W_VETTED_SEARCH_ONLY | O_DIRECTORY | O_CLOEXEC | flags);
    }
#endif

    return w_fd_cloexec(fd);
}

#ifdef __linux__
#define W_VETTED_PROC_SUPER_MAGIC 0x9fa0

/**
 * Tells whether dirfd is on procfs, whose symlinks such as /proc/<pid>/root and /proc/<pid>/fd/N resolve to the
 * object they refer to, not to the text readlink() returns.
 *
 * @return true if dirfd is on procfs.
 */
static bool w_is_procfs(int dirfd) {
    struct statfs sfs;

    return fstatfs(dirfd, &sfs) == 0 && sfs.f_type == W_VETTED_PROC_SUPER_MAGIC;
}
#endif

#if defined(W_VETTED_NO_READLINKAT) && !defined(W_VETTED_NO_AT_WALK)
/**
 * readlinkat() for Solaris 10. A child fchdir()s into dirfd and readlink()s the bare name, as changing the
 * directory in this process would affect every thread. The child calls only async-signal-safe functions and
 * hands the result back over a pipe: first an errno value (0 on success), then the link text.
 *
 * @return Target length as readlinkat(), or -1 on error (sets errno).
 */
static ssize_t w_readlinkat(int dirfd, const char * name, char * buf, size_t size) {
    char text[PATH_MAX + 1];
    int fds[2];
    int err = 0;
    int status;
    pid_t pid;
    pid_t reaped;
    sigset_t previous;
    ssize_t n;
    ssize_t total = -1;

    if (size > PATH_MAX) {
        size = PATH_MAX;
    }

    if (pipe(fds) < 0) {
        errno = w_walk_resource_failed("pipe()", errno);
        return -1;
    }

    w_fd_cloexec(fds[0]);
    w_fd_cloexec(fds[1]);

    w_fork_block_signals(&previous);
    pid = fork();

    if (pid != 0) {
        err = errno;
        pthread_sigmask(SIG_SETMASK, &previous, NULL);
        errno = err;
    }

    if (pid < 0) {
        err = errno;
        close(fds[0]);
        close(fds[1]);
        errno = w_walk_resource_failed("fork()", err);
        return -1;
    }

    if (pid == 0) {
        ssize_t len = -1;

        w_fork_child_signals(&previous);
        close(fds[0]);

        if (fchdir(dirfd) == 0) {
            len = readlink(name, text, size);
        }

        err = len < 0 ? errno : 0;

        if (write(fds[1], &err, sizeof(err)) == sizeof(err) && len > 0) {
            if (write(fds[1], text, len) != len) {
                _exit(1);
            }
        }

        _exit(len < 0 ? 1 : 0);
    }

    close(fds[1]);

    while (n = read(fds[0], &err, sizeof(err)), n < 0 && errno == EINTR) {
    }

    if (n == sizeof(err) && err == 0) {
        total = 0;

        while (n = read(fds[0], text + total, size - total), n > 0 || (n < 0 && errno == EINTR)) {
            if (n > 0) {
                total += n;
            }
        }

        if (n < 0) {
            err = errno;
            total = -1;
        }
    } else if (n != sizeof(err)) {
        err = n < 0 ? errno : EIO;
    }

    close(fds[0]);

    // SIGCHLD ignored makes the child reap itself, so ECHILD is not a failure.
    while (reaped = waitpid(pid, &status, 0), reaped < 0 && errno == EINTR) {
    }

    // A child that died between its two writes would otherwise read as an empty target.
    if (total >= 0 && reaped >= 0 && !(WIFEXITED(status) && WEXITSTATUS(status) == 0)) {
        total = -1;
        err = EIO;
    }

    if (total < 0) {
        errno = err ? err : EIO;
        return -1;
    }

    memcpy(buf, text, total);
    return total;
}
#elif !defined(W_VETTED_NO_AT_WALK)
#define w_readlinkat readlinkat
#endif

/**
 * Reads the target of symlink name in dirfd, failing unless it is still a symlink with the inode and owner
 * link_stat describes, so an entry swapped in after its owner was checked is not followed, even on inode reuse.
 *
 * @return Target length as readlinkat(), or -1 on error (errno EAGAIN if the entry was swapped).
 */
static ssize_t w_readlink_vetted(int dirfd, const char * name, const struct stat * link_stat, char * target) {
    struct stat now;
    ssize_t n;
// w_readlinkat() cannot read through a pinned link descriptor (empty name), so the emulation skips the pin.
#if defined(W_VETTED_O_PATH) && !defined(W_VETTED_NO_READLINKAT)
    // Pin the link itself, so the target read belongs to the inode compared below. O_NONBLOCK is for kernels
    // that ignore O_PATH, where this is a plain open: a FIFO swapped in for the link must not block it.
    int linkfd;
    int saved_errno;

    if (linkfd = openat(dirfd, name, W_VETTED_O_PATH | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC), linkfd >= 0) {
        if (w_fstat_walk(linkfd, &now) < 0) {
            n = -1;
        } else if (!S_ISLNK(now.st_mode) || now.st_dev != link_stat->st_dev || now.st_ino != link_stat->st_ino ||
                   now.st_uid != link_stat->st_uid) {
            errno = EAGAIN;
            n = -1;
        } else {
            n = w_readlinkat(linkfd, "", target, PATH_MAX);
        }

        saved_errno = errno;
        close(linkfd);
        errno = saved_errno;
        return n;
    }

    // A kernel that ignores O_PATH fails O_NOFOLLOW on the link with ELOOP: fall back to the unpinned check.
    if (errno != ELOOP) {
        return -1;
    }
#endif
    // No way to pin a link here: check it is the same one after reading it.
    if (n = w_readlinkat(dirfd, name, target, PATH_MAX), n < 0) {
        return -1;
    }

    if (fstatat(dirfd, name, &now, AT_SYMLINK_NOFOLLOW) < 0) {
        return -1;
    }

    if (!S_ISLNK(now.st_mode) || now.st_dev != link_stat->st_dev || now.st_ino != link_stat->st_ino ||
        now.st_uid != link_stat->st_uid) {
        errno = EAGAIN;
        return -1;
    }

    return n;
}

/**
 * Resolves path one component at a time with openat()/fstatat()/readlinkat(), so no symlink is followed
 * without first being inspected, then opens the final entry non-blocking and vets it.
 *
 * @param follow_last Whether a symlink as the final entry is followed; if not, it fails with ELOOP.
 * @return A vetted descriptor with O_NONBLOCK cleared, or -1 on error (sets errno).
 */
static int w_open_vetted_walk_fd(const char * path, bool follow_last) {
    char pending[PATH_MAX + 1];
    char target[PATH_MAX + 1];
    char next[PATH_MAX + 1];
    char name[PATH_MAX + 1];
    struct stat entry_stat;
    struct stat fd_stat;
    struct stat dir_stat;
#ifdef W_VETTED_NO_O_NOFOLLOW
    struct stat listed_stat;
#endif
    uid_t link_uid = 0;
    bool has_link_uid = false;
    int symlinks = 0;
    bool nofollow = true;
    int dirfd;
    int fd = -1;
    int saved_errno;
    const char * cursor;
    size_t len;
    ssize_t n;

    if (strlen(path) > PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }

    strcpy(pending, path);

    if (dirfd = w_open_walk_dir(AT_FDCWD, *pending == '/' ? "/" : ".", 0), dirfd < 0) {
        return -1;
    }

    for (cursor = pending;;) {
        while (*cursor == '/') {
            cursor++;
        }

        if (*cursor == '\0') {
            // The path names a directory, not a file.
            errno = EINVAL;
            goto fail;
        }

        len = strcspn(cursor, "/");
        memcpy(name, cursor, len);
        name[len] = '\0';
        cursor += len;

        if (!strcmp(name, ".")) {
            continue;
        }

        if (fstatat(dirfd, name, &entry_stat, AT_SYMLINK_NOFOLLOW) < 0) {
            goto fail;
        }

        if (S_ISLNK(entry_stat.st_mode)) {
            if (!follow_last && *cursor == '\0') {
                errno = ELOOP;
                goto fail;
            }

            if (++symlinks > W_VETTED_MAX_SYMLINKS) {
                errno = ELOOP;
                goto fail;
            }

            if (entry_stat.st_uid != 0 || entry_stat.st_nlink > 1) {
                if (w_fstat_walk(dirfd, &dir_stat) < 0) {
                    goto fail;
                }

                // A hard link to someone else's symlink would otherwise pass as that owner's link.
                if (!w_vet_link_count(&entry_stat, &dir_stat)) {
                    errno = EPERM;
                    goto fail;
                }

                // Links owned by root, or that only root can replace, are trusted; all others must share
                // one owner, checked against the file.
                if (entry_stat.st_uid != 0 && !w_vet_root_only_dir(&dir_stat)) {
                    if (has_link_uid && link_uid != entry_stat.st_uid) {
                        errno = EPERM;
                        goto fail;
                    }
                    link_uid = entry_stat.st_uid;
                    has_link_uid = true;
                }
            }

#ifdef __linux__
            // Only the kernel can resolve a procfs link, since its text names nothing usable. Its target moves
            // with the process, so what bounds it is the owner check above and the vetting of the final file.
            if (w_is_procfs(dirfd)) {
                if (*cursor == '\0') {
                    nofollow = false;
                    break;
                }

                if (fd = w_open_walk_dir(dirfd, name, O_NONBLOCK), fd < 0) {
                    goto fail;
                }

                if (w_fstat_walk(fd, &entry_stat) < 0) {
                    goto fail;
                }

                if (!S_ISDIR(entry_stat.st_mode)) {
                    errno = ENOTDIR;
                    goto fail;
                }
                close(dirfd);
                dirfd = fd;
                fd = -1;
                continue;
            }
#endif

            if (n = w_readlink_vetted(dirfd, name, &entry_stat, target), n <= 0) {
                if (n == 0) {
                    errno = ENOENT;
                }
                goto fail;
            }
            target[n] = '\0';

            // memcpy() rather than snprintf(), as this may run in a forked child of a threaded process.
            len = strlen(cursor);

            if ((size_t) n + len > PATH_MAX) {
                errno = ENAMETOOLONG;
                goto fail;
            }
            memcpy(next, target, n);
            memcpy(next + n, cursor, len + 1);
            strcpy(pending, next);
            cursor = pending;

            if (*pending == '/') {
                close(dirfd);
                if (dirfd = w_open_walk_dir(AT_FDCWD, "/", 0), dirfd < 0) {
                    return -1;
                }
            }
            continue;
        }

        if (*cursor != '\0') {
            // Intermediate directory. O_DIRECTORY may be 0 on some platforms, so a FIFO is rejected up front,
            // O_NONBLOCK keeps one swapped in since fstatat() from blocking, and fstat() rejects it after.
            if (!S_ISDIR(entry_stat.st_mode)) {
                errno = ENOTDIR;
                goto fail;
            }

            // O_NOFOLLOW, or the identity check below where it is emulated, rejects an entry swapped to a symlink
            // since fstatat().
            if (fd = w_open_walk_dir(dirfd, name, W_NOFOLLOW_FLAG | O_NONBLOCK), fd < 0) {
                goto fail_swapped;
            }

#ifdef W_VETTED_NO_O_NOFOLLOW
            listed_stat = entry_stat;
#endif

            if (w_fstat_walk(fd, &entry_stat) < 0) {
                goto fail;
            }

#ifdef W_VETTED_NO_O_NOFOLLOW
            if (entry_stat.st_dev != listed_stat.st_dev || entry_stat.st_ino != listed_stat.st_ino) {
                errno = EAGAIN;
                goto fail;
            }
#endif

            if (!S_ISDIR(entry_stat.st_mode)) {
                errno = ENOTDIR;
                goto fail;
            }
            close(dirfd);
            dirfd = fd;
            fd = -1;
            continue;
        }

        break;
    }

    if (fd = openat(dirfd, name, O_RDONLY | (nofollow ? W_NOFOLLOW_FLAG : 0) | O_NONBLOCK | O_CLOEXEC), fd < 0) {
        if (!nofollow) {
            goto fail;
        }
        goto fail_swapped;
    }

    w_fd_cloexec(fd);

    if (fstat(fd, &fd_stat) < 0 || w_fstat_walk(dirfd, &dir_stat) < 0) {
        goto fail;
    }

#ifdef W_VETTED_NO_O_NOFOLLOW
    // Stands in for O_NOFOLLOW on the final entry.
    if (nofollow && (fd_stat.st_dev != entry_stat.st_dev || fd_stat.st_ino != entry_stat.st_ino)) {
        errno = EAGAIN;
        goto fail;
    }
#endif

    if (!nofollow) {
        // The file came through a procfs link, so the directory really holding it is unknown: grant nothing
        // on the strength of a directory.
        dir_stat.st_mode |= S_IWOTH;
    }

    if (w_vet_opened_file(&fd_stat, &dir_stat, has_link_uid ? &link_uid : NULL) < 0) {
        goto fail;
    }

    close(dirfd);
    return w_clear_nonblock(fd);

fail_swapped:
    // Not every platform reports a swapped symlink as ELOOP/EMLINK, so re-stat the entry to detect it.
    if (errno == ELOOP || errno == EMLINK) {
        errno = EAGAIN;
    } else {
        struct stat swapped;
        int open_errno = errno;

        if (fstatat(dirfd, name, &swapped, AT_SYMLINK_NOFOLLOW) == 0 &&
            (S_ISLNK(swapped.st_mode) || swapped.st_dev != entry_stat.st_dev || swapped.st_ino != entry_stat.st_ino)) {
            open_errno = EAGAIN;
        }

        errno = open_errno;
    }
fail:
    saved_errno = errno;
    if (fd >= 0) {
        close(fd);
    }
    close(dirfd);
    errno = saved_errno;
    return -1;
}
#ifdef W_VETTED_NO_AT_WALK
#undef fstatat
#undef openat
#undef w_readlinkat

#ifndef SCM_RIGHTS
#error "HP-UX needs _XOPEN_SOURCE_EXTENDED for SCM_RIGHTS (set in src/Makefile)"
#endif

/**
 * Sends the result of the walk to the parent: errno (0 on success) in the data, and fd as ancillary data on success.
 *
 * @return 0 on success, -1 on error.
 */
static int w_send_walk_result(int sock, int fd, int err) {
    struct msghdr msg;
    struct iovec iov;
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } control;
    struct cmsghdr * cmsg;

    memset(&msg, 0, sizeof(msg));
    iov.iov_base = &err;
    iov.iov_len = sizeof(err);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    if (fd >= 0) {
        memset(&control, 0, sizeof(control));
        msg.msg_control = control.buf;
        msg.msg_controllen = sizeof(control.buf);
        cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    }

    return sendmsg(sock, &msg, 0) == (ssize_t) sizeof(err) ? 0 : -1;
}

/**
 * Receives what w_send_walk_result() sent.
 *
 * @return The descriptor, or -1 with errno set to the child's error.
 */
static int w_recv_walk_result(int sock) {
    struct msghdr msg;
    struct iovec iov;
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } control;
    struct cmsghdr * cmsg;
    int err = EIO;
    int fd = -1;
    ssize_t n;

    memset(&msg, 0, sizeof(msg));
    iov.iov_base = &err;
    iov.iov_len = sizeof(err);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    memset(&control, 0, sizeof(control));
    msg.msg_control = control.buf;
    msg.msg_controllen = sizeof(control.buf);

    while (n = recvmsg(sock, &msg, 0), n < 0 && errno == EINTR) {
    }

    // Take the descriptor first: the kernel installed it even if the data is short.
    if (n >= 0 && (cmsg = CMSG_FIRSTHDR(&msg)) && cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
        memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    }

    if (n < 0) {
        err = errno;
    } else if (n != (ssize_t) sizeof(err) || (msg.msg_flags & MSG_CTRUNC) || (err == 0 && fd < 0)) {
        err = EIO;
    }

    if (err != 0 || fd < 0) {
        if (fd >= 0) {
            close(fd);
        }

        errno = err ? err : EIO;
        return -1;
    }

    // The kernel-made descriptor does not inherit the child's close-on-exec.
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

/**
 * Runs the walk in a forked child (no *at() calls on this platform) and receives the vetted descriptor over a
 * socket pair; the parent never changes directory.
 *
 * @param follow_last Whether a symlink as the final entry is followed; if not, it fails with ELOOP.
 * @return A vetted descriptor with O_NONBLOCK cleared, or -1 on error (sets errno).
 */
static int w_open_vetted_follow_fd(const char * path, bool follow_last) {
    int sv[2];
    int fd;
    int saved_errno;
    int status;
    pid_t pid;
    sigset_t previous;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
        errno = w_walk_resource_failed("socketpair()", errno);
        return -1;
    }

    fcntl(sv[0], F_SETFD, FD_CLOEXEC);
    fcntl(sv[1], F_SETFD, FD_CLOEXEC);

    w_fork_block_signals(&previous);
    pid = fork();
    saved_errno = errno;

    if (pid != 0) {
        pthread_sigmask(SIG_SETMASK, &previous, NULL);
    }

    if (pid < 0) {
        close(sv[0]);
        close(sv[1]);
        errno = w_walk_resource_failed("fork()", saved_errno);
        return -1;
    }

    if (pid == 0) {
        w_fork_child_signals(&previous);
        close(sv[0]);
        fd = w_open_vetted_walk_fd(path, follow_last);
        w_send_walk_result(sv[1], fd, fd < 0 ? errno : 0);
        _exit(0);
    }

    close(sv[1]);
    fd = w_recv_walk_result(sv[0]);
    saved_errno = errno;
    close(sv[0]);

    // SIGCHLD ignored makes the child reap itself, so a failure here is not an error.
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }

    errno = saved_errno;
    return fd;
}
#else
#define w_open_vetted_follow_fd w_open_vetted_walk_fd
#endif
#endif


#ifdef WIN32
// Wide-character capacity for the paths handled below; longer ones are rejected with ENAMETOOLONG.
#define W_VETTED_WIN_PATH_MAX 4096
#define W_VETTED_WIN_EXTENDED_PREFIX L"\\\\?\\"
#define W_VETTED_WIN_UNC_PREFIX L"\\\\?\\UNC\\"
#define W_VETTED_WIN_NT_MUP L"\\Device\\Mup\\"
#define W_VETTED_WIN_NT_REDIRECTOR L"\\Device\\LanmanRedirector\\"

typedef DWORD (WINAPI * w_get_final_path_t)(HANDLE, LPWSTR, DWORD, DWORD);

/**
 * GetFinalPathNameByHandleW() needs Vista or later, so it is resolved at run time and the agent still loads on XP and
 * Server 2003. Resolved once; a concurrent first call resolves the same address.
 *
 * @return The function, or NULL where the system does not provide it.
 */
static w_get_final_path_t w_win_get_final_path_fn(void) {
    static w_get_final_path_t get_final_path = NULL;
    HMODULE kernel32;

    if (get_final_path == NULL) {
        kernel32 = GetModuleHandleW(L"kernel32.dll");
        get_final_path = kernel32 ? (w_get_final_path_t)(void (*)(void)) GetProcAddress(kernel32, "GetFinalPathNameByHandleW") : NULL;
    }

    return get_final_path;
}

/**
 * Maps a Win32 error to errno, reporting a vanished path as EAGAIN, not ENOENT: while a path is being
 * vetted it means the path is changing, and the caller retries it.
 */
static int w_win_race_errno(DWORD error) {
    return (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND || error == ERROR_SHARING_VIOLATION) ?
           EAGAIN : w_win32_to_errno(error);
}

/**
 * Compares two paths exactly, case included: on a case-sensitive directory a difference in case can
 * name another file, so any difference is left to the reparse walk to settle.
 */
static bool w_win_same_path(const wchar_t * a, const wchar_t * b) {
    return wcscmp(a, b) == 0;
}

/**
 * Resolves the final path of an open handle, following every reparse point, and rejects a network
 * location. The "\\?\" prefix is removed from a local path so it compares against a normalized request.
 *
 * @return 0 on success, -1 on error (sets errno).
 */
static int w_win_final_path(HANDLE hFile, wchar_t * path) {
    char narrow[W_VETTED_WIN_PATH_MAX * 4];
    w_get_final_path_t get_final_path = w_win_get_final_path_fn();
    DWORD len;

    if (get_final_path == NULL) {
        errno = ENOSYS;
        return -1;
    }

    len = get_final_path(hFile, path, W_VETTED_WIN_PATH_MAX, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);

    if (len == 0 && GetLastError() == ERROR_PATH_NOT_FOUND) {
        // A folder-mounted volume has no DOS name; its NT name never matches the requested path, so the reparse walk vets it.
        len = get_final_path(hFile, path, W_VETTED_WIN_PATH_MAX, FILE_NAME_NORMALIZED | VOLUME_NAME_NT);

        if (len > 0 && len < W_VETTED_WIN_PATH_MAX &&
            (!_wcsnicmp(path, W_VETTED_WIN_NT_MUP, wcslen(W_VETTED_WIN_NT_MUP)) ||
             !_wcsnicmp(path, W_VETTED_WIN_NT_REDIRECTOR, wcslen(W_VETTED_WIN_NT_REDIRECTOR)))) {
            // NT form of a network path; see the UNC prefix check below.
            errno = EPERM;
            return -1;
        }
    }

    if (len == 0) {
        // The handle is already open, so a failure is not a vanished path: only a sharing violation is transient.
        DWORD error = GetLastError();
        errno = error == ERROR_SHARING_VIOLATION ? EAGAIN : w_win32_to_errno(error);
        return -1;
    }

    if (len >= W_VETTED_WIN_PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }

    if (!wcsncmp(path, W_VETTED_WIN_UNC_PREFIX, wcslen(W_VETTED_WIN_UNC_PREFIX))) {
        errno = EPERM;
        return -1;
    }

    if (!wcsncmp(path, W_VETTED_WIN_EXTENDED_PREFIX, wcslen(W_VETTED_WIN_EXTENDED_PREFIX))) {
        wmemmove(path, path + wcslen(W_VETTED_WIN_EXTENDED_PREFIX), len - wcslen(W_VETTED_WIN_EXTENDED_PREFIX) + 1);
    }

    if (!WideCharToMultiByte(CP_UTF8, 0, path, -1, narrow, sizeof(narrow), NULL, NULL)) {
        errno = GetLastError() == ERROR_INSUFFICIENT_BUFFER ? ENAMETOOLONG : EINVAL;
        return -1;
    }

    if (is_network_path(narrow)) {
        errno = EPERM;
        return -1;
    }

    return 0;
}

/**
 * Reads the owner of an object. The returned SID lives inside @p sd, which the caller frees with LocalFree().
 *
 * @return 0 on success, -1 on error (sets errno).
 */
static int w_win_get_owner(HANDLE hFile, PSID * owner, PSECURITY_DESCRIPTOR * sd) {
    DWORD rc = GetSecurityInfo(hFile, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, owner, NULL, NULL, NULL, sd);

    if (rc != ERROR_SUCCESS) {
        errno = w_win32_to_errno(rc);
        return -1;
    }

    // The call can succeed with no owner recorded; that cannot be trusted.
    if (*owner == NULL) {
        LocalFree(*sd);
        errno = EPERM;
        return -1;
    }

    return 0;
}

#define W_VETTED_WIN_TRUSTED_SIDS 3

/**
 * Builds the SIDs of the owners only administrators can be: SYSTEM, BUILTIN\Administrators and
 * NT SERVICE\TrustedInstaller. Release them with w_win_free_trusted_sids().
 *
 * @return 0 on success, -1 on error (sets errno).
 */
static int w_win_init_trusted_sids(PSID sids[W_VETTED_WIN_TRUSTED_SIDS]) {
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;

    if (AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &sids[0]) &&
        AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sids[1]) &&
        AllocateAndInitializeSid(&nt, 6, 80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464, 0, 0, &sids[2])) {
        return 0;
    }

    errno = w_win32_to_errno(GetLastError());
    return -1;
}

static void w_win_free_trusted_sids(PSID sids[W_VETTED_WIN_TRUSTED_SIDS]) {
    int i;

    for (i = 0; i < W_VETTED_WIN_TRUSTED_SIDS; i++) {
        if (sids[i]) {
            FreeSid(sids[i]);
        }
    }
}

// netapi32 is loaded at run time so this file needs no extra link dependency.
typedef NET_API_STATUS (WINAPI * NetLocalGroupGetMembers_t)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD,
                                                            LPDWORD, PDWORD_PTR);
typedef NET_API_STATUS (WINAPI * NetApiBufferFree_t)(LPVOID);

// The members of the local Administrators group, used to trust a reparse point an administrator owns.
typedef struct w_win_admins {
    HMODULE lib;
    LOCALGROUP_MEMBERS_INFO_0 * members;
    DWORD count;
    NetApiBufferFree_t free_buffer;
} w_win_admins_t;

/**
 * Loads the SIDs of the direct members of the local Administrators group (found via its well-known SID, so
 * it works on localized systems); groups nested inside it are not expanded. Any failure leaves the list
 * empty, which only makes the trust check stricter. Release with w_win_admins_free().
 */
static void w_win_admins_load(w_win_admins_t * admins) {
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    NetLocalGroupGetMembers_t get_members;
    PSID admins_sid = NULL;
    wchar_t lib_path[MAX_PATH];
    wchar_t name[256];
    wchar_t domain[256];
    DWORD name_len = 256;
    DWORD domain_len = 256;
    SID_NAME_USE use;
    LPBYTE buffer = NULL;
    DWORD read = 0;
    DWORD total = 0;
    UINT dir_len;
    NET_API_STATUS rc;

    memset(admins, 0, sizeof(*admins));

    // Load from System32 by full path, not through the default DLL search order.
    dir_len = GetSystemDirectoryW(lib_path, MAX_PATH);

    if (dir_len == 0 || dir_len >= MAX_PATH - wcslen(L"\\netapi32.dll") - 1) {
        return;
    }

    wcscat(lib_path, L"\\netapi32.dll");
    admins->lib = LoadLibraryW(lib_path);

    if (admins->lib == NULL) {
        return;
    }

    get_members = (NetLocalGroupGetMembers_t) GetProcAddress(admins->lib, "NetLocalGroupGetMembers");
    admins->free_buffer = (NetApiBufferFree_t) GetProcAddress(admins->lib, "NetApiBufferFree");

    if (get_members == NULL || admins->free_buffer == NULL) {
        FreeLibrary(admins->lib);
        admins->lib = NULL;
        return;
    }

    if (!AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                  &admins_sid)) {
        return;
    }

    if (!LookupAccountSidW(NULL, admins_sid, name, &name_len, domain, &domain_len, &use)) {
        FreeSid(admins_sid);
        return;
    }

    FreeSid(admins_sid);

    // ERROR_MORE_DATA still returns a usable, if partial, list.
    rc = get_members(NULL, name, 0, &buffer, MAX_PREFERRED_LENGTH, &read, &total, NULL);

    if (rc != NERR_Success && rc != ERROR_MORE_DATA) {
        if (buffer != NULL) {
            admins->free_buffer(buffer);
        }
        return;
    }

    admins->members = (LOCALGROUP_MEMBERS_INFO_0 *) buffer;
    admins->count = read;
}

static void w_win_admins_free(w_win_admins_t * admins) {
    if (admins->members != NULL && admins->free_buffer != NULL) {
        admins->free_buffer(admins->members);
    }

    if (admins->lib != NULL) {
        FreeLibrary(admins->lib);
    }

    memset(admins, 0, sizeof(*admins));
}

/**
 * True if @p sid is a direct member of the local Administrators group loaded in @p admins.
 */
static bool w_win_sid_is_admin(PSID sid, const w_win_admins_t * admins) {
    DWORD i;

    if (sid == NULL || admins == NULL || admins->members == NULL) {
        return false;
    }

    for (i = 0; i < admins->count; i++) {
        PSID member = admins->members[i].lgrmi0_sid;

        if (member != NULL && IsValidSid(member) && EqualSid(sid, member)) {
            return true;
        }
    }

    return false;
}

/**
 * An owner is trusted when it is one of @p trusted, a member of the local Administrators group, or the owner
 * of the file finally read: a link its own owner made grants nothing that owner could not already read. A
 * missing owner is never trusted. @p admins may be NULL, which skips the group-membership check.
 *
 * Not declared in file_op.h: given external linkage only so the unit tests can reach it.
 */
bool w_win_owner_trusted(PSID owner, PSID file_owner, PSID trusted[W_VETTED_WIN_TRUSTED_SIDS],
                         const w_win_admins_t * admins) {
    int i;

    if (!owner || !file_owner) {
        return false;
    }

    if (EqualSid(owner, file_owner)) {
        return true;
    }

    for (i = 0; i < W_VETTED_WIN_TRUSTED_SIDS; i++) {
        if (EqualSid(owner, trusted[i])) {
            return true;
        }
    }

    return w_win_sid_is_admin(owner, admins);
}

/**
 * Reports whether a principal other than a trusted one may re-point or replace @p hReparse, which a trusted
 * owner alone does not prevent on Windows. The Windows counterpart of the POSIX "a link is trusted only in a
 * directory only root can write to" rule; the owner's own implicit rights are covered by w_win_owner_trusted().
 *
 * Deny ACEs are not subtracted and inherit-only ACEs are skipped, so the decision errs toward rejecting; an
 * allow ACE that cannot be parsed, or any DACL read failure, counts as writable.
 *
 * @return true if an untrusted principal may modify it (so it must not be trusted), false otherwise.
 */
static bool w_win_reparse_untrusted_writable(HANDLE hReparse, PSID file_owner, PSID trusted[W_VETTED_WIN_TRUSTED_SIDS],
                                              const w_win_admins_t * admins) {
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL dacl = NULL;
    ACL_SIZE_INFORMATION size_info;
    GENERIC_MAPPING file_map = {FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
    const DWORD modify_mask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                              DELETE | WRITE_DAC | WRITE_OWNER;
    SID_IDENTIFIER_AUTHORITY creator_authority = SECURITY_CREATOR_SID_AUTHORITY;
    PSID creator_owner = NULL;
    bool writable = false;
    DWORD i;

    if (GetSecurityInfo(hReparse, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &sd) !=
        ERROR_SUCCESS) {
        return true;
    }

    // A NULL (not empty) DACL grants everyone full access.
    if (dacl == NULL || !GetAclInformation(dacl, &size_info, sizeof(size_info), AclSizeInformation)) {
        LocalFree(sd);
        return true;
    }

    // CREATOR OWNER on an applied ACE resolves to the owner, already covered by w_win_owner_trusted().
    AllocateAndInitializeSid(&creator_authority, 1, SECURITY_CREATOR_OWNER_RID, 0, 0, 0, 0, 0, 0, 0, &creator_owner);

    for (i = 0; i < size_info.AceCount; i++) {
        ACCESS_ALLOWED_ACE * ace = NULL;
        PSID ace_sid;
        DWORD mask;

        if (!GetAce(dacl, i, (void **)&ace)) {
            writable = true;
            break;
        }

        // Inherit-only ACEs do not apply to this object.
        if (ace->Header.AceFlags & INHERIT_ONLY_ACE) {
            continue;
        }

        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) {
            // A plain allow ACE is the only kind parsed here. Deny, audit and system ACEs grant nothing and
            // are skipped; an allow ACE of another kind (compound, object or callback) cannot be read, so fail
            // closed.
            if (ace->Header.AceType == ACCESS_ALLOWED_COMPOUND_ACE_TYPE ||
                ace->Header.AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
                ace->Header.AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE ||
                ace->Header.AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE) {
                writable = true;
                break;
            }
            continue;
        }

        mask = ace->Mask;
        MapGenericMask(&mask, &file_map);

        if (!(mask & modify_mask)) {
            continue;
        }

        ace_sid = (PSID) &ace->SidStart;

        if (!IsValidSid(ace_sid)) {
            writable = true;
            break;
        }

        if (w_win_owner_trusted(ace_sid, file_owner, trusted, admins) ||
            (creator_owner && EqualSid(ace_sid, creator_owner))) {
            continue;
        }

        writable = true;
        break;
    }

    if (creator_owner) {
        FreeSid(creator_owner);
    }

    LocalFree(sd);
    return writable;
}

// A path cannot have more components than half its length (each is at least a separator and one character).
#define W_VETTED_WIN_MAX_COMPONENTS (W_VETTED_WIN_PATH_MAX / 2)

/**
 * Handles kept open on the directories and links of the path being walked. Held without FILE_SHARE_DELETE
 * so none of them can be renamed, deleted or replaced between the check and the caller's final comparison.
 * The caller releases them all at once with w_win_held_release().
 */
typedef struct {
    HANDLE handles[W_VETTED_WIN_MAX_COMPONENTS];
    size_t count;
} w_win_held_t;

static void w_win_held_release(w_win_held_t * held) {
    while (held->count > 0) {
        CloseHandle(held->handles[--held->count]);
    }
}

/* The REPARSE_DATA_BUFFER of the DDK's ntifs.h, which the user-mode MinGW headers do not provide. The
 * Microsoft field names are kept so the layout can be checked against the documentation. */
typedef struct {
    DWORD ReparseTag;
    WORD ReparseDataLength;
    WORD Reserved;
    union {
        struct {
            WORD SubstituteNameOffset;
            WORD SubstituteNameLength;
            WORD PrintNameOffset;
            WORD PrintNameLength;
            DWORD Flags;
            WCHAR PathBuffer[1];
        } SymbolicLinkReparseBuffer;
        struct {
            WORD SubstituteNameOffset;
            WORD SubstituteNameLength;
            WORD PrintNameOffset;
            WORD PrintNameLength;
            WCHAR PathBuffer[1];
        } MountPointReparseBuffer;
    } u;
} w_win_reparse_data_t;

#define W_VETTED_WIN_REPARSE_HEADER 8   // ReparseTag + ReparseDataLength + Reserved.

#ifndef FSCTL_GET_REPARSE_POINT
#define FSCTL_GET_REPARSE_POINT CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 42, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
#ifndef MAXIMUM_REPARSE_DATA_BUFFER_SIZE
#define MAXIMUM_REPARSE_DATA_BUFFER_SIZE (16 * 1024)
#endif
#ifndef IO_REPARSE_TAG_MOUNT_POINT
#define IO_REPARSE_TAG_MOUNT_POINT 0xA0000003L
#endif
#ifndef IO_REPARSE_TAG_SYMLINK
#define IO_REPARSE_TAG_SYMLINK 0xA000000CL
#endif
#ifndef SYMLINK_FLAG_RELATIVE
#define SYMLINK_FLAG_RELATIVE 1
#endif
#ifndef IsReparseTagMicrosoft
#define IsReparseTagMicrosoft(tag) (((DWORD)(tag) & 0x80000000) != 0)
#endif
#ifndef IsReparseTagNameSurrogate
#define IsReparseTagNameSurrogate(tag) (((DWORD)(tag) & 0x20000000) != 0)
#endif
#ifndef ERROR_NOT_A_REPARSE_POINT
#define ERROR_NOT_A_REPARSE_POINT 4390L
#endif

/**
 * True for a name-preserving reparse point (deduplication, WOF, cloud files) that redirects nothing and needs no
 * vetting. Not declared in file_op.h: given external linkage only so the unit tests can reach it.
 */
bool w_win_reparse_tag_is_plain(DWORD tag) {
    return IsReparseTagMicrosoft(tag) && !IsReparseTagNameSurrogate(tag);
}

bool w_win_entry_is_link(const WIN32_FIND_DATAW * fd) {
    if (!(fd->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        return false;
    }

    // A directory is walked only through the Microsoft tags that hold their own content, as cldir_ex_ignore()
    // does: a third-party filter could redirect one without setting the name surrogate bit.
    if (fd->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        return !w_win_reparse_tag_is_plain(fd->dwReserved0);
    }

    // The name surrogate bit is what marks a tag as standing for another named entity.
    return IsReparseTagNameSurrogate(fd->dwReserved0);
}

// Lookup errors after which nothing is behind the name: missing, a file where a directory is expected, or a name
// the file system refuses (an alternate data stream, a path past MAX_PATH).
static bool w_win_lookup_missing(DWORD error) {
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND || error == ERROR_DIRECTORY ||
           error == ERROR_BAD_PATHNAME || error == ERROR_INVALID_NAME || error == ERROR_FILENAME_EXCED_RANGE;
}

int w_win_path_has_link(const char * path, size_t skip) {
    WIN32_FIND_DATAW fd;
    HANDLE hFind;
    DWORD error;
    wchar_t * wide;
    char * prefix;
    const size_t len = strlen(path);
    size_t start;
    size_t end = skip;
    int result = 0;

    if (skip > len) {
        errno = EINVAL;
        return -1;
    }

    os_strdup(path, prefix);

    while (end < len) {
        while (end < len && (path[end] == '\\' || path[end] == '/')) {
            end++;
        }

        start = end;

        while (end < len && path[end] != '\\' && path[end] != '/') {
            end++;
        }

        if (start == end) {
            break;
        }

        prefix[end] = '\0';

        // FindFirstFileW() takes these as wildcards and could report another entry.
        if (strpbrk(prefix + start, "*?<>\"")) {
            errno = EINVAL;
            result = -1;
            break;
        }

        if (wide = w_win_ansi_to_wide(prefix), !wide) {
            errno = EINVAL;
            result = -1;
            break;
        }

        // Without wildcards it returns the entry itself, as its parent lists it, without following it.
        hFind = FindFirstFileW(wide, &fd);
        error = GetLastError();
        os_free(wide);
        prefix[end] = path[end];

        if (hFind == INVALID_HANDLE_VALUE) {
            if (!w_win_lookup_missing(error)) {
                errno = w_win32_to_errno(error);
                result = -1;
            } else {
                // A missing component could be created as a link before the path is opened, so the caller is told.
                result = 2;
            }

            break;
        }

        FindClose(hFind);

        if (w_win_entry_is_link(&fd)) {
            result = 1;
            break;
        }
    }

    os_free(prefix);
    return result;
}

int w_win_dir_id(const char * path, w_win_file_id_t * id) {
    BY_HANDLE_FILE_INFORMATION info;
    DWORD error;
    HANDLE hDir;
    wchar_t * wide;

    if (wide = w_win_ansi_to_wide(path), !wide) {
        errno = EINVAL;
        return -1;
    }

    // Attribute access only, shared in full: nobody else is kept from renaming or deleting the directory. A reparse
    // point at the path is opened itself, not followed.
    hDir = CreateFileW(wide, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                       OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    os_free(wide);

    if (hDir == INVALID_HANDLE_VALUE) {
        errno = w_win32_to_errno(GetLastError());
        return -1;
    }

    if (!GetFileInformationByHandle(hDir, &info)) {
        error = GetLastError();
        CloseHandle(hDir);
        errno = w_win32_to_errno(error);
        return -1;
    }

    CloseHandle(hDir);

    if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        errno = ENOTDIR;
        return -1;
    }

    id->volume = info.dwVolumeSerialNumber;
    id->index_high = info.nFileIndexHigh;
    id->index_low = info.nFileIndexLow;
    id->reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    return 0;
}

/**
 * Length of the volume root at the start of a prefix-less path: 3 for "X:\", 45 for "Volume{GUID}\", or 0
 * for anything else. The second form is how a mounted-folder junction names its target.
 */
static size_t w_win_root_len(const wchar_t * p) {
    if (((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) && p[1] == L':' && p[2] == L'\\') {
        return 3;
    }

    if (!wcsncmp(p, L"Volume{", 7) && wcslen(p) >= 45 && p[43] == L'}' && p[44] == L'\\') {
        return 45;
    }

    return 0;
}

/**
 * Appends the backslash-separated components of @p rel to @p out, whose first @p root characters are its
 * volume root. "." is dropped and ".." pops a component but never above the root, matching how the I/O
 * manager re-parses a relative reparse target by name. A ':' in a component is refused, so no stream or
 * drive-relative name can be formed. GetFullPathNameW is deliberately not used: it would also strip
 * trailing dots and spaces, which the kernel does not do to a reparse target.
 *
 * @return 0 on success, -1 on error (sets errno).
 */
static int w_win_append_lexical(wchar_t * out, size_t root, const wchar_t * rel) {
    size_t out_len = wcslen(out);
    const size_t rel_len = wcslen(rel);
    size_t i = 0;

    while (i < rel_len) {
        size_t start, seg_len, k;

        while (i < rel_len && rel[i] == L'\\') {
            i++;
        }

        start = i;

        while (i < rel_len && rel[i] != L'\\') {
            i++;
        }

        seg_len = i - start;

        if (seg_len == 0 || (seg_len == 1 && rel[start] == L'.')) {
            continue;
        }

        if (seg_len == 2 && rel[start] == L'.' && rel[start + 1] == L'.') {
            while (out_len > root && out[out_len - 1] != L'\\') {
                out_len--;
            }

            if (out_len > root) {
                out_len--;
            }

            continue;
        }

        for (k = 0; k < seg_len; k++) {
            if (rel[start + k] == L':') {
                errno = EPERM;
                return -1;
            }
        }

        if (out_len > 0 && out[out_len - 1] != L'\\') {
            if (out_len + 1 >= W_VETTED_WIN_PATH_MAX) {
                errno = ENAMETOOLONG;
                return -1;
            }

            out[out_len++] = L'\\';
        }

        if (out_len + seg_len >= W_VETTED_WIN_PATH_MAX) {
            errno = ENAMETOOLONG;
            return -1;
        }

        wmemcpy(out + out_len, rel + start, seg_len);
        out_len += seg_len;
    }

    out[out_len] = L'\0';
    return 0;
}

/**
 * Parses @p data (@p got bytes, as returned by FSCTL_GET_REPARSE_POINT) and, for a junction or symlink,
 * rewrites @p path to the target joined with the components that followed the link (@p end is the offset
 * in @p path just past the link). One level only: no reparse point inside the target is resolved, so the
 * walk can vet each one in turn. Not declared in file_op.h: given external linkage only so the unit tests
 * can feed it crafted buffers.
 *
 * @return 1 if @p path was rewritten, 0 if the reparse point does not redirect the name (nothing to
 *         follow), -1 on error or rejection (sets errno).
 */
int w_win_reparse_target(const w_win_reparse_data_t * data, DWORD got, wchar_t * path, size_t end) {
    wchar_t next[W_VETTED_WIN_PATH_MAX];
    wchar_t name[W_VETTED_WIN_PATH_MAX];
    const WCHAR * base;
    DWORD tag;
    size_t fixed, root, start, count;
    WORD offset, length;
    bool relative = false;

    if (got < W_VETTED_WIN_REPARSE_HEADER || (DWORD)W_VETTED_WIN_REPARSE_HEADER + data->ReparseDataLength > got) {
        errno = EPERM;
        return -1;
    }

    tag = data->ReparseTag;

    // fixed: bytes of fixed fields before PathBuffer in the union variant -- four WORDs for a mount point,
    // four WORDs plus the Flags DWORD for a symlink -- so ReparseDataLength - fixed is the PathBuffer size.
    if (tag == (DWORD)IO_REPARSE_TAG_MOUNT_POINT) {
        fixed = 8;
        offset = data->u.MountPointReparseBuffer.SubstituteNameOffset;
        length = data->u.MountPointReparseBuffer.SubstituteNameLength;
        base = data->u.MountPointReparseBuffer.PathBuffer;
    } else if (tag == (DWORD)IO_REPARSE_TAG_SYMLINK) {
        fixed = 12;
        offset = data->u.SymbolicLinkReparseBuffer.SubstituteNameOffset;
        length = data->u.SymbolicLinkReparseBuffer.SubstituteNameLength;
        base = data->u.SymbolicLinkReparseBuffer.PathBuffer;
        relative = (data->u.SymbolicLinkReparseBuffer.Flags & SYMLINK_FLAG_RELATIVE) != 0;
    } else if (w_win_reparse_tag_is_plain(tag)) {
        // Deduplication, cloud files and the like keep the name: there is nothing to follow.
        return 0;
    } else {
        // It redirects the name in a way that cannot be read one level at a time.
        errno = EPERM;
        return -1;
    }

    count = (size_t)length / sizeof(WCHAR);

    if (data->ReparseDataLength < fixed || ((offset | length) & 1) || length == 0 ||
        (size_t)offset + length > (size_t)data->ReparseDataLength - fixed || count >= W_VETTED_WIN_PATH_MAX) {
        errno = EPERM;
        return -1;
    }

    wmemcpy(name, base + offset / sizeof(WCHAR), count);
    name[count] = L'\0';

    if (wcslen(name) != count) {
        // An embedded NUL would truncate the name silently.
        errno = EPERM;
        return -1;
    }

    if (relative) {
        // Relative to the directory holding the link, or to the volume root for a leading backslash.
        root = w_win_root_len(path);

        for (start = end; start > root && path[start - 1] != L'\\'; start--);

        wmemcpy(next, path, start);
        next[start > root ? start - 1 : root] = L'\0';

        if (name[0] == L'\\') {
            next[root] = L'\0';
        }

        if (w_win_append_lexical(next, root, name) < 0) {
            return -1;
        }
    } else {
        // An absolute target is an NT path ("\??\X:\..."); only a local volume is followed.
        if (wcsncmp(name, L"\\??\\", 4) || (root = w_win_root_len(name + 4)) == 0) {
            errno = EPERM;
            return -1;
        }

        wmemcpy(next, name + 4, root);
        next[root] = L'\0';

        if (w_win_append_lexical(next, root, name + 4 + root) < 0) {
            return -1;
        }
    }

    if (w_win_append_lexical(next, root, path + end) < 0) {
        return -1;
    }

    wcscpy(path, next);
    return 1;
}

typedef union {
    w_win_reparse_data_t data;
    BYTE raw[MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
} w_win_reparse_buf_t;

/**
 * Reads the reparse data of @p hLink, a reparse point already held, with FSCTL_GET_REPARSE_POINT. Issued on the
 * held handle, so the bytes read belong to the exact object about to be vetted.
 *
 * @return 0 on success, -1 on error (sets errno).
 */
static int w_win_read_reparse_point(HANDLE hLink, w_win_reparse_buf_t * buf, DWORD * got) {
    *got = 0;

    if (!DeviceIoControl(hLink, FSCTL_GET_REPARSE_POINT, NULL, 0, buf, sizeof(*buf), got, NULL)) {
        // Held without delete sharing, it can only have stopped being a reparse point in place.
        errno = GetLastError() == ERROR_NOT_A_REPARSE_POINT ? EAGAIN : EPERM;
        return -1;
    }

    if (*got < W_VETTED_WIN_REPARSE_HEADER) {
        errno = EPERM;
        return -1;
    }

    return 0;
}

// ntdll's NtCreateFile() is the only call that opens a name relative to a directory handle, as openat() does; it
// is not in the MinGW import libraries, so it is loaded at run time and its types are declared here.
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} w_nt_unicode_t;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    w_nt_unicode_t * ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} w_nt_attributes_t;

typedef struct {
    LONG Status;
    ULONG_PTR Information;
} w_nt_iosb_t;

typedef LONG(NTAPI * w_nt_create_file_t)(PHANDLE, ACCESS_MASK, w_nt_attributes_t *, w_nt_iosb_t *, PLARGE_INTEGER, ULONG,
                                         ULONG, ULONG, ULONG, PVOID, ULONG);
typedef ULONG(NTAPI * w_nt_status_to_dos_t)(LONG);

#define W_NT_OBJ_CASE_INSENSITIVE 0x40
#define W_NT_FILE_OPEN 1
#define W_NT_FILE_SYNCHRONOUS_IO_NONALERT 0x20
#define W_NT_FILE_OPEN_FOR_BACKUP_INTENT 0x4000
#define W_NT_FILE_OPEN_REPARSE_POINT 0x200000
#define W_NT_STATUS_OBJECT_NAME_INVALID ((LONG) 0xC0000033)

/**
 * Opens one path component. With a held @p parent directory the name is looked up relative to that handle, which is
 * bound to the directory itself: a reparse point set on it afterwards cannot redirect the lookup, as a lookup by
 * full path can. Without one, @p full_path is opened by name. Reparse points are not followed either way.
 *
 * @return The handle, or INVALID_HANDLE_VALUE with the last error set as CreateFileW() would.
 */
static HANDLE w_win_open_component(HANDLE parent, const wchar_t * full_path, const wchar_t * name, size_t name_len,
                                   DWORD access, DWORD share) {
    static w_nt_create_file_t create_file = NULL;
    static w_nt_status_to_dos_t status_to_dos = NULL;
    HMODULE ntdll;
    w_nt_unicode_t unicode;
    w_nt_attributes_t attributes;
    w_nt_iosb_t iosb;
    HANDLE handle = INVALID_HANDLE_VALUE;
    LONG status;

    if (parent == NULL) {
        return CreateFileW(full_path, access, share, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    }

    // Resolved once; a concurrent first call resolves the same addresses.
    if (create_file == NULL || status_to_dos == NULL) {
        ntdll = GetModuleHandleW(L"ntdll.dll");
        create_file = ntdll ? (w_nt_create_file_t) GetProcAddress(ntdll, "NtCreateFile") : NULL;
        status_to_dos = ntdll ? (w_nt_status_to_dos_t) GetProcAddress(ntdll, "RtlNtStatusToDosError") : NULL;
    }

    if (name_len == 0 || name_len >= W_VETTED_WIN_PATH_MAX) {
        SetLastError(ERROR_INVALID_NAME);
        return INVALID_HANDLE_VALUE;
    }

    if (create_file == NULL || status_to_dos == NULL) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }

    // A counted string, so the name is used in place within the longer path.
    unicode.Length = (USHORT)(name_len * sizeof(wchar_t));
    unicode.MaximumLength = unicode.Length;
    unicode.Buffer = (PWSTR) name;

    memset(&attributes, 0, sizeof(attributes));
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = parent;
    attributes.ObjectName = &unicode;
    attributes.Attributes = W_NT_OBJ_CASE_INSENSITIVE;

    status = create_file(&handle, access | SYNCHRONIZE, &attributes, &iosb, NULL, 0, share, W_NT_FILE_OPEN,
                         W_NT_FILE_SYNCHRONOUS_IO_NONALERT | W_NT_FILE_OPEN_FOR_BACKUP_INTENT |
                         W_NT_FILE_OPEN_REPARSE_POINT, NULL, 0);

    if (status < 0 || handle == INVALID_HANDLE_VALUE) {
        // Invalid relative to the parent means it was turned into a reparse point, or the name is one CreateFileW
        // would normalise: retry rather than call the path bad.
        SetLastError(status == W_NT_STATUS_OBJECT_NAME_INVALID ? ERROR_PATH_NOT_FOUND :
                     (status < 0 ? status_to_dos(status) : ERROR_GEN_FAILURE));
        return INVALID_HANDLE_VALUE;
    }

    return handle;
}

/**
 * Walks @p full, an absolute normalized path, one component at a time without following reparse points,
 * and checks that every junction or symlink on it is trusted. Each junction or symlink met is vetted, then
 * its target is read one level only and the walk continues from that target with the components that
 * followed the link, so the reparse points inside a link's destination are vetted in turn; no link is ever
 * followed before it is vetted. At most W_VETTED_MAX_SYMLINKS links are followed. Each directory and each
 * link on the way is kept open in @p held (no FILE_SHARE_DELETE) so it cannot be renamed or deleted until the
 * caller finishes vetting, and each component after the first (and after each followed link) is opened
 * relative to the directory held before it, so a reparse point set on that directory later cannot redirect
 * the lookup. The final plain file is not held, to keep rotation working; it is matched against
 * @p file_info, the file already opened, instead. A component that vanishes, changes type or is in a
 * sharing violation means the path is changing: EAGAIN, not ENOENT. The caller releases @p held on every
 * path. When @p resolved is not NULL, it receives the path with every link replaced by its target.
 *
 * @return 0 if every reparse point is trusted, -1 on error or rejection (sets errno).
 */
static int w_win_check_reparse_points(const wchar_t * full, const BY_HANDLE_FILE_INFORMATION * file_info,
                                      PSID file_owner, PSID trusted_sids[W_VETTED_WIN_TRUSTED_SIDS],
                                      const w_win_admins_t * admins, w_win_held_t * held, wchar_t * resolved) {
    wchar_t component[W_VETTED_WIN_PATH_MAX];
    wchar_t path[W_VETTED_WIN_PATH_MAX];
    const size_t prefix_len = wcslen(W_VETTED_WIN_EXTENDED_PREFIX);
    size_t len = wcslen(full);
    size_t root;
    size_t end;
    size_t name_start;
    HANDLE parent = NULL;
    int hops = 0;
    int rc;

    if (prefix_len + len >= W_VETTED_WIN_PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }

    wcscpy(path, full);
    root = w_win_root_len(path);

    if (root == 0) {
        errno = EINVAL;
        return -1;
    }

    name_start = root;

    for (end = root; end <= len; end++) {
        BY_HANDLE_FILE_INFORMATION info;
        PSECURITY_DESCRIPTOR sd = NULL;
        PSID owner = NULL;
        HANDLE hComponent;
        w_win_reparse_buf_t reparse;
        DWORD reparse_len;
        DWORD tag;
        bool last;
        bool trusted;

        if (path[end] != L'\\' && path[end] != L'\0') {
            continue;
        }

        last = path[end] == L'\0';

        wcscpy(component, W_VETTED_WIN_EXTENDED_PREFIX);
        wcsncat(component, path, end);

        if (last) {
            // Probe the last entry without holding it: a plain file must stay rotatable, so it is matched
            // by identity; a link at the last hop is pinned and vetted below like any other.
            hComponent = w_win_open_component(parent, component, path + name_start, end - name_start,
                                              READ_CONTROL | FILE_READ_ATTRIBUTES,
                                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);

            if (hComponent == INVALID_HANDLE_VALUE) {
                errno = w_win_race_errno(GetLastError());
                return -1;
            }

            if (!GetFileInformationByHandle(hComponent, &info)) {
                errno = w_win32_to_errno(GetLastError());
                CloseHandle(hComponent);
                return -1;
            }

            if (!(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                // The prefix is pinned, so this entry must be the file already opened.
                bool same = info.dwVolumeSerialNumber == file_info->dwVolumeSerialNumber &&
                            info.nFileIndexHigh == file_info->nFileIndexHigh &&
                            info.nFileIndexLow == file_info->nFileIndexLow;
                CloseHandle(hComponent);

                if (!same) {
                    errno = EAGAIN;
                    return -1;
                }

                continue;
            }

            CloseHandle(hComponent);
        }

        // Pin it: reopened without FILE_SHARE_DELETE so it cannot change while held. FILE_TRAVERSE makes the share
        // mode apply; attribute and security access alone would leave the component renamable.
        hComponent = w_win_open_component(parent, component, path + name_start, end - name_start,
                                          READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_TRAVERSE,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE);

        if (hComponent == INVALID_HANDLE_VALUE) {
            errno = w_win_race_errno(GetLastError());
            return -1;
        }

        if (!GetFileInformationByHandle(hComponent, &info)) {
            errno = w_win32_to_errno(GetLastError());
            CloseHandle(hComponent);
            return -1;
        }

        if (last && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            // The last-hop link turned into a plain file between the two opens: the path is changing.
            CloseHandle(hComponent);
            errno = EAGAIN;
            return -1;
        }

        if (held->count >= W_VETTED_WIN_MAX_COMPONENTS) {
            errno = ENAMETOOLONG;
            CloseHandle(hComponent);
            return -1;
        }

        // Held from here on: the caller releases it, so the error paths below must not close it.
        held->handles[held->count++] = hComponent;

        if (!(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            // Next component is opened relative to this directory.
            parent = hComponent;
            name_start = end + 1;
            continue;
        }

        if (w_win_read_reparse_point(hComponent, &reparse, &reparse_len) < 0) {
            return -1;
        }

        tag = reparse.data.ReparseTag;

        if (w_win_reparse_tag_is_plain(tag)) {
            // Name-preserving: nothing to vet or follow; the last one must still be the opened file.
            if (last && (info.dwVolumeSerialNumber != file_info->dwVolumeSerialNumber ||
                         info.nFileIndexHigh != file_info->nFileIndexHigh ||
                         info.nFileIndexLow != file_info->nFileIndexLow)) {
                errno = EAGAIN;
                return -1;
            }

            parent = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? hComponent : NULL;
            name_start = end + 1;
            continue;
        }

        if (w_win_get_owner(hComponent, &owner, &sd) < 0) {
            return -1;
        }

        // Ownership alone is not enough: anyone with write access can re-point a junction.
        trusted = w_win_owner_trusted(owner, file_owner, trusted_sids, admins) &&
                  !w_win_reparse_untrusted_writable(hComponent, file_owner, trusted_sids, admins);
        LocalFree(sd);

        if (!trusted) {
            errno = EPERM;
            return -1;
        }

        // Walk on from the target so reparse points inside it are vetted too, not followed unseen.
        rc = w_win_reparse_target(&reparse.data, reparse_len, path, end);

        if (rc < 0) {
            return -1;
        }

        parent = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? hComponent : NULL;
        name_start = end + 1;

        if (rc > 0) {
            // Bounds a link cycle.
            if (++hops > W_VETTED_MAX_SYMLINKS) {
                errno = EPERM;
                return -1;
            }

            len = wcslen(path);
            root = w_win_root_len(path);

            if (prefix_len + len >= W_VETTED_WIN_PATH_MAX) {
                errno = ENAMETOOLONG;
                return -1;
            }

            // A target with no volume root, or one that ends on a root rather than a file, is not valid.
            if (root == 0 || len <= root) {
                errno = EINVAL;
                return -1;
            }

            // Resume at the target's first component; the loop's end++ advances past the root slot.
            end = root - 1;
            name_start = root;
            parent = NULL;
        }
    }

    if (resolved != NULL) {
        wcscpy(resolved, path);
    }

    return 0;
}

/**
 * Rejects a path on network storage, as w_win_final_path() does for a final path. Used before Vista, where the walk's
 * resolved path stands in for the final path: GetDriveTypeW() also catches a drive letter that redirects to a share.
 *
 * @return 0 if the path is local, -1 otherwise (sets errno).
 */
static int w_win_vet_resolved_path(const wchar_t * path) {
    char narrow[W_VETTED_WIN_PATH_MAX * 4];
    wchar_t root[64];
    size_t root_len = w_win_root_len(path);

    if (root_len == 0) {
        errno = EINVAL;
        return -1;
    }

    // A volume GUID root is only valid with the "\\?\" prefix.
    wcscpy(root, root_len == 3 ? L"" : W_VETTED_WIN_EXTENDED_PREFIX);
    wcsncat(root, path, root_len);

    if (GetDriveTypeW(root) == DRIVE_REMOTE) {
        errno = EPERM;
        return -1;
    }

    if (!WideCharToMultiByte(CP_UTF8, 0, path, -1, narrow, sizeof(narrow), NULL, NULL)) {
        errno = GetLastError() == ERROR_INSUFFICIENT_BUFFER ? ENAMETOOLONG : EINVAL;
        return -1;
    }

    if (is_network_path(narrow)) {
        errno = EPERM;
        return -1;
    }

    return 0;
}

/**
 * A hard link can be made by anyone who can write to the directory holding it, so a file with more than one
 * link is trusted only when its directory is owned by a trusted account and no untrusted principal can write
 * to it: the Windows counterpart of w_vet_link_count(). A path with no drive or volume root (such as the NT name
 * of a folder-mounted volume) cannot be told apart from a network one, so it is not trusted.
 *
 * @param hFile The file already opened.
 * @param final_path Its final path, as returned by w_win_final_path().
 * @return true if the file may be read, false otherwise (sets errno).
 */
static bool w_win_hard_link_dir_trusted(HANDLE hFile, const wchar_t * final_path) {
    wchar_t dir[W_VETTED_WIN_PATH_MAX];
    PSID trusted_sids[W_VETTED_WIN_TRUSTED_SIDS] = {NULL};
    PSECURITY_DESCRIPTOR file_sd = NULL;
    PSECURITY_DESCRIPTOR dir_sd = NULL;
    PSID file_owner = NULL;
    PSID dir_owner = NULL;
    w_win_admins_t admins;
    HANDLE hDir;
    wchar_t * slash;
    size_t root = w_win_root_len(final_path);
    bool trusted = false;
    int saved_errno = EPERM;

    if (root == 0 || wcslen(final_path) + wcslen(W_VETTED_WIN_EXTENDED_PREFIX) >= W_VETTED_WIN_PATH_MAX) {
        errno = EPERM;
        return false;
    }

    wcscpy(dir, W_VETTED_WIN_EXTENDED_PREFIX);
    wcscat(dir, final_path);
    slash = wcsrchr(dir + wcslen(W_VETTED_WIN_EXTENDED_PREFIX), L'\\');

    // A file in a root keeps the root's trailing separator.
    if (slash == NULL || (size_t)(slash - dir) < wcslen(W_VETTED_WIN_EXTENDED_PREFIX) + root) {
        slash = dir + wcslen(W_VETTED_WIN_EXTENDED_PREFIX) + root - 1;
    }

    slash[1] = L'\0';

    hDir = CreateFileW(dir, READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);

    if (hDir == INVALID_HANDLE_VALUE) {
        errno = w_win_race_errno(GetLastError());
        return false;
    }

    if (w_win_init_trusted_sids(trusted_sids) < 0 || w_win_get_owner(hFile, &file_owner, &file_sd) < 0 ||
        w_win_get_owner(hDir, &dir_owner, &dir_sd) < 0) {
        saved_errno = errno;
        goto end;
    }

    w_win_admins_load(&admins);
    trusted = w_win_owner_trusted(dir_owner, file_owner, trusted_sids, &admins) &&
              !w_win_reparse_untrusted_writable(hDir, file_owner, trusted_sids, &admins);
    w_win_admins_free(&admins);

end:
    CloseHandle(hDir);
    LocalFree(file_sd);
    LocalFree(dir_sd);
    w_win_free_trusted_sids(trusted_sids);
    errno = trusted ? 0 : saved_errno;
    return trusted;
}

/**
 * Opens @p path for reading, following reparse points, and vets what was reached: a disk file, on a
 * local volume, with every junction or symlink on the way, including those inside the destination of
 * another link, trusted (see w_win_check_reparse_points()).
 *
 * @return A vetted handle on success, or INVALID_HANDLE_VALUE on error (sets errno).
 */
static HANDLE w_open_vetted_follow_handle(const char * path) {
    wchar_t wide[W_VETTED_WIN_PATH_MAX];
    wchar_t full[W_VETTED_WIN_PATH_MAX];
    wchar_t requested[W_VETTED_WIN_PATH_MAX];
    wchar_t final_path[W_VETTED_WIN_PATH_MAX];
    wchar_t again[W_VETTED_WIN_PATH_MAX];
    PSID trusted_sids[W_VETTED_WIN_TRUSTED_SIDS] = {NULL};
    PSECURITY_DESCRIPTOR sd = NULL;
    w_win_admins_t admins;
    BY_HANDLE_FILE_INFORMATION info;
    // Every path that compares it fills it first; zeroed so the static analyzer can tell.
    BY_HANDLE_FILE_INFORMATION info_again = { 0 };
    PSID file_owner = NULL;
    wchar_t * converted;
    HANDLE hFile;
    HANDLE hAgain;
    w_win_held_t held = {0};
    // Before Vista there is no final path to read: the walk then always runs and its resolved path is used instead.
    const bool has_final_path = w_win_get_final_path_fn() != NULL;
    DWORD len;
    int saved_errno;
    int rc;

    if (is_network_path(path)) {
        // Reported as EPERM like the trust checks: a policy rejection, not a missing file.
        errno = EPERM;
        return INVALID_HANDLE_VALUE;
    }

    // Same conversion as wfopen(), so the path names the file the rest of logcollector sees.
    converted = w_win_ansi_to_wide(path);

    if (converted == NULL) {
        errno = EINVAL;
        return INVALID_HANDLE_VALUE;
    }

    if (wcslen(converted) >= W_VETTED_WIN_PATH_MAX) {
        os_free(converted);
        errno = ENAMETOOLONG;
        return INVALID_HANDLE_VALUE;
    }

    wcscpy(wide, converted);
    os_free(converted);

    hFile = CreateFileW(wide, GENERIC_READ, FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (hFile == INVALID_HANDLE_VALUE) {
        errno = w_win32_to_errno(GetLastError());
        return INVALID_HANDLE_VALUE;
    }

    if (GetFileType(hFile) != FILE_TYPE_DISK) {
        errno = EINVAL;
        goto fail;
    }

    if (!GetFileInformationByHandle(hFile, &info)) {
        errno = w_win32_to_errno(GetLastError());
        goto fail;
    }

    if (has_final_path) {
        if (w_win_final_path(hFile, final_path) < 0) {
            goto fail;
        }

        if (info.nNumberOfLinks != 1 && !w_win_hard_link_dir_trusted(hFile, final_path)) {
            goto fail;
        }
    }

    len = GetFullPathNameW(wide, W_VETTED_WIN_PATH_MAX, full, NULL);

    if (len == 0 || len >= W_VETTED_WIN_PATH_MAX) {
        errno = len ? ENAMETOOLONG : w_win32_to_errno(GetLastError());
        goto fail;
    }

    // GetFullPathNameW() keeps a "\\?\" prefix, which w_win_final_path() strips and the walk adds itself; drop it
    // from a drive path so the comparison and the walk see the same form.
    if (!wcsncmp(full, W_VETTED_WIN_EXTENDED_PREFIX, wcslen(W_VETTED_WIN_EXTENDED_PREFIX)) &&
        w_win_root_len(full + wcslen(W_VETTED_WIN_EXTENDED_PREFIX)) == 3) {
        wmemmove(full, full + wcslen(W_VETTED_WIN_EXTENDED_PREFIX), len - wcslen(W_VETTED_WIN_EXTENDED_PREFIX) + 1);
    }

    // Expand 8.3 names so the requested path compares against the long form the final path uses.
    len = GetLongPathNameW(full, requested, W_VETTED_WIN_PATH_MAX);

    if (len == 0 || len >= W_VETTED_WIN_PATH_MAX) {
        wcscpy(requested, full);
    }

    // GetFinalPathNameByHandleW() upper-cases the drive letter; a lower-case letter in the configured path
    // must not force the slow walk, so normalize it before the comparison.
    if (requested[0] >= L'a' && requested[0] <= L'z' && requested[1] == L':') {
        requested[0] -= L'a' - L'A';
    }

    // An identical path means no reparse point was traversed.
    if (has_final_path && w_win_same_path(requested, final_path)) {
        return hFile;
    }

    if (w_win_init_trusted_sids(trusted_sids) < 0 || w_win_get_owner(hFile, &file_owner, &sd) < 0) {
        goto fail;
    }

    w_win_admins_load(&admins);
    rc = w_win_check_reparse_points(full, &info, file_owner, trusted_sids, &admins, &held,
                                    has_final_path ? NULL : final_path);
    saved_errno = errno;
    w_win_admins_free(&admins);
    LocalFree(sd);

    if (rc < 0) {
        errno = saved_errno;
        goto fail;
    }

    // The checks made above on the final path, now on the resolved one, while the walked path is still held.
    if (!has_final_path && (w_win_vet_resolved_path(final_path) < 0 ||
                            (info.nNumberOfLinks != 1 && !w_win_hard_link_dir_trusted(hFile, final_path)))) {
        goto fail;
    }

    // The path may have been re-pointed while it was checked, so open it again and compare.
    hAgain = CreateFileW(wide, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS, NULL);

    if (hAgain == INVALID_HANDLE_VALUE) {
        errno = w_win_race_errno(GetLastError());
        goto fail;
    }

    // Same final path and same file identity: a delete-and-recreate at that path is caught too. Without a final path,
    // the identity alone is compared.
    rc = has_final_path ? w_win_final_path(hAgain, again) : 0;
    saved_errno = errno;

    if (rc == 0 && !GetFileInformationByHandle(hAgain, &info_again)) {
        rc = -1;
        saved_errno = w_win32_to_errno(GetLastError());
    }

    CloseHandle(hAgain);

    if (rc < 0) {
        errno = saved_errno;
        goto fail;
    }

    if ((has_final_path && !w_win_same_path(again, final_path)) ||
        info.dwVolumeSerialNumber != info_again.dwVolumeSerialNumber ||
        info.nFileIndexHigh != info_again.nFileIndexHigh || info.nFileIndexLow != info_again.nFileIndexLow) {
        errno = EAGAIN;
        goto fail;
    }

    w_win_held_release(&held);
    w_win_free_trusted_sids(trusted_sids);
    return hFile;

fail:
    saved_errno = errno;
    w_win_held_release(&held);
    w_win_free_trusted_sids(trusted_sids);
    CloseHandle(hFile);
    errno = saved_errno;
    return INVALID_HANDLE_VALUE;
}
#endif


FILE * w_fopen_vetted_follow(const char * path, const char * mode) {
    if (!path || !mode || (strcmp(mode, "r") && strcmp(mode, "rb"))) {
        errno = EINVAL;
        return NULL;
    }

#ifdef WIN32
    int saved_errno;
    FILE * fp;
    HANDLE hFile;
    int retries = 0;
    int fd;

    // Restart from the top: re-checking only the changed component would trust stale results.
    do {
        hFile = w_open_vetted_follow_handle(path);
    } while (hFile == INVALID_HANDLE_VALUE && errno == EAGAIN && retries++ < W_VETTED_RACE_RETRIES);

    if (hFile == INVALID_HANDLE_VALUE) {
        if (errno == EAGAIN) {
            mwarn(W_VETTED_GAVE_UP, path, W_VETTED_RACE_RETRIES + 1);
            errno = EAGAIN;
        }

        return NULL;
    }

    if (fd = _open_osfhandle((intptr_t)hFile, _O_RDONLY | (strchr(mode, 'b') ? 0 : _O_TEXT)), fd < 0) {
        saved_errno = errno;
        CloseHandle(hFile);
        errno = saved_errno;
        return NULL;
    }

    if (fp = _fdopen(fd, mode), fp == NULL) {
        saved_errno = errno;
        _close(fd);
        errno = saved_errno;
    }

    return fp;
#else
    int saved_errno;
    FILE * fp;
    int retries = 0;
    int fd;

    // Restart from the root: re-checking only the changed entry would trust stale stat data.
    do {
        fd = w_open_vetted_follow_fd(path, true);
    } while (fd < 0 && errno == EAGAIN && retries++ < W_VETTED_RACE_RETRIES);

    if (fd < 0) {
        if (errno == EAGAIN) {
            mwarn(W_VETTED_GAVE_UP, path, W_VETTED_RACE_RETRIES + 1);
            errno = EAGAIN;
        }

        return NULL;
    }

    if (fp = fdopen(fd, mode), fp == NULL) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
    }

    return fp;
#endif
}


int w_compress_gzfile(const char *filesrc, const char *filedst) {
    FILE *fd;
    gzFile gz_fd;
    char *buf;
    int len;
    int err;

    /* Set umask */
    umask(0027);

    /* Read file */
#ifdef WIN32
    fd = w_fopen_vetted_follow(filesrc, "rb");
#else
    struct stat statbuf;
    int saved_errno;
    int srcfd = w_open_vetted_follow_fd(filesrc, false);

    fd = NULL;

    if (srcfd >= 0) {
        if (fstat(srcfd, &statbuf) < 0) {
            saved_errno = errno;
        } else if (!S_ISREG(statbuf.st_mode)) {
            saved_errno = EINVAL;
        } else {
            fd = fdopen(srcfd, "rb");
            saved_errno = errno;
        }

        if (fd == NULL) {
            close(srcfd);
            errno = saved_errno;
        }
    }
#endif

    if (!fd) {
        if (errno == ELOOP || errno == EINVAL || errno == ENXIO || errno == EMLINK || errno == EPERM
#ifdef EFTYPE
            || errno == EFTYPE
#endif
        ) {
            mdebug2("in w_compress_gzfile(): skipping '%s' (%d):'%s'", filesrc, errno, strerror(errno));
            return -2;
        }

        merror("in w_compress_gzfile(): cannot open %s (%d):'%s'",
                filesrc,
                errno,
                strerror(errno));
        return -1;
    }

    /* Open compressed file */
    gz_fd = gzopen(filedst, "w");
    if (!gz_fd) {
        fclose(fd);
        merror("in w_compress_gzfile(): gzopen error %s (%d):'%s'",
                filedst,
                errno,
                strerror(errno));
        return -1;
    }

    os_calloc(OS_SIZE_8192 + 1, sizeof(char), buf);
    for (;;) {
        len = fread(buf, 1, OS_SIZE_8192, fd);
        if (len <= 0) {
            break;
        }

        if (gzwrite(gz_fd, buf, (unsigned)len) != len) {
            merror("in w_compress_gzfile(): Compression error: %s",
                    gzerror(gz_fd, &err));
            fclose(fd);
            gzclose(gz_fd);
            os_free(buf);
            return -1;
        }
    }

    fclose(fd);
    gzclose(gz_fd);
    os_free(buf);
    return 0;
}


int w_uncompress_gzfile(const char *gzfilesrc, const char *gzfiledst) {
    FILE *fd;
    gzFile gz_fd;
    char *buf;
    int len;
    int err;
    struct stat statbuf;

#ifdef WIN32
    /* Win32 does not have lstat */
    if (stat(gzfilesrc, &statbuf) < 0)
#else
    if (lstat(gzfilesrc, &statbuf) < 0)
#endif
    {
        return -1;
    }
    /* Set umask */
    umask(0027);

    /* Read file */
    fd = wfopen(gzfiledst, "wb");
    if (!fd) {
        merror("in w_uncompress_gzfile(): fopen error %s (%d):'%s'",
                gzfiledst,
                errno,
                strerror(errno));
        return -1;
    }

    /* Open compressed file */
    gz_fd = gzopen(gzfilesrc, "rb");
    if (!gz_fd) {
        merror("in w_uncompress_gzfile(): gzopen error %s (%d):'%s'",
                gzfilesrc,
                errno,
                strerror(errno));
        fclose(fd);
        return -1;
    }

    os_calloc(OS_SIZE_8192, sizeof(char), buf);
    do {
        len = gzread(gz_fd, buf, OS_SIZE_8192);

        if (len > 0) {
            fwrite(buf, 1, len, fd);
            buf[0] = '\0';
        }
    } while (len == OS_SIZE_8192);

    if (!gzeof(gz_fd)) {
        const char * gzerr = gzerror(gz_fd, &err);
        if (err) {
            merror("in w_uncompress_gzfile(): gzread error: '%s'", gzerr);
            fclose(fd);
            gzclose(gz_fd);
            os_free(buf);
            return -1;
        }
    }

    os_free(buf);
    fclose(fd);
    gzclose(gz_fd);

    return 0;
}


int is_ascii_utf8(const char * file, unsigned int max_lines_ascii, unsigned int max_chars_utf8) {
    int is_ascii = 1;
    int retval = 0;
    char *buffer = NULL;
    unsigned int lines_read_ascii = 0;
    unsigned int chars_read_utf8 = 0;
    fpos_t begin;
    FILE *fp;

    fp = w_fopen_vetted_follow(file, "r");

    if (!fp) {
        mdebug1(OPEN_UNABLE, file);
        retval = 1;
        goto end;
    }

    fgetpos(fp, &begin);

    os_calloc(OS_MAXSTR + 1, sizeof(char), buffer);

    /* ASCII */
    while (fgets(buffer, OS_MAXSTR, fp)) {
        int i;
        unsigned char *c = (unsigned char *)buffer;

        if (lines_read_ascii >= max_lines_ascii) {
            break;
        }

        lines_read_ascii++;

        for (i = 0; i < OS_MAXSTR; i++) {
            if( c[i] >= 0x80 ) {
                is_ascii = 0;
                break;
            }
        }

        if (!is_ascii) {
            break;
        }
    }

    if (is_ascii) {
        goto end;
    }

    /* UTF-8 */
    fsetpos(fp, &begin);
    unsigned char b[4] = {0};
    size_t nbytes = 0;

    while (nbytes = fread(b, sizeof(char), 4, fp), nbytes) {

        if (chars_read_utf8 >= max_chars_utf8) {
            break;
        }

        chars_read_utf8++;

        /* Check for UTF-8 BOM */
        if (b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) {
            if (fseek(fp, -1, SEEK_CUR) != 0) {
                merror(FSEEK_ERROR, file, errno, strerror(errno));
            }
            goto next;
        }

        /* Valid ASCII */
        if (b[0] == 0x09 || b[0] == 0x0A || b[0] == 0x0D || (0x20 <= b[0] && b[0] <= 0x7E)) {
            if (fseek(fp, -nbytes + 1, SEEK_CUR) != 0) {
                merror(FSEEK_ERROR, file, errno, strerror(errno));
            }
            goto next;
        }

        /* Two bytes UTF-8 */
        if (b[0] >= 0xC2 && b[0] <= 0xDF) {
            if (b[1] >= 0x80 && b[1] <= 0xBF) {
                if (fseek(fp, -2, SEEK_CUR) != 0) {
                    merror(FSEEK_ERROR, file, errno, strerror(errno));
                }
                goto next;
            }
        }

        /* Exclude overlongs */
        if ( b[0] == 0xE0 ) {
            if ( b[1] >= 0xA0 && b[1] <= 0xBF) {
                if ( b[2] >= 0x80 && b[2] <= 0xBF ) {
                    if (fseek(fp, -1, SEEK_CUR) != 0 ) {
                        merror(FSEEK_ERROR, file, errno, strerror(errno));
                    }
                    goto next;
                }
            }
        }

        /* Three bytes UTF-8 */
        if ((b[0] >= 0xE1 && b[0] <= 0xEC) || b[0] == 0xEE || b[0] == 0xEF) {
            if (b[1] >= 0x80 && b[1] <= 0xBF) {
                if (b[2] >= 0x80 && b[2] <= 0xBF) {
                    if (fseek(fp, -1, SEEK_CUR) != 0 ) {
                        merror(FSEEK_ERROR, file, errno, strerror(errno));
                    }
                    goto next;
                }
            }
        }

        /* Exclude surrogates */
        if (b[0] == 0xED) {
            if ( b[1] >= 0x80 && b[1] <= 0x9F) {
                if ( b[2] >= 0x80 && b[2] <= 0xBF) {
                    if (fseek(fp, -1, SEEK_CUR) != 0 ) {
                        merror(FSEEK_ERROR, file, errno, strerror(errno));
                    }
                    goto next;
                }
            }
        }

        /* Four bytes UTF-8 plane 1-3 */
        if (b[0] == 0xF0) {
            if (b[1] >= 0x90 && b[1] <= 0xBF) {
                if (b[2] >= 0x80 && b[2] <= 0xBF) {
                    if (b[3] >= 0x80 && b[3] <= 0xBF) {
                        goto next;
                    }
                }
            }
        }

        /* Four bytes UTF-8 plane 4-15*/
        if (b[0] >= 0xF1 && b[0] <= 0xF3) {
            if (b[1] >= 0x80 && b[1] <= 0xBF) {
                if (b[2] >= 0x80 && b[2] <= 0xBF) {
                    if (b[3] >= 0x80 && b[3] <= 0xBF) {
                        goto next;
                    }
                }
            }
        }

        /* Four bytes UTF-8 plane 16 */
        if (b[0] == 0xF4) {
            if (b[1] >= 0x80 && b[1] <= 0x8F) {
                if (b[2] >= 0x80 && b[2] <= 0xBF) {
                    if (b[3] >= 0x80 && b[3] <= 0xBF) {
                        goto next;
                    }
                }
            }
        }

        retval = 1;
        goto end;

next:
        memset(b, 0, 4);
        continue;
    }

end:
    if (fp) {
        fclose(fp);
    }
    os_free(buffer);

    return retval;
}


int is_usc2(const char * file) {
    int retval = 0;
    FILE *fp;

    fp = wfopen(file, "r");

    if (!fp) {
        mdebug1(OPEN_UNABLE, file);
        retval = 1;
        goto end;
    }

    /* UCS-2 */
    unsigned char b[2] = {0};
    size_t nbytes = 0;

    while (nbytes = fread(b, sizeof(char), 2, fp), nbytes) {

        /* Check for UCS-2 LE BOM */
        if (b[0] == 0xFF && b[1] == 0xFE) {
            retval = UCS2_LE;
            goto end;
        }

        /* Check for UCS-2 BE BOM */
        if (b[0] == 0xFE && b[1] == 0xFF) {
            retval = UCS2_BE;
            goto end;
        }

        retval = 0;
        goto end;
    }

end:
    if (fp) {
        fclose(fp);
    }

    return retval;
}

#ifdef WIN32
DWORD FileSizeWin(const char * file) {
    HANDLE h1;
    BY_HANDLE_FILE_INFORMATION lpFileInfo;

    h1 = CreateFile(file, GENERIC_READ,
                    FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h1 == INVALID_HANDLE_VALUE) {
        merror(FILE_ERROR, file);
    } else if (GetFileInformationByHandle(h1, &lpFileInfo) == 0) {
        CloseHandle(h1);
        merror(FILE_ERROR, file);
    } else {
        CloseHandle(h1);
        return lpFileInfo.nFileSizeHigh + lpFileInfo.nFileSizeLow;
    }

    return -1;
}

float DirSize(const char *path) {
    WIN32_FIND_DATA fdFile;
    HANDLE hFind = NULL;
    float folder_size = 0.0;
    float file_size = 0.0;

    char sPath[2048];

    // Specify a file mask. *.* = We want everything!
    sprintf(sPath, "%s\\*.*", path);

    if ((hFind = FindFirstFile(sPath, &fdFile)) == INVALID_HANDLE_VALUE) {
        merror(FILE_ERROR, path);
        return 0;
    }

    do {
        if (strcmp(fdFile.cFileName, ".") != 0 && strcmp(fdFile.cFileName, "..") != 0) {
            // Build up our file path using the passed in
            //  [path] and the file/foldername we just found:
            sprintf(sPath, "%s\\%s", path, fdFile.cFileName);

            if (fdFile.dwFileAttributes &FILE_ATTRIBUTE_DIRECTORY) {
                folder_size += DirSize(sPath);
            }
            else {
                if (file_size = FileSizeWin(sPath), file_size != -1) {
                    folder_size += file_size;
                }
            }
        }
    } while (FindNextFile(hFind, &fdFile));

    FindClose(hFind);

    return folder_size;
}

#endif


#ifdef WIN32
// Checks if a given path is located on network storage.

bool is_network_path(const char *path) {
    if (!path || !*path) {
        return false;
    }

    // Block any path starting with two separators (UNC, extended-length UNC, device paths).
    // Windows treats '/' and '\' as equivalent, so the forward-slash UNC form must be caught too.
    if (strlen(path) >= 2 &&
        (path[0] == '\\' || path[0] == '/') &&
        (path[1] == '\\' || path[1] == '/')) {
        return true;
    }

    // Check for mapped network drives
    if (strlen(path) >= 2 && path[1] == ':') {
        char drive_letter = toupper(path[0]);
        char device[] = "X:";
        device[0] = drive_letter;

        char target[MAX_PATH] = {0};
        DWORD result = QueryDosDeviceA(device, target, sizeof(target));

        if (result > 0) {
            if (strncmp(target, "\\Device\\Mup\\", 12) == 0 ||
                strncmp(target, "\\Device\\LanmanRedirector\\", 25) == 0 ||
                strncmp(target, "\\DosDevices\\UNC\\", 16) == 0) {
                return true;
            }

            if (strncmp(target, "\\Device\\", 8) == 0) {
                return false;
            }
        }

        // Fallback: check registry
        char registry_path[64];
        snprintf(registry_path, sizeof(registry_path), "Network\\%c", drive_letter);

        HKEY hkey;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, registry_path, 0, KEY_READ, &hkey) == ERROR_SUCCESS) {
            RegCloseKey(hkey);
            return true;
        }
    }

    return false;
}
#endif

int64_t w_ftell(FILE *x) {

#ifndef WIN32
    int64_t z = ftell(x);
#else
    int64_t z = ftello64(x);
#endif

    if (z < 0)  {
        merror("Ftell function failed due to [(%d)-(%s)]", errno, strerror(errno));
        return -1;
    } else {
        return z;
    }
}

int w_fseek(FILE *x, int64_t pos, int mode) {

#ifndef WIN32
    int64_t z = fseek(x, pos, mode);
#else
    int64_t z = fseeko64(x, pos, mode);
#endif
    if (z < 0)  {
        mwarn("Fseek function failed due to [(%d)-(%s)]", errno, strerror(errno));
        return -1;
    } else {
        return z;
    }
}

/* Prevent children processes from inheriting a file pointer */
void w_file_cloexec(__attribute__((unused)) FILE * fp) {
#ifndef WIN32
    w_descriptor_cloexec(fileno(fp));
#endif
}

/* Prevent children processes from inheriting a file descriptor */
void w_descriptor_cloexec(__attribute__((unused)) int fd){
#ifndef WIN32
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        mwarn("Cannot set close-on-exec flag to the descriptor: %s (%d)", strerror(errno), errno);
    }
#endif
}

// Add a trailing separator to a path string
int trail_path_separator(char * dest, const char * src, size_t n) {
    const char STR_SEPARATOR[] = { PATH_SEP, '\0' };
    if (strlen(src) == 0) return 0;
    return snprintf(dest, n, "%s%s", src, src[strlen(src) - 1] == PATH_SEP ? "" : STR_SEPARATOR);
}

// Check if a path is absolute
bool isabspath(const char * path) {
#ifdef WIN32
    return strlen(path) >= 3 && isalpha(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/');
#else
    return path[0] == '/';
#endif
}

// Unify path separators (slashes) for Windows paths

void win_path_backslash(char * path) {
    for (char * c = strchr(path, '/'); c != NULL; c = strchr(c + 1, '/')) {
        *c = '\\';
    }
}

// Get an absolute path
char * abspath(const char * path, char * buffer, size_t size) {
    // If the path is already absolute, copy and return
    if (isabspath(path)) {
        strncpy(buffer, path, size);
        buffer[size - 1] = '\0';
#ifdef WIN32
        buffer[0] = tolower(buffer[0]);
#endif
        return buffer;
    }

    char cwd[PATH_MAX];

    if (getcwd(cwd, sizeof(cwd)) == NULL) {
        return NULL;
    }

#ifdef WIN32
    size_t len;

    switch (path[0]) {
    case '/':
    case '\\':
        // Starts with \: current drive's root
        if (snprintf(buffer, size, "%c:%s", cwd[0], path) >= (int)size) {
            return NULL;
        }

        break;

    default:
        // Remove root's backslash: "C:\" must be "C:"
        len = strlen(cwd);
        cwd[len - 1] = cwd[len - 1] == '\\' ? '\0' : cwd[len - 1];

        if (snprintf(buffer, size, "%s\\%s", cwd, path) >= (int)size) {
            return NULL;
        }
    }

    win_path_backslash(buffer);
#else
    if (snprintf(buffer, size, "%s/%s", strcmp(cwd, "/") == 0 ? "" : cwd, path) >= (int)size) {
        return NULL;
    }
#endif

    return buffer;
}

/* Return the content of a file from a given path */
char * w_get_file_content(const char * path, unsigned long max_size) {
    FILE * fp = NULL;
    char * buffer = NULL;
    long size;
    size_t read;

    // Check if path is NULL
    if (path == NULL) {
        mdebug1("Cannot open NULL path");
        goto end;
    }

    // Load file
    if (fp = wfopen(path, "r"), !fp) {
        mdebug1(FOPEN_ERROR, path, errno, strerror(errno));
        goto end;
    }

    // Get file size
    if (size = get_fp_size(fp), size < 0) {
        mdebug1(FSEEK_ERROR, path, errno, strerror(errno));
        goto end;
    }

    // Check file size limit
    if ((unsigned long)size > max_size) {
        mdebug1("Cannot load file '%s': it exceeds %ld MiB", path, (max_size / (1024 * 1024)));
        goto end;
    }

    // Allocate memory
    os_malloc(size + 1, buffer);

    // Get file content
    if (read = fread(buffer, 1, size, fp), read != (size_t)size && !feof(fp)) {
        mdebug1(FREAD_ERROR, path, errno, strerror(errno));
        os_free(buffer);
        goto end;
    }

    buffer[size] = '\0';

end:
    if (fp) {
        fclose(fp);
    }

    return buffer;
}

/* Return the pointer to a file from a given path */
FILE * w_get_file_pointer(const char * path) {
    FILE * fp = NULL;

    // Check if path is NULL
    if (path == NULL) {
        mdebug1("Cannot open NULL path");
        return NULL;
    }

    // Load file
    if (fp = wfopen(path, "r"), !fp) {
        mdebug1(FOPEN_ERROR, path, errno, strerror(errno));
        return NULL;
    }

    return fp;
}

/* Check if a file is gzip compressed. */
int w_is_compressed_gz_file(const char * path) {
    unsigned char buf[2];
    int retval = 0;
    FILE *fp;

    fp = wfopen(path, "rb");

    /* Magic number: 1f 8b */
    if (fp && fread(buf, 1, 2, fp) == 2) {
        if (buf[0] == 0x1f && buf[1] == 0x8b) {
            retval = 1;
        }
    }

    if (fp) {
        fclose(fp);
    }

    return retval;
}

/* Check if a file is bzip2 compressed. */
int w_is_compressed_bz2_file(const char * path) {
    unsigned char buf[3];
    int retval = 0;
    FILE *fp;

    fp = wfopen(path, "rb");

    /* Magic number: 42 5a 68 */
    if (fp && fread(buf, 1, 3, fp) == 3) {
        if (buf[0] == 0x42 && buf[1] == 0x5a && buf[2] == 0x68) {
            retval = 1;
        }
    }

    if (fp) {
        fclose(fp);
    }

    return retval;
}

#ifndef CLIENT

int w_uncompress_bz2_gz_file(const char * path, const char * dest) {
    int result = 1;

    if (w_is_compressed_bz2_file(path)) {
        result = bzip2_uncompress(path, dest);
    }

    if (w_is_compressed_gz_file(path)) {
        result = w_uncompress_gzfile(path, dest);
    }

    if (!result) {
        mdebug1("The file '%s' was successfully uncompressed into '%s'", path, dest);
    }

    return result;
}
#endif

#ifndef WIN32
/**
 * @brief Get the Wazuh installation directory
 *
 * It is obtained from the /proc directory, argv[0], or the env variable WAZUH_HOME
 *
 * @param arg ARGV0 - Program name
 * @return Pointer to the Wazuh installation path on success
 */
char *w_homedir(char *arg) {
    char *buff = NULL;
    struct stat buff_stat;
    char * delim = "/bin";
    os_calloc(PATH_MAX, sizeof(char), buff);
#ifdef __MACH__
    pid_t pid = getpid();
    if (proc_pidpath(pid, buff, PATH_MAX) > 0) {
        buff = w_strtok_r_str_delim(delim, &buff);
    }
#else
    if (realpath("/proc/self/exe", buff) != NULL) {
        dirname(buff);
        buff = w_strtok_r_str_delim(delim, &buff);
    }
    else if (realpath("/proc/curproc/file", buff) != NULL) {
        dirname(buff);
        buff = w_strtok_r_str_delim(delim, &buff);
    }
    else if (realpath("/proc/self/path/a.out", buff) != NULL) {
        dirname(buff);
        buff = w_strtok_r_str_delim(delim, &buff);
    }
#endif
    else if (realpath(arg, buff) != NULL) {
        dirname(buff);
        buff = w_strtok_r_str_delim(delim, &buff);
    } else {
        // The path was not found so read WAZUH_HOME env var
        char * home_env = NULL;
        if (home_env = getenv(WAZUH_HOME_ENV), home_env) {
            snprintf(buff, PATH_MAX, "%s", home_env);
        }
    }

    if ((stat(buff, &buff_stat) < 0) || !S_ISDIR(buff_stat.st_mode)) {
        os_free(buff);
        merror_exit(HOME_ERROR);
    }

    return buff;
}
#endif
