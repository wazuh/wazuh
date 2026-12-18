/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* OS_net Library
 * APIs for many network operations
 */

#include <errno.h>
#ifndef WIN32
#include <limits.h>
#include <poll.h>
#endif
#include "shared.h"
#include "os_net.h"
#include "wazuh_modules/wmodules.h"

#ifdef WIN32
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-function-type"
#endif

#ifdef __MACH__
#define TCP_KEEPIDLE TCP_KEEPALIVE
#endif

/* Prototypes */
static int OS_Bindport(u_int16_t _port, unsigned int _proto, const char *_ip, int ipv6);
static int OS_Connect(u_int16_t _port, unsigned int protocol, const char *_ip, int ipv6, uint32_t network_interface);

/* Unix socket -- not for windows */
#ifndef WIN32

/* UNIX SOCKET */
#ifndef SUN_LEN
#define SUN_LEN(ptr) ((size_t) (((struct sockaddr_un *) 0)->sun_path)        \
                     + strlen ((ptr)->sun_path))
#endif /* Sun_LEN */

#else /* WIN32 */
/*int ENOBUFS = 0;*/
#ifndef ENOBUFS
#define ENOBUFS 0
#endif

#endif /* WIN32*/

/* Must stay below the socket send low-water mark (tcp_xmit_lowat, 4096 by default on Solaris 10):
 * POLLOUT only guarantees that much room, so a larger write could block send(). */
#define SEND_CHUNK_SIZE 1024

#define RECV_SOCK 0
#define SEND_SOCK 1


/* Bind a specific port */
static int OS_Bindport(u_int16_t _port, unsigned int _proto, const char *_ip, int ipv6)
{
    int ossock;
    struct sockaddr_in server;
    struct sockaddr_in6 server6;

    if (_proto == IPPROTO_UDP) {
        if ((ossock = socket(ipv6 == 1 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
            return OS_SOCKTERR;
        }
    } else if (_proto == IPPROTO_TCP) {
        int flag = 1;

        if ((ossock = socket(ipv6 == 1 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP)) < 0) {
            return (int)(OS_SOCKTERR);
        }

        if (setsockopt(ossock, SOL_SOCKET, SO_REUSEADDR,
                       (char *)&flag,  sizeof(flag)) < 0) {
            OS_CloseSocket(ossock);
            return (OS_SOCKTERR);
        }
    } else {
        return (OS_INVALID);
    }

    if (ipv6) {
        memset(&server6, 0, sizeof(server6));
        server6.sin6_family = AF_INET6;
        server6.sin6_port = htons( _port );

        if ((_ip == NULL) || (_ip[0] == '\0')) {
            server6.sin6_addr = in6addr_any;
        } else {
            get_ipv6_numeric(_ip, &server6.sin6_addr);
        }

        if (bind(ossock, (struct sockaddr *) &server6, sizeof(server6)) < 0) {
            OS_CloseSocket(ossock);
            return (OS_SOCKTERR);
        }
    } else {
        memset(&server, 0, sizeof(server));
        server.sin_family = AF_INET;
        server.sin_port = htons( _port );

        if ((_ip == NULL) || (_ip[0] == '\0')) {
            server.sin_addr.s_addr = htonl(INADDR_ANY);
        } else {
            get_ipv4_numeric(_ip, &server.sin_addr);
        }

        if (bind(ossock, (struct sockaddr *) &server, sizeof(server)) < 0) {
            OS_CloseSocket(ossock);
            return (OS_SOCKTERR);
        }
    }

    if (_proto == IPPROTO_TCP) {
        if (listen(ossock, BACKLOG) < 0) {
            OS_CloseSocket(ossock);
            return (OS_SOCKTERR);
        }
    }

    return (ossock);
}

/* Bind a TCP port, using the OS_Bindport */
int OS_Bindporttcp(u_int16_t _port, const char *_ip, int ipv6)
{
    return (OS_Bindport(_port, IPPROTO_TCP, _ip, ipv6));
}

/* Bind a UDP port, using the OS_Bindport */
int OS_Bindportudp(u_int16_t _port, const char *_ip, int ipv6)
{
    return (OS_Bindport(_port, IPPROTO_UDP, _ip, ipv6));
}

#ifndef WIN32
/* Platforms without the *at family (HP-UX, AIX, Solaris before 11) fall back to path-based calls. */
#if defined(HPUX) || defined(AIX) || (defined(SUN_MAJOR_VERSION) && SUN_MAJOR_VERSION < 11)
#define OS_BIND_NO_AT
#endif

/* Bind to a Unix domain, DGRAM sockets while allowing the caller to specify owner and permission bits. */
int OS_BindUnixDomainWithPerms(const char *path, int type, int max_msg_size, uid_t uid, gid_t gid, mode_t mode)
{
    struct sockaddr_un n_us;
    char tmp_dir[sizeof(n_us.sun_path) + 32];
    const char *base = strrchr(path, '/');
    int prefix_len = base ? (int)(base - path + 1) : 0;
    const int pid = (int)getpid();
    int dir_len;
    int ossock = -1;
    int saved_errno;
    int i;

    /* Create the socket in a private directory, set its mode and owner there through a descriptor,
     * and move it into its final place. */
    if (strlen(path) >= sizeof(n_us.sun_path)) {
        errno = ENAMETOOLONG;
        return (OS_SOCKTERR);
    }

    for (i = 0; ; i++) {
        dir_len = snprintf(tmp_dir, sizeof(tmp_dir), "%.*s.w%d_%d", prefix_len, path, pid, i);
        if (dir_len < 0 || dir_len >= (int)sizeof(tmp_dir)) {
            errno = ENAMETOOLONG;
            return (OS_SOCKTERR);
        }
        if (i == 100) {
            /* errno is left as the last mkdir()'s EEXIST */
            return (OS_SOCKTERR);
        }
        if (mkdir(tmp_dir, 0700) == 0) {
            break;
        }
        if (errno != EEXIST) {
            return (OS_SOCKTERR);
        }
    }

    memset(&n_us, 0, sizeof(n_us));
    n_us.sun_family = AF_UNIX;
    const int byname_ok = (dir_len + 2 < (int)sizeof(n_us.sun_path));
    if (byname_ok) {
        memcpy(n_us.sun_path, tmp_dir, dir_len);
        memcpy(n_us.sun_path + dir_len, "/s", 2);
    }

#ifndef OS_BIND_NO_AT
    {
        struct stat dir_st;
        int dfd = open(tmp_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);

        /* Confirm the pinned descriptor is a private directory we own */
        if (dfd < 0 || fstat(dfd, &dir_st) < 0) {
            saved_errno = errno;
            if (dfd >= 0) {
                close(dfd);
            }
            rmdir(tmp_dir);
            errno = saved_errno;
            return (OS_SOCKTERR);
        }
        if (!S_ISDIR(dir_st.st_mode) || dir_st.st_uid != geteuid() || (dir_st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
            close(dfd);
            rmdir(tmp_dir);
            errno = EPERM;
            return (OS_SOCKTERR);
        }

        if ((ossock = socket(AF_UNIX, type, 0)) < 0) {
            saved_errno = errno;
            close(dfd);
            rmdir(tmp_dir);
            errno = saved_errno;
            return (OS_SOCKTERR);
        }

        /* Bind through the pinned descriptor; where /proc is unavailable (a chrooted daemon) bind by
         * path inside the private directory. /proc presence is decided up front, not from the bind result.
         * Only Linux resolves /proc/self/fd/N as a link to the open directory: Solaris 11 has /proc/self/fd
         * but cannot look up a name below an fd entry, so the bind fails there and every daemon fails to start.
         * Elsewhere bind by path; the fchmodat()/fchownat()/renameat() below still go through the pinned
         * descriptor and fail if the socket did not land in it. */
        int bret;
#ifdef __linux__
        const int bind_via_proc = (access("/proc/self/fd", X_OK) == 0);
#else
        const int bind_via_proc = 0;
#endif
        if (bind_via_proc) {
            char fdpath[32];
            struct sockaddr_un fd_us;
            int blen = snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d/s", dfd);
            memset(&fd_us, 0, sizeof(fd_us));
            fd_us.sun_family = AF_UNIX;
            memcpy(fd_us.sun_path, fdpath, blen);
            bret = bind(ossock, (struct sockaddr *)&fd_us, SUN_LEN(&fd_us));
        } else if (byname_ok) {
            bret = bind(ossock, (struct sockaddr *)&n_us, SUN_LEN(&n_us));
        } else {
            errno = ENAMETOOLONG;
            bret = -1;
        }

        /* Apply the mode and owner through the pinned descriptor, then move the socket into place */
        if (bret < 0
            || fchmodat(dfd, "s", mode, 0) < 0
            || fchownat(dfd, "s", uid, gid, AT_SYMLINK_NOFOLLOW) < 0
            || renameat(dfd, "s", AT_FDCWD, path) < 0) {
            saved_errno = errno;
            unlinkat(dfd, "s", 0);
            close(dfd);
            rmdir(tmp_dir);
            OS_CloseSocket(ossock);
            errno = saved_errno;
            return (OS_SOCKTERR);
        }
        close(dfd);
    }
#else
    if (!byname_ok) {
        rmdir(tmp_dir);
        errno = ENAMETOOLONG;
        return (OS_SOCKTERR);
    }

    if ((ossock = socket(AF_UNIX, type, 0)) < 0) {
        saved_errno = errno;
        rmdir(tmp_dir);
        errno = saved_errno;
        return (OS_SOCKTERR);
    }

    /* No *at family on this platform: set mode and owner by path inside the private directory */
    if (bind(ossock, (struct sockaddr *)&n_us, SUN_LEN(&n_us)) < 0
        || chmod(n_us.sun_path, mode) < 0
        || lchown(n_us.sun_path, uid, gid) < 0
        || rename(n_us.sun_path, path) < 0) {
        saved_errno = errno;
        unlink(n_us.sun_path);
        rmdir(tmp_dir);
        OS_CloseSocket(ossock);
        errno = saved_errno;
        return (OS_SOCKTERR);
    }
#endif

    rmdir(tmp_dir);

    if (type == SOCK_STREAM && listen(ossock, 128) < 0) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    // Set socket maximum size
    if (OS_SetSocketSize(ossock, RECV_SOCK, max_msg_size) < 0) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    // Set close-on-exec
    if (fcntl(ossock, F_SETFD, FD_CLOEXEC) == -1) {
        mwarn("Cannot set close-on-exec flag to socket: %s (%d)", strerror(errno), errno);
    }

    return (ossock);
}

/* Bind to a Unix domain, using DGRAM sockets */
int OS_BindUnixDomain(const char *path, int type, int max_msg_size)
{
    return OS_BindUnixDomainWithPerms(path, type, max_msg_size, getuid(), getgid(), 0660);
}

/* Open a client Unix domain socket
 * ("/tmp/lala-socket",0666));
 */
int OS_ConnectUnixDomain(const char *path, int type, int max_msg_size)
{
    struct sockaddr_un n_us;

    int ossock = 0;

    memset(&n_us, 0, sizeof(n_us));

    n_us.sun_family = AF_UNIX;

    /* Set up path */
    strncpy(n_us.sun_path, path, sizeof(n_us.sun_path) - 1);

    if ((ossock = socket(AF_UNIX, type, 0)) < 0) {
        return (OS_SOCKTERR);
    }

    /* Connect to the UNIX domain */
    if (connect(ossock, (struct sockaddr *)&n_us, SUN_LEN(&n_us)) < 0) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    // Set socket maximum size
    if (OS_SetSocketSize(ossock, SEND_SOCK, max_msg_size) < 0) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    // Set close-on-exec
    if (fcntl(ossock, F_SETFD, FD_CLOEXEC) == -1) {
        mwarn("Cannot set close-on-exec flag to socket: %s (%d)", strerror(errno), errno);
    }

    return (ossock);
}

int OS_getsocketsize(int ossock)
{
    int len = 0;
    socklen_t optlen = sizeof(len);

    /* Get current maximum size */
    if (getsockopt(ossock, SOL_SOCKET, SO_SNDBUF, &len, &optlen) == -1) {
        return (OS_SOCKTERR);
    }

    return (len);
}

#endif

/* Open a TCP/UDP client socket */
static int OS_Connect(u_int16_t _port, unsigned int protocol, const char *_ip, int ipv6, uint32_t network_interface)
{
    int ossock;
    int max_msg_size = OS_MAXSTR + 512;
    struct sockaddr_in server, local_addr;
    struct sockaddr_in6 server6, local_addr6;

    if (protocol == IPPROTO_TCP) {
        if ((ossock = socket(ipv6 == 1 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP)) < 0) {
            return (OS_SOCKTERR);
        }
    } else if (protocol == IPPROTO_UDP) {
        if ((ossock = socket(ipv6 == 1 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
            return (OS_SOCKTERR);
        }
    } else {
        return (OS_INVALID);
    }

    if ((_ip == NULL) || (_ip[0] == '\0')) {
        OS_CloseSocket(ossock);
        return (OS_INVALID);
    }

    if (ipv6 == 1) {
        bool is_link_local = false;
        if (strncmp(_ip, IPV6_LINK_LOCAL_PREFIX, 20) == 0) {
            if (network_interface <= 0) {
                minfo("No network interface provided to use with link-local IPv6 address.");
            }
            is_link_local = true;
        }

        // Force a new ephemeral port before connecting (IPv6)
        memset(&local_addr6, 0, sizeof(local_addr6));
        local_addr6.sin6_family = AF_INET6;
        local_addr6.sin6_addr = in6addr_any;
        local_addr6.sin6_port = 0;

        if (is_link_local && network_interface > 0) {
            local_addr6.sin6_scope_id = network_interface;
        }

        if (bind(ossock, (struct sockaddr *)&local_addr6, sizeof(local_addr6)) < 0) {
            OS_CloseSocket(ossock);
            return (OS_SOCKTERR);
        }

        memset(&server6, 0, sizeof(server6));
        server6.sin6_family = AF_INET6;
        server6.sin6_port = htons( _port );

        if (is_link_local && network_interface > 0) {
            server6.sin6_scope_id = network_interface;
        }

        get_ipv6_numeric(_ip, &server6.sin6_addr);

        if (connect(ossock, (struct sockaddr *)&server6, sizeof(server6)) < 0) {
#ifdef WIN32
            int error = WSAGetLastError();
#endif
            OS_CloseSocket(ossock);
#ifdef WIN32
            WSASetLastError(error);
#endif
            return (OS_SOCKTERR);
        }
    } else {
        // Force a new ephemeral port before connecting (IPv4)
        memset(&local_addr, 0, sizeof(local_addr));
        local_addr.sin_family = AF_INET;
        local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
        local_addr.sin_port = 0;

        if (bind(ossock, (struct sockaddr *)&local_addr, sizeof(local_addr)) < 0) {
            OS_CloseSocket(ossock);
            return (OS_SOCKTERR);
        }

        memset(&server, 0, sizeof(server));
        server.sin_family = AF_INET;
        server.sin_port = htons( _port );
        get_ipv4_numeric(_ip, &server.sin_addr);

        if (connect(ossock, (struct sockaddr *)&server, sizeof(server)) < 0) {
#ifdef WIN32
            int error = WSAGetLastError();
#endif
            OS_CloseSocket(ossock);
#ifdef WIN32
            WSASetLastError(error);
#endif
            return (OS_SOCKTERR);
        }
    }

    // Set socket maximum size
    if (OS_SetSocketSize(ossock, RECV_SOCK, max_msg_size) < 0) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }
    if (OS_SetSocketSize(ossock, SEND_SOCK, max_msg_size) < 0) {
        OS_CloseSocket(ossock);
        return (OS_SOCKTERR);
    }

    return (ossock);
}

/* Open a TCP socket */
int OS_ConnectTCP(u_int16_t _port, const char *_ip, int ipv6, uint32_t network_interface)
{
    return (OS_Connect(_port, IPPROTO_TCP, _ip, ipv6, network_interface));
}

/* Open a UDP socket */
int OS_ConnectUDP(u_int16_t _port, const char *_ip, int ipv6, uint32_t network_interface)
{
    int sock = OS_Connect(_port, IPPROTO_UDP, _ip, ipv6, network_interface);

#ifdef HPUX
    if (sock >= 0) {
        int flags;
        flags = fcntl(sock, F_GETFL, 0);
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);
    }
#endif

    return sock;
}

/* Send a TCP packet (through an open socket) */
int OS_SendTCP(int socket, const char *msg)
{
    if ((send(socket, msg, strlen(msg), 0)) <= 0) {
        return (OS_SOCKTERR);
    }

    return (0);
}

/* Send a TCP packet of a specific size (through a open socket) */
int OS_SendTCPbySize(int socket, int size, const char *msg)
{
    if ((send(socket, msg, size, 0)) < size) {
        return (OS_SOCKTERR);
    }

    return (0);
}

/* Send a UDP packet of a specific size (through an open socket) */
int OS_SendUDPbySize(int socket, int size, const char *msg)
{
    unsigned int i = 0;

    /* Maximum attempts is 5 */
    while ((send(socket, msg, size, 0)) < 0) {
        if ((errno != ENOBUFS) || (i >= 5)) {
            return (OS_SOCKTERR);
        }

        i++;
        minfo("Remote socket busy, waiting %d s.", i);
        sleep(i);
    }

    return (0);
}

/* Accept a TCP connection */
int OS_AcceptTCP(int socket, char *srcip, size_t addrsize)
{
    int clientsocket;
    struct sockaddr_storage _nc;
    socklen_t _ncl;

    memset(&_nc, 0, sizeof(_nc));
    _ncl = sizeof(_nc);

    if ((clientsocket = accept(socket, (struct sockaddr *) &_nc,
                               &_ncl)) < 0) {
        return (-1);
    }

    switch (_nc.ss_family) {
    case AF_INET:
        get_ipv4_string(((struct sockaddr_in *)&_nc)->sin_addr, srcip, addrsize - 1);
        break;
    case AF_INET6:
        get_ipv6_string(((struct sockaddr_in6 *)&_nc)->sin6_addr, srcip, addrsize - 1);
        break;
    default:
        close(clientsocket);
        return (-1);
    }

    return (clientsocket);
}

/* Receive a TCP packet (from an open socket) */
char *OS_RecvTCP(int socket, int sizet)
{
    char *ret;

    ret = (char *) calloc((sizet), sizeof(char));
    if (ret == NULL) {
        return (NULL);
    }

    if (recv(socket, ret, sizet - 1, 0) <= 0) {
        free(ret);
        return (NULL);
    }

    return (ret);
}

/* Receive a TCP packet (from an open socket)
   Returns the number of bytes received,
   or -1 if an error occurred */
int OS_RecvTCPBuffer(int socket, char *buffer, int sizet)
{
    int retsize;

    if ((retsize = recv(socket, buffer, sizet - 1, 0)) > 0) {
        buffer[retsize] = '\0';
    }
    return (retsize);
}

/* Receive a UDP packet */
char *OS_RecvUDP(int socket, int sizet)
{
    char *ret;
    int recv_b;

    ret = (char *) calloc((sizet), sizeof(char));
    if (ret == NULL) {
        return (NULL);
    }

    recv_b = recv(socket, ret, sizet - 1, 0);
    if (recv_b < 0) {
        free(ret);
        return (NULL);
    }

    return (ret);
}

/* Receives a message from a connected UDP socket */
int OS_RecvConnUDP(int socket, char *buffer, int buffer_size)
{
    int recv_b;

    buffer[buffer_size] = '\0';

    recv_b = recv(socket, buffer, buffer_size, 0);
    if (recv_b < 0) {
        return (0);
    }

    buffer[recv_b] = '\0';

    return (recv_b);
}

#ifndef WIN32
/* Receive a message from a Unix socket */
int OS_RecvUnix(int socket, int sizet, char *ret)
{
    struct sockaddr_un n_us;
    socklen_t us_l = sizeof(n_us);
    ssize_t recvd;
    ret[sizet] = '\0';

    if ((recvd = recvfrom(socket, ret, sizet - 1, 0,
                          (struct sockaddr *)&n_us, &us_l)) < 0) {
        return (0);
    }

    ret[recvd] = '\0';
    return ((int)recvd);
}

/* Send a message using a Unix socket
 * Returns the OS_SOCKETERR if it fails
 */
int OS_SendUnix(int socket, const char *msg, int size)
{
    if (size == 0) {
        size = strlen(msg) + 1;
    }

    if (send(socket, msg, size, 0) < size) {
        if (errno == ENOBUFS) {
            return (OS_SOCKBUSY);
        }

        return (OS_SOCKTERR);
    }

    return (OS_SUCCESS);
}
#endif

/*
 * Retrieve the IP of a host
 */
char *OS_GetHost(const char *host, unsigned int attempts)
{
    unsigned int i = 0;
    int status = 0;
    char *ip = NULL;
    struct addrinfo *addr, *p;

    if (host == NULL) {
        return (NULL);
    }

    while (i <= attempts) {
        if (status = getaddrinfo(host, NULL, NULL, &addr), status) {
            sleep(1);
            i++;
            continue;
        }

        for(p = addr; p != NULL; p = p->ai_next) {
            if (p->ai_family == AF_INET) {
                os_calloc(IPSIZE + 1, sizeof(char), ip);
                get_ipv4_string(((struct sockaddr_in *)p->ai_addr)->sin_addr, ip, IPSIZE);
                break;
            } else if (p->ai_family == AF_INET6) {
                os_calloc(IPSIZE + 1, sizeof(char), ip);
                get_ipv6_string(((struct sockaddr_in6 *)p->ai_addr)->sin6_addr, ip, IPSIZE);
                break;
            }
        }

        freeaddrinfo(addr);

        return ip;
    }

    return NULL;
}

int OS_CloseSocket(int socket)
{
#ifdef WIN32
    shutdown(socket, SD_BOTH);
    return (closesocket(socket));
#else
    shutdown(socket, SHUT_RDWR);
    return (close(socket));
#endif /* WIN32 */
}

int OS_SetKeepalive(int socket)
{
    int keepalive = 1;
    return setsockopt(socket, SOL_SOCKET, SO_KEEPALIVE, (void *)&keepalive, sizeof(keepalive));
}

// Set keepalive parameters for a socket
void OS_SetKeepalive_Options(__attribute__((unused)) int socket, int idle, int intvl, int cnt)
{
    if (cnt > 0) {
#if !defined(sun) && !defined(WIN32) && !defined(OpenBSD)
        if (setsockopt(socket, IPPROTO_TCP, TCP_KEEPCNT, (void *)&cnt, sizeof(cnt)) < 0) {
            merror("OS_SetKeepalive_Options(TCP_KEEPCNT) failed with error '%s'", strerror(errno));
        }
#endif
    }

    if (idle > 0) {
#ifdef sun
#ifdef TCP_KEEPALIVE_THRESHOLD
        idle *= 1000;

        if (setsockopt(socket, IPPROTO_TCP, TCP_KEEPALIVE_THRESHOLD, (void *)&idle, sizeof(idle)) < 0) {
            merror("OS_SetKeepalive_Options(TCP_KEEPALIVE_THRESHOLD) failed with error '%s'", strerror(errno));
        }
#endif
#elif !defined(WIN32) && !defined(OpenBSD)
        if (setsockopt(socket, IPPROTO_TCP, TCP_KEEPIDLE, (void *)&idle, sizeof(idle)) < 0) {
            merror("OS_SetKeepalive_Options(TCP_KEEPIDLE) failed with error '%s'", strerror(errno));
        }
#endif
    }

    if (intvl > 0) {
#ifdef sun
#ifdef TCP_KEEPALIVE_ABORT_THRESHOLD
        intvl *= 1000;

        if (setsockopt(socket, IPPROTO_TCP, TCP_KEEPALIVE_ABORT_THRESHOLD, (void *)&intvl, sizeof(intvl)) < 0) {
            merror("OS_SetKeepalive_Options(TCP_KEEPALIVE_ABORT_THRESHOLD) failed with error '%s'", strerror(errno));
        }
#endif
#elif !defined(WIN32) && !defined(OpenBSD)
        if (setsockopt(socket, IPPROTO_TCP, TCP_KEEPINTVL, (void *)&intvl, sizeof(intvl)) < 0) {
            merror("OS_SetKeepalive_Options(TCP_KEEPINTVL) failed with error '%s'", strerror(errno));
        }
#endif
    }
}

int OS_SetRecvTimeout(int socket, long seconds, long useconds)
{
#ifdef WIN32
    DWORD ms = seconds * 1000 + useconds / 1000;
    return setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, (const void *)&ms, sizeof(ms));
#else
    struct timeval tv = { seconds, useconds };
    return setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, (const void *)&tv, sizeof(tv));
#endif
}

int OS_SetSendTimeout(int socket, int seconds)
{
#ifdef WIN32
    DWORD ms = seconds * 1000;
    return setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, (const void *)&ms, sizeof(ms));
#else
    struct timeval tv = { seconds, 0 };
    return setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, (const void *)&tv, sizeof(tv));
#endif
}

// Send secure TCP message

#ifndef WIN32
/* Wait for `events` on sock until `deadline`, a w_get_monotonic_time() value,
 * so wall-clock jumps cannot expire or extend the wait (1 s resolution).
 * Returns > 0 when ready, 0 on timeout (errno = EAGAIN), -1 on error. */
static int os_poll_deadline(int sock, short events, time_t deadline) {
    struct pollfd pfd;
    time_t remaining;
    int ret;

    pfd.fd = sock;
    pfd.events = events;

    do {
        remaining = deadline - w_get_monotonic_time();

        if (remaining <= 0) {
            errno = EAGAIN;
            return 0;
        }

        /* poll() takes an int of milliseconds */
        if (remaining > INT_MAX / 1000) {
            remaining = INT_MAX / 1000;
        }

        ret = poll(&pfd, 1, (int)remaining * 1000);
    } while (ret < 0 && errno == EINTR);

    if (ret == 0) {
        errno = EAGAIN;
    }

    return ret;
}

/* Bounds the whole send by `timeout` seconds. poll() plus chunks of at most
 * SEND_CHUNK_SIZE (below the send low-water mark) keep send() from blocking,
 * because Solaris 10 has no SO_SNDTIMEO and MSG_DONTWAIT is recv-only there.
 * The socket mode is left unchanged as the receiving thread shares it.
 * A poll()/send() error after part of the message was written reports EPIPE;
 * a timeout keeps EAGAIN. send_msg() reconnects on both.
 * Returns 0 or OS_SOCKTERR. */
static int send_all_timeout(int sock, const char * buffer, size_t size, int timeout) {
    time_t deadline = w_get_monotonic_time() + timeout;
    size_t offset = 0;

    while (offset < size) {
        size_t chunk = size - offset;
        ssize_t sent;
        int ready;

        ready = os_poll_deadline(sock, POLLOUT, deadline);

        if (ready == 0) {
            return OS_SOCKTERR;
        }

        if (ready < 0) {
            if (offset > 0) {
                errno = EPIPE;
            }

            return OS_SOCKTERR;
        }

        if (chunk > SEND_CHUNK_SIZE) {
            chunk = SEND_CHUNK_SIZE;
        }

        sent = send(sock, buffer + offset, chunk, 0);

        if (sent > 0) {
            offset += sent;
        } else if (sent == 0) {
            errno = EPIPE;
            return OS_SOCKTERR;
        } else if (errno != EINTR) {
            if (offset > 0) {
                errno = EPIPE;
            }

            return OS_SOCKTERR;
        }
    }

    return 0;
}

/* For a blocking socket whose SO_SNDTIMEO bounds each send(). A signal the
 * process handles interrupts such a send() instead of restarting it, even with
 * SA_RESTART: it returns a short count, or fails with EINTR if nothing was
 * written. The rest of the message is then written with send_all_timeout() in
 * the time left of `timeout`, so a handled signal cannot cut a message in half
 * and break the framing of the connection. The common case is still a single
 * send() call.
 * With no time left, the result of the interrupted send() is reported: errno 0
 * after a short write, EINTR when nothing was written. When the remaining part
 * fails after some bytes were written, errno is EPIPE (EAGAIN on timeout), so
 * the caller reconnects as the connection can no longer be used.
 * The time left is counted in whole seconds of the monotonic clock, so up to
 * one second of `timeout` can be lost.
 * Returns 0 or OS_SOCKTERR. */
static int send_finish_interrupted(int sock, const char * buffer, size_t size, int timeout) {
    time_t start = w_get_monotonic_time();
    ssize_t sent = send(sock, buffer, size, 0);
    int saved_errno = errno;
    time_t remaining;

    if (sent == (ssize_t)size) {
        return 0;
    }

    if (sent < 0) {
        if (saved_errno != EINTR) {
            return OS_SOCKTERR;
        }

        sent = 0;
    }

    remaining = timeout - (w_get_monotonic_time() - start);

    if (remaining <= 0) {
        /* A short write leaves errno untouched, but a signal handler may have changed it: report the broken
         * framing as such */
        errno = sent > 0 ? 0 : saved_errno;
        return OS_SOCKTERR;
    }

    /* No larger than timeout, so it fits in an int */
    if (send_all_timeout(sock, buffer + sent, size - sent, (int)remaining) == 0) {
        return 0;
    }

    if (sent > 0 && errno != EAGAIN) {
        errno = EPIPE;
    }

    return OS_SOCKTERR;
}
#endif

static int send_secure_tcp(int sock, uint32_t size, const void * msg, __attribute__((unused)) int timeout,
                           __attribute__((unused)) bool finish_interrupted) {
    int retval = OS_SOCKTERR;
    void* buffer = NULL;
    size_t bufsz = size + sizeof(uint32_t);

    if (sock < 0) {
        return retval;
    }

    os_malloc(bufsz, buffer);
    *(uint32_t *)buffer = wnet_order(size);
    memcpy(buffer + sizeof(uint32_t), msg, size);
    errno = 0;
#ifdef WIN32
    /* A short/partial send() (SO_SNDTIMEO expiring after only part of the
     * buffer drained) doesn't call SetLastError(), so without this the
     * caller would read a stale, unrelated WSA error code instead of
     * correctly seeing "no error, but incomplete" (WSAGetLastError() == 0). */
    WSASetLastError(0);
    retval = send(sock, buffer, bufsz, 0) == (ssize_t)bufsz ? 0 : OS_SOCKTERR;
#else
    if (finish_interrupted) {
        retval = send_finish_interrupted(sock, buffer, bufsz, timeout);
    } else if (timeout > 0) {
        retval = send_all_timeout(sock, buffer, bufsz, timeout);
    } else {
        retval = send(sock, buffer, bufsz, 0) == (ssize_t)bufsz ? 0 : OS_SOCKTERR;
    }
#endif
    free(buffer);
    return retval;
}

int OS_SendSecureTCP(int sock, uint32_t size, const void * msg) {
    return send_secure_tcp(sock, size, msg, 0, false);
}

int OS_SendSecureTCPTimeout(int sock, uint32_t size, const void * msg, int timeout) {
    return send_secure_tcp(sock, size, msg, timeout, false);
}

int OS_SendSecureTCPComplete(int sock, uint32_t size, const void * msg, int timeout) {
    return send_secure_tcp(sock, size, msg, timeout, true);
}


#ifndef WIN32
/* Same as os_recv_waitall(), but gives up once `deadline` is reached. Used
 * where SO_RCVTIMEO is unsupported (e.g. Solaris 10): poll() guarantees the
 * following recv() has data to return, so it never blocks.
 * Returns size on success, 0 on disconnection, -1 on error or timeout
 * (errno = EAGAIN), like a receive timeout set through SO_RCVTIMEO. */
static ssize_t recv_waitall_deadline(int sock, void * buf, size_t size, time_t deadline) {
    size_t offset;
    ssize_t recvb;

    for (offset = 0; offset < size; offset += recvb) {
        if (os_poll_deadline(sock, POLLIN, deadline) <= 0) {
            return -1;
        }

        recvb = recv(sock, buf + offset, size - offset, 0);

        if (recvb <= 0) {
            return recvb;
        }
    }

    return offset;
}
#endif

/* Read exactly `size` bytes, bounded by `deadline` only when timeout > 0 */
static ssize_t recv_exact(int sock, void * buf, size_t size, __attribute__((unused)) int timeout,
                          __attribute__((unused)) time_t deadline) {
#ifndef WIN32
    if (timeout > 0) {
        return recv_waitall_deadline(sock, buf, size, deadline);
    }
#endif
    return os_recv_waitall(sock, buf, size);
}

/* Receive secure TCP message
 * This function reads a header containing message size as 4-byte little-endian unsigned integer.
 * A timeout > 0 (seconds, for the whole message) bounds the reads with poll() instead of SO_RCVTIMEO.
 * On error, the buffer is left empty (if size > 0), so it never holds part of a message.
 * Return recvval on success or OS_SOCKTERR on error.
 */
static int recv_secure_tcp(int sock, char * ret, uint32_t size, __attribute__((unused)) int timeout) {
    ssize_t recvval, recvb;
    uint32_t msgsize;
    time_t deadline = timeout > 0 ? w_get_monotonic_time() + timeout : 0;

    if (size > 0) {
        ret[0] = '\0';
    }

    /* Get header */
    recvval = recv_exact(sock, &msgsize, sizeof(msgsize), timeout, deadline);

    switch(recvval) {
        case -1:
            return recvval;
            break;

        case 0:
            return recvval;
            break;
    }

    msgsize = wnet_order(msgsize);

    if(msgsize > size){
        /* Error: the payload length is too long */
        return OS_SOCKTERR;
    }

    /* Get payload */
    recvb = recv_exact(sock, ret, msgsize, timeout, deadline);

    if (recvb != (ssize_t) msgsize) {
        /* Incomplete payload: discard what was read (msgsize > 0 here, so size > 0) */
        ret[0] = '\0';
        return recvb;
    }

    /* Terminate string if there is space left */

    if (msgsize < size) {
        ret[msgsize] = '\0';
    }

    return recvb;
}

int OS_RecvSecureTCP(int sock, char * ret, uint32_t size) {
    return recv_secure_tcp(sock, ret, size, 0);
}

int OS_RecvSecureTCPTimeout(int sock, char * ret, uint32_t size, int timeout) {
    return recv_secure_tcp(sock, ret, size, timeout);
}

// Byte ordering

uint32_t wnet_order(uint32_t value) {
#if defined(__sparc__) || defined(__BIG_ENDIAN__) || (defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__) || defined(OS_BIG_ENDIAN)
    return (value >> 24) | (value << 24) | ((value & 0xFF0000) >> 8) | ((value & 0xFF00) << 8);
#else
    return value;
#endif
}


uint32_t wnet_order_big(uint32_t value) {
#if defined(__sparc__) || defined(__BIG_ENDIAN__) || (defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__) || defined(OS_BIG_ENDIAN)
    return value;
#else
    return (value >> 24) | (value << 24) | ((value & 0xFF0000) >> 8) | ((value & 0xFF00) << 8);
#endif
}

/* Set the maximum buffer size for the socket */
int OS_SetSocketSize(int sock, int mode, int max_msg_size) {

    int len;
    socklen_t optlen = sizeof(len);

    if (mode == RECV_SOCK) {

        /* Get current maximum size */
        if (getsockopt(sock, SOL_SOCKET, SO_RCVBUF, (void *)&len, &optlen) == -1) {
            len = 0;
        }

        /* Set maximum message size */
        if (len < max_msg_size) {
            len = max_msg_size;
            if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (const void *)&len, optlen) < 0) {
                return -1;
            }
        }

    } else if (mode == SEND_SOCK) {

        /* Get current maximum size */
        if (getsockopt(sock, SOL_SOCKET, SO_SNDBUF, (void *)&len, &optlen) == -1) {
            len = 0;
        }

        /* Set maximum message size */
        if (len < max_msg_size) {
            len = max_msg_size;
            if (setsockopt(sock, SOL_SOCKET, SO_SNDBUF, (const void *)&len, optlen) < 0) {
                return -1;
            }
        }
    }

    return 0;
}


/* Send secure TCP Cluster message */
int OS_SendSecureTCPCluster(int sock, const void * command, const void * payload, size_t length) {
    const unsigned COMMAND_SIZE = 12;
    const unsigned HEADER_SIZE =  8;
    const unsigned MAX_PAYLOAD_SIZE = 1000000;
    int retval;
    char * buffer = NULL;
    uint32_t counter = (uint32_t)os_random();
    size_t cmd_length = 0;
    size_t buffer_size = 0;

    if(!command){
        merror("Empty command, not sending message to cluster");
        return -1;
    }

    if (length > MAX_PAYLOAD_SIZE) {
        merror("Data of length %u exceeds maximum allowed %u", (unsigned)length, MAX_PAYLOAD_SIZE);
        return -1;
    }

    cmd_length = strlen(command);

    if(cmd_length > COMMAND_SIZE){
        merror("Command of length %u exceeds maximum allowed %u", (unsigned)cmd_length, COMMAND_SIZE);
        return -1;
    }

    // Cluster message: [counter:4][length:4][command:12][payload]
    buffer_size = HEADER_SIZE + COMMAND_SIZE + length;
    os_malloc(buffer_size, buffer);
    *(uint32_t *)buffer = wnet_order_big(counter);
    *(uint32_t *)(buffer + 4) = wnet_order_big(length);
    memcpy(buffer + HEADER_SIZE, command, cmd_length);
    buffer[HEADER_SIZE + cmd_length] = ' ';
    memset(buffer + HEADER_SIZE + cmd_length + 1, '-', COMMAND_SIZE - cmd_length - 1);
    memcpy(buffer + HEADER_SIZE + COMMAND_SIZE, payload, length);

    retval = send(sock, buffer, buffer_size, 0) == (ssize_t)buffer_size ? 0 : OS_SOCKTERR;

    free(buffer);
    return retval;
}


/* Receive secure TCP Cluster message */
int OS_RecvSecureClusterTCP(int sock, char * ret, size_t length) {
    int recvval;
    const unsigned CMD_SIZE = 12;
    const uint32_t HEADER_SIZE = 8 + CMD_SIZE;
    uint32_t size = 0;
    char buffer[HEADER_SIZE];

    recvval = os_recv_waitall(sock, buffer, HEADER_SIZE);

    switch(recvval){
        case -1:
            return recvval;

        case 0:
            return recvval;

        default:
            if ((uint32_t)recvval != HEADER_SIZE) {
                return -1;
            }
    }

    size = wnet_order_big(*(uint32_t*)(buffer + 4));
    if (size > length) {
        mwarn("Cluster message size (%u) exceeds buffer length (%u)", (unsigned)size, (unsigned)length);
        return -1;
    }

    /* Read the payload */
    int recv_size = os_recv_waitall(sock, ret, size);

    if (strncmp(buffer+8, "err --------", CMD_SIZE) == 0) {
        return -2;
    }

    return recv_size;
}

/* Receive a message from a stream socket, full message (MSG_WAITALL)
 * Returns size on success.
 * Returns -1 on socket error.
 * Returns 0 on socket disconnected or timeout.
 */
ssize_t os_recv_waitall(int sock, void * buf, size_t size) {
    size_t offset;
    ssize_t recvb;

    for (offset = 0; offset < size; offset += recvb) {
        recvb = recv(sock, buf + offset, size - offset, 0);

        if (recvb <= 0) {
            return recvb;
        }
    }

    return offset;
}

// Wrapper for select()
int wnet_select(int sock, int timeout) {
    fd_set fdset;
    struct timeval fdtimeout = { timeout, 0 };

    FD_ZERO(&fdset);
    FD_SET(sock, &fdset);

    return select(sock + 1, &fdset, NULL, NULL, &fdtimeout);
}

void resolve_hostname(char **hostname, int attempts) {
    char *tmp_str;
    char *f_ip;

    assert(hostname != NULL);
    if (OS_IsValidIP(*hostname, NULL) == 1) {
        return;
    }

    tmp_str = strchr(*hostname, '/');
    if (tmp_str) {
        *tmp_str = '\0';   // LCOV_EXCL_LINE
    }

    f_ip = OS_GetHost(*hostname, attempts);

    char ip_str[128] = {0};
    if (f_ip) {
        snprintf(ip_str, 127, "%s/%s", *hostname, f_ip);
        free(f_ip);
    } else {
        snprintf(ip_str, 127, "%s/", *hostname);
    }
    free(*hostname);
    os_strdup(ip_str, *hostname);
}

const char *get_ip_from_resolved_hostname(const char *resolved_hostname){
    char *tmp_str;
    assert(resolved_hostname != NULL);

    /* Check if we have a resolved_hostname or an IP */
    tmp_str = strchr(resolved_hostname, '/');

    return tmp_str ? ++tmp_str : resolved_hostname;
}

int external_socket_connect(char *socket_path, int response_timeout) {
#ifndef WIN32
    int sock =  OS_ConnectUnixDomain(socket_path, SOCK_STREAM, OS_MAXSTR);

    if (sock < 0) {
        return sock;
    }

    if(OS_SetSendTimeout(sock, 5) < 0) {
        close(sock);
        return -1;
    }

    if(OS_SetRecvTimeout(sock, response_timeout, 0) < 0) {
        close(sock);
        return -1;
    }

    return sock;
#else
    return -1;
#endif
}

int get_ipv4_numeric(const char *address, struct in_addr *addr) {
    int ret = OS_INVALID;

#ifdef WIN32
    if (checkVista()) {
        typedef INT (WINAPI * inet_pton_t)(INT, PCSTR, PVOID);
        inet_pton_t InetPton = (inet_pton_t)GetProcAddress(GetModuleHandle("ws2_32.dll"), "inet_pton");

        if (NULL != InetPton) {
            if (InetPton(AF_INET, address, addr) == 1) {
                ret = OS_SUCCESS;
            }
        } else {
            mwarn("It was not possible to convert IPv4 address");
        }
    } else {
        if ((addr->s_addr = inet_addr(address)) > 0) {
            ret = OS_SUCCESS;
        }
    }
#else
    if (inet_pton(AF_INET, address, addr) == 1) {
        ret = OS_SUCCESS;
    }
#endif

    return ret;
}

int get_ipv6_numeric(const char *address, struct in6_addr *addr6) {
    int ret = OS_INVALID;

#ifdef WIN32
    if (checkVista()) {
        typedef INT (WINAPI * inet_pton_t)(INT, PCSTR, PVOID);
        inet_pton_t InetPton = (inet_pton_t)GetProcAddress(GetModuleHandle("ws2_32.dll"), "inet_pton");

        if (NULL != InetPton) {
            if (InetPton(AF_INET6, address, addr6) == 1) {
                ret = OS_SUCCESS;
            }
        } else {
            mwarn("It was not possible to convert IPv6 address");
        }
    } else {
        mwarn("IPv6 in Windows XP is not supported");
    }
#else
    if (inet_pton(AF_INET6, address, addr6) == 1) {
        ret = OS_SUCCESS;
    }
#endif

    return ret;
}

int get_ipv4_string(struct in_addr addr, char *address, size_t address_size) {
    int ret = OS_INVALID;

#ifdef WIN32
    if (checkVista()) {
        typedef PCSTR (WINAPI * inet_ntop_t)(INT, PVOID, PSTR, size_t);
        inet_ntop_t InetNtop = (inet_ntop_t)GetProcAddress(GetModuleHandle("ws2_32.dll"), "inet_ntop");

        if (NULL != InetNtop) {
            if (InetNtop(AF_INET, &addr, address, address_size)) {
                ret = OS_SUCCESS;
            }
        } else {
            mwarn("It was not possible to convert IPv4 address");
        }
    } else {
        char *aux = inet_ntoa(addr);
        if (aux) {
            strncpy(address, aux, address_size);
            ret = OS_SUCCESS;
        }
    }
#else
    if (inet_ntop(AF_INET, &addr, address, address_size)) {
        ret = OS_SUCCESS;
    }
#endif

    return ret;
}

int get_ipv6_string(struct in6_addr addr6, char *address, size_t address_size) {
    int ret = OS_INVALID;

#ifdef WIN32
    if (checkVista()) {
        typedef PCSTR (WINAPI * inet_ntop_t)(INT, PVOID, PSTR, size_t);
        inet_ntop_t InetNtop = (inet_ntop_t)GetProcAddress(GetModuleHandle("ws2_32.dll"), "inet_ntop");

        if (NULL != InetNtop) {
            if (InetNtop(AF_INET6, &addr6, address, address_size)) {
                ret = OS_SUCCESS;
            }
        } else {
            mwarn("It was not possible to convert IPv6 address");
        }
    } else {
        mwarn("IPv6 in Windows XP is not supported");
    }
#else
    if (inet_ntop(AF_INET6, &addr6, address, address_size)) {
        ret = OS_SUCCESS;
    }
#endif

    if ((ret == OS_SUCCESS) && !OS_GetIPv4FromIPv6(address, IPSIZE)) {
        OS_ExpandIPv6(address, IPSIZE);
    }

    return ret;
}

#ifdef WIN32
#pragma GCC diagnostic pop
#endif
