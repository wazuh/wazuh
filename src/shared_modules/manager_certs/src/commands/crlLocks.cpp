/*
 * Wazuh manager certs tool - bounded locks for the CRL file
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "crlLocks.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <functional>
#include <system_error>
#include <utility>

namespace manager_certs
{
    namespace
    {
        std::string errnoText(int error)
        {
            return std::generic_category().message(error);
        }
    } // namespace

    LockIo boundedLockIo(LockIo inner, TimeSource time, std::int64_t timeoutSeconds)
    {
        // Fill every empty seam now, once, so the returned closure never branches on "was this
        // injected" and owns everything it calls (it may outlive both arguments).
        const TimeSource real = systemTimeSource();
        if (!time.now)
        {
            time.now = real.now;
        }
        if (!time.monotonicNow)
        {
            time.monotonicNow = real.monotonicNow;
        }
        if (!time.sleepUntilNextSecond)
        {
            time.sleepUntilNextSecond = real.sleepUntilNextSecond;
        }
        std::function<int(int, int)> call = std::move(inner.flock);
        if (!call)
        {
            call = [](int fd, int operation)
            {
                return ::flock(fd, operation);
            };
        }

        LockIo bounded;
        bounded.flock = [call = std::move(call), time = std::move(time), timeoutSeconds](int fd, int operation) -> int
        {
            // Releasing never waits, and a caller that already asked for LOCK_NB chose its own answer.
            if ((operation & LOCK_UN) != 0 || (operation & LOCK_NB) != 0)
            {
                return call(fd, operation);
            }

            const std::int64_t start = time.monotonicNow();
            // An EINTR at the deadline earns one more try: the signal interrupted the attempt, it
            // did not answer it. Only one, so a storm of signals still ends at the deadline.
            bool retriedPastDeadline {false};
            for (;;)
            {
                if (call(fd, operation | LOCK_NB) == 0)
                {
                    return 0;
                }
                const int cause = errno;
                if (cause != EWOULDBLOCK && cause != EINTR)
                {
                    errno = cause;
                    return -1;
                }
                // Both answers check the deadline before anything else, so neither a held lock nor
                // a stream of signals can keep this loop alive past it.
                if (time.monotonicNow() - start >= timeoutSeconds)
                {
                    if (cause == EINTR && !retriedPastDeadline)
                    {
                        retriedPastDeadline = true;
                        continue;
                    }
                    errno = EWOULDBLOCK;
                    return -1;
                }
                if (cause == EWOULDBLOCK)
                {
                    time.sleepUntilNextSecond();
                }
            }
        };
        return bounded;
    }

    SharedDirLock::SharedDirLock(SharedDirLock&& other) noexcept
        : fd {std::exchange(other.fd, -1)}
        , exitCode {other.exitCode}
        , error {other.error}
        , message {std::move(other.message)}
    {
    }

    SharedDirLock::~SharedDirLock()
    {
        // Closing the descriptor is what releases a flock(2); there is nothing else to undo.
        if (fd >= 0)
        {
            ::close(fd);
        }
    }

    SharedDirLock lockDirectoryShared(const std::filesystem::path& directory, LockIo io)
    {
        SharedDirLock result;
        const std::string shown = directory.string();
        const auto refuse = [&result](int error, std::string message)
        {
            if (result.fd >= 0)
            {
                ::close(result.fd);
                result.fd = -1;
            }
            result.exitCode = 2;
            result.error = error != 0 ? error : EIO;
            result.message = std::move(message);
        };

        // O_NOFOLLOW: the directory whose ownership we check must be the one we lock, not whatever
        // a symlink at that name points to today.
        result.fd = ::open(shown.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (result.fd < 0)
        {
            const int cause = errno != 0 ? errno : EIO;
            if (cause == ENOENT)
            {
                refuse(ENOENT, shown + " does not exist");
            }
            else
            {
                refuse(cause, "cannot open " + shown + " (" + errnoText(cause) + ")");
            }
            return result;
        }

        // Checked on the open descriptor, so what is checked is exactly what gets locked. The
        // resolver keeps the CA private key in here: anything but root's 0700 is not that
        // directory, or not in a state anybody should be writing CRLs from.
        struct stat attributes {};
        if (::fstat(result.fd, &attributes) != 0)
        {
            const int cause = errno != 0 ? errno : EIO;
            refuse(cause, "cannot open " + shown + " (" + errnoText(cause) + ")");
            return result;
        }
        if (!S_ISDIR(attributes.st_mode) || attributes.st_uid != 0 || (attributes.st_mode & 07777) != 0700)
        {
            refuse(EPERM, shown + " is not root's 0700 directory");
            return result;
        }

        const LockIo effective = io.flock ? std::move(io) : boundedLockIo({}, {}, kCrlLockTimeoutSeconds);
        if (effective.flock(result.fd, LOCK_SH) != 0)
        {
            const int cause = errno != 0 ? errno : EIO;
            if (cause == EWOULDBLOCK)
            {
                refuse(EWOULDBLOCK, shown + " is busy; retry");
            }
            else
            {
                refuse(cause, "cannot lock " + shown + " (" + errnoText(cause) + ")");
            }
            return result;
        }

        return result;
    }

} // namespace manager_certs
