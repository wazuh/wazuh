/*
 * Wazuh manager certs tool - bounded locks for the CRL file
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _MANAGER_CERTS_CRL_LOCKS_HPP
#define _MANAGER_CERTS_CRL_LOCKS_HPP

/**
 * @file crlLocks.hpp
 * @brief The two locks `revoke` takes, both with a bounded wait: a shared lock on `ca/` (the
 *        credential resolver takes it exclusively while it installs or clears) and the bundle's
 *        `<bundle>.lock`, through BundleWriteLock with a bounded LockIo.
 *
 * Order is fixed: `ca/` first, then the bundle lock. The bound keeps a `revoke` that is waiting
 * from holding `ca/` for longer than the resolver is prepared to wait for it.
 */

#include "manager_certs/commands.hpp" // LockIo, TimeSource

#include <cstdint>
#include <filesystem>
#include <string>

namespace manager_certs
{
    /// How long `revoke` waits for each lock. Effectively 30 s +/- 1 s: the monotonic clock is read
    /// in whole seconds and every sleep runs to the next wall-clock second (poll interval 1 s).
    constexpr std::int64_t kCrlLockTimeoutSeconds = 30;

    /**
     * @brief A LockIo whose blocking LOCK_EX / LOCK_SH gives up after @p timeoutSeconds.
     *
     * A blocking request becomes a loop of `op | LOCK_NB` through @p inner: success returns 0;
     * after an EWOULDBLOCK or an EINTR the deadline is checked before anything else, then
     * EWOULDBLOCK sleeps until the next second and EINTR retries without sleeping, so the call can
     * never hang and never returns EINTR. Past the deadline it returns -1 with errno EWOULDBLOCK,
     * except that an EINTR landing on the deadline earns exactly one more try, whatever the
     * timeout: the signal interrupted the attempt, it did not answer it (with a timeout of 0 the
     * request is therefore tried once, or twice if that try was interrupted). Any other errno is
     * returned as is. LOCK_UN and requests that already carry LOCK_NB pass straight through.
     *
     * An empty `inner.flock` means the real flock(2); each empty field of @p time means the one of
     * systemTimeSource(). Everything is captured by value, so the result can be copied into a
     * BundleWriteLock and outlive the arguments.
     */
    LockIo boundedLockIo(LockIo inner, TimeSource time, std::int64_t timeoutSeconds);

    /// A shared flock(2) held on a directory; released (by closing it) when this is destroyed.
    class SharedDirLock
    {
    public:
        SharedDirLock() = default;
        SharedDirLock(const SharedDirLock&) = delete;
        SharedDirLock& operator=(const SharedDirLock&) = delete;
        SharedDirLock& operator=(SharedDirLock&&) = delete;
        /// Takes over @p other's descriptor; @p other is left with `fd == -1`.
        SharedDirLock(SharedDirLock&& other) noexcept;
        ~SharedDirLock();

        int fd {-1};         ///< The locked directory, open; -1 when nothing is held.
        int exitCode {0};    ///< 0 when held; 2 (environment) otherwise.
        int error {0};       ///< errno of the failure: ENOENT absent, EPERM not root's 0700,
                             ///< EWOULDBLOCK busy, or the failing call's errno (EIO if it left
                             ///< none). Callers decide on ENOENT and EWOULDBLOCK only.
        std::string message; ///< Operator-facing cause; empty when held.
    };

    /**
     * @brief Opens @p directory and takes a shared lock on it.
     *
     * Opened O_RDONLY|O_DIRECTORY|O_NOFOLLOW (a symlink gives ENOTDIR). Absent: `error = ENOENT`,
     * "<dir> does not exist" -- a caller for which an absent directory is fine decides on `error`,
     * never on the text. Any other open failure: "cannot open <dir> (...)". Not root's with mode
     * exactly 0700: "<dir> is not root's 0700 directory" (`error = EPERM`); a failed fstat(2) on the
     * open descriptor reports "cannot open <dir> (...)". The lock goes through @p io; an empty
     * `io.flock` means boundedLockIo({}, {}, kCrlLockTimeoutSeconds). EWOULDBLOCK: "<dir> is busy;
     * retry"; another errno: "cannot lock <dir> (...)". Every failure has exitCode 2 and fd -1.
     */
    SharedDirLock lockDirectoryShared(const std::filesystem::path& directory, LockIo io);

} // namespace manager_certs

#endif // _MANAGER_CERTS_CRL_LOCKS_HPP
