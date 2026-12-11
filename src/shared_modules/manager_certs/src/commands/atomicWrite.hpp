/*
 * Wazuh manager certs tool - atomic bundle replacement
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _MANAGER_CERTS_ATOMIC_WRITE_HPP
#define _MANAGER_CERTS_ATOMIC_WRITE_HPP

/**
 * @file atomicWrite.hpp
 * @brief Replacing the CA bundle without any reader ever seeing a half-written file, and without
 *        overwriting a change somebody else made while we were deciding (C31, C36b/c/f).
 *
 * The file this replaces is the trust anchor every agent in the fleet holds. A reader
 * (`GET /cacerts`, `openssl verify`, an agent's own OpenSSL) must see either the old document or
 * the new one, never a prefix of either -- so the new one is written beside it and `renameat(2)`
 * publishes it in one step -- and a failure anywhere before that rename must leave the destination
 * byte for byte as it was.
 *
 * The twelve steps, their exact flags and the failure matrix each one has to satisfy are written
 * down in `ca_rotation/anexos/e7/escritura-atomica.md`. The three that are easy to get wrong:
 *   - the temporary is opened `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`. Without `O_WRONLY`
 *     the first `write()` returns EBADF and nothing is ever published (the same open remoted's
 *     caPublicationRecord.cpp:226 gets right);
 *   - its name carries a 16-hex random nonce, not PID + counter: a counter that another crashed run
 *     already exhausted would make `O_EXCL` refuse every attempt;
 *   - `contents` is written verbatim. It was serialised and hashed ONCE by the caller, and
 *     re-serialising here could publish a block that describes certificates the file does not hold.
 */

#include "manager_certs/commands.hpp" // DestinationImage, IoPort, TimeSource

#include <fcntl.h>
#include <sys/stat.h>

#include <cstddef>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>

namespace manager_certs
{
    /// What atomicWrite() did. `written == false` means the destination was not touched at all.
    struct AtomicWriteOutcome
    {
        bool written {false};
        std::string message;            ///< Operator-facing cause; empty when written and durable,
                                        ///< except writeCrlFile()'s leftover-temporary notice (written,
                                        ///< durable, message set).
        int error {0};                  ///< errno of the refusing call, 0 when there was none.
        bool durabilityUnknown {false}; ///< Published, but the directory's fsync failed (C31).
    };

    /**
     * @brief Publishes @p contents as @p name inside @p directoryFd, atomically.
     *
     * @param directoryFd Descriptor of the destination's directory; stays open and owned by the caller.
     * @param name        The destination's basename -- never a literal "root-ca.pem" (C36a).
     * @param contents    The exact bytes to publish (block + certificates), already serialised once.
     * @param image       The destination as it was read under the lock: its owner, group and mode
     *                    are carried over to the new file, and its identity and content hash are
     *                    re-checked just before the rename. A destination that changed since then
     *                    was written without the lock, and is never overwritten (C36f).
     * @param io          Syscall seams; every empty field means the real call.
     */
    AtomicWriteOutcome atomicWrite(int directoryFd,
                                   const std::string& name,
                                   const std::string& contents,
                                   const DestinationImage& image,
                                   const IoPort& io);

    /// Hex SHA-256 of raw @p bytes -- the file's content identity. Deliberately NOT
    /// ca_bundle::contentSha256(), which hashes the certificates' DER and would read two different
    /// spellings of the same certificates as unchanged. Empty if the digest itself fails.
    std::string bytesSha256(std::string_view bytes);

    // ----------------------------------------------------------------------- the CRL file ---

    /// What readAtMost() read. `bytes` is empty whenever `error != 0`.
    struct CappedRead
    {
        std::string bytes;
        bool tooLarge {false}; ///< More than `cap` bytes were there; `bytes` holds the first `cap`.
        int error {0};         ///< errno of a failed read; EINTR is retried, never reported.
    };

    /**
     * @brief Reads an already-open descriptor to its end, refusing more than @p cap bytes.
     *
     * The caller opened it (with O_NOFOLLOW) and checked its type; this only bounds the read.
     * Requires `cap < SIZE_MAX`.
     */
    CappedRead readAtMost(int fd, std::size_t cap);

    /// One write of the CRL file (`crl.pem`, next to the bundle).
    struct CrlWriteRequest
    {
        int directoryFd {-1};    ///< The bundle's directory; stays open and owned by the caller.
        std::string name;        ///< Basename, normally "crl.pem".
        std::string displayPath; ///< For messages.
        std::string contents;    ///< ca_bundle::serializeCrls() output; never empty (see below).
        gid_t group {0};         ///< The bundle's group: the file is published root:<group> 0640.
        /// Empty: CREATE -- no CRL file existed when the caller read under the lock, and none may
        /// be overwritten now. Set: REPLACE the file of exactly this image (device, inode, sha256).
        std::optional<DestinationImage> previous;
        IoPort io {};
    };

    /**
     * @brief Publishes the CRL file atomically, never overwriting a change it did not read.
     *
     * The temporary (`<name>.tmp.<nonce>`, O_EXCL|O_NOFOLLOW, 0600) is written, fsynced, given
     * root:<group> 0640, fsynced again and closed BEFORE it is published, so the file can never be
     * seen half-written or with the wrong owner. CREATE publishes with linkat(2), which fails with
     * EEXIST instead of replacing a file that appeared meanwhile, then removes the temporary once
     * (io.unlinkat). REPLACE re-checks device, inode and sha256 against `previous` and publishes
     * with renameat(2). The directory is fsynced last, always.
     *
     * Outcome contract (the exit code is the caller's; it decides on `written` and the message,
     * never on `error == EEXIST`, which an exhausted temporary name also gives):
     *  - empty `contents`: not written, `error = EINVAL`, no temporary created -- an empty file
     *    is "no revocations at all" and must never come from a failed serialisation;
     *  - any failure until linkat/renameat succeeds: not written, the temporary removed with the
     *    real unlinkat(2), the destination untouched; `error` is the refusing call's errno, EIO for
     *    a write() that makes no progress;
     *  - a CRL file that appeared (CREATE, `error = EEXIST`) or changed (REPLACE, `error = EAGAIN`):
     *    not written, with its own message;
     *  - io.unlinkat failing after the link: written, durable, `error` = its errno, the message
     *    names the leftover temporary;
     *  - the directory fsync failing: written, `durabilityUnknown`, `error` = its errno (replacing
     *    an unlinkat errno), messages concatenated.
     */
    AtomicWriteOutcome writeCrlFile(const CrlWriteRequest& request);

    // ------------------------------------------------------- generic file and time helpers ---

    /// The small pieces every command of this tool that reads a file by name shares. Nested so
    /// that a translation unit's own unnamed-namespace helper of the same name never collides.
    namespace fsio
    {
        /// Every open by name: never through a symlink (the target is not the file whose owner and
        /// mode get checked), never blocking on a FIFO planted at the name while a lock is held,
        /// and never leaked into a child.
        inline constexpr int kOpenFlags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;

        /// Largest PEM file this tool reads or re-checks (the CA bundle, root-ca.pem): the same cap
        /// main.cpp applies on the way in and remoted applies for `GET /cacerts`
        /// (src/remoted/remoted_module/src/http_server/caCertificateSource.hpp, `kMaxBytes`).
        inline constexpr std::size_t kMaxPemBytes = 1024U * 1024U;

        /// strerror() of @p error, thread-safe.
        std::string errnoText(int error);

        /// An open() failure in words; a symlink refused by O_NOFOLLOW says so instead of ELOOP's
        /// "too many levels of symbolic links", which reads like a loop rather than a policy.
        std::string openFailureText(int error);

        /// `epochSeconds` as `YYYY-MM-DDTHH:MM:SSZ`, the shape the commands print dates in;
        /// "unknown" if it does not convert.
        std::string formatUtc(std::time_t epochSeconds);

        /// @p source with every empty seam replaced by the real clock, so nothing downstream ever
        /// calls an empty std::function.
        TimeSource effectiveTime(TimeSource source);

        /// Owns one POSIX descriptor.
        class Fd
        {
        public:
            explicit Fd(int fd = -1) noexcept
                : m_fd {fd}
            {
            }
            ~Fd()
            {
                reset();
            }
            Fd(const Fd&) = delete;
            Fd& operator=(const Fd&) = delete;
            Fd(Fd&& other) noexcept
                : m_fd {other.m_fd}
            {
                other.m_fd = -1;
            }
            Fd& operator=(Fd&& other) noexcept
            {
                if (this != &other)
                {
                    reset();
                    m_fd = other.m_fd;
                    other.m_fd = -1;
                }
                return *this;
            }

            int get() const noexcept
            {
                return m_fd;
            }

            void reset() noexcept;

        private:
            int m_fd;
        };

        /// What openRegular() found at a name.
        struct OpenedFile
        {
            Fd fd;                     ///< Open only when `reason` is empty.
            struct stat attributes {}; ///< fstat() of `fd`, valid once the open succeeded.
            int error {0};             ///< errno of a failed openat() or fstat(); 0 otherwise.
            std::string reason;        ///< Empty: usable. Otherwise why not, in operator words.
        };

        /**
         * @brief Opens @p name inside @p directoryFd with kOpenFlags and checks, on the open
         *        descriptor, that it is a regular file -- and, with @p requireRootOwner, root's.
         *
         * Reasons, in the order they are checked: openFailureText() of the open, errnoText() of
         * fstat(), "not a regular file", "not owned by root". Reading is the caller's.
         */
        OpenedFile openRegular(int directoryFd, const std::string& name, bool requireRootOwner);
    } // namespace fsio

} // namespace manager_certs

#endif // _MANAGER_CERTS_ATOMIC_WRITE_HPP
