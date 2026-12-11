/*
 * Wazuh manager certs tool - unit tests for the CRL file write and its locks
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// In-process tests of the pieces `revoke` and `--from-master` publish the CRL file with:
// writeCrlFile() (create with linkat(2) without ever overwriting, replace with renameat(2) after a
// re-check, always root:<bundle group> 0640), readAtMost(), boundedLockIo() and SharedDirLock.
//
// Every write happens inside a throwaway directory owned root:12345 -- a group that is never the
// test's own, so a file that only got its group after being published (or never got it) is visible.
// Cases that need root to set that up skip without it; the clock and flock cases run as anyone.

#include "commands/atomicWrite.hpp"
#include "commands/crlLocks.hpp"
#include "manager_certs/commands.hpp"

#include <gtest/gtest.h>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

using manager_certs::AtomicWriteOutcome;
using manager_certs::boundedLockIo;
using manager_certs::bytesSha256;
using manager_certs::CappedRead;
using manager_certs::CrlWriteRequest;
using manager_certs::DestinationImage;
using manager_certs::IoPort;
using manager_certs::lockDirectoryShared;
using manager_certs::LockIo;
using manager_certs::readAtMost;
using manager_certs::SharedDirLock;
using manager_certs::TimeSource;
using manager_certs::writeCrlFile;

// A lock that could be copied would be released twice, the second time on whatever descriptor
// reused the number.
static_assert(!std::is_copy_constructible_v<SharedDirLock>, "SharedDirLock must not be copyable");
static_assert(std::is_move_constructible_v<SharedDirLock>, "SharedDirLock must be movable");

namespace
{
    constexpr const char* kCrlName = "crl.pem";
    constexpr gid_t kBundleGroup = 12345;
    constexpr const char* kNewCrl = "-----BEGIN X509 CRL-----\nnew revocations\n-----END X509 CRL-----\n";
    constexpr const char* kOldCrl = "-----BEGIN X509 CRL-----\nold revocations\n-----END X509 CRL-----\n";

/// Publishing root:12345 needs fchown() to another group, and the lock directory has to be root's.
#define SKIP_UNLESS_ROOT()                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        if (::geteuid() != 0)                                                                                          \
        {                                                                                                              \
            GTEST_SKIP() << "the CRL write and the ca/ lock require root (euid 0)";                                    \
        }                                                                                                              \
    } while (false)

    /// A temporary directory (mkdtemp), removed recursively when it goes out of scope. A local copy
    /// of managerCertsWrite_test.cpp's, for the same reason that one is a copy.
    class TempDir
    {
    public:
        TempDir()
        {
            std::string tmpl = (std::filesystem::temp_directory_path() / "manager_certs_crl_XXXXXX").string();
            std::vector<char> buffer(tmpl.begin(), tmpl.end());
            buffer.push_back('\0');
            if (mkdtemp(buffer.data()) == nullptr)
            {
                throw std::runtime_error("mkdtemp failed for manager_certs_utest CRL fixtures");
            }
            m_path = buffer.data();
        }
        TempDir(const TempDir&) = delete;
        TempDir& operator=(const TempDir&) = delete;
        ~TempDir()
        {
            std::error_code ec;
            std::filesystem::remove_all(m_path, ec);
        }

        const std::filesystem::path& path() const
        {
            return m_path;
        }

    private:
        std::filesystem::path m_path;
    };

    /// Owns a descriptor for a case's lifetime.
    class Fd
    {
    public:
        explicit Fd(int fd)
            : m_fd {fd}
        {
        }
        Fd(const Fd&) = delete;
        Fd& operator=(const Fd&) = delete;
        ~Fd()
        {
            if (m_fd >= 0)
            {
                ::close(m_fd);
            }
        }
        int get() const
        {
            return m_fd;
        }

    private:
        int m_fd;
    };

    Fd openDirectory(const std::filesystem::path& path)
    {
        const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0)
        {
            throw std::runtime_error("cannot open the fixture directory");
        }
        return Fd {fd};
    }

    std::string readFile(const std::filesystem::path& path)
    {
        std::ifstream file {path, std::ios::binary};
        std::ostringstream buffer;
        buffer << file.rdbuf();
        return buffer.str();
    }

    void writeFile(const std::filesystem::path& path, const std::string& content)
    {
        std::ofstream file {path, std::ios::binary};
        file << content;
    }

    struct stat lstatOf(const std::filesystem::path& path)
    {
        struct stat attributes {};
        if (::lstat(path.c_str(), &attributes) != 0)
        {
            throw std::runtime_error("cannot stat a fixture file");
        }
        return attributes;
    }

    /// Temporaries left behind in @p directory for @p name.
    std::size_t temporaryCount(const std::filesystem::path& directory, const std::string& name)
    {
        std::size_t found {0};
        for (const auto& entry : std::filesystem::directory_iterator {directory})
        {
            if (entry.path().filename().string().rfind(name + ".tmp.", 0) == 0)
            {
                ++found;
            }
        }
        return found;
    }

    /// Descriptors this process has open right now. The iterator's own descriptor is counted every
    /// time, so two calls compare equal unless something was opened or closed in between.
    std::size_t openDescriptorCount()
    {
        std::size_t count {0};
        for ([[maybe_unused]] const auto& entry : std::filesystem::directory_iterator {"/proc/self/fd"})
        {
            ++count;
        }
        return count;
    }

    DestinationImage imageOf(const std::filesystem::path& path)
    {
        const struct stat attributes = lstatOf(path);
        DestinationImage image;
        image.device = attributes.st_dev;
        image.inode = attributes.st_ino;
        image.owner = attributes.st_uid;
        image.group = attributes.st_gid;
        image.mode = attributes.st_mode & 07777;
        image.sha256 = bytesSha256(readFile(path));
        return image;
    }

    /// The directory the bundle and its CRL file live in: root:12345 0750.
    void prepareBundleDirectory(const TempDir& dir)
    {
        if (::chown(dir.path().c_str(), 0, kBundleGroup) != 0 || ::chmod(dir.path().c_str(), 0750) != 0)
        {
            throw std::runtime_error("cannot prepare the fixture directory");
        }
    }

    CrlWriteRequest crlRequest(int directoryFd,
                               const std::filesystem::path& directory,
                               std::optional<DestinationImage> previous,
                               IoPort io = {})
    {
        CrlWriteRequest request;
        request.directoryFd = directoryFd;
        request.name = kCrlName;
        request.displayPath = (directory / kCrlName).string();
        request.contents = kNewCrl;
        request.group = kBundleGroup;
        request.previous = std::move(previous);
        request.io = std::move(io);
        return request;
    }

    /// The published file is exactly what was asked for, root:12345 0640, a regular file.
    void expectPublished(const std::filesystem::path& path, const std::string& label)
    {
        const struct stat attributes = lstatOf(path);
        EXPECT_TRUE(S_ISREG(attributes.st_mode)) << label;
        EXPECT_EQ(attributes.st_uid, 0u) << label;
        EXPECT_EQ(attributes.st_gid, kBundleGroup) << label;
        EXPECT_EQ(attributes.st_mode & 07777, 0640u) << label;
        EXPECT_EQ(readFile(path), kNewCrl) << label;
    }

    /// A programmable clock: monotonic seconds only move when the code under test sleeps (or when a
    /// fake flock moves them), so a 30-second wait costs no real time.
    struct TestClock
    {
        std::time_t wall {0};
        std::int64_t monotonic {0};
        int sleeps {0};
        std::function<void(TestClock&)> onSleep {};
    };

    TimeSource sourceFor(TestClock& clock)
    {
        TimeSource source;
        source.now = [&clock]()
        {
            return clock.wall;
        };
        source.monotonicNow = [&clock]()
        {
            return clock.monotonic;
        };
        source.sleepUntilNextSecond = [&clock]()
        {
            ++clock.sleeps;
            ++clock.monotonic;
            if (clock.onSleep)
            {
                clock.onSleep(clock);
            }
            else
            {
                ++clock.wall;
            }
        };
        return source;
    }

    /// A ca/-like directory: root-owned, exactly 0700.
    std::filesystem::path makeLockDirectory(const TempDir& dir, const std::string& name)
    {
        const auto path = dir.path() / name;
        std::filesystem::create_directory(path);
        if (::chown(path.c_str(), 0, 0) != 0 || ::chmod(path.c_str(), 0700) != 0)
        {
            throw std::runtime_error("cannot prepare the lock directory");
        }
        return path;
    }

    /// Whether somebody else could take @p directory exclusively right now.
    bool exclusiveIsFree(const std::filesystem::path& directory)
    {
        const Fd other {::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
        if (other.get() < 0)
        {
            throw std::runtime_error("cannot open the lock directory");
        }
        return ::flock(other.get(), LOCK_EX | LOCK_NB) == 0;
    }
} // namespace

// ====================================================================== writeCrlFile =============

TEST(CrlWrite, CreatesWithExactOwnerAndMode)
{
    SKIP_UNLESS_ROOT();
    TempDir dir;
    prepareBundleDirectory(dir);
    const Fd directory = openDirectory(dir.path());
    const auto path = dir.path() / kCrlName;

    const AtomicWriteOutcome outcome = writeCrlFile(crlRequest(directory.get(), dir.path(), std::nullopt));

    EXPECT_TRUE(outcome.written) << outcome.message;
    EXPECT_FALSE(outcome.durabilityUnknown);
    EXPECT_EQ(outcome.error, 0);
    EXPECT_TRUE(outcome.message.empty()) << outcome.message;
    expectPublished(path, "created");
    EXPECT_EQ(temporaryCount(dir.path(), kCrlName), 0u);
}

TEST(CrlWrite, ReplacesMatchingImage)
{
    SKIP_UNLESS_ROOT();
    TempDir dir;
    prepareBundleDirectory(dir);
    const Fd directory = openDirectory(dir.path());
    const auto path = dir.path() / kCrlName;

    // The previous file carries the wrong owner and mode: the replacement does not inherit them.
    writeFile(path, kOldCrl);
    ASSERT_EQ(::chown(path.c_str(), 0, 0), 0);
    ASSERT_EQ(::chmod(path.c_str(), 0600), 0);
    const DestinationImage previous = imageOf(path);

    const AtomicWriteOutcome outcome = writeCrlFile(crlRequest(directory.get(), dir.path(), previous));

    EXPECT_TRUE(outcome.written) << outcome.message;
    EXPECT_FALSE(outcome.durabilityUnknown);
    EXPECT_EQ(outcome.error, 0);
    expectPublished(path, "replaced");
    EXPECT_NE(lstatOf(path).st_ino, previous.inode) << "the replacement must be a new file, not a rewrite";
    EXPECT_EQ(temporaryCount(dir.path(), kCrlName), 0u);
}

TEST(CrlWrite, CreateNeverOverwrites)
{
    SKIP_UNLESS_ROOT();
    TempDir dir;
    prepareBundleDirectory(dir);
    const Fd directory = openDirectory(dir.path());
    const auto path = dir.path() / kCrlName;
    const std::string planted = "a CRL file somebody else published meanwhile\n";

    // The hook is the instant between "no CRL file existed" and the publication. It first proves the
    // temporary is already complete, root:12345 and 0640 (nothing may be fixed up after it is
    // visible), then plants a CRL file and lets the real linkat() find it.
    int links {0};
    IoPort io;
    io.linkat = [&](int oldDirectoryFd, const char* oldName, int newDirectoryFd, const char* newName, int flags)
    {
        ++links;
        struct stat attributes {};
        EXPECT_EQ(::fstatat(oldDirectoryFd, oldName, &attributes, AT_SYMLINK_NOFOLLOW), 0);
        EXPECT_TRUE(S_ISREG(attributes.st_mode));
        EXPECT_EQ(attributes.st_mode & 07777, 0640u);
        EXPECT_EQ(attributes.st_uid, 0u);
        EXPECT_EQ(attributes.st_gid, kBundleGroup);
        EXPECT_EQ(readFile(dir.path() / oldName), kNewCrl);
        EXPECT_EQ(std::string {newName}, kCrlName);

        writeFile(path, planted);
        return ::linkat(oldDirectoryFd, oldName, newDirectoryFd, newName, flags);
    };

    const AtomicWriteOutcome outcome = writeCrlFile(crlRequest(directory.get(), dir.path(), std::nullopt, io));

    EXPECT_EQ(links, 1) << "a CREATE must publish through linkat()";
    EXPECT_FALSE(outcome.written);
    EXPECT_EQ(outcome.error, EEXIST);
    EXPECT_NE(outcome.message.find("changed while writing; retry"), std::string::npos) << outcome.message;
    EXPECT_NE(outcome.message.find(path.string()), std::string::npos) << outcome.message;
    EXPECT_EQ(readFile(path), planted);
    EXPECT_EQ(temporaryCount(dir.path(), kCrlName), 0u);
}

TEST(CrlWrite, ReplaceRefusesChangedDestination)
{
    SKIP_UNLESS_ROOT();

    // Each change happens from the temporary's checked close: after the caller read the image, before
    // the re-check that has to catch it.
    struct Change
    {
        std::string label;
        std::function<void(const std::filesystem::path& directory)> apply;
        std::function<void(const std::filesystem::path& directory)> expectIntact;
    };

    const std::string rewritten = "same inode, different revocations\n";
    const std::vector<Change> changes {
        {"content rewritten in place",
         [&](const std::filesystem::path& directory) { writeFile(directory / kCrlName, rewritten); },
         [&](const std::filesystem::path& directory) { EXPECT_EQ(readFile(directory / kCrlName), rewritten); }},
        {"same content, new inode",
         [](const std::filesystem::path& directory)
         {
             writeFile(directory / "other", kOldCrl);
             std::filesystem::rename(directory / "other", directory / kCrlName);
         },
         [](const std::filesystem::path& directory) { EXPECT_EQ(readFile(directory / kCrlName), kOldCrl); }},
        {"replaced by a symlink",
         [](const std::filesystem::path& directory)
         {
             writeFile(directory / "target", kOldCrl);
             std::filesystem::remove(directory / kCrlName);
             std::filesystem::create_symlink("target", directory / kCrlName);
         },
         [](const std::filesystem::path& directory)
         {
             EXPECT_TRUE(std::filesystem::is_symlink(directory / kCrlName));
             EXPECT_EQ(readFile(directory / "target"), kOldCrl);
         }},
    };

    for (const auto& change : changes)
    {
        TempDir dir;
        prepareBundleDirectory(dir);
        const Fd directory = openDirectory(dir.path());
        const auto path = dir.path() / kCrlName;
        writeFile(path, kOldCrl);
        const DestinationImage previous = imageOf(path);

        bool changed {false};
        IoPort io;
        io.close = [&](int fd)
        {
            const int result = ::close(fd);
            change.apply(dir.path());
            changed = true;
            return result;
        };

        const AtomicWriteOutcome outcome = writeCrlFile(crlRequest(directory.get(), dir.path(), previous, io));

        EXPECT_TRUE(changed) << change.label;
        EXPECT_FALSE(outcome.written) << change.label;
        EXPECT_EQ(outcome.error, EAGAIN) << change.label;
        EXPECT_NE(outcome.message.find("changed while writing; retry"), std::string::npos)
            << change.label << ": " << outcome.message;
        change.expectIntact(dir.path());
        EXPECT_EQ(temporaryCount(dir.path(), kCrlName), 0u) << change.label;
    }
}

namespace
{
    enum class Mode
    {
        create,
        replace
    };

    /// One refused write: not written, the injected errno, "CRL" in the message, the destination as
    /// it was (absent for CREATE, byte for byte for REPLACE) and no temporary left.
    void expectRefusedCrlWrite(const std::string& label,
                               Mode mode,
                               const IoPort& io,
                               int expectedError,
                               const std::string& expectedMessage = "CRL")
    {
        TempDir dir;
        prepareBundleDirectory(dir);
        const Fd directory = openDirectory(dir.path());
        const auto path = dir.path() / kCrlName;
        std::optional<DestinationImage> previous;
        if (mode == Mode::replace)
        {
            writeFile(path, kOldCrl);
            previous = imageOf(path);
        }
        const std::size_t descriptorsBefore = openDescriptorCount();

        const AtomicWriteOutcome outcome = writeCrlFile(crlRequest(directory.get(), dir.path(), previous, io));

        const std::string where = label + (mode == Mode::create ? " (create)" : " (replace)");
        // A refusal closes the temporary's descriptor on every path; LSan does not see descriptors.
        EXPECT_EQ(openDescriptorCount(), descriptorsBefore) << where << ": a descriptor leaked";
        EXPECT_FALSE(outcome.written) << where;
        EXPECT_EQ(outcome.error, expectedError) << where;
        EXPECT_NE(outcome.message.find("CRL"), std::string::npos) << where << ": " << outcome.message;
        EXPECT_EQ(outcome.message.find("bundle"), std::string::npos) << where << ": " << outcome.message;
        EXPECT_NE(outcome.message.find(expectedMessage), std::string::npos) << where << ": " << outcome.message;
        if (mode == Mode::replace)
        {
            EXPECT_EQ(readFile(path), kOldCrl) << where;
            EXPECT_EQ(lstatOf(path).st_ino, previous->inode) << where;
        }
        else
        {
            EXPECT_FALSE(std::filesystem::exists(std::filesystem::symlink_status(path))) << where;
        }
        EXPECT_EQ(temporaryCount(dir.path(), kCrlName), 0u) << where;
    }

    /// A write that is retried and still lands.
    void expectRetriedCrlWrite(const std::string& label, Mode mode, const IoPort& io)
    {
        TempDir dir;
        prepareBundleDirectory(dir);
        const Fd directory = openDirectory(dir.path());
        const auto path = dir.path() / kCrlName;
        std::optional<DestinationImage> previous;
        if (mode == Mode::replace)
        {
            writeFile(path, kOldCrl);
            previous = imageOf(path);
        }

        const AtomicWriteOutcome outcome = writeCrlFile(crlRequest(directory.get(), dir.path(), previous, io));

        EXPECT_TRUE(outcome.written) << label << ": " << outcome.message;
        EXPECT_FALSE(outcome.durabilityUnknown) << label;
        expectPublished(path, label);
        EXPECT_EQ(temporaryCount(dir.path(), kCrlName), 0u) << label;
    }

    IoPort failingOpenat(int error)
    {
        IoPort io;
        io.openat = [error](int, const char*, int, mode_t)
        {
            errno = error;
            return -1;
        };
        return io;
    }

    IoPort failingWrite(int error)
    {
        IoPort io;
        io.write = [error](int, const void*, std::size_t)
        {
            errno = error;
            return static_cast<ssize_t>(-1);
        };
        return io;
    }

    /// A write() that never makes progress. The call budget turns an implementation that takes 0 as
    /// progress into a failure instead of a hang.
    IoPort stalledWrite()
    {
        auto calls = std::make_shared<int>(0);
        IoPort io;
        io.write = [calls](int, const void*, std::size_t)
        {
            if (++(*calls) > 1000)
            {
                ADD_FAILURE() << "write() returning 0 was retried forever";
                errno = ENOSPC;
                return static_cast<ssize_t>(-1);
            }
            return static_cast<ssize_t>(0);
        };
        return io;
    }

    /// Fails the @p which-th fsync of the temporary (1 = the data, 2 = owner and mode).
    IoPort failingFileFsync(int which, int error)
    {
        auto calls = std::make_shared<int>(0);
        IoPort io;
        io.fsync = [calls, which, error](int fd, bool directory)
        {
            if (!directory && ++(*calls) == which)
            {
                errno = error;
                return -1;
            }
            return ::fsync(fd);
        };
        return io;
    }

    IoPort failingFchown(int error)
    {
        IoPort io;
        io.fchown = [error](int, uid_t, gid_t)
        {
            errno = error;
            return -1;
        };
        return io;
    }

    IoPort failingFchmod(int error)
    {
        IoPort io;
        io.fchmod = [error](int, mode_t)
        {
            errno = error;
            return -1;
        };
        return io;
    }

    /// The descriptor really is closed (close(2) releases it even when it reports an error).
    IoPort failingClose(int error)
    {
        IoPort io;
        io.close = [error](int fd)
        {
            ::close(fd);
            errno = error;
            return -1;
        };
        return io;
    }
} // namespace

TEST(CrlWrite, EverySyscallFailureLeavesDestinationIntact)
{
    SKIP_UNLESS_ROOT();

    for (const Mode mode : {Mode::create, Mode::replace})
    {
        expectRefusedCrlWrite("openat fails", mode, failingOpenat(ENOSPC), ENOSPC);
        expectRefusedCrlWrite("write fails", mode, failingWrite(ENOSPC), ENOSPC);
        expectRefusedCrlWrite("write makes no progress", mode, stalledWrite(), EIO);
        expectRefusedCrlWrite("first fsync fails", mode, failingFileFsync(1, EIO), EIO);
        expectRefusedCrlWrite("second fsync fails", mode, failingFileFsync(2, EROFS), EROFS);
        expectRefusedCrlWrite("fchown fails", mode, failingFchown(EPERM), EPERM);
        expectRefusedCrlWrite("fchmod fails", mode, failingFchmod(EACCES), EACCES);
        expectRefusedCrlWrite("checked close fails", mode, failingClose(EIO), EIO);
    }

    {
        IoPort io;
        io.linkat = [](int, const char*, int, const char*, int)
        {
            errno = EACCES;
            return -1;
        };
        expectRefusedCrlWrite("linkat fails", Mode::create, io, EACCES, "cannot publish the new CRL");
    }
    {
        // The cleanup after a failure removes the temporary with the real unlinkat(2), never through
        // the seam: an injected unlinkat that fails must neither be called nor leave a temporary.
        int unlinks {0};
        IoPort io;
        io.linkat = [](int, const char*, int, const char*, int)
        {
            errno = EACCES;
            return -1;
        };
        io.unlinkat = [&unlinks](int, const char*, int)
        {
            ++unlinks;
            errno = EPERM;
            return -1;
        };
        expectRefusedCrlWrite(
            "linkat fails, cleanup ignores io.unlinkat", Mode::create, io, EACCES, "cannot publish the new CRL");
        EXPECT_EQ(unlinks, 0) << "the cleanup of a failed write must use the real unlinkat(2)";
    }
    {
        IoPort io;
        io.renameat = [](int, const char*, int, const char*)
        {
            errno = EXDEV;
            return -1;
        };
        expectRefusedCrlWrite("renameat fails", Mode::replace, io, EXDEV);
    }

    // Empty contents would publish "no revocations at all": refused before anything is created.
    {
        TempDir dir;
        prepareBundleDirectory(dir);
        const Fd directory = openDirectory(dir.path());
        int opens {0};
        IoPort io;
        io.openat = [&opens](int directoryFd, const char* name, int flags, mode_t mode)
        {
            ++opens;
            return ::openat(directoryFd, name, flags, mode);
        };
        CrlWriteRequest request = crlRequest(directory.get(), dir.path(), std::nullopt, io);
        request.contents.clear();

        const AtomicWriteOutcome outcome = writeCrlFile(request);

        EXPECT_FALSE(outcome.written);
        EXPECT_EQ(outcome.error, EINVAL);
        EXPECT_EQ(opens, 0);
        EXPECT_FALSE(std::filesystem::exists(dir.path() / kCrlName));
        EXPECT_EQ(temporaryCount(dir.path(), kCrlName), 0u);
    }

    // The retries that must still land.
    for (const Mode mode : {Mode::create, Mode::replace})
    {
        {
            // A temporary name already taken: O_EXCL refuses it and a new nonce is drawn.
            // Every temporary is opened write-only, exclusive, without following a symlink,
            // close-on-exec and 0600.
            auto names = std::make_shared<std::vector<std::string>>();
            auto temporaryOpens = std::make_shared<int>(0);
            IoPort io;
            io.openat = [names, temporaryOpens](int directoryFd, const char* name, int flags, mode_t fileMode)
            {
                if (std::string {name}.rfind(std::string {kCrlName} + ".tmp.", 0) == 0)
                {
                    ++(*temporaryOpens);
                    constexpr int kRequired = O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC;
                    EXPECT_EQ(flags & O_ACCMODE, O_WRONLY) << name;
                    EXPECT_EQ(flags & kRequired, kRequired) << name;
                    EXPECT_EQ(fileMode, static_cast<mode_t>(0600)) << name;
                }
                names->emplace_back(name);
                if (names->size() == 1)
                {
                    errno = EEXIST;
                    return -1;
                }
                return ::openat(directoryFd, name, flags, fileMode);
            };
            expectRetriedCrlWrite("openat EEXIST retried", mode, io);
            ASSERT_GE(names->size(), 2u);
            EXPECT_NE((*names)[0], (*names)[1]) << "the retry must use a new temporary name";
            EXPECT_GE(*temporaryOpens, 2) << "both temporaries must go through io.openat";
        }
        {
            // EINTR, then a one-byte write, then the rest.
            auto calls = std::make_shared<int>(0);
            IoPort io;
            io.write = [calls](int fd, const void* data, std::size_t bytes)
            {
                ++(*calls);
                if (*calls == 1)
                {
                    errno = EINTR;
                    return static_cast<ssize_t>(-1);
                }
                if (*calls == 2)
                {
                    return ::write(fd, data, 1);
                }
                return ::write(fd, data, bytes);
            };
            expectRetriedCrlWrite("short write and EINTR retried", mode, io);
            EXPECT_GE(*calls, 3);
        }
    }
}

TEST(CrlWrite, DirectoryFsyncAndLeftoverTemporary)
{
    SKIP_UNLESS_ROOT();

    // The directory fsync fails after the publication: a success the caller must warn about.
    for (const Mode mode : {Mode::create, Mode::replace})
    {
        TempDir dir;
        prepareBundleDirectory(dir);
        const Fd directory = openDirectory(dir.path());
        const auto path = dir.path() / kCrlName;
        std::optional<DestinationImage> previous;
        if (mode == Mode::replace)
        {
            writeFile(path, kOldCrl);
            previous = imageOf(path);
        }
        IoPort io;
        io.fsync = [](int fd, bool isDirectory)
        {
            if (isDirectory)
            {
                errno = EIO;
                return -1;
            }
            return ::fsync(fd);
        };

        const AtomicWriteOutcome outcome = writeCrlFile(crlRequest(directory.get(), dir.path(), previous, io));

        EXPECT_TRUE(outcome.written) << outcome.message;
        EXPECT_TRUE(outcome.durabilityUnknown);
        EXPECT_EQ(outcome.error, EIO);
        EXPECT_FALSE(outcome.message.empty());
        expectPublished(path, "directory fsync fails");
        EXPECT_EQ(temporaryCount(dir.path(), kCrlName), 0u);
    }

    // The temporary cannot be removed after linkat() published it: still a success, the message
    // names the leftover, and the directory fsync still runs (and may fail too).
    for (const bool directoryFsyncFails : {false, true})
    {
        TempDir dir;
        prepareBundleDirectory(dir);
        const Fd directory = openDirectory(dir.path());
        const auto path = dir.path() / kCrlName;
        int unlinks {0};
        int directorySyncs {0};
        std::string leftover;
        IoPort io;
        io.unlinkat = [&](int, const char* name, int)
        {
            ++unlinks;
            leftover = name;
            errno = EPERM;
            return -1;
        };
        io.fsync = [&](int fd, bool isDirectory)
        {
            if (isDirectory)
            {
                ++directorySyncs;
                if (directoryFsyncFails)
                {
                    errno = EIO;
                    return -1;
                }
            }
            return ::fsync(fd);
        };

        const AtomicWriteOutcome outcome = writeCrlFile(crlRequest(directory.get(), dir.path(), std::nullopt, io));

        const std::string label = directoryFsyncFails ? "leftover + directory fsync" : "leftover";
        EXPECT_EQ(unlinks, 1) << label;
        EXPECT_EQ(directorySyncs, 1) << label;
        EXPECT_TRUE(outcome.written) << label << ": " << outcome.message;
        EXPECT_EQ(outcome.durabilityUnknown, directoryFsyncFails) << label;
        EXPECT_EQ(outcome.error, directoryFsyncFails ? EIO : EPERM) << label;
        ASSERT_FALSE(leftover.empty()) << label;
        EXPECT_NE(outcome.message.find(leftover), std::string::npos) << label << ": " << outcome.message;
        expectPublished(path, label);
        EXPECT_EQ(temporaryCount(dir.path(), kCrlName), 1u) << label;
    }
}

// ====================================================================== readAtMost ===============

TEST(ReadAtMost, Bounds)
{
    TempDir dir;
    // Larger than any single read() buffer, so the bound is checked across several reads.
    constexpr std::size_t cap = 200000;

    const auto readSized = [&](std::size_t size, std::size_t limit)
    {
        std::string content(size, '\0');
        for (std::size_t i = 0; i < size; ++i)
        {
            content[i] = static_cast<char>('a' + (i % 26));
        }
        const auto path = dir.path() / ("file" + std::to_string(size));
        writeFile(path, content);
        const Fd fd {::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC)};
        if (fd.get() < 0)
        {
            throw std::runtime_error("cannot open a readAtMost fixture");
        }
        return std::make_pair(content, readAtMost(fd.get(), limit));
    };

    {
        const auto [content, read] = readSized(cap - 1, cap);
        EXPECT_EQ(read.error, 0);
        EXPECT_FALSE(read.tooLarge);
        EXPECT_EQ(read.bytes, content);
    }
    {
        const auto [content, read] = readSized(cap, cap);
        EXPECT_EQ(read.error, 0);
        EXPECT_FALSE(read.tooLarge);
        EXPECT_EQ(read.bytes, content);
    }
    {
        const auto [content, read] = readSized(cap + 1, cap);
        EXPECT_EQ(read.error, 0);
        EXPECT_TRUE(read.tooLarge);
        EXPECT_EQ(read.bytes, content.substr(0, cap));
    }
    {
        const auto [content, read] = readSized(0, cap);
        EXPECT_EQ(read.error, 0);
        EXPECT_FALSE(read.tooLarge);
        EXPECT_TRUE(read.bytes.empty());
    }

    const CappedRead bad = readAtMost(-1, cap);
    EXPECT_EQ(bad.error, EBADF);
    EXPECT_TRUE(bad.bytes.empty());
}

// ====================================================================== boundedLockIo ============

TEST(BoundedLockIo, WaitsThenGivesUp)
{
    TestClock clock;
    int probes {0};
    LockIo inner;
    inner.flock = [&](int, int operation)
    {
        ++probes;
        EXPECT_EQ(operation, LOCK_EX | LOCK_NB);
        if (probes > 1000)
        {
            ADD_FAILURE() << "the wait never ended";
            errno = ENOLCK;
            return -1;
        }
        errno = EWOULDBLOCK;
        return -1;
    };
    const LockIo bounded = boundedLockIo(inner, sourceFor(clock), 30);

    const auto started = std::chrono::steady_clock::now();
    errno = 0;
    const int result = bounded.flock(7, LOCK_EX);
    const int error = errno;
    const auto elapsed = std::chrono::steady_clock::now() - started;

    EXPECT_EQ(result, -1);
    EXPECT_EQ(error, EWOULDBLOCK);
    EXPECT_GE(clock.monotonic, 30) << "gave up before the deadline";
    EXPECT_LE(clock.monotonic, 31);
    EXPECT_GE(probes, 30);
    EXPECT_GE(clock.sleeps, 30);
    EXPECT_LT(elapsed, std::chrono::seconds {2}) << "the fake clock must not cost real time";
}

TEST(BoundedLockIo, PassesThroughAndRetriesEintr)
{
    // Success on the third attempt.
    {
        TestClock clock;
        int calls {0};
        LockIo inner;
        inner.flock = [&](int, int operation)
        {
            ++calls;
            EXPECT_EQ(operation, LOCK_SH | LOCK_NB);
            if (calls < 3)
            {
                errno = EWOULDBLOCK;
                return -1;
            }
            return 0;
        };
        EXPECT_EQ(boundedLockIo(inner, sourceFor(clock), 30).flock(7, LOCK_SH), 0);
        EXPECT_EQ(calls, 3);
        EXPECT_EQ(clock.sleeps, 2);
    }

    // A finite run of EINTR between refusals: retried without sleeping, never reported.
    {
        TestClock clock;
        const std::vector<int> script {EINTR, EWOULDBLOCK, EINTR, EINTR, 0};
        std::size_t calls {0};
        LockIo inner;
        inner.flock = [&](int, int)
        {
            const int next = calls < script.size() ? script[calls] : 0;
            ++calls;
            if (next == 0)
            {
                return 0;
            }
            errno = next;
            return -1;
        };
        errno = 0;
        const int result = boundedLockIo(inner, sourceFor(clock), 30).flock(7, LOCK_EX);
        EXPECT_EQ(result, 0);
        EXPECT_EQ(calls, script.size());
        EXPECT_EQ(clock.sleeps, 1) << "only EWOULDBLOCK sleeps";
    }

    // EINTR forever while time passes: the deadline still ends it, as EWOULDBLOCK. The guard turns
    // an EINTR path without a deadline into a failure instead of a hang.
    {
        TestClock clock;
        int calls {0};
        LockIo inner;
        inner.flock = [&](int, int)
        {
            ++calls;
            if (clock.monotonic > 2 * 30)
            {
                ADD_FAILURE() << "EINTR was retried past the deadline";
                errno = ENOLCK;
                return -1;
            }
            ++clock.monotonic;
            errno = EINTR;
            return -1;
        };
        errno = 0;
        const int result = boundedLockIo(inner, sourceFor(clock), 30).flock(7, LOCK_EX);
        const int error = errno;
        EXPECT_EQ(result, -1);
        EXPECT_EQ(error, EWOULDBLOCK);
        EXPECT_GE(clock.monotonic, 30);
        EXPECT_GE(calls, 30);
    }

    // LOCK_UN and an explicit LOCK_NB pass straight through: one call, no loop, errno as is.
    {
        TestClock clock;
        std::vector<int> operations;
        LockIo inner;
        inner.flock = [&](int, int operation)
        {
            operations.push_back(operation);
            if (operation == LOCK_UN)
            {
                return 0;
            }
            errno = EWOULDBLOCK;
            return -1;
        };
        const LockIo bounded = boundedLockIo(inner, sourceFor(clock), 30);

        EXPECT_EQ(bounded.flock(7, LOCK_UN), 0);
        errno = 0;
        const int result = bounded.flock(7, LOCK_SH | LOCK_NB);
        const int error = errno;
        EXPECT_EQ(result, -1);
        EXPECT_EQ(error, EWOULDBLOCK);
        EXPECT_EQ(operations, (std::vector<int> {LOCK_UN, LOCK_SH | LOCK_NB}));
        EXPECT_EQ(clock.sleeps, 0);
    }

    // Timeout 0: exactly one try.
    {
        TestClock clock;
        int calls {0};
        LockIo inner;
        inner.flock = [&](int, int)
        {
            ++calls;
            errno = EWOULDBLOCK;
            return -1;
        };
        errno = 0;
        const int result = boundedLockIo(inner, sourceFor(clock), 0).flock(7, LOCK_EX);
        const int error = errno;
        EXPECT_EQ(result, -1);
        EXPECT_EQ(error, EWOULDBLOCK);
        EXPECT_EQ(calls, 1);
        EXPECT_EQ(clock.sleeps, 0);
    }

    // Another errno comes back as is, without waiting.
    {
        TestClock clock;
        LockIo inner;
        inner.flock = [](int, int)
        {
            errno = ENOLCK;
            return -1;
        };
        errno = 0;
        const int result = boundedLockIo(inner, sourceFor(clock), 30).flock(7, LOCK_EX);
        const int error = errno;
        EXPECT_EQ(result, -1);
        EXPECT_EQ(error, ENOLCK);
        EXPECT_EQ(clock.sleeps, 0);
    }

    // Empty inner and time: the real flock(2) and the real clock (a one-second wait, really waited).
    {
        TempDir dir;
        const auto path = dir.path() / "lock";
        writeFile(path, "");
        const Fd first {::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
        const Fd second {::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
        ASSERT_GE(first.get(), 0);
        ASSERT_GE(second.get(), 0);
        const LockIo bounded = boundedLockIo(LockIo {}, TimeSource {}, 1);

        ASSERT_EQ(bounded.flock(first.get(), LOCK_EX), 0);
        EXPECT_EQ(::flock(second.get(), LOCK_EX | LOCK_NB), -1) << "the lock must be a real flock(2)";

        const auto started = std::chrono::steady_clock::now();
        errno = 0;
        const int result = bounded.flock(second.get(), LOCK_EX);
        const int error = errno;
        EXPECT_EQ(result, -1);
        EXPECT_EQ(error, EWOULDBLOCK);
        const auto elapsed = std::chrono::steady_clock::now() - started;
        EXPECT_LT(elapsed, std::chrono::seconds {10});

        EXPECT_EQ(bounded.flock(first.get(), LOCK_UN), 0);
        EXPECT_EQ(bounded.flock(second.get(), LOCK_EX), 0);
    }
}

TEST(BoundedLockIo, RetriesEintrOnceAtTheDeadline)
{
    // Timeout 0, so the deadline has already come on the first answer. An EINTR there interrupted the
    // attempt instead of answering it, and earns exactly one more try. The budget turns an EINTR that
    // is retried without end into a failure instead of a hang.
    const auto run = [](const std::vector<int>& script, int& calls, int& error, int& sleeps)
    {
        TestClock clock;
        calls = 0;
        LockIo inner;
        inner.flock = [&](int, int operation)
        {
            EXPECT_EQ(operation, LOCK_EX | LOCK_NB);
            const std::size_t index = static_cast<std::size_t>(calls);
            ++calls;
            if (calls > 100)
            {
                ADD_FAILURE() << "EINTR was retried without end at the deadline";
                errno = ENOLCK;
                return -1;
            }
            const int next = index < script.size() ? script[index] : EINTR;
            if (next == 0)
            {
                return 0;
            }
            errno = next;
            return -1;
        };
        errno = 0;
        const int result = boundedLockIo(inner, sourceFor(clock), 0).flock(7, LOCK_EX);
        error = errno;
        sleeps = clock.sleeps;
        return result;
    };

    {
        int calls {0};
        int error {0};
        int sleeps {0};
        EXPECT_EQ(run({EINTR, 0}, calls, error, sleeps), 0);
        EXPECT_EQ(calls, 2) << "the interrupted try must be retried exactly once";
        EXPECT_EQ(sleeps, 0);
    }
    {
        int calls {0};
        int error {0};
        int sleeps {0};
        EXPECT_EQ(run({EINTR, EINTR}, calls, error, sleeps), -1);
        EXPECT_EQ(error, EWOULDBLOCK);
        EXPECT_EQ(calls, 2) << "only one extra try past the deadline";
        EXPECT_EQ(sleeps, 0);
    }
}

// ====================================================================== SharedDirLock ============

TEST(SharedDirLock, RequiresRootOwned0700)
{
    SKIP_UNLESS_ROOT();
    TempDir dir;

    {
        // A free directory with an empty LockIo: the default bounded wait, which never waits here.
        const auto path = makeLockDirectory(dir, "ca");
        const auto started = std::chrono::steady_clock::now();
        const SharedDirLock lock = lockDirectoryShared(path, LockIo {});
        EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds {2});
        EXPECT_EQ(lock.exitCode, 0) << lock.message;
        EXPECT_EQ(lock.error, 0);
        EXPECT_GE(lock.fd, 0);
        EXPECT_TRUE(lock.message.empty()) << lock.message;
        EXPECT_FALSE(exclusiveIsFree(path)) << "the shared lock must be held";
    }

    const auto expectRefused =
        [](const SharedDirLock& lock, const std::filesystem::path& path, const std::string& label)
    {
        EXPECT_EQ(lock.exitCode, 2) << label;
        EXPECT_EQ(lock.fd, -1) << label;
        EXPECT_NE(lock.error, 0) << label;
        EXPECT_NE(lock.message.find(path.string()), std::string::npos) << label << ": " << lock.message;
    };

    {
        const auto path = makeLockDirectory(dir, "group_readable");
        ASSERT_EQ(::chmod(path.c_str(), 0750), 0);
        const std::size_t descriptorsBefore = openDescriptorCount();
        const SharedDirLock lock = lockDirectoryShared(path, LockIo {});
        expectRefused(lock, path, "0750");
        EXPECT_EQ(openDescriptorCount(), descriptorsBefore) << "0750: a descriptor leaked";
        EXPECT_NE(lock.message.find("is not root's 0700 directory"), std::string::npos) << lock.message;
    }
    {
        const auto path = makeLockDirectory(dir, "foreign_owner");
        ASSERT_EQ(::chown(path.c_str(), 12345, 0), 0);
        const std::size_t descriptorsBefore = openDescriptorCount();
        const SharedDirLock lock = lockDirectoryShared(path, LockIo {});
        expectRefused(lock, path, "owner 12345");
        EXPECT_EQ(openDescriptorCount(), descriptorsBefore) << "owner 12345: a descriptor leaked";
        EXPECT_NE(lock.message.find("is not root's 0700 directory"), std::string::npos) << lock.message;
    }
    {
        const auto target = makeLockDirectory(dir, "real_ca");
        const auto path = dir.path() / "linked_ca";
        std::filesystem::create_directory_symlink(target, path);
        const std::size_t descriptorsBefore = openDescriptorCount();
        const SharedDirLock lock = lockDirectoryShared(path, LockIo {});
        expectRefused(lock, path, "symlink");
        EXPECT_EQ(openDescriptorCount(), descriptorsBefore) << "symlink: a descriptor leaked";
    }
    {
        const auto path = dir.path() / "absent";
        const std::size_t descriptorsBefore = openDescriptorCount();
        const SharedDirLock lock = lockDirectoryShared(path, LockIo {});
        expectRefused(lock, path, "absent");
        EXPECT_EQ(openDescriptorCount(), descriptorsBefore) << "absent: a descriptor leaked";
        EXPECT_EQ(lock.error, ENOENT);
        EXPECT_NE(lock.message.find("does not exist"), std::string::npos) << lock.message;
    }
}

TEST(SharedDirLock, SharedCoexistsExclusiveBlocks)
{
    SKIP_UNLESS_ROOT();
    TempDir dir;
    const auto path = makeLockDirectory(dir, "ca");

    // Two shared holders coexist; somebody else's exclusive request does not get in.
    {
        const SharedDirLock first = lockDirectoryShared(path, LockIo {});
        const SharedDirLock second = lockDirectoryShared(path, LockIo {});
        EXPECT_EQ(first.exitCode, 0) << first.message;
        EXPECT_EQ(second.exitCode, 0) << second.message;
        EXPECT_FALSE(exclusiveIsFree(path));
    }
    EXPECT_TRUE(exclusiveIsFree(path)) << "both shared locks must be released on destruction";

    // An exclusive holder (the resolver) with a zero wait: busy, retry.
    {
        const Fd holder {::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
        ASSERT_GE(holder.get(), 0);
        ASSERT_EQ(::flock(holder.get(), LOCK_EX), 0);

        const std::size_t descriptorsBefore = openDescriptorCount();
        const SharedDirLock lock = lockDirectoryShared(path, boundedLockIo(LockIo {}, TimeSource {}, 0));
        EXPECT_EQ(openDescriptorCount(), descriptorsBefore) << "busy: a descriptor leaked";
        EXPECT_EQ(lock.exitCode, 2);
        EXPECT_EQ(lock.fd, -1);
        EXPECT_EQ(lock.error, EWOULDBLOCK);
        EXPECT_NE(lock.message.find("is busy; retry"), std::string::npos) << lock.message;
        EXPECT_NE(lock.message.find(path.string()), std::string::npos) << lock.message;
    }

    // Any other flock() failure.
    {
        LockIo io;
        io.flock = [](int, int)
        {
            errno = ENOLCK;
            return -1;
        };
        const std::size_t descriptorsBefore = openDescriptorCount();
        const SharedDirLock lock = lockDirectoryShared(path, io);
        EXPECT_EQ(openDescriptorCount(), descriptorsBefore) << "flock fails: a descriptor leaked";
        EXPECT_EQ(lock.exitCode, 2);
        EXPECT_EQ(lock.fd, -1);
        EXPECT_EQ(lock.error, ENOLCK);
        EXPECT_NE(lock.message.find("cannot lock"), std::string::npos) << lock.message;
        EXPECT_NE(lock.message.find(path.string()), std::string::npos) << lock.message;
    }

    // Moving keeps the lock; the moved-from object holds nothing and releases nothing.
    {
        SharedDirLock original = lockDirectoryShared(path, LockIo {});
        ASSERT_EQ(original.exitCode, 0) << original.message;
        const int held = original.fd;
        {
            const SharedDirLock moved {std::move(original)};
            EXPECT_EQ(moved.fd, held);
            EXPECT_EQ(original.fd, -1); // NOLINT(bugprone-use-after-move): the moved-from state is the contract
            EXPECT_FALSE(exclusiveIsFree(path));
        }
        EXPECT_TRUE(exclusiveIsFree(path)) << "the moved-to lock releases on destruction";
    }
}
