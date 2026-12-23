/*
 * Wazuh manager certs tool - test scaffolding shared by the CRL unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// Helpers shared by managerCertsCrlWrite_test.cpp, managerCertsRevoke_test.cpp,
// managerCertsFromMasterCrl_test.cpp and managerCertsCrlReport_test.cpp. Each test file pulls the
// names it needs in with a using-declaration. Fixtures that differ between the files (TempDir, for
// one) stay in the file that owns them.

#ifndef MANAGER_CERTS_TEST_SANDBOX_HPP
#define MANAGER_CERTS_TEST_SANDBOX_HPP

#include "manager_certs/commands.hpp"

#include <ca_bundle/ca_bundle.hpp>

#include <openssl/crypto.h>
#include <openssl/x509.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

namespace manager_certs::test_sandbox
{
    using manager_certs::TimeSource;

    /// A programmable clock: monotonic seconds only move when the code under test sleeps (or when a
    /// fake flock moves them), so a 30-second wait costs no real time.
    struct TestClock
    {
        std::time_t wall {0};
        std::int64_t monotonic {0};
        int sleeps {0};
        std::function<void(TestClock&)> onSleep {};
    };

    inline TimeSource sourceFor(TestClock& clock)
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

    inline std::string readFile(const std::filesystem::path& path)
    {
        std::ifstream file {path, std::ios::binary};
        std::ostringstream buffer;
        buffer << file.rdbuf();
        return buffer.str();
    }

    /// Writes @p content to @p path (replacing what was there, same inode when it existed) and sets
    /// its owner and mode.
    inline void
    writeFileAs(const std::filesystem::path& path, const std::string& content, uid_t owner, gid_t group, mode_t mode)
    {
        {
            std::ofstream file {path, std::ios::binary | std::ios::trunc};
            file << content;
            if (!file)
            {
                throw std::runtime_error("cannot write the fixture file " + path.string());
            }
        }
        if (::chown(path.c_str(), owner, group) != 0 || ::chmod(path.c_str(), mode) != 0)
        {
            throw std::runtime_error("cannot set the owner or mode of " + path.string());
        }
    }

    /// What a refusal must leave untouched: presence, bytes (or the link target), mtime and inode.
    struct FileState
    {
        bool exists {false};
        std::string bytes;
        std::int64_t mtimeSeconds {0};
        long mtimeNanoseconds {0};
        ino_t inode {0};

        bool operator==(const FileState& other) const
        {
            return exists == other.exists && bytes == other.bytes && mtimeSeconds == other.mtimeSeconds &&
                   mtimeNanoseconds == other.mtimeNanoseconds && inode == other.inode;
        }
    };

    inline FileState stateOf(const std::filesystem::path& path)
    {
        FileState state;
        struct stat attributes {};
        if (::lstat(path.c_str(), &attributes) != 0)
        {
            return state;
        }
        state.exists = true;
        state.mtimeSeconds = attributes.st_mtim.tv_sec;
        state.mtimeNanoseconds = attributes.st_mtim.tv_nsec;
        state.inode = attributes.st_ino;
        if (S_ISLNK(attributes.st_mode))
        {
            state.bytes = "symlink -> " + std::filesystem::read_symlink(path).string();
        }
        else
        {
            state.bytes = readFile(path);
        }
        return state;
    }

    /**
     * @brief A FIFO (root's 0640) at a path, and a watchdog for it: a reader that blocks opening
     *        it is released after 10 real seconds by a writer that opens and closes it, so a case
     *        whose code under test opens it without O_NONBLOCK fails in bounded time instead of
     *        hanging the suite.
     */
    class FifoWithWatchdog
    {
    public:
        explicit FifoWithWatchdog(std::filesystem::path path)
            : m_path {std::move(path)}
        {
            if (::mkfifo(m_path.c_str(), 0640) != 0)
            {
                throw std::runtime_error("cannot create the fixture FIFO " + m_path.string());
            }
            m_thread = std::thread {
                [this]()
                {
                    std::unique_lock<std::mutex> lock {m_mutex};
                    if (m_condition.wait_for(lock, std::chrono::seconds {10}, [this]() { return m_done; }))
                    {
                        return;
                    }
                    while (!m_done)
                    {
                        lock.unlock();
                        // Succeeds only while a reader has the FIFO open (ENXIO otherwise).
                        const int fd = ::open(m_path.c_str(), O_WRONLY | O_NONBLOCK | O_CLOEXEC);
                        if (fd >= 0)
                        {
                            m_released = true;
                            ::close(fd);
                        }
                        lock.lock();
                        m_condition.wait_for(lock, std::chrono::milliseconds {50}, [this]() { return m_done; });
                    }
                }};
        }
        FifoWithWatchdog(const FifoWithWatchdog&) = delete;
        FifoWithWatchdog& operator=(const FifoWithWatchdog&) = delete;
        ~FifoWithWatchdog()
        {
            stop();
        }

        /// Stops the watchdog; true when it found a reader to release: something was blocked
        /// opening the FIFO.
        bool stop()
        {
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                m_done = true;
            }
            m_condition.notify_all();
            if (m_thread.joinable())
            {
                m_thread.join();
            }
            return m_released;
        }

        /// Still a FIFO, with the inode it was created with.
        bool intact(ino_t inode) const
        {
            struct stat attributes {};
            return ::lstat(m_path.c_str(), &attributes) == 0 && S_ISFIFO(attributes.st_mode) &&
                   attributes.st_ino == inode;
        }

        ino_t inode() const
        {
            struct stat attributes {};
            return ::lstat(m_path.c_str(), &attributes) == 0 ? attributes.st_ino : 0;
        }

    private:
        std::filesystem::path m_path;
        std::mutex m_mutex;
        std::condition_variable m_condition;
        bool m_done {false};
        std::atomic<bool> m_released {false};
        std::thread m_thread;
    };

    inline std::string derOf(const X509_CRL* crl)
    {
        unsigned char* der = nullptr;
        const int length = i2d_X509_CRL(const_cast<X509_CRL*>(crl), &der);
        if (length <= 0)
        {
            return {};
        }
        std::string bytes(reinterpret_cast<const char*>(der), static_cast<std::size_t>(length));
        OPENSSL_free(der);
        return bytes;
    }

    /// The CRL of @p file whose issuer is @p ca (subject and key identifier), or null.
    inline const X509_CRL* crlOf(const ca_bundle::ParsedCrlFile& file, const X509* ca)
    {
        const ca_bundle::IssuerId wanted = ca_bundle::issuerIdOf(ca);
        for (const auto& crl : file.crls)
        {
            const auto issuer = ca_bundle::issuerIdOf(crl.get());
            if (issuer.has_value() && *issuer == wanted)
            {
                return crl.get();
            }
        }
        return nullptr;
    }

    inline ca_bundle::X509Ptr retain(const X509* certificate)
    {
        if (X509_up_ref(const_cast<X509*>(certificate)) != 1)
        {
            throw std::runtime_error("X509_up_ref failed");
        }
        return ca_bundle::X509Ptr {const_cast<X509*>(certificate)};
    }
} // namespace manager_certs::test_sandbox

#endif // MANAGER_CERTS_TEST_SANDBOX_HPP
