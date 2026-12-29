/*
 * Wazuh shared UDS HTTP server library - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _WAZUH_UDS_TEST_PROBE_STREAM_HPP
#define _WAZUH_UDS_TEST_PROBE_STREAM_HPP

#include "connectionStream.hpp"

#include <asio.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace wazuh::uds_http::test
{
    /// What a Session asked its stream to do, as far as the tests tell the operations apart.
    enum class ProbeOperation
    {
        Read,      ///< A read into the session's request buffer.
        PeerWatch, ///< The one-byte read that watches the peer during a deferral.
        Interim,   ///< The write of an interim "100 Continue".
        Response   ///< The write of a final response.
    };

    inline const char* operationName(ProbeOperation operation)
    {
        switch (operation)
        {
            case ProbeOperation::Read: return "read";
            case ProbeOperation::PeerWatch: return "peer watch";
            case ProbeOperation::Interim: return "interim write";
            case ProbeOperation::Response: return "response write";
        }
        return "unknown";
    }

    /// One initiation, as the stream saw it when it was called.
    struct ProbeRecord
    {
        ProbeOperation operation {ProbeOperation::Read};
        /// The owner's identity: the object the shared_ptr points to.
        const void* owner {nullptr};
        /// The owner, observed without being kept alive.
        std::weak_ptr<void> watchedOwner;
        /// Whether the initiation ran on the session strand the stream was created with.
        bool onSessionStrand {false};
    };

    /**
     * @brief Everything a ProbeStream observed, shared with the test so it outlives the Session.
     *
     * Every member is safe to use from any thread: the Session calls in from its I/O threads while
     * the test reads from its own.
     */
    class ProbeLog
    {
    public:
        void record(ProbeRecord entry)
        {
            {
                std::lock_guard lock {m_mutex};
                m_records.push_back(std::move(entry));
            }
            m_changed.notify_all();
        }

        std::vector<ProbeRecord> records() const
        {
            std::lock_guard lock {m_mutex};
            return m_records;
        }

        /// Waits, at most @p timeout, until @p condition holds over the records so far.
        bool waitFor(const std::function<bool(const std::vector<ProbeRecord>&)>& condition,
                     std::chrono::milliseconds timeout)
        {
            std::unique_lock lock {m_mutex};
            return m_changed.wait_for(lock, timeout, [&] { return condition(m_records); });
        }

        /// Called from close(), which must not throw: a counter, no lock.
        void noteClose() noexcept
        {
            m_closes.fetch_add(1, std::memory_order_relaxed);
        }

        std::size_t closeCount() const noexcept
        {
            return m_closes.load(std::memory_order_relaxed);
        }

        /// From now on every write initiation throws instead of starting the write.
        void failWrites() noexcept
        {
            m_failWrites.store(true, std::memory_order_relaxed);
        }

        bool writesFail() const noexcept
        {
            return m_failWrites.load(std::memory_order_relaxed);
        }

        void noteWriteThrew() noexcept
        {
            m_writeThrew.store(true, std::memory_order_release);
        }

        bool writeThrew() const noexcept
        {
            return m_writeThrew.load(std::memory_order_acquire);
        }

    private:
        mutable std::mutex m_mutex;
        std::condition_variable m_changed;
        std::vector<ProbeRecord> m_records;
        std::atomic<std::size_t> m_closes {0};
        std::atomic<bool> m_failWrites {false};
        std::atomic<bool> m_writeThrew {false};
    };

    /**
     * @brief Wraps the stream a Session is given and records how the Session uses it.
     *
     * Each initiation is recorded, then forwarded unchanged to the wrapped stream: the owner is
     * observed through a weak_ptr and never retained here, so the lifetime the tests see is the one
     * the wrapped stream gives it. When the log says so, a write initiation throws instead.
     */
    class ProbeStream final : public wazuh::uds_http::detail::IConnectionStream
    {
    public:
        ProbeStream(std::unique_ptr<IConnectionStream> inner,
                    wazuh::uds_http::detail::SessionStrand strand,
                    std::shared_ptr<ProbeLog> log)
            : m_strand {std::move(strand)}
            , m_inner {std::move(inner)}
            , m_log {std::move(log)}
        {
        }

        void asyncReadSome(asio::mutable_buffer buffer,
                           std::shared_ptr<void> owner,
                           IoCallback callback,
                           void* context) override
        {
            note(buffer.size() == 1 ? ProbeOperation::PeerWatch : ProbeOperation::Read, owner);
            m_inner->asyncReadSome(buffer, std::move(owner), callback, context);
        }

        void asyncWrite(std::array<asio::const_buffer, 2> buffers,
                        std::shared_ptr<void> owner,
                        IoCallback callback,
                        void* context) override
        {
            static constexpr std::string_view INTERIM_STATUS {"HTTP/1.1 100 "};
            const auto& first = buffers[0];
            const std::string_view leading {static_cast<const char*>(first.data()),
                                            std::min(first.size(), INTERIM_STATUS.size())};
            note(leading == INTERIM_STATUS ? ProbeOperation::Interim : ProbeOperation::Response, owner);
            if (m_log->writesFail())
            {
                m_log->noteWriteThrew();
                throw std::runtime_error {"write initiation failed (test probe)"};
            }
            m_inner->asyncWrite(buffers, std::move(owner), callback, context);
        }

        void close() noexcept override
        {
            m_log->noteClose();
            m_inner->close();
        }

    private:
        void note(ProbeOperation operation, const std::shared_ptr<void>& owner)
        {
            m_log->record(ProbeRecord {operation, owner.get(), owner, m_strand.running_in_this_thread()});
        }

        wazuh::uds_http::detail::SessionStrand m_strand;
        std::unique_ptr<IConnectionStream> m_inner;
        std::shared_ptr<ProbeLog> m_log;
    };
} // namespace wazuh::uds_http::test

#endif // _WAZUH_UDS_TEST_PROBE_STREAM_HPP
