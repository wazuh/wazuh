/*
 * Wazuh shared UDS HTTP server library - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/*
 * The contract of the stream a Session does its I/O through, pinned on the Unix implementation:
 * every completion runs on the session strand the stream was made with -- never on the executor of
 * the accepted socket, which is the acceptor's strand -- with the error code and the byte count
 * exactly as the transport reported them; the owner handed to an initiation lives exactly as long as
 * the operation; a write puts both buffers on the wire, in order; close() aborts what is pending.
 *
 * Each case builds what the server builds: one io_context, an "acceptor" strand the accepted socket
 * is created on, and a distinct session strand the stream is made with. Every initiation runs inside
 * a job posted to the session strand, and the callback records, from inside, which strand it runs on.
 * Every wait is bounded: a case that does not see its event records the failure first and then
 * rescues itself (closes the peer, stops and joins its threads).
 */

#include "connectionStream.hpp"
#include "unixStream.hpp"

#include <asio.hpp>

#include <gtest/gtest.h>

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

using wazuh::uds_http::detail::IConnectionStream;
using wazuh::uds_http::detail::makeUnixStream;
using wazuh::uds_http::detail::SessionStrand;

namespace
{
    using stream_protocol = asio::local::stream_protocol;

    constexpr auto WAIT_TIMEOUT = std::chrono::seconds {5};

    /// Requested as the send buffer of the writing end where a write must stay pending; the kernel
    /// rounds it up, still far below every payload written against it. (On a Unix socket the reader's
    /// receive buffer does not bound what the writer can queue, so only this end is set.)
    constexpr int SMALL_SOCKET_BUFFER {4096};

    constexpr std::size_t MIB {1024U * 1024U};

    /// @p size bytes whose value depends on the position, so a reordered or shifted byte shows.
    std::string pattern(std::size_t size, std::size_t seed)
    {
        std::string bytes(size, '\0');
        for (std::size_t i = 0; i < size; ++i)
        {
            bytes[i] = static_cast<char>((i * 31U + i / 251U + seed) & 0xFFU);
        }
        return bytes;
    }

    /// What one completion saw, recorded from inside the callback.
    struct Completion
    {
        std::error_code ec;
        std::size_t bytes {0};
        bool onSessionStrand {false};
        bool onAcceptorStrand {false};
        bool initiationReturned {false};
        bool ownerAlive {false};
        bool sigpipePending {false};
    };

    /**
     * @brief The context handed to the stream with one initiation; its callback records each completion.
     *
     * Holds the strands by address only: a case may destroy them before it reads what was recorded.
     */
    class Observer
    {
    public:
        Observer(const SessionStrand& sessionStrand, const SessionStrand& acceptorStrand)
            : m_sessionStrand {&sessionStrand}
            , m_acceptorStrand {&acceptorStrand}
        {
        }

        /// The IoCallback given to the stream, with the Observer as its context.
        static void onComplete(void* context, const std::error_code& ec, std::size_t bytes)
        {
            static_cast<Observer*>(context)->record(ec, bytes);
        }

        /// Observes @p owner without keeping it alive; call it before the initiation.
        void watchOwner(const std::shared_ptr<void>& owner)
        {
            std::lock_guard lock {m_mutex};
            m_owner = owner;
        }

        void markInitiationReturned()
        {
            set(m_initiationReturned);
        }

        void markOwnerReleased()
        {
            set(m_ownerReleased);
        }

        bool waitInitiationReturned()
        {
            return waitUntil([this] { return m_initiationReturned; });
        }

        bool waitOwnerReleased()
        {
            return waitUntil([this] { return m_ownerReleased; });
        }

        bool waitCompletions(std::size_t count)
        {
            return waitUntil([this, count] { return m_completions.size() >= count; });
        }

        std::size_t completionCount() const
        {
            std::lock_guard lock {m_mutex};
            return m_completions.size();
        }

        std::vector<Completion> completions() const
        {
            std::lock_guard lock {m_mutex};
            return m_completions;
        }

    private:
        void record(const std::error_code& ec, std::size_t bytes)
        {
            Completion completion;
            completion.ec = ec;
            completion.bytes = bytes;
            completion.onSessionStrand = m_sessionStrand->running_in_this_thread();
            completion.onAcceptorStrand = m_acceptorStrand->running_in_this_thread();
            sigset_t pending;
            sigemptyset(&pending);
            completion.sigpipePending = ::sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1;
            {
                std::lock_guard lock {m_mutex};
                completion.initiationReturned = m_initiationReturned;
                completion.ownerAlive = !m_owner.expired();
                m_completions.push_back(completion);
            }
            m_changed.notify_all();
        }

        void set(bool& flag)
        {
            {
                std::lock_guard lock {m_mutex};
                flag = true;
            }
            m_changed.notify_all();
        }

        template<typename Predicate>
        bool waitUntil(Predicate predicate)
        {
            std::unique_lock lock {m_mutex};
            return m_changed.wait_for(lock, WAIT_TIMEOUT, predicate);
        }

        const SessionStrand* m_sessionStrand;
        const SessionStrand* m_acceptorStrand;
        mutable std::mutex m_mutex;
        std::condition_variable m_changed;
        std::weak_ptr<void> m_owner;
        bool m_initiationReturned {false};
        bool m_ownerReleased {false};
        std::vector<Completion> m_completions;
    };

    /// I/O threads running one io_context, with a bounded wait for them to run out of work.
    class IoThreads
    {
    public:
        explicit IoThreads(asio::io_context& ioc)
            : m_ioc {ioc}
        {
        }

        ~IoThreads()
        {
            stopAndJoin();
        }

        IoThreads(const IoThreads&) = delete;
        IoThreads& operator=(const IoThreads&) = delete;

        /// @p blockSigpipe blocks SIGPIPE in the new threads, so one raised by a write they make stays
        /// pending where a completion can see it, instead of killing the process.
        void start(std::size_t count, bool blockSigpipe = false)
        {
            m_work.emplace(asio::make_work_guard(m_ioc));
            for (std::size_t i = 0; i < count; ++i)
            {
                m_threads.emplace_back(
                    [this, blockSigpipe]
                    {
                        sigset_t sigpipe;
                        sigemptyset(&sigpipe);
                        sigaddset(&sigpipe, SIGPIPE);
                        if (blockSigpipe)
                        {
                            ::pthread_sigmask(SIG_BLOCK, &sigpipe, nullptr);
                        }
                        m_ioc.run();
                        if (blockSigpipe)
                        {
                            // Take back a SIGPIPE sent to this thread, so it is never delivered anywhere.
                            const timespec immediately {0, 0};
                            while (::sigtimedwait(&sigpipe, nullptr, &immediately) == SIGPIPE)
                            {
                            }
                        }
                        {
                            std::lock_guard lock {m_mutex};
                            ++m_exited;
                        }
                        m_exitedChanged.notify_all();
                    });
            }
        }

        /// Lets the threads run out of work and joins them; false, without joining, when one is
        /// still running after the bound.
        bool drain()
        {
            m_work.reset();
            {
                std::unique_lock lock {m_mutex};
                if (!m_exitedChanged.wait_for(lock, WAIT_TIMEOUT, [this] { return m_exited == m_threads.size(); }))
                {
                    return false;
                }
            }
            join();
            return true;
        }

        void stopAndJoin()
        {
            m_work.reset();
            m_ioc.stop();
            join();
        }

    private:
        void join()
        {
            for (auto& thread : m_threads)
            {
                thread.join();
            }
            m_threads.clear();
            std::lock_guard lock {m_mutex};
            m_exited = 0;
        }

        asio::io_context& m_ioc;
        std::optional<asio::executor_work_guard<asio::io_context::executor_type>> m_work;
        std::vector<std::thread> m_threads;
        std::mutex m_mutex;
        std::condition_variable m_exitedChanged;
        std::size_t m_exited {0};
    };

    bool sendAll(int fd, const std::string& bytes)
    {
        std::size_t sent {0};
        while (sent < bytes.size())
        {
            const auto n = ::send(fd, bytes.data() + sent, bytes.size() - sent, MSG_NOSIGNAL);
            if (n < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                return false;
            }
            sent += static_cast<std::size_t>(n);
        }
        return true;
    }

    /**
     * @brief Reads until @p expected bytes arrived, the bound passed, or the writer is done and
     *        nothing more is queued.
     *
     * @p writerDone is asked before each poll: once the write completed, every byte it wrote is
     * already queued here, so a non-blocking drain from then on reads exactly what was written.
     */
    std::string receive(int fd, std::size_t expected, const std::function<bool()>& writerDone)
    {
        std::string received;
        std::vector<char> chunk(64U * 1024U);
        const auto deadline = std::chrono::steady_clock::now() + WAIT_TIMEOUT;
        while (received.size() < expected && std::chrono::steady_clock::now() < deadline)
        {
            const bool done = writerDone && writerDone();
            pollfd entry {fd, POLLIN, 0};
            const auto ready = ::poll(&entry, 1, done ? 0 : 10);
            if (ready > 0)
            {
                const auto n = ::recv(fd, chunk.data(), chunk.size(), MSG_DONTWAIT);
                if (n > 0)
                {
                    received.append(chunk.data(), static_cast<std::size_t>(n));
                    continue;
                }
                if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
                {
                    break;
                }
                continue;
            }
            if (ready == 0 && done)
            {
                break;
            }
        }
        return received;
    }

    /// Whether the peer reads EOF within the bound; bytes before it are discarded.
    bool readsEof(int fd)
    {
        std::array<char, 4096> chunk {};
        const auto deadline = std::chrono::steady_clock::now() + WAIT_TIMEOUT;
        for (;;)
        {
            const auto remaining =
                std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            if (remaining.count() <= 0)
            {
                return false;
            }
            pollfd entry {fd, POLLIN, 0};
            if (::poll(&entry, 1, static_cast<int>(remaining.count())) <= 0)
            {
                continue;
            }
            const auto n = ::recv(fd, chunk.data(), chunk.size(), MSG_DONTWAIT);
            if (n == 0)
            {
                return true;
            }
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            {
                return false;
            }
        }
    }

    /// Reads to EOF within the bound and counts what arrived before it; false when EOF never came.
    bool countToEof(int fd, std::size_t& count)
    {
        std::vector<char> chunk(64U * 1024U);
        const auto deadline = std::chrono::steady_clock::now() + WAIT_TIMEOUT;
        for (;;)
        {
            const auto remaining =
                std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            if (remaining.count() <= 0)
            {
                return false;
            }
            pollfd entry {fd, POLLIN, 0};
            if (::poll(&entry, 1, static_cast<int>(remaining.count())) <= 0)
            {
                continue;
            }
            const auto n = ::recv(fd, chunk.data(), chunk.size(), MSG_DONTWAIT);
            if (n == 0)
            {
                return true;
            }
            if (n > 0)
            {
                count += static_cast<std::size_t>(n);
            }
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            {
                return false;
            }
        }
    }

    /// Whether nothing at all is queued for the peer to read right now.
    bool nothingQueued(int fd)
    {
        char byte {0};
        const auto n = ::recv(fd, &byte, 1, MSG_DONTWAIT | MSG_PEEK);
        return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
    }
} // namespace

class UnixStreamTest : public ::testing::Test
{
protected:
    void TearDown() override
    {
        rescue();
        m_stream.reset();
        m_partial.reset();
    }

    /// Connects the pair: the server end on the acceptor strand, as an accepted socket is, and the
    /// stream made over it with the session strand.
    void connect(bool smallBuffers = false)
    {
        stream_protocol::socket accepted {m_acceptorStrand};
        asio::local::connect_pair(accepted, m_peer);
        if (smallBuffers)
        {
            accepted.set_option(asio::socket_base::send_buffer_size {SMALL_SOCKET_BUFFER});
        }
        m_stream = makeUnixStream(std::move(accepted), m_sessionStrand);
    }

    template<typename Job>
    void onSessionStrand(Job&& job)
    {
        asio::post(m_sessionStrand, std::forward<Job>(job));
    }

    /// Owned by the fixture so a completion a rescue still runs never reaches a destroyed one.
    Observer& observer()
    {
        return *m_observers.emplace_back(std::make_unique<Observer>(m_sessionStrand, m_acceptorStrand));
    }

    std::vector<char>& buffer(std::size_t size)
    {
        return m_buffers.emplace_back(size, '\0');
    }

    const std::string& payload(std::string bytes)
    {
        return m_payloads.emplace_back(std::move(bytes));
    }

    int peerFd()
    {
        return m_peer.native_handle();
    }

    void closePeer()
    {
        std::error_code ignore;
        m_peer.close(ignore);
    }

    /// After waiting for @p what: drains the threads when it happened, rescues when it did not.
    void settle(bool happened, const char* what)
    {
        if (!happened)
        {
            ADD_FAILURE() << what << " did not happen within " << WAIT_TIMEOUT.count() << " s";
            rescue();
            return;
        }
        if (!m_threads.drain())
        {
            ADD_FAILURE() << "the I/O threads still had work " << WAIT_TIMEOUT.count() << " s after " << what;
            rescue();
        }
    }

    /// The peer leaves, so a read still pending completes; whatever still runs after the bound is stopped.
    void rescue()
    {
        closePeer();
        if (!m_threads.drain())
        {
            m_threads.stopAndJoin();
        }
    }

    // Declared first, destroyed last: no strand, socket or pending handler below outlives it.
    asio::io_context m_ioc;
    SessionStrand m_acceptorStrand {asio::make_strand(m_ioc)};
    SessionStrand m_sessionStrand {asio::make_strand(m_ioc)};
    stream_protocol::socket m_peer {m_ioc};
    std::deque<std::unique_ptr<Observer>> m_observers;
    std::deque<std::vector<char>> m_buffers;
    std::deque<std::string> m_payloads;
    std::unique_ptr<IConnectionStream> m_stream;
    /// A second stream a case makes over a pair of its own. Owned here, as m_stream is, so a job
    /// still queued when the case gives up never finds it destroyed.
    std::unique_ptr<IConnectionStream> m_partial;
    IoThreads m_threads {m_ioc};
};

TEST_F(UnixStreamTest, CompletesOnTheSessionStrandWhenDataIsAlreadyThere)
{
    connect();
    ASSERT_TRUE(sendAll(peerFd(), "x"));
    auto& seen = observer();
    auto& into = buffer(16);
    m_threads.start(2);

    onSessionStrand(
        [this, &seen, &into]
        {
            m_stream->asyncReadSome(asio::buffer(into), std::make_shared<int>(0), &Observer::onComplete, &seen);
            seen.markInitiationReturned();
        });

    settle(seen.waitCompletions(1), "the read completion");

    const auto completions = seen.completions();
    ASSERT_EQ(1U, completions.size()) << "one initiation, one callback";
    const auto& read = completions.front();
    EXPECT_FALSE(read.ec) << read.ec.message();
    EXPECT_EQ(1U, read.bytes);
    EXPECT_EQ('x', into[0]);
    EXPECT_TRUE(read.onSessionStrand) << "the callback must run on the strand the stream was made with";
    EXPECT_FALSE(read.onAcceptorStrand) << "the callback must not run on the accepted socket's executor";
    EXPECT_TRUE(read.initiationReturned) << "data already queued must not complete inside the initiation";
}

TEST_F(UnixStreamTest, CompletesOnTheSessionStrandWhenDataArrivesLater)
{
    connect();
    auto& seen = observer();
    auto& into = buffer(16);
    m_threads.start(2);

    onSessionStrand(
        [this, &seen, &into]
        {
            m_stream->asyncReadSome(asio::buffer(into), std::make_shared<int>(0), &Observer::onComplete, &seen);
            seen.markInitiationReturned();
        });
    EXPECT_TRUE(seen.waitInitiationReturned()) << "the initiating job never ran";
    EXPECT_TRUE(sendAll(peerFd(), "y"));

    settle(seen.waitCompletions(1), "the read completion");

    const auto completions = seen.completions();
    ASSERT_EQ(1U, completions.size()) << "one initiation, one callback";
    const auto& read = completions.front();
    EXPECT_FALSE(read.ec) << read.ec.message();
    EXPECT_EQ(1U, read.bytes);
    EXPECT_EQ('y', into[0]);
    EXPECT_TRUE(read.onSessionStrand) << "the callback must run on the strand the stream was made with";
    EXPECT_FALSE(read.onAcceptorStrand) << "the callback must not run on the accepted socket's executor";
    EXPECT_TRUE(read.initiationReturned);
}

TEST_F(UnixStreamTest, WritesBothBuffersInOrderAndForwardsTheByteCount)
{
    connect(true);
    const auto& head = payload(pattern(200, 1));
    const auto& body = payload(pattern(MIB, 2));
    const auto& alone = payload(pattern(200, 3));
    auto& both = observer();
    auto& headOnly = observer();
    m_threads.start(2);

    // Both buffers; the peer starts reading only once the initiation returned, so the write is
    // still in progress when it does.
    onSessionStrand(
        [this, &both, &head, &body]
        {
            m_stream->asyncWrite(
                {asio::buffer(head), asio::buffer(body)}, std::make_shared<int>(0), &Observer::onComplete, &both);
            both.markInitiationReturned();
        });
    EXPECT_TRUE(both.waitInitiationReturned()) << "the initiating job never ran";
    const auto received = receive(peerFd(), head.size() + body.size(), [&both] { return both.completionCount() > 0; });
    if (!both.waitCompletions(1))
    {
        settle(false, "the two-buffer write completion");
        return;
    }

    // An empty second buffer: the first alone reaches the peer.
    onSessionStrand(
        [this, &headOnly, &alone]
        {
            m_stream->asyncWrite({asio::buffer(alone), asio::const_buffer {}},
                                 std::make_shared<int>(0),
                                 &Observer::onComplete,
                                 &headOnly);
            headOnly.markInitiationReturned();
        });
    const auto receivedAlone = receive(peerFd(), alone.size(), [&headOnly] { return headOnly.completionCount() > 0; });
    settle(headOnly.waitCompletions(1), "the one-buffer write completion");
    EXPECT_TRUE(nothingQueued(peerFd())) << "nothing may follow the first buffer when the second is empty";

    EXPECT_EQ(head.size() + body.size(), received.size());
    EXPECT_TRUE(received == head + body) << "the peer must receive the first buffer, then the second, byte for byte";
    EXPECT_TRUE(receivedAlone == alone) << "received " << receivedAlone.size() << " bytes";

    const auto twoBuffers = both.completions();
    ASSERT_EQ(1U, twoBuffers.size()) << "one initiation, one callback";
    EXPECT_FALSE(twoBuffers.front().ec) << twoBuffers.front().ec.message();
    EXPECT_EQ(head.size() + body.size(), twoBuffers.front().bytes) << "the byte count is the sum of both buffers";
    EXPECT_TRUE(twoBuffers.front().onSessionStrand);
    EXPECT_FALSE(twoBuffers.front().onAcceptorStrand);
    EXPECT_TRUE(twoBuffers.front().initiationReturned) << "a write must not complete inside its initiation";

    const auto oneBuffer = headOnly.completions();
    ASSERT_EQ(1U, oneBuffer.size()) << "one initiation, one callback";
    EXPECT_FALSE(oneBuffer.front().ec) << oneBuffer.front().ec.message();
    EXPECT_EQ(alone.size(), oneBuffer.front().bytes);
    EXPECT_TRUE(oneBuffer.front().onSessionStrand);
    EXPECT_FALSE(oneBuffer.front().onAcceptorStrand);
    EXPECT_TRUE(oneBuffer.front().initiationReturned)
        << "a write the socket takes at once must not complete inside its initiation either";
}

TEST_F(UnixStreamTest, KeepsTheOwnerUntilThePendingReadCompletes)
{
    connect();
    auto& seen = observer();
    auto& into = buffer(16);
    auto owner = std::make_shared<int>(0);
    const std::weak_ptr<int> watched = owner;
    seen.watchOwner(owner);
    m_threads.start(2);

    onSessionStrand(
        [this, &seen, &into, owner = std::move(owner)]() mutable
        {
            m_stream->asyncReadSome(asio::buffer(into), owner, &Observer::onComplete, &seen);
            seen.markInitiationReturned();
            owner.reset(); // the last reference outside the stream
            seen.markOwnerReleased();
        });
    EXPECT_TRUE(seen.waitOwnerReleased()) << "the initiating job never ran";

    // The peer has sent nothing, so the read is pending; this thread runs no handler.
    EXPECT_FALSE(watched.expired()) << "a pending read must keep its owner alive";
    EXPECT_EQ(0U, seen.completionCount());

    EXPECT_TRUE(sendAll(peerFd(), "z"));
    settle(seen.waitCompletions(1), "the read completion");

    const auto completions = seen.completions();
    ASSERT_EQ(1U, completions.size());
    EXPECT_FALSE(completions.front().ec) << completions.front().ec.message();
    EXPECT_TRUE(completions.front().ownerAlive) << "the owner must still be alive inside the callback";
    EXPECT_TRUE(watched.expired()) << "once the completion ran and the threads are joined, nothing may hold the owner";
}

TEST_F(UnixStreamTest, KeepsTheOwnerUntilAHeldWriteCompletes)
{
    connect(true);
    const auto& data = payload(pattern(4U * MIB, 5));
    auto& seen = observer();
    auto owner = std::make_shared<int>(0);
    const std::weak_ptr<int> watched = owner;
    seen.watchOwner(owner);
    m_threads.start(2);

    onSessionStrand(
        [this, &seen, &data, owner = std::move(owner)]() mutable
        {
            m_stream->asyncWrite({asio::buffer(data), asio::const_buffer {}}, owner, &Observer::onComplete, &seen);
            seen.markInitiationReturned();
            owner.reset(); // the last reference outside the stream
            seen.markOwnerReleased();
        });
    EXPECT_TRUE(seen.waitOwnerReleased()) << "the initiating job never ran";

    // The peer reads nothing yet and the send buffer is a few KiB, so the write is held.
    EXPECT_FALSE(watched.expired()) << "a held write must keep its owner alive";
    EXPECT_EQ(0U, seen.completionCount());

    const auto received = receive(peerFd(), data.size(), [&seen] { return seen.completionCount() > 0; });
    settle(seen.waitCompletions(1), "the write completion");

    EXPECT_EQ(data.size(), received.size());
    const auto completions = seen.completions();
    ASSERT_EQ(1U, completions.size());
    EXPECT_FALSE(completions.front().ec) << completions.front().ec.message();
    EXPECT_EQ(data.size(), completions.front().bytes);
    EXPECT_TRUE(completions.front().ownerAlive) << "the owner must still be alive inside the callback";
    EXPECT_TRUE(watched.expired()) << "once the completion ran and the threads are joined, nothing may hold the owner";
}

TEST_F(UnixStreamTest, CloseAbortsAReadThatIsStillPending)
{
    connect();
    auto& seen = observer();
    auto& into = buffer(16);
    std::atomic<bool> secondCloseWasHarmless {false};
    m_threads.start(1);

    onSessionStrand(
        [this, &seen, &into, &secondCloseWasHarmless]
        {
            m_stream->asyncReadSome(asio::buffer(into), std::make_shared<int>(0), &Observer::onComplete, &seen);
            m_stream->close();

            // Descriptors opened now may reuse the number close() released: a second close() that
            // still acted on its old descriptor would close one of these.
            int fds[2] {-1, -1};
            const bool opened = ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0;
            m_stream->close();
            secondCloseWasHarmless = opened && ::fcntl(fds[0], F_GETFD) != -1 && ::fcntl(fds[1], F_GETFD) != -1;
            if (opened)
            {
                ::close(fds[0]);
                ::close(fds[1]);
            }
            seen.markInitiationReturned();
        });

    EXPECT_TRUE(readsEof(peerFd())) << "close() must shut the connection down: the peer reads EOF";
    settle(seen.waitCompletions(1), "the aborted read's completion");

    const auto completions = seen.completions();
    ASSERT_EQ(1U, completions.size()) << "one initiation, one callback, whatever close() did";
    EXPECT_EQ(asio::error::operation_aborted, completions.front().ec) << completions.front().ec.message();
    EXPECT_EQ(0U, completions.front().bytes);
    EXPECT_TRUE(completions.front().onSessionStrand);
    EXPECT_TRUE(secondCloseWasHarmless) << "a second close() must not touch any descriptor";
}

TEST_F(UnixStreamTest, ForwardsEofAndAWriteErrorUntranslated)
{
    connect();
    auto& readSeen = observer();
    auto& writeSeen = observer();
    auto& into = buffer(16);
    const auto& data = payload(pattern(MIB, 6));
    // One thread, with SIGPIPE blocked: every write is made from it, so a SIGPIPE the write raised
    // would stay pending there, visible to the callback that runs on it.
    m_threads.start(1, true);

    // A write that fails after part of it went out, on a pair of its own: the send buffer is a few
    // KiB, the peer takes a prefix and stops, and the stream is closed with the rest still unsent.
    // What the callback reports must be what the peer can read, not zero because there is an error.
    {
        auto& partialSeen = observer();
        stream_protocol::socket accepted {m_acceptorStrand};
        stream_protocol::socket reader {m_ioc};
        asio::local::connect_pair(accepted, reader);
        accepted.set_option(asio::socket_base::send_buffer_size {SMALL_SOCKET_BUFFER});
        m_partial = makeUnixStream(std::move(accepted), m_sessionStrand);

        onSessionStrand(
            [this, &partialSeen, &data]
            {
                m_partial->asyncWrite({asio::buffer(data), asio::const_buffer {}},
                                      std::make_shared<int>(0),
                                      &Observer::onComplete,
                                      &partialSeen);
                partialSeen.markInitiationReturned();
            });
        const auto prefix = receive(reader.native_handle(), 1024U, nullptr);
        EXPECT_GE(prefix.size(), 1024U) << "the write never started";
        EXPECT_EQ(0U, partialSeen.completionCount()) << "the write must still be held when the stream closes";

        onSessionStrand([this] { m_partial->close(); });
        std::size_t delivered {prefix.size()};
        EXPECT_TRUE(countToEof(reader.native_handle(), delivered)) << "the peer never read EOF";
        EXPECT_TRUE(partialSeen.waitCompletions(1)) << "the closed write never completed";

        const auto partials = partialSeen.completions();
        ASSERT_EQ(1U, partials.size());
        EXPECT_TRUE(partials.front().ec == asio::error::operation_aborted ||
                    partials.front().ec == asio::error::bad_descriptor)
            << partials.front().ec.message();
        EXPECT_GT(partials.front().bytes, 0U);
        EXPECT_LT(partials.front().bytes, data.size());
        EXPECT_EQ(delivered, partials.front().bytes) << "a failed write must report the bytes it did transfer";
        EXPECT_TRUE(partials.front().onSessionStrand);
    }

    closePeer();

    onSessionStrand(
        [this, &readSeen, &into]
        {
            m_stream->asyncReadSome(asio::buffer(into), std::make_shared<int>(0), &Observer::onComplete, &readSeen);
            readSeen.markInitiationReturned();
        });
    if (!readSeen.waitCompletions(1))
    {
        settle(false, "the read completion");
        return;
    }

    onSessionStrand(
        [this, &writeSeen, &data]
        {
            m_stream->asyncWrite({asio::buffer(data), asio::const_buffer {}},
                                 std::make_shared<int>(0),
                                 &Observer::onComplete,
                                 &writeSeen);
            writeSeen.markInitiationReturned();
        });
    settle(writeSeen.waitCompletions(1), "the write completion");

    const auto reads = readSeen.completions();
    ASSERT_EQ(1U, reads.size());
    EXPECT_EQ(asio::error::eof, reads.front().ec) << reads.front().ec.message();
    EXPECT_EQ(0U, reads.front().bytes);
    EXPECT_TRUE(reads.front().onSessionStrand);

    const auto writes = writeSeen.completions();
    ASSERT_EQ(1U, writes.size());
    const auto& write = writes.front();
    EXPECT_TRUE(write.ec == asio::error::broken_pipe || write.ec == asio::error::connection_reset)
        << write.ec.message();
    EXPECT_TRUE(write.onSessionStrand);
    EXPECT_FALSE(write.sigpipePending) << "a write to a departed peer must not raise SIGPIPE";
}

TEST_F(UnixStreamTest, StoppingKeepsAndDestroyingDropsAPendingOperation)
{
    // A context of its own, so the case decides when it stops and when it is destroyed.
    auto ioc = std::make_unique<asio::io_context>();
    auto acceptorStrand = std::make_unique<SessionStrand>(asio::make_strand(*ioc));
    auto sessionStrand = std::make_unique<SessionStrand>(asio::make_strand(*ioc));
    auto peer = std::make_unique<stream_protocol::socket>(*ioc);
    std::unique_ptr<IConnectionStream> stream;
    {
        stream_protocol::socket accepted {*acceptorStrand};
        asio::local::connect_pair(accepted, *peer);
        stream = makeUnixStream(std::move(accepted), *sessionStrand);
    }
    Observer seen {*sessionStrand, *acceptorStrand};
    std::array<char, 16> into {};
    auto owner = std::make_shared<int>(0);
    const std::weak_ptr<int> watched = owner;
    seen.watchOwner(owner);

    auto work =
        std::make_unique<asio::executor_work_guard<asio::io_context::executor_type>>(asio::make_work_guard(*ioc));
    std::thread runner {[&ioc] { ioc->run(); }};
    asio::post(*sessionStrand,
               [&stream, &seen, &into, owner = std::move(owner)]() mutable
               {
                   stream->asyncReadSome(asio::buffer(into), owner, &Observer::onComplete, &seen);
                   owner.reset();
                   seen.markOwnerReleased();
               });
    EXPECT_TRUE(seen.waitOwnerReleased()) << "the initiating job never ran";

    // With no data from the peer the read would not complete anyway, so the count below only sets
    // the scene. What this case pins is the owner: still held after stop(), which destroys nothing,
    // and released -- with the completion dropped unrun -- once the stream and the context are destroyed.
    ioc->stop();
    runner.join();
    EXPECT_EQ(0U, seen.completionCount()) << "stopping the context must not run the pending completion";
    EXPECT_FALSE(watched.expired()) << "a context that is only stopped still holds the operation and its owner";

    work.reset();
    stream.reset();
    sessionStrand.reset();
    acceptorStrand.reset();
    peer.reset();
    ioc.reset();

    EXPECT_EQ(0U, seen.completionCount()) << "destroying the context must drop the completion without running it";
    EXPECT_TRUE(watched.expired()) << "the dropped operation must release its owner";
}
