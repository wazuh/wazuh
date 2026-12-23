/*
 * Wazuh shared UDS HTTP server library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "asioUdsHttpServer.hpp"

#include "httpWire.hpp"
#include "loggerHelper.h"
#include "proc.hpp"
#include "requestParser.hpp"
#include "serverState.hpp"
#include "session.hpp"
#include "unixStream.hpp"
#include <uds_http_server/inFlightBudget.hpp>
#include <uds_http_server/logThrottle.hpp>
#include <uds_http_server/udsHttpServerFactory.hpp>

#include <asio.hpp>

#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    using stream_protocol = asio::local::stream_protocol;

    /**
     * @brief Fixed part of the per-request memory charge: llhttp state, timer, socket, strand, the
     *        Session object and the response buffers.
     *
     * The VARIABLE part -- the header map and the read buffer -- is derived from the configured limits
     * instead, by perRequestOverhead() below.
     */
    constexpr std::size_t SESSION_FIXED_OVERHEAD {4U * 1024U};

    /**
     * @brief Bytes charged to a request on top of its declared payload.
     *
     * Derived from the limits rather than a constant: per-connection state stays resident for the
     * WHOLE deferral, so the budget has to charge for it to be an honest proxy for memory when
     * hundreds of replies are outstanding -- and the dominant term, the header map, is bounded by
     * three CONFIGURABLE limits, so a constant would drift the moment an operator raised one.
     */
    std::size_t perRequestOverhead(const wazuh::uds_http::UdsHttpServerConfig& config)
    {
        const auto headBound = config.maxHeaderCount * (config.maxHeaderNameSize + config.maxHeaderValueSize);
        return headBound + config.bufferSize + SESSION_FIXED_OVERHEAD;
    }

    /*
     * The shutdown budget, split into named pieces.
     *
     * modulesd runs every module's stop() sequentially and the init script gives the WHOLE daemon
     * 30 s before SIGKILL (init/wazuh-server.sh, MAX_KILL_TRIES), so these have to add up to
     * comfortably less than that on their own: 2 + 10 + drainTimeoutSec (2 by default) + 5 + 2 = 21 s
     * worst case.
     */

    /// Waiting for closeAcceptor() to have run on the acceptor strand. Bounded because the strand is
    /// drained by the I/O threads, and a handler that never returns would otherwise hang stop()
    /// forever -- with the facade's lifecycle mutex held, inside modulesd's signal handler.
    constexpr auto ACCEPTOR_CLOSE_TIMEOUT = std::chrono::seconds {2};

    /// Waiting for in-flight dispatches to finish and pre-handler connections to clear.
    constexpr auto DISPATCH_DRAIN_TIMEOUT = std::chrono::seconds {10};

    /// Waiting for force-closed sessions to leave the registry.
    constexpr auto FORCE_CLOSE_TIMEOUT = std::chrono::seconds {5};

    /// How long stop() waits for the I/O threads to drain naturally before forcing the issue.
    constexpr auto THREAD_EXIT_GRACE = std::chrono::seconds {2};
} // namespace

namespace wazuh::uds_http
{
    using detail::errorResponse;
    using detail::makeUnixStream;
    using detail::Route;
    using detail::Runtime;
    using detail::serializeHead;
    using detail::ServerState;
    using detail::Session;

    namespace
    {
        /// Writes a canned response on a socket we are refusing to turn into a Session.
        ///
        /// Deliberately NOT bound to a per-connection strand, unlike Session's handlers: this socket
        /// belongs to no Session, nothing else ever touches it, and the one-shot write-then-close is
        /// already serialized by the acceptor strand it was accepted on.
        void writeAndClose(std::shared_ptr<ServerState> state,
                           std::shared_ptr<stream_protocol::socket> socket,
                           const HttpResponse& response)
        {
            auto payload =
                std::make_shared<std::string>(serializeHead(response, state->config.serverHeader) + response.body);
            asio::async_write(*socket,
                              asio::buffer(*payload),
                              [state = std::move(state), socket, payload](const std::error_code& ec, std::size_t)
                              {
                                  if (ec && ec != asio::error::operation_aborted)
                                  {
                                      if (const auto decision = state->writeErrorThrottle.record())
                                      {
                                          LOGFN_DEBUG1(state->log,
                                                       "Failed to write %llu response(s) %s (last: %s).",
                                                       static_cast<unsigned long long>(decision.total),
                                                       decision.period().c_str(),
                                                       ec.message().c_str());
                                      }
                                  }
                                  std::error_code ignore;
                                  socket->shutdown(stream_protocol::socket::shutdown_both, ignore);
                                  socket->close(ignore);
                              });
        }
    } // namespace

    struct AsioUdsHttpServer::Impl
    {
        enum class State
        {
            Idle,
            Running,
            Draining,
            Stopped
        };

        std::shared_ptr<Runtime> runtime {std::make_shared<Runtime>()};
        std::shared_ptr<ServerState> state {std::make_shared<ServerState>()};

        std::optional<asio::executor_work_guard<asio::io_context::executor_type>> work;
        std::vector<std::thread> threads;
        std::atomic<std::size_t> threadsExited {0};
        std::mutex threadMutex;
        std::condition_variable threadCv;

        std::optional<asio::strand<asio::io_context::executor_type>> acceptorStrand;
        std::optional<stream_protocol::acceptor> acceptor;

        std::atomic<State> lifecycle {State::Idle};
        std::string socketPath;
        /// Inode of the socket this server bound, so teardown never unlinks someone else's.
        ::ino_t boundInode {0};

        /**
         * @brief Serialises the shutdown phases against each other.
         *
         * The lifecycle CAS alone is not enough: the loser of the CAS in doStop() goes straight to
         * joinThreads() while the winner is still reading threads.size() and joinThreads() is
         * clear()ing the vector. The facade's stop() and this class's destructor can genuinely both
         * run -- stop() then ~AsioUdsHttpServer -- so that race is reachable, not theoretical.
         */
        std::mutex shutdownMutex;

        /// For the I/O-thread resume loop: a persistent throwing condition would otherwise emit one
        /// ERROR per queued handler, at CPU speed, multiplied by ioThreads. Lives here rather than in
        /// ServerState because the thread lambda captures the Impl.
        LogThrottle ioThreadResumeThrottle;

        /// Bind, permission and listen, in an order where any failure leaves nothing running.
        void bindAcceptor()
        {
            // Every consumer names its own socket. An empty path is not refused by bind(): Linux
            // autobinds an abstract address nobody can find, and the server would "start" unreachable.
            if (socketPath.empty())
            {
                throw std::runtime_error {"no socket path configured: the server needs a path to bind to"};
            }

            // sockaddr_un::sun_path is famously short and asio's own failure here is opaque, so the
            // limit is checked up front with a message that names both the path and the cap.
            constexpr std::size_t SUN_PATH_MAX {sizeof(::sockaddr_un::sun_path)};
            if (socketPath.size() >= SUN_PATH_MAX)
            {
                throw std::runtime_error {"the socket path '" + socketPath + "' is " +
                                          std::to_string(socketPath.size()) + " characters, which does not fit the " +
                                          std::to_string(SUN_PATH_MAX - 1) +
                                          "-character limit for Unix domain sockets"};
            }

            struct stat existing {};
            if (::stat(socketPath.c_str(), &existing) == 0)
            {
                if (!S_ISSOCK(existing.st_mode))
                {
                    // Deliberately stricter than cpp-httplib, which unlinks whatever is in the way: a
                    // typo in the configured path must not delete an operator's file.
                    throw std::runtime_error {"'" + socketPath +
                                              "' already exists and is not a socket; refusing to remove it"};
                }
                // A stale socket from an unclean shutdown. Without this, bind() would fail with
                // EADDRINUSE forever and the module would never come back. Logged: if the socket was
                // NOT stale (a second manager still serving on it), this line is the only trace of
                // the takeover on this side.
                LOGFN_INFO(state->log,
                           "Removing the existing socket at '%s' (a leftover from an unclean shutdown) before "
                           "binding.",
                           socketPath.c_str());
                ::unlink(socketPath.c_str());
            }

            // The parent directory is deliberately NOT created: the installer owns it, so a missing
            // one is an installation problem and must be loud rather than papered over.
            const stream_protocol::endpoint endpoint {socketPath};
            acceptor->open(endpoint.protocol());
            acceptor->bind(endpoint);
            acceptor->listen(asio::socket_base::max_listen_connections);

            // Mandatory, not belt-and-braces: bind() applies the umask, so the mode it leaves behind
            // is whatever the daemon's umask allows. Without this, remoted (a different user, same
            // group) can get EACCES on a socket that looks fine.
            if (::chmod(socketPath.c_str(), static_cast<::mode_t>(state->config.socketMode)) != 0)
            {
                LOGFN_WARN(state->log,
                           "Could not set mode %04o on '%s': %s. The peer may not be able to connect.",
                           state->config.socketMode,
                           socketPath.c_str(),
                           std::strerror(errno));
            }

            // Remembered so closeAcceptor() can tell OUR socket from one another process rebound at
            // the same path in the meantime, and unlink only its own.
            struct stat bound {};
            boundInode = (::stat(socketPath.c_str(), &bound) == 0) ? bound.st_ino : 0;
        }

        /**
         * @brief Arms one accept chain.
         *
         * There are `concurrentAccepts` of these outstanding at once, all on the acceptor strand.
         * Every one of them must keep re-arming itself for as long as the server is accepting: the
         * count of live chains is the server's capacity to notice new connections at all, and a chain
         * that returns without re-arming is gone until the module restarts.
         */
        void doAccept()
        {
            // Initiation and completion are both guarded: a throw anywhere in the chain would
            // otherwise escape to the I/O thread barrier and this chain would never re-arm --
            // with the default of 2 chains, two such events leave the socket bound, the process
            // healthy and the listener permanently deaf.
            try
            {
                acceptor->async_accept([this](const std::error_code& ec, stream_protocol::socket socket)
                                       { onAcceptCompleted(ec, std::move(socket)); });
            }
            // LCOV_EXCL_START -- initiating an accept throws only on allocation failure
            catch (const std::exception& e)
            {
                reportAcceptFailure(e.what());
                rearmAccept();
            }
            // LCOV_EXCL_STOP
        }

        void onAcceptCompleted(const std::error_code& ec, stream_protocol::socket socket)
        {
            try
            {
                if (ec)
                {
                    // operation_aborted is the normal path: stopAccepting() closed the acceptor.
                    // Checking `accepting` too covers the close racing ahead of the cancel.
                    if (ec == asio::error::operation_aborted || !state->accepting.load(std::memory_order_acquire))
                    {
                        return;
                    }

                    // Any OTHER error (EMFILE above all -- the descriptor budget is shared by all of
                    // modulesd) is transient and MUST NOT end the chain.
                    reportAcceptFailure(ec.message().c_str());
                    rearmAccept();
                    return;
                }

                onAccepted(std::move(socket));
                doAccept();
            }
            // LCOV_EXCL_START -- onAccepted() has its own barrier, so only its rollback path or the
            // re-arm itself can throw here, both allocation failures
            catch (const std::exception& e)
            {
                reportAcceptFailure(e.what());
                rearmAccept();
            }
            catch (...)
            {
                reportAcceptFailure("non-standard exception");
                rearmAccept();
            }
            // LCOV_EXCL_STOP
        }

        void reportAcceptFailure(const char* reason)
        {
            if (const auto decision = state->acceptErrorThrottle.record())
            {
                LOGFN_WARN(state->log,
                           "Failed to accept %llu %s connection(s) %s: %s. The "
                           "listener is still accepting; peers will retry.",
                           static_cast<unsigned long long>(decision.total),
                           state->config.serverName.c_str(),
                           decision.period().c_str(),
                           reason);
            }
        }

        /// Re-arms through the strand instead of recursing: on a persistent condition async_accept
        /// can complete immediately, and recursion would grow the stack. If even the post fails the
        /// chain is gone -- the throttled accept-failure line is the only trace.
        void rearmAccept() noexcept
        {
            try
            {
                asio::post(*acceptorStrand, [this]() { doAccept(); });
            }
            // LCOV_EXCL_START -- only a failed handler allocation inside asio::post throws here
            catch (...)
            {
            }
            // LCOV_EXCL_STOP
        }

        void onAccepted(stream_protocol::socket socket)
        {
            if (!state->accepting.load(std::memory_order_acquire))
            {
                std::error_code ignore;
                socket.close(ignore);
                return;
            }

            const auto live = state->liveSessions.fetch_add(1, std::memory_order_relaxed) + 1;
            if (live > state->config.maxConnections)
            {
                state->liveSessions.fetch_sub(1, std::memory_order_relaxed);
                state->connectionCapRejected.fetch_add(1, std::memory_order_relaxed);
                // A rollback is progress too: stop() waits on this counter, and without the wake it
                // sits out its whole window whenever the cap was hit as the server was going down.
                state->noteProgress();
                if (const auto decision = state->connectionCapThrottle.record())
                {
                    const auto& hint = state->config.connectionCapOptionHint;
                    LOGFN_WARN(state->log,
                               "Refused %llu connection(s) with 503 %s: the %zu-connection limit is "
                               "reached. Each deferred response holds one connection%s%s%s",
                               static_cast<unsigned long long>(decision.total),
                               decision.period().c_str(),
                               state->config.maxConnections,
                               hint.empty() ? "." : "; consider raising '",
                               hint.c_str(),
                               hint.empty() ? "" : "'.");
                }
                // An explicit status rather than a silent close, so the peer classifies this as
                // "server out of capacity" instead of a transport failure.
                writeAndClose(state,
                              std::make_shared<stream_protocol::socket>(std::move(socket)),
                              errorResponse(503, "Too many concurrent connections"));
                return;
            }

            // From here both counters are bumped, so every failure path has to put them back:
            // everything below can throw std::bad_alloc, and a leaked counter is permanent -- it
            // makes every later shutdown sit out its drain window.
            bool bumpedUndispatched {false};
            bool registered {false};
            std::uint64_t id {0};

            try
            {
                auto strand = asio::make_strand(runtime->ioc);
                auto stream = makeUnixStream(std::move(socket), strand);
                auto session = std::make_shared<Session>(runtime, state, std::move(strand), std::move(stream));

                state->undispatched.fetch_add(1, std::memory_order_relaxed);
                bumpedUndispatched = true;

                {
                    std::lock_guard<std::mutex> lock {state->registryMutex};
                    id = state->nextSessionId++;
                    session->setId(id);
                    state->sessions.emplace(id, session);
                }
                registered = true;

                // The posted body runs later, on the session's strand, outside this try: it needs its
                // own barrier, or a throw in armTimer/doRead leaves a registered session with no
                // timer and no read pending -- a permanent fd leak.
                asio::post(session->strand(),
                           [session, state = this->state]()
                           {
                               try
                               {
                                   session->start();
                               }
                               // LCOV_EXCL_START -- armTimer/doRead throw only on allocation failure
                               catch (...)
                               {
                                   if (const auto decision = state->sessionBringupThrottle.record())
                                   {
                                       LOGFN_ERROR(state->log,
                                                   "Could not bring up %llu accepted %s connection(s) "
                                                   "%s.",
                                                   static_cast<unsigned long long>(decision.total),
                                                   state->config.serverName.c_str(),
                                                   decision.period().c_str());
                                   }
                                   try
                                   {
                                       session->forceClose();
                                   }
                                   catch (...)
                                   {
                                   }
                               }
                               // LCOV_EXCL_STOP
                           });
            }
            catch (const std::exception& e)
            {
                reportBringupFailure(e.what());
                rollbackFailedAccept(bumpedUndispatched, registered, id);
            }
            catch (...)
            {
                reportBringupFailure("non-standard exception");
                rollbackFailedAccept(bumpedUndispatched, registered, id);
            }
        }

        // LCOV_EXCL_START -- both callees of the bad_alloc-only bring-up catches above
        /// Bring-up failures are resource exhaustion (bad_alloc), i.e. the same incident on every
        /// connection attempt while it lasts -- so they aggregate like accept failures do.
        void reportBringupFailure(const char* reason)
        {
            if (const auto decision = state->sessionBringupThrottle.record())
            {
                LOGFN_ERROR(state->log,
                            "Could not bring up %llu accepted %s connection(s) %s "
                            "(last: %s).",
                            static_cast<unsigned long long>(decision.total),
                            state->config.serverName.c_str(),
                            decision.period().c_str(),
                            reason);
            }
        }

        /// Undoes onAccepted()'s bookkeeping when bringing a connection up threw part-way, so the
        /// shutdown counters stay exact. Never throws: it runs from a catch block.
        void rollbackFailedAccept(bool bumpedUndispatched, bool registered, std::uint64_t id) noexcept
        {
            try
            {
                if (registered)
                {
                    std::lock_guard<std::mutex> lock {state->registryMutex};
                    state->sessions.erase(id);
                }
                if (bumpedUndispatched)
                {
                    state->undispatched.fetch_sub(1, std::memory_order_relaxed);
                }
                state->liveSessions.fetch_sub(1, std::memory_order_relaxed);
                state->noteProgress();
            }
            catch (...) // NOLINT(bugprone-empty-catch) -- nothing useful left to do on this path
            {
            }
        }
        // LCOV_EXCL_STOP

        /// Phase 1. See IUdsHttpServer::stopAccepting() for the guarantees this establishes.
        void doStopAccepting() noexcept
        {
            // The lock acquisition sits inside the barrier too: this is noexcept, so anything
            // escaping here -- however unlikely -- would be an instant terminate for all of modulesd.
            try
            {
                std::lock_guard<std::mutex> lock {shutdownMutex};
                doStopAcceptingLocked();
            }
            // LCOV_EXCL_START -- mutex::lock() failure is not stageable from a test
            catch (...)
            {
            }
            // LCOV_EXCL_STOP
        }

        /// Body of phase 1. Callers must hold shutdownMutex.
        void doStopAcceptingLocked() noexcept
        {
            auto expected = State::Running;
            if (!lifecycle.compare_exchange_strong(expected, State::Draining))
            {
                return; // Idle, already draining, or stopped.
            }

            try
            {
                state->accepting.store(false, std::memory_order_release);

                // P1.1: close the acceptor ON its strand, and WAIT for that to have happened.
                // Merely posting would leave "no new connection will be accepted" scheduled rather
                // than true, which a test can observe by connecting successfully afterwards.
                if (acceptorStrand && !threads.empty())
                {
                    // Bounded wait: this runs with the facade's lifecycle mutex held, inside
                    // modulesd's signal handler. The promise is a shared_ptr, not a local, so giving
                    // up on the wait cannot leave the queued lambda holding a dangling address.
                    auto closed = std::make_shared<std::promise<void>>();
                    auto done = closed->get_future();
                    asio::post(*acceptorStrand,
                               [this, closed]()
                               {
                                   closeAcceptor();
                                   closed->set_value();
                               });

                    if (done.wait_for(ACCEPTOR_CLOSE_TIMEOUT) != std::future_status::ready)
                    {
                        // Deliberately does NOT close the acceptor from this thread: it belongs to the
                        // strand, and racing the queued handler for it is worse than a socket that
                        // stays bound a moment longer. Phase 2 force-closes everything regardless.
                        LOGFN_ERROR(state->log,
                                    "The %s server's acceptor did not close within %lld s; a request "
                                    "handler is not returning. Continuing to shut down.",
                                    state->config.serverName.c_str(),
                                    static_cast<long long>(ACCEPTOR_CLOSE_TIMEOUT.count()));
                    }
                }
                else
                {
                    closeAcceptor();
                }

                // P1.2: connections that had not reached a handler get 503; those already dispatched
                // are left alone, because their response is still coming.
                std::vector<std::shared_ptr<Session>> snapshot;
                {
                    std::lock_guard<std::mutex> lock {state->registryMutex};
                    snapshot.reserve(state->sessions.size());
                    for (auto& [id, session] : state->sessions)
                    {
                        snapshot.push_back(session);
                    }
                }
                for (auto& session : snapshot)
                {
                    asio::post(session->strand(), [session]() { session->rejectForShutdown(); });
                }

                // P1.3: wait until nothing is mid-dispatch and nothing is still pre-handler. Both
                // counters are bounded by the file-descriptor limit and every path decrements them,
                // so this cannot hang -- but only while the I/O threads are running to drive it.
                if (!threads.empty())
                {
                    std::unique_lock<std::mutex> lock {state->progressMutex};
                    state->progressCv.wait_for(lock,
                                               DISPATCH_DRAIN_TIMEOUT,
                                               [this]
                                               {
                                                   return state->undispatched.load(std::memory_order_relaxed) == 0 &&
                                                          state->dispatchesRunning.load(std::memory_order_relaxed) == 0;
                                               });
                }

                const auto outstanding = state->liveSessions.load(std::memory_order_relaxed);
                const auto rejected = state->shutdownRejected.load(std::memory_order_relaxed);
                LOGFN_INFO(state->log,
                           "%s server is no longer accepting on '%s'; %zu deferred repl%s still "
                           "outstanding, %zu pre-handler connection(s) answered 503.",
                           state->config.serverName.c_str(),
                           socketPath.c_str(),
                           outstanding,
                           outstanding == 1 ? "y" : "ies",
                           rejected);
            }
            // LCOV_EXCL_START -- nothing in the body throws outside allocation failure
            catch (const std::exception& e)
            {
                // noexcept by contract. A swallowed exception here makes the "no handler will run
                // again" guarantee best-effort rather than unconditional, so the cause must be named.
                LOGFN_ERROR(state->log,
                            "An error occurred while the %s server stopped accepting: %s.",
                            state->config.serverName.c_str(),
                            e.what());
            }
            catch (...)
            {
                LOGFN_ERROR(state->log,
                            "An error occurred while the %s server stopped accepting.",
                            state->config.serverName.c_str());
            }
            // LCOV_EXCL_STOP
        }

        void closeAcceptor() noexcept
        {
            if (!acceptor)
            {
                return;
            }
            std::error_code ignore;
            acceptor->cancel(ignore);
            acceptor->close(ignore);

            // Only unlink the socket if the path still refers to the inode we bound. Between our bind
            // and this teardown another process can have unlinked ours and bound its own at the same
            // path (bindAcceptor() unlinks any stale socket it finds, so the reverse is possible too);
            // unlinking unconditionally would silently take down that server's listener.
            if (socketPath.empty() || boundInode == 0)
            {
                return;
            }
            struct stat current {};
            const auto statResult = ::stat(socketPath.c_str(), &current);
            if (statResult == 0 && current.st_ino == boundInode)
            {
                ::unlink(socketPath.c_str());
            }
            else
            {
                // Two managers fighting over the socket (double start, unclean upgrade) is a real
                // production incident and this is its only trace on this side.
                try
                {
                    LOGFN_WARN(state->log,
                               "Not unlinking '%s': %s since this server started.",
                               socketPath.c_str(),
                               statResult == 0 ? "another process has re-bound it" : "something removed it");
                }
                catch (...) // LCOV_EXCL_LINE -- this function is noexcept and log formatting allocates
                {
                }
            }
        }

        /// Phase 2. See IUdsHttpServer::stop() for the guarantees this establishes.
        void doStop() noexcept
        {
            try
            {
                doStopBody();
            }
            // LCOV_EXCL_START -- doStopBody() carries its own catches; only mutex::lock() is left
            catch (...)
            {
                // noexcept backstop: nothing may escape into the destructor / the signal handler.
            }
            // LCOV_EXCL_STOP
        }

        void doStopBody()
        {
            std::lock_guard<std::mutex> lock {shutdownMutex};

            doStopAcceptingLocked();

            auto expected = State::Draining;
            if (!lifecycle.compare_exchange_strong(expected, State::Stopped))
            {
                // Idle (never started) or already stopped.
                lifecycle.store(State::Stopped);
                joinThreads();
                return;
            }

            try
            {
                // P2.1: give the deferred replies their bounded window to land.
                if (!threads.empty())
                {
                    std::unique_lock<std::mutex> lock {state->progressMutex};
                    state->progressCv.wait_for(lock,
                                               std::chrono::seconds {state->config.drainTimeoutSec},
                                               [this]
                                               { return state->liveSessions.load(std::memory_order_relaxed) == 0; });
                }

                const auto stranded = state->liveSessions.load(std::memory_order_relaxed);
                if (stranded > 0)
                {
                    LOGFN_WARN(state->log,
                               "%zu %s request(s) had not been answered after %zu s; closing their "
                               "connections. The peer will see them fail rather than time out.",
                               stranded,
                               state->config.serverName.c_str(),
                               state->config.drainTimeoutSec);
                }

                // P2.2: force-close the remainder. Destroying every Session HERE, with the reactor
                // still alive, is invariant I2: it keeps ~socket/~steady_timer out of
                // ~io_context(), which would otherwise run them while the reactor's own services
                // are being torn down around them.
                forceCloseAll();

                // P2.3: release the work guard but do NOT stop the io_context. Every socket is
                // closed, so the pending completions fire with operation_aborted, the Sessions
                // release, the context runs dry and run() returns on its own -- which is what makes
                // the "no I/O object outlives the reactor" ordering hold.
                work.reset();

                if (!threads.empty())
                {
                    std::unique_lock<std::mutex> lock {threadMutex};
                    const auto drained = threadCv.wait_for(
                        lock, THREAD_EXIT_GRACE, [this] { return threadsExited.load() >= threads.size(); });

                    if (!drained)
                    {
                        // The fragile path, logged as such so it is never taken silently.
                        LOGFN_ERROR(state->log,
                                    "The %s server's I/O threads did not drain within %lld s; forcing the "
                                    "I/O context to stop.",
                                    state->config.serverName.c_str(),
                                    static_cast<long long>(THREAD_EXIT_GRACE.count()));
                        runtime->ioc.stop();
                    }
                }
            }
            // LCOV_EXCL_START -- nothing in the body throws outside allocation failure
            catch (const std::exception& e)
            {
                LOGFN_ERROR(state->log,
                            "An error occurred while the %s server stopped: %s.",
                            state->config.serverName.c_str(),
                            e.what());
                runtime->ioc.stop();
            }
            catch (...)
            {
                LOGFN_ERROR(
                    state->log, "An error occurred while the %s server stopped.", state->config.serverName.c_str());
                runtime->ioc.stop();
            }
            // LCOV_EXCL_STOP

            joinThreads();
            LOGFN_INFO(state->log, "%s server fully stopped.", state->config.serverName.c_str());
        }

        void forceCloseAll() noexcept
        {
            // Marked noexcept but it allocates and locks; a throw would bypass doStop()'s own catch
            // (the callee's noexcept wins) and terminate the daemon, so it carries its own barrier.
            try
            {
                std::vector<std::shared_ptr<Session>> snapshot;
                {
                    std::lock_guard<std::mutex> lock {state->registryMutex};
                    snapshot.reserve(state->sessions.size());
                    for (auto& [id, session] : state->sessions)
                    {
                        snapshot.push_back(session);
                    }
                }

                for (auto& session : snapshot)
                {
                    asio::post(session->strand(), [session]() { session->forceClose(); });
                }

                if (!threads.empty())
                {
                    std::unique_lock<std::mutex> lock {state->progressMutex};
                    state->progressCv.wait_for(lock,
                                               FORCE_CLOSE_TIMEOUT,
                                               [this]
                                               {
                                                   std::lock_guard<std::mutex> registryLock {state->registryMutex};
                                                   return state->sessions.empty();
                                               });
                }

                std::lock_guard<std::mutex> lock {state->registryMutex};
                state->sessions.clear();
            }
            // LCOV_EXCL_START -- only allocation/lock failure reaches this backstop
            catch (...)
            {
            }
            // LCOV_EXCL_STOP
        }

        void joinThreads() noexcept
        {
            for (auto& thread : threads)
            {
                try
                {
                    if (thread.joinable())
                    {
                        thread.join();
                    }
                }
                // LCOV_EXCL_START -- join() throws only for deadlock/invalid-handle programming
                // errors; there is no way to stage one without corrupting the thread object
                catch (...)
                {
                    // join() throwing (system_error) with the thread still joinable would terminate
                    // on ~thread; detaching is the only remaining way to make the handle droppable.
                    try
                    {
                        thread.detach();
                    }
                    catch (...)
                    {
                    }
                }
                // LCOV_EXCL_STOP
            }
            threads.clear();
        }
    };

    AsioUdsHttpServer::AsioUdsHttpServer()
        : m_impl {std::make_unique<Impl>()}
    {
    }

    AsioUdsHttpServer::~AsioUdsHttpServer()
    {
        m_impl->doStop();
    }

    void AsioUdsHttpServer::addRoute(Method method, const std::string& path, RouteHandler handler, RouteOptions options)
    {
        if (m_impl->lifecycle.load() != Impl::State::Idle)
        {
            throw std::logic_error {"routes must be registered before the server is started"};
        }
        auto occupancy = options.maxSessions != 0 ? std::make_shared<std::atomic<std::size_t>>(0) : nullptr;
        m_impl->state->routes.push_back(Route {method, path, std::move(handler), options, std::move(occupancy)});
    }

    void AsioUdsHttpServer::start(const UdsHttpServerConfig& config)
    {
        if (m_impl->lifecycle.load() != Impl::State::Idle)
        {
            throw std::logic_error {"the server is already started"};
        }

        m_impl->state->config = config;
        // From here on every diagnostic carries the consumer's identity, not the library default.
        m_impl->state->log = LogFn {m_impl->state->config.logTag};
        m_impl->socketPath = config.socketPath;

        {
            // Resolve the class-cap arithmetic once. The reservation may claim at most a quarter
            // of the connection cap (and nothing on tiny test-sized configs, where the quarter is
            // zero); Data's session cap then defaults to everything but that reservation, which is
            // the invariant the whole model rests on: the data plane ALONE can never drive
            // occupancy up to the accept-time cap.
            auto& cfg = m_impl->state->config;
            const auto reservedCeiling = cfg.maxConnections / 4;
            if (cfg.reservedControlConnections > reservedCeiling)
            {
                if (reservedCeiling > 0)
                {
                    LOGFN_WARN(m_impl->state->log,
                               "reserved control connections (%zu) exceed a quarter of the %zu-connection cap; "
                               "clamping to %zu.",
                               cfg.reservedControlConnections,
                               cfg.maxConnections,
                               reservedCeiling);
                }
                cfg.reservedControlConnections = reservedCeiling;
            }
            if (cfg.dataPolicy.maxSessions == 0)
            {
                cfg.dataPolicy.maxSessions = cfg.maxConnections - cfg.reservedControlConnections;
            }
        }

        m_impl->state->perRequestOverhead = perRequestOverhead(m_impl->state->config);

        if (m_impl->state->config.maxInFlightBytes > 0)
        {
            if (m_impl->state->config.maxBodySize != UdsHttpServerConfig::UNLIMITED_BODY_SIZE)
            {
                // Explicit body cap: a budget below one maximum-size body would reject every
                // request, so clamp it up and say so rather than silently serving nothing.
                const auto floorBytes = m_impl->state->config.maxBodySize + m_impl->state->perRequestOverhead;
                if (m_impl->state->config.maxInFlightBytes < floorBytes)
                {
                    LOGFN_WARN(m_impl->state->log,
                               "The in-flight byte budget (%zu) is below one maximum-size request (%zu); raising it, "
                               "otherwise every request would be rejected.",
                               m_impl->state->config.maxInFlightBytes,
                               floorBytes);
                    m_impl->state->config.maxInFlightBytes = floorBytes;
                }
            }
            else
            {
                // No body cap of its own (the default): the in-flight budget IS the effective
                // session limit. Feeding it to the parser turns "declares more than could EVER be
                // admitted" into a 413 at headers-complete -- a contract error the peer must fix by
                // splitting the session -- instead of an eternal 503 the peer would retry forever.
                constexpr std::size_t MIN_UNCAPPED_BODY {1024U * 1024U};
                if (m_impl->state->config.maxInFlightBytes < m_impl->state->perRequestOverhead + MIN_UNCAPPED_BODY)
                {
                    LOGFN_WARN(m_impl->state->log,
                               "The in-flight byte budget (%zu) cannot fit one request's fixed overhead (%zu) plus a "
                               "minimal body; raising it, otherwise every request would be rejected.",
                               m_impl->state->config.maxInFlightBytes,
                               m_impl->state->perRequestOverhead);
                    m_impl->state->config.maxInFlightBytes = m_impl->state->perRequestOverhead + MIN_UNCAPPED_BODY;
                }
                m_impl->state->config.maxBodySize =
                    m_impl->state->config.maxInFlightBytes - m_impl->state->perRequestOverhead;
            }
        }
        m_impl->state->budget = std::make_unique<InFlightBudget>(m_impl->state->config.maxInFlightBytes);

        m_impl->acceptorStrand.emplace(asio::make_strand(m_impl->runtime->ioc));
        m_impl->acceptor.emplace(*m_impl->acceptorStrand);

        // Throws on failure, before any thread exists, so a failed start leaves nothing running and
        // the caller's retry loop can simply try again.
        m_impl->bindAcceptor();

        m_impl->work.emplace(asio::make_work_guard(m_impl->runtime->ioc));
        m_impl->state->accepting.store(true, std::memory_order_release);
        m_impl->lifecycle.store(Impl::State::Running);

        const auto threadCount = m_impl->state->config.ioThreads > 0 ? m_impl->state->config.ioThreads
                                                                     : static_cast<std::size_t>(cpp_get_nproc());
        m_impl->threads.reserve(threadCount);
        for (std::size_t i = 0; i < threadCount; ++i)
        {
            m_impl->threads.emplace_back(
                [impl = m_impl.get()]
                {
                    // Re-enter run() after an exception instead of letting the thread die. Letting it
                    // die would silently shrink the reactor -- the server would keep answering, just
                    // more slowly, with nothing in the log tying the two together. Throttled: a
                    // condition that repeats fires once per queued handler, at CPU speed.
                    for (;;)
                    {
                        try
                        {
                            impl->runtime->ioc.run();
                            break;
                        }
                        // LCOV_EXCL_START -- every handler posted to the reactor carries its own
                        // barrier, so only an allocation failure inside asio itself lands here
                        catch (const std::exception& e)
                        {
                            if (const auto decision = impl->ioThreadResumeThrottle.record())
                            {
                                LOGFN_ERROR(impl->state->log,
                                            "The %s server's I/O threads caught %llu exception(s) "
                                            "%s and resumed (last: %s).",
                                            impl->state->config.serverName.c_str(),
                                            static_cast<unsigned long long>(decision.total),
                                            decision.period().c_str(),
                                            e.what());
                            }
                        }
                        catch (...)
                        {
                            if (const auto decision = impl->ioThreadResumeThrottle.record())
                            {
                                LOGFN_ERROR(impl->state->log,
                                            "The %s server's I/O threads caught %llu exception(s) "
                                            "%s and resumed (last: non-standard exception).",
                                            impl->state->config.serverName.c_str(),
                                            static_cast<unsigned long long>(decision.total),
                                            decision.period().c_str());
                            }
                        }
                        // LCOV_EXCL_STOP
                    }

                    impl->threadsExited.fetch_add(1);
                    try
                    {
                        std::lock_guard<std::mutex> lock {impl->threadMutex};
                    }
                    catch (...) // LCOV_EXCL_LINE -- mutex::lock() failure is not stageable from a test
                    {
                    }
                    impl->threadCv.notify_all();
                });
        }

        for (std::size_t i = 0; i < m_impl->state->config.concurrentAccepts; ++i)
        {
            asio::post(*m_impl->acceptorStrand, [impl = m_impl.get()]() { impl->doAccept(); });
        }

        // The one always-visible record of the effective transport configuration; the C shim only
        // reports it at debug level.
        LOGFN_INFO(m_impl->state->log,
                   "%s server bound to '%s' (mode %04o, %zu I/O thread(s), %zu concurrent accept(s), "
                   "max %zu connection(s), %zu reserved for control, %zu data session(s), %zu byte in-flight "
                   "budget, %zu byte body cap, %zu byte per-request "
                   "overhead; timeouts s: header=%zu body=%zu response=%zu write=%zu drain=%zu).",
                   m_impl->state->config.serverName.c_str(),
                   m_impl->socketPath.c_str(),
                   m_impl->state->config.socketMode,
                   threadCount,
                   m_impl->state->config.concurrentAccepts,
                   m_impl->state->config.maxConnections,
                   m_impl->state->config.reservedControlConnections,
                   m_impl->state->config.dataPolicy.maxSessions,
                   m_impl->state->config.maxInFlightBytes,
                   m_impl->state->config.maxBodySize,
                   m_impl->state->perRequestOverhead,
                   m_impl->state->config.headerTimeoutSec,
                   m_impl->state->config.bodyTimeoutSec,
                   m_impl->state->config.responseTimeoutSec,
                   m_impl->state->config.writeTimeoutSec,
                   m_impl->state->config.drainTimeoutSec);
    }

    void AsioUdsHttpServer::stopAccepting() noexcept
    {
        m_impl->doStopAccepting();
    }

    void AsioUdsHttpServer::stop() noexcept
    {
        m_impl->doStop();
    }

    TransportDiagnostics AsioUdsHttpServer::diagnostics() const noexcept
    {
        TransportDiagnostics snapshot;
        const auto& state = *m_impl->state;
        if (state.budget && state.budget->enabled())
        {
            snapshot.budgetAvailableBytes = state.budget->availableBytes();
            snapshot.budgetInFlightBytes = state.budget->maxBytes() - snapshot.budgetAvailableBytes;
            snapshot.budgetInFlightCount = state.budget->inFlightCount();
        }
        snapshot.liveSessions = state.liveSessions.load(std::memory_order_relaxed);
        for (std::size_t i = 0; i < ROUTE_CLASS_COUNT; ++i)
        {
            snapshot.sessionsByClass[i] = state.classSessions[i].load(std::memory_order_relaxed);
        }
        snapshot.rejectedBudgetExhausted = state.budgetRejected.load(std::memory_order_relaxed);
        snapshot.rejectedSessionCap = state.sessionCapRejected.load(std::memory_order_relaxed);
        snapshot.rejectedConnectionCap = state.connectionCapRejected.load(std::memory_order_relaxed);
        snapshot.rejectedShutdown = state.shutdownRejected.load(std::memory_order_relaxed);
        snapshot.rejectedNoResponse = state.noResponseRejected.load(std::memory_order_relaxed);
        snapshot.rejectedTooLarge = state.tooLargeRejected.load(std::memory_order_relaxed);
        return snapshot;
    }

    std::unique_ptr<IUdsHttpServer> makeUdsHttpServer()
    {
        return std::make_unique<AsioUdsHttpServer>();
    }

} // namespace wazuh::uds_http