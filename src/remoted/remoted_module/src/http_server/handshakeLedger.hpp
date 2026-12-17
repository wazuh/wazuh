/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_HTTP_HANDSHAKE_LEDGER_HPP
#define _REMOTED_HTTP_HANDSHAKE_LEDGER_HPP

/**
 * @file handshakeLedger.hpp
 * @brief Which connections of the public listener hold a slot, which of them are still in the TLS
 *        handshake, and from where (issue #6883).
 *
 * WHY THIS EXISTS. RESTinio takes one of max_parallel_connections' slots when it accepts a socket,
 * and arms its first timer only once the TLS handshake has succeeded. A peer that connects and
 * sends nothing therefore held its slot forever, and 256 of them locked every agent out. The
 * handshake deadline (guardedTlsSocket.hpp) closes such a socket; this ledger is what makes the rest
 * of the defence possible:
 *
 * - The per-source cap. One address may have at most `maxPerSource` connections IN THE HANDSHAKE at
 *   once. A deadline alone only turns "hold forever" into "reconnect every few seconds", which one
 *   host can do as cheaply. Only connections still in the handshake are counted: an honest one
 *   leaves that state in milliseconds, so a fleet behind one NAT or L4 balancer address -- which
 *   shares ALL its established connections -- almost never has many there at once.
 * - The connection level. RESTinio's state listener reports `accepted` only AFTER a successful
 *   handshake, but `closed` for every connection it closes, including the ones whose handshake
 *   failed. Counting those two notices against each other underflowed on every failed handshake
 *   (a port scan, plain HTTP, a rejected client certificate) and never saw a stalled one at all.
 *   Here a connection is counted from the moment its handshake starts -- when it already holds its
 *   slot -- until RESTinio's closed notice for its id.
 *
 * Each handshake is released through the Share that beginHandshake() returned for it, never through
 * the connection id: a share releases its own handshake once, whatever happened to the id. Two
 * connections that ever shared an id -- RESTinio's own connection factory could give two connections
 * created at the same moment the same one -- each count against their address and each give their
 * unit back. Keyed by id, the second handshake used to keep one slot of its address until remoted
 * restarted. The transport now also replaces that factory with one that takes its ids from
 * connectionIdSource.hpp, so the ids that drive the connection level are distinct for every connection
 * of a server run. They restart with a new server, which is why start() calls reset(): no notice of the
 * previous run can arrive once it has stopped, because stop() joins the I/O threads first.
 *
 * MAKING ROOM. A limit that only refuses is held by whoever got there first. So the ledger also knows,
 * for every connection, when it was accepted, whether a request on it ever carried a valid bearer, and
 * how to close it (a handle the transport registers). When a new connection finds a limit reached, the
 * oldest connection that never authenticated is closed to make room -- but only one that has been open
 * for EVICTION_MIN_AGE or more: an honest connection authenticates well inside that time, so many agents
 * connecting at once never close each other, and with nothing old enough the limit behaves as it always
 * did. Two limits work this way:
 *
 * - The per-source cap: the source's oldest handshake is closed and the newcomer admitted.
 * - The connection ceiling (max_parallel_connections): connections that have not authenticated may hold
 *   half of it, and when they hold more, or every slot is taken, the oldest of them is closed. RESTinio
 *   stops accepting at the ceiling, so this is decided by the connection that takes a slot -- and,
 *   when nothing was old enough then, again a moment later (makeRoom()): with every slot taken no
 *   further connection would come to ask.
 *
 * Thread safety: every method may be called from any thread; one mutex guards the tables. The cost is
 * one lock per connection event, plus one per request that authenticated (markAuthenticated()).
 *
 * Deliberately RESTinio- and asio-free, so it is unit-tested without a socket.
 */

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace remoted::http
{
    /// Point-in-time view of the ledger; all zeros when nothing was ever counted.
    struct HandshakeLedgerSnapshot
    {
        std::size_t open {0};                     ///< Connections holding a slot (handshake started, not closed).
        std::size_t handshaking {0};              ///< Of those, how many have not finished the TLS handshake.
        std::uint64_t timeoutsTotal {0};          ///< Handshakes closed by the deadline (cumulative).
        std::uint64_t rejectedPerSourceTotal {0}; ///< Connections refused by the per-source cap (cumulative).
        std::size_t unauthenticated {0};          ///< Open connections no request has authenticated on.
        std::uint64_t evictedPerSourceTotal {0};  ///< Handshakes closed to admit another of their source.
        /// Connections that never authenticated, closed to make room under the ceiling (cumulative).
        std::uint64_t evictedUnauthenticatedTotal {0};
    };

    class HandshakeLedger final
    {
    public:
        /**
         * @brief One handshake in progress, counted against its address until released.
         *
         * Move-only. release() gives the handshake's unit back, once; the destructor does it if
         * nobody did. An empty share (default-constructed, refused, released or moved from) releases
         * nothing. The ledger must outlive its shares. Not thread-safe on its own: one owner at a time.
         */
        class Share final
        {
        public:
            Share() noexcept = default;
            Share(Share&& other) noexcept;
            Share& operator=(Share&& other) noexcept;
            Share(const Share&) = delete;
            Share& operator=(const Share&) = delete;
            ~Share();

            /// Whether this share still holds a handshake.
            explicit operator bool() const noexcept
            {
                return m_ledger != nullptr;
            }

            /// The handshake ended, successfully or not. A second call is a no-op.
            void release() noexcept;

        private:
            friend class HandshakeLedger;
            Share(HandshakeLedger& ledger, std::uint64_t ticket) noexcept;

            HandshakeLedger* m_ledger {nullptr};
            std::uint64_t m_ticket {0};
        };

        using TimePoint = std::chrono::steady_clock::time_point;
        /// Where the ledger reads the time from; tests inject their own.
        using Clock = std::function<TimePoint()>;
        /// Closes one connection. Called without the ledger's mutex held, from any thread; it must
        /// not block and must tolerate the connection being gone already.
        using CloseHandle = std::function<void()>;

        /// A connection younger than this is never closed to make room for another.
        static constexpr std::chrono::seconds EVICTION_MIN_AGE {1};
        /// How many connections one accept may close under the ceiling.
        static constexpr std::size_t MAX_EVICTIONS_PER_ACCEPT {4};
        /// The shortest wait before the ceiling is looked at again.
        static constexpr std::chrono::milliseconds MIN_RECHECK_DELAY {100};

        /// What making room under the ceiling came to.
        struct Room
        {
            /// The connections closed to make room. The caller invokes each handle, once.
            std::vector<CloseHandle> evicted;
            /// Not zero when the ceiling is still exceeded and the oldest connection that could be
            /// closed is too young, or is the newcomer itself: the caller calls makeRoom() after this long. Asked of
            /// one caller at a time; reset() forgets a call that never came.
            std::chrono::milliseconds recheckAfter {0};
        };

        /// What admit() decided for a new connection.
        struct Admission : Room
        {
            /// The share of the handshake; empty when the connection was refused (see beginHandshake()).
            Share share;
        };

        HandshakeLedger() = default;
        /// @param clock Replaces std::chrono::steady_clock (tests).
        explicit HandshakeLedger(Clock clock);

        /**
         * @brief Sets the per-source cap on connections in the handshake. 0 disables it.
         *
         * Takes effect for the handshakes that start afterwards; the ones in progress keep counting.
         */
        void setMaxPerSource(std::size_t maxPerSource);

        /**
         * @brief Sets the connection ceiling the open connections are held against. 0 disables it.
         *
         * Connections that have not authenticated may hold half of it (at least one slot).
         */
        void setMaxConnections(std::size_t maxConnections);

        /**
         * @brief Forgets every connection (the counters are kept). Called when a new server run starts.
         *
         * A share taken before the reset releases nothing afterwards.
         */
        void reset();

        /**
         * @brief A connection started its TLS handshake.
         *
         * The connection is counted as open whatever the answer: it holds a slot until it closes.
         *
         * @param connectionId RESTinio's id of the connection.
         * @param source       The peer address, as text. Empty when it could not be read (the peer is
         *                     already gone); such a connection is never refused.
         * @return The share of this handshake, which the caller keeps until the handshake ends. Empty
         *         when the source already has the maximum number of handshakes in progress: the caller
         *         must close the connection, which is then NOT counted as handshaking.
         */
        [[nodiscard]] Share beginHandshake(std::uint64_t connectionId, const std::string& source);

        /**
         * @brief beginHandshake() for a connection that can be closed, making room when a limit is reached.
         *
         * @param close How to close this connection, kept until it authenticates or closes. A
         *              connection registered without one is never chosen.
         * @return The share, as beginHandshake() returns it, and the handles of the connections that
         *         were chosen to be closed: the source's oldest handshake when its cap was reached,
         *         and the oldest connections that never authenticated when they exceed their half of
         *         the ceiling or every slot is taken. Only connections open for EVICTION_MIN_AGE are
         *         chosen; with none, the cap refuses the newcomer and the ceiling does nothing.
         */
        [[nodiscard]] Admission admit(std::uint64_t connectionId, const std::string& source, CloseHandle close);

        /**
         * @brief Looks at the ceiling again, with no new connection: closes every connection that never
         *        authenticated, oldest first, while they exceed their half or every slot is taken.
         */
        [[nodiscard]] Room makeRoom();

        /**
         * @brief A request on the connection carried a valid bearer: it is never closed to make room.
         *
         * Unknown ids and repeated calls are no-ops.
         */
        void markAuthenticated(std::uint64_t connectionId);

        /// The deadline closed a handshake.
        void recordTimeout();

        /**
         * @brief The deadline is closing this connection's handshake: it is counted, and the connection
         *        is not chosen to make room afterwards. One that was already chosen stays counted as
         *        that, and is not counted here.
         */
        void recordTimeout(std::uint64_t connectionId);

        /**
         * @brief The connection closed. Uncounts it, and releases its handshake if it closed in the
         *        middle of it; a second call, or a call for a connection that never began a handshake,
         *        is a no-op.
         */
        void closed(std::uint64_t connectionId);

        HandshakeLedgerSnapshot snapshot() const;

    private:
        struct Entry
        {
            std::uint64_t ticket {0}; ///< The connection's handshake while it may be in progress; 0 when none.
            std::uint64_t order {0};  ///< Position in m_unauthenticated; 0 when it is not there.
            TimePoint acceptedAt {};
            CloseHandle close;    ///< Empty once taken, and for a connection that cannot be closed.
            bool closing {false}; ///< Refused, or chosen to be closed: its slot is about to be free.
        };

        struct Handshake
        {
            std::string source;
            std::uint64_t connectionId {0};
        };

        using Connections = std::unordered_map<std::uint64_t, Entry>;

        TimePoint now() const;
        /// Caller holds m_mutex. Whether the connection may be closed to make room at `at`.
        bool evictable(const Entry& entry, TimePoint at) const;
        /// Caller holds m_mutex. Takes the connection's handle and counts it as closing.
        CloseHandle evictLocked(Entry& entry);
        /// Caller holds m_mutex. Closes the oldest unauthenticated connections, `limit` at most, while
        /// they exceed their share or every slot is taken. `newcomer`, when not null, is never chosen.
        void makeRoomLocked(const std::uint64_t* newcomer, TimePoint at, std::size_t limit, Room& room);

        /// Caller holds m_mutex. Gives the handshake's unit back if it is still in progress.
        void releaseLocked(std::uint64_t ticket);

        /// Called by Share.
        void release(std::uint64_t ticket);

        mutable std::mutex m_mutex;
        Clock m_clock;
        std::size_t m_maxPerSource {0};
        std::size_t m_maxConnections {0};
        std::size_t m_maxUnauthenticated {0};
        /// Every open connection, by RESTinio id.
        Connections m_connections;
        /// Every handshake in progress, by ticket, with its source. Tickets are never reused, not even
        /// across reset(), so a share can only ever release the handshake it was taken for.
        std::unordered_map<std::uint64_t, Handshake> m_handshakes;
        /// The handshakes in progress of each source, oldest first (tickets grow with time).
        std::unordered_map<std::string, std::set<std::uint64_t>> m_perSource;
        /// The open connections that never authenticated and are not closing, oldest first, by order.
        std::map<std::uint64_t, std::uint64_t> m_unauthenticated;
        std::size_t m_closing {0};     ///< Entries with `closing` set.
        bool m_recheckPending {false}; ///< A caller was asked to call makeRoom() and has not yet.
        std::uint64_t m_nextTicket {1};
        std::uint64_t m_nextOrder {1};
        std::uint64_t m_evictedPerSourceTotal {0};
        std::uint64_t m_evictedUnauthenticatedTotal {0};
        std::uint64_t m_timeoutsTotal {0};
        std::uint64_t m_rejectedPerSourceTotal {0};
    };
} // namespace remoted::http

#endif // _REMOTED_HTTP_HANDSHAKE_LEDGER_HPP
