/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "handshakeLedger.hpp"

#include <algorithm>
#include <chrono>
#include <utility>

namespace remoted::http
{
    HandshakeLedger::Share::Share(HandshakeLedger& ledger, const std::uint64_t ticket) noexcept
        : m_ledger {&ledger}
        , m_ticket {ticket}
    {
    }

    HandshakeLedger::Share::Share(Share&& other) noexcept
        : m_ledger {std::exchange(other.m_ledger, nullptr)}
        , m_ticket {std::exchange(other.m_ticket, 0)}
    {
    }

    HandshakeLedger::Share& HandshakeLedger::Share::operator=(Share&& other) noexcept
    {
        if (this != &other)
        {
            release();
            m_ledger = std::exchange(other.m_ledger, nullptr);
            m_ticket = std::exchange(other.m_ticket, 0);
        }
        return *this;
    }

    HandshakeLedger::Share::~Share()
    {
        release();
    }

    void HandshakeLedger::Share::release() noexcept
    {
        if (m_ledger != nullptr)
        {
            std::exchange(m_ledger, nullptr)->release(m_ticket);
        }
    }

    HandshakeLedger::HandshakeLedger(Clock clock)
        : m_clock {std::move(clock)}
    {
    }

    HandshakeLedger::TimePoint HandshakeLedger::now() const
    {
        return m_clock ? m_clock() : std::chrono::steady_clock::now();
    }

    void HandshakeLedger::setMaxPerSource(const std::size_t maxPerSource)
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        m_maxPerSource = maxPerSource;
    }

    void HandshakeLedger::setMaxConnections(const std::size_t maxConnections)
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        m_maxConnections = maxConnections;
        m_maxUnauthenticated = maxConnections == 0 ? 0 : std::max<std::size_t>(1, maxConnections / 2);
    }

    void HandshakeLedger::reset()
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        m_connections.clear();
        m_handshakes.clear();
        m_perSource.clear();
        m_unauthenticated.clear();
        m_closing = 0;
        m_recheckPending = false;
    }

    HandshakeLedger::Share HandshakeLedger::beginHandshake(const std::uint64_t connectionId, const std::string& source)
    {
        // No handle, so this connection is never chosen; nothing is closed for it either unless
        // other connections registered one.
        auto admission = admit(connectionId, source, CloseHandle {});
        for (const auto& close : admission.evicted)
        {
            close();
        }
        return std::move(admission.share);
    }

    bool HandshakeLedger::evictable(const Entry& entry, const TimePoint at) const
    {
        return entry.close && !entry.closing && at - entry.acceptedAt >= EVICTION_MIN_AGE;
    }

    HandshakeLedger::CloseHandle HandshakeLedger::evictLocked(Entry& entry)
    {
        entry.closing = true;
        ++m_closing;
        if (entry.order != 0)
        {
            m_unauthenticated.erase(entry.order);
            entry.order = 0;
        }
        // Its handshake, if one is still in progress, stops counting against its address now: the
        // connection is on its way out, and its share finds nothing left to release.
        releaseLocked(entry.ticket);
        return std::exchange(entry.close, CloseHandle {});
    }

    void HandshakeLedger::makeRoomLocked(const std::uint64_t* newcomer,
                                         const TimePoint at,
                                         const std::size_t limit,
                                         Room& room)
    {
        for (std::size_t closed = 0; closed < limit; ++closed)
        {
            const bool overShare = m_maxUnauthenticated != 0 && m_unauthenticated.size() > m_maxUnauthenticated;
            // Connections already on their way out do not count: their slots are about to be free.
            const bool full = m_maxConnections != 0 && m_connections.size() - m_closing >= m_maxConnections;
            if (!overShare && !full)
            {
                return;
            }

            // Oldest first: when the oldest one that can be closed is too young, so is every other.
            auto candidate = m_connections.end();
            bool newcomerCanBeClosed = false;
            for (const auto& [order, id] : m_unauthenticated)
            {
                const auto it = m_connections.find(id);
                if (it == m_connections.end() || !it->second.close)
                {
                    continue;
                }
                if (newcomer != nullptr && id == *newcomer)
                {
                    newcomerCanBeClosed = true;
                    continue;
                }
                candidate = it;
                break;
            }
            if (candidate == m_connections.end())
            {
                // Only agents' connections are open, and perhaps the newcomer. The newcomer is never
                // closed by its own accept, but it is the one that took the last slot: unless it
                // authenticates it is looked at once it is old enough, by a caller asked to.
                if (newcomerCanBeClosed && !m_recheckPending)
                {
                    m_recheckPending = true;
                    room.recheckAfter = std::chrono::duration_cast<std::chrono::milliseconds>(EVICTION_MIN_AGE);
                }
                return;
            }
            if (!evictable(candidate->second, at))
            {
                // Too young now. With every slot taken no accept will come to look again, so one
                // caller is asked to.
                if (!m_recheckPending)
                {
                    m_recheckPending = true;
                    const auto age = at - candidate->second.acceptedAt;
                    room.recheckAfter = std::max(MIN_RECHECK_DELAY,
                                                 std::chrono::ceil<std::chrono::milliseconds>(EVICTION_MIN_AGE - age));
                }
                return;
            }

            room.evicted.push_back(evictLocked(candidate->second));
            ++m_evictedUnauthenticatedTotal;
        }
    }

    HandshakeLedger::Room HandshakeLedger::makeRoom()
    {
        Room room;
        std::lock_guard<std::mutex> lock {m_mutex};
        m_recheckPending = false;
        makeRoomLocked(nullptr, now(), m_connections.size(), room);
        return room;
    }

    HandshakeLedger::Admission
    HandshakeLedger::admit(const std::uint64_t connectionId, const std::string& source, CloseHandle close)
    {
        Admission admission;
        std::lock_guard<std::mutex> lock {m_mutex};
        const auto at = now();

        // Counted as open in every case: the connection already holds its slot, refused or not, and
        // its closed notice is what uncounts it.
        const auto [connection, isNew] = m_connections.try_emplace(connectionId);
        auto& entry = connection->second;
        if (isNew)
        {
            entry.acceptedAt = at;
        }

        const auto inProgress = source.empty() ? m_perSource.end() : m_perSource.try_emplace(source).first;
        if (inProgress != m_perSource.end() && m_maxPerSource != 0 && inProgress->second.size() >= m_maxPerSource)
        {
            // The source's oldest handshake makes way if it has been there long enough.
            const auto oldest = m_handshakes.find(*inProgress->second.begin());
            const auto holder =
                oldest == m_handshakes.end() ? m_connections.end() : m_connections.find(oldest->second.connectionId);
            if (holder == m_connections.end() || holder->first == connectionId ||
                holder->second.ticket != oldest->first || !evictable(holder->second, at))
            {
                ++m_rejectedPerSourceTotal;
                if (isNew)
                {
                    entry.closing = true;
                    ++m_closing;
                }
                return admission;
            }
            // Erases the source's table entry when this was its only handshake, so it is looked up
            // again below.
            admission.evicted.push_back(evictLocked(holder->second));
            ++m_evictedPerSourceTotal;
        }

        // The handshake is recorded before the address is charged: the emplace allocates, and a throw
        // after the increment would leave the address a unit that no share gives back.
        const auto ticket = m_nextTicket;
        m_handshakes.emplace(ticket, Handshake {source, connectionId});
        ++m_nextTicket;
        if (!source.empty())
        {
            m_perSource[source].insert(ticket);
        }

        // A second begin under the same id overwrites the entry's ticket: the first handshake is still
        // released by its own share, and the close notice releases whichever one it finds.
        entry.ticket = ticket;
        if (close)
        {
            entry.close = std::move(close);
        }
        if (isNew)
        {
            entry.order = m_nextOrder++;
            m_unauthenticated.emplace(entry.order, connectionId);
        }

        makeRoomLocked(&connectionId, at, MAX_EVICTIONS_PER_ACCEPT, admission);

        admission.share = Share {*this, ticket};
        return admission;
    }

    void HandshakeLedger::markAuthenticated(const std::uint64_t connectionId)
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        const auto it = m_connections.find(connectionId);
        if (it == m_connections.end() || it->second.order == 0)
        {
            return; // unknown, already authenticated, or already on its way out
        }
        m_unauthenticated.erase(it->second.order);
        it->second.order = 0;
        it->second.close = CloseHandle {};
    }

    void HandshakeLedger::recordTimeout()
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        ++m_timeoutsTotal;
    }

    void HandshakeLedger::recordTimeout(const std::uint64_t connectionId)
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        const auto it = m_connections.find(connectionId);
        if (it == m_connections.end())
        {
            ++m_timeoutsTotal;
            return;
        }
        if (it->second.closing)
        {
            return;
        }
        ++m_timeoutsTotal;
        // On its way out from here on; the handle is dropped unused.
        evictLocked(it->second);
    }

    void HandshakeLedger::closed(const std::uint64_t connectionId)
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        if (const auto it = m_connections.find(connectionId); it != m_connections.end())
        {
            releaseLocked(it->second.ticket);
            if (it->second.order != 0)
            {
                m_unauthenticated.erase(it->second.order);
            }
            if (it->second.closing)
            {
                --m_closing;
            }
            m_connections.erase(it);
        }
    }

    HandshakeLedgerSnapshot HandshakeLedger::snapshot() const
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        HandshakeLedgerSnapshot snapshot;
        snapshot.open = m_connections.size();
        snapshot.handshaking = m_handshakes.size();
        snapshot.timeoutsTotal = m_timeoutsTotal;
        snapshot.rejectedPerSourceTotal = m_rejectedPerSourceTotal;
        snapshot.unauthenticated = m_unauthenticated.size();
        snapshot.evictedPerSourceTotal = m_evictedPerSourceTotal;
        snapshot.evictedUnauthenticatedTotal = m_evictedUnauthenticatedTotal;
        return snapshot;
    }

    void HandshakeLedger::release(const std::uint64_t ticket)
    {
        std::lock_guard<std::mutex> lock {m_mutex};
        releaseLocked(ticket);
    }

    void HandshakeLedger::releaseLocked(const std::uint64_t ticket)
    {
        const auto handshake = m_handshakes.find(ticket);
        if (handshake == m_handshakes.end())
        {
            return; // never counted, already released, or forgotten by reset()
        }
        const auto source = std::move(handshake->second.source);
        m_handshakes.erase(handshake);

        if (source.empty())
        {
            return;
        }
        // Erased when empty, so the table holds only the sources with a handshake in progress: it
        // grows with the handshakes in flight (bounded by max_parallel_connections), never with the
        // number of addresses ever seen.
        if (const auto it = m_perSource.find(source); it != m_perSource.end())
        {
            it->second.erase(ticket);
            if (it->second.empty())
            {
                m_perSource.erase(it);
            }
        }
    }
} // namespace remoted::http
