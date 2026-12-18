/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "sync/caseStash.hpp"

#include <atomic>
#include <limits>
#include <mutex>
#include <utility>

namespace invsync::sync
{

    struct CaseStash::State
    {
        State(Limits stateLimits, Clock stateClock)
            : limits {stateLimits}
            , clock {std::move(stateClock)}
        {
        }

        const Limits limits;
        const Clock clock; ///< Called only under mutex.

        std::mutex mutex;
        Map visible;                      ///< Guarded by mutex.
        std::size_t bytes {0};            ///< Visible and pending charges. Guarded by mutex.
        std::uint64_t nextGeneration {1}; ///< Never reused. Guarded by mutex.
        std::uint64_t expired {0};        ///< Evictions since construction. Guarded by mutex.
        Order order;                      ///< `visible` in generation order. Guarded by mutex.
        /// The number of visible entries, expired ones included until evicted; written under mutex after every change
        /// of `visible`, read without it by empty().
        std::atomic<std::size_t> visibleCount {0};

        /// Under mutex, after every change of `visible`.
        void countVisible() noexcept
        {
            visibleCount.store(visible.size(), std::memory_order_release);
        }

        /// Under mutex.
        bool fits(const std::size_t charge) const noexcept
        {
            return charge <= limits.maxBytes && bytes <= limits.maxBytes - charge;
        }

        /// Under mutex: releases the charge of a visible entry and erases it; the caller counts afterwards.
        Map::iterator eraseVisible(const Map::iterator it) noexcept
        {
            bytes -= it->second.charge;
            order.unlink(*it);
            return visible.erase(it);
        }

        /// Under mutex: erases from @p first while @p inScope holds for the key.
        template<typename InScope>
        void eraseWhile(Map::iterator first, const InScope& inScope) noexcept
        {
            while (first != visible.end() && inScope(first->first))
            {
                first = eraseVisible(first);
            }
            countVisible();
        }

        /// Under mutex: an entry expires at its expiry instant. Only the expired entries are visited: they are the
        /// oldest ones of `order`. Returns how many it evicted.
        std::size_t evictExpired(const TimePoint now) noexcept
        {
            std::size_t evicted {0};
            while (order.oldest != nullptr && order.oldest->second.expiry <= now)
            {
                eraseVisible(visible.find(order.oldest->first));
                ++evicted;
            }
            if (evicted > 0)
            {
                expired += evicted;
                countVisible();
            }
            return evicted;
        }
    };

    namespace
    {
        /// Adds @p more to @p total unless the sum would overflow.
        bool addChecked(std::size_t& total, const std::size_t more) noexcept
        {
            if (more > std::numeric_limits<std::size_t>::max() - total)
            {
                return false;
            }
            total += more;
            return true;
        }
    } // namespace

    CaseStash::Walk::Walk(std::shared_ptr<State> state, std::string agentId, std::string index) noexcept
        : m_state {std::move(state)}
        , m_agentId {std::move(agentId)}
        , m_index {std::move(index)}
    {
    }

    CaseStash::Walk::Walk(Walk&& other) noexcept
        : m_state {std::move(other.m_state)}
        , m_agentId {std::move(other.m_agentId)}
        , m_index {std::move(other.m_index)}
        , m_pending {std::move(other.m_pending)}
        , m_order {other.m_order}
        , m_lossy {other.m_lossy}
    {
        other.m_state.reset();
        other.m_pending.clear();
        other.m_order = {};
        other.m_lossy = false;
    }

    CaseStash::Walk::~Walk()
    {
        releasePending();
    }

    void CaseStash::Walk::releasePending() noexcept
    {
        if (!m_state || m_pending.empty())
        {
            return;
        }
        std::lock_guard<std::mutex> lock(m_state->mutex);
        for (const auto& pending : m_pending)
        {
            m_state->bytes -= pending.second.charge;
        }
        m_pending.clear();
        m_order = {};
    }

    CaseStash::AddResult CaseStash::Walk::add(const std::string_view id, std::string value)
    {
        if (!m_state)
        {
            return AddResult::Full;
        }
        auto& state = *m_state;

        // A rejection releases what the walk held for the id: the latest add() decides.
        const auto reject = [this, &state, id](const AddResult result)
        {
            if (const auto it = m_pending.find(KeyView {m_agentId, m_index, id}); it != m_pending.end())
            {
                std::lock_guard<std::mutex> lock(state.mutex);
                state.bytes -= it->second.charge;
                m_order.unlink(*it);
                m_pending.erase(it);
            }
            m_lossy = true;
            return result;
        };

        if (value.size() > state.limits.maxEntryBytes)
        {
            return reject(AddResult::TooLarge);
        }

        // What is kept takes what is charged. A value built by appending can hold much more than its text, and
        // neither shrink_to_fit() nor an assignment has to let that go: a new string of exactly its text, swapped
        // in, does. Its allocation may throw, before anything changes.
        if (value.capacity() > value.size())
        {
            std::string exact {value.data(), value.size()};
            value.swap(exact);
        }

        std::size_t charge {ENTRY_OVERHEAD_BYTES};
        if (!addChecked(charge, m_agentId.size()) || !addChecked(charge, m_index.size()) ||
            !addChecked(charge, id.size()) || !addChecked(charge, value.size()))
        {
            return reject(AddResult::Full);
        }

        // The node first, outside the lock: its allocation may throw before anything changes.
        Map staging;
        staging.emplace(Key {m_agentId, m_index, std::string {id}},
                        Entry {std::move(value), charge, {}, 0, nullptr, nullptr});
        auto node = staging.extract(staging.begin());

        std::lock_guard<std::mutex> lock(state.mutex);
        // The clock before any change: a throw leaves the total and the entries as they were.
        const auto now = state.clock();
        // Defined for every now/ttl pair: a ttl of zero or less expires at once (the expiry is inclusive), and a sum
        // past the clock's range saturates, so that entry expires only when the clock reaches TimePoint::max().
        const auto ttl = state.limits.ttl;
        if (ttl <= TimePoint::duration::zero())
        {
            node.mapped().expiry = now;
        }
        else if (now > TimePoint::max() - ttl)
        {
            node.mapped().expiry = TimePoint::max();
        }
        else
        {
            node.mapped().expiry = now + ttl;
        }
        if (const auto it = m_pending.find(node.key()); it != m_pending.end())
        {
            state.bytes -= it->second.charge;
            m_order.unlink(*it);
            m_pending.erase(it);
        }
        // Generations are never reused: once the counter is exhausted nothing more is kept.
        if (state.nextGeneration == std::numeric_limits<std::uint64_t>::max())
        {
            m_lossy = true;
            return AddResult::Full;
        }
        // The check and the charge in one critical section: two walks never both take the last slot.
        if (!state.fits(charge))
        {
            state.evictExpired(now);
            if (!state.fits(charge))
            {
                m_lossy = true;
                return AddResult::Full;
            }
        }
        state.bytes += charge;
        node.mapped().generation = state.nextGeneration++;
        // The newest of the walk: generations only grow.
        m_order.insertAfter(m_order.newest, *m_pending.insert(std::move(node)).position);
        return AddResult::Kept;
    }

    CaseStash::CaseStash()
        : CaseStash(Limits {})
    {
    }

    CaseStash::CaseStash(Limits limits)
        : CaseStash(limits, [] { return std::chrono::steady_clock::now(); })
    {
    }

    CaseStash::CaseStash(Limits limits, Clock clock)
        : m_state {std::make_shared<State>(limits, std::move(clock))}
    {
    }

    CaseStash::Walk CaseStash::beginCapture(const std::string_view agentId, const std::string_view index)
    {
        Walk walk {m_state, std::string {agentId}, std::string {index}};

        std::lock_guard<std::mutex> lock(m_state->mutex);
        m_state->evictExpired(m_state->clock());
        return walk;
    }

    void CaseStash::invalidate(const Walk& walk, const bool complete) noexcept
    {
        if (!walk.m_state || walk.m_state != m_state || (complete && !walk.m_lossy))
        {
            return;
        }
        std::lock_guard<std::mutex> lock(m_state->mutex);
        m_state->eraseWhile(m_state->visible.lower_bound(KeyView {walk.m_agentId, walk.m_index, {}}),
                            [&walk](const Key& key)
                            { return key.agentId == walk.m_agentId && key.index == walk.m_index; });
    }

    void CaseStash::publish(Walk&& walk) noexcept
    {
        if (!walk.m_state || walk.m_state != m_state)
        {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(m_state->mutex);
            // From the walk's newest entry to its oldest: each one goes after the newest visible entry of a lower
            // generation, found by walking back from where the previous one went. The visible entries stay in
            // generation order whatever the order two walks publish in, at the cost of the entries passed once.
            auto* after = m_state->order.newest;
            for (auto* pending = walk.m_order.newest; pending != nullptr;)
            {
                auto* const older = pending->second.older;
                auto node = walk.m_pending.extract(walk.m_pending.find(pending->first));
                if (const auto it = m_state->visible.find(node.key()); it != m_state->visible.end())
                {
                    if (after == &*it)
                    {
                        after = it->second.older;
                    }
                    m_state->eraseVisible(it);
                }
                while (after != nullptr && after->second.generation > node.mapped().generation)
                {
                    after = after->second.older;
                }
                m_state->order.insertAfter(after, *m_state->visible.insert(std::move(node)).position);
                pending = older;
            }
            walk.m_order = {};
            m_state->countVisible();
        }
        walk.m_state.reset();
        walk.m_lossy = false;
    }

    std::optional<CaseStash::Found>
    CaseStash::find(const std::string_view agentId, const std::string_view index, const std::string_view id) const
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        // The time and the entry in one critical section: a lookup never sees an entry made visible after it
        // read the clock.
        const auto now = m_state->clock();
        const auto it = m_state->visible.find(KeyView {agentId, index, id});
        if (it == m_state->visible.end() || it->second.expiry <= now)
        {
            return std::nullopt;
        }
        return Found {it->second.value, it->second.generation};
    }

    void
    CaseStash::drop(const std::string_view agentId, const std::string_view index, const std::string_view id) noexcept
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        if (const auto it = m_state->visible.find(KeyView {agentId, index, id}); it != m_state->visible.end())
        {
            m_state->eraseVisible(it);
            m_state->countVisible();
        }
    }

    void CaseStash::dropIf(const std::string_view agentId,
                           const std::string_view index,
                           const std::string_view id,
                           const std::uint64_t generation) noexcept
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        if (const auto it = m_state->visible.find(KeyView {agentId, index, id});
            it != m_state->visible.end() && it->second.generation == generation)
        {
            m_state->eraseVisible(it);
            m_state->countVisible();
        }
    }

    void CaseStash::dropIndex(const std::string_view agentId, const std::string_view index) noexcept
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        m_state->eraseWhile(m_state->visible.lower_bound(KeyView {agentId, index, {}}),
                            [agentId, index](const Key& key) { return key.agentId == agentId && key.index == index; });
    }

    void CaseStash::dropAgent(const std::string_view agentId) noexcept
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        m_state->eraseWhile(m_state->visible.lower_bound(KeyView {agentId, {}, {}}),
                            [agentId](const Key& key) { return key.agentId == agentId; });
    }

    void CaseStash::clear() noexcept
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        m_state->eraseWhile(m_state->visible.begin(), [](const Key&) { return true; });
    }

    std::size_t CaseStash::evictExpired()
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        return m_state->evictExpired(m_state->clock());
    }

    bool CaseStash::empty() const noexcept
    {
        return m_state->visibleCount.load(std::memory_order_acquire) == 0;
    }

    CaseStash::Stats CaseStash::stats() const noexcept
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        return {m_state->visible.size(), m_state->bytes, m_state->expired};
    }

    void CaseStash::publishStats(const std::function<void(const Stats&)>& fn) const
    {
        std::lock_guard<std::mutex> lock(m_state->mutex);
        fn(Stats {m_state->visible.size(), m_state->bytes, m_state->expired});
    }

} // namespace invsync::sync
