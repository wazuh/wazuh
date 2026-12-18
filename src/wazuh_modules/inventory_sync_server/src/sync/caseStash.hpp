/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INVSYNC_SYNC_CASE_STASH_HPP
#define _INVSYNC_SYNC_CASE_STASH_HPP

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace invsync::sync
{

    /**
     * @brief The bounded, expiring store of `_id -> wazuh.case` values of one process.
     *
     * Entries are keyed by (agentId, index, _id). A capture fills a Walk: what it keeps is charged at once but
     * stays invisible until publish(), so a reader never sees half a capture. Visible entries expire `ttl` after
     * the add() that kept them, and a bounded total (`maxBytes`, inclusive) caps the memory of the whole store:
     * every entry is charged its strings plus ENTRY_OVERHEAD_BYTES.
     *
     * Thread-safe behind one mutex; no thread and no I/O. Its state lives in a block every Walk also holds, so a
     * walk may outlive the stash object. The clock is only ever called with that mutex held, so its calls are
     * serialized; it must not call back into the stash, and it must not go backwards (a steady clock does not):
     * the entries are kept in the order of their add(), which is then the order of their expiries, and an eviction
     * stops at the first entry that has not expired. A Walk is for the exclusive use of one thread at a time
     * (handing it to another thread through a synchronized hand-off is fine).
     */
    class CaseStash final
    {
        struct State;

        struct Key
        {
            std::string agentId;
            std::string index;
            std::string id;
        };

        /// A key that borrows its strings: lookups and range starts build one without allocating.
        struct KeyView
        {
            std::string_view agentId;
            std::string_view index;
            std::string_view id;
        };

        /// Orders owned and borrowed keys alike (transparent), so a lookup never builds an owned key.
        struct KeyLess
        {
            using is_transparent = void;

            static KeyView view(const Key& key) noexcept
            {
                return {key.agentId, key.index, key.id};
            }

            static KeyView view(const KeyView& key) noexcept
            {
                return key;
            }

            template<typename Lhs, typename Rhs>
            bool operator()(const Lhs& lhs, const Rhs& rhs) const noexcept
            {
                const auto left = view(lhs);
                const auto right = view(rhs);
                if (left.agentId != right.agentId)
                {
                    return left.agentId < right.agentId;
                }
                if (left.index != right.index)
                {
                    return left.index < right.index;
                }
                return left.id < right.id;
            }
        };

        struct Entry
        {
            std::string value;
            std::size_t charge {0}; ///< ENTRY_OVERHEAD_BYTES plus the bytes of the three key strings and the value.
            std::chrono::steady_clock::time_point expiry;
            std::uint64_t generation {0};
            /// Its neighbours in the Order of its owner (a walk's pending entries, or the visible ones); null at
            /// either end.
            std::pair<const Key, Entry>* older {nullptr};
            std::pair<const Key, Entry>* newer {nullptr};
        };

        /// One node type for the visible entries and every walk's pending ones, so publish() moves nodes.
        using Map = std::map<Key, Entry, KeyLess>;

        /**
         * @brief Entries threaded in the order of their generations, the oldest first: with a clock that does not go
         *        backwards that is the order of their expiries, so what has expired is always at the oldest end.
         *
         * It owns nothing and allocates nothing: the links live in the entries, whose addresses a map node keeps
         * while it moves from a walk to the visible entries.
         */
        struct Order
        {
            Map::value_type* oldest {nullptr};
            Map::value_type* newest {nullptr};

            /// Links @p node right after @p where, or as the oldest when @p where is null.
            void insertAfter(Map::value_type* where, Map::value_type& node) noexcept
            {
                auto* const next = where != nullptr ? where->second.newer : oldest;
                node.second.older = where;
                node.second.newer = next;
                (where != nullptr ? where->second.newer : oldest) = &node;
                (next != nullptr ? next->second.older : newest) = &node;
            }

            void unlink(Map::value_type& node) noexcept
            {
                (node.second.older != nullptr ? node.second.older->second.newer : oldest) = node.second.newer;
                (node.second.newer != nullptr ? node.second.newer->second.older : newest) = node.second.older;
                node.second.older = nullptr;
                node.second.newer = nullptr;
            }
        };

    public:
        using TimePoint = std::chrono::steady_clock::time_point;
        using Clock = std::function<TimePoint()>;

        /// What an entry costs besides the bytes of its strings: its map node (the key and entry objects, the tree
        /// links) and the allocator's bookkeeping for the node and for the strings kept outside it. Part of every
        /// entry's charge, so `maxBytes` bounds the memory of the store and not only its text.
        static constexpr std::size_t ENTRY_OVERHEAD_BYTES {256};

        struct Limits
        {
            std::size_t maxBytes {64U * 1024U * 1024U}; ///< Visible + pending charges, inclusive.
            std::size_t maxEntryBytes {64U * 1024U};    ///< The value alone, inclusive.
            std::chrono::steady_clock::duration ttl {std::chrono::hours {1}};
        };

        enum class AddResult
        {
            Kept,     ///< Held in the walk, charged, invisible until publish().
            TooLarge, ///< The value is over maxEntryBytes.
            Full      ///< It does not fit under maxBytes, even after evicting the expired entries.
        };

        struct Found
        {
            std::string value;
            std::uint64_t generation {0};
        };

        struct Stats
        {
            std::size_t entries {0};   ///< Visible nodes, expired ones included until evicted.
            std::size_t bytes {0};     ///< Visible and pending charges.
            std::uint64_t expired {0}; ///< Evictions since construction (clear() keeps it).
        };

        /**
         * @brief One capture of one (agentId, index): the values it keeps, charged and invisible.
         *
         * Move-constructible only. A moved-from or published walk is empty and inert: add() returns Full and
         * changes nothing. Its destructor releases the charge of what it still holds, once, and leaves the visible
         * entries as they are.
         */
        class Walk final
        {
        public:
            Walk(Walk&& other) noexcept;
            Walk(const Walk&) = delete;
            Walk& operator=(const Walk&) = delete;
            Walk& operator=(Walk&&) = delete;
            ~Walk();

            /**
             * @brief Keeps @p value for @p id, replacing what this walk held for it.
             *
             * The latest add() of an id decides: what the walk held for it is released first, Kept holds the new
             * value and a rejection holds none. A visible entry of the same key stays visible and charged, so a
             * replacement must fit beside it. Any rejection marks the walk lossy; a charge that would overflow is
             * Full. A throw (allocation, the clock) leaves the total and the entries as before the call.
             */
            AddResult add(std::string_view id, std::string value);

            /// Whether an add() of this walk was rejected.
            bool lossy() const noexcept
            {
                return m_lossy;
            }

        private:
            friend class CaseStash;

            Walk(std::shared_ptr<State> state, std::string agentId, std::string index) noexcept;

            /// Releases the charge of every pending entry; the walk keeps its state.
            void releasePending() noexcept;

            std::shared_ptr<State> m_state;
            std::string m_agentId;
            std::string m_index;
            Map m_pending;
            Order m_order; ///< m_pending in add() order.
            bool m_lossy {false};
        };

        CaseStash();
        explicit CaseStash(Limits limits);
        CaseStash(Limits limits, Clock clock);

        CaseStash(const CaseStash&) = delete;
        CaseStash& operator=(const CaseStash&) = delete;

        /**
         * @brief Evicts the expired entries and opens a capture of (@p agentId, @p index).
         *
         * Precondition, the caller's: at most one live walk per (agentId, index). A throw leaves the total and
         * the entries as before the call.
         */
        Walk beginCapture(std::string_view agentId, std::string_view index);

        /**
         * @brief Right before the index's delete: when the capture is not @p complete or the walk is lossy, every
         *        visible entry of its (agentId, index) is erased; otherwise nothing changes.
         *
         * Calls no clock and allocates nothing. A walk of another stash, or an inert one, changes nothing.
         */
        void invalidate(const Walk& walk, bool complete) noexcept;

        /**
         * @brief Once the delete was attempted, on either exit: every pending entry becomes visible, replacing a
         *        visible entry of its key (whose charge is released). Untouched entries keep their expiry.
         *
         * Calls no clock and allocates nothing. The walk ends empty. A walk of another stash, or an inert one,
         * changes nothing and stays usable by its owner.
         */
        void publish(Walk&& walk) noexcept;

        /// A copy of the visible, unexpired entry of the key; never modifies. The clock may throw.
        std::optional<Found> find(std::string_view agentId, std::string_view index, std::string_view id) const;

        /// Erases the visible entry of the key. Never touches a walk.
        void drop(std::string_view agentId, std::string_view index, std::string_view id) noexcept;

        /// Erases the visible entry of the key only while it still has @p generation. Never touches a walk.
        void dropIf(std::string_view agentId,
                    std::string_view index,
                    std::string_view id,
                    std::uint64_t generation) noexcept;

        /// Erases every visible entry of (@p agentId, @p index). Never touches a walk.
        void dropIndex(std::string_view agentId, std::string_view index) noexcept;

        /// Erases every visible entry of @p agentId. Never touches a walk.
        void dropAgent(std::string_view agentId) noexcept;

        /// Erases every visible entry. Generations are never reused and the expired count is kept.
        void clear() noexcept;

        /**
         * @brief Evicts the visible entries that have expired and says how many: the cost is that of the entries it
         *        evicts, and one comparison when there is none. The clock may throw; nothing changes then.
         */
        std::size_t evictExpired();

        /**
         * @brief Whether no entry is visible, without taking the mutex: entries a walk holds do not count, and an
         *        expired entry not yet evicted does (so find() may return nothing while this is false).
         */
        bool empty() const noexcept;

        Stats stats() const noexcept;

        /**
         * @brief Calls @p fn with the current stats while the stash's mutex is held, so two callers that publish them
         *        elsewhere (metrics) do so in the order of the stash's own changes.
         *
         * @p fn must not call the stash (it would deadlock). An exception from @p fn leaves as is, with the mutex
         * released.
         */
        void publishStats(const std::function<void(const Stats&)>& fn) const;

    private:
        std::shared_ptr<State> m_state;
    };

} // namespace invsync::sync

#endif // _INVSYNC_SYNC_CASE_STASH_HPP
