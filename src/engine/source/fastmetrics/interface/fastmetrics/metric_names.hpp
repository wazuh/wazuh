// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef FASTMETRICS_METRIC_NAMES_HPP
#define FASTMETRICS_METRIC_NAMES_HPP

#include <fmt/format.h>
#include <string>

namespace fastmetrics
{
namespace names
{

// Indexer queue metrics
constexpr auto INDEXER_QUEUE_SIZE = "indexer.queue.size";
constexpr auto INDEXER_QUEUE_USAGE_PERCENT = "indexer.queue.usage.percent";

// Indexer event metrics
constexpr auto INDEXER_EVENTS_DROPPED = "indexer.events.dropped";
constexpr auto INDEXER_EVENTS_REQUEUED = "indexer.events.requeued";
constexpr auto INDEXER_EVENTS_DEDUPLICATED = "indexer.events.deduplicated";

// Router queue metrics
constexpr auto ROUTER_QUEUE_SIZE = "router.queue.size";
constexpr auto ROUTER_QUEUE_USAGE_PERCENT = "router.queue.usage.percent";
constexpr auto ROUTER_QUEUE_BYTES_USED = "router.queue.bytes.used";
constexpr auto ROUTER_QUEUE_BYTES_USAGE_PERCENT = "router.queue.bytes.usage.percent";

// Router event metrics
constexpr auto ROUTER_EPS_1M = "router.eps.1m";
constexpr auto ROUTER_EPS_5M = "router.eps.5m";
constexpr auto ROUTER_EPS_30M = "router.eps.30m";
constexpr auto ROUTER_EVENTS_PROCESSED = "router.events.processed";
constexpr auto ROUTER_EVENTS_DROPPED = "router.events.dropped";
constexpr auto ROUTER_EVENTS_MALFORMED = "router.events.malformed";
constexpr auto ROUTER_EVENTS_ID_FAILED = "router.events.id_failed";

// Agent cache metrics
constexpr auto AGENT_CACHE_ENTRIES = "agent.cache.entries";
constexpr auto AGENT_CACHE_BYTES = "agent.cache.bytes";
constexpr auto AGENT_CACHE_MAX_ENTRIES = "agent.cache.max_entries";
constexpr auto AGENT_CACHE_MAX_BYTES = "agent.cache.max_bytes";
constexpr auto AGENT_CACHE_BYPASS_MAX_ENTRIES = "agent.cache.bypass.max_entries";
constexpr auto AGENT_CACHE_BYPASS_MAX_BYTES = "agent.cache.bypass.max_bytes";
constexpr auto AGENT_CACHE_HITS = "agent.cache.hits";
constexpr auto AGENT_CACHE_EVICTIONS = "agent.cache.evictions";
constexpr auto AGENT_CACHE_INSERTIONS = "agent.cache.insertions";
constexpr auto AGENT_CACHE_UPDATES = "agent.cache.updates";
constexpr auto AGENT_CACHE_REJECTED_IDENTITY = "agent.cache.rejected.identity";
constexpr auto AGENT_CACHE_DROPPED_MEMBERS = "agent.cache.dropped.members";

// Server metrics
constexpr auto SERVER_BYTES_RECEIVED = "server.bytes.received";
constexpr auto SERVER_EVENTS_RECEIVED = "server.events.received";
constexpr auto SERVER_EVENTS_OVERSIZED = "server.events.oversized";

// Per-server-instance metrics (server.<instance>.<suffix>, e.g. server.ingest.sessions)
constexpr auto SERVER_INFLIGHT_BYTES = "inflight.bytes";
constexpr auto SERVER_INFLIGHT_REQUESTS = "inflight.requests";
constexpr auto SERVER_SESSIONS = "sessions";
constexpr auto SERVER_QUEUE_DEPTH = "queue.depth";
constexpr auto SERVER_RUNNING = "running";
constexpr auto SERVER_SHED_BUDGET = "shed.budget";
constexpr auto SERVER_SHED_CONNECTIONS = "shed.connections";
constexpr auto SERVER_SHED_EXECUTOR_FULL = "shed.executor_full";
constexpr auto SERVER_SHED_SHUTDOWN = "shed.shutdown";
constexpr auto SERVER_HANDLER_ERRORS = "handler_errors";
constexpr auto SERVER_REJECTED_TOO_LARGE = "rejected.too_large";

// Per-server-instance metric name formatter
inline std::string server_metric(const std::string& instance, const std::string& suffix)
{
    return fmt::format("server.{}.{}", instance, suffix);
}

// Per-space metric name formatters
inline std::string space_events_unclassified(const std::string& space)
{
    return fmt::format("space.{}.events.unclassified", space);
}
inline std::string space_events_discarded(const std::string& space)
{
    return fmt::format("space.{}.events.discarded", space);
}
inline std::string space_events_discarded_prefilter(const std::string& space)
{
    return fmt::format("space.{}.events.discarded.prefilter", space);
}
inline std::string space_events_discarded_postfilter(const std::string& space)
{
    return fmt::format("space.{}.events.discarded.postfilter", space);
}

} // namespace names
} // namespace fastmetrics

#endif // FASTMETRICS_METRIC_NAMES_HPP
