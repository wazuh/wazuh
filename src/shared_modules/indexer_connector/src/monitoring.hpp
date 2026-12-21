/*
 * Wazuh content manager
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#ifndef _MONITORING_HPP
#define _MONITORING_HPP

#include "IURLRequest.hpp"
#include "indexerResponse.hpp"
#include "secureCommunication.hpp"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <json.hpp>
#include <loggerHelper.h>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

// Default health-check period, seconds, overridable via `monitoring_interval_seconds`
constexpr auto DEFAULT_MONITORING_INTERVAL = 10u;

// 5 seconds timeout for health check requests
constexpr auto HEALTH_CHECK_TIMEOUT_MS = 5000u;

// Name of the field that contains the server status
constexpr auto SERVER_HEALTH_FIELD_NAME {"status"};

/**
 * @brief The indices the probe asks about: everything this manager reads or writes.
 *
 * `_cat/health` reported the whole cluster, so one unassigned primary in ANY index -- an alerting
 * index, a user's own, a broken shard nobody uses -- marked every host unavailable and stopped all
 * of the manager's indexer traffic. Scoping the probe to these patterns keeps availability tied to
 * the indices the manager actually depends on.
 *
 * `wazuh-*` covers what it writes (events and findings data streams, `wazuh-states-*`, metrics,
 * agent config and stats) and `.wazuh-*` what it reads (`.wazuh-cti-consumers`, `.wazuh-settings`,
 * `.wazuh-threatintel-*`). A wildcard resolves a data stream to its backing indices, so the
 * `.ds-wazuh-events-v5-*` behind `wazuh-events-v5-<category>` are covered through the stream name.
 *
 * Deliberately NOT operator-configurable: a mistyped pattern matches nothing, and `_cluster/health`
 * answers `green` for an empty index list, so the manager would report healthy forever. The exact
 * string is pinned by a unit test for that reason.
 */
constexpr auto MANAGER_INDEX_PATTERN {"wazuh-*,.wazuh-*"};

auto constexpr MONITOR_NAME {"monitoring"};

/**
 * @brief Consecutive health checks that must each answer a PERMANENT circuit breaker before the heap
 * sizing WARNING is logged.
 *
 * OpenSearch labels a parent-breaker trip PERMANENT whenever its permanent children (fielddata) outweigh
 * its transient ones (request, in_flight_requests) -- 20 MB of fielddata against zero transient bytes is
 * enough, whatever the rest of the heap holds. With the real-memory breaker on G1 it forces a GC before
 * tripping, but at most once every 5 s, so a single probe can trip on garbage the next collection frees
 * (seen during a rolling restart: 1.6 GB down to 0.7 GB of a 1.8 GB heap). Only a breaker that survives
 * several probes, and therefore several forced collections, says the live heap is too small.
 */
constexpr auto PERMANENT_BREAKER_WARNING_PROBES = 3u;

/**
 * @brief What the last health check said about a host.
 *
 * A 429 on the probe is an answer: the node is alive but rejecting work it cannot take now (for
 * example a tripped circuit breaker). Requests to a throttled host back off on their own 429s, so it
 * stays in rotation; only a host that did not answer usefully is down.
 */
enum class HostState : uint8_t
{
    Available, ///< Answered green or yellow.
    Throttled, ///< Answered HTTP 429.
    Down       ///< No answer, 401/403, any other 4xx, 5xx, or a red cluster.
};

static_assert(std::atomic<HostState>::is_always_lock_free, "host state reads must stay wait-free");

/**
 * @brief Monitoring class.
 *
 * ## Why the availability bits are atomics and nothing is locked across a health check
 *
 * A round of health checks costs up to HEALTH_CHECK_TIMEOUT_MS **per host**, sequentially, and hosts
 * that accept a TCP connection and then never answer burn the whole timeout each. This class used to
 * hold one mutex for the entire round, and `isAvailable()` took that same mutex -- so every reader
 * queued behind the round.
 *
 * That mattered far beyond a slow status query, because `isAvailable()` sits in `TServerSelector`,
 * which every `getNext()` calls: it was on the path of every bulk, search and PIT of every consumer
 * (the engine, vulnerability_scanner, inventory_sync and inventory_sync_server). In
 * inventory_sync_server, whose `/stats` and `/config` handlers call it from an asio I/O thread, a
 * measured 3 unreachable hosts froze the entire HTTP transport for ~15 s out of every ~25 s.
 *
 * So: readers are wait-free, and no lock is ever held across an HTTP call.
 *
 * ## The invariant that makes the lock-free reads sound
 *
 * `m_servers`'s **structure is frozen** once the constructor returns: keys are inserted only by
 * `initialize()`, before the monitor thread exists and before this object can be reached by any
 * reader. Only the atomic values change afterwards. Do NOT insert into `m_servers` after
 * construction -- concurrent lookups would then race with a rehash/rebalance.
 */
template<typename THttpRequest>
class TMonitoring final
{
    /// Host -> state. Structure frozen after construction; values published by the monitor thread
    /// with release and read wait-free with acquire. See the class comment.
    std::map<std::string, std::atomic<HostState>, std::less<>> m_servers;
    std::thread m_thread;
    /// Guards ONLY the interval wait of the monitor thread. Deliberately never held across a health
    /// check: that is the whole point of this class's synchronisation. Named for what it protects so
    /// nobody widens it back.
    std::mutex m_sleepMutex;
    std::condition_variable m_condition;
    std::atomic<bool> m_stop {false};
    uint32_t m_interval {DEFAULT_MONITORING_INTERVAL};
    THttpRequest* m_httpRequest;
    /// Diagnostic strings for the unavailable hosts, read only by getUnavailableServersDetails() --
    /// the cold "no available server" error path. Guarded by its own mutex, held for a map update or
    /// a read and NEVER across an HTTP call, so it cannot reintroduce the stall.
    std::mutex m_reasonsMutex;
    std::map<std::string, std::string, std::less<>> m_unavailableReasonByServer;
    /// What the previous round saw for a host, kept only to make the transition logging
    /// edge-triggered.
    struct PreviousState
    {
        HostState state;
        /// Consecutive checks, ending with this one, that answered a PERMANENT circuit breaker.
        uint32_t permanentStreak;
    };
    /// Touched only by the thread running a round (the constructor's, then the monitor's). Needs no
    /// synchronisation: no reader ever looks at it. A host with no entry counts as available.
    std::map<std::string, PreviousState, std::less<>> m_previousServerState;
    /// Tag of the owning module, e.g. `wazuh-manager-modulesd:vulnerability-scanner(monitoring)`. Several modules
    /// monitor the same hosts, so a bare `monitoring` tag made their identical lines look like duplicates.
    LogFn m_logFn {makeLibLogFn(MONITOR_NAME)};
    /// Index expression the probe asks about. `const` and set by the constructor before the monitor
    /// thread exists, so the thread only ever reads it and it adds nothing to the shared state the
    /// class comment reasons about.
    const std::string m_indexPattern;

    /**
     * @brief Checks the health of a server.
     *
     * @note It sends a request to the \p serverAddress and update the serverStatus. The \p authentication object is
     * used to provide secure communication.
     *
     * @note The state is Available if the server is green or yellow, Throttled if it answered HTTP 429, and Down
     * otherwise.
     *
     * @param serverAddress Server's address.
     * @param serverStatus The state slot to publish into. Passed in rather than looked up so this
     *                     function can never insert into m_servers (see the class comment).
     * @param authentication Object that provides secure communication.
     */
    void healthCheck(const std::string& serverAddress,
                     std::atomic<HostState>& serverStatus,
                     const SecureCommunication& authentication)
    {
        const auto previousEntry = m_previousServerState.find(serverAddress);
        const auto previous = previousEntry == m_previousServerState.end() ? PreviousState {HostState::Available, 0}
                                                                           : previousEntry->second;
        std::string unavailableReason;
        std::string throttleReason;
        bool permanent {false};

        /*
         * Computed into a local and published ONCE, at the end.
         *
         * Writing a pessimistic `false` here and the real answer later would make a healthy host read
         * as unavailable for the whole duration of its own check -- up to HEALTH_CHECK_TIMEOUT_MS. The
         * previous implementation did exactly that and got away with it only because it held a lock
         * that no reader could get past; with wait-free readers the transient becomes observable, and
         * it would make getNext() skip a healthy host, or answer 503 with one host configured.
         */
        HostState state {HostState::Down};

        // On success callback
        const auto onSuccess = [&state, &unavailableReason](std::string response)
        {
            // Parse the response without throwing exceptions.
            //
            // `_cluster/health` answers with a bare OBJECT (`_cat/health` used to answer with an
            // array of one row, which is why this used to index [0]):
            // {
            //     "cluster_name": "wazuh-cluster",
            //     "status": "green",
            //     "timed_out": false,
            //     "number_of_nodes": 3,
            //     ...
            //     "active_shards_percent_as_number": 100.0
            // }
            //
            // Every shape that is not that is reported with a reason of this module's own making.
            // Leaving it to an exception was how this read before, and the exception did not even
            // surface here: HTTPRequest::get catches whatever escapes the success callback and
            // funnels it into onError, so the host went Down carrying a raw nlohmann message.
            //
            // The probe runs at every start and every interval against whatever answers on the
            // configured address, so the body is also refused when it nests too deep to be handled
            // safely (see indexerResponse.hpp).
            if (exceedsIndexerNestingDepth(response))
            {
                unavailableReason = "Malformed health response (nested too deep)";
                return;
            }
            const auto data = nlohmann::json::parse(response, nullptr, false);

            if (data.is_discarded())
            {
                unavailableReason = "Malformed health response (not JSON)";
                return;
            }
            if (!data.is_object())
            {
                unavailableReason = "Unexpected health response shape (expected a JSON object)";
                return;
            }
            const auto health = data.find(SERVER_HEALTH_FIELD_NAME);
            if (health == data.end() || !health->is_string())
            {
                unavailableReason =
                    "Health response carries no '" + std::string {SERVER_HEALTH_FIELD_NAME} + "' string";
                return;
            }

            // Check if the server is green or yellow
            const auto& serverHealth = health->get_ref<const std::string&>();
            if (serverHealth.compare("green") == 0 || serverHealth.compare("yellow") == 0)
            {
                state = HostState::Available;
            }
        };

        // On error callback
        const auto onError = [this, &serverAddress, &unavailableReason, &throttleReason, &permanent, &state](
                                 const std::string& error, const long statusCode, const std::string& errorBody)
        {
            //  Try to extract error details from JSON
            std::string errorType, errorReason, durability;
            try
            {
                const auto errorJson = parseIndexerJson(errorBody);
                if (errorJson.contains("error"))
                {
                    const auto& err = errorJson.at("error");
                    if (err.contains("type"))
                    {
                        errorType = err.at("type").get_ref<const std::string&>();
                    }
                    if (err.contains("reason"))
                    {
                        errorReason = err.at("reason").get_ref<const std::string&>();
                    }
                    // A circuit breaker reports it at the top level and in root_cause[0].
                    if (err.contains("durability"))
                    {
                        durability = err.at("durability").get_ref<const std::string&>();
                    }
                    else if (err.contains("root_cause") && err.at("root_cause").is_array() &&
                             !err.at("root_cause").empty() && err.at("root_cause").at(0).contains("durability"))
                    {
                        durability = err.at("root_cause").at(0).at("durability").get_ref<const std::string&>();
                    }
                }
            }
            catch (const nlohmann::json::exception&)
            {
                // Ignore JSON parsing errors
            }

            // The indexer's own words end up in log lines and in the "no available server" error of
            // the selector: one line each, bounded, without control bytes.
            constexpr std::size_t MAX_ERROR_TYPE_BYTES {128};
            constexpr std::size_t MAX_ERROR_REASON_BYTES {256};
            errorType = printableForLog(errorType, MAX_ERROR_TYPE_BYTES);
            errorReason = printableForLog(errorReason, MAX_ERROR_REASON_BYTES);

            // Log based on status code
            if (statusCode == 429)
            {
                state = HostState::Throttled;
                permanent = durability == "PERMANENT";
                throttleReason = "HTTP 429";
                if (!errorType.empty())
                {
                    throttleReason += " " + errorType + (errorReason.empty() ? "" : ": " + errorReason);
                }
                LOGFN_DEBUG2(
                    m_logFn, "Health check of '%s' throttled - %s", serverAddress.c_str(), throttleReason.c_str());
                return;
            }
            if (statusCode == 401)
            {
                if (!errorType.empty() && !errorReason.empty())
                {
                    unavailableReason =
                        "Unauthorized (" + errorType + ": " + errorReason + ") - Check indexer credentials";
                }
                else
                {
                    unavailableReason = "Unauthorized - Check indexer credentials";
                }
            }
            else if (statusCode == 403)
            {
                if (!errorType.empty() && !errorReason.empty())
                {
                    unavailableReason = "Forbidden (" + errorType + ": " + errorReason + ") - Check user permissions";
                }
                else
                {
                    unavailableReason = "Forbidden - Check user permissions";
                }
            }
            else if (statusCode >= 500)
            {
                unavailableReason = "Server error (HTTP " + std::to_string(statusCode) + ")";
            }
            else
            {
                unavailableReason = error.empty() ? "status: " + std::to_string(statusCode) : printableForLog(error);
            }

            LOGFN_DEBUG2(
                m_logFn, "Health check failed for '%s' - %s", serverAddress.c_str(), unavailableReason.c_str());
        };

        // Get the health of the server.
        //
        // No query parameters on purpose: the cluster-level answer already carries `status`, hidden
        // indices are included without asking for them, and a `wait_for_*` would turn this poll into
        // a blocking wait of up to its own timeout.
        thread_local std::string url;
        url = serverAddress + "/_cluster/health/" + m_indexPattern;

        m_httpRequest->get(
            RequestParameters {.url = HttpURL(url), .secureCommunication = authentication},
            PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
            ConfigurationParameters {.timeout = HEALTH_CHECK_TIMEOUT_MS,
                                     .maxResponseSize = IndexerResponseLimits::MAX_CONTROL_RESPONSE_BYTES,
                                     .followRedirects = false});

        // The single publish. Everything below reads the local, so the log line, the stored reason and
        // the value readers see can never disagree.
        serverStatus.store(state, std::memory_order_release);

        if (state == HostState::Down && unavailableReason.empty())
        {
            unavailableReason = "Cluster reported unhealthy status";
        }

        {
            std::scoped_lock lock(m_reasonsMutex);
            if (state == HostState::Down)
            {
                m_unavailableReasonByServer[serverAddress] = unavailableReason;
            }
            else
            {
                m_unavailableReasonByServer.erase(serverAddress);
            }
        }

        if (state == HostState::Down && previous.state != HostState::Down)
        {
            LOGFN_INFO(m_logFn,
                       "Indexer node '%s' is no longer available. Reason: %s",
                       serverAddress.c_str(),
                       unavailableReason.c_str());
        }
        else if (state == HostState::Throttled && previous.state != HostState::Throttled)
        {
            LOGFN_INFO(m_logFn,
                       "Indexer node '%s' is throttling requests (%s); it stays in rotation and requests back off.",
                       serverAddress.c_str(),
                       throttleReason.c_str());
        }
        else if (state == HostState::Available && previous.state == HostState::Throttled)
        {
            LOGFN_INFO(m_logFn, "Indexer node '%s' accepts requests again.", serverAddress.c_str());
        }
        else if (state == HostState::Available && previous.state == HostState::Down)
        {
            LOGFN_INFO(m_logFn, "Indexer node '%s' is available again.", serverAddress.c_str());
        }

        // Any other answer -- green, a TRANSIENT trip, down -- ends the streak. The WARNING fires once,
        // on the probe that reaches the threshold; a single trip stays at the INFO line above.
        const auto permanentStreak =
            state == HostState::Throttled && permanent ? previous.permanentStreak + 1 : uint32_t {0};
        if (permanentStreak == PERMANENT_BREAKER_WARNING_PROBES)
        {
            LOGFN_WARN(m_logFn,
                       "Indexer node '%s' has reported a PERMANENT circuit breaker on %u consecutive health checks "
                       "(%s): heap usage stays above the breaker limit; check the indexer heap sizing.",
                       serverAddress.c_str(),
                       PERMANENT_BREAKER_WARNING_PROBES,
                       throttleReason.c_str());
        }

        m_previousServerState[serverAddress] = {state, permanentStreak};
    }

    /**
     * @brief Initializes the status of the servers and adds them to the monitoring list.
     *
     * @param authentication Object that provides secure communication.
     */
    void initialize(const std::vector<std::string>& serverAddresses, const SecureCommunication& authentication)
    {
        // No lock: this runs from the constructor, so the monitor thread does not exist yet and no
        // reader can hold a reference to this object. It is also the ONLY place that inserts into
        // m_servers, which is what freezes the map's structure for the lock-free reads.
        for (const auto& serverAddress : serverAddresses)
        {
            if (m_stop)
            {
                // If the thread is stopped, break the loop.
                return;
            }
            const auto [entry, _] = m_servers.try_emplace(serverAddress, HostState::Down);
            healthCheck(entry->first, entry->second, authentication);
        }
    }

public:
    ~TMonitoring()
    {
        // m_stop is atomic, so asking the monitor to stop needs no lock -- and must not take one.
        // Taking m_sleepMutex first used to mean the destructor itself waited out however much of the
        // current round was left (up to 5 s per host) before it could even set the flag, which put
        // that delay straight into modulesd's bounded shutdown budget.
        m_stop.store(true, std::memory_order_release);
        {
            // Empty critical section on purpose: it closes the window where the monitor has evaluated
            // its predicate but not yet slept, which would otherwise swallow the notify below.
            std::scoped_lock lock(m_sleepMutex);
        }
        m_condition.notify_one();

        if (m_thread.joinable())
        {
            m_thread.join();
        }
    }

    /**
     * @brief Class constructor. Checks the servers' health.
     *
     * @param serverAddresses Servers to be monitored.
     * @param interval Interval for monitoring.
     * @param authentication Object that provides secure communication.
     * @param httpRequest Optional HTTP request instance for dependency injection (for testing).
     * @param indexPattern Index expression the probe asks about. Defaults to MANAGER_INDEX_PATTERN;
     *                     a test passes its own to assert the URL that is actually built.
     */
    explicit TMonitoring(const std::vector<std::string>& serverAddresses,
                         const uint32_t interval = DEFAULT_MONITORING_INTERVAL,
                         const SecureCommunication& authentication = {},
                         THttpRequest* httpRequest = nullptr,
                         std::string indexPattern = MANAGER_INDEX_PATTERN)
        : m_interval(interval)
        , m_httpRequest(httpRequest ? httpRequest : &THttpRequest::instance())
        , m_indexPattern(std::move(indexPattern))
    {

        // First, initialize the status of the servers.
        initialize(serverAddresses, authentication);

        // Start the thread, that will check the health of the servers.
        m_thread = std::thread(
            [this, authentication]()
            {
                while (!m_stop)
                {
                    // The lock is scoped to the WAIT only. Holding it across the round below is the
                    // bug this class was rewritten to remove: see the class comment.
                    {
                        std::unique_lock lock(m_sleepMutex);
                        m_condition.wait_for(
                            lock, std::chrono::seconds(m_interval), [this]() { return m_stop.load(); });
                    }

                    // If the thread is not stopped, check the health of the servers.
                    for (auto& [serverAddress, serverStatus] : m_servers)
                    {
                        if (m_stop)
                        {
                            break;
                        }
                        healthCheck(serverAddress, serverStatus, authentication);
                    }
                }
            });
    }

    /**
     * @brief Checks whether a server can take requests: Available or Throttled.
     *
     * @param serverAddress Server's address.
     * @return true unless the last health check found the server Down.
     */
    bool isAvailable(std::string_view serverAddress) const
    {
        return state(serverAddress) != HostState::Down;
    }

    /**
     * @brief State of a server as of its last health check.
     *
     * @param serverAddress Server's address.
     * @return HostState Available, Throttled or Down.
     */
    HostState state(std::string_view serverAddress) const
    {
        // Wait-free, and on the hot path: TServerSelector::getNext() calls this for every operation
        // against the indexer. Safe without a lock because the map's structure is frozen after
        // construction and only the atomic value changes (see the class comment).
        auto it = m_servers.find(serverAddress);
        if (it == m_servers.end())
        {
            throw std::out_of_range("Server not found in monitoring");
        }
        return it->second.load(std::memory_order_acquire);
    }

    std::string getUnavailableServersDetails()
    {
        // The reasons lock is taken once, around the map reads only. The availability bits are read
        // from the atomics, so a host that flipped mid-call can pair with a reason from a moment
        // earlier; that is a diagnostic string on an error path, and it is worth far more than
        // blocking this call behind a health-check round to make it perfectly consistent.
        std::string result;
        std::scoped_lock lock(m_reasonsMutex);
        for (const auto& [serverAddress, state] : m_servers)
        {
            if (state.load(std::memory_order_acquire) != HostState::Down)
            {
                continue;
            }

            const auto unavailableReason = m_unavailableReasonByServer.find(serverAddress);
            if (!result.empty())
            {
                result += "; ";
            }
            result += serverAddress + ": " +
                      (unavailableReason == m_unavailableReasonByServer.end() ? std::string {"unknown"}
                                                                              : unavailableReason->second);
        }

        return result.empty() ? "no error details available" : result;
    }
};

#endif // _MONITORING_HPP
