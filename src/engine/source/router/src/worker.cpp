// SPDX-License-Identifier: AGPL-3.0-or-later
#include "worker.hpp"

#include <base/eventParser.hpp>
#include <base/logging.hpp>
#include <base/managerConfig.hpp>
#include <base/process.hpp>
#include <base/utils/generator.hpp>
#include <base/utils/timeUtils.hpp>
#include <fastmetrics/registry.hpp>
#include <rawevtindexer/iraweventindexer.hpp>

#include "logThrottle.hpp"

namespace router
{

namespace
{
/// Minimum time between two log lines about malformed events, per worker.
constexpr auto MALFORMED_EVENT_LOG_WINDOW = std::chrono::seconds(60);

/// Minimum time between two log lines about events dropped because their id could not be generated, per worker.
constexpr auto ID_FAILURE_LOG_WINDOW = std::chrono::seconds(60);

std::string
makeRawIndexPayload(const IngestEvent& queuedEvent, const std::string& timestamp, const std::string& eventId)
{
    json::Json rawDoc(*queuedEvent.header);
    rawDoc.setString(timestamp, "/@timestamp");
    rawDoc.setString(queuedEvent.rawEvent, "/event/original");
    rawDoc.setString(eventId, "/wazuh/event/id");
    return rawDoc.str();
}
} // namespace

void RouterWorker::start()
{
    if (m_isRunning)
    {
        return;
    }

    // Cluster info from the manager configuration (wazuh-manager.conf) when it is loaded; standalone
    // mode and unit tests run without it and do not enrich the events.
    std::string clusterName, nodeName;
    if (base::managerConfig::isLoaded())
    {
        std::tie(clusterName, nodeName) = base::managerConfig::clusterNames();
    }

    m_isRunning = true;
    m_thread = std::thread(
        [this,
         functionName = logging::getLambdaName(__FUNCTION__, "routerWorkerThread"),
         clusterName = std::move(clusterName),
         nodeName = std::move(nodeName)]()
        {
            const std::size_t tID = std::hash<std::thread::id> {}(std::this_thread::get_id());
            LOG_DEBUG_L(functionName.c_str(), "Router Worker {} started", tID);

            base::process::setThreadName("ORProd-" + std::to_string(tID));

            const bool enrichClusterInfo = !clusterName.empty() && !nodeName.empty();

            // Cache metric pointer before hot path loop (one-time map lookup ~50ns)
            auto eventsProcessedCounter =
                fastmetrics::manager().getOrCreateCounter(fastmetrics::names::ROUTER_EVENTS_PROCESSED);
            auto eventsMalformedCounter =
                fastmetrics::manager().getOrCreateCounter(fastmetrics::names::ROUTER_EVENTS_MALFORMED);
            LogThrottle malformedLog {MALFORMED_EVENT_LOG_WINDOW};
            auto eventsIdFailedCounter =
                fastmetrics::manager().getOrCreateCounter(fastmetrics::names::ROUTER_EVENTS_ID_FAILED);
            LogThrottle idFailureLog {ID_FAILURE_LOG_WINDOW};

            while (m_isRunning)
            {
                IngestEvent queuedEvent {};
                if (!m_rQueue->waitPop(queuedEvent, fastqueue::WAIT_DEQUEUE_TIMEOUT_USEC))
                {
                    continue;
                }

                // Sentinel used to wake up workers (e.g. test path)
                if (queuedEvent.header == nullptr || queuedEvent.rawEvent.empty())
                {
                    continue;
                }

                try
                {
                    const auto receivedAtNs = queuedEvent.receivedAtNs != 0
                                                  ? queuedEvent.receivedAtNs
                                                  : base::utils::time::receptionClock().next();
                    const auto timestamp = base::utils::time::epochNanosToISO8601(receivedAtNs);

                    // An event without an id is dropped before its raw copy is written: counted always, logged at
                    // most once per window. The next event retries the random source.
                    std::string eventId;
                    try
                    {
                        eventId = base::utils::generators::generateUUIDv4();
                    }
                    catch (const std::exception& e)
                    {
                        eventsIdFailedCounter->add(1);
                        if (const auto suppressed = idFailureLog.record(LogThrottle::Clock::now()); suppressed)
                        {
                            if (*suppressed == 0)
                            {
                                LOG_ERROR_L(
                                    functionName.c_str(), "Dropped an event: cannot generate its id: {}", e.what());
                            }
                            else
                            {
                                LOG_ERROR_L(functionName.c_str(),
                                            "Dropped an event: cannot generate its id: {} ({} more events dropped "
                                            "without an id since the previous report)",
                                            e.what(),
                                            *suppressed);
                            }
                        }
                        continue;
                    }

                    // Raw indexing (now throttled by queue drain)
                    if (m_rawIndexer && m_rawIndexer->isEnabled())
                    {
                        m_rawIndexer->index(makeRawIndexPayload(queuedEvent, timestamp, eventId));
                    }

                    // Parse, enrich and forward to router
                    base::Event event;
                    try
                    {
                        event = base::eventParsers::parseLegacyEvent(queuedEvent.rawEvent, *queuedEvent.header);
                    }
                    catch (const std::exception& e)
                    {
                        // A malformed line is dropped: counted always, logged at most once per window.
                        eventsMalformedCounter->add(1);
                        if (const auto suppressed = malformedLog.record(LogThrottle::Clock::now()); suppressed)
                        {
                            if (*suppressed == 0)
                            {
                                LOG_WARNING_L(functionName.c_str(), "Dropped a malformed event: {}", e.what());
                            }
                            else
                            {
                                LOG_WARNING_L(functionName.c_str(),
                                              "Dropped a malformed event: {} ({} more malformed events dropped "
                                              "since the previous report)",
                                              e.what(),
                                              *suppressed);
                            }
                        }
                        continue;
                    }
                    event->setString(timestamp, "/@timestamp");
                    event->setString(eventId, "/wazuh/event/id");
                    if (enrichClusterInfo)
                    {
                        event->setString(clusterName, "/wazuh/cluster/name");
                        event->setString(nodeName, "/wazuh/cluster/node");
                    }
                    m_router->ingest(std::move(event));

                    // Track processed events (hot path: direct atomic access ~3ns)
                    eventsProcessedCounter->add(1);
                    if (m_epsRate)
                        m_epsRate->increment();
                }
                catch (const std::exception& e)
                {
                    LOG_ERROR_L(functionName.c_str(), "Failed processing queued event in router worker: {}", e.what());
                }
                catch (...)
                {
                    // Anything that is not a std::exception: the event is lost, the worker goes on.
                    LOG_ERROR_L(functionName.c_str(),
                                "Failed processing queued event in router worker: unknown exception");
                }
            }
            LOG_DEBUG_L(functionName.c_str(), "Router Worker {} finished", tID);
        });
}

void RouterWorker::stop()
{
    if (!m_isRunning)
    {
        return;
    }

    m_isRunning = false;
    if (m_thread.joinable())
    {
        m_thread.join();
    }
}

void TesterWorker::start()
{
    if (m_isRunning)
    {
        return;
    }

    m_isRunning = true;
    m_thread = std::thread(
        [this, functionName = logging::getLambdaName(__FUNCTION__, "testerWorkerThread")]()
        {
            std::size_t tID = std::hash<std::thread::id> {}(std::this_thread::get_id());
            LOG_DEBUG_L(functionName.c_str(), "Tester Worker {} started", tID);

            base::process::setThreadName("ORTester-" + std::to_string(tID));

            while (m_isRunning)
            {
                // Process test queue
                test::EventTest testEvent {};
                if (m_tQueue->waitPop(testEvent, fastqueue::WAIT_DEQUEUE_TIMEOUT_USEC) && testEvent != nullptr)
                {
                    auto& [event, opt, callback] = *testEvent;

                    // A failure to generate the id is the caller's answer; the event is not tested.
                    std::optional<base::RespOrError<test::Output>> output;
                    std::string eventId;
                    try
                    {
                        eventId = base::utils::generators::generateUUIDv4();
                    }
                    catch (const std::exception& e)
                    {
                        output.emplace(base::Error {std::string("Cannot generate the event id: ") + e.what()});
                    }
                    catch (...)
                    {
                        output.emplace(base::Error {"Cannot generate the event id: unknown exception"});
                    }

                    if (!output)
                    {
                        try
                        {
                            const auto timestamp =
                                base::utils::time::epochNanosToISO8601(base::utils::time::receptionClock().next());
                            event->setString(timestamp, "/@timestamp");
                            event->setString(eventId, "/wazuh/event/id");
                            output.emplace(m_tester->ingestTest(std::move(event), opt));
                        }
                        catch (const std::exception& e)
                        {
                            LOG_ERROR_L(
                                functionName.c_str(), "Failed processing test event in tester worker: {}", e.what());
                            output.emplace(base::Error {fmt::format("Failed processing the test event: {}", e.what())});
                        }
                        catch (...)
                        {
                            LOG_ERROR_L(functionName.c_str(),
                                        "Failed processing test event in tester worker: unknown exception");
                            output.emplace(base::Error {"Failed processing the test event: unknown exception"});
                        }
                    }

                    try
                    {
                        callback(std::move(*output));
                    }
                    catch (const std::exception& e)
                    {
                        LOG_ERROR_L(functionName.c_str(), "Error when executing API callback: {}", e.what());
                    }
                    catch (...)
                    {
                        LOG_ERROR_L(functionName.c_str(), "Error when executing API callback: unknown exception");
                    }
                }
            }
            LOG_DEBUG_L(functionName.c_str(), "Tester Worker {} finished", tID);
        });
}

void TesterWorker::stop()
{
    if (!m_isRunning)
    {
        return;
    }

    m_isRunning = false;
    if (m_thread.joinable())
    {
        m_thread.join();
    }
}
}; // namespace router
