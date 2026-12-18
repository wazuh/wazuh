// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _ROUTER_IAPI_HPP
#define _ROUTER_IAPI_HPP

#include <cstddef>
#include <cstdint>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include <router/types.hpp>

namespace router
{

/**
 * @brief One event of a received batch, as queued for the router workers.
 *
 * The reception stamp is taken by the API parser on the HTTP thread, once per event and in batch
 * order, from base::utils::time::receptionClock(); the worker only formats it.
 */
struct IngestEvent
{
    std::shared_ptr<const json::Json> header; ///< Batch header, shared by every event of the batch.
    std::string rawEvent;                     ///< One event of the batch, continuation lines unindented.
    int64_t receivedAtNs {0}; ///< Reception stamp (ns since the Unix epoch) from receptionClock(); 0 = not stamped.
    uint32_t headerBytes {0}; ///< Size of the batch header text, charged to every event that holds the header.
};

/// What one queued event costs besides its text and its header: the IngestEvent itself and the bookkeeping of its
/// string and of its queue slot. An event without text still occupies this much.
constexpr std::size_t INGEST_EVENT_OVERHEAD_BYTES {sizeof(IngestEvent) + 64};

/**
 * @brief Bytes an event is charged against the byte limit of the event queue.
 *
 * The header is charged to every event of its batch although they share it: one event is enough to keep the whole
 * header alive, so a smaller charge would let a batch of one tiny event hold memory the limit does not see.
 */
inline std::size_t ingestEventCharge(const IngestEvent& event)
{
    return event.rawEvent.size() + static_cast<std::size_t>(event.headerBytes) + INGEST_EVENT_OVERHEAD_BYTES;
}

/**
 * @brief Interface for the Router API
 *
 */
class IRouterAPI
{
public:
    // Production: Entry
    virtual base::OptError postEntry(const prod::EntryPost& entry) = 0;
    virtual base::OptError deleteEntry(const std::string& name) = 0;
    virtual base::RespOrError<prod::Entry> getEntry(const std::string& name) const = 0;

    /**
     * @brief Hot swap the namespace of an entry
     *
     * The method trays to change the namespace of an entry without
     * deleting and recreating it. This is useful to minimize downtime.
     * The method create the new route and only if it is successful, it
     * deletes the old one.
     * @param name Name of the entry
     * @param newNamespace New namespace to set
     * @return base::OptError Error if the route "name" does not exist or
     * the new namespace is invalid.
     */
    virtual base::OptError hotSwapNamespace(const std::string& name, const cm::store::NamespaceId& newNamespace) = 0;

    virtual bool existsEntry(const std::string& name) const = 0;

    virtual base::OptError reloadEntry(const std::string& name) = 0;
    virtual base::OptError changeEntryPriority(const std::string& name, size_t priority) = 0;

    // Production: Table
    virtual std::list<prod::Entry> getEntries() const = 0;

    // Production: Ingest
    virtual void postEvent(IngestEvent&& event) = 0;
};

class ITesterAPI
{
public:
    // Testing: Entry
    virtual base::OptError postTestEntry(const test::EntryPost& entry) = 0;
    virtual base::OptError deleteTestEntry(const std::string& name) = 0;
    virtual base::RespOrError<test::Entry> getTestEntry(const std::string& name) const = 0;

    virtual base::OptError reloadTestEntry(const std::string& name) = 0;
    virtual base::OptError renameTestEntry(const std::string& from, const std::string& to) = 0;

    /**
     * @brief Atomically replace the session `to` with the session `from`.
     *
     * Removes `to` if it exists, renames `from` to `to` and persists the table once, all under a single lock.
     * `to` is removed only once `from` is known to exist, so a missing `from` leaves the table untouched.
     *
     * @return The replaced entry, std::nullopt when `to` did not exist, or an error.
     */
    virtual base::RespOrError<std::optional<test::Entry>> replaceTestEntry(const std::string& from,
                                                                           const std::string& to) = 0;

    /**
     * @brief Atomically remove a session and return it.
     *
     * @return The removed entry, std::nullopt when the session does not exist, or an error.
     */
    virtual base::RespOrError<std::optional<test::Entry>> extractTestEntry(const std::string& name) = 0;

    // Testing: Table
    virtual std::list<test::Entry> getTestEntries() const = 0;

    // Testing: Ingest Synchronous
    virtual std::future<base::RespOrError<test::Output>> ingestTest(base::Event&& event, const test::Options& opt) = 0;

    // Testing: Ingest Asynchronous
    virtual base::OptError ingestTest(base::Event&& event,
                                      const test::Options& opt,
                                      std::function<void(base::RespOrError<test::Output>&&)> callbackFn) = 0;

    // Get the assets of the policy of the entry
    virtual base::RespOrError<std::unordered_set<std::string>> getAssets(const std::string& name) const = 0;

    // Get the timeout of the test of event ingestion (in milliseconds)
    virtual std::size_t getTestTimeout() const = 0;
};

class IOrchestratorAPI
    : public IRouterAPI
    , public ITesterAPI
{
public:
    virtual ~IOrchestratorAPI() = default;
};
} // namespace router

#endif // _ROUTER_IROUTER_HPP
