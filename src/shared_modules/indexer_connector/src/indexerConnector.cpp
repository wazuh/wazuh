/*
 * Wazuh - Indexer connector.
 * Copyright (C) 2015, Wazuh Inc.
 * June 2, 2023.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "indexerConnector.hpp"
#include "HTTPRequest.hpp"
#include "keyStore.hpp"
#include "loggerHelper.h"
#include "reflectiveJson.hpp"
#include "secureCommunication.hpp"
#include "serverSelector.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <map>
#include <mutex>
#include <pwd.h>
#include <set>
#include <unistd.h>
#include <vector>

constexpr auto USER_GROUP {"wazuh"};
constexpr auto DEFAULT_PATH {"tmp/root-ca-merged.pem"};
constexpr auto NOT_USED {-1};
constexpr auto INDEXER_COLUMN {"indexer"};
constexpr auto USER_KEY {"username"};
constexpr auto PASSWORD_KEY {"password"};
constexpr auto ELEMENTS_PER_BULK {25000};
constexpr auto MINIMAL_ELEMENTS_PER_BULK {5};

constexpr auto HTTP_BAD_REQUEST {400};
constexpr auto HTTP_FORBIDDEN {403};
constexpr auto HTTP_NOT_FOUND {404};
constexpr auto HTTP_CONTENT_LENGTH {413};
constexpr auto HTTP_VERSION_CONFLICT {409};
constexpr auto HTTP_TOO_MANY_REQUESTS {429};
constexpr auto HTTP_BAD_GATEWAY {502};
constexpr auto HTTP_GATEWAY_TIMEOUT {504};
// A 409 or 429 that persists this long is reported by the dispatcher instead of being retried silently.
constexpr auto SILENT_RETRY_TIME {std::chrono::minutes(1)};

constexpr auto RECURSIVE_MAX_DEPTH {20};

namespace Log
{
    std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>
        GLOBAL_LOG_FUNCTION;
}; // namespace Log
constexpr auto MAX_WAIT_TIME {60};
constexpr auto START_TIME {1};
constexpr auto DOUBLE_FACTOR {2};

// Limit of a request, connection included.
constexpr long DEFAULT_REQUEST_TIMEOUT_SECONDS {60};
// The steps of a migration get a multiple of it: the indexer waits up to 30 seconds in each of their phases.
constexpr long MIGRATION_STEP_TIMEOUT_FACTOR {2};
// So do the requests that move documents: the bulks, the deletions by query and the reindex.
constexpr long DATA_REQUEST_TIMEOUT_FACTOR {10};
static_assert(DEFAULT_REQUEST_TIMEOUT_SECONDS > 0, "A limit of 0 is no limit");
// What the HTTP client says of a request that reached its limit, and of a connection that is not accepted, which ends
// before the longest limit.
constexpr auto TIMEOUT_ERROR {"Timeout was reached"};
// Minimum time between two warnings of an initialization that has not completed.
constexpr auto INIT_WARNING_INTERVAL {std::chrono::minutes(10)};
// A manager that migrates an index deletes it three requests after it asks for the backup, with the limit of a step.
constexpr auto BACKUP_SWAP_TIME {std::chrono::minutes(10)};
// Enough for the reindex of a big index from its backup.
constexpr auto BACKUP_COPY_TIME {std::chrono::hours(24)};
// Documents per batch of a reindex. Its answer has a header per batch, and the HTTP client refuses more than 300 KB of
// headers.
constexpr auto REINDEX_BATCH_SIZE {5000};

// Single thread because the events needs to be processed in order.
constexpr auto DATABASE_WORKERS = 1;
constexpr auto DATABASE_BASE_PATH = "queue/indexer/";
constexpr auto MIRROR_BASE_PATH = "queue/indexer/db/";

// Sync configuration
constexpr auto SYNC_WORKERS = 1;
constexpr auto SYNC_QUEUE_LIMIT = 4096;
constexpr auto SYNC_AGAIN {"The agent is synchronized again later. "};

// Abuse control
constexpr auto MINIMAL_SYNC_TIME {30}; // In minutes

// Above the priority 1 every Wazuh states template uses.
constexpr auto EXCLUSIVE_TEMPLATE_PRIORITY {10};

static std::mutex G_CREDENTIAL_MUTEX;

static void mergeCaRootCertificates(const std::vector<std::string>& filePaths, std::string& caRootCertificate)
{
    std::string caRootCertificateContentMerged;

    for (const auto& filePath : filePaths)
    {
        if (!std::filesystem::exists(filePath))
        {
            throw std::runtime_error("The CA root certificate file: '" + filePath + "' does not exist.");
        }

        std::ifstream file(filePath);
        if (!file.is_open())
        {
            throw std::runtime_error("Could not open CA root certificate file: '" + filePath + "'.");
        }

        caRootCertificateContentMerged.append((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    }

    caRootCertificate = DEFAULT_PATH;

    if (std::filesystem::path dirPath = std::filesystem::path(caRootCertificate).parent_path();
        !std::filesystem::exists(dirPath) && !std::filesystem::create_directories(dirPath))
    {
        throw std::runtime_error("Could not create the directory for the CA root merged file");
    }

    std::ofstream outputFile(caRootCertificate);
    if (!outputFile.is_open())
    {
        throw std::runtime_error("Could not write the CA root merged file");
    }

    outputFile << caRootCertificateContentMerged;
    outputFile.close();

    struct passwd* pwd = getpwnam(USER_GROUP);
    struct group* grp = getgrnam(USER_GROUP);

    if (pwd == nullptr || grp == nullptr)
    {
        throw std::runtime_error("Could not get the user and group information.");
    }

    if (chown(caRootCertificate.c_str(), pwd->pw_uid, grp->gr_gid) != 0)
    {
        throw std::runtime_error("Could not change the ownership of the CA root merged file");
    }

    logDebug2(IC_NAME, "All CA files merged into '%s' successfully.", caRootCertificate.c_str());
}

static void initConfiguration(SecureCommunication& secureCommunication, const nlohmann::json& config)
{
    std::string caRootCertificate;
    std::string sslCertificate;
    std::string sslKey;

    if (config.contains("ssl"))
    {
        if (config.at("ssl").contains("certificate_authorities") &&
            !config.at("ssl").at("certificate_authorities").empty())
        {
            std::vector<std::string> filePaths =
                config.at("ssl").at("certificate_authorities").get<std::vector<std::string>>();

            if (filePaths.size() > 1)
            {
                mergeCaRootCertificates(filePaths, caRootCertificate);
            }
            else
            {
                caRootCertificate = filePaths.front();
            }
        }

        if (config.at("ssl").contains("certificate"))
        {
            sslCertificate = config.at("ssl").at("certificate").get_ref<const std::string&>();
        }

        if (config.at("ssl").contains("key"))
        {
            sslKey = config.at("ssl").at("key").get_ref<const std::string&>();
        }
    }

    // Basically we need to lock a global mutex, because the keystore::get method open the same database connection, and
    // that action is not thread safe.
    std::lock_guard lock(G_CREDENTIAL_MUTEX);
    static auto username = Keystore::get(INDEXER_COLUMN, USER_KEY);
    static auto password = Keystore::get(INDEXER_COLUMN, PASSWORD_KEY);

    if (username.empty() && password.empty())
    {
        username = "admin";
        password = "admin";
        logWarn(IC_NAME, "No username and password found in the keystore, using default values.");
    }

    if (username.empty())
    {
        username = "admin";
        logWarn(IC_NAME, "No username found in the keystore, using default value.");
    }

    secureCommunication.basicAuth(username + ":" + password)
        .sslCertificate(sslCertificate)
        .sslKey(sslKey)
        .caRootCertificate(caRootCertificate);
}

/**
 * @brief Appends id to bulkData, JSON-escaping any characters that would produce
 * invalid JSON if emitted raw (control bytes, backslashes, double quotes).
 *
 * @param bulkData Output string being built for the bulk NDJSON request.
 * @param id Document ID to append.
 */
static void appendEscapedId(std::string& bulkData, std::string_view id)
{
    if (needEscape(id))
    {
        std::string escapedId;
        escapeJSONString(id, escapedId);
        bulkData.append(escapedId);
    }
    else
    {
        bulkData.append(id);
    }
}

static void builderBulkDelete(std::string& bulkData, std::string_view id, std::string_view index)
{
    bulkData.append(R"({"delete":{"_index":")");
    bulkData.append(index);
    bulkData.append(R"(","_id":")");
    appendEscapedId(bulkData, id);
    bulkData.append(R"("}})");
    bulkData.append("\n");
}

static void builderDeleteByQuery(nlohmann::json& bulkData, const std::string& agentId)
{
    bulkData["query"]["bool"]["filter"]["terms"]["agent.id"].push_back(agentId);
}

static void builderBulkIndex(std::string& bulkData, std::string_view id, std::string_view index, std::string_view data)
{
    bulkData.append(R"({"index":{"_index":")");
    bulkData.append(index);
    bulkData.append(R"(","_id":")");
    appendEscapedId(bulkData, id);
    bulkData.append(R"("}})");
    bulkData.append("\n");
    bulkData.append(data);
    bulkData.append("\n");
}

/**
 * @brief Fast check if error is resource_already_exists_exception
 */
static inline bool isResourceAlreadyExists(std::string_view errorBody) noexcept
{
    return errorBody.find("resource_already_exists_exception") != std::string_view::npos;
}

/**
 * @brief Fast check if error is template priority conflict
 */
static inline bool isTemplatePriorityConflict(std::string_view errorBody) noexcept
{
    return errorBody.find("illegal_argument_exception") != std::string_view::npos &&
           errorBody.find("multiple index templates") != std::string_view::npos &&
           errorBody.find("same priority") != std::string_view::npos;
}

/**
 * @brief Fast check if error is validation_exception with shard limit
 */
static inline bool isShardLimitError(std::string_view errorBody) noexcept
{
    return errorBody.find("validation_exception") != std::string_view::npos &&
           errorBody.find("maximum shards open") != std::string_view::npos;
}

static inline void extractErrorInfo(const std::string& errorBody, std::string& type, std::string& reason) noexcept
{
    try
    {
        const auto errorJson = nlohmann::json::parse(errorBody);
        if (errorJson.contains("error"))
        {
            const auto& error = errorJson.at("error");
            if (error.contains("type"))
            {
                type = error.at("type").get_ref<const std::string&>();
            }
            if (error.contains("reason"))
            {
                reason = error.at("reason").get_ref<const std::string&>();
            }
        }
    }
    catch (const nlohmann::json::exception&)
    {
        logError(IC_NAME, "Failed to parse error body JSON.");
    }
}

/**
 * @brief Replace every control character in place with a space.
 *
 * @param value Text to sanitize.
 */
static inline void sanitizeLogText(std::string& value) noexcept
{
    std::replace_if(
        value.begin(), value.end(), [](unsigned char character) { return std::iscntrl(character) != 0; }, ' ');
}

/**
 * @brief Explain the error of a request to the user. The HTTP client only says that a timeout was reached.
 *
 * @param error Error of the HTTP client.
 * @param waitedMs Time waited for the answer.
 * @param next What the connector does next.
 * @return Explanation, or the error itself if the request did not reach its limit.
 */
static std::string explainError(const std::string& error, const long waitedMs, const std::string& next = "")
{
    if (error != TIMEOUT_ERROR)
    {
        return error;
    }
    // Rounded, because the HTTP client may give up some milliseconds before the limit.
    return "The indexer did not answer in " + std::to_string((waitedMs + 500) / 1000) + " seconds. " + next +
           "Check the status and the load of the indexer";
}

/**
 * @brief Log the error of a request, unless its explanation already says everything.
 *
 * @param error Error of the HTTP client.
 * @param statusCode Status code of the answer.
 * @param errorBody Body of the answer.
 * @param waitedMs Time waited for the answer.
 * @param next What the connector does next.
 * @return Explanation of the error.
 */
static std::string reportError(const std::string& error,
                               const long statusCode,
                               const std::string& errorBody,
                               const long waitedMs,
                               const std::string& next = "")
{
    if (error != TIMEOUT_ERROR)
    {
        logError(IC_NAME, "%s, status code: %ld, response body: %s.", error.c_str(), statusCode, errorBody.c_str());
    }
    return explainError(error, waitedMs, next);
}

static long elapsedMs(const std::chrono::steady_clock::time_point start)
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
}

/**
 * @brief Log the per-item rejections inside a `_bulk` response body that still returned HTTP 200 overall.
 *        OpenSearch reports these inside `errors`/`items[]` rather than as a transport-level error, so
 * `extractErrorInfo` (which only understands the top-level `{"error": {...}}` shape) doesn't see them.
 *        Rejections are aggregated by error type and reason and reported as one entry per distinct pair,
 * since a single bulk can carry up to ELEMENTS_PER_BULK of them.
 *
 * @param responseJson Parsed response body.
 * @param indexName Name of the index the bulk was sent to.
 */
static inline void logBulkItemErrors(const nlohmann::json& responseJson, const std::string& indexName)
{
    if (!responseJson.value("errors", false) || !responseJson.contains("items"))
    {
        return;
    }

    // Keyed by (type, reason), holding the number of items rejected with it and the first id seen for it.
    std::map<std::pair<std::string, std::string>, std::pair<std::size_t, std::string>> rejections;

    for (const auto& item : responseJson.at("items"))
    {
        for (const auto& entry : item.items())
        {
            const auto& itemData = entry.value();
            if (itemData.contains("error"))
            {
                // Scoped per item: a field that is not the string it is expected to be (an `_id` that
                // arrives as null, for instance) must not abort the remaining rejections, nor bubble up
                // and make the caller report a parse failure that never happened.
                try
                {
                    std::string id, type, reason;
                    if (itemData.contains("_id"))
                    {
                        id = itemData.at("_id").get_ref<const std::string&>();
                    }

                    const auto& error = itemData.at("error");
                    if (error.contains("type"))
                    {
                        type = error.at("type").get_ref<const std::string&>();
                    }
                    if (error.contains("reason"))
                    {
                        reason = error.at("reason").get_ref<const std::string&>();
                    }

                    // The document id is partly agent-controlled and the reason echoes the indexer's own error
                    // text, so strip control characters to keep either from forging log lines.
                    sanitizeLogText(id);
                    sanitizeLogText(type);
                    sanitizeLogText(reason);

                    auto& rejection = rejections[std::make_pair(type, reason)];
                    if (rejection.first++ == 0)
                    {
                        rejection.second = std::move(id);
                    }
                }
                catch (const nlohmann::json::exception&)
                {
                    logWarn(IC_NAME, "Unparseable rejection entry in the '%s' bulk response.", indexName.c_str());
                }
            }
        }
    }

    for (const auto& [error, rejection] : rejections)
    {
        logWarn(IC_NAME,
                "%zu document(s) rejected by index '%s' - type: '%s', reason: '%s', sample id: '%s'",
                rejection.first,
                indexName.c_str(),
                error.first.c_str(),
                error.second.c_str(),
                rejection.second.c_str());
    }
}

/**
 * @brief Log the failures reported inside a `_delete_by_query` response body that returned HTTP 200 overall.
 *        That shape carries no `errors` flag, so a partially failed delete is otherwise indistinguishable
 * from a fully successful one.
 *
 * @param responseJson Parsed response body.
 * @param indexName Name of the index the query was sent to.
 */
static inline void logDeleteByQueryIssues(const nlohmann::json& responseJson, const std::string& indexName)
{
    if (!responseJson.contains("failures"))
    {
        // Not a delete by query response.
        return;
    }

    const auto versionConflicts = responseJson.value("version_conflicts", 0);
    const auto& failures = responseJson.at("failures");

    if (versionConflicts == 0 && failures.empty())
    {
        return;
    }

    std::string sampleId, sampleReason;
    if (!failures.empty())
    {
        const auto& failure = failures.at(0);
        sampleId = failure.value("id", "");
        if (failure.contains("cause"))
        {
            // Document-level failure.
            sampleReason = failure.at("cause").value("reason", "");
        }
        else if (failure.contains("reason") && failure.at("reason").is_object())
        {
            // Search-phase failure: no document id, the cause sits under "reason" instead.
            sampleReason = failure.at("reason").value("reason", "");
        }

        // Same exposure as the bulk path: the id is partly agent-controlled and the reason echoes the
        // indexer's own error text.
        sanitizeLogText(sampleId);
        sanitizeLogText(sampleReason);
    }

    logWarn(IC_NAME,
            "Delete by query on index '%s' completed with issues - version_conflicts: %d, failures: %zu, sample id: "
            "'%s', sample reason: '%s'",
            indexName.c_str(),
            versionConflicts,
            failures.size(),
            sampleId.c_str(),
            sampleReason.c_str());
}

/**
 * @brief Report the issues carried by a response body that returned HTTP 200 overall, for both the `_bulk`
 *        and the `_delete_by_query` shapes.
 *
 * @param indexName Name of the index the request was sent to.
 * @param responseBody Raw response body.
 */
static inline void logResponseIssues(const std::string& indexName, const std::string& responseBody) noexcept
{
    // Skip the parse for the common, fully successful `_bulk` case: that body can reach several MB at full
    // bulk size and holds nothing worth reporting. A `_delete_by_query` response never carries "errors":true
    // regardless of its outcome, so it is told apart by its "failures" key instead - those bodies are small
    // either way.
    // Tolerate whitespace around the separator: a body serialized as `"errors" : true` must not slip
    // through the fast path, or the rejections it carries would go unreported exactly as before this fix.
    const auto errorsKey = responseBody.find(R"("errors")");
    const auto hasBulkErrors = errorsKey != std::string::npos &&
                               responseBody.find("true", errorsKey) < responseBody.find_first_of(",}", errorsKey);
    const auto looksLikeDeleteByQuery = responseBody.find(R"("failures")") != std::string::npos;
    if (!hasBulkErrors && !looksLikeDeleteByQuery)
    {
        return;
    }

    try
    {
        const auto responseJson = nlohmann::json::parse(responseBody);
        logBulkItemErrors(responseJson, indexName);
        logDeleteByQueryIssues(responseJson, indexName);
    }
    catch (const std::exception&)
    {
        logError(IC_NAME, "Failed to parse response body JSON.");
    }
}

// ------- IndexerConnector methods implementation -------

nlohmann::json IndexerConnector::getAgentDocumentsIds(const std::string& url,
                                                      const std::string& agentId,
                                                      const SecureCommunication& secureCommunication) const
{
    nlohmann::json postData;
    nlohmann::json responseJson;
    constexpr auto ELEMENTS_PER_QUERY {10000}; // The max value for queries is 10000 in the wazuh-indexer.
    std::string scrollId;

    postData["query"]["match"]["agent.id"] = agentId;
    postData["size"] = ELEMENTS_PER_QUERY;
    postData["_source"] = nlohmann::json::array({"_id"});

    {
        const auto onSuccess = [&responseJson, &scrollId](const std::string& response)
        {
            responseJson = nlohmann::json::parse(response);
            scrollId = responseJson.at("_scroll_id").get_ref<const std::string&>();
        };

        const auto onError = [this](const std::string& error, const long statusCode, const std::string& errorBody)
        {
            if (statusCode >= 400 && statusCode < 500)
            {
                std::string type, reason;
                extractErrorInfo(errorBody, type, reason);

                if (!type.empty() && !reason.empty())
                {
                    logWarn(IC_NAME,
                            "Failed to retrieve agent documents - type: '%s', reason: '%s'",
                            type.c_str(),
                            reason.c_str());
                }
            }
            throw std::runtime_error(explainError(error, m_requestTimeoutMs, SYNC_AGAIN));
        };

        HTTPRequest::instance().post(
            RequestParametersJson {.url = HttpURL(url + "/" + m_indexName + "/_search?scroll=1m"),
                                   .data = postData,
                                   .secureCommunication = secureCommunication},
            PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
            ConfigurationParameters {.timeout = m_requestTimeoutMs});
    }

    // If the response have more than ELEMENTS_PER_QUERY elements, we need to scroll.
    if (responseJson.at("hits").at("total").at("value").get<int>() > ELEMENTS_PER_QUERY)
    {
        const auto scrollUrl = url + "/_search/scroll";
        const auto scrollData = R"({"scroll":"1m","scroll_id":")" + scrollId + "\"}";

        const auto onError = [this](const std::string& error, const long, const std::string& /*errorBody*/)
        {
            throw std::runtime_error(explainError(error, m_requestTimeoutMs, SYNC_AGAIN));
        };

        const auto onSuccess = [&responseJson](const std::string& response)
        {
            auto newResponse = nlohmann::json::parse(response);
            for (const auto& hit : newResponse.at("hits").at("hits"))
            {
                responseJson.at("hits").at("hits").push_back(hit);
            }
        };

        while (responseJson.at("hits").at("hits").size() < responseJson.at("hits").at("total").at("value").get<int>())
        {
            HTTPRequest::instance().post(RequestParameters {.url = HttpURL(scrollUrl),
                                                            .data = scrollData,
                                                            .secureCommunication = secureCommunication},
                                         PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                                         ConfigurationParameters {.timeout = m_requestTimeoutMs});
        }
    }

    // Delete the scroll id.
    const auto deleteScrollUrl = url + "/_search/scroll/" + scrollId;

    const auto onError = [&](const std::string& error, const long statusCode, const std::string& errorBody)
    {
        if (error == TIMEOUT_ERROR)
        {
            logDebug2(IC_NAME, "The indexer did not answer to the deletion of a scroll, which expires by itself.");
            return;
        }
        logError(IC_NAME, "%s, status code: %ld, response body: %s.", error.c_str(), statusCode, errorBody.c_str());
        // print payload
        logError(IC_NAME, "Url: %s", deleteScrollUrl.c_str());
    };
    const auto onSuccess = [](const std::string& response)
    {
        logDebug2(IC_NAME, "Response: %s", response.c_str());
    };

    HTTPRequest::instance().delete_(
        RequestParameters {.url = HttpURL(deleteScrollUrl), .secureCommunication = secureCommunication},
        PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
        ConfigurationParameters {.timeout = m_requestTimeoutMs});

    return responseJson;
}

void IndexerConnector::sendBulkReactive(const std::vector<std::pair<std::string, bool>>& actions,
                                        const std::string& url,
                                        const SecureCommunication& secureCommunication,
                                        const int depth)
{
    if (depth > RECURSIVE_MAX_DEPTH)
    {
        throw std::runtime_error("Error 413 recursion limit reached, cannot split further.");
    }

    std::string bulkData;
    // Iterate over the actions vector and build the bulk data.
    // If the element is marked as deleted, the element will be deleted from the indexer.
    // If the element is not marked as deleted, the element will be added to the indexer.
    for (const auto& [id, deleted] : actions)
    {
        if (deleted)
        {
            builderBulkDelete(bulkData, id, m_indexName);
        }
        else
        {
            std::string data;
            if (!m_db->get(id, data))
            {
                throw std::runtime_error("Failed to get data from the database.");
            }
            builderBulkIndex(bulkData, id, m_indexName, data);
        }
    }

    if (!bulkData.empty())
    {
        const auto onSuccess = [this](const std::string& response)
        {
            logDebug2(IC_NAME, "Response: %s", response.c_str());
            logResponseIssues(m_indexName, response);
        };

        const auto start = std::chrono::steady_clock::now();
        const auto onError = [this, &actions, &url, &secureCommunication, depth, start](
                                 const std::string& error, const long statusCode, const std::string& errorBody)
        {
            // Handle 4xx errors with detailed logging
            if (statusCode >= 400 && statusCode < 500)
            {
                std::string type, reason;
                extractErrorInfo(errorBody, type, reason);

                if (!type.empty() && !reason.empty())
                {
                    logWarn(IC_NAME,
                            "Sync operation failed for index '%s' - type: '%s', reason: '%s'",
                            m_indexName.c_str(),
                            type.c_str(),
                            reason.c_str());
                }
            }

            if (statusCode == HTTP_CONTENT_LENGTH)
            {
                logWarn(IC_NAME, "The request is too large. Splitting the bulk data.");
                if (actions.size() == 1)
                {
                    logError(IC_NAME, "One document is too large, cannot split further.");
                    throw std::runtime_error("Single-document 413, cannot split further.");
                }

                auto mid = actions.begin() + std::ptrdiff_t(actions.size() / 2);
                std::vector<std::pair<std::string, bool>> left(actions.begin(), mid);
                std::vector<std::pair<std::string, bool>> right(mid, actions.end());

                sendBulkReactive(left, url, secureCommunication, depth + 1);
                sendBulkReactive(right, url, secureCommunication, depth + 1);
            }
            else if (statusCode == HTTP_VERSION_CONFLICT)
            {
                logDebug2(IC_NAME, "Document version conflict, sync omitted.");
                throw std::runtime_error("Document version conflict, sync omitted.");
            }
            else if (statusCode == HTTP_TOO_MANY_REQUESTS)
            {
                logDebug2(IC_NAME, "Too many requests, sync ommited.");
                throw std::runtime_error("Too many requests, sync ommited.");
            }
            else
            {
                throw std::runtime_error(reportError(error, statusCode, errorBody, elapsedMs(start), SYNC_AGAIN));
            }
        };

        HTTPRequest::instance().post(
            RequestParameters {.url = HttpURL(url), .data = bulkData, .secureCommunication = secureCommunication},
            PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
            ConfigurationParameters {.timeout = m_dataRequestTimeoutMs});
    }
}

void IndexerConnector::diff(const nlohmann::json& responseJson,
                            const std::string& agentId,
                            const SecureCommunication& secureCommunication,
                            const std::shared_ptr<ServerSelector>& selector,
                            const std::unordered_set<std::string>& keep)
{
    std::vector<std::pair<std::string, bool>> status;
    std::vector<std::pair<std::string, bool>> actions;

    // Move elements to vector.
    for (const auto& hit : responseJson.at("hits").at("hits"))
    {
        if (hit.contains("_id"))
        {
            status.emplace_back(hit.at("_id").get_ref<const std::string&>(), false);
        }
    }

    // Iterate over the database and check if the element is in the status vector. The trailing separator keeps
    // this an exact per-agent scan: without it, a shorter agent ID prefix-matches a longer sibling's keys too
    // (RocksDBIterator::valid() is a raw prefix check with no key-boundary awareness).
    // Named local, not passed inline: seek() takes the key as a non-owning string_view and RocksDBIterator
    // only reads through it lazily (on the range-for's begin()), so a temporary here would already be destroyed
    // by the time it's read.
    const auto agentPrefix = agentId + "_";
    std::size_t mirrorEntryCount {0};
    for (const auto& [key, value] : m_db->seek(agentPrefix))
    {
        ++mirrorEntryCount;
        bool found {false};
        for (auto& [id, data] : status)
        {
            // If the element is found, mark it as found.
            if (key.compare(id) == 0)
            {
                data = true;
                found = true;
                break;
            }
        }

        // If the element is not found, add it to the actions vector. This element will be added to the indexer.
        if (!found)
        {
            actions.emplace_back(key, false);
        }
    }

    // Iterate over the status vector and check if the element is marked as not found.
    // This means that the element is in the indexer but not in the database. To solve this, the element will be
    // deleted. An empty mirror is no exception: on a node that has never processed the agent (it has just moved
    // there from another cluster node) this removes the previous node's documents, and the full sync the agent is
    // sending to this node reinserts the current ones. The same deletion on a node that did process the agent means
    // the mirror was lost, so the event is worth a log line either way.
    std::size_t deletions {0};
    for (const auto& [id, data] : status)
    {
        if (!data && keep.count(id) == 0)
        {
            actions.emplace_back(id, true);
            ++deletions;
        }
    }

    if (mirrorEntryCount == 0 && deletions > 0)
    {
        logWarn(IC_NAME,
                "Local mirror holds no entry for agent '%s': deleting the %zu document(s) the index reports for it. "
                "Expected when the agent has just moved to this node; otherwise the mirror was lost.",
                agentId.c_str(),
                deletions);
    }

    auto url = selector->getNext();
    url.append("/_bulk?refresh=wait_for");

    sendBulkReactive(actions, url, secureCommunication);
}

std::string IndexerConnector::hashMappings(const std::string& mappings)
{
    // Using SHA1
    Utils::HashData hash;
    hash.update(mappings.c_str(), mappings.size());
    return Utils::asciiToHex(hash.hash());
}

void IndexerConnector::validateMappings(const nlohmann::json& templateData,
                                        const std::string& server,
                                        const SecureCommunication& secureCommunication)
{
    if (templateData.contains("template") && templateData["template"].contains("mappings"))
    {
        // Get template mappings.
        auto& templateMappings = templateData["template"]["mappings"];

        const auto onError = [this](const std::string& error, const long statusCode, const std::string& responseBody)
        {
            throw std::runtime_error(reportError(error,
                                                 statusCode,
                                                 responseBody,
                                                 m_stepTimeoutMs,
                                                 "It is tried again later, unless the index is already deleted. "));
        };

        const auto onSuccess = [](const std::string&)
        {
            // Not used
        };

        // Whether the indexer refused a request. After any other failure it may have been applied, or be accepted
        // later.
        const auto isRefusal = [](const long statusCode)
        {
            return statusCode == HTTP_BAD_REQUEST || statusCode == HTTP_FORBIDDEN;
        };
        const auto describe =
            [](const std::string& error, const long statusCode, const std::string& body, const long waitedMs)
        {
            return error == TIMEOUT_ERROR
                       ? explainError(error, waitedMs)
                       : error + ", status code: " + std::to_string(statusCode) + ", response body: " + body;
        };
        // The answer to a request that changes nothing, or null if what it asks for may not exist and does not. Unless
        // the indexer refuses it, another manager may be migrating the index: the attempt is repeated instead of using
        // the fallback.
        const auto lookUp = [&](const std::string& url, const bool optional = false)
        {
            nlohmann::json answer;
            HTTPRequest::instance().get(
                RequestParameters {.url = HttpURL(url), .secureCommunication = secureCommunication},
                PostRequestParameters {.onSuccess = [&answer](const std::string& response)
                                       { answer = nlohmann::json::parse(response, nullptr, false); },
                                       .onError =
                                           [&](const std::string& error, const long statusCode, const std::string& body)
                                       {
                                           if (statusCode == HTTP_NOT_FOUND && optional)
                                           {
                                               return;
                                           }
                                           if (isRefusal(statusCode))
                                           {
                                               onError(error, statusCode, body);
                                           }
                                           throw PostponedElementException(
                                               describe(error, statusCode, body, m_requestTimeoutMs));
                                       }},
                ConfigurationParameters {.timeout = m_requestTimeoutMs});
            return answer;
        };

        const auto indexUrl = server + "/" + m_indexName;
        // The backup is looked up by its own name, which only needs access to that index.
        const auto backupUrl = indexUrl + "-backup";

        // Get current mappings.
        auto currentMappings = lookUp(indexUrl + "/_mapping", true);
        if (currentMappings.is_discarded() || currentMappings.is_null())
        {
            throw std::runtime_error("Couldn't retrieve current mappings.");
        }

        const auto backupAge = [&]()
        {
            std::optional<std::chrono::milliseconds> age;
            const auto settings = lookUp(backupUrl + "/_settings?filter_path=*.settings.index.creation_date", true);
            if (!settings.is_null())
            {
                // By the clock of the indexer, which dated the backup.
                const auto now = lookUp(server + "/_cat/health?h=epoch&format=json");
                const auto& index = settings.at(m_indexName + "-backup").at("settings").at("index");
                age = std::chrono::seconds(std::stoll(now.at(0).at("epoch").get<std::string>())) -
                      std::chrono::milliseconds(std::stoll(index.at("creation_date").get<std::string>()));
            }
            return age;
        };
        // For the requests whose failure does not stop a migration.
        const auto onOptionalError = [](const std::string& error, const long statusCode, const std::string& body)
        {
            logDebug2(IC_NAME, "%s, status code: %ld, response body: %s.", error.c_str(), statusCode, body.c_str());
        };
        // The indexer refuses to delete a backup while it is read-only, which is as long as its manager needs it.
        const auto deleteBackup = [&]()
        {
            auto deleted {true};
            HTTPRequest::instance().put(RequestParameters {.url = HttpURL(backupUrl + "/_settings"),
                                                           .data = R"({"index":{"blocks":{"read_only":false}}})",
                                                           .secureCommunication = secureCommunication},
                                        PostRequestParameters {.onSuccess = onSuccess, .onError = onOptionalError},
                                        ConfigurationParameters {.timeout = m_stepTimeoutMs});
            HTTPRequest::instance().delete_(
                RequestParameters {.url = HttpURL(backupUrl), .secureCommunication = secureCommunication},
                PostRequestParameters {.onSuccess = onSuccess,
                                       .onError =
                                           [&](const std::string& error, const long statusCode, const std::string& body)
                                       {
                                           // Another manager may have just deleted it.
                                           deleted = statusCode == HTTP_NOT_FOUND;
                                           if (!deleted)
                                           {
                                               logWarn(IC_NAME,
                                                       "Unable to delete the backup index '%s-backup': %s.",
                                                       m_indexName.c_str(),
                                                       describe(error, statusCode, body, m_stepTimeoutMs).c_str());
                                           }
                                       }},
                ConfigurationParameters {.timeout = m_stepTimeoutMs});
            return deleted;
        };
        const auto documentCount = [&](const std::string& indexName)
        {
            const auto countResponse = lookUp(server + "/" + indexName + "/_count?filter_path=count");
            if (!countResponse.contains("count"))
            {
                throw std::runtime_error("Couldn't retrieve the document count of '" + indexName + "'.");
            }
            return countResponse.at("count").get<uint64_t>();
        };

        // Without an answer, or with a server error, the index may be blocked: the rollback of the failure removes the
        // block.
        const auto onBlockError = [&](const std::string& error, const long statusCode, const std::string& responseBody)
        {
            m_blockedIndex = m_blockedIndex || statusCode == NOT_USED || statusCode >= 500;
            onError(error, statusCode, responseBody);
        };

        // Calculating hashes.
        auto hashTemplateMappings = hashMappings(templateMappings.dump());
        auto hashCurrentMappings = hashMappings(currentMappings[m_indexName]["mappings"].dump());
        if (hashTemplateMappings == hashCurrentMappings)
        {
            // Matching mappings only prove that the index was recreated, not that the reindex from the backup
            // finished, so the backup is deleted only when it holds no more documents than the index.
            const auto removeOrphanBackup = [&]()
            {
                const auto age = backupAge();
                if (!age)
                {
                    return;
                }

                const auto backupDocuments = documentCount(m_indexName + "-backup");
                const auto indexDocuments = documentCount(m_indexName);
                if (backupDocuments > indexDocuments)
                {
                    logWarn(IC_NAME,
                            "Keeping backup index '%s-backup' with %llu documents: index '%s' holds %llu, so a "
                            "migration may not have finished.",
                            m_indexName.c_str(),
                            static_cast<unsigned long long>(backupDocuments),
                            m_indexName.c_str(),
                            static_cast<unsigned long long>(indexDocuments));
                    return;
                }

                // The reindex of a recent one may be running.
                if (*age < BACKUP_COPY_TIME)
                {
                    return;
                }

                logInfo(IC_NAME, "Deleting orphan backup index '%s-backup'.", m_indexName.c_str());
                deleteBackup();
            };

            // The cleanup is optional: a failure in it is not a failure of the mappings validation.
            try
            {
                removeOrphanBackup();
            }
            catch (const std::exception& e)
            {
                logWarn(IC_NAME, "Unable to clean up the backup index '%s-backup': %s.", m_indexName.c_str(), e.what());
            }
        }
        else
        {
            logDebug2(IC_NAME,
                      "Current mappings '%s' do not match the expected mappings '%s'.",
                      hashCurrentMappings.c_str(),
                      hashTemplateMappings.c_str());

            // Get settings of the index.
            auto currentSettings = lookUp(indexUrl + "/_settings");
            if (currentSettings.is_discarded())
            {
                throw std::runtime_error("Invalid current settings retrieved.");
            }

            // A manager that stopped may have left it blocked: the rollback of a failure removes that block too. The
            // block is null in an index that somebody made as a clone of another one.
            m_blockedIndex = m_blockedIndex || currentSettings[m_indexName]["settings"]["index"].value(
                                                   "/blocks/write"_json_pointer, nlohmann::json {}) == "true";

            // Only one manager of the cluster migrates the index. The others wait for it, and one of them does it if
            // the first one does not finish.
            const auto age = backupAge();
            if (age && *age < BACKUP_SWAP_TIME)
            {
                throw PostponedElementException("Another manager may be migrating the index");
            }
            if (age && *age < BACKUP_COPY_TIME && documentCount(m_indexName + "-backup") > documentCount(m_indexName))
            {
                throw std::runtime_error(
                    "The backup index has more documents than the index, so its reindex may be running");
            }
            if (age)
            {
                logDebug2(IC_NAME, "Deleting previous backup index '%s-backup'.", m_indexName.c_str());
                if (!deleteBackup())
                {
                    throw std::runtime_error("The previous backup index is still there");
                }
            }

            // Block write operations to the index.
            logDebug2(IC_NAME, "Blocking write operations to index '%s'.", m_indexName.c_str());
            HTTPRequest::instance().put(
                RequestParametersJson {.url = HttpURL(indexUrl + "/_block/write"),
                                       .secureCommunication = secureCommunication},
                PostRequestParameters {.onSuccess = [this](const std::string& response) { m_blockedIndex = true; },
                                       .onError = onBlockError},
                ConfigurationParameters {.timeout = m_stepTimeoutMs});

            // Prepare clone settings. The backup is hidden, so that a search on the pattern of the index does not find
            // it.
            std::string cloneSettings =
                R"({"settings":{"index":{"number_of_shards":)" +
                currentSettings[m_indexName]["settings"]["index"]["number_of_shards"].get_ref<const std::string&>() +
                R"(,"number_of_replicas":)" +
                currentSettings[m_indexName]["settings"]["index"]["number_of_replicas"].get_ref<const std::string&>() +
                R"(,"hidden":true}}})";

            logDebug2(IC_NAME, "Cloning index '%s' to '%s-backup'.", m_indexName.c_str(), m_indexName.c_str());
            const auto onCloneError = [&](const std::string& error, const long statusCode, const std::string& body)
            {
                // The second answer is the one of a backup that is already read-only.
                if ((statusCode == HTTP_BAD_REQUEST && isResourceAlreadyExists(body)) ||
                    (statusCode == HTTP_FORBIDDEN && body.find("cluster_block_exception") != std::string::npos))
                {
                    throw PostponedElementException("Another manager has just made the backup index");
                }
                onError(error, statusCode, body);
            };
            // The index is only deleted once the backup has its documents and is read-only: a manager of an earlier
            // version deletes any backup that it finds to make its own. That is also why a backup is left when one of
            // these requests fails: it may be the one that another manager is using.
            auto acknowledged {false};
            const auto onAcknowledgement = [&acknowledged](const std::string& response)
            {
                const auto answer = nlohmann::json::parse(response, nullptr, false);
                acknowledged = answer.is_object() && answer.value("shards_acknowledged", false);
            };
            HTTPRequest::instance().put(
                RequestParameters {.url = HttpURL(indexUrl + "/_clone/" + m_indexName + "-backup"),
                                   .data = cloneSettings,
                                   .secureCommunication = secureCommunication},
                PostRequestParameters {.onSuccess = onAcknowledgement, .onError = onCloneError},
                ConfigurationParameters {.timeout = m_stepTimeoutMs});
            if (!acknowledged)
            {
                // It has no documents, as when no node has room for it.
                deleteBackup();
                throw std::runtime_error("The indexer did not complete the backup index");
            }
            HTTPRequest::instance().put(RequestParametersJson {.url = HttpURL(backupUrl + "/_block/read_only"),
                                                               .secureCommunication = secureCommunication},
                                        PostRequestParameters {.onSuccess = onAcknowledgement, .onError = onError},
                                        ConfigurationParameters {.timeout = m_stepTimeoutMs});
            if (!acknowledged)
            {
                throw std::runtime_error("The indexer did not protect the backup index");
            }

            // Delete index
            logDebug2(IC_NAME, "Deleting index '%s'.", m_indexName.c_str());
            HTTPRequest::instance().delete_(
                RequestParameters {.url = HttpURL(indexUrl), .secureCommunication = secureCommunication},
                PostRequestParameters {.onSuccess =
                                           [this](const std::string& response)
                                       {
                                           m_blockedIndex = false;
                                           m_deletedIndex = true;
                                       },
                                       .onError =
                                           [&](const std::string& error, const long statusCode, const std::string& body)
                                       {
                                           // The index stays, and the other managers would wait for its backup.
                                           if (isRefusal(statusCode))
                                           {
                                               deleteBackup();
                                           }
                                           onError(error, statusCode, body);
                                       }},
                ConfigurationParameters {.timeout = m_stepTimeoutMs});

            // Otherwise the reindex creates the index with the mappings of the template with the highest priority,
            // which may be one of the user. The settings are left to that template. The documents are copied even if
            // this fails.
            HTTPRequest::instance().put(RequestParametersJson {.url = HttpURL(indexUrl),
                                                               .data = {{"mappings", templateMappings}},
                                                               .secureCommunication = secureCommunication},
                                        PostRequestParameters {.onSuccess = onSuccess, .onError = onOptionalError},
                                        ConfigurationParameters {.timeout = m_requestTimeoutMs});

            // Reindex data. Only the documents the index lacks: what the managers write to it while the reindex runs is
            // newer than the backup.
            std::string reindexData = R"({"conflicts":"proceed","source":{"index":")" + m_indexName + "-backup" +
                                      R"(","size":)" + std::to_string(REINDEX_BATCH_SIZE) +
                                      R"(},"dest":{"op_type":"create","index":")" + m_indexName + R"("}})";
            logDebug2(IC_NAME,
                      "Reindexing data from '%s-backup' to '%s'. With data: %s",
                      m_indexName.c_str(),
                      m_indexName.c_str(),
                      reindexData.c_str());

            // The indexer goes on with a reindex whose client leaves, and answers 200 to one that somebody cancels. The
            // backup is kept unless the reindex finished, and a later start removes it once the index holds as many
            // documents.
            std::optional<std::string> unfinished;
            const auto onReindexAnswer = [&unfinished](const std::string& response)
            {
                const auto answer = nlohmann::json::parse(response, nullptr, false);
                if (!answer.is_object() || answer.contains("canceled"))
                {
                    unfinished = response;
                }
            };
            const auto onReindexError =
                [&](const std::string& error, const long statusCode, const std::string& responseBody)
            {
                // The last two are the answers of a proxy that waits less than this request.
                if (statusCode != NOT_USED && statusCode != HTTP_BAD_GATEWAY && statusCode != HTTP_GATEWAY_TIMEOUT)
                {
                    onError(error, statusCode, responseBody);
                }
                unfinished = error == TIMEOUT_ERROR ? "it may go on in the indexer" : error;
            };

            auto start = std::chrono::high_resolution_clock::now();
            HTTPRequest::instance().post(
                RequestParameters {.url = HttpURL(server + "/_reindex"),
                                   .data = reindexData,
                                   .secureCommunication = secureCommunication},
                PostRequestParameters {.onSuccess = onReindexAnswer, .onError = onReindexError},
                ConfigurationParameters {.timeout = m_dataRequestTimeoutMs});
            auto end = std::chrono::high_resolution_clock::now();
            if (unfinished)
            {
                logWarn(
                    IC_NAME,
                    "The reindex of index '%s' is not known to have finished after %ld seconds: %s. The backup index "
                    "'%s-backup' is kept until a later start finds that no document is missing.",
                    m_indexName.c_str(),
                    std::chrono::round<std::chrono::seconds>(end - start).count(),
                    unfinished->c_str(),
                    m_indexName.c_str());
                return;
            }

            logInfo(IC_NAME,
                    "It tooks '%ld' seconds to reindex the index '%s'.",
                    std::chrono::duration_cast<std::chrono::seconds>(end - start).count(),
                    m_indexName.c_str());

            // Delete backup index.
            logDebug2(IC_NAME, "Deleting backup index '%s-backup'.", m_indexName.c_str());
            deleteBackup();
        }
    }
    else
    {
        throw std::runtime_error("Invalid template.");
    }
}

void IndexerConnector::rollbackIndexChanges(const std::string& server, const SecureCommunication& secureCommunication)
{
    if (m_blockedIndex)
    {
        const auto onError = [this](const std::string& error, const long statusCode, const std::string& errorBody)
        {
            throw std::runtime_error(reportError(error, statusCode, errorBody, m_stepTimeoutMs));
        };

        const auto onSuccess = [](const std::string&)
        {
            // Not used
        };

        // Unblock write operations to the index.
        logDebug2(IC_NAME, "Unblocking write operations to index '%s'.", m_indexName.c_str());
        HTTPRequest::instance().put(RequestParameters {.url = HttpURL(server + "/" + m_indexName + "/_settings"),
                                                       .data = R"({"index":{"blocks":{"write":false}}})",
                                                       .secureCommunication = secureCommunication},
                                    PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                                    ConfigurationParameters {.timeout = m_stepTimeoutMs});

        m_blockedIndex = false;
        m_pendingRollback = false;
    }
}

void IndexerConnector::initialize(const nlohmann::json& templateData,
                                  const nlohmann::json& updateMappingsData,
                                  const std::shared_ptr<ServerSelector>& selector,
                                  const SecureCommunication& secureCommunication)
{
    // Define the error callback
    auto onError = [this](const std::string& error, const long statusCode, const std::string& errorBody)
    {
        // Special case: Resource already exists during initialization - SILENCE
        if (statusCode == HTTP_BAD_REQUEST && isResourceAlreadyExists(errorBody))
        {
            return; // Silently continue, don't throw
        }

        // Special case: Template priority conflict - reported, the start goes on.
        if (statusCode == HTTP_BAD_REQUEST && isTemplatePriorityConflict(errorBody))
        {
            std::string type, reason;
            if (nlohmann::json::accept(errorBody))
            {
                extractErrorInfo(errorBody, type, reason);
            }
            sanitizeLogText(reason);
            constexpr auto MESSAGE {
                "Index template '%s_template' was rejected: %s. Another template with the same priority matches "
                "index '%s'."};
            if (m_exclusiveTemplate)
            {
                logWarn(IC_NAME, MESSAGE, m_indexName.c_str(), reason.c_str(), m_indexName.c_str());
            }
            else
            {
                logDebug2(IC_NAME, MESSAGE, m_indexName.c_str(), reason.c_str(), m_indexName.c_str());
            }
            return;
        }

        // Extract error info once for all 4xx cases
        std::string type, reason;
        if (statusCode >= 400 && statusCode < 500)
        {
            extractErrorInfo(errorBody, type, reason);
        }

        // Special case: Shard limit exceeded - LOG WITH RECOMMENDATION
        if (statusCode == HTTP_BAD_REQUEST && isShardLimitError(errorBody))
        {
            logWarn(IC_NAME,
                    "Indexer request failed - type: '%s', reason: '%s' - Consider increasing "
                    "cluster.max_shards_per_node setting",
                    type.c_str(),
                    reason.c_str());

            std::string errorMessage = error;
            if (statusCode != NOT_USED)
            {
                errorMessage += " (Status code: " + std::to_string(statusCode) + ")";
            }
            throw std::runtime_error(errorMessage);
        }

        // Generic 4xx errors - LOG WITH DETAILS
        if (statusCode >= 400 && statusCode < 500)
        {
            if (!type.empty() && !reason.empty())
            {
                logWarn(IC_NAME, "Indexer request failed - type: '%s', reason: '%s'", type.c_str(), reason.c_str());
            }
            else
            {
                // Log with raw body for debugging when JSON parsing fails
                logWarn(IC_NAME,
                        "Indexer request failed - status: %ld, response: %s",
                        statusCode,
                        errorBody.empty() ? error.c_str() : errorBody.c_str());
            }
        }
        else if (statusCode >= 500)
        {
            // 5xx errors - server issues
            logError(IC_NAME, "Indexer server error - status: %ld, error: %s", statusCode, error.c_str());
        }
        else if (error != TIMEOUT_ERROR)
        {
            // Connection errors.
            logError(IC_NAME, "Indexer connection error: %s", error.c_str());
        }

        // Throw for all non-silenced errors
        auto errorMessage = explainError(error, m_requestTimeoutMs);
        if (statusCode != NOT_USED)
        {
            errorMessage += " (Status code: " + std::to_string(statusCode) + ")";
        }
        throw std::runtime_error(errorMessage);
    };

    // Define the success callback
    auto onSuccess = [](const std::string&)
    {
        // Not used
    };

    // Every request of an attempt goes to the same server: the one that confirms a step of a migration gets the next
    // one, even if the selector runs out of servers. A backup that no node has room for does that, because the cluster
    // turns red.
    const auto server = selector->getNext();

    // Initialize template.
    HTTPRequest::instance().put(
        RequestParametersJson {.url = HttpURL(server + "/_index_template/" + m_indexName + "_template"),
                               .data = templateData,
                               .secureCommunication = secureCommunication},
        PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
        ConfigurationParameters {.timeout = m_requestTimeoutMs});

    // Initialize Index.
    HTTPRequest::instance().put(RequestParametersJson {.url = HttpURL(server + "/" + m_indexName),
                                                       .data = templateData.at("template"),
                                                       .secureCommunication = secureCommunication},
                                PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                                ConfigurationParameters {.timeout = m_requestTimeoutMs});

    // The last attempt could not remove its block.
    if (m_pendingRollback)
    {
        rollbackIndexChanges(server, secureCommunication);
    }

    // At this point the template is already created or updated and the index initialized.
    try
    {
        validateMappings(templateData, server, secureCommunication);
        // This manager may have blocked the index just after another one had created it again.
        rollbackIndexChanges(server, secureCommunication);
        // Re-initialize Index in case no documents where reindexed.
        HTTPRequest::instance().put(RequestParametersJson {.url = HttpURL(server + "/" + m_indexName),
                                                           .data = templateData.at("template"),
                                                           .secureCommunication = secureCommunication},
                                    PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                                    ConfigurationParameters {.timeout = m_requestTimeoutMs});
    }
    catch (const PostponedElementException&)
    {
        // The initialization is tried again until the other manager finishes.
        throw;
    }
    catch (const std::exception& e)
    {
        logWarn(IC_NAME,
                "Failed to reindex for: %s. %s. Updating mappings fallback mechanism.",
                m_indexName.c_str(),
                e.what());
        m_pendingRollback = m_blockedIndex;
        rollbackIndexChanges(server, secureCommunication);
        // Re-initialize Index if it was not recreated during reindexing.
        if (m_deletedIndex)
        {
            HTTPRequest::instance().put(RequestParametersJson {.url = HttpURL(server + "/" + m_indexName),
                                                               .data = templateData.at("template"),
                                                               .secureCommunication = secureCommunication},
                                        PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                                        ConfigurationParameters {.timeout = m_requestTimeoutMs});
        }
        // Fallback legacy mechanism. Create new mappings after update.
        if (!updateMappingsData.empty())
        {
            HTTPRequest::instance().put(RequestParametersJson {.url = HttpURL(server + "/" + m_indexName + "/_mapping"),
                                                               .data = updateMappingsData,
                                                               .secureCommunication = secureCommunication},
                                        PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                                        ConfigurationParameters {.timeout = m_requestTimeoutMs});
        }
    }

    m_initialized = true;
    logInfo(IC_NAME, "IndexerConnector initialized successfully for index: %s.", m_indexName.c_str());
}

void IndexerConnector::preInitialization(
    const std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>&
        logFunction,
    const nlohmann::json& config)
{
    if (logFunction)
    {
        Log::assignLogFunction(logFunction);
    }

    // Get index name.
    m_indexName = config.at("name").get_ref<const std::string&>();

    // Not a user option: the <indexer> block of ossec.conf does not accept it.
    m_requestTimeoutMs = config.value("request_timeout_seconds", DEFAULT_REQUEST_TIMEOUT_SECONDS) * 1000;
    m_stepTimeoutMs = m_requestTimeoutMs * MIGRATION_STEP_TIMEOUT_FACTOR;
    m_dataRequestTimeoutMs = m_requestTimeoutMs * DATA_REQUEST_TIMEOUT_FACTOR;

    if (Utils::haveUpperCaseCharacters(m_indexName))
    {
        throw std::runtime_error("Index name must be lowercase: " + m_indexName);
    }
}

IndexerConnector::IndexerConnector(
    const nlohmann::json& config,
    const std::string& templatePath,
    const std::string& updateMappingsPath,
    const bool useSeekDelete,
    const std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>&
        logFunction,
    const uint32_t& timeout,
    const Utils::RocksDBCompression compression)
    : m_useSeekDelete(useSeekDelete)
{
    preInitialization(logFunction, config);

    m_db = std::make_unique<Utils::RocksDBWrapper>(MIRROR_BASE_PATH + m_indexName, true, true, true, compression);

    auto secureCommunication = SecureCommunication::builder();
    initConfiguration(secureCommunication, config);

    // Read template file.
    std::ifstream templateFile(templatePath);
    if (!templateFile.is_open())
    {
        throw std::runtime_error("Could not open template file: " + templatePath);
    }
    nlohmann::json templateData = nlohmann::json::parse(templateFile);

    // An exclusive template applies only to this index, over any wildcard template of another index name.
    m_exclusiveTemplate = config.contains("exclusive_template") && config.at("exclusive_template").get<bool>();
    if (m_exclusiveTemplate)
    {
        templateData["index_patterns"] = nlohmann::json::array({m_indexName});
        templateData["priority"] = EXCLUSIVE_TEMPLATE_PRIORITY;
    }

    // Read add mappings file.
    nlohmann::json updateMappingsData = nlohmann::json::object();
    if (!updateMappingsPath.empty())
    {

        std::ifstream updateMappingsFile(updateMappingsPath);
        if (!updateMappingsFile.is_open())
        {
            throw std::runtime_error("Could not open the update mappings file: " + updateMappingsPath);
        }
        updateMappingsData = nlohmann::json::parse(updateMappingsFile);
    }

    // Initialize publisher.
    auto selector {std::make_shared<ServerSelector>(config.at("hosts"), timeout, secureCommunication)};

    m_dispatcher = std::make_unique<ThreadDispatchQueue>(
        [this, selector, secureCommunication](std::queue<std::string>& dataQueue)
        {
            std::scoped_lock lock(m_syncMutex);

            if (m_stopping.load())
            {
                logDebug2(IC_NAME, "IndexerConnector is stopping, event processing will be skipped.");
                throw PostponedElementException("IndexerConnector is stopping, event processing will be skipped.");
            }

            const auto batchSize = dataQueue.size();

            // Accumulator for data to be sent to the indexer via bulk requests.
            std::string bulkData;

            // Accumulator for data to be sent to the indexer via query requests.
            nlohmann::json queryData;

            // Requests in the order they have to reach the indexer (true: delete by query). Only the operations of
            // the same agent have to keep their order: a delete by query must not run after the bulk that follows it,
            // which would remove the documents that bulk has just indexed. So the pending queries are sent before the
            // pending bulk, and the requests are cut only when a query arrives for an agent that already has
            // operations in the bulk. The agent is the first field of an id, which is the node name for the manager
            // agent in a cluster.
            std::vector<std::pair<bool, std::string>> requests;
            std::set<std::string> bulkAgents;
            const auto agentOf = [](const std::string& id)
            {
                return id.substr(0, id.find('_'));
            };
            const auto flushBulk = [&bulkData, &bulkAgents, &requests]()
            {
                if (!bulkData.empty())
                {
                    requests.emplace_back(false, std::move(bulkData));
                    bulkData.clear();
                }
                bulkAgents.clear();
            };
            const auto flushQuery = [&queryData, &requests]()
            {
                if (!queryData.empty())
                {
                    requests.emplace_back(true, queryData.dump());
                    queryData.clear();
                }
            };

            while (!dataQueue.empty())
            {
                auto data = dataQueue.front();
                dataQueue.pop();
                const auto parsedData = nlohmann::json::parse(data, nullptr, false);
                // If the data is not a valid JSON, log a warning and continue.
                if (parsedData.is_discarded())
                {
                    logWarn(IC_NAME, "Failed to parse event data: %s", data.c_str());
                    continue;
                }

                // If the data does not contain the required fields, log a warning and continue.
                if (!parsedData.contains("id") || !parsedData.contains("operation"))
                {
                    logWarn(IC_NAME, "Event required fields (id or operation) are missing: %s", data.c_str());
                    continue;
                }

                // Id is the unique identifier of the element.
                const auto& id = parsedData.at("id").get_ref<const std::string&>();

                // Operation is the action to be performed on the element.
                const auto& operation = parsedData.at("operation").get_ref<const std::string&>();

                // If the element should not be indexed, only delete it from the sync database.
                const auto noIndex = parsedData.contains("no-index") ? parsedData.at("no-index").get<bool>() : false;

                if (operation == "DELETED")
                {
                    if (m_useSeekDelete)
                    {
                        // Seek-delete publishers send the id without the version suffix their documents were
                        // indexed with ("<id>_<suffix>", see InventorySync::updateElementID in the vulnerability
                        // scanner), so the match is the exact id plus every key under "<id>_". A plain seek(id)
                        // would also sweep siblings sharing the byte prefix (CVE-2023-100 when deleting
                        // CVE-2023-1), and those sort before "<id>_", so the prefix scan has to be its own seek.
                        const auto deleteKey = [&](const std::string& key)
                        {
                            logDebug2(IC_NAME, "Added document for deletion with id: %s.", key.c_str());
                            if (!noIndex)
                            {
                                bulkAgents.insert(agentOf(key));
                                builderBulkDelete(bulkData, key, m_indexName);
                            }

                            m_db->delete_(key);
                        };

                        if (id.empty())
                        {
                            // An empty id would match every key under "_"; the exact lookup rejects it anyway.
                            logWarn(IC_NAME, "Ignoring DELETED event with an empty id: %s", data.c_str());
                        }
                        else
                        {
                            if (std::string value; m_db->get(id, value))
                            {
                                deleteKey(id);
                            }

                            // Named local: seek() only borrows the key as a string_view, read lazily on the
                            // loop's begin() - a temporary here would already be gone by then.
                            const auto idPrefix = id + "_";
                            for (const auto& [key, _] : m_db->seek(idPrefix))
                            {
                                deleteKey(key);
                            }
                        }
                    }
                    else
                    {
                        if (!noIndex)
                        {
                            bulkAgents.insert(agentOf(id));
                            builderBulkDelete(bulkData, id, m_indexName);
                        }

                        m_db->delete_(id);
                    }
                }
                else if (operation.compare("DELETED_BY_QUERY") == 0)
                {
                    logDebug2(IC_NAME, "Added document for deletion by query with id: %s.", id.c_str());
                    if (!noIndex)
                    {
                        if (bulkAgents.count(agentOf(id)))
                        {
                            flushQuery();
                            flushBulk();
                        }
                        builderDeleteByQuery(queryData, id);
                    }

                    // Named local: seek() only borrows the key as a string_view, read lazily on the loop's
                    // begin() - a temporary here would already be gone by then.
                    const auto idPrefix = id + "_";
                    for (const auto& [key, _] : m_db->seek(idPrefix))
                    {
                        m_db->delete_(key);
                    }
                }
                else
                {
                    logDebug2(IC_NAME, "Added document for insertion with id: %s.", id.c_str());
                    // If the data does not contain the required fields, log a warning and continue.
                    if (!parsedData.contains("data"))
                    {
                        logWarn(IC_NAME, "Event required field (data) is missing required fields: %s", data.c_str());
                        continue;
                    }

                    const auto dataString = parsedData.at("data").dump();
                    if (!noIndex)
                    {
                        bulkAgents.insert(agentOf(id));
                        builderBulkIndex(bulkData, id, m_indexName, dataString);
                    }
                    m_db->put(id, dataString);
                }
            }

            // Send data to the indexer to be processed.
            const auto processData =
                [this, &secureCommunication, batchSize](const std::string& data, const std::string& url)
            {
                const auto bulkSize = this->m_dispatcher->bulkSize();
                const auto start = std::chrono::steady_clock::now();
                constexpr auto SUCCESS_COUNT_TO_INCREASE_BULK_SIZE {5};

                const auto onSuccess = [this, bulkSize](const std::string& response)
                {
                    logDebug2(IC_NAME, "Response: %s", response.c_str());
                    logResponseIssues(m_indexName, response);

                    // If the request was successful and the current bulk size is less than ELEMENTS_PER_BULK, increase
                    // the bulk size if the success count is SUCCESS_COUNT_TO_INCREASE_BULK_SIZE

                    if (m_successCount < SUCCESS_COUNT_TO_INCREASE_BULK_SIZE)
                    {
                        m_successCount++;
                    }

                    m_error413FirstTime = false;

                    if (bulkSize < ELEMENTS_PER_BULK)
                    {
                        if (m_successCount < SUCCESS_COUNT_TO_INCREASE_BULK_SIZE)
                        {
                            logDebug2(IC_NAME,
                                      "Waiting for %d successful requests to increase the bulk size.",
                                      SUCCESS_COUNT_TO_INCREASE_BULK_SIZE - m_successCount);
                            return;
                        }

                        if (bulkSize * 2 > ELEMENTS_PER_BULK)
                        {
                            this->m_dispatcher->bulkSize(ELEMENTS_PER_BULK);
                            logDebug2(
                                IC_NAME, "Increasing the elements to be sent to the indexer: %d.", ELEMENTS_PER_BULK);
                        }
                        else
                        {
                            this->m_dispatcher->bulkSize(bulkSize * 2);
                            logDebug2(IC_NAME, "Increasing the elements to be sent to the indexer: %d.", bulkSize * 2);
                        }
                    }
                };

                const auto onError = [this, &data, bulkSize, batchSize, start](
                                         const std::string& error, const long statusCode, const std::string& errorBody)
                {
                    const auto retry = [this, &errorBody](const std::string& message)
                    {
                        const auto now = std::chrono::steady_clock::now();
                        if (!m_retryingSince)
                        {
                            m_retryingSince = now;
                        }
                        if (now - *m_retryingSince < SILENT_RETRY_TIME)
                        {
                            throw PostponedElementException(message);
                        }

                        // The reason the indexer gives (e.g. a circuit breaker) is what the operator needs to act on.
                        std::string type, reason;
                        if (nlohmann::json::accept(errorBody))
                        {
                            extractErrorInfo(errorBody, type, reason);
                        }
                        if (type.empty())
                        {
                            throw std::runtime_error(message);
                        }
                        sanitizeLogText(type);
                        sanitizeLogText(reason);
                        throw std::runtime_error(message + " Indexer error type: '" + type + "', reason: '" + reason +
                                                 "'.");
                    };

                    if (statusCode == HTTP_CONTENT_LENGTH)
                    {
                        m_successCount = 0;
                        if (bulkSize / 2 < MINIMAL_ELEMENTS_PER_BULK)
                        {
                            // If the bulk size is too small, log an error and throw an exception.
                            // This error will be fixed by the user by increasing the http.max_content_length value in
                            // the wazuh-indexer settings.
                            if (m_error413FirstTime == false)
                            {
                                m_error413FirstTime = true;
                                logError(IC_NAME,
                                         "The amount of elements to process is too small, review the "
                                         "'http.max_content_length' value in "
                                         "the wazuh-indexer settings. Current data size: %llu.",
                                         data.size());
                            }

                            throw std::runtime_error("The amount of elements to process is too small, review the "
                                                     "'http.max_content_length' value in "
                                                     "the wazuh-indexer settings.");
                        }
                        else
                        {
                            logDebug2(IC_NAME, "Reducing the elements to be sent to the indexer: %llu.", bulkSize / 2);
                            this->m_dispatcher->bulkSize(bulkSize / 2);
                            throw PostponedElementException("Bulk size is too large, reducing the elements to be sent "
                                                            "to the indexer.");
                        }
                    }
                    else if (statusCode == HTTP_VERSION_CONFLICT)
                    {
                        logDebug2(IC_NAME, "Document version conflict, retrying in 1 second.");
                        retry("Document version conflict, retrying in 1 second.");
                    }
                    else if (statusCode == HTTP_TOO_MANY_REQUESTS)
                    {
                        logDebug2(IC_NAME, "Too many requests, retrying in 1 second.");
                        retry("Too many requests, retrying in 1 second.");
                    }
                    else
                    {
                        // Handle 4xx errors with detailed logging
                        if (statusCode >= 400 && statusCode < 500)
                        {
                            std::string type, reason;
                            extractErrorInfo(errorBody, type, reason);

                            // Special case: Shard limit exceeded
                            if (statusCode == HTTP_BAD_REQUEST && isShardLimitError(errorBody))
                            {
                                logWarn(IC_NAME,
                                        "Document operation failed for index '%s' - type: '%s', reason: '%s' - "
                                        "Consider increasing cluster.max_shards_per_node setting",
                                        m_indexName.c_str(),
                                        type.c_str(),
                                        reason.c_str());
                            }
                            // Generic 4xx logging
                            else if (!type.empty() && !reason.empty())
                            {
                                logWarn(IC_NAME,
                                        "Document operation failed for index '%s' - type: '%s', reason: '%s'",
                                        m_indexName.c_str(),
                                        type.c_str(),
                                        reason.c_str());
                            }
                        }

                        if (error == TIMEOUT_ERROR)
                        {
                            // The same bulk would reach the limit again if the indexer needs longer for it.
                            const auto reducedSize = std::min<uint64_t>(bulkSize, batchSize) / 2;
                            if (reducedSize >= MINIMAL_ELEMENTS_PER_BULK)
                            {
                                m_successCount = 0;
                                logDebug2(
                                    IC_NAME, "Reducing the elements to be sent to the indexer: %llu.", reducedSize);
                                this->m_dispatcher->bulkSize(reducedSize);
                            }

                            const auto explanation = explainError(error,
                                                                  elapsedMs(start),
                                                                  "The documents of index '" + m_indexName +
                                                                      "' stay in the queue and will be sent again. ");
                            logWarn(IC_NAME, "%s.", explanation.c_str());
                            throw PostponedElementException(explanation);
                        }

                        logError(IC_NAME,
                                 "%s, status code: %ld, response body: %s.",
                                 error.c_str(),
                                 statusCode,
                                 errorBody.c_str());
                        throw std::runtime_error(error);
                    }
                };

                HTTPRequest::instance().post(
                    RequestParameters {.url = HttpURL(url), .data = data, .secureCommunication = secureCommunication},
                    PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                    ConfigurationParameters {.timeout = m_dataRequestTimeoutMs});
            };

            flushQuery();
            flushBulk();

            // Only what goes to the indexer needs it: the operations flagged no-index have already been applied to the
            // local mirror, so they neither wait for its initialization nor for an available server.
            if (requests.empty())
            {
                m_retryingSince.reset();
                m_mirrorWritesApplied += batchSize;
                return;
            }

            if (!m_initialized && m_initializeThread.joinable())
            {
                logDebug2(IC_NAME, "Waiting for initialization thread to process events.");
                m_initializeThread.join();
            }

            if (m_stopping.load())
            {
                logDebug2(IC_NAME, "IndexerConnector is stopping, event processing will be skipped.");
                throw PostponedElementException("IndexerConnector is stopping, event processing will be skipped.");
            }

            const auto serverUrl = selector->getNext();

            for (const auto& [isQuery, payload] : requests)
            {
                const auto& url = isQuery ? serverUrl + "/" + m_indexName + "/_delete_by_query?ignore_unavailable=true"
                                          : serverUrl + "/_bulk?refresh=wait_for";
                processData(payload, url);
            }
            // A retried batch resends the requests that already succeeded, so the streak ends with the whole batch.
            m_retryingSince.reset();
            m_mirrorWritesApplied += batchSize;
        },
        DATABASE_BASE_PATH + m_indexName,
        ELEMENTS_PER_BULK,
        UNLIMITED_QUEUE_SIZE,
        true,
        std::function<void(const std::string&)> {},
        compression,
        compression != Utils::RocksDBCompression::NONE);

    m_syncQueue = std::make_unique<ThreadSyncQueue>(
        // coverity[missing_lock]
        [this, selector, secureCommunication](const SyncRequest& request)
        {
            const auto& agentId = request.agentId;
            std::unique_lock lock(m_syncMutex);

            // Check if we should skip due to rate limit
            const auto now = std::chrono::system_clock::now();

            // Check if sync is already in progress for this agent
            if (m_syncInProgress.find(agentId) != m_syncInProgress.end())
            {
                logDebug2(IC_NAME, "Agent '%s' sync already in progress, skipping.", agentId.c_str());
                return;
            }

            // Check last successful sync time
            if (auto syncIt = m_lastSync.find(agentId); syncIt != m_lastSync.end())
            {
                const auto elapsed = std::chrono::duration_cast<std::chrono::minutes>(now - syncIt->second);
                if (elapsed.count() < MINIMAL_SYNC_TIME)
                {
                    logDebug2(IC_NAME,
                              "Agent '%s' sync blocked by rate limit (elapsed: %ld min, remaining: %ld min).",
                              agentId.c_str(),
                              elapsed.count(),
                              MINIMAL_SYNC_TIME - elapsed.count());
                    return;
                }
            }

            // Mark sync as in progress BEFORE releasing lock
            m_syncInProgress.insert(agentId);

            lock.unlock(); // release mutex for long-running sync

            try
            {
                std::unordered_set<std::string> keep;
                if (request.guard)
                {
                    auto allowed = request.guard(agentId);
                    if (!allowed.has_value())
                    {
                        lock.lock();
                        m_syncInProgress.erase(agentId);
                        logDebug2(IC_NAME, "Agent '%s' sync skipped by its guard.", agentId.c_str());
                        return;
                    }
                    keep = std::move(*allowed);
                }

                logDebug2(IC_NAME, "Syncing agent '%s' with indexer.", agentId.c_str());
                diff(getAgentDocumentsIds(selector->getNext(), agentId, secureCommunication),
                     agentId,
                     secureCommunication,
                     selector,
                     keep);

                lock.lock();
                m_lastSync[agentId] = std::chrono::system_clock::now();
                m_syncInProgress.erase(agentId); // Clear in-progress flag
                logDebug2(IC_NAME, "Agent '%s' sync succeeded.", agentId.c_str());
            }
            catch (const std::exception& e)
            {
                lock.lock();
                m_syncInProgress.erase(agentId); // Clear in-progress flag even on failure
                logWarn(IC_NAME, "Failed to sync agent '%s': %s", agentId.c_str(), e.what());
            }
        },
        SYNC_WORKERS,
        SYNC_QUEUE_LIMIT);

    m_initializeThread = std::thread(
        // coverity[copy_constructor_call]
        [this,
         templateData,
         updateMappingsData,
         selector = std::move(selector),
         secureCommunication = std::move(secureCommunication)]()
        {
            auto sleepTime = std::chrono::seconds(START_TIME);
            std::unique_lock lock(m_mutex);
            std::optional<std::chrono::steady_clock::time_point> lastWarning;
            do
            {
                try
                {
                    sleepTime *= DOUBLE_FACTOR;
                    if (sleepTime.count() > MAX_WAIT_TIME)
                    {
                        sleepTime = std::chrono::seconds(MAX_WAIT_TIME);
                    }

                    initialize(templateData, updateMappingsData, selector, secureCommunication);
                }
                catch (const std::exception& e)
                {
                    logDebug2(IC_NAME,
                              "Unable to initialize IndexerConnector for index '%s': %s. Retrying in %ld "
                              "seconds.",
                              m_indexName.c_str(),
                              e.what(),
                              sleepTime.count());
                    if (const auto now = std::chrono::steady_clock::now();
                        !lastWarning || now - *lastWarning >= INIT_WARNING_INTERVAL)
                    {
                        logWarn(IC_NAME,
                                "IndexerConnector initialization failed for index '%s', retrying until the connection "
                                "is successful. Reason: %s.",
                                m_indexName.c_str(),
                                e.what());
                        lastWarning = now;
                    }
                }
            } while (!m_initialized && !m_cv.wait_for(lock, sleepTime, [this]() { return m_stopping.load(); }));
        });
}

IndexerConnector::IndexerConnector(
    const nlohmann::json& config,
    const bool useSeekDelete,
    const std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>&
        logFunction,
    const Utils::RocksDBCompression compression)
    : m_useSeekDelete(useSeekDelete)
{
    preInitialization(logFunction, config);

    // Only the sync with the indexer reads the mirror, and one kept from an earlier run would be stale by the time
    // the indexer is enabled again.
    const auto mirrorPath = MIRROR_BASE_PATH + m_indexName;
    std::error_code error;
    if (const auto removed = std::filesystem::remove_all(mirrorPath, error); error)
    {
        logWarn(IC_NAME, "Could not remove the local mirror '%s': %s", mirrorPath.c_str(), error.message().c_str());
    }
    else if (removed > 0)
    {
        logInfo(IC_NAME, "Local mirror '%s' removed: the indexer is disabled.", mirrorPath.c_str());
    }

    m_dispatcher = std::make_unique<ThreadDispatchQueue>(
        [](std::queue<std::string>&)
        {
            // The dispatcher drops the events once the handler returns.
        },
        DATABASE_BASE_PATH + m_indexName,
        ELEMENTS_PER_BULK,
        UNLIMITED_QUEUE_SIZE,
        true,
        std::function<void(const std::string&)> {},
        compression,
        compression != Utils::RocksDBCompression::NONE);

    m_syncQueue = std::make_unique<ThreadSyncQueue>(
        [](const SyncRequest&)
        {
            // We don't sync the DB when the indexer is disabled
        },
        SYNC_WORKERS,
        SYNC_QUEUE_LIMIT);

    m_initializeThread = std::thread(
        []()
        {
            // We don't initialize when the indexer is disabled
        });
}

IndexerConnector::~IndexerConnector()
{
    m_stopping.store(true);
    m_cv.notify_all();

    // Joined here, while every member its worker uses (the dispatcher, the sync bookkeeping, the guards' view of
    // this connector) is still alive; a member destructor would join it too late.
    m_syncQueue->cancel();
    m_dispatcher->cancel();

    if (m_initializeThread.joinable())
    {
        m_initializeThread.join();
    }
}

void IndexerConnector::publish(const std::string& message)
{
    m_dispatcher->push(message);
}

void IndexerConnector::sync(const std::string& agentId, SyncGuard guard)
{
    m_syncQueue->push(SyncRequest {agentId, std::move(guard)});
}

std::optional<std::unordered_set<std::string>> IndexerConnector::agentDocumentIds(const std::string& agentId) const
{
    if (!m_db)
    {
        return std::nullopt;
    }

    // Same exact per-agent scan as diff(); seek() borrows the key, so it must outlive the loop.
    const auto agentPrefix = agentId + "_";
    std::unordered_set<std::string> ids;
    for (const auto& [key, value] : m_db->seek(agentPrefix))
    {
        ids.emplace(key);
    }
    return ids;
}

std::size_t IndexerConnector::pendingMirrorWrites() const
{
    // The queue pops a bulk after applying it, so the size also covers the bulk being processed.
    return m_dispatcher ? m_dispatcher->size() : 0;
}

std::uint64_t IndexerConnector::appliedMirrorWrites() const
{
    return m_mirrorWritesApplied.load();
}
