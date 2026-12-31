#include <sca_policy_loader.hpp>

#include <sca_checksum.hpp>
#include <sca_policy.hpp>
#include <sca_policy_parser.hpp>
#include <sca_utils.hpp>

#include <dbsync.hpp>
#include <filesystem_wrapper.hpp>

#include <algorithm>
#include <tuple>
#include <unordered_set>

#include "logging_helper.hpp"

SCAPolicyLoader::SCAPolicyLoader(const std::vector<sca::PolicyData>& policies,
                                 std::shared_ptr<IFileSystemWrapper> fileSystemWrapper,
                                 std::shared_ptr<IDBSync> dBSync)
    : m_fileSystemWrapper(fileSystemWrapper ? std::move(fileSystemWrapper)
                          : std::make_shared<file_system::FileSystemWrapper>())
    , m_dBSync(std::move(dBSync))
{
    const auto loadPoliciesPathsFromConfig = [this](const std::vector<sca::PolicyData>& policiesStrPaths)
    {
        std::vector<sca::PolicyData> returnPolicies;

        for (const auto& policy : policiesStrPaths)
        {
            if (m_fileSystemWrapper->exists(policy.path))
            {
                returnPolicies.emplace_back(policy);
            }
            else
            {
                LoggingHelper::getInstance().log(LOG_WARNING, "Policy file does not exist: " + policy.path);
                m_enabledPolicyMissing = m_enabledPolicyMissing || policy.isEnabled;
            }
        }

        return returnPolicies;
    };

    m_customPoliciesPaths = loadPoliciesPathsFromConfig(policies);
}

std::vector<std::unique_ptr<ISCAPolicy>> SCAPolicyLoader::LoadPolicies(const int commandsTimeout,
                                                                       const bool remoteEnabled, const CreateEventsFunc& createEvents, const YamlToJsonFunc& yamlToJsonFunc) const
{
    std::vector<std::unique_ptr<ISCAPolicy>> policies;
    nlohmann::json policiesAndChecks;
    policiesAndChecks["policies"] = nlohmann::json::array();
    policiesAndChecks["checks"] = nlohmann::json::array();
    bool policyFailed = m_enabledPolicyMissing;

    for (const auto& pol : m_customPoliciesPaths)
    {
        if (pol.isEnabled)
        {
            try
            {
                LoggingHelper::getInstance().log(LOG_DEBUG, "Loading policy from " + pol.path);

                PolicyParser parser(pol.path, commandsTimeout, remoteEnabled || !pol.isRemote, yamlToJsonFunc);

                if (auto policy = parser.ParsePolicy(policiesAndChecks); policy)
                {
                    policies.emplace_back(std::move(policy));
                }
                else if (!parser.SkippedAsDuplicate())
                {
                    LoggingHelper::getInstance().log(LOG_WARNING, "Failed to parse policy from  " + pol.path);
                    policyFailed = true;
                }
            }
            catch (const std::exception& e)
            {
                LoggingHelper::getInstance().log(LOG_WARNING, "Failed to parse policy from  " + pol.path + ": " + e.what());
                policyFailed = true;
            }
        }
        else
        {
            LoggingHelper::getInstance().log(LOG_DEBUG, "Policy " + pol.path + " is disabled");
        }
    }

    if (!policiesAndChecks["policies"].empty() && !policiesAndChecks["checks"].empty())
    {
        // A policy that is still configured but did not load has not been removed. Its id is inside the file that
        // failed and usually cannot be read, so the stored policies it may be are all kept until every enabled policy
        // loads.
        SyncPoliciesAndReportDelta(policiesAndChecks, createEvents, policyFailed);
    }
    else
    {
        LoggingHelper::getInstance().log(LOG_WARNING, "No policies and checks found to synchronize");
    }

    return policies;
}

void SCAPolicyLoader::SyncPoliciesAndReportDelta(const nlohmann::json& data,
                                                 const CreateEventsFunc& createEvents,
                                                 const bool keepAbsentPolicies) const
{
    nlohmann::json policiesToKeep = nlohmann::json::array();
    nlohmann::json checksToKeep = nlohmann::json::array();

    if (keepAbsentPolicies && m_dBSync)
    {
        try
        {
            std::tie(policiesToKeep, checksToKeep) = GetAbsentPolicies(data);
        }
        catch (const std::exception& e)
        {
            // Synchronizing without knowing which rows to keep would delete them.
            LoggingHelper::getInstance().log(
                LOG_ERROR,
                std::string("Failed to read the stored policies, policy changes are not synchronized at this scan: ") +
                e.what());
            return;
        }
    }

    std::unordered_map<std::string, nlohmann::json> modifiedPoliciesMap;
    std::unordered_map<std::string, nlohmann::json> modifiedChecksMap;

    if (data.contains("policies") && data.at("policies").is_array())
    {
        modifiedPoliciesMap = SyncWithDBSync(data["policies"], SCA_POLICY_TABLE_NAME, policiesToKeep);
    }
    else
    {
        LoggingHelper::getInstance().log(LOG_ERROR, "No policies found in data");
        return;
    }

    if (data.contains("checks") && data.at("checks").is_array())
    {
        modifiedChecksMap = SyncWithDBSync(data["checks"], SCA_CHECK_TABLE_NAME, checksToKeep);

        for (auto& check : modifiedChecksMap)
        {
            // LCOV_EXCL_START
            try
            {
                if (check.second["result"] == INSERTED)
                {
                    check.second["data"]["result"] = sca::CheckResultToString(sca::CheckResult::NotRun);
                }
                else if (check.second["result"] == MODIFIED)
                {
                    check.second["data"]["new"]["result"] = sca::CheckResultToString(sca::CheckResult::NotRun);
                    UpdateCheckResult(check.second["data"]["new"]);
                }
            }
            catch (const std::exception& e)
            {
                LoggingHelper::getInstance().log(LOG_ERROR, std::string("Failed to update check result: ") + e.what());
            }

            // LCOV_EXCL_STOP
        }

        // Mark checks as "Not run" when their policy changed (but check itself didn't)
        // LCOV_EXCL_START
        for (const auto& policyEntry : modifiedPoliciesMap)
        {
            if (policyEntry.second["result"] == MODIFIED)
            {
                const std::string policyId = policyEntry.first;

                for (const auto& checkJson : data["checks"])
                {
                    try
                    {
                        if (checkJson.contains("policy_id") && checkJson["policy_id"] == policyId)
                        {
                            const std::string checkId = checkJson["id"];

                            // Skip if check was already modified by sync
                            if (modifiedChecksMap.find(checkId) == modifiedChecksMap.end())
                            {
                                nlohmann::json checkData = checkJson;
                                checkData["result"] = sca::CheckResultToString(sca::CheckResult::NotRun);
                                UpdateCheckResult(checkData);
                            }
                        }
                    }
                    catch (const std::exception& e)
                    {
                        LoggingHelper::getInstance().log(LOG_ERROR,
                                                         std::string("Failed to mark check as Not run after policy change: ") + e.what());
                    }
                }
            }
        }

        // LCOV_EXCL_STOP
    }
    else
    {
        // LCOV_EXCL_START
        LoggingHelper::getInstance().log(LOG_ERROR, "No checks found in data");
        return;
        // LCOV_EXCL_STOP
    }

    createEvents(std::move(modifiedPoliciesMap), std::move(modifiedChecksMap));
}

std::pair<nlohmann::json, nlohmann::json> SCAPolicyLoader::GetAbsentPolicies(const nlohmann::json& data) const
{
    const auto getString = [](const nlohmann::json & row, const char* field)
    {
        const auto it = row.find(field);
        return it != row.end() && it->is_string() ? it->get<std::string>() : std::string {};
    };

    std::unordered_set<std::string> loadedPolicyIds;

    for (const auto& policy : data.at("policies"))
    {
        loadedPolicyIds.insert(getString(policy, "id"));
    }

    nlohmann::json policies = nlohmann::json::array();
    nlohmann::json checks = nlohmann::json::array();
    std::string policyNames;

    auto policyQuery = SelectQuery::builder().table(SCA_POLICY_TABLE_NAME).columnList({"id"}).build();
    m_dBSync->selectRows(policyQuery.query(),
                         [&](ReturnTypeCallback result, const nlohmann::json & row)
    {
        const auto id = getString(row, "id");

        if (result == SELECTED && loadedPolicyIds.count(id) == 0)
        {
            policies.push_back({{"id", id}});
            policyNames += (policyNames.empty() ? "'" : ", '") + id + "'";
        }
    });

    // The checks that a loaded policy no longer has are not kept: they are deleted as usual.
    auto checkQuery = SelectQuery::builder().table(SCA_CHECK_TABLE_NAME).columnList({"id", "policy_id"}).build();
    m_dBSync->selectRows(checkQuery.query(),
                         [&](ReturnTypeCallback result, const nlohmann::json & row)
    {
        if (result == SELECTED && loadedPolicyIds.count(getString(row, "policy_id")) == 0)
        {
            checks.push_back({{"id", getString(row, "id")}});
        }
    });

    if (!policies.empty())
    {
        LoggingHelper::getInstance().log(LOG_WARNING,
                                         "Not every enabled SCA policy could be loaded. The current results of the "
                                         "policies missing from this scan are kept: " + policyNames + ".");
    }

    return {std::move(policies), std::move(checks)};
}

std::unordered_map<std::string, nlohmann::json> SCAPolicyLoader::SyncWithDBSync(const nlohmann::json& data,
                                                                                const std::string& tableName,
                                                                                const nlohmann::json& rowsToKeep) const
{
    static std::unordered_map<std::string, nlohmann::json> modifiedDataMap;
    modifiedDataMap.clear();

    if (!m_dBSync)
    {
        LoggingHelper::getInstance().log(LOG_ERROR, "DBSync is null, cannot synchronize data");
        return modifiedDataMap;
    }

    // LCOV_EXCL_START
    const auto callback {[](ReturnTypeCallback result, const nlohmann::json & rowData)
    {
        if (result != DB_ERROR)
        {
            std::string id;

            if (result == MODIFIED && rowData.contains("new") && rowData["new"].is_object())
            {
                if (rowData["new"].contains("id"))
                {
                    if (rowData["new"]["id"].is_string())
                    {
                        id = rowData["new"]["id"];
                    }
                    else if (rowData["new"]["id"].is_number())
                    {
                        id = std::to_string(rowData["new"]["id"].get<int>());
                    }
                }
            }
            else if ((result == INSERTED || result == DELETED) && rowData.contains("id"))
            {
                if (rowData["id"].is_string())
                {
                    id = rowData["id"];
                }
                else if (rowData["id"].is_number())
                {
                    id = std::to_string(rowData["id"].get<int>());
                }
            }

            if (!id.empty())
            {
                modifiedDataMap[id] = nlohmann::json {{"result", result}, {"data", rowData}};
            }
            else
            {
                LoggingHelper::getInstance().log(LOG_ERROR, "Invalid data:  " + rowData.dump());
            }
        }
        else
        {
            LoggingHelper::getInstance().log(LOG_ERROR,
                                             "Failed to parse policy from  " + rowData.dump());
        }
    }};
    // LCOV_EXCL_STOP

    try
    {
        DBSyncTxn txn {m_dBSync->handle(), nlohmann::json {tableName}, 0, DBSYNC_QUEUE_SIZE, callback};

        // LCOV_EXCL_START
        if (txn.handle() != nullptr)
        {
            nlohmann::json input;
            input["table"] = tableName;
            input["data"] = NormalizeDataWithChecksum(data, tableName);
            input["options"]["return_old_data"] = true;

            txn.syncTxnRow(input);

            if (!rowsToKeep.empty())
            {
                // Closing the transaction deletes every row that was not synchronized in it. Synchronizing only the
                // primary key marks the row as present without changing it or reporting an event.
                nlohmann::json keepInput;
                keepInput["table"] = tableName;
                keepInput["data"] = rowsToKeep;
                keepInput["options"]["update_only"] = true;

                txn.syncTxnRow(keepInput);
            }

            txn.getDeletedRows(callback);
        }

        // LCOV_EXCL_STOP
    }
    catch (const std::exception& e)
    {
        LoggingHelper::getInstance().log(LOG_ERROR,
                                         std::string("Error synchronizing data with DBSync: ") + e.what());
    }

    return modifiedDataMap;
}

void SCAPolicyLoader::UpdateCheckResult(const nlohmann::json& check) const
{
    if (!m_dBSync)
    {
        LoggingHelper::getInstance().log(LOG_ERROR, "DBSync is null, cannot update check result");
        return;
    }

    // Calculate and add checksum to the check data
    nlohmann::json checkWithChecksum = check;

    try
    {
        const auto checksum = sca::calculateChecksum(checkWithChecksum);
        checkWithChecksum["checksum"] = checksum;
    }
    // LCOV_EXCL_START
    catch (const std::exception& e)
    {
        LoggingHelper::getInstance().log(
            LOG_ERROR, "Failed to calculate checksum for check result update: " + std::string(e.what()));

        return;
    }

    // LCOV_EXCL_STOP

    auto updateResultQuery = SyncRowQuery::builder().table(SCA_CHECK_TABLE_NAME).data(checkWithChecksum).build();

    const auto callback = [](ReturnTypeCallback, const nlohmann::json&)
    {
    };

    m_dBSync->syncRow(updateResultQuery.query(), callback);
}

nlohmann::json SCAPolicyLoader::NormalizeData(nlohmann::json data) const
{
    for (auto& entry : data)
    {
        if (entry.contains("references"))
        {
            entry["refs"] = entry["references"].dump();
            entry.erase("references");
        }

        if (entry.contains("title"))
        {
            entry["name"] = entry["title"];
            entry.erase("title");
        }

        if (entry.contains("rules"))
        {
            entry["rules"] = entry["rules"].dump();
        }

        if (entry.contains("compliance"))
        {
            entry["compliance"] = entry["compliance"].dump();
        }

        if (entry.contains("mitre"))
        {
            entry["mitre"] = entry["mitre"].dump();
        }
    }

    return data;
}

nlohmann::json SCAPolicyLoader::NormalizeDataWithChecksum(nlohmann::json data, const std::string& tableName) const
{
    data = NormalizeData(data);

    // If this is check data, calculate and add checksums
    if (tableName == SCA_CHECK_TABLE_NAME)
    {
        for (auto& entry : data)
        {
            try
            {
                const auto checksum = sca::calculateChecksum(entry);
                entry["checksum"] = checksum;
            }
            // LCOV_EXCL_START
            catch (const std::exception& e)
            {
                LoggingHelper::getInstance().log(
                    LOG_ERROR, "Failed to calculate checksum for check: " + entry.dump() + " - " + e.what());
            }

            // LCOV_EXCL_STOP
        }
    }

    return data;
}
