/*
 * Wazuh task manager module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "upgradeOrchestrator.hpp"

#include "host/agentRow.hpp"
#include "model/taskId.hpp"
#include "taskManagerLog.hpp"
#include "version.hpp"
#include "versionPolicy.hpp"

#include <climits>
#include <cstdlib>
#include <json.hpp>

#include <algorithm>
#include <map>
#include <string_view>
#include <utility>

namespace
{
    using namespace task_manager;
    using namespace task_manager::upgrade;

    /// @brief The agent id as the task row spells it. "%03d" is a MINIMUM width, so ids above 999
    ///        widen rather than truncate -- matching remoted's std::setw(3), which both pollers use
    ///        to look their tasks up.
    std::string formatAgentId(const int agentId)
    {
        auto text {std::to_string(agentId)};
        while (text.size() < 3)
        {
            text.insert(text.begin(), '0');
        }
        return text;
    }

    /// @brief The code's own text plus the URL it failed on and the way around it: the code alone
    ///        does not say which repository, and a manager with no route to it needs the WPK file route.
    ///        WpkFileDoesNotExist also covers a download that could not be stored (disk, permissions),
    ///        so its text does not blame the repository alone. Any other code names only the repository
    ///        directory, shared by the versions file and the WPK: cluster nodes that failed on different
    ///        requests for the same agent then send the same text, which the API merges into one item.
    std::string repositoryFailureMessage(const UpgradeError error, const std::string& url)
    {
        if (error == UpgradeError::WpkFileDoesNotExist)
        {
            return std::string {errorMessage(error)} + ": " + url +
                   " could not be downloaded or stored in var/upgrade/. Check that the manager can reach the "
                   "repository and write to var/upgrade/, or upgrade with a WPK file (PUT /agents/upgrade_custom)";
        }
        return std::string {errorMessage(error)} + ": " + url.substr(0, url.rfind('/') + 1) +
               ". Check that the manager can reach it, or upgrade with a WPK file (PUT /agents/upgrade_custom)";
    }

    /// @brief Windows agents run a .bat; everything else a shell script.
    std::string defaultInstaller(const std::string& platform)
    {
        return platform == "windows" ? "upgrade.bat" : "upgrade.sh";
    }
} // namespace

namespace task_manager::upgrade
{
    UpgradeError resolveCustomWpkPath(const std::string& filePath, const std::string& upgradeDir, std::string& fileName)
    {
        if (filePath.empty())
        {
            return UpgradeError::WpkFileDoesNotExist;
        }

        // realpath() resolves symlinks AND requires the file to exist, which is exactly the pair of
        // properties this check needs: a link inside var/upgrade/ pointing out of it must not pass.
        char resolvedFile[PATH_MAX] {};
        char resolvedDir[PATH_MAX] {};

        if (::realpath(filePath.c_str(), resolvedFile) == nullptr ||
            ::realpath(upgradeDir.c_str(), resolvedDir) == nullptr)
        {
            return UpgradeError::WpkFileDoesNotExist;
        }

        std::string file {resolvedFile};
        std::string dir {resolvedDir};
        if (dir.empty() || dir.back() != '/')
        {
            dir += '/';
        }

        // Prefix match on the slash-terminated directory, so "/var/upgrade-evil/x.wpk" cannot pass
        // as being inside "/var/upgrade/".
        if (file.rfind(dir, 0) != 0)
        {
            return UpgradeError::WpkFileDoesNotExist;
        }

        const auto relative {file.substr(dir.size())};
        // Directly inside, not in a subdirectory: the delivery paths join a bare name to the
        // directory and would not find anything deeper.
        if (relative.empty() || relative.find('/') != std::string::npos)
        {
            return UpgradeError::WpkFileDoesNotExist;
        }

        // Both delivery paths refuse any other name as a permanent failure, once the task is already
        // with the agent. Their 255-character limit needs no check here: it is NAME_MAX, which the
        // name of a file realpath() found cannot exceed.
        constexpr std::string_view EXTENSION {".wpk"};
        if (relative.front() == '.' || relative.size() <= EXTENSION.size() ||
            relative.compare(relative.size() - EXTENSION.size(), EXTENSION.size(), EXTENSION) != 0 ||
            relative.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") !=
                std::string::npos)
        {
            // The error code says only that the file does not exist; this says why. Bytes outside
            // printable ASCII are masked so the name cannot break the log line.
            std::string printable {relative};
            std::replace_if(
                printable.begin(), printable.end(), [](unsigned char c) { return c < 0x20 || c > 0x7e; }, '?');
            LOGFN_WARN(upgradeLogFn(),
                       "Custom WPK '%s' refused: the name must be ASCII letters, digits, '.', '_' or '-', end in "
                       "'.wpk' and not start with a dot.",
                       printable.c_str());
            return UpgradeError::WpkFileDoesNotExist;
        }

        fileName = relative;
        return UpgradeError::Success;
    }

    UpgradeOrchestrator::UpgradeOrchestrator(host::IHostOps& hostOps,
                                             storage::ITaskStore& store,
                                             cache::PendingCache& pendingCache,
                                             WpkCache& wpkCache,
                                             VersionsCache& versionsCache,
                                             Options options)
        : m_hostOps {hostOps}
        , m_store {store}
        , m_pendingCache {pendingCache}
        , m_wpkCache {wpkCache}
        , m_versionsCache {versionsCache}
        , m_options {std::move(options)}
    {
        if (!m_options.upgradeDir.empty() && m_options.upgradeDir.back() != '/')
        {
            m_options.upgradeDir += '/';
        }
    }

    void UpgradeOrchestrator::resolve(const UpgradeRequest& request,
                                      const RemotedSettings& remoted,
                                      std::vector<Candidate>& candidates,
                                      const StopToken& stop)
    {
        int consecutiveDbFailures {0};
        bool repositoryRefusalLogged {false};

        for (auto& candidate : candidates)
        {
            if (stop.stopRequested())
            {
                // The SAME code UpgradeService::stop() gives a batch that never started. A client
                // must not see a different answer for the same event depending on whether shutdown
                // caught its request in the queue or a millisecond into the work -- and this is the
                // one code the Server API reacts to by halving the chunk and retrying, which is
                // exactly right for "the manager is going down".
                candidate.error = UpgradeError::TaskManagerCommunication;
                continue;
            }

            if (consecutiveDbFailures >= m_options.agentInfoFailureLimit)
            {
                // Circuit broken. Reporting the same error the query would have produced keeps the
                // Server API's handling identical; what changes is that the batch no longer spends
                // ten seconds per remaining agent discovering it.
                candidate.error = UpgradeError::GlobalDbFailure;
                continue;
            }

            const auto document {m_hostOps.agentInfo(candidate.agentId)};

            // THE BREAKER COUNTS UNREACHABLE, NOT UNKNOWN, and the two are different failures that
            // agentRow() flattens into one null.
            //
            // A nullopt document is the query not completing: CHostOps returns it when the callback
            // failed, the socket could not be reached or the answer did not parse. That is what the
            // breaker is for -- a wedged wazuh-db would otherwise cost the batch ten seconds per
            // remaining agent while holding a worker.
            //
            // A document that parsed but carries no row is a DIFFERENT answer: wazuh-db is healthy
            // and this agent id does not exist. Counting those would trip the breaker on a batch
            // whose first few ids happen to have been deleted, and then report the other 495 agents
            // of a 500-agent chunk as a database failure they had nothing to do with.
            if (!document.has_value())
            {
                ++consecutiveDbFailures;
                candidate.error = UpgradeError::GlobalDbFailure;
                continue;
            }
            consecutiveDbFailures = 0;

            const auto* row {host::agentRow(*document)};
            if (row == nullptr)
            {
                // No such agent. Same code the retired module used, and the same one the Server API
                // renders as "Agent information not found in database" -- which is accurate.
                candidate.error = UpgradeError::GlobalDbFailure;
                continue;
            }

            AgentInfo agent;
            agent.agentId = candidate.agentId;
            agent.platform = host::agentField(*row, "os_platform");
            agent.majorVersion = host::agentField(*row, "os_major");
            agent.minorVersion = host::agentField(*row, "os_minor");
            agent.architecture = host::agentField(*row, "os_arch");
            agent.wazuhVersion = host::agentField(*row, "version");

            const auto platform {
                resolvePackageType(agent.platform, agent.majorVersion, agent.minorVersion, agent.architecture)};
            if (platform.error != UpgradeError::Success)
            {
                candidate.error = platform.error;
                continue;
            }
            agent.packageType = platform.packageType;

            const auto version {checkRepositoryUpgrade(
                agent.wazuhVersion, m_options.managerVersion, request.customVersion, request.forceUpgrade)};
            if (version.error != UpgradeError::Success)
            {
                candidate.error = version.error;
                continue;
            }

            const auto delivery {
                checkRemotedDelivery(agent.wazuhVersion, version.wpkVersion, request.forceUpgrade, remoted)};
            if (delivery.error != UpgradeError::Success)
            {
                candidate.error = delivery.error;
                continue;
            }
            if (delivery.forcedOverUnsafeVerification)
            {
                LOGFN_WARN(upgradeLogFn(),
                           "Agent %d: upgrading to '%s' while remoted's HTTPS verification_mode is not "
                           "'none'; the agent may be unable to reconnect afterward. Proceeding because "
                           "'force' was set (accepted risk).",
                           candidate.agentId,
                           version.wpkVersion.c_str());
            }

            RepoRequest repo;
            repo.wpkVersion = version.wpkVersion;
            repo.requestedRepository = request.wpkRepository;
            repo.configuredRepository = m_options.configuredRepository;
            repo.requestedPackageType = request.packageType;
            repo.useHttp = request.useHttp;
            repo.forceUpgrade = request.forceUpgrade;

            const auto layout {resolveRepoLayout(agent, repo)};
            if (layout.error == UpgradeError::WpkRepositoryNotAllowed && !repositoryRefusalLogged)
            {
                // Once per request: the verdict depends on the request and this node's configuration, not on
                // the agent, so every agent of the request gets it.
                repositoryRefusalLogged = true;
                LOGFN_WARN(upgradeLogFn(),
                           "The upgrade request names a WPK repository, or asks for a scheme, other than the one "
                           "this manager uses. Set <task-manager><wpk_repository> to use another repository or "
                           "scheme.");
            }
            if (layout.error != UpgradeError::Success)
            {
                candidate.error = layout.error;
                continue;
            }

            switch (layout.notice)
            {
                case PackageTypeNotice::ForcedOverride:
                    LOGFN_DEBUG1(upgradeLogFn(),
                                 "Agent %d (%s): using the requested package type '%s' over the reported one, "
                                 "because 'force' was set.",
                                 candidate.agentId,
                                 agent.platform.c_str(),
                                 layout.layout.packageType.c_str());
                    break;
                case PackageTypeNotice::MismatchIgnored:
                    LOGFN_WARN(upgradeLogFn(),
                               "Agent %d (%s): the requested package type does not match the one the agent "
                               "reports; using the agent's. Set 'force' to override.",
                               candidate.agentId,
                               agent.platform.c_str());
                    break;
                case PackageTypeNotice::DefaultedFromRequest:
                    LOGFN_DEBUG1(upgradeLogFn(),
                                 "Agent %d (%s): no package type reported; using the requested '%s'.",
                                 candidate.agentId,
                                 agent.platform.c_str(),
                                 layout.layout.packageType.c_str());
                    break;
                case PackageTypeNotice::None:
                default: break;
            }

            candidate.wpkUrl = layout.layout.pathUrl + layout.layout.fileName;
            candidate.wpkFile = layout.layout.fileName;
            candidate.wpkVersion = version.wpkVersion;
            candidate.versionsUrl = layout.layout.versionsUrl;
            // Keyed on the DESTINATION file, matching WpkCache: two repositories that publish the
            // same file name resolve to one download, and must therefore share one verdict.
            candidate.wpkKey = layout.layout.fileName;
            candidate.installer = defaultInstaller(agent.platform);
        }
    }

    void UpgradeOrchestrator::materialise(std::vector<Candidate>& candidates, const StopToken& stop)
    {
        // Grouped by WPK, so the work below happens once per distinct package rather than once per
        // agent. This is the difference between one download and five hundred.
        std::map<std::string, std::vector<Candidate*>> groups;
        for (auto& candidate : candidates)
        {
            if (candidate.error == UpgradeError::Success && !candidate.wpkKey.empty())
            {
                groups[candidate.wpkKey].push_back(&candidate);
            }
        }

        const auto deadline {std::chrono::steady_clock::now() + m_options.batchDeadline};

        for (auto& [key, members] : groups)
        {
            // Two different reasons to stop early, and they are NOT the same answer. A shutdown is
            // "try again" (error 4, which the Server API retries with a smaller chunk); an expired
            // budget means we were still waiting on the repository, which is what UrlNotFound says.
            // Either way the module's own budget fires before the peer's timeout, so the caller
            // gets a well-formed per-agent envelope rather than the transport's leak backstop.
            const bool stopping {stop.stopRequested()};
            if (stopping || std::chrono::steady_clock::now() >= deadline)
            {
                for (auto* member : members)
                {
                    member->error = stopping ? UpgradeError::TaskManagerCommunication : UpgradeError::UrlNotFound;
                    if (!stopping)
                    {
                        member->message = repositoryFailureMessage(member->error, member->wpkUrl);
                    }
                }
                continue;
            }

            auto* first {members.front()};

            const auto versions {m_versionsCache.get(first->versionsUrl)};
            if (versions.error != UpgradeError::Success)
            {
                for (auto* member : members)
                {
                    member->error = versions.error;
                    member->message = repositoryFailureMessage(versions.error, first->versionsUrl);
                }
                continue;
            }

            const auto sha1 {findSha1(versions.entries, first->wpkVersion)};
            if (!sha1.has_value())
            {
                for (auto* member : members)
                {
                    member->error = UpgradeError::WpkVersionDoesNotExist;
                }
                continue;
            }

            // The deadline goes IN, rather than only being checked between groups above. Checking
            // it per group bounds how many groups are attempted but not how long one takes, and one
            // group is where the time actually goes: attempts x per-attempt timeout plus backoff is
            // ~138 s at the defaults, so three groups could spend over 400 s -- past this module's
            // 180 s budget and past the transport's 300 s backstop, which tears the connection down
            // and discards the envelope. Handing the cache the same instant lets it stop between
            // attempts instead.
            const auto fetched {m_wpkCache.ensure({first->wpkUrl, first->wpkFile, *sha1, deadline}, stop)};
            const bool notDownloaded {fetched == UpgradeError::UrlNotFound ||
                                      fetched == UpgradeError::WpkFileDoesNotExist};
            for (auto* member : members)
            {
                member->error = fetched;
                member->wpkSha1 = *sha1;
                if (notDownloaded)
                {
                    member->message = repositoryFailureMessage(fetched, first->wpkUrl);
                }
            }
        }
    }

    void UpgradeOrchestrator::persist(const std::vector<Candidate>& candidates,
                                      const Timestamp createTime,
                                      std::vector<AgentOutcome>& outcomes)
    {
        std::vector<AgentTask> rows;
        std::vector<std::size_t> rowOwners;
        rows.reserve(candidates.size());
        rowOwners.reserve(candidates.size());

        for (std::size_t index = 0; index < candidates.size(); ++index)
        {
            const auto& candidate {candidates[index]};
            if (candidate.error != UpgradeError::Success)
            {
                continue;
            }

            const auto agentId {formatAgentId(candidate.agentId)};

            AgentTask row;
            // request_time is what makes every cluster node derive the SAME id for the same request.
            // What the request asks for goes in as source_id: request_time is whole seconds, and two
            // different upgrades of one agent in the same second must not collapse into one row (a
            // duplicate id is stored as success). wpk_sha1 stays out because a custom file is hashed
            // on each node's own disk.
            row.taskId =
                taskId::forAgentTask(candidate.wpkFile + ':' + candidate.installer + ':' + candidate.wpkVersion,
                                     agentId,
                                     REMOTE_UPGRADE_TASK_TYPE,
                                     createTime);
            row.agentId = agentId;
            row.taskType = REMOTE_UPGRADE_TASK_TYPE;
            row.createTime = createTime;
            // wpk_version rides along so the DELIVERY side can tell a 5.x target from a 4.14.x
            // intermediate hop without re-parsing the file name. remoted's legacy poller sends the
            // manager's CA to a pre-v5.0.0 agent only when the target is 5.x -- an agent being
            // stepped up to 4.14.x has nothing that would ever read the anchor, and nothing that
            // would clean it out of var/incoming afterwards either.
            //
            // EMPTY on the custom-WPK path, and that is not a gap: VersionVerdict::wpkVersion is
            // empty there by design ("the file itself decides and its name is not authoritative"),
            // and the poller reads an empty value as "assume 5.x and send it". That matches the
            // gate this module already applies to custom uploads, which passes FIVE_X_MINIMUM_VERSION
            // unconditionally on the grounds that a custom file might be 5.x.
            row.payload = nlohmann::json {{"wpk_file", candidate.wpkFile},
                                          {"wpk_sha1", candidate.wpkSha1},
                                          {"installer", candidate.installer},
                                          {"wpk_version", candidate.wpkVersion}}
                              .dump();

            rows.push_back(std::move(row));
            rowOwners.push_back(index);
        }

        // Evicted BEFORE the write, and for every row rather than only the ones reported created.
        //
        // BEFORE, because a poll racing this write must not be answered "nothing pending" from an
        // entry this batch is about to invalidate. FOR EVERY ROW, because a duplicate id means the
        // row is already there and still pending -- the agent needs to see it either way. The API's
        // bulk create makes the same two choices.
        //
        // Getting this wrong does not merely delay a task: the pending-tasks route skips the
        // database entirely for an agent recorded as empty, and nothing else evicts that entry --
        // no TTL, no sweep. The upgrade would stay invisible until a restart and then expire.
        for (const auto& row : rows)
        {
            m_pendingCache.invalidate(row.agentId);
        }

        std::vector<bool> stored;
        if (!rows.empty())
        {
            try
            {
                // ONE transaction, one fsync -- against 500 committed transactions and 500 HTTP
                // round trips before. Every other route blocks on the store mutex for the few
                // milliseconds this takes, rather than five hundred separate times.
                stored = m_store.createAgentTasks(rows);
            }
            catch (const std::exception& exception)
            {
                LOGFN_ERROR(upgradeLogFn(), "Could not store the upgrade tasks: %s", exception.what());
            }
        }

        for (std::size_t index = 0; index < candidates.size(); ++index)
        {
            outcomes.push_back({candidates[index].agentId, candidates[index].error, candidates[index].message});
        }

        for (std::size_t row = 0; row < rowOwners.size(); ++row)
        {
            // A rollback fails EVERY row, so each of them reports TaskManagerCommunication -- the
            // one code the Server API reacts to by halving the chunk and retrying, which turns a
            // store hiccup into an automatic smaller attempt instead of a dead request.
            const bool ok {row < stored.size() && stored[row]};
            if (!ok)
            {
                outcomes[rowOwners[row]].error = UpgradeError::TaskManagerCommunication;
            }
        }
    }

    std::vector<AgentOutcome>
    UpgradeOrchestrator::process(const UpgradeRequest& request, const RemotedSettings& remoted, const StopToken& stop)
    {
        std::vector<AgentOutcome> outcomes;

        if (request.agentIds.size() > m_options.maxAgents)
        {
            for (const int agentId : request.agentIds)
            {
                outcomes.push_back({agentId, UpgradeError::ParsingRequiredParameter, {}});
            }
            return outcomes;
        }

        std::vector<Candidate> candidates;
        candidates.reserve(request.agentIds.size());
        for (const int agentId : request.agentIds)
        {
            Candidate candidate;
            candidate.agentId = agentId;
            candidates.push_back(std::move(candidate));
        }

        resolve(request, remoted, candidates, stop);
        materialise(candidates, stop);
        persist(candidates, request.requestTime, outcomes);

        return outcomes;
    }

    std::vector<AgentOutcome> UpgradeOrchestrator::process(const UpgradeCustomRequest& request,
                                                           const RemotedSettings& remoted,
                                                           const StopToken& stop)
    {
        std::vector<AgentOutcome> outcomes;

        if (request.agentIds.size() > m_options.maxAgents)
        {
            for (const int agentId : request.agentIds)
            {
                outcomes.push_back({agentId, UpgradeError::ParsingRequiredParameter, {}});
            }
            return outcomes;
        }

        // Resolved and verified ONCE for the whole batch: there is exactly one file, whatever the
        // agent count, and it is already on disk.
        std::string fileName;
        auto fileError {resolveCustomWpkPath(request.filePath, m_options.upgradeDir, fileName)};
        std::string sha1;
        if (fileError == UpgradeError::Success)
        {
            fileError = m_wpkCache.verifyLocal(fileName, sha1);
        }
        std::string fileMessage;
        if (fileError == UpgradeError::WpkFileDoesNotExist)
        {
            // The configured directory is relative to the installation; the user needs the absolute one.
            char resolvedDir[PATH_MAX] {};
            const std::string dir {::realpath(m_options.upgradeDir.c_str(), resolvedDir) != nullptr
                                       ? std::string {resolvedDir}
                                       : m_options.upgradeDir};
            fileMessage = std::string {errorMessage(fileError)} + " in " + dir +
                          " or cannot be read: copy it there, readable by the manager, and pass its file name";
        }

        std::vector<Candidate> candidates;
        candidates.reserve(request.agentIds.size());

        // The same breaker the repository path runs, for the same reason: this loop makes one
        // mutex-serialised wazuh-db call per agent, each bounded only by a ten-second socket
        // deadline, so a wedged wazuh-db would cost a 500-agent batch well over an hour while
        // holding a worker -- far past both this module's batch deadline and the transport's
        // response backstop, which means the caller would get a torn-down connection rather than an
        // envelope. Custom upgrades are smaller batches in practice, but nothing bounds them to be.
        int consecutiveDbFailures {0};

        for (const int agentId : request.agentIds)
        {
            Candidate candidate;
            candidate.agentId = agentId;
            candidate.wpkFile = fileName;
            candidate.wpkSha1 = sha1;

            if (stop.stopRequested())
            {
                // Same reasoning as the repository path: shutting down is error 4, so the caller
                // retries rather than being told the upgrade could not start.
                candidate.error = UpgradeError::TaskManagerCommunication;
                candidates.push_back(std::move(candidate));
                continue;
            }

            if (consecutiveDbFailures >= m_options.agentInfoFailureLimit)
            {
                candidate.error = UpgradeError::GlobalDbFailure;
                candidates.push_back(std::move(candidate));
                continue;
            }

            const auto document {m_hostOps.agentInfo(agentId)};
            if (!document.has_value())
            {
                // Query did not complete -- see the note in resolve(). Only these count toward the
                // breaker; a healthy answer with no row does not.
                ++consecutiveDbFailures;
                candidate.error = UpgradeError::GlobalDbFailure;
                candidates.push_back(std::move(candidate));
                continue;
            }
            consecutiveDbFailures = 0;

            const auto* row {host::agentRow(*document)};
            if (row == nullptr)
            {
                candidate.error = UpgradeError::GlobalDbFailure;
                candidates.push_back(std::move(candidate));
                continue;
            }

            const auto platform {host::agentField(*row, "os_platform")};
            const auto wazuhVersion {host::agentField(*row, "version")};

            const auto version {checkCustomUpgrade(wazuhVersion, request.filePath)};
            if (version.error != UpgradeError::Success)
            {
                candidate.error = version.error;
                candidates.push_back(std::move(candidate));
                continue;
            }

            // v5.0.0 unconditionally, and force=false: a custom file's NAME cannot be trusted to say
            // what it installs, so the HTTPS gate is applied as though it might be 5.x. There is no
            // 'force' parameter on this route, so the gate has no override.
            const auto delivery {checkRemotedDelivery(wazuhVersion, FIVE_X_MINIMUM_VERSION, false, remoted)};
            if (delivery.error != UpgradeError::Success)
            {
                candidate.error = delivery.error;
                candidates.push_back(std::move(candidate));
                continue;
            }

            candidate.error = fileError;
            candidate.message = fileMessage;
            candidate.installer = request.installer.empty() ? defaultInstaller(platform) : request.installer;
            candidates.push_back(std::move(candidate));
        }

        persist(candidates, request.requestTime, outcomes);
        return outcomes;
    }
} // namespace task_manager::upgrade
