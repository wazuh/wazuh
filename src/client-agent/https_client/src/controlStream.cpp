/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "controlStream.hpp"

#include "digest.hpp"
#include "loggerHelper.h"
#include "requestTarget.hpp"
#include "taskBatch.hpp"

#include "external/nlohmann/json.hpp"

#include <algorithm>
#include <cstddef>
#include <string_view>

namespace
{
    HttpRequestSpec controlSpec(const std::string& body, uint32_t timeoutMs)
    {
        HttpRequestSpec spec;
        spec.target = "/control";
        spec.contentType = "application/json";
        spec.body = reinterpret_cast<const uint8_t*>(body.data());
        spec.bodyLength = body.size();
        spec.maxResponseBytes = CONTROL_MAX_RESPONSE_BYTES;
        spec.timeoutMs = timeoutMs;
        return spec;
    }

    /// A configuration over the size limit costs a transfer of up to that limit to find out again.
    constexpr ConfigRetryBackoff::Waits OVERSIZED_CONFIG_WAITS {std::chrono::minutes {10}, std::chrono::hours {4}};

    /// Any other failure may be short-lived, and the modules may be on hold for this configuration.
    constexpr ConfigRetryBackoff::Waits FAILED_CONFIG_WAITS {std::chrono::seconds {30}, std::chrono::minutes {10}};

    std::string jsonField(const nlohmann::json& object, const char* key)
    {
        const auto it = object.find(key);

        if (it == object.end())
        {
            return {};
        }

        return it->is_string() ? it->get<std::string>() : it->dump();
    }

    /// The manager's transport answers a connection it refuses under
    /// verification_mode "full" with exactly this "error" text, on every route
    /// (remoted's RestinioHttpServer.cpp). Compared verbatim: if the manager
    /// rewords it, only the certificate advice is lost; the WARNING, quoting the
    /// new text, and the pause still happen.
    constexpr std::string_view FORBIDDEN_PEER_ADDRESS_MISMATCH {"Client certificate does not match the peer address"};

    /// Longest part of a 403's "error" text the log quotes.
    constexpr std::size_t FORBIDDEN_DETAIL_MAX {200};

    /// Largest 403 body forbiddenDetail() parses. The manager's is under 100 bytes;
    /// anything far larger comes from something else, and parsing it on every
    /// /control cycle would cost more than the line it could produce is worth.
    constexpr std::size_t FORBIDDEN_BODY_MAX {4096};

    /// The "error" string of a 403 body, as the log may show it: at most FORBIDDEN_DETAIL_MAX
    /// bytes, each byte outside printable ASCII as \xHH, "..." when cut. Empty when the body is
    /// not a JSON object with a string "error" -- a proxy's HTML page, say -- and when it
    /// is longer than FORBIDDEN_BODY_MAX, unparsed. The manager's
    /// certificate was verified, but the 403 can still come from a proxy in between, whose
    /// body is arbitrary, so it is never quoted raw.
    std::string forbiddenDetail(const std::string& body)
    {
        if (body.size() > FORBIDDEN_BODY_MAX)
        {
            return {};
        }

        const auto parsed = nlohmann::json::parse(body, nullptr, false);

        if (parsed.is_discarded() || !parsed.is_object())
        {
            return {};
        }

        const auto it = parsed.find("error");

        if (it == parsed.end() || !it->is_string())
        {
            return {};
        }

        static constexpr char HEX[] = "0123456789abcdef";
        const std::string_view value = it->get_ref<const std::string&>();
        std::string shown;

        for (const unsigned char byte : value.substr(0, FORBIDDEN_DETAIL_MAX))
        {
            if (byte >= 0x20 && byte < 0x7f)
            {
                shown += static_cast<char>(byte);
            }
            else
            {
                shown += {'\\', 'x', HEX[byte >> 4], HEX[byte & 0x0f]};
            }
        }

        return value.size() > FORBIDDEN_DETAIL_MAX ? shown + "..." : shown;
    }

    /// The agent's groups, comma-joined in the exact order the manager reports them
    /// (never re-sorted -- see groupsCsv() below for why order matters) and, unlike
    /// groupsCsv(), left EMPTY when the agent has none. Empty is meaningful to
    /// downstream consumers (agcom.c: "Empty agent_groups is allowed - fallback to
    /// merge.mg will be used"), so this must not carry /download's own "default"
    /// substitution.
    std::string rawGroupsCsv(const nlohmann::json& agent)
    {
        const auto groups = agent.find("groups");

        if (groups == agent.end() || !groups->is_array())
        {
            return {};
        }

        std::string csv;

        for (const auto& value : *groups)
        {
            if (!value.is_string())
            {
                continue;
            }

            if (!csv.empty())
            {
                csv.push_back(',');
            }

            csv += value.get<std::string>();
        }

        return csv;
    }

    /// FALLBACK ONLY -- the /download config resource_id now comes from the manager, in
    /// agent.config_token (see handleNotifyBody()). This reconstructs the selector the way
    /// the agent had to before that field existed, and is used only when a manager does not
    /// report one, so such a manager keeps working byte-for-byte as it did.
    ///
    /// The manager's own config_hash (controlHandler.cpp's toGroupsCsv) and merged.mg
    /// resolution (hashCache.cpp's getMergedMgPath) both key a multi-group agent by ALL its
    /// groups, comma-joined, in the exact order it reports them -- never just the first.
    /// Preserving that same order (as reported here, not re-sorted) is what reproduces the
    /// manager's own CSV byte-for-byte; the download endpoint natively accepts this selector
    /// (downloadEndpoint.cpp's isValidGroupSelector). Unlike rawGroupsCsv(), "no groups
    /// reported" falls back to "default" here: /download needs some group to ask for, and
    /// every agent is implicitly in it.
    std::string groupsCsv(const nlohmann::json& agent)
    {
        const std::string csv = rawGroupsCsv(agent);
        return csv.empty() ? "default" : csv;
    }

    /// The Notify's identifiable tasks, in the order it lists them. Nothing is
    /// recorded here: a task is checked against the durable registry only when it is
    /// about to be dispatched (ControlStream::drainPendingTasks()).
    std::vector<NotifyTask> collectNotifyTasks(const nlohmann::json& parsed, const LogFn& logFn)
    {
        std::vector<NotifyTask> batch;
        const auto tasks = parsed.find("tasks");

        if (tasks == parsed.end() || !tasks->is_array())
        {
            return batch;
        }

        for (const auto& task : *tasks)
        {
            std::string taskId = jsonField(task, "task_id");
            std::string taskType = jsonField(task, "task_type");

            if (taskId.empty())
            {
                // Every task carries a task_id, so one without
                // is a manager-side defect: it can be neither deduped nor
                // acknowledged, and dropping it silently would leave a future
                // reader with no way to tell it ever arrived.
                LOGFN_DEBUG1(logFn, "Ignoring a /control task with no task_id (type '%s').",
                             taskType.empty() ? "(none)" : taskType.c_str());
                continue;
            }

            batch.push_back({std::move(taskId), std::move(taskType), jsonField(task, "payload")});
        }

        return batch;
    }

    /// Bound on the tasks waiting to be dispatched. The manager hands out at most 100 per
    /// Notify, and they wait at most configDeferMaxS, so this is only reached by a manager
    /// queueing far more than an agent could ever run.
    constexpr std::size_t kMaxPendingTasks {512};

    /// Longest task_id accepted. The manager's are UUIDs, 36 characters.
    constexpr std::size_t kMaxTaskIdLength {128};

    /// Whether @p id can be checked against the durable registry. The id goes verbatim into
    /// that query's JSON: a quote, a backslash or a control character would malform it, and
    /// the registry would then answer with an error on every attempt, for as long as the
    /// task stays queued.
    bool isValidTaskId(const std::string& id)
    {
        return !id.empty() && id.size() <= kMaxTaskIdLength &&
               std::all_of(id.begin(), id.end(), [](char c)
        {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                   c == '-' || c == '_' || c == '.';
        });
    }

    /// A bounded, printable excerpt of a value the manager sent, for log lines only.
    std::string logExcerpt(const std::string& value)
    {
        constexpr std::size_t kMaxLength {64};
        std::string excerpt;

        for (std::size_t i = 0; i < value.size() && i < kMaxLength; ++i)
        {
            const char c = value[i];
            excerpt.push_back(c >= 0x20 && c < 0x7f ? c : '?');
        }

        if (value.size() > kMaxLength)
        {
            excerpt += "...";
        }

        return excerpt;
    }

    /// After a WPK is handed over, how long this module keeps treating the upgrade as its own
    /// business: the hand-off reaches the consumer through the dispatcher, and only from then
    /// on can the consumer report the upgrade itself (config_apply_blocker, task_readiness).
    constexpr std::chrono::seconds kUpgradeHandoffGrace {30};

    /// What ControlStream uses when it is given no ITaskReadiness: tasks run on the Notify
    /// that delivers them, as when nothing on the consumer side has to start first.
    class AlwaysReady final : public ITaskReadiness
    {
        public:
            bool mayDispatch(const std::string&) override
            {
                return true;
            }

            ConfigApplyBlocker configApplyBlocker() override
            {
                return ConfigApplyBlocker::None;
            }

            bool releaseGateForTasks(const std::string&) override
            {
                return true;
            }
    };

    ITaskReadiness& readinessOrAlwaysReady(ITaskReadiness* readiness)
    {
        static AlwaysReady instance;

        if (readiness == nullptr)
        {
            return instance;
        }

        return *readiness;
    }
} // namespace

ControlStream::ControlStream(const ModuleConfig& config, IHttpPerformer& performer,
                             const ISigner& signer, IClock& clock, IRandom& random,
                             ICallbackSink& sink, ISpoolFileFactory& spoolFactory,
                             ConfigHashState& configHash, CaPublicationState& caPublication,
                             ClusterIdentity& cluster,
                             AuthGate& authGate, CompressionGate& compressionGate,
                             ITaskIdStore& taskStore, IVdOffsetStore& vdOffsetStore,
                             std::function<std::string()> collectHost,
                             ITaskReadiness* readiness)
    : m_config(config)
    , m_backoff(config.backoffBaseMs, config.backoffCapMs, random)
    , m_sender(performer, signer, clock, m_backoff, config.httpsCompressionEnabled, &compressionGate, &authGate,
               config.serverEndpoint,
               config.unknownAgentRetryBound)
    , m_clock(clock)
    , m_sink(sink)
    , m_fetcher(config, performer, signer, clock, random, spoolFactory, authGate, compressionGate)
    , m_wpkFetcher(config, performer, signer, clock, random, spoolFactory, authGate, compressionGate)
    , m_configHash(configHash)
    , m_configRetry(clock)
    , m_caPublication(caPublication)
    , m_cluster(cluster)
    , m_authGate(authGate)
    , m_taskStore(taskStore)
    , m_vdOffsetStore(vdOffsetStore)
    , m_readiness(readinessOrAlwaysReady(readiness))
    , m_rescanRequester(config, performer, signer, clock, random, authGate, compressionGate, vdOffsetStore)
    , m_collectHost(std::move(collectHost))
    , m_certVerificationLimiter(clock)
    , m_forbiddenLimiter(clock, std::chrono::hours {1})
{
}

ControlStream::~ControlStream()
{
    joinUpgradeWork();

    // The manager already marked these delivered and does not send them again.
    if (!m_pendingTasks.empty())
    {
        LOGFN_WARN(m_logFn, "%zu /control task(s) not dispatched: the agent stopped before it "
                   "was ready to run them.", m_pendingTasks.size());
    }
}

bool ControlStream::step(Waiter& waiter)
{
    // Tasks queued by an earlier Notify run as soon as the consumer is ready for them, on
    // whatever this step sends: a settings refresh is a Startup, not a Notify.
    m_controlTaskDispatchedThisStep = false;
    m_registryUnansweredThisStep = false;
    drainPendingTasks(waiter);

    const OutcomeClass outcome = runStep(waiter);
    m_lastOutcome = outcome;
    updateProducerPause(outcome);
    return isRegistered();
}

OutcomeClass ControlStream::runStep(Waiter& waiter)
{
    // The 401 pause converges the machine to AUTH_ERROR from the control
    // thread only (whichever stream saw the first 401 woke this loop); once a
    // new key clears the pause, recover and re-register (even if it was already cleared).
    if (takeAuthIncident())
    {
        applyEffects(m_machine.onEvent(ControlStateMachine::Event::AuthFailed), {});

        if (m_authGate.paused())
        {
            // Nothing is sent while the gate is latched, so the cycle itself is what
            // gets observed: the credential is still rejected.
            return OutcomeClass::AuthFail;
        }
    }

    if (m_machine.state() == ControlStateMachine::State::AuthError)
    {
        applyEffects(m_machine.onEvent(ControlStateMachine::Event::CredentialRenewed), {});
    }

    switch (m_machine.nextAction())
    {
        case ControlStateMachine::ActionKind::Startup:
            return sendStartup(waiter);

        case ControlStateMachine::ActionKind::Notify:
            return sendNotify(waiter);

        default:
            // LCOV_EXCL_START: Idle only when Stopping, never driven here.
            return OutcomeClass::Interrupted;
            // LCOV_EXCL_STOP
    }
}

void ControlStream::drainStep(Waiter& waiter)
{
    // A graceful stop sends a bare shutdown so the manager marks the agent
    // disconnected immediately (the successor of the legacy agent shutdown
    // notice). It never mutates the machine (already heading to Stopping)
    // and handles no body.
    sendShutdown(waiter);
}

void ControlStream::sendShutdown(Waiter& waiter)
{
    const std::string body = R"({"type":"shutdown"})";
    // Operational visibility (send-time debug log, mirroring sendStartup()/
    // sendNotify() below): confirms the send was actually attempted, so a log
    // reader can tell "never attempted" from "attempted and failed" without
    // needing source-level reasoning.
    LOGFN_DEBUG2(m_logFn, "Sending /control shutdown.");

    // Best-effort within the drain window (drain_timeout_ms): a single attempt,
    // NOT the normal 4x retry/backoff, so an unreachable manager cannot stall
    // shutdown for minutes. The manager marks the agent disconnected on the next
    // keepalive timeout regardless.
    const auto result = m_sender.send(controlSpec(body, m_config.drainTimeoutMs), waiter, 1, RetrySender::Mode::Drain);

    if (result.outcome != OutcomeClass::Ok)
    {
        LOGFN_WARN(m_logFn, "Shutdown notification to the manager failed (%s)%s.",
                   outcomeName(result.outcome),
                   transportReason(result.response.curlError).c_str());
    }
    else
    {
        LOGFN_DEBUG2(m_logFn, "Shutdown notification delivered to the manager.");
    }
}

hc_conn_state_t ControlStream::connState() const
{
    return m_machine.connState();
}

bool ControlStream::isRegistered() const
{
    return m_machine.state() == ControlStateMachine::State::Registered;
}

OutcomeClass ControlStream::sendStartup(Waiter& waiter)
{
    // The startup request carries only the discriminator and
    // the agent version; hashes travel in the Notify response.
    nlohmann::json request;
    request["type"] = "startup";
    request["version"] = m_config.version;
    const std::string body = request.dump();

    LOGFN_DEBUG2(m_logFn, "Sending /control startup.");

    const auto result = m_sender.send(controlSpec(body, m_config.requestTimeoutMs), waiter,
                                      m_config.controlMaxAttempts);
    updateConnectionInfo(result.response);

    if (result.outcome == OutcomeClass::Ok)
    {
        m_settingsHash = computeSettingsHash(result.response.body);
        LOGFN_DEBUG2(m_logFn, "settings_hash baseline computed from the startup response: %s",
                     m_settingsHash.c_str());
        applyClusterIdentity(result.response.body);
    }

    const auto event = (result.outcome == OutcomeClass::Ok)
                       ? ControlStateMachine::Event::StartupAccepted
                       : eventFor(result.outcome);
    const auto effects = m_machine.onEvent(event);
    applyEffects(effects, result.response.body);

    if (result.outcome == OutcomeClass::VersionRejected)
    {
        // A definitive version rejection: report it so on_startup_result's
        // accepted=false branch is actually reachable (the accept path is
        // reported through applyHandshake above).
        m_sink.onStartupResult(false, result.response.body);
    }

    return result.outcome;
}

OutcomeClass ControlStream::sendNotify(Waiter& waiter)
{
    // Keepalive: type + agent version + host metadata. The manager reports the
    // hashes and tasks in the response.
    nlohmann::json request;
    request["type"] = "notify";
    request["agent"]["version"] = m_config.version;

    // Host block, pulled fresh from the agent metadata each Notify. Omitted when
    // the source is unavailable (empty/malformed), never fatal.
    if (m_collectHost)
    {
        auto host = nlohmann::json::parse(m_collectHost(), nullptr, false);

        if (!host.is_discarded() && host.is_object())
        {
            // The agent's own IP toward the manager is a transport-layer fact the
            // module owns (CURLINFO_LOCAL_IP from the last /control connection),
            // not agent metadata; inject it here. Absent until the first
            // connection succeeds, then carried on every Notify.
            if (!m_localIp.empty())
            {
                host["ip"] = m_localIp;
            }

            request["host"] = std::move(host);
        }
    }

    const std::string body = request.dump();

    LOGFN_DEBUG2(m_logFn, "Sending /control notify.");

    const auto result = m_sender.send(controlSpec(body, m_config.requestTimeoutMs), waiter,
                                      m_config.controlMaxAttempts);
    updateConnectionInfo(result.response);
    const auto effects = m_machine.onEvent(eventFor(result.outcome));
    applyEffects(effects, {});

    if (result.outcome == OutcomeClass::Ok)
    {
        handleNotifyBody(result.response.body, waiter);
    }

    return result.outcome;
}

void ControlStream::applyEffects(const ControlStateMachine::Effects& effects, const std::string& handshake)
{
    if (effects.stateChanged)
    {
        m_sink.onStateChange(m_machine.connState());
    }

    if (effects.applyHandshake)
    {
        m_sink.onStartupResult(true, handshake);

        // onStartupResult(true, ...) is what drives bridge_apply_agent_groups() on the C
        // side (Startup-only, unconditional overwrite) -- so the baseline maybeReportAgentGroups()
        // dedupes against is now stale by construction if this Startup's groups differ from
        // whatever the last Notify reported. Clear the latch so the very next Notify
        // unconditionally re-syncs, instead of silently matching a group set the bridge no
        // longer holds.
        m_groupsReported = false;
    }

    if (effects.resetCadence)
    {
        m_fastFollowup = true;
    }
}

std::string ControlStream::computeSettingsHash(const std::string& startupBody) const
{
    // Deliberately narrower than the full Startup response: matches the manager's
    // HashCache::getSettingsHash() (remoted_module/src/control/hashCache.cpp), which
    // hashes only limits + cluster. agent.groups is excluded on both sides -- a
    // group's config content is already covered by config_hash/merged.mg, so
    // settings_hash only needs to track the two fields the agent has no other way
    // to detect a change in.
    const auto parsed = nlohmann::json::parse(startupBody, nullptr, false);
    nlohmann::json envelope;

    if (!parsed.is_discarded() && parsed.is_object())
    {
        const auto limits = parsed.find("limits");

        if (limits != parsed.end())
        {
            envelope["limits"] = *limits;
        }

        const auto cluster = parsed.find("cluster");

        if (cluster != parsed.end())
        {
            envelope["cluster"] = *cluster;
        }
    }

    const std::string body = envelope.dump();
    return sha256Hex(body.data(), body.size());
}

void ControlStream::applyClusterIdentity(const std::string& startupBody)
{
    // The manager owns the cluster identity. Overwrite unconditionally
    // — a missing/malformed cluster block clears the local value rather than
    // leaving a stale one, so /stats and /config tag data with the cluster the
    // manager actually recognizes.
    const auto parsed = nlohmann::json::parse(startupBody, nullptr, false);
    std::string name;

    if (!parsed.is_discarded() && parsed.is_object())
    {
        const auto cluster = parsed.find("cluster");

        if (cluster != parsed.end() && cluster->is_object())
        {
            name = jsonField(*cluster, "name");
        }
    }

    m_cluster.set(std::move(name));
}

void ControlStream::handleNotifyBody(const std::string& body, Waiter& waiter)
{
    const auto parsed = nlohmann::json::parse(body, nullptr, false);

    if (parsed.is_discarded() || !parsed.is_object())
    {
        return; // Tolerant: a malformed Notify body is ignored, never fatal.
    }

    // Tasks first, then the hash checks: a slow config download must never
    // delay task delivery, and a configuration change waits for the tasks
    // still queued after this (deferConfigApply()).
    enqueueTasks(collectNotifyTasks(parsed, m_logFn));
    drainPendingTasks(waiter);
    maybeArmSettingsRefresh(jsonField(parsed, "settings_hash"));

    const auto agent = parsed.find("agent");

    if (agent != parsed.end() && agent->is_object())
    {
        const std::string managerHash = jsonField(*agent, "config_hash");
        // Reported on every notify, matching or not: the agent's startup hash
        // gate waits on the manager-validated configuration and, when the
        // hashes already agree, no download fires to tell it so.
        m_sink.onManagerConfigHash(managerHash);

        // The manager names the configuration resource; the agent never derives it. The token
        // is OPAQUE here -- passed to /download verbatim, never parsed, never re-joined, never
        // "default"-substituted -- so the manager can change what it addresses (and how) with
        // no agent change at all. groupsCsv() is the pre-config_token path, kept only so a
        // manager that reports no token behaves exactly as it did before the field existed.
        const std::string configToken = jsonField(*agent, "config_token");

        if (!deferConfigApply(managerHash))
        {
            maybeDownloadConfig(managerHash, configToken.empty() ? groupsCsv(*agent) : configToken, waiter);
        }

        // Deliberately NOT the token: this is the agent's group identity (agcom's gethandshake,
        // /stats and /config tagging), which stays the manager-reported group list itself.
        maybeReportAgentGroups(rawGroupsCsv(*agent));
    }

    // Top-level (not nested under "agent"), like settings_hash: the publication of the CA
    // bundle this node serves and vouches for. Absent means a manager predating #39321, which
    // is a different thing from a manager reporting 0 (a bundle nobody published) -- the first
    // says nothing about CA bundles at all, so both are inaction but neither is an error.
    const auto caGeneration = parsed.find("ca_generation");

    if (caGeneration == parsed.end() || caGeneration->is_null())
    {
        maybeAdoptCaPublication(std::nullopt);
    }
    else if (caGeneration->is_number_integer())
    {
        maybeAdoptCaPublication(caGeneration->get<std::int64_t>());
    }
    else
    {
        // Present but not an integer: not something to guess a publication out of, and treated
        // as the absence it effectively is rather than as a reason to stop reading the body.
        maybeAdoptCaPublication(std::nullopt);
    }

    // Top-level (not nested under "agent"): the manager's current VD feed
    // offset, when VD is enabled on the node that answered. Absent is left
    // alone -- unlike config_hash/settings_hash, a missing field must NOT be
    // treated as an observed 0; that would look like a confirmed "no offset"
    // to agent-info instead of "the manager didn't report one this time".
    const auto vdFeedOffset = parsed.find("vd_feed_offset");

    if (vdFeedOffset != parsed.end() && vdFeedOffset->is_number_unsigned())
    {
        maybeRequestVdRescan(vdFeedOffset->get<uint64_t>(), waiter);
    }
}

void ControlStream::maybeAdoptCaPublication(std::optional<std::int64_t> advertised)
{
    if (!m_caPublication.observe(advertised))
    {
        return;
    }

    // Logged on the observation that arms the refresh, not on every notify that raises the
    // target: at the keepalive cadence the latter would be a line every ten seconds for as long
    // as a rotation is in flight.
    // Plain words for the operator; the two versions stay at the end for whoever has to compare
    // them with the manager's, and "none" stands for CA_PUBLICATION_UNKNOWN rather than a -1.
    const std::int64_t local = m_caPublication.local();
    const std::string localVersion = (local == CA_PUBLICATION_UNKNOWN) ? std::string("none")
                                     : std::to_string(static_cast<long long>(local));
    LOGFN_INFO(m_logFn, "The manager has a newer CA bundle than this agent; downloading it (manager's "
               "version %lld, this agent's %s).",
               static_cast<long long>(m_caPublication.pending()), localVersion.c_str());
}

void ControlStream::maybeRequestVdRescan(uint64_t offset, Waiter& waiter)
{
    // observe() is called every Notify that carries the field, not only when
    // it looks new: its no-op path still reports the current pending state,
    // which is what lets a restart resume an outstanding request without any
    // separate recovery call (A10).
    const VdOffsetObservation observation = m_vdOffsetStore.observe(offset);

    if (observation.pending)
    {
        m_rescanRequester.requestRescan(observation.pendingOffset, waiter);
    }
}

void ControlStream::maybeDownloadConfig(const std::string& managerHash, const std::string& resourceId,
                                        Waiter& waiter)
{
    const std::string localHash = m_configHash.get();

    if (managerHash.empty() || managerHash == "0" || managerHash == localHash)
    {
        // Every notify reports a hash, so this is the steady state: DEBUG2 to
        // keep DEBUG1 for the notifies that actually make something happen.
        LOGFN_DEBUG2(m_logFn, "Shared agent configuration unchanged (manager=%s local=%s); "
                     "nothing to download.", managerHash.c_str(), localHash.c_str());
        return; // Nothing reported, not resolved yet, or already in sync.
    }

    if (m_configRetry.isWaiting(managerHash))
    {
        LOGFN_DEBUG2(m_logFn, "Manager config %s failed recently; not downloading it again yet.",
                     managerHash.c_str());
        return;
    }

    LOGFN_DEBUG1(m_logFn, "Manager config hash %s differs from the local one (%s); downloading "
                 "the new configuration (resource '%s').", managerHash.c_str(), localHash.c_str(),
                 resourceId.c_str());
    auto download = m_fetcher.fetch(managerHash, resourceId, waiter);

    if (!download.file)
    {
        handleFailedConfigDownload(managerHash, download);
        return;
    }

    // Optimistic: the module verified the bytes, so it adopts the hash before
    // delivery. A consumer whose apply fails says so with
    // hc_config_apply_failed() and it is downloaded again after a wait.
    m_configHash.set(managerHash);
    m_sink.onConfigDownloaded(managerHash, std::move(download.file));
}

void ControlStream::configApplyFailed(const std::string& hash)
{
    // The wait first: once the hash is cleared, the next notify may download it.
    m_configRetry.recordFailure(hash, FAILED_CONFIG_WAITS);
    m_configHash.clearIf(hash);
}

void ControlStream::handleFailedConfigDownload(const std::string& hash, const ConfigDownload& download)
{
    switch (download.failure)
    {
        case ConfigDownloadFailure::TooLarge:
            m_configRetry.recordFailure(hash, OVERSIZED_CONFIG_WAITS);
            m_sink.onConfigDownloadFailed(hash, HC_CONFIG_DOWNLOAD_TOO_LARGE, download.detail);
            break;

        case ConfigDownloadFailure::TimedOut:
            m_configRetry.recordFailure(hash, FAILED_CONFIG_WAITS);
            m_sink.onConfigDownloadFailed(hash, HC_CONFIG_DOWNLOAD_TIMED_OUT, download.detail);
            break;

        case ConfigDownloadFailure::NotWritten:
            m_configRetry.recordFailure(hash, FAILED_CONFIG_WAITS);
            m_sink.onConfigDownloadFailed(hash, HC_CONFIG_DOWNLOAD_NOT_WRITTEN, download.detail);
            break;

        case ConfigDownloadFailure::None:
        case ConfigDownloadFailure::Other:
            break; // Logged by the fetcher; the next notify re-triggers the download.
    }
}

/* agent.groups is otherwise a Startup-only fact on the C side (see
 * https_client_bridge.c's bridge_apply_agent_groups(), called only from
 * on_startup_result). A group-only change never re-triggers a Startup (settings_hash
 * deliberately excludes groups; config_hash covers the group's actual config content,
 * not the manager-side membership list itself), so without this the group set the
 * agent reports downstream (agcom's gethandshake, /stats and /config tagging) would
 * go stale forever after the first Startup. Fires only on an actual change so a
 * consumer isn't asked to republish identity data on every Notify for nothing. */
void ControlStream::maybeReportAgentGroups(const std::string& csv)
{
    if (m_groupsReported && csv == m_lastReportedGroupsCsv)
    {
        return;
    }

    m_lastReportedGroupsCsv = csv;
    m_groupsReported = true;
    m_sink.onAgentGroups(csv);
}

void ControlStream::maybeArmSettingsRefresh(const std::string& incoming)
{
    LOGFN_DEBUG2(m_logFn, "settings_hash check: manager=%s local=%s", incoming.c_str(), m_settingsHash.c_str());

    if (incoming.empty())
    {
        return; // The manager did not report a settings hash.
    }

    if (incoming == m_settingsHash)
    {
        m_refreshedForSettingsHash.clear(); // In sync; disarm the latch.
        return;
    }

    if (incoming == m_refreshedForSettingsHash)
    {
        // Already refreshed for this exact value and it still mismatches: the
        // manager's hash is not computed over the bytes it sends. Warn once
        // instead of re-requesting Startup every Notify.
        if (!m_settingsLoopWarned)
        {
            LOGFN_WARN(m_logFn, "settings_hash %s still mismatches after a refresh; "
                       "holding the baseline until it changes.", incoming.c_str());
            m_settingsLoopWarned = true;
        }

        return;
    }

    LOGFN_INFO(m_logFn, "Manager settings changed; refreshing the startup data.");
    m_refreshedForSettingsHash = incoming;
    m_settingsLoopWarned = false;
    m_machine.onEvent(ControlStateMachine::Event::SettingsChanged);

    // Unlike config_hash (maybeDownloadConfig fetches inline, same cycle), the
    // refresh Startup this arms is only actually sent on the NEXT step() --
    // don't make that wait a full notify_interval_s too.
    m_fastFollowup = true;
}

/* Turns one iteration's outcome into the producer-pause decision. Fed only from
 * step(): drainStep() is one best-effort attempt during drain, and arming there
 * would leave WAIT_FILE behind after a clean stop. */
void ControlStream::updateProducerPause(OutcomeClass outcome)
{
    if (outcome == OutcomeClass::Interrupted)
    {
        // Shutdown cut the attempt short, or there was nothing to send: no
        // evidence either way, so the streak is left alone rather than reset.
        return;
    }

    if (outcome == OutcomeClass::Ok)
    {
        m_undeliverableStreak = 0;

        // Pairs with the 404 error below, which is otherwise a one-shot line an
        // operator cannot date: without a matching recovery the log never says
        // whether the route is still broken or was fixed weeks ago. Clearing the
        // latch here also means a route that breaks again is reported again.
        if (m_routeNotFoundReported)
        {
            m_routeNotFoundReported = false;
            const std::string target = prefixedTarget(m_config.serverEndpoint, "/control");
            LOGFN_INFO(m_logFn, "The request target '%s' is being served again; the HTTP 404 "
                       "condition is cleared.", target.c_str());
        }

        // Pairs with the WARNING below, on the same reasoning as the 404 recovery
        // just above: without this, an operator has no way to tell a certificate-
        // trust failure reported an hour ago from one still ongoing right now.
        if (m_certVerificationReported)
        {
            m_certVerificationReported = false;
            m_certVerificationLimiter.reset();
            LOGFN_INFO(m_logFn, "The manager's certificate is verifying successfully again; "
                       "the TLS verification failure is cleared.");
        }

        // Pairs with the 403 WARNING below, on the same reasoning.
        if (m_forbiddenReported)
        {
            m_forbiddenReported = false;
            m_forbiddenLimiter.reset();
            LOGFN_INFO(m_logFn, "The manager is accepting this agent's connections again; the HTTP 403 "
                       "refusal is cleared.");
        }

        if (m_producersPaused)
        {
            m_producersPaused = false;
            m_pauseCause = HC_PAUSE_NONE;
            // Debug: the consumer emits the operator-facing line, so logging
            // louder here would double every transition.
            LOGFN_DEBUG1(m_logFn, "/control deliverable again; releasing the producer pause.");
            m_sink.onProducerPause(false, HC_PAUSE_NONE, {}); // Nothing failed: no cause or reason.
        }

        return;
    }

    // /control is only ever sent to the one target, so a 404 here can only mean the
    // configured path and the manager's global prefix disagree -- the one failure the
    // log had no trace of at any verbosity. Reported before the pause bookkeeping
    // below and independently of it, so it is emitted even while a pause armed by
    // some other cause is still latched.
    if (outcome == OutcomeClass::RouteNotFound && !m_routeNotFoundReported)
    {
        m_routeNotFoundReported = true;
        const std::string target = prefixedTarget(m_config.serverEndpoint, "/control");
        LOGFN_ERROR(m_logFn, "The manager answered HTTP 404 to the request target '%s': it "
                    "serves no such route. The path in <endpoint> must match the global "
                    "prefix the manager serves.", target.c_str());
    }

    // A cert-trust TLS failure gets its own report, on the same "before the pause
    // bookkeeping, independent of it" footing as the 404 block above: this must not
    // wait producerPauseThreshold cycles for its first line (a repro against a real
    // manager confirmed ~30s of true silence otherwise), and it must keep reminding
    // the operator for as long as the failure persists rather than latch into a
    // single one-shot line the way the 404 case does -- a persistent MITM/rotation
    // is exactly the case that must not go quiet again.
    if (outcome == OutcomeClass::Unreachable && m_lastCertVerificationFailed)
    {
        const auto decision = m_certVerificationLimiter.record();
        m_certVerificationReported = true;

        if (decision)
        {
            // The full wire URL, not just the routed path: unlike the 404 line above (which is
            // about routing, so the path alone identifies the problem), this WARNING is the
            // only per-incident line naming the failure at all, and it must not depend on the
            // reader still having the one-time startup INFO line in view to know which manager
            // is being rejected.
            const std::string url = m_config.baseUrl() + prefixedTarget(m_config.serverEndpoint, "/control");
            LOGFN_WARN(m_logFn, "Could not verify the manager's certificate at '%s': %s%s",
                       url.c_str(), m_lastCurlError.c_str(), m_certVerificationLimiter.suppressedNote(decision).c_str());
        }
    }

    // A 403 shares OutcomeClass::ServerError with the 5xx answers, which clear on their own; told
    // apart here by the status the attempt actually got, without reclassifying it, since every
    // other stream and the retry policy rely on ServerError being kept and retried. On /control
    // the manager's own handlers never answer 403: only its transport does, when it refuses the
    // connection itself (verification_mode "full" and a client certificate that does not list the
    // address the agent connects from), on every route -- events, keepalives and syncs alike. A
    // proxy in between can answer 403 too. Either way the agent's traffic is refused until
    // someone changes something, so it is reported from its first occurrence, on the same
    // "before the pause bookkeeping, independent of it" footing as the blocks above, and it also
    // counts toward the producer pause below.
    const bool forbidden = outcome == OutcomeClass::ServerError && m_lastHttpCode == 403;

    if (forbidden)
    {
        const auto decision = m_forbiddenLimiter.record();
        m_forbiddenReported = true;

        if (decision)
        {
            const std::string url = m_config.baseUrl() + prefixedTarget(m_config.serverEndpoint, "/control");

            if (m_lastForbiddenDetail == FORBIDDEN_PEER_ADDRESS_MISMATCH)
            {
                LOGFN_WARN(m_logFn, "The manager at '%s' refuses this agent's connections (HTTP 403: %s). The "
                           "manager verifies client certificates with verification_mode 'full', so this "
                           "agent's client certificate must list, as an IP address in its Subject "
                           "Alternative Name, the address the manager sees it connect from (behind a "
                           "proxy, the proxy's). Events are kept and retried.%s",
                           url.c_str(), m_lastForbiddenDetail.c_str(),
                           m_forbiddenLimiter.suppressedNote(decision).c_str());
            }
            else
            {
                LOGFN_WARN(m_logFn, "The manager at '%s', or a proxy in between, refuses this agent's "
                           "connections (HTTP 403%s%s). Events are kept and retried.%s",
                           url.c_str(), m_lastForbiddenDetail.empty() ? "" : ": ",
                           m_lastForbiddenDetail.c_str(), m_forbiddenLimiter.suppressedNote(decision).c_str());
            }
        }
    }

    // Undeliverable with nothing already in motion to change it. AuthFail only surfaces once the
    // timestamp-corrected retry has also failed, so the manager is refusing this credential and
    // nothing the stream can do by itself will change that; VersionRejected needs one side
    // upgraded. Deliberately ALL eight 401 classes, not just the identity-fatal one: the back
    // pressure is about whether /control is getting through, which it is not either way, so a
    // retryable class still has to hold the producers rather than let the queues grow behind a
    // channel that is refusing everything. What the class decides is whether the identity is
    // thrown away (eventFor()), not whether the data is flowing. Excluded: answers that clear on
    // their own (5xx, 429/503, 413), a plain 400, and a 404 -- which does not clear on its own but
    // is left to the buffer's own cap rather than the producer lock. A 403 is in: unlike the 404,
    // which a manager older than the agent can answer for a route it does not serve yet, it is a
    // refusal the manager made on purpose and keeps making until its configuration or the
    // agent's certificate changes.
    const bool blocksDelivery = outcome == OutcomeClass::Unreachable ||
                                outcome == OutcomeClass::AuthFail ||
                                outcome == OutcomeClass::VersionRejected ||
                                forbidden;

    if (!blocksDelivery)
    {
        // Not a pause condition, so it breaks the run. It does not lift an
        // existing pause: only a success does.
        m_undeliverableStreak = 0;
        return;
    }

    // Only Unreachable has a transport reason behind it: the others mean the
    // manager answered, so a stored curl error there is from an earlier and
    // unrelated incident -- and the auth-gate path reaches here having sent
    // nothing at all. A 403 carries the manager's own words instead.
    const hc_pause_cause_t cause = forbidden ? HC_PAUSE_FORBIDDEN
                                   : outcome == OutcomeClass::Unreachable ? HC_PAUSE_UNREACHABLE
                                   : outcome == OutcomeClass::AuthFail ? HC_PAUSE_CREDENTIAL_REJECTED
                                   : HC_PAUSE_VERSION_REJECTED;
    const std::string reason = (cause == HC_PAUSE_UNREACHABLE) ? m_lastCurlError
                               : (cause == HC_PAUSE_FORBIDDEN) ? m_lastForbiddenDetail
                               : std::string();

    if (m_producersPaused)
    {
        if (cause != m_pauseCause)
        {
            // The consumer's pause line names the cause, so one that changed
            // while paused (a 403 that became a manager going down) is
            // reported again rather than left naming the first.
            m_pauseCause = cause;
            LOGFN_DEBUG1(m_logFn, "/control still undeliverable (%s), for another cause; event "
                         "production stays paused%s.", outcomeName(outcome), transportReason(reason).c_str());
            m_sink.onProducerPause(true, cause, reason);
            return;
        }

        // Already paused for this cause: nothing to report, and the streak has
        // served its purpose until a success resets it.
        LOGFN_DEBUG1(m_logFn, "/control still undeliverable; event production stays paused.");
        return;
    }

    if (++m_undeliverableStreak < m_config.producerPauseThreshold)
    {
        LOGFN_DEBUG1(m_logFn, "/control undeliverable (%s) (%u/%u)%s.",
                     outcomeName(outcome), m_undeliverableStreak,
                     m_config.producerPauseThreshold, transportReason(reason).c_str());
        return;
    }

    m_producersPaused = true;
    m_pauseCause = cause;
    // Debug: the consumer emits the operator-facing line, and the reason rides
    // along so that line can name the cause instead of just "unreachable".
    LOGFN_DEBUG1(m_logFn, "/control undeliverable (%s) (%u/%u); pausing event production%s.",
                 outcomeName(outcome), m_undeliverableStreak,
                 m_config.producerPauseThreshold, transportReason(reason).c_str());
    m_sink.onProducerPause(true, cause, reason);
}

void ControlStream::enqueueTasks(std::vector<NotifyTask> tasks)
{
    const auto now = m_clock.steadyNow();

    for (auto& task : tasks)
    {
        if (!isValidTaskId(task.id))
        {
            const std::string id = logExcerpt(task.id);
            const std::string type = logExcerpt(task.type);
            LOGFN_WARN(m_logFn, "Dropping /control task '%s' (%s): its task_id is not a valid "
                       "identifier.", id.c_str(), type.c_str());
            m_sink.onTaskFailed(id, type, "invalid task_id");
            continue;
        }

        const bool queued = std::any_of(m_pendingTasks.begin(), m_pendingTasks.end(),
                                        [&task](const PendingTask & pending)
        {
            return pending.task.id == task.id;
        });

        if (queued)
        {
            LOGFN_DEBUG2(m_logFn, "/control task %s is already pending.", task.id.c_str());
            continue;
        }

        if (m_pendingTasks.size() >= kMaxPendingTasks)
        {
            const std::string type = logExcerpt(task.type);
            LOGFN_WARN(m_logFn, "Dropping /control task %s (%s): %zu tasks are already waiting "
                       "to be dispatched.", task.id.c_str(), type.c_str(), m_pendingTasks.size());
            m_sink.onTaskFailed(task.id, type, "too many tasks waiting to be dispatched");
            continue;
        }

        m_pendingTasks.push_back({std::move(task), now});
    }
}

void ControlStream::drainPendingTasks(Waiter& waiter)
{
    if (m_pendingTasks.empty())
    {
        return;
    }

    const auto now = m_clock.steadyNow();
    const std::chrono::seconds maxWait {m_config.configDeferMaxS};
    const bool upgradeFetching = upgradeFetchBusy();
    std::deque<PendingTask> kept;
    std::vector<NotifyTask> batch;
    std::size_t expired = 0;

    for (auto& pending : m_pendingTasks)
    {
        if (now - pending.receivedAt >= maxWait)
        {
            ++expired;
            m_sink.onTaskFailed(pending.task.id, pending.task.type,
                                "the agent was not ready to run it within " +
                                std::to_string(m_config.configDeferMaxS) + " seconds");
            continue;
        }

        // An active response does not restart anything, so it does not wait for an upgrade
        // to finish; every other task type would interrupt one.
        const bool waitsForUpgrade = upgradeFetching && pending.task.type != "active_response";

        // Once the registry has not answered, it is not asked again this step -- not even by
        // the drain that follows this step's Notify: each attempt costs a bounded wait, and
        // the control thread must not pay it more than once per step.
        if (m_registryUnansweredThisStep || waitsForUpgrade || !m_readiness.mayDispatch(pending.task.type))
        {
            kept.push_back(std::move(pending));
            continue;
        }

        // Recorded before planning, so a task planTaskBatch drops as redundant is still
        // marked seen, and an at-least-once redelivery -- even across a restart, notably the
        // one a remote_upgrade itself triggers -- stays dropped.
        switch (m_taskStore.checkAndRecord(pending.task.id))
        {
            case TaskRecordOutcome::Recorded:
                batch.push_back(std::move(pending.task));
                break;

            case TaskRecordOutcome::Duplicate:
                // Routine: delivery is at-least-once, so a redelivery inside the durable
                // registry's TTL is the mechanism working.
                LOGFN_DEBUG2(m_logFn, "Dropping /control task %s: already seen.", pending.task.id.c_str());
                break;

            case TaskRecordOutcome::Unavailable:
                LOGFN_DEBUG1(m_logFn, "The task registry did not answer; /control task %s stays "
                             "pending.", pending.task.id.c_str());
                m_registryUnansweredThisStep = true;
                kept.push_back(std::move(pending));
                break;
        }
    }

    m_pendingTasks = std::move(kept);

    if (expired > 0)
    {
        LOGFN_WARN(m_logFn, "%zu /control task(s) not dispatched: the agent was not ready to run "
                   "them within %u seconds.", expired, m_config.configDeferMaxS);
    }

    if (!batch.empty())
    {
        dispatchPlannedTasks(std::move(batch), waiter);
    }
}

void ControlStream::failPendingTasks(const std::string& reason)
{
    for (const auto& pending : m_pendingTasks)
    {
        m_sink.onTaskFailed(pending.task.id, pending.task.type, reason);
    }

    m_pendingTasks.clear();
}

bool ControlStream::deferConfigApply(const std::string& managerHash)
{
    if (managerHash.empty() || managerHash == "0" || managerHash == m_configHash.get())
    {
        // Nothing to download (maybeDownloadConfig() says so), or the download already
        // happened and its apply is under way or was rejected: nothing left to defer.
        m_configDeferredSince.reset();
        return false;
    }

    ConfigApplyBlocker blocker =
        upgradeFetchBusy() ? ConfigApplyBlocker::Upgrade : m_readiness.configApplyBlocker();

    if (blocker == ConfigApplyBlocker::None && m_controlTaskDispatchedThisStep)
    {
        blocker = ConfigApplyBlocker::Tasks;
    }

    if (m_pendingTasks.empty() && blocker == ConfigApplyBlocker::None)
    {
        m_configDeferredSince.reset();
        return false;
    }

    // Applying the configuration reloads or restarts the agent's daemons: a task queued now
    // would be handed to daemons about to restart -- or lost with the whole process, where a
    // reload is a service restart -- and one still running would be cut short. So the tasks
    // go first, with the configuration already on disk, and the new one follows. When the
    // consumer cannot start with what is on disk, the configuration goes first after all and
    // the tasks wait for the gate its apply opens.
    if (!m_readiness.releaseGateForTasks(managerHash))
    {
        m_configDeferredSince.reset();
        return false;
    }

    const auto now = m_clock.steadyNow();

    if (!m_configDeferredSince)
    {
        m_configDeferredSince = now;
        LOGFN_INFO(m_logFn, "The shared configuration changed (hash=%s); applying it once %s.",
                   managerHash.c_str(),
                   blocker == ConfigApplyBlocker::Upgrade ? "the upgrade in progress finishes"
                   : "the pending tasks are dispatched");
    }

    if (blocker == ConfigApplyBlocker::Upgrade)
    {
        // Restarting mid-upgrade could leave the agent half upgraded, so an upgrade holds the
        // configuration for as long as it lasts, and the wait for the tasks only starts once
        // it is over: what the tasks are allowed counts from there.
        m_configDeferredSince = now;
        return true;
    }

    if (now - *m_configDeferredSince < std::chrono::seconds {m_config.configDeferMaxS})
    {
        return true;
    }

    if (!m_pendingTasks.empty())
    {
        if (m_config.configApplyRestartsProcess)
        {
            // The apply restarts this very process, and the queue with it: say what it loses.
            LOGFN_WARN(m_logFn, "Applying the new shared configuration (hash=%s) after waiting %u "
                       "seconds; %zu pending /control task(s) are not dispatched.", managerHash.c_str(),
                       m_config.configDeferMaxS, m_pendingTasks.size());
            failPendingTasks("the shared configuration could not wait any longer for it");
        }
        else
        {
            // The apply reloads the other daemons and this process keeps the queue: the tasks
            // wait for that reload like for any other, each up to its own limit.
            LOGFN_INFO(m_logFn, "Applying the new shared configuration (hash=%s) after waiting %u "
                       "seconds; the %zu pending /control task(s) wait for its reload.",
                       managerHash.c_str(), m_config.configDeferMaxS, m_pendingTasks.size());
        }
    }

    m_configDeferredSince.reset();
    return false;
}

bool ControlStream::upgradeFetchBusy() const
{
    if (m_upgradeFetchActive.load())
    {
        return true;
    }

    if (!m_upgradeHandedOff.load())
    {
        return false;
    }

    const std::chrono::steady_clock::duration handedOffAt {m_upgradeHandedOffAt.load()};
    return m_clock.steadyNow().time_since_epoch() - handedOffAt < kUpgradeHandoffGrace;
}

void ControlStream::dispatchPlannedTasks(std::vector<NotifyTask> batch, Waiter& waiter)
{
    auto plan = planTaskBatch(std::move(batch));

    for (const auto& [task, subsumer] : plan.dropped)
    {
        LOGFN_INFO(m_logFn, "Task %s (%s) dropped: covered by a %s in the same batch.",
                   task.id.c_str(), task.type.c_str(), subsumer.c_str());
    }

    for (const auto& task : plan.ordered)
    {
        if (task.type == "remote_upgrade")
        {
            // The WPK download/verify needs this module's own HTTP
            // machinery, so it cannot be handed off through the generic
            // on_task callback (which must not call back into hc_*
            // functions). Its task_id is already durably recorded (above,
            // before planning), so this is safe to run even though a
            // successful outcome ends in the agent restarting.
            dispatchUpgradeTask(task, waiter);
            continue;
        }

        if (task.type == "agent_restart" || task.type == "agent_reload")
        {
            m_controlTaskDispatchedThisStep = true;
        }

        m_sink.onTask(task.id, task.type, task.payloadJson);
    }
}

void ControlStream::dispatchUpgradeTask(const NotifyTask& task, Waiter& waiter)
{
    const auto payload = nlohmann::json::parse(task.payloadJson, nullptr, false);

    if (payload.is_discarded() || !payload.is_object())
    {
        LOGFN_WARN(m_logFn, "remote_upgrade task %s has a malformed payload; aborting "
                   "(no /control response is sent).", task.id.c_str());
        m_sink.onTaskFailed(task.id, task.type, "malformed payload");
        return;
    }

    const std::string wpkFile = jsonField(payload, "wpk_file");
    const std::string wpkSha1 = jsonField(payload, "wpk_sha1");
    const std::string installer = jsonField(payload, "installer");

    if (wpkFile.empty() || wpkSha1.empty() || installer.empty())
    {
        LOGFN_WARN(m_logFn, "remote_upgrade task %s is missing wpk_file/wpk_sha1/installer; "
                   "aborting.", task.id.c_str());
        m_sink.onTaskFailed(task.id, task.type, "missing wpk_file/wpk_sha1/installer");
        return;
    }

    // Never block the control loop's own thread on a WPK download: neither handlers nor dedup
    // IPC may stall the next Notify -- move the download and dispatch onto their own worker
    // thread, mirroring the existing C-side bridge_upgrade_thread/bridge_control_task_thread
    // idiom. At most one such thread runs at a time: WpkFetcher/RetrySender keep their own
    // retry/backoff state and are not safe to call reentrantly from two threads at once, so a
    // still-running previous upgrade thread is joined first -- rare (two different
    // remote_upgrade task_ids back to back), and this still processes the new task rather
    // than silently skipping it (its task_id is already durably recorded by this point;
    // skipping it here would lose it for good). waiter is m_controlWaiter, safe to capture by
    // reference: HttpsClientFacade::stop() joins this thread (see joinUpgradeWork()) before it
    // destroys m_controlWaiter.
    if (m_upgradeThread.joinable())
    {
        m_upgradeThread.join();
    }

    m_upgradeFetchActive.store(true);

    m_upgradeThread = std::thread(
                          [this, taskId = task.id, taskType = task.type, wpkFile, wpkSha1, installer, &waiter]()
    {
        auto file = m_wpkFetcher.fetch(wpkFile, wpkSha1, waiter);

        if (!file)
        {
            // Already logged by the fetcher (download failure or sha1 mismatch).
            m_sink.onTaskFailed(taskId, taskType, "WPK download or sha1 verification failed");
            m_upgradeFetchActive.store(false);
            return;
        }

        m_sink.onUpgradeReady(taskId, wpkFile, std::move(file), installer);
        m_upgradeHandedOffAt.store(m_clock.steadyNow().time_since_epoch().count());
        m_upgradeHandedOff.store(true);
        m_upgradeFetchActive.store(false);
    });
}

void ControlStream::joinUpgradeWork()
{
    if (m_upgradeThread.joinable())
    {
        m_upgradeThread.join();
    }
}

/* What the last attempt of one send told us about the connection itself, kept for
 * the next Notify and for the pause decision -- neither of which still has the
 * response. */
void ControlStream::updateConnectionInfo(const HttpResponse& response)
{
    // curl reports the local address only after a connection was established;
    // keep the last known value so a transient failure does not blank host.ip.
    if (!response.localIp.empty())
    {
        m_localIp = response.localIp;
    }

    // Overwritten on every step, success included, and always before that step's
    // outcome reaches updateProducerPause() -- so the pause never quotes a reason
    // from an earlier incident.
    m_lastCurlError = response.curlError;
    m_lastCertVerificationFailed = isCertificateVerificationFailure(response);
    m_lastHttpCode = response.httpCode;
    m_lastForbiddenDetail = (response.httpCode == 403) ? forbiddenDetail(response.body) : std::string();
}

ControlStateMachine::Event ControlStream::eventFor(OutcomeClass outcome)
{
    if (outcome == OutcomeClass::Ok)
    {
        return ControlStateMachine::Event::NotifyOk;
    }

    if (outcome == OutcomeClass::AuthFail)
    {
        // Since #39064 only `unknown_agent` costs the agent its identity, and the AuthGate is where
        // that decision is made (RetrySender::send reads the class off the body). So the gate, not
        // the status, is what says whether this 401 was fatal: OutcomeClass::AuthFail is still
        // "a 401 was observed" for all eight classes.
        //
        // A 401 the gate did not latch is retryable -- the credential is intact and the very next
        // attempt may work -- and must NOT reach AuthError, which sends nothing (nextAction() is
        // Idle there), slows the cadence, drops an armed settings refresh, and can only be left
        // through CredentialRenewed: an event meaning "a new key is in place", which would be a
        // lie when nothing was renewed. The net effect was a full re-registration and an
        // AUTH_ERROR -> REGISTERED flap on every retryable 401 -- the disruption #39064 set out to
        // remove for exactly these classes.
        //
        // "Latched" is the incident count, not only paused(): a key renewed from inside
        // on_reenroll_required can already have released the gate here (#38329).
        return takeAuthIncident() ? ControlStateMachine::Event::AuthFailed
               : ControlStateMachine::Event::TransientFailure;
    }

    if (outcome == OutcomeClass::VersionRejected)
    {
        return ControlStateMachine::Event::StartupRejected;
    }

    return ControlStateMachine::Event::TransientFailure;
}

bool ControlStream::takeAuthIncident()
{
    // paused() first: a release() it observes was preceded by its incident's count (see
    // AuthGate::reportAuthFailure()), so this read order cannot miss a renewed incident.
    const bool paused = m_authGate.paused();
    const uint64_t incidents = m_authGate.incidents();
    const bool unhandled = incidents != m_authIncidentsSeen;
    m_authIncidentsSeen = incidents;
    return paused || unhandled;
}
