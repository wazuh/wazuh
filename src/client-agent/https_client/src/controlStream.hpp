/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _HC_CONTROL_STREAM_HPP
#define _HC_CONTROL_STREAM_HPP

#include "authGate.hpp"
#include "callbackSink.hpp"
#include "clusterIdentity.hpp"
#include "configFetcher.hpp"
#include "caPublicationState.hpp"
#include "configHashState.hpp"
#include "configRetryBackoff.hpp"
#include "controlStateMachine.hpp"
#include "logRateLimiter.hpp"
#include "moduleConfig.hpp"
#include "moduleLog.hpp"
#include "rescanRequester.hpp"
#include "retrySender.hpp"
#include "stopToken.hpp"
#include "sysSeams.hpp"
#include "taskBatch.hpp"
#include "taskIdStore.hpp"
#include "taskReadiness.hpp"
#include "vdOffsetStore.hpp"
#include "wpkFetcher.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <string>
#include <thread>
#include <vector>

/**
 * @brief The /control client: Startup, Notify and shutdown.
 *
 * Drives the pure ControlStateMachine: nextAction() decides the request,
 * step() performs it and feeds the result back as an event. Startup applies
 * the handshake JSON and releases the producer gate; Notify queues the tasks
 * it delivers, dispatches the ones the consumer is ready for, and compares the
 * manager-reported hashes (config_hash -> /download, settings_hash -> startup
 * refresh). A configuration change waits for the tasks queued or running when
 * it arrives (see deferConfigApply()).
 */
class ControlStream final
{
    public:
        ControlStream(const ModuleConfig& config, IHttpPerformer& performer, const ISigner& signer,
                      IClock& clock, IRandom& random, ICallbackSink& sink,
                      ISpoolFileFactory& spoolFactory, ConfigHashState& configHash,
                      CaPublicationState& caPublication,
                      ClusterIdentity& cluster, AuthGate& authGate, CompressionGate& compressionGate,
                      ITaskIdStore& taskStore, IVdOffsetStore& vdOffsetStore,
                      std::function<std::string()> collectHost = {},
                      ITaskReadiness* readiness = nullptr);

        /// Safety net for any destruction path that doesn't go through HttpsClientFacade::
        /// stop() first (e.g. a test constructing a bare ControlStream): joins m_upgradeThread
        /// if still joinable, same as joinUpgradeWork(). A joinable std::thread destroyed
        /// without being joined calls std::terminate(), so this is not optional.
        ~ControlStream();

        /// One control iteration. Returns whether Startup has been accepted (the
        /// producer gate is open) so the facade can gate the data streams.
        bool step(Waiter& waiter);

        /// The shutdown iteration: sends a bare {"type":"shutdown"} so the
        /// manager marks the agent disconnected at once.
        void drainStep(Waiter& waiter);

        hc_conn_state_t connState() const;
        bool isRegistered() const;

        /// True exactly once after either: (a) the step() whose Startup was just
        /// accepted (first connect, reconnect, or a settings-refresh in place), so the
        /// Notify that reveals the hashes/tasks isn't delayed a full cycle, or (b) a
        /// Notify that just armed a settings-refresh Startup, so that refresh itself
        /// isn't delayed a full cycle either. Consumed on read: the caller acts on it
        /// for one interval only.
        bool consumeFastFollowup()
        {
            const bool value = m_fastFollowup;
            m_fastFollowup = false;
            return value;
        }

        /// True while retrying Startup (Rejected/AuthError): use the slow cadence.
        bool useSlowCadence() const
        {
            return m_machine.useSlowCadence();
        }

        /// Non-empty only right after a /control attempt whose 401 was NOT escalated (the
        /// AuthGate stayed open: any class but unknown_agent -- that already gets
        /// useSlowCadence()/rejectedRetryIntervalS through AuthError instead). RetrySender
        /// deliberately returns such a 401 unescalated on every call (#39064), so nothing else
        /// slows the Notify/Startup cadence: mutates the Backoff this stream's RetrySender
        /// already resets on success, growing the interval instead of retrying on the plain
        /// notify cadence forever (#39601).
        std::optional<std::chrono::milliseconds> unescalatedAuthFailBackoff()
        {
            if (m_lastOutcome == OutcomeClass::AuthFail && !useSlowCadence())
            {
                return m_backoff.next();
            }

            return std::nullopt;
        }

        /// Blocks until any in-flight remote_upgrade download/dispatch thread (see
        /// dispatchUpgradeTask()) finishes. Must be called by the owner (HttpsClientFacade::
        /// stop()) BEFORE any referenced Waiter is destroyed -- ControlStream's own
        /// destructor runs too late for this (HttpsClientFacade destroys m_controlWaiter,
        /// which the upgrade thread may still be using, before it destroys m_control; see
        /// httpsClientFacade.hpp's member declaration order).
        void joinUpgradeWork();

        /// The consumer could not apply the configuration with this hash: download it again, after
        /// a wait. Any thread.
        void configApplyFailed(const std::string& hash);

    private:
        /// A task a Notify delivered that has not been recorded and dispatched yet.
        struct PendingTask
        {
            NotifyTask task;
            std::chrono::steady_clock::time_point receivedAt;
        };

        /// One iteration's worth of work, returning what it observed so step()
        /// has a single place to feed the producer-pause decision.
        OutcomeClass runStep(Waiter& waiter);
        OutcomeClass sendStartup(Waiter& waiter);
        OutcomeClass sendNotify(Waiter& waiter);
        void sendShutdown(Waiter& waiter);
        void applyEffects(const ControlStateMachine::Effects& effects, const std::string& handshake);
        /// SHA-256 of limits + cluster only, extracted from the startup response --
        /// see the .cpp for why agent.groups is deliberately excluded.
        std::string computeSettingsHash(const std::string& startupBody) const;
        void applyClusterIdentity(const std::string& startupBody);
        void handleNotifyBody(const std::string& body, Waiter& waiter);
        /// Queues the tasks a Notify delivered that are not already queued, up to
        /// kMaxPendingTasks.
        void enqueueTasks(std::vector<NotifyTask> tasks);
        /// Records and dispatches the queued tasks the consumer is ready for, gives up on the
        /// ones that waited longer than configDeferMaxS, and keeps the rest for the next step.
        void drainPendingTasks(Waiter& waiter);
        /// Gives up on every queued task, reporting each through onTaskFailed().
        void failPendingTasks(const std::string& reason);
        /// Whether the configuration change @p managerHash announces has to wait for the
        /// queued or running tasks (true: skip the download this Notify).
        bool deferConfigApply(const std::string& managerHash);
        /// Whether this module is fetching a WPK or handed one over less than
        /// kUpgradeHandoffGrace ago (before the consumer can report the upgrade itself).
        bool upgradeFetchBusy() const;
        void dispatchPlannedTasks(std::vector<NotifyTask> batch, Waiter& waiter);
        void dispatchUpgradeTask(const NotifyTask& task, Waiter& waiter);
        void maybeArmSettingsRefresh(const std::string& incoming);
        void updateProducerPause(OutcomeClass outcome);
        /// Downloads the configuration when managerHash is resolved (non-empty, not "0") and
        /// differs from the local hash. configToken is the manager's agent.config_token, relayed
        /// to /download verbatim (empty when the manager publishes none).
        void maybeDownloadConfig(const std::string& managerHash, const std::string& configToken,
                                 Waiter& waiter);
        /// Report a failure an administrator can act on, and wait before that hash is tried again.
        void handleFailedConfigDownload(const std::string& hash, const ConfigDownload& download);
        void maybeReportAgentGroups(const std::string& csv);
        /// Rule 3 of #39321 applied to one notify: arms a refresh when the advertised
        /// publication is one this agent should adopt. std::nullopt means the field was absent.
        void maybeAdoptCaPublication(std::optional<std::int64_t> advertised);
        void maybeRequestVdRescan(uint64_t offset, Waiter& waiter);
        void updateConnectionInfo(const HttpResponse& response);
        ControlStateMachine::Event eventFor(OutcomeClass outcome);
        /// True when the AuthGate is paused or has latched an incident this stream has not
        /// handled yet; either way it records the current count as handled. Control thread only.
        bool takeAuthIncident();

        const ModuleConfig& m_config;
        Backoff m_backoff;
        RetrySender m_sender;
        IClock& m_clock;
        ICallbackSink& m_sink;
        ConfigFetcher m_fetcher;
        WpkFetcher m_wpkFetcher;
        ConfigHashState& m_configHash;
        ConfigRetryBackoff m_configRetry;
        CaPublicationState& m_caPublication;
        ClusterIdentity& m_cluster;
        AuthGate& m_authGate;
        ControlStateMachine m_machine;
        ITaskIdStore& m_taskStore;
        IVdOffsetStore& m_vdOffsetStore;
        ITaskReadiness& m_readiness;

        /// Tasks delivered by a Notify, waiting for the consumer to be ready for them (its
        /// daemons started, not being restarted, no upgrade running). The manager marks a task
        /// delivered as soon as a Notify carries it and never sends it again, so dropping one
        /// here because the consumer was not ready yet would lose it. Control thread only.
        std::deque<PendingTask> m_pendingTasks;

        /// When the current configuration change started waiting for tasks (see
        /// deferConfigApply()); unset when none is waiting.
        std::optional<std::chrono::steady_clock::time_point> m_configDeferredSince;

        /// Set on the control thread before the WPK fetch thread starts, cleared by that thread
        /// when it ends; with m_upgradeHandedOffAt, read by upgradeFetchBusy().
        std::atomic<bool> m_upgradeFetchActive {false};

        /// An agent_restart/agent_reload went to the consumer during this step. The consumer
        /// starts its work for it on the dispatcher thread, so its config_apply_blocker() may
        /// not report that work yet; a configuration change on this same Notify waits for the
        /// next one. Reset at the start of every step(). Control thread only.
        bool m_controlTaskDispatchedThisStep {false};
        /// The durable task registry did not answer during this step, so it is not asked again
        /// until the next one. Reset at the start of every step(). Control thread only.
        bool m_registryUnansweredThisStep {false};
        std::atomic<bool> m_upgradeHandedOff {false};
        std::atomic<std::chrono::steady_clock::rep> m_upgradeHandedOffAt {0};
        RescanRequester m_rescanRequester;
        /// Pull-source for the Notify host block, fed from the agent's
        /// metadata_provider. Empty/unset -> no host block (metadata not ready).
        std::function<std::string()> m_collectHost;
        /// The agent's own IP (CURLINFO_LOCAL_IP), captured from the last
        /// /control connection and reported as host.ip on the next Notify.
        std::string m_localIp;
        /// The last /control attempt's transport reason, empty whenever that
        /// attempt reached the manager at all. Handed to the consumer when the
        /// producer pause is armed.
        std::string m_lastCurlError;
        /// Whether the last /control attempt's HttpResponse was the ordinary
        /// chain/CA-trust class of TLS failure (isCertificateVerificationFailure()).
        /// Same lifecycle as m_lastCurlError: overwritten every step, success
        /// included, always before the outcome reaches updateProducerPause().
        bool m_lastCertVerificationFailed {false};
        /// The last /control attempt's HTTP status, 0 when nothing answered. Same
        /// lifecycle as m_lastCurlError. Read only to tell a 403 apart from the other
        /// answers that share OutcomeClass::ServerError.
        long m_lastHttpCode {0};
        /// The last /control attempt's 403 "error" text, sanitized (forbiddenDetail());
        /// empty for any other answer, and for a 403 whose body has none. Same lifecycle
        /// as m_lastCurlError.
        std::string m_lastForbiddenDetail;
        const LogFn m_logFn {HTTPS_CLIENT_LOGTAG};

        /// SHA-256 of the exact startup-response bytes (the local settings
        /// baseline), compared against the notify's settings_hash.
        std::string m_settingsHash;

        /// Loop-breaker: the settings_hash value the last refresh was armed
        /// for. If it re-arrives still mismatching, warn once instead of
        /// refreshing forever (guards a non-deterministic manager hash).
        std::string m_refreshedForSettingsHash;
        bool m_settingsLoopWarned {false};

        /// The agent.groups CSV last reported to the sink (Startup or Notify), raw
        /// (no "default" fallback: empty when the agent has no groups). Unset
        /// until the first Startup/Notify with a groups field; compared against on
        /// every Notify so onAgentGroups() only fires on an actual change.
        bool m_groupsReported {false};
        std::string m_lastReportedGroupsCsv;

        /// Background thread for the current/last remote_upgrade's download+dispatch: must not
        /// run inline on the control thread, since that would stall the next Notify for the
        /// whole download (neither handlers nor dedup IPC may stall it). At most one at a time:
        /// dispatchUpgradeTask() joins a still-running previous one before starting a new one,
        /// since WpkFetcher/RetrySender are not safe for concurrent reentrant calls on the same
        /// instance. See joinUpgradeWork() for shutdown ordering.
        std::thread m_upgradeThread;

        /// Consecutive undeliverable /control outcomes (see blocksDelivery).
        uint32_t m_undeliverableStreak {0};

        /// Whether we have told the core to pause its producers. Tracks only our
        /// own transitions, so it starts false even though agentd arms the lock
        /// at boot for its own reasons.
        bool m_producersPaused {false};

        /// The cause the current pause was last reported with; HC_PAUSE_NONE when
        /// not paused. A pause whose cause changes is reported again.
        hc_pause_cause_t m_pauseCause {HC_PAUSE_NONE};

        /// One 404 report per incident: /control retries forever on its own cadence,
        /// so the condition would otherwise be announced every cycle for as long as
        /// it lasts. Cleared by a success, so a route that breaks again later is
        /// reported again.
        bool m_routeNotFoundReported {false};

        /// One report per incident, independent of and reported before the pause-threshold
        /// bookkeeping below (same reasoning as m_routeNotFoundReported): a persistent
        /// cert-trust failure must not wait producerPauseThreshold cycles for its first
        /// line, and once armed the periodic reminder comes from m_certVerificationLimiter,
        /// not from re-arming this flag. Cleared on recovery so a later, separate incident
        /// is reported again from its own first occurrence.
        bool m_certVerificationReported {false};
        /// First-emits-then-one-per-window for the cert-verification-failure report;
        /// reset() on recovery (see m_certVerificationReported).
        LogRateLimiter m_certVerificationLimiter;

        /// Same footing as m_certVerificationReported, for /control answered HTTP 403: the
        /// manager refuses this agent's connections, which nothing on the agent's side clears
        /// by itself, and which every stream hits alike. Reported from the first occurrence,
        /// independently of the pause; cleared by a success, which is also when the recovery
        /// line is logged.
        bool m_forbiddenReported {false};
        /// First-emits-then-one-per-window for the 403 report. An hour rather than the cert
        /// limiter's 90 s: the refusal lasts until someone changes the agent's certificate or
        /// the manager's configuration, and by then the producer pause it leads to has already
        /// put a line of its own in the log -- a reminder every 90 s would only bury it.
        LogRateLimiter m_forbiddenLimiter;

        /// Set from Effects::resetCadence; see consumeFastFollowup().
        bool m_fastFollowup {false};

        /// The last step()'s outcome; see unescalatedAuthFailBackoff().
        OutcomeClass m_lastOutcome {OutcomeClass::Interrupted};

        /// The last AuthGate::incidents() value takeAuthIncident() handled.
        uint64_t m_authIncidentsSeen {0};
};

#endif // _HC_CONTROL_STREAM_HPP
