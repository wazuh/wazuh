// SPDX-License-Identifier: AGPL-3.0-or-later
#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstring>
#include <exception>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <dlfcn.h>
#include <sys/resource.h>
#include <unistd.h>

#include <agentcache/agentMetadataCache.hpp>
#include <api/contentsync/handlers.hpp>
#include <api/event/ingestServer.hpp>
#include <api/handlers.hpp>
#include <api/status/handlers.hpp>
#include <base/eventParser.hpp>
#include <base/json.hpp>
#include <base/logging.hpp>
#include <base/managerConfig.hpp>
#include <base/process.hpp>
#include <base/utils/singletonLocator.hpp>
#include <base/utils/singletonLocatorStrategies.hpp>
#include <base/utils/timeUtils.hpp>
#include <bk/rx/controller.hpp>
#include <builder/allowedFields.hpp>
#include <builder/builder.hpp>
#include <cmcontent/contentTopic.hpp>
#include <cmcontent/registration.hpp>
#include <cmcrud/cmcrudservice.hpp>
#include <cmstore/cmstore.hpp>
#include <cmsync/cmsync.hpp>
#include <cmsync/routeStatusReporter.hpp>
#include <conf/conf.hpp>
#include <conf/keys.hpp>
#include <confremote/confremotemanager.hpp>
#include <contentIndexerAdapters.hpp>
#include <contentLogging.hpp>
#include <defs/defs.hpp>
#include <dumper/dumper.hpp>
#include <eMessages/eMessage.h>
#include <fastmetrics/registry.hpp>
#include <fastqueue/cqueue.hpp>
#include <fastqueue/stdqueue.hpp>
#include <geo/downloader.hpp>
#include <geo/manager.hpp>
#include <httpsrv/apiServer.hpp>
#include <httpsrv/server.hpp>
#include <iockvdb/helpers.hpp>
#include <iockvdb/manager.hpp>
#include <iocsync/iocsync.hpp>
#include <kvdbstore/ikvdbmanager.hpp>
#include <kvdbstore/kvdbManager.hpp>
#include <logpar/logpar.hpp>
#include <logpar/registerParsers.hpp>
#include <rawevtindexer/raweventindexer.hpp>
#include <router/orchestrator.hpp>
#include <scheduler/scheduler.hpp>
#include <scheduler/triggerableTask.hpp>
#include <schemf/schema.hpp>
#include <store/drivers/fileDriver.hpp>
#include <store/store.hpp>
#include <store/utils.hpp>
#include <streamlog/logger.hpp>
#include <wiconnector/engineConfigSource.hpp>
#include <wiconnector/engineIndexerRuntime.hpp>
#include <wiconnector/indexerMetrics.hpp>
#include <wiconnector/windexerconnector.hpp>

#include "base/utils/getExceptionStack.hpp"
#include "stackExecutor.hpp"

volatile sig_atomic_t g_shutdown_requested = 0;

void sigintHandler(const int signum)
{
    g_shutdown_requested = signum;
}

struct Options
{
    bool runForeground = false;
    bool testConfig = false;
    int debugCount {0};
};

/// Print the usage and exit: to stdout with EXIT_SUCCESS for -h, to stderr with EXIT_FAILURE for an invalid option.
[[noreturn]] void printUsage(const char* progName, int exitCode)
{
    auto& out = (exitCode == EXIT_SUCCESS) ? std::cout : std::cerr;
    out << "Usage: " << progName << " [options]\n"
        << "Options:\n"
        << "  -f    Run in foreground (do not daemonize)\n"
        << "  -t    Test configuration\n"
        << "  -d    Run in debug mode. This option may be repeated to increase the verbosity of the debug "
           "messages.\n"
        << "  -h    Show this help message and exit\n"
        << "  -V    Print the version and exit\n";
    std::exit(exitCode);
}

/// Print the version and exit, as the other manager daemons do (help.c print_version(): to stderr, exit 0).
[[noreturn]] void printVersion()
{
#ifdef VERSION
    constexpr const char* version = VERSION; // From VERSION.json, defined for every target by src/CMakeLists.txt
#else
    constexpr const char* version = "unknown";
#endif
    std::cerr << " \nWazuh " << version << " - Wazuh Inc.\n \n";
    std::exit(EXIT_SUCCESS);
}

/// The internal options file. Manager mode: in the fixed configuration directory. Standalone mode never reads the
/// file (conf::Conf::load()); its path stays relative to the cwd.
/// The limits of the event ingest server as the settings give them, not yet checked against their ranges.
api::event::IngestLimits ingestLimitsFrom(const conf::Conf& confManager)
{
    return {confManager.get<std::size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_BODY_BYTES),
            confManager.get<std::size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_CONNECTIONS),
            confManager.get<std::size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_INFLIGHT_BYTES),
            confManager.get<std::size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_EVENTS_PER_BATCH),
            confManager.get<std::size_t>(conf::key::SERVER_ENRICHED_EVENTS_MAX_EVENT_BYTES)};
}

std::filesystem::path internalOptionsPath()
{
    return base::process::isStandaloneModeEnable()
               ? base::process::getWazuhHome() / "etc/wazuh-manager-internal-options.conf"
               : std::filesystem::path(std::string(base::managerConfig::MANAGER_CONF_DIR))
                     / "wazuh-manager-internal-options.conf";
}

/// The members of the `indexer` section the indexer client takes (`hosts`, `ssl`), as JSON: not the v1 extras.
std::string indexerClientSection(const std::string& baseSectionJson)
{
    json::Json section;
    section.setObject();
    const json::Json baseSection(baseSectionJson.c_str());
    for (const auto* member : {"/hosts", "/ssl"})
    {
        if (const auto value = baseSection.getJson(member))
        {
            section.set(member, *value);
        }
    }
    return section.str();
}

/// The indexer client's configuration source over the process environment, for a start and for `-t`.
wiconnector::EngineConfigSource indexerConfigSource(std::string sectionJson,
                                                    std::map<std::string, std::string> fileOptions,
                                                    wiconnector::CredentialsProvider credentials)
{
    return wiconnector::EngineConfigSource(
        std::move(sectionJson),
        std::move(fileOptions),
        std::move(credentials),
        [](const std::string& name) -> std::optional<std::string>
        {
            const auto* value = std::getenv(name.c_str());
            return value ? std::optional<std::string>(value) : std::nullopt;
        },
        []()
        {
            std::vector<std::string> names;
            for (auto** entry = environ; entry != nullptr && *entry != nullptr; ++entry)
            {
                const std::string_view var {*entry};
                names.emplace_back(var.substr(0, var.find('=')));
            }
            return names;
        });
}

/// The v1 write options the engine keeps, which size the `events` and `raw` buckets. Their ranges are checked by
/// Conf::load() (conf.cpp); the v1's request timeout and monitoring interval are only range-checked there, nothing
/// reads them. The error-logger sizing is ignored with a WARN if not the default.
wiconnector::EngineWriteOptions indexerWriteOptions(const conf::Conf& confManager)
{
    wiconnector::EngineWriteOptions options;
    options.queueMaxBytes = confManager.get<size_t>(conf::key::INDEXER_QUEUE_MAX_BYTES);
    options.bulkMaxBytes = confManager.get<size_t>(conf::key::INDEXER_BULK_MAX_BYTES);
    options.flushInterval = std::chrono::seconds {confManager.get<size_t>(conf::key::INDEXER_FLUSH_INTERVAL)};
    options.maxRetryDelay = std::chrono::seconds {confManager.get<size_t>(conf::key::INDEXER_MAX_RETRY_DELAY)};
    options.loggerQueueSize = confManager.get<size_t>(conf::key::INDEXER_LOGGER_QUEUE_SIZE);
    options.loggerThreads = confManager.get<size_t>(conf::key::INDEXER_LOGGER_THREADS);
    return options;
}

/// What `-t` checks of the indexer client (manager mode): the `analysisd.indexer_client_*` options and the `events`
/// and `raw` buckets, as a start does and with its message. Nothing is started and the keystore is not opened.
/// @return The reason the start would give, or nullopt when valid or when event processing is disabled (no client).
std::optional<std::string> checkIndexerClientOptions(const conf::Conf& confManager)
{
    if (!confManager.get<bool>(conf::key::SERVER_ENABLE_EVENT_PROCESSING))
    {
        return std::nullopt;
    }
    std::map<std::string, std::string> fileOptions;
    for (auto& [key, value] : conf::FileLoader(internalOptionsPath())())
    {
        fileOptions.emplace(key, std::move(value));
    }
    const auto source = indexerConfigSource(indexerClientSection(base::managerConfig::sectionJson("indexer")),
                                            std::move(fileOptions),
                                            []() { return indexer_client::Credentials {}; });
    std::vector<std::string> warnings; // Logged by the start, not by the check.
    const auto checked = wiconnector::checkEngineIndexerConfig(
        indexer_client::ProcessId::Analysisd, source, indexerWriteOptions(confManager), warnings);
    if (!checked.ok())
    {
        return fmt::format("indexer client: {} ({})", checked.reason, indexer_client::toString(checked.cause));
    }
    return std::nullopt;
}

/// Turn on jemalloc's background purge threads, so the memory the engine frees while idle goes back to the system.
/// Called once the process is daemonized: a thread does not survive fork(), so background_thread set before the
/// double fork (MALLOC_CONF, malloc_conf) leaves the daemon with the option on and no thread running. mallctl is
/// looked up at run time rather than through jemalloc's header, and only the engine does this: the other manager
/// daemons keep their allocator settings.
void enableJemallocBackgroundThread()
{
#ifdef WAZUH_ENGINE_JEMALLOC_TUNING
    using MallctlFn = int (*)(const char*, void*, std::size_t*, void*, std::size_t);
    const auto mallctl = reinterpret_cast<MallctlFn>(dlsym(RTLD_DEFAULT, "mallctl"));
    if (mallctl == nullptr)
    {
        const char* reason = dlerror();
        LOG_WARNING("jemalloc: background_thread not enabled, mallctl not found: {}",
                    reason != nullptr ? reason : "unknown reason");
        return;
    }

    bool enable = true;
    const int rc = mallctl("background_thread", nullptr, nullptr, &enable, sizeof(enable));
    if (rc != 0)
    {
        LOG_WARNING("jemalloc: background_thread not enabled: {}", std::strerror(rc));
        return;
    }
    LOG_INFO("jemalloc: background_thread enabled");
#else
    LOG_INFO("jemalloc tuning not applicable in this build");
#endif
}

Options parseOptions(int argc, char* argv[])
{
    Options opts;
    int c;
    while ((c = getopt(argc, argv, "ftdhV")) != -1)
    {
        switch (c)
        {
            case 'f': opts.runForeground = true; break;
            case 't': opts.testConfig = true; break;
            case 'd': ++opts.debugCount; break;
            case 'h': printUsage(argv[0], EXIT_SUCCESS);
            case 'V': printVersion();
            default: printUsage(argv[0], EXIT_FAILURE); // getopt already printed the invalid option
        }
    }
    return opts;
}

int main(int argc, char* argv[])
{
    // Capture engine start time as ISO 8601 for metrics uptime
    const std::string engineUptimeISO = base::utils::time::getCurrentISO8601();

    // exit handler
    cmd::details::StackExecutor exitHandler {};
    const auto opts = parseOptions(argc, argv);
    const bool cliDebug = (opts.debugCount > 0);

    // Loggin initialization
    if (base::process::isStandaloneModeEnable())
    {
        // Standalone logging
        if (opts.testConfig)
        {
            return EXIT_SUCCESS;
        }

        // Get logging configuration from environment variables
        // Configuration is loaded using the same pattern as process::isStandaloneModeEnable()
        // See logging::getStandaloneLoggingConfig() for details on environment variables
        auto logConfig = logging::getStandaloneLoggingConfig();

        exitHandler.add([]() { logging::stop(); });
        logging::start(logConfig);
        // Shared-library lines logged through Log::GLOBAL_LOG_FUNCTION (the HTTP transport, the indexer
        // connector) reach this sink too; without it they are dropped in standalone mode.
        Log::assignLogFunction(logging::createStandaloneLogFunction());

        if (logConfig.enableRotation)
        {
            LOG_INFO("Logging initialized in standalone mode with rotation enabled");
            LOG_INFO("Log file: {}", logConfig.filePath);
            LOG_INFO("Rotation policy: Daily at {}:{:02d} OR when file reaches {} MB",
                     logConfig.rotationHour,
                     logConfig.rotationMinute,
                     logConfig.maxFileSize / (1024 * 1024));
            LOG_INFO("Max files: {}, Max accumulated size: {:.2f} GB",
                     logConfig.maxFiles,
                     logConfig.maxAccumulatedSize / (1024.0 * 1024 * 1024));
        }
        else
        {
            LOG_INFO("Logging initialized in standalone mode (rotation disabled).");
            LOG_INFO("Log file: {}", logConfig.filePath);
        }
    }
    else
    {
        // Manager mode: home resolved like the other manager daemons (exits when it is not a directory)
        base::process::setManagerMode();
        const auto wazuhHome = base::process::getWazuhHome();
        if (chdir(wazuhHome.string().c_str()) == -1)
        {
            fprintf(stderr, "chdir to Wazuh home failed: %s\n", strerror(errno));
            return EXIT_FAILURE;
        }

        // Manager configuration (/etc/wazuh-manager/wazuh-manager.conf; relative paths inside it resolve
        // against the home). -t validates it, including the files it references, and then the internal options;
        // a normal start loads it once (no file checks) before the first log.
        if (opts.testConfig)
        {
            if (const auto error = base::managerConfig::validate(wazuhHome))
            {
                fprintf(stderr, "Error loading configuration: %s\n", error->c_str());
                return EXIT_FAILURE;
            }

            // Internal options: the same load a start does (environment > file > default), so a value of the
            // wrong type or outside its range is refused here, before a restart stops the running daemon.
            // The indexer client's own options (`analysisd.indexer_client_*`) and its buckets get the checks of a
            // start too, over the document validated above; no runtime is started and the keystore is not opened.
            // -t writes no log file; its stderr is what testconfig() relays
            base::logging::ManagerLogOptions stderrOnly;
            stderrOnly.logPlain = false;
            base::logging::initManager(stderrOnly);
            try
            {
                conf::Conf confManager(std::make_shared<conf::FileLoader>(internalOptionsPath()));
                confManager.load();
                base::managerConfig::load(wazuhHome);
                if (const auto error = checkIndexerClientOptions(confManager))
                {
                    fprintf(stderr, "Error loading configuration: %s\n", error->c_str());
                    return EXIT_FAILURE;
                }
                // The ingest limits have ranges that depend on each other, checked when the ingest server is
                // built: check them here too, or a value out of range passes -t and then stops the start.
                if (confManager.get<bool>(conf::key::SERVER_ENABLE_EVENT_PROCESSING))
                {
                    api::event::validateIngestLimits(ingestLimitsFrom(confManager));
                    agentcache::validateCleanInterval(
                        confManager.get<std::size_t>(conf::key::AGENT_METADATA_CACHE_CLEAN_INTERVAL));
                }

                // Local output files: one the engine cannot load leaves its space without a route, and the
                // events of that space are then discarded, so it is refused here as well. They are read as the
                // start reads them, as the service user: -t ends here, so the privileges are dropped for good
                if (!base::process::isStandaloneModeEnable() && geteuid() == 0)
                {
                    base::process::dropToGroup(base::process::lookupGid(base::process::WAZUH_GROUP));
                    base::process::dropToUser(base::process::lookupUid(base::process::WAZUH_USER));
                }
                if (const auto error =
                        cm::store::checkOutputFiles(confManager.get<std::string>(conf::key::OUTPUTS_PATH)))
                {
                    fprintf(stderr, "Error loading the outputs: %s\n", error->c_str());
                    return EXIT_FAILURE;
                }
            }
            catch (const std::exception& e)
            {
                fprintf(stderr, "Error loading configuration: %s\n", e.what());
                return EXIT_FAILURE;
            }
            return EXIT_SUCCESS;
        }

        try
        {
            base::managerConfig::load(wazuhHome);
        }
        catch (const std::exception& e)
        {
            fprintf(stderr, "Error loading configuration: %s\n", e.what());
            return EXIT_FAILURE;
        }

        // Manager log (logs/wazuh-manager.log|.json, relative to the home), before the first log line and
        // goDaemon(); the debug level is applied later, with the internal options.
        const auto logFormat = base::managerConfig::logFormat();
        base::logging::initManager(
            {"logs/wazuh-manager.log", "logs/wazuh-manager.json", logFormat.plain, logFormat.json});
        // Shared-library lines logged through Log::GLOBAL_LOG_FUNCTION (e.g. the keystore's) go to
        // the same sink, as the removed logging::init() did.
        Log::assignLogFunction(logging::createStandaloneLogFunction());
    }

    const pid_t originalPid = getpid(); // who the caller actually launched; see the catch around goDaemon below

    // Raise the soft file descriptor limit; the hard limit belongs to whoever started the manager
    {
        constexpr rlim_t target = 8192;
        struct rlimit limit {};
        if (getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur < target)
        {
            const rlim_t soft = (limit.rlim_max == RLIM_INFINITY || limit.rlim_max >= target) ? target : limit.rlim_max;
            if (soft > limit.rlim_cur)
            {
                limit.rlim_cur = soft;
                if (setrlimit(RLIMIT_NOFILE, &limit) != 0)
                {
                    LOG_ERROR("Could not set the file descriptor limit to {}: {}", soft, strerror(errno));
                }
            }
            if (soft < target)
            {
                LOG_WARNING("File descriptor limit is {}, below the {} requested by the engine. Raise the limit the "
                            "process is started with (LimitNOFILE, ulimit -n, container ulimits) to go higher.",
                            soft,
                            target);
            }
        }
    }

    // Daemonize the process. The report stays in main's scope: every later failure point reports through it, and
    // with -f it is default-constructed and therefore disconnected, so all of them are no-ops.
    base::process::StartupReport startupReport;
    if (!opts.runForeground)
    {
        try
        {
            startupReport = base::process::goDaemon();
        }
        catch (const std::exception& e)
        {
            // Only the original process reaches this with its stderr still connected; after the first fork the cause
            // already travelled through the channel, so printing here would duplicate it. Either way the exit must be
            // _exit: a return would run the exit handlers and static destructors in a forked process, which is what
            // the double fork promises never happens.
            // The log sink is already open (initManager ran before this point) and the process is still
            // single-threaded, so this is the only record an operator will find: for failures after the first fork
            // the grandchild's stderr is already /dev/null and the cause only travels through the channel.
            LOG_ERROR("Could not daemonize the engine: {}", e.what());
            if (getpid() == originalPid)
            {
                fprintf(stderr, "Could not daemonize the engine: %s\n", e.what());
            }
            _exit(EXIT_FAILURE);
        }
    }

    // After goDaemon(): jemalloc's background threads would not survive its fork()
    enableJemallocBackgroundThread();

    // Load the configuration (types and ranges are checked here, as `-t` does)
    auto confManager = conf::Conf(std::make_shared<conf::FileLoader>(internalOptionsPath()));
    // The internal options as read now, before the privilege drop, for the indexer client's configuration source
    // Standalone never reads the file, so its map stays empty (environment only).
    std::map<std::string, std::string> indexerFileOptions;
    try
    {
        confManager.load();
        if (!base::process::isStandaloneModeEnable())
        {
            for (auto& [key, value] : conf::FileLoader(internalOptionsPath())())
            {
                indexerFileOptions.emplace(key, std::move(value));
            }
        }
    }
    catch (const std::exception& e)
    {
        LOG_ERROR("Error loading configuration: {}", e.what());
        startupReport.reportFailure(fmt::format("Error loading configuration: {}", e.what()));
        exit(EXIT_FAILURE);
    }

    // Set signal [SIGINT]: Crt+C handler and signal [SIGTERM]: kill handler
    {
        // Set the signal handler for SIGINT
        struct sigaction sigIntHandler = {};
        sigIntHandler.sa_handler = sigintHandler;
        sigemptyset(&sigIntHandler.sa_mask);
        sigIntHandler.sa_flags = 0;
        for (int sig : {SIGINT, SIGTERM})
        {
            sigaction(sig, &sigIntHandler, nullptr);
        }
    }
    // Set signal [EPIPE]: Broken pipe handler
    {
        // Set the signal handler for EPIPE (uvw/libuv/libev)
        // https://github.com/skypjack/uvw/issues/291
        struct sigaction sigPipeHandler = {};
        sigPipeHandler.sa_handler = SIG_IGN;
        sigemptyset(&sigPipeHandler.sa_mask);
        sigPipeHandler.sa_flags = 0;
        sigaction(SIGPIPE, &sigPipeHandler, nullptr);
    }

    // Content manager: its lines go to the engine's log under the engine's tag. Only when event
    // processing is on, the switch that decides whether CMSync and IocSync exist (D3 of the content
    // manager).
    if (confManager.get<bool>(conf::key::SERVER_ENABLE_EVENT_PROCESSING))
    {
        content_manager::setLogFunction(logging::createStandaloneLogFunction(),
                                        "wazuh-manager-analysisd:content-updater");
    }

    // Engine start - Init modules

    std::shared_ptr<store::Store> store;
    std::shared_ptr<builder::Builder> builder;
    std::shared_ptr<router::Orchestrator> orchestrator;
    std::shared_ptr<hlp::logpar::Logpar> logpar;
    std::shared_ptr<kvdbstore::IKVDBManager> kvdbManager;
    std::shared_ptr<ioc::kvdb::IKVDBManager> IOCkvdb;
    std::shared_ptr<geo::Manager> geoManager;
    std::shared_ptr<fastmetrics::IManager> metricsManager;
    std::shared_ptr<schemf::Schema> schemaValidator;
    std::shared_ptr<scheduler::Scheduler> scheduler;
    std::shared_ptr<streamlog::LogManager> streamLogger;
    std::shared_ptr<wiconnector::WIndexerConnector> indexerConnector;
    /// The Engine's indexer_client runtime and its Client `analysisd` (reads: content and remote configuration).
    /// Owned by the main thread: started and stopped here, and its exit handlers run here too.
    std::shared_ptr<wiconnector::EngineIndexerRuntime> indexerRuntime;
    /// The content registrations' indexer: the runtime's Client.
    std::shared_ptr<content_manager::IContentIndexer> contentIndexer;
    std::shared_ptr<httpsrv::Server> apiServer;
    std::shared_ptr<dumper::Dumper> dumper;
    std::shared_ptr<raweventindexer::RawEventIndexer> rawEventIndexer;
    std::shared_ptr<confremote::ConfRemoteManager> remoteConf;
    std::shared_ptr<httpsrv::Server> engineRemoteServer;
    std::shared_ptr<cm::store::CMStore> cmStore;
    std::shared_ptr<cm::crud::ICrudService> cmCrudService;
    std::shared_ptr<cm::sync::CMSync> cmSyncService;
    std::shared_ptr<cm::sync::RouteStatusReporter> routeStatusReporter;
    std::shared_ptr<ioc::sync::IocSync> iocSyncService;
    std::shared_ptr<scheduler::TriggerableTask> cmSyncTask;
    std::shared_ptr<scheduler::TriggerableTask> iocSyncTask;
    std::shared_ptr<agentcache::AgentMetadataCache> agentMetadataCache;
    std::size_t agentMetadataCacheCleanInterval {0}; // validated with the cache, before any event is accepted
    bool firstStart {false};

    try
    {
        // Always drop privileges in manager mode; standalone mode keeps the launcher's user and group. The group
        // must be changed before the user: once the process is no longer root, setgid() is not permitted anymore.
        if (!base::process::isStandaloneModeEnable())
        {
            const auto gid = base::process::lookupGid(base::process::WAZUH_GROUP);
            base::process::dropToGroup(gid);

            const auto uid = base::process::lookupUid(base::process::WAZUH_USER);
            base::process::dropToUser(uid);
        }

        // Set new log level if it is different from the default
        {
            if (base::process::isStandaloneModeEnable())
            {
                auto verbosity = confManager.get<std::string>(conf::key::STANDALONE_LOGGING_LEVEL);
                auto level = logging::strToLevel(verbosity);
                logging::applyLevelStandalone(level, opts.debugCount);
            }
            else
            {
                auto verbosity = confManager.get<int>(conf::key::LOGGING_LEVEL);
                auto level = logging::verbosityToLevel(verbosity);
                logging::applyLevelWazuh(level, opts.debugCount);
            }
        }

        /* Create PID file */
        if (!base::process::isStandaloneModeEnable())
        {
            // Get executable file name
            std::string exePath {"wazuh-manager-analysisd"};

            const auto pidError =
                base::process::createPID(confManager.get<std::string>(conf::key::PID_FILE_PATH), exePath, getpid());
            if (base::isError(pidError))
            {
                throw std::runtime_error(
                    (fmt::format("Could not create PID file for the engine: {}", base::getError(pidError).message)));
            }
        }

        // Store
        {
            auto fileStorage = confManager.get<std::string>(conf::key::STORE_PATH);
            auto fileDriver = std::make_shared<store::drivers::FileDriver>(fileStorage);
            store = std::make_shared<store::Store>(fileDriver);
            LOG_INFO("Store initialized");
            firstStart = store::utils::updateStartStatus(store, engineUptimeISO);
        }

        // Content Manager
        {
            cmStore = std::make_shared<cm::store::CMStore>(confManager.get<std::string>(conf::key::CM_RULESET_PATH),
                                                           confManager.get<std::string>(conf::key::OUTPUTS_PATH));
            LOG_INFO("Content Manager initialized");
        }

        // KVDB
        {
            kvdbManager = std::make_shared<kvdbstore::KVDBManager>();
            LOG_INFO("KVDB initialized");
        }

        // KVDB IOC
        {
            auto kvdbPath = std::filesystem::path(confManager.get<std::string>(conf::key::KVDB_IOC_PATH));
            IOCkvdb = std::make_shared<ioc::kvdb::KVDBManager>(
                kvdbPath, store, confManager.get<size_t>(conf::key::IOC_KVDB_BLOCK_CACHE_BYTES));
            LOG_INFO("IOC initialized");
            // Initialize required DBs for iocs
            ioc::kvdb::details::initializeDBs(IOCkvdb);
        }

        // GEO
        {
            auto geoDownloadTimeout = static_cast<long>(confManager.get<size_t>(conf::key::GEO_DOWNLOAD_TIMEOUT));
            auto geoDownloader = std::make_shared<geo::Downloader>(geoDownloadTimeout);
            geoManager = std::make_shared<geo::Manager>(store, geoDownloader);
            geoDownloader->setShouldRun(geoManager->shouldRunFlag());
            LOG_INFO("GEO initialized");
        }

        // Fast Metrics
        {
            fastmetrics::registerManager();
            LOG_INFO("Fast metrics initialized");
        }

        // Schema
        {
            schemaValidator = std::make_shared<schemf::Schema>();
            auto result = store->readDoc("schema/engine-schema/0");
            if (std::holds_alternative<base::Error>(result))
            {
                LOG_WARNING("Error loading schema definition: {}", std::get<base::Error>(result).message);
                LOG_WARNING("Engine running without schema, consistency with indexer mappings is not guaranteed");
            }
            else
            {
                auto schemaJson = std::get<json::Json>(result);
                schemaValidator->load(schemaJson);
            }
            LOG_INFO("Schema initialized");
        }

        // HLP
        {
            hlp::initTZDB(
                (std::filesystem::path {confManager.get<std::string>(conf::key::TZDB_PATH)} / "iana").string(),
                confManager.get<bool>(conf::key::TZDB_AUTO_UPDATE),
                confManager.get<std::string>(conf::key::TZDB_FORCE_VERSION_UPDATE));

            base::Name logparFieldOverrides({"schema", "wazuh-logpar-overrides", "0"});
            auto res = store->readDoc(logparFieldOverrides);
            if (std::holds_alternative<base::Error>(res))
            {
                throw std::runtime_error(fmt::format("Could not retreive logpar field overrides [{}] needed by the "
                                                     "HLP module, error: {}",
                                                     logparFieldOverrides.fullName(),
                                                     base::getError(res).message));
            }
            logpar = std::make_shared<hlp::logpar::Logpar>(
                base::getResponse<store::Doc>(res), std::static_pointer_cast<schemf::IValidator>(schemaValidator));
            hlp::registerParsers(logpar);
            LOG_INFO("HLP initialized");
        }

        // Check if event processing is enabled
        const bool enableProcessing = confManager.get<bool>(conf::key::SERVER_ENABLE_EVENT_PROCESSING);

        // Indexer runtime, second stop phase: registered before the scheduler's handler, so it runs after the
        // scheduler joined its threads. It waits for the Client without draining and joins the runtime; on its own
        // (the runtime never reached beginStop()) it runs both phases.
        if (enableProcessing)
        {
            indexerRuntime = std::make_shared<wiconnector::EngineIndexerRuntime>();
            exitHandler.add([indexerRuntime]() { indexerRuntime->finishStop(); });
        }

        // Scheduler -> Should be terminated before all modules to ensure any scheduled are stopped before shutdown
        {
            scheduler = std::make_shared<scheduler::Scheduler>();
            LOG_INFO("Scheduler initialized");
            exitHandler.add([scheduler]() { scheduler->stop(); });
        }

        // Indexer client
        if (enableProcessing)
        {

            const auto standAloneConfig = [&]() -> std::string
            {
                wiconnector::Config icConfig {};
                icConfig.hosts = confManager.get<std::vector<std::string>>(conf::key::INDEXER_HOST);
                // SSL config
                {
                    icConfig.ssl.cert = confManager.get<std::string>(conf::key::INDEXER_SSL_CERTIFICATE);
                    icConfig.ssl.cacert = confManager.get<std::vector<std::string>>(conf::key::INDEXER_SSL_CA_BUNDLE);
                    icConfig.ssl.key = confManager.get<std::string>(conf::key::INDEXER_SSL_KEY);
                    icConfig.ssl.verifyCertificates = confManager.get<bool>(conf::key::INDEXER_SSL_VERIFY_CERTIFICATES);
                }
                return icConfig.toJson();
            };

            try
            {
                // Get base configuration (from standalone or the `indexer` section of wazuh-manager.conf)
                const auto baseJsonCnf = base::process::isStandaloneModeEnable()
                                             ? standAloneConfig()
                                             : base::managerConfig::sectionJson("indexer");

                // The v1 write options the engine keeps: read here as before, then they size the `events` and `raw`
                // buckets.
                const auto writeOptions = indexerWriteOptions(confManager);

                // Reads (content and remote configuration) go through the engine's indexer_client runtime, started
                // here on the main thread, after goDaemon() and the privilege drop. Its lines reach the
                // engine's log under the daemon's own tag, as the content updater's lines; the function must be set
                // before the runtime starts.
                const auto standalone = base::process::isStandaloneModeEnable();
                indexer_client::setLogFunction(
                    [logFunction = logging::createStandaloneLogFunction(), standalone](const int level,
                                                                                       const char* tag,
                                                                                       const char* file,
                                                                                       const int line,
                                                                                       const char* func,
                                                                                       const char* msg,
                                                                                       va_list args)
                    {
                        logFunction(level,
                                    standalone ? tag : "wazuh-manager-analysisd:indexer-client",
                                    file,
                                    line,
                                    func,
                                    msg,
                                    args);
                    });
                // The library takes the `<indexer>` section alone (`hosts`, `ssl`): not the v1 extras.
                const auto indexerSource = indexerConfigSource(indexerClientSection(baseJsonCnf),
                                                               std::move(indexerFileOptions),
                                                               wiconnector::keystoreCredentials());
                for (const auto& warning : indexerSource.warnings())
                {
                    LOG_WARNING("{}", warning);
                }
                std::vector<std::string> bucketWarnings;
                const auto started = indexerRuntime->start(standalone ? indexer_client::ProcessId::Standalone
                                                                      : indexer_client::ProcessId::Analysisd,
                                                           indexerSource,
                                                           writeOptions,
                                                           bucketWarnings);
                for (const auto& warning : bucketWarnings)
                {
                    LOG_WARNING("{}", warning);
                }
                if (!started.ok())
                {
                    throw std::runtime_error(fmt::format(
                        "indexer client: {} ({})", started.reason, indexer_client::toString(started.cause)));
                }
                const auto& runtimeConfig = started.value;

                // Content downloads: the Client, with budgets above the runtime's timeouts and an immediate
                // failure while every probed node is down, so an outage does not hold the scheduler. A node that
                // answers 429 is not an outage: the download waits for it within each page's budget.
                auto contentOptions =
                    content_manager::contentIndexerOptionsFor(runtimeConfig.requestTimeout, runtimeConfig.probeTimeout);
                contentOptions.failFastWithoutNode = true;
                contentIndexer = content_manager::makeContentIndexer(indexerRuntime->client(), contentOptions);

                // Writes: the `events` and `raw` buckets of the same Client; reads as above.
                indexerConnector = std::make_shared<wiconnector::WIndexerConnector>(
                    indexerRuntime->client(), runtimeConfig.requestTimeout, indexerRuntime->queueCapacityBytes());

                // First stop phase: registered after the scheduler's handler, so it runs before the
                // scheduler stops. It closes the Client's admission (a read in flight returns ClientClosed, so no
                // scheduler thread stays inside a call) and then releases the connector's writers and reader; the
                // router and tester workers were joined before.
                exitHandler.add(
                    [indexerRuntime = indexerRuntime, indexerConnector]()
                    {
                        indexerRuntime->beginStop();
                        indexerConnector->shutdown();
                    });

                // The indexer metrics (output/egress): the five `indexer.*` metrics, every metric of the `events` and
                // `raw` buckets and the runtime's (its nodes, queries and points in time), all as pull metrics.
                wiconnector::registerIndexerMetrics(
                    fastmetrics::manager(), indexerConnector, indexerRuntime->runtime());

                LOG_INFO("Indexer client initialized");
            }
            catch (const std::exception& e)
            {
                throw std::runtime_error(fmt::format("Could not initialize the indexer client: {}", e.what()));
            }
        }
        else
        {
            LOG_INFO("Indexer client DISABLED - events will not be indexed");
        }

        // Stream logger: rotating per-channel files under the streamlog base path (logs/<channel>/ by
        // default) for the builder's file outputs and the event dumper
        if (enableProcessing)
        {

            streamLogger = std::make_shared<streamlog::LogManager>(store, scheduler);
            exitHandler.add([streamLogger]() { streamLogger->requestShutdown(); });

            LOG_INFO("Stream logger initialized");
        }

        // Builder and registry
        {
            builder::BuilderDeps builderDeps;
            builderDeps.logparDebugLvl = 0;
            builderDeps.logpar = logpar;
            builderDeps.kvdbManager = kvdbManager;
            builderDeps.kvdbIocManager = IOCkvdb;
            builderDeps.geoManager = geoManager;
            builderDeps.logManager = streamLogger;
            builderDeps.fileOutputConfig = streamlog::RotationConfig {
                .basePath = confManager.get<std::string>(conf::key::STREAMLOG_BASE_PATH),
                .pattern = confManager.get<std::string>(conf::key::STREAMLOG_EVENTS_PATTERN),
                .maxSize = confManager.get<size_t>(conf::key::STREAMLOG_EVENTS_MAX_SIZE),
                .bufferSize = confManager.get<size_t>(conf::key::STREAMLOG_EVENTS_BUFFER_SIZE),
                .shouldCompress = confManager.get<bool>(conf::key::STREAMLOG_SHOULD_COMPRESS),
                .compressionLevel = confManager.get<size_t>(conf::key::STREAMLOG_COMPRESSION_LEVEL),
                .maxFiles = confManager.get<size_t>(conf::key::STREAMLOG_MAX_FILES),
                .maxAccumulatedSize = confManager.get<size_t>(conf::key::STREAMLOG_MAX_ACCUMULATED_SIZE)};
            builderDeps.iConnector = indexerConnector;
            auto defs = std::make_shared<defs::DefinitionsBuilder>();

            // Build allowed fields
            std::shared_ptr<builder::IAllowedFields> allowedFields;
            auto allowedFieldsDoc = store->readDoc("schema/allowed-fields/0");
            if (std::holds_alternative<base::Error>(allowedFieldsDoc))
            {
                LOG_DEBUG("Could not load 'schema/allowed-fields/0' document, {}",
                          std::get<base::Error>(allowedFieldsDoc).message);
                LOG_WARNING("Allowed fields not found, assets will not have restrictions");

                allowedFields = std::make_shared<builder::AllowedFields>();
            }
            else
            {
                allowedFields =
                    std::make_shared<builder::AllowedFields>(base::getResponse<store::Doc>(allowedFieldsDoc));
            }

            builder =
                std::make_shared<builder::Builder>(cmStore, schemaValidator, defs, allowedFields, builderDeps, store);
            LOG_INFO("Builder initialized");
        }

        // Crud Service
        {
            cmCrudService = std::make_shared<cm::crud::CrudService>(cmStore, builder, kvdbManager);
            LOG_INFO("Content Manager CRUD Service initialized");
        }

        // Remote runtime settings manager
        if (enableProcessing)
        {
            auto maxRetries = confManager.get<size_t>(conf::key::REMOTE_CONF_INDEXER_CONNECTOR_MAX_RETRIES);
            auto retryInterval = confManager.get<size_t>(conf::key::REMOTE_CONF_INDEXER_CONNECTOR_RETRY_INTERVAL);
            remoteConf =
                std::make_shared<confremote::ConfRemoteManager>(indexerConnector, store, maxRetries, retryInterval);

            exitHandler.add([remoteConf]() { remoteConf->requestShutdown(); });
        }

        // Raw Event Indexer
        if (enableProcessing)
        {
            rawEventIndexer = std::make_shared<raweventindexer::RawEventIndexer>(indexerConnector);
            LOG_INFO("Raw Event Indexer initialized");

            if (remoteConf)
            {
                const auto onIndexRawEvents = [rawEventIndexer](const json::Json& v)
                {
                    rawEventIndexer->hotReloadConf(v);
                };
                const auto initialValue =
                    remoteConf->addTrigger("index_raw_events", onIndexRawEvents, json::Json("false"));
                rawEventIndexer->hotReloadConf(initialValue);
            }
        }

        // Orchestrator
        {
            const auto qSize = confManager.get<size_t>(conf::key::EVENT_QUEUE_SIZE);
            const auto qEps = confManager.get<size_t>(conf::key::EVENT_QUEUE_EPS);
            const auto qMaxBytes = confManager.get<size_t>(conf::key::EVENT_QUEUE_MAX_BYTES);

            const auto eventQueue = std::make_shared<fastqueue::CQueue<router::IngestEvent>>(qSize, qEps);
            eventQueue->setByteLimit(qMaxBytes, router::ingestEventCharge);
            const auto testQueue = std::make_shared<fastqueue::StdQueue<router::test::EventTest>>(qSize);

            router::Orchestrator::Options config {.m_numThreads = confManager.get<int>(conf::key::ORCHESTRATOR_THREADS),
                                                  .m_wStore = store,
                                                  .m_builder = builder,
                                                  .m_controllerMaker = std::make_shared<bk::rx::ControllerMaker>(),
                                                  .m_prodQueue = eventQueue,
                                                  .m_testQueue = testQueue,
                                                  .m_rawIndexer = rawEventIndexer,
                                                  .m_testTimeout = confManager.get<int>(conf::key::SERVER_API_TIMEOUT)};

            orchestrator = std::make_shared<router::Orchestrator>(config);
            orchestrator->start();

            exitHandler.add([orchestrator]() { orchestrator->requestShutdown(); });
            const auto epsDescription = qEps > 0 ? std::to_string(qEps) : std::string("unlimited");
            const auto bytesDescription = qMaxBytes > 0 ? std::to_string(qMaxBytes) : std::string("unlimited");
            LOG_INFO(
                "Orchestrator initialized and started with event queue size: {}, events per second: {}, max bytes: {}.",
                qSize,
                epsDescription,
                bytesDescription);
        }

        // Content sync (rulesets and IOCs): one service per content, each run by a task the
        // scheduler runs on its interval and the API can run now.
        if (enableProcessing)
        {
            const auto contentOptions = [&confManager](std::size_t pageSize)
            {
                cmcontent::Options options;
                options.pageSize = pageSize;
                options.pitKeepAlive = confManager.get<std::string>(conf::key::CONTENT_PIT_KEEP_ALIVE);
                options.consumerCacheSeconds = confManager.get<size_t>(conf::key::CONTENT_CONSUMER_CACHE_SECONDS);
                options.consumerRetrySeconds = confManager.get<size_t>(conf::key::CONTENT_CONSUMER_RETRY_INTERVAL);
                return options;
            };
            const auto topicFactory = cmcontent::defaultTopicFactory(contentIndexer);

            cmSyncService = std::make_shared<cm::sync::CMSync>(
                cmCrudService,
                store,
                orchestrator,
                topicFactory,
                contentOptions(confManager.get<size_t>(conf::key::CMSYNC_INDEXER_CONNECTOR_SYNC_BATCH_SIZE)),
                cmcontent::RetryPolicy {confManager.get<size_t>(conf::key::CMSYNC_INDEXER_CONNECTOR_MAX_RETRIES),
                                        confManager.get<size_t>(conf::key::CMSYNC_INDEXER_CONNECTOR_RETRY_INTERVAL)});
            exitHandler.add([cmSyncService]() { cmSyncService->requestShutdown(); });
            LOG_INFO("Content Manager Sync Service initialized");

            iocSyncService = std::make_shared<ioc::sync::IocSync>(
                IOCkvdb,
                store,
                topicFactory,
                contentOptions(confManager.get<size_t>(conf::key::IOC_INDEXER_CONNECTOR_SYNC_BATCH_SIZE)),
                cmcontent::RetryPolicy {confManager.get<size_t>(conf::key::IOC_INDEXER_CONNECTOR_MAX_RETRIES),
                                        confManager.get<size_t>(conf::key::IOC_INDEXER_CONNECTOR_RETRY_INTERVAL)});
            exitHandler.add([iocSyncService]() { iocSyncService->requestShutdown(); });
            LOG_INFO("IOC Sync Service initialized");

            // Logs whether incoming events have an enabled route. Registered after the CMSync, IOC sync and
            // orchestrator handlers so that it stops before them: the router is empty once shut down, which is
            // not a lost route.
            routeStatusReporter = std::make_shared<cm::sync::RouteStatusReporter>(
                [orchestrator]()
                {
                    const auto entries = orchestrator->getEntries();
                    return std::any_of(entries.begin(),
                                       entries.end(),
                                       [](const auto& e) { return e.status() == router::env::State::ENABLED; });
                },
                firstStart);
            exitHandler.add([routeStatusReporter]() { routeStatusReporter->requestShutdown(); });

            // 0 disables the early retry; the range is checked by confManager.load() (conf.cpp).
            const auto cmSyncRetryConfigured = confManager.get<std::size_t>(conf::key::CM_SYNC_RETRY_INTERVAL);
            // While a space has no route (indexer failure, content not ready yet), the next run comes after the
            // shorter retry interval instead of the regular one, and never later than the regular one.
            const auto cmSyncInterval = confManager.get<std::size_t>(conf::key::CM_SYNC_INTERVAL);
            const auto cmSyncRetryInterval = cm::sync::earlyRetryInterval(cmSyncRetryConfigured, cmSyncInterval);
            auto cmSyncPending = std::make_shared<std::atomic<bool>>(false);

            cmSyncTask = std::make_shared<scheduler::TriggerableTask>(
                scheduler,
                "cm-sync-task",
                cmSyncInterval,
                0,
                [routeStatusReporter, orchestrator, cmSyncService, cmSyncPending, cmSyncRetryInterval]()
                {
                    // Detects a route lost between runs (e.g. deleted by hand), then recovery.
                    routeStatusReporter->report();
                    // The full worker pool must exist before the first sync mutates it.
                    orchestrator->expandWorkerPool();
                    const bool pending = cmSyncService->synchronize();
                    if (pending && !cmSyncPending->exchange(true) && cmSyncRetryInterval > 0)
                    {
                        LOG_INFO("[CMSync] A content space has no route yet, retrying every {} seconds until it loads",
                                 cmSyncRetryInterval);
                    }
                    cmSyncPending->store(pending);
                    routeStatusReporter->report();
                },
                [cmSyncPending, cmSyncRetryInterval]() -> std::size_t
                { return cmSyncPending->load() ? cmSyncRetryInterval : 0; });

            const auto iocSyncInterval = confManager.get<std::size_t>(conf::key::IOC_SYNC_INTERVAL);
            iocSyncTask = std::make_shared<scheduler::TriggerableTask>(
                scheduler, "ioc-sync-task", iocSyncInterval, 0, [iocSyncService]() { iocSyncService->synchronize(); });
            iocSyncTask->start();
            if (iocSyncInterval == 0)
            {
                LOG_INFO("IOC Sync task runs on request only (interval = 0)");
            }
            else
            {
                iocSyncTask->trigger(); // First run now, then on the interval.
            }
        }

        // Geo sync
        {
            auto geoSyncInterval = confManager.get<std::size_t>(conf::key::GEO_SYNC_INTERVAL);
            exitHandler.add([geoManager]() { geoManager->requestShutdown(); });

            if (geoSyncInterval > 0)
            {
                auto geoDbPath = confManager.get<std::string>(conf::key::GEO_DB_PATH);
                auto manifestUrl = confManager.get<std::string>(conf::key::GEO_MANIFEST_URL);

                // Create database paths
                auto cityPath = (std::filesystem::path(geoDbPath) / "GeoLite2-City.mmdb").string();
                auto asnPath = (std::filesystem::path(geoDbPath) / "GeoLite2-ASN.mmdb").string();

                scheduler->scheduleTask(
                    "geo-sync-task",
                    scheduler::TaskConfig {.interval = geoSyncInterval,
                                           .runImmediately = true,
                                           .CPUPriority = 0,
                                           .taskFunction = [geoManager, manifestUrl, cityPath, asnPath]()
                                           { geoManager->remoteUpsert(manifestUrl, cityPath, asnPath); }});
                LOG_DEBUG("Geo sync scheduled with interval: {} seconds", geoSyncInterval);
            }
            else
            {
                LOG_INFO("Geo sync DISABLED (interval is 0).");
            }
        }

        // Dumper Events
        if (enableProcessing)
        {
            const auto dumperConfig = streamlog::RotationConfig {
                .basePath = confManager.get<std::string>(conf::key::STREAMLOG_BASE_PATH),
                .pattern = confManager.get<std::string>(conf::key::STREAMLOG_DUMPER_PATTERN),
                .maxSize = confManager.get<size_t>(conf::key::STREAMLOG_DUMPER_MAX_SIZE),
                .bufferSize = confManager.get<size_t>(conf::key::STREAMLOG_DUMPER_BUFFER_SIZE),
                .shouldCompress = confManager.get<bool>(conf::key::STREAMLOG_SHOULD_COMPRESS),
                .compressionLevel = confManager.get<size_t>(conf::key::STREAMLOG_COMPRESSION_LEVEL),
                .maxFiles = confManager.get<size_t>(conf::key::STREAMLOG_MAX_FILES),
                .maxAccumulatedSize = confManager.get<size_t>(conf::key::STREAMLOG_MAX_ACCUMULATED_SIZE)};
            dumper = std::make_shared<dumper::Dumper>(
                streamLogger, dumperConfig, confManager.get<bool>(conf::key::DUMPER_ENABLED));
            LOG_INFO("Dumper Events initialized");
            exitHandler.add([dumper, functionName = logging::getLambdaName(__FUNCTION__, "exitHandler")]()
                            { dumper->deactivate(); });
        }

        // Remote runtime settings sync
        if (enableProcessing)
        {
            const auto remoteConfSyncInterval = confManager.get<std::size_t>(conf::key::REMOTE_CONF_SYNC_INTERVAL);
            scheduler->scheduleTask(
                "remote-conf-sync",
                scheduler::TaskConfig {.interval = remoteConfSyncInterval,
                                       .runImmediately = true,
                                       .CPUPriority = 0,
                                       .taskFunction = [remoteConf]() { remoteConf->synchronize(); }});
            LOG_DEBUG("Remote configuration synchronize scheduled with interval: {} seconds", remoteConfSyncInterval);
        }

        // Create and configure the api endpoints
        {
            // Validate payload limit to prevent unsigned integer wrapping from negative values
            auto serverApiPayloadMaxBytes = confManager.get<int64_t>(conf::key::SERVER_API_PAYLOAD_MAX_BYTES);
            if (serverApiPayloadMaxBytes < 0)
            {
                LOG_WARNING("Invalid configuration: {} is negative ({}). Setting to 0 (unlimited).",
                            conf::key::SERVER_API_PAYLOAD_MAX_BYTES,
                            serverApiPayloadMaxBytes);
                serverApiPayloadMaxBytes = 0;
            }
            apiServer = httpsrv::makeApiServer();
            const auto apiRoutes =
                std::make_shared<httpsrv::ApiRouteRegistrar>(apiServer, static_cast<size_t>(serverApiPayloadMaxBytes));

            // API. On a clean stop the shutdown below has already stopped it; this covers the error paths.
            exitHandler.add(
                [apiServer]()
                {
                    if (apiServer->isRunning())
                    {
                        apiServer->shutdown();
                    }
                    eMessage::ShutdownEMessageLibrary();
                });

            // Metrics - create non-owning shared_ptr to singleton
            metricsManager =
                std::shared_ptr<fastmetrics::IManager>(&fastmetrics::manager(), [](fastmetrics::IManager*) {});
            api::metrics::handlers::registerHandlers(
                metricsManager, apiRoutes, "wazuh-manager-analysisd", engineUptimeISO);
            LOG_DEBUG("Metrics API registered");

            // Geo
            api::geo::handlers::registerHandlers(geoManager, apiRoutes);
            LOG_DEBUG("Geo API registered");

            // Router
            api::router::handlers::registerHandlers(orchestrator, cmStore, apiRoutes);
            LOG_DEBUG("Router API registered");

            // Tester
            api::tester::handlers::registerHandlers(
                orchestrator, cmStore, std::static_pointer_cast<schemf::IValidator>(schemaValidator), apiRoutes);
            LOG_DEBUG("Tester API registered");

            // Dumper Events
            api::dumper::handlers::registerHandlers(dumper, apiRoutes);
            LOG_DEBUG("Dumper Events API registered");

            // Raw Event Indexer
            if (rawEventIndexer)
            {
                api::rawevtindexer::handlers::registerHandlers(rawEventIndexer, apiRoutes);
                LOG_DEBUG("Raw Event Indexer API registered");
            }

            // Crud Manager
            const auto apiResourcePayloadMaxBytes = confManager.get<int64_t>(conf::key::API_RESOURCE_PAYLOAD_MAX_BYTES);
            const auto apiResourceKvdbPayloadMaxBytes =
                confManager.get<int64_t>(conf::key::API_RESOURCE_KVDB_PAYLOAD_MAX_BYTES);
            api::cmcrud::handlers::registerHandlers(
                cmCrudService, orchestrator, apiRoutes, apiResourcePayloadMaxBytes, apiResourceKvdbPayloadMaxBytes);
            LOG_DEBUG("Content Manager CRUD API registered");

            // IOC CRUD
            const std::filesystem::path iocInputPath(confManager.get<std::string>(conf::key::KVDB_IOC_INPUT_PATH));
            api::ioccrud::handlers::registerHandlers(IOCkvdb, scheduler, store, apiRoutes, iocInputPath);
            LOG_DEBUG("IOC CRUD API registered");

            // Status
            api::status::handlers::registerHandlers(cmSyncService, iocSyncService, geoManager, apiRoutes);
            LOG_DEBUG("Status API registered.");

            // On-demand content synchronization (ruleset and IOC)
            api::contentsync::handlers::registerHandlers(cmSyncTask, iocSyncTask, apiRoutes);
            LOG_DEBUG("Content synchronization API registered.");

            // Finally start the API server
            apiServer->start(confManager.get<std::string>(conf::key::SERVER_API_SOCKET));
        }

        // HTTP enriched events server
        if (enableProcessing)
        {
            // Every cache and ingest setting is validated here, before the ingest server below starts
            // listening: a bad value must stop start-up before any batch is accepted, not after.
            const auto ingestLimits = api::event::validateIngestLimits(ingestLimitsFrom(confManager));
            agentMetadataCacheCleanInterval = agentcache::validateCleanInterval(
                confManager.get<std::size_t>(conf::key::AGENT_METADATA_CACHE_CLEAN_INTERVAL));
            agentMetadataCache = std::make_shared<agentcache::AgentMetadataCache>(
                std::chrono::seconds(confManager.get<std::size_t>(conf::key::AGENT_METADATA_CACHE_TTL)),
                agentcache::Limits {confManager.get<std::size_t>(conf::key::AGENT_METADATA_CACHE_MAX_ENTRIES),
                                    confManager.get<std::size_t>(conf::key::AGENT_METADATA_CACHE_MAX_BYTES)});

            // Register retained cache usage and configured limits.
            agentcache::registerCacheMetrics(agentMetadataCache);

            engineRemoteServer = api::event::makeIngestServer(orchestrator, dumper, agentMetadataCache, ingestLimits);
            exitHandler.add(
                [engineRemoteServer]()
                {
                    if (engineRemoteServer->isRunning())
                    {
                        engineRemoteServer->shutdown();
                    }
                });

            engineRemoteServer->start(confManager.get<std::string>(conf::key::SERVER_ENRICHED_EVENTS_SOCKET));

            LOG_INFO("Remote engine's server initialized and started");
        }
        else
        {
            LOG_INFO("Remote engine's HTTP event server DISABLED - events will not be received via HTTP");
        }

        if (base::process::isStandaloneModeEnable())
        {
            LOG_INFO("Engine started in standalone mode");
        }
        else
        {
            LOG_INFO("Engine started");
        }

        if (enableProcessing)
        {
            // Async clean agent cache, safely evicting stale entries to avoid memory bloat. This is a best-effort
            // operation, so it is not critical if the cache is not cleaned on time. The number of evicted
            // entries is recorded by the cache itself (agent.cache.evictions).
            scheduler->scheduleTask("clean-agent-cache",
                                    scheduler::TaskConfig {.interval = agentMetadataCacheCleanInterval,
                                                           .runImmediately = false,
                                                           .CPUPriority = 0,
                                                           .taskFunction = [agentMetadataCache]()
                                                           {
                                                               if (agentMetadataCache)
                                                               {
                                                                   agentMetadataCache->evictStale();
                                                               }
                                                           }});

            // The first ruleset sync runs before every other task: the last one moved to the front of the
            // queue is the first to run. It is the recurring run itself, so the early retry can follow it.
            cmSyncTask->start(/*runNow=*/true);

            scheduler->start();
            LOG_INFO("Scheduler started");
            // Startup is complete: everything that can throw has run. Reporting earlier (at "Engine started") would
            // leave the scheduler task registration outside the guarantee, and a failure there would have been
            // reported to the caller as a success.
            startupReport.reportReady();

            while (engineRemoteServer->isRunning())
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                if (g_shutdown_requested)
                {
                    LOG_INFO("Shutdown requested (signal: {}), stopping the engine", g_shutdown_requested);
                    // Both servers stop accepting first and drain together, before any dependency's exit
                    // handler runs.
                    httpsrv::shutdownAll({engineRemoteServer.get(), apiServer.get()});
                }
            }
            engineRemoteServer.reset();
        }
        else
        {
            scheduler->start();
            LOG_INFO("Scheduler started");
            startupReport.reportReady(); // same contract in API-only mode
            // Event processing disabled, just wait for shutdown signal
            LOG_INFO("Waiting for shutdown signal (event processing is disabled)...");
            while (!g_shutdown_requested)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            LOG_INFO("Shutdown requested (signal: {}), stopping the engine", g_shutdown_requested);
            httpsrv::shutdownAll({apiServer.get()});
        }
    }
    catch (const std::exception& e)
    {
        const auto msg = utils::getExceptionStack(e);
        LOG_ERROR("An error occurred while initializing the modules: {}.", msg);
        // Before the shutdown: reportFailure closes the channel, so the caller gets the verdict without waiting for a
        // teardown that runs with live threads and may itself hang.
        startupReport.reportFailure(fmt::format("An error occurred while initializing the modules: {}.", msg));
        exitHandler.execute();
        exit(EXIT_FAILURE);
    }
    catch (...)
    {
        LOG_ERROR("An unknown error occurred while initializing the modules");
        startupReport.reportFailure("An unknown error occurred while initializing the modules");
        exitHandler.execute();
        exit(EXIT_FAILURE);
    }

    // Clean exit
    exitHandler.execute();
}
