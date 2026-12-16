// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _CONF_KEYS_HPP
#define _CONF_KEYS_HPP

#include <string>

// Define the default key path for each configuration unit
namespace conf::key
{
constexpr std::string_view STANDALONE_LOGGING_LEVEL = "analysisd.logging_level";
constexpr std::string_view LOGGING_LEVEL = "analysisd.debug";

constexpr std::string_view STORE_PATH = "analysisd.store_path";

constexpr std::string_view KVDB_IOC_PATH = "analysisd.kvdb_ioc_path";
constexpr std::string_view KVDB_IOC_INPUT_PATH = "analysisd.kvdb_ioc_input_path";
constexpr std::string_view IOC_KVDB_BLOCK_CACHE_BYTES = "analysisd.ioc_kvdb_block_cache_bytes";

constexpr std::string_view OUTPUTS_PATH = "analysisd.output_path";

constexpr std::string_view CM_RULESET_PATH = "analysisd.cm_ruleset_path";
constexpr std::string_view CM_SYNC_INTERVAL = "analysisd.cm_sync_interval";
constexpr std::string_view CM_SYNC_RETRY_INTERVAL = "analysisd.cm_sync_retry_interval";

constexpr std::string_view IOC_SYNC_INTERVAL = "analysisd.ioc_sync_interval";

constexpr std::string_view GEO_SYNC_INTERVAL = "analysisd.geo_sync_interval";
constexpr std::string_view GEO_DB_PATH = "analysisd.geo_db_path";
constexpr std::string_view GEO_MANIFEST_URL = "analysisd.geo_manifest_url";
constexpr std::string_view GEO_DOWNLOAD_TIMEOUT = "analysisd.geo_download_timeout";

constexpr std::string_view INDEXER_HOST = "analysisd.indexer_hosts";
constexpr std::string_view INDEXER_SSL_CA_BUNDLE = "analysisd.indexer_ssl_certificate_authorities";
constexpr std::string_view INDEXER_SSL_CERTIFICATE = "analysisd.indexer_ssl_certificate";
constexpr std::string_view INDEXER_SSL_KEY = "analysisd.indexer_ssl_key";
constexpr std::string_view INDEXER_SSL_VERIFY_CERTIFICATES = "analysisd.indexer_ssl_verify_certificates";
constexpr std::string_view INDEXER_QUEUE_MAX_BYTES = "analysisd.indexer_queue_max_bytes";
constexpr std::string_view INDEXER_BULK_MAX_BYTES = "analysisd.indexer_bulk_max_bytes";
constexpr std::string_view INDEXER_FLUSH_INTERVAL = "analysisd.indexer_flush_interval";
constexpr std::string_view INDEXER_LOGGER_QUEUE_SIZE = "analysisd.indexer_logger_queue_size";
constexpr std::string_view INDEXER_LOGGER_THREADS = "analysisd.indexer_logger_threads";
constexpr std::string_view INDEXER_MAX_RETRY_DELAY = "analysisd.indexer_max_retry_delay";
constexpr std::string_view INDEXER_REQUEST_TIMEOUT = "analysisd.indexer_request_timeout";
constexpr std::string_view INDEXER_MONITORING_INTERVAL = "analysisd.indexer_monitoring_interval";

constexpr std::string_view IOC_INDEXER_CONNECTOR_MAX_RETRIES = "analysisd.ioc_indexer_connector_max_retries";
constexpr std::string_view IOC_INDEXER_CONNECTOR_RETRY_INTERVAL = "analysisd.ioc_indexer_connector_retry_interval";
constexpr std::string_view IOC_INDEXER_CONNECTOR_SYNC_BATCH_SIZE = "analysisd.ioc_indexer_connector_sync_batch_size";
constexpr std::string_view CMSYNC_INDEXER_CONNECTOR_MAX_RETRIES = "analysisd.cmsync_indexer_connector_max_retries";
constexpr std::string_view CMSYNC_INDEXER_CONNECTOR_RETRY_INTERVAL =
    "analysisd.cmsync_indexer_connector_retry_interval";
constexpr std::string_view CMSYNC_INDEXER_CONNECTOR_SYNC_BATCH_SIZE =
    "analysisd.cmsync_indexer_connector_sync_batch_size";
// Content manager: settings shared by every content topic the engine registers (ruleset and IOC).
// The per-consumer page size keeps its existing *_indexer_connector_sync_batch_size key, so there is
// no second knob for the same thing.
constexpr std::string_view CONTENT_PIT_KEEP_ALIVE = "analysisd.content_pit_keep_alive";
constexpr std::string_view CONTENT_CONSUMER_CACHE_SECONDS = "analysisd.content_consumer_cache_seconds";
constexpr std::string_view CONTENT_CONSUMER_RETRY_INTERVAL = "analysisd.content_consumer_retry_interval";

constexpr std::string_view REMOTE_CONF_INDEXER_CONNECTOR_MAX_RETRIES =
    "analysisd.remote_conf_indexer_connector_max_retries";
constexpr std::string_view REMOTE_CONF_INDEXER_CONNECTOR_RETRY_INTERVAL =
    "analysisd.remote_conf_indexer_connector_retry_interval";

constexpr std::string_view REMOTE_CONF_SYNC_INTERVAL = "analysisd.remote_conf_sync_interval";

constexpr std::string_view EVENT_QUEUE_SIZE = "analysisd.event_queue_size";
constexpr std::string_view EVENT_QUEUE_EPS = "analysisd.event_queue_eps";
constexpr std::string_view EVENT_QUEUE_MAX_BYTES = "analysisd.event_queue_max_bytes";

constexpr std::string_view AGENT_METADATA_CACHE_MAX_ENTRIES = "analysisd.agent_metadata_cache_max_entries";
constexpr std::string_view AGENT_METADATA_CACHE_MAX_BYTES = "analysisd.agent_metadata_cache_max_bytes";
constexpr std::string_view AGENT_METADATA_CACHE_TTL = "analysisd.agent_metadata_cache_ttl";
constexpr std::string_view AGENT_METADATA_CACHE_CLEAN_INTERVAL = "analysisd.agent_metadata_cache_clean_interval";

constexpr std::string_view ORCHESTRATOR_THREADS = "analysisd.orchestrator_threads";

constexpr std::string_view SERVER_API_SOCKET = "analysisd.server_api_socket";
constexpr std::string_view SERVER_API_TIMEOUT = "analysisd.server_api_timeout";
constexpr std::string_view SERVER_API_PAYLOAD_MAX_BYTES = "analysisd.server_api_payload_max_bytes";

constexpr std::string_view SERVER_ENRICHED_EVENTS_SOCKET = "analysisd.server_enriched_events_socket";
constexpr std::string_view SERVER_ENRICHED_EVENTS_MAX_BODY_BYTES = "analysisd.server_enriched_events_max_body_bytes";
constexpr std::string_view SERVER_ENRICHED_EVENTS_MAX_CONNECTIONS = "analysisd.server_enriched_events_max_connections";
constexpr std::string_view SERVER_ENRICHED_EVENTS_MAX_INFLIGHT_BYTES =
    "analysisd.server_enriched_events_max_inflight_bytes";
constexpr std::string_view SERVER_ENRICHED_EVENTS_MAX_EVENTS_PER_BATCH =
    "analysisd.server_enriched_events_max_events_per_batch";
constexpr std::string_view SERVER_ENRICHED_EVENTS_MAX_EVENT_BYTES = "analysisd.server_enriched_events_max_event_bytes";

constexpr std::string_view SERVER_ENABLE_EVENT_PROCESSING = "analysisd.server_enable_event_processing";

constexpr std::string_view TZDB_PATH = "analysisd.tzdb_path";
constexpr std::string_view TZDB_AUTO_UPDATE = "analysisd.tzdb_auto_update";
constexpr std::string_view TZDB_FORCE_VERSION_UPDATE = "analysisd.tzdb_force_version_update";

constexpr std::string_view STREAMLOG_BASE_PATH = "analysisd.streamlog_base_path";
constexpr std::string_view STREAMLOG_SHOULD_COMPRESS = "analysisd.streamlog_compress";
constexpr std::string_view STREAMLOG_COMPRESSION_LEVEL = "analysisd.streamlog_compression_level";
constexpr std::string_view STREAMLOG_EVENTS_PATTERN = "analysisd.streamlog_events_pattern";
constexpr std::string_view STREAMLOG_EVENTS_MAX_SIZE = "analysisd.streamlog_events_max_size";
constexpr std::string_view STREAMLOG_EVENTS_BUFFER_SIZE = "analysisd.streamlog_events_buffer_size";
constexpr std::string_view STREAMLOG_DUMPER_PATTERN = "analysisd.streamlog_dumper_pattern";
constexpr std::string_view STREAMLOG_DUMPER_MAX_SIZE = "analysisd.streamlog_dumper_max_size";
constexpr std::string_view STREAMLOG_DUMPER_BUFFER_SIZE = "analysisd.streamlog_dumper_buffer_size";
constexpr std::string_view STREAMLOG_MAX_FILES = "analysisd.streamlog_max_files";
constexpr std::string_view STREAMLOG_MAX_ACCUMULATED_SIZE = "analysisd.streamlog_max_accumulated_size";

constexpr std::string_view DUMPER_ENABLED = "analysisd.dumper_enabled";

constexpr std::string_view PID_FILE_PATH = "analysisd.pid_path";

constexpr std::string_view API_RESOURCE_PAYLOAD_MAX_BYTES = "analysisd.api_resource_payload_max_bytes";
constexpr std::string_view API_RESOURCE_KVDB_PAYLOAD_MAX_BYTES = "analysisd.api_resource_kvdb_payload_max_bytes";
}; // namespace conf::key

#endif // _CONF_KEYS_HPP
