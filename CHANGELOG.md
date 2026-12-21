## [v5.0.1]

### Manager

#### Added

| Issue | Comment |
|-------|---------|
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Added entry and byte limits to the engine's agent metadata cache: `analysisd.agent_metadata_cache_max_entries` (default 50000) and `analysisd.agent_metadata_cache_max_bytes` (default 128 MiB of accounted bytes; `0` disables either). A header that does not fit is still parsed and used, but not retained; the cache never evicts another agent to make room. New metrics `agent.cache.bytes`, `agent.cache.max_entries`, `agent.cache.max_bytes`, `agent.cache.bypass.max_entries`, `agent.cache.bypass.max_bytes` and `agent.cache.rejected.identity`, and a throttled warning while the cache is full. |

#### Changed

| Issue | Comment |
|-------|---------|
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Changed the engine's enriched-event ingest (`POST /events/enriched` on `engine-ingest-http.sock`) to require exactly one canonical `X-Wazuh-Agent-Id` header and an H line whose `wazuh.agent.id` matches it; other batches are answered `400`. remoted (`/stateless` and the legacy channel) and the vulnerability scanner send it; local tools posting to that socket must add it. remoted no longer parses the H line itself, and caches agent metadata by that trusted id. |
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Updated the standalone enriched-event senders to derive the identity header from each H line, preserve complete batches from raw files, and support an explicit expected agent ID. |
| [#41067](https://github.com/wazuh/wazuh/issues/41067) | Changed the indexer connector's health probe from `GET /_cat/health` to `GET /_cluster/health/wazuh-*,.wazuh-*`, so a host's availability follows the health of the indices the manager reads and writes instead of the whole cluster. An unassigned primary in an index the manager does not use — an alerting or ISM index, a user's own — no longer marks every indexer host unavailable and stops events, findings, inventory, content sync and vulnerability feed queries. A manager index losing its primary still marks the host unavailable, as before. The probe reports a reason of its own when the answer is not a JSON object carrying a `status` string, instead of surfacing a JSON parser message. |
| [#41104](https://github.com/wazuh/wazuh/pull/41104) | Changed the Server API to answer requests without valid credentials the same way on every path: an undeclared route or method, a path written with a trailing slash and a request carrying an `Expect` header now get the `401` a declared route gives, and count against the same rate limits. With a valid token the `404` and `405` answers are unchanged. |

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|
| [#42625](https://github.com/wazuh/wazuh/issues/42625) | Fixed a `wazuh-manager-remoted` thread using a full CPU core after `client.keys`, the enrollment token store or `authd.pass` was replaced: renewing the watch on the file queued an event that renewed it again, and the loop lasted until the manager restarted or the file was replaced again. |
| [#40190](https://github.com/wazuh/wazuh/issues/40190) | Fixed the engine dropping `date` and `ip` values that the index mapping stores: a date with a numeric UTC offset (`2024-01-01T00:00:00+02:00`) or without a time (`2024-01-01`), and an IPv6 address with a zone id (`fe80::1%eth0`), left the field unset. Both are now accepted; the `ip` parser used in decoders still rejects a zone id. |
| [#40436](https://github.com/wazuh/wazuh/issues/40436) | Fixed `wazuh-manager-control enable debug` not reaching the engine: `wazuh-manager-analysisd` was started without the debug option the other daemons receive, so it kept its log level after the restart. |
| [#40020](https://github.com/wazuh/wazuh/issues/40020) | Fixed the engine raising an unhandled error on an event whose key-value data has a key with a `~` not followed by `0` or `1` (`a~2=1`): the `kv` parser and the `parse_kv` helper built an invalid JSON Pointer from it. Such a key now fails the parse like any other invalid input, and a `dsv` or `csv` output name with that escape is refused when the asset is built. |
| [#40437](https://github.com/wazuh/wazuh/issues/40437) | Fixed the default runtime group of the manager's C code: outside an agent build it is now `wazuh-manager` instead of the agent's `wazuh`, a group that does not exist on a manager, so a log file recreated by a daemon running as root is never left unwritable for the daemons. |
| [#38916](https://github.com/wazuh/wazuh/issues/38916) | The initial vulnerability-feed download resumes from the last durable cursor after a failed request or a manager restart instead of starting again from the first document, and logs the reason of every failed attempt. |
| [#39945](https://github.com/wazuh/wazuh/issues/39945) | Fixed `libremoted_module.so` exporting the symbols of its bundled asio library: they are now local to the module, so another library loaded into `wazuh-manager-remoted` cannot bind to the module's asio state. |
| [#39942](https://github.com/wazuh/wazuh/issues/39942) | Fixed the vulnerability scanner treating a failed read of an agent's existing findings as "no findings": the scan now fails and is retried instead of finishing without the deletions it owed, which left findings for removed packages in the index. A missing index still counts as no findings while nothing has been read yet. A failed `host.os` update no longer aborts the reconciliation, and the indexer connector's update-by-query error now carries the HTTP status and response body. |
| [#41502](https://github.com/wazuh/wazuh/pull/41502) | Fixed entries of `logs/wazuh-manager.log` taking more than one line: the C daemons and the engine now write control characters in a message escaped (`\n`, `\r`, `\t`, `\xNN`), so every entry keeps its timestamp, tag and level, and `GET /cluster/{node_id}/logs` splits the file on line feeds only. A message that held line breaks on purpose is now written on one line. The JSON log is unchanged. |

### Agent

#### Added

| Issue | Comment |
|-------|---------|

#### Changed

| Issue | Comment |
|-------|---------|

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|

## Prior versions

- [v5.0.0](https://github.com/wazuh/wazuh/blob/v5.0.0/CHANGELOG.md)
