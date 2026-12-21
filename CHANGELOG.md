## [v5.0.1]

### Manager

#### Added

| Issue | Comment |
|-------|---------|
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Added entry and byte limits to the engine's agent metadata cache: `analysisd.agent_metadata_cache_max_entries` (default 50000) and `analysisd.agent_metadata_cache_max_bytes` (default 128 MiB of accounted bytes; `0` disables either). A header that does not fit is still parsed and used, but not retained; the cache never evicts another agent to make room. New metrics `agent.cache.bytes`, `agent.cache.max_entries`, `agent.cache.max_bytes`, `agent.cache.bypass.max_entries`, `agent.cache.bypass.max_bytes` and `agent.cache.rejected.identity`, and a throttled warning while the cache is full. |
| [#41339](https://github.com/wazuh/wazuh/issues/41339) | Added an enrollment deadline to the `add` request remoted sends `authd`: `deadline_ms`, the absolute instant after which remoted can no longer deliver the answer, computed once an `authd` worker thread is connected to `authd` as `min(connected + remoted.authd_response_timeout, arrival + remoted.http_request_timeout)` — 5 s on the master and 15 s on a worker at defaults — which is also when remoted's own wait for the answer ends; a request whose `remoted.http_request_timeout` ran out before an `authd` worker reached it is not sent at all (`503`, counted in `remoted.enroll.authd_unavailable`). `authd` answers a request that arrives past it with the new error `9032` *Enrollment deadline expired* (`503` at `POST /enroll`, like a timeout) and reports the discard at `INFO` on the node that decided it (`Enrollment of 'NAME' discarded: …` / `Re-enrollment of agent 'ID' discarded: …`, throttled per message); a request without a deadline, or with a malformed or out-of-range one, is applied exactly as before. New internal option `remoted.enroll_deadline_tolerance` (default 0 s, range 0–3600), which a worker adds to the deadline before forwarding, for a master whose clock runs ahead of the worker's; any value above 0 is an interval in which the master can still apply a request the worker already answered `503`, and new counter `remoted.enroll.discarded_late` for the `9032` answers remoted receives while it is still waiting (a discard decided after remoted stopped waiting is reported only by `authd`'s `INFO` line). In a cluster the check compares the worker's clock with the master's, so the nodes need synchronized clocks: a master ahead of a worker by more than the budget discards every enrollment that worker forwards. |

#### Changed

| Issue | Comment |
|-------|---------|
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Changed the engine's enriched-event ingest (`POST /events/enriched` on `engine-ingest-http.sock`) to require exactly one canonical `X-Wazuh-Agent-Id` header and an H line whose `wazuh.agent.id` matches it; other batches are answered `400`. remoted (`/stateless` and the legacy channel) and the vulnerability scanner send it; local tools posting to that socket must add it. remoted no longer parses the H line itself, and caches agent metadata by that trusted id. |
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Updated the standalone enriched-event senders to derive the identity header from each H line, preserve complete batches from raw files, and support an explicit expected agent ID. |
| [#41067](https://github.com/wazuh/wazuh/issues/41067) | Changed the indexer connector's health probe from `GET /_cat/health` to `GET /_cluster/health/wazuh-*,.wazuh-*`, so a host's availability follows the health of the indices the manager reads and writes instead of the whole cluster. An unassigned primary in an index the manager does not use — an alerting or ISM index, a user's own — no longer marks every indexer host unavailable and stops events, findings, inventory, content sync and vulnerability feed queries. A manager index losing its primary still marks the host unavailable, as before. The probe reports a reason of its own when the answer is not a JSON object carrying a `status` string, instead of surfacing a JSON parser message. |
| [#41104](https://github.com/wazuh/wazuh/pull/41104) | Changed the Server API to answer requests without valid credentials the same way on every path: an undeclared route or method, a path written with a trailing slash and a request carrying an `Expect` header now get the `401` a declared route gives, and count against the same rate limits. With a valid token the `404` and `405` answers are unchanged. |
| [#41859](https://github.com/wazuh/wazuh/pull/41859) | Changed the `agent_groups`, `agent_upgrade` and `cluster_control` tools to run as the `wazuh-manager` user when started by root, as `rbac_control` already did, and hardened how the framework tools handle files: the cluster local client accepts only the commands that carry a response, received files and the RBAC database check no longer follow links, and the identity migration tool writes its destinations with the service account through a new file renamed into place. |
| [#41972](https://github.com/wazuh/wazuh/pull/41972) | The indexer connector now limits the size and nesting depth of every answer it accepts from the indexer, follows no redirection, and writes indexer text to logs and errors escaped, bounded and on one line. The engine's policy and IoC reads check every member of an answer and have page and size ceilings. |
| [#42018](https://github.com/wazuh/wazuh/pull/42018) | The inventory sync server now limits the agent metadata a `POST /stateful` session makes it write into its documents (new internal option `inventory_sync_server_session_metadata_budget_mb`, 1024 MiB by default; `413` over it), skips a document whose id is not valid UTF-8, and the vulnerability scanner bounds and escapes its per-package warnings. |
| [#42212](https://github.com/wazuh/wazuh/pull/42212) | The manager's C daemons and the framework now read `wazuh-manager-internal-options.conf` under the rule the engine already applies: only a lone regular file owned by root and not writable by group or others; any other file is ignored and reported once, and the defaults apply. Integers in `wazuh-manager.conf` are recognised in a single pass, with the same accepted values. |

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|
| [#40190](https://github.com/wazuh/wazuh/issues/40190) | Fixed the engine dropping `date` and `ip` values that the index mapping stores: a date with a numeric UTC offset (`2024-01-01T00:00:00+02:00`) or without a time (`2024-01-01`), and an IPv6 address with a zone id (`fe80::1%eth0`), left the field unset. Both are now accepted; the `ip` parser used in decoders still rejects a zone id. |
| [#40436](https://github.com/wazuh/wazuh/issues/40436) | Fixed `wazuh-manager-control enable debug` not reaching the engine: `wazuh-manager-analysisd` was started without the debug option the other daemons receive, so it kept its log level after the restart. |
| [#40020](https://github.com/wazuh/wazuh/issues/40020) | Fixed the engine raising an unhandled error on an event whose key-value data has a key with a `~` not followed by `0` or `1` (`a~2=1`): the `kv` parser and the `parse_kv` helper built an invalid JSON Pointer from it. Such a key now fails the parse like any other invalid input, and a `dsv` or `csv` output name with that escape is refused when the asset is built. |
| [#40437](https://github.com/wazuh/wazuh/issues/40437) | Fixed the default runtime group of the manager's C code: outside an agent build it is now `wazuh-manager` instead of the agent's `wazuh`, a group that does not exist on a manager, so a log file recreated by a daemon running as root is never left unwritable for the daemons. |
| [#38916](https://github.com/wazuh/wazuh/issues/38916) | The initial vulnerability-feed download resumes from the last durable cursor after a failed request or a manager restart instead of starting again from the first document, and logs the reason of every failed attempt. |
| [#39945](https://github.com/wazuh/wazuh/issues/39945) | Fixed `libremoted_module.so` exporting the symbols of its bundled asio library: they are now local to the module, so another library loaded into `wazuh-manager-remoted` cannot bind to the module's asio state. |
| [#39942](https://github.com/wazuh/wazuh/issues/39942) | Fixed the vulnerability scanner treating a failed read of an agent's existing findings as "no findings": the scan now fails and is retried instead of finishing without the deletions it owed, which left findings for removed packages in the index. A missing index still counts as no findings while nothing has been read yet. A failed `host.os` update no longer aborts the reconciliation, and the indexer connector's update-by-query error now carries the HTTP status and response body. |
| [#41502](https://github.com/wazuh/wazuh/pull/41502) | Fixed entries of `logs/wazuh-manager.log` taking more than one line: the C daemons and the engine now write control characters in a message escaped (`\n`, `\r`, `\t`, `\xNN`), so every entry keeps its timestamp, tag and level, and `GET /cluster/{node_id}/logs` splits the file on line feeds only. A message that held line breaks on purpose is now written on one line. The JSON log is unchanged. |
| [#41339](https://github.com/wazuh/wazuh/issues/41339) | Fixed `authd` rotating the credentials of a re-enrollment whose answer can no longer be delivered, which left the agent holding a secret the manager had already replaced and every later re-enrollment refused as `invalid_signature` until the agent was deleted and enrolled again. The master now checks the caller's deadline with the keystore lock held, immediately before the credential is recorded, and refuses without rotating anything, journalling anything or touching the keystore; a worker refuses a late enrollment of either shape before spending a cluster round trip on it, and logs the discard itself. A first enrollment is covered by the same check — applying one late registered an agent its caller never learned about, whose retry was then refused as a duplicate and whose single-use token had been spent; that refusal now returns the token use. |
| [#41497](https://github.com/wazuh/wazuh/pull/41497) | Fixed `wazuh-manager-control` taking a leftover pid file for a running daemon: it now requires the daemon's name on the command line of the process the file names, so a pid a dead daemon left behind and another process got is neither signalled on `stop` and `restart` nor counted as the daemon on `start` and `status`. |
| [#41445](https://github.com/wazuh/wazuh/issues/41445) | Fixed the master's cluster daemon stopping all its work while it waited for `wazuh-manager-authd` or `wazuh-manager-remoted` to answer a request forwarded by a worker: the exchange is now asynchronous and bounded by a timeout (600 seconds, or the enrollment's deadline when the request carries one), after which the worker receives error `1014`. |
| [#41972](https://github.com/wazuh/wazuh/pull/41972) | Fixed the asynchronous indexer connector discarding a batch answered `500`, `502`, `503` or `504`: `502`, `503` and `504` are resent with backoff until delivered and `500` up to 10 times. Events still queued when the connector stops are now logged and counted in `indexer.events.dropped`. |
| [#42018](https://github.com/wazuh/wazuh/pull/42018) | Fixed a group commit refused by the indexer failing every inventory sync session in it: each session is now retried on its own and answered with its own result (new counter `sync.bulk.sessions.retried`). The synchronous indexer connector also drops its staged operations on every failed flush. |
| [#42059](https://github.com/wazuh/wazuh/pull/42059) | Fixed the active response poller skipping a response that became searchable after its bookmark and holding the cluster daemon's event loop while it created tasks: each read now starts `active_response_lookback` seconds (120 by default) behind the bookmark, tasks are created in a dedicated thread, and a Task Manager `5xx` or missing answer holds the page instead of discarding the response. |
| [#41831](https://github.com/wazuh/wazuh/issues/41831) | Fixed the packages, operating system and hotfixes inventory staying out of the indexer while vulnerability detection could not scan an agent (CVE feed still loading, scan failure). The manager now indexes a vulnerability-detection session before scanning it, and the scan still decides the answer: while the feed is not ready the session is stored and answered `503` with `Retry-After`, and the agent sends it again until it is scanned. While the feed is not ready, a re-send identical to what the indexer stores is skipped instead of stored as a new document version. Every other inventory write stores its documents as before. |
| [#41268](https://github.com/wazuh/wazuh/pull/41268) | Fixed the Server API leaving the security headers out of the responses the HTTP server writes on its own, such as the `400` to a request whose headers cannot be parsed: every final response now carries them. |
| [#41178](https://github.com/wazuh/wazuh/issues/41178) | Fixed the engine keeping memory it no longer needed after an IoC synchronization: all IoC stores now share one block cache (new internal option `analysisd.ioc_kvdb_block_cache_bytes`, 64 MiB by default, `0` disables it) that a load does not fill, and the engine turns on jemalloc's background purge threads so freed memory goes back to the system. |
| [#41452](https://github.com/wazuh/wazuh/issues/41452) | Fixed vulnerability alerts never being sent for the findings of a scan whose bulk the indexer stored only in part (rejected items, a failed chunk of a split bulk, or a later flush failing): the alerts of the documents the indexer confirmed are now sent. |
| [#41990](https://github.com/wazuh/wazuh/issues/41990) | Fixed a lock-order inversion in the wazuh-db client the vulnerability scanner uses (`SocketDBWrapper`): a query held its response lock while sending, and the socket's reader thread holds the socket lock while it delivers a response, so the two took the same locks in opposite order and ThreadSanitizer reported a potential deadlock. A query now sends without holding the response lock. Queries are still sent one at a time and their results do not change. |
| [#41996](https://github.com/wazuh/wazuh/issues/41996) | Fixed the framework's indexer client (Server API, cluster) dropping the path of an `indexer.hosts` URL, which sent its requests to the root of the host (`https://proxy:9200/_search`) instead of the base URL the C++ indexer connector uses (`https://proxy:9200/indexer/_search`). The framework also accepts a host list that mixes `http://` and `https://`, which the configuration validation already accepted, and uses TLS for each host according to its own scheme instead of refusing the list. A host without a port now uses its scheme's port (443 or 80), as the connector does, instead of 9200. |
| [#41103](https://github.com/wazuh/wazuh/issues/41103) | Fixed `POST /agents/insert` accepting agent ids up to 99999999, which could raise the agent id counter to its limit and block every later enrollment for good. Inserted ids are now capped at 9999999, and the 4.x migration tool warns about agents above the cap. An exhausted id counter is now reported as error 1778 (400) instead of a 500, and a reached `authd.max_agents` as error 1777 (400). |

### Agent

#### Added

| Issue | Comment |
|-------|---------|

#### Changed

| Issue | Comment |
|-------|---------|
| [#41831](https://github.com/wazuh/wazuh/issues/41831) | Changed the message the agent logs when the manager answers that its vulnerability feed is not ready: it no longer says that the packages and OS inventory will be synchronized later, and only states that the synchronization will complete on a later cycle, so the message stays accurate whichever manager version answers. |

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|

## Prior versions

- [v5.0.0](https://github.com/wazuh/wazuh/blob/v5.0.0/CHANGELOG.md)
