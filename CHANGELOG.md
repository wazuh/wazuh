## [v5.1.0]

### Manager

#### Added

| Issue | Comment |
|-------|---------|

#### Changed

| Issue | Comment |
|-------|---------|
| [#39933](https://github.com/wazuh/wazuh/issues/39933) | Replaced the indexer connector with the new indexer client library in the Engine and modulesd: per-consumer queues with their own quotas and overflow policies, node health and bounded retries, batched admission on the Engine event path, and a new `indexer.ssl.verify_certificates` option; the old connector is removed. `indexer.events.dropped` now counts every event that was not indexed (dropped, failed or rejected), and the vulnerability feed download no longer fails on its `unsigned_long` cursor |
| [#35897](https://github.com/wazuh/wazuh/issues/35897) | Unified the Content Manager across the manager: the Engine's ruleset and IoC sync and the Vulnerability Scanner's feed now share one library that validates the CTI consumer inside the download snapshot; the `content_manager` modulesd module is removed |
| [#38735](https://github.com/wazuh/wazuh/issues/38735) | Changed `POST /download` for `resource_type: config` to derive the configuration from the requesting agent's groups: `resource_id` becomes optional and, when sent, must equal that selector. Group names in a `resource_id` are limited to `A-Za-z0-9._-`. |
| [#42058](https://github.com/wazuh/wazuh/issues/42058) | Updated the bundled libyaml to 0.2.5. |
| [#41984](https://github.com/wazuh/wazuh/issues/41984) | Logged the ids of the agents the disconnected-agent vulnerability rescan could not scan, with the indexer cause of each when there is one, up to 20 ids. |
| [#41994](https://github.com/wazuh/wazuh/issues/41994) | The Vulnerability Scanner no longer writes the content of the reports it sends to the Engine to the log; the log quotes at most the first 512 bytes of the Engine's answer, with control characters escaped |

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|
| [#41991](https://github.com/wazuh/wazuh/issues/41991) | Fixed the Task Manager stop waiting for the HTTP request a worker had in flight: a consumer that did not answer held the `wazuh-manager-modulesd` shutdown until the request timed out. The request is now aborted within about a second of the stop and the task is deferred without spending a retry attempt. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed an IoC database that exists but holds no IoC being taken as synchronized when a content hash was stored for it, which left IoC enrichment without data and without a warning. The sync now forces a full download of an empty database (`Database '…' for IOC type '…' exists but holds no IOCs; forcing a full resync`), and a type whose last download was itself empty is not downloaded again while its hash does not change. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed the engine refusing to start (`KVDB '…': already exists, cannot add again`) when an IoC database was registered in its state but its directory was missing or could not be opened. Such a database is now left registered and the next IoC sync, scheduled or manual, fills it. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed repeated IoC sync failures being reported only as a warning every run: after three consecutive runs that leave an IoC type without fresh data the sync logs one error naming the type and whether IoC detection still uses the previous version or has no data; a successful run resets the count. A run that finds no hash in the indexer for a type that had one counts as well; on a new installation it does not. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed the content manager's hash-topic reads and consumer check making the indexer build and keep loaded the `_id` fielddata of the indices they read (about 21 MB for the IoC index): hash topics (IoC and policy) now fetch and probe by `_shard_doc` and a tiebreak field of the topic (`document.id`) instead of `_doc` and `_id`, and the consumer check of every topic, a lookup of one document by id, sorts by `_doc` alone. The vulnerability feed's cursor fetch still sorts on `_id`. |
| [#43195](https://github.com/wazuh/wazuh/issues/43195) | Fixed the Engine not unescaping `\|` in the event location, so `netstat -tln \| sort` was stored as `netstat -tln \|\| sort`. A location ending in `\|` no longer merges with the message or gets the event rejected. |

### Agent

#### Added

| Issue | Comment |
|-------|---------|
| [#41805](https://github.com/wazuh/wazuh/issues/41805) | Added `user.password.last_set_time` to the Syscollector users inventory with the date of the last password change. |

#### Changed

| Issue | Comment |
|-------|---------|
| [#39304](https://github.com/wazuh/wazuh/issues/39304) | Unified byte-to-hex conversion into a single shared implementation. |
| [#39306](https://github.com/wazuh/wazuh/issues/39306) | Replaced the duplicated `expandAbsolutePath` helper with `FileSystemUtils`. |
| [#39307](https://github.com/wazuh/wazuh/issues/39307) | Removed duplicated join code in the agent data provider. |
| [#38171](https://github.com/wazuh/wazuh/issues/38171) | Compiled syscollector normalizer and data_provider parser regex once instead of on every call. |
| [#42450](https://github.com/wazuh/wazuh/issues/42450) | Removed a redundant JSON serialization round trip from Syscollector string sanitization. |
| [#42058](https://github.com/wazuh/wazuh/issues/42058) | Updated the bundled libyaml to 0.2.5: YAML files may now use the `%YAML 1.2` directive and unquoted URLs inside flow sequences; SCA policies load unchanged. |
| [#42532](https://github.com/wazuh/wazuh/issues/42532) | Syscollector no longer reports host TCP ports in `time_wait` with `<ports all="yes">`, so closed connections stop adding and deleting port rows on every scan. |

#### Removed

| Issue | Comment |
|-------|---------|
| [#38857](https://github.com/wazuh/wazuh/issues/38857) | Removed manager-probing dead code from the agent's execd. |
| [#39305](https://github.com/wazuh/wazuh/issues/39305) | Removed dead C++ code from the agent modules. |

#### Fixed

| Issue | Comment |
|-------|---------|
| [#40246](https://github.com/wazuh/wazuh/issues/40246) | Fixed running `dpkg -i` again after an interrupted Debian agent upgrade leaving the agent without its key and configuration. |
| [#40246](https://github.com/wazuh/wazuh/issues/40246) | Fixed running `dpkg -i` again after an interrupted Debian agent install leaving the package template in `ossec.conf` instead of the generated configuration. |
| [#39179](https://github.com/wazuh/wazuh/issues/39179) | Reported a network interface type on macOS for tunnel and virtual interfaces (gif, stf, utun, VLAN, bridge, cellular) instead of leaving them blank. |
| [#39169](https://github.com/wazuh/wazuh/issues/39169) | Reported per-process CPU time (`utime`, `stime`) and process state on macOS instead of leaving them empty or `unknown`. |
| [#39182](https://github.com/wazuh/wazuh/issues/39182) | Reported launchd `ProgramArguments`, `WatchPaths` and `QueueDirectories` on macOS as one array element per plist entry instead of a single space-joined string. |
| [#39240](https://github.com/wazuh/wazuh/issues/39240) | Fixed Windows FIM missing changes on file names outside the ANSI code page. |
| [#39866](https://github.com/wazuh/wazuh/issues/39866) | Removed trivial compiler warnings from the agent build. |
| [#40012](https://github.com/wazuh/wazuh/issues/40012) | Reported the CPU name on arm64 and POWER Linux agents, whose `/proc/cpuinfo` has no `model name`, instead of leaving it empty. |
| [#40909](https://github.com/wazuh/wazuh/issues/40909) | Fixed Logcollector and FIM computing wrong sizes for files of 4 GiB or more on Windows. |
| [#41806](https://github.com/wazuh/wazuh/issues/41806) | Fixed Chromium-based browser extensions showing an install date in January 1970 in the inventory. |
| [#41806](https://github.com/wazuh/wazuh/issues/41806) | Reported the install time of Debian and Ubuntu, Homebrew, npm and Python (pypi) packages instead of leaving it empty. |
| [#42618](https://github.com/wazuh/wazuh/issues/42618) | Fixed the ports inventory of Windows and macOS agents reporting a single row for all the sessions a server accepts on one port and for all the processes bound to one address. |
| [#41805](https://github.com/wazuh/wazuh/issues/41805) | Fixed Syscollector users inventory reporting a Windows group id that changed with group membership. |
| [#41805](https://github.com/wazuh/wazuh/issues/41805) | Fixed Syscollector users inventory reporting a fixed `cmd.exe` shell for Windows users. |
| [#41805](https://github.com/wazuh/wazuh/issues/41805) | Fixed Syscollector users inventory reporting unexpanded home paths for Windows service accounts. |
| [#41805](https://github.com/wazuh/wazuh/issues/41805) | Fixed Syscollector users inventory reporting no account status for Windows users. |
| [#41805](https://github.com/wazuh/wazuh/issues/41805) | Fixed Syscollector users inventory reporting values it does not collect as `0` or `-1` instead of null. |

## Prior versions

- [v5.0.1](https://github.com/wazuh/wazuh/blob/v5.0.1/CHANGELOG.md)
- [v5.0.0](https://github.com/wazuh/wazuh/blob/v5.0.0/CHANGELOG.md)
