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
| [#42020](https://github.com/wazuh/wazuh/issues/42020) | Inventory Sync and the Vulnerability Scanner now keep a user annotation (`wazuh.case`) stored on a state document when the agent updates that document: the write is a scripted update that sends the document once and restores the stored `wazuh.case`. An unversioned update too large for the scripted form is written as a plain replacement when that form fits and counted at admission in the new per-bucket `preserving_fallbacks` metric; once applied, that replacement removes the stored annotation, and a `wazuh.case` an agent sends is dropped before the write; deleting a document deletes its annotation (except across a full resync, see below). The stock state index mappings define `wazuh.case` from Wazuh indexer 5.1.0 |
| [#42020](https://github.com/wazuh/wazuh/issues/42020) | A full resync of an agent now keeps the `wazuh.case` annotations of its state documents, within the documented limits: before the clean deletes them, the manager keeps them in memory for up to one hour, and an upsert of the same document through that manager that creates it again restores its annotation. A document that does not fit with its annotation is retried without it (counted and warned). The read needs the manager's indexer role to allow opening a point in time and searching with it on `wazuh-states-*`, as the stock role does; with a role that does not, a clean that reads annotations fails with `503` until the permission is added |

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|
| [#41991](https://github.com/wazuh/wazuh/issues/41991) | Fixed the Task Manager stop waiting for the HTTP request a worker had in flight: a consumer that did not answer held the `wazuh-manager-modulesd` shutdown until the request timed out. The request is now aborted within about a second of the stop and the task is deferred without spending a retry attempt. |

### Agent

#### Added

| Issue | Comment |
|-------|---------|

#### Changed

| Issue | Comment |
|-------|---------|
| [#39304](https://github.com/wazuh/wazuh/issues/39304) | Unified byte-to-hex conversion into a single shared implementation. |
| [#39306](https://github.com/wazuh/wazuh/issues/39306) | Replaced the duplicated `expandAbsolutePath` helper with `FileSystemUtils`. |
| [#39307](https://github.com/wazuh/wazuh/issues/39307) | Removed duplicated join code in the agent data provider. |
| [#38171](https://github.com/wazuh/wazuh/issues/38171) | Compiled syscollector normalizer and data_provider parser regex once instead of on every call. |
| [#42450](https://github.com/wazuh/wazuh/issues/42450) | Removed a redundant JSON serialization round trip from Syscollector string sanitization. |
| [#42058](https://github.com/wazuh/wazuh/issues/42058) | Updated the bundled libyaml to 0.2.5: YAML files may now use the `%YAML 1.2` directive and unquoted URLs inside flow sequences; SCA policies load unchanged. |

#### Removed

| Issue | Comment |
|-------|---------|
| [#38857](https://github.com/wazuh/wazuh/issues/38857) | Removed manager-probing dead code from the agent's execd. |

#### Fixed

| Issue | Comment |
|-------|---------|
| [#39179](https://github.com/wazuh/wazuh/issues/39179) | Reported a network interface type on macOS for tunnel and virtual interfaces (gif, stf, utun, VLAN, bridge, cellular) instead of leaving them blank. |
| [#39169](https://github.com/wazuh/wazuh/issues/39169) | Reported per-process CPU time (`utime`, `stime`) and process state on macOS instead of leaving them empty or `unknown`. |
| [#39182](https://github.com/wazuh/wazuh/issues/39182) | Reported launchd `ProgramArguments`, `WatchPaths` and `QueueDirectories` on macOS as one array element per plist entry instead of a single space-joined string. |
| [#39866](https://github.com/wazuh/wazuh/issues/39866) | Removed trivial compiler warnings from the agent build. |
| [#40012](https://github.com/wazuh/wazuh/issues/40012) | Reported the CPU name on arm64 and POWER Linux agents, whose `/proc/cpuinfo` has no `model name`, instead of leaving it empty. |
| [#40909](https://github.com/wazuh/wazuh/issues/40909) | Fixed Logcollector and FIM computing wrong sizes for files of 4 GiB or more on Windows. |

## Prior versions

- [v5.0.1](https://github.com/wazuh/wazuh/blob/v5.0.1/CHANGELOG.md)
- [v5.0.0](https://github.com/wazuh/wazuh/blob/v5.0.0/CHANGELOG.md)
