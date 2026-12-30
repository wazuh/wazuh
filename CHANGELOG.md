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

### Agent

#### Added

| Issue | Comment |
|-------|---------|
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Added a limit on how many files each container may keep in the file integrity database. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Added a limit on how much each container reports to the manager. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Added an optional limit on how many containers report to the manager. |
| [#43118](https://github.com/wazuh/wazuh/issues/43118) | Added the packages of openSUSE and SUSE Linux Enterprise containers to the container inventory. |
| [#41977](https://github.com/wazuh/wazuh/issues/41977) | Added the password status, hash algorithm and dates of container users to the container inventory. |

#### Changed

| Issue | Comment |
|-------|---------|
| [#39304](https://github.com/wazuh/wazuh/issues/39304) | Unified byte-to-hex conversion into a single shared implementation. |
| [#39306](https://github.com/wazuh/wazuh/issues/39306) | Replaced the duplicated `expandAbsolutePath` helper with `FileSystemUtils`. |
| [#39307](https://github.com/wazuh/wazuh/issues/39307) | Removed duplicated join code in the agent data provider. |
| [#38171](https://github.com/wazuh/wazuh/issues/38171) | Compiled syscollector normalizer and data_provider parser regex once instead of on every call. |
| [#42450](https://github.com/wazuh/wazuh/issues/42450) | Removed a redundant JSON serialization round trip from Syscollector string sanitization. |
| [#42058](https://github.com/wazuh/wazuh/issues/42058) | Updated the bundled libyaml to 0.2.5: YAML files may now use the `%YAML 1.2` directive and unquoted URLs inside flow sequences; SCA policies load unchanged. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Moved every container runtime security setting into a single `container_security` configuration block. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Stopped scanning container monitored directories on the host filesystem as well. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Made container file monitoring and container inventory opt-in and independently switchable. |
| [#37396](https://github.com/wazuh/wazuh/issues/37396) | Stopped resolving process working directories for container file events, which never used them. |
| [#37396](https://github.com/wazuh/wazuh/issues/37396) | Stopped delivering file events from outside any container to container file monitoring. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Detected new containers as soon as the container runtime reports them instead of waiting for the next scheduled check. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Refreshed container inventory when a container appears or is removed rather than only on its scan interval. |
| [#41697](https://github.com/wazuh/wazuh/issues/41697) | Refreshed container inventory within seconds when a package is installed or removed inside a container. |
| [#41698](https://github.com/wazuh/wazuh/issues/41698) | Refreshed container inventory within seconds when a user, a group or the operating system record changes inside a container. |
| [#41699](https://github.com/wazuh/wazuh/issues/41699) | Refreshed container inventory within seconds when a service starts or stops listening inside a container. |
| [#41700](https://github.com/wazuh/wazuh/issues/41700) | Refreshed container inventory within seconds when a long-running process starts or exits inside a container. |
| [#41701](https://github.com/wazuh/wazuh/issues/41701) | Refreshed container inventory within seconds when a container's CPU or memory limit changes. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Inventoried only the containers that changed between full scans instead of every container each time. |
| [#37203](https://github.com/wazuh/wazuh/issues/37203) | Reported when a host's legacy cgroup layout leaves container security unable to identify containers, which previously failed silently. |
| [#37203](https://github.com/wazuh/wazuh/issues/37203) | Added container inventory on hosts using the legacy cgroup layout, such as RHEL 8. |
| [#37203](https://github.com/wazuh/wazuh/issues/37203) | Added container file monitoring on hosts using the legacy cgroup layout, such as RHEL 8. |
| [#37203](https://github.com/wazuh/wazuh/issues/37203) | Reported file changes inside containers on installed agents, which previously reported the feature as unavailable on every platform. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Raised the default file integrity database ceiling from 100,000 to 300,000 entries, so database-full warnings now appear later. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Stored a container's runtime context once per container instead of copying it onto every inventory and file row. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Stopped reporting a container's whole inventory as changed when only its labels or annotations changed. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Removed the rows a deleted container left behind in two inventory tables the cleanup did not cover. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Applied pending database schema changes when upgrading an agent, which previously reached only new installations. |
| [#42133](https://github.com/wazuh/wazuh/issues/42133) | Dropped file events from outside the monitored directories in the kernel, instead of resolving and discarding each one in the agent. |
| [#42133](https://github.com/wazuh/wazuh/issues/42133) | Reduced the size of each file event the kernel writes, so a burst of file activity fills the event buffer far later. |

#### Removed

| Issue | Comment |
|-------|---------|
| [#38857](https://github.com/wazuh/wazuh/issues/38857) | Removed manager-probing dead code from the agent's execd. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Removed the container options from the syscollector module configuration. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Removed the container directory tag that scoped file monitoring to containers. |

#### Fixed

| Issue | Comment |
|-------|---------|
| [#39179](https://github.com/wazuh/wazuh/issues/39179) | Reported a network interface type on macOS for tunnel and virtual interfaces (gif, stf, utun, VLAN, bridge, cellular) instead of leaving them blank. |
| [#39169](https://github.com/wazuh/wazuh/issues/39169) | Reported per-process CPU time (`utime`, `stime`) and process state on macOS instead of leaving them empty or `unknown`. |
| [#39182](https://github.com/wazuh/wazuh/issues/39182) | Reported launchd `ProgramArguments`, `WatchPaths` and `QueueDirectories` on macOS as one array element per plist entry instead of a single space-joined string. |
| [#39866](https://github.com/wazuh/wazuh/issues/39866) | Removed trivial compiler warnings from the agent build. |
| [#40012](https://github.com/wazuh/wazuh/issues/40012) | Reported the CPU name on arm64 and POWER Linux agents, whose `/proc/cpuinfo` has no `model name`, instead of leaving it empty. |
| [#37396](https://github.com/wazuh/wazuh/issues/37396) | Corrected the user and group reported by the container file monitoring engine, which were interchanged. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Started monitoring containers that were created moments apart on an otherwise idle host, which were previously never detected. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Reported file changes made by the services inside a container that runs its own init system, which were previously discarded by the kernel event filter. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Stopped attributing a container's file events to it after one of its cgroups was reused elsewhere on the host. |
| [#37532](https://github.com/wazuh/wazuh/issues/37532) | Kept the file and inventory data of a stopped container instead of discarding it as if the container had been deleted. |
| [#41907](https://github.com/wazuh/wazuh/issues/41907) | Stopped reporting a Debian package as removed when the inventory is scanned while it has a dpkg trigger pending or awaited, such as `libc-bin` during an apt transaction. |
| [#40909](https://github.com/wazuh/wazuh/issues/40909) | Fixed Logcollector and FIM computing wrong sizes for files of 4 GiB or more on Windows. |
| [#42990](https://github.com/wazuh/wazuh/issues/42990) | Read Linux `os-release` files with single-quoted or escaped values correctly, instead of keeping the quotes in the operating system name and leaving its version unsplit. |
| [#42133](https://github.com/wazuh/wazuh/issues/42133) | Reported the device of the filesystem a file is on in whodata events, so deletions and renames of files that are already gone match their file integrity database entry. |
| [#42133](https://github.com/wazuh/wazuh/issues/42133) | Reported attribute changes made through a bind mount under the path they were made through, instead of another mount of the same filesystem. |
| [#42133](https://github.com/wazuh/wazuh/issues/42133) | Stopped reporting attribute changes, deletions and renames that the kernel then refused. |
| [#42610](https://github.com/wazuh/wazuh/issues/42610) | Stopped reporting a container's own file as a host file when its path matches a monitored one, while still reporting changes other mount namespaces make to the monitored files themselves. |
| [#41701](https://github.com/wazuh/wazuh/issues/41701) | Stopped reporting a hardware change when only the CPU's clock speed moved, and a container's hardware, process, package or network interface change when only its memory in use, CPU time, package size or traffic counters moved. |

## Prior versions

- [v5.0.1](https://github.com/wazuh/wazuh/blob/v5.0.1/CHANGELOG.md)
- [v5.0.0](https://github.com/wazuh/wazuh/blob/v5.0.0/CHANGELOG.md)
