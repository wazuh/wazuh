## [v5.0.4]

### Manager

#### Added

| Issue | Comment |
|-------|---------|

#### Changed

| Issue | Comment |
|-------|---------|
| [#42569](https://github.com/wazuh/wazuh/issues/42569) | Changed the engine's `$reference` syntax in assets: a field name may now contain `/`, `:` and `?`, and `\(`, `\)`, `\[`, `\]`, `\,` and `\\` write a parenthesis, a bracket, a comma or a backslash that is part of a field name (`$obj.Group\(s\)`). Any other escape still fails the build. In every field path, references and targets alike, `\\` is now read as one backslash, so a dot after it separates levels. The editor schema `wazuh-decoders.json` accepts the same references as the engine in the values of typed fields. |
| [#43032](https://github.com/wazuh/wazuh/issues/43032) | Changed the **Review before going on** list of `tools/migration/wazuh-migrate-identity.py`: `export`, its dry run included, now always ends it with a reminder to review the custom rules, decoders and CDB lists under the 4.x manager's `etc/rules/`, `etc/decoders/` and `etc/lists/`, and anywhere else the `<ruleset>` block of its `ossec.conf` points, back them up before removing the 4.x installation and migrate them by hand, naming the three migration guides. The tool does not read those directories and lists nothing from that block, so the item is printed on every manager and names no file. New bundles carry it and `import` repeats it; a bundle exported earlier is imported as before, without it. |
| [#42258](https://github.com/wazuh/wazuh/issues/42258) | Changed the vulnerability detection feed database (`queue/vd/feed`) to be written with zstd compression, with `librocksdb` now built with zstd. A feed stored by an earlier version is rewritten compressed after its first update. |

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|
| [#42578](https://github.com/wazuh/wazuh/issues/42578) | Fixed the vulnerability scanner discarding an operating system CVE of a Windows or macOS agent when its affected range had no lower bound: the comparison against the empty version failed and the CVE was not reported. A missing lower bound is now open, as in the package scanner, and only the upper bound is evaluated. |
| [#42486](https://github.com/wazuh/wazuh/issues/42486) | Fixed the engine keeping the old content of a KVDB that was replaced through the internal content API (`/_internal/content/upsert`): a reload of a tester session or of a route (`/_internal/tester/session/reload`, `/_internal/router/route/reload`) built it again with the copy that the build being replaced still held. The loaded copy is now dropped when the KVDB is upserted, renamed or deleted and when its namespace is deleted, so the next reload reads the stored content. Content synchronization was not affected. |
| [#42515](https://github.com/wazuh/wazuh/issues/42515) | Fixed the engine's internal API creating tester sessions and router routes under names its delete, reload and priority requests could not address: a session or a route is now named with 1 to 255 letters, digits, `_` and `-`, and those requests look a name up exactly as sent, so an entry saved under another name can be removed and a trailing `/` no longer selects a different entry. |
| [#42910](https://github.com/wazuh/wazuh/issues/42910) | Fixed the engine's `parse_file` helper into a `file` field of the schema (`file`, `threat.indicator.file`): it wrote an `ext` member the schema does not declare, so the operation failed for every path and wrote nothing. Into a field that declares every member of a file it now writes them: `path` (the whole path), `directory`, `name`, `extension` and `drive_letter`, leaving out a part the path does not have. Into any other target (a temporary field) the output keeps its names and values: `path` (the text before the last separator, the separator itself when it is the first character, the whole input without one), `name` and `ext`. In both cases `drive_letter` is now written for a path with backslashes that starts with a letter and a colon, in uppercase: `A`, `Z` and lowercase letters were not recognized, and a path that started with an uppercase letter without a colon got one. The `parse_*` helpers into a schema object field no longer parse the source text twice per event. |
| [#42496](https://github.com/wazuh/wazuh/issues/42496) | Fixed the engine's schema validation of an object written into a field that declares sub-fields (`dns`, `network`, `observer`, ...): only the value being an object was checked, so a decoder that copied, renamed, merged or parsed a whole object could emit sub-fields that are not in the schema or have the wrong type, and the indexer rejected the entire event. Each member of the object is now checked against the schema, like a sub-field written by its full path: the operation fails with a schema validation trace and leaves the event as it was, so the event the engine emits carries no member from that operation. An item written by its index (`dns.answers.0`) is checked the same way. `parse_uri` now writes `port` as a number when its target declares a numeric `port` (`url`), so that a URL with a port fits the field; into any other target the port stays a string. `flat_object` fields and `object` fields without declared sub-fields keep accepting any member. |
| [#42452](https://github.com/wazuh/wazuh/issues/42452) | Fixed the vulnerability scanner's on-demand rescan, disconnected-agent sweep and baseline scanning an agent whose packages are indexed while `wazuh-states-inventory-system` has no document for it, as after an index recovery whose re-send was refused. Without the OS major version and code name such a scan left the distribution packages not evaluated and reported their findings as solved, or matched the advisories of every release of the OS and added their findings. The agent is now skipped without counting as a failed scan, and is scanned when it synchronizes that document; an agent with OS collection disabled (`<os>no</os>`) is not scanned. A scan with packages that could not be evaluated also no longer sends their kept findings to the engine as solved nor counts them in `<m> solved`. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed the engine's IoC sync discarding the whole download of an IoC type when the indexer throttled one page (`429`, e.g. its circuit breaker with a 1 GB heap), so `url_domain` could stay unsynchronized for good. A page that fails with `429`, `502`, `503`, `504` or a transport error is now retried on the same point in time and cursor, asking for half the hits each time, after a wait that grows from about 2 s (±50 % jitter) up to 30 s, up to 5 retries and only while the point in time stays alive; each retry logs a warning (`[indexer-connector] Page … failed (status …); retrying …`, with the error after the status when there is no HTTP status). A search answer whose body cannot be used is reported as `DocumentRejected` and is not retried. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed an IoC database that exists but holds no IoC being taken as synchronized when its stored content hash still matched, which left IoC enrichment without data and without a warning. The sync now forces a full download of an empty database (`Database '…' for IOC type '…' exists but holds no IOCs; forcing a full resync`), and a type whose last download was itself empty is not downloaded again while its hash does not change. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed the engine refusing to start (`KVDB '…': already exists, cannot add again`) when an IoC database was registered in its state but its directory was missing or could not be opened. Such a database is now left registered and the next IoC sync, scheduled or manual, fills it. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed repeated IoC sync failures being reported only as a warning every cycle: after three consecutive cycles that leave an IoC type without fresh data the sync logs one error naming the type and whether IoC detection still uses the previous version or has no data, or, when the whole cycle failed before reaching the types, one error naming the types that reach three failures; a successful cycle resets the count. The IoC download now pages by `_shard_doc` and `document.id` instead of `_id`, so the indexer no longer builds `_id` fielddata for it. |
| [#42569](https://github.com/wazuh/wazuh/issues/42569) | Fixed the engine building a `map` or `check` list value such as `$source.bytes + $destination.bytes` as the first reference alone, dropping the rest without an error. A value that starts with `$` must now be one reference, followed by whitespace at most; otherwise the asset fails to build with the field, the value and the position of the first unexpected character. Content that relied on the dropped text must be corrected before it is loaded. |
| [#42514](https://github.com/wazuh/wazuh/issues/42514) | Fixed remoted not rebuilding a group's `merged.mg` when a group file was rewritten within the second of a version that a scan of the shared files had already merged, for example by two `PUT /groups/{group_id}/configuration` calls less than a second apart: the agents of the group kept the earlier configuration until a later change that the scan could detect or a restart of remoted. A file now counts as changed when its modification time (to the nanosecond), size or inode differs from the previous scan, instead of its modification time in whole seconds. The same comparison decides when a shared file rejected as invalid is checked again. |
| [#42485](https://github.com/wazuh/wazuh/issues/42485) | Fixed the engine `in_cidr` helper accepting strings that are not IPv4 addresses: an octet above 255 could wrap into the network, and a sign, leading whitespace or leading zeros were read as part of the address. The target and the network argument must now be strict dotted quads. |
| [#42561](https://github.com/wazuh/wazuh/issues/42561) | Fixed `PUT /groups/{group_id}/configuration` reporting an XML syntax error (`1113`) one line below the line that holds it, and at a line the uploaded `agent.conf` does not have when the file ends before its elements are closed. The error now gives the line and column of the text as uploaded: escapes such as `\<` or `&lt;` earlier on the line, and a leading XML declaration, no longer shift them, and an unclosed file is reported at the end of its last line. The parser's reason is unchanged. |
| [#43078](https://github.com/wazuh/wazuh/issues/43078) | Fixed the engine accepting a `check` conditional expression of any nesting depth. An expression with more than 256 operators one inside another now makes the asset fail to build with `Expression nesting depth exceeds the limit (256)`, the limit that already applies to JSON, XML and key-value parsing and to definitions. The depth is counted after the asset's definitions are replaced, and each operator of an `AND` or `OR` chain counts as one level. An asset over the limit that is already stored leaves the routes and tester sessions of its namespace `DISABLED` when the engine starts. In a synchronized space such as `custom`, each attempt to build the over-limit policy logs the asset and the reason at `ERROR` (`[CM::Sync] Failed to sync namespace in route for space …`), and the space loads by itself once the asset is corrected in the indexer; in any other namespace, reloading one of them (`/_internal/router/route/reload`, `/_internal/tester/session/reload`) returns the reason. |
| [#42466](https://github.com/wazuh/wazuh/issues/42466) | Fixed a cluster worker keeping the directories of a deleted group that had subdirectories, which also kept the group in the worker's wazuh-db. The worker now removes every directory the deletion leaves empty under `shared/`, not only the one that held each removed file. Directories left by an earlier version are not removed and have to be deleted by hand on the worker. |
| [#43027](https://github.com/wazuh/wazuh/issues/43027) | Fixed remoted advertising the hash of a group's shared configuration (`merged.mg`) that had already been replaced. When the file was replaced while its hash was being computed, as happens on cluster workers and with `remoted.disk_storage=1`, the agents of that group stayed on their previous configuration, or downloaded the new one and discarded it on every keepalive, until the file changed again or the manager was restarted. |

### Agent

#### Added

| Issue | Comment |
|-------|---------|

#### Changed

| Issue | Comment |
|-------|---------|
| [#43098](https://github.com/wazuh/wazuh/issues/43098) | Reduced the agent `.deb` size by shipping only the Debian, Ubuntu, generic and application SCA policies. |

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|
| [#42783](https://github.com/wazuh/wazuh/issues/42783) | Fixed Logcollector on Windows sending a whole file again after a file check could not open it, for example while its read permission was removed. The agent now keeps the read position of a file that still exists and resumes from it when the file can be opened again. |
| [#42179](https://github.com/wazuh/wazuh/issues/42179) | Fixed SCA dropping a rule it cannot evaluate, such as a registry (`r:`) rule on Linux or macOS or a rule with an unknown type, and evaluating the check over its other rules only, which could report it as passed. The rule is now kept in the check and in the stored `rules`, and the check is reported as not applicable with the reason unless its other rules settle the result. Policy requirements with such a rule no longer let the policy run as if they were met, and rules negated with `NOT ` are accepted again, as in 4.x. |
| [#42681](https://github.com/wazuh/wazuh/issues/42681) | Fixed the agent logging that it keeps retrying when the manager refuses the signature of its enrollment token, although the token enrollment stops there. |
| [#42511](https://github.com/wazuh/wazuh/issues/42511) | Fixed FIM skipping new files for a whole scan cycle when the file database was full at `file_limit` and the same scan freed room by removing stale entries, such as deleted files or a directory dropped from the configuration. |
| [#42513](https://github.com/wazuh/wazuh/issues/42513) | Fixed agents never applying group files over 64 MiB in total: the limit is now 1 GiB, set by `agent.https_config_max_download_bytes`, and the agent logs a warning when it is exceeded. |
| [#42604](https://github.com/wazuh/wazuh/issues/42604) | Fixed the SCA integrity recovery dropping a check with a `mitre` key that is not an object and repeating the full resend at every `integrity_interval`. |
| [#42604](https://github.com/wazuh/wazuh/issues/42604) | Fixed SCA keeping the metadata of a check, such as `compliance` or `mitre`, after it was removed from the policy file. |
| [#42604](https://github.com/wazuh/wazuh/issues/42604) | Fixed SCA logging the same rule parse errors at every scan. They are now logged as errors only when they are new. |
| [#42522](https://github.com/wazuh/wazuh/issues/42522) | Fixed SCA stopping for good when none of its policy files loads at a scan. |
| [#42937](https://github.com/wazuh/wazuh/issues/42937) | Fixed macOS unified log collection stopping until the agent restarted when the `log` process reported an error and stopped twice in a row. It is now started again every 10 minutes. |
| [#42945](https://github.com/wazuh/wazuh/issues/42945) | Fixed Logcollector on Windows replacing the non-ASCII characters of the events read with the `eventlog` format with `?` or `�`. The events are now sent in UTF-8, as they were logged. |
| [#42885](https://github.com/wazuh/wazuh/issues/42885) | Fixed `ignore_binaries` on Windows keeping a file that is neither ASCII nor UTF-8 when its lines end with LF, and logging the `(1116)` error for it at every file check. Also fixed it excluding, on every OS, a short UTF-8 file that ends with a multi-byte character. |
| [#41722](https://github.com/wazuh/wazuh/issues/41722) | Fixed `<stats_report>yes</stats_report>` and `<config_report>yes</config_report>` being silently ignored. |

## Prior versions

- [v5.0.1](https://github.com/wazuh/wazuh/blob/v5.0.1/CHANGELOG.md)
- [v5.0.0](https://github.com/wazuh/wazuh/blob/v5.0.0/CHANGELOG.md)
