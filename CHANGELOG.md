## [v5.0.4]

### Manager

#### Added

| Issue | Comment |
|-------|---------|

#### Changed

| Issue | Comment |
|-------|---------|
| [#42569](https://github.com/wazuh/wazuh/issues/42569) | Changed the engine's `$reference` syntax in assets: a field name may now contain `/`, `:` and `?`, and `\(`, `\)`, `\[`, `\]`, `\,` and `\\` write a parenthesis, a bracket, a comma or a backslash that is part of a field name (`$obj.Group\(s\)`). Any other escape still fails the build. In every field path, references and targets alike, `\\` is now read as one backslash, so a dot after it separates levels. The editor schema `wazuh-decoders.json` accepts the same references as the engine in the values of typed fields. |

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|
| [#42496](https://github.com/wazuh/wazuh/issues/42496) | Fixed the engine's schema validation of an object written into a field that declares sub-fields (`dns`, `network`, `observer`, ...): only the value being an object was checked, so a decoder that copied, renamed, merged or parsed a whole object could emit sub-fields that are not in the schema or have the wrong type, and the indexer rejected the entire event. Each member of the object is now checked against the schema, like a sub-field written by its full path: the operation fails with a schema validation trace and leaves the event as it was, so the event the engine emits carries no member from that operation. An item written by its index (`dns.answers.0`) is checked the same way. `parse_uri` now writes `port` as a number when its target declares a numeric `port` (`url`), so that a URL with a port fits the field; into any other target the port stays a string. `flat_object` fields and `object` fields without declared sub-fields keep accepting any member. |
| [#42452](https://github.com/wazuh/wazuh/issues/42452) | Fixed the vulnerability scanner's on-demand rescan, disconnected-agent sweep and baseline scanning an agent whose packages are indexed while `wazuh-states-inventory-system` has no document for it, as after an index recovery whose re-send was refused. Without the OS major version and code name such a scan left the distribution packages not evaluated and reported their findings as solved, or matched the advisories of every release of the OS and added their findings. The agent is now skipped without counting as a failed scan, and is scanned when it synchronizes that document; an agent with OS collection disabled (`<os>no</os>`) is not scanned. A scan with packages that could not be evaluated also no longer sends their kept findings to the engine as solved nor counts them in `<m> solved`. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed the engine's IoC sync discarding the whole download of an IoC type when the indexer throttled one page (`429`, e.g. its circuit breaker with a 1 GB heap), so `url_domain` could stay unsynchronized for good. A page that fails with `429`, `502`, `503`, `504` or a transport error is now retried on the same point in time and cursor, asking for half the hits each time, after a wait that grows from about 2 s (±50 % jitter) up to 30 s, up to 5 retries and only while the point in time stays alive; each retry logs a warning (`[indexer-connector] Page … failed (status …); retrying …`, with the error after the status when there is no HTTP status). A search answer whose body cannot be used is reported as `DocumentRejected` and is not retried. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed an IoC database that exists but holds no IoC being taken as synchronized when its stored content hash still matched, which left IoC enrichment without data and without a warning. The sync now forces a full download of an empty database (`Database '…' for IOC type '…' exists but holds no IOCs; forcing a full resync`), and a type whose last download was itself empty is not downloaded again while its hash does not change. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed the engine refusing to start (`KVDB '…': already exists, cannot add again`) when an IoC database was registered in its state but its directory was missing or could not be opened. Such a database is now left registered and the next IoC sync, scheduled or manual, fills it. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed repeated IoC sync failures being reported only as a warning every cycle: after three consecutive cycles that leave an IoC type without fresh data the sync logs one error naming the type and whether IoC detection still uses the previous version or has no data, or, when the whole cycle failed before reaching the types, one error naming the types that reach three failures; a successful cycle resets the count. The IoC download now pages by `_shard_doc` and `document.id` instead of `_id`, so the indexer no longer builds `_id` fielddata for it. |
| [#42569](https://github.com/wazuh/wazuh/issues/42569) | Fixed the engine building a `map` or `check` list value such as `$source.bytes + $destination.bytes` as the first reference alone, dropping the rest without an error. A value that starts with `$` must now be one reference, followed by whitespace at most; otherwise the asset fails to build with the field, the value and the position of the first unexpected character. Content that relied on the dropped text must be corrected before it is loaded. |
| [#42514](https://github.com/wazuh/wazuh/issues/42514) | Fixed remoted not rebuilding a group's `merged.mg` when a group file was rewritten within the second of a version that a scan of the shared files had already merged, for example by two `PUT /groups/{group_id}/configuration` calls less than a second apart: the agents of the group kept the earlier configuration until a later change that the scan could detect or a restart of remoted. A file now counts as changed when its modification time (to the nanosecond), size or inode differs from the previous scan, instead of its modification time in whole seconds. The same comparison decides when a shared file rejected as invalid is checked again. |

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
| [#34645](https://github.com/wazuh/wazuh/issues/34645) | Fixed the "Ensure 'Enable Structured Exception Handling Overwrite Protection (SEHOP)' is set to 'Enabled'" check of the Windows Server 2012 R2 and 2019 SCA policies reporting compliant hosts as Failed. The check now expects `DisableExceptionChainValidation` set to `0`, which enables SEHOP, as the other Windows policies do. |
| [#28573](https://github.com/wazuh/wazuh/issues/28573) | Fixed the "Ensure 'Apply UAC restrictions to local accounts on network logons' is set to 'Enabled'" check of the Windows Server 2012 R2 and 2019 SCA policies reporting compliant hosts as Failed. The check now expects `LocalAccountTokenFilterPolicy` set to `0`, as the other Windows policies do. |
| [#32321](https://github.com/wazuh/wazuh/issues/32321) | Fixed the "Ensure 'Microsoft network client: Send unencrypted password to third-party SMB servers' is set to 'Disabled'" check of the Windows Server 2016 SCA policy reporting compliant hosts as Failed. The check now expects `EnablePlainTextPassword` set to `0`, as the other Windows policies do. |
| [#31426](https://github.com/wazuh/wazuh/issues/31426) | Fixed the Microsoft Defender real-time protection checks of the Windows SCA policies reading `Windows Defender\Real-TimeProtection`, a key that does not exist, instead of `Windows Defender\Real-Time Protection`. |
| [#38717](https://github.com/wazuh/wazuh/issues/38717) | Fixed the App Installer checks of the Windows Server 2019 and 2022 SCA policies reading their value under `Windows\PreviewBuilds` instead of `Windows\AppInstaller`, and the rules of the 2019, 2022 and 2025 policies written as `->Value` without the space SCA needs to split the value name, so they never matched. |
| [#42420](https://github.com/wazuh/wazuh/issues/42420) | Fixed the "Configure 'Interactive logon: Message text for users attempting to log on'" check of the Windows Server 2012, 2012 R2 and 2019 SCA policies and the EMET "Default Action and Mitigation Settings" check of the 2012 and 2012 R2 policies always failing. Their rules were written with `->` and no space before it, so SCA read a key or value name that does not exist. |
| [#28522](https://github.com/wazuh/wazuh/issues/28522) | Fixed the "Microsoft network server" and "Named Pipes that can be accessed anonymously" checks of the Windows Server 2012 and 2016 SCA policies reading the SMB client or LSA key instead of `LanManServer\Parameters`, and the Internet Connection Sharing and Print Spooler checks of those policies expecting the values that turn the setting on. |
| [#28580](https://github.com/wazuh/wazuh/issues/28580) | Fixed the printer RPC checks of the Windows 10, Server 2016, 2019 and 2022 SCA policies reading `Windows NT\Printers` instead of `Windows NT\Printers\RPC`, and expecting values that do not match the setting each check names. |
| [#24247](https://github.com/wazuh/wazuh/issues/24247) | Fixed the "Ensure 'Join Microsoft MAPS' is set to 'Disabled'" check of the Windows Server 2022 SCA policy reporting hosts that joined MAPS as Passed, and the same check of the Windows 10, 11, Server 2012 R2, 2019 and 2022 policies reporting hosts with `SpynetReporting` set to `0` as Failed. |
| [#24247](https://github.com/wazuh/wazuh/issues/24247) | Fixed the "Ensure 'Turn off Microsoft Defender AntiVirus' is set to 'Disabled'" check of the Windows Server 2012 and 2022 SCA policies reading a registry key that does not exist. |

## Prior versions

- [v5.0.1](https://github.com/wazuh/wazuh/blob/v5.0.1/CHANGELOG.md)
- [v5.0.0](https://github.com/wazuh/wazuh/blob/v5.0.0/CHANGELOG.md)
