## [v5.0.4]

### Manager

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
| [#42452](https://github.com/wazuh/wazuh/issues/42452) | Fixed the vulnerability scanner's on-demand rescan, disconnected-agent sweep and baseline scanning an agent whose packages are indexed while `wazuh-states-inventory-system` has no document for it, as after an index recovery whose re-send was refused. Without the OS major version and code name such a scan left the distribution packages not evaluated and reported their findings as solved, or matched the advisories of every release of the OS and added their findings. The agent is now skipped without counting as a failed scan, and is scanned when it synchronizes that document; an agent with OS collection disabled (`<os>no</os>`) is not scanned. A scan with packages that could not be evaluated also no longer sends their kept findings to the engine as solved nor counts them in `<m> solved`. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed the engine's IoC sync discarding the whole download of an IoC type when the indexer throttled one page (`429`, e.g. its circuit breaker with a 1 GB heap), so `url_domain` could stay unsynchronized for good. A page that fails with `429`, `502`, `503`, `504` or a transport error is now retried on the same point in time and cursor, asking for half the hits each time, after a wait that grows from about 2 s (±50 % jitter) up to 30 s, up to 5 retries and only while the point in time stays alive; each retry logs a warning (`[indexer-connector] Page … failed (status …); retrying …`, with the error after the status when there is no HTTP status). A search answer whose body cannot be used is reported as `DocumentRejected` and is not retried. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed an IoC database that exists but holds no IoC being taken as synchronized when its stored content hash still matched, which left IoC enrichment without data and without a warning. The sync now forces a full download of an empty database (`Database '…' for IOC type '…' exists but holds no IOCs; forcing a full resync`), and a type whose last download was itself empty is not downloaded again while its hash does not change. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed the engine refusing to start (`KVDB '…': already exists, cannot add again`) when an IoC database was registered in its state but its directory was missing or could not be opened. Such a database is now left registered and the next IoC sync, scheduled or manual, fills it. |
| [#42046](https://github.com/wazuh/wazuh/issues/42046) | Fixed repeated IoC sync failures being reported only as a warning every cycle: after three consecutive cycles that leave an IoC type without fresh data the sync logs one error naming the type and whether IoC detection still uses the previous version or has no data, or, when the whole cycle failed before reaching the types, one error naming the types that reach three failures; a successful cycle resets the count. The IoC download now pages by `_shard_doc` and `document.id` instead of `_id`, so the indexer no longer builds `_id` fielddata for it. |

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

- [v5.0.1](https://github.com/wazuh/wazuh/blob/v5.0.1/CHANGELOG.md)
- [v5.0.0](https://github.com/wazuh/wazuh/blob/v5.0.0/CHANGELOG.md)
