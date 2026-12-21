## [v5.0.1]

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
| [#42625](https://github.com/wazuh/wazuh/issues/42625) | Fixed a `wazuh-manager-remoted` thread using a full CPU core after `client.keys`, the enrollment token store or `authd.pass` was replaced: renewing the watch on the file queued an event that renewed it again, and the loop lasted until the manager restarted or the file was replaced again. |
| [#40190](https://github.com/wazuh/wazuh/issues/40190) | Fixed the engine dropping `date` and `ip` values that the index mapping stores: a date with a numeric UTC offset (`2024-01-01T00:00:00+02:00`) or without a time (`2024-01-01`), and an IPv6 address with a zone id (`fe80::1%eth0`), left the field unset. Both are now accepted; the `ip` parser used in decoders still rejects a zone id. |
| [#40436](https://github.com/wazuh/wazuh/issues/40436) | Fixed `wazuh-manager-control enable debug` not reaching the engine: `wazuh-manager-analysisd` was started without the debug option the other daemons receive, so it kept its log level after the restart. |
| [#40020](https://github.com/wazuh/wazuh/issues/40020) | Fixed the engine raising an unhandled error on an event whose key-value data has a key with a `~` not followed by `0` or `1` (`a~2=1`): the `kv` parser and the `parse_kv` helper built an invalid JSON Pointer from it. Such a key now fails the parse like any other invalid input, and a `dsv` or `csv` output name with that escape is refused when the asset is built. |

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
