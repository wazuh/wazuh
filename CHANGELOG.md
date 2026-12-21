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
