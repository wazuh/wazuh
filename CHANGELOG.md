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
| [#42496](https://github.com/wazuh/wazuh/issues/42496) | Fixed the engine's schema validation of an object written into a field that declares sub-fields (`dns`, `network`, `observer`, ...): only the value being an object was checked, so a decoder that copied, renamed, merged or parsed a whole object could emit sub-fields that are not in the schema or have the wrong type, and the indexer rejected the entire event. Each member of the object is now checked against the schema, like a sub-field written by its full path: the operation fails with a schema validation trace and leaves the event as it was, so the event the engine emits carries no member from that operation. An item written by its index (`dns.answers.0`) is checked the same way. `parse_uri` now writes `port` as a number when its target declares a numeric `port` (`url`), so that a URL with a port fits the field; into any other target the port stays a string. `flat_object` fields and `object` fields without declared sub-fields keep accepting any member. |
| [#42452](https://github.com/wazuh/wazuh/issues/42452) | Fixed the vulnerability scanner's on-demand rescan, disconnected-agent sweep and baseline scanning an agent whose packages are indexed while `wazuh-states-inventory-system` has no document for it, as after an index recovery whose re-send was refused. Without the OS major version and code name such a scan left the distribution packages not evaluated and reported their findings as solved, or matched the advisories of every release of the OS and added their findings. The agent is now skipped without counting as a failed scan, and is scanned when it synchronizes that document; an agent with OS collection disabled (`<os>no</os>`) is not scanned. A scan with packages that could not be evaluated also no longer sends their kept findings to the engine as solved nor counts them in `<m> solved`. |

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
