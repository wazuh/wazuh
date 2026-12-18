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
| [#42452](https://github.com/wazuh/wazuh/issues/42452) | Fixed the vulnerability scanner's on-demand rescan, disconnected-agent sweep and baseline scanning an agent whose packages are indexed while `wazuh-states-inventory-system` has no document for it, as after an index recovery whose re-send was refused. Without the OS major version and code name such a scan left the distribution packages not evaluated and reported their findings as solved, or matched the advisories of every release of the OS and added their findings. The agent is now skipped without counting as a failed scan, and is scanned when it synchronizes that document; an agent with OS collection disabled (`<os>no</os>`) is not scanned. A scan with packages that could not be evaluated also no longer sends their kept findings to the engine as solved nor counts them in `<m> solved`. |
| [#42569](https://github.com/wazuh/wazuh/issues/42569) | Fixed the engine building a `map` or `check` list value such as `$source.bytes + $destination.bytes` as the first reference alone, dropping the rest without an error. A value that starts with `$` must now be one reference, followed by whitespace at most; otherwise the asset fails to build with the field, the value and the position of the first unexpected character. Content that relied on the dropped text must be corrected before it is loaded. |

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
