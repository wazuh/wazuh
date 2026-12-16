# Logcollector Configuration Reference

Complete configuration reference for the Logcollector module.

The Logcollector module collects logs from monitored endpoints and forwards them to the Wazuh server for analysis. It supports multiple log sources including plain text files, JSON logs, Windows Event Logs, macOS Unified Logging System, and systemd journal.

For module overview and architecture, see [Logcollector Module](README.md).

---

**Configuration file:** `/var/ossec/etc/ossec.conf`

**XML Sections:** `<localfile>`, `<socket>`

**Module:** Agent-only

**Internal Options:** `logcollector.*`

---

## Configuration Options

The Logcollector module uses two main XML sections:

- **`<localfile>`** - Configures file-based log collection
- **`<socket>`** - Defines a Unix socket that `<localfile>` entries can forward their events to

---

## `<localfile>` Section

The `<localfile>` section configures file-based log collection. Multiple `<localfile>` blocks can be defined to monitor different log sources.

### location

Specifies the path to the log file or log source to monitor.

- **Default value:** None (required, except with `command` and `full_command`, which use [`command`](#command), and with `macos` and `journald`, where a missing or different value is replaced by the format name with a warning)
- **Allowed values:**
  - Static file paths (e.g., `/var/log/syslog`)
  - Date-based patterns using `strftime` format (e.g., `/var/log/app-%y-%m-%d.log`)
  - Wildcard patterns (e.g., `/var/log/app*.log`)
  - Windows environment variables (Windows only, e.g., `%WINDIR%\Logs\file.log`)
  - Special values: `macos` (macOS ULS), `journald` (systemd journal)
  - Windows Event channels (e.g., `Application`, `Security`, `System`)
- **Note:** For Windows Event channels, the value depends on the `log_format` setting

### log_format

Defines the format of the log source to determine how logs are read and parsed.

- **Default value:** None (required)
- **Allowed values:**
  - `syslog` - Plain text log files (one event per line)
  - `json` - JSON-formatted log files (one JSON object per line)
  - `eventchannel` - Windows Event Channel (Windows Vista and later)
  - `eventlog` - Windows Event Log (all Windows versions)
  - `macos` - macOS Unified Logging System
  - `journald` - Linux systemd journal
  - `command` - Output from a command, one event per output line. An empty line still produces an event that carries only the `wazuh: output: '<alias>': ` header
  - `full_command` - Output from a command as a single event, read in one block of up to the maximum event size. It does not keep empty lines: carriage returns are removed and line breaks are collapsed in pairs, so a single blank line is dropped and a run of several leaves some behind. A last line with no trailing newline is dropped
  - `audit` - Linux audit logs
  - `nmapg` - NMAP grepable output
  - `mysql_log` - MySQL logs
  - `postgresql_log` - PostgreSQL logs
  - `djb-multilog` - DJB multilog format
  - `multi-line: N` - Multi-line log entries of exactly `N` lines (for example, `multi-line: 3`)
  - `multi-line-regex` - Multi-line log entries delimited by `multiline_regex`
  - `generic`, `snort-fast`, `apache`, `iis`, `squid`, `syslog-pipe` - Read exactly like `syslog`, one event per line. They are kept for compatibility and select no other parsing
  - `snort-full` - Snort full alert files: the lines of each alert (header, classification, optional AppID line and date line) are joined into one event
  - `mssql_log` - Microsoft SQL Server error logs: a line starting with a `YYYY-MM-DD hh:mm:ss` timestamp starts a new event, and the following lines without one are appended to it
  - `wazuhalert` - Wazuh alert logs in the plain-text `alerts.log` format: each alert is rewritten as a single `wazuh: Alert Level: ...; Rule: ...` event. Linux and macOS only; on Windows it is read like `syslog`
- **Note:** The format determines which collector is used to read the log source. Any other value is a configuration error

### query

XPath or predicate query to filter events (Windows Event Channel and macOS ULS only).

- **Default value:** None (optional)
- **Allowed values:**
  - **Windows Event Channel:** XPath query or simple Event ID filter (e.g., `Event/System[EventID=7040]`)
  - **macOS ULS:** Predicate expression using `process`, `sender`, `subsystem`, `category` and `eventMessage` fields
- **Note:** For Windows, supports both simple queries and full QueryList XML format. For macOS, accepts `type` and `level` attributes

#### Windows Event Channel Query Attributes

None (query value is the XPath expression itself)

#### macOS ULS Query Attributes

- **`type`** - Types of log entries to collect
  - **Allowed values:** Comma-separated list: `activity`, `log`, `trace`
  - **Example:** `<query type="log,trace" level="info">process == "sshd"</query>`

- **`level`** - Minimum log level to collect
  - **Allowed values:** `default`, `info`, `debug`
  - **Example:** `<query type="log" level="info">subsystem == "com.apple.securityd"</query>`

### filter

Filter journal entries by field (journald only).

- **Default value:** None (optional)
- **Allowed values:** Journal field name with PCRE2 regex pattern
- **Format:** `<filter field="FIELD_NAME">^regex_pattern$</filter>`
- **Attributes:**
  - `field` (required) - the journal field the expression is matched against
  - `ignore_if_missing` - `yes` or `no` (default). By default an entry that lacks the field does not match; with `yes` the filter is skipped for that entry. Any other value logs a warning and keeps `no`
- **Note:** Several `<filter>` elements in one block must all match (logical AND); several `journald` blocks are combined with OR (see [journald](collectors.md#journald--systemd-journal)). Use anchors (`^`, `$`) for exact matching. A filter with no `field`, an empty expression or an expression that does not compile logs a warning and the whole `<localfile>` block is ignored. Ignored with a warning for any `log_format` other than `journald`
- **Example:** `<filter field="SYSLOG_IDENTIFIER">^sshd$</filter>`

### only-future-events

Collect only events generated after the agent starts.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Attributes:** `max-size` (files only) - largest backlog read when a file resumes from its saved bookmark: after a restart when set to `no`, and when a file this run already opened is reopened (for example after [`age`](#age)) or a file is first opened while the agent runs (with `yes` or absent, counting only what was written since the agent started), with or without the element. Default `10M`, also when the element is absent; maximum `2G` (just under `2G` on Windows and 32-bit agents); takes bytes or a `K`, `M` or `G` suffix, optionally followed by `i`, then `B` (`MiB` is `M`); surrounding whitespace is ignored; anything else after the number, such as `1.5M`, `1 M` or `50Megabytes`, is invalid. `0` or an invalid value logs a warning and keeps the default
- **Note:** When set to `yes`, ignores historical events. When set to `no`, a file resumes from its saved bookmark, or skips to its end if it grew by more than `max-size` meanwhile; a file whose content changed (for example, rotated) is read from the start, and a file with no bookmark starts at its end; a Windows Event Channel processes all available events from the channel. A file whose reader was delayed by a full output queue when the agent stopped (see [`logcollector.queue_size`](#logcollectorqueue_size)) also resumes from its saved bookmark when set to `yes`, under the same rules as `no`, so the lines it had not read yet are not skipped. If more than `max-size` of them are waiting, the file skips to its end and `ossec.log` reports `File '<file>' still had <n> byte(s) waiting from the last run, more than the <limit> (<size> byte(s)). They will not be collected.`, where `<limit>` is `default limit` when the limit is the 10M default and `only-future-events max-size` otherwise. A file that grew by more than `max-size` since it was last read, when it resumes after a restart with `no` or is reopened while the agent runs, also skips to its end, and reports `File '<file>' grew <n> byte(s) since it was last read, more than the <limit> (<size> byte(s)). They will not be collected.` When set to `yes` (or absent), a file first opened while the agent runs whose bookmark comes from the last run, for example one that got no [`logcollector.max_files`](#logcollectormax_files) slot at startup, skips what was written to it while the agent was stopped, as it would have at startup, and reads what was written to it since the agent started, up to `max-size`. The skip reports `File '<file>' was first opened after startup: <n> byte(s) written to it while the agent was stopped will not be collected.` If its content no longer matches that bookmark (for example, it was rotated), it is read from its start instead. On Windows, a file that still exists but could not be opened at a file check keeps its bookmark, and resumes from it under the same rules when it can be opened again while the agent keeps running. A file that was replaced while the agent was stopped is read from its start, and reports `File '<file>' was replaced while the agent was stopped, with lines from the last run still waiting in it. They will not be collected.` A file that is now shorter than the position saved reports `File '<file>' could not be read up to the position saved by the last run (it was truncated or replaced while the agent was stopped), and lines were still waiting in it. They will not be collected.`
- **Example:** `<only-future-events max-size="50M">no</only-future-events>`

### target

Sends the events of this `<localfile>` to one or more outputs instead of the manager.

- **Default value:** `agent` (events are sent to the manager)
- **Allowed values:** Comma-separated list of `agent` and the `name` of `<socket>` sections defined in the same configuration
- **Note:** A file path is not accepted. A name that matches no `<socket>` makes `wazuh-logcollector` exit right after it starts (`CRITICAL: Socket '<name>' for '<location>' is not defined.`), so no log is collected. In a centralized `agent.conf` (with `logcollector.remote_commands=0`, the default), an undefined name is logged and removed from the list instead, and a `<localfile>` left with no target is ignored. On Windows there is no socket output: every target delivers to the manager, so `agent` together with a socket name sends each event twice

### out_format

Rewrites each event before it is sent to a target.

- **Default value:** None (the event is sent as read)
- **Allowed values:** Text with these placeholders: `$(log)` (or `$(output)`) the event, `$(json_escaped_log)` the
  event escaped for a JSON string, `$(base64_log)` the event in Base64, `$(location)` (or `$(command)`) the source,
  `$(hostname)` the host name, `$(host_ip)` the host address (see
  [`logcollector.ip_update_interval`](#logcollectorip_update_interval)), and `$(timestamp)` the current local time as
  `%b %e %T`, or `$(timestamp <strftime format>)`. An unknown placeholder is dropped and logged at debug level
- **Attributes:** `target` (optional) - the [`target`](#target) this format applies to. Without it, the format
  applies to every target of the block that has no format of its own. A `target` that names none of the block's
  targets is logged as a warning (`Log target '<target>' not found for the output format of localfile '<location>'.`)
- **Example:** `<out_format target="custom">$(timestamp) $(hostname) app: $(log)</out_format>`

### ignore_binaries

Ignore files whose content is not text.

- **Default value:** `no`
- **Allowed values:** `yes`, `no`
- **Note:** When `yes`, a file whose content is not text (ASCII or UTF-8) is left out of the collection. A static
  path stays out until logcollector restarts; a file a wildcard matches is examined again at every file check
  ([`logcollector.vcheck_files`](#logcollectorvcheck_files)). On Windows a UCS-2 file is read as UCS-2 instead.
  Ignored with a warning for `journald` and `macos`

### label

Adds a custom field to each event read from a `json` log.

- **Default value:** None (optional)
- **Allowed values:** A string. A value that is a JSON array, starting with `[` and with nothing after the closing `]` (no surrounding whitespace), is added as an array instead
- **Attributes:** `key` (required) - name of the field to add. A `<label>` with no `key`, or an empty one, is a configuration error. Do not use a key starting with `_`: it is reserved (see **Errors**)
- **Format:** `<label key="key_name">value</label>`, directly under `<localfile>`. Repeat the element to add more fields
- **Note:**
  - **Errors:** There is no `<labels>` wrapper. One is rejected with `(1230): Invalid element in the configuration: 'labels'.`: in `ossec.conf` the agent does not start; in a group's `agent.conf` the agent rejects the whole downloaded configuration and keeps the one it had, so none of that update applies, including unrelated sections, and an agent still waiting for its first configuration from the manager keeps its modules on hold. Run `verify-agent-conf` on the manager before distributing a group's `agent.conf` to catch it. A key starting with `_` is skipped by the agent with `WARNING: Labels starting with "_"  are reserved for internal use. Skipping label '<key>'.`, logged once per such label each time the configuration is read, and the rest of the `<localfile>` block loads as usual. In a group's `agent.conf` the manager refuses it instead: `verify-agent-conf` logs the same warning and fails with `(1235): Invalid value for element 'label': keys starting with _ are reserved for internal use.`, and uploading the group configuration through the API answers `1114` and stores nothing. Do not place such a file in a group directory by hand either: agents older than this release never finish reading it and fill `ossec.log` with that warning
  - **Formats:** Labels are only added to `json` events. Other formats keep them in the configuration (the agent's reported localfile configuration lists them, always as strings) but add nothing to the events, and only `journald` and `macos` log a warning
  - **Merging:** A label never overwrites a field that is already in the event, whether the event carried it or an earlier label added it. Field names are compared without regard to case: `Host` is dropped when the event has `host`, and `App.env` goes into an existing `app` object. A key with a dot (`app.env`) is added as a nested object inside `app`, and dropped when `app` already exists and is not an object. Empty parts in a dotted key are not validated: `app.` or `.env` load without error and add a field with an empty name, so avoid them
  - **Repeated and overlapping keys:** A repeated key keeps its last value, at the position of its first occurrence, and labels are added in that order. Keys are only treated as repeated when they match exactly, including case: `Env` followed by `env` are kept as two labels, and since the event compares field names without regard to case, the first one (`Env`) is added and the second is dropped. Do not combine a key with dotted keys under it (`app` and `app.env`): whichever is added first wins and the other is dropped
- **Example:** `<label key="environment">production</label>`

### age

Skips files that have not been modified for longer than this.

- **Default value:** None (reads all files)
- **Allowed values:** Time interval (e.g., `1d`, `12h`, `30m`)
- **Note:** Checked on every read pass against the file's modification time, for a static path as well as for the
  files a wildcard matches: a file older than `age` is not read (logged at debug level as `Ignoring file '<file>' due
  to modification time`) while it stays that old. Ignored with a warning for `journald` and `macos`. With
  `multi-line-regex`, an `age` not longer than the `multiline_regex` timeout is discarded with a warning

### exclude

Excludes files matching a pattern when using wildcards.

- **Default value:** None (optional)
- **Allowed values:** Wildcard pattern (`*`, `?`, `[...]`) matched against the full path of each file, for example `/var/log/app/*.old`. `strftime` tokens such as `%Y` are expanded once, when the configuration is loaded
- **Note:** This is not a regular expression: `\.old$` matches no file. Applies only to a `location` with wildcards. On Windows, only `*` is a wildcard, and only in the file name; the path must use `\` as separator, a pattern written with `/` excludes nothing

### alias

Name shown instead of the command in events from `command` and `full_command` sources.

- **Default value:** The command itself
- **Allowed values:** Any string
- **Note:** Replaces the command in the `wazuh: output: '<alias>':` header of each event and in the event location
- **Example:** `<alias>disk usage</alias>`

### ignore

Drops events that match an expression.

- **Default value:** None (optional)
- **Allowed values:** Regular expression. The `type` attribute selects its syntax: `pcre2` (default), `osregex` or `osmatch`
- **Note:** Repeat the tag to add expressions; an event that matches any of them is dropped. The expression is tested against the text as read, before labels or reformatting: each line for files (the raw JSON line for `json`, the `@`-timestamped line for `djb-multilog`), the whole event for `multi-line: N` and `multi-line-regex`, each output line with its `wazuh: output: '<alias>':` header in front for `command`, and the whole output with that header for `full_command`. Not applied to `eventchannel` or `eventlog`; ignored with a warning for `journald`
- **Example:** `<ignore type="osmatch">DEBUG</ignore>`

### restrict

Keeps only events that match an expression.

- **Default value:** None (optional)
- **Allowed values:** Regular expression. The `type` attribute selects its syntax: `pcre2` (default), `osregex` or `osmatch`
- **Note:** Repeat the tag to add expressions; an event must match all of them to be kept. Tested against the same text as `ignore`, with the same format limits
- **Example:** `<restrict>sshd|sudo</restrict>`

### multiline_regex

PCRE2 expression that splits a `multi-line-regex` source into events.

- **Default value:** None (required with `multi-line-regex`, ignored with a warning for any other `log_format`)
- **Allowed values:** PCRE2 regular expression
- **Attributes:**
  - `match` - `start` (default): a matching line starts a new event; `end`: a matching line ends the current event; `all`: the event ends once the lines read so far match
  - `replace` - what replaces the line breaks inside an event: `no-replace` (default, keeps them), `none` (removes them), `wspace` (a space) or `tab` (a tab)
  - `timeout` - seconds to wait for more lines before sending an incomplete event. Default `5`, allowed `1` to `120`
- **Example:** `<multiline_regex replace="wspace">^\d{4}-\d{2}-\d{2} </multiline_regex>`

### command

Command whose output is collected (`command` and `full_command` only).

- **Default value:** None (required with `command` and `full_command`)
- **Allowed values:** A command line, run by the agent with the agent's privileges
- **Note:** Used instead of `location`. A `command` or `full_command` source without it is ignored with an error. Not accepted from a centralized `agent.conf` unless `logcollector.remote_commands=1`: the whole `<localfile>` is then ignored with an error. On Windows, a network path is ignored with a warning
- **Example:** `<command>df -h</command>`

### frequency

Minimum time between two runs of the `command` (`command` and `full_command` only).

- **Default value:** `360` (seconds)
- **Allowed values:** A number of seconds (digits only, no unit suffix), `hourly` (3600) or `daily` (86400). Any other value is a configuration error
- **Note:** The command runs once when logcollector starts and then again when at least `frequency` seconds have passed since the previous run. Ignored with a warning for `journald` and `macos`; has no effect on other formats
- **Example:** `<frequency>hourly</frequency>`

### reconnect_time

Time to wait before trying again to subscribe to a Windows Event Channel that could not be opened (`eventchannel` on Windows only).

- **Default value:** `5` (seconds)
- **Allowed values:** A number followed by a unit: `s`, `m`, `h`, `d` or `w` (for example, `30s`, `5m`). The unit is required: a bare number such as `30` is a configuration error, as is any other suffix. `0` (with or without a unit) is replaced by the default with a warning
- **Note:** Only `eventchannel` uses it. It has no effect on other formats (files, commands, sockets), and is ignored with a warning for `journald` and `macos`

---

## `<socket>` Section

The `<socket>` section defines an output: a Unix socket, created and listened on by another program, that `wazuh-logcollector` connects to and writes events into. It receives nothing by itself; a `<localfile>` sends its events there by naming the socket in its [`target`](#target). Not accepted from a centralized `agent.conf` unless `logcollector.remote_commands=1`. Linux and macOS only: on Windows the events of a localfile that targets a socket still go to the manager.

### name

Identifier of the socket, referenced by `<target>` in `<localfile>`.

- **Default value:** None (required)
- **Allowed values:** Any string except `agent`, which is reserved for the manager output
- **Note:** A `<socket>` without `name` is a configuration error

### location

Path of the Unix socket to connect to.

- **Default value:** None (required)
- **Allowed values:** Socket path (e.g., `/var/run/custom.sock`)
- **Note:** Required together with `name`, not an alternative to it. The socket must already exist, created by the program that reads from it; while it cannot be reached, events for it are lost and the agent retries the connection every `logcollector.sock_fail_time` seconds

### mode

Socket type.

- **Default value:** `udp`
- **Allowed values:** `udp` (datagram socket), `tcp` (stream socket)
- **Note:** Must match the socket the other program created

### prefix

Text written in front of every event sent to the socket.

- **Default value:** None (optional)
- **Allowed values:** Any string
- **Note:** Written as is, with no separator between it and the event. A backslash escapes the next character and is removed

---

## Internal Options

**Configuration file:** set them in `/var/ossec/etc/local_internal_options.conf` (Linux/Unix) or
`C:\Program Files (x86)\ossec-agent\local_internal_options.conf` (Windows); `internal_options.conf` holds the
defaults and is replaced on upgrade.

Internal options provide advanced tuning for the Logcollector module. These options are global and apply to all log collection operations.

### logcollector.loop_timeout

File check interval for detecting log file changes.

- **Default value:** `2` (seconds)
- **Allowed values:** Integer from `1` to `120`
- **Format:** `logcollector.loop_timeout=2`
- **Note:** Controls how frequently Logcollector checks monitored files for changes. Each check reads everything new, so a lower value makes smaller bursts into the output queue of the inputs that cannot wait for it (see [`logcollector.queue_size`](#logcollectorqueue_size)). Files read as `syslog`, `json`, `multi-line` or `snort-full` wait for room in the `agent` queue instead, and are checked again as soon as the sender frees it

### logcollector.ip_update_interval

How often Logcollector refreshes the host IP address that the `$(host_ip)` placeholder of
`<out_format>` prints (`src/shared/src/log_builder.c`).

- **Default value:** `60` (seconds)
- **Allowed values:** Integer from `0` to `3600`; `0` never resolves the address, so `$(host_ip)` is always `0.0.0.0`
- **Format:** `logcollector.ip_update_interval=60`
- **Note:** Agent only; the manager reads no `logcollector.*` key. The address is only resolved when some `<out_format>` uses `$(host_ip)`; it is checked on each `logcollector.vcheck_files` cycle, so a change can take up to that long more to show. The address is the source address the host would use to reach the Internet (a route lookup toward `1.1.1.1` and `2606:4700::1111`; no packet is sent), IPv4 first and IPv6 if there is no IPv4 route. On Linux the IPv6 address is the stable one, not a temporary (privacy) address; on Windows and macOS the system may pick a temporary one, which rotates. Without any route it is `0.0.0.0`

### logcollector.open_attempts

Number of attempts to open a log file before giving up.

- **Default value:** `0` (infinite retries)
- **Allowed values:** Integer from `0` to `998` (`0` means infinite retries)
- **Format:** `logcollector.open_attempts=0`
- **Note:** Set to `0` for continuous retry on file open failures

### logcollector.remote_commands

Accepts, from a group's centralized `agent.conf`, the `<localfile>` options that make the agent run a command or
write to a local socket.

- **Default value:** `0` (disabled)
- **Allowed values:** `0` (disabled), `1` (enabled)
- **Format:** `logcollector.remote_commands=0`
- **Note:** With `0`, a `<localfile>` from `agent.conf` that has a [`command`](#command) is ignored with
  `Remote commands are not accepted from the manager. Ignoring it on the agent.conf`, a `<socket>` from `agent.conf`
  is ignored with an error, and a [`target`](#target) naming a socket that the local `ossec.conf` does not define
  is removed. The local `ossec.conf` is not affected. The command wodle has its own switch,
  [`wazuh_command.remote_commands`](../command/configuration.md#internal-options)

### logcollector.vcheck_files

Interval for checking file metadata changes (rotation, deletion).

- **Default value:** `64` (seconds)
- **Allowed values:** Integer from `0` to `1024`
- **Format:** `logcollector.vcheck_files=64`
- **Note:** Controls how often file verification occurs to detect rotations and modifications

### logcollector.max_lines

Maximum number of lines to read from a single file in one iteration.

- **Default value:** `10000`
- **Allowed values:** Integer from `100` to `1000000`, or `0` to disable
- **Format:** `logcollector.max_lines=10000`
- **Note:** Prevents a single busy log file from monopolizing processing time. Set to `0` to disable burst limitation

### logcollector.max_files

Maximum number of files that can be monitored simultaneously.

- **Default value:** `1000`
- **Allowed values:** Integer from `1` to `100000`
- **Format:** `logcollector.max_files=1000`
- **Note:** Limits total number of monitored files to prevent resource exhaustion. On Linux and macOS it must be
  at most `logcollector.rlimit_nofile` minus 100, or `wazuh-logcollector` does not start. On Windows it is capped
  at `200`

### logcollector.sock_fail_time

Wait time before reattempting a socket connection after failure.

- **Default value:** `300` (seconds)
- **Allowed values:** Integer from `1` to `3600`
- **Format:** `logcollector.sock_fail_time=300`
- **Note:** Controls retry interval for failed socket connections

### logcollector.input_threads

Number of threads for reading log files.

- **Default value:** `4`
- **Allowed values:** Integer from 1 to 128
- **Format:** `logcollector.input_threads=4`
- **Note:** Higher values improve throughput for high-volume log collection

### logcollector.queue_size

Size of the internal output queue for log events.

- **Default value:** `1024`
- **Allowed values:** Integer from `128` to `220000`
- **Format:** `logcollector.queue_size=1024`
- **Note:** Larger queue sizes improve burst handling but increase memory usage. A full queue holds a copy of each queued line, so it costs roughly the size of those lines
- **When the queue is full:** There is one queue per target (`agent` or a `<socket>` target), drained by one sender thread. What happens to a line depends on where it comes from:
  - **Files read as `syslog`, `json`, `multi-line` or `snort-full`** (this includes `generic`, `snort-fast`, `apache`, `iis`, `squid` and `syslog-pipe`, which are read like `syslog`) wait for the `agent` queue. A file is not read while the queue has no room for its next line: the line stays in the file and is read once the sender has drained the queue to half of what files may use, or at the next check at the latest. Nothing is dropped or counted in `drops`. The same happens while the agent is not connected to the manager and the sender cannot deliver. A file with `age` is not closed for its modification time while it is delayed, only once its lines are read. While files are refused, `ossec.log` reports it, repeated at most once a minute per target: `Reading log files for target 'agent' is delayed: its message queue (<size>) has no room left for file readers. The lines stay in the files until it has room.`, and, when the queue falls to half of what files may use, `Target 'agent' message queue fell to half of what file readers may use. Delayed log files are read again.` This warning means the file lines are delayed, not lost. If the agent stops while a file is delayed, the file resumes from its saved position after the restart, even with `only-future-events` set to `yes` (see [`only-future-events`](#only-future-events)); a file that was not delayed starts at its end as usual. The saved position counts a line once it is read, not once it is sent, so the lines already in the queue when the agent stops are lost with it and are not read again after the restart: up to just under seven eighths of `queue_size` (895 lines with the default size) while files are delayed. Every input loses its queued lines this way at a stop, as before
  - **Every other input** (commands, `journald`, macOS unified logging, files read by another format such as `audit`, `multi-line_regex`, `djb-multilog`, `nmapg`, `mysql_log`, `postgresql_log`, `mssql_log` or `wazuhalert`, Windows files in UTF-16, and the `<socket>` targets of any input) drops a line that does not fit. The drop is counted in the `drops` of that target in `wazuh-logcollector.state` and reported in `ossec.log` as `Target '<target>' message queue is full (<size>). <n> log line(s) lost since the last warning.`, at most once a minute per target
  - **Room kept for inputs that cannot wait:** files that wait use at most seven eighths of the queue, and the last eighth is left to the inputs that cannot wait. While file readers are delayed, the queue stays between half and seven eighths full, so those inputs (commands, `journald`, macOS unified logging, the file formats listed above, and files without the `agent` target) have only that eighth, 128 lines with the default size, instead of the whole queue. A burst of such an input larger than that eighth is dropped and counted in `drops`, where it would have fitted before. Without delayed files the whole queue is free for them again
  - **Rotation, truncation and removal:** a file that is rotated, truncated, removed or closed while it still has unread lines loses them, because they are no longer reachable. When its reader was delayed by a full queue, `ossec.log` reports it. A rotation gives `File '<file>' was rotated before <n> byte(s) of it were read. They will not be collected.`, and a truncation gives `File '<file>' was truncated before at least <n> byte(s) of it were read. They will not be collected.`, or `File '<file>' was truncated with unread lines still in it. They will not be collected.` when the last size seen does not show how much was left. A file that is sent to its end by a read error gives `File '<file>' was skipped to its end after a read error with unread lines still in it. They will not be collected.` A file that was removed or can no longer be opened gives `File '<file>' was removed or can no longer be opened with unread lines still in it. They will not be collected.`, and a `<location>` with a date that moves to the next day gives `File '<file>' was replaced by the file of the next date with unread lines still in it. They will not be collected.` A file whose reader was not delayed loses its unread lines without that warning, as before. The loss is not counted in `wazuh-logcollector.state`
- **Sizing for read bursts:** A larger queue absorbs bursts of the inputs that drop. For an input that cannot wait, every `logcollector.loop_timeout` seconds an input thread reads everything new in it, up to `logcollector.max_lines` lines, and queues it at once. A pass therefore adds about `lines per second for the target × loop_timeout` lines. With the defaults, a target that receives more than about 500 lines per second from such inputs can overflow on every pass. The sender drains the queue during the pass, so the real limit is somewhat higher, and a sender that is held up lowers it. Set `queue_size` to at least the peak lines per second for the target times `loop_timeout`, with margin. A larger queue moves the limit, it does not remove it. Files that wait need no such sizing for their lines: a backlog read at startup (`only-future-events` set to `no`) is read in as many passes as the sender needs. If the host also has inputs that cannot wait and files that can be delayed, size `queue_size` so that one eighth of it covers the largest burst of those inputs in one pass (`lines per second × loop_timeout`, or the lines of a command run), that is `queue_size` of at least eight times that burst, rounded up to a margin

### logcollector.sample_log_length

Maximum length of log samples shown in error messages.

- **Default value:** `64` (characters)
- **Allowed values:** Integer from `1` to `4096`
- **Format:** `logcollector.sample_log_length=64`
- **Note:** Limits log samples in error messages to prevent excessive output

### logcollector.rlimit_nofile

Maximum number of file descriptors Logcollector can open.

- **Default value:** `1100`
- **Allowed values:** Integer from `1024` to `1048576`
- **Format:** `logcollector.rlimit_nofile=1100`
- **Note:** Linux and macOS only. Must be at least `logcollector.max_files` plus 100. The daemon raises only its own soft limit
  and never the hard limit, which belongs to whatever starts the agent (`LimitNOFILE=65536` in
  `wazuh-agent.service`, the init script, or the container's `ulimits.nofile`); a value above that
  ceiling is kept at the ceiling and logged as a warning. The agent's configuration report shows the
  configured value, not the limit in force. See
  [File descriptor limits](../../configuration/agent/README.md#file-descriptor-limits).

### logcollector.force_reload

Force periodic reloading of file handlers (close and reopen files).

- **Default value:** `0` (disabled)
- **Allowed values:** `0` (disabled), `1` (enabled)
- **Format:** `logcollector.force_reload=0`
- **Note:** Enables periodic file descriptor recycling to handle certain log rotation schemes

### logcollector.reload_interval

Interval for forced file handler reload when `force_reload` is enabled.

- **Default value:** `64` (seconds)
- **Allowed values:** Integer from `1` to `86400`
- **Format:** `logcollector.reload_interval=64`
- **Note:** Should be greater than or equal to `vcheck_files`; a lower value is logged as a warning
  (`Reload interval (<n>) must be greater or equal than the checking interval (<n>).`). Only applies when
  `force_reload=1`

### logcollector.reload_delay

Delay between closing and reopening files during forced reload.

- **Default value:** `1000` (milliseconds)
- **Allowed values:** Integer from `0` to `30000`
- **Format:** `logcollector.reload_delay=1000`
- **Note:** Prevents race conditions during file reload. Only applies when `force_reload=1`

### logcollector.exclude_files_interval

Interval for refreshing the list of excluded files.

- **Default value:** `86400` (seconds / 24 hours)
- **Allowed values:** Integer from `1` to `172800`
- **Format:** `logcollector.exclude_files_interval=86400`
- **Note:** Every this many seconds logcollector forgets which files it left out (those matched by
  [`exclude`](#exclude) and the binary files skipped by [`ignore_binaries`](#ignore_binaries)), so the files a
  wildcard matches are examined again

### logcollector.state_interval

Interval for updating the Logcollector state file.

- **Default value:** `60` (seconds)
- **Allowed values:** Integer from `0` to `3600`; `0` disables the state file
- **Format:** `logcollector.state_interval=60`
- **Note:** Set to `0` to disable state file creation and updating

### logcollector.debug

Debug level for Logcollector module.

- **Default value:** `0`
- **Allowed values:**
  - `0` - No debug output
  - `1` - First level debug
  - `2` - Full debugging
- **Format:** `logcollector.debug=0`
- **Note:** Higher values produce more verbose logging. Use for troubleshooting only

---

## Configuration Examples

### Monitoring Basic Log Files

Monitor a plain text syslog file on Linux:

```xml
<localfile>
  <location>/var/log/syslog</location>
  <log_format>syslog</log_format>
</localfile>
```

### Monitoring JSON Log Files

Collect JSON-formatted application logs:

```xml
<localfile>
  <location>/var/log/app.json</location>
  <log_format>json</log_format>
  <label key="app">myapp</label>
  <label key="environment">production</label>
</localfile>
```

### Monitoring Date-Based Log Files

Monitor log files with date-based naming using `strftime` patterns:

```xml
<localfile>
  <location>/var/log/application-%y-%m-%d.log</location>
  <log_format>syslog</log_format>
</localfile>
```

This example monitors files like `application-26-07-03.log` (year-month-day format).

### Monitoring Wildcard Patterns

Monitor all log files matching a wildcard pattern:

```xml
<localfile>
  <location>/var/log/app/*</location>
  <log_format>syslog</log_format>
  <exclude>/var/log/app/*.old</exclude>
  <age>7d</age>
</localfile>
```

This configuration monitors the files in `/var/log/app`, excluding the ones that end in `.old` and files older than 7 days. `exclude` is a wildcard pattern for the full path, like `location`, not a regular expression.

### Windows Event Channel

Monitor Windows Security events on Vista and later:

```xml
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
</localfile>
```

### Windows Event Channel with Query Filter

Filter Windows events by Event ID:

```xml
<localfile>
  <location>System</location>
  <log_format>eventchannel</log_format>
  <query>Event/System[EventID=7040]</query>
</localfile>
```

Filter by event level (errors and critical events only):

```xml
<localfile>
  <location>System</location>
  <log_format>eventchannel</log_format>
  <query>
    <QueryList>
      <Query Id="0" Path="System">
        <Select Path="System">*[System[(Level&lt;=3)]]</Select>
      </Query>
    </QueryList>
  </query>
</localfile>
```

### Windows Event Log (Legacy)

Monitor Windows Application log using the legacy API (compatible with all Windows versions):

```xml
<localfile>
  <location>Application</location>
  <log_format>eventlog</log_format>
</localfile>
```

### Windows Environment Variables

Use Windows environment variables in file paths (Windows only):

```xml
<localfile>
  <location>%WINDIR%\System32\LogFiles\Firewall\pfirewall.log</location>
  <log_format>syslog</log_format>
</localfile>
```

### macOS Unified Logging System

Collect macOS authentication logs:

```xml
<localfile>
  <location>macos</location>
  <log_format>macos</log_format>
  <query type="trace,log,activity" level="info">
    (process == "sudo" and sender == "sudo") or
    (process == "sessionlogoutd" and (eventMessage contains "logout is complete." or eventMessage contains "lastUserName")) or
    ((process == "sshd" or process == "sshd-session") and (sender == "sshd" or sender == "sshd-session")) or
    ((process == "sudo" or process == "sshd" or process == "sshd-session") and sender == "libpam.2.dylib" and not (eventMessage contains "doesn't have a" or eventMessage contains "Unable to retrieve"))
  </query>
</localfile>
```

Filter by specific subsystem:

```xml
<localfile>
  <location>macos</location>
  <log_format>macos</log_format>
  <query type="log" level="info">
    (subsystem == "com.apple.securityd") or
    (subsystem == "com.apple.opendirectoryd")
  </query>
</localfile>
```

### Linux systemd Journal

Monitor SSH authentication via journald:

```xml
<localfile>
  <location>journald</location>
  <log_format>journald</log_format>
  <filter field="SYSLOG_IDENTIFIER">^sshd$</filter>
</localfile>
```

### Docker Logs via journald

Monitor Docker container logs through systemd journal:

```xml
<localfile>
  <location>journald</location>
  <log_format>journald</log_format>
  <filter field="CONTAINER_NAME">^my-container$</filter>
</localfile>
```

Monitor all Docker containers (every entry that carries a `CONTAINER_NAME` field):

```xml
<localfile>
  <location>journald</location>
  <log_format>journald</log_format>
  <filter field="CONTAINER_NAME">.</filter>
</localfile>
```

### Forwarding Events to a Socket

Forward the events of a log file to a Unix socket that another program listens on, instead of the manager:

```xml
<socket>
  <name>custom</name>
  <location>/var/run/custom.sock</location>
  <mode>tcp</mode>
  <prefix>custom-app</prefix>
</socket>

<localfile>
  <location>/var/log/app.log</location>
  <log_format>syslog</log_format>
  <target>custom</target>
</localfile>
```

Use `<target>agent,custom</target>` to send the events to the manager as well.

### Multi-Line Log Collection

Collect multi-line log entries (e.g., Java stack traces) where each entry starts with a date:

```xml
<localfile>
  <location>/var/log/app.log</location>
  <log_format>multi-line-regex</log_format>
  <multiline_regex match="start" replace="wspace">^\d{4}-\d{2}-\d{2} </multiline_regex>
</localfile>
```

### Command Output Collection

Collect output from a command:

```xml
<localfile>
  <log_format>command</log_format>
  <command>df -h</command>
  <frequency>360</frequency>
</localfile>
```

---

## Performance Tuning

### High-Volume Log Collection

For environments with high log volume, increase thread count and queue size:

```
logcollector.input_threads=8
logcollector.queue_size=4096
logcollector.max_lines=50000
```

### Large Number of Files

When monitoring many files with wildcards, increase file limits:

```
logcollector.max_files=5000
logcollector.rlimit_nofile=5500
```

### Slow or Unreliable File Systems

Adjust timing parameters for slow storage or network file systems:

```
logcollector.loop_timeout=5
logcollector.vcheck_files=120
logcollector.force_reload=1
logcollector.reload_interval=300
```

---

## Monitoring

### Check Logcollector Status

View active log sources in the agent state file:

```bash
# Linux/Unix
cat /var/ossec/var/run/wazuh-logcollector.state

# Windows
type "C:\Program Files (x86)\ossec-agent\wazuh-logcollector.state"
```

### View Logcollector Logs

```bash
# Linux/Unix
tail -f /var/ossec/logs/ossec.log | grep logcollector

# Windows
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Wait | Select-String "logcollector"
```

### Enable Debug Mode

Temporarily enable debug logging:

```bash
# Add to local_internal_options.conf
echo "logcollector.debug=2" >> /var/ossec/etc/local_internal_options.conf

# Restart agent
systemctl restart wazuh-agent
```

---

## Troubleshooting

### File Not Being Monitored

**Check file permissions:**

```bash
ls -la /var/log/application.log
```

On Linux and macOS `wazuh-logcollector` runs as `root` with group `wazuh`, so file permissions seldom block it;
check that the path exists and matches `location`.

**Verify configuration:**

```bash
grep -A5 "location>/var/log/application.log" /var/ossec/etc/ossec.conf
```

**Check for file limit:**

```bash
grep "max_files" /var/ossec/etc/internal_options.conf
```

### High CPU Usage

**Reduce file check frequency:**

```
logcollector.loop_timeout=5
logcollector.vcheck_files=120
```

**Limit burst reading:**

```
logcollector.max_lines=5000
```

**Reduce thread count on low-resource systems:**

```
logcollector.input_threads=2
```

### Events Not Being Forwarded

**Check queue size:**

```
logcollector.queue_size=2048
```

**Verify agent connectivity:**

```bash
grep "^status=" /var/ossec/var/run/wazuh-agentd.state
```

It reads `status='connected'` when the agent is connected to the manager.

**Check for dropped lines:**

```bash
grep -B1 '"drops"' /var/ossec/var/run/wazuh-logcollector.state
```

A growing `drops` count for a target means lines are lost on the way to it: its queue overflowed (see
[`logcollector.queue_size`](#logcollectorqueue_size)) or the line could not be delivered to it. Lines of `syslog`, `json`, `multi-line` and `snort-full` files are not lost this way: a full queue delays them, which shows as `Reading log files for target 'agent' is delayed` in `ossec.log` with no growth in `drops`. Past logcollector, the agent's own buffer reports
`Agent buffer is full: Events may be lost.` in `ossec.log` (see [Buffer Overflow](../client/README.md#buffer-overflow)).

### Windows Event Channel Issues

**Verify channel exists:**

```powershell
Get-WinEvent -ListLog * | Select-String "ChannelName"
```

**Check only-future-events setting:**

If historical events are needed:

```xml
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
  <only-future-events>no</only-future-events>
</localfile>
```

### macOS ULS Not Collecting Logs

**Verify permissions:**

macOS requires full disk access for the Wazuh agent to read ULS logs.

**Check query syntax:**

```bash
# Test query manually
log show --predicate 'process == "sshd"' --info
```

**Only one macOS localfile allowed:**

Ensure only one `<localfile>` block with `log_format=macos` exists.

### Socket Connection Failures

**Verify socket path exists:**

```bash
ls -la /var/run/custom.sock
```

The socket must be created by the program that reads it, and that program must be listening before events
arrive: until then they are lost.

**Retry sooner:**

```
logcollector.sock_fail_time=60
```

---

## See Also

- [Logcollector Module](README.md) - Module overview and architecture
- [Log Collectors](collectors.md) - Detailed collector documentation
- [Client Configuration](../client/configuration.md) - Agent connectivity settings
- [Agent Configuration Reference](../../configuration/agent/README.md) - All agent configuration options
