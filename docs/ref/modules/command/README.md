# Command Module

For the full per-option reference (all options, defaults and allowed values verified against the parser) see [Wodle: Command Configuration](configuration.md).

## Introduction

The Wazuh command module executes configured operating system commands at scheduled intervals and can forward their output for analysis. It runs as the `<wodle name="command">` module inside `wazuh-modulesd` on agents. The manager does not run it: `wazuh-manager.conf` has no `<wodle>` section.

Use this module for periodic command-based telemetry when a native collector is not available. The module executes the configured command locally on the agent where the configuration is applied. The configuration lives in `ossec.conf` (root tag `<ossec_config>`) or in the shared `agent.conf`, and the module logs to `/var/ossec/logs/ossec.log`.

## How it works

For each configured command wodle, `wazuh-modulesd`:

1. Reads the `<wodle name="command">` configuration from `ossec.conf` or `agent.conf`.
2. Builds the command schedule from `interval`, `day`, `wday`, and `time`.
3. Optionally validates the executable checksum before execution.
4. Executes the command with the configured timeout.
5. Sends a structured event to the local queue when `ignore_output` is set to `no`.

The command module uses the routing tag `command` for the generated events. The configured `tag` value is stored inside the event payload.

## Configuration

Configure the module inside the `<ossec_config>` block:

```xml
<wodle name="command">
  <disabled>no</disabled>
  <tag>periodic-whoami</tag>
  <command>/usr/bin/whoami</command>
  <interval>2m</interval>
  <ignore_output>no</ignore_output>
  <run_on_start>yes</run_on_start>
  <timeout>30</timeout>
</wodle>
```

Windows example with checksum verification:

```xml
<wodle name="command">
  <disabled>no</disabled>
  <tag>periodic-whoami</tag>
  <command>C:\\Windows\\System32\\whoami.exe</command>
  <interval>2m</interval>
  <ignore_output>no</ignore_output>
  <run_on_start>yes</run_on_start>
  <timeout>30</timeout>
  <verify_sha1>9746e91bfc629d3a2e1fe6289b549c0452702004</verify_sha1>
</wodle>
```

### Configuration options

Every option, with its default and allowed values, is in the [configuration reference](configuration.md):
`command` is the only required one; `disabled`, `tag`, `interval` (default `2s`), `day`, `wday`, `time`,
`ignore_output`, `run_on_start`, `timeout`, `verify_md5`, `verify_sha1`, `verify_sha256` and `skip_verification`
are optional.

### Scheduling

The command module uses the shared Wazuh module scheduler:

- `interval` executes the command periodically.
- `time` executes the command at a specific time of day; non-day intervals are normalized to `1d` with a warning.
- `wday` executes the command on a specific weekday; non-weekly intervals are normalized to `1w` with a warning.
- `day` executes the command on a specific day of the month; non-month intervals are normalized to `1M` with a warning.

When `run_on_start` is `yes`, the first execution happens immediately. When it is `no`, the first execution waits for the next scheduled time.

### How the command runs

On Linux and macOS, `wazuh-modulesd` runs as `root` (group `wazuh`), and so does the command. The command line is
split into arguments at spaces, where only double quotes group words into one argument (single quotes are passed as
literal characters), and executed directly, without a shell: pipes, redirections and `$VARIABLES` are passed to the
program as literal arguments. Wrap them in a script, or name the shell (`/bin/sh -c "..."`). The command starts in
the agent's installation directory, with the environment of `wazuh-modulesd` and standard input from `/dev/null`, at the `wazuh_modules.task_nice` priority
(10 by default). On Windows it is started with `CreateProcess` from the installation directory, as the account of
the agent service. A `command` on a network path is refused on Windows, and that command instance does not run.

Standard error is captured together with standard output, in `process.io.text`. A non-zero exit code is logged as
`Command '<tag>' returned exit code <N>.`; a command killed by a signal reports `128` plus the signal number.
When `timeout` expires, the command is stopped (on Linux and macOS its process group receives `SIGTERM`, then
`SIGKILL` after `wazuh_modules.kill_timeout` seconds, 10 by default), `<tag>: Timeout overtaken. You can modify your
command timeout at 'etc/ossec.conf'. Exiting...` is logged, and the event reports exit code `-1`. Despite the
wording, the next scheduled run still happens.

## Centralized configuration

The command module can be configured through `agent.conf`, but remote commands are disabled by default. If a command wodle comes from centralized configuration, the agent only runs it when the `wazuh_command.remote_commands` internal option is enabled.

If remote commands are disabled, the agent logs the command as ignored and exits that module instance.

## Checksum verification

Checksum verification applies to the executable resolved from the first token of `command`. Command arguments are preserved for execution, but they are not part of the hash calculation.

When any of `verify_md5`, `verify_sha1`, or `verify_sha256` is configured, the module:

1. Splits the command line to identify the executable.
2. Resolves the executable path.
3. Validates each configured checksum.
4. Builds the full command line using the resolved executable path and the original arguments.
5. Revalidates the checksum before each scheduled execution, unless `skip_verification` is set to `yes`.

On Windows, the module disables WOW64 file system redirection while resolving and validating the executable.

If the executable cannot be resolved, or a checksum does not match, that command instance stops: it does not run
now or at any later scheduled time until `wazuh-modulesd` restarts. When `skip_verification` is set to `yes`, a
mismatch found when the module starts is logged as a warning (`... checksum verification failed for command
'<command>'. Skipping...`) and the command runs; the check before each execution is then not done.

## Event format

When `ignore_output` is `no`, the command module sends a JSON event with command metadata and output:

```json
{
  "event": {
    "module": "wazuh-wodle-cmd",
    "start": "2026-05-11T12:00:00Z"
  },
  "tags": ["periodic-whoami"],
  "process": {
    "args": [],
    "name": "whoami",
    "path": "/usr/bin/whoami",
    "command_line": "/usr/bin/whoami",
    "hash": {
      "sha1": "9746e91bfc629d3a2e1fe6289b549c0452702004"
    },
    "exit_code": 0,
    "io": {
      "text": "wazuh\n"
    }
  }
}
```

### Event fields

| Field | Description |
|-------|-------------|
| `event.module` | Static module identifier: `wazuh-wodle-cmd`. |
| `event.start` | UTC timestamp captured before command execution. |
| `tags` | Array containing the configured command `tag`. If `tag` is omitted, the value is an empty string. |
| `process.args` | Command arguments, excluding the executable. |
| `process.name` | Executable name. |
| `process.path` | Resolved executable path when available. |
| `process.command_line` | Full command line used for execution. |
| `process.hash` | Configured verification hashes. Present only when checksum verification is configured. |
| `process.exit_code` | Command exit code. Timeout and execution failures use `-1`. |
| `process.io.text` | Captured command output. |

### Long output

If the event does not fit in a single queue message (64 KB), the module sends the output in several events. This is the default (`wazuh_command.split_output=1`); with `wazuh_command.split_output=0` it sends only the first part, and `process.io.total_bytes_skipped` reports the rest of the output as dropped. Each event has the same `event.start`, `tags` and `process` fields, and a `process.io.text` that ends on a line boundary, so the parts put together in order give back the whole output. These events add:

| Field | Description |
|-------|-------------|
| `trace.id` | Identifier of the run, the same in all of its parts. |
| `event.sequence` | Number of the part, starting at `1`. |
| `process.io.total_bytes_captured` | Size of the whole output of the run, in bytes. It is the same in every part. |
| `process.io.total_bytes_skipped` | Bytes dropped from this part: the rest of a line that does not fit in a message on its own, or the rest of the output with `wazuh_command.split_output=0`. Present only when bytes are dropped. |

The parts of a run share `trace.id`. The run is complete when the `process.io.text` sizes plus the `process.io.total_bytes_skipped` values of its parts add up to `process.io.total_bytes_captured`. An output that fits in one message is sent as a single event without these fields.

Invalid UTF-8 bytes in the output and in the other event fields (such as the tag or the command path) are replaced with U+FFFD before the event is built.

## Troubleshooting

Check the module logs:

```bash
grep "wazuh-modulesd:command" /var/ossec/logs/ossec.log
```

Common messages:

| Message | Meaning |
|---------|---------|
| `Remote commands are disabled. Ignoring '<tag>'.` | The command came from centralized configuration, but remote commands are disabled. |
| `Cannot check binary: '<binary>'. Cannot stat binary file.` | The executable could not be resolved for checksum verification. |
| `SHA1 checksum verification failed for command '<command>'.` | The executable hash did not match the configured `verify_sha1` value. |
| `<tag>: Timeout overtaken. You can modify your command timeout at 'etc/ossec.conf'. Exiting...` | The command exceeded the configured `timeout`. The module keeps running. |
| `Command '<tag>' failed.` | The command could not be run (for example, the executable does not exist). The event reports exit code `-1`. |
| `Command '<tag>' returned exit code <N>.` | The command ran and exited with a non-zero code. |
| `Module command:<tag> is disabled. Exiting.` | The instance has `disabled` set to `yes`. |
| `Command '<tag>': <N> bytes of output did not fit in the event and were dropped.` | A line of the output did not fit in a message on its own and was cut, or `wazuh_command.split_output` is `0` and the output was truncated. The event says how many bytes were dropped in `process.io.total_bytes_skipped`. |
| `Command '<tag>': the command details fill the whole message. Sending the event without output.` | The command line and its metadata leave no room for any output in a message. The event is sent with an empty `process.io.text`. |
