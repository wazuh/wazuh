# Engine Configuration Reference

Complete configuration reference for the Wazuh Engine, the `wazuh-manager-analysisd` daemon (manager only).

The engine has no configuration section of its own: its connection to `wazuh-indexer` comes from the manager's
shared `<indexer>` section, its credentials from the keystore, the cluster and node names it stamps on events from
`<cluster>`, its log format from `<logging>`, and every other setting from `analysisd.*` internal
options, each of which can be overridden by an environment variable. For what the engine does with them, see
[Engine](README.md) and [Architecture](architecture.md).

## Configuration sources

| What | Where it comes from |
|------|---------------------|
| Indexer hosts and TLS material | The `<indexer>` section of `/etc/wazuh-manager/wazuh-manager.conf` (`hosts` and `ssl`). See [`indexer`](../../configuration/manager/reference.md#indexer). |
| Cluster and node name | `name` and `node_name` of the `<cluster>` section of `wazuh-manager.conf`, written into `wazuh.cluster.name` and `wazuh.cluster.node` of every event. See [`cluster`](../../configuration/manager/reference.md#cluster). |
| Log format | `log_format` of the `<logging>` section of `wazuh-manager.conf`: `plain` (the default) writes `/var/wazuh-manager/logs/wazuh-manager.log`, `json` writes `/var/wazuh-manager/logs/wazuh-manager.json`. See [`logging`](../../configuration/manager/reference.md#logging). |
| Indexer username and password | The manager keystore only (entries `username` and `password` in family `indexer`; read one with `wazuh-manager-keystore -f indexer -k username -g`, write with the forms in the [Keystore](../keystore/README.md) page — a command without `-g` and without `-v`/`-vp` **writes** whatever arrives on stdin). See [Store the credentials in the keystore](../../../guide/migration/filebeat-to-indexer-connector.md#3-store-the-credentials-in-the-keystore). Read once at start-up by the engine's indexer client, which serves both the event writes and the reads; never logged. |
| Every other engine setting | `analysisd.*` lines in `/etc/wazuh-manager/wazuh-manager-internal-options.conf` — see [Settings reference](#settings-reference). |
| Overrides | Each `analysisd.*` setting has a `WAZUH_*` environment variable that takes precedence over the file. |
| Process behaviour for one run | The [command-line options](#command-line-options) of `wazuh-manager-analysisd`. |

The engine has no `analysisd.indexer_username` or `analysisd.indexer_password` setting. A line with either key in
the internal options file is ignored; set the credentials in the keystore.

When the engine runs standalone (`WAZUH_ENGINE_STANDALONE=true`, as inside `wazuh-indexer`), it does not read the
internal options file at all: only environment variables and built-in defaults apply, and the indexer connection
comes from the `WAZUH_INDEXER_HOSTS` and `WAZUH_INDEXER_SSL_*` variables instead of `<indexer>`.
`WAZUH_INDEXER_SSL_VERIFY_CERTIFICATES` (`true`/`false`, default `true`; key `analysisd.indexer_ssl_verify_certificates`)
is the equivalent of `<verify_certificates>`: see [verify_certificates](../indexer_client/configuration.md#verify_certificates).

## How values are resolved

- Precedence for each setting is environment variable > file value > compiled-in default. The `wazuh-manager`
  systemd unit sets no environment, so an environment variable only reaches an engine started by hand, until a
  `systemctl start|restart wazuh-manager` or a Server API restart or reload restarts it inside the unit.
- The shipped `wazuh-manager-internal-options.conf` has no `analysisd.*` lines — every setting starts at its default
  until an operator adds one. Edit the file and restart the `wazuh-manager` service for a change to take effect.
- File syntax: one `analysisd.<setting>=<value>` per line. A line starting with `#` is a comment, and an unescaped
  `#` ends the value (`\#` keeps it); surrounding quotes are removed. A list setting takes comma-separated values
  without brackets (`[a,b]` stops the engine at start-up).
- When the file sets the same `analysisd.*` key more than once, the engine uses the **last** line. The C daemons
  read their own keys from the same file the other way round: for them the **first** line wins. Keep one line
  per key.
- Lines whose key does not start with `analysisd.` are skipped silently (a line with no `=`, or with no `.` before
  it, logs `Invalid configuration line <n> ignored`, with the line number and never its content), and so is an
  `analysisd.*` key the engine does not know (a misspelled setting has no effect). A missing file only logs the
  warning `Failed to load configuration: Cannot open configuration file: <path>: No such file or directory`, and the
  defaults apply.
- The engine reads the file as root, from a directory the `wazuh-manager` account can write, so it never follows a
  symbolic link at the file's name and only reads a regular file with a single link, owned by root and not writable
  by group or others. The shipped `640 root:wazuh-manager` file meets this. Any other file is ignored, its content
  is never logged and the defaults apply, with the error
  `Ignoring configuration file <path>: it must be a lone regular file owned by root, not writable by group or others`,
  `Cannot open configuration file: <path>: <reason>` for a symbolic link or another open failure, or
  `Cannot read configuration file: <path>` when the opened file cannot be read.
- Boolean settings only accept `true`/`false` (case-insensitive). An integer setting accepts only decimal digits,
  with a leading `-` for a signed one: a `+` sign, a fraction or trailing characters are refused, and so are a
  negative value for an unsigned setting and a value its type cannot hold. Whitespace is refused where it is part
  of the value: inside it (`1 0`), inside quotes (`" 10"`) or anywhere in an environment variable's value. Spaces
  and tabs around a value in the file are not part of it: the line and the value are trimmed before the quotes are
  removed, so `analysisd.event_queue_size = 10 ` reads as `10`. A value that does not match the
  setting's type, in the file or in its environment variable (for example `analysisd.dumper_enabled=yes`,
  `analysisd.event_queue_size=10k` or `analysisd.indexer_bulk_max_bytes=-1`), stops the engine at start-up with
  `Error loading configuration: Invalid value for key '<key>' from the <source>: '<value>'. Expected <type>.` in
  `wazuh-manager.log`, where `<source>` is `internal options file` or `environment variable '<variable>'` and
  `<type>` is, for example, `an integer from 0 to 18446744073709551615` (an unsigned setting),
  `an integer from -2147483648 to 2147483647` or `'true' or 'false'`. Neither source falls back to the next one: a
  bad environment variable stops the start even when the file holds a valid value.
- A setting with an allowed range (stated in its description below) is checked on its effective value, whatever
  its source: a value outside the range stops the engine at start-up with `Error loading configuration: Invalid
  value for key '<key>' from the <source>: '<value>'. Allowed range: <min> to <max>.`, where `<source>` is
  `internal options file` or `environment variable '<variable>'`. A range applies even where the setting is not
  used (for example the indexer settings while event processing is disabled).
- `wazuh-manager-analysisd -t` (run by every `wazuh-manager-control start`, `restart`, `reload` and `check`) loads
  this file the same way and applies the same type and range checks, so a bad `analysisd.*` value is refused
  before the manager is stopped. While event processing is enabled it also runs the checks of the
  [indexer client settings](#indexer-client-settings) (an unknown `analysisd.indexer_client_*` key, a bad value, a
  queue quota that cannot hold one bulk), without contacting the indexer or opening the keystore. It reads the environment of the shell that runs it, while the `wazuh-manager`
  systemd unit starts the engine with no environment. It writes no log file: a refused file, an invalid line or
  any other warning or error from the load is printed to stderr, which `wazuh-manager-control` relays, and does not
  change its exit code.
- In standalone mode the file is never loaded: only the environment variable and the default apply.
- `Mode` in the tables tells where a setting is read: `both`, `manager` (only when the engine runs inside
  `wazuh-manager`) or `standalone` (only in standalone mode, so only its environment variable can set it).

## Command-line options

```
wazuh-manager-analysisd [-f] [-t] [-d [-d]] [-h] [-V]
```

| Option | Effect |
|--------|--------|
| `-f` | Run in the foreground instead of daemonizing. |
| `-t` | Test the configuration and exit. In manager mode it validates `/etc/wazuh-manager/wazuh-manager.conf`, including the files it references, then loads the internal options file as a start does (types and [ranges](#how-values-are-resolved)), then checks the local [output files](ref-output.md#output-files) under `analysisd.output_path` (read as the `wazuh-manager` user with the reader a start uses: `default/` present, every `.yml`/`.yaml` file of every folder valid YAML with an `output/<name>/<version>` `name` and a boolean `enabled`, and no folder without an output file; they are not built), and exits `0`, or prints `Error loading configuration: <reason>` or `Error loading the outputs: <reason>` to stderr and exits `1`. In standalone mode it exits `0` without checking anything. |
| `-d` | Debug logging for this run: once for debug, twice or more for trace. It takes priority over `analysisd.debug` (`analysisd.logging_level` in standalone mode). |
| `-h` | Print the usage to stdout and exit `0`. An unknown option prints the error and the usage to stderr and exits `1`. |
| `-V` | Print the version (`Wazuh v<version> - Wazuh Inc.`) to stderr, as the other manager daemons do, and exit `0`. |

Without `-f`, the command that launches the daemon does not return as soon as the engine forks. It waits until the
engine finishes starting, which happens when its scheduler has started (the last start-up step), and then exits `0`.
If the engine fails before that point, the command exits `1` and prints the cause to its stderr, for example
`Error loading configuration: <reason>` or `An error occurred while initializing the modules: <reason>.`. If the
engine stops without reporting a cause (it is killed, or it exits outside its error handling), the command prints
`wazuh-engine: the engine failed to start and reported no reason; see the engine log`. The cause is also written to
`wazuh-manager.log`, as before. With `-f` there is no fork, so none of this applies.

`wazuh-manager-control start` runs `wazuh-manager-analysisd -t` as one of its start checks, then launches the
daemon; while debug is enabled with `wazuh-manager-control enable debug`, both get `-d`. The running engine then
logs at debug level whatever `analysisd.debug` says, `2` included: the one `-d` takes priority, so trace
needs the switch disabled and `analysisd.debug=2`. Without the switch, `analysisd.debug` alone sets the level.

The launch blocks until the engine reports that it is ready or has failed, as described above. `start` takes a
single deadline 120 seconds ahead of the launch, and the three waits that follow share it, so how the time is
split between them does not change what `start` spends on the engine:

- If the launch exits non-zero, the engine has already printed the cause to stderr. `start` adds
  `wazuh-manager-analysisd failed to start (exit status <n>).` and skips the checks below. The engine
  reports its failure before it has finished shutting down, so the daemon can still be alive at that
  point: `start` gives it up to 30 seconds (`MAX_KILL_TRIES`) to exit on its own, then `SIGTERM` and
  `SIGKILL` as below, and removes its PID file. Without that, the next `start` would read the stale
  PID file as a running engine and never launch one.
- If the launch is still blocked at the deadline, `start` prints
  `wazuh-manager-analysisd did not finish starting after <n> seconds.` and stops the engine named by its own
  PID file: `SIGTERM`, then `SIGKILL` if it is still running up to 30 seconds later (`MAX_KILL_TRIES`). It also
  removes that PID file. If the engine hung before writing it there is nothing safe to signal, so `start`
  prints `wazuh-manager-analysisd wrote no PID file; if it is still starting, stop it manually.` and leaves
  the process running.

After a successful launch, `start` looks for the PID file
`/var/wazuh-manager/var/run/wazuh-manager-analysisd-<pid>.pid` (the engine writes it long before it reports ready,
so the first look normally finds it) for up to 10 seconds, then sends `GET /status` to
`/var/wazuh-manager/queue/sockets/engine-api-http.sock` once per second until the engine answers with a status below
`400`. Both stop at the shared deadline, and both run at least once however little of it is left. On failure
`start` prints `Failed to obtain PID for wazuh-manager-analysisd`,
`wazuh-manager-analysisd died during the readiness check.` or
`wazuh-manager-analysisd did not become ready within 120 seconds.` (the last one also kills the engine).

Any of these failures ends the start with `wazuh-manager-analysisd did not start correctly.`.

Two bounded overshoots are possible past the deadline: a probe already in flight when it expires adds at most its
5-second socket timeout, and a launch that failed or timed out adds the cleanup above, bounded by `MAX_KILL_TRIES`. The 120 seconds
are the engine's share of the unit's `TimeoutStartSec=210`, not the whole of it — the lock wait (up to 40 seconds),
`testconfig`, the stop of daemons started by hand that a start in the unit takes over (up to 30 seconds) and the daemons started before `wazuh-manager-analysisd` come out of the same 210 — so a start that is
slow in several phases at once can still be cut short by systemd, which reports its own timeout instead of the
messages above.

## Environment variables outside the settings

These variables are read directly by the process, not through an `analysisd.*` setting:

| Variable | Effect |
|----------|--------|
| `WAZUH_ENGINE_STANDALONE` | `true` (case-insensitive) runs the engine in standalone mode: no manager configuration, no internal options file, no privilege drop, no PID file, and default paths relative to the working directory. Any other value, or unset, is manager mode. |
| `WAZUH_MANAGER_HOME` | Manager mode only: the home directory, used as is when not empty. Without it the home is the executable's directory cut at the first `/bin` (`/var/wazuh-manager`). When the result is not a directory the daemon writes `<YYYY/MM/DD hh:mm:ss> wazuh-manager-analysisd: CRITICAL: (1108): Unable to find Wazuh install directory. Export it to WAZUH_MANAGER_HOME environment variable.` to stderr (no log file is written) and exits `1`. |
| `WAZUH_MANAGER_FORCE_HOME` | Manager mode only: when defined (even empty) it is the home, unchecked, and takes priority over `WAZUH_MANAGER_HOME`. |
| `WAZUH_STANDALONE_LOG_*` | Standalone mode only: log file path, rotation and compression of the standalone log. Listed in `src/engine/standalone/README.md`. |

The home only moves the paths derived from it; the configuration directory `/etc/wazuh-manager` is fixed.

## Settings reference

All settings below go in `/etc/wazuh-manager/wazuh-manager-internal-options.conf`, resolved as described in
[How values are resolved](#how-values-are-resolved).

### Logging

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.debug` | `WAZUH_LOG_LEVEL` | Log verbosity for the manager-mode engine process: `0` info, `1` debug, `2` (or higher) trace. The value has no range check, so a negative one is accepted too and also means trace. The `-d` command-line option overrides it. See [How to enable debug logging](README.md#how-to-enable-debug-logging). | `0` | manager |
| `analysisd.logging_level` | `WAZUH_STANDALONE_LOG_LEVEL` | Log verbosity for the standalone engine process, as a level name (`info`, `debug`, `trace`, ...). | `info` | standalone |

### Process

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.pid_path` | `WAZUH_ENGINE_PID_FILE_PATH` | Directory where the manager-mode engine process writes its PID file, `wazuh-manager-analysisd-<pid>.pid`. Do not change it on a manager: `wazuh-manager-control start` looks for the PID file only in `/var/wazuh-manager/var/run/` and fails the start when it is not there within 10 seconds. | `/var/wazuh-manager/var/run/` | manager |

#### Process privileges

The engine daemon is launched as `root` and, in manager mode, always switches to the `wazuh-manager` group and user
at start-up, before it opens its store and sockets. The user and group are hard-coded and the switch is not
configurable. In standalone mode (inside `wazuh-indexer`) the engine keeps the user and group it was launched with.
If the user or group change fails, the daemon logs the error and exits at start-up.

#### Process limits

At start-up the engine raises its own soft file-descriptor limit to a fixed **`8192`**. This is not configurable —
there is no option or environment variable for it. The engine only ever raises the soft limit, and never above the
hard limit, which belongs to whatever starts the process (`LimitNOFILE=` in the service unit, which the
`wazuh-manager` unit sets to `65536`; `ulimit -n`; container `ulimits`); it never lowers a soft limit that is
already higher. When the hard limit is below `8192`, the engine keeps the hard limit and logs one warning:

```
File descriptor limit is 4096, below the 8192 requested by the engine. Raise the limit the process is started with (LimitNOFILE, ulimit -n, container ulimits) to go higher.
```

To go higher, raise the limit the process is started with: a drop-in with `LimitNOFILE=` for
`wazuh-manager.service` (or `wazuh-indexer.service` for the engine embedded in wazuh-indexer), `ulimit -n` before
the init script, or `ulimits` in the container definition. The limits of every manager daemon are described in
[File descriptor limits](../../configuration/manager/README.md#file-descriptor-limits).

**Stack size.** The engine does not set the stack size of any of its threads. Every thread takes the soft
`RLIMIT_STACK` the process was started with (`8 MiB` by default on Linux, inherited from systemd or from the shell
that launches the process). The engine needs that limit to be **finite and at least `8 MiB`**; it does not check it
at start-up. To set it, use a drop-in with `LimitSTACK=` for `wazuh-manager.service` (or `wazuh-indexer.service` for
the engine embedded in wazuh-indexer), or `ulimit -s` before the init script. Do not set it to `infinity`
(`unlimited`): with an unlimited limit glibc ignores it and gives each thread only `2 MiB`, below the requirement.
The parsers limit their nesting to 256 levels (see [Parser reference](ref-parser.md)), a bound sized for this
minimum stack.

### Paths

The manager process creates and writes these paths at start-up (except the outputs and IoC input directories,
which it only reads); they must remain owned by `wazuh-manager` (see [Process privileges](#process-privileges)).

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.store_path` | `WAZUH_STORE_PATH` | Directory holding the engine's compiled policy store. | `/var/wazuh-manager/data/store` | both |
| `analysisd.output_path` | `WAZUH_OUTPUTS_PATH` | Directory holding the default output definitions. In standalone mode the default is `etc/outputs/` under the working directory. | `/etc/wazuh-manager/outputs/` | both |
| `analysisd.kvdb_ioc_path` | `WAZUH_KVDB_IOC_PATH` | Directory holding the IoC key-value databases. | `/var/wazuh-manager/data/kvdb-ioc` | both |
| `analysisd.kvdb_ioc_input_path` | `WAZUH_KVDB_IOC_INPUT_PATH` | The only directory `POST /content/ioc/update` accepts IoC feed files from; the path must resolve to a regular file inside it. The manager installer does not create it: in manager mode the IOC set comes from the in-process indexer sync, so every request to this endpoint is rejected until an operator creates the directory, readable by the `wazuh-manager` user (for example `wazuh-manager:wazuh-manager`, `0750`). In standalone mode `run_engine.sh` sets it to the bundle's `data/` directory, where `wazuh-indexer` writes `iocs.ndjson`. | `/var/wazuh-manager/data/ioc-input` | both |
| `analysisd.cm_ruleset_path` | `WAZUH_CM_RULESET_PATH` | Directory holding the content-manager ruleset synced from `wazuh-indexer`. | `/var/wazuh-manager/data/ruleset` | both |

### Event queue

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.event_queue_size` | `WAZUH_EVENT_QUEUE_SIZE` | Maximum number of events waiting in the router input queue. Events can be dropped when this queue is full. Allowed range: `8192` to `2147483647`, else the engine fails to start. | `131072` | both |
| `analysisd.event_queue_eps` | `WAZUH_EVENT_QUEUE_EPS` | Maximum number of events per second the router takes from its input queue. `0` means unlimited. Above this rate the queue fills up and new events are dropped (`router.events.dropped`). | `0` | both |
| `analysisd.event_queue_max_bytes` | `WAZUH_EVENT_QUEUE_MAX_BYTES` | Maximum total byte size of events waiting in the router input queue. Each event is charged its text, the text of the header of its batch and a fixed 128 bytes, so an event with little or no text still uses the quota. Events are dropped when this quota is full. `0` means unlimited. | `67108864` (64 MiB) | both |

### Agent metadata cache

The cache keeps one validated header per trusted agent ID and reuses it only when its bytes are
identical. These internal options resolve environment → internal-options file → default. Malformed
unsigned environment values (including negatives) log a warning and fall back to the next source;
resolved values outside the supported ranges fail start-up when event processing is enabled.

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.agent_metadata_cache_max_entries` | `WAZUH_AGENT_METADATA_CACHE_MAX_ENTRIES` | Maximum retained entries. `0` disables this constraint; range `0..4294967296` on 64-bit systems, limited to `SIZE_MAX` on smaller platforms. | `50000` | both |
| `analysisd.agent_metadata_cache_max_bytes` | `WAZUH_AGENT_METADATA_CACHE_MAX_BYTES` | Maximum accounted retained bytes. `0` disables this constraint; range `0..1099511627776` on 64-bit systems, limited to `SIZE_MAX` on smaller platforms. | `134217728` (128 MiB) | both |
| `analysisd.agent_metadata_cache_ttl` | `WAZUH_AGENT_METADATA_CACHE_TTL` | Time-to-live in seconds since the last matching lookup. Allowed range: `1` to `86400`, else the engine fails to start. | `300` | both |
| `analysisd.agent_metadata_cache_clean_interval` | `WAZUH_AGENT_METADATA_CACHE_CLEAN_INTERVAL` | Interval in seconds between best-effort TTL sweeps. Range `1..86400`; `0` and larger values stop start-up when event processing is enabled. | `60` | both |

Admission checks both enabled limits without scanning or evicting other agents. For a changed
header, the check subtracts that agent's old cost before adding the new one. If it still does not
fit, the old entry is removed and the new parsed header is used without retention. Stale entries
are removed only by the periodic TTL sweep, so an expired entry can still occupy capacity until
that sweep runs. Setting both limits to `0` restores unlimited retention.

A valid header is admitted before the rest of the batch is checked. Header-only batches, batches
rejected with HTTP 400 for a framing error after their header, and batches whose events the router
later drops can therefore populate the cache. Limits
bound retained state only: queued events and callers can hold shared metadata beyond removal,
and router queue-byte accounting counts raw events separately from these headers.

The defaults were sized from measured real-agent headers (about 270–285 bytes): each entry accounts
about 2,550 bytes, so 50,000 entries account about 128 MB, 95% of the byte limit. The process's
memory grows by about 1.09 times the accounted bytes (allocator rounding and index buckets are not
accounted), so a full cache adds about 140 MB to analysisd with real headers, and never more than
about 148 MB with the default byte limit, whatever the header size. Larger headers reach the byte
limit sooner; this is a sizing rationale, not a guarantee of capacity for every 50,000-agent
deployment. Use the
[cache metrics](README.md#agent-cache-metrics) to observe usage and bypasses.

### Orchestrator

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.orchestrator_threads` | `WAZUH_ORCHESTRATOR_THREADS` | Number of orchestrator worker threads. `0` uses one worker per CPU core. Allowed range: `0` to `128`, else the engine fails to start. | `0` | both |

### Indexer connector settings

The engine writes events to `wazuh-indexer` through two buckets of its indexer client (see
[Indexer client settings](#indexer-client-settings)): `events` for the `wazuh-indexer` output stage and `raw` for raw
events (`wazuh-events-raw-v5`). Both buckets get the same values from the keys below; how they deliver is described in
[Delivery to `wazuh-indexer`](README.md#delivery-to-wazuh-indexer).

- `analysisd.indexer_queue_max_bytes` is the quota of **each** bucket. Every queued operation also reserves 2048 bytes
  of the quota for its result, besides its payload, so a quota holds fewer small events than the same value did in the
  earlier connector queue, which only counted payload bytes; raise it if the same burst must fit.
- `analysisd.indexer_bulk_max_bytes` and `analysisd.indexer_flush_interval` cut a bulk, by size and by age of its
  oldest event. There is no limit on the number of events in a bulk (the client's per-bucket document limit is set to
  its maximum).
- `analysisd.indexer_max_retry_delay` caps the retry delay; retries are unlimited.
- `analysisd.indexer_request_timeout` and `analysisd.indexer_monitoring_interval` only feed the indexer client (see
  [Relation to the connector's keys](#relation-to-the-connectors-keys)).
- `analysisd.indexer_logger_queue_size` and `analysisd.indexer_logger_threads` are obsolete and ignored.

The client admits the events of each router worker in small batches (up to 64 events, flushed when full, after about
1 ms, or at shutdown). Batched events are not charged to the quota until they are admitted; per bucket they take about
half of the bucket's effective quota (`analysisd.indexer_queue_max_bytes`, or
`analysisd.indexer_client_global_quota_bytes` when it is `0` or above it) on top of it. Worst case with the defaults: up
to 128 MiB charged to the two buckets (2 × 64 MiB, under the 256 MiB global quota) plus 2 × 32 MiB in batches, about
192 MiB, against the single 64 MiB queue of the earlier connector (about half when raw events are off and the `raw`
bucket stays empty). With `analysisd.indexer_queue_max_bytes` set to `0` the bound is the global quota plus half of it
per bucket, 512 MiB with the defaults. The half is where a batch is flushed, not a hard
limit: the event that crosses it is already in its batch, so each router worker can exceed it by one event while it
flushes. A full quota is found when the batch is admitted: the event is dropped then and counted in
`indexer.events.dropped`.

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.indexer_queue_max_bytes` | `WAZUH_INDEXER_QUEUE_MAX_BYTES` | Quota in bytes of **each** of the two write buckets (`events` and `raw`, the same value for both). `0` uses `analysisd.indexer_client_global_quota_bytes`; a value above that cap is lowered to it with a warning. Must hold a 64 KiB bulk plus the 2048-byte reserve (67584 bytes), else the engine fails to start (the error names `analysisd.indexer_client_global_quota_bytes` when the quota came from it). When a bucket is full its new events are dropped and counted in `indexer.events.dropped`. | `67108864` (64 MB) | both |
| `analysisd.indexer_bulk_max_bytes` | `WAZUH_INDEXER_BULK_MAX_BYTES` | Maximum byte size of the bulk payload accumulated before a `_bulk` request is dispatched to `wazuh-indexer` (there is no event-count limit). Allowed range: `64KB` to `100MB`. If it does not fit the bucket quota minus the 2048-byte reserve, it is reduced to that value with a warning. | `8388608` (8 MB) | both |
| `analysisd.indexer_flush_interval` | `WAZUH_INDEXER_FLUSH_INTERVAL` | Seconds a buffered event may wait before its bulk is flushed when the byte threshold has not been reached (the bulk maximum age of both buckets). Allowed range: `1` to `3600`. | `20` | both |
| `analysisd.indexer_logger_queue_size` | `WAZUH_INDEXER_LOGGER_QUEUE_SIZE` | Obsolete, kept for compatibility. It is ignored; the engine logs a warning at startup when it is not `8`. Still checked: a value outside `1` to `1024` stops the engine at start-up. | `8` | both |
| `analysisd.indexer_logger_threads` | `WAZUH_INDEXER_LOGGER_THREADS` | Obsolete, kept for compatibility. It is ignored; the engine logs a warning at startup when it is not `1`. Still checked: a value outside `1` to `16` stops the engine at start-up. | `1` | both |
| `analysisd.indexer_max_retry_delay` | `WAZUH_INDEXER_MAX_RETRY_DELAY` | Maximum exponential-backoff delay in seconds between retries of a failed `_bulk` request (the retry cap of both buckets), e.g. `429 Too Many Requests`, `503 Service Unavailable`, connection errors. Retries are unlimited. Allowed range: `1` to `3600`. | `15` | both |
| `analysisd.indexer_request_timeout` | `WAZUH_INDEXER_REQUEST_TIMEOUT` | Kept for compatibility: the engine only uses it to feed `analysisd.indexer_client_request_timeout_ms` (seconds converted to milliseconds) when that one is not set; if both are set and differ, the engine fails to start. That key bounds one request against `wazuh-indexer`; a timed-out bulk request is retried with backoff, not discarded. Allowed range: `0` to `3600`; `0` leaves the client's default, with a warning. | `60` | both |
| `analysisd.indexer_monitoring_interval` | `WAZUH_INDEXER_MONITORING_INTERVAL` | Kept for compatibility: the engine has no health monitor of its own any more; it only uses this value to feed `analysisd.indexer_client_probe_interval_ms` (seconds converted to milliseconds), the period of the indexer client's node probes, when that one is not set; if both are set and differ, the engine fails to start. Allowed range: `1` to `3600`. | `10` | both |

### Indexer client settings

The engine reads from `wazuh-indexer` (content synchronization and the remote configuration) and writes its events
through its own `indexer_client` runtime, one `analysisd` client per process, so it holds a single connection to the
indexer and an outage logs one line. The client is created only when event processing is enabled.

Its settings are the `analysisd.indexer_client_*` keys below, with the same precedence as every other setting:
environment variable (`WAZUH_INDEXER_CLIENT_<NAME>`, the name after the prefix in upper case), then the line in
`wazuh-manager-internal-options.conf` (manager mode only), then the default. A key under the
`analysisd.indexer_client_` prefix that is not in the table (in the file or as a `WAZUH_INDEXER_CLIENT_*` variable),
an empty value, a value that is not an unsigned decimal integer or a value outside its range stops the engine at
start-up with the offending key named; `wazuh-manager-analysisd -t` refuses it with the same reason (`Error loading
configuration: indexer client: … (invalid_config)`), so `wazuh-manager-control restart` does not stop the manager
for it. Hosts and TLS material are the same as for the writes (the `<indexer>` section
in manager mode, `WAZUH_INDEXER_HOSTS` and `WAZUH_INDEXER_SSL_*` standalone); the user and password come from the
manager keystore (`indexer` / `username` and `password`) in both modes and are never logged.

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.indexer_client_network_threads` | `WAZUH_INDEXER_CLIENT_NETWORK_THREADS` | Network (I/O loop) threads of the process-wide indexer client runtime. Allowed range: 1 – 64 (count). | `1` | both |
| `analysisd.indexer_client_cpu_threads` | `WAZUH_INDEXER_CLIENT_CPU_THREADS` | CPU pool threads that run completion callbacks. Allowed range: 1 – 64 (count). | `2` | both |
| `analysisd.indexer_client_global_quota_bytes` | `WAZUH_INDEXER_CLIENT_GLOBAL_QUOTA_BYTES` | Bytes the client may hold queued across all its buckets. Allowed range: 1 – 68719476736 (64 GiB) (bytes). | `268435456` (256 MiB) | both |
| `analysisd.indexer_client_max_response_bytes` | `WAZUH_INDEXER_CLIENT_MAX_RESPONSE_BYTES` | Largest response body the client accepts. A `_bulk` of the `events` or `raw` buckets whose answer exceeds it is split in halves and resent; an event whose own answer still exceeds it is counted as dropped. Keep it at 32 MiB (`33554432`) or more: the content downloads (ruleset, IoCs) read whole pages under this limit and a single document larger than it fails the download every time. Allowed range: 1 – 1073741824 (1 GiB) (bytes). | `67108864` (64 MiB) | both |
| `analysisd.indexer_client_drr_quantum_bytes` | `WAZUH_INDEXER_CLIENT_DRR_QUANTUM_BYTES` | Quantum of the scheduler that shares bulk capacity among buckets. Allowed range: 1 – 67108864 (64 MiB) (bytes). | `1048576` (1 MiB) | both |
| `analysisd.indexer_client_request_timeout_ms` | `WAZUH_INDEXER_CLIENT_REQUEST_TIMEOUT_MS` | Upper bound of one request against `wazuh-indexer`. The content downloads and the remote configuration read derive their call budgets from it. Allowed range: 1 – 3600000 (1 h) (ms). | `60000` | both |
| `analysisd.indexer_client_probe_timeout_ms` | `WAZUH_INDEXER_CLIENT_PROBE_TIMEOUT_MS` | Upper bound of one node health probe. The content downloads derive their wait for a first probe from it. Allowed range: 1 – 300000 (5 min) (ms). | `5000` | both |
| `analysisd.indexer_client_probe_interval_ms` | `WAZUH_INDEXER_CLIENT_PROBE_INTERVAL_MS` | Period of the node health probe. Allowed range: 1 – 3600000 (1 h) (ms). | `10000` | both |
| `analysisd.indexer_client_drain_ms` | `WAZUH_INDEXER_CLIENT_DRAIN_MS` | Shutdown budget of the client when no deadline was fixed first. The engine's stop fixes its own 3-second bound (described below the table), so this value does not extend it and nothing queued is drained. Allowed range: 1 – 600000 (10 min) (ms). | `10000` | both |
| `analysisd.indexer_client_ambiguous_retry_window_ms` | `WAZUH_INDEXER_CLIENT_AMBIGUOUS_RETRY_WINDOW_MS` | How long a bulk answered with an ambiguous 5xx may be retried. Allowed range: 1 – 3600000 (1 h) (ms). | `30000` | both |
| `analysisd.indexer_client_latency_target_ms` | `WAZUH_INDEXER_CLIENT_LATENCY_TARGET_MS` | Target latency of a bulk request for the adaptive window. Allowed range: 1 – 600000 (10 min) (ms). | `2000` | both |
| `analysisd.indexer_client_pace_initial_ms` | `WAZUH_INDEXER_CLIENT_PACE_INITIAL_MS` | Initial pacing between bulks to a node. Allowed range: 1 – 60000 (1 min) (ms). | `100` | both |
| `analysisd.indexer_client_pace_relax_after` | `WAZUH_INDEXER_CLIENT_PACE_RELAX_AFTER` | Successful bulks before the pacing relaxes. Allowed range: 1 – 1000000 (count). | `20` | both |
| `analysisd.indexer_client_retry_after_max_ms` | `WAZUH_INDEXER_CLIENT_RETRY_AFTER_MAX_MS` | Longest `Retry-After` honoured when parking a node. Allowed range: 1 – 3600000 (1 h) (ms). | `60000` | both |
| `analysisd.indexer_client_callback_budget_ms` | `WAZUH_INDEXER_CLIENT_CALLBACK_BUDGET_MS` | Time a completion callback may take before it is counted as an overrun. Allowed range: 1 – 60000 (1 min) (ms). | `200` | both |
| `analysisd.indexer_client_max_open_pits` | `WAZUH_INDEXER_CLIENT_MAX_OPEN_PITS` | Maximum Point-in-Time handles open at once. Allowed range: 1 – 10000 (count). | `64` | both |
| `analysisd.indexer_client_log_summary_interval_ms` | `WAZUH_INDEXER_CLIENT_LOG_SUMMARY_INTERVAL_MS` | Period of the summarized client log lines. Allowed range: 1000 – 3600000 (1 h) (ms). | `60000` | both |
| `analysisd.indexer_client_node_window_max` | `WAZUH_INDEXER_CLIENT_NODE_WINDOW_MAX` | Maximum in-flight bulks per node. Allowed range: 1 – 64 (count). | `4` | both |
| `analysisd.indexer_client_bulk_min_bytes` | `WAZUH_INDEXER_CLIENT_BULK_MIN_BYTES` | Smallest bulk size the client shrinks to. Allowed range: 1 – 33554432 (32 MiB) (bytes). | `65536` (64 KiB) | both |

#### Relation to the connector's keys

Two keys of the [Indexer connector settings](#indexer-connector-settings) also feed the client when its own key is not
set: `analysisd.indexer_request_timeout` (seconds) gives `analysisd.indexer_client_request_timeout_ms` and
`analysisd.indexer_monitoring_interval` (seconds) gives `analysisd.indexer_client_probe_interval_ms` (converted to
milliseconds). A key counts as set only when it comes from an environment variable or a line of the internal options
file; the built-in defaults do not.

- Only the connector key is set: the client uses its value, and the engine logs a warning saying so.
- Only the client key is set: it applies.
- Both set and different once converted to milliseconds: the engine fails to start, naming both keys. Set one of them,
  or make them agree.
- The connector key is `0` ("no limit", `analysisd.indexer_request_timeout` only): the client keeps its own value or
  its default, and the engine logs a warning once.

#### Call budgets and an unreachable indexer

The content downloads are bounded from the client's timeouts, never below their built-in budgets: a call may last
twice `analysisd.indexer_client_request_timeout_ms` and a page one and a half times it, and the wait for a first node
probe is twice `analysisd.indexer_client_probe_timeout_ms`. The remote configuration read is one request (no retries
inside the client; the Configuration module retries it per cycle, `analysisd.remote_conf_indexer_connector_max_retries`,
`3` by default) with a page deadline of `analysisd.indexer_client_request_timeout_ms` and a call deadline 5 s above it.

Once every configured node has been probed and none is usable, a content call or the remote configuration read fails
at once with the client's cause instead of waiting. Before the first probe round has finished the call still waits for
it (the remote configuration read at most 10 s), so a start-up with the indexer reachable is not affected.

#### Stop

On shutdown the engine stops the indexer client in two phases: it closes the client to new work and stops the writes
before the scheduler stops (a read in flight returns as closed), and after the scheduler it joins the runtime and then
releases the client. Nothing queued is drained: the events still queued or waiting for a retry are discarded, as the
earlier connector did. They are not counted in `indexer.events.dropped` (see
[Indexer metrics](README.md#indexer-metrics)), but the indexer client's last summary reports them per bucket: a
warning `Indexer client bucket 'analysisd/<bucket>' unsuccessful operations in the last <n> s: shutdown=<count>.` and
the `... <count> dropped.` total of the informational line that follows. The whole stop is bounded by 3 seconds.

### Indexer connection (standalone only)

These keys configure the `wazuh-indexer` connection used by the standalone engine process only. In manager mode
they are not read at all — hosts and TLS material come from the `<indexer>` section of `wazuh-manager.conf`, and
credentials from the keystore (see [Configuration sources](#configuration-sources)).

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.indexer_hosts` | `WAZUH_INDEXER_HOSTS` | List of `wazuh-indexer` base URLs. | `["http://localhost:9200"]` | standalone |
| `analysisd.indexer_ssl_certificate_authorities` | `WAZUH_INDEXER_SSL_CA_BUNDLE` | List of CA bundle file paths used to validate the `wazuh-indexer` TLS certificate. | `[]` | standalone |
| `analysisd.indexer_ssl_certificate` | `WAZUH_INDEXER_SSL_CERTIFICATE` | Path to the client TLS certificate presented to `wazuh-indexer`. | `""` | standalone |
| `analysisd.indexer_ssl_key` | `WAZUH_INDEXER_SSL_KEY` | Path to the client TLS private key presented to `wazuh-indexer`. | `""` | standalone |
| `analysisd.indexer_ssl_verify_certificates` | `WAZUH_INDEXER_SSL_VERIFY_CERTIFICATES` | `true`/`false`. Verify the `wazuh-indexer` certificate and host name. With no CA bundle the first system CA bundle that is a regular file is used; with none, verification stays on and every `https` connection fails it (a warning says so at start). `false` disables certificate and host name verification, with a warning. Same policy as [`verify_certificates`](../indexer_client/configuration.md#verify_certificates). | `true` | standalone |

### Synchronization

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.remote_conf_sync_interval` | `WAZUH_REMOTE_CONF_SYNC_INTERVAL` | Seconds between remote engine configuration synchronization cycles. | `120` | both |
| `analysisd.remote_conf_indexer_connector_max_retries` | `WAZUH_REMOTE_CONF_INDEXER_CONNECTOR_MAX_RETRIES` | Maximum retry attempts for remote configuration requests to the Wazuh Indexer. | `3` | both |
| `analysisd.remote_conf_indexer_connector_retry_interval` | `WAZUH_REMOTE_CONF_INDEXER_CONNECTOR_RETRY_INTERVAL` | Seconds between retry attempts for remote configuration synchronization. | `5` | both |
| `analysisd.cm_sync_interval` | `WAZUH_CM_SYNC_INTERVAL` | Seconds between content synchronization cycles from the Wazuh Indexer. | `120` | both |
| `analysisd.cm_sync_retry_interval` | `WAZUH_CM_SYNC_RETRY_INTERVAL` | Seconds until the next content synchronization cycle while a space has no route and its policy is not disabled (the indexer failed, or the content is not ready yet). A policy with no integrations or no root decoder counts as disabled, so it does not trigger the early retry. Replaces `analysisd.cm_sync_interval` until every space is loaded, and is capped at it. `0` disables the early retry. Allowed range: `0` to `3600`, else the engine fails to start. | `30` | both |
| `analysisd.cmsync_indexer_connector_sync_batch_size` | `WAZUH_CMSYNC_INDEXER_CONNECTOR_SYNC_BATCH_SIZE` | Maximum number of content documents requested per Wazuh Indexer page during content synchronization. | `100` | both |
| `analysisd.cmsync_indexer_connector_max_retries` | `WAZUH_CMSYNC_INDEXER_CONNECTOR_MAX_RETRIES` | Maximum retry attempts for content synchronization requests to the Wazuh Indexer. | `3` | both |
| `analysisd.cmsync_indexer_connector_retry_interval` | `WAZUH_CMSYNC_INDEXER_CONNECTOR_RETRY_INTERVAL` | Seconds between retry attempts for content synchronization. | `5` | both |
| `analysisd.ioc_sync_interval` | `WAZUH_IOC_SYNC_INTERVAL` | Seconds between IoC database synchronization cycles. `0` disables IoC sync. | `360` | both |
| `analysisd.ioc_indexer_connector_max_retries` | `WAZUH_IOC_INDEXER_CONNECTOR_MAX_RETRIES` | Maximum retry attempts for IoC synchronization requests to the Wazuh Indexer. | `3` | both |
| `analysisd.ioc_indexer_connector_retry_interval` | `WAZUH_IOC_INDEXER_CONNECTOR_RETRY_INTERVAL` | Seconds between retry attempts for IoC synchronization. | `5` | both |
| `analysisd.ioc_indexer_connector_sync_batch_size` | `WAZUH_IOC_INDEXER_CONNECTOR_SYNC_BATCH_SIZE` | Maximum number of IoC documents streamed per Wazuh Indexer page while synchronizing IoC databases. | `1000` | both |
| `analysisd.content_pit_keep_alive` | `WAZUH_CONTENT_PIT_KEEP_ALIVE` | Lease duration requested for the Point-in-Time snapshot each content download reads from. Shared by ruleset and IoC synchronization. Validated when the content topics are registered at start-up: `<n><unit>` with an integer `n` and unit `nanos`, `micros`, `ms`, `s`, `m`, `h` or `d` in lower case, for a lease of at least 1 ms; surrounding spaces are ignored. `5m`, `300s` and ` 5m ` are accepted; `5M`, `1.5m` and `5` are rejected and the engine fails to start with an error naming the value (the formats were checked against OpenSearch). | `5m` | both |
| `analysisd.content_consumer_cache_seconds` | `WAZUH_CONTENT_CONSUMER_CACHE_SECONDS` | How long a CTI consumer readiness answer may be reused across content topics watching the same consumer. Keeps the IoC types from probing once each. | `5` | both |
| `analysisd.content_consumer_retry_interval` | `WAZUH_CONTENT_CONSUMER_RETRY_INTERVAL` | Seconds before retrying a content cycle that was deferred because its CTI consumer was not ready. Shorter than a full sync interval on purpose: a consumer that is briefly busy should not cost a whole cycle. `0` is treated as `1`. | `60` | both |
| `analysisd.ioc_kvdb_block_cache_bytes` | `WAZUH_IOC_KVDB_BLOCK_CACHE_BYTES` | Capacity in bytes of the one RocksDB block cache shared by all IoC stores; it bounds the data blocks they keep in memory, loads included (a load reads without filling the cache). `0` disables block caching: lookups then read through the operating system page cache. Allowed range: `0` to `4294967296`, else the engine fails to start. | `67108864` | both |

### Geo

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.geo_sync_interval` | `WAZUH_GEO_SYNC_INTERVAL` | Seconds between GeoIP database synchronization cycles. `0` disables GeoIP sync. | `86400` (1 day) | both |
| `analysisd.geo_db_path` | `WAZUH_GEO_DB_PATH` | Directory holding the downloaded GeoIP (MaxMind) database. Only read while GeoIP sync is enabled. | `/var/wazuh-manager/data/mmdb` | both |
| `analysisd.geo_manifest_url` | `WAZUH_GEO_MANIFEST_URL` | URL of the GeoIP database manifest used to check for updates. | `https://api.cloud.wazuh.com/maxmind_geoip/manifest.json` | both |
| `analysisd.geo_download_timeout` | `WAZUH_GEO_DOWNLOAD_TIMEOUT` | Timeout in milliseconds for downloading the GeoIP database. | `60000` (60 s) | both |

> **Note:** a default installation downloads the GeoIP databases from the Wazuh cloud manifest above. To use another
> manifest (a mirror, for example), set the option in `/etc/wazuh-manager/wazuh-manager-internal-options.conf` and
> restart the manager:
>
> ```ini
> analysisd.geo_manifest_url=https://<your-manifest-host>/<path>/manifest.json
> ```
>
> The `WAZUH_GEO_MANIFEST_URL` environment variable overrides the file, but the `wazuh-manager` systemd unit sets no
> environment, so it only reaches an engine started by hand (or in standalone mode, where the file is not read),
> until a `systemctl start|restart wazuh-manager` or a Server API restart or reload restarts it inside the unit.

### Time-zone database

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.tzdb_path` | `WAZUH_TZDB_PATH` | Directory holding the local IANA time-zone database used by the engine. | `/var/wazuh-manager/data/tzdb` | both |
| `analysisd.tzdb_auto_update` | `WAZUH_TZDB_AUTO_UPDATE` | Whether the engine automatically downloads time-zone database updates. | `false` | both |
| `analysisd.tzdb_force_version_update` | `WAZUH_TZDB_FORCE_VERSION_UPDATE` | Time-zone database version to force-install, overriding auto-detection. Empty means no forced version. | `""` | both |

### Stream log

The events streams (one channel per `file` output, named `<space>-<file value>`, written as `.json`) and the
dumper stream (channel `event-dumps`, written as `.log`) share these settings; each one is read once for the events
streams and once for the dumper stream. A channel's files are
`<streamlog_base_path>/<channel>/<pattern>.<extension>`, and `<channel>.<extension>` in the channel directory
links to the current file.

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.streamlog_base_path` | `WAZUH_STREAMLOG_BASE_PATH` | Base directory for the events and dumper stream-log files. | `/var/wazuh-manager/logs/` | both |
| `analysisd.streamlog_compress` | `WAZUH_STREAMLOG_SHOULD_COMPRESS` | Whether rotated stream-log files (events and dumper) are compressed. | `true` | both |
| `analysisd.streamlog_compression_level` | `WAZUH_STREAMLOG_COMPRESSION_LEVEL` | Compression level applied to rotated stream-log files (events and dumper). Allowed range: `1` to `9`, else the engine fails to start (also while `analysisd.streamlog_compress` is `false`). | `5` | both |
| `analysisd.streamlog_events_pattern` | `WAZUH_STREAMLOG_EVENTS_PATTERN` | File-name pattern for the events stream log, relative to `analysisd.streamlog_base_path`. | `${YYYY}/${MMM}/wazuh-${name}-${DD}` | both |
| `analysisd.streamlog_events_max_size` | `WAZUH_STREAMLOG_EVENTS_MAX_SIZE` | Maximum size in bytes of one events stream-log file before rotation. `0` disables size-based rotation; a value below `1048576` (1 MB) is raised to 1 MB. | `0` | both |
| `analysisd.streamlog_events_buffer_size` | `WAZUH_STREAMLOG_EVENTS_BUFFER_SIZE` | Capacity, in messages, of the events stream log's write queue (`0` means the default). | `1048576` | both |
| `analysisd.streamlog_dumper_pattern` | `WAZUH_STREAMLOG_DUMPER_PATTERN` | File-name pattern for the dumper stream log, relative to `analysisd.streamlog_base_path`. | `${YYYY}/${MMM}/wazuh-${name}-${DD}` | both |
| `analysisd.streamlog_dumper_max_size` | `WAZUH_STREAMLOG_DUMPER_MAX_SIZE` | Maximum size in bytes of one dumper stream-log file before rotation. `0` disables size-based rotation; a value below `1048576` (1 MB) is raised to 1 MB. | `0` | both |
| `analysisd.streamlog_dumper_buffer_size` | `WAZUH_STREAMLOG_DUMPER_BUFFER_SIZE` | Capacity, in messages, of the dumper stream log's write queue (`0` means the default). | `1048576` | both |
| `analysisd.streamlog_max_files` | `WAZUH_STREAMLOG_MAX_FILES` | Maximum number of rotated files kept in each stream-log channel directory (applied to the events and the dumper channel separately) before the oldest is deleted. | `90` | both |
| `analysisd.streamlog_max_accumulated_size` | `WAZUH_STREAMLOG_MAX_ACCUMULATED_SIZE` | Maximum total disk size of the rotated files in each stream-log channel directory (applied to the events and the dumper channel separately). | `21474836480` (20 GB) | both |

### Event dumper

The event dumper exists only while `analysisd.server_enable_event_processing` is `true`; without it the
`/_internal/event-dumper/*` routes answer `500`. Its files are
`<streamlog_base_path>/event-dumps/<YYYY>/<MMM>/wazuh-event-dumps-<DD>.log` (by default under
`/var/wazuh-manager/logs/event-dumps/`), with `event-dumps.log` in the same channel directory linked to the current
file.

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.dumper_enabled` | `WAZUH_DUMPER_ENABLED` | Whether the event dumper, which writes every incoming event to the dumper stream log, is active at start-up. The private API routes `/_internal/event-dumper/activate` and `/_internal/event-dumper/deactivate` switch it until the next restart. | `false` | both |

### Engine API server

| Setting | Env var | Description | Default | Mode |
|:--|:--|:--|:--:|:--:|
| `analysisd.server_api_socket` | `WAZUH_SERVER_API_SOCKET` | Unix domain socket path for the engine's HTTP API server. Do not change it on a manager: the readiness probe of `wazuh-manager-control start` and the Server API use the fixed default path. | `/var/wazuh-manager/queue/sockets/engine-api-http.sock` | both |
| `analysisd.server_api_timeout` | `WAZUH_SERVER_API_TIMEOUT` | Tester timeout in milliseconds: how long a test run (`/logtest`, `/_internal/tester/run/post`) waits for the event's result before answering `400` with `Timeout waiting for ingestTest`. Allowed range: `1` to `2147483647`, else the engine fails to start. | `5000` (5 s) | both |
| `analysisd.server_api_payload_max_bytes` | `WAZUH_SERVER_API_PAYLOAD_MAX_BYTES` | Maximum request payload size in bytes for the engine's HTTP API server. `0` means unlimited. A request that declares a larger `Content-Length` is answered `413` (`Payload too large. Max allowed: <n> bytes (<n/1024> KiB).`) before its body is read. `GET /status` and `POST /metrics/*` are capped at 4096 bytes, or at this value when it is lower: a non-zero value is a ceiling for every route. A negative value is clamped to `0` with a warning. | `0` | both |
| `analysisd.server_enriched_events_socket` | `WAZUH_SERVER_ENRICHED_EVENTS_SOCKET` | Unix domain socket path for the engine's enriched-events HTTP ingest server (`POST /events/enriched`). Do not change it on a manager: `wazuh-manager-remoted` and the vulnerability scanner send events to the fixed default path. | `/var/wazuh-manager/queue/sockets/engine-ingest-http.sock` | both |
| `analysisd.server_enriched_events_max_body_bytes` | `WAZUH_SERVER_ENRICHED_EVENTS_MAX_BODY_BYTES` | Largest batch body the ingest server accepts. A request that declares a larger `Content-Length` is answered `413` before its body is read, so the producer splits the batch. Range `33554432..1073741824` (32 MiB to 1 GiB): the minimum keeps the cap above `wazuh-manager-remoted`'s default decoded-body limit. Keep it at or above [`remoted.auth_max_decoded_body_size`](../remoted/configuration.md#remotedauth_max_decoded_body_size): remoted forwards a batch as decoded, and one the engine refuses here reaches the agent as a `503` it retries rather than a `413` it splits. `wazuh-manager-remoted` reads this key from the internal options file (not the environment variable) at start, lowers its decoded cap to it with a warning, and warns when its wire cap [`remoted.auth_max_body_size`](../remoted/configuration.md#remotedauth_max_body_size) is above it; a value it cannot read as an integer in this range is reported with a warning and not compared, and never stops remoted. | `67108864` (64 MiB) | both |
| `analysisd.server_enriched_events_max_connections` | `WAZUH_SERVER_ENRICHED_EVENTS_MAX_CONNECTIONS` | Concurrent connections the ingest server keeps open (one per batch). Past it a new connection is answered `503`. Also the length of the ingest work queue. Range `16..65536`. | `1024` | both |
| `analysisd.server_enriched_events_max_inflight_bytes` | `WAZUH_SERVER_ENRICHED_EVENTS_MAX_INFLIGHT_BYTES` | Bytes of batches the ingest server holds at once, from the moment a batch is admitted until its handling ends. A batch that does not fit right now is answered `503`. Each batch is charged its body plus a fixed per-request overhead of the transport (header and read buffers, connection state; about 0.3 MiB with the defaults), so a budget smaller than one maximum-size batch plus that overhead is raised to it at start, with a warning: a batch of exactly `analysisd.server_enriched_events_max_body_bytes` is always admissible. At least `analysisd.server_enriched_events_max_body_bytes`, at most `8589934592` (8 GiB). | `268435456` (256 MiB) | both |
| `analysisd.server_enriched_events_max_events_per_batch` | `WAZUH_SERVER_ENRICHED_EVENTS_MAX_EVENTS_PER_BATCH` | Events (`E ` lines) one batch may carry. A batch with more is answered `413` and none of its events is queued, so the producer splits the batch and sends it again, as for a body over `analysisd.server_enriched_events_max_body_bytes`. Range `1..1048576`. `wazuh-manager-remoted` reads this key from the internal options file (not the environment variable) at start and sends the events queued for a pre-5.0 agent in batches of at most this many. | `65536` | both |
| `analysisd.server_enriched_events_max_event_bytes` | `WAZUH_SERVER_ENRICHED_EVENTS_MAX_EVENT_BYTES` | Largest event, in bytes as received, the ingest server queues. A larger event is dropped and counted in `server.events.oversized`; the rest of its batch is queued and the batch is answered `200`. At least `65536` (the largest event of a pre-5.0 agent), at most `analysisd.server_enriched_events_max_body_bytes`. | `1048576` (1 MiB) | both |
| `analysisd.server_enable_event_processing` | `WAZUH_SERVER_ENABLE_EVENT_PROCESSING` | Master switch for the event-processing pipeline (indexer connector, stream loggers, raw-event indexer, remote-conf and CM/IOC sync, dumper, enriched-events HTTP server). With `false` the manager starts but processes no events: there is no event dumper (its routes answer `500`), and `GET /status` — which the readiness probe of `wazuh-manager-control start` uses — answers with no `spaces` or `ioc` entries and `ready: false`. | `true` | both |
| `analysisd.api_resource_payload_max_bytes` | `WAZUH_SERVER_API_MAX_RESOURCE_PAYLOAD_SIZE` | Maximum payload size in bytes accepted for a resource in the engine's HTTP API server. | `50000` | both |
| `analysisd.api_resource_kvdb_payload_max_bytes` | `WAZUH_SERVER_API_MAX_RESOURCE_KVDB_PAYLOAD_SIZE` | Maximum payload size in bytes accepted for a KVDB resource in the engine's HTTP API server. | `100000` | both |

## Configuration examples

The built-in defaults, written out (adding these lines changes nothing):

```ini
# Event queue
analysisd.event_queue_size=131072
analysisd.event_queue_eps=0
analysisd.event_queue_max_bytes=67108864

# Indexer connector
analysisd.indexer_bulk_max_bytes=8388608
analysisd.indexer_flush_interval=20

# Synchronization
analysisd.remote_conf_sync_interval=120
analysisd.cm_sync_interval=120

# Database updates
analysisd.ioc_sync_interval=360
analysisd.ioc_kvdb_block_cache_bytes=67108864
analysisd.geo_sync_interval=86400
```

A larger queue and bulk payload for a high event rate, with more frequent synchronization:

```ini
analysisd.event_queue_size=262144
analysisd.event_queue_max_bytes=134217728
analysisd.indexer_queue_max_bytes=134217728
analysisd.indexer_bulk_max_bytes=33554432
analysisd.indexer_flush_interval=5
analysisd.remote_conf_sync_interval=60
analysisd.cm_sync_interval=60
```

A smaller footprint for a constrained host. The rate cap drops every event above 100 per second once the queue is
full, so set it only when that loss is acceptable:

```ini
analysisd.event_queue_size=8192
analysisd.event_queue_eps=100
analysisd.indexer_bulk_max_bytes=1048576
analysisd.indexer_flush_interval=60
analysisd.remote_conf_sync_interval=600
analysisd.cm_sync_interval=7200
```

### Tuning notes

- **Event queue.** `analysisd.event_queue_size` (at least `8192`) and `analysisd.event_queue_max_bytes` bound the
  router input queue by count and by bytes; whichever fills first drops new events. The bytes of an event are its
  text plus the header of its batch plus 128 bytes, so with the defaults the byte limit is reached first once events
  and their header average more than about 380 bytes. `analysisd.event_queue_eps` caps how fast the queue is
  drained, so any non-zero value trades event loss for CPU.
- **Batch limits.** `analysisd.server_enriched_events_max_events_per_batch` and
  `analysisd.server_enriched_events_max_event_bytes` bound what one request can put in the queue. Raise the second
  only for agents configured to send events larger than 1 MiB. A batch over the first is answered `413` and its
  producer splits it, so the cap costs extra requests, not events: with the agents' default batch size
  (`<client><batch><size>`, 1 MiB) it is reached only by events that average less than 16 bytes, with a 32 MiB
  batch by events of about 500 bytes. Raise it together with the batch size to avoid those extra requests, and do
  not lower it far below what the agents send: a 5.x agent reacts to a `413` by halving its batch size in bytes
  and grows it back after each accepted request, so against a low event cap about every other request is
  refused and delivery slows down several times.
- **Checking a change.** `wazuh-manager-control check` refuses a value of an ingest limit outside its range, as a
  start does, so run it before a restart.
- **Indexer bulk.** A smaller `analysisd.indexer_bulk_max_bytes` and a shorter `analysisd.indexer_flush_interval`
  deliver events to `wazuh-indexer` sooner, in more requests; larger values send fewer, bigger requests.
  `analysisd.indexer_queue_max_bytes` bounds what waits for the indexer, per write bucket (`events` and `raw`), and
  `analysisd.indexer_client_global_quota_bytes` bounds both together (see
  [Indexer connector settings](#indexer-connector-settings)).
- **Synchronization.** Shorter `analysisd.cm_sync_interval`, `analysisd.ioc_sync_interval` and
  `analysisd.geo_sync_interval` pick up content changes sooner at the cost of more requests to `wazuh-indexer`
  (content, IOCs) and to the GeoIP manifest URL.

## API access

The engine exposes its HTTP API over a **Unix domain socket**, `/var/wazuh-manager/queue/sockets/engine-api-http.sock`
(`analysisd.server_api_socket`) — not a TCP port. Requests and responses are JSON, validated against protobuf
schemas. Routes, bodies and responses are described in the [API Reference](api-reference.md). Reach it with
`curl --unix-socket`, as root or a member of the `wazuh-manager` group:

```bash
curl -s --unix-socket /var/wazuh-manager/queue/sockets/engine-api-http.sock http://localhost/status
```

The `engine-suite` CLIs (`engine-public`, `engine-private`, `engine-router`, `engine-test`, `engine-event-dumper`)
wrap these calls. They are not installed with the manager — see [Internal Tools](internal-tools.md).

## Monitoring

### Check engine status

```bash
# Process
ps aux | grep wazuh-manager-analysisd

# Readiness of the content spaces, IOC and GeoIP databases (GET /status)
curl -s --unix-socket /var/wazuh-manager/queue/sockets/engine-api-http.sock http://localhost/status
```

### View engine logs

```bash
# Engine log lines (tag wazuh-manager-analysisd)
tail -f /var/wazuh-manager/logs/wazuh-manager.log | grep wazuh-manager-analysisd

# Events written by a `file` output: one channel directory per <space>-<file value>
tail -f /var/wazuh-manager/logs/<channel>/<YYYY>/<MMM>/wazuh-<channel>-<DD>.json
```

### Performance metrics

The metric names are listed in [Available metric names](README.md#available-metric-names).

```bash
# List all registered metric names
curl -s --unix-socket /var/wazuh-manager/queue/sockets/engine-api-http.sock \
  -X POST http://localhost/metrics/list \
  -H "Content-Type: application/json" -d '{}'

# Get a single metric's value, e.g. the global event-processing counter
curl -s --unix-socket /var/wazuh-manager/queue/sockets/engine-api-http.sock \
  -X POST http://localhost/metrics/get \
  -H "Content-Type: application/json" -d '{"instrumentName": "router.events.processed"}'

# Dump every metric (global + per-space) in one call
curl -s --unix-socket /var/wazuh-manager/queue/sockets/engine-api-http.sock \
  -X POST http://localhost/metrics/dump \
  -H "Content-Type: application/json" -d '{}'
```

### Queue monitoring

`router.queue.size`, `router.queue.usage.percent`, `router.queue.bytes.usage.percent` and `router.events.dropped`
show the input queue (`router.events.dropped` counts every event the queue refused, whatever its load); `indexer.queue.usage.percent` and `indexer.events.dropped` the writes to the indexer (the
`events` and `raw` buckets of the indexer client, see [Indexer metrics](README.md#indexer-metrics); the
`indexer_client.bucket.analysisd.*` metrics break them down by bucket and cause, see
[Indexer client metrics](README.md#indexer-client-metrics)). When the input
queue has stayed contended (at least 90% full, by count or by bytes) for 10 minutes, the engine logs a warning with the events dropped meanwhile, and repeats
it at most every 10 minutes while the contention lasts:

```bash
grep "Event queue has remained contended" /var/wazuh-manager/logs/wazuh-manager.log
```

## Troubleshooting

### Engine won't start

`wazuh-manager-control start` reports `wazuh-manager-analysisd did not start correctly.` and one of the readiness
messages listed in [Command-line options](#command-line-options). The engine prints the cause of a start-up failure
to stderr just before those messages: on the terminal for `wazuh-manager-control start`, or in the journal
(`journalctl -u wazuh-manager`) when systemd starts the manager. The cause is also recorded in the log, together
with the engine's other lines:

```bash
grep wazuh-manager-analysisd /var/wazuh-manager/logs/wazuh-manager.log | grep -E "ERROR|CRITICAL|WARNING"
```

- `Error loading configuration: Invalid value for key '<key>' … Expected …` or `… Allowed range: …` — a bad
  `analysisd.*` value (or `WAZUH_*` variable, named in the message); fix the line in
  `wazuh-manager-internal-options.conf`. `wazuh-manager-control check` (or `wazuh-manager-analysisd -t`) reports the
  same error without stopping the manager.
- A permission error naming a path under `/var/wazuh-manager` — a path the engine writes at runtime (`data/store`,
  `data/ruleset`, `data/kvdb-ioc`, `data/mmdb`, `data/tzdb`, `logs/<channel>/`) is not owned by `wazuh-manager`,
  typically because it was created by hand as `root`. With the daemon stopped, restore it with
  `chown -R wazuh-manager:wazuh-manager <path>` (see [Process privileges](#process-privileges)).
- `Could not initialize the indexer client: indexer client: … (invalid_config)` — an `analysisd.indexer_client_*` key that
  is unknown, empty, not an unsigned integer or out of range; an `analysisd.indexer_client_*` key and the connector key
  that feeds it set to different values; or an `analysisd.indexer_queue_max_bytes` quota that cannot hold one bulk (see
  [Indexer client settings](#indexer-client-settings)). The message names the key. `wazuh-manager-control check` (or
  `wazuh-manager-analysisd -t`) reports the same reason as `Error loading configuration: indexer client: …` without
  stopping the manager.
- `Invalid PIT keepAlive '<value>'` — `analysisd.content_pit_keep_alive` is not a valid lease (see
  [Synchronization](#synchronization)).

### Events being dropped

**Cause:** the router input queue is full (by count or by bytes), or the EPS cap keeps it from draining.

1. Increase the queue (defaults `131072` events, `67108864` bytes):
   ```ini
   analysisd.event_queue_size=262144
   analysisd.event_queue_max_bytes=134217728
   ```
2. Remove the EPS cap (`0`, the default, means unlimited):
   ```ini
   analysisd.event_queue_eps=0
   ```
3. Restart the manager, checking the configuration first so a refused start does not leave it down:
   ```bash
   /var/wazuh-manager/bin/wazuh-manager-control check && systemctl restart wazuh-manager
   ```

If `router.events.dropped` stays flat but `indexer.events.dropped` grows, the events are lost on the way to the
indexer instead: a write bucket is full (the indexer is slower than the event rate, or unreachable), or `_bulk`
requests fail (see [Indexer metrics](README.md#indexer-metrics) for every cause). Drops on a full
bucket are only counted. An event the client refuses outright logs one warning, and nothing more until events are
accepted again:

```bash
grep "The indexer client refused an event" /var/wazuh-manager/logs/wazuh-manager.log
```

`indexer.queue.usage.percent` at 100 means new events are being dropped. Raise `analysisd.indexer_queue_max_bytes`
(and `analysisd.indexer_client_global_quota_bytes` if twice the bucket quota exceeds it) to absorb longer outages, at
the memory cost described in [Indexer connector settings](#indexer-connector-settings).

### Slow delivery to the indexer

**Cause:** the bulk buffer waits for its size threshold or its flush timer.

1. Reduce the bulk size (default `8388608`, 8 MB):
   ```ini
   analysisd.indexer_bulk_max_bytes=1048576
   ```
2. Reduce the flush interval (default `20` seconds):
   ```ini
   analysisd.indexer_flush_interval=5
   ```

### Synchronization failures

**Cause:** `wazuh-indexer` unreachable, its content not ready, or an indexer node stopped during a download.

1. Check the connector warnings, tagged `[CMSync]`, `[CM::Sync]` and `[IOC::Sync]`:
   ```bash
   grep -E "CMSync|CM::Sync|IOC::Sync" /var/wazuh-manager/logs/wazuh-manager.log
   ```
2. Check the `<indexer>` section of `wazuh-manager.conf` and the indexer credentials in the keystore (see
   [Configuration sources](#configuration-sources)).
3. Check the per-space state with `GET /status`.
4. Attempts that fail with `Search request failed with status 500: … search_phase_execution_exception`,
   `Failed to create PIT. … Status code: 503` or `Policy download for space '<space>' ended after <n> of <total>
   documents` mean the indexer could not answer for every shard, usually because a node was restarting. Nothing
   partial was imported and the deployed route stays; the next cycle synchronizes once the node is back.
5. An IOC type that fails three cycles in a row logs one error, then warnings again while the failures go on:
   ```
   [IOC::Sync] IOC type '<type>' failed to synchronize 3 times in a row; IOC detection for it uses the previous version: <error>
   ```
   `the previous version` means the IOCs of the last successful synchronization are still used; `no data` means
   detection has no IOCs of that type (none was synchronized, or its local database is missing or empty).
   Cycles skipped because the indexer content is not ready do not count. The count lives in memory and restarts
   with the manager.
6. `[IOC::Sync] Database '<db>' for IOC type '<type>' exists but holds no IOCs; forcing a full resync` means the
   local IOC database holds no IOCs although a hash is stored for it: the same cycle downloads it again.
   That forced download clears the stored hash once the download has started, so if it fails from then on,
   `GET /status` reports the type with no hash and `available` false until a synchronization of it succeeds. A
   failure before that (the indexer content is not ready, or its hash cannot be read) keeps the stored hash, and
   the type stays `available` with its empty database.
   It is also logged once after each restart for an IOC type that is empty in the indexer, which is then
   downloaded once more, and on the first cycle after a manual synchronization from a file for every IOC type the
   file did not include: that synchronization replaces all six databases, so those types are downloaded from the
   indexer again.
   An IOC database registered at start-up whose directory is missing no longer stops the engine; the next
   synchronization, scheduled or manual, fills it. A manual synchronization of the file that is already loaded
   (same hash) is repeated only for that case: a database that exists but holds no IOCs does not repeat it,
   because a file with no IOCs of a type leaves that database empty.
7. While an IOC type downloads, a page the indexer keeps throttling (`429`, for example its heap circuit breaker)
   until the read's deadline is asked again on the same point in time and cursor, with half the IOCs; each retry
   logs a warning:
   ```
   The indexer throttled a page of '<topic>' (<reason>); asking it again with <hits> hits (retry <n> of 3).
   ```
   The download goes on from where it stopped. After 3 retries in a row of the same page, or when another read
   could not end before the point in time expires, the type fails as in item 5. Retries that recur on every cycle
   mean the indexer is short of memory for the page size: lower `analysisd.ioc_indexer_connector_sync_batch_size`
   or give the indexer more heap.

## See also

- [Engine](README.md) — data flow, assets, metrics and debugging
- [API Reference](api-reference.md) — engine API endpoints
- [Architecture](architecture.md) — engine modules
- [Helper Functions Reference](ref-helper-functions.md), [Parsers Reference](ref-parser.md),
  [Outputs Reference](ref-output.md)
- [Manager Configuration Reference](../../configuration/manager/README.md) — all manager configuration options
