# Manager Configuration

Configuration reference for Wazuh manager components. The manager configuration is a **YAML** file validated
against a JSON schema (the agent keeps its own XML `ossec.conf`, read by the legacy parser).

## Configuration Files

| File | Location | Mode | Description |
|------|----------|------|-------------|
| `wazuh-manager.yml` | `/etc/wazuh-manager` | 660 `root:wazuh-manager` | Main configuration: a YAML mapping with one top-level key per section (see [the generated reference](reference.md)) |
| `wazuh-manager.yml.new` | `/etc/wazuh-manager` | 660 `root:wazuh-manager` | DEB upgrades only: the regenerated defaults, left next to the active file for comparison; nothing reads it |
| `wazuh-manager.conf.deprecated_backup` | `/etc/wazuh-manager` | as the original | After an upgrade from 5.0: the XML file that was converted to `wazuh-manager.yml`, kept unchanged; nothing reads it |
| `wazuh-manager.schema.json` | `/etc/wazuh-manager` | 640 `root:wazuh-manager` | JSON Schema (draft-04) of the file; installed copy of `src/shared_modules/manager_config/schema/wazuh-manager.schema.json`, replaced on every install and upgrade (product, not configuration). No binary reads it — each one embeds the copy it was built with, so editing it changes nothing they accept; the Python framework reads it for the section names |
| `wazuh-manager-internal-options.conf` | `/etc/wazuh-manager` | 640 `root:wazuh-manager` | Internal tuning parameters (`key=value`); ships with comments only, the defaults are compiled in, and an existing file is kept |
| `api.yaml` | `/var/wazuh-manager/api/configuration/` | 660 `root:wazuh-manager` | REST API configuration (see [Server API configuration](../../modules/server-api/configuration.md)). Also installed (660) on a worker, which runs no API but still checks it at every start (`wazuh-manager-apid -t`, error 20), and whose `wazuh-manager-clusterd` reads it when it starts and applies it to the requests the master forwards — for example the `upload_configuration` limits of a `PUT /cluster/{node_id}/configuration` aimed at that node |

`wazuh-manager.yml` is **generated, not shipped**: the installer and the packages write it once
(`src/init/gen_wazuh.sh conf manager <dist> <version>` prints the same document) from the templates in
`etc/templates/config/generic/manager/` and the `remote` section `WriteRemote()` writes, validate it with
`wazuh-manager-conf --skip-file-checks validate` and install it. Upgrades preserve it; DEB upgrades leave the
regenerated defaults next to it as `wazuh-manager.yml.new`. An upgrade from 5.0 converts the XML
`wazuh-manager.conf` to `wazuh-manager.yml` (see `migrate-to-yml` below and [Upgrade](../../upgrade.md)).

The generated file is the installer's choice, not the schema defaults: it enables the legacy listener
(`remote.legacy`, `1514/tcp`, absent and so disabled by default), sets `auth.purge` to `true` (default `false`),
names `https://127.0.0.1:9200` in `indexer.hosts` with the CA
`/etc/wazuh-manager/certs/indexer-ca.pem`, and writes a random `cluster.key`; it has no `wdb` or `task-manager`
section, so those take their defaults. A source installation that answers no to the enrollment service
writes `auth.disabled` and `auth.use_password` as `true` and `false` instead (`auth.use_password` defaults to
`true`). The `WAZUH_REMOTE_*` variables that change the `remote` section at
installation are listed in [Installation variables](../../getting-started/installation.md#installation-variables).
`wazuh-manager-conf dump` prints what is in effect.

### YAML rules

The file is one YAML document whose top-level keys are the sections; under them, options nest as in the
reference (`remote.https.port` is `port` under `https` under `remote`). Values are typed by YAML 1.2 alone, and
the schema then judges them:

- **Booleans** are `true` and `false`, also written `True`, `TRUE`, `False` or `FALSE` (YAML 1.2's spellings).
  `yes`, `no`, `on` and `off` are strings, so `use_password: yes` is refused with a hint to write `true` or `false`.
- **Numbers** are plain digits (`port: 1515`). A quoted value is always a string, so `port: "1515"` is refused.
  Durations and sizes take either form (`interval: 300`, `interval: "5m"`).
- **Strings** may be plain or quoted. Quote a value that YAML would otherwise read as another type (`"1.0"`,
  `"true"`, `"0x10"`) or that holds `: ` or ` #`; `wazuh-manager-conf migrate-to-yml` quotes every string.
- **Enumerated values** are written exactly as the schema spells them: `protocol: ["tcp", "udp"]`, not `TCP`.
  The XML file of 5.0 accepted any case; a converted file already carries the schema's spelling.
- **Lists** are YAML sequences, in block (`- "tcp"`) or flow (`["tcp", "udp"]`) style. A list with one item is
  still a list.
- **An empty value** (`key:` with nothing after it) is null and refused, as are `null`, `Null`, `NULL` and `~`:
  write `""`, `[]` or `{}`.

The whole file is refused, with only one line naming `invalid YAML: line L, column C: <reason>`, for a YAML
syntax error, more than 16 nested collections, a key longer than 256 bytes, an anchor or alias
(`&a`, `*a`), a merge key (`<<`), a tag (`!!str`, `!x`), any directive other than `%YAML 1.2`, or a second document
(`---` after content). A duplicate key (the first occurrence is kept), a key that is not a string (`1515: x`,
`true: x`), and the NUL character in a quoted value or key (`"\0"`) are reported on their pointer while the rest of
the file is still validated; past the first 100 such problems, one last line counts the rest
(`N more problems in the YAML text are not listed`). A file over 1 MiB is refused whole as well, with
`configuration file larger than 1048576 bytes: <file>`. Comments (`# …`) are allowed anywhere and ignored.

A control character typed into the file as is (any but tab, line feed and carriage return, DEL included) makes the
whole file invalid YAML, in a comment too. Written as an escape in a double-quoted string (`"\x01"`, `"\t"`), it is a
value like any other: each option's own rules accept or refuse it. NUL alone is refused in every form.

## Validation and tools

- `bin/wazuh-manager-conf [-f <file>] [-H <home>] [--skip-file-checks] <command>` reads
  `/etc/wazuh-manager/wazuh-manager.yml` unless `-f` names another file (`-H` never moves it: it sets the
  home that relative paths inside the file resolve against); `-H` defaults to
  `$WAZUH_MANAGER_HOME`, else the parent of the `bin/` directory holding the program. `-V` prints the
  version. Exit status: `0` success, `1` invalid configuration, missing file or usage error, `2` key not
  set (`get`). When `wazuh-manager.yml` is missing and the previous version's `wazuh-manager.conf` is beside it,
  the not-found error adds the command that converts it,
  `<home>/bin/wazuh-manager-conf -f /etc/wazuh-manager/wazuh-manager.conf migrate-to-yml --replace`, naming the
  `wazuh-manager-conf` of the same installation; the daemons (in their `(1244)` line) and `wazuh-manager-certs`
  add the same sentence. `validate` given an XML file (its first character is `<`, such as the 5.0 file passed
  with `-f`) adds a last line saying so, with `wazuh-manager-conf -f <file> migrate-to-yml` to convert it.
  - `validate` checks the YAML rules above, the schema (types, ranges, enums, unknown options, the address
    syntax of `remote.legacy.local_ip` and `remote.https.bind_addr`, the lengths the daemons cap), the
    cross-field rules (a certificate and its key set together — `remote.https.certificate`/`key` and
    `auth.ssl_manager_cert`/`ssl_manager_key` only; the `indexer.ssl` pair is not paired here — no `.`/`..` segment in
    `remote.https.global_prefix`, distinct listener ports — `remote.legacy.port` counts only when the legacy
    listener is enabled and `auth.port` only while authd's port-1515 listener starts; the Server API port,
    55000 by default, lives in `api.yaml` and is **not** compared with them) and, unless `--skip-file-checks`, the existence of the
    certificate files the configuration names (`remote.https.certificate`, `key`, `ca`,
    `ca_certificate`, `auth.ssl_agent_ca`, `ssl_manager_cert`, `ssl_manager_key`) and, also unless
    `--skip-file-checks`, that every `indexer.ssl` file (each listed CA, `certificate`, `key`) is named directly in
    `/etc/wazuh-manager/certs` — the rule the credential check applies at start, so a 4.x
    `/etc/filebeat/certs/...` path is refused here with
    `(1244): Invalid configuration at '/indexer/ssl/certificate_authorities/0': /etc/filebeat/certs/root-ca.pem is outside /etc/wazuh-manager/certs, [...]`.
    Whether the `indexer.ssl` files exist is left to the start, which may import them from a co-located
    indexer. Also unless `--skip-file-checks`, an `https://` entry in `indexer.hosts` with an empty
    `indexer.ssl.certificate_authorities` needs a system CA bundle on the host, the one the indexer client
    then verifies with; without it the line is
    `(1244): Invalid configuration at '/indexer/ssl/certificate_authorities': no certificate authority to verify the indexer with: [...]`.
    On success it prints one line on standard output naming the file it checked,
    `/etc/wazuh-manager/wazuh-manager.yml: configuration is valid.` (with `(referenced files not checked)` before
    the period under `--skip-file-checks`), and exits `0`; on failure it prints every problem it finds in one run, one line each,
    with the JSON pointer of the offending option:
    `(1244): Invalid configuration at '/remote/legacy/port': does not satisfy 'maximum' [...]`
    (`'/'` for syntax problems, which name the line instead). The lines come in three groups: duplicate
    and non-string keys first, then the schema violations, each group in the order of the file, then the
    cross-field rules in a fixed order. A
    whole-file refusal (a YAML syntax error or a construct the file may not use) is the only line, since
    nothing after it can be read. A key the schema does not know (a 4.x section such as `syscheck`) is one
    line whatever it holds. `wazuh-manager-control`
    runs the same `validate` before a start, so its refusal and the manager log list every problem too;
    the daemons' own `-t` and the other `wazuh-manager-conf` commands stop at the first. A missing file is
    `(1239): Configuration file not found: '<file>'.`; a file that exists but cannot be read is
    `(1244): Invalid configuration at '/': configuration file cannot be read: <file>: <reason>.`
  - Durations and sizes are judged to the limits the daemons read them with: a size is at least one byte
    in any unit (`0K` is refused), and a duration or size has at most as many digits as its unit allows
    without overflowing a reader (a duration at most 999999999 seconds; the limits per unit are in
    [the reference](reference.md)). `cluster.bind_addr` must be a host name or an IP address, and every
    `indexer.hosts` entry an `http://` or `https://` URL that names a host.
  - What `validate` does not judge, and the start does: the `indexer.ssl` certificate and key (both default
    to empty, so one set without the other passes `validate` and the API's `PUT`; the credential check refuses
    it at the next start with `INVALID indexer.ssl.<missing>: must be set together with indexer.ssl.<other>`,
    error 22), whether the `indexer.ssl` files exist, where the other TLS files lie and what they hold (the
    credential check refuses a path outside `/etc/wazuh-manager/certs` for `remote.https.certificate`,
    `remote.https.key`, `remote.https.ca_certificate`, `auth.ssl_manager_cert` and `auth.ssl_manager_key`
    (the `auth` pair whatever `auth.disabled` says) — `remote.https.ca` and
    `auth.ssl_agent_ca` are not confined — and an expired or mismatched pair —
    [Credentials](../../getting-started/credentials.md)), the internal options (read by each daemon and
    judged by its `-t`), and what only a running system shows (an
    address this host does not have, a port another program holds). The API's `PUT` runs the same
    `validate`, so it has the same limits.
    `wazuh-manager-control check` runs the pre-start checks below — validation, the credential check and
    every daemon's `-t` — without stopping or starting anything; it does not run the credential
    resolution (`--prestart`) a real start runs last, so what only that step refuses (an indexer
    password nobody supplied) still refuses the next start. On `restart` and `reload` that step runs
    after the stop, so its refusal leaves the manager stopped. Through those `-t` runs it also judges
    what the TLS files hold: `wazuh-manager-remoted -t` loads `remote.https.certificate` and `key` (and
    `remote.https.ca` when `verification_mode` needs it), and `wazuh-manager-authd -t` loads the
    `auth.ssl_*` files when authd's legacy enrollment listener (1515) will start — authd enabled, with
    `remote_enrollment` and `legacy_enrollment` on; enrollment through the HTTPS listener uses remoted's pair
    and never reads them — so a file that is not a usable PEM certificate, key or CA is
    refused before anything stops. Every internal option a C daemon reads (`remoted.*`, `authd.*`,
    `wazuh_db.*`, `wazuh_modules.*`, the module limits remoted reads, and `wazuh.thread_stack_size`, which
    each daemon reads once, at start, and uses for every thread it starts) is read and range-checked by
    that daemon's `-t`, so
    `check` refuses an out-of-range value before anything stops; with `-d` on the command line
    `remoted.debug`, `authd.debug` and `wazuh_db.debug` are not read at all, by `-t` or by the start.
    `wazuh-manager-authd -t` also opens `/etc/wazuh-manager/client.keys`
    as the service user, the way the start does: read/write when authd is enabled, read-only when it is
    disabled and only `wazuh-manager-remoted` reads the file. A file that user cannot open (for example
    one left `root:root`) is refused with `Unable to open /etc/wazuh-manager/client.keys (key file) for
    reading and writing as user 'wazuh-manager': … It must be owned by wazuh-manager:wazuh-manager with
    mode 0660.` An absent file passes when the start could create it.
  - What even `wazuh-manager-control check` does not judge, so that a value passes it and still stops a
    daemon at start:
    - memory: `remote.legacy.queue_size` is judged by type and range (at most 134217728, which asks for
      1 GiB of queue slots at start), not against what the host can allocate — see the option in
      [the reference](reference.md). A value above 262144 is refused by nothing: `wazuh-manager-conf
      validate` says nothing about it, and only `wazuh-manager-remoted` warns ("Queue size is very high.
      The application may run out of memory.") whenever it reads the configuration — its `-t` included,
      so `check` relays the warning on stderr and still passes;
    - what the cluster protocol can carry: the schema only requires `cluster.name` and `cluster.node_name`
      to be non-empty — the names the handshake cannot carry are listed in
      [Cluster configuration](../../modules/cluster/configuration.md).
  - `get <key.path>` prints one option of the **effective** document (defaults applied): scalars as
    plain text, objects and lists as JSON. A key the effective document does not hold exits `2` with
    `wazuh-manager-conf: '<key.path>' is not set` — an option with no default left out of the file, and
    equally a key the schema does not know (a misspelling is not reported as such). `dump` prints the whole
    effective document.
  - `locate <pointer>...` prints where the values at the JSON pointers given stand in the file, as one JSON array
    with an object `{"pointer", "begin", "end", "line", "column"}` per value found, in the order of the file:
    `begin`/`end` are byte offsets into the UTF-8 text (`end` exclusive), `line`/`column` the 1-based position of
    `begin` (the column in characters). Every occurrence of a duplicate key is listed, and nothing found is `[]`.
    An argument that is not a pointer (`cluster.key` instead of `/cluster/key`) is a usage error. It reads the YAML
    only, with no schema or file checks, and never prints a value; the Server API uses it to mask `cluster.key` in
    the raw file.
  - `migrate-to-yml` converts the XML `wazuh-manager.conf` of 5.0 to YAML; without `-f` it reads
    `/etc/wazuh-manager/wazuh-manager.conf`. The upgrade runs it for you (`--replace`, see
    [Upgrade](../../upgrade.md)); run it by hand to preview a conversion or to convert a file kept elsewhere. The
    YAML holds only the options the file sets (no defaults), in the file's order, every string in double quotes,
    booleans as `true`/`false` and enumerated values in the schema's spelling, under a two-line comment naming
    the converted file; comments in the XML file are not carried over. Before it is printed or written, the YAML is
    read back and must give exactly the same configuration. An invalid file prints every problem as `validate`
    does, exits `1` and writes nothing; a value that is not valid UTF-8 is refused on its pointer, with the hint to
    re-encode the file. No message prints a secret: problems name the option's pointer, and only the
    certificate, key and port rules quote the path or port they are about.
    - Without options, the YAML goes to standard output.
    - `-o <file>` writes it to a new file instead, never over an existing one
      (`wazuh-manager-conf: <file>: the output file already exists`, exit `1`). The file gets the source's
      permissions, and its owner when run as root; on any failure it is removed.
    - `--check` converts in memory and only sets the exit status.
    - `--replace` is the upgrade step, in the directory of the file: it writes `wazuh-manager.yml` beside it
      with the original's owner and permissions, checks the written file, and renames the original to
      `wazuh-manager.conf.deprecated_backup`. It never overwrites an existing file. When `wazuh-manager.yml` already
      exists it changes nothing and, if the XML file is still beside it, warns that the XML file is ignored. When
      the backup already exists, it keeps it, leaves the XML file in place and warns. When there is no XML file it
      does nothing. On success it prints one line, for example
      `/etc/wazuh-manager/wazuh-manager.conf converted to /etc/wazuh-manager/wazuh-manager.yml; original kept as /etc/wazuh-manager/wazuh-manager.conf.deprecated_backup.`;
      a conversion that fails changes no file. It publishes the file with a hard link, so the directory must be on a
      file system that supports them; where it does not (some network volumes), the step fails with nothing changed
      and names the conversion by hand: `-o` to write `wazuh-manager.yml`, then a rename of the XML file to
      `wazuh-manager.conf.deprecated_backup`.

    `-o`, `--check` and `--replace` are exclusive and apply only to `migrate-to-yml`. `--skip-file-checks` and
    `-H` apply as for `validate`.
- `bin/wazuh-manager-control start|restart|reload|check` validates the file first (with
  `--skip-file-checks`) and refuses to start any daemon when it is invalid: the CLI's verdict on stderr
  and as `wazuh-manager-control: ERROR: (1244): …` in `logs/wazuh-manager.log`, then
  `wazuh-manager.yml: Configuration error. Exiting` (`{"error":20,…}` with `-j`). After the credential
  check (errors 22 and 21 — [Credentials](../../getting-started/credentials.md)) it validates the file
  again with the file checks on, then runs each daemon's `-t`; for the C daemons and the engine, `-t`
  validates the whole file, including the files it names. A daemon whose `-t` fails stops the sequence
  with `<daemon>: Configuration error. Exiting` (error 20) and the line
  `wazuh-manager-control: ERROR: <daemon>: Configuration error: <last line of its output>` in
  `logs/wazuh-manager.log`. A start (not `check`) then resolves the credentials (`--prestart`, error 21).
  The first refusal stops the sequence, and the script exits `1` for every refusal: the error codes
  appear only in the `-j` output. A C daemon
  started against an invalid file logs `(1244): Invalid configuration at '<file>': <pointer>: <reason>.`
  in `logs/wazuh-manager.log` and exits; `wazuh-manager-remoted` and `wazuh-manager-authd` add the
  CRITICAL `(1202): Configuration error at '<file>'.`, `wazuh-manager-db` the CRITICAL
  `Invalid configuration block for Wazuh-DB.`. The engine prints
  `Error loading configuration: <pointer>: <reason>` on stderr instead.
  `WAZUH_CONF` (a file name under `/etc/wazuh-manager`, default `wazuh-manager.yml`) moves only what
  the control script itself reads through `wazuh-manager-conf` — its two validations and the
  `cluster.node_type` and `auth.disabled` lookups that decide whether apid and authd start: the
  credential check and every daemon's `-t` read the live
  `wazuh-manager.yml`, so a copy named by `WAZUH_CONF` that passes `check` may still be refused at a
  real start, and a TLS path outside `certs/` in the copy goes unnoticed.
- The API serves the effective sections as JSON (`GET /cluster/{node_id}/configuration`, optional
  `section`/`field`) or, with `raw=true`, the file itself as `application/yaml`; it replaces the file with a YAML
  document (`PUT /cluster/{node_id}/configuration`, `application/yaml` or `application/octet-stream`;
  `application/xml` is refused with HTTP 415, `Unsupported Media Type`, before the request reaches the handler, so
  the body carries no Wazuh error code). A document refused whole for its YAML (the `invalid YAML` line above) is
  refused with error 1131; one over 1 MiB, one with a problem reported on its pointer (a duplicate key, a key
  that is not a string, a NUL character) and one the schema refuses with error 1130, naming the same JSON
  pointer. An XML text sent as YAML is one of them: 1131 when it is not valid YAML (the file 5.0 generates is not, because of its header comment), 1130 when it
  reads as a single string. A new `cluster.key`, or any change to `indexer`, needs `cluster:read_secrets` over the
  node (error 1132 otherwise); the `upload_configuration` block of the target node's `api.yaml` can
  also forbid changing `indexer` (error 1127) or `agents.allow_higher_versions` under `auth` or
  `remote` (error 1129) — see [Server API configuration](../../modules/server-api/configuration.md#upload_configuration).
  A caller without `cluster:read_secrets` over the node (one holding it, such as `administrator`, reads the key
  in clear) gets the key masked as `*****`:
  - in the JSON sections, the value of `cluster.key`;
  - in the raw file, the value at `cluster.key`, located by its position in the text, and every other copy of the
    current key in the text, comments included. A different, older key left in a comment is not recognised as a
    secret. A file that is not valid YAML is not served to that caller (error 1131), since the key cannot be located
    in it. A file that does not validate is served only when all its problems are at `cluster.key` itself (an empty
    or malformed key while it is being edited) and the key is written as is (plain or quoted, without escapes, not a
    block scalar), since its copies are then recognised by that writing. Any other such file, for example one with a
    second `key:` under a mistyped section or with no `cluster.key` at all, is not served: that caller gets the
    validation error (1130) naming the first problem that is not at the key.

  Sending the masked text back keeps the current key, but only where the mask stands as the value of
  `cluster.key`, written quoted (`key: "*****"`); a mask anywhere else is plain text and never receives the key.
  Unquoted, `*****` is a YAML alias, so the text is not valid YAML and the `PUT` is refused with error 1131.
  After a `PUT` the file keeps its mode and is owned by `wazuh-manager:wazuh-manager` (the API runs as that user).
  `GET /cluster/{node_id}/configuration/{component}/{configuration}` returns what a running daemon
  reports instead (for example `request/internal` for remoted's `remoted.*` internal options).

## Configuration Sections

| Module | Section | Internal Options |
|--------|---------|------------------|
| [Server API](../../modules/server-api/configuration.md) | - (`api.yaml`) | - |
| [Authentication](../../modules/authd/configuration.md) | `auth`, `remote` (`legacy.enabled`, and `https.port`, `global_prefix`, `certificate` and `ca_certificate` for the enrollment tokens it mints; read-only consumer) | `authd.*`, `auth.timeout_seconds`, `auth.timeout_microseconds`; shared with other daemons: `remoted.jwt_max_age`, `remoted.jwt_clock_skew` (also Remoted) and `wazuh_modules.manager_task_max_pending_deletes` (also the Task Manager) |
| [Cluster](../../modules/cluster/configuration.md) | `cluster`, `indexer` (read-only consumer) | `wazuh_clusterd.debug` |
| [Database Sync](../../modules/database-sync/configuration.md) | - | `wazuh_database.*` |
| [Engine](../../modules/engine/configuration.md) | `cluster`, `logging`, `indexer` (read-only consumer) | `analysisd.*` |
| [Indexer Client](../../modules/indexer_client/configuration.md) | `indexer` | `wazuh_modules.indexer_client_*` |
| [Inventory Sync Server](../../modules/inventory-sync-server/configuration.md) | `indexer`, `vulnerability-detection` (`enabled`) (read-only consumer) | `wazuh_modules.inventory_sync_server_*` |
| [Logging](../../modules/logging/configuration.md) | `logging` | - |
| [Remoted](../../modules/remoted/configuration.md) | `remote` (`legacy`, `https`, `agents`), `global` and `auth` (the HTTPS enrollment policy; read-only consumer) | `remoted.*`, `fim.*_limit`, `sca.checks_limit`, `syscollector.*_limit` |
| [Task Manager](../../modules/task_manager/configuration.md) (incl. [agent upgrades](../../modules/task_manager/agent-upgrades.md)) | `task-manager`, `global` ([`agents_disconnection_time`](../../modules/task_manager/configuration.md#agents_disconnection_time) is documented here), `remote` (delivery gates, read-only consumer) | `wazuh_modules.manager_task_*` (except `manager_task_create_timeout`, read only by the Vulnerability Scanner; `manager_task_max_pending_deletes` is also read by authd), `wazuh_modules.upgrade_*` |
| [Vulnerability Scanner](../../modules/vulnerability-scanner/configuration.md) | `vulnerability-detection`, `indexer` (read-only consumer) | `vulnerability-detection.*`, `wazuh_modules.indexer_*`, `wazuh_modules.manager_task_create_timeout` |
| [Wazuh DB](../../modules/wazuh_db/configuration.md) | `wdb` | `wazuh_db.*` |

Every option, with its type, default, constraints and description, is listed in the
[Manager Configuration Reference](reference.md), generated from the schema. The `global` section only
holds [`agents_disconnection_time`](../../modules/task_manager/configuration.md#agents_disconnection_time),
documented with the Task Manager; it is read by both remoted (which stops pushing to an agent silent
for longer, marks such agents disconnected when it starts, and checks `remoted.control_keepalive_throttle`
against it) and the Task Manager's disconnection sweep, so it is shared configuration rather than one
module's; the Task Manager reads `remote` the same way, for the gates that decide
whether an upgrade could be delivered at all. There is no `agent-upgrade` section: that module is
agent-only, the element is rejected as an unknown option, and the manager configures the upgrades it
serves under `task-manager`. The manager's log-rotation and agent-retention tunables
(`wazuh_modules.manager_task_log_*`, `wazuh_modules.manager_task_delete_old_agents`) are internal
options unrelated to `global` — see [Recurring manager tasks](../../modules/task_manager/schedules.md).

**Note:** the `wazuh-manager-modulesd` modules (Task Manager, Inventory Sync Server, Vulnerability
Scanner) also read the process-wide `wazuh_modules.*` options documented in
[Common Internal Options](#common-internal-options).

## When a change takes effect

Every daemon reads the file when it starts (the Python consumers also re-read `indexer`, below). `wazuh-manager-control restart` restarts all of them;
`reload` restarts every daemon **except** `wazuh-manager-remoted`, which keeps what it read at its own
start (`reload` still runs `wazuh-manager-remoted -t`, so it refuses a change that `-t` refuses).

| Section | Applied |
|---|---|
| `remote`, `global`, `auth` | `restart` for remoted (its listeners, the disconnection time, the HTTPS enrollment policy); `reload` reaches the other readers — authd, and the Task Manager's sweep and upgrade gates |
| `logging`, `cluster` | `restart` for remoted, which reads the log format and the node name and role like every other daemon; `reload` for the others, clusterd and the engine included |
| `indexer` | Python consumers re-read the file when its modification time changes; `wazuh-manager-modulesd` and the engine read it at start (`restart` or `reload`) |
| `wdb`, `vulnerability-detection`, `task-manager` | `restart` or `reload` |

---

## Common Internal Options

These internal options apply to every module of `wazuh-manager-modulesd`, or to every C daemon. Set
them in `/etc/wazuh-manager/wazuh-manager-internal-options.conf`; an absent key takes the default
below, and a value outside the range stops the daemon at start with
`(2302): Invalid definition for <name>: '<value>'.`

Every daemon reads that file many times, most of them before it gives up root, from a directory the
`wazuh-manager` account can write. So no daemon follows a symbolic link at the file's name, and each
only reads a regular file with a single link, owned by root and not writable by group or others. The
shipped `640 root:wazuh-manager` file meets this. Any other file is ignored and the defaults apply.
The C daemons report it once per process — so once by a daemon's configuration test (`-t`) and once
by the daemon itself at each start:
`Ignoring '/etc/wazuh-manager/wazuh-manager-internal-options.conf': it must be a lone regular file owned by root, not writable by group or others.`
A file that cannot be opened at all (for example one only root can read, once the daemon has given up
root) is reported once per process too, as `(1103): Could not open file …`. The engine applies the
same rule with its own messages ([Engine configuration](../../modules/engine/configuration.md)), and so
does `wazuh-manager-clusterd`, which reads `wazuh_clusterd.debug` from the file and says nothing when
it ignores it.

| Option | Default | Range | Effect on the manager |
|---|---|---|---|
| `wazuh_modules.debug` | `0` | `0`-`2` | Debug level of `wazuh-manager-modulesd` (the `-d` flag overrides it) |
| `wazuh_modules.rlimit_nofile` | `65536` | `8192`-`1048576` | Soft file descriptor limit of `wazuh-manager-modulesd`, see [File descriptor limits](#file-descriptor-limits) |
| `wazuh_modules.max_eps` | `100` | `1`-`1000` | Events per second of the agent-side modules; read and range-checked, but no manager module paces on it |
| `wazuh_modules.task_nice` | `10` | `-20`-`19` | Nice value of the external programs a module launches; no manager module launches one |
| `wazuh_modules.kill_timeout` | `10` | `0`-`3600` | Seconds a module's child process gets to exit at shutdown before it is killed; no manager module starts one |
| `wazuh_modules.socket_timeout` | `1` | `1`-`60` | Longest time, in seconds, a local client of the `wazuh-manager-modulesd` request socket can go without sending the next part of its request, or without reading the reply, before the connection is dropped. It bounds each wait, not the whole request |
| `wazuh_modules.unmask_credentials` | `0` | `0`-`1` | Reports module credentials in clear instead of as `*****`; read and range-checked, but the modules that hold credentials run only on agents |
| `wazuh.thread_stack_size` | `8192` | `2048`-`65536` | Stack size, in KiB, of the threads the C daemons start; read once per process, by the `-t` of `wazuh-manager-remoted`, `wazuh-manager-authd`, `wazuh-manager-db` and `wazuh-manager-modulesd` and again before each of them daemonizes (other daemons read it when they start their first thread), so `wazuh-manager-control check` refuses an out-of-range value. A value changed while the manager runs takes effect at the next start: a running daemon keeps the size it started with and never exits over the edit |

### `wazuh-manager-modulesd` command line

`wazuh-manager-control` runs `bin/wazuh-manager-modulesd -t` before every start and then starts it
with no flags, or with `-d` after `wazuh-manager-control enable debug`. Usage:
`wazuh-manager-modulesd -[V|d|f|h|t] [-u <user>] [-c <config>]`.

| Flag | Effect |
|---|---|
| `-V` | Print the version and license and exit with status `0` |
| `-d` | Raise the debug level by one; repeat it (`-dd`) for level 2. When given, `wazuh_modules.debug` is ignored |
| `-f` | Run in the foreground instead of as a daemon |
| `-t` | Test the configuration and exit: load `wazuh-manager.yml` and the internal options, read every section the modules use, then validate the whole file, including the certificate files it names. Exit `0` when valid, `1` otherwise — also when a module's reader refuses a section it borrows (the task manager reads `global` and `remote`): the reader logs a `WARNING` and falls back to its defaults, which a running daemon accepts and `-t` refuses. Implies `-f` |
| `-c <config>` | Manager configuration file to read (default `/etc/wazuh-manager/wazuh-manager.yml`). A relative path is resolved against the directory the command runs from |
| `-u <user>` | User the daemon switches to at start, after raising its file descriptor limit (default `wazuh-manager`); the group is always `wazuh-manager` |
| `-h` | Print the usage and exit with status `1` |

Any other flag prints the usage and exits with status `1`.

The exit status of `-h` is not the same for every daemon: the C daemons (`wazuh-manager-remoted`,
`wazuh-manager-authd`, `wazuh-manager-db`, `wazuh-manager-modulesd`) print the usage and exit `1`, as
for an unknown flag, while `wazuh-manager-analysisd` (the engine) and `wazuh-manager-conf` exit `0`.
`-V` exits `0` wherever it exists. Scripts should not read success from `-h`.

---

## File descriptor limits

Two limits apply to every daemon, and they have different owners:

1. **The hard limit** is set by whatever starts the manager: `LimitNOFILE=65536` in
   `wazuh-manager.service`, the shell that runs the SysV init script, or `ulimits.nofile` in a
   container. The daemons never change it. Raising it needs `CAP_SYS_RESOURCE`, which containers drop
   by default, so it is set where the process is started, not from inside. The SysV init scripts only
   raise the soft limit to `65536` (to the hard limit when that is lower, with a warning on stderr).
2. **The soft limit** is the one the kernel enforces (`EMFILE`, "too many open files"). At start,
   each daemon raises its own soft limit to the value of its internal option, never above the hard
   limit it inherited and never below what it already had:

| Option | Default | Range |
|---|---|---|
| `remoted.rlimit_nofile` | `65536` | `1024`-`1048576` |
| `wazuh_db.rlimit_nofile` | `65536` | `1024`-`1048576` |
| `wazuh_modules.rlimit_nofile` | `65536` | `8192`-`1048576` |

`wazuh-manager-analysisd` (the engine) has no option: it raises its own soft limit to a fixed `8192` the
same way — see [Process limits](../../modules/engine/configuration.md#process-limits). `authd`, `apid`
and `clusterd` keep the limits they inherit.

When the hard limit is below the option, the daemon runs with the hard limit and logs a warning
naming both values, for example
`File descriptor limit is 8192, below the 65536 requested by 'remoted.rlimit_nofile'. Raise the limit the process is started with (LimitNOFILE, ulimit -n, container ulimits) to go higher.`
`wazuh-manager-modulesd` logs it twice per start, because it raises its limit before the `-t` check
`wazuh-manager-control` runs first. To go higher, raise the limit the process is started with: a
drop-in with `LimitNOFILE=` for the service unit, `ulimit -n` before the init script, or
`ulimits.nofile` in the container definition. An option above the hard limit never fails and never
logs an error. `GET /cluster/{node_id}/configuration/request/internal` reports remoted's value as
configured (`internal.remoted.rlimit_nofile`); no other daemon reports it. The limit in force can be
higher, because a daemon never lowers the soft limit it inherits, or lower, when the hard limit caps
the raise (the warning above) or the system call that raises it fails (logged as an error). On Linux, read it from `Max open files` in
`/proc/<pid>/limits`.

`wazuh_modules.rlimit_nofile` cannot go below `8192`: a lower value is rejected at start with
`Invalid definition` and `wazuh-manager-modulesd` does not run.

---

For comprehensive module documentation including architecture and implementation details, see [Modules Reference](../../modules/README.md).
