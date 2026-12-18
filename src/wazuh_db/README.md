# wazuh_db — the manager's SQLite daemon (`wazuh-manager-db`)

`wazuh-manager-db` owns `queue/db/global.db`, the agent registry (agents, groups, group membership),
and answers read-only queries on `var/db/mitre.db`. Every other manager process reaches those
databases through it: it is the only process that opens them. It serves two Unix sockets — a framed
text protocol on `queue/sockets/wdb.sock` and an HTTP API on `queue/sockets/wdb-http.sock` — and keeps
periodic compressed backups of `global.db`.

What it deliberately is not: a general database service (the only targets are `global` and `mitre`),
the owner of the task database (the task manager module owns `tasks.db` and its own socket), or a
network service (both sockets are local; their file mode is the whole access control).

Operator documentation — the daemon's flags, the wire protocol and every command, the tables, the HTTP
routes, the configuration and internal options, backup files and troubleshooting — is published under
[docs/ref/modules/wazuh_db/](../../docs/ref/modules/wazuh_db/README.md)
([API reference](../../docs/ref/modules/wazuh_db/api-reference.md),
[configuration](../../docs/ref/modules/wazuh_db/configuration.md)). It is not repeated here; this file
says how the daemon is built and why.

## Who builds and links it

Manager only: `add_subdirectory(wazuh_db)` sits in the `if(NOT IS_AGENT)` branch of
`src/CMakeLists.txt`.

| Target | What | Notes |
|---|---|---|
| `wdb_lib` | `STATIC`: every `src/*.c` but `main.c`, `src/http/*.cpp` and the generated schema sources | Links `wazuhext`, `config`, `wazuh_modulesd_lib` and `wazuh` `PUBLIC`, `wazuh_uds_http_server` `PRIVATE`. It exists so the cmocka suites can link the daemon's code without its `main()` |
| `wazuh-manager-db` | `src/main.c` + `wdb_lib`, into `src/build/bin` | Not defined in a `UNIT_TEST=ON` tree, nor on Windows. Linked with jemalloc; logs as `wazuh-manager-db` (`-DARGV0`) |

`include/wdb.h` is not private to the daemon: libwazuh's client helpers
(`src/shared/src/wazuhdb_queries_op.c`, `src/shared/src/agent_validate_op.c`) include it, so it is
compiled by the agent build too. A change there rebuilds and can break every target.

The clients of the daemon:

| Client | Channel | Where |
|---|---|---|
| C daemons (authd, remoted, modulesd's database module, the task manager shim) | `wdb.sock` through `wdbc_*()` and the `wdb_*()` query helpers | `src/shared/src/wazuhdb_op.c`, `src/shared/src/wazuhdb_queries_op.c` |
| C++ modules (vulnerability scanner) | `wdb.sock` through `SocketDBWrapper` | `src/shared_modules/utils/socketDBWrapper.hpp` |
| Python framework and clusterd | `wdb.sock` and `wdb-http.sock` | `framework/wazuh/core/wdb.py`, `framework/wazuh/core/wdb_http.py` |

## Requirements

### Functional

| # | Requirement | Where |
|---|---|---|
| RF-1 | Serve the framed text protocol on `wdb.sock`: `<target> <command> [<arguments>]` with `ok`/`err`/`due` answers; a message starting with `{` is a JSON command (`getstats`, `getconfig`) | `run_dealer()`, `run_worker()` in `src/main.c`; `wdb_parse()`; `wdbcom_dispatch()` |
| RF-2 | Accept exactly two targets: `global` (the dedicated commands, `sql`, `backup`, `commit`) and `mitre` (`sql` only) | `wdb_parse()` in `src/wdb_parser.c` |
| RF-3 | Create `global.db` from the embedded schema when it cannot be opened, mode `0640` | `wdb_open_global()`, `wdb_create_file()` in `src/wdb.c` |
| RF-4 | Judge the schema version of an existing `global.db` when it is opened: a `user_version` outside `1..latest` disables the database, a lower one is upgraded step by step after a `-pre_upgrade` backup, and a failed step restores the most recent backup | `wdb_upgrade_global()` in `src/wdb_upgrade.c` |
| RF-5 | Open `mitre.db` read-only | `wdb_open_mitre()` |
| RF-6 | Confine an arbitrary `sql` statement to the database it was sent to: `ATTACH`, and `VACUUM` with it, are refused | `wdb_exec_restricted()` |
| RF-7 | Batch operations in one open transaction, committed once it is idle for `commit_time_min` or older than `commit_time_max`, and on demand with `global commit` | `wdb_begin2()`, `wdb_commit_old()`, the `commit` branch of `wdb_parse()` |
| RF-8 | Back up `global.db` periodically and on demand (`VACUUM INTO`, then gzip, into `backup/db/`), keep at most `max_files`, and restore a named or the most recent snapshot | `run_backup()`; `wdb_global_create_backup()`, `wdb_global_remove_old_backups()`, `wdb_global_restore_backup()` in `src/wdb_global.c` |
| RF-9 | Reclaim space: `VACUUM` a database whose fragmentation crosses the configured thresholds, recording the last run in the `metadata` table | `wdb_check_fragmentation()` |
| RF-10 | Serve the HTTP routes on `wdb-http.sock`: agent listing, groups, summary and synchronization, and `GET /v1/status` | `src/http/wdb_http.cpp`, one `src/http/endpoint*.hpp` per route |
| RF-11 | Count every query and its execution time per target and command, HTTP requests included | `src/wdb_state.c`, `wdb_global_pre()` |
| RF-12 | Keep credentials out of the log: the arguments of `insert-agent` and `set-agent-credentials` are never written, only the verb | `wdb_parse()`, `wdb_parse_global_insert_agent()`, `wdb_parse_global_set_agent_credentials()` |

### Non-functional

| # | Requirement | Where |
|---|---|---|
| RNF-1 | C99 for the daemon, C++17 for `src/http/`; the HTTP transport is `uds_http_server` | `CMakeLists.txt` |
| RNF-2 | Runs as `wazuh-manager`: the configuration is read and the file-descriptor limit raised as root, then the process drops user and group before it binds a socket or opens a database | `main()` |
| RNF-3 | Every path is relative to the installation home: the process changes directory to it at start and never leaves | `main()` |
| RNF-4 | SQLite's temporary files stay under the home's `tmp/` (`SQLITE_TMPDIR`), set before the first SQLite call | `main()` |
| RNF-5 | One request or answer is at most `OS_MAXSTR` (65536) bytes; a longer result is paged with `due` | `run_worker()`, `wdb_exec_stmt_sized()`, `wdb_exec_stmt_send()` |
| RNF-6 | The schema is embedded in the binary at build time; no SQL file is installed | `embed_sql.cmake`, `CMakeLists.txt` |
| RNF-7 | A failure of the HTTP server at start does not stop the daemon, and no C++ exception crosses into `main.c` | `wdb_http_start()` |

## Design decisions

| # | Decision | Reason the code gives |
|---|---|---|
| D1 | `global.db` runs with `PRAGMA synchronous=NORMAL` on SQLite's default rollback journal, not WAL | The database takes a commit per agent keepalive, so the `fsync` that `FULL` performs on each is the dominant write cost. The trade is real: SQLite documents a small chance of corruption on power loss at this setting. It is accepted because the contents are reconstructible — agents re-report their state on reconnect — and the comment on `wdb_set_synchronous_normal()` warns against copying it to a database for which that does not hold |
| D2 | A write answers `ok` from inside a deferred transaction; `global commit` exists to end it now | The only caller is authd, which may forget a journaled identity transition only once the write is durable, and an `ok` from `insert-agent` is not that |
| D3 | `mitre.db` is opened `SQLITE_OPEN_READONLY` and skipped by the fragmentation check | The installer builds it and nothing writes it afterwards; `mitre sql` takes any SQL, so a statement that would modify it fails instead of changing it, and a read-only handle can never be vacuumed |
| D4 | `sql` runs with `SQLITE_LIMIT_ATTACHED` set to 0, restored afterwards | With no database allowed beside the main one SQLite refuses `ATTACH`, and `VACUUM` with it (it attaches its target): the statement can read and write this database and no other file. The limit is put back because the daemon's own statements run on the same handle |
| D5 | The cached global group hash is cleared after any `sql` statement that is not a plain `SELECT`, even a failed one | The hash is computed from the agent rows' `group_hash`, which a statement can change under any quoting, alias or `WITH` clause, so telling from the text which tables it touches would be fragile; and `UPDATE OR FAIL` keeps the rows it changed before the error |
| D6 | The HTTP handlers run their SQLite query inline on the server's I/O thread | Every endpoint runs a synchronous query, so there is never a reason to defer the answer to another thread. `uds_http_server` forbids blocking the I/O thread; this socket is low-traffic (cluster and REST API, not agent-facing), so the trade is accepted instead of adding a worker-thread dispatch layer |
| D7 | `GET /v1/status` has its own registration and answers `503`, never `500`, when the database cannot be reached | The shared wrapper answers `500` for an unreachable database; for this route being unable to serve *is* the answer, and a caller asking "can you serve?" needs the status that tells it to route elsewhere |
| D8 | `GET /v1/status` is a `Liveness`-class route and reads only `sqlite_master` | Back-pressure on the data plane must never shed it: a status route dropped exactly when the daemon is struggling answers the wrong question. It is cheap and read-only because a load balancer polls it; an expensive status route stops being safe to poll. The class is about shedding and body caps, not semantics |
| D9 | `GET /v1/agents/groups` is `Control`, the bulk routes are `Data` | An empty body and a tiny response must not be shed by data-plane pressure |
| D10 | A malformed body on `POST /v1/agents/sync` is `400` with a throttled warning that never quotes the body | It is a client error, not a daemon fault; elsewhere a JSON exception comes from the daemon's own data and stays a `500` |
| D11 | The agent id of `GET /v1/agents/groups` travels in a header, not in the path | `uds_http_server` routes by exact match only |
| D12 | A restore decompresses beside `global.db`, checks the file (`quick_check` and the agent table), closes the handle, then `rename()`s over the database | A snapshot that was cut short or is another kind of file decompresses without an error; an open handle would keep reading and writing the database being replaced; and `rename()` replaces in one step, leaving the current file in place when it fails |
| D13 | A snapshot name is validated before the pre-restore backup is taken | A refused name leaves nothing behind |
| D14 | A `restore` key of the wrong JSON type is an error, not an omitted key | Reading it as omitted would mean "restore the most recent backup" and replace the live database |
| D15 | Backups of the same second get a counter that follows the highest one present, and the rotation never deletes the backup just written | No snapshot is overwritten, and the names of one second stay in creation order |
| D16 | A relative `-c` path is resolved before the change of directory | It names a file under the directory the command runs from; after the `chdir()` to the home the same text would name another file |
| D17 | `-h` and an unknown option exit non-zero | Like remoted and modulesd: the usage also prints for an unknown option, which must not read as success to a script |
| D18 | A peer that cannot be added to the notify queue is dropped; the accept loop continues | Leaving the loop would close and unlink `wdb.sock` while the daemon keeps running, and every later client would fail to connect |
| D19 | `Log::GLOBAL_LOG_FUNCTION` is defined in `src/http/wdb_http.cpp` | Each binary that includes `loggerHelper.h` needs its own definition; it is deliberately not `inline` there so it stays private to each shared object |

## Architecture

```mermaid
flowchart LR
    C["C / C++ / Python clients"] -->|"wdb.sock, framed text"| D["dealer thread<br/>accept"]
    D --> N["notify queue"]
    N --> W["worker pool<br/>one request per wake"]
    H["framework, clusterd"] -->|"wdb-http.sock, HTTP"| S["uds_http_server I/O threads<br/>handler inline"]
    W --> P["pool: one wdb_t per database<br/>per-database mutex"]
    S --> P
    G["gc thread, every second<br/>commit, vacuum, close idle"] --> P
    B["backup thread<br/>optional"] --> P
    P --> GD[("queue/db/global.db")]
    P --> MD[("var/db/mitre.db, read-only")]
```

**Start.** `main()` reads the `wazuh_db.*` internal options, then the `wdb` section of the manager
configuration through libconfig's `w_mconf_load()`/`w_mconf_section()` and `Read_WazuhDB_JSON()`
(`src/config/src/wazuh_db-config.c`). `-t` stops there after `w_mconf_validate()`, which adds the file
checks a plain load skips. Otherwise it daemonizes, raises the soft descriptor limit, drops
privileges, installs the signal handlers, writes the pid file and starts the threads: dealer, HTTP
server, workers, gc and — when `wdb.backup.global.enabled` — backup.

**The legacy socket.** The dealer `accept()`s and adds each peer to a `wnotify` queue. A worker takes
the queue mutex, waits up to 100 ms for a readable peer, removes it from the queue, reads one framed
message, dispatches it (`wdbcom_dispatch()` for a `{`, `wdb_parse()` otherwise), sends the answer and
puts the peer back. A connection is therefore persistent, served by whichever worker wakes next, and
never served by two workers at once.

**The pool and the lock.** `src/wdb_pool.c` keeps one `wdb_t` per database name in a red-black tree
under a pool mutex. `wdb_open_global()` and `wdb_open_mitre()` return the entry **with its own mutex
held** and its reference count raised; `wdb_pool_leave()` releases both. Every use of a database —
worker, HTTP handler, gc, backup — happens between those two calls, so all access to one database is
serialized. The gc closes idle handles above `open_db_limit` (never `global`) and removes closed,
unreferenced entries.

**Transactions.** A `global` operation opens a transaction when none is open (`wdb_begin2()`, a plain
`BEGIN`, which SQLite defers), and so does every HTTP request, read routes and the status route
included (`wdb_global_pre()`). It ends when
the gc finds it idle or old enough, on `global commit`, before a backup or a `VACUUM`, and when the
handle is closed.

**The HTTP server.** `wdb_http_start()` registers six immutable routes on one `uds_http_server`
instance with the library's default limits and starts it on `queue/sockets/wdb-http.sock`. A handler
calls `wdb_global_pre()` — which opens `global.db` if needed and takes its mutex — wraps the raw
handle in a non-owning `SQLite3Wrapper::Connection`, runs the endpoint's `call()` and answers inline;
`wdb_global_post()` releases the entry when the handler returns. The endpoint classes are header-only
templates over the connection and statement types, which is the seam their unit tests use.

**Schema.** `embed_sql.cmake` turns each `schemas/*.sql` into a C string named `<file>_sql`.
`schemas/schema_global.sql` sets `PRAGMA user_version = 1`. `wdb_upgrade_global()` holds the list of
upgrade scripts; it is empty, so the latest version is 1 and the only live behaviour is the version
check: an existing database with any other `user_version` is disabled. The function's comment lists
the four steps that add an upgrade (a `schemas/schema_global_upgrade_vN.sql`, its `extern`, the list
entry, the unit tests). A database created by this daemon does not pass through the upgrade runner.

**Stop.** `SIGTERM`, `SIGINT` or `SIGHUP` clears the `running` flag. The dealer leaves its loop within
its one-second `select()` timeout, closes and unlinks `wdb.sock`; the workers leave theirs; the HTTP
server is stopped in two phases (`stopAccepting()`, `stop()`); the gc and backup threads are joined;
`wdb_close_all()` commits and closes every handle.

## Layout

| File | Responsibility |
|---|---|
| `src/main.c` | Options, configuration, privilege drop, the dealer, worker, gc and backup threads |
| `src/wdb_parser.c` | `wdb_parse()`: targets and commands, argument validation, the per-command counters; `wdb_global_pre()`/`wdb_global_post()` for the HTTP handlers |
| `src/wdb_global.c` | The `global` operations: agents, groups, membership, synchronization, backup create/list/restore/rotate |
| `src/wdb.c` | Opening and creating databases, the prepared-statement cache, transactions, commit/close/vacuum sweeps, statement execution and paging, `wdb_exec_restricted()`, the group-hash cache |
| `src/wdb_pool.c`, `include/wdb_pool.h` | The pool of `wdb_t` entries |
| `src/wdb_upgrade.c`, `src/wdb_metadata.c` | The schema upgrade runner and the `user_version` reader |
| `src/wdb_com.c` | The JSON commands `getstats` and `getconfig` |
| `src/wdb_state.c`, `src/wdb_state.h` | Counters and timings, under their own mutex |
| `src/http/wdb_http.cpp`, `src/http/wdb_http.h` | The HTTP server: route registration, error mapping, start and stop |
| `src/http/endpoint*.hpp` | One class per route: the query and the response |
| `schemas/schema_global.sql`, `embed_sql.cmake` | The schema and its embedding |
| `include/wdb.h` | Every declaration, the statement index enum, `wdb_t` |

## Contributor contract

- **Leave what you enter.** Every `wdb_open_global()`, `wdb_open_mitre()`, `wdb_pool_get()` or
  `wdb_pool_get_or_create()` that returns an entry owes one `wdb_pool_leave()` on every path, error
  paths included: a missed one keeps the database mutex held and blocks every later query. A function
  that returns `NULL` has already left.
- **Check `wdb->enabled`** after opening `global`: a disabled database is returned open and locked.
- **Do not block while holding the entry.** The mutex serializes the whole daemon's access to that
  database, the HTTP I/O threads included (D6). A slow statement, or a send to a slow peer, stalls
  every other client.
- **An HTTP handler must stay a short synchronous query.** It runs on an I/O thread; a route that
  needs long work has to restructure, not grow the inline handler. Routes cannot be added after
  `start()`.
- **Never write a `--` comment in a schema file.** `embed_sql.cmake` removes every newline, so a line
  comment would swallow the rest of the schema; use `/* … */`.
- **A new prepared statement** is an entry in `wdb_stmt` (`include/wdb.h`) and the string at the same
  index of the statement table in `src/wdb.c`; `WDB_STMT_SIZE` stays last.
- **A schema change** bumps `user_version` in `schemas/schema_global.sql` and adds the upgrade step
  that takes an existing database there (the steps in `wdb_upgrade_global()`). Without the step every
  existing `global.db` is disabled on the next start.
- **A new command** needs its counter and timer in `src/wdb_state.c`, its branch in `wdb_parse()`, its
  cmocka wrappers in `src/unit_tests/wazuh_db/CMakeLists.txt`, and its entry in the operator page. A
  new route also owes the API reference.
- **A wire change moves both ends**: the C helpers in `src/shared/src/wazuhdb_queries_op.c`, the
  Python clients, and `SocketDBWrapper` parse these answers.
- **Never log a command's arguments wholesale** where they can carry credentials (RF-12).

## Tests

| Suite | Kind | Covers |
|---|---|---|
| `src/unit_tests/wazuh_db/test_wdb.c`, `test_wdb_global.c`, `test_wdb_parser.c`, `test_wdb_global_parser.c`, `test_wdb_pool.c`, `test_wdb_upgrade.c`, `test_wdb_com.c`, `test_wazuh_db_state.c`, `test_wazuh_db-config.c` | cmocka over `wdb_lib`, SQLite and libwazuh replaced with `-Wl,--wrap` | The functions of each source file in isolation |
| `src/unit_tests/wazuh_db/test_wdb_main.c` | cmocka; includes `main.c` and redirects the calls of `run_dealer()` | The accept loop |
| `src/unit_tests/wazuh_db/test_wdb_http_endpoints.cpp` | GTest; the endpoint templates instantiated over a hand-fed fake statement | Header validation, body parsing and response serialization of each route, without SQLite, `wdb_lib` or a socket |
| `tests/integration/test_wazuh_db/` | pytest against an installed manager | Backup, configuration, databases and groups over the real sockets |

The cmocka project is separate from the main tree (`src/unit_tests/`, registered for the manager by
`src/unit_tests/server.cmake`) and links `wdb_lib` from a `UNIT_TEST=ON` build of `src/`. CI builds and
runs it in the manager leg of `.github/workflows/5_testunit_linux-win.yml`.

The integration suite is the `wazuh_db` entry of `.github/test_modules_manager.json`, run by
`.github/workflows/5_testintegration_manager.yml`; on a pull request it is started from
`.github/workflows/5_builderpackage_manager-multiples.yml` against the package built in that run.

There is no lane of its own for this directory, and no unit test starts the HTTP server: the wiring in
`src/http/wdb_http.cpp` (route classes, the `400`/`500`/`503` mapping, start and stop) is exercised
only by the integration suite and by the daemons that call the routes.

## Known limitations

- **One mutex per database.** All work on `global.db` is serialized; `worker_pool_size` bounds the
  number of connections being read, not the number of queries running. A long `sql` statement, a
  backup or a `VACUUM` blocks every client, HTTP included, for its duration.
- **The HTTP handlers block an I/O thread** (D6), against the transport's own rule. The trade holds
  only while the socket stays low-traffic.
- **A write is not durable when it is acknowledged** (D2), and `synchronous=NORMAL` on a rollback
  journal admits corruption on power loss (D1).
- **The upgrade runner has no steps.** A `global.db` written with another `user_version` is disabled,
  not migrated.
- **`global sql` executes any statement**, writes included, outside the validation of the dedicated
  commands; the socket mode is the only guard.
- **The framed protocol caps a message at `OS_MAXSTR`.** Larger results need a paged command.
- **The signal handler logs** (`minfo()`) before clearing the flag, which is not async-signal-safe.
- **A failed thread creation returns from `main()`** without stopping the threads already started.
- **`wdb.sock` has no back-pressure of its own**: the dealer accepts every connection and the notify
  queue holds it until a worker is free.
