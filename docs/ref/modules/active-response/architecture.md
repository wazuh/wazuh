# Active Response Architecture

## Overview

A response is decided in the Wazuh Indexer, turned into Task Manager tasks by
`wazuh-manager-clusterd`, delivered to the agent in the response to its `POST /control`, and run by
the agent's `wazuh-execd`. Everything `wazuh-execd` needs — which executable, stateful or stateless,
for how long — travels in the message under `wazuh.active_response`.

## Component Architecture

### Manager Side (v5.0)

The manager does not decide when a response fires. That decision is made in the Wazuh Indexer: an
Alerting monitor evaluates indexed events, and a trigger whose action targets a notification channel
of the Active Response type writes one document per matching event into the
`wazuh-active-responses` data stream. The manager's part is to turn each of those documents into an
agent task.

```mermaid
sequenceDiagram
    autonumber
    participant AL as Indexer Alerting<br/>monitor + trigger
    participant NO as Indexer Notifications<br/>Active Response channel
    participant DS as wazuh-active-responses<br/>data stream
    participant CD as wazuh-manager-clusterd<br/>ActiveResponseFetchTask, every node
    participant TM as Task Manager<br/>queue/sockets/task-http.sock
    participant RM as wazuh-manager-remoted<br/>POST /control
    participant AG as agent<br/>wazuh-agentd + wazuh-execd

    AL->>NO: matching event (index, document id)
    NO->>NO: copy the event's wazuh object, add wazuh.active_response from the channel, event, @timestamp
    NO->>DS: index (op_type=create)
    loop every active_response_polling seconds, on every node
        CD->>DS: search from active_response_lookback seconds behind the bookmark, sorted by [@timestamp, _id], bounded at now
        DS-->>CD: page (up to active_response_page_size documents)
        CD->>CD: leave out the documents already handled, validate the rest against AR_SCHEMA, discard what fails
        CD->>DS: mget the referenced events (event.index, event.doc_id)
        CD->>CD: merge event and response into the payload, resolve target agents
        CD->>TM: POST /v1/tasks {agent_id, task_type: active_response, payload, source_id: _id}
        CD->>CD: write queue/cluster/ar_bookmark.json once per page
    end
    AG->>RM: POST /control (notify)
    RM->>TM: POST /v1/tasks/pending
    TM-->>RM: [{task_id, task_type, payload}], marked delivered
    RM-->>AG: pending tasks in the response
    AG->>AG: agentd forwards the payload to wazuh-execd, which runs wazuh.active_response.executable
```

Where each step lives:

| Steps | Component | Source |
|---|---|---|
| 1-3 | Indexer Alerting and Notifications plugins | `wazuh/wazuh-indexer-notifications` (`SendMessageActionHelper.sendActiveResponseMessage`); the stream template and retention policy are in `wazuh/wazuh-indexer-plugins` |
| 4-10 | `ActiveResponseFetchTask` in `wazuh-manager-clusterd`, started by the master and by every worker | `framework/wazuh/core/indexer/active_response.py`, `framework/wazuh/core/cluster/master.py`, `framework/wazuh/core/cluster/worker.py` |
| 11-14 | Task Manager and remoted | [Task Manager](../task_manager/README.md), [remoted architecture](../remoted/architecture.md) |
| 15 | `wazuh-agentd` and `wazuh-execd` on the agent | [Agent Side](#agent-side) |

The manager's part in detail — the document contract, the read, the cursor and every message it
logs — is in [Manager-side ingestion](#manager-side-ingestion).

### Agent Side

```
┌─────────────────────────────────────────────────────────────────────┐
│ wazuh-agentd (HTTPS client)                                         │
│   POST /control → task {task_type: active_response, payload}        │
│   payload without a top-level "wazuh" key → dropped                 │
└────────────────────────────────┬────────────────────────────────────┘
                                 │ queue/sockets/execq (one datagram)
                                 │ Windows: in-process queue
                                 ▼
┌─────────────────────────────────────────────────────────────────────┐
│ wazuh-execd                                                         │
│   read wazuh.active_response.{executable, type, stateful_timeout}   │
│   check active-response/bin/<executable> exists                     │
│   append "command": "enable", run it, write the message on stdin    │
│   read check_keys on stdout → answer continue / abort on stdin      │
│   wait for it to exit; log a non-zero exit                          │
│                                                                     │
│   timeout list (stateful only), checked every second:               │
│     expired entry → run it again with "command": "disable"          │
└────────────────────────────────┬────────────────────────────────────┘
                                 │ fork + exec (Windows: CreateProcess)
                                 ▼
┌─────────────────────────────────────────────────────────────────────┐
│ executable (block-ip, disable-account, custom)                      │
│   reads the message from stdin, acts, logs to active-responses.log  │
└─────────────────────────────────────────────────────────────────────┘
```

On Unix `wazuh-execd` is its own process, listening on `queue/sockets/execq` under the agent's
installation directory. On Windows it runs inside the agent service: a thread takes the messages
from an in-process queue and the agent's main thread runs the timeout check every second.

## Message Flow

### Enable flow

1. **Trigger**: an Alerting monitor in the Wazuh Indexer matches an event; its Active Response
   channel writes one response document to `wazuh-active-responses`.
2. **Ingestion**: `wazuh-manager-clusterd` reads the document on its next polling cycle, validates
   it, merges the referenced event into the payload and resolves the target agents (see
   [Manager-side ingestion](#manager-side-ingestion)).
3. **Task creation**: clusterd creates one Task Manager task per target agent: type
   `active_response`, the merged payload, and a task id derived from the document `_id`, so every
   cluster node creates the same task.
4. **Delivery**: on the agent's next `POST /control`, remoted asks the Task Manager for the agent's
   pending tasks (`POST /v1/tasks/pending`), which marks them `delivered` as it returns them. There
   is no acknowledgment after execution: the task is fire-and-forget.
5. **Forwarding**: `wazuh-agentd` hands the payload unchanged to `wazuh-execd`. A payload that is not
   JSON or has no top-level `wazuh` key is dropped with an ERROR; when execd's queue is not available (Active
   Response disabled on the agent) the task is dropped at debug level. On Linux and macOS the payload travels as
   one datagram, which `wazuh-execd` reads whole only up to 65,535 bytes: a larger one (in practice, a long
   `extra_arguments`, since the payload also carries the merged event) is dropped with an ERROR naming the task
   and its size (`its document is N bytes, larger than the 65535 bytes wazuh-execd can receive`). Windows has no
   such limit.
6. **Validation**: `wazuh-execd` parses the message, reads `wazuh.active_response.executable`,
   `type` and `stateful_timeout` (see [What wazuh-execd reads](#what-wazuh-execd-reads)), and drops
   the message when `source.ip` is the manager, loopback or an `<allowlist>` entry, or when `executable`
   references a parent folder (`../`; logged as `Active response command '<name>' vulnerable to directory
   traversal attack. Ignoring.`).
7. **Execution**: execd appends `"command": "enable"`, starts
   `active-response/bin/<executable>` and writes the message, one line, to its stdin.
8. **Keys**: the executable answers on stdout with one `check_keys` line naming its keys (for
   `block-ip`, the IP address).
9. **Decision**: for a stateful response execd checks its timeout list (see
   [Deduplication and timeouts](#deduplication-and-timeouts)), then writes the message again with
   `command` set to `continue` or `abort`.
10. **Action**: on `continue` the executable acts; on `abort` it exits without acting.
11. **Exit**: execd waits for the executable to exit and logs a WARNING if it exited non-zero.

### Disable flow

1. **Expiry**: once a second execd walks its timeout list; an entry whose age is greater than its
   timeout is due.
2. **Re-run**: execd runs the same executable with the stored message, whose `command` is now
   `disable`. Only stdin is connected: there is no `check_keys` exchange on this path. The
   executable runs without the list's lock, so a hung one does not hold up a stop or the responses
   for other keys; the entry stays in the list, marked as being reverted, so that a response for the
   same key that arrives meanwhile (on Windows, where responses and timeouts run in separate
   threads) is applied once the reversal ends, rather than being undone by it.
3. **Cleanup**: once the executable exits with 0, the entry leaves the list and its row is deleted from
   the database. If it reports failure (a non-zero exit, or it could not be run), execd logs
   `Could not revert active response '<key>' (attempt <n> of 4): it will be tried again.` and keeps the
   entry, to run its `disable` again 1, 5 and 15 minutes after each failure. The count is kept in its
   row, so a restart goes on with it. After the fourth failure the entry is dropped with
   `Could not revert active response '<key>' after 4 attempts: giving up, it may still be applied (<message>).`,
   which names what to undo by hand. A matching event while it waits gets `continue`, as after a reboot,
   since the response may be partly undone: the executable applies it again, and the entry restarts its
   countdown and its count.
   An executable should therefore exit with 0 when what it reverts is already gone, as `block-ip` does.

### Stop, restart and unclean exit

execd keeps the timeout list in its own SQLite database, `active-response/execd.db` under the
installation directory, as well as in memory: one row per pending response in the
`pending_responses` table. Each change is a transaction written to disk (WAL journal, full
synchronization) before execd goes on: when it adds an entry (before it answers `continue`, so a
crash before the executable acts still leaves the reversal on disk), and when it reverts an entry.
When a duplicate restarts an entry's countdown, the change is written without waiting for the disk,
since it may come with every event of an attack: it survives a crash of the agent, and a power loss
may undo it, so that the response is reverted at its previous timeout. The database is created, mode `0640`, by the
first pending response and stays afterwards; execd refuses the database file if it is a symbolic link
(the `-wal` and `-shm` files SQLite keeps next to it are not checked: the folder is writable by root
only). Each
entry also records the boot it was applied in (on Linux the kernel's boot identifier, the network
namespace and the start time of its first process, so that a restarted container counts as a new
boot; the boot session UUID on macOS, which a clock change does not move; none on Windows, whose
firewall rules outlive a reboot).

- **Clean stop**: with [`revert_on_stop`](configuration.md#revert_on_stop) at its default `yes`,
  execd logs `(1314): Shutdown received. Deleting responses.` and runs every entry with `disable`
  straight away, whatever time it has left, recording each reversal as it goes: a stop cut short
  (`wazuh-control` or the service manager sends `SIGKILL` when the stop takes too long) leaves in
  the database only the entries not reverted yet. The stop first waits, up to 10 seconds, for the
  executables that are applying a response or reverting one whose timeout ran out (`Shutdown
  received. <n> active response executables are still running after waiting for them; going on with
  the stop.`). A response still being applied after that is reverted anyway, and its row stays, so
  that the next start reverts it again at its timeout in case the executable applied it after the
  stop; the row of one whose reversal was still running stays too, and the next start reverts it
  again (a reversal that ends while the stop waits deletes its row as usual; one that fails then is
  counted, and a stop with `revert_on_stop` at `no` keeps it with the rest, while one that reverts them
  leaves it to its row for the next start, instead of running it again at once). A reversal that fails
  at the stop counts as an attempt and keeps its row, so the next start tries it again, as in the
  [disable flow](#disable-flow). A response received
  once the stop started gets `abort`. A stop that comes before execd loaded the database (while it
  starts, or with active response disabled) neither reverts nor rewrites anything: the database stays
  as it is for the next start.
  While its executable runs, an entry is not reverted by its timeout either. With `no` execd rewrites
  the database with the pending entries, including one whose reversal is still running, and leaves
  them applied, or reverts them if the database cannot be written. On
  Linux and macOS this is the stop signal, handled in execd's shutdown thread rather than in the
  signal handler: `wazuh-control stop` and `restart`, every reload (including the ones the agent
  starts on its own to apply a centralized configuration or new module limits, and the manager's
  `agent_restart` and `agent_reload` tasks) and upgrades; execd does not start if it cannot create
  that thread. On Windows it is the stop or restart of the agent service, which does this before it
  reports itself stopped, so that a restart never runs the new agent while the old one is still
  reverting; a stop that arrives while the agent starts keeps execd from loading the database, which
  stays for the next start, as it is. The service reports progress to the service manager before each
  response it reverts, so a stop with many of them is not taken for a hung one.
- **Start**: execd loads the database before it waits for the agent's startup gate, and until the gate
  opens it reverts the entries as they expire, so that the reversals do not depend on reaching the
  manager. It logs `Resuming <n> pending responses from the previous run.`, reverts at once the
  entries whose timeout ran out while it was not running (on Windows the agent's main loop does it
  within a second, so that they do not hold up the agent's start), and keeps the rest with the time
  they have left. An entry that is malformed or names an executable outside `active-response/bin` is skipped
  (`Ignoring an invalid entry in the pending active responses database ...`), and so is one whose
  executable no longer exists (`Pending active response '<key>' cannot be reverted: '<path>' not
  found.`). An addition time later than now, after the clock was set back, is taken as now. A
  read error keeps the database as it is for the next start: the rows not read stay, and a stop
  with `revert_on_stop` at `no` adds to them instead of replacing them. A file that is not a database, or
  one written by a later version (after a downgrade), or a database found damaged while in use, is
  renamed `execd.db.invalid` with its WAL,
  replacing an earlier one, and logged; if it cannot be renamed it is removed, so that the new run
  can record its responses, and the next change writes every pending entry to the new database, not
  only its own (at once also when that rewrite is what found the database damaged). A rewrite that
  fails is tried again a minute later, with or without new events, and its repeated failures are logged
  at debug level. If it can be neither renamed nor removed, execd records nothing until
  the agent restarts, instead of failing and logging at every change. The reverted responses are not applied
  again: only a new matching event does that.
- **Reboot**: a reboot may undo a response (an `iptables`, `firewalld` runtime, route or `pf` rule)
  while its entry survives in the database. The first matching event for an entry from before the
  reboot therefore gets `continue`, so the executable applies the response again, instead of
  `abort`; the entry keeps a single reversal, with the new timeout. An executable may therefore be
  told to apply a response that is still in place (a rule set restored at boot, or a container
  restarted on the host's network): each `iptables` block of `block-ip` is a rule
  `-s <address> -j wazuh-active-response` inserted at the top of `INPUT` and `FORWARD`, and the
  `wazuh-active-response` chain drops. It checks for that rule before it inserts one and deletes only
  that one, so an identical rule an administrator added (`-s <address> -j DROP`) is neither taken for
  it nor removed; the other methods it uses do not add a
  second copy. It records which methods applied each block with a timeout, and its reversal removes
  only those (see [block-ip](executables.md#1-block-ip-unixlinux)). A custom stateful executable needs
  the same care.
- **Unclean exit** (a crash, `kill -9`, power loss, a Windows shutdown or reboot, which terminates
  the agent without its exit process): the database still holds the pending entries, and the next
  start resumes or reverts them as above. A transaction the exit cut short is rolled back.
- **Start with active response disabled**: execd reverts every entry of the database, logs
  `Reverting <n> pending responses from the previous run, since active response is disabled.` and
  deletes each row as it reverts it (one whose reversal fails keeps its row, counted as an attempt, for
  the next start), then the rows it skipped as invalid. This runs in a
  thread of its own, so that the agent's start does not wait for it. A stop meanwhile waits for the
  executable running, as above, and leaves the rows not reverted yet for the next start.

The count of [`repeated_offenders`](configuration.md#repeated_offenders) is not kept in the database and
restarts with execd.

## Manager-side ingestion

Everything in this section is `ActiveResponseFetchTask` and its helpers in
`framework/wazuh/core/indexer/active_response.py`. It runs inside
`wazuh-manager-clusterd` on **every** node, master and workers alike, and logs to `logs/cluster.log`
under the `[Active Response]` tag. The one-paragraph summary is flow 4 of the
[server architecture](../../architecture.md).

### The document

The notification channel writes one document per matching event. It copies the event's `wazuh`
object verbatim, so whatever the monitored index carries under `wazuh` travels with the response,
and adds three things of its own:

| Field | Written by the channel as | The manager uses it for |
|---|---|---|
| `@timestamp` | the instant the document was written | read order and cursor, the task's `create_time`, and the age that bounds the visibility hold |
| `event.index`, `event.doc_id` | the monitored index and the matching document's `_id` | fetching the event whose fields are merged into the payload the agent receives; `event.index` must name one `wazuh-events-v5-*` or `wazuh-findings-v5-*` index (see below) |
| `wazuh.active_response.*` | the channel configuration: `name`, `executable`, `extra_arguments`, `type` (`stateful` or `stateless`), `stateful_timeout`, `location`, `agent_id` | what to run, and on which agents |
| `wazuh.agent.id` | copied from the event, when the event has it | the target when `location` is `local` |
| `wazuh.agent.version` | copied from the event, when the event has it | documents whose version matches `v[0-4]\..*` are never read: an agent below 5.0 has no delivery path |

`location` decides the target agents:

| `location` | Target | Needs |
|---|---|---|
| `local` | the agent the event came from | `wazuh.agent.id` in the document, i.e. in the monitored event |
| `defined-agent` | one fixed agent | `wazuh.active_response.agent_id` |
| `all` | every registered agent | nothing; an empty fleet dispatches nothing |

`defined-agent` and `all` do not look at the target's version. A task for an agent below 5.0 is
still created, and `wazuh-manager-remoted` drops it when it serves that agent's pending tasks over
the legacy channel, with the `INFO` line `legacy_task_delivery: task type 'active_response' not
supported for legacy agents, not delivered (task '<id>', agent '<agent>')` in
`logs/wazuh-manager.log`.

`AR_SCHEMA` is the first thing a document meets, and it states the contract above: `event.index`
matching `EVENT_INDEX_PATTERN` and `event.doc_id` a non-empty string; `wazuh.active_response` with `executable`,
`extra_arguments`, `location`, `name` and `type`, typed and enumerated as above (`extra_arguments` is a
string or `null`, nothing else: an array such as `[]` fails with `is not of type 'string', 'null'`) and with no unknown
keys; `stateful_timeout`, an integer of at least `0` or `null`, required when `type` is `stateful`; a non-empty `agent_id` when `location` is
`defined-agent`; and a non-empty `wazuh.agent.id` when `location` is `local`. A document that fails
it is discarded there, once, with its `_id` in the WARNING. What the schema cannot reach is the
*referenced* event, whose shape is only known after the `mget`; that is why dispatch still guards
against a document raising on its own shape.

`event.index` is an allow-list because the event is fetched with the manager's own indexer
credentials and merged into the payload delivered to agents (and written to their
`active-responses.log`): an unrestricted name would let whoever can write the stream copy any index
the manager can read onto an agent. The pattern accepts one concrete index of the
`wazuh-events-v5-` or `wazuh-findings-v5-` family — a rolled-over index or a data stream's
`.ds-` backing index included — in lowercase `[a-z0-9._-]`, so nothing the indexer would expand
into more than that family member (`,`, `*`, `?`, `<date math>`, `cluster:`) gets through. A
reference may also name the data stream itself (`wazuh-events-v5-security`): a stream cannot be
read by id, so an event not found under the given name is looked up with an ids query on that
same name. A response
from a monitor over any other index is discarded at validation.

The indexer's own template (`dynamic: strict`) rejects unknown field names and nothing else: it
cannot express that a field is required, an enum or a conditional, and the manager reads `_source`
verbatim. Validation therefore happens here, and a document the schema accepts can still turn out
unusable further down.

### The read

Each cycle runs a `search` on `wazuh-active-responses*`:

- sorted by `[@timestamp, _id]` ascending, up to `active_response_page_size` documents (1000 by
  default);
- starting `active_response_lookback` seconds (120 by default) behind the bookmark's `@timestamp`,
  not after the bookmark: a document is stamped when it is produced and becomes searchable later,
  so one stamped before the bookmark can appear once the bookmark has moved past it. With `0`, or
  with a bookmark that does not lead with a timestamp, the read is `search_after` the bookmark;
- bounded above by the node's clock (`@timestamp <= now`), so a document stamped in the future is
  not read until its time comes and cannot move the cursor past everything created before it;
- on the very first run of a node, bounded below by that instant (`only_events_after`), so a fresh
  install does not replay the stream's history;
- excluding documents whose `wazuh.agent.version` matches `v[0-4]\..*`.

The window behind the bookmark is read again on every cycle, so the poller keeps, in memory, the
`_id` of every document that reached a final outcome (its tasks created, or discarded) and leaves
those out of the page before anything else looks at them. While a page is full and holds fewer new
documents than `active_response_page_size`, the next page is read in the same cycle, so the window
cannot hide what follows it. The ids are dropped once the window has moved past them, and are lost
with the process: after a restart of `wazuh-manager-clusterd`, or a worker's reconnection to the
master, the documents in the window are dispatched once more, which the deterministic task id
absorbs. A document that becomes searchable more than `active_response_lookback` seconds behind the
bookmark is not read.

Every new document on the page is validated against `AR_SCHEMA`. The survivors have their events
fetched with one `mget` per referenced index, and the payload handed to the Task Manager is the
event merged over the response document, except under `wazuh`, where the response's keys win.

### The cursor

The bookmark is a **high-water mark of what was read**, not of what was delivered. It is written
once per page, after the page is processed, to `queue/cluster/ar_bookmark.json`, and it only moves
forward: a page that ends behind it (a late document inside the window) leaves it where it is.

```json
{"sort": [1788797763932, "AbCd…"], "sort_fields": ["@timestamp", "_id"], "only_events_after": 1788790000000}
```

Two things follow, and both are deliberate:

- **A document that can never succeed does not stop the others.** Failing the schema, an unusable
  `event` reference, an event still missing after the grace window, an unparseable `@timestamp`, a
  refusal from the Task Manager, or raising on its own shape at dispatch are all terminal for that
  one document: it is discarded, reported at `WARNING` or `ERROR` with its `_id`, and the page still
  advances past it. A lost response is lost: delivery guarantees are the Task Manager's, not the
  cursor's.
- **The page is held, and read again next cycle, in exactly three cases.** A Task Manager that
  cannot be reached, does not answer in time or answers `5xx` (it is shedding load or failing):
  the pass stops at that request, because the next one would wait for the same timeout, and
  nothing was decided about the documents it did not finish. An agent list that cannot be read
  from `wazuh-manager-db` when a response targets every agent, for the same reason. And a
  referenced event that is not visible yet: the event is written to another index by another
  pipeline, so for up to `active_response_event_grace` seconds (120 by default) after the
  response's `@timestamp` the cursor stops short of it. Past that age the reference is taken as
  broken and the document is discarded. While a page is held, the documents on it that already
  reached a final outcome are left out of the next read; the others are dispatched again, and a
  task that already exists is not created twice.

The tasks are created outside the event loop of `wazuh-manager-clusterd`, one request per target
agent, so a response for every agent or a Task Manager that is slow to answer does not delay
cluster synchronization or the API requests the daemon routes. The agent list is read only when a
response on the page targets every agent.

On load, a bookmark whose `@timestamp` is ahead of the node's clock is capped at the present and
saved, with a `WARNING`: such a cursor would otherwise read zero hits until wall-clock time caught
up.

**Recovery.** Deleting `ar_bookmark.json` restarts the read from the moment of deletion: on the next
cycle `only_events_after` is stamped anew and every document older than that instant is never read.
Documents already in the stream that must not be dispatched are removed from the stream itself. A
`WARNING` that repeats every cycle for the same `_id` means the page is being held, one of the three
cases above; an `ERROR … Error during active response processing` that repeats every cycle means an
exception escaped the poller and the cursor is not moving. Check the message first: when it carries the
indexer's `429` (for example a `circuit_breaking_exception` while the indexer's heap is exhausted), the
indexer is refusing searches, the poller is not at fault, and reading resumes on its own with the next
cycle the indexer accepts; size the indexer's heap rather than touching the bookmark. Any other
exception repeating every cycle is a defect in the poller rather than in the data. A stopped or
unreachable indexer is not this line: it is the `WARNING` `Cannot connect to Wazuh Indexer`.

### The cluster

Every node runs the same poller against the same stream with its own bookmark. Nothing is owned:
with stateless HTTPS an agent may talk to any node, so there is no agent-to-node assignment to
filter by and no leader. The N tasks the N nodes create for one document carry the same task id,
because the Task Manager derives it from `source_id` (the document's `_id`), the agent, the type
and `create_time`. Each node keeps its own row, and the agent, which records the ids it has run,
executes the task once whichever nodes it receives it from; see
[Task Manager](../task_manager/README.md). The corollary is that
every node reads every document: a document that stalls a cycle stalls it fleet-wide, at once.

### Settings

All four live in `intervals.common` of `framework/wazuh/core/cluster/cluster.json`, an internal
file that is replaced on upgrade. A missing key falls back to its default with a `WARNING`, and so
does a value out of range.

| Key | Default | Meaning | Trade-off |
|---|---|---|---|
| `active_response_polling` | `30` | Seconds between two reads, on every node; a positive integer | Shorter means faster delivery and more searches per node |
| `active_response_page_size` | `1000` | Documents per page; a positive integer. A cycle that reads further pages past handled documents can dispatch up to just under twice this many | Larger means fewer round trips and a longer distance between two cursor writes, so more documents are dispatched again after a hold or a crash |
| `active_response_event_grace` | `120` | Seconds a response may wait for its event to become visible before it is discarded; `0` disables the hold | Longer tolerates slower event ingest at the cost of delaying every response behind the held one |
| `active_response_lookback` | `120` | Seconds behind the bookmark every read starts at; a non-negative integer, `0` reads strictly after the bookmark | Longer picks up documents that become searchable later, at the cost of a larger window read on every cycle and dispatched again after a restart |

### Messages

All lines are in `logs/cluster.log`, tagged `[Active Response]`. Every path that loses a response
says so at `WARNING` or above; `wazuh_clusterd.debug=2` adds the query, the page size, each `mget`,
each task and each hold.

A cycle that read, sent, held or discarded something ends with one `INFO` summary; an idle cycle
logs its summary at `DEBUG`. A healthy cycle is one sentence:

```
Created 3 task(s) for 2 of 2 active response(s) read.
```

A cycle that held or lost something says so, and only then:

```
Created 1 task(s) for 1 of 5 active response(s) read. Held: 1. Discarded: event_not_visible_expired=1, invalid_schema=1, unusable_shape=1.
```

Every response read has exactly one outcome, so `read = dispatched + held + Σ discarded` on every
page. `dispatched` counts responses whose targets were all answered, with at least one task created (a
`location: all` response is one response, however many tasks it made); `held` counts responses the page was held
for; the discard reasons are:

| Reason | The response was | Reported by |
|---|---|---|
| `invalid_schema` | rejected by `AR_SCHEMA` | the `Discarding active response document … Reason:` WARNING |
| `unusable_event_reference` | carrying an `event` reference the schema would reject; only reachable when validation is off | the `carries no usable event reference` WARNING |
| `event_not_visible_expired` | waiting for an event that never became visible within the grace window | the `not found after <grace>s` WARNING |
| `unparseable_timestamp` | missing its `@timestamp`, or carrying one that is not ISO 8601 | the `missing @timestamp` WARNING or the `Failed to parse @timestamp` ERROR |
| `unusable_shape` | raising while its payload or targets were resolved | the `unusable shape` WARNING |
| `zero_targets` | resolving to no agent at all (`location: all` on an empty fleet) | the `targets no agent` WARNING |
| `task_manager_refused` | refused by the Task Manager for every one of its targets | the `Task Manager refused` ERROR, one per task |

A response refused for some targets and created for others counts as dispatched; the refused tasks
are in their own ERROR lines. A response the pass left before every target was answered (the Task
Manager did not take a task, or the cycle was interrupted) counts as held, whatever tasks it
already has; `T` in the summary counts those tasks too. So do the not-visible-yet case, the
responses the pass did not reach after it stopped, and a response whose agent list could not be
read.

| Level | Message | Meaning | What to do |
|---|---|---|---|
| DEBUG / INFO | `Starting` (always DEBUG) / `Finished in N.NNNs.` (INFO when the cycle handled something or ended in `Error during active response processing`, DEBUG when idle) | one polling cycle | nothing |
| INFO / DEBUG | `Created T task(s) for D of R active response(s) read.` (`Held: H.`, `Discarded: reason=n, ….` only when non-zero) | the cycle summary described above | nothing when it is one sentence; otherwise the WARNING or ERROR for each discard is above it |
| WARNING | ``Discarding active response document `<id>` (`<index>`). Reason: <JSON path>: <schema error>`` | the document fails `AR_SCHEMA`; terminal | fix the channel, or the client that wrote the document; the document itself is skipped |
| WARNING | ``Active response `<id>` carries no usable event reference. Discarding it.`` | `event.index` or `event.doc_id` missing, empty or not a string, or `event.index` outside the allow-list; terminal, and reached only when schema validation is skipped | same |
| WARNING | ``Expected event `<doc_id>` (`<index>`) not found after <grace>s. Discarding active response `<id>`.`` | the referenced event never became visible; terminal | check that the monitored index still holds the event; a wrong `event.index` lands here once the response is older than the grace window |
| WARNING | ``Expected event `<doc_id>` (`<index>`) not found, and the response carries no readable @timestamp. Discarding active response `<id>`.`` | same, with no age to wait on | same |
| WARNING | `AR document <id> missing @timestamp, skipping` | no `@timestamp`; terminal | the document was not written by the notification channel |
| ERROR | `Failed to parse @timestamp '<value>' from AR <id>: <error>` | `@timestamp` is not ISO 8601; terminal | same |
| WARNING | ``Discarding active response document `<id>`: unusable shape (<Type>: <detail>).`` | the document raised while its payload or its targets were resolved, e.g. a referenced event whose `wazuh` is not an object; terminal | look at the document `event.index` and `event.doc_id` point to; the response itself passed the schema |
| WARNING | ``Active response `<id>` targets no agent. Discarding it.`` | `location: all` resolved to an empty agent list; terminal | register agents |
| ERROR | ``Task Manager refused the task for agent `<agent>`: <error>`` | the Task Manager answered `4xx`, e.g. a payload over the size cap or a `create_time` outside its admission window; terminal for that task | read the reason; the page still advances |
| ERROR | ``Failed to create task for agent `<agent>`: <error>`` | the Task Manager could not be reached, did not answer in time or answered `5xx`; transient. The pass stops at this request | check `wazuh-manager-modulesd`; the page is held, see the next row |
| WARNING | `Task Manager did not take the task of at least one active response. Holding the cursor so this page is read again on the next cycle.` | hold, Task Manager case: no connection, no answer in time, or a `5xx`; the ERROR above it has the reason | resolves on its own once the Task Manager takes the task |
| ERROR | ``Could not list the agents for active response `<id>`: <error>`` | `wazuh-manager-db` did not answer the agent list a `location: all` response needs; transient. The pass stops at this response | check `wazuh-manager-db`; the page is held, see the next row |
| WARNING | `The agent list could not be read. Holding the cursor so this page is read again on the next cycle.` | hold, agent list case | resolves on its own once `wazuh-manager-db` answers |
| WARNING | ``Active response bookmark `<path>` points at <ts>, ahead of the present instant. Capping it at <now>; …`` | the cursor was ahead of this node's clock; capped and saved | check the clocks; responses stamped between the two instants were skipped |
| WARNING | `Missing in cluster configuration (intervals.common): <keys>. Using defaults: <key=value, …>.` | `cluster.json` lacks one of the four settings; defaults apply | restore the shipped `cluster.json`, or add the keys |
| WARNING | `<key> must be <constraint>, got <value>. Using default: <n>.` | a setting is out of range; its default applies | fix the value |
| WARNING | `Cannot connect to Wazuh Indexer` | the indexer client could not be built or connected | transient; retried after the polling interval |
| ERROR | `Error during active response processing: <error>.` | an exception escaped the cycle; the cursor did not move | a poller defect; report it with the `_id`s on the page |

## JSON protocol

### What wazuh-execd receives

The task payload, unchanged: the response document with the referenced event merged over it, except
under `wazuh`, where the response's keys win (see [The read](#the-read)). An abridged example for a
`block-ip` channel with `location: local`:

```json,fragment
{
  "@timestamp": "2026-03-31T15:30:45.000Z",
  "source": {"ip": "192.168.1.100"},
  "wazuh": {
    "active_response": {
      "name": "block-ip",
      "executable": "block-ip",
      "extra_arguments": null,
      "type": "stateful",
      "stateful_timeout": 600,
      "location": "local",
      "agent_id": null
    },
    "agent": {"id": "001", "name": "test-agent"}
  }
}
```

Everything else the event carries (`user.name`, `file.path`, …) travels along at the same paths.

### What wazuh-execd reads

| Field | Requirement | Effect |
|---|---|---|
| `wazuh` | object | otherwise `(1316): Invalid AR command`, message dropped |
| `wazuh.active_response` | object | same |
| `wazuh.active_response.executable` | non-empty string, no parent-folder reference | the file run is `active-response/bin/<executable>`, plus `.exe` on Windows when the name has no `.`; it must exist and be readable, otherwise `(1311): Invalid command name` |
| `wazuh.active_response.type` | `"stateful"` makes the response stateful; any other value or none is stateless | stateless responses never enter the timeout list |
| `wazuh.active_response.stateful_timeout` | a number of seconds, read only when `type` is `stateful` | missing, `null` or `0` runs the response once, as stateless |
| `source.ip` | optional; read when it is a string | when it is the manager, loopback, an unspecified address or an `<allowlist>` entry, nothing is run (see [allowlist](configuration.md#allowlist)) |

execd reads nothing else. `extra_arguments`, `location` and `agent_id` reach the executable but no
shipped executable uses them; a custom executable can read `wazuh.active_response.extra_arguments`
from its input. The payload must fit in 64 KiB (`OS_MAXSTR`): on Linux and macOS agentd sends it to
execd as one datagram of at most 65,535 bytes, and on every platform the shipped executables read
one line of at most that size.

### What the executable receives

Line 1 on stdin is the message above with `"command": "enable"` appended (execd adds the key; the
manager never sends one). After the executable's `check_keys` line, line 2 is the same message with
`command` replaced by `continue` or `abort`. On reversion, the only line is the message with
`command` set to `disable`.

The `check_keys` line the executable writes on stdout:

```json
{"version":1,"origin":{"name":"block-ip","module":"active-response"},"command":"check_keys","parameters":{"keys":["192.168.1.100"]}}
```

execd reads only `command` and the string items of `parameters.keys`.

| Command | Direction | Purpose |
|---------|-----------|---------|
| `enable` | execd → executable, stdin line 1 | Apply the action |
| `check_keys` | executable → execd, stdout | Name the keys of this action |
| `continue` | execd → executable, stdin line 2 | Proceed |
| `abort` | execd → executable, stdin line 2 | Exit without acting (stateful duplicate) |
| `disable` | execd → executable, only stdin line | Revert the action (timeout expired, or execd stopping) |

The shipped executables accept only `enable` and `disable` on line 1 and only `continue` and
`abort` on line 2, and refuse a line 1 that has no string `command` or no `wazuh` object.

### Fields used by the shipped executables

| Field | Used by |
|-------|---------|
| `source.ip` | `block-ip` |
| `user.name` | `disable-account` |

## Deduplication and timeouts

Only a stateful response with a timeout greater than zero enters execd's timeout list, and only if
the executable writes a line on stdout: a stateful executable that writes nothing on stdout is
run once and never reverted (`Active response won't be added to timeout list. Message not received
with alert keys from script '<path>'` at debug level).

Each entry is identified by a key built from the executable's file name followed by `-<key>` for
each string in `parameters.keys`, e.g. `block-ip-192.168.1.100` (at most 4095 characters; longer
keys are truncated with a WARNING). A line that is not a `check_keys` message, or one with an empty
`keys` array, leaves the key as the file name alone: every stateful response of that executable is
then treated as the same action. For a stateful response:

- **Key not in the list**: execd stores the message with `command` set to `disable`, the timeout and
  the current time, and answers `continue`.
- **Key already in the list** (its reversion is pending): execd answers `abort`, so the action is not
  applied twice, and restarts the countdown: the entry's time becomes now and its timeout the one
  just computed.

A stateless response is always answered `continue` and leaves nothing behind.

`<repeated_offenders>` in the agent's `ossec.conf` changes the timeout of a stateful response whose
key execd has seen recently: the n-th repetition uses the n-th value of the list, in minutes, and
the last value once the list is exhausted. The count is kept in memory, for at most 10,000 keys,
and a key is forgotten once its last block ended longer ago than the largest value of the list
(see [Configuration](configuration.md#repeated_offenders)).

### Timeout example

`block-ip`, stateful, `stateful_timeout: 600`, on a Linux host without firewalld:

```
T=0s    : enable received; block-ip sends check_keys ["192.168.1.100"]
          - execd adds entry block-ip-192.168.1.100 (timeout 600s), answers continue
          - block-ip makes sure its chain drops, then, for INPUT and FORWARD, checks for
            the block and inserts it at the top:
                           iptables -N wazuh-active-response              (fails if it is there)
                           iptables -C wazuh-active-response -j DROP      (appended with -A if missing)
                           iptables -C INPUT -s 192.168.1.100 -j wazuh-active-response
                           iptables -I INPUT -s 192.168.1.100 -j wazuh-active-response
                           iptables -C FORWARD -s 192.168.1.100 -j wazuh-active-response
                           iptables -I FORWARD -s 192.168.1.100 -j wazuh-active-response
T=300s  : the same response arrives again: execd answers abort and restarts the
          countdown (the entry's time becomes T=300s)
T=901s  : the entry is older than 600s
          - execd runs block-ip with "command": "disable"
          - block-ip reads its record of the address (active-response/block-ip/
            192.168.1.100: "iptables 1") and runs, for INPUT and FORWARD (the chain stays):
                           iptables -C INPUT -s 192.168.1.100 -j wazuh-active-response
                           iptables -D INPUT -s 192.168.1.100 -j wazuh-active-response
            then removes the record; it exits with 0, and the entry is removed
```

## Writing an executable in C

The shipped executables share the helpers in `src/active-response/src/active_responses.c` and follow
the same shape:

```c
int main(int argc, char **argv) {
    cJSON *input_json = NULL;

    // Read line 1 from stdin; ENABLE_COMMAND, DISABLE_COMMAND or OS_INVALID
    int action = setup_and_check_message(argv, &input_json);
    if (action != ENABLE_COMMAND && action != DISABLE_COMMAND) {
        return OS_INVALID;
    }

    const char *srcip = get_srcip_from_json(input_json);
    if (!srcip) {
        return OS_INVALID;
    }

    // Keys are exchanged on enable only: a disable has no second line to read
    if (action == ENABLE_COMMAND) {
        char *keys[] = {(char *)srcip, NULL};
        int action2 = send_keys_and_check_message(argv, keys);
        if (action2 == ABORT_COMMAND) {
            return OS_SUCCESS;   // duplicate: nothing to do
        }
        if (action2 != CONTINUE_COMMAND) {
            return OS_INVALID;
        }
    }

    // Apply or revert the action here
    return OS_SUCCESS;
}
```

| Function | Purpose |
|----------|---------|
| `setup_and_check_message()` | On Unix, change to the installation directory; log `Starting`; read line 1 and return the command |
| `get_srcip_from_json()` | `source.ip` as a string, or NULL |
| `get_username_from_json()` | `user.name`, or NULL when it is not a valid local user name (see [disable-account](executables.md#4-disable-account-linux-macos)) |
| `send_keys_and_check_message()` | Write the `check_keys` line, read line 2, return `CONTINUE_COMMAND` or `ABORT_COMMAND` |
| `write_debug_file()` | Append a line to `active-responses.log` |

## Process lifecycle

1. execd starts the executable with its stdin and stdout connected to execd (fork and exec on Unix,
   `CreateProcess` on Windows); the working directory is the agent's installation directory.
2. execd writes line 1, reads one line from the executable's stdout, and writes line 2.
3. execd waits for the executable to exit.

execd handles one message at a time and sets no run-time limit: an executable that never exits
stalls every response after it, and on Unix the timeout check too, since both run in the same loop.

### Exit status

execd logs a non-zero exit as a WARNING in the agent's `ossec.log` and reports nothing to the
manager. The shipped executables exit `0` on success and on `abort`, and `OS_INVALID` (`-1`, exit
status 255 on Unix) when the input is invalid or every method failed.

## Agent-side messages

`wazuh-execd` logs to the agent's `logs/ossec.log` under the tag `wazuh-execd`, and the agentd lines
are under `wazuh-agentd`; on Windows both run inside the agent service and log under `wazuh-agent`.
Debug lines need `execd.debug` for execd and `agent.debug` for agentd (`windows.debug` on Windows; see
[Internal options](configuration.md#internal-options)).

| Level | Message | Meaning |
|---|---|---|
| ERROR | `(1235): Invalid value for element '<option>': <value>.` then `(1202): Configuration error at '<file>'.` | a bad `<disabled>`, `<repeated_offenders>` or `<allowlist>` value; the agent does not start |
| WARNING | `Could not read the manager address. Active responses will only skip the configured allowlist.` | at start: the agent's `<agent>` block could not be read, so the manager is not protected |
| DEBUG | `Could not resolve manager address '<host>' for the active response allowlist.` | a manager name did not resolve; the addresses resolved before stay protected |
| ERROR | `(1315): Invalid JSON message: '<message>'` | the payload is not JSON |
| ERROR | `(1316): Invalid AR command: '<message>'` | `wazuh` or `wazuh.active_response` is not an object, or `executable` is missing, empty or not a string |
| WARNING | `Active response '<executable>' not executed: source.ip '<ip>' is the manager or in the allowlist.` | `source.ip` is protected (see [allowlist](configuration.md#allowlist)); nothing is run |
| ERROR | `Active response command '<name>' vulnerable to directory traversal attack. Ignoring.` | `executable` references a parent folder |
| ERROR | `Active response command path too long for '<name>'. Ignoring.` | the resolved path does not fit |
| ERROR | `(1311): Invalid command name '<name>' provided.` | `active-response/bin/<name>` does not exist or cannot be read |
| ERROR | `(1317): Could not launch command <error> (<errno>)` | the executable could not be started |
| WARNING | `Active response command '<path>' reported failure (exit code <n>).` | the executable exited non-zero |
| WARNING | `Active response command '<path>' terminated abnormally.` | the executable was killed by a signal |
| WARNING | `Could not determine exit status of active response command '<path>'.` | execd could not wait for the executable (Unix) |
| WARNING | `Active response key exceeds maximum size (4096). Truncating keys.` | the keys do not fit in the entry key |
| WARNING | `(1308): Tracking the maximum of 10000 repeated offenders. New offenders get the base timeout until older entries expire.` | `repeated_offenders` is set and its table is full; at most once a minute (see [repeated_offenders](configuration.md#repeated_offenders)) |
| INFO | `(1350): Active response disabled.` | `<disabled>yes</disabled>`; nothing is executed |
| INFO | `Adding offenders timeout: <n> (for #<k>)` | one `repeated_offenders` value read at start |
| INFO | `(1314): Shutdown received. Deleting responses.` | execd is stopping and reverts every pending entry |
| INFO | `Shutdown received. Keeping <n> pending responses applied until their timeout (revert_on_stop is disabled).` | execd is stopping and leaves the pending entries applied and on disk |
| INFO | `Resuming <n> pending responses from the previous run.` | execd started and loaded `active-response/execd.db` |
| INFO | `Reverting <n> pending responses from the previous run, since active response is disabled.` | execd started with `<disabled>yes</disabled>` and pending entries in the database |
| WARNING | `Could not save the pending active responses to '<file>': <error>. They will not be reverted if the agent stops uncleanly.` | the database could not be written; what it held stays. A failed rewrite of the whole list is retried every minute, and the retries that fail again log it at debug level |
| WARNING | `The pending active responses database '<file>' is unusable: <error>. The reversals it held are lost; the file is kept as '<file>.invalid'.` | the file is not a database, or one of a later version, found at start or when a change is written; it is renamed for a person to look at |
| WARNING | `The pending active responses database '<file>' is unusable: <error>. The reversals it held are lost; the file could not be set aside, so it was removed.` | as above, but the file could not be renamed |
| WARNING | `Shutdown received. The pending responses could not be recorded to be resumed (revert_on_stop is disabled): reverting them.` | with `revert_on_stop` `no`, the database could not be written at the stop |
| WARNING | `Shutdown received. <n> active response executables are still running after waiting for them; going on with the stop.` | an executable applying or reverting a response did not exit within 10 seconds of the stop; its row stays for the next start |
| WARNING | `The pending active responses database '<file>' is unusable: <error>. The reversals it held are lost; the file could not be set aside or removed (<error>), so no pending response is recorded until the agent restarts.` | as for the set-aside messages above, but the file could be neither renamed nor removed; logged once |
| ERROR | `Cannot handle a stop without the shutdown thread, which reverts or records the pending responses.` | execd (Linux, macOS) could not create the shutdown thread's pipe and does not start |
| ERROR | `Could not read the pending active responses database '<file>': <error>.` | a read error at start; the database is kept for the next start |
| WARNING | `Could not revert active response '<key>' (attempt <n> of 4): it will be tried again.` | the `disable` of a pending response reported failure; it runs again 1, 5 and 15 minutes after each failure, or at the next start if it failed at a stop |
| WARNING | `Could not revert active response '<key>' after 4 attempts: giving up, it may still be applied (<message>).` | the fourth `disable` failed too; the entry is dropped, and the response may need to be undone by hand |
| WARNING | `Ignoring an invalid entry in the pending active responses database '<file>'.` | an entry is malformed or names an executable outside `active-response/bin` |
| WARNING | `Pending active response '<key>' cannot be reverted: '<path>' not found.` | the executable of a pending entry no longer exists |
| DEBUG | `Stateful AR '<name>' has timeout value of 0. AR will be treated as stateless.` | stateful with no usable `stateful_timeout` |
| DEBUG | `Executing command '<path> <message>'` | an enable is starting |
| DEBUG | `Adding command '<path> <message>' to the timeout list, with a timeout of '<n>s'.` | a stateful response was registered |
| DEBUG | `Command already received, updating time of addition to now.` | a stateful duplicate: `abort`, countdown restarted |
| DEBUG | `Repeated offender. Setting timeout to '<n>s'` | `repeated_offenders` applied |
| DEBUG | `Executing command '<path> <message>' after a timeout of '<n>s'` | a reversion is starting |
| ERROR | `https_client: active_response task <id> has a malformed payload; dropping.` | agentd: the payload is not JSON or has no top-level `wazuh` key |
| DEBUG | `https_client: active_response task <id> dropped: execd queue not available.` | agentd: Active Response is disabled, or execd is not running |
| DEBUG | `Unable to connect to the active response queue (disabled).` | agentd (Linux, macOS): `queue/sockets/execq` is not open; retried at least once a second, so it repeats while Active Response is disabled |
| ERROR | `https_client: active_response task <id> dropped: its document is <n> bytes, larger than the 65535 bytes wazuh-execd can receive. Shorten the response's extra_arguments.` | agentd (Linux, macOS): the payload does not fit in one `execq` datagram |
| DEBUG | `https_client: active_response task <id>: error communicating with execd.` | agentd: the message could not be sent on `queue/sockets/execq` |

## Platform-Specific Considerations

| | Linux / BSD | macOS | Windows |
|---|---|---|---|
| Installation directory | `/var/ossec` | `/Library/Ossec` | `C:\Program Files (x86)\ossec-agent` |
| execd | own process, runs as root with group `wazuh` | same | thread of the agent service (`WazuhSvc`) |
| Executables | `active-response/bin/block-ip`, `disable-account` | same | `active-response\bin\block-ip.exe` |
| Executable log | `logs/active-responses.log` | same | `active-response\active-responses.log` |

## Security Considerations

- **Executables**: execd runs only files under `active-response/bin/` and refuses an `executable`
  that references a parent folder. The installer creates that directory and the shipped executables
  `root:wazuh` mode `0750`.
- **Privileges**: executables inherit execd's privileges (root on Unix, the agent service's account
  on Windows).
- **Input validation**: `block-ip` accepts only a numeric IP address (resolved with `getaddrinfo`
  and no DNS on Unix and macOS, a character whitelist on Windows); `disable-account` accepts only a
  valid local user name and never `root`.
- **Allowlist**: execd does not run a response whose `source.ip` is the manager, loopback, an
  unspecified address or an `<allowlist>` entry (see [Configuration](configuration.md#allowlist)).
- **Commands**: the shipped executables accept only `enable` and `disable`, and only `continue` and
  `abort` as execd's answer.
- **Log file**: `logs/active-responses.log` is created `wazuh:wazuh` mode `0660`.

Troubleshooting procedures are in [Configuration](configuration.md#troubleshooting).

## See Also

- [Active Response README](README.md) - Module overview
- [Configuration](configuration.md) - The agent's `<active-response>` block and the manager's polling settings
- [Executables Reference](executables.md) - `block-ip` and `disable-account` per platform
- [Server architecture, flow 4](../../architecture.md) - Where Active Response sits among the manager daemons
- [Task Manager](../task_manager/README.md) - Agent task storage and delivery
- [Control Module](../control/README.md) - Agent restart/reload (separated in v5.0)
