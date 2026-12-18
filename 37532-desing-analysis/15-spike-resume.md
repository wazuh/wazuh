# 15 — How the feature works: a walk-through of what this branch implements

A reading guide for `37532-5-0-0-container-integration`, written to answer two questions without
making anyone read the other fourteen documents first: **what is actually built**, and **how does a
file change inside a container become an alert**.

- **Branch:** `37532-5-0-0-container-integration` @ `445a692c6d`, 57 commits ahead of `origin/5.0.0`
  (`c57890a8ea`), rebased onto it on 2026-09-22
- **Date:** 2026-09-08
- **Scope:** Linux agent only. Everything here is `#if defined(__linux__) && defined(CLIENT)` or
  narrower, and the eBPF half additionally requires cgroup v2.
- **Validated on:** Ubuntu 24.04.4, kernel 7.0.0-31, cgroup v2, BPF LSM active
  ([12 §12.15](12-blocking-decisions.md#1215-the-integrated-agent-on-a-real-node-2026-09-08),
  [§12.16](12-blocking-decisions.md#1216-the-lifecycle-question-answered-by-measurement-2026-09-08))

> **This document describes behaviour, not intentions.** Where a diagram shows something surprising,
> it is because that is what the code does and it has been observed doing it on a real node. Design
> rationale lives in [12](12-blocking-decisions.md); known defects in
> [03](03-findings-correctness.md); the authoritative build status in
> [09](09-implementation-status.md).

---

## 15.1 The idea in one paragraph

Wazuh already inventories the host and watches host files. This feature extends both **inside
containers**, without an agent per container. One new module (`container_instances`) turns a kernel
`cgroup_id` into container metadata. Two existing modules consume it: **syscollector** collects
eleven classes of inventory per container, and **syscheckd** monitors files inside containers. FIM
does it *event-driven* — an eBPF program reports file activity, the agent attributes each event to a
container and re-reads only what changed — while syscollector still polls. Both write into the host's
existing tables, scoped by a `container_id` column, so nothing downstream needs a new store.

---

## 15.2 The moving parts

Three processes, one Unix socket between them, one eBPF program in the kernel.

```mermaid
flowchart TB
    subgraph kernel["Kernel"]
        BPF["rt_file.bpf.o<br/>LSM file_open + 3 kprobes"]
        CG["cgroup v2 filesystem"]
    end

    subgraph modulesd["wazuh-modulesd"]
        CI["container_instances module"]
        SC["syscollector module"]
    end

    subgraph syscheckd["wazuh-syscheckd"]
        FIM["container FIM<br/>drain + baseline"]
    end

    subgraph runtime["Container runtime"]
        DOCK["Docker /events + /containers"]
        K8S["kubelet / apiserver watch"]
    end

    DOCK --> CI
    K8S --> CI
    CG --> CI
    BPF -->|"ring buffer: cgroup_id, path, pid"| FIM
    FIM <-->|"queue/sockets/container_instances"| CI
    SC <-->|"same socket"| CI
    FIM --> Q["queue/sockets/queue<br/>stateless alerts"]
    SC --> Q
```

**Who owns what**

| Component | Lives in | Job |
| --- | --- | --- |
| `container_instances` | `modulesd` | The only thing that talks to Docker/Kubernetes. Answers `cgroup_id -> container metadata`. |
| `container_baseline` (`libcontainer_baseline`) | linked into both consumers | Reads *inside* a container — its files, packages, processes — given a container id. |
| `ebpf_provider` (`rt_engine`) | linked into `syscheckd` | Loads and polls the BPF object. Knows nothing about containers. |
| container FIM | `syscheckd` | Baselines container files once, then reconciles what the kernel reports. |
| container inventory | `syscollector` | Polls eleven data classes per container on its own cadence. |

The socket is the only coupling. `container_instances` has no idea who its clients are, and both
consumers degrade to "no container data" if it is not there.

---

## 15.3 What turns it on

**One block.** Every container runtime security setting lives inside `<container_security>`, and each
child block carries its own `<enabled>`:

```xml
<container_security>
  <!-- 1. The metadata module. Without this, nothing works. One <container_instances>
       block per runtime integration, discriminated by <type>; repeat the block for
       dual-runtime monitoring. -->
  <container_instances>
    <enabled>yes</enabled>
    <type>docker</type>
    <socket_path>/var/run/docker.sock</socket_path>
  </container_instances>

  <!-- 2. Container file monitoring. These <directories> are container-scoped by
       construction - no marker attribute - and are never walked on the host. -->
  <syscheck>
    <enabled>yes</enabled>
    <directories check_all="yes">/data</directories>
    <directories container_name="web" check_all="yes">/srv</directories>
  </syscheck>

  <!-- 3. Container inventory. <interval> is the container pass only; host inventory
       cadence stays in <wodle name="syscollector">. -->
  <syscollector>
    <enabled>yes</enabled>
    <interval>3600</interval>
  </syscollector>
</container_security>

<syscheck>
  <!-- Still required: container FIM silently collects zero paths without it. -->
  <synchronization><enabled>yes</enabled></synchronization>
</syscheck>
```

This answers [Q18](16-open-design-questions.md) — "three places, two daemons, one feature". The two
daemons remain: modulesd reads `<container_instances>` and `<syscollector>`, syscheckd reads
`<syscheck>`, each stepping over the other's children. What changed is that the operator sees one
block instead of three scattered switches.

**Three traps worth knowing before you debug a silent no-op:**

- `<synchronization><enabled>` in the **top-level** `<syscheck>` still gates container FIM:
  `fim_collect_container_monitored_paths()` returns **0 paths with no warning** when
  `syscheck.enable_synchronization` is false. The feature looks configured and does nothing. This is
  the one switch the unification did not pull in, because it is genuinely shared with host FIM.
- Writing a block is the opt-in. Omit `<syscheck>` and container file monitoring is off; omit
  `<syscollector>` and the container inventory pass never runs. Neither is on by default any more.
- A path is only ever read *inside* a container if it came from a container-scoped root. A container
  row for `/data/x` cannot inherit the check options of a host `<directories>` entry — since the two
  lists were separated that is structural rather than a filter.

**What this replaced.** Before, the same feature needed `<container_instances>` at top level,
`<directories tags="container">` inside `<syscheck>`, and `<container_baseline>` /
`<container_baseline_interval>` inside the syscollector wodle. All three are now rejected or inert:
the wodle options fail the configuration read naming their replacement, and `tags="container"` warns
once that it no longer scopes anything.

---

## 15.4 `container_instances`: from `cgroup_id` to metadata

The module keeps a store of container records keyed two ways — by source id and by cgroup inode — and
answers three questions over the socket.

```mermaid
flowchart LR
    subgraph src["Discovery: snapshot-authoritative"]
        EV["Docker /events<br/>trigger only"]
        RS["reSeed:<br/>list + inspect each"]
        WA["K8s pod watch<br/>resourceVersion tracked"]
        RS2["re-list on 'gone'"]
        PC["ProcCgroupResolver<br/>walks /proc/*/cgroup"]
    end

    DIFF["diffSnapshot:<br/>added / updated / removed"]
    ST["MetadataStore<br/>m_bySource + m_byCgroup"]
    IPC["IpcServer<br/>2 workers, 1 exchange per connection"]

    EV --> RS
    WA --> RS2
    RS --> DIFF
    RS2 --> DIFF
    PC --> DIFF
    DIFF --> ST
    ST --> IPC
    IPC --> R1["resolve: cgroup_id to record"]
    IPC --> R2["list: every known container"]
    IPC --> R3["status: counters"]
```

**Wire format.** One line of JSON in, one line out, connection closed after a single exchange.
Request cap 8192 bytes, 5 s read timeout, `PROTOCOL_VERSION` checked by **strict equality**, worker
pool of 2.

```jsonc
--> {"version":1,"op":"resolve","cgroup_id":"44522"}
<-- {"version":1,"status":"resolved","data":{"container_id":"fcc59efab…","image":"cfim:1",…}}

--> {"version":1,"op":"list"}
<-- {"version":1,"status":"ok","data":{"connector":"docker"},"containers":[…]}   // [] when none
```

**Two properties that matter more than they look:**

- **`resolve` can answer `pending`.** A cgroup whose container is known but whose inode has not been
  joined yet is not an error; the caller retries. `list` only returns records with a non-zero cgroup
  inode.
- **"Removed" is not removal.** A container that disappears from the runtime snapshot is only
  *marked* `deletedAt` and keeps being returned by `list` for `REMOVAL_GRACE = 60 s`. This is
  deliberate: it is what lets a consumer tell **stopped** from **gone** and is the whole reason
  restarting a container does not wipe its FIM state
  ([C1](03-findings-correctness.md#c1--fim-deletes-the-state-of-merely-stopped-containers-false-delete-storm)).
  It is also currently over-effective — see [C16](03-findings-correctness.md#c16--dockers-deferred-reconcile-is-dropped-not-deferred).

---

## 15.5 Container FIM at startup: subscribe first, then walk

The ordering here is load-bearing and is the thing most likely to be broken by a well-meaning
refactor.

```mermaid
sequenceDiagram
    participant M as syscheckd main()
    participant D as ContainerEventDrain
    participant B as baseline walk
    participant DB as file_entry

    M->>D: fim_container_events_start()
    Note over D: rt_open(): 4 programs attached,<br/>cgroup_mode = ALL
    D-->>M: staging container file events<br/>until the baseline walk commits
    M->>B: fim_run_container_baseline()
    B->>DB: one scoped txn per container, rows + delete detection
    B-->>M: N container(s) scanned, M row(s)
    M->>D: fim_container_events_release()
    Note over D: first-scan boundary crossed:<br/>consumer may touch file_entry,<br/>and everything from here ALERTS
    D-->>M: baseline walk committed,<br/>the reconcile consumer is now live
```

**Why subscribe before walking.** A file changed *while* the walk is in progress would otherwise fall
into the gap between "the walk read this file" and "monitoring started". Events are staged from
`start()` and only applied after `release()`.

**Why `release()` is also the alert gate.** The baseline's own rows — every file in every container —
must not alert; they are a first sighting, not a change. `release()` sets
`container_notify_scan`, the container equivalent of host FIM's `notify_scan` / `<notify_first_scan>`.
The container walk cannot borrow the host's flag because it runs one-shot from `main()` before the
host's first scan has necessarily finished.

**The consequence to keep in mind:** `fim_run_container_baseline()` runs **once**, from
`main.c:493`. There is no scheduled container walk. The only thing that re-runs it is the drain's own
`rebaselineAll`.

---

## 15.6 Container FIM in steady state: event to alert

Three threads inside the drain, and a staging buffer between them.

```mermaid
flowchart TD
    K["kernel ring buffer<br/>8 MiB, ~12.4 KB per record"]

    subgraph t1["drain thread"]
        DT["rt_poll: cgroup_id, path, pid"]
        CL{"classify cgroup_id"}
    end

    subgraph t2["resolver thread, every 5 s"]
        PEND["queued as unknown"]
        RES["resolve / list against container_instances"]
        ESC["escalate: re-walk that container"]
    end

    STG["staging buffer<br/>per container: paths, or Suspect"]

    subgraph t3["consumer thread"]
        PLAN{"ReconcileMode"}
        M1["rereadPaths"]
        M2["rewalkContainer"]
        M3["deletePaths"]
        M4["rebaselineAll"]
    end

    DROP["host cgroup: not our event"]
    W["read via /proc/pid/root"]
    DB["file_entry diff"]
    AL["alert + stateful document"]

    K --> DT
    DT --> CL
    CL -->|container| STG
    CL -->|"not a container"| DROP
    CL -->|unknown| PEND
    PEND --> RES
    RES -->|"was unknown"| ESC
    ESC --> STG
    STG -->|"nextBatch, 500 ms settle"| PLAN
    PLAN --> M1
    PLAN --> M2
    PLAN --> M3
    PLAN --> M4
    M1 --> W
    M2 --> W
    M4 --> W
    W --> DB
    M3 --> DB
    DB --> AL
```

### The four reconcile modes

| Mode | Triggered by | What it does | May delete? |
| --- | --- | --- | --- |
| `rereadPaths` | a known, complete set of changed paths in a known container | re-reads exactly those paths | only a path a RENAME named, and only where the re-read PROVES it absent (#42607); never for an ordinary path (D15) |
| `rewalkContainer` | reported loss for one cgroup, a rename whose path could not be verified, staging overflow, or a container identified *after* its events arrived | walks the container | yes, if the walk reports complete |
| `deletePaths` | `RT_EV_FILE_UNLINK` — the kernel named the removed file | deletes exactly those rows | yes, that path only |
| `rebaselineAll` | unattributable loss, or the unknown-cgroup queue overflowed | re-runs the whole-node baseline | yes, per container, if complete |

### Two details that are easy to get wrong

**The 500 ms settle exists because the event precedes the write.** `LSM file_open` fires on *open*,
so reconciling immediately stores the **pre-write** file
([C23](03-findings-correctness.md)). A staged path is therefore held until either the writing pid
exits — the common case, which releases it immediately — or 500 ms elapses. It is a bound, not a
guarantee.

**A rename escalates its whole container.** The engine reports only the *destination* path, so
staging just that would leave the source's row describing a file that no longer exists, with nothing
to ever correct it. Any number of renames between two batches coalesces into one re-walk
([C21](03-findings-correctness.md#c21--a-rename-inside-a-container-is-a-deletion-no-event-ever-reports)).

### Discovery of containers created after startup

There is no lifecycle event from `container_instances` — [10](10-container-instances-delta-plan.md)
plans one and is not implemented. Discovery is a side effect of `cgroup_mode = ALL`, and the trigger
is **the container runtime's own startup writes**, not the container's workload:

```mermaid
sequenceDiagram
    participant R as runc init, inside the new cgroup
    participant K as kernel
    participant D as drain
    participant CI as container_instances
    R->>K: write open /proc/PID/oom_score_adj
    R->>K: write open apparmor exec label
    R->>K: write open 2 net sysctls
    K->>D: 4 events, cgroup_id 21124
    D->>D: classify: unknown, queued
    D->>CI: resolve cgroup_id 21124
    CI-->>D: resolved: container bc3d993c…
    D->>D: was_unknown, so escalate
    Note over D: rewalkContainer: 5 files, 5 added alerts, ~2 s
```

Measured with a temporary per-event trace: a container started after the baseline emits **exactly
four** events from its own cgroup, all `RT_EV_FILE_OPEN`, all inside one second of `docker run`:

```text
DIAG-EV type=1 cgroup=21124 pid=13320 path=/proc/13320/oom_score_adj
DIAG-EV type=1 cgroup=21124 pid=13323 path=/1/task/1/attr/apparmor/exec
DIAG-EV type=1 cgroup=21124 pid=13323 path=/sys/net/ipv4/ip_unprivileged_port_start
DIAG-EV type=1 cgroup=21124 pid=13323 path=/sys/net/ipv4/ping_group_range
```

`sleep 3600` — the container's actual command — produced none. **An `execve` cannot trigger this**:
the BPF program drops read-only opens and non-regular files in the kernel, so loading an interpreter
and a binary is invisible.

```c
/* rt_file.bpf.c: O_RDONLY == 0, so a plain read never reaches userspace */
if (!(f_mode & FMODE_CREATED) && !(f_flags & O_CREAT) && !(f_flags & O_ACCMODE))
    return 0;
if (!d_inode || !is_regular_file(d_inode))
    return 0;
```

None of those four paths is in the container's rootfs or under a monitored directory, and it does not
matter: **escalation happens when an unknown cgroup is resolved, regardless of the path that exposed
it.** Path filtering applies only later, to `rereadPaths`.

**Why it wins the race.** Those writes land ~1 s after `docker run`, before `container_instances` has
finished its `reSeed` and long before the drain's 5 s `refreshContainerList()` could install the
mapping. A mapping installed *first* would classify the event as a known container and take the
ordinary path — no escalation, no walk.

> **How robust is this, stated honestly.** All four writes are the **runtime's** behaviour, not the
> container's. `oom_score_adj` and the two sysctls are Docker defaults; the AppArmor label write
> needs an enforcing LSM (Ubuntu's default). On Docker + Linux this is reliable in practice, but it
> is **incidental, not guaranteed by anything in the design.** A runtime that performs none of these
> would leave a container undiscovered until its workload happened to open a regular file for
> writing. That is the strongest argument for
> [10](10-container-instances-delta-plan.md)'s Phase 0 and its reconciliation floor, and it is why
> ~~`RT_CGROUP_MODE_ALL` cannot be narrowed to an allowlist first: the allowlist has nothing to put
> in it until a create trigger exists.~~

**Superseded 2026-10-02 — the drain now opens in `RT_CGROUP_MODE_ALLOWLIST`.**

The struck claim was wrong: the allowlist is populated from the connector's container list, the same
one `refreshContainerList()` already polls every 5 s. A create trigger supplies an *event*, not the
only possible source of entries.

What that changes, exactly:

| | Before | After |
| --- | --- | --- |
| Discovery trigger | runc's four startup writes, from an unknown cgroup | the connector's list refresh |
| Discovery latency | ~1 s, and only on a runtime that performs those writes | ≤ `resolver_interval_ms`, on any runtime the connector lists |
| What a discovered container gets | `rewalkContainer` | `rewalkContainer` — unchanged |
| Host traffic through the ring | all of it | none |

The third row is why this is a latency change and not a correctness one. A container identified
after its events have already happened has never had those paths replayed — they were classified
against an unknown cgroup and discarded — so the outcome was always a walk of current on-disk state.
A file created *and* deleted inside the discovery window is missed under both settings.

The honest cost: discovery now depends on `container_instances` listing the container, where before
it had a second, independent path through the event stream. That path was itself incidental — it
relied on runc's behaviour, as the note above says — and a container the connector never lists was
never baselined either, so the blindness remains shared rather than introduced. The engine's live
allowlist is what makes it work at all, and that is now asserted on a real kernel:
`rt_engine_filter_test` properties 4 and 5.


---

## 15.7 How a file inside a container is actually read

No overlay math, no per-runtime storage-driver knowledge. The kernel does the translation:

```
/proc/<pid>/root/<in-container path>
```

`RootfsFileWalker` needs a **live pid** in the container, which `PidResolver` supplies from the
cgroup. Consequences, all of them deliberate:

- A **stopped** container has no pid, so it produces no rows. That is why "produced no rows" must
  never be read as "the files are gone" — the distinction between `root_missing` (ENOENT while the
  rootfs is still addressable: a fact about the image) and `root_unreadable` (the pid exited, a
  permission failure: nothing is known) is what keeps
  [C15](03-findings-correctness.md)'s mass false delete closed.
- Rows carry the **logical** in-container path (`/data/f1.txt`), never the host path. Attribute
  events arriving with a host-form path are filtered out rather than stored
  ([C22](03-findings-correctness.md#c22--attribute-change-events-on-a-containers-rootfs-carry-a-host-path)).
- Uid/gid are translated into the **container's** id space, and owner/group resolved from the
  container's own `/etc/passwd` when available.
- The walk shares the host's `syscheck.max_files_per_second` budget rather than adding a second
  unbounded source of file I/O.

---

## 15.8 The database: one table, two writers

Container rows live in the host's `file_entry` table. `container_id` is part of the **primary key**,
and host rows carry `container_id = ""`, so the same path under two containers and the host are three
independent rows.

```mermaid
flowchart LR
    W1["whole-node baseline<br/>+ rewalkContainer"] -->|"scoped txn per container<br/>(container_id = X)"| T["file_entry"]
    W2["rereadPaths<br/>(path reconcile)"] -->|"fim_db_container_file_sync<br/>non-transactional, per row"| T
    W3["deletePaths"] -->|"DB::removeFile(path, container_id)"| T
    T --> CB{"DBSync diff"}
    CB --> I["INSERTED -> 'added'"]
    CB --> M["MODIFIED old+new -> 'modified' + changed_fields"]
    CB --> D["DELETED -> 'deleted'"]
```

**Why two writers.** A scoped DBSync transaction deletes every row in its scope that it did not
refresh, on close, **whether or not delete detection was requested** — `closeTransaction()` runs
`deleteRowsByStatusField()` unconditionally. A path reconcile re-reads a handful of named files by
design, so using a transaction there wiped the rest of the container's state: measured on a live
agent, modifying one file alerted `modified`, modifying the next alerted `added`, and 1 of 5 rows
survived. Hence the non-transactional upsert
([C27](03-findings-correctness.md#c27--a-path-reconcile-deletes-the-rest-of-the-containers-rows),
[D18](12-blocking-decisions.md#d18--how-does-a-path-reconcile-persist-a-row-without-authorising-a-sweep-resolved-2026-09-08--the-non-transactional-upsert-ccf47ab93c)).

**Two more things that bite:**

- `MODIFIED` must be requested as `{"old","new"}` (`return_old_data`). Without it the callback gets a
  bare row, finds no `"new"` member and returns — every modification silently dropped while the row
  still converged in the database ([C26](03-findings-correctness.md#c26--a-change-to-an-already-known-container-file-raises-no-alert)).
- DBSync holds **one long-lived sqlite transaction**, committed only when delete detection runs. An
  external read of `fim.db` therefore shows the pre-transaction snapshot while `fim.db-journal`
  exists. Do not verify convergence with `sqlite3` while the agent is running.

---

## 15.9 Syscollector: the other consumer, still polling

```mermaid
flowchart TD
    SL["syncLoop"] -->|"own deadline, container_baseline_interval"| RP["runContainerBaselinePass"]
    SL -->|"interval = 0: inside the host scan"| RP
    RP --> SCB["scanContainerBaseline"]
    SCB --> L["list containers"]
    L -->|"list failed"| SUP["suppress the sweep, keep rows"]
    L -->|"ok"| SCAN["11 data classes per container"]
    SCAN --> DBS["host tables, scoped by container_id"]
    SCAN --> SW["sweepContainerRowsNotIn(discovered)"]
    DBS --> LIM["checkDocumentLimit against the CONTAINER budget"]
    LIM --> PROM["promote to sync=1, emit events"]
```

Eleven tables: processes, ports, users, groups, packages, os, network interfaces, network addresses,
network protocols, services, hardware.

Unlike FIM, this is **not** event-driven: every container × every data class, every cycle. That is
what [roadmap item 20](08-roadmap.md) and [10](10-container-instances-delta-plan.md) exist to change,
and it has not been changed. What *did* change is that the pass has its own cadence
(`<container_baseline_interval>`) and its own document budget, requested from `agentd` as the
`syscollector_containers` scope so container rows cannot exhaust the host's allowance.
**Renamed and re-scoped 2026-10-13 ([23](23-nfr3-container-limits.md)):** there is no
`syscollector_containers` scope any more. The budgets arrive inside the existing `syscollector`
reply as `container_<dimension>`, split on the prefix, and each one applies to **one container**
rather than to every container together.

---

## 15.10 What comes out

Every container-scoped row leaves the agent in **two forms**, and they are not the same shape:

| | Stateless event | Stateful document |
| --- | --- | --- |
| Goes to | `queue/sockets/queue` -> event pipeline (alerts) | inventory sync -> `wazuh-states-*` |
| Envelope | `collector` / `module` / `data` | bare row plus `checksum` and `state` |
| Says | *what changed*, with `event.type` and `changed_fields` | *what is true now*, with `document_version` |
| Today | **works** | **rejected** — see [15.11](#1511-what-is-implemented-and-what-is-not) |

Both carry the container attribution in the same place and under the same names, which is the point
of `add_container_context()` / `StampContainerContext()` being shared: an analyst reads `container.*`
identically on an alert and on a state, and never branches on runtime.

There is **one** `container` block. A Kubernetes-origin row carries its orchestrator context
**nested inside it**, at `container.kubernetes`, which is **omitted entirely** — not emitted empty —
for Docker and host rows. One object therefore carries the whole attribution: a consumer tests one
key, and an index mapping owns one subtree. An earlier revision of this branch emitted `kubernetes`
as a second top-level block beside `container`; nothing was ever indexed in that shape, because
every `wazuh-states-*` template is `dynamic: strict` and rejected both.

> **Provenance.** Every JSON below is a verbatim capture from one run on the `wazuh_manager` VM on
> 2026-09-29: kernel 7.0.0-31, cgroup v2, dual-runtime (`<docker>` + `<kubernetes>` configured
> together), one `alpine` container under the host dockerd and one `busybox` Deployment in a KinD
> cluster on the same host — topology 1, side by side, the only supported one (D4/#37382). The run
> produced 576 events (2 FIM, 574 inventory) and **zero** top-level `kubernetes` blocks. Long
> digests are elided with `…`; nothing else is edited.

### 15.10.1 FIM, Docker — stateless

A container file change, in host FIM's own vocabulary plus the `container` block:

```jsonc
{
  "collector": "file",
  "module": "fim",
  "data": {
    "event": {
      "created": "2026-09-29T00:46:42.307Z",
      "type": "modified",                       // added | modified | deleted
      "changed_fields": ["file.size", "file.mtime",
                         "file.hash.md5", "file.hash.sha1", "file.hash.sha256"]
    },
    "file": {
      "path": "/data/f1.txt",                   // in-container path, never the host path
      "size": 27,
      "mtime": "2026-09-29T00:46:42.000Z",
      "permissions": ["0644"],                  // ARRAY here; a STRING in the stateful form
      "uid": "0", "owner": "root",              // container id space
      "gid": "0", "group": "root",
      "inode": "2285257", "device": "1048588",
      "hash": { "md5": "da4bcde6…", "sha1": "be3f33cb…", "sha256": "e8d64f0b…" },
      "mode": "whodata",                        // walk -> "scheduled"
      "tags": "container",
      "previous": {                             // only on "modified"
        "size": 14,
        "mtime": "2026-09-29T00:44:46.000Z",
        "hash": { "md5": "7543e9a0…", "sha1": "99eb439d…", "sha256": "f3eeb1bf…" }
      }
    },
    "container": {
      "id": "ed3b65ea2bfb582f22fe2267f98ed72311281b46d3849cdbd7e13e2d608dc0ef",
      "name": "cfim-docker-demo",
      "runtime": "docker",
      "image": { "name": "alpine:latest", "digest": "sha256:28bd5fe8…" },
      "labels": { "maintainer": "wazuh-spike-37532", "tier": "demo" },
      "network": [ { "name": "bridge", "ip": "172.17.0.2" } ],
      "restart_count": 0,
      "oci_mounts": []
      // no "kubernetes" key at all — this is a Docker-origin row
    }
  }
}
```

`mode` is derived from the origin: a walk reports `scheduled`, an eBPF-driven reconcile reports
`whodata`. `file.previous` appears only for a modification — it is what `changed_fields` is a
diff *of*, and it is absent on `added` and on `deleted`.

### 15.10.2 FIM, Kubernetes — stateless

Same event, same file, from the pod. The envelope and the `file` object are unchanged; what differs
is inside `container`:

```jsonc
{
  "collector": "file",
  "module": "fim",
  "data": {
    "event": {
      "created": "2026-09-29T00:46:43.170Z",
      "type": "modified",
      "changed_fields": ["file.size", "file.mtime",
                         "file.hash.md5", "file.hash.sha1", "file.hash.sha256"]
    },
    "file": {
      "path": "/data/f1.txt",
      "size": 24,
      "mtime": "2026-09-29T00:46:43.000Z",
      "permissions": ["0644"],
      "uid": "0", "owner": "root", "gid": "0", "group": "root",
      "inode": "1731200", "device": "2050",
      "hash": { "md5": "f773ca42…", "sha1": "45e2a0c5…", "sha256": "9c2d3683…" },
      "mode": "whodata",
      "tags": "container",
      "previous": {
        "size": 11,
        "mtime": "2026-09-29T00:44:45.000Z",
        "hash": { "md5": "f481c5a8…", "sha1": "b1067800…", "sha256": "f0e5a79f…" }
      }
    },
    "container": {
      "id": "1bc30abf76d7e382b21aaebf66ae776d86811a280078cd0c83668fd2fae4bee7",
      "name": "writer",                         // the CONTAINER's name, not the pod's
      "runtime": "kubernetes",
      "image": { "name": "docker.io/library/busybox:latest", "digest": "sha256:dc2d74b2…" },
      "labels": { "app": "cfim-k8s-demo",
                  "tier": "demo",
                  "pod-template-hash": "84664c6689" },
      "network": [ { "name": "pod", "ip": "10.244.0.5" } ],   // name is literally "pod"
      "restart_count": 0,
      "oci_mounts": [
        { "destination": "/data", "source": "scratch", "ro": false },
        { "destination": "/var/run/secrets/kubernetes.io/serviceaccount",
          "source": "kube-api-access-zgcqp", "ro": true }
      ],
      "kubernetes": {                           // nested; absent on Docker and host rows
        "namespace": "default",
        "pod": { "name": "cfim-k8s-demo-84664c6689-nfsvd",
                 "uid": "87ef3709-4900-4c3f-a7f6-3e8db8d33c37" },
        "node": { "name": "demo-control-plane" },
        "annotations": { "wazuh.com/spike": "37532" },
        "owner_refs": [
          { "kind": "ReplicaSet", "name": "cfim-k8s-demo-84664c6689",
            "uid": "3896cdcc-f346-40c2-8414-297ab0089a48" },
          { "kind": "Deployment", "name": "cfim-k8s-demo",
            "uid": "904d1b1f-02cb-47a1-ba23-c5a6b8c165b7" }
        ]
      }
    }
  }
}
```

Four things in there are worth reading twice:

- **`container.name` is the container, not the pod.** Here `writer`, the name in the pod spec. The
  pod's name lives at `container.kubernetes.pod.name`. A multi-container pod produces one
  independent record per container, each with its own copy of the same `kubernetes` object.
- **`network[].name` is the literal string `"pod"`.** Containers in a pod share one network
  namespace, so there is no per-container attachment to name — the IP is the pod's
  (`k8s_object_parser.hpp`, `iface.name = "pod"`). Docker reports the real network name there
  (`bridge` above).
- **`owner_refs` carries the transitive chain**, Pod -> ReplicaSet -> Deployment, not just the direct
  owner. That is one extra hop resolved by the ownership poller, and it is why a rule can group by
  workload rather than by the churning ReplicaSet name.
- **Each key inside `kubernetes` is omitted when empty**, never emitted as `""` or `[]`. A bare pod
  with no controller simply has no `owner_refs` key at all.

### 15.10.3 IT Hygiene (syscollector), Docker — stateless

The other consumer, same `container` block, in the same place. `module` is `inventory` and
`collector` names the source table:

```jsonc
{
  "collector": "dbsync_processes",
  "module": "inventory",
  "data": {
    "event": {
      "created": "2026-09-29T00:46:17.272Z",
      "type": "created",                        // created | modified | deleted
      "changed_fields": []
    },
    "process": {
      "pid": 109807, "name": "sleep", "command_line": "sleep",
      "args": ["36000"], "args_count": 2,
      "parent": { "pid": 109769 },
      "start": "2026-09-29T00:44:45.000Z",
      "state": "sleeping", "utime": 4, "stime": 13
    },
    "container": {
      "id": "ed3b65ea2bfb582f22fe2267f98ed72311281b46d3849cdbd7e13e2d608dc0ef",
      "name": "cfim-docker-demo",
      "runtime": "docker",
      "image": { "name": "alpine:latest", "digest": "sha256:28bd5fe8…" },
      "labels": { "maintainer": "wazuh-spike-37532", "tier": "demo" },
      "network": [ { "name": "bridge", "ip": "172.17.0.2" } ],
      "restart_count": 0,
      "oci_mounts": []
    }
  }
}
```

The same envelope carries every producing dimension — ten of them in this run, which emitted
`dbsync_processes`,
`dbsync_packages`, `dbsync_users`, `dbsync_groups`, `dbsync_ports`, `dbsync_osinfo`,
`dbsync_hwinfo`, `dbsync_network_iface`, `dbsync_network_address` and `dbsync_network_protocol`,
574 inventory events across both containers. Only the payload object next to `container` changes.
**`services` is the eleventh** and was absent here because neither container ran an init system;
measured later on a node that did, it was the *second-largest* dimension
([23 §23.3](23-nfr3-container-limits.md)).

Note `pid` here is the **host-namespace** pid, not the container's: syscollector reads `/proc`
from the host and scopes by cgroup, so what it reports is what the host sees.

### 15.10.4 IT Hygiene, Kubernetes — stateless

Identical, with `container` in its Kubernetes form. Only the parts that differ from 15.10.3 are
shown; the `container` block is byte-identical to 15.10.2's, which is the property worth
demonstrating — **one enrichment record serves both consumers**:

```jsonc
{
  "collector": "dbsync_processes",
  "module": "inventory",
  "data": {
    "event": { "created": "2026-09-29T00:46:19.242Z", "type": "created", "changed_fields": [] },
    "process": {
      "pid": 109759, "name": "sleep", "command_line": "sleep",
      "args": ["36000"], "args_count": 2,
      "parent": { "pid": 109702 },
      "start": "2026-09-29T00:44:44.000Z",
      "state": "sleeping", "utime": 0, "stime": 17
    },
    "container": { …exactly as in 15.10.2, kubernetes object included… }
  }
}
```

### 15.10.5 The stateful form, and why it does not arrive

The same rows are also offered as sync documents. The envelope differs: no `collector` / `module` /
`data` wrapper, no `event` — instead `checksum` and `state` beside the payload. The `container`
block is the same object, in the same shape.

```jsonc
// FIM, Kubernetes — top-level keys: container, file, checksum, state
{
  "file": {
    "path": "/data/f1.txt", "size": 11,
    "permissions": "0644",                      // STRING here; an ARRAY in the stateless form
    "uid": "0", "gid": "0", "owner": "root", "group": "root",
    "inode": "1731200", "device": "2050",
    "mtime": "2026-09-29T00:44:45.000Z",
    "hash": { "md5": "f481c5a8…", "sha1": "b1067800…", "sha256": "f0e5a79f…" }
  },
  "container": { …as above, kubernetes nested inside… },
  "checksum": { "hash": { "sha1": "b1067800…" } },
  "state": { "document_version": 1, "modified_at": "2026-09-29T00:45:16.751Z" }
}

// IT Hygiene, Kubernetes — top-level keys: checksum, container, process, state
{
  "process": { "pid": 109759, "name": "sleep", "command_line": "sleep", … },
  "container": { …as above… },
  "checksum": { "hash": { "sha1": "6467cc7a…" } },
  "state": { "document_version": 1, "modified_at": "2026-09-29T00:45:17.160Z" }
}
```

**Neither is indexed.** Every `wazuh-states-*` template is `dynamic: strict` and none maps a
container field, so the document is discarded at the agent:

```text
ERROR: Schema validation failed for Syscollector message
       (table: dbsync_processes, index: wazuh-states-inventory-processes). Errors:
         - container: Field not allowed in strict mode

ERROR: Schema validation failed for container FIM baseline row
       ed3b65ea…:/data/f1.txt (index: wazuh-states-fim-files). Errors:
         container: Field not allowed in strict mode
```

Note what the rejection now names: **`container` only**. Before the nesting change it named
`container` *and* `kubernetes` as two separate unmapped top-level fields. That is the concrete
payoff of the single block — one field to map per index instead of two.

Detection and the stateless events above are unaffected — this costs the **state**, not the alert.
Closing it is server-side work: the mappings live in `wazuh-indexer-plugins` and the vendored copy
under `src/external/indexer-plugins/`, and the constraint running the other way is that nothing may
live under `wazuh.*`, which the manager overwrites.

One detail for whoever writes those mappings: **`file.permissions` is an array in the stateless
event and a string in the stateful document.** Same field name, two types, one run.


---

## 15.11 What is implemented, and what is not

**Working end to end on a real node**

| Capability | Evidence |
| --- | --- |
| `container_instances` starts, binds its socket, answers all three ops | `Enrichment query socket listening at queue/sockets/container_instances` |
| eBPF object builds from source and attaches | `4 program(s) attached, ABI 1.1`, LSM `file_open` variant |
| Subscribe-first ordering | staging message precedes the commit message |
| Whole-node container baseline | `1 container(s) scanned, 5 row(s), … 1 container(s) known` |
| Post-startup container discovery | `docker run` -> re-walk -> 5 `added` alerts in ~2 s |
| Modification detection with `changed_fields` | three consecutive single-file changes, three `modified` alerts |
| Unlink detection | `rm` -> exactly one `deleted`, that row only |
| Stale-container cleanup, and its suppression when the connector is unreachable | `1 stale container(s) cleaned`; and rows kept when the socket answers nothing |
| Container inventory with its own cadence and budget | 77 stateless events with `container.*`; `{"packages":2,"processes":3}` enforced separately from the host |
| Absent configured directory handled as a fact, not incompleteness | `1 of 2 configured directories are absent … delete detection proceeds over the 1 that resolved` |

**Not implemented, and why it matters**

| Gap | Consequence today | Where |
| --- | --- | --- |
| **Stateful documents are rejected** | no schema in `external/indexer-plugins` carries a `container` field, so ten indices fail `container: Field not allowed in strict mode` and the document is discarded. Detection and stateless events are unaffected | #37203-3/-4, external dependency |
| **No packaged `rt_file.bpf.o`** | the pipeline never *builds* the object, so a released agent has no engine and container FIM degrades to a startup snapshot that never updates. Logged as a `WARNING` when container directories are configured | [14](14-spike-integration-plan.md) WP6 |
| ~~**No container lifecycle delta**~~ **Delivered 2026-10-05** | ~~syscollector still re-scans everything every cycle; FIM depends on `cgroup_mode = ALL` for discovery~~ — the journal, its wire cursor and a push notification all landed; syscollector scans only what changed between floor passes, and FIM discovery rides the notification rather than ALL-mode | [10](10-container-instances-delta-plan.md), item 20 |
| ~~**Docker reconcile floor missing**~~ **Fixed 2026-10-08, `aca7a2a759`** | ~~On an idle host a removed container stays in `list` indefinitely and its rows are never swept~~ — reproduced on two hosts (3 of 5 stranded, [22 §22.6](22-container-e2e-validation-report.md)) after O9 was recorded as fixing it. The debounce was **not** at fault: its trailing edge only runs while work is outstanding, and taking a snapshot clears that, so a quiet host stopped taking the snapshots that are the only thing evaluating the removal grace. Now periodic, well inside the grace | [C16](03-findings-correctness.md#c16--dockers-deferred-reconcile-is-dropped-not-deferred), [#40096](https://github.com/wazuh/wazuh/issues/40096) |
| ~~**cgroup v1 unsupported**~~ **Delivered 2026-10-06** | ~~`bpf_get_current_cgroup_id()` collapses to one value, so attribution is impossible. Refused at `rt_open()` rather than mis-attributed~~ — the helper was the limit, not the kernel. The BPF program now reads the id from a v1 controller's own cgroup, chosen by the same selector that resolves container paths, so both halves key on the **same inode**. Inventory *and* event-driven FIM work on a pure v1 host, filtered in-kernel. The refusal survives only as a floor where no controller can serve as a key | [18](18-cgroup-v1-unified-resolver-plan.md), [20](20-mnt-ns-key-and-legacy-filter-mode.md) — O4 |
| **Host FIM whodata still on its own engine** | two BPF loaders coexist; the collapse is planned, not done | [14](14-spike-integration-plan.md) WP5, gated on D9 |
| **No consumer-side tests for the `BaselineDriver`** | the state machine where C26 and C27 both lived is still only covered by contract tests below it | [09](09-implementation-status.md) item 30 |

---

## 15.12 The five rules that constrain any change here

Distilled from [12](12-blocking-decisions.md). Each one exists because breaking it produced a
measured failure.

1. **Never infer a deletion from a path you could not read.** A failed read has three causes and two
   of them are not removal. Only an explicit `RT_EV_FILE_UNLINK`, or a *complete* walk of a
   directory, authorises deleting a row. (D15)
2. **Never sweep against a set you could not obtain.** If the connector does not answer, keep the
   rows — a stale row costs one cycle of accuracy; a false-delete flood costs a re-seed and a
   storm of alerts. (D5)
3. **Stopped is not gone.** A container with no live pid produces no rows and must keep its state, so
   a restart resumes diffing instead of re-seeding. (C1)
4. **Never let a partial view delete.** A row cap, an unreadable rootfs or a rejected path suppresses
   delete detection; a configured directory that is simply absent from the image does **not**, because
   that is a static fact and suppressing on it disabled deletions forever. (D17 / C24)
5. **Wrong attribution is worse than none.** `cgroup_id 0` is never used as a key, and a contested
   inode leaves a record unattributed rather than filed under the wrong container. *Amended
   2026-10-06:* this rule used to open "cgroup v1 is refused". v1 is now **supported**, and the rule
   is what made that safe rather than what blocked it — the refusal narrowed to a host where no
   controller can serve as a key, and both halves are made to choose that controller through one
   selector so they cannot disagree. They did disagree once, and the cost was exactly this rule's
   subject: 0 events and 0 inventory rows while both sides logged success ([22 §22.11.3](22-container-e2e-validation-report.md)).

---

## 15.13 Where to look in the code

| What | Path |
| --- | --- |
| Module entry point | `src/wazuh_modules/wm_container_instances.c` |
| Metadata store, connectors, IPC | `src/wazuh_modules/container_instances/ci_impl/src/{cache,docker,kubernetes,ipc}/` |
| Client used by both consumers | `src/shared_modules/container_instances_client/include/container_instances_client.hpp` |
| Reading inside a container | `src/wazuh_modules/container_baseline/container_baseline_impl/` |
| C API both consumers call | `src/wazuh_modules/container_baseline/include/container_baseline.h` |
| BPF engine (container-agnostic) | `src/shared_modules/ebpf_provider/` |
| FIM baseline + reconcile | `src/syscheckd/src/ebpf/src/container_baseline_fim.cpp` |
| FIM C bridge, alerts, path collection | `src/syscheckd/src/ebpf/src/container_baseline_fim_bridge.c` |
| Drain, router, staging, plan | `src/syscheckd/src/ebpf/{src/container_event_drain.cpp,include/container_event_*.hpp,include/container_reconcile_plan.hpp}` |
| Container rows in the FIM DB | `src/syscheckd/src/db/src/{db.cpp,file.cpp}` |
| Container inventory pass | `src/wazuh_modules/syscollector/src/syscollectorImp.cpp` (`scanContainerBaseline`) |
| Config parsing | `src/config/src/{config.c,container_instances-config.c}` |

**Contract tests that pin the behaviour above** (standalone `make check`, no CMake needed):

```
src/syscheckd/src/ebpf/tests/txn/      scoped transaction vs. direct upsert (8 cases)
src/syscheckd/src/ebpf/tests/alert/    alert shape and tag inheritance
src/syscheckd/src/ebpf/tests/settle/   the 500 ms settle and pid-exit release
src/syscheckd/src/ebpf/tests/unlink/   unlink planning, and that an empty batch deletes nothing
src/syscheckd/src/ebpf/tests/rename/   rename staging and planning, and that a rename never detects deletions
src/shared_modules/ebpf_provider/      engine attach/poll/detach, per-cgroup drops
```

---

## 15.14 Reading order for the rest of the set

- **Just want status?** [09](09-implementation-status.md).
- **Need to change behaviour?** [12](12-blocking-decisions.md) first — the decisions are numbered and
  several of them look wrong until you read why.
- **Hit something that seems broken?** [03](03-findings-correctness.md), 28 numbered findings with
  reproductions.
- **Planning the remaining work?** [14](14-spike-integration-plan.md) for the work packages,
  [08](08-roadmap.md) for priorities, [10](10-container-instances-delta-plan.md) for the lifecycle
  delta — noting its own header, which records that it is unimplemented and one of its premises is
  falsified.
