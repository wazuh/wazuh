# Architecture

## Introduction

The **Wazuh Engine** is the decoding, enrichment and routing component of the Wazuh manager (it ships as the `wazuh-manager-analysisd` daemon). It receives raw events from `wazuh-manager-remoted`, normalizes them to the Wazuh Common Schema using user-defined decoders, enriches them (GeoIP, IOC, key-value lookups), evaluates them against one or more security policies, and forwards the resulting documents to `wazuh-indexer`.

The engine never communicates with agents or with Wazuh CTI directly. Its only inbound peers for events are `wazuh-manager-remoted` and the vulnerability scanner of `wazuh-manager-modulesd`, and its only outbound peer for event/content flows is `wazuh-indexer`. The only external Internet connectivity it requires is downloading GeoIP/ASN databases from the manifest URL `analysisd.geo_manifest_url` (plus IANA time-zone updates, only when `analysisd.tzdb_auto_update` is enabled). Content (decoders, integrations, policies, IOC databases) is also pulled from `wazuh-indexer` rather than from a CTI feed. For the runtime concepts referenced throughout this document — events, decoders, security policies, spaces, helper functions, assets — see the [quick-start](./README.md). For the API surface, see [api-reference.md](./api-reference.md).


> [!NOTE]
> When this document mentions "Content Management" it is referring to the engine's internal content management system, which is separate from the Wazuh manager's external content management used by vulnerability detector.

---

## High-level view

```mermaid
---
config:
  flowchart:
    curve: stepAfter
---
flowchart LR

classDef ExternalClass font-size:14px,stroke-width:2px,fill:#3f51b5,color:#fff,rx:6,ry:6
classDef ModuleClass font-size:14px,stroke-width:2px,rx:10,ry:10
classDef HubClass font-size:14px,stroke-width:2px,fill:#e8eaf6,rx:10,ry:10

remoted["wazuh-manager-remoted / vulnerability scanner"]:::ExternalClass
operator["Server API, wazuh-manager-control, internal CLI<br/>(wazuh-indexer in standalone mode)"]:::ExternalClass
indexer["wazuh-indexer"]:::ExternalClass

subgraph engine["Wazuh Engine"]
  direction LR

  server["Server (UDS HTTP)"]:::HubClass
  orchestrator["Orchestrator"]:::HubClass
  backend["Backend"]:::ModuleClass
  builder["Builder"]:::ModuleClass
  schema["Schema"]:::ModuleClass
  cm["Engine Content Manager"]:::HubClass
  kvdb["KVDB"]:::ModuleClass
  ioc["IOC"]:::ModuleClass
  geo["Geo"]:::ModuleClass
  ic["Indexer Connector"]:::HubClass
  cmlib["Content Manager<br/>(shared library)"]:::ModuleClass
  streamlog["Stream Log"]:::ModuleClass
  conf["Configuration"]:::ModuleClass

  server --> orchestrator
  server --> cm
  orchestrator --> backend
  cm --> builder
  builder --> backend
  builder --> schema
  backend --> kvdb
  backend --> ioc
  backend --> geo
  backend --> ic
  backend --> streamlog
  cm --> cmlib
  ioc --> ic
  conf --> ic
end

remoted --> server
operator --> server
ic --> indexer
indexer --> ic
cmlib --> indexer
indexer --> cmlib
```

The diagram shows the engine boundary and its relationships with the outside world. Events enter through the **Server** module, are routed by the **Orchestrator** to the active security policies, and are processed by the **Backend** using the executable graph produced by the **Builder**. Content (decoders, integrations, policies, KVDBs) is pulled from `wazuh-indexer` by the **Engine Content Manager** through the shared **Content Manager** library, which the engine links in-process; the **Indexer Connector** carries outbound processed events, while the engine's own remote configuration is read through its `analysisd` indexer client.

---

## Module overview

| Module | Role | Related quick-start sections |
|--------|------|------------------------------|
| Server | HTTP-over-UDS entry: event ingestion socket and management API socket | [Data flow](./README.md#data-flow) |
| Orchestrator | Routes incoming events to active security policies; runs the tester | [Policy processing](./README.md#policy-processing) |
| Builder | Compiles assets and policies into an executable graph | [Assets](./README.md#assets), [Execution Graph Summary](./README.md#execution-graph-summary) |
| Backend | Runtime that executes the compiled graph for each event | [Policy processing](./README.md#policy-processing) |
| Engine Content Manager | Mirrors policies, integrations, decoders, filters and KVDBs from `wazuh-indexer` | [Content Management](./README.md#content-management-managing-the-engines-processing), [Spaces](./README.md#spaces) |
| Schema | Validates events against the Wazuh Common Schema | [Schema](./README.md#schema) |
| KVDB | Per-space key-value lookups used by decoders and filters | [Key Value Databases (KVDBs)](./README.md#key-value-databases-kvdbs) |
| IOC | Global Indicator-of-Compromise databases consumed by enrichment | [IOC enrichment](./README.md#ioc-enrichment) |
| Geo | GeoIP/ASN enrichment using MaxMind databases | [Geo enrichment](./README.md#geo-enrichment) |
| Indexer Connector | Engine's own `wazuh-indexer` channel: outbound events (the remote configuration is read through the `analysisd` indexer client) | [Output process](./README.md#output-process) |
| Content Manager (shared library) | Downloads ruleset and IoC content from `wazuh-indexer`; linked in-process, shared with Vulnerability Detection | `src/engine/source/cmcontent/README.md` |
| Stream Log | Async rotating log channels backing file outputs and the event dumper | [Output directory structure](./README.md#output-directory-structure) |
| Configuration | Local settings (`analysisd.*` internal options, `WAZUH_*` environment variables, the `<indexer>`, `<cluster>` and `<logging>` sections of `wazuh-manager.conf`) plus runtime settings pulled from `wazuh-indexer` | [Engine configuration](./configuration.md) |

---

## Module details

### Server

Two HTTP servers running on Unix Domain Sockets under `/var/wazuh-manager/queue/sockets/`. The **events** socket, `engine-ingest-http.sock`, receives raw events (`POST /events/enriched`) from `wazuh-manager-remoted` and the vulnerability scanner. The **management API** socket, `engine-api-http.sock`, exposes the operations used by the Server API (metrics and status), the readiness check of `wazuh-manager-control start`, and the internal development tools: managing routes, running tester sessions, applying content changes, querying GeoIP/IOC state, reading the raw-event indexer status, controlling the event dumper, and reading metrics. Both sockets speak HTTP. The events socket takes the H/E batch format (`application/x-wev1`: one `H <json-metadata>` header line, then one `E <queue>:<location>:<message>` line per event; see the [Events API Reference](./api-events-reference.md)); the management API takes JSON bodies whose request and response schemas are defined in protobuf (see [api-reference.md](./api-reference.md)). The events handler stamps each event with a reception timestamp on receipt, from a strictly increasing process clock, so the events of a batch keep their order and never share a stamp (network arrival order between concurrent requests is not guaranteed); decoders can overwrite `@timestamp`.

The events socket runs on the manager's shared HTTP-over-UDS transport (the [UDS HTTP server library](../utils/uds-http-server/README.md)): one request per connection, a listen backlog of the system maximum, two I/O threads independent of CPU count, and a separate pool of `max(2, nproc/4)` handler threads with a bounded queue. Its body cap, connection cap and in-flight byte budget are the `analysisd.server_enriched_events_max_*` settings ([configuration](./configuration.md#engine-api-server)); a request over the body cap gets `413`, and a request the server cannot take right now gets `503` — never a refused connection. Its load and every `413`/`503` it answers are published as the `server.ingest.*` metrics ([Metrics](./README.md#metrics)). On stop it stops accepting and gives admitted requests until 10 s after the stop began (closing the listener counts against that time), then answers the rest `503`; closing the transport and waiting for a handler still running can make the stop itself take longer. The management API socket runs on the same transport, with one handler thread per CPU but one (between 4 and 16) and a 64-request queue (a full queue answers `503 Server busy`); `GET /status` is answered without waiting for those threads, so the readiness check is never delayed by a long import or test run. Its body cap is `analysisd.server_api_payload_max_bytes` (unlimited by default; `413` with a plain-text message above it), and its load is published as the `server.api.*` metrics.

### Orchestrator

The runtime hub. It owns the **routes** table that maps each space to the active security policy and the priority at which events are evaluated, plus the session table used by the tester. When an event arrives the Orchestrator forwards an independent copy to each active policy, so a single incoming event can produce multiple output documents — one per active policy. Routes can be added, replaced or removed at runtime without restarting the engine, which is what makes hot-swapping of synchronized content possible.

### Builder

The Builder turns the declarative content stored in the Engine Content Manager — policies, integrations, decoders, filters, KVDB references — into an executable graph that the Backend can run. It validates field types against the Schema, resolves variables and definitions, and links every helper function used in `check`, `parse` and `normalize` stages. The Engine Content Manager's CRUD service calls it to validate the content it imports or changes; the Orchestrator calls it to build the graph of a route's namespace whenever a route is created, hot-swapped or reloaded, and that graph is what the route runs.

### Backend

The Backend is the runtime that executes the compiled graph for every event. It walks the stages described in [Policy processing](./README.md#policy-processing): pre-filter, decoders (including KVDB lookups), enrichment (Geo and IOC), post-filter, and outputs. The Backend is policy-agnostic — it has no domain knowledge of decoders or outputs; it only knows how to evaluate the graph the Builder produced.

### Engine Content Manager

Local mirror of the content managed in `wazuh-indexer`. It is organized by **space** — Standard (Wazuh-curated) and Custom (user-defined) — exactly mirroring the layout in the indexer. The Engine Content Manager has three responsibilities: **storage** of decoders, filters, KVDBs, integrations and policies on the engine host; **synchronization** with the indexer (CMSync), which periodically compares per-space content hashes and pulls the full content when they differ — see [Synchronization process](./README.md#synchronization-process); and **CRUD**, which validates (with the Builder) and applies the content CMSync imports and the mutations issued through the private content routes of the management API. After a synchronization CMSync asks the Orchestrator to hot-swap the space's route to the new namespace; a change made through the private content routes reaches a route only when that route is reloaded (`POST /_internal/router/route/reload`).

### Schema

The Schema module loads the Wazuh Common Schema document at startup and exposes it to the Builder for build-time field validation and to the Backend for runtime validation of dynamic values. It keeps every document the engine emits type-consistent with the mappings configured in `wazuh-indexer`. When the schema document is missing from the store, the engine starts without it and logs `Engine running without schema, consistency with indexer mappings is not guaranteed`. See [Schema](./README.md#schema).

### KVDB

Per-space key-value databases that decoders and filters consult during processing — for example to map identifiers to canonical names or to merge default values into events. Regular KVDBs are part of the per-space content: they are synchronized along with the rest of the space's assets and rebuilt on the engine when their source changes. See [Key Value Databases (KVDBs)](./README.md#key-value-databases-kvdbs).

### IOC

Indicator-of-Compromise databases used by the IOC enrichment stage to match fields in incoming events against threat intelligence. These databases are **shared across spaces** and are **independent of the regular content sync**: they are kept up to date by a dedicated IOC synchronizer that downloads updates into a temporary database and then atomically swaps it in, so readers never observe a partially-updated database. See [IOC enrichment](./README.md#ioc-enrichment).

### Geo

The Geo module performs GeoIP and ASN lookups using MaxMind MMDB databases. Like the IOC databases, the Geo databases are global rather than per-space; they are refreshed in the background and hot-reloaded without restarting the engine. See [Geo enrichment](./README.md#geo-enrichment).

### Indexer Connector

The Indexer Connector carries the engine's **outbound** processed events (driven by policy outputs) and raw events to `wazuh-indexer`, posting them to the `events` and `raw` buckets of the `analysisd` indexer client. The **inbound** runtime configuration (consumed by the Configuration module) is read through the engine's `analysisd` indexer client.

**Content downloads do not go through it.** Ruleset and IoC content is pulled by the shared **Content Manager** library (`shared_modules/content_manager`), the same library the Vulnerability Detection module uses. Since the engine moved its reads to the `indexer_client` runtime, the library reaches the indexer through the engine's own `analysisd` indexer client, the same one the remote configuration read uses (see [Indexer client](./configuration.md#indexer-client-settings)); the event writes use that same client too (buckets `events` and `raw`), so the engine holds one connection to the indexer. Downloads never use the writes' buckets, so they do not delay events.

### Content Manager (shared library)

See `src/engine/source/cmcontent/README.md` for the engine's half of it: the per-space and per-type topic specs and the sinks that turn downloaded documents into routes and IoC databases.

### Stream Log

Stream Log provides asynchronous, rotating log channels with size-based and time-based rotation, gzip compression and retention by file count and total size. It backs the file outputs that policies can configure, and it is also what the optional event dumper uses to persist raw events for forensic investigation. Hot-path writes never block on disk I/O: a write that finds the channel's queue full is dropped.

### Configuration

The local configuration is loaded once at startup — `analysisd.*` internal options overridable by `WAZUH_*` environment variables, the `<indexer>`, `<cluster>` (cluster and node names stamped on every event) and `<logging>` (log format) sections of the XML `wazuh-manager.conf`, and the indexer credentials from the keystore (see [Engine configuration](./configuration.md#configuration-sources)); every module reads from it. Runtime parameters are also pulled periodically (`analysisd.remote_conf_sync_interval`) from `wazuh-indexer` as **remote configuration**, so operators can tune behaviour without restarting the engine; in this version the only one is `index_raw_events` (the `engine` section of the `.wazuh-settings` index, default `false`), which switches the raw-event indexer on or off. When it is on, every input event is also indexed unprocessed, with its `@timestamp` and `wazuh.event.id`, into the `wazuh-events-raw-v5` index; `POST /_internal/raweventindexer/status` reports the current state. A value the consuming module rejects is discarded and the previous one kept.

---

## Event lifecycle

The diagram below shows the journey of a single event through the engine, with each step labelled by the module that owns it.

```mermaid
sequenceDiagram
    autonumber
    participant Remoted as wazuh-manager-remoted
    participant Server
    participant Orchestrator
    participant Backend
    participant Geo
    participant IOC
    participant KVDB
    participant IC as Indexer Connector
    participant Indexer as wazuh-indexer

    Remoted->>Server: H/E event batch (HTTP over UDS, application/x-wev1)
    Server->>Orchestrator: Forward event
    Orchestrator->>Backend: Fan-out (one copy per active policy)
    Note over Backend: pre-filter → decoders → enrichment → post-filter → outputs
    Backend->>KVDB: Lookups during decoding
    Backend->>Geo: Geo enrichment
    Backend->>IOC: IOC enrichment
    Backend->>IC: Output (processed event)
    IC->>Indexer: Index document
```

The Backend executes the same five stages described in the quick-start's [Data flow](./README.md#data-flow) and [Policy processing](./README.md#policy-processing) sections; this diagram only shows which module is responsible for each step. File outputs follow the same path but reach **Stream Log** instead of (or in addition to) the **Indexer Connector**.

---

## Content lifecycle

Content does not originate in the engine. The single source of truth for decoders, integrations, filters, KVDBs and policies is `wazuh-indexer`; the engine pulls and mirrors it locally. The diagram below shows that flow.

```mermaid
flowchart LR

classDef ExternalClass fill:#3f51b5,color:#fff,stroke-width:2px,rx:6,ry:6
classDef ModuleClass stroke-width:2px,rx:10,ry:10

operator["Operator"]:::ExternalClass
indexer["wazuh-indexer"]:::ExternalClass
ic["Indexer Connector"]:::ModuleClass
cm["Engine Content Manager (CMSync)"]:::ModuleClass
builder["Builder"]:::ModuleClass
orchestrator["Orchestrator"]:::ModuleClass

operator -- "Edits content per space" --> indexer
indexer -- "Hash + content" --> ic
ic --> cm
cm -- "Per-space hash compare<br/>full fetch on change" --> cm
cm -- "New namespace:<br/>hot-swap the space's route" --> orchestrator
orchestrator -- "Build the namespace's policy" --> builder
builder -- "Compiled graph" --> orchestrator
```

CMSync runs every `analysisd.cm_sync_interval` seconds over each tracked space (`standard` and `custom`). For each space it compares the indexer's space hash with the hash of the space's current route; when they differ it downloads the full content of the space, imports it into a new local namespace through the CRUD service, and asks the Orchestrator to hot-swap the space's route to that namespace, then deletes the old one. The Orchestrator builds the new policy graph with the Builder and swaps it in atomically, so events that arrive during the change always see either the previous or the new graph — never a partial one. A disabled policy, or one with no integrations or no root decoder, has its route removed. See [Synchronization process](./README.md#synchronization-process) for the per-space details and [Spaces](./README.md#spaces) for what each space contains.

IOC databases follow a parallel, independent pipeline: every `analysisd.ioc_sync_interval` seconds their own synchronizer compares a hash per IOC type with the indexer's, and for each type that changed — or whose local database is missing or unexpectedly empty — pulls the full set from `wazuh-indexer` into a temporary database and atomically hot-swaps it in. A page of that download that the indexer keeps answering `429` is asked again on the same point in time and cursor with half the IOCs, up to three times in a row with a WARNING each time, before the type is given up. A type that is legitimately empty in the indexer is not downloaded again while its hash stays the same, and a type that fails to synchronize three cycles in a row is logged once as an error. There is no per-space split for IOCs, and they are not part of CMSync.

---

## Notes

- This document covers the structure of the engine and the contracts between its modules. For runtime semantics — stages, helpers, asset structure, examples — read the [quick-start](./README.md). For the API surface, read [api-reference.md](./api-reference.md).
- The diagrams are intentionally simplified. Cross-cutting facilities such as logging, metrics and configuration loading are not drawn but are described in the corresponding module subsection above.
