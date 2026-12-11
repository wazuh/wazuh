# API Events Reference

This page documents the Wazuh Engine events ingestion API.

- OpenAPI source: [`spec-events.yaml`](spec-events.yaml); the book also publishes a ReDoc viewer of it beside this page, `api-events-redoc.html`, for the interactive reference

Use this contract to ingest enriched security events into the engine through the
local ingestion socket, `/var/wazuh-manager/queue/sockets/engine-ingest-http.sock`
(`analysisd.server_enriched_events_socket`), with `POST /events/enriched`. The socket exists only while
`analysisd.server_enable_event_processing` is `true` (the default).

Every request must supply exactly one `X-Wazuh-Agent-Id` header naming the same canonical agent ID
as the H line. Missing or invalid identity context, ambiguous identity members, dotted identity
aliases, and malformed batch framing or H line return HTTP `400`. Identity failures are rejected before any
event is enqueued. Unavailable internal services return HTTP `500`. See the
[events specification](spec-events.yaml) for the complete request and error contract.

A producer that relays a header written by the agent can add one `X-Wazuh-Agent-Metadata` header, a
JSON object with the `name` and `groups` its own registry holds for the agent. The events then take
`wazuh.agent.name` and `wazuh.agent.groups` from it and never from the H line; a member it leaves out
is removed. A repeated or malformed one returns HTTP `400`.

Admission rejected because of capacity or shutdown returns HTTP `503` before any event is enqueued.
A response backstop that expires while the handler is pending returns HTTP `504`; a handler that drops
its responder without answering returns `503`. These two failures may happen after work has started,
so retrying the batch may duplicate events. Both use a JSON body with an `error` string and a `code`
integer; the specification includes representative messages from the engine and its HTTP transport.

A request is answered 200 once its batch is split and queued: the identity, the header line and the batch framing are
checked synchronously (400 on failure; the engine logs the first rejected batch as the WARNING
`[API::Event] Failed to parse request {"agent_id":"<id>"}: '<reason>'`, then at most one line per minute that also reports how many
requests it rejected since its previous report), but each event line is parsed later by a router worker, so a malformed
event is dropped while the request still succeeds. Each dropped line is counted in the `router.events.malformed`
metric; each router worker logs the first one as the WARNING `Dropped a malformed event: <reason>`, then at most one
line per minute that also reports how many it dropped since its previous report. A line whose queue byte is
outside `0x01`..`0x7F` is malformed: `0x00` is no queue (`/logtest` refuses queue `0` too), and the indexer maps
`wazuh.protocol.queue` as a signed byte, so it would refuse a value above `0x7F`. An event that does not fit in the
event queue (`analysisd.event_queue_size`, `analysisd.event_queue_max_bytes`) is dropped; the request still
succeeds.

The header must hold `wazuh.agent.id` as a non-empty string of digits, and no dotted member name may reach
`wazuh.*` (for example a root member `"wazuh.agent.id"`); either failure is a 400.

Three limits apply to a batch:

- A batch with more than `analysisd.server_enriched_events_max_events_per_batch` event lines (65536 by default)
  is answered `413` and none of its events is queued: the producer splits the batch and sends it again, as for
  a body over the byte cap. The body is JSON with an `error` string and `code` 413, and the engine logs
  `[API::Event] Refused a batch ...` as a WARNING, at most once per minute.
- An event larger than `analysisd.server_enriched_events_max_event_bytes` (1 MiB by default) is dropped and
  counted in `server.events.oversized`; the rest of the batch is queued and the request is answered `200`. The
  engine logs `[API::Event] Dropped <n> event(s) of a batch ...` as a WARNING, at most once per minute.
- An `E ` line without an event is skipped: it is not queued and not counted.

Of the header line, only the objects `wazuh.agent` and `wazuh.cluster` are merged into the events. Any other
member is dropped and counted in `agent.cache.dropped.members`; the batch is processed.

On a manager the router overwrites `wazuh.cluster.name` and `wazuh.cluster.node` in every event with the receiving
node's `cluster.name` and `cluster.node_name`, whatever the batch header carries.

Each event receives a reception timestamp when it is queued, taken from a process-wide clock (nanoseconds since the
epoch, strictly increasing within one engine process): the events of a batch keep their order and two events never share a stamp in that process. The router
worker formats that stamp into `@timestamp` (UTC, nine fractional digits) before policy processing, and decoders can
overwrite it. Only the order in which stamps are assigned is guaranteed, not the network arrival order of concurrent
requests.

If the wall clock steps backwards by Δ (an NTP correction, or a start with the clock ahead), the reception stamps do not go back with it: every event gets the last stamp plus one nanosecond until the wall clock catches up, so for up to Δ of real time the stamps run ahead of the wall clock and a dashboard time window may not show those events until then. Ordering and uniqueness are kept on purpose over wall-clock fidelity; a restart or another cluster node starts its own sequence.

The engine emits reception timestamps with nine fractional digits, but indices mapped as `date` retain only millisecond precision for indexing and sorting, so events within the same millisecond can still tie there. The wazuh-indexer data stream templates map `@timestamp` as `date_nanos`; a backing index created from an older template keeps `date` until the data stream rolls over. The range of dates a `date_nanos` field can hold, and where the engine checks it, are described in [Date range of `date_nanos` fields](README.md#date-range-of-date_nanos-fields).
