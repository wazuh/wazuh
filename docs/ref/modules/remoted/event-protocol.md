# Event Protocol Specification

## Overview

The Wazuh Event Protocol version 1 (x-wev1) defines how enriched events are transmitted from remoted to the engine. This protocol ensures that every event carries complete agent metadata for stateless processing.

## Protocol Identifier

- **Name**: Wazuh Event Protocol v1
- **Content-Type**: `application/x-wev1` (classic C dispatcher, `src/remoted/src/secure.c`), or
  `application/x-ndjson` (the HTTPS `remoted_module` ingestion path,
  `src/remoted/remoted_module/src/endpoints/statelessEndpoint.cpp`) — both carry the same `H`/`E`
  wire format described below

## Transport

HTTP POST over Unix socket at `/var/wazuh-manager/queue/sockets/engine-ingest-http.sock` with content-type
`application/x-wev1` (classic C dispatcher) or `application/x-ndjson` (HTTPS `remoted_module`
ingestion path, forwarding to `POST /events/enriched`).

Both remoted paths also send `X-Wazuh-Agent-Id: <agent id>`. It names the agent the batch belongs to
outside the `H` line, and remoted always writes it itself:

- The HTTPS `remoted_module` path sends the canonical id of the agent it authenticated (the token's
  `sub`, e.g. `001`), never a value copied from the agent's request.
- The classic C dispatcher sends the canonical spelling of the key's id (`1` in `client.keys` is sent
  as `001`), and its `H` line carries that same spelling.
- A dispatcher batch whose stored id is not a valid agent id is discarded; warnings are limited to
  one every 90 seconds across dispatcher threads.

The HTTPS path sends one more header it writes itself, `X-Wazuh-Agent-Metadata`: the agent's name and
groups as the manager's own registry holds them, as a compact JSON object
(`{"name":"web-01","groups":["default","dmz"]}`). There the agent writes the `H` line, so the engine
takes `wazuh.agent.name` and `wazuh.agent.groups` from this header instead (see
[Which fields the manager vouches for](#which-fields-the-manager-vouches-for)). The classic C
dispatcher does not send it: it writes the `H` line itself, from the same records.

## Message Format

Batch structure:
```
H <JSON_HEADER><LF>
E <QUEUE>:<LOCATION>:<MESSAGE><LF>
E <QUEUE>:<LOCATION>:<MESSAGE><LF>
```

- `H` = Header line (JSON metadata, once per batch)
- `E` = Event line: one event in the `<queue>:<location>:<message>` format (see
  [Event Line (E)](#event-line-e))
- ` ` = Space character (0x20): the header starts with `H ` and each event starts with `E `.
  Continuation lines use the indentation below; they do not require an `H`/`E` marker. Extra spaces
  after the two-byte marker belong to the JSON whitespace or event payload, not the marker.
- `<LF>` = Line feed (0x0A)

## Header Line (H)

### Format

```
H <JSON_HEADER><LF>
```

### Header JSON Schema

The header is a JSON object with every field under `wazuh`; `wazuh.agent.host.os.type` takes the ECS
`os.type` values (`linux`, `macos`, `unix`, `windows`):

```json
{
  "wazuh": {
    "agent": {
      "id": "string",
      "name": "string",
      "version": "string",
      "groups": ["string"],
      "host": {
        "architecture": "string",
        "hostname": "string",
        "os": {
          "name": "string",
          "version": "string",
          "platform": "string",
          "type": "string"
        }
      }
    },
    "cluster": {
      "name": "string",
      "node": "string"
    }
  }
}
```

### Field Specifications

| Field | Type | Required | Description | Example |
|-------|------|----------|-------------|---------|
| `wazuh.agent.id` | string | **Yes** | Canonical uint32 agent ID, zero-padded only to 3 digits | `"001"` |
| `wazuh.agent.name` | string | No | Agent name | `"web-server-01"` |
| `wazuh.agent.version` | string | No | Wazuh agent version: `v5.0.0` from a 5.x agent; on the legacy path, the 4.x keep-alive's text, with its prefix (`Wazuh v4.14.3`) | `"v5.0.0"` |
| `wazuh.agent.groups` | array[string] | No | Agent groups | `["web", "production"]` |
| `wazuh.agent.host.architecture` | string | No | CPU architecture | `"x86_64"` |
| `wazuh.agent.host.hostname` | string | No | System hostname | `"web-server-01"` |
| `wazuh.agent.host.os.name` | string | No | OS name | `"Ubuntu"` |
| `wazuh.agent.host.os.version` | string | No | OS version | `"22.04"` |
| `wazuh.agent.host.os.platform` | string | No | OS platform | `"ubuntu"` |
| `wazuh.agent.host.os.type` | string | No | ECS OS type | `"linux"` |
| `wazuh.cluster.name` | string | No | Cluster name | `"production"` |
| `wazuh.cluster.node` | string | No | Manager node | `"master-node"` |

### Which fields the manager vouches for

An event's `wazuh.agent.*` fields do not all have the same origin. Use the ones the manager vouches
for to decide which agent, and which group of agents, an event belongs to; treat the others as a
description the endpoint gives of itself.

| Field | 5.x agent (`POST /stateless`) | 4.x agent (legacy channel) |
|-------|-------------------------------|----------------------------|
| `wazuh.agent.id` | **Manager**: must equal the id of the verified token, or the batch is refused | **Manager**: the id of the key that decrypted the message |
| `wazuh.agent.name` | **Manager**: the name in `client.keys`; the header's value is discarded | **Manager**: the name in `client.keys` |
| `wazuh.agent.groups` | **Manager**: the membership in the agent database, the one `/control` and `/download` work from; the header's value is discarded | **Manager**: the membership the manager assigned |
| `wazuh.agent.version` | Agent-reported, from the `H` line | Agent-reported, from the keep-alive |
| `wazuh.agent.host.*` | Agent-reported, from the `H` line | Agent-reported, from the keep-alive |
| `wazuh.cluster.name`, `wazuh.cluster.node` | **Manager**: the engine writes its own node's values over the header's | **Manager**: same |

On `POST /stateless`:

- remoted sends the registry's values beside the batch (`X-Wazuh-Agent-Metadata`) and the engine
  writes them over `wazuh.agent.name` and `wazuh.agent.groups` of the header. The agent still sends
  both fields; they are never used.
- A value the manager cannot state is **left out of the events**, not taken from the header. The
  groups are the membership the node that received the batch holds in memory; a batch never waits
  for the agent database and is never refused for it. They are left out while that node holds no
  membership for the agent: right after remoted starts, on a node the agent's keepalives do not
  reach until it has read the membership once (about a second, in the background), while its agent
  database has no row for the agent yet (a worker that has not synchronized a new enrollment) or
  does not answer, and for a moment after the membership changes. The batch is processed all the
  same. An agent with no group of its own is a member of `default`.
- After a group change the events carry the previous groups until the node learns of it: on a worker
  that is the cluster synchronization (a few seconds), and on a node that receives the agent's
  batches but not its keepalives up to 60 seconds.
- The groups are also left out when the list does not fit the header (4 KiB as JSON), and the name
  as well if it alone does not fit.
- `wazuh.agent.version` and `wazuh.agent.host.*` come from the agent. The manager holds no record of
  its own to compare them with: what it stores for them is what the agent last reported.

### Rules

The engine requires exactly one locally authored `X-Wazuh-Agent-Id`. It must be canonical
(`000`–`999`, or no leading zero through `4294967295`) and equal to the H-line id. It rejects a
missing/repeated/malformed carrier or an ambiguous/mismatched H-line identity with HTTP 400.
On the HTTPS path, remoted verifies the JWT and checks only the literal `H ` prefix and
8 KiB H-line slice limit before forwarding; it does not parse the JSON. H-line identity validation
belongs to the engine, with cache hits reusing validation of the same id and exact header bytes.
The engine does not verify JWTs; it trusts producers that can write to its local socket to supply the authenticated or
server-side identity. See the [ingestion specification](../engine/spec-events.yaml).

- Exactly one header per batch (first line)
- JSON must be compact (no newlines)
- UTF-8 encoding required
- **The identity path must not be repeated.** Within the header, `wazuh`, `wazuh.agent` and
  `wazuh.agent.id` must each appear exactly once, and `wazuh` and `wazuh.agent` must be objects.
  Names are compared after JSON unescaping, so `"wazuh"` and `"\u0077azuh"` are the same name. A header
  that repeats any of those is rejected with `400 Invalid event batch` and the batch is never
  ingested — see [HTTPS events API](https-events-api.md#error-responses). Repeating other fields is
  not rejected, but it is still outside this specification: each field is defined to appear once,
  and which copy survives is not contractual.
- **Only `wazuh.agent` and `wazuh.cluster` reach the events.** The engine merges those two objects into
  every event of the batch and drops any other member of the header, at the root or under `wazuh`,
  without rejecting the batch. A header cannot set a field the manager sets on an event, such as
  `wazuh.protocol.queue` or `wazuh.integration.category`.
- **With `X-Wazuh-Agent-Metadata`, `wazuh.agent.name` and `wazuh.agent.groups` come from it alone.**
  Each member of that JSON object replaces the header's field and a member it lacks removes it. The
  header must appear at most once and be an object whose `name`, if present, is a string and whose
  `groups`, if present, is an array of strings; anything else is answered `400 Invalid event batch`.
  Without it the engine keeps the two fields as the local producer wrote them.
- **`wazuh.agent.id` is a JSON string equal, byte for byte, to the authenticated agent's id** on
  `POST /stateless` (`"001"`, not `"1"` or `1`); anything else is answered `400 Invalid event batch`.
- **No dotted member names that reach `wazuh.*`.** The indexer expands a dotted name into a field
  path, so a root member such as `"wazuh.agent.id"`, or any dotted name inside the root `wazuh`
  object (`"agent.id"`), would index a second value of the identity field. `POST /stateless` answers
  such a header `400 Invalid event batch`; dotted names elsewhere in the header are left alone.

### Example Headers

**Minimal Header** (only required fields):
```
H {"wazuh":{"agent":{"id":"001"}}}
```

**Full Header** (all fields):
```
H {"wazuh":{"agent":{"id":"001","name":"web-server-01","version":"v5.0.0","groups":["web","production"],"host":{"architecture":"x86_64","hostname":"web-server-01","os":{"name":"Ubuntu","version":"22.04","platform":"ubuntu","type":"linux"}}},"cluster":{"name":"production","node":"master-node"}}}
```

## Event Line (E)

Format: `E <EVENT_PAYLOAD><LF>`, where the payload is `<queue>:<location>:<message>`, UTF-8 encoded:

| Part | Description | Example |
|------|-------------|---------|
| `<queue>` | Exactly one byte, `0x01` to `0x7F`, identifying the source queue; it is stored as its numeric value (`1` is `49`) | `1` (log collector), `8` (FIM), `d` (syscollector) |
| `:` | Separator; it must be the second byte of the payload | |
| `<location>` | Where the event came from, not empty; inside it, `:` is escaped as `\|:` and `\|` as `\|\|` | `/var/log/auth.log`, `EventChannel`, `C\|:\app\service.log` for `C:\app\service.log` |
| `:` | Separator: the first `:` that is not escaped ends the location | |
| `<message>` | The event itself, raw text or JSON; it may contain `:` | `sshd[1234]: Accepted publickey for admin` |

The whole payload comes from the sender and neither channel rewrites it: the 5.x agent builds each
event line from its local message queue, which already carries this format, and remoted forwards the
`/stateless` body to the engine byte for byte; the legacy dispatcher posts each 4.x message as it was
decrypted. What remoted adds is the header line on the legacy channel only — on `/stateless` the agent
writes the header too; its `wazuh.agent.id` must equal the authenticated agent's, and its name and
groups are replaced by the manager's (see
[Which fields the manager vouches for](#which-fields-the-manager-vouches-for)).

The engine checks only the header and the batch framing when it accepts a request: it answers `200`
(remoted then answers the agent `202`) before it parses the event lines. A line that is not a valid
`<queue>:<location>:<message>` payload — shorter than 5 bytes, no `:` after the queue byte, a queue
byte outside `0x01`..`0x7F`, no unescaped `:` after the location, or an empty location — is **dropped
later, silently for the sender**: the engine counts it in
[`router.events.malformed`](../engine/README.md#routereventsmalformed) and logs
`Dropped a malformed event: <reason>` (the first one, then at most one line per minute per router
worker). A client that sends a bare JSON or text event (`E {"log":"..."}`) therefore gets `202` for
every batch and loses every event.

**Multi-line payloads are supported and are not escaped.** Events are framed by the `\nE `
delimiter, so a payload containing that sequence would otherwise be read as two events. The sender
therefore indents every *continuation* line (each line after the first within one event) with a
single space, and the receiver strips exactly one leading space from each continuation line to
recover the continuation text. Trailing framing newlines are trimmed before unindenting; a final
unindented payload newline is not preserved. Quotes, tabs and non-ASCII characters are not escaped
by this framing layer.

A three-line payload travels as one event, its second and third lines each indented by one space
(the leading space is protocol framing, not part of the payload):

```
E 1:/var/log/app/error.log:java.lang.IllegalStateException: pool closed
     at com.example.Pool.acquire(Pool.java:88)
     at com.example.Worker.run(Worker.java:31)
```

JSON string values must escape newlines, but pretty-printed JSON may contain raw newlines between
tokens. Both that JSON and plain-text stack traces use the continuation indentation when sent as
a single multi-line event.

The manager applies no per-event size limit of its own on the HTTPS path; what bounds a request
there is the whole body: the transport limit is
[`https.max_body_size`](configuration.md#httpsmax_body_size), 10 MiB by default, and the authentication
limit is [`remoted.auth_max_body_size`](configuration.md#remotedauth_max_body_size), 5 MiB by default.
Both limits apply to the bytes received on the wire. For zstd on `/stateless`, the decoded body is
capped by [`remoted.auth_max_decoded_body_size`](configuration.md#remotedauth_max_decoded_body_size),
32 MiB by default, and charged to the shared
[in-flight byte budget](configuration.md#remotedmax_inflight_bytes) and to the agent's
[share of it](configuration.md#remotedmax_inflight_bytes_per_agent); the decoder also limits its
window to 8 MiB. `/stateless` separately limits
the header JSON to 8 KiB. On the legacy
TCP/UDP channel a single agent message is bounded by the receive buffer, `OS_MAXSTR` (64 KiB).

## Complete Batch Example

### Simple Batch

```
H {"wazuh":{"agent":{"id":"001","name":"web-01","version":"v5.0.0","groups":["web"],"host":{"os":{"type":"linux"}}}}}
E 1:/var/log/auth.log:Jan  5 10:00:00 web-01 sshd[1234]: Connection from 192.168.1.100 port 54321
E 1:/var/log/auth.log:Jan  5 10:00:01 web-01 sshd[1234]: Accepted publickey for admin from 192.168.1.100
```

### Full Batch

```http
POST /events/enriched HTTP/1.1
Host: localhost
Content-Type: application/x-wev1
X-Wazuh-Agent-Id: 001
Content-Length: 665
User-Agent: wazuh-manager-remoted/1.0
Connection: keep-alive

H {"wazuh":{"agent":{"id":"001","name":"web-server-01","version":"Wazuh v4.14.3","groups":["web","production"],"host":{"architecture":"x86_64","hostname":"web-server-01","os":{"name":"Ubuntu","version":"22.04","platform":"ubuntu","type":"linux"}}},"cluster":{"name":"production","node":"master-node"}}}
E 1:/var/log/auth.log:Jan  5 10:00:00 web-server-01 sshd[1234]: Connection from 192.168.1.100 port 54321
E 1:/var/log/auth.log:Jan  5 10:00:01 web-server-01 sshd[1234]: Accepted publickey for admin from 192.168.1.100
E 1:/var/log/auth.log:Jan  5 10:00:02 web-server-01 sudo: admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/systemctl restart nginx
```

## Parsing

Read the first line as the header: it must begin with `H ` and the rest of the line is the JSON.
Then split the remainder on the `\nE ` delimiter rather than on bare newlines, take the payload
after the leading `E `, and unindent continuation lines by removing one leading space from each.
Trailing newlines are trimmed from each event; blank lines between events are skipped. Finally split
each payload into its queue byte, its location (up to the first `:` that is not escaped, with `|:`
unescaped to `:` and `||` to `|`, from left to right) and its message.

## Engine Responses

- `200`: the header and the framing were parsed and the events queued for processing; an event line
  that is not a valid `<queue>:<location>:<message>` payload is dropped afterwards (see
  [Event Line (E)](#event-line-e)).
- `400`: the identity carrier is missing, repeated or noncanonical; the H-line identity is missing,
  ambiguous, mismatched or has a dotted alias; another dotted member name of the H line would expand
  into `wazuh.*`; or the H/E batch is malformed. The response is
  `{"error": "<validation message>", "code": 400}`. Identity failures are rejected before any event
  is enqueued and increment `agent.cache.rejected.identity`. Identity warnings (`[API::Event] Identity
  rejected`) are throttled to one per 90 seconds; parse warnings (`[API::Event] Failed to parse request`)
  to one per minute, with the count of requests rejected since the previous line.
- `500`: internal error in the engine.

The engine's event server sets no request-size limit of its own. On the HTTPS path, remoted maps these
answers onto what the agent receives (see [HTTPS Agent API](https-events-api.md#error-responses));
the legacy dispatcher does not retry a failed batch. For an engine `400`, remoted preserves the
HTTP status but replaces the body with `{"error":"Invalid event batch","code":400}`.

## Security

Unix socket transport (no network exposure). The engine sets the socket to mode `0660` after binding
it, so only its owner and the `wazuh-manager` group can post events.

## References

- [Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/)
- [Stateless Metadata](stateless-metadata.md)
- [Remoted Architecture](architecture.md)
- [RFC 7230: HTTP/1.1 Message Syntax](https://tools.ietf.org/html/rfc7230)
