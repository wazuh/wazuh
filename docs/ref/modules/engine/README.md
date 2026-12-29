# Engine

>[!NOTE]
> This documentation uses the term “engine” to refer to the decoding and enrichment engine;
> this is the `wazuh-manager-analysisd` daemon.

>[!IMPORTANT]
> The engine (`src/engine/`, including the standalone bundle, the `wazuh-internal-tools` package and the
> `engine-suite`/`engine-metrics` tools) is licensed under the GNU Affero General Public License, version 3 or
> (at your option) any later version — see `src/engine/COPYING-engine` and `src/engine/LICENSE-engine`. The shared
> libraries it links with the rest of the manager (`src/shared_modules/utils`, `manager_config`, `keystore`,
> `common`, `indexer_client`, `content_manager` and the `http-request` submodule) are dual-licensed
> `GPL-2.0-only OR AGPL-3.0-or-later`; the rest of the manager is GPLv2.

## Introduction
The engine is responsible for transforming raw data into standardized schema documents, enriching it with threat
intelligence, and forwarding it to its destinations (`wazuh-indexer`, or a local file).

## Event ingestion identity

`POST /events/enriched` on `engine-ingest-http.sock` requires exactly one canonical
`X-Wazuh-Agent-Id`, supplied by the local producer. The H-line `/wazuh/agent/id` must be a string
with that value, and every member along its path must occur exactly once. Literal `wazuh.agent`
and `wazuh.agent.id` members at the root, and `agent.id` under `wazuh`, are rejected after name
decoding, regardless of their values: these dotted names resolve to the same indexed identity path.
Names with trailing dots along this path (including `wazuh.`, `agent.`, `id.` and dotted aliases
with trailing dots) are rejected as well. So is any other dotted member name the indexer would
expand into `wazuh.*`: a root member whose first segment is `wazuh` (`wazuh.cluster.name`) and any
dotted name inside the root `wazuh` object, at any depth. Dotted names elsewhere remain accepted.
Violations return 400 before enqueueing. The cache validates once per distinct (id, exact header bytes) pair.

A producer may also send one `X-Wazuh-Agent-Metadata` header: a JSON object with the agent's `name` and
`groups` as its own registry holds them. `wazuh.agent.name` and `wazuh.agent.groups` of the events are then
that object's members, and a member it lacks is removed, whatever the H line states. remoted sends it for
every batch a 5.x agent posts, so those two fields are the manager's; `wazuh.agent.version` and
`wazuh.agent.host.*` remain as the agent reported them. See
[which fields the manager vouches for](../remoted/event-protocol.md#which-fields-the-manager-vouches-for).

Of an accepted H line, only the objects `wazuh.agent` and `wazuh.cluster` reach the events, whole. Every other
member of the root or of `wazuh` is dropped (as is a `wazuh.cluster` that is not an object), counted in
`agent.cache.dropped.members` and reported in a warning at most once every 90 seconds; the batch is processed.
A header can therefore not set the fields the engine sets on an event, such as `wazuh.protocol.queue` or
`wazuh.integration.category`.

The socket is `0660 wazuh-manager`; the engine performs no peer-credential or JWT verification.
Processes allowed to write to it are trusted to author the carrier from authenticated or server-side
identity. External local writers must add the header; the H line is never an identity fallback.
The agent-facing HTTPS protocol is unchanged: remoted verifies the JWT and writes the carrier.
The tester's separate `agent_metadata` path does not enforce this ingestion contract.
See the [events specification](spec-events.yaml) for canonical ids, error cases and both content types.

## Data flow

Events are received from `wazuh-manager-remoted`, which is responsible for receiving events from the agents, and
from the vulnerability scanner of `wazuh-manager-modulesd`, both over the engine's ingest socket
`/var/wazuh-manager/queue/sockets/engine-ingest-http.sock` (`POST /events/enriched`).
The data flow begins when an event enters the orchestrator and continues until it is processed by the security policy.
The API parser assigns each event a reception timestamp before enqueueing it; the router worker formats that timestamp into `@timestamp` and generates `wazuh.event.id` before policy processing.
Below is a high-level flowchart illustrating this process.



```mermaid
flowchart LR

classDef EventBoxClass font-size: 15px,stroke-width:2px, color:#fff, fill:#3f51b5

%% Router Table
subgraph routeA["Standard Space"]
 direction LR
 policyA("Security Policy")
end

subgraph routeB["Custom Space"]
 direction LR
 policyB("Security Policy")
end


%% Orchestrator
subgraph orchestrator["Orchestrator (Simplified)"]
  direction LR
  %% Router Table

  routeSelector("Event</br>forwarder")
  routeA
  routeB
end


%% Routes
eventA@{ shape: doc, label: "Incoming</br>event" }
eventA:::EventBoxClass
eventA-->routeSelector
routeSelector-.->policyA & policyB



```

To understand how the engine is structured, it is important to identify the key components involved in this process.

The **orchestrator** is the central runtime component that manages active security policies. When a new event arrives,
the orchestrator forwards an independent copy of it to each active policy for processing. Because each policy receives
its own copy of the raw event, a single incoming event can produce multiple output documents — one per active policy.

Wazuh ships with a built-in **standard** policy that covers all supported log sources and integrations. Users can
additionally define a **custom** policy to extend or adapt the processing pipeline for their specific needs.

Each event travels through the following ordered stages inside a policy:

1. **Pre-filter** *(optional)*: Evaluated before decoding. If configured, events that do not satisfy the filter
   conditions are discarded immediately, avoiding unnecessary decoding work. If no pre-filter is configured,
   all events proceed to the decoding stage unconditionally.
2. **Decoders**: Normalize and extract fields from the raw event, mapping them to the [Wazuh Common Schema](../../glossary.md).
   This stage is mandatory — every event must traverse the decoder tree.
3. **Enrichment** *(optional)*: Plugins that augment the normalized event with additional context after decoding.
   Built-in plugins include GeoIP geolocation and Indicator of Compromise (IOC) matching, applied in the order of
   the policy's `enrichments` list; with an empty list the normalized event is passed directly to the next stage.
4. **Post-filter** *(optional)*: Evaluated after enrichment (or after decoding if enrichment is disabled).
   If configured, events that do not satisfy the filter conditions are discarded before reaching the outputs.
   If no post-filter is configured, all events are forwarded unconditionally.
5. **Outputs**: Send the final processed events to their configured destinations: `wazuh-indexer` or a local file.


### Event format

The following examples illustrate how the Engine transforms a raw log into a fully structured and enriched event.
The raw log is collected by the agent and forwarded to `wazuh-manager-remoted`, which adds the agent and cluster
metadata; on a manager the engine then overwrites `wazuh.cluster.name` and `wazuh.cluster.node` with the `name` and
`node_name` of its own `<cluster>` section.
The Engine then decodes, normalizes, and enriches it into the final schema-conformant JSON document.

Event collected on agent:

```log
{"version":"1.100000","account_id":"123456789023","region":"us-east-1","vpc_id":"vpc-0000000","query_timestamp":"2025-12-11T22:22:22Z","query_name":"amazonlinux-2-repos-us-east-1.s3.dualstack.us-east-1.amazonaws.com.","query_type":"AAAA","query_class":"IN","rcode":"NOERROR","answers":[{"Rdata":"s3-r-w.dualstack.us-east-1.amazonaws.com.","Type":"CNAME","Class":"IN"},{"Rdata":"2a02:cf40:add:4444:9191:a9a9:aaaa:cccc","Type":"AAAA","Class":"IN"}],"srcaddr":"8.8.8.8","srcport":"8010","transport":"UDP","srcids":{}}
```

Input event example:
```json
{
  "wazuh": {
    "protocol": {
      "queue": 49,
      "location": "/var/ossec/logs/active-responses.log"
    },
    "agent": {
      "host": {
        "os": {
          "name": "Rocky Linux",
          "version": "8.10",
          "platform": "rocky",
          "type": "linux"
        },
        "architecture": "x86_64",
        "hostname": "wazuh-agent-50-rocky8"
      },
      "id": "002",
      "name": "wazuh-agent-50-rocky8",
      "version": "v5.0.0",
      "groups": [
        "default"
      ]
    },
    "cluster": {
      "name": "wazuh",
      "node": "node01"
    }
  },
  "event": {
    "original": "{\"version\":\"1.100000\",\"account_id\":\"123456789023\",\"region\":\"us-east-1\",\"vpc_id\":\"vpc-0000000\",\"query_timestamp\":\"2025-12-11T22:22:22Z\",\"query_name\":\"amazonlinux-2-repos-us-east-1.s3.dualstack.us-east-1.amazonaws.com.\",\"query_type\":\"AAAA\",\"query_class\":\"IN\",\"rcode\":\"NOERROR\",\"answers\":[{\"Rdata\":\"s3-r-w.dualstack.us-east-1.amazonaws.com.\",\"Type\":\"CNAME\",\"Class\":\"IN\"},{\"Rdata\":\"2a02:cf40:add:4444:9191:a9a9:aaaa:cccc\",\"Type\":\"AAAA\",\"Class\":\"IN\"}],\"srcaddr\":\"8.8.8.8\",\"srcport\":\"8010\",\"transport\":\"UDP\",\"srcids\":{}}"
  }
}

```

Processed event (the router adds `@timestamp` and `wazuh.event.id`, a random UUID that every output of the event
carries, and the same id is written to the raw-event copy when raw indexing is enabled):
```json
{
  "wazuh": {
    "protocol": {
      "queue": 49,
      "location": "/var/ossec/logs/active-responses.log"
    },
    "agent": {
      "host": {
        "os": {
          "name": "Rocky Linux",
          "version": "8.10",
          "platform": "rocky",
          "type": "linux"
        },
        "architecture": "x86_64",
        "hostname": "wazuh-agent-50-rocky8"
      },
      "id": "002",
      "name": "wazuh-agent-50-rocky8",
      "version": "v5.0.0",
      "groups": [
        "default"
      ]
    },
    "cluster": {
      "name": "wazuh",
      "node": "node01"
    },
    "event": {
      "id": "0b9d5e4c-7f3a-4c1e-9a52-3e8f6d2b1a47"
    },
    "integration": {
      "category": "cloud-services",
      "name": "aws",
      "decoders": [
        "decoder/core-wazuh-message/0",
        "decoder/aws-route53-resolver-logs/0"
      ]
    },
    "space": {
      "name": "standard"
    },
    "threat": {
      "enrichments": [
        {
          "indicator": {
            "confidence": "100",
            "feed": {
              "name": "dyingbreeds_"
            },
            "first_seen": "2026-01-13T00:35:01.000Z",
            "id": "1718594",
            "last_seen": "2026-01-13T00:35:01.000Z",
            "name": "8.8.8.8:8010",
            "provider": "threat-fox",
            "software": {
              "alias": [
                "Unknown malware"
              ],
              "name": "unknown",
              "type": "botnet_cc"
            },
            "tags": [
              "AS55990",
              "Botnet",
              "byob",
              "C2",
              "censys"
            ],
            "type": "connection"
          },
          "matched": {
            "field": "source.ip, source.port"
          }
        }
      ]
    }
  },
  "event": {
    "original": "{\"version\":\"1.100000\",\"account_id\":\"123456789023\",\"region\":\"us-east-1\",\"vpc_id\":\"vpc-0000000\",\"query_timestamp\":\"2025-12-11T22:22:22Z\",\"query_name\":\"amazonlinux-2-repos-us-east-1.s3.dualstack.us-east-1.amazonaws.com.\",\"query_type\":\"AAAA\",\"query_class\":\"IN\",\"rcode\":\"NOERROR\",\"answers\":[{\"Rdata\":\"s3-r-w.dualstack.us-east-1.amazonaws.com.\",\"Type\":\"CNAME\",\"Class\":\"IN\"},{\"Rdata\":\"2a02:cf40:add:4444:9191:a9a9:aaaa:cccc\",\"Type\":\"AAAA\",\"Class\":\"IN\"}],\"srcaddr\":\"8.8.8.8\",\"srcport\":\"8010\",\"transport\":\"UDP\",\"srcids\":{}}",
    "kind": "event",
    "action": "dns-query",
    "category": [
      "network"
    ],
    "start": "2021-12-11T22:46:26.000Z",
    "type": [
      "protocol"
    ],
    "outcome": "success"
  },
  "@timestamp": "2026-04-14T19:29:51.105000000Z",
  "cloud": {
    "provider": "aws",
    "account": {
      "id": "123456789023"
    },
    "region": "us-east-1"
  },
  "dns": {
    "question": {
      "name": "amazonlinux-2-repos-us-east-1.s3.dualstack.us-east-1.amazonaws.com.",
      "class": "IN",
      "type": "AAAA"
    },
    "response_code": "NOERROR",
    "answers": [
      {
        "data": "s3-r-w.dualstack.us-east-1.amazonaws.com.",
        "type": "CNAME",
        "class": "IN"
      },
      {
        "data": "2a02:cf40:add:4444:9191:a9a9:aaaa:cccc",
        "type": "AAAA",
        "class": "IN"
      }
    ]
  },
  "network": {
    "transport": "udp",
    "protocol": "dns",
    "type": "IPv4"
  },
  "source": {
    "address": "8.8.8.8",
    "ip": "8.8.8.8",
    "port": 8010,
    "as": {
      "number": 15169,
      "organization": {
        "name": "Google LLC"
      }
    },
    "geo": {
      "continent_code": "NA",
      "continent_name": "North America",
      "country_iso_code": "US",
      "country_name": "United States",
      "location": {
        "lat": 37.751,
        "lon": -97.822
      },
      "timezone": "America/Chicago"
    }
  },
  "related": {
    "ip": [
      "8.8.8.8"
    ],
    "hosts": [
      "amazonlinux-2-repos-us-east-1.s3.dualstack.us-east-1.amazonaws.com."
    ]
  }
}

```

> [!NOTE]
> This output needs the standard policy's `aws` integration to be **enabled**. Most standard integrations,
> `aws` among them, ship disabled, and the policy build skips a disabled integration's decoders, so with the
> shipped content the same input (for example sent through `/logtest`) comes out unclassified. Enable the
> integration in the Wazuh dashboard first; see
> [Enable the integration's ruleset first](../integrations/README.md#enable-the-integrations-ruleset-first).

### Policy processing

The policy is the operational graph applied to each event. It defines an ordered pipeline of stages:
pre-filtering, decoding, enrichment, post-filtering, and output delivery. Not all stages are mandatory:
pre-filter, enrichment, and post-filter are **optional** and may be omitted or disabled depending on
the policy configuration. The following diagram shows the full pipeline when all stages are active;
optional stages are highlighted in yellow.


```mermaid
---
title: Security policy dataflow
---
flowchart LR

classDef EventBoxClass fill:#ffffff,stroke:#666666,stroke-width:2px,color:#d9534f
classDef ProcessBoxClass fill:#ffffff,stroke:#5b9bd5,stroke-width:2px,color:#2f6db3
classDef DecisionBoxClass fill:#ffffff,stroke:#e6a23c,stroke-width:2px,color:#c77d00
classDef DiscardBoxClass fill:#ffffff,stroke:#d9534f,stroke-width:2px,color:#d9534f
classDef MergeClass fill:#ffffff,stroke:#999999,stroke-width:1px,color:#666666
classDef TreeBoxClass stroke:#5b9bd5,stroke-width:2px,fill:#ffffff,color:#2f6db3
classDef OptionalProcessClass fill:#fffbe6,stroke:#5b9bd5,stroke-width:2px,color:#2f6db3
classDef OptionalDecisionClass fill:#fffbe6,stroke:#e6a23c,stroke-width:2px,color:#c77d00

rawEvent((Raw<br/>event)):::EventBoxClass
preFilter{"Pre-filter<br/>(optional)"}:::OptionalDecisionClass
discardPre((Discarded)):::DiscardBoxClass

subgraph decoTree["Decoders tree"]
  direction TB

  deco01["Root decoder"]:::ProcessBoxClass
  deco02["Decoder A"]:::ProcessBoxClass
  deco03["Decoder B"]:::ProcessBoxClass
  deco04["Decoder C"]:::ProcessBoxClass
  deco05["Decoder A.1"]:::ProcessBoxClass
  deco06["Decoder B.1"]:::ProcessBoxClass
  deco07["Decoder B.2"]:::ProcessBoxClass
  deco08["Decoder C.1"]:::ProcessBoxClass
  decoOut(( )):::MergeClass

  deco01 --> deco02 & deco03 & deco04
  deco02 --> deco05
  deco03 --> deco06 & deco07
  deco04 --> deco08

  deco05 --> decoOut
  deco06 --> decoOut
  deco07 --> decoOut
  deco08 --> decoOut
end

normalizedEvent((Normalized<br/>event)):::EventBoxClass
enrichment["Enrichment<br/>IOCs + Geo<br/>(optional)"]:::OptionalProcessClass
postFilter{"Post-filter<br/>(optional)"}:::OptionalDecisionClass
discardPost((Discarded)):::DiscardBoxClass
outputs["Outputs"]:::ProcessBoxClass

decoTree:::TreeBoxClass

rawEvent --> preFilter
preFilter -->|accept| deco01
preFilter -->|discard| discardPre

decoOut --> normalizedEvent
normalizedEvent --> enrichment --> postFilter
postFilter -->|pass| outputs
postFilter -->|discard| discardPost
```

Wazuh ships with a predefined **standard** policy, synchronized from `wazuh-indexer`, that covers all supported log
sources: it holds the decoders of every Wazuh-supported integration (most of them ship disabled, see the note under
[Event format](#event-format)) and the list of enrichments to apply. Outputs are not part of the policy: they come
from the manager's local output files (see [Output process](#output-process)).

Each log source has its own format and transport specifics. The standard policy encapsulates those details,
allowing users to focus on their own integrations and rules without dealing with the underlying log transport
mechanics for each source. Optional stages such as pre-filters, enrichment, and post-filters can be enabled
or disabled per policy depending on the use case.


### Decoding process
The decoding process converts the unstructured or semi-structured raw event received by the engine into a
schema-based JSON document aligned with the Wazuh Common Schema.

All events enter the decoder stage through the **root decoder**, which acts as the entry point of the decoder
tree. The root decoder evaluates the event and, upon matching, passes it down to the appropriate child decoders
for progressively more specialized processing. Each decoder in the tree applies its own field mappings and
transformations; if an event does not match a decoder's conditions, the next sibling decoder at the same level
is tried instead. This continues until no further applicable decoder is found.

A closer examination of the predefined decoders reveals the following structure:


```mermaid
---
title: Decoder tree
---
flowchart TD

%% Style
classDef AssetSuccessClass fill:#2196f3,stroke-width:2px,fill-opacity:0.8
classDef AssetFailClass fill:#f50057,stroke-width:2px,fill-opacity:0.8
classDef AssetNotExecutedClass fill:#90a4ae,stroke-width:2px,fill-opacity:0.8


%% First Level
decoderR("root decoder"):::AssetSuccessClass
decoderR --x decoder1
decoderR --> decoder2 --> decoder21
decoderR -.-> decoder3 -.-> decoder31

decoder1("decoder 1"):::AssetFailClass
decoder2("decoder 2"):::AssetSuccessClass

decoder1 -.-> decoder11 & decoder12
decoder2 -.-> decoder22

decoder11("decoder 1-1"):::AssetNotExecutedClass
decoder12("decoder 1-2"):::AssetNotExecutedClass
decoder21("decoder 2-1"):::AssetSuccessClass
decoder22("decoder 2-2"):::AssetNotExecutedClass
decoder3("decoder 3"):::AssetNotExecutedClass
decoder31("decoder 3-1"):::AssetNotExecutedClass
linkStyle 0 stroke:#f50057,stroke-width:2px



```

When a decoder evaluates an event, it checks whether the event satisfies its match conditions. If the conditions
are not met, the event is passed to the next sibling decoder in the same hierarchy. This continues until a
decoder accepts the event or no more sibling decoders remain at that level — in which case the event is
considered fully decoded by that branch.

Once a decoder accepts an event, it applies its transformations: normalizing fields, extracting values, or
mapping data to schema fields. The transformed event is then forwarded to that decoder's child decoders for
additional, more specialized processing. Each child decoder follows the same evaluation logic, making the
overall process both hierarchical and iterative.

This tree-based evaluation ensures that events are efficiently routed to the most specific applicable decoder
based on their structure and content, without requiring explicit routing rules.


### Security enrichment process

The security enrichment process is divided into two consecutive stages in the policy pipeline:

1. **Pre-enrichment**
2. **Enrichment**

The pre-enrichment stage performs preliminary event adjustments and filtering before the enrichment stage is executed. After that, the enrichment stage applies the enrichments configured in the policy, such as geo/ASN or IOC enrichments.

This section focuses exclusively on these two stages.

```mermaid
flowchart LR

classDef phase fill:#3f51b5,stroke-width:2px,color:#fff
classDef data fill:#f5f5f5,stroke-width:1px
classDef enrich fill:#2196f3,stroke-width:2px,color:#fff

event["Event after previous processing stages"]:::data
pre["Pre-enrichment"]:::phase
enrichStage["Enrichment"]:::phase
done["Event continues in pipeline"]:::enrich

event --> pre --> enrichStage --> done
```

#### Pre-enrichment

The pre-enrichment stage prepares the event before the configured enrichments are evaluated.

Its purpose is to apply preliminary event adjustments and enforce filtering decisions that must be resolved before enrichment begins. In practice, this stage is responsible for preparing the event context and ensuring that events that should not continue do not reach the enrichment stage.

In the current implementation, the pre-enrichment stage includes:

- **Space enrichment**
- **Discarded events filter**
- **Cleanup of decoder temporary variables**

```mermaid
flowchart TD

classDef stage fill:#3f51b5,stroke-width:2px,color:#fff
classDef op fill:#eeeeee,stroke-width:1px
classDef fail fill:#f44336,stroke-width:2px,color:#fff
classDef ok fill:#2196f3,stroke-width:2px,color:#fff

pre["Pre-enrichment"]:::stage
space["Space enrichment"]:::op
discard["Discarded events filter"]:::op
cleanup["Cleanup decoder temporary variables"]:::op
success["Continue to enrichment stage"]:::ok
discarded["Discarded event"]:::fail

pre --> space --> discard --> cleanup --> success
discard -->|discarded| discarded
```

##### Space enrichment

The first pre-enrichment operation maps the policy space into the event.

Its purpose is to annotate the event with the space from which the policy is being executed. This allows the event to carry the policy space context as part of its own data before enrichment is applied.

Conceptually:

```json
{
  "wazuh": {
    "space": {
      "name": "standard|custom"
    }
  }
}
```

##### Discarded events filter

The discarded events filter evaluates whether discarded events should continue in the pipeline.

This behavior depends on the policy configuration:

- If discarded events indexing is enabled, the event continues even if it was marked as discarded.
- If discarded events indexing is disabled and the event is marked as discarded, the event is rejected and the pipeline stops.
- Otherwise, the event continues normally.

This makes the discarded-events decision part of pre-enrichment, before any configured enrichment is evaluated.

> [!NOTE]
> See the [helper functions reference](ref-helper-functions.md#discard_event) for the condition used to determine whether discarded events should continue in the pipeline.

```mermaid
flowchart TD

classDef cond fill:#eeeeee,stroke-width:1px
classDef yes fill:#2196f3,stroke-width:2px,color:#fff
classDef no fill:#f44336,stroke-width:2px,color:#fff

start["Discarded events filter"]:::cond
cfg["Discarded events indexing enabled?"]:::cond
discarded["Event marked as discarded?"]:::cond
pass1["Continue"]:::yes
pass2["Continue"]:::yes
drop["Discarded event"]:::no

start --> cfg
cfg -->|yes| pass1
cfg -->|no| discarded
discarded -->|no| pass2
discarded -->|yes| drop
```

##### Cleanup of decoder temporary variables

Decoders can only map fields that belong to the **Wazuh Common Schema (WCS)** or to **temporary variables**.
Temporary variables are fields whose names start with `_` (e.g., `_raw_message`, `_parsed_ts`). They provide
a scratch space that decoders can write to and read from as an event travels through the decoder tree, enabling
intermediate values to be shared across decoders during processing.

Once the decoding stage is complete, temporary variables have served their purpose and are removed at the end of
pre-enrichment: every root key of the event whose name starts with `_` is deleted. The cleanup is controlled by the
policy's `cleanup_decoder_variables` flag, which defaults to `true`; with `false` the step is skipped and the
temporary variables reach the enrichment and output stages.

After cleanup, every field present in the event belongs to the WCS. This invariant is what allows the event to be
correctly indexed in the Wazuh Indexer, since only schema-conformant fields are accepted.

#### Enrichment

After pre-enrichment, the event enters the enrichment stage.

The enrichments to be applied are defined in the policy document as an array. Each configured enrichment is evaluated in sequence as part of the event processing flow.

Typical enrichments include:

- **Geo enrichment**
- **IOC enrichment**

Unlike pre-enrichment, the enrichment stage does not decide whether the event should continue in the pipeline. Its purpose is to add context to the event when applicable.

```mermaid
flowchart LR

classDef stage fill:#3f51b5,stroke-width:2px,color:#fff
classDef plugin fill:#eeeeee,stroke-width:1px
classDef out fill:#2196f3,stroke-width:2px,color:#fff

enrichment["Enrichment stage"]:::stage
geo["Geo enrichment"]:::plugin
ioc["IOC enrichment"]:::plugin
next["Continue to next pipeline stage"]:::out

enrichment --> geo --> ioc --> next
```

##### Enrichment source definitions generated during installation

During installation, the Engine generates enrichment source definition files for both **geo/ASN** and **IOC** enrichment.

These files define which event fields will be observed at runtime to decide whether enrichment should be applied. They are generated automatically based on predefined rules that indicate which fields from the **Wazuh Common Schema (WCS)** should be observed for each type of enrichment.

This means the set of fields inspected by enrichment is not decided dynamically for every event. Instead, it is determined beforehand through these generated definitions, which ensures a controlled and consistent enrichment process.

```mermaid
flowchart TD

classDef src fill:#eeeeee,stroke-width:1px
classDef proc fill:#3f51b5,stroke-width:2px,color:#fff
classDef out fill:#2196f3,stroke-width:2px,color:#fff

wcs["Wazuh Common Schema (WCS)"]:::src
rules["Predefined enrichment rules"]:::src
install["Installation process"]:::proc
geoDef["Generated geo/ASN observed-fields file"]:::out
iocDef["Generated IOC observed-fields file"]:::out

wcs --> install
rules --> install
install --> geoDef
install --> iocDef
```

##### Geo enrichment

Geo enrichment evaluates the event fields defined for geo/ASN observation and, when applicable, adds location and autonomous system context to the event.

The fields observed for this enrichment are determined from the generated geo enrichment definitions based on the WCS. These typically include fields that may contain IP addresses relevant for enrichment.

When a valid source value is found, geo enrichment may add information such as:

- geographic location data
- country or city data
- ASN number
- ASN organization

Conceptually:

```json
{
  "source": {
    "ip": "8.8.8.8",
    "geo": {
      "country_name": "United States",
      "location": {
        "lat": 37.751,
        "lon": -97.822
      }
    },
    "as": {
      "number": 15169,
      "organization": {
        "name": "Google LLC"
      }
    }
  }
}
```

```mermaid
flowchart TD

classDef field fill:#eeeeee,stroke-width:1px
classDef step fill:#3f51b5,stroke-width:2px,color:#fff
classDef ok fill:#2196f3,stroke-width:2px,color:#fff
classDef miss fill:#9e9e9e,stroke-width:2px,color:#fff

src["Observed field for geo/ASN"]:::field
read["Read source value"]:::step
lookup["Lookup geo/ASN data"]:::step
map["Append enrichment data to the event"]:::step
applied["Enrichment applied"]:::ok
none["No enrichment for this field"]:::miss

src --> read --> lookup --> map
map -->|success| applied
map -->|no match| none
```

##### IOC enrichment

IOC enrichment evaluates the event fields defined for IOC observation and checks whether their values match known indicators of compromise.

The observed fields are determined from the generated IOC enrichment definitions based on the WCS and the predefined observation rules.

Depending on the observed field and the configured IOC types, this enrichment may evaluate values such as:

- connection-based indicators represented as `ip:port`
- domains
- URLs
- hashes
- other supported indicator values

In particular, network IOC matching is not limited to plain IP values. For connection-based enrichment, the observed value is built from the relevant event fields as a connection key, typically combining IP address and port.

If a match is found, one entry is appended to the `wazuh.threat.enrichments` array for each matched
indicator document. The entry carries that document under `indicator` (always an object) and, under
`matched.field`, the event field the value was read from — for a connection match, both fields,
comma-separated. When several threat-intelligence documents share the same value (the same hash,
URL or `ip:port` from different feeds), the IOC database keeps them all under that key and the match
appends one entry per document, each with the same `matched.field`. A numeric `indicator.confidence`
is written as a string, because the schema maps it as a keyword. For example (the `indicator`
content is the document stored for that IOC; its shape is shown only as a placeholder):

```json
{
  "wazuh": {
    "threat": {
      "enrichments": [
        {
          "indicator": { "...": "stored IOC document" },
          "matched": {
            "field": "destination.ip, destination.port"
          }
        }
      ]
    }
  }
}
```

```mermaid
flowchart TD

classDef field fill:#eeeeee,stroke-width:1px
classDef step fill:#3f51b5,stroke-width:2px,color:#fff
classDef ok fill:#2196f3,stroke-width:2px,color:#fff
classDef miss fill:#9e9e9e,stroke-width:2px,color:#fff

src["Observed field for IOC"]:::field
read["Read source value"]:::step
query["Check against IOC data"]:::step
match["IOC match found?"]:::step
append["Append threat enrichment"]:::ok
nomatch["No enrichment added"]:::miss

src --> read --> query --> match
match -->|yes| append
match -->|no| nomatch
```


#### Relationship between pre-enrichment and enrichment

The two stages have different responsibilities:

- **Pre-enrichment** prepares and filters the event before enrichments are evaluated.
- **Enrichment** applies optional context providers such as geo and IOC.

The main behavioral difference is:

- **Pre-enrichment can stop the pipeline**
- **Enrichment does not decide pipeline continuity**

This makes pre-enrichment part of event control flow, while enrichment is dedicated to contextual data augmentation.

```mermaid
flowchart LR

classDef pre fill:#673ab7,stroke-width:2px,color:#fff
classDef enr fill:#3f51b5,stroke-width:2px,color:#fff
classDef stop fill:#f44336,stroke-width:2px,color:#fff
classDef next fill:#2196f3,stroke-width:2px,color:#fff

pre["Pre-enrichment"]:::pre
enr["Enrichment"]:::enr
stop["Discarded event"]:::stop
next["Pipeline continues"]:::next

pre -->|may stop event| stop
pre -->|success| enr
enr --> next
```

#### Summary

In the current processing model, the security enrichment process is composed of two distinct stages:

1. **Pre-enrichment**
   - maps the policy space into the event
   - filters discarded events according to policy configuration
   - removes decoder temporary variables when enabled
   - may stop the pipeline if filtering conditions require it

2. **Enrichment**
   - evaluates the enrichments listed in the policy document
   - relies on generated observed-fields definitions for geo/ASN and IOC enrichment
   - uses connection-based IOC values such as `ip:port` for network indicators
   - adds contextual information to the event when matches or lookups succeed
   - does not determine whether the pipeline continues

This design keeps event control decisions in pre-enrichment, leaves the enrichment stage dedicated to contextual event augmentation based on predefined WCS-driven observation rules, and handles unclassified-event routing later as part of output selection.


### Output process

Once an event has completed the full processing pipeline — decoding, optional enrichment, and optional post-filter —
it is forwarded to the **output stage**. Outputs are responsible for delivering the decoded event to one or more
configured destinations, such as the Wazuh Indexer or a local file.

Unlike decoders, filters, integrations and KVDBs, which are synchronized from `wazuh-indexer`,
**outputs are bundled with the `wazuh-manager` installation** and stored locally on the manager host. They do not
originate from the Wazuh Indexer.

#### Output directory structure

Outputs are stored under `/etc/wazuh-manager/outputs/` and organized by space name:

```
/etc/wazuh-manager/outputs/
├── default/                          # Fallback outputs, applied to all spaces unless overridden
│   ├── indexer.yml                   # Sends decoded events to the Wazuh Indexer (enabled)
│   └── file-output-integrations.yml  # Writes decoded events to a local file (disabled)
├── standard/                         # (Optional) Outputs specific to the standard space
└── custom/                           # (Optional) Outputs specific to the custom space
```

`default/` is required. An optional folder, once created, must hold at least one valid output file: every folder
under `outputs/` is checked before a start, and an empty one refuses it (see
[the rules for output files](ref-output.md#output-files)).

When building the output stage for a given security policy, the engine looks for a folder whose name matches the
policy's origin space (e.g., `standard` or `custom`). If that folder exists, only its outputs are loaded for that policy.
If no space-specific folder is found, the engine falls back to `default/`, ensuring every policy has a working
set of outputs from the start. Tester sessions never load these files
([Where the outputs come from](ref-output.md#where-the-outputs-come-from)).

#### Default outputs

The two outputs included in the default installation are:

| File | Description | Default state |
|------|-------------|---------------|
| `indexer.yml` | Forwards decoded events to the configured `wazuh-indexer` | Enabled |
| `file-output-integrations.yml` | Writes decoded events to a local file on the manager | Disabled |

The output stage operates as a broadcaster: the decoded event is dispatched independently to every active output,
allowing multiple destinations to receive the same processed event:

```mermaid
---
title: Event flow on outputs
---
flowchart TD

    outputR --> output1("indexer.yml") & output2("file-output-integrations.yml (disabled)")
    outputR("Broadcaster output") --x output3("Custom output A (not configured)")
    outputR("Broadcaster output") --> output4("Custom output B")

     outputR:::AssetSuccessClass
     output1:::AssetSuccessClass
     output2:::AssetFailClass
     output3:::AssetFailClass
     output4:::AssetSuccessClass
    classDef AssetSuccessClass fill:#3f51b5,stroke-width:2px,fill-opacity:0.5
    classDef AssetFailClass fill:#f44336,stroke-width:2px,fill-opacity:0.5
    classDef AssetNotExecutedClass fill:#9e9e9e,stroke-width:2px,fill-opacity:0.5
    linkStyle 2,3 stroke:#D50000,fill:none
```

#### Unclassified events

An event is considered **unclassified** when its `wazuh.integration.category` field equals `"unclassified"`.
This happens when the last decoder that matched the event belongs to an integration whose category is
`unclassified`. That integration acts as a catch-all — its decoder accepts events that no other integration's
decoder matched, ensuring every event that completes the pipeline has an assigned category.

The `indexer.yml` output uses the [`index_unclassified_events`](ref-helper-functions.md#index_unclassified_events)
helper to determine whether an unclassified event should be indexed:

```yaml
# Excerpt from indexer.yml
outputs:
  - first_of:
    - check: index_unclassified_events($wazuh.integration.category)
      then:
        - wazuh-indexer:
            index: "wazuh-events-v5-unclassified"

    - check: string_ne($wazuh.integration.category, "unclassified")
      then:
        - wazuh-indexer:
            index: "wazuh-events-v5-${wazuh.integration.category}"
```

The routing logic uses a `first_of` block that evaluates two conditions in order:

1. If `index_unclassified_events` returns `true` — meaning the policy has unclassified-events indexing enabled
   **and** `wazuh.integration.category` equals `"unclassified"` — the event is sent to
   `wazuh-events-v5-unclassified`.
2. If `string_ne` succeeds — meaning the category is not `"unclassified"` — the event is classified
   and sent to the data stream corresponding to its integration category:
   `wazuh-events-v5-${wazuh.integration.category}`.

If neither condition matches — the event is unclassified but the policy has unclassified-events indexing
disabled — no output is selected and the event is **not indexed**.

The engine does not log these drops. Every unclassified event of production traffic, indexed or not, is counted
in the [`space.<space>.events.unclassified`](#spacespaceeventsunclassified) metric (policies built in test mode do not
move it). When the manager has indexer hosts configured, the master node collects the engine metrics of its own node
and of its connected workers at startup and then every `intervals.master.metrics_frequency` seconds of the cluster's
built-in `cluster.json` (600 by default and at least; `0` disables the collection) and indexes them into `wazuh-metrics-normalization` (a node that cannot be reached in a
cycle is skipped until the next one); the Wazuh dashboard shows this one in the **Unclassified events** panel of
**Server statistics → Normalization** and **Server statistics → Per-Space Metrics**. Without that publication the
counter is still available from the engine's metrics, but the dashboard is not updated.

```mermaid
flowchart TD

classDef cond fill:#eeeeee,stroke-width:1px
classDef yes fill:#2196f3,stroke-width:2px,color:#fff
classDef alt fill:#3f51b5,stroke-width:2px,color:#fff
classDef skip fill:#9e9e9e,stroke-width:1px,color:#fff

start["Output stage (indexer.yml)"]:::cond
check1["index_unclassified_events($wazuh.integration.category)"]:::cond
check2["string_ne($wazuh.integration.category, 'unclassified')"]:::cond
unclassified["wazuh-events-v5-unclassified"]:::yes
classified["wazuh-events-v5-${wazuh.integration.category}"]:::alt
dropped["Event not indexed"]:::skip

start --> check1
check1 -->|"true: policy enabled AND category == unclassified"| unclassified
check1 -->|"false"| check2
check2 -->|"true: category ≠ unclassified"| classified
check2 -->|"false: category == unclassified, indexing disabled"| dropped
```

#### Delivery to `wazuh-indexer`

The `wazuh-indexer` outputs, and the raw events when `index_raw_events` is on, are written through the engine's
indexer client, the same `analysisd` client the engine reads its content and remote configuration with, so the engine
holds one connection to the indexer and an outage logs one line. Writes use two buckets of that client:

| Bucket | Carries | Weight |
|:--|:--|:--:|
| `events` | Events of the `wazuh-indexer` output stage | 2 |
| `raw` | Raw events (`wazuh-events-raw-v5`, see `index_raw_events`) | 1 |

Both buckets have the same policy: unlimited retry of retryable failures, `DropNewest` when the quota is full (the
router is never slowed down), and a resend of every `_bulk` the indexer may have applied: one answered 500, 502, 503 or
504 is resent with backoff, and one whose answer is larger than `analysisd.indexer_client_max_response_bytes` is split in
halves and resent (an event whose own answer is still too large fails and is counted as dropped). The weights set
the share of the transport when both buckets compete.

A `_bulk` the indexer accepts is read item by item:

| Item answer | What happens to the event |
|:--|:--|
| `created` | Indexed |
| `409` `version_conflict_engine_exception` | Already indexed by an earlier send of the same `_bulk`: resolved as indexed and counted in [`indexer.events.deduplicated`](#indexereventsdeduplicated) |
| `429`, a `5xx` of the item, `cluster_block_exception` or `es_rejected_execution_exception` | Put back and resent with backoff, with the same `_id`, without a limit of attempts (the retry delay is capped by `analysisd.indexer_max_retry_delay`); each requeue is counted in [`indexer.events.requeued`](#indexereventsrequeued). While the rejections last the bucket fills up, and the new events it refuses are counted in `indexer.events.dropped` |
| Any other item error (a mapping rejection, a missing index) | Fails for that event only; not retried, and counted in `indexer.events.dropped` (in the bucket metrics, under `failed.item_permanent`) |

A `2xx` answer that cannot be read item by item (a body that is not JSON, or with a different number of items than the
`_bulk` had) is treated as a failed delivery: the whole `_bulk` is resent with backoff. The same happens when the
request times out or the connection drops, also if the indexer finishes applying the `_bulk` afterwards.

When a `_bulk` or an item is resent, each event keeps its `_id`, so what the indexer had already applied comes back as
`409` and is counted as deduplicated instead of being indexed twice. The `_id` is unique within one backing index of the
data stream: a resend that crosses a rollover can still index the event a second time.

The indexer client does not log one line per rejected item. It reports them in its periodic summary per bucket
(`Indexer client bucket 'analysisd/events' in the last ...`), with the retries by cause; the earlier connector's lines
`Indexer rejected <n> document(s) in this batch ...; requeued for retry` and `... could not be classified ...` are no
longer written. A bulk leaves when its payload reaches
`analysisd.indexer_bulk_max_bytes` or its oldest event reaches `analysisd.indexer_flush_interval`; there is no limit
on the number of events in a bulk.

When the engine stops it does not wait for the indexer: within about 3 s it closes the writes and discards every event
still queued or waiting for a retry, as the earlier connector did. Those events are not counted in
`indexer.events.dropped` (see [its definition](#indexereventsdropped)), but the log reports them: the indexer
client's last summary at stop includes the engine's buckets, with the discarded events under the `shutdown` cause
and in the `dropped` total.

In test mode (the tester: `POST /logtest` and `POST /_internal/tester/run/post`) the `wazuh-indexer` output validates its index name as usual but does
not index the event; the trace reports it as skipped.

The settings (quotas, bulk size, retry cap and the indexer client's own keys) are in
[Indexer connector settings](configuration.md#indexer-connector-settings) and
[Indexer client settings](configuration.md#indexer-client-settings); the metrics in [Indexer metrics](#indexer-metrics).


## Schema

A schema defines a structured format for data, ensuring consistency, interoperability, and efficient querying. It establishes a common set of field names, data types, and relationships that standardize log and event data across different sources.

The Engine ensures that all operations—parsing, normalization, and enrichment—aim to transform unstructured data into structured data that adheres to the schema. This structured approach enhances data integrity, improves search performance, and enables seamless correlation across multiple data sources.

- Consistency: Standardized field names prevent discrepancies when integrating data from different sources.
- Interoperability: Facilitates integration with various tools and analytics platforms.
- Efficient Querying: Optimizes indexing and search performance.
- Data Enrichment: Enables meaningful correlations by aligning logs with predefined categories (e.g., network, process, user activity).

For example, a network event log structured according to the schema might look like this:
```json
{
  "event": {
    "category": "network",
    "type": "connection",
    "action": "network_connection"
  },
  "source": {
    "ip": "192.168.1.10",
    "port": 443
  },
  "destination": {
    "ip": "10.0.0.5",
    "port": 8080
  },
  "user": {
    "name": "admin"
  }
}
```

### Configuration
The schema configuration for the engine follows a structured format where each field is defined.
It's called the Wazuh Common Schema (WCS): `make deps` downloads its flat definition (`wcs_flat.yml`) from the
`wazuh-indexer-plugins` repository, and the installer generates the engine schema from it with `engine-schema` and
stores it as `schema/engine-schema/0` in the engine store. It is not intended to be modified by the user and it
consists of a JSON object with the following key elements:

- Fields Definition:
  - The fields object contains a list of field names as keys.
  - Each field has a corresponding object defining his type.
    - `type`: Specifies the wazuh indexer field type, such as date, keyword, text, integer, etc.

```json
{
  "name": "schema/engine-schema/0",
  "fields": {
    "@timestamp": {
      "type": "date_nanos"
    },
    "agent.build.original": {
      "type": "keyword"
    },
    "agent.ephemeral_id": {
      "type": "keyword"
    },
    "agent.groups": {
      "type": "keyword"
    },
    "agent.id": {
      "type": "keyword"
    },
    "agent.name": {
      "type": "keyword"
    }
  }
}
```

### Implications
- Operational Graph and Consistency Enforcement
  - The schema is used during the construction of the operational graph to ensure that all operations are valid based on the defined field types.
  - Whenever possible, schema validation is performed at build time to prevent misconfigurations before execution.
  - If an operation's consistency cannot be fully validated at build time, additional runtime checks are applied to ensure adherence to the schema.
- Consistency and Normalization in Dashboards
  - The schema ensures that data displayed in dashboards follows a consistent structure.
  - This enables seamless aggregation, filtering, and visualization by maintaining a predictable and normalized data format.

### Date range of `date_nanos` fields

A `date_nanos` field only stores dates from `1970-01-01T00:00:00Z` to `2262-04-11T23:47:16.854775807Z`. The engine
rejects a date outside that range when a map operation copies a `date` value (for example a reference to a `date`
field) into a `date_nanos` field. A date parsed into one, by `parse_date` or a decoder's parse expression, is written
as parsed and is not checked against that range yet (nor is a copy between two `date_nanos` fields), so the indexer
rejects that document. The date parser itself only writes dates in the years 0000 to 9999 and fails outside them.

## Content Management: Managing the Engine's processing

Although the Engine stores all assets and policy configurations locally for runtime execution, **the source of truth
for all content management resides in the Wazuh Indexer**. Creating custom decoders and integrations, enabling or
disabling them, and modifying policy-related settings are all actions performed through the Wazuh Indexer — not
directly on the Engine.

Before building the operational graph, the Engine must ensure that its local state reflects the latest configuration
available in the Wazuh Indexer. This is achieved through **CMSync**, an internal submodule of the Engine responsible
for periodically pulling content from the Wazuh Indexer and applying any detected changes to the Engine's local store.

### Synchronization process

CMSync synchronizes content independently for each space — **Standard** and **Custom** — following the same
two-step process for each:

1. **Hash comparison**: CMSync retrieves the content hash stored in the Wazuh Indexer for the space and compares
   it against the locally stored hash. This check is lightweight and allows CMSync to determine quickly whether
   the space content has changed at all.
2. **Content fetch**: If the hashes differ, CMSync downloads the full content for that space from the Wazuh
   Indexer and applies it to the Engine's local store. The Engine then rebuilds the affected operational graphs.

Both steps run against a **Point-in-Time snapshot** of the indexer, and the CTI consumer that publishes the
content is verified as `ready` from inside that same snapshot. A consumer that is mid-update therefore cannot
have half-written content read as if it were complete; the cycle is deferred instead and retried shortly
after (`analysisd.content_consumer_retry_interval`), rather than waiting for the next full
`analysisd.cm_sync_interval` tick.

A synchronization can also be triggered out of band with `POST /content/ruleset/update`. It returns as soon as
the request is queued — progress is read from `GET /status` — and a space whose hash has not moved still costs
only the hash comparison.

While the indexer has no policy for a space, the cycle logs it once: `WARNING` if the Engine still serves a route for
that space (its content is kept until the space is published again), `INFO` if the space was never deployed (a fresh
install whose indexer is still loading its content). The next cycles log the absence at `DEBUG`, and the space
appearing again at `INFO`. A cycle that cannot reach the indexer logs its attempts and a `WARNING` and keeps the
deployed route. While every space has a route, or a policy disabled on purpose, the next cycle runs at the regular
interval (`analysisd.cm_sync_interval`); while a space has neither, the cycles run every
`analysisd.cm_sync_retry_interval` seconds instead, announced once at `INFO` as
`[CMSync] A content space has no route yet, retrying every <n> seconds until it loads`
(see [Synchronization](configuration.md#synchronization)). When the indexer is reachable again the space logs
`Space '<name>' is back in sync with wazuh-indexer` at `INFO` if its content did not change, or the usual
`Successfully synchronized` line if it did.

A download the indexer can only answer in part, typically because a node holding some of the content is stopping
during it, counts as a failed attempt in the same way: the space content is never imported incomplete, and the
deployed route is kept (see [Synchronization failures](configuration.md#synchronization-failures)).

The content synchronized per space includes:

- **Policy configuration** — the list of integrations, in evaluation order, and the policy-level settings
- **Integrations** — integration manifests grouping the assets for each log source
- **Decoders** — normalization and field-extraction assets
- **Filters** — pre-filter and post-filter assets
- **KVDBs** — key-value databases used by decoders and filters during event processing

> [!NOTE]
> **IOC and geo/ASN databases are not part of this synchronization.** They are shared across all spaces and
> are managed by a dedicated synchronization system independent of the per-space content sync described above.

### Spaces

Spaces are a concept that originates in the **Wazuh Indexer**, where content is organized and stored under
named spaces. The Engine mirrors this structure: when CMSync pulls content from the Wazuh Indexer, assets are
kept separated by the same space they belong to in the indexer. The Engine's space separation is therefore a
direct reflection of the Wazuh Indexer's organization, not an independent concept.

The two spaces are:

- **Standard** — Contains the default integrations curated and maintained by Wazuh CTI. The Wazuh Indexer
  is responsible for downloading and hosting this content from the CTI feed; the Engine never communicates
  with CTI directly. CMSync synchronizes the Engine's local copy from the Wazuh Indexer.
- **Custom** — An independent space for user-defined or user-modified content. Users manage this space
  through the Wazuh Indexer, and CMSync propagates any changes to the Engine.

On a fresh start, the Engine triggers an initial synchronization to pull both spaces from the Wazuh Indexer,
ensuring all assets are available before building policies and defining routes. After this initial load,
subsequent synchronization cycles run periodically to keep the local state up to date.

When both spaces are available and synchronized, the Engine processes all incoming events through each active
operational graph.

### Where content is validated

Editing and validation happen in two different places, by design. The Wazuh Indexer keeps user content in an
editable draft that accepts content which would not build yet, so a user can work in steps. The Engine checks
that content once, as a whole, when the user promotes it: the Wazuh Indexer sends the full policy to
`POST /content/validate/policy` (see the [Public API Reference](public-api-reference.md)), and the Engine
imports it into a temporary namespace and, when the policy lists at least one integration, builds it exactly as
it would run. A promotion succeeds only if that build does; a policy with no integrations is imported but not
built. Nothing is checked earlier, so a mistake made while editing the draft surfaces only at promotion.

The checks that most often refuse a promotion, with the error the Engine returns (all but the first come from
building the policy, so the Engine returns them prefixed with `Failed to create the testing environment: `):

| Cause | Error |
|-------|-------|
| Two assets of the same type and name in the space (for example, a second root decoder created with the name of an existing one) | `Failed to import namespace '<namespace>': Resource with name '<name>' and type '<type>' already exists` |
| The same decoder listed by two integrations | `Decoder '<name>' [id: '<id>'] from integration '<integration>' [id: '<id>'] was already defined by another integration` |
| The policy has no root decoder | `Missing root decoder` |
| No enabled integration contributes a decoder | `Policy must have at least a decoders` |
| The root decoder is disabled, or not part of any enabled integration | `The root decoder '<name>' [id: '<id>'] is disabled; enable it before using this policy`, or `... is required by the policy decoders but is not part of its enabled content ...` |

`<namespace>` is the temporary namespace of that one validation request, not a space the user created:
`logtest_<hex>` with `load_in_tester: true`, `tmp_policy_validate_<hex>` otherwise. With `load_in_tester: true`
and a policy that is enabled and has integrations, it becomes the namespace of the tester session named after
the space (a disabled policy, or one with no integrations, removes that session instead), and only such
a tester-created namespace is ever deleted when that session is replaced or removed (`DELETE /logtest`): a
session attached to any other namespace, such as a synchronized `cmsync_<space>_<hex>` one, is refused with 400
instead, so a test call can never delete content a route runs.

> [!WARNING]
> **A test build is a real build, outputs included.** Only the Engine's default outputs are left out of a test
> build; the outputs a validated policy lists in `policy.outputs` are built like any other asset:
>
> - every event run against the session (`POST /logtest`, or a tester run on the internal API) is delivered
>   through them — a file output appends a line to its channel; an indexer output is the exception: it validates
>   its index name and writes nothing (the trace reports it as skipped). A file output creates its channel (directory `logs/<space>-<channel>/`, store entry
>   `data/store/streamlog/<space>-<channel>/`, an open file in `wazuh-manager-analysisd`) on the session's
>   first event, and none of this is removed with the session or its namespace (the file stays open until the
>   manager restarts). `<space>` is the caller's `space` value, so a session named after a production space
>   writes into that space's channels;
> - building the policy only to validate it (`load_in_tester: false`) checks a file output's channel name but
>   creates nothing.
>
> A test run returns the output event as the pipeline produced it: integers keep their exact value over the
> whole signed and unsigned 64-bit range, keys keep the event's order, and an event of any depth the engine
> accepts (256 levels of objects and arrays) is returned. The response is ASCII-only JSON, so a non-ASCII
> character is written as a `\u` escape. A client that needs integers above 2^53 must read the output with a
> parser that keeps 64-bit integers.
>
> The policies the Wazuh Indexer sends carry no `outputs`, so the dashboard's logtest writes nothing. When you
> call the API by hand, leave `policy.outputs` empty. The Wazuh dashboard's logtest runs on the engine bundled
> with wazuh-indexer, not on this manager's engine, against the session wazuh-indexer creates for each space:
> it is named after the space (`standard`, for example) and described as `wazuh-indexer auto created session`.
> On the manager socket the `test` space used by the [Public API Reference](public-api-reference.md) examples is
> an ordinary session name. Only when you call the engine inside wazuh-indexer does loading or deleting a space
> name wazuh-indexer uses (such as `standard`) replace the session the dashboard's logtest runs against; use a
> name of your own there. For the same reason, changes to this manager's engine API reach dashboard users only
> through the wazuh-indexer package.

Because promotion builds the whole space whenever its policy lists integrations, removing content by promoting
an incomplete space is refused by the same checks. To stop using a space's content, disable the space's policy
in the Wazuh Indexer instead (a policy with no integrations or no root decoder is treated the same way): on its next synchronization cycle CMSync removes the space's route and namespace and logs
`Policy for space '<space>' is disabled in indexer or has nothing to build (no integrations or no root decoder), removing route and namespace`.

## Assets

In the Wazuh Engine, assets represent the fundamental components of security policies and are the smallest unit within
such a policy.

Each asset is organized into various stages that dictate operational procedures when processing an event.
These stages provide a structured and semantically meaningful sequence of operations, enhancing the engine's capability
to execute these operations efficiently based on predefined execution strategies.

Do not confuse stages with attributes, which are configuration details and metadata about the asset.


```mermaid
---
config:
  nodeSpacing: 30
  rankSpacing: 25
  flowchart:
    subGraphTitleMargin:
      top: 20
      bottom: 20
---
flowchart TB


classDef AssetsClass fill:#3f51b5,stroke-width:2px,fill-opacity:0.5, font-size: 20px, min-width:350px
classDef partsAssetsClass font-size:15px,stroke-width:2px,stroke-dasharray:10px,rx:15,ry:15, min-width:250px
classDef AttributesClass min-width: 200px

 subgraph assetSchema["Asset Schema"]
    direction TB
    attributes:::partsAssetsClass ~~~ stages:::partsAssetsClass
 end
 assetSchema:::AssetsClass

 subgraph attributes["Attributes"]
    direction LR
    attr_1(["&emsp;&emsp;&emsp;&emsp;&emsp;...&emsp;&emsp;&emsp;&emsp;&emsp;"]):::AttributesClass
    attr_2(["&emsp;&emsp;&emsp;&emsp;&emsp;...&emsp;&emsp;&emsp;&emsp;&emsp;"]):::AttributesClass
    attr_3(["&emsp;&emsp;&emsp;&emsp;&emsp;...&emsp;&emsp;&emsp;&emsp;&emsp;"]):::AttributesClass
    attr_4(["&emsp;&emsp;&emsp;&emsp;&emsp;...&emsp;&emsp;&emsp;&emsp;&emsp;"]):::AttributesClass
  end

 subgraph stages["Stages"]
    direction LR
    stage_1(["&emsp;&emsp;&emsp;&emsp;&emsp;...&emsp;&emsp;&emsp;&emsp;&emsp;"]):::AttributesClass
    stage_2(["&emsp;&emsp;&emsp;&emsp;&emsp;...&emsp;&emsp;&emsp;&emsp;&emsp;"]):::AttributesClass
    stage_3(["&emsp;&emsp;&emsp;&emsp;&emsp;...&emsp;&emsp;&emsp;&emsp;&emsp;"]):::AttributesClass
    stage_4(["&emsp;&emsp;&emsp;&emsp;&emsp;...&emsp;&emsp;&emsp;&emsp;&emsp;"]):::AttributesClass
  end


```

### Attributes

Attributes are configuration details and metadata about the asset. Every asset shares the following common attributes:

- **`name`**: Uniquely identifies the asset using the pattern `<asset_type>/<name>/<version>` (e.g. `decoder/aws-cloudtrail/0`).
  The name is unique **per type within one space**: the Standard and Custom spaces may each hold an asset
  with the same name, but one space cannot hold two. The Engine enforces this when it imports the space,
  not when the asset is created in the Wazuh Indexer — see
  [Where content is validated](#where-content-is-validated).
- **`id`**: A string that uniquely identifies the asset across the system. It is opaque to the Engine:
  any UUID version or other format is accepted, and one is generated (UUIDv4) when the asset does not carry it.
  The only constraints are that it must be non-empty, at most 256 characters long and free of control
  characters. Identifiers are never normalized: they are compared byte by byte, so two identifiers that
  only differ in case are distinct.
- **`enabled`**: Boolean flag. Disabled assets are ignored when building the policy operational graph.
  The policy's root decoder is the one exception: because it anchors the whole decoder tree, the build
  fails with an explicit error if it is disabled, belongs only to disabled integrations, or is not
  referenced by any integration of the policy.
- **`metadata`**: Descriptive information about the asset. The accepted sub-fields depend on the asset type (see
  [Decoders](#decoders), [Outputs](#outputs) and [Filters](#filters)). The Engine does not use it: it is not
  stored with the asset and plays no part in building or running it.
- **`parents`**: Lists the parent asset names that define the asset's position in the asset graph.
  The traversal behavior depends on the asset type.
- **`definitions`**: Build-time typed macros. Each definition is a named value substituted wherever it is referenced in
  the asset document.

Filters have one additional attribute:

- **`type`** *(filters only)*: Determines at which point in the policy pipeline the filter is evaluated.
  Accepted values are `pre-filter` (evaluated before decoding) and `post-filter` (evaluated after enrichment).

### Stages
The stages define the operation chain and flow the asset performs on events. The Engine runs them in a fixed order
(for a decoder: `check`, `parse|<field>`, `normalize`), whatever order the asset document lists them in:


```mermaid
---
config:
  nodeSpacing: 30
  rankSpacing: 25
  flowchart:
    subGraphTitleMargin:
      top: 20
      bottom: 20
---
flowchart TB

classDef partsAssetsClass font-size:15px,stroke-width:2px,stroke-dasharray:10px,rx:15,ry:15
classDef EventBoxClass font-size: 15px,stroke-width:2px, color:#fff, fill:#3f51b5
classDef stateFailClass fill:#f50057,stroke-width:2px,fill-opacity:0.5
classDef stateSuccessClass fill:#2196f3,stroke-width:2px,fill-opacity:0.8

eventInput@{ shape: doc, label: "Event input"}
eventInput:::EventBoxClass
eventInput ---> stage_1


subgraph stages["Stages"]
   direction TB
   stage_1(["Process stage 1"])
   stage_2(["Process stage 2"])
   stage_3(["Process stage ..."])
   stage_4(["Process stage n"])
   stage_1 --->|success| stage_2
   stage_2 --->|success| stage_3
   stage_3 --->|success| stage_4
end
stages:::partsAssetsClass

failedState@{ shape: dbl-circ, label: "Asset fail" }
failedState:::stateFailClass
stage_1 --->|failed|failedState
stage_2 --->|failed|failedState
stage_3 --->|failed|failedState

successState@{ shape: dbl-circ, label: "Asset success" }
successState:::stateSuccessClass
stage_4 --->|success| successState
```

When a stage is executed, it can either fail or succeed. Each stage is executed only if the previous one succeeded.
`check` and `parse|<field>` decide the asset's result: if either fails, the asset fails for that event. The
stages after them (`normalize`, `outputs`) never make the asset fail.

The available stages are:

---

**`check`** — Evaluates a condition against the event without modifying it. The asset fails if the condition is not satisfied. Accepts either:
- A **conditional expression** string using `$field` references, helper calls, and logical/comparison operators (`AND`, `OR`, `NOT`, `==`, `!=`, etc.)
- A **checklist**: an ordered array of single-pair objects `{field: condition}`, where all conditions must pass in order.

*Available in*: decoders (top-level), filters, inside `normalize` blocks, and in the `first_of` branches of outputs.

---

**`parse|<field>`** — Parses the value of `<field>` using an ordered list of parser expressions (e.g. logpar patterns). Expressions are tried in order; the stage succeeds as soon as one matches and the parsed values are written to the event. If no expression matches, the stage fails and the asset fails.

The key syntax is `parse|<source_field>: [<expr1>, <expr2>, ...]`.

*Available in*: decoders (top-level and inside `normalize` blocks).

---

**`normalize`** — An ordered array of normalization blocks. Each block is an independent unit that can contain any combination of the following sub-stages:

- **`check`** *(optional)*: Condition for the block. If it fails, the block is skipped; the asset does not fail.
- **`parse|<field>`** *(optional)*: Parse step within the block.
- **`map`** *(optional)*: Array of field assignments in the form `{target_field: value_or_expression}`. Maps and transforms values into the event.

Within a block the sub-stages run in this order (`check`, then `parse|<field>`, then `map`): the Engine stores the block
in that order whatever order it was written in. Any other key in a block is refused when the decoder is stored or
validated through the content API (`Decoder normalize block has the unsupported key '<key>'`); in a whole space loaded
from the indexer it is dropped. A block can hold at most one
`parse|<field>`; a second one is refused when the decoder is imported
(`Decoder normalize block contains multiple parse| keys (<n>). Only one is allowed`), as a second top-level
`parse|<field>` is.

*Available in*: decoders.

---

**`outputs`** — An array of output operations that deliver the event to external destinations. Each element in the array can be:
- A **direct output operation** (e.g. `wazuh-indexer:`, `file:`), executed unconditionally.
- A **`first_of`** block: an ordered list of branches, each with a required `check` condition and a `then` list of output operations. In an output file of the outputs directory a branch must have exactly these two keys, `check` first and `then` second; a missing, extra or reordered key fails the build of the output. An output stored through the content API is stored with these two keys only, in that order; any other key in a branch, or beside `first_of` in its element, is refused (`Output first_of branch has the unsupported key '<key>'`) and a missing key still fails the build. The first branch whose `check` passes executes its `then` and the remaining branches are skipped.

Cannot modify the event.

*Available in*: outputs.

### Asset types

The type of asset determines which stages are allowed. The following table summarises the stages available per asset type:

| Asset Type | Top-level stages | Notes |
|------------|-----------------|-------|
| Decoders | `check`, `parse\|<field>`, `normalize` | `normalize` blocks may contain `check`, `parse\|<field>`, and `map` sub-stages |
| Outputs | `outputs` | `outputs` array entries can be direct operations or `first_of` blocks with `check` + `then` |
| Filters | `check` | The `type` attribute (`pre-filter`/`post-filter`) controls pipeline position |

### Integrations

An **integration** is a logical grouping of decoders (and optionally KVDBs) that belong to a common log source or product. Every decoder must belong to exactly one integration. Integrations are the unit at which content is organized, enabled, and ordered within a policy.

Each integration has the following fields:

| Field | Required | Description |
|-------|----------|-------------|
| `id` | Yes | Identifier that uniquely identifies the integration (opaque; any UUID version or format) |
| `metadata.title` | Yes | Human-readable name of the integration |
| `enabled` | Yes | Boolean. Disabled integrations are skipped when building the policy |
| `category` | Yes | One of the allowed categories (see below) |
| `decoders` | Yes (may be empty) | Ordered list of decoder identifiers that belong to this integration (no duplicates). An absent key is refused with `Path '/decoders' not found` |
| `kvdbs` | Yes (may be empty) | List of KVDB identifiers used by this integration's decoders (no duplicates). An absent key is refused with `Path '/kvdbs' not found` |
| `default_parent` | No | Identifier of the fallback parent decoder. Used for decoders in this integration that do not declare an explicit parent |

Most integrations of the **standard** space ship with `enabled: false`; their events are not classified until
the integration is enabled in the Wazuh dashboard (see
[Enable the integration's ruleset first](../integrations/README.md#enable-the-integrations-ruleset-first)).

#### Integration categories

Every integration must declare one of the following eight categories:

| Category | Description |
|----------|-------------|
| `access-management` | Authentication, authorization, identity, and access events |
| `applications` | Application-layer events (web servers, databases, middleware, etc.) |
| `cloud-services` | Events from cloud provider services (AWS, Azure, GCP, etc.) |
| `network-activity` | Network-level events (firewalls, proxies, DNS, flow logs, etc.) |
| `security` | Security platform and tooling events (EDR, SIEM feeds, scanners, etc.) |
| `system-activity` | Operating system and host-level events (audit logs, syslog, etc.) |
| `other` | Events that do not fit any of the above categories |
| `unclassified` | The catch-all integration whose decoder accepts events no other integration matched (see [Unclassified events](#unclassified-events)) |

The category assigned to an integration propagates to all events decoded by that integration's decoders. It is recorded in `wazuh.integration.category` on every processed event and is used by the output stage to route events to the correct data stream (e.g. `wazuh-events-v5-cloud-services`).

### Operations
Operations are the fundamental units within the operation graph. Each operation can succeed or fail, forming the basis
for defining the graph by combining operations based on their execution results.

Operations are always defined as:
```yaml
target_field: operation
```

Where the operation can be:
- **Literal Value**: A direct check or map operation depending on the stage it is defined. This can be any of the YAML native values (string, number, boolean, etc.). An integer above 2^63-1 written as a YAML value is read as a floating-point number; event fields and helper arguments keep 64-bit integers exact.
- **Reference**: Denoted by `$field_name`, it performs a direct check or map operation using the referenced value. The value must be the reference and nothing else (see [Reference syntax](#reference-syntax)).
- **Helper Function**: Denoted by helper_name(args), it performs a check or map operation depending on the called helper.

When building an asset, the process can fail if there is any operation that contains a:
- **Syntax Error**: Errors in the target_field or operation syntax.
- **Schema Validation Failure**: Errors such as mapping a boolean into a keyword field, which violates the schema validation rules.
- **Semantic Error**: Incorrect usage, such as using a check helper in a map stage.
- **Field not allowed**: Writing a field the asset type may not write (see
  [Allowed fields per asset type](#allowed-fields-per-asset-type)).
These errors are reported when the asset is built: when its space is promoted (see
[Where content is validated](#where-content-is-validated)) or when it is checked alone with
`POST /content/validate/resource` (see the [Public API Reference](public-api-reference.md)).

### Allowed fields per asset type

The `schema/allowed-fields/0` document of the engine store, installed from
`src/engine/ruleset/schemas/allowed-fields.json`, lists for each asset type (`decoder`, `filter`, `output`) the
fields an asset of that type may write. The engine reads it once at start-up:

- An asset type with no entry may write any field. The shipped document has no `decoder` entry, so decoders are not
  restricted.
- An asset type with an entry may write only the fields listed, matched by their exact path (listing `source` does
  not allow `source.ip`); the root of the event is always allowed. The shipped document gives `filter` and `output`
  empty lists, so filters and outputs cannot write any field.
- The check runs when the asset is built, on the target of every operation of a `map` block (a plain `field: value`
  included) and of the transform helpers that write a field. It fails the build with
  `Map operation '<helper>' not allowed on target field '<field>'`, or with `Field '<field>' is not allowed`
  (`Field '<field>' is not allowed in '<type>'` for some helpers). The fields a `parse` stage extracts are not
  checked.
- The helpers that write an object value (`merge`, `lookup`, `lookup_merge`, `kvdb_lookup`, `kvdb_lookup_merge`)
  also check every top-level key of that object, when the event is processed, and fail the operation with
  `<helper> -> Cannot map subfields of <field> because is not allowed for <type>`.
- Without the document the engine starts with no restriction and logs the warning
  `Allowed fields not found, assets will not have restrictions`. An entry whose key is not an asset type, or whose
  value is not an array of strings, stops the engine at start-up.

### Execution Graph Summary

A policy defines the full event-processing pipeline. It holds an **ordered list of integrations**, and each integration holds an **ordered list of decoders**. These two orderings together determine how the decoder tree is traversed.

#### Policy and integration structure

```
Policy
├── Optional pre-filter
├── Ordered list of integrations
│   ├── Integration A  (position 0 in policy)
│   │   ├── Decoder A-1  (position 0 in integration)
│   │   └── Decoder A-2  (position 1 in integration)
│   └── Integration B  (position 1 in policy)
│       ├── Decoder B-1
│       └── Decoder B-2
├── Enrichment plugins (optional)
├── Optional post-filter
└── Outputs
```

#### Decoder tree traversal order

The decoder tree is evaluated starting from the root decoder. When the engine evaluates the children of a node, it orders them as follows:

1. **By integration position in the policy list** — decoders belonging to an integration listed earlier in the policy are evaluated first.
2. **By decoder position within the integration** — when two candidate child decoders belong to the same integration, the one declared earlier in that integration's `decoders` list is evaluated first.

This means the policy's integration order is the primary mechanism for controlling which decoder branches have priority.

#### Subgraph traversal rules

The policy pipeline is composed of up to four asset subgraphs evaluated in order for every event: pre-filters,
decoders, post-filters and outputs (see [Policy processing](#policy-processing)).

- **Filters** (pre-filters and post-filters): evaluated as a logical OR; the event passes when any filter of the
  subgraph accepts it.
- **Decoders**: If the current decoder accepts the event (all its conditional stages pass), the event is forwarded to its child decoders for further processing. If the decoder fails, the engine tries the next sibling under the same parent — child decoders under a given parent are evaluated as a logical OR; only the first matching branch is followed.
  A decoder that accepts the event counts as matched even when every one of its children then fails: the engine does
  not go back to try that decoder's siblings.
- **Outputs**: The event is broadcast to all active output assets simultaneously.

An asset is considered to have **accepted** the event when all its conditional stages (`check`, `parse|<field>`) succeed. Transformational stages (`map` inside `normalize` blocks) do not affect acceptance — a `map` failure does not cause the asset to reject the event.

### Helper functions
Implement all the high level operations available to the user when developing the ruleset. Each function defines its signature, its mode of operation and its error management. Users cannot change the behavior of a helper function, and cannot combine two functions into a single expression.

There are two intrinsic operations which do not require additional syntax:
- Comparison of values or references inside a check stage.
- Value or reference assignment inside a map stage.

All other operations are accessed through the helper functions.

The syntax for calling a helper function is `helper_name(args…)`. Helper functions come in two categories, named after the stage that uses them:
- **Check helpers**: used in `check` stages — in the checklist form or inside a conditional expression — and in `first_of` branches. They test a condition on the target field: the operation succeeds when the condition holds and fails otherwise, and the event is never modified.
- **Map helpers**: used in `map` operations. They compute a value for the target field; some of them instead read the target field and modify it in place (for example `array_append`, `trim`, `merge` or `delete`).

The complete list of helpers, grouped by topic, is in the [helper functions reference](ref-helper-functions.md). In its examples `target_field` and the other field names are placeholders, not schema fields: an asset that uses them as written fails to build (`Field 'target_field' is not defined in WCS schema and is not a temporary field`), so replace them with a schema field or a temporary one such as `_target`. The input event printed for an example does not always tell a `null` value from a missing field (a field set to `null` may be printed as absent); the sentence above each example says which case it is.

Helper names follow one convention:

- Names are `snake_case` English words; the only abbreviations are `ip`, `ipv4`, `ipv6`, `cidr`, `json`, `xml`, `csv`, `dsv`, `kv`, `kvdb`, `regex`, `uri`, `fqdn`, `sha1`, `hex`, `iana`, `asn`, `epoch`, `int`, `bool` and the comparison operators `eq`, `ne`, `gt`, `gte`, `lt`, `lte`.
- A check helper reads as a sentence about the target field: `exists($f)`, `contains($f, 'x')`, `one_of($f, [...])`, `is_key_of($f, $table)`, `in_kvdb($f, 'db')`, `in_cidr($f, '10.0.0.0/8')`, `is_string($f)`. A negated check puts `not` right before the verb: `not_exists`, `is_not_string`, `not_in_kvdb`, `regex_not_match`.
- Typed comparisons are `string_` or `number_` followed by `eq`, `ne`, `gt`, `gte`, `lt` or `lte`. `number_*` compares two integers exactly and switches to double only when a floating-point number is involved. `==` and `one_of` compare JSON values instead: `2` equals `2.0` there as well, but an unsigned 64-bit integer and the negative integer with the same bit pattern compare equal, so use `number_eq` for exact integers. For a literal value prefer the operators (`$f >= 5`), the helpers are for comparing two fields.
- A check over several values says how many must be present: `array_contains_all`, `array_contains_any`, `array_contains_none`. A map helper that takes several references fails when one is missing (`array_append`, `array_append_unique`, `concat`); its `_any` variant (`array_append_any`, `array_append_unique_any`, `concat_any`) uses the references that resolve and fails when a resolved one has an incompatible type. `concat_any` also fails when no reference resolves (a literal never counts, and a call without any reference is rejected when the asset is built); `array_append_any` and `array_append_unique_any` fail only when nothing was appended, so their literals count and a call made of literals only builds.
- A helper that produces a value is named after what it produces: `to_int`, `parse_json`, `hex_to_int`, `epoch_to_date`, `now`, `geoip`, `asn`, `sha1`, `community_id`, `syslog_facility`, `iana_protocol_number`. A helper that modifies the event is a verb: `delete`, `rename`, `merge`, `replace`, `split`, `trim`, `lookup`, `snake_case_keys`, `discard_event`.
- An option is a trailing quoted word, not a separate helper: `merge($src, 'deep')`, `lookup_merge($table, $key, 'deep')`, `kvdb_lookup_merge('db', $key, 'deep')`, `to_int($n, 'round')`, `parse_xml($s, 'windows')`, `array_to_object($arr, 'Name', 'Value', 'raw_keys')`.

#### Check helpers
When using a check helper, the syntax is:
```yaml
target_field: check_helper(args)
```

The helper always tests a condition on *target_field*. If the condition passes, the operation succeeds; otherwise, it fails. A negated helper (`is_not_string`, `not_in_kvdb`, `regex_not_match`, `string_ne`, ...) is also false when *target_field* is missing or has the wrong type: it is not the same as `NOT helper(...)`. The one exception is `not_exists`, the exact complement of `exists`, which is true when the field is missing.

#### Map helpers
When using a map helper, the syntax is:
```yaml
target_field: map_helper(args)
```

The helper maps the *target_field* if the operation succeeds. If the operation fails, the *target_field* remains unchanged.

Some map helpers do not compute a value from their arguments alone: they read the current value of *target_field* and modify it in place. `array_append` and `array_append_any` add elements to the array stored in the target, `trim` removes characters from the string stored in it, `merge` merges another object into it, `rename` and `delete` move or remove it, and so on; the reference entry of each helper states whether it works in place. Such a helper also fails when the target does not have the type it expects (for example `array_append` on a field that holds a string), on top of the reasons any map helper may fail for: a missing reference passed as an argument, an argument of the wrong type, etc.

***It is important to understand that every operation can succeed or fail, and this is the foundation for defining the operation graph.***

#### Reference syntax

A reference names a field of the event: `$` followed by the field path. It can be used as a whole `map` or `check` value, as a helper argument and in a `check` expression, and it is read the same way in the three places.

- A field name is made of letters, digits and the characters `_`, `@`, `#`, `-`, `/`, `:` and `?`.
- A dot separates the levels of the path: `$source.ip` is the field `ip` inside `source`. A numeric level selects an array element: `$obj.nodes.0.name` is the `name` of the first element when `nodes` is an array.
- A backslash makes the next character part of the field name. Only the characters of the table can be escaped; any other escape, and a backslash at the end, make the asset fail to build. The escapes only produce the character itself: there are no sequences such as `\n` or `\uXXXX`.

| Character in the field name | Written as | Example | Field it reads |
|---|---|---|---|
| `.` | `\.` | `$obj.key\.part` | `key.part` inside `obj` |
| `(` and `)` | `\(` and `\)` | `$obj.Group\(s\)` | `Group(s)` inside `obj` |
| `,` | `\,` | `$obj.key\,part` | `key,part` inside `obj` |
| `[` and `]` | `\[` and `\]` | `$obj.nodes\[0\].name` | `name` inside `nodes[0]`, a field whose name is literally `nodes[0]` |
| `\` | `\\` | `$obj.key\\part` | `key\part` inside `obj` |

Any other character ends the reference. Inside a helper call the reference ends at the `,` or `)` that follows it, and in a `check` expression at the operator; this is why a parenthesis, a comma or a bracket that belongs to the field name must be escaped. Brackets do not select array elements: use the numeric level (`.0`).

When a `map` or `check` list value is a reference, the whole value must be that reference. Only whitespace may follow it; anything else makes the asset fail to build, and the error gives the field, the value and the position of the first unexpected character:

| Value | Result |
|---|---|
| `$obj.name` | Accepted. |
| `$obj.name` followed by spaces | Accepted; the spaces are not part of the field name. |
| `$source.bytes + $destination.bytes` | Refused: a reference does not compute. Use a helper, for example `int_calculate(sum, $source.bytes, $destination.bytes)`. |
| `$obj.status == 'FAIL' OR ...` | Refused: a condition is written as a `check` expression, not as a list value. |
| `$obj.Group(s)` | Refused: write `$obj.Group\(s\)`. |
| `$obj.nodes[0].name` | Refused: write `$obj.nodes.0.name` for the array element, or `$obj.nodes\[0\].name` for the field named `nodes[0]`. |

```
Failed to parse helper reference 'network.bytes: $source.bytes + $destination.bytes'
Main error: End of string expected at 14
```

A value that does not start with `$` is not a reference, and a value that starts with `\$` is the literal text after the backslash.

The escapes above are written as the engine reads them. A YAML plain or single-quoted scalar keeps the backslash as it is (`group.name: $obj.Group\(s\)`); in a YAML double-quoted string and in JSON the backslash itself must be doubled (`"$obj.Group\\(s\\)"`).

The target of an operation (the field on the left) is not a reference and does not use these escapes: there, a dot separates levels, `\.` is a dot inside a field name and `\\` is a backslash; parentheses, brackets, commas and the other characters need no escape (`_tmp.Group(s): $obj.Group\(s\)`). A backslash before any other character is not supported in a target.

#### Parsing rules
When using a helper function in a map or check operation:
```yaml
target.field: helper_name(args…)
```

The arguments for `helper_name` can be references to other fields, or JSON values (string, number, boolean, array, or object). Multiple arguments should be separated by commas.

When the helper function is built, arguments are parsed in the following order:
- **Quoted argument**: `'value'` starts and ends with a single quote. `\` and `'` can be escaped.
- **Reference**: `$reference` starts with `$` and follows the [Reference syntax](#reference-syntax); it ends at the `,` or `)` after it.
- **JSON value**: An attempt is made to parse the argument as JSON (any valid JSON type).
- **Raw string**: If none of the above apply, the argument is handled as a string value. It cannot start with `'` or
  `$`, it ends at the first unescaped `,`, `)` or space, and `\` escapes `$`, `,`, `)`, `\` and a space.

Invalid escape sequences will always fail.

For example:
```yaml
target.field: "helper_name('string', $reference, 123, {\"key\": \"value\"})"
```

This call applies `helper_name` to the `target.field` with arguments:
- `'string'`: A string value.
- `$reference`: A reference to another field.
- `123`: A numeric value (valid JSON).
- `{"key": "value"}`: A JSON object.


>[!NOTE]
> `123` is a valid json, not only the objects are valid jsons according to the JSON standard,
> but also the numbers, strings, booleans and null values are valid JSON values.

When parsing a helper function inside a logical check expression the same rules apply adding that at least one argument
is expected for the helper, specifying the target field:
```yaml
check: helper_name($target.field, args…)
```

Comparison helpers can also be written as operators; the left side must be a reference:
```yaml
check: $target.field <op> <value>
```

Where value is parsed as a single helper argument following the same escaping rules and order.

Where op is any of the following:
- `==`
- `!=`
- `<`
- `<=`
- `>`
- `>=`

When using any operator other than `==`, only string or number values are allowed.

`==` compares the field with the value whatever its type (the value may also be a reference). Every other operator desugars to the typed comparison helper selected by the type of the value: `string_<op>` for a string and `number_<op>` for a number, where `<op>` is `ne` (`!=`), `lt` (`<`), `lte` (`<=`), `gt` (`>`) or `gte` (`>=`) — `check: $event.severity > 3` is `number_gt($event.severity, 3)`. The same helpers, together with `string_eq` and `number_eq`, are the form to use when the right side is a reference (`number_gt($a, $b)`).

When using the default map or check operations for string values, values are parsed according to standard YAML
(or JSON) types. If a value is a string and begins with the reference symbol `$`, it is a reference and the whole
value must be that reference: an invalid reference, or any text after it other than whitespace, makes the operation
fail to build (see [Reference syntax](#reference-syntax)).
```yaml
check:
  - target.field: <yaml_type>|<$ref>
map:
  - target.field: <yaml_type>|<$ref>
```

Below are some usage examples:

```yaml
# Example 1: Simple equality check
check: $http.request.method == "GET"

# Example 2: Comparison with an integer value
check: $event.severity > 3

# Example 3: Using a helper function in check
check: in_cidr($source.ip, '192.168.0.0/24')

```


### Definitions
To facilitate the reuse of constructors when building large assets—such as parsing code for events with common headers or repeated constructs like IP/port definitions—definitions can be introduced at the specification level. For example:
```yaml
definitions:
  header: "<@timestamp/%b %d %T> <host.hostname> <process.name>:"
  src_endpoint: <source.ip>:<source.port>
  dst_endpoint: <destination.ip>:<destination.port>
  a_list:
    - item1: value1
    - item2: value2
```

These definitions can then be referenced elsewhere:
```yaml
parse|message:
    - $header from $src_endpoint to $dst_endpoint deny
```

This approach enables text reuse within an asset. Definitions are applied at build time through interpolation and do not function as runtime variables, i.e., cannot be modified once declared.

>[!NOTE]
> The definitions are typed, respecting JSON/YAML data types. For example, you can define a YAML object or a
> numeric value and use it as an argument for helper functions, not just strings for parsing.

#### Restrictions
- **Naming**: A definition name cannot start with `$`; a name that does makes the asset fail to build.
- **Precedence**: A definition name is not checked against the schema, and a definition wins over an event field of
  the same name. In `parse|<field>` expressions and conditional-expression `check` strings, definitions are
  substituted as text before the stage is built: every `$name` not followed by a letter, digit or `_` is replaced, so
  with a definition `source`, `$source.ip` becomes the definition's value followed by `.ip`. In a helper argument, a
  `$reference` that names a definition takes the definition's typed value instead of the event field. Give
  definitions names that no field uses; write `\$name` to keep a literal `$name` in a substituted string.
- **Chaining Definitions**: Definitions can use other definitions in their values, in any order of declaration, with
  the same `$name` rule as in stages; a circular reference makes the asset fail to build.
- **Context**: Definitions can only appear on the right side of operations, meaning we can't define the structure of the document with definitions or be used inside non operational stages.
- **Scope**: Definitions are scoped to the asset where they are defined. They cannot be shared across assets.
- **Limits**: A chain of definitions referencing definitions can be at most 256 deep, a definition can expand to at most 64 KiB once its references are replaced, and the text added by expanding definitions in one asset (in other definitions and in the stages that use them) can total at most 1 MiB. An asset beyond any of them fails to build, naming the definition and the limit. These are compile-time constants, not settings.

#### Use Cases
- **Parsing Complex Logs**
  - Logs with extensive or structured headers can be broken into reusable definitions for clarity and to avoid redundancy.
  - **Example**: Defining reusable components (TYPE_FIELD, MSG_FIELD) for parsing various log formats.
- **Handling Large Value Lists**
  - When working with extensive arrays (e.g., banned IPs), definitions keep the configuration readable and maintainable.
  - **Example**: Using a predefined list of banned IPs to check against source IPs in a normalize stage.
- **Small Key-Value Databases (kvdbs)**
  - When small mappings are needed but don’t justify a full kvdb, definitions provide a lightweight alternative.
  - **Example**: Mapping log levels or event IDs to structured categories, types, and outcomes for normalization.

### Variables

Variables are temporary fields that exist for the duration of the decoder tree traversal. They are identified by
prefixing their name with an underscore `_`, following the standard field naming convention and supporting any
operation just like regular schema fields.

```
_field.name
```

Because variables live on the event document while it travels through the decoder tree, they can be written by one
decoder and read by any subsequent decoder in the same traversal — including child and sibling decoders evaluated later.
This makes them useful for passing intermediate values between decoders without polluting the final event with
non-schema fields.

Once the decoder tree has finished processing, all variables are removed from the event before it enters the enrichment
stage, unless the policy disables the cleanup (see
[Cleanup of decoder temporary variables](#cleanup-of-decoder-temporary-variables)). After this point, every field
in the event belongs to the Wazuh Common Schema (WCS).

Key characteristics:
- **Decoder-tree scoped** — Variables persist across the entire decoder tree traversal; any decoder that runs after the
  one that wrote a variable can read it.
- **Removed before enrichment** — Variables do not reach the enrichment stage or the output stage. They are cleaned up
  by the pre-enrichment cleanup step, which a policy can disable with `cleanup_decoder_variables: false`.
- **Runtime modifiable** — Unlike definitions, which are resolved at build time, variables can be written and
overwritten during event processing.

### Log Parsing

Log parsing transforms raw log entries into structured data using parser expressions. These expressions serve as an
alternative to regex: field types are predefined in the schema, so no explicit type declarations are needed.

For the complete syntax reference — literals, schema fields, temporary fields, optional fields, field choices, wildcards,
and optional groups — see the [Parse stage](#parse) in the Stage reference section, and the full
[Parsers](ref-parser.md) reference.

### Key Value Databases (KVDBs)

Key Value Databases (KVDBs) let the engine store reusable key-value maps that decoders and other assets can query through helper functions. They are intended for lookup data that changes independently from parsing logic, such as normalization tables, default field sets, or reference tables.

A KVDB is a named dictionary of entries where:

- each key is a string
- each value is a JSON value

This keeps large or frequently updated lookup data outside the decoder itself, making assets easier to maintain and reuse.

#### Common use cases

**Event enrichment and normalization**

Use a KVDB to store default values that should be merged into an event based on a code, type, or other field.

**Indicator matching**

Use a KVDB as a lookup set to check whether a field value is known, trusted, blocked, or suspicious.

**Reusable reference tables**

Use a KVDB to keep mappings such as status codes, protocol names, or bitmask tables that are shared by multiple assets.

#### KVDB structure

At a high level, helpers identify a KVDB by name and then resolve keys inside its `content` map.

Each KVDB is a single document. For example:

```yaml
id: b162e527-c155-43a3-8780-854350880f54
metadata:
  title: example_kvdb
  description: description of the kvdb
enabled: true
content:
  key_1: value_1
  key_2: 123
  key_3: true
  key_4:
    nested_field: nested_value
  key_5:
    - item_1
    - item_2
```

In this example:

- the KVDB name is `example_kvdb` (`metadata.title`, non-empty); helpers look it up by that exact string
- the lookup keys are `key_1`, `key_2`, `key_3`, `key_4`, and `key_5`
- each key stores a JSON value that can later be retrieved, matched, or merged by a helper

`id`, `metadata.title`, `enabled` and `content` are required, and `content` must be an object. Additional descriptive
metadata can be included when useful, but the important part for helper resolution is the KVDB name and its `content`
entries. A decoder can only use a KVDB that is listed, and enabled, in the `kvdbs` of its own
[integration](#integrations); otherwise the decoder fails to build (`KVDB '<name>' is not declared in the integration`,
or `KVDB '<name>' is disabled in the integration`).

#### Example: merge defaults into an event

This pattern is useful when the event already contains a code and you want to enrich it with default fields from the KVDB.

```yaml
normalize:
  - map:
      - event: kvdb_lookup_merge('event_defaults_by_code', $event.code)
```

If `event.code` is `http`, the value stored under `content.http` is merged into `event`.

#### Example: check whether a value exists in a KVDB

This pattern is useful for allowlists, blocklists, or IoC-style checks.

```yaml
check:
  - source.ip: in_kvdb('known_malicious_ips')
```

The check succeeds only if the current value of `source.ip` exists as a key in the KVDB.

#### Available helper functions

The KVDB helper reference includes functions for direct lookups, lookups of several keys at once, merges (shallow, or recursive with the optional `deep` mode), membership checks, and bitmask decoding:

- [`kvdb_lookup`](ref-helper-functions.md#kvdb_lookup)
- [`kvdb_lookup_append`](ref-helper-functions.md#kvdb_lookup_append)
- [`kvdb_lookup_merge`](ref-helper-functions.md#kvdb_lookup_merge) (with the optional `deep` mode)
- [`in_kvdb`](ref-helper-functions.md#in_kvdb)
- [`not_in_kvdb`](ref-helper-functions.md#not_in_kvdb)
- [`kvdb_decode_bitmask`](ref-helper-functions.md#kvdb_decode_bitmask)

Use this section as the conceptual overview of the asset itself, and refer to the helper reference for function-specific behavior and examples.

### Decoders

Decoders are the assets responsible for normalizing raw events into structured documents that conform to the [Wazuh Common Schema](../../glossary.md). All events enter the decoder tree through the root decoder and traverse a branch of child decoders, each contributing progressively more specialized field extraction and normalization.

The decoder tree is evaluated depth-first. After a decoder successfully processes an event, the engine evaluates that decoder's child decoders in order; only the first child that accepts the event is followed (logical OR among siblings). See [Execution Graph Summary](#execution-graph-summary) for traversal order details.


```mermaid
---
title: Decoder schema
---
kanban
  Decoder[Decoder schema]
    assetName["name"]@{ priority: 'Very Low'}
    assetMetadata["metadata"]@{ priority: 'Very Low'}
    assetParents["parents"]
    assetChecks["check"]
    decoParsers["parse|<field>"]
    decoNormalize["normalize"]
```

- **Name**: Identifies the decoder and follows the pattern `<asset_type>/<name>/<version>`. The component type is
  `decoder`. The name must have exactly these three parts, but the version is not interpreted (versioning is not
  implemented); content uses `0`.

- **Metadata**: Provides descriptive information about the decoder; the Engine does not use it. The content store
  does not keep it either: a decoder read back from the store (a `GET`) comes without `metadata` (see
  [Asset Adaptation](https://github.com/wazuh/wazuh/blob/5.0.1/src/engine/source/cmstore/README.md#asset-adaptation)
  in the content store README; whether it should be kept is unresolved). The decoder schema
  (`src/engine/ruleset/schemas/wazuh-decoders.json`, `metadata`) accepts only these fields and requires `title`,
  `author` and `description`. The Engine does not apply that schema: it accepts a decoder without
  `metadata.title` or with other metadata keys, on validation and on a policy build alike. The schema is for the
  tools that author and validate content before it reaches the Engine:
    - `title` (string): Human-readable label (e.g., `Windows Event Log Decoder`).
    - `author` (string): Author of the decoder (e.g., `Wazuh, Inc.`).
    - `description` (string): Brief description of the decoder.
    - `compatibility` (array of strings): Compatible products, versions, and formats.
    - `supports` (array of strings): Tested and supported versions (e.g., `2.2.x`, `3.x`).
    - `references` (array of strings): Links to product documentation:
      ```yaml
      - https://httpd.apache.org/docs/2.2/logs.html
      - https://httpd.apache.org/docs/2.4/logs.html
      ```
    - `documentation` (string): Further documentation for the decoder.
    - `date` and `modified` (string): Creation and last-modification dates, ISO 8601 (`2022-11-15` or
      `2022-11-15T10:00:00Z`).

- **Parents**: Defines the position of this decoder in the decoder tree. A decoder can declare multiple parents,
  meaning it can appear as a potential child under each of them. The engine evaluates sibling decoders under a parent
  as a logical OR — the first one that accepts the event is selected and the rest are skipped.

- **Check**: Evaluates conditions against the event without modifying it. If the check fails, the decoder rejects the
  event and the engine moves to the next sibling. See the [Check/Allow stage](#checkallow) for syntax details.

- **Parse|`<field>`**: Parses the raw value of `<field>` using an ordered list of parser expressions. The first
  matching expression writes its extracted values to the event; if none match, the decoder fails. See the
  [Parse stage](#parse) for syntax details.

- **Normalize**: An ordered array of normalization blocks, each containing optional `check`, `parse|<field>`, and
  `map` sub-stages. A failed block inside `normalize` does not cause the decoder to fail — it is skipped and the
  next block is evaluated. See the [Normalize/Enrichment stage](#normalizeenrichment) for details.

#### Date and timestamp handling

Decoders can parse date and timestamp fields in a wide range of formats and time zones. Field parsers for `date`-type
schema fields (e.g., `@timestamp`, `event.start`) are applied automatically when those fields appear in a
`parse|<field>` expression. Once parsed, the Engine normalizes all timestamps to UTC, ensuring consistency across
event processing and indexing. For the full list of supported formats and parameters, see the
[date parser documentation](ref-parser.md#date-parser).

#### Geolocation

Decoders can enrich events with geographic location and ASN data using the
[MaxMind GeoLite databases](https://www.maxmind.com/). The `geoip` helper function is used inside a `map` stage to
look up an IP address field and write location context into the event. For usage and parameters, see the
[geoip helper documentation](ref-helper-functions.md#geoip). The databases themselves are downloaded and refreshed
by the engine's GeoIP synchronization (the `analysisd.geo_*` settings in
[Geo](configuration.md#geo)).

#### Example Decoder

The following decoder handles Linux authentication logs (`/var/log/auth.log` style). It is a child of
`decoder/syslog/0` and matches events produced by common authentication processes (sshd, sudo, PAM, etc.).

Key aspects to note:

- The top-level `check` uses a **definition** (`$isAuthProcess`) to keep the long OR condition readable.
- The first `normalize` block unconditionally (`map` only, no `check`) sets the base event fields.
- Subsequent blocks each have their own `check` to handle specific sub-events: SSH sessions, sudo commands,
  PAM actions, and user/group management. A block whose `check` fails is simply skipped.
- Temporary variables (prefixed `_`, e.g., `_system.auth.ssh.event`) carry intermediate parsed values
  through the decoder tree and are cleaned up before enrichment.

```yaml
name: "decoder/system-auth/0"
metadata:
  author: "Wazuh, Inc."
  date: "2023-05-15"
  description: "Decoder for system authenticated action logs."
  modified: "2026-03-20"
  references:
    - "https://www.loggly.com/ultimate-guide/linux-logging-basics/"
  title: "system-auth logs"
id: "38add1bc-5bbc-4259-b06d-29069956b038"
enabled: true
parents:
  - "decoder/syslog/0"
definitions:
  isAuthProcess: >-
    $process.name == sshd OR $process.name == sudo OR $process.name == groupadd
    OR $process.name == useradd OR $process.name == groupdel OR $process.name == groupmod
    OR $process.name == userdel OR $process.name == usermod OR $process.name == CRON
check: "$isAuthProcess"
normalize:
  # --- Block 1: set base event fields unconditionally ---
  - map:
      - event.dataset: "system-auth"
      - event.kind: "event"
      - event.outcome: "success"

  # --- Block 2: parse SSH-specific messages ---
  - check:
      - process.name: "sshd"
    parse|message:
      - "<_system.auth.ssh.event> <_system.auth.ssh.method> for (?invalid user )<user.name> from <source.ip> port <source.port> ssh2(?:<~>)"
      - "<_system.auth.ssh.event> user <user.name> from <source.ip>(? port <source.port>)"
      - "Did not receive identification string from <source.ip>"
      - "subsystem request for <_system.auth.ssh.subsystem> by user <user.name>"

  # --- Block 3: SSH login success / new session ---
  - check: "$_system.auth.ssh.event == Accepted OR $_system.auth.ssh.event == USER_PROCESS"
    map:
      - event.action: "logged-in"
      - event.category: "array_append(authentication, session)"
      - event.outcome: "success"
      - event.type: "array_append(info)"

  # --- Block 4: SSH logout / session end ---
  - check: "$_system.auth.ssh.event == DEAD_PROCESS OR $_system.auth.ssh.event == disconnect"
    map:
      - event.action: "logged-out"
      - event.category: "array_append(authentication, session)"
      - event.outcome: "success"
      - event.type: "array_append(end)"

  # --- Block 5: SSH authentication failure ---
  - check: "$_system.auth.ssh.event == Invalid OR $_system.auth.ssh.event == Failed OR $_system.auth.ssh.event == failures OR $_system.auth.ssh.event == fatal"
    map:
      - event.action: "authentication-failure"
      - event.category: "array_append(authentication)"
      - event.outcome: "failure"
      - event.type: "array_append(info)"

  # --- Block 6: sudo commands ---
  - check:
      - process.name: "sudo"
    parse|message:
      - "<user.name> : <_system.auth.sudo.error> ; TTY=<_system.auth.sudo.tty> ; PWD=<_system.auth.sudo.pwd> ; USER=<user.effective.name> ; COMMAND=<_system.auth.sudo.command>"
      - "<user.name> : TTY=<_system.auth.sudo.tty> ; PWD=<_system.auth.sudo.pwd> ; USER=<user.effective.name> ; COMMAND=<_system.auth.sudo.command>"
    map:
      - event.action: "sudo"
      - event.category: "array_append(authentication, process)"
      - event.type: "array_append(start)"

  # --- Block 7–8: session open / close (generic) ---
  - check:
      - message: "contains(\"session opened\")"
    map:
      - event.action: "logged-in"
      - event.type: "array_append(start)"
  - check:
      - message: "contains(\"session closed\")"
    map:
      - event.action: "logged-out"
      - event.type: "array_append(end)"

  # --- Block 9: PAM authentication ---
  - check:
      - message: "contains(pam_unix)"
    parse|message:
      - "pam_unix\\(<~>:<~>\\): authentication <_system.auth.pam.session.action>; logname=<?_system.auth.pam.foruser.name> uid=<?user.id> euid=<?user.effective.id> tty=<?_system.auth.pam.tty> ruser=<?_system.auth.pam.remote.user> rhost=<?source.ip>  user=<?user.name>"
    map:
      - event.category: "array_append(authentication)"
      - event.type: "array_append(info)"

  # --- Block 10: PAM session open/close ---
  - check:
      - message: "contains(pam_unix)"
    parse|message:
      - "pam_unix\\(<~>:<~>\\): session <_system.auth.pam.session.action> for user <_system.auth.pam.foruser.name> by <_system.auth.pam.byuser.name>\\(uid=<user.id>\\)"
      - "pam_unix\\(<~>:<~>\\): session <_system.auth.pam.session.action> for user <_system.auth.pam.foruser.name>"
    map:
      - event.category: "array_append(session)"

  # --- Block 11: user/group management ---
  - check: "$process.name == groupadd OR $process.name == useradd"
    parse|message:
      - "new group: name=<group.name>, GID=<group.id>"
      - "new user: name=<user.name>, UID=<user.id>, GID=<group.id>, home=<_system.auth.useradd.home>, shell=<_system.auth.useradd.shell>(?,<~>)"
  - check: "$process.name == userdel OR $process.name == usermod"
    parse|message:
      - "<~> user '<user.name>'"
  - check: "$process.name == groupadd OR $process.name == groupdel OR $process.name == groupmod OR $process.name == useradd OR $process.name == userdel OR $process.name == usermod"
    map:
      - event.category: "array_append(iam)"
  - check: "$process.name == useradd OR $process.name == userdel OR $process.name == usermod"
    map:
      - event.type: "array_append(user)"
  - check: "$process.name == groupadd OR $process.name == groupdel OR $process.name == groupmod"
    map:
      - event.type: "array_append(group)"

  # --- Block 12: final field cleanup and catch-all mappings ---
  - map:
      - user.name: "replace(\", '')"
      - user.name: "replace(\"'\", '')"
      - user.effective.name: "replace(\", '')"
      - user.effective.name: "replace(\"'\", '')"
      - source.address: "$source.ip"
      - related.user: "array_append_any($user.name, $user.effective.name)"
      - related.ip: "array_append($source.ip)"
      - process.command_line: "$_system.auth.sudo.command"
      - process.working_directory: "$_system.auth.sudo.pwd"
  - check: "exists($source.address) AND NOT is_ipv4($source.address) AND NOT is_ipv6($source.address) AND contains($source.address, \".\")"
    map:
      - source.domain: "parse_fqdn($source.address)"
```

### Outputs

Outputs are the last stage of the policy pipeline. They receive the fully decoded and enriched event and deliver it
to one or more configured destinations (`wazuh-indexer` or a file). All active output
assets receive the event simultaneously — the broadcaster pattern described in [Output process](#output-process).


```mermaid
---
title: Output schema
---
kanban
  Output[Output schema]
    assetName["name"]@{ priority: 'Very Low'}
    assetMetadata["metadata"]@{ priority: 'Very Low'}
    assetParents["parents"]
    OutputOutputs["outputs"]
```

- **Name**: Identifies the output and follows the pattern `<asset_type>/<name>/<version>`. The component type is
  `output`. The name must have exactly these three parts, but the version is not interpreted; content uses `0`.

- **Metadata**: Provides descriptive information about the output; the Engine does not use it. The outputs shipped
  in `src/engine/ruleset/outputs/` use `module`, `title`, `description`, `compatibility`, `versions`, `author`
  and `references`.

- **Parents**: Defines the position of this output in the output graph. An output can declare multiple parents.
  Unlike the decoder tree (OR traversal), all active output assets under a parent are evaluated — the event is
  broadcast to every matching output.

- **Outputs**: The delivery stage. Defines how the event is sent to its destination. Each entry can be a direct
  output operation (e.g., `wazuh-indexer:`, `file:`) or a `first_of` block with conditional branching. Cannot
  modify the event. See the [Outputs stage](#output) for syntax details.

### Filters

Filters are assets with a single stage (`check`) used to evaluate conditions without modifying the event. They do not support `parse|*` or `normalize` stages.

A key an asset type does not take is refused when a single asset is stored or validated through the content API
(`POST /content/validate/resource`, a resource upsert, a namespace import without `force`),
whether it is a stage of another type (a `normalize` in a filter, a top-level `check` in an output) or a
misspelt one: `<Type> document has the unsupported key '<key>' (supported: ...)`. A decoder takes `name`, `id`,
`enabled`, `metadata`, `parents`, `definitions`, `check`, `parse|<field>` and `normalize`; a filter `name`, `id`,
`enabled`, `type`, `metadata`, `parents`, `definitions` and `check`; an output `name`, `id`, `enabled`, `metadata`,
`parents`, `definitions` and `outputs`. A key longer than 128 characters is cut in the message. A whole space
loaded from the indexer keeps the tolerant reading, where such a key is dropped: a synchronized space,
`POST /content/validate/policy` and a namespace import with `force`. An output file of the outputs directory is
judged as described in [Outputs stage](#output).

A policy lists its filters in its `filters` array. Each filter's `type` places it in the pipeline: `pre-filter`
filters decide whether an event reaches the decoders, `post-filter` filters whether it reaches the outputs. When a
policy has several filters of the same type, the event passes if any of them accepts it. An event a filter rejects is
counted in `space.<space>.events.discarded.prefilter` or `space.<space>.events.discarded.postfilter`.


```mermaid
---
title: Filter schema
---
kanban
  Output[Filter schema]
    assetName["name"]@{ priority: 'Very Low'}
    assetId["id"]@{ priority: 'Very Low'}
    assetEnabled["enabled"]@{ priority: 'Very Low'}
    assetType["type"]@{ priority: 'Very Low'}
    assetMetadata["metadata"]@{ priority: 'Very Low'}
    %% assetParents["parents"]
    assetChecks["check"]
```

- **Name**: Identifies the filter and follows the pattern `<asset_type>/<name>/<version>`. The name is unique among
  the filters of a space. The component type is `filter`. The name must have exactly these three parts, but the
  version is not interpreted; content uses `0`.

- **ID**: Unique identifier for the filter. It is opaque to the Engine: any UUID version or other format is accepted (non-empty, at most 256 characters, no control characters).

- **Enabled**: Boolean flag to enable or disable the filter.

- **Type**: Defines when the filter is executed in the pipeline:
  - `pre-filter`: evaluated before decoders.
  - `post-filter`: evaluated after enrichment, before the outputs.

- **Metadata**: Provides descriptive information about the filter. The filter schema
  (`src/engine/ruleset/schemas/wazuh-filters.json`) requires `title`, `author` and `description` and also accepts
  `date` and `modified` (ISO 8601 date-time, `2024-01-31T00:00:00Z`), `references`, `documentation`,
  `compatibility` and `supports`. This metadata does not affect processing stages.

- **Check**: Evaluates conditions against the event without modifying it. If the check fails, the event is blocked.
  See the [Check/Allow stage](#checkallow) for syntax details.

#### Example Filter

```yaml
name: filter/prefilter/0
id: fef71314-00c6-41f5-ab26-15e271e9f913
enabled: true
type: pre-filter
metadata:
  title: Platform filter
  description: Filter events by platform
  compatibility:
    - Wazuh 5.*
  supports:
    - Wazuh 5.*
  author: Wazuh, Inc.
  date: "2024-01-31T00:00:00Z"
  references:
    - https://documentation.wazuh.com/
check: $host.os.platform == 'ubuntu'
```

> [!NOTE]
> Filters normally declare no parents: the policy evaluates them before the decoders or before the outputs
> depending on the `type` field.

## Stage reference

### Check/Allow
The check stage is a preliminary stage in the asset processing sequence, designed to assess whether an event meets specific conditions without modifying the event itself. Filters events based on predefined criteria, ensuring that only relevant events trigger the subsequent stages like parse or normalize.

There are two ways to define conditions in a stage check: through a **condition list** or a **conditional expression** string.

#### Condition list
In a condition list, each condition is described with a pair `property:value`. Here, `property` is the name of any field, and `value` is the condition that the field must meet.

The event is filtered through all listed conditions, and only events that satisfy all conditions in order are processed further.

Depending on the value, the condition to test is:
- **JSON value**: Tests that the field contains a specific value.
- **Field reference**: Checks that the event contains the field denoted by the reference, and both fields have the same value. A reference is formatted as `$field.name` (see [Reference syntax](#reference-syntax)).
- **Helper function**: Executes a conditional operation on the field, specified by `helper_name(args…)`.

Example checklist:
```yaml
check:
  - event.kind: event
  - user.name: $user.effective.name
  - event.original: exists()
  - process.pid: 1234
```

All conditions must be met for the event to pass through the check stage. If any condition fails, the event is not processed further.

> [!NOTE]
> `process.pid: 1234` is not the same as `process.pid: "1234"`: the first one is a number and the second one is a
> string. A literal is validated against the field's schema type when the asset is built, so `process.pid: "1234"`
> (a string for a `long` field) makes the asset fail to build.

#### Conditional expression
For scenarios requiring complex conditions, a conditional expression allows for more nuanced logic. This string uses a subset of first-order logic language, including logical connectives and support for grouping through parentheses.

Logical Connectives:
- Negation (`NOT`)
- Conjunction (`AND`)
- Disjunction (`OR`)

These connectives facilitate writing conditions between terms where a term can be:
- Value comparison: Formatted as `<$field><op><value>`.
- Helper function: Expressed as `<helper_name>(<field>, args...)`; a field alone is not a term, so write
  `exists($field)` to test that it is present.

Supported Operators:
- `==` applies to every data type, and its value may be a reference.
- `!=`, `<=`, `<`, `>=`, `>` take a string (compared lexicographically) or a number literal; for a reference use the
  typed helpers (`number_gt($a, $b)`), see [Parsing rules](#parsing-rules).

Nesting limit: a conditional expression can have at most 256 operators one inside another. The count is taken on
the expression after its [definitions](#definitions) are replaced. Every `AND`, `OR` and `NOT` between the outermost
operator and a term counts; parentheses do not count by themselves. A chain of the same operator counts one level
per operator (`a AND b AND c` has two), so a single chain of more than 257 terms is over the limit. Split a long
chain into groups in parentheses: `(a OR b OR c) OR (d OR e OR f)` has three levels where the flat chain has five,
because a path goes through only one of the groups. A conjunction can also be written as a
[condition list](#condition-list). An asset whose expression is over the limit fails to build with
`Expression nesting depth exceeds the limit (256)`. The limit is a compile-time constant, not a setting.

An asset that was stored before the limit existed is not rejected again when it is read: if it is over the limit,
the routes and tester sessions of its namespace are listed as `DISABLED` once the engine starts.

- In a space that the [content synchronization](#synchronization-process) manages, such as `custom`, the log names
  the asset and the reason. The synchronization finds that the route is not enabled and retries periodically (every
  30 seconds by default; see [Synchronization](configuration.md#synchronization)). Each attempt to build the
  over-limit policy logs `[CM::Sync] Failed to sync namespace in route for space '<space>': …` at `ERROR`, ending
  with the build error. None of the content of that space processes events until the asset is corrected in the
  indexer; the next cycle that downloads the space then enables its route, with no reload.
- In any other namespace nothing in the log names them. Reloading one of them (`/_internal/router/route/reload`,
  `/_internal/tester/session/reload`) returns the build error with the asset and the expression.

Examples of conditional expressions:
```yaml
check: $event.kind=="event" AND $event.action=="change" AND ($registry.path=="/some/path" OR $registry.path=="/some/other/path")
```

```yaml
check: number_lt($http.response.status_code, 400)
```

```yaml
check: $wazuh.protocol.location == /var/log/apache2/access.log OR $wazuh.protocol.location == /var/log/httpd/access_log
```

### Parse
Executes a series of parsing expressions that transform the event's original message into clearly defined data fields. The parsing operations are processed in sequence, with each operation attempted until one succeeds. If an operation succeeds, subsequent operations in the list are skipped.

If all operations fail, the stage fails. At the top level of a decoder the decoder then fails; inside a `normalize`
block the rest of that block (its `map`) is skipped and the next block runs.

For a complete list of parsers check the [Parsers](ref-parser.md) reference.

#### Parser expression
Parser expressions facilitate the transformation of log entries into structured objects, offering an alternative to Grok by eliminating the need for explicit type declarations as these are predefined in the schema. Instead of regular expressions, these expressions utilize tailored parsers, enhancing precision.

The parser expressions are composed of various tokens or expressions, where these expressions can be any one of the following:
- **Literals**, Direct characters that match input text exactly. The characters used by other tokens must be escaped with `\` inside a literal: `<`, `?`, `(`, `)` and `\` itself.

  E.g.: The following expression will match exactly that in the log line
`[Fri Sep 09 10:42:29.902022 2011] [core:error]`
- **Fields**, are expressions of the form  `<[?]field_name[/param1…]>`, where we can identify 4 different types of field expressions:
  - **Schema fields**: Directly correspond to fields defined in the schema, with the engine automatically applying the appropriate parser and can have parameters depending on the parser.

     E.g.: `<source.ip>` will match any IPv4 or IPv6 and map it to the field `source.ip`.
  - **Temporary fields**: Fields that are not in the schema must be temporary fields, whose first path segment starts
    with `_` (see [Variables](#variables)); any other non-schema name makes the asset fail to build. They use the text
    parser unless the first parameter names another parser; a first parameter that is not a parser name makes the
    asset fail to build (`Parser type '<name>' not found`). They are removed before enrichment (unless the
    policy disables the cleanup), so they do not reach the index.

    E.g.: `<_custom_field/long>` will match any number and map it to the field `_custom_field`.
  - **Optional fields**: we indicate that a field parse expression is optional writing the interrogation symbol `?` at the beginning of the expression. If the parsing fails it will continue with the next expressions.

    E.g.: `<_field1>|<?_field2>|<_field3>` will match anything between `|` symbols three times, and the second may be empty or not.
  - **Field choice**: Expresses a choice between two field expressions, meaning one of the fields must match. We write two field expressions splitted by the interrogation symbol `?`. As the first choice we can only use parsers that do not require end token, if we use one that does the expression will fail to compile because the end tokens are not sent to the parser.

    E.g.: `<source.ip>?<~/literal/->` will match an IP and map it to source ip or a hyphen, skipping it.

    Note: a literal `?` must always be escaped, so `<source.ip>\?...` matches an IP followed by a question mark.
- `Wildcards`, follows the same syntax and behaves the same as a temporary field but has no name and does not map to any field. It is used to parse some pattern without extracting. Can be a optional or in a field choice also.

  E.g.:`<~/byte>` will parse a byte value and continue.

  E.g.:`Error Code: <~/long> Description: <message>` Here, `<~/long>` uses a wildcard to parse an integer error code that isn’t mapped to any field, essentially ignoring it while capturing the subsequent error description into message.
- **Optional groups**, make a logpar subexpression optional. The optional expression is denoted with `(?sub_expression)`. Used to make some more complex patterns optional where a simple optional field won’t suffice. It can contains any valid logpar expression with the exception of another optional group. An optional group can not contains another group, and two optional groups may not appear in a row.

  E.g.:`[<source.ip>(?:<source.port>)]` will match any ip address optionally followed by a port separated by double dots, and being between brackets.

**Examples**:

This expression will capture an IP address or hostname into `client.ip` or `client.address`, and optionally capture a port into `server.port` if it is present.
```yaml
<client.ip>?<client.address> connected to <server.ip>(?:<server.port>)
```

Apache error parser:
```yaml
# [Mon Dec 26 16:15:55.103522 2016] [mpm_prefork:notice] [pid 11379] AH00163: Apache/2.4.23 (Unix) configured -- resuming normal operations
# [Mon Dec 26 16:15:55.103786 2016] [core:notice] [pid 11379] AH00094: Command line: '/usr/local/Cellar/httpd24/2.4.23_2/bin/httpd'
# [Wed Oct 20 19:20:59.121211 2021] [rewrite:trace3] [pid 121591:tid 140413273032448] mod_rewrite.c(470): [client 10.121.192.8:38350] 10.121.192.8 - - [dev.elastic.co/sid#55a374e851c8][rid#7fb438083ac0/initial] applying pattern '^/import/?(.*)$' to uri '/'
# [Wed Oct 20 19:20:59.121211 2021] [rewrite:trace3] [pid 121591:tid 140413273032448] mod_rewrite.c(470): [client milo.dom.com:513] 10.121.192.8 - - [dev.elastic.co/sid#55a374e851c8][rid#7fb438083ac0/initial] applying pattern '^/import/?(.*)$' to uri '/'
# [Mon Dec 26 16:22:08 2016] [error] [client 192.168.33.1] File does not exist: /var/www/favicon.ico
# [Fri Sep 09 10:42:29.902022 2011] [core:error] [pid 35708:tid 4328636416] [client 89.160.20.112] File does not exist: /usr/local/apache2/htdocs/favicon.ico
# [Thu Jun 27 06:58:09.169510 2019] [include:warn] [pid 15934] [client 67.43.156.12:12345] AH01374: mod_include: Options +Includes (or IncludesNoExec) wasn't set, INCLUDES filter removed: /test.html
# [Mon Dec 26 16:17:53 2016] [notice] Apache/2.2.22 (Ubuntu) configured -- resuming normal operations
# [Mon Dec 26 16:22:00 2016] [error] [client 192.168.33.1] File does not exist: /var/www/favicon.ico, referer: http://192.168.33.72/
# [Mon Dec 26 16:22:08 2016] [error] [client 192.168.33.1] File does not exist: /var/www/favicon.ico
parse|event.original:
    - "[<@timestamp/Mon Dec 26 16:22:00 2016>] [<log.level>] [client <source.address>(?:<source.port>)] <message>"

    - "[<@timestamp/%a %b %d %T %Y/en_US.UTF-8>] [<~>:<log.level>] [pid <process.pid>(?:tid <process.thread.id>)] [client <source.address>(?:<source.port>)] <message>"

    - "[<@timestamp/%a %b %d %T %Y/en_US.UTF-8>] [<~>:<log.level>] [pid <process.pid>(?:tid <process.thread.id>)] <message>"
```

#### Schema fields and parsers
Fields within the schema are bound to specific parsers that ensure the data matches the expected format. For example, date fields may require a specific time format, which is denoted using parameters following the field name in the format `<field_name/param_0/param_n>`. This allows for flexible data validation against predefined types or custom formats specified by additional parameters.

For standard fields defined in the schema, each field type has an associated parser. For instance, a field of type long (like `event.severity`) will utilize a numeric parser.

Temporary fields (not defined in the schema, first segment starting with `_`) default to using the text parser, which continues parsing until a specified delimiter or the end of the log entry. Fields at the end of a parser expression are interpreted as catch-all, capturing all remaining text in the log entry. This approach facilitates partial parsing where full matching is not required, ensuring flexibility in log analysis.

For example,  the case of `<_tmp_field>c` this will parse everything until character `c` is found. It is possible to specify the parser name as the first argument, for example `<_tmp_field/ip>c` will use the ip parser instead of the text parser. It is also possible to pass parameters to the parser, for example `<_tmp_field/date/RFC822>c` parses the timestamp using the RFC822 format.

#### End tokens and field expressions
Some parsers need an anchor token to stop parsing, i.e. the text parser used by default in all temporary fields will parse any character until the end token is found. The end token is the literal following the field expression, or if the field expression is at the end it will parse the remaining string.

E.g.:`<_header>:<message>` will parse and capture any text up to a double dots in the `_header` field, and the remaining of the log will be captured in the message field.

This implicates that two field expressions must be splited by a literal unless the first one does not need an end token, while `<_custom/long><~>` is valid, as the long parsers does not need end token, `<_text><~>` will be invalid.

In choice expressions only the second field expression receives the end token, the literal right after it; the first one receives none, so it must use a parser that needs no end token. E.g., `<_custom/long>?<~>|` is valid (the long parser needs no end token, and the text parser of `<~>` stops at `|`), while `<_custom_text>?<~>|` fails to build, as the text parser of `<_custom_text>` gets no end token.

In optional group expressions, i.e. when a field is followed by an optional group, there are multiple end tokens. The literal at the beginning of the optional group and the literal right after the group, meaning if a field needs an end token and is followed by an optional group, the group must start with a literal and a literal must appear right after the group.

E.g.: `<_custom_text>(?|<_opt/long>):`, in this case the text parser will try to search for a `|`, so the optional group can be parsed, and if the optional group fails, then the text parser will use the symbol `:` as end token.


### Map
Executes each operation of the list in order until the last operation. If any operation fails, it continues with the next one.

If all operations fail the stage is not marked as failed and continues to the next stage.

**Type Validation**:
- The target must be a schema field or a temporary field (first segment starting with `_`, see
  [Variables](#variables)); any other target makes the asset fail to build. A temporary field can store any value
  without additional type checks.
- When mapping a field that belongs to the schema, a validation is performed based on the field’s type (e.g.,
  `source.ip` → IP, `event.start` → timestamp).
  - If a fixed value is provided at build time and its type is invalid, the asset build fails immediately.
  - If the value is dynamically obtained, for example from a helper or another schema field, and it eventually fails
    type validation, it will fail at runtime. The field is then left unmapped to maintain the event’s integrity.
- An object written into a schema field that declares sub-fields (`dns`, `network`, `observer`, ...) is checked
  member by member against those sub-fields, at every level of the schema below the field: a member that is not in
  the schema, or whose value does not pass the validation of its type, makes the whole assignment fail, the same
  as writing that member by its full path. This applies to an object, or an array of objects, mapped from a
  reference or returned by a helper (runtime; the field is left unmapped), to `rename`, `merge` and the `parse_*`
  helpers when their target is such a field (runtime; the operation fails and the event is left as it was), and to
  a fixed value (the asset build fails). A member name with dots is read as a path (`{"question.name": ...}` under
  `dns` is `dns.question.name`), and an item written by its index (`dns.answers.0`) is checked like the field.
  Schema fields of type `flat_object`, and `object` fields without declared
  sub-fields (`labels`), accept any member.

Example:

```yaml
- map:
    - event.kind: event
    - event.dataset: apache.access
    - event.category: array_append('web')
    - event.module: apache
    - service.type: apache
    - event.outcome: success
```


### Normalize/Enrichment
The normalize stage is where the event undergoes transformations and adjustments after passing through the check and parse stages successfully. Composed of a list of sub-stages that are executed in the specified order. These sub-stages can include operations such as check, parse, and map, and run in that order within a block (see [Stages](#stages)).
- **Check**: Applies conditional checks within the normalize context to determine if subsequent mappings or parsing should be executed.
- **Parse**: Further decomposes and extracts fields from the event data if required.
- **Map**: Transforms and assigns new values to fields in the event based on predefined rules.

Each set of sub-stages is processed sequentially. If a check and parse within a normalization block is successful, the corresponding map is executed, replicating the check, parse, and normalize stages of the asset.

Example:
```yaml
normalize:
  - map:
      - event.dataset: sysmon
      - event.kind: event

  # Only maps network.protocol if event.code is 22
  - check: $event.code == '22'
    map:
      - network.protocol: dns

  # Only maps related.user if the check and parse stages succeeded
  - check: $event.outcome == failure
    parse|message:
      - "[<error.code>] <_affected_users>"
    map:
      - related.user: split($_affected_users, ',')
```

### Output
The Output Stage allows you to specify and configure the different outputs, defining the final destinations for events before they leave the Engine.
```yaml
outputs:
  - output_name: configuration
```

For more details on the available output types and configurations, refer to [output documentation](ref-output.md).

## Parsers

### Schema parsers
These parsers are used automatically when a field of its type is used in a logpar expression.

For example, if you use the field `<event.start>` which is of type `date`, it will be parsed automatically by the date parser.

These parsers will generate fields which are type-compatible with Wazuh Indexer.

| Type        | Parser       | Description                                                                                          |
|-------------|--------------|------------------------------------------------------------------------------------------------------|
| boolean     | bool         | `true` or `false`, in any letter case.                                                               |
| float       | float        | Codified as decimal representation in string format. A single-precision 32-bit IEEE 754 floating point number, restricted to finite values. |
| scaled_float| scaled_float | Codified as decimal representation in string format. The scaling factor is defined in the schema.    |
| double      | double       | Codified as decimal representation in string format. A double-precision 64-bit IEEE 754 floating point number, restricted to finite values. |
| half_float  | half_float   | Codified as decimal representation in string format. A half-precision floating point number, `-65504` to `65504`. |
| long        | long         | Codified as decimal representation in string format. A signed 64-bit integer with a minimum value of `-2^63` and a maximum value of `2^63-1`. |
| unsigned_long, token_count | unsigned_long | Codified as decimal representation in string format. An unsigned 64-bit integer, `0` to `2^64-1`. |
| integer     | integer      | Codified as decimal representation in string format. A signed 32-bit integer, `-2^31` to `2^31-1`. |
| short       | short        | Codified as decimal representation in string format. A signed 16-bit integer, `-32768` to `32767`. |
| byte        | byte         | Codified as a decimal representation in string format. A signed 8-bit integer with a minimum value of `-128` and a maximum value of `127`. |
| object      | -            | -                                                                                                    |
| nested      | -            | -                                                                                                    |
| text, keyword, wildcard, match_only_text, constant_keyword, completion, search_as_you_type, semantic | text | A string sequence of characters that represent full-text values.                                     |
| ip          | ip           | A string with IPv4 or IPv6 address.                                                                  |
| date, date_nanos | date    | Date codified as string. All dates are converted to a unified date in UTC timezone.                  |
| geo_point   | -            | -                                                                                                    |
| binary      | binary       | A codified base64 string.                                                                            |

A field whose type has no parser (`object`, `nested`, `geo_point`, `flat_object`, the range types, ...) cannot be the
target of a field expression. The `uri` and `useragent` parsers, which build an object from a URL or a user-agent
string, are bound to no schema type: the shipped `schema/wazuh-logpar-overrides/0` document, which could bind a field
to another parser, is empty, so they are used only when named explicitly in a temporary field (`<_url/uri>`,
`<_ua/useragent>`). Every parser is described in the [Parsers](ref-parser.md) reference.

## Metrics

The metrics module provides a lightweight and high-performance way to observe the runtime behavior of the system.

It is designed for scenarios where metrics are updated very frequently, including hot paths, while keeping registration, lookup, reads, and export simple and thread-safe.

Metrics help answer questions such as:

- How many events has the system received?
- How many events were processed or dropped?
- How full are the internal queues?
- What is the recent event throughput?
- How is each space behaving independently?

Metrics are read through the engine API (`/metrics/list`, `/metrics/get`, `/metrics/dump`, `/metrics/enable`),
described in the [Public API Reference](public-api-reference.md); see
[Performance metrics](configuration.md#performance-metrics) for ready-to-use calls.

---

### Overview

The module supports three metric families plus a sliding-window rate helper:

- **Counter**
- **Gauge**
- **Pull metric**
- **Sliding-window rate** (used for EPS calculations)

```mermaid
flowchart TD
    A[Metrics module] --> B[Counter]
    A --> C[Gauge]
    A --> D[Pull metric]
    A --> E[Sliding-window rate]

    B --> B1[Monotonically increasing values]
    C --> C1[Values that go up or down]
    D --> D1[Read values from callbacks on demand]
    E --> E1[Average events per second over time windows]
```

---

### Metric types

#### Counter

A counter is a metric that only increases over time.

It is used to accumulate occurrences or quantities since process start.

Typical examples include:

- total events received
- total events processed
- total dropped events
- total bytes received

Counters are the correct choice when the value represents a lifetime total.

##### Typical use cases

- counting processed events
- counting dropped events
- counting received bytes
- counting unclassified or discarded events per space

---

#### Gauge

A gauge is a metric whose value may increase or decrease.

It is used to represent the current state of something at a given moment.

Typical examples include:

- current queue size
- current number of elements waiting in a buffer
- current active amount of some resource

Gauges are useful when the value represents a snapshot rather than an accumulated total.

##### Typical use cases

- queue size
- active items in memory
- current occupancy of a component

---

#### Pull metric

A pull metric does not maintain its own internal state. Instead, it executes a callback whenever the metric value is read.

This avoids duplicating data that is already maintained elsewhere in the system.

A pull metric is useful when a component already knows its own state and the metrics system only needs to expose it.

##### Typical use cases

- queue size obtained directly from a queue object
- usage percentage derived from current size and capacity
- derived values computed on demand

##### Notes

- pull metrics have effectively zero update overhead because they are evaluated only when read
- if the callback throws, the metric returns `0` instead of propagating the failure
- pull metrics behave as read-only views

---

#### Sliding-window rate

The module also provides a sliding-window rate calculator for throughput metrics.

It is used to compute **events per second (EPS)** over recent time windows instead of only exposing cumulative totals.

The implementation uses a circular buffer with one bucket per second.

Supported window range:

- **1 second resolution**
- **up to 31 minutes**

This is especially useful to monitor short-term activity and traffic trends.

##### Typical use cases

- EPS over the last 1 minute
- EPS over the last 5 minutes
- EPS over the last 30 minutes
- burst detection
- throughput trend monitoring

```mermaid
flowchart LR
    A[Incoming events] --> B[Sliding window buckets]
    B --> C[1-minute EPS]
    B --> D[5-minute EPS]
    B --> E[30-minute EPS]
```

---

### Available metric names

The following metric names are defined by the module.

---

#### Indexer metrics

##### `indexer.queue.size`

Bytes the engine currently retains for the indexer: the sum of the retained bytes of the `events` and `raw` buckets (payload bytes, without the per-operation reserve).

**Used for:** monitoring queue growth and backpressure.

---

##### `indexer.queue.usage.percent`

How close the writes are to dropping new events, as a percentage capped at 100: the larger of (a) the fullest write bucket, the charge of the `events` or `raw` bucket divided by its quota (`analysisd.indexer_queue_max_bytes`, or `analysisd.indexer_client_global_quota_bytes` when that one is `0` or above it), and (b) the shared budget, the charge of both buckets divided by the smaller of the sum of their quotas and `analysisd.indexer_client_global_quota_bytes`. It reaches 100 as soon as one bucket is full, even if the other one is empty, or as soon as the global quota is used up by both buckets together; either way new events are being dropped. Term (b) only matters when twice the bucket quota exceeds the global quota, for example with `analysisd.indexer_queue_max_bytes` set to `0`; with the defaults (64 MiB per bucket, 256 MiB global) the metric is the fullest bucket. The charge is what the quota is consumed with, so it includes the reserve of every queued operation (see [Indexer connector settings](configuration.md#indexer-connector-settings)). It is `0` once the engine has shut its writes down.

**Used for:** identifying queue saturation risk.

---

##### `indexer.events.dropped`

Total number of events the engine wanted to index and that did not reach the indexer: the sum of the dropped, failed and rejected operations of the `events` and `raw` buckets. It counts events refused because the bucket quota was full (`DropNewest`), events refused while the writes were closed or the indexer unavailable, events of a `_bulk` that failed for good (a `4xx` other than those retried) or that the indexer rejected as too large (413) when they could not be split further, events offered after the writes closed at shutdown, and events dropped before posting because a document `_id` could not be generated (in practice only when a thread draws its random prefix and the random source fails, or when memory runs out) or because posting them failed before the client admitted them (memory running out). Items the indexer rejected for good inside a `_bulk` it accepted (a mapping rejection, a missing index) are counted too, one per event. Events still pending when the engine stops are discarded but not counted here: once the writes close, the counter keeps the value it had at that moment. The log reports them instead: the indexer client's last summary at shutdown includes the engine's buckets, with the discarded events under the `shutdown` cause and in the `dropped` total (for example `Indexer client bucket 'analysisd/events' unsuccessful operations in the last 2 s: shutdown=3.`).

This is a change of meaning from earlier versions, where the counter only included events refused by a full queue and batches discarded after a final `_bulk` status.

The three metrics `indexer.queue.size`, `indexer.queue.usage.percent` and `indexer.events.dropped` keep their names, and `indexer.events.requeued` and `indexer.events.deduplicated` read the same snapshot. They are read from one snapshot of the writes, refreshed at most once per second, so two scrapes less than a second apart report the same values. The snapshot also lags the router: the indexer client admits the events of each router worker in batches, so an event is counted in `indexer.queue.size`, `indexer.queue.usage.percent` and the quota-full part of `indexer.events.dropped` only when its batch is admitted, up to 64 events per worker (and per bucket) or about 1 ms after it was offered. While they wait, those batched events are outside the quota: per bucket they hold at most half of the bucket's effective quota of extra memory (see [Indexer connector settings](configuration.md#indexer-connector-settings)).

**Used for:** detecting loss conditions and overload situations.

---

##### `indexer.events.requeued`

Total number of times an event that the indexer rejected inside a `_bulk` it accepted was put back to be resent: the sum of the `retries.item_retryable` counters of the `events` and `raw` buckets. An item is requeued when its own answer is a `429` (load shedding), a `5xx`, a `cluster_block_exception` (writes blocked, for example by the disk flood-stage watermark) or an `es_rejected_execution_exception`. It counts requeue attempts, not unique events: an event rejected on three consecutive sends counts three. Retries of a whole `_bulk` (a `503`, a timeout, a dropped connection) are not included; they are in `indexer_client.bucket.analysisd.<bucket>.retries.server_5xx` and `.retries.transport`. A requeue is not a loss and adds nothing to `indexer.events.dropped` by itself: the event is resent with the same `_id`. The counter says nothing about how the event ends: it is usually indexed by a later send, but a later send can also get a permanent rejection (then the event is counted in `indexer.events.dropped` as well). Events still waiting for a retry when the engine stops are discarded with the rest of the queue (see [Delivery to `wazuh-indexer`](#delivery-to-wazuh-indexer)). It is `0` while the indexer connector does not exist, and once the engine has shut its writes down it keeps the value of the last snapshot.

Earlier versions counted only the items rejected with a `429` or a `cluster_block_exception`.

**Used for:** detecting an indexer that refuses writes or sheds load. A value that keeps growing across reads means the rejections have not stopped; then watch `indexer.queue.usage.percent` and `indexer.events.dropped`.

---

##### `indexer.events.deduplicated`

Total number of events the indexer answered with a version conflict (409 `version_conflict_engine_exception`) because it already had them: the sum of the `deduplicated` items of the `events` and `raw` buckets. Every write carries its own document `_id`, so a conflict means a resent `_bulk` (after a timeout or a dropped connection) reached a document the indexer had already applied. The counter does not look at whether the event had been sent before: a conflict on a first send would be counted the same way, and that event would not be indexed. The engine gives every event a unique `_id`, so that case is not expected; a value that grows with no timeouts or connection losses in the log would point at a repeated `_id`. The event is resolved as written, so this is not a loss and it is never added to `indexer.events.dropped`. It is `0` while the indexer connector does not exist, and once the engine has shut its writes down it keeps the value of the last snapshot. It is read from the same snapshot as the other indexer metrics, refreshed at most once per second. The indexer client also logs a WARN (`Indexer client bucket 'analysisd/events': the indexer already had <n> document(s) of a resent bulk …`, and the same for `analysisd/raw`), at most once per `log_summary_interval_ms` of 409s; see the [indexer client reference](../indexer_client/README.md).

**Used for:** detecting a slow or unstable indexer that forces the engine to resend.

---

#### Indexer client metrics

Next to the five indexer metrics above, the engine publishes the indexer client library's own metrics for its two write buckets and for its runtime, with the same names the manager's modules use for theirs (see [Indexer Client Metrics](../indexer_client/metrics.md)). They are pull metrics, registered when the indexer connector starts.

| Prefix | Scope | Count |
|---|---|---|
| `indexer_client.bucket.analysisd.events.` | The `events` bucket (processed events) | 52 |
| `indexer_client.bucket.analysisd.raw.` | The `raw` bucket (`wazuh-events-raw-v5`) | 52 |
| `indexer_client.runtime.` | The engine's indexer runtime | 7 |
| `indexer_client.node.<i>.` | One host of the `<indexer>` section, `<i>` counting from 0 | 31 per host |
| `indexer_client.query.` | Every query of the engine (remote configuration, content downloads) | 8 |
| `indexer_client.pit.` | Every point in time of the engine (content downloads) | 10 |

Each bucket has `accepted`, `ok`, `deduplicated` and `late_results`; per-cause counters `rejected.<cause>`, `dropped.<cause>`, `failed.<cause>` and `retries.<cause>` (for example `retries.server_5xx`, `failed.ambiguous`, `dropped.queue_full`); the gauges `retained_bytes`, `charge_bytes` and `quota_bytes`; `bulk_requests` and `bulk_bytes`; and a cumulative latency histogram of the `_bulk` responses (`latency.le_1` ... `latency.le_32768`, `latency.le_inf`, `latency.sum_micros`, `latency.count`, in milliseconds). The meaning of every field and cause is the library's catalog, listed in [Indexer Client Metrics § Names](../indexer_client/metrics.md#names).

The bucket metrics are read from the same snapshot as `indexer.queue.size`, `indexer.queue.usage.percent`, `indexer.events.dropped`, `indexer.events.requeued` and `indexer.events.deduplicated` (at most one per second), so they add up: `indexer.events.dropped` is the sum of every `dropped.*`, `failed.*` and `rejected.*` of the two buckets, plus the events offered after the writes closed and those dropped because no document `_id` could be generated, and `indexer.events.deduplicated` is the sum of the two buckets' `deduplicated`. Once the engine has shut its writes down they keep the last snapshot taken. The runtime, node, query and point-in-time metrics come from the runtime's own snapshot, also refreshed at most once per second; the node family has one set per configured host. Counters are integers; gauges such as a node's `window` can be fractions.

**Used for:** telling why events are not indexed (which cause, which bucket), how often writes are retried and how long the indexer takes to answer them, and whether the indexer hosts are available or throttling the engine.

---

#### Router metrics

##### `router.queue.size`

Current number of events waiting in the router input queue.

**Used for:** monitoring queue pressure.

---

##### `router.queue.usage.percent`

Current router input queue utilization as a percentage of its event-count capacity.

**Used for:** early detection of congestion.

---

##### `router.eps.1m`

Average events per second during the last 1 minute.

**Used for:** short-term throughput visibility.

---

##### `router.eps.5m`

Average events per second during the last 5 minutes.

**Used for:** medium-term traffic trend monitoring.

---

##### `router.eps.30m`

Average events per second during the last 30 minutes.

**Used for:** longer trend analysis and capacity observation.

---

##### `router.queue.bytes.used`

Current number of bytes occupied in the router input queue.

**Used for:** monitoring memory pressure from pending events.

---

##### `router.queue.bytes.usage.percent`

Current router input queue byte utilization as a percentage of the configured `analysisd.event_queue_max_bytes` limit. Returns `0` when no byte limit is set.

**Used for:** early detection of byte-quota saturation.

---

##### `router.events.processed`

Total number of events the router workers took from the input queue, parsed and passed to the routes (malformed
lines and events dropped without an id are not counted). It counts events passed on, whether or not a route is
enabled or a policy accepts them; the `router.eps.*` rates count the same events.

**Used for:** throughput accounting and operational visibility.

---

##### `router.events.dropped`

Total number of events the router input queue refused: it was full by count or by bytes, or the event did not
fit in the bytes left (an event larger than `analysisd.event_queue_max_bytes` never fits). Every refused event is
counted, whatever the load of the queue.

**Used for:** troubleshooting overload or discard scenarios.

---

##### `router.events.malformed`

Total number of input lines the router workers dropped because they are not a valid `<byte>:<location>:<message>` event (too short, no `:` after the queue byte, no unescaped `:` between location and message, empty location). Such a line is never decoded or indexed as an event (it still reaches the raw-event index when that is enabled). Each worker logs the first one as a WARNING with the reason, then at most one line per minute that also reports how many it dropped since its previous report.

**Used for:** detecting a sender that emits lines in the wrong format.

---

##### `router.events.id_failed`

Total number of events the router workers dropped because their `wazuh.event.id` could not be generated: the system's cryptographic random source (OpenSSL) reported a failure. Such an event is dropped before anything else is done with it, so it is neither indexed (not even in the raw-event index) nor decoded. Each worker logs the first one as an ERROR with the reason, then at most one line per minute that also reports how many it dropped since its previous report; every event tries the random source again. It stays `0` on a healthy system.

**Used for:** detecting a failing random source on the manager host.

---

#### Server metrics

##### `server.bytes.received`

Total size in bytes of the request bodies received on `POST /events/enriched`, rejected batches included.

**Used for:** traffic volume measurement.

---

##### `server.events.received`

Total number of event lines `POST /events/enriched` handed to the router input queue. A line is counted before it
is queued, so events the full queue then drops are included. An `E ` line without an
event and an event over `analysisd.server_enriched_events_max_event_bytes` are not counted here.

A counted line ends in one of `router.events.processed`, `router.events.dropped`, `router.events.malformed` or
`router.events.id_failed`, so their sum equals this metric once the input queue is empty; while events are still
queued (`router.queue.size`) the sum is lower by that many. The only line in none of them is one whose processing
fails with the ERROR `Failed processing queued event in router worker`.

**Used for:** input traffic accounting.

---

##### `server.events.oversized`

Total number of events dropped because they were larger than `analysisd.server_enriched_events_max_event_bytes`.
The rest of their batch was queued. A warning names the agent at most once per minute.

**Used for:** finding producers that send events over the limit.

---

The `server.ingest.*` metrics describe the event ingest server (`engine-ingest-http.sock`). The counters are cumulative since the daemon started; the others are current levels. Every `413` and every admission `503` on that socket (byte budget, connection and session caps, a full handler queue, shutdown) is counted here, including the ones answered before the request reaches the event handler. Two answers are not: the `503` `Handler produced no response` (a handler that released a request without answering) and the `504` response backstop. Both appear only as the transport's throttled warnings in the engine log.

##### `server.ingest.inflight.bytes`

Bytes of request bodies the ingest server has admitted and not yet answered (the in-flight byte budget in use; limit `analysisd.server_enriched_events_max_inflight_bytes`).

**Used for:** sizing the in-flight byte budget; a value near the limit precedes `shed.budget`.

---

##### `server.ingest.inflight.requests`

Requests holding a share of the in-flight byte budget.

**Used for:** load at a glance, together with `sessions`.

---

##### `server.ingest.sessions`

Open connections on the ingest socket, including those still sending their request (limit `analysisd.server_enriched_events_max_connections`).

**Used for:** sizing the connection cap; a value near the limit precedes `shed.connections`.

---

##### `server.ingest.queue.depth`

Admitted requests waiting for a handler thread.

**Used for:** seeing whether the handler pool keeps up; a growing value precedes `shed.executor_full`.

---

##### `server.ingest.running`

Requests being handled right now (at most the handler pool size).

**Used for:** handler pool saturation.

---

##### `server.ingest.shed.budget`

Cumulative `503` answers because the in-flight byte budget was exhausted.

**Used for:** detecting budget-driven shedding; producers retry these.

---

##### `server.ingest.shed.connections`

Cumulative `503` answers because no connection slot was free: the server-wide limit (`analysisd.server_enriched_events_max_connections`) was already reached when the connection was accepted, or the share of it open to event batches was full.

**Used for:** detecting connection-cap shedding.

---

##### `server.ingest.shed.executor_full`

Cumulative `503 {"error":"Server busy","code":503}` answers because every handler thread was busy and the queue was full.

**Used for:** detecting handler-pool saturation.

---

##### `server.ingest.shed.shutdown`

Cumulative `503` answers given while the daemon was stopping.

**Used for:** accounting for requests refused during a stop.

---

##### `server.ingest.handler_errors`

Cumulative `500 Internal server error` answers because the event handler raised an unexpected error. The handler's own JSON `500` (event processing unavailable) is not counted here.

**Used for:** detecting internal failures on the ingest path.

---

##### `server.ingest.rejected.too_large`

Cumulative `413` answers: the request declared (or sent) a body larger than `analysisd.server_enriched_events_max_body_bytes`.

**Used for:** detecting producers whose batches exceed the cap; they must split them, a retry fails again.

---

The `server.api.*` metrics describe the engine API server (`engine-api-http.sock`), with the same meaning as their `server.ingest.*` namesakes. The API server has one request worker per CPU but one, between 4 and 16, and a 64-request queue; `GET /status` is answered outside them, so the readiness check never waits behind other API calls; the `POST /metrics/*` routes run on the workers like the other calls. It has no in-flight byte budget: `server.api.inflight.bytes`, `server.api.inflight.requests` and `server.api.shed.budget` always read `0`.

| Metric | Meaning |
|---|---|
| `server.api.sessions` | Open connections |
| `server.api.queue.depth` | Requests admitted but not started (limit 64) |
| `server.api.running` | Requests being handled by the request workers (at most their count); `GET /status` runs outside them and is not counted |
| `server.api.shed.connections` | Cumulative `503`: no connection slot was free |
| `server.api.shed.executor_full` | Cumulative `503 {"error":"Server busy","code":503}`: every worker busy and the queue full |
| `server.api.shed.shutdown` | Cumulative `503`: the request arrived or was still queued while the engine was stopping |
| `server.api.handler_errors` | Cumulative `500 Internal server error`: a handler raised an unexpected error |
| `server.api.rejected.too_large` | Cumulative `413`: the request declared a body over `analysisd.server_api_payload_max_bytes` (4 KiB on `/status` and `/metrics/*`, or that limit when it is lower) |
| `server.api.inflight.bytes`, `server.api.inflight.requests`, `server.api.shed.budget` | Always `0` (no byte budget) |

**Used for:** telling a busy or misused API (`shed.*`, `rejected.too_large`) apart from failing handlers (`handler_errors`).

---

#### Agent cache metrics

These metrics track the agent metadata cache, which deduplicates the per-batch agent header JSON and reuses previously validated (trusted id, exact header bytes) pairs.

##### `agent.cache.entries`

Current number of agent metadata entries held in the cache (one per agent).

**Used for:** observing cache footprint and how many distinct agents are active.

---

##### `agent.cache.bytes`

Pull metric: accounted bytes retained by the cache. This includes raw header and ID lengths,
allocated JSON pool capacity and a fixed entry overhead. It excludes allocator rounding, spare
string capacity, map buckets, pool bookkeeping, concurrent parsing, and documents kept alive by
queued events or callers after removal. It is not an RSS or process-memory bound.

**Used for:** comparing retention against `agent.cache.max_bytes` and tuning the byte limit.

---

##### `agent.cache.max_entries` and `agent.cache.max_bytes`

Pull metrics reporting the configured entry and accounted-byte limits. Each `0` independently
means unlimited. See [Agent metadata cache settings](configuration.md#agent-metadata-cache).

---

##### `agent.cache.bypass.max_entries` and `agent.cache.bypass.max_bytes`

Counters of valid header admissions that did not fit the respective limit. Both increment when
both constraints fail. A replacement that exceeds the byte limit increments the byte counter and
releases the agent's old entry. No unrelated entry is evicted, and a bypass is not a TTL eviction.
Invalid JSON and identity failures do not increment these counters.

The parsed header is still returned for normal batch processing; capacity does not reject the
request. Continued bypasses mean repeated parsing and validation for headers that cannot be
retained, trading CPU savings for bounded retention. Increase the corresponding limit when that
tradeoff warrants more retained memory.

While bypasses happen, the engine also logs at most one warning every 90 seconds, with the number of
headers parsed without being retained since the previous report, the occupancy against both limits
(`0` limits show as `unlimited`) and the setting that refused them:

```text
WARNING: [AgentMetadataCache] Cache full: 1532 agent header(s) parsed without being retained since the previous report (entries 50000/50000, accounted bytes 127550000/134217728). Each such batch parses and validates its header again. Consider raising 'analysisd.agent_metadata_cache_max_entries'.
```

---

##### `agent.cache.hits`

Total number of header lookups served from the cache without re-parsing.

**Used for:** measuring cache effectiveness (hit rate) and parsing avoided.

---

##### `agent.cache.insertions`

Total number of new agent headers parsed and added to the cache.

**Used for:** accounting first-seen agents and cold-cache parsing cost.

---

##### `agent.cache.updates`

Total number of cache entries replaced because the agent's header changed.

**Used for:** detecting agents whose metadata changes frequently.

---

##### `agent.cache.evictions`

Total number of entries removed by the periodic TTL cleanup.

**Used for:** tracking cache turnover and TTL/interval tuning.

---

##### `agent.cache.dropped.members`

Number of members dropped from batch headers because they were outside `wazuh.agent` and `wazuh.cluster`. A
header counts once per distinct (id, exact header bytes) pair, when it is parsed, not on every batch that
repeats it.

**Used for:** finding producers that send fields a header may not carry.

---

##### `agent.cache.rejected.identity`

Number of HTTP batches rejected for a missing, repeated or noncanonical identity carrier, or a
missing, ambiguous, non-string or mismatched H-line identity. Each rejected batch increments once,
including when the cache is warm. Malformed JSON, other framing errors and hook failures are not
identity rejections. Capacity is unrelated to this counter.

Warnings are emitted immediately and then at most once per 90 seconds across the ingress handler's
threads; suppression does not suppress the counter. Query it with `POST /metrics/dump` on the API
socket. A successful batch leaves this counter unchanged.

---

#### Per-space metrics

These metrics are created dynamically per space, when a route builds the space's policy. They count production
traffic only: a policy built in test mode (a tester session, `POST /logtest`, `POST /content/validate/policy`)
creates and moves no per-space metric, so a test run neither changes the counters of the space it copies nor
registers metrics for a temporary space. Registered metrics are never removed while the engine runs.

The metric name includes the space name:

- `space.<space>.events.unclassified`
- `space.<space>.events.discarded`
- `space.<space>.events.discarded.prefilter`
- `space.<space>.events.discarded.postfilter`

---

##### `space.<space>.events.unclassified`

Total number of unclassified events for a given space.

**Used for:** understanding classification quality and space-specific behavior.

---

##### `space.<space>.events.discarded`

Total number of events of a given space dropped by the discarded events filter in pre-enrichment: events a
decoder marked with the `discard_event` helper while the policy's `index_discarded_events` is `false`. Events
marked while it is `true` are indexed and not counted; events rejected by pre- or post-filters are counted only in
the two metrics below.

**Used for:** measuring how many events the space's decoders deliberately discard.

---

##### `space.<space>.events.discarded.prefilter`

Total number of events discarded during prefiltering for a given space.

**Used for:** identifying events rejected before the main processing flow.

---

##### `space.<space>.events.discarded.postfilter`

Total number of events discarded during postfiltering for a given space.

**Used for:** identifying events rejected after further evaluation.

---


## Debugging

### Where to find the logs

The Engine writes its logs to the Wazuh manager log file, alongside the rest of the
Wazuh components:

```
/var/wazuh-manager/logs/wazuh-manager.log
```

When the `log_format` option of the [`<logging>`](../../configuration/manager/reference.md#logging) section
includes `json`, the same messages are written as JSON objects to `/var/wazuh-manager/logs/wazuh-manager.json`
(without `plain`, only there).

Each log line follows the format `YYYY/MM/DD HH:MM:SS <component>: LEVEL: message`.
Engine messages, including those of the indexer client, use the `wazuh-manager-analysisd` component tag:

```
2026/09/28 16:39:34 wazuh-manager-analysisd: INFO: Indexer client initialized
2026/09/28 16:39:34 wazuh-manager-analysisd: INFO: Stream logger initialized
2026/09/28 16:39:34 wazuh-manager-analysisd: INFO: Orchestrator initialized and started with event queue size: 131072, events per second: unlimited, max bytes: 67108864.
2026/09/28 16:39:34 wazuh-manager-analysisd: INFO: Remote engine's server initialized and started
2026/09/28 16:39:34 wazuh-manager-analysisd: INFO: Engine started
```

Most warning and error lines include a context tag in brackets that identifies the internal
component that produced the message (some lines carry none):

```
2026/10/25 16:52:38 wazuh-manager-analysisd: WARNING: [CM::Sync] Synchronize space 'custom' - Attempt 3/3: No usable indexer node: unavailable; https://127.0.0.1:9200: timeout (curl 28)
2026/10/25 16:52:38 wazuh-manager-analysisd: WARNING: [CM::Sync] Failed to synchronize space 'custom': No usable indexer node: unavailable; https://127.0.0.1:9200: timeout (curl 28)
2026/10/25 16:52:39 wazuh-manager-analysisd: WARNING: [IOC::Sync] Failed to synchronize IOC type 'connection': indexer unreachable: No usable indexer node: unavailable; https://127.0.0.1:9200: timeout (curl 28)
```

The engine's indexer client (see [Delivery to `wazuh-indexer`](#delivery-to-wazuh-indexer)) logs under the
`wazuh-manager-analysisd:indexer-client` tag.

When debug level is active, additional diagnostic messages appear and **every** line (not only the
debug ones) carries the source location: the `<component>:` tag is replaced by
`<component>[<pid>] <file>:<line> at <function>():`, followed by `LEVEL: message`:

```
2026/04/14 20:09:16 wazuh-manager-analysisd[<pid>] <file>:<line> at <function>(): DEBUG: <message>
```

### Log types

The Engine supports six severity levels. Only messages at the configured level or above
are written to the log file.

| Type       | Description |
|:----------:|:------------|
| `TRACE`    | Extremely detailed — every step of every operation. Use only for deep troubleshooting. |
| `DEBUG`    | Diagnostic messages useful for day-to-day troubleshooting. |
| `INFO`     | Normal activity: modules starting, tasks running, sync results. **Default.** |
| `WARNING`  | Something unexpected happened but the Engine kept working. |
| `ERROR`    | Something went wrong and may have affected event processing. |
| `CRITICAL` | A serious failure. The Engine may have stopped. |

> [!NOTE]
> In manager mode the Engine writes only `DEBUG`, `INFO`, `WARNING` and `ERROR` to
> `wazuh-manager.log`: its `TRACE` messages are written as `DEBUG` and its `CRITICAL` messages
> as `ERROR`, so the six-level table above does not apply as is.

### How to enable debug logging

Open the file `/etc/wazuh-manager/wazuh-manager-internal-options.conf` and find
(or add) the `analysisd.debug` line:

```ini
# Log verbosity for the Engine
# 0 = normal (info)  ← default
# 1 = debug
# 2 = trace (most detailed)
analysisd.debug=1
```

Save the file and restart the `wazuh-manager` service for the change to take effect.
`wazuh-manager-control enable debug` followed by a restart also sets the debug level, for every daemon:
`start` then launches `wazuh-manager-analysisd` with its `-d` option (see
[Command-line options](configuration.md#command-line-options)).

> [!NOTE]
> Use `debug` (1) for day-to-day troubleshooting. Only switch to `trace` (2) when
> you need to follow a specific event step by step — it produces a large volume of
> output.

### Traces

Traces let you test how the Engine processes a specific event without sending it
through production. A trace is a detailed report of what happened inside the
selected policy while the event was evaluated.

There are three levels of detail:

- **Graph history** — shows the assets and policy phases that evaluated the event,
  including filters, decoders, enrichment, and outputs when they are part of the
  selected policy. Good for understanding where an event was accepted, rejected,
  or discarded.
- **Full traces** — adds a step-by-step breakdown of every operation inside each
  asset. Use this level when you need to understand exactly where parsing, checks,
  mapping, or enrichment failed.
- **Asset filtering** — limits the output to a specific group of assets, to reduce
  noise when you already know which area to investigate.

Request them through the tester API: `POST /logtest` takes `trace_level` (`NONE`,
`ASSET_ONLY` for the graph history, `ALL` for full traces; see the
[Public API Reference](public-api-reference.md)), and `POST /_internal/tester/run/post`
([Private API Reference](private-api-reference.md)) also takes `asset_trace`, the list of assets to keep. The API returns the traces as
JSON; the listings below are how the `engine-test run` tool of the
[internal tools](internal-tools.md) prints them (`-d` graph history, `-dd` full
traces, `-t <asset>...` asset filtering).

The policy flow is evaluated in phases. Pre-filter assets are evaluated before
decoders. If a pre-filter fails, the event does not continue to decoder evaluation.
After decoding, the Engine runs internal cleanup and enrichment logic. Post-filter
assets are evaluated before outputs; if a post-filter fails, the event does not
continue to output delivery.

In traces, pre- and post-filters appear with their own asset names; no separate
`pre-filter` or `post-filter` wrapper is printed, the filter asset itself shows the
decision. The pre-enrichment steps appear under fixed names:
`filter/DiscardedEvents` (the [discarded events filter](#discarded-events-filter))
and `cleanup/DecoderTemporaryVariables`; the space mapping step is not traced.

**Generic trace structure** — a trace follows the event through the policy. Not
every policy prints every phase, but the usual order is:

```
traces:
[🟢] filter/<pre-filter-name>/0 -> success
  ↳ [check: <condition>] -> Success
[🟢] decoder/<decoder-name>/0 -> success
  ↳ <field>: <operation> -> Success
[🟢] filter/DiscardedEvents -> success
  ↳ Discard_event() -> Success: <reason>
[🟢] cleanup/DecoderTemporaryVariables -> success
  ↳ cleanupDecoderTemporaryVariables() -> Success
[🟢] enrichment/<enrichment-name> -> success
  ↳ <enrichment operation> -> Success
[🟢] filter/<post-filter-name>/0 -> success
  ↳ <filter operation> -> Success
[🟢] output/<output-name>/0 -> success
  ↳ <output operation> -> Success
```

Pre-filters are used to decide whether an event should enter the decoder phase.
When a pre-filter fails, the event is rejected before any decoder runs. Decoders
parse and normalize the event. Cleanup assets remove temporary fields created
during decoding. Enrichment assets add derived context, such as GeoIP, AS, or IoC
matches. Post-filters run after decoding and enrichment, before outputs, and decide
whether the processed event should continue to delivery.

**Trace example** — this reduced example shows the relevant parts of a successful
event. A 🔴 means the asset did not apply to this event. A 🟢 means the asset
applied and processed it:

```
traces:
[🟢] decoder/core-wazuh-message/0 -> success
  ↳ @timestamp: now -> Success
[🟢] decoder/integrations/0 -> success
  ↳ event.original: exists -> Success
  ↳ _tmp_json: parse_json($event.original) -> Success
[🔴] decoder/syslog/0 -> failed
  ↳ [/event/original: <event.start/ISO8601Z> <_tmp.hostname/fqdn> <_TAG/alphanumeric/->: <message>] -> Failure
[🟢] decoder/aws-cloudtrail/0 -> success
  ↳ [check: is_object($_tmp_json.userIdentity) OR is_array($_tmp_json.logFiles) OR exists($_tmp_json.insightDetails) OR exists($_tmp_json.insightSource)] -> Success
  ↳ event.provider: map($_tmp_json.eventSource) -> Success
  ↳ cloud.region: map($_tmp_json.awsRegion) -> Success
  ↳ event.action: map($_tmp_json.eventName) -> Success
  ↳ event.start: parse_date($_tmp_json.eventTime, "%FT%TZ") -> Success
  ↳ source.ip: map($_tmp_json.sourceIPAddress) -> Success
  ↳ user.name: map($_tmp_json.userIdentity.userName) -> Success
  ↳ event.outcome: map("success") -> Success
  ↳ [_tmp_json: delete] -> Success
[🟢] filter/DiscardedEvents -> success
  ↳ Discard_event() -> Success: Event will be indexed (wazuh.space.event_discarded=false)
[🟢] cleanup/DecoderTemporaryVariables -> success
  ↳ cleanupDecoderTemporaryVariables() -> Success: Removed root keys prefixed with '_'
[🟢] enrichment/Geo -> success
  ↳ Geo(89.160.20.156)|AS(89.160.20.156) -> Success: Geo and AS enrichment applied for IP at field 'source.ip'
[🔴] enrichment/IOC/connection -> failed
  ↳ IOC(connection) -> Failure: Source field(s) not found for 'source.ip, source.port'
```

The first successful decoder, `decoder/core-wazuh-message/0`, prepares the event
and sets `@timestamp`. The `decoder/integrations/0` asset verifies that the raw
event exists and parses it into `_tmp_json`. Decoders that do not match the event
return failures and the Engine continues evaluating the next candidates.

The matched decoder maps the event fields to the normalized schema. The
`filter/DiscardedEvents` asset decides whether the event
should be indexed. In this example, the event is kept because
`wazuh.space.event_discarded=false`.

After decoding and filtering, the Engine removes temporary fields with
`cleanup/DecoderTemporaryVariables` and runs enrichment assets. `enrichment/Geo`
adds geolocation data because `source.ip` is present. The IoC enrichment fails for
`connection` because the event does not include a port field. This is normal and
does not mean that the event was rejected.

The resulting event contains the normalized fields and the selected space (reduced as well: the geo and AS fields,
`@timestamp` and `wazuh.event.id` are left out):

```yaml
output:
  cloud:
    account:
      id: '123456789012'
    region: us-east-2
  event:
    action: CreateKeyPair
    kind: event
    outcome: success
    provider: ec2.amazonaws.com
    start: '2014-03-06T17:10:34.000Z'
    type:
      - info
  source:
    address: 89.160.20.156
    ip: 89.160.20.156
  user:
    id: EX_PRINCIPAL_ID
    name: Alice
  wazuh:
    integration:
      category: cloud-services
      decoders:
        - decoder/core-wazuh-message/0
        - decoder/integrations/0
        - decoder/aws-cloudtrail/0
      name: aws
    protocol:
      location: test
      queue: 49
    space:
      name: standard
```

## Engine settings

The engine's settings (`analysisd.*` internal options and their `WAZUH_*` environment variables), its command-line
options and its process limits are described in [Engine Configuration Reference](configuration.md).
