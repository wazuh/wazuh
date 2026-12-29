# Stateless Metadata Enrichment

## Overview

Each batch carries an agent ID and can carry context such as name, version, groups and host data.
The engine reads that context from the header and caches parsed headers; it does not need a separate
agent lookup to obtain those fields. The manager builds the header only on the legacy channel.

| Channel | Who builds the `H` header | Metadata source |
| --- | --- | --- |
| HTTPS agent API (`POST /stateless`, 5.x agents) | the **agent** | its own configuration and host |
| Legacy TCP/UDP (`<remote><legacy>`, 4.x agents) | the **manager** | the metadata cache described below |

On the HTTPS path remoted does not enrich anything: it relays the batch to the engine unchanged,
with the authenticated agent's id as `X-Wazuh-Agent-Id`, and the engine rejects a header whose
`wazuh.agent.id` differs from it (see [Event Protocol](event-protocol.md#rules)). A
5.x agent reports its host metadata separately, on `POST /control` (`notify`), and the manager
writes that straight to wazuh-db — see
[HTTPS Agent API](https-events-api.md#control-endpoint-post-control).

**The cache below belongs to the legacy channel.** It runs only when `<remote><legacy>` is
present and enabled — as the installer writes it; with `<legacy><enabled>no</enabled>`, none of it
is active.

<a id="how-it-works"></a>

## How It Works (legacy channel)

1. A 4.x agent sends a keep-alive carrying its metadata
2. Remoted caches that metadata in a thread-safe hash table, keyed by agent ID, with the agent's
   groups read from wazuh-db (see [Group Updates](#group-updates))
3. The agent sends events
4. Remoted builds the batch header from the cached metadata
5. The batch is forwarded to the engine in the `x-wev1` framing

The version is copied as the keep-alive carries it, after the `<uname> - ` part and up to ` / `: a 4.x
agent's header therefore has `wazuh.agent.version` set to `Wazuh v4.14.3`, with the `Wazuh ` prefix, while
a 5.x agent's own header (HTTPS path) carries `v5.0.0`. The same text is what wazuh-db stores for the agent,
so the indexed events and the agent's database record of a mixed fleet use both forms.

See [Event Protocol](event-protocol.md) for the wire format, including the exact header shape and
the single-space `H `/`E ` line prefixes.

## Group Updates

A 4.x keep-alive carries no group membership. The manager takes it from wazuh-db instead: on every
keep-alive it already looks up the agent's groups to pick the `merged.mg` to send, and it stores that
list in the agent's cache entry (`agent_meta_set_groups()`). Refreshing the entry from the next
keep-alive keeps the list, so `wazuh.agent.groups` is in every legacy header from the agent's first
regular keep-alive on.

A group change made on the manager (API, `agent_groups`, the dashboard) reaches the headers with the
agent's next keep-alive, every `<notify_time>` seconds of the agent (10 by default). Events the agent
sends between connecting and that first keep-alive, and after its cache entry expires
(`remoted.enrich_cache_expire_time`) until the next one, carry no groups.

A 5.x agent learns about a group change differently: `POST /control` (`notify`) returns a
`config_hash` and a `config_token`, and a changed hash is what makes the agent fetch the new
configuration over `POST /download`.

## Performance

- **Memory**: varies with the copied strings and allocations; there is no fixed per-agent byte bound
- **Hash table**: 2048 buckets. This is a compile-time constant, not a setting — see
  [Configuration](configuration.md#stateless-metadata-cache)
- **Batching**: the header is generated once per batch, not once per event

## Configuration

The enrichment itself has no options: when the legacy channel is enabled, it is always on.

What is tunable is the cache's entry lifetime and the queues feeding it —
`remoted.enrich_cache_expire_time`, `remoted.control_msg_queue_size` and
`remoted.batch_events_capacity` in `/etc/wazuh-manager/wazuh-manager-internal-options.conf`.

See the [Configuration guide](configuration.md#stateless-metadata-cache) for defaults and the cleanup cadence.

## References

- [Remoted Architecture](architecture.md)
- [Event Protocol Specification](event-protocol.md)
- [HTTPS Agent API](https-events-api.md)
- [Configuration Guide](configuration.md)
