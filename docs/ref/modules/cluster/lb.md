# A Wazuh server cluster behind a load balancer

Reference architecture for a 5.x deployment where a fleet of agents reaches a multi-node cluster
through a single address.

This page is the deployment contract: the topology, which traffic must reach which node, the
certificates each node needs, and — the part that surprises people — **what an agent observes while
the cluster is still catching up with itself**. The propagation windows and convergence figures were
measured on a three-node cluster; interval, timeout and cap values are the shipped defaults. The
procedure to reproduce the measurements is in
[`src/remoted/remoted_module/tools/load_balancer/`](https://github.com/wazuh/wazuh/tree/5.0.1/src/remoted/remoted_module/tools/load_balancer).

Related pages:

* [Remoted load balancers](../remoted/load-balancers/README.md) — the protocol rules that apply to
  any proxy, and worked [NGINX](../remoted/load-balancers/nginx.md) and
  [HAProxy](../remoted/load-balancers/haproxy.md) configurations.
* [Troubleshooting a balanced cluster](lb-troubleshooting.md) — symptom-first diagnosis.
* [Agent configuration](../client/configuration.md) — the `<agent>` block agents need.
* [Cluster configuration](configuration.md).

Placeholders in the commands and configuration on this page are upper case: `<AGENT_FACING_ADDRESS>`
(and `<AGENT_FACING_NAME>`) is the address agents dial, `<MASTER_NODE_IP>`, `<WORKER1_NODE_IP>` and
`<WORKER2_NODE_IP>` are each node's own address, and `<NODE>` names a node's certificate file.
Lower-case `<…>` inside a quoted log line stands for a value the program prints there.

> **Note:** `<cluster>` is part of the manager configuration schema: it is validated at startup and
> every consumer receives the same effective section, with defaults applied. See
> [Cluster Configuration](configuration.md).

---

## 1. Topology

```mermaid
flowchart LR
    subgraph FLEET["Agent fleet"]
        A5["5.x agents<br/>HTTPS 1517"]
        A4["4.x agents<br/>legacy 1514 / 1515"]
    end
    LB["Load balancer<br/>one address for the whole fleet"]
    subgraph CLUSTER["Wazuh server cluster"]
        M["master"]
        W1["worker 1"]
        W2["worker N"]
    end
    IDX[("Wazuh indexer")]

    A5 --> LB
    A4 --> LB
    LB --> M & W1 & W2
    M -.->|"wazuh-manager-clusterd<br/>replicates a fixed file list"| W1 & W2
    M & W1 & W2 --> IDX
```

Agents know one address. Every node serves the same agent API. The master additionally owns every
operation that creates or changes identity.

---

## 2. Port map

| Port | Channel | Balanced to | Notes |
|---|---|---|---|
| `1517` | HTTPS agent API (5.x) | **every node** | The only channel a 5.x agent uses |
| `1514` | Legacy agent traffic (4.x) | **every node** | Only when a `<remote><legacy>` block is present and not `<enabled>no` |
| `1515` | Legacy enrollment (4.x) | **every node** | Only when `auth.legacy_enrollment` (which follows the legacy listener when unset) and `auth.remote_enrollment` are on; workers forward to the master |
| `1516` | Cluster transport | not balanced | Node to node; never exposed to agents |
| `55000` | Server API | not covered here | Runs on the master only; different API and authentication model |
| `9200` | Indexer | not balanced by this front end | — |

**Both enrollment channels can land on any node.** A worker opens the `1515` listener like the
master does and forwards the request over the cluster link, exactly as it does for `1517`, so
identity creation stays master-owned without the balancer having to know which node is the master.

The legacy response carries only id, name, IP and key, so **no agent enrolled over `1515` receives a
re-enrollment secret**, whichever node served it: the master generates none for a `1515` enrollment,
whether it served the request itself or a worker forwarded it. Routing `1515` to the master
alone therefore gains nothing and makes the master a single point of failure for legacy
enrollment.

```mermaid
flowchart LR
    A["5.x agent"] --> LB["balancer :1517"]
    LB --> W["any worker"]
    W -->|"authd forwards over<br/>the cluster link"| MA["master authd"]
    MA -->|"creates the identity"| DB[("wazuh-db")]
```

If that forward cannot complete, the worker answers `503` with error `9016`
(`Cannot communicate with master node`) after roughly **9 seconds**. Set agent-side and proxy-side
timeouts above that value, or the caller sees a timeout instead of the reason.

---

## 3. Which operations require the master

| Operation | Any node | Master only |
|---|---|---|
| Events, inventory, stats, configuration download | yes | — |
| `/control` startup, notify, shutdown | yes | — |
| Enrollment over `1517` | accepted anywhere | identity created on the master |
| Enrollment over `1515` (legacy) | accepted anywhere | identity created on the master |
| Minting enrollment tokens | — | **yes** |
| Re-enrollment | accepted anywhere | the secret exists only on the master |
| Group changes | requested through the server API, or with `agent_groups` on any node (a worker forwards it) | applied on the master |
| Agent deletion | — | **yes** (through the server API) |

With the master down, existing agents are unaffected: events, `/control` and configuration
downloads keep working against the workers. **Enrollment stops**, and so do group changes.

---

## 4. What the cluster replicates, and what it does not

This is the single most useful table on the page. Everything an agent depends on is either
replicated on a timer, or never replicated at all.

| Path | Replicated? | Consequence |
|---|---|---|
| `/etc/wazuh-manager/client.keys` | yes, from master | A new agent is unknown to workers for a few seconds |
| `/etc/wazuh-manager/authd.pass` | yes, from master | A changed password is not accepted everywhere at once |
| `/etc/wazuh-manager/enrollment_tokens.json` | yes, from master | A fresh token is unknown to workers for a few seconds |
| `/etc/wazuh-manager/shared/` | yes, recursive | Group configuration converges |
| `var/multigroups/merged.mg` | yes | Multigroup configuration converges |
| **`/etc/wazuh-manager/certs/`** | **no** | **Every node needs its own listener certificate, issued externally** |
| **`var/upgrade/`** | **no** | **A custom WPK must be placed on every node by hand** |
| **`queue/tasks/`** | **no** | Each node tracks task delivery on its own: an agent the balancer moves to another node while that node's copy of a task is still pending is handed the same task, under the same id, a second time |
| remoted's in-memory agent registry | no | Nothing to align: a node that has not met an agent reads its groups from its own replicated database. See [§7](#7-what-an-agent-observes-while-the-cluster-catches-up) |

The replicated set is defined in
[`framework/wazuh/core/cluster/cluster.json`](https://github.com/wazuh/wazuh/blob/5.0.1/framework/wazuh/core/cluster/cluster.json)
and listed in [What is synchronized](README.md#what-is-synchronized). Workers poll it on a
`sync_integrity` interval of **9 seconds**.

---

## 5. TLS: choose a model before issuing certificates

The two models differ in **who proves their identity to the agent**, which decides which
certificate needs which names.

```mermaid
flowchart TB
    subgraph PT["TLS passthrough — layer 4"]
        direction LR
        PA["Agent"] ---|"TLS terminates on the NODE"| PN["manager node"]
        PLB["balancer forwards bytes"]
    end
    subgraph TM["TLS termination — layer 7"]
        direction LR
        TA["Agent"] ---|"TLS terminates on the BALANCER"| TLB["balancer"]
        TLB ---|"second TLS session"| TN["manager node"]
    end
```

| | Passthrough | Termination |
|---|---|---|
| Certificate the agent validates | **each manager node's** | the **balancer's** |
| Certificate the balancer validates | — | each manager node's |

The full comparison of the two models (balancing granularity, filtering, mTLS, logging) is in
[The two deployment models](../remoted/load-balancers/README.md#3-the-two-deployment-models). One
difference does **not** matter here, although it looks like it should: a TCP front end balances
**connections** and an HTTP front end balances **requests**, but a 5.x agent opens a new TCP and TLS
connection for every request (and remoted closes a connection left idle for 10 s), so under either
model consecutive requests from the same agent land on different nodes. Plan for
[§7](#7-what-an-agent-observes-while-the-cluster-catches-up) whichever model you pick. To keep an agent
on one node, configure stickiness on the balancer (for example HAProxy's `balance source`); it narrows
the windows of §7 but is not required, and agents behind one NAT address then all land on the same node.

---

## 6. Certificates

`/etc/wazuh-manager/certs/` is **not** replicated, so every node needs its own listener pair, from one CA. Each
node's installation issues its pair when that CA is staged in `/etc/wazuh-manager/ca/` beforehand (see
[Cluster deployments](../../getting-started/credentials.md#cluster-deployments)); otherwise issue the
pairs externally, for example with the Wazuh installation assistant's `wazuh-certs-tool`.

### The SAN rule

```mermaid
flowchart TD
    Q{"Which TLS model?"}
    Q -->|passthrough| P["The agent completes the handshake<br/>with a BACKEND NODE"]
    P --> PR["Every node's certificate must carry<br/>the BALANCER address in its SAN"]
    Q -->|termination| T["The agent completes the handshake<br/>with the BALANCER"]
    T --> TR1["The balancer certificate carries<br/>the balancer address"]
    T --> TR2["Each node's certificate carries<br/>the name the BALANCER dials"]
```

Under passthrough this is the rule people get wrong: the agent dials the balancer, but the
certificate it checks belongs to whichever node answered. A node issued only with its own name is
refused by every agent that verifies, with a TLS error and **no HTTP status**.

The same address is validated again when an enrollment token is minted:
`wazuh-manager-authd --create-enrollment-token --address <AGENT_FACING_ADDRESS>` refuses an address the master's
listener certificate does not name. So a missing SAN blocks token enrollment as well as reporting.

> The agent-facing address belongs to no single node, so `wazuh-certs-tool` takes it separately:
> `--agent-san` under passthrough, which adds it to every manager node's listener certificate, and
> the `load_balancer` section of `config.yml` under termination, which issues the balancer its own
> leaf from the same CA. See [§8.2](#82-issue-certificates).

### What agents trust

The agent verifies against `<agent><ssl><certificate_authorities>`. That file may hold **several**
CA certificates, which is what makes a rotation possible without downtime.

> **Do not bootstrap trust from `GET /cacerts` under TLS termination with a balancer certificate
> from a different CA.** That endpoint returns the CA that signs the **manager's** listener
> certificate. The agent's TLS peer is the balancer, so the anchor cannot verify the peer it is
> talking to, and an agent that adopts it loses the connection it had.
>
> An enrollment token does not rescue that case either: it pins the master's
> `<remote><https><ca_certificate>`. **Signing the balancer leaf with the same CA as the nodes is
> what makes either mechanism work** — which is what §8.2's termination recipe does. Otherwise
> distribute the anchor out of band.

### Rotating the CA without dropping the fleet

Order matters. Reversing steps 1 and 2 is what takes a fraction of the fleet offline.

```mermaid
flowchart LR
    S1["1. Distribute a bundle with<br/>BOTH CAs to every agent"] --> S2["2. Replace each node's leaf,<br/>one node at a time"]
    S2 --> S3["3. Remove the old CA<br/>from the bundle"]
```

This is the agent-facing order only. The node-side steps (staging the new CA in each node's `ca/`,
reissuing the listener and Server API pairs, pulling the bundle on workers, restarting) are in the
[CA rotation runbook](../remoted/ca-rotation.md#the-procedure).

A replaced leaf takes effect when that node's manager restarts: remoted loads it only at start. From
then on, under passthrough, every agent whose request lands on that node meets the new leaf, whether
it had used the node before or not: a 5.x agent opens a new TCP and TLS connection for every request
(see [§5](#5-tls-choose-a-model-before-issuing-certificates)), so no established connection keeps
the old one. An agent whose bundle does not hold the new CA yet fails every request that node
answers, which is why step 1 comes first.

---

## 7. What an agent observes while the cluster catches up

**Read this section before deploying.** Everything in it is expected behaviour that resolves on its
own. Not knowing about it is what turns a normal startup into an incident call.

There are two distinct effects, replicated by the cluster along two different paths.

```mermaid
flowchart TB
    subgraph R["Credentials — copied as files"]
        R1["client.keys, authd.pass,<br/>enrollment_tokens.json"] --> R2["wazuh-manager-clusterd copies them<br/>on a 9 s interval"]
        R2 --> R3["Bounded window.<br/>Same duration at 3 nodes or 30."]
    end
    subgraph G["Group memberships — copied into each node's database"]
        G1["Agent groups,<br/>assigned on the master"] --> G2["wazuh-manager-clusterd sends the changes<br/>to every worker's wazuh-manager-db<br/>every 10 s"]
        G2 --> G3["remoted reads them on demand.<br/>Bounded window, same at any node count."]
    end
```

### 7.1 Replicated state: brief `401`s after enrollment

A newly enrolled agent is known to the master immediately and to the workers a few seconds later.
Requests routed to a worker in between are rejected.

Measured on a three-node cluster:

| File | Master accepts after | Workers accept after | Rejection while waiting |
|---|---|---|---|
| `/etc/wazuh-manager/client.keys` | 0.04 s | 8.4 – 13.0 s | `401`, code `unknown_agent` |
| `/etc/wazuh-manager/authd.pass` | immediately | ~23 s | `401`, code `enrollment_key_unavailable` |
| `/etc/wazuh-manager/enrollment_tokens.json` | 0.13 s | up to ~13 s | `401`, code `token_unknown` |

**The agent recovers on its own**, in every case, without intervention.

The `client.keys` row is the one every new agent meets. For about 10 seconds after an enrollment (until the
workers' next `client.keys` synchronization; up to about 13 s was measured), any request the balancer sends to a
worker is answered `401 unknown_agent`, and because a 5.x agent opens a new connection per request, a `mode tcp`
front end routes its requests to the workers in that window as readily as an HTTP one does (see
[§5](#5-tls-choose-a-model-before-issuing-certificates)). The agent recovers on its own once the key has
arrived: it keeps retrying the credential it holds, for up to `agent.https_unknown_agent_retry` (30 s by
default, see the client's [HTTPS connection timing](../client/configuration.md#https-connection-timing)), and
re-enrolls only if the manager still answers `unknown_agent` after that (see
[Error responses](../remoted/https-events-api.md#error-responses)). Nothing has to be configured for it.
Source-address stickiness on the balancer (HAProxy `balance source`, NGINX `hash $remote_addr consistent`) does
not remove this window: an agent pinned to a worker still waits it out, since the identity is created on the
master. Configuration downloads do not need it either: any node serves them
([§7.2](#72-group-memberships-configuration-download-on-any-node)).

What an operator actually sees is worse than one clean error, because a real agent enrolling through
a balancer meets **three different failures in the same burst**:

| Symptom | Cause | Same root |
|---|---|---|
| `503` | a node whose pipeline is not ready yet | yes |
| `401 Invalid client authentication` | a node without `authd.pass` yet | yes |
| TLS error with no HTTP status | passthrough to a node not ready | yes |

All three are the same thing: the fleet is talking to a cluster that has not finished replicating.
They clear within about **25 seconds**, bounded by the slowest row in the table above. The password is not wrong, the token is not invalid, and the
certificate is not misissued.

> **Read the `code`, not the message.** Every `401` says `Invalid client authentication`; the `code`
> field is what separates "not replicated here yet" from "wrong credential". Three codes name the
> first case: `unknown_agent`, `enrollment_key_unavailable` (the `authd.pass` row) and
> `token_unknown` (the token row).

### 7.2 Group memberships: configuration download on any node

`POST /download` for `resource_type: config` is served from the selector the node derives from the
agent's own groups, and a `resource_id` the agent sends (the `config_token` it was handed) must equal
it. Each node keeps the groups of the agents it serves **in its own memory**, and nothing
replicates that cache. But a node that holds no fresh membership for the agent (it never served
it a `/control`, it restarted, or the cached entry is older than
[`remoted.control_groups_refresh_interval`](../remoted/configuration.md#remotedcontrol_groups_refresh_interval),
60 s by default) reads the agent's groups from its own `wazuh-manager-db`, which the cluster keeps
in sync, and answers from that read. A download can land on any node, whichever node served the
agent's `/control`.

```mermaid
sequenceDiagram
    participant A as Agent
    participant LB as Balancer
    participant W1 as worker 1
    participant W2 as worker 2
    A->>LB: POST /control
    LB->>W1: routed here
    W1-->>A: 200, config_token
    A->>LB: POST /download (config)
    LB->>W2: routed elsewhere
    W2->>W2: reads the agent's groups<br/>from its local wazuh-manager-db
    W2-->>A: 200, the file
```

What can still appear, and why:

| Answer | Cause | Clears |
|---|---|---|
| `503`, body `{"error":"dependency_unavailable","dependency":"wazuh-db"}` | This node's database has no row for the agent yet. A node adds new agents to its database as `client.keys` reaches it, so this falls inside the [§7.1](#71-replicated-state-brief-401s-after-enrollment) window | On its own. The agent retries, and is never served `default` meanwhile |
| The same `503` | This node's `wazuh-manager-db` did not answer in time | When the database answers again. Sustained on one node, that node is degraded ([troubleshooting §9](lb-troubleshooting.md#9-some-agents-work-some-do-not-with-no-pattern)) |
| `404` | The node still reports a group that was deleted, so the path derived from it no longer exists. The agent logs it at DEBUG1, with no WARN | Once the node applies the change |
| `403` | The agent's groups changed and this node has not applied the change yet: the master sends group changes to the workers every 10 seconds. Also right after an agent enrolls into a group other than `default`, while a worker holds its row but not its groups yet | Once the node applies the change, within a round or two |

Each node counts them apart: `remoted.download.no_row` and `remoted.download.unavailable` for the two
`503`s, `remoted.download.not_found` for the `404` and `remoted.download.denied` for the `403` (see
[troubleshooting §4](lb-troubleshooting.md#4-403-but-only-on-configuration-download) and
[§7](lb-troubleshooting.md#7-503-service-unavailable)).

Two further properties worth knowing:

* It affects **only** `resource_type: config`. WPK downloads are not gated this way.
* A node evicts an agent's entry after **6 hours** without serving it. The agent loses nothing: the
  node reads its groups from the database again on its next request.

### 7.3 Per-node values an agent may see differ

| Value | Converges? | Why |
|---|---|---|
| `config_hash` | yes | Computed from `/etc/wazuh-manager/shared/` and `var/multigroups/`, both replicated |
| `config_token` | yes | It is the agent's group list; identical everywhere |
| `settings_hash` | yes, if the inputs match | SHA-256 over the manager's `limits` object plus `cluster.name`, both read locally — **keep both identical across nodes** |
| `vd_feed_offset` | only when feeds are level | Read from each node's local vulnerability module. Whether the module runs at all is not per node: every worker applies the master's `vulnerability-detection.enabled` (see [Settings a worker takes from the master](README.md#settings-a-worker-takes-from-the-master)) |

`settings_hash` is the one an operator can break. Its `limits` inputs are **internal options**, not
a section of `wazuh-manager.conf`: `fim.file_limit`, `syscollector.*_limit`, `sca.checks_limit` and
their siblings, read from `/etc/wazuh-manager/wazuh-manager-internal-options.conf`. A node whose values differ, or
whose `<cluster><name>` differs, reports a different value for the same agent.

---

## 8. Deploying it

Deterministic procedure. Every step is verifiable before moving to the next.

### 8.1 Decide the agent-facing address

Pick the name agents will dial. It goes into the certificates, so changing it later means reissuing
them.

### 8.2 Issue certificates

Whatever issues them, these are the properties the deployment requires. They are verifiable
with `openssl` alone, so the check does not depend on the issuing tool.

| | Passthrough | Termination |
|---|---|---|
| Balancer certificate | not used | SAN contains the agent-facing address |
| Every manager node's SAN | **contains the agent-facing address** | contains the name the balancer dials |
| Signed by | one CA, which the agents trust | node leaves: one CA, which the balancer trusts; balancer leaf: that same CA if agents enroll with a token or fetch `/cacerts` (see [What agents trust](#what-agents-trust)) |

The passthrough row is the one that trips people up, and the one the tooling does not make easy:
**the same address must appear in the SAN of every manager node**, because the agent dials the
balancer and validates whichever node answered.

#### Issued at installation

When each node's installation issues its own pair from a shared CA staged in `/etc/wazuh-manager/ca/`, put
the agent-facing address in the node's listener certificate by setting
`WAZUH_MANAGER_REMOTED_CERT_SANS` in `/etc/wazuh-manager/local.env` before installing. An explicit
value **replaces** address discovery, so list the node's own names and addresses as well:

```bash
WAZUH_MANAGER_REMOTED_CERT_SANS='DNS:<AGENT_FACING_NAME>,DNS:manager-1,IP:10.0.0.21'
```

This covers passthrough, where every node's certificate needs the agent-facing address. A
balancer's own certificate (termination) is not issued by the manager. See
[Subject alternative names](../../getting-started/credentials.md#subject-alternative-names).

#### Issued externally with `wazuh-certs-tool`

`wazuh-certs-tool` has one option for each TLS model. Which one you need follows directly from
[§5](#5-tls-choose-a-model-before-issuing-certificates): whoever terminates the agent's TLS session
is who needs a certificate carrying the agent-facing address.

Both options belong to the Wazuh installation assistant's tool, built from its repository
(`git clone https://github.com/wazuh/wazuh-installation-assistant`, then `bash builder.sh -c`
writes `wazuh-certs-tool.sh`). The copy this repository keeps for its tests,
`tools/devContainer/scripts/wazuh-certs-tool.sh`, has neither. A build that supports them lists
`--agent-san` in `./wazuh-certs-tool.sh -h`.

##### Passthrough: `--agent-san`

The agent completes the handshake with a manager node, so **every** node's listener certificate has
to carry the agent-facing address. That address belongs to no single node, so it is passed on the
command line rather than in `config.yml`:

```bash
./wazuh-certs-tool.sh -A --agent-san <AGENT_FACING_ADDRESS>
```

`--agent-san` adds the address to the subject alternative name of every manager node's listener
certificate, on top of each node's own `ip` and `dns` entries. Repeat it for more than one address.

`config.yml` then only describes the deployment itself:

```yaml
nodes:
  manager:
    - name: manager-1
      ip: "10.0.0.21"
      node_type: master
    - name: manager-2
      ip: "10.0.0.22"
      node_type: worker
```

##### Termination: the `load_balancer` section

The agent completes the handshake with the balancer, so the balancer needs a certificate carrying
the agent-facing address, signed by the same CA the agents pin — which means no second trust anchor
has to reach the endpoints. Declare it in `config.yml`:

```yaml
nodes:
  manager:
    - name: manager-1
      ip: "10.0.0.21"
      node_type: master
    - name: manager-2
      ip: "10.0.0.22"
      node_type: worker

  load_balancer:
    - name: lb
      dns:
        - "<AGENT_FACING_NAME>"
      ip:
        - "<AGENT_FACING_ADDRESS>"
```

`-A` issues it along with everything else. The manager leaves keep their own names, which is what
the balancer validates when it re-encrypts to the backend. The lab under
`src/remoted/remoted_module/tools/load_balancer/` (`generate_certs.sh`) issues its PKI exactly this
way.

##### Deploy and verify

Install each pair on its node as `/etc/wazuh-manager/certs/remoted.pem` and `/etc/wazuh-manager/certs/remoted-key.pem`, with the
signing CA as `/etc/wazuh-manager/certs/root-ca.pem`. Nothing here is replicated by the cluster; every node is
provisioned on its own.

Then verify, because this is the step that catches the mistake:

```bash
# The agent-facing address must appear here, on EVERY manager node.
openssl x509 -in <NODE>.pem -noout -subject -ext subjectAltName

# Every leaf must chain to the one CA.
openssl verify -CAfile root-ca.pem <NODE>.pem

# And the CA installed on the node must be the one that signs the listener it serves.
openssl verify -CAfile /etc/wazuh-manager/certs/root-ca.pem \
               /etc/wazuh-manager/certs/remoted.pem
```

Finally, check it end to end from outside, dialling the agent-facing address exactly as an agent
will. Because every node answers identically, run this enough times to exercise the rotation, and
check each backend directly as well (see [§8.5](#85-verify-before-letting-agents-in)):

```bash
curl --cacert root-ca.pem https://<AGENT_FACING_ADDRESS>:1517/wazuh-manager/
```

`curl` answering `no alternative certificate subject name matches target` here means a node is
missing the address in its SAN. An agent reports the same fault in its own words, and prints the
certificate's actual SAN list alongside it:

```
TLS verification failed connecting to <url>: the certificate does not include that name
(subject alternative names: <list>).
```

It fails the same way for every agent that verifies, and **the manager's own TLS metrics do not
report it** — see
[troubleshooting §8](lb-troubleshooting.md#8-tls-failure-with-no-http-status).

See the
[Wazuh installation assistant documentation](https://github.com/wazuh/wazuh-installation-assistant)
for the full certificate-tool reference.

### 8.3 Configure every manager node identically where it matters

```xml
<remote>
  <https>
    <port>1517</port>
    <bind_addr>0.0.0.0</bind_addr>
    <global_prefix>/wazuh-manager/</global_prefix>
    <certificate>/etc/wazuh-manager/certs/remoted.pem</certificate>
    <key>/etc/wazuh-manager/certs/remoted-key.pem</key>
    <ca_certificate>/etc/wazuh-manager/certs/root-ca.pem</ca_certificate>
  </https>
</remote>
```

Three settings **must be identical on every node**, and none of them is validated across the
cluster:

| Setting | If it differs |
|---|---|
| `<remote><https><global_prefix>` | That node answers `404` to every agent request |
| The `limits` internal options (`fim.file_limit`, `syscollector.*_limit`, …) | That node reports a different `settings_hash` |
| `<cluster><name>` | Same |

Verify the effective value per node rather than trusting the file:

```bash
/var/wazuh-manager/bin/wazuh-manager-conf get remote.https.global_prefix
```

Each node logs its effective prefix at startup. Compare that line across nodes:

```
INFO: All HTTP endpoints are served under the global prefix '/wazuh-manager' (e.g. https://<address>:1517/wazuh-manager/stateless); unprefixed paths answer 404; agents must send the full prefixed target.
```

### 8.4 Configure the balancer

Follow [the remoted load-balancer guide](../remoted/load-balancers/README.md) for the protocol
rules — TLS 1.3 to the backend, no path rewriting, no PROXY protocol, body size and timeouts. The
cluster-specific requirements are:

* `1517` to every node.
* `1515` to every node, if legacy enrollment is enabled (see [§2](#2-port-map)).
* `1514` to every node, if the legacy channel is enabled.
* Backend certificate verification **on**, against the same CA.

### 8.5 Verify before letting agents in

```bash
# Every node answers the liveness probe through the balancer.
curl --cacert root-ca.pem https://<AGENT_FACING_ADDRESS>:1517/wazuh-manager/

# The cluster is formed.
/var/wazuh-manager/bin/cluster_control -l
```

The responses are identical from every node — there is no node identifier in the body or headers —
so this confirms the front end works, not that every backend does. Under passthrough the certificate
does identify the node that answered, since each node presents its own leaf:
`openssl s_client -connect <AGENT_FACING_ADDRESS>:1517 </dev/null 2>/dev/null | openssl x509 -noout -subject`
prints that node's subject (repeat it to watch the balancer alternate). Check the backends individually,
by their own addresses:

```bash
for n in <MASTER_NODE_IP> <WORKER1_NODE_IP> <WORKER2_NODE_IP>; do
  echo -n "$n: "
  curl -s -o /dev/null -w '%{http_code}\n' --cacert root-ca.pem "https://$n:1517/wazuh-manager/"
done
```

### 8.6 Configure the agents

Every agent points at the balancer, not at a node, and trusts the CA that signed the certificates
issued in [§8.2](#82-issue-certificates).

```xml
<agent>
  <manager>
    <endpoint>agents.example.com:1517/wazuh-manager</endpoint>
  </manager>
  <enrollment>
    <enabled>yes</enabled>
    <authorization_pass_path>/var/ossec/etc/authd.pass</authorization_pass_path>
  </enrollment>
  <ssl>
    <certificate_authorities>/var/ossec/etc/root-ca.pem</certificate_authorities>
    <verification_mode>full</verification_mode>
  </ssl>
</agent>
```

`agents.example.com` stands for the agent-facing address. Three things decide whether this works:

| Setting | Why it matters here |
|---|---|
| `<endpoint>` | The path segment must equal the managers' `global_prefix`. Omitting the slash and everything after it selects the default `wazuh-manager`; a **trailing slash with nothing after it** means "no prefix" and is a different deployment. A mismatch is `404`, not an authentication error |
| `<certificate_authorities>` | The CA from §8.2. It may hold several certificates, which is what makes [rotation](#rotating-the-ca-without-dropping-the-fleet) possible without downtime |
| `<verification_mode>` | `full` also checks the address against the certificate's SAN, which is what `--agent-san` and the `load_balancer` entry exist to satisfy |

If `<verification_mode>` is left out, the agent resolves it from what it finds on disk, and a CA at
`etc/certs/root-ca.pem` (under the agent's installation directory) alone is enough to promote it to `full`. See
[agent configuration](../client/configuration.md#verification_mode).

Deploying with an enrollment token instead sets the address, the trust anchor and the credential
from one value, rather than asking the peer for an anchor it has not verified.

Two conditions apply, and both are properties of the certificates rather than of the token:

* **The token's address must appear in the master's listener certificate SAN**, because tokens are
  minted there, or minting is refused with `address not in certificate SAN`. Under passthrough,
  `--agent-san` puts it there. A token for one worker's own address needs that address on the
  master's certificate as well as the worker's; the shared agent-facing address avoids the issue.
  Under termination the agent-facing address is on the *balancer's* leaf, not on the nodes', so mint
  against a name the node certificates do carry, or add the agent-facing address to them as well.
* **The CA it pins is the master's** `<remote><https><ca_certificate>`. It is only a usable anchor
  for the agent when the certificate the agent actually validates chains to that same CA — which,
  under termination, means issuing the balancer leaf from it.

### 8.7 Enrol one agent and watch it settle

Expect the behaviour in [§7](#7-what-an-agent-observes-while-the-cluster-catches-up): a few seconds
of `401` and possibly a `503`, including `503 dependency_unavailable` on configuration download from
a node whose database has not received the agent yet. Do not change anything during that window.

Confirm it settled rather than assuming it did:

```bash
# On the agent: it connected and is using the HTTPS channel.
grep -E "Valid key received|Starting https_client" /var/ossec/logs/ossec.log

# On the master: the agent is active and reports a 5.x version.
/var/wazuh-manager/bin/cluster_control -a
```

---

## 9. Migrating a 4.x fleet

Both channels can run behind the same balancer during a migration.

```mermaid
flowchart LR
    A4["4.x agents"] --> L4["balancer<br/>1514 / 1515"]
    A5["5.x agents"] --> L5["balancer<br/>1517"]
    L4 --> C["cluster"]
    L5 --> C
    L4 -.->|"1515: any node, forwarded to the master"| C
```

Enable the legacy listener on every manager node. It is off while the `<remote><legacy>` block is
absent; a present block is enabled unless it says `<enabled>no</enabled>`:

```xml,fragment
<remote><legacy><enabled>yes</enabled></legacy></remote>
```

`<auth><legacy_enrollment>` has no default of its own: when absent it **follows
`remote.legacy.enabled`**, so enabling the listener enables legacy enrollment with it. Set it
explicitly only to diverge from that — for instance to keep the `1514` channel open while refusing
new 4.x registrations:

```xml,fragment
<remote><legacy><enabled>yes</enabled></legacy></remote>
<auth><legacy_enrollment>no</legacy_enrollment></auth>
```

An agent upgraded in place **keeps its identity and does not re-enrol**. An upgrade never rewrites
`ossec.conf`, so the agent starts with the 4.x `<client><server>` block; the 5.x agent reads the
deprecated `address`, applies port `1517` and the default prefix, and logs the exact replacement
configuration:

```
INFO: <agent><manager><endpoint> is not configured. Using <client><server><address> '<host>'
with the default port 1517 and the default endpoint prefix 'wazuh-manager'. Replace the
<client><server> block with a single <endpoint><host>:1517/wazuh-manager</endpoint>
```

The inherited `<port>1514</port>` is **not** carried over to the HTTPS channel.

---

## 10. Production checklist

Certificates:

- [ ] One listener pair per node, from one CA (issued at installation from a staged CA, or
      externally).
- [ ] Under passthrough, every node's SAN contains the agent-facing address.
- [ ] Under termination, the balancer certificate carries the agent-facing address and every node's
      SAN carries the name the balancer dials.
- [ ] Agents trust that CA through `<agent><ssl><certificate_authorities>`.
- [ ] Behind a terminating balancer, either the balancer leaf is signed by the same CA as the
      nodes (§8.2), or nothing bootstraps trust from `GET /cacerts`.
- [ ] A rotation plan exists that distributes the new CA **before** replacing any leaf.

Configuration:

- [ ] `global_prefix` identical on every node and on every agent; the balancer never rewrites paths.
- [ ] The `limits` internal options and `<cluster><name>` identical on every node.
- [ ] Clocks synchronised (NTP). Token freshness is judged against each node's own clock.

Balancer:

- [ ] `1517` to every node; `1514` and `1515` to every node if enabled.
- [ ] Every item of the
      [load-balancer checklist](../remoted/load-balancers/README.md#8-checklist-before-going-to-production)
      (TLS 1.3 to the backend, body size, timeouts above 30 s, health check, no PROXY protocol).

Cluster:

- [ ] A custom WPK is placed in `var/upgrade/` on **every** node before requesting an upgrade.
- [ ] The team knows that `/etc/wazuh-manager/certs/`, `var/upgrade/` and `queue/tasks/` are not replicated.

Operations:

- [ ] The on-call runbook contains
      [Troubleshooting a balanced cluster](lb-troubleshooting.md), so the first `401` after a
      deployment is recognised rather than escalated.

---

## 11. Legacy-only balancing

The configurations below balance the **legacy** channel only. They apply to a cluster still serving
4.x agents. For 5.x agents use the HTTPS guides linked at the top of this page.

### NGINX

```nginx
stream {
    upstream enrollment {
        server <MASTER_NODE_IP>:1515;
        server <WORKER1_NODE_IP>:1515;
        server <WORKER2_NODE_IP>:1515;
    }
    upstream agents {
        server <MASTER_NODE_IP>:1514;
        server <WORKER1_NODE_IP>:1514;
        server <WORKER2_NODE_IP>:1514;
    }
    server {
        listen 1515;
        proxy_pass enrollment;
    }
    server {
        listen 1514;
        proxy_pass agents;
    }
}
```

### HAProxy

```haproxy
defaults
    mode tcp
    timeout connect 5s
    timeout client  60s
    timeout server  60s

frontend enrollment
    bind :1515
    mode tcp
    default_backend enrollment_nodes

backend enrollment_nodes
    mode tcp
    server master  <MASTER_NODE_IP>:1515 check
    server worker1 <WORKER1_NODE_IP>:1515 check
    server worker2 <WORKER2_NODE_IP>:1515 check

frontend agents
    bind :1514
    mode tcp
    default_backend agent_nodes

backend agent_nodes
    mode tcp
    balance leastconn
    server master  <MASTER_NODE_IP>:1514 check
    server worker1 <WORKER1_NODE_IP>:1514 check
    server worker2 <WORKER2_NODE_IP>:1514 check
```

Keep the `defaults` timeouts: without them HAProxy warns at startup and never closes a dead connection. A 4.x
agent sends a keep-alive every 10 seconds by default (`notify_time`), well inside the 60 s idle timeouts.

Both examples send `1515` to every node: a worker forwards the enrollment to the master, so the
master does not have to be the only backend (see [§2](#2-port-map)).
