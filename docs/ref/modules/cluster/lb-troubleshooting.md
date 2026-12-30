# Troubleshooting a balanced cluster

Symptom-first diagnosis for a 5.x fleet reaching a multi-node cluster through a load balancer.

Start here, not in the logs. Most of what looks alarming in this deployment is expected and
self-correcting; the table tells you which is which in one step.

For the architecture itself see [A Wazuh server cluster behind a load balancer](lb.md).

---

## Start here

```mermaid
flowchart TD
    S{"What do the agents see?"}

    S -->|"401, intermittent,<br/>right after enrolling"| A["§1 Expected.<br/>Clears within ~25 s."]
    S -->|"401, every request,<br/>not new agents"| B["§2 Clock drift or<br/>a key that did not replicate"]
    S -->|"404 on every request"| C["§3 global_prefix mismatch"]
    S -->|"403, only on<br/>configuration download"| D["§4 Brief around a group change;<br/>otherwise not the agent's selector"]
    S -->|"413"| E["§5 Batch over the body cap"]
    S -->|"502"| F["§6 May be an oversized batch,<br/>not a failing node"]
    S -->|"503"| G["§7 Back-pressure, the master is<br/>unreachable, or wazuh-db"]
    S -->|"TLS error,<br/>no HTTP status"| H["§8 Certificate or SAN"]
    S -->|"Some agents fine,<br/>some not, no pattern"| I["§9 One node is degraded"]
```

---

## 1. Intermittent `401` right after enrolling

**Expected.** Not a misconfiguration.

A newly enrolled agent is known to the master immediately and to the workers a few seconds later.
Requests routed to a worker in between are rejected. The measured windows, per replicated file, are
in [§7.1 of the architecture page](lb.md#71-replicated-state-brief-401s-after-enrollment).

The agent recovers unattended: it keeps retrying the credential it holds for up to
`agent.https_unknown_agent_retry` (30 s by default), and enrolls again only if a node still answers
`unknown_agent` after that; neither needs action. A real agent enrolling through a balancer typically meets **three
different errors in the same burst** — a `503`, a `401`, and possibly a TLS error under passthrough
— all from the same cause.

**Confirm it and move on:**

```bash
# The key reached every node?
for n in <node1> <node2> <node3>; do
  echo -n "$n: "; ssh $n "grep -c '^<agent-id> ' /etc/wazuh-manager/client.keys"
done
```

**Escalate only if** it has not cleared after about a minute. Then it is §2.

> Every `401` carries the same message, `Invalid client authentication`. **The `code` field is what
> tells them apart**, and three of them name "this node has not received it yet" rather than "the
> credential is wrong": `unknown_agent` (no `client.keys` entry here), `enrollment_key_unavailable`
> (`authd.pass` not synced to this worker) and `token_unknown` (the enrollment token has not
> arrived). Read the code before concluding a credential is invalid.

---

## 2. Persistent `401`, including for agents that were working

Now it is a fault. Three causes, in order of likelihood.

### Clock drift

Each node judges the agent's token against **its own clock**. A node that drifts rejects tokens that
every other node accepts, which reads as intermittent failure tied to no agent in particular.

```bash
for n in <node1> <node2> <node3>; do echo -n "$n: "; ssh $n date -u +%s; done
```

They must agree within a few seconds. Fix with NTP, and keep the `remoted.jwt_max_age` (default
`60`) and `remoted.jwt_clock_skew` (default `30`) internal options identical across nodes, in
`/etc/wazuh-manager/wazuh-manager-internal-options.conf`.

### The key never replicated

```bash
ssh <worker> grep -c '^<agent-id> ' /etc/wazuh-manager/client.keys
```

If it is still absent minutes later, look at the cluster link rather than the agent:

```bash
/var/wazuh-manager/bin/cluster_control -l
tail -n 50 /var/wazuh-manager/logs/cluster.log
```

### The agent's registered address does not match

If the agent was enrolled with a specific IP rather than `any`, and the balancer presents its own
address to the manager, the address check fails. The metric is
`remoted.auth.reject.address_not_allowed`.

---

## 3. `404` on every request

**One node has a different `global_prefix`.** Without stickiness on the balancer, a third of
*requests* fail across the whole fleet (on a three-node cluster), under passthrough as under
termination: a 5.x agent opens a new connection per request, so every agent reaches that node now
and then. With source-address stickiness, a third of *agents* land there and fail **every** request
instead.

This is the hardest failure to spot, because the node produces **no counter and no per-request log
line**: the request is discarded by the router before any route runs. A node rejecting 100% of agent
traffic looks exactly like an idle one.

**Diagnose by comparing the startup line across nodes:**

```bash
for n in <node1> <node2> <node3>; do
  echo -n "$n: "
  ssh $n "grep -m1 'served under the global prefix' /var/wazuh-manager/logs/wazuh-manager.log"
done
```

They must all report the same prefix:

```
INFO: All HTTP endpoints are served under the global prefix '/wazuh-manager'
```

Or query the effective configuration:

```bash
/var/wazuh-manager/bin/wazuh-manager-conf get remote.https.global_prefix
```

**Also check the balancer is not rewriting the path.** The prefix is *configured*, never rewritten.
A proxy that strips or adds a path segment produces the same `404`.

> It is always `404` and never `401`: the router discards before authentication runs, so a perfectly
> valid token changes nothing. If you see `401`, the prefix is not the problem.

---

## 4. `403`, but only on configuration download

**Expected only briefly, around a group change.** Routing does not cause it: a node that has not
served the agent a `/control` reads the agent's groups from its own database instead of refusing
(see [§7.2 of the architecture page](lb.md#72-group-memberships-configuration-download-on-any-node)).

A configuration download is served only for the selector the agent's groups produce **on the node
that answers**. Nodes can disagree on those groups for a short while:

* The agent's groups changed on the master. The agent got its new `config_token` from a node that
  has applied the change, and the download reached one that has not. The master sends group changes
  to the workers every **10 seconds**; the refusing node accepts the new selector once it applies
  them.
* The reverse: a token issued before the change, presented to a node that has already applied it.
  That refusal is the change taking effect; the agent's next notify hands it the new token.
* Right after an agent enrolls into a group other than `default`, a worker can hold the agent's row
  before its groups and read it as `default` until the next round.

A node that has not applied the change and still reports a group that was deleted answers `404`
instead, counted in `remoted.download.not_found`.

**Confirm it is this and not something else:**

* It affects only configuration downloads. WPK downloads are not gated this way.
* `remoted.download.denied` increments on the refusing node (WPK downloads refused for lack of an
  upgrade task answer `404` and are counted in `remoted.download.wpk_denied`):

  ```bash
  curl -s --unix-socket /var/wazuh-manager/queue/sockets/remote-admin-http.sock \
    http://localhost/metrics | grep -E 'remoted\.download\.(denied|not_found|no_row|unavailable)'
  ```

* It stops within a round or two of the change.

**Escalate if** it persists for an agent whose groups have not changed. Either the nodes disagree on
the agent's groups (a worker that is not receiving group updates from the master), or something is
requesting a selector that is not the agent's own.

---

## 5. `413 Payload Too Large`

The agent sent a batch above the authenticated body cap of **5 MiB**. This is a working control,
not a fault: the agent classifies it as `PayloadTooLarge`, splits the batch and retries without
losing events.

**Act only if it is frequent.** Then lower the agent's `<agent><batch><size>`.

Check on the manager:

```bash
curl -s --unix-socket /var/wazuh-manager/queue/sockets/remote-admin-http.sock \
  http://localhost/metrics | jq '.metrics[] | select(.name | contains("body_too_large")) | {name, value}'
```

The dump is a single line of JSON, so `grep` would print all of it; `jq` picks the metric out.

> Do not look for it in `remoted.http.stateless.responses.413`. That bucket stays at zero, because
> the authentication middleware answers before the route runs. The counter above is the one that
> moves.

**If the `413` comes from the proxy instead**, its own body limit is below the manager's. Raise it to
at least the manager's transport cap (10 MiB by default), or the agent will split batches the
manager would have accepted.

---

## 6. `502 Bad Gateway`

Two very different causes. Check the second one before declaring an outage.

### A batch above the transport cap

Under **TLS termination with HAProxy**, a body above the 10 MiB transport cap makes the manager close
the connection, and the balancer reports that as `502`. It is not a failing node.

This is the worst of the three possible answers for the agent: `502` is not `PayloadTooLarge`, so it
does not split the batch, and it points at the manager for something the manager did not do.

The same oversized request produces three different answers depending on the front end:

| Front end | Answer | Agent behaviour |
|---|---|---|
| Passthrough or direct | connection closed, no status | retries the same bytes |
| NGINX termination | `413` | splits the batch — correct |
| HAProxy termination | `502` | does not split |

Correlate with batch size before looking at the node.

### A backend the balancer cannot reach or validate

```bash
# HAProxy
curl -s "http://<balancer>:8404/stats;csv" | awk -F, '{print $1,$2,$18}'
```

A backend marked `DOWN` right after a certificate change is §8.

---

## 7. `503 Service Unavailable`

Read the body. The code distinguishes the causes.

### `{"error":{"code":9016,"message":"Cannot communicate with master node"}}`

Enrollment only. The node could not reach the master to create the identity. Expect this while the
master is down or the cluster link is broken.

It takes **9 seconds** to produce. A client with a shorter timeout sees a timeout instead of this
message, which is why agent-side and proxy-side timeouts must be above that value.

```bash
/var/wazuh-manager/bin/cluster_control -l     # is the master listed?
```

### `{"error":"dependency_unavailable","dependency":"wazuh-db"}`

Only on `/control` and on configuration downloads, and only for an agent this node holds no fresh
group membership for (one read within `remoted.control_groups_refresh_interval`, 60 s by default).
The node needed the agent's groups from its local `wazuh-manager-db` and did not get them. A cached
membership older than that is never served in their place.

| Cause | Counted in | Expect |
|---|---|---|
| The database has no row for the agent yet | `remoted.control.no_row`, `remoted.download.no_row` | A new agent: it clears as `client.keys` reaches the node (§1). The agent retries, and is never served `default` meanwhile |
| The database did not answer in time | `remoted.control.wdb_error`, `remoted.download.unavailable` | Transient under load. Sustained on one node: that node's `wazuh-manager-db` is down, see §9 |

The node also logs both causes, throttled: `the local wazuh-manager-db has no row for it` for the
first, and `wazuh-manager-db is not answering` or `could not be read from wazuh-manager-db in time`
for the second.

### `{"error":"Service unavailable","code":503}` on a WPK download

Only on `POST /download` with `resource_type: wpk`. The node's task manager (`wazuh-manager-modulesd`)
did not answer the authorization lookup within `remoted.control_tm_deadline` (2000 ms by default), or
answered something other than `200`; nothing is opened. It is counted in
`remoted.download.wpk_auth_unavailable`, and remoted logs `Task manager WPK authorization timeout` or
`Failed to reach the task manager socket`, throttled. The response carries a `Retry-After` drawn between
20 and 40 s, which outlasts a `wazuh-manager-control reload` (it restarts the task manager but not
remoted). A 5.0.0 agent waits that long, tries `agent.https_download_attempts` times (2 by default) and
then abandons the upgrade, so launch it again once that node's task manager answers.

### Back-pressure

`503` on event routes means the node accepted the credential but could not hand the batch
downstream. The agent retries; that is the designed behaviour. Sustained `503` from one node means
that node's pipeline is degraded.

```bash
curl -s --unix-socket /var/wazuh-manager/queue/sockets/remote-admin-http.sock \
  http://localhost/metrics | jq '.metrics[] | select(.name | test("forwarder|budget\\.rejected")) | {name, value}'
```

### Early in a deployment

A node still starting answers `503` before its pipeline is up. Transient, and one of the three
errors described in §1.

---

## 8. TLS failure with no HTTP status

No status means the failure happened before HTTP: the agent rejected the certificate, or the
balancer rejected the backend's.

Three independent checks, and **the agent names which one failed in its own log** — it no longer
passes through the raw library error.

```mermaid
flowchart TD
    C["Server certificate"]
    C --> CA{"Signed by a trusted CA?"}
    CA -->|no| F1["chain or trust-anchor failure"]
    CA -->|yes| EX{"Within its validity dates?"}
    EX -->|no| F2["the certificate has expired<br/>(or is not valid yet)"]
    EX -->|yes| SAN{"Does the SAN cover<br/>the address dialled?"}
    SAN -->|no| F3["the certificate does not include that name"]
    SAN -->|yes| OK["Connection established"]
```

The two dedicated messages, both at error level in the agent's log:

```
TLS verification failed connecting to <url>: the certificate does not include that name
(subject alternative names: <the SAN list>).
```

```
TLS verification failed connecting to <url>: the certificate has expired
(not valid after <date>); no clock-skew tolerance applies to this check
(remoted.jwt_clock_skew covers only the post-enrollment JWT).
```

The first one prints the certificate's **actual SAN list**, so a SAN mismatch is diagnosable from
the agent log alone: compare that list against the address in the same line. A trust-anchor or
chain problem does not produce either message and surfaces as a generic transport failure.

### Identify which check failed

```bash
openssl s_client -connect <address>:1517 -servername <address> </dev/null 2>&1 | head -20
openssl x509 -in <node>.pem -noout -subject -issuer -dates -ext subjectAltName
openssl verify -CAfile root-ca.pem <node>.pem
```

### The SAN case is the one this deployment introduces

Under passthrough the agent dials the balancer but validates **the node's** certificate. A node
issued with only its own name refuses every agent that verifies.

**The manager's TLS metrics do not detect this.** They detect the other two:

| Failure | `remoted.server.tls.ca_matches_leaf` | `remoted.server.tls.cert_expiry_days` |
|---|---|---|
| Expired leaf | `1` | **negative** |
| Wrong CA | **`0`** | normal |
| **SAN mismatch** | `1` | normal — **nothing indicates the fault** |

So for a SAN mismatch, inspect the certificate directly:

```bash
openssl x509 -in /etc/wazuh-manager/certs/remoted.pem -noout -ext subjectAltName
```

Adding a node to an existing cluster is the usual way to introduce it: the new node is issued with
its own name and nothing else, while the agents keep dialling the balancer.

**The fix is to reissue, not to reconfigure.** `wazuh-certs-tool` takes the agent-facing address
separately from the node list, because it belongs to no node:

* **Passthrough** — `--agent-san <address>`, which adds it to the listener certificate of *every*
  manager node. Repeat the option for more than one address.
* **Termination** — a `load_balancer` entry in `config.yml`, which issues the proxy its own leaf
  from the same CA.

See [§8.2 of the architecture page](lb.md#82-issue-certificates).

### Where the error appears depends on the TLS model

| Model | Who sees it |
|---|---|
| Passthrough | the **agent**, in its own log, with no HTTP status |
| Termination | the **balancer**, which drops the backend; the agent sees nothing |

### After changing an agent's trust material

An agent with **no** `<ssl>` block and no CA on disk runs with verification disabled and logs it.
Placing a CA at `etc/certs/root-ca.pem` silently promotes it to full verification, including the
hostname check — which then requires the SAN rule above. See
[agent configuration](../client/configuration.md).

---

## 9. Some agents work, some do not, with no pattern

Usually **one node is degraded** while the balancer still considers it healthy.

A node can lose a dependency and keep answering the liveness probe. With `wazuh-manager-db` down:

| Request to that node | Answer |
|---|---|
| `GET /wazuh-manager/` (the health probe) | `200` |
| `POST /stateless` | `202` |
| `POST /control` | `503 dependency_unavailable`, for every agent once its cached group membership is older than `remoted.control_groups_refresh_interval` (60 s) |
| `POST /download` (configuration) | `503 dependency_unavailable`, for any agent the node holds no fresh group membership for |

Events keep flowing while groups, configuration hashes, configuration downloads and task delivery
all fail.

**The usual places do not flag it.** On a node in exactly that state:

| Where you would look | What it reports |
|---|---|
| The balancer's health check | healthy, same session count as the other nodes |
| `cluster_control -l` | the node is listed, like any other |
| Server API `GET /cluster/nodes` | the node is present, and carries no status field |
| Agent list | agents still `active` |

### Find it with the node readiness endpoint

The Server API on the master asks each node for its daemons' readiness:

```bash
curl -k -H "Authorization: Bearer $TOKEN" \
  "https://<master>:55000/cluster/<node_name>/status?pretty=true"
```

A degraded node answers `"ready": false`, and the daemon at fault says why: for
`wazuh-manager-db`, `running: false` when the process is gone, or `running: true` with
`ready: false` when it runs but its own status endpoint is unreachable or does not report `ok`
(the state in which it cannot read `global.db`). Query every node by name (`cluster_control -l`
lists them).

### Find it by asking every node directly

```bash
for n in <node1> <node2> <node3>; do
  echo "== $n"
  ssh $n "ps -eo args | grep -c '[w]azuh-manager-db'"
  ssh $n "tail -n 50 /var/wazuh-manager/logs/wazuh-manager.log | grep -i 'wdb\|wazuh-manager-db'"
done
```

A node logging `Cannot serve /control startup: wazuh-manager-db is not answering` (remoted), or
`Cannot connect to 'queue/sockets/wdb.sock'` or `Cannot find 'queue/sockets/wdb.sock'` in a loop
(the C daemons), is the one.

### Verify the daemons really started

The startup sequence reports success per daemon, but a daemon that dies immediately afterwards is
not caught. Ask for the status rather than reading the startup output; it checks every daemon's pid
file against the live processes and exits `1` when one is down:

```bash
/var/wazuh-manager/bin/wazuh-manager-control status
```

Expect `wazuh-manager-analysisd`, `wazuh-manager-clusterd`, `wazuh-manager-db`,
`wazuh-manager-modulesd` and `wazuh-manager-remoted` running on every node, `wazuh-manager-authd`
unless `auth.disabled` is set, and `wazuh-manager-apid` on the master only. In a process list the
two Python daemons appear as `python3 …/wazuh_manager_clusterd.py` and
`python3 …/wazuh_manager_apid.py`, not under their `wazuh-manager-` names.

### Take it out of rotation manually

The agent-facing health probe does not reflect the node's dependencies, so a balancer keeps sending
agents there: remove the node from the balancer yourself and restart it.

---

## Quick reference

| Symptom | Most likely | Expected? |
|---|---|---|
| `401` right after enrolling | replication window | **yes**, clears within ~25 s |
| `401` persistent | clock drift | no |
| `401 token_unknown` | token not replicated yet | **yes**, clears within ~13 s |
| `401 token_expired` / `token_revoked` | the token itself is dead | no, final: the agent deletes its token file; create a new token |
| `403` on configuration download | a group change that node has not applied yet | **briefly**, within a round or two (10 s each) |
| `404` on everything | `global_prefix` mismatch, or path rewriting | no |
| `413` | batch over the 5 MiB auth cap | **yes**, the agent splits it |
| `502` | oversized batch, or backend down | check size first |
| `503` with `9016` | master unreachable | only during a master outage |
| `503 dependency_unavailable` | agent's row not on that node yet, or its `wazuh-manager-db` not answering | **yes** for a new agent, clears with `client.keys`; no if sustained |
| `503` on events | back-pressure | transient |
| `503 dependency_unavailable` on `/control` | `wazuh-manager-db` down on that node | no, if it persists |
| TLS error, no status | CA, expiry or SAN | no |
| No pattern across agents | one degraded node | no |
