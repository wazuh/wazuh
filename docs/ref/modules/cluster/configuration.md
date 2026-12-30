# Cluster Configuration Reference

Complete configuration reference for the Wazuh manager cluster.

**Configuration file:** `/etc/wazuh-manager/wazuh-manager.conf`

**XML Section:** `<cluster>`

**Daemon:** `wazuh-manager-clusterd` (manager only)

**Internal Options:** `wazuh_clusterd.debug`

For module overview and architecture, see [Cluster Module](README.md).

`wazuh-manager-clusterd` also reads the [`<indexer>`](../indexer_connector/configuration.md) section,
read-only, to reach the indexer from the master and worker tasks that use it.

> **Important: how `<cluster>` is validated**
> The `<cluster>` section is part of the manager configuration schema
> (`/etc/wazuh-manager/wazuh-manager.schema.json`) and is **mandatory**: a configuration without
> it is rejected (`(1244): Invalid configuration at '/': missing mandatory option
> (does not satisfy 'required'): cluster …`). Every consumer — the C daemons, the engine,
> `wazuh-manager-clusterd` and the framework/API — receives the same **effective**
> section (schema-validated, defaults applied) from the `manager_config`
> loader. An invalid or incomplete block is rejected at startup with the JSON
> pointer of the offending option (`(1244): Invalid configuration at
> '/cluster/key': ...`), and `bin/wazuh-manager-conf validate` reports the same
> verdict.

---

## Configuration Options

### name

Specifies the name of the cluster this node belongs to.

- **Default value:** `wazuh`
- **Allowed values:** Any non-empty string; use only letters, digits, `_` and `-`. The worker's
  handshake sends its node name, cluster name, role and version separated by spaces, so a cluster
  name with a space breaks the handshake and no worker ever joins. No check refuses such a name:
  `wazuh-manager-control check` and the start both accept it.
- **Note:** All nodes in the same cluster must use the same name: the master refuses a worker whose
  cluster name differs (error `3030`, `Worker does not belong to the same cluster`). The name is also
  an input of the `settings_hash` the manager reports to agents.

### node_name

Specifies the name of the current node of the cluster.

- **Default value:** `node01`
- **Allowed values:** Any non-empty string; a **worker** name must also consist only of letters,
  digits, `_` and `-`, or the master refuses it (error `3060`, `Invalid node name format`). No check
  refuses such a name beforehand: the worker starts and never joins.
- **Note:** Each node must have a unique name. The master refuses a worker whose name is already
  connected (error `3028`, `Worker node ID already exists`) or equals its own (error `3029`,
  `Connected worker with same name as the master`).

### node_type

Specifies the role of the node.

- **Default value:** `master`
- **Allowed values:** `master`, `worker`. The value is read case-insensitively (`Master` is
  `master`).
- **Note:** A cluster has exactly one master. The Server API (`wazuh-manager-apid`) is started only
  on the master.

### key

Defines the key used to encrypt the communication between the nodes. This key must be 32 characters long.

- **Default value:** None (required). The installer writes a random 32-character hexadecimal key
  into the generated configuration.
- **Allowed values:** Letters and digits (`^[A-Za-z0-9]{32}$`)
- **Note:** This key must be the same for all cluster nodes. The master cannot decrypt the messages of
  a worker with a different key: the master logs error `3025` (`Could not decrypt message`) and closes
  the connection, and the worker logs only that the master closed it, with a WARNING after 3 such
  attempts in a row (see [How it works](README.md#how-it-works)). Because every
  installation generates its own random key, copy the master's `<key>` into each worker's
  configuration.

> **Security Warning**
> `<key>` is **required**: the schema rejects a `<cluster>` block without an
> explicit key (`(1244): Invalid configuration at '/cluster': missing
> mandatory option (does not satisfy 'required'): key [schema /properties/cluster].`), so the manager does not
> start with one. No daemon has a built-in default key: the packages and `install.sh` always
> generate the configuration with a random key, and `install.sh` stops with an error rather than
> install a configuration it could not generate. The `etc/wazuh-manager.conf` in the source tree is
> never installed, but it carries the publicly known placeholder key `0123456789abcdef0123456789abcdef`,
> and the Python framework reads it when run from a source checkout; replace that key before running
> a cluster node from the checkout. When writing the block by hand, generate your own 32-character
> random value.

**Key generation:**
```bash
openssl rand -hex 16
```

### port

Specifies the port to use for cluster communications.

- **Default value:** `1516`
- **Allowed values:** `1025` to `65534`
- **Note:** The range is enforced by the configuration schema on every load,
  so a value outside it fails validation (`(1244): Invalid configuration at
  '/cluster/port'`) before any daemon starts. The port must also differ from the
  other manager listener ports (`remote.https.port`, `auth.port` while authd's
  port-1515 listener starts — see
  [`auth.legacy_enrollment`](../authd/configuration.md#legacy_enrollment) — and
  `remote.legacy.port` when the legacy listener is enabled); a collision fails validation at `'/cluster/port'` with `port <n> is
  already used by <pointer>`. The Server API port (`55000` by default, set in `api.yaml`) is not part of
  that check: the value is accepted, and the two daemons then contend for the port on the master.
- **Note:** The master listens on it; a worker connects to the master's address
  ([`nodes`](#nodes)) on **its own** `port`, so every node of a cluster must set the same value.

### bind_addr

Specifies the address the **master** listens on for worker connections. Workers do not listen,
so they ignore it.

- **Default value:** `127.0.0.1`
- **Allowed values:** A host name (letters, digits, `-` and `_` in dot-separated labels) or an IP
  address; anything else is refused by the configuration check. A valid name or address the master
  cannot bind still stops `wazuh-manager-clusterd` with `Could not start master`.
- **Note:** With the default, the master accepts only local connections. Set it to an address the
  workers can reach (or `0.0.0.0`) on the master of a multi-node cluster.

### nodes

The address of the master node, in a `<node>` element. Workers connect to it, on their own
[`port`](#port); the master reports it as its own address in cluster listings.

- **Default value:** `127.0.0.1`
- **Allowed values:** One or more non-empty strings (IP address or DNS name). `localhost`,
  `0.0.0.0` and `127.0.1.1`, spelled exactly so, are refused by the configuration check
  (`'/cluster/nodes/<index>': value not allowed`), so `wazuh-manager-conf validate` and the Server API's
  configuration upload and validation reject them before any daemon starts.
  No check tests the form of the value beyond that: any other non-empty string, one containing a space
  included, passes validation, and a worker fails only when it connects.
- **Note:** Only one master is allowed. If more elements are found, the first one is used and a
  warning is logged.

### hidden

Has no effect; kept for schema compatibility only.

- **Default value:** `no`
- **Allowed values:** `yes`, `no`
- **Note:** The schema accepts and defaults the option, but no current code path
  reads it, so it has no effect on cluster listings or on any other output. The
  installer's template still writes `<hidden>no</hidden>`.

---

## Configuration Examples

The key in these examples is illustrative: use the master's own 32-character key (see [key](#key)); it
must be the same value in every node's block.

### Master Node

Standard master node configuration:

```xml
<cluster>
  <name>wazuh</name>
  <node_name>master-node</node_name>
  <node_type>master</node_type>
  <key>9d273b53510fef702b54a92e9cffc82e</key>
  <port>1516</port>
  <bind_addr>MASTER_NODE_IP</bind_addr>
  <nodes>
    <node>MASTER_NODE_IP</node>
  </nodes>
</cluster>
```

`MASTER_NODE_IP` is the master's address on the management network. Only the master listens on the cluster port,
on `bind_addr`: avoid `0.0.0.0` on a host whose other interfaces face agents or users (see the
[cluster security model](../../security/cluster-model.md#deployment-assumptions)).

### Worker Node

Standard worker node configuration:

```xml
<cluster>
  <name>wazuh</name>
  <node_name>worker-node-01</node_name>
  <node_type>worker</node_type>
  <key>9d273b53510fef702b54a92e9cffc82e</key>
  <port>1516</port>
  <nodes>
    <node>MASTER_NODE_IP</node>
  </nodes>
</cluster>
```

`bind_addr` is left out: a worker does not listen, so it ignores the option.

### Custom Port Configuration

Use a custom port for cluster communications. A worker dials the master on its own `port`, so every
worker's block must carry the same value:

```xml
<cluster>
  <name>wazuh</name>
  <node_name>master-node</node_name>
  <node_type>master</node_type>
  <key>9d273b53510fef702b54a92e9cffc82e</key>
  <port>5516</port>
  <bind_addr>MASTER_NODE_IP</bind_addr>
  <nodes>
    <node>MASTER_NODE_IP</node>
  </nodes>
</cluster>
```

---

## Internal Options

**Configuration file:** `/etc/wazuh-manager/wazuh-manager-internal-options.conf`

The cluster daemon supports the following internal option. The shipped file does not contain it; add
the line to set it:

```ini
# Cluster debug level (0-2, default: 0)
wazuh_clusterd.debug=0
```

When it is non-zero it takes precedence over the daemon's `-d` flag; when it is absent or `0`, the `-d`
level applies. A value that is not a digit or is outside `0`–`2` makes `wazuh-manager-clusterd` print
an error and exit with status `1`, so `wazuh-manager-control start` refuses the configuration.

---

## See Also

- [Cluster Module](README.md) - Module overview, synchronized files, `cluster_control`
- [Cluster Load Balancing](lb.md) - Load balancing configuration
