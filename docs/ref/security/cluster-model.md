# Manager Cluster Security Model

This document describes the security model of the Wazuh Manager Cluster. It is
intended as a reference for developers, security researchers, and operators
evaluating the cluster surface.

## Overview

The Manager Cluster uses a dedicated transport protocol over TCP port 1516 (the
default of `<cluster><port>`; every statement about port 1516 below applies to
the configured port). The distributed API (DAPI), which executes API operations
on other nodes, runs over it. This protocol is an **internal control plane**
between manager nodes, not a user-facing API. It is distinct from the RESTful API (port 55000), which is
the user-facing entry point and the place where user authentication and
authorization are enforced.

Communication on the cluster protocol is encrypted and authenticated with
per-connection keys derived from a shared cluster key, and every message is
bound to its connection, its position in that connection and its header (see
[Transport Protection](#transport-protection)). Possession of the cluster key is
what defines membership in the cluster.

> **Note:** The `<cluster>` XML section (where the key and other cluster
> settings are configured) is validated against the manager configuration
> schema like every other section of `wazuh-manager.conf`. `key` is a
> **required** field there — a missing or malformed `<key>` (it must match
> `^[A-Za-z0-9]{32}$`) fails configuration validation outright rather than
> falling back to a hardcoded or shared value; see
> [Cluster Configuration](../modules/cluster/configuration.md).

## Trust Boundary

The cluster operates within a single **authority context** shared by all
manager nodes that hold the cluster key. Within this context:

- Nodes are **privileged peers by design**, not clients of one another.
- Any node may invoke operations on any other node through the DAPI, subject
  only to the explicit restrictions described below.
- The authority of a node over another node is equivalent to the authority it
  holds over its own system.

A node joining the cluster is therefore equivalent, in terms of authority, to
an administrator of every other node in the cluster. This is intentional and
is the basis of the cluster's distributed operation.

## Transport Protection

This section specifies how a TCP connection on port 1516 is protected. It
applies to every connection between nodes. The local
`queue/sockets/cluster-internal.sock` socket is created with no key; it stays
plaintext and is protected by its file permissions alone.

### Threat addressed

Each frame carries a 20-byte plaintext header (`!2I12s`: counter, length,
command) **outside** the Fernet token that encrypts the payload. If the token
were produced under the static cluster key alone, nothing in it would tie it
to a connection, a position or a header, and no TTL is applied on decrypt. An
attacker with only a capture of cluster traffic, and no key, could then:

- **Replay a session**: open a new connection and resend a worker's captured
  `hello` (accepted whenever that worker is not connected at the time), then
  its `dapi` and `sendsync` frames. The master re-executes API operations that
  RBAC authorized once.
- **Replay or reorder within a connection**: inject a copy of a captured frame
  into a live connection.
- **Relabel**: send a valid token under a different command or counter in the
  header.
- **Reflect**: send a master's frame back to the master, because both
  directions shared one key.

Each of these is "executing operations on the cluster protocol without
possession of the key", which this model classifies as a vulnerability.

### Handshake

Each side writes a 37-byte plaintext **preamble** as soon as the connection is
established, before any frame:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | `WZCP` |
| 4 | 1 | version | `1` |
| 5 | 32 | nonce | `os.urandom(32)`, fresh per connection |

The acceptor (the master's server handler) sends its preamble from
`connection_made`. The connector (the worker's client) also sends its preamble
from `connection_made`, but sends `hello` only once it has received the
acceptor's preamble. Both preambles travel in parallel, so the handshake adds
one half round trip before `hello`. Each side reads exactly 37 bytes before it
parses any frame; anything that follows them in the same read belongs to the
first frame. A wrong magic or version closes the connection with error 3063.
That is what a peer running an older protocol sees, in either direction, instead
of a decryption error. A peer that never sends a preamble is closed by the
existing pre-handshake deadline (`PRE_AUTH_PAYLOAD_TIMEOUT`).

### Key schedule

Each direction has its own key:

```text
salt   = nonce_connector || nonce_acceptor                     (64 bytes)
k_c2s  = HKDF-SHA256(ikm = cluster key, salt, info = "wazuh-cluster/1 c2s", L = 32)
k_s2c  = HKDF-SHA256(ikm = cluster key, salt, info = "wazuh-cluster/1 s2c", L = 32)
```

`ikm` is the 32-character `<cluster><key>`, encoded as ASCII. Each 32-byte output
is a Fernet key (16 bytes for HMAC-SHA256, 16 bytes for AES-128-CBC), passed to
`Fernet` base64url-encoded. A side encrypts with its sending key and decrypts
with its receiving key. The keys live only in the handler object and are
discarded with the connection; every reconnect derives new ones.

### Message format

The outer header is unchanged (`!2I12s`, 20 bytes), and so are message
division into `request_chunk` pieces and the `d` flag. What changes is the
plaintext that each Fernet token encrypts:

```text
token = Fernet(k_send).encrypt( pack("!QI11s", seq, counter, command) || payload )
```

- `seq` is a 64-bit per-direction message number. It starts at 0 for each
  connection and increments by one for each **logical** message, so all chunks
  of a divided message share one `seq`. It is never written to the outer
  header: the receiver expects it. The sender consumes a number only once all
  of a message's frames are built, so a build that fails (the `MemoryError`
  path of `send_request`) leaves no gap.
- `counter` is the outer header's counter, which stays the request/response
  matching ID.
- `command` is the command name as the receiver parses it from the outer
  header: the 12-byte field up to its first space, without the padding and the
  division flag. It is NUL-padded to 11 bytes, the longest command allowed.

On receipt the message is decrypted once, after reassembly as today, with
`k_recv`. It is accepted only if all three inner fields match: `seq` equals the
expected number, `counter` equals the outer counter, and `command` equals the
command parsed from the header of the message's last frame. Then the expected
number is incremented. A token that fails to decrypt raises 3025. A token that
decrypts but fails a match raises 3064. Either way the frame is not dispatched,
no response is sent, and the connection is closed with an error in
`cluster.log`. A keyed handler that is asked to build a frame before its
handshake completes refuses with 3063 rather than send it unbound
(`send_request` reports it wrapped in 3018).

Requiring an exact `seq` is sound because TCP delivers in order and a message's
frames are always written together: `msg_build` and `push` run in one
synchronous step in both `send_request` and `dispatch`, with no `await` between
them, so frames of different messages never interleave.

### Design decisions

1. **Session binding, not a TTL.** The decrypt keeps `ttl=None`. A replay from
   another connection fails because the keys differ, so a TTL adds no replay
   protection. It would add a dependency on clock synchronization between nodes,
   and would also risk rejecting a large synchronization message that is still
   in transit when its timestamp expires.
2. **A separate sequence number, not a monotonic header counter.** The outer
   counter cannot be checked for monotonicity: each side seeds it at random, and
   a response reuses its request's counter. It stays the matching ID, and order
   is enforced by the implicit `seq`.
3. **Fernet stays the cipher.** Only its key changes. This keeps the change
   local to `Handler` and leaves the framing, the chunking and their size limits
   as they are.
4. **Per-direction keys.** These defeat reflection without needing a direction
   bit in the plaintext.
5. **No compatibility shim.** A worker must already run the master's exact
   version (error 3031), so mixed-protocol clusters cannot form. The preamble's
   magic and version turn a mismatch into a clear 3063 instead of a 3025.

### Connection and message limits

The master bounds the connections a peer can open and how long it may take to
identify itself; every node bounds the messages it receives. These values are
constants of `framework/wazuh/core/cluster/`, not configuration:

| Limit | Value | Effect when exceeded |
|---|---|---|
| Connections from one IP address | 10 | the new connection is closed (`Too many connections from <ip>`) |
| Connections in total | 1024 | the new connection is closed (`Too many total connections`) |
| Time to complete the handshake (`hello` accepted) | 30 s | the connection is closed (`handshake not completed within deadline`) |
| Time to receive a payload whose header has arrived | 30 s | the connection is closed (`incomplete message payload not received within deadline`) |
| Connections closed by the master before the handshake, in a row (worker side) | 3, then every 30 | WARNING on the worker suggesting a cluster key mismatch (`The master closed the connection before the handshake completed <n> times in a row`); the count spans the reconnections and restarts after a completed handshake or a restart of clusterd |
| `hello` requests on one connection | 1 | a connection is named once: a second `hello` is answered with error 3063 and the connection is then closed. A local client is named when it connects and sends none |
| Size of one message, divided or not | 256 MiB | error 3050 |
| Divided messages being received at once | 10 | error 3051 |
| Size of one frame of a divided message (senders use 5 MiB) | 10 MiB | error 3063, the connection is closed |
| Divided message before the peer proved the key (a whole message of it decrypted) | none accepted | error 3063, the connection is closed at the first frame header |
| Size of any frame before the peer proved the key (the hello is a single small frame) | 10 MiB | error 3063, the connection is closed at the frame header |
| Files one connection is sending at once | 8 | the oldest one still in progress is given up (closed and removed) to make room for the new one |
| Long strings one connection is sending at once (DAPI answers and sync data travel as strings) | 256 | the oldest one still in progress is dropped to make room for the new one |
| Transfers holding one file path | 1 | a path another connection is still receiving, or has received and not used yet, is refused (`File is already being received`); the same name again on the same connection starts that transfer over |

A file whose checksum does not match is removed, and when a connection is lost the files and strings
it had not finished are discarded: their descriptors are closed and the partial files removed, and so
is a file received whole that no command had claimed yet. Each discard is logged at debug level. A
chunk for a transfer that is no longer in progress is answered with an error (`File is not being
received`, `String is not being received`).

### What this does not provide

- **Forward secrecy.** The nonces travel in clear, so anyone who holds the
  cluster key and a capture can derive the session keys. Ephemeral key
  agreement and TLS are out of scope. Key compromise remains the event
  described in
  [Cluster Key Compromise](#cluster-key-compromise).
- **Protection against an on-path attacker who drops or resets connections.**
  The nodes detect the break and reconnect, but cannot prevent it.

## Authorization Model

User-level authorization (RBAC) is enforced at the **RESTful API entry point**
(port 55000), which runs only on the master. Once a request has passed RBAC at
the API, the resulting operations may be dispatched to other nodes through the
DAPI. The caller's RBAC policies, as the API resolved them, travel inside the
DAPI request, and the receiving node applies them to the operation as they
arrive: it does not authenticate the caller or derive the policies again from
its own RBAC database, so it trusts the policies the sending node put in the
request.

In practical terms:

- RBAC lives at the API boundary.
- The DAPI is the mechanism by which authorized operations are executed across
  nodes.
- The DAPI is not, and is not intended to be, an authorization boundary
  between nodes.

## Explicit Restrictions Enforced by the DAPI

Independently of the trust model, the DAPI does enforce a small set of
restrictions on operations between nodes:

- **Local configuration**: cluster file synchronization never replicates a
  node's `wazuh-manager.conf`; it is on the cluster's excluded-files list, so
  no node's copy overwrites another's. This is the restriction: no cluster
  synchronization writes that file. It can still be changed remotely through
  the API: `PUT /cluster/{node_id}/configuration` on the master is forwarded
  over the DAPI to the named node, which runs it only for a caller holding
  the `cluster:update_config` RBAC action over that node. That check protects
  the file from API users, not from nodes: the permissions it is judged
  against are the API caller's, resolved by the node that received the API
  call and sent along with the forwarded request, and a request that carries
  none is run unrestricted. A node holding the cluster key can therefore send
  that request itself, as the trust boundary above already implies. The node
  checks the new text before writing it — XML syntax and schema; changes to
  the `indexer` section or to `agents.allow_higher_versions` (under `auth` or
  `remote`) are refused unless `upload_configuration` in `api.yaml` allows
  them, which it does by default; and a change to the cluster key or to the
  `indexer` section additionally requires `cluster:read_secrets` over the
  node. The written file is then validated, and the previous file is restored
  on any failure.
- **Authority context boundary**: operations outside the scope of the Wazuh
  product (i.e. outside the Wazuh authority context) are not executed through
  the DAPI. A received request names the function to run; the node runs it
  only if it belongs to the `wazuh` or `api` package and is marked as exposed
  to the DAPI (by the framework's `@expose_resources` or `@dapi_allower`
  decorator), and refuses anything else.

These restrictions are explicit limits of the cluster protocol and are part
of the security model. Crossing them is considered a vulnerability (see
below).

## Deployment Assumptions

The cluster protocol is designed **exclusively for operation within an isolated
network segment**.

**Supported deployment**: Port 1516 is isolated to a dedicated management
network accessible only to cluster nodes. This is enforced through network-level
segmentation (dedicated subnet, VLAN, security group, firewall rules, etc.).

**Unsupported deployment**: Port 1516 exposed to untrusted networks, the
Internet, agent networks, or user networks.

Only the master listens on the cluster port, on `<cluster><bind_addr>`, whose
default is `127.0.0.1`: a single-node manager accepts no cluster connection from
the network. A multi-node cluster needs an address the workers can reach; choose
one on the management network rather than `0.0.0.0` on a host whose other
interfaces face agents or users.

Vulnerabilities reported in unsupported deployment configurations are **out of
scope** for security evaluation, as they require violating documented
operational requirements that define the product's security boundary.

An attacker capable of reaching port 1516 has, by definition of a supported
deployment, already crossed a network boundary that the operator is required
to enforce.

## CVSS Considerations

When evaluating vulnerabilities affecting the cluster protocol, the appropriate
CVSS attack vector metric is **AV:A (Adjacent Network)**, not AV:N (Network).

**Rationale**: The DAPI operates within a **limited administrative domain** as
defined by CVSS 3.1. In a supported deployment, port 1516 is restricted to a
dedicated management network segment accessible only to cluster nodes. An
attacker cannot reach port 1516 from arbitrary network locations without first
breaching the network segmentation that defines the cluster's administrative
boundary.

The protocol is not designed for Internet-accessible or untrusted network
deployments. Such configurations are unsupported and out of scope for
vulnerability evaluation.

This is analogous to:

- Kubernetes etcd (port 2379/2380) and kubelet APIs, which require access to
  the control plane network (AV:A)
- Elasticsearch transport protocol (port 9300), which operates within the
  cluster's private network (AV:A)
- Database replication protocols within a private VLAN or secure VPN (AV:A)

Access to port 1516 requires positioning within the **secure administrative
domain** of the cluster management network—equivalent to access within a
management VLAN, secure VPN, or MPLS network as described in CVSS 3.1 AV:A
definition.

## Common Threat Scenarios

### Unauthorized Network Access to Port 1516

**Attack path**: An external attacker attempts to connect directly to port 1516
from outside the isolated cluster network.

**Mitigations**:
- Network segmentation prevents access from untrusted networks (operator
  responsibility, deployment assumption)
- Even if network access is gained, the cluster key is required to authenticate
- The attacker must breach network isolation **and** obtain the cluster key

**CVSS vector**: AV:A, as it requires breaching the adjacent network boundary
first.

### Cluster Key Compromise

**Attack path**: An attacker obtains the cluster key (e.g., via file
read vulnerability, backup exposure, or insider access).

**Impact**: The key alone is insufficient for cluster compromise. The attacker
also requires network access to port 1516, which is prevented by network
segmentation in a supported deployment.

**Mitigations**:
- Store keys in secrets management systems
- Restrict file permissions on key storage
- Regular key rotation
- Network segmentation (key + network access both required)

**Note**: Compromise of the cluster key is a critical security event and should
trigger an incident response (key rotation, access investigation, etc.), but
the key alone does not constitute full cluster compromise without the adjacent
network access.

### Node Compromise

**Attack path**: An attacker fully compromises a single cluster node (e.g.,
via remote code execution, stolen credentials, or physical access).

**Impact**: By design, compromise of any cluster node implies compromise of the
entire cluster. The attacker now possesses the cluster key and has network
access to port 1516 from within the trusted network segment.

**Mitigations**:
- Node hardening (OS security controls, patching, access restrictions)
- Monitoring and intrusion detection on cluster nodes
- Network segmentation to limit lateral movement beyond the cluster

**Key insight**: This is analogous to root access on a server in a traditional
architecture. The cluster's mutual trust model means there is no security
boundary between authenticated cluster members. This is intentional and
enables the cluster's distributed operation.

## What Constitutes a Cluster Vulnerability

Within this model, the following are considered vulnerabilities in the
cluster surface:

- Disclosure of the cluster key to a principal that is not a cluster
  administrator.
- Joining the cluster, or executing operations on the cluster protocol,
  without possession of the cluster key — including by replaying, reordering,
  reflecting or relabelling captured cluster traffic.
- Bypassing the explicit restrictions listed above (cluster file
  synchronization writing a node's `wazuh-manager.conf`, an API user changing
  that file without the RBAC actions it requires, or executing operations
  outside the Wazuh authority context through the DAPI).
- Any vector that allows a principal outside the cluster authority context to
  cross into it.

The following are **not** considered vulnerabilities in the cluster surface,
as they describe the documented behavior of the trust model:

- A node performing privileged operations on another node, given that both
  nodes are legitimate members of the cluster.
- The absence of per-operation RBAC re-evaluation on the receiving node of a
  DAPI call.
- The ability of a cluster administrator to act with administrator-level
  authority across the cluster.

Reports describing the latter category will be evaluated against this model.
Reports describing the former are in scope and will be handled through the
normal coordinated disclosure process.
