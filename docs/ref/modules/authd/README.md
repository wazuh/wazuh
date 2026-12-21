# Authd (Enrollment Service)

`wazuh-manager-authd` handles agent enrollment. It listens for agent registration requests over TLS, validates credentials, generates cryptographic keys, and writes the resulting entries to the agent keystore.

Agents can also enroll over HTTPS, through `remoted_module`'s `POST /enroll` (port 1517) — see
[HTTPS enrollment](../remoted/https-events-api.md#enrollment-endpoint-post-enroll). That endpoint
is a bridge, not a second implementation: it forwards to this same daemon's local socket (see
[Local socket enrollment protocol](#local-socket-enrollment-protocol) below), so every enrollment —
however it arrives — goes through the one business-logic path documented on this page. Port 1515
(this document) serves legacy 4.x agents and is open only while
[`legacy_enrollment`](configuration.md#legacy_enrollment) allows it; `/enroll` is the manager's
intended long-term enrollment path going forward.

Source: `src/os_auth/`

For the diagrams — the two stores, the enrollment sequence, the force-guard chain, cluster
forwarding and the removal path — see [Authd Architecture](architecture.md). For configuration
options see [Authd Configuration](configuration.md).

To follow **one agent end to end** — from the operator minting a token to that agent's key reaching
`client.keys` and its row reaching `global.db`, including what the `pin`, the `key` and the bearer
token are and how a worker differs from the master — read
[the enrollment lifecycle](enrollment-lifecycle.md). This page and the ones above are its reference
material; that one is the order things happen in.

## How it works

1. Agent connects to port 1515 over TLS.
2. If mutual TLS is configured (`ssl_agent_ca`), the agent's certificate is verified during the
   handshake.
3. The agent sends an enrollment request:
   ```text
   OSSEC A:'<agent_name>' V:'<version>' G:'<groups>' IP:'<ip>' K:'<key_hash>'
   ```
   If `use_password` is enabled, the request must be prefixed with the enrollment password,
   `OSSEC PASS: <password> OSSEC A:'…'`, or it is answered `ERROR: Invalid password. Unable to add agent`.
   `use_password` is `yes` by default. The master generates the password at first start; see
   [use_password configuration](configuration.md#use_password).

   The request is one line ending in `\n`. A connection that has not sent it within 30 seconds is
   closed, and so is one that sends more than 68 KiB without a newline; at most 999 connections
   are served at once (`Too many connections. Rejecting.` past that).

   Only `A:'<agent_name>'` is mandatory and comes first. The other fields are optional and may
   follow it in any order; each is read once, and anything after the fields authd recognises (a
   repeated field, an unknown one) is ignored. A request without `V:` is not version-checked:
   - `A:'<agent_name>'` — the name the agent wants to register under (required). It must pass
     `OS_IsValidName()` (2–128 letters, digits, `-`, `_` or `.`, not starting with `.`), or the
     answer is `ERROR: Invalid agent name: <name>`.
   - `V:'<version>'` — the agent's Wazuh version, in the form `POST /enroll` accepts: an optional
     `v` or `V`, one to four dot-separated numbers and an optional `-` or `+` suffix of letters,
     digits, `.` and `-` (64 bytes at most); anything else, an empty value included, is answered
     `ERROR: Invalid version`. A version newer than the manager's is refused
     unless [`<agents><allow_higher_versions>`](configuration.md#agents--allow_higher_versions) is `yes`.
   - `G:'<groups>'` — comma-separated centralized group(s) to assign the agent to at enrollment
     time, instead of the `default` group. An empty value or an empty member (`G:''`,
     `G:'default,'`) is refused with `ERROR: Invalid group name`; `POST /enroll` and the local
     socket instead take a list naming no group as no list, and record the others without the
     empty members.
   - `IP:'<ip>'` — the address to register the agent with. `IP:'src'` (exactly that word) registers the
     connection's source address. Any other value must be an IPv4 or IPv6 address, optionally with a mask, or
     `any`; it is registered, and echoed in the answer, in the form the agent registry records:
     an IPv4 mask in dotted form becomes its prefix length (`10.22.0.0/255.255.0.0` →
     `10.22.0.0/16`), a full-length mask is dropped (`10.30.0.0/32` → `10.30.0.0`), and an IPv6
     address is expanded in upper case. A non-contiguous dotted mask and a leading `!` are
     answered `ERROR: Invalid IP: <value>`, as `POST /enroll` refuses them. Without this
     field the agent is registered as `any`, or with its source address when
     [`use_source_ip`](configuration.md#use_source_ip) is `yes`. Only a single address can be a
     duplicate (`ERROR: Duplicate IP`, subject to the `force` rules): of another agent registered
     with that same address. Networks are never duplicates — of each other, identical or
     overlapping, nor of a host — so `10.22.0.0` is accepted next to an agent registered as
     `10.22.0.0/16`, as is a second `10.22.0.0/16`; `any` is never a duplicate either. `POST /enroll`
     and the local socket apply the same rules.
   - `K:'<key_hash>'` — the SHA-1 hash of the agent's current key, if it already has one. It is
     compared against the manager's stored key when deciding whether a `force` re-enrollment
     applies (see [Force re-enrollment](#force-re-enrollment)).
4. On the master, authd validates the groups, checks for existing registrations (applying the `force` rules), and generates the agent key (32 bytes from OpenSSL's CSPRNG, stored as 64 lowercase hex chars -- the HS256 secret of remoted's `wazuh-agent+jwt` bearer profile). If the request included a `G:` field, the agent is assigned to those centralized groups as part of this same enrollment. A worker forwards the request to the master instead (see [Cluster](#cluster)).
5. The response, `OSSEC K:'<id> <name> <ip> <key>'`, is sent back over the same TLS connection;
   a refusal is `ERROR: <reason>. Unable to add agent`.
6. Only once the answer has been written is the entry queued for the writer thread, which persists
   it to `/etc/wazuh-manager/client.keys`. If the answer cannot be written, the new entry is
   removed from the keystore again.

The master logs the enrollment as `Agent key generated for agent '<name>' (requested by <address>)`,
and the agent appears in `GET /agents?name=<name>`, with status `never_connected`, once the writer has
inserted its row (see [Verifying the enrollment](enrollment-lifecycle.md#verifying-the-enrollment)).

`client.keys` is read back as it was written: a name of 128 characters is loaded whole. A line edited
by hand whose name is longer than 128 characters, or whose ID is, is not loaded: each reader logs
`(1401): Error reading authentication key: '<id>'`, the agent is treated as removed (its row leaves
`global.db` at the next synchronization) and the line is gone at authd's next write of the file.

Over `POST /enroll` the request can carry, instead of the enrollment password, an
[enrollment token](#enrollment-tokens) (a `wazuh-enroll+jwt` bearer whose `kid` is the token id) or
the agent's own [re-enrollment credential](#re-enrollment-secret) (`kid` = its agent id). Both reach
the same local-socket `add`, and every enrollment answered over that socket carries a fifth field,
`reenroll_secret`, next to the key; port 1515 answers without it.

The daemon's threads (remote server, local server, writer, authpass watcher), the files it keeps
and what each one holds are described in [Threads](architecture.md#threads) and
[Storage](architecture.md#storage).

## Cluster

A worker node does not own a keystore. An enrollment that arrives at a worker is forwarded to the
master, which validates it, assigns the id and generates the key; the worker relays the answer to the
agent and keeps nothing locally. The `<force>` settings are ignored on a worker — the master decides —
and a worker that cannot reach the master answers `9016`.

The key reaches the worker's own `client.keys` through the cluster's integrity sync, the same
mechanism that distributes `/etc/wazuh-manager/authd.pass`. Until it does, the worker's remoted cannot verify a key
the agent already holds; see
[the two stores](architecture.md#the-two-stores) and [Cluster](architecture.md#cluster).

`/etc/wazuh-manager/enrollment_tokens.json` travels by the same sync (`cluster.json` lists it with `client.keys` and
`authd.pass`). Only the master mints, consumes and revokes tokens: a worker reads its replica, forwards
an `add` that carries `token_id` or `reenroll` to the master, answers `token_create`, `token_revoke`
and `token_purge` with `9015`, and serves `token_list` from the copy it holds.

## Agent removal

Removing an agent — through `DELETE /agents`, or implicitly when a [force re-enrollment](#force-re-enrollment)
replaces it — takes it out of the in-memory keystore at once, out of `client.keys` and wazuh-db on the
writer's next pass, and out of the indexer through a Task Manager task whose first attempt waits
[`authd.purge_delay`](configuration.md#authdpurge_delay) seconds. What an operator sees:

- **The deletion is answered before it is complete.** Tooling that deletes an agent and immediately
  checks the indexer has to wait for the purge.
- **A deletion can be refused**: `9021` (`1766` through the server API) when too many earlier
  deletions are still waiting to reach the indexer
  ([`wazuh_modules.manager_task_max_pending_deletes`](configuration.md#wazuh_modulesmanager_task_max_pending_deletes)).
  The agent is left untouched; retry once the backlog drains.
- **An agent id is never reused**, not even across restarts, and an insertion naming the id of an
  agent whose purge is still pending is refused (`9018`, `1763` through the server API).
- **Deleting a manager should include deleting its indexer data**: a manager rebuilt into a clean
  tree starts its id counter over while the indexer still holds the previous fleet's documents.

The removal path, its durability journal, the id mark and the reasons for the delay are in
[Agent removal](architecture.md#agent-removal).

## Force re-enrollment

The `<force>` sub-block controls when an agent may overwrite an existing registration:

- `enabled` — allow forced overwrite at all
- `key_mismatch` — refuse the overwrite when the newcomer proves it already holds the existing agent's key
- `disconnected_time` — overwrite only if the agent has been disconnected for at least this long
- `after_registration_time` — overwrite only if at least this much time has passed since the last registration

All four guards are evaluated together, and every one of them has to allow the replacement. With the
defaults (`enabled` on, `key_mismatch` on, `disconnected_time` 1 h, `after_registration_time` 1 h) an
agent holding the name or IP is replaced when it has never connected or has been `disconnected` for at
least an hour, was registered at least an hour ago, and the newcomer either omits `key_hash` or
supplies a nonmatching hash. While enabled, the disconnection guard refuses every existing agent whose
status is neither `never_connected` nor `disconnected` (an `active` agent is never replaced), and a
`disconnected` one whose recorded disconnection time is zero or younger than `disconnected_time`. The
exact order is the [guard chain](enrollment-lifecycle.md#a-collision-and-what-key_hash-changes);
the message each guard logs is in [Duplicate handling](architecture.md#duplicate-handling-and-force-replacement).

**A replacement is a deletion.** The agent that loses its name is removed exactly as if it had been
deleted through the API: it goes through the same removal queue, the same writer thread and the same
indexer purge (see [Agent removal](#agent-removal)). A fleet that re-enrolls with names that already
exist generates one deletion per agent, without anyone calling the API. The admission bound applies
as well: when too many deletions are already in progress the *enrollment* is refused, rather than the
replacement going ahead with a purge that cannot be recorded.

**Replacement never reuses the id.** The replacing agent is a new registration and receives a new
id; the replaced id is not handed out again. The one case where a caller can name an id is
`POST /agents/insert`, and there authd refuses rather than replacing: an id outside
`[1, 9999999]`, or `0` (reserved for the manager), answers `9020 Invalid agent ID` on the local socket
before any keystore lookup even runs, and the server API rejects it itself with a 400 before it
reaches authd; an id that belongs to an existing agent answers `9012 Duplicate ID`, and one whose
purge is still pending answers `9018 Agent ID has a pending deletion` (the server API reports it as
`1763`). Delete the agent, let its purge finish, and then the id can be reused.

**A named id is stored in its canonical spelling.** An agent id is a string, so `0042`, `42` and `042`
would otherwise be three identities for one number — remoted resolves all of them to the same agent,
while the agent's inventory sessions and every indexer document carry `042`. authd therefore stores
the id zero-padded to at least three digits (`0042` and `42` → `042`, `01000` → `1000`) **before** the
duplicate and pending-deletion checks, which compare it as a string; the API returns that stored id.

`9018` also covers a wazuh-db that cannot answer whether the id still owes a deletion: the guard fails
closed, because allowing the reuse risks an outstanding purge deleting the new agent's documents.
Auto-assigned ids are unaffected — the id counter comes from authd's own journal.

## Command-line options

`wazuh-manager-control` starts the daemon without arguments; the flags below are for running
`/var/wazuh-manager/bin/wazuh-manager-authd` by hand, typically for troubleshooting. The long
options belong to the token utility and are described in [Enrollment tokens](#enrollment-tokens).

```text
wazuh-manager-authd -[VhdtfP] [-u user] [-g group] [-D dir] [-p port] [-c ciphersuites] [-v path [-s]] [-x path] [-k path]
```

| Flag | Effect | Default |
| --- | --- | --- |
| `-V` | Print the version and license, then exit. | — |
| `-h` | Print the help message, then exit with status `1`. | — |
| `-d` | Enable debug logging. Repeat it (`-dd`) to raise the level. When given, `authd.debug` in the internal options is not read; without it, `-t` reads and range-checks `authd.debug` but does not apply it. | off |
| `-t` | Read and validate `/etc/wazuh-manager/wazuh-manager.conf`, then exit `0` on success. Unlike a normal start, it also checks that the configured certificate and CA files exist (`auth.ssl_*` and `remote.https.*`). When the port-1515 listener would start (authd not disabled, `remote_enrollment` and `legacy_enrollment` on), it also loads `ssl_manager_cert`, `ssl_manager_key` and, when set, `ssl_agent_ca` exactly as the start does, so a file that is not a PEM certificate or key, or a key that does not match its certificate, fails the test. On a master with `use_password` and `remote_enrollment` on, it also checks `/etc/wazuh-manager/authd.pass` as the start would load it (an absent file passes: the start generates it). Last, as the service user (`-u`/`-g`), it opens `/etc/wazuh-manager/client.keys` as the start would: read/write, or read-only when authd is disabled; a file that cannot be opened fails the test with `Unable to open … (key file)`. Nothing is bound or started. | — |
| `-f` | Run in the foreground instead of daemonizing. **Also forces [`disabled`](configuration.md#disabled) to `no`**, so the daemon starts even when the configuration disables it. | off |
| `-u <user>` | User the daemon switches to after startup. | `wazuh-manager` |
| `-g <group>` | Group the daemon switches to after startup. | `wazuh-manager` |
| `-D <dir>` | Accepted, but does not change the working directory: the daemon has already moved into the installation directory before it reads its options, and resolves every path from there. The value only shows up in a debug message. | `/var/wazuh-manager` |
| `-p <port>` | Listening port. Overrides [`port`](configuration.md#port). Not range-checked: `0` or a non-numeric value is rejected (`Invalid port: <value>`), but a value above `65535` wraps. | `1515` |
| `-P` | Require the shared enrollment password. Overrides [`use_password`](configuration.md#use_password), but can only turn it on. | off |
| `-c <suites>` | TLS 1.3 cipher suites. Overrides [`ciphers`](configuration.md#ciphers); validated the same way. | `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256` |
| `-v <path>` | CA certificate used to verify agent certificates. Overrides [`ssl_agent_ca`](configuration.md#ssl_agent_ca). | none |
| `-s` | Verify that the agent certificate names the address it connects from (a SAN entry, else the CN). Overrides [`ssl_verify_host`](configuration.md#ssl_verify_host), but can only turn it on; it needs a CA from `-v` or `ssl_agent_ca`. | off |
| `-x <path>` | Manager certificate. Overrides [`ssl_manager_cert`](configuration.md#ssl_manager_cert). | `/etc/wazuh-manager/certs/remoted.pem` |
| `-k <path>` | Manager private key. Overrides [`ssl_manager_key`](configuration.md#ssl_manager_key). | `/etc/wazuh-manager/certs/remoted-key.pem` |

The overrides are applied after the configuration file is read, so a flag always wins over the
matching `<auth>` option. `-P`, `-s` and `-f` can only enable their setting: no flag turns one off.
The configuration file still has to be valid; the flags do not replace it.

## Enrollment tokens

An enrollment token is the credential a new agent pastes to enroll over `POST /enroll` without the
shared password: `{"ver":1,"adr":…,"pin"|"ca":…,"key":…}` in unpadded base64url, where `adr` is
`host[:port][/prefix]` (default port `1517` and default prefix `wazuh-manager` left out), `pin` is the
SHA-256 of the CA's SubjectPublicKeyInfo — or `ca` the whole PEM of `remote.https.ca_certificate` with
`--embed-ca` — and `key` is the 16-byte token id followed by the 16-byte secret. A token minted with
`--no-credential` has no `key`: it only says where to connect and which CA to trust, and remoted never
accepts its id as a bearer `kid`.

**Minting is master-only** and goes through the local socket, so authd must be running.
The installed executable is `/var/wazuh-manager/bin/wazuh-manager-authd`; run it with `sudo`
(or from a root shell). The following is a usage synopsis: brackets mark optional arguments,
and each line is a separate operation.

```text
wazuh-manager-authd --create-enrollment-token --address <host> [--port N] [--prefix P] [--ttl 30d] \
    [--max-uses N] [--description S] [--embed-ca] [--no-credential]
wazuh-manager-authd --list-enrollment-tokens
wazuh-manager-authd --revoke-enrollment-token <id>
wazuh-manager-authd --show-token[=<token>] [--token-file <path>]
wazuh-manager-authd --purge-enrollment-tokens [--all] [--force]
```

For example, replace `mgr.example.com` with a name in the listener certificate's SAN:

```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address mgr.example.com --ttl 30d
```

The CLI prints the token alone on stdout and, on stderr, its id, endpoint, expiry, pin (when it
pins rather than embeds the CA) and whether it carries a credential; `--show-token` decodes one offline (argument, `--token-file` or stdin), printing
its id but not its credential. `--list-enrollment-tokens` prints one row per token — id, endpoint, expiry, uses, and the `REVOKED` and `CREDENTIAL` columns (`no` under `CREDENTIAL` is a `--no-credential` token) — and never the secret. A relative `--token-file` path is read from the directory the command is run in; when that directory cannot be resolved (it was removed, or the joined path is too long) the path is refused, so give an absolute one. An inline token requires `--show-token=<token>`; a separate positional argument
is not consumed. `--purge-enrollment-tokens` removes dead tokens by default; `--all` also removes
usable tokens and requires interactive confirmation or `--force`. The server API offers the same
operations as `POST`/`GET /agents/enrollment-tokens`, `DELETE /agents/enrollment-tokens/{token_id}`
(revoke) and `DELETE /agents/enrollment-tokens?status=dead|all` (purge), with RBAC
`enrollment_token:create`/`read`/`delete`. The token text is returned once and never listed again.

A mint is checked against the listener as it is on disk, and a failed check answers `9025` with the
reason (`Enrollment token refused: address not in certificate SAN`): `--address` must be a subject
alternative name of `remote.https.certificate` (a DNS name without partial wildcards and never the
subject; an IP literal only against `iPAddress` entries, and accepted with a warning — `Enrollment
token address '…' is an IP address: the token stops working if the manager's address changes. Use a
DNS name if the manager's IP address can change.`, in `wazuh-manager.log`; the
`--create-enrollment-token` CLI also prints it on stderr, as `WARNING: the token address '…' is an IP
address: …`, after the token's details), the certificate
must name something **other than loopback only** — a certificate whose entire SAN set is loopback (or
that carries no SAN extension at all) is refused, while `--address localhost` against a certificate that
also names something reachable is minted normally — and `remote.https.ca_certificate` must have signed it. With `--embed-ca`, the certificates of
`remote.https.ca_certificate`, re-serialised, must also fit in 64 KiB (`the ca_certificate '…' is too
large to embed`).
In a cluster these checks run on the master, where tokens are minted, against the master's own files:
a token for one worker's own address is refused unless the master's certificate carries it too.
`--port`/`--prefix` default to the running `remote.https` values, `--ttl` to 30 days (`N[d|h|m|s]`),
`--max-uses` to unlimited.

**What a mint refuses about the request itself**, before any certificate is read, and identically from
the CLI and the API:

| Rule | Why |
|------|-----|
| `--ttl` at most **3650 days** (315360000 s) | A token's expiry is stored as an absolute time in a signed `time_t`. A longer lifetime does not produce a distant expiry, it produces a **negative** one, which the store's own loader refuses — and a record like that is one every node carries, because the cluster replicates the file |
| `--description` and `--prefix` at most **256 characters** | Both are persisted in `/etc/wazuh-manager/enrollment_tokens.json`, re-serialized on every consumed use and shipped to every worker |
| `--address` at most **253 characters** | The longest DNS name, and the API's `maxLength`. Refused up front, before the certificate is read: `adr_is_dns_name()` would refuse it too, but only after the SAN match, and the CLI applies no format of its own |
| `max_uses` at most **4294967295** (`UINT_MAX`) on the socket and the API | The use counter is stored as an `unsigned int`; anything above wraps. The socket answers `9002` rather than `9025` for this one, and the CLI's `--max-uses` accepts at most **1000000000** (`0` or omitted = unlimited) |
| No control character (`\n`, `\r`, `\t`, DEL, terminal escapes) in `--address`, `--description` or `--prefix` | The description is written into the INFO line that records who minted which token, and the address into the WARN line that records a refused mint, so a newline in either forges a second record. The refusal of such an address is logged without it. Spaces and ordinary punctuation are free text as before |

A refusal is `9025` with the reason (`Enrollment token refused: ttl must be between 1 and 315360000
seconds (3650 days); 0 takes the default`). The CLI refuses an out-of-range `--ttl` locally, without
reaching the socket; it also refuses `--ttl 0` (the `0` = default form is the socket's and the API's: omit `--ttl` on the CLI to get the 30 days), and a `--max-uses` above 1000000000. The Server API checks the lifetime before it
asks authd as well: a `ttl` that is not a number with an optional `d`, `h`, `m` or `s`, or one above 3650 days,
answers `400` with error `1411` (`TimeFrame is not valid`) and not the `9025` text; `0`, with or without a unit,
is passed on and takes the default.

An entry of the store that cannot be read — a negative `expires` or any other malformed
field — is **dropped with a warning** and the rest of the file is
loaded; the next write removes it from the file. What is still refused whole is a document that is not
JSON, that carries another `version`, that has no `tokens` array, or that holds more tokens (or bytes)
than this manager could ever write back: in those the tokens already loaded are kept.

**The API also bounds `address`, `prefix`, `description` and `max_uses` at the schema level, before
authd ever sees them** (`POST /agents/enrollment-tokens` answers `400` naming the field), matching
the limits above exactly rather than inventing separate ones — a request over any of them never
reaches the local socket that reads at most 64 KiB and would otherwise drop the connection. Any
other caller-fault error authd reports for these verbs, beyond the ones with their own mapping
(`9022` -> `1767`, `9025`/`9004` -> `1768`, `9015` -> `1769`, `9029` -> `1771`), is answered as
`1773` *Enrollment token request refused by the manager*, carrying authd's own code and message.
`9001`, `9002`, `9003` and `9016` are never turned into a `1773` even though they fall in the same
numeric range — none of them can mean the caller did anything wrong (an internal authd fault, a
malformed request the framework itself built, or a transport failure), so they surface as a `500`
instead of a misleading `400`.

**There is no `GET /agents/enrollment-tokens/{token_id}`.** The listing is the only read path:
`GET /agents/enrollment-tokens?q=id=<id>` answers the usual `affected_items` envelope, and an
unknown id comes back as an empty list, not a `404`. `token_get` was folded into `token_list` and
never implemented as its own verb.

The agent presents the token as a `wazuh-enroll+jwt` bearer whose `kid` is the token id, signed with
the key HKDF-SHA256 derives from the secret (label `WAZUH-ENROLL-TOKEN-KEY`). remoted verifies it
against its read-only replica of the store and forwards `add` with `token_id`; authd re-checks the
state — `9022` unknown or revoked, `9023` expired, `9024` out of uses — and reserves the use **before**
creating the agent, releasing it if the `add` is refused. Revocation is idempotent, the token stays
listed with `revoked: true`, and because the master re-checks on every `add` it takes effect at once,
even through a worker whose replica the cluster has not refreshed yet. **Which rejection an agent sees
depends on who notices first**: remoted answers its uniform `401` when its own replica already knows the
token is gone, and `403` carrying authd's `9022` when the master is the one that catches it. Both are
correct and an operator should expect either.

**Only one rotation at a time per agent.** A re-enrollment takes a reservation on the agent *before* reading its secret from the database, and the writer releases it
when the new credentials are stored. Two requests with the same bearer therefore produce **one** credential: the second is answered `9030` — *Re-enrollment already
in progress* — which remoted turns into **409** and counts as `remoted.enroll.reenroll.rejected_in_progress`. It means «retry», as opposed to the `9027`/401 a bearer
gets once the rotation has landed and its secret is the previous generation's. If the database write fails, the reservation is deliberately kept: the row still names
the old secret, so releasing it would let that secret authorise another rotation. The agent cannot re-enroll again on that manager until the transition is written —
subject to the recovery limitations linked below.

**Local-socket credentials are recorded before the answer.** The identity journal preserves pending
credentials until a database commit; a failed append refuses the operation with `9031` (`503` at
`/enroll`). See [the identity journal](architecture.md#the-identity-journal) for its bounds, retry
behaviour, legacy-worker exception and current recovery limitations. A force replacement is not
fully rolled back if its final journal append fails.

**A revoke that cannot be written says so.** If the store file cannot be rewritten, the token is refused
from that moment on this manager, but the answer is `9029` — *Enrollment token store write failed*, the
API's error `1771` with HTTP 500 — and not the `9022` of a token that does not exist: the id is real and
what the operator has to do is retry, not go looking for it. The pending revocation is remembered, so a
reload does not undo it and the next token verb writes it. Two related contracts are worth stating: a
**use** counted while the file cannot be written is *not* durable (a restart may admit one more
enrollment with that token, or several if writes keep failing — revocation survives restart only
after a successful store write),
and a store file above the supported limits (5000 tokens, or the byte ceiling below what the replica
accepts) is **not loaded at all**, with a warning naming which limit it crossed.

**Purging is not revoking.** A revoked token stays in the store, listed and auditable; a purged one is
removed from the file. `--purge-enrollment-tokens` (`DELETE /agents/enrollment-tokens?status=dead`)
removes only what can no longer authorise an enrollment — revoked, expired, or out of uses — and never
a token that is merely unused: one minted this morning and not handed out yet is a live token, not a
leftover. `--all` (`status=all`) empties the store instead. For `--all` the CLI asks for confirmation unless
`--force` is given, and without a terminal to ask from it refuses (exit `1`) instead of assuming
consent. A purge that finds nothing to remove does not rewrite the
file, so it does not make every node reload a store that has not changed. Like minting and revoking,
purging is master-only (`9015` on a worker); the workers receive the pruned file through the cluster.

**The store is bounded.** authd refuses to mint beyond 5000 tokens, and refuses before the file would
grow past 7 MiB — one MiB under the 8 MiB above which remoted's replica stops accepting it, which would
otherwise leave every node quietly enrolling against a stale set of tokens. Reaching either limit
answers `9025` naming the purge. The count is about *usable* tokens: a mint that finds the store full
purges the dead entries by itself and only refuses when 5000 tokens are genuinely in use, and a warning
is logged from 80% of the cap onwards. Record size depends on the address, description and CA bundle. Embedding the CA can make the byte
ceiling bind before the count limit.

## Re-enrollment secret

Every `add` answered over the local socket carries `reenroll_secret`: 32 random bytes as 64 lowercase
hex chars, retained in `agent.reenroll_secret` in `global.db` and temporarily in the identity
journal — never in `client.keys` or returned by `get`. An enrollment over port 1515 gets none, on
the master or [forwarded by a worker](architecture.md#the-identity-journal) alike. To re-enroll keeping
its id, the agent sends on `POST /enroll` a `wazuh-enroll+jwt` bearer whose `kid` is its own id, signed
with the key derived from that secret (label `WAZUH-REENROLL-KEY`). remoted holds no copy of the
secret, so it forwards `add` with `reenroll: {kid, bearer}` unverified and the **master** judges it,
inside the window of [`remoted.jwt_max_age` and `remoted.jwt_clock_skew`](configuration.md#remotedjwt_max_age-and-remotedjwt_clock_skew).

On success the entry is rotated in place — same id, new key, new secret — and the writer issues
`global set-agent-credentials` instead of an insert: nothing is deleted, no indexer purge is recorded,
and the `<force>` guards play no part. **The groups of the record are kept**: a re-enrollment does not
apply the `groups` the request names (the agent sends the groups it is configured with, which only a
first enrollment applies), and does not check them either. To change the groups of an enrolled agent,
use the server API's group assignment (`PUT /agents/{agent_id}/group/{group_id}`,
`DELETE /agents/{agent_id}/group/{group_id}`, or `PUT`/`DELETE /agents/group` for several agents). The **name and
address are not kept**: the entry takes the request's `name`, and its address is what `ip` resolves to
on `POST /enroll` — so a request without `ip` registers `any` again (or the connection's source address
under [`use_source_ip`](configuration.md#use_source_ip)), even for an agent registered with an address
or network before. Refusals: `9026`
(no such agent, or a row without a valid secret — enrolled over 1515, or a `global.db` rebuilt from
`client.keys`), `9027` (malformed, another `kid`, bad signature, or combined with `token_id`, `id` or
`key`), `9028` (outside the window); a name or IP owned by *another* agent still answers `9008`/`9007`.
When the agent's row cannot be read at all (wazuh-db answers an error or cannot be reached) the answer is
`9001` (`500`), not `9026`: the agent keeps its secret and retries.

**Agent ids of up to eight digits.** The `kid` is validated with `OS_IsValidID()`, which accepts at most
eight characters, and the agent applies the same rule to the answer. Every agent id has at most eight
digits: authd assigns ids up to `99999999` and then refuses an enrollment with `9033` ("No agent ID
left"; the log says `No automatic agent ID is left`). `POST /agents/insert` accepts one digit
less, `[1, 9999999]`, and refuses an id above it with `9020` (the server API refuses it when it validates
the request, with a `400`). An inserted id raises the automatic id counter to it and the counter never goes
back, so the seven-digit cap keeps a single insertion from leaving no automatic id: at least 90,000,000
remain. Widening the range is a change to the agent, the id assigner and the deletion recovery together.

### Changing the master node

The secret lives in the master's `global.db`, which the cluster does **not** replicate
(of authd's files, `cluster.json` carries only `client.keys`, `/etc/wazuh-manager/authd.pass` and
`/etc/wazuh-manager/enrollment_tokens.json`). A promoted node rebuilds its agent rows from the `client.keys` it
received, with a NULL secret.

The agents themselves keep working: `client.keys` *is* replicated, so their keys still
authenticate. What does not carry over is the secret each agent holds: the new master has never
seen it, so a re-enrollment with it answers `unknown_agent` (`9026`). The agent then discards that
secret and enrolls again with the credential it is configured with (an enrollment token or a
password); with neither, it retries without one, which only a manager that accepts
credential-less enrollment honours — otherwise an operator re-points it with a token.

**Rebuilt rows carry no secret.** Rebuilding the agent rows from
`client.keys` — what `wazuh-manager-modulesd` does when it finds rows missing — does **not** bring the
secrets back: `client.keys` never held them, so those rows get a NULL secret and their agents answer
`9026` until they enroll again. The identity journal (see above) does not change this either: it only
covers the transitions this manager actually handed out.

## Local socket enrollment protocol

In addition to the TLS enrollment path on port 1515, authd exposes a local-only enrollment API over
the Unix domain socket `queue/sockets/auth.sock`. Its clients are the server API (agent
registration and deletion, and the enrollment-token endpoints), the token CLI described above, and
`remoted_module`'s `POST /enroll` bridge (see
[HTTPS enrollment](../remoted/https-events-api.md#enrollment-endpoint-post-enroll)). Access to the
socket is the only authorization: none of them goes through TLS or the enrollment password.

On a cluster **worker** node: a self-enrollment-shaped `add` request (no caller-supplied `id` or
`key` — the only shape `/enroll` and port 1515 ever produce) is forwarded to the master over the
same cluster protocol port 1515's own worker-to-master enrollment forwarding already uses, and
answered with the master's result — a transport failure during that forward answers `9016` ("Cannot
communicate with master node"). An `add` that DOES carry a caller-chosen `id` and/or `key` (an
admin/restore-style add — the API's `POST /agents/insert` sends this shape, self-enrollment never does)
is rejected outright with `9015`, same as `remove`/`get`: there is no cluster RPC to honor a
caller-chosen identity on a worker, so this is an explicit rejection rather than silently returning a
different id/key than the one requested. An `add` carrying `token_id` or `reenroll` is **not** in that
group: both travel to the master with the rest of the request and are judged there, which is the
only place the token store is written and the only place a re-enrollment secret exists. What a
worker does refuse with `9015` is the administrative `token_create`/`token_revoke`/`token_purge`
verbs — see [Cluster](#cluster) and
[the enrollment lifecycle](enrollment-lifecycle.md#step-6-worker-or-master).

A request is a single-line JSON object:

```json
{"function": "add", "arguments": { "name": "myagent", "ip": "any" }}
```

`function` is one of:

- **`add`** — register a new agent (or replace an existing one, subject to the same duplicate
  ID/IP/name and `force` checks used by the network enrollment path). Arguments:
  - `name` (required), `ip` (required, or `"any"`)

    The name must be *storable* in `client.keys`: non-empty, at most 128 characters, no whitespace
    or control bytes, and not starting with `#` or `!`. A name violating any of these is rejected
    with `9017` ("Invalid agent name") — distinct from `9005` ("No such name"), which means the
    argument was absent. This is deliberately a narrower rule than the `OS_IsValidName()` charset
    the two *enrollment* paths (port 1515 and `POST /enroll`) enforce on the names they mint: it
    refuses only what the `<id> <name> <ip> <key>` line format cannot represent, so names that
    the API has always accepted — containing `%`, a single character, or a leading `.` — keep
    working. The local socket applies neither `use_source_ip` nor the agent-version check, and the
    request carries no version. The `ip` is registered, checked for duplicates and answered in the
    form port 1515 registers it in (a dotted mask as its prefix length, a full-length mask dropped,
    IPv6 expanded), so `10.0.0.15/32` is a duplicate (`9007`) of an agent at `10.0.0.15`; a
    leading `!`, a non-contiguous dotted mask and anything that is not an address answer
    `9006 No such IP`.
  - `id` (optional) — request a specific agent ID instead of letting authd assign the next one; must
    be a positive integer of at most seven digits (no greater than `9999999`, leading zeros aside)
    and other than `0` (reserved for the manager), or the request fails with `9020 Invalid agent ID`.
    The automatic id counter is raised to it, so automatic ids continue after it
  - `groups` (optional) — comma-separated centralized group(s) to assign; repeated names are
    dropped, and a list naming no group (`""`, `","`) is the same as no `groups` argument (the
    agent joins `default`). Applied by a first enrollment only: a re-enrollment (`reenroll`) keeps the
    groups of the record and ignores this argument
  - `key` (optional) — a caller-supplied key instead of a randomly generated one; must be exactly 64 lowercase hex chars (32 bytes), otherwise the request fails with `9019 Invalid agent key`
  - `key_hash` (optional) — hash of the agent's current key, used the same way as the `K:` field
    in the network protocol when deciding whether a `force` replacement applies
  - `force` (optional, object) — see below
  - `token_id` (optional) — the [enrollment token](#enrollment-tokens) being consumed: 22 base64url
    chars, or the request answers `9022`
  - `reenroll` (optional, object `{"kid": "<agent id>", "bearer": "<wazuh-enroll+jwt>"}`) — a
    [re-enrollment](#re-enrollment-secret); cannot be combined with `token_id`, `id` or `key` (`9027`)
  - `source` (optional) — the address the enrollment request came from, sent by remoted's
    `POST /enroll` (the agent's peer address) and forwarded by a worker to the master. Only logged:
    `Agent key generated for agent 'N' (requested by <source>)`; without it the line says
    `(requested locally)` (the server API). A value that is not printable as an address is
    ignored; a non-string one answers `9002`
  - `legacy` (optional boolean) — set by a worker forwarding a port-1515 enrollment to the master:
    the master then issues no `reenroll_secret` and records no identity-journal entry, as for a
    direct port-1515 enrollment (see [the identity journal](architecture.md#the-identity-journal)).
    A non-boolean value answers `9002`
- **`remove`** — delete an agent. Arguments: `id` (required), `purge` (optional boolean; same
  meaning as the [`purge`](configuration.md#purge) configuration option, but scoped to this one
  request)
- **`get`** — look up an agent's stored data. Arguments: `id` (required)
- **`token_create`** — mint an [enrollment token](#enrollment-tokens) (master only). Arguments:
  `address` (required), `port`, `prefix`, `ttl` (seconds, `0` = the 30 day default, at most
  315360000), `max_uses` (`0` = unlimited), `description`, `embed_ca`, `no_credential` (booleans).
  `ttl` out of range, an `address` over 253 characters, and a `description` or `prefix` over 256
  characters, or any of the three carrying a control character, answer `9025` with the reason; a
  missing or empty `address`, or one that is not a string, answers `9004`, and any other argument
  of the wrong type or a `max_uses` above 4294967295 answers `9002`. Answers
  `{"error": 0, "data": {"token": "<token>", "id": "<id>", "adr": "<endpoint>", "expires": <epoch>, "pin_hex": "<sha256>"}}`
  (`pin_hex` only when the token pins rather than embeds the CA)
- **`token_list`** — no arguments. Answers `{"error": 0, "data": [{"id", "adr", "created", "expires",
  "max_uses", "uses", "revoked", "credential", "description"}, …]}` — never the secret
- **`token_revoke`** — arguments: `id` (required). Answers `{"error": 0, "data": {}}`; an unknown id
  answers `9022`
- **`token_purge`** — arguments (all optional): `scope`, either `dead` (the default, and what a
  request with no `arguments` at all asks for) or `all`. Answers
  `{"error": 0, "data": {"removed": <n>, "remaining": <n>, "ids": ["<id>", …]}}`; any other scope
  answers `9002`, and a worker `9015`

A successful `add` responds with:

```json
{"error": 0, "data": {"id": "001", "name": "myagent", "ip": "any", "key": "<key>", "reenroll_secret": "<secret>"}}
```

`get` answers the `add` shape without `reenroll_secret`, a successful `remove` responds with
`{"error": 0, "data": "Agent deleted successfully."}`, and any failure responds with
`{"error": <code>, "message": "<description>"}` (for example `9007` "Duplicate IP", `9013` "Maximum
number of agents reached", `9033` "No agent ID left", or `9022`–`9032` for the token, re-enrollment and
identity-journal paths — see the
[error code table](architecture.md#error-codes)).

**Per-request force override:** the `force` object on an `add` request, when present, completely
replaces the daemon's configured [`<force>`](configuration.md#force) block for that single
request — including `disconnected_time` and `after_registration_time` — regardless of what is
configured in `wazuh-manager.conf`. This lets a local caller force an overwrite the running
configuration would otherwise reject, without changing authd's own configuration. If `force` is
omitted, the configured `<force>` settings apply as usual. Shape:

```json
{
  "enabled": true,
  "key_mismatch": true,
  "disconnected_time": { "enabled": true, "value": "1h" },
  "after_registration_time": "1h"
}
```

Every member shown is required once `force` is present: a missing `enabled`, `key_mismatch`,
`disconnected_time`, `disconnected_time.enabled`, `disconnected_time.value` or
`after_registration_time` answers `9002`. `disconnected_time.value` and `after_registration_time`
each accept either a number of seconds or a string with a time suffix (`s`, `m`, `h`, `d`), the
same as their XML configuration equivalents. A worker ignores the override: it forwards the
request and the master applies its own `<force>` block.

The socket also accepts a small set of plain-text (non-JSON) administrative commands, handled
separately from the JSON API above: `getconfig auth` returns the daemon's current effective
`auth` section as JSON (`ok {"auth": {...}}`, schema defaults applied; the internal options are not
included); any other section name or unrecognized command returns an `err <message>` response. Any
input that is not a JSON object takes this path, so a malformed JSON request answers
`err Unrecognized command`, not `9002`.

## Manager certificate

authd has no certificate-generation mode. The
pair referenced by [`ssl_manager_cert` and `ssl_manager_key`](configuration.md#ssl_manager_cert) is
the HTTPS agent listener's: the manager's credential resolver issues it at installation and nothing
reissues it afterwards; a deployment on its own PKI replaces it out of band, for example with the
Wazuh installation assistant's `wazuh-certs-tool` (see
[Using certificates issued elsewhere](../../getting-started/installation.md#using-certificates-issued-elsewhere)).
Without the files the manager fails closed before authd runs: `wazuh-manager-control start` refuses
it at its credential check (`Unresolved credentials`, error 21 with `-j`, the missing file named in
`wazuh-manager.log`) or, when that check does not run, at the configuration test with the validator's
`(1244) … file not found` verdict. When the files exist but the SSL context cannot be built — most
often because the service user cannot read them — authd logs
`SSL context setup failed (certificate '<cert>', key '<key>'). authd reuses the HTTPS agent
listener's pair, issued at installation and never reissued at start: check that both files are owned
by root:wazuh-manager with mode 0640, or provision them; see 'Credentials' in the installation guide.
Exiting.` and exits. authd builds that context only when it opens port 1515
(`remote_enrollment` and `legacy_enrollment` both on).

## Development

The in-repo companion to these pages (a plain path — it lives outside this book):

- `src/os_auth/README.md` — the developer's map of the module: its source layout, the
  functional/non-functional requirements catalog (RF, RNF, and the `REQ-PURGE` contract with
  inventory-sync), the design decisions (D1–D19) with the reasoning behind each, the load-bearing
  invariants, the operational notes, and which test suite covers what.
- `src/config/src/authd-config.c` — the reader of the `auth` section (`Read_Authd_JSON()`), shared
  by authd and remoted's enrollment bridge; the option names, types and defaults themselves come
  from the manager configuration schema, `src/shared_modules/manager_config/schema/wazuh-manager.schema.json`.
- `src/shared/src/enrollment_token.c` — the token codec (the JSON document, its base64url wrapping
  and the HKDF), shared with the agent side.
