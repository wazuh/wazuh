# Agent enrollment lifecycle (`POST /enroll`)

One agent, followed end to end: from the moment an operator mints an enrollment token to the moment
that agent's key is in `client.keys` and its row is in `global.db`. Twelve steps, each naming which
component acts, what it decides, and what it leaves behind on disk.

This page is the **narrative**. The reference detail lives in its own places and is linked rather
than repeated: the token store's file format, the CLI and the store's bounds are in
[the module overview](README.md#enrollment-tokens), the numeric refusals in
[the error-code table](architecture.md#error-codes), the HTTP contract in
[the HTTPS Agent API](../remoted/https-events-api.md#enrollment-endpoint-post-enroll), and the
configuration in [the configuration reference](configuration.md).

Port 1515 is a different path and is **not** described here. Its agent-facing protocol uses no
enrollment tokens or JWT bearers and returns no re-enrollment secret. See
[the module overview](README.md#how-it-works).

## The shape of it

```mermaid
sequenceDiagram
    autonumber
    participant OP as Operator
    participant CLI as authd CLI<br/>(master)
    participant TS as /etc/wazuh-manager/enrollment_tokens.json
    participant AG as Agent
    participant RM as remoted<br/>POST /enroll (1517)
    participant AD as authd<br/>auth.sock
    participant IJ as pending-identities
    participant WR as authd writer
    participant CK as client.keys
    participant DB as global.db

    OP->>CLI: --create-enrollment-token --address …
    CLI->>AD: token_create (master local socket)
    AD->>TS: store id + secret + anchor
    AD-->>CLI: token and metadata
    CLI-->>OP: the token (once, on stdout)
    OP->>AG: the token, out of band
    Note over AG: derive the signing key from the secret<br/>sign a wazuh-enroll+jwt (kid = token id)
    AG->>RM: POST /enroll + Bearer
    Note over RM: TLS handshake before HTTP<br/>enabled? → protocol-version → body cap<br/>→ classify by kid → verify against its replica
    RM->>AD: add {name, ip, groups, key_hash?, token_id}
    Note over AD: worker forwards to master
    AD->>TS: reserve one use
    Note over AD: duplicate / force checks → assign id + key + secret
    AD->>IJ: record the credential
    AD-->>RM: id, key, reenroll_secret
    RM-->>AG: 200
    WR->>CK: rewrite whole
    WR->>DB: insert-agent
    WR->>DB: global commit
    WR->>IJ: drop the line
    CK-->>RM: reload
    Note over AG,RM: only now is the agent authenticated
```

---

## Step 1: The operator mints a token

The installed CLI invocation is (replace the hostname with the listener's certified name):

```bash
sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address mgr.example.com
```

This is a **client of the local socket**,
not a standalone generator: it connects to `queue/sockets/auth.sock` and sends the `token_create`
verb, so authd must be running, and it runs on the **master only**. A worker answers `9015`.

Minting checks the configured certificate, not network reachability: `--address` must match the subject alternative names of
`remote.https.certificate`, that certificate must name something other than loopback, and
`remote.https.ca_certificate` must have signed it. The full list of checks is in
[the module overview](README.md#enrollment-tokens).

Two artifacts come out of one mint, and they go to different places:

| Artifact | Where it goes | Lifetime |
|---|---|---|
| The **token string** | stdout at creation; no CLI command retrieves it later | the operator's to distribute |
| The **record** (`id`, `secret`, `adr`, anchor, `expires`, `max_uses`, `uses`, `revoked`) | `/etc/wazuh-manager/enrollment_tokens.json` on the master | until purged |

The record is what the manager keeps. The token string is what the agent gets. Listing omits the
secret and token text, but the stored record retains the material needed to reconstruct the token;
the one-time CLI output is not a guarantee of irrecoverability.

## Step 2: What a token actually is

The token an operator copies is **unpadded base64url of a compact JSON object**. Decode it with
base64url and you get the following shape (`--show-token` instead prints a readable description
that omits the credential):

```json
{"ver":1,"adr":"mgr.example.com","pin":"…","key":"…"}
```

| Member | Meaning |
|---|---|
| `ver` | format version, always `1`; anything else is refused |
| `adr` | where to connect: `host[:port][/prefix]`. The default port `1517` and the default prefix `wazuh-manager` are **dropped** on encoding, so a default deployment's token carries only a hostname |
| `pin` **or** `ca` | the trust anchor — exactly one, never both and never neither |
| `key` | the credential: 32 bytes, base64url — the 16-byte token id followed by the 16-byte secret. Absent on a `--no-credential` token |

That is the whole document. There is no signature on the token itself. Distribute it through a
trusted channel: replacing the descriptor can replace both the destination and its trust anchor,
and reading its `key` reveals the enrollment credential.

### What the `pin` is

The `pin` is **32 bytes: the SHA-256 of the DER encoding of the CA certificate's
SubjectPublicKeyInfo**. Not the certificate, not the certificate's fingerprint — the public key
structure inside it (`w_x509_spki_sha256()` in `src/shared/src/x509_op.c`).

When `remote.https.ca_certificate` holds a bundle, the pin is taken from the certificate in it that
**actually signs the listener certificate**, not from the first one in the file.

Tokens are only minted on the master, so this is the master's listener certificate and the master's
`ca_certificate`, whichever node the token's address names.

That choice has one practical consequence worth knowing before renewing anything: **the pin survives
a CA certificate renewal as long as the key pair is kept.** Re-issuing `root-ca.pem` with a new
validity window, a new serial or a new subject does not invalidate tokens already handed out.
Changing the CA key changes the pin. Once the listener's certificate chain requires that new key,
an old pin cannot authenticate it; other certificate and hostname checks still apply independently.
See [Enrollment tokens and a rotation](../remoted/ca-rotation.md#enrollment-tokens-and-a-rotation).

The CLI prints the same 32 bytes in hexadecimal as `pin:` on stderr so an operator can compare it
against a CA out of band, with the installed default CA path:

```bash
sudo openssl x509 -in /etc/wazuh-manager/certs/root-ca.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

If the configured CA file is a bundle, run this command on the signing certificate extracted
from that bundle: `openssl x509` reads only its first certificate. Inside the token the digest
is base64url; the two are the same value in different encodings.

> **Do not confuse it with `ca sha256`.** `--show-token` prints a `ca sha256:` line for an embedded
> CA, and that one is the digest of the **whole certificate**, not of its public key. The two are
> different values for the same CA, and only the `pin:` line is what a token pins.

The **agent must verify the pin** against the CA it uses to authenticate the listener. The manager
mints and distributes this value; remoted's bearer verifier does not read it. A pin mismatch is a
client-side trust failure, not one of authd's enrollment error codes.

### The alternative: `--embed-ca`

`--embed-ca` replaces `pin` with `ca`, carrying the CA itself inside the token. The agent then has
the certificate rather than a digest of its key, and needs nothing else to build a trust store.

What goes in is the **certificates** of
[`remote.https.ca_certificate`](../remoted/configuration.md#httpsca_certificate), re-serialised
rather than copied: a bundle travels as a bundle, and a private key that shares the file is never
included. The re-serialised PEM bundle may not exceed 64 KiB when embedded — a larger one is
refused with `9025` (`Enrollment token refused: the ca_certificate '…' is too large to embed`); this
is not a limit on the input CA file used for pinning.

Embedding increases the stored record by the size of the PEM bundle, including JSON escaping.
The store's byte ceiling can therefore bind before its token-count ceiling. A pinned token instead
requires the agent to obtain the CA separately, for example from `GET /cacerts`.

> An agent that can already reach the listener has a third option that needs no token at all:
> `GET /cacerts` hands out the same CA unauthenticated. The pin exists so the agent can *verify*
> what it fetched, which is the part an unauthenticated endpoint cannot give it.

### What the `key` is

`key` is **32 bytes, base64url**: the 16-byte token **id** followed by the 16-byte token **secret**.
The agent splits them; the manager stores them separately, the id in the clear and the secret as the
thing that proves possession. Both come from OpenSSL's CSPRNG, and a minted id that happens to
collide with an existing one is redrawn.

The id appears in `--list-enrollment-tokens` and in the bearer's `kid`. The secret is omitted from
listing, but is present in the token handed to the operator, the store file and authd's in-memory
store. The store file is also replicated to workers. Temporary derivation buffers are wiped;
that does not remove the retained credential.

Careful with the encodings, because three different lengths describe the same values. The `key`
member is 43 base64url characters for its 32 bytes; the id alone is 22 characters, which is the
shape remoted classifies a `kid` by; the pin is 43 characters in the token and 64 hexadecimal
characters on the CLI.

A `--no-credential` token has **no `key` member at all**. It says where to connect and which CA to
trust, and nothing more; remoted never accepts its id as a bearer `kid`. On an agent that is not
enrolled yet, the first start enrolls through the same verified path as the other shapes: the CA
(pinned or embedded) is checked, the enrollment is verified against it whatever `<verification_mode>`
says, and the anchor is committed and the token removed only once the enrollment succeeded. It
presents the password configured in the agent's `authd.pass` as its credential when there is one, and
none otherwise; it does not depend on `<enrollment><enabled>`. A credential-bearing token never
presents `authd.pass`. `wazuh-agent-auth` given a credential-less token does the same: it presents
the agent's `authd.pass` when there is one, verified against the token's CA.

## Step 3: The agent derives a key and signs a bearer

The enrollment request carries a bearer rather than the secret. The agent derives a signing key
from the secret and signs a short-lived JWT.

**The derivation is one construction with three labels:**

```
key = HKDF-SHA256(
          IKM  = the secret,
          salt = 32 bytes of 0x00,
          info = <label> || 0x01,
          L    = 32 bytes)
```

| Credential | IKM | `info` label |
|---|---|---|
| Shared enrollment password | the first line of `/etc/wazuh-manager/authd.pass`, with trailing CR/LF removed | `WAZUH-ENROLL-JWT-KEY` |
| Enrollment token | the token's 16-byte secret | `WAZUH-ENROLL-TOKEN-KEY` |
| Re-enrollment | the agent's 32-byte `reenroll_secret`, decoded from its 64 hex characters | `WAZUH-REENROLL-KEY` |

The labels are the domain separator: the same bytes fed to two of them yield unrelated keys. The
trailing `0x01` is a version byte, reserving room to change the construction without ambiguity. HKDF
is deterministic and uses a fixed zero salt. The shared C++ implementation uses OpenSSL HKDF;
authd's re-enrollment verifier calls it through its C bridge. The shared C token codec implements
the token derivation separately, with matching frozen vectors. Known-answer vectors cover all three labels.

**The bearer is a `wazuh-enroll+jwt`**, a deliberately closed profile:

| Part | Contents |
|---|---|
| Header | exactly `{"alg":"HS256","typ":"wazuh-enroll+jwt"}`, plus `kid` for the two keyed forms |
| Claims | exactly `{exp, iat, jti, nbf}` — no `iss`, no `sub` |
| Lifetime | the signer uses **60 s**; verification accepts `0 < exp - iat <= 60 s` and requires `nbf == iat`; `jti` is 16 random bytes encoded as 22 canonical base64url characters |

It binds **who and when, and nothing else**: not the method, not the request target, not the body.
TLS protects those. There is no replay store, so a captured bearer can be replayed inside its
acceptance window, bounded in practice by authd's duplicate-name and duplicate-IP rules.

The verifier requires `iat <= now + skew`, `now <= exp + skew`, and, for a past `iat`,
`now - iat <= max_age + skew`. With a 60-second token and the default `max_age=60`, `skew=30`,
the maximum accepted age is 90 seconds, but issuance in the future is tolerated for only 30 seconds.
See [the timing options](configuration.md#remotedjwt_max_age-and-remotedjwt_clock_skew).

The `kid` is what tells the three credentials apart, and it is read **by shape, before any signature
work**:

| `kid` | Credential | Who verifies it |
|---|---|---|
| absent | the shared enrollment password | remoted, and only when configured to require it |
| 22 base64url characters | an enrollment token id | remoted, against its replica, **always** |
| a canonical agent id, e.g. `001` | the agent's own re-enrollment secret | **authd on the master** — remoted forwards it unverified |

The two keyed shapes are disjoint: canonical agent IDs have at most ten decimal digits, while a
token id has 22 canonical base64url characters.

The classifier's range is wider than authd's current eight-character `OS_IsValidID()` check:
nine- and ten-digit agent ids reach authd but fail re-enrollment with `9027`. See the
[current limitations](README.md#re-enrollment-secret).

## Step 4: remoted classifies the request

`POST /enroll` uses enrollment credentials instead of the per-agent `wazuh-agent+jwt` bearer.
`GET /` and `GET /cacerts` also bypass that bearer. TLS, including any required client certificate,
is checked before HTTP dispatch. Once a request reaches the enrollment handler, checks run in this
order:

1. **Is enrollment enabled?** If not, `403` immediately — before any credential is examined and
   without touching authd. The route always exists, so this is distinguishable from a `404`.
2. **`protocol-version`**, then the body cap. Both before any credential.
3. **Classification by `kid`**, then verification as the table above describes.
4. **Body decoding and validation**, including the agent version policy, before contacting authd.

### How configuration affects the token's credential

This is the question that most often produces a surprise, and the answer is narrow:
**`use_password` does not bypass verification of a recognised token bearer.** Enrollment enablement,
TLS requirements, body limits and the JWT time policy still apply.

| Configuration | Request with a token `kid` | Request with no `kid` |
|---|---|---|
| `use_password` **on** | verified against the replica | the shared-password bearer is **required** |
| `use_password` **off** | verified against the replica, identically | anything passes: no header, a non-bearer scheme, garbage |

A bearer recognised as a token by the strict header parser is checked in every mode. A malformed
header that cannot be classified falls through to the password/open policy. An operator who minted a
token *with* a credential expects it to mean something, and silently ignoring it because the manager
happens to be in open mode would turn a deliberate restriction into decoration. Symmetrically,
`use_password` decides only what happens to a request that presents **no** token: with it on, the
shared-password bearer is required; with it off, the endpoint is open.

A re-enrollment `kid` likewise takes its own path in every mode, including when `/etc/wazuh-manager/authd.pass` is
missing on that node — the password key is simply not involved.

> Mutual TLS is independent of both. If the listener requires a client certificate *and*
> `use_password` is on, both apply: they are two checks on the same connection, not a choice.
> A token does not replace the client certificate: the agent presents its `<agent><ssl>`
> certificate and key on the token bootstrap's `GET /cacerts` and `POST /enroll` as on every other
> request.

### What remoted can refuse on its own

Against its **read-only replica** of the token store, remoted resolves the `kid`, then checks the
signature, then the expiry, then the revocation — in that order, so an `expired` or `revoked` answer
only ever reaches a caller that proved it holds the secret. An unknown id forces one re-read of the
replica, subject to a reload rate limit, before being refused, because a token minted on the master moments ago may not have reached
this node yet.

Whether a stale token is refused **here** or by the master is not fixed, and an operator should
expect either: remoted answers its uniform `401` when its own replica already knows, and relays
authd's `403` when the master is the one that catches it.

## Step 5: remoted bridges to authd

remoted owns no enrollment business logic. It validates the body — `name`, `version`, `groups`, `ip`
— resolves the source IP, and sends an `add` over `queue/sockets/auth.sock`:

```json
{"function":"add","arguments":{"name":"…","ip":"…","groups":"…","key_hash":"…","token_id":"…","source":"…","deadline_ms":1763385600000}}
```

`source` is the agent's peer address, used only in authd's log line. `force`, `id` and a raw `key` are **never** sent by this route, even though the socket accepts all
three. Fresh enrollment gets an auto-assigned id and a manager-generated key; re-enrollment instead
sends `reenroll: {kid, bearer}` and keeps the id named there. A worker ignores a socket caller's
`force` override and uses the master's policy.

### The deadline remoted stamps

`deadline_ms` is the instant — absolute, milliseconds since the Unix epoch — **after which remoted
can no longer deliver authd's answer to the agent**. It is what lets authd refuse work nobody can
receive instead of applying it blind, and it is the whole mechanism behind the recovery note at
[Step 10](#recovering-an-agent-whose-enrollment-answer-was-lost).

It is computed once an `authd` worker thread of remoted has picked the request off its enrollment
queue **and connected to authd's socket**, not when the request arrived and not when it was dequeued,
because from that instant the only wait left is the reply:

```
deadline_ms = min( connected + remoted.authd_response_timeout ,
                   arrival   + remoted.http_request_timeout )
```

- The **first** term is the one that fires at shipped defaults: **5 s on the master**, **15 s on a
  worker** (`remoted.authd_response_timeout`'s `0` means 5 s on the master and 15 s on a worker).
  `remoted.authd_connect_timeout` is not part of it: by then the connect has either taken what it
  took or failed, and a deadline that still included it would let authd apply a request for up to
  that long after remoted stopped waiting. Stamping it on arrival instead would make the deadline
  earlier than the instant remoted really gives up, and would refuse requests that were still
  deliverable.
- The **second** term is a ceiling, not the usual limit: `remoted.http_request_timeout` (30 s) bounds
  the whole request and its clock starts at arrival, so a request that waited in the queue is capped
  by it rather than by a fresh response budget.

remoted's reply wait is bounded by the same value — its receive timeout is `deadline_ms` minus the
instant it connected — so the instant authd is told is the instant remoted stops waiting.

A request that carries **no** `deadline_ms`, or an absurd one (not a number, negative, out of
range), is treated as having **no deadline at all** and behaves exactly as before: the field is
fail-safe in the direction of applying the enrollment. The Server API's own `add` calls carry none,
so an agent created through `POST /agents` is never subject to it.

## Step 6: Worker or master

The node that answers the agent is not always the node that decides. What a worker does depends on
**which arguments** the `add` carries:

| Request | On a worker |
|---|---|
| `add` with no `id`/`key` — the only shape `/enroll` produces | **forwarded to the master**, along with `key_hash`, `token_id` and `reenroll` alike, and answered with the master's result |
| `add` carrying a caller-chosen `id` or `key` | refused with `9015` — there is no cluster call that could honour a chosen identity, and forwarding anyway would report success having created a different agent |
| `remove`, `get` | refused with `9015` |
| `token_create`, `token_revoke`, `token_purge` | refused with `9015` — the store has one writer, the master |
| `token_list` | answered locally, from the replica |

So an agent may enroll against any node, with a token or a re-enrollment credential, and get the
same answer: the master assigns the id, generates the key, consumes the token use and judges the
re-enrollment. A transport failure while forwarding answers `9016`.

A worker also **cuts an enrollment whose [deadline](#the-deadline-remoted-stamps) has already
passed** instead of spending a cluster round trip on an answer nobody can receive: a re-enrollment
and a first enrollment alike are refused locally with `9032`, and the worker logs the discard
itself (see [Observability](architecture.md#observability)). It checks against its own clock with
no tolerance — the deadline was stamped by its own remoted — and a request it already knows is
late never reaches the master. The caller's retry carries a fresh deadline.

When it does forward, the worker adds `remoted.enroll_deadline_tolerance`
([0 s by default](../remoted/configuration.md#remotedenroll_deadline_tolerance)) to the deadline.
The forward itself needs no margin — it only delays the master's check, which makes it stricter —
so the option only absorbs a master clock running ahead of the worker's, and any value above `0`
lets the master apply a request for that long after the worker answered `503` (the third case in
[Recovering an agent whose enrollment answer was lost](#recovering-an-agent-whose-enrollment-answer-was-lost)).
At shipped defaults the master therefore enforces **5 s** for a request an agent sent it directly and
**15 s** for one a worker forwarded, both counted from the instant remoted connected to authd. A
deadline of `0` — the "no deadline" case — is left at `0`, never turned into an instant after 1970.

#### Clocks between cluster nodes

**Cluster nodes need synchronized clocks (NTP) for the deadline to be judged correctly.** A
forwarded request carries an instant stamped on the worker's clock and is checked against the
master's; nothing detects or corrects a difference between the two. A single-node manager, and an
agent enrolling directly against the master, are unaffected: the same clock stamps and checks.

| The master's clock is… | What happens to enrollments a worker forwards |
|---|---|
| **behind** the worker's by *d* | The master accepts them for *d* longer than the worker's remoted waits, so the interval in which it can apply a request the agent was already answered `503` for grows by *d* — on a re-enrollment, a rotation the agent never receives |
| **ahead** of the worker's by *d* | The master discards a request whose remaining budget, plus `remoted.enroll_deadline_tolerance`, is smaller than *d*. Once *d* exceeds the whole budget (15 s at defaults) it discards **every** enrollment that worker forwards, first enrollments included: the agents get `503` with `9032` (*Enrollment deadline expired*) and keep retrying, and nothing is created or rotated |

What an operator sees in the second case: on the master, the throttled `INFO` lines
`Enrollment of 'NAME' discarded: …` / `Re-enrollment of agent 'I' discarded: …`; on the worker, the
throttled `INFO` lines `Enrollment of 'NAME' discarded by the master node: …` /
`Re-enrollment of agent 'I' discarded by the master node: …` and
[`remoted.enroll.discarded_late`](../remoted/metrics.md#agent-enrollment--remotedenroll) rising —
while the same agents enroll normally against the master or any worker whose clock agrees with it.
Fix the clocks; raising `remoted.enroll_deadline_tolerance` only trades these discards for the
interval of the first row. A request without a deadline (the Server API's) is not affected.

The authd decisions and writer work below happen **on the master**, whichever node the agent
talked to. The response and later authenticated traffic still pass through the serving node.

## Step 7: authd reserves the token use

When the `add` carries `token_id`, authd re-reads the store if the file changed, then **reserves one
use before the agent exists**.

The ordering is the point. Creating the agent first and discovering the token exhausted afterwards
would leave an agent to roll back; reserving first costs only a release when the `add` is refused.
The reservation is closed exactly once, on every path: committed when the agent was created, given
back otherwise, including the path where the add produces no answer at all.

Refusals here are the token's own state: `9022` unknown or revoked, `9023` expired, `9024` out of
uses. Because the master re-checks on every `add`, a revocation takes effect immediately, even
through a worker whose replica has not been refreshed yet.

> **`max_uses` is a best-effort bound, not a durable one.** The use is counted in memory and the
> enrollment is allowed through even when the store file cannot be written, because failing a
> legitimate agent over a disk hiccup is the worse outcome. A restart before the next successful
> write reloads the older counter, so a single-use token may admit further enrollments across
> repeated restarts. Expiry is stored at minting; revocation survives restart only after its store
> write succeeds. A failed revocation reports `9029` and must be retried.

## Step 8: The keystore decision, with and without a key

Now authd validates the request and mutates the in-memory keystore under one mutex. What happens
next depends on whether this agent is new, colliding, or rotating. The mutex is the one every
enrollment and the `client.keys` writer take, so authd does not wait on wazuh-db while holding it.

### A brand-new agent

No name or IP collision: authd draws a 32-byte `reenroll_secret`, then `OS_AddNewAgent()` increments
the id counter and generates a 32-byte key as 64 lowercase hex characters. It does not search for
a free id slot. The secret is drawn before anything else changes, so a failure of that draw leaves no
new entry and removes no agent, on a fresh enrollment and on a force replacement alike.

That key is the agent's long-term credential: it is the HS256 secret of the `wazuh-agent+jwt` bearer
the agent signs for every subsequent request, and it is what `client.keys` carries.

### A collision, and what `key_hash` changes

If the name or the IP already belongs to another agent, the enrollment is refused (`9008`, `9007`)
unless **every** `<force>` guard allows the takeover. They are evaluated in order and the first
refusal ends the decision:

| # | Guard | Refuses when |
|---|---|---|
| 1 | `force.enabled` | it is off |
| 2 | agent info readable | wazuh-db cannot supply the existing agent's status, disconnection time and registration date |
| 3 | `force.disconnected_time` | when enabled and the status is not `never_connected`: the status is anything other than `disconnected` (an `active` agent is never replaced), `disconnection_time` is zero, or the disconnection is younger than the configured interval |
| 4 | `force.after_registration_time` | the configured threshold is positive and the existing agent is younger than it |
| 5 | `force.key_mismatch` | when enabled and `key_hash` is supplied: **the supplied hash matches** |
| 6 | deletion backlog | too many deletions are already in flight; this replacement failure surfaces as `9007`/`9008` (`409`), while an explicit `remove` uses `9021` |

With [`use_source_ip`](configuration.md#use_source_ip) enabled, one more rule runs ahead of the table:
the agent holding the requested IP can be replaced only when that IP is the address the request comes
from, or when it also holds the requested name (see [`force`](configuration.md#force)).

Guards 2 to 4 need the existing agent's row from wazuh-db. authd reads it with the keystore mutex
released, then validates the request again: the agent holding the name or the IP is looked up once
more, and the row only counts if it is still the same agent. An enrollment that collides with an
existing agent therefore waits for wazuh-db on its own. While it does, enrollments of other agents on
`/enroll` and the server API are answered and `client.keys` keeps being written; port 1515 is served
by a single thread, so requests arriving there after a colliding one still wait behind it.

If the existing agent is replaced or removed by another request while its row is being read, authd
reads the row of whoever holds the name or the IP by then, up to three more times. When the holder
still cannot be confirmed, the enrollment is refused as a duplicate (`9007`/`9008`) with this line in
the manager log and nothing is removed; the agent may retry the enrollment:

```
Duplicate name '<name>', rejecting enrollment. The agent holding it could not be confirmed while it was being checked.
```

`key_hash` is SHA-1 of the concatenation of the existing id, name and raw key text, without
separators (`w_get_key_hash()`); it is not a re-enrollment credential. Guard 5 applies only when
`force.key_mismatch` is enabled:

- **Without `key_hash`** the guard is skipped entirely. An agent that presents no key is treated as
  having none, and the takeover proceeds if the other guards allow it.
- **With a `key_hash` that matches** the stored key, the replacement is refused: the agent already
  holds the manager's current key for that identity, so there is nothing to enroll. This is what
  stops an agent that merely restarted from being handed a brand-new identity every time.
- **With a `key_hash` that does not match**, this guard passes; it does not prove possession of any
  key. The other guards still have to pass. With `force.key_mismatch` disabled, the hash is ignored.

When the guards do allow it, **the takeover is a deletion**: the previous agent goes through the
normal removal path, and the newcomer gets a **new id**. Its documents in the indexer are purged on
the usual schedule. An automatically assigned id is never reused.

The IP collision is checked before the name collision. If they name different agents, both are
judged before either is removed: a request refused for the name leaves the agent holding the IP in
place. What is not rolled back is a failure after the guards have admitted the request: if adding
the new agent or recording its credential then fails, the agents it replaced are already removed.

### A re-enrollment

A bearer whose `kid` is an agent id is a different operation entirely, and the contrast is the
reason it exists:

| | Force replacement | Re-enrollment |
|---|---|---|
| Triggered by | a name/IP collision plus `<force>` | a `reenroll` bearer |
| Agent id | **new** | **kept** |
| Old entry | deleted | rotated in place |
| Indexer documents | purged | kept |
| `<force>` guards | decide it | play no part |
| wazuh-db write | insert | update |

The master reads the agent's `reenroll_secret` from wazuh-db *before* taking the keystore lock,
verifies the bearer against it (`9026` no such agent or no valid secret on record, `9027` invalid, `9028`
outside the window), and rotates the entry under the lock. A read that fails — wazuh-db answers an
error or cannot be reached — is answered `9001` (`500`), not `9026`: nothing is rotated, the agent
keeps its secret and retries, while `9026` would make it discard a secret that is still valid. Only one rotation per agent may be in
flight; a second concurrent one is answered `9030`, which means *retry*, not *bad credential*.
The generation must still match, the id must still exist in the keystore, the IP must be valid, and
the requested name/IP must not belong to another agent.

**The deadline is checked with the keystore lock held, just before the credential is written
down** — after the wazuh-db read and after the wait for that lock, which is longest exactly when
this node is the busy one whose answers get lost. A rotation refused there is answered `9032` and
**mutates nothing**: the check sits before the identity-journal append and before the in-place
rotation, so the agent keeps the key and secret it has and its next attempt succeeds normally. A
**first** enrollment is guarded by the same check under the same lock, where applying it late would
register an agent its caller never learns about; that refusal also gives the single-use token's
reservation back, because the answer carries an error.

The id and the groups are kept from the old entry: a re-enrollment does not apply, or check, the
`groups` the request names. An operator changes an enrolled agent's groups through the server API's
group assignment (`PUT /agents/{agent_id}/group/{group_id}` and related endpoints). The rotated entry
takes the request's **name**, which may differ from the registered one, and its **address**: what
`ip` resolves to on `POST /enroll`, so a request without `ip` registers `any` again (or the
connection's source address under `use_source_ip`), replacing an address or network the agent was
registered with. Both fresh credentials must be
generated and journalled before the in-place rotation can proceed.

## Step 9: The credential is written down before it is handed out

Before the answer is built, authd appends the agent, the key and the re-enrollment secret to
`queue/authd/pending-identities`. If that append fails — the directory is unwritable, or 5000
transitions are already in flight — the operation is **refused** with `9031` and no credential is
handed out: the newly added entry is undone in the keystore, and a rotation never starts.
The pre-check of journal capacity does not reserve a slot or test disk writability. If force
replacement already deleted a colliding agent before the append fails, that deletion is not undone;
this is an implementation limitation, not an atomic rollback guarantee.

This is the opposite trade-off from the deletion journal, on purpose. A lost deletion line can be
rebuilt from `client.keys`; a lost re-enrollment secret exists nowhere else, so performing the
transition unrecorded would produce an agent that can talk to remoted and can never re-enroll. See
[the identity journal](architecture.md#the-identity-journal) for the replay rules.

## Step 10: The agent gets its answer

```json
{"id":"003","name":"…","ip":"…","key":"<64 hex>","reenroll_secret":"<64 hex>"}
```

This is the HTTP `200` body; the `error`/`data` envelope belongs to authd's local socket.
The agent must store both credentials. The **key**, hex-decoded to 32 bytes, signs subsequent
authenticated agent requests. The **`reenroll_secret`** is what lets it come back later under the
same id after losing its key; it is
handed out exactly once per enrollment, it is never returned by `get`, it is never written to
`client.keys`, and each successful re-enrollment replaces both values with a new pair.

The response does not wait for persistence or remoted's reload. Those may finish before or after
the agent receives it.

### Recovering an agent whose enrollment answer was lost

**The manager refuses an enrollment whose [deadline](#the-deadline-remoted-stamps) has passed**, so
what follows is the residue of this failure mode rather than its normal course: a master that goes
unresponsive long enough for remoted to stop waiting answers `9032`, writes nothing, and the agent's
next attempt succeeds with the credential it still holds.

Three cases remain, and they are the reason the recovery below still exists:

| What is still exposed | Why |
|---|---|
| A request that crosses the deadline **while authd is applying it** | The check is the last thing before the credential is written down, and nothing after it is rolled back. A master that answers just after remoted gave up still rotates |
| A request that carries **no** deadline | Only remoted's agent-facing routes stamp one. An `add` from the Server API (`POST /agents`) or any other local-socket caller carries none, by design |
| A request a worker forwarded that the master applies **within `remoted.enroll_deadline_tolerance`** of its deadline | The worker's remoted answered `503` at the deadline; the master accepts the request until the deadline **plus** the tolerance. The interval is exactly the configured value — none at the default `0` — plus or minus the difference between the two nodes' clocks (see [Clocks between cluster nodes](#clocks-between-cluster-nodes)) |

In those cases the agent waits
`agent.https_enroll_timeout` (35 s by default), longer than remoted's `http_request_timeout`, but a
manager that stays unresponsive past remoted's own wait can still apply the request after the agent
has been told `503` (`Enrollment outcome unknown`), a proxy has answered `504`, the
agent could not use a `200`, or it has heard nothing after its request was sent.
The agent ties these explanations to the credential that signed that attempt or, for an enrollment
without one (a token without a key, the enrollment password, open enrollment), to the agent name it
requested. Every refusal of that credential or name is explained, until a stored key or a `4xx`
verdict from authd (not `407`, `408` or `429`) ends it. A refusal for another credential or name, or
one after `wazuh-agentd` restarts, keeps the generic message. A failure before the request was sent
(DNS, connection refused, a refused TLS handshake) never triggers them.

The explanation names what happened to the earlier attempt:

| Earlier attempt | The explanation says it |
|---|---|
| No answer after the request was sent, `503` with code `-2`, or `504` | `timed out or got no answer` |
| A `200` that is not valid JSON, has a missing or invalid field, or carries a malformed `reenroll_secret` | `got an answer from the manager that could not be read` |
| A `200` whose `reenroll.secret` or `client.keys` could not be written | `got a credential from the manager that the agent could not store (see the earlier error in ossec.log)`, where the earlier error names the file and the reason |

A retry of the same enrollment that goes unanswered afterwards does not replace either of the last
two causes: the manager is known to have applied that answer.

- **Re-enrollment.** The master has rotated the agent's key and re-enrollment secret, and the agent
  holds neither. Every later re-enrollment is refused (`409`/`9030` while the rotation is being
  written, then `401` `invalid_signature`), and no secret can be restored: authd never accepts the
  previous one. The agent keeps retrying, and every retry is refused until the agent is deleted.
  It logs `Re-enrollment was refused for this agent's own credential after an earlier attempt <cause>`
  on each such refusal. The manager may keep listing the agent as
  `active` while it is locked out.
- **First enrollment with a credential-bearing token.** The manager registered the agent, which stays
  `never_connected`, and the retry is refused as a duplicate (`9008`, or `9007` when the agent requests
  a fixed address). The agent logs `Enrollment was refused as a duplicate after an earlier attempt in
  this start <cause>`, then `Token bootstrap: the manager refused the enrollment; retrying with the
  same enrollment token.`, and
  keeps retrying with the same token, which enrolls the agent once it is deleted on the manager. A
  single-use token was already spent by the lost request, so the retry is refused with `9024` instead, the agent adds
  that the earlier attempt most likely registered it, and `wazuh-agentd` exits with
  `Enrollment-token bootstrap failed: enrollment token <id> has no uses left. Create a new
  enrollment token on the manager.`
- **First enrollment without a credential** (a token without a key, the enrollment password, open
  enrollment). The retry is refused as a duplicate the same way, and the attempt is matched by the
  agent name it requested. The agent logs `Enrollment was refused as a duplicate after an earlier
  attempt in this start <cause>. The manager most likely registered this agent from that attempt,
  unless another agent already uses this name or address. The agent keeps retrying; if the agent
  the manager lists under this name has never connected, delete it so a retry can succeed.` A token
  bootstrap follows it with the same `retrying with the same enrollment token` line. The agent keeps
  retrying, and enrolls once the agent is deleted on the manager, or, with `<force>` enabled, once
  `after_registration_time` has passed.

  A name is not unique to one host: a cloned host, or a fixed `<agent_name>`, asks for the name an
  active agent already holds, and authd refuses that with the same `9008` (`9007` for a shared
  address). The agent cannot tell the two refusals apart, so check the agent first: the
  registration a lost answer leaves behind has never connected (`never_connected`). Deleting an
  agent that has connected removes a live agent and hands its name to this host.

In all three cases, delete the agent on the manager and wait for its deletion to finish (see
[Agent removal](README.md#agent-removal)). A re-enrolling agent then needs a new enrollment token; a
first enrollment with a multi-use token, the enrollment password or open enrollment retries on its
own, and one whose token was spent needs a new one.

### How the token bootstrap treats a refused enrollment

Only the manager refusing the token itself deletes the token file (`token_expired`, `token_revoked`,
`9022`, `9023`, `9024`). For every other refusal of `POST /enroll` the token is kept, and the agent
either retries or exits with `Enrollment-token bootstrap failed: <reason>`:

| Refusal | Bootstrap |
|---|---|
| Duplicate agent (`409`), enrollment disabled (`403`, code `0`), a group that does not exist yet (`400`, `9014`), `401` `enrollment_key_unavailable` | retried with no limit |
| `401` `token_unknown` (the node has not synced the token) | retried for about a minute, then exits |
| `401` `stale_token` (the clocks disagree) | retried for about a minute, then exits naming the clock |
| `401` with no class, or one the agent does not know (for example a proxy's own page) | retried for about a minute, then exits |
| `401` `invalid_request` or `invalid_signature` on a credential-less token (it signs with `authd.pass`, so the password is missing or wrong) | retried for about a minute, then exits naming the password |
| Any other `400` (a malformed request), `401` `invalid_signature` or `invalid_request` on a credential-bearing token (its own key failed, or it was not presented), any other `403` (for example a refused client certificate), `401` `unknown_agent` | exits at once with the manager's reason |

The exit never costs the token: fix the cause (the certificate, the password, the configuration) and
restart the agent.

## Step 11: The writer settles it

The insert/rotation and removal queues feed one writer thread. Serving threads also perform I/O:
they append the identity journal, and some validation paths query wazuh-db.

The serving thread appended the new entry to the in-memory `queue_insert` and signalled the writer;
it did **not** wait. The writer then, in order:

1. **Journals any deletion intent** to `queue/authd/pending-purges` — local, a temp file and a rename.
2. **Attempts to rewrite `client.keys` whole**, atomically, then writes `agents-timestamp`.
3. **Writes the database row**, then assigns the groups and removes deleted agents' database rows.
4. **Commits**, with `global commit`, and only then drops the identity-journal line and releases a
   rotation's reservation.
5. **Creates deletion tasks**, gated on the successful `client.keys` write.

**Current implementation limitation:** credential writes, their commit and journal removal are
not gated on `client.keys` success. A failed key-file write can therefore be followed by a
committed credential whose journal entry is forgotten, while remoted still reads the old file.

### What actually lands in `global.db`

A new agent is an `insert-agent`; a rotation is a `set-agent-credentials`, which is an **`UPDATE`**
of four columns and nothing else:

| Column | New enrollment | Re-enrollment |
|---|---|---|
| `id`, `date_add` | set | **untouched** — the agent keeps its original registration date |
| `name`, `internal_key`, `reenroll_secret` | set | rewritten |
| `register_ip` | the enrollment IP | rewritten |
| `ip` | **left `NULL`** | untouched |
| `group` | inserted, then overwritten by the group assignment (`default` when the request named none) | untouched: a re-enrollment keeps the record's groups |
| `connection_status` | **not set** — it stays at its default `never_connected` until the agent actually connects | untouched |
| os/version columns, `last_keepalive` | not set — they arrive later, from the agent's own traffic | untouched |

Two of those are easy to misread. **The enrollment IP goes to `register_ip`, not `ip`**: `ip` is
filled in later from the agent's real traffic, so a freshly enrolled agent legitimately has a NULL
`ip`. And **`connection_status` is not something enrollment sets** — an agent is `never_connected`
until it talks to remoted, which is why the `<force>` disconnection guard treats that state
separately.

For inserts, `date_add` is read back from `agents-timestamp` (`keep_date=1`), normally written
earlier in the cycle. A missing/unreadable timestamp returns zero; a rotation's UPDATE preserves
the existing date.

### Why the explicit commit

wazuh-db opens a transaction lazily and answers `ok` from **inside** it, closing it later on a
sweep of its own. So `ok` means *buffered*, not *durable*, and a wazuh-db crash in between would
lose it. `global commit` ends that transaction now, which is the only thing that licenses authd to
drop a journal line.

`set-agent-credentials` also has no row-existence check — an `UPDATE` matching zero rows still
answers `ok`. The retry pass reads the row: a matching `reenroll_secret` means no write is needed
before commit, a row with another or a NULL secret means update, and no row means insert.
**This does not protect the first writer pass:** an UPDATE affecting zero rows is treated as
success there, skipped by the retry pass, and its journal entry can be removed after commit.
The journal also carries no groups, so retries do not replay a failed group assignment.

> `get-agent-info` answers with `SELECT *`, so the agent's key and re-enrollment secret travel back
> over the wazuh-db socket in the clear. That socket is manager-local, and the two credential-bearing
> verbs deliberately log no arguments, but it is worth knowing before pointing a debugging tool at it.

If the database is unreachable, the credential stays owed. The writer then wakes on **its own
clock** — starting at one second and doubling toward a 60-second cap — rather than waiting for the next enrollment, so an idle
manager still finishes the job; those retry cycles deliberately do **not** rewrite `client.keys`.
The current backoff expression briefly reaches 64 seconds after 32, then settles at 60.
Startup reconciliation runs before the listeners open, using the `client.keys` just read. It drops
entries for missing ids, including a fresh enrollment whose first key-file write never landed;
it retains the latest transition for an id still present. See the
[recovery limitations](architecture.md#the-identity-journal).

The full phase ordering of the deletion half is in
[agent removal](architecture.md#agent-removal).

## Step 12: The agent becomes usable

remoted authenticates agents by reading `client.keys`, and reloads it on its own cadence. Until that
reload lands, the new key can receive `401`: an unknown agent for a fresh id, or an invalid signature
when the previous key is still loaded after a rotation.

**Time until the key becomes usable depends on the writer's pass and remoted's reload**, and on a
worker also on the cluster sync that carries `client.keys` down from the master. Slow work in the
writer can delay that availability; see [the two stores](architecture.md#the-two-stores).

Once the key is in place, ordinary authenticated agent routes use `wazuh-agent+jwt`. A later
re-enrollment still uses `wazuh-enroll+jwt`, signed from the re-enrollment secret; probes and CA
fetches remain unauthenticated.

### Verifying the enrollment

On the master, `/var/wazuh-manager/logs/wazuh-manager.log` records the enrollment as
`Agent key generated for agent '<name>' (requested by <address>)` and, for a token,
`Enrollment token '<id>' used by agent '<name>' (<uses>/<max_uses>).` (`<uses>/unlimited` without a
limit). The token's spent uses appear in `--list-enrollment-tokens` and `GET /agents/enrollment-tokens`.
The agent itself appears in the server API once the writer has inserted its row:
`GET /agents?name=<name>` returns it with status `never_connected` until its first authenticated
request reaches remoted.

## Where each thing lives when it is over

| Artifact | Ends up in | Replicated to workers |
|---|---|---|
| The agent's key | `/etc/wazuh-manager/client.keys` and the `agent` row | yes, by the cluster sync |
| The agent's `reenroll_secret` | the `agent` row in `global.db`, only | no |
| The token record, with its use count | `/etc/wazuh-manager/enrollment_tokens.json` on the master | yes, read-only |
| The token string | wherever the operator put it | never stored again |
| The identity-journal line | dropped once committed | no, node-local |

## See also

- [Module overview](README.md) — the token store, the CLI, the local socket protocol and the
  re-enrollment secret in reference form
- [Architecture](architecture.md) — the threads, the two stores, the identity journal and the
  error-code table
- [Configuration](configuration.md) — `use_password`, `<force>`, and the timing options
- [HTTPS Agent API](../remoted/https-events-api.md#enrollment-endpoint-post-enroll) — the wire
  contract of `POST /enroll`
