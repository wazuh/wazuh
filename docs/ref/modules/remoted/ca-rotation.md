# CA Bundle Rotation Runbook

How to rotate the CA that signs `wazuh-manager-remoted`'s HTTPS listener without ever taking `GET
/cacerts` down for the fleet — the order that must not change, the four ways to get it wrong, and
what the manager tells you along the way. The procedure is driven by
`/var/wazuh-manager/bin/wazuh-manager-certs` (`root:wazuh-manager 0750`); its commands are summarised
in [The tool](#the-tool) below. Publishing the revocation of one leaf this node's CA issued, with the
CA staying where it is, is a different job with its own runbook:
[Revoking a leaf certificate](#revoking-a-leaf-certificate); and bringing in a CRL that a CA outside this
tool signed is [Importing a CRL signed elsewhere](#importing-a-crl-signed-elsewhere).

Two things rotate on different clocks, and the whole procedure exists to keep that difference safe:

- **The CA bundle** (`remote.https.ca_certificate`, `/etc/wazuh-manager/certs/root-ca.pem` by default) — hot-reloaded
  on every read, no restart needed. `wazuh-manager-certs` is its only runtime writer (at installation the
  credential resolver writes `root-ca.pem` as a copy of the manager's CA when it is absent, unpublished, and never
  rewrites it afterwards).
- **The listener leaf** (`remote.https.certificate`) — loaded once, at `remoted` start. Only a
  restart of the manager makes a reissued leaf take effect: `wazuh-manager-control reload` restarts every
  daemon **except** remoted, so it does not.

## The tool

```text
wazuh-manager-certs [-f <file>] [-H <home>] <command> [<argument>]   # includes: revoke <certificate>, import-crl <file>
wazuh-manager-certs [-f <file>] [-H <home>] --from-master [--master <host>] [--port <port>]
```

| Command | Where it runs | What it does | Prints on success |
|---|---|---|---|
| `inspect` | any node, root not required | Lists every certificate of the bundle (`subject`, `issuer`, `notAfter` with the days remaining, `identity: x509-sha256:<hex>`, `signsLeaf`), then `publication: N` (`0 (unpublished)` without a block) and `vouched: yes`/`no`; with a `crl.pem` next to the bundle, one `crl issuer:` / `crl keyid:` / `crl number:` / `crl thisUpdate:` / `crl nextUpdate:` / `crl revoked serial:` section per CRL and a last `crl digest: <hex>` line | that listing |
| `check` | any node, root not required | Validates the bundle without writing: every certificate a CA and inside its validity window, then the publication block, the chain to the served leaf, and the limits (6 certificates, 8191 bytes); a `crl.pem` with a CRL that remoted would not serve, or that `--from-master` and `import-crl` would not merge, only adds a warning, never changes the exit | nothing (exit `0`) |
| `add <file>` | master, root | Appends the certificates of `<file>` and publishes a new generation; refuses a duplicate, a non-CA, a certificate outside its validity window, and a result past the limits or with no CA the leaf chains to | `added N certificate(s); published generation G` |
| `remove <identity>` | master, root | Drops every certificate with that identity (as `inspect` prints it) and publishes; same guards on the result | `removed N certificate(s); published generation G` |
| `prune-expired` | master, root | Drops every expired certificate and publishes; with nothing expired it writes nothing (see [below](#4-why-prune-expired-can-go-silent)) | `pruned N certificate(s); published generation G`, or `nothing to prune` |
| `stamp` | master, root | Publishes the bundle's certificates unchanged under a new generation: the first publication of a hand-placed or freshly installed bundle, and the fix for the "changed outside the tool" WARN | `stamped N certificate(s); published generation G` |
| `--from-master` | worker, root | Pulls the master's published bundle and installs it under the master's generation, then imports the CRLs the master serves into `crl.pem` (see [Pulling the bundle on a worker](#pulling-the-bundle-on-a-worker)) | `installed N certificate(s) from <url>; published generation G`, or `already at generation G; nothing to do`; then `imported <n> CRL(s) from <url>; CRL digest <digest>`, `CRLs already up to date; nothing written` or `the master serves no CRL; crl.pem left as it is` |
| `revoke <certificate>` | any node that holds the CA key (master or worker), root | Adds the serial of a leaf this node's CA issued to that CA's CRL, signs it and publishes the set as `crl.pem` next to the bundle (see [Revoking a leaf certificate](#revoking-a-leaf-certificate)) | `revoked serial <hex> of <CN>; CRL number <N>; CRL digest <hex>`, or `serial <hex> is already revoked by <CN>; nothing written` |
| `import-crl <file>` | any node, master or worker, root; no CA key needed | Imports the CRLs of a PEM file, signed by a CA of the bundle by whoever holds that CA's key (a PKI off this host, an intermediate, another node), into `crl.pem` next to the bundle (see [Importing a CRL signed elsewhere](#importing-a-crl-signed-elsewhere)) | `imported <n> CRL(s) from <file>; CRL digest <hex>`, or `CRLs already up to date; nothing written` |

`-f` names the configuration file (default `/etc/wazuh-manager/wazuh-manager.conf`), from which the tool
reads `remote.https.ca_certificate` (the bundle) and `remote.https.certificate` (the leaf); `-H`
overrides the manager home that relative paths resolve against. Every command that writes serializes on a
lock file next to the bundle (`<bundle>.lock`), and none of them creates the bundle: a missing one is exit 2
(`bundle not found at <path>; provision it and run 'wazuh-manager-certs stamp'`; from `--from-master`,
on a worker, the instruction is to copy the master's bundle to that path and run `check`). `revoke` also takes a
shared lock on `<config dir>/ca` (`/etc/wazuh-manager/ca` by default), first, then the exclusive
`<bundle>.lock`, each for at most 30 s, and it **creates** `crl.pem` next to the bundle, which the other
commands never do (`--from-master` creates it too when the master serves a CRL, and so does `import-crl`).
`import-crl` takes the exclusive `<bundle>.lock` first, then tries the shared lock on `<config dir>/ca` once and
never waits for it. A refusal is one
line on stderr, starting with `wazuh-manager-certs:` and naming the guard, the certificate or the file;
the exit codes and the messages are under [Exit codes](#exit-codes). `-V` (`--version`) prints
`wazuh-manager-certs v<version>` and `-h` (`--help`) the usage, both with exit 0; neither reads the
configuration, so both work with the manager stopped.

## The procedure

Five steps, in this order. Steps 1–3 need no restart; step 4 is the only one that does; step 5 must
come after step 4 has landed everywhere, never before.

| # | Step | Restart? | What it changes |
|---|---|---|---|
| 1 | `wazuh-manager-certs add <new-ca.pem>` on the master — or place the file by hand and `wazuh-manager-certs stamp` | No | The bundle now carries **both** CAs; the old one still signs the served leaf. A CA whose `notBefore` is still ahead of this node's clock (`add` refuses one, so this is clock skew with the issuing host, or a file placed by hand) is served with the bundle at once; its window only matters once it is the leaf's sole anchor (see [Clocks, not files](#clocks-not-files)) |
| 2 | Distribute the published bundle to every other node: `wazuh-manager-certs --from-master` on each worker (see [Pulling the bundle on a worker](#pulling-the-bundle-on-a-worker)), or copy the master's file over the worker's bundle and run `check` | No | Every node advertises the same `ca_generation` and serves the same certificates |
| 3 | Wait out **the overlap window** (see below) | No | Agents catch up on their own schedule, at the pace the endpoint's rate limit allows |
| 4 | On every node: reissue the listener pair under the new CA, stage the new CA in `/etc/wazuh-manager/ca/` and reissue the Server API pair (see [The manager's own CA](#the-managers-own-ca-and-the-server-api-pair)), then **restart the manager** — under systemd `wazuh-manager-control check && systemctl restart wazuh-manager` (the check refuses a pair the start would refuse while the manager is still up; `systemctl restart` alone stops first), without systemd `wazuh-manager-control restart`; see [`wazuh-manager-control`](../../architecture.md#wazuh-manager-control) | **Yes — the only restart in the whole procedure** | The listener now presents a leaf signed by the new CA |
| 5 | `wazuh-manager-certs remove <old-ca-identity>` on the master, only once step 4 has completed on every node; then repeat step 2 (`--from-master`) on every worker | No | The old CA leaves the bundle. A worker keeps the old bundle until it pulls: `--from-master` is the only command that changes a worker's bundle |

On a fresh install the bundle has never been published: remoted serves it (generation `0`), but
`wazuh-manager-certs check` exits `1` with `no publication block (unpublished)` until the first
`stamp` (on a worker, `--from-master`). That is the expected state before a first rotation, not a
broken bundle.

Steps 1–3 are what make the switch in step 4 safe: by the time the leaf changes, every reachable
agent has already had the chance to add the new CA to what it trusts, so the moment the listener
starts presenting a leaf signed by it, agents keep verifying without interruption. Step 5 is cleanup,
not part of the cutover — nothing requires it to happen quickly, and rushing it is exactly what
[the first of the ordering mistakes below](#1-removing-the-old-ca-before-restarting-remoted) is about.

### The overlap window (step 3)

**The window must be longer than the longest disconnection your deployment tolerates for a legitimate
agent** — a laptop closed for a weekend, a satellite site with intermittent connectivity. There is no
automated gate that measures fleet-wide adoption before you are allowed to move on to step 4: an
agent that verifies the manager and was offline for the whole window has not seen the new CA yet, so
once step 4 replaces the leaf it cannot verify the listener it reconnects to.

Adoption itself is paced by
[`remote.https.cacerts_rate_limit`](configuration.md#httpscacerts_rate_limit) (default 50 requests/s
per node) and by a random delay each agent waits before fetching: at 10,000 agents on one node the
fleet adopts the change in roughly 200 s once every agent has had a chance to `notify`. Raise it for the duration of the rotation and restore the default
afterward if the window would otherwise be dominated by the rate limit rather than by how often
agents check in.

### Pulling the bundle on a worker

Run on each worker, as root (steps 2 and 5):

```bash
/var/wazuh-manager/bin/wazuh-manager-certs --from-master
/var/wazuh-manager/bin/wazuh-manager-certs --from-master --master master.example.com --port 1517
```

It downloads `https://<host>:<port><global_prefix>/cacerts` and installs it under the generation the
master announces in `Wazuh-CA-Generation`. By default `<host>` is the first entry of this node's
`cluster.nodes`, `<port>` this node's `remote.https.port` and the prefix this node's
`remote.https.global_prefix` (normalized, so the default `/wazuh-manager/` gives
`/wazuh-manager/cacerts`). `--master <host>` and `--port <port>` override the first two, for when the
cluster section does not name an address of the master's agent listener this node can reach; they are
accepted only together with `--from-master` (otherwise a usage error, exit 1). Before connecting, the
address is validated, and each refusal is exit 2: no `--master` and an empty `cluster.nodes`; a host
with whitespace, a control character, `/`, `?`, `#`, `@` or `\`, or unbalanced brackets; a port that
is not a number in 1–65535. A bare IPv6 literal (`--master ::1`) is bracketed for you.

The master's certificate is verified against **this worker's own bundle**, including its name, so the
host you pass must be a subject alternative name of the master's listener certificate; nothing relaxes
that check. That is why step 2 must run before step 4: a worker can only pull from a master whose leaf
chains to a CA the worker's bundle already holds. On success it prints `installed N certificate(s) from
<url>; published generation G`, or `already at generation G; nothing to do`; it refuses a generation
behind its own (see [the monotonicity limit](#2-the-monotonicity-limit)) and a master bundle that is not
vouched for (`generation 0`; run `stamp` on the master first). Run on a node whose `cluster.node_type` is
not `worker`, it exits 2 and writes nothing.

`--master` is trusted to name the master: the tool installs what the node behind that address serves,
provided its certificate is verified by this worker's bundle for that name. Another worker, this node
itself or a load balancer in front of the cluster pass that check as well, and the tool then reports
`installed … from https://<host>…` for a bundle that is only as current as that node's. This cannot move
the worker backwards — a generation behind its own is refused — but it can leave it on the generation
it already had. Point it at the master's own address, and compare `ca_generation` across the nodes
afterwards.

**The CRL half.** After the bundle half exits 0 (installed, repaired or already at that generation) and
has printed its line, `--from-master` downloads `https://<host>:<port><global_prefix>/crl` (the same URL
with `/crl` in place of `/cacerts`), verified against the bundle it has just installed, and imports the
CRLs into this node's `crl.pem`: per issuer, by sets of serials; the CRL number and date only pick the later issue
of two CRLs that revoke the same serials. The exit
code of the command is then the CRL half's, and its messages start with
`wazuh-manager-certs: --from-master: CRL half: `. A failure in this half leaves the bundle the first half
published in place, and nothing writes `crl.pem` on any failure. A master that serves no CRL (`404`)
changes nothing and exits 0. A CRL on this node whose CA is no longer in the bundle is dropped, and a CRL
from the master that no CA of the local bundle signed is ignored, each with a warning.

| Situation | Exit | What it prints |
|---|---|---|
| The master serves no CRL | 0 | `the master serves no CRL; crl.pem left as it is` |
| Nothing to change | 0 | `CRLs already up to date; nothing written` |
| Written | 0 | `imported <n> CRL(s) from <url>; CRL digest <digest>` |
| The master is rate limiting | 2 | `the master at <url> is rate limiting (HTTP 429); retry` |
| A server error (a `500`, a `502` or `503` from a proxy) | 2 | `the master at <url> answered HTTP <n>, not 200` |
| Network or TLS failure, a body over 64 KiB or cut short | 2 | `cannot fetch <url>: <msg>` |
| The bundle cannot be read again, `ca/` is busy, the local `crl.pem` cannot be used, or the new file cannot be built or published | 2 | the cause (the `crl.pem` message is in [Messages you may meet](#messages-you-may-meet)) |
| Any other status but `200`, `404`, `429` or a `5xx` (a `302`, a `403`) | **1** | `the master at <url> answered HTTP <n>, not 200` |
| A `200` without `Wazuh-CRL-Digest`, with a body that is not a canonical CRL file, or whose digest differs from the header | 1 | `the master at <url> sent no Wazuh-CRL-Digest header`, `the CRL served by <url> is not a canonical CRL file`, `the CRL served by <url> does not match its Wazuh-CRL-Digest header` |
| A `200` with a CRL the tool does not merge: one numbered `INT64_MAX`, with a negative serial or a critical extension, or a delta, partitioned or indirect CRL | 1 | `CRL #<n> served by <url> (issuer <DN>) …`, ending as the `import-crl` message for the same cause in [Messages you may meet](#messages-you-may-meet) |
| The result would pass 65536 bytes | 1 | `the CRL would exceed 65536 bytes` |
| Each side revokes serials the other lacks | 1 | one line per issuer, below |

The two halves do not classify every answer alike: a `302` or a missing header is exit 2 in the bundle half and
exit **1** in the CRL half. In the CRL half exit 2 is what is worth retrying: `429`, a `5xx`, the transport's own
failures, and `ca/` being busy (the CRL half runs under the lock the bundle half already holds).

A serial revoked on this worker and not on the master is the one thing the merge cannot settle: taking
the master's CRL would silently un-revoke it, so the command stops with exit 1 and one line per issuer:

```text
wazuh-manager-certs: --from-master: CRL half: the CRLs of <issuer> (keyid <keyid>) diverge: only this node revokes <serials>; only the master revokes <serials>; revoke on the master the serials only this node has, then run --from-master again
```

Do what it says: revoke those serials on the master (where the CA that signed them lives), then run
`--from-master` again. When the CRLs come from a CA outside this tool, import on both nodes the newer CRL,
the one that lists every serial, instead (see [Importing a CRL signed elsewhere](#importing-a-crl-signed-elsewhere)).

### The manager's own CA and the Server API pair

`wazuh-manager-certs` judges the bundle only against remoted's certificate, but every start of the
manager also runs the credential checks of [Credentials](../../getting-started/credentials.md), and
three of them involve the CA being rotated:

- `certs/root-ca.pem` must **contain** the manager's CA, `/etc/wazuh-manager/ca/root-ca.pem`;
- `certs/apid.pem` (the Server API pair) must chain to `/etc/wazuh-manager/ca/root-ca.pem`;
- `certs/remoted.pem` must chain to a certificate of `certs/root-ca.pem`.

So in step 4, on every node (`ca/` is not replicated by the cluster), before the restart:

1. Stage the new CA as `/etc/wazuh-manager/ca/root-ca.pem`, and replace `root-ca.key` with the new
   CA's key or remove it: an old key beside the new certificate is refused (`INVALID
   …/ca/root-ca.key: does not match root-ca.pem`). The CA requirements are in
   [The manager's CA](../../getting-started/credentials.md#the-managers-ca).
2. Issue `remoted.pem` and `apid.pem` with the new CA, with the profile in
   [Server pairs](../../getting-started/credentials.md#server-pairs), and put them in place with the owners
   and modes in [Files and modes](../../getting-started/credentials.md#files-and-modes). The resolver issues
   pairs only at installation and never reissues them.
3. Restart the manager. The restart loads both pairs (remoted, `wazuh-manager-authd`, which uses the
   remoted pair by default, and `wazuh-manager-apid` read their pairs only at start), and the start
   publishes the new CA in `export/ca.pem`, which clients of the Server API trust.

Skipped, the failure surfaces at a later start, not at the rotation: once step 5 has removed the old
CA, a node whose `ca/root-ca.pem` is still the old one refuses to start with `INVALID
/etc/wazuh-manager/certs/root-ca.pem: does not contain /etc/wazuh-manager/ca/root-ca.pem` (`Invalid
credentials. Exiting`, error 22 in `-j` output; see
[When the manager does not start](../../getting-started/credentials.md#when-the-manager-does-not-start)).
An `apid.pem` left under the old CA once `ca/` holds the new one is refused the same way. The
indexer connector pair is not part of this rotation: it comes from the indexer's CA.

## Reading `ca_generation`

Every `POST /control` `notify` response carries `ca_generation`
([full contract](https-events-api.md#notify-keepalive)), and every `GET /cacerts` `200` carries a
matching `Wazuh-CA-Generation` header
([full contract](https-events-api.md#ca-certificate-endpoint-get-cacerts)). Both come from the same
evaluation; the `notify` value re-reads the file at most once per second, so the two can differ for
up to a second after a change. Three states, not interchangeable:

| Value | Meaning | What to do |
|---|---|---|
| a timestamp (e.g. `1758150000`) | A guard vouched for the bundle at this publication; agents that see a **higher** number than the one they hold will refresh | Nothing — this is the steady state during and after a rotation |
| `0` | There is a bundle to serve, but nothing vouches for it: never `stamp`ed, or a guard refused it | Publish it — see the situation table below |
| `null` | No servable bundle at all: never readable since remoted started, or it carries no certificate (a file that becomes unreadable after a good read keeps being served from the last good copy) | Provision `remote.https.ca_certificate`, then `stamp` |

## Reading `crl_generation`

Every `POST /control` `notify` response carries `crl_generation`, and every `GET /crl` `200` carries a
matching `Wazuh-CRL-Digest` header; what the value is and how to recompute it is in
[the wire contract](https-events-api.md#crl-endpoint-get-crl). Three states, not interchangeable:

| Value | Meaning | What to do |
|---|---|---|
| a 64-character hexadecimal string | This manager serves a CRL set and that is its fingerprint. Compare it for equality with the `Wazuh-CRL-Digest` header or with another node's value | Nothing. After a `revoke`, it changes |
| `null` | Nothing to serve: no `crl.pem`, an empty one, no CRL in it signed by a certificate of the bundle, or the listener is not running | Nothing, unless you expect revocations: then look at `wazuh-manager-certs inspect` and the log |
| absent | A `wazuh-manager-remoted` older than this feature | Upgrade it |

Four things to know when the numbers do not line up:

- The `notify` value re-reads `crl.pem` at most once per second and `GET /crl` on every request, so the
  two can differ for up to a second after a change. A `crl.pem` that is absent or empty is empty at once:
  `GET /crl` answers `404` on the next request and `notify` carries `null` within a second; the manager
  logs nothing about it.
- Where every CRL of `crl.pem` is served, the value equals the `CRL digest` that `revoke` and
  `--from-master` print and the `crl digest:` line of `inspect`. When some CRL is not signed by any
  certificate of the bundle, remoted leaves it out, logs the WARNING
  `CRL: <n> CRL(s) of crl.pem are not being served: not signed by any certificate of the CA bundle`
  (once, each time `crl.pem` or the bundle changes and a CRL is still left out) and the value is the
  digest of the rest.
- `remoted.crl.invalid_dropped` counts those CRLs only when somebody calls `GET /crl`: the warning does not
  wait for a `GET /crl` (an agent's notify rereads the file too), the counter does.
- While `crl.pem` or the bundle is unreadable or malformed, remoted keeps serving and announcing the set
  it was serving, with a WARNING (every 90 s) that starts `CRL: keeping the last good CRL set: `, or
  `CRL: no CRL is served: ` when it is serving none. That set was validated against an earlier bundle: it
  can outlive the CA that signed it, and it stays until the file or the bundle is readable again.

## What you see, what you do

The manager's own log lines, in operator terms. Every row but the one marked throttled is logged
**once per event**, not on every request; separately, `GET /cacerts` logs a throttled summary of the `404`/`503` answers it gave
(`GET /cacerts answered 404 to N request(s) in the last S s…`, a WARN; the same for `503`, an
ERROR), and the certificate evaluation remoted runs at start and every 24 hours repeats its ERROR
while the condition lasts. That evaluation also warns about the listener leaf itself, 30 days before
it expires and once it has expired; its lines are listed under
[`https.certificate`](configuration.md#httpscertificate).

| What you see | `ca_generation` / `GET /cacerts` | What it means | What to do |
|---|---|---|---|
| INFO `CA bundle '<path>' is published as generation N (was M); that is the generation agents asking this manager are told about.` | `N` / `200` | A write of the tool (`add`, `remove`, `prune-expired`, `stamp`, `--from-master`) was picked up | Nothing — this is the line each step 1, 2 and 5 should produce on every node |
| INFO ``Unpublished CA bundle at '<path>'; agents are told this manager has no published bundle (0). Publish it with `wazuh-manager-certs stamp` or `add` on the master.`` | `0` / `200` | A plain PEM was placed by hand, or by the installer, and never published | `stamp` on the master (or `add` if there's a second CA to bring in at the same time) |
| WARN ``CA bundle '<path>' changed outside the tool and is not published; previous publication N; agents are told this manager has no published bundle (0) until `wazuh-manager-certs stamp` is run on the master.`` | `0` / `200` | Something edited the file without going through `wazuh-manager-certs` — the content no longer matches what was last sealed | Confirm the new content is intentional, then `stamp` on the master to reseal it |
| WARN naming a `Content-SHA256` mismatch | `0` / `200` | The `##` block is present but no longer describes the certificates that follow it (partial edit, corruption) | `stamp` on the master — it rebuilds the block from what is actually there |
| WARN naming a guard (`7 certificates (max 6)`, `8402 bytes (max 8191)`) | `0` / `200` | The bundle fails one of the guards `wazuh-manager-certs` itself enforces on write — something bypassed it | Fix the bundle with `wazuh-manager-certs` (never by hand): `remove` the offending entry |
| WARN naming the chain guard (`does not chain to any CA in it`) — when only a date is in the way, the parenthesis names it (`CA '/CN=…' not valid until <date>`) | `0` / **`503`** | Nothing in the bundle chains to the served leaf: an edit that bypassed the tool or, for a date, clock skew with the issuing host | `add` back a CA that signs the leaf, or fix the clock |
| WARN `The CA bundle '<path>' no longer chains to the served leaf certificate, and the file did not change: a validity window closed (CA '/CN=…' expired at <date>). GET /cacerts answers 503 ca_mismatch from now on …` | `0` / **`503`** | The CA that anchored the served leaf — or the leaf itself — expired in place: nothing wrote the file, the clock moved. The parenthesis names every certificate on the leaf's path that is out of its window, and since or until when: two entries in the gap between a rotation's two same-name CAs. Said once, within a minute, whether or not a request arrives | Renew: `add` the re-issued CA on the master (reissue and reinstall the leaf too if it is the one that expired), then `prune-expired` |
| INFO `The CA bundle '<path>' chains to the served leaf certificate again, and the file did not change: a validity window opened. GET /cacerts serves it from now on, published as generation N.` | timestamp / `200` | A CA whose `notBefore` was ahead of this node's clock reached it (clock skew with the issuing host is the usual cause) | Nothing — the bundle is live |
| No bundle at all (`404`) | `null` | The configured file was never readable since remoted started, or carries no certificate | Provision it and `stamp` |
| WARN `Cannot persist the CA bundle publication record at '<path>': …` | unchanged | remoted could not write `var/run/remoted-ca-bundle/record.json`; serving and the generation agents are told are unaffected, and the write is retried | Fix the directory's permissions or free space; until the write succeeds, a restart reports the bundle as seen for the first time again |
| WARN `GET /cacerts is answering N request(s) … from the last good read of the configured CA certificate, which now <cause> (N consecutive failed read(s)); restore the file …` (throttled) | unchanged / `200` or `503`, as the last good bundle deserves | The file became unreadable (removed, permissions, a directory, past the 1 MiB cap) after remoted had read it: the last good copy is still served | Restore the file; [Certificate validity](certificate-validity.md#when-the-bundle-cannot-be-read) shows the failure in `last_read_failure` |
| Nothing logged | `0`, same hash as last time | Steady state for an unpublished bundle nobody has touched | Nothing — this is silent by design so a hand-placed PEM doesn't spam the log on every read |

## Four things that go wrong only in the wrong order

### 1. Removing the old CA before restarting remoted

`wazuh-manager-certs`'s guards (`check`, `add`, `remove`, ...) validate against the leaf **on disk**
(`remote.https.certificate`) — the one `remoted` will load on its **next** start, not the one the
running listener holds in memory. If you reissue the leaf on disk and then run `remove` on the old
CA **before restarting remoted**, the tool sees the new leaf and happily lets you remove the old CA,
because on disk the new leaf chains to the new CA just fine. The running listener, though, is still
presenting the *old* leaf — and the bundle no longer has a CA that signs it.

**Symptom**: `GET /cacerts` starts answering `503 ca_mismatch` for the entire fleet, immediately
after the `remove`, and stays that way until the manager is restarted (`wazuh-manager-control
restart`; `reload` leaves remoted running).

This is why step 4 (reissue + restart) must complete before step 5 (`remove`) runs, never the other
way around. There is no guard against this in the tool itself — the fix is following the order above.

### 2. The monotonicity limit

Every publication is the wall-clock second of the write, and it must be strictly greater than the
publication in the bundle's `##` block: with the clock behind that block the write is refused (exit
1, `clock is behind the current publication N`), and on the same second the tool waits for the next
one. Agents only ever adopt a **strictly greater** number than the one they hold. If the system
clock is set backward **and** the `##` block is lost at the same time (a hand edit that stripped it,
a restore from an old backup), the tool has no record outside that block of the highest generation
the fleet has already seen — the next `add`/`stamp` can end up repeating or lowering a number agents
already adopted. Nothing errors; the rotation you meant to ship simply reaches no one.

**Before running `stamp`/`add` again after anything that could have stripped the block**, check the
system clock (NTP drift is the usual cause) and run `wazuh-manager-certs inspect`, which prints the
publication the block claims (`0 (unpublished)` once it is stripped) and whether it is vouched for;
the last generation remoted recorded is in `var/run/remoted-ca-bundle/record.json`. Do not assume a
fresh write will move the fleet forward.

The mirror case, on a worker, is a guard with the same limit: `--from-master` refuses (exit 1, `the
master publishes generation N, behind this node's M; refusing to move this worker's agents
backwards`) a generation lower than the one in the worker's own `##` block. It compares only against
that block: once the worker's block is gone, any generation the master publishes is installed.

### 3. Sharing one bundle across managers whose leaves come from different CAs

Every node of a cluster presents its own leaf, and that is fine as long as all of them chain to a CA
the shared bundle carries. `--from-master`, `check` and every write guard validate the bundle against
*this node's own* leaf on disk, so a node whose leaf was issued by a CA the bundle does not hold
refuses `--from-master` (exit 1, the chain guard) — and a bundle copied onto it by hand is announced
as `0` (unpublished) with its `/cacerts` answering `503`. Issue every node's leaf from the CA the
bundle carries, and distribute the bundle from the master with `--from-master`.

### 4. Why `prune-expired` can go silent

`prune-expired` with nothing expired writes nothing and publishes nothing — deliberately. Bumping the
generation over unchanged bytes would send the whole fleet back to `GET /cacerts` for no reason, and
a cron job that runs it nightly would do that every night. What it does **not** do is stay silent
about a bundle that needs attention: on that same no-op path it still checks whether the bundle is
actually published, and warns (`bundle is not vouched; run 'stamp' to publish it`) when it is
unstamped or its `Content-SHA256` is stale — so a cron log that only ever prints `nothing to prune`
is not, by itself, proof that the bundle is in good shape.

## Clocks, not files

Whether the served leaf chains to the bundle — the `503 ca_mismatch` decision, the `ca_generation`
agents are told and `remoted.server.tls.ca_matches_leaf` — is judged against the clock on every read
of the bundle, from the certificates already parsed; only the parse itself is cached by the file's
content. Two things therefore happen with no write to the file:

- A CA that **expires in place** stops being served and published at its `notAfter`: `GET /cacerts`
  answers `503` from the next request and `notify` announces `0` from the next keepalive. The WARN
  above is logged once, within a minute: the listener judges the bundle again every 60 seconds on
  its own, because agents that verify this manager fail their TLS handshake against the expired CA
  and never reach it — once the CA expires, requests are not what notices it. The daily evaluation
  then repeats its ERROR.
- When the leaf's only anchor is a CA whose `notBefore` is **still ahead** of this node's clock, the
  bundle answers `503` until that instant and is served, and published under the block's generation,
  from then on — with the INFO line above.

The notify path reads the file at most once per second, `GET /cacerts` once per request, and the
60-second recheck once a minute, off the request path. It also means a file change with no traffic is noticed, and its
event logged, within a minute rather than at the next request or the next day.

The publication record (`var/run/remoted-ca-bundle/record.json`) describes the **file**, not the
moment. A rebuild that finds a stamped bundle only a date keeps from publishing (a CA placed by hand
before its `notBefore`, or the node restarted after its CA expired) records the block's generation,
not `0`. Agents are still told `0` until the window opens; when it does, the INFO line above is
logged once, and a later restart logs nothing more.

## Revoking a leaf certificate

Rotating the CA replaces what every agent trusts. When a single leaf has to stop being trusted and the CA
stays, `wazuh-manager-certs revoke <certificate>` adds the leaf's serial to the CRL of the CA that issued
it. The CRL is signed with the CA key **on this node** and written to `crl.pem` next to the CA bundle;
remoted serves it on [`GET /crl`](https-events-api.md#crl-endpoint-get-crl) and announces its digest as
`crl_generation` in the `POST /control` notify (see [Reading `crl_generation`](#reading-crl_generation)).
Agents do not enforce the CRL yet: the manager publishes it, and revoking a leaf does not by itself stop an agent from trusting it.

### The procedure

| # | Step | What it changes |
|---|---|---|
| 1 | Keep the PEM of every leaf you issue | `revoke` takes the certificate, not a serial: the PEM is what you can revoke from later, and the only thing that lets you redo a revocation if `crl.pem` is lost |
| 2 | `wazuh-manager-certs revoke <leaf.pem>`, as root, **before** deleting or reissuing the pair | `crl.pem` now lists the serial, under a new CRL number |
| 3 | Check it, then reissue the pair | `inspect` lists the serial under the CRL of this node's CA, and within a second `GET /crl` answers a `Wazuh-CRL-Digest` (and the notify a `crl_generation`) equal to the `CRL digest` `revoke` printed; no restart. The new certificate has a new serial; a new remoted leaf is presented only after the restart of step 4 of [the rotation procedure](#the-procedure) |
| 4 | With a shared CA, run `wazuh-manager-certs --from-master` on every worker after revoking on the master | Each worker imports the master's CRLs into its own `crl.pem` (see [the CRL half](#pulling-the-bundle-on-a-worker)); on a conflict, revoke on the master the serials only the worker has and repeat |

```bash
/var/wazuh-manager/bin/wazuh-manager-certs revoke /root/leaves/remoted-2026.pem
```

On success it prints `revoked serial <hex> of <CN>; CRL number <N>; CRL digest <hex>`. Run again for the
same leaf, it prints `serial <hex> is already revoked by <CN>; nothing written` and changes nothing; both
exit 0. The CRL number is the Unix time of the revocation, or the stored number plus one when that is higher, and
the CRL's `nextUpdate` is the CA's `notAfter`: a CRL written by `revoke` does not have to be reissued to stay current.

### Where it runs

On any node that holds the CA key, master or worker, as root; it does not touch the bundle or its generation.
It takes the shared lock on `<config dir>/ca` and then the exclusive `<bundle>.lock`, each for at most 30 s,
and writes `crl.pem` next to the bundle, `root:<the bundle's group> 0640`. A leaf is accepted only if this
node's CA issued it; one that is a CA certificate, has a negative serial, or comes from another CA is
refused, and so is a CA whose `keyUsage` does not allow signing CRLs or that has expired.

`revoke` signs with the CA in `<config dir>/ca`. Once a rotation has staged the new CA there (step 4 of the rotation),
`revoke` no longer works for a leaf of the old CA: it is refused as not issued by this node's CA, or, where `ca/` holds
no usable key, the command stops before that with exit 2 (`the CA key is not usable on this node`). Revoke it before
that step, or sign a CRL with the old CA's key and bring it in with `import-crl` while the old CA is still in the
bundle; that CRL must also list every serial already revoked for that CA ([CRLs must be cumulative](#crls-must-be-cumulative)).

| Exit | Meaning |
|---|---|
| 0 | Revoked, or already revoked (warnings possible) |
| 1 | The leaf, the key or the CA was refused (not issued by this node's CA, a CA certificate, a key that does not match, an expired CA), or the CRL would pass 65536 bytes |
| 2 | The environment: not root, unreadable CA material or key (encrypted keys are not supported), a lock busy for 30 s, a `crl.pem` that cannot be used, a write that failed or raced |

Warnings on stderr, exit still 0: `cannot read the CA bundle (<reason>); no CRL was pruned`; `the CA <CN> is
not in the CA bundle; remoted will not serve this CRL`; `dropped the CRL of <issuer> (keyid <hex>): its CA
is no longer in the CA bundle`; and, on a worker, `with a shared CA, revoke on the master; --from-master
refuses to drop this serial`. They are prefixed `wazuh-manager-certs: revoke: warning: `.

### Importing a CRL signed elsewhere

`revoke` signs with the CA key of the node it runs on. When the CA that issued the leaves is somewhere else,
`wazuh-manager-certs import-crl <file>` brings the CRL that CA signed into `crl.pem`, where remoted serves it
on `GET /crl` exactly like one `revoke` wrote. Use it when:

- the CA lives off the host (a corporate PKI, Vault, cert-manager), or this node is `anchor-only`: it has the
  CA certificate but not its key, so `revoke` cannot work;
- the leaves come from an intermediate CA that is in the bundle;
- another node's CA signed the leaf: for example a worker revoked a leaf of its own CA and the master, or
  the other workers, have to serve that revocation too (the procedure is [below](#a-revocation-made-on-a-worker)).

Run it as root on any node, master or worker: nothing is signed here, so it does not diverge a worker from the
master. It reads `<file>` and never opens a socket. It never changes the bundle or its generation, and it never reads
`ca/`: it only tries the shared lock on it once, and refuses with exit 2 when `ca/` is not root's `0700` directory.

```bash
/var/wazuh-manager/bin/wazuh-manager-certs import-crl /root/crls/corporate-ca.crl.pem
```

On success it prints `imported <n> CRL(s) from <file>; CRL digest <hex>`. Within a second `GET /crl` answers
a `Wazuh-CRL-Digest`, and the notify a `crl_generation`, equal to that digest; no restart.

#### Issue the CRL so the tool accepts it

Each CRL needs an authority key identifier with a key id and a CRL number. The CRL that `openssl ca
-gencrl` writes with a factory `openssl.cnf` is version 1 and has neither, so it is refused. Generate it with
the extensions:

```bash
# in the CA's openssl.cnf:   [ crl_ext ]  authorityKeyIdentifier=keyid:always
#                             [ CA_default ]  crlnumber = $dir/crlnumber
openssl ca -config ca.cnf -gencrl -crlexts crl_ext -out ca.crl.pem
```

The file is PEM. Text around the blocks (`openssl crl -text` output) and blocks of other types are
skipped; a DER file is not read: convert it with `openssl crl -inform DER`.

#### What it accepts and what it refuses

The file may hold several CRLs, one per issuer. The whole file is judged before anything is locked or written,
and one CRL that fails refuses all of it (exit 1, `crl.pem` untouched):

- every CRL needs an authority key identifier with a key id, a CRL number that is not negative and fits 63 bits, and
  no negative serial;
- no critical extension, in the CRL or in an entry, and no `issuingDistributionPoint`, `deltaCRLIndicator` or
  `certificateIssuer` critical or not: delta, partitioned and indirect CRLs are not supported;
- two CRLs of the same issuer in one file are refused;
- at least one CRL must be signed by a CA of the local bundle. One that is not is ignored with a warning when
  another CRL of the file is; when none is, the file is refused.

The CRLs of other issuers already in `crl.pem` are kept byte for byte; a CRL whose CA left the bundle is dropped
when the file is written. The merge is the one of `--from-master`: per issuer, by serial sets. A CRL with fewer
serials than the stored one changes nothing (`CRLs already up to date; nothing written`). One with more serials
replaces it whatever its CRL number: when that number is lower than the stored one, the command says so with the warning
`the CRL of <issuer> (keyid <hex>) now has CRL number <n>, lower than the <m> it replaces: it revokes more serials, and the serials decide`
and still exits 0. Anything that reads `GET /crl` must compare the CRLs by their revoked serials or by the
`Wazuh-CRL-Digest`, not by CRL number. One with the same serials
replaces the stored one only when it is a later issue (a higher CRL number, or the same number with a later
`thisUpdate`): that is how a reissued CRL brings its new `nextUpdate`, and how a worker converges on the master's
digest.

#### CRLs must be cumulative

A CRL that lacks a serial this node already revokes for its issuer **and** brings new ones is refused with
exit 1, because accepting it would silently un-revoke the first. Issue CRLs that list every serial still
revoked: `openssl ca` does, but other PKIs drop the entries of expired certificates. A CRL that only drops
serials is a no-op.

The way out, when the CRL you have is not cumulative and you have to take it:

1. Move this node's `crl.pem` aside (do not delete it).
2. `import-crl` the new CRL.
3. Reimport, block by block, the CRLs of the other issuers that the moved file held, this node's own CA's
   included: the file as a whole cannot be imported, because the affected issuer would raise the same
   conflict and a conflict writes nothing. Revoke again, from the PEMs you kept, only what a block you could not
   reimport held; with an external PKI that is nothing, because this node signed nothing.
4. `inspect`, and compare with what the moved file listed.
5. Repeat on every worker.

#### `nextUpdate`

A CRL past its `nextUpdate` gets a warning, which refuses nothing by itself: the merge still decides, as for
any other CRL, and what it writes is served like any other. To refresh the stored CRL's `nextUpdate`, import a later
issue of it: one with the same serials (or more) and a higher CRL number, or the same number and a later
`thisUpdate`, replaces it. One with the same serials, a number that is not higher and a `thisUpdate` that is not
later changes nothing. Keep that in mind with a CRL of a short life (`openssl ca` defaults to 30 days): reissue it
before its `nextUpdate` and import the new issue.

A CRL whose number is `INT64_MAX` is refused with exit 1: `revoke` numbers its CRL above the stored one, and could
never write a later one for that issuer.

#### A revocation made on a worker

A worker that holds its own CA can `revoke` a leaf of it, but `--from-master` never moves a serial from a worker to
the master: it stops with a conflict if the master lacks it. To get that revocation to the master, and from there to
the other workers:

| # | Step | What it changes |
|---|---|---|
| 1 | On the worker W: `wazuh-manager-certs revoke <leaf.pem>` | it prints `revoked serial <hex> of <CN>; CRL number <N>; CRL digest <hex>`: note the serial |
| 2 | Bring W's `crl.pem` to the master: `curl --cacert <bundle> https://W:<port><prefix>/crl -o w.pem` (`<port>` and `<prefix>` are W's `remote.https.port` and `remote.https.global_prefix`), or copy W's `crl.pem` | `w.pem` holds W's CRLs |
| 3 | On the master: `wazuh-manager-certs import-crl w.pem` | the master's `crl.pem` has the serial under W's CA |
| 4 | **Mandatory check**: on the master, `wazuh-manager-certs inspect` must list `crl revoked serial: <that serial>` **under the `crl issuer:` block of W's CA** | proves the serial is in the master's `crl.pem` |
| 5 | Only then, on every other worker: `wazuh-manager-certs --from-master` | they import the master's CRLs, W's serial included; a worker whose bundle lacks W's CA ignores that CRL with a warning |

If step 3 prints `CRLs already up to date; nothing written` when you expected an import, the CRL you fetched is not
the one W just wrote. The `curl` authenticates whoever holds a valid leaf of W, a stolen one included, and says
nothing about how recent what it serves is: copy W's `crl.pem` over a channel you trust, and repeat from step 3.

After **any** import of a file with several CRLs, run `inspect` and read it: a block of the file that this node
does not carry is ignored with a warning, and `inspect` is what tells you what `crl.pem` holds now.

#### Messages

The refusals and warnings of `import-crl` start with `wazuh-manager-certs: import-crl: `; they are listed under
[Messages you may meet](#messages-you-may-meet).

### Never delete `crl.pem`

**Never delete `crl.pem`.** Without it every revoked leaf is trusted again by whoever did not download the
CRL yet (once agents enforce it), and `revoke` has no `--serial` option to put the entries back: the only way back is to revoke
again from the PEMs you kept. A restored backup that predates a revocation does the same for everything
revoked afterwards. Two more rules follow from how the file is kept:

- A CRL whose CA is no longer in the bundle is dropped on its own, by the next `revoke`,
  `import-crl` or `--from-master` that writes the file. Adding a removed CA back does not recover its revocations: revoke them again from the
  kept PEMs. The same goes for rolling back a rotation.
- A `crl.pem` that cannot be read as a CRL file (a symbolic link, not owned by root, over 64 KiB, not canonical)
  is never overwritten: `revoke`, `import-crl` and `--from-master` stop with exit 2 and tell you to restore it or move
  it aside and revoke or import again what it held.

### What it does not do

- A revocation reaches only the agents of the node whose CA signed it.
  Each node has its own CA unless you copied one: with a shared CA, revoke on the master and let the workers
  import it; a CA of another node or outside this host is the case of `import-crl`.
- The enrollment port (1515) and the Server API port (55000) do not consult the CRL.
- The HTTPS listener itself does not consult the CRL: a client certificate revoked here is still accepted by this manager.
- No agent downloads or enforces the CRL yet. Once they do, an agent that has not connected since the revocation
  will not have received it.
- `import-crl` takes a file: it does not download a CRL from a URL, and it does not accept delta, partitioned or
  indirect CRLs.
- The file holds at most 65536 bytes; past that `revoke`, `import-crl` and `--from-master` refuse with exit 1.
  An issuer that exhausts it is solved by taking its CA out of the bundle.
- `--clear` removes only `/etc/wazuh-manager/certs/crl.pem`.
  It deletes it together with a CA the resolver made; with the operator's own CA it keeps it.

## Exit codes

Every `wazuh-manager-certs` command follows one rule: **what it could not read or parse is exit 2;
what it read fine but would not accept is exit 1.**

| Code | Meaning |
|---|---|
| 0 | Success, including `--version`/`--help`, `check` on a bundle it vouches for, `prune-expired` with nothing to prune, `--from-master` already at the master's generation, `revoke` of an already revoked serial, `import-crl` of a CRL that adds nothing, and a master that serves no CRL |
| 1 | The bundle or a certificate was rejected (cause on stderr), the identity `remove` was given is not in the bundle, `revoke` was given a leaf, key or CA it refuses, `revoke`, `import-crl` or `--from-master` would write a CRL file over 65536 bytes, `import-crl` was given a file it refuses whole (no PEM CRL, a CRL outside the profile, none signed by a CA of the bundle) or CRLs that are not cumulative, the CRL half of `--from-master` met a status other than `200`, `404`, `429` or a `5xx`, a missing or wrong `Wazuh-CRL-Digest`, a body that is not a canonical CRL file, a served CRL outside the profile or a conflict, or a usage error (unknown option or command, missing argument, `--master`/`--port` without `--from-master`, `--from-master` combined with a command) |
| 2 | Environment: configuration file not found or invalid; CA bundle, leaf or input not found or not readable (not a regular file, or over the 1 MiB cap; the writing commands and `--from-master` also refuse a bundle that is a symlink); a bundle or input that is not well formed (an `import-crl` file with a PEM block that cannot be decoded is exit 1); not running as root (`import-crl` included, on a master or a worker); an `import-crl` input that is absent, unreadable, not a regular file or over 1 MiB; `add`, `remove`, `prune-expired` or `stamp` on a cluster worker; a write that failed (errno on stderr, destination untouched). For `--from-master` also: this node is not a worker, the local bundle is empty, the master address or port is unusable, the master is unreachable or its certificate is not verified by the local bundle, the answer is not a complete `200`, the generation header is missing or unreadable, or the downloaded body does not parse. For `revoke`, `import-crl` and the CRL half of `--from-master`: a lock busy, a `crl.pem` that cannot be used, an unusable CA key or certificate, a `429`, a `5xx` or a network failure from the master, a write that failed or raced |

Which guard applies to which command, in evaluation order, and the exit code of each, is in the
[Guards](https://github.com/wazuh/wazuh/blob/5.0.1/src/shared_modules/manager_certs/README.md#guards)
section of the tool's developer README.

### Messages you may meet

Each refusal is one line on stderr, `wazuh-manager-certs: <command>: <cause>`; the CRL half of
`--from-master` uses `wazuh-manager-certs: --from-master: CRL half: <cause>`:

| Message | Command | Exit | What to do |
|---|---|---|---|
| `<identity>: expired (notAfter <date>)` / `<identity>: not yet valid (notBefore <date>)` | `add`, `check` | 1 | Bring in a CA inside its validity window, or fix the clock; on an existing bundle, `prune-expired` |
| `<identity>: duplicate of an existing certificate` | `add` | 1 | Nothing to add: the bundle already carries that CA (`inspect` lists the identities) |
| `identity <identity> not found in bundle` | `remove` | 1 | Copy the identity exactly as `inspect` prints it (`x509-sha256:<hex>`) |
| `the master's bundle is not vouched for (generation 0); run 'wazuh-manager-certs stamp' there first` | `--from-master` | 1 | Run `stamp` on the master, then pull again |
| `<input> was not issued by this node's CA (<CN>)` | `revoke` | 1 | Run `revoke` on the node whose CA signed that leaf |
| `<input> is a CA certificate; revoke takes a leaf` | `revoke` | 1 | Pass the leaf, not a CA |
| `the CRL would exceed 65536 bytes` | `revoke`, `import-crl`, `--from-master` | 1 | Nothing was written: the file holds at most 65536 bytes |
| `<crl.pem> cannot be used (<reason>); refusing to overwrite existing revocations; restore it from a backup, or move it aside and revoke again from the kept leaf PEMs` | `revoke` | 2 | Restore it, or move it aside and revoke again from the leaf PEMs you kept; for `--from-master` the message ends `…revoke again from the kept leaf PEMs and repeat --from-master`; for `import-crl` it ends `…restore it from a backup, or move it aside, import or revoke again what it held and repeat import-crl`. From those two commands `<reason>` can be `the CRL of <issuer> (keyid <hex>) lists a negative serial number`: the tool cannot compare such a CRL with another, so have the CA reissue it without that entry, move `crl.pem` aside and import the new CRLs |
| `the CA key is not usable on this node (<path>: <reason>); revoke on the node that issued the leaf, or import the CA's CRL with import-crl` | `revoke` | 2 | Run it on the node that holds the CA key, or bring that CA's CRL here with `import-crl` |
| `<config dir>/ca does not exist; revoke on the node that issued the leaf, or import the CA's CRL with import-crl` | `revoke` | 2 | This node has no CA of its own (an anchor-only node or another PKI): revoke where the CA lives, or import its CRL |
| `<config dir>/ca is not root's 0700 directory` | `revoke`, `import-crl` | 2 | Restore `ca/` to `root:root 0700`; `import-crl` only try-locks it, but refuses when it is not root's |
| `<bundle>.lock is busy; retry` | `revoke` | 2 | Another command holds the lock; retry (it waits at most 30 s) |
| `the master at <url> is rate limiting (HTTP 429); retry` | `--from-master` | 2 | Wait and run it again; the limit is the master's [`https.cacerts_rate_limit`](configuration.md#httpscacerts_rate_limit) |
| `the master at <url> answered HTTP <n>, not 200` | `--from-master` | 2 for a `5xx`, 1 otherwise | Look at the master's remoted log (or the proxy's); the bundle half had already succeeded. A `5xx` is worth retrying |
| `the CRLs of <issuer> (keyid <keyid>) diverge: only this node revokes <serials>; only the master revokes <serials>; revoke on the master the serials only this node has, then run --from-master again` | `--from-master` | 1 | Do as it says, or import on both nodes the newer CRL, the one that lists every serial |
| `<file>: a PEM block cannot be decoded; nothing imported` | `import-crl` | 1 | A block is corrupt or encrypted; nothing of the file was imported, fix the block or remove it |
| `<file> holds no PEM CRL (an 'X509 CRL' block); convert a DER one with 'openssl crl -inform DER'` | `import-crl` | 1 | Pass a PEM CRL |
| `CRL #<n> of <file> (issuer <DN>) has no authority key identifier (a version 1 CRL has none); issue it with authorityKeyIdentifier and crlNumber` | `import-crl` | 1 | Issue the CRL as in [Importing a CRL signed elsewhere](#issue-the-crl-so-the-tool-accepts-it) |
| `CRL #<n> of <file> (issuer <DN>) has no usable CRL number (absent, negative or larger than 63 bits)` | `import-crl` | 1 | Issue the CRL with a `crlnumber` |
| `CRL #<n> of <file> (issuer <DN>) has the largest CRL number there is; revoke could never write a later one` | `import-crl` | 1 | Issue the CRL with a smaller `crlnumber` |
| `CRL #<n> of <file> (issuer <DN>) lists a negative serial number` | `import-crl` | 1 | The CRL is malformed; have the CA reissue it |
| `CRL #<n> of <file> (issuer <DN>) carries the extension <name>; critical extensions and delta, partitioned and indirect CRLs are not supported` | `import-crl` | 1 | Import the full CRL of that CA instead of a delta, partitioned or indirect one |
| `<file> holds two CRLs of <DN> (keyid <hex>); import one per issuer` | `import-crl` | 1 | Keep one CRL per issuer in the file, or import them in separate files |
| `--from-master: CRL half: CRL #<n> served by <url> (issuer <DN>) …`, ending as one of the three `import-crl` messages above (largest CRL number, negative serial, extension) | `--from-master` | 1 | The master's `crl.pem` holds a CRL this tool did not write and does not merge; nothing was imported. `check` on the master names it (`… will not merge it`). Replace it on the master with a full CRL of that CA the tool accepts, then run `--from-master` again |
| `no CRL of <file> is signed by a CA in the local CA bundle: <DN> (keyid <hex>)[, …]` | `import-crl` | 1 | The CRL's CA is not in this node's bundle, the keyid or signature does not match, or the CA's `keyUsage` leaves out `cRLSign` (it may not sign CRLs): add or pull the CA first, or fetch the right CRL |
| `warning: the CRL of <DN> (keyid <hex>) is past its nextUpdate; that does not stop it from being imported or served` | `import-crl` | 0 unless the merge refuses | The warning refuses nothing by itself; the merge still decides: a CRL with the same serials as the stored one replaces it only when it is a later issue (a higher CRL number, or the same number with a later `thisUpdate`); otherwise nothing is written and the stored `nextUpdate` stays; one that drops a serial this node revokes and adds another is refused |
| `warning: ignored the file's CRL of <DN> (keyid <hex>): it is not signed by a CA in the local CA bundle` | `import-crl` | 0 (the rest is imported) | The file carries a CRL of a CA this node does not have; nothing to do unless it should |
| `the CRLs of <DN> (keyid <hex>) diverge: only this node revokes <serials>; only the file revokes <serials>; import a CRL that also lists the serials only this node has (CRLs must be cumulative)` | `import-crl` | 1 | Get a cumulative CRL, or take the [way out](#crls-must-be-cumulative): reimport block by block the other issuers' CRLs, this node's too; revoke again only what is not kept |
| `warning: ignored the master's CRL of <issuer> (keyid <keyid>): it is not signed by a CA in the local CA bundle` | `--from-master` | 0 (the rest is imported) | The master serves a CRL of a CA this worker does not carry (another node's CA, or one already removed here): pull the bundle first if the CA should be trusted, otherwise nothing to do |

One line is not a refusal: `--from-master` prints
`the local bundle announced generation N without carrying its certificates; repaired under that same generation`
on stdout, before its `installed …` line, when this worker's bundle claimed the master's generation
with different certificates. It exits 0 and the bundle now matches the master's.

## Enrollment tokens and a rotation

Agents already enrolled are not affected by this; only tokens still used to enroll new agents are. A
rotation that keeps the CA key does not change the pin, so pinned tokens survive it. A pinned token
(the default) trusts only the CA that signed the master's listener certificate when it was minted,
so pinned tokens minted before step 4 stop working once the leaves are replaced. An `--embed-ca`
token carries the master's whole bundle, so it stops working only if it was minted before step 1.
After step 4 has completed on every node, mint new tokens for the affected ones still in use
(install scripts, configuration management) and revoke the old ones with
`wazuh-manager-authd --revoke-enrollment-token <id>`.

Once step 5 has removed the old CA, an agent given a stale pinned token stops with `pin_mismatch --
fetched CA does not match the enrollment token's pin`. Despite its wording, during a rotation this
means the token is stale, not that the manager is being impersonated; see
[Agent Not Connecting](../client/README.md#agent-not-connecting).

## Compatibility during a rotation

- **A bundle never stamped** — the plain PEM the credential resolver writes at installation, or one
  placed by hand — is served as it is and announced as `0` with an INFO line; nothing changes until an
  operator runs `stamp` (or `add`) on the master for the first time.
- **4.x agents mid-upgrade** receive, over the legacy WPK channel, only the single CA that the
  currently served leaf chains to, re-serialized — the same anchor they would have received before
  this feature, regardless of how many CAs the bundle carries.
- **The `##` publication block** is PEM explanatory text (RFC 7468 §2): remoted and
  `wazuh-manager-certs` read it, and any other PEM consumer (OpenSSL, an agent's trust store) ignores
  it, so a stamped bundle stays an ordinary CA file. `GET /cacerts` serves only the re-serialised
  certificates, never the block.

## See also

- [`wazuh-manager-certs` README](https://github.com/wazuh/wazuh/blob/5.0.1/src/shared_modules/manager_certs/README.md) — the
  developer reference: every guard in evaluation order with its exit code, design decisions and tests.
  The steps of `revoke` and of the CRL half of `--from-master` are in the
  [`revoke` section](https://github.com/wazuh/wazuh/blob/main/src/shared_modules/manager_certs/README.md#revoke).
- [HTTPS Agent API — `GET /crl`](https-events-api.md#crl-endpoint-get-crl) — the wire contract of the CRL
  and of `crl_generation`.
- [Metrics — Leaf revocation](metrics.md#leaf-revocation--remotedcrl) — what to watch on `remoted.crl.*`.
- [HTTPS Agent API — `GET /cacerts`](https-events-api.md#ca-certificate-endpoint-get-cacerts) and
  [`POST /control` notify](https-events-api.md#notify-keepalive) — the wire contract `ca_generation`
  and `Wazuh-CA-Generation` are part of.
- [Metrics — CA distribution](metrics.md#ca-distribution--remotedcacerts) — what to watch on
  `remoted.cacerts.*` while a rotation is in flight.
- [Configuration — `https.cacerts_rate_limit`](configuration.md#httpscacerts_rate_limit) — the knob
  that paces adoption during the overlap window.
