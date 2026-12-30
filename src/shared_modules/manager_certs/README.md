# manager_certs — the `wazuh-manager-certs` CLI

Manager-only C++17 module that builds `bin/wazuh-manager-certs`, the only runtime writer of the CA
bundle the HTTPS listener serves (`/etc/wazuh-manager/certs/root-ca.pem` by default, wherever
`remote.https.ca_certificate` points; remoted reads it, and the installer's credential ladder
creates the initial, unstamped copy — see [No writing command creates the bundle](#guards)). It
ships two read-only commands — `inspect` (describe every certificate in the bundle plus its
publication and vouched status) and `check` (validate the bundle without writing anything) — and
four writing ones: `add <file>` (append certificates), `remove <identity>` (drop every copy of one),
`prune-expired` (drop what has expired) and `stamp` (publish the current contents unchanged). All
four go through the same transaction and publish a new generation. It also ships `--from-master`,
the worker's side of the same file: it downloads the bundle its master publishes at
`GET /cacerts` over HTTPS — verified against this node's own bundle and nothing else — and installs
it under the generation the master announced.

Not a daemon and not `wazuh-manager-conf` (that tool validates/dumps the whole manager
configuration; this one only reads two of its keys to find the bundle and the leaf). It links
[`ca_bundle`](../ca_bundle/README.md) for every question about the bundle's certificates and
[`manager_config`](../manager_config/README.md) to read `/remote/https/ca_certificate` and
`/remote/https/certificate` from the effective configuration — both already documented, and not
duplicated here.

## Requirements

### Functional

| ID | Requirement | Status |
|----|-------------|--------|
| RF-10 | Installed binary `bin/wazuh-manager-certs` (`0750 root:wazuh-manager`); works with every daemon stopped; `--version`/`--help` never read the configuration | kept |
| RF-11 | `inspect`: per certificate subject, issuer, `notAfter`, days remaining, identity (`x509-sha256:<hex>`), whether it signs the leaf **on disk** (`remote.https.certificate` — not a running daemon's in-memory certificate); for the bundle, publication and whether the block vouches | kept |
| RF-12 | `check`: validates without writing (parsing, dates, CA capability, leaf coherence, limits), with distinct exit codes for valid/invalid | kept — see D-17 (supersedes D-2) |
| RF-13 | `add <file>`: adds one or more certificates; refuses duplicates by identity, non-CAs, and expired or not-yet-valid ones; refuses the 7th **naming the count** and the byte cap **naming the bytes**; refuses to leave the served leaf without a CA that signs it; atomic write with a rebuilt publication block; strictly increasing publication | kept — see D-6…D-9 |
| RF-14 | `remove <identity>`: drops **every** certificate with that identity, `prune-expired` drops every expired one; same guards as `add` (neither may leave the served leaf without an anchor), same atomic write and new publication | kept — see D-10, D-11 |
| RF-15 | `stamp`: publishes the current contents as they are (after the structural guards) — the first step for a hand-provisioned bundle, and the remedy for remoted's "not vouched" WARN | kept — see D-12 |
| RF-16 | Only the master publishes: `add`/`remove`/`prune-expired`/`stamp` refuse on a node whose `cluster.node_type` is `worker` | kept |
| RF-17 | `--from-master`: a **worker** downloads its master's published bundle over HTTPS, verifies it against its own leaf, and writes it locally under the generation the master's `Wazuh-CA-Generation` header announced (never this node's clock); an equal generation over the same certificates is a no-op, an equal one over different certificates repairs the file under that same generation, behind is refused. "Equal" and "behind" are judged against the publication the local block claims; a local bundle with no block counts as 0, so any non-zero generation is installed | kept — see D-13…D-16 |

### Non-functional

| ID | Requirement | Status |
|----|-------------|--------|
| RNF-1 | No JSON output flag: output is human-readable text only | kept — see D-5 |
| RNF-2 | `inspect`/`check` never open the bundle for writing, and never take the write lock either | kept — see D-7 |
| RNF-3 | A refused write leaves the bundle byte for byte as it was (same SHA-256, same mtime), with no temporary left behind — and so does a write command that turns out to have nothing to do | kept — see D-8, D-10, D-11 |

## Design decisions

| ID | Decision | Why |
|----|----------|-----|
| D-1 | `runInspect()`/`runCheck()` (`include/manager_certs/commands.hpp`) are pure functions over an already-parsed `ca_bundle::ParsedBundle` and a leaf `X509*` — no file reads, no configuration | Lets `manager_certs_utest` exercise both commands in process, over synthetic PKI, with no compiled binary or filesystem fixture; `main.cpp` is the only thing that ever opens a file. The write transaction (D-6) keeps the same shape, so its guards are exercised in process too |
| D-2 | *Superseded by D-17.* `check` runs `ca_bundle::vouch()`'s six guards first (structure, publication hash, leaf-signing, the two size caps — the same order `GET /cacerts` evaluates), then, only once those all pass, checks every certificate itself for `isCa` and its validity window (`notBefore <= now <= notAfter`) via `describe()`, in bundle order, stopping at the first failure of either group | RF-12 names dates and `isCa` explicitly as part of `check`'s contract, and `vouch()` deliberately does not evaluate either — it answers "would `GET /cacerts` serve this", not "is every certificate still valid". A second implementation of `vouch()`'s own six guards would risk drifting from the one the manager itself vouches bundles against, so only the two properties it never checks are added on top, not duplicated |
| D-3 | `main.cpp` resolves the leaf certificate from disk (`remote.https.certificate`), not from a running daemon | RF-10: the tool has to work with every daemon stopped; the leaf on disk is also what remoted will load on its next start, so `check`/`inspect` answer "would the next restart be fine", not "is the running listener fine right now" — the gap between the two is a restart, and that's a runbook note, not a bug |
| D-4 | `main.cpp` loads the configuration with `LoadOptions::checkFiles = false` and does its own existence/readability checks for the bundle and the leaf, each with its own message | `manager_config`'s `checkFiles` guard (`semantics.cpp`) checks `/remote/https/certificate` and `/remote/https/ca_certificate` alike today (when this was decided it looked only at the leaf), but it answers with one "configuration invalid" error whichever file is missing, so relying on it would collapse "leaf missing" and "bundle missing" into a configuration error. Three separate checks keep "config unreadable", "bundle missing" and "leaf missing" distinguishable exit-2 causes |
| D-5 | No JSON output flag | Deliberately deferred until a programmatic consumer turns out to need it |
| D-6 | Writing is a three-part transaction, not a function: `prepareWrite()` (lock + open the bundle once + parse it), the command itself (`add`: build the candidate, refuse its own input), `finishWrite()` (the guards every writing command shares, then the atomic write). All three in `include/manager_certs/commands.hpp` | The guards that matter are about the RESULT, not the input: after a successful write, `ca_bundle::vouch()` over the file returns the publication just written. Sharing `finishWrite()` is what keeps `remove`/`prune-expired`/`stamp` from each growing their own copy of the count, byte, chain and clock guards |
| D-7 | One exclusive `flock(LOCK_EX)` over `<bundle>.lock` covers read → validate → write. `inspect`/`check` do **not** take it | Two root processes publishing at once both read the same bundle and the second rename wins, so one operator's CA disappears. Readers are a different matter: the publish is a `rename(2)`, so a reader sees the whole old file or the whole new one and must never block behind a writer. The lock file is a **permanent, empty file beside the bundle** — it is not a certificate, nothing parses it, and removing it while a command runs only costs that command its exclusion |
| D-8 | The new bundle is written to `<bundle>.tmp.<16 hex>` in the same directory and `renameat(2)`d over the destination, carrying its owner and mode across; any failure before the rename unlinks **our** temporary and exits 2 with the errno, leaving the destination untouched. A failed `fsync` of the **directory**, after a rename that already happened, is success with a warning | The bundle is the fleet's trust anchor, so a half-written file must never be visible and a refused write must not cost the operator the file they had. The nonce is random rather than PID + counter because a crashed run can leave every `pid.0..9` name taken, and `O_EXCL` would then refuse every attempt. Steps, flags and the failure matrix: the comments of `atomicWrite()` in `src/commands/atomicWrite.cpp` |
| D-9 | The publication is the wall clock in whole seconds, never a future timestamp, and strictly greater than the current publication: ahead of it, the current second is published at once; equal to it — or with no publication in the bundle at all — the tool **waits for the next second** and publishes that; behind it, the tool refuses. The wait is bounded to 3 s with `CLOCK_MONOTONIC` (`kMaxWaitSeconds`) and refuses if the clock moves backwards during it, and the time-sensitive guards (the added certificates' dates, and "a CA still chains to the leaf") are evaluated **again** after it | A publication is the generation agents compare, so it has to be strictly increasing without ever being in the future, and two `add`s in the same second must not both publish the same number. Re-checking after the wait is what keeps D-6's invariant true: a CA that expired during that second would otherwise be published and rejected by `vouch()` a millisecond later |
| D-10 | `remove <identity>` drops **every** certificate with that identity, not the first; an identity the bundle does not carry is exit 1 with nothing written and **no new generation** | "Removed" has to mean the anchor is gone: a bundle that somehow lists the same CA twice (two operators, a hand-edited file) would otherwise keep serving it while the operator was told it was dropped. And republishing for a change that did not happen costs the whole fleet a `GET /cacerts` for nothing |
| D-11 | `prune-expired` with nothing expired **writes nothing at all** (exit 0, `nothing to prune`) — but audits the publication first and warns when `vouch()` would not vouch for the bundle on disk (unstamped, a stale `Content-SHA256`, or any other guard) | This is the command that goes in cron, and a new generation over unchanged bytes sends every agent back to `GET /cacerts` every night. Staying silent on that path would let an operator read "nothing to prune" as "everything is published" — so it names the problem and the command that fixes it (`stamp`), still without writing |
| D-12 | `stamp` applies only the **structural** guards every writing command shares (G4/G6/G5/G8/GH) — never `vouch()`'s `no_block` or `hash_mismatch` | Those two states — a plain PEM that was never stamped, and a block that no longer describes its certificates — are exactly what `stamp` exists to fix. Refusing them here would leave a tool that only works once the problem is already solved, and the block it writes satisfies both by construction |
| D-13 | `--from-master` takes the write lock **before** it reads the local bundle and before it connects, and holds it for the whole download (up to the 10 s timeout) | The local bundle is what verifies the master's certificate. Taken afterwards, a concurrent `remove` could drop the very CA the handshake was authenticated with between the TLS session and the write, and this node would install material vouched for by an anchor it had just stopped trusting. The cost — other writers wait while a download runs — is the same trade-off D-9 already accepts for the publication wait |
| D-14 | The publication written is the master's header, not this node's clock: `finishWrite()` takes an `explicitPublication` that skips **G8 and only G8** | A generation is a number the whole cluster compares, so a worker that minted its own would tell its agents about a bundle nobody else knows. Everything else still runs against THIS node's material: G4, G6 (the leaf here, never anything from the response), G5 and GH — a bundle the master is perfectly happy with can still be one this worker must not serve, and `managerCertsFromMaster_test.cpp` has a rejection case for each of those four |
| D-16 | `--from-master` takes the "already at that generation" shortcut only when the local **certificates** are the master's too; otherwise it writes, repairing the file under that same generation | The generation is what the local block CLAIMS, and a block survives an edit of the certificates around it (an operator rewrote the worker's bundle, a restore put an older one back). Deciding on the number alone left such a worker serving the wrong anchors while every pull told it it was up to date — broken, silently, forever. The body is already downloaded when the shortcut is taken, so the comparison is two content hashes (`ca_bundle::contentSha256()`, blind to order and wrapping, so a hand-rewritten copy of the same anchors is still a no-op), and repairing under the announced generation moves no agent backwards. Refines the earlier rule, which read "equal ⇒ no-op" |
| D-15 | Every libcurl option that decides what the connection trusts is set **and checked**: `CAINFO_BLOB` (the local bundle, as a blob, never a path), `CAPATH` cleared, `VERIFYPEER`/`VERIFYHOST`, `PROXY` emptied, no redirects, a 10 s timeout, and only `CURLINFO_RESPONSE_CODE == 200` counts | A `setopt` whose return nobody reads is a silent bypass: with the blob refused (a zero-length one is), libcurl falls back to this build's compiled-in CA file and the fleet's trust anchor quietly becomes whatever is in `/etc`. `CAPATH` is an independent source the blob does not replace; an inherited proxy can answer with a generation header of its own; and libcurl does not fail on a 302/206/500, whose body must never be read as a bundle. Detail: `src/commands/masterTransport.cpp` |
| D-17 (supersedes D-2) | `check` checks every certificate itself first — `isCa` and its validity window (`notBefore <= now <= notAfter`, plus a parsable ASN.1 time) via `describe()`, in bundle order — and only then runs `ca_bundle::vouch()`'s six guards, stopping at the first failure (`src/commands/check.cpp`, `runCheck()`) | Both orders reject the same bundles, but they tell the operator different things. Since `ca_bundle`'s [D-8](../ca_bundle/README.md#design-decisions) made the leaf guard a real chain validation, an expired signer or one without `CA:TRUE` already fails `vouch()`'s `no_ca_signs_leaf`, so D-2's order answered "no CA signs the served leaf" for a bundle whose real problem is a date. `check` exists to name the certificate that is wrong and why. `ManagerCertsCheck.ExpiredCertificateExitsNonZeroNamingTheIdentity` and `NonCaCertificateExitsNonZeroNamingTheIdentity` pin the order |
| D-18 | `check` keeps refusing a bundle with no publication block (exit 1), including the plain PEM a fresh install leaves at `/etc/wazuh-manager/certs/root-ca.pem`, and its message says what that means and how to publish it: `no publication block (unpublished): remoted serves it but tells agents this manager has no published bundle (generation 0); publish it with 'wazuh-manager-certs stamp' (on a worker, 'wazuh-manager-certs --from-master')` | `check` answers "does `vouch()` vouch for this bundle" (D-2/D-17), and an unpublished bundle is not vouched: remoted serves it with `200` but announces generation `0`, so no agent ever adopts a rotation from it. The rotation runbook relies on that answer (step 2 copies the master's bundle and runs `check` to confirm it is published), and `cli_stamp_publishes_a_plain_pem` pins it. Accepting it with exit 0 would make `check` pass on exactly the state `stamp` exists to fix; the end-to-end test that read the exit 1 on a fresh install as a fault was answered by the message instead |
| D-19 | A missing bundle is refused with the instruction of the command that met it: `provision it and run 'wazuh-manager-certs stamp'` from the four writing commands, `copy the master's bundle to that path and run 'wazuh-manager-certs check'` from `--from-master` (`WriteRequest::missingBundleHint`) | `--from-master` runs on workers only, and a worker refuses `stamp` (G7): the shared message sent its operator to a command that cannot run there. The way out is the one the empty-bundle refusal already names |
| D-21 | `--from-master` tells a certificate the local bundle does not verify (`MasterFetchFailure::verification`, libcurl's `CURLE_PEER_FAILED_VERIFICATION`) apart from every other failed transfer, and answers `nothing to do` only when the local bundle passes `runCheck()` against this node's leaf (else exit 1, the `check` line first) | Both are rotation-order traps whose old messages named no cause: the unreachable-master advice (`--master`, `--port`) cannot fix a trust failure, whose way out is the bundle copied by hand; and a worker whose leaf was reissued under a CA its bundle lacks was told the pull was complete while `check` refused the same file. The shortcut still writes nothing |
| D-20 | `--from-master` does not establish that the peer is the master: it installs what any node answers on `/cacerts` under a certificate the local bundle verifies for the name asked — the master, another worker, this node, or a balancer in front of them | Nothing on the agent listener says which node is the master, and every node of a cluster in step serves the same bundle under the same generation. What the guards do establish is enough for the write to be safe: the peer is authenticated by a CA this node already trusts, a generation behind the local one is refused (the monotonicity limit) and the result still passes G4, G6, G5 and GH against this node's own leaf. Pointing `--master` at a node that is behind therefore changes nothing or is refused; it cannot roll this node back |

## Layout

```
src/shared_modules/manager_certs/
├── CMakeLists.txt                    # manager_certs_core STATIC + wazuh-manager-certs executable
├── include/manager_certs/commands.hpp # inspect/check + the write transaction and its seams
├── src/
│   ├── main.cpp                      # CLI: arg parsing, home/config resolution, exit-code mapping
│   └── commands/
│       ├── inspect.cpp
│       ├── check.cpp
│       ├── writeLock.{hpp,cpp}       # BundleWriteLock: the exclusive lock (private header)
│       ├── atomicWrite.{hpp,cpp}     # atomicWrite() + prepareWrite()/finishWrite() + G0/G7
│       ├── add.cpp                   # `add`: GI/G1/G2/G3 and the candidate it hands to finishWrite()
│       ├── remove.cpp                # `remove`: every occurrence of one identity
│       ├── pruneExpired.cpp          # `prune-expired`: the expired ones, or nothing at all (D-11)
│       ├── stamp.cpp                 # `stamp`: the same certificates, a new publication
│       ├── masterTransport.{hpp,cpp} # the hardened HTTPS GET, over libcurl (private header)
│       └── fromMaster.cpp            # `--from-master`: the worker's twelve guards, in order
└── tests/
    ├── CMakeLists.txt
    ├── unit/
    │   ├── CMakeLists.txt            # target manager_certs_utest; registers manager_certs_cli too
    │   ├── managerCerts_test.cpp     # inspect/check
    │   ├── managerCertsWrite_test.cpp # lock, atomic write, add
    │   ├── managerCertsWriteRemoveStampPrune_test.cpp # remove, prune-expired, stamp
    │   └── managerCertsFromMaster_test.cpp # `--from-master`'s guards and the transport's options
    ├── testPki.hpp                   # in-memory throwaway PKI (bounded copy, see Tests)
    ├── testHttpsMaster.hpp           # the component test's SSLServer (the other side of the wire)
    ├── ci/assert_no_skipped_tests.sh # CI gate: a skipped case fails the job (see Tests)
    ├── component/                    # ctest `manager_certs_from_master` + its HTTPS master binary
    └── cli/manager_certs_cli_test.sh # end-to-end: the compiled binary, ctest `manager_certs_cli`
```

## Command reference

| Command | Reads | Writes | Exit codes |
|---|---|---|---|
| `inspect` | bundle, leaf | — | 0, 2 environment (configuration, bundle or leaf unreadable) |
| `check` | bundle, leaf | — | 0 valid, 1 rejected (guard named on stderr), 2 environment |
| `add <file>` | bundle, leaf, `<file>` | bundle, `<bundle>.lock` | 0 published (new generation on stdout), 1 refused (guard named on stderr), 2 environment |
| `remove <identity>` | bundle, leaf | bundle, `<bundle>.lock` | 0 published, 1 refused or the identity is not in the bundle, 2 environment |
| `prune-expired` | bundle, leaf | bundle, `<bundle>.lock` (nothing at all when nothing expired) | 0 published **or** nothing to prune, 1 refused, 2 environment |
| `stamp` | bundle, leaf | bundle, `<bundle>.lock` | 0 published, 1 refused, 2 environment |
| `--from-master [--master <host>] [--port <port>]` | bundle (as its trust material), leaf, the master's `GET /cacerts` | bundle, `<bundle>.lock` | 0 installed, repaired (same generation, different certificates), **or** already at that generation, 1 refused (not vouched, behind, or a guard), 2 environment (not a worker, no usable master address or port, unreachable, TLS, not a complete 200, unreadable header, unparsable body) |
| `--version` / `-V` | nothing | — | 0 |
| `--help` / `-h` | nothing | — | 0 |

The operator reference of these commands and options (synopsis, what each prints on success,
`-f`/`-H`, the lock file, the URL `--from-master` builds and the address checks it runs before
connecting) is published in the
[CA Rotation Runbook](../../../docs/ref/modules/remoted/ca-rotation.md#the-tool) and its
[Pulling the bundle on a worker](../../../docs/ref/modules/remoted/ca-rotation.md#pulling-the-bundle-on-a-worker);
it is not repeated here. What only the code shows:

- `-H` falls back to `$WAZUH_MANAGER_HOME`, then to the parent of the `bin/` directory holding the
  running binary — the same `resolveHome()` shape as `wazuh-manager-conf`. `--version`/`--help`
  short-circuit before the home or the configuration is consulted. `-f` defaults to
  `/etc/wazuh-manager/wazuh-manager.conf` whatever the home (`Utils::MANAGER_CONF_DIR`); a file that is
  not there is exit 2.
- Every usage error (an unknown option or command, a missing or extra argument, `--master`/`--port`
  without `--from-master`) prints the usage on stderr and exits 1, not 2 (`usageError()` in `src/main.cpp`).
- `--from-master` is an option, not a command word, and takes no argument of its own; combined with
  a command it is a usage error (exit 1, `src/main.cpp`). The URL is assembled from
  `/cluster/nodes/0`, `/remote/https/port` and `/remote/https/global_prefix` (or the overrides),
  each validated first, by `buildUrl()` in `src/commands/fromMaster.cpp`. A failed fetch names
  `--master`/`--port` and the copy-by-hand fallback in its message: `scp` the master's bundle over
  this node's, then `check` (not `add`, which a worker refuses, G7).

### `inspect` example

Two CAs, the first signs the served leaf, the bundle is sealed and vouches:

```
$ wazuh-manager-certs inspect
subject: /CN=root-ca-2026
issuer: /CN=root-ca-2026
notAfter: 2027-09-18T00:00:00Z (365 days remaining)
identity: x509-sha256:3f9c1e...
signsLeaf: yes

subject: /CN=root-ca-2025
issuer: /CN=root-ca-2025
notAfter: 2026-12-01T00:00:00Z (74 days remaining)
identity: x509-sha256:7ab1de...
signsLeaf: no

publication: 1758150000
vouched: yes
```

A plain PEM with no publication block prints `publication: 0 (unpublished)` and `vouched: no`
instead of the last two lines above.

### `check` example

Silent on success:

```
$ wazuh-manager-certs check; echo $?
0
```

One line on stderr, naming the guard, on rejection — `ca_bundle::vouch()`'s own guards name the
failure in words or, for the two size caps, the observed count/bytes against the limit:

```
$ wazuh-manager-certs check; echo $?
wazuh-manager-certs: check: 7 certificates (max 6)
1
```

A bundle with no publication block — the plain PEM a fresh install leaves until the first `stamp` or
`add` — is refused too, because remoted announces it as generation `0` (D-18):

```
$ wazuh-manager-certs check; echo $?
wazuh-manager-certs: check: no publication block (unpublished): remoted serves it but tells agents this manager has no published bundle (generation 0); publish it with 'wazuh-manager-certs stamp' (on a worker, 'wazuh-manager-certs --from-master')
1
```

A certificate that is expired, not yet valid, or not a CA is named by its identity instead (D-17 —
these are `check`'s own guards, evaluated **before** the `vouch()` guards above):

```
$ wazuh-manager-certs check; echo $?
wazuh-manager-certs: check: x509-sha256:3f9c1e...: expired (notAfter 2026-09-17T00:00:00Z)
1
```

### `add` example

```
$ wazuh-manager-certs add /root/new-root-ca.pem; echo $?
added 1 certificate(s); published generation 1789840000
0
```

One line on stderr and nothing written, on a refusal — the certificate is named by its identity for
the guards that are about one certificate, and by the number for the two limits:

```
$ wazuh-manager-certs add /root/new-root-ca.pem; echo $?
wazuh-manager-certs: add: x509-sha256:3f9c1e...: duplicate of an existing certificate
1
```

### `remove` / `prune-expired` / `stamp` examples

The identity is the one `inspect` prints, `x509-sha256:<hex>`, and **every** copy of it goes:

```
$ wazuh-manager-certs remove x509-sha256:3f9c1e...; echo $?
removed 1 certificate(s); published generation 1789840123
0

$ wazuh-manager-certs remove x509-sha256:000000...; echo $?
wazuh-manager-certs: remove: identity x509-sha256:000000... not found in bundle
1
```

`prune-expired` with nothing expired writes nothing and publishes nothing — and says so instead of
raising a generation the whole fleet would have to re-fetch for identical bytes:

```
$ wazuh-manager-certs prune-expired; echo $?
nothing to prune
0
```

On that same path it still checks whether the bundle is actually published, so a nightly cron job
cannot quietly hide an unstamped one:

```
$ wazuh-manager-certs prune-expired; echo $?
wazuh-manager-certs: prune-expired: bundle is not vouched; run 'stamp' to publish it
nothing to prune
0
```

`stamp` publishes what is already there: it is what turns a hand-provisioned PEM into a bundle
remoted vouches for, and the remedy for its "not vouched" WARN.

```
$ wazuh-manager-certs stamp; echo $?
stamped 2 certificate(s); published generation 1789840456
0
```

### `--from-master` example

On a worker, with the master reachable at the configured `cluster.nodes[0]` and
`remote.https.port`. The generation written is the master's, so both nodes answer `GET /cacerts`
with the same number, and running it again changes nothing:

```
$ wazuh-manager-certs --from-master; echo $?
installed 2 certificate(s) from https://10.0.0.1:1517/wazuh-manager/cacerts; published generation 1789840456
0
$ wazuh-manager-certs --from-master; echo $?
already at generation 1789840456; nothing to do
0
```

"Again" means the same generation **and** the same certificates. A worker whose bundle was edited
while its publication block was left alone announces a generation it does not carry: the pull then
repairs it in place, under that same generation, so no agent is sent backwards (D-16).

```
$ wazuh-manager-certs --from-master; echo $?
the local bundle announced generation 1789840456 without carrying its certificates; repaired under that same generation
installed 2 certificate(s) from https://10.0.0.1:1517/wazuh-manager/cacerts; published generation 1789840456
0
```

A master that never stamped its own bundle announces generation 0, and there is nothing to adopt:

```
$ wazuh-manager-certs --from-master; echo $?
wazuh-manager-certs: --from-master: the master's bundle is not vouched for (generation 0); run 'wazuh-manager-certs stamp' there first
1
```

### Guards

In the order they are evaluated, and which commands they apply to:

| # | Guard | Refuses when | Commands | Exit |
|---|---|---|---|---|
| G0 | Not root | `geteuid() != 0` | all four + `--from-master` | 2 |
| G7 | Cluster worker | `cluster.node_type` is `worker` (run `--from-master` there instead) | all four | 2 |
| G7' | Not a cluster worker | `cluster.node_type` is anything but `worker` — the mirror of G7 | `--from-master` | 2 |
| GP | Existing bundle malformed | `parseBundle()` of the file on disk is not well formed | all four + `--from-master` | 2 |
| GI | Input malformed or empty | same, for `<file>`, or it carries no certificates | `add` | 2 |
| G1 | Duplicate | identity already in the bundle, or repeated within `<file>` | `add` | 1 |
| G2 | Not a CA | `basicConstraints` says it is not | `add` | 1 |
| G3 | Date | `notBefore`/`notAfter` is not a valid ASN.1 time, or now is outside the window | `add` | 1 |
| — | Identity absent | `<identity>` is in the bundle zero times | `remove` | 1 |
| G4 | Count | the result would carry 0 or more than 6 certificates | all four + `--from-master` | 1 |
| G6 | Chain | no certificate of the result chains to the served leaf | all four + `--from-master` | 1 |
| G8 | Clock | the wall clock is behind the current publication, moved backwards during the wait for the next second, or did not advance within 3 s (D-9) | all four (**never** `--from-master`, D-14) | 1 |
| G5 | Bytes | the result would serialise to more than 8191 bytes (an empty serialisation is exit 2) | all four + `--from-master` | 1 |
| GH | Hash | the content hash of the result came out empty (defensive) | all four + `--from-master` | 2 |

`stamp` deliberately does **not** apply `vouch()`'s `no_block`/`hash_mismatch`: those two are the
states it exists to fix (D-12). `prune-expired` with nothing expired stops before G4 — it writes
nothing and takes no generation (D-11).

No writing command creates the bundle: if `remote.https.ca_certificate` does not exist, they exit 2
with `bundle not found at <path>; provision it and run 'wazuh-manager-certs stamp'` (`--from-master`,
which runs where `stamp` is refused, says to copy the master's bundle there and run `check`, D-19). On a fresh
install the credential resolver creates `/etc/wazuh-manager/certs/root-ca.pem`, only when it is absent,
as a copy of the manager's CA `/etc/wazuh-manager/ca/root-ca.pem` (`check_bundle()` in
`src/init/credentials/wazuh-manager-resolve-credentials.py`, `root:wazuh-manager` `0640`): a plain PEM
with no publication block — so the first `stamp` (or `add`) is what publishes it. Creating one here
would invent a trust anchor nobody asked for.

Anything that runs while a write is in flight keeps working: `inspect`/`check` do not take the lock,
and the publish is a rename, so a reader sees the whole old bundle or the whole new one.

`--from-master` runs twelve guards in one fixed order, and the download sits in the middle of them
(numbered in `runFromMaster()`, `src/commands/fromMaster.cpp`): G0 + G7' → **the lock** → the local bundle read
through it (empty ⇒ exit 2, there would be nothing to verify the master with) → the URL, built from
components → the fetch → a failed fetch or anything that is not a complete 200 ⇒ exit 2 → the
generation header (absent or unreadable ⇒ 2, a readable `0` ⇒ 1) → `parseBundle()` of the body (the
equality check below needs it, so it happens here; nothing is refused yet) → equal to ours **with
the same certificates** ⇒ 0, equal with different ones ⇒ the pull carries on and repairs the file
under that generation (D-16), behind ours ⇒ 1 (ours is what the local block claims, 0 with no
block, so a worker whose local block is gone installs any non-zero generation) → a body that did not parse ⇒ 2 → a publication block
in the body that disagrees with the header ⇒ 1 → `finishWrite()` with the master's generation, which still runs G4, G6, G5 and
GH against this node's own leaf.

Nothing relaxes the verification of the master: there is no flag for it, the trust material is this
node's own bundle (as an in-memory blob, so libcurl never opens a file outside the 1 MiB cap), the
response is capped at 1 MiB checked before each chunk is appended, and the body is treated as
untrusted input throughout — the chain is verified against the LOCAL leaf, never against anything
that arrived in the response.

## Exit codes

`EXIT_OK` 0, `EXIT_REJECTED` 1 and `EXIT_ENVIRONMENT` 2 (`src/main.cpp`): what could not be read or
parsed is 2, what was read fine and may not be accepted is 1. What each code covers, and the
refusal messages an operator meets, are in the
[CA Rotation Runbook: Exit codes](https://github.com/wazuh/wazuh/blob/5.0.1/docs/ref/modules/remoted/ca-rotation.md#exit-codes);
the per-guard codes are in [Guards](#guards) above.

## Consumer contract

- `manager_certs_core` (STATIC) links `ca_bundle` **PUBLIC** — its include directory and the
  vendored `crypto` archive propagate to whoever links this target, which is exactly what
  `manager_certs_utest` relies on to build its own PKI fixtures. `wazuh-manager-certs` additionally
  links `manager_config` and `ext_rapidjson` **PRIVATE**: only `main.cpp` needs configuration
  parsing, so `manager_certs_core` (and its tests) do not pull those in.
- The executable is built in every CMake mode, including `UNIT_TEST=ON` — not just release — so
  `tests/cli/manager_certs_cli_test.sh` always has a fresh binary to exercise. It is **not** an
  automatic build dependency of `manager_certs_utest` itself (same precedent as
  `manager_config_utest`/`wazuh-manager-conf`): build both explicitly, e.g.
  `cmake --build $WAZUH_REPO/src/build -j --target manager_certs_utest wazuh-manager-certs`.
- Installed `0750 root:wazuh-manager` by `InstallLocal()` (`src/init/inst-functions.sh`, on the
  line before `wazuh-manager-conf`), listed in `packages/rpms/SPECS/wazuh-manager.spec` and pinned by
  its row in `.github/actions/check_files/manager_base.csv`. The deb
  `postinst`'s `bin/` owner loop does not list it (nor `wazuh-manager-conf`): the DEB keeps the owner
  and mode the build tree gave it.

## Tests

| File | Invariant it pins |
|------|-------------------|
| `tests/unit/managerCerts_test.cpp` (`manager_certs_utest`, suites `ManagerCertsInspect`/`ManagerCertsCheck`) | `inspect` lists both certificates of a sealed 2-CA bundle with `vouched: yes`, and reports `publication: 0 (unpublished)` for a plain PEM; `check` returns 0 and never touches the file on a valid bundle, returns 1 naming the guard for `too_many_certificates` (7 certificates) and `no_ca_signs_leaf` from `vouch()`, returns 1 for an unpublished plain PEM naming `generation 0` and `stamp` (D-18), and returns 1 naming the certificate's identity — not `vouch()`'s guard — for an expired certificate and for one that is not a CA (RF-12, D-17) |
| `tests/unit/managerCertsWrite_test.cpp` (suites `BundleWriteLock`/`AtomicWrite`/`ManagerCertsAdd`) | The lock blocks a second writer, refuses a symlinked or non-root lock file, and notices one replaced while it waited; `atomicWrite()` preserves owner and mode, aborts when the destination changed since it was read, survives ten runs with every `pid.0..9` temporary name already taken, never lets a concurrent reader see a partial file, and — one case per row of the failure matrix — leaves the destination byte for byte intact when any syscall before the rename fails (a failed `fsync` of the directory afterwards is success with a warning); `add` waits for the next second and publishes strictly increasing generations, refuses a clock behind the publication or moved backwards during the wait, refuses duplicates (in the bundle and within the input), non-CAs, expired and unreadable dates, the 7th certificate, an oversized result and one that would leave the leaf unsigned, re-checks dates and the chain **after** the wait, and — the happy path — writes a bundle whose `vouch()` returns exactly the new publication with owner and mode preserved. Two cases bound the transaction in TIME as well: a FIFO at the configured bundle path is refused, and one swapped in for the destination between the read and the rename aborts the publication — each call runs on a thread with a 10 s budget, because the bug they pin (an open without `O_NONBLOCK`) does not fail, it hangs, and it hangs holding the exclusive lock |
| `tests/unit/managerCertsWriteRemoveStampPrune_test.cpp` (suites `ManagerCertsRemove`/`ManagerCertsPruneExpired`/`ManagerCertsStamp`) | `remove` drops **every** copy of a duplicated identity (`{A,A,B}` → `{B}`), refuses an identity the bundle does not carry without republishing, refuses removing the only CA that chains to the leaf and refuses a removal that would still leave 7 certificates; `prune-expired` keeps the signing CA while dropping the expired one, refuses a prune whose result is still oversized or empty, and — with nothing expired — writes **nothing** (same SHA-256 **and** mtime, same generation, no wait) while warning when the bundle is unstamped or its hash is stale (D-11); `stamp` publishes a plain PEM and the file it writes parses back with the same certificates and a `vouch()` that returns exactly the new publication; all three refuse on a worker |
| `tests/unit/managerCertsFromMaster_test.cpp` (suites `ManagerCertsFromMaster`/`ManagerCertsMasterTransport`) | Through the `MasterTransport` seam: a higher generation is installed and `vouch()` over the result returns exactly the master's number, the chain is validated against the LOCAL leaf (a CA fabricated in the response proves nothing), `0` and a generation behind ours are exit 1, an equal one over the same certificates is a no-op while an equal one over different certificates repairs the bundle in place under that same generation (D-16), a missing or non-numeric header is exit **2**, a body that does not parse is 2, and a body whose publication block disagrees with the header is 1; the four cases that prove skipping G8 skipped nothing else — a candidate with no CA for this leaf, 0 certificates, 7 certificates and an oversized serialisation, all under an explicit publication — are exit 1 with the local bundle unchanged; plus the URL built from components (the default prefix without `//`, IPv6 bracketed) and every unusable address refused without connecting. Through the `CurlPort` seam: every option that decides what the connection trusts, with its value (blob = the local bundle, `CAPATH` cleared, `VERIFYPEER` 1, `VERIFYHOST` 2, `PROXY` empty, no redirects, 10 s), that a refused `setopt` ends the run **before** `curl_easy_perform()`, that only a 200 counts, that the cap drops a crossing chunk whole, and that only the last response's generation header survives |
| `tests/component/manager_certs_from_master_test.sh` (ctest `manager_certs_from_master`) | The compiled binary against a real `SSLServer` (`tests/testHttpsMaster.hpp`), over a real handshake — the part no seam can fake: a master signed by a CA this node does not carry, one with the wrong identity, one trusted **only** through `SSL_CERT_FILE`/`SSL_CERT_DIR`, and an empty local bundle are all exit 2 with the bundle untouched, while an inherited `https_proxy` pointing nowhere is ignored and the pull still succeeds; a 1 MiB body exactly at the cap is installed, 1 MiB + 1 is refused (in one response and across two chunks alike), a body that stops halfway is refused, 302/500/206 with a perfectly valid payload are refused; the configured prefix produces `/wazuh-manager/cacerts` (no `//`), `--master ::1` produces `https://[::1]:<port>/…`, an unreachable port names `--port` and the `scp` fallback, and running it on a master refuses without leaving a lock file |
| `tests/cli/manager_certs_cli_test.sh` (ctest `manager_certs_cli`) | `--version`/`--help` work with `$WAZUH_MANAGER_HOME` unset and no configuration anywhere (RF-10); `-f` to a missing file, a config whose bundle is missing, and a config whose leaf is missing each exit 2 — the three environment paths `runInspect()`/`runCheck()` never see, because they are pure functions over an already-parsed bundle. For `add` (root only, skipped otherwise): a worker refuses without leaving a lock file behind, a refused `add` leaves the bundle's bytes and mtime untouched with no temporary left, and **two real processes adding at once keep both certificates** — the one thing no in-process test can show. For the other three (root only): `stamp` turns a plain PEM into a bundle the binary's own `check` then accepts, `add` + `remove` round-trip a certificate by the identity `inspect` printed with strictly growing generations, a `remove` of an absent identity and a `prune-expired` with nothing expired both leave the bytes and the mtime alone (the second one still warning about an unpublished bundle), and all three refuse on a worker without leaving a lock file |

```bash
cmake -S $WAZUH_REPO/src -B $WAZUH_REPO/src/build -DUNIT_TEST=ON -DTARGET=manager
cmake --build $WAZUH_REPO/src/build -j --target manager_certs_utest wazuh-manager-certs
$WAZUH_REPO/src/build/shared_modules/manager_certs/tests/unit/manager_certs_utest
ctest --test-dir $WAZUH_REPO/src/build -L manager_certs -V
```

`-L manager_certs` is the module-wide ctest label and runs all three registered tests: the GTest
binary, `manager_certs_cli` and `manager_certs_from_master`. `-L manager_certs_utest` selects the
GTest alone — that is what the ASAN job (`.github/workflows/5_testunit_managercerts.yml`) uses,
since it never builds `wazuh-manager-certs` itself. The two script tests write the bundle, so they
need root and skip themselves without it; the component one additionally needs its own server
binary:

```bash
cmake --build $WAZUH_REPO/src/build -j --target manager_certs_utest wazuh-manager-certs manager_certs_test_master
```

Most of this suite needs **root**: the write lock has to be a root-owned file (G0), so without
euid 0 the GTest binary skips 62 of its 88 cases and both shell suites skip their writing half —
a developer running them as themselves gets skips, not failures, and exit 0.

CI does not get that leeway, because there a green run over 26 cases is indistinguishable from a
green run over 88. Both jobs of `.github/workflows/5_testunit_managercerts.yml` therefore run
`ctest -V` **elevated**, and then hand the log to `tests/ci/assert_no_skipped_tests.sh`, which fails
the job when anything was skipped (naming how many and which) — and also when the log carries no
GoogleTest summary at all, since a check that cannot see the cases must not pass for lack of
evidence:

```bash
ctest -V -L manager_certs 2>&1 | tee ctest-manager_certs.log   # as root
sh tests/ci/assert_no_skipped_tests.sh ctest-manager_certs.log
```

`tests/testHttpsMaster.hpp` is the other side of the wire: a cpp-httplib `SSLServer` whose response
shape (status, generation header, body size, chunking, a deliberately truncated body) is what the
component test's matrix varies. It is a bounded copy of the idiom in
`src/client-agent/https_client/tests/component/fakeManager.hpp`, for the same reason `testPki.hpp`
is a copy, and it links nothing of the module under test.

`tests/testPki.hpp` builds its certificates in memory (EC P-256, `X509_sign`, dates relative to
`now()` so nothing expires in CI) — a bounded copy of `ca_bundle/test/testPki.hpp`, itself
documented there as a bounded copy of `remoted_module`'s test certificate builder: no shared module
includes another module's test headers.

## Developer FAQ

**Why isn't the expiry/`isCa` check part of `ca_bundle::vouch()`?** Because `vouch()` answers a
narrower, reused question — "may this bundle be served as this leaf's trust anchor right now" — the
same one `GET /cacerts` asks, where a CA past its `notAfter` that still cryptographically signs the
leaf is not remoted's problem to refuse (an operator rotates it; the endpoint keeps serving in the
meantime). `check`'s contract is wider (RF-12), so it asks `describe()` about every certificate itself and
then asks `vouch()` (D-17), instead of teaching `ca_bundle` a stricter notion of "valid"
that `GET /cacerts` never needed.

**Why don't `inspect` and `check` take the write lock?** Because they would gain nothing and cost
availability. The publish is a `rename(2)`, so a reader either sees the whole previous bundle or the
whole new one — never a mixture — and making readers queue behind a writer would mean a diagnostic
command hanging exactly when an operator is trying to understand a write that is stuck. The lock
exists to keep two WRITERS from overwriting each other (D-7).

**Is there any way to make `--from-master` skip the TLS verification?** No — there is no flag, no
environment variable and no configuration option that relaxes it, and that is deliberate.
The master's certificate is verified against this node's own CA bundle and nothing else: not the
host's system store, not `SSL_CERT_FILE`/`SSL_CERT_DIR`, not a CA directory a distribution's curl
build might have been pointed at, and not anything that arrives in the response. If the handshake
fails, the honest fix is to copy the master's bundle — which carries the CA that signs its
listener — over this node's by hand (`scp`, then `check`; `add` is refused on a worker, G7), which
leaves an operator in control of what this worker's agents will trust. The component test exercises each of
those refusals against a real server, so the answer cannot quietly stop being true.

**Why is there no JSON output flag?** Deliberately deferred (D-5): today's only consumer is a
human running the tool at a terminal, and adding a machine-readable format ahead of a real consumer
would be a second output contract to keep in sync with the table for no one.

## Docs

- [`ca_bundle` README](../ca_bundle/README.md) — the bundle API this tool is built on
  (`parseBundle`, `vouch`, `describe`, the publication block format).
- [`manager_config` README](../manager_config/README.md) — the configuration loader
  (`Document::load()`) this tool's `main.cpp` uses to find the bundle and leaf paths.
- [CA Rotation Runbook](../../../docs/ref/modules/remoted/ca-rotation.md) — the operator-facing
  procedure this tool is built for: the fixed step order across `add`/`--from-master`/`remove`, why
  it cannot be reordered, and how to read `ca_generation`.
