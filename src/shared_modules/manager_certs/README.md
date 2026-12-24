# manager_certs — the `wazuh-manager-certs` CLI

Manager-only C++17 module that builds `bin/wazuh-manager-certs`, the only runtime writer of the CA
bundle the HTTPS listener serves (`/etc/wazuh-manager/certs/root-ca.pem` by default, wherever
`remote.https.ca_certificate` points; remoted reads it, and the installer's credential ladder
creates the initial, unstamped copy — see [No writing command creates the bundle](#guards)). It
ships two read-only commands — `inspect` (describe every certificate in the bundle plus its
publication and vouched status, and the CRLs of `crl.pem` when there is one) and `check` (validate
the bundle without writing anything, warning about a `crl.pem` remoted would not serve) — and
four writing ones: `add <file>` (append certificates), `remove <identity>` (drop every copy of one),
`prune-expired` (drop what has expired) and `stamp` (publish the current contents unchanged). All
four go through the same transaction and publish a new generation. It also ships `--from-master`,
the worker's side of the same file: it downloads the bundle its master publishes at
`GET /cacerts` over HTTPS — verified against this node's own bundle and nothing else — and installs
it under the generation the master announced, and then imports the CRLs the master serves at
`GET /crl` into this node's `crl.pem`. Last, `revoke <certificate>` adds the serial of a leaf this
node's CA issued to that CA's CRL and publishes the set as `crl.pem`, next to the bundle, for remoted
to serve; it does not touch the bundle or its generation.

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
| RF-11 | `inspect`: per certificate subject, issuer, `notAfter`, days remaining, identity (`x509-sha256:<hex>`), whether it signs the leaf **on disk** (`remote.https.certificate`, C15 — not a running daemon's in-memory certificate); for the bundle, publication and whether the block vouches | kept |
| RF-12 | `check`: validates without writing (parsing, dates, CA capability, leaf coherence, limits), with distinct exit codes for valid/invalid | kept — see D-17 (supersedes D-2) |
| RF-13 | `add <file>`: adds one or more certificates; refuses duplicates by identity, non-CAs, and expired or not-yet-valid ones; refuses the 7th **naming the count** and the byte cap **naming the bytes**; refuses to leave the served leaf without a CA that signs it; atomic write with a rebuilt publication block; strictly increasing publication | kept — see D-6…D-9 |
| RF-14 | `remove <identity>`: drops **every** certificate with that identity, `prune-expired` drops every expired one; same guards as `add` (neither may leave the served leaf without an anchor), same atomic write and new publication | kept — see D-10, D-11 |
| RF-15 | `stamp`: publishes the current contents as they are (after the structural guards) — the first step for a hand-provisioned bundle, and the remedy for remoted's "not vouched" WARN | kept — see D-12 |
| RF-16 | Only the master publishes: `add`/`remove`/`prune-expired`/`stamp` refuse on a node whose `cluster.node_type` is `worker` | kept |
| RF-17 | `--from-master`: a **worker** downloads its master's published bundle over HTTPS, verifies it against its own leaf, and writes it locally under the generation the master's `Wazuh-CA-Generation` header announced (never this node's clock); an equal generation over the same certificates is a no-op, an equal one over different certificates repairs the file under that same generation, behind is refused. "Equal" and "behind" are judged against the publication the local block claims; a local bundle with no block counts as 0, so any non-zero generation is installed | kept — see D-13…D-16 |
| RF-18 | `revoke <certificate>`: on any node that holds the CA key (master or worker), as root, adds the leaf's serial to the CRL of the CA that issued it, signs it with that CA's key and publishes the CRL set as `crl.pem` next to the bundle (`root:<bundle's group> 0640`); refuses a leaf another CA issued, a CA certificate, a negative serial, a CA that cannot sign CRLs or has expired, and a result over 65536 bytes; refuses to overwrite a `crl.pem` it cannot use; an already revoked serial is a no-op (exit 0); never touches the bundle or its generation | new — see [`revoke`](#revoke) |
| RF-19 | `--from-master`, CRL half: after a successful bundle half, imports the CRLs the master serves at `GET /crl` into `crl.pem`, merged by serial sets per issuer; a master that serves none (`404`) changes nothing; each side revoking serials the other lacks is a conflict that stops with exit 1 | new — see [the CRL half](#--from-master-the-crl-half) |
| RF-20 | `inspect` prints, and `check` validates, the `crl.pem` next to the bundle when there is one; with none, their output is what it was; an unusable file adds a warning and never changes the exit code | new — see [`inspect` example](#inspect-example) |
| RF-21 | `import-crl <file>`: on any node (master or worker), as root, imports the CRLs of a PEM file signed by a CA of the bundle, wherever that CA's key is, into `crl.pem` with the merge of `--from-master` (per issuer, by serial sets; a CRL that lacks serials this node revokes and brings new ones is a conflict, exit 1); refuses whole, before locking anything, a file without a PEM CRL, a CRL without an authority key id or a usable CRL number, with a negative serial, a critical extension or an `issuingDistributionPoint`/`deltaCRLIndicator`/`certificateIssuer`, two CRLs of one issuer, or none signed by a CA of the bundle; warns on a CRL past its `nextUpdate` | new — see [`import-crl`](#import-crl) |

### Non-functional

| ID | Requirement | Status |
|----|-------------|--------|
| RNF-1 | No JSON output flag: output is human-readable text only | kept — see D-5 |
| RNF-2 | `inspect`/`check` never open the bundle for writing, and never take the write lock either | kept — see D-7 |
| RNF-3 | A refused write leaves the bundle byte for byte as it was (same SHA-256, same mtime), with no temporary left behind — and so does a write command that turns out to have nothing to do | kept — see D-8, D-10, D-11 |

## Design decisions

| ID | Decision | Why |
|----|----------|-----|
| D-1 | `runInspect()`/`runCheck()` (`include/manager_certs/commands.hpp`) are pure functions over an already-parsed `ca_bundle::ParsedBundle` and a leaf `X509*` — no file reads, no configuration | Lets `manager_certs_utest` exercise both commands in process, over synthetic PKI, with no compiled binary or filesystem fixture; `main.cpp` is the only thing that ever opens a file. The same shape carries into E7, which needs in-process GTest over the write guards too (C27) |
| D-2 | *Superseded by D-17.* `check` runs `ca_bundle::vouch()`'s six guards first (structure, publication hash, leaf-signing, the two size caps — the same order `GET /cacerts` evaluates), then, only once those all pass, checks every certificate itself for `isCa` and its validity window (`notBefore <= now <= notAfter`) via `describe()`, in bundle order, stopping at the first failure of either group | RF-12 names dates and `isCa` explicitly as part of `check`'s contract, and `vouch()` deliberately does not evaluate either — it answers "would `GET /cacerts` serve this", not "is every certificate still valid". A second implementation of `vouch()`'s own six guards would risk drifting from the one the manager itself vouches bundles against, so only the two properties it never checks are added on top, not duplicated |
| D-3 | `main.cpp` resolves the leaf certificate from disk (`remote.https.certificate`), not from a running daemon | RF-10/C15: the tool has to work with every daemon stopped; the leaf on disk is also what remoted will load on its next start, so `check`/`inspect` answer "would the next restart be fine", not "is the running listener fine right now" — the gap between the two is a restart, and that's a runbook note, not a bug |
| D-4 | `main.cpp` loads the configuration with `LoadOptions::checkFiles = false` and does its own existence/readability checks for the bundle and the leaf, each with its own message | `manager_config`'s `checkFiles` guard (`semantics.cpp`) checks `/remote/https/certificate` and `/remote/https/ca_certificate` alike today (when this was decided it looked only at the leaf), but it answers with one "configuration invalid" error whichever file is missing, so relying on it would collapse "leaf missing" and "bundle missing" into a configuration error. Three separate checks keep "config unreadable", "bundle missing" and "leaf missing" distinguishable exit-2 causes |
| D-5 | No JSON output flag | Deliberately deferred (D38 of the CA-rotation plan) until a programmatic consumer turns out to need it |
| D-6 | Writing is a three-part transaction, not a function: `prepareWrite()` (lock + open the bundle once + parse it), the command itself (`add`: build the candidate, refuse its own input), `finishWrite()` (the guards every writing command shares, then the atomic write). All three in `include/manager_certs/commands.hpp` | The guards that matter are about the RESULT, not the input (C29): after a successful write, `ca_bundle::vouch()` over the file returns the publication just written. Sharing `finishWrite()` is what keeps `remove`/`prune-expired`/`stamp` from each growing their own copy of the count, byte, chain and clock guards |
| D-7 | One exclusive `flock(LOCK_EX)` over `<bundle>.lock` covers read → validate → write. `inspect`/`check` do **not** take it | Two root processes publishing at once both read the same bundle and the second rename wins, so one operator's CA disappears (C34f). Readers are a different matter: the publish is a `rename(2)`, so a reader sees the whole old file or the whole new one and must never block behind a writer. The lock file is a **permanent, empty file beside the bundle** — it is not a certificate, nothing parses it, and removing it while a command runs only costs that command its exclusion |
| D-8 | The new bundle is written to `<bundle>.tmp.<16 hex>` in the same directory and `renameat(2)`d over the destination, carrying its owner and mode across; any failure before the rename unlinks **our** temporary and exits 2 with the errno, leaving the destination untouched. A failed `fsync` of the **directory**, after a rename that already happened, is success with a warning | RF-8/CA-19: the bundle is the fleet's trust anchor, so a half-written file must never be visible and a refused write must not cost the operator the file they had. The nonce is random rather than PID + counter because a crashed run can leave every `pid.0..9` name taken, and `O_EXCL` would then refuse every attempt (C36c). Steps, flags and the failure matrix: the comments of `atomicWrite()` in `src/commands/atomicWrite.cpp` |
| D-9 | The publication is the wall clock in whole seconds, never a future timestamp, and strictly greater than the current publication: ahead of it, the current second is published at once; equal to it — or with no publication in the bundle at all — the tool **waits for the next second** and publishes that; behind it, the tool refuses (C28b/C36e). The wait is bounded to 3 s with `CLOCK_MONOTONIC` (`kMaxWaitSeconds`) and refuses if the clock moves backwards during it, and the time-sensitive guards (the added certificates' dates, and "a CA still chains to the leaf") are evaluated **again** after it | A publication is the generation agents compare, so it has to be strictly increasing without ever being in the future, and two `add`s in the same second must not both publish the same number (CA-24/CA-25). Re-checking after the wait is what keeps D-6's invariant true: a CA that expired during that second would otherwise be published and rejected by `vouch()` a millisecond later |
| D-10 | `remove <identity>` drops **every** certificate with that identity, not the first; an identity the bundle does not carry is exit 1 with nothing written and **no new generation** | "Removed" has to mean the anchor is gone: a bundle that somehow lists the same CA twice (two operators, a hand-edited file) would otherwise keep serving it while the operator was told it was dropped (C34d). And republishing for a change that did not happen costs the whole fleet a `GET /cacerts` for nothing |
| D-11 | `prune-expired` with nothing expired **writes nothing at all** (exit 0, `nothing to prune`) — but audits the publication first and warns when `vouch()` would not vouch for the bundle on disk (unstamped, a stale `Content-SHA256`, or any other guard) | C35: this is the command that goes in cron, and a new generation over unchanged bytes sends every agent back to `GET /cacerts` every night. C36i: staying silent on that path would let an operator read "nothing to prune" as "everything is published" — so it names the problem and the command that fixes it (`stamp`), still without writing |
| D-12 | `stamp` applies only the **structural** guards every writing command shares (G4/G6/G5/G8/GH) — never `vouch()`'s `no_block` or `hash_mismatch` | Those two states — a plain PEM that was never stamped, and a block that no longer describes its certificates — are exactly what `stamp` exists to fix (C29/CA-29). Refusing them here would leave a tool that only works once the problem is already solved, and the block it writes satisfies both by construction |
| D-13 | `--from-master` takes the write lock **before** it reads the local bundle and before it connects, and holds it for the whole download (up to the 10 s timeout) | The local bundle is what verifies the master's certificate. Taken afterwards, a concurrent `remove` could drop the very CA the handshake was authenticated with between the TLS session and the write, and this node would install material vouched for by an anchor it had just stopped trusting (C39d). The cost — other writers wait while a download runs — is the same trade-off C28b already accepts for the publication wait |
| D-14 | The publication written is the master's header, not this node's clock: `finishWrite()` takes an `explicitPublication` that skips **G8 and only G8** | A generation is a number the whole cluster compares, so a worker that minted its own would tell its agents about a bundle nobody else knows (C37b). Everything else still runs against THIS node's material: G4, G6 (the leaf here, never anything from the response), G5 and GH — a bundle the master is perfectly happy with can still be one this worker must not serve, and `managerCertsFromMaster_test.cpp` has a rejection case for each of those four |
| D-16 | `--from-master` takes the "already at that generation" shortcut only when the local **certificates** are the master's too; otherwise it writes, repairing the file under that same generation | The generation is what the local block CLAIMS, and a block survives an edit of the certificates around it (an operator rewrote the worker's bundle, a restore put an older one back). Deciding on the number alone left such a worker serving the wrong anchors while every pull told it it was up to date — broken, silently, forever. The body is already downloaded when the shortcut is taken, so the comparison is two content hashes (`ca_bundle::contentSha256()`, blind to order and wrapping, so a hand-rewritten copy of the same anchors is still a no-op), and repairing under the announced generation moves no agent backwards. Refines C37(b), which read "equal ⇒ no-op" |
| D-15 | Every libcurl option that decides what the connection trusts is set **and checked**: `CAINFO_BLOB` (the local bundle, as a blob, never a path), `CAPATH` cleared, `VERIFYPEER`/`VERIFYHOST`, `PROXY` emptied, no redirects, a 10 s timeout, and only `CURLINFO_RESPONSE_CODE == 200` counts | A `setopt` whose return nobody reads is a silent bypass: with the blob refused (a zero-length one is), libcurl falls back to this build's compiled-in CA file and the fleet's trust anchor quietly becomes whatever is in `/etc` (C39a). `CAPATH` is an independent source the blob does not replace; an inherited proxy can answer with a generation header of its own; and libcurl does not fail on a 302/206/500, whose body must never be read as a bundle (C39b). Detail: `src/commands/masterTransport.cpp` |
| D-17 (supersedes D-2) | `check` checks every certificate itself first — `isCa` and its validity window (`notBefore <= now <= notAfter`, plus a parsable ASN.1 time) via `describe()`, in bundle order — and only then runs `ca_bundle::vouch()`'s six guards, stopping at the first failure (`src/commands/check.cpp`, `runCheck()`) | Both orders reject the same bundles, but they tell the operator different things. Since `ca_bundle`'s C33 made the leaf guard a real chain validation, an expired signer or one without `CA:TRUE` already fails `vouch()`'s `no_ca_signs_leaf`, so D-2's order answered "no CA signs the served leaf" for a bundle whose real problem is a date. `check` exists to name the certificate that is wrong and why. `ManagerCertsCheck.ExpiredCertificateExitsNonZeroNamingTheIdentity` and `NonCaCertificateExitsNonZeroNamingTheIdentity` pin the order |
| D-18 | `check` keeps refusing a bundle with no publication block (exit 1), including the plain PEM a fresh install leaves at `/etc/wazuh-manager/certs/root-ca.pem`, and its message says what that means and how to publish it: `no publication block (unpublished): remoted serves it but tells agents this manager has no published bundle (generation 0); publish it with 'wazuh-manager-certs stamp' (on a worker, 'wazuh-manager-certs --from-master')` | `check` answers "does `vouch()` vouch for this bundle" (D-2/D-17), and an unpublished bundle is not vouched: remoted serves it with `200` but announces generation `0`, so no agent ever adopts a rotation from it. The rotation runbook relies on that answer (step 2 copies the master's bundle and runs `check` to confirm it is published), and `cli_stamp_publishes_a_plain_pem` pins it. Accepting it with exit 0 would make `check` pass on exactly the state `stamp` exists to fix; the end-to-end test that read the exit 1 on a fresh install as a fault was answered by the message instead |
| D-19 | A missing bundle is refused with the instruction of the command that met it: `provision it and run 'wazuh-manager-certs stamp'` from the four writing commands, `copy the master's bundle to that path and run 'wazuh-manager-certs check'` from `--from-master` (`WriteRequest::missingBundleHint`) | `--from-master` runs on workers only, and a worker refuses `stamp` (G7): the shared message sent its operator to a command that cannot run there. The way out is the one the empty-bundle refusal already names |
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
│       ├── crlLocks.hpp              # boundedLockIo() + lockDirectoryShared() (private header)
│       ├── crlLocks.cpp              # the bounded flock loop and the shared lock on ca/
│       ├── revoke.cpp                # `revoke`: sign and publish crl.pem with the local CA key
│       ├── add.cpp                   # `add`: GI/G1/G2/G3 and the candidate it hands to finishWrite()
│       ├── remove.cpp                # `remove`: every occurrence of one identity
│       ├── pruneExpired.cpp          # `prune-expired`: the expired ones, or nothing at all (C35)
│       ├── stamp.cpp                 # `stamp`: the same certificates, a new publication
│       ├── masterTransport.{hpp,cpp} # the hardened HTTPS GET, over libcurl (private header)
│       ├── crlFile.{hpp,cpp}         # the safe read of crl.pem; `inspect`/`check`'s CRL sections
│       ├── fromMasterCrl.{hpp,cpp}   # the CRL merge (C3-C7) shared by `--from-master` and `import-crl`
│       ├── importCrl.cpp             # `import-crl`: judge the file, lock, then the shared merge
│       └── fromMaster.cpp            # `--from-master`: the worker's twelve guards, in order
└── tests/
    ├── CMakeLists.txt
    ├── unit/
    │   ├── CMakeLists.txt            # target manager_certs_utest; registers manager_certs_cli too
    │   ├── managerCerts_test.cpp     # inspect/check
    │   ├── managerCertsWrite_test.cpp # lock, atomic write, add
    │   ├── managerCertsWriteRemoveStampPrune_test.cpp # remove, prune-expired, stamp
    │   ├── managerCertsRevoke_test.cpp # `revoke`: every exit, text and flow of its contract
    │   ├── managerCertsFromMasterCrl_test.cpp # `--from-master`'s CRL half
    │   ├── managerCertsCrlReport_test.cpp # `inspect`/`check` over crl.pem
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
| `inspect` | bundle, leaf, `crl.pem` if present | — | 0, 2 environment (configuration, bundle or leaf unreadable); `crl.pem` never changes it |
| `check` | bundle, leaf, `crl.pem` if present | — | 0 valid, 1 rejected (guard named on stderr), 2 environment; `crl.pem` only adds warnings |
| `add <file>` | bundle, leaf, `<file>` | bundle, `<bundle>.lock` | 0 published (new generation on stdout), 1 refused (guard named on stderr), 2 environment |
| `remove <identity>` | bundle, leaf | bundle, `<bundle>.lock` | 0 published, 1 refused or the identity is not in the bundle, 2 environment |
| `prune-expired` | bundle, leaf | bundle, `<bundle>.lock` (nothing at all when nothing expired) | 0 published **or** nothing to prune, 1 refused, 2 environment |
| `stamp` | bundle, leaf | bundle, `<bundle>.lock` | 0 published, 1 refused, 2 environment |
| `--from-master [--master <host>] [--port <port>]` | bundle (as its trust material), leaf, the master's `GET /cacerts` and `GET /crl`, `crl.pem` | bundle, `<bundle>.lock`, `crl.pem` (shared try-lock on `<config dir>/ca`) | bundle half: 0 installed, repaired (same generation, different certificates), **or** already at that generation, 1 refused (not vouched, behind, or a guard), 2 environment (not a worker, no usable master address or port, unreachable, TLS, not a complete 200, unreadable header, unparsable body); after a 0 there, the exit is the CRL half's — see [the CRL half](#--from-master-the-crl-half) |
| `revoke <certificate>` | `<certificate>`, bundle, `<config dir>/ca/root-ca.{pem,key}`, `crl.pem` | `crl.pem`, `<bundle>.lock` | 0 revoked **or** already revoked (warnings possible), 1 refused (wrong leaf, key or CA, CRL over the cap), 2 environment (not root, unreadable material, a lock busy past 30 s, an unusable `crl.pem`, a write that failed or raced) |
| `import-crl <file>` | `<file>` (≤ 1 MiB), bundle, `crl.pem` | `crl.pem`, `<bundle>.lock` (shared try-lock on `<config dir>/ca`) | 0 imported **or** nothing to import, 1 refused (profile, no CRL signed by the bundle, not cumulative, over the cap), 2 environment (not root, unreadable input or bundle, a lock busy, an unusable `crl.pem`, a write that failed or raced) |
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
  short-circuit before the home or the configuration is consulted.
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

With a `crl.pem` next to the bundle (`ca_bundle::crlPathFor()`), one section per CRL follows, in the
file's order, and then the digest of the whole set (`ca_bundle::crlContentSha256()`, the value
remoted announces as `crl_generation` and serves in `Wazuh-CRL-Digest`); an empty file prints only the digest line. Every line
starts with `crl `, so none collides with the certificate lines above:

```
$ wazuh-manager-certs inspect
...
vouched: yes

crl issuer: CN = Wazuh Root CA
crl keyid: 6c1f0e...
crl number: 1797011877
crl thisUpdate: 2026-12-14T10:00:00Z
crl nextUpdate: 2027-01-13T10:00:00Z
crl revoked serial: 55B388E6000D88BF3F377304152C773FF2193B85

crl digest: 76bfd3ba0b6922089eeaebc08fef43e2dc6c6ca4272617c02590aeebec62297d
```

Without `crl.pem` the output is byte for byte what it was before CRLs existed. A `crl.pem` that is a
symlink, not a regular file, not root's, unreadable (it is `root:<group> 0640`, so a user outside
the group cannot read it), over 64 KiB or not canonical prints nothing on stdout and one warning on
stderr — `wazuh-manager-certs: inspect: warning: <path> cannot be read as a CRL file (<reason>)` —
and the exit code does not change. The file is opened `O_NOFOLLOW` and read exactly as
`--from-master` reads it before merging (`src/commands/crlFile.cpp`), so `inspect` never presents as
fine a file the writers cannot read. A revoked serial that is negative is listed as
`crl revoked serial: (negative)`; what the merge refuses in a readable file is `check`'s to say.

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

`crl.pem` only ever adds warnings, after the verdict and whatever it was; the exit code stays the
bundle's. A CRL whose issuer (subject name **and** key identifier) is no certificate of the bundle,
or whose issuer is there but whose signature does not verify, is one remoted will not serve:

```
$ wazuh-manager-certs check; echo $?
wazuh-manager-certs: check: warning: the issuer of the CRL of CN = Old Root CA (keyid 9a0b...) is not in the CA bundle; remoted will not serve it
0
```

The other texts are `… the signature of the CRL of <issuer> (keyid <keyid>) does not verify; remoted
will not serve it` and, for an unusable file, `… <path> cannot be read as a CRL file (<reason>)`.
A CRL remoted serves but the merge refuses (the largest CRL number, a negative serial, a critical
extension, a delta, partitioned or indirect CRL) gets `… the CRL of <issuer> (keyid <keyid>) <cause>;
--from-master and import-crl will not merge it`: on a master, every worker's `--from-master` refuses the
whole answer until that CRL is replaced.
No `crl.pem`, or an empty one, adds nothing.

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

### `--from-master`: the CRL half

After the bundle half ends with exit 0 — installed, repaired or already at that generation — and
after its line of output, which does not change, `--from-master` imports the CRLs the master
serves on `GET <prefix>/crl` into this node's `crl.pem` (`importMasterCrls()`,
`src/commands/fromMasterCrl.cpp`; the normative contract, steps C1–C7, is `runFromMaster()`'s
doc-comment). The command's exit code is then the CRL half's. Its messages start with
`wazuh-manager-certs: --from-master: CRL half: ` (warnings with `… CRL half: warning: `).

- **Still under the bundle lock.** The bundle is re-read through it (C1): its bytes are the only
  trust anchor of the second download, its CAs decide which CRLs are alive, its group becomes
  `crl.pem`'s. So `<bundle>.lock` is held across **two** downloads, up to twice the 10 s timeout,
  while a `revoke` waits at most 30 s for it.
- **The master's own CA must still be in the new bundle.** The second connection is verified against
  the bundle the first one just installed; a master whose HTTPS certificate is not signed by a CA of
  that bundle fails TLS here (exit 2) with the new bundle already written.
- **The response is judged whole before anything is touched**: `ca/` is not locked and `crl.pem` is
  not opened until a valid 200 arrived. Then `<config dir>/ca` is try-locked shared — one
  `LOCK_SH|LOCK_NB`, no wait: only the credentials resolver takes it exclusively, and waiting for it with
  the bundle lock held would stall every other bundle writer — and an absent `ca/` is fine (a worker
  without the CA key).
- **Merged by serial sets, per issuer** (subject name + key identifier): a master CRL whose serials
  this node already has keeps the local CRL byte for byte, unless it revokes exactly the same serials
  in a later issue (a higher CRL number, or the same number with a later thisUpdate), which replaces
  it; a local one that is a proper subset is replaced, whatever the CRL numbers say, so **the stored CRL
  number of an issuer can go down** (warned: `the CRL of <issuer> (keyid <keyid>) now has CRL number <n>, lower
  than the <m> it replaces: it revokes more serials, and the serials decide`). A consumer of `GET /crl` must not
  apply a "never accept a lower CRL number" rule: it would skip that CRL. An issuer only one side has is kept or taken. A local CRL
  whose CA is no longer in the bundle is dropped (said only when something is written); a master CRL
  not signed by a CA of the local bundle is ignored with a warning. If nothing changes, nothing is
  written (inode and mtime intact); an empty result is never written and `crl.pem` is never removed.
- **A failure in this half leaves the bundle the first half published published.** Nothing writes
  `crl.pem` on any failure, and no `crl.pem.tmp.*` is left behind.

| Situation | Exit | Text (after the prefix) |
|---|---|---|
| The bundle cannot be re-read | 2 | `cannot read the CA bundle (<reason>)` |
| The master answers 404 (it serves no CRL, or predates the route) | 0 | stdout `the master serves no CRL; crl.pem left as it is` |
| The request cannot be prepared, a network/TLS failure, a body over 64 KiB or cut short | 2 | `cannot prepare the request to <url>: …` / `cannot fetch <url>: …` |
| HTTP 429 | 2 | `the master at <url> is rate limiting (HTTP 429); retry` |
| HTTP 5xx (a proxy's 502/503 included) | 2 | `the master at <url> answered HTTP <n>, not 200` |
| Any other status but 200 (a 302, a 403…) | **1** | `the master at <url> answered HTTP <n>, not 200` |
| 200 without the `Wazuh-CRL-Digest` header | **1** | `the master at <url> sent no Wazuh-CRL-Digest header` |
| 200 with a body that is not a canonical CRL file, or that does not hash to the header | 1 | `the CRL served by <url> is not a canonical CRL file` / `… does not match its Wazuh-CRL-Digest header` |
| 200 with a CRL outside the profile `import-crl` asks of a file (`crlProfileRefusal()`: CRL number `INT64_MAX`, a negative serial, a critical extension, or the extensions of delta, partitioned and indirect CRLs); the first in served order refuses the answer, before `ca/` or `crl.pem` is touched | 1 | `CRL #<n> served by <url> (issuer <DN>) …`, ending as `import-crl`'s step 1b does |
| `ca/` busy or unsafe (not root's 0700, a symlink) | 2 | the lock's own message (`<dir> is busy; retry`, …) |
| The local `crl.pem` is a symlink, not regular, not root's, unreadable, over 64 KiB or not canonical, or a live CRL in it lists a negative serial (`<reason>` is then `the CRL of <issuer> (keyid <keyid>) lists a negative serial number`: `serialHexOf()` gives every negative serial the same empty string, so the serial sets cannot be compared) | 2 | `<path> cannot be used (<reason>); refusing to overwrite existing revocations; restore it from a backup, or move it aside, revoke again from the kept leaf PEMs and repeat --from-master` |
| Each side revokes serials the other lacks | 1 | one line per issuer: `the CRLs of <issuer> (keyid <keyid>) diverge: only this node revokes <serials>; only the master revokes <serials>; revoke on the master the serials only this node has, then run --from-master again` |
| The merged file would exceed 64 KiB | 1 | `the CRL would exceed 65536 bytes` |
| The new file cannot be built (empty serialisation or digest) | 2 | `cannot build the new CRL file (<reason>)` |
| The publish raced or failed | 2 | `writeCrlFile()`'s message (`<path> changed while writing; retry`, …) |
| Written, but not durably (directory fsync failed) or a temporary was left | 0 | warning with `writeCrlFile()`'s message |
| Nothing to change | 0 | stdout `CRLs already up to date; nothing written` |
| Every local CRL belongs to a CA no longer in the bundle, and nothing is taken | 0 | the line above, plus the warning `every CRL in <path> belongs to a CA that is no longer in the CA bundle; <path> left as it is` |
| Written | 0 | stdout `imported <n> CRL(s) from <url>; CRL digest <digest>` |

The two halves classify the same answers differently: a 302, or the header missing, is exit **2** in the
bundle half and **1** in the CRL half. There 429, a 5xx and the transport's own failures are the retryable (2)
ones.

```
$ wazuh-manager-certs --from-master; echo $?
already at generation 1789840456; nothing to do
imported 1 CRL(s) from https://10.0.0.1:1517/wazuh-manager/crl; CRL digest 76bfd3ba0b6922089eeaebc08fef43e2dc6c6ca4272617c02590aeebec62297d
0
$ wazuh-manager-certs --from-master; echo $?
already at generation 1789840456; nothing to do
CRLs already up to date; nothing written
0
```

A serial revoked on this worker and not on the master is the one thing the merge cannot settle on its
own — taking the master's CRL would silently un-revoke it:

```
$ wazuh-manager-certs --from-master; echo $?
already at generation 1789840456; nothing to do
wazuh-manager-certs: --from-master: CRL half: the CRLs of CN = Wazuh Root CA (keyid 6c1f0e...) diverge: only this node revokes 02; only the master revokes 03; revoke on the master the serials only this node has, then run --from-master again
1
```

### `revoke`

`revoke <certificate>` adds a leaf's serial to the CRL of the CA that issued it, signs that CRL
with the CA key **on this node**, and publishes the CRL set as `crl.pem` in the bundle's directory
(`ca_bundle::crlPathFor()`), `root:<bundle's group> 0640`, which remoted serves on `GET /crl`.
It does not touch the bundle or its generation and never goes through `prepareWrite()`/
`finishWrite()` (`src/commands/revoke.cpp`, `runRevoke()`; the normative contract is its
doc-comment in `include/manager_certs/commands.hpp`). It runs on any node that holds the CA key,
master **or** worker: `main.cpp` applies G0 (root) and not G7.

Steps, in this order (every message is prefixed `wazuh-manager-certs: revoke: `):

| # | Step | Refusal → exit, message |
|---|---|---|
| 1 | G0 in `main.cpp`; the argument is read with the 1 MiB `readBounded()` before any lock | not root → 2; unreadable → 2 `input file …` |
| 2 | `lstat` of the bundle (its contents are not read yet) | absent, symlink, not regular → 2 `<bundle> is not usable (<reason>)` |
| 3 | The leaf is the input's first `CERTIFICATE`; what follows may only be CA certificates (the resolver's `remoted.pem` is leaf + CA) | none → 1 `<input> holds no certificate`; a non-CA or undecodable block after it → 1 `<input>: only CA certificates may follow the leaf` |
| 4 | Shared `flock` on `<config dir>/ca` (opened `O_DIRECTORY\|O_NOFOLLOW`, must be root's `0700`) | 2, `lockDirectoryShared()`'s own message (`does not exist`, followed by `; revoke on the node that issued the leaf, or import the CA's CRL with import-crl`; `is not root's 0700 directory`, `is busy; retry`, `cannot lock`) |
| 5 | `root-ca.pem` (exactly one certificate) and `root-ca.key` (root, no group/other bits, ≤ 64 KiB, never encrypted), both by `openat` on the locked directory; key matches the CA; the CA has not expired | unusable certificate → 2 `the CA certificate is not usable on this node (…)` / `<path> must hold exactly one certificate`; unusable key (absent on an anchor-only node included) → 2 `the CA key is not usable on this node (…); revoke on the node that issued the leaf, or import the CA's CRL with import-crl`; encrypted → 2 `encrypted CA keys are not supported: <path>`; mismatch → 1 `<path> does not match <CN>`; expired → 1 `the CA <CN> expired on <date>` |
| 6 | The leaf is not a CA, names the CA as issuer, carries its AKI key id (when it has an AKI) and its signature, has a non-negative serial; the CA's `keyUsage` allows `cRLSign` | 1: `is a CA certificate; revoke takes a leaf`, `was not issued by this node's CA (<CN>)`, `has a negative serial number`, `the CA's keyUsage does not allow signing CRLs` |
| 7 | Exclusive `<bundle>.lock` (`BundleWriteLock`) | busy → 2 `<bundle>.lock is busy; retry`; otherwise 2 with the lock's message |
| 8 | `crl.pem`, if present: root's regular file, ≤ `kMaxCrlBytes`, canonical (`parseCrlFile()`), and this CA's CRL in it signed by this CA | 2 `<path> cannot be used (<reason>); refusing to overwrite existing revocations; restore it from a backup, or move it aside and revoke again from the kept leaf PEMs` |
| 9 | Serial already listed | 0, stdout `serial <hex> is already revoked by <CN>; nothing written` — nothing written, nothing pruned |
| 10 | New CRL v2: the CA's previous entries with their own dates + (serial, now); CRL number `max(previous + 1, now)`; `thisUpdate` now; `nextUpdate` the CA's `notAfter`; AKI key id `keyIdOf(CA)`; SHA-256 for RSA/EC, no digest for a key that signs the message itself (Ed25519, Ed448, ML-DSA), and the key's own digest when it makes one mandatory (an RSA-PSS key bound to one hash). The key and its buffer are freed and wiped right after signing | previous CRL number `INT64_MAX` → 2 `the CRL number of <CN> cannot grow` |
| 11 | Pruning: the bundle is opened for the first time, under the bundle lock; another issuer's CRL that verifies against no bundle certificate is dropped, the others are kept byte for byte, and the CRL being written is never dropped. The bundle's group becomes `crl.pem`'s | bundle unopenable now → 2 `<bundle> is not usable (…)` |
| 11b | The new CRL verifies against the CA; the serialised set fits | 2 `cannot build the new CRL (<reason>)`; over 64 KiB → 1 `the CRL would exceed 65536 bytes` |
| 12 | `writeCrlFile()`: CREATE (`linkat`, never over a file that appeared) or REPLACE exactly the file read in step 8 (`renameat`) | 2 with its message, e.g. `<path> changed while writing; retry` |
| 13 | stdout `revoked serial <hex> of <CN>; CRL number <N>; CRL digest <crlContentSha256 of the CRLs written>` | — |

Warnings (stderr, `… revoke: warning: …`, exit still 0): `cannot read the CA bundle (<reason>); no
CRL was pruned` when the bundle is too large, not well formed or empty (together with the next
one); `the CA <CN> is not in the CA bundle; remoted will not serve this CRL`; one `dropped the CRL of
<issuer> (keyid <hex>): its CA is no longer in the CA bundle` per pruned CRL; `writeCrlFile()`'s
message when the file was published but its durability is unknown or a temporary was left behind;
and, on a worker (success and already-revoked alike), `with a shared CA, revoke on the master;
--from-master refuses to drop this serial`.

Locks and deadline: `ca/` shared first, then `<bundle>.lock`, never the other way round; each wait is
bounded to `kCrlLockTimeoutSeconds` (30 s, `src/commands/crlLocks.hpp`) by one
`boundedLockIo()` over both, below the 60 s the credential resolver waits for `ca/` exclusively.
`RevokeRequest` carries the clock, the inner `flock`, the timeout and the `IoPort` as seams; every
empty clock field falls back to `systemTimeSource()`. The OpenSSL error queue is cleared after
every OpenSSL failure, and nothing `revoke` reads itself ever prompts for a passphrase: the input,
`root-ca.pem` and the key are read with a callback that refuses, so an encrypted block is refused
instead (the bundle is parsed by `ca_bundle::parseBundle()`, like every other command).

```
$ wazuh-manager-certs revoke /tmp/leaf.pem; echo $?
revoked serial 55B388E6000D88BF3F377304152C773FF2193B85 of Wazuh Root CA; CRL number 1797011877; CRL digest 76bfd3ba0b6922089eeaebc08fef43e2dc6c6ca4272617c02590aeebec62297d
0
$ wazuh-manager-certs revoke /tmp/leaf.pem; echo $?
serial 55B388E6000D88BF3F377304152C773FF2193B85 is already revoked by Wazuh Root CA; nothing written
0
```

### `import-crl`

`import-crl <file>` merges the CRLs of a PEM file into `crl.pem`: the CRLs were signed where the CA key is
(another node, or a PKI off this host), so nothing is signed here. It runs on any node, master **or** worker
(`main.cpp` applies G0 and not G7, like `revoke`), and does not touch the bundle or its generation. The
operator side (when to use it, how to issue the CRL, the worker-to-master procedure) is
[Importing a CRL signed elsewhere](../../../docs/ref/modules/remoted/ca-rotation.md#importing-a-crl-signed-elsewhere).
`runImportCrl()` (`src/commands/importCrl.cpp`) does, in this order (every message is prefixed
`wazuh-manager-certs: import-crl: `):

| # | Step | Refusal → exit, message |
|---|---|---|
| 1 | The input is read with the 1 MiB `readBounded()` and parsed with `ca_bundle::readPemCrls()`; every CRL is judged **before** anything is opened or locked, so a refused file does not even create `<bundle>.lock` | not root → 2; unreadable → 2 `input file …`; an undecodable or encrypted block → 1 `<file>: a PEM block cannot be decoded; nothing imported`; no `X509 CRL` block → 1 `<file> holds no PEM CRL (an 'X509 CRL' block); convert a DER one with 'openssl crl -inform DER'` |
| 1b | Per CRL, in file order, the first that fails refuses the file (`crlProfileRefusal()`, which the CRL half of `--from-master` applies to what the master serves) | no AKI key id (a version 1 CRL has none) → 1 `CRL #<n> of <file> (issuer <DN>) has no authority key identifier (a version 1 CRL has none); issue it with authorityKeyIdentifier and crlNumber`; no usable CRL number → 1 `… has no usable CRL number (absent, negative or larger than 63 bits)`; CRL number `INT64_MAX` → 1 `… has the largest CRL number there is; revoke could never write a later one`; a negative serial → 1 `… lists a negative serial number`; a critical extension, or `issuingDistributionPoint`/`deltaCRLIndicator` in the CRL or `certificateIssuer` in an entry, critical or not → 1 `… carries the extension <name>; critical extensions and delta, partitioned and indirect CRLs are not supported`; two CRLs of one issuer → 1 `<file> holds two CRLs of <DN> (keyid <hex>); import one per issuer` |
| 2 | `prepareWrite()`: the exclusive `<bundle>.lock`, blocking like `add` | the bundle's own messages, 2 |
| 3 | C1: the bundle read again under the lock: its CAs decide which CRLs are alive, its group becomes `crl.pem`'s | 2 `cannot read the CA bundle (<reason>)` |
| 4 | `isLive()` over every CRL (same issuer, a CA of the bundle that may sign CRLs, and a signature that verifies with it) | none alive → 1 `no CRL of <file> is signed by a CA in the local CA bundle: <DN> (keyid <hex>)[, …]`; each live one past its `nextUpdate` → warning `the CRL of <DN> (keyid <hex>) is past its nextUpdate; that does not stop it from being imported or served` |
| 5 | C3-C7: `mergeCrls()`, the merge `--from-master` runs, with the wording of a file (`CrlMergeWording`): one try of the shared lock on `ca/`, the local `crl.pem` read safely, the dead issuers pruned, the serial-set rule per issuer | busy `ca/` → 2; unusable `crl.pem`, or a live CRL in it that lists a negative serial → 2 `… cannot be used (<reason>); refusing to overwrite existing revocations; restore it from a backup, or move it aside, import or revoke again what it held and repeat import-crl`; a CRL not alive beside live ones → warning `ignored the file's CRL of <DN> (keyid <hex>): it is not signed by a CA in the local CA bundle`; a conflict → 1 `the CRLs of <DN> (keyid <hex>) diverge: only this node revokes <serials>; only the file revokes <serials>; import a CRL that also lists the serials only this node has (CRLs must be cumulative)`; over 64 KiB → 1 `the CRL would exceed 65536 bytes`; write failures → 2; nothing to change → 0, stdout `CRLs already up to date; nothing written`; written → 0, stdout `imported <n> CRL(s) from <file>; CRL digest <hex>`, with a `dropped the CRL of <issuer> (keyid <hex>): its CA is no longer in the CA bundle` warning per pruned CRL |

Locks: `<bundle>.lock` exclusive first, then **one** `LOCK_SH|LOCK_NB` attempt on `ca/` (absent: it goes on without
the lock; busy: exit 2, never waits: only the resolver holds it exclusively, and the bundle lock is held meanwhile). A
CRL whose serials are all already in `crl.pem` replaces the stored one only when it lists exactly the same serials in
a later issue (a higher CRL number, or the same number and a later thisUpdate), which is how a reissue refreshes
`nextUpdate`. A refusal writes nothing and leaves no `crl.pem.tmp.*`.

```
$ openssl ca -config ca.cnf -gencrl -crlexts crl_ext -out ca.crl.pem
$ wazuh-manager-certs import-crl ca.crl.pem; echo $?
imported 1 CRL(s) from ca.crl.pem; CRL digest 76bfd3ba0b6922089eeaebc08fef43e2dc6c6ca4272617c02590aeebec62297d
0
$ wazuh-manager-certs import-crl ca.crl.pem; echo $?
CRLs already up to date; nothing written
0
```

### Guards

In the order they are evaluated, and which commands they apply to:

| # | Guard | Refuses when | Commands | Exit |
|---|---|---|---|---|
| G0 | Not root | `geteuid() != 0` | all four + `--from-master`, `revoke`, `import-crl` | 2 |
| G7 | Cluster worker | `cluster.node_type` is `worker` (run `--from-master` there instead) | all four (**never** `revoke` or `import-crl`) | 2 |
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
GH against this node's own leaf. The CRL half that follows a successful pull has its own sequence, in
[its section](#--from-master-the-crl-half).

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
| `tests/unit/managerCertsWriteRemoveStampPrune_test.cpp` (suites `ManagerCertsRemove`/`ManagerCertsPruneExpired`/`ManagerCertsStamp`) | `remove` drops **every** copy of a duplicated identity (`{A,A,B}` → `{B}`), refuses an identity the bundle does not carry without republishing, refuses removing the only CA that chains to the leaf (CA-28) and refuses a removal that would still leave 7 certificates; `prune-expired` keeps the signing CA while dropping the expired one, refuses a prune whose result is still oversized or empty, and — with nothing expired — writes **nothing** (same SHA-256 **and** mtime, same generation, no wait) while warning when the bundle is unstamped or its hash is stale (C35/C36i); `stamp` publishes a plain PEM and the file it writes parses back with the same certificates and a `vouch()` that returns exactly the new publication (C29/CA-29); all three refuse on a worker (CA-30) |
| `tests/unit/managerCertsFromMaster_test.cpp` (suites `ManagerCertsFromMaster`/`ManagerCertsMasterTransport`) | Through the `MasterTransport` seam: a higher generation is installed and `vouch()` over the result returns exactly the master's number, the chain is validated against the LOCAL leaf (a CA fabricated in the response proves nothing), `0` and a generation behind ours are exit 1, an equal one over the same certificates is a no-op while an equal one over different certificates repairs the bundle in place under that same generation (D-16), a missing or non-numeric header is exit **2** (C38b), a body that does not parse is 2, and a body whose publication block disagrees with the header is 1; the four cases that prove skipping G8 skipped nothing else — a candidate with no CA for this leaf, 0 certificates, 7 certificates and an oversized serialisation, all under an explicit publication — are exit 1 with the local bundle unchanged; plus the URL built from components (the default prefix without `//`, IPv6 bracketed) and every unusable address refused without connecting. Through the `CurlPort` seam: every option that decides what the connection trusts, with its value (blob = the local bundle, `CAPATH` cleared, `VERIFYPEER` 1, `VERIFYHOST` 2, `PROXY` empty, no redirects, 10 s), that a refused `setopt` ends the run **before** `curl_easy_perform()`, that only a 200 counts, that the cap drops a crossing chunk whole, and that only the last response's generation header survives |
| `tests/unit/managerCertsRevoke_test.cpp` (suite `Revoke`, builders in `tests/unit/testRevokePki.hpp`) | `revoke`'s contract case by case: first, second and post-delete revocations with the CRL number monotonic even when the clock goes back, the resolver's leaf + CA format, Ed25519 signing without a digest, every refusal of the contract with `crl.pem` left untouched and no temporary, an encrypted key that never prompts, the bundle read only under the bundle lock, both locks bounded and taken `ca/` first, the publish race, the 64 KiB cap, idempotence, `root:<group> 0640`, pruning of dead issuers only, two concurrent revocations keeping both serials, the worker warning, and no key material ever written |
| `tests/unit/managerCertsFromMasterCrl_test.cpp` (suite `FromMasterCrl`) | `--from-master`'s CRL half through the `MasterTransport` and `LockIo` seams: it runs only with the sub-request and from both exit-0 ends of the bundle half, with the re-read bundle as its trust anchor; a 404 is exit 0 without touching `ca/` or `crl.pem`; every other answer is judged before anything is touched, with its exit; `ca/` is try-locked once, without waiting, only after a valid 200, and held while writing; the merge by serial sets (subset, superset, divergence) whatever the CRL numbers say; issuers by name **and** key; pruning only when writing; a hostile local `crl.pem`, the 64 KiB cap and the publish race all refused with the file intact; a served CRL outside the profile (CRL number `INT64_MAX`, negative serial, critical or refused extensions) refused before any lock; a local live CRL that lists a negative serial refused, a dead one pruned |
| `tests/unit/managerCertsFromMasterCrl_test.cpp` (suite `ImportCrl`, at the end of the file) | `import-crl` through the `LockIo` seam: a file without a PEM CRL, with an undecodable block, outside the profile (v1, no AKI, no or negative CRL number, negative serial, critical or refused extensions) or with two CRLs of one issuer is refused whole, before any lock; text and foreign blocks around the CRLs are skipped; the order `<bundle>.lock`, then one try of `ca/`; a hostile local `crl.pem`; a local CRL that lists a negative serial; a superset replaces, a subset, an identical one or an older issue of the same serials changes nothing, a later issue of the same serials replaces (and only then brings its `nextUpdate`), missing serials plus new ones is a conflict; other issuers kept byte for byte; foreign CRLs ignored or refused; an intermediate as issuer; dead issuers pruned only when writing; the 65536-byte cap; a stale `nextUpdate` warns and imports; the worker to master to worker route |
| `tests/unit/managerCertsCrlReport_test.cpp` (suite `CrlReport`) | `runInspectCrl()`/`runCheckCrl()`: nothing at all without `crl.pem`; `inspect`'s exact section per CRL and the digest line; `check`'s two warnings (issuer not in the bundle, signature that does not verify); an unusable file is a warning in both |
| `tests/component/manager_certs_from_master_test.sh` (ctest `manager_certs_from_master`) | The compiled binary against a real `SSLServer` (`tests/testHttpsMaster.hpp`), over a real handshake — the part no seam can fake (C39h): a master signed by a CA this node does not carry, one with the wrong identity, one trusted **only** through `SSL_CERT_FILE`/`SSL_CERT_DIR`, and an empty local bundle are all exit 2 with the bundle untouched, while an inherited `https_proxy` pointing nowhere is ignored and the pull still succeeds; a 1 MiB body exactly at the cap is installed, 1 MiB + 1 is refused (in one response and across two chunks alike), a body that stops halfway is refused, 302/500/206 with a perfectly valid payload are refused; the configured prefix produces `/wazuh-manager/cacerts` (no `//`), `--master ::1` produces `https://[::1]:<port>/…`, an unreachable port names `--port` and the `scp` fallback, and running it on a master refuses without leaving a lock file |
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

Most of this suite needs **root**: the write lock has to be a root-owned file (G0/C36f), so without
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
environment variable and no configuration option that relaxes it, and that is deliberate (CA-33).
The master's certificate is verified against this node's own CA bundle and nothing else: not the
host's system store, not `SSL_CERT_FILE`/`SSL_CERT_DIR`, not a CA directory a distribution's curl
build might have been pointed at, and not anything that arrives in the response. If the handshake
fails, the honest fix is to copy the master's bundle — which carries the CA that signs its
listener — over this node's by hand (`scp`, then `check`; `add` is refused on a worker, G7), which
leaves an operator in control of what this worker's agents will trust. The component test exercises each of
those refusals against a real server, so the answer cannot quietly stop being true.

**Why is there no JSON output flag?** Deliberately deferred (D-5/D38): today's only consumer is a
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
- [Revoking a leaf certificate](../../../docs/ref/modules/remoted/ca-rotation.md#revoking-a-leaf-certificate) —
  the operator runbook of `revoke` and of the CRL half of `--from-master`: the order, what it does not
  cover, and never deleting `crl.pem`.
- [Importing a CRL signed elsewhere](../../../docs/ref/modules/remoted/ca-rotation.md#importing-a-crl-signed-elsewhere) —
  the operator runbook of `import-crl`: what it accepts, CRLs must be cumulative, and the worker-to-master procedure.
