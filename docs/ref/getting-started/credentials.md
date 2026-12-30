# Credentials

The manager sets up every credential it owns or consumes with one program,
`/var/wazuh-manager/bin/wazuh-manager-resolve-credentials` (the *credential resolver*). It runs:

- when the package is installed or upgraded, and from `install.sh`;
- before every start, from `wazuh-manager-control`: a read-only check first, then a step that completes what is
  missing.

The resolver is a Python program run by the manager's bundled interpreter. It calls no tool from the host and
keeps everything under the manager's configuration directory, `/etc/wazuh-manager` (written `<CONF>` below):
nothing goes to `/etc/wazuh`.

What it handles:

| Credential | Owned by the manager | Where it ends up |
|------------|----------------------|------------------|
| Server API passwords of `wazuh` and `wazuh-internal-client` | yes: supplied or generated | seeded into `rbac.db`, published in `<CONF>/export/credentials.env` |
| Indexer password (`wazuh-manager` user on the indexer) | no: supplied or read from the indexer | the manager's keystore |
| The manager's CA | yes: minted at installation, or staged by you | `<CONF>/ca/`, published in `<CONF>/export/ca.pem` |
| Agent listener and Server API pairs | yes: issued at installation, or staged by you | `<CONF>/certs/remoted.pem`, `apid.pem` |
| Indexer CA, and a client pair only when the configuration names one | no: imported from the indexer, or staged by you | `<CONF>/certs/indexer-ca.pem`; the pair under its configured names |

## Files and modes

Everything the resolver reads or writes, with the owner and mode it writes. Where a cell says *exactly*, the
entry must match it bit for bit; every other entry must be root's, not group- or world-writable, with a single
link, and a secret (`local.env`, a private key, a published password file) root's with no group or other bit at
all. The resolver never repairs an owner or a mode: an entry that does not match is refused (see
[File safety](#file-safety)).

| Path | Owner, mode | Written by | Content |
|------|-------------|------------|---------|
| `<CONF>/` | `root:wazuh-manager 0770`; any mode that keeps the group's `rwx` and is not world-writable is accepted (`1770` too) | installer | the configuration directory |
| `<CONF>/local.env` | `root`, no group or other bit: `0600 root:root` (or `0400`) | you | values you supply ([The keys](#the-keys)) |
| `<CONF>/ca/` | `root:root 0700`, exactly | resolver | the manager's CA |
| `<CONF>/ca/root-ca.pem` | `root:root 0644` | resolver or you | the CA certificate |
| `<CONF>/ca/root-ca.key` | `root:root 0400` | resolver or you | its private key; absent when you stage the certificate alone |
| `<CONF>/ca/.wazuh-manager-bootstrap-ca` | `root:root 0600` | resolver | marker: this host minted the CA |
| `<CONF>/export/` | `root:root 0700`, exactly | resolver | what the manager publishes for the dashboard on the same host |
| `<CONF>/export/credentials.env` | `root:root 0600` (`0600` exactly) | resolver | the two Server API passwords |
| `<CONF>/export/ca.pem` | `root:root 0644` | resolver | copy of `ca/root-ca.pem`: what clients verify the Server API with |
| `<CONF>/certs/` | `root:wazuh-manager 0750`, exactly | installer | TLS material the daemons read |
| `<CONF>/certs/root-ca.pem` | `root:wazuh-manager 0640`, exactly | resolver (only when absent) | the agents' CA bundle, served by remoted |
| `<CONF>/certs/remoted.pem`, `remoted-key.pem` | `root:wazuh-manager 0640`, exactly | resolver or you | agent listener pair |
| `<CONF>/certs/apid.pem`, `apid-key.pem` | `root:wazuh-manager 0640`, exactly | resolver or you | Server API pair |
| `<CONF>/certs/indexer-ca.pem` | `root:wazuh-manager 0640`, exactly | resolver (import) or you | the CA the indexer connector trusts |
| `<CONF>/certs/indexer-connector.pem`, `indexer-connector-key.pem` | `root:wazuh-manager 0640`, exactly | resolver (import) or you | client pair the manager presents to the indexer, only when `indexer.ssl.certificate` and `indexer.ssl.key` name them ([Configured file names](#configured-file-names)) |
| `<CONF>/certs/.indexer-ca.imported`, `.indexer-connector.imported` | `root:wazuh-manager 0640` | resolver | markers: these files were imported, not staged |
| `<CONF>/certs/root-ca.pem.lock` | `root:root 0600` (not checked by the resolver) | `wazuh-manager-certs` | empty lock file of the commands that rewrite the bundle; present once one of them has run |
| `/etc/wazuh-indexer/export/` | `root`, any group, not group- or world-writable; `credentials.env` and `manager-client-key.pem` root's with no group or other bit (`0600`) | `wazuh-indexer` | read only: `credentials.env`, `ca.pem`, and `manager-client.pem`, `manager-client-key.pem` for a configured client pair when the indexer publishes them |
| `/var/wazuh-manager/api/configuration/security/rbac.db` | `wazuh-manager:wazuh-manager 0640` (not checked by the resolver) | resolver (through `rbac_control.py`, as the service user) | Server API users, roles and policies |
| `/var/wazuh-manager/queue/keystore/` | `wazuh-manager:wazuh-manager 0750`, files `0640` (not checked by the resolver) | resolver (through `wazuh-manager-keystore`) | the indexer username and password |

The service account `wazuh-manager` can read the files in `certs/` through its group, and nothing else on the
list: `ca/`, `export/` and `local.env` are root's.

## The keys

| Key | Purpose | When unset |
|-----|---------|------------|
| `WAZUH_MANAGER_API_PASSWORD` | password of the Server API user `wazuh` | the value already published in `<CONF>/export/credentials.env` while `rbac.db` is not seeded; otherwise generated |
| `WAZUH_MANAGER_WUI_PASSWORD` | password of `wazuh-internal-client`, the user the dashboard authenticates as | the value already published in `<CONF>/export/credentials.env` while `rbac.db` is not seeded; otherwise generated |
| `WAZUH_INDEXER_MANAGER_PASSWORD` | password of the `wazuh-manager` user on the indexer | read from the indexer's `/etc/wazuh-indexer/export/credentials.env` when the indexer runs on this host; otherwise the start refuses (`MISSING`) |
| `WAZUH_MANAGER_NODE_NAME` | common name and first DNS name of both pairs, and the CA's common name `wazuh-manager-<node>` when the CA is minted; a valid DNS name of at most 64 characters (the limit of a certificate's common name), and of at most 50 when the CA is minted, so that `wazuh-manager-<node>` fits. A value that breaks either rule is `INVALID` and nothing is minted or issued; every run judges a supplied value, `--check` included, so it also refuses a start (`Invalid credentials`, error 22) | the host name up to its first dot |
| `WAZUH_MANAGER_REMOTED_CERT_SANS` | subject alternative names of the agent listener pair | discovered ([Subject alternative names](#subject-alternative-names)) |
| `WAZUH_MANAGER_APID_CERT_SANS` | subject alternative names of the Server API pair; never inherits remoted's list | discovered |

`WAZUH_MANAGER_CERT_SANS` is not used: the manager issues no indexer client pair. When it is set, a run that
issues a server pair prints
`resolve-credentials: WARNING: WAZUH_MANAGER_CERT_SANS is ignored: it named the indexer client pair, which the manager does not issue`
and goes on (a run that issues nothing does not read it).

Each key is looked up in order, and the first value found wins:

1. the process environment;
2. `<CONF>/local.env`;
3. for `WAZUH_INDEXER_MANAGER_PASSWORD` only, the indexer's `/etc/wazuh-indexer/export/credentials.env`;
4. for `WAZUH_MANAGER_API_PASSWORD` and `WAZUH_MANAGER_WUI_PASSWORD` only, and only while `rbac.db` is not seeded,
   the value an earlier run already published in `<CONF>/export/credentials.env`, when it meets
   [the password policy](#the-password-policy). A run that published the passwords but could not seed `rbac.db`
   therefore seeds the same values at the next writing run instead of generating new ones, and says so:
   `resolve-credentials: WAZUH_MANAGER_API_PASSWORD: kept from an earlier publication`. A Server API password
   that none of these supplies is generated.

An empty value counts as unset for a password. A value that breaks a rule is reported (`INVALID`) and **never
replaced by a generated one**: the start refuses until you fix it. A `local.env` that is unsafe or malformed is
rejected as a whole, and then nothing is generated or seeded from defaults in that run either.

`local.env` holds `NAME=value` lines. Whitespace at the start and end of a line is trimmed, blank lines and
comment lines (a `#` as the first character after the leading whitespace) are skipped, and one pair of matching
single or double quotes around the value is removed. Only whole-line comments exist: a `#` after a value is part of
the value (`NAME=abc # note` sets `abc # note`). Nothing is
expanded or unescaped. No whitespace is allowed around the `=`:

| Line | Result |
|------|--------|
| `NAME = value`, `export NAME=value`, `NAME='value` (unbalanced quote), `NAME= 'value'`, a line that is not UTF-8 | the whole file is rejected: `INVALID /etc/wazuh-manager/local.env:<line>: not a NAME=value line` — the same message for every case, naming the line |
| a name given twice (appending the same variable again, for example) | the whole file is rejected, naming the second line and the first: `INVALID /etc/wazuh-manager/local.env:<line>: NAME is already set in line <first line>` — keep one of the two lines |
| `NAME= value` | accepted, and the space is part of the value: a password then breaks the rule, `INVALID NAME: may only use A-Z a-z 0-9 and . , _ + : @ % ^ = ~ - (set in /etc/wazuh-manager/local.env:<line>)` |

```bash
# Before installing the package only: /etc/wazuh-manager does not exist yet (the package sets its group)
sudo install -d -m 0770 -o root -g root /etc/wazuh-manager
# Before or after installing
sudo install -m 0600 -o root -g root /dev/null /etc/wazuh-manager/local.env
sudo tee /etc/wazuh-manager/local.env > /dev/null <<'EOF'
WAZUH_INDEXER_MANAGER_PASSWORD='<the wazuh-manager password on the indexer>'
WAZUH_MANAGER_API_PASSWORD='<your value>'
EOF
```

### Supplying a value through the environment

On a package install the variable must be on the `sudo` command line. With `env_reset` active (the default on
every distribution Wazuh supports), an exported variable never reaches the maintainer script:

```bash
# Correct
sudo WAZUH_INDEXER_MANAGER_PASSWORD='Str0ng.Pass+01' apt-get install wazuh-manager

# Silently dropped: env_reset discards it
export WAZUH_INDEXER_MANAGER_PASSWORD='Str0ng.Pass+01'
sudo apt-get install wazuh-manager
```

systemd starts the manager from a clean environment, so a value needed at start belongs in `local.env`. Only
`wazuh-manager-control start` run by hand sees the variables exported in its shell, and only until a later
`systemctl start` or `restart`, or a Server API restart or reload, restarts those daemons inside the unit without
them.

## The password policy

A supplied password must be 12 to 64 characters long, use only `A-Z a-z 0-9` and `. , _ + : @ % ^ = ~ -`, and
contain a lowercase letter, an uppercase letter, a digit and one of those symbols. A generated one is 32
characters drawn the same way.

The Server API's own rule, applied when a password is changed later, is wider: 12 to 64 printable ASCII characters
other than the space, with a letter and a digit. Every value the resolver accepts or generates also passes it, and the resolver's tests
check that against the Server API's code. The reverse is not guaranteed: a password chosen through the Server API
may be one the resolver refuses.

## The published passwords

The Server API passwords are seeded into `rbac.db` and published, generated or supplied, in
`<CONF>/export/credentials.env`. The dashboard on the same host authenticates as `wazuh-internal-client` with the
value it reads there. Only root can read the file:

```text
# Published by wazuh-manager for a dashboard on this host, if one is installed. Do not edit.
WAZUH_MANAGER_API_PASSWORD=<32 characters>
WAZUH_MANAGER_WUI_PASSWORD=<32 characters>
```

To read a value, parse the line; never `source` the file:

```bash
sudo sed -n 's/^WAZUH_MANAGER_API_PASSWORD=//p' /etc/wazuh-manager/export/credentials.env
```

Seeding happens once: an existing, non-empty `rbac.db` is never reseeded, whatever the keys say. Only a node
configured as master seeds, and a fresh install generates every node's configuration as master, so a worker has
already seeded by the time you configure it as one ([Cluster deployments](#cluster-deployments)).
`WAZUH_INDEXER_MANAGER_PASSWORD` is never published: the manager only consumes it.

A published file with a line that is not `NAME=value` is ignored while `rbac.db` is not seeded
(`resolve-credentials: WARNING: ignoring /etc/wazuh-manager/export/credentials.env (line <n> is not NAME=value); it will be published again`),
and the next writing run publishes it again. Once `rbac.db` is seeded the passwords cannot be recovered from it, so
the same file is `INVALID /etc/wazuh-manager/export/credentials.env:<n>: not a NAME=value line` and refuses the start.

## What the dashboard takes from the manager

The dashboard calls the Server API over TLS and logs in as `wazuh-internal-client`. It needs two things from the
manager, both in `<CONF>/export/`:

| File | What it is | Used for |
|------|------------|----------|
| `export/ca.pem` (`root:root 0644`) | the manager CA's **certificate**, its public part only | verifying the certificate `wazuh-manager-apid` presents (`certs/apid.pem`) |
| `export/credentials.env` (`root:root 0600`), key `WAZUH_MANAGER_WUI_PASSWORD` | the `wazuh-internal-client` password | logging in to the Server API |

No key of the manager is published. `ca/root-ca.key` stays in `ca/` (`root:root 0400`) and is never copied to the
dashboard: the certificate alone is enough to verify the API.

**Dashboard on the same host.** It reads both files as root; nothing has to be copied.

**Dashboard on another host.** Copy the certificate to it, and put the password in the dashboard's
`wazuh_core.hosts.<host>.password`. In a 5.0 package installation the dashboard verifies the Server API with
`/etc/wazuh-dashboard/certs/manager-ca.pem`:

```bash
# on the manager
sudo cat /etc/wazuh-manager/export/ca.pem > manager-ca.pem
# on the dashboard host
sudo install -o root -g wazuh-dashboard -m 640 manager-ca.pem /etc/wazuh-dashboard/certs/manager-ca.pem
```

The name the dashboard uses to reach the manager must be one of the names in `apid.pem`, which the resolver takes
from `WAZUH_MANAGER_APID_CERT_SANS` or discovers ([Subject alternative names](#subject-alternative-names)).

**Check it** on the dashboard host, with `<manager>` being that name:

```bash
# the same certificate on both sides
openssl x509 -noout -subject -fingerprint -sha256 -in /etc/wazuh-dashboard/certs/manager-ca.pem
# the Server API's certificate verifies against it, for that name
openssl s_client -connect <manager>:55000 -CAfile /etc/wazuh-dashboard/certs/manager-ca.pem \
    -verify_hostname <manager> -verify_return_error </dev/null 2>&1 | grep 'Verify return code'
# (when <manager> is an IP address, use -verify_ip <manager> instead of -verify_hostname: an IP SAN
# never matches -verify_hostname)
# and the password logs in (curl prompts for it, so it does not reach the process list)
curl --cacert /etc/wazuh-dashboard/certs/manager-ca.pem -u wazuh-internal-client \
    -X POST "https://<manager>:55000/security/user/authenticate"
```

The fingerprint must match `openssl x509 -noout -fingerprint -sha256 -in /etc/wazuh-manager/export/ca.pem` on the
manager, the verification must end in `Verify return code: 0 (ok)`, and the login must return a token.

**When it changes.** `export/ca.pem` changes only when the manager's CA does: a CA staged again or rotated. The
next start publishes the new one ([Rotation](#rotation)). Copy it again to every dashboard on another
host; until then their verification of the Server API fails. A new `wazuh-internal-client` password works the
same way ([Rotation](#rotation)).

## The resolver and its modes

```text
wazuh-manager-resolve-credentials {--install|--upgrade|--prestart|--check|--clear} [-q] [-H <home>]
```

A mode is required: without one the resolver prints its usage and exits `2`.

| Mode | Called by | Does | Exit |
|------|-----------|------|------|
| `--install` | DEB `postinst` and RPM `%post` on a fresh install, `install.sh` on a fresh install (not with `USER_RESOLVE_CREDENTIALS="n"`: nothing is issued, and the start is refused until you run it) | seeds the passwords, stores the indexer password, mints the CA when nothing is there, issues the two server pairs, imports the indexer trust | `0` whatever it reports; `2` only for the cases below |
| `--upgrade` | DEB `postinst` and RPM `%post` on an upgrade, `install.sh` on an update | completes passwords, keystore and indexer trust; publishes the CA in `export/ca.pem` when the copy there is absent or differs; validates the CA and the server pairs, never mints a CA or issues a server pair | `0` whatever it reports; `2` only for the cases below |
| `--prestart` | `wazuh-manager-control` before the daemons start, on `start`, `restart` and `reload` (skipped while `wazuh-manager-modulesd` is running) | every `--check` test, then what `--upgrade` does, then the `--check` tests again on the result; refuses the start when anything is missing, invalid or unsafe | `0` or `1` |
| `--check` | `wazuh-manager-control` on `start`, `restart`, `reload` and `check`, once the configuration file itself has been validated | read-only: no lock, nothing written, and no subprocess but `wazuh-manager-conf --skip-file-checks dump`, which reads the [configured file names](#configured-file-names); reports `UNSAFE` and `INVALID`, and `MISSING` only for what `--prestart` could not complete either (the CA, the bundle and the server pairs, created at `--install` only, and indexer files with nothing in the export to import) | `0` or `1` |
| `--clear` | you | removes what the resolver made ([Container images](#container-images)) | `0` or `1` |

`-q` drops the progress lines and prints only problems and warnings. `-H` names a non-default installation directory; the configuration directory is
always `/etc/wazuh-manager`. Exit `2` means a usage error, a caller that is not root, another run holding the lock
on `<CONF>/ca` for 60 seconds, or an internal error.

The installer never fails the package transaction: what it cannot resolve at install time may be in place by the
time you start the service, so the start is where the verdict counts. A DEB reinstall from the config-files state
(after `apt remove`) runs as an install when `certs/remoted.pem` is missing.

A package install relays the resolver's problem lines after its progress lines and ends with its next
steps, which follow what the resolver did rather than what it was asked. A fresh install, and a DEB reinstall
from the config-files state, prints them all, ending with how to start the service; an upgrade prints only the
part about an incomplete resolution, since it restarts a manager that was running by itself. They are: `Server API passwords saved in
/etc/wazuh-manager/export/credentials.env (readable by root only).` only when that file exists (a run stopped by
an `UNSAFE` or `INVALID` entry writes nothing at all), then, when any `MISSING`,
`INVALID` or `UNSAFE` line was reported or the resolver did not exit `0`, `Credential resolution is incomplete: the
manager does not start until every MISSING, INVALID or UNSAFE entry reported above is resolved.` and what to do
next. When the CA, the agents' bundle or a server pair is missing, an entry is `INVALID` or `UNSAFE`, or the
resolver did not exit `0`, that is the command to repeat once they are fixed,
`/var/wazuh-manager/bin/wazuh-manager-resolve-credentials --install -H /var/wazuh-manager` (as root): it is the
only mode that issues what the install could not, and on material already in place it only validates. When the
CA was staged in `/etc/wazuh-manager/ca` without its key (`MISSING …/certs/remoted.pem: no CA key to issue it`),
repeating `--install` changes nothing, so the next steps name the pairs instead: place this node's certificate
pairs it reports missing in `/etc/wazuh-manager/certs` (for example from `wazuh-certificates.tar`) and start the
manager, with no new `--install`; they add that the node does not need the root CA private key. When only
what the manager consumes is missing (the indexer's password, CA or configured client pair), it says `Supply them as each
entry above says, then start the manager: the start completes them, no new --install is needed.`

`install.sh` reads the resolver's output the same way: when any `MISSING`, `INVALID` or `UNSAFE` line was
reported, or the resolver did not exit `0`, it ends with ` - WARNING: Credential resolution is incomplete: …` and
the next step (`--install` when the CA, the bundle or a server pair is missing or an entry is `INVALID`/`UNSAFE`,
else start the manager) in place of ` - Configuration finished properly.`; it still exits `0` and finishes the
installation.

A fresh install with no indexer on the host, as the resolver prints it when run by hand (progress lines on
standard output, the others on standard error, in this order on a terminal). The packages and `install.sh` hold
its standard error back, so there the `MISSING` lines come together after the last progress line:

```text
resolve-credentials: WAZUH_MANAGER_API_PASSWORD: generated
resolve-credentials: WAZUH_MANAGER_WUI_PASSWORD: generated
resolve-credentials: seeded /var/wazuh-manager/api/configuration/security/rbac.db; the passwords are in /etc/wazuh-manager/export/credentials.env
MISSING WAZUH_INDEXER_MANAGER_PASSWORD: set it in /etc/wazuh-manager/local.env (copy it from the indexer's /etc/wazuh-indexer/export/credentials.env), or install wazuh-indexer on this host first
resolve-credentials: CA CN=wazuh-manager-node1,OU=Wazuh,O=Wazuh,L=California,C=US: minted
resolve-credentials: wrote /etc/wazuh-manager/certs/root-ca.pem (the manager's CA)
resolve-credentials: /etc/wazuh-manager/certs/remoted.pem: issued; DN CN=node1,OU=Wazuh,O=Wazuh,L=California,C=US; SANs DNS:node1, IP:192.0.2.10, DNS:localhost, IP:127.0.0.1, IP:::1
resolve-credentials: /etc/wazuh-manager/certs/apid.pem: issued; DN CN=node1,OU=Wazuh,O=Wazuh,L=California,C=US; SANs DNS:node1, IP:192.0.2.10, DNS:localhost, IP:127.0.0.1, IP:::1
MISSING /etc/wazuh-manager/certs/indexer-ca.pem: install wazuh-indexer on this host first, or stage the indexer's export/ca.pem there
```

The advice for the indexer's CA follows the state of `/etc/wazuh-indexer/export`: the line above is printed when
that directory does not exist. When it exists but lacks `ca.pem`, the indexer on this host did not publish it,
which installing it again does not change: `the Wazuh indexer on this host published no ca.pem in
/etc/wazuh-indexer/export: stage the indexer's CA certificate as certs/indexer-ca.pem`.

A [configured client pair](#configured-file-names) under the default names gets the same two kinds of advice:
`install wazuh-indexer on this host first, or stage a pair issued by the indexer's CA for this node` without the
export, and, when the export holds no client pair for the manager:

```text
MISSING /etc/wazuh-manager/certs/indexer-connector.pem: the Wazuh indexer on this host published no manager client pair in /etc/wazuh-indexer/export (its CA key is not on this host, as after the installation assistant): stage this node's pair, issued by the indexer's CA (wazuh-install-files.tar with the installation assistant), as certs/indexer-connector.pem and certs/indexer-connector-key.pem
```

Stage this node's pair, issued by the indexer's CA, as `/etc/wazuh-manager/certs/indexer-connector.pem` and
`indexer-connector-key.pem`, `root:wazuh-manager 0640`, then start the manager.

## When the manager does not start

Every problem is one line on standard error, printed once, in the form `KIND <path or key>: <reason>`. No line
ever carries a secret.

| Kind | Meaning | Examples |
|------|---------|----------|
| `MISSING` | something a start needs is absent; `--prestart` refuses, and `--check` reports it too for what `--prestart` could not complete either (`ca/root-ca.pem`, the agents' bundle, a server pair such as `certs/remoted.pem`, an indexer file with nothing in the export to import), but never for the indexer password, which only `--prestart` looks for | `MISSING WAZUH_INDEXER_MANAGER_PASSWORD: set it in /etc/wazuh-manager/local.env …` |
| `INVALID` | something in place is wrong | `INVALID /etc/wazuh-manager/local.env:2: not a NAME=value line` · `INVALID WAZUH_INDEXER_MANAGER_PASSWORD: must be 12 to 64 characters (set in /etc/wazuh-manager/local.env:1)` · `INVALID /etc/wazuh-manager/certs/remoted.pem: expired` |
| `UNSAFE` | an entry root may not trust: wrong owner or mode (a secret readable by others than root), a link, a directory where a file belongs | `UNSAFE /etc/wazuh-manager/local.env: group-writable` |
| `WARNING` | indexer material that only the clock refuses: the indexer CA, a listed CA file, a configured client pair or a CA on its path is expired or not valid yet, and nothing else is wrong with it. It **does not** refuse the start; the indexer connection fails until the material is renewed or the clock is right | `resolve-credentials: WARNING: /etc/wazuh-manager/certs/indexer-connector.pem: expired on 2026-10-14 20:03:45 UTC; the indexer connection fails until it is renewed or the clock is right` |

`wazuh-manager-control` relays those lines to standard error and to `logs/wazuh-manager.log` (dated and tagged
like every log line: `<date> wazuh-manager-control: ERROR: UNSAFE …`, a resolver `WARNING` as `WARNING`), starts
nothing, exits `1`, and says why (the error codes appear only in the `-j` output). `wazuh-manager-control` never
calls `systemctl`: run from a shell it prints them there, and under `systemctl start wazuh-manager` the unit's
`ExecStart` runs the same script, so the same message and lines reach the journal (`journalctl -u wazuh-manager`):

| When | stdout | With `-j` | Log line |
|------|--------|-----------|----------|
| `--check` reports `UNSAFE` | `Unsafe credentials. Exiting` | `{"error":22,"message":"Unsafe credentials."}` | `wazuh-manager-control: ERROR: unsafe credentials` |
| `--check` reports `INVALID` | `Invalid credentials. Exiting` | `{"error":22,"message":"Invalid credentials."}` | `wazuh-manager-control: ERROR: invalid credentials` |
| `--check` reports `MISSING` | `Unresolved credentials. Exiting` | `{"error":21,"message":"Unresolved credentials."}` | `wazuh-manager-control: ERROR: unresolved credentials` |
| the check itself cannot run | `Cannot check the credentials. Exiting` | `{"error":22,"message":"Cannot check the credentials."}` | `wazuh-manager-control: ERROR: cannot check the credentials` |
| `--prestart` fails | `Unresolved credentials. Exiting` | `{"error":21,"message":"Unresolved credentials."}` | `wazuh-manager-control: ERROR: unresolved credentials` |

When `--check` reports several kinds, the first of `UNSAFE`, `INVALID`, `MISSING` names the refusal. "The check
itself cannot run" covers a caller that is not root, when the resolver runs (through `wazuh-manager-control` as a non-root user the command itself never starts: `wazuh-manager-control` is `root:root 0750`, so the shell answers `Permission denied`, exit `126`, before any check), and an internal error of the resolver (its exit `2`).

On `start`, `restart` and `reload`, `wazuh-manager-control` checks in this order, and refuses on the first failure:

1. the configuration file itself — XML, schema and cross-field rules (`wazuh-manager-conf --skip-file-checks
   validate`), so a configuration mistake is reported with the validator's `(1244)` verdict and the JSON pointer of
   the option, not as a credentials problem: `--check` reads the [configured file names](#configured-file-names)
   from that file;
2. the credentials (`--check`), including what the start after the stop could not provide: a pair the configuration
   names and nobody staged, the CA or the bundle outside `--install`, indexer files with nothing in the export to
   import;
3. the files the configuration names (`wazuh-manager-conf validate`), and each daemon's own `-t` test — which
   also refuses an out-of-range internal option and a `/etc/wazuh-manager/client.keys` the service user cannot
   open (`wazuh-manager-authd -t`).

A refusal at step 1 or 3 prints `wazuh-manager.conf: Configuration error. Exiting` (or
`<daemon>: Configuration error. Exiting` for a daemon's own test), `{"error":20,…}` with `-j`, and writes the
validator's verdict to `logs/wazuh-manager.log`. When `bin/wazuh-manager-resolve-credentials` is missing or not
executable, step 2 and `--prestart` are skipped and the start goes on with no credential check at all.

All of it happens on `wazuh-manager-control restart` (and on an API restart, whose helper runs `check` first)
before anything is stopped. A refused `restart` therefore leaves the running daemons as they are. A plain
`systemctl restart` is different: systemd stops the manager before the start runs any check, so a refusal leaves
the manager down. Run `wazuh-manager-control check` before `systemctl restart`.

`--prestart` is the last step. `check` never runs it, and on `restart` and `reload` it runs **after** the stop,
completing what it can (the Server API database, the keystore, an import from the indexer's export). What it can
still refuse that `--check` does not look for is what lives outside the files: the indexer password, kept in the
keystore, which is not read while the daemons are running, and a Server API database that could not be created.
Such a refusal passes `check`, then leaves the manager stopped after a `restart` or `reload` (on `reload`,
`wazuh-manager-remoted` alone keeps running), printing `Unresolved credentials. Exiting` (`-j` error `21`) with the
resolver's `MISSING` or `INVALID` line in `logs/wazuh-manager.log`. The whole start sequence is in
[wazuh-manager-control](../architecture.md#wazuh-manager-control).

A `WARNING` refuses nothing: the start goes on, and each warning is also written to `logs/wazuh-manager.log` as
`wazuh-manager-control: WARNING: <path>: …`. Only the indexer material's validity window is treated this way.
Anything else wrong with it (a key that does not match, the wrong issuer, no `clientAuth`, not a CA, missing files,
an unsafe export), and an expired or not-yet-valid server pair, bundle or manager CA, still refuses the whole start.
`--check` with only warnings ends with `check: no problem found (<n> warnings)`.

Run the check yourself to see the full list:

```bash
sudo /var/wazuh-manager/bin/wazuh-manager-resolve-credentials --check
```

## File safety

`<CONF>` is writable by the service group, because `authd`, `remoted` and the Server API write there. So the
resolver trusts nothing in it by name:

- every entry is opened from its parent directory without following a link, and checked on the opened file;
- a file it reads must be root's, not group- or world-writable, with a single link;
- `ca/` and `export/` must be root's `0700` directories, and `certs/` root's, group `wazuh-manager`, mode exactly
  `0750`: the daemons open its files by name through that group, which never writes there;
- `<CONF>` itself must leave its group `rwx`: the daemons write there and cross it to reach `certs/`. A mode that
  locks them out (`0750`, `0700`) is refused as `UNSAFE /etc/wazuh-manager: mode is 0750, missing 0020`, so the start stops on
  the resolver's line instead of on a daemon that cannot read its certificate;
- anything in `certs/` that root does not own is refused: only root can write there, so such an entry was
  planted;
- `ca/` and `export/` have the same owner and mode, so they are told apart by what they hold. Either one holding
  the other's files is refused as a swap.

An `export/ca.pem` that differs from `ca/root-ca.pem` is not an attack: it means the CA was staged again by hand.
`--check` lets the start go on and says so (`… differs from …; --prestart publishes it again`), and `--prestart`
publishes it again (`published /etc/wazuh-manager/export/ca.pem again: it differed from …`).

A writing run that finds anything unsafe stops before it writes. It re-checks the directories it is about to
write through on the very handles it writes with, so renaming entries in `<CONF>` mid-run redirects nothing.

What the service account can still do, because `<CONF>` has no sticky bit: rename or hide `local.env` or `ca/`.
The resolver then refuses (`UNSAFE`), or carries on as if you had supplied nothing (generated passwords,
discovered names). It never uses anything the account wrote, and never discloses a secret to it.

## Certificates

The manager uses two server pairs of its own, both issued by its CA (directly or through intermediate CAs), plus the
indexer's CA, and a client pair the indexer issued for it only when the configuration names one:

| File | Role | Comes from |
|------|------|------------|
| `certs/remoted.pem` | the agent listener (remoted's HTTPS, `authd`) | the manager's CA |
| `certs/apid.pem` | the Server API | the manager's CA |
| `certs/root-ca.pem` | the bundle agents and remoted trust; may hold rotation CAs | the manager's CA, written once |
| `certs/indexer-ca.pem` | what the indexer connector trusts | the indexer |
| `certs/indexer-connector.pem` | what the manager presents to the indexer, when configured | the indexer |

### The manager's CA

| `<CONF>/ca/` holds | `--install` | `--upgrade` and `--prestart` |
|--------------------|-------------|------------------------------|
| nothing, and `certs/` holds no pair and no `root-ca.pem` | mints a CA (RSA 2048, SHA-256, valid from one day before issuance to 3650 days after it, `CN=wazuh-manager-<node>`) and the marker | `MISSING …/ca/root-ca.pem: the manager's CA is missing; stage it there (and root-ca.key to issue certificates), or reinstall` |
| nothing, but pairs or `root-ca.pem` are already in `certs/` | `MISSING …/ca/root-ca.pem: stage the CA that issued the pairs` (never a second CA beside existing material) | the same `MISSING` line as the row above |
| `root-ca.pem` and `root-ca.key` | validated and used to issue what is missing | validated |
| `root-ca.pem` alone | validated; nothing can be issued here, the pairs must be staged | validated |
| `root-ca.key` alone | `INVALID …/ca/root-ca.key: no certificate beside it (root-ca.pem)` | same |

The CA must be a single self-signed certificate with `CA:TRUE`, on an RSA key of 2048 bits or more or an ECDSA key on
P-256, P-384 or P-521, inside its validity window, with an unencrypted key that matches it. Any other key (Ed25519,
Ed448, DSA, a shorter RSA key, another curve) is refused as `INVALID …/ca/root-ca.pem: an Ed25519 key; use RSA of 2048
bits or more, or ECDSA on P-256, P-384 or P-521`, and so is a pair, an intermediate or indexer material on one: the
certificate checks do not accept them. An intermediate CA is not accepted here: it belongs in the pair files, after
the leaf (see [Server pairs](#server-pairs)). Every writing mode publishes it in `export/ca.pem` when the copy there
is absent or differs, and `--install` writes `certs/root-ca.pem` only when that file is absent. An existing bundle
must contain the CA. Its bytes are never rewritten, so rotation CAs and the publication block `wazuh-manager-certs`
adds survive.

### Server pairs

A pair is issued at **installation only**, when it is absent and the CA has its key. The profile is RSA 2048,
SHA-256, valid from one day before issuance to 3650 days after it (`notBefore` is backdated a day, `notAfter` is not), `CA:FALSE`, `serverAuth`, `CN=<node>` and the pair's own SAN list. The
certificate file carries the leaf followed by the CA.

At every other moment a pair is only checked:

- it must parse, match its key, be inside its window, be `CA:FALSE`, carry `serverAuth` if it has an
  `extendedKeyUsage`, and have subject alternative names;
- `apid.pem` must chain to `ca/root-ca.pem`. When an intermediate CA issued the leaf, the file carries the leaf
  first and then the intermediates, in order; they are used to build the path and are never trusted on their own;
- `remoted.pem` must chain to a certificate of `certs/root-ca.pem` **on its own**: agents receive that file alone
  (`GET /cacerts`), so an intermediate CA that issued the remoted leaf goes in `certs/root-ca.pem`, where it is
  trusted as it is. The intermediates in `remoted.pem` are still sent in the handshake but do not count here;
- every CA on that path, the root included, must be valid now, `CA:TRUE`, allowed to sign certificates
  (`keyCertSign`, when it has a `keyUsage`) and, when it restricts its `extendedKeyUsage`, allowed `serverAuth`
  (`anyExtendedKeyUsage` alone is not enough, as for OpenSSL, which agents and the dashboard use). A pair signed only
  by an expired rotation CA kept in the bundle is refused, and so is one under a CA limited to `clientAuth`
  (`issuer CA: its extendedKeyUsage does not include serverAuth`).

A pair that does not chain is reported as `not issued by the manager's CA`, followed by the reason in brackets, for
example `(no path to it from the certificates in the file)` when an intermediate is missing from `apid.pem`, or
`(agents are handed /etc/wazuh-manager/certs/root-ca.pem alone: an intermediate CA that issued it belongs in that
file)` for remoted. remoted, `authd` and the
Server API send the whole file, so clients that trust the root verify the chain.

A broken pair, or half of one, is reported and never repaired or reissued. To replace a pair, put the new files in
place (`root:wazuh-manager 0640`); to have the resolver issue a new one, remove both files and run `--install`.

### Configured file names

The resolver checks the files the daemons are configured to serve, under whatever name the configuration gives:

| Options | Set in | Default | A relative value |
|---------|--------|---------|------------------|
| `remote.https.certificate`, `remote.https.key` (agent listener) | `/etc/wazuh-manager/wazuh-manager.conf` | `/etc/wazuh-manager/certs/remoted.pem`, `/etc/wazuh-manager/certs/remoted-key.pem` | resolves against `/var/wazuh-manager`, so it is outside `certs/` and refused |
| `auth.ssl_manager_cert`, `auth.ssl_manager_key` (enrollment) | `/etc/wazuh-manager/wazuh-manager.conf` | the agent listener's pair | same |
| `remote.https.ca_certificate` (the agents' bundle, `GET /cacerts`) | `/etc/wazuh-manager/wazuh-manager.conf` | `/etc/wazuh-manager/certs/root-ca.pem` | same |
| `https.cert`, `https.key` (Server API) | `/var/wazuh-manager/api/configuration/api.yaml` | `apid.pem`, `apid-key.pem` | resolves against `/etc/wazuh-manager/certs`, so a bare file name is the usual form |
| `indexer.ssl.certificate_authorities` (the indexer's CAs) | `/etc/wazuh-manager/wazuh-manager.conf` | none (an empty list); the generated configuration lists `/etc/wazuh-manager/certs/indexer-ca.pem` | resolves against `/var/wazuh-manager`, so it is refused |
| `indexer.ssl.certificate`, `indexer.ssl.key` (the client pair) | `/etc/wazuh-manager/wazuh-manager.conf` | none (no client pair), as in the generated configuration | same |

- **Only directly in `/etc/wazuh-manager/certs`.** The service account can edit both configuration files, so a name
  anywhere else, or one with a `.` or `..` component, is refused and never opened:
  `INVALID remote.https.certificate: /etc/ssl/listener.pem is outside /etc/wazuh-manager/certs, the only place the resolver checks (set in /etc/wazuh-manager/wazuh-manager.conf)`.
- **The same checks** as for the default names: owner and mode (`root:wazuh-manager 0640`) and content. authd's
  pair, like remoted's, must chain to the agents' bundle on its own.
- **Only the default names are issued.** A pair under another name is yours to stage; at `--prestart` an absent one is
  `MISSING /etc/wazuh-manager/certs/listener.pem: configured as remote.https.certificate in /etc/wazuh-manager/wazuh-manager.conf; stage the pair (the resolver issues only remoted.pem, remoted-key.pem, apid.pem, apid-key.pem)`.
  While authd keeps the default names, `remoted.pem` is still issued for it. A bundle under another name is
  never created either (`… stage the agents' CA bundle there`).
- **A turned-off listener** (`auth.disabled` set to `yes`, `https.enabled: false` in `api.yaml`, or `no` in any
  case, quoted or not, as the Server API reads it) has its pair's files neither judged nor reported missing by the
  resolver, but its configured names still obey the location rule above: a name outside `/etc/wazuh-manager/certs` is
  `INVALID` and refuses the start (error 22) even while that listener is off. `--install` still issues the default
  pairs whose names are configured. The configuration validator's file check is separate and does not look at
  `auth.disabled`: an `auth.ssl_manager_cert`, `ssl_manager_key` or `ssl_agent_ca` that names an absent file refuses
  `check` and the start (error 20, `(1244): Invalid configuration at '/auth/ssl_manager_cert': file not found: …`)
  while authd is off too.
- **Reading the configuration.** Every mode, `--check` included, reads `wazuh-manager.conf` through
  `wazuh-manager-conf --skip-file-checks dump` and parses `api.yaml`; an absent `api.yaml`, or an option it does
  not set, means the Server API's default. When either cannot be read (the reader fails, does not answer within 60
  seconds and is stopped, or prints something other than a JSON object), the default names are checked and the start
  is refused: `INVALID /etc/wazuh-manager/wazuh-manager.conf: cannot read the TLS paths (wazuh-manager-conf exited with 1); run wazuh-manager-conf validate`,
  `INVALID /var/wazuh-manager/api/configuration/api.yaml: not valid YAML (line 3)`. An `api.yaml` replaced by a
  symbolic link is `UNSAFE`.

For the indexer connection:

- **Only the default names are imported.** `indexer-ca.pem` is imported from the indexer's export only while
  `certificate_authorities` lists it, and the client pair only while `certificate` and `key` name
  `indexer-connector.pem` and `indexer-connector-key.pem` ([Indexer trust](#indexer-trust)). Any other listed or
  configured file is yours to stage: checked, never written, and at `--prestart` an absent one is
  `MISSING /etc/wazuh-manager/certs/manager-client.pem: configured as indexer.ssl.certificate in /etc/wazuh-manager/wazuh-manager.conf; stage a pair issued by the indexer's CA for this node (the resolver imports only indexer-connector.pem and indexer-connector-key.pem)`
  or `MISSING …: configured in indexer.ssl.certificate_authorities in …; stage the indexer's CA there`.
- **Every listed CA file counts.** The connector merges them, so the client pair may chain to any of them, and each
  must hold only CA certificates.
- **An empty CA list** makes the connector verify the indexer against the system's trust store: no CA file is
  wanted, and the client pair gets the leaf checks only (key, validity, not a CA, `clientAuth`), with no chain test.
- **No client pair** (`certificate` and `key` both empty, the default) means none is wanted or imported: the connector
  authenticates with the `wazuh-manager` user and the indexer password alone. Set both for an indexer that requires
  client certificates. One set without the other is refused, naming the empty one:
  `INVALID indexer.ssl.key: must be set together with indexer.ssl.certificate (set in /etc/wazuh-manager/wazuh-manager.conf)`,
  or `INVALID indexer.ssl.certificate: must be set together with indexer.ssl.key (…)` when only the key is set.
- A configuration with no `<ssl>` block takes the schema's defaults, an empty CA list and no client pair, so nothing
  is imported or required; the generated configuration always has the block.

### Subject alternative names

Each pair has its own list: `WAZUH_MANAGER_REMOTED_CERT_SANS` and `WAZUH_MANAGER_APID_CERT_SANS`. The Server API
list never inherits remoted's. A list holds comma-separated entries: `DNS:name`, `IP:address`, or a bare value
(an address when it has a colon or only digits and dots, a name otherwise). Zone ids, prefixes and wildcards are
refused, and an invalid list stops the issuance of both pairs before any is written. Every run judges a list that
is set, `--check` included, whether or not a pair is about to be issued: while an invalid one stays in the
environment or in `local.env`, every start is refused
(`INVALID WAZUH_MANAGER_REMOTED_CERT_SANS: … (set in /etc/wazuh-manager/local.env:<line>)`, `Invalid credentials`,
error 22), even though the pairs are already issued. `localhost`, `127.0.0.1` and `::1` are always appended.

When a list is unset, the names are discovered:

1. the node name, then the fully qualified name when it differs;
2. every global address of every interface, as `ip -o addr show scope global` lists them, whether or not the
   interface carries the default route, is virtual or is down: every IPv4 address, secondary ones included (private
   networks included, loopback and link-local left out), and the IPv6 addresses (deprecated or tentative ones left
   out), ordered by interface, IPv4 first;
3. the loopback names.

The addresses are read from the kernel over netlink; no tool is run. With no address found, or when the kernel
cannot be asked, the pairs name the node and loopback only, and the resolver warns which variable to set (with the
reason in the second case). An address you do not want in the certificates, such as a container bridge's, is left
out only by setting the list yourself.

### Indexer trust

The indexer CA, and a client pair configured under the default names `indexer-connector.pem` and
`indexer-connector-key.pem`, follow one rule, decided by a marker file in `certs/` (files under other
[configured names](#configured-file-names) are always staged):

| State in `certs/` | What happens |
|-------------------|--------------|
| absent | imported from `/etc/wazuh-indexer/export/` (`ca.pem`, and for a configured pair `manager-client.pem`, `manager-client-key.pem`) when the indexer on this host publishes them, the marker written first; otherwise `MISSING` |
| present with its marker (imported) | imported again when the indexer's files change; kept when they do not, or when the export is gone |
| present without a marker (staged by you) | validated, never replaced |
| one file of the pair only | `INVALID … half a pair` |

The CA file must hold CA certificates inside their validity window; an intermediate CA kept there is trusted as it
is. A configured client pair must chain to one of them, directly or through intermediate CAs that follow the leaf in
`indexer-connector.pem`. Every CA on the path must be valid now, allowed to sign and, when it restricts its
`extendedKeyUsage`, allowed `clientAuth`. The leaf must be inside its window, not be a CA, match its key, and carry
an `extendedKeyUsage` with `clientAuth`. A pair without it is refused.

With a client pair configured, the CA and the pair are taken from the export together or not at all: the pair that
will be in place must chain to the CA that will be in place. An export whose new CA comes with a pair that is
refused, or that does not issue the pair already in place, changes nothing, and is reported against the export:

```text
INVALID /etc/wazuh-indexer/export/manager-client.pem: its key does not match it
INVALID /etc/wazuh-indexer/export/ca.pem: does not issue the staged /etc/wazuh-manager/certs/indexer-connector.pem; nothing was imported
```

`--check` reports the same refusal, so a `restart` is refused before anything is stopped and the manager keeps
running on the material in place. When no pair is in place at all, the CA is imported alone and the pair stays `MISSING`.

A CA or client pair that only the clock refuses (expired, not valid yet, including a pair that expired before its CA
was renewed with the same key) is a `WARNING`, never a refusal: in place, it is kept; in the export, it is imported
only when nothing usable is in place (a first import, or material that is itself refused), never over a pair valid
now. An export with a new CA is a rotation and is judged as a set: while the CA and client pair in place are valid now
and the export's new CA and pair are refused only by the clock, none of the three files is replaced; each refused
export file gets a `WARNING` (`… not imported over the indexer CA and client pair in place, which are valid now`), and
the rotation happens at the first start after the new set is valid. A node that boots with its clock behind therefore
starts, and its indexer connection works once the clock is right. The connector still validates TLS itself, so such
material is not used until it is valid.

Every writing run then names a configured client pair in place, as it names the server pairs: its subject and its
subject alternative names, `none` when it has none (a client certificate need not have any; `-q` drops the line):

```text
resolve-credentials: /etc/wazuh-manager/certs/indexer-connector.pem: DN CN=wazuh-manager,OU=Wazuh,O=Wazuh; SANs none
```

An export that holds any file root may not trust is refused as a whole: nothing is imported from it in that run.
An import interrupted halfway, with the marker written but not every file, is recognised: `--check` lets the start
through, and the `--prestart` that follows finishes it.

`<indexer><ssl><certificate_authorities><ca>` in the generated configuration names
`/etc/wazuh-manager/certs/indexer-ca.pem` and sets no client pair.

### Using certificates issued elsewhere

To run the manager on your own PKI, stage the CA in `<CONF>/ca/`, the server pairs and the bundle in
`<CONF>/certs/`, and for an indexer on another host its CA and the indexer password (plus the client pair it
issued for this node, when the configuration names one). The CA and `local.env` can be staged before installing,
in a `root:root` `/etc/wazuh-manager` you create; the files of `certs/` need the `wazuh-manager` group, so they are
staged after installing, before the first start, or before installing a DEB or RPM package, which re-owns them. The
procedure, with the commands, is in
[Using certificates issued elsewhere](installation.md#using-certificates-issued-elsewhere). Staged files carry
no marker, so the resolver validates them at every start and never replaces them.

## Cluster deployments

Every node resolves credentials for itself. The cluster synchronizes `client.keys`, `authd.pass`,
`enrollment_tokens.json`, `shared/` and `var/multigroups/`, and none of `ca/`, `export/`, `local.env` or `certs/`.

- **Stage the same CA on every node before installing**, in `<CONF>/ca/` (`root-ca.pem` `0644` and, where pairs
  are issued, `root-ca.key` `0400`, both `root:root`, in a `root:root` `0700` directory). Create
  `/etc/wazuh-manager` first (`sudo install -d -m 0770 -o root -g root /etc/wazuh-manager`): the package sets its
  group and leaves `ca/` as staged. A node that mints its own CA trusts only itself, and an agent that reaches another node will
  not trust what it presents. Each node presents its own listener pair, which must name the addresses agents use
  to reach that node (behind a load balancer, the balancer's name as well).
- **Back up each node's credentials with it.** The cluster does not restore them: a worker's backup must carry
  `ca/`, `export/`, `local.env` and `certs/` together, since the start checks the pairs against that CA. See the
  [worker node backup](../backup-restore.md#worker-node-backup).
- **Only a node configured as master seeds `rbac.db`**, and every node is one until you edit its `<cluster>`
  block: a fresh install generates the configuration with `node_type` `master`, so a worker seeds `rbac.db` and
  publishes `export/credentials.env` at install, like the master. Once the node is configured as a worker, the
  resolver seeds and publishes nothing more, and the Server API does not run there: the worker's `rbac.db` and
  `export/credentials.env` authenticate nothing while it stays a worker. Read the passwords on the master. The role
  is read with every other setting (`wazuh-manager-conf --skip-file-checks dump`); when the configuration cannot be
  read, nothing is seeded and the start refuses (`INVALID /etc/wazuh-manager/wazuh-manager.conf: cannot read the TLS paths (…)`).
- **`rbac.db` is not replicated**, and an existing one is never touched. A node promoted to master serves its own
  database: the one it seeded at install, or one seeded at its first start as master when it holds none. Supply
  the same `WAZUH_MANAGER_API_PASSWORD` and `WAZUH_MANAGER_WUI_PASSWORD` in every node's `local.env` **before
  installing it**, so a promoted node comes up with the passwords you already know. A password changed later with
  `rbac_control change-password` reaches only the master's database.

`rbac_control change-password` changes the current master's database; see
[Server API authentication](../modules/server-api/authentication.md).

## Container images

An image built by installing the package carries what its `postinst` resolved: a seeded `rbac.db`, a minted CA
**with its private key**, and issued pairs. Every container started from it would share them. Clear them at the
end of the build, and resolve each container's own before its first start:

```dockerfile
# end of the Dockerfile: ship an image with no credentials of its own
RUN /var/wazuh-manager/bin/wazuh-manager-resolve-credentials --clear
```

```bash
# entrypoint, before the first start; a restarted container that already resolved changes nothing
/var/wazuh-manager/bin/wazuh-manager-resolve-credentials --install
```

`--clear` refuses while any manager daemon runs: a pid file in `var/run` that names a live process blocks it.
It removes:

- the two server pairs and `certs/root-ca.pem`;
- the indexer files that carry an import marker, and their markers;
- the CA in `ca/`, only when its mint marker is there;
- the contents of `export/`;
- `rbac.db` (and a leftover `rbac.db.tmp`);
- the keystore's contents.

It keeps a CA you staged, indexer files you staged and `local.env`, and says
so for each:

```text
resolve-credentials: kept /etc/wazuh-manager/certs/indexer-ca.pem: staged, no import marker
resolve-credentials: removed /etc/wazuh-manager/ca/root-ca.key
resolve-credentials: removed /var/wazuh-manager/api/configuration/security/rbac.db
resolve-credentials: every Server API user, role and policy it held is gone, not only the default users
resolve-credentials: kept /etc/wazuh-manager/local.env
resolve-credentials: cleared; the next --install resolves from nothing
```

> [!WARNING]
> `rbac.db` holds **every** Server API user, role, policy and rule, not only the two default users. Nothing is
> removed when any entry is unsafe, and a removal that fails makes the run exit `1` without the `cleared` line:
> check the exit status in a `Dockerfile`. The Server API's token signing keys
> (`api/configuration/security/private_key.pem`, `public_key.pem`) are not credentials the resolver made and stay.

## Upgrades and removal

An upgrade (`--upgrade`) never reseeds an existing `rbac.db`, never replaces a stored indexer password with one
from the environment or `local.env`, and never mints a CA or issues a pair. It completes what this host never had and imports the indexer's files when they
changed. A pair you replaced with your own PKI's survives every upgrade.

| Command | `/etc/wazuh-manager` |
|---------|----------------------|
| `apt remove wazuh-manager` | kept, every file renamed to `<name>.save`: `ca/root-ca.key` and `local.env` included |
| `apt purge wazuh-manager` | removed, with the service account |
| `rpm -e wazuh-manager` / `dnf remove` | kept as `*.save`, owned by `root:root` |

The resolver never reads a `*.save` file. A reinstall after `apt remove` finds no `certs/remoted.pem` and resolves
as an install. Delete the `.save` copies of the CA key and of `local.env` when you no longer need them. What each
command removes from both directories is in [Uninstall](../uninstall.md).

## Rotation

To change a Server API password on a running deployment:

```bash
sudo /var/wazuh-manager/bin/rbac_control change-password
```

Neither `rbac_control` nor the Server API (`PUT /security/users/{user_id}`) updates `<CONF>/export/credentials.env`,
so the value there is stale after a change: `rbac.db` is the only authority once it is seeded.

The indexer password follows a co-located indexer: when `WAZUH_INDEXER_MANAGER_PASSWORD` is taken from
`/etc/wazuh-indexer/export/credentials.env` (neither the environment nor `local.env` sets it) and differs from the
one in the keystore — the indexer was reinstalled, or published a new password — every writing run (`--prestart`
on each start, `--install`, `--upgrade`) replaces the stored one and prints `replaced the indexer password in the
keystore with the one from …`. A value from the environment or `local.env` only fills an empty keystore and is
looked up before the export; to rotate from there, write it yourself with the manager stopped:

```bash
printf '%s' '<new password>' | sudo /var/wazuh-manager/bin/wazuh-manager-keystore -f indexer -k password
```

Each daemon reads the keystore once, so restart the manager after either change.
Rotating the manager's CA means staging the new one in `ca/`, adding it to `certs/root-ca.pem` for the agents,
and reissuing the server pairs (`remoted.pem` and `apid.pem`) from it on every node — the start checks
refuse an `apid.pem` that does not chain to `ca/`. The order and every step are in the
[CA rotation runbook](../modules/remoted/ca-rotation.md#the-managers-own-ca-and-the-server-api-pair); the
next start publishes the new CA in `export/ca.pem`.
