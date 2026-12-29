# keystore — the manager's secret store (library and CLI)

Manager-only C++20 static library (`keystore`) and its command-line tool (`wazuh-manager-keystore`). The
library stores and returns string values, encrypted, in a RocksDB database at `queue/keystore`, grouped in
column families. Today it holds one thing: the account the manager uses against the Wazuh Indexer (`indexer` /
`username`, `password`).

Two layers document it:

- this README: the library's interface, why it is built this way, and what a consumer must obey;
- the operator page [docs/ref/modules/keystore/README.md](../../../docs/ref/modules/keystore/README.md): the
  storage layout and its modes, the CLI's flags, messages and exit codes, what happens under concurrent access,
  and who writes the entries. It is the single copy of those facts.

What it is not: it is not the socket server (that is the modulesd module
[keystore_server](../../wazuh_modules/keystore_server/README.md), which only translates requests into calls of
this library), it does not decide which credentials exist (the
[credential resolver](../../init/credentials/README.md) does, through the CLI), and it offers no key
management: there is no master key, no rotation, no listing and no delete.

## Consumers

| Consumer | How | For |
|---|---|---|
| modulesd's indexer runtime | links the archive into `libwm_indexer_runtime.so`; `Keystore::get()` in [wmIndexerRuntime.cpp](../../wazuh_modules/indexer_runtime/src/wmIndexerRuntime.cpp) | the Indexer user and password of the [indexer_client](../indexer_client/README.md) the modulesd modules share |
| the engine's [wiconnector](../../engine/source/wiconnector/README.md) | links `keystore_core` (the archive without its own log sink); `Keystore::get()` in [engineConfigSource.cpp](../../engine/source/wiconnector/src/engineConfigSource.cpp) | the Indexer user and password of the engine's indexer client |
| [keystore_server](../../wazuh_modules/keystore_server/README.md) | links the archive into `libkeystore_server.so` | `GET`/`PUT`/`DELETE` requests of the Python framework |
| `wazuh-manager-keystore` | [src/main.cpp](src/main.cpp), built from this directory | the operator and the credential resolver, which runs it with `-g` to ask whether a key is set and without it to store one |
| `wazuh-keystore-testtool` | [testtool/](testtool/), not installed | the QA suite's reader |

The archive is not installed; only the CLI is (`bin/wazuh-manager-keystore`).

## Public interface

One header, [include/keyStore.hpp](include/keyStore.hpp):

| Symbol | Contract |
|---|---|
| `Keystore::put(columnFamily, key, value, lockWait)` | Encrypts `value` and stores it, creating the column family when it does not exist and stamping the family's format version first |
| `Keystore::get(columnFamily, key, value, lockWait)` | Decrypts the stored value into `value`. A key or a family that does not exist leaves `value` as it was and is not an error |
| `Keystore::get(columnFamily, key)` | Same, returning the value (empty when not set), with the default wait |
| `Keystore::DEFAULT_LOCK_WAIT` (5 s), `Keystore::CLI_LOCK_WAIT` (30 s) | How long an operation waits for the database lock |
| `KeystoreLockTimeout` | Thrown when the lock was held for the whole wait: nothing was read or written |

`put()` and `get()` throw `std::invalid_argument` for the key `version`. Any other failure (an open error that
is not a lock, a decryption failure) is a `std::exception` from the RocksDB wrapper or the cipher helper. All
methods are static; the class has no state.

## Requirements

### Functional

| # | Requirement | Where |
|---|---|---|
| RF-1 | Store and return a value by column family and key | [src/keyStore.cpp](src/keyStore.cpp) |
| RF-2 | Every value is encrypted with AES-256-CBC under a key and an IV generated for that value and stored with the ciphertext | `EVPHelper` in [evpHelper.hpp](../utils/evpHelper.hpp) |
| RF-3 | Every `put()` stamps the format version (`2`) in the target family under the key `version`, in clear, when it is absent or different | `upgrade()` |
| RF-4 | The key `version` is reserved: `get()` and `put()` refuse it before the database is opened | `refuseReservedKey()` |
| RF-5 | A read never creates a column family | `Keystore::get()` |
| RF-6 | An operation that finds the database locked waits up to the caller's `lockWait`, retrying the open with a jittered backoff, then throws `KeystoreLockTimeout` | `openKeystore()`; `openRetryingWhileLocked()` in [rocksDBWrapper.hpp](../utils/rocksDBWrapper.hpp) |
| RF-7 | A database that reports corruption on open is repaired; no other open error triggers a repair | `repairIfCorrupt` in [rocksDBWrapper.hpp](../utils/rocksDBWrapper.hpp) |
| RF-8 | CLI: store a value given inline (`-v`), from the first line of a file (`-vp`) or from the first line of standard input; print one with `-g`, exiting 1 without output when it is absent or empty | [src/main.cpp](src/main.cpp), [src/argsParser.hpp](src/argsParser.hpp) |
| RF-9 | CLI: run as root, it switches to the `wazuh-manager` user and group before opening the database, verifies the switch, and sets umask 0007; the value file is read before the switch | `dropPrivilegesIfAvailable()` |

### Non-functional

| # | Requirement | Where |
|---|---|---|
| RNF-1 | Manager only: registered in the `if(NOT IS_AGENT)` branch of [src/CMakeLists.txt](../../CMakeLists.txt). `STATIC`, compiled `-fPIC` so that shared libraries can embed it; `rocksdb` and `wazuhext` are private dependencies | [CMakeLists.txt](CMakeLists.txt) |
| RNF-2 | No handle outlives an operation: each `get()` and `put()` opens the database and closes it on return | `openKeystore()` |
| RNF-3 | The CLI is not built in a `UNIT_TEST` tree; the test tool always is | [CMakeLists.txt](CMakeLists.txt) |

## Consumer contract

1. **The database path is relative: `queue/keystore`.** The calling process's working directory must be the
   manager home. The CLI changes to it itself (`WAZUH_MANAGER_HOME`, or the directory above the executable's
   `bin/`); a daemon relies on its own start-up `chdir`.
2. **Absent and empty are the same answer.** `get()` returns an empty value for both, and nothing deletes a
   key: the server's `DELETE` and any "unset" are a `put()` of an empty value. A caller must read empty as
   "not set".
3. **Every call can block for its `lockWait`, and can throw.** RocksDB allows one open handle per database,
   and the store is shared by modulesd, the engine and the CLI, so two operations at the same moment contend,
   threads of one process included. A caller on a thread that must not block calls it elsewhere. A
   `KeystoreLockTimeout` changed nothing and the operation can be run again.
4. **A daemon keeps the default wait; only the CLI uses `CLI_LOCK_WAIT`.** A daemon is answering a caller that
   retries; the CLI runs once.
5. **Do not open `queue/keystore` any other way, and never keep a handle.** A long-lived handle holds the
   database's `LOCK` file and locks every other process out, the CLI the resolver runs before each start
   included.
6. **The caller needs write access to the store.** The directory is `wazuh-manager:wazuh-manager` 0750 and
   even a `get()` opens the database read-write; the CLI switches to that user before it opens it.
7. **The archive defines `Log::GLOBAL_LOG_FUNCTION`.** A binary or shared library that embeds it gets its
   per-object log sink from here and must not define the symbol a second time (see the note at the top of
   [keystoreServer.cpp](../../wazuh_modules/keystore_server/src/keystoreServer.cpp)).
8. **`version` is not a usable key name**, in any column family.

## Design decisions

The first two are recorded with their operational consequences in the operator page's
[Design decisions](../../../docs/ref/modules/keystore/README.md#design-decisions) table; they are listed here
so that the numbering is complete.

| # | Decision | Reason given in the code |
|---|---|---|
| D1 | One database handle per operation, never a long-lived one | A handle holds RocksDB's `LOCK` file for as long as it lives, and the keystore is shared by modulesd, the engine and the CLI |
| D2 | Lock contention is waited out with a jittered backoff, and the CLI waits longer than a daemon | Without jitter every opener that lost the same race wakes on the same schedule and collides again. Daemons are serving requests whose callers retry; the CLI runs once, and a burst of daemon reads should delay it, not fail it |
| D3 | A lock timeout is its own exception, and the CLI prints its own message for it | The RocksDB message names files, not the remedy; nothing was changed, so running the command again is always safe |
| D4 | Only `Status::Corruption` is repaired | Repairing a live database is unsafe, and the repair would need the same lock a contended open is waiting for |
| D5 | The `version` row is refused by name | It shares the family with the secrets but is stored in clear: a read of it would fail to decrypt, and a write to it would be overwritten by the next stamp |
| D6 | `get()` does not create a missing column family | It would let any reader add families that are never removed |
| D7 | No migration of older data; the version stamp is kept | A manager is not upgraded in place across the 4.x to 5.x boundary, so no earlier keystore reaches this code. The stamp stays so that a future format change can key off it |
| D8 | The CLI can read a value back (`-g`), and an unset key is a silent exit 1 | Reading back is what gives a caller a definite answer to "is this credential already in our own store?", which the credential resolver needs; inferring it from anything else makes every restart a guess. "Not set" is an answer, not an error, and a non-zero exit lets a shell test it directly |
| D9 | The CLI skips the privilege switch when the `wazuh-manager` account does not exist | Standalone build-tree QA environments do not install the runtime accounts |
| D10 | The CLI checks for unknown options before it looks for `-f` and `-k` | A mistyped flag is then named, instead of being reported as a missing `-f` or `-k` or silently ignored next to them |

## Layout

| File | Responsibility |
|---|---|
| [include/keyStore.hpp](include/keyStore.hpp) | The public contract |
| [src/keyStore.cpp](src/keyStore.cpp) | Open per operation, version stamp, reserved key, encryption around the RocksDB wrapper |
| [src/main.cpp](src/main.cpp), [src/argsParser.hpp](src/argsParser.hpp) | The CLI: arguments, value sources, privilege switch, `-g` |
| [testtool/](testtool/) | `wazuh-keystore-testtool`: a `get`/`put` through the library with the daemon's wait |
| [../utils/rocksDBWrapper.hpp](../utils/rocksDBWrapper.hpp), [../utils/evpHelper.hpp](../utils/evpHelper.hpp) | The database wrapper (lock retry, repair) and the cipher, shared with other modules |

The database is opened with the write-ahead log off, repair on corruption on, and a 16 MiB read cache
(`openKeystore()`).

## Tests

| Suite | What it is | CI lane |
|---|---|---|
| `keystore_ctests` ([tests/component/](tests/component/)) | GoogleTest against a real database in the working directory: round trip and version stamp, the reserved key, a read not creating a family, waiting for another handle instead of repairing, concurrent access, a lock held past the wait reported as busy with nothing changed, the caller's wait honoured, the CLI's wait longer than the daemons' | [5_testcomponent_keystore.yml](../../../.github/workflows/5_testcomponent_keystore.yml): a plain leg (named `valgrind`, which it does not run) and an ASAN leg, no skipped test allowed |
| [qa/test_keystore.py](qa/test_keystore.py) | pytest running the built `wazuh-manager-keystore` and `wazuh-keystore-testtool` from `src/`: every way of supplying a value, with passwords of awkward characters, and `-g` on a set and an unset key | [5_testintegration_keystore.yml](../../../.github/workflows/5_testintegration_keystore.yml), which fails if any case is skipped |

There is no separate unit suite: the component suite is the library's gate, and it is not coverage-gated. A
change here also runs the indexer client lanes and the keystore server lane, which link the archive.

From `src/`, in a tree configured with `UNIT_TEST=ON`:

```bash
cmake --build build -j --target keystore_ctests
ctest --test-dir build -L keystore_ctests
```

## Known limitations

- The encryption key of each value is stored next to its ciphertext (RF-2): it keeps values from being read
  as plain text in the files, and the directory's ownership and mode are what protect them.
- No delete and no enumeration: a key can only be overwritten, with an empty value to unset it, and a column
  family, once created, stays.
- The CLI stores one line: a value read from a file or from standard input ends at the first newline.
- Each open of the database writes new RocksDB metadata files, so the file numbers under `queue/keystore`
  grow with use; the operator page explains why they are not an operation counter.
