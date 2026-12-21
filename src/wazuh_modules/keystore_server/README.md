# keystore_server — the keystore over a Unix socket

Manager-only modulesd module (`libkeystore_server.so`) that serves the
[keystore library](../../shared_modules/keystore/README.md) on `queue/sockets/keystore.sock` to callers that
cannot link C++. It holds no storage and no cryptography: every request becomes one `Keystore::get()` or
`Keystore::put()`. Its one production client is the Python framework's `KeystoreClient`
([credential_manager.py](../../../framework/wazuh/core/indexer/credential_manager.py)), which fetches the
Indexer account for every Indexer client the framework builds.

Two layers document it:

- this README: the wiring into modulesd, the wire contract and why the module is shaped this way;
- the operator page, section
  [`keystore_server`](../../../docs/ref/modules/keystore/README.md#keystore_server) of the keystore reference:
  loading, the socket and its mode, the protocol as an operator sees it, and the behaviour under
  [concurrent access](../../../docs/ref/modules/keystore/README.md#concurrent-access).

What it is not: it is not a `uds_http_server` consumer (the socket speaks the size-prefixed framing of
[socketServer.hpp](../../shared_modules/utils/socketServer.hpp), not HTTP), it has no configuration section and
no internal option, and the C++ consumers of the keystore do not go through it: the indexer connector and the
`wazuh-manager-keystore` CLI call the library directly.

## The three pieces

| Piece | File | Role |
|---|---|---|
| Shim | [wm_keystore_server.c](../src/wm_keystore_server.c), [wm_keystore_server.h](../src/wm_keystore_server.h) | The `wm_context` compiled into modulesd. Its start routine resolves the library with `so_get_module_handle("keystore_server")`, looks up both entry points and calls `keystore_server_start(mtLoggingFunctionsWrapper, NULL)` |
| C ABI | [include/keystore_server.h](include/keystore_server.h) | `keystore_server_start()`, `keystore_server_stop()` and their function-pointer typedefs, which the shim uses for the `dlsym` results |
| Implementation | [src/keystoreServer.cpp](src/keystoreServer.cpp) | The socket server and the request handler |

Registration: `wm_config()` in [wmodules.c](../src/wmodules.c) adds the module unconditionally, the server
branch of [wazuh_modules/CMakeLists.txt](../CMakeLists.txt) adds this directory and lists `keystore_server` in
the link line of `wazuh_modulesd_lib`, and the installer copies `build/lib/libkeystore_server.so` to `lib/`
when it exists.

## C ABI

| Function | Contract |
|---|---|
| `int keystore_server_start(full_log_fnc_t callbackLog, const char* socketPath)` | Assigns the log callback, binds the socket and starts serving on the server's own thread; returns at once. `socketPath` `NULL` means the production default `queue/sockets/keystore.sock`, relative to the working directory; a non-NULL path exists for tests. Returns 0 on success and when the server is already running (one warning), -1 when the socket cannot be bound |
| `void keystore_server_stop(void)` | Destroys the server, which stops its loop and closes the socket. Does nothing when the server is not running. The module can be started again afterwards |

Both functions serialise on one mutex. A bind failure is caught inside `keystore_server_start()` and reported
as -1 with one error line.

## Wire contract

A request and its answer are each one frame of the `SizeHeaderProtocol`: a 4-byte length in host byte order,
then that many bytes. A frame larger than 16 MiB is refused by the socket layer and the client is dropped.

| Request body | Action | Answer |
|---|---|---|
| `GET\|<columnFamily>\|<key>` | `Keystore::get()` | `{"status":"ok","operation":"get","columnFamily":…,"key":…,"value":…}`; `value` is empty when the key is not set |
| `PUT\|<columnFamily>\|<key>\|<value>` | `Keystore::put()` | `{"status":"ok","operation":"put","columnFamily":…,"key":…}` |
| `DELETE\|<columnFamily>\|<key>` | `Keystore::put()` of an empty value | `{"status":"ok","operation":"delete","columnFamily":…,"key":…}` |
| any other operation | none | `{"status":"error","message":"Unknown operation"}` |
| fewer than two `\|`, an empty frame included | none | `{"status":"error","message":"Invalid query format"}` |
| the library threw (the reserved key `version`, a lock held for the whole wait, an open or cipher error) | none completed | `{"status":"error","message":<the exception text>}` |

How the handler splits a request, which the grammar above does not say:

- the fields are cut at the first three `|`. Everything after the third belongs to the value, so a value may
  contain `|`; a column family or a key cannot;
- a `GET` or a `DELETE` ignores whatever follows a third `|`;
- a `PUT` without a third `|` stores an empty value, which is what `DELETE` does.

## Requirements

### Functional

| # | Requirement | Where |
|---|---|---|
| RF-1 | Serve `GET`, `PUT` and `DELETE` on the keystore with the wire contract above, byte for byte as `KeystoreClient` builds and parses it | `handleRequest()` |
| RF-2 | A `GET` of a key that is absent or empty answers an empty `value`, never a substitute | `handleRequest()` |
| RF-3 | Every failure is an answer: an unknown operation, a malformed or empty frame and any exception from the library produce `{"status":"error",…}` and leave the connection usable | `handleRequest()` |
| RF-4 | A second start while running is tolerated and keeps serving; a stop is idempotent; a stopped module starts again | `keystore_server_start()`, `keystore_server_stop()` |
| RF-5 | An existing socket file is removed before binding, and the bound socket is mode 0660 | `listen()` in [socketServer.hpp](../../shared_modules/utils/socketServer.hpp), [socketWrapper.hpp](../../shared_modules/utils/socketWrapper.hpp) |
| RF-6 | Always loaded on a manager: no configuration section enables or disables it, and a missing library, a missing `keystore_server_start` symbol or an unbindable socket ends `wazuh-manager-modulesd` | [wmodules.c](../src/wmodules.c), [wm_keystore_server.c](../src/wm_keystore_server.c) |
| RF-7 | `getconfig` lists the module as an empty object; nothing of the keystore is ever dumped | `wm_keystore_server_dump()` |

### Non-functional

| # | Requirement | Where |
|---|---|---|
| RNF-1 | Manager only, `SHARED`, built into `build/lib` so that modulesd's `$ORIGIN/../lib` resolves it; the keystore archive is linked privately and brings its own RocksDB dependency | [CMakeLists.txt](CMakeLists.txt) |
| RNF-2 | One thread: the socket server's epoll loop accepts, reads and runs the handler inline | [socketServer.hpp](../../shared_modules/utils/socketServer.hpp) |
| RNF-3 | Unauthenticated: the socket's mode and the mode of `queue/sockets/` are the access control | [socketWrapper.hpp](../../shared_modules/utils/socketWrapper.hpp) |
| RNF-4 | The log tag is `wazuh-manager-modulesd:keystore-server`, in the implementation and in the shim | `KEYSTORE_SERVER_LOGTAG`, `WM_KEYSTORE_SERVER_LOGTAG` |

## Design decisions

| # | Decision | Reason given in the code |
|---|---|---|
| D1 | The socket has a module of its own | It used to be hosted by the legacy inventory sync module, although the keystore has nothing to do with inventory synchronization and its one production consumer is the Python framework. A minimal module of its own is what let that module retire without taking the API's Indexer access down with it |
| D2 | A socket that cannot be bound is fatal for modulesd | An API that silently lost its Indexer credentials is worse than a manager that refuses to run |
| D3 | The pipe protocol was moved unchanged | It is a live contract with `KeystoreClient`; the unit suite pins it byte for byte |
| D4 | The one change to the protocol: a `GET` of an unset key answers an empty value | Answering a known credential for a key nobody set made "not set" and "set to that value" indistinguishable, which is the question the credential resolver has to answer |
| D5 | No configuration, and a fixed socket path | `KeystoreClient` hardcodes the path, so there is nothing to configure; the `socketPath` argument exists for tests |
| D6 | The module does not define `Log::GLOBAL_LOG_FUNCTION` | The statically linked keystore library already defines it, and the module logs through that same symbol |
| D7 | `start` does not block, and the shim's routine returns | The socket server owns its thread; teardown goes through the module's `stop` callback |

## Consumer contract

For a client of the socket, and for anyone changing the module:

1. **The wire format moves with its client.** A change to the grammar or to an answer's fields moves
   [credential_manager.py](../../../framework/wazuh/core/indexer/credential_manager.py) and the protocol test
   together; the socket path is also spelled in [common.py](../../../framework/wazuh/core/common.py)
   (`KEY_STORE_SOCKET`).
2. **Requests are served one at a time.** The handler runs on the only I/O thread and each `Keystore` call
   opens the database, waiting up to 5 s (`Keystore::DEFAULT_LOCK_WAIT`) when another process holds its lock.
   While one request waits, every other client waits behind it. A client retries an error answer: a lock
   timeout changed nothing.
3. **Empty means not set.** `DELETE` writes an empty value; nothing removes a key.
4. **modulesd's working directory must be the manager home.** The socket path and the keystore path are both
   relative.
5. **Nothing here may log or dump a value.** The handler logs no request, and the `dump` callback returns an
   empty object.

## Tests

| Suite | What it is | CI lane |
|---|---|---|
| `keystore_server_utest` ([test/unit/keystoreServerProtocol_test.cpp](test/unit/keystoreServerProtocol_test.cpp)) | GoogleTest through the real C ABI and a real socket, with a framed client: a `PUT` then `GET` round trip, a missing key answering an empty value, `DELETE` reading back empty, an unknown operation, a malformed query, an empty frame, stop being idempotent and the module restarting, a double start | [5_testunit_keystoreserver.yml](../../../.github/workflows/5_testunit_keystoreserver.yml): a coverage job (threshold 0) and an ASAN job, no skipped test allowed |

The shim has no suite of its own. The framework's
[test_credential_manager.py](../../../framework/wazuh/core/indexer/tests/test_credential_manager.py) tests
`KeystoreClient` against a mocked socket, so each end of the wire contract is unit-tested against its own
stand-in; the two meet only on an installed manager.

From `src/`, in a tree configured with `UNIT_TEST=ON`:

```bash
cmake --build build -j --target keystore_server_utest
ctest --test-dir build -L keystore_server_utest
```

## Known limitations

- One thread serves everything (consumer contract 2); there is no worker pool and no per-request timeout
  other than the keystore's lock wait.
- No idle timeout: a client that sends part of a frame and goes quiet keeps its connection.
- The listen backlog is the system's `SOMAXCONN`; a burst beyond it fails at `connect`.
- The protocol cannot carry a `|` in a column family or a key, and cannot tell an absent key from an empty
  one.
- Any process that can open the socket can read and overwrite every keystore entry.
