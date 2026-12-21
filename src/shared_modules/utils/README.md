# utils — shared header-only helpers

A directory of C++ headers that every C++ component of the tree includes directly: string, time and
hash helpers, RocksDB and SQLite wrappers, socket and dispatcher templates, the C++ logging bridge and
the two closed JWT profiles of the agent-facing channel. It is **not a library**: there is no `utils`
target to link, nothing is compiled here but a code-generation tool, a test binary and a benchmark, and
a header reaches a consumer only through the include path.

What it deliberately is not: a place for code with its own state, sources or build options. A helper
that needs a `.cpp`, a configuration or a CMake target belongs in its own `shared_modules/<name>/`
directory (as `uds_http_server`, `manager_config` and `metrics` are).

Operator documentation exists only for the FlatBuffers schema compiled here:
[FlatBuffers](../../../docs/ref/modules/utils/flatbuffers/README.md). The JWT profiles are documented
with the components that speak them (remoted, authd and the agent).

## Who uses it

`src/CMakeLists.txt` puts the directory on the include path of the whole tree
(`include_directories(${SRC_FOLDER}/shared_modules/utils)`) and registers it with
`add_subdirectory(shared_modules/utils)` outside both the `if(IS_AGENT)` and the `if(NOT IS_AGENT)`
branch, so it is configured for **every target**: manager, agent and Windows agent. A component
configured on its own adds the same include directory itself (for example `src/wazuh_db/CMakeLists.txt`).

What `CMakeLists.txt` builds depends on the target:

| Target | Built from this directory |
|---|---|
| `manager` | `flatbuffers/` — the `flatbuffer_tool` executable and the `compile_schemas_input` target that turns `flatbuffers/schemas/inventorySync.fbs` into generated headers |
| `manager` with `UNIT_TEST` | also `tests/` (`utils_utest`) and `benchmark/` (`utils_benchmark_test`; skipped under the clang static analyzer) |
| `agent`, `winagent` | nothing: the headers are only included by the agent's own components |

Because a header is compiled into whoever includes it, the consumers of one header are found with
`git grep`, not with CMake. The families below name the main ones.

## Requirements

### Functional

| # | Requirement | Where |
|---|---|---|
| RF-1 | Provide the C++ logging entry points (`logInfo`/`logWarn`/`logDebug1`/`logDebug2`/`logError`, the `LogFn` object and the `LOGFN_*` macros) that forward to one callback per binary or shared object, installed with `Log::assignLogFunction()` | `loggerHelper.h` |
| RF-2 | Cap the nesting of JSON text received from outside the process on the raw bytes, before any DOM is built (`Utils::exceedsJsonNestingDepth()`, 256 levels) | `jsonNestingLimit.hpp` |
| RF-3 | Render peer-supplied text safe for one log line: control bytes escaped, cut at 512 bytes on a UTF-8 boundary, original size appended | `printableForLog.hpp` |
| RF-4 | Report the processors available to the process, honouring the CPU affinity mask and the cgroup v2/v1 CPU quota on Linux (`cpp_get_nproc()`) | `proc.hpp` |
| RF-5 | Name the manager's configuration directory once for C++ (`Utils::MANAGER_CONF_DIR`) and let a literal default path be pinned to it at compile time (`Utils::isInManagerConfDir()`) | `managerConfDir.hpp` |
| RF-6 | Find the operating system's CA bundle for a TLS client that was given no certificate authority (`Utils::systemCaBundle()`), returning an empty string when none exists | `systemCaBundle.hpp` |
| RF-7 | Sign and verify the two closed bearer profiles, `wazuh-agent+jwt` and `wazuh-enroll+jwt` (HS256, exact header and claim sets, fixed lifetime, bounded token size), and derive the enrollment keys with HKDF-SHA256 | `jwt/` |
| RF-8 | Wrap RocksDB behind RAII types: a database wrapper with column families and transactions, persistent queues, and an open that retries with jittered backoff while another handle holds the lock, failing with the distinct `RocksDBLockTimeout` | `rocksDBWrapper.hpp`, `rocksDBQueue.hpp`, `rocksDBQueueCF.hpp` |
| RF-9 | Wrap SQLite connections and statements behind RAII types that throw on error | `sqlite3Wrapper.hpp`, `sqliteWrapperTemp.h` |
| RF-10 | Provide Unix-socket client and server templates over three framings (`AppendHeaderProtocol`, `SizeHeaderProtocol`, `NoHeaderProtocol`) and a client of `wazuh-manager-db`'s framed socket | `socketWrapper.hpp`, `socketClient.hpp`, `socketServer.hpp`, `socketDBWrapper.hpp` |
| RF-11 | Compile `inventorySync.fbs` into `inventorySync_generated.h` and `inventorySync_schema.h` (the schema text as a C++ string) | `flatbuffers/schemas/CMakeLists.txt` |

### Non-functional

| # | Requirement | Where |
|---|---|---|
| RNF-1 | Header-only: no archive, no shared object, no link dependency of its own. A header's third-party dependencies (OpenSSL, RocksDB, SQLite, zlib/minizip, nlohmann, rapidjson, cJSON) are the including target's to provide | `CMakeLists.txt` |
| RNF-2 | Every header compiles as C++17: `utils_utest` is pinned to it, and C++17-pinned components include these headers (`manager_config` includes `managerConfDir.hpp` and `systemCaBundle.hpp`; `uds_http_server` includes `jsonNestingLimit.hpp` and `proc.hpp`) | `tests/CMakeLists.txt` |
| RNF-3 | The logging state is private to each shared object: `GLOBAL_LOG_FUNCTION`, `GLOBAL_LOG_LEVEL` and every inline function that reads them have hidden visibility | `loggerHelper.h` |
| RNF-4 | Key material never becomes text and is wiped before release (`SecureBytes`: move-only, `OPENSSL_cleanse`, no string conversion) | `jwt/secureBytes.hpp` |
| RNF-5 | The JWT parsers never read past the text they are given and materialise nothing beyond the expected fields (rapidjson SAX reader over a length-bounded stream; token text capped at 4096 bytes before any decoding) | `jwt/strictJsonObject.hpp`, `jwt/jwtProfileV1.hpp` |
| RNF-6 | Platform-specific headers guard themselves, so the directory can sit on the include path of every target (`#ifdef WIN32` in the Windows helpers, `__linux__` branches in `proc.hpp` and `monotonicCondition.hpp`) | the headers |

## Design decisions

| # | Decision | Reason the code gives |
|---|---|---|
| D1 | `GLOBAL_LOG_FUNCTION` is declared `extern`, not `inline`, and everything that reads it is hidden | With default visibility the dynamic linker interposes same-named inline symbols across shared objects, so a call from one object can run another object's copy and read its unset callback. Each binary or shared object that logs through this header therefore defines the variable itself |
| D2 | `Log::LogFn` keeps default visibility inside the hidden block; only its dispatch methods are hidden | `LogFn` is a member of default-visibility classes (`TRocksDBWrapper`, the dispatchers) that are merged across shared objects; a hidden member type in a visible, merged class is an ABI mismatch that corrupts its tag. The hidden methods still read the calling object's own callback |
| D3 | `LOGFN_CRITICAL` is not level-filtered | The shared log callback (`mtLoggingFunctionsWrapper`) logs and then exits on this level, for a configuration that can never work; it must never be dropped by a level check |
| D4 | The JSON nesting cap runs on bytes, not on a parsed document | nlohmann's parser is iterative but `dump()`, the copy constructor and `operator==` recurse once per level; a few tens of thousands of nested brackets overflow the stack and are far below any byte cap. The value and convention match the engine's `Json::MAX_DEPTH` |
| D5 | `systemCaBundle()` returns an empty string instead of falling back | The HTTP client library looks for a bundle itself when it gets none and, finding none, switches peer verification off; a caller that names the bundle and refuses to connect on an empty answer never reaches that fallback |
| D6 | `isInManagerConfDir()` is `constexpr` and meant for a `static_assert` | A `const char*` default cannot be concatenated at compile time, so a default spelled as a literal is pinned to the directory by an assertion instead |
| D7 | The JWT profiles are closed and parsed by an exact allowlist | Nothing is negotiable on the wire: the algorithm is never taken from the token, the member set is exact, duplicates, nesting and non-ASCII bytes are rejected — the strictness a generic JWT library does not offer (pinned by `jwtCppSpike_test.cpp` in remoted_module) |
| D8 | One HKDF construction with three `info` labels for the enrollment keys | The label is the domain separator that keeps the shared-password key, the enrollment-token key and the re-enrollment key unrelated even when fed the same bytes; manager and agent include the same header so the two cannot drift |
| D9 | A RocksDB open that loses the lock sleeps a uniformly random point in `[delay/2, delay]` | Without jitter every opener that lost the same race wakes on the same exponential schedule and collides again, so some exhaust their window without ever seeing the lock free |
| D10 | `RocksDBLockTimeout` is its own exception type | A caller can tell "busy, retry later" from a real failure (corruption, a missing directory, permissions) without matching message text |
| D11 | `cpp_get_nproc()` rounds a fractional CPU quota up and never returns zero | A quota of half a core must not collapse to zero threads in the pools sized from it |
| D12 | The benchmark carries the ctest label `benchmark`, not the module's | It is a manual tool that no lane runs; its own label keeps a module-wide `ctest -L utils` from selecting it |

## Header families

| Family | Headers | Notes |
|---|---|---|
| Logging | `loggerHelper.h` | The C++ side of the manager log. Included by every C++ module and, through `uds_http_server`, by its consumers |
| Text, numbers, time | `stringHelper.h`, `timeHelper.h`, `numericHelper.h`, `byteArrayHelper.h`, `globHelper.h`, `printableForLog.hpp` | `static` free functions in namespace `Utils` |
| JSON | `jsonNestingLimit.hpp`, `jsonArrayParser.hpp`, `reflectiveJson.hpp`, `jsonIO.hpp`, `cjsonSmartDeleter.hpp` | `reflectiveJson.hpp` serializes structs declared with `REFLECTABLE`/`MAKE_FIELD` (used by the `wazuh-manager-db` HTTP endpoints and the indexer connector) |
| Cryptography and TLS files | `hashHelper.h`, `evpHelper.hpp`, `rsaHelper.hpp`, `opensslPrimitives.hpp`, `certHelper.hpp`, `systemCaBundle.hpp` | `opensslPrimitives.hpp` is the default of the template parameter that lets a test replace the OpenSSL calls of `EVPHelper` and `TRSAHelper` |
| JWT profiles | `jwt/` | `jwtProfileV1.hpp` and `jwtEnrollProfileV1.hpp` are the two profiles' constants; signers, verifiers, `strictJsonObject.hpp`, `base64Url.hpp`, `hmacSha256.hpp`, `enrollKeyDerivation.hpp`, `secureBytes.hpp`. `testVectors.hpp` is test-only. Main consumers: `src/remoted/remoted_module/` (verifier), `src/client-agent/https_client/` (signer) |
| RocksDB | `rocksDBWrapper.hpp`, `rocksDBQueue.hpp`, `rocksDBQueueCF.hpp`, `rocksDBIterator.hpp`, `rocksDBColumnFamily.hpp`, `rocksDBOptions.hpp`, `rocksDBSharedBuffers.hpp` | Manager only in practice (content manager, keystore, vulnerability scanner) |
| SQLite | `sqlite3Wrapper.hpp`, `sqliteWrapperTemp.h` | Two independent wrappers: `SQLite3Wrapper::` (task manager, sync protocol, `wazuh-manager-db`'s HTTP endpoints) and `SQLite::` with dbsync's exception types |
| Sockets and file descriptors | `socketWrapper.hpp`, `socketClient.hpp`, `socketServer.hpp`, `socketDBWrapper.hpp`, `socketDBWrapperException.hpp`, `wazuhDBQueryBuilder.hpp`, `epollWrapper.hpp`, `osPrimitives.hpp`, `packet.hpp`, `uniqueFD.hpp` | `osPrimitives.hpp` is the system-call layer `Socket<>` derives from, replaceable in tests |
| Threads and queues | `threadDispatcher.h`, `threadEventDispatcher.hpp`, `asyncValueDispatcher.hpp`, `asyncFlushController.hpp`, `msgDispatcher.h`, `filterMsgDispatcher.hpp`, `threadSafeQueue.h`, `threadSafeMultiQueue.hpp`, `mapWrapperSafe.h`, `monotonicCondition.hpp`, `conditionSync.hpp`, `abstractLocking.hpp`, `abstractWait.h`, `promiseFactory.h` | `MonotonicCondition` waits on `CLOCK_MONOTONIC` on Linux so a system-clock jump cannot stretch or cut a wait |
| Patterns | `singleton.hpp`, `builder.hpp`, `observer.hpp`, `chainOfResponsability.hpp`, `pipelinePattern.h`, `pipelineNodesImp.h`, `defer.hpp`, `customDeleter.hpp`, `functionTraits.hpp`, `makeUnique.h`, `cacheLRU.hpp`, `roundRobinSelector.hpp` | `DEFER` runs a callable at scope exit |
| Host and paths | `proc.hpp`, `homedirHelper.hpp`, `managerConfDir.hpp`, `stdFileSystemHelper.hpp`, `cmdHelper.h`, `linuxInfoHelper.h`, `networkHelper.h`, `networkUnixHelper.h`, `zlibHelper.hpp` | |
| Windows and macOS | `windowsHelper.h`, `registryHelper.h`, `encodingWindowsHelper.h`, `osPrimitivesInterfaceMac.h`, `osPrimitivesImplMac.h` | Agent side |
| Test doubles | `mocks/` | GMock classes for the chain of responsibility and the two SQLite wrappers, included by other components' tests |
| FlatBuffers | `flatbuffers/` | `flatbuffer_tool` and the `inventorySync` schema; the generated headers land in the gitignored `flatbuffers/include/` |

## Definitions duplicated elsewhere

These headers restate a value or an algorithm that another language or component also defines.
Nothing generates one from the other: a change moves every copy.

| Header | The other copy | Kept in step by |
|---|---|---|
| `managerConfDir.hpp` (`Utils::MANAGER_CONF_DIR`) | `WAZUH_MANAGER_CONF_DIR` in `src/shared/include/defs.h`, `MANAGER_CONF_DIR` in `src/engine/source/base/include/base/managerConfig.hpp`, `CONF_PATH` in `framework/wazuh/core/common.py`, `CONF_DIR` in `src/init/shared.sh` | Partly: the resolver's `CONF_DIR` against `common.py` (`test_framework_parity.py`) and the engine's path against the literal (its `managerConfig_test.cpp`); the rest by hand, each definition's comment naming the others |
| `systemCaBundle.hpp` (the eight probed paths, in order) | `os_ca_bundle_candidates` in `src/shared/src/os_cert_bundle.c` | `Semantics.SystemCaBundleListMatchesTheOneTheCDownloadsProbe` in the `manager_config` unit suite compares `Utils::SYSTEM_CA_BUNDLE_PATHS` with the C list element by element |
| `jwt/enrollKeyDerivation.hpp` (HKDF construction and labels) | `src/shared/src/enrollment_token.c` (authd's C derivation) | The frozen vectors of `jwt/testVectors.hpp` and their JSON mirror `tools/manager_benchmark/tool_simulator/internal/wire/testdata/jwt_vectors.json` |
| `jwt/base64Url.hpp` (canonical unpadded base64url) | `src/shared/include/b64url_op.h` | By hand; the C header names this one |
| `jsonNestingLimit.hpp` (`MAX_JSON_NESTING_DEPTH`, 256) | `Json::MAX_DEPTH` in the engine. `uds_http_server`'s `jsonNestingDepth.hpp` is not a copy: it takes the value from this header | By hand |
| `proc.hpp` (`cpp_get_nproc()`) | `get_nproc()` in `src/shared/src/version_op.c` | Not kept in step: two implementations |
| `homedirHelper.hpp` (`Utils::findHomeDirectory()`) | `w_homedir()` in `src/shared/src/file_op.c` | Not kept in step: two implementations |
| `socketDBWrapper.hpp` (`WDB_SOCKET`, `queue/sockets/wdb.sock`) | `WDB_LOCAL_SOCK` in `src/shared/include/defs.h` | By hand |

## Consumer contract

- **Define the log callback storage once per binary or shared object.** A target that includes
  `loggerHelper.h` must provide `Log::GLOBAL_LOG_FUNCTION` in exactly one of its translation units and
  call `Log::assignLogFunction()` before its first log line; `assignLogFunction()` keeps the first
  callback it is given, and a logging call made before it is silently dropped.
- **Bring the dependencies.** Including a RocksDB, SQLite, OpenSSL, zlib or JSON header obliges the
  target to add that library's include directory and link it. `threadDispatcher.h` additionally needs
  the `PROMISE_TYPE` compile definition (the consumers set `-DPROMISE_TYPE=PromiseType::NORMAL`).
- **Stay within C++17** in any header a C++17-pinned component includes (RNF-2). A C++20 construct
  builds in the C++20 modules and breaks the pinned ones.
- **Do not add a variable with external linkage or a non-inline function to a header.** Each
  translation unit gets its own copy of what a header defines; anything that must be unique per
  process cannot live here.
- **Check the nesting depth before parsing** JSON that came from outside the process and may be
  copied, compared or serialized afterwards (D4).
- **Treat an empty `systemCaBundle()` as a refusal**, never as "verify nothing" (D5).
- **A duplicated definition moves with its copies** (the table above).

## Threading and lifetime

There is no module-level state: every type's rules are its own.

- The logging callback and level are process-lifetime globals private to each shared object (D1).
  `Log::currentModuleLogFn()` is thread-local; `ScopedModuleLogFn` installs a tag for the calling
  thread and restores the previous one on destruction.
- `Singleton<T>` holds a function-local static instance, one per shared object that instantiates it.
- `AsyncDispatcher` and `TThreadEventDispatcher` own their worker threads: `cancel()`, which the
  destructor calls, cancels the queue and joins them. The functor runs on those threads.
- `SocketDBWrapper` is a singleton; the answer to a query arrives in a callback of its
  `SocketClient` and is handed over under a mutex and a condition variable.
- The static helper classes and free functions hold no state.

## Tests

`tests/` builds one GTest binary, `utils_utest` (C++17, label `utils_utest`), only in a manager tree
configured with `UNIT_TEST=ON`:

```bash
cmake --build src/build -j --target utils_utest
ctest --test-dir src/build -L utils_utest --output-on-failure
```

A tested header has its `tests/<header>_test.cpp`; `tests/CMakeLists.txt` lists the sources explicitly
in a common, a Linux-only and a Windows-only group, so **a new test file runs only once it is added to
one of those lists**. `tests/input_files/` is copied beside the binary. `benchmark/` builds
`utils_benchmark_test` (Google Benchmark over the RocksDB queue), registered under the label
`benchmark` and run by no lane (D12).

CI: `.github/workflows/5_testunit_shared_modules_utils.yml` builds and runs `utils_utest` twice — a
plain job that also uploads a coverage report, and an AddressSanitizer job — on changes to this
directory, to the `FileIO` library the binary links, and to the configure and dependency inputs. It
does not fire on `jwt/**`, `mocks/**` or the benchmark sources, which `utils_utest` does not compile.

The JWT headers are tested where they are used:

| Suite | Lane |
|---|---|
| `src/remoted/remoted_module/test/unit/` (`jwtVerify_test.cpp`, `jwtSigner_test.cpp`, `jwtEnrollSignVerify_test.cpp`, `strictJsonObject_test.cpp`, `enrollKeyDerivation_test.cpp`, …) | `.github/workflows/5_testcomponent_remoted_module.yml` |
| `src/client-agent/https_client/tests/` | `.github/workflows/5_testcomponent_https_client-rtr.yml` |
| cmocka suites of the C counterparts, which restate the frozen vectors of `jwt/testVectors.hpp` (`src/unit_tests/os_auth/test_reenroll_verify.c`, `src/unit_tests/shared/test_enrollment_token.c`, `src/unit_tests/shared/test_b64url_op.c`, `src/unit_tests/client-agent/test_enrollment.c`) | `.github/workflows/5_testunit_linux-win.yml` |

A change to a header also rebuilds every lane whose component includes it; several list
`src/shared_modules/utils/**` in their `paths:` for that reason.

## Known limitations

- **Coverage is uneven.** `tests/stdFileSystemHelper_test.cpp` exists but is in none of the source
  lists, so it is never compiled; the lists name a `filesystemHelper_test.cpp` that does not exist
  (a glob entry that matches nothing). The three Windows test files are compiled only for a Windows
  build of the test binary, and `tests/CMakeLists.txt` is added only when the target is not an agent.
  Headers with no test of their own here include `systemCaBundle.hpp`, `managerConfDir.hpp`,
  `jsonNestingLimit.hpp`, `printableForLog.hpp`, `sqlite3Wrapper.hpp`, `homedirHelper.hpp`,
  `observer.hpp`, `conditionSync.hpp`, `roundRobinSelector.hpp`, `uniqueFD.hpp` and `jsonIO.hpp`.
- **The CA bundle probe differs between the two copies**: `Utils::systemCaBundle()` accepts a path
  only when it is a regular file, `os_find_ca_bundle()` accepts any path `stat()` succeeds on. The
  lists are identical; the test applied to each entry is not.
- **`homedirHelper.hpp` defines `Utils::findHomeDirectory()` without `inline`**, so it can be included
  by one translation unit per binary only (today `src/shared_modules/keystore/src/main.cpp`).
- **`uniqueFD.hpp` and `jsonIO.hpp` have no includer in the tree** (`jsonIO.hpp` only a mock under
  `tests/mocks/`).
- **`makeUnique.h` adds `make_unique` to namespace `std`** for compilers older than C++14; with the
  C++17 floor the block is never compiled.
- **Two SQLite wrappers and two RocksDB queues coexist** (`sqlite3Wrapper.hpp`/`sqliteWrapperTemp.h`,
  `rocksDBQueue.hpp`/`rocksDBQueueCF.hpp`) with different error types; pick the one the neighbouring
  code already uses.

## License

Dual-licensed under `GPL-2.0-only OR AGPL-3.0-or-later`. See [COPYING](COPYING).
