# schema_validator — validation of documents against the indexer's index templates

A C++17 shared library (`libschema_validator.so`, `schema_validator.dll` on Windows) that checks a JSON
document against the `mappings` of a Wazuh indexer index template before the document is sent, so a
field of the wrong type or a field the template does not define is caught by the producer instead of
being rejected by the indexer. The templates are embedded in the library at build time; nothing is
read from disk at run time and there is no configuration.

What it deliberately is not: a JSON Schema validator (the manager configuration uses
`manager_config` for that), a complete model of OpenSearch mapping semantics (only the types listed
under RF-3 are checked), or a transport — it returns a verdict and the caller decides what to do with
the document.

Operator and integrator documentation — the supported indices, the error texts, the validated mapping
types, integration examples for C and C++ modules — is published under
[docs/ref/modules/utils/schema-validator/](../../../docs/ref/modules/utils/schema-validator/README.md)
([API reference](../../../docs/ref/modules/utils/schema-validator/api-reference.md),
[integration guide](../../../docs/ref/modules/utils/schema-validator/integration-guide.md)). It is not
repeated here.

## Who links it

`src/CMakeLists.txt` registers the directory with `add_subdirectory(shared_modules/schema_validator)`
outside both the `if(IS_AGENT)` and the `if(NOT IS_AGENT)` branch: it is built for **every target**.

| Target | Linked by | Calls it |
|---|---|---|
| `manager` | `wazuh_modulesd_lib` (server branch of `src/wazuh_modules/CMakeLists.txt`), `vulnerability_scanner` | The vulnerability scanner: `vulnerabilityScannerFacade.cpp` initializes the factory, `resultIndexer.hpp` validates each detection against `wazuh-states-vulnerabilities` |
| `agent`, `winagent` | `wazuh_modulesd_lib`, `syscollector`, `sca`, the syscheck daemon | Syscollector and SCA through the C++ API; FIM (`src/syscheckd/src/`) through the C API |

The manager installs it as `/var/wazuh-manager/lib/libschema_validator.so` (the row in
`.github/actions/check_files/manager_base.csv`); `InstallCommon` copies it only when the build produced
it, so a missing artifact fails at run time, not at install.

## Public interface

| Header | Content |
|---|---|
| `include/schemaValidator.hpp` | `ValidationResult` (`isValid`, `errors`); `ISchemaValidatorEngine` (`validate()` for a string or an `nlohmann::json`, `getSchemaName()`); `SchemaValidatorEngine` (adds `loadSchemaFromString()`); `SchemaValidatorFactory` (`getInstance()`, `initialize()`, `getValidator()`, `isInitialized()`, `reset()`) |
| `include/schemaValidator_c.h` | `schema_validator_initialize()`, `schema_validator_is_initialized()`, `schema_validator_validate()` — no exception and no C++ type crosses the boundary |
| `include/schemaResources.hpp` | `Resources::getEmbeddedSchemas()`: file name → template text. Implemented by the generated `schemaResources.cpp`; internal to the library |

## Requirements

### Functional

| # | Requirement | Where |
|---|---|---|
| RF-1 | Load a validator from an index template: the field tree is `template.mappings.properties`, strict mode is `template.mappings.dynamic == "strict"`, and the validator's name is the first entry of `index_patterns` up to its first `*`. A template without `template.mappings.properties` is refused | `SchemaValidatorEngine::Impl::parseAndInitializeSchema()` |
| RF-2 | Validate an object against the field tree: every field is optional; a `null` passes for any field; a field with `properties` must be an object and is validated recursively; an array in a typed field is validated element by element | `validateObject()`, `validateField()` |
| RF-3 | Check the mapping types `keyword`/`text`/`match_only_text` (string), `integer`/`long`/`short`/`unsigned_long` (JSON integer), `scaled_float` (number), `boolean`, `object`, `date` (a number, or a string in the ISO 8601 layout) and `ip` (an IPv4 or IPv6 address by `inet_pton`, an RFC 4007 zone suffix ignored). A field of any other type is not checked | `validateField()`, `isValidISO8601Date()`, `isValidIP()` |
| RF-4 | In strict mode, report a field the template does not define — unless its value is `null` | `validateObject()` |
| RF-5 | Collect every problem of one document, each prefixed with the dotted path of the field (`[i]` for an array element), instead of stopping at the first | `ValidationResult::errors` |
| RF-6 | A process-wide factory that loads every embedded template once and answers the validator for an exact index name, or `nullptr` | `SchemaValidatorFactory` |
| RF-7 | Accept injected validators in place of the embedded templates, and a `reset()` that empties the factory, for tests | `SchemaValidatorFactory::initialize()`, `reset()` |
| RF-8 | A C API for the C daemons: an invalid document answers `false` with every error joined by newlines in a `strdup`'d string the caller frees | `src/schemaValidator_c.cpp` |

### Non-functional

| # | Requirement | Where |
|---|---|---|
| RNF-1 | C++17, built `SHARED` with `-fPIC`; the public types are exported (`EXPORTED`), the implementation is behind a PImpl | `CMakeLists.txt`, `include/schemaValidator.hpp` |
| RNF-2 | Templates embedded at build time: every `*.json` in `src/external/indexer-plugins` except `metrics-*.json`, written as raw string literals into the generated `schemaResources.cpp` | `CMakeLists.txt` |
| RNF-3 | The factory is safe to initialize and read from several threads: an exclusive lock for `initialize()` and `reset()`, a shared lock for `getValidator()` and `isInitialized()` | `SchemaValidatorFactory::Impl` |
| RNF-4 | `initialize()` is idempotent: once initialized it returns `true` without reloading | `SchemaValidatorFactory::Impl::initialize()` |
| RNF-5 | Validation does not modify the validator: a loaded `SchemaValidatorEngine` can be shared by threads | `SchemaValidatorEngine::Impl::validate()` |
| RNF-6 | The only third-party dependency is nlohmann JSON, and it is part of the public C++ header | `include/schemaValidator.hpp` |

## Design decisions

| # | Decision | Reason the code gives |
|---|---|---|
| D1 | The factory is a process-wide singleton guarded by a `shared_mutex`, and `initialize()` returns early once loaded | It is initialized from several modules (syscollector, sca) running concurrently in the same process, each calling `initialize()` at startup; the lock keeps concurrent calls from racing on the map, and the early return avoids mutating it while another thread may be reading |
| D2 | The index-stream templates (`metrics-*.json`) are excluded from the embedding | They are used only by the Python framework at run time and must not be embedded in the C++ library |
| D3 | An undefined field whose value is `null` passes in strict mode, and `null` passes for every field, nested objects included | It mirrors the indexer: a `null` value is not indexed and needs no mapping |
| D4 | An IP address is judged with `inet_pton`, after dropping everything from the first `%` | It aligns with OpenSearch, which validates with the native address parser and ignores the zone suffix before parsing; a value the indexer would index must be valid here too |
| D5 | The ISO 8601 pattern is a function-local `static const std::regex` | The expression is compiled once |
| D6 | On Windows `inet_pton` is resolved from `ws2_32.dll` at run time and its absence makes every address invalid | The same pattern as `windowsHelper.h`; the function is not available in every environment (the comment names wine) |
| D7 | The C API answers `true` when the factory is not initialized | Kept for compatibility: a caller that never initialized the factory is not blocked |
| D8 | The C API answers `false` when the factory is initialized but has no validator for the index | Restrictive on purpose: the document is rejected instead of being let through unvalidated |
| D9 | `initialize()` takes an optional map of validators | Dependency injection: a consumer's tests supply mock validators instead of the embedded templates |
| D10 | The library's compiler flags are appended to `CMAKE_CXX_FLAGS`, not assigned | The flags of the configure (coverage, sanitizers) must reach this library |

## Consumer contract

- **Link the target**: `target_link_libraries(<your_target> schema_validator)`; the include directory
  is `PUBLIC`. The C++ header includes `<json.hpp>`, so a C++ consumer needs nlohmann on its include
  path.
- **Initialize, then look up by the exact name.** `getValidator()` is an exact match on the name
  derived in RF-1. `initialize()` returns `false` when no template could be loaded (an empty
  `src/external/indexer-plugins` at build time) and the factory stays uninitialized.
- **Decide the missing-validator policy yourself in C++.** `getValidator()` returning `nullptr` is not
  a verdict. The C API has a fixed policy (D7, D8); the in-tree C++ consumers do not all choose the
  same one — the operator pages describe each.
- **Free the C error string.** `schema_validator_validate()` sets `*errorMessage` to `NULL` or to a
  `strdup`'d text; the caller `free()`s it. A `NULL` index or message answers `false` without touching
  `*errorMessage`.
- **A custom map is honoured only on an uninitialized factory.** Because of RNF-4, a test that injects
  validators after another component initialized the factory must call `reset()` first — and `reset()`
  affects every user of the singleton in the process.
- **A new template needs a reconfigure.** The list of embedded files is globbed when CMake configures;
  a build after `make deps` brought a new file embeds it only once the tree is configured again. A
  changed template is picked up by the build (it is a dependency of the generated source).

## Threading and lifetime

The factory is a function-local static (`getInstance()`), constructed on first use and destroyed at
process exit; there is no shutdown call. Validators are held by `shared_ptr`: one obtained from
`getValidator()` stays valid after a `reset()`. `validate()` takes no lock and reads only the loaded
field tree, so concurrent validations on one validator do not contend. `loadSchemaFromString()` is not
synchronized: load a validator before sharing it.

The singleton is per loaded copy of the shared library, so the modules of one process that link
`libschema_validator.so` share one factory.

## Layout

```
schema_validator/
├── CMakeLists.txt              # SHARED lib; writes generate_resources.cmake, which emits schemaResources.cpp
├── include/{schemaValidator.hpp, schemaValidator_c.h, schemaResources.hpp}
├── src/schemaValidator.cpp     # engine (Impl), factory (Impl), date and IP helpers
├── src/schemaValidator_c.cpp   # C wrappers over the factory
├── tests/                      # schema_validator_unit_test (GTest), built under UNIT_TEST
└── testtool/main.cpp           # schema_validator_test_tool, always built, never installed
```

## Tests

| Suite | Pins |
|---|---|
| `tests/schemaValidator_test.cpp` | Template loading and refusal; every checked type against matching and non-matching values (numeric strings, floats, arrays, mixed arrays); strict mode with `null` and non-`null` extra fields at the top level and nested; `null` for typed fields and nested objects; IPv4, IPv6, zone suffix, CIDR refused; dates as epoch, float epoch and ISO strings; the factory with embedded and injected validators; the C API (null arguments, uninitialized factory, unknown index, valid and invalid documents, a `NULL` error pointer) |
| `tests/schemaValidatorConcurrency_test.cpp` | `initialize()` from one thread reaches the embedded templates; concurrent `initialize()` calls lose no validator |
| `testtool/main.cpp` | A smoke run: initializes the factory from 8 threads at once with the check-then-initialize guard the modules use, validates one sample, prints `OK` |

`schema_validator_unit_test` is registered under the ctest label `schema_validator`, in a tree
configured with `UNIT_TEST=ON`:

```bash
cmake --build src/build -j --target schema_validator_unit_test
ctest --test-dir src/build -L schema_validator --output-on-failure
```

CI: `.github/workflows/5_testcomponent_schema_validator-rtr.yml` runs the module's ready-to-review
checks (`src/build.py --readytoreview shared_modules/schema_validator`: the unit suite and the test
tool under AddressSanitizer, as listed in `src/ci/input/test_tool_config.json`) for the `agent` and
`winagent` targets only. **No manager lane runs this suite**, although the manager links the library:
the vulnerability scanner lanes list this directory's sources in their `paths:` and run the scanner's
own tests. The cmocka suites of the syscheck daemon replace the three C functions with
`-Wl,--wrap`, so they do not exercise the library either.

## Known limitations

- **Unchecked types pass.** A field whose mapping type is not in RF-3 (`float`, `double`, `byte`,
  `half_float`, `geo_point`, …) accepts any value; a field mapping with neither `type` nor
  `properties` is skipped.
- **Integer types are not range-checked**, and a date string is checked for its digit layout only.
- **Strict mode is all or nothing**: it is read once from `template.mappings.dynamic` and applied at
  every depth; a per-object `dynamic` is ignored. A template whose `dynamic` is a JSON boolean instead
  of a string makes the load fail (the read throws and `loadSchemaFromString()` returns `false`), and
  the factory skips that template without a log line.
- **Template load failures are silent.** `initialize()` reports only whether at least one template
  loaded; it does not say which ones did not. Two templates deriving the same name overwrite each
  other.
- **No nesting cap of its own.** The object recursion follows the template, but an array nested
  inside an array in a typed field recurses once per level of the *document*, and an error message
  embeds the offending value with `dump()`. The in-tree callers validate documents they built
  themselves.
- **Only `nlohmann::json::parse_error` is turned into a validation error** by the string overload of
  `validate()`; any other exception propagates to a C++ caller. The C API catches everything and
  answers `false` with no error text.
- **The embedding minifies by text**: newlines are removed and runs of spaces collapsed before the
  template is written as a raw string, so a template value that depended on either would change.
- **On Windows the lazy lookup of `inet_pton` is not synchronized** (two plain statics in
  `isValidIP()`).
