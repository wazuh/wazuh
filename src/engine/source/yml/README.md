# `yml` Module — YAML ↔ JSON Conversion

## Overview

The **yml** module is a thin wrapper over [yaml-cpp](https://github.com/jbeder/yaml-cpp) that converts a YAML
document into the engine's RapidJSON types (`json::Document` / `json::Value` from `base/json.hpp`) and back. The
engine works on JSON everywhere; this module is the single place where YAML text enters it.

It holds no state and reads no setting: `yml::Converter` has only static functions, and `yml::utils` one free
function. It knows nothing about what the YAML means — asset, output or policy structure is validated by the
callers.

In the engine, the only caller of the conversion is `cmstore`: it loads the default output files
(`src/engine/source/cmstore/src/cmstore.cpp`) and reads YAML files as JSON through `readYMLFileAsJson()`
(`src/engine/source/cmstore/src/fileutils.hpp`), both with `Converter::loadYMLfromString()`.

## Key Concepts

### One document per input

`loadYMLfromString()` and `loadYMLfromFile()` load every document of the input (`YAML::LoadAll`,
`YAML::LoadAllFromFile`) and require exactly one. Any other count — several documents separated by `---`, or none —
throws `std::runtime_error`; the message says `contains multiple documents, expected a single document` in both
cases.

### Node mapping (YAML → JSON)

`Converter::yamlToJson()` walks the node tree recursively:

| YAML node | JSON value |
|-----------|------------|
| Null | `null` |
| Scalar | see [Scalar typing](#scalar-typing) |
| Sequence | array, elements in order |
| Map | object, members in document order; each key is read with `as<std::string>()` |
| Undefined (any other node type) | `null` |

### Scalar typing

YAML scalars are text; `Converter::parseScalar(const YAML::Node&, allocator)` decides the JSON type by trying, in
this order, and keeping the first that applies:

1. the node's tag is `yml::QUOTED_TAG` (`"!"`, the tag yaml-cpp gives a quoted scalar) → **string**, whatever the
   text looks like;
2. `YAML::convert<int>` decodes it → **int**;
3. `YAML::convert<int64_t>` decodes it → **int64**;
4. `YAML::convert<double>` decodes it → **double**;
5. `YAML::convert<bool>` decodes it → **bool**;
6. `YAML::convert<std::string>` decodes it → **string**;
7. otherwise → `null`.

Consequences a content author sees:

- `port: 22` is a number and `port: "22"` a string: quoting is the only way to keep a numeric-looking or
  boolean-looking scalar as a string.
- What counts as an integer, a double or a boolean is whatever the yaml-cpp converters accept, not a rule of this
  module.
- No unsigned 64-bit step exists: an integer that does not fit `int64_t` falls through to the double step.
- Only the quoted tag is consulted. Any other explicit tag on a scalar is ignored and the scalar is typed by the
  steps above.

### JSON → YAML

`Converter::jsonToYaml()` maps an object to a `YAML::NodeType::Map`, an array to a `YAML::NodeType::Sequence` (an
empty array stays an empty sequence) and a scalar through `Converter::parseScalar(const json::Value&)`: string,
int, int64, uint64, double and bool keep their value; anything else (JSON `null`) becomes an empty node.

The string node it builds carries no tag, so nothing marks it as quoted: the two directions are not a type-preserving
round trip for strings that look like numbers or booleans.

### Pretty printing

`yml::utils::ymlToPrettyYaml(ymlStr, sort = false)` parses a YAML string and emits it again in block style with an
indent of two. With `sort`, the keys of the root map and of maps nested directly in maps are sorted alphabetically; a
map inside a sequence keeps its order.

## Directory Structure

```
yml/
├── CMakeLists.txt             # yml (STATIC), yml_utest
├── include/yml/
│   └── yml.hpp                # yml::QUOTED_TAG, yml::Converter, yml::utils::ymlToPrettyYaml()
├── src/
│   └── yml.cpp
└── test/src/unit/
    ├── yml_test.cpp
    └── testFile.yml           # Input of LoadYMLfromFileTest (path compiled in as TEST_FILE)
```

## Public Interface

Everything is declared in `include/yml/yml.hpp`.

| Function | Returns | Notes |
|----------|---------|-------|
| `Converter::loadYMLfromString(const std::string&)` | `json::Document` | One document only |
| `Converter::loadYMLfromFile(const std::string&)` | `json::Document` | One document only |
| `Converter::yamlToJson(const YAML::Node&, allocator)` | `json::Value` | The value is allocated from the caller's allocator and lives as long as that allocator |
| `Converter::jsonToYaml(const json::Value&)` | `YAML::Node` | |
| `Converter::parseScalar(const YAML::Node&, allocator)` | `json::Value` | Scalar typing, YAML → JSON |
| `Converter::parseScalar(const json::Value&)` | `YAML::Node` | Scalar, JSON → YAML |
| `utils::ymlToPrettyYaml(const std::string&, bool sort = false)` | `std::string` | Block style, indent 2 |

The header includes `<yaml-cpp/yaml.h>` and exposes yaml-cpp and RapidJSON types in its signatures, so a consumer
compiles against both. Wrap the result in `json::Json` to use it with the rest of the engine, as `cmstore` does:

```cpp
json::Json doc {yml::Converter::loadYMLfromString(content)};
```

## Error Handling

- A document count other than one: `std::runtime_error` (see [One document per input](#one-document-per-input)).
- `loadYMLfromString()`, `loadYMLfromFile()` and `yamlToJson()` do not catch yaml-cpp exceptions: malformed YAML, a
  file that cannot be opened, or a map key that is not convertible to a string propagate as the yaml-cpp exception.
  Callers catch `std::exception` and add their own context (`cmstore` prefixes the file name).
- `ymlToPrettyYaml()` converts a `YAML::ParserException` into
  `std::runtime_error("Error parsing yml string: …")`; any other yaml-cpp exception propagates unchanged.
- Nothing is logged by this module.

## CMake Targets

| Target | Type | Description |
|--------|------|-------------|
| `yml` | STATIC | `src/yml.cpp`; links `yaml-cpp::yaml-cpp` and `base`; public include directory `include/` |
| `yml_utest` | EXECUTABLE | Unit tests; only with `ENGINE_BUILD_TEST` |

The module has no `interface/` directory, no INTERFACE target and no `yml_mocks`: there is nothing to mock, the
functions are static.

Who links `yml`: `cmstore::cmstore` (PRIVATE) and its `cmstore_utest`, `cmcrud::cmcrud` (PRIVATE) and the
`wazuh-engine` executable (`src/engine/CMakeLists.txt`).

## Invariants

- The scalar typing order is part of how every YAML asset and output is read. Reordering the steps, or adding one,
  changes the JSON type of existing content (a field that was a number becomes a string, or the reverse) and
  therefore what the builder's schema validation accepts.
- `QUOTED_TAG` must stay the tag yaml-cpp assigns to quoted scalars; it is what keeps `"22"` a string.
- Keep the single-document rule in the two `loadYML*` functions: their callers pass one resource per file or string
  and rely on the refusal.

## Testing

### Unit Tests (`yml_utest`)

`test/src/unit/yml_test.cpp`:

| Test | Verifies |
|------|----------|
| `YmlTest.ParseScalarTestAllocator` | YAML → JSON scalars: quoted tag, int, double, bool, string, empty node → `null` |
| `YmlTest.ParseScalarTest` | JSON → YAML scalars: string, int, int64 maximum, uint64 maximum, double, bool, `null` |
| `YmlTest.JsonToYamlTest` | Nested object and array to a YAML node |
| `YmlTest.YamlToJsonTest` | Nested map and sequence to a JSON value |
| `YmlTest.LoadYMLfromStringTest` | A one-document string |
| `YmlTest.LoadYMLfromFileTest` | A one-document file (`testFile.yml`) |

Malformed YAML reaching the loaders is covered from `cmstore_utest` (`FileUtilsTest.ReadYMLFileAsJsonInvalidYAMLThrows`,
`CMStoreNSTest.GetOutputsThrowsOnInvalidYAML`).

### Running Tests

`yml_utest` exists only when the engine is configured with tests (`ENGINE_BUILD_TEST`, e.g. via
`make … ENGINE_TEST=y`); it is registered with `gtest_discover_tests`.

```bash
make -C src -j TARGET=manager ENGINE_TEST=y      # from the repository root; ENGINE_TEST sticks in the cache
src/build/engine/source/yml/yml_utest
```

CI runs it with the whole engine suite in `.github/workflows/5_testunit_engine.yml`, in both of its jobs
(AddressSanitizer and ThreadSanitizer); the lane fires on any change under `src/engine/source/`. Lane reproduction:
[docs/dev/test-execution.md](../../../../docs/dev/test-execution.md#engine).

## Known Limitations

- `yml_utest` has no case for the refusal of a multi-document or empty input, for a malformed document, for a
  number-looking quoted string read from YAML text, or for `ymlToPrettyYaml()`.
- `ymlToPrettyYaml()`, `jsonToYaml()` and `loadYMLfromFile()` have no caller in the engine sources outside this
  module's tests.
- `ymlToPrettyYaml()` parses with `YAML::Load`, which reads the first document only; it does not apply the
  single-document rule of the loaders.
- The interface returns RapidJSON types instead of `json::Json`; the header marks `parseScalar(YAML::Node, …)` and
  `jsonToYaml()` with a TODO to stop using RapidJSON there.
- Map members are added to the JSON object as they come; the module does not look for repeated keys.
