# `schemf` Module — Schema Fields

## Overview

The `schemf` module provides the **schema definition and validation system** for the Wazuh engine. It models the structure of indexed events by defining typed fields organized in a hierarchical tree, and validates operations and values against those field types at build time.

Its primary purpose is to ensure that decoders and rules only write data that is compatible with the target index mapping. The schema is aligned with the WCS (Wazuh Common Schema), which in turn maps to the underlying indexer field types (OpenSearch/Elasticsearch-compatible).

## Key Concepts

### Field

A `Field` represents a single entry in the schema. It has:
- A **type** (`schemf::Type`) — one of 41 supported types (e.g., `KEYWORD`, `INTEGER`, `IP`, `OBJECT`, `NESTED`, etc.)
- Optional **properties** — child fields, only valid for container types (`OBJECT`, `NESTED`, `FLAT_OBJECT`)

Fields form a tree: an `OBJECT` field can contain child fields, which can themselves be objects, creating a nested structure that mirrors the JSON event layout.

### Type

Defined in `interface/schemf/type.hpp`. An enum covering all indexer-compatible field types:

| Category | Types |
|----------|-------|
| **Boolean** | `BOOLEAN` |
| **Numeric** | `BYTE`, `SHORT`, `INTEGER`, `LONG`, `FLOAT`, `HALF_FLOAT`, `SCALED_FLOAT`, `DOUBLE`, `UNSIGNED_LONG` |
| **String** | `KEYWORD`, `TEXT`, `MATCH_ONLY_TEXT`, `WILDCARD`, `CONSTANT_KEYWORD`, `COMPLETION`, `SEARCH_AS_YOU_TYPE`, `SEMANTIC` |
| **Date** | `DATE`, `DATE_NANOS` |
| **Network** | `IP` |
| **Binary** | `BINARY` |
| **Container** | `OBJECT`, `NESTED`, `FLAT_OBJECT` |
| **Geo** | `GEO_POINT` |
| **Special** | `TOKEN_COUNT`, `JOIN`, `KNN_VECTOR`, `SPARSE_VECTOR`, `RANK_FEATURE`, `RANK_FEATURES`, `PERCOLATOR`, `STAR_TREE`, `DERIVED` |
| **Range** | `INTEGER_RANGE`, `LONG_RANGE`, `FLOAT_RANGE`, `DOUBLE_RANGE`, `DATE_RANGE`, `IP_RANGE` |

The enum also has `ERROR` (`-1`), returned for an unknown type name.

Helper functions:
- `typeToStr(Type)` / `strToType(string_view)` — bidirectional conversion
- `typeToJType(Type)` — the JSON type a schema type is stored as (used by `getJsonType()`)
- `hasProperties(Type)` — returns `true` for `OBJECT`, `NESTED`, `FLAT_OBJECT`

### Schema

The `Schema` class holds the complete field tree and implements both `ISchema` (read-only queries) and `IValidator` (build-time and runtime validation). It is the central object of the module.

### Validation

The validation system operates at **two levels**:

1. **Build-time validation**: When the builder constructs a decoder/rule, it checks that operations target valid fields and use compatible types. This catches errors early without processing any events.
2. **Runtime validation**: For cases where build-time validation is insufficient (e.g., a value comes from a dynamic reference), a `ValueValidator` function is returned that will be called at event processing time.

## Architecture

```
┌────────────────────────────────────────────────────────────────┐
│            Consumers (main.cpp → Builder module)               │
│                                                                │
│  1. main.cpp reads store doc schema/engine-schema/0            │
│  2. Creates a Schema object and calls schema.load(json)        │
│  3. At build time, the builder validates via IValidator        │
│     - validateTargetField(name): is the target field valid?     │
│     - validate(name, token/value): is the operation compatible? │
└───────────────────────┬────────────────────────────────────────┘
                        │
                        ▼
┌────────────────────────────────────────────────────────────────┐
│                     schemf::Schema                             │
│                                                                │
│  ┌──────────────────────┐  ┌────────────────────────────────┐  │
│  │  m_fields             │  │  Validator (internal)          │  │
│  │  (field tree)         │  │  Type compatibility matrix     │  │
│  │                      │  │  Value validators per type     │  │
│  │  OBJECT              │  │                                │  │
│  │  ├─ host: KEYWORD    │  │  validate(field, JTypeToken)   │  │
│  │  ├─ port: INTEGER    │  │  validate(field, STypeToken)   │  │
│  │  └─ meta: OBJECT     │  │  validate(field, ValueToken)   │  │
│  │     └─ id: KEYWORD   │  │  validateTargetField(field)    │  │
│  └──────────────────────┘  └────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────┘
```

## Directory Structure

```
schemf/
├── CMakeLists.txt                              # Build: defines schemf::ischema, schemf, schemf::mocks, test executables
├── interface/
│   └── schemf/
│       ├── type.hpp                            # Type enum + typeToStr/strToType/hasProperties helpers
│       ├── ischema.hpp                         # ISchema interface (getType, getJsonType, getJsonTypes, hasField)
│       └── ivalidator.hpp                      # IValidator interface, validation tokens, ValidationResult
├── include/
│   └── schemf/
│       ├── field.hpp                           # Field class (type + properties tree node)
│       └── schema.hpp                          # Schema class (field tree + validation, implements IValidator)
├── src/
│   ├── field.cpp                               # Field construction and property management
│   ├── schema.cpp                              # Schema: addField, removeField, hasField, load, get
│   ├── validator.hpp / validator.cpp           # Validator: type compatibility matrix and validation logic
│   └── valueValidators.hpp                     # Per-type value validator factories (bool, int, string, IP, date, geo, etc.)
└── test/
    ├── mocks/
    │   └── schemf/
    │       ├── mockSchema.hpp                  # GMock mock for IValidator
    │       └── emptySchema.hpp                 # Test helper: IValidator with no fields
    └── src/
        ├── unit/                               # field, schema, type, validator, valueValidator, ivalidator tests
        └── component/
            ├── schema_test.cpp                 # Component tests: addField, load, remove, hasField
            └── validator_test.cpp              # Component tests: type compatibility and validation
```

## Public Interface

### `ISchema`

Read-only schema query interface. Defined in `interface/schemf/ischema.hpp`.

```cpp
class ISchema {
    // Get the schema type of a field (e.g., Type::KEYWORD)
    virtual Type getType(const DotPath& name) const = 0;

    // Get the JSON type of a field (e.g., json::Json::Type::String)
    virtual json::Json::Type getJsonType(const DotPath& name) const = 0;

    // Get every JSON type a field accepts (e.g., Object and String for GEO_POINT)
    virtual std::unordered_set<json::Json::Type> getJsonTypes(const DotPath& name) const = 0;

    // Check if a field exists in the schema
    virtual bool hasField(const DotPath& name) const = 0;
};
```

### `IValidator`

Build-time and runtime validation interface. Extends `ISchema`. Defined in `interface/schemf/ivalidator.hpp`.

```cpp
class IValidator : public ISchema {
    // Classify a target field: SCHEMA (exists) or TEMPORARY (starts with '_')
    virtual RespOrError<TargetFieldKind> validateTargetField(const DotPath& name) const = 0;

    // Validate an operation intent (token) against a field's type
    virtual RespOrError<ValidationResult> validate(const DotPath& name, const ValidationToken& token) const = 0;

    // Validate a concrete JSON value against a field's type
    virtual RespOrError<ValidationResult> validate(const DotPath& name, const json::Json& jsonValue) const = 0;
};
```

### Validation Tokens

Tokens describe the *intent* of an operation at build time, without providing a concrete value:

| Token | Created via | Purpose |
|-------|------------|---------|
| `JTypeToken` | `JTypeToken::create(json::Json::Type)` | "This operation will produce a value of this JSON type" |
| `STypeToken` | `STypeToken::create(schemf::Type)` | "This operation will produce a value of this schema type" |
| `ValueToken` | `ValueToken::create(json::Json)` | "This operation will write this exact value" |
| `nullptr` | `runtimeValidation()` | "Cannot determine type at build time — defer to runtime" |
| `BaseToken` | `elementValidationToken()` | "Validate as array element instead of whole array" |
| `STypeToken` | `tokenFromReference(reference, validator)` | The schema type of a referenced field, or `runtimeValidation()` when the reference is not in the schema |

### `ValidationResult`

Returned by `validate()`:
- `needsRuntimeValidation()` — `true` if a runtime validator is needed
- `getValidator()` — returns the `ValueValidator` function (or `nullptr`)

### `TargetFieldKind`

Returned by `validateTargetField()`:
- `SCHEMA` — field exists in the schema
- `TEMPORARY` — field does not exist but is a valid temporary field (root starts with `_`)

## Validation Logic

### Type Compatibility Matrix

The validator (`src/validator.cpp`) maintains, per schema type, the accepted JSON types, a value validator, and a compatibility map of the schema types it can be assigned from (the flag says whether runtime validation is needed). For example:

- `INTEGER` field accepts: `LONG` (with runtime validation), `SHORT` (no extra validation), `BYTE` (no extra validation)
- `KEYWORD` field accepts: `TEXT`, `DATE`, `IP`, `BINARY`, etc. (all string-family types, no extra validation)
- `DATE`, `IP`, `BINARY` fields accept `KEYWORD`, `TEXT`, `WILDCARD` with runtime validation
- `DATE` and `DATE_NANOS` are mutually compatible — a value of one written into a field of the other is validated at runtime (ISO 8601 UTC, up to nine fraction digits; a `DATE_NANOS` field also requires the range it can store, `1970-01-01T00:00:00Z` to `2262-04-11T23:47:16.854775807Z`)
- `OBJECT`, `NESTED`, `FLAT_OBJECT` have no compatible schema types; they accept JSON objects (see [Object Subtree Validation](#object-subtree-validation) for what is checked inside them)
- Some types cannot be written at all (`getIncompatibleValidator`): `KNN_VECTOR`, `SPARSE_VECTOR`, `RANK_FEATURE`, `RANK_FEATURES`, `PERCOLATOR`, `STAR_TREE`, `DERIVED` and the six range types

When a compatible type requires additional validation (e.g., `LONG` → `INTEGER` may overflow), a runtime `ValueValidator` is returned.

### Target Field Classification

```
validateTargetField("host.name")
  ├── Root target (".")? → TargetFieldKind::TEMPORARY
  ├── Field exists in schema? → TargetFieldKind::SCHEMA
  ├── Root starts with '_'? → TargetFieldKind::TEMPORARY
  └── Otherwise → Error: "Field '<name>' is not defined in WCS schema and is not a temporary field (root must start with '_')"
```

Temporary fields (rooted at `_`) are used for intermediate values during event processing that are not indexed.

### Value Validators

Per-type validators in `valueValidators.hpp`:

| Validator | Checks |
|-----------|--------|
| `getBoolValidator` | `json.isBool()` |
| `getByteValidator` | `json.isInt()` and value in int8 range (`BYTE`) |
| `getShortValidator` | `json.isInt()` and value in int16 range (`SHORT`) |
| `getIntegerValidator` | `json.isInt()` |
| `getLongValidator` | `json.isInt64()` |
| `getFloatValidator` | `json.isFloat()` (`FLOAT`, `HALF_FLOAT`, `SCALED_FLOAT`) |
| `getDoubleValidator` | `json.isDouble()` |
| `getUnsignedLongValidator` | `json.isUint64()` |
| `getStringValidator` | `json.isString()` |
| `getDateValidator` | String in the exact form `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS[.fraction]<zone>` (two-digit fields, 1-9 fraction digits, zone `Z`, `Zulu` or a numeric offset `+HH:MM`/`-HH:MM` with hours up to 14 and minutes below 60, and nothing after it; a date without time takes no zone) that is a real calendar date and time (month 1-12, valid day of month, hour < 24, minute < 60, second < 60) |
| `getDateNanosValidator` | `getDateValidator` plus the range a `date_nanos` mapping can store (nanoseconds since the epoch in an int64, the zone's offset applied): `1970-01-01T00:00:00Z` to `2262-04-11T23:47:16.854775807Z` |
| `getIpValidator` | String that `inet_pton` accepts as IPv4 or IPv6 (whole string; no embedded NUL), or an IPv6 address with no dots followed by `%` and a non-empty zone (the zone is not otherwise checked, as in the index mapping; no zone on IPv4 or on an IPv4-embedded address). The `ip` parser used in decoders still rejects a zone id |
| `getBinaryValidator` | String that is entirely Base64 (padding allowed, nothing after it) |
| `getObjectValidator` | `json.isObject()`. Used for `FLAT_OBJECT`, `JOIN` and for `OBJECT`/`NESTED` fields without properties; an `OBJECT`/`NESTED` field with properties gets the subtree validator below |
| `getGeoValidator` | `GEO_POINT`: `{"lat":…,"lon":…}`, GeoJSON `Point`, `"lat,lon"`, WKT `POINT(lon lat)`, geohash (1–12 chars), `[lon, lat]`, or an array of these; latitude ±90, longitude ±180. Not wrapped in `asArray()` (`skipArrayWrap`) |
| `getIncompatibleValidator` | Always fails (for types that cannot be written to) |

### Object Subtree Validation

A value assigned to an `OBJECT` or `NESTED` field that has properties is an object whose members are schema fields
themselves, so `Schema::Validator::runtimeValidator()` (`src/validator.cpp`) returns, instead of
`getObjectValidator`, a validator built from the schema subtree of the field. It walks the value and fails on the
first member that does not fit:

| Member of the value | Result |
|---------------------|--------|
| Name is not a property of the field | `Field '<path>' is not defined in WCS schema` |
| Property without properties of its own (a leaf, a `FLAT_OBJECT`, an open `OBJECT`) | The validator of its type, wrapped in `asArray()` like any field: `Field '<path>' of type '<type>' is not valid: <reason>` |
| Property with properties (`OBJECT`/`NESTED`) | Must be an object, or an array of objects; each one is walked the same way. Arrays directly inside arrays are followed for 16 levels; a deeper one fails with `Arrays nested deeper than 16 levels` |
| `null` | Accepted |

A member name that contains dots is resolved as a path below the field (`{"question.name": "x"}` under `dns` is
`dns.question.name`), which is how the indexer reads it; a name with an empty part (`""`, `"question."`,
`".name"`) is not a property. Names are compared whole. The value itself may be an array of objects, under the
same 16-level limit; an empty object, an empty array and `null` are accepted.

The subtree is copied into the validator when it is created (build time of the asset). At runtime each member of
the value costs a hash lookup (one more per dot in its name) plus the leaf validator, and each object or array
level is copied once to be walked (`Json::getObject()` / `Json::getArray()`), which is the larger part of the cost. The validator is returned by every path that yields a
runtime validator for such a field: `runtimeValidation()`, `elementValidationToken()`, a `JTypeToken` of type
object, and an `STypeToken` of the same schema type (two object fields have the same type but not the same
properties, so that case cannot be settled at build time). A `ValueToken` (a literal object in the asset) is
checked with it at build time.

An item of such a field addressed by its index (`dns.answers.0`) is validated like the field: `Schema::get()`
returns the field, properties included, for a path that ends in an index, and the errors name the indexed path
(`Field 'dns.answers.0.bogus' is not defined in WCS schema`). Only the item as a whole is addressed this way: a
path with the index in the middle (`dns.answers.0.ttl`) is not a schema path, and an asset that writes it is
refused when it is built.

`OBJECT` fields without properties and `FLAT_OBJECT` fields keep accepting any member.

## Schema Loading

Schemas are loaded from a JSON document (in the engine, store document `schema/engine-schema/0`; if it cannot be read, `main.cpp` logs a warning and the engine runs without a schema):

```json
{
  "fields": {
    "host.name": { "type": "keyword" },
    "host.ip": { "type": "ip" },
    "event.created": { "type": "date" },
    "source.port": { "type": "integer" },
    "metadata": { "type": "object" }
  }
}
```

`Schema::load()` parses this format and calls `addField()` for each entry; it throws `std::runtime_error` if the document is not an object, has no `fields` object, an entry is not an object or has no `type`, or a field cannot be built or added (e.g. an unknown type, a duplicate name). Dot-separated field names automatically create intermediate `OBJECT` parents (e.g., `host.name` creates `host` as `OBJECT` and `name` as `KEYWORD` under it).

## Array Handling

Fields are implicitly array-capable. The `asArray()` helper wraps a `ValueValidator` to validate each element individually when the value is an array, or validate the value directly if it's not. Array index access is supported in paths (e.g., `field.0` to access index 0).

## CMake Targets

| Target | Alias | Type | Description |
|--------|-------|------|-------------|
| `schemf_ischema` | `schemf::ischema` | INTERFACE | Interfaces only (`ISchema`, `IValidator`, `Type`). Depends on `base`. |
| `schemf` | — | STATIC | Full implementation. Depends on `schemf::ischema`, `hlp`, `base`, `date::date`. |
| `schemf_mocks` | `schemf::mocks` | INTERFACE | GMock mocks for external testing. Depends on `schemf::ischema`. |
| `schemf_utest` | — | EXECUTABLE | Unit tests (field, schema, type, validator, value validators, IValidator helpers). |
| `schemf_ctest` | — | EXECUTABLE | Component tests for Schema and Validator. |

## Testing

### Unit Tests (`test/src/unit/`)

`field_test.cpp` (construction, properties, type constraints), `schema_test.cpp`, `type_test.cpp` (string ↔ type conversion), `validator_test.cpp`, `valueValidator_test.cpp` (each value validator) and `ivalidator_test.cpp` (tokens and helpers).

### Component Tests — Schema (`schema_test.cpp`)

- **AddField**: All type variants, nested paths, conflict detection (duplicate fields, non-object parents)
- **Get/HasField**: Type retrieval, nested path resolution, array index access
- **RemoveField**: Single and nested field removal
- **Load**: JSON schema loading for all supported types, error handling for invalid schemas

### Component Tests — Validator (`validator_test.cpp`)

- **Type compatibility**: For each schema type, tests all compatible and incompatible schema types and JSON types
- **Runtime validation**: Verifies that runtime validators are returned when needed
- **Target field classification**: Schema fields, temporary fields (`_*`), root target, invalid fields
- **Value validation**: Concrete JSON values against all supported field types

### Running Tests

Both executables exist only when the engine is configured with tests (`ENGINE_BUILD_TEST`, e.g. via `make … ENGINE_TEST=y`); they are registered with `gtest_discover_tests`. Lane reproduction: `docs/dev/test-execution.md` and `.github/workflows/5_testunit_engine.yml`.

## Related Documentation

For details on how the `builder` module integrates with the schema validation system — including how helpers register validation tokens, dynamic vs static validation, and the full build-time → runtime flow — see:

> [`src/engine/source/builder/src/builders/README.md`](../builder/src/builders/README.md) — *Helper Functions – Field Validation System*

## Relevant Design Decisions

1. **Two-phase validation**: Build-time validation catches most errors early (type mismatches, unknown fields). Runtime validation handles dynamic cases where the actual value is only known at event processing time. This split minimizes runtime overhead for statically-determined operations.

2. **Type compatibility matrix**: Rather than strict type equality, the validator allows compatible type assignments (e.g., `SHORT` → `INTEGER`) to support realistic use cases where a decoder might produce a narrower type than the target field. Some compatible assignments require runtime bounds checking.

3. **Temporary fields**: Fields rooted at `_` bypass schema validation entirely, providing a mechanism for intermediate computation values that are not indexed. This keeps the schema strict for indexed fields while allowing flexibility for processing logic.

4. **Implicit array support**: Any field can hold an array of its type. The `asArray()` wrapper transparently handles per-element validation, avoiding the need for separate array type definitions.

5. **Indexer-aligned type system**: The `Type` enum mirrors indexer field types (OpenSearch/Elasticsearch), ensuring that the engine's schema is always compatible with the target storage system. This includes specialized types like `GEO_POINT`, `KNN_VECTOR`, and range types.

6. **Schema as `IValidator`**: The `Schema` class directly implements `IValidator`, keeping the field tree and validation logic in a single object. The internal `Validator` class is a hidden implementation detail that holds the compatibility matrix.
