# `builder` Module — Policy and Asset Builder

## Overview

The **builder** module turns content — a policy and the decoders, filters and outputs it refers to — into a single
`base::Expression` that a backend (`bk`) can execute. It reads the content of one namespace from the content store
(`cmstore`), builds every enabled asset into an expression, arranges the assets into graphs and joins the graphs with
the enrichment steps into the policy expression.

The same code path validates content: the CRUD layer (`cmcrud`) asks the builder to build an asset, or to check the
references of an integration or a policy, and gets an error back instead of an expression.

Boundaries:

- The builder **builds, it does not run**. Executing the expression and tracing belong to
  [bk](../bk/README.md); deciding when to build and holding the result belong to [router](../router/README.md).
- It **does not store content**. It reads it through `cm::store::ICMStore` / `ICMStoreNSReader`.
- It **does not define the schema**. Field types and type compatibility come from
  [schemf](../schemf/README.md) (`schemf::IValidator`); the builder applies them to every helper's target field.
- The operations themselves (the helper functions and the stages) **are** part of this module, under
  `src/builders/`.

What content authors see of this module — asset syntax, stages, the helper catalog — is documented in the engine
book: [Assets](../../../../docs/ref/modules/engine/README.md#assets),
[Helper functions](../../../../docs/ref/modules/engine/README.md#helper-functions) and the generated
[helper functions reference](../../../../docs/ref/modules/engine/ref-helper-functions.md). This README does not
restate them.

## Key Concepts

### Builders and the registry

A *builder* is a function that runs once, when the content is built, and returns what will run for every event
(`src/builders/builders.hpp`):

| Builder type | Signature | Produces |
|--------------|-----------|----------|
| `StageBuilder` | `(const json::Json& definition, buildCtx) → base::Expression` | The expression of one asset stage (`check`, `map`, …) |
| `MapBuilder` | `(args, buildCtx) → MapOp` | An operation that computes a value from the event; the caller writes it to the target field |
| `TransformBuilder` | `(targetField, args, buildCtx) → TransformOp` | An operation that modifies the event |
| `FilterBuilder` | `(targetField, args, buildCtx) → FilterOp` | An operation that tests the event and never modifies it |
| `EnrichmentBuilder` | `(bool isTestMode) → pair<base::Expression, std::string>` | An enrichment expression and the name it is traced under |

`OpBuilder` is the variant of the three helper builders, and a registered helper is an
`OpBuilderEntry = tuple<ValidationInfo, OpBuilder>`: the builder plus the validation the helper imposes on its target
field.

All of them live in one `builders::RegistryType`, a `MetaRegistry<OpBuilderEntry, StageBuilder, EnrichmentBuilder>`
(`src/iregistry.hpp`): three name → builder maps (`Registry<T>`, `src/registry.hpp`) behind typed `add<T>()` /
`get<T>()`. The same name may exist once in each map. `Builder`'s constructor fills it by calling the three functions
of [register.hpp](src/register.hpp):

| Function | Registers | Names |
|----------|-----------|-------|
| `registerStageBuilders()` | `StageBuilder` | `check`, `map`, `normalize`, `parse`, `outputs`, `first_of`, `file`, `wazuh-indexer` (the keys of `builder::syntax::asset`) |
| `registerOpBuilders()` | `OpBuilderEntry` | Every helper function, plus the implicit `filter` and `map` entries used by `field: value` |
| `registerEnrichmentBuilders()` | `EnrichmentBuilder` | `geo`, and one entry per row of `ioc::kvdb::details::IOC_TYPE_TABLE` |

The registry is filled once and only read afterwards.

### Build context

Every builder receives a `builders::IBuildCtx` (`src/builders/ibuildCtx.hpp`, implemented by `BuildCtx`). It carries
what a builder may consult — the registry, the schema validator, the asset's definitions, the allowed-fields
checker, the namespace reader — and a `Context` naming what is being built (`policyName`, `originSpace`,
`assetName`, `stageName`, `opName`, the current integration and its available KVDBs, and the policy's
`indexDiscardedEvents` / `indexUnclassifiedEvents`).

The context is narrowed by **cloning**: the asset builder clones it to set the asset name and definitions, the
helper builder clones it again to set the operation name. A builder receives it as `shared_ptr<const IBuildCtx>` and
must not keep state in it.

Two flags change what a build does:

- `isTestMode()` — the policy is built for a tester session or a validation, not for production. Operations then
  return trace messages (the `RETURN_SUCCESS` / `RETURN_FAILURE` macros of `src/builders/utils.hpp` attach a trace
  only in test mode), the per-space counters are detached (see [Policy expression](#policy-expression)), the `file`
  output creates its channel on the first event instead of at build time, the default outputs of the space are not
  added, and the `wazuh-indexer` output reports a failure in the trace instead of the manager log.
- `allowMissingDependencies()` — set only by `validateAssetShallow()`, for builders that would otherwise require a
  dependency to exist in the namespace.

### From a helper call to an expression

`builders::baseHelperBuilder()` (`src/builders/baseHelper.cpp`) builds one `target: value` operation for the `check`
and `map` stages. Given the JSON value it:

1. Chooses the helper. A boolean, number or `null`, and a string that is not a helper call, use the implicit helper
   (`filter` in a check, `map` in a map); a string that is a helper call is parsed with the parsec parsers of
   `src/builders/helperParser.hpp`. An array or an object is expanded into one operation per element or member
   (`target.0`, `target.key`), joined with `And` in a check and `Chain` in a map.
2. Replaces every reference argument that names a definition by the definition's value.
3. Gets the `OpBuilderEntry` from the registry and checks its kind: a map stage accepts a `MapBuilder` or a
   `TransformBuilder`, a check accepts only a `FilterBuilder`.
4. Resolves the validation token (a static one, or the result of the entry's `DynamicValToken`) and validates the
   target field against the schema with `buildType()`. When the schema needs a check that depends on the value,
   `runType()` wraps a `MapBuilder` so the produced value is validated for every event.
5. Adapts the builder to a `TransformBuilder` with `toTransform()` and wraps the operation in a
   `base::Term<base::EngineOp>` named `<target>: <helper>(<args>)`.

Any failure is rethrown as `Failed to build operation '<name>': <cause>`.

The validation tokens, the static/dynamic split and the build-time → runtime flow are described in
[Helper Functions – Field Validation System](src/builders/README.md); read it before registering a helper.

### Allowed fields

`IAllowedFields::check(assetType, field)` says whether an asset of that type may write that field. `AllowedFields`
(`include/builder/allowedFields.hpp`) is built from a JSON document with a `name` and an `allowed_fields` object
whose keys are asset types (`decoder`, `output`, `filter`) and whose values are arrays of field paths:

- an asset type with no entry is unrestricted, and so is everything with a default-constructed `AllowedFields`;
- the root field is always allowed;
- any other field must be listed by its exact path.

The engine builds it in `main.cpp` from the store document `schema/allowed-fields/0`. The operator-facing rules and
the error texts are in
[Allowed fields per asset type](../../../../docs/ref/modules/engine/README.md#allowed-fields-per-asset-type).

Where the check runs matters when adding a helper: `mapToTransform()` performs it for every `MapBuilder`, with the
asset type taken from the first part of the asset name. A `TransformBuilder` is passed through untouched, so **each
transform helper that writes a field calls `buildCtx->allowedFields().check()` itself**.

### Asset expression

`policy::AssetBuilder` (`src/policy/assetBuilder.cpp`) builds one asset document into a `policy::Asset` — name,
expression, parents:

```
Implication <asset name>
├── And "condition"
│   ├── check stage              (if it is the first stage)
│   ├── parse|<field> stage      (if it follows; decoders only)
│   └── Term "AcceptAll"         (always; gives the SUCCESS trace)
└── And "stages"
    ├── one expression per remaining key, from its StageBuilder
    └── Term "Automapping"       (decoders only: integration name, category and decoder name into the event)
```

The document is read in order. `name` must be the first key; `metadata`, `id`, `enabled` and, for a filter, `type`
are removed wherever they are; `parents` is read only as the next key; `definitions` may appear anywhere and becomes
the asset's definitions. What remains are stages: `check` and `parse|<field>` are the condition only in the leading
positions, and every other key must be the name of a registered `StageBuilder`
(`Could not find builder for stage '<key>'` otherwise).

### Policy expression

`policy::Policy`'s constructor (`src/policy/policy.cpp`) does the whole build, with the helpers of
`src/policy/factory.cpp`:

1. `factory::buildAssets()` builds the enabled assets into four groups (`AssetPipelineStage`): decoders, pre-filters,
   post-filters, outputs.
   - Decoders come from the policy's enabled integrations, in policy order, then in each integration's order; that
     order is kept (`SubgraphData::orderedAssets`) and is the order siblings are evaluated in. A decoder listed by two
     integrations is an error. While an integration's decoders are built the context holds its name, category and
     KVDB availability map.
   - A decoder without parents gets the integration's default parent or, failing that, the policy's root decoder. The
     root decoder cannot have parents, cannot be disabled, and must be in the tree when any decoder depends on it.
   - Filters go to the pre-filter or post-filter group by their `type`.
   - Outputs are the policy's outputs and, outside test mode, the outputs the store returns for the policy's origin
     space. A space with no enabled output only logs a warning.
2. `factory::buildGraph()` makes one `Graph<base::Name, Asset>` per non-empty group, connecting each asset to its
   parents (or to the group's input node), and rejects a missing parent and a cycle.
3. `factory::buildSubgraphExpression<Op>()` turns a graph into an expression: siblings are operands of `Op`, and an
   asset with children becomes `Implication "<asset>/Node"(asset, Op "<asset>/Children")`. Decoders and filters use
   `base::Or`, outputs `base::Broadcast`.
4. `factory::buildExpression()` joins everything, and the constructor appends the unclassified-events counter:

```
Chain "policy_with_post_unclassified"
├── And <namespace id>
│   ├── phase 1   Implication "Phase1_PreFilters"(pre-filters, decoders), or Chain "Phase1_Decoders"
│   ├── And "preEnrichment"   space mapping, discarded-events filter, cleanup of decoder variables
│   ├── Chain "enrichment"    one expression per enrichment the policy lists
│   └── phase 3   Implication "Phase3_PostFilters"(post-filters, outputs), outputs alone, or post-filters alone
└── post-output unclassified counter
```

Phase 3 is absent when the policy has neither post-filters nor outputs. A policy without a decoder tree is an error
(`Policy must have at least a decoders`). The pipeline as an operator sees it is in
[Policy processing](../../../../docs/ref/modules/engine/README.md#policy-processing).

The per-space counters (discarded, discarded by pre-filter, discarded by post-filter, unclassified) come from
`fastmetrics::manager()` in production. In test mode they are a `DetachedCounter` that is never registered, so a
tester session neither moves the production counters of the space it copies nor registers metrics for a temporary
space.

The built policy reports `name()` (the namespace id), `hash()` (the stored policy's hash), `assets()` (every built
asset plus the traceable names of the enrichment steps) and `expression()`.

## Directory Structure

```
builder/
├── CMakeLists.txt               # builder::ibuilder, builder, builder::mocks, tests, benchmark
├── benchmark/                   # builder_stage_bench: the wazuh-indexer stage over the indexer client (run.sh)
├── interface/builder/
│   ├── ibuilder.hpp             # IBuilder
│   ├── ipolicy.hpp              # IPolicy
│   ├── ivalidator.hpp           # IValidator
│   └── iallowedFields.hpp       # IAllowedFields
├── include/builder/
│   ├── builder.hpp              # Builder, BuilderDeps
│   └── allowedFields.hpp        # AllowedFields
├── src/
│   ├── builder.cpp              # Builder: registry set-up, buildPolicy(), the IValidator functions
│   ├── allowedFields.cpp
│   ├── register.hpp             # The three register*Builders() functions: every helper, stage and enrichment
│   ├── iregistry.hpp            # IRegistry<T>, MetaRegistry<...>
│   ├── registry.hpp             # Registry<T>
│   ├── syntax.hpp               # Keys, anchors and name rules of assets, helpers and policies
│   ├── policy/
│   │   ├── policy.{hpp,cpp}     # Policy (IPolicy): the whole build
│   │   ├── factory.{hpp,cpp}    # buildAssets(), buildGraph(), buildSubgraphExpression(), buildExpression()
│   │   ├── assetBuilder.{hpp,cpp}, iassetBuilder.hpp
│   │   └── asset.hpp            # Asset: name, expression, parents
│   └── builders/
│       ├── README.md            # Field validation system and helper naming convention
│       ├── builders.hpp         # Builder and operation types, RegistryType
│       ├── ibuildCtx.hpp, buildCtx.hpp
│       ├── argument.hpp         # OpArg: Reference and Value
│       ├── baseHelper.{hpp,cpp} # baseHelperBuilder() and the type wrappers
│       ├── helperParser.hpp     # Parsers for helper calls and check expressions
│       ├── utils.hpp            # RETURN_SUCCESS/RETURN_FAILURE, argument assertions
│       ├── stage/               # check, map, normalize, parse, outputs, first_of, fileOutput, indexerOutput
│       ├── opfilter/            # Check helpers (FilterBuilder)
│       ├── opmap/               # Map helpers, KVDB and MMDB helpers (map and transform builders); benchmark/
│       ├── optransform/         # Transform helpers (TransformBuilder)
│       └── enrichment/          # Space mapping, discard filter, counters, geo and IOC enrichment; benchmark/
└── test/
    ├── mocks/builder/           # MockBuilder, MockPolicy, MockValidator, MockAllowedFields
    └── src/
        ├── expressionCmp.hpp
        ├── component/           # builder_test.cpp, validator_test.cpp, definitions.hpp
        └── unit/                # registry, allowedFields, policy/, builders/{stage,opfilter,opmap,optransform,enrichment}/
```

`src/builders/optransform/windows.cpp` is in the tree but not in the `builder` sources, and its registration in
`register.hpp` is commented out.

## Public Interface

### `IBuilder` (`interface/builder/ibuilder.hpp`)

```cpp
std::shared_ptr<IPolicy> buildPolicy(const cm::store::NamespaceId& namespaceId, bool isTestMode) const;
```

Builds the policy of a namespace. It throws `std::runtime_error` when the content does not build.

### `IPolicy` (`interface/builder/ipolicy.hpp`)

`name()`, `hash()`, `assets()`, `expression()` and `getGraphivzStr()`. The last one is not implemented: `Policy`
throws `std::runtime_error("Not implemented")`.

### `IValidator` (`interface/builder/ivalidator.hpp`)

The validation the CRUD layer calls. Each function returns `base::OptError`: empty on success, the first failure
otherwise.

| Function | Checks |
|----------|--------|
| `validateAsset(nsReader, assetJson)` | Builds the asset with the namespace reader and missing dependencies disallowed, then requires every parent to exist in the namespace |
| `validateAssetShallow(assetJson)` | Builds the asset with no namespace reader and missing dependencies allowed |
| `softIntegrationValidate(nsReader, integration)` | For an enabled integration: every decoder exists, every KVDB can be read, the default parent exists. A disabled integration passes |
| `softPolicyValidate(nsReader, policy)` | The root decoder exists; every integration, filter and output UUID resolves |

### `IAllowedFields` (`interface/builder/iallowedFields.hpp`)

`bool check(const base::Name& assetType, const DotPath& field) const` — see [Allowed fields](#allowed-fields).

### `Builder` and `BuilderDeps` (`include/builder/builder.hpp`)

`Builder` implements both `IBuilder` and `IValidator`. Its constructor takes the content store, the schema validator,
the definitions builder, the allowed-fields checker, a `BuilderDeps` and the engine store:

- a null `cmStore`, `schema`, `definitionsBuilder` or `allowedFields` throws `std::runtime_error`;
- `BuilderDeps` carries what the stage and helper builders capture: `logpar` and its debug level (the `parse`
  stage), `kvdbManager`, `kvdbIocManager`, `geoManager`, `logManager` and `fileOutputConfig` (the `file` output) and
  `iConnector` (the `wazuh-indexer` output, held as a `weak_ptr`);
- the engine store is used only in the constructor, to read the enrichment configuration documents
  `enrichment/geo/0` and `enrichment/ioc/0`; a document that cannot be read throws
  `Failed to register enrichment builder '<name>': unable to read configuration: …`.

## `wazuh-indexer` output stage

Source: `src/builders/stage/indexerOutput.cpp`. The stage takes an `index` name template (placeholders such as
`${wazuh.integration.category}` are replaced from the event) and posts the event to `wiconnector::IWIndexerConnector`.

At build time the name must start with `wazuh-events-v5-`, carry something after that prefix (a placeholder counts),
use only lowercase letters, digits, dots, hyphens and placeholders, and hold at most 255 characters outside its
placeholders; otherwise the stage does not build.

Per event:

1. Every placeholder field must exist in the event as a string made only of lowercase letters, digits, dots, hyphens
   and underscores, and the resulting name must be at most 255 characters; otherwise the stage fails for that event
   (the cause goes to the trace in test mode, to a throttled `WARNING` without event content otherwise).
2. Outside test mode, `index(std::move(finalIndexName), event->str())` hands the name and the serialized event over by
   value; the connector posts them to the `events` bucket of the indexer client without a shared lock. The call never
   blocks and never throws: a full or closed bucket drops the event, counted in `indexer.events.dropped`.
3. In test mode (the tester runs, `POST /logtest` and `POST /_internal/tester/run/post`; `isTestMode`), step 1 runs as usual but the event is **not** indexed; see
   [Indexer connector](../../../../docs/ref/modules/engine/configuration.md#indexer-connector-settings) for the operator contract.
   Building the stage in test mode does not require a connector (outside test mode an empty weak pointer throws
   `The indexer client is not available`).

## Stage benchmark (`benchmark/`)

`builder_stage_bench` measures what one event costs the router worker that runs the real `wazuh-indexer` stage,
over `wiconnector::WIndexerConnector` on the engine's indexer client runtime, against the in-process fake of the
`indexer_client` benches. `--mode stage` times the stage's operation; `--mode index` times
`IWIndexerConnector::index()` alone. The v1 side (a frozen copy of the earlier write path) was removed with the v1
library.

- **Build**: the target exists only with `ENGINE_BUILD_BENCHMARK=ON` (`make ... ENGINE_TEST=y`), and the numbers
  are only meaningful in a Release (or RelWithDebInfo) tree; `cmake --build <tree> --target builder_stage_bench`.
- **Run**: `benchmark/run.sh --bench <path to builder_stage_bench> --out <prefix>` runs P = 1 and P = 8 and writes
  `<prefix>.csv`, `<prefix>.log` and `<prefix>-summary.txt`. It never builds; `--selfcheck` is a short smoke run.
- **Regime**: P producers run bursts of 1000 events; between bursts the backlog (the sum of the buckets'
  `retainedBytes`, not their charge, which adds the 2048-byte result reserve of every queued event) must fall below a
  4 MiB watermark. Each event is charged its payload plus the 2048-byte reserve, so with the ~360-byte corpus event
  the 64 MiB `events` quota fills with 10-11 MiB of payload; with the 4 MiB watermark the backlog plus a whole P = 8
  burst stays near 47 MiB of charge, and a `static_assert` in `stageBench.cpp` keeps it under the quota. Larger
  `--event-file` events or more than 8 producers are not covered: a drop shows as `lost > 0` and the row is invalid.
- The stage time is a diagnostic: the performance gate is the engine's end-to-end A/B.

## Extension Points

The files that move together. A step skipped here is usually caught by a different lane than the one that built
your change.

### Adding or renaming a helper function

1. **Implementation** — a `FilterBuilder`, `MapBuilder` or `TransformBuilder` beside its family in
   `src/builders/opfilter/`, `src/builders/opmap/` or `src/builders/optransform/` (the directories group helpers by
   topic; `opmap/` also holds transform builders); a new `.cpp` joins the `builder` sources in `CMakeLists.txt`. Use
   `utils::assertSize()` / `assertRef()` / `assertValue()` for the arguments, the `RETURN_*` macros for results, and
   for a transform helper that writes a field, the allowed-fields check.
2. **Registration** — one `registry->template add<builders::OpBuilderEntry>("<name>", {<validation>, <builder>})`
   in `registerOpBuilders()` of [register.hpp](src/register.hpp), with the validation token the target field needs
   ([field validation system](src/builders/README.md)). The name follows the
   [naming convention](src/builders/README.md#naming-convention), whose copy for content authors is in the engine
   book's [Helper functions](../../../../docs/ref/modules/engine/README.md#helper-functions) — edit both.
3. **Unit test** — a file under `test/src/unit/builders/<kind>/`, added to the `builder_utest` sources.
4. **Description** — `src/engine/test/helper_tests/helpers_description/<check|map|transform>/<name>.yml`, with the
   same name ([how to write one](../../test/helper_tests/README.md)). The end-to-end helper tests are generated from
   it.
5. **Reference** — regenerate
   [ref-helper-functions.md](../../../../docs/ref/modules/engine/ref-helper-functions.md) with
   `engine-helper-test generate-doc`; never edit it by hand.

Steps 2, 4 and 5 are tied by CI: [check_registry.py](../../test/helper_tests/check_registry.py) extracts every
`add<builders::OpBuilderEntry>("<name>"` from `register.hpp` with a regular expression and requires that set, minus
`filter` and `map`, to equal the set of description file names; a later step diffs the generated reference against
the committed one. Because the guard reads the source as text, keep each registration in that literal form (the name
as a string literal right after the opening parenthesis) — a name built at run time or passed through a variable is
invisible to it.

A rename has no alias: the registry has one name per helper, so content using the old name stops building with
`Operation builder '<name>' not found`.

### Adding a stage

1. A key constant in `builder::syntax::asset` (`src/syntax.hpp`).
2. The `StageBuilder` in `src/builders/stage/` and its `.cpp` in `CMakeLists.txt`.
3. Its registration in `registerStageBuilders()`; a dependency it needs is a new `BuilderDeps` member, set in
   `main.cpp`.
4. Where it may appear. `AssetBuilder` accepts any registered stage as a top-level key. `normalize` accepts only
   `check`, `parse` and `map` inside a block, in that order and with at most one `parse`
   (`src/builders/stage/normalize.cpp`); `outputs` resolves each item's key as a stage builder; `first_of` accepts only
   `file` and `wazuh-indexer` in a `then`. A new stage is not reachable from those until their lists change.
5. A unit test under `test/src/unit/builders/stage/`, and the
   [Stages](../../../../docs/ref/modules/engine/README.md#stages) section of the engine book.

### Adding an enrichment

Register an `EnrichmentBuilder` in `registerEnrichmentBuilders()`; its configuration is an engine store document
read at construction. A policy enables it by listing its registered name in its enrichments.

## CMake Targets

| Target | Alias | Type | Description |
|--------|-------|------|-------------|
| `builder_ibuilder` | `builder::ibuilder` | INTERFACE | `interface/`. Depends on `base` and `cmstore::icmstore`. |
| `builder` | — | STATIC | Implementation. PUBLIC: `builder::ibuilder`, `defs::idefinitions`, `schemf::ischema`, `base`, `kvdbstore::ikvdb`, `iockvdb::ikvdb`, `store::istore`, `geo::igeo`, `streamlogger::istreamlogger`, `wIndexerConnector::iwIndexerConnector`, `fastmetrics::ifastmetrics`, `logpar`. PRIVATE: `re2::re2`, `logicexpr`, `date::date`. |
| `builder_mocks` | `builder::mocks` | INTERFACE | GMock mocks of the four interfaces (`test/mocks/`). Depends on `GTest::gmock`, `builder::ibuilder`. |
| `builder_utest` | — | EXECUTABLE | Unit tests. |
| `builder_ctest` | — | EXECUTABLE | Component tests. |
| `builder_benchmark` | — | EXECUTABLE | Google Benchmark binaries of the geo enrichment and two map helpers; only with `ENGINE_BUILD_BENCHMARK`. |
| `builder_stage_bench` | — | EXECUTABLE | The [stage benchmark](#stage-benchmark-benchmark) (`benchmark/`); only with `ENGINE_BUILD_BENCHMARK`. |

Who links them:

- `builder::ibuilder` — `router::router` (it calls `IBuilder::buildPolicy()` from its environment builder) and
  `cmcrud::cmcrud` (it calls `IValidator`).
- `builder` — the `wazuh-engine` executable only; `main.cpp` constructs the one `builder::Builder` and hands it to the
  router as `IBuilder` and to the CRUD service as `IValidator`.
- `builder::mocks` — the tests of `router`, `cmcrud` and `api/cmcrud`.

The implementation's private include directories are `src/` and `include/builder/`, so files inside the module
include `"builders/types.hpp"` or `"builder.hpp"` directly; nothing under `src/` is visible to another module.

## Invariants

- **Errors at build time are exceptions; errors at run time are results.** A builder throws `std::runtime_error`
  for a definition it cannot build. The operation it returns must not throw: it returns a
  `base::result` success or failure.
- **Do not assume one thread.** What an operation captures and shares beyond the event — a writer, a counter, the
  indexer connector, a KVDB handler — is used from the router's worker threads; keep it immutable or synchronized
  (the `file` output guards its lazily created writer with a mutex).
- **Traces only in test mode.** Build the trace text when the operation is built, capture `isTestMode()`, and return
  through `RETURN_SUCCESS` / `RETURN_FAILURE`, so production events carry no trace strings.
- **Every helper is registered with the validation its target field needs**; the choice of token is explained in
  the [field validation system](src/builders/README.md).
- **Check allowed fields in every transform helper that writes** — the generic wrapper does it only for map helpers.
- **The registry is immutable after construction.** Register in `register.hpp`, nowhere else.
- **Sibling order is content order.** `buildAssets()` and `buildSubgraph()` preserve the order integrations and
  decoders are listed in; do not replace the ordered containers with unordered iteration.
- **A test-mode build leaves nothing behind.** It must not register metrics, create output channels or write to the
  indexer: policy validation builds a policy only to see whether it builds.
- **Helper names are an external contract.** They appear in user content, in the description files and in the
  published reference.

## Error Handling

- `Builder::buildPolicy()` and everything under it throw `std::runtime_error`. Each layer adds its context while
  rethrowing — `Failed to build operation '<target>: <helper>(<args>)': …` from the helper builder,
  `Error building decoder <name> from integration '<integration>': …` (or `Error building Filter <name>: …`,
  `Error building Output <name>: …`) from `buildAssets()` — so the message names the asset and the operation.
  A `check` written as a string adds `Stage 'check' failed to build expression '<text>': …`, with the text as
  written in the asset; what follows comes from `logicexpr`, which parses the string after the definitions are
  replaced (a syntax error, or `Expression nesting depth exceeds the limit (256)` for more than 256 nested operators).
  The module does not log it; the caller does.
- `validateAsset()` and `validateAssetShallow()` catch `std::exception` and return its message as the
  `base::OptError`.
- Registry look-ups return `base::RespOrError`; a missing stage or helper is turned into an exception by the caller
  (`Could not find builder for stage '<key>'`, `Operation builder '<name>' not found`).
- `AllowedFields`'s constructor throws `std::runtime_error` for a malformed document (not an object, no `name`, no
  `allowed_fields`, a key that is not `decoder`, `output` or `filter`, a value that is not an array of strings).
- At run time the `wazuh-indexer` output logs an event it could not index as a throttled `WARNING`, without event
  content; `buildAssets()` logs a `WARNING` for a space with no enabled output. The module logs nothing else on the
  event path.

## Testing

### Unit Tests (`builder_utest`)

| Files | Verify |
|-------|--------|
| `test/src/unit/registry_test.cpp` | `Registry` add/get and their errors, `MetaRegistry`, the mocks, and that `registerOpBuilders()` and `registerStageBuilders()` run against a registry (the enrichment registration is not covered there) |
| `test/src/unit/allowedFields_test.cpp` | Construction from valid and malformed documents; `check()` for listed, unlisted and root fields and unknown asset types |
| `test/src/unit/policy/assetBuilder_test.cpp` | Name and parents parsing, and the expression built from an asset document |
| `test/src/unit/policy/factory_test.cpp` | `buildAssets()` (order, duplicates, root-decoder rules, outputs), `buildSubgraph()`, `buildGraph()`, cycle detection, `buildExpression()` |
| `test/src/unit/builders/baseHelper_test.cpp`, `helperParser_test.cpp`, `baseBuilders_test.cpp` | The helper builder pipeline, the helper-call parsers, and the parameterized build/operate fixtures the helper tests instantiate |
| `test/src/unit/builders/dateNanosCompat_test.cpp` | Schema type compatibility through the production path (real `Schema` and registry) |
| `test/src/unit/builders/arrayHelpersMemory_test.cpp` | The per-event array helpers under an address-space cap |
| `test/src/unit/builders/{opfilter,opmap,optransform}/` | One file per helper family: build-time argument and type errors, run-time results |
| `test/src/unit/builders/stage/` | Each stage builder; `check_test.cpp` also builds `check` strings with real `defs::Definitions`, on each side of the nesting limit once the definitions are replaced |
| `test/src/unit/builders/enrichment/` | Geo and IOC enrichment and the pre-enrichment steps |

`builder_utest` links the real `schemf` and `defs`, and the mocks of the other modules.

### Component Tests (`builder_ctest`)

`test/src/component/builder_test.cpp` builds whole policies through `Builder::buildPolicy()` against a mocked
content store and compares the resulting expression (including the per-space counters in production and test
mode); `validator_test.cpp` covers the four `IValidator` functions. `definitions.hpp` holds their fixtures.

### End-to-end

Every helper is run end to end, in a real engine, by the generated helper tests
([helper_tests](../../test/helper_tests/README.md)), and assets as a whole by the engine integration tests under
`src/engine/test/integration_tests`.

### Running Tests

The test executables exist only when the engine is configured with tests (`ENGINE_BUILD_TEST`, e.g. via
`make … ENGINE_TEST=y`); they are registered with `gtest_discover_tests`.

```bash
make -C src -j TARGET=manager ENGINE_TEST=y      # from the repository root; ENGINE_TEST sticks in the cache
src/build/engine/source/builder/builder_utest
src/build/engine/source/builder/builder_ctest
```

CI lanes:

| Workflow | Runs |
|----------|------|
| `.github/workflows/5_testunit_engine.yml` | `builder_utest` and `builder_ctest` with the whole engine suite, once under AddressSanitizer and once under ThreadSanitizer; fires on `src/engine/source/**` |
| `.github/workflows/5_testintegration_engine.yml` | The `helper_tests` job: description validation, `check_registry.py`, the generated helper tests, and the diff of the generated reference; also the engine integration tests. It ignores changes under a module's `test/` and `benchmark/` directories |
| `.github/workflows/5_codelinter_clangformat.yml` | Formatting of every `.cpp`/`.hpp` under `src/engine` |

Lane reproduction: [docs/dev/test-execution.md](../../../../docs/dev/test-execution.md#engine).

## Known Limitations

- `IPolicy::getGraphivzStr()` is not implemented (`Policy` and `factory::PolicyGraph` throw `Not implemented`).
- An enrichment name listed by a policy and not found in the registry is skipped silently; the code that would
  reject it is unreachable behind a `continue` marked as a TODO.
- `MetaRegistry::add()` discards the error of the typed registry, so registering a name twice keeps the first entry
  and reports nothing. Nothing checks `register.hpp` for duplicate names.
- The asset type is derived from the first part of the asset name (`decoder/…`, `filter/…`, `output/…`), both for
  the `parse` restriction and for the allowed-fields check; `assetBuilder.cpp` carries a TODO to stop relying on it.
- `metadata` is dropped unread when an asset is built.
- `softPolicyValidate()` names the policy by its namespace id, not by its title.
- The Windows SID helper (`src/builders/optransform/windows.cpp`) is neither compiled nor registered.
- `check_registry.py` compares names only: it does not verify that a helper's kind matches the directory of its
  description, nor that a registration carries the right validation token.

## Related Documentation

- [Helper Functions – Field Validation System](src/builders/README.md) — validation tokens, build-time and runtime
  validation, and the helper naming convention.
- [schemf](../schemf/README.md) — the schema and `IValidator` the builder validates against.
- [bk](../bk/README.md) and [base](../base/README.md) — the expression types the builder emits and how they run.
- [logicexpr](../logicexpr/README.md) — the logical expressions of the `check` stage.
- [defs](../defs/README.md) — asset definitions.
- [router](../router/README.md) and [cmcrud](../cmcrud/README.md) — the two consumers.
- [Engine helper test](../../test/helper_tests/README.md) — description files, generated tests and the generated
  reference.
