# cmcrud

## Overview

The **cmcrud** module is the **CRUD service layer** for the Wazuh engine's Content Manager. It sits between the API handlers (`api/cmcrud`), the content synchronization service (`cmsync`) and the underlying `cmstore`, mediating create / read / update / delete operations on namespaces, policies, and resources (decoders, filters, outputs, integrations, KVDBs).

Before a mutation reaches the store, `cmcrud` receives a structured `json::Json` payload, applies type-specific adaptations (canonical field ordering for assets), and delegates structural validation to `builder::IValidator` (the `builder::Builder` instance in production). The bulk import paths can skip that validation (`force` / `softValidation`); see [Namespace Import](#namespace-import).

The routes that reach this module (`/_internal/content/*` and the public `/content/validate/*` routes) are documented for operators in the engine's [private API reference](../../../../docs/ref/modules/engine/private-api-reference.md) and [public API reference](../../../../docs/ref/modules/engine/public-api-reference.md).

## Architecture

```
  ┌────────────────┐      ┌────────────────┐
  │  api/cmcrud    │      │    cmsync       │
  │  (HTTP layer)  │      │ (sync service)  │
  └───────┬────────┘      └───────┬─────────┘
          │  ICrudService         │  ICrudService
          ▼                       ▼
  ┌──────────────────────────────────────────┐
  │              CrudService                 │
  │                                          │
  │  • Structured JSON handling              │
  │  • Asset adaptation (canonical ordering) │
  │  • Validation delegation                 │
  │  • Import orchestration with rollback    │
  │  • KVDB cache invalidation               │
  └──────┬───────────────┬───────────────┬───┘
         │ ICMStore      │ IValidator    │ IKVDBManager
         ▼               ▼               ▼
  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐
  │   cmstore    │ │   builder    │ │  kvdbstore   │
  │ (persistent  │ │ (structural  │ │ (loaded KVDB │
  │  content)    │ │  validation) │ │  copies)     │
  └──────────────┘ └──────────────┘ └──────────────┘
```

## Key Concepts

### Validation-Before-Mutation

The single-resource mutations (`upsertPolicy`, `upsertResource`) always validate before writing. Depending on the resource type `CrudService` calls:

| Resource Type | Validation Path |
|---|---|
| **Policy** | `IValidator::softPolicyValidate()` |
| **Integration** | `IValidator::softIntegrationValidate()` |
| **Asset** (decoder / filter / output) | `IValidator::validateAsset()` |
| **KVDB** | Parsed via `cm::store::dataType::KVDB::fromJson()` (structural check only) |

A failed `base::OptError` from the validator is turned into `std::runtime_error` by `throwIfError()`. On the import paths the `force` / `softValidation` flag skips the validator calls; the structural checks (adapter, name prefix, `fromJson` with a required UUID for integrations and KVDBs) still run. An asset's `/id` is required only by the JSON-document import and by `validateResource` (`assetUuidFromJson`); `upsertResource` and the vector import accept an asset without one: `CMStoreNS` generates it on create, and an update by name still needs the stored `/id` (`updateResourceByName`).

### Asset Adaptation

Before storing an asset, its JSON representation is run through a type-specific *adapter* from `cmstore/detail.hpp`:

- `cm::store::detail::adaptDecoder()` — decoders
- `cm::store::detail::adaptFilter()` — filters
- `cm::store::detail::adaptOutput()` — outputs

Each adapter rebuilds the document with its known keys in a fixed order and drops every key it does not know, without an error: for a decoder it keeps `name`, `parents`, `definitions`, `check`, one `parse|<field>` key, `normalize` (each block reduced to `check`, one `parse|<field>` and `map`), `enabled` and `id`, so a decoder's `metadata` is not stored; a filter keeps `name`, `parents`, `definitions`, `type` (a required string), `check`, `enabled` and `id`; an output keeps `name`, `parents`, `definitions`, `outputs` (a `first_of` element reduced to its `check`/`then` entries), `enabled` and `id`. Every adapter requires a boolean `enabled`, refuses a second `parse|` key at the top level or in a normalize block, and checks a `name`, when present, has exactly three parts `<type>/<name>/<version>` with the matching prefix (`CrudService` then requires the name through `assetNameFromJson`). This gives a deterministic serialisation regardless of the order in which the caller supplied the fields. The silent drop is what the code does today; whether `metadata` should survive is unresolved (see [cmstore Asset Adaptation](../cmstore/README.md#asset-adaptation)).

### Namespace Import

Import only targets a **new** namespace: both overloads throw if `nsId` already exists. Resources are ingested in a fixed order so that references resolve:

1. **KVDBs**
2. **Decoders**
3. **Filters**
4. **Outputs** (JSON-document overload only)
5. **Integrations**
6. **Policy**

Two overloads exist:

| Overload | Input | Caller | Rollback |
|---|---|---|---|
| `importNamespace(nsId, jsonDocument, originSpace, force)` | One JSON document `{"policy": {…}, "resources": {"kvdbs", "decoders", "filters", "outputs", "integrations"}}` | `api/cmcrud`: `namespaceImport`, and `policyValidate` (`POST /content/validate/policy`) into a temporary namespace with `force=true` | Internal: the `bestEffortDelete` lambda deletes the namespace if any step fails after it was created |
| `importNamespace(nsId, kvdbs, decoders, filters, integrations, policy, softValidation)` | Pre-parsed component vectors (no outputs) | `cmsync` (always `softValidation=true`) | None internally; `cmsync` deletes the namespace itself when the call throws |

## Directory Structure

```
cmcrud/
├── CMakeLists.txt
├── README.md
├── interface/cmcrud/
│   └── icmcrudservice.hpp          # ICrudService pure-virtual interface + ResourceSummary
├── include/cmcrud/
│   └── cmcrudservice.hpp           # CrudService concrete implementation header
├── src/
│   └── cmcrudservice.cpp           # Implementation
└── test/
    ├── mocks/cmcrud/
    │   └── mockcmcrud.hpp          # GMock mock (MockCrudService)
    └── src/
        ├── unit/cmcrudservice_test.cpp
        └── component/cmcrud_test.cpp
```

## Public Interface

### `ICrudService` (namespace `cm::crud`)

```cpp
class ICrudService
{
public:
    virtual ~ICrudService() = default;

    // ── Namespaces ─────────────────────────────────────────
    virtual std::vector<cm::store::NamespaceId> listNamespaces() const = 0;
    virtual void createNamespace(const cm::store::NamespaceId& nsId) = 0;
    virtual bool existsNamespace(const cm::store::NamespaceId& nsId) const = 0;
    virtual void deleteNamespace(const cm::store::NamespaceId& nsId) = 0;

    virtual cm::store::dataType::Policy
    importNamespace(const cm::store::NamespaceId& nsId,
                    std::string_view jsonDocument,
                    std::string_view originSpace,
                    bool force) = 0;

    virtual void
    importNamespace(const cm::store::NamespaceId& nsId,
                    const std::vector<json::Json>& kvdbs,
                    const std::vector<json::Json>& decoders,
                    const std::vector<json::Json>& filters,
                    const std::vector<json::Json>& integrations,
                    const json::Json& policy,
                    bool softValidation) = 0;

    // ── Policy ─────────────────────────────────────────────
    virtual void upsertPolicy(const cm::store::NamespaceId& nsId,
                              const json::Json& policy) = 0;
    virtual void deletePolicy(const cm::store::NamespaceId& nsId) = 0;

    // ── Generic Resources ──────────────────────────────────
    virtual std::vector<ResourceSummary>
    listResources(const cm::store::NamespaceId& nsId,
                  cm::store::ResourceType type) const = 0;

    virtual json::Json
    getResourceByUUID(const cm::store::NamespaceId& nsId,
                      const std::string& uuid) const = 0;

    virtual void
    upsertResource(const cm::store::NamespaceId& nsId,
                   cm::store::ResourceType type,
                   const json::Json& resource) = 0;

    virtual void
    deleteResourceByUUID(const cm::store::NamespaceId& nsId,
                         const std::string& uuid) = 0;

    virtual void
    validateResource(cm::store::ResourceType type,
                     const json::Json& payload) = 0;
};
```

Methods signal failure by throwing `std::runtime_error`, its message prefixed with the operation (`Failed to upsert resource of type '…' in namespace '…': …`); caller-supplied values in the prefix are cut by `truncateForMessage`. `listNamespaces`, `existsNamespace` and the vector `importNamespace` add no prefix: they let the store's or the adapter's exception through.

### `ResourceSummary`

```cpp
struct ResourceSummary
{
    std::string uuid;   // Resource UUID (unique within namespace)
    std::string name;   // Logical name, e.g. "decoder/apache_access"
};
```

## Implementation Details

### `CrudService`

```cpp
class CrudService final : public ICrudService
{
public:
    CrudService(const std::shared_ptr<cm::store::ICMStore>& store,
                const std::shared_ptr<builder::IValidator>& validator,
                const std::shared_ptr<kvdbstore::IKVDBManager>& kvdbManager);
    // ...
private:
    std::weak_ptr<cm::store::ICMStore> m_store;
    std::weak_ptr<builder::IValidator> m_validator;
    std::weak_ptr<kvdbstore::IKVDBManager> m_kvdbManager;

    std::shared_ptr<cm::store::ICMStore> getStore() const;
    std::shared_ptr<builder::IValidator> getValidator() const;

    void validatePolicy(nsReader, policy) const;
    void validateIntegration(nsReader, integration) const;
    void validateAsset(nsReader, assetJson) const;

    std::shared_ptr<cm::store::ICMStoreNSReader> getNamespaceStoreView(nsId) const;
    std::shared_ptr<cm::store::ICMstoreNS>       getNamespaceStore(nsId) const;

    auto changeStore(nsId, change) const;
    void updateByUUID(nsId, ns, uuid, name, content) const;
    void forgetLoadedKvdb(nsId, name) const noexcept;
    void forgetLoadedKvdbs(nsId) const noexcept;
};
```

The constructor throws `std::invalid_argument` on a null store, validator or KVDB manager. Dependencies are held as `std::weak_ptr`; `getStore()` / `getValidator()` lock them and throw `std::runtime_error` (`CMStore is no longer available`, `Validator is no longer available`) once the owner has released them. `forgetLoadedKvdb()` / `forgetLoadedKvdbs()` do nothing once the KVDB manager is gone: it has no loaded copy left. `getNamespaceStore*()` throw `Namespace '<ns>' does not exist` when the store returns no handle; the production `CMStore` throws `Namespace does not exist: <ns>` itself first.

### Anonymous-Namespace Helpers (`cmcrudservice.cpp`)

| Helper | Purpose |
|---|---|
| `assetUuidFromJson(json, name)` | Reads `/id`; throws if missing, empty or not a valid resource id (`base::utils::generators::isValidResourceId`) |
| `assetNameFromJson(json)` | Reads `/name` as `base::Name`; throws if missing or empty |
| `throwIfError(base::OptError, context)` | Converts an `OptError` into a thrown `std::runtime_error` |
| `policyFromDocument(const json::Json&)` | `cm::store::dataType::Policy::fromJson` |
| `integrationFromDocument(const json::Json&, bool requireUUID)` | `cm::store::dataType::Integration::fromJson` |
| `kvdbFromDocument(const json::Json&, bool requireUUID)` | `cm::store::dataType::KVDB::fromJson` |
| `existsByUUIDWithType(nsReader, uuid, type)` | True if the UUID exists with this type; throws `UUID '…' already belongs to <type> '…'` if it belongs to another type (the store updates by UUID whatever owns it) |

### Key Flows

#### `upsertResource`

1. Resolve the namespace (`getNamespaceStore`).
2. Branch by `ResourceType`:
   - **INTEGRATION** — `integrationFromDocument(…, requireUUID=false)`, `validateIntegration()`, then `updateResourceByUUID(uuid, name, …)` if `existsByUUIDWithType()` else `createResource`. A title (`/metadata/title`) that differs from the stored name renames the integration: the store moves its file, its name index entry and the lookups by name to the new title, and refuses a title another integration already has.
   - **KVDB** — `kvdbFromDocument(…, requireUUID=false)` (no validator call), then update by UUID or create, same rule; a new title renames the KVDB the same way. A decoder that still calls `kvdb_lookup` with the old name no longer builds. After the store call the loaded copy of the KVDB is invalidated in `kvdbstore` (the name the store reports it had, and the new name after a rename), so the next build of a route or tester session reads the stored content; see [KVDB cache invalidation](#kvdb-cache-invalidation).
   - **DECODER / FILTER / OUTPUT** — adapt via `adaptDecoder/Filter/Output()`, check the name prefix matches the type, `validateAsset()`, then `updateResourceByName` if `assetExistsByName()` else `createResource`.
3. On any failure, throw `std::runtime_error`.

#### KVDB cache invalidation

`kvdbstore::KVDBManager` keeps one loaded copy per namespace and KVDB name for as long as an environment uses it and nothing invalidates it, and a reload builds the new environment while the old one still runs. `CrudService` therefore tells the manager, after the store call and never before:

| Operation | Call |
|---|---|
| `upsertResource` that creates a KVDB | `invalidate(nsId, name)` |
| `upsertResource` that updates a KVDB or an integration by UUID | If the store reports that the resource it updated is a KVDB: `invalidate(nsId, previousName)`, and `invalidate(nsId, name)` when the update renamed it. Nothing for an integration |
| `deleteResourceByUUID` | If the store reports that it deleted a KVDB: `invalidate(nsId, name)`. Nothing for another type |
| `deleteNamespace`, and the rollback of a failed `importNamespace` | `invalidateNamespace(nsId)` |
| Any of the store calls above throws | `invalidateNamespace(nsId)`, and the exception continues |

Two rules decide what is invalidated:

- **The store says what it changed.** `updateResourceByUUID` and `deleteResourceByUUID` return the name and type the resource had, resolved under the same lock as the change. `CrudService` invalidates from that answer (`updateByUUID`, `deleteResourceByUUID`) and not from the lookup it makes before the call, which only chooses between update and create and rejects a UUID of another type. Between that lookup and the store call another request can rename or delete the resource, or delete it and create a resource of another type with the same UUID; the answer of the store is still the resource that was changed. No lock of `CrudService` is involved.
- **A store call that throws invalidates the whole namespace.** The store writes or removes the resource file before the index of the namespace, so a call that fails may have been applied in part, and the exception does not say to which resource. The helper `changeStore(nsId, change)` calls `invalidateNamespace` and rethrows. A call the store refuses without changing anything (an unknown UUID, a name that is taken) takes the same path. It costs one more read of the store for the next build of each KVDB of that namespace, and, as every invalidation does, a build that was reading any KVDB at that moment keeps a copy no other build shares. An operation refused before any store call (an invalid payload, a UUID that belongs to another type) invalidates nothing.

Both calls of `IKVDBManager` are `noexcept`, so an invalidation never replaces the exception of the store call. If the KVDB manager is gone the invalidation is skipped and the operation still succeeds.

Environments already built keep the copy they have: the change reaches a tester session or a route when it is reloaded (`/_internal/tester/session/reload`, `/_internal/router/route/reload`).

#### `importNamespace` (JSON document)

1. Reject an existing `nsId`.
2. Parse `jsonDocument`; the root must have exactly the two object keys `policy` and `resources`.
3. Create the namespace; from here any exception triggers `bestEffortDelete` (a failed rollback is logged as a warning).
4. Import `/resources/kvdbs`, `decoders`, `filters`, `outputs`, `integrations` in that order (an absent array is skipped). Integrations and KVDBs need a UUID and a valid name part; assets need `/id`, a valid name and a matching prefix.
5. Unless `force == true`, validate each integration, asset and the policy.
6. Set the policy's origin space when `originSpace` is not empty, upsert it, and return the stored `Policy`.

#### `getResourceByUUID`

1. Resolve the UUID to `{name, type}` via the namespace reader.
2. Load the typed object (integration / KVDB via their `toJson()`, decoder / filter / output via `getAssetByUUID`).
3. Return it as `json::Json`.

#### `validateResource`

No namespace is involved.

1. **DECODER / FILTER**: adapt the payload, require `/id`, check the name prefix, call `validator->validateAssetShallow()`.
2. **INTEGRATION**: `Integration::fromJson(…, requireUUID=true)` and a valid name part.
3. **KVDB**: `KVDB::fromJson(…, requireUUID=true)` and a valid name part.
4. Any other type (including **OUTPUT**) throws `Unsupported resource type`. The `POST /content/validate/resource` handler never reaches this case: it answers `Unsupported value for /type` for `output` as for an unknown type.

## CMake Targets

| Target | Type | Alias | Links |
|---|---|---|---|
| `cmcrud_icmcrud` | INTERFACE | `cmcrud::icmcrud` | `base`, `cmstore::icmstore` |
| `cmcrud_cmcrud` | STATIC | `cmcrud::cmcrud` | `cmcrud::icmcrud`, `builder::ibuilder`, `kvdbstore::ikvdb` (public); `yml` (private) |
| `cmcrud_mocks` | INTERFACE | `cmcrud::mocks` | `cmcrud::icmcrud`, `GTest::gmock` |
| `cmcrud_utest` | Executable | — | `cmcrud::cmcrud`, `cmcrud::mocks`, `cmstore::mocks`, `builder::mocks`, `kvdbstore::mocks`, `GTest::gtest_main`, `GTest::gmock` |
| `cmcrud_ctest` | Executable | — | same as `cmcrud_utest` |

The mocks and test executables exist only when `ENGINE_BUILD_TEST` is on.

## Testing

- **Unit tests** (`test/src/unit/cmcrudservice_test.cpp`) — `CrudService` methods with mocked `ICMStore`, `IValidator` and `IKVDBManager`, including which changes invalidate a loaded KVDB: the name the store reports and not the one looked up before, both names after a rename, nothing for another resource type, and the whole namespace when the store call throws.
- **Component tests** (`test/src/component/cmcrud_test.cpp`) — import flows and resource lifecycle, still over the mocks.
- **Mock** (`test/mocks/cmcrud/mockcmcrud.hpp`) — `MockCrudService` implements `ICrudService` with GMock macros for downstream consumers' tests (`api/cmcrud`, `cmsync`).

## Consumers

| Module | Dependency | Role |
|---|---|---|
| `api/cmcrud` | `cmcrud::icmcrud` | API handlers that expose namespace and resource CRUD, namespace import and resource validation |
| `cmsync` | `cmcrud::icmcrud` | Content synchronization service that imports each space downloaded from `wazuh-indexer` |
| `main.cpp` | `cmcrud::cmcrud` | Creates the `CrudService` with `cmStore`, the `builder::Builder` as validator and the `kvdbstore::KVDBManager`, and hands it to `cmsync` and the API handlers |
