# Wazuh Engine API — Developer Guide

## Overview

The Wazuh Engine exposes an internal HTTP API over a **Unix Domain Socket (UDS)**. This API is the control plane for the engine: it handles routing, testing, content management, event dumping, geolocation, IOC synchronization, metrics, status, and more. Event ingestion (`POST /events/enriched`) is served by a second server on its own socket and is described in [Event ingestion](#event-ingestion).

The API system spans five tightly-coupled locations in the repository:

| Layer | Path (relative to repo root) | Language | Role |
|-------|------|----------|------|
| **Proto definitions** | `src/engine/source/proto/src/*.proto` | Protobuf | Single source of truth for request/response schemas |
| **C++ Handlers** | `src/engine/source/api/` | C++ | HTTP handler implementations (this directory) |
| **Python transport library** | `src/engine/tools/api-communication/` | Python | Low-level client: proto→JSON over UDS |
| **Python CLI tools** | `src/engine/tools/engine-suite/` | Python | CLI commands that exercise the API |
| **OpenAPI specs** | `docs/ref/modules/engine/{public-api,private-api,spec-events}.yaml` | YAML | Public, private and event-ingestion API contracts (OpenAPI 3.0.3) |

### Communication Architecture

```
┌──────────────────────┐     HTTP/JSON over UDS      ┌───────────────────────────┐
│  Python CLI tools    │  ─────────────────────────► │  wazuh-manager-analysisd  │
│  (engine-suite)      │  ◄───────────────────────── │  (httpsrv::Server)        │
│                      │                             │                           │
│  Uses APIClient      │   Unix socket path          │  HTTP server on UDS,      │
│  from                │                             │  routes to handler        │
│  api-communication   │                             │  functions                │
└──────────────────────┘                             └───────────────────────────┘
```

On a manager the socket is `/var/wazuh-manager/queue/sockets/engine-api-http.sock` (setting
`analysisd.server_api_socket`, env `WAZUH_SERVER_API_SOCKET`).

**Control-plane wire format**: Messages are serialized as **JSON** (not binary protobuf). Protobuf is used as a **schema and validation layer** on both sides:
- **C++ side**: `eMessage::eMessageFromJson` / `eMessageToJson` converts between protobuf objects and JSON strings. Use `eMessageToJson` for response serialization; request handlers that need a `json::Json` payload should parse `req.body` and extract the relevant subtree directly. A `google.protobuf.Struct` holds every number as a double, so a response that must return free-form JSON with exact integers adds it to the serialised body, as the tester run handlers do (`runResponse` in `tester/src/handlers.cpp`).
- **Python side**: `google.protobuf.json_format.MessageToDict` / `ParseDict` converts between protobuf objects and Python dicts, which are then JSON-serialized via `json.dumps`.

---

## Raw event ingestion

The separate `engine-ingest-http.sock` serves `POST /events/enriched` using raw H/E batches,
implemented by `event/src/handlers.cpp` and `event/include/api/event/ndJsonParser.hpp`.
Every producer supplies exactly one canonical `X-Wazuh-Agent-Id`; the parser passes it to the cache
and never derives it from the body. A producer may add one `X-Wazuh-Agent-Metadata` (the agent's name and
groups as its registry holds them); the handler passes it to the cache too, which writes it over
`wazuh.agent.name` and `wazuh.agent.groups` of the header, and a repeated one is an identity failure.
Identity failures preserve their typed exception through parser
wrapping and are counted once at the HTTP boundary. Other parse/hook failures remain ordinary 400s.
See the [events specification](../../../../docs/ref/modules/engine/spec-events.yaml) for the contract,
local trust assumptions and migration requirements. This route does not use protobuf messages.

## Directory Structure (this directory)

```
api/
├── CMakeLists.txt                              # INTERFACE library linking all sub-modules
├── README.md                                   # This document
├── include/api/handlers.hpp                    # Umbrella header (status has its own: api/status/handlers.hpp)
│
├── adapter/                                    # Core framework (header-only)
│   ├── include/api/adapter/
│   │   ├── adapter.hpp                         # RouteHandler typedef, proto↔HTTP helpers
│   │   └── helpers.hpp                         # tryGetProperty, getJsonFieldFromBody, buildJsonContentResponse
│   └── test/
│       ├── include/api/adapter/
│       │   └── baseHandler_test.hpp            # GTest base fixture for handler tests
│       └── src/                                # generic_request.proto (+ generated code), unit/adapter_test.cpp
│
├── router/                                     # Router route management handlers
│   ├── include/api/router/handlers.hpp
│   ├── src/handlers.cpp
│   └── test/src/unit/handlers_test.cpp
│
├── geo/                                        # GeoIP database query handlers
│   ├── include/api/geo/handlers.hpp
│   ├── src/handlers.cpp
│   └── test/src/unit/handlers_test.cpp
│
├── tester/                                     # Tester session & run handlers
│   ├── include/api/tester/handlers.hpp
│   ├── src/handlers.cpp
│   └── test/src/unit/handlers_test.cpp
│
├── event/                                      # Event ingestion handler (pushEvent) + NDJson parser (stamps each event with its reception time)
│   ├── include/api/event/
│   │   ├── handlers.hpp
│   │   ├── identityWarningGate.hpp             # One identity-rejection warning per 90 s
│   │   └── ndJsonParser.hpp
│   ├── src/handlers.cpp
│   └── test/src/unit/                          # handlers_test.cpp, ndJsonParser_test.cpp
│
├── metrics/                                    # Metrics enable/get/list/dump handlers (no unit tests)
│   ├── include/api/metrics/handlers.hpp
│   └── src/handlers.cpp
│
├── status/                                     # GET /status (content, IOC and GeoIP sync state)
│   ├── include/api/status/handlers.hpp
│   ├── src/handlers.cpp
│   └── test/src/unit/handlers_test.cpp
│
├── dumper/                                 # Event Dumper enable/disable/status handlers
│   ├── include/api/dumper/handlers.hpp
│   ├── src/handlers.cpp
│   └── test/src/unit/handlers_test.cpp
│
├── rawevtindexer/                              # Raw event indexer status
│   ├── include/api/rawevtindexer/handlers.hpp
│   ├── src/handlers.cpp
│   └── test/src/unit/handlers_test.cpp
│
├── cmcrud/                                     # Content Manager: namespace, policy, resource CRUD
│   ├── include/api/cmcrud/handlers.hpp
│   ├── src/handlers.cpp
│   └── test/src/unit/handlers_test.cpp
│
├── contentsync/                                # On-demand ruleset / IOC synchronization triggers
│   ├── include/api/contentsync/handlers.hpp
│   ├── src/handlers.cpp
│   └── test/src/unit/handlers_test.cpp
│
└── ioccrud/                                    # IOC (Indicator of Compromise) update and state handlers
    ├── include/api/ioccrud/handlers.hpp
    ├── src/handlersSync.cpp
    └── test/src/unit/handlers_test.cpp
```

---

## Core Concepts

### 1. `adapter::RouteHandler`

All handlers share a single type alias defined in `adapter/include/api/adapter/adapter.hpp`:

```cpp
using RouteHandler = httpsrv::RouteHandler; // std::function<void(const httpsrv::Request&, httpsrv::Response&)>
```

`httpsrv::Request` and `httpsrv::Response` (`httpsrv/interface/httpsrv/types.hpp`) are transport-neutral:
the handler never sees the HTTP library that serves it. The request carries `method`, `target` (query string
included), `body` (a `std::string_view`, valid for the duration of the call) and the headers, looked up with
`header(name)` in any case. The response is `status` (an `int`), `body` and `contentType`, set together with
`setContent(body, type)`.

### 2. Adapter Utilities

The `adapter` module (header-only) provides template helpers for the proto↔HTTP conversion:

| Utility | Purpose |
|---------|---------|
| `parseRequest<Req, Res>(req)` | Deserialize JSON body → protobuf `Req`. Returns `ResOrErrorResp<Req>` (a 400 `Failed to parse protobuff json request: …` on failure, the parser message cut to `MAX_PARSE_ERROR_LENGTH` = 256 characters by `truncateForMessage`) |
| `userResponse<Res>(res)` | Serialize protobuf `Res` → 200 JSON response |
| `userErrorResponse<Res>(msg)` | 400 error with protobuf error envelope |
| `internalErrorResponse<Res>(msg)` | 500 error with protobuf error envelope |
| `getReqAndHandler<Req, Res, IHandler>(req, weakPtr)` | Combines `weak_ptr` lock + request parse (most common entry point). Returns `ResOrErrorResp<std::tuple<std::shared_ptr<IHandler>, Req>>` |
| `isError` / `getErrorResp` / `getRes` | Inspect a `ResOrErrorResp<T>`: test for error, build the error `httpsrv::Response`, take the value |
| `createRequest<Req>(req)` | Protobuf → `httpsrv::Request` owning its JSON body (for testing) |
| `parseResponse<Res>(res)` | `httpsrv::Response` → protobuf (for testing) |

### 3. Handler Pattern (Convention-Based)

There is **no abstract base class**. Every sub-module follows the same convention:

**a) Free functions returning `RouteHandler` (factory pattern)**
```cpp
// In namespace api::<module>::handlers
adapter::RouteHandler activateDumper(const std::shared_ptr<::dumper::IDumper>& dumper);
```

**b) Inline `registerHandlers()` function wiring routes to the server**

It takes an `httpsrv::IRouteRegistrar` (`httpsrv/interface/httpsrv/irouteregistrar.hpp`), not a concrete
server, so a module does not depend on the transport that serves it. `addRoute` takes an optional
`httpsrv::RouteOptions` (route class and body cap) after the handler.
```cpp
inline void registerHandlers(const std::shared_ptr<::dumper::IDumper>& dumper,
                             const std::shared_ptr<httpsrv::IRouteRegistrar>& server)
{
    server->addRoute(httpsrv::Method::POST, "/_internal/event-dumper/activate", activateDumper(dumper));
    server->addRoute(httpsrv::Method::POST, "/_internal/event-dumper/deactivate", deactivateDumper(dumper));
    server->addRoute(httpsrv::Method::POST, "/_internal/event-dumper/status", getDumperStatus(dumper));
}
```

**c) Handler factory implementation (lambda capturing a `weak_ptr`)**
```cpp
adapter::RouteHandler activateDumper(const std::shared_ptr<::dumper::IDumper>& dumper)
{
    return [lambdaName = logging::getLambdaName(__FUNCTION__, "apiHandler"),
            weakDumper = std::weak_ptr(dumper)](const auto& req, auto& res)
    {
        using RequestType = eEventDumper::EventDumperActivate_Request;
        using ResponseType = eEngine::GenericStatus_Response;

        // 1. Lock the weak_ptr and parse the protobuf request in one call
        auto result = adapter::getReqAndHandler<RequestType, ResponseType, ::dumper::IDumper>(
            req, weakDumper);
        if (adapter::isError(result)) {
            res = adapter::getErrorResp(result);
            return;
        }

        // 2. Destructure the result
        auto [dumper, protoReq] = adapter::getRes(result);

        // 3. Execute domain logic via the interface
        dumper->activate();
        LOG_INFO_L(lambdaName.c_str(), "Event dumper activated: every incoming event is now written to its log");

        // 4. Build and return the protobuf response
        ResponseType eResponse;
        eResponse.set_status(eEngine::ReturnStatus::OK);
        res = adapter::userResponse(eResponse);
    };
}
```

### 4. Build Structure

- The root `CMakeLists.txt` adds each sub-module with `add_subdirectory(<module>)` and creates an **INTERFACE** target `api` that links all of them (`api::metrics`, `api::geo`, `api::router`, `api::tester`, `api::event`, `api::dumper`, `api::cmcrud`, `api::rawevtindexer`, `api::ioccrud`, `api::status`).
- Each sub-module is a **STATIC** library (except `adapter`, which is INTERFACE/header-only).
- Each sub-module links `api::adapter` and its domain interface library (e.g., `dumper::iface`).
- Test targets link the module + `GTest::gtest_main` + `api::adapter::test` + domain mocks.

```cmake
# Example: dumper CMakeLists.txt
add_library(api_dumper STATIC ${SRC_DIR}/handlers.cpp)
target_link_libraries(api_dumper PUBLIC api::adapter dumper::iface)
add_library(api::dumper ALIAS api_dumper)
```

---

## Protobuf Definitions (`src/engine/source/proto/`)

### Proto Files

| File | Package | Domain |
|------|---------|--------|
| `engine.proto` | `com.wazuh.api.engine` | Base types: `ReturnStatus` enum, `GenericStatus_Response` |
| `router.proto` | `com.wazuh.api.engine.router` | Route CRUD, table queries, event queue |
| `tester.proto` | `com.wazuh.api.engine.tester` | Session management, test runs, logtest |
| `geo.proto` | `com.wazuh.api.engine.geo` | GeoIP database queries |
| `event_dumper.proto` | `com.wazuh.api.engine.event_dumper` | Event Dumper activate/deactivate/status |
| `rawevtindexer.proto` | `com.wazuh.api.engine.rawevtindexer` | Raw event indexer status |
| `status.proto` | `com.wazuh.api.engine.status` | Content, IOC and GeoIP synchronization state (`GET /status`) |
| `crud.proto` | `com.wazuh.api.engine.content` | Namespace, policy, and resource CRUD |
| `ioc.proto` | `com.wazuh.api.engine.ioc` | IOC sync: update and state |
| `metrics.proto` | `com.wazuh.api.engine.metrics` | Metrics dump/get/enable/list (`Enable_Request`, `Get_Request`, `List_Request`, `Dump_Request` and their `_Response`) |
| `request_response.proto` | `com.wazuh.api.engine.test` | Generic test request/response |

### Naming Convention

Proto messages follow a strict naming pattern:
```
{Action}{Resource}_{Request|Response}
```

Examples:
- `EventDumperActivate_Request` / `GenericStatus_Response` (shared)
- `RoutePost_Request` / `RouteGet_Response`
- `SessionPost_Request` / `SessionGet_Response`

Older files deviate: `crud.proto` uses lower-camel names (`namespaceGet_Request`, `resourcePost_Request`) and `metrics.proto` omits the resource (`Get_Request`, `Dump_Response`).

When an endpoint returns only a status, it uses the shared `GenericStatus_Response` from `engine.proto`.

### Code Generation

Proto files are the **single source of truth**. Both C++ and Python code are generated from them.

**Generated output locations:**
- **C++**: `src/engine/source/proto/include/eMessages/*.pb.{cc,h}` (committed to the repo)
- **Python**: `src/engine/tools/api-communication/src/api_communication/proto/*_pb2.{py,pyi}` (committed to the repo)

**How to regenerate** (from the repository root, in the single CMake tree under `src/` — build directory src/build, see `docs/dev/build-sources.md`; the engine has no CMake presets of its own):

```bash
cmake -S src -B src/build -DENGINE_GENERATE_PROTO=ON
cmake --build src/build --target generate_protobuf_code
cmake -S src -B src/build -DENGINE_GENERATE_PROTO=OFF   # the option sticks in the cache; while ON, eMessages regenerates on every build
```

The `generate_protobuf_code` target exists only when `ENGINE_GENERATE_PROTO` is `ON` **and** `src/external/protobuf/build/protoc` exists (`PROTOBUF_DIR` in `src/engine/CMakeLists.txt`); otherwise CMake prints a notice and skips it (`src/engine/source/proto/CMakeLists.txt`). The top-level Makefile does not pass the option.

**What `generateCode.sh` does:**
1. Runs `clang-format` (`clang-format-11`, `-10` or plain, skipped when none is found) on the `.proto` sources
2. Cleans old generated files (preserves `eMessage.h`, `readme.md`, and `__init__.py`)
3. Runs `protoc` with `--cpp_out` → generates `.pb.cc` and `.pb.h` in `source/proto/include/eMessages/`
4. Runs `protoc` with `--python_out` and `--pyi_out` → generates `_pb2.py` and `.pyi` in `tools/api-communication/src/api_communication/proto/`
5. Post-processes Python imports: rewrites `import foo_pb2 as ...` → `import api_communication.proto.foo_pb2 as _foo_pb2`

> **Important**: After modifying any `.proto` file, you **must** regenerate the code. Both the C++ `.pb.h/.pb.cc` files and Python `_pb2.py/.pyi` files are committed to the repository.

---

## Python Transport Library (`src/engine/tools/api-communication/`)

### Package: `api_communication`

A thin HTTP client that uses protobuf for type-safe schema validation. The wire format is **plain JSON over HTTP on a Unix Domain Socket**.

**Installation:**
```bash
pip install -e src/engine/tools/api-communication
```

### Key Components

#### `api_communication.client.APIClient`

```python
from api_communication.client import APIClient

client = APIClient("/var/wazuh-manager/queue/sockets/engine-api-http.sock")  # UDS path

# Option 1: send_recv (returns raw dict)
error, response_dict = client.send_recv(proto_request_message)

# Option 2: send (validates response against a proto type)
error, response_dict = client.send(request_proto, response_proto)

# Option 3: jsend (send raw JSON, use proto only for endpoint routing)
error, response_dict = client.jsend(json_dict, request_proto, response_proto)
```

**Return convention**: All methods return `Tuple[Optional[str], dict]` — `(error_string_or_None, json_response)`.

**Transport flow:**
1. `MessageToDict(proto_message)` → Python dict
2. `get_endpoint(proto_message)` → `(error, endpoint_path, http_method)`
3. `json.dumps(dict)` → HTTP body, sent via `httpx.Client(transport=HTTPTransport(uds=...))`
4. Response JSON → `ParseDict(json, response_proto)` for validation

#### `api_communication.endpoints.get_endpoint`

A static dispatch table mapping protobuf request message types to HTTP endpoints:

```python
def get_endpoint(message: Message) -> Tuple[Optional[str], str, str]:
    """Returns (error, endpoint_path, http_method)"""
    if isinstance(message, event_dumper.EventDumperActivate_Request):
        endpoint = '_internal/event-dumper/activate'
    # ... isinstance checks for all message types; method defaults to 'post'
    #     ('get' for content/ioc/state and status, 'delete' for logtest)
```

---

## Python CLI Tools (`src/engine/tools/engine-suite/`)

### Package: `engine-suite`

Provides 5 CLI entry points that exercise the API via `api-communication`:

| CLI Command | Module | Domain |
|------------|--------|--------|
| `engine-router` | `engine_router` | Route CRUD and table (`add`, `delete`, `get`, `list`, `reload`, `update`); `router.proto` still declares `QueuePost_Request`, which no route serves and `get_endpoint` does not map |
| `engine-test` | `engine_test` | Tester sessions, integration test runs |
| `engine-event-dumper` | `engine_event_dumper` | Event Dumper activate/deactivate/status |
| `engine-public` | `engine_public` | Content validation, IOC, logtest cleanup, status |
| `engine-private` | `engine_private` | Internal CRUD: namespaces, resources, policies, geo, rawevt |

**Installation:**
```bash
pip install -e src/engine/tools/engine-suite
```

### Command Module Pattern

Every command module follows a two-function pattern:

```python
# File: engine_event_dumper/cmds/activate.py

from api_communication.client import APIClient
import api_communication.proto.event_dumper_pb2 as event_dumper
import api_communication.proto.engine_pb2 as engine

def run(args):
    client = APIClient(args['api_socket'])

    request = event_dumper.EventDumperActivate_Request()
    error, response = client.send_recv(request)
    if error:
        sys.exit(f'Error: {error}')

    parsed = ParseDict(response, engine.GenericStatus_Response())
    if parsed.status == engine.ERROR:
        sys.exit(f'Error: {parsed.error}')

    return 0

def configure(subparsers):
    parser = subparsers.add_parser('activate', help='Activate the event-dumper')
    parser.set_defaults(func=run)
```

### CLI Entry Point Pattern (`__main__.py`)

```python
def parse_args():
    parser = argparse.ArgumentParser(prog='engine-event-dumper')
    parser.add_argument('--api-socket', type=str, default=Constants.SOCKET_PATH)
    subparsers = parser.add_subparsers(title='subcommands', required=True, dest='subcommand')

    configure_activate(subparsers)
    configure_deactivate(subparsers)
    configure_status(subparsers)

    return parser.parse_args()

def main():
    args = parse_args()
    args.func(vars(args))
```

---

## OpenAPI Specifications (`docs/ref/modules/engine/{public-api,private-api,spec-events}.yaml`)

The engine API is split into three OpenAPI 3.0.3 contracts, published in the [API reference](../../../../docs/ref/modules/engine/api-reference.md):

- `public-api.yaml`: public-facing endpoints consumed by supported external integrations.
- `private-api.yaml`: internal-only endpoints used by development tooling, testing, and maintenance workflows.
- `spec-events.yaml`: the event-ingestion endpoint (`POST /events/enriched`).

### Tags (Domains)
`public-api.yaml`: `Content`, `Logtest`, `Metrics`, `Status`. `private-api.yaml`: `Router`, `Tester`, `Geo`, `Event Dumper`, `Raw Event Indexer`, `Content`. `spec-events.yaml`: `Events`.

### Schema Conventions

| Pattern | Example |
|---------|---------|
| Base response | `Response` schema: `{status: ReturnStatus, error?: string}` |
| Extended response | `allOf: [Response, {additional fields}]` — e.g., `RouteGet_Response` |
| Empty request | `EmptyRequest` schema: `{}` |
| Proto `google.protobuf.Struct` | `type: object` (free-form JSON) |
| Proto `repeated X` | `type: array, items: {$ref: X}` |
| Response codes | 200 (success or domain response), 400 (validation error), 500 (internal); `/content/validate/resource` also answers 413 when the resource exceeds `analysisd.api_resource_payload_max_bytes` / `analysisd.api_resource_kvdb_payload_max_bytes`, and the server answers 413 for a body over `analysisd.server_api_payload_max_bytes` |

### Proto ↔ Spec Mapping

| Protobuf | OpenAPI |
|----------|---------|
| `GenericStatus_Response` | `GenericSuccess_200` response component |
| `ReturnStatus` enum | `ReturnStatus` schema enum |
| `google.protobuf.Struct` | `type: object` |
| `optional string` | `nullable: true` / `type: string` |
| Message-specific `_Response` | `allOf` composition with `Response` base, when the message has an `error` field (`GetIocState_Response` has none: its schema lists `status` and its own fields) |

---

## Complete Endpoint Reference

Route → proto mapping, from the `registerHandlers()` functions. The operator contract (bodies, status codes) is the OpenAPI specs above.

### Public Endpoints

| Domain | Path | Method | Request Proto | Response Proto |
|--------|------|--------|---------------|----------------|
| **Content** | `/content/validate/policy` | POST | `policyValidate_Request` | `GenericStatus_Response` |
| **Content** | `/content/validate/resource` | POST | `resourceValidate_Request` | `GenericStatus_Response` |
| **Content** | `/content/ioc/update` | POST | `UpdateIoc_Request` | `GenericStatus_Response` |
| **Content** | `/content/ioc/state` | GET | — (no body; `GetIocState_Request` in the Python client) | `GetIocState_Response` |
| **Content** | `/content/ioc/sync` | POST | _(no parameters)_ | `GenericStatus_Response` |
| **Content** | `/content/ruleset/update` | POST | _(no parameters)_ | `GenericStatus_Response` |
| **Logtest** | `/logtest` | POST | `PublicRunPost_Request` | `RunPost_Response` |
| **Logtest** | `/logtest` | DELETE | `LogtestDelete_Request` | `GenericStatus_Response` |
| **Metrics** | `/metrics/enable` | POST | `Enable_Request` | `Enable_Response` |
| **Metrics** | `/metrics/get` | POST | `Get_Request` | `Get_Response` |
| **Metrics** | `/metrics/list` | POST | `List_Request` | `List_Response` |
| **Metrics** | `/metrics/dump` | POST | `Dump_Request` | `Dump_Response` |
| **Status** | `/status` | GET | — (no body; `StatusGet_Request` in the Python client) | `StatusGet_Response` |

### Internal Endpoints (prefixed with `/_internal/`)

| Domain | Path | Method | Request Proto | Response Proto |
|--------|------|--------|---------------|----------------|
| **Router** | `/_internal/router/route/post` | POST | `RoutePost_Request` | `GenericStatus_Response` |
| **Router** | `/_internal/router/route/delete` | POST | `RouteDelete_Request` | `GenericStatus_Response` |
| **Router** | `/_internal/router/route/get` | POST | `RouteGet_Request` | `RouteGet_Response` |
| **Router** | `/_internal/router/route/reload` | POST | `RouteReload_Request` | `GenericStatus_Response` |
| **Router** | `/_internal/router/route/patchPriority` | POST | `RoutePatchPriority_Request` | `GenericStatus_Response` |
| **Router** | `/_internal/router/table/get` | POST | `TableGet_Request` | `TableGet_Response` |
| **Tester** | `/_internal/tester/session/post` | POST | `SessionPost_Request` | `GenericStatus_Response` |
| **Tester** | `/_internal/tester/session/delete` | POST | `SessionDelete_Request` | `GenericStatus_Response` |
| **Tester** | `/_internal/tester/session/get` | POST | `SessionGet_Request` | `SessionGet_Response` |
| **Tester** | `/_internal/tester/session/reload` | POST | `SessionReload_Request` | `GenericStatus_Response` |
| **Tester** | `/_internal/tester/run/post` | POST | `RunPost_Request` | `RunPost_Response` |
| **Tester** | `/_internal/tester/table/get` | POST | `TableGet_Request` | `TableGet_Response` |
| **Geo** | `/_internal/geo/db/get` | POST | `DbGet_Request` | `DbGet_Response` |
| **Geo** | `/_internal/geo/db/list` | POST | `DbList_Request` | `DbList_Response` |
| **Event Dumper** | `/_internal/event-dumper/activate` | POST | `EventDumperActivate_Request` | `GenericStatus_Response` |
| **Event Dumper** | `/_internal/event-dumper/deactivate` | POST | `EventDumperDeactivate_Request` | `GenericStatus_Response` |
| **Event Dumper** | `/_internal/event-dumper/status` | POST | `EventDumperStatus_Request` | `EventDumperStatus_Response` |
| **Raw Event Indexer** | `/_internal/raweventindexer/status` | POST | `RawEvtIndexerStatus_Request` | `RawEvtIndexerStatus_Response` |
| **Content NS** | `/_internal/content/namespace/list` | POST | `namespaceGet_Request` | `namespaceGet_Response` |
| **Content NS** | `/_internal/content/namespace/create` | POST | `namespacePost_Request` | `GenericStatus_Response` |
| **Content NS** | `/_internal/content/namespace/delete` | POST | `namespaceDelete_Request` | `GenericStatus_Response` |
| **Content NS** | `/_internal/content/namespace/import` | POST | `namespaceImport_Request` | `GenericStatus_Response` |
| **Content Policy** | `/_internal/content/policy/upsert` | POST | `policyPost_Request` | `GenericStatus_Response` |
| **Content Policy** | `/_internal/content/policy/delete` | POST | `policyDelete_Request` | `GenericStatus_Response` |
| **Content Resource** | `/_internal/content/list` | POST | `resourceList_Request` | `resourceList_Response` |
| **Content Resource** | `/_internal/content/get` | POST | `resourceGet_Request` | `resourceGet_Response` |
| **Content Resource** | `/_internal/content/upsert` | POST | `resourcePost_Request` | `GenericStatus_Response` |
| **Content Resource** | `/_internal/content/delete` | POST | `resourceDelete_Request` | `GenericStatus_Response` |

### Event ingestion

| Path | Method | Body | Handler |
|------|--------|------|---------|
| `/events/enriched` | POST | NDJSON (parsed by `api::event::protocol::parseNDJson`, `event/include/api/event/ndJsonParser.hpp`) | `api::event::handlers::pushEvent(orchestrator, dumper, agentMetadataCache)` |

This route is the exception to the conventions above: it is not protobuf-based (errors are `{"error": "...", "code": 400|500}`), it has no `registerHandlers()` (`api::event::makeIngestServer()` adds it), and it lives on the second `httpsrv::Server` ("Event ingest", socket setting `analysisd.server_enriched_events_socket`, default `engine-ingest-http.sock`), created only when `analysisd.server_enable_event_processing` is true. The shared transport uses two I/O threads, independently of the available CPU count. Its bounded executor runs `max(2, nproc/4)` synchronous handlers, which parse batches and enqueue events for the router's separate workers. Its contract is `docs/ref/modules/engine/spec-events.yaml`.

`parseNDJson` stamps every event it hands to the hook with its reception time: it takes the stamp (`receivedAtNs`, nanoseconds since the epoch) once per event, in batch order, on the HTTP thread and before the event is queued (`postEvent`). The default stamp source is `base::utils::time::receptionClock()`, a process-wide strictly increasing clock, so events of a batch keep their order and no two events share a stamp. The parser does not write `@timestamp` or `wazuh.event.id`: the router worker formats the stamp as an ISO 8601 UTC string with nine decimals into `@timestamp` and generates the event id (a decoder may overwrite `@timestamp` later). See [Reception timestamp](../router/README.md#reception-timestamp).

---

## Step-by-Step Guide: Adding a New Endpoint

This section provides a complete walkthrough for adding a new API endpoint with all the required artifacts.
It uses a hypothetical domain named `example` (no such module exists in the tree): where a path says
`<module>`, substitute your module's name; the code samples spell it `example`.

### Step 1: Define the Protobuf Messages

Create or modify a `.proto` file in `src/engine/source/proto/src/`:

```proto
// src/engine/source/proto/src/example.proto
syntax = "proto3";
import "engine.proto";
package com.wazuh.api.engine.example;

message ExampleAction_Request {
    string name = 1;
    optional string description = 2;
}

message ExampleAction_Response {
    ReturnStatus status = 1;
    optional string error = 2;
    string result = 3;
}
```

**If the endpoint only returns a success/error status**, use `GenericStatus_Response` from `engine.proto` instead of defining a custom response.

### Step 2: Regenerate Proto Code

```bash
cmake -S src -B src/build -DENGINE_GENERATE_PROTO=ON
cmake --build src/build --target generate_protobuf_code
```

(see [Code Generation](#code-generation) for the preconditions and for switching the option back off). This generates:
- `source/proto/include/eMessages/example.pb.{cc,h}` (C++)
- `tools/api-communication/src/api_communication/proto/example_pb2.{py,pyi}` (Python)

### Step 3: Create the C++ Handler Module

Create a new directory `src/engine/source/api/<module>/` with this structure:

#### `<module>/include/api/<module>/handlers.hpp`

```cpp
#ifndef API_EXAMPLE_HANDLERS_HPP
#define API_EXAMPLE_HANDLERS_HPP

#include <api/adapter/adapter.hpp>
#include <example/iexample.hpp>  // Your domain interface
#include <base/baseTypes.hpp>

namespace api::example::handlers
{

adapter::RouteHandler exampleAction(const std::shared_ptr<::example::IExample>& example);

inline void registerHandlers(const std::shared_ptr<::example::IExample>& example,
                             const std::shared_ptr<httpsrv::IRouteRegistrar>& server)
{
    server->addRoute(httpsrv::Method::POST, "/_internal/example/action", exampleAction(example));
}

} // namespace api::example::handlers

#endif // API_EXAMPLE_HANDLERS_HPP
```

#### `<module>/src/handlers.cpp`

```cpp
#include <api/example/handlers.hpp>
#include <base/logging.hpp>
#include <eMessages/example.pb.h>

namespace api::example::handlers
{
namespace eExample = adapter::eEngine::example;
namespace eEngine = adapter::eEngine;

adapter::RouteHandler exampleAction(const std::shared_ptr<::example::IExample>& example)
{
    return [lambdaName = logging::getLambdaName(__FUNCTION__, "apiHandler"),
            weakExample = std::weak_ptr(example)](const auto& req, auto& res)
    {
        using RequestType = eExample::ExampleAction_Request;
        using ResponseType = eExample::ExampleAction_Response;

        auto result = adapter::getReqAndHandler<RequestType, ResponseType, ::example::IExample>(
            req, weakExample);
        if (adapter::isError(result)) {
            res = adapter::getErrorResp(result);
            return;
        }

        auto [handler, protoReq] = adapter::getRes(result);

        // Execute domain logic
        const auto actionResult = handler->doAction(protoReq.name());

        // Build and return response
        ResponseType eResponse;
        eResponse.set_status(eEngine::ReturnStatus::OK);
        eResponse.set_result(actionResult);
        res = adapter::userResponse(eResponse);
    };
}
} // namespace api::example::handlers
```

#### `<module>/CMakeLists.txt`

```cmake
set(SRC_DIR ${CMAKE_CURRENT_LIST_DIR}/src)
set(INC_DIR ${CMAKE_CURRENT_LIST_DIR}/include)

add_library(api_example STATIC ${SRC_DIR}/handlers.cpp)
target_include_directories(api_example PUBLIC ${INC_DIR} PRIVATE ${SRC_DIR})
target_link_libraries(api_example PUBLIC api::adapter example::iface)
add_library(api::example ALIAS api_example)

if(ENGINE_BUILD_TEST)
    set(TEST_SRC_DIR ${CMAKE_CURRENT_LIST_DIR}/test/src)
    set(UNIT_SRC_DIR ${TEST_SRC_DIR}/unit)

    add_executable(api_example_utest ${UNIT_SRC_DIR}/handlers_test.cpp)
    target_link_libraries(api_example_utest PRIVATE
        api::example GTest::gtest_main api::adapter::test example::mocks)
    gtest_discover_tests(api_example_utest)
endif()
```

#### Register in the root `api/CMakeLists.txt`

Add `add_subdirectory(example)` and link `api::example` to the `api` INTERFACE target. If `main.cpp` includes the umbrella `api/handlers.hpp`, add the new header there too.

### Step 4: Add the Python Endpoint Route

Edit `src/engine/tools/api-communication/src/api_communication/endpoints.py`:

```python
import api_communication.proto.example_pb2 as example

# Inside get_endpoint():
    # Example
    if isinstance(message, example.ExampleAction_Request):
        endpoint = '_internal/example/action'
```

### Step 5: Create the Python CLI Command

Create a command module in the appropriate `engine-suite` CLI tool.

> **Which CLI tool?** Use `engine_public` for public-facing endpoints, `engine_private` for `_internal/` endpoints, `engine_router` for router-specific commands, `engine_event_dumper` for event-dumper commands, or `engine_test` for tester/session commands.

#### Output Formatting Conventions

All commands that return data should use `dict_to_str_yml()` from `shared.dumpers` for YAML output (the default). For commands where JSON output is also useful, add an `--output-format` argument with `choices=["text", "json"]`.

The `shared.dumpers` module provides:
- **`dict_to_str_yml(data)`** — Converts a dict to a YAML string using a custom `EngineDumper` (handles single-quotes → double-quotes, newlines → literal `|` block style).
- **`dict_to_str_json(data, pretty=False)`** — Converts a dict to a JSON string, optionally pretty-printed.

#### Argument Conventions

- **Positional arguments** for required identifiers (e.g., `name`, `uuid`, `route`).
- **Optional flags** with short aliases (e.g., `-d`, `--description`, `-n`, `--space`, `-c`, `--content`).
- **`choices`** for enum-like arguments (e.g., `choices=["text", "json"]` for output formats, valid type names, etc.). This enables shell autocomplete for those values.
- **`default`** values should always be explicit (e.g., `default=None`, `default="text"`, `default=False`).
- **`action='store_true'`** for boolean flags (e.g., `--json`).
- **stdin support**: For content arguments, allow reading from stdin when no value is provided (see upsert pattern below).

#### Command Module: Write-Only Example (no response data)

`src/engine/tools/engine-suite/src/engine_private/cmds/<module>/action.py`

```python
import sys
from google.protobuf.json_format import ParseDict

from api_communication.client import APIClient
import api_communication.proto.example_pb2 as example
import api_communication.proto.engine_pb2 as engine


def run(args):

    # Get the params
    api_socket: str = args['api_socket']

    # Create API client
    client = APIClient(api_socket)

    # Create the request
    request = example.ExampleAction_Request()
    request.name = args['name']
    if args['description']:
        request.description = args['description']

    # Send the request
    error, response = client.send_recv(request)
    if error:
        sys.exit(f'Error executing action: {error}')

    # Parse the response
    parsed_response = ParseDict(response, engine.GenericStatus_Response())
    if parsed_response.status == engine.ERROR:
        sys.exit(f'Error executing action: {parsed_response.error}')

    return 0


def configure(subparsers):
    parser = subparsers.add_parser('action', help='Execute an example action')
    parser.add_argument('name', type=str, help='Name of the example')
    parser.add_argument('-d', '--description', type=str, default=None,
                        help='Description of the action (optional)')
    parser.set_defaults(func=run)
```

#### Command Module: Read Example (returns data, YAML/JSON output)

`src/engine/tools/engine-suite/src/engine_private/cmds/<module>/get.py`

```python
import sys
import json
from google.protobuf.json_format import ParseDict
from shared.dumpers import dict_to_str_yml

from api_communication.client import APIClient
import api_communication.proto.example_pb2 as example
import api_communication.proto.engine_pb2 as engine


def run(args):

    # Get the params
    api_socket: str = args['api_socket']

    # Create API client
    client = APIClient(api_socket)

    # Create the request
    request = example.ExampleGet_Request()
    request.name = args['name']

    # Send the request
    error, response = client.send_recv(request)
    if error:
        sys.exit(f'Error getting example: {error}')

    # Parse the response
    parsed_response = ParseDict(response, example.ExampleGet_Response())
    if parsed_response.status == engine.ERROR:
        sys.exit(f'Error getting example: {parsed_response.error}')

    # Print the response in the requested format
    if args['output_format'] == 'json':
        print(json.dumps(response, indent=4))
    else:
        print(dict_to_str_yml(response))

    return 0


def configure(subparsers):
    parser = subparsers.add_parser('get', help='Get example details')
    parser.add_argument('name', type=str, help='Name of the example to get')
    parser.add_argument('-f', '--output-format', type=str,
                        choices=['text', 'json'], default='text',
                        help='Output format (text or json). Default: text')
    parser.set_defaults(func=run)
```

#### Command Module: Content Upsert Example (stdin support)

`src/engine/tools/engine-suite/src/engine_private/cmds/<module>/upsert.py`

```python
import sys

from api_communication.client import APIClient
import api_communication.proto.engine_pb2 as engine
import api_communication.proto.example_pb2 as example


def run(args):

    # Get the params
    api_socket: str = args['api_socket']

    # Create the request
    request = example.ExampleUpsert_Request()
    request.name = args['name']

    content = args['content']
    # Read all content from stdin if not provided as argument
    if not content:
        content = sys.stdin.read()
    request.ymlContent = content

    # Create the api request
    try:
        client = APIClient(api_socket)
        error, response = client.send(request, engine.GenericStatus_Response())

        if error:
            sys.exit(f'Error upserting example: {error}')

    except Exception as e:
        sys.exit(f'Error upserting example: {e}')

    return 0


def configure(subparsers):
    parser = subparsers.add_parser('upsert', help='Upsert an example resource')
    parser.add_argument('name', type=str, help='Name of the resource to upsert')
    parser.add_argument('-c', '--content', type=str, default='',
                        help='Content of the item, can be passed as argument or '
                        'redirected from a file using the "|" operator or the "<" '
                        'operator.')
    parser.set_defaults(func=run)
```

#### Register in the CLI's `__main__.py`

For a **flat CLI** (e.g., `engine-event-dumper`, `engine-router`) register directly on the root subparsers:

```python
from engine_router.cmds.example_action import configure as configure_example_action
from engine_router.cmds.example_get import configure as configure_example_get

# Inside parse_args(), after creating subparsers:
configure_example_action(subparsers)
configure_example_get(subparsers)
```

For a **nested CLI** (e.g., `engine-private` with `cm`, `ns`, `geo` groups) create a sub-parser group:

```python
from engine_private.cmds.example.action import configure as configure_example_action
from engine_private.cmds.example.get import configure as configure_example_get

# Inside parse_args():
example_parser = subparsers.add_parser('example', help='Example operations')
example_subparsers = example_parser.add_subparsers(
    title='example commands', required=True, dest='example_command')

configure_example_action(example_subparsers)
configure_example_get(example_subparsers)
```

> **Autocomplete**: The `__main__.py` files already include `argcomplete` support wrapped in a `try/except ImportError` block. When you define arguments with `choices` (e.g., `choices=['text', 'json']`), `argcomplete` will automatically provide tab-completion for those values. No additional code is needed in individual command modules.

### Step 6: Document in OpenAPI Spec

Add the endpoint to the appropriate OpenAPI contract:

- `docs/ref/modules/engine/public-api.yaml` for public endpoints
- `docs/ref/modules/engine/private-api.yaml` for internal endpoints

#### Path definition

```yaml
paths:
  /_internal/example/action:
    post:
      tags:
        - Example
      summary: Execute an example action
      description: Executes the example action with the given parameters.
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/ExampleAction_Request"
      responses:
        "200":
          description: Successful operation
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/ExampleAction_Response"
        "400":
          $ref: "#/components/responses/BadRequest_400"
        "500":
          $ref: "#/components/responses/InternalServerError_500"
```

#### Schema definitions

```yaml
components:
  schemas:
    ExampleAction_Request:
      type: object
      required: [name]
      properties:
        name:
          type: string
          description: Name parameter
        description:
          type: string
          nullable: true
          description: Optional description

    ExampleAction_Response:
      allOf:
        - $ref: "#/components/schemas/Response"
        - type: object
          properties:
            result:
              type: string
              description: The action result
```

### Step 7: Write Unit Tests

Create `test/src/unit/handlers_test.cpp` using the parameterized test pattern:

```cpp
#include <gtest/gtest.h>
#include <api/adapter/baseHandler_test.hpp>
#include <api/example/handlers.hpp>
#include <example/mockExample.hpp>
#include <eMessages/example.pb.h>

using namespace api::adapter;
using namespace api::test;
using namespace api::example::handlers;
using namespace ::example::mocks;

using ExampleHandlerTest = BaseHandlerTest<::example::IExample, MockExample>;
using ExampleHandlerT = Params<::example::IExample, MockExample>;

TEST_P(ExampleHandlerTest, Handler)
{
    auto [reqGetter, handlerGetter, resGetter, mocker] = GetParam();
    handlerTest(reqGetter, handlerGetter, resGetter, m_iHandler, m_mockHandler, mocker);
}

INSTANTIATE_TEST_SUITE_P(
    Api,
    ExampleHandlerTest,
    ::testing::Values(
        // Success case
        ExampleHandlerT(
            []() {
                eEngine::example::ExampleAction_Request protoReq;
                protoReq.set_name("test");
                return createRequest(protoReq);
            },
            [](const std::shared_ptr<::example::IExample>& h) {
                return exampleAction(h);
            },
            []() {
                eEngine::example::ExampleAction_Response protoRes;
                protoRes.set_status(eEngine::ReturnStatus::OK);
                protoRes.set_result("success");
                return userResponse(protoRes);
            },
            [](auto& mock) {
                EXPECT_CALL(mock, doAction("test")).WillOnce(Return("success"));
            }
        ),
        // Bad request case
        ExampleHandlerT(
            []() {
                // The body is a view: build test requests with fromOwned, never by assigning a temporary.
                return httpsrv::Request::fromOwned(
                    httpsrv::Method::POST, "/", "not json", {{"Content-Type", "text/plain"}});
            },
            [](const std::shared_ptr<::example::IExample>& h) {
                return exampleAction(h);
            },
            []() {
                return userErrorResponse<eEngine::GenericStatus_Response>(
                    "Failed to parse protobuff json request: ...");
            },
            [](auto&) {}
        )
    )
);
```

---

## Checklist: New Endpoint

Use this checklist when adding or modifying an endpoint:

- [ ] **Proto**: Define/update messages in `src/engine/source/proto/src/<domain>.proto`
- [ ] **Proto regen**: Run `cmake --build src/build --target generate_protobuf_code` (configured with `-DENGINE_GENERATE_PROTO=ON`)
- [ ] **C++ handler**: Create factory function returning `adapter::RouteHandler`
- [ ] **C++ registration**: Add route in `registerHandlers()` inline function
- [ ] **C++ CMake**: Add/update `CMakeLists.txt` for the handler module
- [ ] **C++ tests**: Add parameterized test cases using `BaseHandlerTest`
- [ ] **Python endpoints**: Add `isinstance` mapping in `api-communication/endpoints.py`
- [ ] **Python CLI**: Add `configure()` + `run()` command module in `engine-suite`
- [ ] **Python CLI registration**: Register the command in the appropriate `__main__.py`
- [ ] **OpenAPI spec**: Add path + schemas in `docs/ref/modules/engine/public-api.yaml` or `docs/ref/modules/engine/private-api.yaml`

---

## Key Files Quick Reference

| What | Path |
|------|------|
| Proto definitions | `src/engine/source/proto/src/*.proto` |
| Proto generation script | `src/engine/source/proto/generateCode.sh` |
| C++ generated proto headers | `src/engine/source/proto/include/eMessages/*.pb.h` |
| Adapter framework | `src/engine/source/api/adapter/include/api/adapter/adapter.hpp` |
| Test base fixture | `src/engine/source/api/adapter/test/include/api/adapter/baseHandler_test.hpp` |
| Python generated proto | `src/engine/tools/api-communication/src/api_communication/proto/*_pb2.py` |
| Python endpoint routing | `src/engine/tools/api-communication/src/api_communication/endpoints.py` |
| Python API client | `src/engine/tools/api-communication/src/api_communication/client.py` |
| Default socket path | `src/engine/tools/engine-suite/src/shared/default_settings.py` |
| OpenAPI specs | `docs/ref/modules/engine/{public-api,private-api,spec-events}.yaml` |
| CMake proto option | `src/engine/CMakeLists.txt` (`ENGINE_GENERATE_PROTO`) |
