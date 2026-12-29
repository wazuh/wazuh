## engine-router

The `engine-router` tool is a command-line interface that allows you to manage routes in the Wazuh engine. It provides the ability to list, create, update, and delete routes. The tool is part of the `engine-suite` package.

## Directory structure

The `engine-router` tool is located in the `engine_router` directory of the `engine-suite` package. The directory structure is as follows:

```
engine_router/
├── README.md
├── cmds # Command modules
│   ├── __init__.py
│   ├── ...
|   └── ...
├── __main__.py # Main script
```

## Installation

The script is packaged along the `engine-suite` python package. To install, simply run:

```bash
pip install tools/engine-suite
```

(from `src/engine/`, after installing `tools/api-communication`; see the
[engine-suite installation](../../README.md#installation)).

To verify it's working:

```bash
engine-router --version
```

## Usage

```console

usage: engine-router [-h] [--version] [--api-socket API_SOCKET] {get,delete,add,reload,update,list} ...

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit
  --api-socket API_SOCKET
                        Path to the Wazuh API socket

subcommands:
  {get,delete,add,reload,update,list}
    get                 Get a route details
    delete              Delete a route
    add                 Add a route
    reload              Reload/rebuild a route
    update              Update a route. it only supports the update of the priority
    list                Get routes table
```

The subcommands (`cmds/*.py`):

- `list`: prints the routes table.
- `get <route>`: prints a route's details.
- `add <route> <priority> <policy> [-d DESCRIPTION]`: creates a route; `priority` is an integer (0 is the
  highest) and `policy` is the namespace the route runs (sent as the route's `namespaceId`).
- `update <route> --priority PRIORITY`: changes a route's priority, the only field it can update.
- `reload <route>`: rebuilds a route.
- `delete <route>`: deletes a route.

`--api-socket` defaults to `/var/wazuh-manager/queue/sockets/engine-api-http.sock`. The commands call the
engine's `_internal/router/*` endpoints (`route/post`, `route/delete`, `route/get`, `route/reload`,
`route/patchPriority`, `table/get`).
