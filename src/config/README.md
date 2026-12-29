# Wazuh configuration readers (`src/config`)

Static library `config` (`CMakeLists.txt`), linked by every daemon of the manager and the agent. It turns
configuration files into the structures each daemon consumes.

## Two formats, two entry points

| Consumer | File | Entry point | Format |
|---|---|---|---|
| Agent daemons (`-DCLIENT`) | `etc/ossec.conf`, `etc/shared/agent.conf` | `ReadConfig(modules, cfgfile, ...)` (`src/config.c`) | XML (`os_xml`) |
| Manager, on behalf of agents (the `Test_*()` checks behind `verify-agent-conf`) | `/etc/wazuh-manager/shared/<group>/agent.conf` (`CAGENT_CONFIG`) | `ReadConfig()` | XML |
| Manager daemons | `/etc/wazuh-manager/wazuh-manager.yml` (`WAZUHCONF`, under `WAZUH_MANAGER_CONF_DIR`) | `w_mconf_load()` / `w_mconf_section()` (`src/mconf-config.c`, manager only) | YAML validated against the schema embedded at build time (`src/shared_modules/manager_config/schema/wazuh-manager.schema.json`; the installed copy is read by no daemon) |

`ReadConfig()` dispatches each XML top-level element to its reader (`Read_Syscheck`, `Read_Localfile`, `Read_Client`,
`Read_WModule`...). The manager's own sections (`global`, `remote`, `auth`, `wdb`, `indexer`, `vulnerability-detection`,
the 4.x `vulnerability-detector`, `task-manager`: `manager_sections[]` in `src/config.c`) have no XML reader anymore:
an agent file that still carries one gets `<section> configuration is only set in the manager.` and the block is
ignored. `<logging>` and `<cluster>` are accepted and skipped without a message. `agent-upgrade` is the mirror image
and the only one: it is an **agent-only** section, so `Read_AgentUpgrade` is compiled for the agent alone and the
manager build of `ReadConfig()` (which only ever parses a group's `agent.conf`) warns
`agent-upgrade configuration is only set in the agent.` — a manager has no agent-upgrade module, and configures the
upgrades it serves under `task-manager`; in `wazuh-manager.yml` the key is an unknown option, rejected with
`(1244)` by the schema. Elements removed in 5.x are listed in `OBSOLETE_ELEMENTS` (`src/config.c`) and are ignored
with a warning; `<client_buffer>`, also removed, has its own branch and is ignored with an info line naming
`<agent><batch>`; anything else unknown is still fatal.

`mconf-config.c` wraps `shared_modules/manager_config` (libyaml + JSON Schema): `w_mconf_load()` parses and validates
the YAML (without the certificate-file checks; `w_mconf_validate()`, behind each daemon's `-t`, runs them), fills the
schema defaults and keeps the loaded document, one per process; `w_mconf_section("remote")` returns a new cJSON copy of
one section (the caller deletes it). The daemons hand that section to the JSON readers below, which read its
values with `w_mconf_json_bool()`, `w_mconf_json_time()` and `w_mconf_json_size()` (an integer, or a string through
`w_parse_time()`/`w_parse_size()`; `-1` when neither) and report a value they still refuse with
`w_mconf_json_invalid()` (`MCONF_VALUEERR`, `(1235): Invalid value for option '<option>': <value>.`, the option by its
dotted path, such as `auth.port`, and the value printed as JSON). An invalid file is
logged as `(1244): Invalid configuration at '<file>': <pointer>: <reason>.` (a missing one as `(1244)` too, with
`configuration file not found: <path>` as the reason: only `wazuh-manager-conf` prints `(1239)`). Inside libwazuh,
`cluster_utils.c` and `debug_op.c` read `cluster` and `logging` through `w_mconf_hook_section()`
(`src/shared/src/mconf_hook.c`): `mconf-config.c` registers its own loader as that provider (a constructor). The
engine (`wazuh-manager-analysisd`) does not link this library nor libwazuh: it reads the same file through
`manager_config` and uses its sections directly.

## Manager sections (effective document → struct)

| Section | Reader | Output | Consumers |
|---|---|---|---|
| `global` | `Read_Global_JSON` (`src/global-config.c`) | `_Config` | remoted (also read by the task manager's disconnection sweep) |
| `remote` | `Read_Remote_JSON` (`src/remote-config.c`) | `remoted` | remoted (`legacy`, `https`, `agents`); the task manager reads `legacy.enabled` and `https.verification_mode` for its upgrade delivery gates; authd reads `legacy.enabled` as the value of an unset `auth.legacy_enrollment` (`w_authd_resolve_legacy_enrollment()`) and, in `src/os_auth/src/enrollment_token_mint.c`, `https.port`, `https.global_prefix`, `https.certificate` (the listener certificate whose SAN must name the token's address) and `https.ca_certificate` (the CA the token pins) for the enrollment tokens it mints |
| `auth` | `Read_Authd_JSON` (`src/authd-config.c`) | `authd_config_t` | authd, remoted's enrollment bridge |
| `wdb` | `Read_WazuhDB_JSON` (`src/wazuh_db-config.c`) | `wconfig` (`src/shared/src/wazuhdb_op.c`) | wazuh-db |
| `indexer` | `Read_Indexer_JSON` (`src/indexer-config.c`) | `indexer_config` (cJSON global) | modulesd (vulnerability scanner, inventory sync...) |
| `vulnerability-detection` | `Read_Vulnerability_Detection_JSON` (`src/wmodules-vulnerability-detection.c`) | `wmodule` with the section as cJSON | modulesd |
| `task-manager` | `wm_task_manager_read_json` (`src/wmodules-task-manager.c`) | `wm_task_manager` | modulesd |

`wm_task_manager_read_json()` also reads `global` and `remote` for itself, which is why those two rows
name more than one consumer: the disconnection sweep's window (its polling interval is derived from it) and
the gates that decide whether an agent upgrade could be delivered are both other sections' values; both are
read once, so a change to `remote` reaches those gates only when modulesd restarts. It reads them there rather than in
`wm_task_manager_read()` because `wm_config()` initialises the default modules **before**
`w_mconf_load()`, so no effective document exists yet at that point.

The readers receive the **effective** section (defaults already applied by the schema), so they only repeat the checks the
schema cannot express: string lengths that must fit fixed C buffers, IP syntax, URL-prefix grammar, TLS 1.3 cipher names
(`w_remoted_validate_*`, `w_authd_validate_ciphers`). Types are native (`enabled: true`, `port: 1514`, durations as
strings such as `15m`) and the `getconfig` dumps return them the same way.

`remote-config.c`, `authd-config.c`, `global-config.c`, `wazuh_db-config.c`, `indexer-config.c`,
`wmodules-vulnerability-detection.c`, `wmodules-task-manager.c` and `mconf-config.c` are excluded from the agent build
(`CMakeLists.txt`); their headers stay shared because the structs they define are used by common code.
`wmodules-agent-upgrade.c` goes the other way and needs no CMake entry: it is guarded `#ifdef CLIENT` over its entirety,
so it compiles to nothing on a manager. It is **not** the `wmodules-aws.c` shape — those readers are agent-only at
runtime but dual-target at build, because a manager still parses their `<wodle>` out of a group's `agent.conf`
(`Read_WModule`'s `agent_cfg` branch). `<agent-upgrade>` is never read from `agent.conf` (`config.c` passes
`!(modules & CAGENT_CONFIG)`) and its module is not built for the manager at all, so `wmodules.h` does not even declare
the types this file uses there.

## Tests

* cmocka: `src/unit_tests/config/` (`test_config-elements.c`, `test_indexer.c`, `test_mconf-config.c`,
  `test_wmodules-config.c`...), `src/unit_tests/remoted/test_remote-config.c`,
  `src/unit_tests/os_auth/test_authd-config.c`, `src/unit_tests/wazuh_db/test_wazuh_db-config.c`.
* The loader itself: `src/shared_modules/manager_config/tests/`.

## Documentation

* Manager configuration reference: `docs/ref/configuration/manager/`.
* Agent configuration: `docs/ref/configuration/agent/README.md`.
