# manager_config — loader of the manager configuration (`/etc/wazuh-manager/wazuh-manager.yml`)

Manager-only C++17 static library that turns `/etc/wazuh-manager/wazuh-manager.yml` (YAML) into the **effective
configuration** (parsed text, validated against the embedded JSON Schema, defaults filled, cross-field
semantics checked) and exposes it as canonical JSON to the C daemons (`manager_config_c.h`) and as a C++
class (`manager_config.hpp`). It replaces the pseudo-XML `ReadConfig`/`os_xml` path and the "bypass"
readers of the manager (`<logging>`, `<cluster>`, `<indexer>`). `agent.conf` and the agent stay on
`os_xml`.

YAML is the default language of every loader (`LoadOptions::format`); the previous version's strict-XML
`wazuh-manager.conf` is still read when a caller asks for it, which the converter does: `convertToYaml()`, behind
`wazuh-manager-conf migrate-to-yml`, turns it into YAML. The library also reports where each value sits in a YAML text
(`yamlValueRanges()`, for masking secrets without touching the rest of the file). The file names are the constants
`CONFIG_FILE_NAME` and `LEGACY_CONFIG_FILE_NAME`, and a missing `wazuh-manager.yml` beside a `wazuh-manager.conf`
gets a sentence saying how to convert it (`legacyConfigHint()`). The C ABI reads YAML too: the C daemons load
`WAZUHCONF` (`src/shared/include/defs.h`), which names the same file, so nothing but the converter reads XML.

Consumers: `bin/wazuh-manager-conf` (also run by the installer to validate the generated file); the C
daemons remoted, authd, wazuh-db and modulesd through libconfig's `w_mconf_*()`
(`src/config/src/mconf-config.c`: one load per process without file checks, `-t` validates with them,
`getconfig` returns the effective sections); the cluster getters and the logging format inside libwazuh
through the `w_mconf_hook_*` provider; the engine (`wazuh-manager-analysisd`) through the C++ API —
`src/engine/source/base/src/managerConfig.cpp` links the `manager_config` target, loads the document
once and reads its sections directly (for example the logging format, `managerConfig::logFormat()`);
`bin/wazuh-manager-certs` through the C++ API (`src/shared_modules/manager_certs/CMakeLists.txt`);
`wazuh-server.sh` (`validate` before any daemon `-t`, `get cluster.node_type`, `get auth.disabled`); the
credential resolver (`src/init/credentials/wazuh-manager-resolve-credentials.py`, which runs the CLI's
`dump` for the configured TLS paths); and the Python framework (`wazuh.core.manager_conf` consumes
`dump`/`validate` of the CLI — there is no second implementation of the language).

## Requirements

| # | Requirement | Where |
|---|---|---|
| RF-1 | Strict XML: exactly one `<wazuh_config>` root; entities decoded; raw `&`, `--` inside comments, legacy `<! !>` comments and a second root are rejected with the offending line | `src/xmlToJson.cpp` |
| RF-2 | Canonical JSON with the schema's types: `yes`/`no` → boolean, digits → integer where allowed, repeated or comma-separated values → arrays, the attribute forms of the dialect (`<backup database="…">`, `<disconnected_time enabled="…">`) → nested objects, enums matched in any case and normalized to the schema's spelling | `src/xmlToJson.cpp` |
| RF-3 | Validation against the embedded draft-04 schema; each error is reported with its JSON pointer and keyword — the first by the loader, every one, in the order of the file, by `validateAll()` (`wazuh-manager-conf validate`) | `src/schemaValidate.cpp`, `src/manager_config.cpp` |
| RF-4 | Defaults declared in the schema are filled into the effective document (a missing section = its defaults) | `src/defaults.cpp` |
| RF-5 | Uniform, fatal cross-field rules: certificate/key pairing, no `.`/`..` prefix segments, distinct listener ports, existence of the HTTPS/authd certificate files (relative to the manager home; nothing recreates them at start — the credential resolver issues them once at installation, or the operator provisions them, e.g. with wazuh-certs-tool — so the `file not found` verdict carries that hint; the existence of `indexer.ssl.*` is not checked here: the credential resolver owns those files — imported from the indexer's export or staged by the operator — and refuses the start itself, before any daemon runs, when they are missing), the location of `indexer.ssl.*` (directly in `/etc/wazuh-manager/certs`, the resolver's rule), and a system CA bundle when an `https` indexer host has no `indexer.ssl.certificate_authorities` (the indexer client's, `indexer_client`, own rule: `checkIndexerSystemCa`) | `src/semantics.cpp` |
| RF-6 | `sectionJson()` / `documentJson()` canonical JSON (cJSON-parseable); C API without exceptions or C++ types across the boundary | `src/manager_config.cpp`, `src/manager_config_c.cpp` |
| RF-7 | YAML reader (`LoadOptions::format = Format::Yaml`): the same canonical document as the XML step, typed by the YAML 1.2 core schema alone (`yes`/`no` are strings; enum values are matched exactly, with no case folding); anchors, aliases, merge keys, tags, a second document and directives other than `%YAML 1.2` rejected for the whole file; a duplicate key, a key that is not a string or U+0000 in a value or key reported on its pointer while the rest is still validated | `src/yamlToJson.cpp` |
| RF-8 | XML → YAML conversion: only the values the file sets, in its order, every string double-quoted, under a header naming the source; the text is read back and must give the identical document, or nothing is returned | `src/jsonToYaml.cpp`, `src/manager_config.cpp` |
| RF-9 | `wazuh-manager-conf migrate-to-yml`: standard output, a new file (`-o`), a check (`--check`) or the upgrade step (`--replace`: `wazuh-manager.yml` beside the file with its owner and mode, the original kept as `.deprecated_backup`, nothing overwritten, nothing changed on failure); no message prints a secret: errors name pointers, and only the certificate, key and port rules quote the path or port they are about | `cli/manager-conf.cpp` |
| RF-10 | Byte range, line and column of every value a JSON pointer names in a YAML text | `src/yamlToJson.cpp` |
| RF-11 | `wazuh-manager-conf locate <pointer>...`, the framework's way to mask secrets: one JSON array on standard output, an object `{"pointer", "begin", "end", "line", "column"}` per value found, in the order of the file (`begin`/`end` byte offsets into the UTF-8 text, `end` exclusive; `line`/`column` 1-based, of `begin`, the column in characters), every occurrence of a duplicate key included, `[]` when nothing matches; an argument that does not start with `/` (a dotted key) is a usage error, never an empty answer; never prints a value; reads the YAML only — no schema or file checks | `cli/manager-conf.cpp` |
| RNF-1 | C++17, STATIC, manager only, pugixml + libyaml + rapidjson PRIVATE | `CMakeLists.txt` |
| RNF-2 | Schema embedded at build time (`generated/embeddedSchema.hpp`) | `CMakeLists.txt` |
| RNF-3 | Input limits: 1 MiB, depth 16; no DTD/external entities (pugixml has no DTD processing at all). YAML: 1 MiB before parsing, at most 16 collections open at once, checked on each node's start event, keys of at most 256 bytes, at most 100 element-level problems kept (the rest counted) | `src/xmlToJson.hpp`, `src/yamlToJson.hpp` |

## Design decisions

- **Schema as the single source of truth** (`schema/wazuh-manager.schema.json`): types, ranges, enums, defaults and
  descriptions of the 71 leaf options (the count `managerConfig_test.cpp`'s leaf guard,
  `Schema.EmbeddedSchemaPinsTheLeafCount`, pins). Draft-04 because it is
  what rapidjson's validator implements and what common tools (Python's `jsonschema.Draft4Validator`) validate
  with. Definitions (`duration`, `size`, `port`…) are reused through `allOf: [{$ref}]`
  (a bare `$ref` only as list `items`: `indexer.hosts`, `indexer.ssl.certificate_authorities`).
- **Schema-driven typing** over the pugixml DOM: the target type of every element decides the conversion, so
  `<disabled>no</disabled>` is the boolean `false`, `<port>1514</port>` is an integer, `<protocol>tcp,udp</protocol>`
  and `<hosts><host>…</host></hosts>` are arrays, and `true`/`false` fail with `type` ("booleans are yes/no" — the hint is added only when the option expects a boolean).
  Text is otherwise kept verbatim — whitespace included — so the schema names what is wrong.
- **Strictness pass over the raw text** before conversion: pugixml tolerates an unescaped `&` that is not a valid
  reference and `--` inside comments; both are rejected with their line, like every malformed-XML error
  (`invalid XML: … (line N)`, computed from pugixml's byte offset).
- **Validate the raw document, then fill defaults, then check semantics.** The effective document may therefore contain
  values the schema would reject on input for an optional section a consumer treats as non-fatal when absent (e.g.
  `remote.legacy` disabled and unconfigured): the schema's own root `required` (`cluster`, `indexer`)
  covers the sections that are never optional in practice, so a `validate` failure at PUT time replaces a startup
  crash for those; there is no more general re-validation of the effective document.
- **Defaults algorithm**: for every property of an object schema missing in the document, insert its
  `default` when declared (property or resolved `$ref`), else an empty object when it is an object schema; recurse into
  object properties. Options without `default` (`remote.legacy.local_ip`, `remote.https.verification_mode`,
  `remote.https.groups`, `auth.legacy_enrollment`, `task-manager.wpk_repository`) stay absent: absence is
  meaningful ("module default / inferred"); the required `cluster.key` and `indexer.hosts` have none either. A
  default the consuming module applies anyway is declared in the schema (`remote.https.ciphers`, `max_body_size`,
  `dual_stack` carry remoted_module's built-in values), so the effective document shows what is in force.
- **Ports**: a listener that binds nothing does not reserve its port: the legacy one unless
  `remote.legacy.enabled`, and `auth.port` unless authd binds it — `auth.disabled: no`, `auth.remote_enrollment: yes`
  and `auth.legacy_enrollment` (when unset, `remote.legacy.enabled`), the same condition authd applies.
  `remote.https.port` and `cluster.port` always do.
- **Files**: `LoadOptions::checkFiles` (default on) resolves relative paths against `LoadOptions::home` and uses absolute
  ones as they are. The certificate/key defaults are absolute (`/etc/wazuh-manager/certs/...`, the fixed configuration
  directory, which a custom home never moves), so unit tests turn the checks off or name the files explicitly under a
  temporary home; an operator-written relative path still means "relative to the manager home". Only `remote.https.{certificate,key,ca,ca_certificate}` and
  `auth.{ssl_agent_ca,ssl_manager_cert,ssl_manager_key}` are checked, and an empty value is skipped.
- **`indexer.ssl.*` is checked for its location, never for its existence.** The credential resolver may import the
  indexer CA and the connector pair from a co-located indexer's export at `--prestart`, which runs after the
  file-checked validation of a start, so requiring the files would refuse a fresh co-located start. Where they lie is
  the configuration's alone, and the resolver refuses any path outside `/etc/wazuh-manager/certs` before it looks for
  the file (error 22) — a 4.x `/etc/filebeat/certs/...` passed `validate` and then stopped the start. With file
  checks on, each listed CA, `certificate` and `key` must therefore pass the resolver's `certs_name()` rule: resolved
  against the home (so a relative path is refused), no empty, `.` or `..` component, and directly in
  `Utils::MANAGER_CONF_DIR/certs`. It is a file check because it is about this host's layout, and because the
  resolver reads the document through `dump --skip-file-checks`. The two copies of the rule are kept identical by
  hand.
- **`cluster.key` is required and has no default**: a well-known default key would be a shared secret; the installer
  always generates one. `cluster` and `indexer` are the only `required` properties at the document root:
  every manager runs as a cluster node, and `wazuh-manager-analysisd` cannot start with zero indexer hosts,
  so a document that omits either section, or one whose `cluster` omits `key`, fails with `required` at
  `validate` time instead of leaving the effective document with a gap that only breaks a daemon on restart.
- **The schema refuses what remoted's reader refuses**, so `validate` (and an API `PUT`) is the whole verdict on
  those options instead of a `wazuh-manager-remoted -t` at the next restart: `#/definitions/ip` (`remote.legacy.local_ip`,
  `remote.https.bind_addr`) is a pattern for exactly the addresses `OS_IsValidIP()` returns `1` for (one IPv4
  dotted quad, optionally `::ffff:`-prefixed, or one full or compressed IPv6 address; no CIDR, netmask, `any` or host
  name — the `!` negation it also tolerates is refused, since it means nothing for a bind address), and the
  `remote.https` strings carry the `maxLength` of `remote-config.h` (255 for `bind_addr`, `global_prefix`,
  `ciphers` and `groups`, 511 for the four paths). The pattern uses plain groups only: rapidjson's internal regex engine has no
  `(?:…)`, and its `^`/`$` anchor the whole pattern, so the alternation is wrapped in one group to read the same in
  Python. `cluster.bind_addr` is not an `ip`: clusterd binds it through asyncio, which also accepts a host name, so it
  is a `#/definitions/host` (a host name of dot-separated labels — letters, digits, `-` and `_`, which container names
  carry — or an `ip`); every `indexer.hosts` entry is a `#/definitions/url` (`http://` or `https://`, a host name,
  IPv4 address or bracketed IPv6 address, an optional `:port` and path), so `https://` alone is refused.
- **Durations and sizes stop where the readers would**: `w_parse_time()`, `w_parse_size()` and
  `Utils::parseStrToTime()` overflow on long digit strings (or throw, for `std::stol`), and the consumers keep the
  result in an `int` (`rids_closing_time` refuses more than `INT_MAX`, the task manager casts
  `agents_disconnection_time`). The `duration*` patterns therefore cap the digits per unit (9 in seconds, 7 in
  minutes, 5 in hours, 4 in days, 3 in weeks; at most 999999999 seconds) and the integer form carries the same
  `maximum`; `size` caps them so the byte count stays below 10^15, and refuses zero in any unit (`0K`), which
  remoted's reader refuses. Leading zeros stay free. An integer too long for `strtoll()` stays text in
  `xmlToJson`, so the pattern — not `maximum` — refuses it.
- **`remote.legacy.local_ip` has no default**: the installer omits it for an IPv6 listener so that remoted applies its own
  default.
- **An empty file is invalid** (XML needs a root); the minimal valid document is
  `<wazuh_config><cluster><key>...32 alphanumeric...</key></cluster><indexer><hosts><host>scheme://host:port</host>
  </hosts></indexer></wazuh_config>` — every other option keeps its schema default.
- **`validate` reports every problem in one run; the loader stops at the first**. A 4.x
  configuration carried into `wazuh-manager.conf` breaks dozens of rules, and fixing them one run at a time
  turned the migration into a loop. `validateAll()` therefore collects in three passes over one document:
  `xmlToJson` records element-level problems (a duplicate, stray text, a wrong list item, nesting too deep)
  and leaves that element out instead of stopping; the schema runs with rapidjson's
  `kValidateContinueOnErrorFlag` over what remains (each entry worded by the same `describe()` as the
  fail-fast error, and pointed at the offending key or item where rapidjson names its container); the
  cross-field rules then run on that document too — they read only values of the type the schema expects —
  skipping a pointer already reported. Only a document-level XML error (malformed text, the root) is alone,
  since nothing after it can be read. The three lists follow one another — element-level problems, then the
  schema's, then the cross-field rules' (`validateAll()` in `src/manager_config.cpp`): the conversion reports as it
  walks the file, the schema pass sorts by the position of the value in the document (a `required` one after the
  problems inside its object), and the cross-field rules report in the order `checkSemantics()` runs them. Duplicates and stray
  text are reported only where the schema defines the members: an unknown element is rejected once, by
  `additionalProperties`, and what it holds or how often it repeats would bury that line (a 4.x section
  carried over would otherwise add a line for each repeated child). `Document::parse()` and `validateFile()` keep the fail-fast validator: the daemons' `-t`,
  `dump` and `get` need one verdict. Both fail on exactly the same documents, and on every invalid vector
  the first error of `validateAll()` is, word for word, the one they report (pinned by the GTest).
- **YAML is typed by YAML's rules, not by the schema.** `yamlToJson()` never reads the schema: a plain scalar is
  null, a boolean (`true`/`false` in their three spellings), an integer (decimal, `0o` octal, `0x` hexadecimal) or a
  float by the YAML 1.2 core schema, and a string otherwise; a quoted or block scalar is always a string. So
  `enabled: yes` is the string `yes` and fails `type` (the hint says booleans are `true`/`false`), `name: 123` is an
  integer and fails, and a 32-digit `cluster.key` must be quoted. Enum values are not case-folded either:
  `protocol: ["TCP"]` fails `enum`, where the XML step normalizes `<protocol>TCP</protocol>` to the schema's spelling
  (RF-2); the converter writes that spelling, so a converted file is never affected. What a standard YAML 1.2 parser
  and the published schema accept is what the manager accepts. An empty value (`key:`) is null, which no option accepts; the hint says
  to write `""`, `[]` or `{}`.
- **YAML errors keep the XML step's two levels.** Document-level (empty pointer, `invalid YAML: line L, column C: …`,
  nothing else reported): libyaml's syntax and encoding errors, the size and depth limits, a key longer than 256
  bytes, a directive other than `%YAML 1.2` (any `%TAG` included), a tag (`!` included), an anchor, an alias, a merge
  key, a second document.
  Element-level (on a pointer, the rest still validated): a duplicate key (the first occurrence kept, the message
  naming both lines), a key that is not a string (the pair left out, reported on its mapping) and U+0000 in a quoted
  value or key (the consumers read values as C strings, so they would see only the text before it). Any other control
  character follows YAML: typed into the file as is, libyaml refuses the whole file (`control characters are not
  allowed`); written as an escape in a double-quoted string (`"\x01"`), it is data, which the schema judges per option
  (the `auth.ciphers` pattern refuses it, for example). Every value is read under the JSON pointer of its keys and
  every element-level problem keeps a copy of it, so both are bounded: the schema's longest name is 25 bytes and no
  section takes names of the operator's choosing, so a key over 256 bytes is refused outright, and the first 100
  element-level problems are kept, followed by one entry with no pointer that counts the rest (`N more problems in
  the YAML text are not listed`). Without the two bounds a 1 MiB text of long nested keys, each holding a flow mapping
  of keys that are not strings, needed gigabytes. The depth limit is
  enforced on the start events, before libyaml reads further: past a few thousand open collections its cost grows
  quadratically. libyaml's own encoding detection is kept, so a UTF-8 byte order mark is skipped; a stream it detects
  as UTF-16 is refused.
- **The converter writes only what the file says and proves it.** `convertToYaml()` converts the validated document
  *before* the defaults are filled (the same raw copy the semantics read), so the YAML carries the administrator's
  values and nothing else, in the file's order. Comments are not carried. The writer is hand-written for the
  schema's shapes (objects, scalar lists, strings, booleans, integers); anything else is an internal error on its
  pointer. A value that is not valid UTF-8 passes the XML reader, which does not check the encoding, but YAML cannot
  carry it: it is refused on its pointer as a problem of the file, with the hint to re-encode it. Strings are always double-quoted and escape every character YAML would not keep as written (controls,
  DEL, NEL — which libyaml folds into a space inside a quoted string — LS, PS, the byte order mark); keys are quoted
  unless they can only be read as a string. Every conversion reads its own output back with `yamlToJson()` and
  compares it with the source document member by member — names, order, JSON types, values — so the writer and the
  reader check each other; a difference returns an internal error naming the pointer, never the value.
- **`--replace` never overwrites and never half-migrates.** The upgrade step converts, writes a temporary file beside
  the target (created `0600`, synced, then given the original's owner — as root — and mode), loads it back as YAML,
  and publishes it with `link()`, which fails instead of replacing a `wazuh-manager.yml` that appeared meanwhile;
  the original becomes `.deprecated_backup` the same way, so an existing backup is never replaced either (the
  original then stays, with a warning). An existing `wazuh-manager.yml` makes the whole step a no-op, with a warning
  when the XML file is still beside it: a crash between the two links leaves exactly that state, which the next run
  reports instead of converting again. There is no fallback for a file system without hard links (a rename with
  `RENAME_NOREPLACE` is not supported on NFS either): `link()` failing with `EPERM` or `EOPNOTSUPP` changes nothing
  and the error names the conversion by hand (`-o`, which creates its file with `O_EXCL`, then a rename). A missing XML file is a no-op too (a fresh installation, or a migration
  already done).
- **Value ranges come from the parse, in bytes.** `yamlValueRanges()` runs the same reader with a hook that records
  the start and end marks of the requested nodes. libyaml counts characters after an initial byte order mark, so the
  marks are mapped to byte offsets in one forward pass over the text. A block collection has no closing token and
  libyaml marks its end on the next line, so it ends where its last value does; a block scalar's end mark lies past
  its closing line break, so block ranges are trimmed back to their last character and a replaced value leaves the
  next key on its own line. Every occurrence is reported, a duplicate key's value included, so masking a secret also
  covers a copy the loader would reject; a value under a key that is not a string has no pointer and is never
  reported. Comments are not values: a secret left in a YAML comment is not covered by a range.
- **A YAML text over 1 MiB is refused before parsing**, as an XML one is. The converter's output is read back under
  the same limit. Typical files shrink when converted (closing tags disappear), but the converter adds a header naming
  the source and quotes every string, so a file made mostly of one long value grows: an XML file within a few hundred
  bytes of the limit can convert to more than 1 MiB even when nothing needs escaping (a 1 048 474-byte file whose only
  long value is plain text did), and characters that need escaping widen that margin. Such a file fails with the
  read-back internal error on `/`.

## Architecture

`Document::parse()` (`src/manager_config.cpp`) runs the pipeline in one direction, stopping at the
first error (`validateAll()` runs the same stages but collects every error — see Design decisions):

```mermaid
flowchart LR
    A[XML text] --> B["xmlToJson<br/>strict pass + canonical JSON"]
    B -->|"invalid XML"| X1[reject]
    Y[YAML text] --> BY["yamlToJson<br/>YAML 1.2 core typing"]
    BY -->|"invalid YAML"| X1
    BY --> C
    B --> C["validateAgainstSchema<br/>raw document"]
    C -->|"schema: pointer + keyword"| X2[reject]
    C --> D["fillDefaults<br/>recurse into every object"]
    D --> E["checkSemantics<br/>raw + effective"]
    E -->|"semantics"| X3[reject]
    E --> F["Document<br/>effective JSON"]
```

Semantics rules read from the **raw** document where a schema default would otherwise mask the
operator's intent (certificate/key pairing — see Design decisions), and from the **effective** one
everywhere else (port collisions, file existence). The effective document is never re-validated
against the schema after `fillDefaults`: a `required` property with no default (`cluster`, `indexer`,
`cluster.key`, `indexer.hosts`) is what makes an absent section fail at the `validateAgainstSchema`
step instead of silently defaulting into a broken effective document.

`LoadOptions::format` picks the parsing step; everything after it is shared, so the two languages cannot judge a
configuration differently. The converter takes the raw document of the XML path and checks its own output:

```mermaid
flowchart LR
    X[XML text] --> P["xmlToJson + schema + semantics<br/>(as Document::parse)"]
    P -->|"invalid"| ALL["every error<br/>(validateAll)"]
    P --> R["raw document<br/>(before defaults)"]
    R --> W["jsonToYaml<br/>header + quoted block YAML"]
    W --> B["yamlToJson<br/>read back"]
    B --> C{"firstDifference<br/>(names, order, types, values)"}
    R --> C
    C -->|"identical"| OK["YAML text"]
    C -->|"differs"| BUG["internal error<br/>on the pointer"]
```

## Layout

```
manager_config/
├── CMakeLists.txt                 # STATIC lib, schema embedding, tests under UNIT_TEST
├── schema/wazuh-manager.schema.json
├── include/manager_config/{manager_config.hpp, manager_config_c.h}
├── src/{xmlToJson,schemaValidate,defaults,semantics,manager_config,manager_config_c}.cpp
├── src/yamlToJson.cpp              # YAML step (libyaml events) and yamlValueRanges()
├── src/jsonToYaml.cpp              # the converter's writer and firstDifference()
├── src/embeddedSchema.hpp.in       # configure_file() -> <build>/generated/embeddedSchema.hpp
├── cli/manager-conf.cpp            # bin/wazuh-manager-conf (validate, get, dump, locate, migrate-to-yml)
└── tests/
    ├── unit/managerConfig_test.cpp   # target manager_config_utest (with the three files below)
    ├── unit/yamlToJson_test.cpp      # the YAML step: twins, rejections, typing, rules
    ├── unit/convertToYaml_test.cpp   # the writer and the conversion
    ├── unit/yamlValueRanges_test.cpp # value ranges, each one checked by masking it
    ├── unit/yamlTwins.hpp            # the YAML twin of each valid XML vector, inline
    ├── cli/manager_conf_cli_test.sh  # test manager_config_cli, over bin/wazuh-manager-conf
    └── vectors/{valid,invalid}/*.conf + expected/*.json   # XML: the converter's inputs and the schema cases
```

## Consumer contract

- **Two APIs, one implementation**: C++ (`manager_config.hpp`, `Document::load`/`Document::parse`, and
  `validateAll`/`validateFileAll` for the whole list of problems) for the engine and `bin/wazuh-manager-conf`; a C ABI (`manager_config_c.h`, `mconf_load`/`mconf_load_ex`/
  `mconf_validate`) for the C daemons through libconfig's `w_mconf_*()` wrappers
  (`src/config/src/mconf-config.c`). Both call the same `Document::parse()` pipeline — there is no
  second validator to keep in sync.
- **Link**: `target_link_libraries(<your_target> PRIVATE manager_config)`. STATIC + PIC (RNF-1/RNF-2);
  the schema is embedded in **your** binary at build time (`generated/embeddedSchema.hpp`) — a schema
  change (e.g. a new `required` entry) only takes effect for a consumer after it is rebuilt and
  reinstalled, not merely after `bin/wazuh-manager-conf` is.
- **File checks**: `LoadOptions::checkFiles` / `mconf_load_ex`'s `check_files` (default on) resolve
  certificate/key paths against `home` and fail if they don't exist, and refuse an `indexer.ssl.*` path that is
  not directly in `/etc/wazuh-manager/certs` (see Design decisions). Daemon start-up loads with
  `check_files == 0` — file existence is `-t`'s and `wazuh-manager-conf validate`'s job, not the
  plain loader's, so a daemon can come up with an as-yet-uncreated certificate and let `-t` catch it.
- **`mconf_t` is immutable** after `mconf_load_ex()` returns: concurrent `mconf_section_json()` /
  `mconf_document_json()` calls on one handle need no external locking. Do not add mutation on the C++
  side without re-checking every caller that relies on this (modulesd reads sections from arbitrary
  threads at arbitrary times).
- **Errors**: C++ callers get `Error{pointer, message}` (`what()` renders `"<pointer>: <message>"`, or
  just the message when `pointer` is empty); C callers get -1 and a filled `err` buffer. Render the
  pointer to the operator as-is — it is the schema location of the offending option, not a bug.
- **Ownership**: `mconf_section_json()`/`mconf_document_json()` return a `malloc`'d C string the caller
  `free()`s; `mconf_free()` releases the handle.
- **Formats** (the C ABI takes the default): `LoadOptions::format` (default `Format::Yaml`; the
  last member, so existing aggregate initialisations are unchanged) selects the parsing step of
  `Document::parse()`/`load()` and `validateAll()`/`validateFileAll()`; pass `Format::Xml` to read the previous
  version's file. `CONFIG_FILE_NAME` (`wazuh-manager.yml`) and `LEGACY_CONFIG_FILE_NAME` (`wazuh-manager.conf`) are the
  file names every C++ consumer uses (the engine, `wazuh-manager-certs`, the CLI); `legacyConfigHint(path)` is the
  sentence the file loaders append to their not-found error, which the C daemons log inside `(1244)`; it names the
  `wazuh-manager-conf` beside the running binary (every daemon and tool of an installation is in its `bin/`), or
  `/var/wazuh-manager/bin/wazuh-manager-conf` when there is none. `convertToYaml(xmlText, sourceName, options)` and
  `convertFileToYaml(file, options)` return the YAML text or every error of the XML file (they always read XML,
  whatever `format` says; `checkFiles` and `home` apply). `yamlValueRanges(text, pointers)` returns a `ValueRange`
  (pointer, byte `begin`/`end`, 1-based lines and character columns) per value found, in the order of the text, or
  the document-level error the loader would give; which pointers are secret is the caller's list.

## Tests

```bash
cmake -S $WAZUH_REPO/src -B $WAZUH_REPO/src/build -DUNIT_TEST=ON
cmake --build $WAZUH_REPO/src/build -j --target manager_config_utest wazuh-manager-conf
ctest --test-dir $WAZUH_REPO/src/build -L manager_config --output-on-failure
```

`-L manager_config` is the module-wide ctest label and runs the two registered tests:
`manager_config_utest` (GTest over the library) and `manager_config_cli` (the end-to-end script over
`bin/wazuh-manager-conf` — hence the second build target above, which is not a dependency of the test
binary). `-L manager_config_utest` selects the GTest alone. To run a suite by hand (the script with absolute paths:
some cases change directory):

```bash
$WAZUH_REPO/src/build/shared_modules/manager_config/tests/unit/manager_config_utest
sh $WAZUH_REPO/src/shared_modules/manager_config/tests/cli/manager_conf_cli_test.sh \
   $WAZUH_REPO/src/build/bin/wazuh-manager-conf $WAZUH_REPO/src/shared_modules/manager_config/tests/vectors $WAZUH_REPO
```

The GTest collects `tests/unit/*.cpp` with `file(GLOB)` at configure time: a new test file is compiled only after
`cmake $WAZUH_REPO/src/build` reconfigures the tree.

| Test file | What it pins |
|---|---|
| `managerConfig_test.cpp` | the XML step, the schema, defaults, the cross-field rules, `validateAll()` (all on the XML vectors, with `Format::Xml`), the file loaders' YAML default and the legacy-file hint (`FileLoad.*`, over the YAML twins), the C ABI and the leaf count |
| `yamlToJson_test.cpp` | the YAML step: each YAML twin loads to the same effective document as its XML vector, every document-level rejection, the core typing, the two error levels, the accepted forms (`%YAML 1.2`, flow style, CRLF, a byte order mark) |
| `convertToYaml_test.cpp` | the writer (exact text, escapes, quoted keys, refused values, a safe header, `firstDifference`) and the conversion: every valid XML vector round-trips, the converter writes each YAML twin byte for byte, invalid files give `validateAll()`'s errors, no error carries a value |
| `yamlValueRanges_test.cpp` | every scalar style and collection shape, byte offsets around multi-byte characters, a byte order mark and CRLF, duplicates and non-string keys, escaped and nested pointers — each range also replaced by a mask and the result re-read |
| `yamlTwins.hpp` | the YAML twins themselves, inline, shared by the YAML test files and `FileLoad.*` |
| `cli/manager_conf_cli_test.sh` | the CLI: `validate`/`get`/`dump` on YAML (the valid vectors converted by the CLI itself, or inline YAML), the default files (`wazuh-manager.yml`; `wazuh-manager.conf` for `migrate-to-yml`), the legacy-file hint and the XML-file hint of `validate`, `locate` (ranges that select exactly the values asked for, line and character column after multi-byte text, `[]` for an absent pointer, invalid YAML, the 1 MiB limit on both sides, a missing file, no pointer, a dotted key, a block scalar from its indicator to its last line, a collection from its first item to its last value, never a value on standard output), `migrate-to-yml` on standard output, with `-o`, `--check` and `--replace` (owner and mode, an existing YAML or backup, an invalid file left untouched, a file system without hard links (a preloaded `link()` shim: nothing changed, the conversion by hand named and working), no temporary file left, no option value in any output), and the YAML file the installer generates (`gen_wazuh.sh` with its variables, IPv6 without an address and `connection_overtake_time` included; `WriteManager()` itself for authd disabled, which `gen_wazuh.sh` never takes), loaded as it is |

CI runs both on every PR touching `src/shared_modules/manager_config/**` (except this README),
`src/shared_modules/utils/managerConfDir.hpp`, the installer files the CLI suite executes (`gen_wazuh.sh`, `shared.sh`,
`inst-functions.sh`, `template-select.sh` and the seven generic templates `WriteManager()` reads — it
validates the configuration the installer generates), the files the installer text-handling suite covers
(`dist-detect.sh`, `src/init/tests/test_installer_text_tools.sh`, both `generic_wrapper.sh`) or the configure and
build inputs, via
`.github/workflows/5_testunit_managerconfig.yml` (its `paths:` list is the exact set): one job with the
installer text-handling suite and the two suites plus a
coverage report (uploaded, not gated) and an ASAN/UBSAN job that runs the GTest only — the CLI suite
asserts exact exit codes and an empty stderr, which a sanitizer's reports would break.

The Python framework never parses the file itself: it runs `bin/wazuh-manager-conf dump`/`validate`, and `locate` to
find the bytes of the secrets it masks (`framework/wazuh/core/manager_conf.py`, `validate` in
`framework/wazuh/core/manager.py`).

## Errors

| Situation | Message |
|---|---|
| file missing, unreadable or larger than 1 MiB | plain message, empty JSON pointer (`configuration file not found: <path>` only when the path does not exist — followed by `; <dir>/wazuh-manager.conf is the previous version's configuration: convert it with '/var/wazuh-manager/bin/wazuh-manager-conf -f <dir>/wazuh-manager.conf migrate-to-yml --replace'` when the missing file is a `wazuh-manager.yml` with that file beside it, which the CLI prints as a second line after `(1239)`; `configuration file cannot be read: <path>: <system error>` for any other access error, a directory included; `… larger than 1048576 bytes: …`). The CLI checks the file itself first and reports a missing one as `(1239): Configuration file not found: '<path>'.` and any other access error as `(1244): Invalid configuration at '/': configuration file cannot be read: <path>: <reason>.`; the C daemons render the loader's message under `(1244)` |
| malformed XML, raw `&`, `--` in a comment, second root, wrong root | `invalid XML: … (line N)` / specific message with the line, empty JSON pointer |
| malformed YAML or a construct the file may not use (tag, anchor, alias, merge key, directive other than `%YAML 1.2`, second document, too deep, a key longer than 256 bytes) | `invalid YAML: line L, column C: <reason>`, empty JSON pointer (`(1244): Invalid configuration at '/': …` in the CLI) |
| `locate` on a file that is not valid YAML, or with no pointer | `(1244): Invalid configuration at '/': invalid YAML: line L, column C: <reason>.` (the document-level error above, never a value), nothing on standard output, exit `1`; a missing or unreadable file as for the other commands; no pointer: `wazuh-manager-conf: 'locate' takes one or more JSON pointers (e.g. /cluster/key)` and the usage, exit `1` |
| duplicate YAML key, key that is not a string | on the pointer of the duplicate or of its mapping: `duplicate key '<key>' (lines A and B)`, `key '<key>' is not a string; quote it to use it as a name (line N)`; past the first 100 such problems, one entry with an empty pointer: `N more problems in the YAML text are not listed` |
| conversion of a value that is not valid UTF-8 | `the value is not valid UTF-8, which YAML cannot carry: re-encode the file as UTF-8`, on its pointer |
| a quoted YAML value or key holding U+0000 (written `\0`, `\x00` or `\u0000`) | `a value may not contain the NUL character (line N)` on its pointer; `a key may not contain the NUL character (line N)` on its mapping |
| conversion that does not read back identically (a bug, or a converted text over 1 MiB: see the design decision on the 1 MiB limit) | `internal error: the converted text does not read back as the same configuration`, on the pointer of the first difference |
| `migrate-to-yml -o` on an existing file, or a file that cannot be written | `wazuh-manager-conf: <file>: the output file already exists` / `<file>: <step>: <system error>`, exit `1`, nothing left behind |
| `migrate-to-yml --replace` with nothing to do but something to say | `wazuh-manager-conf: WARNING: <conf> is ignored: <yml> is the active configuration.` / `WARNING: <backup> already exists: <conf> was left in place.` on stderr, exit `0` |
| schema / semantics | JSON pointer + violated keyword (`/remote/https/port: does not satisfy 'maximum' … [schema …]`; the schema root shows as `[schema /]`). `bin/wazuh-manager-conf` renders it as `(1244): Invalid configuration at '<pointer>': <reason>.` (`'/'` for an empty pointer) — `validate` one such line per problem, `get`/`dump` the first only; the C daemons put the file path in the subject and `Error::what()` (`<pointer>: <reason>`) in the reason |

## License

Dual-licensed under `GPL-2.0-only OR AGPL-3.0-or-later`: the C daemons use it under GPLv2 and the engine under AGPLv3. See [COPYING](COPYING).
