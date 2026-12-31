# HLP — High-Level Parsers

## Overview

`hlp` is a library of **type-specific parsers** for the Wazuh Engine's log parsing pipeline. Each parser is a self-contained function that can recognize, validate, and extract a particular data type (IP addresses, dates, JSON, CSV, URIs, etc.) from a raw text input, optionally mapping the result into a JSON event.

Parsers are composed from two layers:

- **Syntax parsers** — lightweight, character-level combinators that consume input without semantic validation.
- **Semantic parsers** — validation and mapping functions that run after syntax recognition, converting the matched text into typed JSON fields.

The `logpar` module compiles log format expressions into parser chains by selecting the appropriate HLP builder function for each field type.

## Architecture

```
              Log format expression (logpar)
                        │
                        ▼
              ┌───────────────────┐
              │  ParserBuilder    │   hlp::Params → hlp::parser::Parser
              │  (factory fn)     │
              └────────┬──────────┘
                       │
          ┌────────────┼─────────────┐
          ▼            ▼             ▼
     getIPParser  getDateParser  getTextParser  ...
          │            │             │
          ▼            ▼             ▼
    ┌──────────────────────────────────────┐
    │       Three-Phase Execution          │
    │                                      │
    │  1. Syntax parsing                   │
    │     syntax::Parser(input)            │
    │     → Result<string_view>            │
    │                                      │
    │  2. Semantic parsing                 │
    │     SemParser(parsed_text)           │
    │     → Mapper | Error                 │
    │                                      │
    │  3. Mapping                          │
    │     Mapper(json::Json& event)        │
    │     → sets typed field in event      │
    └──────────────────────────────────────┘
```

### Three-Phase Pipeline

The `parser::run()` function orchestrates the three phases:

| Phase | Input | Output | Purpose |
|-------|-------|--------|---------|
| **Syntax** | `string_view` text | `Result<SemToken>` with remaining | Character-level pattern matching (what to consume) |
| **Semantic** | Matched `string_view` | `Mapper` or `Error` | Type validation (is it a valid IP? valid date?) |
| **Mapping** | `json::Json& event` | Modified event | Write the typed value into the target field |

This separation allows syntax to be fast and reusable, while semantic validation and mapping vary per data type.

## Key Concepts

### Parser Type

```cpp
namespace hlp::parser {
    using Mapper    = std::function<void(json::Json&)>;
    using SemParser = std::function<std::variant<Mapper, base::Error>(std::string_view, bool)>;
    struct SemToken { std::string_view parsed; SemParser semParser; };
    using Parser    = abs::Parser<SemToken>;  // function<Result<SemToken>(string_view)>
}
```

The semantic parser receives the matched text plus an `enableTrace` flag. When `enableTrace` is `false`, parsers may
skip building detailed error strings and return an empty `base::Error` instead.

### Params — Builder Input

Every parser builder receives the same `Params` struct:

```cpp
struct Params {
    std::string name;         // Parser name (used in error traces)
    std::string targetField;  // JSON path to set in the event (empty = no mapping)
    Stop stop;                // End-token strings that delimit the parser's input
    Options options;          // Parser-specific extra arguments
};
```

### ParserBuilder

```cpp
using ParserBuilder = std::function<parser::Parser(const Params&)>;
```

The `logpar` module maintains a registry of `ParserBuilder` functions, one per type name (e.g., `"ip"` → `getIPParser`).
`hlp::registerParsers()` (`logpar/include/logpar/registerParsers.hpp`) registers 28 of the 30 builders below;
`getEofParser` is not a parser type: `logpar` and the builder's HLP transform append it to a whole expression, and
`getUriNumericPortParser` is selected only by the builder's `parse_uri` transform.

### Syntax Combinators

The `syntax.hpp` header provides low-level combinators that build syntax parsers:

| Combinator | Operator | Description |
|------------|----------|-------------|
| Sequence | `lhs & rhs` | Succeeds if both parsers succeed in order |
| Choice | `lhs \| rhs` | Succeeds if either parser succeeds |
| Optional | `opt(p)` | Always succeeds |
| Repeat | `times(p, min, max)` | Matches min–max times (0 = unbounded) |
| Many | `many(p)` | Zero or more |
| Many1 | `many1(p)` | One or more |
| Repeat exact | `repeat(p, n)` | Exactly n times |

Basic syntax parsers (namespace `syntax::parsers`): `any()`, `char_(c)`, `digit()`, `hex()`, `alnum(additional = "")`,
`literal(str, caseSensitive = true)`, `toEnd(char)`, `toEnd(string)`, `toEnd(vector<string>)`, `toEnd()`.
The combinators live in `syntax::combinators`.

### Abstract Result

`abs::Result<T>` is a generic parse result that supports nesting:

- `success()` / `failure()` — outcome
- `remaining()` — unconsumed input
- `hasValue()` / `value()` — whether a value was extracted, and the value of type `T`
- `nested()` — child results from sub-parsers
- `trace()` — parser name for error reporting

Factory helpers: `makeSuccess(...)`, `makeFailure(...)`.

## Directory Structure

```
hlp/
├── CMakeLists.txt
├── include/hlp/                      # Public headers
│   ├── hlp.hpp                       # All parser builder declarations + Params/ParserBuilder types
│   ├── parser.hpp                    # Parser, SemToken, Mapper, SemParser, parse(), run(), combinators
│   └── abstractParser.hpp            # Result<T>, Parser<T>, makeSuccess/makeFailure
├── src/
│   ├── syntax.hpp                    # Syntax-level parser type, combinators, basic parsers
│   └── parsers/                      # One .cpp per parser type
│       ├── text.cpp                  # getTextParser — match until stop token
│       ├── literal.cpp               # getLiteralParser — exact string match
│       ├── number.cpp                # getByte/Short/Integer/Long/Float/Double/... parsers
│       ├── number.hpp                # Number parsing helpers (tryStrToNumber)
│       ├── bool.cpp                  # getBoolParser — "true"/"false"
│       ├── ip.cpp                    # getIPParser — IPv4/IPv6 via inet_pton
│       ├── date.cpp                  # getDateParser — chrono-based date parsing + TZDB
│       ├── json.cpp                  # getJSONParser — rapidjson Document over a StringStream, depth-bounded
│       ├── xml.cpp                   # getXMLParser — pugixml parser
│       ├── web.cpp                   # getUriParser, getUAParser, getFQDNParser
│       ├── dsv_csv.cpp               # getDSVParser, getCSVParser — delimiter/comma separated
│       ├── kvmap.cpp                 # getKVParser — key-value map parsing
│       ├── quoted.cpp                # getQuotedParser — quoted string extraction
│       ├── between.cpp              # getBetweenParser — match between delimiters
│       ├── alphanumeric.cpp         # getAlphanumericParser
│       ├── encodings.cpp            # getBinaryParser — base64 decoding
│       ├── file.cpp                  # getFilePathParser, getFileFieldParser — Windows/Unix paths
│       ├── ignore.cpp                # getIgnoreParser — skip repeated prefix
│       ├── eof.cpp                   # getEofParser — match end of input
│       ├── parse_field.hpp          # Field class + getField/unescape/updateDoc helpers
│       └── parse_field.cpp          # Field parsing implementation (for DSV/KV)
├── benchmark/src/
│   └── parsers_bench.cpp             # kv and xml document-building cost against the members per object
└── test/src/unit/
    ├── hlp_test.hpp                  # Test harness and helpers
    ├── address_space_cap.hpp         # Runs a check in a child with a capped address space (KV numeric keys)
    ├── hlp_test.cpp                  # General integration tests
    ├── text_test.cpp
    ├── literal_test.cpp
    ├── numeric_test.cpp
    ├── eof_test.cpp
    ├── alnum_test.cpp
    ├── bool_test.cpp
    ├── between_test.cpp
    ├── date_test.cpp
    ├── binary_test.cpp
    ├── json_test.cpp
    ├── ip_test.cpp
    ├── ignore_test.cpp
    ├── xml_test.cpp
    ├── quoted_test.cpp
    ├── file_test.cpp
    ├── web_test.cpp
    ├── kvmap_test.cpp
    ├── dsv_csv_test.cpp
    ├── parse_field_test.cpp          # getField quoting/escaping edge cases
    └── objectBuild_diff_test.cpp     # kv/xml output compared with a frozen copy of the pre-PathWriter implementation
```

## Public Interface

### Parser Builders (hlp.hpp)

All builders follow the signature `Parser fn(const Params&)`. Each validates its `params`, constructs a syntax parser from combinators, wires up a semantic parser, and returns a composed `Parser`.

`Stop` says whether the builder throws `std::runtime_error` when `params.stop` is empty ("Required") or
does not read it at all ("—"). `Options` lists what each builder accepts; any other count or shape
throws at build time. Builders declared in `hlp.hpp` live in namespace `hlp::parsers`.

| Builder | Type Parsed | Stop | Options |
|---------|-------------|------|---------|
| `getTextParser` | Any text until stop | Required | none |
| `getLiteralParser` | Exact string | — | exactly `[literal]` |
| `getEofParser` | End of input | — | none |
| `getBoolParser` | `true` / `false` | — | none |
| `getByteParser` | 8-bit integer | — | none |
| `getShortParser` | 16-bit integer | — | none |
| `getIntegerParser` | 32-bit integer | — | none |
| `getLongParser` | 64-bit integer | — | none |
| `getUnsignedLongParser` | Unsigned 64-bit | — | none |
| `getHalfFloatParser` | 16-bit float | — | none |
| `getFloatParser` | 32-bit float | — | none |
| `getDoubleParser` | 64-bit float | — | none |
| `getScaledFloatParser` | Scaled float | — | none |
| `getBinaryParser` | Base64 string | — | none |
| `getDateParser` | Date/time | — | `[format]` or `[sample]`, optionally followed by a locale (default: the C/POSIX locale) |
| `getIPParser` | IPv4 / IPv6 | — | none |
| `getUriParser` | URI (ECS url) | Required | none |
| `getUriNumericPortParser` | URI (ECS url), the port written as a number instead of a string (used by `parse_uri` for a target whose `port` is a numeric schema field) | Required | none |
| `getUAParser` | User-Agent | Required | none |
| `getFQDNParser` | Domain name | — | none |
| `getFilePathParser` | File path: writes `path` (the text before the last separator, the separator when it is the first character, the whole input without one), `name`, `ext` (empty without one) and, for a path with backslashes that starts with a letter and `:`, `drive_letter` | Required | none |
| `getFileFieldParser` | File path, with the members the schema declares for a file: `path` (the whole path), `directory` (what `getFilePathParser` writes as `path`, nothing without a separator), `name`, `extension`, `drive_letter`; a part the path does not have is not written (used by `parse_file` for a target that declares those members) | Required | none |
| `getJSONParser` | JSON value | — | none |
| `getXMLParser` | XML document | Required | none, or `[module]`: `default` or `windows` |
| `getDSVParser` | Delimiter-separated | Required | `[delimiter, quote, escape, header1, header2, ...]` (at least 5; the three characters single) |
| `getCSVParser` | Comma-separated | Required | `[header1, header2, ...]` (at least 2; delimiter `,`, quote and escape `"`) |
| `getKVParser` | Key-value map | — | exactly `[separator, delimiter, quote, escape]` (separator ≠ delimiter, both non-empty; quote and escape single characters; the separator does not start or end with the escape and the delimiter does not start with it) |
| `getQuotedParser` | Quoted string | — | 0–2: `[quote, escape]`, single characters, defaults `"` and `\` |
| `getBetweenParser` | Between delimiters | — | exactly `[start, end]`, not both empty |
| `getAlphanumericParser` | Alphanumeric chars | — | 0 or 1: `[additional_chars]` also accepted |
| `getIgnoreParser` | Skip prefix | — | exactly `[string_to_ignore]` (non-empty); a `targetField` is rejected |

### Execution (parser.hpp)

```cpp
// Run syntax → semantic → mapping pipeline
std::optional<base::Error>
parser::run(const Parser& parser, std::string_view text, json::Json& event, bool enableTrace = true);

// Run syntax → semantic and hand the mappers to a consumer instead of applying them
template<typename Consumer> // std::optional<base::Error>(const std::vector<Mapper>&)
std::optional<base::Error>
parser::parse(const Parser& parser, std::string_view text, bool enableTrace, Consumer&& consumer);
```

`parser::run` returns an empty optional on success. On failure it returns a `base::Error`; when `enableTrace` is
`false`, the error is still present but its `message` may be empty.

`parser::parse` is the first two phases of `parser::run`, with the same errors; `parser::run` is `parser::parse`
with a consumer that applies the mappers to the event. When the text is parsed, the consumer gets the mappers in
the order they must be applied and returns the result of the call. It may apply them to as many documents as it
needs, a mapper writes the same result each time: the `parse_*` helpers use it to validate what a parser writes on
a document of their own before they apply it to the event, without parsing the text again. The mappers are only
valid inside the consumer: they refer to the result of the syntax phase, which `parser::parse` owns, and may keep
views into `text`. So `text` has to stay as it is until the last mapper is applied. When it lives in a document
the mappers write to (the source field of a helper), a mapper that overwrites it can invalidate the view of a later
one: that condition is the one `parser::run` has always had, and applying the mappers first to another document
does not change it.

### HLP-Level Combinators (parser.hpp)

```cpp
namespace hlp::parser::combinator {
    Parser choice(const Parser& lhs, const Parser& rhs);      // try left, then right
    Parser opt(const Parser& parser);                         // parser becomes optional
    Parser all(const std::vector<Parser>& parsers);           // run parsers in order, nest results
}
```

### TZDB Initialization

```cpp
void hlp::initTZDB(const std::string& path, bool autoUpdate, const std::string& forceVersion = "");
```

Initializes the timezone database used by the date parser. `main.cpp` calls it with
`<analysisd.tzdb_path>/iana`, `analysisd.tzdb_auto_update` and `analysisd.tzdb_force_version_update`
(defaults in `conf/src/conf.cpp`; operator reference in the engine book's
[Time-zone database](../../../../docs/ref/modules/engine/configuration.md#time-zone-database)). A forced version turns auto-update
on and downloads that version unless it is already the loaded one; with no database present and auto-update
disabled it throws.

## Implementation Details

### Parser Pattern

Each parser builder in `src/parsers/` follows the same structure:

1. **Validate `params`** — check required options, stop tokens
2. **Build syntax parser** — compose `syntax::Parser` from combinators
3. **Build semantic parser** — create a `SemParser` lambda that validates the matched text and returns a `Mapper`
4. **Return composed parser** — a lambda that runs syntax, wraps the result in `SemToken{parsed, semP}`

Example flow for `getIPParser`:
- Syntax: `ipv4 | mixed | ipv6` using digit/hex combinators
- Semantic: validates via `inet_pton(AF_INET)` and `inet_pton(AF_INET6)`
- Mapper: `event.setString(parsed, targetField)`

### Nesting depth cap

The JSON, XML and KV parsers (`getJSONParser`, `getXMLParser`, `getKVParser`) build JSON structure from event text, so they share one nesting cap: `json::Json::MAX_DEPTH = 256`, declared in `src/engine/source/base/include/base/json.hpp` next to `json::Json::parseBounded`, which the `json::Json` constructors from text use as well. It is a compile-time constant: it is not configurable, and it is not a size limit (the size of the input is capped by remoted, before the engine).

Input nested deeper than 256 levels (`json::Json::MAX_DEPTH`) is rejected: the parser fails as on invalid input, the field is not set and nothing is logged; only a test-mode trace (`enableTrace`) carries the `nesting depth exceeds the limit (256)` message (`json::Json::DEPTH_ERROR_MSG`).

The root container is level 1: 256 nested containers (objects and arrays) parse, the 257th fails. What is counted and what each parser returns:

| Parser | Depth unit | Fails at | Returns |
|--------|------------|----------|---------|
| `getJSONParser` | open JSON containers (objects and arrays), counted by `json::Json::parseBounded` | the 257th nested container | Syntax-phase failure (`makeFailure`) whose trace names the limit; no document is built |
| `getXMLParser` | containers of the document it builds, counted by `xmlToJson`: the document is level 1, each element adds one and a repeated sibling two (the array and its element); in `windows` mode the `Event` and `Data` elements add none. A first sibling moved into the array when the second one appears is counted at its new depth. Independently of that count, no element may be nested more than 256 elements deep (a top-level element is level 1), whether or not it counts as a level of the result: in `windows` mode `Event` and `Data` add no level to the result but do count as elements | the 257th nested container (255 nested elements fill the cap), or an element nested 257 elements deep | Semantic-phase `base::Error`, the same contract as `Invalid XML` |
| `getKVParser` | tokens of the destination path of a key, with or without a value: one level per `.` plus one | a key with 256 dots (a key with 255 dots maps) | Semantic-phase `base::Error` |

`parser::run()` turns either failure into a `base::Error` that carries the message only when tracing is enabled (test mode) and is empty otherwise, exactly as for any other parse failure.

A `std::bad_alloc` while the KV, XML or DSV/CSV parser builds its document leaves `parser::run()` before anything is mapped; one raised while mapping leaves the fields mapped before it. An allocation failure inside the XML library does not throw: it fails the parse like any other invalid XML, and nothing is mapped.

The XML parser creates one `json::PathWriter` per parse, and `xmlToJson` and the `windows` module read and write the document through it. Repeated sibling elements are appended to their array, which grows geometrically. `xmlToJson` descends the XML tree carrying the [anchor](../base/README.md#json-path-writer) of the parent node and writes each element's text and attributes with paths relative to the element's own anchor. Each element resolves its name a fixed number of times, independent of how many writes or children it has, and promoting an element to an array on its first repeated sibling moves the value instead of copying it. The writer is described in the [JSON Path Writer](../base/README.md#json-path-writer) section of the `base` README.

Sibling elements that share a name become one array under that name, in document order. The first one is written as an object and is moved into the array when the second one appears; each element of the array holds the `#text`, the `@<attribute>` members and the child elements of its own sibling, and the same rule applies inside it:

| Input | Output |
|---|---|
| `<r><a>1</a></r>` | `{"r":{"a":{"#text":"1"}}}` |
| `<r><a>1</a><a>2</a></r>` | `{"r":{"a":[{"#text":"1"},{"#text":"2"}]}}` |
| `<r><a><x>1</x></a><a><x>2</x></a></r>` | `{"r":{"a":[{"x":{"#text":"1"}},{"x":{"#text":"2"}}]}}` |
| `<r><a k="1"><b>1</b><b>2</b></a><a/></r>` | `{"r":{"a":[{"@k":"1","b":[{"#text":"1"},{"#text":"2"}]},{}]}}` |

In `windows` mode the named `Data` of a repeated element are members of that element of the array: `<Event><EventData><Data Name="a">v</Data></EventData><EventData><Data Name="b">w</Data></EventData></Event>` maps to `{"EventData":[{"a":"v"},{"b":"w"}]}`. A `Data` without `Name` turns its parent into an array of strings, which a later sibling of that parent takes for the array of the repeated siblings. The result is an array that mixes both: the strings of the first sibling stay flat in it, and each later sibling is one element of it, a nested array of strings or an object:

| Input (`windows`) | Output |
|---|---|
| `<Event><EventData><Data>a</Data><Data>b</Data></EventData><EventData><Data>c</Data></EventData></Event>` | `{"EventData":["a","b",["c"]]}` |
| `<Event><EventData><Data Name="k">v</Data></EventData><EventData><Data>a</Data></EventData></Event>` | `{"EventData":[{"k":"v"},["a"]]}` |
| `<Event><EventData><Data>a</Data></EventData><EventData><Data Name="k">v</Data></EventData></Event>` | `{"EventData":["a",{"k":"v"}]}` |

XML text and CDATA are leaves (`#text`) and do not add a level. A CDATA child is a leaf and does not produce a member of its own: `<a><![CDATA[x]]></a>` maps to `{"a":{"#text":"x"}}`.

**Invariant**: building the document and walking it afterwards (parse, copy, serialization, merge) costs one recursion per level, and the cap is sized so that this recursion fits the default 8 MiB process stack. The stack requirement is part of the operator contract and lives in [Process limits](../../../../docs/ref/modules/engine/configuration.md#process-limits); the per-parser behavior is in the [parser reference](../../../../docs/ref/modules/engine/ref-parser.md). Neither is repeated here.

### Field Parsing (parse_field.hpp/cpp)

Used by the DSV/CSV, KV and quoted parsers to split delimited fields and to resolve quoting and escaping:
- `getField()` — parses a single field from input with configurable delimiter, quote, and escape characters; when the escape differs from the quote, inside quotes it skips the escape character together with the quote or escape character it escapes, so an escaped escape does not escape the closing quote, and a field that ends inside its quotes is rejected (DSV/CSV only; the KV parser scans its keys and values itself, left to right and skipping each escape character together with what it escapes, and calls `unescapeTokens()` and `updateDoc()`)
- `unescape()` — removes the escape characters of a value in place and in one pass: every occurrence of the escape drops its first byte and the byte after that one is kept verbatim (`a\\b` gives `a\b`), an escape at the end of the value disappears, and every occurrence is removed, not only the ones that escape a meaningful character. Both callers pass a single-character escape; only the first byte of a longer sequence is dropped
- `escapedTokenLen()` — tells what the escape character at a position escapes: the length of the longest of the given tokens that starts right after it, or 0 when none does (the escape character is then plain data, also at the end of the text)
- `unescapeTokens()` — removes, in place and in one pass, only the escape characters that escape one of the given tokens; the token is kept verbatim and the scan resumes after it, so an escaped escape gives one escape character that does not escape what follows (`x\\"` gives `x\"`), and an escape character before anything else is kept. Used by the quoted parser with the quote and the escape as tokens, by the DSV parser with the same two, and by the KV parser with the quote, the escape, the separator and the delimiter; the CSV parser, and the DSV and KV parsers when their quote is also their escape character, use `unescape()`
- `updateDoc()` — adds a key-value to the JSON (`setNullAsMembers` for an empty value, `setStringAsMembers` otherwise); the dots of the key nest the value in both cases (`a.b=` maps to `{"a":{"b":null}}`); rejects destination paths deeper than the nesting cap. Every token of the key is written as an object member, never as an array index: `123=v` maps to `{"123":"v"}` and `a.5=v` to `{"a":{"5":"v"}}`, and the cost does not depend on the value of a numeric key
  `updateDoc()` has two overloads with the same contract: one takes a `json::Json&` (used by the DSV/CSV parser) and one takes a `json::PathWriter&` (used by the KV parser, which keeps one writer for the whole parse). `json::Json` scans the members of an object on every write, while the writer indexes objects with many members, so the cost of a document with many sibling members grows almost linearly instead of quadratically; see [JSON Path Writer](../base/README.md#json-path-writer). Both overloads write into a document local to the parse: a `std::bad_alloc` raised by either one leaves `parser::run()` before anything is mapped.
- `hasInvalidPointerEscape()` — true when a key has a `~` not followed by `0` or `1` (or a trailing `~`): such a key is not a valid JSON Pointer token and `updateDoc()` would throw on it. `kvmap` fails the parse on it; `dsv_csv` rejects such an output name when the parser is built

### External Libraries

| Library | Used By | Purpose |
|---------|---------|---------|
| `FastFloat` | Number parsers | Fast string-to-number conversion |
| `date::date-tz` | Date parser | Chrono-based date/time parsing with timezone support |
| `CURL::libcurl` | URI parser | URL parsing |
| `pugixml` | XML parser | XML document parsing |
| `rapidjson` | JSON parser | Streaming JSON parsing, bounded by `json::Json::parseBounded` |

## CMake Targets

| Target | Type | Description |
|--------|------|-------------|
| `hlp` | STATIC | All parser implementations (`base` public; FastFloat, date-tz, pthread, curl, pugixml private) |
| `hlp_utest` | Executable | Unit tests (`ENGINE_BUILD_TEST`; one test file per parser type plus `parse_field_test.cpp` and `objectBuild_diff_test.cpp`); `HLP_TEST_TZDB_PATH` is `${CMAKE_SOURCE_DIR}/external/tzdata`, the top-level tree's downloaded tzdata |
| `hlp_benchmark` | Executable | `parsers_bench.cpp` (`ENGINE_BUILD_BENCHMARK`) |

## Testing

Each parser has a dedicated test file (`*_test.cpp`) testing:
- Valid inputs → successful parse and correct JSON mapping
- Invalid inputs → parse failure with appropriate error traces
- Edge cases: empty input, missing stop tokens, partial matches
- Depth boundary cases (256/257) and a stack probe (`*Depth*`, `*StackProbe`)
- Allocation failure while a parser builds or maps its document (`ObjectBuildInjectionTest.*` in `test/src/unit/objectBuild_injection_test.cpp`, `hlp_utest`)

`objectBuild_diff_test.cpp` (`ObjectBuildDiff.*`) runs the kv and xml parsers against a literal copy of
their implementation before they built documents through `json::PathWriter` (namespace `legacy`) on
generated and edge-case inputs, and pins that the output is identical. A change that alters that output on
purpose updates the legacy copy too, or retires the affected cases.

`hlp_benchmark` (`benchmark/src/parsers_bench.cpp`) measures the JSON-building stage of the kv and xml
parsers (`BM_ParseKv_*`, `BM_ParseXml_*`) against the number of members written into one object; each
iteration runs `hlp::parser::run()` on a fresh event.

## Consumers

| Consumer | Dependency | Usage |
|----------|------------|-------|
| **logpar** | `hlp` (public) | `hlp::registerParsers()` registers the builders; compiles log format expressions into parser chains |
| **schemf** | `hlp` (private) | Uses HLP for value validation against schema types |
| **builder** | `hlp` (via `logpar`) | HLP transform operations (`builders/optransform/hlp.cpp`) and the parse stage |
| **main.cpp** | `hlp` (via `logpar`) | `hlp::initTZDB()` before building `Logpar` |
