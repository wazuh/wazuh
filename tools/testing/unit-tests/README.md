# Unit Tests

Docker-based runner for Wazuh's C unit test suites and the agent RTR checks, with a Markdown report.

## Overview

`unit-tests.sh` runs, inside the `ghcr.io/wazuh/unit-tests:latest` image (Ubuntu 24.04 with GCC, MinGW, CMocka, Wine, lcov, cppcheck, astyle, valgrind, jsonschema and pytest) and on the checkout this script belongs to:

1. A clean build (`make clean-deps`, `make clean`), then `make deps` and `make TARGET=manager TEST=1`.
2. The manager CMocka suites under `src/unit_tests/` (configured with `-DTARGET=manager`), with coverage.
3. `ctest` over the main build tree.
4. The RTR checks (`python3 build.py -r <component>`) of `data_provider`, `shared_modules/dbsync`, `wazuh_modules/syscollector` and `syscheckd`.
5. An agent build (`TARGET=agent TEST=1`) and its CMocka suites, with coverage.
6. A clean Windows agent build (`TARGET=winagent TEST=1`) and its CMocka suites under Wine.

Each step writes `result-*.txt` and a `*.log` into `src/`, and the report is generated from the result files.

The run works on the checkout itself, mounted into the container: it deletes the dependencies downloaded into `src/external/` and
cleans the main build tree (src/build) before the manager build, before the RTR checks and before the Windows one, and each
`build.py -r` runs `make clean` first, so any build tree you had is gone afterwards; what is left is a `TARGET=winagent TEST=1` tree, whose flags stay cached for the next build (`make clean-internals` clears them).

This is a local convenience, not a reproduction of CI: the CMocka suites run in CI in
[5_testunit_linux-win.yml](../../../.github/workflows/5_testunit_linux-win.yml), described in
[src/unit_tests/Readme.md](../../../src/unit_tests/Readme.md).

## Prerequisites

- Docker with permission to run containers
- The `ghcr.io/wazuh/unit-tests:latest` image built locally with `--build-image`: the published one is built from the 4.x branches

## Usage

```bash
# Build the Docker image (once, and after changing the Dockerfile)
./unit-tests.sh --build-image

# Run everything in the Docker image and print the report (default)
./unit-tests.sh

# Run with parallel compilation
./unit-tests.sh --jobs 4
```

## Options

| Option | Description |
|--------|-------------|
| `--build-image` | Build the Docker image from the `Dockerfile` next to the script and exit |
| `--build` | Run the steps directly on the current host, without Docker (this is what the container runs) |
| `--results` | Generate the Markdown report from existing `result-*.txt` files in `src/` |
| `--clean` | Remove the generated files (`result-*.txt` and `*.log` in `src/`) |
| `--jobs N` | Number of parallel compilation jobs (default: `THREADS`, or 1) |
| `--help` | Show the help message |

With no option, or with only `--jobs`, the script runs in Docker and then prints the report.

## Output

The report has one section per result file found: the RTR components, the `ctest` run, and the CMocka suites of each target with their coverage:

```markdown
## Linux Manager cmocka tests

### Tests

|Test|Status|
|---|:-:|
|test_component_init|🟢|
|test_error_handling|🔴|

### Coverage

|Coverage type|Percentage|Result|
|---|---|---|
|Lines|85.4%|1234 of 1445 lines|
```

## Examples

```bash
# Standard execution
./unit-tests.sh

# Fast compilation with 8 jobs
./unit-tests.sh --jobs 8

# Clean previous results
./unit-tests.sh --clean

# Re-generate report from existing results
./unit-tests.sh --results
```
