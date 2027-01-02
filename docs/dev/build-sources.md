# Build from Sources

This guide describes how to build Wazuh components from source code.

## Prerequisites

Before building Wazuh from sources, ensure you have the required toolchain installed as described in the [Development Environment Setup](setup.md) guide.

## Build the manager

To build the Wazuh manager, first fetch the dependencies, then compile:

```bash
make -C src TARGET=manager deps
make -C src TARGET=manager
```

`deps` downloads the external libraries pinned in `src/deps.lock.mk` (see [Build External Dependencies](build-external-dependencies.md)), the `shared_modules/http-request` sources when that submodule directory is empty, the indexer templates and, for the manager, also its own indexer templates and the WCS flat file. The templates and the WCS file are looked up in the upstream repositories under this checkout's branch or tag first, then under the branch named after the version in `VERSION.json`, `main` (version 5.0.0 only), the `v<version>-<stage>` tag (when `VERSION.json` has a stage) and the `v<version>` tag. A tree without `.git`, such as a release tarball, tries the two tags before the branches, so it gets the files of its own release (`tools/get_git_refs.sh`; `GIT_REFS="<ref> ..."` overrides the list). The templates, the WCS file, the http-request sources, `tzdata` and externals built from sources are never refreshed: an existing copy is kept until `make -C src clean-deps`. Precompiled externals are the exception: every `deps` downloads them from the pool again and unpacks them over the existing tree, which is kept as it is when the download fails.

`TARGET=server` is accepted as an alias and rewritten to `manager`. Running `make server`, `make agent` or `make winagent` as a goal (without `TARGET=`) stops with an error, and `make -C src` with no `TARGET` only prints the usage and exits 0, having built nothing.

### Build the dependencies from sources

To build the external dependencies from their sources instead of using the precompiled ones, build them in their own step before the manager:

```bash
make -C src TARGET=manager deps EXTERNAL_SRC_ONLY=yes
make -C src TARGET=manager build-external
make -C src TARGET=manager
```

The default route also builds on RHEL 9, where `make deps` delivers the C++ runtime the precompiled dependencies need (see [Installation on RHEL 9](setup.md#installation-on-rhel-9)). Use this route to build every dependency with the compiler of the system; that section lists the packages it needs. `install.sh` works after it; `cpython` still comes prebuilt, and on RHEL 9 `install.sh` needs `libxcrypt-compat` for it (see [Build External Dependencies](build-external-dependencies.md)).

### Build Options

You can customize the build with the following options:

```bash
make -C src TARGET=manager DEBUG=1              # Debug build type (no optimization); the default is RelWithDebInfo
make -C src TARGET=manager TEST=1               # Unit-test build: test targets, no daemon executables
make -C src TARGET=manager ENGINE_TEST=1        # Also build the engine tests and benchmarks
make -C src TARGET=manager DEBUG=1 FSANITIZE=1  # AddressSanitizer, LeakSanitizer and UBSan on the C++ code (TSANITIZE=1: ThreadSanitizer)
make -C src TARGET=manager ENGINE_TEST=1 ENGINE_TSAN=1  # The engine and its tests with ThreadSanitizer
make -C src TARGET=manager -j4                  # Parallel build with 4 jobs
```

Boolean flags accept only `YES`, `yes`, `y`, `Y` and `1`; any other value (`TEST=on`, `DEBUG=true`) is silently ignored. Once passed, a flag stays in the CMake cache (`src/build/CMakeCache.txt`): a later plain `make -C src TARGET=manager` still builds with it until the tree is reconfigured with the option set to `OFF` or `make -C src clean-internals` removes the tree. This holds for `TEST`, `ENGINE_TEST`, `ENGINE_TSAN`, `DEBUG`, `FSANITIZE`, `TSANITIZE`, `EXTERNAL_SANITIZE` and `DISABLE_JEMALLOC`, and for `USE_INOTIFY`, `USE_AUDIT` and `USE_BIG_ENDIAN` below; only `TARGET`, `CA_NAME`, `IMAGE_TRUST_CHECKS`, the release symbols (`CMAKE_SYMBOLS_IN_RELEASE`, on Linux, macOS and `winagent`, which make the default build type RelWithDebInfo instead of Release) and, on Linux, inotify support (enabled whatever `USE_INOTIFY` says) and the agent's audit support are passed on every run.

- `TEST` and `ENGINE_TEST` do not combine: with any `TEST` value set, `ENGINE_TEST` is skipped with the warning `TEST is defined; skipping CMake engine test option`. A `TEST=1` build still builds the engine tests, but with AddressSanitizer forced on; use `ENGINE_TEST=1` alone for engine work.
- `FSANITIZE` and `TSANITIZE` change only the `Debug` C++ flags, so they have no effect without `DEBUG=1`, and C code is never instrumented. They are mutually exclusive.
- `ENGINE_TSAN=1` passes `-DENGINE_ENABLE_TSAN=ON`: the engine, and its tests when `ENGINE_TEST=1` is given too, are compiled and linked with `-fsanitize=thread`, without needing `DEBUG=1`; the other daemons and the modules are not instrumented. The engine then links a protobuf it builds with the sanitizer into `src/external/protobuf/build-tsan`, and its own instrumented copy of the `uds_http_server` library. It cannot share a tree with the engine's AddressSanitizer: `TEST=1` forces `ENGINE_ENABLE_ASAN=ON` into the cache and nothing turns it off again, so in a tree where a `TEST=1` configure turned it on the configure stops with `ENGINE_ENABLE_ASAN and ENGINE_ENABLE_TSAN cannot be enabled at the same time`. Reconfigure with `-DENGINE_ENABLE_ASAN=OFF` (and `-DUNIT_TEST=OFF`), or run `make -C src clean-internals`, first. To leave it, reconfigure with `-DENGINE_ENABLE_TSAN=OFF`.
- `DISABLE_JEMALLOC=yes` only stops the daemons from linking jemalloc; the library is still fetched, built and installed. The engine then also skips its jemalloc tuning (no background purge threads) and logs `jemalloc tuning not applicable in this build`, as it does under any sanitizer that interposes `malloc` (AddressSanitizer, LeakSanitizer, ThreadSanitizer, MemorySanitizer, HWASan).
- A Linux manager or agent build is hardened: `-fstack-protector-strong` (or `-fstack-protector` where unsupported), `-D_FORTIFY_SOURCE=2`, full RELRO (`-Wl,-z,relro -Wl,-z,now`) and, except on 32-bit x86, PIE (`-fPIC`, `-pie`). It applies to the manager's and the agent's own executables and shared libraries, the engine included, and not to the external dependencies (nor `libwazuhext`), which come from the pool. `DEBUG`, `TEST`, `ENGINE_TEST`, `FSANITIZE` and `TSANITIZE` builds are not hardened, and since those options stay cached, neither is a later plain build of the same tree. The configure prints `Compiler hardening: …` when it applies; check a binary with `readelf -h` (`DYN`), `readelf -d` (`BIND_NOW`) and `readelf -s --dyn-syms` (`__stack_chk_fail`, `__*_chk`).
- A Windows agent build has the stack protector (`-fstack-protector-strong`) in its own executables and DLLs, and not in the external dependencies (nor `libwazuhext.dll`). The runtime comes from the C runtime of mingw-w64, statically, so the build needs mingw-w64 11 or later (Ubuntu 24.04) and the configure stops with an older one. `TEST`, `FSANITIZE` and `TSANITIZE` builds are built without it. Check the binaries of a build with `.github/scripts/check_windows_agent_hardening.sh src`.

Less common `src/Makefile` variables:

- `USE_INOTIFY=yes` (it also accepts `auto`) enables inotify (`INOTIFY_ENABLED`). It is already on for every Linux build, so it only matters elsewhere; ignored for `winagent`.
- `USE_AUDIT=yes` enables the Linux audit code (`ENABLE_AUDIT`, linking libaudit). The Linux agent turns it on by itself; the manager does not need it. Ignored for `winagent`.
- `USE_BIG_ENDIAN=yes` builds for a big-endian host (`OS_BIG_ENDIAN`).
- `USE_SELINUX=yes` builds the agent's SELinux policy module; it is on by default when `checkmodule` and `semodule_package` are installed, and always off for the manager. The module format depends on the `checkmodule` of the build host: CentOS 6 writes version 10, which libsepol 3.12 no longer reads. The agent also installs `src/selinux/wazuh.cil`, the same policy in CIL, and loads it when `wazuh.pp` is rejected: change both together.
- `HTTP_REQUEST_BRANCH=<branch, tag or commit>` is the `wazuh-http-request` ref that `make deps` downloads when the `shared_modules/http-request` submodule is not checked out (the default is a pinned commit). It has no effect once the directory holds sources.
- `WAZUH_USER` and `WAZUH_GROUP` (default `wazuh-manager` for the manager, `wazuh` for the agents) are only printed by `make settings`, and `WAZUH_GROUP` owns the embedded Python that the `wpython` goal installs. They do not change the user and group of an installation: `install.sh` and the packages hard-code them.

`USE_INOTIFY`, `USE_AUDIT` and `USE_BIG_ENDIAN` pass their CMake option only as `ON`, so they stick in the cache like the flags above.

`INSTALLDIR` does not choose where `install.sh` installs (that is `USER_DIR`, see [Run from Sources](run-sources.md)); the Makefile uses it only for the embedded Python interpreter: the `wpython` goal that `install.sh` runs installs it under `<INSTALLDIR>/framework/python` (with `libpython` linked into `<INSTALLDIR>/lib` and the MITRE database built as `<INSTALLDIR>/var/db/mitre.db`), and `build_python` (building it from sources) refuses to run without it.

The engine requires CMake 3.22.1 or newer (`cmake_minimum_required(VERSION 3.22.1 FATAL_ERROR)` in `src/engine/CMakeLists.txt`); the top-level project accepts 3.12.4, so an older CMake fails only once it reaches the engine. `src/` compiles as C++20 and `src/engine/` as C++17, as do several manager libraries that set it themselves (grep `CXX_STANDARD`).

## Build Agent for UNIX

To build the Wazuh agent for UNIX-like systems (Linux, macOS, BSD, etc.):

```bash
make -C src TARGET=agent deps
make -C src TARGET=agent
```

### Build Options

Similar to the manager build, you can use:

```bash
make -C src TARGET=agent DEBUG=1               # Debug build type (no optimization)
make -C src TARGET=agent TEST=1                # Unit-test build
make -C src TARGET=agent -j4                   # Parallel build with 4 jobs
```

## Build Agent for Windows

To build the Wazuh agent for Windows, you must first install the MinGW cross-compiler as described in the [setup guide](setup.md#windows-agent-build-requirements) (Wine and a MinGW build of CMocka are needed only for its unit tests).

```bash
make -C src TARGET=winagent deps
make -C src TARGET=winagent
```

### Build Options

```bash
make -C src TARGET=winagent IMAGE_TRUST_CHECKS=2   # Module signature verification: 0 disabled, 1 warn (default), 2 enforce
make -C src TARGET=winagent CA_NAME="My Root CA"   # Root CA the verification requires (default: Microsoft Identity Verification Root Certificate Authority 2020)
```

See [Module signature verification](package-generation.md#windows-agent-package).

## Build Output

After a successful build, the artifacts are located in the single CMake build tree under `src/`:

- **Executables** (daemons, CLIs, Windows `.exe` files): `src/build/bin/`
- **Shared libraries** (`libwazuhext`, module libraries): `src/build/lib/`
- **Engine**: `src/build/engine/wazuh-engine`, installed on the manager as `bin/wazuh-manager-analysisd`
- **Windows agent**: besides the executables in `src/build/bin/`, `make TARGET=winagent` writes the configuration files the MSI packs (`default-ossec.conf`, `internal_options.conf`, `help_win.txt`, …) into `src/win32/`

These locations are fixed: the daemons, the CLIs, `libwazuh*.a` and `libwazuhext` go to `src/build/bin/` and `src/build/lib/` even when you configure another build directory with `cmake -B`, and `install.sh` installs only from there. A second build directory for another set of flags therefore overwrites part of the first one; switch flags in place instead (see [Build Options](#build-options)).

A unit-test build (`TEST=1`, or `-DUNIT_TEST=ON`) defines no daemon executables (`wazuh-manager-db`, `-remoted`, `-authd`, `-modulesd`, `-keystore`), and none of the `src/util/` tools either (`verify-agent-conf`, `wazuh-manager-service-control`: its `CMakeLists.txt` returns early under `UNIT_TEST`): `No rule to make target` for one of them means the cached `UNIT_TEST=ON`, not your change. The engine, `wazuh-manager-conf` and `wazuh-manager-certs` are built in every mode.

## Clean Build

The build system provides several clean targets for different purposes:

```bash
make -C src clean                   # Clean all compiled code including external dependency builds
make -C src clean-deps              # Remove the fetched external dependencies
make -C src clean-internals         # Clean compiled code, but keep external dependencies
make -C src clean-windows           # Remove the Windows agent configuration files
make -C src clean-test              # Remove coverage data (*.gcno, *.gcda, coverage-report/)
```

**Clean target descriptions:**

- `clean` - Runs `clean-test`, `clean-internals`, `clean-windows`, the framework clean, `clean-config` (`etc/wazuh.mc` and `src/Config.OS`) and `clean-external`, which cleans every external dependency's *build* artifacts but keeps the fetched external sources under `external/`. Use `clean-deps` too for a complete clean build.
- `clean-deps` - Removes everything under `external/` except its tracked `CMakeLists.txt` and `.gitignore`, the contents of the `shared_modules/http-request` submodule directory (a checked-out submodule loses its `.git` file too: run `git submodule update --init` again) and the downloaded WCS flat files, whatever `TARGET` is given.
- `clean-internals` - Removes the whole build tree (`src/build/*`), `src/unit_tests/build*`, the generated FlatBuffers headers and the SELinux policy build outputs, and preserves external dependencies. Useful for clearing flags cached in the build tree.
- `clean-windows` - Removes the configuration files `make TARGET=winagent` generates in `src/win32/`.
- `clean-test` - Removes coverage data, which goes stale when the build flags change.

## Troubleshooting

### Dependencies Not Found

If the build fails due to missing dependencies, ensure you've run the `deps` target first, with the same `TARGET` you build (the downloaded set depends on it):

```bash
make -C src deps TARGET=manager
```
