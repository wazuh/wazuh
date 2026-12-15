cmake_minimum_required(VERSION 3.12.4)

project(manager_certs CXX)

# Manager-only module (C9/C17/C27): bin/wazuh-manager-certs, the only thing in the product that
# publishes a CA bundle. The commands live in manager_certs_core, as functions over a parsed bundle,
# so the unit tests exercise them in process; main.cpp only resolves the manager home, reads the
# effective configuration and maps outcomes to exit codes. It links ca_bundle -- the same archive
# remoted links inside libremoted_module.so -- so the tool and the daemon can never disagree about
# what a bundle contains or whether it may be vouched for.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fPIC")

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

if(NOT DEFINED WAZUH_MAIN_PROJECT)
  get_filename_component(SRC_FOLDER ${CMAKE_SOURCE_DIR}/../../ ABSOLUTE)
endif()

add_library(manager_certs_core STATIC
  src/commands/inspect.cpp
  src/commands/check.cpp
  src/commands/writeLock.cpp
  src/commands/atomicWrite.cpp
  src/commands/crlLocks.cpp
  src/commands/add.cpp
  src/commands/remove.cpp
  src/commands/pruneExpired.cpp
  src/commands/stamp.cpp
  src/commands/masterTransport.cpp
  src/commands/revoke.cpp
  src/commands/crlFile.cpp
  src/commands/fromMasterCrl.cpp
  src/commands/importCrl.cpp
  src/commands/fromMaster.cpp)

target_include_directories(manager_certs_core
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src ${SRC_FOLDER}/external/curl/include)

# PUBLIC: the public header names ca_bundle types (ParsedBundle, X509Ptr), so every consumer needs
# its include directories, and ca_bundle itself carries the vendored libcrypto forward.
target_link_libraries(manager_certs_core PUBLIC ca_bundle)

# --from-master's transport (src/commands/masterTransport.cpp), and nothing more than it needs
# (C38d/P27): `ext_curl` is an IMPORTED STATIC target with no INTERFACE_LINK_LIBRARIES of its own
# (the curl block of src/external/CMakeLists.txt), so a consumer has to name curl's own dependencies --
# `ssl`/`crypto` (the GLOBAL aliases of openssl_ssl/openssl_crypto), `ext_zlib`, the two brotli
# archives and `ext_zstd`, because this leg configures curl --with-openssl --with-zlib
# --with-brotli --with-zstd. Deliberately NOT
# `wazuhext`, which would drag sqlite, yaml, pcre2 and bzip2 into a CLI (task_manager's
# CMakeLists.txt:66-72 is the antipattern), and deliberately not a bare -lcurl either
# (http-request's :70,76-80): this binary must use the vendored 8.20, not the host's.
# `rt dl m pthread` here, with the archives that need them and NOT on the executable: a static link
# resolves left to right, so a system library placed before libcrypto.a is already behind the linker
# by the time dso_dlfcn.c asks for dlopen. Listing them on the executable put them ahead of the
# archives its own dependencies drag in, which links fine with the devcontainer's linker and fails
# with the package build's -- the quartet and its order come from src/external/CMakeLists.txt, which
# bundles these same two archives into libwazuhext.
target_link_libraries(manager_certs_core PRIVATE ext_curl ext_brotlidec ext_brotlicommon ssl crypto ext_zlib ext_zstd rt dl m pthread)

# bin/wazuh-manager-certs: inspect / check, and the four writing commands (add / remove /
# prune-expired / stamp); --from-master lands in a later stage. Installed by InstallLocal(), like
# bin/wazuh-manager-conf.
# Built in every mode (also UNIT_TEST) so the CLI end-to-end test can run from the test tree.
add_executable(wazuh-manager-certs src/main.cpp)
target_include_directories(wazuh-manager-certs PRIVATE ${SRC_FOLDER}/shared_modules/utils) # managerConfDir.hpp
target_link_libraries(wazuh-manager-certs PRIVATE manager_certs_core manager_config ext_rapidjson)
if(DEFINED VERSION_FILE)
  target_compile_definitions(wazuh-manager-certs PRIVATE WAZUH_MANAGER_CERTS_VERSION="${VERSION_FILE}")
endif()
set_target_properties(wazuh-manager-certs PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${SRC_FOLDER}/build/bin)
# Same reason as wazuh-manager-conf: an operator runs it on hosts whose system libstdc++ may be
# older than the toolchain's, so the bundled lib/ has to resolve first (src/cmake/WazuhRpath.cmake).
wazuh_set_runtime_rpath(wazuh-manager-certs)

if(UNIT_TEST)
  enable_testing()
  add_coverage_libraries(manager_certs_core)
  add_subdirectory(tests)
endif()
