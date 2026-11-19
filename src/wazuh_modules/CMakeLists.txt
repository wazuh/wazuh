cmake_minimum_required(VERSION 3.12.4)

project(wazuh-modulesd C CXX)

if(NOT DEFINED WAZUH_MAIN_PROJECT)
  get_filename_component(SRC_FOLDER ${CMAKE_SOURCE_DIR}/../ ABSOLUTE)
  list(APPEND CMAKE_MODULE_PATH "${SRC_FOLDER}/cmake")
  include(WazuhRpath)
endif()

# Core include directories
include_directories(
  ${SRC_FOLDER}/shared/include/
  ${SRC_FOLDER}/shared/os_regex/
  ${SRC_FOLDER}/external/curl/include/curl/
  ${SRC_FOLDER}/external/libpcre2/include/
  ${SRC_FOLDER}/external/libyaml/include
  ${SRC_FOLDER}/external/libplist/bin/include/
  ${SRC_FOLDER}/external/cJSON/
  ${SRC_FOLDER}/external/bzip2/
  ${SRC_FOLDER}/external/sqlite/
  ${SRC_FOLDER}/external/nlohmann/
  ${SRC_FOLDER}/external/openssl/include/
  ${SRC_FOLDER}/external/zlib/
  ${SRC_FOLDER}/external/rocksdb/include
  ${SRC_FOLDER}/client-agent/include
  ${SRC_FOLDER}/config/include
  ${SRC_FOLDER}/shared/include/error_messages
  ${SRC_FOLDER}/shared/os_crypto/md5
  ${SRC_FOLDER}/shared/os_crypto/md5_sha1_sha256
  ${SRC_FOLDER}/shared/os_crypto/sha1
  ${SRC_FOLDER}/shared/os_crypto/sha256
  ${SRC_FOLDER}/shared/os_crypto/signature
  ${SRC_FOLDER}/shared/os_net
  ${SRC_FOLDER}/shared/os_xml
  ${SRC_FOLDER}/data_provider/include
  ${SRC_FOLDER}/shared_modules/
  ${SRC_FOLDER}/shared_modules/agent_metadata/include
  ${SRC_FOLDER}/shared_modules/common/
  ${SRC_FOLDER}/shared_modules/content_manager/include
  ${SRC_FOLDER}/shared_modules/dbsync/include
  ${SRC_FOLDER}/shared_modules/sync_protocol/include
  ${SRC_FOLDER}/syscheckd/include
  ${SRC_FOLDER}/wazuh_db/include)

# simdjson's ondemand API instantiates templates (logger, string_format) that trip
# -Wformat-nonliteral/-Wdangling-reference under some GCC versions; SYSTEM keeps those out of our
# warning budget without patching vendored code.
include_directories(SYSTEM ${SRC_FOLDER}/external/simdjson/include)

# Submodule include directories
include_directories(
  ${SRC_FOLDER}/wazuh_modules/include
  ${SRC_FOLDER}/wazuh_modules/src
  ${SRC_FOLDER}/wazuh_modules/agent_info/include
  ${SRC_FOLDER}/wazuh_modules/agent_info/agent_info_impl/include
  ${SRC_FOLDER}/wazuh_modules/sca/include
  ${SRC_FOLDER}/wazuh_modules/sca/sca_impl/include
  ${SRC_FOLDER}/wazuh_modules/container_images/include
  ${SRC_FOLDER}/wazuh_modules/container_images/container_images_impl/include
  ${SRC_FOLDER}/wazuh_modules/syscollector/include
  ${SRC_FOLDER}/wazuh_modules/vulnerability_scanner/include
  ${SRC_FOLDER}/wazuh_modules/inventory_sync_server/include
  ${SRC_FOLDER}/wazuh_modules/indexer_runtime/include
  ${SRC_FOLDER}/wazuh_modules/keystore_server/include
  ${SRC_FOLDER}/wazuh_modules/container_instances/include
  ${SRC_FOLDER}/wazuh_modules/src/agent_upgrade
  ${SRC_FOLDER}/wazuh_modules/src/agent_upgrade/agent
  ${SRC_FOLDER}/wazuh_modules/task_manager/include)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Keep agent daemon name for agent/winagent targets and manager daemon name for
# server targets.
set(WAZUH_MODULESD_DAEMON_NAME "wazuh-modulesd")
set(WAZUH_RUNTIME_GROUP "wazuh")
if(NOT "${TARGET}" STREQUAL "winagent" AND NOT "${TARGET}" STREQUAL "agent")
  set(WAZUH_MODULESD_DAEMON_NAME "wazuh-manager-modulesd")
  set(WAZUH_RUNTIME_GROUP "wazuh-manager")
  set(WAZUH_RUNTIME_USER "wazuh-manager")
  add_definitions(-DWAZUH_RUNTIME_USER="${WAZUH_RUNTIME_USER}")
endif()
add_definitions(-DARGV0="${WAZUH_MODULESD_DAEMON_NAME}")
add_definitions(-DGROUPGLOBAL="${WAZUH_RUNTIME_GROUP}")

if(INOTIFY_ENABLED)
  add_definitions(-DINOTIFY_ENABLED)
endif(INOTIFY_ENABLED)

if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  add_definitions(-DWIN32=1 -DWIN_EXPORT)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  add_definitions(-DDarwin -DHIGHFIRST)
endif()

set(LIB_DIR ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${LIB_DIR})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${LIB_DIR})

if(NOT "${TARGET}" STREQUAL "winagent" AND NOT "${TARGET}" STREQUAL "agent")
  # Modules - Server only
  add_subdirectory(indexer_runtime)
  add_subdirectory(inventory_sync_server)
  add_subdirectory(keystore_server)
  add_subdirectory(task_manager)
  add_subdirectory(vulnerability_scanner)
else()
  # Modules - Agent only
  add_subdirectory(agent_info)
  add_subdirectory(sca)
  add_subdirectory(container_images)
  add_subdirectory(syscollector)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Linux-agent only (container runtime security modules)
    add_subdirectory(container_instances)
    add_subdirectory(container_baseline)
  endif()
endif()

if(NOT "${TARGET}" STREQUAL "winagent" AND NOT "${TARGET}" STREQUAL "agent")
  file(
    GLOB
    WAZUH_MODULES_SRC
    "${SRC_FOLDER}/wazuh_modules/src/*.c")
else()
  file(GLOB WAZUH_MODULES_SRC "${SRC_FOLDER}/wazuh_modules/src/*.c"
       "${SRC_FOLDER}/wazuh_modules/src/agent_upgrade/*.c"
       "${SRC_FOLDER}/wazuh_modules/src/agent_upgrade/agent/*.c")
endif()

# Build static library (without main.c)
list(REMOVE_ITEM WAZUH_MODULES_SRC "${SRC_FOLDER}/wazuh_modules/src/main.c")
add_library(wazuh_modulesd_lib STATIC ${WAZUH_MODULES_SRC})
set_target_properties(wazuh_modulesd_lib PROPERTIES LINKER_LANGUAGE C)

# Enable WAZUH_UNIT_TESTING to export static functions for unit tests
if(UNIT_TEST)
  target_compile_definitions(wazuh_modulesd_lib PRIVATE WAZUH_UNIT_TESTING)
endif()

if(NOT "${TARGET}" STREQUAL "winagent" AND NOT "${TARGET}" STREQUAL "agent")
  # Server build
  target_link_libraries(
    wazuh_modulesd_lib
    PUBLIC inventory_sync_server
           keystore_server
           task_manager
           vulnerability_scanner
           wazuhext
           pthread
           config
           wazuh
           schema_validator)

else()
  # Agent build
  # NOTE: container_images is intentionally NOT link-time linked here. The module
  # is loaded lazily at runtime via so_get_module_handle("container_images") in
  # wm_container_images.c, only when an <images> section of <container_security> is configured.
  # Load-time linking the container_images shared lib (.dll on Windows) forced
  # modulesd to load it (and its wazuhext/C++ deps) at process start even when the
  # module is dormant, which slowed agent startup and broke the enrollment and
  # syscollector integration tests. The library is still built via
  # add_subdirectory(container_images) above.
  target_link_libraries(
    wazuh_modulesd_lib
    PUBLIC agent_info
           sca
           syscollector
           sysinfo
           wazuhext
           pthread
           config
           wazuh
           agent_sync_protocol
           dbsync
           schema_validator)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_libraries(wazuh_modulesd_lib PUBLIC container_instances container_baseline)
  endif()
endif()

if(UNIX)
  target_link_libraries(wazuh_modulesd_lib PUBLIC dl)
  if(NOT APPLE)
    target_link_libraries(wazuh_modulesd_lib PUBLIC rt)
  endif(NOT APPLE)
endif(UNIX)

# Build Windows libraries always (needed by Makefile for final executables)
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  add_library(wazuh-modulesd STATIC ${WAZUH_MODULES_SRC})
  target_compile_definitions(wazuh-modulesd PUBLIC -D_WIN32_WINNT=0x600)
  if(UNIT_TEST)
    target_compile_definitions(wazuh-modulesd PRIVATE WAZUH_UNIT_TESTING)
  endif()
  # container_images is loaded lazily at runtime (so_get_module_handle), not
  # link-time linked. See the note on the agent build above: load-time linking the
  # container_images.dll made modulesd load it at startup even when dormant, which
  # broke the Windows enrollment and syscollector ITs. The library is still built.
  target_link_libraries(
    wazuh-modulesd
    PRIVATE agent_info
            sca
            syscollector
            sysinfo
            wazuhext
            pthread
            config
            wazuh
            agent_sync_protocol
            dbsync
            schema_validator)
  # Only build Linux executable when not running unit tests
elseif(NOT UNIT_TEST)
  add_executable(${WAZUH_MODULESD_DAEMON_NAME}
                 "${SRC_FOLDER}/wazuh_modules/src/main.c")
  set_target_properties(
    ${WAZUH_MODULESD_DAEMON_NAME}
    PROPERTIES LINKER_LANGUAGE C RUNTIME_OUTPUT_DIRECTORY
                                 ${SRC_FOLDER}/build/bin)
  target_link_libraries(${WAZUH_MODULESD_DAEMON_NAME}
                        PRIVATE wazuh_modulesd_lib)
  wazuh_link_jemalloc(${WAZUH_MODULESD_DAEMON_NAME})

  wazuh_set_runtime_rpath(${WAZUH_MODULESD_DAEMON_NAME})
endif()
