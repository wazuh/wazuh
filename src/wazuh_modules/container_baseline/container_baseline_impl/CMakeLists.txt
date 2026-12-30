cmake_minimum_required(VERSION 3.12.4)

project(container_baseline_impl CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# APPEND, don't overwrite: a bare set() here discarded the optimisation and
# hardening flags the parent project configured, so this module built with
# different -O/_FORTIFY_SOURCE/stack-protector settings than the rest of the agent.
string(APPEND CMAKE_CXX_FLAGS
    " -Wall -Wextra -Wshadow -Wnon-virtual-dtor -Woverloaded-virtual -Wunused -Wcast-align -Wformat=2 -pthread"
)

include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${SRC_FOLDER}/shared/include
  # The v1 controller priority order, so the baseline's own cgroup selector
  # agrees with the resolver's and the eBPF engine's instead of being a third
  # independent choice. Header-only C, no link dependency.
  ${SRC_FOLDER}/shared_modules/common
  ${SRC_FOLDER}/shared_modules/container_instances_client/include
  ${SRC_FOLDER}/external/nlohmann
  ${SRC_FOLDER}/external/openssl/include
  # M4 package scanning reuses sysinfo's header-only parse helpers (parseDpkg,
  # parseRpm, BerkeleyRpmDBReader) without linking libsysinfo — see
  # package_scanner.cpp. They need the vendored libdb, linked below, and
  # sqlite3 and zlib, which come from wazuhext.
  ${SRC_FOLDER}/data_provider/src
  ${SRC_FOLDER}/data_provider/src/packages
  ${SRC_FOLDER}/shared_modules/utils
  ${SRC_FOLDER}/external/libdb/build_unix
  ${SRC_FOLDER}/external/sqlite
  ${SRC_FOLDER}/external/zlib
)

link_directories(${SRC_FOLDER}/external/openssl/)

# CONFIGURE_DEPENDS: without it a plain GLOB is evaluated only at configure
# time, so adding a source file produced confusing "undefined reference"
# failures until someone re-ran cmake by hand.
file(GLOB CONTAINER_BASELINE_IMPL_SRC CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp")

# The host's os-release parser, compiled in rather than linking libsysinfo.
list(APPEND CONTAINER_BASELINE_IMPL_SRC "${SRC_FOLDER}/data_provider/src/osinfo/sysOsParsers.cpp")

add_library(CONTAINER_BASELINE_IMPL STATIC ${CONTAINER_BASELINE_IMPL_SRC})

target_include_directories(CONTAINER_BASELINE_IMPL PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(CONTAINER_BASELINE_IMPL PUBLIC
  wazuhext
  ext_libdb
)

set_target_properties(CONTAINER_BASELINE_IMPL PROPERTIES
  POSITION_INDEPENDENT_CODE ON
)

if(UNIT_TEST)
  enable_testing()
  add_coverage_libraries(CONTAINER_BASELINE_IMPL)
  add_subdirectory(tests)
endif()
