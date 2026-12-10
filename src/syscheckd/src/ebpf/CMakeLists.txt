cmake_minimum_required(VERSION 3.12.4)

# Set the project name
project(fimebpf)

if(NOT DEFINED WAZUH_MAIN_PROJECT)
  get_filename_component(SRC_FOLDER ${CMAKE_SOURCE_DIR}/../../../ ABSOLUTE)
endif()

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../db/include/)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../ebpf/include/)
# #37532 (WP2): the bridge builds the container FIM stateless alert out of host
# FIM's own fim_attributes_json() / fim_calculate_dbsync_difference(), declared
# in src/file/file.h, so a container alert has the same shape as a host one.
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../file/)
include_directories(${SRC_FOLDER}/external/libpcre2/include/)
include_directories(${SRC_FOLDER}/shared/os_regex/)
include_directories(${SRC_FOLDER}/shared/include/)
# #37532: container-baseline module (host-side FIM baseline for containers).
include_directories(${SRC_FOLDER}/wazuh_modules/container_baseline/include/)
# #37396: the eBPF Module's consumer-facing API (rt_open/rt_poll/rt_close), and
# the container_instances IPC client the drain resolves cgroup ids through.
include_directories(${SRC_FOLDER}/shared_modules/ebpf_provider/include/)
include_directories(${SRC_FOLDER}/shared_modules/container_instances_client/include/)
include_directories(${SRC_FOLDER}/shared_modules/container_attribution/include/)
include_directories(${SRC_FOLDER}/external/nlohmann/)

set(LIB_DIR ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${LIB_DIR})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${LIB_DIR})
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# ../persist_syscheck_msg.c is deliberately NOT here. Nothing in this library
# calls it, it is already compiled into syscheckd_lib, and carrying a second
# copy meant two definitions of the same symbol -- one exported by this .so
# and one in the daemon -- plus an undefined reference to the daemon's own
# syscheck configuration.
add_library(fimebpf SHARED src/ebpf_whodata.cpp src/container_baseline_fim.cpp src/container_event_drain.cpp src/container_baseline_fim_bridge.c)

# Link against wazuh, the container-baseline module (#37532) and the eBPF
# Module's loader (#37396). rt_engine is a static library built
# POSITION_INDEPENDENT_CODE for exactly this: it is linked into a SHARED library.
# It pulls in no libbpf at link time — libbpf is dlopen()'d at rt_open() — so
# this adds no new build-time dependency on a BPF toolchain.
# fimdb carries the fim_db_* entry points the container FIM driver persists
# through (db.cpp, file.cpp). It is a SHARED library that wazuh-syscheckd
# already links, so this shares one copy of the FIM database rather than
# duplicating its state, and it adds no cycle: fimdb depends on dbsync and
# wazuhext, neither of which reaches back here. Without it this library is
# left with undefined symbols that only resolve once it is linked INTO the
# daemon -- which is why anything else linking it, such as the whodata test,
# could not.
target_link_libraries(fimebpf PRIVATE wazuh container_baseline container_attribution rt_engine fimdb)

# Set additional compile flags for the loader (if needed)
target_compile_options(fimebpf PRIVATE -Wall -Wextra)

# Links through fimebpf, so the test sees the whodata event host FIM finally
# builds -- the engine's own kernel tests cover the provider's record instead.
# Excluded from ALL: it is driven by tests/syscalls/run_syscalls_test.sh, which
# needs root and real filesystems.
add_executable(ebpf_syscalls_test EXCLUDE_FROM_ALL tests/syscalls/ebpf_syscalls_test.cpp)
target_link_libraries(ebpf_syscalls_test fimebpf pthread ${CMAKE_DL_LIBS})

if(UNIT_TEST)
  # Use PRIVATE coverage for eBPF to avoid ODR violations with test executables
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(fimebpf PRIVATE --coverage)
    target_link_libraries(fimebpf PRIVATE -fprofile-arcs)
  else()
    target_compile_options(fimebpf PRIVATE --coverage)
    target_link_libraries(fimebpf PRIVATE gcov)
  endif()
  add_subdirectory(tests/fimEbpfWhodataTest)
  add_subdirectory(tests/unit)
endif(UNIT_TEST)
