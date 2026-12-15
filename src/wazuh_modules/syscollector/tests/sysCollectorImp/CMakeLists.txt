cmake_minimum_required(VERSION 3.12.4)

project(syscollectorimp_unit_test)

if(NOT DEFINED WAZUH_MAIN_PROJECT)
  get_filename_component(SRC_FOLDER ${CMAKE_SOURCE_DIR}/../../ ABSOLUTE)
endif()

link_directories(${SRC_FOLDER}/shared_modules/dbsync/build/lib)
link_directories(${SRC_FOLDER}/shared_modules/sync_protocol/build/lib)
link_directories(${SRC_FOLDER}/shared_modules/schema_validator/build/lib)

include_directories(${SRC_FOLDER}/data_provider/tests/mocks/)
include_directories(${SRC_FOLDER}/shared_modules/dbsync/src/)
include_directories(${SRC_FOLDER}/shared_modules/sync_protocol/include/)
include_directories(${SRC_FOLDER}/shared_modules/sync_protocol/build/)
include_directories(${SRC_FOLDER}/shared_modules/sync_protocol/tests/mocks/)

file(GLOB SYSCOLLECTOR_IMP_UNIT_TEST_SRC "*.cpp")

file(GLOB SYSCOLLECTOR_IMP_SRC
     "${SRC_FOLDER}/wazuh_modules/syscollector/src/syscollectorImp.cpp"
     "${SRC_FOLDER}/wazuh_modules/syscollector/src/syscollectorNormalizer.cpp"
     "${SRC_FOLDER}/wazuh_modules/syscollector/src/containerFreshnessPoller.cpp")

file(GLOB DBSYNC_IMP_SRC "${SRC_FOLDER}/shared_modules/dbsync/src/*.cpp"
     "${SRC_FOLDER}/shared_modules/dbsync/src/sqlite/*.cpp")

add_executable(
  syscollectorimp_unit_test ${SYSCOLLECTOR_IMP_UNIT_TEST_SRC}
                            ${SYSCOLLECTOR_IMP_SRC} ${DBSYNC_IMP_SRC})

# Enables the FRIEND_TEST declarations in syscollector_defs.hpp for this binary only.
# Deliberately module-scoped rather than the project-wide WAZUH_UNIT_TESTING, which also
# switches behaviour inside agent_sync_protocol.cpp and would change what these tests observe.
target_compile_definitions(syscollectorimp_unit_test PRIVATE SYSCOLLECTOR_UNIT_TESTING)
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  add_custom_command(
    TARGET syscollectorimp_unit_test
    POST_BUILD
    COMMAND
      ${CMAKE_COMMAND} -E copy_if_different
      "${CMAKE_BINARY_DIR}/bin/libagent_sync_protocol.dll"
      "$<TARGET_FILE_DIR:syscollectorimp_unit_test>/libagent_sync_protocol.dll"
    COMMENT "Copying libagent_sync_protocol.dll to test directory")

  target_link_libraries(
    syscollectorimp_unit_test
    debug
    gtestd
    debug
    gmockd
    debug
    gtest_maind
    debug
    gmock_maind
    optimized
    gtest
    optimized
    gmock
    optimized
    gtest_main
    optimized
    gmock_main
    pthread
    cjson
    sqlite3
    crypto
    ws2_32
    ssl
    crypt32
    agent_sync_protocol
    agent_metadata
    schema_validator
    -static-libgcc
    -static-libstdc++)
else()
  target_link_libraries(
    syscollectorimp_unit_test
    debug
    gtestd
    debug
    gmockd
    debug
    gtest_maind
    debug
    gmock_maind
    optimized
    gtest
    optimized
    gmock
    optimized
    gtest_main
    optimized
    gmock_main
    pthread
    sqlite3
    cjson
    crypto
    dl
    agent_sync_protocol
    agent_metadata
    schema_validator)
endif(CMAKE_SYSTEM_NAME STREQUAL "Windows")

# syscollectorImp.cpp calls cbaseline_run_syscollector_dbsync() and
# cbaseline_list_containers() directly (#37532), so this target has needed the
# module since that landed — it was compiling the calls without linking
# anything that defines them.
#
# Linux-only, and guarded exactly like the module's own target in
# wazuh_modules/syscollector/CMakeLists.txt: container_baseline is only added
# as a subdirectory on Linux, so naming it anywhere else leaves the linker
# hunting for a library nobody built. The calls themselves are behind the same
# __linux__ guard, so there is nothing to resolve off Linux either.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  target_link_libraries(syscollectorimp_unit_test container_baseline rt_engine container_attribution)
  target_link_options(syscollectorimp_unit_test PRIVATE
    -Wl,--wrap=cbaseline_run_syscollector_dbsync
    -Wl,--wrap=cbaseline_run_syscollector_dbsync_for
    -Wl,--wrap=cbaseline_list_containers_ex
    -Wl,--wrap=cbaseline_lifecycle_since
    -Wl,--wrap=cbaseline_set_log_function
    -Wl,--wrap=cbaseline_set_stopping)
endif()

add_test(NAME syscollectorimp_unit_test COMMAND syscollectorimp_unit_test)

set_tests_properties(syscollectorimp_unit_test PROPERTIES LABELS "syscollector")
