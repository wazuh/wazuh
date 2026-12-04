# SPDX-License-Identifier: AGPL-3.0-or-later
####################################################################################################
# BASE
####################################################################################################
# Defs
set(SRC_DIR ${CMAKE_CURRENT_LIST_DIR}/src)
set(INC_DIR ${CMAKE_CURRENT_LIST_DIR}/include)

add_library(base STATIC
    ${SRC_DIR}/utils/communityId.cpp
    ${SRC_DIR}/utils/generator.cpp
    ${SRC_DIR}/utils/ipUtils.cpp
    ${SRC_DIR}/utils/stringUtils.cpp
    ${SRC_DIR}/utils/timeUtils.cpp
    ${SRC_DIR}/expression.cpp
    ${SRC_DIR}/eventParser.cpp
    ${SRC_DIR}/json.cpp
    ${SRC_DIR}/jsonSchema.cpp
    ${SRC_DIR}/jsonPathWriter.cpp
    ${SRC_DIR}/logging.cpp
    ${SRC_DIR}/process.cpp
    ${SRC_DIR}/managerLogSink.cpp
    ${SRC_DIR}/managerConfig.cpp
)
target_include_directories(base
    PUBLIC
    ${INC_DIR}

    PRIVATE
    ${INC_DIR}/base
    ${SRC_DIR}
)

target_link_libraries(base
    PUBLIC
    fmt::fmt
    spdlog::spdlog
    RapidJSON::RapidJSON
    Threads::Threads
    OpenSSL::SSL
    OpenSSL::Crypto
    ZLIB::ZLIB
    Minizip::Minizip
    ${CMAKE_DL_LIBS}

    PRIVATE
    # Loader of /etc/wazuh-manager/wazuh-manager.yml (shared_modules/manager_config, C++ API): a target of the same
    # top-level tree (src/CMakeLists.txt adds it after engine/; names resolve at generate time), like
    # keystore for wiconnector. Never import build/lib/libmanager_config.a instead: a
    # UNIT_TEST tree builds it with coverage instrumentation.
    manager_config
)

# Tests

if(ENGINE_BUILD_TEST)

set(TEST_DIR ${CMAKE_CURRENT_LIST_DIR}/test)
set(TEST_SRC_DIR ${CMAKE_CURRENT_LIST_DIR}/test/src)
set(UNIT_SRC_DIR ${TEST_SRC_DIR}/unit)

add_library(base_test INTERFACE)
target_include_directories(base_test INTERFACE ${TEST_DIR}/include)
target_link_libraries(base_test INTERFACE base GTest::gmock)
add_library(base::test ALIAS base_test)

add_executable(base_utest
    ${UNIT_SRC_DIR}/stringUtils_test.cpp
    ${UNIT_SRC_DIR}/ipUtils_test.cpp
    ${UNIT_SRC_DIR}/result_test.cpp
    ${UNIT_SRC_DIR}/graph_test.cpp
    ${UNIT_SRC_DIR}/name_test.cpp
    ${UNIT_SRC_DIR}/utils/communityId_test.cpp
    ${UNIT_SRC_DIR}/utils/timeUtils_test.cpp
    ${UNIT_SRC_DIR}/dotPath_test.cpp
    ${UNIT_SRC_DIR}/eventParser_test.cpp
    ${UNIT_SRC_DIR}/json_test.cpp
    ${UNIT_SRC_DIR}/json_copy_memory_test.cpp
    ${UNIT_SRC_DIR}/json_allocation_injection_test.cpp
    ${UNIT_SRC_DIR}/jsonPathWriter_test.cpp
    ${UNIT_SRC_DIR}/jsonPathWriter_injection_test.cpp
    ${UNIT_SRC_DIR}/jsonMerge_diff_test.cpp
    ${UNIT_SRC_DIR}/jsonErase_diff_test.cpp
    ${UNIT_SRC_DIR}/jsonEquals_diff_test.cpp
    ${UNIT_SRC_DIR}/error_test.cpp
    ${UNIT_SRC_DIR}/timer_test.cpp
    ${UNIT_SRC_DIR}/expression_test.cpp
    ${UNIT_SRC_DIR}/process_test.cpp
    ${UNIT_SRC_DIR}/managerConfig_test.cpp
    ${UNIT_SRC_DIR}/utils/singletonLocator_test.cpp
    ${UNIT_SRC_DIR}/utils/generator_test.cpp
    ${UNIT_SRC_DIR}/utils/vectorHelpers_test.cpp
)
target_include_directories(base_utest
    PRIVATE
    ${TEST_SRC_DIR}
    ${SRC_DIR}
    ${INC_DIR}/base
)
target_link_libraries(base_utest
    PUBLIC
    base::test

    PRIVATE
    base
    GTest::gtest_main
)
gtest_discover_tests(base_utest)

# TODO this test needs to be instantiated alone because the logger is initialized on tests
add_executable(base_logger_utest
    ${UNIT_SRC_DIR}/logger_test.cpp
)
target_include_directories(base_logger_utest
    PRIVATE
    ${TEST_SRC_DIR}
    ${INC_DIR}/base
)
target_link_libraries(base_logger_utest
    PRIVATE
    base
    GTest::gtest_main
)
gtest_discover_tests(base_logger_utest)

# Which document is the first one Json::str() had to sanitize is process-global state (json.cpp), so the test
# that tells the first occurrence from the rest also needs a binary of its own
add_executable(base_json_log_utest
    ${UNIT_SRC_DIR}/jsonSanitizeLog_test.cpp
    ${UNIT_SRC_DIR}/logCapture_test.cpp
)
target_include_directories(base_json_log_utest
    PRIVATE
    ${TEST_SRC_DIR}
    ${INC_DIR}/base
)
target_link_libraries(base_json_log_utest
    PUBLIC
    base::test

    PRIVATE
    base
    GTest::gtest_main
)
gtest_discover_tests(base_json_log_utest)

# Manager log sink and manager home: process-global state (sink, manager mode), so they live in their own binary
add_executable(base_manager_utest
    ${UNIT_SRC_DIR}/managerLogSink_test.cpp
)
target_include_directories(base_manager_utest
    PRIVATE
    ${TEST_SRC_DIR}
    ${INC_DIR}/base
)
target_link_libraries(base_manager_utest
    PRIVATE
    base
    GTest::gtest_main
    GTest::gmock
)
gtest_discover_tests(base_manager_utest)

endif(ENGINE_BUILD_TEST)

if(ENGINE_BUILD_BENCHMARK)

set(BENCH_DIR ${CMAKE_CURRENT_LIST_DIR}/benchmark)
set(BENCH_SRC_DIR ${CMAKE_CURRENT_LIST_DIR}/benchmark/src)

add_library(base_bench INTERFACE)
target_include_directories(base_bench INTERFACE ${BENCH_DIR}/include)
target_link_libraries(base_bench INTERFACE base benchmark::benchmark)
add_library(base::bench ALIAS base_bench)

add_executable(base_benchmark
    ${BENCH_SRC_DIR}/eventParser_bench.cpp
    ${BENCH_SRC_DIR}/json_bench.cpp
    ${BENCH_SRC_DIR}/jsonSet_bench.cpp
)
target_include_directories(base_benchmark
    PRIVATE
    ${BENCH_SRC_DIR}
    ${SRC_DIR}
    ${INC_DIR}/base
)
target_link_libraries(base_benchmark
    PUBLIC
    base::bench
    benchmark::benchmark_main
)

endif(ENGINE_BUILD_BENCHMARK)
