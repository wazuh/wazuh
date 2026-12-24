# SPDX-License-Identifier: AGPL-3.0-or-later
add_library(conf STATIC
    src/conf.cpp
    src/fileLoader.cpp
)
target_include_directories(conf
    PUBLIC
    ${CMAKE_CURRENT_LIST_DIR}/include
)
target_link_libraries(conf
    PUBLIC
    base
    PRIVATE
    urlrequest
    iockvdb::ikvdb
)

# Tests
if(ENGINE_BUILD_TEST)

set(TEST_SRC_DIR ${CMAKE_CURRENT_LIST_DIR}/test/src)
set(UNIT_SRC_DIR ${TEST_SRC_DIR}/unit)
set(COMPONENT_SRC_DIR ${TEST_SRC_DIR}/component)

add_executable(conf_utest
    ${UNIT_SRC_DIR}/conf_test.cpp
    ${UNIT_SRC_DIR}/unitconf_test.cpp
)
target_link_libraries(conf_utest GTest::gtest_main GTest::gmock conf iockvdb::ikvdb)
gtest_discover_tests(conf_utest)

add_executable(conf_ctest
    ${COMPONENT_SRC_DIR}/fileLoader_test.cpp
)

target_link_libraries(conf_ctest PRIVATE conf GTest::gtest_main)
gtest_discover_tests(conf_ctest)

endif(ENGINE_BUILD_TEST)
