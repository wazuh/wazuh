cmake_minimum_required(VERSION 3.12.4)

project(sysInfoRpmDbRowReader_unit_test)

file(GLOB RPM_DB_ROW_READER_UNIT_TEST_SRC "*.cpp")
file(GLOB RPM_SRC "${CMAKE_CURRENT_SOURCE_DIR}/../../src/packages/rpm*.cpp")

add_executable(sysInfoRpmDbRowReader_unit_test
               ${RPM_DB_ROW_READER_UNIT_TEST_SRC} ${RPM_SRC})

target_link_libraries(
  sysInfoRpmDbRowReader_unit_test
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
  dl)

add_test(NAME sysInfoRpmDbRowReader_unit_test
         COMMAND sysInfoRpmDbRowReader_unit_test)

set_tests_properties(sysInfoRpmDbRowReader_unit_test PROPERTIES LABELS "data_provider")
