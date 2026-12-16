cmake_minimum_required(VERSION 3.12.4)

project(sysInfoProcessLinux_unit_test)

file(GLOB sysinfo_UNIT_TEST_SRC "*.cpp")

add_executable(sysInfoProcessLinux_unit_test ${sysinfo_UNIT_TEST_SRC})

target_link_libraries(
  sysInfoProcessLinux_unit_test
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
  pthread)

add_test(NAME sysInfoProcessLinux_unit_test
         COMMAND sysInfoProcessLinux_unit_test)

set_tests_properties(sysInfoProcessLinux_unit_test PROPERTIES LABELS "data_provider")
