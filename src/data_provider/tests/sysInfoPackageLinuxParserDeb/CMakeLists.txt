cmake_minimum_required(VERSION 3.12.4)

project(sysInfoPackageLinuxParserDeb_unit_test)

add_executable(
  sysInfoPackageLinuxParserDeb_unit_test
  sysInfoPackageLinuxParserDeb_test.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/../../src/packages/packageLinuxParserDeb.cpp)

target_link_libraries(
  sysInfoPackageLinuxParserDeb_unit_test
  debug
  gtestd
  debug
  gtest_maind
  optimized
  gtest
  optimized
  gtest_main
  pthread
  FilesystemWrapper)

add_test(NAME sysInfoPackageLinuxParserDeb_unit_test
         COMMAND sysInfoPackageLinuxParserDeb_unit_test)

set_tests_properties(sysInfoPackageLinuxParserDeb_unit_test PROPERTIES LABELS "data_provider")
