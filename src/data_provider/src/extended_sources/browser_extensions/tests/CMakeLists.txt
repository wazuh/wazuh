cmake_minimum_required(VERSION 3.10)

project(extended_sources_browser_extensions_unit_test)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT DEFINED WAZUH_MAIN_PROJECT)
  get_filename_component(SRC_FOLDER ${CMAKE_SOURCE_DIR}/../../../../ ABSOLUTE)
endif()

include_directories(${SRC_FOLDER}/external/googletest/googletest/include/)
include_directories(${SRC_FOLDER}/external/googletest/googlemock/include/)
link_directories(${SRC_FOLDER}/external/googletest/lib/)

set(TEST_SRC "main.cpp")

if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  list(APPEND TEST_SRC test_safari_darwin.cpp test_chrome_darwin.cpp
       test_firefox_darwin.cpp)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  list(APPEND TEST_SRC test_chrome_linux.cpp test_firefox_linux.cpp)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  list(APPEND TEST_SRC test_chrome_windows.cpp test_firefox_windows.cpp
       test_ie_explorer_windows.cpp test_safe_file_reader_windows.cpp)
endif()

add_executable(extended_sources_browser_extensions_unit_test ${TEST_SRC})
target_link_libraries(
  extended_sources_browser_extensions_unit_test
  browser_extensions
  FilesystemWrapper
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
  $<$<PLATFORM_ID:Windows>:-static-libgcc>
  $<$<PLATFORM_ID:Windows>:-static-libstdc++>)
add_test(NAME BrowsersExtensionsTests
         COMMAND extended_sources_browser_extensions_unit_test)

set_tests_properties(BrowsersExtensionsTests PROPERTIES LABELS "data_provider")
