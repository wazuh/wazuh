cmake_minimum_required(VERSION 3.12.4)

# Set the project name
project(fimebpf)

if(NOT DEFINED WAZUH_MAIN_PROJECT)
  get_filename_component(SRC_FOLDER ${CMAKE_SOURCE_DIR}/../../../ ABSOLUTE)
endif()

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../db/include/)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../ebpf/include/)
include_directories(${SRC_FOLDER}/external/libpcre2/include/)
include_directories(${SRC_FOLDER}/shared/os_regex/)
include_directories(${SRC_FOLDER}/shared/include/)
# T-K5b: container-connector client for K8s pod metadata lookups.
include_directories(${SRC_FOLDER}/wazuh_modules/container_connector/include/)
# #37532: container-baseline module (host-side FIM baseline for containers).
include_directories(${SRC_FOLDER}/wazuh_modules/container_baseline/include/)

set(LIB_DIR ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${LIB_DIR})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${LIB_DIR})
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

add_library(fimebpf SHARED src/ebpf_whodata.cpp src/container_baseline_fim.cpp)

# Link against wazuh + the K8s container-connector client (T-K5b) + the
# container-baseline module (#37532).
target_link_libraries(fimebpf PRIVATE wazuh container_connector container_baseline)

# Set additional compile flags for the loader (if needed)
target_compile_options(fimebpf PRIVATE -Wall -Wextra)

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
