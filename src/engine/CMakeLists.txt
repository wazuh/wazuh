# SPDX-License-Identifier: AGPL-3.0-or-later
# Minimum 3.14 required by googletest discover tests
# Todo find wich component is not working properly until 3.22.1 version
cmake_minimum_required(VERSION 3.22.1 FATAL_ERROR)

# Set c++17
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_STANDARD_REQUIRED True)

# Project settings
project(wazuh-engine
    VERSION 0.1
    LANGUAGES CXX
)

# Project folder structure
set(ENGINE_BIN_DIR ${PROJECT_SOURCE_DIR}/bin)
# set(LIB_DIR ${PROJECT_SOURCE_DIR}/lib)
set(ENGINE_SOURCE_DIR ${PROJECT_SOURCE_DIR}/source)
set(ENGINE_DOC_DIR ${PROJECT_SOURCE_DIR}/docs)

####################################################################################################
#    Configurable options
####################################################################################################
option(ENGINE_BUILD_TEST "Generate tests" OFF)
option(ENGINE_BUILD_BENCHMARK "Generate benchmarks" OFF)
option(ENGINE_ENABLE_ASAN "Enable AddressSanitizer for all targets" OFF)
option(ENGINE_ENABLE_TSAN "Enable ThreadSanitizer for all targets" OFF)
option(ENGINE_ENABLE_UBSAN "Enable UndefinedBehaviorSanitizer for all targets" OFF)
option(ENGINE_BUILD_DOCUMENTATION "Generate doxygen documentation" OFF)
option(ENGINE_ASSERT_WITH_SYMBOLS "Exports exe symbols to have asserts with full symbolicated functions" ON)
option(ENGINE_GENERATE_PROTO "Generate protobuf code" OFF)


####################################################################################################
#    If WAZUH_ENGINE_TEST is defined (make ENGINE_TEST=1), we build the engine with tests and benchmarks.
#    If UNIT_TEST is defined (make TEST=1), we build the engine with tests and enable AddressSanitizer
####################################################################################################
if(WAZUH_ENGINE_TEST)
    set(ENGINE_BUILD_TEST ON CACHE BOOL "Generate tests" FORCE)
    set(ENGINE_BUILD_BENCHMARK ON CACHE BOOL "Generate benchmarks" FORCE)
elseif(UNIT_TEST)
  set(ENGINE_BUILD_TEST ON CACHE BOOL "Generate tests" FORCE)
  set(ENGINE_ENABLE_ASAN ON CACHE BOOL "Enable AddressSanitizer for all targets" FORCE)
endif()


# TODO put this in a better place together with other global options like warnings
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    if(ENGINE_ASSERT_WITH_SYMBOLS)
        add_link_options ( -rdynamic ) #For asserts bt
        add_compile_definitions ( WAZUH_ASSERT_WITH_SYM )
    endif()
    add_compile_definitions ( WAZUH_DEBUG )
endif()

if(ENGINE_BUILD_BENCHMARK AND
   NOT CMAKE_BUILD_TYPE STREQUAL "Release" AND
   NOT CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
    message(WARNING "Building and running benchmarks in '${CMAKE_BUILD_TYPE}' will skew the results; use Release or RelWithDebInfo.")
endif()

if(ENGINE_ENABLE_ASAN AND ENGINE_ENABLE_TSAN)
  message(FATAL_ERROR "ENGINE_ENABLE_ASAN and ENGINE_ENABLE_TSAN cannot be enabled at the same time")
endif()

set(ENGINE_SANITIZER_OPTIONS "")

if(ENGINE_ENABLE_ASAN)
  message(STATUS "Building engine with AddressSanitizer")
  list(APPEND ENGINE_SANITIZER_OPTIONS -fsanitize=address)
elseif(ENGINE_ENABLE_TSAN)
  message(STATUS "Building engine with ThreadSanitizer")
  list(APPEND ENGINE_SANITIZER_OPTIONS -fsanitize=thread)
endif()

if(ENGINE_ENABLE_UBSAN)
  message(STATUS "Building engine with UndefinedBehaviorSanitizer")
  list(APPEND ENGINE_SANITIZER_OPTIONS -fsanitize=undefined)
endif()

if(ENGINE_SANITIZER_OPTIONS)
  list(APPEND ENGINE_SANITIZER_OPTIONS -fno-omit-frame-pointer)
  add_compile_options(${ENGINE_SANITIZER_OPTIONS})
  add_link_options(${ENGINE_SANITIZER_OPTIONS})
endif()

# Ensures that we do an out of source build
MACRO(MACRO_ENSURE_OUT_OF_SOURCE_BUILD MSG)
     STRING(COMPARE EQUAL "${CMAKE_SOURCE_DIR}"
     "${CMAKE_BINARY_DIR}" insource)
     GET_FILENAME_COMPONENT(PARENTDIR ${CMAKE_SOURCE_DIR} PATH)
     STRING(COMPARE EQUAL "${CMAKE_SOURCE_DIR}"
     "${PARENTDIR}" insourcesubdir)
    IF(insource OR insourcesubdir)
        MESSAGE(FATAL_ERROR "${MSG}")
    ENDIF(insource OR insourcesubdir)
ENDMACRO(MACRO_ENSURE_OUT_OF_SOURCE_BUILD)

MACRO_ENSURE_OUT_OF_SOURCE_BUILD(
    "${CMAKE_PROJECT_NAME} requires an out of source build."
)

####################################################################################################
# Dependencies
####################################################################################################
# ---------------------------------------------------------------------------
# register_external_library(<alias> <include_dir> [<lib_or_dir>])
#
# <alias>        Public target name, e.g. MyLib::core
# <include_dir>  Header directory
# <lib_or_dir>   (optional)
#                • single file: /path/libfoo.a or foo.lib
#                • directory   : /path/to/libs   (all *.a / *.lib will be used)
# ---------------------------------------------------------------------------
function(register_external_library alias header_dir static_lib)
  string(REPLACE "::" "_" internal "${alias}")

  if(static_lib AND IS_DIRECTORY "${static_lib}")
    if(NOT TARGET ${internal})
      add_library(${internal} INTERFACE)
      target_include_directories(${internal}
        INTERFACE
          "${header_dir}"
      )

      # Recursive search .a y .so
      file(GLOB_RECURSE _a_libs   "${static_lib}/*.a")
      file(GLOB_RECURSE _so_libs  "${static_lib}/*.so")
      set(_all_libs ${_a_libs} ${_so_libs})

      if(_all_libs)
        target_link_libraries(${internal}
          INTERFACE
            $<$<LINK_LANGUAGE:CXX>:-Wl,--start-group>
            ${_all_libs}
            $<$<LINK_LANGUAGE:CXX>:-Wl,--end-group>
        )
        message(STATUS "  → Imported libs from dir (recursive) ${static_lib}: ${_all_libs}")
      else()
        message(WARNING "  → No .a/.so found recursively in ${static_lib}")
      endif()
    endif()

  elseif(static_lib)
    if(NOT TARGET ${internal})
      add_library(${internal} STATIC IMPORTED GLOBAL)
      set_target_properties(${internal}
        PROPERTIES
          IMPORTED_LOCATION             "${static_lib}"
          INTERFACE_INCLUDE_DIRECTORIES "${header_dir}"
      )
      message(STATUS "  → Imported static library ${internal} (from ${static_lib})")
    endif()

  else()
    if(NOT TARGET ${internal})
      add_library(${internal} INTERFACE)
      target_include_directories(${internal}
        INTERFACE
          "${header_dir}"
      )
      message(STATUS "  → Header-only interface target ${internal}")
    endif()
  endif()

  if(NOT TARGET ${alias})
    add_library(${alias} ALIAS ${internal})
    message(STATUS "  → Alias target ${alias} -> ${internal}")
  endif()
endfunction()

# Build test
if(ENGINE_BUILD_TEST)
include(CTest)
# GTest y GMock
register_external_library(GTest::gtest         "${CMAKE_SOURCE_DIR}/external/googletest/googletest/include" "${CMAKE_SOURCE_DIR}/external/googletest/build/lib/libgtest.a")
register_external_library(GTest::gtest_main    "${CMAKE_SOURCE_DIR}/external/googletest/googletest/include" "${CMAKE_SOURCE_DIR}/external/googletest/build/lib/libgtest_main.a")
register_external_library(GTest::gmock         "${CMAKE_SOURCE_DIR}/external/googletest/googlemock/include" "${CMAKE_SOURCE_DIR}/external/googletest/build/lib/libgmock.a")
register_external_library(GTest::gmock_main    "${CMAKE_SOURCE_DIR}/external/googletest/googlemock/include" "${CMAKE_SOURCE_DIR}/external/googletest/build/lib/libgmock_main.a")

set_target_properties(GTest_gtest_main  PROPERTIES INTERFACE_LINK_LIBRARIES "GTest_gtest")
set_target_properties(GTest_gmock       PROPERTIES INTERFACE_LINK_LIBRARIES "GTest_gtest")
set_target_properties(GTest_gmock_main  PROPERTIES INTERFACE_LINK_LIBRARIES "GTest_gmock;GTest_gtest")
include(GoogleTest)
endif(ENGINE_BUILD_TEST)

####################################################################################################
# Shared modules
####################################################################################################
if (NOT SHARED_MODULES)
    get_filename_component(SHARED_MODULES ${CMAKE_SOURCE_DIR}/shared_modules/ ABSOLUTE)
endif()
include_directories(${SHARED_MODULES}/utils)
# Include external dependencies needed by shared modules and engine
include_directories(${CMAKE_SOURCE_DIR}/external/cJSON)
include_directories(${CMAKE_SOURCE_DIR}/external/nlohmann)

# Set the indexer connector build directory
set(INDEXERCONNECTOR_LIB_BUILD_DIR "${CMAKE_SOURCE_DIR}/build/lib")

####################################################################################################
# Rocksdb dynamic link
####################################################################################################
# Ser var rocksdb build directory
set(ROCKSDB_LIB_BUILD_DIR "${CMAKE_SOURCE_DIR}/external/rocksdb/build")
include_directories(${CMAKE_SOURCE_DIR}/external/rocksdb/include)
link_directories(${ROCKSDB_LIB_BUILD_DIR})

####################################################################################################
#     Main executable for the Wazuh Engine.
####################################################################################################
add_executable(wazuh-engine ${ENGINE_SOURCE_DIR}/main.cpp)


####################################################################################################
# RPATH configuration
# This is needed to ensure that the wazuh-engine can find its dependencies at runtime.
####################################################################################################
get_target_property(_orig_rpath wazuh-engine INSTALL_RPATH)
if(NOT _orig_rpath)
  set(_orig_rpath "")
endif()

# $ORIGIN/../lib -> manager install (bin/ -> ../lib/)
# $ORIGIN/lib    -> standalone package and wazuh-indexer (bin/ -> bin/lib/)
set(_new_paths
  "$ORIGIN/../lib"
  "$ORIGIN/lib"
)

# Debug/sanitizer: also resolve libs from the build tree so the binary runs
# straight from src/build/engine/ without LD_LIBRARY_PATH. Never in Release.
if(CMAKE_BUILD_TYPE STREQUAL "Debug" OR FSANITIZE)
  list(PREPEND _new_paths
    ${CMAKE_SOURCE_DIR}/build/lib
    ${ROCKSDB_LIB_BUILD_DIR}
    ${INDEXERCONNECTOR_LIB_BUILD_DIR}
    ${CMAKE_SOURCE_DIR}/external/jemalloc/lib
  )
endif()

# Append the new paths to the original RPATH
list(APPEND _orig_rpath ${_new_paths})
string(REPLACE ";" ":" _final_rpath "${_orig_rpath}")

set_target_properties(wazuh-engine PROPERTIES
  INSTALL_RPATH "${_final_rpath}"
  BUILD_WITH_INSTALL_RPATH TRUE
)

# Print the final RPATH on debug
if (CMAKE_BUILD_TYPE STREQUAL "Debug")
    message(STATUS "RPATH for wazuh-engine: ${_final_rpath}")
endif()

####################################################################################################
#  If Threads is not found, we force -lpthread fallback (for Centos 7)
####################################################################################################
find_package(Threads QUIET)
if (NOT Threads_FOUND)
  message(WARNING "Threads not found by CMake; forcing -lpthread fallback")
  set(CMAKE_THREAD_LIBS_INIT "-lpthread"      CACHE STRING "" FORCE)
  set(Threads_FOUND            TRUE             CACHE BOOL   "" FORCE)
endif()

message("PATH: ${CMAKE_SOURCE_DIR}")
register_external_library(fmt::fmt               "${CMAKE_SOURCE_DIR}/external/fmt/include" "${CMAKE_SOURCE_DIR}/external/fmt/build/libfmt.a")
register_external_library(spdlog::spdlog         "${CMAKE_SOURCE_DIR}/external/spdlog/include" "${CMAKE_SOURCE_DIR}/external/spdlog/build/libspdlog.a")

# spdlog ships its own bundled fmt (10.2.1) while the engine links external/fmt (8.1.1), and both use
# the same include guards (FMT_CORE_H_, FMT_FORMAT_H_...): whichever is included first silently voids
# the other. Since `namespace spdlog` is not versioned and the engine uses spdlog header-only, the same
# spdlog class then gets defined over fmt::v8 in some translation units and over fmt::v10 in others,
# with identical mangled names -- an ODR violation that UBSAN reports as a vptr error.
# SPDLOG_FMT_EXTERNAL makes spdlog's headers include <fmt/core.h>, so every engine TU uses external/fmt.
# It goes on the imported target (spdlog_spdlog), never on the spdlog::spdlog ALIAS:
# target_compile_definitions() on an ALIAS is a CMake error.
# NOTE: with this macro, <spdlog/fmt/std.h> would resolve to <fmt/std.h>, which does not exist in
# fmt 8.1.1. No engine TU includes it today; one that did would fail to compile with a confusing error.
target_compile_definitions(spdlog_spdlog INTERFACE SPDLOG_FMT_EXTERNAL)
register_external_library(yaml-cpp::yaml-cpp     "${CMAKE_SOURCE_DIR}/external/yaml-cpp/include" "${CMAKE_SOURCE_DIR}/external/yaml-cpp/build/libyaml-cpp.a")
register_external_library(RapidJSON::RapidJSON   "${CMAKE_SOURCE_DIR}/external/rapidjson/include" "")
register_external_library(RxCpp::RxCpp           "${CMAKE_SOURCE_DIR}/external/RxCpp/Rx/v2/src/" "")
register_external_library(FastFloat::fast-float  "${CMAKE_SOURCE_DIR}/external/fast_float/include" "")
register_external_library(Taskflow::Taskflow     "${CMAKE_SOURCE_DIR}/external/taskflow" "")
register_external_library(unofficial-concurrentqueue::concurrentqueue "${CMAKE_SOURCE_DIR}/external/concurrentqueue" "")
register_external_library(OpenSSL::SSL           "${CMAKE_SOURCE_DIR}/external/openssl/include" "${CMAKE_SOURCE_DIR}/external/openssl/libssl.a")
register_external_library(OpenSSL::Crypto        "${CMAKE_SOURCE_DIR}/external/openssl/include" "${CMAKE_SOURCE_DIR}/external/openssl/libcrypto.a")
register_external_library(ZLIB::ZLIB             "${CMAKE_SOURCE_DIR}/external/zlib" "${CMAKE_SOURCE_DIR}/external/zlib/libz.a")
register_external_library(Minizip::Minizip       "${CMAKE_SOURCE_DIR}/external/zlib/contrib" "${CMAKE_SOURCE_DIR}/external/zlib/contrib/minizip/libminizip.a")
register_external_library(zstd::libzstd_static   "${CMAKE_SOURCE_DIR}/external/zstd/lib" "${CMAKE_SOURCE_DIR}/external/zstd/build/cmake-build/lib/libzstd.a")
register_external_library(brotli::brotlidec      "${CMAKE_SOURCE_DIR}/external/brotli/install/include" "${CMAKE_SOURCE_DIR}/external/brotli/install/lib/libbrotlidec.a")
register_external_library(brotli::brotlicommon   "${CMAKE_SOURCE_DIR}/external/brotli/install/include" "${CMAKE_SOURCE_DIR}/external/brotli/install/lib/libbrotlicommon.a")
register_external_library(CURL::libcurl          "${CMAKE_SOURCE_DIR}/external/curl/include" "${CMAKE_SOURCE_DIR}/external/curl/lib/.libs/libcurl.a")
set_target_properties(CURL_libcurl PROPERTIES INTERFACE_LINK_LIBRARIES "ZLIB_ZLIB;OpenSSL_SSL;OpenSSL_Crypto;zstd_libzstd_static;brotli_brotlidec;brotli_brotlicommon")
register_external_library(maxminddb::maxminddb   "${CMAKE_SOURCE_DIR}/external/libmaxminddb/include" "${CMAKE_SOURCE_DIR}/external/libmaxminddb/build/libmaxminddb.a")
target_include_directories(maxminddb_maxminddb INTERFACE "$<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/external/libmaxminddb/build/generated>")
register_external_library(benchmark::benchmark   "${CMAKE_SOURCE_DIR}/external/benchmark/include" "${CMAKE_SOURCE_DIR}/external/benchmark/build/src/libbenchmark.a")
register_external_library(benchmark::benchmark_main "${CMAKE_SOURCE_DIR}/external/benchmark/src" "${CMAKE_SOURCE_DIR}/external/benchmark/build/src/libbenchmark_main.a")
set_target_properties(benchmark_benchmark_main PROPERTIES INTERFACE_LINK_LIBRARIES "benchmark_benchmark")
register_external_library(pugixml::pugixml       "${CMAKE_SOURCE_DIR}/external/pugixml/src" "${CMAKE_SOURCE_DIR}/external/pugixml/build/libpugixml.a")
# Under ThreadSanitizer the engine links a protobuf built with the sanitizer: the Map code it inlines and the
# precompiled, uninstrumented library disagree on the table layout and crash. Built here, not in
# external/CMakeLists.txt, whose text is an input of the dependency pool keys (packages/externals/deps.py).
set(PROTOBUF_LIB_DIR "${CMAKE_SOURCE_DIR}/external/protobuf/build")
if(ENGINE_ENABLE_TSAN)
  set(PROTOBUF_LIB_DIR "${CMAKE_SOURCE_DIR}/external/protobuf/build-tsan")
  include(ExternalProject)
  ExternalProject_Add(
    protobuf_tsan_external
    SOURCE_DIR ${CMAKE_SOURCE_DIR}/external/protobuf
    BINARY_DIR ${PROTOBUF_LIB_DIR}
    CMAKE_ARGS -DCMAKE_BUILD_TYPE=Release -Dprotobuf_BUILD_TESTS=OFF
               -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON
               "-DCMAKE_CXX_FLAGS=-fsanitize=thread -fno-omit-frame-pointer"
    INSTALL_COMMAND ""
    BUILD_BYPRODUCTS ${PROTOBUF_LIB_DIR}/libprotobuf.a)
endif()
register_external_library(protobuf::libprotobuf  "${CMAKE_SOURCE_DIR}/external/protobuf/src" "${PROTOBUF_LIB_DIR}/libprotobuf.a")
if(TARGET protobuf_tsan_external)
  add_dependencies(protobuf_libprotobuf protobuf_tsan_external)
endif()
set(PROTOBUF_DIR "${CMAKE_SOURCE_DIR}/external/protobuf")
register_external_library(date::date             "${CMAKE_SOURCE_DIR}/external/date/include" "")
register_external_library(date::date-tz          "${CMAKE_SOURCE_DIR}/external/date/include" "${CMAKE_SOURCE_DIR}/external/date/build/libdate-tz.a")
register_external_library(absl::absl             "${CMAKE_SOURCE_DIR}/external/abseil-cpp" "${CMAKE_SOURCE_DIR}/external/abseil-cpp/build/build_result")
target_link_libraries(absl_absl INTERFACE Threads::Threads ${CMAKE_DL_LIBS})
register_external_library(re2::re2               "${CMAKE_SOURCE_DIR}/external/re2" "${CMAKE_SOURCE_DIR}/external/re2/build/libre2.a")
set_target_properties(re2_re2 PROPERTIES INTERFACE_LINK_LIBRARIES "absl_absl")

add_subdirectory(${ENGINE_SOURCE_DIR}/base)
add_subdirectory(${ENGINE_SOURCE_DIR}/agentcache)
add_subdirectory(${ENGINE_SOURCE_DIR}/bk)
add_subdirectory(${ENGINE_SOURCE_DIR}/api)
add_subdirectory(${ENGINE_SOURCE_DIR}/defs)
add_subdirectory(${ENGINE_SOURCE_DIR}/schemf)
add_subdirectory(${ENGINE_SOURCE_DIR}/builder)
add_subdirectory(${ENGINE_SOURCE_DIR}/parsec)
add_subdirectory(${ENGINE_SOURCE_DIR}/hlp)
add_subdirectory(${ENGINE_SOURCE_DIR}/logpar)
add_subdirectory(${ENGINE_SOURCE_DIR}/kvdbstore)
add_subdirectory(${ENGINE_SOURCE_DIR}/iockvdb)
add_subdirectory(${ENGINE_SOURCE_DIR}/iocsync)
add_subdirectory(${ENGINE_SOURCE_DIR}/logicexpr)
add_subdirectory(${ENGINE_SOURCE_DIR}/yml)
add_subdirectory(${ENGINE_SOURCE_DIR}/store)
add_subdirectory(${ENGINE_SOURCE_DIR}/router)
add_subdirectory(${ENGINE_SOURCE_DIR}/conf)
add_subdirectory(${ENGINE_SOURCE_DIR}/proto)
add_subdirectory(${ENGINE_SOURCE_DIR}/streamlog)
add_subdirectory(${ENGINE_SOURCE_DIR}/scheduler)
add_subdirectory(${ENGINE_SOURCE_DIR}/geo)
add_subdirectory(${ENGINE_SOURCE_DIR}/fastqueue)
add_subdirectory(${ENGINE_SOURCE_DIR}/httpsrv)
add_subdirectory(${ENGINE_SOURCE_DIR}/dumper)
add_subdirectory(${ENGINE_SOURCE_DIR}/wiconnector)
add_subdirectory(${ENGINE_SOURCE_DIR}/cmstore)
add_subdirectory(${ENGINE_SOURCE_DIR}/cmcrud)
add_subdirectory(${ENGINE_SOURCE_DIR}/cmsync)
add_subdirectory(${ENGINE_SOURCE_DIR}/confremote)
add_subdirectory(${ENGINE_SOURCE_DIR}/rawevtindexer)
add_subdirectory(${ENGINE_SOURCE_DIR}/fastmetrics)

target_link_libraries(wazuh-engine
    base
    agentcache::agentcache
    conf
    yml
    defs
    builder
    #bk::taskf
    bk::rx
    router::router
    store
    store::fileDriver
    api
    kvdbstore::kvdb
    iockvdb::kvdb
    iocsync::iocsync
    eMessages
    geo
    schemf
    geo::igeo
    scheduler::scheduler
    streamlogger::streamlogger
    wIndexerConnector::wIndexerConnector
    httpsrv
    api::event
    fastqueue::fastqueue
    fastmetrics::fastmetrics
    dumper::dumper
    cmstore::cmstore
    cmcrud::cmcrud
    cmsync::cmsync
    rawevtindexer::rawevtindexer
    confremote::confremote
)

# If ASAN, UBSAN or any other sanitizers are enabled do not link with static libraries
if(NOT ENGINE_SANITIZER_OPTIONS AND NOT CMAKE_CXX_FLAGS MATCHES "-fsanitize=.*")
    target_link_libraries(wazuh-engine -static-libgcc -static-libstdc++)
endif()

# Link jemalloc for reduced memory fragmentation (unless explicitly disabled)
wazuh_link_jemalloc(wazuh-engine PLAIN)

# Engine-only jemalloc tuning: main.cpp turns on jemalloc's background purge threads once the process is
# daemonized (WAZUH_ENGINE_JEMALLOC_TUNING). Only when jemalloc really is the engine's allocator:
# - linked by wazuh_link_jemalloc() above. The link libraries decide, not JEMALLOC_LIB alone: that cache
#   variable survives a reconfigure with DISABLE_JEMALLOC=ON, when nothing links it;
# - no sanitizer that interposes malloc. FSANITIZE/TSANITIZE only instrument Debug builds (CMAKE_CXX_FLAGS_DEBUG),
#   UBSan alone does not replace the allocator.
get_target_property(_engineLinkLibs wazuh-engine LINK_LIBRARIES)
set(_engineJemallocTuning OFF)
if(JEMALLOC_LIB AND JEMALLOC_LIB IN_LIST _engineLinkLibs)
  set(_engineJemallocTuning ON)
  string(TOUPPER "${CMAKE_BUILD_TYPE}" _engineBuildType)
  set(_engineFlags "${CMAKE_C_FLAGS} ${CMAKE_CXX_FLAGS} ${CMAKE_EXE_LINKER_FLAGS}")
  if(_engineBuildType)
    string(APPEND _engineFlags
           " ${CMAKE_C_FLAGS_${_engineBuildType}} ${CMAKE_CXX_FLAGS_${_engineBuildType}}"
           " ${CMAKE_EXE_LINKER_FLAGS_${_engineBuildType}}")
  endif()
  if(ENGINE_ENABLE_ASAN OR ENGINE_ENABLE_TSAN)
    set(_engineJemallocTuning OFF)
  elseif((FSANITIZE OR TSANITIZE) AND _engineBuildType STREQUAL "DEBUG")
    set(_engineJemallocTuning OFF)
  elseif(_engineFlags MATCHES "-fsanitize=[^ ]*(address|thread|memory|leak|hwaddress)")
    set(_engineJemallocTuning OFF)
  endif()
endif()
if(_engineJemallocTuning)
  target_compile_definitions(wazuh-engine PRIVATE WAZUH_ENGINE_JEMALLOC_TUNING)
endif()
message(STATUS "wazuh-engine jemalloc tuning (background_thread): ${_engineJemallocTuning}")

# Print LD anc CXX flags
message(STATUS "engine CMAKE_CXX_FLAGS: ${CMAKE_CXX_FLAGS}")
message(STATUS "engine CMAKE_EXE_LINKER_FLAGS: ${CMAKE_EXE_LINKER_FLAGS}")
message(STATUS "engine CMAKE_SHARED_LINKER_FLAGS: ${CMAKE_SHARED_LINKER_FLAGS}")
message(STATUS "engine CMAKE_MODULE_LINKER_FLAGS: ${CMAKE_MODULE_LINKER_FLAGS}")

# Create a custom test target
function(get_all_targets _result _dir)
    get_property(_subdirs DIRECTORY "${_dir}" PROPERTY SUBDIRECTORIES)
    foreach(_subdir IN LISTS _subdirs)
        get_all_targets(${_result} "${_subdir}")
    endforeach()

    get_directory_property(_sub_targets DIRECTORY "${_dir}" BUILDSYSTEM_TARGETS)
    set(${_result} ${${_result}} ${_sub_targets} PARENT_SCOPE)
endfunction()

# Create a empty list to store all targets
set(ALL_TARGETS)
set(test_targets_to_build)

# Get all targets
get_all_targets(ALL_TARGETS ${CMAKE_CURRENT_SOURCE_DIR})

# Filter test targets and add them to the test_targets_to_build list
foreach(target ${ALL_TARGETS})
    # print all targets
    # Test end with _test _ctest or _utest
    if(${target} MATCHES "_test$" OR ${target} MATCHES "_ctest$" OR ${target} MATCHES "_utest$")
        list(APPEND test_targets_to_build ${target})
        message(STATUS "Test target: ${target}")
    endif()
endforeach()

add_custom_target(all_tests DEPENDS ${test_targets_to_build})


# Check if coverage report is enabled
if(DEFINED ENABLE_COVERAGE_REPORT AND ENABLE_COVERAGE_REPORT)
    message(STATUS "Coverage report generation is enabled.")

    # Add coverage flags
    add_custom_target(coverage
        COMMAND lcov --capture --directory ${CMAKE_BINARY_DIR} --output-file ${CMAKE_BINARY_DIR}/coverage.info --ignore-errors mismatch
        COMMAND lcov --remove ${CMAKE_BINARY_DIR}/coverage.info '/usr/*' '*/test/*' --output-file ${CMAKE_BINARY_DIR}/coverage.info --ignore-errors mismatch
        COMMAND genhtml ${CMAKE_BINARY_DIR}/coverage.info --output-directory ${CMAKE_BINARY_DIR}/coverage_report
        COMMENT "Generating coverage report in ${CMAKE_BINARY_DIR}/coverage_report"
    )
else()
    message(STATUS "Coverage report generation is not enabled.")
endif()


# Generate doc
if(ENGINE_BUILD_DOCUMENTATION)
find_package(Doxygen)
if (DOXYGEN_FOUND)
    # set input and output files
    set(DOXYGEN_IN ${ENGINE_DOC_DIR}/Doxyfile.in)
    set(DOXYGEN_OUT ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile) # Need to change this once install is configured

    # request to configure the file
    configure_file(${DOXYGEN_IN} ${DOXYGEN_OUT} @ONLY)

    # note the option ALL which allows to build the docs together with the application
    add_custom_target( doc_doxygen
      COMMAND ${DOXYGEN_EXECUTABLE} ${DOXYGEN_OUT}
      WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
      COMMENT "Generating API documentation with Doxygen"
    )

else (DOXYGEN_FOUND)
  message("Doxygen need to be installed to generate the doxygen documentation")
endif (DOXYGEN_FOUND)
endif(ENGINE_BUILD_DOCUMENTATION)
