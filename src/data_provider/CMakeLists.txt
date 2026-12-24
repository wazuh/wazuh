cmake_minimum_required(VERSION 3.12.4)

project(sysinfo)

if(NOT DEFINED WAZUH_MAIN_PROJECT)
  get_filename_component(SRC_FOLDER ${CMAKE_SOURCE_DIR}/../ ABSOLUTE)
endif()

include(CheckCXXSourceCompiles)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_CXX_FLAGS
    "${CMAKE_CXX_FLAGS} -Wall -Wextra -Wshadow -Wnon-virtual-dtor -Woverloaded-virtual -Wunused -Wcast-align -Wformat=2 -fPIC"
)

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/src/)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include/)
include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/groups/include)
include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/users/include)
include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/services/include)
include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/browser_extensions/include)
include_directories(${SRC_FOLDER}/shared/include/)
include_directories(${SRC_FOLDER}/external/sqlite/)
include_directories(${SRC_FOLDER}/external/nlohmann/)
include_directories(${SRC_FOLDER}/external/cJSON/)
include_directories(${SRC_FOLDER}/external/procps/)
include_directories(${SRC_FOLDER}/external/bzip2/)
include_directories(${SRC_FOLDER}/external/openssl/include/)
include_directories(${SRC_FOLDER}/shared_modules/utils)
include_directories(${SRC_FOLDER}/shared_modules/common/)
include_directories(
  ${SRC_FOLDER}/shared_modules/file_helper/filesystem/include/)
include_directories(${SRC_FOLDER}/shared_modules/file_helper/file_io/include/)
include_directories(${SRC_FOLDER}/external/libplist/bin/include/)
include_directories(${SRC_FOLDER}/external/libdb/build_unix/)
include_directories(${SRC_FOLDER}/external/rpm/builddir/output/include/)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # Avoid download externals from http-request submodule
  set(EXTERNAL_RES "")
  set(PRECOMPILED_EXTERNAL_RES "")
  include_directories(${SRC_FOLDER}/shared_modules/http-request/include/)
  include_directories(${SRC_FOLDER}/shared_modules/http-request/shared/)
  include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/wrappers/unix/)
  include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/wrappers/unix/linux)
  include_directories(${SRC_FOLDER}/external/dbus/include/dbus-1.0/)
  include_directories(${SRC_FOLDER}/external/dbus/lib/dbus-1.0/include/)
endif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/wrappers/unix/)
  include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/wrappers/unix/darwin)
endif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")

if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  link_directories(${CMAKE_CURRENT_SOURCE_DIR}/lib/)
  include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/wrappers/windows)
endif(CMAKE_SYSTEM_NAME STREQUAL "Windows")

if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/wrappers/unix/)
  include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/src/extended_sources/wrappers/unix/darwin)
endif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")

link_directories(${SRC_FOLDER})
link_directories(${SRC_FOLDER}/build/lib)
link_directories(${SRC_FOLDER}/external/sqlite/)
link_directories(${SRC_FOLDER}/external/cJSON/)
link_directories(${SRC_FOLDER}/external/procps/)
link_directories(${SRC_FOLDER}/external/bzip2/)
link_directories(${SRC_FOLDER}/external/libplist/bin/lib/)
link_directories(${SRC_FOLDER}/external/libdb/build_unix/)
link_directories(${SRC_FOLDER}/external/rpm/builddir/)
link_directories(${SRC_FOLDER}/external/openssl/)
link_directories(${SRC_FOLDER}/shared_modules/file_helper/build)
link_directories(${SRC_FOLDER}/shared_modules/file_helper/build/lib)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  link_directories(${SRC_FOLDER}/shared_modules/http-request/build)
  link_directories(${SRC_FOLDER}/external/dbus/lib/)
endif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
link_directories(${SRC_FOLDER}/external/curl/lib/.libs/)

if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  file(
    GLOB
    SYSINFO_SRC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*Win.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/osinfo/sysOsInfoWin.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/network/*Windows.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/packages/*Windows.cpp")
  add_definitions(-DWIN32=1 -D_WIN32_WINNT=0x600 -DWIN_EXPORT)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  file(
    GLOB
    SYSINFO_SRC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*Linux.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/network/*Linux.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/osinfo/sysOsParsers.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/packages/packageLinux*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/packages/rpm*.cpp")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  if(${CMAKE_HOST_SYSTEM_PROCESSOR} MATCHES "arm64.*|ARM64.*")
    file(
      GLOB
      SYSINFO_SRC
      "${CMAKE_CURRENT_SOURCE_DIR}/src/*Mac.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/*CommonBSD.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/packages/*Mac.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/network/*BSD.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/osinfo/sysOsParsers.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/hardware/*ARMMac.cpp")
  else()
    file(
      GLOB
      SYSINFO_SRC
      "${CMAKE_CURRENT_SOURCE_DIR}/src/*Mac.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/*CommonBSD.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/packages/*Mac.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/network/*BSD.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/osinfo/sysOsParsers.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/hardware/*X86_64Mac.cpp")
  endif()
elseif(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
  file(
    GLOB
    SYSINFO_SRC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*FreeBSD.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*CommonBSD.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/network/*BSD.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/osinfo/sysOsParsers.cpp")
elseif(CMAKE_SYSTEM_NAME STREQUAL "OpenBSD")
  file(
    GLOB
    SYSINFO_SRC
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*OpenBSD.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*CommonBSD.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/network/*BSD.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/osinfo/sysOsParsers.cpp")
else()
  file(GLOB SYSINFO_SRC "${CMAKE_CURRENT_SOURCE_DIR}/src/*Unix.cpp"
       "${CMAKE_CURRENT_SOURCE_DIR}/src/osinfo/sysOsParsers.cpp")
endif(CMAKE_SYSTEM_NAME STREQUAL "Windows")

if(CMAKE_SYSTEM_NAME STREQUAL "Linux"
   OR CMAKE_SYSTEM_NAME STREQUAL "Darwin"
   OR CMAKE_SYSTEM_NAME STREQUAL "Windows")
  add_subdirectory(src/extended_sources)
endif()

add_library(
  sysinfo SHARED ${SYSINFO_SRC} ${CMAKE_CURRENT_SOURCE_DIR}/src/sysInfo.cpp
                 ${RESOURCE_OBJ_DLL})

if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  target_link_libraries(
    sysinfo
    PRIVATE psapi
            iphlpapi
            ws2_32
            wbemuuid
            uuid
            wuguid
            ole32
            oleaut32
            shell32
            ntdll
            version
            groups
            users
            services
            browser_extensions)
  set_target_properties(
    sysinfo
    PROPERTIES PREFIX ""
               SUFFIX ".dll"
               LINK_FLAGS "-Wl,--add-stdcall-alias"
               POSITION_INDEPENDENT_CODE 0 # this is to avoid MinGW warning;
               # MinGW generates position-independent-code for DLL by default
  )
elseif(UNIX AND NOT APPLE)
  string(APPEND CMAKE_SHARED_LINKER_FLAGS " -Wl,-rpath=$ORIGIN")
elseif(APPLE)
  find_library(iokit_lib IOKit)
  if(NOT iokit_lib)
    message(FATAL_ERROR "IOKit library not found! Aborting...")
  endif()
  find_library(corefoundation_lib CoreFoundation)
  if(NOT corefoundation_lib)
    message(FATAL_ERROR "CoreFoundation library not found! Aborting...")
  endif()
  find_library(systemconfiguration_lib SystemConfiguration)
  if(NOT systemconfiguration_lib)
    message(FATAL_ERROR "SystemConfiguration library not found! Aborting...")
  endif()
  target_link_libraries(
    sysinfo
    PRIVATE cjson
            plist
            ${iokit_lib}
            ${corefoundation_lib}
            ${systemconfiguration_lib}
            groups
            users
            services
            browser_extensions)
endif(CMAKE_SYSTEM_NAME STREQUAL "Windows")

target_link_libraries(sysinfo PRIVATE wazuhext FilesystemWrapper FileIO)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  set(CURL_DEP "wazuhext")
  target_link_libraries(
    sysinfo
    PRIVATE urlrequest
            db
            groups
            users
            services
            dbus-1
            browser_extensions)

  # With libdb built from source in the same build, wait for its header and library.
  if(TARGET libdb_external)
    add_dependencies(sysinfo libdb_external)
  endif()
endif(CMAKE_SYSTEM_NAME STREQUAL "Linux")

if(APPLE)
  add_custom_command(
    TARGET sysinfo
    POST_BUILD
    COMMAND ${CMAKE_INSTALL_NAME_TOOL} -id "@rpath/libsysinfo.dylib"
            $<TARGET_FILE:sysinfo>)
endif(APPLE)

if(UNIT_TEST)
  enable_testing()
  add_coverage_libraries(sysinfo)

  # Add coverage flags globally for all test executables (including those that
  # compile sources directly)
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    add_compile_options(--coverage)
    add_link_options(-fprofile-arcs)
  else()
    add_compile_options(--coverage)
    add_link_options(--coverage)
  endif()

  add_subdirectory(tests)
endif(UNIT_TEST)

add_subdirectory(testtool)
