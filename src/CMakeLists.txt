# The `# deps-recipe` blocks hold what reaches the external dependencies build and go into their pool keys
# (packages/externals/deps.py); a setting that changes how the dependencies compile goes inside one. The Debug and
# sanitizer flags stay out: the pool is always built in Release without them (packages/externals/build_external.sh).
# deps-recipe: begin
cmake_minimum_required(VERSION 3.12.4)

# Force ranlib and windres for scan-build cross-compilation compatibility Must
# be set BEFORE project() command to take effect
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  # Set the correct cross-compilation tools
  set(CMAKE_RANLIB
      "i686-w64-mingw32-ranlib"
      CACHE FILEPATH "Ranlib for Windows cross-compilation" FORCE)
  set(CMAKE_RC_COMPILER
      "i686-w64-mingw32-windres"
      CACHE FILEPATH "Resource compiler for Windows cross-compilation" FORCE)
  set(CMAKE_C_ARCHIVE_FINISH "<CMAKE_RANLIB> <TARGET>")
  set(CMAKE_CXX_ARCHIVE_FINISH "<CMAKE_RANLIB> <TARGET>")
endif()

project(Wazuh)

enable_testing()

if(NOT CMAKE_BUILD_TYPE)
  if(CMAKE_SYMBOLS_IN_RELEASE MATCHES "ON")
    set(CMAKE_BUILD_TYPE RelWithDebInfo)
  else()
    set(CMAKE_BUILD_TYPE Release)
  endif()
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Coverity static analysis compatibility
if(COVERITY)
  add_definitions(-D__GNUC__=8)
endif(COVERITY)
# deps-recipe: end

# Compiler flags for Debug and Release builds
if(NOT FSANITIZE)
  set(CMAKE_CXX_FLAGS_DEBUG "-g")
endif()

# deps-recipe: begin
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  set(CMAKE_CXX_FLAGS_RELEASE "-O3")
else()
  set(CMAKE_CXX_FLAGS_RELEASE "-O3 -s")
endif()
# deps-recipe: end

# Sanitizer flags (override DEBUG flags when enabled)
if(FSANITIZE)
  set(CMAKE_CXX_FLAGS_DEBUG "-g -fsanitize=address,leak,undefined")
endif(FSANITIZE)

if(TSANITIZE)
  if(FSANITIZE)
    message(FATAL_ERROR "TSANITIZE and FSANITIZE are mutually exclusive")
  endif()
  set(CMAKE_CXX_FLAGS_DEBUG "-g -fsanitize=thread")
endif(TSANITIZE)

# Function to link coverage libraries for unit tests Uses plain signature for
# compatibility with existing plain signature usage
function(add_coverage_libraries target_name)
  # gcov counters are non-atomic globals: under TSAN every increment reports as a
  # data race, burying real findings, so TSANITIZE builds drop coverage.
  if(UNIT_TEST AND NOT TSANITIZE)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
      target_compile_options(${target_name} PUBLIC --coverage)
      target_link_libraries(${target_name} PUBLIC -fprofile-arcs)
    else()
      target_compile_options(${target_name} PUBLIC --coverage)
      target_link_libraries(${target_name} PUBLIC gcov)
    endif()
  endif()
endfunction()
# deps-recipe: begin

# SRC_FOLDER should point to the src/ directory Sub-modules will try to redefine
# it, so we set a guard variable
set(SRC_FOLDER ${CMAKE_SOURCE_DIR})
set(WAZUH_MAIN_PROJECT
    ON
    CACHE BOOL "Main Wazuh CMake project" FORCE)

# Shared CMake helpers
list(APPEND CMAKE_MODULE_PATH "${CMAKE_SOURCE_DIR}/cmake")
# deps-recipe: end
include(WazuhRpath)
include(WazuhJemalloc)
# deps-recipe: begin

# Define CLIENT for agent builds
if("${TARGET}" STREQUAL "winagent" OR "${TARGET}" STREQUAL "agent")
  add_definitions(-DCLIENT)
endif()

# Keep Make-based Windows semantics for external headers that otherwise declare
# symbols as dllimport. We link these through delay import stubs.
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  add_definitions(-DPCRE2_EXP_DECL= -DBUILDING_LIBCURL=)

  # Add system include paths for scan-build cross-compilation compatibility
  # These paths are needed when using clang static analyzer wrappers with mingw
  set(MINGW_SYSTEM_INCLUDES
      "-isystem/usr/lib/gcc/i686-w64-mingw32/13-posix/include/c++"
      "-isystem/usr/lib/gcc/i686-w64-mingw32/13-posix/include/c++/i686-w64-mingw32"
      "-isystem/usr/lib/gcc/i686-w64-mingw32/13-posix/include/c++/backward"
      "-isystem/usr/lib/gcc/i686-w64-mingw32/13-posix/include"
      "-isystem/usr/lib/gcc/i686-w64-mingw32/13-posix/include-fixed"
      "-isystem/usr/lib/gcc/i686-w64-mingw32/13-posix/../../../../i686-w64-mingw32/include"
  )

  # Add flags directly to compiler to work around scan-build issues with
  # response files
  add_compile_options(${MINGW_SYSTEM_INCLUDES})

  # Disable response files for scan-build compatibility
  set(CMAKE_CXX_USE_RESPONSE_FILE_FOR_INCLUDES OFF)
  set(CMAKE_C_USE_RESPONSE_FILE_FOR_INCLUDES OFF)
endif()
# deps-recipe: end
# Set Wine as crosscompiling emulator for Windows unit tests
if(CMAKE_SYSTEM_NAME STREQUAL "Windows" AND UNIT_TEST)
  find_program(WINE "wine")
  if(NOT WINE)
    message(WARNING "Wine is required to run Windows tests on Linux")
  endif()
  set(CMAKE_CROSSCOMPILING_EMULATOR wine)
endif()
# deps-recipe: begin

# Read the VERSION JSON file
file(READ "${SRC_FOLDER}/../VERSION.json" VERSION_JSON)

# Extract "version"
string(REGEX MATCH "\"version\"[ \t]*:[ \t]*\"([^\"]+)\"" _ ${VERSION_JSON})
set(VERSION_FILE "v${CMAKE_MATCH_1}") # <-- Add "v" prefix since old VERSION
                                      # file had it

# Extract "stage" as revision
string(REGEX MATCH "\"stage\"[ \t]*:[ \t]*\"([^\"]+)\"" _ ${VERSION_JSON})
set(REVISION_FILE "${CMAKE_MATCH_1}")

# Define preprocessor macros
add_definitions(-DVERSION="${VERSION_FILE}")
add_definitions(-DREVISION="${REVISION_FILE}")

# If REVISION OR FILE is empty fail
if("${REVISION_FILE}" STREQUAL "")
  message(FATAL_ERROR "REVISION file is empty")
endif("${REVISION_FILE}" STREQUAL "")

if("${VERSION_FILE}" STREQUAL "")
  message(FATAL_ERROR "VERSION file is empty")
endif("${VERSION_FILE}" STREQUAL "")

message("==============================================")
message("Wazuh version: ${VERSION_FILE}")
message("Wazuh revision: ${REVISION_FILE}")
message("==============================================")

set(BENCHMARK_ENABLE_TESTING "OFF")

link_directories(${SRC_FOLDER})
link_directories(${SRC_FOLDER}/build/lib)

# deps-recipe: end
# Wazuh headers
include_directories(${SRC_FOLDER}/shared/include)

# Shared modules includes
include_directories(${SRC_FOLDER}/shared_modules/agent_metadata/include)
include_directories(${SRC_FOLDER}/shared_modules/common)
include_directories(${SRC_FOLDER}/shared_modules/content_manager/include)
include_directories(${SRC_FOLDER}/shared_modules/dbsync/include)
include_directories(${SRC_FOLDER}/shared_modules/file_helper/file_io/include)
include_directories(${SRC_FOLDER}/shared_modules/file_helper/filesystem/include)
include_directories(${SRC_FOLDER}/shared_modules/http-request/include)
include_directories(${SRC_FOLDER}/shared_modules/keystore/include)
include_directories(${SRC_FOLDER}/shared_modules/schema_validator/include)
include_directories(${SRC_FOLDER}/shared_modules/sync_protocol/include)
include_directories(${SRC_FOLDER}/shared_modules/utils)

# Windows version resource objects
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  enable_language(RC)

  # Version resource for DLLs (VFT_DLL)
  add_library(version_rc_dll OBJECT ${SRC_FOLDER}/win32/version.rc)
  target_compile_definitions(version_rc_dll PRIVATE VER_TYPE=VFT_DLL)

  # Version resource for executables (VFT_APP)
  add_library(version_rc_app OBJECT ${SRC_FOLDER}/win32/version.rc)
  target_compile_definitions(version_rc_app PRIVATE VER_TYPE=VFT_APP)

  set(RESOURCE_OBJ_DLL $<TARGET_OBJECTS:version_rc_dll>)
  set(RESOURCE_OBJ_APP $<TARGET_OBJECTS:version_rc_app>)

  find_program(MINGW_AR i686-w64-mingw32-ar REQUIRED)
  find_library(
    WIN_PTHREAD_STATIC_LIB
    NAMES winpthread
    PATHS /usr/i686-w64-mingw32/lib /usr/i686-w64-mingw32/sys-root/mingw/lib
          REQUIRED)
  find_file(
    WIN_PTHREAD_DLL
    NAMES libwinpthread-1.dll
    PATHS /usr/i686-w64-mingw32/lib /usr/i686-w64-mingw32/sys-root/mingw/bin
          REQUIRED)

  set(PATCHED_PTHREAD_LIB ${SRC_FOLDER}/build/lib/libwinpthreadpatched.a)
  set(WIN_PTHREAD_DLL_COPY ${SRC_FOLDER}/build/lib/libwinpthread-1.dll)
  add_custom_command(
    OUTPUT ${PATCHED_PTHREAD_LIB}
    COMMAND ${CMAKE_COMMAND} -E copy ${WIN_PTHREAD_STATIC_LIB}
            ${PATCHED_PTHREAD_LIB}
    COMMAND ${MINGW_AR} d ${PATCHED_PTHREAD_LIB} version.o
    DEPENDS ${WIN_PTHREAD_STATIC_LIB}
    COMMENT "Creating patched pthread library")
  add_custom_command(
    OUTPUT ${WIN_PTHREAD_DLL_COPY}
    COMMAND ${CMAKE_COMMAND} -E copy ${WIN_PTHREAD_DLL} ${WIN_PTHREAD_DLL_COPY}
    DEPENDS ${WIN_PTHREAD_DLL}
    COMMENT "Copying pthread DLL")
  add_custom_target(winpthreadpatched ALL DEPENDS ${PATCHED_PTHREAD_LIB}
                                                  ${WIN_PTHREAD_DLL_COPY})

  # Common Windows libraries that all Windows executables need
  set(WAZUH_WINDOWS_LIBS
      ${SRC_FOLDER}/build/lib/libwazuhext.lib ${PATCHED_PTHREAD_LIB} wintrust
      psapi crypt32 shlwapi
      CACHE INTERNAL "Common Windows libraries for all executables")
endif()
# deps-recipe: begin

# Helper variables
set(IS_AGENT FALSE)
if("${TARGET}" STREQUAL "winagent" OR "${TARGET}" STREQUAL "agent")
  set(IS_AGENT TRUE)
endif()

# External dependencies
add_subdirectory(external)
# deps-recipe: end

# NT 5.x proof of concept: these objects go first in every link, so their symbols win over the import libraries.
# Built at configure time because they are part of the linker flags, before any target exists.
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  foreach(xp_source xp_compat xp_inet)
    set(xp_object ${CMAKE_BINARY_DIR}/${xp_source}.o)
    execute_process(COMMAND ${CMAKE_C_COMPILER} -O2 -fno-stack-protector -c ${SRC_FOLDER}/win32/xp_compat/${xp_source}.c
                            -o ${xp_object}
                    RESULT_VARIABLE xp_result)
    if(NOT xp_result EQUAL 0)
      message(FATAL_ERROR "Could not build ${xp_source}.c")
    endif()
    string(APPEND CMAKE_EXE_LINKER_FLAGS " ${xp_object}")
    string(APPEND CMAKE_SHARED_LINKER_FLAGS " ${xp_object}")
  endforeach()
endif()

# cpp-httplib falls back to select(), which fails for descriptors >= FD_SETSIZE. It is header-only, so every
# translation unit that includes it must be built with the same setting. Defined after add_subdirectory(external)
# and outside the deps-recipe blocks, as the external dependencies do not include it and no pool key changes.
add_definitions(-DCPPHTTPLIB_USE_POLL)

# Windows version our own code is built for: Vista, the value most targets already set one by one. The files of
# the other targets would take the toolchain default, which mingw-w64 moved from Server 2003 to Windows 10, and
# could then call functions that the oldest supported Windows versions do not have. Placed here for the same
# reason as above: the external dependencies do not get it and no pool key changes.
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  add_definitions(-D_WIN32_WINNT=0x600)
endif()

# Compiler hardening of the own binaries and shared libraries of the Linux manager, the engine included, and of the
# Linux agent: stack protector, _FORTIFY_SOURCE=2, PIE and full RELRO (the protections #38571 gave the 4.x Makefile
# build).
#
# - After add_subdirectory(external) and outside the deps-recipe blocks, so the external dependencies (and
#   libwazuhext, a pool artifact) build as before and no pool key changes.
# - Through add_compile_options() and the linker flag variables, which every subdirectory inherits, rather than
#   CMAKE_POSITION_INDEPENDENT_CODE: CMake passes -pie for it only under policy CMP0083, which the 3.12.4 minimum
#   and the subdirectories that declare an older minimum leave OLD. The package builders' GCC is not configured
#   with --enable-default-pie, so without -pie every executable is EXEC.
# - Production builds only, as in 4.x: _FORTIFY_SOURCE needs optimisation (not Debug), the sanitizers bring their
#   own instrumentation, the unit tests set _FORTIFY_SOURCE=0, and the test builds link googletest, which the
#   external build does not compile as position-independent code.
# - No PIE on 32-bit x86, as in 4.x.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux"
   AND NOT CMAKE_BUILD_TYPE STREQUAL "Debug"
   AND NOT UNIT_TEST
   AND NOT WAZUH_ENGINE_TEST
   AND NOT ENGINE_BUILD_TEST
   AND NOT ENGINE_BUILD_BENCHMARK
   AND NOT FSANITIZE
   AND NOT TSANITIZE)
  include(CheckCCompilerFlag)
  check_c_compiler_flag(-fstack-protector-strong WAZUH_HAVE_STACK_PROTECTOR_STRONG)
  if(WAZUH_HAVE_STACK_PROTECTOR_STRONG)
    add_compile_options(-fstack-protector-strong)
  else()
    add_compile_options(-fstack-protector)
  endif()
  # -U first: some compilers predefine _FORTIFY_SOURCE, and redefining it warns.
  add_compile_options(-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2)
  set(WAZUH_HARDENING_LDFLAGS "-Wl,-z,relro -Wl,-z,now")
  set(WAZUH_HARDENING_PIE "")
  if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(i[3-6]86|x86)$")
    add_compile_options(-fPIC)
    string(APPEND CMAKE_EXE_LINKER_FLAGS " -pie")
    set(WAZUH_HARDENING_PIE ", PIE")
  endif()
  string(APPEND CMAKE_EXE_LINKER_FLAGS " ${WAZUH_HARDENING_LDFLAGS}")
  string(APPEND CMAKE_SHARED_LINKER_FLAGS " ${WAZUH_HARDENING_LDFLAGS}")
  string(APPEND CMAKE_MODULE_LINKER_FLAGS " ${WAZUH_HARDENING_LDFLAGS}")
  message(STATUS "Compiler hardening: stack protector, _FORTIFY_SOURCE=2, full RELRO${WAZUH_HARDENING_PIE}")
endif()

# Stack protector for the Windows agent's own binaries.
#
# - Compile option only. On the link line GCC adds -lssp and every binary imports libssp-0.dll, which the MSI does
#   not ship. Without it the runtime (__stack_chk_guard, __stack_chk_fail) comes from the C runtime of mingw-w64,
#   statically, and only mingw-w64 11 or later has it. An older toolchain stops here instead of failing at link.
# - After add_subdirectory(external), as above: the external dependencies build as before.
# - Not in unit test or sanitizer builds, like the Linux block.
if(CMAKE_SYSTEM_NAME STREQUAL "Windows"
   AND NOT UNIT_TEST
   AND NOT FSANITIZE
   AND NOT TSANITIZE)
  include(CheckFunctionExists)
  check_function_exists(__stack_chk_fail WAZUH_CRT_HAS_STACK_PROTECTOR)
  if(NOT WAZUH_CRT_HAS_STACK_PROTECTOR)
    message(FATAL_ERROR "The Windows agent needs mingw-w64 >= 11: its CRT provides the stack protector runtime.")
  endif()
  add_compile_options(-fstack-protector-strong)
  message(STATUS "Compiler hardening: stack protector")
endif()

# Common modules (all targets)
add_subdirectory(config)
add_subdirectory(shared)
add_subdirectory(shared_modules/file_helper)
set(CURL_DEP wazuhext)
if(NOT EXISTS ${SRC_FOLDER}/shared_modules/http-request/CMakeLists.txt)
  message(FATAL_ERROR "The shared_modules/http-request submodule is not checked out: "
                      "run 'make -C src deps' or 'git submodule update --init'.")
endif()
add_subdirectory(shared_modules/http-request)
add_subdirectory(shared_modules/schema_validator)
add_subdirectory(shared_modules/utils)
# NOTE: this gate never fires -- IS_LINUX is set only inside external/CMakeLists.txt's own scope
# (no PARENT_SCOPE). The library is actually registered, EXCLUDE_FROM_ALL, by whichever consumer's
# `if(NOT TARGET wazuh_uds_http_server)` guard runs first (inventory_sync_server, task_manager,
# vulnerability_scanner, the engine's httpsrv, remoted_module or wazuh_db -- in configure order, so
# inventory_sync_server does today), so options set here change nothing. Under UNIT_TEST,
# uds_http_server_utest opts itself back into `all` from its own CMakeLists.
if(IS_LINUX AND NOT IS_AGENT)
  add_subdirectory(shared_modules/uds_http_server)
endif()
add_subdirectory(wazuh_modules)

# Agent-only modules
if(IS_AGENT)
  add_subdirectory(active-response)
  add_subdirectory(addagent)
  add_subdirectory(client-agent)
  add_subdirectory(data_provider)
  add_subdirectory(logcollector)
  add_subdirectory(os_execd)
  add_subdirectory(rootcheck)
  add_subdirectory(shared_modules/agent_metadata)
  add_subdirectory(shared_modules/dbsync)
  add_subdirectory(shared_modules/sync_protocol)
  add_subdirectory(syscheckd)
  # Windows agent executables and resources
  if("${TARGET}" STREQUAL "winagent")
    add_subdirectory(win32)
  endif()
endif()

# Server-only modules
if(NOT IS_AGENT)
  add_subdirectory(engine)
  add_subdirectory(os_auth)
  # Before remoted: remoted_module links ca_bundle, and registering it here (out of the list's
  # alphabetical order, like uds_http_server above) keeps the dependency readable. CMake itself
  # does not need the order -- it resolves link targets by name at generate time.
  add_subdirectory(shared_modules/ca_bundle)
  add_subdirectory(remoted)
  add_subdirectory(shared_modules/content_manager)
  add_subdirectory(shared_modules/indexer_client)
  add_subdirectory(shared_modules/keystore)
  add_subdirectory(shared_modules/manager_certs)
  add_subdirectory(shared_modules/manager_config)
  add_subdirectory(shared_modules/metrics)
  add_subdirectory(util)
  add_subdirectory(wazuh_db)
endif()

# Create flatbuffers alias if the real target wasn't created by subdirectories
if(NOT TARGET flatbuffers)
  add_library(flatbuffers ALIAS ext_flatbuffers)
endif()
