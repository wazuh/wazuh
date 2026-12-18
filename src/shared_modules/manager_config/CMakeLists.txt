# SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
cmake_minimum_required(VERSION 3.12.4)

project(manager_config)

# Manager-only module: loads /etc/wazuh-manager/wazuh-manager.yml (or the previous version's strict-XML text),
# validates it against the embedded JSON Schema (draft-04), fills defaults, applies cross-field semantics and
# exposes the effective document as JSON to C (manager_config_c.h) and C++ (manager_config.hpp) consumers.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fPIC")

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

if(NOT DEFINED WAZUH_MAIN_PROJECT)
  get_filename_component(SRC_FOLDER ${CMAKE_SOURCE_DIR}/../../ ABSOLUTE)
endif()

# Embed the schema at build time: the daemons never depend on an editable file.
set(MANAGER_CONFIG_SCHEMA_FILE ${CMAKE_CURRENT_SOURCE_DIR}/schema/wazuh-manager.schema.json)
file(READ ${MANAGER_CONFIG_SCHEMA_FILE} MANAGER_CONFIG_SCHEMA_TEXT)
string(FIND "${MANAGER_CONFIG_SCHEMA_TEXT}" ")MCFGSCHEMA\"" _delimiter_clash)
if(NOT _delimiter_clash EQUAL -1)
  message(FATAL_ERROR "manager_config: the schema contains the raw-string delimiter")
endif()
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/src/embeddedSchema.hpp.in
               ${CMAKE_CURRENT_BINARY_DIR}/generated/embeddedSchema.hpp @ONLY)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${MANAGER_CONFIG_SCHEMA_FILE})

add_library(manager_config STATIC
  src/manager_config.cpp
  src/manager_config_c.cpp
  src/xmlToJson.cpp
  src/yamlToJson.cpp
  src/jsonToYaml.cpp
  src/schemaValidate.cpp
  src/defaults.cpp
  src/semantics.cpp)

target_include_directories(manager_config
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
          ${CMAKE_CURRENT_BINARY_DIR}/generated
          ${SRC_FOLDER}/shared_modules/utils # managerConfDir.hpp
          ${SRC_FOLDER}/external/pugixml/src
          ${SRC_FOLDER}/external/libyaml/include)

# pugixml: imported target from src/external (server only, like this module); libyaml: imported static archive
# without include directories of its own (hence the include path above); rapidjson: header-only INTERFACE target.
target_link_libraries(manager_config PRIVATE ext_pugixml ext_libyaml ext_rapidjson)

# bin/wazuh-manager-conf: validate / get / dump over the effective document (installed by InstallLocal()).
# Built in every mode (also UNIT_TEST) so the CLI end-to-end test can run from the test tree.
add_executable(wazuh-manager-conf cli/manager-conf.cpp)
target_include_directories(wazuh-manager-conf PRIVATE ${SRC_FOLDER}/shared_modules/utils) # managerConfDir.hpp
target_link_libraries(wazuh-manager-conf PRIVATE manager_config ext_rapidjson)
if(DEFINED VERSION_FILE)
  target_compile_definitions(wazuh-manager-conf PRIVATE WAZUH_MANAGER_CONF_VERSION="${VERSION_FILE}")
endif()
set_target_properties(wazuh-manager-conf PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${SRC_FOLDER}/build/bin)
# The CLI runs during package postinst on hosts whose system libstdc++ may be older than the
# toolchain's: resolve the bundled lib/ first, exactly like the daemons (src/cmake/WazuhRpath.cmake).
wazuh_set_runtime_rpath(wazuh-manager-conf)

if(UNIT_TEST)
  enable_testing()
  add_coverage_libraries(manager_config)
  add_subdirectory(tests)
endif()
