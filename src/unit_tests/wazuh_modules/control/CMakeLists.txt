# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

#include wrappers
include(${SRC_FOLDER}/unit_tests/wrappers/wazuh/shared/shared.cmake)
list(APPEND shared_libs "../../wrappers/wazuh/wazuh_modules/wm_control_wrappers.c")

# Tests list and flags
list(APPEND tests_names "test_wm_control")
# read models the helper status pipe; close also isolates the fake control socket
# descriptors used by the peer authorization tests. wm_control_execute_action is
# wrapped to expose __real_wm_control_execute_action; calls from wm_control_dispatch
# stay inside the same translation unit and therefore exercise the real function.
# open models the systemd request file, stat the helper's set-user-ID bit, prctl NoNewPrivileges,
# and popen/pclose the systemctl query on the request's path unit.
list(APPEND tests_flags "-Wl,--wrap,w_query_agentd -Wl,--wrap,wm_control_check_systemd -Wl,--wrap,wm_control_execute_action \
                         -Wl,--wrap,OS_BindUnixDomainWithPerms -Wl,--wrap,wm_select_interruptible \
                         -Wl,--wrap,accept -Wl,--wrap,getsockopt -Wl,--wrap,getuid -Wl,--wrap,OS_RecvUnix -Wl,--wrap,OS_SetRecvTimeout -Wl,--wrap,OS_SendUnix \
                         -Wl,--wrap,fork -Wl,--wrap,pipe -Wl,--wrap,poll -Wl,--wrap,read -Wl,--wrap,open -Wl,--wrap,close -Wl,--wrap,stat \
                         -Wl,--wrap,waitpid -Wl,--wrap,kill -Wl,--wrap,CreateThread \
                         -Wl,--wrap,getpid -Wl,--wrap,access -Wl,--wrap,fopen -Wl,--wrap,fgets -Wl,--wrap,fclose \
                         -Wl,--wrap,fflush -Wl,--wrap,fgetpos -Wl,--wrap,fread -Wl,--wrap,fseek -Wl,--wrap,fwrite \
                         -Wl,--wrap,remove -Wl,--wrap,fgetc -Wl,--wrap,popen -Wl,--wrap,pclose -Wl,--wrap,prctl ${DEBUG_OP_WRAPPERS}")
list(APPEND use_shared_libs 1)

# The agent build has none of the manager paths above: it tests the configuration check run before a
# systemctl restart. fork and wm_exec are wrapped, so no process starts; access, fopen, fgets and fclose
# are wrapped to drive the systemd check, which execute_action calls inside its own file; the stdio and
# unistd wrapper files call __real_* for the rest of their family, so those are wrapped too.
if(${TARGET} STREQUAL "agent")
  set(tests_names "test_wm_control_agent")
  set(tests_flags "-Wl,--wrap,fork -Wl,--wrap,wm_exec -Wl,--wrap,access -Wl,--wrap,getpid \
                   -Wl,--wrap,fopen -Wl,--wrap,fgets -Wl,--wrap,fclose -Wl,--wrap,fflush -Wl,--wrap,fgetpos \
                   -Wl,--wrap,fread -Wl,--wrap,fseek -Wl,--wrap,fwrite -Wl,--wrap,remove -Wl,--wrap,fgetc \
                   -Wl,--wrap,popen ${DEBUG_OP_WRAPPERS}")
endif()


# Generate wazuh modules library
file(GLOB_RECURSE control ../../../build/wazuh_modules/CMakeFiles/wazuh_modulesd_lib.dir/src/*.c.o)
list(REMOVE_ITEM control ../../../build/wazuh_modules/CMakeFiles/wazuh_modulesd_lib.dir/src/main.c.o)

add_library(CONTROL_O STATIC ${control})

set_source_files_properties(
  ${control}
  PROPERTIES
  EXTERNAL_OBJECT true
  GENERATED true
  )

set_target_properties(
  CONTROL_O
  PROPERTIES
  LINKER_LANGUAGE C
  )

target_link_libraries(CONTROL_O ${WAZUHLIB} ${WAZUHEXT} -lpthread)


# Compiling tests
list(LENGTH tests_names count)
math(EXPR count "${count} - 1")
foreach(counter RANGE ${count})
    list(GET tests_names ${counter} test_name)
    list(GET tests_flags ${counter} test_flags)
    list(GET use_shared_libs ${counter} use_libs)

    if(use_libs EQUAL "1")
      add_executable(${test_name} ${test_name}.c ${shared_libs})
    else ()
      add_executable(${test_name} ${test_name}.c)
    endif()

    if(${TARGET} STREQUAL "manager")
        target_link_libraries(
            ${test_name}
            -Wl,--start-group
            ${WAZUHLIB}
            ${WAZUHEXT}
            CONTROL_O
            # libconfig's w_mconf_*() (etc/wazuh-manager.conf) wraps the C++ manager_config library.
            -lmanager_config
            ${SRC_FOLDER}/external/pugixml/build/libpugixml.a
            -Wl,--end-group
            -lstdc++
            -lm
            -lcmocka
            -ldl
            -fprofile-arcs
            -ftest-coverage
        )
    else()
        target_link_libraries(
            ${test_name}
            -Wl,--start-group
            ${WAZUHLIB}
            ${WAZUHEXT}
            CONTROL_O
            -Wl,--end-group
            -lcmocka
            -ldl
            -fprofile-arcs
            -ftest-coverage
        )
    endif()


    if(NOT test_flags STREQUAL " ")
        separate_arguments(test_flags)
        target_link_libraries(
            ${test_name}
            ${test_flags}
        )
    endif()
    add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()
