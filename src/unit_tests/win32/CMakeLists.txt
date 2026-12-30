# Needed by test_win_utils.c/test_win_agent.c's #include "os_win.h", and by
# test_win32ui_common.c's #include "os_win32ui.h" -- these directories are
# otherwise absent from the standalone unit_tests project's include path
# (unlike the main build's src/CMakeLists.txt, which adds ui/ only to the
# win32_ui target via target_include_directories).
include_directories(${SRC_FOLDER}/win32)
include_directories(${SRC_FOLDER}/win32/ui)

# Generate win32 library
# win32_ui's sources are declared as ui/os_win32ui.c and ui/common.c
# (src/win32/CMakeLists.txt), so CMake mirrors that relative path under the
# build dir: the objects land in win32_ui.dir/ui/*.obj, not win32_ui.dir/*.obj.
file(GLOB win32_files
    ${SRC_FOLDER}/build/win32/CMakeFiles/win32_common.dir/*.obj
    ${SRC_FOLDER}/build/win32/CMakeFiles/win32_ui.dir/ui/*.obj)

add_library(WIN32 STATIC ${win32_files})

set_source_files_properties(
    ${win32_files}
    PROPERTIES
    EXTERNAL_OBJECT true
    GENERATED true
)

set_target_properties(
    WIN32
    PROPERTIES
    LINKER_LANGUAGE C
)

target_link_libraries(WIN32 ${WAZUHLIB} ${WAZUHEXT} -lpthread)
link_directories(${SRC_FOLDER}/build/bin)

#include wrappers
include(${SRC_FOLDER}/unit_tests/wrappers/wazuh/shared/shared.cmake)

# Generate win32 tests
list(APPEND win32_names "test_win_utils")
list(APPEND win32_flags "-Wl,--wrap,cJSON_GetObjectItem -Wl,--wrap,cJSON_GetArraySize \
                        -Wl,--wrap,cJSON_GetArrayItem -Wl,--wrap,cJSON_GetStringValue -Wl,--wrap,time \
                        -Wl,--wrap,fim_sync_push_msg -Wl,--wrap,fim_run_integrity -Wl,--wrap,fim_db_remove_path \
                        -Wl,--wrap=syscom_dispatch -Wl,--wrap=Start_win32_Syscheck \ -Wl,--wrap=is_fim_shutdown \
                        -Wl,--wrap=_imp__dbsync_initialize -Wl,--wrap=fim_db_teardown \
                        -Wl,--wrap,fim_db_get_path -Wl,--wrap,fim_db_transaction_start -Wl,--wrap,fim_db_transaction_deleted_rows \
                        -Wl,--wrap,fim_db_transaction_sync_row -Wl,--wrap,fim_db_file_update -Wl,--wrap,fim_db_file_pattern_search \
                        -Wl,--wrap,fim_db_init -Wl,--wrap,w_query_agentd \
                        -Wl,--wrap,w_https_client_submit_event -Wl,--wrap,startup_gate_wait_for_ready \
                        -Wl,--wrap,wm_config -Wl,--wrap,wm_check \
                        -Wl,--wrap,File_DateofChange -Wl,--wrap,ClientConf -Wl,--wrap,w_agent_validate_manager_address \
                        -Wl,--wrap,Validate_IPv6_Link_Local_Interface -Wl,--wrap,w_agent_validate_ssl_ca \
                        -Wl,--wrap,w_agent_validate_ssl_client_pair \
                        -Wl,--wrap,ExecdConfig -Wl,--wrap,w_msg_hash_queues_init -Wl,--wrap,LogCollectorConfig \
                        -Wl,--wrap,OS_ReadXML -Wl,--wrap,OS_ClearXML -Wl,--wrap,w_get_attr_val_by_name \
                        -Wl,--wrap,_plain_merror \
                        ${DEBUG_OP_WRAPPERS}")

list(APPEND win32_names "test_win_agent")
list(APPEND win32_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                        -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                        -Wl,--wrap=fim_db_teardown -Wl,--wrap,enable_dll_verification -Wl,--wrap,config_file_parses \
                        -Wl,--wrap,local_config_readers_accept -Wl,--wrap,os_stop_service -Wl,--wrap,_plain_merror ${DEBUG_OP_WRAPPERS}")

list(APPEND win32_names "test_win32ui_common")
list(APPEND win32_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                        -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                        -Wl,--wrap=fim_db_teardown ${DEBUG_OP_WRAPPERS}")

list(APPEND win32_names "test_win32ui_enroll")
list(APPEND win32_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                        -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                        -Wl,--wrap=fim_db_teardown ${DEBUG_OP_WRAPPERS}")

list(LENGTH win32_names count)
math(EXPR count "${count} - 1")
foreach(counter RANGE ${count})
    list(GET win32_names ${counter} win32_test_name)
    list(GET win32_flags ${counter} win32_test_flags)

    add_executable(${win32_test_name} ${win32_test_name}.c)

    target_link_libraries(
        ${win32_test_name}
        ${WAZUHLIB}
        ${WAZUHEXT}
        WIN32
        ${TEST_DEPS}
        fimdb
    )

    if(NOT win32_test_flags STREQUAL " ")
        target_link_libraries(
            ${win32_test_name}
            ${win32_test_flags}
        )
    endif()
    add_test(NAME ${win32_test_name} COMMAND ${win32_test_name})
endforeach()

# The installer custom actions are a standalone DLL: their sources are built into the test.
add_executable(test_installer_conf test_installer_conf.c ${SRC_FOLDER}/win32/installer/installer_conf.c)
target_include_directories(test_installer_conf PRIVATE ${SRC_FOLDER}/external/libpcre2/include)
target_link_libraries(test_installer_conf ${SRC_FOLDER}/external/libpcre2/.libs/libpcre2-8.a ${TEST_DEPS})
add_test(NAME test_installer_conf COMMAND test_installer_conf)
