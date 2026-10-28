# Collect syscheckd object files from CMake build
if(${TARGET} STREQUAL "winagent")
  file(GLOB sysfiles
       ${SRC_FOLDER}/build/syscheckd/CMakeFiles/syscheckd_lib.dir/src/*.obj
       ${SRC_FOLDER}/build/syscheckd/CMakeFiles/syscheckd_lib.dir/src/*/*.obj
       ${SRC_FOLDER}/build/syscheckd/CMakeFiles/syscheckd_lib.dir/src/*/*/*.obj)
  list(REMOVE_ITEM sysfiles ${SRC_FOLDER}/build/syscheckd/CMakeFiles/syscheckd_lib.dir/src/main.c.obj)
else()
  file(GLOB sysfiles
       ${SRC_FOLDER}/build/syscheckd/CMakeFiles/syscheckd_lib.dir/src/*.o
       ${SRC_FOLDER}/build/syscheckd/CMakeFiles/syscheckd_lib.dir/src/*/*.o
       ${SRC_FOLDER}/build/syscheckd/CMakeFiles/syscheckd_lib.dir/src/*/*/*.o)
  list(REMOVE_ITEM sysfiles ${SRC_FOLDER}/build/syscheckd/CMakeFiles/syscheckd_lib.dir/src/main.c.o)
endif()

# Link against required libraries
link_directories(${SRC_FOLDER}/build/lib)
if(${TARGET} STREQUAL "winagent")
  # On Windows, link to .dll.a import libraries
  set(FIMDB_LIB ${SRC_FOLDER}/build/lib/libfimdb.dll.a)
  set(AGENT_SYNC_PROTOCOL_LIB ${SRC_FOLDER}/build/lib/libagent_sync_protocol.dll.a)
  set(DBSYNC_LIB ${SRC_FOLDER}/build/lib/libdbsync.dll.a)
  set(SCHEMA_VALIDATOR_LIB ${SRC_FOLDER}/build/lib/libschema_validator.dll.a)
else()
  find_library(FIMDB_LIB NAMES fimdb HINTS ${SRC_FOLDER}/build/lib REQUIRED)
  find_library(AGENT_SYNC_PROTOCOL_LIB NAMES agent_sync_protocol HINTS ${SRC_FOLDER}/build/lib REQUIRED)
  find_library(DBSYNC_LIB NAMES dbsync HINTS ${SRC_FOLDER}/build/lib REQUIRED)
  find_library(SCHEMA_VALIDATOR_LIB NAMES schema_validator HINTS ${SRC_FOLDER}/build/lib REQUIRED)
endif()

# Link against the rootcheck static library built by CMake
find_library(ROOTCHECK_LIB NAMES rootcheck HINTS ${SRC_FOLDER}/build/lib REQUIRED)

add_library(SYSCHECK_O STATIC ${sysfiles})

set_source_files_properties(
  ${sysfiles}
  PROPERTIES
  EXTERNAL_OBJECT true
  GENERATED true
  )

set_target_properties(
  SYSCHECK_O
  PROPERTIES
  LINKER_LANGUAGE C
  )

if(${TARGET} STREQUAL "winagent")
  target_link_libraries(SYSCHECK_O ${FIMDB_LIB} ${AGENT_SYNC_PROTOCOL_LIB} ${DBSYNC_LIB} ${SCHEMA_VALIDATOR_LIB} ${ROOTCHECK_LIB} ${WAZUHLIB} ${WAZUHEXT} -lpthread)
else()
  target_link_libraries(SYSCHECK_O ${FIMDB_LIB} ${AGENT_SYNC_PROTOCOL_LIB} ${DBSYNC_LIB} ${SCHEMA_VALIDATOR_LIB} ${ROOTCHECK_LIB} ${WAZUHLIB} ${WAZUHEXT} -lpthread -ldl)
endif()

if(${TARGET} STREQUAL "winagent")
    link_directories(${SRC_FOLDER}/build/bin)
endif(${TARGET} STREQUAL "winagent")

# Add fim_tools library to compilation
include_directories(${SRC_FOLDER}/syscheckd/include)
include_directories(${SRC_FOLDER}/syscheckd/src)
include_directories(${SRC_FOLDER}/unit_tests)
include_directories(${SRC_FOLDER}/unit_tests/syscheckd)
include_directories(${SRC_FOLDER}/config)

# Link directories for sync_protocol and dbsync libraries
link_directories(${SRC_FOLDER}/shared_modules/sync_protocol/build/lib)
link_directories(${SRC_FOLDER}/shared_modules/dbsync/build/lib)

add_library(fim_shared STATIC expect_run_check.c
                              expect_fim_diff_changes.c
                              utils.c)

set_target_properties(fim_shared PROPERTIES LINKER_LANGUAGE C )


#include wrappers
include(${SRC_FOLDER}/unit_tests/wrappers/wazuh/shared/shared.cmake)

# Generate syscheckd-event library
if(${TARGET} STREQUAL "winagent")
  file(GLOB syscheck_event_files ${SRC_FOLDER}/build/syscheckd/CMakeFiles/wazuh-syscheckd-event.dir/src/*.obj
                                 ${SRC_FOLDER}/build/syscheckd/CMakeFiles/wazuh-syscheckd-event.dir/src/*/*.obj)
  list(REMOVE_ITEM syscheck_event_files ${SRC_FOLDER}/build/syscheckd/CMakeFiles/wazuh-syscheckd-event.dir/src/main.c.obj)
  add_library(SYSCHECK_EVENT_O STATIC ${syscheck_event_files})

  set_source_files_properties(
    ${syscheck_event_files}
    PROPERTIES
    EXTERNAL_OBJECT true
    GENERATED true
    )

  set_target_properties(
    SYSCHECK_EVENT_O
    PROPERTIES
    LINKER_LANGUAGE C
    )

  target_link_libraries(SYSCHECK_EVENT_O ${FIMDB_LIB} ${AGENT_SYNC_PROTOCOL_LIB} ${DBSYNC_LIB} ${SCHEMA_VALIDATOR_LIB} ${ROOTCHECK_LIB} ${WAZUHLIB} ${WAZUHEXT} -lpthread)

  add_subdirectory(registry)
endif()

add_subdirectory(whodata)

# Generate Syscheckd tests
# syscom.c tests
list(APPEND syscheckd_tests_names "syscom")
set(FIM_SYSCOM_BASE_FLAGS "-Wl,--wrap,getSyscheckConfig -Wl,--wrap,getRootcheckConfig -Wl,--wrap,getSyscheckInternalOptions \
                           -Wl,--wrap,getpid -Wl,--wrap,fim_sync_push_msg -Wl,--wrap,fim_db_init -Wl,--wrap,fim_db_transaction_sync_row \
                           -Wl,--wrap,fim_db_file_pattern_search -Wl,--wrap,fim_db_transaction_deleted_rows \
                           -Wl,--wrap,fim_db_get_count_file_entry -Wl,--wrap,fim_db_get_count_file_inode -Wl,--wrap,fim_db_file_inode_search \
                           -Wl,--wrap,fim_db_file_update -Wl,--wrap,fim_db_get_path -Wl,--wrap,fim_db_transaction_start \
                           -Wl,--wrap,fim_db_get_max_version_file -Wl,--wrap,fim_db_set_version_file \
                           -Wl,--wrap,fim_db_close_and_delete_database -Wl,--wrap,fim_db_clean_file_table -Wl,--wrap,fim_db_file_delete \
                           -Wl,--wrap,asp_create -Wl,--wrap,asp_sync_module -Wl,--wrap,asp_parse_response_buffer -Wl,--wrap,asp_persist_diff \
                           -Wl,--wrap,asp_notify_data_clean -Wl,--wrap,asp_notify_data_clean_result -Wl,--wrap,asp_delete_database \
                           -Wl,--wrap,fim_recovery_check_if_full_sync_required -Wl,--wrap,fim_recovery_persist_table_and_resync \
                           -Wl,--wrap,fim_recovery_integrity_interval_has_elapsed -Wl,--wrap,fim_recovery_run_integrity_checks \
                           -Wl,--wrap,schema_validator_is_initialized -Wl,--wrap,schema_validator_initialize -Wl,--wrap,schema_validator_validate \
                           -Wl,--wrap,w_query_agentd ${DEBUG_OP_WRAPPERS}")

if(${TARGET} STREQUAL "winagent")
  list(APPEND syscheckd_tests_flags "${FIM_SYSCOM_BASE_FLAGS} -Wl,--wrap=Start_win32_Syscheck -Wl,--wrap=fim_db_init -Wl,--wrap,fim_sync_push_msg \
                                     -Wl,--wrap=fim_db_get_count_registry_data -Wl,--wrap=fim_db_get_count_registry_key \
                                     -Wl,--wrap=fim_run_integrity -Wl,--wrap=fim_db_remove_path -Wl,--wrap,fim_db_get_path \
                                     -Wl,--wrap=fim_db_file_pattern_search -Wl,--wrap=fim_db_transaction_start \
                                     -Wl,--wrap=fim_db_get_count_file_entry -Wl,--wrap=fim_db_transaction_deleted_rows \
                                     -Wl,--wrap,fim_db_get_max_version_file -Wl,--wrap,fim_db_set_version_file \
                                     -Wl,--wrap=fim_db_file_update -Wl,--wrap=fim_db_transaction_sync_row -Wl,--wrap=is_fim_shutdown \
                                     -Wl,--wrap=_imp__dbsync_initialize -Wl,--wrap=fim_db_teardown")
else()
  list(APPEND syscheckd_tests_flags "${FIM_SYSCOM_BASE_FLAGS}")
endif()

# fim_diff_changes.c tests
set(FIM_DIFF_CHANGES_BASE_FLAGS "-Wl,--wrap,lstat -Wl,--wrap,stat \
                                 -Wl,--wrap,fopen -Wl,--wrap,fread -Wl,--wrap,fclose -Wl,--wrap,fwrite -Wl,--wrap,wfopen \
                                 -Wl,--wrap,w_compress_gzfile -Wl,--wrap,IsDir -Wl,--wrap,mkdir_ex -Wl,--wrap,mkdir -Wl,--wrap,fflush \
                                 -Wl,--wrap,w_uncompress_gzfile -Wl,--wrap,OS_MD5_File -Wl,--wrap,File_DateofChange \
                                 -Wl,--wrap,rename -Wl,--wrap=fim_diff_exec -Wl,--wrap,fseek -Wl,--wrap,remove,--wrap=fprintf \
                                 -Wl,--wrap=fgets -Wl,--wrap,atexit -Wl,--wrap,getpid,--wrap=_mdebug2,--wrap=rmdir_ex,--wrap=rename_ex \
                                 -Wl,--wrap=DirSize,--wrap=remove_empty_folders,--wrap=abspath,--wrap=getpid \
                                 -Wl,--wrap,fgetpos -Wl,--wrap=fgetc -Wl,--wrap=pthread_rwlock_wrlock -Wl,--wrap=pthread_mutex_lock \
                                 -Wl,--wrap=pthread_mutex_unlock -Wl,--wrap=pthread_rwlock_unlock -Wl,--wrap=pthread_rwlock_rdlock \
                                 -Wl,--wrap=fim_db_file_pattern_search,--wrap=fim_db_remove_path -Wl,--wrap,fim_db_get_path \
                                 -Wl,--wrap=fim_db_file_update,--wrap=fim_db_file_inode_search -Wl,--wrap,fim_db_get_count_file_inode \
                                 -Wl,--wrap=fim_db_get_count_file_entry -Wl,--wrap=fim_db_init -Wl,--wrap=fim_run_integrity \
                                 -Wl,--wrap,fim_db_get_max_version_file -Wl,--wrap,fim_db_set_version_file \
                                 -Wl,--wrap=fim_db_transaction_start -Wl,--wrap=fim_db_transaction_sync_row \
                                 -Wl,--wrap=fim_db_transaction_deleted_rows -Wl,--wrap,fim_db_close_and_delete_database -Wl,--wrap,fim_db_clean_file_table -Wl,--wrap,fim_db_file_delete -Wl,--wrap,popen \
                                 -Wl,--wrap,asp_create -Wl,--wrap,asp_sync_module -Wl,--wrap,asp_parse_response_buffer -Wl,--wrap,asp_persist_diff \
                                 -Wl,--wrap,asp_notify_data_clean -Wl,--wrap,asp_notify_data_clean_result -Wl,--wrap,asp_delete_database \
                                 -Wl,--wrap,fim_recovery_check_if_full_sync_required -Wl,--wrap,fim_recovery_persist_table_and_resync \
                                 -Wl,--wrap,fim_recovery_integrity_interval_has_elapsed -Wl,--wrap,fim_recovery_run_integrity_checks \
                                 -Wl,--wrap,schema_validator_is_initialized -Wl,--wrap,schema_validator_initialize -Wl,--wrap,schema_validator_validate \
                                 -Wl,--wrap,w_query_agentd ${DEBUG_OP_WRAPPERS}")

list(APPEND syscheckd_tests_names "fim_diff_changes")
if(${TARGET} STREQUAL "winagent")
  list(APPEND syscheckd_tests_flags "${FIM_DIFF_CHANGES_BASE_FLAGS} -Wl,--wrap=FileSizeWin -Wl,--wrap,fim_sync_push_msg \
                                     -Wl,--wrap=fim_db_get_count_registry_data -Wl,--wrap=fim_db_get_count_registry_key -Wl,--wrap=syscom_dispatch \
                                     -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                     -Wl,--wrap=fim_db_teardown -Wl,--wrap=utf8_GetShortPathName")
else()
  list(APPEND syscheckd_tests_flags "${FIM_DIFF_CHANGES_BASE_FLAGS} -Wl,--wrap=unlink -Wl,--wrap=FileSize -Wl,--wrap=realpath")
endif()

# fim_diff_exec.c tests (they run real child processes; Windows relies on fc.exe, which wine does not implement)
if(NOT ${TARGET} STREQUAL "winagent")
  list(APPEND syscheckd_tests_names "fim_diff_exec")
  list(APPEND syscheckd_tests_flags "${DEBUG_OP_WRAPPERS}")
endif()

# run_realtime.c tests
set(RUN_REALTIME_BASE_FLAGS "-Wl,--wrap,inotify_init -Wl,--wrap,inotify_add_watch -Wl,--wrap,fim_db_get_path -Wl,--wrap,fim_db_file_pattern_search \
                             -Wl,--wrap,read -Wl,--wrap,rbtree_insert -Wl,--wrap,fim_db_init -Wl,--wrap,fim_db_file_update \
                             -Wl,--wrap,W_Vector_insert_unique -Wl,--wrap,send_log_msg  -Wl,--wrap,fim_db_remove_path \
                             -Wl,--wrap,rbtree_keys -Wl,--wrap,fim_realtime_event -Wl,--wrap=pthread_mutex_lock -Wl,--wrap,wfopen \
                             -Wl,--wrap=pthread_mutex_unlock -Wl,--wrap=getpid -Wl,--wrap=atexit -Wl,--wrap=os_random \
                             -Wl,--wrap,inotify_rm_watch -Wl,--wrap,pthread_rwlock_wrlock -Wl,--wrap,pthread_rwlock_unlock \
                             -Wl,--wrap,fim_db_file_inode_search -Wl,--wrap,fim_db_get_count_file_inode -Wl,--wrap,fim_db_get_count_file_entry \
                             -Wl,--wrap,pthread_rwlock_rdlock -Wl,--wrap=fim_run_integrity -Wl,--wrap=fim_db_transaction_start \
                             -Wl,--wrap=fim_db_transaction_sync_row -Wl,--wrap=fim_db_transaction_deleted_rows \
                             -Wl,--wrap,fim_db_get_max_version_file -Wl,--wrap,fim_db_set_version_file \
                             -Wl,--wrap,fim_db_close_and_delete_database -Wl,--wrap,fim_db_clean_file_table -Wl,--wrap,fim_db_file_delete \
                             -Wl,--wrap,asp_create -Wl,--wrap,asp_sync_module -Wl,--wrap,asp_parse_response_buffer -Wl,--wrap,asp_persist_diff \
                             -Wl,--wrap,asp_notify_data_clean -Wl,--wrap,asp_notify_data_clean_result -Wl,--wrap,asp_delete_database \
                             -Wl,--wrap,fim_recovery_check_if_full_sync_required -Wl,--wrap,fim_recovery_persist_table_and_resync \
                             -Wl,--wrap,fim_recovery_integrity_interval_has_elapsed -Wl,--wrap,fim_recovery_run_integrity_checks \
                             -Wl,--wrap,schema_validator_is_initialized -Wl,--wrap,schema_validator_initialize -Wl,--wrap,schema_validator_validate \
                             -Wl,--wrap,w_query_agentd ${HASH_OP_WRAPPERS} ${DEBUG_OP_WRAPPERS}")

list(APPEND syscheckd_tests_names "run_realtime")
if(${TARGET} STREQUAL "winagent")
  list(APPEND syscheckd_tests_flags "${RUN_REALTIME_BASE_FLAGS} -Wl,--wrap=fim_configuration_directory -Wl,--wrap,fim_sync_push_msg \
                                     -Wl,--wrap=fim_db_get_count_registry_data -Wl,--wrap=fim_db_get_count_registry_key -Wl,--wrap=syscom_dispatch \
                                     -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                     -Wl,--wrap=fim_db_teardown -Wl,--wrap=QueryDosDeviceA")

  # Create event channel tests for run_realtime
  list(APPEND syscheckd_event_tests_names "test_run_realtime_event")
  list(APPEND syscheckd_event_tests_flags "${RUN_REALTIME_BASE_FLAGS} -Wl,--wrap=whodata_audit_start -Wl,--wrap=win_strerror \
                                           -Wl,--wrap=check_path_type,--wrap=set_winsacl,--wrap=w_directory_exists \
                                           -Wl,--wrap,fim_sync_push_msg -Wl,--wrap=fim_db_get_count_registry_data \
                                           -Wl,--wrap=fim_db_get_count_registry_key -Wl,--wrap=syscom_dispatch
                                           -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                           -Wl,--wrap=fim_db_teardown \
                                           -Wl,--wrap=utf8_CreateFile -Wl,--wrap=QueryDosDeviceA")
else()
  list(APPEND syscheckd_tests_flags "${RUN_REALTIME_BASE_FLAGS}")
endif()

# syscheck_config.c tests
set(SYSCHECK_CONFIG_BASE_FLAGS "-Wl,--wrap,pthread_rwlock_rdlock -Wl,--wrap,pthread_rwlock_unlock \
                                -Wl,--wrap,pthread_mutex_lock -Wl,--wrap,pthread_rwlock_wrlock \
                                -Wl,--wrap,pthread_mutex_unlock -Wl,--wrap,fim_db_init \
                                -Wl,--wrap=fim_db_file_pattern_search,--wrap=fim_db_remove_path -Wl,--wrap,fim_db_get_path \
                                -Wl,--wrap=fim_db_file_update,--wrap=fim_db_file_inode_search -Wl,--wrap,fim_db_get_count_file_inode \
                                -Wl,--wrap=fim_db_get_count_file_entry -Wl,--wrap=fim_run_integrity -Wl,--wrap=fim_db_transaction_start \
                                -Wl,--wrap=fim_db_transaction_sync_row -Wl,--wrap=fim_db_transaction_deleted_rows \
                                -Wl,--wrap,fim_db_get_max_version_file -Wl,--wrap,fim_db_set_version_file \
                                -Wl,--wrap,fim_db_close_and_delete_database -Wl,--wrap,fim_db_clean_file_table -Wl,--wrap,fim_db_file_delete \
                                -Wl,--wrap,asp_create -Wl,--wrap,asp_sync_module -Wl,--wrap,asp_parse_response_buffer -Wl,--wrap,asp_persist_diff \
                                -Wl,--wrap,asp_notify_data_clean -Wl,--wrap,asp_notify_data_clean_result -Wl,--wrap,asp_delete_database \
                                -Wl,--wrap,fim_recovery_check_if_full_sync_required -Wl,--wrap,fim_recovery_persist_table_and_resync \
                                -Wl,--wrap,fim_recovery_integrity_interval_has_elapsed -Wl,--wrap,fim_recovery_run_integrity_checks \
                                -Wl,--wrap,schema_validator_is_initialized -Wl,--wrap,schema_validator_initialize -Wl,--wrap,schema_validator_validate \
                                -Wl,--wrap,w_query_agentd ${DEBUG_OP_WRAPPERS}")

list(APPEND syscheckd_tests_names "config")
if(${TARGET} STREQUAL "agent")
  list(APPEND syscheckd_tests_flags "${SYSCHECK_CONFIG_BASE_FLAGS}")
else()
  if(${TARGET} STREQUAL "winagent")
    list(APPEND syscheckd_tests_flags "${SYSCHECK_CONFIG_BASE_FLAGS} -Wl,--wrap,fim_sync_push_msg \
                                      -Wl,--wrap=fim_db_get_count_registry_data \
                                      -Wl,--wrap=fim_db_get_count_registry_key -Wl,--wrap=syscom_dispatch \
                                      -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                      -Wl,--wrap=fim_db_teardown -Wl,--wrap=QueryDosDeviceA")
  else()
    list(APPEND syscheckd_tests_flags "${SYSCHECK_CONFIG_BASE_FLAGS} -Wl,--wrap,getpid")
  endif()
endif()

# syscheck.c tests
set(SYSCHECK_BASE_FLAGS "-Wl,--wrap,fim_db_init -Wl,--wrap,getDefine_Int -Wl,--wrap,getDefine_Int_default -Wl,--wrap,wfopen \
                         -Wl,--wrap=fim_db_file_pattern_search,--wrap=fim_db_remove_path -Wl,--wrap,fim_db_get_path \
                         -Wl,--wrap=fim_db_file_update,--wrap=fim_db_file_inode_search -Wl,--wrap,fim_db_get_count_file_inode \
                         -Wl,--wrap=fim_db_get_count_file_entry -Wl,--wrap=fim_run_integrity -Wl,--wrap=fim_db_transaction_start \
                         -Wl,--wrap=fim_db_transaction_sync_row -Wl,--wrap=fim_db_transaction_deleted_rows \
                         -Wl,--wrap,fim_db_get_max_version_file -Wl,--wrap,fim_db_set_version_file \
                         -Wl,--wrap,fim_db_close_and_delete_database -Wl,--wrap,fim_db_clean_file_table -Wl,--wrap,fim_db_file_delete \
                         -Wl,--wrap,asp_create -Wl,--wrap,asp_sync_module -Wl,--wrap,asp_parse_response_buffer -Wl,--wrap,asp_persist_diff \
                         -Wl,--wrap,asp_notify_data_clean -Wl,--wrap,asp_notify_data_clean_result -Wl,--wrap,asp_delete_database \
                         -Wl,--wrap,fim_recovery_check_if_full_sync_required -Wl,--wrap,fim_recovery_persist_table_and_resync \
                         -Wl,--wrap,fim_recovery_integrity_interval_has_elapsed -Wl,--wrap,fim_recovery_run_integrity_checks \
                         -Wl,--wrap,schema_validator_is_initialized -Wl,--wrap,schema_validator_initialize -Wl,--wrap,schema_validator_validate \
                         -Wl,--wrap,w_query_agentd -Wl,--wrap,OS_ConnectUnixDomain \
                         ${DEBUG_OP_WRAPPERS}")
list(APPEND syscheckd_tests_names "syscheck")
if(${TARGET} STREQUAL "winagent")
  list(APPEND syscheckd_tests_flags "${SYSCHECK_BASE_FLAGS} \
                                    -Wl,--wrap=Read_Syscheck_Config \
                                    -Wl,--wrap=rootcheck_init \
                                    -Wl,--wrap=start_daemon \
                                    -Wl,--wrap=File_DateofChange \
                                    -Wl,--wrap,getpid,--wrap,realtime_start \
                                    -Wl,--wrap,pthread_rwlock_rdlock -Wl,--wrap,pthread_rwlock_unlock \
                                    -Wl,--wrap,pthread_mutex_lock -Wl,--wrap,pthread_rwlock_wrlock \
                                    -Wl,--wrap,pthread_mutex_unlock -Wl,--wrap,fim_sync_push_msg \
                                    -Wl,--wrap=fim_db_get_count_registry_data \
                                    -Wl,--wrap=fim_db_get_count_registry_key -Wl,--wrap=syscom_dispatch \
                                    -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                    -Wl,--wrap=fim_db_teardown")

else()
  list(APPEND syscheckd_tests_flags "${SYSCHECK_BASE_FLAGS}")
endif()

# run_check.c tests
set(RUN_CHECK_BASE_FLAGS "-Wl,--wrap,sleep -Wl,--wrap,SendMSGPredicated -Wl,--wrap,StartMQ \
                          -Wl,--wrap,realtime_adddir -Wl,--wrap,audit_set_db_consistency -Wl,--wrap,fim_checker \
                          -Wl,--wrap,lstat -Wl,--wrap,fim_db_file_pattern_search \
                          -Wl,--wrap,fim_configuration_directory -Wl,--wrap,inotify_rm_watch -Wl,--wrap,os_random \
                          -Wl,--wrap,stat -Wl,--wrap,getpid -Wl,--wrap,gettime \
                          -Wl,--wrap,remove_audit_rule_syscheck -Wl,--wrap,realtime_process -Wl,--wrap,FOREVER \
                          -Wl,--wrap,select -Wl,--wrap,pthread_mutex_lock -Wl,--wrap,pthread_mutex_unlock \
                          -Wl,--wrap=fim_db_init,--wrap=fim_db_remove_path -Wl,--wrap,fim_db_get_path \
                          -Wl,--wrap=fim_db_file_update,--wrap=fim_db_file_inode_search -Wl,--wrap,fim_db_get_count_file_inode \
                          -Wl,--wrap=fim_db_get_count_file_entry -Wl,--wrap=fim_run_integrity -Wl,--wrap=fim_db_transaction_start \
                          -Wl,--wrap=fim_db_transaction_sync_row -Wl,--wrap=fim_db_transaction_deleted_rows \
                          -Wl,--wrap,fim_db_get_max_version_file -Wl,--wrap,fim_db_set_version_file \
                          -Wl,--wrap,fim_db_close_and_delete_database -Wl,--wrap,fim_db_clean_file_table -Wl,--wrap,fim_db_file_delete \
                          -Wl,--wrap=fim_generate_delete_event -Wl,--wrap=asp_sync_module \
                          -Wl,--wrap,asp_create -Wl,--wrap,asp_sync_module -Wl,--wrap,asp_get_agent_id -Wl,--wrap,asp_parse_response_buffer -Wl,--wrap,asp_persist_diff \
                          -Wl,--wrap,asp_notify_data_clean -Wl,--wrap,asp_notify_data_clean_result -Wl,--wrap,asp_delete_database \
                          -Wl,--wrap,fim_recovery_check_if_full_sync_required -Wl,--wrap,fim_recovery_persist_table_and_resync \
                          -Wl,--wrap,fim_recovery_integrity_interval_has_elapsed -Wl,--wrap,fim_recovery_run_integrity_checks \
                          -Wl,--wrap,fim_db_get_last_sync_time -Wl,--wrap,fim_db_update_last_sync_time_value \
                          -Wl,--wrap,schema_validator_is_initialized -Wl,--wrap,schema_validator_initialize -Wl,--wrap,schema_validator_validate \
                          -Wl,--wrap,w_query_agentd ${DEBUG_OP_WRAPPERS}")

set(RUN_CHECK_BASE_FLAGS_WINAGENT "${RUN_CHECK_BASE_FLAGS}")
string(REPLACE "-Wl,--wrap=fim_run_integrity " "" RUN_CHECK_BASE_FLAGS_WINAGENT "${RUN_CHECK_BASE_FLAGS_WINAGENT}")

list(APPEND syscheckd_tests_names "run_check")
if(${TARGET} STREQUAL "agent")
  list(APPEND syscheckd_tests_flags "${RUN_CHECK_BASE_FLAGS} -Wl,--wrap=sleep -Wl,--wrap,time \
                                     -Wl,--wrap,StartMQPredicated -Wl,--wrap,SendMSG")
elseif(${TARGET} STREQUAL "winagent")
  list(APPEND syscheckd_tests_flags "${RUN_CHECK_BASE_FLAGS_WINAGENT} -Wl,--wrap=realtime_start \
                                     -Wl,--wrap,WaitForSingleObjectEx -Wl,--wrap,pthread_rwlock_rdlock \
                                     -Wl,--wrap,pthread_rwlock_unlock -Wl,--wrap,pthread_rwlock_wrlock \
                                     -Wl,--wrap,fim_sync_push_msg -Wl,--wrap=fim_db_get_count_registry_data \
                                     -Wl,--wrap=fim_db_get_count_registry_key -Wl,--wrap=syscom_dispatch \
                                     -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                     -Wl,--wrap=fim_db_teardown -Wl,--wrap=QueryDosDeviceA")

  # Create event channel tests for run_check
  list(APPEND syscheckd_event_tests_names "test_run_check_event")
  list(APPEND syscheckd_event_tests_flags "${RUN_CHECK_BASE_FLAGS_WINAGENT} -Wl,--wrap=realtime_start,--wrap=run_whodata_scan \
                                                                   -Wl,--wrap=audit_restore -Wl,--wrap=QueryDosDeviceA \
                                                                   -Wl,--wrap,pthread_rwlock_rdlock \
                                                                   -Wl,--wrap,pthread_rwlock_unlock \
                                                                   -Wl,--wrap,pthread_mutex_lock \
                                                                   -Wl,--wrap,pthread_rwlock_wrlock \
                                                                   -Wl,--wrap,pthread_mutex_unlock \
                                                                   -Wl,--wrap,fim_sync_push_msg \
                                                                   -Wl,--wrap=fim_db_get_count_registry_data \
                                                                   -Wl,--wrap=fim_db_get_count_registry_key \
                                                                   -Wl,--wrap=syscom_dispatch \
                                                                   -Wl,--wrap=fim_generate_delete_event \
                                                                   -Wl,--wrap=is_fim_shutdown \
                                                                   -Wl,--wrap=_imp__dbsync_initialize \
                                                                   -Wl,--wrap=fim_db_teardown")
else()
  list(APPEND syscheckd_tests_flags "${RUN_CHECK_BASE_FLAGS} -Wl,--wrap=sleep,--wrap,time \
                                     -Wl,--wrap,StartMQPredicated -Wl,--wrap,SendMSG")
endif()

# syscom.c listener loop, in its own binary so that wrapping close and accept does not reach the
# other syscom tests. The listener does not exist on Windows.
if(NOT ${TARGET} STREQUAL "winagent")
  list(APPEND syscheckd_tests_names "syscom_main")
  list(APPEND syscheckd_tests_flags "-Wl,--wrap,close -Wl,--wrap,accept -Wl,--wrap,select -Wl,--wrap,FOREVER \
                                     -Wl,--wrap,OS_BindUnixDomain -Wl,--wrap,OS_RecvSecureTCP \
                                     -Wl,--wrap,OS_SendSecureTCP ${DEBUG_OP_WRAPPERS}")
endif()

# Compiling tests
list(LENGTH syscheckd_tests_names count)
math(EXPR count "${count} - 1")
foreach(counter RANGE ${count})
    list(GET syscheckd_tests_names ${counter} test_name)
    list(GET syscheckd_tests_flags ${counter} test_flags)

    add_executable(test_${test_name} test_${test_name}.c)
    target_link_libraries(
      test_${test_name}
      SYSCHECK_O
      ${TEST_DEPS}
    )

    if(${TARGET} STREQUAL "winagent")
      target_link_libraries(test_${test_name} fimdb)
    endif(${TARGET} STREQUAL "winagent")

    if(NOT test_flags STREQUAL " ")
        target_link_libraries(
            test_${test_name}
            ${test_flags}
        )
    endif()
    add_test(NAME test_${test_name} COMMAND test_${test_name})
endforeach()

if(${TARGET} STREQUAL "winagent")
  # Compile event channel tests
  list(LENGTH syscheckd_event_tests_names count)
  math(EXPR count "${count} - 1")
  foreach(counter RANGE ${count})
      list(GET syscheckd_event_tests_names ${counter} test_name)
      list(GET syscheckd_event_tests_flags ${counter} test_flags)

      string(REPLACE "_event" ".c" test_file ${test_name})
      add_executable(${test_name} ${test_file})

      target_link_libraries(
        ${test_name}
        SYSCHECK_EVENT_O
        ${TEST_EVENT_DEPS}
        fimdb
      )

      target_compile_definitions(${test_name} PUBLIC WIN_WHODATA)

      if(NOT test_flags STREQUAL " ")
          target_link_libraries(
              ${test_name}
              ${test_flags}
          )
      endif()
      add_test(NAME ${test_name} COMMAND ${test_name})
  endforeach()
endif()

if(NOT ${TARGET} STREQUAL "winagent")
  # test_run_check covers notify_rk
  target_include_directories(test_run_check PRIVATE ${SRC_FOLDER}/rootcheck/include)

  set(CHECK_RC_SYS_FLAGS "-Wl,--wrap,lstat \
                           -Wl,--wrap,notify_rk \
                           -Wl,--wrap,wopendir \
                           -Wl,--wrap,wfopen \
                           -Wl,--wrap,readdir \
                           -Wl,--wrap,closedir \
                           -Wl,--wrap,check_ignore \
                           -Wl,--wrap,skipFS \
                           -Wl,--wrap,IsNFS \
                           ${DEBUG_OP_WRAPPERS}")

  add_executable(test_check_rc_sys test_check_rc_sys.c)
  target_include_directories(test_check_rc_sys PRIVATE ${SRC_FOLDER}/rootcheck/include)
  target_link_libraries(test_check_rc_sys SYSCHECK_O ${TEST_DEPS} "${CHECK_RC_SYS_FLAGS}")
  add_test(NAME test_check_rc_sys COMMAND test_check_rc_sys)

  set(CHECK_RC_IF_FLAGS "-Wl,--wrap,socket \
                          -Wl,--wrap,close \
                          -Wl,--wrap,ioctl \
                          -Wl,--wrap,system \
                          -Wl,--wrap,notify_rk \
                          -Wl,--wrap,_mterror")

  add_executable(test_check_rc_if test_check_rc_if.c)
  target_include_directories(test_check_rc_if PRIVATE ${SRC_FOLDER}/rootcheck/include)
  target_link_libraries(test_check_rc_if SYSCHECK_O ${TEST_DEPS} "${CHECK_RC_IF_FLAGS}")
  add_test(NAME test_check_rc_if COMMAND test_check_rc_if)

  set(CHECK_RC_PORTS_FLAGS "-Wl,--wrap,socket \
                             -Wl,--wrap,bind \
                             -Wl,--wrap,close \
                             -Wl,--wrap,system \
                             -Wl,--wrap,is_program_available \
                             -Wl,--wrap,notify_rk \
                             -Wl,--wrap,_mdebug1 \
                             -Wl,--wrap,_mtdebug1 \
                             -Wl,--wrap,_mtwarn \
                             -Wl,--wrap,_mterror")

  # ss is only considered on Linux
  if(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")
    add_executable(test_check_rc_ports test_check_rc_ports.c)
    target_include_directories(test_check_rc_ports PRIVATE ${SRC_FOLDER}/rootcheck/include)
    target_link_libraries(test_check_rc_ports SYSCHECK_O ${TEST_DEPS} "${CHECK_RC_PORTS_FLAGS}")
    add_test(NAME test_check_rc_ports COMMAND test_check_rc_ports)
  endif()

  set(CHECK_RC_PIDS_FLAGS "-Wl,--wrap,kill \
                           -Wl,--wrap,getsid \
                           -Wl,--wrap,getpgid \
                           -Wl,--wrap,getpid \
                           -Wl,--wrap,syscall \
                           -Wl,--wrap,wopendir \
                           -Wl,--wrap,readdir \
                           -Wl,--wrap,closedir \
                           -Wl,--wrap,w_stat \
                           -Wl,--wrap,waccess \
                           -Wl,--wrap,wfopen \
                           -Wl,--wrap,popen \
                           -Wl,--wrap,pclose \
                           -Wl,--wrap,system \
                           -Wl,--wrap,notify_rk \
                           -Wl,--wrap,getDefine_Int_default \
                           -Wl,--wrap,_mtinfo \
                           -Wl,--wrap,_mtwarn")

  # The scan under test is Linux-only
  if(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")
    add_executable(test_check_rc_pids test_check_rc_pids.c)
    target_include_directories(test_check_rc_pids PRIVATE ${SRC_FOLDER}/rootcheck/include)
    target_link_libraries(test_check_rc_pids SYSCHECK_O ${TEST_DEPS} "${CHECK_RC_PIDS_FLAGS}")
    add_test(NAME test_check_rc_pids COMMAND test_check_rc_pids)
  endif()

  set(COMMON_FLAGS "-Wl,--wrap,wopendir \
                    -Wl,--wrap,closedir \
                    -Wl,--wrap,w_stat \
                    -Wl,--wrap,waccess \
                    -Wl,--wrap,wfopen \
                    -Wl,--wrap,fclose \
                    -Wl,--wrap,OS_Regex \
                    -Wl,--wrap,OS_Match2 \
                    -Wl,--wrap,OSList_GetFirstNode \
                    -Wl,--wrap,OSList_GetNextNode \
                    ${DEBUG_OP_WRAPPERS}")

  add_executable(test_common test_common.c)
  target_include_directories(test_common PRIVATE ${SRC_FOLDER}/rootcheck/include)
  target_link_libraries(test_common SYSCHECK_O ${TEST_DEPS} "${COMMON_FLAGS}")
  add_test(NAME test_common COMMAND test_common)
endif()

# fim_scan.c tests
add_executable(test_fim_scan test_fim_scan.c)

target_compile_options(test_fim_scan PRIVATE "-Wall")

set(CREATE_DB_BASE_FLAGS "-Wl,--wrap,send_syscheck_msg -Wl,--wrap,persist_syscheck_msg \
                          -Wl,--wrap,validate_and_persist_fim_event -Wl,--wrap,cleanup_failed_fim_files \
                          -Wl,--wrap,readdir -Wl,--wrap,opendir -Wl,--wrap,closedir -Wl,--wrap,realtime_adddir \
                          -Wl,--wrap,HasFilesystem -Wl,--wrap,fim_db_get_path \
                          -Wl,--wrap,delete_target_file -Wl,--wrap,OS_MD5_SHA1_SHA256_File \
                          -Wl,--wrap,seechanges_addfile -Wl,--wrap,fim_db_delete_not_scanned \
                          -Wl,--wrap,get_group,--wrap,mdebug2 -Wl,--wrap,wfopen \
                          -Wl,--wrap,send_log_msg -Wl,--wrap,IsDir \
                          -Wl,--wrap,DirSize -Wl,--wrap,seechanges_get_diff_path -Wl,--wrap,stat \
                          -Wl,--wrap,fim_file_diff -Wl,--wrap,fim_diff_process_delete_file \
                          -Wl,--wrap,fim_db_get_count_entries \
                          -Wl,--wrap,fim_db_file_is_scanned -Wl,--wrap,fim_db_data_exists \
                          -Wl,--wrap,fim_db_append_paths_from_inode -Wl,--wrap,pthread_rwlock_wrlock \
                          -Wl,--wrap,pthread_rwlock_unlock -Wl,--wrap,pthread_rwlock_rdlock \
                          -Wl,--wrap,pthread_mutex_lock -Wl,--wrap,pthread_mutex_unlock \
                          -Wl,--wrap,expand_wildcards -Wl,--wrap,fim_add_inotify_watch \
                          -Wl,--wrap,realtime_sanitize_watch_map,--wrap=fim_db_remove_path \
                          -Wl,--wrap=fim_db_file_pattern_search,--wrap=fim_db_init \
                          -Wl,--wrap=fim_db_file_update,--wrap=fim_db_file_inode_search -Wl,--wrap,fim_db_get_count_file_inode \
                          -Wl,--wrap=fim_db_get_count_file_entry -Wl,--wrap=fim_run_integrity -Wl,--wrap=fim_db_transaction_start \
                          -Wl,--wrap=process_pending_sync_updates \
                          -Wl,--wrap=fim_db_transaction_sync_row -Wl,--wrap=fim_db_transaction_deleted_rows \
                          -Wl,--wrap,fim_db_get_max_version_file -Wl,--wrap,fim_db_set_version_file \
                          -Wl,--wrap,fim_db_close_and_delete_database -Wl,--wrap,fim_db_clean_file_table -Wl,--wrap,fim_db_file_delete \
                          -Wl,--wrap,asp_create -Wl,--wrap,asp_sync_module -Wl,--wrap,asp_parse_response_buffer -Wl,--wrap,asp_persist_diff \
                          -Wl,--wrap,asp_notify_data_clean -Wl,--wrap,asp_notify_data_clean_result -Wl,--wrap,asp_delete_database \
                          -Wl,--wrap,fim_recovery_check_if_full_sync_required -Wl,--wrap,fim_recovery_persist_table_and_resync \
                          -Wl,--wrap,fim_recovery_integrity_interval_has_elapsed -Wl,--wrap,fim_recovery_run_integrity_checks \
                          -Wl,--wrap,schema_validator_is_initialized -Wl,--wrap,schema_validator_initialize -Wl,--wrap,schema_validator_validate \
                          -Wl,--wrap,w_query_agentd ${DEBUG_OP_WRAPPERS}")

target_link_libraries(test_fim_scan SYSCHECK_O ${TEST_DEPS} fim_shared)
if(${TARGET} STREQUAL "winagent")
    target_link_libraries(test_fim_scan "${CREATE_DB_BASE_FLAGS} -Wl,--wrap=w_get_file_permissions
                                          -Wl,--wrap,getpid -Wl,--wrap=fim_db_get_count_registry_data \
                                          -Wl,--wrap=fim_db_get_count_registry_key -Wl,--wrap=syscom_dispatch \
                                          -Wl,--wrap=decode_win_acl_json,--wrap=w_get_file_attrs -Wl,--wrap=os_winreg_check \
                                          -Wl,--wrap,get_file_user -Wl,--wrap,fim_registry_scan \
                                          -Wl,--wrap,get_UTC_modification_time -Wl,--wrap,fim_sync_push_msg \
                                          -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                          -Wl,--wrap=fim_db_teardown \
                                          -Wl,--wrap=utf8_stat64 -Wl,--wrap=QueryDosDeviceA -Wl,--wrap=win_strerror \
                                          -Wl,--wrap=w_update_sacl -Wl,--wrap=w_win_path_has_link \
                                          -Wl,--wrap=w_win_dir_id"
                                          fimdb)
else()
    target_link_libraries(test_fim_scan "${CREATE_DB_BASE_FLAGS} -Wl,--wrap=lstat -Wl,--wrap=count_watches \
                                          -Wl,--wrap,get_user -Wl,--wrap,realpath -Wl,--wrap,add_whodata_directory \
                                          -Wl,--wrap,atexit -Wl,--wrap,remove_audit_rule_syscheck \
                                          -Wl,--wrap,IsLink")
endif()

add_test(NAME test_fim_scan COMMAND test_fim_scan)

# fim_sync_limits tests (new sync document limit functionality)
add_executable(test_fim_sync_limits test_fim_sync_limits.c)

target_compile_options(test_fim_sync_limits PRIVATE "-Wall")

set(FIM_SYNC_LIMITS_BASE_FLAGS "-Wl,--wrap,validate_and_persist_fim_event \
                                -Wl,--wrap,build_stateful_event_file \
                                -Wl,--wrap,build_stateful_event_registry_key \
                                -Wl,--wrap,build_stateful_event_registry_value \
                                -Wl,--wrap,fim_db_get_documents_to_promote \
                                -Wl,--wrap,fim_db_get_documents_to_demote \
                                -Wl,--wrap,fim_db_count_synced_docs \
                                -Wl,--wrap,fim_db_set_sync_flag \
                                -Wl,--wrap,fim_configuration_directory \
                                -Wl,--wrap,w_query_agentd ${DEBUG_OP_WRAPPERS}")

target_link_libraries(test_fim_sync_limits SYSCHECK_O ${TEST_DEPS})
if(${TARGET} STREQUAL "winagent")
  target_link_libraries(test_fim_sync_limits "${FIM_SYNC_LIMITS_BASE_FLAGS} -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap,fim_registry_configuration \
                                -Wl,--wrap=fim_db_teardown" fimdb)
else()
  target_link_libraries(test_fim_sync_limits "${FIM_SYNC_LIMITS_BASE_FLAGS}")
endif()

add_test(NAME test_fim_sync_limits COMMAND test_fim_sync_limits)

# recovery.c tests
add_executable(test_recovery test_recovery.c)

target_compile_options(test_recovery PRIVATE "-Wall")

set(RECOVERY_BASE_FLAGS "-Wl,--wrap,fim_db_get_last_sync_time -Wl,--wrap,fim_db_try_get_last_sync_time \
                         -Wl,--wrap,fim_db_update_last_sync_time_value -Wl,--wrap,fim_db_try_update_last_sync_time_value \
                         -Wl,--wrap,fim_shutdown_process_on \
                         -Wl,--wrap,fim_db_get_every_element -Wl,--wrap,fim_db_calculate_table_checksum \
                         -Wl,--wrap,fim_db_increase_each_entry_version \
                         -Wl,--wrap,fim_db_set_sync_flag \
                         -Wl,--wrap,asp_notify_data_clean -Wl,--wrap,asp_notify_data_clean_result -Wl,--wrap,asp_persist_diff \
                         -Wl,--wrap,asp_sync_module -Wl,--wrap,asp_requires_full_sync \
                         -Wl,--wrap,asp_get_agent_id \
                         -Wl,--wrap,merror -Wl,--wrap,minfo -Wl,--wrap,mdebug1 \
                         -Wl,--wrap,_minfo -Wl,--wrap,_mwarn \
                         -Wl,--wrap,build_stateful_event_file -Wl,--wrap,build_stateful_event_registry_key \
                         -Wl,--wrap,build_stateful_event_registry_value \
                         -Wl,--wrap,fim_configuration_directory \
                         -Wl,--wrap,schema_validator_is_initialized -Wl,--wrap,schema_validator_validate \
                         -Wl,--wrap,w_query_agentd ${DEBUG_OP_WRAPPERS}")

target_link_libraries(test_recovery SYSCHECK_O ${TEST_DEPS})
if(${TARGET} STREQUAL "winagent")
  target_link_libraries(test_recovery "${RECOVERY_BASE_FLAGS} -Wl,--wrap=is_fim_shutdown \
                                       -Wl,--wrap=fim_db_teardown -Wl,--wrap=Start_win32_Syscheck \
                                       -Wl,--wrap,fim_registry_configuration \
                                       -Wl,--wrap=syscom_dispatch" fimdb)
else()
  target_link_libraries(test_recovery "${RECOVERY_BASE_FLAGS} -Wl,--wrap,time")
endif()

add_test(NAME test_recovery COMMAND test_recovery)
