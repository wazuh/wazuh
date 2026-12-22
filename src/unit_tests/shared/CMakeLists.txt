#include wrappers
include(${SRC_FOLDER}/unit_tests/wrappers/wazuh/shared/shared.cmake)

if(${TARGET} STREQUAL "winagent")
    link_directories(${SRC_FOLDER}/build/bin)
    link_directories(${SRC_FOLDER}/build/lib)
endif(${TARGET} STREQUAL "winagent")

# Tests list and flags
list(APPEND shared_tests_names "test_list_op")
set(LIST_OP_BASE_FLAGS "-Wl,--wrap,pthread_mutex_unlock -Wl,--wrap,pthread_mutex_lock \
                        -Wl,--wrap,pthread_rwlock_rdlock -Wl,--wrap,pthread_rwlock_unlock \
                        -Wl,--wrap,pthread_rwlock_wrlock -Wl,--wrap,w_query_agentd ${DEBUG_OP_WRAPPERS}")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "${LIST_OP_BASE_FLAGS} -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags "${LIST_OP_BASE_FLAGS}")
endif()

list(APPEND shared_tests_names "test_file_op")
if(NOT ${TARGET} STREQUAL "winagent")
    set(FILE_OP_BASE_FLAGS "-Wl,--wrap,stat,--wrap,chmod,--wrap,getpid,--wrap,wfopen \
                            -Wl,--wrap,unlink,--wrap,fopen,--wrap,fflush,--wrap,fclose \
                            -Wl,--wrap,fread,--wrap,ftell,--wrap,fseek,--wrap,fwrite,--wrap,remove \
                            -Wl,--wrap,fprintf,--wrap,fgets,--wrap,File_DateofChange \
                            -Wl,--wrap,bzip2_uncompress,--wrap,lstat,--wrap,popen \
                            -Wl,--wrap,gzopen,--wrap,gzread,--wrap,gzclose,--wrap,fgetc \
                            -Wl,--wrap,gzeof,--wrap,gzerror,--wrap,gzwrite,--wrap,fgetpos \
                            -Wl,--wrap,realpath,--wrap,getenv,--wrap,atexit ${DEBUG_OP_WRAPPERS} \
                            -Wl,--wrap,merror,--wrap,fseek,--wrap,access \
                            -Wl,--wrap,opendir,--wrap,readdir,--wrap,closedir,--wrap,rmdir \
                            -Wl,--wrap,IsDir,--wrap,fcntl")
    list(APPEND shared_tests_flags "${FILE_OP_BASE_FLAGS}")
else()
    list(APPEND shared_tests_flags "-Wl,--wrap,get_windows_file_time_epoch,--wrap,mdebug2 \
                                    -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                    -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize -Wl,--wrap=CreateProcessW \
                                    -Wl,--wrap=fim_db_teardown -Wl,--wrap=getpid \
                                    -Wl,--wrap=access -Wl,--wrap=CreateFile -Wl,--wrap=opendir -Wl,--wrap=stat \
                                    -Wl,--wrap=utf8_CreateFile -Wl,--wrap=utf8_stat64 -Wl,--wrap=QueryDosDeviceA \
                                    -Wl,--wrap=convert_windows_string -Wl,--wrap=wstr_split -Wl,--wrap=utf8_DeleteFile \
                                    -Wl,--wrap=utf8_RemoveDirectory ${DEBUG_OP_WRAPPERS}")
endif()

if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_names "test_cryptography")
list(APPEND shared_tests_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck -Wl,--wrap=is_fim_shutdown \
                                -Wl,--wrap=_imp__dbsync_initialize -Wl,--wrap=_imp__rsync_initialize \
                                -Wl,--wrap=fim_db_teardown ${DEBUG_OP_WRAPPERS}")

list(APPEND shared_tests_names "test_dll_load_notify")
list(APPEND shared_tests_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck -Wl,--wrap=is_fim_shutdown \
                                -Wl,--wrap=_imp__dbsync_initialize -Wl,--wrap=_imp__rsync_initialize \
                                -Wl,--wrap=fim_db_teardown -Wl,--wrap=verify_hash_and_pe_signature \
                                -Wl,--wrap=_plain_mwarn -Wl,--wrap=_plain_mdebug1 ${DEBUG_OP_WRAPPERS}")
endif()

list(APPEND shared_tests_names "test_rbtree_op")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck ${DEBUG_OP_WRAPPERS}")
else()
list(APPEND shared_tests_flags " ")
endif()

list(APPEND shared_tests_names "test_validate_op")
set(VALIDATE_OP_FLAGS "-Wl,--wrap,w_expression_match -Wl,--wrap,w_calloc_expression_t \
                       -Wl,--wrap,w_expression_compile -Wl,--wrap,w_free_expression_t \
                       -Wl,--wrap,get_ipv4_numeric -Wl,--wrap,get_ipv6_numeric")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "${VALIDATE_OP_FLAGS} -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown ${DEBUG_OP_WRAPPERS}")
else()
# The getDefine_Int_default cases assert the merror_exit an invalid value raises; the winagent
# branch above already links these wrappers.
list(APPEND shared_tests_flags "${VALIDATE_OP_FLAGS} ${DEBUG_OP_WRAPPERS}")
endif()

list(APPEND shared_tests_names "test_string_op")
set(STRING_OP_BASE_FLAGS "${DEBUG_OP_WRAPPERS} -Wl,--wrap,syscom_dispatch")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "${STRING_OP_BASE_FLAGS} -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags "${STRING_OP_BASE_FLAGS}")
endif()

# Enrollment token primitives. All three sources ship in every target, and winagent.cmake puts
# WAZUHEXT in TEST_DEPS, so the two that need OpenSSL build there too. They were skipped on
# winagent until #39063, which left the pin path the Windows agent runs never exercised on it.
list(APPEND shared_tests_names "test_b64url_op")
set(B64URL_OP_BASE_FLAGS "${DEBUG_OP_WRAPPERS} -Wl,--wrap,syscom_dispatch")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "${B64URL_OP_BASE_FLAGS} -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags "${B64URL_OP_BASE_FLAGS}")
endif()

# On winagent, DEPENDENCIES_O drags in the win32/syscheck object graph, so these symbols have to
# be wrapped or the link fails -- the same set every other winagent test above uses.
# syscom_dispatch belongs with them: agent_report.c, syscheck_op.c and wmodules.c all reach it
# through DEPENDENCIES_O, and test_x509_op pulls that graph in where test_enrollment_token does
# not, so leaving it out fails only the first of the two.
if(${TARGET} STREQUAL "winagent")
set(ETOKEN_FLAGS "-Wl,--wrap,Start_win32_Syscheck -Wl,--wrap=is_fim_shutdown \
                  -Wl,--wrap=_imp__dbsync_initialize -Wl,--wrap=fim_db_teardown \
                  -Wl,--wrap,syscom_dispatch")
else()
set(ETOKEN_FLAGS " ")
endif()

list(APPEND shared_tests_names "test_x509_op")
list(APPEND shared_tests_flags "${ETOKEN_FLAGS}")

list(APPEND shared_tests_names "test_enrollment_token")
list(APPEND shared_tests_flags "${ETOKEN_FLAGS}")

list(APPEND shared_tests_names "test_expression")
set(EXPRESSION_BASE_FLAGS "-Wl,--wrap,OS_IsValidIP -Wl,--wrap,OSMatch_Execute -Wl,--wrap,OSRegex_Compile \
                           -Wl,--wrap,OSRegex_Execute -Wl,--wrap,OSRegex_Execute_ex -Wl,--wrap,OSMatch_Compile")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "${EXPRESSION_BASE_FLAGS} -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags "${EXPRESSION_BASE_FLAGS}")
endif()

list(APPEND shared_tests_names "test_version_op")
set(VERSION_OP_BASE_FLAGS "-Wl,--wrap,fopen -Wl,--wrap,fclose -Wl,--wrap,fflush -Wl,--wrap,fread -Wl,--wrap,wfopen \
                           -Wl,--wrap,fseek -Wl,--wrap,fwrite -Wl,--wrap,remove -Wl,--wrap,fprintf -Wl,--wrap,fgets \
                           -Wl,--wrap,fgetpos -Wl,--wrap,fgetc -Wl,--wrap,popen -Wl,--wrap,pclose \
                           -Wl,--wrap,get_binary_path")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "${VERSION_OP_BASE_FLAGS} -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags "${VERSION_OP_BASE_FLAGS}")
endif()

list(APPEND shared_tests_names "test_queue_op")
set(QUEUE_OP_BASE_FLAGS "-Wl,--wrap=pthread_mutex_lock,--wrap=pthread_mutex_unlock,--wrap=pthread_cond_wait \
                         -Wl,--wrap=pthread_cond_signal,--wrap=pthread_cond_timedwait -Wl,--wrap,_merror_exit")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "${QUEUE_OP_BASE_FLAGS} -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags "${QUEUE_OP_BASE_FLAGS}")
endif()

list(APPEND shared_tests_names "test_queue_linked_op")
set(QUEUE_LINKED_OP_BASE_FLAGS  "-Wl,--wrap=pthread_mutex_lock,--wrap=pthread_mutex_unlock,--wrap=pthread_cond_wait \
                                 -Wl,--wrap=pthread_cond_signal")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "${QUEUE_LINKED_OP_BASE_FLAGS} -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags "${QUEUE_LINKED_OP_BASE_FLAGS}")
endif()

if(NOT ${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_names "test_batch_queue_op")
set(BATCH_QUEUE_OP_BASE_FLAGS  "-Wl,--wrap=pthread_cond_wait \
                                -Wl,--wrap=pthread_cond_signal")
list(APPEND shared_tests_flags "${BATCH_QUEUE_OP_BASE_FLAGS}")
endif()

list(APPEND shared_tests_names "test_hashmap_op")
if(${TARGET} STREQUAL "winagent")
  list(APPEND shared_tests_flags
       "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck -Wl,--wrap,is_fim_shutdown -Wl,--wrap,_imp__dbsync_initialize -Wl,--wrap,fim_db_teardown")
else()
  list(APPEND shared_tests_flags " ")
endif()

if(NOT ${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_names "test_indexed_queue_op")
set(INDEXED_QUEUE_OP_FLAGS "-Wl,--wrap=pthread_mutex_lock,--wrap=pthread_mutex_unlock,--wrap=pthread_cond_wait \
                            -Wl,--wrap=pthread_cond_signal,--wrap=pthread_cond_timedwait")
list(APPEND shared_tests_flags "${INDEXED_QUEUE_OP_FLAGS}")
endif()

# http_op.c is server-only (shared/CMakeLists.txt drops it for Windows), so is its test.
if(NOT ${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_names "test_http_op")
list(APPEND shared_tests_flags " ")
endif()

# w_path_names_fd() and the POSIX w_move_file_nofollow(), on real files: test_file_op mocks the
# unlink() and lstat() they need. rename() is wrapped only to fail the way a bind mount does.
if(NOT ${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_names "test_file_op_names")
list(APPEND shared_tests_flags "-Wl,--wrap,rename ${DEBUG_OP_WRAPPERS}")
endif()

# manager_task_op.c reaches the Task Manager over http_op, so it is server-only for the same
# reason. Only the manager has producers for it: authd and, through modulesd's callback, the
# vulnerability scanner.
if(${TARGET} STREQUAL "manager")
list(APPEND shared_tests_names "test_manager_task_op")
list(APPEND shared_tests_flags "-Wl,--wrap,uhttp_client_new -Wl,--wrap,uhttp_client_free \
                                -Wl,--wrap,uhttp_client_set_response_buffer -Wl,--wrap,uhttp_post \
                                ${DEBUG_OP_WRAPPERS}")
endif()

list(APPEND shared_tests_names "test_agent_validate_op")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,RAND_bytes -Wl,--wrap,OS_IsValidIP ${DEBUG_OP_WRAPPERS} -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags "-Wl,--wrap,RAND_bytes -Wl,--wrap,OS_IsValidIP -Wl,--wrap,OS_MoveFile \
                                -Wl,--wrap,TempFile ${DEBUG_OP_WRAPPERS}")
endif()

list(APPEND shared_tests_names "test_agent_op")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,wdb_get_agent_info -Wl,--wrap,_mdebug1 -Wl,--wrap,getpid \
                                -Wl,--wrap,fclose -Wl,--wrap,fprintf -Wl,--wrap,wfopen -Wl,--wrap,_merror \
                                -Wl,--wrap,fflush -Wl,--wrap,fgets -Wl,--wrap,fgetpos -Wl,--wrap,fopen -Wl,--wrap,fread \
                                -Wl,--wrap,fseek -Wl,--wrap,fwrite -Wl,--wrap,remove -Wl,--wrap,fgetc -Wl,--wrap,popen \
                                -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown -Wl,--wrap,OS_GetIPv4FromIPv6 ${DEBUG_OP_WRAPPERS}")
else()
list(APPEND shared_tests_flags "-Wl,--wrap,_merror -Wl,--wrap,_mwarn -Wl,--wrap,external_socket_connect \
                                -Wl,--wrap,sleep -Wl,--wrap,strerror -Wl,--wrap,getpid -Wl,--wrap,close \
                                -Wl,--wrap,fclose -Wl,--wrap,fprintf -Wl,--wrap,wfopen -Wl,--wrap,_merror \
                                -Wl,--wrap,fflush -Wl,--wrap,fgets -Wl,--wrap,fgetpos -Wl,--wrap,fopen -Wl,--wrap,fread \
                                -Wl,--wrap,fseek -Wl,--wrap,fwrite -Wl,--wrap,remove -Wl,--wrap,fgetc -Wl,--wrap,popen \
                                -Wl,--wrap,OS_SendSecureTCPCluster -Wl,--wrap,OS_RecvSecureClusterTCP \
                                -Wl,--wrap,socket -Wl,--wrap,connect -Wl,--wrap,getsockname -Wl,--wrap,setsockopt \
                                -Wl,--wrap,OS_GetIPv4FromIPv6 ${DEBUG_OP_WRAPPERS}")
endif()

if(NOT ${TARGET} STREQUAL "winagent")
    list(APPEND shared_tests_names "test_ssl_op")
    list(APPEND shared_tests_flags "-Wl,--wrap,SSL_read -Wl,--wrap=SSL_new -Wl,--wrap,_merror")
endif()

list(APPEND shared_tests_names "test_time_op")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck ${DEBUG_OP_WRAPPERS}")
else()
list(APPEND shared_tests_flags " ")
endif()

list(APPEND shared_tests_names "test_buffer_op")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck ${DEBUG_OP_WRAPPERS}")
else()
list(APPEND shared_tests_flags " ")
endif()

list(APPEND shared_tests_names "test_startup_gate_op")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown ${DEBUG_OP_WRAPPERS}")
else()
list(APPEND shared_tests_flags "${DEBUG_OP_WRAPPERS}")
endif()

list(APPEND shared_tests_names "test_utf8_op")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags " ")
endif()

list(APPEND shared_tests_names "test_log_builder")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,getDefine_Int -Wl,--wrap,getDefine_Int_default -Wl,--wrap,getPrimaryIP \
                                -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown ${DEBUG_OP_WRAPPERS}")
else()
list(APPEND shared_tests_flags "-Wl,--wrap,getDefine_Int,--wrap,getPrimaryIP,--wrap,getDefine_Int_default \
                                ${DEBUG_OP_WRAPPERS}")
endif()

list(APPEND shared_tests_names "test_labels_op")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=_imp__rsync_initialize -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags " ")
endif()

list(APPEND shared_tests_names "test_custom_output_search_replace")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck ${DEBUG_OP_WRAPPERS}")
else()
list(APPEND shared_tests_flags " ")
endif()

list(APPEND shared_tests_names "test_binaries_op")
set(BINARIES_OP_BASE_FLAGS "-Wl,--wrap,IsFile -Wl,--wrap,wfopen")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "${BINARIES_OP_BASE_FLAGS} -Wl,--wrap,get_windows_file_time_epoch,--wrap,mdebug2 \
                                -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags "${BINARIES_OP_BASE_FLAGS} -Wl,--wrap,getenv")
endif()


if(${TARGET} STREQUAL "manager")
list(APPEND shared_tests_names "test_bzip2_op")
list(APPEND shared_tests_flags "-Wl,--wrap=fopen,--wrap=fread,--wrap=fclose,--wrap=fwrite,--wrap=BZ2_bzWriteOpen \
                                -Wl,--wrap=BZ2_bzWriteClose -Wl,--wrap=BZ2_bzReadClose,--wrap=BZ2_bzReadOpen \
                                -Wl,--wrap=BZ2_bzRead,--wrap=BZ2_bzWrite,--wrap=_mdebug2,--wrap=fflush \
                                -Wl,--wrap=fgets,--wrap=fprintf,--wrap=fseek,--wrap=remove -Wl,--wrap,fgetpos \
                                -Wl,--wrap=fgetc,--wrap=wfopen -Wl,--wrap,popen")

list(APPEND shared_tests_names "test_schedule_scan")
list(APPEND shared_tests_flags "-Wl,--wrap=OS_StrIsNum,--wrap=_merror,--wrap=w_time_delay,--wrap=time,--wrap=_mwarn \
                                -Wl,--wrap=OSRegex_Compile -Wl,--wrap=OSRegex_Execute -Wl,--wrap,OSMatch_Execute \
                                -Wl,--wrap,OSRegex_Execute_ex")

list(APPEND shared_tests_names "test_fs_op")
if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "${DEBUG_OP_WRAPPERS}")
else()
list(APPEND shared_tests_flags "-Wl,--wrap=stat -Wl,--wrap=statfs ${DEBUG_OP_WRAPPERS}")
endif()

list(APPEND shared_tests_names "test_wazuhdb_op")
list(APPEND shared_tests_flags "-Wl,--wrap,OS_ConnectUnixDomain -Wl,--wrap,OS_SendSecureTCP -Wl,--wrap,OS_RecvSecureTCP \
                                -Wl,--wrap,OS_SetSendTimeout -Wl,--wrap,OS_SetRecvTimeout ${DEBUG_OP_WRAPPERS}")

list(APPEND shared_tests_names "test_wazuhdb_queries_op")
list(APPEND shared_tests_flags "-Wl,--wrap,strerror \
                                -Wl,--wrap,cJSON_CreateObject -Wl,--wrap,cJSON_CreateArray -Wl,--wrap,cJSON_CreateString -Wl,--wrap,cJSON_Parse \
                                -Wl,--wrap,cJSON_AddItemToObject -Wl,--wrap,cJSON_AddItemToArray -Wl,--wrap,cJSON_AddNumberToObject \
                                -Wl,--wrap,cJSON_AddStringToObject -Wl,--wrap,cJSON_PrintUnformatted -Wl,--wrap,cJSON_GetObjectItem \
                                -Wl,--wrap,cJSON_Delete -Wl,--wrap,time -Wl,--wrap,fopen -Wl,--wrap,popen -Wl,--wrap,fread -Wl,--wrap,fwrite -Wl,--wrap=fgetc\
                                -Wl,--wrap,fclose -Wl,--wrap,cJSON_AddArrayToObject -Wl,--wrap,remove -Wl,--wrap,opendir -Wl,--wrap,readdir -Wl,--wrap,closedir \
                                -Wl,--wrap,wdbc_query_ex -Wl,--wrap,wdbc_parse_result -Wl,--wrap,wdbc_query_parse_json -Wl,--wrap,wdbc_query_parse \
                                -Wl,--wrap,Privsep_GetUser -Wl,--wrap,Privsep_GetGroup -Wl,--wrap,chown \
                                -Wl,--wrap,chmod -Wl,--wrap,IsDir -Wl,--wrap,fgets -Wl,--wrap,fflush -Wl,--wrap,fseek \
                                -Wl,--wrap,rbtree_insert -Wl,--wrap,wfopen \
                                -Wl,--wrap,stat -Wl,--wrap,fgetpos ${DEBUG_OP_WRAPPERS}")
endif()

list(APPEND shared_tests_names "test_syscheck_op")
set(SYSCHECK_OP_BASE_FLAGS "-Wl,--wrap,rmdir_ex -Wl,--wrap,rmdir -Wl,--wrap,getpid -Wl,--wrap,wreaddir -Wl,--wrap,getpwuid_r -Wl,--wrap,w_getgrgid \
                            -Wl,--wrap,wstr_split -Wl,--wrap,OS_ConnectUnixDomain -Wl,--wrap,OS_SendSecureTCP \
                            -Wl,--wrap,sysconf -Wl,--wrap,win_strerror -Wl,--wrap,wfopen ${DEBUG_OP_WRAPPERS}")
if(${TARGET} STREQUAL "winagent")
    # cJSON_CreateArray@0 instead of cJSON_CreateArray since linker will be looking for cdecl forma
    # More info at: (https://devblogs.microsoft.com/oldnewthing/20040108-00/?p=41163)
    list(APPEND shared_tests_flags "${SYSCHECK_OP_BASE_FLAGS} -Wl,--wrap=syscom_dispatch -Wl,--wrap=is_fim_shutdown \
                                    -Wl,--wrap,cJSON_CreateArray@0 -Wl,--wrap,cJSON_CreateObject@0 -Wl,--wrap=Start_win32_Syscheck \
                                    -Wl,--wrap,utf8_CreateFile -Wl,--wrap,utf8_GetFileSecurity -Wl,--wrap,utf8_GetFileAttributes \
                                    -Wl,--wrap,utf8_LookupAccountSid -Wl,--wrap=QueryDosDeviceA")
else()
    list(APPEND shared_tests_flags "${SYSCHECK_OP_BASE_FLAGS} -Wl,--wrap=cJSON_CreateArray,--wrap=cJSON_CreateObject -Wl,--wrap,getpid")
endif()

if(NOT ${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_names "test_json_op")
list(APPEND shared_tests_flags "-Wl,--wrap,w_get_file_content -Wl,--wrap,cJSON_ParseWithOpts \
                                -Wl,--wrap,cJSON_PrintUnformatted -Wl,--wrap,fopen \
                                -Wl,--wrap,fwrite -Wl,--wrap,fclose -Wl,--wrap,wfopen \
                                -Wl,--wrap,fflush -Wl,--wrap,fgets \
                                -Wl,--wrap,fgetpos -Wl,--wrap,fgetc \
                                -Wl,--wrap,fread -Wl,--wrap,remove \
                                -Wl,--wrap,fseek -Wl,--wrap,popen ${DEBUG_OP_WRAPPERS}")

# audit_op.c is compiled only when ENABLE_AUDIT is set (Linux agent only), so its
# unit test must be gated the same way. Without this guard the manager build
# (audit disabled) links test_audit_op against audit_* symbols that audit_op.c
# never emitted -> undefined references. audit_op coverage still runs in the
# Linux agent job. See #36247.
if(ENABLE_AUDIT)
list(APPEND shared_tests_names "test_audit_op")
list(APPEND shared_tests_flags "-Wl,--wrap,audit_send -Wl,--wrap,popen \
                                -Wl,--wrap,select -Wl,--wrap,audit_get_reply -Wl,--wrap,wpopenv -Wl,--wrap,fgets \
                                -Wl,--wrap,wpclose -Wl,--wrap,audit_open -Wl,--wrap,audit_add_watch_dir \
                                -Wl,--wrap,audit_update_watch_perms -Wl,--wrap,audit_errno_to_name -Wl,--wrap,wfopen \
                                -Wl,--wrap,audit_rule_fieldpair_data -Wl,--wrap,fopen -Wl,--wrap,audit_add_rule_data \
                                -Wl,--wrap,audit_delete_rule_data -Wl,--wrap,audit_close -Wl,--wrap,fclose \
                                -Wl,--wrap,fflush -Wl,--wrap,fprintf -Wl,--wrap,fread -Wl,--wrap,fseek \
                                -Wl,--wrap,fwrite -Wl,--wrap,remove -Wl,--wrap,fgetpos -Wl,--wrap=fgetc \
                                -Wl,--wrap,get_binary_path ${DEBUG_OP_WRAPPERS}")
endif()

list(APPEND shared_tests_names "test_privsep_op")
list(APPEND shared_tests_flags "-Wl,--wrap=sysconf,--wrap=getpwnam_r,--wrap=getgrnam_r,--wrap=getpid \
                                -Wl,--wrap=getrlimit,--wrap=setrlimit ${DEBUG_OP_WRAPPERS}")

list(APPEND shared_tests_names "test_mq_op")
list(APPEND shared_tests_flags "-Wl,--wrap,OS_BindUnixDomainWithPerms -Wl,--wrap,OS_ConnectUnixDomain -Wl,--wrap,sleep \
                                -Wl,--wrap,OS_SendUnix -Wl,--wrap,OS_getsocketsize -Wl,--wrap,getDefine_Int ${DEBUG_OP_WRAPPERS}")

list(APPEND shared_tests_names "test_remoted_op")
list(APPEND shared_tests_flags "${DEBUG_OP_WRAPPERS}")


list(APPEND shared_tests_names "test_file_op_unmerge")
list(APPEND shared_tests_flags "-Wl,--wrap,fopen,--wrap,fwrite,--wrap,fclose,--wrap,fread ${DEBUG_OP_WRAPPERS}")

# Runs against the real file system; its readdir() wrapper only injects read errors.
list(APPEND shared_tests_names "test_file_op_cldir_nofollow")
list(APPEND shared_tests_flags "-Wl,--wrap,readdir ${DEBUG_OP_WRAPPERS}")

endif()

if(${TARGET} STREQUAL "manager")
list(APPEND shared_tests_names "test_bqueue")
list(APPEND shared_tests_flags "-Wl,--wrap,_merror -Wl,--wrap,_mdebug2")

endif()

list(APPEND shared_tests_names "test_atomic")

if(${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_flags "-Wl,--wrap,pthread_mutex_lock -Wl,--wrap,pthread_mutex_unlock \
                                -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
list(APPEND shared_tests_flags "-Wl,--wrap,pthread_mutex_lock -Wl,--wrap,pthread_mutex_unlock")
endif()

if(NOT ${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_names "test_sig_op")
list(APPEND shared_tests_flags "-Wl,--wrap,_exit -Wl,--wrap,CreateThread -Wl,--wrap,_minfo -Wl,--wrap,_merror")
endif()

list(APPEND shared_tests_names "test_url")
list(APPEND shared_tests_flags "-Wl,--wrap,curl_slist_free_all -Wl,--wrap,curl_easy_cleanup \
                                -Wl,--wrap,curl_easy_init -Wl,--wrap,curl_easy_setopt -Wl,--wrap,wfopen \
                                -Wl,--wrap,curl_slist_append -Wl,--wrap,curl_easy_perform \
                                -Wl,--wrap,curl_easy_getinfo -Wl,--wrap,os_find_ca_bundle ${DEBUG_OP_WRAPPERS}")

list(APPEND shared_tests_names "test_os_cert_bundle")
list(APPEND shared_tests_flags " ")

list(APPEND shared_tests_names "test_sysinfo_utils")

if(${TARGET} STREQUAL "winagent")
    # cJSON_CreateArray@0 instead of cJSON_CreateArray since linker will be looking for cdecl forma
    # More info at: (https://devblogs.microsoft.com/oldnewthing/20040108-00/?p=41163)
    list(APPEND shared_tests_flags "-Wl,--wrap,so_free_library -Wl,--wrap,so_get_function_sym \
                                -Wl,--wrap,so_get_module_handle -Wl,--wrap,so_get_module_handle_on_path \
                                -Wl,--wrap,sysinfo_os -Wl,--wrap,sysinfo_processes -Wl,--wrap,sysinfo_free_result \
                                -Wl,--wrap,cJSON_GetObjectItem@8 -Wl,--wrap,cJSON_GetStringValue@4 \
                                -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck \
                                -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize \
                                -Wl,--wrap=fim_db_teardown")
else()
    list(APPEND shared_tests_flags "-Wl,--wrap,so_free_library -Wl,--wrap,so_get_function_sym \
                                -Wl,--wrap,so_get_module_handle -Wl,--wrap,so_get_module_handle_on_path \
                                -Wl,--wrap,sysinfo_os -Wl,--wrap,sysinfo_processes -Wl,--wrap,sysinfo_free_result \
                                -Wl,--wrap,cJSON_GetObjectItem -Wl,--wrap,cJSON_GetStringValue")
endif()

list(APPEND shared_tests_names "test_rwlock_op")
list(APPEND shared_tests_flags "${DEBUG_OP_WRAPPERS}")

list(APPEND shared_tests_names "test_module_limits")
list(APPEND shared_tests_flags " ")

list(APPEND shared_tests_names "test_read-alert")
if("${TARGET}" STREQUAL "winagent")
    list(APPEND shared_tests_flags
        "${DEBUG_OP_WRAPPERS} -Wl,--wrap,syscom_dispatch -Wl,--wrap,Start_win32_Syscheck -Wl,--wrap=is_fim_shutdown -Wl,--wrap=_imp__dbsync_initialize -Wl,--wrap=_imp__rsync_initialize -Wl,--wrap=fim_db_teardown")
else()
    list(APPEND shared_tests_flags "${DEBUG_OP_WRAPPERS}")
endif()
list(APPEND shared_tests_names "test_hash_op")
list(APPEND shared_tests_flags "${DEBUG_OP_WRAPPERS}")

list(APPEND shared_tests_names "test_module_report")
list(APPEND shared_tests_flags "${DEBUG_OP_WRAPPERS}")

# Manager only: cluster_utils.c and the manager branch of os_logging_config() read the effective
# etc/wazuh-manager.conf through the mconf hook (the tests register their own provider).
if(${TARGET} STREQUAL "manager")
list(APPEND shared_tests_names "test_cluster_utils")
list(APPEND shared_tests_flags "${DEBUG_OP_WRAPPERS}")
list(APPEND shared_tests_names "test_logging_config")
list(APPEND shared_tests_flags "${DEBUG_OP_WRAPPERS}")
# No debug_op wrappers: it reads back what the real logger writes.
list(APPEND shared_tests_names "test_debug_op")
list(APPEND shared_tests_flags " ")
endif()

if(NOT ${TARGET} STREQUAL "winagent")
list(APPEND shared_tests_names "test_log_rotate")
list(APPEND shared_tests_flags "${DEBUG_OP_WRAPPERS} -Wl,--wrap,time -Wl,--wrap,IsDir -Wl,--wrap,IsFile -Wl,--wrap,FileSize \
                                -Wl,--wrap,rename_ex -Wl,--wrap,wfopen -Wl,--wrap,OS_CompressLog -Wl,--wrap,wopendir")
endif()

# Compiling tests
list(LENGTH shared_tests_names count)
math(EXPR count "${count} - 1")
foreach(counter RANGE ${count})
    list(GET shared_tests_names ${counter} test_name)
    list(GET shared_tests_flags ${counter} test_flags)

    add_executable(${test_name} ${test_name}.c)

    if("${test_name}" STREQUAL "test_read-alert")
        target_sources(${test_name} PRIVATE
            ${SRC_FOLDER}/shared/src/read-alert.c
            ${SRC_FOLDER}/unit_tests/wrappers/wazuh/shared/debug_op_wrappers.c
        )
    endif()

    # startup_gate_wait_for_ready()'s real logic only exists under #if
    # defined(CLIENT) (shared/src/startup_gate_op.c) -- CLIENT isn't defined
    # globally in this standalone unit_tests project the way it is in the
    # main build (src/CMakeLists.txt), so it must be added here explicitly
    # for agent/winagent, matching how the real agent/winagent build compiles
    # this file. Left undefined for manager, exercising the no-op fallback.
    if("${test_name}" STREQUAL "test_startup_gate_op" AND NOT ${TARGET} STREQUAL "manager")
        target_compile_definitions(${test_name} PRIVATE CLIENT)
    endif()

    # Same for test_agent_op: the agent library resolves WAZUHCONF and WAZUHCONFIG
    # with CLIENT, so the test must expect the agent's paths too.
    if("${test_name}" STREQUAL "test_agent_op" AND NOT ${TARGET} STREQUAL "manager")
        target_compile_definitions(${test_name} PRIVATE CLIENT)
    endif()

    if(${TARGET} STREQUAL "manager")
        target_link_libraries(
            ${test_name}
            ${WAZUHLIB}
            ${WAZUHEXT}
            ${TEST_DEPS}
        )
    else()
        target_link_libraries(
            ${test_name}
            ${TEST_DEPS}
        )
        if(${TARGET} STREQUAL "winagent")
          target_link_libraries(${test_name} fimdb)
        endif(${TARGET} STREQUAL "winagent")
    endif()

    if(NOT test_flags STREQUAL " ")
        target_link_libraries(
            ${test_name}
            ${test_flags}
        )
    endif()
    add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()

# Rebuild file_op.c as on AIX 6.1 (no O_NOFOLLOW, no *at()) so the forked walk and emulated O_NOFOLLOW run on Linux; the
# local object overrides the library copy.
if(NOT ${TARGET} STREQUAL "winagent")
    list(FIND shared_tests_names "test_file_op" file_op_index)
    list(GET shared_tests_flags ${file_op_index} file_op_flags)

    add_executable(test_file_op_no_o_nofollow test_file_op.c ${SRC_FOLDER}/shared/src/file_op.c)
    target_compile_definitions(test_file_op_no_o_nofollow PRIVATE W_VETTED_TEST_NO_O_NOFOLLOW)
    if(${TARGET} STREQUAL "manager")
        target_link_libraries(test_file_op_no_o_nofollow ${WAZUHLIB} ${WAZUHEXT} ${TEST_DEPS})
    else()
        target_link_libraries(test_file_op_no_o_nofollow ${TEST_DEPS})
    endif()
    # The emulation calls the real lstat(), so drop its wrapper: only the mocked tests excluded from this variant use it.
    string(REPLACE ",--wrap,lstat" "" file_op_flags "${file_op_flags}")
    string(FIND "${file_op_flags}" "--wrap,lstat" lstat_wrapped)
    if(NOT lstat_wrapped EQUAL -1)
        message(FATAL_ERROR "test_file_op_no_o_nofollow: the lstat wrapper is still linked")
    endif()
    target_link_libraries(test_file_op_no_o_nofollow ${file_op_flags})
    add_test(NAME test_file_op_no_o_nofollow COMMAND test_file_op_no_o_nofollow)

    add_executable(test_file_op_cldir_nofollow_no_at test_file_op_cldir_nofollow.c ${SRC_FOLDER}/shared/src/file_op.c)
    target_compile_definitions(test_file_op_cldir_nofollow_no_at PRIVATE W_VETTED_TEST_NO_O_NOFOLLOW)
    if(${TARGET} STREQUAL "manager")
        target_link_libraries(test_file_op_cldir_nofollow_no_at ${WAZUHLIB} ${WAZUHEXT} ${TEST_DEPS})
    else()
        target_link_libraries(test_file_op_cldir_nofollow_no_at ${TEST_DEPS})
    endif()
    # The local file_op.c would otherwise pull bzip2_op.o, whose libbz2 this link does not carry.
    target_link_libraries(test_file_op_cldir_nofollow_no_at "-Wl,--wrap,bzip2_uncompress -Wl,--wrap,readdir ${DEBUG_OP_WRAPPERS}")
    add_test(NAME test_file_op_cldir_nofollow_no_at COMMAND test_file_op_cldir_nofollow_no_at)
endif()
