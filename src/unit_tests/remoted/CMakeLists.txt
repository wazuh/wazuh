add_compile_options("-g")

link_directories(${SRC_FOLDER}/build/lib)
include_directories(${SRC_FOLDER}/remoted/include)
include_directories(${SRC_FOLDER}/remoted/src)
include_directories(${SRC_FOLDER}/remoted/remoted_module/include)

#include wrappers
include(${SRC_FOLDER}/unit_tests/wrappers/wazuh/shared/shared.cmake)

# Generate remoted tests
list(APPEND remoted_names "test_manager")
list(APPEND remoted_flags "-Wl,--wrap,_mdebug2 -Wl,--wrap,_mdebug1 -Wl,--wrap,w_parser_get_agent \
                            -Wl,--wrap,_merror -Wl,--wrap,_merror_exit -Wl,--wrap,popen \
                            -Wl,--wrap,MergeAppendFile -Wl,--wrap,OS_MoveFile \
                            -Wl,--wrap,wurl_request -Wl,--wrap,TestUnmergeFiles -Wl,--wrap,OS_MD5_File \
                            -Wl,--wrap,open_memstream -Wl,--wrap,OS_MD5_Str -Wl,--wrap,fprintf\
                            -Wl,--wrap,OSHash_Delete_ex -Wl,--wrap,OSHash_Delete -Wl,--wrap,OSHash_Get \
                            -Wl,--wrap,OSHash_Get_ex -Wl,--wrap,OSHash_Next -Wl,--wrap,OSHash_SetFreeDataPointer \
                            -Wl,--wrap,OSHash_Update_ex -Wl,--wrap,OSHash_Update -Wl,--wrap,OSHash_Get_Elem_ex \
                            -Wl,--wrap,OSHash_Create -Wl,--wrap,OSHash_Add -Wl,--wrap,OSHash_Add_ex \
                            -Wl,--wrap,checkBinaryFile -Wl,--wrap,OSHash_Set -Wl,--wrap,_minfo \
                            -Wl,--wrap,opendir -Wl,--wrap,cldir_ex_ignore -Wl,--wrap,wreaddir -Wl,--wrap=_mwarn \
                            -Wl,--wrap,closedir -Wl,--wrap,OSHash_Clean -Wl,--wrap,rmdir_ex -Wl,--wrap,mkdir -Wl,--wrap,stat\
                            -Wl,--wrap,OS_SHA256_String -Wl,--wrap,readdir -Wl,--wrap,strerror -Wl,--wrap,wfopen \
                            -Wl,--wrap,fopen -Wl,--wrap,fread -Wl,--wrap,fwrite -Wl,--wrap,fclose -Wl,--wrap,remove \
                            -Wl,--wrap,fgets -Wl,--wrap,fflush -Wl,--wrap,fseek -Wl,--wrap,fgetpos -Wl,--wrap=fgetc \
                            -Wl,--wrap,w_copy_file -Wl,--wrap,OSHash_Begin -Wl,--wrap,OSHash_Begin_ex \
                            -Wl,--wrap,req_save -Wl,--wrap,send_msg \
                            -Wl,--wrap,wdb_update_agent_keepalive -Wl,--wrap,parse_agent_update_msg -Wl,--wrap,req_save \
                            -Wl,--wrap,wdb_update_agent_data -Wl,--wrap,linked_queue_push_ex \
                            -Wl,--wrap,wdb_update_agent_connection_status -Wl,--wrap,wdb_update_agent_status_code -Wl,--wrap,SendMSG -Wl,--wrap,StartMQ \
                            -Wl,--wrap,get_ipv4_string -Wl,--wrap,get_ipv6_string \
                            -Wl,--wrap,wdb_get_agent_group -Wl,--wrap,compare_wazuh_versions -Wl,--wrap,agent_meta_set_groups \
                            -Wl,--wrap,wdb_set_agent_groups_csv -Wl,--wrap,w_is_single_node \
                            -Wl,--wrap,wdb_get_agent_info \
                            -Wl,--wrap,rem_inc_send_ack -Wl,--wrap,rem_inc_recv_ctrl_request -Wl,--wrap,rem_inc_recv_ctrl_keepalive \
                            -Wl,--wrap,rem_inc_recv_ctrl_startup -Wl,--wrap,rem_inc_recv_ctrl_shutdown -Wl,--wrap,pthread_mutex_lock \
                            -Wl,--wrap,pthread_mutex_unlock -Wl,--wrap,wdb_get_distinct_agent_groups -Wl,--wrap,unlink -Wl,--wrap,getpid \
                            -Wl,--wrap,w_create_sendsync_payload -Wl,--wrap,w_send_clustered_message \
                            -Wl,--wrap,get_cluster_name -Wl,--wrap,get_node_name -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop \
                            -Wl,--wrap,w_query_agentd -Wl,--wrap,legacy_ar_conf_load -Wl,--wrap,legacy_merged_sum")

list(APPEND remoted_names "test_secure")
list(APPEND remoted_flags "-Wl,--wrap,_merror -Wl,--wrap,_mwarn -Wl,--wrap,accept -Wl,--wrap,close \
                            -Wl,--wrap,fclose -Wl,--wrap,fcntl -Wl,--wrap,fflush -Wl,--wrap,fgetc \
                            -Wl,--wrap,fgetpos -Wl,--wrap,fgets -Wl,--wrap,fopen -Wl,--wrap,popen -Wl,--wrap,fread \
                            -Wl,--wrap,fseek -Wl,--wrap,fwrite -Wl,--wrap,getpid -Wl,--wrap,key_lock_read \
                            -Wl,--wrap,key_lock_write -Wl,--wrap,key_unlock -Wl,--wrap,nb_close_socket \
                            -Wl,--wrap,nb_open -Wl,--wrap,nb_recv -Wl,--wrap,nb_send -Wl,--wrap,OS_AddSocket \
                            -Wl,--wrap,nb_queue_nowait -Wl,--wrap,nb_set_authenticated -Wl,--wrap,nb_unauthenticated_count \
                            -Wl,--wrap,nb_collect_unauthenticated -Wl,--wrap,sendto \
                            -Wl,--wrap,OS_DeleteSocket -Wl,--wrap,OS_DeleteSocketOwnedBy -Wl,--wrap,OS_IsAllowedDynamicID -Wl,--wrap,OS_IsAllowedIP \
                            -Wl,--wrap,ReadSecMSG -Wl,--wrap,recvfrom -Wl,--wrap,rem_add_recv \
                            -Wl,--wrap,rem_add_send -Wl,--wrap,rem_dec_tcp -Wl,--wrap,wfopen \
                            -Wl,--wrap,rem_getCounter -Wl,--wrap,rem_inc_recv_ctrl \
                            -Wl,--wrap,rem_inc_recv_unknown -Wl,--wrap,rem_inc_tcp \
                            -Wl,--wrap,rem_msgpush -Wl,--wrap,rem_setCounter -Wl,--wrap,remove \
                            -Wl,--wrap,save_controlmsg -Wl,--wrap,validate_control_msg -Wl,--wrap,sleep -Wl,--wrap,stat -Wl,--wrap,time \
                            -Wl,--wrap,agent_meta_from_agent_info -Wl,--wrap,agent_meta_upsert_locked \
                            -Wl,--wrap,agent_meta_snapshot_str \
                            -Wl,--wrap,uhttp_client_reset_headers -Wl,--wrap,uhttp_client_add_header \
                            -Wl,--wrap,uhttp_post \
                            -Wl,--wrap,batch_queue_enqueue_ex \
                            -Wl,--wrap,w_mutex_lock -Wl,--wrap,w_mutex_unlock -Wl,--wrap,getDefine_Int -Wl,--wrap,getDefine_Int_default -Wl,--wrap,getDefine_Int_nonfatal \
                            -Wl,--wrap,wnotify_add -Wl,--wrap,wnotify_delete -Wl,--wrap,OS_SetCounterFdCeiling \
                            -Wl,--wrap,SendMSG -Wl,--wrap,rem_inc_recv_events \
                            -Wl,--wrap,rem_inc_recv_discarded -Wl,--wrap,rem_inc_recv_events_failed \
                            -Wl,--wrap,rem_inc_recv_upgrade_ack -Wl,--wrap,rem_inc_send_ack \
                            -Wl,--wrap,rem_inc_send_discarded -Wl,--wrap,send_msg_nowait \
                            -Wl,--wrap,OS_DupKeyEntry -Wl,--wrap,OS_FreeKey ${DEBUG_OP_WRAPPERS} \
                            -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop \
                            -Wl,--wrap,w_query_agentd -Wl,--wrap,legacy_task_process_upgrade_ack ${HASH_OP_WRAPPERS} \
                            -Wl,--wrap,w_mconf_section -Wl,--wrap,access")

list(APPEND remoted_names "test_save_ctrlmsg_thread")
list(APPEND remoted_flags "-Wl,--wrap,_merror -Wl,--wrap,_mwarn -Wl,--wrap,accept -Wl,--wrap,close \
                            -Wl,--wrap,fclose -Wl,--wrap,fcntl -Wl,--wrap,fflush -Wl,--wrap,fgetc \
                            -Wl,--wrap,fgetpos -Wl,--wrap,fgets -Wl,--wrap,fopen -Wl,--wrap,popen -Wl,--wrap,fread \
                            -Wl,--wrap,fseek -Wl,--wrap,fwrite -Wl,--wrap,getpid -Wl,--wrap,remove \
                            -Wl,--wrap,FOREVER -Wl,--wrap,indexed_queue_pop_ex  -Wl,--wrap,indexed_queue_pop_ex \
                            -Wl,--wrap,save_controlmsg -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop \
                            -Wl,--wrap,w_query_agentd")

list(APPEND remoted_names "test_netbuffer")
list(APPEND remoted_flags "-Wl,--wrap,_merror -Wl,--wrap,_mwarn -Wl,--wrap,_mdebug1 -Wl,--wrap,wnet_order -Wl,--wrap,wnotify_modify \
                            -Wl,--wrap,bqueue_push -Wl,--wrap,bqueue_peek -Wl,--wrap,bqueue_drop -Wl,--wrap,bqueue_clear -Wl,--wrap,sleep \
                            -Wl,--wrap,send -Wl,--wrap,pthread_mutex_lock -Wl,--wrap,pthread_mutex_unlock -Wl,--wrap,fcntl -Wl,--wrap,getpid \
                            -Wl,--wrap,bqueue_used -Wl,--wrap,rem_inc_send_discarded -Wl,--wrap,recv -Wl,--wrap,rem_msgpush \
                            -Wl,--wrap,close -Wl,--wrap,rem_setCounter -Wl,--wrap,rem_getCounter \
                            -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop -Wl,--wrap,w_query_agentd")

list(APPEND remoted_names "test_bulk")
list(APPEND remoted_flags "-W -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop -Wl,--wrap,w_query_agentd")

list(APPEND remoted_names "test_sendmsg")
list(APPEND remoted_flags "${DEBUG_OP_WRAPPERS} -Wl,--wrap,OS_IsAllowedID -Wl,--wrap,pthread_mutex_lock -Wl,--wrap,pthread_mutex_unlock \
                            -Wl,--wrap,rwlock_lock_read -Wl,--wrap,rwlock_unlock -Wl,--wrap,CreateSecMSG -Wl,--wrap,nb_queue \
                            -Wl,--wrap,nb_queue_nowait -Wl,--wrap,time \
                            -Wl,--wrap,OS_CheckUpdateKeys -Wl,--wrap,OS_UpdateKeys -Wl,--wrap,rwlock_lock_write \
                            -Wl,--wrap,sendto -Wl,--wrap,fcntl -Wl,--wrap,rem_add_send -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop \
                            -Wl,--wrap,w_query_agentd")

list(APPEND remoted_names "test_remote-config")
list(APPEND remoted_flags "${DEBUG_OP_WRAPPERS} -Wl,--wrap,w_mconf_load -Wl,--wrap,w_mconf_section -Wl,--wrap,getDefine_Int -Wl,--wrap,getDefine_Int_default -Wl,--wrap,get_node_name \
                            -Wl,--wrap,get_cluster_name -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop -Wl,--wrap,w_query_agentd -Wl,--wrap,OS_IsValidIP")

list(APPEND remoted_names "test_remote-state")
list(APPEND remoted_flags "-Wl,--wrap,time -Wl,--wrap,rem_get_input_bytes_used -Wl,--wrap,rem_get_input_max_bytes \
                            -Wl,--wrap,nb_unauthenticated_count \
                            -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop -Wl,--wrap,w_query_agentd")

list(APPEND remoted_names "test_remcom")
list(APPEND remoted_flags "-Wl,--wrap,rem_create_state_json -Wl,--wrap,OS_BindUnixDomain -Wl,--wrap,select -Wl,--wrap,close -Wl,--wrap,accept \
                           -Wl,--wrap,OS_RecvSecureTCP -Wl,--wrap,OS_SendSecureTCP -Wl,--wrap,getRemoteConfig \
                           -Wl,--wrap,assign_group_to_agent -Wl,--wrap,req_sender -Wl,--wrap,getpid \
                           -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop -Wl,--wrap,w_query_agentd \
                           ${DEBUG_OP_WRAPPERS}")

# request.c is included by the test (its dispatcher is static); the request table is real, only the
# keystore lookup, its lock and the answer written back to the local caller are wrapped.
list(APPEND remoted_names "test_request")
list(APPEND remoted_flags "${DEBUG_OP_WRAPPERS} -Wl,--wrap,OS_SendSecureTCP -Wl,--wrap,key_lock_read -Wl,--wrap,key_unlock \
                           -Wl,--wrap,w_get_agent_net_protocol_from_keystore \
                           -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop -Wl,--wrap,w_query_agentd")

list(APPEND remoted_names "test_legacy_merged_sum")
list(APPEND remoted_flags "${DEBUG_OP_WRAPPERS}")

list(APPEND remoted_names "test_queue")
list(APPEND remoted_flags "-Wl,--wrap,rem_inc_recv_discarded -Wl,--wrap,_mdebug2 -Wl,--wrap,_mwarn -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop")

list(APPEND remoted_names "test_agent_metadata_db")
list(APPEND remoted_flags "-W -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop -Wl,--wrap,w_query_agentd")

list(APPEND remoted_names "test_legacy_task_delivery")
list(APPEND remoted_flags "${DEBUG_OP_WRAPPERS} -Wl,--wrap,close -Wl,--wrap,getpid -Wl,--wrap,sleep \
                           ${STDIO_OP_WRAPPERS} -Wl,--wrap,popen \
                           -Wl,--wrap,wfopen \
                           -Wl,--wrap,uhttp_client_new -Wl,--wrap,uhttp_client_free \
                           -Wl,--wrap,uhttp_client_set_response_buffer -Wl,--wrap,uhttp_post \
                           -Wl,--wrap,wdb_get_agent_info -Wl,--wrap,agent_meta_snapshot_str \
                           -Wl,--wrap,req_send_and_wait -Wl,--wrap,key_lock_read -Wl,--wrap,key_unlock \
                           -Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop -Wl,--wrap,w_query_agentd")

list(LENGTH remoted_names count)
math(EXPR count "${count} - 1")
foreach(counter RANGE ${count})
    list(GET remoted_names ${counter} remoted_test_name)
    list(GET remoted_flags ${counter} remoted_test_flags)

    add_executable(${remoted_test_name} ${remoted_test_name}.c
        ${SRC_FOLDER}/unit_tests/wrappers/wazuh/remoted/remoted_module_wrappers.c)

    target_link_libraries(
        ${remoted_test_name}
        ${WAZUHLIB}
        ${WAZUHEXT}
        remoted_lib
        ${TEST_DEPS}
    )

    # secure.c and legacy_task_delivery.c (both in remoted_lib) call the C++ module's extern "C"
    # entry points. The legacy tests don't link libremoted_module.so, so mock them via __wrap_*
    # (defined in wrappers/wazuh/remoted/remoted_module_wrappers.c).
    #
    # Applied to EVERY test in this loop, not per test: remoted_lib is an archive, so any binary
    # linking it pulls in whichever member references these symbols and fails to link without the
    # wrap -- even a test that never calls the code path. Harmless where it is not needed.
    target_link_libraries(
        ${remoted_test_name}
        "-Wl,--wrap,remoted_module_start -Wl,--wrap,remoted_module_stop -Wl,--wrap,remoted_module_tls_ca_matches_leaf -Wl,--wrap,remoted_module_tls_leaf_signer_pem -Wl,--wrap,remoted_module_validate_tls -Wl,--wrap,remoted_module_init_tls_library"
    )

    if(NOT remoted_test_flags STREQUAL " ")
        target_link_libraries(
            ${remoted_test_name}
            ${remoted_test_flags}
        )
    endif()
    add_test(NAME ${remoted_test_name} COMMAND ${remoted_test_name})
endforeach()

# test_legacy_task_delivery reaches agent_metadata_db.c's
# agent_meta_check_version() (directly or via legacy_task_agent_is_pre_v5())
# and needs its own real calls to agent_meta_snapshot_str/
# wdb_get_agent_info to go through this binary's --wrap mocks. Linking that .o only from the
# prebuilt libremoted_lib.a archive left --wrap's substitution unreliable for intra-file calls
# originating in an ARCHIVE member (observed empirically: the real, unwrapped functions ran
# instead of the mocks, segfaulting on the never-initialized agent_meta_map). Compiling
# agent_metadata_db.c directly as an extra source here -- same as remoted_module_wrappers.c above
# -- makes it the first (non-archive) definition the linker resolves against, which reliably
# honors --wrap for every reference project-wide.
