cmake_minimum_required(VERSION 3.10)
project(fim_ebpf_whodata_test)

if(FSANITIZE)
    set(CMAKE_CXX_FLAGS_DEBUG "-g -fsanitize=address,leak,undefined")
else()
    set(CMAKE_CXX_FLAGS_DEBUG "-g --coverage")
endif()

set(CMAKE_CXX_STANDARD 17)

include_directories(${SRC_FOLDER}/external/googletest/googletest/include/)
include_directories(${SRC_FOLDER}/external/googletest/googlemock/include/)
include_directories(${SRC_FOLDER}/headers/)
# healthcheck_event_test.cpp compiles bpf/rt_file.bpf.c on the host, with stubs, to drive
# the real operation bookkeeping (begin_operation/submit_done) without a kernel.
include_directories(${SRC_FOLDER}/shared_modules/ebpf_provider/)
link_directories(${SRC_FOLDER}/external/googletest/lib/)

set(TEST_FILES
    ebpf_whodata_test.cpp
    healthcheck_event_test.cpp
    pop_event_test.cpp
)


# Create an executable for each test file
foreach(TEST_FILE ${TEST_FILES})
    get_filename_component(TEST_NAME "${TEST_FILE}" NAME_WE)
    add_executable("${TEST_NAME}" "${TEST_FILE}")
    target_link_libraries(${TEST_NAME}
        debug gtestd
        debug gmockd
        debug gtest_maind
        debug gmock_maind
        optimized gtest
        optimized gmock
        optimized gtest_main
        optimized gmock_main
        pthread
        fimebpf
    )

    # libfimebpf.so inherits -fsanitize from the agent/unit-test build, which is a
    # separate CMake configure from this test; link the runtime unconditionally so
    # its __asan_/__ubsan_ symbols always resolve. Harmless when the lib has none.
    target_link_libraries(${TEST_NAME}
        -fsanitize=address
        -fsanitize=undefined
    )

    add_test(NAME ${TEST_NAME}
    COMMAND ${TEST_NAME})
    set_tests_properties(${TEST_NAME} PROPERTIES LABELS "syscheckd")
endforeach()
