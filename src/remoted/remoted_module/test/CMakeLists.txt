cmake_minimum_required(VERSION 3.12.4)

project(remoted_module_tests)

include_directories(${SRC_FOLDER}/external/googletest/googletest/include/)
include_directories(${SRC_FOLDER}/external/googletest/googlemock/include/)

link_directories(${SRC_FOLDER}/external/googletest/lib/)

set(UNIT_SRC_DIR ${CMAKE_CURRENT_LIST_DIR}/unit)

# CONFIGURE_DEPENDS: a test file added or removed is picked up by the next build, without a manual
# configure step (an existing build tree would otherwise keep compiling the old list).
file(GLOB UNIT_SRC_FILES CONFIGURE_DEPENDS ${UNIT_SRC_DIR}/*.cpp)

add_executable(remoted_module_utest ${UNIT_SRC_FILES})

target_link_libraries(
  remoted_module_utest
  debug gtestd
  debug gmockd
  debug gtest_maind
  debug gmock_maind
  optimized gtest
  optimized gmock
  optimized gtest_main
  optimized gmock_main
  remoted_module
  pthread
  # shutdownRace_test.cpp drives a real TLS client (asio::ssl) against a live RestinioHttpServer;
  # remoted_module links ssl/crypto PRIVATE (via ext_restinio), so this target needs its own link.
  ssl
  crypto
  # zstdDecoder_test.cpp's format-confusion test (a gzip stream fed to the zstd decoder) builds a
  # gzip fixture via zlib's deflate() directly (gzipTestHelper.hpp) -- production no longer uses
  # zlib at all (gzip support was removed), so this test-only need gets its own explicit link.
  ext_zlib
  # authGateway_test.cpp/zstdDecoder_test.cpp build zstd fixtures directly with ZSTD_compress();
  # remoted_module links ext_zstd PRIVATE, so this target needs its own link too.
  ext_zstd
  # The metrics tests instantiate their own wazuh::metrics::Manager and dumpJson(); remoted_module
  # links wazuh_metrics PRIVATE (static), so this target needs its own link (which also propagates
  # the <wazuh_metrics/...> include dir the control/ and scanvd/ metric headers pull in).
  wazuh_metrics
  # jwtCppSpike_test.cpp (and the JWT auth tests) include <jwt-cpp/jwt.h> directly; remoted_module
  # links ext_jwt_cpp PRIVATE, so this target needs its own link too.
  ext_jwt_cpp
  # caCertificateSource_test.cpp/httpServer_test.cpp call ca_bundle::parseBundle() and the X509Ptr
  # re-exported by tlsCertificateStatus.hpp; remoted_module links shared_modules/ca_bundle PRIVATE,
  # so this target needs its own link (which also propagates its include directory).
  ca_bundle
  # The test fakes' server (udsHttpTestServer.hpp) runs on uds_http_server, as the real services do.
  # remoted_module embeds the archive with its symbols local (makeUdsHttpServer() is not exported), so
  # this target links its own private copy, which also propagates the <uds_http_server/...> include
  # dir agentGroupsRoute_test.cpp uses; testLogSink.cpp is that copy's log sink.
  wazuh_uds_http_server)

target_include_directories(
  remoted_module_utest
  PRIVATE ${CMAKE_CURRENT_LIST_DIR}/../include
          ${CMAKE_CURRENT_LIST_DIR}/../src # submodule headers by prefix: auth/, endpoints/, http_server/
          ${SRC_FOLDER}/shared_modules/utils # loggerHelper.h, singleton.hpp
          ${SRC_FOLDER}/shared_modules/common
          ${SRC_FOLDER}/external/cJSON
          # asioUdsHttpClient_test.cpp includes standalone-Asio headers directly; remoted_module
          # only gets them via ext_restinio, linked PRIVATE (not propagated to this target).
          ${SRC_FOLDER}/external/asio/include
          # statelessEndpoint_test.cpp includes RapidJSON headers directly; same PRIVATE-linkage gap.
          ${SRC_FOLDER}/external/rapidjson/include
          # control/*.hpp include "json.hpp" (nlohmann); remoted_module gets that dir PRIVATE so
          # the utest translation units need it added here too.
          ${SRC_FOLDER}/external/nlohmann)

# One binary, two tests: the agent listener's wire matrix (live TLS listeners, holds and deadlines) and
# everything else. The matrix's filter is written once; the other test runs its negation, so the two
# select every case exactly once. WIRE_MATRIX_GATE makes the matrix's own checks (wireCases_test.cpp)
# fail when the filter leaves out -- or adds -- any case its manifest names, or selects none.
set(REMOTED_WIRE_MATRIX_FILTER "WireTlsClientTest.*:WireCasesTest.*:AgentSlotReleaseTest.*:*AgentWire*")
add_test(NAME remoted_module_wire_utest COMMAND remoted_module_utest --gtest_filter=${REMOTED_WIRE_MATRIX_FILTER})
add_test(NAME remoted_module_utest COMMAND remoted_module_utest --gtest_filter=-${REMOTED_WIRE_MATRIX_FILTER})
# Measured in a Debug build: the wire matrix about 175 s and the rest about 320 s without sanitizers;
# about 180 s and about 335 s under ASAN. The TIMEOUT is not a budget: it is a backstop, so a parked
# thread (gated fixtures, server pools, a hold never released) ends in a kill + failure, never an
# endless hang.
set_tests_properties(remoted_module_wire_utest PROPERTIES LABELS remoted_module_utest TIMEOUT 600 ENVIRONMENT
                                                          WIRE_MATRIX_GATE=1)
set_tests_properties(remoted_module_utest PROPERTIES LABELS remoted_module_utest TIMEOUT 600)
