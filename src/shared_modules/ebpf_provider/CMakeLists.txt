cmake_minimum_required(VERSION 3.12.4)

project(rt_engine C)

# eBPF Module (#37396) — standalone, consumer-agnostic engine. Builds two
# artifacts: the compiled BPF object (rt_file.bpf.o, loaded at runtime via
# bpf_object__open_file(), not a generated skeleton) and the userspace
# loader library (librt_engine) exposing rt_open()/rt_poll()/rt_close().
#
# Host FIM whodata and the container event drain each load rt_file.bpf.o
# through this engine, using independent handles.

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(STATUS "eBPF Module (rt_engine) is Linux-only; skipping on ${CMAKE_SYSTEM_NAME}.")
  return()
endif()

if(NOT DEFINED WAZUH_MAIN_PROJECT)
  get_filename_component(SRC_FOLDER ${CMAKE_SOURCE_DIR}/../../ ABSOLUTE)
endif()

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

# ------------------------------------------------------------------------------
# The userspace loader library — always built.
# ------------------------------------------------------------------------------
#
# Plain C with no dependency beyond libdl: libbpf is resolved by dlopen() at
# rt_open() time and its types are shadowed locally (rt_libbpf_shim.h), so this
# compiles anywhere, including build environments with no BPF toolchain and no
# libbpf headers. That is deliberate — the object below may be skipped, but the
# library must never be, or every consumer's link breaks on such a host.

add_library(rt_engine STATIC src/rt_engine.c)
target_include_directories(rt_engine PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

# The shared cgroup hierarchy probe (header-only, no link dependency). PRIVATE:
# it is how this library answers the question internally, not part of what it
# publishes — consumers that need the answer call rt_host_cgroup_v1(), and
# consumers that are not this library include the header themselves.
target_include_directories(rt_engine PRIVATE ${SRC_FOLDER}/shared_modules/common)

# libbpf is dlopen()'d at rt_open() time (see rt_engine.c's top comment) —
# no -lbpf here on purpose. -ldl for dlopen/dlsym/dlclose/dlerror.
#
# pthread is named explicitly, not inherited. ensure_libbpf_loaded() serialises
# the one-shot libbpf binding with a pthread mutex, and before glibc 2.34
# libc.so.6 exports pthread_mutex_lock/unlock as stubs that are NOT thread-safe
# — the real implementations live in libpthread. The agent's package images are
# that old (centos:6, debian:7), so without this the mutex would silently
# degrade to a no-op on exactly the builds that ship, and the race it exists to
# close would still be open. It happens to work today only because every
# consumer is loaded into a process that already uses threads; that is an
# accident of the caller, not a property of this library.
target_link_libraries(rt_engine PUBLIC dl pthread)

# This static library is linked into fimebpf, a SHARED library — without
# PIC, the final link fails ("relocation ... can not be used when making a
# shared object; recompile with -fPIC"), the same reason
# container_baseline's CMakeLists sets this for CONTAINER_BASELINE_IMPL.
set_target_properties(rt_engine PROPERTIES POSITION_INDEPENDENT_CODE ON)

# ------------------------------------------------------------------------------
# The BPF object — built when it can be, skipped when it cannot.
# ------------------------------------------------------------------------------
#
# Three-way gate: prefer the object shipped in the libbpf-bootstrap dependency,
# else compile it if the toolchain AND a vmlinux.h are both available, else skip
# with a diagnostic.
#
# `find_program(... REQUIRED)` is deliberately NOT used. A hard requirement here
# fails at configure time, which breaks the build of the whole agent — including
# in the WSL environment this branch is developed in, where neither clang, nor
# bpftool, nor any vmlinux.h is present. A missing BPF object degrades to
# "eBPF unavailable at runtime", which the engine already handles (rt_open()
# returns NULL); a failed configure degrades to nothing building at all.

# Only the two architectures an object is actually produced for. This used to
# map EVERYTHING that was not aarch64 to x86, which quietly handed a 32-bit
# i386 build an object compiled with -D__TARGET_ARCH_x86 against an x86_64
# vmlinux.h: wrong pt_regs offsets, so it would be installed and then fail to
# load, and that failure is indistinguishable from "this host has no eBPF".
# Anything else now gets no object at all, which is the honest outcome and the
# one the engine already degrades to cleanly.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64")
  set(RT_BPF_ARCH arm64)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
  set(RT_BPF_ARCH x86)
else()
  set(RT_BPF_ARCH "")
endif()

set(RT_BPF_OBJ ${CMAKE_BINARY_DIR}/lib/rt_file.bpf.o)

# PER-ARCHITECTURE: -D__TARGET_ARCH_<arch> decides the pt_regs layout, so an
# x86 object does not load on arm64. Each architecture's libbpf-bootstrap
# tarball carries the object built for it (packages/externals/ebpf/build_ebpf.sh).
set(RT_BPF_SHIPPED ${SRC_FOLDER}/external/libbpf-bootstrap/build/rt_file.bpf.o)

find_program(BPFTOOL_EXECUTABLE bpftool)
find_program(CLANG_EXECUTABLE clang)

# rt_file.bpf.c includes <bpf/bpf_helpers.h> and friends, which come from a
# libbpf development package rather than from this tree (the deps tarball ships
# no headers). Without them clang cannot compile the object.
find_path(RT_LIBBPF_HEADER_DIR bpf/bpf_helpers.h)

# find_program() finding "bpftool" is not the same as having a working bpftool:
# Debian/Ubuntu ship /usr/sbin/bpftool as a kernel-version dispatch stub that
# exits non-zero with "bpftool not found for kernel ..." when no matching
# linux-tools package is installed — which is exactly the case in the WSL
# environment this branch is developed in. Probe it instead of trusting the path,
# and require the kernel BTF it would read.
set(RT_BPFTOOL_USABLE FALSE)
if(BPFTOOL_EXECUTABLE AND EXISTS /sys/kernel/btf/vmlinux)
  execute_process(COMMAND ${BPFTOOL_EXECUTABLE} version
                  RESULT_VARIABLE RT_BPFTOOL_PROBE_RC
                  OUTPUT_QUIET ERROR_QUIET)
  if(RT_BPFTOOL_PROBE_RC EQUAL 0)
    set(RT_BPFTOOL_USABLE TRUE)
  endif()
endif()

# The shipped object is used only if it was built from this tree's sources. An
# extracted external/ is not re-fetched when its ref changes, so after an edit to
# rt_file.bpf.c it would otherwise keep loading the old object.
set(RT_BPF_SHIPPED_CURRENT FALSE)
if(RT_BPF_ARCH AND EXISTS ${RT_BPF_SHIPPED})
  file(SHA256 ${CMAKE_CURRENT_SOURCE_DIR}/bpf/rt_file.bpf.c RT_BPF_SRC_HASH)
  file(SHA256 ${CMAKE_CURRENT_SOURCE_DIR}/include/rt_event_contract.h RT_BPF_ABI_HASH)
  set(RT_BPF_RECORDED_DIGEST "")
  if(EXISTS ${RT_BPF_SHIPPED}.sources.sha256)
    file(READ ${RT_BPF_SHIPPED}.sources.sha256 RT_BPF_RECORDED_DIGEST)
    string(STRIP "${RT_BPF_RECORDED_DIGEST}" RT_BPF_RECORDED_DIGEST)
  endif()
  if(RT_BPF_RECORDED_DIGEST STREQUAL "${RT_BPF_SRC_HASH} ${RT_BPF_ABI_HASH}")
    set(RT_BPF_SHIPPED_CURRENT TRUE)
  else()
    message(WARNING
            "eBPF Module: ${RT_BPF_SHIPPED} was built from a different bpf/rt_file.bpf.c or "
            "include/rt_event_contract.h than this tree, so it is not used.")
  endif()
endif()

if(RT_BPF_SHIPPED_CURRENT)

  message(STATUS "eBPF Module: using the rt_file.bpf.o shipped in libbpf-bootstrap")
  add_custom_command(
    OUTPUT ${RT_BPF_OBJ}
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${RT_BPF_SHIPPED} ${RT_BPF_OBJ}
    COMMAND ${CMAKE_COMMAND} -E env RT_BPF_SYMBOLS_REQUIRED=1
            ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_bpf_symbols.sh ${RT_BPF_OBJ}
    DEPENDS ${RT_BPF_SHIPPED}
            ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_bpf_symbols.sh
    COMMENT "Installing the shipped rt_file.bpf.o")
  add_custom_target(rt_file_bpf_object ALL DEPENDS ${RT_BPF_OBJ})

elseif(RT_BPF_ARCH AND CLANG_EXECUTABLE AND RT_LIBBPF_HEADER_DIR AND RT_BPFTOOL_USABLE)

  # Dumps the BUILD machine's own running-kernel BTF. Works, but the resulting
  # object is most reliable on that same kernel — cross-kernel CO-RE portability
  # of a host-generated header is a real, separate concern.
  set(RT_VMLINUX_INCLUDE_DIR ${CMAKE_CURRENT_BINARY_DIR})
  set(RT_VMLINUX_H ${CMAKE_CURRENT_BINARY_DIR}/vmlinux.h)
  message(STATUS "eBPF Module: compiling rt_file.bpf.o against this host's kernel BTF")
  add_custom_command(
    OUTPUT ${RT_VMLINUX_H}
    COMMAND ${BPFTOOL_EXECUTABLE} btf dump file /sys/kernel/btf/vmlinux format c > ${RT_VMLINUX_H}
    COMMENT "Generating vmlinux.h from the build host's kernel BTF")

  add_custom_command(
    OUTPUT ${RT_BPF_OBJ}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/lib
    # -mcpu=v2: clang 20 defaults to v3, whose BPF_ATOMIC fetch lowering of
    # __sync_fetch_and_add() needs a 5.12 verifier. Everything else here loads
    # from 4.18/5.8, and this object has to as well.
    COMMAND ${CLANG_EXECUTABLE} -O2 -g -target bpf -mcpu=v2 -D__TARGET_ARCH_${RT_BPF_ARCH}
            -I${CMAKE_CURRENT_SOURCE_DIR}/include
            -I${RT_VMLINUX_INCLUDE_DIR}
            -c ${CMAKE_CURRENT_SOURCE_DIR}/bpf/rt_file.bpf.c
            -o ${RT_BPF_OBJ}
    # Asserts that clang inlined every helper and outlined only rt_walk_dentry.
    # A build-time check and not a review item, because what it is checking is a
    # compiler decision: get it wrong and the object loads everywhere except on
    # a legacy RHEL-family kernel, which no CI job load-tests.
    COMMAND ${CMAKE_COMMAND} -E env RT_BPF_SYMBOLS_REQUIRED=1
            ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_bpf_symbols.sh ${RT_BPF_OBJ}
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/bpf/rt_file.bpf.c
            ${CMAKE_CURRENT_SOURCE_DIR}/include/rt_event_contract.h
            ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_bpf_symbols.sh
            ${RT_VMLINUX_H}
    COMMENT "Compiling rt_file.bpf.c (eBPF Module FILE event class hooks)")
  add_custom_target(rt_file_bpf_object ALL DEPENDS ${RT_BPF_OBJ})

else()

  # Not an error: librt_engine still builds and links. rt_open() will simply
  # find no object at runtime and return NULL, which every caller must already
  # handle as "eBPF unavailable".
  set(RT_BPF_SKIP_REASON "")
  if(NOT RT_BPF_ARCH)
    string(APPEND RT_BPF_SKIP_REASON
           " no BPF object is produced for ${CMAKE_SYSTEM_PROCESSOR} (only x86_64 and aarch64);")
  endif()
  if(NOT CLANG_EXECUTABLE)
    string(APPEND RT_BPF_SKIP_REASON " clang not found;")
  endif()
  if(NOT RT_LIBBPF_HEADER_DIR)
    string(APPEND RT_BPF_SKIP_REASON " bpf/bpf_helpers.h not found (no libbpf headers);")
  endif()
  if(NOT RT_BPFTOOL_USABLE)
    string(APPEND RT_BPF_SKIP_REASON " no usable bpftool or no /sys/kernel/btf/vmlinux;")
  endif()
  if(NOT RT_BPF_SHIPPED_CURRENT)
    string(APPEND RT_BPF_SKIP_REASON " no current object at ${RT_BPF_SHIPPED};")
  endif()
  message(STATUS "eBPF Module: skipping rt_file.bpf.o —${RT_BPF_SKIP_REASON} "
                 "librt_engine still builds, rt_open() will report eBPF unavailable at runtime.")
  # An object left by an earlier configure would otherwise still be installed.
  file(REMOVE ${RT_BPF_OBJ})
  add_custom_target(rt_file_bpf_object)

endif()

add_dependencies(rt_engine rt_file_bpf_object)

if(UNIT_TEST)
  # Contract tests: plain C, no gtest, no BPF object, no kernel, no root. They
  # pin the event ABI — which is exchanged by raw memory reinterpretation and so
  # has nothing else checking it — plus rt_open's filter validation, the log
  # seam and the NULL-handle contracts.
  #
  # Deliberately not gtest: these must run wherever the tree builds, and the
  # vendored googletest cannot configure under CMake 4.x (it still declares
  # cmake_minimum_required(2.8.12)). A dependency-free binary sidesteps that
  # entirely.
  #
  # Still missing, and needing a fake libbpf: every rt_open path past the filter
  # check, the per-event ABI rejection inside the ring-buffer callback, and link
  # teardown accounting (11-ebpf-provider-import-plan.md §11.9 item 9, §11.10).
  add_executable(rt_engine_contract_test test/rt_engine_contract_test.c)
  target_link_libraries(rt_engine_contract_test rt_engine)
  # rt_engine keeps the shared probe PRIVATE, so the test includes it directly
  # — which is what lets it assert the two agree rather than trusting that
  # they do.
  target_include_directories(rt_engine_contract_test PRIVATE ${SRC_FOLDER}/shared_modules/common)
  add_test(NAME rt_engine_contract_test COMMAND rt_engine_contract_test)
  set_tests_properties(rt_engine_contract_test PROPERTIES LABELS "ebpf_provider")
endif()
