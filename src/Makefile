# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#

uname_S := $(shell sh -c 'uname -s 2>/dev/null || echo not')
uname_P := $(shell sh -c 'uname -p 2>/dev/null || echo not')
uname_R := $(shell sh -c 'uname -r 2>/dev/null || echo not')
uname_V := $(shell sh -c 'uname -v 2>/dev/null || echo not')
uname_M := $(shell sh -c 'uname -m 2>/dev/null || echo not')

# Accept both "server" and "manager" as equivalent targets
ifeq (${TARGET},server)
override TARGET := manager
endif

ifeq (${TARGET}, winagent)
WAZUH_LIB_OUTPUT_PATH := build/lib/
STRIP_TOOL := i686-w64-mingw32-strip
libstdc++_path := $(shell sh -c 'i686-w64-mingw32-g++-posix --print-file-name=libstdc++-6.dll 2>/dev/null || echo not')
LIBSTDCPP_NAME := libstdc++-6.dll
libgcc_s_path := $(shell sh -c 'i686-w64-mingw32-g++-posix --print-file-name=libgcc_s_dw2-1.dll 2>/dev/null || echo not')
LIBGCC_S_NAME := libgcc_s_dw2-1.dll
else
WAZUH_LIB_OUTPUT_PATH := build/lib/
libstdc++_path := $(shell sh -c 'g++ --print-file-name=libstdc++.so.6 2>/dev/null || echo not')
libgcc_s_path := $(shell sh -c 'g++ --print-file-name=libgcc_s.so.1 2>/dev/null || echo not')
LIBSTDCPP_NAME := libstdc++.so.6
LIBGCC_S_NAME := libgcc_s.so.1
STRIP_TOOL := strip
# The precompiled C++ dependencies of the manager need the libstdc++ of the compiler that built them, which
# `make deps` leaves in external/gcc-runtime. Where this system's is older (its newest GLIBCXX version is lower),
# the delivered one takes its place: on the link line, in build/lib and so in the installation.
GCC_RUNTIME_SUBDIR := external/gcc-runtime
ifeq (${TARGET},manager)
ifneq (,$(wildcard ${GCC_RUNTIME_SUBDIR}/${LIBSTDCPP_NAME}))
glibcxx_of = grep -aoE "GLIBCXX_3\.4\.[0-9]+" "$(1)" 2>/dev/null | sort -uV | tail -n 1
USE_GCC_RUNTIME := $(shell host=$$($(call glibcxx_of,${libstdc++_path})); ours=$$($(call glibcxx_of,${GCC_RUNTIME_SUBDIR}/${LIBSTDCPP_NAME})); \
	[ -n "$$ours" ] && [ "$$host" != "$$ours" ] && [ "$$(printf '%s\n' "$$host" "$$ours" | sort -V | tail -n 1)" = "$$ours" ] && echo yes)
ifeq (${USE_GCC_RUNTIME},yes)
libstdc++_path := $(CURDIR)/${GCC_RUNTIME_SUBDIR}/${LIBSTDCPP_NAME}
libgcc_s_path := $(CURDIR)/${GCC_RUNTIME_SUBDIR}/${LIBGCC_S_NAME}
override LDFLAGS := -L$(CURDIR)/${GCC_RUNTIME_SUBDIR} $(filter-out -L$(CURDIR)/${GCC_RUNTIME_SUBDIR},${LDFLAGS})
export LDFLAGS
endif
endif
endif
endif

ifeq (, $(filter ${libstdc++_path}, not ${LIBSTDCPP_NAME}))
ifeq (, $(filter ${libgcc_s_path}, not ${LIBGCC_S_NAME}))
CPPLIBDEPS := ${WAZUH_LIB_OUTPUT_PATH}${LIBSTDCPP_NAME} ${WAZUH_LIB_OUTPUT_PATH}${LIBGCC_S_NAME}
endif
endif

HAS_CHECKMODULE = $(shell command -v checkmodule > /dev/null && echo YES)
HAS_SEMODULE_PACKAGE = $(shell command -v semodule_package > /dev/null && echo YES)

ROUTE_PATH := $(shell pwd)
EXTERNAL_JSON=external/cJSON/
EXTERNAL_ZLIB=external/zlib/
EXTERNAL_SQLITE=external/sqlite/
EXTERNAL_OPENSSL=external/openssl/
EXTERNAL_LIBYAML=external/libyaml/
EXTERNAL_CURL=external/curl/
EXTERNAL_AUDIT=external/audit-userspace/
EXTERNAL_LIBFFI=external/libffi/
EXTERNAL_LIBPLIST=external/libplist/
EXTERNAL_CPYTHON=external/cpython/
EXTERNAL_BZIP2=external/bzip2/
EXTERNAL_GOOGLE_TEST=external/googletest/
EXTERNAL_GOOGLE_BENCHMARK=external/benchmark/
EXTERNAL_ROCKSDB=external/rocksdb/
EXTERNAL_RE2=external/re2/
EXTERNAL_ABSEILCPP=external/abseil-cpp/
EXTERNAL_FLATBUFFERS=external/flatbuffers/
EXTERNAL_FMT=external/fmt/
EXTERNAL_SPDLOG=external/spdlog/
EXTERNAL_YAMLCPP=external/yaml-cpp/
EXTERNAL_PUGIXML=external/pugixml/
EXTERNAL_MAXMINDDB=external/libmaxminddb/
EXTERNAL_PROTOBUF=external/protobuf/
EXTERNAL_DATE=external/date/
EXTERNAL_SIMDJSON=external/simdjson/
EXTERNAL_LUA=external/lua/
EXTERNAL_LIBPCRE2=external/libpcre2/
EXTERNAL_PROCPS=external/procps/
EXTERNAL_LIBDB=external/libdb/build_unix/
EXTERNAL_JEMALLOC=external/jemalloc/
EXTERNAL_RPM=external/rpm/
EXTERNAL_POPT=external/popt/
EXTERNAL_DBUS=external/dbus/
EXTERNAL_LLHTTP=external/llhttp/
# XXX Becareful NO EXTRA Spaces here
ifeq ($(TARGET),manager)
WAZUH_USER?=wazuh-manager
WAZUH_GROUP?=wazuh-manager
else
WAZUH_USER?=wazuh
WAZUH_GROUP?=wazuh
endif
USE_INOTIFY=no
USE_BIG_ENDIAN=no
USE_AUDIT=no
DISABLE_JEMALLOC?=no
IMAGE_TRUST_CHECKS?=1
CA_NAME?=Microsoft Identity Verification Root Certificate Authority 2020
HTTP_REQUEST_BRANCH?=46c68833712c83c719da04b8244798ec8fa85895

# The `# deps-recipe` blocks hold what reaches the external dependencies build and go into their pool keys
# (packages/externals/deps.py); an option that changes how the dependencies compile goes inside one. The test,
# Debug and sanitizer options stay out: the pool is always built without them (packages/externals/build_external.sh).
# deps-recipe: begin
ifeq (${TARGET},winagent)
CMAKE_OPTS=-DCMAKE_SYSTEM_NAME=Windows -DCMAKE_C_COMPILER=${MING_BASE}${CC}$(if $(filter gcc,${CC}),-posix) -DCMAKE_CXX_COMPILER=${MING_BASE}${CXX} -DEVENTCHANNEL_SUPPORT=ON
endif
# deps-recipe: end

ifneq (,$(filter ${TEST},YES yes y Y 1))
WAZUH_TEST=-DUNIT_TEST=ON
endif
ifneq (,$(filter ${TEST},YES yes y Y 1)$(filter $(ENGINE_TEST),YES yes y Y 1))
ifeq ($(TEST),)
  CMAKE_ENGINE_OPTS = -DWAZUH_ENGINE_TEST=ON
else
  $(warning TEST is defined; skipping CMake engine test option)
endif
endif
ifneq (,$(filter ${FSANITIZE},YES yes y Y 1))
CMAKE_OPTS+=-DFSANITIZE=ON
endif
ifneq (,$(filter ${TSANITIZE},YES yes y Y 1))
CMAKE_OPTS+=-DTSANITIZE=ON
endif
ifneq (,$(filter ${EXTERNAL_SANITIZE},YES yes y Y 1))
CMAKE_OPTS+=-DEXTERNAL_SANITIZE=ON
endif
ifneq (,$(filter ${ENGINE_TSAN},YES yes y Y 1))
CMAKE_OPTS+=-DENGINE_ENABLE_TSAN=ON
endif
ifneq (,$(filter ${DISABLE_JEMALLOC},YES yes y Y 1))
CMAKE_OPTS+=-DDISABLE_JEMALLOC=ON
endif
ifneq (,$(filter ${USE_BIG_ENDIAN},YES yes y Y 1))
CMAKE_OPTS+=-DOS_BIG_ENDIAN=ON
endif
CMAKE_OPTS+=-DCA_NAME='${CA_NAME}' -DIMAGE_TRUST_CHECKS=${IMAGE_TRUST_CHECKS}
ifneq (${TARGET},winagent)
ifneq (,$(filter ${USE_INOTIFY},YES auto yes y Y 1))
CMAKE_OPTS+=-DINOTIFY_ENABLED=ON
else ifeq (${uname_S},Linux)
CMAKE_OPTS+=-DINOTIFY_ENABLED=ON
endif
ifneq (,$(filter ${USE_AUDIT},YES yes y Y 1))
CMAKE_OPTS+=-DENABLE_AUDIT=ON
else ifeq (${TARGET},agent)
# Auto-enable audit only on the Linux agent: whodata/FIM (syscheckd) is the
# sole consumer and it is an agent-only component, so the server neither needs
# the ENABLE_AUDIT code path in shared/src/audit_op.c nor the libaudit dep.
ifeq (${uname_S},Linux)
CMAKE_OPTS+=-DENABLE_AUDIT=ON
endif
endif
endif
ifneq (,$(filter ${DEBUG},YES yes y Y 1))
WAZUH_RELEASE_TYPE=-DCMAKE_BUILD_TYPE=Debug
endif

ifeq (${COVERITY}, YES)
	export COVERITY_UNSUPPORTED_COMPILER_INVOCATION=1
endif

ifneq ($(HAS_CHECKMODULE),)
ifneq ($(HAS_SEMODULE_PACKAGE),)
USE_SELINUX=yes
else
USE_SELINUX=no
endif
else
USE_SELINUX=no
endif

ifeq (${TARGET},manager)
override USE_SELINUX := no
endif
# deps-recipe: begin

ifneq (${TARGET},winagent)
ifeq (${uname_S},Linux)
		PRECOMPILED_OS:=linux
		CC?=gcc
else
ifeq (${uname_S},Darwin)
	PRECOMPILED_OS:=darwin
else
	    # Unknow platform
endif # Darwin
endif # Linux
else
		PRECOMPILED_OS:=windows
endif # winagent

# Check if symbol table should be included in release
ifeq (${uname_S},Linux)
	SYMBOLS_IN_RELEASE = YES
else ifeq (${uname_S},Darwin)
	SYMBOLS_IN_RELEASE = YES
else ifeq (${TARGET},winagent)
	SYMBOLS_IN_RELEASE = YES
endif

ifneq (,$(SYMBOLS_IN_RELEASE))
	CMAKE_OPTS+=-DCMAKE_SYMBOLS_IN_RELEASE=ON
endif

# deps-recipe: end
MAKECOLOR="\033[32;1m"
ENDCOLOR="\033[0m"

ifeq (,$(filter ${V},YES yes y Y 1))
	QUIET_NOTICE  = @printf '%b' ${MAKECOLOR} 1>&2;
	QUIET_ENDCOLOR= @printf '%b' ${ENDCOLOR} 1>&2;
endif
# deps-recipe: begin

MING_BASE:=
ifeq (${TARGET}, winagent)
CC=gcc
ifeq (${TARGET}, winagent)
CXX=g++-posix
else
CXX=g++
endif

ifneq (,$(shell which amd64-mingw32msvc-gcc))
	ifeq (${CC}, gcc)
		MING_BASE:=amd64-mingw32msvc-
	else
		MING_BASE:=
	endif
else
ifneq (,$(shell which i686-pc-mingw32-gcc))
	ifeq (${CC}, gcc)
		MING_BASE:=i686-pc-mingw32-
	else
		MING_BASE:=
	endif
else
ifneq (,$(shell which i686-w64-mingw32-gcc))
	ifeq (${CC}, gcc)
		MING_BASE:=i686-w64-mingw32-
	else
		MING_BASE:=
	endif
else
$(error No windows cross-compiler found!) #MING_BASE:=unknown-
endif
endif
endif
endif #winagent
# deps-recipe: end

####################
#### Target ########
####################

ifndef TARGET
	TARGET=failtarget
endif # TARGET

.PHONY: build
build: ${TARGET}
ifneq (${TARGET},failtarget)
	${MAKE} settings
	@echo
	${QUIET_NOTICE}
	@echo "Done building ${TARGET}"
	${QUIET_ENDCOLOR}
endif
	@echo

.PHONY: failtarget
failtarget:
	@echo "TARGET is required: "
	@echo "   make TARGET=manager   to build the manager"
	@echo "   make TARGET=agent    to build the unix agent"
	@echo "   make TARGET=winagent to build the windows agent"

.PHONY: help
help: failtarget
	@echo
	@echo "General options: "
	@echo "   make V=yes                   						Display full compiler messages. Allowed values are 1, yes, YES, y and Y, otherwise, the flag is ignored"
	@echo "   make DEBUG=yes               						Build with symbols and without optimization. Allowed values are 1, yes, YES, y and Y, otherwise, the flag is ignored"
	@echo "   make INSTALLDIR=/path        						Wazuh's installation path. Mandatory when compiling the python interpreter from sources using PYTHON_SOURCE."
	@echo "   make DEPS_POOL_URL           						Set the URL of the dependency pool that the refs of deps.lock.mk are read from"
	@echo "   make EXTERNAL_SRC_ONLY=yes   						Combined with 'deps', it downloads only the external source code to be compiled as part of Wazuh building."
	@echo "   make USE_INOTIFY=yes         						Build with inotify support. Allowed values are auto, 1, yes, YES, y and Y, otherwise, the flag is ignored"
	@echo "   make USE_BIG_ENDIAN=yes      						Build with big endian support. Allowed values are 1, yes, YES, y and Y, otherwise, the flag is ignored"
	@echo "   make USE_SELINUX=yes         						Build with SELinux policies (agent only: forced to no for the manager). Allowed values are 1, yes, YES, y and Y, otherwise, the flag is ignored"
	@echo "   make USE_AUDIT=yes           						Build with audit service support. Allowed values are 1, yes, YES, y and Y, otherwise, the flag is ignored"
	@echo "   make ENGINE_TSAN=yes         						Build the engine (and its tests, with ENGINE_TEST) with ThreadSanitizer. It stays in the CMake cache, and the configure fails in a build tree where the engine's AddressSanitizer is cached on (a TEST configure turns it on and nothing turns it off). Allowed values are 1, yes, YES, y and Y, otherwise, the flag is ignored"
	@echo "   make DISABLE_JEMALLOC=yes    						Not to link jemalloc into the daemons (it is still fetched, built and installed). Allowed values are 1, yes, YES, y, and Y, otherwise, the flag is ignored"
	@echo "   make OPTIMIZE_CPYTHON=yes    						Enable this flag to optimize the python interpreter build, which is performed when used PYTHON_SOURCE. Allowed values are 1, yes, YES, y and Y, otherwise, the flag is ignored"
	@echo "   make PYTHON_SOURCE=yes       						Used along the deps target. Downloads the sources needed to build the python interpreter. Allowed values are 1, yes, YES, y and Y, otherwise, the flag is ignored"
	@echo "   make IMAGE_TRUST_CHECKS=1     					This flag controls the dll and exe files signature verification mechanism. Allowed values are 0 (disabled), 1 (warning only) and 2 (full enforce). The default value is 1."
	@echo "   make CA_NAME="Microsoft Identity Verification Root Certificate Authority 2020" 		This flag controls the CA name used to verify the dll and exe files signature. The default value is Microsoft Identity Verification Root Certificate Authority 2020."
	@echo "   make deps HTTP_REQUEST_BRANCH=main 				Build dependencies for http-request tool from selected branch/tag only if submodule isn't checked out, valid at make deps stage. Allowed values are any existing branch/tag."
	@echo
	@echo "User options: "
	@echo "   make WAZUH_GROUP=wazuh       Set wazuh group"
	@echo "   make WAZUH_USER=wazuh        Shown by 'make settings'; only WAZUH_GROUP is used (chown of the bundled Python)"
	@echo
	@echo "Examples: Client with debugging enabled"
	@echo "   make TARGET=agent DEBUG=yes"

.PHONY: settings
settings:
	@echo
	@echo "General settings:"
	@echo "    TARGET:             ${TARGET}"
	@echo "    V:                  ${V}"
	@echo "    DEBUG:              ${DEBUG}"
	@echo "    INSTALLDIR:         ${INSTALLDIR}"
	@echo "    DEPS_POOL_URL:      ${DEPS_POOL_URL}"
	@echo "    EXTERNAL_SRC_ONLY:  ${EXTERNAL_SRC_ONLY}"
	@echo "    HTTP_REQUEST_BRANCH:${HTTP_REQUEST_BRANCH}"
	@echo "    ENGINE_TSAN:        ${ENGINE_TSAN}"
	@echo "User settings:"
	@echo "    WAZUH_GROUP:        ${WAZUH_GROUP}"
	@echo "    WAZUH_USER:         ${WAZUH_USER}"
	@echo "USE settings:"
	@echo "    USE_INOTIFY:        ${USE_INOTIFY}"
	@echo "    USE_BIG_ENDIAN:     ${USE_BIG_ENDIAN}"
	@echo "    USE_SELINUX:        ${USE_SELINUX}"
	@echo "    USE_AUDIT:          ${USE_AUDIT}"
	@echo "    IMAGE_TRUST_CHECKS: ${IMAGE_TRUST_CHECKS}"
	@echo "    CA_NAME:            ${CA_NAME}"
	@echo "Compiler:"
	@echo "    CC                ${CC}"
	@echo "    MAKE              ${MAKE}"

BUILD_CMAKE_PROJECTS+=build_wazuh_cmake

${WAZUH_LIB_OUTPUT_PATH}${LIBSTDCPP_NAME}: ${libstdc++_path}
	mkdir -p ${WAZUH_LIB_OUTPUT_PATH}
	cp $< $@
	${STRIP_TOOL} -x $@

${WAZUH_LIB_OUTPUT_PATH}${LIBGCC_S_NAME}: ${libgcc_s_path}
	mkdir -p ${WAZUH_LIB_OUTPUT_PATH}
	cp $< $@
	${STRIP_TOOL} -x $@

.PHONY: server manager agent selinux

ifeq (${MAKECMDGOALS},server)
$(error Do not use 'server' directly, use 'TARGET=manager')
endif
server manager: ${CPPLIBDEPS}
	${MAKE} ${BUILD_CMAKE_PROJECTS}

ifeq (${MAKECMDGOALS},agent)
$(error Do not use 'agent' directly, use 'TARGET=agent')
endif

agent: ${CPPLIBDEPS}
	${MAKE} ${BUILD_CMAKE_PROJECTS}

ifneq (,$(filter ${USE_SELINUX},YES yes y Y 1))
SELINUX_MODULE=selinux/wazuh.mod
SELINUX_ENFORCEMENT=selinux/wazuh.te
SELINUX_FILECONTEXT=selinux/wazuh.fc
SELINUX_POLICY=selinux/wazuh.pp
agent: selinux

selinux: $(SELINUX_POLICY)

$(SELINUX_POLICY): $(SELINUX_MODULE) $(SELINUX_FILECONTEXT)
	semodule_package -o $@ -m $(SELINUX_MODULE) -f $(SELINUX_FILECONTEXT)

$(SELINUX_MODULE): $(SELINUX_ENFORCEMENT)
	checkmodule -M -m -o $@ $?
endif

ifeq (${MAKECMDGOALS},winagent)
$(error Do not use 'winagent' directly, use 'TARGET=winagent')
endif
.PHONY: winagent
winagent: ${WAZUH_LIB_OUTPUT_PATH}${LIBGCC_S_NAME} ${WAZUH_LIB_OUTPUT_PATH}${LIBSTDCPP_NAME}
	${MAKE} ${BUILD_CMAKE_PROJECTS}
	cd win32/ && ./unix2dos.pl ossec.conf > default-ossec.conf
	cd win32/ && ./unix2dos.pl help.txt > help_win.txt
	cd win32/ && ./unix2dos.pl ../../etc/internal_options.conf > internal_options.conf
	cd win32/ && ./unix2dos.pl ../../etc/local_internal_options-win.conf > default-local_internal_options.conf
	cd win32/ && ./unix2dos.pl ../../LICENSE > LICENSE.txt
	cd win32/ && ./unix2dos.pl ../../VERSION.json > VERSION.json

#### Wazuh cmake ###

build_wazuh_cmake:
	mkdir -p build && cd build && cmake .. -DTARGET=${TARGET} ${CMAKE_OPTS} ${WAZUH_RELEASE_TYPE} ${WAZUH_TEST} ${CMAKE_ENGINE_OPTS} && ${MAKE}

####################
#### External ######
####################

# deps-recipe: begin
# Build all external dependencies
.PHONY: build-external
build-external:
	@echo "Building external dependencies for TARGET=${TARGET}..."
	mkdir -p build && cd build && cmake .. -DTARGET=${TARGET} ${CMAKE_OPTS} ${WAZUH_RELEASE_TYPE} ${WAZUH_TEST} ${CMAKE_ENGINE_OPTS}
	cd build/external && $(MAKE) all
# deps-recipe: end

TAR := tar -xf
GUNZIP := gunzip
GZIP := gzip
CURL := curl -so
TZDATA_CURL_FLAGS := -fsS --retry 5 --retry-delay 2 --connect-timeout 20 --max-time 300
ifneq (,$(shell curl --help all 2>/dev/null | grep -F -- '--retry-connrefused'))
	TZDATA_CURL_FLAGS += --retry-connrefused
endif
ifneq (,$(shell curl --help all 2>/dev/null | grep -F -- '--retry-all-errors'))
	TZDATA_CURL_FLAGS += --retry-all-errors
endif
TZDATA_CURL := curl $(TZDATA_CURL_FLAGS) -o
# Curl for every ref-based download below -- indexer templates and WCS flat files. Distinct from
# $(CURL) above in that it retries and fails on an HTTP error status instead of writing the error
# page to the output file, which is what makes the ref-fallback loops work: they depend on a 404
# being a non-zero exit.
FETCH_CURL_FLAGS := -fsS --retry 5 --retry-delay 2 --connect-timeout 20 --max-time 300
ifneq (,$(shell curl --help all 2>/dev/null | grep -F -- '--retry-connrefused'))
	FETCH_CURL_FLAGS += --retry-connrefused
endif
ifneq (,$(shell curl --help all 2>/dev/null | grep -F -- '--retry-all-errors'))
	FETCH_CURL_FLAGS += --retry-all-errors
endif
FETCH_CURL := curl $(FETCH_CURL_FLAGS) -o
# Retry all failures except a missing ref. curl --retry-all-errors also retries 404s.
define fetch_ref
( attempts=0; while :; do \
  code=$$(curl -fsS --connect-timeout 20 --max-time 300 -w '%{http_code}' -o $(1) $(CACERT_OPT) "$(2)"); rc=$$?; \
  [ $$rc -eq 0 ] && exit 0; \
  [ $$rc -eq 22 ] && [ "$$code" = 404 ] && exit $$rc; \
  [ $$attempts -ge 5 ] && exit $$rc; \
  attempts=$$((attempts + 1)); sleep 2; \
done )
endef
# Curl for the dependency pool: it retries transient errors but not a 403/404, which is how a missing
# precompiled tarball looks, so the fallback to the sources is immediate. A stalled transfer, not a
# slow one, is what fails: the cpython sources are about 175 MB.
POOL_CURL_FLAGS := -fsS --retry 5 --retry-delay 2 --connect-timeout 20 --speed-limit 1024 --speed-time 60
ifneq (,$(shell curl --help all 2>/dev/null | grep -F -- '--retry-connrefused'))
	POOL_CURL_FLAGS += --retry-connrefused
endif
POOL_CURL := curl $(POOL_CURL_FLAGS) -o
# Every dependency is downloaded from $(DEPS_POOL_URL)/<ref>/, with its ref from deps.lock.mk.
include $(dir $(lastword $(MAKEFILE_LIST)))deps.lock.mk
DEPS_POOL_URL ?= https://packages.wazuh.com/deps/pool
dep_url = $(DEPS_POOL_URL)/$(or $(DEP_REF_$(1)),$(error $(1): no DEP_REF_$(1) in deps.lock.mk; run packages/externals/deps.py lock))/$(2)
dep_failed = { printf "\033[31m[-] Dependency %s failed installation\033[0m\n" "$(1)"; exit 1; }
CPYTHON := cpython
PYTHON_SOURCE := no

ifneq (${TARGET}, winagent)
ifneq (,$(filter ${uname_S},Linux Darwin))
	cpu_arch := ${uname_M}
ifneq (,$(filter ${cpu_arch},x86_64 amd64))
	PRECOMPILED_ARCH := /amd64
else
ifneq (,$(filter ${cpu_arch},i386 i686))
	PRECOMPILED_ARCH := /i386
else
ifneq (,$(filter ${cpu_arch},aarch64 arm64))
	PRECOMPILED_ARCH := /aarch64
else
ifneq (,$(filter ${cpu_arch},armv8l armv7l arm32 armhf))
	PRECOMPILED_ARCH := /arm32
else
ifneq (,$(filter ${cpu_arch},ia64))
	PRECOMPILED_ARCH := /ia64
else
	PRECOMPILED_ARCH := /${uname_P}
endif
endif
endif
endif
endif
else
    cpu_arch := ${uname_M}
ifneq (,$(filter ${cpu_arch},unknown Unknown not))
	cpu_arch := ${uname_P}
endif
	PRECOMPILED_ARCH := /${cpu_arch}
endif
endif

# Define CPYTHON pre-compile
CPYTHON_ARCHIVE := cpython_x86_64
ifeq ($(PRECOMPILED_ARCH),/aarch64)
	CPYTHON_ARCHIVE := cpython_arm64
else
	CPYTHON_ARCHIVE := cpython_x86_64
endif

ifeq (,$(filter ${EXTERNAL_SRC_ONLY},YES yes y Y 1))
# If EXTERNAL_SRC_ONLY=YES is not defined, lets look for the precompiled lib
PRECOMPILED_RES := $(PRECOMPILED_OS)$(PRECOMPILED_ARCH)
endif

# Universal dependencies (all platforms, all targets).
#
# bzip2, googletest and benchmark are build-time requirements on every target,
# so they stay unconditional even though not every target links them:
#   - bzip2: shared.h pulls in shared/include/bzip2_op.h, which includes
#     <bzlib.h> unconditionally (the bzip2 unit-test wrapper needs the header
#     too). Only non-Windows targets actually link libbz2 -- external/CMakeLists
#     builds ext_bzip2 under NOT IS_WINDOWS, and the server additionally builds
#     rocksdb WITH_BZ2.
#   - googletest/benchmark: the published per-(os,arch) dependency bundle is
#     shared by the unit-test CI, whose deps step runs `make deps TARGET=...`
#     WITHOUT TEST=1 and only enables tests at build time. Gating these behind a
#     TEST flag drops them from that bundle and breaks every test build (#36247).
EXTERNAL_RES := cJSON openssl zlib sqlite libyaml curl libpcre2 nlohmann flatbuffers bzip2 zstd googletest benchmark jwt-cpp rapidjson

# Linux unit-test wrapper dependencies (every Linux leg except the winagent
# cross-compile). unit_tests/wrappers/externals/{audit,procpc} include
# <libaudit.h> and external/procps/readproc.h and are compiled into the Linux
# test build for BOTH the agent and the manager, so the headers must be present
# on every Linux target even though only the agent links libaudit/procps in
# production (ext_audit/ext_procps are gated IS_LINUX AND IS_AGENT).
ifneq (${TARGET},winagent)
ifeq (${uname_S}, Linux)
	EXTERNAL_RES += audit-userspace procps brotli
endif
endif

ifeq (${TARGET},agent)
# Linux agent-specific dependencies
ifeq (${uname_S}, Linux)
	EXTERNAL_RES += libdb popt lua rpm dbus libbpf-bootstrap
endif
# macOS agent-specific dependencies
ifeq (${uname_S}, Darwin)
	EXTERNAL_RES += libplist
endif
endif

# Manager-only dependencies.
ifneq (${TARGET},agent)
ifneq (${TARGET},winagent)
	EXTERNAL_RES += $(CPYTHON) libffi jemalloc rocksdb simdjson abseil-cpp spdlog yaml-cpp pugixml libmaxminddb protobuf date fmt re2 taskflow RxCpp concurrentqueue fast_float tzdata cpp-httplib asio expected-lite llhttp restinio
# The C++ runtime of the compiler that built the precompiled dependencies above (see GCC_RUNTIME_SUBDIR).
	EXTERNAL_RES += gcc-runtime
endif
endif

EXTERNAL_DIR := $(EXTERNAL_RES:%=external/%)
EXTERNAL_TAR := $(EXTERNAL_RES:%=external/%.tar.gz)

# Shared tools like dependencies
# http-request is only built by the manager and the Linux agent (data_provider),
# and the native tar on AIX, HP-UX and Solaris lacks --strip-components
ifeq (,$(filter ${uname_S},AIX HP-UX SunOS))
SHARED_RES := http-request
endif
SHARED_TAR := $(SHARED_RES:%=shared_modules/%.tar.gz)

# Indexer plugin templates
INDEXER_PLUGINS_DIR := external/indexer-plugins
INDEXER_PLUGINS_BASE_URL := https://raw.githubusercontent.com/wazuh/wazuh-indexer-plugins
INDEXER_PLUGINS_STATES_PATH := plugins/setup/src/main/resources/templates/states
INDEXER_PLUGINS_STREAMS_PATH := plugins/setup/src/main/resources/templates/streams

# Base templates (always downloaded)
INDEXER_TEMPLATES_BASE := \
	fim-files.json \
	fim-registry-keys.json \
	fim-registry-values.json \
	inventory-browser-extensions.json \
	inventory-groups.json \
	inventory-hardware.json \
	inventory-hotfixes.json \
	inventory-interfaces.json \
	inventory-networks.json \
	inventory-packages.json \
	inventory-ports.json \
	inventory-processes.json \
	inventory-protocols.json \
	inventory-services.json \
	inventory-system.json \
	inventory-users.json \
	sca.json

# Additional templates for server target
INDEXER_TEMPLATES_SERVER_STATES := \
	vulnerabilities.json

INDEXER_TEMPLATES_SERVER_STREAMS := \
	metrics-agents.json \
	metrics-comms.json \
	metrics-normalization.json

# WCS flat files
WCS_FLAT_DIR := external/wcs-flat-files
WCS_FLAT_STATELESS_PATH := wcs/stateless/events/main/docs

# Single consolidated WCS flat file
WCS_FLAT_YAML_FILES := wcs_flat.yml

# Create WCS flat file paths
WCS_FLAT_FILES := $(WCS_FLAT_YAML_FILES:%=$(WCS_FLAT_DIR)/%)

# GeoIP databases the manager embeds: the export the Cloud manifest lists when `make deps` runs
GEO_DB_DIR := external/geo_db
GEO_DB_MANIFEST_URL := https://api.cloud.wazuh.com/maxmind_geoip/manifest.json
GEO_DB_FILES := $(GEO_DB_DIR)/manifest.json

# Select templates based on TARGET
ifneq (,$(filter agent winagent, ${TARGET}))
INDEXER_TEMPLATES_STATES := $(INDEXER_TEMPLATES_BASE)
INDEXER_TEMPLATES_STREAMS :=
WCS_FLAT_FILES :=
GEO_DB_FILES :=
else
INDEXER_TEMPLATES_STATES := $(INDEXER_TEMPLATES_BASE) $(INDEXER_TEMPLATES_SERVER_STATES)
INDEXER_TEMPLATES_STREAMS := $(INDEXER_TEMPLATES_SERVER_STREAMS)
endif

INDEXER_TEMPLATE_FILES := $(INDEXER_TEMPLATES_STATES:%=$(INDEXER_PLUGINS_DIR)/%) $(INDEXER_TEMPLATES_STREAMS:%=$(INDEXER_PLUGINS_DIR)/%)

# Print the resolved value of any Makefile variable for the active TARGET, e.g.
#   make -s print-EXTERNAL_RES TARGET=agent
# packages/externals tooling uses this to read the dependency list straight from
# make (which evaluates the ifeq/TARGET logic) instead of re-parsing this file.
print-%:
	@echo '$($*)'

# The GeoIP databases go first. install.sh goes on to build after a failed `make deps`: with them last,
# everything else would be there, the build would pass and the manager would be installed without them.
.PHONY: deps
deps: $(GEO_DB_FILES) $(EXTERNAL_TAR) $(SHARED_TAR) $(INDEXER_TEMPLATE_FILES) $(WCS_FLAT_FILES)

external/$(CPYTHON).tar.gz:
# Python interpreter
ifeq (,$(filter ${PYTHON_SOURCE},YES yes y Y 1))
ifneq (,$(PRECOMPILED_RES))
external/$(CPYTHON).tar.gz: external-precompiled/$(CPYTHON).tar.gz
	 @echo "[-] Downloading dependency $(notdir $(patsubst %.tar.gz,%,$@)) ..."
	@test -e $(patsubst %.gz,%,$@) ||\
	(($(POOL_CURL) $@ $(call dep_url,cpython,sources/$(CPYTHON_ARCHIVE).tar.gz) || $(call dep_failed,cpython)) &&\
	cd external && $(GUNZIP) $(patsubst external/%,%,$@) && $(TAR) $(patsubst external/%.gz,%,$@) && rm $(patsubst external/%.gz,%,$@))
	@test -d $(patsubst %.tar.gz,%,$@) || (cd external && $(GZIP) $(patsubst external/%.gz,%,$@))
	@printf "\033[32m[+] Dependency %s installed successfully\033[0m\n" "$(notdir $(patsubst %.tar.gz,%,$@))"

external-precompiled/$(CPYTHON).tar.gz:
	-@$(POOL_CURL) external/$(patsubst external-precompiled/%,%,$@) $(call dep_url,cpython,$(PRECOMPILED_RES)/cpython.tar.gz) 2>/dev/null || true
	-@cd external && [ -f $(patsubst external-precompiled/%,%,$@) ] && $(GUNZIP) $(patsubst external-precompiled/%,%,$@) || true
else
external/$(CPYTHON).tar.gz:
	 @echo "[-] Downloading dependency $(notdir $(patsubst %.tar.gz,%,$@)) ..."
	@$(POOL_CURL) $@ $(call dep_url,cpython,sources/$(CPYTHON_ARCHIVE).tar.gz) || $(call dep_failed,cpython)
	 @cd external && $(GUNZIP) $(patsubst external/%,%,$@)
	 @cd external && $(TAR) $(patsubst external/%.gz,%,$@)
	 @rm $(patsubst %.gz,%,$@)
	@printf "\033[32m[+] Dependency %s installed successfully\033[0m\n" "$(notdir $(patsubst %.tar.gz,%,$@))"
endif
else
external/$(CPYTHON).tar.gz:
	 @echo "[-] Downloading dependency $(notdir $(patsubst %.tar.gz,%,$@)) ..."
	@$(POOL_CURL) $@ $(call dep_url,cpython,sources/$(CPYTHON_ARCHIVE).tar.gz) || $(call dep_failed,cpython)
	 @cd external && $(GUNZIP) $(patsubst external/%,%,$@)
	 @cd external && $(TAR) $(patsubst external/%.gz,%,$@)
	 @rm $(patsubst %.gz,%,$@)
	@printf "\033[32m[+] Dependency %s installed successfully\033[0m\n" "$(notdir $(patsubst %.tar.gz,%,$@))"
endif

# Explicit rule for tzdata - always download from sources URL
external/tzdata.tar.gz:
	test -d $(patsubst %.tar.gz,%,$@) ||\
	($(TZDATA_CURL) $@ $(call dep_url,tzdata,sources/tzdata.tar.gz) && \
	cd external && $(GUNZIP) $(patsubst external/%,%,$@) && $(TAR) $(patsubst external/%.gz,%,$@) && rm $(patsubst external/%.gz,%,$@))
	rm -f external/tzdata/tzdata.tar.gz

# libbpf-bootstrap has no sources/: build_ebpf.sh builds it outside the Wazuh build, so a sources-only
# fetch skips it and the agent is installed without libbpf.so and modern.bpf.o (no eBPF whodata).
ifeq (,$(PRECOMPILED_RES))
external/libbpf-bootstrap.tar.gz:
	@printf "\033[33m[!] Dependency libbpf-bootstrap skipped: it has no sources (built by build_ebpf.sh); the agent runs without eBPF\033[0m\n"
endif

# gcc-runtime has no sources/ either: build_gcc_runtime.sh copies it out of the manager builder image. It only
# serves the precompiled dependencies, so a sources-only fetch skips it. Like every precompiled tarball it never
# fails `make deps`: without it the build uses the C++ runtime of this system.
external/gcc-runtime.tar.gz:
ifneq (,$(PRECOMPILED_RES))
	@test -e $(GCC_RUNTIME_SUBDIR)/$(LIBSTDCPP_NAME) || { echo "[-] Downloading dependency gcc-runtime ..."; \
	if $(POOL_CURL) $@ $(call dep_url,gcc-runtime,$(PRECOMPILED_RES)/gcc-runtime.tar.gz) 2>/dev/null && \
	   (cd external && $(GUNZIP) gcc-runtime.tar.gz && $(TAR) gcc-runtime.tar) 2>/dev/null && test -e $(GCC_RUNTIME_SUBDIR)/$(LIBSTDCPP_NAME); then \
	  printf "\033[32m[+] Dependency %s installed successfully\033[0m\n" "gcc-runtime"; \
	else \
	  printf "\033[33m[!] Dependency gcc-runtime is not available for %s: the build uses the C++ runtime of this system\033[0m\n" "$(PRECOMPILED_RES)"; \
	fi; \
	rm -f $@ external/gcc-runtime.tar; }
else
	@:
endif

# Remaining dependencies
ifneq (,$(PRECOMPILED_RES))
external/%.tar.gz: external-precompiled/%.tar.gz
	 @echo "[-] Downloading dependency $(notdir $(patsubst %.tar.gz,%,$@)) ..."
	@test -d $(patsubst %.tar.gz,%,$@) ||\
	(($(POOL_CURL) $@ $(call dep_url,$*,sources/$*.tar.gz) || $(call dep_failed,$*)) &&\
	cd external && $(GUNZIP) $(patsubst external/%,%,$@) && $(TAR) $(patsubst external/%.gz,%,$@) && rm $(patsubst external/%.gz,%,$@))
	@printf "\033[32m[+] Dependency %s installed successfully\033[0m\n" "$(notdir $(patsubst %.tar.gz,%,$@))"
else
external/%.tar.gz:
	 @echo "[-] Downloading dependency $(notdir $(patsubst %.tar.gz,%,$@)) ..."
	@$(POOL_CURL) $@ $(call dep_url,$*,sources/$*.tar.gz) || $(call dep_failed,$*)
	 @cd external && $(GUNZIP) $(patsubst external/%,%,$@)
	 @cd external && $(TAR) $(patsubst external/%.gz,%,$@)
	 @rm $(patsubst %.gz,%,$@)
	@printf "\033[32m[+] Dependency %s installed successfully\033[0m\n" "$(notdir $(patsubst %.tar.gz,%,$@))"
endif

ifneq (,$(PRECOMPILED_RES))
# A dependency without a precompiled tarball for this platform (403 or 404, or a missing file in a file:// pool) is
# built from sources silently; any other failure is reported, since it means the pool did not serve what it has.
# A broken archive is built from sources: one that is not gzip leaves the tree as it was, and a tar that fails
# partway removes the tree it wrote into, so the sources are downloaded again.
external-precompiled/%.tar.gz:
	-@f=$(patsubst external-precompiled/%,%,$@); broken=; \
	code=$$($(POOL_CURL) external/$$f -w '%{http_code}' $(call dep_url,$*,$(PRECOMPILED_RES)/$*.tar.gz) 2>/dev/null); rc=$$?; \
	if [ $$rc -eq 0 ]; then \
	  if ! (cd external && $(GUNZIP) $$f) 2>/dev/null; then broken=yes; \
	  elif ! (cd external && $(TAR) $${f%.gz}) 2>/dev/null; then rm -rf external/$*; broken=yes; fi; \
	  [ -z "$$broken" ] || printf "\033[33m[!] Precompiled %s is not a valid archive: it is built from sources\033[0m\n" "$*"; \
	elif [ $$rc -ne 37 ] && [ "$$code" != 403 ] && [ "$$code" != 404 ]; then \
	  printf "\033[33m[!] Precompiled %s could not be downloaded (curl exit %s, HTTP %s): it is built from sources\033[0m\n" "$*" "$$rc" "$$code"; \
	fi; \
	rm -f external/$$f external/$${f%.gz}
endif

# Shared tools
HTTP_REQUEST_URL := https://github.com/wazuh/wazuh-http-request/tarball/$(HTTP_REQUEST_BRANCH)

# Certificate bundle path for HTTPS connections (only if exists)
CA_BUNDLE := /etc/ssl/certs/ca-certificates.crt
CACERT_OPT := $(shell test -f $(CA_BUNDLE) && echo "--cacert $(CA_BUNDLE)" || echo "")

shared_modules/http-request.tar.gz:
	@dir=$(patsubst %.tar.gz,%,$@); name=$(notdir $(patsubst %.tar.gz,%,$@)); \
	if test -f $$dir/CMakeLists.txt; then \
	  printf "\033[32m[+] Dependency %s already present, download skipped\033[0m\n" "$$name"; \
	else \
	  echo "[-] Downloading dependency $$name ..."; \
	  { mkdir -p $$dir && $(FETCH_CURL) $@ $(CACERT_OPT) -L $(HTTP_REQUEST_URL) && $(GUNZIP) -f $@ && \
	    $(TAR) $(patsubst %.gz,%,$@) --strip-components=1 -C $$dir && rm $(patsubst %.gz,%,$@) && \
	    test -f $$dir/CMakeLists.txt; } || \
	  { rm -f $@ $(patsubst %.gz,%,$@); printf "\033[31m[-] Error installing dependency %s from %s\033[0m\n" "$$name" "$(HTTP_REQUEST_URL)" >&2; exit 1; }; \
	  printf "\033[32m[+] Dependency %s downloaded successfully\033[0m\n" "$$name"; \
	fi

# Ref list for every ref-based download below. get_git_refs.sh reports THIS repository's branch and
# tag, which each rule then walks against its own upstream until one resolves -- nothing here is
# specific to any one of them.
#
# Override with GIT_REFS to pin what the rules try. INDEXER_PLUGINS_REFS is the name this input had
# when the indexer templates were its only consumer and is still honoured: an `ifdef` that stops
# matching does not fail, it silently falls back to the branch of whoever is building, which is the
# kind of change that shows up as a mysteriously wrong template three releases later.
ifdef GIT_REFS
GIT_REFS_LIST := $(GIT_REFS)
else ifdef INDEXER_PLUGINS_REFS
GIT_REFS_LIST := $(INDEXER_PLUGINS_REFS)
else
GIT_REFS_LIST := $(shell $(ROUTE_PATH)/../tools/get_git_refs.sh 2>/dev/null)
endif

$(INDEXER_PLUGINS_DIR):
	@mkdir -p $(INDEXER_PLUGINS_DIR)

$(INDEXER_TEMPLATES_SERVER_STREAMS:%=$(INDEXER_PLUGINS_DIR)/%): | $(INDEXER_PLUGINS_DIR)
	@success=0; \
	for ref in $(GIT_REFS_LIST); do \
		url="$(INDEXER_PLUGINS_BASE_URL)/$$ref/$(INDEXER_PLUGINS_STREAMS_PATH)/$(notdir $@)"; \
		echo "Downloading $$url"; \
		if $(call fetch_ref,$@,$$url); then \
			success=1; \
			break; \
		fi; \
	done; \
	if [ $$success -eq 0 ]; then \
		printf "\033[31mERROR: Failed to download %s from any reference\033[0m\n" "$(notdir $@)" >&2; \
		exit 1; \
	fi

# Rule for states templates (all other .json files)
$(INDEXER_PLUGINS_DIR)/%.json: | $(INDEXER_PLUGINS_DIR)
	 @echo "[-] Downloading dependency $(notdir $@) ..."
	 @success=0; \
	for ref in $(GIT_REFS_LIST); do \
		url="$(INDEXER_PLUGINS_BASE_URL)/$$ref/$(INDEXER_PLUGINS_STATES_PATH)/$(notdir $@)"; \
		echo "Downloading $$url"; \
		if $(call fetch_ref,$@,$$url); then \
			success=1; \
			break; \
		fi; \
	done; \
	if [ $$success -eq 0 ]; then \
		printf "\033[31mERROR: Failed to download %s from any reference\033[0m\n" "$(notdir $@)" >&2; \
		exit 1; \
	fi
	@printf "\033[32m[+] Dependency %s installed successfully\033[0m\n" "$(notdir $@)"

# WCS flat files directory
$(WCS_FLAT_DIR):
	@mkdir -p $(WCS_FLAT_DIR)

# Rule for WCS flat consolidated YAML file
$(WCS_FLAT_DIR)/wcs_flat.yml: | $(WCS_FLAT_DIR)
	 @echo "[-] Downloading dependency $(notdir $@) ..."
	 @success=0; \
	for ref in $(GIT_REFS_LIST); do \
		url="$(INDEXER_PLUGINS_BASE_URL)/$$ref/$(WCS_FLAT_STATELESS_PATH)/$(notdir $@)"; \
		echo "Downloading $$url"; \
		if $(call fetch_ref,$@,$$url); then \
			success=1; \
			break; \
		fi; \
	done; \
	if [ $$success -eq 0 ]; then \
		printf "\033[31mERROR: Failed to download %s from any reference\033[0m\n" "$(notdir $@)" >&2; \
		exit 1; \
	fi
	@printf "\033[32m[+] Dependency %s installed successfully\033[0m\n" "$(notdir $@)"

# Each database is checked against the md5 the manifest gives for its .gz. The manifest is written in the
# layout installGeoIP (init/inst-functions.sh) reads, whatever layout it is served in, and reaches its
# place last. `generated_at` is the integer of the top level. A run that fails removes what it wrote.
$(GEO_DB_DIR)/manifest.json:
	 @echo "[-] Downloading dependency geo_db ..."
	 @mkdir -p $(GEO_DB_DIR); served=$@.tmp; success=0; \
	field() { tr -d '[:space:]' < $$served | sed -n 's/.*"'"$$1"'":{[^}]*"'"$$2"'":"\([^"]*\)".*/\1/p'; }; \
	if $(FETCH_CURL) $$served $(CACERT_OPT) "$(GEO_DB_MANIFEST_URL)" && \
		generated=$$(tr -d '[:space:]' < $$served | sed -n -e ':a' -e 's/{[^{}]*}\(.\)/\1/' -e 'ta' -e 's/.*"generated_at":\([0-9][0-9]*\)[,}].*/\1/p') && \
		[ -n "$$generated" ]; then \
		success=1; \
		for db in asn:ASN city:City; do \
			gz=$(GEO_DB_DIR)/GeoLite2-$${db#*:}.mmdb.gz; \
			$(POOL_CURL) $$gz $(CACERT_OPT) "$$(field $${db%:*} url)" && \
			printf '%s  %s\n' "$$(field $${db%:*} md5)" "$$gz" | md5sum -c - >/dev/null 2>&1 && \
			$(GUNZIP) -f $$gz || { success=0; break; }; \
		done; \
	fi; \
	if [ $$success -eq 1 ]; then \
		printf '{\n  "asn": {\n    "md5": "%s",\n    "url": "%s"\n  },\n  "city": {\n    "md5": "%s",\n    "url": "%s"\n  },\n  "generated_at": %s\n}\n' \
			"$$(field asn md5)" "$$(field asn url)" "$$(field city md5)" "$$(field city url)" "$$generated" > $@.new && \
		mv $@.new $@ || success=0; \
	fi; \
	rm -f $$served $@.new; \
	if [ $$success -eq 0 ]; then \
		rm -f $(GEO_DB_DIR)/GeoLite2-*; rmdir $(GEO_DB_DIR) 2>/dev/null; \
		printf "\033[31mERROR: Failed to download geo_db from %s\033[0m\n" "$(GEO_DB_MANIFEST_URL)" >&2; \
		exit 1; \
	fi
	@printf "\033[32m[+] Dependency %s installed successfully\033[0m\n" "geo_db"

####################
#### Python ########
####################

# cpython-recipe: begin
WPYTHON_DIR := ${INSTALLDIR}/framework/python
OPTIMIZE_CPYTHON?=no
WPYTHON_TAR=cpython.tar.gz
WLIBPYTHON=libpython3.12.so.1.0
# The only run-time search path of the interpreter, libpython and the extension modules. It must be a
# make variable: a shell variable referenced as $${...} in the recipe is expanded by make to nothing, and
# an empty rpath element makes the loader search the current directory.
WPYTHON_RPATH := -Wl,-rpath,'\$$\$$ORIGIN/../../../lib'

ifneq (,$(filter ${OPTIMIZE_CPYTHON},YES yes y Y 1))
CPYTHON_FLAGS=--enable-optimizations
endif

wpython: install_dependencies install_framework install_api install_mitre

build_python:
ifeq (,${INSTALLDIR})
	$(error INSTALLDIR undefined. Run "${MAKE} TARGET=manager INSTALLDIR=/path" to build python from sources)
endif

ifeq (,$(wildcard ${EXTERNAL_CPYTHON}/python))
	export LDFLAGS="-L${ROUTE_PATH}/build/lib -lwazuhext ${WPYTHON_RPATH}" && \
	export LIBSQLITE3_CFLAGS="-I${ROUTE_PATH}/${EXTERNAL_SQLITE}" && \
	export LIBSQLITE3_LIBS="-L${ROUTE_PATH}/build/lib -lwazuhext ${WPYTHON_RPATH}" && \
	export LIBFFI_CFLAGS="-I${ROUTE_PATH}/${EXTERNAL_LIBFFI}/include" && \
	export LIBFFI_LIBS="-L${ROUTE_PATH}/build/lib -lwazuhext ${WPYTHON_RPATH}" && \
	export ZLIB_CFLAGS="-I${ROUTE_PATH}/${EXTERNAL_ZLIB}" && \
	export ZLIB_LIBS="-L${ROUTE_PATH}/build/lib -lwazuhext ${WPYTHON_RPATH}" && \
	export CUSTOM_OPENSSL_INCLUDES="-I${ROUTE_PATH}/${EXTERNAL_OPENSSL}/include" && \
	export CUSTOM_OPENSSL_LIBS="-lwazuhext" && \
	export CUSTOM_OPENSSL_LDFLAGS="-L${ROUTE_PATH}/build/lib ${WPYTHON_RPATH}" && \
	export LD_LIBRARY_PATH=${ROUTE_PATH}/build/lib && \
	cd ${EXTERNAL_CPYTHON} && \
	./configure --prefix="${WPYTHON_DIR}" --libdir="${WPYTHON_DIR}/lib" --enable-shared \
		--with-openssl="${ROUTE_PATH}/${EXTERNAL_OPENSSL}" \
		LDFLAGS="-L${ROUTE_PATH}/build/lib -lwazuhext ${WPYTHON_RPATH},--disable-new-dtags" \
		CPPFLAGS="-I${ROUTE_PATH}/${EXTERNAL_OPENSSL}" $(CPYTHON_FLAGS) && ${MAKE}
endif

build_python: build-external

install_python:
ifneq (,$(wildcard ${EXTERNAL_CPYTHON}))
	cd ${EXTERNAL_CPYTHON} && ${MAKE} install TEST_MODULES=no
else
	mkdir -p ${WPYTHON_DIR}
	cp external/${WPYTHON_TAR} ${WPYTHON_DIR}/${WPYTHON_TAR} && ${TAR} ${WPYTHON_DIR}/${WPYTHON_TAR} -C ${WPYTHON_DIR} && rm -rf ${WPYTHON_DIR}/${WPYTHON_TAR}
endif
	find ${WPYTHON_DIR} -name "*${WLIBPYTHON}" -exec ln -f {} ${INSTALLDIR}/lib/${WLIBPYTHON} \;

python_dependencies := requirements.txt

install_dependencies: install_python
ifneq (,$(wildcard ${EXTERNAL_CPYTHON}))
	${WPYTHON_DIR}/bin/python3 -m pip install --upgrade pip --no-index --find-links=file://${ROUTE_PATH}/${EXTERNAL_CPYTHON}/Dependencies
	LD_LIBRARY_PATH="${INSTALLDIR}/lib" LDFLAGS="-L${INSTALLDIR}/lib" ${WPYTHON_DIR}/bin/pip3 install -r ../framework/${python_dependencies}  --no-index --find-links=file://${ROUTE_PATH}/${EXTERNAL_CPYTHON}/Dependencies
endif

# cpython-recipe: end

install_framework: install_python
	cd ../framework && ${WPYTHON_DIR}/bin/python3 -m pip install . --use-pep517 --prefix=${WPYTHON_DIR} && rm -rf build/
	chown -R root:${WAZUH_GROUP} ${WPYTHON_DIR}
	chmod -R o=- ${WPYTHON_DIR}

install_api: install_python
	cd ../api && ${WPYTHON_DIR}/bin/python3 -m pip install . --use-pep517 --prefix=${WPYTHON_DIR} && rm -rf build/

install_mitre: install_python
	cd ../tools/mitre && ${WPYTHON_DIR}/bin/python3 mitredb.py -d ${INSTALLDIR}/var/db/mitre.db

####################
#### Clean #########
####################

clean: clean-test clean-internals clean-external clean-windows clean-framework clean-config

clean-test:
	rm -Rf coverage-report/
	find . -name "*.gcno" -exec rm {} \;
	find . -name "*.gcda" -exec rm {} \;

clean-external: clean-wpython
ifneq ($(wildcard external/*/*),)
# Autotools-based dependencies - run make distclean/clean
	-cd ${EXTERNAL_ZLIB} && ${MAKE} -f Makefile.in distclean 2>/dev/null || true
	-cd ${EXTERNAL_ZLIB} && ${MAKE} -f win32/Makefile.gcc clean 2>/dev/null || true
	rm -f ${EXTERNAL_ZLIB}/contrib/minizip/*.o ${EXTERNAL_ZLIB}/contrib/minizip/*.a
	-cd ${EXTERNAL_OPENSSL} && ${MAKE} distclean 2>/dev/null || true
	-cd ${EXTERNAL_LIBYAML} && ${MAKE} distclean 2>/dev/null || true
	-cd ${EXTERNAL_CURL} && ${MAKE} distclean 2>/dev/null || true
	-cd ${EXTERNAL_AUDIT} && ${MAKE} distclean 2>/dev/null || true
	-cd ${EXTERNAL_LIBFFI} && ${MAKE} clean 2>/dev/null || true
	-cd ${EXTERNAL_BZIP2} && ${MAKE} clean 2>/dev/null || true
	-cd ${EXTERNAL_LIBPLIST} && ${MAKE} clean 2>/dev/null || true
	rm -rf ${EXTERNAL_LIBPLIST}bin/*
	-cd ${EXTERNAL_LIBPCRE2} && ${MAKE} distclean 2>/dev/null || true
	-cd ${EXTERNAL_LUA} && ${MAKE} clean 2>/dev/null || true
	rm -rf ${EXTERNAL_LUA}install/*
	-cd ${EXTERNAL_DBUS} && test -f configure && ${MAKE} distclean 2>/dev/null || true
	-cd ${EXTERNAL_LIBDB} && ${MAKE} realclean 2>/dev/null || true
	-cd ${EXTERNAL_JEMALLOC} && ${MAKE} clean 2>/dev/null || true
# CMake-based dependencies - remove build directories only
	rm -rf $(EXTERNAL_GOOGLE_TEST)lib $(EXTERNAL_GOOGLE_TEST)build
	rm -rf $(EXTERNAL_GOOGLE_BENCHMARK)build
	rm -rf $(EXTERNAL_ROCKSDB)build
	rm -rf $(EXTERNAL_SIMDJSON)build
	rm -rf $(EXTERNAL_FLATBUFFERS)build
	rm -rf $(EXTERNAL_FMT)build
	rm -rf $(EXTERNAL_SPDLOG)build
	rm -rf $(EXTERNAL_DATE)build
	rm -rf $(EXTERNAL_PUGIXML)build
	rm -rf $(EXTERNAL_YAMLCPP)build
	rm -rf $(EXTERNAL_ABSEILCPP)build
	rm -rf $(EXTERNAL_MAXMINDDB)build
	rm -rf $(EXTERNAL_RE2)build
	rm -rf $(EXTERNAL_PROTOBUF)build
	rm -rf $(EXTERNAL_POPT)build
	rm -rf $(EXTERNAL_RPM)builddir
	rm -rf $(EXTERNAL_LLHTTP)build
	rm -rf external/zstd/build/cmake-build*
	rm -rf ${EXTERNAL_DBUS}lib
# Manually-compiled dependencies - remove object files and build artifacts
	rm -f $(EXTERNAL_JSON)*.o $(EXTERNAL_JSON)*.a
	rm -f $(EXTERNAL_SQLITE)*.o $(EXTERNAL_SQLITE)*.a
	rm -f $(EXTERNAL_PROCPS)*.o $(EXTERNAL_PROCPS)*.a
# Clean CMake ExternalProject stamp files
	rm -rf build/external/*-prefix
endif

clean-wpython:
ifneq ($(wildcard external/cpython/*),)
	-cd ${EXTERNAL_CPYTHON} && ${MAKE} clean && ${MAKE} distclean
endif

clean-deps:
# EXTERNAL_RES/EXTERNAL_DIR are filtered by TARGET, so removing only those
# paths leaves other targets' fetched deps behind. Wipe everything under
# external/ instead, except the two files tracked by git (CMakeLists.txt
# and .gitignore), regardless of which TARGET this is invoked with.
# external/ may not exist (e.g. a clean checkout that never ran make deps),
# so skip the find instead of letting it fail the build.
	if [ -d external ]; then \
		find external -mindepth 1 -maxdepth 1 ! -name 'CMakeLists.txt' ! -name '.gitignore' -exec rm -rf {} + ; \
	fi
	rm -rf shared_modules/http-request/* shared_modules/http-request/.??* $(WCS_FLAT_DIR)

clean-internals:
# Wazuh binaries and libraries
	rm -rf build
	rm -rf unit_tests/build*
# Flatbuffers
	rm -rf shared_modules/utils/flatbuffers/build
	rm -rf shared_modules/utils/flatbuffers/include
	rm -f wazuh_modules/syscollector/include/*_generated.h
	rm -f wazuh_modules/vulnerability_scanner/include/*_generated.h
	rm -f wazuh_modules/vulnerability_scanner/include/*_schema.h
	rm -rf wazuh_modules/vulnerability_scanner/include/*_generated.h
# Selinux
	rm -f selinux/wazuh.mod
	rm -f selinux/wazuh.pp

clean-framework:
	${MAKE} -C ../framework clean

clean-windows:
# Configuration files
	rm -f win32/LICENSE.txt
	rm -f win32/help_win.txt
	rm -f win32/internal_options.conf
	rm -f win32/default-local_internal_options.conf
	rm -f win32/default-ossec.conf
	rm -f win32/VERSION.json

clean-config:
	rm -f ../etc/wazuh.mc
	rm -f Config.OS
