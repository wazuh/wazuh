#!/usr/bin/env bash
# Builds the agent of this branch for Linux systems older than the supported ones, in an Alpine container:
#   docker run --rm -v "$PWD:/wazuh" alpine:3.22 sh -c "apk add bash && /wazuh/packages/legacy-linux/build.sh"
# The binaries are linked against musl, which works on kernels from 2.6 on, and the package carries its loader and the
# C++ runtime, so nothing depends on the glibc of the host.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "${HERE}/../.." && pwd)"
WORK="${HERE}/work"
VERSION="$(sed -n 's/.*"version": "\(.*\)".*/\1/p' "${SRC}/VERSION.json")"
NAME="wazuh-agent-${VERSION}"

apk add --quiet autoconf automake binutils build-base cmake coreutils curl expat-dev file findutils gettext git \
    grep libtool linux-headers musl-libintl patchelf perl python3 rpm-dev sed shadow tar \
    tzdata
cp /usr/share/zoneinfo/UTC /etc/localtime # The spec packages it; on the host, its trigger copies the one there

# GCC looks in /usr/local/include before the headers of musl
install -D -m 644 -t /usr/local/include "${HERE}"/include/*.h
mkdir -p /usr/local/lib
gcc -O2 -fPIC -Wall -Wextra -c "${HERE}/compat.c" -o /usr/local/lib/compat.o

export CC=gcc CXX=g++
export CFLAGS="-DALPINE -D_LARGEFILE64_SOURCE" CXXFLAGS="-D_LARGEFILE64_SOURCE -include fcntl.h -include sys/time.h"
# The threads of musl have a stack of 128 KiB unless the binary asks for more: use the 8 MiB of glibc
export LDFLAGS="/usr/local/lib/compat.o -Wl,-z,stack-size=8388608"
# Before Linux 2.6.27 eventfd() takes no flags and curl fails with "Out of memory". Without it, curl uses pipe2(), which
# musl emulates.
export ac_cv_func_eventfd=no
export EXTERNAL_SRC_ONLY=yes # The precompiled dependencies are for glibc

# The spec of the supported systems, without what does not exist here: the eBPF probe, the SELinux policy (its format is
# newer than these systems) and the debuginfo package.
mkdir -p "${WORK}/SOURCES" "${WORK}/SPECS"
tar -C "${SRC}" --exclude=./.git --exclude=./packages --transform "s,^\.,${NAME}," -czf "${WORK}/SOURCES/${NAME}.tar.gz" .
sed -e 's/ USE_SELINUX=yes//' -e 's/^%if %{_isstage} == no/%if "%{_isstage}" == "no"/' \
    -e '/modern\.bpf\.o/d' -e '/find-debuginfo\.sh/d' -e '/^%files -n wazuh-agent-debuginfo/d' -e '\,/var/selinux/\*,d' \
    -e "/^cp -pr %{_localstatedir}/a ${HERE}/bundle-musl.sh \${RPM_BUILD_ROOT}%{_localstatedir}" \
    "${HERE}/../rpms/SPECS/wazuh-agent.spec" > "${WORK}/SPECS/wazuh-agent.spec"

# rpm 4.4 only reads MD5 digests and gzip payloads
rpmbuild -bb --nodeps --target x86_64 \
    --define "_topdir ${WORK}" --define "_threads ${JOBS:-$(nproc)}" --define "_debugenabled no" \
    --define "_version ${VERSION}" --define "_release ${REVISION:-0}.el5" --define "_isstage yes" --define "rhel 5" \
    --define "_localstatedir /var/ossec" --define "_sysconfdir /etc" --define "_initrddir /etc/rc.d/init.d" \
    --define "_binary_filedigest_algorithm 1" --define "_binary_payload w9.gzdio" \
    --define "__os_install_post %{nil}" --define "_buildshell /bin/bash" \
    "${WORK}/SPECS/wazuh-agent.spec"
