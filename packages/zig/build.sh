#!/usr/bin/env bash
# Builds the Linux agent with Zig on a current distribution, for the glibc version in ZIG_TARGET or later:
#   docker run --rm -v "$PWD:/wazuh" ubuntu:24.04 /wazuh/packages/zig/build.sh
set -euo pipefail

export ZIG_TARGET="${ZIG_TARGET:-x86_64-linux-gnu.2.17}"
ZIG_VERSION=0.16.0
ZIG_SHA256=70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00
EXPAT_VERSION=2.7.3
EXPAT_SHA256=71df8f40706a7bb0a80a5367079ea75d91da4f8c65c58ec59bcdfbf7decdab9f
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${HERE}/../../src"
JOBS="${JOBS:-$(nproc)}"

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -qqy --no-install-recommends autoconf automake autopoint bison \
    build-essential ca-certificates cmake curl file flex gettext git libtool perl pkg-config python3 \
    xz-utils > /dev/null

fetch() { # url sha256 directory
    curl -fsSL --retry 3 -o /tmp/archive "$1"
    echo "$2  /tmp/archive" | sha256sum -c --quiet
    mkdir -p "$3"
    tar -C "$3" --strip-components=1 -xf /tmp/archive
}
fetch "https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz" "${ZIG_SHA256}" /opt/zig
mkdir -p /opt/zig/bin
# Some recipes of the dependencies call gcc whatever CC says
ln -sf "${HERE}/zig-cc" /opt/zig/bin/gcc
ln -sf "${HERE}/zig-cc" /opt/zig/bin/g++
export CC=gcc CXX=g++ PATH="/opt/zig/bin:/opt/zig:${PATH}"

gcc -O2 -fPIC -c "${HERE}/cpu-model.c" -o /opt/zig/cpu-model.o
export LDFLAGS=/opt/zig/cpu-model.o
# The dbus daemon, which is built but not shipped, needs expat. Zig does not look in the directories of the host.
fetch "https://github.com/libexpat/libexpat/releases/download/R_${EXPAT_VERSION//./_}/expat-${EXPAT_VERSION}.tar.xz" \
    "${EXPAT_SHA256}" /opt/expat
(cd /opt/expat && ./configure --quiet --prefix=/opt/expat --disable-shared --without-xmlwf --without-examples \
    --without-tests --without-docbook && make -s -j"${JOBS}" install) > /dev/null
export EXPAT_CFLAGS=-I/opt/expat/include EXPAT_LIBS="-L/opt/expat/lib -lexpat"

# Zig links its libc++ into every binary, and C++ objects and exceptions cannot cross two copies of it
export CMAKE_OPTS="-DWAZUH_STATIC_LIBS=ON"

make -C "${SRC}" deps TARGET=agent EXTERNAL_SRC_ONLY=yes -j"${JOBS}"
make -C "${SRC}" TARGET=agent -j"${JOBS}"
