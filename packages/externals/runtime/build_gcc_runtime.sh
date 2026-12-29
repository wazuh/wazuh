#!/usr/bin/env bash
# Packs output/<arch>/gcc-runtime.tar.gz: the libstdc++.so.6 and libgcc_s.so.1 of the g++ in PATH, with the
# libstdc++.so and libgcc_s.so the linker looks for. Nothing is compiled. It runs inside the manager builder
# image, whose compiler builds the precompiled C++ dependencies of the manager, so a host with an older
# libstdc++ can link and run them with this copy (src/Makefile, GCC_RUNTIME_SUBDIR).
#
#   build_gcc_runtime.sh <arch>     amd64 or aarch64: the pool directory under linux/ this machine builds

set -euo pipefail

GCC_VERSION="14.3.0"

fail() {
    printf '\033[0;31m%s\033[0m\n' "$1" >&2
    exit 1
}

arch="${1:-}"
case "${arch}" in
    amd64) machine="x86_64" ;;
    aarch64) machine="aarch64" ;;
    *) fail "usage: $0 amd64|aarch64" ;;
esac
[ "$(uname -m)" = "${machine}" ] || fail "${arch} needs a ${machine} machine, this one is $(uname -m)"
found="$(g++ -dumpfullversion 2>/dev/null || true)"
[ "${found}" = "${GCC_VERSION}" ] || \
    fail "g++ ${GCC_VERSION} required, found ${found:-none}: the builder image changed its compiler, bump gcc-runtime in dependencies.json and GCC_VERSION here"

OUT_DIR="$(pwd)/output"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
PKG="${TMP}/gcc-runtime"
mkdir -p "${PKG}" "${OUT_DIR}/${arch}"

# g++ prints the bare name back for a file it does not have.
runtime_file() {
    local path
    path="$(g++ --print-file-name="$1")"
    [ -f "${path}" ] || fail "g++ has no $1"
    readlink -f "${path}"
}
stdcxx="$(runtime_file libstdc++.so.6)"
install -m 0755 "${stdcxx}" "${PKG}/$(basename "${stdcxx}")"
[ "$(basename "${stdcxx}")" = "libstdc++.so.6" ] || ln -s "$(basename "${stdcxx}")" "${PKG}/libstdc++.so.6"
ln -s libstdc++.so.6 "${PKG}/libstdc++.so"
install -m 0755 "$(runtime_file libgcc_s.so.1)" "${PKG}/libgcc_s.so.1"
# A linker script that names libgcc_s.so.1, found next to it.
install -m 0644 "$(runtime_file libgcc_s.so)" "${PKG}/libgcc_s.so"

tar -czf "${OUT_DIR}/${arch}/gcc-runtime.tar.gz" --owner=0 --group=0 --no-same-owner -C "${TMP}" gcc-runtime
{
    echo "leg: gcc-runtime-${arch}"
    echo "g++: $(g++ --version | head -n1)"
    echo "libstdc++: ${stdcxx}"
} > "${OUT_DIR}/${arch}/toolchain.txt"
printf '\033[0;32m%s\033[0m\n' "gcc-runtime ${GCC_VERSION} for ${arch}:"
tar -tvzf "${OUT_DIR}/${arch}/gcc-runtime.tar.gz"
