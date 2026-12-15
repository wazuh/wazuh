#!/usr/bin/env bash
# Builds output/<arch>/libbpf-bootstrap.tar.gz (libbpf.so, plus rt_file.bpf.o on amd64 and aarch64) from this branch.
# Requires (Ubuntu 24.04): clang-20 from apt.llvm.org, zig, libelf-dev, zlib1g-dev, binutils, git, make, curl, python3.

set -euo pipefail

CLANG_VERSION="20.1.8"
ZIG_VERSION="0.16.0"
LIBBPF_TAG="v1.7.0"
VMLINUX_H_COMMIT="c32912840154a82205530cd6d498b346ac73a6d1"

fail() {
    printf '\033[0;31m%s\033[0m\n' "$1" >&2
    exit 1
}
ok() {
    printf '\033[0;32m%s\033[0m\n' "$1"
}

clang-20 --version 2>/dev/null | grep -q "clang version ${CLANG_VERSION}" || fail "clang ${CLANG_VERSION} required"
[ "$(zig version 2>/dev/null)" = "${ZIG_VERSION}" ] || fail "zig ${ZIG_VERSION} required"
for header in libelf.h gelf.h zlib.h zconf.h; do
    [ -f "/usr/include/${header}" ] || fail "/usr/include/${header} is required (libelf-dev, zlib1g-dev)"
done

OUT_DIR="$(pwd)/output"
cd "$(dirname "$0")/../../.."
REPO_ROOT="$(pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
# Keep build paths out of the debug info so the output is reproducible
PREFIX_MAP="-ffile-prefix-map=${TMP}=/build -ffile-prefix-map=${REPO_ROOT}=/wazuh"
EBPF_DIR="${REPO_ROOT}/src/shared_modules/ebpf_provider"

git init -q "${TMP}/vmlinux.h"
git -C "${TMP}/vmlinux.h" fetch -q --depth 1 https://github.com/libbpf/vmlinux.h.git "${VMLINUX_H_COMMIT}"
git -C "${TMP}/vmlinux.h" checkout -q FETCH_HEAD
# The release tarball of the inventory entry, checked against its upstream_sha256: a tag can move.
read -r LIBBPF_URL LIBBPF_SHA256 < <(python3 - "${REPO_ROOT}/packages/externals/dependencies.json" "${LIBBPF_TAG}" <<'PY'
import json, sys
entry = next(e for e in json.load(open(sys.argv[1]))["entries"] if e["name"] == "libbpf-bootstrap")
if entry["revision"] != sys.argv[2]:
    sys.exit("libbpf-bootstrap: revision %s in the inventory, LIBBPF_TAG %s" % (entry["revision"], sys.argv[2]))
print(entry["url"].replace("{version}", entry["version"]).replace("{revision}", entry["revision"]), entry["upstream_sha256"])
PY
)
curl -fsSL --retry 3 -o "${TMP}/libbpf.tar.gz" "${LIBBPF_URL}"
[ "$(sha256sum "${TMP}/libbpf.tar.gz" | cut -d' ' -f1)" = "${LIBBPF_SHA256}" ] || fail "sha256 mismatch for ${LIBBPF_URL}"
mkdir -p "${TMP}/libbpf"
tar -xzf "${TMP}/libbpf.tar.gz" -C "${TMP}/libbpf" --strip-components=1
mkdir -p "${TMP}/libbpf-headers" "${TMP}/headers"
ln -s "${TMP}/libbpf/src" "${TMP}/libbpf-headers/bpf"
cp /usr/include/libelf.h /usr/include/gelf.h /usr/include/zlib.h /usr/include/zconf.h "${TMP}/headers/"

# arch:bpf_arch:zig_target. An empty bpf_arch ships no rt_file.bpf.o: the agent loads one only on x86_64 and aarch64.
for config in amd64:x86:x86_64-linux-gnu.2.17 aarch64:arm64:aarch64-linux-gnu.2.17 \
    arm32::arm-linux-gnueabihf.2.17 i386::x86-linux-gnu.2.17 \
    ppc64le::powerpc64le-linux-gnu.2.19; do
    IFS=":" read -r arch bpf_arch zig_target <<<"${config}"
    ok "==> ${arch}"
    PKG="${TMP}/${arch}/libbpf-bootstrap/build"
    mkdir -p "${PKG}/libbpf" "${TMP}/${arch}/stubs"

    if [ -n "${bpf_arch}" ]; then
        # -mcpu=v2: clang 20 defaults to v3, which lowers __sync_fetch_and_add() to the
        # BPF_ATOMIC fetch instruction. That one needs a 5.12 verifier, while every other
        # instruction in this object loads from 4.18/5.8.
        clang-20 -g -O2 -target bpf -mcpu=v2 -D__TARGET_ARCH_${bpf_arch} ${PREFIX_MAP} \
            -I"${TMP}/vmlinux.h/include/${bpf_arch}" -I"${TMP}/libbpf-headers" \
            -I"${TMP}/libbpf/include" -I"${TMP}/libbpf/include/uapi" -I"${EBPF_DIR}/include" \
            -c "${EBPF_DIR}/bpf/rt_file.bpf.c" -o "${PKG}/rt_file.bpf.o"
        RT_BPF_SYMBOLS_REQUIRED=1 "${EBPF_DIR}/tools/check_bpf_symbols.sh" "${PKG}/rt_file.bpf.o"
        # What the object was built from; the agent's CMake compares it with its own tree.
        printf '%s %s\n' "$(sha256sum "${EBPF_DIR}/bpf/rt_file.bpf.c" | cut -d' ' -f1)" \
            "$(sha256sum "${EBPF_DIR}/include/rt_event_contract.h" | cut -d' ' -f1)" > "${PKG}/rt_file.bpf.o.sources.sha256"
    fi

    # Empty stubs so libbpf.so links against libelf.so.1 and libz.so.1 of the target
    for lib in elf z; do
        echo "" | zig cc --target="${zig_target}" -shared -x c - -o "${TMP}/${arch}/stubs/lib${lib}.so" -Wl,-soname,lib${lib}.so.1
    done
    make -s -C "${TMP}/libbpf/src" HOSTARCH="${arch}" clean
    make -s -j"$(nproc)" -C "${TMP}/libbpf/src" HOSTARCH="${arch}" CC="zig cc --target=${zig_target}" AR="zig ar" NO_PKG_CONFIG=1 \
        EXTRA_CFLAGS="-I${TMP}/headers -Wno-error -g0 ${PREFIX_MAP}" \
        EXTRA_LDFLAGS="-L${TMP}/${arch}/stubs -Wl,--no-as-needed -lelf -lz -Wl,--strip-debug" \
        libbpf.so
    cp -L "${TMP}/libbpf/src/libbpf.so" "${PKG}/libbpf/libbpf.so"

    mkdir -p "${OUT_DIR}/${arch}"
    tar --owner=0 --group=0 --numeric-owner -czf "${OUT_DIR}/${arch}/libbpf-bootstrap.tar.gz" -C "${TMP}/${arch}" libbpf-bootstrap
    ok "${OUT_DIR}/${arch}/libbpf-bootstrap.tar.gz"
done
