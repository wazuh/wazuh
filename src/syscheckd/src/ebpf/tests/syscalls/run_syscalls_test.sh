#!/usr/bin/env bash
# Runs ebpf_syscalls_test on ext4, xfs, btrfs and tmpfs mounts, skipping those without mkfs. Requires root.
# Usage: run_syscalls_test.sh <ebpf_syscalls_test> <dir holding rt_file.bpf.o and libbpf.so>
#
# The second argument is a directory tree, not a fixed layout: the freshly built
# libbpf-bootstrap/build and an installed /var/ossec/lib both work, so the same
# script validates the object this branch builds and the one the package ships.

set -euo pipefail

TEST_BIN="$(realpath "$1")"
LIB_DIR="$(realpath "$2")"
WORK="$(mktemp -d)"
chmod 755 "${WORK}"
trap 'umount "${WORK}"/mnt/* 2>/dev/null; rm -rf "${WORK}"' EXIT

BPF_OBJ="$(find "${LIB_DIR}" -name rt_file.bpf.o -print -quit)"
LIBBPF="$(find "${LIB_DIR}" -name 'libbpf.so*' -print -quit)"
[ -n "${BPF_OBJ}" ] || { echo "no rt_file.bpf.o under ${LIB_DIR}"; exit 1; }
[ -n "${LIBBPF}" ] || { echo "no libbpf.so under ${LIB_DIR}"; exit 1; }

mkdir -p "${WORK}/root/lib" "${WORK}/root/tmp"
cp "${BPF_OBJ}" "${WORK}/root/lib/rt_file.bpf.o"
cp "${LIBBPF}" "${WORK}/root/lib/libbpf.so"

dirs=()
for fs in ext4 xfs btrfs tmpfs; do
    if [ "${fs}" != tmpfs ] && ! command -v "mkfs.${fs}" >/dev/null; then
        echo "${fs}: SKIPPED, mkfs.${fs} not found"
        continue
    fi
    mkdir -p "${WORK}/mnt/${fs}"
    if [ "${fs}" = tmpfs ]; then
        mount -t tmpfs tmpfs "${WORK}/mnt/${fs}"
    else
        truncate -s 300M "${WORK}/${fs}.img"
        # 5.4 LTS feature set, mountable on kernel 5.8. Distribution xfsprogs may lack or not parse it, their defaults fit their kernel
        opts=()
        [ "${fs}" = xfs ] && opts=(-c options=/usr/share/xfsprogs/mkfs/lts_5.4.conf)
        "mkfs.${fs}" -q "${opts[@]}" "${WORK}/${fs}.img" >/dev/null 2>&1 || "mkfs.${fs}" -q "${WORK}/${fs}.img" >/dev/null
        mount -o loop "${WORK}/${fs}.img" "${WORK}/mnt/${fs}"
    fi
    dirs+=("${WORK}/mnt/${fs}")
done

[ "${#dirs[@]}" -gt 0 ] || { echo "no filesystem could be mounted"; exit 1; }
echo "filesystems: ${dirs[*]##*/}"

# A bind mount of the first one, monitored in its own right. An operation on an
# fd opened through it must be reported under the bind path: resolving it
# through any mount that happens to share the superblock would name the other
# one, which is what kprobe/mnt_want_write_file is there to prevent.
mkdir -p "${WORK}/mnt/bind"
mount --bind "${dirs[0]}" "${WORK}/mnt/bind"
dirs+=("${WORK}/mnt/bind")

"${TEST_BIN}" "${WORK}/root" "${dirs[@]}"
