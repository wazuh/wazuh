#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Checks the hardening of the Windows agent binaries on the build output.
#
#   check_windows_agent_hardening.sh <src dir>    the binaries that win32/wazuh-installer.wxs takes from build/bin
#   check_windows_agent_hardening.sh --self-test  builds three small programs and checks the verdict on each
#
# A binary passes when it has the stack protector runtime, does not import libssp-0.dll (the MSI does not ship
# it) and has ASLR and DEP. The runtime is linked statically from the C runtime of mingw-w64, so there is no import
# to look for, and the packaged binaries are stripped: the evidence is the message it prints.
# libwazuhext.dll is left out: it only holds the external dependencies, which are built on their own.
set -euo pipefail

OBJDUMP=i686-w64-mingw32-objdump
GCC=i686-w64-mingw32-gcc

# Prints what the binary lacks, one item per line. Prints nothing when it passes.
missing_hardening() {
    local headers
    headers=$("$OBJDUMP" -p "$1")
    grep -aq 'stack smashing detected' "$1" || echo "no stack protector runtime"
    ! grep -qi 'DLL Name: libssp' <<< "$headers" || echo "imports libssp-0.dll"
    grep -q 'DYNAMIC_BASE' <<< "$headers" || echo "no ASLR"
    grep -q 'NX_COMPAT' <<< "$headers" || echo "no DEP"
}

packaged_binaries() {
    grep -oE 'build\\bin\\[^"]+\.(exe|dll)' "$1" | sed 's/.*\\//' | sort -u | grep -vx 'libwazuhext.dll'
}

check_packaged_binaries() {
    local src=$1 failed=0 name problems
    for name in $(packaged_binaries "$src/win32/wazuh-installer.wxs"); do
        problems=$(missing_hardening "$src/build/bin/$name" | paste -sd ',')
        echo "$name: ${problems:-ok}"
        [ -z "$problems" ] || failed=1
    done
    return $failed
}

expect_verdict() {
    local verdict
    verdict=$(missing_hardening "$1" | paste -sd ',')
    [ "$verdict" = "$2" ] || { echo "self-test: $(basename "$1") gave '$verdict', expected '$2'"; return 1; }
}

self_test() {
    local dir
    dir=$(mktemp -d)
    trap "rm -rf '$dir'" EXIT
    echo 'int main(int c, char **v) { char b[8]; __builtin_strcpy(b, v[c - 1]); return b[0]; }' > "$dir/t.c"
    "$GCC" -c -fstack-protector-strong "$dir/t.c" -o "$dir/t.o"
    "$GCC" "$dir/t.o" -o "$dir/protected.exe"
    "$GCC" "$dir/t.c" -o "$dir/unprotected.exe"
    "$GCC" -fstack-protector-strong "$dir/t.c" -o "$dir/flag-on-link-line.exe"
    expect_verdict "$dir/protected.exe" ""
    expect_verdict "$dir/unprotected.exe" "no stack protector runtime"
    expect_verdict "$dir/flag-on-link-line.exe" "no stack protector runtime,imports libssp-0.dll"
    echo "self-test: ok"
}

case "${1:-}" in
    --self-test) self_test ;;
    "") echo "usage: $0 <src dir> | --self-test" >&2; exit 2 ;;
    *) check_packaged_binaries "$1" ;;
esac
