#!/bin/sh

# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it and/or modify it under the terms of the GNU
# General Public License (version 2) as published by the FSF - Free Software Foundation.

# WriteSyscheck (inst-functions.sh) writes the default FIM block of the agent configuration, without the
# system directories that are links on the host. Each case runs it on the shipped templates with a stub of
# PhysicalDir that gives the layout of the host, and compares the <directories> lines.
#
# Plain POSIX sh; CI runs it under dash and bash:
#   sh src/init/tests/test_syscheck_directories.sh
#   bash src/init/tests/test_syscheck_directories.sh

REPO=$(cd "$(dirname "$0")/../../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

failures=0

# same <name> <expected> <actual>
same() {
    if [ "$2" = "$3" ]; then
        echo "  ok   $1"
    else
        failures=$((failures + 1))
        echo "  FAIL $1: expected '$2', got '$3'" >&2
    fi
}

# write_syscheck <distribution> <version> <physical /bin> <physical /sbin> <physical /usr/sbin>
write_syscheck() {
    rm -f "$TMP/ossec.conf"
    (
        cd "$REPO" && . ./src/init/inst-functions.sh
        BIN="$3" SBIN="$4" USR_SBIN="$5"
        PhysicalDir() {
            case "$1" in
                /bin) echo "$BIN" ;;
                /sbin) echo "$SBIN" ;;
                /usr/sbin) echo "$USR_SBIN" ;;
            esac
        }
        DIST_NAME="$1" DIST_VER="$2" DIST_SUBVER="0" SYSCHECK="yes" NEWCONFIG="$TMP/ossec.conf"
        WriteSyscheck "agent"
    )
}

# directories <arguments of write_syscheck>: the monitored directories, one <directories> per word.
directories() {
    write_syscheck "$@"
    sed -n 's#.*<directories>\(.*\)</directories>.*#\1#p' "$TMP/ossec.conf" | tr '\n' ' '
}

same "Nothing is a link" \
    "/etc,/usr/bin,/usr/sbin /bin,/sbin,/boot " "$(directories unknown 1 /bin /sbin /usr/sbin)"

same "/bin and /sbin are links" \
    "/etc,/usr/bin,/usr/sbin /boot " "$(directories unknown 1 /usr/bin /usr/sbin /usr/sbin)"

same "/bin, /sbin and /usr/sbin are links" \
    "/etc,/usr/bin /boot " "$(directories unknown 1 /usr/bin /usr/bin /usr/bin)"

same "Only /bin is a link" \
    "/etc,/usr/bin,/usr/sbin /sbin,/boot " "$(directories unknown 1 /usr/bin /sbin /usr/sbin)"

same "Fedora template, /usr/sbin is a link" \
    "/etc,/usr/bin /boot " "$(directories fedora 45 /usr/bin /usr/bin /usr/bin)"

same "A link to a directory that is not monitored is kept" \
    "/etc,/usr/bin,/usr/sbin /bin,/sbin,/boot " "$(directories unknown 1 /opt/bin /opt/sbin /usr/sbin)"

same "A directory that does not exist is kept" \
    "/etc,/usr/bin,/usr/sbin /bin,/sbin,/boot " "$(directories unknown 1 '' '' '')"

same "A line whose directories are all links is dropped" \
    "/private/etc,/usr/bin,/usr/sbin " "$(directories darwin 1 /usr/bin /usr/sbin /usr/sbin)"

# Nothing else of the template changes.
write_syscheck unknown 1 /usr/bin /usr/bin /usr/bin
same "The rest of the template is kept" \
    "$(grep -v '<directories>' "$REPO/etc/templates/config/generic/syscheck.agent.template")" \
    "$(grep -v '<directories>' "$TMP/ossec.conf")"

# PhysicalDir itself, on a real link.
mkdir -p "$TMP/usr/bin" && ln -s usr/bin "$TMP/bin"
physical_dir() { (cd "$REPO" && . ./src/init/inst-functions.sh && PhysicalDir "$1"); }
same "PhysicalDir resolves a link" "$(cd -P "$TMP" && pwd -P)/usr/bin" "$(physical_dir "$TMP/bin")"
same "PhysicalDir prints nothing for a missing directory" "" "$(physical_dir "$TMP/missing")"

[ "$failures" -eq 0 ] || { echo "$failures case(s) failed" >&2; exit 1; }
echo "All cases passed"
