#!/bin/bash

# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

# Drives the Wazuh-launcher that darwin-init.sh writes (the macOS launchd job's anchor script) against
# a throwaway install directory. darwin-init.sh runs on a copy whose plist path is the tree's and that
# leaves /Library alone; launchctl and chown are no-op stubs. The tree's wazuh-control is a stub that
# logs each action to calls.log and answers as files in the tree say:
#
#   start-rc     exit status of start (0)
#   action-rc    exit status of reload and restart (0)
#   status-down  status reports a daemon not running, and exits 1
#   status-lock  status cannot take the lock, and exits 1
#
# The launcher's output goes to Wazuh-launcher.log, appended, as launchd's StandardOutPath does.
#
#   ./test_darwin_launcher.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${SCRIPT_DIR}/../darwin-init.sh"

failures=0
checks=0

WORK="$(mktemp -d)"
trap 'for p in $(cat "${WORK}"/*/launcher.pid 2>/dev/null); do kill -9 "${p}" 2>/dev/null; done; rm -rf "${WORK}"' EXIT

CONTROL_STUB='#!/bin/sh
dir=$(cd "$(dirname "$0")/.." && pwd)
echo "$1" >> "${dir}/calls.log"
case "$1" in
    start) exit $(cat "${dir}/start-rc" 2>/dev/null || echo 0) ;;
    reload|restart) exit $(cat "${dir}/action-rc" 2>/dev/null || echo 0) ;;
    status)
        [ -f "${dir}/status-lock" ] && { echo "ERROR: Another instance is locking this process."; exit 1; }
        [ -f "${dir}/status-down" ] && { echo "wazuh-logcollector not running..."; exit 1; }
        echo "wazuh-logcollector is running..."
        ;;
esac
exit 0
'

check() {

    local name="$1" expected="$2" actual="$3"

    checks=$(( checks + 1 ))
    if [ "${expected}" = "${actual}" ]; then
        echo "ok   - ${name}"
    else
        failures=$(( failures + 1 ))
        echo "FAIL - ${name}"
        echo "--- expected ---"
        echo "${expected}"
        echo "--- actual ---"
        echo "${actual}"
        echo "---"
    fi

}

# Builds a fresh tree at ${WORK}/<case> and writes its plist and launcher with darwin-init.sh.
new_tree() {

    local dir="${WORK}/$1"

    mkdir -p "${dir}/bin" "${dir}/var/run" "${dir}/stubbin"
    printf '%s' "${CONTROL_STUB}" > "${dir}/bin/wazuh-control"
    printf '#!/bin/sh\nexit 0\n' > "${dir}/stubbin/launchctl"
    printf '#!/bin/sh\nexit 0\n' > "${dir}/stubbin/chown"
    chmod +x "${dir}/bin/wazuh-control" "${dir}/stubbin/launchctl" "${dir}/stubbin/chown"
    sed -e "s|^SERVICE=.*|SERVICE=${dir}/com.wazuh.agent.plist|" \
        -e '/^rm -rf \/Library\//d' \
        "${TARGET}" > "${dir}/darwin-init.sh"
    PATH="${dir}/stubbin:${PATH}" sh "${dir}/darwin-init.sh" "${dir}" > /dev/null 2>&1

}

# Starts the case's launcher in the background, its output appended to the log, and waits until it
# has run its start: it drops any request left from before, so one written earlier would be lost.
# Its exit status lands in launcher.rc.
start_launcher() {

    local dir="${WORK}/$1" i

    (
        "${dir}/Wazuh-launcher" >> "${dir}/Wazuh-launcher.log" 2>&1 &
        echo $! > "${dir}/launcher.pid"
        wait $!
        echo $? > "${dir}/launcher.rc"
    ) &
    for i in $(seq 1 50); do
        grep -qx start "${dir}/calls.log" 2>/dev/null && return
        sleep 0.1
    done

}

# Waits up to $2 seconds for the case's launcher to exit; prints its exit status, or "running".
launcher_exit() {

    local i

    for i in $(seq 1 "$(( $2 * 10 ))"); do
        [ -s "${WORK}/$1/launcher.rc" ] && { cat "${WORK}/$1/launcher.rc"; return; }
        sleep 0.1
    done
    echo running

}

# Drops a control request, as wazuh-modulesd does: written aside, then renamed into place.
request() {

    echo "$2" > "${WORK}/$1/var/run/wazuh-control.request.tmp"
    mv "${WORK}/$1/var/run/wazuh-control.request.tmp" "${WORK}/$1/var/run/wazuh-control.request"

}

calls() {

    tr '\n' ' ' < "${WORK}/$1/calls.log" | sed 's/ $//'

}

size() {

    wc -c < "$1" 2>/dev/null | tr -d ' '

}

# The copy darwin-init.sh runs on must write the plist into the tree and leave /Library alone.
new_tree isolation
check "the test copy writes its plist into the tree" "1" \
    "$(grep -c "^SERVICE=${WORK}/isolation/com.wazuh.agent.plist$" "${WORK}/isolation/darwin-init.sh")"
check "the test copy removes nothing under /Library" "0" \
    "$(grep -c '^rm -rf /Library/' "${WORK}/isolation/darwin-init.sh")"
check "launchd sends the launcher's stdout to Wazuh-launcher.log" "1" \
    "$(grep -A1 '<key>StandardOutPath</key>' "${WORK}/isolation/com.wazuh.agent.plist" | grep -c "<string>${WORK}/isolation/Wazuh-launcher.log</string>")"
check "launchd sends the launcher's stderr to Wazuh-launcher.log" "1" \
    "$(grep -A1 '<key>StandardErrorPath</key>' "${WORK}/isolation/com.wazuh.agent.plist" | grep -c "<string>${WORK}/isolation/Wazuh-launcher.log</string>")"

# A failed start: stop what came up and exit 1, saying how to start the agent again.
new_tree failed_start
echo 1 > "${WORK}/failed_start/start-rc"
start_launcher failed_start
check "a failed start makes the launcher exit 1" "1" "$(launcher_exit failed_start 10)"
check "a failed start is followed by a stop" "stop start stop" "$(calls failed_start)"
check "the log says how to start the agent again" "1" \
    "$(tail -n 1 "${WORK}/failed_start/Wazuh-launcher.log" | grep -c 'wazuh-control start failed. Once fixed, start the agent again with: launchctl kickstart system/com.wazuh.agent')"

# A requested restart that leaves a daemon down is a failed start too.
new_tree restart_down
start_launcher restart_down
check "a successful start keeps the launcher running" "running" "$(launcher_exit restart_down 2)"
echo 1 > "${WORK}/restart_down/action-rc"
touch "${WORK}/restart_down/status-down"
request restart_down restart
check "a restart that leaves a daemon down makes the launcher exit 1" "1" "$(launcher_exit restart_down 10)"
check "the launcher checks the daemons and stops the agent" "stop start restart status stop" "$(calls restart_down)"
check "the log names the action that failed" "1" \
    "$(tail -n 1 "${WORK}/restart_down/Wazuh-launcher.log" | grep -c 'wazuh-control restart failed')"

# A reload refused by the configuration test leaves the running agent alone.
new_tree reload_badconf
start_launcher reload_badconf
echo 1 > "${WORK}/reload_badconf/action-rc"
request reload_badconf reload
check "a reload that leaves every daemon up keeps the launcher running" "running" "$(launcher_exit reload_badconf 8)"
check "the agent is not stopped" "stop start reload status" "$(calls reload_badconf)"

# status exits 1 when it cannot take the lock as well: that is no daemon down.
new_tree status_lock
start_launcher status_lock
echo 1 > "${WORK}/status_lock/action-rc"
touch "${WORK}/status_lock/status-lock"
request status_lock restart
check "a held lock is not taken for a daemon down" "running" "$(launcher_exit status_lock 8)"
check "the agent is not stopped while the lock is held" "stop start restart status" "$(calls status_lock)"

# Past 1 MiB the log moves to .1 when the launcher starts; at 1 MiB it stays.
new_tree rotate
echo 1 > "${WORK}/rotate/start-rc"
head -c 1048577 /dev/zero > "${WORK}/rotate/Wazuh-launcher.log"
start_launcher rotate
launcher_exit rotate 10 > /dev/null
check "a log past 1 MiB moves to .1 at start" "1048577" "$(size "${WORK}/rotate/Wazuh-launcher.log.1")"
check "the log starts again with this run" "1" \
    "$(head -n 1 "${WORK}/rotate/Wazuh-launcher.log" | grep -c ' Starting the agent$')"

new_tree no_rotate
echo 1 > "${WORK}/no_rotate/start-rc"
head -c 1048576 /dev/zero > "${WORK}/no_rotate/Wazuh-launcher.log"
start_launcher no_rotate
launcher_exit no_rotate 10 > /dev/null
check "a log of 1 MiB stays where it is" "no" "$([ -e "${WORK}/no_rotate/Wazuh-launcher.log.1" ] && echo yes || echo no)"

# Requests add to the log while one launcher runs, so the size is checked before each one too.
new_tree rotate_request
start_launcher rotate_request
head -c 1048577 /dev/zero >> "${WORK}/rotate_request/Wazuh-launcher.log"
request rotate_request reload
sleep 5
check "a log past 1 MiB moves to .1 before a request" "yes" \
    "$([ "$(size "${WORK}/rotate_request/Wazuh-launcher.log.1")" -gt 1048576 ] 2>/dev/null && echo yes || echo no)"
check "the launcher keeps running after it" "running" "$(launcher_exit rotate_request 1)"
check "the request runs" "stop start reload" "$(calls rotate_request)"

echo
echo "${checks} checks, ${failures} failed"
[ "${failures}" -eq 0 ]
