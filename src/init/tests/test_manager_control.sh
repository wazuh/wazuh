#!/bin/bash

# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

# Drives the manager's wazuh-manager-control (wazuh-server.sh) start, restart and reload against a
# throwaway install directory whose programs are stubs: each daemon starts a background sleep under
# its own name and writes its pid file, as a daemon does once it is up, unless a fail-<daemon> file
# asks it to exit 1 (with a deaf-<daemon> file the process it starts ignores SIGTERM, with a
# termunlink-<daemon> file it is a process that, on SIGTERM, removes its pid file as clusterd does, adds a
# line to sigterms-<daemon> and exits a second later: clusterd exits at once, the stub lingers so that
# stop's signal still reaches it); its -t passes unless a testfail-<daemon> file holds the output it
# prints on stderr before exiting 1; with a dies-<daemon> file its process exits a second after the launch,
# its pid file written;
# wazuh-manager-conf accepts the configuration (a master, authd enabled; logging.log_format is what the
# log-format file holds, unset without one); the bundled interpreter answers the engine readiness probe; the
# credential resolver is a stub that accepts everything. Checks which daemons are left running when one of
# them does not start.
#
#   ./test_manager_control.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${SCRIPT_DIR}/../wazuh-server.sh"

# Start order (the reverse of DAEMONS in wazuh-server.sh).
DAEMONS="wazuh-manager-apid wazuh-manager-authd wazuh-manager-db wazuh-manager-analysisd wazuh-manager-remoted wazuh-manager-modulesd wazuh-manager-clusterd"

failures=0
checks=0

WORK="$(mktemp -d)"

# Stops every stub left running, by the pids its files hold.
cleanup() {

    local pid

    for pid in $(cat "${WORK}"/*/var/run/*.pid 2>/dev/null); do
        kill "${pid}" 2>/dev/null
    done
    rm -rf "${WORK}"

}
trap cleanup EXIT

# The control script signals a pid only when its command line names the daemon: the binary, or for
# apid and clusterd the python script, whose name has underscores.
DAEMON_STUB='#!/bin/bash
dir=$(cd "$(dirname "$0")/.." && pwd)
name=$(basename "$0")
if [ "$1" = "-t" ]; then
    [ -f "${dir}/testfail-${name}" ] || exit 0
    cat "${dir}/testfail-${name}" >&2
    exit 1
fi
[ -f "${dir}/fail-${name}" ] && exit 1
case "${name}" in
    *-apid|*-clusterd) title="${dir}/framework/scripts/${name//-/_}.py" ;;
    *) title="$0" ;;
esac
if [ -f "${dir}/deaf-${name}" ]; then
    # A subshell of this stub, so its command line names the daemon.
    (trap "" TERM; while :; do sleep 1; done) > /dev/null 2>&1 &
elif [ -f "${dir}/termunlink-${name}" ]; then
    # A subshell: its command line is this stub, which names the daemon.
    (
        trap "echo >> \"${dir}/sigterms-${name}\"; rm -f \"${dir}/var/run/${name}-\${BASHPID}.pid\"; kill \$!; sleep 1; exit 0" TERM
        sleep 300 &
        wait $!
    ) > /dev/null 2>&1 &
elif [ -f "${dir}/dies-${name}" ]; then
    exec -a "${title}" sleep 1 > /dev/null 2>&1 &
else
    exec -a "${title}" sleep 300 > /dev/null 2>&1 &
fi
echo $! > "${dir}/var/run/${name}-$!.pid"
exit 0
'

# Put in PATH as sort, the command that reads each pid file the control script looks up, last.
# Armed for one daemon by a file in the tree: sigterm-<daemon> sends that daemon SIGTERM right after a
# lookup has read its pid file and returns once the pid file is gone; misread-<daemon> lets one read of
# the pid file through and empties the next one, as a read racing a write of the file would. Anything
# else runs the real command.
SHIM='#!/bin/bash
PATH=":${PATH}:"
PATH="${PATH//:$(dirname "$0"):/:}"
PATH="${PATH#:}"
PATH="${PATH%:}"
cmd=$(basename "$0")
file="${!#}"
dir="${file%/var/run/*}"
base="${file##*/}"
daemon="${base%-*}"
pid="${base##*-}"
pid="${pid%.pid}"
if [ "${cmd} $1" = "sort -u" ] && [ -f "${dir}/sigterm-${daemon}" ]; then
    rm -f "${dir}/sigterm-${daemon}"
    sort "$@"
    rc=$?
    kill -TERM "${pid}"
    for _ in {1..50}; do
        [ -e "${file}" ] || break
        sleep 0.1
    done
    exit ${rc}
fi
if [ "${cmd} $1" = "sort -u" ] && [ -f "${dir}/misread-${daemon}" ]; then
    if [ -f "${dir}/misread-${daemon}.seen" ]; then
        rm -f "${dir}/misread-${daemon}" "${dir}/misread-${daemon}.seen"
        exit 0
    fi
    touch "${dir}/misread-${daemon}.seen"
fi
exec "${cmd}" "$@"
'
mkdir "${WORK}/shim"
printf '%s' "${SHIM}" > "${WORK}/shim/sort"
chmod +x "${WORK}/shim/sort"

# validate succeeds; get answers the keys the control script reads. A conf-invalid file makes it fail every
# command with no output, as the real CLI does on a configuration its validator refuses.
CONF_STUB='#!/bin/sh
dir="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "${dir}/conf-invalid" ] && exit 1
for arg in "$@"; do
    case "${last}" in
        get)
            case "${arg}" in
                cluster.node_type) echo master ;;
                auth.disabled) echo false ;;
                logging.log_format) cat "${dir}/log-format" 2>/dev/null ;;
            esac
            exit 0
            ;;
    esac
    last="${arg}"
done
exit 0
'

# The control script signals only processes of wazuh-manager, an account the host running this need not
# have: id -u wazuh-manager answers the uid in the case's service-uid file, the caller's when there is none.
ID_STUB='#!/bin/sh
if [ "$1" = "-u" ] && [ "$2" = "wazuh-manager" ]; then
    cat "$(dirname "$0")/../service-uid" 2>/dev/null || PATH="${PATH#*:}" id -u
    exit 0
fi
PATH="${PATH#*:}" exec id "$@"
'

# Builds a fresh tree at ${WORK}/<case>. The copy of wazuh-manager-control reads its own cgroup from the tree's
# cgroup file (absent unless a case writes it), never the host's, so no case takes it for wazuh-manager.service.
new_tree() {

    local dir="${WORK}/$1" daemon

    mkdir -p "${dir}/bin" "${dir}/var/run" "${dir}/tmp" "${dir}/logs" "${dir}/queue/sockets" \
        "${dir}/framework/python/bin" "${dir}/stubs" "${dir}/stubbin"
    printf '%s' "${ID_STUB}" > "${dir}/stubs/id"
    sed -e "s|^SELF_CGROUP=.*|SELF_CGROUP=\"${dir}/cgroup\"|" "${TARGET}" > "${dir}/bin/wazuh-manager-control"
    for daemon in ${DAEMONS}; do
        printf '%s' "${DAEMON_STUB}" > "${dir}/bin/${daemon}"
    done
    printf '%s' "${CONF_STUB}" > "${dir}/bin/wazuh-manager-conf"
    printf '#!/bin/sh\nexit 0\n' > "${dir}/bin/wazuh-manager-resolve-credentials"
    # The engine probe passes; service_write's calls (-I -c <code> <path> <append|replace>) run the host's
    # interpreter, so the markers and log lines it writes are the real snippet's.
    printf '#!/bin/sh\ncase "$5" in append|replace) exec python3 "$@" ;; esac\nexit 0\n' \
        > "${dir}/framework/python/bin/python3"
    chmod +x "${dir}/bin/"* "${dir}/framework/python/bin/python3" "${dir}/stubs/id"

}

# Runs wazuh-manager-control [-j] <action> in the case's tree; prints its exit status.
control() {

    local case="$1"
    shift
    PATH="${WORK}/${case}/stubs:${PATH}" "${WORK}/${case}/bin/wazuh-manager-control" "$@" \
        > "${WORK}/${case}/out" 2> "${WORK}/${case}/err"
    echo $?

}

# The daemons of the case whose stub is still running, in start order.
running() {

    local daemon pid out=""

    for daemon in ${DAEMONS}; do
        for pid in $(cat "${WORK}/$1/var/run/${daemon}"-*.pid 2>/dev/null); do
            kill -0 "${pid}" 2>/dev/null && out="${out} ${daemon}"
        done
    done
    echo "${out# }"

}

# Stops the stubs of the given daemons, as a crash would.
crash() {

    local case="$1" daemon pid
    shift

    for daemon in "$@"; do
        for pid in $(cat "${WORK}/${case}/var/run/${daemon}"-*.pid 2>/dev/null); do
            kill "${pid}"
        done
    done

}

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

new_tree start_ok
check "the copy reads the tree's cgroup file" "SELF_CGROUP=\"${WORK}/start_ok/cgroup\"" \
    "$(grep '^SELF_CGROUP=' "${WORK}/start_ok/bin/wazuh-manager-control")"
check "start brings every daemon up" "0" "$(control start_ok start)"
check "every daemon runs" "${DAEMONS}" "$(running start_ok)"

# remoted does not come up after apid, authd, wazuh-db and analysisd did.
new_tree start_fail
touch "${WORK}/start_fail/fail-wazuh-manager-remoted"
check "start fails when a daemon does not start" "1" "$(control start_fail start)"
check "the daemons that start brought up are stopped" "" "$(running start_fail)"
check "the daemon that did not start is marked" "start" "$(cat "${WORK}/start_fail/var/run/wazuh-manager-remoted.failed")"
check "the lock is released" "no" "$([ -d "${WORK}/start_fail/var/start-script-lock" ] && echo yes || echo no)"

# With -j, still one JSON document, closed at the failed daemon.
new_tree start_fail_json
touch "${WORK}/start_fail_json/fail-wazuh-manager-remoted"
check "start -j fails when a daemon does not start" "1" "$(control start_fail_json -j start)"
check "start -j prints one document" \
    '{"error":0,"data":[{"daemon":"wazuh-manager-apid","status":"running"},{"daemon":"wazuh-manager-authd","status":"running"},{"daemon":"wazuh-manager-db","status":"running"},{"daemon":"wazuh-manager-analysisd","status":"running"},{"daemon":"wazuh-manager-remoted","status":"error"}]}' \
    "$(cat "${WORK}/start_fail_json/out")"
check "start -j stops what it brought up" "" "$(running start_fail_json)"

# Starting the daemons that are down must not take down the ones already running.
new_tree start_partial
control start_partial start > /dev/null
crash start_partial wazuh-manager-modulesd wazuh-manager-clusterd
touch "${WORK}/start_partial/fail-wazuh-manager-clusterd"
check "start fails again on the daemon that is down" "1" "$(control start_partial start)"
check "only what that start brought up is stopped" \
    "wazuh-manager-apid wazuh-manager-authd wazuh-manager-db wazuh-manager-analysisd wazuh-manager-remoted" \
    "$(running start_partial)"

new_tree restart_fail
control restart_fail start > /dev/null
touch "${WORK}/restart_fail/fail-wazuh-manager-remoted"
check "restart fails when a daemon does not start" "1" "$(control restart_fail restart)"
check "a failed restart leaves no daemon running" "" "$(running restart_fail)"

# A reload keeps remoted up; it stops what it restarted.
new_tree reload_fail
control reload_fail start > /dev/null
touch "${WORK}/reload_fail/fail-wazuh-manager-modulesd"
check "reload fails when a daemon does not start" "1" "$(control reload_fail reload)"
check "a failed reload leaves only remoted running" "wazuh-manager-remoted" "$(running reload_fail)"

# A restart refused by its checks has not taken the lock yet: the lock, and the start and restart markers,
# belong to the run that holds it.
new_tree refused_while_locked
# The holder runs under the control script's name: lock() takes the lock of any other program as stale.
(exec -a wazuh-manager-control sleep 300) &
holder=$!
mkdir "${WORK}/refused_while_locked/var/start-script-lock"
echo "${holder}" > "${WORK}/refused_while_locked/var/start-script-lock/pid"
: > "${WORK}/refused_while_locked/var/run/wazuh-manager-db.start"
: > "${WORK}/refused_while_locked/var/run/.restart"
printf 'Invalid configuration\n' > "${WORK}/refused_while_locked/testfail-wazuh-manager-analysisd"
check "a restart refused by a daemon's -t fails" "1" "$(control refused_while_locked restart)"
check "the refused restart leaves the holder's lock" "${holder}" \
    "$(cat "${WORK}/refused_while_locked/var/start-script-lock/pid")"
check "the refused restart leaves the holder's start markers" "yes" \
    "$([ -e "${WORK}/refused_while_locked/var/run/wazuh-manager-db.start" ] && echo yes || echo no)"
check "the refused restart leaves the holder's restart marker" "yes" \
    "$([ -e "${WORK}/refused_while_locked/var/run/.restart" ] && echo yes || echo no)"
kill "${holder}"
wait "${holder}" 2>/dev/null

# A daemon's -t refuses the check that the service-control helper runs before an API restart: the
# refusal and its reason (the last line of the test's output) reach the manager log, since the
# helper's own output reaches no log.
new_tree check_refused
printf 'Error loading configuration: analysisd.orchestrator_threads out of range\n' \
    > "${WORK}/check_refused/testfail-wazuh-manager-analysisd"
check "check -j is refused by a daemon's -t" "1" "$(control check_refused -j check)"
check "check -j prints the refusal" '{"error":20,"message":"wazuh-manager-analysisd: Configuration error."}' \
    "$(cat "${WORK}/check_refused/out")"
check "the refusal and its reason are logged" \
    "wazuh-manager-control: ERROR: wazuh-manager-analysisd: Configuration error: Error loading configuration: analysisd.orchestrator_threads out of range" \
    "$(sed 's/^[^ ]* [^ ]* //' "${WORK}/check_refused/logs/wazuh-manager.log")"
check "check starts nothing" "" "$(running check_refused)"

# A C daemon prints dated log lines: the last one is the reason, without its date.
new_tree check_refused_c
printf '2026/10/29 10:00:00 wazuh-manager-modulesd: INFO: Started.\n2026/10/29 10:00:00 wazuh-manager-modulesd: CRITICAL: (2302): Invalid definition for vulnerability-detection.scan_workers: 99.\n\n' \
    > "${WORK}/check_refused_c/testfail-wazuh-manager-modulesd"
check "check is refused by modulesd's -t" "1" "$(control check_refused_c check)"
check "the last line of the test's output is logged, undated" \
    "wazuh-manager-control: ERROR: wazuh-manager-modulesd: Configuration error: wazuh-manager-modulesd: CRITICAL: (2302): Invalid definition for vulnerability-detection.scan_workers: 99." \
    "$(sed 's/^[^ ]* [^ ]* //' "${WORK}/check_refused_c/logs/wazuh-manager.log")"

# The restart marker (var/run/.restart), which the API reports as 'restarting', exists only while its
# restart or reload holds the lock.

# Plants the lock and the marker a restart leaves when it is killed holding the lock: a systemctl restart
# merged into a running reload kills the reload's script.
killed_restart() {

    local dir="${WORK}/$1" pid

    sh -c 'exit 0' &
    pid=$!
    wait "${pid}"
    mkdir "${dir}/var/start-script-lock"
    echo "${pid}" > "${dir}/var/start-script-lock/pid"
    : > "${dir}/var/run/.restart"
    # Killed while starting the daemons, after this one's start marker.
    : > "${dir}/var/run/wazuh-manager-db.start"

}

marker() {

    [ -e "${WORK}/$1/var/run/.restart" ] && echo yes || echo no

}

new_tree restart_marker
control restart_marker start > /dev/null
check "restart succeeds" "0" "$(control restart_marker restart)"
check "a finished restart leaves no marker" "no" "$(marker restart_marker)"

new_tree stop_killed_restart
control stop_killed_restart start > /dev/null
killed_restart stop_killed_restart
check "stop takes the lock of a killed restart" "0" "$(control stop_killed_restart stop)"
check "stop drops the marker of a killed restart" "no" "$(marker stop_killed_restart)"
check "stop drops the start markers of a killed restart" "no" \
    "$([ -e "${WORK}/stop_killed_restart/var/run/wazuh-manager-db.start" ] && echo yes || echo no)"
check "stop stops every daemon" "" "$(running stop_killed_restart)"

new_tree start_killed_restart
killed_restart start_killed_restart
check "start takes the lock of a killed restart" "0" "$(control start_killed_restart start)"
check "start drops the marker of a killed restart" "no" "$(marker start_killed_restart)"

new_tree status_killed_restart
control status_killed_restart start > /dev/null
killed_restart status_killed_restart
control status_killed_restart status > /dev/null
check "status drops the marker of a killed restart" "no" "$(marker status_killed_restart)"
check "status drops the start markers of a killed restart" "no" \
    "$([ -e "${WORK}/status_killed_restart/var/run/wazuh-manager-db.start" ] && echo yes || echo no)"

# A configuration whose role cannot be read: status says so, lists apid only while it runs, and keeps
# judging by the daemons alone.
new_tree status_no_role
control status_no_role start > /dev/null
touch "${WORK}/status_no_role/conf-invalid"
check "status with an unreadable role still exits 0 while every daemon runs" "0" "$(control status_no_role status)"
check "status says the role cannot be read" "yes" \
    "$(grep -q '^Cannot read cluster.node_type, check the /etc/wazuh-manager/wazuh-manager.conf file.$' \
        "${WORK}/status_no_role/out" && echo yes || echo no)"
check "status still lists a running apid" "yes" \
    "$(grep -qx 'wazuh-manager-apid is running...' "${WORK}/status_no_role/out" && echo yes || echo no)"
check "status -j with an unreadable role exits 0 too" "0" "$(control status_no_role -j status)"
check "status -j lists apid in its document" "yes" \
    "$(grep -q '{"daemon":"wazuh-manager-apid","status":"running"}' "${WORK}/status_no_role/out" && echo yes || echo no)"
check "status -j carries the notice in its document, beside error 0" "yes" \
    "$(grep -q '^{"error":0,"message":"Cannot read cluster.node_type, check the /etc/wazuh-manager/wazuh-manager.conf file.","data":\[' \
        "${WORK}/status_no_role/out" && echo yes || echo no)"
check "status -j writes nothing on stderr for it" "" "$(cat "${WORK}/status_no_role/err")"
crash status_no_role wazuh-manager-apid
check "a stopped apid does not fail the status when the role cannot be read" "0" "$(control status_no_role status)"
check "a stopped apid is not listed when the role cannot be read" "no" \
    "$(grep -q 'wazuh-manager-apid' "${WORK}/status_no_role/out" && echo yes || echo no)"
check "status -j does not list the stopped apid either" "no" \
    "$(control status_no_role -j status > /dev/null; grep -q 'wazuh-manager-apid' "${WORK}/status_no_role/out" && echo yes || echo no)"
# auth.disabled cannot be read either, so authd is judged the same way: it may not belong on this node.
check "status lists a running authd when the configuration cannot be read" "yes" \
    "$(control status_no_role status > /dev/null; grep -qx 'wazuh-manager-authd is running...' "${WORK}/status_no_role/out" && echo yes || echo no)"
crash status_no_role wazuh-manager-authd
check "a stopped authd does not fail the status when the configuration cannot be read" "0" "$(control status_no_role status)"
check "a stopped authd is not listed when the configuration cannot be read" "no" \
    "$(grep -q 'wazuh-manager-authd' "${WORK}/status_no_role/out" && echo yes || echo no)"
crash status_no_role wazuh-manager-db
check "any other stopped daemon still fails the status when the configuration cannot be read" "1" "$(control status_no_role status)"

# With a readable master role, a stopped apid fails status as any other daemon does.
new_tree status_master
control status_master start > /dev/null
crash status_master wazuh-manager-apid
check "a stopped apid fails status on a master" "1" "$(control status_master status)"

# A restart waiting for the lock has not written its marker yet, so a stop holding the lock can't drop it.
new_tree queued_restart
control queued_restart start > /dev/null
# The holder runs under the control script's name: lock() takes the lock of any other program as stale.
(exec -a wazuh-manager-control sleep 300) &
holder=$!
mkdir "${WORK}/queued_restart/var/start-script-lock"
echo "${holder}" > "${WORK}/queued_restart/var/start-script-lock/pid"
control queued_restart restart > "${WORK}/queued_restart/status" &
queued=$!
sleep 3
check "a restart waiting for the lock writes no marker" "no" "$(marker queued_restart)"
kill "${holder}"
wait "${holder}" 2>/dev/null
wait "${queued}"
check "the queued restart runs once the lock is free" "0" "$(cat "${WORK}/queued_restart/status")"
check "the queued restart leaves no marker" "no" "$(marker queued_restart)"

# Taking over daemons started by hand. The stubs run in this test's cgroup, never wazuh-manager.service's, so
# every running stub counts as outside the unit; the tree's cgroup file says where the control script runs.
UNIT_CGROUP="0::/system.slice/wazuh-manager.service"
SESSION_CGROUP="0::/user.slice/user-0.slice/session-1.scope"

# Starts the stubs of the given daemons by hand, as a partial hand start leaves them.
hand_start() {

    local case="$1" daemon
    shift

    for daemon in "$@"; do
        "${WORK}/${case}/bin/${daemon}"
    done

}

# The pids of the case's running stubs, one "<daemon> <pid>" line each, in start order.
pids() {

    local daemon pid

    for daemon in ${DAEMONS}; do
        for pid in $(cat "${WORK}/$1/var/run/${daemon}"-*.pid 2>/dev/null); do
            echo "${daemon} ${pid}"
        done
    done

}

# The daemons whose pid is the same in the two pid lists $2 and $3 of case $1, in start order.
kept() {

    local daemon out=""

    for daemon in ${DAEMONS}; do
        if [ -n "$(printf '%s\n' "$2" | grep "^${daemon} ")" ] && \
            [ "$(printf '%s\n' "$2" | grep "^${daemon} ")" = "$(printf '%s\n' "$3" | grep "^${daemon} ")" ]; then
            out="${out} ${daemon}"
        fi
    done
    echo "${out# }"

}

new_tree takeover
hand_start takeover wazuh-manager-db wazuh-manager-remoted wazuh-manager-apid
before="$(pids takeover)"
printf '%s\n' "${UNIT_CGROUP}" > "${WORK}/takeover/cgroup"
check "start in the unit succeeds" "0" "$(control takeover start)"
check "start in the unit leaves every daemon running" "${DAEMONS}" "$(running takeover)"
check "start in the unit restarts the daemons started outside it" "" "$(kept takeover "${before}" "$(pids takeover)")"
check "start in the unit names the daemons it takes over" "yes" \
    "$(grep -qx 'Running outside wazuh-manager.service, restarting inside it: wazuh-manager-remoted wazuh-manager-db wazuh-manager-apid' \
        "${WORK}/takeover/out" && echo yes || echo no)"

new_tree takeover_json
hand_start takeover_json wazuh-manager-db
printf '%s\n' "${UNIT_CGROUP}" > "${WORK}/takeover_json/cgroup"
check "start -j in the unit succeeds" "0" "$(control takeover_json -j start)"
check "start -j in the unit prints one document" \
    '{"error":0,"data":[{"daemon":"wazuh-manager-apid","status":"running"},{"daemon":"wazuh-manager-authd","status":"running"},{"daemon":"wazuh-manager-db","status":"running"},{"daemon":"wazuh-manager-analysisd","status":"running"},{"daemon":"wazuh-manager-remoted","status":"running"},{"daemon":"wazuh-manager-modulesd","status":"running"},{"daemon":"wazuh-manager-clusterd","status":"running"}]}' \
    "$(cat "${WORK}/takeover_json/out")"

# A cgroup v1 file: the name=systemd line names the unit.
new_tree takeover_v1
hand_start takeover_v1 wazuh-manager-remoted
before="$(pids takeover_v1)"
printf '12:pids:/system.slice/wazuh-manager.service\n1:name=systemd:/system.slice/wazuh-manager.service\n' \
    > "${WORK}/takeover_v1/cgroup"
control takeover_v1 start > /dev/null
check "a cgroup v1 unit line counts as inside the unit" "" "$(kept takeover_v1 "${before}" "$(pids takeover_v1)")"

# Outside the unit (a hand start, a session), or in a unit whose name only ends like the manager's, nothing is
# taken over.
for cgroup in "${SESSION_CGROUP}" "1:name=systemd:/system.slice/my-wazuh-manager.service" ""; do
    new_tree takeover_none
    hand_start takeover_none wazuh-manager-db wazuh-manager-remoted wazuh-manager-apid
    before="$(pids takeover_none)"
    [ -n "${cgroup}" ] && printf '%s\n' "${cgroup}" > "${WORK}/takeover_none/cgroup"
    check "start in cgroup '${cgroup}' succeeds" "0" "$(control takeover_none start)"
    check "start in cgroup '${cgroup}' keeps the daemons already running" \
        "wazuh-manager-apid wazuh-manager-db wazuh-manager-remoted" "$(kept takeover_none "${before}" "$(pids takeover_none)")"
    check "start in cgroup '${cgroup}' takes nothing over" "no" \
        "$(grep -q 'Running outside' "${WORK}/takeover_none/out" && echo yes || echo no)"
    crash takeover_none ${DAEMONS}
    rm -rf "${WORK}/takeover_none"
done

# A reload in the unit keeps remoted, even when it runs outside the unit.
new_tree takeover_reload
control takeover_reload start > /dev/null
before="$(pids takeover_reload)"
printf '%s\n' "${UNIT_CGROUP}" > "${WORK}/takeover_reload/cgroup"
check "reload in the unit succeeds" "0" "$(control takeover_reload reload)"
check "reload in the unit keeps remoted" "wazuh-manager-remoted" \
    "$(kept takeover_reload "${before}" "$(pids takeover_reload)")"
check "reload in the unit leaves every daemon running" "${DAEMONS}" "$(running takeover_reload)"

# A start refused by its checks stops nothing, in the unit too.
new_tree takeover_refused
hand_start takeover_refused wazuh-manager-db wazuh-manager-remoted
before="$(pids takeover_refused)"
printf '%s\n' "${UNIT_CGROUP}" > "${WORK}/takeover_refused/cgroup"
printf 'Invalid configuration\n' > "${WORK}/takeover_refused/testfail-wazuh-manager-analysisd"
check "a refused start in the unit fails" "1" "$(control takeover_refused start)"
check "a refused start in the unit keeps the daemons running outside it" \
    "wazuh-manager-db wazuh-manager-remoted" "$(kept takeover_refused "${before}" "$(pids takeover_refused)")"

# A take-over resolves the credentials after its stop, as a restart does: the start's own resolution ran while
# the hand-started modulesd was up, and so did nothing. The resolver stub logs its mode, and refuses --prestart
# when a prestart-fail file exists.
RESOLVER_STUB='#!/bin/sh
dir=$(cd "$(dirname "$0")/.." && pwd)
echo "$1" >> "${dir}/resolver.log"
[ "$1" = "--prestart" ] && [ -f "${dir}/prestart-fail" ] && { echo "resolve-credentials: missing indexer password"; exit 1; }
exit 0
'
for outcome in resolved refused; do
    new_tree "creds_${outcome}"
    printf '%s' "${RESOLVER_STUB}" > "${WORK}/creds_${outcome}/bin/wazuh-manager-resolve-credentials"
    chmod +x "${WORK}/creds_${outcome}/bin/wazuh-manager-resolve-credentials"
    hand_start "creds_${outcome}" wazuh-manager-modulesd wazuh-manager-db
    printf '%s\n' "${UNIT_CGROUP}" > "${WORK}/creds_${outcome}/cgroup"
    [ "${outcome}" = refused ] && touch "${WORK}/creds_${outcome}/prestart-fail"
done
check "start in the unit over a hand-started modulesd succeeds" "0" "$(control creds_resolved start)"
check "the take-over resolves the credentials once, after its stop" "--prestart" \
    "$(grep -x -- '--prestart' "${WORK}/creds_resolved/resolver.log")"
check "start in the unit with unresolved credentials fails" "1" "$(control creds_refused start)"
check "a take-over refused by the credentials leaves no daemon running" "" "$(running creds_refused)"
check "a take-over refused by the credentials releases the lock" "no" \
    "$([ -d "${WORK}/creds_refused/var/start-script-lock" ] && echo yes || echo no)"

# With modulesd not among the daemons taken over, the start's own resolution already ran: no second one.
new_tree creds_once
printf '%s' "${RESOLVER_STUB}" > "${WORK}/creds_once/bin/wazuh-manager-resolve-credentials"
chmod +x "${WORK}/creds_once/bin/wazuh-manager-resolve-credentials"
hand_start creds_once wazuh-manager-db
printf '%s\n' "${UNIT_CGROUP}" > "${WORK}/creds_once/cgroup"
check "start in the unit over a hand-started wazuh-db succeeds" "0" "$(control creds_once start)"
check "a take-over without modulesd resolves the credentials once" "1" \
    "$(grep -cx -- '--prestart' "${WORK}/creds_once/resolver.log")"

# A pid file a dead daemon left behind, whose pid another program got since, takes nothing over: the start
# in the unit neither signals that process nor counts the daemon as running outside the unit.
new_tree takeover_reused_pid
sleep 300 &
victim=$!
echo "${victim}" > "${WORK}/takeover_reused_pid/var/run/wazuh-manager-db-${victim}.pid"
printf '%s\n' "${UNIT_CGROUP}" > "${WORK}/takeover_reused_pid/cgroup"
check "start in the unit succeeds with a pid file naming another process" "0" "$(control takeover_reused_pid start)"
check "the take-over does not signal a process that is not the daemon" "alive" \
    "$(kill -0 "${victim}" 2>/dev/null && echo alive || echo gone)"
check "the take-over reports nothing for it" "" \
    "$(grep -h 'Running outside wazuh-manager.service' "${WORK}/takeover_reused_pid/out")"
kill "${victim}" 2>/dev/null
wait "${victim}" 2>/dev/null
rm -f "${WORK}/takeover_reused_pid/var/run/wazuh-manager-db-${victim}.pid"
check "every daemon runs after that start" "${DAEMONS}" "$(running takeover_reused_pid)"

# The take-over's stop runs inside the unit's start, so the daemons that do not exit share one wait of
# MAX_KILL_TRIES seconds, not one each: three stopped stubs (a stopped process ignores SIGTERM) with
# MAX_KILL_TRIES=6 cost one wait of 6 s, where a wait each would take 15 s. The rest of the start takes a
# few seconds more in both cases.
new_tree takeover_stuck
sed -i 's/^MAX_KILL_TRIES=.*/MAX_KILL_TRIES=6/' "${WORK}/takeover_stuck/bin/wazuh-manager-control"
hand_start takeover_stuck wazuh-manager-db wazuh-manager-remoted wazuh-manager-apid
before="$(pids takeover_stuck)"
printf '%s\n' "${before}" | while read -r _ pid; do kill -STOP "${pid}"; done
printf '%s\n' "${UNIT_CGROUP}" > "${WORK}/takeover_stuck/cgroup"
SECONDS=0
check "start in the unit succeeds when the daemons taken over do not exit" "0" "$(control takeover_stuck start)"
check "the daemons taken over share one wait" "yes" "$([ "${SECONDS}" -lt 15 ] && echo yes || echo "no (${SECONDS} s)")"
check "the take-over kills the daemons that did not exit" "3" \
    "$(grep -c "couldn't be terminated. It will be killed." "${WORK}/takeover_stuck/out")"
check "the daemons that did not exit are restarted" "" "$(kept takeover_stuck "${before}" "$(pids takeover_stuck)")"
check "every daemon runs after that take-over" "${DAEMONS}" "$(running takeover_stuck)"

# The control script never calls systemctl itself: a hand start stays outside the unit.
new_tree no_systemctl
printf '#!/bin/sh\necho "$*" >> "%s"\nexit 0\n' "${WORK}/no_systemctl/systemctl.log" > "${WORK}/no_systemctl/stubbin/systemctl"
chmod +x "${WORK}/no_systemctl/stubbin/systemctl"
for action in start reload restart check stop; do
    PATH="${WORK}/no_systemctl/stubbin:${PATH}" control no_systemctl "${action}" > /dev/null
done
check "start, reload, restart, check and stop call no systemctl" "" \
    "$(cat "${WORK}/no_systemctl/systemctl.log" 2>/dev/null)"

# var/run is writable by the service account, so a pid file there is a claim: stop signals a process only
# when its pid file is what a daemon writes, a lone regular file <daemon>-<pid>.pid holding that same pid.
new_tree planted_pid
control planted_pid start > /dev/null
sleep 300 &
victim=$!
run="${WORK}/planted_pid/var/run"
# The content names another process than the file name does
echo "${victim}" > "${run}/wazuh-manager-db-1.pid"
# Arguments for kill instead of a pid
echo "-9 ${victim}" > "${run}/wazuh-manager-authd-${victim}.pid"
# A link and a hard link to a file holding the pid
echo "${victim}" > "${WORK}/planted_pid/elsewhere"
ln -s "${WORK}/planted_pid/elsewhere" "${run}/wazuh-manager-remoted-${victim}.pid"
ln "${WORK}/planted_pid/elsewhere" "${run}/wazuh-manager-modulesd-${victim}.pid"
# A name that is no pid
echo "${victim}" > "${run}/wazuh-manager-clusterd-x${victim}.pid"
check "stop succeeds with planted pid files" "0" "$(control planted_pid stop)"
check "stop does not signal what a planted pid file names" "alive" \
    "$(kill -0 "${victim}" 2>/dev/null && echo alive || echo gone)"
check "stop still stops every daemon" "" "$(running planted_pid)"
kill "${victim}" 2>/dev/null
wait "${victim}" 2>/dev/null

# A well-formed pid file is still a claim: only a process that runs as wazuh-manager is signaled, whoever
# owns the file. Here the service account is another uid than the stubs', so none of them is its process.
new_tree foreign_pid
control foreign_pid start > /dev/null
foreign=$(cat "${WORK}/foreign_pid/var/run/"*.pid)
foreign_db=$(cat "${WORK}/foreign_pid/var/run/"wazuh-manager-db-*.pid)
echo $(($(id -u) + 1)) > "${WORK}/foreign_pid/service-uid"
check "status does not count a process of another user" "1" "$(control foreign_pid status)"
check "status says whose process it is not" "yes" \
    "$(grep -qx "wazuh-manager-db: Process ${foreign_db} does not run as wazuh-manager, left running." \
        "${WORK}/foreign_pid/out" && echo yes || echo no)"
check "status -j does not report it on either stream" "" \
    "$(control foreign_pid -j status > /dev/null; cat "${WORK}/foreign_pid/out" "${WORK}/foreign_pid/err" | grep 'left running')"
check "stop succeeds with pid files of another user's processes" "0" "$(control foreign_pid stop)"
check "stop says it left the process running, once" "1" \
    "$(grep -cx "wazuh-manager-db: Process ${foreign_db} does not run as wazuh-manager, left running." \
        "${WORK}/foreign_pid/out")"
check "stop writes nothing on stderr for it" "" "$(cat "${WORK}/foreign_pid/err")"
check "stop does not signal a process of another user" "7" \
    "$(alive=0; for pid in ${foreign}; do kill -0 "${pid}" 2>/dev/null && alive=$((alive + 1)); done; echo "${alive}")"
kill ${foreign} 2>/dev/null

# A daemon that ignores SIGTERM is killed once the wait is over.
new_tree deaf
touch "${WORK}/deaf/deaf-wazuh-manager-db"
control deaf start > /dev/null
deaf_pid=$(cat "${WORK}/deaf/var/run/"wazuh-manager-db-*.pid)
check "stop succeeds with a daemon that ignores SIGTERM" "0" "$(control deaf stop)"
check "stop says it kills that daemon" "yes" \
    "$(grep -qx "Process wazuh-manager-db couldn't be terminated. It will be killed." "${WORK}/deaf/out" && echo yes || echo no)"
check "the daemon that ignores SIGTERM is gone" "gone" "$(kill -0 "${deaf_pid}" 2>/dev/null && echo alive || echo gone)"

# The daemons append to their pid file: one a dead daemon left, whose pid the next start got again,
# holds the pid on two lines and is still that daemon's.
new_tree appended_pid
control appended_pid start > /dev/null
for appended in "${WORK}/appended_pid/var/run/"wazuh-manager-db-*.pid; do
    pid_line=$(cat "${appended}"); echo "${pid_line}" >> "${appended}"
done
check "status sees a daemon whose pid file holds its pid twice" "0" "$(control appended_pid status)"
check "stop succeeds with that pid file" "0" "$(control appended_pid stop)"
check "stop stops that daemon too" "" "$(running appended_pid)"

# A well-formed pid file of the service account's can still name a process that is not the daemon: the
# pid a dead daemon left behind, taken again by another process.
new_tree reused_pid
control reused_pid start > /dev/null
sleep 300 &
victim=$!
echo "${victim}" > "${WORK}/reused_pid/var/run/wazuh-manager-db-${victim}.pid"
check "stop succeeds with a pid file naming another process" "0" "$(control reused_pid stop)"
check "stop does not signal a process that is not the daemon" "alive" \
    "$(kill -0 "${victim}" 2>/dev/null && echo alive || echo gone)"
check "stop still stops every daemon" "" "$(running reused_pid)"
kill "${victim}" 2>/dev/null
wait "${victim}" 2>/dev/null

# A pid file linked to a file the service account cannot read, run through by a restart as root: the
# linked file is never printed.
new_tree planted_link
control planted_link start > /dev/null
printf 'CANARY-word1 secondword\n' > "${WORK}/planted_link/canary"
sleep 300 &
victim=$!
ln -s "${WORK}/planted_link/canary" "${WORK}/planted_link/var/run/wazuh-manager-clusterd-${victim}.pid"
check "restart succeeds with a pid file linked to another file" "0" "$(control planted_link restart)"
check "restart does not print the linked file" "" \
    "$(grep -h -e CANARY -e secondword "${WORK}/planted_link/out" "${WORK}/planted_link/err")"
check "every daemon runs after that restart" "${DAEMONS}" "$(running planted_link)"
kill "${victim}" 2>/dev/null
wait "${victim}" 2>/dev/null

# Prints gone once <pid> has exited, within 5 s, or alive. Nothing reaps a stub here, so a zombie is gone.
gone() {

    local tries

    for tries in 1 2 3 4 5 6 7 8 9 10; do
        case "$(ps -o stat= -p "$1")" in
            ''|Z*) echo gone; return ;;
        esac
        sleep 0.5
    done
    echo alive

}

# clusterd removes its pid file on SIGTERM, before it exits: one that gets SIGTERM after stop has seen it
# running and before stop signals it (as when it is listed twice) is still signalled, with its pid.
new_tree stop_term_unlink
touch "${WORK}/stop_term_unlink/termunlink-wazuh-manager-clusterd"
control stop_term_unlink start > /dev/null
clusterd_pid=$(cat "${WORK}/stop_term_unlink/var/run/wazuh-manager-clusterd-"*.pid)
touch "${WORK}/stop_term_unlink/sigterm-wazuh-manager-clusterd"
check "stop succeeds when clusterd removes its pid file meanwhile" "0" \
    "$(PATH="${WORK}/shim:${PATH}" control stop_term_unlink stop)"
check "clusterd got SIGTERM between stop's lookup and its signal" "no" \
    "$([ -e "${WORK}/stop_term_unlink/sigterm-wazuh-manager-clusterd" ] && echo yes || echo no)"
check "stop does not run kill without a pid" "" \
    "$(grep -i 'kill: usage' "${WORK}/stop_term_unlink/out" "${WORK}/stop_term_unlink/err")"
check "stop leaves clusterd stopped" "gone" "$(gone "${clusterd_pid}")"
check "stop signals clusterd after the lookup's SIGTERM" "2" \
    "$(grep -c '' "${WORK}/stop_term_unlink/sigterms-wazuh-manager-clusterd")"
check "stop stops every daemon" "" "$(running stop_term_unlink)"

# A launcher that exits 0 and never writes a pid file: the daemon is never seen running, so the last
# look after the wait fails the start.
new_tree start_no_pid
printf '#!/bin/sh\nexit 0\n' > "${WORK}/start_no_pid/bin/wazuh-manager-clusterd"
check "start fails when clusterd never writes a pid file" "1" "$(control start_no_pid start)"
check "the daemon that was never seen running is named" "1" \
    "$(grep -c 'wazuh-manager-clusterd did not start correctly' "${WORK}/start_no_pid/out")"

# A lookup of a running daemon's pid file can come back empty once: a daemon seen running after its launch
# has left only when two lookups in a row miss it.
new_tree start_misread
touch "${WORK}/start_misread/misread-wazuh-manager-clusterd"
check "start succeeds when a lookup misses clusterd after it was seen running" "0" \
    "$(PATH="${WORK}/shim:${PATH}" control start_misread start)"
check "every daemon runs after that start" "${DAEMONS}" "$(running start_misread)"
check "a lookup of that start came back empty" "no" \
    "$([ -e "${WORK}/start_misread/misread-wazuh-manager-clusterd" ] && echo yes || echo no)"

# A daemon that writes its pid file and exits right after (a listener port that is taken) fails the start,
# although it was seen running.
new_tree start_dies
touch "${WORK}/start_dies/dies-wazuh-manager-clusterd"
check "start fails when a daemon exits after it was seen running" "1" "$(control start_dies start)"
check "the daemon that left is named" "1" \
    "$(grep -c 'wazuh-manager-clusterd did not start correctly' "${WORK}/start_dies/out")"
check "the stop that follows lists the daemon that left once" "1" \
    "$(grep -c 'wazuh-manager-clusterd not running' "${WORK}/start_dies/out")"
check "the daemon that left is marked" "start" "$(cat "${WORK}/start_dies/var/run/wazuh-manager-clusterd.failed")"
check "the daemons that start brought up are stopped too" "" "$(running start_dies)"

# With -j the document is printed once, when the start is over: the daemon that left is an error, listed once.
ALL_BUT_CLUSTERD='{"daemon":"wazuh-manager-apid","status":"running"},{"daemon":"wazuh-manager-authd","status":"running"},{"daemon":"wazuh-manager-db","status":"running"},{"daemon":"wazuh-manager-analysisd","status":"running"},{"daemon":"wazuh-manager-remoted","status":"running"},{"daemon":"wazuh-manager-modulesd","status":"running"}'
new_tree start_dies_json
touch "${WORK}/start_dies_json/dies-wazuh-manager-clusterd"
check "start -j fails when a daemon exits after it was seen running" "1" "$(control start_dies_json -j start)"
check "start -j reports the daemon that left as an error, once" \
    '{"error":0,"data":['"${ALL_BUT_CLUSTERD}"',{"daemon":"wazuh-manager-clusterd","status":"error"}]}' \
    "$(cat "${WORK}/start_dies_json/out")"

new_tree start_no_pid_json
printf '#!/bin/sh\nexit 0\n' > "${WORK}/start_no_pid_json/bin/wazuh-manager-clusterd"
check "start -j fails when clusterd never writes a pid file" "1" "$(control start_no_pid_json -j start)"
check "start -j reports the daemon never seen running as an error, once" \
    '{"error":0,"data":['"${ALL_BUT_CLUSTERD}"',{"daemon":"wazuh-manager-clusterd","status":"error"}]}' \
    "$(cat "${WORK}/start_no_pid_json/out")"

new_tree start_ok_json
check "start -j succeeds" "0" "$(control start_ok_json -j start)"
check "start -j reports every daemon running" \
    '{"error":0,"data":['"${ALL_BUT_CLUSTERD}"',{"daemon":"wazuh-manager-clusterd","status":"running"}]}' \
    "$(cat "${WORK}/start_ok_json/out")"
check "start -j on a running manager reports every daemon running too" \
    '0 {"error":0,"data":['"${ALL_BUT_CLUSTERD}"',{"daemon":"wazuh-manager-clusterd","status":"running"}]}' \
    "$(control start_ok_json -j start) $(cat "${WORK}/start_ok_json/out")"

# A refusal is logged in the configured formats: the JSON file gets the object the daemons write.
REFUSAL='wazuh-manager-analysisd: Configuration error: a "quoted" reason with a \ in it'
JSON_REFUSAL='"tag":"wazuh-manager-control","level":"error","description":"wazuh-manager-analysisd: Configuration error: a \"quoted\" reason with a \\ in it"}'
for format in '["json"]' '["plain","json"]' '["plain"]' ''; do
    case "${format}" in
        '["json"]') tree=log_json; plain=no; json=yes ;;
        '["plain","json"]') tree=log_both; plain=yes; json=yes ;;
        '["plain"]') tree=log_plain; plain=yes; json=no ;;
        *) tree=log_unset; plain=yes; json=no ;;
    esac
    new_tree ${tree}
    [ -z "${format}" ] || printf '%s\n' "${format}" > "${WORK}/${tree}/log-format"
    printf 'a "quoted" reason with a \\ in it\n' > "${WORK}/${tree}/testfail-wazuh-manager-analysisd"
    check "check is refused (${tree})" "1" "$(control ${tree} check)"
    check "the plain log gets the refusal: ${plain} (${tree})" \
        "$([ ${plain} = yes ] && echo "wazuh-manager-control: ERROR: ${REFUSAL}")" \
        "$(sed 's/^[^ ]* [^ ]* //' "${WORK}/${tree}/logs/wazuh-manager.log" 2>/dev/null)"
    check "the JSON log gets the refusal: ${json} (${tree})" \
        "$([ ${json} = yes ] && echo "${JSON_REFUSAL}")" \
        "$(sed 's/^{"timestamp":"[0-9/]* [0-9:]*",//' "${WORK}/${tree}/logs/wazuh-manager.json" 2>/dev/null)"
done

# Without the credential resolver the credential steps are skipped, and the log says so.
new_tree no_resolver
rm -f "${WORK}/no_resolver/bin/wazuh-manager-resolve-credentials"
check "check passes without the resolver" "0" "$(control no_resolver check)"
check "the skipped credential steps are logged" \
    "wazuh-manager-control: WARNING: bin/wazuh-manager-resolve-credentials is missing or not executable: the credentials are neither checked nor resolved" \
    "$(sed 's/^[^ ]* [^ ]* //' "${WORK}/no_resolver/logs/wazuh-manager.log")"

# The debug switch is one line of bin/.process_list, however often it is set; other lines stay.
new_tree debug_toggle
printf 'OTHER="kept"\n' > "${WORK}/debug_toggle/bin/.process_list"
control debug_toggle enable debug > /dev/null
control debug_toggle enable debug > /dev/null
check "enable debug twice records it once" 'OTHER="kept"
DEBUG_CLI="-d"' "$(cat "${WORK}/debug_toggle/bin/.process_list")"
control debug_toggle disable debug > /dev/null
check "disable debug replaces the line" 'OTHER="kept"
DEBUG_CLI=""' "$(cat "${WORK}/debug_toggle/bin/.process_list")"

echo
echo "${checks} checks, ${failures} failed"
[ "${failures}" -eq 0 ]
