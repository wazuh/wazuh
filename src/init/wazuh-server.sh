#!/bin/sh

# Copyright (C) Wazuh Inc.
# wazuh-manager-control        This shell script takes care of starting
#                      or stopping Wazuh
# Author: Daniel B. Cid <daniel.cid@gmail.com>

# Getting where we are installed
LOCAL=`dirname $0`;
cd ${LOCAL}
PWD=`pwd`
DIR=`dirname $PWD`;
PLIST=${DIR}/bin/.process_list;
# The configuration directory is fixed: a custom installation home moves the home only. Kept identical
# with CONF_DIR in src/init/shared.sh and WAZUH_MANAGER_CONF_DIR in defs.h.
CONF_DIR="/etc/wazuh-manager"
WAZUH_CONF="${WAZUH_CONF:-wazuh-manager.conf}"
# Reader of the manager configuration: validation and effective values (schema defaults applied).
MCONF="${DIR}/bin/wazuh-manager-conf -H ${DIR} -f ${CONF_DIR}/${WAZUH_CONF}"
# Set by log_formats(), never taken from the environment.
LOG_FORMATS=""

# Installation info
VERSION="v5.1.0"
REVISION="alpha0"
TYPE="manager"

###  Do not modify below here ###

# Getting additional processes
if [ -f "${PLIST}" ]; then
. ${PLIST};
fi

AUTHOR="Wazuh Inc."
USE_JSON=false
# Set by `check`: run the start checks only. Nothing is started or stopped, no lock is taken or released, and
# the verdict markers in var/run are left as they are -- they describe the daemons, which a check never touches.
CHECK_ONLY=false
DAEMONS="wazuh-manager-clusterd wazuh-manager-modulesd wazuh-manager-remoted wazuh-manager-analysisd wazuh-manager-db wazuh-manager-authd wazuh-manager-apid"

# The words of $1 in reverse order.
reverse_list()
{
    _reversed=""
    for _word in $1; do
        _reversed="${_word}${_reversed:+ ${_reversed}}"
    done
    echo "${_reversed}"
}

# Reverse order of daemons
SDAEMONS=$(reverse_list "${DAEMONS}")
# Every daemon's configuration test, in start order. Fixed: reload narrows DAEMONS and SDAEMONS to what it
# restarts, but remoted's configuration is still read at its next restart, so it is still tested.
CHECK_DAEMONS="${SDAEMONS}"

## Locking for the start/stop
# The API reads LOCK_PID and var/run/.restart (RESTART_MARKER and START_LOCK_PID in
# framework/wazuh/core/cluster/utils.py) to tell a restart in progress: a test there checks both paths.
LOCK="${DIR}/var/start-script-lock"
LOCK_PID="${LOCK}/pid"
# Held by the one run at a time that may replace a lock whose holder is gone.
RECLAIM="${LOCK}.reclaim"
RECLAIM_PID="${RECLAIM}/pid"

# Seconds the lock loop waits. Below the unit's TimeoutSec (45, which bounds stop only; start and
# reload both run under TimeoutStartSec=210 for the engine readiness wait, since systemd applies the
# start timeout to ExecReload, templates/wazuh-manager.service), or systemd reports a timeout instead
# of the real reason.
MAX_ITERATION="40"

MAX_KILL_TRIES=30
# Epoch seconds at which wait_pid() gives up, whatever its own count says. Empty: no such limit. Set by
# take_over_outside_daemons(), so that the daemons it stops share one wait of MAX_KILL_TRIES seconds.
STOP_DEADLINE=""

# The cgroup membership of this very process.
SELF_CGROUP="/proc/$$/cgroup"

# True when a line of the cgroup file $1 (this process's by default; one line per hierarchy on cgroup v1,
# one on v2) ends in /wazuh-manager.service. Same rule as wm_control_in_manager_service() (wm_control.c)
# and _in_manager_service() (framework/wazuh/core/cluster/utils.py): keep the three in step.
in_manager_unit()
{
    [ -r "${1:-${SELF_CGROUP}}" ] || return 1
    while IFS= read -r _cgroup_line; do
        case "${_cgroup_line}" in
            */wazuh-manager.service) return 0 ;;
        esac
    done < "${1:-${SELF_CGROUP}}"
    return 1
}

# Writes this run's pid into the file $1 unless it is there already: of two runs that both believe they
# made its directory, only the one that writes the pid owns it. Readable by every user: on the manager,
# the API, which runs as another user, checks who holds the lock.
write_pid()
{
    ( umask 022; set -C; echo "$$" > "$1" ) > /dev/null 2>&1
}

# Creates the directory $1 and writes this run's pid in it: true only when this run owns it. The pid is
# read back: a run stalled between creating the pid file and writing it may have lost the directory to a
# run that reclaimed it meanwhile, and then wrote into a file that is gone.
take_dir()
{
    ( umask 022; mkdir "$1" ) > /dev/null 2>&1 && write_pid "$1/pid" && [ "$(cat "$1/pid" 2>/dev/null)" = "$$" ]
}

# True when the pid file $1 names no run of this script other than this one, or names none at all. The lock
# outlives a reboot, so a live process with its pid is not enough: it must be a wazuh-control,
# wazuh-manager-control (or older ossec-control) run. If ps cannot tell, it counts as one.
pid_gone()
{
    _pg_pid=$(cat "$1" 2>/dev/null)
    [ "${_pg_pid}" = "$$" ] && return 0
    kill -0 ${_pg_pid} > /dev/null 2>&1 || return 0
    _pg_args=`UNIX95= ps -p ${_pg_pid} -o args= 2>/dev/null`
    case " ${_pg_args} " in
        "  "|*/wazuh-control\ *|*\ wazuh-control\ *|*/wazuh-manager-control\ *|*\ wazuh-manager-control\ *|*/ossec-control\ *|*\ ossec-control\ *) return 1 ;;
    esac
    # Solaris and HP-UX cut the command line (80 and 64 characters), which can hide the script name
    case `uname -s` in
        SunOS|HP-UX) [ ${#_pg_args} -ge 63 ] && return 1 ;;
    esac
    return 0
}

# True when this run holds the lock.
holds_lock()
{
    [ "$(cat ${LOCK_PID} 2>/dev/null)" = "$$" ]
}

# Replaces a lock whose holder is gone with this run's, unless another run took it meanwhile. Only the
# holder of ${RECLAIM} gets here, so one run at a time. A live run writes its pid right after creating
# the lock, so a pid-less lock gets that moment first.
replace_stale_lock()
{
    [ -s ${LOCK_PID} ] || sleep 1
    pid_gone ${LOCK_PID} && rm -rf ${LOCK} && take_dir ${LOCK}
}

# A ${RECLAIM} whose holder is gone, or that stays pid-less for several rounds in a row, was left by a
# run that died holding it: remove it, so that a later round can take it. One held by a live run stays.
clear_dead_reclaim()
{
    if [ -s ${RECLAIM_PID} ]; then
        reclaim_pidless=0
        if pid_gone ${RECLAIM_PID}; then
            rm -rf ${RECLAIM}
        fi
    elif [ -d ${RECLAIM} ]; then
        reclaim_pidless=`expr ${reclaim_pidless} + 1`
        if [ "${reclaim_pidless}" -gt 4 ]; then
            rm -rf ${RECLAIM}
            reclaim_pidless=0
        fi
    fi
}

# Takes ${RECLAIM} and, holding it, replaces a stale lock: true when this run now holds the lock.
reclaim_lock()
{
    if ! take_dir ${RECLAIM}; then
        clear_dead_reclaim
        return 1
    fi
    reclaim_pidless=0
    replace_stale_lock
    reclaimed=$?
    rm -rf ${RECLAIM}
    return ${reclaimed}
}

# Waits up to MAX_ITERATION one-second rounds for the lock, reclaiming one whose holder is gone: a dead
# pid is stale right away. A lock with no pid yet may be mid-acquisition, so only several consecutive
# pid-less rounds make it stale. False when the lock is still held at the end.
wait_for_lock()
{
    i=0
    pidless=0
    reclaim_pidless=0
    until take_dir ${LOCK}; do
        sleep 1
        i=`expr $i + 1`
        if [ -s ${LOCK_PID} ]; then
            pidless=0
        elif [ -d ${LOCK} ]; then
            pidless=`expr ${pidless} + 1`
        fi
        if pid_gone ${LOCK_PID} && { [ -s ${LOCK_PID} ] || [ "${pidless}" -gt 2 ]; }; then
            reclaim_lock && return 0
        fi
        if [ "$i" = "${MAX_ITERATION}" ]; then
            return 1
        fi
    done
}

# Releases the lock if this run holds it: a run refused before it took the lock must not remove the
# lock of the run that did.
unlock()
{
    if holds_lock; then
        rm -rf ${LOCK}
    fi
}

lock()
{
    if ! wait_for_lock; then
        if [ $USE_JSON = true ]; then
            echo -n '{"error":1,"message":"Another instance is locking this process."}'
            echo "If you are sure that no other instance is running, please remove ${LOCK}" >&2
        else
            echo "ERROR: Another instance is locking this process."
            echo "If you are sure that no other instance is running, please remove ${LOCK}"
        fi
        exit 1
    fi
    # A restart or reload killed holding the lock leaves its marker (see restart_service), and its start
    # markers if killed while starting daemons: whoever takes the lock next drops them, or the API would
    # keep reporting every daemon as restarting, or a stopped one as starting.
    rm -f ${DIR}/var/run/.restart
    rm -f ${DIR}/var/run/*.start
}

# Drops the start and restart markers and releases the lock of a refused run, if it holds the lock. A run
# refused before it took the lock leaves those of the run that holds it.
release_refused_run()
{
    if holds_lock; then
        rm -f ${DIR}/var/run/*.start
        rm -f ${DIR}/var/run/.restart
        unlock
    fi
}

# logs/ and var/run/ are writable by the wazuh-manager account, so any name in them may be a link (or a
# FIFO) that account planted, and a shell redirection run as root follows it: root would create, append to
# or truncate any file the account chooses. service_write is therefore the only writer of this script
# there. It switches to wazuh-manager first, so a planted name can only lead to a file that account could
# already write, and opens without following a link, without blocking and only a regular file. It is the
# bundled interpreter because the package declares coreutils only (no setpriv), and chroot --userspec, the
# maintainer scripts' switch, needs CAP_SYS_CHROOT, which the unit's bounding set leaves out.
SERVICE_WRITE='import grp, os, pwd, stat, sys
path, mode = sys.argv[1], sys.argv[2]
if os.geteuid() == 0:
    try:
        gid = grp.getgrnam("wazuh-manager").gr_gid
        uid = pwd.getpwnam("wazuh-manager").pw_uid
    except KeyError:
        # No service account (not a real install): nothing to drop to. O_NOFOLLOW and the
        # regular-file check below still refuse a planted link or FIFO.
        uid = gid = None
    if uid is not None:
        os.setgroups([])
        os.setresgid(gid, gid, gid)
        os.setresuid(uid, uid, uid)
flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
flags |= os.O_APPEND if mode == "append" else os.O_TRUNC
fd = os.open(path, flags, 0o660)
if not stat.S_ISREG(os.fstat(fd).st_mode):
    sys.exit(1)
with os.fdopen(fd, "wb") as target:
    target.write(sys.stdin.buffer.read())'

# service_write <path> <append|replace>: standard input into <path>, as SERVICE_WRITE above describes.
# replace first removes what is there as root (rm unlinks a link, never follows it): a marker an earlier
# version left root-owned could not be rewritten by wazuh-manager. Errors are discarded, as the redirections
# it replaces discarded them.
service_write()
{
    if [ "$2" != "append" ]; then
        rm -f "$1"
    fi
    ${DIR}/framework/python/bin/python3 -I -c "${SERVICE_WRITE}" "$1" "$2" 2>/dev/null
}

# log_formats: sets LOG_FORMATS to the configured `logging.log_format` (a JSON list of "plain" and "json"),
# read once per run. A configuration that does not load names no format: the lines then go to the plain file,
# which is also where a daemon that cannot load it writes.
log_formats()
{
    if [ -z "${LOG_FORMATS}" ]; then
        LOG_FORMATS=$(${MCONF} --skip-file-checks get logging.log_format 2>/dev/null)
        case "${LOG_FORMATS}" in
            *plain*|*json*) ;;
            *) LOG_FORMATS="plain" ;;
        esac
    fi
}

# log_render <plain|json> <level> <text> <date>: prints each non-empty line of <text> as a log line of the daemons'
# own shape -- plain: date, tag, level; json: the object the C logger writes (timestamp, tag, level in lower
# case, description). The credential resolver's own prefixes are folded into it: "resolve-credentials:
# WARNING: x" becomes a WARNING and other "resolve-credentials: x" progress an INFO; every other line takes
# <level>. printf, not echo: a line may quote a configured value, and some shells' echo expands its backslashes.
log_render()
{
    printf '%s\n' "$3" | while IFS= read -r _log_line; do
        case "${_log_line}" in
            "") continue ;;
            "resolve-credentials: WARNING: "*) _line_level="WARNING"; _log_line="${_log_line#resolve-credentials: WARNING: }" ;;
            "resolve-credentials: "*) _line_level="INFO"; _log_line="${_log_line#resolve-credentials: }" ;;
            *) _line_level="$2" ;;
        esac
        if [ "$1" = "json" ]; then
            printf '{"timestamp":"%s","tag":"wazuh-manager-control","level":"%s","description":"%s"}\n' \
                "$4" "$(printf '%s' "${_line_level}" | tr 'A-Z' 'a-z')" \
                "$(json_string "${_log_line}")"
        else
            printf '%s\n' "$4 wazuh-manager-control: ${_line_level}: ${_log_line}"
        fi
    done
}

# log_lines <level> <text>: each non-empty line of <text> into the manager log, in every configured format
# (logs/wazuh-manager.log, logs/wazuh-manager.json), so a reason relayed from a tool is dated and attributed
# like every other line and reaches whichever file the daemons write.
log_lines()
{
    [ -n "$2" ] || return 0
    log_formats
    # One date for the call, so both formats carry the same one.
    _log_date=$(date '+%Y/%m/%d %H:%M:%S')
    case "${LOG_FORMATS}" in
        *plain*) log_render plain "$1" "$2" "${_log_date}" | service_write ${DIR}/logs/wazuh-manager.log append ;;
    esac
    case "${LOG_FORMATS}" in
        *json*) log_render json "$1" "$2" "${_log_date}" | service_write ${DIR}/logs/wazuh-manager.json append ;;
    esac
}

# clear_verdicts: forgets the verdicts of a previous start (var/run/*.failed), which this run's replaces. A
# check replaces nothing: its verdict is its exit status and output.
clear_verdicts()
{
    if [ "${CHECK_ONLY}" != true ]; then
        rm -f ${DIR}/var/run/*.failed
    fi
}

# abort_start: ends a refused start, restart, reload or check with exit 1. Every caller runs before lock(), so
# the run holds no lock and no start marker of its own: release_refused_run() leaves those of the run that does.
abort_start()
{
    if [ "${CHECK_ONLY}" != true ]; then
        release_refused_run
    fi
    exit 1;
}

# refuse <code> <reason>: the one line a refusal prints -- "<reason>. Exiting", or with -j the JSON
# document {"error":<code>,"message":"<reason>."}.
refuse()
{
    if [ $USE_JSON = true ]; then
        echo -n '{"error":'"$1"',"message":"'"$2"'."}'
    else
        echo "$2. Exiting"
    fi
}

# json_string <text>: <text> as the body of a JSON string -- backslashes and quotes escaped, control characters
# (an argument may carry a newline or a tab) turned into spaces.
json_string()
{
    printf '%s' "$1" | tr '\001-\037' ' ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

# json_error <message>: the one document a -j failure prints, {"error":1,"message":"<message>"}. printf, not echo:
# dash's echo would undo the escaping.
json_error()
{
    printf '{"error":1,"message":"%s"}' "$(json_string "$1")"
}

help()
{
    if [ $USE_JSON = true ]; then
        json_error "Usage: $0 [-j] {start|stop|restart|reload|check|status|enable|disable|info [-v -r -t]}."
        exit 1;
    fi
    # Help message
    echo ""
    echo "Usage: $0 [-j] {start|stop|restart|reload|check|status|enable|disable|info [-v -r -t]}";
    echo ""
    echo "    check Run the checks a start runs first (configuration, credentials, every daemon's -t),"
    echo "          without starting or stopping anything."
    echo "    -j    Use JSON output."
    exit 1;
}

# check_toggle <enable|disable> <option>: refuses a missing or unknown option with the usage, exit 1. Runs before
# lock(), so a refusal never leaves the start lock behind.
check_toggle()
{
    if [ "$2" = "debug" ]; then
        return 0;
    fi
    if [ $USE_JSON = true ]; then
        if [ -z "$2" ]; then
            json_error "Missing $1 option. Usage: $0 $1 debug."
        else
            json_error "Invalid $1 option: $2. Usage: $0 $1 debug."
        fi
        exit 1;
    fi
    echo ""
    if [ -n "$2" ]; then
        echo "Invalid $1 option."
        echo ""
    fi
    if [ "$1" = "enable" ]; then
        echo "Enable options: debug"
    else
        echo "Disable options: debug"
    fi
    echo "Usage: $0 $1 debug"
    exit 1;
}

# toggle <enable|disable>: records the debug switch (already validated by check_toggle) in bin/.process_list,
# which this script sources. The file keeps one DEBUG_CLI line: the earlier ones are dropped, any other line
# stays.
toggle()
{
    _tg_kept=""
    if [ -f "${PLIST}" ]; then
        while IFS= read -r _tg_line || [ -n "${_tg_line}" ]; do
            case "${_tg_line}" in
                DEBUG_CLI=*) ;;
                *) _tg_kept="${_tg_kept}${_tg_line}
" ;;
            esac
        done < "${PLIST}"
    fi
    if [ "$1" = "enable" ]; then
        printf '%sDEBUG_CLI="-d"\n' "${_tg_kept}" > ${PLIST};
    else
        printf '%sDEBUG_CLI=""\n' "${_tg_kept}" > ${PLIST};
    fi
    if [ $USE_JSON = true ]; then
        echo -n '{"error":0,"data":[]}'
    fi
}

# Effective values only: the referenced files are not this lookup's business (testconfig() checks them), and a
# missing certificate must not blank the role -- `status` would then silently leave a running apid out.
get_node_type()
{
    ${MCONF} --skip-file-checks get cluster.node_type 2>/dev/null
}

auth_disabled()
{
    [ "$(${MCONF} --skip-file-checks get auth.disabled 2>/dev/null)" = "true" ]
}

status()
{
    first=true

    node_type=$(get_node_type);

    # A configuration the validator refuses has no readable role, so whether apid belongs on this
    # node is unknown, and so is whether authd does (auth.disabled cannot be read either). Say so,
    # and list those two only while they run (a running one must stay visible), never as stopped,
    # since neither may belong here. The verdict stays the other daemons': a
    # configuration being edited must not turn a running manager into a failed status (judging the
    # file is what `check` is for). With -j the notice travels in the document itself, as a message
    # beside the daemons' data: callers drop stderr.
    if [ -z "$node_type" ]; then
        role_message="Cannot read cluster.node_type, check the ${CONF_DIR}/${WAZUH_CONF} file."
        if [ $USE_JSON = true ]; then
            printf '{"error":0,"message":"%s","data":[' "$(json_string "${role_message}")"
        else
            echo "${role_message}"
        fi
    elif [ $USE_JSON = true ]; then
        echo -n '{"error":0,"data":['
    fi
    for i in ${DAEMONS}; do
        ## The API daemon only runs on the master node
        if [ "$i" = "wazuh-manager-apid" ] && [ "$node_type" != "master" ]; then
            if [ -n "$node_type" ]; then
                continue
            fi
            ## Unknown role: listed only when it is running
            pstatus ${i} quiet
            if [ $? = 0 ]; then
                continue
            fi
        fi

        ## Mirror start_service(): authd is not started when auth.disabled is true.
        if [ "$i" = "wazuh-manager-authd" ]; then
            if [ -n "$node_type" ]; then
                if auth_disabled; then
                    continue
                fi
            else
                ## Unreadable configuration: listed only when it is running
                pstatus ${i} quiet
                if [ $? = 0 ]; then
                    continue
                fi
            fi
        fi

        if [ $USE_JSON = true ] && [ $first = false ]; then
            echo -n ','
        else
            first=false
        fi
        pstatus ${i};
        if [ $? = 0 ]; then
            # The marker testconfig() leaves on a refused configuration, and the same one the
            # framework reads as 'failed'. Without it a rejected value is indistinguishable from a
            # daemon that was never started.
            if [ -f ${DIR}/var/run/${i}.failed ]; then
                if [ $USE_JSON = true ]; then
                    echo -n '{"daemon":"'${i}'","status":"failed"}'
                elif [ "`cat ${DIR}/var/run/${i}.failed 2>/dev/null`" = "refused" ]; then
                    echo "${i} refused its configuration..."
                else
                    echo "${i} failed to start..."
                fi
            elif [ $USE_JSON = true ]; then
                echo -n '{"daemon":"'${i}'","status":"stopped"}'
            else
                echo "${i} not running..."
            fi
        else
            if [ $USE_JSON = true ]; then
                echo -n '{"daemon":"'${i}'","status":"running"}'
            else
                echo "${i} is running..."
            fi
        fi
    done
    if [ $USE_JSON = true ]; then
        echo -n ']}'
    fi

    # Ensure status command returns 0 after successfully reporting daemon states
    RETVAL=0
}

# validateconfig [--skip-file-checks]: the whole configuration file (XML, schema, cross-field rules
# and, unless told to skip them, the files it references). It fails fast with the JSON pointer of the
# offending option before any daemon runs its own -t, and stays ahead of stop_service() on the
# restart path, so a configuration mistake is refused while the manager is still up rather than after
# it has been taken down.
#
# It runs twice. First with --skip-file-checks, ahead of checkcredentials(): the resolver reads the
# TLS file names from the configuration, which it cannot do from a file the validator refuses, and
# the operator is owed the validator's verdict on such a file, not a credentials one. Then whole, in
# testconfig(), once the credentials check has named whatever is wrong with the files it trusts.
validateconfig()
{
    # Each marker is a verdict from a previous run, and this run's verdict replaces them; this
    # function may exit before checkcredentials() or testconfig() clears them.
    clear_verdicts

    MCONF_VERDICT=$(${MCONF} "$@" validate 2>&1)
    if [ $? = 0 ]; then
        return 0
    fi
    echo "${MCONF_VERDICT}" >&2
    # With the fail-fast no daemon starts, so nothing else records the reason where operators (and
    # the integration tests) look for it: surface the verdict in the manager log too.
    log_lines ERROR "${MCONF_VERDICT}"
    refuse 20 "${WAZUH_CONF}: Configuration error"
    # Before lock() on both paths, like checkcredentials() and testconfig(): see abort_start().
    abort_start
}

# The credentials and certificates, checked right after the configuration file itself on the start
# and restart paths (validateconfig --skip-file-checks), before the files it names.
#
# Read-only: the resolver's --check tests every entry it trusts -- local.env, ca/, export/, certs/
# and every file in them, the indexer's export -- for ownership, type and mode, and validates what is
# already there (the .env syntax, supplied values, the CA, the server pairs, the indexer trust). It
# takes no lock, starts no subprocess but the configuration reader (wazuh-manager-conf dump, for the
# configured TLS file names) and reports as missing only what --prestart could not complete either
# (the CA, the bundle and the server pairs, created at --install only, and indexer files with nothing
# in the export to import): completing the rest is --prestart's job, and on the restart path a pair
# nobody can provide must refuse the restart before the daemons are stopped, not after.
# That is what lets it run ahead of testconfig() -- and so ahead of the stop on the restart path --
# where resolvecredentials() cannot (see below). It has to come before the file checks: testconfig()
# would otherwise stop the start on "(1244) file not found" for a certificate without ever naming the
# entry that caused it.
#
# Any non-zero answer refuses the start, including the resolver failing to run: a verdict we could
# not obtain is not a reason to start.
checkcredentials()
{
    # Each marker is a verdict from a previous run, and this run's verdict replaces them; testconfig()
    # clears them too, but this function may exit before it runs. Without this, a refusal here would
    # leave `status` reporting another run's "refused its configuration".
    clear_verdicts

    if [ ! -x ${DIR}/bin/wazuh-manager-resolve-credentials ]; then
        # Said once per run, here: resolvecredentials() skips its step for the same reason.
        log_lines WARNING "bin/wazuh-manager-resolve-credentials is missing or not executable: the credentials are neither checked nor resolved"
        return 0
    fi

    # Captured and relayed on stderr, as in resolvecredentials(), so that `-j` keeps writing a single
    # JSON document to stdout. The resolver names the rule and the path, never a value.
    CHECK_VERDICT=$(${DIR}/bin/wazuh-manager-resolve-credentials --check -H ${DIR} 2>&1)
    if [ $? = 0 ]; then
        return 0
    fi
    if [ -n "${CHECK_VERDICT}" ]; then
        echo "${CHECK_VERDICT}" >&2
    fi
    # UNSAFE: an entry root may not trust (owner, type, mode, a link). INVALID: something in place
    # that is wrong (a bad local.env line, an expired or mismatched certificate). MISSING: something
    # --prestart could not provide either, reported as resolvecredentials() reports it. Anything else
    # (not run as root, an internal error) means the check itself could not run, which refuses the
    # start just the same but must not be reported as a verdict about the credentials.
    CHECK_ERROR=22
    case "${CHECK_VERDICT}" in
        *UNSAFE*)  CHECK_REASON="Unsafe credentials"; CHECK_LOG="unsafe credentials" ;;
        *INVALID*) CHECK_REASON="Invalid credentials"; CHECK_LOG="invalid credentials" ;;
        *MISSING*) CHECK_REASON="Unresolved credentials"; CHECK_LOG="unresolved credentials"; CHECK_ERROR=21 ;;
        *)         CHECK_REASON="Cannot check the credentials"; CHECK_LOG="cannot check the credentials" ;;
    esac
    log_lines ERROR "${CHECK_LOG}"
    log_lines ERROR "${CHECK_VERDICT}"
    refuse ${CHECK_ERROR} "${CHECK_REASON}"
    # Like testconfig(), this runs before lock() on both paths: see abort_start().
    abort_start
}

# Credential resolution, run immediately before the daemons and while we are still root.
#
# Deliberately NOT part of testconfig(), and deliberately not run while any daemon is up: the
# resolver asks the keystore whether the indexer credential is already stored, and that opens the
# `queue/keystore` RocksDB read-write. keystore_server answers the framework's KeystoreClient from
# the same database -- once per API request that reaches the indexer -- so a probe issued while the
# manager is running races it for RocksDB's directory lock. The loser does not merely fail: the
# wrapper treats an IOError as corruption and runs rocksdb::RepairDB() over a database another
# process has open. restart_service() therefore calls this AFTER stop_service(), and the start path
# calls it with nothing running.
#
# --prestart runs every --check test again, then completes what a start needs: the Server API
# passwords and rbac.db, the indexer password in the keystore, the indexer's CA and client pair
# imported from /etc/wazuh-indexer/export when it changed or was never imported. It never mints a CA
# or issues a server pair -- those happen once, at installation -- and validates the ones in place,
# so an operator who replaced them with their own PKI keeps them untouched.
#
# A warning (indexer material that only the clock refuses) does not refuse the start; it is copied to
# wazuh-manager.log. --check before it says nothing on success, so each warning is logged once.
#
# Unresolved credentials fail here rather than at the daemon's own -t: a missing indexer password or
# CA is not a configuration error and has no JSON pointer to report, and the resolver has already
# named what is missing and where to put it.
resolvecredentials()
{
    if [ ! -x ${DIR}/bin/wazuh-manager-resolve-credentials ]; then
        return 0
    fi

    # Belt and braces for the call ordering above, so that a future caller cannot reintroduce the
    # race by moving this. keystore_server lives inside modulesd and answers the framework's
    # KeystoreClient from the very database this step opens; pstatus returns 1 when it is up. If it
    # is, this is not a pre-start -- a `start` against a running manager, or a caller out of order --
    # and there is nothing to resolve, because whatever is running resolved it when it started.
    pstatus wazuh-manager-modulesd "quiet"
    if [ $? = 1 ]; then
        return 0
    fi

    # Captured rather than left on stdout, for the same reason testconfig() captures the
    # configuration validator's verdict: `wazuh-manager-control -j start` writes exactly one JSON
    # document to stdout, and the resolver's progress lines would be prepended to it and break every
    # parser. They go to stderr instead -- the journal keeps both streams, which is where someone
    # looks when a unit will not start. The resolver never prints a value, only key names, so
    # relaying it in full leaks nothing.
    CREDENTIALS_VERDICT=$(${DIR}/bin/wazuh-manager-resolve-credentials --prestart -H ${DIR} 2>&1)
    CREDENTIALS_STATUS=$?
    if [ -n "${CREDENTIALS_VERDICT}" ]; then
        echo "${CREDENTIALS_VERDICT}" >&2
    fi
    # A warning stops nothing (indexer material only the clock refuses: the connection fails until it is
    # renewed or the clock is right), so the start goes on; it still belongs in the log operators read, not
    # only in the journal. Shell builtins only: this script runs no grep.
    if [ ${CREDENTIALS_STATUS} = 0 ] && [ -n "${CREDENTIALS_VERDICT}" ]; then
        printf '%s\n' "${CREDENTIALS_VERDICT}" | while IFS= read -r line; do
            case "${line}" in
                "resolve-credentials: WARNING: "*)
                    log_lines WARNING "${line}"
                    ;;
            esac
        done
    fi
    if [ ${CREDENTIALS_STATUS} != 0 ]; then
        log_lines ERROR "unresolved credentials"
        # No daemon starts, so nothing else records which key was missing where operators (and the
        # integration tests) look for it.
        log_lines ERROR "${CREDENTIALS_VERDICT}"
        refuse 21 "Unresolved credentials"
        # A start runs this before lock(), a restart or reload holding the lock: only the latter has
        # start markers and a lock of its own to drop.
        release_refused_run
        exit 1;
    fi
}

testconfig()
{
    # Each marker is a verdict from a previous run and this one replaces all of them. Cleared
    # here, not in start_service(): this function exits 1 on the FIRST failure, so start_service()
    # may never run to clear a marker left by an earlier, unrelated one.
    clear_verdicts

    # The whole configuration file again, now with the files it references: the certificates and
    # keys checkcredentials() has already vouched for, and every other file the options name.
    validateconfig

    # Then each daemon checks what is not configuration (files, sockets, keys). All of them, on reload
    # too: remoted keeps running then, but reads this configuration at its next restart, and a value only
    # its own test refuses would otherwise surface as a manager that does not come back. A test's own
    # output goes to stderr, so that `-j` keeps writing a single JSON document to stdout.
    for i in ${CHECK_DAEMONS}; do
        TEST_VERDICT=$(${DIR}/bin/${i} -t ${DEBUG_CLI} 2>&1)
        TEST_RC=$?
        if [ -n "${TEST_VERDICT}" ]; then
            echo "${TEST_VERDICT}" >&2
        fi
        if [ ${TEST_RC} != 0 ]; then
            # One line in the manager log, as validateconfig() and checkcredentials() leave: the refusal
            # and the last line of the test's own output (the reason; a C daemon's date prefix dropped).
            # Nothing else records it when the check runs from the service-control helper, whose
            # output reaches no log.
            TEST_REASON=$(printf '%s\n' "${TEST_VERDICT}" | sed -n '/[^[:space:]]/h; ${x;p;}' | \
                sed 's/^[0-9]\{4\}\/[0-9]\{2\}\/[0-9]\{2\} [0-9]\{2\}:[0-9]\{2\}:[0-9]\{2\} //')
            log_lines ERROR "${i}: Configuration error${TEST_REASON:+: ${TEST_REASON}}"
            refuse 20 "${i}: Configuration error"
            # Unconditionally on a start: the wipe at the top of this function already replaced the
            # old .restart guard's job, and keeping the guard here would leave a restart with a
            # refused configuration reporting plain "not running". A check leaves the markers alone.
            if [ "${CHECK_ONLY}" != true ]; then
                echo "refused" | service_write ${DIR}/var/run/${i}.failed replace
            fi
            abort_start
        fi
    done
}
# Seconds the engine may take to start. wait_for_wazuh_engine_ready turns it into ENGINE_DEADLINE, a
# single absolute deadline that the launch, the PID lookup and the readiness probes all share, so how
# the time is split between them does not change what `start` spends on the engine. Two bounded
# overshoots are possible past the deadline: a probe already in flight adds at most its 5 s socket
# timeout, and a launch that failed or timed out adds the kill_wazuh_engine cleanup (bounded by
# MAX_KILL_TRIES). This is the engine's share of the unit's TimeoutStartSec, not the whole
# of it: the lock wait (up to MAX_ITERATION seconds), testconfig, the take-over's stop (up to
# MAX_KILL_TRIES seconds) and the daemons started before analysisd come out of the same 210 s, so a
# start that is slow everywhere can still be cut by systemd.
ENGINE_START_BUDGET=120

# Absolute time (epoch seconds) by which the engine must be up. Set by wait_for_wazuh_engine_ready
# before the launch and read by launch_wazuh_engine and get_wazuh_engine_pid.
ENGINE_DEADLINE=0

# Stops the engine daemon a failed or hung launch left behind, by its own PID file -- the same handle
# stop_service() uses. Scanning /proc for processes whose exe resolves to the engine binary would
# also reach another installation's engine: that comparison is blind to mount namespaces, so two
# containers of the same image resolve to the identical path and a start in one would kill the
# other's engine.
#
# The PID is read before pstatus(), which deletes the file when its process is gone: a daemon that
# already exited is then cleaned up silently, and only a launch that never wrote a PID file is
# reported as one.
#
# With "wait-first" the daemon is given MAX_KILL_TRIES seconds to leave on its own before being
# signalled. That is the reported-failure path: the engine reports before exitHandler.execute()
# returns, so the launcher can be gone while the daemon is still tearing down. A hung launch passes
# nothing and is signalled at once, since by then the daemon is stuck by definition. Either way the
# SIGTERM/SIGKILL escalation bounds what refuses to leave, and both run after ENGINE_DEADLINE.
kill_wazuh_engine()
{
    local pid
    local wait_first=${1:-""}

    local pid_file_seen=""

    # daemon_pids() prints nothing for a daemon that already exited, so whether a PID file was written
    # is noted apart.
    ls ${DIR}/var/run/wazuh-manager-analysisd-*.pid > /dev/null 2>&1 && pid_file_seen="y"
    pid=`_pstatus_quiet="quiet"; daemon_pids wazuh-manager-analysisd`

    pstatus wazuh-manager-analysisd "quiet"
    if [ $? = 1 ]; then
        if [ -z "$wait_first" ] || ! wait_pid $pid; then
            kill $pid 2>/dev/null
            if ! wait_pid $pid; then
                kill -9 $pid 2>/dev/null
            fi
        fi
    elif [ -z "$pid_file_seen" ]; then
        echo "wazuh-manager-analysisd wrote no PID file; if it is still starting, stop it manually." >&2
    fi

    # The engine never removes its PID file.
    rm -f ${DIR}/var/run/wazuh-manager-analysisd-*.pid
}

# Runs the engine and waits for its start-up verdict: without -f the launch only returns once the
# engine is ready (0) or has failed (1, with the cause on stderr). The cause is the engine's to
# print, so a failure here is not reported again as a missing PID or a dead process.
launch_wazuh_engine()
{
    local status
    local started
    local budget

    # The launch gets what is left of ENGINE_DEADLINE, never less than a second, so the launch and the
    # checks after it cannot each spend a full budget.
    budget=$((ENGINE_DEADLINE - $(date +%s)))
    if [ $budget -lt 1 ]; then
        budget=1
    fi

    # -k: the launcher dies of SIGTERM while it waits, but the bound must not depend on that.
    # timeout exits 124 after SIGTERM and 137 after the SIGKILL that follows it.
    # The engine's output goes to stderr and never to this script's stdout, which with -j carries
    # exactly one JSON document; its stderr is left connected on both paths, so the cause survives
    # (lock() and validateconfig() relay their reasons there in JSON mode too).
    started=$(date +%s)
    timeout -k 5 ${budget} ${DIR}/bin/wazuh-manager-analysisd ${DEBUG_CLI} 1>&2
    status=$?

    if [ $status -eq 124 ] || { [ $status -eq 137 ] &&
            [ $(($(date +%s) - started)) -ge ${budget} ]; }; then
        echo "wazuh-manager-analysisd did not finish starting after ${budget} seconds." >&2
        kill_wazuh_engine
        return 1
    fi
    if [ $status -ne 0 ]; then
        echo "wazuh-manager-analysisd failed to start (exit status ${status})." >&2
        # The failure is reported before the daemon finishes tearing down, so it can still be alive
        # here. Without this, its PID file outlives the failed start and the next start's pstatus()
        # reads the engine as already running and never launches it.
        kill_wazuh_engine "wait-first"
        return 1
    fi
    return 0
}

# The engine writes its PID file well before it reports ready, so after a successful launch the first
# pass already finds it. The 10 s of ticks bound a launch that reported ready without one; ENGINE_DEADLINE
# bounds the pair, and the file is always looked for at least once, however little of the budget is left.
get_wazuh_engine_pid()
{
    local max_ticks=100
    local ticks=0
    local pidfile

    while : ; do
        for pidfile in $(daemon_pids wazuh-manager-analysisd 2> /dev/null); do
            echo "${pidfile}"
            return 0
        done
        ticks=$((ticks + 1))
        if [ $ticks -ge $max_ticks ] || [ $(date +%s) -ge ${ENGINE_DEADLINE} ]; then
            return 1  # timeout
        fi
        sleep 0.1
    done
}

# Asks the engine API whether it answers, through the bundled interpreter (the package declares no
# HTTP client). Succeeds on any status below 400, as `curl --fail` did; the socket timeout keeps a
# hung engine from stalling the readiness loop below.
ENGINE_PROBE='import http.client, socket, sys
class UnixConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(sys.argv[1])
try:
    connection = UnixConnection("localhost", timeout=5)
    connection.request("GET", "/status")
    sys.exit(0 if connection.getresponse().status < 400 else 1)
except Exception:
    sys.exit(1)'

wait_for_wazuh_engine_ready()
{
    # One deadline for the three waits below. Counting attempts instead let each probe add its own
    # socket timeout on top of the sleep, so a reachable but slow engine ran well past the budget.
    ENGINE_DEADLINE=$(($(date +%s) + ENGINE_START_BUDGET))

    launch_wazuh_engine || return 1

    ENGINE_PID=$(get_wazuh_engine_pid)
    if [ $? -ne 0 ]; then
        echo "Failed to obtain PID for wazuh-manager-analysisd" >&2
        return 1
    fi

    # Probed at least once, whatever the launch and the PID lookup consumed.
    while : ; do
        ${DIR}/framework/python/bin/python3 -I -c "${ENGINE_PROBE}" \
            ${DIR}/queue/sockets/engine-api-http.sock > /dev/null 2>&1
        if [ $? -eq 0 ]; then
            return 0
        fi

        if ! kill -0 "$ENGINE_PID" 2>/dev/null; then
            echo "wazuh-manager-analysisd died during the readiness check." >&2
            return 1
        fi

        if [ $(date +%s) -ge ${ENGINE_DEADLINE} ]; then
            break
        fi
        sleep 1
    done

    echo "wazuh-manager-analysisd did not become ready within ${ENGINE_START_BUDGET} seconds." >&2
    kill $ENGINE_PID
    return 1
}

# start_report [<failed daemon>]: the one document a -j start prints, {"error":0,"data":[...]}: an entry per
# daemon in REPORTED (those launched by this run or found running), each "running" but the failed one, which
# is "error" and listed once, whether or not it was reported before it died.
start_report()
{
    _sr_first=true
    _sr_failed_listed=false
    echo -n '{"error":0,"data":['
    for _sr_daemon in ${REPORTED}; do
        if [ $_sr_first = false ]; then
            echo -n ','
        fi
        _sr_first=false
        if [ "${_sr_daemon}" = "$1" ]; then
            echo -n '{"daemon":"'${_sr_daemon}'","status":"error"}'
            _sr_failed_listed=true
        else
            echo -n '{"daemon":"'${_sr_daemon}'","status":"running"}'
        fi
    done
    if [ -n "$1" ] && [ $_sr_failed_listed = false ]; then
        if [ $_sr_first = false ]; then
            echo -n ','
        fi
        echo -n '{"daemon":"'$1'","status":"error"}'
    fi
    echo -n ']}'
}

# Start function
# start_failed <daemon>: ends a start in which <daemon> did not come up (it refused to launch, or died right
# after). Reports it, leaves the verdict `status` reads, stops what this run started and exits 1.
start_failed()
{
    i=$1
    if [ $USE_JSON = true ]; then
        start_report ${i}
    else
        echo "${i} did not start correctly.";
    fi
    rm -f ${DIR}/var/run/${i}.start
    # Same marker the framework reads as 'failed'; the content tells status why.
    echo "start" | service_write ${DIR}/var/run/${i}.failed replace
    rm -f ${DIR}/var/run/*.start
    rm -f ${DIR}/var/run/.restart
    # Leave the manager stopped, not half started: under the unit (KillMode=process) systemd
    # kills only this script, so the daemons it already launched would keep running inside a
    # failed unit -- authd answering enrollments, wazuh-db serving a manager that is down. Stop
    # what this run started, the failed daemon included (it may have left a process behind);
    # daemons that were already running (remoted across a reload) stay. With -j its report is
    # dropped: the document above is the only one. stop_service() reuses $i, so it runs last.
    case " ${STARTED} " in
        *" ${i} "*) DAEMONS="${STARTED}" ;;
        *) DAEMONS="${STARTED} ${i}" ;;
    esac
    MAX_KILL_TRIES=10
    if [ $USE_JSON = true ]; then
        stop_service > /dev/null 2>&1
    else
        stop_service
    fi
    unlock;
    exit 1;
}

# Run inside wazuh-manager.service, stops the daemons of DAEMONS that run outside it (started by hand), so
# that the start that follows brings them up inside the unit. A pid whose cgroup can't be read counts as
# inside. Outside the unit (a hand start, a host without systemd) it does nothing.
# The stop runs inside the unit's ExecStart, so it spends TimeoutStartSec: every daemon is signalled at
# once and they share one wait of MAX_KILL_TRIES seconds (STOP_DEADLINE), after which the ones still
# running are killed. stop_service() alone would give each of them its own wait, one after another.
take_over_outside_daemons()
{
    in_manager_unit || return 0

    _outside=""
    for _daemon in ${DAEMONS}; do
        # Only pids daemon_pids() vouches for, the ones stop_service() signals: a pid file a dead daemon left
        # behind, whose pid another program got since, takes nothing over.
        for _pid in `_pstatus_quiet="quiet"; daemon_pids ${_daemon}`; do
            if [ -r "/proc/${_pid}/cgroup" ] && ! in_manager_unit "/proc/${_pid}/cgroup"; then
                _outside="${_outside:+${_outside} }${_daemon}"
                break
            fi
        done
    done

    if [ -n "${_outside}" ]; then
        if [ $USE_JSON = false ]; then
            echo "Running outside wazuh-manager.service, restarting inside it: ${_outside}"
        fi
        _saved_daemons="${DAEMONS}"
        DAEMONS="${_outside}"
        STOP_DEADLINE=$(($(date +%s) + MAX_KILL_TRIES))
        if [ $USE_JSON = true ]; then
            stop_service > /dev/null 2>&1
        else
            stop_service
        fi
        STOP_DEADLINE=""
        DAEMONS="${_saved_daemons}"
        # As restart_service() does after its stop, when modulesd was one of them: the start's own
        # resolvecredentials() found it running and resolved nothing. Otherwise that call already did the work.
        case " ${_outside} " in
            *" wazuh-manager-modulesd "*) resolvecredentials ;;
        esac
    fi
}

start_service()
{

    if [ $USE_JSON = false ]; then
        echo "Starting Wazuh $VERSION..."
    fi

    take_over_outside_daemons

    # Delete all files in temporary folder. rm -rf does not follow a link it removes.
    for TO_DELETE in "$DIR"/tmp/* "$DIR"/tmp/.[!.]* "$DIR"/tmp/..?*; do
        if [ -e "$TO_DELETE" ] || [ -L "$TO_DELETE" ]; then
            rm -rf -- "$TO_DELETE"
        fi
    done

    node_type=$(get_node_type);
    if [ -z "$node_type" ]; then
        if [ $USE_JSON = true ]; then
            refuse 20 "${WAZUH_CONF}: Invalid cluster configuration"
        else
            echo "Invalid cluster configuration, check the ${CONF_DIR}/${WAZUH_CONF} file."
        fi
        # A restart or reload has already stopped the daemons: it is over, so is its marker.
        rm -f ${DIR}/var/run/.restart
        unlock;
        exit 1;
    fi

    # We actually start them now. STARTED lists the daemons this run brought up, so that a failure stops
    # those and only those: a daemon that was already running stays.
    # REPORTED lists the daemons a -j start answers for; its document is printed once, by start_report(), when
    # the start is over, so a daemon that dies after its launch is reported as an error and not as running.
    STARTED=""
    REPORTED=""
    for i in ${SDAEMONS}; do
        ## Only start the API daemon on the master node
        if [ "$i" = "wazuh-manager-apid" ] && [ "$node_type" != "master" ]; then
            continue
        fi

        ## If wazuh-manager-authd is disabled (auth.disabled: true), don't try to start it.
        if [ "$i" = "wazuh-manager-authd" ] && auth_disabled; then
            continue
        fi

        pstatus ${i};
        if [ $? = 0 ]; then
            ## Create starting flag
            failed=false
            service_write ${DIR}/var/run/${i}.start replace < /dev/null

            if [ "$i" = "wazuh-manager-analysisd" ]; then
                wait_for_wazuh_engine_ready
            elif [ $USE_JSON = true ]; then
                ${DIR}/bin/${i} ${DEBUG_CLI} > /dev/null 2>&1;
            else
                ${DIR}/bin/${i} ${DEBUG_CLI};
            fi

            if [ $? != 0 ]; then
                failed=true
            fi
            if [ $failed = true ]; then
                start_failed ${i}
            fi
            STARTED="${STARTED} ${i}"
            REPORTED="${REPORTED} ${i}"
            if [ $USE_JSON = false ]; then
                echo "Started ${i}..."
            fi
        else
            REPORTED="${REPORTED} ${i}"
            if [ $USE_JSON = false ]; then
                echo "${i} already running..."
            fi
        fi
    done

    # A daemon forks and returns 0 before it has validated its own settings: one that then dies (an
    # out-of-range internal option, say) would leave a start reporting success over a dead manager. Each
    # daemon this run launched must show a live process, given up to 10 s to write its PID file.
    for i in ${STARTED}; do
        waited=0
        while [ $waited -lt 10 ]; do
            pstatus ${i} quiet
            if [ $? = 1 ]; then
                break
            fi
            sleep 1
            waited=`expr $waited + 1`
        done
        # A last look only for a daemon the loop never saw: one seen running is not looked up again here, as a
        # lookup can miss a daemon that is running.
        if [ $waited -ge 10 ]; then
            pstatus ${i} quiet
            if [ $? = 0 ]; then
                start_failed ${i}
            fi
        fi
    done

    # After we start we give 2 seconds for the daemons
    # to internally create their PID files.
    sleep 2;

    # A daemon can write its PID file and then exit on what it finds next (a listener port that is taken):
    # each one this run launched must still be there. A lookup can miss a daemon that is running, so only one
    # missed twice, a second apart, has left.
    for i in ${STARTED}; do
        pstatus ${i} quiet
        if [ $? = 0 ]; then
            sleep 1
            pstatus ${i} quiet
            if [ $? = 0 ]; then
                start_failed ${i}
            fi
        fi
    done

    if [ $USE_JSON = true ]; then
        start_report
    else
        echo "Completed."
    fi
    rm -f ${DIR}/var/run/*.start
}

# var/run is writable by the wazuh-manager account, and this script signals as root what the pid files in
# it name: a pid file is therefore a claim, checked before any signal is sent. The three functions below
# are the only readers of the daemons' pid files.

# proc_euid <pid>: prints the effective uid of a live process. /proc/<pid>/status is readable whatever the
# owner of the process; the owner of /proc/<pid> itself is not used, it is root for every daemon that
# dropped privileges.
proc_euid()
{
    while read -r _pe_key _pe_real _pe_effective _pe_rest; do
        if [ "${_pe_key}" = "Uid:" ]; then
            echo "${_pe_effective}"
            return 0
        fi
    done 2>/dev/null < "/proc/$1/status"

    return 1
}

# pid_file_pid <daemon> <file>: prints the pid the pid file <file> of <daemon> names, when the file is what
# a daemon writes: a lone regular file (no link, hard link or FIFO) called <daemon>-<pid>.pid whose content
# is that same number. Anything else names no process.
pid_file_pid()
{
    [ -f "$2" ] && [ ! -L "$2" ] || return 1

    _pf_pid="${2##*/}"
    _pf_pid="${_pf_pid#"$1"-}"
    _pf_pid="${_pf_pid%.pid}"
    case "${_pf_pid}" in
        ''|*[!0-9]*) return 1 ;;
    esac

    [ "$(stat -c %h "$2" 2>/dev/null)" = "1" ] || return 1
    # The daemons append to their pid file: one left by a daemon that died, whose pid the next start got
    # again, holds that pid once per line.
    [ "$(sort -u "$2" 2>/dev/null)" = "${_pf_pid}" ] || return 1

    echo "${_pf_pid}"
}

# may_signal <pid> <daemon>: true when the live process <pid> is one this script may signal: it runs as
# wazuh-manager, as every daemon does by the time it writes its pid file. A pid file planted by the
# service account, whoever owns the file, can thus only name a process that account could signal itself,
# never one of root's or of another user's. The process must also be <daemon>, its binary or (apid,
# clusterd) its python script, spelled with underscores, on its command line: a pid a dead daemon left
# behind may belong to another process by now.
may_signal()
{
    case "$(tr '\000' ' ' 2>/dev/null < "/proc/$1/cmdline")" in
        *"$2"*|*"$(echo "$2" | tr - _)"*) ;;
        *) return 1 ;;
    esac

    _ms_euid=$(proc_euid "$1") || return 1

    [ "${_ms_euid}" = "$(id -u wazuh-manager 2>/dev/null)" ]
}

# daemon_pids <daemon>: prints the pid of every live process of <daemon> this script may signal, one per
# line. A pid file that names a process that is gone is removed, as before; one that names a process of
# another user is reported on stderr.
daemon_pids()
{
    for _dp_file in ${DIR}/var/run/$1-*.pid; do
        _dp_pid=$(pid_file_pid "$1" "${_dp_file}") || continue

        if [ ! -d "/proc/${_dp_pid}" ]; then
            if [ $USE_JSON = false ] && [ -z "${_pstatus_quiet}" ]; then
                echo "$1: Process ${_dp_pid} not used by Wazuh, removing..." >&2
            fi
            rm -f "${_dp_file}"
            continue
        fi

        if may_signal "${_dp_pid}" "$1"; then
            if kill -0 "${_dp_pid}" > /dev/null 2>&1; then
                echo "${_dp_pid}"
            fi
        elif [ $USE_JSON = false ] && [ -z "${_pstatus_quiet}" ] && [ -d "/proc/${_dp_pid}" ] &&
                [ "$(proc_euid "${_dp_pid}")" != "$(id -u wazuh-manager 2>/dev/null)" ]; then
            echo "$1: Process ${_dp_pid} does not run as wazuh-manager, left running." >&2
        fi
    done
}

pstatus()
{
    pfile=$1;
    _pstatus_quiet=${2:-""}
    # pfile must be set
    if [ -z "${pfile}" ]; then
        return 0;
    fi

    # The note about a pid file whose process is gone goes to this function's stdout, as it always did
    { _ps_pids=$(daemon_pids "${pfile}" 2>&3); } 3>&1
    if [ -n "${_ps_pids}" ]; then
        return 1;
    fi

    return 0;
}

# wait_pid <pid>...: waits until none of the processes is alive; false when one outlives MAX_KILL_TRIES,
# or is still alive at STOP_DEADLINE when that is set.
wait_pid() {
    wp_counter=1

    for wp_pid in "$@"; do
        while kill -0 "${wp_pid}" 2> /dev/null
        do
            if [ "$wp_counter" = "$MAX_KILL_TRIES" ] || \
                { [ -n "${STOP_DEADLINE}" ] && [ $(date +%s) -ge ${STOP_DEADLINE} ]; }
            then
                return 1
            else
                sleep 1
                wp_counter=`expr $wp_counter + 1`
            fi
        done
    done

    return 0
}

stop_service()
{
    # First pass: send kill signal to all running daemons
    for i in ${DAEMONS}; do
        pstatus ${i};
        if [ $? = 1 ]; then
            if [ $USE_JSON != true ]
            then
                echo "Killing ${i}...";
            fi
            # The pids pstatus() just found (daemon_pids() vouches for them: digits, one per line), not a
            # second lookup: clusterd removes its pid file on SIGTERM, which it may already have got.
            # One that exits meanwhile is no error.
            kill ${_ps_pids} 2>/dev/null
        else
            if [ $USE_JSON != true ]
            then
                echo "${i} not running...";
            fi
        fi
    done

    # Second pass: wait for all processes that are still alive
    first=true
    if [ $USE_JSON = true ]; then
        echo -n '{"error":0,"data":['
    fi
    for i in ${DAEMONS}; do
        if [ $USE_JSON = true ] && [ $first = false ]; then
            echo -n ','
        else
            first=false
        fi

        _pstatus_quiet="quiet"
        pid=`daemon_pids ${i}`
        _pstatus_quiet=""

        if [ -n "$pid" ]; then
            if wait_pid $pid
            then
                if [ $USE_JSON = true ]; then
                    echo -n '{"daemon":"'${i}'","status":"stopped"}'
                fi
            else
                if [ $USE_JSON = true ]; then
                    echo -n '{"daemon":"'${i}'","status":"killed"}'
                else
                    echo "Process ${i} couldn't be terminated. It will be killed.";
                fi
                # Checked again: during the wait a pid may have become a process that is not the daemon's
                for _ss_pid in $pid; do
                    may_signal "${_ss_pid}" "${i}" && kill -9 "${_ss_pid}"
                done
            fi
        else
            if [ $USE_JSON = true ]; then
                echo -n '{"daemon":"'${i}'","status":"stopped"}'
            fi
        fi
        rm -f ${DIR}/var/run/${i}-*.pid
    done

    if [ $USE_JSON = true ]; then
        echo -n ']}'
    else
        echo "Wazuh $VERSION Stopped"
    fi
}

info()
{
    if [ -z "${1}" ]; then
        if [ $USE_JSON = true ]; then
            echo -n '{"error":0,"data":['
            echo -n '{"WAZUH_VERSION":"'${VERSION}'"},'
            echo -n '{"WAZUH_REVISION":"'${REVISION}'"},'
            echo -n '{"WAZUH_TYPE":"'${TYPE}'"}'
            echo -n ']}'
        else
            echo "WAZUH_VERSION=\"${VERSION}\""
            echo "WAZUH_REVISION=\"${REVISION}\""
            echo "WAZUH_TYPE=\"${TYPE}\""
        fi
    else
        case "${1}" in
            -v) info_key="WAZUH_VERSION"; info_value="${VERSION}" ;;
            -r) info_key="WAZUH_REVISION"; info_value="${REVISION}" ;;
            -t) info_key="WAZUH_TYPE"; info_value="${TYPE}" ;;
             *)
                if [ $USE_JSON = true ]; then
                    json_error "Invalid flag: ${1}."
                    exit 1
                fi
                echo "Invalid flag: ${1}" && help ;;
        esac
        if [ $USE_JSON = true ]; then
            echo -n '{"error":0,"data":[{"'"${info_key}"'":"'"${info_value}"'"}]}'
        else
            echo "${info_value}"
        fi
    fi
}

# The checks a start runs before it starts anything, in the same order and with the same refusals (message,
# `-j` error 20/21/22, lines in logs/wazuh-manager.log), and nothing else: no daemon is started or stopped, no
# lock is taken. --prestart (resolvecredentials()) is not part of it: it opens the keystore, which must not happen
# while the manager is up, so what only --prestart refuses (an indexer password nobody supplied, its lock) still
# refuses the start that follows. wazuh-manager-service-control runs this before handing a restart or reload over
# to systemd, whose unit would otherwise stop every daemon before its own checks run.
check_service()
{
    CHECK_ONLY=true
    validateconfig --skip-file-checks
    checkcredentials
    testconfig
    if [ $USE_JSON = true ]; then
        echo -n '{"error":0,"data":[]}'
    else
        echo "Configuration and credentials checks passed."
    fi
}

restart_service()
{
    validateconfig --skip-file-checks
    checkcredentials
    testconfig
    lock
    # The marker the API reports as 'restarting' is written and removed only while holding the lock, and a
    # run killed holding it (a systemctl restart merged into a reload kills the reload's script) leaves it
    # for the next lock() to drop.
    service_write ${DIR}/var/run/.restart replace < /dev/null
    if [ $USE_JSON = true ]; then
        stop_service > /dev/null 2>&1
    else
        stop_service
    fi
    # After the stop, never before it: see resolvecredentials(). Probing the keystore while
    # keystore_server is still answering requests races it for the RocksDB directory lock.
    resolvecredentials
    start_service
    rm -f ${DIR}/var/run/.restart
    unlock
}

### MAIN HERE ###

if [ "$1" = "-j" ]; then
    USE_JSON=true
    action=$2
    arg=$3
else
    action=$1
    arg=$2
fi

case "$action" in
start)
    validateconfig --skip-file-checks
    checkcredentials
    testconfig
    resolvecredentials
    lock
    start_service
    unlock
    RETVAL=0
    ;;
stop)
    lock
    stop_service
    unlock
    RETVAL=0
    ;;
restart)
    restart_service
    RETVAL=0
    ;;
reload)
    # Everything except remoted, which keeps the agents connected across a reload.
    RELOAD_DAEMONS=""
    for i in ${DAEMONS}; do
        if [ "$i" != "wazuh-manager-remoted" ]; then
            RELOAD_DAEMONS="${RELOAD_DAEMONS:+${RELOAD_DAEMONS} }$i"
        fi
    done
    DAEMONS="${RELOAD_DAEMONS}"
    SDAEMONS=$(reverse_list "${DAEMONS}")
    restart_service
    RETVAL=0
    ;;
check)
    check_service
    RETVAL=0
    ;;
status)
    lock
    status
    unlock
    ;;
enable|disable)
    check_toggle "$action" "$arg"
    lock
    toggle "$action"
    unlock
    RETVAL=0
    ;;
info)
    info $arg
    RETVAL=0
    ;;
help)
    help
    ;;
*)
    # With -j, one JSON document and nothing else, like every other answer.
    if [ $USE_JSON = true ]; then
        if [ -n "$action" ]; then
            json_error "Invalid action: ${action}."
        else
            json_error "Missing action."
        fi
        exit 1
    fi
    if [ -n "$action" ]; then
        echo "Invalid action: ${action}"
    fi
    help
esac

exit ${RETVAL:-0}
