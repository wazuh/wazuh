#!/bin/bash
# Copyright (C) Wazuh Inc.


LOCK=./var/upgrade/upgrade_in_progress_pid
cat /dev/null >> $LOCK
read UPGRADE_PID < $LOCK

# Check if there is an upgrade in progress
if [ ! -z "$UPGRADE_PID" -a -d /proc/$UPGRADE_PID ]; then
    echo "$(date +"%Y/%m/%d %H:%M:%S") - There is an upgrade in progress. Aborting..." >> ./logs/upgrade.log
    exit 1
fi

# Installing upgrade
echo $$ > $LOCK
echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade started." >> ./logs/upgrade.log

OS=$(uname)
WAZUH_HOME=$(pwd)

if [ -z "${INSTALLDIR}" ]; then
    INSTALLDIR="${WAZUH_HOME}"
fi

# Write the upgrade result and 'reload' modulesd
abort_upgrade() {
    echo -ne "$1" > ./var/upgrade/upgrade_result
    if [ -x ./bin/wazuh-control ]; then
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Reloading the Wazuh agent to report the upgrade result." >> ./logs/upgrade.log
        ./bin/wazuh-control reload >> ./logs/upgrade.log 2>&1
    else
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Cannot reload the Wazuh agent, ./bin/wazuh-control not found. The result will be reported on the next agent restart." >> ./logs/upgrade.log
    fi
    rm -f $LOCK
    exit 1
}

pkg_exists() {
    for file in "$@"; do
        [ -f "$file" ] && return 0
    done
    return 1
}

echo "$(date +"%Y/%m/%d %H:%M:%S") - Checking execution path." >> ./logs/upgrade.log


if [[ "$OS" == "Darwin" ]]; then
    if [ "${WAZUH_HOME}" != "/Library/Ossec" ]; then
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Execution path is wrong (it should be /Library/Ossec), interrupting upgrade." >> ./logs/upgrade.log
        abort_upgrade "2"
    fi
elif [[ "$OS" == "Linux" ]]; then
    if [ "${WAZUH_HOME}" != "${INSTALLDIR}" ]; then
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Execution path is wrong (it should be ${INSTALLDIR}), interrupting upgrade." >> ./logs/upgrade.log
        abort_upgrade "2"
    fi
else
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. Unsupported OS." >> ./logs/upgrade.log
    abort_upgrade "2"
fi

# Strips commented-out lines before xml_value/xml_tag_present extract anything, so a
# tag an operator comments out (e.g. to fall back to the default) reads as absent
# here too, matching OS_XML's own comment handling -- same in_comment line-tracking
# technique register_configure_agent.sh's agent_option_value() already uses. Like
# that one, a comment that opens and closes on the same line is not stripped: every
# comment actually shipped in this codebase's XML wraps whole indented lines, so
# that trade-off is accepted here too rather than fixed once and left inconsistent
# elsewhere.
strip_xml_comments() {
    awk '
        in_comment {
            if ($0 ~ /-->/) { in_comment = 0 }
            next
        }
        # A self-contained one-line comment ("<!-- ... -->", both on this line) must be
        # dropped whole here too, not just a comment that opens on this line and closes
        # later -- xml_value()/xml_tag_present() do unanchored substring matching on the
        # output, so a commented-out example left in would be read as live.
        $0 ~ /<!--/ && $0 ~ /-->/ { next }
        $0 ~ /<!--/ && $0 !~ /-->/ { in_comment = 1; next }
        { print }
    ' ./etc/ossec.conf 2>/dev/null
}

# Read <block><sub><tag> from the agent configuration, taking the last match.
xml_value() {
    # [[:space:]], not a literal space: tr -d '\n\r' above collapses a multi-line,
    # tab-indented value onto one line, and a leading tab that survived would make a
    # perfectly valid path fail [ -f ] right after (confirmed empirically).
    strip_xml_comments | tr -d '\n\r' | grep -o "<$1>.*</$1>" | \
        grep -o "<$2>.*</$2>" | grep -o "<$3>[^<]*</$3>" | tail -1 | \
        sed -e "s|<$3>||" -e "s|</$3>||" -e 's|^[[:space:]]*||' -e 's|[[:space:]]*$||'
}

# True (exit 0) if <block><sub><tag> exists in the config at all, even with empty
# content -- distinct from xml_value, which returns "" both when the tag is absent
# and when it's present but empty, since $(...) can't tell "no output" from "one
# empty line of output" apart. Needed wherever an empty tag is a meaningful,
# deliberate value rather than "unset" (e.g. <endpoint></endpoint>, #38492).
# The self-closing <tag/> form counts as present: OS_XML parses it as exactly
# equivalent to <tag></tag> (see test_simple_nodes3, src/unit_tests/os_xml), so
# the agent reads it as the same empty-content opt-out and this must agree.
xml_tag_present() {
    strip_xml_comments | tr -d '\n\r' | grep -o "<$1>.*</$1>" | \
        grep -o "<$2>.*</$2>" | grep -qE "<$3>[^<]*</$3>|<$3[[:space:]]*/>"
}

# Defaults for the components an <endpoint> value leaves out, matching the agent's own
# (DEFAULT_HTTPS_REMOTE_PORT and the manager's default global_prefix, #38491).
DEFAULT_MANAGER_PORT="1517"
DEFAULT_MANAGER_ENDPOINT="/wazuh-manager/"

mep_error() {

    echo "$(date +"%Y/%m/%d %H:%M:%S") - Invalid <endpoint> '${1}': ${2}" >> ./logs/upgrade.log

}

# This parser stays because a WPK upgrade still has to read the <endpoint> already in ossec.conf,
# and this script ships inside the WPK and runs standalone, with nothing to source.
parse_manager_endpoint() {

    mep_raw="$1"
    mep_rest="$mep_raw"
    MEP_HOST=""
    MEP_PORT="${DEFAULT_MANAGER_PORT}"
    MEP_ENDPOINT="${DEFAULT_MANAGER_ENDPOINT}"

    if [ -z "${mep_raw}" ]; then
        mep_error "${mep_raw}" "a manager address is required."
        return 1
    fi

    # Optional scheme. Only treated as one when no '/' precedes the "://", so a
    # path that happens to contain "://" cannot be mistaken for a scheme.
    case "${mep_rest}" in
        *"://"*)
            mep_scheme="${mep_rest%%://*}"
            case "${mep_scheme}" in
                */*) ;;
                *)
                    mep_rest="${mep_rest#*://}"
                    case "${mep_scheme}" in
                        [Hh][Tt][Tt][Pp][Ss]) ;;
                        *)
                            mep_error "${mep_raw}" "unsupported scheme '${mep_scheme}://'; only https is served."
                            return 1
                            ;;
                    esac
                    ;;
            esac
            ;;
    esac

    # Authority up to the first '/', the prefix after it. Whether that '/' was
    # there at all is what separates "default prefix" from "opt-out".
    case "${mep_rest}" in
        */*)
            mep_authority="${mep_rest%%/*}"
            mep_path="${mep_rest#*/}"
            mep_path_given="yes"
            ;;
        *)
            mep_authority="${mep_rest}"
            mep_path=""
            mep_path_given="no"
            ;;
    esac

    # Host and optional port. A bracketed IPv6 literal ends at ']'; brackets exist
    # only to keep its colons apart from the port's and are dropped here, because
    # <address> wants the bare literal (OS_IsValidIP does not match a bracketed one,
    # and ModuleConfig::baseUrl re-brackets it for the URL itself).
    mep_port_given=""
    case "${mep_authority}" in
        "["*)
            case "${mep_authority}" in
                *"]"*) ;;
                *)
                    mep_error "${mep_raw}" "unterminated '[' in the address; a bracketed IPv6 literal needs a closing ']'."
                    return 1
                    ;;
            esac
            MEP_HOST="${mep_authority#[}"
            MEP_HOST="${MEP_HOST%%]*}"
            mep_after="${mep_authority#*]}"
            case "${mep_after}" in
                "") ;;
                ":"*) mep_port_given="${mep_after#:}" ;;
                *)
                    mep_error "${mep_raw}" "unexpected '${mep_after}' after the bracketed address."
                    return 1
                    ;;
            esac
            # A zone id (%25<iface>, percent-encoded inside a URL) stays part of the
            # host: the agent resolves it with if_nametoindex() at startup (#38624).
            ;;
        *:*:*)
            mep_error "${mep_raw}" "an IPv6 address must be bracketed, e.g. [2001:db8::1]:${DEFAULT_MANAGER_PORT}."
            return 1
            ;;
        *:*)
            MEP_HOST="${mep_authority%:*}"
            mep_port_given="${mep_authority##*:}"
            ;;
        *)
            MEP_HOST="${mep_authority}"
            ;;
    esac

    if [ -z "${MEP_HOST}" ]; then
        mep_error "${mep_raw}" "a manager address is required."
        return 1
    fi

    if [ -n "${mep_port_given}" ]; then
        case "${mep_port_given}" in
            ''|*[!0-9]*)
                mep_error "${mep_raw}" "port '${mep_port_given}' is not a number."
                return 1
                ;;
        esac
        if [ "${mep_port_given}" -lt 1 ] || [ "${mep_port_given}" -gt 65535 ]; then
            mep_error "${mep_raw}" "port '${mep_port_given}' is outside 1-65535."
            return 1
        fi
        MEP_PORT="${mep_port_given}"
    elif [ "${mep_authority}" != "${mep_authority%:}" ]; then
        mep_error "${mep_raw}" "trailing ':' with no port."
        return 1
    fi

    if [ "${mep_path_given}" = "yes" ]; then
        while :; do
            case "${mep_path}" in
                /*) mep_path="${mep_path#/}" ;;
                *) break ;;
            esac
        done
        while :; do
            case "${mep_path}" in
                */) mep_path="${mep_path%/}" ;;
                *) break ;;
            esac
        done
        if [ -z "${mep_path}" ]; then
            MEP_ENDPOINT=""
        else
            MEP_ENDPOINT="/${mep_path}/"
        fi
    fi

    return 0

}

# Check that the manager answers on the HTTPS control port. Every endpoint,
# including the health probe, is served under the manager's global_prefix
# (#38491) -- an unprefixed request always gets a 404, so the probe URL must
# include the same endpoint/prefix the agent itself connects with (arg 3).
# Shared by probe_server()/probe_server_verified(), which differ only in which curl/wget
# flags decide whether to accept the manager's certificate, not in how the target URL is
# built. Sets PROBE_HOST/PROBE_PATH from ($1=host $2=port $3=endpoint).
probe_build_target() {
    # MEP_HOST holds an IPv6 literal unbracketed, the way <endpoint> stores it. A URL
    # needs it bracketed again or curl, wget and Invoke-WebRequest all reject the value
    # as malformed and the upgrade aborts with "manager is not reachable".
    PROBE_HOST="${1}"
    case "${PROBE_HOST}" in
        \[*) ;;
        *:*:*) PROBE_HOST="[${PROBE_HOST}]" ;;
    esac

    # An empty endpoint (the <endpoint></endpoint> opt-out, #38492) must probe the
    # bare root: "/${3}/" would emit "//", and the manager's HTTP router does not
    # collapse duplicate slashes -- it 404s them, so the probe would fail against
    # the very unprefixed manager the opt-out exists for. Mirrors do_upgrade.ps1.
    if [ -z "${3}" ]; then
        PROBE_PATH="/"
    else
        PROBE_PATH="/${3}/"
    fi
}

# Run-wide, set by the first probe_curl: 1 once curl accepted --tlsv1.3, 0 once it rejected the option.
PROBE_TLS13_ENFORCED=""

# curl with --tlsv1.3. A curl that rejects the option itself (exit 2 or 4: the macOS system curl,
# or Amazon Linux 2's on OpenSSL 1.0.2) is detected once and runs without it from then on, with -v:
# the handshake line, kept out of upgrade.log, gives the version PROBE_TLS_VERSION that the missing
# option no longer enforces. See probe_tls_version_ok.
probe_curl() {
    PROBE_TLS_VERSION=""
    if [ "${PROBE_TLS13_ENFORCED}" != "0" ]; then
        curl --tlsv1.3 "$@"
        PROBE_CURL_RC=$?
        if [ ${PROBE_CURL_RC} -ne 2 ] && [ ${PROBE_CURL_RC} -ne 4 ]; then
            PROBE_TLS13_ENFORCED=1
            return ${PROBE_CURL_RC}
        fi
        PROBE_TLS13_ENFORCED=0
    fi
    PROBE_CURL_ERR="$(curl -v "$@" 2>&1 > /dev/null)"
    PROBE_CURL_RC=$?
    PROBE_TLS_VERSION="$(printf '%s\n' "${PROBE_CURL_ERR}" | sed -n 's/^\* SSL connection using \([A-Za-z0-9.]*\).*/\1/p' | head -1)"
    return ${PROBE_CURL_RC}
}

# After a transfer curl made without --tlsv1.3: 0 unless its handshake line shows $1 (host:port)
# answered over a lower TLS version, which the upgraded agent refuses. A version curl does not
# report passes, and says so.
probe_tls_version_ok() {
    case "${PROBE_TLS13_ENFORCED}:${PROBE_TLS_VERSION}" in
        1:*|0:TLSv1.3)
            return 0
            ;;
        0:TLSv1|0:TLSv1.[0-2]|0:SSLv*)
            echo "$(date +"%Y/%m/%d %H:%M:%S") - ${1} answered over ${PROBE_TLS_VERSION}; the upgraded agent requires TLS 1.3." >> ./logs/upgrade.log
            return 1
            ;;
        *)
            echo "$(date +"%Y/%m/%d %H:%M:%S") - ${1} answered, but this host's curl does not report the TLS version, so TLS 1.3 could not be confirmed (the upgraded agent requires it)." >> ./logs/upgrade.log
            return 0
            ;;
    esac
}

probe_server() {
    PROBE_TIMEOUT=5
    probe_build_target "${1}" "${2}" "${3}"

    if command -v curl > /dev/null 2>&1; then
        probe_curl -k -s -f -m ${PROBE_TIMEOUT} -o /dev/null "https://${PROBE_HOST}:${2}${PROBE_PATH}"
        RC=$?
        [ "${PROBE_TLS13_ENFORCED}" = "1" ] && return ${RC}
        # Without --tlsv1.3 a 22 is an HTTP error after a working handshake (a wrong prefix) and a
        # 0 is a version check away from passing; any other failure leaves the TCP check to decide.
        if [ ${RC} -eq 0 ]; then
            probe_tls_version_ok "${PROBE_HOST}:${2}"
            return $?
        fi
        [ ${RC} -eq 22 ] && return 22
        echo "$(date +"%Y/%m/%d %H:%M:%S") - HTTPS check without --tlsv1.3 failed (curl exit ${RC}), falling back to a TCP connectivity check (manager endpoint not verified)." >> ./logs/upgrade.log
    elif command -v wget > /dev/null 2>&1; then
        wget -q --no-check-certificate --timeout=${PROBE_TIMEOUT} --tries=1 -O /dev/null "https://${PROBE_HOST}:${2}${PROBE_PATH}"
        return $?
    else
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Neither curl nor wget found, falling back to a TCP connectivity check." >> ./logs/upgrade.log
    fi
    # No fixed fd: the macOS resolver keeps a guarded fd on the lowest free one, and dup'ing onto it
    # kills bash (EXC_GUARD).
    ( : <>"/dev/tcp/${1}/${2}" ) > /dev/null 2>&1 &
    PROBE_PID=$!
    # bash reports a job killed by a signal ("Killed: 9") on stderr, which is upgrade.log, whenever
    # it reaps it: inside the loop as much as in the wait. Silence the whole block, not the wait.
    {
        WAITED=0
        while kill -0 ${PROBE_PID} 2>/dev/null && [ ${WAITED} -lt ${PROBE_TIMEOUT} ]; do
            sleep 1
            WAITED=$((WAITED + 1))
        done
        if kill -0 ${PROBE_PID} 2>/dev/null; then
            kill -9 ${PROBE_PID}
            wait ${PROBE_PID}
            PROBE_RC=1
        else
            wait ${PROBE_PID}
            PROBE_RC=$?
        fi
    } 2>/dev/null
    return ${PROBE_RC}
}

# How a verifying curl ended, for the probes below: 0 the certificate verified, 1 it did not, 2
# could not tell (no TLS 1.3 support, or no answer). Takes the exit code and the port; the target
# is the one probe_build_target() set.
probe_curl_verdict() {
    case ${1} in
        # 22 is an HTTP error status, which only comes after a verified handshake. A verified
        # certificate answering below TLS 1.3 is not the manager.
        0|22)
            probe_tls_version_ok "${PROBE_HOST}:${2}" && return 0
            return 1
            ;;
        51|60|83) return 1 ;;
        # Some TLS backends report a failed verification as a generic handshake error: it was the
        # certificate only if the same handshake succeeds without verification.
        35)
            probe_curl -k -s -f -m ${PROBE_TIMEOUT} -o /dev/null "https://${PROBE_HOST}:${2}${PROBE_PATH}"
            case $? in
                0|22) return 1 ;;
                *) return 2 ;;
            esac
            ;;
        *) return 2 ;;
    esac
}

# Same target as probe_server(), but without -k: whether the system's own trust store verifies the
# manager's certificate, which is what AGENT_VERIFY_SYSTEM needs after the upgrade. 0 yes, 1 no, 2
# could not be checked (no curl or wget, no TLS 1.3 support, or no answer). No TCP fallback: a
# client that cannot do the handshake cannot tell, and the caller decides what that means.
probe_server_verified() {
    PROBE_TIMEOUT=5
    probe_build_target "${1}" "${2}" "${3}"

    if command -v curl > /dev/null 2>&1; then
        probe_curl -s -f -m ${PROBE_TIMEOUT} -o /dev/null "https://${PROBE_HOST}:${2}${PROBE_PATH}"
        RC=$?
        probe_curl_verdict ${RC} "${2}"
        VERDICT=$?
        if [ ${VERDICT} -eq 2 ]; then
            echo "$(date +"%Y/%m/%d %H:%M:%S") - HTTPS check failed (curl exit ${RC}), so the manager's certificate could not be checked against the system trust store (not the same as an untrusted certificate)." >> ./logs/upgrade.log
        fi
        return ${VERDICT}
    elif command -v wget > /dev/null 2>&1; then
        # BusyBox's wget cannot be relied on: built with its own TLS, or with the openssl s_client
        # helper of 1.30 and 1.31, it validates no certificate and still exits 0, and the other
        # builds exit 1 on any failure.
        case "$(wget --help 2>&1)" in
            *BusyBox*)
                echo "$(date +"%Y/%m/%d %H:%M:%S") - This host's wget is BusyBox's, which does not reliably validate certificates, so the manager's certificate could not be checked against the system trust store." >> ./logs/upgrade.log
                return 2
                ;;
        esac
        wget -q --timeout=${PROBE_TIMEOUT} --tries=1 -O /dev/null "https://${PROBE_HOST}:${2}${PROBE_PATH}"
        RC=$?
        # 8 is an HTTP error status, after a verified handshake; 5 a failed verification.
        case ${RC} in
            0|8) return 0 ;;
            5) return 1 ;;
        esac
        echo "$(date +"%Y/%m/%d %H:%M:%S") - HTTPS check failed (wget exit ${RC}), so the manager's certificate could not be checked against the system trust store (not the same as an untrusted certificate)." >> ./logs/upgrade.log
        return 2
    fi
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Neither curl nor wget found, so the manager's certificate could not be checked against the system trust store." >> ./logs/upgrade.log
    return 2
}

# Whether the trust store the agent uses under 'system' verifies the manager's certificate: 0 yes,
# 1 no, 2 could not be checked. Never checked on macOS: the agent reads the store through its own
# TLS library, which can disagree with the system curl.
probe_system_store() {
    if [ "${OS}" = "Darwin" ]; then
        echo "$(date +"%Y/%m/%d %H:%M:%S") - The installer cannot check the trust store the agent uses under 'system' on macOS (its curl reads a different store than the agent's TLS library)." >> ./logs/upgrade.log
        return 2
    fi
    probe_server_verified "$@"
}

# Prints the pid file of the running wazuh-agentd, or nothing when none runs. A pid file can
# outlive its daemon and its pid be taken by another process, so the pid must still run
# wazuh-agentd (as pid_runs_daemon() checks in wazuh-control).
running_agentd_pid_file() {
    for pid_file in ./var/run/wazuh-agentd-*.pid; do
        [ -f "${pid_file}" ] || continue
        pid="${pid_file##*/wazuh-agentd-}"
        pid="${pid%.pid}"
        case "${pid}" in
            ''|*[!0-9]*) continue ;;
        esac
        args=$(ps -ww -p "${pid}" -o args= 2>/dev/null) || continue
        case "${args%% *}" in
            */wazuh-agentd|wazuh-agentd) ;;
            *) continue ;;
        esac
        echo "${pid_file}"
        return 0
    done
}

# Whether the running wazuh-agentd runs the <ssl> that ossec.conf holds now. It reads <ssl> only
# when it starts ('wazuh-control reload' does not restart it) and writes its pid file after that.
# The file's ctime moves with every write, copy, rename or restore, and unlike its mtime cannot be
# set back, so a ctime newer than the pid file means ossec.conf changed after the agent read it.
# When ossec.conf is a symbolic link, both the link (pointed elsewhere) and the file it points to
# (edited) count. A link to another link cannot be told, since a link between them can be pointed
# elsewhere unseen. 0 yes, 1 ossec.conf changed since, 2 no running wazuh-agentd, 3 could not
# tell (such a link, or times that could not be compared).
agentd_runs_current_ssl() {
    AGENTD_PID_FILE=$(running_agentd_pid_file)
    [ -n "${AGENTD_PID_FILE}" ] || return 2
    if [ -L ./etc/ossec.conf ]; then
        CONF_LINK=$(readlink ./etc/ossec.conf 2>/dev/null)
        [ -n "${CONF_LINK}" ] || return 3
        case "${CONF_LINK}" in
            /*) ;;
            *) CONF_LINK="./etc/${CONF_LINK}" ;;
        esac
        [ -L "${CONF_LINK}" ] && return 3
    fi
    if LINK_CHANGED=$(find ./etc/ossec.conf -cnewer "${AGENTD_PID_FILE}" 2>/dev/null) &&
        CONF_CHANGED=$(find -H ./etc/ossec.conf -cnewer "${AGENTD_PID_FILE}" 2>/dev/null); then
        [ -n "${LINK_CHANGED}${CONF_CHANGED}" ] && return 1
        return 0
    fi
    # BusyBox's find has no -cnewer; its stat gives the times, in seconds.
    LINK_CTIME=$(stat -c %Z ./etc/ossec.conf 2>/dev/null)
    CONF_CTIME=$(stat -L -c %Z ./etc/ossec.conf 2>/dev/null)
    PID_MTIME=$(stat -c %Y "${AGENTD_PID_FILE}" 2>/dev/null)
    case "${LINK_CTIME}:${CONF_CTIME}:${PID_MTIME}" in
        :*|*::*|*:|*[!0-9:]*) return 3 ;;
    esac
    [ "${LINK_CTIME}" -gt "${PID_MTIME}" ] && return 1
    [ "${CONF_CTIME}" -gt "${PID_MTIME}" ] && return 1
    return 0
}

# Whether the manager's certificate verifies against the given CA file alone, at the
# address, port and prefix the upgraded agent will dial: 0 yes, 1 no, 2 could not tell
# (no curl, no TLS 1.3 support, or no answer).
probe_server_with_ca() {
    PROBE_TIMEOUT=5
    probe_build_target "${1}" "${2}" "${3}"

    command -v curl > /dev/null 2>&1 || return 2
    probe_curl --cacert "${4}" -s -f -m ${PROBE_TIMEOUT} -o /dev/null "https://${PROBE_HOST}:${2}${PROBE_PATH}"
    probe_curl_verdict $? "${2}"
}

# The most certificates a delivery may carry. Mirrors ca_bundle::kMaxCertificates -- the most
# the manager will ever vouch for in a published bundle -- so a file holding more is not one of
# ours whatever else it is, and the bound also caps how many openssl invocations the per-
# certificate loop below can be made to run.
CA_MAX_CERTIFICATES=6

# Split a PEM file into one file per certificate, named "<prefix>.N" (1-based, in file order),
# and echo how many were written.
#
# Only the encapsulation boundaries and what lies between them are copied. Everything outside a
# BEGIN/END pair is dropped here rather than carried into the installed anchor -- which matters
# for more than tidiness: w_ca_publication_read() (src/client-agent/src/ca_publication.c) reads
# exactly that region of this file for a "## generation:" line and takes it as the publication
# this agent has already adopted. A delivery carrying a forged one would pin the agent at that
# generation and silently stop it ever adopting another CA bundle. Installing only the
# certificates removes the possibility instead of testing for it.
#
# Per RFC 7468 2, text before the first boundary is legal in a PEM file and openssl x509 ignores
# it, so a delivery with a preamble is still accepted -- the preamble simply does not survive.
split_pem_certificates() {
    awk -v prefix="$2" '
        /^-----BEGIN CERTIFICATE-----/ { inside = 1; count++; out = prefix "." count }
        inside { print > out }
        /^-----END CERTIFICATE-----/ { if (inside) { close(out); inside = 0 } }
        END { print count + 0 }
    ' "$1" 2>/dev/null
}

# Decide whether one certificate file is an installable trust anchor.
#
# Sets CA_CERT_REJECT (empty when the certificate is structurally fine), CA_CERT_WINDOW (empty
# unless it is outside its validity period) and CA_CERT_CURRENT (1 when it is usable right now).
# The split between the two failure kinds is what lets a bundle keep an aged-out root beside its
# live replacement; see the caller.
validate_ca_certificate() {
    CA_CERT_REJECT=""
    CA_CERT_WINDOW=""
    CA_CERT_CURRENT=0

    if ! openssl x509 -in "$1" -noout > /dev/null 2>&1; then
        CA_CERT_REJECT="does not parse as a PEM certificate"
        return
    fi

    if ! openssl x509 -in "$1" -noout -text 2>/dev/null | grep -A1 "X509v3 Basic Constraints" | grep -q "CA:TRUE"; then
        CA_CERT_REJECT="is not a CA certificate (no X509v3 Basic Constraints CA:TRUE)"
        return
    fi

    CA_NOT_BEFORE=$(openssl x509 -in "$1" -noout -startdate 2>/dev/null | cut -d= -f2-)
    CA_NOT_AFTER=$(openssl x509 -in "$1" -noout -enddate 2>/dev/null | cut -d= -f2-)
    NOW_EPOCH=$(date +%s)
    # openssl's notBefore/notAfter come out as "Mon D HH:MM:SS YYYY TZ" (e.g.
    # "Sep 10 19:55:53 2026 GMT"). GNU date -d parses that directly; BSD date
    # (macOS) has no -d and needs strptime-style -j -f instead, or every valid
    # CA is silently rejected here as having an "unparsable validity period".
    #
    # TZ=UTC on these two calls specifically: BSD date -j converts the parsed
    # struct tm via mktime(), which always interprets it in the process's own
    # local timezone regardless of what %Z matched in the input string --
    # openssl's output is unconditionally GMT, so without forcing TZ=UTC here,
    # a host west of UTC would compute an epoch shifted later than the real
    # notBefore/notAfter (east of UTC, shifted earlier), silently rejecting a
    # genuinely-valid, freshly-issued CA as "not yet valid".
    # LC_ALL=C: %b only matches the locale's month names, openssl prints English ones.
    if [[ "$OS" == "Darwin" ]]; then
        CA_NOT_BEFORE_EPOCH=$(LC_ALL=C TZ=UTC date -j -f "%b %e %T %Y %Z" "${CA_NOT_BEFORE}" +%s 2>/dev/null)
        CA_NOT_AFTER_EPOCH=$(LC_ALL=C TZ=UTC date -j -f "%b %e %T %Y %Z" "${CA_NOT_AFTER}" +%s 2>/dev/null)
    else
        CA_NOT_BEFORE_EPOCH=$(date -d "${CA_NOT_BEFORE}" +%s 2>/dev/null)
        CA_NOT_AFTER_EPOCH=$(date -d "${CA_NOT_AFTER}" +%s 2>/dev/null)
    fi

    if [ -z "${CA_NOT_BEFORE_EPOCH}" ] || [ -z "${CA_NOT_AFTER_EPOCH}" ]; then
        # A date this script cannot read is a structural problem, not an aged-out anchor: there
        # is no window to be outside of, so it is rejected outright rather than skipped.
        CA_CERT_REJECT="has an unparsable validity period"
    elif [ "${NOW_EPOCH}" -lt "${CA_NOT_BEFORE_EPOCH}" ]; then
        CA_CERT_WINDOW="is not yet valid (notBefore ${CA_NOT_BEFORE})"
    elif [ "${NOW_EPOCH}" -gt "${CA_NOT_AFTER_EPOCH}" ]; then
        CA_CERT_WINDOW="has expired (notAfter ${CA_NOT_AFTER})"
    else
        CA_CERT_CURRENT=1
    fi
}

# Default drop-in location for the manager's CA (mirrored on Windows in
# do_upgrade.ps1): an operator can place it here ahead of an upgrade without having
# to hand-edit ossec.conf, and it also doubles as the on-disk anchor path for a CA
# delivered by the manager (below). Resolves to /var/ossec/etc/certs/root-ca.pem on
# a default install.
DEFAULT_CA_FILE="./etc/certs/root-ca.pem"

# Same path as AGENT_ANCHOR_MARKER (src/shared/include/defs.h): left by an agent that has held an
# anchor.
ANCHOR_MARKER_FILE="./etc/certs/.anchor-committed"

# Detect and validate a manager-delivered CA. The manager streams its root
# CA into var/incoming under this reserved filename over the com channel, before
# issuing the upgrade command -- never look in var/upgrade, since
# com upgrade's cldir_ex(UPGRADE_DIR) has already cleared it by the time this script
# runs. Runs at the very start of the script, ahead of the manager connectivity
# check and the <ssl> gate below.
#
# Installing the file is the whole cutover: ossec.conf is never edited, and the
# agent picks up an anchor at DEFAULT_CA_FILE on its own when <verification_mode>
# is unset.
INCOMING_CA_FILE="./var/incoming/root-ca.pem"

# Set once the delivered CA passes validation; it is installed further down, past
# the last gate that can abort this upgrade.
CA_VALIDATED=0

# Set when the delivered CA could not be validated for lack of a tool.
CA_TOOL_HINT=""
CA_TOOL_HINT_PENDING=0
CA_TOOL_DISCARD=0

if [ -L "${INCOMING_CA_FILE}" ]; then
    # var/incoming is written by com's own transfer, but is not exclusively
    # Wazuh-controlled -- reject a symlink outright rather than read or copy
    # through it, same reasoning as this codebase's own w_fopen_nofollow() for
    # this same directory.
    echo "$(date +"%Y/%m/%d %H:%M:%S") - A CA arrived at ${INCOMING_CA_FILE} as a symlink; refusing to follow it, discarding it and continuing the upgrade unverified." >> ./logs/upgrade.log
    rm -f "${INCOMING_CA_FILE}"
elif [ -f "${INCOMING_CA_FILE}" ]; then
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Found a CA delivered by the manager at ${INCOMING_CA_FILE}, validating it." >> ./logs/upgrade.log

    CA_REJECT_REASON=""
    CA_TOOL_MISSING=0
    # A directory only this script's user can enter, with a name nobody can guess. The wazuh group
    # can write var/incoming, and var/upgrade on installs older than this script, so a fixed name
    # there could be a link that group planted, and cp would write through it.
    CA_WORK_DIR=$(mktemp -d 2>/dev/null)
    if [ -n "${CA_WORK_DIR}" ]; then
        trap 'rm -rf "${CA_WORK_DIR}"' EXIT
    fi
    CA_SNAPSHOT="${CA_WORK_DIR}/root-ca.pem"

    # var/incoming is not exclusively Wazuh-controlled: a file that validated as a
    # legitimate CA a moment ago could be swapped for a symlink to a sensitive
    # file (e.g. /etc/shadow) before a later step re-reads the same path. The
    # top-level -L check above and this point are several statements apart --
    # wide enough for that swap -- so re-check immediately adjacent to the only
    # read of this path, not just once at the top of this block: the narrowest
    # window achievable without O_NOFOLLOW-capable tooling. -L again also
    # catches a symlink swapped in since the top-level check; find's own
    # default (physical/lstat) mode would see a freshly-swapped-in symlink's
    # own link count (usually 1), not catch it via -links alone, so both checks
    # run together, immediately before the cp, rather than relying on either
    # alone. Snapshot into our own copy in CA_WORK_DIR and validate/install
    # from that snapshot alone from here on, so nothing after this point ever
    # re-opens the attacker-influenced path.
    if [ -z "${CA_WORK_DIR}" ]; then
        CA_REJECT_REASON="could not be copied for validation (no private temporary directory)"
    elif [ -L "${INCOMING_CA_FILE}" ] || [ -n "$(find "${INCOMING_CA_FILE}" -links +1 2>/dev/null)" ]; then
        CA_REJECT_REASON="is a symlink or has more than one hard link"
    elif ! cp "${INCOMING_CA_FILE}" "${CA_SNAPSHOT}" 2>/dev/null; then
        CA_REJECT_REASON="could not be read"
    fi

    # A missing tool is an environment problem, not evidence the delivered file
    # itself is bad -- every openssl invocation below would fail not-found (exit
    # 127) exactly like a real parse failure looks, and a missing awk would leave
    # split_pem_certificates() echoing nothing, which reads here as "no certificate
    # in the file" -- either way silently destroying a possibly-valid delivery via
    # the unconditional cleanup further down instead of leaving it for a retry once
    # the tool is available. Reported and handled distinctly so an operator isn't
    # misled into troubleshooting the certificate instead of the missing tool, and
    # so the incoming file isn't deleted for a reason that has nothing to do with
    # its own content.
    if [ -z "${CA_REJECT_REASON}" ]; then
        for CA_TOOL in openssl awk; do
            if ! command -v "${CA_TOOL}" > /dev/null 2>&1; then
                CA_REJECT_REASON="cannot be validated: ${CA_TOOL} was not found on this host"
                CA_TOOL_MISSING=1
                break
            fi
        done
    fi

    # Cheap bound before invoking openssl at all: empty or implausibly large for
    # a CA certificate is rejected the same way a malformed one is, without ever
    # parsing it.
    if [ -z "${CA_REJECT_REASON}" ]; then
        CA_BYTES=$(wc -c < "${CA_SNAPSHOT}" 2>/dev/null)
        CA_BYTES=${CA_BYTES:-0}

        if [ "${CA_BYTES}" -eq 0 ] || [ "${CA_BYTES}" -gt 65536 ]; then
            CA_REJECT_REASON="is empty or larger than the 64 KiB a CA certificate should ever need"
        else
            # A trust store is legitimately a BUNDLE since #39321: the agent adopts up to
            # ca_bundle::kMaxCertificates from a manager publication, and during a rotation
            # overlap two or more roots are trusted at once. So every certificate is validated
            # here, rather than the file being refused for holding more than one -- openssl x509
            # reads only the first certificate of a multi-cert PEM and ignores the rest, which is
            # why acting on the file as a whole was never an option and the split comes first.
            #
            # Every reject below is worded so that a ONE-certificate delivery -- which is what
            # the manager actually sends, and what every install has received until now -- gets
            # exactly the message it got before this file could hold a bundle. The
            # "certificate N of M" phrasing appears only for a real bundle.
            CA_CERT_COUNT=$(split_pem_certificates "${CA_SNAPSHOT}" "${CA_SNAPSHOT}.cert")
            CA_CERT_COUNT=${CA_CERT_COUNT:-0}
            CA_CURRENT_COUNT=0
            CA_WINDOW_FIRST=""

            if [ "${CA_CERT_COUNT}" -eq 0 ]; then
                # No encapsulation boundary at all. Same verdict, and the same words, as the
                # single openssl parse that used to stand here.
                CA_REJECT_REASON="does not parse as a PEM certificate"
            elif [ "${CA_CERT_COUNT}" -gt "${CA_MAX_CERTIFICATES}" ]; then
                CA_REJECT_REASON="contains ${CA_CERT_COUNT} certificates (at most ${CA_MAX_CERTIFICATES}, the most the manager will ever publish in one bundle)"
            fi

            CA_CERT_INDEX=1
            while [ -z "${CA_REJECT_REASON}" ] && [ "${CA_CERT_INDEX}" -le "${CA_CERT_COUNT}" ]; do
                validate_ca_certificate "${CA_SNAPSHOT}.cert.${CA_CERT_INDEX}"

                if [ -n "${CA_CERT_REJECT}" ]; then
                    if [ "${CA_CERT_COUNT}" -eq 1 ]; then
                        CA_REJECT_REASON="${CA_CERT_REJECT}"
                    else
                        CA_REJECT_REASON="contains a certificate (${CA_CERT_INDEX} of ${CA_CERT_COUNT}) that ${CA_CERT_REJECT}"
                    fi
                elif [ "${CA_CERT_CURRENT}" = "1" ]; then
                    CA_CURRENT_COUNT=$((CA_CURRENT_COUNT + 1))
                else
                    # Kept, not rejected, and kept only in a bundle: a rotation's overlap is
                    # exactly where an aged-out root sits beside the live replacement that
                    # supersedes it, and OpenSSL simply fails to build a chain through an anchor
                    # outside its window. Dropping the whole delivery over one stale certificate
                    # would leave this agent with NO anchor, which is the single outcome CA
                    # delivery exists to prevent.
                    if [ -z "${CA_WINDOW_FIRST}" ]; then
                        CA_WINDOW_FIRST="${CA_CERT_WINDOW}"
                    fi

                    # Worded to stay true whatever the verdict turns out to be: the delivery is
                    # still refused below if NO certificate is current, and a line promising an
                    # install would contradict the refusal that follows it.
                    if [ "${CA_CERT_COUNT}" -gt 1 ]; then
                        echo "$(date +"%Y/%m/%d %H:%M:%S") - Delivered CA at ${INCOMING_CA_FILE}: certificate ${CA_CERT_INDEX} of ${CA_CERT_COUNT} ${CA_CERT_WINDOW}, so it cannot verify anything; that alone is not a reason to refuse the delivery." >> ./logs/upgrade.log
                    fi
                fi

                CA_CERT_INDEX=$((CA_CERT_INDEX + 1))
            done

            if [ -z "${CA_REJECT_REASON}" ] && [ "${CA_CURRENT_COUNT}" -eq 0 ]; then
                if [ "${CA_CERT_COUNT}" -eq 1 ]; then
                    CA_REJECT_REASON="${CA_WINDOW_FIRST}"
                else
                    CA_REJECT_REASON="holds ${CA_CERT_COUNT} certificates and not one of them is inside its validity period"
                fi
            fi

            # Install the certificates that were validated, not the file they arrived in --
            # see split_pem_certificates(). Concatenating the pieces in delivery order
            # reproduces a manager delivery byte for byte, since that is one certificate with
            # nothing around it (remotedModuleFacade.hpp, tlsCaLeafSignerPem()).
            if [ -z "${CA_REJECT_REASON}" ]; then
                : > "${CA_SNAPSHOT}.rebuilt"
                CA_CERT_INDEX=1
                while [ "${CA_CERT_INDEX}" -le "${CA_CERT_COUNT}" ]; do
                    cat "${CA_SNAPSHOT}.cert.${CA_CERT_INDEX}" >> "${CA_SNAPSHOT}.rebuilt" 2>/dev/null
                    CA_CERT_INDEX=$((CA_CERT_INDEX + 1))
                done

                if ! mv -f "${CA_SNAPSHOT}.rebuilt" "${CA_SNAPSHOT}" 2>/dev/null; then
                    CA_REJECT_REASON="could not be read"
                fi
            fi

            rm -f "${CA_SNAPSHOT}".cert.* "${CA_SNAPSHOT}.rebuilt" 2>/dev/null
        fi
    fi

    if [ "${CA_TOOL_MISSING}" = "1" ] && [ -f "${DEFAULT_CA_FILE}" ] && [ -r "${DEFAULT_CA_FILE}" ]; then
        # The anchor already in place supersedes it; kept, a later upgrade would install it over that anchor.
        CA_TOOL_DISCARD=1
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Delivered CA at ${INCOMING_CA_FILE} ${CA_REJECT_REASON}; a trust anchor is already present at ${DEFAULT_CA_FILE}, so the delivered copy is discarded." >> ./logs/upgrade.log
    elif [ "${CA_TOOL_MISSING}" = "1" ]; then
        # Left in place (see the cleanup below): it is what (4126) in the agent log points at.
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Delivered CA at ${INCOMING_CA_FILE} ${CA_REJECT_REASON}; leaving it in place and continuing unverified." >> ./logs/upgrade.log
        # Replaces the generic "place the CA" advice below; the recovery needs neither tool.
        # Composed once the manager address is known (below): the token has to name it.
        CA_TOOL_HINT_PENDING=1
    elif [ -n "${CA_REJECT_REASON}" ]; then
        # A malformed/expired/non-CA file must not break the upgrade, nor be left
        # behind for a later upgrade to pick up -- remove it below same as on success.
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Delivered CA at ${INCOMING_CA_FILE} ${CA_REJECT_REASON}; refusing to install it and continuing without it." >> ./logs/upgrade.log
    else
        # Written only once the remaining gates have passed (see below).
        CA_VALIDATED=1
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Delivered CA at ${INCOMING_CA_FILE} is valid; holding it until this script's remaining checks pass, then installing it at ${DEFAULT_CA_FILE}." >> ./logs/upgrade.log
    fi

    # Kept while an install is still pending: the snapshot is its source, and leaving
    # the delivered file lets an aborted upgrade retry against the same delivery.
    if [ "${CA_VALIDATED}" != "1" ]; then
        rm -f "${CA_SNAPSHOT}"
        if [ "${CA_TOOL_MISSING}" != "1" ] || [ "${CA_TOOL_DISCARD}" = "1" ]; then
            rm -f "${INCOMING_CA_FILE}"
        fi
    fi
else
    echo "$(date +"%Y/%m/%d %H:%M:%S") - No CA delivered by the manager at ${INCOMING_CA_FILE} this run." >> ./logs/upgrade.log
fi

# A WPK upgrade never rewrites ossec.conf, so this script meets two config shapes and has
# to read both (#38624):
#
#   current  <agent><manager><endpoint>  carrying host[:port][/prefix] in one value
#   upgraded the deprecated <agent><manager><address>/<port>, or a 4.x
#            <client><server><address> -- neither has an endpoint concept
#
# <endpoint> always carries the whole target, so no disambiguation is needed: its presence
# alone decides, exactly as Read_Agent_Manager() does.
if xml_tag_present agent manager endpoint; then
    COMBINED_ENDPOINT=$(xml_value agent manager endpoint)

    # Split the one value the same way the agent's parser does. An empty <endpoint> fails
    # here just as it does there, leaving SERVER_ADDRESS unset for the check below.
    if parse_manager_endpoint "${COMBINED_ENDPOINT}"; then
        SERVER_ADDRESS="${MEP_HOST}"
        SERVER_PORT="${MEP_PORT}"
        SERVER_ENDPOINT="${MEP_ENDPOINT}"
    fi
else
    # Compose the same target the agent composes internally from the deprecated tags:
    # the address, <port> or its 1517 default, and the default prefix.
    SERVER_ADDRESS=$(xml_value agent manager address)
    SERVER_PORT=$(xml_value agent manager port)

    if [ -z "${SERVER_ADDRESS}" ]; then
        # 4.x shape. Its <port> is not read by the agent either, so leave it defaulted.
        SERVER_ADDRESS=$(xml_value client server address)
        SERVER_PORT=""
    fi

    SERVER_ENDPOINT="wazuh-manager"
fi

if [ -z "${SERVER_PORT}" ]; then
    SERVER_PORT=1517
fi

# Strip any leading/trailing '/' so the probe URL never doubles one up.
SERVER_ENDPOINT=$(echo "${SERVER_ENDPOINT}" | sed -e 's|^/*||' -e 's|/*$||')

# The token must name the address, port and prefix this agent already dials, or --certs-only
# rewrites <manager><endpoint> to whatever the token names instead.
CA_TOKEN_CMD="wazuh-manager-authd --create-enrollment-token --address ${SERVER_ADDRESS} --port ${SERVER_PORT}"
if [ -n "${SERVER_ENDPOINT}" ]; then
    CA_TOKEN_CMD="${CA_TOKEN_CMD} --prefix ${SERVER_ENDPOINT}"
else
    # Unprefixed endpoint: without an explicit '/' the token takes the master's global_prefix.
    CA_TOKEN_CMD="${CA_TOKEN_CMD} --prefix /"
fi
if [ "${CA_TOOL_HINT_PENDING}" = "1" ]; then
    CA_TOOL_HINT="The manager's CA is already on this host at ${INCOMING_CA_FILE} but could not be validated: ${CA_TOOL} was not found. To enable verification, mint a token on the master (${CA_TOKEN_CMD} --no-credential), then stop the agent, run ./bin/wazuh-agent-auth --token-file <file> --certs-only and start the agent."
fi

if [ -z "${SERVER_ADDRESS}" ]; then
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. No manager address found in the configuration." >> ./logs/upgrade.log
    abort_upgrade "2"
fi

echo "$(date +"%Y/%m/%d %H:%M:%S") - Checking connectivity to ${SERVER_ADDRESS}:${SERVER_PORT}/${SERVER_ENDPOINT}." >> ./logs/upgrade.log

if [ "${WAZUH_UPGRADE_TEST_SKIP_MANAGER_CHECK}" = "1" ]; then
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Manager connectivity check skipped (test mode)." >> ./logs/upgrade.log
else
    # Retry a couple times in case the manager is briefly unreachable.
    PROBE_OK=1
    for PROBE_ATTEMPT in 1 2 3; do
        if probe_server "${SERVER_ADDRESS}" "${SERVER_PORT}" "${SERVER_ENDPOINT}"; then
            PROBE_OK=0
            break
        fi
        sleep 1
    done
    if [ ${PROBE_OK} -ne 0 ]; then
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. The manager is not reachable at ${SERVER_ADDRESS}:${SERVER_PORT}/${SERVER_ENDPOINT}, interrupting upgrade." >> ./logs/upgrade.log
        abort_upgrade "2"
    fi
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Manager reachable at ${SERVER_ADDRESS}:${SERVER_PORT}/${SERVER_ENDPOINT}." >> ./logs/upgrade.log
fi

# The upgrade replaces the agent's binaries but not its ossec.conf, so the TLS
# posture the new agent boots under is exactly what's on disk now. A verifying mode
# with no readable CA can never connect -- mirrors
# w_agent_validate_ssl_ca() in config.c -- so catch it here, before the old agent
# is gone, rather than leaving a freshly-upgraded host silently offline.
SSL_VERIFICATION_MODE=$(xml_value agent ssl verification_mode)
SSL_CA=$(xml_value agent ssl certificate_authorities)
SSL_VERIFICATION_MODE_EXPLICIT=0
xml_tag_present agent ssl verification_mode && SSL_VERIFICATION_MODE_EXPLICIT=1

if [ -z "${SSL_VERIFICATION_MODE}" ]; then
    if [ "${SSL_VERIFICATION_MODE_EXPLICIT}" = "1" ]; then
        # <verification_mode/> (or <verification_mode></verification_mode>) is present
        # but carries no value -- xml_tag_present() counts it as present, same as
        # OS_XML does, but Read_Agent_SSL() rejects empty content as an unrecognized
        # value (XML_VALUEERR) same as any other typo. Treat it the same way here
        # instead of silently substituting the default on a config the new binary is
        # about to refuse to parse.
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. <ssl><verification_mode> is present but empty, interrupting upgrade." >> ./logs/upgrade.log
        abort_upgrade "2"
    elif [ -n "${SSL_CA}" ]; then
        SSL_VERIFICATION_MODE="certificate"
    fi
    # Unset with no <certificate_authorities>: resolved further down, once it is known whether
    # an anchor will be in place.
fi

# Whether the currently-installed (pre-upgrade) agent predates 5.0, queried now because the
# package below replaces it. Only picks the advice of the delivered CA check below: a 4.x agent
# has no wazuh-agent-auth. Unknown on macOS, where no package manager answers.
CURRENT_AGENT_VERSION=""
if command -v dpkg-query > /dev/null 2>&1; then
    CURRENT_AGENT_VERSION=$(dpkg-query -W -f='${Version}' wazuh-agent 2>/dev/null)
fi
if [ -z "${CURRENT_AGENT_VERSION}" ] && command -v rpm > /dev/null 2>&1; then
    CURRENT_AGENT_VERSION=$(rpm -q --qf '%{VERSION}' wazuh-agent 2>/dev/null)
fi

CURRENT_AGENT_MAJOR="${CURRENT_AGENT_VERSION%%.*}"
IS_LEGACY_AGENT=0
case "${CURRENT_AGENT_MAJOR}" in
    ''|*[!0-9]*) ;; # unknown or unparsable (e.g. macOS, no package manager match) -- never assume legacy from a guess
    *) [ "${CURRENT_AGENT_MAJOR}" -lt 5 ] && IS_LEGACY_AGENT=1 ;;
esac

# A CA that validates on its own may still not be this manager's (rotated since it was delivered,
# or the address is not in the certificate). Installed, it would take the agent off the air under
# 'full'; dropped, whoever answered on the unauthenticated TLS port could leave the agent unverified.
# So the upgrade aborts and keeps the CA. When the check cannot run, the CA is installed as before.
# Only where the agent will verify against the anchor: not with its own <certificate_authorities>,
# not under 'none', and not under 'certificate', where it does not check the hostname and curl
# cannot be told not to.
if [ "${CA_VALIDATED}" = "1" ] && [ "${WAZUH_UPGRADE_TEST_SKIP_MANAGER_CHECK}" != "1" ] && [ -z "${SSL_CA}" ] \
        && [ "${SSL_VERIFICATION_MODE}" != "certificate" ] && [ "${SSL_VERIFICATION_MODE}" != "none" ]; then
    # A pre-5.0 agent has no wazuh-agent-auth to install the anchor with. A 5.x one is never sent a
    # CA, so a copy it holds was left by an earlier upgrade.
    CA_PROBE_ADVICE="Fix the manager certificate and retry the upgrade"
    if [ "${IS_LEGACY_AGENT}" != "1" ]; then
        CA_PROBE_ADVICE="If this agent already runs 5.x, that copy was left by an earlier upgrade (the manager only sends its CA to pre-5.0 agents): install the anchor with ./bin/wazuh-agent-auth --token-file <file> --certs-only, which also removes the copy, and retry. Otherwise, fix the manager certificate and retry the upgrade"
    fi
    probe_server_with_ca "${SERVER_ADDRESS}" "${SERVER_PORT}" "${SERVER_ENDPOINT}" "${CA_SNAPSHOT}"
    case $? in
        0)
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Delivered CA verifies the manager's certificate at ${SERVER_ADDRESS}:${SERVER_PORT}." >> ./logs/upgrade.log
            ;;
        1)
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. Delivered CA at ${INCOMING_CA_FILE} does not verify the manager's certificate at ${SERVER_ADDRESS}:${SERVER_PORT}: the manager's CA was rotated, that address is not in its certificate, or something else answered on that port. The CA is kept and the agent keeps running its current version. ${CA_PROBE_ADVICE}; interrupting upgrade." >> ./logs/upgrade.log
            rm -f "${CA_SNAPSHOT}"
            abort_upgrade "2"
            ;;
        *)
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Could not check the delivered CA against the manager at ${SERVER_ADDRESS}:${SERVER_PORT} (curl missing, without TLS 1.3 support, or no answer); installing it on its own validation." >> ./logs/upgrade.log
            ;;
    esac
fi

# One already on disk and one validated this run but not yet written reach the same
# post-upgrade state, so the checks below ask this instead of testing the file.
ANCHOR_AVAILABLE=0
if { [ -f "${DEFAULT_CA_FILE}" ] && [ -r "${DEFAULT_CA_FILE}" ]; } || [ "${CA_VALIDATED}" = "1" ]; then
    ANCHOR_AVAILABLE=1
fi

if [ "${ANCHOR_AVAILABLE}" = "1" ]; then
    echo "$(date +"%Y/%m/%d %H:%M:%S") - A trust anchor will be in place at ${DEFAULT_CA_FILE} for the upgraded agent. It verifies with 'full' against that file when <ssl> names no <verification_mode>, and uses it as the default <certificate_authorities>. An explicit <verification_mode> is honoured unchanged." >> ./logs/upgrade.log
else
    # No anchor at all, neither delivered this run nor left over from a previous one. Said
    # plainly, with the way to install one: an unset <ssl> runs unverified without it.
    NO_ANCHOR_ADVICE="${CA_TOOL_HINT}"
    if [ -z "${NO_ANCHOR_ADVICE}" ]; then
        NO_ANCHOR_ADVICE="To enable verification, mint a token on the master (${CA_TOKEN_CMD} --no-credential), then stop the agent, run ./bin/wazuh-agent-auth --token-file <file> --certs-only and start the agent."
    fi
    NO_ANCHOR_OUTCOME="the upgraded agent will run unverified unless <ssl><verification_mode> and <certificate_authorities> are configured explicitly"
    if [ -f "${ANCHOR_MARKER_FILE}" ] && [ -z "${SSL_VERIFICATION_MODE}" ]; then
        NO_ANCHOR_OUTCOME="${ANCHOR_MARKER_FILE} shows this agent held one, so with no <ssl><verification_mode> the upgraded agent refuses to start instead of running unverified"
    fi
    echo "$(date +"%Y/%m/%d %H:%M:%S") - No trust anchor is present at ${DEFAULT_CA_FILE}; ${NO_ANCHOR_OUTCOME}. ${NO_ANCHOR_ADVICE}" >> ./logs/upgrade.log
fi

# The recovery is spelled out once, on the line above; the gate's lines below point back to it.
CA_HINT_REF="See the 'No trust anchor' line above for how to install the anchor."

# An unset <verification_mode> with no <certificate_authorities> resolves the way the agent
# resolves it (w_agent_resolve_ssl_posture() in config.c): 'full' against the anchor, 'none'
# without one. In that 'none' the agent refuses to start when the marker says it held an anchor.
if [ -z "${SSL_VERIFICATION_MODE}" ]; then
    if [ "${ANCHOR_AVAILABLE}" = "1" ]; then
        SSL_VERIFICATION_MODE="full"
    elif [ -f "${ANCHOR_MARKER_FILE}" ]; then
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. <ssl><verification_mode> is unset and no trust anchor is present at ${DEFAULT_CA_FILE}, but ${ANCHOR_MARKER_FILE} shows this agent held one: the upgraded agent refuses to start this way, so as not to fall back to 'none' silently. Reinstall the anchor and retry, or set <ssl><verification_mode> explicitly. ${CA_HINT_REF} Interrupting upgrade." >> ./logs/upgrade.log
        abort_upgrade "2"
    else
        SSL_VERIFICATION_MODE="none"
        echo "$(date +"%Y/%m/%d %H:%M:%S") - <ssl><verification_mode> is unset and no trust anchor is present, so the upgraded agent resolves to 'none' and runs unverified; proceeding. ${CA_HINT_REF}" >> ./logs/upgrade.log
    fi
fi

case "${SSL_VERIFICATION_MODE}" in
    full|certificate)
        # A configured <certificate_authorities> must be usable on its own terms: the agent
        # refuses to start on a path it cannot read, and the anchor does not substitute for one
        # the operator named. With no path configured the anchor is the CA.
        if [ -n "${SSL_CA}" ]; then
            if [ ! -f "${SSL_CA}" ] || [ ! -r "${SSL_CA}" ]; then
                echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. <ssl><verification_mode> is '${SSL_VERIFICATION_MODE}' but <certificate_authorities> ('${SSL_CA}') is missing or unreadable, interrupting upgrade." >> ./logs/upgrade.log
                abort_upgrade "2"
            fi
        elif [ "${ANCHOR_AVAILABLE}" != "1" ]; then
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. <ssl><verification_mode> is '${SSL_VERIFICATION_MODE}' but no <certificate_authorities> is configured and no trust anchor is present at ${DEFAULT_CA_FILE}. ${CA_HINT_REF} Interrupting upgrade." >> ./logs/upgrade.log
            abort_upgrade "2"
        fi
        ;;
    system)
        # verification_mode=system with a certificate_authorities also set is rejected
        # outright at runtime (validateTls() in moduleConfig.cpp) regardless of
        # whether the manager's certificate happens to verify against the OS store --
        # catch the config error itself here rather than let a live probe that
        # happens to pass mask a daemon that will refuse to start.
        if [ -n "${SSL_CA}" ]; then
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. <ssl><verification_mode> is 'system' but <certificate_authorities> ('${SSL_CA}') is also set; 'system' trusts the OS store, not a configured CA, and the agent refuses to start with both set. Remove <certificate_authorities>, or switch to <verification_mode>certificate</verification_mode>, interrupting upgrade." >> ./logs/upgrade.log
            abort_upgrade "2"
        fi

        # Only an explicit 'system' gets here. probe_server() above skips verification, so ask
        # whether the OS trust store verifies this manager's certificate.
        if [ "${WAZUH_UPGRADE_TEST_SKIP_MANAGER_CHECK}" = "1" ]; then
            echo "$(date +"%Y/%m/%d %H:%M:%S") - System CA trust check skipped (test mode)." >> ./logs/upgrade.log
        else
            probe_system_store "${SERVER_ADDRESS}" "${SERVER_PORT}" "${SERVER_ENDPOINT}"
            SYSTEM_STORE_RC=$?
            SYSTEM_STORE_STATE="does not verify the manager's certificate at ${SERVER_ADDRESS}:${SERVER_PORT}"
            [ ${SYSTEM_STORE_RC} -eq 2 ] && SYSTEM_STORE_STATE="could not be checked against the manager's certificate at ${SERVER_ADDRESS}:${SERVER_PORT}"
            if [ ${SYSTEM_STORE_RC} -eq 0 ]; then
                echo "$(date +"%Y/%m/%d %H:%M:%S") - The system trust store already verifies the manager's certificate; proceeding under verify_mode=system." >> ./logs/upgrade.log
            elif [ "${ANCHOR_AVAILABLE}" = "1" ]; then
                # Under 'system' the agent falls back to the anchor when the OS trust store fails.
                echo "$(date +"%Y/%m/%d %H:%M:%S") - <ssl><verification_mode> is explicitly 'system' and the system trust store ${SYSTEM_STORE_STATE}, but a trust anchor is present at ${DEFAULT_CA_FILE} -- the upgraded agent falls back to it when the OS trust store fails, so proceeding." >> ./logs/upgrade.log
            elif [ ${SYSTEM_STORE_RC} -eq 2 ]; then
                # A WPK only reaches a connected agent, which under an explicit 'system' already
                # verifies the manager against that store, as long as it runs the <ssl> the
                # upgraded agent will read from ossec.conf.
                agentd_runs_current_ssl
                case $? in
                    0) AGENTD_SSL_STATE="" ;;
                    1) AGENTD_SSL_STATE="ossec.conf changed after the running wazuh-agentd started, so the upgraded agent may not verify the manager as the running one does" ;;
                    2) AGENTD_SSL_STATE="no running wazuh-agentd was found to show that this <ssl> already connects" ;;
                    *) AGENTD_SSL_STATE="the installer could not tell whether ossec.conf changed after the running wazuh-agentd started" ;;
                esac
                if [ -z "${AGENTD_SSL_STATE}" ]; then
                    echo "$(date +"%Y/%m/%d %H:%M:%S") - <ssl><verification_mode> is explicitly 'system' and the system trust store ${SYSTEM_STORE_STATE} from this host, and no trust anchor is present at ${DEFAULT_CA_FILE}. The running agent started after ossec.conf last changed, and the upgrade changes neither <ssl> nor the OS trust store, so the upgraded agent verifies the manager as the running agent does; proceeding." >> ./logs/upgrade.log
                else
                    echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. <ssl><verification_mode> is explicitly 'system' and the system trust store ${SYSTEM_STORE_STATE} from this host, no trust anchor is present at ${DEFAULT_CA_FILE}, and ${AGENTD_SSL_STATE}. Restart the agent so it reads ossec.conf, check that it connects, and retry the upgrade, or install the anchor. ${CA_HINT_REF} Interrupting upgrade." >> ./logs/upgrade.log
                    abort_upgrade "2"
                fi
            else
                echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. <ssl><verification_mode> is explicitly 'system' but the system trust store ${SYSTEM_STORE_STATE}, and no trust anchor is present at ${DEFAULT_CA_FILE} to fall back to. Import the manager's CA into the OS trust store or install the anchor and retry, or switch to <verification_mode>certificate</verification_mode> with a <certificate_authorities> path. ${CA_HINT_REF} Interrupting upgrade." >> ./logs/upgrade.log
                abort_upgrade "2"
            fi
        fi
        ;;
    none)
        # Nothing for this gate to check: 'none' needs no CA and reaches no trust store, and
        # the upgraded binary honours it whether or not an anchor is on disk.
        ;;
    *)
        # Neither ReadConfig() nor this gate's own default-resolution above can produce
        # anything but full/certificate/system/none, so getting here means ossec.conf
        # carries something else (a typo, wrong case, hand-edited garbage). Read_Agent_SSL()
        # rejects that value case-sensitively too, so letting the upgrade proceed would just
        # trade this loud failure for the new binary refusing to start after the old one is
        # already gone.
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. <ssl><verification_mode> is '${SSL_VERIFICATION_MODE}', which is not a value this agent recognizes (full, certificate, system, or none); interrupting upgrade." >> ./logs/upgrade.log
        abort_upgrade "2"
        ;;
esac

# in_dir DIR COMMAND...: runs COMMAND in a subshell whose working directory is DIR (relative to
# the installation), only when no link leads there. A name COMMAND resolves relative to it then
# stays in that directory, whatever happens to DIR's path afterwards.
REAL_HOME="$(pwd -P)"
in_dir() {
    (cd -P -- "$1" 2>/dev/null && [ "$(pwd -P)" = "${REAL_HOME}/${1#./}" ] && shift && "$@")
}

# Fails unless the working directory belongs to this script's user. Write access for anyone else
# is then removed, unless the sticky bit already keeps them to their own entries (the agent keeps
# etc/certs 01770 so it can replace the anchor at runtime): a file created here afterwards cannot be
# renamed, replaced or linked over by anybody else.
ensure_cwd_is_ours() {
    [ -n "$(find . -maxdepth 0 -user "$(id -u)" 2>/dev/null)" ] || return 1
    if [ -n "$(find . -maxdepth 0 \( -perm -0002 -o \( -perm -0020 ! -perm -1000 \) \) 2>/dev/null)" ]; then
        chmod go-w . || return 1
    fi
}

# The agent reads its anchor as the wazuh group, so the working directory is handed to that group
# and made readable by it. Its other bits, the sticky one included, are left as they are.
let_agent_group_read_cwd() {
    chgrp wazuh . 2>/dev/null
    chmod g+rx . 2>/dev/null
}

# rename_over SOURCE TARGET: renames SOURCE to TARGET. A link at TARGET is replaced, even one to a
# directory, which plain mv -f would move SOURCE into instead; a directory at TARGET makes it fail.
# BSD mv has no -T, and its -h still moves SOURCE into a real directory, so macOS checks for one
# first: one created in between still receives SOURCE.
rename_over() {
    if [ "${OS}" = "Darwin" ]; then
        { [ ! -d "$2" ] || [ -L "$2" ]; } && mv -fh "$1" "$2"
    else
        mv -fT "$1" "$2"
    fi
}

# install_ca_anchor SNAPSHOT: installs SNAPSHOT as root-ca.pem in the working directory. Written to a
# temporary file renamed over the target, so a reader never sees half an anchor and a link planted
# at the name is replaced rather than written through. root:wazuh 640, like wpk_root.pem.
install_ca_anchor() {
    ensure_cwd_is_ours || return 1
    let_agent_group_read_cwd
    CA_TMP=$(mktemp ./.root-ca.pem.XXXXXX 2>/dev/null) || return 1
    chown root:wazuh "${CA_TMP}" 2>/dev/null
    if chmod 640 "${CA_TMP}" && cat "$1" > "${CA_TMP}" && rename_over "${CA_TMP}" root-ca.pem; then
        return 0
    fi
    rm -f "${CA_TMP}"
    return 1
}

# Installed only past the last gate that can abort: with <verification_mode> unset the
# anchor's mere presence flips the agent to 'full' on its next restart, so writing it
# earlier left an aborted upgrade with a changed trust posture on the old version.
if [ "${CA_VALIDATED}" = "1" ]; then
    # An operator can point <certificate_authorities> at this exact default path
    # themselves (rather than relying on manager delivery) -- comparing resolved
    # paths where possible, since the config value and DEFAULT_CA_FILE are rarely
    # written the same way (absolute vs. relative) even when they name the same
    # file. Overwriting still proceeds either way (the manager is authoritative
    # for its own CA), but a collision with an operator's own explicit pin is a
    # more consequential event than routine anchor rotation and deserves its own,
    # louder log line rather than reading identically to one.
    OPERATOR_CA_PATH=$(xml_value agent ssl certificate_authorities)
    CA_PINNED_HERE=0
    if [ -n "${OPERATOR_CA_PATH}" ]; then
        if command -v readlink > /dev/null 2>&1 \
            && [ -n "$(readlink -f "${OPERATOR_CA_PATH}" 2>/dev/null)" ] \
            && [ "$(readlink -f "${OPERATOR_CA_PATH}" 2>/dev/null)" = "$(readlink -f "${DEFAULT_CA_FILE}" 2>/dev/null)" ]; then
            CA_PINNED_HERE=1
        elif [ "${OPERATOR_CA_PATH}" = "${DEFAULT_CA_FILE}" ]; then
            CA_PINNED_HERE=1
        fi
    fi

    # Replacing an already-present anchor is a bigger event than a first install --
    # the manager is authoritative for its own CA, so this always proceeds, but the
    # operator should be able to grep for the distinction rather than see the same
    # "Installed" line either way.
    if [ "${CA_PINNED_HERE}" = "1" ]; then
        CA_INSTALL_VERB="Overwrote the operator-pinned (<certificate_authorities>${OPERATOR_CA_PATH}</certificate_authorities>)"
    elif [ -f "${DEFAULT_CA_FILE}" ]; then
        CA_INSTALL_VERB="Replaced the existing"
    else
        CA_INSTALL_VERB="Installed the delivered"
    fi

    # etc/ is writable by the wazuh group, which can turn etc/certs into a link, or into a
    # directory of its own, and chown, chmod and cp would follow either as root. So etc/certs is
    # only created when nothing is there (mkdir -m sets the mode as it creates it, and chown -h
    # never follows a link), an existing one keeps its mode, and the anchor is written from
    # inside the directory (see in_dir()).
    DEFAULT_CA_DIR="$(dirname "${DEFAULT_CA_FILE}")"
    if [ ! -e "${DEFAULT_CA_DIR}" ] && [ ! -L "${DEFAULT_CA_DIR}" ]; then
        mkdir -m 750 "${DEFAULT_CA_DIR}" 2>/dev/null && chown -h root:wazuh "${DEFAULT_CA_DIR}" 2>/dev/null
    fi

    if ! in_dir "${DEFAULT_CA_DIR}" ensure_cwd_is_ours; then
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Not installing the delivered CA at ${DEFAULT_CA_FILE}: ${DEFAULT_CA_DIR} is missing, is a link, or belongs to another user; leaving any existing anchor untouched and continuing the upgrade." >> ./logs/upgrade.log
    elif in_dir "${DEFAULT_CA_DIR}" install_ca_anchor "${CA_SNAPSHOT}"; then
        # Only a real bundle says how many certificates it carried: a one-certificate
        # delivery is what the manager sends and what every install has logged until
        # now, so that line stays exactly as it was and stays greppable.
        CA_COUNT_SUFFIX=""
        if [ "${CA_CERT_COUNT:-1}" -gt 1 ]; then
            CA_COUNT_SUFFIX=" (${CA_CERT_COUNT} certificates)"
        fi

        # A present, readable anchor here is picked up automatically at agent startup
        # and resolves an unset <verification_mode> to 'full' against it -- so this
        # alone is sufficient to activate verification; no <ssl> edit is needed.
        echo "$(date +"%Y/%m/%d %H:%M:%S") - ${CA_INSTALL_VERB} CA at ${DEFAULT_CA_FILE}${CA_COUNT_SUFFIX}. ossec.conf is not modified, but this alone is sufficient to activate certificate verification: the agent resolves an unset <verification_mode> to 'full' against a present, readable anchor at this path." >> ./logs/upgrade.log
    else
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Could not install the delivered CA at ${DEFAULT_CA_FILE} (write failure); leaving any existing anchor untouched and continuing the upgrade." >> ./logs/upgrade.log
    fi

    rm -f "${CA_SNAPSHOT}"
    rm -f "${INCOMING_CA_FILE}"
fi

# Prints "<pid> <start time>" for the running wazuh-agentd, or nothing when none runs. Compared
# before and after the install, it tells a daemon the package's hooks really restarted from the
# pre-upgrade one still running: being up afterwards proves nothing when the install did not touch
# it. The start time guards against the new daemon reusing the old pid.
agentd_identity() {
    pid_file=$(running_agentd_pid_file)
    [ -n "${pid_file}" ] || return 0
    pid="${pid_file##*/wazuh-agentd-}"
    pid="${pid%.pid}"
    echo "${pid} $(ps -p "${pid}" -o lstart= 2>/dev/null)"
}

AGENTD_BEFORE_INSTALL=$(agentd_identity)

# Whether the package manager's own install hooks can be trusted to have already
# stopped and restarted the daemon (deb's preinst/postinst, rpm's %pre/%post -- both
# confirmed in this repo to use a wazuh.restart marker + an explicit stop-then-restart).
# Left 0 for apk and the install.sh fallback: install.sh's own stop helper never
# restarts, so wazuh-control status already reports "not running" there regardless, but
# no equivalent packaging/install hooks for apk exist anywhere in this codebase to
# confirm the same restart behavior -- treat it the same as the fallback rather than
# assume an unconfirmed package format behaves like deb/rpm.
PACKAGE_MANAGER_HANDLES_RESTART=0

if [[ "$OS" == "Darwin" ]]; then
    installer -pkg ./var/upgrade/wazuh-agent* -target / >> ./logs/upgrade.log 2>&1
elif [[ "$OS" == "Linux" ]]; then
    if pkg_exists ./var/upgrade/*.rpm; then
        if ! command -v rpm >/dev/null 2>&1; then
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. RPM package found but rpm command not found." >> ./logs/upgrade.log
            abort_upgrade "2"
        elif ! rpm -q wazuh-agent >/dev/null 2>&1; then
            # An agent not installed from the RPM is not replaced by one. This is the guard the
            # freshen (-F) install used to give, which installed nothing and still exited 0.
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. RPM package found but the wazuh-agent RPM is not installed." >> ./logs/upgrade.log
            abort_upgrade "2"
        else
            # Set before, not after, the actual install command: RESULT=$? below reads
            # the exit status of the LAST command in whichever branch ran, and a plain
            # assignment always returns 0 -- placing this after rpm -Uvh would make
            # RESULT always read as success regardless of whether the package install
            # itself actually failed.
            PACKAGE_MANAGER_HANDLES_RESTART=1
            # The manager decides which versions are delivered: a forced upgrade can deliver the
            # installed version or an older one. --replacepkgs reinstalls the same version and
            # --oldpackage installs an older one, as dpkg -i does. rpm -U alone refuses both, and a
            # freshen (-F), even with these flags, installs neither and exits 0. Not --force, which also
            # implies --replacefiles and would let the package overwrite files of other packages.
            rpm -Uvh --replacepkgs --oldpackage ./var/upgrade/wazuh-agent* >> ./logs/upgrade.log 2>&1
        fi
    elif pkg_exists ./var/upgrade/*.deb; then
        if command -v dpkg >/dev/null 2>&1; then
            # Same ordering reason as the rpm branch above.
            PACKAGE_MANAGER_HANDLES_RESTART=1
            dpkg -i --force-confdef ./var/upgrade/wazuh-agent* >> ./logs/upgrade.log 2>&1
        else
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. DEB package found but dpkg command not found." >> ./logs/upgrade.log
            abort_upgrade "2"
        fi
    elif pkg_exists ./var/upgrade/*.apk; then
        if command -v apk >/dev/null 2>&1; then
            apk add --allow-untrusted --force ./var/upgrade/wazuh-agent* >> ./logs/upgrade.log 2>&1
        else
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. APK package found but apk command not found." >> ./logs/upgrade.log
            abort_upgrade "2"
        fi
    else
        if [ -e ./var/upgrade/install.sh ]; then
            chmod +x ./var/upgrade/install.sh
            ./var/upgrade/install.sh >> ./logs/upgrade.log 2>&1
        else
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. No package or sources found." >> ./logs/upgrade.log
            abort_upgrade "2"
        fi
    fi
else
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed. Unsupported OS." >> ./logs/upgrade.log
    abort_upgrade "2"
fi


# Check installation result
RESULT=$?
echo "$(date +"%Y/%m/%d %H:%M:%S") - Installation result = ${RESULT}" >> ./logs/upgrade.log

# Restart Agent
echo "$(date +"%Y/%m/%d %H:%M:%S") - Checking for Wazuh Agent control script." >> ./logs/upgrade.log

if [ -f "./bin/wazuh-control" ]; then
    AGENTD_AFTER_INSTALL=$(agentd_identity)
    if [ -n "${AGENTD_BEFORE_INSTALL}" ] && [ "${AGENTD_AFTER_INSTALL}" = "${AGENTD_BEFORE_INSTALL}" ]; then
        # Running is not restarted: the install left the pre-upgrade daemon in place (a package
        # that installed nothing, or hooks that did not stop it), so it still runs the old
        # binaries and the upgrade result is only read at its next start.
        echo "$(date +"%Y/%m/%d %H:%M:%S") - The pre-upgrade wazuh-agentd (pid ${AGENTD_BEFORE_INSTALL%% *}) is still running after the install." >> ./logs/upgrade.log
    fi
    if [[ "$OS" == "Darwin" ]]; then
        if [ -n "${AGENTD_AFTER_INSTALL}" ] && [ "${AGENTD_AFTER_INSTALL}" != "${AGENTD_BEFORE_INSTALL}" ] \
            && ./bin/wazuh-control status 2>/dev/null | grep -q "wazuh-agentd is running"; then
            # packages/macos/package_files/postinstall.sh (embedded in the .pkg) already
            # restarted the agent via 'launchctl bootstrap' when it found the WAZUH_RESTART
            # marker preinstall.sh drops for a running agent. Bootstrapping the same label
            # into the system domain again here fails ("Bootstrap failed: 5: Input/output
            # error") because it's already loaded, and races this script's own
            # wait-for-connection loop below against a daemon it never actually restarted.
            #
            # Checked via wazuh-agentd's own liveness (matching the deb/rpm branch below),
            # not 'launchctl print system/com.wazuh.agent': the generated LaunchDaemon has no
            # KeepAlive, and its Wazuh-launcher wrapper swallows a failed 'wazuh-control start'
            # without exiting (falls straight into its request-polling loop regardless) -- so
            # the launchd job can read as loaded/running even when wazuh-agentd itself never
            # came up, which would wrongly skip the restart below.
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Wazuh Agent is already running (restarted by the package installer); skipping redundant restart." >> ./logs/upgrade.log
        else
            echo "$(date +"%Y/%m/%d %H:%M:%S") - Restarting Wazuh Agent." >> ./logs/upgrade.log
            # The package's postinstall.sh may have loaded the job with wazuh-agentd not up yet. A
            # loaded job can't be bootstrapped again: it fails with "5: Input/output error".
            # kickstart starts it if it isn't running and leaves a running one alone.
            if launchctl print system/com.wazuh.agent > /dev/null 2>&1; then
                launchctl kickstart system/com.wazuh.agent >> ./logs/upgrade.log 2>&1
            else
                launchctl bootstrap system /Library/LaunchDaemons/com.wazuh.agent.plist >> ./logs/upgrade.log 2>&1
            fi
            # Saved first: the $(date) in the message would reset it.
            LAUNCHCTL_RESULT=$?
            echo "$(date +"%Y/%m/%d %H:%M:%S") - launchctl returned ${LAUNCHCTL_RESULT}." >> ./logs/upgrade.log
        fi
    elif [ "${PACKAGE_MANAGER_HANDLES_RESTART}" = "1" ] && [ -n "${AGENTD_AFTER_INSTALL}" ] \
        && [ "${AGENTD_AFTER_INSTALL}" != "${AGENTD_BEFORE_INSTALL}" ] \
        && ./bin/wazuh-control status 2>/dev/null | grep -q "wazuh-agentd is running"; then
        # deb's postinst / rpm's %post already stopped the pre-upgrade agent (preinst/%pre)
        # and restarted it after install -- via systemctl when the host runs systemd -- when
        # it finds the wazuh.restart marker those scripts drop. A second restart here would
        # only bring the agent down again right after it came up, and this script's own
        # wait-for-connection loop below would race it. If wazuh-agentd is already up, trust
        # that restart instead.
        #
        # Gated on PACKAGE_MANAGER_HANDLES_RESTART (deb/rpm only): without it, a leftover
        # pre-upgrade wazuh-agentd process from an install method that does NOT restart on
        # its own (apk has no confirmed install hooks in this codebase; see where that flag
        # is set) would be misread as "already restarted," silently skipping the restart and
        # leaving the OLD binary running despite a logged success.
        #
        # And only when wazuh-agentd is not the process that ran before the install (another pid,
        # or the same pid started at another time): a package that installed nothing leaves the
        # old daemon running, which is not a restart.
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Wazuh Agent is already running (restarted by the package installer); skipping redundant restart." >> ./logs/upgrade.log
    else
        echo "$(date +"%Y/%m/%d %H:%M:%S") - Restarting Wazuh Agent." >> ./logs/upgrade.log
        ./bin/wazuh-control restart >> ./logs/upgrade.log 2>&1
    fi
else
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed: wazuh-control not found." >> ./logs/upgrade.log
    abort_upgrade "2"
fi

sleep 1

# wazuh-agentd writes its state file after dropping privileges, into var/run, which the wazuh
# group can write. Sourced as root, it would run whatever that group put there, so only the
# status value is read from it. Prints nothing when the file holds no status.
read_agent_status() {
    sed -n "s/^status='\([a-z]*\)'\$/\1/p" ./var/run/wazuh-agentd.state 2>/dev/null | tail -n 1
}

# Wait connection
status="pending"
COUNTER=30
while [ "$status" != "connected" -a $COUNTER -gt 0 ]; do
    AGENT_STATUS=$(read_agent_status)
    if [ -n "${AGENT_STATUS}" ]; then
        status="${AGENT_STATUS}"
    fi
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Waiting connection... Remaining attempts: ${COUNTER}." >> ./logs/upgrade.log
    sleep 1
    COUNTER=$[COUNTER - 1]
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Status = "${status}". " >> ./logs/upgrade.log
done

# Check connection and update upgrade log
if [ "$status" = "connected" -a $RESULT -eq 0 ]; then
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Connected to manager." >> ./logs/upgrade.log
    echo -ne "0" > ./var/upgrade/upgrade_result
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade finished successfully." >> ./logs/upgrade.log
else
    echo "$(date +"%Y/%m/%d %H:%M:%S") - Upgrade failed..." >> ./logs/upgrade.log
    # Only write generic failure code if no specific result was already set by the installer
    if [ ! -s ./var/upgrade/upgrade_result ]; then
        echo -ne "2" > ./var/upgrade/upgrade_result
    fi
fi

rm -f $LOCK

exit 0
