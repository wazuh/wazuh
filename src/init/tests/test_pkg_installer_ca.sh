#!/bin/bash

# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

# Drives pkg_installer.sh's handling of a manager-delivered CA against a throwaway install
# directory. curl and rpm are stubs, so no manager or network is needed: each case chooses what
# the probe of the manager answers. No package is staged, so every run stops after the gates,
# which is past every decision about the CA.
#
#   ./test_pkg_installer_ca.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${SCRIPT_DIR}/../pkg_installer.sh"

failures=0
checks=0

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

LEGACY_CONF='<ossec_config>
  <client>
    <server>
      <address>127.0.0.1</address>
    </server>
  </client>
</ossec_config>
'

CERTIFICATE_CONF='<ossec_config>
  <client>
    <server>
      <address>127.0.0.1</address>
    </server>
  </client>
  <agent>
    <ssl>
      <verification_mode>certificate</verification_mode>
    </ssl>
  </agent>
</ossec_config>
'

# An <ssl> block over the legacy <client> one, as a 5.x agent's ossec.conf may carry.
ssl_conf() {

    printf '<ossec_config>\n  <client>\n    <server>\n      <address>127.0.0.1</address>\n    </server>\n  </client>\n  <agent>\n    <ssl>\n%s\n    </ssl>\n  </agent>\n</ossec_config>\n' "$1"

}

# A self-signed CA:TRUE certificate, which is the only shape the manager delivers.
make_ca() {

    printf '[req]\ndistinguished_name=dn\n[dn]\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\n' > "${WORK}/ca.cnf"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "${WORK}/ca.key" -out "${WORK}/ca.pem" \
        -days 30 -subj "/CN=test-ca" -config "${WORK}/ca.cnf" -extensions v3_ca > /dev/null 2>&1

}

# A PATH holding the system's tools, with openssl left out when ${1} is "no", and stubs for:
#   rpm   answers the installed agent version (${2})
#   curl  answers --cacert with STUB_CACERT_RC, the first -k call (the connectivity check) with 0
#         and any later -k call with STUB_RETRY_RC, and the system-store check with 60
make_path() {

    local with_openssl="$1" agent_version="$2" bin="$3"

    mkdir -p "${bin}"
    for tool in /usr/bin/* /bin/* /usr/sbin/* /sbin/*; do
        [ -x "${tool}" ] && [ ! -e "${bin}/$(basename "${tool}")" ] && ln -s "${tool}" "${bin}/" 2>/dev/null
    done
    rm -f "${bin}/curl" "${bin}/wget" "${bin}/rpm" "${bin}/dpkg-query"
    [ "${with_openssl}" = "no" ] && rm -f "${bin}/openssl"

    printf '#!/bin/sh\necho %s\n' "${agent_version}" > "${bin}/rpm"
    cat > "${bin}/curl" <<'EOF'
#!/bin/bash
for arg in "$@"; do
    case "${arg}" in
        --cacert) exit "${STUB_CACERT_RC:-0}" ;;
    esac
done
for arg in "$@"; do
    if [ "${arg}" = "-k" ]; then
        if [ -e "${STUB_STATE}/connectivity-done" ]; then
            exit "${STUB_RETRY_RC:-0}"
        fi
        touch "${STUB_STATE}/connectivity-done"
        exit 0
    fi
done
exit 60
EOF
    chmod +x "${bin}/rpm" "${bin}/curl"

}

# Runs the target against a fresh tree and leaves it at ${WORK}/<case>.
#   $1 case name   $2 ossec.conf   $3 with openssl (yes|no)   $4 installed version
#   $5 pre-existing anchor (yes|no)
# CASE_SETUP, when set, names a command run with the tree's path just before the target.
run_case() {

    local name="$1" conf="$2" with_openssl="$3" version="$4" anchor="$5"
    local dir="${WORK}/${name}"

    mkdir -p "${dir}/etc" "${dir}/logs" "${dir}/var/upgrade" "${dir}/var/incoming" "${dir}/state"
    printf '%s' "${conf}" > "${dir}/etc/ossec.conf"
    cp "${WORK}/ca.pem" "${dir}/var/incoming/root-ca.pem"
    if [ "${anchor}" = "yes" ]; then
        mkdir -p "${dir}/etc/certs"
        cp "${WORK}/ca.pem" "${dir}/etc/certs/root-ca.pem"
    fi
    make_path "${with_openssl}" "${version}" "${dir}/bin"
    if [ -n "${CASE_SETUP}" ]; then
        "${CASE_SETUP}" "${dir}"
    fi

    (cd "${dir}" && env -i PATH="${dir}/bin" HOME="${dir}" INSTALLDIR="${dir}" STUB_STATE="${dir}/state" \
        STUB_CACERT_RC="${STUB_CACERT_RC:-0}" STUB_RETRY_RC="${STUB_RETRY_RC:-0}" \
        bash "${TARGET}" > /dev/null 2>&1)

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

log_count() {

    grep -c -E -- "$2" "${WORK}/$1/logs/upgrade.log"

}

present() {

    [ -e "${WORK}/$1/$2" ] && echo yes || echo no

}

mode_of() {

    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"

}

# var/upgrade is where the snapshot used to go. Read-only here, so a CA that still validates and
# installs shows the snapshot is taken somewhere else.
read_only_upgrade_dir() {

    chmod 555 "$1/var/upgrade"

}

# etc/ is writable by the wazuh group, which can turn etc/certs into a link to any directory.
link_certs_elsewhere() {

    mkdir -m 700 "${WORK}/elsewhere"
    ln -s "${WORK}/elsewhere" "$1/etc/certs"

}

# In the agent's 01770 etc/certs, wazuh can remove the anchor it owns and leave a link to a
# directory under its name.
anchor_links_to_dir() {

    mkdir -m 1770 "$1/etc/certs"
    mkdir -m 700 "${WORK}/anchor_dir_link_target"
    ln -s "${WORK}/anchor_dir_link_target" "$1/etc/certs/root-ca.pem"

}

# Or a directory of its own.
anchor_is_a_dir() {

    mkdir -m 1770 "$1/etc/certs"
    mkdir -m 700 "$1/etc/certs/root-ca.pem"

}

# The agent keeps etc/certs 01770 so it can replace the anchor at runtime (#39321).
sticky_certs_dir() {

    mkdir -m 1770 "$1/etc/certs"

}

if ! command -v openssl > /dev/null 2>&1; then
    echo "openssl is required to build the test CA"
    exit 1
fi
make_ca

# A CA that verifies the manager is installed.
STUB_CACERT_RC=0 run_case verified "${LEGACY_CONF}" yes 4.14.7 no
check "a CA that verifies the manager is logged as such" "1" "$(log_count verified "Delivered CA verifies the manager")"
check "a CA that verifies the manager is installed" "yes" "$(present verified etc/certs/root-ca.pem)"
check "an installed CA is removed from var/incoming" "no" "$(present verified var/incoming/root-ca.pem)"

# A CA the manager's certificate does not chain to aborts the upgrade and is kept: the TLS port is
# unauthenticated, so dropping the CA would let whoever answered there leave the agent unverified.
STUB_CACERT_RC=60 run_case rejected "${LEGACY_CONF}" yes 4.14.7 no
check "a CA that does not verify the manager aborts the upgrade" "1" \
      "$(log_count rejected "Upgrade failed. Delivered CA at .* does not verify the manager")"
check "a rejected CA is not installed" "no" "$(present rejected etc/certs/root-ca.pem)"
check "a rejected CA is kept in var/incoming" "yes" "$(present rejected var/incoming/root-ca.pem)"
check "the upgrade result is 2" "2" "$(cat "${WORK}/rejected/var/upgrade/upgrade_result" 2>/dev/null)"
check "a legacy agent is not pointed at --certs-only" "0" "$(log_count rejected "does not verify the manager.*--certs-only")"

# A 5.x agent has wazuh-agent-auth, so the abort also offers --certs-only.
STUB_CACERT_RC=60 run_case rejected_5x "${LEGACY_CONF}" yes 5.0.0 no
check "a 5.x agent is pointed at --certs-only" "1" "$(log_count rejected_5x "does not verify the manager.*--certs-only")"
check "the 5.x rejected CA is kept too" "yes" "$(present rejected_5x var/incoming/root-ca.pem)"

check "a 5.x agent is told the copy was left by an earlier upgrade" "1" "$(log_count rejected_5x "that copy was left by an earlier upgrade")"

# Modes that never verify against the anchor do not run the probe, so a mismatch cannot block them.
STUB_CACERT_RC=60 run_case explicit_none "$(ssl_conf '      <verification_mode>none</verification_mode>')" yes 5.0.0 no
check "the probe is skipped under explicit none" "0" \
      "$(log_count explicit_none "Delivered CA verifies|Delivered CA at .* does not verify|Could not check the delivered CA")"
check "the CA is installed under explicit none, as before" "yes" "$(present explicit_none etc/certs/root-ca.pem)"

STUB_CACERT_RC=60 run_case own_ca "$(ssl_conf "      <verification_mode>full</verification_mode>
      <certificate_authorities>${WORK}/ca.pem</certificate_authorities>")" yes 5.0.0 no
check "the probe is skipped with the agent's own certificate_authorities" "0" \
      "$(log_count own_ca "Delivered CA verifies|Delivered CA at .* does not verify|Could not check the delivered CA")"

# 'system' falls back to the anchor, checking the hostname, so the probe applies there.
STUB_CACERT_RC=60 run_case explicit_system "$(ssl_conf '      <verification_mode>system</verification_mode>')" yes 5.0.0 no
check "the probe runs under explicit system and a mismatch aborts" "1" \
      "$(log_count explicit_system "Upgrade failed. Delivered CA at .* does not verify the manager")"

# The OS store never verifies here, so explicit 'system' proceeds only when the anchor is there to
# fall back to. Passing the gates shows as reaching the (unstaged) package.
STUB_CACERT_RC=0 run_case explicit_system_ok "$(ssl_conf '      <verification_mode>system</verification_mode>')" yes 5.0.0 no
check "explicit system proceeds on a delivered CA that verifies the manager" "1" \
      "$(log_count explicit_system_ok "explicitly 'system' .* but a trust anchor is present.* so proceeding")"
check "that CA is installed under explicit system" "yes" "$(present explicit_system_ok etc/certs/root-ca.pem)"
check "explicit system with that CA passes the gates" "1" \
      "$(log_count explicit_system_ok "No package or sources found")"

run_case explicit_system_anchor "$(ssl_conf '      <verification_mode>system</verification_mode>')" no 5.0.0 yes
check "explicit system proceeds on an existing anchor" "1" \
      "$(log_count explicit_system_anchor "explicitly 'system' .* but a trust anchor is present.* so proceeding")"
check "explicit system with an existing anchor passes the gates" "1" \
      "$(log_count explicit_system_anchor "No package or sources found")"

run_case explicit_system_no_anchor "$(ssl_conf '      <verification_mode>system</verification_mode>')" no 5.0.0 no
check "explicit system with no anchor aborts" "1" \
      "$(log_count explicit_system_no_anchor "Upgrade failed. <ssl><verification_mode> is explicitly 'system'")"
check "the upgrade result is 2 under explicit system with no anchor" "2" \
      "$(cat "${WORK}/explicit_system_no_anchor/var/upgrade/upgrade_result" 2>/dev/null)"
check "that abort offers installing the anchor" "1" \
      "$(log_count explicit_system_no_anchor "explicitly 'system'.*or install the anchor and retry")"
check "that abort points back to the hint when openssl is missing" "1" \
      "$(log_count explicit_system_no_anchor "explicitly 'system'.*See the 'No trust anchor' line above")"

# A handshake error is a rejection when the same handshake succeeds without verification.
STUB_CACERT_RC=35 STUB_RETRY_RC=0 run_case handshake_ca "${LEGACY_CONF}" yes 4.14.7 no
check "a handshake error that -k does not reproduce aborts the upgrade" "1" \
      "$(log_count handshake_ca "Upgrade failed. Delivered CA at .* does not verify the manager")"
check "that CA is not installed" "no" "$(present handshake_ca etc/certs/root-ca.pem)"
check "that CA is kept in var/incoming" "yes" "$(present handshake_ca var/incoming/root-ca.pem)"

# ...and "could not check" when it fails without verification too.
STUB_CACERT_RC=35 STUB_RETRY_RC=35 run_case handshake_any "${LEGACY_CONF}" yes 4.14.7 no
check "a handshake error that -k reproduces cannot tell" "1" "$(log_count handshake_any "Could not check the delivered CA")"
check "that CA is installed on its own validation" "yes" "$(present handshake_any etc/certs/root-ca.pem)"

# Under 'certificate' the agent does not check the hostname, so the probe does not run.
STUB_CACERT_RC=60 run_case certificate "${CERTIFICATE_CONF}" yes 4.14.7 no
check "the probe is skipped under certificate mode" "0" \
      "$(log_count certificate "Delivered CA verifies|Delivered CA at .* does not verify|Could not check the delivered CA")"
check "the CA is installed under certificate mode" "yes" "$(present certificate etc/certs/root-ca.pem)"

# Without openssl and without an anchor the CA is kept for (4126), and the hint is printed once.
run_case no_openssl "${LEGACY_CONF}" no 4.14.7 no
check "without openssl the CA is left in var/incoming" "yes" "$(present no_openssl var/incoming/root-ca.pem)"
check "the recovery hint is printed once" "1" "$(log_count no_openssl "wazuh-agent-auth --token-file <file> --certs-only")"
check "the hint's token command names the address, port and prefix the agent dials" "1" \
      "$(log_count no_openssl "create-enrollment-token --address 127.0.0.1 --port 1517 --prefix wazuh-manager --no-credential")"
check "the line that proceeds points back to the hint" "1" \
      "$(log_count no_openssl "resolves to 'none' .* proceeding. See the 'No trust anchor' line above")"

# Without openssl but with an anchor, the delivered copy is discarded.
run_case no_openssl_anchor "${LEGACY_CONF}" no 4.14.7 yes
check "with an anchor, the delivered copy is discarded" "1" "$(log_count no_openssl_anchor "so the delivered copy is discarded")"
check "the discarded copy is gone from var/incoming" "no" "$(present no_openssl_anchor var/incoming/root-ca.pem)"
check "the existing anchor is kept" "yes" "$(present no_openssl_anchor etc/certs/root-ca.pem)"

# A 5.x agent with no anchor proceeds unverified too, pointing back to the hint.
run_case no_openssl_5x "${LEGACY_CONF}" no 5.0.0 no
check "a 5.x agent with no anchor proceeds and points back to the hint" "1" \
      "$(log_count no_openssl_5x "resolves to 'none' .* proceeding. See the 'No trust anchor' line above")"
check "and passes the gates" "1" "$(log_count no_openssl_5x "No package or sources found")"

# With <verification_mode> unset the gate resolves as the agent does: 'full' with an anchor,
# 'none' without one, and an abort when the marker says the agent held an anchor (4125).
no_delivery() {
    rm -f "$1/var/incoming/root-ca.pem"
}
with_marker() {
    no_delivery "$1"
    mkdir -p "$1/etc/certs"
    : > "$1/etc/certs/.anchor-committed"
}
for version in 4.14.7 5.0.0; do
    CASE_SETUP=no_delivery run_case "unset_none_${version}" "${LEGACY_CONF}" yes "${version}" no
    check "${version}, unset, no anchor: proceeds under 'none'" "1" \
          "$(log_count "unset_none_${version}" "<ssl><verification_mode> is unset and no trust anchor is present, so the upgraded agent resolves to 'none'")"
    check "${version}, unset, no anchor: the hint names --certs-only" "1" \
          "$(log_count "unset_none_${version}" "No trust anchor is present.*wazuh-agent-auth --token-file <file> --certs-only")"
    check "${version}, unset, no anchor: the system trust store is not probed" "0" \
          "$(log_count "unset_none_${version}" "system trust store")"
    check "${version}, unset, no anchor: passes the gates" "1" \
          "$(log_count "unset_none_${version}" "No package or sources found")"
done

# An unprefixed <endpoint> needs an explicit '/' in the token, or the master writes its own prefix.
CASE_SETUP=no_delivery run_case unset_none_unprefixed \
    "$(printf '<ossec_config>\n  <agent>\n    <manager>\n      <endpoint>127.0.0.1/</endpoint>\n    </manager>\n  </agent>\n</ossec_config>\n')" \
    yes 5.0.0 no
check "unprefixed endpoint: the token command keeps it unprefixed" "1" \
      "$(log_count unset_none_unprefixed "create-enrollment-token --address 127.0.0.1 --port 1517 --prefix / --no-credential")"

CASE_SETUP=with_marker run_case unset_marker "${LEGACY_CONF}" yes 5.0.0 no
check "unset, marker but no anchor: aborts as the agent would refuse to start" "1" \
      "$(log_count unset_marker "Upgrade failed. <ssl><verification_mode> is unset and no trust anchor is present at ./etc/certs/root-ca.pem, but ./etc/certs/.anchor-committed shows this agent held one")"
check "the upgrade result is 2 with the marker but no anchor" "2" \
      "$(cat "${WORK}/unset_marker/var/upgrade/upgrade_result" 2>/dev/null)"
check "unset, marker but no anchor: the no-anchor line does not promise an unverified agent" "0" \
      "$(log_count unset_marker "will run unverified")"
check "unset, marker but no anchor: the no-anchor line says the agent would refuse to start" "1" \
      "$(log_count unset_marker "No trust anchor is present at ./etc/certs/root-ca.pem; ./etc/certs/.anchor-committed shows this agent held one, so with no <ssl><verification_mode> the upgraded agent refuses to start instead of running unverified")"

# A <certificate_authorities> makes the unset mode 'certificate', so the agent starts and the line
# says nothing about refusing.
with_marker_and_ca() {
    with_marker "$1"
    cp "${WORK}/ca.pem" "$1/etc/configured-ca.pem"
}
CASE_SETUP=with_marker_and_ca run_case unset_marker_ca \
    "$(ssl_conf '      <certificate_authorities>etc/configured-ca.pem</certificate_authorities>')" yes 5.0.0 no
check "unset with a CA, marker but no anchor: the no-anchor line does not say the agent refuses to start" "0" \
      "$(log_count unset_marker_ca "refuses to start")"
check "unset with a CA, marker but no anchor: the no-anchor line is the usual one" "1" \
      "$(log_count unset_marker_ca "No trust anchor is present at ./etc/certs/root-ca.pem; the upgraded agent will run unverified unless")"

CASE_SETUP=with_marker run_case unset_marker_anchor "${LEGACY_CONF}" yes 5.0.0 yes
check "unset, marker and anchor: no abort" "0" "$(log_count unset_marker_anchor "Upgrade failed. <ssl>")"
check "unset, anchor: the system trust store is not probed" "0" \
      "$(log_count unset_marker_anchor "system trust store")"
check "unset, anchor: passes the gates" "1" "$(log_count unset_marker_anchor "No package or sources found")"

# Explicit 'none' with the marker and no anchor is what the operator asked for.
CASE_SETUP=with_marker run_case none_marker "$(ssl_conf '      <verification_mode>none</verification_mode>')" yes 5.0.0 no
check "explicit none with the marker but no anchor: no abort" "0" "$(log_count none_marker "Upgrade failed. <ssl>")"
check "explicit none with the marker but no anchor: passes the gates" "1" "$(log_count none_marker "No package or sources found")"

# The snapshot is validated outside var/upgrade, which the wazuh group could write.
CASE_SETUP=read_only_upgrade_dir run_case snapshot "${LEGACY_CONF}" yes 4.14.7 no
chmod 755 "${WORK}/snapshot/var/upgrade"
check "the CA validates without writing to var/upgrade" "0" "$(log_count snapshot "could not be read")"
check "and it is installed" "yes" "$(present snapshot etc/certs/root-ca.pem)"

# A link at etc/certs is not followed: the directory it points to is neither written nor re-moded.
CASE_SETUP=link_certs_elsewhere run_case certs_link "${LEGACY_CONF}" yes 4.14.7 no
check "a CA is not installed through a linked etc/certs" "" "$(ls -A "${WORK}/elsewhere")"
check "the linked directory keeps its mode" "700" "$(mode_of "${WORK}/elsewhere")"
check "the refusal is logged" "1" "$(log_count certs_link "Not installing the delivered CA at ./etc/certs/root-ca.pem")"
check "the link is left in place" "yes" "$([ -L "${WORK}/certs_link/etc/certs" ] && echo yes || echo no)"

# A link to a directory at root-ca.pem is replaced by the anchor, not followed into it.
CASE_SETUP=anchor_links_to_dir run_case anchor_dir_link "${LEGACY_CONF}" yes 4.14.7 no
check "nothing is written into a directory root-ca.pem links to" "" "$(ls -A "${WORK}/anchor_dir_link_target")"
check "the link is replaced by the anchor" "regular" \
      "$([ -f "${WORK}/anchor_dir_link/etc/certs/root-ca.pem" ] && [ ! -L "${WORK}/anchor_dir_link/etc/certs/root-ca.pem" ] && echo regular)"
check "no temporary file is left beside it" "root-ca.pem" "$(ls -A "${WORK}/anchor_dir_link/etc/certs")"

# A directory at root-ca.pem is not installed into, and the failure is logged as one.
CASE_SETUP=anchor_is_a_dir run_case anchor_dir "${LEGACY_CONF}" yes 4.14.7 no
check "nothing is moved into a directory at root-ca.pem" "" "$(ls -A "${WORK}/anchor_dir/etc/certs/root-ca.pem")"
check "the failure is logged" "1" "$(log_count anchor_dir "Could not install the delivered CA at ./etc/certs/root-ca.pem")"
check "no temporary file is left in etc/certs" "root-ca.pem" "$(ls -A "${WORK}/anchor_dir/etc/certs")"

# An existing etc/certs keeps its mode; one created here gets 750, as before.
CASE_SETUP=sticky_certs_dir run_case certs_sticky "${LEGACY_CONF}" yes 4.14.7 no
check "an existing 01770 etc/certs keeps its mode" "1770" "$(mode_of "${WORK}/certs_sticky/etc/certs")"
check "and the CA is installed in it" "yes" "$(present certs_sticky etc/certs/root-ca.pem)"
check "a created etc/certs is 750" "750" "$(mode_of "${WORK}/verified/etc/certs")"
check "the installed CA is 640" "640" "$(mode_of "${WORK}/verified/etc/certs/root-ca.pem")"
check "no temporary file is left in etc/certs" "root-ca.pem" "$(ls -A "${WORK}/verified/etc/certs")"

echo
echo "${checks} checks, ${failures} failed"
[ "${failures}" -eq 0 ]
