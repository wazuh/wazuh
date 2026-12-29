#!/bin/sh
# Copyright (C) Wazuh Inc.
# Installation script for Wazuh
# Author: Daniel B. Cid <daniel.cid@gmail.com>

# Resolve script location and always run from its directory.
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$SCRIPT_DIR" || exit 1


# Select a portable "echo -n" variant for shells that do not support it.
ECHO="echo -n"
hs=$(echo -n "a")
if [ ! "X$hs" = "Xa" ]; then
    if [ -x /usr/ucb/echo ]; then
        ECHO="/usr/ucb/echo -n"
    elif [ -x /bin/echo ]; then
        ECHO="/bin/echo -n"
    else
        ECHO=echo
    fi
fi

# Initialize runtime flags.
SET_DEBUG=""

# Parse supported command-line arguments.
for i in "$@"; do
    if [ "X$i" = "Xdebug" ]; then
        SET_DEBUG="debug"
    elif [ "X$i" = "Xbinary-install" ]; then
        USER_BINARYINSTALL="yes"
    elif [ "X$i" = "Xhelp" ]; then
        echo "$0 debug"
        echo "$0 binary-install"
        exit 1;
    fi
done

setBuildCextra()
{
    config_os="./src/Config.OS"
    tmp_config_os="${config_os}.tmp.$$"

    if [ -f "$config_os" ]; then
        grep -v '^CEXTRA=' "$config_os" > "$tmp_config_os"
    else
        : > "$tmp_config_os"
    fi

    echo "CEXTRA=${CEXTRA}" >> "$tmp_config_os"
    mv "$tmp_config_os" "$config_os"
}

UPGRADE_PRESERVE_DIR=""

UPGRADE_PRESERVE_CP="cp -Rp"
# The configuration directory and data/ are writable by the service account, so a name the restore
# writes may by then be a link that account planted. A plain cp -R opens an existing destination and
# writes through such a link, as root, content that account chose before the upgrade. Where cp can do
# it (GNU coreutils, which every manager platform has), the restore therefore removes each destination
# before creating it, and keeps the owner and mode each file had before the upgrade (-a), as the DEB
# and RPM packages do: a file root re-created under its own name would otherwise pass for one root wrote.
UPGRADE_PRESERVE_RESTORE_CP="cp -R"
__cp_test_dir=$(mktemp -d 2>/dev/null)
if [ -n "${__cp_test_dir}" ] && [ -d "${__cp_test_dir}" ]; then
    : > "${__cp_test_dir}/src" 2>/dev/null
    if cp -a "${__cp_test_dir}/src" "${__cp_test_dir}/dst" 2>/dev/null; then
        UPGRADE_PRESERVE_CP="cp -a"
    fi
    if cp -a --remove-destination "${__cp_test_dir}/src" "${__cp_test_dir}/dst" 2>/dev/null; then
        UPGRADE_PRESERVE_RESTORE_CP="cp -a --remove-destination"
    fi
    rm -rf "${__cp_test_dir}"
fi
unset __cp_test_dir

# The configuration directory: fixed for the manager (CONF_DIR, see src/init/shared.sh), under the
# installation directory for the agent.
InstalledEtcDir()
{
    if [ "X${INSTYPE}" = "Xmanager" ]; then
        echo "${CONF_DIR}"
    else
        echo "${INSTALLDIR}/etc"
    fi
}

PrepareUpgradePreserve()
{
    UPGRADE_PRESERVE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/wazuh-${INSTYPE}-upgrade-preserve.XXXXXX" 2>/dev/null) || return 1
    [ -n "${UPGRADE_PRESERVE_DIR}" ] && [ -d "${UPGRADE_PRESERVE_DIR}" ] || return 1

    PRESERVE_ETC_DIR=$(InstalledEtcDir)
    if [ -d "${PRESERVE_ETC_DIR}" ]; then
        mkdir -p "${UPGRADE_PRESERVE_DIR}/etc" || return 1
        ${UPGRADE_PRESERVE_CP} "${PRESERVE_ETC_DIR}/." "${UPGRADE_PRESERVE_DIR}/etc/" || return 1
    fi

    if [ "X${INSTYPE}" = "Xmanager" ] && [ -d "${INSTALLDIR}/data" ]; then
        mkdir -p "${UPGRADE_PRESERVE_DIR}/data" || return 1

        for DATA_ENTRY in "${INSTALLDIR}/data/"* "${INSTALLDIR}/data/."[!.]* "${INSTALLDIR}/data/"..?*; do
            [ -e "${DATA_ENTRY}" ] || continue
            DATA_NAME=$(basename "${DATA_ENTRY}")
            [ "${DATA_NAME}" = "tzdb" ] && continue
            ${UPGRADE_PRESERVE_CP} "${DATA_ENTRY}" "${UPGRADE_PRESERVE_DIR}/data/" || return 1
        done
    fi
}

RestoreUpgradePreserve()
{
    [ -n "${UPGRADE_PRESERVE_DIR}" ] || return 0

    # Only the manager restores with the owners and modes the files had, as its packages do; an agent
    # keeps the ones its installer assigns.
    if [ "X${INSTYPE}" != "Xmanager" ]; then
        UPGRADE_PRESERVE_RESTORE_CP="cp -R"
    fi

    if [ -d "${UPGRADE_PRESERVE_DIR}/etc" ]; then
        PRESERVE_ETC_DIR=$(InstalledEtcDir)
        mkdir -p "${PRESERVE_ETC_DIR}" || return 1
        # The schema copy is product, not configuration: the one this run installed stays.
        if [ "X${INSTYPE}" = "Xmanager" ] && [ -f "${PRESERVE_ETC_DIR}/wazuh-manager.schema.json" ]; then
            rm -f "${UPGRADE_PRESERVE_DIR}/etc/wazuh-manager.schema.json" || return 1
        fi
        ${UPGRADE_PRESERVE_RESTORE_CP} "${UPGRADE_PRESERVE_DIR}/etc/." "${PRESERVE_ETC_DIR}/" || return 1
    fi

    if [ "X${INSTYPE}" = "Xmanager" ] && [ -d "${UPGRADE_PRESERVE_DIR}/data" ]; then
        mkdir -p "${INSTALLDIR}/data" || return 1

        for DATA_ENTRY in "${UPGRADE_PRESERVE_DIR}/data/"* "${UPGRADE_PRESERVE_DIR}/data/."[!.]* "${UPGRADE_PRESERVE_DIR}/data/"..?*; do
            [ -e "${DATA_ENTRY}" ] || continue
            ${UPGRADE_PRESERVE_RESTORE_CP} "${DATA_ENTRY}" "${INSTALLDIR}/data/" || return 1
        done

        # The restore brings back the owners the files had, and the engine, which drops privileges, must
        # be able to write these two: re-owned as the DEB and RPM packages do after their own restore.
        # chown -R changes a link it meets, never what the link names.
        for DATA_NAME in ruleset kvdb-ioc; do
            if [ -d "${INSTALLDIR}/data/${DATA_NAME}" ] && [ ! -L "${INSTALLDIR}/data/${DATA_NAME}" ]; then
                chown -R "${WAZUH_USER:-wazuh-manager}:${WAZUH_GROUP:-wazuh-manager}" "${INSTALLDIR}/data/${DATA_NAME}" || return 1
            fi
        done
    fi

    rm -rf "${UPGRADE_PRESERVE_DIR}" || return 1
    UPGRADE_PRESERVE_DIR=""
}

CleanupUpgradePreserve()
{
    if [ -n "${UPGRADE_PRESERVE_DIR}" ] && [ -d "${UPGRADE_PRESERVE_DIR}" ]; then
        rm -rf "${UPGRADE_PRESERVE_DIR}"
    fi
}

PrepareErrorExit()
{
    echo "ERROR: $1"
    CleanupUpgradePreserve
    exit 1
}

RestoreErrorExit()
{
    echo "ERROR: $1"
    if [ -n "${UPGRADE_PRESERVE_DIR}" ] && [ -d "${UPGRADE_PRESERVE_DIR}" ]; then
        echo "Preserved files left at ${UPGRADE_PRESERVE_DIR} for manual recovery."
    fi
    exit 1
}

AttemptUpgradePreserveRestore()
{
    RESTORE_REASON=$1

    [ -n "${UPGRADE_PRESERVE_DIR}" ] && [ -d "${UPGRADE_PRESERVE_DIR}" ] || return 0

    echo ""
    echo "${RESTORE_REASON}; attempting to restore preserved files..."
    if RestoreUpgradePreserve; then
        echo "Preserved files restored successfully."
        return 0
    fi

    echo "ERROR: Could not restore preserved files automatically."
    if [ -n "${UPGRADE_PRESERVE_DIR}" ] && [ -d "${UPGRADE_PRESERVE_DIR}" ]; then
        echo "Manual recovery: contents are at ${UPGRADE_PRESERVE_DIR}"
    fi
    return 1
}

HandleUpgradeExit()
{
    EXIT_STATUS=$?
    trap - 0

    [ "${EXIT_STATUS}" = "0" ] && exit 0

    AttemptUpgradePreserveRestore "ERROR: Upgrade failed"
    exit "${EXIT_STATUS}"
}

HandleUpgradeInterrupt()
{
    trap - HUP INT TERM 0
    AttemptUpgradePreserveRestore "WARNING: Upgrade interrupted"
    exit 1
}

isPFFirewall()
{
    UNAME=$(uname)
    if [ "X${UNAME}" = "XFreeBSD" ] || [ "X${UNAME}" = "XOpenBSD" ]; then
        grep -qi 'pf_enable="YES"' /etc/rc.conf 2>/dev/null
    elif [ "X${UNAME}" = "XDarwin" ]; then
        which pfctl > /dev/null 2>&1
    else
        return 1
    fi
}

# Checks, before anything is stopped, that wazuh-manager.conf converts to wazuh-manager.yml.
CheckManagerConfigConversion()
{
    _mc_dir=$(InstalledEtcDir)
    if [ ! -f "${_mc_dir}/wazuh-manager.conf" ] || [ -e "${_mc_dir}/wazuh-manager.yml" ]; then
        return 0
    fi
    if ! build/bin/wazuh-manager-conf --skip-file-checks -H "${INSTALLDIR}" -f "${_mc_dir}/wazuh-manager.conf" \
            migrate-to-yml --check; then
        echo "ERROR: ${_mc_dir}/wazuh-manager.conf cannot be converted to wazuh-manager.yml (see above)."
        echo "ERROR: Fix it and run the installation again. Nothing was stopped or changed."
        exit 1
    fi
}

# Converts wazuh-manager.conf to wazuh-manager.yml (a no-op when there is nothing to convert). On failure
# the file is left as it was and CONFIG_CONVERSION_FAILED keeps the manager from starting.
ConvertManagerConfig()
{
    CONFIG_CONVERSION_FAILED="no"
    if ! "${INSTALLDIR}/bin/wazuh-manager-conf" --skip-file-checks -H "${INSTALLDIR}" \
            -f "$(InstalledEtcDir)/wazuh-manager.conf" migrate-to-yml --replace; then
        CONFIG_CONVERSION_FAILED="yes"
    fi
}

##########
# install()
##########
Install()
{
    if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ]; then
        echo ""
        echo "DIR=\"${INSTALLDIR}\""
    fi

    # Keep Config.OS idempotent: replace previous CEXTRA instead of appending on every run.
    setBuildCextra

    MAKEBIN=make
    # Select make command for BSD variants.
    if [ "X$NUNAME" = "XOpenBSD" ]; then
          MAKEBIN=gmake
    elif [ "X$NUNAME" = "XFreeBSD" ]; then
          MAKEBIN=gmake
    elif [ "X$NUNAME" = "XNetBSD" ]; then
          MAKEBIN=gmake
    elif [ "X$NUNAME" = "XDragonflyBSD" ]; then
          MAKEBIN=gmake
    elif [ "X$NUNAME" = "XBitrig" ]; then
          MAKEBIN=gmake
    fi
    # Legacy RHEL/CentOS versions cannot build all modules.
    OS_VERSION_FOR_SYSC="${DIST_NAME}"
    if ([ "X${OS_VERSION_FOR_SYSC}" = "Xrhel" ] || [ "X${OS_VERSION_FOR_SYSC}" = "Xcentos" ]) && [ ${DIST_VER} -le 5 ]; then
        AUDIT_FLAG="USE_AUDIT=no"
        if [ ${DIST_VER} -lt 5 ]; then
            SYSC_FLAG="DISABLE_SYSC=yes"
        fi
    fi

    # Build step.
    if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ]; then
        echo " - ${runningmake}"
        echo ""
    fi

    cd ./src

    # "binary-install" reuses prebuilt artifacts from the workspace and skips compilation.
    if [ "X${USER_BINARYINSTALL}" = "X" ]; then
        # Download external libraries only when the folder is still empty.
        [ -z "$(find external -mindepth 1 -maxdepth 1 -type d 2>/dev/null)" ] && ${MAKEBIN} deps TARGET=${INSTYPE}

        if [ "X${OPTIMIZE_CPYTHON}" = "Xy" ]; then
            CPYTHON_FLAGS="OPTIMIZE_CPYTHON=yes"
        fi

        # DATABASE=pgsql|mysql enables alert output through those backends.
        ${MAKEBIN} TARGET=${INSTYPE} INSTALLDIR=${INSTALLDIR} ${SYSC_FLAG} ${AUDIT_FLAG} ${CPYTHON_FLAGS} -j${THREADS} build

        if [ $? != 0 ]; then
            cd ../
            catError "0x5-build"
        fi
    fi

    # A fresh install converts a wazuh-manager.conf left in the configuration directory as an update does.
    if [ "X${INSTYPE}" = "Xmanager" ]; then
        CheckManagerConfigConversion
    fi

    # For updates, stop running services before replacing files.
    if [ "X${update_only}" = "Xyes" ]; then
        echo "Stopping Wazuh..."
        UpdateStopWAZUH
    fi

    if [ "X${update_only}" = "Xyes" ] && { [ "X${INSTYPE}" = "Xmanager" ]; }; then
        PrepareUpgradePreserve || PrepareErrorExit "Could not prepare ${INSTYPE} upgrade preserve backup."
        trap 'HandleUpgradeInterrupt' HUP INT TERM
        trap 'HandleUpgradeExit' 0
    fi

    # Install selected components.
    InstallWazuh
    INSTALL_STATUS=$?

    if [ "${INSTALL_STATUS}" != "0" ]; then
        if [ "X${update_only}" = "Xyes" ] && { [ "X${INSTYPE}" = "Xmanager" ]; }; then
            trap - HUP INT TERM 0
            AttemptUpgradePreserveRestore "ERROR: Upgrade failed"
        fi
        exit "${INSTALL_STATUS}"
    fi

    if [ "X${update_only}" = "Xyes" ] && { [ "X${INSTYPE}" = "Xmanager" ]; }; then
        trap - HUP INT TERM 0
        RestoreUpgradePreserve || RestoreErrorExit "Could not restore ${INSTYPE} upgrade preserve backup."
    fi
    if [ "X${INSTYPE}" = "Xmanager" ]; then
        ConvertManagerConfig
    fi

    cd ../

    # Resolve every credential the manager owns or consumes, exactly as the packages do from their
    # postinst: seed rbac.db with generated Server API passwords, store the indexer credential in
    # the keystore, and -- on a fresh install only -- issue the TLS pairs.
    #
    # This runs here and not at service start because issuing a certificate is a signature, not a
    # lookup: repeating it at every start would make the CA's private key in /etc/wazuh-manager/ca a
    # standing dependency of the manager, which a deployment that brings its own PKI has no reason to
    # satisfy. So a from-source install has to resolve them here or the manager has none at all.
    #
    # USER_RESOLVE_CREDENTIALS="n" turns it off, and the DEB and RPM recipes MUST set it. They run
    # this installer to stage a tree they then copy into the package, so resolving here would bake
    # one build host's rbac.db, CA private key and certificates into an artifact every deployment
    # installs -- the maximal form of the defect this whole mechanism exists to close. Their own
    # postinst/%post resolves on the target host instead. Same reason USER_REGISTER_SERVICE exists.
    #
    # After RestoreUpgradePreserve, deliberately: on an update that call puts the preserved etc/
    # back, and the resolver must see the certificates the operator actually has. --upgrade leaves
    # them untouched in any case; the ordering keeps that true rather than incidental.
    #
    # It must never abort the installer, for the same reason the maintainer scripts tolerate it: an
    # unresolvable credential is reported by the service at start, where the answer is the one that
    # matters. But the installer must not report success over it either: --install and --upgrade
    # exit 0 whatever they report, so, as the DEB postinst does, the outcome is read from standard
    # error, where every problem is one `MISSING|INVALID|UNSAFE <subject>: <reason>` line (relayed
    # as is, after the progress lines), and from a non-zero exit (usage, non-root, lock, internal
    # error). The summary at the end of the installer reads CREDENTIALS_INCOMPLETE.
    CREDENTIALS_INCOMPLETE="no"
    CREDENTIALS_NEEDS_INSTALL="no"
    CREDENTIALS_NEEDS_CA_KEY="no"
    if [ "X${INSTYPE}" = "Xmanager" ] && [ "X${CONFIG_CONVERSION_FAILED}" != "Xyes" ] && \
       [ "X$(normalizeYesNoOrDefault "${USER_RESOLVE_CREDENTIALS}" "yes")" != "Xno" ] && \
       [ -x "${INSTALLDIR}/bin/wazuh-manager-resolve-credentials" ]; then
        if [ "X${update_only}" = "Xyes" ]; then
            CREDENTIALS_MODE="--upgrade"
        else
            CREDENTIALS_MODE="--install"
        fi
        CREDENTIALS_STATUS=0
        { CREDENTIALS_ERR=$("${INSTALLDIR}/bin/wazuh-manager-resolve-credentials" ${CREDENTIALS_MODE} -H "${INSTALLDIR}" 2>&1 1>&3) || CREDENTIALS_STATUS=$?; } 3>&1
        if [ -n "${CREDENTIALS_ERR}" ]; then
            printf '%s\n' "${CREDENTIALS_ERR}" >&2
        fi
        if [ "${CREDENTIALS_STATUS}" -ne 0 ] || printf '%s\n' "${CREDENTIALS_ERR}" | grep -q -E '^(MISSING|INVALID|UNSAFE) '; then
            CREDENTIALS_INCOMPLETE="yes"
        fi
        # Only --install issues the CA, the bundle and the server pairs, and an unsafe or invalid
        # entry may have stopped the run before it did; anything else it reports missing (the
        # indexer password, CA and client pair) the start completes once it is supplied.
        if [ "${CREDENTIALS_STATUS}" -ne 0 ] || printf '%s\n' "${CREDENTIALS_ERR}" \
            | grep -q -E "^(INVALID|UNSAFE) |^MISSING $(InstalledEtcDir)/(ca/|certs/(root-ca|remoted|apid)\.pem)"; then
            CREDENTIALS_NEEDS_INSTALL="yes"
        fi
        # A CA staged without its key: --install keeps it and cannot issue the server pairs, so
        # repeating it changes nothing; the node's pairs are staged instead (it never needs the key).
        # Same branch and wording as the DEB postinst and the RPM %post.
        if printf '%s\n' "${CREDENTIALS_ERR}" \
            | grep -q -E "^MISSING $(InstalledEtcDir)/certs/(remoted|apid)\.pem: no CA key"; then
            CREDENTIALS_NEEDS_CA_KEY="yes"
        fi
    fi

    # Generate/init service units and enable boot-time startup.
    runInit $INSTYPE ${update_only}
    runinit_value=$?

    # For updates, run upgrade hooks and start services again.
    if [ "X${update_only}" = "Xyes" ]; then
        WazuhUpgrade $INSTYPE
        # Compatibility migration for very old versions.
        UpdateOldVersions
        if [ "X${CONFIG_CONVERSION_FAILED}" != "Xyes" ]; then
            echo "Starting Wazuh..."
            UpdateStartWAZUH
        fi
    fi

    if [ $runinit_value = 1 ]; then
        notmodified="yes"
    elif [ "X$START_WAZUH" = "Xyes" ] && [ "X${CONFIG_CONVERSION_FAILED}" != "Xyes" ]; then
        echo "Starting Wazuh..."
        UpdateStartWAZUH
    fi

}

UseSyscollector()
{
    # Default Syscollector value (can be overridden by preloaded vars).
    setToggleVar "SYSCOLLECTOR" "${USER_ENABLE_SYSCOLLECTOR}" "yes"
}

UseSecurityConfigurationAssessment()
{
    # Default SCA value (can be overridden by preloaded vars).
    setToggleVar "SECURITY_CONFIGURATION_ASSESSMENT" "${USER_ENABLE_SCA}" "yes"
}

##########
# EnableAuthd()
##########
EnableAuthd()
{
    # Authd toggle.
    NB=$1
    AS=""
    PROMPTED="no"
    if [ "X${USER_ENABLE_AUTHD}" = "X" ]; then
        echo ""
        $ECHO "  $NB - ${runauthd} ($yes/$no) [$yes]: "
        read AS
        PROMPTED="yes"
    fi
    AS=${AS:-${USER_ENABLE_AUTHD}}
    if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ] || [ "X${PROMPTED}" = "Xyes" ]; then
        echo ""
    fi
    case $AS in
        $nomatch)
            AUTHD="no"
            if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ] || [ "X${PROMPTED}" = "Xyes" ]; then
                echo "   - ${norunauthd}."
            fi
            ;;
        *)
            AUTHD="yes"
            if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ] || [ "X${PROMPTED}" = "Xyes" ]; then
                echo "   - ${yesrunauthd}."
            fi
            ;;
    esac
}

##########
# ConfigureBoot()
##########
ConfigureBoot()
{
    NB=$1
    ANSWER=""
    PROMPTED="no"
    if [ "X$INSTYPE" != "Xagent" ]; then

        if [ "X${USER_AUTO_START}" = "X" ]; then
            echo ""
            $ECHO "  $NB- ${startwazuh} ($yes/$no) [$yes]: "
            read ANSWER
            PROMPTED="yes"
        fi
        ANSWER=${ANSWER:-${USER_AUTO_START}}

        if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ] || [ "X${PROMPTED}" = "Xyes" ]; then
            echo ""
        fi
        case $ANSWER in
            $nomatch)
                if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ] || [ "X${PROMPTED}" = "Xyes" ]; then
                    echo "   - ${nowazuhstart}"
                fi
                ;;
            *)
                START_WAZUH="yes"
                if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ] || [ "X${PROMPTED}" = "Xyes" ]; then
                    echo "   - ${yeswazuhstart}"
                fi
                ;;
        esac
    fi
}

##########
# SetupLogs()
##########
SetupLogs()
{
    NB=$1
    if [ "X${INSTALLER_BRIEF_FLOW}" = "Xyes" ]; then
        return 0
    fi

    echo ""
    echo "  $NB- ${readlogs}"
    echo ""

    WriteLogs "echo"

    echo ""
    catMsg "0x106-logs"
}


##########
# ConfigureClient()
##########
ConfigureClient()
{
    if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ]; then
        echo ""
        echo "3- ${configuring} $NAME."
        echo ""
    fi

    if [ "X${USER_AGENT_MANAGER_IP}" = "X" -a "X${USER_AGENT_MANAGER_NAME}" = "X" ]; then
        # Ask until a manager address/hostname is provided.
        while :; do
            if [ "X${INSTALLER_BRIEF_FLOW}" = "Xyes" ]; then
                $ECHO "3- ${serveraddr}: "
            else
                $ECHO "  3.1- ${serveraddr}: "
            fi
            read ADDRANSWER
            # Check whether the input is an IPv4 address.
            if printf '%s' "$ADDRANSWER" | grep -Eq "^[0-9]{1,3}(\\.[0-9]{1,3}){3}$"; then
                echo ""
                SERVER_IP=$ADDRANSWER
                if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ]; then
                    echo "   - ${addingip} ${SERVER_IP}"
                fi
                break;
            # Otherwise treat it as hostname/FQDN.
            else
                echo ""
                HNAME=$ADDRANSWER
                if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ]; then
                    echo "   - ${addingname} $HNAME"
                fi
                break;
            fi
        done
    else
        SERVER_IP=${USER_AGENT_MANAGER_IP}
        HNAME=${USER_AGENT_MANAGER_NAME}
        if [ "X${INSTALLER_BRIEF_FLOW}" = "Xyes" ]; then
            if [ "X${SERVER_IP}" != "X" ]; then
                echo "3- ${serveraddr}: ${SERVER_IP}"
            else
                echo "3- ${serveraddr}: ${HNAME}"
            fi
        fi
    fi

    # Keep the rest of the agent flow non-interactive after manager address input.
    setToggleVar "SYSCHECK" "${USER_ENABLE_SYSCHECK}" "yes"
    setToggleVar "ROOTCHECK" "${USER_ENABLE_ROOTCHECK}" "yes"

    UseSyscollector
    UseSecurityConfigurationAssessment

    setToggleVar "ACTIVERESPONSE" "${USER_ENABLE_ACTIVE_RESPONSE}" "yes"

    # CA store: keep legacy behavior for empty/no and allow path overrides.
    if [ -z "${USER_CA_STORE}" ]; then
        SET_CA_STORE="false"
        CA_STORE=""
    else
        ANY=$(normalizeYesNo "${USER_CA_STORE}")
        case $ANY in
            no)
                SET_CA_STORE="false"
                CA_STORE=""
                ;;
            *)
                SET_CA_STORE="true"
                CA_STORE=${USER_CA_STORE}
                if [ -f "$CA_STORE" ]; then
                    if hash openssl 2>/dev/null && \
                       [ "$(date -d "$(openssl x509 -enddate -noout -in "$CA_STORE" | cut -d= -f2)" +%s 2>/dev/null)" -lt "$(date +%s)" ] 2>/dev/null; then
                        echo ""
                        echo "     Warning: the certificate at \"$CA_STORE\" is expired."
                    fi
                elif [ ! -d "$CA_STORE" ]; then
                    echo ""
                    echo "     Warning: No such file or directory \"$CA_STORE\"."
                fi
                ;;
        esac
    fi

    # Configure logging and write agent config.
    SetupLogs "3.7"
    WriteAgent
}

##########
# ConfigureServer()
##########
ConfigureServer()
{
    if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ]; then
        echo ""
        echo "3- ${configuring} $NAME."

        # Active response section.
        catMsg "0x107-ar"

        echo ""
        echo "   - ${defaultwhitelist}"

        for ip in ${NAMESERVERS} ${NAMESERVERS2};
        do
        if [ ! "X${ip}" = "X" -a ! "${ip}" = "0.0.0.0" ]; then
            echo "      - ${ip}"
        fi
        done
    fi

    # Configure auth daemon, boot behavior, logs, and write config.
    if [ "X$INSTYPE" = "Xmanager" ]; then
        EnableAuthd "3.7"
        ConfigureBoot "3.8"
        SetupLogs "3.9"
        WriteManager
    fi
}

##########
# setInstallDir()
##########
setInstallDir()
{
    # USER_DIR overrides the default path derived from install type.
    if [ "X${USER_DIR}" != "X" ]; then
        INSTALLDIR=${USER_DIR}
    fi
}

##########
# setEnv()
##########
setEnv()
{
    if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ]; then
        echo ""
        echo "    - ${installat} ${INSTALLDIR} ."
    fi

    if [ "X$INSTYPE" = "Xagent" ]; then
        CEXTRA="$CEXTRA -DCLIENT"
    fi
}

##########
# askForDelete()
##########
askForDelete()
{
    # Updates must never remove the installation directory.
    if [ "X${update_only}" = "Xyes" ]; then
        return 0
    fi

    if [ -d "$INSTALLDIR" ]; then
        # Reject overlay installs when clean-install mode is requested.
        if [ "X${USER_CLEANINSTALL}" != "X" ]; then
            CLEANINSTALL_ANY=$(normalizeYesNo "${USER_CLEANINSTALL}")
            case $CLEANINSTALL_ANY in
                yes)
                    ANY=$(normalizeYesNo "${USER_DELETE_DIR}")
                    case $ANY in
                        yes)
                            :
                            ;;
                        no)
                            echo "ERROR: USER_CLEANINSTALL is enabled and '${INSTALLDIR}' already exists, but USER_DELETE_DIR='${USER_DELETE_DIR}'."
                            echo "ERROR: Refusing overlay installation. Set USER_DELETE_DIR='${yes}' or choose a different USER_DIR."
                            exit 1;
                            ;;
                        *)
                            echo "ERROR: invalid USER_DELETE_DIR value '${USER_DELETE_DIR}'. Use '${yes}' or '${no}'."
                            exit 1;
                            ;;
                    esac
                    ;;
                no)
                    :
                    ;;
                *)
                    echo "ERROR: invalid USER_CLEANINSTALL value '${USER_CLEANINSTALL}'. Use '${yes}' or '${no}'."
                    exit 1;
                    ;;
            esac
        fi

        if [ "X${USER_DELETE_DIR}" = "X" ]; then
            echo ""
            $ECHO "    - ${deletedir} ($yes/$no) [$no]: "
            read ANSWER
        else
            ANSWER=${USER_DELETE_DIR}
        fi

        case $ANSWER in
            $yesmatch)
                echo "      Stopping Wazuh..."
                UpdateStopWAZUH
                rm -rf -- "$INSTALLDIR"
                if [ $? -ne 0 ]; then
                    echo "Error deleting ${INSTALLDIR}"
                    exit 2;
                fi
                # The manager's configuration lives outside the installation directory.
                if [ "X${INSTYPE}" = "Xmanager" ] && [ -d "${CONF_DIR}" ]; then
                    rm -rf -- "${CONF_DIR}"
                    if [ $? -ne 0 ]; then
                        echo "Error deleting ${CONF_DIR}"
                        exit 2;
                    fi
                fi
                ;;
        esac
    fi
}

##########
# AddPFTable()
##########
AddPFTable()
{
    # Default PF table/rules snippet.
    TABLE="wazuh_fwtable"

    # Print rules to be added by the user.
    echo ""
    echo "   - ${pfmessage}:"
    echo "     ${moreinfo}"
    echo "     https://documentation.wazuh.com"

    echo ""
    echo ""
    echo "      table <${TABLE}> persist #$TABLE "
    echo "      block in quick from <${TABLE}> to any"
    echo "      block out quick from any to <${TABLE}>"
    echo ""
    echo ""

}

setDefaultRuntimeOptions()
{
    # Apply installer defaults only when values are not preloaded.
    if [ "X${USER_LANGUAGE}" = "X" ]; then
        USER_LANGUAGE="en"
    fi
}

normalizeYesNo()
{
    _raw_value=$(echo "${1}" | tr '[:upper:]' '[:lower:]')

    case $_raw_value in
        $yes|$yesmatch)
            echo "yes"
            ;;
        $no|$nomatch)
            echo "no"
            ;;
        *)
            echo "invalid"
            ;;
    esac
}

normalizeYesNoOrDefault()
{
    _raw_value="$1"
    _default_value="$2"
    _normalized_value=$(normalizeYesNo "${_raw_value}")

    if [ "X${_normalized_value}" = "Xinvalid" ]; then
        echo "${_default_value}"
    else
        echo "${_normalized_value}"
    fi
}

setToggleVar()
{
    _target_var="$1"
    _input_value="$2"
    _default_value="$3"
    _normalized_value=$(normalizeYesNoOrDefault "${_input_value}" "${_default_value}")

    if [ "X${_normalized_value}" = "Xno" ]; then
        eval "${_target_var}=\"no\""
    else
        eval "${_target_var}=\"yes\""
    fi
}

##########
# ValidateServiceRegistrationVars()
#
# USER_REGISTER_SERVICE and USER_TAKEOVER_SERVICE decide whether runInit() may
# write the host's service definition, so an invalid value must abort while the
# system is still untouched instead of being read as the safe default.
##########
ValidateServiceRegistrationVars()
{
    if [ "X${USER_REGISTER_SERVICE}" != "X" ] && \
       [ "X$(normalizeYesNo "${USER_REGISTER_SERVICE}")" = "Xinvalid" ]; then
        echo "ERROR: invalid USER_REGISTER_SERVICE value '${USER_REGISTER_SERVICE}'. Use '${yes}' or '${no}'."
        exit 1;
    fi

    if [ "X${USER_TAKEOVER_SERVICE}" != "X" ] && \
       [ "X$(normalizeYesNo "${USER_TAKEOVER_SERVICE}")" = "Xinvalid" ]; then
        echo "ERROR: invalid USER_TAKEOVER_SERVICE value '${USER_TAKEOVER_SERVICE}'. Use '${yes}' or '${no}'."
        exit 1;
    fi

    if [ "X${USER_RESOLVE_CREDENTIALS}" != "X" ] && \
       [ "X$(normalizeYesNo "${USER_RESOLVE_CREDENTIALS}")" = "Xinvalid" ]; then
        echo "ERROR: invalid USER_RESOLVE_CREDENTIALS value '${USER_RESOLVE_CREDENTIALS}'. Use '${yes}' or '${no}'."
        exit 1;
    fi
}

setDefaultIfEmpty()
{
    _var_name="$1"
    _default_value="$2"
    eval "_current_value=\${${_var_name}}"

    if [ "X${_current_value}" = "X" ]; then
        eval "${_var_name}=\"${_default_value}\""
    fi
}

setDefaultConfigByInstallType()
{
    # Defaults shared by all install types.
    setDefaultIfEmpty USER_ENABLE_ACTIVE_RESPONSE "y"
    setDefaultIfEmpty USER_CA_STORE "n"

    if [ "X${INSTYPE}" = "Xmanager" ]; then
        setDefaultIfEmpty USER_AUTO_START "n"
        setDefaultIfEmpty USER_ENABLE_AUTHD "y"
        setDefaultIfEmpty USER_ENABLE_SYSCHECK "n"
        setDefaultIfEmpty USER_ENABLE_ROOTCHECK "n"
        setDefaultIfEmpty USER_ENABLE_SYSCOLLECTOR "n"
        setDefaultIfEmpty USER_ENABLE_SCA "n"
        return 0;
    fi

    if [ "X${INSTYPE}" = "Xagent" ]; then
        # Preserve current agent defaults without extra prompts.
        setDefaultIfEmpty USER_ENABLE_SYSCHECK "y"
        setDefaultIfEmpty USER_ENABLE_ROOTCHECK "y"
        setDefaultIfEmpty USER_ENABLE_SYSCOLLECTOR "y"
        setDefaultIfEmpty USER_ENABLE_SCA "y"
    fi
}

shouldUseBriefInstallFlow()
{
    [ "X${update_only}" = "X" ]
}

selectInstallType()
{
    while :; do
        echo ""
        echo "1- Installation type:"
        echo "   1) manager"
        echo "   2) agent"
        $ECHO "   Select an option [1-2]: "
        read ANSWER

        case "$ANSWER" in
            1|manager|m|${server}|${serverm})
                INSTYPE="manager"
                echo ""
                echo "  - ${serverchose}."
                return 0;
                ;;
            2|agent|a|${agent}|${agentm})
                INSTYPE="agent"
                echo ""
                echo "  - ${clientchose}."
                return 0;
                ;;
            *)
                echo ""
                echo "  - Please choose a valid option (1 or 2)."
                ;;
        esac
    done
}

resolveCleanInstallDirectory()
{
    # USER_UPDATE="n" always exits, matching previous install.sh semantics.
    echo ""
    echo "${mustuninstall}"
    exit 0;
}

detectPreinstalledDirForInstallType()
{
    PREINSTALLEDDIR=""
    PREINSTALL_DETECTION_ERROR=""
    PREINSTALL_DETECTED_TYPE=""

    getPreinstalledDirByType
    GET_PREINSTALLED_DIR_RESULT=$?
    if [ ${GET_PREINSTALLED_DIR_RESULT} -eq 2 ]; then
        return 2
    fi
    if [ ${GET_PREINSTALLED_DIR_RESULT} -ne 0 ]; then
        return 0
    fi

    if ! isWazuhInstalled "$PREINSTALLEDDIR"; then
        PREINSTALL_DETECTION_ERROR="A ${pidir_service_name} service entry points to '${PREINSTALLEDDIR}', but no Wazuh control binary was found there."
        return 2
    fi

    PRE_TYPE=$(getPreinstalledType)
    if [ "X$PRE_TYPE" = "X" ]; then
        PREINSTALL_DETECTION_ERROR="A Wazuh control binary was found in '${PREINSTALLEDDIR}', but its installation type could not be determined."
        return 2
    fi
    PREINSTALL_DETECTED_TYPE="${PRE_TYPE}"

    if [ "X$INSTYPE" = "Xagent" ] && [ "X$PRE_TYPE" != "Xagent" ]; then
        PREINSTALL_DETECTION_ERROR="The installation found at '${PREINSTALLEDDIR}' reports type '${PRE_TYPE}', which is incompatible with the selected '${INSTYPE}' installation flow."
        return 2
    fi

    if [ "X$INSTYPE" != "Xagent" ] && [ "X$PRE_TYPE" != "Xmanager" ]; then
        PREINSTALL_DETECTION_ERROR="The installation found at '${PREINSTALLEDDIR}' reports type '${PRE_TYPE}', which is incompatible with the selected '${INSTYPE}' installation flow."
        return 2
    fi
}

abortInconsistentPreinstalledInstall()
{
    echo ""
    echo "ERROR: An inconsistent existing ${INSTYPE} installation was detected."
    if [ "X${PREINSTALLEDDIR}" != "X" ]; then
        echo "Path found: ${PREINSTALLEDDIR}"
    fi
    if [ "X${PREINSTALL_DETECTED_TYPE}" != "X" ]; then
        echo "Reported type: ${PREINSTALL_DETECTED_TYPE}"
    fi
    if [ "X${PREINSTALL_DETECTION_ERROR}" != "X" ]; then
        echo "Details: ${PREINSTALL_DETECTION_ERROR}"
    fi
    echo ""
    echo "Resolve or remove the broken installation before running install.sh again."
    exit 1
}

resolveExistingInstallAction()
{
    if [ "X${USER_UPDATE}" = "X" ]; then
        while :; do
            echo ""
            echo "2- Existing ${INSTYPE} installation detected at:"
            echo "   ${PREINSTALLEDDIR}"
            echo "   1) Update existing installation"
            echo "   2) Clean install in same directory (existing data will be removed)"
            echo "   3) Exit"
            $ECHO "   Select an option [1-3]: "
            read ANY

            case "$ANY" in
                1)
                    update_only="yes"
                    break;
                    ;;
                2)
                    update_only=""
                    USER_DIR="${PREINSTALLEDDIR}"
                    USER_DELETE_DIR="y"
                    break;
                    ;;
                3)
                    echo ""
                    echo "${mustuninstall}"
                    exit 0;
                    ;;
                *)
                    echo ""
                    echo "  - Please choose a valid option (1, 2 or 3)."
                    ;;
            esac
        done
        return 0
    fi

    ANY=$(normalizeYesNo "${USER_UPDATE}")
    case $ANY in
        yes)
            update_only="yes"
            ;;
        no)
            update_only=""
            resolveCleanInstallDirectory
            ;;
        *)
            echo "ERROR: invalid USER_UPDATE value '${USER_UPDATE}'. Use '${yes}' or '${no}'."
            exit 1;
            ;;
    esac
}

validateUpgradeCompatibility()
{
    if [ -z "$USER_OLD_VERSION" ] && [ "$USER_INSTALL_TYPE" = "agent" ]; then
        return 0
    fi

    OLD_MAJOR=$(echo "$USER_OLD_VERSION" | sed 's/^v//' | cut -d. -f1)
    OLD_MINOR=$(echo "$USER_OLD_VERSION" | sed 's/^v//' | cut -d. -f2)

    UPGRADE_BLOCKED="no"
    ERROR_MESSAGE=""

    printUnsupportedManagerUpgrade()
    {
        DETECTED_VERSION=$(echo "${1:-unknown}" | sed 's/^v//')
        cat <<EOF
==============================================================
ERROR: Upgrade from Wazuh manager versions prior to 5.x is not supported.

Detected installed version: ${DETECTED_VERSION}

A clean installation of Wazuh manager 5.x is required.
Refer to the 5.x migration guide for more information.
==============================================================
EOF
    }

    if [ "$USER_INSTALL_TYPE" = "agent" ]; then
        # Agent upgrades are supported only from >= 4.14.0.
        if [ -n "$OLD_MAJOR" ] && [ -n "$OLD_MINOR" ]; then
            if [ "$OLD_MAJOR" -lt 4 ] || { [ "$OLD_MAJOR" -eq 4 ] && [ "$OLD_MINOR" -lt 14 ]; }; then
                UPGRADE_BLOCKED="yes"
                ERROR_MESSAGE="Current version: $USER_OLD_VERSION
Target version:  5.0.0

Upgrade to Wazuh 5.0.0 is only supported from version 4.14.0 or later."
            fi
        fi
    else
        # Manager upgrades from versions prior to 5.x are blocked, and so is one whose installed version
        # cannot be read: the packages refuse that case too (DEB preinst, RPM %pre).
        case "$OLD_MAJOR" in
            ''|*[!0-9]*)
                cat <<EOF
==============================================================
ERROR: Cannot determine the version of the installed Wazuh manager.

Detected installed version: ${USER_OLD_VERSION:-unknown}

A clean installation is required (USER_CLEANINSTALL=y and USER_DELETE_DIR=y,
which delete the installed manager and /etc/wazuh-manager).
==============================================================
EOF
                exit 1
                ;;
        esac
        if [ "$OLD_MAJOR" -lt 5 ]; then
            UPGRADE_BLOCKED="yes"
        fi
    fi

    if [ "$UPGRADE_BLOCKED" = "yes" ]; then
        if [ "$USER_INSTALL_TYPE" != "agent" ]; then
            printUnsupportedManagerUpgrade "$USER_OLD_VERSION"
            exit 1
        fi

        echo ""
        echo "═════════════════════════════════════════════════════════════════"
        echo "  UPGRADE BLOCKED: Incompatible version detected"
        echo "═════════════════════════════════════════════════════════════════"
        echo ""
        echo "$ERROR_MESSAGE"
        echo ""
        echo "Required action:"
        if [ "$USER_INSTALL_TYPE" = "agent" ]; then
            echo "  1. Upgrade to version 4.14.0 or later first"
            echo "  2. Then upgrade to 5.0.0"
        else
            echo "  1. Backup your configuration"
            echo "  2. Perform a clean installation of 5.0.0"
            echo "  3. Restore your configuration"
        fi
        echo ""
        echo "For more information, visit:"
        echo "  https://documentation.wazuh.com/current/upgrade-guide/"
        echo "═════════════════════════════════════════════════════════════════"
        echo ""
        exit 1
    fi
}

prepareUpdateState()
{
    if [ "X${update_only}" != "Xyes" ]; then
        return 0
    fi

    if [ "$(doUpdatecleanup)" = "${FALSE}" ]; then
        echo ""
        echo "${unabletoupdate}"
        sleep 5
        update_only=""
        return 0
    fi

    USER_DIR="$PREINSTALLEDDIR"
    USER_INSTALL_TYPE=$(getPreinstalledType)
    USER_OLD_VERSION=$(getPreinstalledVersion)
    USER_OLD_NAME=$(getPreinstalledName)

    if [ "X${USER_INSTALL_TYPE}" = "X" ]; then
        USER_INSTALL_TYPE="${INSTYPE}"
    fi

    validateUpgradeCompatibility
}

##########
# main()
##########
main()
{
    LG="en"
    LANGUAGE="en"
    . ./src/init/dist-detect.sh
    . ./src/init/shared.sh
    . ./src/init/functions.sh

    # Load preloaded vars, if present.
    if [ "$(isFile "${PREDEF_FILE}")" != "${FALSE}" ]; then
        . "${PREDEF_FILE}"
    fi

    setDefaultRuntimeOptions

    # Apply USER_LANGUAGE; fallback to english if locale is unavailable.
    if [ -d "${TEMPLATE}/${USER_LANGUAGE}" ]; then
        LANGUAGE=${USER_LANGUAGE}
    else
        LANGUAGE="en"
    fi

    . ./src/init/language.sh
    . ./src/init/init.sh
    . ./src/init/wazuh/wazuh.sh
    . "${TEMPLATE}/${LANGUAGE}/messages.txt"
    . ./src/init/inst-functions.sh
    . ./src/init/template-select.sh

    # Sanity checks.
    if [ "$(isFile "${VERSION_FILE}")" = "${FALSE}" ]; then
        catError "0x1-location";
    fi

    if [ ! "X$ME" = "Xroot" ]; then
        catError "0x2-beroot";
    fi

    # Installer banner.
    echo " $NAME $VERSION (Rev. $REVISION) ${installscript} - https://www.wazuh.com"
    catMsg "0x101-initial"
    echo ""
    echo "  - $system: $UNAME (${DIST_NAME} ${DIST_VER}.${DIST_SUBVER})"
    echo "  - $user: $ME"
    echo "  - $host: $HOST"
    echo ""
    echo ""

    . ./src/init/update.sh

    # Select install type.
    serverm=$(echo "${server}" | cut -b 1)
    agentm=$(echo "${agent}" | cut -b 1)

    INSTALL_TYPE_PRELOADED="no"

    # Skip prompt when USER_INSTALL_TYPE is preloaded.
    if [ "X${USER_INSTALL_TYPE}" = "X" ]; then
        selectInstallType
    else
        INSTYPE=${USER_INSTALL_TYPE}
        INSTALL_TYPE_PRELOADED="yes"
    fi

    INSTYPE=$(echo "${INSTYPE}" | tr '[:upper:]' '[:lower:]')
    case "${INSTYPE}" in
        m|manager|server)
            INSTYPE="manager"
            ;;
        a|agent)
            INSTYPE="agent"
            ;;
        *)
            echo "ERROR: invalid USER_INSTALL_TYPE value '${USER_INSTALL_TYPE}'. Use 'manager' or 'agent'."
            exit 1;
            ;;
    esac

    if [ "X${INSTALL_TYPE_PRELOADED}" = "Xyes" ]; then
        echo ""
        echo "1- Installation type: ${INSTYPE}."
    fi

    setDefaultConfigByInstallType

    # Detect existing install of the selected type and resolve update/clean flow.
    CLEANINSTALL_ANY=$(normalizeYesNo "${USER_CLEANINSTALL}")
    if [ "X${USER_CLEANINSTALL}" = "X" ] || [ "X${CLEANINSTALL_ANY}" = "Xno" ]; then
        if [ "X$INSTYPE" = "Xagent" ]; then
            pidir_service_name="wazuh-agent"
        else
            pidir_service_name="wazuh-manager"
        fi

        detectPreinstalledDirForInstallType
        DETECT_PREINSTALLED_RESULT=$?

        if [ ${DETECT_PREINSTALLED_RESULT} -eq 2 ]; then
            abortInconsistentPreinstalledInstall
        fi

        if [ "X$PREINSTALLEDDIR" != "X" ]; then
            resolveExistingInstallAction
            prepareUpdateState
        else
            echo ""
            echo "2- Clean install: no existing ${INSTYPE} installation detected."
        fi
    elif [ "X${CLEANINSTALL_ANY}" = "Xyes" ]; then
        echo ""
        echo "2- Clean install requested."
        if [ "X${USER_UPDATE}" != "X" ]; then
            echo "WARNING: USER_UPDATE is ignored when USER_CLEANINSTALL='${yes}'."
        fi
    else
        echo "ERROR: invalid USER_CLEANINSTALL value '${USER_CLEANINSTALL}'. Use '${yes}' or '${no}'."
        exit 1;
    fi

    # Set default install dir only when USER_DIR is not provided.
    if [ -z "${USER_DIR}" ]; then
        if [ "X$INSTYPE" = "Xagent" ]; then
            INSTALLDIR="/var/ossec"
        else
            INSTALLDIR="/var/wazuh-manager"
        fi
    fi

    INSTALLER_BRIEF_FLOW="no"
    if shouldUseBriefInstallFlow; then
        INSTALLER_BRIEF_FLOW="yes"
    fi

    # Resolve install directory and environment.
    setInstallDir
    setEnv

    # Before askForDelete, which stops Wazuh and may remove the existing installation:
    # an invalid WAZUH_REMOTE_* value must abort while the system is still untouched.
    if [ "X${update_only}" = "X" ] && [ "X$INSTYPE" = "Xmanager" ]; then
        ValidateRemoteVars
    fi

    ValidateServiceRegistrationVars

    # Optionally remove existing directory.
    askForDelete

    # Run install-type specific configuration.
    if [ "X${update_only}" = "X" ]; then
        if [ "X$INSTYPE" = "Xmanager" ]; then
            ConfigureServer
        elif [ "X$INSTYPE" = "Xagent" ]; then
            ConfigureClient
        else
            catError "0x4-installtype"
        fi
    fi

    # Install selected components.
    Install

    if [ "X${CONFIG_CONVERSION_FAILED}" = "Xyes" ]; then
        if [ "X${update_only}" = "Xyes" ]; then
            CREDENTIALS_MODE="--upgrade"
        else
            CREDENTIALS_MODE="--install"
        fi
        echo ""
        echo " - ERROR: $(InstalledEtcDir)/wazuh-manager.conf could not be converted to wazuh-manager.yml (see above),"
        echo "   so the manager was not started. Everything else is installed and the file is unchanged. Fix it, then run:"
        echo "      $INSTALLDIR/bin/wazuh-manager-conf --skip-file-checks migrate-to-yml --replace"
        echo "      $INSTALLDIR/bin/wazuh-manager-resolve-credentials ${CREDENTIALS_MODE} -H $INSTALLDIR"
        echo "   and start the manager."
        echo ""
        exit 1
    fi

    # Post-install usage hints.
    control_script="wazuh-control"
    if [ "X$INSTYPE" = "Xmanager" ]; then
        control_script="wazuh-manager-control"
    fi
    echo ""
    if [ "X${CREDENTIALS_INCOMPLETE}" = "Xyes" ]; then
        echo " - WARNING: Credential resolution is incomplete: the manager does not start until every"
        echo "   MISSING, INVALID or UNSAFE entry reported above is resolved."
        if [ "X${CREDENTIALS_NEEDS_CA_KEY}" = "Xyes" ]; then
            echo "   The CA in $(InstalledEtcDir)/ca was staged without its key, so no server certificate was issued here."
            echo "   Place this node's certificate pairs it reports missing in $(InstalledEtcDir)/certs (for example from"
            echo "   wazuh-certificates.tar), then start the manager: no new --install is needed."
            echo "   This node does not need the root CA private key: do not copy it here."
        elif [ "X${CREDENTIALS_NEEDS_INSTALL}" = "Xyes" ]; then
            echo "   Fix them, then run: $INSTALLDIR/bin/wazuh-manager-resolve-credentials --install -H $INSTALLDIR"
        else
            echo "   Supply them as each entry above says, then start the manager: the start completes them, no new"
            echo "   --install is needed."
        fi
    else
        echo " - ${configurationdone}."
    fi
    echo ""
    # A manager whose unit runInit() just registered is started through systemd, as the
    # documentation and the packages tell operators to: the control script would put the
    # daemons outside the unit's cgroup and sandbox. runInit() never enables the manager, so the
    # hint enables it too. Any other case (no systemd, a refused registration, the agent) keeps
    # the control script.
    if [ "X$INSTYPE" = "Xmanager" ] && [ "X${notmodified}" != "Xyes" ] && \
       [ "X${SERVICE_SYSTEMD_UNIT}" = "Xwazuh-manager" ]; then
        echo " - ${tostart}:"
        echo "      systemctl daemon-reload && systemctl enable --now wazuh-manager"
        echo ""
        echo " - ${tostop}:"
        echo "      systemctl stop wazuh-manager"
        echo ""
    else
        echo " - ${tostart}:"
        echo "      $INSTALLDIR/bin/${control_script} start"
        echo ""
        echo " - ${tostop}:"
        echo "      $INSTALLDIR/bin/${control_script} stop"
        echo ""
    fi
    echo " - ${configat} $(InstalledEtcDir)/${WAZUH_CONF}"
    echo ""
    if [ "X${INSTALLER_BRIEF_FLOW}" != "Xyes" ]; then
        catMsg "0x103-thanksforusing"
    fi


    if [ "X${update_only}" = "Xyes" ]; then
        # Update completion message.
        if isPFFirewall; then
            AddPFTable
        fi
        echo ""

        # Compatibility note for very old versions.
        if [ "X$USER_OLD_NAME" != "XWazuh" ]; then
            echo " ====================================================================================="
            echo "  ${update_rev_newconf1}"
            echo "  ${update_rev_newconf2}"
            echo " ====================================================================================="
            echo " "
        fi
        echo " - ${updatecompleted}"
        echo ""
        exit 0;
    fi


    # PF firewall reminder.
    if isPFFirewall; then
        AddPFTable
    fi


    if [ "X$INSTYPE" = "Xmanager" ]; then
        # 5.x agents enroll with a token minted here; nobody adds them to the manager. Printed
        # directly rather than as a ${message} for the same reason as the agent's notice below.
        echo ""
        echo " - To enroll agents, create an enrollment token (as root, with the manager running):"
        echo ""
        echo "      ${INSTALLDIR}/bin/wazuh-manager-authd --create-enrollment-token --address <WAZUH_MANAGER_ADDRESS>"
        echo ""
        echo "   ${moreinfo}"
        echo "   https://documentation.wazuh.com/"
        echo ""

    elif [ "X$INSTYPE" = "Xagent" ]; then
        echo ""
        echo " - ${moreinfo}"
        echo "   https://documentation.wazuh.com/"
        echo ""

        # A source install never runs register_configure_agent.sh -- that only runs from the
        # deb/rpm/macOS postinst, which is where WAZUH_ENROLLMENT_TOKEN is read and stored. So
        # this install has no token and no trust anchor, and nothing later will give it one.
        # Only says so when that is actually true: an update over an enrolled agent keeps both.
        # Printed as a bare command rather than a ${message} because the installer's strings live
        # in ten locale catalogs and an English-only key renders empty in the other nine -- the
        # same reason the boot notice below prints its command directly.
        if [ ! -s "${INSTALLDIR}/etc/client.keys" ] && [ ! -f "${INSTALLDIR}/etc/certs/root-ca.pem" ]; then
            echo " - This agent is not enrolled and has no trust anchor. To enroll it against a"
            echo "   manager, run as root with an enrollment token minted by that manager:"
            echo ""
            echo "      ${INSTALLDIR}/bin/wazuh-agent-auth --token-file <path>"
            echo ""
        fi
    fi

    if [ "X$notmodified" = "Xyes" ]; then
        catMsg "0x105-noboot"
        echo "      $INSTALLDIR/bin/${control_script} start"
        echo ""
    fi
}

_f_cfg="./install.cfg.sh"

if [ -f "$_f_cfg" ]; then
  . "$_f_cfg"
fi

# Run main installer flow.
main

exit 0

# End of script.
