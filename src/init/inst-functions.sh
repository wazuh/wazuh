#!/bin/sh

# Wazuh Installer Functions
# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

# File dependencies:
# ./src/init/shared.sh
# ./src/init/template-select.sh

## Templates
. ./src/init/template-select.sh

HEADER_TEMPLATE="./etc/templates/config/generic/header-comments.template"
GLOBAL_TEMPLATE="./etc/templates/config/generic/global.template"
LOGGING_TEMPLATE="./etc/templates/config/generic/logging.template"

LOCALFILES_TEMPLATE="./etc/templates/config/generic/localfile-logs/*.template"
LOCALFILES_BLOCKS="./etc/templates/config/generic/localfile-logs/*.xml"

AUTH_TEMPLATE="./etc/templates/config/generic/auth.template"
CLUSTER_TEMPLATE="./etc/templates/config/generic/cluster.template"

VULN_TEMPLATE="./etc/templates/config/generic/wodle-vulnerability-detection.manager.template"
INDEXER_TEMPLATE="./etc/templates/config/generic/wodle-indexer.manager.template"

SECURITY_CONFIGURATION_ASSESSMENT_TEMPLATE="./etc/templates/config/generic/sca.template"

##########
# WriteSyscheck()
##########
WriteSyscheck()
{
    # Adding to the config file
    if [ "X$SYSCHECK" = "Xyes" ]; then
      SYSCHECK_TEMPLATE=$(GetTemplate "syscheck.$1.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
      if [ "$SYSCHECK_TEMPLATE" = "ERROR_NOT_FOUND" ]; then
        SYSCHECK_TEMPLATE=$(GetTemplate "syscheck.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
      fi
      cat ${SYSCHECK_TEMPLATE} >> $NEWCONFIG
      echo "" >> $NEWCONFIG
    else
      if [ "$1" = "manager" ]; then
        echo "  <syscheck>" >> $NEWCONFIG
        echo "    <disabled>yes</disabled>" >> $NEWCONFIG
        echo "" >> $NEWCONFIG
        echo "  </syscheck>" >> $NEWCONFIG
        echo "" >> $NEWCONFIG
      else
        echo "  <syscheck>" >> $NEWCONFIG
        echo "    <disabled>yes</disabled>" >> $NEWCONFIG
        echo "  </syscheck>" >> $NEWCONFIG
        echo "" >> $NEWCONFIG
      fi
    fi
}

##########
# DisableAuthd()
##########
DisableAuthd()
{
    echo "  <!-- Configuration for wazuh-manager-authd -->" >> $NEWCONFIG
    echo "  <auth>" >> $NEWCONFIG
    echo "    <disabled>yes</disabled>" >> $NEWCONFIG
    echo "    <port>1515</port>" >> $NEWCONFIG
    echo "    <use_source_ip>no</use_source_ip>" >> $NEWCONFIG
    echo "    <purge>yes</purge>" >> $NEWCONFIG
    echo "    <use_password>no</use_password>" >> $NEWCONFIG
    echo "    <ciphers>TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256</ciphers>" >> $NEWCONFIG
    echo "    <!-- <ssl_agent_ca></ssl_agent_ca> -->" >> $NEWCONFIG
    echo "    <ssl_verify_host>no</ssl_verify_host>" >> $NEWCONFIG
    # Unified manager certificate (see SetCertsOwnership()): authd does not own a cert/key pair
    # of its own, so even in this <disabled>yes</disabled> block these point at remoted's,
    # keeping the value valid in the (rare) case an operator later flips <disabled> back to "no"
    # by hand instead of regenerating the whole file. Same custom-certificate override as the
    # enabled path (see WriteAuthd's AUTH_TEMPLATE substitution above), for the same reason.
    echo "    <ssl_manager_cert>${WAZUH_REMOTE_HTTPS_CERTIFICATE:-${CONF_DIR}/certs/remoted.pem}</ssl_manager_cert>" >> $NEWCONFIG
    echo "    <ssl_manager_key>${WAZUH_REMOTE_HTTPS_KEY:-${CONF_DIR}/certs/remoted-key.pem}</ssl_manager_key>" >> $NEWCONFIG
    echo "  </auth>" >> $NEWCONFIG
    echo "" >> $NEWCONFIG
}

##########
# WriteRootcheck()
##########
WriteRootcheck()
{
    # Adding to the config file
    if [ "X$ROOTCHECK" = "Xyes" ]; then
      ROOTCHECK_TEMPLATE=$(GetTemplate "rootcheck.$1.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
      if [ "$ROOTCHECK_TEMPLATE" = "ERROR_NOT_FOUND" ]; then
        ROOTCHECK_TEMPLATE=$(GetTemplate "rootcheck.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
      fi
      sed -e "s|\${INSTALLDIR}|$INSTALLDIR|g" "${ROOTCHECK_TEMPLATE}" >> $NEWCONFIG
      echo "" >> $NEWCONFIG
    else
      echo "  <rootcheck>" >> $NEWCONFIG
      echo "    <disabled>yes</disabled>" >> $NEWCONFIG
      echo "  </rootcheck>" >> $NEWCONFIG
      echo "" >> $NEWCONFIG
    fi
}

##########
# Syscollector()
##########
WriteSyscollector()
{
    # Adding to the config file
    if [ "X$SYSCOLLECTOR" = "Xyes" ]; then
      SYSCOLLECTOR_TEMPLATE=$(GetTemplate "wodle-syscollector.$1.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
      if [ "$SYSCOLLECTOR_TEMPLATE" = "ERROR_NOT_FOUND" ]; then
        SYSCOLLECTOR_TEMPLATE=$(GetTemplate "wodle-syscollector.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
      fi
      cat ${SYSCOLLECTOR_TEMPLATE} >> $NEWCONFIG
      echo "" >> $NEWCONFIG
    fi
}

##########
# WriteConfigurationAssessment()
##########
WriteConfigurationAssessment()
{
    # Adding to the config file
    if [ "X$SECURITY_CONFIGURATION_ASSESSMENT" = "Xyes" ]; then
      SECURITY_CONFIGURATION_ASSESSMENT_TEMPLATE=$(GetTemplate "sca.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
      cat ${SECURITY_CONFIGURATION_ASSESSMENT_TEMPLATE} >> $NEWCONFIG
      echo "" >> $NEWCONFIG
    fi
}

##########
# InstallSecurityConfigurationAssessmentFiles()
##########
InstallSecurityConfigurationAssessmentFiles()
{

    cd ..

    CONFIGURATION_ASSESSMENT_FILES_PATH=$(GetTemplate "sca.files" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
    cd ./src
    if [ "$CONFIGURATION_ASSESSMENT_FILES_PATH" = "ERROR_NOT_FOUND" ]; then
        echo "SCA policies are not available for this OS version ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER}."
    else
        echo "Removing old SCA policies..."
        rm -f ${INSTALLDIR}/ruleset/sca/*

        echo "Installing SCA policies..."
        CONFIGURATION_ASSESSMENT_FILES=$(cat .$CONFIGURATION_ASSESSMENT_FILES_PATH)
        for FILE in $CONFIGURATION_ASSESSMENT_FILES; do
            if [ -f "../ruleset/sca/$FILE" ]; then
                ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} ../ruleset/sca/$FILE ${INSTALLDIR}/ruleset/sca
            else
                echo "ERROR: SCA policy not found: ../ruleset/sca/$FILE"
            fi
        done
    fi
}

##########
# SetCertsOwnership()
##########
# ${ETC_DIR}/certs holds the manager's TLS material: the agent listener pair (remoted and authd),
# the Server API pair, the manager CA and the indexer trust material. The credential resolver
# (bin/wazuh-manager-resolve-credentials --install) issues or imports them later in this same
# installation; the operator may also stage them beforehand. Nothing writes here at run time, so the
# directory and every file in it are root's, readable through ${WAZUH_GROUP}: the daemons and the
# Server API read them after dropping privileges and cannot replace them. Applied unconditionally
# so re-runs and upgrades correct earlier ownerships. Manager only.
#
# No notice when a pair is absent: the resolver reports for itself, and the service then refuses to
# start naming the file.
SetCertsOwnership()
{
    if [ "X${INSTYPE}" = "Xagent" ]; then
        return
    fi

    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${ETC_DIR}/certs
    chown root:${WAZUH_GROUP} ${ETC_DIR}/certs
    chmod 0750 ${ETC_DIR}/certs
    for CERT_FILE in ${ETC_DIR}/certs/*.pem; do
        if [ -f "${CERT_FILE}" ] && [ ! -L "${CERT_FILE}" ]; then
            chown -h root:${WAZUH_GROUP} "${CERT_FILE}"
            chmod 640 "${CERT_FILE}"
        fi
    done
}

##########
# WriteLogs()
##########
WriteLogs()
{
  MODE="$1"
  LOCALFILES_TMP=`cat ${LOCALFILES_TEMPLATE}`
  HAS_JOURNALD=`command -v journalctl`

  # If journald is available, add it to the generated configuration.
  if [ "X$HAS_JOURNALD" != "X" ] && [ "$MODE" = "add" ]; then
    echo "  <localfile>" >> $NEWCONFIG
    echo "    <log_format>journald</log_format>" >> $NEWCONFIG
    echo "    <location>journald</location>" >> $NEWCONFIG
    echo "  </localfile>" >> $NEWCONFIG
    echo "" >> $NEWCONFIG
  fi

  OLD_IFS="$IFS"  # Save the current IFS
  IFS='
'

  for i in ${LOCALFILES_TMP}; do
      field1=$(echo $i | cut -d\: -f1)
      field2=$(echo $i | cut -d\: -f2)
      field3=$(echo $i | cut -d\: -f3)
      if [ "X$field1" = "Xskip_check_exist" ]; then
          SKIP_CHECK_FILE="yes"
          LOG_FORMAT="$field2"
          FILE="$field3"
      else
          SKIP_CHECK_FILE="no"
          LOG_FORMAT="$field1"
          FILE="$field2"
      fi

      # Check installation directory
      if [ $(echo $FILE | grep "INSTALL_DIR") ]; then
        FILE=$(echo $FILE | sed -e "s|INSTALL_DIR|${INSTALLDIR}|g")
      fi

      # If journald is not available, change the log_format from '[!journald] ${log_type}' to '${log_type}'
      NEGATE_JOURNALD=$(echo "$LOG_FORMAT" | grep "\[!journald\] ")
      if [ "X$HAS_JOURNALD" = "X" ]; then
        if [ -n "$NEGATE_JOURNALD" ]; then
          LOG_FORMAT=$(echo "$LOG_FORMAT" | sed -e "s|\[!journald\] ||g")
        fi
      # If journald is available, skip if LOG_FORMAT start with '[!journald]'
      else
        if [ -n "$NEGATE_JOURNALD" ]; then
          continue
        fi
      fi

      # If log file present or skip file
      if [ -f "$FILE" ] || [ "X$SKIP_CHECK_FILE" = "Xyes" ]; then
        # Print
        if [ "$MODE" = "echo" ]; then
            case "$FILE" in
                */logs/active-responses.log|*/dpkg.log)
                    ;;
                *)
                    echo "    -- $FILE"
                    ;;
            esac
        # Add to the configuration file
        elif [ "$MODE" = "add" ]; then
          echo "  <localfile>" >> $NEWCONFIG
          if [ "$FILE" = "snort" ]; then
            head -n 1 $FILE|grep "\[**\] "|grep -v "Classification:" > /dev/null
            if [ $? = 0 ]; then
              echo "    <log_format>snort-full</log_format>" >> $NEWCONFIG
            else
              echo "    <log_format>snort-fast</log_format>" >> $NEWCONFIG
            fi
          else
            echo "    <log_format>$LOG_FORMAT</log_format>" >> $NEWCONFIG
          fi
          echo "    <location>$FILE</location>" >>$NEWCONFIG
          echo "  </localfile>" >> $NEWCONFIG
          echo "" >> $NEWCONFIG
        fi
      fi
  done
  IFS="$OLD_IFS"  # Restore the IFS

  WriteLogBlocks "$MODE"
}

##########
# WriteLogBlocks <mode>
# Each localfile-logs/*.xml file holds one <localfile> block, for sources that need more than a log
# format and a location. The block is written as is when the file in its <location> exists. The
# installer summary does not list them.
##########
WriteLogBlocks()
{
    [ "$1" = "add" ] || return 0

    for _lb_file in ${LOCALFILES_BLOCKS}; do
        [ -f "${_lb_file}" ] || continue

        _lb_location=""
        while IFS= read -r _lb_line || [ -n "${_lb_line}" ]; do
            case "${_lb_line}" in
                *"<location>"*"</location>"*)
                    _lb_location="${_lb_line#*"<location>"}"
                    _lb_location="${_lb_location%%"</location>"*}"
                    break
                    ;;
            esac
        done < "${_lb_file}"

        if [ -z "${_lb_location}" ] || [ ! -f "${_lb_location}" ]; then
            continue
        fi

        cat "${_lb_file}" >> $NEWCONFIG
        echo "" >> $NEWCONFIG
    done
}

##########
# ReplaceAll <text> <from> <to>
# Sets REPLACE_ALL_RESULT to <text> with every occurrence of <from> replaced by <to>, left to right.
# Plain strings: nothing in <from> or <to> is a pattern. The package scripts run the configuration
# generator on hosts that may not have sed, so its substitutions are done here, in the shell.
##########
ReplaceAll()
{
    _ra_rest="$1"
    _ra_done=""
    if [ -n "$2" ]; then
        while :; do
            case "$_ra_rest" in
                *"$2"*)
                    _ra_done="${_ra_done}${_ra_rest%%"$2"*}$3"
                    _ra_rest="${_ra_rest#*"$2"}"
                    ;;
                *)
                    break
                    ;;
            esac
        done
    fi
    REPLACE_ALL_RESULT="${_ra_done}${_ra_rest}"
}

##########
# SubstituteFile <file> [<from> <to>]...
# Prints <file> with each pair replaced in turn, as `sed -e 's|from|to|g' ... <file>` printed it,
# trailing newlines included (the content never goes through a command substitution on the way out).
##########
SubstituteFile()
{
    _sf_text=$(cat "$1" && echo x) || return 1
    _sf_text="${_sf_text%x}"
    shift
    while [ "$#" -ge 2 ]; do
        ReplaceAll "$_sf_text" "$1" "$2"
        _sf_text="$REPLACE_ALL_RESULT"
        shift 2
    done
    printf '%s' "$_sf_text"
}

##########
# SetHeaders() 1-agent|manager
##########
SetHeaders()
{
    if [ "$DIST_VER" = "0" ]; then
        HEADER_DIST_VERSION=""
    elif [ "$DIST_SUBVER" = "0" ]; then
        HEADER_DIST_VERSION="${DIST_VER}"
    else
        HEADER_DIST_VERSION="${DIST_VER}.${DIST_SUBVER}"
    fi
    SubstituteFile "$HEADER_TEMPLATE" TYPE "$1" DISTRIBUTION "${DIST_NAME}" VERSION "${HEADER_DIST_VERSION}"
}

##########
# GenerateService() $1=template
##########
GenerateService()
{
    SERVICE_TEMPLATE=./src/init/templates/${1}
    if [ "X${INSTYPE}" = "Xmanager" ]; then
        sed -e "s|WAZUH_HOME_TMP|${INSTALLDIR}|g" \
            -e "s|/bin/wazuh-control|/bin/wazuh-manager-control|g" \
            ${SERVICE_TEMPLATE}
    else
        sed "s|WAZUH_HOME_TMP|${INSTALLDIR}|g" ${SERVICE_TEMPLATE}
    fi
}
##########
# WriteAgent() $1="no_locafiles" or empty
##########
WriteAgent()
{
    NO_LOCALFILES=$1

    HEADERS=$(SetHeaders "Agent")
    echo "$HEADERS" > $NEWCONFIG
    echo "" >> $NEWCONFIG

    echo "<ossec_config>" >> $NEWCONFIG
    # <client> is renamed to <agent> in 5.x; the inner block stays <manager>.
    echo "  <agent>" >> $NEWCONFIG
    echo "    <manager>" >> $NEWCONFIG

    # <endpoint> carries the whole connection target, composed from install.sh's own
    # $SERVER_IP/$HNAME prompt. A source install therefore names its manager here and is
    # registered afterwards by running wazuh-agent-auth with a token (install.sh prints the
    # command): the install itself carries none, and a token is the only registration path
    # there is.
    AGENT_ENDPOINT="$SERVER_IP"
    if [ "X${HNAME}" != "X" ]; then
      AGENT_ENDPOINT="$HNAME"
    fi

    # A bare IPv6 literal needs bracketing, or its trailing group reads as a port. Already
    # bracketed values must be left alone, or "[2001:db8::1]" becomes "[[2001:db8::1]]" and the
    # agent will not start.
    case "${AGENT_ENDPOINT}" in
      \[*) ;;
      *:*:*) AGENT_ENDPOINT="[${AGENT_ENDPOINT}]" ;;
    esac

    echo "      <endpoint>${AGENT_ENDPOINT}</endpoint>" >> $NEWCONFIG
    echo "    </manager>" >> $NEWCONFIG
    if [ "X${USER_AGENT_CONFIG_PROFILE}" != "X" ]; then
         PROFILE=${USER_AGENT_CONFIG_PROFILE}
         echo "    <config-profile>$PROFILE</config-profile>" >> $NEWCONFIG
    else
      if [ "$DIST_VER" = "0" ]; then
        echo "    <config-profile>$DIST_NAME</config-profile>" >> $NEWCONFIG
      else
        if [ "$DIST_SUBVER" = "0" ]; then
          echo "    <config-profile>$DIST_NAME, $DIST_NAME$DIST_VER</config-profile>" >> $NEWCONFIG
        else
          echo "    <config-profile>$DIST_NAME, $DIST_NAME$DIST_VER, $DIST_NAME$DIST_VER.$DIST_SUBVER</config-profile>" >> $NEWCONFIG
        fi
      fi
    fi
    echo "  </agent>" >> $NEWCONFIG
    echo "" >> $NEWCONFIG

    # Rootcheck
    WriteRootcheck "agent"

    # Syscollector configuration
    WriteSyscollector "agent"

    # Configuration assessment configuration
    WriteConfigurationAssessment

    # Syscheck
    WriteSyscheck "agent"

    # Write the log files
    if [ "X${NO_LOCALFILES}" = "X" ]; then
      echo "  <!-- Log analysis -->" >> $NEWCONFIG
      WriteLogs "add"
    else
      echo "  <!-- Log analysis -->" >> $NEWCONFIG
    fi

    # Localfile commands
    LOCALFILE_COMMANDS_TEMPLATE=$(GetTemplate "localfile-commands.agent.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
    if [ "$LOCALFILE_COMMANDS_TEMPLATE" = "ERROR_NOT_FOUND" ]; then
      LOCALFILE_COMMANDS_TEMPLATE=$(GetTemplate "localfile-commands.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
    fi
    cat ${LOCALFILE_COMMANDS_TEMPLATE} >> $NEWCONFIG
    echo "" >> $NEWCONFIG

    # Localfile extra
    LOCALFILE_EXTRA_TEMPLATE=$(GetTemplate "localfile-extra.agent.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
    if [ "$LOCALFILE_EXTRA_TEMPLATE" = "ERROR_NOT_FOUND" ]; then
      LOCALFILE_EXTRA_TEMPLATE=$(GetTemplate "localfile-extra.template" ${DIST_NAME} ${DIST_VER} ${DIST_SUBVER})
    fi
    if [ ! "$LOCALFILE_EXTRA_TEMPLATE" = "ERROR_NOT_FOUND" ]; then
      cat ${LOCALFILE_EXTRA_TEMPLATE} >> $NEWCONFIG
      echo "" >> $NEWCONFIG
    fi

    echo "  <!-- Active response -->" >> $NEWCONFIG

    echo "  <active-response>" >> $NEWCONFIG
    if [ "X$ACTIVERESPONSE" = "Xyes" ]; then
        echo "    <disabled>no</disabled>" >> $NEWCONFIG
    else
        echo "    <disabled>yes</disabled>" >> $NEWCONFIG
    fi
    echo "    <ca_store>etc/wpk_root.pem</ca_store>" >> $NEWCONFIG

    if [ -n "$CA_STORE" ]
    then
        echo "    <ca_store>${CA_STORE}</ca_store>" >> $NEWCONFIG
    fi

    echo "    <ca_verification>yes</ca_verification>" >> $NEWCONFIG
    echo "  </active-response>" >> $NEWCONFIG
    echo "" >> $NEWCONFIG

    # Logging format
    cat ${LOGGING_TEMPLATE} >> $NEWCONFIG
    echo "" >> $NEWCONFIG

    echo "</ossec_config>" >> $NEWCONFIG
}


##########
# Validation helpers for the WAZUH_REMOTE_* installation variables.
# Each check is skipped when the variable is empty (the default is used).
# On an invalid value the whole generation exits so that no configuration
# is ever written with a bad value.
##########
RemoteVarError()
{
    echo "ERROR: Invalid value '$2' for installation variable $1: $3" >&2
    # $NEWCONFIG is always a scratch file (./wazuh.conf.temp for the generator,
    # ./etc/wazuh.mc for install.sh), consumed only after a complete write.
    rm -f "$NEWCONFIG"
    exit 1
}

CheckRemoteXmlSafe()
{
    [ -z "$2" ] && return 0
    case "$2" in
        *[\&\<\>\"\']*)
            RemoteVarError "$1" "$2" "the characters & < > \" ' are not allowed";;
    esac
}

# A TLS file the credential check judges must lie directly in ${CONF_DIR}/certs, named by an
# absolute path with no empty, "." or ".." component: the rule of certs_name() in
# init/credentials/wazuh-manager-resolve-credentials.py, which refuses every start otherwise.
CheckRemoteCertsPath()
{
    [ -z "$2" ] && return 0
    case "$2" in
        "${CONF_DIR}/certs/"*)
            case "${2#"${CONF_DIR}/certs/"}" in
                ''|.|..|*/*) ;;
                *) return 0;;
            esac
            ;;
    esac
    RemoteVarError "$1" "$2" "expected an absolute path to a file directly in ${CONF_DIR}/certs (the start refuses any other location)"
}

CheckRemotePort()
{
    [ -z "$2" ] && return 0
    case "$2" in
        *[!0-9]*)
            RemoteVarError "$1" "$2" "expected a port number (1-65535)";;
    esac
    if [ "$2" -lt 1 ] || [ "$2" -gt 65535 ]; then
        RemoteVarError "$1" "$2" "expected a port number (1-65535)"
    fi
}

CheckRemoteYesNo()
{
    [ -z "$2" ] && return 0
    case "$2" in
        yes|no) ;;
        *) RemoteVarError "$1" "$2" "expected 'yes' or 'no'";;
    esac
}

CheckRemoteIP()
{
    [ -z "$2" ] && return 0
    case "$2" in
        *:*)
            # IPv6: hex digits and colons only.
            case "$2" in
                *[!0-9a-fA-F:]*) RemoteVarError "$1" "$2" "expected a valid IP address";;
            esac
            ;;
        *.*.*.*)
            OLD_IFS="$IFS"; IFS='.'
            set -- "$1" "$2" $2
            IFS="$OLD_IFS"
            if [ "$#" != 6 ]; then
                RemoteVarError "$1" "$2" "expected a valid IP address"
            fi
            for OCTET in "$3" "$4" "$5" "$6"; do
                case "$OCTET" in
                    ''|*[!0-9]*) RemoteVarError "$1" "$2" "expected a valid IP address";;
                esac
                if [ "$OCTET" -gt 255 ]; then
                    RemoteVarError "$1" "$2" "expected a valid IP address"
                fi
            done
            ;;
        *) RemoteVarError "$1" "$2" "expected a valid IP address";;
    esac
}

CheckRemoteProtocol()
{
    [ -z "$2" ] && return 0
    OLD_IFS="$IFS"; IFS=','
    for PROTO_WORD in $2; do
        case "$PROTO_WORD" in
            tcp|udp) ;;
            *) IFS="$OLD_IFS"; RemoteVarError "$1" "$2" "expected 'tcp', 'udp' or a comma-separated combination";;
        esac
    done
    IFS="$OLD_IFS"
}

CheckRemoteTime()
{
    [ -z "$2" ] && return 0
    TIME_NUM=${2%%[!0-9]*}
    TIME_UNIT=${2#"$TIME_NUM"}
    # Leading zeros aside, the digit count is capped per unit as the configuration schema does
    # (at most 999999999 seconds), so no reader overflows and the shell test below cannot either.
    TIME_DIGITS=${TIME_NUM#"${TIME_NUM%%[!0]*}"}
    case "$TIME_UNIT" in
        ''|s) TIME_MAX_DIGITS=9 ;;
        m) TIME_MAX_DIGITS=7 ;;
        h) TIME_MAX_DIGITS=5 ;;
        d) TIME_MAX_DIGITS=4 ;;
        w) TIME_MAX_DIGITS=3 ;;
        # Units as accepted by w_parse_time(): lowercase only, weeks included.
        *) RemoteVarError "$1" "$2" "expected a positive number with an optional time unit (s, m, h, d, w)";;
    esac
    if [ -z "$TIME_DIGITS" ] || [ ${#TIME_DIGITS} -gt $TIME_MAX_DIGITS ]; then
        RemoteVarError "$1" "$2" "expected a positive number with an optional time unit (s, m, h, d, w), at most 999999999 seconds"
    fi
}

CheckRemoteSize()
{
    [ -z "$2" ] && return 0
    SIZE_NUM=${2%%[!0-9]*}
    SIZE_UNIT=${2#"$SIZE_NUM"}
    # Leading zeros aside, the value is capped at 1G (1073741824 bytes) in every unit, as the
    # configuration schema does: the digit count first, so the numeric test never overflows.
    SIZE_DIGITS=${SIZE_NUM#"${SIZE_NUM%%[!0]*}"}
    case "$SIZE_UNIT" in
        ''|[Bb]) SIZE_LIMIT=1073741824 ;;
        [Kk]) SIZE_LIMIT=1048576 ;;
        [Mm]) SIZE_LIMIT=1024 ;;
        [Gg]) SIZE_LIMIT=1 ;;
        *) RemoteVarError "$1" "$2" "expected a positive size with an optional unit (B, K, M, G)";;
    esac
    if [ -z "$SIZE_DIGITS" ] || [ ${#SIZE_DIGITS} -gt ${#SIZE_LIMIT} ] || [ "$SIZE_DIGITS" -gt "$SIZE_LIMIT" ]; then
        RemoteVarError "$1" "$2" "expected a positive size of at most 1G (1073741824 bytes) with an optional unit (B, K, M, G)"
    fi
}

# Mirrors w_remoted_validate_global_prefix() in src/config/src/remote-config.c exactly, so a
# bad value aborts BEFORE any side effect instead of producing a configuration the service
# then refuses to start with: leading '/', charset [A-Za-z0-9._~/-] (no '%': the prefix is
# compared byte-exactly against the wire target, never percent-decoded), no empty ('//') and
# no '.'/'..' segments (proxies dot-normalize request paths), at most 255 characters.
# '/' alone is the explicit identity value (endpoints served unprefixed).
CheckRemotePrefix()
{
    [ -z "$2" ] && return 0
    case "$2" in
        /*) ;;
        *) RemoteVarError "$1" "$2" "expected a URL path starting with '/'";;
    esac
    case "$2" in
        *//*) RemoteVarError "$1" "$2" "empty path segments ('//') are not allowed";;
    esac
    case "$2" in
        *[!A-Za-z0-9._~/-]*) RemoteVarError "$1" "$2" "allowed characters are A-Z a-z 0-9 . _ ~ - /";;
    esac
    case "${2}/" in
        */./*|*/../*) RemoteVarError "$1" "$2" "'.' and '..' path segments are not allowed";;
    esac
    if [ ${#2} -gt 255 ]; then
        RemoteVarError "$1" "$2" "maximum length is 255 characters"
    fi
}

##########
# ValidateRemoteVars()
# Idempotent: install.sh validates up front, before any side effect, while the
# package flows reach it through WriteRemote().
##########
ValidateRemoteVars()
{
    if [ "X${REMOTE_VARS_VALIDATED}" = "Xyes" ]; then
        return 0
    fi
    REMOTE_VARS_VALIDATED="yes"

    for REMOTE_VAR_NAME in WAZUH_REMOTE_HTTPS_CERTIFICATE WAZUH_REMOTE_HTTPS_KEY \
                           WAZUH_REMOTE_HTTPS_CA WAZUH_REMOTE_HTTPS_CA_CERTIFICATE \
                           WAZUH_REMOTE_HTTPS_CIPHERS WAZUH_REMOTE_HTTPS_GROUPS \
                           WAZUH_REMOTE_HTTPS_GLOBAL_PREFIX; do
        eval "REMOTE_VAR_VALUE=\${${REMOTE_VAR_NAME}}"
        CheckRemoteXmlSafe "$REMOTE_VAR_NAME" "$REMOTE_VAR_VALUE"
    done

    for REMOTE_VAR_NAME in WAZUH_REMOTE_HTTPS_CERTIFICATE WAZUH_REMOTE_HTTPS_KEY \
                           WAZUH_REMOTE_HTTPS_CA_CERTIFICATE; do
        eval "REMOTE_VAR_VALUE=\${${REMOTE_VAR_NAME}}"
        CheckRemoteCertsPath "$REMOTE_VAR_NAME" "$REMOTE_VAR_VALUE"
    done

    CheckRemotePort "WAZUH_REMOTE_HTTPS_PORT" "${WAZUH_REMOTE_HTTPS_PORT}"
    CheckRemoteIP "WAZUH_REMOTE_HTTPS_BIND_ADDR" "${WAZUH_REMOTE_HTTPS_BIND_ADDR}"
    CheckRemotePrefix "WAZUH_REMOTE_HTTPS_GLOBAL_PREFIX" "${WAZUH_REMOTE_HTTPS_GLOBAL_PREFIX}"
    CheckRemoteSize "WAZUH_REMOTE_HTTPS_MAX_BODY_SIZE" "${WAZUH_REMOTE_HTTPS_MAX_BODY_SIZE}"
    CheckRemoteYesNo "WAZUH_REMOTE_HTTPS_DUAL_STACK" "${WAZUH_REMOTE_HTTPS_DUAL_STACK}"

    case "${WAZUH_REMOTE_HTTPS_VERIFICATION_MODE}" in
        ''|none|certificate|full) ;;
        *) RemoteVarError "WAZUH_REMOTE_HTTPS_VERIFICATION_MODE" "${WAZUH_REMOTE_HTTPS_VERIFICATION_MODE}" "expected 'none', 'certificate' or 'full'";;
    esac

    # Both paths travel together: the listener loads the pair as a unit, so a custom
    # certificate with the default key location (or vice versa) is a misconfiguration.
    if [ -n "${WAZUH_REMOTE_HTTPS_CERTIFICATE}" ] && [ -z "${WAZUH_REMOTE_HTTPS_KEY}" ]; then
        RemoteVarError "WAZUH_REMOTE_HTTPS_CERTIFICATE" "${WAZUH_REMOTE_HTTPS_CERTIFICATE}" "WAZUH_REMOTE_HTTPS_KEY is required when a custom certificate is provided"
    fi

    if [ -n "${WAZUH_REMOTE_HTTPS_KEY}" ] && [ -z "${WAZUH_REMOTE_HTTPS_CERTIFICATE}" ]; then
        RemoteVarError "WAZUH_REMOTE_HTTPS_KEY" "${WAZUH_REMOTE_HTTPS_KEY}" "WAZUH_REMOTE_HTTPS_CERTIFICATE is required when a custom private key is provided"
    fi

    case "${WAZUH_REMOTE_HTTPS_VERIFICATION_MODE}" in
        certificate|full)
            if [ -z "${WAZUH_REMOTE_HTTPS_CA}" ]; then
                RemoteVarError "WAZUH_REMOTE_HTTPS_VERIFICATION_MODE" "${WAZUH_REMOTE_HTTPS_VERIFICATION_MODE}" "WAZUH_REMOTE_HTTPS_CA is required when certificate verification is enabled"
            fi
            ;;
    esac

    if [ -n "${WAZUH_REMOTE_HTTPS_DUAL_STACK}" ]; then
        case "${WAZUH_REMOTE_HTTPS_BIND_ADDR}" in
            *:*) ;;
            *) echo "WARNING: WAZUH_REMOTE_HTTPS_DUAL_STACK only applies to an IPv6 WAZUH_REMOTE_HTTPS_BIND_ADDR; the option will be ignored at runtime." >&2;;
        esac
    fi

    CheckRemoteYesNo "WAZUH_REMOTE_LEGACY_ENABLED" "${WAZUH_REMOTE_LEGACY_ENABLED}"
    CheckRemotePort "WAZUH_REMOTE_LEGACY_PORT" "${WAZUH_REMOTE_LEGACY_PORT}"
    CheckRemoteProtocol "WAZUH_REMOTE_LEGACY_PROTOCOL" "${WAZUH_REMOTE_LEGACY_PROTOCOL}"
    CheckRemoteYesNo "WAZUH_REMOTE_LEGACY_IPV6" "${WAZUH_REMOTE_LEGACY_IPV6}"
    CheckRemoteIP "WAZUH_REMOTE_LEGACY_LOCAL_IP" "${WAZUH_REMOTE_LEGACY_LOCAL_IP}"
    CheckRemoteTime "WAZUH_REMOTE_LEGACY_RIDS_CLOSING_TIME" "${WAZUH_REMOTE_LEGACY_RIDS_CLOSING_TIME}"

    case "${WAZUH_REMOTE_LEGACY_QUEUE_SIZE}" in
        '') ;;
        *[!0-9]*|0) RemoteVarError "WAZUH_REMOTE_LEGACY_QUEUE_SIZE" "${WAZUH_REMOTE_LEGACY_QUEUE_SIZE}" "expected a positive integer";;
    esac

    if [ -n "${WAZUH_REMOTE_LEGACY_CONNECTION_OVERTAKE_TIME}" ]; then
        case "${WAZUH_REMOTE_LEGACY_CONNECTION_OVERTAKE_TIME}" in
            *[!0-9]*) RemoteVarError "WAZUH_REMOTE_LEGACY_CONNECTION_OVERTAKE_TIME" "${WAZUH_REMOTE_LEGACY_CONNECTION_OVERTAKE_TIME}" "expected a number of seconds (0-3600)";;
        esac
        if [ "${WAZUH_REMOTE_LEGACY_CONNECTION_OVERTAKE_TIME}" -gt 3600 ]; then
            RemoteVarError "WAZUH_REMOTE_LEGACY_CONNECTION_OVERTAKE_TIME" "${WAZUH_REMOTE_LEGACY_CONNECTION_OVERTAKE_TIME}" "expected a number of seconds (0-3600)"
        fi
    fi

    CheckRemoteYesNo "WAZUH_REMOTE_AGENTS_ALLOW_HIGHER_VERSIONS" "${WAZUH_REMOTE_AGENTS_ALLOW_HIGHER_VERSIONS}"
}

##########
# WriteRemote()
# Writes the <remote> block. Every value can be customized at installation
# time through the WAZUH_REMOTE_* variables; options with no built-in
# default are only written when their variable is set.
##########
WriteRemote()
{
    ValidateRemoteVars

    echo "  <remote>" >> $NEWCONFIG
    echo "    <https>" >> $NEWCONFIG
    echo "      <port>${WAZUH_REMOTE_HTTPS_PORT:-1517}</port>" >> $NEWCONFIG
    echo "      <bind_addr>${WAZUH_REMOTE_HTTPS_BIND_ADDR:-0.0.0.0}</bind_addr>" >> $NEWCONFIG
    echo "      <global_prefix>${WAZUH_REMOTE_HTTPS_GLOBAL_PREFIX:-/wazuh-manager/}</global_prefix>" >> $NEWCONFIG
    echo "      <certificate>${WAZUH_REMOTE_HTTPS_CERTIFICATE:-${CONF_DIR}/certs/remoted.pem}</certificate>" >> $NEWCONFIG
    echo "      <key>${WAZUH_REMOTE_HTTPS_KEY:-${CONF_DIR}/certs/remoted-key.pem}</key>" >> $NEWCONFIG
    echo "      <ca_certificate>${WAZUH_REMOTE_HTTPS_CA_CERTIFICATE:-${CONF_DIR}/certs/root-ca.pem}</ca_certificate>" >> $NEWCONFIG
    if [ -n "${WAZUH_REMOTE_HTTPS_CA}" ]; then
        echo "      <ca>${WAZUH_REMOTE_HTTPS_CA}</ca>" >> $NEWCONFIG
    fi
    if [ -n "${WAZUH_REMOTE_HTTPS_VERIFICATION_MODE}" ]; then
        echo "      <verification_mode>${WAZUH_REMOTE_HTTPS_VERIFICATION_MODE}</verification_mode>" >> $NEWCONFIG
    fi
    if [ -n "${WAZUH_REMOTE_HTTPS_CIPHERS}" ]; then
        echo "      <ciphers>${WAZUH_REMOTE_HTTPS_CIPHERS}</ciphers>" >> $NEWCONFIG
    fi
    if [ -n "${WAZUH_REMOTE_HTTPS_GROUPS}" ]; then
        echo "      <groups>${WAZUH_REMOTE_HTTPS_GROUPS}</groups>" >> $NEWCONFIG
    fi
    if [ -n "${WAZUH_REMOTE_HTTPS_MAX_BODY_SIZE}" ]; then
        echo "      <max_body_size>${WAZUH_REMOTE_HTTPS_MAX_BODY_SIZE}</max_body_size>" >> $NEWCONFIG
    fi
    if [ -n "${WAZUH_REMOTE_HTTPS_DUAL_STACK}" ]; then
        echo "      <dual_stack>${WAZUH_REMOTE_HTTPS_DUAL_STACK}</dual_stack>" >> $NEWCONFIG
    fi
    echo "    </https>" >> $NEWCONFIG
    echo "" >> $NEWCONFIG
    echo "    <legacy>" >> $NEWCONFIG
    echo "      <enabled>${WAZUH_REMOTE_LEGACY_ENABLED:-yes}</enabled>" >> $NEWCONFIG
    echo "      <port>${WAZUH_REMOTE_LEGACY_PORT:-1514}</port>" >> $NEWCONFIG
    echo "      <protocol>${WAZUH_REMOTE_LEGACY_PROTOCOL:-tcp}</protocol>" >> $NEWCONFIG
    if [ -n "${WAZUH_REMOTE_LEGACY_IPV6}" ]; then
        echo "      <ipv6>${WAZUH_REMOTE_LEGACY_IPV6}</ipv6>" >> $NEWCONFIG
    fi
    # With an IPv6 listener and no explicit address, local_ip is left out so
    # that remoted applies its own IPv6 default instead of 0.0.0.0.
    if [ -n "${WAZUH_REMOTE_LEGACY_LOCAL_IP}" ] || [ "X${WAZUH_REMOTE_LEGACY_IPV6}" != "Xyes" ]; then
        echo "      <local_ip>${WAZUH_REMOTE_LEGACY_LOCAL_IP:-0.0.0.0}</local_ip>" >> $NEWCONFIG
    fi
    echo "      <queue_size>${WAZUH_REMOTE_LEGACY_QUEUE_SIZE:-131072}</queue_size>" >> $NEWCONFIG
    if [ -n "${WAZUH_REMOTE_LEGACY_RIDS_CLOSING_TIME}" ]; then
        echo "      <rids_closing_time>${WAZUH_REMOTE_LEGACY_RIDS_CLOSING_TIME}</rids_closing_time>" >> $NEWCONFIG
    fi
    if [ -n "${WAZUH_REMOTE_LEGACY_CONNECTION_OVERTAKE_TIME}" ]; then
        echo "      <connection_overtake_time>${WAZUH_REMOTE_LEGACY_CONNECTION_OVERTAKE_TIME}</connection_overtake_time>" >> $NEWCONFIG
    fi
    echo "    </legacy>" >> $NEWCONFIG
    echo "" >> $NEWCONFIG
    echo "    <agents>" >> $NEWCONFIG
    echo "      <allow_higher_versions>${WAZUH_REMOTE_AGENTS_ALLOW_HIGHER_VERSIONS:-no}</allow_higher_versions>" >> $NEWCONFIG
    echo "    </agents>" >> $NEWCONFIG
    echo "  </remote>" >> $NEWCONFIG
}

##########
# WriteManager() $1="no_locafiles" or empty
##########
WriteManager()
{
    NO_LOCALFILES=$1

    HEADERS=$(SetHeaders "Manager")
    echo "$HEADERS" > $NEWCONFIG
    echo "" >> $NEWCONFIG

    echo "<wazuh_config>" >> $NEWCONFIG

    GLOBAL_CONTENT=$(cat ${GLOBAL_TEMPLATE})

    echo "$GLOBAL_CONTENT" >> $NEWCONFIG
    echo "" >> $NEWCONFIG

    # Logging format
    cat ${LOGGING_TEMPLATE} >> $NEWCONFIG
    echo "" >> $NEWCONFIG

    WriteRemote
    echo "" >> $NEWCONFIG

    # Vulnerability Detector
    cat ${VULN_TEMPLATE} >> $NEWCONFIG
    echo "" >> $NEWCONFIG

    # Indexer
    cat ${INDEXER_TEMPLATE} >> $NEWCONFIG
    echo "" >> $NEWCONFIG

    # Writting auth configuration
    if [ "X${AUTHD}" = "Xyes" ]; then
        # Same custom-certificate override WriteRemote()'s <https> block already honors (see
        # SetCertsOwnership() above): authd's <ssl_manager_cert>/<ssl_manager_key> must point
        # at whatever file the manager's HTTPS listener actually loads, or authd fails to start
        # (ENOENT) whenever a custom certificate is supplied -- auth.template's cert paths used
        # to stay hardcoded to the default certs/remoted.pem regardless.
        WAZUH_AUTHD_SSL_MANAGER_CERT="${WAZUH_REMOTE_HTTPS_CERTIFICATE:-${CONF_DIR}/certs/remoted.pem}"
        WAZUH_AUTHD_SSL_MANAGER_KEY="${WAZUH_REMOTE_HTTPS_KEY:-${CONF_DIR}/certs/remoted-key.pem}"
        SubstituteFile "${AUTH_TEMPLATE}" \
            '${INSTALLDIR}' "$INSTALLDIR" \
            '${WAZUH_AUTHD_SSL_MANAGER_CERT}' "$WAZUH_AUTHD_SSL_MANAGER_CERT" \
            '${WAZUH_AUTHD_SSL_MANAGER_KEY}' "$WAZUH_AUTHD_SSL_MANAGER_KEY" >> $NEWCONFIG
        echo "" >> $NEWCONFIG
    else
        DisableAuthd
    fi

    # 16 random bytes as 32 hex digits, with coreutils only.
    CLUSTER_KEY=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
    # Writting cluster configuration
    SubstituteFile "${CLUSTER_TEMPLATE}" '${CLUSTER_KEY}' "$CLUSTER_KEY" >> $NEWCONFIG
    echo "" >> $NEWCONFIG

    echo "</wazuh_config>" >> $NEWCONFIG

}

InstallCommon()
{
  WAZUH_GROUP='wazuh'
  WAZUH_USER='wazuh'
  INSTALL="install"

  if [ ${INSTYPE} = 'manager' ]; then
      WAZUH_GROUP='wazuh-manager'
      WAZUH_USER='wazuh-manager'
      WAZUH_CONTROL_SRC='./init/wazuh-server.sh'
      WAZUH_CONF_SRC='../etc/wazuh-manager.conf'
  elif [ ${INSTYPE} = 'agent' ]; then
      WAZUH_CONTROL_SRC='./init/wazuh-client.sh'
      WAZUH_CONF_SRC='../etc/ossec-agent.conf'
  fi

  # The configuration directory: fixed for the manager (CONF_DIR, see shared.sh), under the
  # installation directory for the agent.
  if [ ${INSTYPE} = 'manager' ]; then
      ETC_DIR="${CONF_DIR}"
  else
      ETC_DIR="${INSTALLDIR}/etc"
  fi

  if [ ${INSTYPE} = 'manager' ]; then
      WAZUH_CONF="wazuh-manager.conf"
      WAZUH_LOGFILE="wazuh-manager.log"
      WAZUH_LOGJSON="wazuh-manager.json"
  else
      WAZUH_CONF="ossec.conf"
      WAZUH_LOGFILE="ossec.log"
      WAZUH_LOGJSON="ossec.json"
  fi

  ./init/adduser.sh ${WAZUH_USER} ${WAZUH_GROUP} ${INSTALLDIR}

  ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/

  # Install VERSION.json and append commit id if any
  ${INSTALL} -m 440 -o root -g ${WAZUH_GROUP} ../VERSION.json ${INSTALLDIR}/VERSION.json

  ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/logs
  ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/logs/wazuh
  # Create the log files only when absent: an update must not truncate the
  # running history (installing /dev/null over them would empty them).
  LOG_FILES="${WAZUH_LOGFILE} ${WAZUH_LOGJSON}"
  if [ ${INSTYPE} = 'agent' ]; then
      LOG_FILES="${LOG_FILES} active-responses.log"
  fi
  for LOG_FILE in ${LOG_FILES}; do
      if [ ! -e ${INSTALLDIR}/logs/${LOG_FILE} ] && [ ! -L ${INSTALLDIR}/logs/${LOG_FILE} ]; then
          ${INSTALL} -m 0660 -o ${WAZUH_USER} -g ${WAZUH_GROUP} /dev/null ${INSTALLDIR}/logs/${LOG_FILE}
      fi
  done

    if [ ${INSTYPE} = 'agent' ]; then
        ${INSTALL} -d -m 0750 -o root -g 0 ${INSTALLDIR}/bin
    else
        ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/bin
    fi

  ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/lib

    if [ ${NUNAME} = 'Darwin' ]
    then
        if [ -f build/lib/libwazuhext.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libwazuhext.dylib ${INSTALLDIR}/lib
        fi
    elif [ -f build/lib/libwazuhext.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libwazuhext.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libwazuhext.so
        fi
    fi

    if [ ${NUNAME} = 'Darwin' ]
    then
        if [ -f build/lib/libdbsync.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libdbsync.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libdbsync.dylib ${INSTALLDIR}/lib/libdbsync.dylib
        fi
        if [ -f build/lib/libagent_sync_protocol.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libagent_sync_protocol.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libagent_sync_protocol.dylib ${INSTALLDIR}/lib/libagent_sync_protocol.dylib
        fi
        if [ -f build/lib/libagent_metadata.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libagent_metadata.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libagent_metadata.dylib ${INSTALLDIR}/lib/libagent_metadata.dylib
        fi
        if [ -f build/lib/libhttps_client.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libhttps_client.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libhttps_client.dylib ${INSTALLDIR}/lib/libhttps_client.dylib
        fi
    elif [ -f build/lib/libdbsync.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libdbsync.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libdbsync.so
        fi
    fi
    if [ -f build/lib/libagent_sync_protocol.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libagent_sync_protocol.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libagent_sync_protocol.so
        fi
    fi
    if [ -f build/lib/libagent_metadata.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libagent_metadata.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libagent_metadata.so
        fi
    fi
    if [ -f build/lib/libhttps_client.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libhttps_client.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libhttps_client.so
        fi
    fi

    if [ ${NUNAME} = 'Darwin' ]
    then
        if [ -f build/lib/libschema_validator.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libschema_validator.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libschema_validator.dylib ${INSTALLDIR}/lib/libschema_validator.dylib
        fi
    elif [ -f build/lib/libschema_validator.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libschema_validator.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libschema_validator.so
        fi
    fi

    if [ ${NUNAME} = 'Darwin' ]
    then
        if [ -f build/lib/libsysinfo.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libsysinfo.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libsysinfo.dylib ${INSTALLDIR}/lib/libsysinfo.dylib
        fi
    elif [ -f build/lib/libsysinfo.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libsysinfo.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libsysinfo.so
        fi
    fi

    if [ ${NUNAME} = 'Darwin' ]
    then
        if [ -f build/lib/libfimdb.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libfimdb.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libfimdb.dylib ${INSTALLDIR}/lib/libfimdb.dylib
        fi
    elif [ -f build/lib/libfimdb.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libfimdb.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libfimdb.so
        fi
    fi

    if [ ${NUNAME} != 'Darwin' ]
    then
    	if [ -f build/lib/libfimebpf.so ]
    	then
       		${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libfimebpf.so ${INSTALLDIR}/lib

       		if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
       		    chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libfimebpf.so
       		fi
      fi

      if [ "X${INSTYPE}" = "Xagent" ]; then
          if [ -f external/libbpf-bootstrap/build/libbpf/libbpf.so ]
              then
                  ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} external/libbpf-bootstrap/build/libbpf/libbpf.so ${INSTALLDIR}/lib

                  if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
                      chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libbpf.so
                  fi
          fi

          # rt_file.bpf.o is the shared BPF object for host FIM whodata and
          # the container event drain, built by shared_modules/ebpf_provider
          # into build/lib/. Both consumers resolve lib/rt_file.bpf.o relative
          # to the install directory, independent of the daemon's CWD.
          # CMake copies the object shipped in libbpf-bootstrap or compiles
          # it when the toolchain is available; guard builds without an object.
          if [ -f build/lib/rt_file.bpf.o ]
              then
                  ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/rt_file.bpf.o ${INSTALLDIR}/lib

                  if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
                      chcon -t textrel_shlib_t ${INSTALLDIR}/lib/rt_file.bpf.o
                  fi
          fi

          # The container runtime security modules (#37203). Both are SHARED
          # targets that wazuh_modulesd_lib links directly, so they are
          # DT_NEEDED entries of wazuh-modulesd -- a package that ships the
          # binary without them produces a modulesd that cannot start at all,
          # not a modulesd with the feature switched off. They are built only
          # for the Linux agent (wazuh_modules/CMakeLists.txt gates the
          # subdirectories on CMAKE_SYSTEM_NAME STREQUAL "Linux" inside the
          # agent branch), which is exactly the scope of this block, and the
          # -f guard keeps a build that did not produce them from failing the
          # install.
          for CONTAINER_LIB in libcontainer_instances.so libcontainer_baseline.so
          do
              if [ -f build/lib/${CONTAINER_LIB} ]
                  then
                      ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/${CONTAINER_LIB} ${INSTALLDIR}/lib

                      if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
                          chcon -t textrel_shlib_t ${INSTALLDIR}/lib/${CONTAINER_LIB}
                      fi
              fi
          done
      fi
    fi

    if [ ${NUNAME} = 'Darwin' ]
    then
        if [ -f build/lib/libsyscollector.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libsyscollector.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libsyscollector.dylib ${INSTALLDIR}/lib/libsyscollector.dylib
            install_name_tool -change $(PWD)/build/lib/libsysinfo.dylib @rpath/../lib/libsysinfo.dylib ${INSTALLDIR}/lib/libsyscollector.dylib
            install_name_tool -change $(PWD)/build/lib/libdbsync.dylib @rpath/../lib/libdbsync.dylib ${INSTALLDIR}/lib/libsyscollector.dylib
            install_name_tool -change $(PWD)/build/lib/libagent_sync_protocol.dylib @rpath/../lib/libagent_sync_protocol.dylib ${INSTALLDIR}/lib/libsyscollector.dylib
        fi
    elif [ -f build/lib/libsyscollector.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libsyscollector.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libsyscollector.so
        fi
    fi

    if [ -f build/lib/libinventory_sync_server.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libinventory_sync_server.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libinventory_sync_server.so
        fi
    fi

    if [ -f build/lib/libkeystore_server.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libkeystore_server.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libkeystore_server.so
        fi
    fi

    if [ -f build/lib/libtask_manager.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libtask_manager.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libtask_manager.so
        fi
    fi

    if [ -f build/lib/libvulnerability_scanner.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libvulnerability_scanner.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libvulnerability_scanner.so
        fi
    fi

    if [ -f build/lib/libremoted_module.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libremoted_module.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libremoted_module.so
        fi
    fi

    if [ ${NUNAME} = 'Darwin' ]
    then
        if [ -f build/lib/libsca.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libsca.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libsca.dylib ${INSTALLDIR}/lib/libsca.dylib
        fi
    elif [ -f build/lib/libsca.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libsca.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libsca.so
        fi
    fi

    if [ ${NUNAME} = 'Darwin' ]
    then
        if [ -f build/lib/libcontainer_images.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libcontainer_images.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libcontainer_images.dylib ${INSTALLDIR}/lib/libcontainer_images.dylib
        fi
    elif [ -f build/lib/libcontainer_images.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libcontainer_images.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libcontainer_images.so
        fi
    fi

    if [ ${NUNAME} = 'Darwin' ]
    then
        if [ -f build/lib/libagent_info.dylib ]
        then
            ${INSTALL} -m 0750 -o root -g 0 build/lib/libagent_info.dylib ${INSTALLDIR}/lib
            install_name_tool -id @rpath/../lib/libagent_info.dylib ${INSTALLDIR}/lib/libagent_info.dylib
        fi
    elif [ -f build/lib/libagent_info.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libagent_info.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libagent_info.so
        fi
    fi


    if [ -f build/lib/libstdc++.so.6 ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libstdc++.so.6 ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libstdc++.so.6
        fi
    fi

    if [ -f build/lib/libgcc_s.so.1 ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libgcc_s.so.1 ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]) && [ ${DIST_VER} -le 5 ]; then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libgcc_s.so.1
        fi
    fi

  if [ "X${INSTYPE}" = "Xagent" ]; then
    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-logcollector ${INSTALLDIR}/bin
    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-syscheckd ${INSTALLDIR}/bin
    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-execd ${INSTALLDIR}/bin
    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-modulesd ${INSTALLDIR}/bin/
  else
    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-manager-modulesd ${INSTALLDIR}/bin/
    ${INSTALL} -m 4750 -o root -g ${WAZUH_GROUP} build/bin/wazuh-manager-service-control ${INSTALLDIR}/bin/
  fi
  if [ "X${INSTYPE}" = "Xmanager" ]; then
    ${INSTALL} -m 0750 -o root -g 0 ${WAZUH_CONTROL_SRC} ${INSTALLDIR}/bin/wazuh-manager-control
  else
    ${INSTALL} -m 0750 -o root -g 0 ${WAZUH_CONTROL_SRC} ${INSTALLDIR}/bin/wazuh-control
  fi

  ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue
  ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/sockets
  if [ "X${INSTYPE}" = "Xagent" ]; then
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/diff
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/agent_info
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/agent_info/db
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/fim
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/fim/db
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/syscollector
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/syscollector/db
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/sca
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/sca/db
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/container_images
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/container_images/db
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/logcollector
  fi

  if [ "X${INSTYPE}" = "Xagent" ]; then
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/ruleset
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/ruleset/sca
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles
    ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/var/wodles
  fi

  ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${ETC_DIR}

  # The manager reads the system's time zone directly; only the agent keeps its copy.
  if [ "X${INSTYPE}" = "Xagent" ]; then
    if [ -f /etc/localtime ]
    then
         ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} /etc/localtime ${INSTALLDIR}/etc
    fi

    if [ -f /etc/TIMEZONE ]; then
         ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} /etc/TIMEZONE ${INSTALLDIR}/etc/
    fi
  fi

  ${INSTALL} -d -m 1770 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/tmp

    if [ "X${INSTYPE}" = "Xagent" ]; then
        ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} -b ../etc/internal_options.conf ${INSTALLDIR}/etc/
        ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} wazuh_modules/syscollector/norm_config.json ${INSTALLDIR}/queue/syscollector
        if [ ! -f ${INSTALLDIR}/etc/local_internal_options.conf ]; then
            ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} ../etc/local_internal_options.conf ${INSTALLDIR}/etc/local_internal_options.conf
        fi
    else
        if [ ! -f ${ETC_DIR}/wazuh-manager-internal-options.conf ]; then
            ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} ../etc/wazuh-manager-internal-options.conf ${ETC_DIR}/wazuh-manager-internal-options.conf
        fi
    fi

    if [ "X${INSTYPE}" = "Xmanager" ]; then
        # JSON Schema of etc/wazuh-manager.conf, consumed by the Python framework. Product, not configuration:
        # written on every run, and the upgrade restore of /etc/wazuh-manager that follows (RestoreUpgradePreserve,
        # DEB postinst, RPM %posttrans) skips it, so every install and upgrade leaves this release's copy.
        ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} shared_modules/manager_config/schema/wazuh-manager.schema.json ${ETC_DIR}/wazuh-manager.schema.json
    fi

    if [ ! -f ${ETC_DIR}/client.keys ]; then
        if [ "X${INSTYPE}" = "Xagent" ]; then
            ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} /dev/null ${ETC_DIR}/client.keys
        else
            ${INSTALL} -m 0660 -o ${WAZUH_USER} -g ${WAZUH_GROUP} /dev/null ${ETC_DIR}/client.keys
        fi
    fi

    if [ ! -f ${ETC_DIR}/${WAZUH_CONF} ]; then
        if [ ! -f ../etc/wazuh.mc ]; then
            echo "WARNING: missing ../etc/wazuh.mc. Regenerating configuration template."
            if ! ./init/gen_wazuh.sh conf "${INSTYPE}" "${DIST_NAME}" "${DIST_VER}.${DIST_SUBVER}" "${INSTALLDIR}" > ../etc/wazuh.mc; then
                rm -f ../etc/wazuh.mc
                echo "WARNING: unable to regenerate ../etc/wazuh.mc."
            fi
        fi

        if [ -f ../etc/wazuh.mc ]; then
            if [ "X${INSTYPE}" = "Xmanager" ]; then
                # The generated etc/wazuh-manager.conf must validate against the embedded schema before it is
                # installed (file existence is not checked: the certificates are issued later in the installation by
                # the credential resolver, or deployed by the operator -- see SetCertsOwnership()).
                if ! build/bin/wazuh-manager-conf --skip-file-checks validate -f ../etc/wazuh.mc > /dev/null; then
                    echo "ERROR: the generated ${WAZUH_CONF} is not a valid manager configuration."
                    exit 1
                fi
            fi
            ${INSTALL} -m 0660 -o root -g ${WAZUH_GROUP} ../etc/wazuh.mc ${ETC_DIR}/${WAZUH_CONF}
        else
            if [ "X${INSTYPE}" = "Xmanager" ]; then
                echo "ERROR: unable to generate ${WAZUH_CONF}; ${WAZUH_CONF_SRC} is a template, not an installable configuration."
                exit 1
            fi
            echo "WARNING: unable to generate ${WAZUH_CONF} with desired configurations, using default configurations from ${WAZUH_CONF_SRC}"
            ${INSTALL} -m 0660 -o root -g ${WAZUH_GROUP} ${WAZUH_CONF_SRC} ${ETC_DIR}/${WAZUH_CONF}
        fi
    fi


  ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${ETC_DIR}/shared
  if [ "X${INSTYPE}" = "Xagent" ]; then
    # Active response scripts and helpers are agent runtime assets.
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/active-response
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/active-response/bin
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/bin/block-ip ${INSTALLDIR}/active-response/bin/
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/bin/disable-account ${INSTALLDIR}/active-response/bin/
  fi

  ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/var
  ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/var/run
  if [ "X${INSTYPE}" = "Xmanager" ]; then
    # Service-control requests (see wazuh-manager-service-control@.service): only the service account may leave one,
    # and only root may replace the directory (var is not writable by the group).
    ${INSTALL} -d -m 0700 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/var/service-control
  fi
  ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/var/audit

  if [ "X${INSTYPE}" = "Xagent" ]; then
    # Only root writes here on an agent (wazuh-modulesd unpacks the verified WPK, and root runs the
    # installer it holds), so the group gets no write: it could otherwise swap a file between the
    # signature check and its use.
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/var/upgrade
  else
    ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/var/upgrade
  fi

  if [ "X${INSTYPE}" = "Xagent" ]; then
    ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/var/selinux
    if [ -f selinux/wazuh.pp ]; then
      ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} selinux/wazuh.pp ${INSTALLDIR}/var/selinux/
      InstallSELinuxPolicyPackage
    fi
  fi

  ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/backup

}


installIndexerTemplates()
{
    local SRC_DIR="external/indexer-plugins"
    local DEST_DIR="${ETC_DIR}/indexer-plugins"
    local STREAMS="metrics-agents.json metrics-comms.json metrics-normalization.json"

    if [ ! -d "${SRC_DIR}" ]; then
        echo "WARNING: ${SRC_DIR} not found. Metrics schemas will be missing."
        return 0
    fi

    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} "${DEST_DIR}"
    for f in ${STREAMS}; do
        if [ -f "${SRC_DIR}/${f}" ]; then
            ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} "${SRC_DIR}/${f}" "${DEST_DIR}/"
        else
            echo "WARNING: ${SRC_DIR}/${f} not found."
        fi
    done
}

generateSchemaFiles()
{
    echo "Generating schema files..."
    ${INSTALLDIR}/framework/python/bin/python3 engine/tools/engine-schema/engine_schema.py generate \
    --output-dir engine/ruleset/schemas/ \
    --wcs-path external/wcs-flat-files/ \
    --decoder-template engine/ruleset/schemas/wazuh-decoders.template.json \
    --exclude-geo engine/ruleset/schemas/exclude-enrichment-geo.json \
    --ioc-enrichment-cfg engine/ruleset/schemas/ioc-enrichment-cfg.json

    if [ $? != 0 ]; then
        echo "Error: Failed to generate schema files."
        exit 1
    fi
    echo "Schema files generated successfully."
}

installEngineStore()
{
    local DEST_FULL_PATH=${INSTALLDIR}/data
    local ENGINE_SRC_PATH=./engine

    # Fallback store installation
    local STORE_PATH=${DEST_FULL_PATH}/store
    local SCHEMA_PATH=${STORE_PATH}/schema
    local ENRICHMENT_PATH=${STORE_PATH}/enrichment
    local ENGINE_SCHEMA_PATH=${SCHEMA_PATH}/engine-schema/
    local ENGINE_LOGPAR_TYPE_PATH=${SCHEMA_PATH}/wazuh-logpar-overrides
    local ENGINE_ALLOWED_FIELDS_PATH=${SCHEMA_PATH}/allowed-fields
    local ENGINE_ENRICHMENT_GEO=${ENRICHMENT_PATH}/geo
    local ENGINE_ENRICHMENT_IOC=${ENRICHMENT_PATH}/ioc

    ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${STORE_PATH}
    mkdir -p "${ENGINE_SCHEMA_PATH}"
    mkdir -p "${ENGINE_LOGPAR_TYPE_PATH}"
    mkdir -p "${ENGINE_ALLOWED_FIELDS_PATH}"
    mkdir -p "${ENGINE_ENRICHMENT_GEO}"
    mkdir -p "${ENGINE_ENRICHMENT_IOC}"

    # Copying the store files
    # The store, the outputs and the timezone database below belong to ${WAZUH_USER}: on an update a
    # name in them may be a link that account planted. --remove-destination replaces what is at a
    # destination instead of writing through it.
    echo "Copying store files..."
    cp --remove-destination "${ENGINE_SRC_PATH}/ruleset/schemas/engine-schema.json" "${ENGINE_SCHEMA_PATH}/0"
    cp --remove-destination "${ENGINE_SRC_PATH}/ruleset/schemas/wazuh-logpar-overrides.json" "${ENGINE_LOGPAR_TYPE_PATH}/0"
    cp --remove-destination "${ENGINE_SRC_PATH}/ruleset/schemas/allowed-fields.json" "${ENGINE_ALLOWED_FIELDS_PATH}/0"
    cp --remove-destination "${ENGINE_SRC_PATH}/ruleset/schemas/enrichment-geo.json" "${ENGINE_ENRICHMENT_GEO}/0"
    cp --remove-destination "${ENGINE_SRC_PATH}/ruleset/schemas/enrichment-ioc.json" "${ENGINE_ENRICHMENT_IOC}/0"

    if [ ! -f "${ENGINE_SCHEMA_PATH}/0" ] || [ ! -f "${ENGINE_LOGPAR_TYPE_PATH}/0" ] \
        || [ ! -f "${ENGINE_ALLOWED_FIELDS_PATH}/0" ] || [ ! -f "${ENGINE_ENRICHMENT_GEO}/0" ] \
        || [ ! -f "${ENGINE_ENRICHMENT_IOC}/0" ]; then
        echo "Error: Failed to copy store files."
        exit 1
    fi

    chown -R ${WAZUH_USER}:${WAZUH_GROUP} ${STORE_PATH}
    find ${STORE_PATH} -type d -exec chmod 770 {} \; -o -type f -exec chmod 660 {} \;

    echo "Engine store installed successfully."

    # Copy default output configuration files
    local OUTPUTS_PATH=${ETC_DIR}/outputs
    local DEFAULT_OUTPUTS_PATH=${OUTPUTS_PATH}/default
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${DEFAULT_OUTPUTS_PATH}
    cp --remove-destination "${ENGINE_SRC_PATH}/ruleset/outputs/"*.yml "${DEFAULT_OUTPUTS_PATH}/"
    chown -R ${WAZUH_USER}:${WAZUH_GROUP} ${OUTPUTS_PATH}
    find ${OUTPUTS_PATH} -type d -exec chmod 750 {} \; -o -type f -exec chmod 640 {} \;

    # Create /var/wazuh-manager/data/ruleset
    # Owned by ${WAZUH_USER}: the engine drops root privileges at startup and
    # the CM store verifies write access to this directory.
    install -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/data/ruleset
    chown -R ${WAZUH_USER}:${WAZUH_GROUP} ${INSTALLDIR}/data/ruleset

    echo "Engine output configuration files installed successfully."
}

installGeoIP()
{
    DEST_FULL_PATH=${INSTALLDIR}/data
    GEOIP_SRC_PATH=./external/geo_db

    local MMDB_PATH=${DEST_FULL_PATH}/mmdb
    local STORE_GEO_PATH=${DEST_FULL_PATH}/store/geo/mmdb
    local MANIFEST_FILE=${GEOIP_SRC_PATH}/manifest.json

    # Create directories
    ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${MMDB_PATH}
    ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${DEST_FULL_PATH}/store/geo
    ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${STORE_GEO_PATH}

    # Check if GeoIP files exist
    if [ ! -f "${GEOIP_SRC_PATH}/GeoLite2-ASN.mmdb" ] || [ ! -f "${GEOIP_SRC_PATH}/GeoLite2-City.mmdb" ]; then
        echo "Warning: GeoIP database files not found in ${GEOIP_SRC_PATH}. Skipping GeoIP installation."
        return 0
    fi

    if [ ! -f "${MANIFEST_FILE}" ]; then
        echo "Warning: GeoIP manifest.json not found. Skipping GeoIP installation."
        return 0
    fi

    echo "Installing GeoIP databases..."

    # Copy .mmdb files
    ${INSTALL} -m 0640 -o ${WAZUH_USER} -g ${WAZUH_GROUP} "${GEOIP_SRC_PATH}/GeoLite2-ASN.mmdb" "${MMDB_PATH}/"
    ${INSTALL} -m 0640 -o ${WAZUH_USER} -g ${WAZUH_GROUP} "${GEOIP_SRC_PATH}/GeoLite2-City.mmdb" "${MMDB_PATH}/"

    # Parse manifest.json without jq or python - using grep and sed
    ASN_MD5=$(grep -A 2 '"asn"' "${MANIFEST_FILE}" | grep '"md5"' | sed 's/.*"md5"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
    CITY_MD5=$(grep -A 2 '"city"' "${MANIFEST_FILE}" | grep '"md5"' | sed 's/.*"md5"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
    GENERATED_AT=$(grep '"generated_at"' "${MANIFEST_FILE}" | sed 's/.*"generated_at"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/')

    # Generate metadata JSON file
    cat > "${STORE_GEO_PATH}/0" << EOF
{
    "city": {
        "path": "${MMDB_PATH}/GeoLite2-City.mmdb",
        "hash": "${CITY_MD5}",
        "generated_at": ${GENERATED_AT}
    },
    "asn": {
        "path": "${MMDB_PATH}/GeoLite2-ASN.mmdb",
        "hash": "${ASN_MD5}",
        "generated_at": ${GENERATED_AT}
    }
}
EOF

    # Set proper ownership and permissions
    chown ${WAZUH_USER}:${WAZUH_GROUP} "${STORE_GEO_PATH}/0"
    chmod 660 "${STORE_GEO_PATH}/0"

    echo "GeoIP databases installed successfully."
}

installTZDB()
{
    local TZDB_SRC_PATH=./external/tzdata
    local TZDB_DST_PATH=${INSTALLDIR}/data/tzdb/iana

    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/data/tzdb
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${TZDB_DST_PATH}

    if [ ! -f "${TZDB_SRC_PATH}/version" ]; then
        echo "Warning: Timezone database not found in ${TZDB_SRC_PATH}. Skipping TZDB installation."
        return 0
    fi

    echo "Installing timezone database..."

    cp -r --remove-destination "${TZDB_SRC_PATH}/." "${TZDB_DST_PATH}/"
    chown -R ${WAZUH_USER}:${WAZUH_GROUP} "${TZDB_DST_PATH}"
    find "${TZDB_DST_PATH}" -type f -exec chmod 0640 {} +
    find "${TZDB_DST_PATH}" -type d -exec chmod 0750 {} +

    echo "Timezone database installed successfully."
}

InstallLocal()
{

    InstallCommon

    ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/var/multigroups
    ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/var/db
    ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/var/download
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/logs/api

    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/bin/verify-agent-conf ${INSTALLDIR}/bin/
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/bin/wazuh-manager-certs ${INSTALLDIR}/bin/
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/bin/wazuh-manager-conf ${INSTALLDIR}/bin/
    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-manager-db ${INSTALLDIR}/bin/
    ${INSTALL} -m 0750 -o root -g 0 build/engine/wazuh-engine ${INSTALLDIR}/bin/wazuh-manager-analysisd

    ### Install Python
    ${MAKEBIN} wpython INSTALLDIR=${INSTALLDIR} TARGET=${INSTYPE}

    ${MAKEBIN} --quiet -C ../framework install INSTALLDIR=${INSTALLDIR} WAZUH_GROUP=${WAZUH_GROUP}
    # Framework installation may leave this parent directory with default root:root 755.
    # Keep it aligned with the manager baseline used by check_files.
    if [ -d "${INSTALLDIR}/framework/wazuh/core" ]; then
        chown root:${WAZUH_GROUP} "${INSTALLDIR}/framework/wazuh/core"
        chmod 0750 "${INSTALLDIR}/framework/wazuh/core"
    fi

    # Recompile the bundled Python's bytecode as hash-based .pyc files, checked against the
    # source's contents rather than its modification time. The packages normalise the mtimes of
    # what they ship (dpkg-deb clamps them to the changelog date), which makes every
    # timestamp-based .pyc stale: each import then recompiles in memory, and a run as root (the
    # credential resolver in postinst, a manual start) rewrites the file as root:root, unreadable
    # by the service account. The rewritten files are given back to the group the rest of the
    # tree has (py_compile replaces each file, so it comes out owned by root:root).
    # Only the plain level is compiled: nothing in the product runs the interpreter with -O or -OO,
    # so the timestamp-based .opt-1/.opt-2 files CPython's own install leaves are dropped rather
    # than shipped stale.
    ${INSTALLDIR}/framework/python/bin/python3 -I -m compileall -q -f -j 0 -o 0 --invalidation-mode checked-hash ${INSTALLDIR}/framework/python/lib
    find ${INSTALLDIR}/framework/python/lib -name '*.opt-[12].pyc' -type f -exec rm -f {} +
    find ${INSTALLDIR}/framework/python/lib \( -name '*.pyc' -o -name __pycache__ \) -exec chown root:${WAZUH_GROUP} {} +

    generateSchemaFiles

    installIndexerTemplates

    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/data

    installEngineStore

    installGeoIP

    installTZDB

    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/data/kvdb-ioc
    # Contents created by root in previous versions must remain writable after
    # the engine drops privileges (RocksDB requires owner write access).
    chown -R ${WAZUH_USER}:${WAZUH_GROUP} ${INSTALLDIR}/data/kvdb-ioc
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/db

    if [ "X${OPTIMIZE_CPYTHON}" = "Xy" ]; then
        CPYTHON_FLAGS="OPTIMIZE_CPYTHON=yes"
    fi

    # Install Vulnerability Detector files
    ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/vd

    # queue/indexer is no longer used or installed; an update removes the one an earlier release
    # left, only while it is empty (rmdir never follows a link and fails on anything not empty).
    rmdir ${INSTALLDIR}/queue/indexer > /dev/null 2>&1 || true


    # Install Task Manager files
    ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/tasks

    ### Backup old API
    if [ "X${update_only}" = "Xyes" ]; then
      ${MAKEBIN} --quiet -C ../api backup INSTALLDIR=${INSTALLDIR} WAZUH_GROUP=${WAZUH_GROUP}
    fi

    ### Install API
    ${MAKEBIN} --quiet -C ../api install INSTALLDIR=${INSTALLDIR} WAZUH_GROUP=${WAZUH_GROUP}

    ### Restore old API
    if [ "X${update_only}" = "Xyes" ]; then
      ${MAKEBIN} --quiet -C ../api restore INSTALLDIR=${INSTALLDIR} WAZUH_GROUP=${WAZUH_GROUP}
    fi
}

InstallServer()
{

    InstallLocal
    if [ -f external/jemalloc/lib/libjemalloc.so.2 ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} external/jemalloc/lib/libjemalloc.so.2 ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]); then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libjemalloc.so.2
        fi
    fi
    if [ -f build/lib/libcontent_manager.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libcontent_manager.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]); then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libcontent_manager.so
        fi
    fi

    if [ -f build/lib/libindexer_client.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libindexer_client.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]); then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libindexer_client.so
        fi
    fi
    if [ -f build/lib/libwm_indexer_runtime.so ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} build/lib/libwm_indexer_runtime.so ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]); then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/libwm_indexer_runtime.so
        fi
    fi
    if [ -f external/rocksdb/build/librocksdb.so.8 ]
    then
        ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} external/rocksdb/build/librocksdb.so.8 ${INSTALLDIR}/lib

        if ([ "X${DIST_NAME}" = "Xrhel" ] || [ "X${DIST_NAME}" = "Xcentos" ] || [ "X${DIST_NAME}" = "XCentOS" ]); then
            chcon -t textrel_shlib_t ${INSTALLDIR}/lib/librocksdb.so.8
        fi
    fi

    # Install cluster files
    ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/cluster
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/logs/cluster

    # shared/ itself holds only agent-template.conf and the groups' directories: nothing at its top
    # level is moved into a group (the 4.x layout this used to migrate cannot be upgraded from).
    ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${ETC_DIR}/shared/default

    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-manager-remoted ${INSTALLDIR}/bin
    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-manager-authd ${INSTALLDIR}/bin

    ${INSTALL} -d -m 0770 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/rids

    if [ ! -f ${INSTALLDIR}/queue/agents-timestamp ]; then
        ${INSTALL} -m 0660 -o ${WAZUH_USER} -g ${WAZUH_GROUP} /dev/null ${INSTALLDIR}/queue/agents-timestamp
    fi

    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/backup/db

    if [ ! -f ${ETC_DIR}/shared/default/agent.conf ]; then
        ${INSTALL} -m 0660 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ../etc/agent.conf ${ETC_DIR}/shared/default
    fi

    if [ ! -f ${ETC_DIR}/shared/agent-template.conf ]; then
        ${INSTALL} -m 0660 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ../etc/agent.conf ${ETC_DIR}/shared/agent-template.conf
    fi

    SetCertsOwnership

    # authd's durable state: the agent deletions whose indexer purge is still pending
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/authd

    # Keystore
    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/keystore
    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-manager-keystore ${INSTALLDIR}/bin/wazuh-manager-keystore

    # Credential resolver. Installed inside the prefix, next to the binaries it drives, which also keeps
    # it inside the tree .github/actions/check_files/manager_base.csv pins. What it resolves lives in the
    # fixed /etc/wazuh-manager, so installs under different USER_DIR values share those credentials.
    #
    # The resolver is INSTALLED here; whether install.sh then RUNS it is decided by
    # USER_RESOLVE_CREDENTIALS, which the DEB and RPM recipes set to "n". They invoke install.sh at
    # *package build* time and ship the resulting tree wholesale (`cp -r $(INSTALLATION_DIR)/.` in
    # debian/rules), so resolving there would seed one rbac.db, one bootstrap CA private key and one
    # certificate set inside the package, and every installation in the world would share them.
    # Their postinst/%post resolves on the target host instead.
    #
    # The resolver is one Python file run by the bundled interpreter in isolated mode, named on its
    # first line. That line names the default home; any other installation directory gets its own
    # interpreter there, written by the shell (the package scripts never need sed for this).
    RESOLVER_SRC="init/credentials/wazuh-manager-resolve-credentials.py"
    RESOLVER_DST="${INSTALLDIR}/bin/wazuh-manager-resolve-credentials"
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} "${RESOLVER_SRC}" "${RESOLVER_DST}"
    if [ "${INSTALLDIR}" != "/var/wazuh-manager" ]; then
        {
            echo "#!${INSTALLDIR}/framework/python/bin/python3 -I"
            RESOLVER_FIRST_LINE="yes"
            while IFS= read -r RESOLVER_LINE || [ -n "${RESOLVER_LINE}" ]; do
                if [ "${RESOLVER_FIRST_LINE}" = "yes" ]; then
                    RESOLVER_FIRST_LINE="no"
                    continue
                fi
                printf '%s\n' "${RESOLVER_LINE}"
            done < "${RESOLVER_SRC}"
        } > "${RESOLVER_DST}"
    fi
}

InstallAgent()
{

    InstallCommon

    InstallSecurityConfigurationAssessmentFiles "agent"

    ${INSTALL} -m 0750 -o root -g 0 build/bin/manage_agents ${INSTALLDIR}/bin
    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-agentd ${INSTALLDIR}/bin
    # Standalone enrollment-token consumer. 0750 root:root like wazuh-agentd: it reads a
    # credential and installs the trust anchor, so the unprivileged account the agent runs as
    # must not be able to run it.
    ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-agent-auth ${INSTALLDIR}/bin

    ${INSTALL} -d -m 0750 -o ${WAZUH_USER} -g ${WAZUH_GROUP} ${INSTALLDIR}/queue/rids
    ${INSTALL} -d -m 0770 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/var/incoming

    # Agent credential store. The directory is root-only: the store's permissions are
    # what protects the credentials it holds, so the enclosing directory matches.
    if [ -f build/bin/wazuh-agent-keystore ]
    then
        ${INSTALL} -d -m 0750 -o root -g 0 ${INSTALLDIR}/queue/credentials
        ${INSTALL} -m 0750 -o root -g 0 build/bin/wazuh-agent-keystore ${INSTALLDIR}/bin/wazuh-agent-keystore
    fi
    ${INSTALL} -m 0640 -o root -g ${WAZUH_GROUP} ../etc/wpk_root.pem ${INSTALLDIR}/etc/

    # Install the plugins files
    # Don't install the plugins if they are already installed.
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/__init__.py ${INSTALLDIR}/wodles/__init__.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/utils.py ${INSTALLDIR}/wodles/utils.py

    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/aws
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/aws/buckets_s3
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/aws/services
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/aws/subscribers
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/aws_s3.py ${INSTALLDIR}/wodles/aws/aws-s3
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/__init__.py ${INSTALLDIR}/wodles/aws/__init__.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/aws_tools.py ${INSTALLDIR}/wodles/aws/aws_tools.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/wazuh_integration.py ${INSTALLDIR}/wodles/aws/wazuh_integration.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/buckets_s3/aws_bucket.py ${INSTALLDIR}/wodles/aws/buckets_s3/aws_bucket.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/buckets_s3/cloudtrail.py ${INSTALLDIR}/wodles/aws/buckets_s3/cloudtrail.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/buckets_s3/config.py ${INSTALLDIR}/wodles/aws/buckets_s3/config.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/buckets_s3/guardduty.py ${INSTALLDIR}/wodles/aws/buckets_s3/guardduty.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/buckets_s3/__init__.py ${INSTALLDIR}/wodles/aws/buckets_s3/__init__.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/buckets_s3/load_balancers.py ${INSTALLDIR}/wodles/aws/buckets_s3/load_balancers.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/buckets_s3/server_access.py ${INSTALLDIR}/wodles/aws/buckets_s3/server_access.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/buckets_s3/umbrella.py ${INSTALLDIR}/wodles/aws/buckets_s3/umbrella.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/buckets_s3/vpcflow.py ${INSTALLDIR}/wodles/aws/buckets_s3/vpcflow.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/buckets_s3/waf.py ${INSTALLDIR}/wodles/aws/buckets_s3/waf.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/services/aws_service.py ${INSTALLDIR}/wodles/aws/services/aws_service.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/services/cloudwatchlogs.py ${INSTALLDIR}/wodles/aws/services/cloudwatchlogs.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/services/__init__.py ${INSTALLDIR}/wodles/aws/services/__init__.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/services/inspector.py ${INSTALLDIR}/wodles/aws/services/inspector.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/subscribers/__init__.py ${INSTALLDIR}/wodles/aws/subscribers/__init__.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/subscribers/sqs_queue.py ${INSTALLDIR}/wodles/aws/subscribers/sqs_queue.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/subscribers/s3_log_handler.py ${INSTALLDIR}/wodles/aws/subscribers/s3_log_handler.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/aws/subscribers/sqs_message_processor.py ${INSTALLDIR}/wodles/aws/subscribers/sqs_message_processor.py

    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/gcloud
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/gcloud/pubsub
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/gcloud/buckets
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/gcloud/gcloud.py ${INSTALLDIR}/wodles/gcloud/gcloud
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/gcloud/integration.py ${INSTALLDIR}/wodles/gcloud/integration.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/gcloud/tools.py ${INSTALLDIR}/wodles/gcloud/tools.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/gcloud/exceptions.py ${INSTALLDIR}/wodles/gcloud/exceptions.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/gcloud/buckets/bucket.py ${INSTALLDIR}/wodles/gcloud/buckets/bucket.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/gcloud/buckets/access_logs.py ${INSTALLDIR}/wodles/gcloud/buckets/access_logs.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/gcloud/pubsub/subscriber.py ${INSTALLDIR}/wodles/gcloud/pubsub/subscriber.py

    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/docker
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/docker-listener/DockerListener.py ${INSTALLDIR}/wodles/docker/DockerListener

    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/azure
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/azure/azure_services
    ${INSTALL} -d -m 0750 -o root -g ${WAZUH_GROUP} ${INSTALLDIR}/wodles/azure/db
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/azure/azure-logs.py ${INSTALLDIR}/wodles/azure/azure-logs
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/azure/azure_utils.py ${INSTALLDIR}/wodles/azure/azure_utils.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/azure/azure_services/__init__.py ${INSTALLDIR}/wodles/azure/azure_services/__init__.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/azure/azure_services/analytics.py ${INSTALLDIR}/wodles/azure/azure_services/analytics.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/azure/azure_services/graph.py ${INSTALLDIR}/wodles/azure/azure_services/graph.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/azure/azure_services/storage.py ${INSTALLDIR}/wodles/azure/azure_services/storage.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/azure/db/__init__.py ${INSTALLDIR}/wodles/azure/db/__init__.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/azure/db/orm.py ${INSTALLDIR}/wodles/azure/db/orm.py
    ${INSTALL} -m 0750 -o root -g ${WAZUH_GROUP} ../wodles/azure/db/utils.py ${INSTALLDIR}/wodles/azure/db/utils.py
}

InstallWazuh()
{
    if [ "X$INSTYPE" = "Xagent" ]; then
        InstallAgent
    elif [ "X$INSTYPE" = "Xmanager" ]; then
        InstallServer
    fi
}
