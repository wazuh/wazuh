#!/bin/sh

# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it and/or modify it under the terms of the GNU
# General Public License (version 2) as published by the FSF - Free Software Foundation.

# validate_uninstall, in the deb prerm and in the rpm %preun, asks wazuh-agentd whether the package can
# be removed. Any local user can read the arguments of a running process, so the Server API token and
# login must reach it through its standard input only. Each case runs the functions taken from the
# shipped files against a stub wazuh-agentd that records its arguments and its input, under strace to
# see the arguments of every other process too.
#
# Plain POSIX sh, needs strace; CI runs it under dash and bash:
#   sh src/init/tests/test_uninstall_validation.sh
#   bash src/init/tests/test_uninstall_validation.sh

command -v strace > /dev/null || { echo "This suite needs strace" >&2; exit 1; }

REPO=$(cd "$(dirname "$0")/../../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# The shell running this suite also runs the functions
if [ -n "$BASH_VERSION" ]; then SH=bash; else SH=sh; fi

checks=0
failures=0

pass() { checks=$((checks + 1)); echo "  ok   $1"; }
fail() { checks=$((checks + 1)); failures=$((failures + 1)); echo "  FAIL $1: $2" >&2; }

# same <name> <expected> <actual>
same() {
    if [ "$2" = "$3" ]; then
        pass "$1"
    else
        fail "$1" "expected '$2', got '$3'"
    fi
}

DIR="$TMP/ossec"
mkdir -p "$DIR/bin" "$DIR/etc"

cat > "$DIR/bin/wazuh-agentd" <<STUB
#!/bin/sh
printf '%s\n' "\$@" > "$TMP/args"
cat > "$TMP/stdin"
exit \$(cat "$TMP/answer")
STUB

chmod +x "$DIR/bin/wazuh-agentd"

# functions_of <file> <indentation>: the functions validate_uninstall needs, as the file defines them
functions_of() {
    for name in env_file_value load_uninstall_validation_env validate_uninstall; do
        sed -n "/^$2$name() {\$/,/^$2}\$/p" "$1"
    done
}

functions_of "$REPO/packages/debs/SPECS/wazuh-agent/debian/prerm" "" > "$TMP/deb"
functions_of "$REPO/packages/rpms/SPECS/wazuh-agent.spec" "  " \
    | sed -e 's/%%/%/g' -e "s|%{_localstatedir}|$DIR|g" > "$TMP/rpm"

# As each package runs them: the prerm sets -e and the %preun does not, and both go on after the check
echo 'set -e; . "$0"; validate_uninstall; touch "$1"' > "$TMP/run-deb"
echo '. "$0"; validate_uninstall; touch "$1"' > "$TMP/run-rpm"

# validate <package> <answer> [VARIABLE=value...]: sets $status and $output
validate() {
    package=$1
    echo "$2" > "$TMP/answer"
    shift 2
    rm -f "$TMP/args" "$TMP/stdin" "$TMP/continued" "$TMP/trace"
    output=$(env DIR="$DIR" "$@" strace -f -s 4096 -e trace=execve,execveat -o "$TMP/trace" \
        "$SH" -c "$(cat "$TMP/run-$package")" "$TMP/$package" "$TMP/continued" 2>&1)
    status=$?
}

exists() { if [ -e "$1" ]; then echo yes; else echo no; fi; }

# hidden <name>: the last run showed no credential in the arguments of any process, nor in its output
hidden() {
    same "$1: the processes are traced" yes "$(grep -q 'execve(' "$TMP/trace" && echo yes || echo no)"
    same "$1: no process has a credential as an argument" "" "$(grep -F -e "$TOKEN" -e "$LOGIN_PART" "$TMP/trace")"
    same "$1: the output shows no credential" "" "$(echo "$output" | grep -F -e "$TOKEN" -e "$LOGIN_PART")"
}

# stops <name>: the last run ended in the check, before the rest of the package script
stops() {
    same "$1: the removal stops" 1 $status
    same "$1: nothing runs after the check" no "$(exists "$TMP/continued")"
}

# lines <line>...: what the stub records when it gets those lines
lines() { printf '%s\n' "$@"; }

LF='
'
HOST=manager.example:55000
OPTIONS=$(lines --uninstall-auth-stdin "--uninstall-auth-host=$HOST" --uninstall-ssl-verify=true)
TOKEN=eyJ.token.sig
LOGIN="api user:p a's\"s\$w\\n%s"
# The part of the login that strace prints without escaping
LOGIN_PART="user:p a's"

for package in deb rpm; do
    echo "$package:"

    same "$package: the functions are found" 3 "$(grep -c '() {$' "$TMP/$package")"

    validate $package 0 VALIDATION_HOST=$HOST VALIDATION_SSL_VERIFY=true VALIDATION_TOKEN=$TOKEN "VALIDATION_LOGIN=$LOGIN"
    same "$package, authorized: the script goes on" "0 yes" "$status $(exists "$TMP/continued")"
    same "$package, authorized: only the options are arguments" "$OPTIONS" "$(cat "$TMP/args")"
    same "$package, authorized: token and login go to the standard input" "$(lines "$TOKEN" "$LOGIN")" "$(cat "$TMP/stdin")"
    hidden "$package, authorized"

    validate $package 0 VALIDATION_HOST=$HOST VALIDATION_SSL_VERIFY=true VALIDATION_TOKEN=$TOKEN
    same "$package, token alone: it is the first line" "$TOKEN||" "$(tr '\n' '|' < "$TMP/stdin")"
    same "$package, token alone: only the options are arguments" "$OPTIONS" "$(cat "$TMP/args")"
    hidden "$package, token alone"

    validate $package 0 VALIDATION_HOST=$HOST VALIDATION_SSL_VERIFY=true "VALIDATION_LOGIN=$LOGIN"
    same "$package, login alone: it is the second line" "$(lines "" "$LOGIN")" "$(cat "$TMP/stdin")"
    same "$package, login alone: only the options are arguments" "$OPTIONS" "$(cat "$TMP/args")"
    hidden "$package, login alone"

    validate $package 0 VALIDATION_HOST=$HOST VALIDATION_SSL_VERIFY=true "VALIDATION_TOKEN=$TOKEN$LF" "VALIDATION_LOGIN=$LOGIN$LF$LF"
    same "$package, line feeds at the end: they are not sent" "$(lines "$TOKEN" "$LOGIN" .)" "$(cat "$TMP/stdin"; echo .)"
    hidden "$package, line feeds at the end"

    validate $package 1 VALIDATION_HOST=$HOST VALIDATION_SSL_VERIFY=true VALIDATION_TOKEN=$TOKEN "VALIDATION_LOGIN=$LOGIN"
    stops "$package, refused"
    hidden "$package, refused"

    validate $package 0 VALIDATION_HOST=$HOST
    stops "$package, no credentials"
    same "$package, no credentials: wazuh-agentd is not run" no "$(exists "$TMP/args")"

    validate $package 0 VALIDATION_TOKEN=$TOKEN
    stops "$package, no host"
    same "$package, no host: wazuh-agentd is not run" no "$(exists "$TMP/args")"
done

echo
echo "$checks checks, $failures failures"
[ "$failures" -eq 0 ]
