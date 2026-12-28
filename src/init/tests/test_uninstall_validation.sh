#!/bin/sh

# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it and/or modify it under the terms of the GNU
# General Public License (version 2) as published by the FSF - Free Software Foundation.

# validate_uninstall, in the deb prerm and in the rpm %preun, asks wazuh-agentd whether the package can
# be removed. Any local user can read the arguments of a running process, so the Server API token and
# login must reach it through its standard input only. Each case runs the functions taken from the
# shipped files against a stub wazuh-agentd that records its arguments and its input.
#
# Plain POSIX sh; CI runs it under dash and bash:
#   sh src/init/tests/test_uninstall_validation.sh
#   bash src/init/tests/test_uninstall_validation.sh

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
mkdir -p "$DIR/bin" "$DIR/etc" "$TMP/bin"

cat > "$DIR/bin/wazuh-agentd" <<STUB
#!/bin/sh
printf '%s\n' "\$@" > "$TMP/args"
cat > "$TMP/stdin"
exit \$(cat "$TMP/answer")
STUB

# The shells have printf built in. A printf command would show the credentials in its own arguments.
cat > "$TMP/bin/printf" <<STUB
#!/bin/sh
touch "$TMP/external-printf"
exec /usr/bin/printf "\$@"
STUB
chmod +x "$DIR/bin/wazuh-agentd" "$TMP/bin/printf"

# functions_of <file> <indentation>: the functions validate_uninstall needs, as the file defines them
functions_of() {
    for name in env_file_value load_uninstall_validation_env validate_uninstall; do
        sed -n "/^$2$name() {\$/,/^$2}\$/p" "$1"
    done
}

functions_of "$REPO/packages/debs/SPECS/wazuh-agent/debian/prerm" "" > "$TMP/deb"
functions_of "$REPO/packages/rpms/SPECS/wazuh-agent.spec" "  " \
    | sed -e 's/%%/%/g' -e "s|%{_localstatedir}|$DIR|g" > "$TMP/rpm"

# validate <package> <answer> [VARIABLE=value...]: sets $status and $output
validate() {
    package=$1
    echo "$2" > "$TMP/answer"
    shift 2
    rm -f "$TMP/args" "$TMP/stdin" "$TMP/external-printf"
    output=$(env PATH="$TMP/bin:$PATH" DIR="$DIR" "$@" "$SH" -c 'set -e; . "$0"; validate_uninstall' "$TMP/$package" 2>&1)
    status=$?
}

# lines <line>...: what the stub records when it gets those lines
lines() { printf '%s\n' "$@"; }

HOST=manager.example:55000
OPTIONS=$(lines --uninstall-auth-stdin "--uninstall-auth-host=$HOST" --uninstall-ssl-verify=true)
TOKEN=eyJ.token.sig
LOGIN="api user:p a's\"s\$w\\n%s"

for package in deb rpm; do
    echo "$package:"

    same "$package: the functions are found" 3 "$(grep -c '() {$' "$TMP/$package")"

    validate $package 0 VALIDATION_HOST=$HOST VALIDATION_SSL_VERIFY=true VALIDATION_TOKEN=$TOKEN "VALIDATION_LOGIN=$LOGIN"
    same "$package: an authorized removal continues" 0 $status
    same "$package: only the options are arguments" "$OPTIONS" "$(cat "$TMP/args")"
    same "$package: token and login go to the standard input" "$(lines "$TOKEN" "$LOGIN")" "$(cat "$TMP/stdin")"
    same "$package: no printf command is run" no "$([ -e "$TMP/external-printf" ] && echo yes || echo no)"

    validate $package 0 VALIDATION_HOST=$HOST VALIDATION_SSL_VERIFY=true VALIDATION_TOKEN=$TOKEN
    same "$package: a token alone is the first line" "$TOKEN|" "$(tr '\n' '|' < "$TMP/stdin" | sed 's/|$//')"
    same "$package: a token alone is not an argument" "$OPTIONS" "$(cat "$TMP/args")"

    validate $package 0 VALIDATION_HOST=$HOST VALIDATION_SSL_VERIFY=true "VALIDATION_LOGIN=$LOGIN"
    same "$package: a login alone is the second line" "$(lines "" "$LOGIN")" "$(cat "$TMP/stdin")"
    same "$package: a login alone is not an argument" "$OPTIONS" "$(cat "$TMP/args")"

    validate $package 1 VALIDATION_HOST=$HOST VALIDATION_SSL_VERIFY=true "VALIDATION_LOGIN=$LOGIN"
    same "$package: a refused removal stops" 1 $status
    case "$output" in
        *"p a's"*) fail "$package: the output does not show the login" "$output" ;;
        *) pass "$package: the output does not show the login" ;;
    esac

    validate $package 0 VALIDATION_HOST=$HOST
    same "$package: without credentials the removal stops" 1 $status
    same "$package: without credentials wazuh-agentd is not run" no "$([ -e "$TMP/args" ] && echo yes || echo no)"

    validate $package 0 VALIDATION_TOKEN=$TOKEN
    same "$package: without a host the removal stops" 1 $status
done

echo
echo "$checks checks, $failures failures"
[ "$failures" -eq 0 ]
