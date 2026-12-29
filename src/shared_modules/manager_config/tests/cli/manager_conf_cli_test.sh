#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
# manager_conf_cli_test.sh — end-to-end checks of bin/wazuh-manager-conf over YAML files (written by its own
# converter from the XML vectors, or inline), over the XML vectors for migrate-to-yml, and over the YAML
# configuration the installer generates (src/init/gen_wazuh.sh -> WriteManager()). Runs from ctest
# as `manager_config_cli`.
#
# Usage: manager_conf_cli_test.sh <wazuh-manager-conf> <vectors-dir> <repo-root>
#
# The generator is exercised through a scratch mirror of the repository (symlinks to etc/ and src/init/*.sh),
# so its temporary files never touch the working tree.

set -u

CLI="${1:-}"
VECTORS="${2:-}"
REPO="${3:-}"
if [ ! -x "$CLI" ] || [ ! -d "$VECTORS" ] || [ ! -f "$REPO/src/init/gen_wazuh.sh" ]; then
    echo "usage: $0 <wazuh-manager-conf> <vectors-dir> <repo-root>" >&2
    exit 2
fi

TMP=$(mktemp -d) || exit 2
trap 'rm -rf "$TMP"' EXIT INT TERM

VALID="$VECTORS/valid"
INVALID="$VECTORS/invalid"
GEN="$VALID/generated-manager.conf"

TOTAL=0
FAILS=0
pass() { TOTAL=$((TOTAL + 1)); echo "  ok   $1"; }
fail() { TOTAL=$((TOTAL + 1)); FAILS=$((FAILS + 1)); echo "  FAIL $1: $2" >&2; }

# run <cmd...>: captures stdout/stderr in $TMP/out and $TMP/err, prints the exit code.
run() {
    "$@" > "$TMP/out" 2> "$TMP/err"
    echo $?
}
# effective <file> <key>: `get` with file checks disabled.
effective() { "$CLI" --skip-file-checks -f "$1" get "$2" 2> /dev/null; }
# as_yaml <xml-file> <yaml-out>: what the converter writes for a valid XML file (validate, get and dump read YAML).
as_yaml() { rm -f "$2"; "$CLI" --skip-file-checks migrate-to-yml -f "$1" -o "$2" 2> /dev/null; }

# ---------------------------------------------------------------- CLI ----------------------------------------
# validate, get and dump read YAML: the valid XML inputs are converted by the CLI itself first.
GEN_YML="$TMP/generated-manager.yml"
MIN_YML="$TMP/minimal-valid.yml"
if ! as_yaml "$GEN" "$GEN_YML" || ! as_yaml "$VALID/minimal-valid.conf" "$MIN_YML"; then
    echo "manager_conf_cli_test: cannot convert the valid vectors to YAML" >&2
    exit 1
fi

rc=$(run "$CLI" --skip-file-checks validate -f "$GEN_YML")
if [ "$rc" = 0 ] && [ "$(cat "$TMP/out")" = "$GEN_YML: configuration is valid (referenced files not checked)." ] \
    && [ ! -s "$TMP/err" ]; then
    pass cli_validate_ok
else
    fail cli_validate_ok "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")'"
fi

# yes/no are strings in YAML: a boolean option set to one is a type error, with the hint.
cp "$MIN_YML" "$TMP/yes-boolean.yml"
printf 'auth:\n  use_password: yes\n' >> "$TMP/yes-boolean.yml"
rc=$(run "$CLI" validate -f "$TMP/yes-boolean.yml")
if [ "$rc" = 1 ] && grep -q '(1244)' "$TMP/err" && grep -q '/auth/use_password' "$TMP/err" \
    && grep -q 'booleans are true/false' "$TMP/err"; then
    pass cli_validate_invalid
else
    fail cli_validate_invalid "exit $rc; err='$(cat "$TMP/err")'"
fi

# Every problem of the file in one run: one (1244) line each, in the order of the file.
cat > "$TMP/many-errors.yml" << 'EOF'
auth:
  port: 1515
  port: 1516
  use_password: yes
global:
  jsonout_output: yes
alerts:
  log_alert_level: 3
cluster:
  node_type: master
indexer:
  hosts:
    - "https://127.0.0.1:9200"
EOF
rc=$(run "$CLI" --skip-file-checks validate -f "$TMP/many-errors.yml")
subjects=$(sed -n "s/^(1244): Invalid configuration at '\([^']*\)'.*/\1/p" "$TMP/err" | tr '\n' ' ')
if [ "$rc" = 1 ] && [ ! -s "$TMP/out" ] && [ "$(grep -c . "$TMP/err")" = 5 ] \
    && [ "$subjects" = "/auth/port /auth/use_password /global/jsonout_output /alerts /cluster " ]; then
    pass cli_validate_reports_every_error
else
    fail cli_validate_reports_every_error "exit $rc; err='$(cat "$TMP/err")'"
fi

printf 'cluster: [unclosed\n' > "$TMP/broken.yml"
rc=$(run "$CLI" validate -f "$TMP/broken.yml")
if [ "$rc" = 1 ] && grep -q "^(1244): Invalid configuration at '/': invalid YAML: line 2" "$TMP/err"; then
    pass cli_validate_invalid_yaml
else
    fail cli_validate_invalid_yaml "exit $rc; err='$(cat "$TMP/err")'"
fi

rc=$(run "$CLI" validate -f "$TMP/does-not-exist.yml")
if [ "$rc" = 1 ] && grep -q '(1239)' "$TMP/err"; then
    pass cli_validate_missing_file
else
    fail cli_validate_missing_file "exit $rc; err='$(cat "$TMP/err")'"
fi

rc=$(run "$CLI" validate -f "$TMP/does-not-exist.yml")
if [ "$rc" = 1 ] && [ ! -s "$TMP/out" ] \
    && [ "$(cat "$TMP/err")" = "(1239): Configuration file not found: '$TMP/does-not-exist.yml'." ]; then
    pass cli_validate_missing_file_exact
else
    fail cli_validate_missing_file_exact "exit $rc; err='$(cat "$TMP/err")'"
fi

# A missing wazuh-manager.yml beside the previous version's wazuh-manager.conf says how to convert it, naming
# the CLI that is running (the one in the installation's bin/), not the default installation's.
mkdir -p "$TMP/legacy"
cp "$VALID/minimal-valid.conf" "$TMP/legacy/wazuh-manager.conf"
rc=$(run "$CLI" validate -f "$TMP/legacy/wazuh-manager.yml")
expected="(1239): Configuration file not found: '$TMP/legacy/wazuh-manager.yml'.
wazuh-manager-conf: $TMP/legacy/wazuh-manager.conf is the previous version's configuration: convert it with '$(readlink -f "$CLI") -f $TMP/legacy/wazuh-manager.conf migrate-to-yml --replace'."
if [ "$rc" = 1 ] && [ ! -s "$TMP/out" ] && [ "$(cat "$TMP/err")" = "$expected" ]; then
    pass cli_missing_yaml_names_legacy_file
else
    fail cli_missing_yaml_names_legacy_file "exit $rc; err='$(cat "$TMP/err")'"
fi

# The previous version's XML file given with -f fails as YAML (with its header comment) or as a lone string
# (without it); validate says it is XML and names the conversion. A YAML file that fails gets no such line.
cp "$VALID/minimal-valid.conf" "$TMP/legacy/with-comment.conf"
sed -n '/<wazuh_config>/,$p' "$VALID/minimal-valid.conf" > "$TMP/legacy/no-comment.conf"
xml_hint_ok=1
for xml in "$TMP/legacy/with-comment.conf" "$TMP/legacy/no-comment.conf"; do
    rc=$(run "$CLI" validate -f "$xml")
    if [ "$rc" != 1 ] || ! grep -q "^(1244): " "$TMP/err" \
        || [ "$(tail -n 1 "$TMP/err")" != "wazuh-manager-conf: $xml looks like XML, the previous version's format: convert it with '$(readlink -f "$CLI") -f $xml migrate-to-yml'." ]; then
        xml_hint_ok=0
    fi
done
printf 'cluster:\n  key: [\n' > "$TMP/broken-yaml.yml"
rc_yaml=$(run "$CLI" validate -f "$TMP/broken-yaml.yml")
if [ "$xml_hint_ok" = 1 ] && [ "$rc_yaml" = 1 ] && ! grep -q "looks like XML" "$TMP/err"; then
    pass cli_validate_names_an_xml_file
else
    fail cli_validate_names_an_xml_file "exit $rc / $rc_yaml; err='$(cat "$TMP/err")'"
fi

# A path that exists but is not a readable file is not "not found": the reason is named instead.
mkdir -p "$TMP/a-directory.yml"
rc=$(run "$CLI" validate -f "$TMP/a-directory.yml")
if [ "$rc" = 1 ] && [ ! -s "$TMP/out" ] && ! grep -q '(1239)' "$TMP/err" \
    && [ "$(cat "$TMP/err")" = "(1244): Invalid configuration at '/': configuration file cannot be read: $TMP/a-directory.yml: not a regular file." ]; then
    pass cli_validate_not_a_file
else
    fail cli_validate_not_a_file "exit $rc; err='$(cat "$TMP/err")'"
fi

# The installer emits absolute /etc/wazuh-manager/certs/... paths, which would make this check depend on
# the build host; a relative copy is resolved against -H instead, which is the semantics under test.
mkdir -p "$TMP/emptyhome"
sed 's#/etc/wazuh-manager/certs/#etc/certs/#g' "$GEN_YML" > "$TMP/relative-certs.yml"
rc=$(run "$CLI" validate -H "$TMP/emptyhome" -f "$TMP/relative-certs.yml")
if [ "$rc" = 1 ] && grep -q '(1244)' "$TMP/err" && grep -q '/remote/https/certificate' "$TMP/err"; then
    pass cli_validate_checks_files
else
    fail cli_validate_checks_files "exit $rc; err='$(cat "$TMP/err")'"
fi

if [ "$(effective "$GEN_YML" cluster.node_type)" = "master" ] \
    && [ "$(effective "$GEN_YML" auth.disabled)" = "false" ] \
    && [ "$(effective "$GEN_YML" remote.https.port)" = "1517" ] \
    && [ "$(effective "$GEN_YML" remote.legacy.protocol)" = '["tcp"]' ]; then
    pass cli_get_scalar_bool_list
else
    fail cli_get_scalar_bool_list "node_type='$(effective "$GEN_YML" cluster.node_type)' disabled='$(effective "$GEN_YML" auth.disabled)' port='$(effective "$GEN_YML" remote.https.port)' protocol='$(effective "$GEN_YML" remote.legacy.protocol)'"
fi

rc=$(run "$CLI" --skip-file-checks -f "$GEN_YML" get wdb.backup.global)
object=$(cat "$TMP/out")
rc_missing=$(run "$CLI" --skip-file-checks -f "$GEN_YML" get remote.https.verification_mode)
case "$object" in
    \{*\"interval\"*\}) object_ok=yes ;;
    *) object_ok=no ;;
esac
if [ "$rc" = 0 ] && [ "$object_ok" = yes ] && [ "$rc_missing" = 2 ] && grep -q 'is not set' "$TMP/err"; then
    pass cli_get_object_and_missing
else
    fail cli_get_object_and_missing "object exit $rc '$object'; missing exit $rc_missing err='$(cat "$TMP/err")'"
fi

rc=$(run "$CLI" --skip-file-checks -f "$MIN_YML" dump)
if [ "$rc" = 0 ] && grep -q '"remote"' "$TMP/out" && grep -q '"cluster"' "$TMP/out" \
    && [ "$(effective "$MIN_YML" wdb.backup.global.interval)" = "1d" ]; then
    pass cli_dump_defaults
else
    fail cli_dump_defaults "exit $rc; interval='$(effective "$MIN_YML" wdb.backup.global.interval)'"
fi

# locate: byte ranges of the values asked for, in the order of the file, and never a value.
# bytes <file> <begin> <end>: the bytes of the file in [begin, end).
bytes() { tail -c "+$(($2 + 1))" "$1" | head -c "$(($3 - $2))"; }
# field <n> <name>: field <name> of the n-th (1-based) object in $TMP/out.
field() { tr '{' '\n' < "$TMP/out" | sed -n "$(($1 + 1))p" | sed -n "s/.*\"$2\":\\([0-9]*\\).*/\\1/p"; }
KEY=$(effective "$GEN_YML" cluster.key)
rc=$(run "$CLI" -f "$GEN_YML" locate /remote/https/port /cluster/key)
if [ "$rc" = 0 ] && [ ! -s "$TMP/err" ] && [ "$(grep -o '"pointer"' "$TMP/out" | wc -l)" = 2 ] \
    && grep -q '^\[{"pointer":"/remote/https/port","begin":' "$TMP/out" \
    && [ "$(bytes "$GEN_YML" "$(field 2 begin)" "$(field 2 end)")" = "\"$KEY\"" ] \
    && [ "$(bytes "$GEN_YML" "$(field 1 begin)" "$(field 1 end)")" = "1517" ] \
    && ! grep -q "$KEY" "$TMP/out"; then
    pass cli_locate_ranges
else
    fail cli_locate_ranges "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")'"
fi

rc=$(run "$CLI" -f "$GEN_YML" locate /cluster/absent)
if [ "$rc" = 0 ] && [ "$(cat "$TMP/out")" = "[]" ]; then
    pass cli_locate_absent_pointer
else
    fail cli_locate_absent_pointer "exit $rc; out='$(cat "$TMP/out")'"
fi

printf 'cluster:\n  key: "%s"\n  name: [\n' "$KEY" > "$TMP/broken.yml"
rc=$(run "$CLI" -f "$TMP/broken.yml" locate /cluster/key)
if [ "$rc" = 1 ] && [ ! -s "$TMP/out" ] && grep -q "^(1244): Invalid configuration at '/': invalid YAML: line" "$TMP/err" \
    && ! grep -q "$KEY" "$TMP/err"; then
    pass cli_locate_invalid_yaml
else
    fail cli_locate_invalid_yaml "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")'"
fi

rc=$(run "$CLI" -f "$TMP/no-such.yml" locate /cluster/key)
rc_usage=$(run "$CLI" -f "$GEN_YML" locate)
if [ "$rc" = 1 ] && [ "$rc_usage" = 1 ] && grep -q "'locate' takes one or more JSON pointers" "$TMP/err"; then
    pass cli_locate_missing_file_and_usage
else
    fail cli_locate_missing_file_and_usage "exit $rc / $rc_usage; err='$(cat "$TMP/err")'"
fi

# A dotted key is not a pointer: refused, never answered with [] as an absent value is, even beside a real pointer.
rc=$(run "$CLI" -f "$GEN_YML" locate cluster.key)
rc_mixed=$(run "$CLI" -f "$GEN_YML" locate /cluster/key cluster.name)
if [ "$rc" = 1 ] && [ "$rc_mixed" = 1 ] && [ ! -s "$TMP/out" ] \
    && grep -qF "'locate' takes JSON pointers, which start with '/' (e.g. /cluster/key, not cluster.key): 'cluster.name'" "$TMP/err"; then
    pass cli_locate_refuses_a_dotted_key
else
    fail cli_locate_refuses_a_dotted_key "exit $rc / $rc_mixed; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")'"
fi

# A block scalar's range is its indicator and its text, up to the line break that ends it.
printf 'cluster:\n  name: "wazuh"\n  key: |-\n    %s\n  port: 1516\n' "$KEY" > "$TMP/block.yml"
rc=$(run "$CLI" -f "$TMP/block.yml" locate /cluster/key)
if [ "$rc" = 0 ] && [ "$(grep -o '"pointer"' "$TMP/out" | wc -l)" = 1 ] \
    && [ "$(bytes "$TMP/block.yml" "$(field 1 begin)" "$(field 1 end)")" = "|-
    $KEY" ] && ! grep -qF "$KEY" "$TMP/out"; then
    pass cli_locate_block_scalar
else
    fail cli_locate_block_scalar "exit $rc; out='$(cat "$TMP/out")'"
fi

# A collection's range runs from its first item to the end of its last value, the outer one listed first; the
# answer still names no value of either.
printf 'cluster:\n  key: "%s"\n  nodes:\n    - "master"\n    - "worker"\n  port: 1516\n' "$KEY" > "$TMP/collection.yml"
rc=$(run "$CLI" -f "$TMP/collection.yml" locate /cluster/nodes /cluster)
if [ "$rc" = 0 ] && [ "$(grep -o '"pointer"' "$TMP/out" | wc -l)" = 2 ] \
    && grep -q '^\[{"pointer":"/cluster","begin":' "$TMP/out" \
    && [ "$(bytes "$TMP/collection.yml" "$(field 1 begin)" "$(field 1 end)")" = "key: \"$KEY\"
  nodes:
    - \"master\"
    - \"worker\"
  port: 1516" ] \
    && [ "$(bytes "$TMP/collection.yml" "$(field 2 begin)" "$(field 2 end)")" = "- \"master\"
    - \"worker\"" ] \
    && ! grep -qF "$KEY" "$TMP/out" && ! grep -q 'master\|worker' "$TMP/out"; then
    pass cli_locate_collection
else
    fail cli_locate_collection "exit $rc; out='$(cat "$TMP/out")'"
fi

# line and column are those of the value's start, the column in characters; begin and end stay byte offsets.
printf '# \303\261and\303\272\ncluster: {name: "\303\261and\303\272", key: "%s"}\n' "$KEY" > "$TMP/positions.yml"
rc=$(run "$CLI" -f "$TMP/positions.yml" locate /cluster/key /cluster/name)
if [ "$rc" = 0 ] && [ "$(cat "$TMP/out")" = \
    '[{"pointer":"/cluster/name","begin":26,"end":35,"line":2,"column":17},{"pointer":"/cluster/key","begin":42,"end":76,"line":2,"column":31}]' ]; then
    pass cli_locate_line_and_column
else
    fail cli_locate_line_and_column "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")'"
fi

# The 1 MiB limit of every load: a file of exactly 1048576 bytes is located, one byte more is refused with nothing
# on standard output.
pad() { head -c "$1" /dev/zero | tr '\0' '#'; }
printf 'cluster:\n  key: "%s"\n' "$KEY" > "$TMP/at-limit.yml"
{ pad $((1048576 - $(wc -c < "$TMP/at-limit.yml") - 1)); printf '\n'; } >> "$TMP/at-limit.yml"
{ cat "$TMP/at-limit.yml"; printf '\n'; } > "$TMP/over-limit.yml"
rc_at=$(run "$CLI" -f "$TMP/at-limit.yml" locate /cluster/key)
out_at=$(cat "$TMP/out")
rc=$(run "$CLI" -f "$TMP/over-limit.yml" locate /cluster/key)
if [ "$(wc -c < "$TMP/at-limit.yml")" = 1048576 ] && [ "$rc_at" = 0 ] \
    && [ "$out_at" = '[{"pointer":"/cluster/key","begin":16,"end":50,"line":2,"column":8}]' ] \
    && [ "$rc" = 1 ] && [ ! -s "$TMP/out" ] \
    && [ "$(cat "$TMP/err")" = "(1244): Invalid configuration at '/': configuration file larger than 1048576 bytes." ]; then
    pass cli_locate_size_limit
else
    fail cli_locate_size_limit "exit $rc_at / $rc; out='$out_at' err='$(cat "$TMP/err")'"
fi

# The default file is the fixed /etc/wazuh-manager/wazuh-manager.yml: a home (here one that does hold
# an etc/wazuh-manager.yml) never moves it. Asserted on the error path when this host has no such file;
# on one that does, only that the home's copy was not the file read. An installed manager's directory that this
# user cannot search hides whether the file is there: the error then names the file and the denial.
DEFAULT_CONF=/etc/wazuh-manager/wazuh-manager.yml
# unsearchable <file>: the directory of <file> exists and this user cannot look into it.
unsearchable() { [ -d "$(dirname "$1")" ] && [ ! -x "$(dirname "$1")" ]; }
mkdir -p "$TMP/home/etc"
cp "$TMP/yes-boolean.yml" "$TMP/home/etc/wazuh-manager.yml"
rc=$( (export WAZUH_MANAGER_HOME="$TMP/home"; "$CLI" --skip-file-checks validate > "$TMP/out" 2> "$TMP/err"; echo $?) )
if [ -e "$DEFAULT_CONF" ]; then
    if ! grep -q '/auth/use_password' "$TMP/err"; then
        pass cli_default_file_is_fixed
    else
        fail cli_default_file_is_fixed "read the home's etc/wazuh-manager.yml; err='$(cat "$TMP/err")'"
    fi
elif unsearchable "$DEFAULT_CONF"; then
    if [ "$rc" = 1 ] && grep -q "cannot be read: $DEFAULT_CONF: Permission denied" "$TMP/err"; then
        pass cli_default_file_is_fixed
    else
        fail cli_default_file_is_fixed "exit $rc; err='$(cat "$TMP/err")'"
    fi
elif [ "$rc" = 1 ] && grep -q '(1239)' "$TMP/err" && grep -q "$DEFAULT_CONF" "$TMP/err"; then
    pass cli_default_file_is_fixed
else
    fail cli_default_file_is_fixed "exit $rc; err='$(cat "$TMP/err")'"
fi

# migrate-to-yml converts the previous version's file: its default is /etc/wazuh-manager/wazuh-manager.conf.
# --check keeps whatever this host has there in memory; only a missing file is asserted by name.
LEGACY_DEFAULT=/etc/wazuh-manager/wazuh-manager.conf
rc=$(run "$CLI" --skip-file-checks migrate-to-yml --check)
if [ -e "$LEGACY_DEFAULT" ]; then
    if ! grep -q '(1239)' "$TMP/err"; then
        pass cli_migrate_default_is_the_legacy_file
    else
        fail cli_migrate_default_is_the_legacy_file "exit $rc; err='$(cat "$TMP/err")'"
    fi
elif unsearchable "$LEGACY_DEFAULT"; then
    if [ "$rc" = 1 ] && grep -q "cannot be read: $LEGACY_DEFAULT: Permission denied" "$TMP/err"; then
        pass cli_migrate_default_is_the_legacy_file
    else
        fail cli_migrate_default_is_the_legacy_file "exit $rc; err='$(cat "$TMP/err")'"
    fi
elif [ "$rc" = 1 ] && grep -q "(1239): Configuration file not found: '$LEGACY_DEFAULT'." "$TMP/err"; then
    pass cli_migrate_default_is_the_legacy_file
else
    fail cli_migrate_default_is_the_legacy_file "exit $rc; err='$(cat "$TMP/err")'"
fi

# --------------------------------------------------------- migrate-to-yml ------------------------------------
# The conversions run with --skip-file-checks: the defaults name certificates under /etc/wazuh-manager/certs,
# which the host running the tests may not have. cli_migrate_file_check_names_path covers the checks.
# abspath <file>: the absolute path with `.` and `..` resolved by name, as the converter's header prints it.
abspath() { echo "$(cd "$(dirname "$1")" && pwd -L)/$(basename "$1")"; }

MINIMAL="$VALID/minimal-valid.conf"
KEY=0123456789abcdef0123456789abcdef
expected=$(printf '%s\n' \
    "# Converted from $(abspath "$MINIMAL") by wazuh-manager-conf migrate-to-yml." \
    "# Comments in the original file are not carried over." \
    "cluster:" "  key: \"$KEY\"" "indexer:" "  hosts:" '    - "https://127.0.0.1:9200"')
rc=$(run "$CLI" --skip-file-checks -f "$MINIMAL" migrate-to-yml)
if [ "$rc" = 0 ] && [ "$(cat "$TMP/out")" = "$expected" ] && [ ! -s "$TMP/err" ]; then
    pass cli_migrate_stdout
else
    fail cli_migrate_stdout "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")'"
fi

failed=""
for vector in "$VALID"/*.conf; do
    rc=$(run "$CLI" --skip-file-checks -f "$vector" migrate-to-yml --check)
    if [ "$rc" != 0 ] || [ -s "$TMP/out" ] || [ -s "$TMP/err" ]; then
        failed="$failed $(basename "$vector")"
    fi
done
if [ -z "$failed" ]; then
    pass cli_migrate_every_valid_vector
else
    fail cli_migrate_every_valid_vector "failed:$failed"
fi

failed=""
for vector in "$INVALID/true-false-boolean.conf" "$INVALID/raw-ampersand.conf"; do
    rc=$(run "$CLI" --skip-file-checks -f "$vector" migrate-to-yml)
    if [ "$rc" != 1 ] || [ -s "$TMP/out" ] || ! grep -q '^(1244): ' "$TMP/err"; then
        failed="$failed $(basename "$vector")"
    fi
done
if [ -z "$failed" ]; then
    pass cli_migrate_invalid
else
    fail cli_migrate_invalid "failed:$failed"
fi

rc=$(run "$CLI" -f "$TMP/no-such.conf" migrate-to-yml)
if [ "$rc" = 1 ] && grep -q '^(1239): ' "$TMP/err" && [ ! -s "$TMP/out" ]; then
    pass cli_migrate_missing_file
else
    fail cli_migrate_missing_file "exit $rc; err='$(cat "$TMP/err")'"
fi

# -o: a new file with the source's permissions, and its owner when run as root (only root can give a file away).
cp "$MINIMAL" "$TMP/source.conf"
chmod 640 "$TMP/source.conf"
owner="$(id -u):$(id -g)"
if [ "$(id -u)" = 0 ]; then
    chown 65534:65534 "$TMP/source.conf"
    owner="65534:65534"
fi
"$CLI" --skip-file-checks -f "$TMP/source.conf" migrate-to-yml > "$TMP/printed.yml" 2> /dev/null
rc=$(run "$CLI" --skip-file-checks -f "$TMP/source.conf" -o "$TMP/written.yml" migrate-to-yml)
if [ "$rc" = 0 ] && [ ! -s "$TMP/out" ] && [ ! -s "$TMP/err" ] && cmp -s "$TMP/written.yml" "$TMP/printed.yml" \
    && [ "$(stat -c %a "$TMP/written.yml")" = 640 ] && [ "$(stat -c %u:%g "$TMP/written.yml")" = "$owner" ]; then
    pass cli_migrate_output_file
else
    fail cli_migrate_output_file "exit $rc; err='$(cat "$TMP/err")' mode/owner: $(stat -c '%a %u:%g' "$TMP/written.yml" 2> /dev/null)"
fi

echo keep > "$TMP/exists.yml"
rc=$(run "$CLI" -f "$MINIMAL" -o "$TMP/exists.yml" migrate-to-yml)
if [ "$rc" = 1 ] && [ "$(cat "$TMP/exists.yml")" = keep ] && grep -q 'already exists' "$TMP/err"; then
    pass cli_migrate_output_exists
else
    fail cli_migrate_output_exists "exit $rc; err='$(cat "$TMP/err")' file='$(cat "$TMP/exists.yml")'"
fi

rc=$(run "$CLI" --skip-file-checks -f "$INVALID/true-false-boolean.conf" -o "$TMP/never.yml" migrate-to-yml)
if [ "$rc" = 1 ] && [ ! -e "$TMP/never.yml" ]; then
    pass cli_migrate_output_on_failure
else
    fail cli_migrate_output_on_failure "exit $rc; err='$(cat "$TMP/err")'"
fi

rc=$(run "$CLI" --skip-file-checks -f "$MINIMAL" migrate-to-yml --check)
rc_invalid=$(run "$CLI" --skip-file-checks -f "$INVALID/true-false-boolean.conf" migrate-to-yml --check)
rc_both=$(run "$CLI" -f "$MINIMAL" -o "$TMP/check.yml" --check migrate-to-yml)
if [ "$rc" = 0 ] && [ "$rc_invalid" = 1 ] && [ "$rc_both" = 1 ] && grep -q 'cannot be used together' "$TMP/err" \
    && [ ! -e "$TMP/check.yml" ]; then
    pass cli_migrate_check
else
    fail cli_migrate_check "exit $rc / $rc_invalid / $rc_both; err='$(cat "$TMP/err")'"
fi

failed=""
rc=$(run "$CLI" -f "$MINIMAL" migrate-to-yml extra)
grep -q 'takes no arguments' "$TMP/err" && [ "$rc" = 1 ] || failed="$failed extra-argument"
rc=$(run "$CLI" -f "$MINIMAL" -o "$TMP/o.yml" validate)
grep -q "apply only to 'migrate-to-yml'" "$TMP/err" && [ "$rc" = 1 ] || failed="$failed -o-with-validate"
rc=$(run "$CLI" -f "$MINIMAL" --check dump)
grep -q "apply only to 'migrate-to-yml'" "$TMP/err" && [ "$rc" = 1 ] || failed="$failed --check-with-dump"
"$CLI" --help | grep -q '^  migrate-to-yml ' || failed="$failed help"
if [ -z "$failed" ] && [ ! -e "$TMP/o.yml" ]; then
    pass cli_migrate_usage
else
    fail cli_migrate_usage "failed:$failed"
fi

# No message prints a secret: the cluster key of an invalid file stays out of every stream.
SECRET_VECTOR="$INVALID/cluster-key-length.conf"
secret=$(sed -n 's/.*<key>\([^<]*\)<\/key>.*/\1/p' "$SECRET_VECTOR")
leaks=""
for mode in --check "-o $TMP/secret.yml"; do
    # $mode unquoted on purpose: one option, or an option and its argument.
    "$CLI" --skip-file-checks -f "$SECRET_VECTOR" $mode migrate-to-yml > "$TMP/out" 2> "$TMP/err"
    if [ -n "$secret" ] && grep -qF "$secret" "$TMP/out" "$TMP/err"; then
        leaks="$leaks $mode"
    fi
done
if [ -n "$secret" ] && [ -z "$leaks" ] && [ ! -e "$TMP/secret.yml" ]; then
    pass cli_migrate_no_secret
else
    fail cli_migrate_no_secret "secret='${secret:+set}' leaked in:$leaks"
fi

# With file checks on, a certificate that is not there is named by its path; the cluster key still is not.
missing=/etc/wazuh-manager/certs/missing-for-this-test
sed "s#</wazuh_config>#<auth><ssl_manager_cert>$missing.pem</ssl_manager_cert><ssl_manager_key>$missing-key.pem</ssl_manager_key></auth></wazuh_config>#" \
    "$MINIMAL" > "$TMP/missing-cert.conf"
rc=$(run "$CLI" -f "$TMP/missing-cert.conf" migrate-to-yml)
if [ "$rc" = 1 ] && [ ! -s "$TMP/out" ] && grep -qF "/auth/ssl_manager_cert': file not found: $missing.pem" "$TMP/err" \
    && ! grep -qF "$KEY" "$TMP/err"; then
    pass cli_migrate_file_check_names_path
else
    fail cli_migrate_file_check_names_path "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")'"
fi

# ---------------------------------------------------- migrate-to-yml --replace --------------------------------
# The upgrade step, each case in a directory of its own: C = wazuh-manager.conf, Y = wazuh-manager.yml beside it,
# B = C.deprecated_backup.
# case_dir <name>: a new empty directory. leftovers <dir>: the temporary files a run left behind.
case_dir() { mkdir "$TMP/replace-$1" && echo "$TMP/replace-$1"; }
leftovers() { find "$1" -name '.wazuh-manager.yml.*'; }
replace() { run "$CLI" --skip-file-checks -f "$1/wazuh-manager.conf" migrate-to-yml --replace; }

D=$(case_dir happy)
cp "$MINIMAL" "$D/wazuh-manager.conf"
chmod 640 "$D/wazuh-manager.conf"
[ "$(id -u)" = 0 ] && chown 65534:65534 "$D/wazuh-manager.conf"
"$CLI" --skip-file-checks -f "$D/wazuh-manager.conf" migrate-to-yml > "$TMP/expected.yml" 2> /dev/null
rc=$(replace "$D")
line="$D/wazuh-manager.conf converted to $D/wazuh-manager.yml; original kept as $D/wazuh-manager.conf.deprecated_backup."
if [ "$rc" = 0 ] && [ "$(cat "$TMP/out")" = "$line" ] && [ ! -s "$TMP/err" ] \
    && cmp -s "$D/wazuh-manager.yml" "$TMP/expected.yml" && cmp -s "$D/wazuh-manager.conf.deprecated_backup" "$MINIMAL" \
    && [ ! -e "$D/wazuh-manager.conf" ] && [ -z "$(leftovers "$D")" ] \
    && [ "$(stat -c %a "$D/wazuh-manager.yml")" = 640 ] && [ "$(stat -c %u:%g "$D/wazuh-manager.yml")" = "$owner" ] \
    && ! grep -qF "$KEY" "$TMP/out" "$TMP/err"; then
    pass cli_replace_happy
else
    fail cli_replace_happy "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")' files: $(ls -lA "$D" | tr '\n' ' ')"
fi

# A second run finds the YAML and does nothing.
before=$(ls -lA "$D")
rc=$(replace "$D")
if [ "$rc" = 0 ] && [ ! -s "$TMP/out" ] && [ ! -s "$TMP/err" ] && [ "$(ls -lA "$D")" = "$before" ] \
    && cmp -s "$D/wazuh-manager.yml" "$TMP/expected.yml"; then
    pass cli_replace_twice
else
    fail cli_replace_twice "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")'"
fi

D=$(case_dir yaml-present)
echo 'kept: true' > "$D/wazuh-manager.yml"
rc=$(replace "$D")
if [ "$rc" = 0 ] && [ ! -s "$TMP/out" ] && [ ! -s "$TMP/err" ] && [ "$(cat "$D/wazuh-manager.yml")" = 'kept: true' ] \
    && [ "$(ls -A "$D")" = wazuh-manager.yml ]; then
    pass cli_replace_yaml_present
else
    fail cli_replace_yaml_present "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")' files: $(ls -A "$D" | tr '\n' ' ')"
fi

D=$(case_dir both-present)
echo 'kept: true' > "$D/wazuh-manager.yml"
cp "$MINIMAL" "$D/wazuh-manager.conf"
rc=$(replace "$D")
if [ "$rc" = 0 ] && [ ! -s "$TMP/out" ] && grep -qF "$D/wazuh-manager.conf is ignored" "$TMP/err" \
    && [ "$(cat "$D/wazuh-manager.yml")" = 'kept: true' ] && cmp -s "$D/wazuh-manager.conf" "$MINIMAL" \
    && [ ! -e "$D/wazuh-manager.conf.deprecated_backup" ]; then
    pass cli_replace_both_present
else
    fail cli_replace_both_present "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")'"
fi

D=$(case_dir backup-present)
cp "$MINIMAL" "$D/wazuh-manager.conf"
echo 'an older backup' > "$D/wazuh-manager.conf.deprecated_backup"
rc=$(replace "$D")
if [ "$rc" = 0 ] && [ "$(cat "$TMP/out")" = "$D/wazuh-manager.conf converted to $D/wazuh-manager.yml; $D/wazuh-manager.conf left in place." ] \
    && grep -qF "$D/wazuh-manager.conf.deprecated_backup already exists" "$TMP/err" && [ -s "$D/wazuh-manager.yml" ] \
    && cmp -s "$D/wazuh-manager.conf" "$MINIMAL" \
    && [ "$(cat "$D/wazuh-manager.conf.deprecated_backup")" = 'an older backup' ] && [ -z "$(leftovers "$D")" ]; then
    pass cli_replace_backup_present
else
    fail cli_replace_backup_present "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")'"
fi

D=$(case_dir nothing)
rc=$(replace "$D")
if [ "$rc" = 0 ] && [ ! -s "$TMP/out" ] && [ ! -s "$TMP/err" ] && [ -z "$(ls -A "$D")" ]; then
    pass cli_replace_nothing
else
    fail cli_replace_nothing "exit $rc; out='$(cat "$TMP/out")' err='$(cat "$TMP/err")' files: $(ls -A "$D" | tr '\n' ' ')"
fi

D=$(case_dir invalid)
cp "$INVALID/true-false-boolean.conf" "$D/wazuh-manager.conf"
rc=$(replace "$D")
if [ "$rc" = 1 ] && [ ! -s "$TMP/out" ] && grep -q '^(1244): ' "$TMP/err" \
    && cmp -s "$D/wazuh-manager.conf" "$INVALID/true-false-boolean.conf" && [ "$(ls -A "$D")" = wazuh-manager.conf ]; then
    pass cli_replace_invalid
else
    fail cli_replace_invalid "exit $rc; err='$(cat "$TMP/err")' files: $(ls -A "$D" | tr '\n' ' ')"
fi

# A file system without hard links: link() refused with EPERM, as some network volumes do, through a preloaded shim.
# Nothing changes, the error names the cause and the conversion by hand, and that conversion works there.
cat > "$TMP/nolink.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
int link(const char *from, const char *to)
{
    const char *name = strrchr(to, '/');
    if (name != NULL && strcmp(name + 1, "wazuh-manager.yml") == 0)
    {
        errno = EPERM;
        return -1;
    }
    int (*real)(const char *, const char *) = (int (*)(const char *, const char *))dlsym(RTLD_NEXT, "link");
    return real(from, to);
}
EOF
D=$(case_dir nolink)
cp "$MINIMAL" "$D/wazuh-manager.conf"
"$CLI" --skip-file-checks -f "$D/wazuh-manager.conf" migrate-to-yml > "$TMP/nolink.yml" 2> /dev/null
if cc -shared -fPIC -o "$TMP/nolink.so" "$TMP/nolink.c" -ldl 2> "$TMP/cc.err"; then
    rc=$(LD_PRELOAD="$TMP/nolink.so" replace "$D")
    by_hand="-f $D/wazuh-manager.conf migrate-to-yml -o $D/wazuh-manager.yml', then rename $D/wazuh-manager.conf to $D/wazuh-manager.conf.deprecated_backup"
    if [ "$rc" = 1 ] && [ ! -s "$TMP/out" ] && grep -qF "may not support hard links" "$TMP/err" \
        && grep -qF -- "$by_hand" "$TMP/err" \
        && cmp -s "$D/wazuh-manager.conf" "$MINIMAL" && [ "$(ls -A "$D")" = wazuh-manager.conf ] \
        && LD_PRELOAD="$TMP/nolink.so" "$CLI" --skip-file-checks -f "$D/wazuh-manager.conf" migrate-to-yml \
            -o "$D/wazuh-manager.yml" > /dev/null 2>&1 \
        && mv "$D/wazuh-manager.conf" "$D/wazuh-manager.conf.deprecated_backup" \
        && cmp -s "$D/wazuh-manager.yml" "$TMP/nolink.yml"; then
        pass cli_replace_without_hard_links
    else
        fail cli_replace_without_hard_links "exit $rc; err='$(cat "$TMP/err")' files: $(ls -A "$D" | tr '\n' ' ')"
    fi
else
    fail cli_replace_without_hard_links "cannot build the link() shim: $(cat "$TMP/cc.err")"
fi

# A relative -f: the YAML and the backup land beside it, nowhere else.
D=$(case_dir relative)
cp "$MINIMAL" "$D/wazuh-manager.conf"
rc=$(cd "$D" && "$CLI" --skip-file-checks -f wazuh-manager.conf migrate-to-yml --replace > "$TMP/out" 2> "$TMP/err"; echo $?)
if [ "$rc" = 0 ] && [ "$(ls -A "$D" | tr '\n' ' ')" = "wazuh-manager.conf.deprecated_backup wazuh-manager.yml " ] \
    && [ ! -e "$TMP/wazuh-manager.yml" ]; then
    pass cli_replace_relative_path
else
    fail cli_replace_relative_path "exit $rc; err='$(cat "$TMP/err")' files: $(ls -A "$D" | tr '\n' ' ')"
fi

failed=""
rc=$(run "$CLI" -f "$MINIMAL" -o "$TMP/r.yml" --replace migrate-to-yml)
grep -q 'cannot be used together' "$TMP/err" && [ "$rc" = 1 ] || failed="$failed with-o"
rc=$(run "$CLI" -f "$MINIMAL" --check --replace migrate-to-yml)
grep -q 'cannot be used together' "$TMP/err" && [ "$rc" = 1 ] || failed="$failed with--check"
rc=$(run "$CLI" -f "$MINIMAL" --replace validate)
grep -q "apply only to 'migrate-to-yml'" "$TMP/err" && [ "$rc" = 1 ] || failed="$failed with-validate"
"$CLI" --help | grep -q '^  --replace ' || failed="$failed help"
if [ -z "$failed" ] && [ ! -e "$TMP/r.yml" ]; then
    pass cli_replace_usage
else
    fail cli_replace_usage "failed:$failed"
fi

# The cluster key of a file that fails conversion stays out of every stream, and the file stays as it was.
D=$(case_dir secret)
cp "$SECRET_VECTOR" "$D/wazuh-manager.conf"
rc=$(replace "$D")
if [ "$rc" = 1 ] && [ -n "$secret" ] && ! grep -qF "$secret" "$TMP/out" "$TMP/err" \
    && cmp -s "$D/wazuh-manager.conf" "$SECRET_VECTOR" && [ "$(ls -A "$D")" = wazuh-manager.conf ]; then
    pass cli_replace_no_secret
else
    fail cli_replace_no_secret "exit $rc; files: $(ls -A "$D" | tr '\n' ' ')"
fi

# ------------------------------------------------------- installer output ------------------------------------
# The YAML file the installer generates must load as it is, whatever its variables hold. Scratch mirror:
# gen_wazuh.sh resolves ./etc relative to <script>/../..
MIRROR="$TMP/repo"
mkdir -p "$MIRROR/src/init"
ln -s "$REPO/etc" "$MIRROR/etc"
[ -f "$REPO/VERSION.json" ] && ln -s "$REPO/VERSION.json" "$MIRROR/VERSION.json"
for script in "$REPO"/src/init/*.sh; do
    ln -s "$script" "$MIRROR/src/init/$(basename "$script")"
done

# gen <yml-out> [VAR=value ...]: the manager configuration goes to stdout.
gen() {
    conf_out="$1"; shift
    (
        cd "$MIRROR" || exit 2
        for assignment in "$@"; do
            export "$assignment"
        done
        sh src/init/gen_wazuh.sh conf manager ubuntu 24.04 /var/wazuh-manager > "$conf_out" 2> "$TMP/gen.err"
    )
}
# without_cluster_key <file>: the effective document with the random cluster key replaced.
without_cluster_key() {
    "$CLI" --skip-file-checks -f "$1" dump 2> /dev/null | sed 's/"key": "[0-9a-f]\{32\}"/"key": "<random>"/'
}

if gen "$TMP/w.yml" \
    && [ -s "$TMP/w.yml" ] \
    && "$CLI" --skip-file-checks validate -f "$TMP/w.yml" > /dev/null 2> "$TMP/err" \
    && key=$(effective "$TMP/w.yml" cluster.key) && [ "$(printf '%s' "$key" | wc -c)" = 32 ] \
    && [ ! -e "$MIRROR/wazuh.conf.temp" ]; then
    pass gen_conf_validates_strict
else
    fail gen_conf_validates_strict "gen.err='$(cat "$TMP/gen.err" 2> /dev/null)' err='$(cat "$TMP/err" 2> /dev/null)' key='${key:-}'"
fi

# The YAML templates describe the configuration the XML ones did: the same effective document as the vector
# holding the previous installer output (converted), the random cluster key aside.
if [ -s "$TMP/w.yml" ] && as_yaml "$GEN" "$TMP/previous.yml" \
    && without_cluster_key "$TMP/w.yml" > "$TMP/now.json" \
    && without_cluster_key "$TMP/previous.yml" > "$TMP/before.json" \
    && grep -q '"key": "<random>"' "$TMP/now.json" && cmp -s "$TMP/now.json" "$TMP/before.json"; then
    pass gen_conf_matches_previous_document
else
    fail gen_conf_matches_previous_document "$(diff "$TMP/before.json" "$TMP/now.json" 2> /dev/null | head -20 | tr '\n' ' ')"
fi

# yes/no variables become booleans, the protocol list one item per protocol, the rest quoted strings.
if gen "$TMP/v.yml" \
    WAZUH_REMOTE_LEGACY_PROTOCOL=tcp,udp WAZUH_REMOTE_HTTPS_BIND_ADDR=0.0.0.0 WAZUH_REMOTE_HTTPS_DUAL_STACK=yes \
    WAZUH_REMOTE_LEGACY_RIDS_CLOSING_TIME=10m WAZUH_REMOTE_HTTPS_MAX_BODY_SIZE=2M WAZUH_REMOTE_LEGACY_ENABLED=no \
    WAZUH_REMOTE_AGENTS_ALLOW_HIGHER_VERSIONS=yes WAZUH_REMOTE_LEGACY_QUEUE_SIZE=1000 \
    && "$CLI" --skip-file-checks validate -f "$TMP/v.yml" > /dev/null 2> "$TMP/err" \
    && [ "$(effective "$TMP/v.yml" remote.legacy.protocol)" = '["tcp","udp"]' ] \
    && [ "$(effective "$TMP/v.yml" remote.https.dual_stack)" = "true" ] \
    && [ "$(effective "$TMP/v.yml" remote.legacy.enabled)" = "false" ] \
    && [ "$(effective "$TMP/v.yml" remote.agents.allow_higher_versions)" = "true" ] \
    && [ "$(effective "$TMP/v.yml" remote.legacy.queue_size)" = "1000" ] \
    && [ "$(effective "$TMP/v.yml" remote.https.bind_addr)" = "0.0.0.0" ] \
    && [ "$(effective "$TMP/v.yml" remote.legacy.rids_closing_time)" = "10m" ] \
    && [ "$(effective "$TMP/v.yml" remote.https.max_body_size)" = "2M" ]; then
    pass gen_remote_vars_roundtrip
else
    fail gen_remote_vars_roundtrip "gen.err='$(cat "$TMP/gen.err" 2> /dev/null)' err='$(cat "$TMP/err" 2> /dev/null)' remote: $(sed -n '/^remote:/,/^[a-z]/p' "$TMP/v.yml" 2> /dev/null | tr '\n' ' ')"
fi

# An IPv6 legacy listener with no address leaves local_ip out (remoted then applies its IPv6 default); an explicit
# address is still written. connection_overtake_time is written as the integer it is.
if gen "$TMP/v6.yml" WAZUH_REMOTE_LEGACY_IPV6=yes WAZUH_REMOTE_LEGACY_CONNECTION_OVERTAKE_TIME=120 \
    && "$CLI" --skip-file-checks validate -f "$TMP/v6.yml" > /dev/null 2> "$TMP/err" \
    && [ "$(effective "$TMP/v6.yml" remote.legacy.ipv6)" = "true" ] \
    && ! sed -n '/^remote:/,/^[a-z]/p' "$TMP/v6.yml" | grep -q 'local_ip' \
    && [ "$(effective "$TMP/v6.yml" remote.legacy.connection_overtake_time)" = "120" ] \
    && grep -q '^    connection_overtake_time: 120$' "$TMP/v6.yml" \
    && gen "$TMP/v6addr.yml" WAZUH_REMOTE_LEGACY_IPV6=yes WAZUH_REMOTE_LEGACY_LOCAL_IP=:: \
    && "$CLI" --skip-file-checks validate -f "$TMP/v6addr.yml" > /dev/null 2> "$TMP/err" \
    && [ "$(effective "$TMP/v6addr.yml" remote.legacy.local_ip)" = "::" ]; then
    pass gen_remote_ipv6_and_overtake_time
else
    fail gen_remote_ipv6_and_overtake_time "gen.err='$(cat "$TMP/gen.err" 2> /dev/null)' err='$(cat "$TMP/err" 2> /dev/null)' remote: $(sed -n '/^remote:/,/^[a-z]/p' "$TMP/v6.yml" 2> /dev/null | tr '\n' ' ')"
fi

# write_manager <yml-out> [VAR=value ...]: WriteManager() itself, for the branch gen_wazuh.sh never takes (it always
# enables authd): install.sh disables authd when the operator answers no (USER_ENABLE_AUTHD=n). Run by sh, as
# gen_wazuh.sh is: the installer scripts are not written for this suite's `set -u`.
write_manager() {
    conf_out="$1"; shift
    (
        cd "$MIRROR" || exit 2
        for assignment in "$@"; do
            export "$assignment"
        done
        NEWCONFIG="$TMP/write-manager.temp" sh -c '
            . src/init/shared.sh && . src/init/inst-functions.sh || exit 2
            INSTYPE=server DIST_NAME=ubuntu DIST_VER=24 DIST_SUBVER=04
            WriteManager no_localfiles && cat "$NEWCONFIG" && rm -f "$NEWCONFIG"'
    ) > "$conf_out" 2> "$TMP/gen.err"
}

# Authd disabled: a valid file with auth.disabled, its other options as the enabled block has them, and the custom
# HTTPS pair in ssl_manager_cert/key, as when authd is enabled.
if write_manager "$TMP/noauthd.yml" AUTHD=no WAZUH_REMOTE_HTTPS_CERTIFICATE=/etc/wazuh-manager/certs/server.pem \
    WAZUH_REMOTE_HTTPS_KEY=/etc/wazuh-manager/certs/server-key.pem \
    && [ ! -s "$TMP/gen.err" ] \
    && "$CLI" --skip-file-checks validate -f "$TMP/noauthd.yml" > /dev/null 2> "$TMP/err" \
    && [ "$(effective "$TMP/noauthd.yml" auth.disabled)" = "true" ] \
    && [ "$(effective "$TMP/noauthd.yml" auth.port)" = "1515" ] \
    && [ "$(effective "$TMP/noauthd.yml" auth.ssl_manager_cert)" = "/etc/wazuh-manager/certs/server.pem" ] \
    && [ "$(effective "$TMP/noauthd.yml" auth.ssl_manager_key)" = "/etc/wazuh-manager/certs/server-key.pem" ] \
    && key=$(effective "$TMP/noauthd.yml" cluster.key) && [ "$(printf '%s' "$key" | wc -c)" = 32 ] \
    && [ ! -e "$TMP/write-manager.temp" ]; then
    pass gen_conf_authd_disabled
else
    fail gen_conf_authd_disabled "gen.err='$(cat "$TMP/gen.err" 2> /dev/null)' err='$(cat "$TMP/err" 2> /dev/null)' auth: $(sed -n '/^auth:/,/^$/p' "$TMP/noauthd.yml" 2> /dev/null | tr '\n' ' ')"
fi

# The packages run the generator on hosts that may lack sed, grep, awk, openssl, hostname and
# lsb_release: with none of them on PATH it still writes the same valid file (header, auth
# certificate paths and a 32-hex-digit cluster key).
NOTOOLS="$TMP/notools"
mkdir -p "$NOTOOLS"
for tool in /usr/bin/* /bin/*; do
    case "$(basename "$tool")" in
        sed|grep|egrep|fgrep|awk|gawk|mawk|nawk|openssl|hostname|lsb_release) continue ;;
    esac
    [ -e "$NOTOOLS/$(basename "$tool")" ] || ln -s "$tool" "$NOTOOLS/$(basename "$tool")"
done
if gen "$TMP/n.yml" "PATH=$NOTOOLS" WAZUH_REMOTE_HTTPS_CERTIFICATE=/etc/wazuh-manager/certs/server.pem \
    WAZUH_REMOTE_HTTPS_KEY=/etc/wazuh-manager/certs/server-key.pem \
    && ! PATH="$NOTOOLS" command -v sed > /dev/null && ! PATH="$NOTOOLS" command -v awk > /dev/null \
    && [ ! -s "$TMP/gen.err" ] \
    && "$CLI" --skip-file-checks validate -f "$TMP/n.yml" > /dev/null 2> "$TMP/err" \
    && [ "$(sed -n 1p "$TMP/n.yml")" = "# Wazuh - Manager - Default configuration for ubuntu 24.04" ] \
    && [ "$(effective "$TMP/n.yml" auth.ssl_manager_cert)" = "/etc/wazuh-manager/certs/server.pem" ] \
    && [ "$(effective "$TMP/n.yml" auth.ssl_manager_key)" = "/etc/wazuh-manager/certs/server-key.pem" ] \
    && key=$(effective "$TMP/n.yml" cluster.key) && [ "$(printf '%s' "$key" | tr -d '0-9a-f' | wc -c)" = 0 ] \
    && [ "$(printf '%s' "$key" | wc -c)" = 32 ]; then
    pass gen_without_text_tools
else
    fail gen_without_text_tools "gen.err='$(cat "$TMP/gen.err" 2> /dev/null)' err='$(cat "$TMP/err" 2> /dev/null)' header='$(sed -n 1p "$TMP/n.yml" 2> /dev/null)' key='${key:-}'"
fi

# A certificate path outside /etc/wazuh-manager/certs would install and then never start: the
# generator refuses it, naming the variable.
if ! gen "$TMP/c.yml" WAZUH_REMOTE_HTTPS_CERTIFICATE=/opt/certs/server.pem \
    WAZUH_REMOTE_HTTPS_KEY=/etc/wazuh-manager/certs/server-key.pem \
    && grep -q WAZUH_REMOTE_HTTPS_CERTIFICATE "$TMP/gen.err"; then
    pass gen_certs_path_rejected
else
    fail gen_certs_path_rejected "gen.err='$(cat "$TMP/gen.err" 2> /dev/null)'"
fi

# Every free-text value is written quoted and escaped: quotes, backslashes and the former XML metacharacters
# reach the file and read back byte for byte.
ODD_CA='/etc/wazuh-manager/certs/a&b<c>"d\e'"'"'f: #g.pem'
if gen "$TMP/q.yml" "WAZUH_REMOTE_HTTPS_CA=$ODD_CA" \
    && "$CLI" --skip-file-checks validate -f "$TMP/q.yml" > /dev/null 2> "$TMP/err" \
    && [ "$(effective "$TMP/q.yml" remote.https.ca)" = "$ODD_CA" ]; then
    pass gen_quotes_escaped
else
    fail gen_quotes_escaped "gen.err='$(cat "$TMP/gen.err" 2> /dev/null)' err='$(cat "$TMP/err" 2> /dev/null)' got='$(effective "$TMP/q.yml" remote.https.ca)'"
fi

# A control character cannot reach the file as typed: refused before anything is written, naming the variable.
gen "$TMP/u.yml" "WAZUH_REMOTE_HTTPS_CIPHERS=TLS_AES_256_GCM_SHA384
TLS_AES_128_GCM_SHA256"
rc=$?
if [ "$rc" != 0 ] && grep -q 'WAZUH_REMOTE_HTTPS_CIPHERS' "$TMP/gen.err" && grep -q 'control characters' "$TMP/gen.err" \
    && [ ! -e "$MIRROR/wazuh.conf.temp" ] && [ ! -s "$TMP/u.yml" ]; then
    pass gen_control_char_rejected
else
    fail gen_control_char_rejected "exit $rc; gen.err='$(cat "$TMP/gen.err" 2> /dev/null)'; leftovers: $(ls "$MIRROR" 2> /dev/null | tr '\n' ' ')"
fi

echo "manager_conf_cli_test: $((TOTAL - FAILS))/$TOTAL passed"
[ "$FAILS" = 0 ]