#!/usr/bin/env bash
set -euo pipefail
# ---------------------------------------------------------------------------
# prepare_manager.sh — Configure a local manager for agent-mode benchmarking.
#
# Agent-mode runs enroll a synthetic fleet, and they do it the way a 5.x agent
# handed an enrollment token does: POST /enroll on 1517 with a `wazuh-enroll+jwt`
# bearer. So this script does three things. The first two do NOT weaken the
# manager's enrollment policy; the third removes a rate ceiling on purpose and
# says so:
#
#   1. makes remote enrollment reachable:
#          <disabled>no</disabled>
#          <remote_enrollment>yes</remote_enrollment>
#      (remoted serves /enroll only while both hold). --max-agents N sets the
#      enrollment cap, which is NOT a configuration-file option (the schema
#      refuses an unknown <auth> child): it writes the internal option
#          authd.max_agents=N      (0 = no limit, the default)
#      to /etc/wazuh-manager/wazuh-manager-internal-options.conf instead.
#   2. mints ONE multi-use enrollment token for the fleet and writes it to
#      --token-file (default: .enrollment_token next to this script), which
#      run_benchmark.sh picks up by itself. authd's defaults apply: 30 days,
#      unlimited uses.
#
#   3. takes the two UNAUTHENTICATED routes' rate limits out of the way:
#          <remote><https><enroll_rate_limit>0</enroll_rate_limit>
#          <remote><https><cacerts_rate_limit>0</cacerts_rate_limit>
#      0 is the documented "no limit" (issue #39129). Unlike 1 and 2 this DOES
#      remove a bound the shipped defaults apply -- 100 req/s on /enroll and 50
#      on /cacerts, counted for the endpoint as a whole rather than per agent --
#      and it is removed on purpose: those ceilings are sized for a fleet's
#      steady state, while the harness deliberately asks faster than that to
#      measure capacity and the listener's per-request cost. Left in place, the
#      `cacerts` scenario's 200 unpaced requests spend the burst and then get
#      429s, which is not what it is measuring. Use --keep-rate-limits to
#      benchmark the limiter itself; the sender counts a 429 either way
#      (docu/15-cacerts.md, docu/16-enroll-https.md).
#
# <use_password> and /etc/wazuh-manager/authd.pass are left exactly as installed: the token
# bearer is verified in every mode, so a benchmark now runs against the same
# enrollment policy a production manager has (issue #39054).
#
# --open-1515 additionally does the OLD flip -- <use_password>no</use_password>
# and removing /etc/wazuh-manager/authd.pass -- which the legacy bootstrap needs, since the
# 1515 protocol carries no credential, and writes <legacy_enrollment>yes</legacy_enrollment>,
# since the installer leaves the legacy channel, and 1515 with it, disabled:
#   sudo ./prepare_manager.sh --open-1515
#   ./run_benchmark.sh --scenario ... --mode agent --bootstrap 1515
# That is for comparing the two first-contact paths on one manager. It opens
# unauthenticated enrollment to anything that can reach port 1515, and a later
# run WITHOUT the flag does not undo it: put <use_password> and <legacy_enrollment> back by
# hand (the one-time .bak next to the config has the original) when done comparing.
#
# The mint is checked against the running listener certificate (authd 9025), so
# --address must be one of its SANs; the default is read from the certificate
# itself. --no-mint skips it (an --open-1515-only preparation, or a token you
# already have).
#
# It is idempotent: re-running it converges to the same block and mints a fresh
# token. It edits the config in place (a .bak is written once) and restarts the
# manager unless --no-restart is given.
#
# A/B sides. The indexer A/B (ab_indexer.sh) runs the SAME manager home with
# two builds, the pre-v2 one ("v1") and the branch's ("v2"), each saved ONCE as a snapshot:
#   <snapshots>/<side>/snapshot.tar           bin/ lib/ and framework/.../site-packages, whole
#   <snapshots>/<side>/manifest.txt           the files in the tar, one per line
#   <snapshots>/<side>/internal-options.conf  the installed internal-options when it was saved
#   --save-side SIDE   write that snapshot from the installed manager (stops nothing, changes nothing)
#   --side SIDE        restore it: stop the manager, delete what the OTHER side's manifest has and
#                      this one does not (a partial swap segfaults: every artifact class or none),
#                      unpack the whole tar, apply the side's internal-options (the snapshot's file
#                      with the overrides of ab_options/<side>.conf: the same queue capacity on both
#                      sides), run `wazuh-manager-conf validate`. The manager is left
#                      stopped for the enrollment preparation below, which restarts it; with
#                      --side-only the restore itself restarts it and nothing else runs.
#   --side-only        with --side: skip the enrollment preparation
#   --snapshots DIR    default $AB_SNAPSHOTS, else results_ab/snapshots next to this script
#   --restore-original put back the internal-options the manager had before the first --side
#                      (the one-time <internal-options>.ab-orig backup) and restart it. The binaries
#                      are NOT restored by this: --side only swaps between the two saved builds, so to
#                      get the original install back run `--side vX --side-only` for the saved side that
#                      matches it (or reinstall: skill stack-env), then `--restore-original`.
#   --dry-run          print every step and touch nothing (no config, no manager, no files)
#
# Usage:
#   sudo ./prepare_manager.sh [--conf PATH] [--internal-options PATH]
#                             [--max-agents N] [--address HOST]
#                             [--token-file PATH] [--no-mint] [--open-1515]
#                             [--keep-rate-limits] [--no-restart]
#                             [--side v1|v2 [--side-only]] [--save-side v1|v2] [--restore-original]
#                             [--snapshots DIR] [--dry-run]
# ---------------------------------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The manager configuration directory is fixed: a custom home never moves it.
# (AB_CONF_DIR exists only so the tests can use a scratch directory.)
CONF_DIR="${AB_CONF_DIR:-/etc/wazuh-manager}"
CONF="$CONF_DIR/wazuh-manager.conf"
INTERNAL_OPTIONS="$CONF_DIR/wazuh-manager-internal-options.conf"
MAX_AGENTS=""
RESTART=true
OPEN_1515=false
MINT=true
KEEP_RATE_LIMITS=false
ADDRESS=""
TOKEN_FILE="$SCRIPT_DIR/.enrollment_token"
PYTHON="${PYTHON:-python3}"
SIDE=""
SIDE_ONLY=false
SAVE_SIDE=""
RESTORE_ORIGINAL=false
DRY_RUN=false
SNAPSHOTS="${AB_SNAPSHOTS:-$SCRIPT_DIR/results_ab/snapshots}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --conf)        CONF="$2"; shift 2 ;;
        --internal-options) INTERNAL_OPTIONS="$2"; shift 2 ;;
        --max-agents)  MAX_AGENTS="$2"; shift 2 ;;
        --address)     ADDRESS="$2"; shift 2 ;;
        --token-file)  TOKEN_FILE="$2"; shift 2 ;;
        --no-mint)     MINT=false; shift ;;
        --open-1515)   OPEN_1515=true; shift ;;
        --keep-rate-limits) KEEP_RATE_LIMITS=true; shift ;;
        --no-restart)  RESTART=false; shift ;;
        --side)        SIDE="$2"; shift 2 ;;
        --side-only)   SIDE_ONLY=true; shift ;;
        --save-side)   SAVE_SIDE="$2"; shift 2 ;;
        --restore-original) RESTORE_ORIGINAL=true; shift ;;
        --snapshots)   SNAPSHOTS="$2"; shift 2 ;;
        --dry-run)     DRY_RUN=true; shift ;;
        -h|--help)
            grep '^#' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "prepare_manager: unknown option $1" >&2; exit 1 ;;
    esac
done

# authd accepts authd.max_agents in [0, INT_MAX] and exits at startup on anything else, so a typo
# would take the manager down after the restart: refuse it here instead.
if [[ -n "$MAX_AGENTS" ]] && ! [[ "$MAX_AGENTS" =~ ^[0-9]+$ && "$MAX_AGENTS" -le 2147483647 ]]; then
    echo "prepare_manager: --max-agents must be an integer in [0, 2147483647], got '$MAX_AGENTS'" >&2
    exit 1
fi

for _s in "$SIDE" "$SAVE_SIDE"; do
    [[ -z "$_s" || "$_s" == "v1" || "$_s" == "v2" ]] || {
        echo "prepare_manager: a side is v1 or v2 (got '$_s')" >&2; exit 1; }
done
if [[ -n "$SIDE" && -n "$SAVE_SIDE" ]]; then
    echo "prepare_manager: --side and --save-side contradict each other" >&2; exit 1
fi
if $RESTORE_ORIGINAL && [[ -n "$SIDE$SAVE_SIDE" ]]; then
    echo "prepare_manager: --restore-original stands alone (no --side / --save-side)" >&2; exit 1
fi
if $SIDE_ONLY && [[ -z "$SIDE" ]]; then
    echo "prepare_manager: --side-only needs --side" >&2; exit 1
fi

if [[ ! -f "$CONF" ]] && ! $DRY_RUN; then
    echo "Error: config not found: $CONF" >&2
    echo "  Is the manager installed? Pass --conf to point at wazuh-manager.conf." >&2
    exit 1
fi

# The manager's home (its binaries and sockets). The configuration no longer lives
# under it, so it cannot be derived from --conf: WAZUH_MANAGER_HOME selects it.
WAZUH_HOME="${WAZUH_MANAGER_HOME:-/var/wazuh-manager}"
CONTROL="$WAZUH_HOME/bin/wazuh-manager-control"
AUTHD="$WAZUH_HOME/bin/wazuh-manager-authd"

# ---------------------------------------------------------------------------
# A/B sides: save and restore a snapshot (see the header). Every mutating command goes through
# step(), so --dry-run prints the whole procedure and changes nothing.
# ---------------------------------------------------------------------------
step() {
    if $DRY_RUN; then
        echo "  [dry-run] $*"
    else
        "$@"
    fi
}

# The directories a snapshot holds, relative to the home. site-packages is found, not assumed:
# its python3.N component depends on the bundled interpreter.
snapshot_members() {
    local d
    for d in bin lib; do
        [[ -d "$WAZUH_HOME/$d" ]] && printf '%s\n' "$d"
    done
    if [[ -d "$WAZUH_HOME/framework" ]]; then
        find "$WAZUH_HOME/framework" -maxdepth 6 -type d -name site-packages -printf 'framework/%P\n' 2>/dev/null | LC_ALL=C sort
    fi
}

save_side() {
    local dir="$SNAPSHOTS/$SAVE_SIDE" members
    echo "Saving side $SAVE_SIDE from $WAZUH_HOME into $dir ..."
    members=()
    # A dry run does not even read the home: the members are named, not resolved.
    $DRY_RUN || mapfile -t members < <(snapshot_members)
    if [[ ${#members[@]} -eq 0 ]] && ! $DRY_RUN; then
        echo "Error: nothing to save under $WAZUH_HOME (no bin/ lib/ framework)." >&2
        exit 1
    fi
    step mkdir -p "$dir"
    echo "  members: ${members[*]:-(bin lib framework/.../site-packages, resolved at run time)}"
    step tar -cpf "$dir/snapshot.tar" -C "$WAZUH_HOME" "${members[@]}"
    if $DRY_RUN; then
        echo "  [dry-run] tar -tf $dir/snapshot.tar | grep -v '/\$' | sort > $dir/manifest.txt"
    else
        tar -tf "$dir/snapshot.tar" | grep -v '/$' | LC_ALL=C sort > "$dir/manifest.txt"
        echo "  manifest: $(wc -l < "$dir/manifest.txt") files"
    fi
    step cp -p "$CONF_DIR/wazuh-manager-internal-options.conf" "$dir/internal-options.conf"
    echo "Done."
}

# The side's internal-options: the snapshot's file with the keys of ab_options/<side>.conf
# replaced (or added). Both are `module.option=value`; comments and blanks pass through.
merge_options() {  # base overrides out
    "$PYTHON" - "$1" "$2" "$3" <<'PYOPT'
import os
import sys

base, over, out = sys.argv[1:4]


def parse(path):
    found = {}
    if os.path.isfile(path):
        for line in open(path, encoding="utf-8"):
            t = line.strip()
            if t and not t.startswith("#") and "=" in t:
                found[t.split("=", 1)[0].strip()] = t
    return found


ov = parse(over)
lines = []
if os.path.isfile(base):
    for line in open(base, encoding="utf-8").read().splitlines():
        t = line.strip()
        if t and not t.startswith("#") and "=" in t and t.split("=", 1)[0].strip() in ov:
            continue
        lines.append(line)
if ov:
    lines += ["", "# ab_options (manager_benchmark A/B side overrides)"] + list(ov.values())
open(out, "w", encoding="utf-8").write("\n".join(lines) + "\n")
PYOPT
}

restore_side() {
    local dir="$SNAPSHOTS/$SIDE" other="v2" overrides="$SCRIPT_DIR/ab_options/$SIDE.conf"
    local opts="$CONF_DIR/wazuh-manager-internal-options.conf" f extra tmp
    [[ "$SIDE" == "v2" ]] && other="v1"
    echo "Restoring side $SIDE from $dir ..."
    for f in "$dir/snapshot.tar" "$dir/manifest.txt"; do
        if [[ ! -f "$f" ]]; then
            if $DRY_RUN; then
                echo "  (dry-run) missing $f: the real run would stop here"
            else
                echo "Error: $f not found; save the side first (--save-side $SIDE)." >&2
                exit 1
            fi
        fi
    done
    echo "  1. stop the manager"
    if [[ ! -x "$CONTROL" ]] && ! $DRY_RUN; then
        echo "Error: $CONTROL not found." >&2
        exit 1
    fi
    step "$CONTROL" stop
    echo "  2. delete what side $other added and side $SIDE does not have"
    if [[ -f "$SNAPSHOTS/$other/manifest.txt" && -f "$dir/manifest.txt" ]]; then
        extra="$(comm -23 <(LC_ALL=C sort "$SNAPSHOTS/$other/manifest.txt") <(LC_ALL=C sort "$dir/manifest.txt"))"
        echo "     $(printf '%s\n' "$extra" | grep -c . || true) file(s)"
        printf '%s\n' "$extra" | grep . | head -n 20 | sed 's/^/     rm /' || true
        if ! $DRY_RUN; then
            # grep . exits 1 on an empty list (the other side adds nothing): that must not abort (set -e)
            { printf '%s\n' "$extra" | grep . || true; } | while read -r f; do rm -f -- "$WAZUH_HOME/$f"; done
        fi
    else
        echo "     (no manifest of side $other: nothing to subtract)"
    fi
    echo "  3. unpack the whole snapshot over $WAZUH_HOME"
    step tar -xpf "$dir/snapshot.tar" -C "$WAZUH_HOME"
    echo "  4. internal-options: $dir/internal-options.conf + overrides of $overrides"
    if [[ -f "$overrides" ]]; then
        grep -v '^[[:space:]]*\(#\|$\)' "$overrides" | sed 's/^/     /' || true
    else
        echo "     (no $overrides: the snapshot's file as saved)"
    fi
    if $DRY_RUN; then
        echo "  [dry-run] backup once $opts.ab-orig, then write the merged file to $opts"
    else
        if [[ -f "$opts" && ! -f "$opts.ab-orig" ]]; then cp -p "$opts" "$opts.ab-orig"; fi
        tmp="$(mktemp)"
        merge_options "$dir/internal-options.conf" "$overrides" "$tmp"
        cat "$tmp" > "$opts"
        rm -f "$tmp"
    fi
    echo "  5. the shared wazuh-manager.conf must validate with this side's binary"
    step "$WAZUH_HOME/bin/wazuh-manager-conf" -f "$CONF" -H "$WAZUH_HOME" validate
    if $SIDE_ONLY; then
        echo "  6. restart: $CONTROL restart"
        if $RESTART; then step "$CONTROL" restart; else echo "     (--no-restart)"; fi
    else
        echo "  6. left stopped: the enrollment preparation below restarts it"
    fi
}

restore_original() {
    local opts="$CONF_DIR/wazuh-manager-internal-options.conf"
    if [[ ! -f "$opts.ab-orig" ]]; then
        if $DRY_RUN; then
            echo "  (dry-run) missing $opts.ab-orig: the real run would stop here"
        else
            echo "Error: $opts.ab-orig not found: no --side restore has been done on this manager." >&2
            exit 1
        fi
    fi
    echo "Restoring the original internal-options from $opts.ab-orig ..."
    echo "  1. stop the manager"
    step "$CONTROL" stop
    echo "  2. $opts.ab-orig -> $opts, then drop the backup"
    step cp -p "$opts.ab-orig" "$opts"
    step rm -f "$opts.ab-orig"
    echo "  3. restart: $CONTROL start"
    if $RESTART; then step "$CONTROL" start; else echo "     (--no-restart)"; fi
    echo "Done. bin/ and lib/ stay as the last side left them: --side vX --side-only for the saved side"
    echo "that matches the original install, or a fresh install (skill stack-env)."
}

if $RESTORE_ORIGINAL; then
    restore_original
    exit 0
fi
if [[ -n "$SAVE_SIDE" ]]; then
    save_side
    exit 0
fi
if [[ -n "$SIDE" ]]; then
    restore_side
    if $SIDE_ONLY; then
        echo "Side $SIDE restored (--side-only: enrollment preparation skipped)."
        exit 0
    fi
fi

if $DRY_RUN; then
    echo "[dry-run] would configure reachable remote enrollment in $CONF"
    echo "[dry-run] would set remote.https enroll/cacerts rate limits to 0 (unless --keep-rate-limits)"
    if $RESTART; then echo "[dry-run] would restart the manager"; fi
    if $MINT; then echo "[dry-run] would mint the fleet's enrollment token into $TOKEN_FILE"; fi
    exit 0
fi

echo "Configuring reachable remote enrollment in $CONF ..."
OPEN_1515="$OPEN_1515" KEEP_RATE_LIMITS="$KEEP_RATE_LIMITS" "$PYTHON" - "$CONF" <<'PY'
import os, re, sys

path = sys.argv[1]
open_1515 = os.environ.get("OPEN_1515", "") == "true"
with open(path, "r", encoding="utf-8") as fh:
    original = fh.read()
text = original

def mask_comments(s):
    """A same-length copy of s with every XML comment blanked out.

    A manager config legitimately carries commented-out examples -- the installed one ships
    `<!-- <ssl_agent_ca></ssl_agent_ca> -->` -- and a plain regex happily matches inside them:
    rewriting a value there leaves the option commented out while this script reports success,
    so the run measures a manager that still has the shipped ceilings.

    Blanked rather than deleted so every offset still addresses the same character of the
    original: callers match on the mask and slice the original. And MASKED rather than
    "match, then discard the ones inside comments", because a discarded match has already
    consumed the text it spans -- a comment holding an unbalanced `<https>` would let
    `<https>.*?</https>` start inside the comment and run past the REAL block's closing tag,
    hiding the real element and making this script add a second one. That is a valid config
    turned into `(1244) duplicate element`, so the tags inside a comment must never be visible
    to the regex at all.
    """
    if "<!--" not in s:
        return s
    out = list(s)
    for m in re.finditer(r"<!--.*?-->", s, re.DOTALL):
        for i in range(m.start(), m.end()):
            if out[i] != "\n":  # keep the line structure so offsets stay easy to eyeball
                out[i] = " "
    return "".join(out)


def live_search(pattern, s):
    """First match of pattern in s, ignoring anything inside an XML comment.

    NOTE: group(0) comes from the masked copy, so slice s with start()/end() whenever you need
    the real text.
    """
    return re.search(pattern, mask_comments(s), re.DOTALL)


def indent_before(s, pos):
    """The run of spaces/tabs immediately before pos, read from the ORIGINAL text.

    Taken from s and not from a capture group on the mask: a blanked comment looks exactly like
    indentation, so `([ \t]*)</auth>` on the mask can match characters that are really comment
    body -- and cutting there would split `<!-- ... -->` in half and leave the comment
    unterminated. Walking back over real spaces/tabs only can never enter a comment, because the
    character before a comment's body is always its `>`.
    """
    i = pos
    while i > 0 and s[i - 1] in " \t":
        i -= 1
    return i, s[i:pos]


def set_child(block, tag, value, parent="auth"):
    """Set <tag>value</tag> inside a <parent> block string, adding it if absent."""
    m = live_search(rf"<{tag}>.*?</{tag}>", block)
    if m:
        return block[:m.start()] + f"<{tag}>{value}</{tag}>" + block[m.end():]
    # insert just before </parent>, indented one level in from the closing tag, so this works
    # for <auth> at any depth and for the more deeply nested <remote><https>
    close = live_search(rf"</{parent}>", block)
    if close is None:
        return block
    cut, indent = indent_before(block, close.start())
    return (block[:cut]
            + f"{indent}  <{tag}>{value}</{tag}>\n{indent}</{parent}>"
            + block[close.end():])

auth_pat = re.compile(r"<auth>.*?</auth>", re.DOTALL)
m = live_search(auth_pat.pattern, text)
if m:
    block = text[m.start():m.end()]
else:
    # No <auth> block: create one before the closing root tag. The 5.x manager
    # config root is <wazuh_config>; older configs use <ossec_config>.
    block = ("<auth>\n"
             "    <disabled>no</disabled>\n"
             "    <remote_enrollment>yes</remote_enrollment>\n"
             "  </auth>")
    idx = -1
    for root_close in ("</wazuh_config>", "</ossec_config>"):
        idx = text.rfind(root_close)
        if idx != -1:
            break
    if idx == -1:
        sys.stderr.write("no </wazuh_config> or </ossec_config> found; is this a manager config?\n")
        sys.exit(2)
    text = text[:idx] + "  " + block + "\n" + text[idx:]
    m = live_search(auth_pat.pattern, text)
    block = text[m.start():m.end()]

new_block = block
new_block = set_child(new_block, "disabled", "no")
new_block = set_child(new_block, "remote_enrollment", "yes")
# An earlier version of this script wrote <max_agents> here. The schema refuses it (the cap is the
# internal option authd.max_agents), so a leftover one would keep the manager from starting: drop it.
stale = live_search(r"[ \t]*<max_agents>.*?</max_agents>[ \t]*\n?", new_block)
if stale:
    new_block = new_block[:stale.start()] + new_block[stale.end():]
# use_password is otherwise NOT touched: the enrollment-token bootstrap works
# whatever it says, and a benchmark should not soften the manager it measures.
if open_1515:
    new_block = set_child(new_block, "use_password", "no")
    new_block = set_child(new_block, "legacy_enrollment", "yes")

if new_block != block:
    text = text[:m.start()] + new_block + text[m.end():]

# The two unauthenticated routes' rate limits (see the header, item 3). 0 is "no limit".
# <https> is unique in the manager schema (only remote.https defines it) and the installer
# always writes the block, so a plain search is enough; an <https>-less config still gets one
# inside <remote> rather than silently keeping the shipped ceilings.
rate_note = "kept as configured (--keep-rate-limits)"
if os.environ.get("KEEP_RATE_LIMITS", "") != "true":
    hm = live_search(r"<https>.*?</https>", text)
    if hm is None:
        # An EMPTY block is written <https/>: it is still the one element the schema allows, so it
        # has to be grown rather than joined by a second one (that is a 1244 "duplicate element").
        sm = live_search(r"<https\s*/>", text)
        if sm is not None:
            cut, indent = indent_before(text, sm.start())
            text = text[:cut] + f"{indent}<https>\n{indent}</https>" + text[sm.end():]
        else:
            rm = live_search(r"<remote>.*?</remote>", text)
            if rm is None:
                sys.stderr.write("no <remote> block found; cannot clear the endpoint rate limits\n")
                sys.exit(2)
            remote_text = text[rm.start():rm.end()]
            close = live_search(r"</remote>", remote_text)
            if close is None:
                sys.stderr.write("malformed <remote> block; cannot clear the endpoint rate limits\n")
                sys.exit(2)
            cut, indent = indent_before(remote_text, close.start())
            remote_block = (remote_text[:cut]
                            + f"{indent}  <https>\n{indent}  </https>\n"
                            + f"{indent}</remote>"
                            + remote_text[close.end():])
            text = text[:rm.start()] + remote_block + text[rm.end():]
        hm = live_search(r"<https>.*?</https>", text)
        if hm is None:
            sys.stderr.write("could not open a <remote><https> block to clear the rate limits\n")
            sys.exit(2)

    https_block = text[hm.start():hm.end()]
    new_https = set_child(https_block, "enroll_rate_limit", "0", parent="https")
    new_https = set_child(new_https, "cacerts_rate_limit", "0", parent="https")
    if new_https != https_block:
        text = text[:hm.start()] + new_https + text[hm.end():]
    rate_note = "enroll_rate_limit=0 cacerts_rate_limit=0 (no limit, so the harness measures "
    rate_note += "capacity and not the ceiling)"

# One-time backup, then write.
bak = path + ".bak"
if not os.path.exists(bak):
    with open(bak, "w", encoding="utf-8") as fh:
        fh.write(original)
with open(path, "w", encoding="utf-8") as fh:
    fh.write(text)
print("  auth block updated")
print(f"  remote.https rate limits: {rate_note}")
PY

if [[ -n "$MAX_AGENTS" ]]; then
    echo "Setting authd.max_agents=$MAX_AGENTS in $INTERNAL_OPTIONS ..."
    if [[ ! -e "$INTERNAL_OPTIONS" ]]; then
        # The installed file is root:wazuh-manager 0640 and authd reads it after dropping privileges.
        install -m 0640 -o root -g wazuh-manager /dev/null "$INTERNAL_OPTIONS"
    fi
    # Rewritten in place (same inode), so the installed owner and mode are kept.
    "$PYTHON" - "$INTERNAL_OPTIONS" "$MAX_AGENTS" <<'PY'
import re, sys

path, value = sys.argv[1], sys.argv[2]
with open(path, "r+", encoding="utf-8") as fh:
    lines = fh.read().splitlines()
    pattern = re.compile(r"^\s*authd\.max_agents\s*=")
    kept = [line for line in lines if not pattern.match(line)]
    kept.append(f"authd.max_agents={value}")
    fh.seek(0)
    fh.write("\n".join(kept) + "\n")
    fh.truncate()
PY
fi

if $OPEN_1515; then
    echo "  --open-1515: legacy_enrollment=yes, use_password=no (unauthenticated enrollment on port 1515 is now open)"
    PASS_FILE="$CONF_DIR/authd.pass"
    if [[ -f "$PASS_FILE" ]]; then
        rm -f "$PASS_FILE"
        echo "  removed $PASS_FILE"
    fi
fi

if $RESTART; then
    if [[ -x "$CONTROL" ]]; then
        echo "Restarting the manager..."
        "$CONTROL" restart
    else
        echo "Note: $CONTROL not found; restart the manager manually to apply." >&2
    fi
else
    echo "Not restarting (--no-restart). Restart the manager to apply."
fi

# ---------------------------------------------------------------------------
# The fleet's enrollment token.
# ---------------------------------------------------------------------------
if ! $MINT; then
    echo "Not minting an enrollment token (--no-mint)."
    echo "Done."
    exit 0
fi

# <remote><https><certificate>, scoped to the <https> block; a relative value resolves against the home.
listener_cert() {
    local cert
    cert="$(sed -n '/<https>/,/<\/https>/p' "$CONF" 2>/dev/null \
        | sed -n "s:.*<certificate>\(.*\)</certificate>.*:\1:p" | head -1)" || true
    [[ -n "$cert" ]] || cert="$CONF_DIR/certs/remoted.pem"
    [[ "$cert" == /* ]] || cert="$WAZUH_HOME/$cert"
    printf '%s\n' "$cert"
}

# A name the listener certificate actually carries: authd refuses to mint for an
# address that is not one of its SANs, because an agent has nothing else to
# verify the manager against. Prefer a DNS name over loopback, then any DNS
# name, then an IP literal (which authd accepts with a warning).
cert_san_address() {
    local cert="$1" sans found
    command -v openssl >/dev/null 2>&1 || return 0
    [[ -r "$cert" ]] || return 0
    sans="$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null \
        | tr ',' '\n' | sed 's/^[[:space:]]*//')" || return 0
    found="$(printf '%s\n' "$sans" | sed -n 's/^DNS://p' | grep -vx 'localhost' | head -1)" || true
    [[ -n "$found" ]] || found="$(printf '%s\n' "$sans" | sed -n 's/^DNS://p' | head -1)" || true
    [[ -n "$found" ]] || found="$(printf '%s\n' "$sans" | sed -n 's/^IP Address://p' | head -1)" || true
    printf '%s\n' "$found"
}

CERT="$(listener_cert)"
if [[ -z "$ADDRESS" ]]; then
    ADDRESS="$(cert_san_address "$CERT")" || true
    if [[ -z "$ADDRESS" ]]; then
        echo "Error: could not read an address from the listener certificate $CERT." >&2
        echo "  Pass --address with one of its subject alternative names (authd refuses to mint" >&2
        echo "  a token for an address the certificate does not name), or --no-mint and supply" >&2
        echo "  the token yourself with run_benchmark.sh --enroll-token-file." >&2
        exit 1
    fi
    echo "Token address not given; using '$ADDRESS' from $CERT"
fi

if [[ ! -x "$AUTHD" ]]; then
    echo "Error: $AUTHD not found; cannot mint the fleet's enrollment token." >&2
    exit 1
fi

# The CLI prints the token alone on stdout and its id, endpoint and expiry on
# stderr, and it talks to the RUNNING daemon over its local socket -- so after a
# restart, wait for that socket instead of racing it. Without a restart there is
# nothing to wait for: if authd is not up, the mint should say so at once.
if $RESTART; then
    SOCK="$WAZUH_HOME/queue/sockets/auth.sock"
    for _ in $(seq 1 30); do
        [[ -S "$SOCK" ]] && break
        sleep 1
    done
fi

echo "Minting the fleet's enrollment token (--address $ADDRESS) ..."
MINT_ERR="$(mktemp)"
trap 'rm -f "$MINT_ERR"' EXIT
if ! TOKEN="$("$AUTHD" --create-enrollment-token --address "$ADDRESS" \
        --description "manager_benchmark" 2>"$MINT_ERR")"; then
    cat "$MINT_ERR" >&2
    echo "Error: could not mint an enrollment token." >&2
    echo "  A '9025' names the reason: --address must be a subject alternative name of" >&2
    echo "  $CERT, that certificate must name something other than loopback, and" >&2
    echo "  <remote><https><ca_certificate> must have signed it. Minting is master-only." >&2
    exit 1
fi
sed 's/^/  /' "$MINT_ERR"

umask 077
printf '%s\n' "$TOKEN" > "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"
# Written as root, read by the (unprivileged) benchmark run.
if [[ -n "${SUDO_USER:-}" ]] && ! chown "$SUDO_USER" "$TOKEN_FILE"; then
    echo "  note: could not hand $TOKEN_FILE to $SUDO_USER; read it as root" >&2
fi
echo "  token written to $TOKEN_FILE (mode 600)"
echo ""
echo "run_benchmark.sh reads that file by itself. To use it elsewhere:"
echo "  export WAZUH_ENROLLMENT_TOKEN=\"\$(cat $TOKEN_FILE)\""
echo "Revoke it when done: $AUTHD --list-enrollment-tokens / --revoke-enrollment-token <id>"
echo "Done."
