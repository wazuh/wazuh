#!/usr/bin/env bash
set -euo pipefail
# ---------------------------------------------------------------------------
# run_benchmark.sh — Orchestrate one manager_benchmark run end to end.
#
# Starts the GET /metrics scraper (and, if available, a process-resource
# monitor), runs the Go sender against a scenario in either transport mode,
# stops the helpers, and collates everything into summary.json. All load
# parameters live inside the scenario file — this script only chooses the
# transport, the target, and where the artifacts go.
#
#   uds  mode: POST straight to the module socket (the ingestion pipeline alone)
#   agent mode: enroll against authd, then HTTPS to remoted (the whole relay)
#
# Usage:
#   ./run_benchmark.sh --scenario scenarios/real_syscollector_debian.json --mode uds
#   ./run_benchmark.sh --scenario scenarios/real_syscollector_debian.json --mode agent
#
# The cluster NAME the sessions declare is read from the manager's config (the server
# answers 403 to a foreign cluster); --cluster overrides it, and a remote --manager
# must pass it explicitly. There is no node knob: a session declares no cluster node.
#
# --global-prefix (agent mode only): the manager's remote.https.global_prefix. It is
# part of the request target (sent, not signed: the JWT does not cover the target), so it
# must match the manager exactly. Against a prefixed manager without it, every request answers 404 and the run
# reads as a broken manager. Read from the LOCAL manager's config exactly like the
# cluster name, so a default installation needs no flag; a REMOTE --manager must pass
# it. "/" forces the unprefixed paths against a manager that does have one configured.
#
# Agent mode needs the manager prepared once, which also mints the fleet's enrollment
# token (it does NOT weaken auth.use_password; see prepare_manager.sh):
#   sudo ./prepare_manager.sh
#
# --bootstrap enroll-token|1515 (agent mode only): how the fleet obtains its identities.
# The default, enroll-token, is POST /enroll on 1517 with the enrollment token -- what a
# 5.x agent handed a token does, and the only path that works against a manager whose
# auth.use_password is the installed default. 1515 is authd's legacy TCP listener, kept for
# comparing the two first-contact paths; it needs `prepare_manager.sh --open-1515`.
#
# --enroll-token-file FILE (agent mode only): the enrollment token the enroll-token
# bootstrap and any `enroll_https` step (scenarios/enroll_https.json) present, as minted
# on the manager under test with `wazuh-manager-authd --create-enrollment-token --address
# <manager>` and saved to FILE. Not needed after prepare_manager.sh: its .enrollment_token
# next to this script is picked up automatically. WAZUH_ENROLLMENT_TOKEN also works.
#
# --export-csv: after collection, export the latest run's daemon metrics to
# results_<label>/stats-api-*.csv using bench_samples.py (requires pandas).
# Disabled by default. Export failures are reported without changing the sender's exit code.
#
# --keep-agents (agent mode only): skip the pre-run cleanup of bench-* agents, so a
# previous run's agents AND their indexed documents survive -- e.g. to inspect a
# real_* scenario's data in the indexer's dashboard afterward. Mutually exclusive
# with --cleanup-after. Re-running the SAME scenario/label while agents are still
# kept fails enrollment with "Duplicate agent name" (by design, not silently);
# clean up first with ./cleanup_agents.sh.
# ---------------------------------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TS_DIR="$SCRIPT_DIR/tool_simulator"
GO_BIN="$TS_DIR/benchmark_sender"

# Defaults
SCENARIO=""
MODE=""                       # empty => take the scenario's own mode
LABEL=""
SOCKET="/var/wazuh-manager/queue/sockets/inventory-sync-http.sock"
MANAGER="127.0.0.1"
PORT=1517
REG_PORT=1515
SEED=""
CLUSTER=""
GLOBAL_PREFIX=""
ENROLL_TOKEN_FILE=""
BOOTSTRAP="enroll-token"
# Where prepare_manager.sh leaves the token it minted (gitignored).
DEFAULT_TOKEN_FILE="$SCRIPT_DIR/.enrollment_token"
MANAGER_CONF="/etc/wazuh-manager/wazuh-manager.yml"   # fixed: a custom home never moves it
ENROLL_SETTLE=""
DO_METRICS=true
DO_MONITOR=true
DO_CHARTS=true
DO_EXPORT_CSV=false
CLEANUP_AFTER=false
KEEP_AGENTS=false
METRICS_INTERVAL=1

MONITOR_PY="$SCRIPT_DIR/../devContainer/scripts/monitor.py"
GRAPHICS_PY="$SCRIPT_DIR/../devContainer/scripts/monitor_graphics_generator.py"
BENCH_SAMPLES_PY="$SCRIPT_DIR/../devContainer/scripts/bench_samples.py"

PYTHON="${PYTHON:-python3}"
if [[ -n "${VIRTUAL_ENV:-}" && -x "$VIRTUAL_ENV/bin/python3" ]]; then
    PYTHON="$VIRTUAL_ENV/bin/python3"
fi

usage() { grep '^#' "$0" | sed 's/^# \{0,1\}//'; }

# One option of the manager's config as the manager resolves it (its default when unset), read
# by the manager's own wazuh-manager-conf. Prints nothing when the file or the tool is missing or
# the file does not validate, which the callers treat as "not detected" rather than as an error.
conf_value() {
    local cli="${WAZUH_MANAGER_HOME:-/var/wazuh-manager}/bin/wazuh-manager-conf"
    [[ -r "$MANAGER_CONF" && -x "$cli" ]] || return 0
    "$cli" -f "$MANAGER_CONF" --skip-file-checks get "$1" 2>/dev/null || true
}
cluster_name_from_conf() { conf_value cluster.name; }
global_prefix_from_conf() { conf_value remote.https.global_prefix; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --scenario)     SCENARIO="$2"; shift 2 ;;
        --mode)         MODE="$2"; shift 2 ;;
        -l|--label)     LABEL="$2"; shift 2 ;;
        --socket)       SOCKET="$2"; shift 2 ;;
        -m|--manager)   MANAGER="$2"; shift 2 ;;
        -p|--port)      PORT="$2"; shift 2 ;;
        --reg-port)     REG_PORT="$2"; shift 2 ;;
        --seed)         SEED="$2"; shift 2 ;;
        --cluster)      CLUSTER="$2"; shift 2 ;;
        --global-prefix) GLOBAL_PREFIX="$2"; shift 2 ;;
        --enroll-token-file) ENROLL_TOKEN_FILE="$2"; shift 2 ;;
        --bootstrap)    BOOTSTRAP="$2"; shift 2 ;;
        --conf)         MANAGER_CONF="$2"; shift 2 ;;
        --enroll-settle) ENROLL_SETTLE="$2"; shift 2 ;;
        --metrics-interval) METRICS_INTERVAL="$2"; shift 2 ;;
        --no-metrics)   DO_METRICS=false; shift ;;
        --no-monitor)   DO_MONITOR=false; shift ;;
        --no-charts)    DO_CHARTS=false; shift ;;
        --export-csv)   DO_EXPORT_CSV=true; shift ;;
        --cleanup-after) CLEANUP_AFTER=true; shift ;;
        --keep-agents)  KEEP_AGENTS=true; shift ;;
        -h|--help)      usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

[[ -z "$SCENARIO" ]] && { echo "Error: --scenario is required." >&2; usage; exit 1; }
[[ -f "$SCENARIO" ]] || { echo "Error: scenario not found: $SCENARIO" >&2; exit 1; }
if $KEEP_AGENTS && $CLEANUP_AFTER; then
    echo "Error: --keep-agents and --cleanup-after contradict each other (keep vs delete)." >&2
    exit 1
fi

# Resolve the effective mode: CLI override, else the scenario's own field.
EFFECTIVE_MODE="$MODE"
if [[ -z "$EFFECTIVE_MODE" ]]; then
    EFFECTIVE_MODE=$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("mode",""))' "$SCENARIO")
fi
[[ "$EFFECTIVE_MODE" == "uds" || "$EFFECTIVE_MODE" == "agent" ]] || {
    echo "Error: mode must be uds or agent (got '$EFFECTIVE_MODE'). Set it in the scenario or pass --mode." >&2
    exit 1
}

[[ "$BOOTSTRAP" == "enroll-token" || "$BOOTSTRAP" == "1515" ]] || {
    echo "Error: --bootstrap must be enroll-token or 1515 (got '$BOOTSTRAP')." >&2
    exit 1
}

# A uds run enrolls nothing, so it records no bootstrap -- matching what the
# sender writes into sender_summary.json's meta.
PARAMS_BOOTSTRAP=""
[[ "$EFFECTIVE_MODE" == "agent" ]] && PARAMS_BOOTSTRAP="$BOOTSTRAP"

# The enrollment token. Handed over for ANY agent-mode run that has one available:
# the bootstrap is not its only consumer -- an `enroll_https` step needs it too, and
# that step exists under --bootstrap 1515 as well.
if [[ "$EFFECTIVE_MODE" == "agent" && -z "$ENROLL_TOKEN_FILE" && -z "${WAZUH_ENROLLMENT_TOKEN:-}" ]]; then
    if [[ -r "$DEFAULT_TOKEN_FILE" ]]; then
        ENROLL_TOKEN_FILE="$DEFAULT_TOKEN_FILE"
        echo "Enrollment token not given; using $ENROLL_TOKEN_FILE"
    elif [[ "$BOOTSTRAP" == "enroll-token" ]]; then
        # Only the bootstrap makes it a CERTAIN failure, so only the bootstrap stops
        # here -- before the monitor starts and the previous run's agents are deleted.
        # A scenario that needs one for its steps is refused by the sender itself.
        echo "Error: the enroll-token bootstrap needs an enrollment token." >&2
        echo "  Mint one and write it out with:  sudo ./prepare_manager.sh" >&2
        echo "  Or pass --enroll-token-file <file>, set WAZUH_ENROLLMENT_TOKEN, or" >&2
        echo "  bootstrap over the legacy listener with --bootstrap 1515" >&2
        echo "  (which needs sudo ./prepare_manager.sh --open-1515)." >&2
        exit 1
    fi
fi

SC_NAME=$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("name",""))' "$SCENARIO")
[[ -z "$LABEL" ]] && LABEL="${SC_NAME:-$(date +%Y%m%d_%H%M%S)}_${EFFECTIVE_MODE}"

# Resolve the cluster the sessions will declare. The server answers 403 to a foreign
# cluster, and the value belongs to the manager under test, so read it from that
# manager's own config rather than making every caller repeat it. An explicit
# --cluster always wins; a REMOTE manager is never auto-detected, because the local
# config file then describes a different manager and would be silently wrong.
IS_LOCAL_MANAGER=false
[[ "$MANAGER" == "127.0.0.1" || "$MANAGER" == "localhost" || "$MANAGER" == "::1" ]] && IS_LOCAL_MANAGER=true

if [[ -z "$CLUSTER" ]] && $IS_LOCAL_MANAGER; then
    CLUSTER="$(cluster_name_from_conf)"
    [[ -n "$CLUSTER" ]] && echo "Cluster name not given; using '$CLUSTER' from $MANAGER_CONF"
fi
if [[ -z "$CLUSTER" ]]; then
    echo "Error: could not determine the cluster name." >&2
    if $IS_LOCAL_MANAGER; then
        echo "  $MANAGER_CONF is missing or unreadable (try sudo, or pass --conf/--cluster)." >&2
    else
        echo "  --manager is remote ($MANAGER), so the local config is not consulted." >&2
        echo "  Pass --cluster with the REMOTE manager's cluster.name." >&2
    fi
    echo "  Without it every session is answered 403 and the run measures nothing." >&2
    exit 1
fi

# Same resolution for the global endpoint prefix, with one deliberate difference: not
# finding it never aborts the run, which then sends no prefix. Only agent mode
# speaks HTTP to the manager; the UDS path never sees a URL.
if [[ -z "$GLOBAL_PREFIX" ]] && $IS_LOCAL_MANAGER && [[ "$EFFECTIVE_MODE" == "agent" ]]; then
    GLOBAL_PREFIX="$(global_prefix_from_conf)"
    if [[ -n "$GLOBAL_PREFIX" ]]; then
        echo "Global prefix not given; using '$GLOBAL_PREFIX' from $MANAGER_CONF"
    else
        # A file that validates always yields one (the default is /wazuh-manager/), so nothing read means the
        # file is missing, unreadable or refused; a manager that serves under a prefix answers 404 without it.
        echo "Warning: could not read remote.https.global_prefix from $MANAGER_CONF (try sudo, or pass --conf);" >&2
        echo "  sending no prefix. Pass --global-prefix with the manager's value (default /wazuh-manager/)," >&2
        echo "  or every request is answered 404." >&2
    fi
fi

# Build the sender if the binary is missing or stale.
if [[ ! -x "$GO_BIN" || -n "$(find "$TS_DIR" -name '*.go' -newer "$GO_BIN" -print -quit 2>/dev/null)" ]]; then
    echo "Building the sender..."
    ( cd "$TS_DIR" && make build >/dev/null ) || { echo "Error: sender build failed." >&2; exit 1; }
fi

RESULTS_DIR="$SCRIPT_DIR/results_${LABEL}"
mkdir -p "$RESULTS_DIR"
BENCH_CSV="$RESULTS_DIR/bench.csv"
SENDER_JSON="$RESULTS_DIR/sender_summary.json"
MONITOR_DIR="$RESULTS_DIR/monitor"
# The run's lossless server-side artifact: every daemon's statistics, one JSON object
# per scrape. Per-daemon CSVs can be exported on demand with bench_samples.py.
SAMPLES_DIR="$RESULTS_DIR/samples"
SAMPLES_NDJSON="$SAMPLES_DIR/metrics.ndjson"
SUMMARY_JSON="$RESULTS_DIR/summary.json"
cp "$SCENARIO" "$RESULTS_DIR/scenario.json"

echo ""
echo "======================================================="
echo "  manager_benchmark"
echo "======================================================="
echo "  scenario:   $SCENARIO ($SC_NAME)"
echo "  mode:       $EFFECTIVE_MODE"
echo "  results:    $RESULTS_DIR/"
[[ "$EFFECTIVE_MODE" == "uds" ]] && echo "  socket:     $SOCKET"
if [[ "$EFFECTIVE_MODE" == "agent" ]]; then
    if [[ "$BOOTSTRAP" == "1515" ]]; then
        echo "  manager:    $MANAGER:$PORT (bootstrap: 1515 on $REG_PORT)"
    else
        echo "  manager:    $MANAGER:$PORT (bootstrap: POST /enroll with an enrollment token)"
    fi
fi
echo ""

cat > "$RESULTS_DIR/params.json" <<PARAMS
{
    "label": "$LABEL",
    "scenario_path": "$SCENARIO",
    "scenario_name": "$SC_NAME",
    "mode": "$EFFECTIVE_MODE",
    "bootstrap": "$PARAMS_BOOTSTRAP",
    "manager": "$MANAGER",
    "port": $PORT,
    "socket": "$SOCKET",
    "cluster": "$CLUSTER",
    "global_prefix": "$GLOBAL_PREFIX",
    "seed": "$SEED",
    "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
PARAMS

# Pre-run agent cleanup (never touches non-bench agents). Skipped under
# --keep-agents: this is the step that actually destroys a PREVIOUS run's
# agents (and, transitively, its indexed documents) — the enroll-time
# "Duplicate agent name" it exists to avoid is the tradeoff for keeping them.
if [[ "$EFFECTIVE_MODE" == "agent" ]]; then
    if $KEEP_AGENTS; then
        echo "Skipping pre-run cleanup (--keep-agents): a stale bench-* agent from a" \
             "previous kept run will fail enrollment with 'Duplicate agent name'."
    else
        echo "Cleaning up stale bench-* agents..."
        # Its error says why (no password, wrong password, API down); a skipped cleanup leaves the
        # previous fleet registered, so this run's enrollment fails with "Duplicate agent name".
        if ! "$SCRIPT_DIR/cleanup_agents.sh"; then
            echo "  WARNING: pre-run cleanup FAILED (see the error above); stale bench-* agents" \
                 "from a previous run will fail this run's enrollment with 'Duplicate agent name'." >&2
        fi
    fi
fi

# 1. Process + API monitor. It samples the manager's processes AND polls each
#    daemon's statistics, inventory_sync_server's GET /metrics included, so it is
#    the single poller for a normal run.
MONITOR_PID=""
MONITOR_RUNNING=false
if $DO_MONITOR && [[ -f "$MONITOR_PY" ]] && "$PYTHON" -c 'import psutil' 2>/dev/null; then
    mkdir -p "$MONITOR_DIR" "$SAMPLES_DIR"
    echo "Starting process + API monitor..."
    "$PYTHON" "$MONITOR_PY" --output-dir "$MONITOR_DIR" -s 1.0 \
        --ndjson "$SAMPLES_NDJSON" --run-label "$LABEL" \
        --pidfile "$MONITOR_DIR/monitor.pid" --timeout 30 &
    MONITOR_PID=$!
    MONITOR_RUNNING=true
    sleep 2
elif $DO_MONITOR; then
    echo "Note: process monitor unavailable (monitor.py or psutil missing)."
fi

# 2. Fallback scraper. Only when the monitor is NOT running: it needs psutil,
#    and losing the server's own numbers because a Python package is missing
#    would be a worse trade than polling the socket from a shell loop.
SCRAPER_PID=""
if $DO_METRICS && ! $MONITOR_RUNNING && [[ -S "$SOCKET" ]]; then
    echo "Monitor unavailable; falling back to scrape_metrics.sh for GET /metrics..."
    mkdir -p "$SAMPLES_DIR"
    PYTHON="$PYTHON" RUN_LABEL="$LABEL" "$SCRIPT_DIR/scrape_metrics.sh" \
        --socket "$SOCKET" --out "$SAMPLES_NDJSON" --interval "$METRICS_INTERVAL" &
    SCRAPER_PID=$!
elif $DO_METRICS && ! $MONITOR_RUNNING; then
    echo "Note: metrics socket $SOCKET not present; no server metrics for this run."
fi

stop_helper() {  # pid
    local pid="$1"
    [[ -n "$pid" ]] || return 0
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}
cleanup_helpers() { stop_helper "$SCRAPER_PID"; stop_helper "$MONITOR_PID"; }
trap cleanup_helpers EXIT

# 3. Run the sender.
echo ""
echo "Running the sender..."
GO_ARGS=(
    --scenario "$SCENARIO"
    --mode "$EFFECTIVE_MODE"
    --socket "$SOCKET"
    --manager "$MANAGER"
    --port "$PORT"
    --reg-port "$REG_PORT"
    --bootstrap "$BOOTSTRAP"
    --output "$BENCH_CSV"
    --summary-json "$SENDER_JSON"
)
[[ -n "$SEED" ]] && GO_ARGS+=( --seed "$SEED" )
[[ -n "$CLUSTER" ]] && GO_ARGS+=( --cluster "$CLUSTER" )
[[ -n "$GLOBAL_PREFIX" ]] && GO_ARGS+=( --global-prefix "$GLOBAL_PREFIX" )
[[ -n "$ENROLL_TOKEN_FILE" ]] && GO_ARGS+=( --enroll-token-file "$ENROLL_TOKEN_FILE" )
[[ -n "$ENROLL_SETTLE" ]] && GO_ARGS+=( --enroll-settle "$ENROLL_SETTLE" )
SENDER_RC=0
"$GO_BIN" "${GO_ARGS[@]}" || SENDER_RC=$?

# 4. Stop helpers.
cleanup_helpers
trap - EXIT

# 5. Collate.
echo ""
echo "Generating summary.json..."
SUMMARY_ARGS=( --bench "$BENCH_CSV" --out "$SUMMARY_JSON" )
[[ -f "$SENDER_JSON" ]] && SUMMARY_ARGS+=( --sender-json "$SENDER_JSON" )
# One artifact for every daemon's statistics, so there is nothing to choose between.
[[ -f "$SAMPLES_NDJSON" ]] && SUMMARY_ARGS+=( --samples "$SAMPLES_NDJSON" )
# Every process the monitor sampled, not just modulesd.
[[ -d "$MONITOR_DIR" ]] && SUMMARY_ARGS+=( --monitor-dir "$MONITOR_DIR" )
[[ -f "$RESULTS_DIR/params.json" ]] && SUMMARY_ARGS+=( --params "$RESULTS_DIR/params.json" )
"$PYTHON" "$SCRIPT_DIR/result_summary.py" "${SUMMARY_ARGS[@]}" || echo "  (summary generation had a warning)"

# 6. Optional CSV export from the completed samples file (best-effort; needs pandas).
CSV_EXPORTED=false
if $DO_EXPORT_CSV; then
    echo ""
    echo "Exporting daemon metrics to CSV..."
    if [[ ! -f "$SAMPLES_NDJSON" ]]; then
        echo "  (CSV export skipped — no samples file for this run)"
    elif ! "$PYTHON" -c 'import pandas' 2>/dev/null; then
        echo "  WARNING: CSV export skipped — pandas is not installed." >&2
    elif "$PYTHON" "$BENCH_SAMPLES_PY" "$RESULTS_DIR"; then
        CSV_EXPORTED=true
    else
        echo "  WARNING: CSV export failed (see the error above)." >&2
        echo "  The samples file is available for a later export: $SAMPLES_NDJSON" >&2
    fi
fi

# 7. Optional charts (best-effort; needs matplotlib).
if $DO_CHARTS && [[ -f "$GRAPHICS_PY" && -d "$MONITOR_DIR" ]]; then
    echo ""
    echo "Generating charts..."
    # Do not blame matplotlib for every failure: a missing dependency and a real
    # error in the generator look nothing alike, and conflating them sent a
    # KeyError traceback out under the message "matplotlib needed".
    if ! "$PYTHON" -c 'import matplotlib, pandas' 2>/dev/null; then
        echo "  (charts skipped — matplotlib/pandas not installed)"
    elif ! "$PYTHON" "$GRAPHICS_PY" -r "$RESULTS_DIR::$LABEL" -o "$RESULTS_DIR/charts" --format png; then
        echo "  WARNING: chart generation failed (see the traceback above)." >&2
        echo "  The run's data is intact in $RESULTS_DIR; only the charts are missing." >&2
    fi
fi

# 8. Optional post-run cleanup.
if $CLEANUP_AFTER && [[ "$EFFECTIVE_MODE" == "agent" ]]; then
    echo ""
    echo "Deleting bench-* agents (--cleanup-after)..."
    if ! "$SCRIPT_DIR/cleanup_agents.sh"; then
        echo "  WARNING: post-run cleanup FAILED (see the error above); this run's bench-* agents" \
             "are still registered. Run ./cleanup_agents.sh by hand." >&2
    fi
elif $KEEP_AGENTS && [[ "$EFFECTIVE_MODE" == "agent" ]]; then
    echo ""
    echo "--keep-agents: this run's bench-* agents (and their indexed documents) were left" \
         "in place for inspection — e.g. in the indexer's dashboard. Delete them with" \
         "./cleanup_agents.sh when done."
fi

echo ""
echo "======================================================="
echo "  Done — artifacts in $RESULTS_DIR/"
echo "    bench.csv, sender_summary.json, summary.json"
[[ -f "$SAMPLES_NDJSON" ]] && echo "    samples/metrics.ndjson  (every daemon's statistics, lossless)"
[[ -d "$MONITOR_DIR" ]] && echo "    monitor/  (process, disk and log samples)"
if $CSV_EXPORTED; then
    echo "    stats-api-*.csv  (daemon metrics exported from the latest run)"
else
    echo "    (CSV of any daemon's metrics: python3 \$WAZUH_DEV_SCRIPTS/bench_samples.py $RESULTS_DIR)"
fi
# Sender exit contract: 0 ok, 1 measurement invalid, 2 setup failure,
# 3 measurement VALID but the scenario's expected block failed.
case "$SENDER_RC" in
    0) VERDICT="VALID" ;;
    3) VERDICT="VALID, expected block FAILED (see sender_summary.json)" ;;
    *) VERDICT="INVALID" ;;
esac
echo "  Sender exit code: $SENDER_RC ($VERDICT)"
echo "======================================================="
exit "$SENDER_RC"
