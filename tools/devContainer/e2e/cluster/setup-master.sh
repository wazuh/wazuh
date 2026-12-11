#!/usr/bin/env bash
set -euo pipefail

# ------------------------------------------------------------------------------
# Turn the manager running on the host into the cluster master. No load balancer
# is used: workers join this master directly and agents are pointed at a node by
# hand. Run on the host before bringing up the workers.
# ------------------------------------------------------------------------------
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

# The manager configuration directory is fixed: it lives outside the installation home.
CONF_DIR="/etc/wazuh-manager"
CONF="${WAZUH_MANAGER_CONF:-${CONF_DIR}/wazuh-manager.yml}"
WAZUH_MANAGER_HOME="${WAZUH_MANAGER_HOME:-/var/wazuh-manager}"
BIN="${WAZUH_MANAGER_HOME}/bin"
# The manager's own interpreter carries PyYAML.
CONF_PYTHON="${WAZUH_MANAGER_HOME}/framework/python/bin/python3"
CONF_TOOL="${BIN}/wazuh-manager-conf"
MASTER_NODE_NAME="${MASTER_NODE_NAME:-master}"
ENV_FILE="${SCRIPT_DIR}/.env"

[[ $EUID -eq 0 ]] || { echo "ERROR: run as root (writes to $(dirname "$CONF")); use sudo." >&2; exit 1; }
test -f "$CONF" || { echo "ERROR: manager config not found at $CONF" >&2; exit 1; }

# Settings the master and the workers must share (cluster key and name) have one
# source of truth, cluster/.env, which cluster.sh reads to start the workers (the
# key as a secret file, never through the container's environment). An exported
# value replaces the stored one (cluster.sh gives it the same precedence, so the
# master must use it too); otherwise the stored value is reused; otherwise
# <default> is stored. The file is written 0600 (it holds the key).
# cluster/init.sh and setup-master.sh resolve them with this same function.
function resolve_cluster_setting() {  # resolve_cluster_setting <env file> <VAR> <default>  → REPLY
  local env_file="$1" var="$2" default="$3" stored=""
  [[ -f "$env_file" ]] && stored="$(grep -m1 "^${var}=" "$env_file" | cut -d= -f2-)" || true
  if [[ -n "${!var:-}" ]]; then REPLY="${!var}"
  elif [[ -n "$stored" ]]; then REPLY="$stored"
  else REPLY="$default"; fi
  if [[ "$REPLY" != "$stored" ]]; then
    ( umask 077; { grep -v "^${var}=" "$env_file" 2>/dev/null || true; printf '%s=%s\n' "$var" "$REPLY"; } > "$env_file.new" )
    mv "$env_file.new" "$env_file"
    echo "==> ${var} $([[ -n "$stored" ]] && echo replaced || echo stored) in ${env_file}"
  fi
}

# conf_edit <file> <python>: runs <python> on `doc`, the configuration loaded as a YAML mapping (values come in
# through os.environ), writes the result next to the file and replaces the file only once wazuh-manager-conf
# accepts it, so a refused edit leaves the configuration as it was; an edit that changes nothing leaves the
# file alone. PyYAML follows YAML 1.1, the manager YAML 1.2: the file is read with the 1.2 core schema's types,
# and every string is written double-quoted, or PyYAML would leave plain a string the manager reads as another type.
function conf_edit() {
  local conf="$1" new="$1.new" rc=0
  "$CONF_PYTHON" - "$conf" "$new" "$2" <<'PY' || rc=$?
import copy, os, re, sys

import yaml

class YamlCore(yaml.SafeLoader):
    """Plain scalars typed by the YAML 1.2 core schema, as the manager reads them: PyYAML's own rules are
    YAML 1.1's, where `yes` is a boolean, `017` is octal (15) and `1:30` is 90."""


YamlCore.yaml_implicit_resolvers = {}
for _tag, _pattern, _first in (
        ("null", r"~|null|Null|NULL|", ["~", "n", "N", ""]),
        ("bool", r"true|True|TRUE|false|False|FALSE", list("tTfF")),
        ("int", r"[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+", list("-+0123456789")),
        ("float", r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?|[-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN)",
         list("-+.0123456789"))):
    YamlCore.add_implicit_resolver("tag:yaml.org,2002:" + _tag, re.compile(f"^(?:{_pattern})$"), _first)


def _core_int(loader, node):
    text = loader.construct_scalar(node)
    return int(text[2:], 8 if text[1] == "o" else 16) if text[:2] in ("0o", "0x") else int(text, 10)


YamlCore.add_constructor("tag:yaml.org,2002:int", _core_int)


path, new, edit = sys.argv[1:4]
with open(path, encoding="utf-8") as fh:
    doc = yaml.load(fh, Loader=YamlCore) or {}
if not isinstance(doc, dict):
    sys.exit(f"{path} is not a YAML mapping")
before = copy.deepcopy(doc)
exec(edit, {"doc": doc, "os": os})
if doc == before:
    sys.exit(3)


class QuotedStrings(yaml.SafeDumper):
    def represent_str(self, data):
        return self.represent_scalar("tag:yaml.org,2002:str", data, style='"')

    def represent_dict(self, data):
        return yaml.MappingNode("tag:yaml.org,2002:map",
                                [(self.represent_scalar("tag:yaml.org,2002:str", key) if isinstance(key, str)
                                  else self.represent_data(key), self.represent_data(value))
                                 for key, value in data.items()])


QuotedStrings.add_representer(str, QuotedStrings.represent_str)
QuotedStrings.add_representer(dict, QuotedStrings.represent_dict)
if os.path.lexists(new):
    os.unlink(new)
# Only root and the validator read it: it holds the cluster key.
with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
    yaml.dump(doc, fh, Dumper=QuotedStrings, sort_keys=False, default_flow_style=False, width=float("inf"))
PY
  [[ $rc -eq 3 ]] && return 0
  if [[ $rc -ne 0 ]]; then
    rm -f "$new"
    echo "ERROR: could not edit ${conf}; it was left unchanged." >&2
    return 1
  fi
  if ! "$CONF_TOOL" -f "$new" validate; then
    rm -f "$new"
    echo "ERROR: the edited configuration does not validate; ${conf} was left unchanged." >&2
    return 1
  fi
  cat "$new" > "$conf" && rm -f "$new"
}

resolve_cluster_setting "$ENV_FILE" WAZUH_CLUSTER_KEY "$(openssl rand -hex 16)"; CLUSTER_KEY="$REPLY"
resolve_cluster_setting "$ENV_FILE" WAZUH_CLUSTER_NAME wazuh; CLUSTER_NAME="$REPLY"

# Keep the first backup pristine across re-runs.
[[ -f "${CONF}.bak" ]] || cp "$CONF" "${CONF}.bak"

# The cluster section is replaced as a whole (the default config ships without one).
CLUSTER_NAME="$CLUSTER_NAME" NODE_NAME="$MASTER_NODE_NAME" CLUSTER_KEY="$CLUSTER_KEY" conf_edit "$CONF" '
doc["cluster"] = {"name": os.environ["CLUSTER_NAME"], "node_name": os.environ["NODE_NAME"], "node_type": "master",
                  "key": os.environ["CLUSTER_KEY"], "port": 1516, "bind_addr": "0.0.0.0", "nodes": ["127.0.0.1"]}
' || exit 1

echo "==> Host manager configured as cluster master (backup: ${CONF}.bak)"
echo "==> Cluster key in ${ENV_FILE}"
echo "==> Restarting the manager..."
# Use systemd only when it is actually the init system (PID 1). /run/systemd/system
# alone proves nothing: it also exists in the devcontainer, where the manager
# installer creates it and there is no systemd bus (see .devcontainer/fix-dind.sh),
# and in a container the systemctl shim can exit 0 without restarting. Either way
# the new cluster config would stay unloaded, so check that clusterd came up.
if [[ "$(cat /proc/1/comm 2>/dev/null)" == systemd ]]; then
  systemctl restart wazuh-manager
else
  "${BIN}/wazuh-manager-control" restart
fi
# status exits 1 when any daemon is down: read its output apart from its exit code.
STATUS="$("${BIN}/wazuh-manager-control" status)" || true
if ! grep -q '^wazuh-manager-clusterd is running' <<<"$STATUS"; then
  echo "ERROR: wazuh-manager-clusterd is not running after the restart; see ${WAZUH_MANAGER_HOME}/logs/wazuh-manager.log" >&2
  echo "       The previous config is in ${CONF}.bak." >&2
  exit 1
fi
echo "==> Done. Bring up the workers with ./cluster/cluster.sh up (see README)."
