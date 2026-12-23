#!/usr/bin/env bash
set -euo pipefail

# The manager configuration directory is fixed: it lives outside the installation home.
CONF_DIR=/etc/wazuh-manager
CONF="$CONF_DIR/wazuh-manager.yml"
CERT_SRC=/certs
CERT_DST="$CONF_DIR/certs"
BIN=/var/wazuh-manager/bin
# The manager's own interpreter carries PyYAML.
CONF_PYTHON=/var/wazuh-manager/framework/python/bin/python3
CONF_TOOL="$BIN/wazuh-manager-conf"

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

# The manager binaries resolve paths such as queue/keystore relative to the
# working directory, not to an environment variable.
cd /var/wazuh-manager

NODE_TYPE="${NODE_TYPE:-worker}"
NODE_NAME="${NODE_NAME:-$(hostname)}"
CLUSTER_NAME="${CLUSTER_NAME:-wazuh}"
MASTER_ADDR="${MASTER_ADDR:-host.docker.internal}"
INDEXER_HOST="${INDEXER_HOST:-wazuh-indexer}"
INDEXER_PORT="${INDEXER_PORT:-9200}"
# The indexer user the e2e indexer provisions for the managers (its password is
# WAZUH_INDEXER_MANAGER_PASSWORD in e2e/.credentials.env).
INDEXER_USER="${INDEXER_USER:-wazuh-manager}"
# The two secrets arrive as files (compose secrets:, mounted under /run/secrets),
# never through the environment, so docker inspect and docker compose config show
# only their paths. cluster.sh writes them.
CLUSTER_KEY_FILE="${CLUSTER_KEY_FILE:-/run/secrets/cluster_key}"
INDEXER_PASSWORD_FILE="${INDEXER_PASSWORD_FILE:-/run/secrets/indexer_password}"
for f in "$CLUSTER_KEY_FILE" "$INDEXER_PASSWORD_FILE"; do
  [[ -s $f ]] || { echo "ERROR: secret file $f is missing or empty (bring the workers up with cluster/cluster.sh up)" >&2; exit 1; }
done
CLUSTER_KEY="$(tr -d '\r\n' < "$CLUSTER_KEY_FILE")"

# The runtime user comes from the package or, in source mode, from the image
# build, which creates it with the host's numeric ids before extracting the tree
# (node/Dockerfile). Nothing here changes the ownership of the installation: the
# tree root, bin/ and lib/ stay root-owned and bin/wazuh-manager-service-control
# keeps its setuid bit, both of which that helper checks before it acts
# (src/util/manager_service_control/main.c); a chown would clear the bit.
getent passwd wazuh-manager >/dev/null 2>&1 || { echo "ERROR: the image has no wazuh-manager user" >&2; exit 1; }

# Source mode ships the tree without logs/, queue/ and var/ (the master's live
# state, excluded by cluster/init.sh). The daemons do not create these
# directories themselves, so recreate the fixed skeleton with the owners and
# modes of an installed manager (dynamic entries such as queue/cluster/<node> are
# the daemons' own). Directories that exist (package install) are left alone.
skel() {  # skel <mode> <owner:group> <dir>...
  local mode=$1 owner=$2 d; shift 2
  for d in "$@"; do [[ -d $d ]] || install -d -o "${owner%:*}" -g "${owner#*:}" -m "$mode" "$d"; done
}
skel 770 wazuh-manager:wazuh-manager logs queue
skel 750 wazuh-manager:wazuh-manager logs/api logs/cluster logs/wazuh queue/authd queue/db queue/keystore
skel 770 wazuh-manager:wazuh-manager queue/cluster queue/rids queue/sockets queue/tasks queue/vd
skel 750 root:wazuh-manager var
skel 770 root:wazuh-manager var/db var/download var/run var/upgrade
skel 770 wazuh-manager:wazuh-manager var/multigroups

# Certificates from the mounted bundle, issued by e2e/init.sh with the installed
# manager layout: dir root:wazuh-manager 0750, every PEM root:wazuh-manager 0640.
# The daemons (remoted and authd for the agent listener pair, apid for the Server
# API pair, the indexer connector for the indexer's CA) read them through the group after dropping
# privileges, and cannot rewrite them. The e2e PKI replaces the installer's, so the
# worker deploys the manager node's <name>-remoted leaf as both, as
# wazuh_copy_certs.sh does on the host (the installer issues apid.pem with the
# profile of remoted.pem). The e2e CA is also the indexer's CA, and its certificate
# alone (no key) is the manager's CA in ca/, which the credential resolver checks
# the Server API pair against at every start.
NODE_CERT="${MANAGER_NODE_NAME:-wazuh-1}"
install -d -o root -g wazuh-manager -m 750 "$CERT_DST"
install -o root -g wazuh-manager -m 640 "$CERT_SRC/root-ca.pem"                  "$CERT_DST/root-ca.pem"
install -o root -g wazuh-manager -m 640 "$CERT_SRC/root-ca.pem"                  "$CERT_DST/indexer-ca.pem"
install -o root -g wazuh-manager -m 640 "$CERT_SRC/${NODE_CERT}-remoted.pem"     "$CERT_DST/remoted.pem"
install -o root -g wazuh-manager -m 640 "$CERT_SRC/${NODE_CERT}-remoted-key.pem" "$CERT_DST/remoted-key.pem"
install -o root -g wazuh-manager -m 640 "$CERT_SRC/${NODE_CERT}-remoted.pem"     "$CERT_DST/apid.pem"
install -o root -g wazuh-manager -m 640 "$CERT_SRC/${NODE_CERT}-remoted-key.pem" "$CERT_DST/apid-key.pem"
install -d -o root -g root -m 700 "$CONF_DIR/ca"
rm -f "$CONF_DIR/ca/root-ca.key" "$CONF_DIR/ca/.wazuh-manager-bootstrap-ca"
install -o root -g root -m 644 "$CERT_SRC/root-ca.pem"                           "$CONF_DIR/ca/root-ca.pem"

# Indexer credentials live in the manager keystore, not in the config file.
"$BIN/wazuh-manager-keystore" -f indexer -k username -v "$INDEXER_USER"
# The password goes from the secret file to the keystore through stdin: it is never
# an argument (ps) nor an environment variable.
tr -d '\r\n' < "$INDEXER_PASSWORD_FILE" | "$BIN/wazuh-manager-keystore" -f indexer -k password
# The keystore tool runs as root here: hand what it wrote back to the runtime
# user, as on an installed manager.
chown -R wazuh-manager:wazuh-manager queue/keystore

# The image's export/ca.pem names whatever CA its installation had; the start publishes the
# e2e CA staged above in its place.

# Point the indexer connection at the indexer container, and replace the cluster section with this node's
# definition (workers join the master that runs on the host; no load balancer is involved).
INDEXER_URL="https://${INDEXER_HOST}:${INDEXER_PORT}" CLUSTER_NAME="$CLUSTER_NAME" NODE_NAME="$NODE_NAME" \
NODE_TYPE="$NODE_TYPE" CLUSTER_KEY="$CLUSTER_KEY" MASTER_ADDR="$MASTER_ADDR" conf_edit "$CONF" '
doc.setdefault("indexer", {})["hosts"] = [os.environ["INDEXER_URL"]]
doc["cluster"] = {"name": os.environ["CLUSTER_NAME"], "node_name": os.environ["NODE_NAME"],
                  "node_type": os.environ["NODE_TYPE"], "key": os.environ["CLUSTER_KEY"], "port": 1516,
                  "bind_addr": "0.0.0.0", "nodes": [os.environ["MASTER_ADDR"]]}
' || exit 1

# The shell supervises the manager from here on, startup included. tini forwards
# docker stop's SIGTERM to this shell, and bash defers a trap while a foreground
# command runs, so the start runs in the background and the shell waits for it:
# a stop that arrives while daemons are still starting interrupts the start and
# runs wazuh-manager-control stop, never leaving started daemons to be killed.
START_PID=""
stop_manager() {  # stop_manager <exit status>
  trap - TERM INT
  if [ -n "$START_PID" ] && kill -0 "$START_PID" 2>/dev/null; then
    kill "$START_PID" 2>/dev/null || true
    wait "$START_PID" 2>/dev/null || true
  fi
  "$BIN/wazuh-manager-control" stop || true
  exit "$1"
}
trap 'stop_manager 0' TERM INT

# A worker that cannot start must not look alive: stop whatever did start and
# exit 1, so Docker shows the container as exited (healthcheck.sh covers a daemon
# that dies later).
"$BIN/wazuh-manager-control" start &
START_PID=$!
if ! wait "$START_PID"; then
  START_PID=""
  echo "ERROR: wazuh-manager failed to start on ${NODE_NAME}; last lines of wazuh-manager.log:" >&2
  tail -n 40 /var/wazuh-manager/logs/wazuh-manager.log >&2 || true
  stop_manager 1
fi
START_PID=""

# Stay in the foreground: the trap above stops the manager cleanly on docker stop,
# so no stale PID file or half-written state reaches the next docker compose start.
touch /var/wazuh-manager/logs/wazuh-manager.log
tail -f /var/wazuh-manager/logs/wazuh-manager.log &
wait $!
