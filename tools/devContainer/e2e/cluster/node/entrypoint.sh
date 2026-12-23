#!/usr/bin/env bash
set -euo pipefail

# The manager configuration directory is fixed: it lives outside the installation home.
CONF_DIR=/etc/wazuh-manager
CONF="$CONF_DIR/wazuh-manager.conf"
CERT_SRC=/certs
CERT_DST="$CONF_DIR/certs"
BIN=/var/wazuh-manager/bin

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

# Point the indexer connection at the indexer container.
sed -i "s#<host>https://[^<]*</host>#<host>https://${INDEXER_HOST}:${INDEXER_PORT}</host>#" "$CONF"

# The installer leaves the legacy channel out; the workers serve 4.x agents on 1514/1515.
grep -q '<legacy>' "$CONF" || sed -i 's#^\( *\)</remote>#    <legacy>\n      <enabled>yes</enabled>\n    </legacy>\n\1</remote>#' "$CONF"
# A one-line block must not open the range: it would run to the end of the file.
sed -i -e "s#<legacy><enabled>no</enabled>#<legacy><enabled>yes</enabled>#" \
    -e "/<legacy>.*<\/legacy>/!{/<legacy>/,/<\/legacy>/s#<enabled>no</enabled>#<enabled>yes</enabled>#}" "$CONF"

# Replace the <cluster> block with this node's definition (workers join the
# master that runs on the host; no load balancer is involved).
read -r -d '' BLOCK <<EOF || true
  <cluster>
    <name>${CLUSTER_NAME}</name>
    <node_name>${NODE_NAME}</node_name>
    <node_type>${NODE_TYPE}</node_type>
    <key>${CLUSTER_KEY}</key>
    <port>1516</port>
    <bind_addr>0.0.0.0</bind_addr>
    <nodes>
        <node>${MASTER_ADDR}</node>
    </nodes>
  </cluster>
EOF

# Replace an existing <cluster> block, or insert one before the closing root tag
# (the default config ships without <cluster>, so a plain replace would be a no-op).
if grep -q '<cluster>' "$CONF"; then
  # Only the first block is replaced, and a block opened and closed on the same
  # line must not switch skipping on (it would drop the rest of the file).
  awk -v block="$BLOCK" '
    /<cluster>/ && !done { print block; done=1; if ($0 !~ /<\/cluster>/) skip=1; next }
    skip && /<\/cluster>/ { skip=0; next }
    skip                 { next }
                         { print }
  ' "$CONF" > "${CONF}.new"
else
  awk -v block="$BLOCK" '
    /<\/wazuh_config>/ && !done { print block; done=1 }
    { print }
  ' "$CONF" > "${CONF}.new"
fi
# Validate the staged file (XML, schema, cross-field rules) before it replaces
# the configuration; an invalid result leaves the original untouched.
if ! "$BIN/wazuh-manager-conf" -f "${CONF}.new" validate; then
  echo "ERROR: the new cluster configuration does not validate; ${CONF} left unchanged." >&2
  rm -f "${CONF}.new"
  exit 1
fi
cat "${CONF}.new" > "$CONF" && rm -f "${CONF}.new"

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
