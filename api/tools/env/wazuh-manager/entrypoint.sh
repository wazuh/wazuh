#!/usr/bin/env bash

set -e

WAZUH_CERTS_DIR="/etc/wazuh-manager/certs"
CONF="/etc/wazuh-manager/wazuh-manager.yml"
# The manager's own interpreter carries PyYAML.
CONF_PYTHON=/var/wazuh-manager/framework/python/bin/python3
CONF_TOOL=/var/wazuh-manager/bin/wazuh-manager-conf
ROLE="$3"
NODE_CERT="${WAZUH_CERTS_DIR}/${NODE_NAME}.pem"
NODE_CERT_KEY="${WAZUH_CERTS_DIR}/${NODE_NAME}-key.pem"
SERVER_CERT="${WAZUH_CERTS_DIR}/manager.pem"
SERVER_CERT_KEY="${WAZUH_CERTS_DIR}/manager-key.pem"

echo "Waiting for certificates..."
while [ ! -f "${WAZUH_CERTS_DIR}/root-ca.pem" ]; do
  sleep 2
done
echo "Certificates found."

# Set indexer credentials (default: wazuh-manager/wazuh-manager)
echo 'wazuh-manager' | /var/wazuh-manager/bin/wazuh-manager-keystore -f indexer -k username
echo 'wazuh-manager' | /var/wazuh-manager/bin/wazuh-manager-keystore -f indexer -k password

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
exec(edit, {"doc": doc, "os": os, "yaml": yaml, "YamlCore": YamlCore})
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

# The role's sections replace the configuration's (a worker whose hostname says so takes it as its node name)
FRAGMENT="/scripts/$([ "$ROLE" == "master" ] && echo master || echo worker).yml" conf_edit "$CONF" '
with open(os.environ["FRAGMENT"], encoding="utf-8") as fh:
    doc.update(yaml.load(fh, Loader=YamlCore))
if "worker" in os.environ["HOSTNAME"]:
    doc["cluster"]["node_name"] = os.environ["HOSTNAME"]
' || exit 1

# api.yaml based on the Master role
if [ "$ROLE" == "master" ]; then
    sed -i "s:# access:access:g" /var/wazuh-manager/api/configuration/api.yaml
    sed -i "s:#  max_request_per_minute\: 300:  max_request_per_minute\: 99999:g" /var/wazuh-manager/api/configuration/api.yaml
    sed -i "s:#  max_unauthenticated_request_per_minute\: 10:  max_unauthenticated_request_per_minute\: 99999:g" /var/wazuh-manager/api/configuration/api.yaml
fi

echo "wazuh_db.debug=2" >> /etc/wazuh-manager/wazuh-manager-internal-options.conf
echo "authd.debug=2" >> /etc/wazuh-manager/wazuh-manager-internal-options.conf
echo "remoted.debug=2" >> /etc/wazuh-manager/wazuh-manager-internal-options.conf

# Set proper permissions
chmod 500 /etc/wazuh-manager/certs
chmod 400 /etc/wazuh-manager/certs/*
chown -R wazuh-manager:wazuh-manager /etc/wazuh-manager/certs

echo "Starting Wazuh..."
/var/wazuh-manager/bin/wazuh-manager-control start

# Keep the container running
while true; do
    sleep 10
done
