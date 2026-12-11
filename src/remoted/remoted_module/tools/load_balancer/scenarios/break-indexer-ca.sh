# L-03 test: point the indexer connector CA at a file that does not exist, leaving
# everything else valid, and see whether the node still serves agents on 1517.
# Runs inside the manager entrypoint (sourced), with its conf_edit in scope. The result is meant
# to be refused, so the validator is replaced by `true` for this one edit.
CONF_TOOL=true conf_edit "$CONF" '
doc.setdefault("indexer", {}).setdefault("ssl", {})["certificate_authorities"] = ["etc/certs/does-not-exist.pem"]
'
echo "[override] indexer CA pointed at a missing file"
