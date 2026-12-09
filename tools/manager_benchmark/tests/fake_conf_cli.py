# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

"""A stand-in for the manager's bin/wazuh-manager-conf, for the scripts that ask it about the configuration.

The test job builds no manager. The stand-in answers `validate` with a chosen exit code and `get <key>` from a
map (scalars as text, lists and objects as JSON, an unknown key with exit 2, as the real tool does), and logs
every command line it receives.
"""
import json
import os
import sys

SCRIPT = """#!{python}
import json, sys
args = sys.argv[1:]
with open({log!r}, "a") as fh:
    fh.write(" ".join(args) + "\\n")
if "validate" in args:
    sys.exit({validate_rc})
if "get" in args:
    values = json.loads({values!r})
    key = args[args.index("get") + 1]
    if key not in values:
        sys.exit(2)
    value = values[key]
    print(value if isinstance(value, str) else json.dumps(value))
"""


def install(home, values=None, validate_rc=0):
    """Writes <home>/bin/wazuh-manager-conf; returns the path of its command log."""
    bin_dir = os.path.join(home, 'bin')
    os.makedirs(bin_dir, exist_ok=True)
    log = os.path.join(home, 'wazuh-manager-conf.log')
    path = os.path.join(bin_dir, 'wazuh-manager-conf')
    with open(path, 'w') as fh:
        fh.write(SCRIPT.format(python=sys.executable, log=log, validate_rc=validate_rc,
                               values=json.dumps(values or {})))
    os.chmod(path, 0o755)
    return log
