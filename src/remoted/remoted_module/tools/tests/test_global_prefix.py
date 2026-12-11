# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

# run test: python3 -m pytest tests -v (from src/remoted/remoted_module/tools)

"""How the send_*.py tools find remote.https.global_prefix when --global-prefix is not given.

Each tool asks the manager's own wazuh-manager-conf (under WAZUH_MANAGER_HOME), as the manager resolves the option,
and sends no prefix when it cannot: the tool or the file missing, or a file the tool refuses. The test runs no
manager: a stand-in answers `get` and logs its command line.
"""
import importlib
import json
import os
import sys

import pytest

TOOLS = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
sys.path.insert(0, TOOLS)

SENDERS = ['send_agent_json', 'send_control', 'send_download', 'send_enroll', 'send_scan_vd', 'send_stateless']

FAKE_CLI = """#!{python}
import json, sys
args = sys.argv[1:]
with open({log!r}, "a") as fh:
    fh.write(json.dumps(args) + "\\n")
answers = json.loads({answers!r})
key = args[args.index("get") + 1] if "get" in args else None
if key not in answers:
    sys.stderr.write("(1244): Invalid configuration at '/': refused.\\n")
    sys.exit(1)
print(answers[key])
"""


@pytest.fixture(params=SENDERS)
def sender(request):
    return importlib.import_module(request.param)


@pytest.fixture
def manager(tmp_path, monkeypatch):
    """A manager home whose wazuh-manager-conf answers what `install(answers)` says; returns (conf, install, calls)."""
    home = tmp_path / 'home'
    (home / 'bin').mkdir(parents=True)
    log = tmp_path / 'calls.log'
    conf = tmp_path / 'wazuh-manager.yml'
    conf.write_text('remote: {}\n')
    monkeypatch.setenv('WAZUH_MANAGER_HOME', str(home))

    def install(answers):
        cli = home / 'bin' / 'wazuh-manager-conf'
        cli.write_text(FAKE_CLI.format(python=sys.executable, log=str(log), answers=json.dumps(answers)))
        cli.chmod(0o755)

    def calls():
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    return str(conf), install, calls


def test_the_prefix_is_read_as_the_manager_resolves_it(sender, manager):
    conf, install, calls = manager
    install({'remote.https.global_prefix': '/wazuh-manager/'})

    assert sender.global_prefix_from_conf(conf) == '/wazuh-manager/'
    # The referenced certificate files need not exist on the host running the tool.
    assert calls() == [['-f', conf, '--skip-file-checks', 'get', 'remote.https.global_prefix']]


def test_no_prefix_when_the_tool_refuses_the_file(sender, manager):
    conf, install, _ = manager
    install({})

    assert sender.global_prefix_from_conf(conf) == ''


def test_no_prefix_without_the_tool(sender, manager):
    conf, _, calls = manager

    assert sender.global_prefix_from_conf(conf) == ''
    assert calls() == []


@pytest.mark.parametrize('given, expected', [
    (None, '/wazuh-manager'),    # not given: the configuration's value, normalized
    ('/', ''),                   # '/' forces the unprefixed paths
    ('custom/', '/custom'),
])
def test_an_explicit_prefix_wins_over_the_configuration(sender, manager, given, expected):
    conf, install, calls = manager
    install({'remote.https.global_prefix': '/wazuh-manager/'})

    assert sender.resolve_global_prefix(given, conf) == expected
    assert len(calls()) == (1 if given is None else 0)
