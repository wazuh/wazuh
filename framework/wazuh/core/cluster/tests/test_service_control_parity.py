# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

"""The manager's restart and reload request is implemented twice, and by construction identically.

The control module (`src/wazuh_modules/src/wm_control.c`) serves it on the control socket, and the framework
(`_run_service_control()` in `framework/wazuh/core/cluster/utils.py`) repeats it for when that socket is
unavailable. Both write the request the systemd path units watch, or run the privileged helper
(`src/util/manager_service_control/main.c`) and read its answer on an agreed descriptor. Nothing links the
copies, so they are read here as source and compared: a name changed on one side would otherwise leave a
restart that is answered as accepted and never run.
"""

import ast
import os
import re

REPO_ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), *[os.pardir] * 5))
WM_CONTROL = os.path.join(REPO_ROOT, 'src', 'wazuh_modules', 'src', 'wm_control.c')
HELPER = os.path.join(REPO_ROOT, 'src', 'util', 'manager_service_control', 'main.c')
TEMPLATES = os.path.join(REPO_ROOT, 'src', 'init', 'templates')
CLUSTER_UTILS = os.path.join(REPO_ROOT, 'framework', 'wazuh', 'core', 'cluster', 'utils.py')

ACTIONS = ('restart', 'reload')
# Where the installer writes the installation directory in a unit template.
HOME_PLACEHOLDER = 'WAZUH_HOME_TMP'


def read(path: str) -> str:
    with open(path) as source:
        return source.read()


def c_define(source: str, name: str, path: str) -> str:
    """Value of an object-like `#define` holding one string literal or one integer."""
    match = re.search(r'^#define[ \t]+' + re.escape(name) + r'[ \t]+(?:"((?:[^"\\]|\\.)*)"|(\d+))[ \t]*$', source,
                      re.MULTILINE)
    assert match, f'{name} is not defined as a single string or integer literal in {path}'
    return match.group(1) if match.group(1) is not None else match.group(2)


class ClusterUtils:
    """`framework/wazuh/core/cluster/utils.py`, parsed and never imported."""

    def __init__(self):
        self.source = read(CLUSTER_UTILS)
        self.tree = ast.parse(self.source)

    def constant(self, name: str):
        for node in self.tree.body:
            if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == name
                                                    for target in node.targets):
                return ast.literal_eval(node.value)
        raise AssertionError(f'{name} is not assigned a literal at the top of {CLUSTER_UTILS}')

    def function(self, name: str) -> ast.FunctionDef:
        for node in self.tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == name:
                return node
        raise AssertionError(f'{name}() is not defined in {CLUSTER_UTILS}')

    def joined_path(self, function: str, variable: str) -> str:
        """The literal components of the one `os.path.join()` in `function` that ends with `variable`, joined."""
        found = []
        for node in ast.walk(self.function(function)):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'join' \
                    and node.args and isinstance(node.args[-1], ast.Name) and node.args[-1].id == variable:
                found.append('/'.join(arg.value for arg in node.args if isinstance(arg, ast.Constant)))
        assert len(found) == 1, f'{function}() no longer builds exactly one path ending in `{variable}`: {found}'
        return found[0]

    def strings(self, function: str) -> str:
        """Every string literal of `function`, f-string pieces included, in source order."""
        nodes = [node for node in ast.walk(self.function(function))
                 if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        return ''.join(node.value for node in sorted(nodes, key=lambda node: (node.lineno, node.col_offset)))


def test_helper_name_and_request_path():
    """Both ends run the same helper and write the request in the same place."""
    wm_control, utils = read(WM_CONTROL), ClusterUtils()

    # bin/wazuh-manager-service-control
    assert c_define(wm_control, 'MANAGER_SERVICE_CONTROL_BIN', WM_CONTROL) == \
        f"{utils.joined_path('_run_service_control', 'SERVICE_CONTROL_NAME')}/{utils.constant('SERVICE_CONTROL_NAME')}"
    # The helper checks its own name, and the framework recognizes a running one by it.
    assert c_define(read(HELPER), 'PROGRAM_NAME', HELPER) == utils.constant('SERVICE_CONTROL_NAME')

    # var/service-control/<action>
    assert c_define(wm_control, 'MANAGER_SERVICE_CONTROL_REQUEST', WM_CONTROL) == \
        f"{utils.joined_path('_run_service_control', 'action')}/"


def test_path_unit_name():
    """Both ends ask systemd about the same path unit before writing a request."""
    wm_control, utils = read(WM_CONTROL), ClusterUtils()

    c_unit = c_define(wm_control, 'MANAGER_SERVICE_CONTROL_PATH_UNIT', WM_CONTROL)
    assert c_unit.count('%s') == 1
    assert c_unit.replace('%s', '{action}') == utils.constant('SERVICE_CONTROL_PATH_UNIT')
    assert 'systemctl is-active " MANAGER_SERVICE_CONTROL_PATH_UNIT' in wm_control
    assert c_define(read(HELPER), 'SYSTEMCTL_PATH', HELPER) == utils.constant('SYSTEMCTL_PATH')


def test_path_units_watch_the_request():
    """The installed path units carry the name both ends query and watch the file both ends write."""
    wm_control = read(WM_CONTROL)
    c_unit = c_define(wm_control, 'MANAGER_SERVICE_CONTROL_PATH_UNIT', WM_CONTROL)
    request_dir = c_define(wm_control, 'MANAGER_SERVICE_CONTROL_REQUEST', WM_CONTROL)
    helper_bin = c_define(wm_control, 'MANAGER_SERVICE_CONTROL_BIN', WM_CONTROL)
    request_unit = c_define(read(HELPER), 'REQUEST_UNIT', HELPER)

    for action in ACTIONS:
        unit_name = c_unit.replace('%s', action)
        unit_path = os.path.join(TEMPLATES, unit_name)
        assert os.path.isfile(unit_path), f'no template for the path unit {unit_name}'
        unit = read(unit_path)
        assert re.search(r'^PathExists=' + re.escape(f'{HOME_PLACEHOLDER}/{request_dir}{action}') + r'$', unit,
                         re.MULTILINE), f'{unit_name} does not watch {request_dir}{action}'
        assert re.search(r'^Unit=' + re.escape(f'{request_unit}{action}.service') + r'$', unit, re.MULTILINE), \
            f'{unit_name} does not start {request_unit}{action}.service'
        # The manager unit pulls the path units in; without it a request is refused as not watched.
        assert re.search(r'^Wants=.*\b' + re.escape(unit_name) + r'(\s|$)', read(os.path.join(
            TEMPLATES, 'wazuh-manager.service')), re.MULTILINE), f'wazuh-manager.service does not want {unit_name}'

    service = read(os.path.join(TEMPLATES, f'{request_unit}.service'))
    assert re.search(r'^ExecStart=.*' + re.escape(f'{HOME_PLACEHOLDER}/{helper_bin} %i') + r'$', service,
                     re.MULTILINE), f'{request_unit}.service does not run {helper_bin} with the action'


def test_status_descriptor_and_timeout():
    """The helper answers on the descriptor both ends hand it, and both wait the same time for the answer."""
    wm_control, utils = read(WM_CONTROL), ClusterUtils()

    status_fd = utils.constant('SERVICE_CONTROL_STATUS_FD')
    assert int(c_define(wm_control, 'MANAGER_SERVICE_CONTROL_STATUS_FD', WM_CONTROL)) == status_fd
    assert int(c_define(read(HELPER), 'STATUS_FD', HELPER)) == status_fd
    assert int(c_define(wm_control, 'MANAGER_SERVICE_CONTROL_TIMEOUT_MS', WM_CONTROL)) == \
        utils.constant('SERVICE_CONTROL_TIMEOUT') * 1000


def test_request_is_created_the_same_way():
    """The request file is opened with the same flags and mode: neither end follows a link or blocks on a FIFO."""
    wm_control, utils = read(WM_CONTROL), ClusterUtils()

    c_open = re.search(r'\bopen\(request,\s*([A-Z_|\s]+),\s*(0[0-7]+)\)', wm_control)
    assert c_open, f'the request is no longer created by a single open() call in {WM_CONTROL}'
    c_flags = {flag.strip() for flag in c_open.group(1).split('|')}

    py_open = [node for node in ast.walk(utils.function('_run_service_control'))
               if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'open'
               and isinstance(node.func.value, ast.Name) and node.func.value.id == 'os'
               and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == 'request']
    assert len(py_open) == 1, f'the request is no longer created by a single os.open() call in {CLUSTER_UTILS}'
    py_flags = {node.attr for node in ast.walk(py_open[0].args[1]) if isinstance(node, ast.Attribute)}

    assert c_flags == py_flags
    assert {'O_CREAT', 'O_NOFOLLOW', 'O_NONBLOCK'} <= c_flags
    assert int(c_open.group(2), 8) == ast.literal_eval(py_open[0].args[2])


def test_answers_and_refusal_text():
    """The control module's answers are what the framework's client tells apart, and both name the same remedy."""
    wm_control, utils = read(WM_CONTROL), ClusterUtils()

    # _send_control_command() takes any answer that does not start with 'ok' as an error.
    assert "response.startswith('ok')" in utils.source
    answers = re.findall(r'os_strdup\("((?:[^"\\]|\\.)*)",\s*\*output\)', wm_control)
    assert 'ok accepted' in answers
    refusals = [answer for answer in answers if not answer.startswith('ok')]
    assert refusals and all(answer.lower().startswith('err') for answer in refusals), answers
    assert 'err Service control request unit not active' in answers
    assert 'err Cannot write service control request' in answers

    # A request nobody watches is refused by both, and both tell the operator what to do about it.
    # The wording is the control module's: the framework must give the same one, whatever it says.
    remedies = set(re.findall(r'\((start [a-z ]+ with systemctl)\)', wm_control))
    assert len(remedies) == 1, remedies
    assert remedies.pop() in utils.strings('_run_service_control')
