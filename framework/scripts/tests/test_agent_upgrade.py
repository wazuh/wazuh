# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import runpy
import sys
from os.path import join
from unittest.mock import call, ANY, patch, AsyncMock, MagicMock

import pytest

with patch('wazuh.core.common.wazuh_uid'):
    with patch('wazuh.core.common.wazuh_gid'):
        sys.modules['wazuh.rbac.orm'] = MagicMock()
        import wazuh.rbac.decorators
        from wazuh.tests.util import RBAC_bypasser

        del sys.modules['wazuh.rbac.orm']
        wazuh.rbac.decorators.expose_resources = RBAC_bypasser

        import scripts.agent_upgrade as agent_upgrade
        from wazuh.core.exception import WazuhError, WazuhInternalError
        from wazuh.core.results import AffectedItemsWazuhResult


@patch('scripts.agent_upgrade.exit')
def test_signal_handler(mock_exit):
    """Check if exit is called in signal_handler function."""
    agent_upgrade.signal_handler('test', 'test')
    mock_exit.assert_called_once_with(1)


@patch('scripts.agent_upgrade.argparse.ArgumentParser')
def test_get_script_arguments(mock_ArgumentParser):
    agent_upgrade.get_script_arguments()
    mock_ArgumentParser.assert_called_once_with()
    mock_ArgumentParser.return_value.add_argument.assert_has_calls([
        call('-a', '--agents', nargs='+', help='Agent IDs to upgrade.'),
        call('-r', '--repository', type=str,
             help='Specify a repository URL. [Default: task-manager.wpk_repository if set, otherwise '
                  'packages.wazuh.com/production/<major>.x/wpk/ for the target version, '
                  'packages.wazuh.com/4.x/wpk/ for a 4.x target]'),
        call('-v', '--version', type=agent_upgrade.validate_version,
             help="Version to upgrade. [Default: the manager's version]"),
        call('-F', '--force', action='store_true', help='Forces the agents to upgrade, ignoring version validations.'),
        call('-s', '--silent', action='store_true', help='Do not show output.'),
        call('-l', '--list_outdated', action='store_true', help='Generates a list with all outdated agents.'),
        call('-f', '--file', type=str,
             help="Custom WPK file. The file must already be placed in '{0}' (remoted "
                  "delivers custom WPKs from that directory by filename). A bare "
                  "filename or a path inside that directory are accepted.".format(
                      join(agent_upgrade.common.WAZUH_PATH, 'var', 'upgrade'))),
        call('-d', '--debug', action='store_true', help='Debug mode.'),
        call('-x', '--execute', type=str, help='Executable filename in the WPK custom file. [Default: upgrade.bat '
                                               'for Windows agents, upgrade.sh otherwise]'),
        call('--http', action='store_true',
             help="Uses http protocol instead of https. Accepted only when the manager's configured WPK "
                  "repository is already an http:// URL."),
        call('--package_type', type=str, choices=['rpm', 'deb'],
             help='Use rpm or deb packages for linux platforms.')
    ])


@pytest.mark.parametrize('version', ['5.0.0', 'v5.0.0', 'wazuh 5.0.0', 'wazuh v5.0.0', 'WAZUH V5.1.0'])
def test_get_script_arguments_valid_version(version):
    """Valid -v/--version formats accepted by the API are accepted by the CLI."""
    parser = agent_upgrade.get_script_arguments()
    parsed = parser.parse_args(['-a', '001', '-v', version])
    assert parsed.version == version


@pytest.mark.parametrize('version', ['5.0', '5.0.0-rc3', 'garbage', '', '5.0.\u0660'])
def test_get_script_arguments_invalid_version(capfd, version):
    """Invalid -v/--version values fail at argument parsing without reaching the framework."""
    parser = agent_upgrade.get_script_arguments()
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(['-a', '001', '-v', version])
    assert exc_info.value.code == 2
    err = capfd.readouterr().err
    assert '--version' in err
    assert 'Traceback' not in err


@pytest.mark.parametrize('package_type', ['rpm', 'deb'])
def test_get_script_arguments_valid_package_type(package_type):
    """Valid --package_type choices are accepted by the CLI."""
    parser = agent_upgrade.get_script_arguments()
    parsed = parser.parse_args(['-a', '001', '--package_type', package_type])
    assert parsed.package_type == package_type


@pytest.mark.parametrize('package_type', ['exe', 'apk', 'RPM'])
def test_get_script_arguments_invalid_package_type(capfd, package_type):
    """Unsupported --package_type values fail at argument parsing with a choice error."""
    parser = agent_upgrade.get_script_arguments()
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(['-a', '001', '--package_type', package_type])
    assert exc_info.value.code == 2
    err = capfd.readouterr().err
    assert '--package_type' in err
    assert 'invalid choice' in err
    assert 'Traceback' not in err


@pytest.mark.parametrize('api_response, total_affected_items', [
    ({'version': 'Wazuh v4.2.1', 'id': '002', 'name': 'test'}, 1),
    ({}, 0)
])
@pytest.mark.asyncio
async def test_list_outdated(capfd, api_response, total_affected_items):
    """Check if expected message is printed in list_outdated function, which asks the master (a worker holds
    no agent registry of its own).

    Parameters
    ----------
    api_response : dict
        Outdated agents that the API should return.
    total_affected_items : int
        Number of affected items.
    """
    result = AffectedItemsWazuhResult()
    result.affected_items = [api_response]
    result.total_affected_items = total_affected_items

    with patch('scripts.agent_upgrade.cluster_utils.forward_function', return_value=result) as mock_forward:
        await agent_upgrade.list_outdated()
        mock_forward.assert_called_once_with(agent_upgrade.wazuh.agent.get_outdated_agents, f_kwargs={})
        out, err = capfd.readouterr()
        if total_affected_items:
            assert all(value in out for value in api_response.values())
        else:
            assert out == 'All agents are updated.\n'


@pytest.mark.asyncio
async def test_list_outdated_raises_the_master_error():
    """An error the master answers is raised, never reported as 'All agents are updated.'."""
    with patch('scripts.agent_upgrade.cluster_utils.forward_function', return_value=WazuhError(3020)):
        with pytest.raises(WazuhError, match='.* 3020 .*'):
            await agent_upgrade.list_outdated()


def test_create_command():
    """Check that expected result is returned in create_command function"""
    upgrade_dir = join(agent_upgrade.common.WAZUH_PATH, 'var', 'upgrade')

    agent_upgrade.args = MagicMock()
    agent_upgrade.args.file = 'test.wpk'
    with patch('scripts.agent_upgrade.isfile', return_value=True):
        result = agent_upgrade.create_command()
    assert result == {'agent_list': ANY, 'installer': ANY, 'file_path': ANY, 'request_time': ANY}
    assert result['file_path'] == join(upgrade_dir, 'test.wpk')

    agent_upgrade.args.file = ''
    agent_upgrade.args.execute = ''
    result = agent_upgrade.create_command()
    assert result == {'agent_list': ANY, 'wpk_repo': ANY, 'version': ANY, 'use_http': ANY, 'force': ANY, 'package_type': ANY, 'request_time': ANY}


def test_resolve_wpk_file():
    """Check that WPK paths are resolved into the upgrade directory."""
    upgrade_dir = join(agent_upgrade.common.WAZUH_PATH, 'var', 'upgrade')

    with patch('scripts.agent_upgrade.isfile', return_value=True):
        # Bare filename and a path already inside the upgrade directory are both accepted
        assert agent_upgrade.resolve_wpk_file('test.wpk') == join(upgrade_dir, 'test.wpk')
        assert agent_upgrade.resolve_wpk_file(join(upgrade_dir, 'test.wpk')) == join(upgrade_dir, 'test.wpk')


@pytest.mark.parametrize('file_arg, isfile_result', [
    ('/tmp/elsewhere/test.wpk', True),  # path outside the upgrade directory
    ('test.wpk', False)  # file not present in the upgrade directory
])
def test_resolve_wpk_file_ko(capfd, file_arg, isfile_result):
    """Check that invalid WPK locations abort before any task is created."""
    with patch('scripts.agent_upgrade.isfile', return_value=isfile_result):
        with pytest.raises(SystemExit) as exc_info:
            agent_upgrade.resolve_wpk_file(file_arg)
    assert exc_info.value.code == 1
    out, err = capfd.readouterr()
    assert 'Error' in out


@pytest.mark.asyncio
@patch('scripts.agent_upgrade.signal')
@patch('scripts.agent_upgrade.exit')
@patch('scripts.agent_upgrade.list_outdated')
async def test_main(mock_list_outdated, mock_exit, mock_signal, capfd):
    """Check if methods inside main function are run with expected parameters"""
    agent_upgrade.arg_parser = MagicMock()
    agent_upgrade.args = MagicMock()
    agent_upgrade.args.list_outdated = ['001']
    agent_upgrade.args.agents = []
    agent_upgrade.args.silent = False
    agent_upgrade.args.file = ''
    agent_upgrade.args.execute = ''
    task_results = MagicMock()
    task_results.failed_items = {'1000': ['001', '002']}
    task_results.total_affected_items = 1

    with patch('scripts.agent_upgrade.cluster_utils.forward_function', return_value=task_results):
        await agent_upgrade.main()
        mock_signal.assert_called_once_with(agent_upgrade.SIGINT, agent_upgrade.signal_handler)
        mock_list_outdated.assert_called_once()
        mock_exit.assert_has_calls([call(0), call(0)])
        agent_upgrade.arg_parser.print_help.assert_called_once()
        out, err = capfd.readouterr()
        assert 'Agents that cannot be upgraded:\n\tAgent 001, 002 upgrade failed. Status: 1000\n' in out
        assert 'Upgrade tasks created for 1 agent(s).' in out

@pytest.mark.asyncio
@pytest.mark.parametrize('failed_items, affected, expected_exit', [
    ({'1701': ['999']}, 0, [call(1)]),           # every agent failed
    ({'1701': ['999']}, 1, [call(1)]),           # some agent got no task
    ({}, 2, []),                                 # every agent got its task
])
@patch('scripts.agent_upgrade.signal')
@patch('scripts.agent_upgrade.exit')
async def test_main_exit_status(mock_exit, mock_signal, failed_items, affected, expected_exit, capfd):
    """The command exits 1 when any requested agent gets no upgrade task, and 0 (no exit call) otherwise."""
    agent_upgrade.arg_parser = MagicMock()
    agent_upgrade.args = MagicMock()
    agent_upgrade.args.list_outdated = False
    agent_upgrade.args.agents = ['999']
    agent_upgrade.args.silent = False
    agent_upgrade.args.file = ''
    agent_upgrade.args.execute = ''
    task_results = MagicMock()
    task_results.failed_items = failed_items
    task_results.total_affected_items = affected

    with patch('scripts.agent_upgrade.cluster_utils.forward_function', return_value=task_results):
        await agent_upgrade.main()

    assert mock_exit.call_args_list == expected_exit


@pytest.mark.asyncio
@pytest.mark.parametrize('silent', [True, False])
@patch('scripts.agent_upgrade.signal')
@patch('scripts.agent_upgrade.exit')
async def test_main_silent_hides_framework_warnings(mock_exit, mock_signal, silent, capfd):
    """With -s, a warning the framework logs while upgrading reaches neither stdout nor stderr."""
    import logging
    framework_logger = logging.getLogger('wazuh')
    saved_handlers = framework_logger.handlers[:]
    agent_upgrade.arg_parser = MagicMock()
    agent_upgrade.args = MagicMock()
    agent_upgrade.args.list_outdated = False
    agent_upgrade.args.agents = ['999']
    agent_upgrade.args.silent = silent
    agent_upgrade.args.file = ''
    agent_upgrade.args.execute = ''
    task_results = MagicMock()
    task_results.failed_items = {}
    task_results.total_affected_items = 1

    def forward(*args, **kwargs):
        framework_logger.warning('upgrade_agents: agent(s) not present in client.keys, excluded: %s', ['999'])
        return task_results

    # As in the installed command, no handler is configured anywhere (pytest's own capture handlers sit on the root)
    try:
        with patch('scripts.agent_upgrade.cluster_utils.forward_function', side_effect=forward), \
                patch.object(logging.getLogger(), 'handlers', []):
            await agent_upgrade.main()
    finally:
        framework_logger.handlers = saved_handlers

    out, err = capfd.readouterr()
    if silent:
        assert out == '' and err == ''
    else:
        assert 'not present in client.keys' in err


@pytest.mark.asyncio
@patch('scripts.agent_upgrade.signal')
@patch('scripts.agent_upgrade.exit')
async def test_main_error_exit_status(mock_exit, mock_signal, capfd):
    """An error that stops the command exits 1."""
    agent_upgrade.args = MagicMock()
    agent_upgrade.args.list_outdated = False
    agent_upgrade.args.debug = False
    agent_upgrade.args.file = ''
    agent_upgrade.args.execute = ''

    with patch('scripts.agent_upgrade.cluster_utils.forward_function', side_effect=WazuhError(1000)):
        await agent_upgrade.main()

    mock_exit.assert_called_once_with(1)
    assert capfd.readouterr().out == 'Error 1000: Wazuh Internal Error\n'


@pytest.mark.asyncio
async def test_main_ko(capfd):
    """Check that expected exceptions are raised in main function."""
    agent_upgrade.args = MagicMock()
    agent_upgrade.args.list_outdated = ['001']

    with patch('scripts.agent_upgrade.list_outdated', side_effect=WazuhError(1000)):
        with pytest.raises(WazuhError, match='.* 1000 .*'):
            await agent_upgrade.main()
        out, err = capfd.readouterr()
        assert out == 'Error 1000: Wazuh Internal Error\n'

    with patch('scripts.agent_upgrade.list_outdated', side_effect=Exception):
        with pytest.raises(Exception):
            await agent_upgrade.main()
        out, err = capfd.readouterr()
        assert out == 'Internal error: \n'

@pytest.mark.asyncio
async def test_main_internal_error_ko(capfd):
    """Check that the main function exits successfully when there's an internal error."""
    agent_upgrade.args = MagicMock()
    agent_upgrade.args.list_outdated = []
    agent_upgrade.args.file = ''
    agent_upgrade.args.execute = ''
    exc = WazuhInternalError(1816, 'Agent information not found in database')

    with patch('scripts.agent_upgrade.cluster_utils.forward_function', return_value=exc):
        with pytest.raises(WazuhInternalError, match='.* 1816 .*'):
            await agent_upgrade.main()
        out, err = capfd.readouterr()
        assert out == 'Internal error: Error 1816 - Agent information not found in database\n'


def test_script_drops_privileges_first():
    """Check that the script runs as the wazuh user before it imports or calls the framework."""
    calls = MagicMock()
    imported_at_setuid = []
    calls.setuid.side_effect = lambda _: imported_at_setuid.append('wazuh.agent' in sys.modules)
    with patch('os.geteuid', return_value=0), \
            patch('os.setgroups', calls.setgroups), \
            patch('os.setgid', calls.setgid), \
            patch('os.setuid', calls.setuid), \
            patch('wazuh.core.common.wazuh_gid', return_value=998), \
            patch('wazuh.core.common.wazuh_uid', return_value=997), \
            patch('wazuh.core.cluster.utils.forward_function',
                  AsyncMock(side_effect=Exception('stop'))) as forward_function_mock, \
            patch('signal.signal'), \
            patch('sys.argv', new=['agent_upgrade', '-l']), \
            patch('builtins.print'), \
            patch.dict(sys.modules), \
            pytest.raises(SystemExit):
        sys.modules.pop('wazuh.agent', None)
        calls.attach_mock(forward_function_mock, 'forward_function')
        runpy.run_path(agent_upgrade.__file__, run_name='__main__')

    assert [name for name, _, _ in calls.mock_calls] == ['setgroups', 'setgid', 'setuid', 'forward_function']
    assert imported_at_setuid == [False]
