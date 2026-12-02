# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

from unittest.mock import MagicMock, patch
import logging
import os

import pytest

from wazuh.core.pyDaemonModule import *
from wazuh.core.exception import WazuhException
from tempfile import NamedTemporaryFile, TemporaryDirectory


@pytest.mark.parametrize('effect', [
   None,
   OSError(10000, 'Error')
])
@patch('wazuh.core.pyDaemonModule.sys.exit')
@patch('wazuh.core.pyDaemonModule.os.setsid')
@patch('wazuh.core.pyDaemonModule.sys.stderr.write')
@patch('wazuh.core.pyDaemonModule.sys.stdin.fileno')
@patch('wazuh.core.pyDaemonModule.os.dup2')
@patch('wazuh.core.pyDaemonModule.common.WAZUH_PATH', new='/var/wazuh-manager')
@patch('wazuh.core.pyDaemonModule.os.chdir')
def test_pyDaemon(mock_chdir, mock_dup, mock_fileno, mock_write, mock_setsid, mock_exit, effect):
    """Tests pyDaemon function works"""

    with patch('wazuh.core.pyDaemonModule.os.fork', return_value=255, side_effect=effect):
        pyDaemon()

    if effect == None:
        mock_exit.assert_called_with(0)
    else:
        mock_exit.assert_called_with(1)
    mock_setsid.assert_called_once_with()
    mock_chdir.assert_called_once_with('/var/wazuh-manager')


@patch('wazuh.core.pyDaemonModule.common.WAZUH_PATH', new='/tmp')
def test_create_pid():
    """Tests create_pid function works"""

    with TemporaryDirectory() as tmpdirname:
        tmpfile = NamedTemporaryFile(dir=tmpdirname, delete=False, suffix='-255.pid')
        with patch('wazuh.core.pyDaemonModule.common.OS_PIDFILE_PATH', new=tmpdirname.split('/')[2]):
            create_pid(tmpfile.name.split('/')[3].split('-')[0], '255')


@patch('wazuh.core.pyDaemonModule.common.WAZUH_PATH', new='/tmp')
@patch('wazuh.core.pyDaemonModule.os.chmod', side_effect=OSError)
def test_create_pid_ko(mock_chmod):
    """Tests create_pid function exception works"""

    with TemporaryDirectory() as tmpdirname:
        tmpfile = NamedTemporaryFile(dir=tmpdirname, delete=False, suffix='-255.pid')
        with patch('wazuh.core.pyDaemonModule.common.OS_PIDFILE_PATH', new=tmpdirname.split('/')[2]):
            with pytest.raises(WazuhException, match=".* 3002 .*"):
                create_pid(tmpfile.name.split('/')[3].split('-')[0], '255')


@patch('wazuh.core.pyDaemonModule.common.WAZUH_PATH', new='/tmp')
def test_delete_pid():
    """Tests delete_pid function works"""

    with TemporaryDirectory() as tmpdirname:
        tmpfile = NamedTemporaryFile(dir=tmpdirname, delete=False, suffix='-255.pid')
        with patch('wazuh.core.pyDaemonModule.common.OS_PIDFILE_PATH', new=tmpdirname.split('/')[2]):
            delete_pid(tmpfile.name.split('/')[3].split('-')[0], '255')


def _child(pid: int, euid: int = None) -> MagicMock:
    """Return a mocked child process running under `euid` (this process's own by default)."""
    child = MagicMock(pid=pid)
    child.uids.return_value.effective = os.geteuid() if euid is None else euid
    return child


@patch('wazuh.core.pyDaemonModule.common.OS_PIDFILE_PATH', new='')
@patch('wazuh.core.pyDaemonModule.psutil.Process')
def test_delete_child_pids_matches_pid_exactly(mock_process):
    """A child's pidfile is matched by its exact PID: killing PID 16 must not remove PID 161's file."""
    with TemporaryDirectory() as tmpdirname:
        for pid in (16, 161):
            open(os.path.join(tmpdirname, f'wazuh-manager-apid_auth-{pid}.pid'), 'w').close()
        child = _child(16)
        mock_process.return_value.children.return_value = [child]

        with patch('wazuh.core.pyDaemonModule.common.WAZUH_PATH', new=tmpdirname):
            delete_child_pids('wazuh-manager-apid', 1234, logging.getLogger('test'))

        child.kill.assert_called_once()
        assert not os.path.exists(os.path.join(tmpdirname, 'wazuh-manager-apid_auth-16.pid'))
        assert os.path.exists(os.path.join(tmpdirname, 'wazuh-manager-apid_auth-161.pid'))


@pytest.mark.parametrize('kill_effect, log_level, expected', [
    (None, None, None),
    (psutil.NoSuchProcess(16), 'debug', None),
    (psutil.AccessDenied(16), 'error', 'ID 16: psutil.AccessDenied(pid=16)'),
    (ValueError('unexpected'), 'error', 'ID 16: unexpected'),
])
@patch('wazuh.core.pyDaemonModule.common.OS_PIDFILE_PATH', new='')
@patch('wazuh.core.pyDaemonModule.psutil.Process')
def test_delete_child_pids(mock_process, kill_effect, log_level, expected):
    """Check that a child that already exited is logged at debug level, other errors at error level,
    and the child's pidfile is removed in every case."""
    logger = MagicMock()
    child = _child(16)
    child.kill.side_effect = kill_effect
    mock_process.return_value.children.return_value = [child]

    with TemporaryDirectory() as tmpdirname:
        pidfile = os.path.join(tmpdirname, 'wazuh-manager-apid_exec-16.pid')
        open(pidfile, 'w').close()

        with patch('wazuh.core.pyDaemonModule.common.WAZUH_PATH', new=tmpdirname):
            delete_child_pids('wazuh-manager-apid', 1234, logger)

        assert not os.path.exists(pidfile)

    mock_process.assert_called_once_with(1234)
    child.kill.assert_called_once()
    if log_level == 'debug':
        logger.debug.assert_called_once_with('Process with ID 16 had already exited.')
        logger.error.assert_not_called()
    elif log_level == 'error':
        logger.error.assert_called_once()
        assert expected in logger.error.call_args[0][0]
    else:
        logger.debug.assert_not_called()
        logger.error.assert_not_called()


@patch('wazuh.core.pyDaemonModule.common.OS_PIDFILE_PATH', new='')
@patch('wazuh.core.pyDaemonModule.psutil.Process')
def test_delete_child_pids_leaves_other_users_processes(mock_process):
    """A descendant running as another user (the setuid service-control helper and the `systemctl` it becomes) is
    neither killed nor reported as an error, while the daemon's own children still are."""
    logger = MagicMock()
    own, foreign = _child(16), _child(17, euid=os.geteuid() + 1)
    mock_process.return_value.children.return_value = [own, foreign]

    with TemporaryDirectory() as tmpdirname, patch('wazuh.core.pyDaemonModule.common.WAZUH_PATH', new=tmpdirname):
        delete_child_pids('wazuh-manager-apid', 1234, logger)

    own.kill.assert_called_once()
    foreign.kill.assert_not_called()
    logger.error.assert_not_called()
    logger.debug.assert_called_once_with('Process with ID 17 runs as another user; leaving it running.')


def test_spawn_process_pool_worker_signals():
    """Check a pool worker writes its pid file, ignores SIGINT and ends on SIGTERM whatever handler it was forked
    with, so the pool that terminates it does not wait for it forever."""
    import os
    import signal
    from wazuh.core import pyDaemonModule

    with patch('wazuh.core.pyDaemonModule.create_pid') as create_pid_mock, \
            patch('wazuh.core.pyDaemonModule.signal.signal') as signal_mock:
        pyDaemonModule.spawn_process_pool_worker('wazuh-manager-apid_auth')

    create_pid_mock.assert_called_once_with('wazuh-manager-apid_auth', os.getpid())
    signal_mock.assert_any_call(signal.SIGINT, signal.SIG_IGN)
    signal_mock.assert_any_call(signal.SIGTERM, signal.SIG_DFL)
