# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import asyncio
import sys
from unittest.mock import call, patch

import pytest
import scripts.wazuh_manager_clusterd as wazuh_manager_clusterd


def test_set_logging():
    """Check and set the behavior of set_logging function."""
    import wazuh.core.cluster.utils as cluster_utils

    wazuh_manager_clusterd.cluster_utils = cluster_utils
    with patch.object(cluster_utils, 'ClusterLogger') as clusterlogger_mock:
        assert wazuh_manager_clusterd.set_logging(foreground_mode=False, debug_mode=0)
        clusterlogger_mock.assert_called_once_with(
            foreground_mode=False, log_path='logs/cluster.log', debug_level=0,
            tag='%(asctime)s %(levelname)s: [%(tag)s] [%(subtag)s] %(message)s')


@pytest.mark.parametrize('option_value, cmd_level, expected', [
    (None, None, 0),
    (None, 1, 1),
    (None, 2, 2),
    (0, 2, 2),
    (0, None, 0),
    (1, None, 1),
    (2, 1, 2),
])
def test_get_debug_level(option_value, cmd_level, expected):
    """Check that an absent or zero internal option leaves the command-line level in effect."""
    from wazuh.core.exception import WazuhInternalError

    side_effect = WazuhInternalError(1108) if option_value is None else None
    with patch('wazuh.core.configuration.get_internal_options_value', return_value=option_value,
               side_effect=side_effect) as get_option_mock:
        assert wazuh_manager_clusterd.get_debug_level(cmd_level) == expected
        get_option_mock.assert_called_once_with('wazuh_clusterd', 'debug', 2, 0)


def test_get_debug_level_missing_file():
    """Check that a missing internal options file leaves the command-line level in effect."""
    from wazuh.core.exception import WazuhInternalError

    with patch('wazuh.core.configuration.get_internal_options_value', side_effect=WazuhInternalError(1107)):
        assert wazuh_manager_clusterd.get_debug_level(2) == 2


@pytest.mark.parametrize('error_code', [1109, 1110])
def test_get_debug_level_invalid_value(error_code, capsys):
    """Check that a non-digit or out-of-range internal option is reported and stops the daemon."""
    from wazuh.core.exception import WazuhError

    with patch('wazuh.core.configuration.get_internal_options_value', side_effect=WazuhError(error_code)):
        with pytest.raises(SystemExit) as exit_info:
            wazuh_manager_clusterd.get_debug_level(1)
    assert exit_info.value.code == 1
    assert 'wazuh_clusterd.debug' in capsys.readouterr().err


@patch('builtins.print')
def test_print_version(print_mock):
    """Set the scheme to be printed."""
    with patch('wazuh.core.cluster.__version__', 'TEST'):
        wazuh_manager_clusterd.print_version()
        print_mock.assert_called_once_with(
            '\nWazuh TEST - Wazuh Inc\n\nThis program is free software; you can redistribute it and/or modify\n'
            'it under the terms of the GNU General Public License (version 2) as \npublished by the '
            'Free Software Foundation. For more details, go to \nhttps://www.gnu.org/licenses/gpl.html\n')


@patch('scripts.wazuh_manager_clusterd.os.kill')
@patch('scripts.wazuh_manager_clusterd.os.getpid', return_value=1001)
def test_exit_handler(os_getpid_mock, os_kill_mock):
    """Set the behavior when exiting the script."""
    from wazuh.core import pyDaemonModule

    class SignalMock:
        SIG_DFL = 1

        class Signals:
            def __init__(self, signum):
                self.name = signum

        @staticmethod
        def signal(signalnum, handler):
            assert signalnum == 9
            assert handler == SignalMock.SIG_DFL

    class LoggerMock:
        def __init__(self):
            pass

        def info(self, msg):
            pass

    def original_sig_handler(signum, frame):
        pass

    original_sig_handler_not_callable = 1

    wazuh_manager_clusterd.main_logger = LoggerMock()
    wazuh_manager_clusterd.pyDaemonModule = pyDaemonModule
    wazuh_manager_clusterd.original_sig_handler = original_sig_handler
    with patch('scripts.wazuh_manager_clusterd.signal', SignalMock):
        with patch.object(wazuh_manager_clusterd, 'main_logger') as main_logger_mock:
            with patch.object(wazuh_manager_clusterd.pyDaemonModule, 'delete_child_pids') as delete_child_pids_mock:
                with patch.object(wazuh_manager_clusterd.pyDaemonModule, 'delete_pid') as delete_pid_mock:
                    with patch.object(wazuh_manager_clusterd, 'original_sig_handler') as original_sig_handler_mock:
                        wazuh_manager_clusterd.exit_handler(9, 99)
                        main_logger_mock.assert_has_calls([call.info('SIGNAL [(9)-(9)] received. Exit...')])
                        delete_child_pids_mock.assert_called_once_with(
                            'wazuh-manager-clusterd', os_getpid_mock.return_value, main_logger_mock)
                        delete_pid_mock.assert_called_once_with('wazuh-manager-clusterd', os_getpid_mock.return_value)
                        original_sig_handler_mock.assert_called_once_with(9, 99)
                        main_logger_mock.reset_mock()
                        delete_child_pids_mock.reset_mock()
                        delete_pid_mock.reset_mock()
                        original_sig_handler_mock.reset_mock()

                        wazuh_manager_clusterd.original_sig_handler = original_sig_handler_not_callable
                        wazuh_manager_clusterd.exit_handler(9, 99)
                        main_logger_mock.assert_has_calls([call.info('SIGNAL [(9)-(9)] received. Exit...')])
                        delete_child_pids_mock.assert_called_once_with('wazuh-manager-clusterd', 1001, main_logger_mock)
                        delete_pid_mock.assert_called_once_with('wazuh-manager-clusterd', 1001)
                        original_sig_handler_mock.assert_not_called()

@pytest.mark.asyncio
async def test_master_main():
    """Check and set the behavior of master_main function."""
    import wazuh.core.cluster.utils as cluster_utils
    cluster_config = {'test': 'config'}

    class Arguments:
        def __init__(self, performance_test, concurrency_test):
            self.performance_test = performance_test
            self.concurrency_test = concurrency_test

    class TaskPoolMock:
        def __init__(self):
            self._max_workers = 1

        def map(self, first, second):
            assert first == cluster_utils.process_spawn_sleep
            assert second == range(1)

    class MasterMock:
        def __init__(self, performance_test, concurrency_test, configuration, logger, cluster_items):
            assert performance_test == 'test_performance'
            assert concurrency_test == 'concurrency_test'
            assert configuration == cluster_config
            assert logger == 'test_logger'
            assert cluster_items == {'node': 'item'}
            self.task_pool = TaskPoolMock()

        def start(self):
            return 'MASTER_START'

    class LocalServerMasterMock:
        def __init__(self, performance_test, logger, concurrency_test, node, configuration, cluster_items):
            assert performance_test == 'test_performance'
            assert logger == 'test_logger'
            assert concurrency_test == 'concurrency_test'
            assert configuration == cluster_config
            assert cluster_items == {'node': 'item'}

        def start(self):
            return 'LOCALSERVER_START'

    async def gather(first, second):
        assert first == 'MASTER_START'
        assert second == 'LOCALSERVER_START'


    wazuh_manager_clusterd.cluster_utils = cluster_utils
    args = Arguments(performance_test='test_performance', concurrency_test='concurrency_test')
    with patch('scripts.wazuh_manager_clusterd.asyncio.gather', gather):
        with patch('wazuh.core.cluster.master.Master', MasterMock):
            with patch('wazuh.core.cluster.local_server.LocalServerMaster', LocalServerMasterMock):
                await wazuh_manager_clusterd.master_main(
                    args=args,
                    cluster_config=cluster_config,
                    cluster_items={'node': 'item'},
                    logger='test_logger'
                )


@pytest.mark.asyncio
@patch("asyncio.sleep", side_effect=IndexError)
async def test_worker_main(asyncio_sleep_mock):
    """Check and set the behavior of worker_main function."""
    import wazuh.core.cluster.utils as cluster_utils

    class Arguments:
        def __init__(self, performance_test, concurrency_test, send_file, send_string):
            self.performance_test = performance_test
            self.concurrency_test = concurrency_test
            self.send_file = send_file
            self.send_string = send_string

    class TaskPoolMock:
        def __init__(self):
            self._max_workers = 1

        def map(self, first, second):
            assert first == cluster_utils.process_spawn_sleep
            assert second == range(1)

    class LoggerMock:
        def __init__(self):
            pass

        def warning(self, msg):
            pass

    class WorkerMock:
        def __init__(self, performance_test, concurrency_test, configuration,
                     logger, cluster_items, file, string, task_pool):
            assert performance_test == 'test_performance'
            assert concurrency_test == 'concurrency_test'
            assert configuration == {'test': 'config'}
            assert file is True
            assert string is True
            assert logger == 'test_logger'
            assert cluster_items == {'intervals': {'worker': {'connection_retry': 34}}}
            assert task_pool is None
            self.task_pool = TaskPoolMock()

        def start(self):
            return 'WORKER_START'

    class LocalServerWorkerMock:
        def __init__(self, performance_test, logger, concurrency_test, node, configuration, cluster_items):
            assert performance_test == 'test_performance'
            assert logger == 'test_logger'
            assert concurrency_test == 'concurrency_test'
            assert configuration == {'test': 'config'}
            assert cluster_items == {'intervals': {'worker': {'connection_retry': 34}}}

        def start(self):
            return 'LOCALSERVER_START'

    async def gather(first, second):
        assert first == 'WORKER_START'
        assert second == 'LOCALSERVER_START'
        raise asyncio.CancelledError()

    wazuh_manager_clusterd.cluster_utils = cluster_utils
    wazuh_manager_clusterd.main_logger = LoggerMock
    args = Arguments(performance_test='test_performance', concurrency_test='concurrency_test',
                     send_file=True, send_string=True)

    with patch.object(wazuh_manager_clusterd, 'main_logger') as main_logger_mock:
        with patch('concurrent.futures.ProcessPoolExecutor', side_effect=FileNotFoundError) as processpoolexecutor_mock:
            with patch('scripts.wazuh_manager_clusterd.asyncio.gather', gather):
                with patch('scripts.wazuh_manager_clusterd.logging.info') as logging_info_mock:
                    with patch('wazuh.core.cluster.worker.Worker', WorkerMock):
                        with patch('wazuh.core.cluster.local_server.LocalServerWorker', LocalServerWorkerMock):
                            with pytest.raises(IndexError):
                                await wazuh_manager_clusterd.worker_main(
                                    args=args, cluster_config={'test': 'config'},
                                    cluster_items={'intervals': {'worker': {'connection_retry': 34}}},
                                    logger='test_logger')
                            processpoolexecutor_mock.assert_called_once_with(max_workers=1)
                            main_logger_mock.assert_has_calls([
                                call.warning(
                                    "In order to take advantage of Wazuh 4.3.0 cluster improvements, the directory "
                                    "'/dev/shm' must be accessible by the 'wazuh-manager' user. Check that this file has "
                                    "permissions to be accessed by all users. Changing the file permissions to 777 "
                                    "will solve this issue."),
                                call.warning(
                                    'The Wazuh cluster will be run without the improvements added in Wazuh 4.3.0 and '
                                    'higher versions.')
                            ])
                            logging_info_mock.assert_called_once_with('Connection with server has been lost. '
                                                                      'Reconnecting in 10 seconds.')
                            asyncio_sleep_mock.assert_called_once_with(34)


@patch('scripts.wazuh_manager_clusterd.argparse.ArgumentParser')
def test_get_script_arguments(argument_parser_mock):
    """Set the wazuh_manager_clusterd script parameters."""
    from wazuh.core import common

    wazuh_manager_clusterd.common = common
    with patch.object(wazuh_manager_clusterd.common, 'MANAGER_CONF', 'testing/path'):
        wazuh_manager_clusterd.get_script_arguments()
        argument_parser_mock.assert_called_once_with()
        argument_parser_mock.return_value.add_argument.assert_has_calls(
            [call('--performance_test', type=int, dest='performance_test', help='==SUPPRESS=='),
             call('--concurrency_test', type=int, dest='concurrency_test', help='==SUPPRESS=='),
             call('--string', help='==SUPPRESS==', type=int, dest='send_string'),
             call('--file', help='==SUPPRESS==', type=str, dest='send_file'),
             call('-f', help='Run in foreground', action='store_true', dest='foreground'),
             call('-d', help='Enable debug messages. Use twice to increase verbosity.', action='count',
                  dest='debug_level'),
             call('-V', help='Print version', action='store_true', dest='version'),
             call('-r', help='Run as root', action='store_true', dest='root'),
             call('-t', help='Test configuration', action='store_true', dest='test_config'),
             call('-c', help='Configuration file to use', type=str, metavar='config', dest='config_file',
                  default=common.MANAGER_CONF)])


@patch('scripts.wazuh_manager_clusterd.sys.exit', side_effect=sys.exit)
@patch('scripts.wazuh_manager_clusterd.os.getpid', return_value=543)
@patch('scripts.wazuh_manager_clusterd.os.setgroups')
@patch('scripts.wazuh_manager_clusterd.os.setgid')
@patch('scripts.wazuh_manager_clusterd.os.setuid')
@patch('builtins.print')
def test_main(print_mock, setuid_mock, setgid_mock, setgroups_mock, getpid_mock, exit_mock):
    """Check and set the behavior of wazuh_manager_clusterd main function."""
    import wazuh.core.cluster.utils as cluster_utils
    from wazuh.core import common, pyDaemonModule

    class Arguments:
        def __init__(self, config_file, test_config, foreground, root):
            self.config_file = config_file
            self.test_config = test_config
            self.foreground = foreground
            self.root = root

    class LoggerMock:
        def __init__(self):
            pass

        def info(self, msg):
            pass

        def error(self, msg):
            pass

    args = Arguments(config_file=common.MANAGER_CONF, test_config=True, foreground=False, root=False)
    wazuh_manager_clusterd.main_logger = LoggerMock()
    wazuh_manager_clusterd.args = args
    wazuh_manager_clusterd.common = common
    wazuh_manager_clusterd.pyDaemonModule = pyDaemonModule
    wazuh_manager_clusterd.cluster_utils = cluster_utils
    with patch.object(common, 'wazuh_uid', return_value='uid_test'):
        with patch.object(common, 'wazuh_gid', return_value='gid_test'):

            with patch.object(wazuh_manager_clusterd.cluster_utils, 'read_config',
                              return_value={'node_type': 'master'}):
                with patch.object(wazuh_manager_clusterd.main_logger, 'error') as main_logger_mock:
                    with patch.object(wazuh_manager_clusterd.main_logger, 'info') as main_logger_info_mock:
                        with patch.object(wazuh_manager_clusterd.cluster_utils, 'read_config',
                                          side_effect=Exception('Error 3006 - Invalid configuration')):
                            with pytest.raises(SystemExit):
                                wazuh_manager_clusterd.main()
                            main_logger_mock.assert_called_once()
                            # Under -t the reason also reaches the terminal, not only cluster.log.
                            print_mock.assert_called_once_with('ERROR: Error 3006 - Invalid configuration',
                                                               file=sys.stderr)
                            print_mock.reset_mock()
                            main_logger_mock.reset_mock()
                            exit_mock.assert_called_once_with(1)
                            exit_mock.reset_mock()

                            # A -t run on a copy prints its verdict but leaves the live cluster.log alone.
                            args.config_file = '/tmp/copy-of-wazuh-manager.conf'
                            with pytest.raises(SystemExit):
                                wazuh_manager_clusterd.main()
                            main_logger_mock.assert_not_called()
                            print_mock.assert_called_once_with('ERROR: Error 3006 - Invalid configuration',
                                                               file=sys.stderr)
                            exit_mock.assert_called_once_with(1)
                            print_mock.reset_mock()
                            exit_mock.reset_mock()
                            args.config_file = common.MANAGER_CONF

                        with patch('wazuh.core.cluster.cluster.check_cluster_config', side_effect=IndexError):
                            with pytest.raises(SystemExit):
                                wazuh_manager_clusterd.main()
                            main_logger_mock.assert_called_once()
                            print_mock.assert_called_once()
                            print_mock.reset_mock()
                            exit_mock.assert_called_once_with(1)
                            exit_mock.reset_mock()

                        with patch('wazuh.core.cluster.cluster.check_cluster_config', return_value=None):
                            with pytest.raises(SystemExit):
                                wazuh_manager_clusterd.main()
                            main_logger_mock.assert_called_once()
                            exit_mock.assert_called_once_with(0)
                            main_logger_mock.reset_mock()
                            exit_mock.reset_mock()

                            args.test_config = False
                            wazuh_manager_clusterd.args = args
                            with patch('wazuh.core.cluster.cluster.clean_up') as clean_up_mock:
                                with patch('scripts.wazuh_manager_clusterd.clean_pid_files') as clean_pid_files_mock:
                                    with patch.object(wazuh_manager_clusterd.pyDaemonModule, 'pyDaemon') as pyDaemon_mock:
                                        with patch.object(wazuh_manager_clusterd.pyDaemonModule,
                                                          'create_pid') as create_pid_mock:
                                            with patch.object(wazuh_manager_clusterd.pyDaemonModule, 'delete_child_pids'):
                                                with patch.object(wazuh_manager_clusterd.pyDaemonModule,
                                                                  'delete_pid') as delete_pid_mock:
                                                    wazuh_manager_clusterd.main()
                                                    main_logger_mock.assert_any_call(
                                                        "Unhandled exception: name 'cluster_items' is not defined")
                                                    clean_up_mock.assert_called_once()
                                                    clean_pid_files_mock.assert_called_once_with('wazuh-manager-clusterd')
                                                    pyDaemon_mock.assert_called_once()
                                                    # The drop happens before main(), in drop_privileges().
                                                    setgroups_mock.assert_not_called()
                                                    setuid_mock.assert_not_called()
                                                    setgid_mock.assert_not_called()
                                                    getpid_mock.assert_called()
                                                    create_pid_mock.assert_called_once_with('wazuh-manager-clusterd', 543)
                                                    delete_pid_mock.assert_called_once_with('wazuh-manager-clusterd', 543)

                                                    args.foreground = True
                                                    wazuh_manager_clusterd.main()
                                                    print_mock.assert_called_once_with(
                                                        'Starting cluster in foreground (pid: 543)')

                                                    wazuh_manager_clusterd.cluster_items = {}
                                                    with patch('scripts.wazuh_manager_clusterd.master_main',
                                                               side_effect=KeyboardInterrupt('TESTING')):
                                                        wazuh_manager_clusterd.main()
                                                        main_logger_info_mock.assert_any_call(
                                                            'SIGINT received. Bye!')

                                                    with patch('scripts.wazuh_manager_clusterd.master_main',
                                                               side_effect=MemoryError('TESTING')):
                                                        wazuh_manager_clusterd.main()
                                                        main_logger_mock.assert_any_call(
                                                            "Directory '/tmp' needs read, write & execution "
                                                            "permission for 'wazuh-manager' user")

@pytest.fixture
def cluster_log_home(tmp_path):
    """Installation tree with logs/, set as WAZUH_PATH, with the current user standing in for wazuh-manager."""
    import os
    from wazuh.core import common

    (tmp_path / 'logs').mkdir()
    with patch.object(wazuh_manager_clusterd, 'common', common, create=True), \
            patch.object(common, 'WAZUH_PATH', str(tmp_path)), \
            patch.object(common, 'wazuh_uid', return_value=os.getuid()), \
            patch.object(common, 'wazuh_gid', return_value=os.getgid()):
        yield tmp_path


def test_fix_cluster_log_ownership(cluster_log_home):
    """Check that an existing cluster.log is given mode 0660 through its descriptor."""
    import os

    log = cluster_log_home / 'logs' / 'cluster.log'
    log.write_text('previous\n')
    os.chmod(log, 0o600)

    wazuh_manager_clusterd.fix_cluster_log_ownership()

    assert os.stat(log).st_mode & 0o7777 == 0o660
    assert log.read_text() == 'previous\n'


def test_fix_cluster_log_ownership_of_another_user(cluster_log_home, capsys):
    """Check that a cluster.log that belongs neither to this user nor to wazuh-manager is left as it is, and that
    the start is refused naming the file and its owner."""
    import os
    from wazuh.core import common

    log = cluster_log_home / 'logs' / 'cluster.log'
    log.write_text('previous\n')
    os.chmod(log, 0o600)

    with patch.object(common, 'wazuh_uid', return_value=os.getuid() + 1), \
            patch('os.geteuid', return_value=os.getuid() + 2), \
            patch('os.fchown') as fchown, patch('os.fchmod') as fchmod:
        with pytest.raises(SystemExit) as exit_info:
            wazuh_manager_clusterd.fix_cluster_log_ownership()

    assert exit_info.value.code == 1
    assert capsys.readouterr().err == ('Error when trying to start the Wazuh cluster. Refusing a log file that '
                                       f'belongs to another user (uid {os.getuid()}): {log}\n')
    fchown.assert_not_called()
    fchmod.assert_not_called()
    assert os.stat(log).st_mode & 0o7777 == 0o600


def test_fix_cluster_log_ownership_left_by_this_user(cluster_log_home):
    """Check that a cluster.log this user left is given to wazuh-manager through its descriptor."""
    import os
    from wazuh.core import common

    log = cluster_log_home / 'logs' / 'cluster.log'
    log.write_text('previous\n')

    with patch.object(common, 'wazuh_uid', return_value=os.getuid() + 1), patch('os.fchown') as fchown:
        wazuh_manager_clusterd.fix_cluster_log_ownership()

    fchown.assert_called_once()
    assert fchown.call_args.args[1:] == (os.getuid() + 1, os.getgid())
    assert os.stat(log).st_mode & 0o7777 == 0o660


def test_fix_cluster_log_ownership_missing(cluster_log_home):
    """Check that a missing cluster.log is not created."""
    wazuh_manager_clusterd.fix_cluster_log_ownership()

    assert not (cluster_log_home / 'logs' / 'cluster.log').exists()


@pytest.mark.parametrize('link', ['symlink', 'hardlink'])
def test_fix_cluster_log_ownership_link_not_followed(cluster_log_home, link):
    """Check that a link planted at logs/cluster.log leaves its target's owner and mode alone."""
    import os

    victim = cluster_log_home / 'victim'
    victim.write_text('victim\n')
    os.chmod(victim, 0o600)
    log = cluster_log_home / 'logs' / 'cluster.log'
    if link == 'symlink':
        log.symlink_to(victim)
    else:
        os.link(victim, log)

    with patch('scripts.wazuh_manager_clusterd.os.fchown') as fchown_mock:
        wazuh_manager_clusterd.fix_cluster_log_ownership()
        fchown_mock.assert_not_called()

    assert os.stat(victim).st_mode & 0o7777 == 0o600


@pytest.mark.parametrize('root, euid, dropped', [(False, 0, True), (True, 0, False), (False, 1000, False)])
@patch('scripts.wazuh_manager_clusterd.fix_cluster_log_ownership')
@patch('scripts.wazuh_manager_clusterd.os.setgroups')
@patch('scripts.wazuh_manager_clusterd.os.setgid')
@patch('scripts.wazuh_manager_clusterd.os.setuid')
def test_drop_privileges(setuid_mock, setgid_mock, setgroups_mock, fix_log_mock, root, euid, dropped):
    """Check that the privileges are dropped, after the log fix-up, only for a root run without -r."""
    from wazuh.core import common

    class Arguments:
        def __init__(self, root):
            self.root = root

    with patch.object(wazuh_manager_clusterd, 'args', Arguments(root), create=True), \
            patch.object(wazuh_manager_clusterd, 'common', common, create=True), \
            patch.object(common, 'wazuh_uid', return_value='uid_test'), \
            patch.object(common, 'wazuh_gid', return_value='gid_test'), \
            patch('scripts.wazuh_manager_clusterd.os.geteuid', return_value=euid):
        wazuh_manager_clusterd.drop_privileges()

    if dropped:
        fix_log_mock.assert_called_once_with()
        setgroups_mock.assert_called_once_with([])
        setgid_mock.assert_called_once_with('gid_test')
        setuid_mock.assert_called_once_with('uid_test')
    else:
        fix_log_mock.assert_not_called()
        setgroups_mock.assert_not_called()
        setgid_mock.assert_not_called()
        setuid_mock.assert_not_called()
