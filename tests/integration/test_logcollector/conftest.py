'''
copyright: Copyright (C) 2015-2024, Wazuh Inc.
           Created by Wazuh, Inc. <info@wazuh.com>.
           This program is free software; you can redistribute it and/or modify it under the terms of GPLv2
'''
import os
import re
import shutil
import subprocess
import sys
import tempfile
import warnings
from datetime import datetime
from os.path import join as path_join

import psutil
import pytest

from wazuh_testing.constants.paths.logs import WAZUH_LOG_PATH
from wazuh_testing.constants.paths import WAZUH_PATH
from wazuh_testing.constants.paths.binaries import WAZUH_CONTROL_PATH
from wazuh_testing.constants.paths.configurations import WAZUH_CONF_PATH, WAZUH_LOCAL_INTERNAL_OPTIONS
from wazuh_testing.constants.platforms import WINDOWS
from wazuh_testing.constants.daemons import LOGCOLLECTOR_DAEMON
from wazuh_testing.modules.logcollector.patterns import LOGCOLLECTOR_MODULE_START
from wazuh_testing.tools.monitors.file_monitor import FileMonitor
from wazuh_testing.utils import callbacks, configuration
from wazuh_testing.utils.services import control_service
from wazuh_testing.utils.file import truncate_file, replace_regex_in_file, write_json_file

# Logcollector internal paths
LOGCOLLECTOR_OFE_PATH = path_join(WAZUH_PATH, 'queue', 'logcollector', 'file_status.json')

# Where the state of the agent is saved when the logcollector start is not detected. The CI workflow sets it to a
# directory it uploads; by default it is created in the working directory, never in the temporary directory, which
# some tests monitor with a wildcard.
LOGCOLLECTOR_DIAGNOSTICS_PATH = os.environ.get('LOGCOLLECTOR_DIAGNOSTICS_PATH',
                                               path_join(os.getcwd(), 'logcollector_diagnostics'))
DIAGNOSTICS_LOG_TAIL_LINES = 30
DIAGNOSTICS_LARGEST_TEMP_FILES = 20


def _write_text(path, text):
    with open(path, 'w', encoding='utf-8') as _file:
        _file.write(text)


def _agent_processes_report():
    """List the agent processes, so a process left over by a previous stop can be told apart from the new one."""
    lines = []
    for proc in psutil.process_iter(['pid', 'ppid', 'name', 'status', 'create_time', 'cmdline']):
        name = (proc.info['name'] or '').lower()
        if 'wazuh' not in name and 'ossec' not in name:
            continue
        created = datetime.fromtimestamp(proc.info['create_time']).isoformat() if proc.info['create_time'] else '-'
        lines.append(f"pid={proc.info['pid']} ppid={proc.info['ppid']} name={proc.info['name']} "
                     f"status={proc.info['status']} created={created} cmdline={proc.info['cmdline']}")
    return '\n'.join(lines) if lines else 'No agent process found.'


def _service_status_report():
    command = ['sc', 'queryex', 'WazuhSvc'] if sys.platform == WINDOWS else [WAZUH_CONTROL_PATH, 'status']
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    # sc writes in the console code page, which is not UTF-8 on Windows.
    output = result.stdout.decode('oem' if sys.platform == WINDOWS else 'utf-8', errors='replace')
    return f"$ {' '.join(command)} (exit code {result.returncode})\n{output}"


def _largest_temp_files_report():
    """List the largest files of the temporary directory: logcollector hashes every file a wildcard matches there
    before it reports that it started, so a large file delays the start."""
    temp_path = tempfile.gettempdir()
    files = []
    with os.scandir(temp_path) as entries:
        for entry in entries:
            try:
                if entry.is_file(follow_symlinks=False):
                    files.append((entry.stat().st_size, entry.name))
            except OSError:
                continue
    files.sort(reverse=True)
    lines = [f'{temp_path}: {len(files)} files, {sum(size for size, _ in files)} bytes']
    lines += [f'{size:>15} {name}' for size, name in files[:DIAGNOSTICS_LARGEST_TEMP_FILES]]
    return '\n'.join(lines)


def save_logcollector_start_diagnostics(test_name):
    """Save the agent state when the logcollector start is not detected.

    It runs before the test teardown truncates ossec.log, so the log still holds what the agent wrote while the test
    was waiting. Each step is independent: a step that fails is recorded and the rest still run.

    Args:
        test_name (str): Name of the test, used for the name of the output directory.

    Returns:
        str: Directory where the diagnostics were saved.
    """
    timestamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    output_path = path_join(LOGCOLLECTOR_DIAGNOSTICS_PATH, f"{timestamp}_{re.sub(r'[^A-Za-z0-9_.-]+', '_', test_name)}")
    os.makedirs(output_path, exist_ok=True)
    errors = []

    for source in (WAZUH_LOG_PATH, WAZUH_CONF_PATH, WAZUH_LOCAL_INTERNAL_OPTIONS, LOGCOLLECTOR_OFE_PATH):
        try:
            shutil.copy(source, output_path)
        except OSError as error:
            errors.append(f'copy {source}: {error}')

    reports = {'processes.txt': _agent_processes_report, 'service.txt': _service_status_report,
               'temp_files.txt': _largest_temp_files_report}
    for file_name, report in reports.items():
        try:
            _write_text(path_join(output_path, file_name), report())
        except Exception as error:
            errors.append(f'{file_name}: {error!r}')

    if errors:
        _write_text(path_join(output_path, 'errors.txt'), '\n'.join(errors))

    return output_path


def leftover_agent_processes():
    """List the agent processes that are not the one the service runs.

    On Windows the service reports that it stopped before its process exits. A process that is still running a while
    after the service started again was left over by a previous stop: it keeps the files of the agent open, so the new
    instance can fail to start.

    Returns:
        list(str): Description of each leftover process. Empty on other platforms.
    """
    if sys.platform != WINDOWS:
        return []

    try:
        service_pid = psutil.win_service_get('WazuhSvc').pid()
    except Exception:
        # Without the service process the new instance cannot be told apart from a leftover one.
        return []

    leftovers = []
    for proc in psutil.process_iter(['pid', 'name', 'create_time']):
        if (proc.info['name'] or '').lower() == 'wazuh-agent.exe' and proc.info['pid'] != service_pid:
            created = datetime.fromtimestamp(proc.info['create_time']).isoformat() if proc.info['create_time'] else '-'
            leftovers.append(f"pid={proc.info['pid']} created={created}")
    return leftovers


def print_log_tail(log_path, lines):
    """Print the last lines of a log, so they reach the CI job log even when the diagnostics are not downloaded."""
    try:
        with open(log_path, encoding='utf-8', errors='replace') as _file:
            tail = _file.readlines()[-lines:]
        print(f'Last {len(tail)} lines of {log_path} ({os.path.getsize(log_path)} bytes):')
        print(''.join(tail))
    except OSError as error:
        print(f'Could not read {log_path}: {error}')


@pytest.fixture()
def stop_logcollector(request):
    """Stop wazuh-logcollector and truncate logs file."""
    control_service('stop', daemon=LOGCOLLECTOR_DAEMON)
    truncate_file(WAZUH_LOG_PATH)


@pytest.fixture()
def wait_for_logcollector_start(request):
    # Wait for logcollector thread to start
    log_monitor = FileMonitor(WAZUH_LOG_PATH)
    log_monitor.start(callback=callbacks.generate_callback(LOGCOLLECTOR_MODULE_START))

    # Checked after the wait, so that a process that was only finishing its exit when the service started again is
    # not reported. The test does not fail for it: the warning shows how often a stop leaves the process behind.
    leftovers = leftover_agent_processes()
    if leftovers:
        warnings.warn(f"{request.node.name}: agent processes left over by a previous stop are still running: "
                      f"{', '.join(leftovers)}")

    if log_monitor.callback_result is None:
        # Collecting the diagnostics must never replace the original failure with another error.
        try:
            diagnostics = f'Agent state saved in {save_logcollector_start_diagnostics(request.node.name)}'
        except Exception as error:
            diagnostics = f'Could not save the agent state: {error!r}'
        print_log_tail(WAZUH_LOG_PATH, DIAGNOSTICS_LOG_TAIL_LINES)
        pytest.fail(f'Error logcollector start event not detected. {diagnostics}')

@pytest.fixture()
def remove_all_localfiles_wazuh_config(request):
    """Configure a custom settting for testing. Restart Wazuh is needed for applying the configuration. """
    # Backup the original configuration
    backup_config = configuration.get_wazuh_conf()

    # Remove localfiles from the configuration
    list_tags = [r"<localfile>[\s\S]*?<\/localfile>"]
    replace_regex_in_file(list_tags, [''] * len(list_tags), WAZUH_CONF_PATH, True)

    yield
    configuration.write_wazuh_conf(backup_config)


@pytest.fixture()
def reset_ofe_status(request: pytest.FixtureRequest, test_metadata: dict):
    """Reset the status file of the logcollector only future events."""

    def get_journal_last_log_timestamp():
        '''
        Get the timestamp of the last log message in the journal.

        Returns:
            int: The timestamp of the last log message in the journal.
        '''
        from subprocess import Popen, PIPE
        from shlex import split

        # Get the last log message in the journal
        command = 'journalctl -o json -n1'
        process = Popen(split(command), stdout=PIPE, stderr=PIPE)
        output, error = process.communicate()

        if error:
            raise Exception(f"Error getting the last log message from the journal: {error.decode()}")

        # Get the timestamp of the last log message
        import json
        log_message = json.loads(output.decode())
        return log_message.get('_SOURCE_REALTIME_TIMESTAMP')

    def get_ofe_journald():
        '''
        Get the status of the logcollector for journald.

        Set the timestamp of the last log message in the journal as the timestamp for the journald.
        if the test_metadata contains the key 'force_timestamp', the value of this key will be used as the timestamp.

        Returns:
            dict: The status of the logcollector for journald.
        '''

        if 'force_timestamp' in test_metadata:
            epoch_timestamp = test_metadata['force_timestamp']
        else:
            epoch_timestamp = get_journal_last_log_timestamp()

        status: dict = { "timestamp": str(epoch_timestamp) }
        return status
        
    # File status for logcollector
    file_status: dict = {}

    # Configure the file status for each logreader
    file_status['journald'] = get_ofe_journald()
    
    # Write the file status
    write_json_file(LOGCOLLECTOR_OFE_PATH, file_status)

@pytest.fixture()
def pre_send_journal_logs(request: pytest.FixtureRequest, test_metadata: dict):
    """Send log messages to the journal before starting the logcollector."""
    from utils import send_log_to_journal

    if 'pre_input_logs' not in test_metadata:
        raise Exception(f"The test_metadata does not contain the key 'pre_input_logs'")
    else:
        for log_message in test_metadata['pre_input_logs']:
            send_log_to_journal(log_message)
