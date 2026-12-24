"""
 Copyright (C) Wazuh Inc.
 Created by Wazuh, Inc. <info@wazuh.com>.
 This program is free software; you can redistribute it and/or modify it under the terms of GPLv2
"""

import os
import shutil
import time

import pytest

from pathlib import Path
from wazuh_testing.utils.configuration import get_test_cases_data, load_configuration_template
from wazuh_testing.modules.remoted.configuration import REMOTED_DEBUG
from wazuh_testing.constants.paths.configurations import SHARED_CONFIGURATIONS_PATH
from wazuh_testing.constants.paths.logs import WAZUH_LOG_PATH

from . import CONFIGS_PATH, TEST_CASES_PATH


# Set pytest marks.
pytestmark = [pytest.mark.server, pytest.mark.tier(level=1)]

# Cases metadata and its ids.
cases_path = Path(TEST_CASES_PATH, 'cases_same_second_rewrite.yaml')
config_path = Path(CONFIGS_PATH, 'config_multi_groups.yaml')
test_configuration, test_metadata, cases_ids = get_test_cases_data(cases_path)
test_configuration = load_configuration_template(config_path, test_configuration, test_metadata)

daemons_handler_configuration = {'all_daemons': True}

# Interval in seconds between two scans of the shared files, set on the manager under test.
shared_reload = 10
# The lines remoted logs, at debug level 2, when a scan of the shared files starts and when it ends.
scan_start_log = b'Updating shared files.'
scan_end_log = b'End updating shared files.'

local_internal_options = {REMOTED_DEBUG: '2', 'remoted.shared_reload': str(shared_reload)}

# Variables
group_path = os.path.join(SHARED_CONFIGURATIONS_PATH, 'same_second_group')
agent_conf_path = os.path.join(group_path, 'agent.conf')
merged_mg_path = os.path.join(group_path, 'merged.mg')
agent_conf_template = ('<agent_config><localfile><log_format>syslog</log_format>'
                       '<location>/tmp/same-second-{marker}.log</location></localfile></agent_config>\n')
# Two scans of the shared files, plus a margin.
merged_timeout = 3 * shared_reload


def write_as_group_file(path, content):
    """Write a file readable by the manager, whatever the umask of the test session is."""
    with open(path, 'w') as f:
        f.write(content)
    os.chmod(path, 0o660)
    shutil.chown(path, *group_owner())


def group_owner():
    attributes = os.stat(SHARED_CONFIGURATIONS_PATH)
    return attributes.st_uid, attributes.st_gid


def merged_agent_conf():
    """Return the agent.conf payload stored in the group's merged.mg.

    merged.mg holds each file as a `!<size> <name>` line followed by <size> bytes of content. None is returned
    while merged.mg is missing, is not well formed to its end or does not hold exactly one agent.conf.
    """
    try:
        with open(merged_mg_path, 'rb') as f:
            merged = f.read()
    except FileNotFoundError:
        return None

    payloads = []
    is_first_line = True
    position = 0
    while position < len(merged):
        end_of_line = merged.find(b'\n', position)
        if end_of_line == -1:
            return None
        line = merged[position:end_of_line]
        position = end_of_line + 1
        if is_first_line:
            # The first line names the group
            is_first_line = False
            if line.startswith(b'#'):
                continue
        if not line.startswith(b'!'):
            return None
        size, _, name = line[1:].partition(b' ')
        if not size.isdigit() or not name or position + int(size) > len(merged):
            return None
        if name == b'agent.conf':
            payloads.append(merged[position:position + int(size)])
        position += int(size)

    return payloads[0].decode() if len(payloads) == 1 else None


def wait_for_merged_agent_conf(content):
    """Wait until the agent.conf stored in merged.mg is exactly this content."""
    deadline = time.monotonic() + merged_timeout
    while time.monotonic() < deadline:
        if merged_agent_conf() == content:
            return True
        time.sleep(0.2)
    return False


def scans_in_log():
    """Count, in one reading of the log, the scans of the shared files remoted started and finished."""
    with open(WAZUH_LOG_PATH, 'rb') as f:
        log = f.read()
    return log.count(scan_start_log), log.count(scan_end_log)


def wait_between_two_scans():
    """Wait until one more scan of the shared files has finished and none is running.

    Returns the number of scans started so far, or None when remoted logged no further scan.
    """
    _, already_finished = scans_in_log()
    deadline = time.monotonic() + merged_timeout
    while time.monotonic() < deadline:
        started, finished = scans_in_log()
        if finished > already_finished and started == finished:
            return started
        time.sleep(0.05)
    return None


@pytest.fixture()
def same_second_group():
    """Create the group folder the test rewrites and remove it afterwards.

    The folder must not exist: the test never writes into, or removes, a group it did not create.
    """
    os.mkdir(group_path)
    try:
        os.chmod(group_path, 0o770)
        shutil.chown(group_path, *group_owner())

        yield
    finally:
        shutil.rmtree(group_path)


# Test function.
@pytest.mark.parametrize('test_configuration, test_metadata',  zip(test_configuration, test_metadata), ids=cases_ids)
def test_merged_mg_same_second_rewrite(test_configuration, test_metadata, configure_local_internal_options,
                                       truncate_monitored_files, set_wazuh_configuration, daemons_handler,
                                       same_second_group):
    '''
    description: Check that wazuh-manager-remoted rebuilds a group's merged.mg when a group file is rewritten in
                 the second of the version it already merged. Each case leaves a single difference between the two
                 versions of the file besides its content: the inode, the nanoseconds of the modification time or
                 the size.

    parameters:
        - test_configuration
            type: dict
            brief: Configuration applied to the manager.
        - test_metadata:
            type: dict
            brief: Test case metadata.
        - configure_local_internal_options:
            type: fixture
            brief: Configure the Wazuh local internal options using the values from `local_internal_options`.
        - truncate_monitored_files:
            type: fixture
            brief: Truncate all the log files and json alerts files before and after the test execution.
        - set_wazuh_configuration:
            type: fixture
            brief: Apply changes to the manager configuration.
        - daemons_handler:
            type: fixture
            brief: Starts/Restarts the daemons indicated in `daemons_handler_configuration` before each test,
                   once the test finishes, stops the daemons.
        - same_second_group:
            type: fixture
            brief: Create the group folder the test rewrites and remove it afterwards.
    '''
    # First version: wait until a scan of the shared files has merged it.
    first_content = agent_conf_template.format(marker='1')
    write_as_group_file(agent_conf_path, first_content)
    assert wait_for_merged_agent_conf(first_content), 'The first version of agent.conf did not reach merged.mg'
    first = os.stat(agent_conf_path)

    # Second version, written in the second the scan recorded for the first one. It is written right after a
    # scan finishes, so the next one is a whole remoted.shared_reload away and only sees the file in its final
    # state; the log tells whether one started in between anyway.
    scans_started = wait_between_two_scans()
    assert scans_started is not None, \
        (f'remoted logged no scan of the shared files in {merged_timeout} s: the test reads the lines '
         f'"{scan_start_log.decode()}" and "{scan_end_log.decode()}", written with {REMOTED_DEBUG}=2')
    one_second = 1_000_000_000
    second_content = agent_conf_template.format(marker='2' if test_metadata['same_size'] else '2-longer')
    second_mtime_ns = first.st_mtime_ns
    if not test_metadata['same_nanosecond']:
        seconds, nanoseconds = divmod(first.st_mtime_ns, one_second)
        second_mtime_ns = seconds * one_second + (nanoseconds + one_second // 2) % one_second

    if test_metadata['rewrite'] == 'rename':
        temporary_path = os.path.join(group_path, '.agent.conf.tmp')
        write_as_group_file(temporary_path, second_content)
        os.utime(temporary_path, ns=(second_mtime_ns, second_mtime_ns))
        os.rename(temporary_path, agent_conf_path)
    else:
        write_as_group_file(agent_conf_path, second_content)
        os.utime(agent_conf_path, ns=(second_mtime_ns, second_mtime_ns))

    # A scan that ran while the file was half rewritten would have seen another modification time and would
    # hide the case under test.
    assert scans_in_log()[0] == scans_started, 'A scan of the shared files started during the rewrite'

    second = os.stat(agent_conf_path)
    if second.st_mtime_ns != second_mtime_ns:
        pytest.skip('The filesystem of the shared files does not keep modification times to the nanosecond')

    assert second.st_mtime_ns // one_second == first.st_mtime_ns // one_second
    assert (second.st_ino != first.st_ino) == (test_metadata['rewrite'] == 'rename')
    assert (second.st_size == first.st_size) == test_metadata['same_size']
    assert (second.st_mtime_ns == first.st_mtime_ns) == test_metadata['same_nanosecond']

    assert wait_for_merged_agent_conf(second_content), \
        'merged.mg still holds the first version of agent.conf after two scans of the shared files'
