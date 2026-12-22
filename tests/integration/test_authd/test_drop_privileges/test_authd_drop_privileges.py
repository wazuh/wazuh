'''
copyright: Copyright (C) Wazuh Inc.

           Created by Wazuh, Inc. <info@wazuh.com>.

           This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

type: integration

brief: These tests will check that the 'wazuh-manager-authd' daemon drops root privileges and runs
       as the 'wazuh-manager' user by default, instead of running as 'root' for its entire lifetime
       as it did before TLS 1.3 enforcement was added.

components:
    - authd

suite: drop_privileges

targets:
    - manager

daemons:
    - wazuh-manager-authd
    - wazuh-manager-db
    - wazuh-manager-modulesd

os_platform:
    - linux

os_version:
    - Arch Linux
    - Amazon Linux 2
    - Amazon Linux 1
    - CentOS 8
    - CentOS 7
    - Debian Buster
    - Red Hat 8
    - Ubuntu Focal
    - Ubuntu Bionic

references:
    - https://documentation.wazuh.com/current/user-manual/reference/daemons/wazuh-manager-authd.html

tags:
    - enrollment
'''
import os
import pwd

import pytest

from wazuh_testing.constants.daemons import AUTHD_DAEMON
from wazuh_testing.constants.paths.logs import WAZUH_LOG_PATH
from wazuh_testing.modules.authd import PREFIX
from wazuh_testing.tools.monitors import file_monitor
from wazuh_testing.utils.callbacks import generate_callback
from wazuh_testing.utils.services import search_process_by_command

# Marks
pytestmark = [pytest.mark.server, pytest.mark.tier(level=0)]

# Variables
EXPECTED_DEFAULT_USER = 'wazuh-manager'
AUTHD_STARTUP_TIMEOUT = 30

daemons_handler_configuration = {'daemons': [AUTHD_DAEMON], 'ignore_errors': True}


# Tests
def test_authd_drops_privileges_by_default(truncate_monitored_files, daemons_handler):
    '''
    description:
        Checks that 'wazuh-manager-authd', started with its default flags (no '-u'/'-g' override),
        drops root privileges shortly after startup and ends up running as the 'wazuh-manager' user.

    wazuh_min_version:
        5.0.0

    tier: 0

    test_phases:
        - setup:
            - Truncate the log files.
            - Start 'wazuh-manager-authd' with its default configuration and flags.
        - test:
            - Wait until authd logs its startup message, written right after it drops privileges.
            - Search the 'wazuh-manager-authd' process and verify it is present.
            - Get the current owning user of the process via '/proc/<pid>'.
            - Check that the user is 'wazuh-manager', not 'root'.
        - teardown:
            - Stop 'wazuh-manager-authd'.
            - Truncate the log files.

    parameters:
        - truncate_monitored_files:
            type: fixture
            brief: Truncate all the log files and json alerts files before and after the test execution.
        - daemons_handler:
            type: fixture
            brief: Handler of Wazuh daemons.

    assertions:
        - Verify that the running 'wazuh-manager-authd' process is owned by the 'wazuh-manager' user,
          not 'root'.

    input_description:
        No external test cases are used. This test only exercises the default (no CLI override)
        startup path, since the standard daemon-lifecycle fixtures used across this suite start
        daemons through 'wazuh-manager-control', which does not support passing custom '-u'/'-g'
        arguments to a specific daemon.

    expected_output:
        - 'Started (pid: <pid>).' (authd startup marker, logged whether or not port 1515 is enabled)

    tags:
        - enrollment
    '''
    # Port 1515 may be closed by default, so this waits for the startup line instead of the 1515 one.
    log_monitor = file_monitor.FileMonitor(WAZUH_LOG_PATH)
    log_monitor.start(timeout=AUTHD_STARTUP_TIMEOUT, encoding='utf-8',
                      callback=generate_callback(rf'{PREFIX}Started \(pid: \d+\)'))
    assert log_monitor.callback_result, 'authd did not log its startup message'

    authd_process = search_process_by_command(AUTHD_DAEMON)
    assert authd_process is not None, f"The process '{AUTHD_DAEMON}' could not be found"

    process_stat_file = os.stat(f"/proc/{authd_process.pid}")
    uid = process_stat_file.st_uid
    username = pwd.getpwuid(uid)[0]

    assert username == EXPECTED_DEFAULT_USER, (
        f"Expected '{AUTHD_DAEMON}' to have dropped privileges to '{EXPECTED_DEFAULT_USER}', "
        f"but it is running as '{username}'"
    )
