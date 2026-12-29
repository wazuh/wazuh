'''
copyright: Copyright (C) Wazuh Inc.
           Created by Wazuh, Inc. <info@wazuh.com>.
           This program is free software; you can redistribute it and/or modify it under the terms of GPLv2
type: integration
brief: These tests check what the SCA module does when it starts with no enabled policy: it has nothing to scan, and
       when the database still holds results of a policy that was disabled, it sends a DataClean and deletes them.
components:
    - sca
suite: sca
targets:
    - agent
daemons:
    - wazuh-modulesd
os_platform:
    - linux
os_version:
    - Ubuntu Noble
references:
    - https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/index.html
tags:
    - sca
'''
import pytest
from pathlib import Path

from wazuh_testing.constants.paths.configurations import WAZUH_CONF_PATH
from wazuh_testing.modules.modulesd.configuration import MODULESD_DEBUG
from wazuh_testing.modules.modulesd.sca import PREFIX, patterns
from wazuh_testing.utils import configuration
from wazuh_testing.utils.services import control_service

from . import CONFIGURATIONS_FOLDER_PATH, TEST_CASES_FOLDER_PATH
from .sca_log import clear_log, log_contains, wait_for_log

pytestmark = [pytest.mark.agent, pytest.mark.linux, pytest.mark.tier(level=0)]

SCA_NO_POLICIES_NO_DATA = fr'{PREFIX}DEBUG: No policies configured and no data in database\.'
SCA_NOTHING_TO_SCAN = fr'{PREFIX}DEBUG: No enabled policies configured\. SCA module has nothing to scan\.'
SCA_DATA_CLEAN_STARTED = fr'{PREFIX}DEBUG: No policies available but database has data\. Initiating DataClean process\.'
SCA_DATA_CLEAN_SENT = fr'{PREFIX}INFO: DataClean notification sent successfully for SCA index'
SCA_EXITING_AFTER_DATA_CLEAN = fr'{PREFIX}DEBUG: All policies removed - DataClean completed\. SCA module exiting\.'

configurations_path = Path(CONFIGURATIONS_FOLDER_PATH, 'configuration_sca_policy_enabled.yaml')
daemons_handler_configuration = {'all_daemons': True}
local_internal_options = {MODULESD_DEBUG: '2'}


def _load_cases(cases_file):
    parameters, metadata, case_ids = configuration.get_test_cases_data(Path(TEST_CASES_FOLDER_PATH, cases_file))
    return configuration.load_configuration_template(configurations_path, parameters, metadata), metadata, case_ids


no_policy_configurations, no_policy_metadata, no_policy_ids = _load_cases('cases_no_enabled_policies.yaml')
disabled_configurations, disabled_metadata, disabled_ids = _load_cases('cases_policy_disabled_after_scan.yaml')


@pytest.mark.parametrize('test_configuration, test_metadata', zip(no_policy_configurations, no_policy_metadata),
                         ids=no_policy_ids)
def test_no_enabled_policy_and_no_data(test_configuration, test_metadata, isolate_sca_ruleset,
                                       truncate_monitored_files, set_wazuh_configuration,
                                       configure_local_internal_options, clean_sca_db, daemons_handler):
    '''
    description: Check that the SCA module, started with its only policy disabled and no results in its database,
                 reports it has nothing to scan and does not scan.
    test_phases:
        - Leave only a disabled policy in the agent and empty the SCA database.
        - Restart wazuh.
        - Check the module reports there is nothing to scan and never evaluates a check.
    wazuh_min_version: 5.0.0
    tier: 0
    parameters:
        - test_configuration:
            type: dict
            brief: Wazuh configuration data. Needed for set_wazuh_configuration fixture.
        - test_metadata:
            type: dict
            brief: Wazuh configuration metadata.
        - isolate_sca_ruleset:
            type: fixture
            brief: Leave only the test policy in the ruleset folder. Restore the shipped policies after the test.
        - truncate_monitored_files:
            type: fixture
            brief: Truncate all the log files and json alerts files before and after the test execution.
        - set_wazuh_configuration:
            type: fixture
            brief: Set the wazuh configuration according to the configuration data.
        - configure_local_internal_options:
            type: fixture
            brief: Raise the modulesd debug level, so the SCA DEBUG lines the test waits for are logged.
        - clean_sca_db:
            type: fixture
            brief: Remove SCA database files to prevent stale data between tests.
        - daemons_handler:
            type: fixture
            brief: Restart the wazuh daemons.
    assertions:
        - Verify the module logs that no policy is configured and there is no data.
        - Verify the module logs that it has nothing to scan.
        - Verify no policy check is evaluated.
    input_description:
        - The `cases_no_enabled_policies.yaml` file provides the module configuration for this test.
        - The `single_check.yaml` policy file is the only policy, disabled.
    expected_output:
        - r".*sca.*DEBUG: No policies configured and no data in database."
        - r".*sca.*DEBUG: No enabled policies configured. SCA module has nothing to scan."
    '''
    assert wait_for_log(SCA_NO_POLICIES_NO_DATA, timeout=90), 'The module did not report an empty configuration'
    assert wait_for_log(SCA_NOTHING_TO_SCAN, timeout=10), 'The module did not report it has nothing to scan'
    assert not log_contains(patterns.SCA_SCAN_STARTED_CHECK), 'A policy was evaluated with no enabled policy'


@pytest.mark.parametrize('test_configuration, test_metadata', zip(disabled_configurations, disabled_metadata),
                         ids=disabled_ids)
def test_policy_disabled_after_a_scan(test_configuration, test_metadata, isolate_sca_ruleset,
                                      truncate_monitored_files, set_wazuh_configuration,
                                      configure_local_internal_options, clean_sca_db, daemons_handler,
                                      wait_for_agent_gone):
    '''
    description: Check that the SCA module, restarted after its only policy was disabled in the configuration, sends
                 a DataClean for the results it holds, deletes its databases and exits.
    test_phases:
        - Leave only the test policy in the agent, enabled, and empty the SCA database.
        - Restart wazuh and wait for the policy scan to end.
        - Disable the policy in ossec.conf and restart wazuh.
        - Check the module sends a DataClean, deletes its databases and exits.
    wazuh_min_version: 5.0.0
    tier: 0
    parameters:
        - test_configuration:
            type: dict
            brief: Wazuh configuration data. Needed for set_wazuh_configuration fixture.
        - test_metadata:
            type: dict
            brief: Wazuh configuration metadata.
        - isolate_sca_ruleset:
            type: fixture
            brief: Leave only the test policy in the ruleset folder. Restore the shipped policies after the test.
        - truncate_monitored_files:
            type: fixture
            brief: Truncate all the log files and json alerts files before and after the test execution.
        - set_wazuh_configuration:
            type: fixture
            brief: Set the wazuh configuration according to the configuration data.
        - configure_local_internal_options:
            type: fixture
            brief: Raise the modulesd debug level, so the SCA DEBUG lines the test waits for are logged.
        - clean_sca_db:
            type: fixture
            brief: Remove SCA database files to prevent stale data between tests.
        - daemons_handler:
            type: fixture
            brief: Restart the wazuh daemons.
        - wait_for_agent_gone:
            type: fixture
            brief: Wait until the stopped agent process has exited.
    assertions:
        - Verify the policy is scanned while it is enabled.
        - Verify the module starts a DataClean when the policy is disabled and results remain.
        - Verify the DataClean is sent and the module exits without scanning.
    input_description:
        - The `cases_policy_disabled_after_scan.yaml` file provides the module configuration for this test.
        - The `single_check.yaml` policy file is the only policy.
    expected_output:
        - r".*sca.*DEBUG: Policy checks evaluation completed for policy \"(.*?)\""
        - r".*sca.*DEBUG: No policies available but database has data. Initiating DataClean process."
        - r".*sca.*INFO: DataClean notification sent successfully for SCA index"
        - r".*sca.*DEBUG: All policies removed - DataClean completed. SCA module exiting."
    '''
    scanned = wait_for_log(patterns.SCA_SCAN_ENDED_CHECK, timeout=90)
    assert scanned and scanned[0] == test_metadata['policy_id'], 'The enabled policy was not scanned'

    control_service('stop')
    wait_for_agent_gone(timeout=30, raise_on_timeout=True)
    conf = Path(WAZUH_CONF_PATH)
    conf.write_text(conf.read_text().replace('<policy enabled="yes">', '<policy enabled="no">'))
    clear_log()
    control_service('start')

    assert wait_for_log(SCA_DATA_CLEAN_STARTED, timeout=90), 'No DataClean was started for the disabled policy'
    assert wait_for_log(SCA_DATA_CLEAN_SENT, timeout=30), 'The DataClean was not sent'
    assert wait_for_log(SCA_EXITING_AFTER_DATA_CLEAN, timeout=10), 'The module did not exit after the DataClean'
    assert not log_contains(patterns.SCA_SCAN_STARTED_CHECK), 'The disabled policy was scanned'
