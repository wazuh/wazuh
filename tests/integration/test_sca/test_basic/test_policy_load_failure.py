'''
copyright: Copyright (C) Wazuh Inc.
           Created by Wazuh, Inc. <info@wazuh.com>.
           This program is free software; you can redistribute it and/or modify it under the terms of GPLv2
type: integration
brief: These tests check that the SCA module keeps its results and keeps scanning when no policy file loads at a scan.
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
    - https://github.com/wazuh/wazuh/issues/42522
tags:
    - sca
'''
import pytest
import sqlite3
from pathlib import Path

from wazuh_testing.constants.paths import WAZUH_PATH
from wazuh_testing.modules.modulesd.configuration import MODULESD_DEBUG
from wazuh_testing.modules.modulesd.sca import PREFIX, patterns
from wazuh_testing.utils import configuration

from . import CONFIGURATIONS_FOLDER_PATH, TEST_CASES_FOLDER_PATH
from .sca_log import clear_log, log_contains, wait_for_log

pytestmark = [pytest.mark.agent, pytest.mark.linux, pytest.mark.tier(level=0)]

SCA_NO_POLICY_LOADED = fr'{PREFIX}WARNING: No SCA policy could be loaded\. Skipping this scan; the current results are kept\.'
# Logged only by the cleanup of removed policies. The first synchronization also sends a DataClean, with its own
# lines, before its full snapshot.
SCA_REMOVAL_DATA_CLEAN = fr'{PREFIX}Initiating DataClean process'
SCA_EXITING = fr'{PREFIX}SCA module exiting'
SCA_DB_PATH = Path(WAZUH_PATH, 'queue', 'sca', 'db', 'sca.db')
BROKEN_POLICY = 'policy:\n  id: "single_check\n checks: [\n'

configurations_path = Path(CONFIGURATIONS_FOLDER_PATH, 'configuration_sca_policy_enabled.yaml')
cases_path = Path(TEST_CASES_FOLDER_PATH, 'cases_policy_load_failure.yaml')
configuration_parameters, configuration_metadata, case_ids = configuration.get_test_cases_data(cases_path)
configurations = configuration.load_configuration_template(configurations_path, configuration_parameters,
                                                           configuration_metadata)
daemons_handler_configuration = {'all_daemons': True}
local_internal_options = {MODULESD_DEBUG: '2'}


def _stored_checks(policy_id: str) -> int:
    with sqlite3.connect(f'file:{SCA_DB_PATH}?mode=ro', uri=True, timeout=10) as db:
        return db.execute('SELECT COUNT(*) FROM sca_check WHERE policy_id = ?', (policy_id,)).fetchone()[0]


@pytest.mark.parametrize('test_configuration, test_metadata', zip(configurations, configuration_metadata),
                         ids=case_ids)
def test_policy_file_broken_between_scans(test_configuration, test_metadata, isolate_sca_ruleset,
                                          truncate_monitored_files, set_wazuh_configuration,
                                          configure_local_internal_options, clean_sca_db, daemons_handler):
    '''
    description: Check that when the only policy file stops loading, the SCA module skips each scan with a warning,
                 keeps the results it holds without a DataClean, and scans again once the file loads.
    test_phases:
        - Leave only the test policy in the agent and empty the SCA database.
        - Restart wazuh and wait for the policy scan to end.
        - Replace the policy file with invalid YAML and wait for two skipped scans.
        - Restore the policy file and wait for the policy to be scanned again.
    wazuh_min_version: 5.0.1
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
        - Verify every scan with the broken file is skipped with a warning.
        - Verify no DataClean is sent, the module does not exit and the stored results are kept.
        - Verify the policy is scanned again once its file loads.
    input_description:
        - The `cases_policy_load_failure.yaml` file provides the module configuration for this test.
        - The `single_check.yaml` policy file is the only policy.
    expected_output:
        - r".*sca.*WARNING: No SCA policy could be loaded. Skipping this scan; the current results are kept."
        - r".*sca.*DEBUG: Policy checks evaluation completed for policy \"(.*?)\""
    '''
    policy_id = test_metadata['policy_id']
    policy_file = isolate_sca_ruleset
    valid_policy = policy_file.read_text()

    scanned = wait_for_log(patterns.SCA_SCAN_ENDED_CHECK, timeout=90)
    assert scanned and scanned[0] == policy_id, 'The policy was not scanned'
    stored_checks = _stored_checks(policy_id)
    assert stored_checks > 0, 'The scan stored no check results'

    clear_log()
    policy_file.write_text(BROKEN_POLICY)
    assert wait_for_log(SCA_NO_POLICY_LOADED, timeout=60, accumulations=2), 'The scans were not skipped'
    assert not log_contains(SCA_REMOVAL_DATA_CLEAN), 'The results were cleaned while the policy file did not load'
    assert not log_contains(SCA_EXITING), 'The module exited while the policy file did not load'
    assert _stored_checks(policy_id) == stored_checks, 'The stored results changed while the policy did not load'

    clear_log()
    policy_file.write_text(valid_policy)
    rescanned = wait_for_log(patterns.SCA_SCAN_ENDED_CHECK, timeout=60)
    assert rescanned and rescanned[0] == policy_id, 'The policy was not scanned after its file was restored'
