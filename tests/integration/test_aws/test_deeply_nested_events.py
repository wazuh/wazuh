# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

"""
This module contains the cases for CloudWatch events nested too deeply to parse or check.
"""

import pytest

# qa-integration-framework imports
from wazuh_testing import session_parameters
from wazuh_testing.constants.paths.aws import AWS_SERVICES_DB_PATH
from wazuh_testing.modules.aws.utils import path_exist
from wazuh_testing.utils.db_queries.aws_db import get_multiple_service_db_row

# Local module imports
from . import event_monitor
from .configurator import configurator
from .utils import ERROR_MESSAGE, TIMEOUT, local_internal_options

pytestmark = [pytest.mark.server]

# Set module name
configurator.module = "deeply_nested_events_test_module"


def check_all_events_sent(metadata: dict, parameters: list) -> None:
    """Check the module sent every event of the stream, saved the stream and did not end with an error."""
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_start
    )
    assert log_monitor.callback_result is not None, ERROR_MESSAGE['failed_start']

    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_called(parameters)
    )
    assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_parameters']

    log_monitor.start(
        timeout=TIMEOUT[20],
        callback=event_monitor.callback_detect_service_event_processed(metadata['expected_results'],
                                                                       metadata['service_type'])
    )
    assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_event_number']

    log_monitor.start(
        timeout=TIMEOUT[10],
        callback=event_monitor.make_aws_callback(pattern=r'.*Returned exit code \d+')
    )
    assert log_monitor.callback_result is None, ERROR_MESSAGE['error_found']

    assert path_exist(path=AWS_SERVICES_DB_PATH)
    assert [row.aws_log_stream for row in get_multiple_service_db_row(table_name='cloudwatch_logs')] == \
           [metadata['log_stream_name']]


# ---------------------------------------- TEST_CLOUDWATCH_DEEPLY_NESTED_EVENTS ----------------------------------------
# Configure T1 test
configurator.configure_test(configuration_file='configuration_cloudwatch_deeply_nested_events.yaml',
                            cases_file='cases_cloudwatch_deeply_nested_events.yaml')


@pytest.mark.tier(level=0)
@pytest.mark.parametrize('test_configuration, metadata',
                         zip(configurator.test_configuration_template, configurator.metadata),
                         ids=configurator.cases_ids)
def test_cloudwatch_deeply_nested_events(
        test_configuration, metadata, create_test_log_group, create_test_log_stream, upload_deeply_nested_log_event,
        load_wazuh_basic_configuration, set_wazuh_configuration, clean_aws_services_db,
        configure_local_internal_options_function, truncate_monitored_files, restart_wazuh_function, file_monitoring,
):
    """
    description: Check that a CloudWatch event nested too deeply to parse as JSON is sent as text with the events
                 around it, and that the run saves the log stream instead of ending with an error.
    test_phases:
        - setup:
            - Create a log stream with a plain JSON event, a deeply nested event and another plain JSON event.
            - Load Wazuh light configuration.
            - Apply ossec.conf configuration changes according to the configuration template and use case.
            - Apply custom settings in local_internal_options.conf.
            - Truncate wazuh logs.
            - Restart wazuh-manager service to apply configuration changes.
        - test:
            - Check in the ossec.log that a line has appeared calling the module with correct parameters.
            - Check the three events were sent to analysisd.
            - Check the module did not return an exit code.
            - Check the log stream was saved in the database.
        - teardown:
            - Truncate wazuh logs.
            - Restore initial configuration, both ossec.conf and local_internal_options.conf.
            - Delete the log group.
    wazuh_min_version: 4.14.13
    parameters:
        - test_configuration:
            type: dict
            brief: Get configurations from the module.
        - metadata:
            type: dict
            brief: Get metadata from the module.
        - create_test_log_group:
            type: fixture
            brief: Create a log group.
        - create_test_log_stream:
            type: fixture
            brief: Create a log stream.
        - upload_deeply_nested_log_event:
            type: fixture
            brief: Upload a deeply nested event between two plain JSON events.
        - load_wazuh_basic_configuration:
            type: fixture
            brief: Load basic wazuh configuration.
        - set_wazuh_configuration:
            type: fixture
            brief: Apply changes to the ossec.conf configuration.
        - clean_aws_services_db:
            type: fixture
            brief: Delete the DB file before and after the test execution.
        - configure_local_internal_options_function:
            type: fixture
            brief: Apply changes to the local_internal_options.conf configuration.
        - truncate_monitored_files:
            type: fixture
            brief: Truncate wazuh logs.
        - restart_wazuh_function:
            type: fixture
            brief: Restart the wazuh service.
        - file_monitoring:
            type: fixture
            brief: Handle the monitoring of a specified file.
    assertions:
        - Check in the log that the module was called with correct parameters.
        - Check the expected number of events were sent to analysisd.
        - Check the module did not return an exit code.
        - Check the database was created with the log stream.
    input_description:
        - The `configuration_cloudwatch_deeply_nested_events` file provides the module configuration for this test.
        - The `cases_cloudwatch_deeply_nested_events` file provides the test cases.
    """
    parameters = [
        'wodles/aws/aws-s3',
        '--service', metadata['service_type'],
        '--only_logs_after', metadata['only_logs_after'],
        '--regions', metadata['regions'],
        '--aws_log_groups', metadata['log_group_name'],
        '--debug', '2'
    ]

    check_all_events_sent(metadata, parameters)


# ------------------------------- TEST_CLOUDWATCH_DEEPLY_NESTED_EVENTS_DISCARD_REGEX -------------------------------
# Configure T2 test
configurator.configure_test(configuration_file='configuration_cloudwatch_deeply_nested_events_discard_regex.yaml',
                            cases_file='cases_cloudwatch_deeply_nested_events_discard_regex.yaml')


@pytest.mark.tier(level=0)
@pytest.mark.parametrize('test_configuration, metadata',
                         zip(configurator.test_configuration_template, configurator.metadata),
                         ids=configurator.cases_ids)
def test_cloudwatch_deeply_nested_events_discard_regex(
        test_configuration, metadata, create_test_log_group, create_test_log_stream, upload_deeply_nested_log_event,
        load_wazuh_basic_configuration, set_wazuh_configuration, clean_aws_services_db,
        configure_local_internal_options_function, truncate_monitored_files, restart_wazuh_function, file_monitoring,
):
    """
    description: Check that, with a discard regex, a CloudWatch event nested too deeply to parse as JSON or to check
                 the discard field is sent with the events around it, and that the run saves the log stream instead of
                 ending with an error.
    test_phases:
        - setup:
            - Create a log stream with a plain JSON event, a deeply nested event and another plain JSON event.
            - Load Wazuh light configuration.
            - Apply ossec.conf configuration changes according to the configuration template and use case.
            - Apply custom settings in local_internal_options.conf.
            - Truncate wazuh logs.
            - Restart wazuh-manager service to apply configuration changes.
        - test:
            - Check in the ossec.log that a line has appeared calling the module with correct parameters.
            - Check the three events were sent to analysisd.
            - Check the module did not return an exit code.
            - Check the log stream was saved in the database.
        - teardown:
            - Truncate wazuh logs.
            - Restore initial configuration, both ossec.conf and local_internal_options.conf.
            - Delete the log group.
    wazuh_min_version: 4.14.13
    parameters:
        - test_configuration:
            type: dict
            brief: Get configurations from the module.
        - metadata:
            type: dict
            brief: Get metadata from the module.
        - create_test_log_group:
            type: fixture
            brief: Create a log group.
        - create_test_log_stream:
            type: fixture
            brief: Create a log stream.
        - upload_deeply_nested_log_event:
            type: fixture
            brief: Upload a deeply nested event between two plain JSON events.
        - load_wazuh_basic_configuration:
            type: fixture
            brief: Load basic wazuh configuration.
        - set_wazuh_configuration:
            type: fixture
            brief: Apply changes to the ossec.conf configuration.
        - clean_aws_services_db:
            type: fixture
            brief: Delete the DB file before and after the test execution.
        - configure_local_internal_options_function:
            type: fixture
            brief: Apply changes to the local_internal_options.conf configuration.
        - truncate_monitored_files:
            type: fixture
            brief: Truncate wazuh logs.
        - restart_wazuh_function:
            type: fixture
            brief: Restart the wazuh service.
        - file_monitoring:
            type: fixture
            brief: Handle the monitoring of a specified file.
    assertions:
        - Check in the log that the module was called with correct parameters.
        - Check the expected number of events were sent to analysisd.
        - Check the module did not return an exit code.
        - Check the database was created with the log stream.
    input_description:
        - The `configuration_cloudwatch_deeply_nested_events_discard_regex` file provides the module configuration.
        - The `cases_cloudwatch_deeply_nested_events_discard_regex` file provides the test cases.
    """
    parameters = [
        'wodles/aws/aws-s3',
        '--service', metadata['service_type'],
        '--only_logs_after', metadata['only_logs_after'],
        '--regions', metadata['regions'],
        '--aws_log_groups', metadata['log_group_name'],
        '--discard-field', metadata['discard_field'],
        '--discard-regex', metadata['discard_regex'],
        '--debug', '2'
    ]

    check_all_events_sent(metadata, parameters)
