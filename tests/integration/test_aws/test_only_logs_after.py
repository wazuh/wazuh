# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

"""
This module will contain all cases for the only logs after test suite
"""

import re

import pytest
from datetime import datetime, timedelta
# qa-integration-framework imports
from wazuh_testing import session_parameters
from wazuh_testing.constants.paths.aws import S3_CLOUDTRAIL_DB_PATH, AWS_SERVICES_DB_PATH
from wazuh_testing.constants.aws import ONLY_LOGS_AFTER_PARAM, VPC_FLOW_TYPE, US_EAST_1_REGION
from wazuh_testing.utils.db_queries.aws_db import get_multiple_s3_db_row, get_service_db_row, get_s3_db_row
from wazuh_testing.modules.aws.utils import (call_aws_module, upload_log_events, create_log_stream, path_exist,
                                             get_last_file_key, analyze_command_output,
                                             generate_file, upload_bucket_file)
from wazuh_testing.modules.aws.patterns import (NO_LOG_PROCESSED, NO_BUCKET_LOG_PROCESSED, MARKER, NO_NEW_EVENTS,
                                                EVENT_SENT)

# Local module imports
from . import event_monitor
from .configurator import configurator
from .utils import FETCHING_LOGS_FINISHED, ERROR_MESSAGE, TIMEOUT, local_internal_options

pytestmark = [pytest.mark.server]

# Bucket types whose marker the module cuts to the year folder of the last processed key, instead of rewinding it to
# the day before
YEAR_MARKER_BUCKET_TYPES = {'config'}

# Set test configurator for the module
configurator.module = 'only_logs_after_test_module'

# --------------------------------------------- TEST_BUCKET_WITHOUT_ONLY_LOGS_AFTER ------------------------------------
# Configure T1 test
configurator.configure_test(configuration_file='bucket_configuration_without_only_logs_after.yaml',
                            cases_file='cases_bucket_without_only_logs_after.yaml')


@pytest.mark.tier(level=0)
@pytest.mark.parametrize('test_configuration, metadata',
                         zip(configurator.test_configuration_template, configurator.metadata),
                         ids=configurator.cases_ids)
def test_bucket_without_only_logs_after(
        test_configuration, metadata, mark_cases_as_skipped, create_test_bucket, manage_bucket_files,
        load_wazuh_basic_configuration, set_wazuh_configuration, clean_s3_cloudtrail_db,
        configure_local_internal_options_function, truncate_monitored_files, restart_wazuh_function,
        file_monitoring
):
    """
    description: Only the log uploaded during execution is processed.
    test_phases:
        - setup:
            - Load Wazuh light configuration.
            - Apply ossec.conf configuration changes according to the configuration template and use case.
            - Apply custom settings in local_internal_options.conf.
            - Truncate wazuh logs.
            - Restart wazuh-manager service to apply configuration changes.
        - test:
            - Check in the ossec.log that a line has appeared calling the module with correct parameters.
            - Check the expected number of events were sent to analysisd. Only the logs whose timestamp is greater than
              the date specified in the configuration should be processed.
            - Check the database was created and updated accordingly.
        - teardown:
            - Truncate wazuh logs.
            - Restore initial configuration, both ossec.conf and local_internal_options.conf.
            - Delete the uploaded file.
    wazuh_min_version: 4.6.0
    parameters:
        - test_configuration:
            type: dict
            brief: Get configurations from the module.
        - metadata:
            type: dict
            brief: Get metadata from the module.
        - create_test_bucket:
            type: fixture
            brief: Create temporal bucket.
        - manage_bucket_files:
            type: fixture
            brief: S3 buckets manager.
        - load_wazuh_basic_configuration:
            type: fixture
            brief: Load basic wazuh configuration.
        - set_wazuh_configuration:
            type: fixture
            brief: Apply changes to the ossec.conf configuration.
        - clean_s3_cloudtrail_db:
            type: fixture
            brief: Delete the DB file before and after the test execution.
        - configure_local_internal_options_function:
            type: fixture
            brief: Apply changes to the local_internal_options.conf configuration.
        - truncate_monitored_files:
            type: fixture
            brief: Truncate wazuh logs.
        - restart_wazuh_daemon_function:
            type: fixture
            brief: Restart the wazuh service.
        - file_monitoring:
            type: fixture
            brief: Handle the monitoring of a specified file.
    assertions:
        - Check in the log that the module was called with correct parameters.
        - Check in the bucket that the uploaded log was removed.
    input_description:
        - The `configuration_defaults` file provides the module configuration for this test.
        - The `cases_defaults` file provides the test cases.
    """
    bucket_name = metadata['bucket_name']
    bucket_type = metadata['bucket_type']
    expected_results = metadata['expected_results']
    table_name = metadata.get('table_name', bucket_type)
    path = metadata.get('path')

    parameters = [
        'wodles/aws/aws-s3',
        '--bucket', bucket_name,
        '--type', bucket_type,
        '--debug', '2'
    ]

    if path is not None:
        parameters.insert(3, path)
        parameters.insert(3, '--trail_prefix')

    # Check AWS module started
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_start
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['failed_start']

    # Check command was called correctly
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_called(parameters)
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_parameters']

    log_monitor.start(
        timeout=TIMEOUT[20],
        callback=event_monitor.callback_detect_event_processed,
        accumulations=expected_results
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_event_number']

    assert path_exist(path=S3_CLOUDTRAIL_DB_PATH)

    data = get_s3_db_row(table_name=table_name)

    assert bucket_name in data.bucket_path
    assert metadata['uploaded_file'] == data.log_key

    # Detect any ERROR message
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.make_aws_callback(pattern=FETCHING_LOGS_FINISHED)
    )
    log_monitor.start(
        timeout=0,
        callback=event_monitor.callback_detect_all_aws_err
    )

    assert log_monitor.callback_result is None, ERROR_MESSAGE['error_found']


# -------------------------------------------- TEST_SERVICE_WITHOUT_ONLY_LOGS_AFTER ------------------------------------
# Configure T2 test
configurator.configure_test(configuration_file='service_configuration_without_only_logs_after.yaml',
                            cases_file='cases_service_without_only_logs_after.yaml')


@pytest.mark.tier(level=0)
@pytest.mark.parametrize('test_configuration, metadata',
                         zip(configurator.test_configuration_template, configurator.metadata),
                         ids=configurator.cases_ids)
def test_service_without_only_logs_after(
        test_configuration, metadata, create_test_log_group, create_test_log_stream, manage_log_group_events,
        load_wazuh_basic_configuration, set_wazuh_configuration, clean_aws_services_db,
        configure_local_internal_options_function, truncate_monitored_files, restart_wazuh_function, file_monitoring
):
    """
    description: Only the event created during execution is processed.
    test_phases:
        - setup:
            - Load Wazuh light configuration.
            - Apply ossec.conf configuration changes according to the configuration template and use case.
            - Apply custom settings in local_internal_options.conf.
            - Truncate wazuh logs.
            - Restart wazuh-manager service to apply configuration changes.
        - test:
            - Check in the ossec.log that a line has appeared calling the module with correct parameters.
            - Check the expected number of events were sent to analysisd. Only the logs whose timestamp is greater than
              the date specified in the configuration should be processed.
            - Check the database was created and updated accordingly.
        - teardown:
            - Truncate wazuh logs.
            - Restore initial configuration, both ossec.conf and local_internal_options.conf.
            - Delete the uploaded file.
    wazuh_min_version: 4.6.0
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
            brief: Create a log stream with events for the day of execution.
        - manage_log_group_events:
            type: fixture
            brief: Manage events for the created log stream and log group.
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
        - restart_wazuh_daemon_function:
            type: fixture
            brief: Restart the wazuh service.
        - file_monitoring:
            type: fixture
            brief: Handle the monitoring of a specified file.
    assertions:
        - Check in the log that the module was called with correct parameters.
        - Check in the bucket that the uploaded log was removed.
    input_description:
        - The `configuration_defaults` file provides the module configuration for this test.
        - The `cases_defaults` file provides the test cases.
    """
    service_type = metadata['service_type']
    log_group_name = metadata['log_group_name']
    expected_results = metadata['expected_results']

    parameters = [
        'wodles/aws/aws-s3',
        '--service', service_type,
        '--regions', US_EAST_1_REGION,
        '--aws_log_groups', log_group_name,
        '--debug', '2'
    ]

    # Check AWS module started
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_start
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['failed_start']

    # Check command was called correctly
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_called(parameters)
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_parameters']

    assert path_exist(path=AWS_SERVICES_DB_PATH)

    data = get_service_db_row(table_name="cloudwatch_logs")

    assert log_group_name == data.aws_log_group

    assert metadata['log_stream_name'] == data.aws_log_stream

    # Detect any ERROR message
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.make_aws_callback(pattern=FETCHING_LOGS_FINISHED)
    )
    log_monitor.start(
        timeout=0,
        callback=event_monitor.callback_detect_all_aws_err
    )

    assert log_monitor.callback_result is None, ERROR_MESSAGE['error_found']


# --------------------------------------------- TEST_BUCKET_WITH_ONLY_LOGS_AFTER ---------------------------------------
# Configure T3 test
configurator.configure_test(configuration_file='bucket_configuration_with_only_logs_after.yaml',
                            cases_file='cases_bucket_with_only_logs_after.yaml')


@pytest.mark.tier(level=0)
@pytest.mark.parametrize('test_configuration, metadata',
                         zip(configurator.test_configuration_template, configurator.metadata),
                         ids=configurator.cases_ids)
def test_bucket_with_only_logs_after(
        test_configuration, metadata, mark_cases_as_skipped, create_test_bucket, manage_bucket_files,
        load_wazuh_basic_configuration, set_wazuh_configuration, clean_s3_cloudtrail_db,
        configure_local_internal_options_function, truncate_monitored_files, restart_wazuh_function, file_monitoring
):
    """
    description: All logs with a timestamp greater than the only_logs_after value are processed.
    test_phases:
        - setup:
            - Load Wazuh light configuration.
            - Apply ossec.conf configuration changes according to the configuration template and use case.
            - Apply custom settings in local_internal_options.conf.
            - Truncate wazuh logs.
            - Restart wazuh-manager service to apply configuration changes.
        - test:
            - Check in the ossec.log that a line has appeared calling the module with correct parameters.
            - Check the expected number of events were sent to analysisd. Only the logs whose timestamp is greater than
              the date specified in the configuration should be processed.
            - Check the database was created and updated accordingly
        - teardown:
            - Truncate wazuh logs.
            - Restore initial configuration, both ossec.conf and local_internal_options.conf.
            - Delete the uploaded file.
    wazuh_min_version: 4.6.0
    parameters:
        - test_configuration:
            type: dict
            brief: Get configurations from the module.
        - metadata:
            type: dict
            brief: Get metadata from the module.
        - create_test_bucket:
            type: fixture
            brief: Create temporal bucket.
        - manage_bucket_files:
            type: fixture
            brief: S3 buckets manager.
        - load_wazuh_basic_configuration:
            type: fixture
            brief: Load basic wazuh configuration.
        - set_wazuh_configuration:
            type: fixture
            brief: Apply changes to the ossec.conf configuration.
        - clean_s3_cloudtrail_db:
            type: fixture
            brief: Delete the DB file before and after the test execution.
        - configure_local_internal_options_function:
            type: fixture
            brief: Apply changes to the local_internal_options.conf configuration.
        - truncate_monitored_files:
            type: fixture
            brief: Truncate wazuh logs.
        - restart_wazuh_daemon_function:
            type: fixture
            brief: Restart the wazuh service.
        - file_monitoring:
            type: fixture
            brief: Handle the monitoring of a specified file.
    assertions:
        - Check in the log that the module was called with correct parameters.
        - Check in the bucket that the uploaded log was removed.
    input_description:
        - The `configuration_defaults` file provides the module configuration for this test.
        - The `cases_defaults` file provides the test cases.
    """
    bucket_name = metadata['bucket_name']
    bucket_type = metadata['bucket_type']
    only_logs_after = metadata['only_logs_after']
    expected_results = metadata['expected_results']
    table_name = metadata.get('table_name', bucket_type)
    path = metadata.get('path')

    parameters = [
        'wodles/aws/aws-s3',
        '--bucket', bucket_name,
        '--only_logs_after', only_logs_after,
        '--type', bucket_type,
        '--debug', '2'
    ]

    if path is not None:
        parameters.insert(3, path)
        parameters.insert(3, '--trail_prefix')

    # Check AWS module started
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_start
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['failed_start']

    # Check command was called correctly
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_called(parameters)
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_parameters']

    log_monitor.start(
        timeout=TIMEOUT[20],
        callback=event_monitor.callback_detect_event_processed,
        accumulations=expected_results
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_event_number']

    assert path_exist(path=S3_CLOUDTRAIL_DB_PATH)

    for row in get_multiple_s3_db_row(table_name=table_name):
        assert bucket_name in row.bucket_path
        assert (
            datetime.strptime(only_logs_after, '%Y-%b-%d') == datetime.strptime(str(row.created_date), '%Y%m%d')
        )

    # Detect any ERROR message
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.make_aws_callback(pattern=FETCHING_LOGS_FINISHED)
    )
    log_monitor.start(
        timeout=0,
        callback=event_monitor.callback_detect_all_aws_err
    )

    assert log_monitor.callback_result is None, ERROR_MESSAGE['error_found']


# --------------------------------------------TEST_CLOUDWATCH_WITH_ONLY_LOGS_AFTER -------------------------------------
# Configure T4 test
configurator.configure_test(configuration_file='cloudwatch_configuration_with_only_logs_after.yaml',
                            cases_file='cases_cloudwatch_with_only_logs_after.yaml')


@pytest.mark.tier(level=0)
@pytest.mark.parametrize('test_configuration, metadata',
                         zip(configurator.test_configuration_template, configurator.metadata),
                         ids=configurator.cases_ids)
def test_cloudwatch_with_only_logs_after(
        test_configuration, metadata, create_test_log_group, create_test_log_stream, manage_log_group_events,
        load_wazuh_basic_configuration, set_wazuh_configuration, clean_aws_services_db,
        configure_local_internal_options_function, truncate_monitored_files, restart_wazuh_function, file_monitoring
):
    """
    description: All events with a timestamp greater than the only_logs_after value are processed.
    test_phases:
        - setup:
            - Load Wazuh light configuration.
            - Apply ossec.conf configuration changes according to the configuration template and use case.
            - Apply custom settings in local_internal_options.conf.
            - Truncate wazuh logs.
            - Restart wazuh-manager service to apply configuration changes.
        - test:
            - Check in the ossec.log that a line has appeared calling the module with correct parameters.
            - Check the expected number of events were sent to analysisd. Only the logs whose timestamp is greater than
              the date specified in the configuration should be processed.
            - Check the database was created and updated accordingly.
        - teardown:
            - Truncate wazuh logs.
            - Restore initial configuration, both ossec.conf and local_internal_options.conf.
            - Delete the uploaded file.
    wazuh_min_version: 4.6.0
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
            brief: Create a log stream with events for the day of execution.
        - manage_log_group_events:
            type: fixture
            brief: Manage events for the created log stream and log group.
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
        - restart_wazuh_daemon_function:
            type: fixture
            brief: Restart the wazuh service.
        - file_monitoring:
            type: fixture
            brief: Handle the monitoring of a specified file.
    assertions:
        - Check in the log that the module was called with correct parameters.
        - Check in the bucket that the uploaded log was removed.
    input_description:
        - The `configuration_defaults` file provides the module configuration for this test.
        - The `cases_defaults` file provides the test cases.
    """
    table_name_map = {
        'inspector': 'aws_services',
        'cloudwatchlogs': 'cloudwatch_logs'
    }

    service_type = metadata['service_type']
    log_group_name = metadata.get('log_group_name')
    only_logs_after = metadata['only_logs_after']
    expected_results = metadata['expected_results']

    parameters = [
        'wodles/aws/aws-s3',
        '--service', service_type,
        '--only_logs_after', only_logs_after,
        '--regions', US_EAST_1_REGION,
        '--aws_log_groups', log_group_name,
        '--debug', '2'
    ]

    # Check AWS module started
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_start
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['failed_start']

    # Check command was called correctly
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_called(parameters)
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_parameters']

    log_monitor.start(
        timeout=TIMEOUT[10],
        callback=event_monitor.callback_detect_service_event_processed(expected_results, service_type),
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_event_number']

    assert path_exist(path=AWS_SERVICES_DB_PATH)

    data = get_service_db_row(table_name=table_name_map[service_type])

    assert log_group_name == data.aws_log_group
    assert metadata['log_stream_name'] == data.aws_log_stream

    # Detect any ERROR message
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.make_aws_callback(pattern=FETCHING_LOGS_FINISHED)
    )
    log_monitor.start(
        timeout=0,
        callback=event_monitor.callback_detect_all_aws_err
    )

    assert log_monitor.callback_result is None, ERROR_MESSAGE['error_found']


# ------------------------------------------ TEST_INSPECTOR_WITH_ONLY_LOGS_AFTER ---------------------------------------
# Configure T5 test
configurator.configure_test(configuration_file='inspector_configuration_with_only_logs_after.yaml',
                            cases_file='cases_inspector_with_only_logs_after.yaml')


@pytest.mark.tier(level=0)
@pytest.mark.parametrize('test_configuration, metadata',
                         zip(configurator.test_configuration_template, configurator.metadata),
                         ids=configurator.cases_ids)
def test_inspector_with_only_logs_after(
        test_configuration, metadata,
        load_wazuh_basic_configuration, set_wazuh_configuration, clean_aws_services_db,
        configure_local_internal_options_function, truncate_monitored_files, restart_wazuh_function, file_monitoring
):
    """
    description: All events with a timestamp greater than the only_logs_after value are processed.
    test_phases:
        - setup:
            - Load Wazuh light configuration.
            - Apply ossec.conf configuration changes according to the configuration template and use case.
            - Apply custom settings in local_internal_options.conf.
            - Truncate wazuh logs.
            - Restart wazuh-manager service to apply configuration changes.
        - test:
            - Check in the ossec.log that a line has appeared calling the module with correct parameters.
            - Check the expected number of events were sent to analysisd. Only the logs whose timestamp is greater than
              the date specified in the configuration should be processed.
            - Check the database was created and updated accordingly.
        - teardown:
            - Truncate wazuh logs.
            - Restore initial configuration, both ossec.conf and local_internal_options.conf.
            - Delete the uploaded file.
    wazuh_min_version: 4.6.0
    parameters:
        - test_configuration:
            type: dict
            brief: Get configurations from the module.
        - metadata:
            type: dict
            brief: Get metadata from the module.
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
        - restart_wazuh_daemon_function:
            type: fixture
            brief: Restart the wazuh service.
        - file_monitoring:
            type: fixture
            brief: Handle the monitoring of a specified file.
    assertions:
        - Check in the log that the module was called with correct parameters.
        - Check in the bucket that the uploaded log was removed.
    input_description:
        - The `configuration_defaults` file provides the module configuration for this test.
        - The `cases_defaults` file provides the test cases.
    """
    table_name_map = {
        'inspector': 'aws_services',
        'cloudwatchlogs': 'cloudwatch_logs'
    }

    service_type = metadata['service_type']
    only_logs_after = metadata['only_logs_after']
    aws_profile = metadata['aws_profile']

    # Get expected results (for inspector, this is minimum total)
    expected_results_min = metadata.get('expected_results_min')
    expected_results = metadata.get('expected_results')  # Fallback for non-inspector services


    parameters = [
        'wodles/aws/aws-s3',
        '--service', service_type,
        '--aws_profile', aws_profile,
        '--only_logs_after', only_logs_after,
        '--regions', 'us-east-2',
        '--debug', '2'
    ]

    # Check AWS module started
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_start
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['failed_start']

    # Check command was called correctly
    log_monitor.start(
        timeout=session_parameters.default_timeout,
        callback=event_monitor.callback_detect_aws_module_called(parameters)
    )

    assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_parameters']

    # For inspector, validate InspectorV2 API executed successfully
    if service_type == 'inspector' and expected_results_min is not None:
        # Validate InspectorV2 API executed (can return 0+ events or report no updates)
        log_monitor.start(
            timeout=TIMEOUT[10],
            callback=event_monitor.make_aws_callback(r'.*\[InspectorV2\] .*(?:\d+ events collected and processed|No findings with recent updates)'),
        )
        assert log_monitor.callback_result is not None, 'InspectorV2 API did not execute - check logs'

        # Validate total events meets minimum threshold
        log_monitor.start(
            timeout=TIMEOUT[10],
            callback=event_monitor.make_aws_callback(r'.*Total: (\d+) events'),
        )
        assert log_monitor.callback_result is not None, f'Did not find total events count in logs'
        total_events = int(log_monitor.callback_result.group(1))
        assert total_events >= expected_results_min, f'Total events ({total_events}) less than minimum expected ({expected_results_min})'
    else:
        # For other services, use original validation
        log_monitor.start(
            timeout=TIMEOUT[10],
            callback=event_monitor.callback_detect_service_event_processed(expected_results, service_type),
        )
        assert log_monitor.callback_result is not None, ERROR_MESSAGE['incorrect_event_number']

    assert path_exist(path=AWS_SERVICES_DB_PATH)

    data = get_service_db_row(table_name=table_name_map[service_type])

    assert data.service == service_type
    assert (
        datetime.strptime(data.timestamp, '%Y-%m-%d %H:%M:%S.%f') == datetime.strptime(only_logs_after, '%Y-%b-%d')
    )


# ---------------------------------------------------- TEST_MULTIPLE_CALLS ---------------------------------------------
# Configure T6 test
configurator.configure_test(cases_file='cases_bucket_multiple_calls.yaml')


@pytest.mark.tier(level=1)
@pytest.mark.parametrize('metadata',
                         configurator.metadata,
                         ids=configurator.cases_ids)
def test_bucket_multiple_calls(
        metadata, mark_cases_as_skipped, clean_s3_cloudtrail_db, s3_client, create_test_bucket, manage_bucket_files,
        load_wazuh_basic_configuration, restart_wazuh_function, record_uploaded_key
):
    """
    description: Call the AWS module multiple times with different only_logs_after values.
    test_phases:
        - setup:
            - Delete the `s3_cloudtrail.db`.

        - test:
            - Call the module without only_logs_after and check that no logs were processed.
            - Upload a log file for the day of the test execution and call the module with the same parameters as
              before, check that the uploaded logs were processed.
            - Call the module with the same parameters and check that no logs were processed, there were no duplicates.
            - Call the module with only_logs_after set in the past and check that the expected number of logs were
              processed.
            - Call the module with the same parameters in and check there were no duplicates.
            - Call the module with only_logs_after set with an older date check that old logs were processed without
              duplicates.
            - Call the module with only_logs_after set with an early date than setted previously and check that no logs
              were processed, there were no duplicates.

        - teardown:
            - Delete the `s3_cloudtrail.db`.
            - Delete the uploaded files.
    wazuh_min_version: 4.6.0
    parameters:
        - metadata:
            type: dict
            brief: Get metadata from the module.
        - s3_client:
            type: fixture
            brief: S3 client to access the bucket.
        - create_test_bucket:
            type: fixture
            brief: Create temporal bucket.
        - manage_bucket_files:
            type: fixture
            brief: S3 buckets manager.
        - clean_s3_cloudtrail_db:
            type: fixture
            brief: Delete the DB file before and after the test execution.
        - load_wazuh_basic_configuration:
            type: fixture
            brief: Load basic wazuh configuration.
        - restart_wazuh_daemon:
            type: fixture
            brief: Restart the wazuh service.
        - delete_file_from_s3:
            type: fixture
            brief: Delete the file after the test execution.
    input_description:
        - The `cases_multiple_calls` file provides the test cases.
    """

    bucket_type = metadata['bucket_type']
    bucket_name = metadata['bucket_name']
    data_bucket_name = metadata.get('original_bucket_name', bucket_name)
    expected_results = metadata['expected_results']
    path = metadata.get('path')
    region = US_EAST_1_REGION
    only_logs_after = metadata.get('only_logs_after', '2022-NOV-20')
    later_only_logs_after = metadata.get('later_only_logs_after', '2022-NOV-22')

    base_parameters = [
        '--bucket', bucket_name,
        '--type', bucket_type,
        '--regions', region,
        '--debug', '2'
    ]

    if path is not None:
        base_parameters.extend(['--trail_prefix', path])

    # Scope to the test data account so the module doesn't iterate other account prefixes
    # in the shared bucket (which would produce extra "No logs to process" messages).
    if metadata.get('account_id'):
        base_parameters.extend(['--aws_account_id', metadata['account_id']])

    # The first fetch without only_logs_after starts at the day it runs, and stores its marker as the start marker
    first_fetch_day = datetime.utcnow()

    # Call the module without only_logs_after and check that no logs were processed
    # Get bucket type
    if bucket_type == VPC_FLOW_TYPE:
        pattern = fr"{NO_LOG_PROCESSED}"
        # Check for the non 'processed' messages in the given output.
        # For VPC the number of messages depend on the number of flow log IDs obtained by the module which may vary.
        analyze_command_output(
            command_output=call_aws_module(*base_parameters),
            callback=event_monitor.make_aws_callback(pattern),
            error_message=ERROR_MESSAGE['event_not_found'],
            match_exact_number=False
        )
    else:
        pattern = fr"{NO_BUCKET_LOG_PROCESSED}"
        # Check for the non 'processed' messages in the given output.
        analyze_command_output(
            command_output=call_aws_module(*base_parameters),
            callback=event_monitor.make_aws_callback(pattern),
            expected_results=1,
            error_message=ERROR_MESSAGE['unexpected_number_of_events_found']
        )

    # Call the module with only_logs_after set in the past and check that the expected number of logs were processed
    analyze_command_output(
        command_output=call_aws_module(*base_parameters, ONLY_LOGS_AFTER_PARAM, only_logs_after),
        callback=event_monitor.callback_detect_event_processed,
        expected_results=expected_results,
        error_message=ERROR_MESSAGE['incorrect_event_number']
    )

    if bucket_type == VPC_FLOW_TYPE:
        # Call the module with the same parameters in and check there were no duplicates
        # For VPC the number of messages depend on the number of flow log IDs obtained by the module which may vary.
        expected_skipped_logs_step_3 = metadata.get('expected_skipped_logs_step_3', 1)
        analyze_command_output(
            command_output=call_aws_module(*base_parameters, ONLY_LOGS_AFTER_PARAM, only_logs_after),
            callback=event_monitor.make_aws_callback(pattern),
            expected_results=expected_skipped_logs_step_3,
            error_message=ERROR_MESSAGE['incorrect_event_number'],
            match_exact_number=False
        )

        # Call the module with only_logs_after set with an early date than the one set previously and check that no logs
        # were processed, there were no duplicates
        analyze_command_output(
            command_output=call_aws_module(*base_parameters, ONLY_LOGS_AFTER_PARAM, later_only_logs_after),
            callback=event_monitor.make_aws_callback(pattern),
            expected_results=expected_skipped_logs_step_3 - 1 if expected_skipped_logs_step_3 > 1 else 1,
            error_message=ERROR_MESSAGE['incorrect_event_number'],
            match_exact_number=False
        )
    else:
        # Call the module with the same parameters in and check there were no duplicates
        expected_skipped_logs_step_3 = metadata.get('expected_skipped_logs_step_3', 1)
        analyze_command_output(
            command_output=call_aws_module(*base_parameters, ONLY_LOGS_AFTER_PARAM, only_logs_after),
            callback=event_monitor.make_aws_callback(pattern),
            expected_results=expected_skipped_logs_step_3,
            error_message=ERROR_MESSAGE['incorrect_event_number']
        )

        # Call the module with only_logs_after set with an early date than the one set previously and check that no logs
        # were processed, there were no duplicates
        analyze_command_output(
            command_output=call_aws_module(*base_parameters, ONLY_LOGS_AFTER_PARAM, later_only_logs_after),
            callback=event_monitor.make_aws_callback(pattern),
            expected_results=expected_skipped_logs_step_3 - 1 if expected_skipped_logs_step_3 > 1 else 1,
            error_message=ERROR_MESSAGE['incorrect_event_number']
        )

    # Upload a log file for the day of the test execution and call the module without only_logs_after and check that
    # only the uploaded logs were processed and the last marker is specified in the DB.
    effective_bucket_type = bucket_type
    if bucket_type == 'custom':
        effective_bucket_type = data_bucket_name.split('-')[1]
    elif bucket_type == 'guardduty' and 'native' in data_bucket_name:
        effective_bucket_type = 'native-guardduty'
    # Upload under the run namespace (metadata['path']) so the module - configured with the same
    # namespaced <path> - actually finds the file, and it lands inside the prefix this run cleans up.
    ns_prefix = metadata.get('path') or ''
    last_marker_key = get_last_file_key(effective_bucket_type, bucket_name, datetime.utcnow(), region,
                                        s3_client, prefix=ns_prefix)
    # The run namespace (issue #38194) also holds the copied CloudTrail/ELB seeds under '<run>/AWSLogs/'.
    # Custom bucket types (kms, macie, waf, ...) keep their data directly under '<run>/<date>/', so
    # get_last_file_key - which lists the whole namespace - would pick the seed ('AWSLogs/' sorts after
    # digits) instead of the type's own last file. When the type has data outside AWSLogs/, take that as
    # the marker so it matches what the module actually processes. No-op locally (no namespace).
    if ns_prefix:
        own_keys = [obj.key for obj in s3_client.Bucket(bucket_name).objects.filter(Prefix=ns_prefix)
                    if 'AWSLogs/' not in obj.key]
        if own_keys:
            last_marker_key = max(own_keys)
    if bucket_type == VPC_FLOW_TYPE:
        data, key = generate_file(bucket_type=bucket_type,
                                  bucket_name=bucket_name,
                                  region=region,
                                  prefix=ns_prefix,
                                  suffix='',
                                  date='',
                                  flow_log_id=metadata['flow_log_id'])
    else:
        data, key = generate_file(bucket_type=bucket_type,
                                  bucket_name=data_bucket_name,
                                  region=region,
                                  prefix=ns_prefix,
                                  suffix='',
                                  date='')
    metadata['filename'] = key

    # Record the key before uploading so a hard cancel during this test still cleans it up.
    record_uploaded_key(key)

    upload_bucket_file(bucket_name=bucket_name,
                       data=data,
                       key=key,
                       client=s3_client)

    # The module rewinds the marker to the day before the last processed key, to read the files of that day written
    # after a greater key of the same prefix, but without only_logs_after never before the day before the first fetch.
    # The date of the key is the first one, with '/' or '-' as separator
    floor_day = None
    if bucket_type not in YEAR_MARKER_BUCKET_TYPES:
        date_match = re.search(r'\d{4}([/-])\d{2}\1\d{2}', last_marker_key)
        date_format = f'%Y{date_match.group(1)}%m{date_match.group(1)}%d'
        floor_day = datetime(first_fetch_day.year, first_fetch_day.month, first_fetch_day.day) - timedelta(days=1)
        rewind_day = max(datetime.strptime(date_match.group(), date_format) - timedelta(days=1), floor_day)
        last_marker_key = f'{last_marker_key[:date_match.start()]}{rewind_day.strftime(date_format)}'

    pattern = fr"{MARKER}{last_marker_key}"
    command_output = call_aws_module(*base_parameters)

    # For VPC the module logs the marker of each flow log ID. The flow logs without logs start at the day before their
    # first fetch too, so when that day is the marker, every flow log must use it
    expected_markers = 1
    if bucket_type == VPC_FLOW_TYPE and rewind_day == floor_day:
        expected_markers = sum(1 for line in command_output.splitlines() if re.match(MARKER, line))
        assert expected_markers, ERROR_MESSAGE['incorrect_marker']

    analyze_command_output(
        command_output=command_output,
        callback=event_monitor.make_aws_callback(pattern),
        expected_results=expected_markers,
        error_message=ERROR_MESSAGE['incorrect_marker']
    )


# -------------------------------------------- TEST_INSPECTOR_MULTIPLE_CALLS -------------------------------------------
# Configure T7 test
configurator.configure_test(cases_file='cases_inspector_multiple_calls.yaml')


@pytest.mark.tier(level=1)
@pytest.mark.parametrize('metadata',
                         configurator.metadata,
                         ids=configurator.cases_ids)
def test_inspector_multiple_calls(
    metadata, clean_aws_services_db, load_wazuh_basic_configuration, restart_wazuh_function
):
    """
    description: Call the AWS module multiple times with different only_logs_after values.
    test_phases:
        - setup:
            - Delete the `aws_services.db`.
        - test:
            - Call the module without only_logs_after and check that no logs were processed.
            - Call the module with only_logs_after set in the past and check that the expected number of logs were
              processed.
            - Call the module with the same parameters in and check there were no duplicates.
            - Call the module with only_logs_after set with an early date than setted previously and check that no logs
              were processed, there were no duplicates.
        - teardown:
            - Delete the `aws_services.db`.
    wazuh_min_version: 4.6.0
    parameters:
        - metadata:
            type: dict
            brief: Get metadata from the module.
        - clean_aws_services_db:
            type: fixture
            brief: Delete the DB file before and after the test execution.
        - load_wazuh_basic_configuration:
            type: fixture
            brief: Load basic wazuh configuration.
        - restart_wazuh_daemon:
            type: fixture
            brief: Restart the wazuh service.
    input_description:
        - The `cases_multiple_calls` file provides the test cases.
    """

    service_type = metadata['service_type']
    aws_profile = metadata['aws_profile']

    base_parameters = [
        '--service', service_type,
        '--aws_profile', aws_profile,
        '--regions', 'us-east-2',
        '--debug', '2'
    ]

    pattern = fr"{NO_NEW_EVENTS}"

    # Call the module with only_logs_after set in the past and check that the expected number of logs were processed.
    # Validate V1 and V2 APIs both execute successfully, and total events meets minimum (106)
    command_output = call_aws_module(*base_parameters, ONLY_LOGS_AFTER_PARAM, '2025-SEP-15')

    # Validate InspectorV2 API executed (can return 0+ events or report no updates)
    analyze_command_output(
        command_output=command_output,
        callback=event_monitor.make_aws_callback(r'.*\[InspectorV2\] .*(?:\d+ events collected and processed|No findings with recent updates)'),
        expected_results=1,
        error_message='InspectorV2 API did not execute - check logs'
    )

    # Validate total events meets minimum threshold (106)
    import re
    match = re.search(r'Total: (\d+) events', command_output)
    assert match is not None, 'Could not extract total events from output'
    total_events = int(match.group(1))
    assert total_events >= 106, f'Total events ({total_events}) less than minimum expected (106)'

    # Call the module without only_logs_after and check that no logs were processed
    analyze_command_output(
        command_output=call_aws_module(*base_parameters),
        callback=event_monitor.make_aws_callback(pattern),
        error_message=ERROR_MESSAGE['unexpected_number_of_events_found']
    )

# ----------------------------------------- TEST_CLOUDWATCH_MULTIPLE_CALLS ---------------------------------------------
# Configure T8 test
configurator.configure_test(cases_file='cases_cloudwatch_multiple_calls.yaml')


@pytest.mark.tier(level=1)
@pytest.mark.parametrize('metadata',
                         configurator.metadata,
                         ids=configurator.cases_ids)
@pytest.mark.xfail
def test_cloudwatch_multiple_calls(
        metadata, clean_aws_services_db, create_test_log_group, create_test_log_stream, manage_log_group_events,
        logs_clients, load_wazuh_basic_configuration, restart_wazuh_function
):
    """
    description: Call the AWS module multiple times with different only_logs_after values.
    test_phases:
        - setup:
            - Delete the `aws_services.db`.
        - test:
            - Call the module without only_logs_after and check that no logs were processed.
            - Upload a log file for the day of the test execution and call the module with the same parameters as
              before, check that the uploaded logs were processed.
            - Call the module with the same parameters and check that no logs were processed, there were no duplicates.
            - Call the module with only_logs_after set in the past and check that the expected number of logs were
              processed.
            - Call the module with the same parameters in and check there were no duplicates.
            - Call the module with only_logs_after set with an older date check that old logs were processed without
              duplicates.
            - Call the module with only_logs_after set with an early date than setted previously and check that no logs
              were processed, there were no duplicates.
        - teardown:
            - Delete the `aws_services.db`.
            - Delete the uploaded files.
    wazuh_min_version: 4.6.0
    parameters:
        - metadata:
            type: dict
            brief: Get metadata from the module.
        - create_test_log_group:
            type: fixture
            brief: Create a log group.
        - create_test_log_stream:
            type: fixture
            brief: Create a log stream with events for the day of execution.
        - manage_log_group_events:
            type: fixture
            brief: Manage events for the created log stream and log group.
        - clean_aws_services_db:
            type: fixture
            brief: Delete the DB file before and after the test execution.
        - load_wazuh_basic_configuration:
            type: fixture
            brief: Load basic wazuh configuration.
        - restart_wazuh_daemon:
            type: fixture
            brief: Restart the wazuh service.
        - delete_log_stream:
            type: fixture
            brief: Delete the log stream after the test execution.
    input_description:
        - The `cases_multiple_calls` file provides the test cases.
    """

    service_type = metadata['service_type']
    log_group_name = metadata['log_group_name']
    log_stream_name = metadata['log_stream_name']

    # Obtain generated client for test case
    log_client = logs_clients[0]

    base_parameters = [
        '--service', service_type,
        '--aws_log_groups', log_group_name,
        '--regions', US_EAST_1_REGION,
        '--debug', '2'
    ]

    pattern = fr"{EVENT_SENT}"

    # Call the module without only_logs_after and check that no logs were processed
    analyze_command_output(
        command_output=call_aws_module(*base_parameters),
        callback=event_monitor.make_aws_callback(pattern),
        expected_results=0,
        error_message=ERROR_MESSAGE['unexpected_number_of_events_found']
    )

    # Call the module with only_logs_after set in the past and check that the expected number of logs were processed.
    analyze_command_output(
        command_output=call_aws_module(*base_parameters, ONLY_LOGS_AFTER_PARAM, '2023-JAN-12'),
        callback=event_monitor.callback_detect_service_event_processed(
            expected_results=3,
            service_type=service_type),
        error_message=ERROR_MESSAGE['incorrect_event_number']
    )

    # Call the module with the same parameters in and check there were no duplicates
    analyze_command_output(
        command_output=call_aws_module(*base_parameters, ONLY_LOGS_AFTER_PARAM, '2023-JAN-12'),
        callback=event_monitor.make_aws_callback(pattern),
        expected_results=0,
        error_message=ERROR_MESSAGE['unexpected_number_of_events_found']
    )

    # Call the module with only_logs_after set with an early date than the one set previously and check that no logs
    # were processed, there were no duplicates
    analyze_command_output(
        command_output=call_aws_module(*base_parameters, ONLY_LOGS_AFTER_PARAM, '2023-JAN-15'),
        callback=event_monitor.make_aws_callback(pattern),
        expected_results=0,
        error_message=ERROR_MESSAGE['unexpected_number_of_events_found']
    )

    # Upload a log file for the day of the test execution and call the module without only_logs_after and check that
    # only the uploaded logs were processed.
    upload_log_events(log_stream=log_stream_name, log_group=log_group_name, date='',
                      type_json=False, events_number=1, client=log_client)

    analyze_command_output(
        command_output=call_aws_module(*base_parameters),
        callback=event_monitor.callback_detect_service_event_processed(
            expected_results=1,
            service_type=service_type),
        error_message=ERROR_MESSAGE['incorrect_event_number']
    )
