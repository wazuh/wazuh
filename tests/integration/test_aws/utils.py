# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

"""
    This file contain constant and other utilities to be used in the AWS integration test module.
"""

# qa-integration-framework imports
from wazuh_testing.modules.monitord import configuration as monitord_config

from os.path import join, dirname, realpath

# CONSTANTS
TEMPLATE_DIR = 'configuration_template'
TEST_CASES_DIR = 'test_cases'
WAZUH_MODULES_DEBUG = 'wazuh_modules.debug'
# Printed by wodles/aws/services/cloudwatchlogs.py right before it deletes the stream
REMOVE_LOG_STREAM = r'.*DEBUG: Removing log stream ".+" from log group ".+"'
# Logged by the module (wm_aws.c) once every bucket and service has been fetched
FETCHING_LOGS_FINISHED = r'.*INFO: Fetching logs finished\.'

# DICTS
ERROR_MESSAGE = {

    "failed_start": "The AWS module did not start as expected",
    "incorrect_parameters": "The AWS module was not called with the correct parameters",
    "error_found": "Found error message on AWS module",
    "incorrect_event_number": "The AWS module did not process the expected number of events",
    "incorrect_non-existent_region_message": "The AWS module did not show correct message about non-existent region",
    "incorrect_no_existent_log_group": "The AWS module did not show correct message non-existent log group",
    "incorrect_empty_path_message": "The AWS module did not show correct message about empty path",
    "incorrect_empty_path_suffix_message": "The AWS module did not show correct message about empty path_suffix",
    "incorrect_error_message": "The AWS module did not show the expected error message",
    "incorrect_empty_value_message": "The AWS module did not show the expected message about empty value",
    "incorrect_legacy_warning": "The AWS module did not show the expected legacy warning",
    "incorrect_warning": "The AWS module did not show the expected warning",
    "incorrect_invalid_value_message": "The AWS module did not show the expected message about invalid value",
    "incorrect_service_calls_amount": "The AWS module was not called for bucket or service the right amount of times",
    "unexpected_number_of_events_found": "Some logs may have been processed, "
                                         "or the results found are more than expected",
    "event_not_found": "The expected log pattern was not found",
    "incorrect_marker": "The AWS module did not use the correct marker",
    "incorrect_no_region_found_message": "The AWS module did not show correct message about non-existent region",
    "incorrect_discard_regex_message": "The AWS module did not show the correct message about discard regex or, "
                                       "did not process the expected amount of logs",
    "failed_sqs_message_retrieval": "The AWS module did not retrieve the expected message from the SQS Queue",
    "failed_message_handling": "The AWS module did not handle the expected message",
    "file_not_removed": "The AWS did not show the expected removed file from S3 message",
    "log_stream_not_removed": "The AWS module did not show the expected log stream removal message",
    "fetching_not_finished": "The AWS module did not finish fetching the logs"
}

TIMEOUT = {
    10: 10,
    20: 20,
    30: 30,
    40: 40,
    50: 50,
    60: 60,
    90: 90
}

# LISTS
ALL_REGIONS = (
    'af-south-1', 'ap-east-1', 'ap-northeast-1', 'ap-northeast-2', 'ap-northeast-3', 'ap-south-1', 'ap-south-2',
    'ap-southeast-1', 'ap-southeast-2', 'ap-southeast-3', 'ap-southeast-4', 'ca-central-1', 'eu-central-1',
    'eu-central-2', 'eu-north-1', 'eu-south-1', 'eu-south-2', 'eu-west-1', 'eu-west-2', 'eu-west-3', 'il-central-1',
    'me-central-1', 'me-south-1', 'sa-east-1', 'us-east-1', 'us-east-2', 'us-west-1', 'us-west-2'
)

# Paths
TEST_DATA_PATH = join(dirname(realpath(__file__)), 'data')

# Set local internal options
local_internal_options = {WAZUH_MODULES_DEBUG: '2',
                          monitord_config.MONITORD_ROTATE_LOG: '0'}
