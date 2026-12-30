# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import pytest
import os
import sys
import copy
from unittest.mock import patch, MagicMock
import re
from datetime import datetime, timedelta

import botocore

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '.'))
import aws_utils as utils

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', 'buckets_s3'))
import aws_bucket
import config

TEST_CONFIG_SCHEMA = "schema_config_test.sql"
TEST_TABLE_NAME = 'config'

TEST_DATE = '2023/1/1'
DAYS_DELTA = 10

SQL_FIND_LAST_LOG_PROCESSED = """SELECT created_date FROM {table_name} ORDER BY created_date DESC LIMIT 1;"""
SQL_FIND_LAST_KEY_PROCESSED = """SELECT log_key FROM {table_name} ORDER BY log_key DESC LIMIT 1;"""

utils.LIST_OBJECT_V2_NO_PREFIXES['Contents'][0]['Key'] = utils.TEST_LOG_FULL_PATH_CONFIG_1


@patch('aws_bucket.AWSLogsBucket.__init__')
def test_aws_config_bucket_initializes_properly(mock_logs_bucket):
    """Test if the instances of AWSConfigBucket are created properly."""
    instance = utils.get_mocked_bucket(class_=config.AWSConfigBucket)
    mock_logs_bucket.assert_called_once()
    assert instance.service == "Config"
    assert instance.field_to_load == "configurationItems"
    assert instance._leading_zero_regex == re.compile(r'/(0)(?P<num>\d)')
    assert instance._extract_date_regex == re.compile(r'\d{4}/\d{1,2}/\d{1,2}')


@pytest.mark.parametrize('marker, result_marker', [
    ('AWSLogs/123456789012/Config/us-east-1/2020/01/06', 'AWSLogs/123456789012/Config/us-east-1/2020/1/6'),
    ('AWSLogs/123456789/Config/us-east-1/2019/04/15/', 'AWSLogs/123456789/Config/us-east-1/2019/4/15/'),
    ('AWSLogs/123456789/Config/us-east-1/2019/12/06/', 'AWSLogs/123456789/Config/us-east-1/2019/12/6/')
])
@patch('aws_bucket.AWSBucket.marker_only_logs_after')
def test_aws_config_bucket_marker_only_logs_after(mock_marker_only_logs_after, marker: str, result_marker: str):
    """Test 'marker_only_logs_after' method returns the expected marker.

    Parameters
    ----------
    marker: str
        The marker introduced.
    result_marker: str
        The marker the method should return without padding zeros in the date.
    """
    instance = utils.get_mocked_bucket(class_=config.AWSConfigBucket, only_logs_after=utils.TEST_ONLY_LOGS_AFTER)
    mock_marker_only_logs_after.return_value = result_marker

    assert instance.marker_only_logs_after(utils.TEST_ACCOUNT_ID,
                                           utils.TEST_REGION) == instance._remove_padding_zeros_from_marker(marker)


@patch('aws_bucket.AWSBucket.marker_only_logs_after')
def test_aws_config_bucket_marker_only_logs_after_handles_exceptions(mock_marker_only_logs_after):
    """Test 'marker_only_logs_after' method handles the AtrributeError exception and exits
    with the expected exit code."""
    instance = utils.get_mocked_bucket(class_=config.AWSConfigBucket)
    mock_marker_only_logs_after.return_value = os.path.join('AWSLogs', '123456789', 'Config', 'us-east-1', '2019', '12',
                                                            '06')

    with patch('re.sub') as mock_re_sub:
        with pytest.raises(SystemExit) as e:
            mock_re_sub.side_effect = AttributeError
            instance.marker_only_logs_after(utils.TEST_ACCOUNT_ID, utils.TEST_REGION)

        assert e.value.code == utils.THROTTLING_ERROR_CODE


@patch('aws_bucket.AWSBucket.marker_custom_date')
def test_aws_config_bucket_marker_custom_date(mock_marker_custom_date):
    """Test 'marker_custom_date' method returns the expected marker when specifying a custom date."""
    instance = utils.get_mocked_bucket(class_=config.AWSConfigBucket)
    custom_date = datetime(2022, 9, 8)

    mock_marker_custom_date.return_value = os.path.join('AWSLogs', utils.TEST_ACCOUNT_ID, 'Config', utils.TEST_REGION,
                                                        custom_date.strftime(instance.date_format))

    assert instance.marker_custom_date(utils.TEST_ACCOUNT_ID, utils.TEST_REGION,
                                       custom_date) == instance._remove_padding_zeros_from_marker(
        mock_marker_custom_date(instance, utils.TEST_ACCOUNT_ID, utils.TEST_REGION, custom_date))


@pytest.mark.parametrize('security_groups', ['securityGroupId', [{'groupId': 'id', 'groupName': 'name'}],
                                             {'groupId': 'id', 'groupName': 'name'}])
@pytest.mark.parametrize('availability_zones',
                         ['zone', [{'subnetId': 'id', 'zoneName': 'name'}], {'subnetId': 'id', 'zoneName': 'name'}])
@pytest.mark.parametrize('state', ['stateName', {}])
@pytest.mark.parametrize('created_time', [1672763065, '2020-06-01T01:03:03.106Z'])
@pytest.mark.parametrize('iam_profile', ['iamInstanceProfileName', {}])
@patch('aws_bucket.AWSBucket.reformat_msg')
def test_aws_config_bucket_reformat_msg(mock_reformat,
                                        iam_profile: str or dict, created_time: int or str, state: str or dict,
                                        availability_zones: str or dict, security_groups: str or dict):
    """Test 'reformat_msg' method applies the expected format to a given event.

    Parameters
    ----------
    iam_profile: str or dict
        IAM instance profile.
    created_time: int or str
        Event creation time.
    state: str or dict
        State values for the state key.
    availability_zones: str or dict
        Availability zones values for the availabilityZones key.
    security_groups: str or dict
        Security groups values for the securityGroups key.
    """
    event = copy.deepcopy(aws_bucket.AWS_BUCKET_MSG_TEMPLATE)
    event['aws'].update(
        {
            'configuration': {
                'securityGroups': security_groups,
                'availabilityZones': availability_zones,
                'state': state,
                'createdTime': created_time,
                'iamInstanceProfile': iam_profile,
                'unnecesary_fields': {
                    'Content': {
                        'example_key': 'example_value'
                    }
                }
            }
        }
    )

    instance = utils.get_mocked_bucket(class_=config.AWSConfigBucket)

    formatted_event = instance.reformat_msg(event)

    assert isinstance(formatted_event['aws']['configuration']['securityGroups'], dict)
    assert isinstance(formatted_event['aws']['configuration']['availabilityZones'], dict)
    assert isinstance(formatted_event['aws']['configuration']['state'], dict)
    assert isinstance(formatted_event['aws']['configuration']['createdTime'], float)
    assert isinstance(formatted_event['aws']['configuration']['iamInstanceProfile'], dict)
    assert isinstance(formatted_event['aws']['configuration']['unnecesary_fields']['Content'], list)


bucket_files = [
    {"Key": "AWSLogs/xxxxxxx/Config/us-east-1/2024/05/18/some_log_file_1", "LastModified": datetime(2024, 5, 18)},
    {"Key": "AWSLogs/xxxxxxx/Config/us-east-1/2024/05/19/some_log_file_2", "LastModified": datetime(2024, 5, 19)},
    {"Key": "AWSLogs/xxxxxxx/Config/us-east-1/2024/05/17/some_log_file_3", "LastModified": datetime(2024, 5, 17)},
]

@pytest.mark.parametrize("bucket_file", bucket_files)
def test_filter_and_sort_bucket_files(bucket_file):
    """Test to verify that the _filter_bucket_files function properly filters and sorts bucket files.
    
    Parameters
    ----------
    bucket_file : dict
        Dictionary representing a bucket file with keys "Key" (file name) and "LastModified" (last modification date).
    """
    instance = utils.get_mocked_bucket(class_=config.AWSConfigBucket)
    instance.only_logs_after = datetime(2024, 5, 18)

    filtered_sorted_files = list(instance._filter_bucket_files(bucket_files))

    assert len(filtered_sorted_files) == 2  # Only files on or after 2024-05-18 should be included

    # Check the order of the files
    assert filtered_sorted_files[0]["Key"] == "AWSLogs/xxxxxxx/Config/us-east-1/2024/05/18/some_log_file_1"
    assert filtered_sorted_files[1]["Key"] == "AWSLogs/xxxxxxx/Config/us-east-1/2024/05/19/some_log_file_2"


@pytest.mark.parametrize('only_logs_after', [None, datetime(2024, 5, 18)])
def test_filter_and_sort_bucket_files_without_valid_date(only_logs_after):
    """Test '_filter_bucket_files' sorts the files without a valid date last instead of failing, so they reach the
    check that skips them, or leaves them out when only_logs_after is set."""
    instance = utils.get_mocked_bucket(class_=config.AWSConfigBucket)
    instance.only_logs_after = only_logs_after
    invalid_files = [
        {"Key": "AWSLogs/xxxxxxx/Config/us-east-1/2024/99/99/some_log_file_4", "LastModified": datetime(2024, 5, 19)},
        {"Key": "AWSLogs/xxxxxxx/Config/us-east-1/zzzz/some_log_file_5", "LastModified": datetime(2024, 5, 19)},
    ]

    filtered_sorted_files = [file['Key'] for file in instance._filter_bucket_files(invalid_files + bucket_files)]

    expected = [file['Key'] for file in sorted(bucket_files, key=lambda file: file['Key'])]
    if only_logs_after:
        assert filtered_sorted_files == expected[1:]
    else:
        assert filtered_sorted_files == expected + [file['Key'] for file in invalid_files]


@pytest.mark.parametrize('log_key, expected_date', [
    ('AWSLogs/123456789012/Config/eu-west-1/2026/12/19/ConfigSnapshot/example.json.gz', 20261219),
    ('AWSLogs/123456789012/Config/eu-west-1/2026/1/6/ConfigHistory/123456789012_Config_eu-west-1_'
     'ConfigHistory_20260106T020500Z.json.gz', 20260106),
    ('custom/2025/01/01/AWSLogs/123456789012/Config/eu-west-1/2026/12/19/ConfigSnapshot/example.json.gz', 20261219),
])
def test_aws_config_bucket_get_creation_date(log_key, expected_date):
    """Test 'get_creation_date' reads the date from the key folder for AWS Config, including unpadded dates."""
    instance = utils.get_mocked_bucket(class_=config.AWSConfigBucket)
    assert instance.get_creation_date({'Key': log_key}) == expected_date


def _prepare_config_database(bucket, custom_database):
    bucket.db_connector = custom_database
    bucket.db_cursor = custom_database.cursor()
    custom_database.execute(bucket.sql_create_table.format(table_name=bucket.db_table_name))


def test_aws_config_bucket_db_maintenance_keeps_newest_by_created_date(custom_database):
    """Test 'db_maintenance' keeps the newest AWS Config records by created_date, so an unpadded date path such as
    12/19 is not removed ahead of 12/5."""
    bucket = utils.get_mocked_bucket(class_=config.AWSConfigBucket, bucket=utils.TEST_BUCKET)
    _prepare_config_database(bucket, custom_database)
    bucket.retain_db_records = 500
    parameters = {
        'bucket_path': bucket.bucket_path,
        'aws_account_id': utils.TEST_ACCOUNT_ID,
        'aws_region': utils.TEST_REGION,
    }
    prefix = f'{bucket.get_full_prefix(utils.TEST_ACCOUNT_ID, utils.TEST_REGION)}2026/'
    insert = bucket.sql_mark_complete.format(table_name=bucket.db_table_name)
    for number in range(500):
        custom_database.execute(insert, {
            **parameters,
            'log_key': f'{prefix}12/5/ConfigHistory/example-{number:04d}.json.gz',
            'created_date': 20261205,
        })
    snapshot_key = f'{prefix}12/19/ConfigSnapshot/example.json.gz'
    custom_database.execute(insert, {**parameters, 'log_key': snapshot_key, 'created_date': 20261219})

    bucket.db_maintenance(aws_account_id=utils.TEST_ACCOUNT_ID, aws_region=utils.TEST_REGION)

    remaining = {row[0] for row in custom_database.execute('SELECT log_key FROM config')}
    assert snapshot_key in remaining
    assert len(remaining) == 500


def test_aws_config_bucket_db_maintenance_orders_dates_before_keys(custom_database):
    """Test 'db_maintenance' orders AWS Config records by date before log_key when timestamps differ."""
    bucket = utils.get_mocked_bucket(class_=config.AWSConfigBucket, bucket=utils.TEST_BUCKET)
    _prepare_config_database(bucket, custom_database)
    bucket.retain_db_records = 2
    parameters = {
        'bucket_path': bucket.bucket_path,
        'aws_account_id': utils.TEST_ACCOUNT_ID,
        'aws_region': utils.TEST_REGION,
    }
    prefix = f'{bucket.get_full_prefix(utils.TEST_ACCOUNT_ID, utils.TEST_REGION)}2026/'
    insert = bucket.sql_mark_complete.format(table_name=bucket.db_table_name)
    keys = [
        (f'{prefix}12/10/ConfigHistory/newer.json.gz', 20261210),
        (f'{prefix}12/9/ConfigHistory/older-a.json.gz', 20261209),
        (f'{prefix}12/9/ConfigHistory/older-b.json.gz', 20261209),
    ]
    for log_key, created_date in keys:
        custom_database.execute(insert, {**parameters, 'log_key': log_key, 'created_date': created_date})

    bucket.db_maintenance(aws_account_id=utils.TEST_ACCOUNT_ID, aws_region=utils.TEST_REGION)

    remaining = {row[0] for row in custom_database.execute('SELECT log_key FROM config')}
    assert remaining == {keys[0][0], keys[2][0]}
