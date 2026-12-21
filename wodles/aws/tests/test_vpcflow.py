# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import pytest
import os
import sys
import botocore
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock, mock_open

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '.'))
import aws_utils as utils

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', 'buckets_s3'))
import aws_bucket
import vpcflow

VPC_SCHEMA_COUNT = 8

DAYS_DELTA = 10

TEST_VPCFLOW_SCHEMA = "schema_vpcflow_test.sql"
TEST_EMPTY_TABLE_SCHEMA = "schema_empty_vpc_table.sql"

TEST_FLOW_LOG_ID = 'fl-1234'
TEST_TABLE_NAME = 'vpcflow'
TEST_LOG_KEY = 'vpc/AWSLogs/123456789/vpcflowlogs/us-east-1/2019/04/15/123456789_vpcflowlogs_us-east-1_' \
               'fl-1234_20190415T0945Z_c23ab7.log.gz'
TEST_DATE = "2023/01/01"

SQL_GET_DATE_LAST_LOG_PROCESSED = """SELECT created_date FROM {table_name} ORDER BY log_key DESC LIMIT 1;"""
SQL_GET_ROW = "SELECT bucket_path, aws_account_id, aws_region, flow_log_id, log_key, created_date FROM {table_name};"
SQL_FIND_LAST_KEY_PROCESSED = """SELECT log_key FROM {table_name} ORDER BY log_key DESC LIMIT 1;"""


@patch('aws_bucket.AWSLogsBucket.__init__')
def test_aws_vpc_flow_bucket_initializes_properly(mock_logs_bucket):
    """Test if the instances of AWSVPCFlowBucket are created properly."""
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket)
    assert instance.service == 'vpcflowlogs'

    mock_logs_bucket.assert_called_once()


def test_aws_vpc_flow_bucket_load_information_from_file():
    """Test 'load_information_from_file' method returns the expected information."""
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket)

    data = '2 123456789123 eni-12345678912345678 0.0.0.0 0.0.0.0 3500 52000 6 39 4698 1622505433 1622505730 ACCEPT OK'

    expected_result = [{
        'version': '2', 'account_id': '123456789123',
        'interface_id': 'eni-12345678912345678',
        'srcaddr': '0.0.0.0', 'dstaddr': '0.0.0.0',
        'srcport': '3500', 'dstport': '52000',
        'protocol': '6', 'packets': '39',
        'bytes': '4698', 'start': '1622505433',
        'end': '1622505730', 'action': 'ACCEPT', 'log_status': 'OK'
    }]
    expected_result[0].update({'source': 'vpc'})
    expected_result[0]["start"] = datetime.fromtimestamp(int(expected_result[0]["start"]), tz=timezone.utc).strftime(
        '%Y-%m-%dT%H:%M:%SZ')
    expected_result[0]["end"] = datetime.fromtimestamp(int(expected_result[0]["end"]), tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    with patch('aws_bucket.AWSBucket.decompress_file', mock_open(read_data=data)):
        assert instance.load_information_from_file(utils.TEST_LOG_KEY) == list(expected_result)


@patch('wazuh_integration.WazuhIntegration.get_client')
def test_aws_vpc_flow_bucket_get_ec2_client(mock_get_client):
    """Test 'get_ec2_client' method instantiates a boto3.Session object with the proper arguments.

    Parameters
    ----------
    access_key: str or None
        AWS access key id.
    secret_key: str or None
        AWS secret access key.
    profile: str or None
        AWS profile.
    """
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket)

    region = utils.TEST_REGION

    instance.get_ec2_client(region)

    mock_get_client.assert_called_once_with(
                instance.access_key,
                instance.secret_key,
                instance.profile,
                instance.iam_role_arn,
                'ec2',
                region,
                instance.sts_endpoint,
                instance.service_endpoint,
                instance.iam_role_duration
    )


@patch('vpcflow.AWSVPCFlowBucket.get_ec2_client')
def test_aws_vpc_flow_bucket_get_flow_logs_ids(mock_get_ec2_client):
    """Test 'get_flow_logs_ids' method returns the expected flow log ids from the client's response."""
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket)

    ec2_client = mock_get_ec2_client.return_value
    ec2_client.describe_flow_logs.return_value = {
        'FlowLogs': [
            {
                'FlowLogId': 'Id1',
                'OtherFields': 'fields'
            },
            {
                'FlowLogId': 'Id2',
                'OtherFields': 'fields'
            },
            {
                'FlowLogId': 'Id3',
                'OtherFields': 'fields'
            },
        ],
        'NextToken': 'string'
    }

    assert ['Id1', 'Id2', 'Id3'] == instance.get_flow_logs_ids(utils.TEST_REGION, utils.TEST_ACCOUNT_ID)


@pytest.mark.parametrize('log_file, account_id, region, expected_result', [
    (TEST_LOG_KEY, utils.TEST_ACCOUNT_ID, utils.TEST_REGION, True),
    ("", utils.TEST_ACCOUNT_ID, utils.TEST_REGION, False),
    (TEST_LOG_KEY, "", utils.TEST_REGION, False),
])
def test_aws_vpc_flow_bucket_already_processed(custom_database,
                                               log_file: str, account_id: str,
                                               region: str, expected_result: bool):
    """Test 'already_processed' method correctly determines if a log file has been processed.

    Parameters
    ----------
    log_file: str
        Complete path of the downloaded file.
    account_id: str
        AWS account ID.
    region: str
        Region of service.
    expected_result: bool
        Expected result from the method's execution.
    """
    utils.database_execute_script(custom_database, TEST_VPCFLOW_SCHEMA)

    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket, bucket=utils.TEST_BUCKET)
    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()
    instance.db_table_name = TEST_TABLE_NAME
    instance.aws_account_id = utils.TEST_ACCOUNT_ID

    assert instance.already_processed(downloaded_file=log_file, aws_account_id=account_id,
                                      aws_region=region, flow_log_id=TEST_FLOW_LOG_ID) == expected_result


@pytest.mark.parametrize('account_id', [[utils.TEST_ACCOUNT_ID], None])
@pytest.mark.parametrize('regions', [[utils.TEST_REGION], None])
@patch('aws_bucket.AWSLogsBucket.iter_files_in_bucket')
@patch('vpcflow.AWSVPCFlowBucket.get_flow_logs_ids', return_value=['Id1'])
@patch('vpcflow.AWSVPCFlowBucket.db_maintenance')
@patch('aws_bucket.AWSBucket.find_account_ids', return_value=[utils.TEST_ACCOUNT_ID])
@patch('aws_bucket.AWSBucket.find_regions', side_effect=[[utils.TEST_REGION], None])
def test_aws_vpc_flow_bucket_iter_regions_and_accounts(mock_find_regions, mock_accounts,
                                                       mock_maintenance, mock_get_flow_logs_ids,
                                                       mock_iter_files_in_bucket,
                                                       regions: list[str] or None, account_id: list[str] or None):
    """Test 'iter_regions_and_accounts' method makes the necessary calls in order to process the bucket's files.

    Parameters
    ----------
    regions: list[str] or None
        List of regions.
    account_id: list[str] or None
        List of account IDs.
    """
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket)

    instance.access_key = utils.TEST_ACCESS_KEY
    instance.secret_key = utils.TEST_SECRET_KEY
    instance.profile_name = utils.TEST_AWS_PROFILE

    instance.iter_regions_and_accounts(account_id, regions)

    if not account_id:
        mock_accounts.assert_called_once()
        account_id = instance.find_account_ids()
    for aws_account_id in account_id:
        if not regions:
            mock_find_regions.assert_called_with(aws_account_id)
            regions = instance.find_regions(aws_account_id)
            if not regions:
                continue
        for aws_region in regions:
            mock_get_flow_logs_ids.assert_called_with(aws_region, aws_account_id)
            flow_logs_ids = instance.get_flow_logs_ids(aws_region, aws_account_id)
            for flow_log_id in flow_logs_ids:
                mock_iter_files_in_bucket.assert_called_with(aws_account_id, aws_region, flow_log_id=flow_log_id)
                mock_maintenance.assert_called_with(aws_account_id, aws_region, flow_log_id)


@pytest.mark.parametrize('flow_log_id', [TEST_FLOW_LOG_ID, "other-id"])
@pytest.mark.parametrize('region', [utils.TEST_REGION, "invalid_region"])
def test_aws_vpc_flow_bucket_db_count_region(custom_database, region: str, flow_log_id: str):
    """Test 'db_count_region' method returns the number of rows in DB for a region.

    Parameters
    ----------
    region: str
        AWS region that may or not be in DB.
    flow_log_id: str
        Flow log ID.
    """
    utils.database_execute_script(custom_database, TEST_VPCFLOW_SCHEMA)
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket, bucket=utils.TEST_BUCKET)
    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()
    instance.db_table_name = TEST_TABLE_NAME

    expected_count = VPC_SCHEMA_COUNT if region == utils.TEST_REGION and flow_log_id == TEST_FLOW_LOG_ID else 0
    assert instance.db_count_region(utils.TEST_ACCOUNT_ID, region, flow_log_id) == expected_count


@pytest.mark.parametrize('retain_db_records, expected_deleted_days', [
    (0, ['2019/04/13']),
    (2, ['2019/04/13']),
    (3, []),
])
def test_aws_vpc_flow_bucket_db_maintenance(custom_database, retain_db_records: int, expected_deleted_days: list):
    """Test 'db_maintenance' function deletes the rows of a flow log beyond 'retain_db_records', except the ones of the
    window of the rewound marker, which the next fetch lists again."""
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket, bucket=utils.TEST_BUCKET)
    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()
    instance.db_cursor.execute(instance.sql_create_table.format(table_name=instance.db_table_name))
    instance.retain_db_records = retain_db_records

    full_prefix = instance.get_full_prefix(utils.TEST_ACCOUNT_ID, utils.TEST_REGION)
    keys = {day: f'{full_prefix}{day}/{utils.TEST_ACCOUNT_ID}_vpcflowlogs_{utils.TEST_REGION}_{TEST_FLOW_LOG_ID}_'
                 f'{day.replace("/", "")}T0945Z_c23ab7.log.gz' for day in ['2019/04/13', '2019/04/14', '2019/04/15']}
    for key in keys.values():
        instance.mark_complete(utils.TEST_ACCOUNT_ID, utils.TEST_REGION, {'Key': key}, TEST_FLOW_LOG_ID)

    instance.db_maintenance(aws_account_id=utils.TEST_ACCOUNT_ID, aws_region=utils.TEST_REGION,
                            flow_log_id=TEST_FLOW_LOG_ID)

    remaining = {row[0] for row in custom_database.execute(f'SELECT log_key FROM {instance.db_table_name}')}
    assert remaining == {key for day, key in keys.items() if day not in expected_deleted_days}


def test_aws_vpc_flow_bucket_mark_complete(custom_database):
    """Test 'mark_complete' method inserts non-processed logs into the DB."""
    utils.database_execute_script(custom_database, TEST_EMPTY_TABLE_SCHEMA)

    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket, bucket=utils.TEST_BUCKET)

    instance.reparse = True
    with patch('vpcflow.AWSVPCFlowBucket.already_processed', return_value=True), \
            patch('aws_bucket.aws_tools.debug') as mock_debug:
        instance.mark_complete(aws_account_id=utils.TEST_ACCOUNT_ID, aws_region=utils.TEST_REGION,
                               log_file={'Key': TEST_LOG_KEY}, flow_log_id=TEST_FLOW_LOG_ID)
        mock_debug.assert_called_once_with(f'+++ File already marked complete, but reparse flag set: {TEST_LOG_KEY}', 2)

    instance.reparse = False

    log_file = {'Key': TEST_LOG_KEY}

    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()
    instance.db_table_name = TEST_TABLE_NAME

    assert utils.database_execute_query(instance.db_connector,
                                        utils.SQL_COUNT_ROWS.format(table_name=instance.db_table_name)) == 0

    instance.mark_complete(aws_account_id=utils.TEST_ACCOUNT_ID, aws_region=utils.TEST_REGION,
                           log_file=log_file, flow_log_id=TEST_FLOW_LOG_ID)

    assert utils.database_execute_query(instance.db_connector,
                                        utils.SQL_COUNT_ROWS.format(table_name=instance.db_table_name)) == 1

    row = utils.database_execute_query(instance.db_connector, SQL_GET_ROW.format(table_name=instance.db_table_name))
    assert row[0] == f"{utils.TEST_BUCKET}/"
    assert row[1] == utils.TEST_ACCOUNT_ID
    assert row[2] == utils.TEST_REGION
    assert row[3] == TEST_FLOW_LOG_ID
    assert row[4] == TEST_LOG_KEY
    assert row[5] == instance.get_creation_date(log_file)


@patch('aws_bucket.aws_tools.debug')
def test_aws_vpc_flow_bucket_mark_complete_handles_exceptions_on_query_error(mock_debug, custom_database):
    """Test 'mark_complete' handles exceptions raised when trying to execute a query to the DB."""
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket, reparse=False)

    instance.db_connector = custom_database
    mocked_cursor = MagicMock()
    mocked_cursor.execute.side_effect = Exception
    instance.db_cursor = mocked_cursor

    instance.mark_complete(aws_account_id=utils.TEST_ACCOUNT_ID, aws_region=utils.TEST_REGION,
                           log_file={'Key': TEST_LOG_KEY}, flow_log_id=TEST_FLOW_LOG_ID)

    mock_debug.assert_any_call(f"+++ Error marking log {TEST_LOG_KEY} as completed: ", 2)


def test_vpcflow_import_error_exits_4():
    """Test that importing vpcflow without boto3 prints an error and exits with code 4."""
    import importlib
    import builtins
    real_import = builtins.__import__

    def mock_import(name, *args, **kwargs):
        if name == 'boto3':
            raise ImportError
        return real_import(name, *args, **kwargs)

    with patch('builtins.__import__', side_effect=mock_import), \
            patch('builtins.print') as mock_print, \
            pytest.raises(SystemExit) as e:
        import vpcflow as _vf
        importlib.reload(_vf)

    assert e.value.code == 4
    mock_print.assert_any_call('ERROR: boto3 module is required.')


@patch('vpcflow.AWSVPCFlowBucket.get_ec2_client')
def test_aws_vpc_flow_bucket_get_flow_logs_ids_returns_empty_on_value_error(mock_get_ec2_client):
    """Test get_flow_logs_ids returns [] and logs debug messages when ValueError is raised (invalid region)."""
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket)
    mock_get_ec2_client.side_effect = ValueError("invalid region")

    with patch('aws_tools.debug') as mock_debug:
        result = instance.get_flow_logs_ids('invalid-region', utils.TEST_ACCOUNT_ID)

    assert result == []
    mock_debug.assert_any_call(
        instance.empty_bucket_message_template_without_log_id.format(
            aws_account_id=utils.TEST_ACCOUNT_ID, aws_region='invalid-region'),
        msg_level=1
    )
    mock_debug.assert_any_call(
        "+++ WARNING: Check the provided region: 'invalid-region'. It's an invalid one.", msg_level=1
    )


@patch('aws_bucket.AWSLogsBucket.iter_files_in_bucket')
@patch('vpcflow.AWSVPCFlowBucket.db_maintenance')
@patch('vpcflow.AWSVPCFlowBucket.get_flow_logs_ids', return_value=['Id1'])
@patch('aws_bucket.AWSBucket.find_account_ids', return_value=[utils.TEST_ACCOUNT_ID])
@patch('aws_bucket.AWSBucket.find_regions', return_value=[])
def test_aws_vpc_flow_bucket_iter_regions_and_accounts_skips_account_when_no_regions(
        mock_find_regions, mock_accounts, mock_get_flow_logs_ids, mock_maintenance, mock_iter_files):
    """Test iter_regions_and_accounts skips an account when find_regions returns empty list."""
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket)

    instance.iter_regions_and_accounts(None, None)

    mock_iter_files.assert_not_called()
    mock_maintenance.assert_not_called()


def test_aws_vpc_flow_bucket_db_maintenance_logs_error_on_exception():
    """Test db_maintenance logs an error when an exception is raised during DB cleanup."""
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket)

    with patch.object(instance, 'db_count_region', side_effect=Exception("db error")), \
            patch('aws_tools.error') as mock_error:
        instance.db_maintenance(
            aws_account_id=utils.TEST_ACCOUNT_ID,
            aws_region=utils.TEST_REGION,
            flow_log_id=TEST_FLOW_LOG_ID
        )

    mock_error.assert_called_once_with(
        f"Failed to execute DB cleanup - AWS Account ID: {utils.TEST_ACCOUNT_ID}  "
        f"Region: {utils.TEST_REGION}: db error"
    )


def test_aws_vpc_flow_bucket_filter_bucket_files_yields_matching_flow_log_id():
    """Test _filter_bucket_files yields only files whose Key contains the flow_log_id."""
    instance = utils.get_mocked_bucket(class_=vpcflow.AWSVPCFlowBucket)

    bucket_files = [
        {'Key': 'AWSLogs/123/vpcflowlogs/us-east-1/2019/04/15/123_vpcflowlogs_us-east-1_fl-1234_file.log.gz'},
        {'Key': 'AWSLogs/123/vpcflowlogs/us-east-1/2019/04/15/123_vpcflowlogs_us-east-1_fl-9999_file.log.gz'},
        {'Key': 'AWSLogs/123/vpcflowlogs/us-east-1/2019/04/15/'},  # folder — filtered by super()
    ]

    result = list(instance._filter_bucket_files(bucket_files, flow_log_id=TEST_FLOW_LOG_ID))

    assert len(result) == 1
    assert TEST_FLOW_LOG_ID in result[0]['Key']
