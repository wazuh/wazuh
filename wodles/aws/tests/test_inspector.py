import os
import sys
from datetime import datetime, timedelta, timezone
from json import dumps, loads
from unittest.mock import patch, MagicMock

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError
from freezegun import freeze_time

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '.'))
import aws_utils as utils

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..'))
import wazuh_integration

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', 'services'))
import aws_service
import inspector

TEST_SERVICES_SCHEMA = 'schema_services_test.sql'


def mock_get_client(*args, **kwargs):
    mock_client = MagicMock()
    mock_client.list_findings.side_effect = [
        {
            'findings': [
                {'arn': 'arn1', 'schemaVersion': 123, 'service': 'inspector2'}
            ],
            'nextToken': 'tok1'
        },
        {
            'findings': [
                {'arn': 'arn2', 'schemaVersion': 123, 'service': 'inspector2'}
            ]
        }
    ]
    return mock_client


@patch('wazuh_integration.WazuhIntegration.get_sts_client')
@patch('aws_service.AWSService.__init__', side_effect=aws_service.AWSService.__init__)
def test_aws_inspector_initializes_properly(mock_aws_service, mock_sts_client):
    """Test if the instances of AWSInspector are created properly."""
    instance = utils.get_mocked_service(class_=inspector.AWSInspector)

    mock_aws_service.assert_called_once()
    assert instance.retain_db_records == 5
    assert instance.sent_events == 0


@pytest.mark.parametrize('reparse, only_logs_after, expected_start', [
    (False, '20220101', '2022-08-26T00:00:00'),
    (False, '20220901', '2022-09-01T00:00:00'),
    (True, '20220101', '2022-01-01T00:00:00'),
])
@patch('wazuh_integration.WazuhAWSDatabase.close_db')
@patch('wazuh_integration.WazuhIntegration.get_sts_client')
@patch('wazuh_integration.boto3.Session')
def test_inspector_reuses_v2_client_and_scan_history(mock_session, mock_sts, mock_close_db, custom_database,
                                                    reparse, only_logs_after, expected_start):
    """Use one v2 client for both pages and keep the existing inspector database key."""
    utils.database_execute_script(custom_database, TEST_SERVICES_SCHEMA)
    mock_sts.return_value.get_caller_identity.return_value = {'Account': utils.TEST_ACCOUNT_ID}
    client = mock_session.return_value.client
    client.return_value.list_findings.side_effect = [{'findings': [], 'nextToken': 'page2'}, {'findings': []}]
    params = utils.get_aws_service_parameters(region=utils.TEST_REGION, reparse=reparse,
                                              only_logs_after=only_logs_after, service_endpoint=utils.TEST_SERVICE_ENDPOINT)

    # get_mocked_service patches get_client, which would hide the SDK service name.
    with patch('wazuh_integration.sqlite3.connect', return_value=custom_database), \
            patch('wazuh_integration.utils.find_wazuh_path', return_value=utils.TEST_WAZUH_PATH), \
            patch('wazuh_integration.utils.get_wazuh_version', return_value=utils.WAZUH_VERSION):
        instance = inspector.AWSInspector(**params)
        instance.get_alerts()

    client.assert_called_once_with(service_name='inspector2', endpoint_url=utils.TEST_SERVICE_ENDPOINT,
                                   **instance.connection_config)
    assert mock_session.call_args.kwargs['region_name'] == utils.TEST_REGION
    first, second = client.return_value.list_findings.call_args_list
    window = first.kwargs['filterCriteria']['updatedAt'][0]
    assert window['startInclusive'] == expected_start
    assert second.kwargs['filterCriteria'] == first.kwargs['filterCriteria']
    assert second.kwargs['nextToken'] == 'page2'

    rows = custom_database.execute(
        'SELECT service_name, scan_date FROM aws_services WHERE aws_account_id = ? AND aws_region = ? '
        'ORDER BY scan_date DESC', (utils.TEST_ACCOUNT_ID, utils.TEST_REGION)
    ).fetchall()
    assert len(rows) == instance.retain_db_records
    assert {name for name, _ in rows} == {'inspector'}
    assert datetime.fromisoformat(rows[0][1]) == datetime.fromisoformat(window['endInclusive'])


@pytest.mark.parametrize('errors, expected_tokens', [
    ((), ['TOKEN1', 'TOKEN2']),
    (('ExpiredToken',), ['TOKEN1', 'TOKEN1', 'TOKEN2']),
    (('ExpiredTokenException',), ['TOKEN1', 'TOKEN1', 'TOKEN2']),
    (('ExpiredToken', 'ExpiredToken'), ['TOKEN1', 'TOKEN1', 'TOKEN2']),
    (('AccessDenied',), ['TOKEN1', 'TOKEN1']),
])
@patch('wazuh_integration.WazuhAWSDatabase.close_db')
@patch('wazuh_integration.WazuhIntegration.send_msg')
def test_inspector_role_refresh_during_pagination(mock_send, mock_close, custom_database, errors, expected_tokens):
    """Refresh the role on the same client and advance the scan only after both pages succeed."""
    utils.database_execute_script(custom_database, TEST_SERVICES_SCHEMA)
    history = 'SELECT * FROM aws_services ORDER BY service_name, aws_account_id, aws_region, scan_date'
    before = custom_database.execute(history).fetchall()
    params = utils.get_aws_service_parameters(region=utils.TEST_REGION, iam_role_arn=utils.TEST_IAM_ROLE_ARN,
                                              iam_role_duration=900, only_logs_after='20220101')
    session = boto3.Session
    base_session = MagicMock()
    sts = base_session.client.return_value
    sts.get_caller_identity.return_value = {'Account': utils.TEST_ACCOUNT_ID}
    requests = []
    page_errors = iter(errors)

    def send(request, **kwargs):
        page = loads(request.body).get('nextToken')
        requests.append((page, request.headers['X-Amz-Security-Token'].decode()))
        if len(requests) == 1:
            if not errors:
                # Enter the advisory refresh window of the 900-second session.
                clock.tick(timedelta(seconds=700))
            body = {'findings': [{'findingArn': 'first'}], 'nextToken': 'page2'}
        elif code := next(page_errors, None):
            return AWSResponse(request.url, 403, {'x-amzn-errortype': code},
                               MagicMock(stream=lambda: iter([dumps({'message': code}).encode()])))
        else:
            body = {'findings': [{'findingArn': 'second'}]}
        return AWSResponse(request.url, 200, {}, MagicMock(stream=lambda: iter([dumps(body).encode()])))

    # Keep botocore signing and retry handlers active, replacing STS and the HTTP transport.
    with freeze_time('2023-01-01') as clock, \
            patch('wazuh_integration.sqlite3.connect', return_value=custom_database), \
            patch('wazuh_integration.utils.find_wazuh_path', return_value=utils.TEST_WAZUH_PATH), \
            patch('wazuh_integration.utils.get_wazuh_version', return_value=utils.WAZUH_VERSION), \
            patch('botocore.httpsession.URLLib3Session.send', side_effect=send), \
            patch('wazuh_integration.WazuhIntegration.default_config', return_value={}), \
            patch('wazuh_integration.boto3.Session',
                  side_effect=lambda **kw: session(**kw) if 'botocore_session' in kw else base_session):
        sts.assume_role.side_effect = [
            {'Credentials': {'AccessKeyId': f'AK{i}', 'SecretAccessKey': f'SK{i}', 'SessionToken': f'TOKEN{i}',
                             'Expiration': datetime.now(timezone.utc) + timedelta(seconds=900 * i)}}
            for i in (1, 2)
        ]
        instance = inspector.AWSInspector(**params)
        failed = len(errors) == 2 or errors == ('AccessDenied',)
        if failed:
            with pytest.raises(ClientError) as exc:
                instance.get_alerts()
            assert exc.value.response['Error']['Code'] == errors[-1]
            assert custom_database.execute(history).fetchall() == before
        else:
            instance.get_alerts()
            assert custom_database.execute(history).fetchall() != before

    assert sts.assume_role.call_count == len(set(expected_tokens))
    assert requests == [(None, expected_tokens[0])] + [('page2', token) for token in expected_tokens[1:]]
    events = [call.args[0]['aws'] for call in mock_send.call_args_list]
    assert [event['findingArn'] for event in events] == (['first'] if failed else ['first', 'second'])
    assert all(event['source'] == 'inspector2' for event in events)


@pytest.mark.parametrize('reparse', [True, False])
@pytest.mark.parametrize('only_logs_after', [utils.TEST_ONLY_LOGS_AFTER, None])
@patch('wazuh_integration.WazuhAWSDatabase.init_db')
@patch('wazuh_integration.WazuhAWSDatabase.close_db')
@patch('inspector.aws_tools.debug')
@patch('wazuh_integration.WazuhIntegration.get_sts_client')
@patch('wazuh_integration.WazuhIntegration.send_msg')
@patch.object(inspector.AWSInspector, 'get_client', mock_get_client)
def test_aws_inspector_get_alerts(mock_send_msg, mock_sts_client, mock_debug, mock_init_db, mock_close_db,
                                  only_logs_after, reparse, custom_database):
    """Test 'get_alerts' method sends the collected events and updates the DB accordingly."""
    utils.database_execute_script(custom_database, TEST_SERVICES_SCHEMA)

    instance = utils.get_mocked_service(class_=inspector.AWSInspector,
                                        reparse=reparse, only_logs_after=only_logs_after, region=utils.TEST_REGION)

    instance.account_id = utils.TEST_ACCOUNT_ID

    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()

    instance.get_alerts()

    last_scan_date = utils.database_execute_query(custom_database,
                                                  instance.sql_find_last_scan.format(table_name=instance.db_table_name),
                                                  {
                                                      'service_name': instance.service_name,
                                                      'aws_account_id': instance.account_id,
                                                      'aws_region': instance.region}
                                                  )

    assert datetime.strptime(last_scan_date.split(' ')[0], "%Y-%m-%d").strftime("%Y%m%d") == datetime.now(timezone.utc).strftime(
        "%Y%m%d")


@pytest.mark.parametrize('region', inspector.INSPECTOR_V2_REGIONS)
@patch('wazuh_integration.WazuhAWSDatabase.init_db')
@patch('wazuh_integration.WazuhAWSDatabase.close_db')
@patch('inspector.aws_tools.debug')
@patch('wazuh_integration.WazuhIntegration.get_sts_client')
@patch('wazuh_integration.WazuhIntegration.send_msg')
@patch.object(inspector.AWSInspector, 'get_client', mock_get_client)
def test_aws_inspector_v2_get_alerts(mock_send_msg, mock_sts_client, mock_debug, mock_init_db, mock_close_db,
                                     region, custom_database):
    """Test 'get_alerts' for Inspector v2 to ensure proper handling."""
    utils.database_execute_script(custom_database, TEST_SERVICES_SCHEMA)

    instance = utils.get_mocked_service(class_=inspector.AWSInspector, region=region)
    instance.account_id = utils.TEST_ACCOUNT_ID

    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()

    instance.get_alerts()

    last_scan_date = utils.database_execute_query(
        custom_database,
        instance.sql_find_last_scan.format(table_name=instance.db_table_name),
        {
            'service_name': instance.service_name,
            'aws_account_id': instance.account_id,
            'aws_region': instance.region
        }
    )
    assert datetime.strptime(last_scan_date.split(' ')[0], "%Y-%m-%d").strftime("%Y%m%d") == datetime.now(timezone.utc).strftime("%Y%m%d")


@patch('wazuh_integration.WazuhAWSDatabase.init_db')
@patch('wazuh_integration.WazuhAWSDatabase.close_db')
@patch('wazuh_integration.WazuhIntegration.send_msg')
@patch('wazuh_integration.WazuhIntegration.get_sts_client')
@patch('inspector.aws_tools.debug')
def test_aws_inspector_v2_get_alerts_logs_no_findings_when_sent_events_v2_is_zero(
        mock_debug, mock_sts_client, mock_send_msg, mock_close_db, mock_init_db, custom_database):
    """Test get_alerts logs 'No findings' message when InspectorV2 returns 0 findings."""
    utils.database_execute_script(custom_database, TEST_SERVICES_SCHEMA)
    region = inspector.INSPECTOR_V2_REGIONS[-1]

    instance = utils.get_mocked_service(class_=inspector.AWSInspector, region=region)
    instance.account_id = utils.TEST_ACCOUNT_ID
    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()

    instance.client.list_findings.return_value = {'findings': []}
    instance.get_alerts()

    mock_debug.assert_any_call(
        f"+++ [InspectorV2] No findings with recent updates in the specified time range", 1)


@patch('wazuh_integration.WazuhAWSDatabase.init_db')
@patch('wazuh_integration.WazuhAWSDatabase.close_db')
@patch('wazuh_integration.WazuhIntegration.send_msg')
@patch('wazuh_integration.WazuhIntegration.get_sts_client')
@patch('inspector.aws_tools.debug')
def test_aws_inspector_get_alerts_logs_no_new_events_when_nothing_sent(
        mock_debug, mock_sts_client, mock_send_msg, mock_close_db, mock_init_db, custom_database):
    """Test get_alerts logs 'no new events' when sent_events is 0 (V2 returns nothing)."""
    utils.database_execute_script(custom_database, TEST_SERVICES_SCHEMA)
    region = inspector.INSPECTOR_V2_REGIONS[0]

    instance = utils.get_mocked_service(class_=inspector.AWSInspector, region=region)
    instance.account_id = utils.TEST_ACCOUNT_ID
    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()

    instance.client.list_findings.return_value = {'findings': []}
    instance.get_alerts()

    mock_debug.assert_any_call(
        f'+++ There are no new events in the "{region}" region', 1)


@patch('wazuh_integration.WazuhIntegration.send_msg')
@patch('wazuh_integration.WazuhIntegration.get_sts_client')
@patch('inspector.aws_tools.debug')
def test_aws_inspector_v2_get_alerts_inspector_v2_skips_event_matching_discard_field(
        mock_debug, mock_sts_client, mock_send_msg):
    """Test get_alerts_inspector_v2 skips a finding when event_should_be_skipped returns True."""
    instance = utils.get_mocked_service(
        class_=inspector.AWSInspector,
        region=inspector.INSPECTOR_V2_REGIONS[0],
        discard_field='severity',
        discard_regex='LOW'
    )

    instance.client.list_findings.return_value = {
        'findings': [{'severity': 'LOW', 'findingArn': 'arn:low'}]
    }

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    instance.get_alerts_inspector_v2(now, now)

    mock_send_msg.assert_not_called()
    mock_debug.assert_any_call(
        f'+++ [InspectorV2] The "LOW" regex found a match in the '
        f'"severity" field. The event will be skipped.', 2)
