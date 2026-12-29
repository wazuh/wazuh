# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import copy
import gzip
import io
import os
import socket
import sqlite3
import sys
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from json import dumps
from unittest.mock import MagicMock, patch, call

import pytest
from botocore import config
from botocore.awsrequest import AWSResponse
from freezegun import freeze_time

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '.'))
import aws_utils as utils

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..'))
import wazuh_integration
import aws_tools

TEST_METADATA_SCHEMA = "schema_metadata_test.sql"
TEST_METADATA_DEPRECATED_TABLES_SCHEMA = "schema_metadata_deprecated_tables_test.sql"
METADATA_TABLE_NAME = 'metadata'
DB_TABLENAME = "test_table"


@pytest.mark.parametrize('settings, message', [
    ('host=\nusername=user\npassword=example', 'requires a proxy host'),
    ('username=example', 'username and password'),
    ('password=example', 'username and password'),
    ('username=example\npassword=', 'username and password'),
    ('username=démo\npassword=example', 'ASCII'),
    ('username=example\npassword=päss', 'ASCII'),
    ('username=dept:example\npassword=sample', 'username must not contain a colon'),
    ('port=example', 'Invalid proxy port'),
    ('host=[example]', 'Invalid proxy host'),
])
def test_invalid_profile_proxy_settings(tmp_path, monkeypatch, settings, message):
    """Report only the reason for an invalid proxy, preserving the config error exit code."""
    path = tmp_path / 'config'
    options = dict(host='proxy.invalid')
    options.update(line.split('=', 1) for line in settings.splitlines())
    path.write_text('[profile dev]\n' + ''.join(f'dev.proxy.{k}={v}\n' for k, v in options.items()))
    monkeypatch.setattr(aws_tools, 'DEFAULT_AWS_CONFIG_PATH', str(path))
    with patch.object(aws_tools, 'error') as error, pytest.raises(SystemExit) as exc:
        wazuh_integration.WazuhIntegration.default_config('dev')
    assert exc.value.code == 17
    error.assert_called_once()
    assert message in error.call_args.args[0]
    assert 'example' not in error.call_args.args[0]


def get_sts_role_assumption(session: int, expires_in: int) -> dict:
    """Return an AssumeRole response whose credentials are numbered after the session and expire in the given
    seconds."""
    return {'Credentials': {'AccessKeyId': f'AK{session}', 'SecretAccessKey': f'SK{session}',
                            'SessionToken': f'TOKEN{session}',
                            'Expiration': datetime.now(timezone.utc) + timedelta(seconds=expires_in)}}


@patch('wazuh_integration.WazuhIntegration.get_client')
@patch('wazuh_integration.utils.find_wazuh_path', return_value=utils.TEST_WAZUH_PATH)
@patch('wazuh_integration.utils.get_wazuh_version')
def test_wazuh_integration_initializes_properly(mock_version, mock_path, mock_client):
    """Test if the instances of WazuhIntegration are created properly."""

    args = utils.get_wazuh_integration_parameters()
    integration = wazuh_integration.WazuhIntegration(**args)
    mock_path.assert_called_once()
    mock_version.assert_called_once()
    assert integration.wazuh_path == utils.TEST_WAZUH_PATH
    assert integration.wazuh_queue == os.path.join(integration.wazuh_path, utils.QUEUE_PATH)
    assert integration.wazuh_wodle == os.path.join(integration.wazuh_path, utils.WODLE_PATH)
    mock_client.assert_called_with(access_key=args["access_key"], secret_key=args["secret_key"],
                                   profile=args["profile"], iam_role_arn=args["iam_role_arn"],
                                   service_name=args["service_name"], region=args["region"],
                                   sts_endpoint=args["sts_endpoint"], service_endpoint=args["service_endpoint"],
                                   iam_role_duration=args["iam_role_duration"], external_id=args["external_id"])

    assert integration.default_date == datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0,
                                                                 tzinfo=timezone.utc)


@pytest.mark.parametrize('discard_regex, text, expected', [
    (None, 'None', False),
    (None, 'any event', False),
    ('^drop', 'drop this event', True),
    ('^drop', 'keep this event', False),
], ids=['no-regex-none-text', 'no-regex-any-text', 'regex-match', 'regex-no-match'])
def test_wazuh_integration_text_event_should_be_skipped(discard_regex, text, expected):
    """Test 'text_event_should_be_skipped' only discards plain-text events when a discard regex is configured."""
    integration = utils.get_mocked_wazuh_integration(discard_regex=discard_regex)

    if discard_regex is None:
        assert integration.discard_regex is None
    else:
        assert integration.discard_regex.pattern == discard_regex
    assert integration.text_event_should_be_skipped(text) is expected


@pytest.mark.parametrize('discard_field, discard_regex, event, expected', [
    (None, None, {'source': 'drop'}, False),
    ('source', None, {'source': 'drop'}, False),
    ('source', '^drop', {'source': 'drop'}, True),
    ('source', '^drop', {'source': 'keep'}, False),
    ('detail.source', '^drop', {'detail': {'source': 'drop'}}, True),
    ('detail.source', '^drop', {'detail': {'other': 'drop'}}, False),
    ('detail.source', '^drop', {'detail': [{'source': 'keep'}, {'source': 'drop'}]}, True),
    ('source', '^drop', {'source': ['keep', 'drop']}, True),
    ('source', '^drop', {'source': 1}, False),
    ('source', '^drop', 'drop', False),
], ids=['no-config', 'no-regex', 'match', 'no-match', 'nested-match', 'nested-missing', 'list-of-objects-match',
        'list-of-values-match', 'non-string-value', 'non-dict-event'])
def test_wazuh_integration_event_should_be_skipped(discard_field, discard_regex, event, expected):
    """Test 'event_should_be_skipped' only discards JSON events whose discard field matches the discard regex."""
    integration = utils.get_mocked_wazuh_integration(discard_field=discard_field, discard_regex=discard_regex)

    assert bool(integration.event_should_be_skipped(event)) is expected


def nested_list(depth: int) -> list:
    """Return a list nested `depth` levels deep, built without recursion."""
    result = []
    for _ in range(depth - 1):
        result = [result]
    return result


@pytest.mark.parametrize('discard_field, event', [
    ('source', nested_list(1000)),
    ('detail.source', {'detail': nested_list(1000)}),
], ids=['top-level', 'nested-field'])
def test_wazuh_integration_event_should_be_skipped_keeps_events_too_deep_to_check(discard_field, event):
    """Test 'event_should_be_skipped' keeps an event nested too deeply to check the discard field instead of raising."""
    integration = utils.get_mocked_wazuh_integration(discard_field=discard_field, discard_regex='^drop')

    assert integration.event_should_be_skipped(event) is False


@patch('wazuh_integration.config')
@pytest.mark.parametrize('file_exists, options, retry_attempts, retry_mode',
                         [(True, [aws_tools.RETRY_ATTEMPTS_KEY, aws_tools.RETRY_MODE_BOTO_KEY], 5, 'standard'),
                          (True, ['other_option'], None, None),
                          (False, None, None, None)]
                         )
def test_default_config(mock_boto_config, file_exists, options, retry_attempts, retry_mode):
    """Test if `default_config` function returns the Wazuh default Retry configuration if there is no user-defined
    configuration.

    Parameters
    ----------
    file_exists : bool
        The value to be returned by the mocked config reader call.
    options: list[str]
        List of options that can be found in an AWS config file.
    retry_attempts: int or None
        Number of attempts to set in the retries' configuration. None for when the retry_attempt option is not declared
        in the AWS config file.
    retry_mode: str or None
        Mode to set in the retries' configuration. None for when the retry_mode option is not declared in
        the AWS config file.
    """
    profile = utils.TEST_AWS_PROFILE
    with patch('wazuh_integration.path.exists', return_value=file_exists):
        if file_exists:
            with patch('aws_tools.get_aws_config_params') as mock_get_config, \
                    patch('aws_tools.set_profile_dict_config'):
                mock_config = MagicMock()
                mock_get_config.return_value = mock_config

                mock_config.options.return_value = options + ['region']
                mock_config.get.side_effect = lambda prof, opt: (
                    'us-east-1' if opt == 'region' else
                    str(retry_attempts) if opt == aws_tools.RETRY_ATTEMPTS_KEY and retry_attempts is not None else
                    retry_mode if opt == aws_tools.RETRY_MODE_BOTO_KEY else
                    None
                )

                profile_config = {option: mock_config.get(profile, option) for option in mock_config.options()}
                config = wazuh_integration.WazuhIntegration.default_config(profile=utils.TEST_AWS_PROFILE)

            if aws_tools.RETRY_ATTEMPTS_KEY in profile_config or aws_tools.RETRY_MODE_CONFIG_KEY in profile_config:
                retries = {
                        aws_tools.RETRY_ATTEMPTS_KEY: retry_attempts,
                        aws_tools.RETRY_MODE_BOTO_KEY: retry_mode
                    }
            else:
                retries = wazuh_integration.WAZUH_DEFAULT_RETRY_CONFIGURATION

            assert config['config'].retries == retries
        else:
            config = wazuh_integration.WazuhIntegration.default_config(profile=utils.TEST_AWS_PROFILE)

            mock_boto_config.Config.assert_called_with(retries=wazuh_integration.WAZUH_DEFAULT_RETRY_CONFIGURATION)
            assert 'config' in config
            assert config['config'] == mock_boto_config.Config(
                retries=wazuh_integration.WAZUH_DEFAULT_RETRY_CONFIGURATION)


@pytest.mark.parametrize('access_key, secret_key, profile', [
    (utils.TEST_ACCESS_KEY, utils.TEST_SECRET_KEY, None),
    (utils.TEST_ACCESS_KEY, None, None),
    (None, utils.TEST_SECRET_KEY, None),
    (None, None, utils.TEST_AWS_PROFILE),
    (None, None, utils.TEST_AWS_PROFILE),
])
@pytest.mark.parametrize('region', list(wazuh_integration.DEFAULT_GOV_REGIONS) + ['us-east-1', None])
@pytest.mark.parametrize('service_name', list(wazuh_integration.SERVICES_REQUIRING_REGION) + ['other'])
def test_wazuh_integration_get_client_authentication(access_key, secret_key, profile, region, service_name):
    """Test `get_client` function uses the different authentication parameters properly.

    Parameters
    ----------
    access_key : str
        Access key value.
    secret_key : str
        Secret key value.
    profile : str
        AWS profile name.
    region : str
        Region name.
    service_name : str
        Name of the service.
    """
    kwargs = utils.get_wazuh_integration_parameters(access_key=access_key, secret_key=secret_key, profile=profile,
                                                    region=region, service_name=service_name, iam_role_arn=None)
    expected_conn_args = {}
    if access_key and secret_key:
        expected_conn_args['aws_access_key_id'] = access_key
        expected_conn_args['aws_secret_access_key'] = secret_key

    if profile:
        expected_conn_args['profile_name'] = profile
    expected_conn_args['region_name'] = None

    if region and service_name in wazuh_integration.SERVICES_REQUIRING_REGION:
        expected_conn_args['region_name'] = region
    else:
        expected_conn_args['region_name'] = region if region in wazuh_integration.DEFAULT_GOV_REGIONS else None

    with patch('wazuh_integration.utils.find_wazuh_path', return_value=utils.TEST_WAZUH_PATH), \
            patch('wazuh_integration.utils.get_wazuh_version', return_value=utils.WAZUH_VERSION), \
            patch('wazuh_integration.boto3.Session') as mock_boto:
        wazuh_integration.WazuhIntegration(**kwargs)
        mock_boto.assert_called_with(**expected_conn_args)


@pytest.mark.parametrize('external_id', [utils.TEST_EXTERNAL_ID, None])
@pytest.mark.parametrize('iam_role_arn', [utils.TEST_IAM_ROLE_ARN, None])
@pytest.mark.parametrize('service_name', ["cloudTrail", "cloudwatchlogs"])
def test_wazuh_integration_get_client(iam_role_arn, service_name, external_id):
    """Test `get_client` function creates a valid client object both when an IAM Role is provided and when it's not.

    Parameters
    ----------
    iam_role_arn : str
        IAM Role.
    service_name : str
        Name of the service.
    external_id : str
        External ID primarily used for Security Lake.
    """
    kwargs = utils.get_wazuh_integration_parameters(access_key=None, secret_key=None, profile=None,
                                                    sts_endpoint=utils.TEST_SERVICE_ENDPOINT,
                                                    service_endpoint=utils.TEST_SERVICE_ENDPOINT,
                                                    service_name=service_name, iam_role_arn=iam_role_arn,
                                                    iam_role_duration=utils.TEST_IAM_ROLE_DURATION,
                                                    external_id=external_id)
    service_name = "logs" if service_name == "cloudwatchlogs" else service_name
    conn_kwargs = {'region_name': None}
    assume_role_kwargs = {'RoleArn': iam_role_arn, 'RoleSessionName': 'WazuhLogParsing',
                          'DurationSeconds': utils.TEST_IAM_ROLE_DURATION}
    if external_id:
        assume_role_kwargs['ExternalId'] = external_id

    mock_boto_session = MagicMock()
    mock_sts_session = MagicMock()
    mock_sts_client = MagicMock()
    mock_boto_session.client.return_value = mock_sts_client
    mock_sts_client.assume_role.return_value = get_sts_role_assumption(1, utils.TEST_IAM_ROLE_DURATION)

    with patch('wazuh_integration.utils.find_wazuh_path', return_value=utils.TEST_WAZUH_PATH), \
            patch('wazuh_integration.utils.get_wazuh_version', return_value=utils.WAZUH_VERSION), \
            patch('wazuh_integration.boto3.Session', side_effect=[mock_boto_session, mock_sts_session]) as mock_session:
        instance = wazuh_integration.WazuhIntegration(**kwargs)

        if iam_role_arn:
            assert mock_session.call_args_list[0] == call(**conn_kwargs)
            sts_session_kwargs = mock_session.call_args_list[1].kwargs
            assert sts_session_kwargs['region_name'] is None
            role_credentials = sts_session_kwargs['botocore_session'].get_credentials()
            assert isinstance(role_credentials, wazuh_integration.RoleCredentials)
            assert tuple(role_credentials.get_frozen_credentials()) == ('AK1', 'SK1', 'TOKEN1')
            mock_boto_session.client.assert_called_with(service_name='sts', endpoint_url=utils.TEST_SERVICE_ENDPOINT,
                                                        **instance.connection_config)
            mock_sts_client.assume_role.assert_called_once_with(**assume_role_kwargs)
            mock_sts_session.client.assert_called_with(service_name=service_name,
                                                       endpoint_url=utils.TEST_SERVICE_ENDPOINT,
                                                       **instance.connection_config)
            mock_sts_session.client.return_value.meta.events.register.assert_called_once_with(
                'needs-retry', role_credentials.retry_on_expired_token)
        else:
            mock_session.assert_called_with(**conn_kwargs)
            mock_boto_session.client.assert_called_with(service_name=service_name,
                                                        endpoint_url=utils.TEST_SERVICE_ENDPOINT,
                                                        **instance.connection_config)


def test_wazuh_integration_get_client_handles_exceptions_on_botocore_error():
    """Test `get_client` function handles exceptions as expected."""
    mock_boto_session = MagicMock()
    mock_boto_session.client.side_effect = wazuh_integration.exceptions.ClientError({'Error': {'Code': 1}},
                                                                                             'operation')

    with patch('wazuh_integration.utils.find_wazuh_path', return_value=utils.TEST_WAZUH_PATH), \
            patch('wazuh_integration.utils.get_wazuh_version', return_value=utils.WAZUH_VERSION), \
            patch('wazuh_integration.boto3.Session', return_value=mock_boto_session):
        with pytest.raises(SystemExit) as e:
            wazuh_integration.WazuhIntegration(**utils.get_wazuh_integration_parameters())
        assert e.value.code == utils.INVALID_CREDENTIALS_ERROR_CODE


def get_role_client(service_name: str, sts_role_assumptions: list, iam_role_duration: int = None,
                    status_codes: list = None):
    """Create a real botocore client with `get_client` and an IAM Role, without reaching AWS.

    Parameters
    ----------
    service_name : str
        Name of the service.
    sts_role_assumptions : list
        Responses of the mocked AssumeRole calls.
    iam_role_duration : int
        Duration of the role session.
    status_codes : list
        HTTP status codes of the responses to the client requests: 200, 400 for an expired token or 403 for an
        access denied.

    Returns
    -------
    tuple
        The client, the mocked AssumeRole call, and the session token each request was signed with.
    """
    with patch('wazuh_integration.utils.find_wazuh_path', return_value=utils.TEST_WAZUH_PATH), \
            patch('wazuh_integration.utils.get_wazuh_version', return_value=utils.WAZUH_VERSION), \
            patch('wazuh_integration.WazuhIntegration.get_client'):
        instance = wazuh_integration.WazuhIntegration(**utils.get_wazuh_integration_parameters())
    retries = copy.deepcopy(wazuh_integration.WAZUH_DEFAULT_RETRY_CONFIGURATION)
    instance.connection_config = {'config': config.Config(region_name=utils.TEST_REGION, retries=retries)}
    mock_boto_session = MagicMock()
    mock_boto_session.client.return_value.assume_role.side_effect = sts_role_assumptions
    boto3_session = wazuh_integration.boto3.Session
    with patch('wazuh_integration.boto3.Session',
               side_effect=lambda **kwargs: boto3_session(**kwargs) if 'botocore_session' in kwargs
               else mock_boto_session):
        client = instance.get_client(access_key=None, secret_key=None, profile=None,
                                     iam_role_arn=utils.TEST_IAM_ROLE_ARN, service_name=service_name,
                                     iam_role_duration=iam_role_duration)

    session_tokens = []
    status_codes = list(status_codes or [])

    def send(request, **kwargs):
        session_tokens.append(request.headers['X-Amz-Security-Token'].decode())
        status_code = status_codes.pop(0) if status_codes else 200
        # SQS uses the JSON or the query protocol depending on the botocore version, S3 uses REST-XML
        protocol = client.meta.service_model.protocol
        error_code = {400: 'ExpiredToken', 403: 'AccessDenied'}.get(status_code)
        error = f'<Error><Code>{error_code}</Code><Message>{error_code}</Message></Error>'
        if status_code == 200:
            body, headers = b'{}' if protocol == 'json' else b'<Response/>', {}
        elif protocol == 'json':
            body = dumps({'__type': f'com.amazon.coral.service#{error_code}', 'message': error_code}).encode()
            headers = {'x-amzn-query-error': f'{error_code};Sender'}
        else:
            body = (error if protocol == 'rest-xml' else f'<ErrorResponse>{error}</ErrorResponse>').encode()
            headers = {}
        return AWSResponse(request.url, status_code, headers, MagicMock(stream=lambda: iter([body])))

    client.meta.events.register('before-send', send)
    return client, mock_boto_session.client.return_value.assume_role, session_tokens


def send_request(client, service_name: str):
    """Send a request of the subscriber with the given client."""
    if service_name == 'sqs':
        client.delete_message(QueueUrl='https://sqs.us-east-1.amazonaws.com/123455678912/queue', ReceiptHandle='h')
    else:
        client.get_object(Bucket=utils.TEST_BUCKET, Key='key')


@pytest.mark.parametrize('windows_as_arguments', [True, False])
@pytest.mark.parametrize('iam_role_duration, refresh_window', [(900, 300), (1300, 433), (3600, 900), (None, 900)])
def test_wazuh_integration_get_client_refreshes_role_session_before_it_expires(iam_role_duration, refresh_window,
                                                                               windows_as_arguments):
    """Test `get_client` returns a client which assumes the role again once its session is about to expire, and not
    before, even if the session is shorter than botocore's default refresh window.

    Parameters
    ----------
    iam_role_duration : int
        Duration of the role session.
    refresh_window : int
        Seconds before the end of the session in which it is refreshed.
    windows_as_arguments : bool
        Whether botocore takes the refresh windows as arguments (since 1.34.0).
    """
    if windows_as_arguments and not wazuh_integration.REFRESH_WINDOWS_AS_ARGUMENTS:
        pytest.skip('botocore older than 1.34.0')
    session_duration = iam_role_duration or 3600
    with freeze_time(datetime.now(timezone.utc)) as frozen_time, \
            patch('wazuh_integration.REFRESH_WINDOWS_AS_ARGUMENTS', windows_as_arguments):
        client, mock_assume_role, session_tokens = get_role_client(
            's3', [get_sts_role_assumption(1, session_duration), get_sts_role_assumption(2, session_duration)],
            iam_role_duration)
        send_request(client, 's3')
        frozen_time.tick(timedelta(seconds=session_duration - refresh_window - 1))
        send_request(client, 's3')
        assert mock_assume_role.call_count == 1
        frozen_time.tick(timedelta(seconds=2))
        send_request(client, 's3')

    assert mock_assume_role.call_count == 2
    assert session_tokens == ['TOKEN1', 'TOKEN1', 'TOKEN2']


@pytest.mark.parametrize('service_name', ['sqs', 's3'])
def test_wazuh_integration_get_client_retries_once_when_role_session_expired(service_name):
    """Test the client returned by `get_client` assumes the role again and retries a request refused for an expired
    token, even if its local expiration had not been reached, and keeps using the new session afterwards.

    Parameters
    ----------
    service_name : str
        Name of the service.
    """
    client, mock_assume_role, session_tokens = get_role_client(
        service_name, [get_sts_role_assumption(1, 900), get_sts_role_assumption(2, 900)], 900, status_codes=[400])
    send_request(client, service_name)
    send_request(client, service_name)

    assert mock_assume_role.call_count == 2
    assert session_tokens == ['TOKEN1', 'TOKEN2', 'TOKEN2']


@pytest.mark.parametrize('service_name', ['sqs', 's3'])
def test_wazuh_integration_get_client_does_not_retry_other_errors(service_name):
    """Test the client returned by `get_client` neither assumes the role again nor retries a request refused for a
    reason other than an expired token.

    Parameters
    ----------
    service_name : str
        Name of the service.
    """
    client, mock_assume_role, session_tokens = get_role_client(
        service_name, [get_sts_role_assumption(1, 900), get_sts_role_assumption(2, 900)], 900, status_codes=[403])
    with pytest.raises(wazuh_integration.exceptions.ClientError, match='AccessDenied'):
        send_request(client, service_name)

    assert mock_assume_role.call_count == 1
    assert session_tokens == ['TOKEN1']


@pytest.mark.parametrize('service_name', ['sqs', 's3'])
def test_wazuh_integration_get_client_does_not_retry_twice_when_role_session_expired(service_name):
    """Test the client returned by `get_client` raises the error of a request refused for an expired token after
    retrying it once with a new session.

    Parameters
    ----------
    service_name : str
        Name of the service.
    """
    client, mock_assume_role, session_tokens = get_role_client(
        service_name, [get_sts_role_assumption(session, 900) for session in (1, 2, 3)], 900,
        status_codes=[400, 400, 400])
    with pytest.raises(wazuh_integration.exceptions.ClientError, match='ExpiredToken'):
        send_request(client, service_name)

    assert mock_assume_role.call_count == 2
    assert session_tokens == ['TOKEN1', 'TOKEN2']


@pytest.mark.parametrize('access_key, secret_key, profile', [
    (utils.TEST_ACCESS_KEY, utils.TEST_SECRET_KEY, None),
    (utils.TEST_ACCESS_KEY, None, None),
    (None, utils.TEST_SECRET_KEY, None),
    (None, None, utils.TEST_AWS_PROFILE),
    (None, None, utils.TEST_AWS_PROFILE),
])
def test_wazuh_integration_get_sts_client(access_key, secret_key, profile):
    """Test `get_sts_client` function uses the expected configuration for the session and the client while returning a
    valid sts client object.

    Parameters
    ----------
    access_key : str
        Access key value.
    secret_key : str
        Secret key value.
    profile : str
        AWS profile name.
    """
    instance = utils.get_mocked_wazuh_integration(access_key=access_key, secret_key=secret_key, profile=profile)
    expected_conn_args = {}
    if access_key and secret_key:
        expected_conn_args['aws_access_key_id'] = access_key
        expected_conn_args['aws_secret_access_key'] = secret_key

    if profile:
        expected_conn_args['profile_name'] = profile

    mock_session = MagicMock()
    with patch('wazuh_integration.boto3.Session', return_value=mock_session) as mock_boto:
        sts_client = instance.get_sts_client(access_key=access_key, secret_key=secret_key, profile=profile)
        mock_boto.assert_called_with(**expected_conn_args)
        mock_session.client.assert_called_with(service_name='sts', **instance.connection_config)
        assert sts_client == mock_session.client()


def test_wazuh_integration_get_sts_client_handles_exceptions_when_invalid_creds_provided():
    """Test `get_sts_client` function handles invalid credentials exception as expected."""
    mock_boto_session = MagicMock()
    mock_boto_session.client.side_effect = wazuh_integration.exceptions.ClientError({'Error': {'Code': 1}},
                                                                                             'operation')

    instance = utils.get_mocked_wazuh_integration(access_key=None, secret_key=None, profile=None)

    with patch('wazuh_integration.boto3.Session', return_value=mock_boto_session):
        with pytest.raises(SystemExit) as e:
            instance.get_sts_client(access_key=None, secret_key=None, profile=None)
        assert e.value.code == utils.INVALID_CREDENTIALS_ERROR_CODE


@pytest.mark.parametrize("dump_json", [True, False])
def test_wazuh_integration_send_msg(dump_json):
    """Test `send_msg` function build the message using the expected format and sends it to the appropriate socket.

    Parameters
    ----------
    dump_json : bool
        Determine if the message should be dumped first.
    """
    instance = utils.get_mocked_wazuh_integration()
    msg = dumps(utils.TEST_MESSAGE) if dump_json else utils.TEST_MESSAGE
    with patch('wazuh_integration.socket.socket') as mock_socket:
        m = MagicMock()
        mock_socket.return_value = m
        instance.send_msg(utils.TEST_MESSAGE, dump_json=dump_json)
        mock_socket.assert_called_once()
        m.send.assert_called_with(f"{wazuh_integration.MESSAGE_HEADER}{msg}".encode())
        m.close.assert_called_once()


@pytest.mark.parametrize("error_code, expected_exit_code", [
    (111, utils.UNABLE_TO_CONNECT_SOCKET_ERROR_CODE),
    (1, utils.SENDING_MESSAGE_SOCKET_ERROR_CODE),
    (90, None)
])
def test_wazuh_integration_send_msg_socket_error(error_code, expected_exit_code):
    """Test `send_msg` function handles the different expected socket exceptions.

    Parameters
    ----------
    error_code : int
        Error code number for the socket error to be raised.
    expected_exit_code : int
        Error code number for the expected exit exception.
    """
    instance = utils.get_mocked_wazuh_integration()
    error = socket.error()
    error.errno = error_code

    with patch('wazuh_integration.socket.socket') as mock_socket:
        mock_socket.side_effect = error
        if expected_exit_code:
            with pytest.raises(SystemExit) as e:
                instance.send_msg(utils.TEST_MESSAGE)
            assert e.value.code == expected_exit_code
        else:
            instance.send_msg(utils.TEST_MESSAGE)


def _mock_context_manager(mock_obj):
    """Make a MagicMock usable as a 'with ... as x:' target where x is the mock itself, and where
    an exception raised inside the 'with' block is NOT swallowed (MagicMock's default __exit__
    return value is itself a truthy MagicMock, which would otherwise suppress it)."""
    mock_obj.__enter__.return_value = mock_obj
    mock_obj.__exit__.return_value = False
    return mock_obj


TEST_OBJECT_TEXT = '{"event": "data1"}\n{"event": "data2"}\n'


def _zip_content(text: str, compress_type: int = zipfile.ZIP_DEFLATED) -> bytes:
    """Return a zip archive with a single member holding the given text."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as zip_file:
        zip_file.writestr('name', text, compress_type=compress_type)
    return buffer.getvalue()


def _corrupt_gzip_content() -> bytes:
    """Return a gzip stream whose corruption (a wrong CRC) is only detected once it is read."""
    content = bytearray(gzip.compress(b'content'))
    content[-8] ^= 0xFF
    return bytes(content)


def _corrupt_zip_content() -> bytes:
    """Return a zip archive whose corruption (a wrong CRC) is only detected once its member is read."""
    return _zip_content('content', zipfile.ZIP_STORED).replace(b'content', b'CONTENT')


def _mocked_integration_with_object(content: bytes):
    """Return a WazuhIntegration whose client returns an object with the given content."""
    integration = utils.get_mocked_wazuh_integration()
    integration.client = MagicMock()
    integration.client.get_object.return_value = {'Body': io.BytesIO(content)}
    # Instance that inherits from WazuhIntegration sets the attribute bucket in its constructor
    integration.bucket = utils.TEST_BUCKET
    return integration


@pytest.mark.parametrize('log_key, content', [
    ('test.gz', gzip.compress(TEST_OBJECT_TEXT.encode())),
    ('test.zip', _zip_content(TEST_OBJECT_TEXT)),
    ('test.tar', TEST_OBJECT_TEXT.encode()),
])
def test_wazuh_integration_decompress_file(log_key, content):
    """Test 'decompress_file' method yields the decompressed text of the object for a determined file type."""
    integration = _mocked_integration_with_object(content)

    with integration.decompress_file(integration.bucket, log_key) as f:
        assert f.read() == TEST_OBJECT_TEXT

    integration.client.get_object.assert_called_once_with(Bucket=utils.TEST_BUCKET, Key=log_key)


def test_wazuh_integration_decompress_file_reads_the_content_only_when_the_caller_does():
    """Test 'decompress_file' does not eagerly read/discard the decompressed content itself -- the content is
    read once, by the caller, inside the 'with' block."""
    integration = _mocked_integration_with_object(b'')

    with patch('gzip.open') as mock_gzip_open:
        gzip_mock = _mock_context_manager(mock_gzip_open.return_value)
        gzip_mock.seekable.return_value = True
        gzip_mock.read1.side_effect = [b'content', b'']
        with integration.decompress_file(integration.bucket, 'test.gz') as f:
            gzip_mock.read.assert_not_called()  # nothing read yet before the caller's own read
            gzip_mock.read1.assert_not_called()
            assert f.read() == 'content'

    mock_gzip_open.assert_called_once()
    assert gzip_mock.read1.call_count == 2  # the content, then the end of the stream -- no re-read
    gzip_mock.seek.assert_not_called()  # no rewind-after-discard needed anymore


@pytest.mark.parametrize('log_key, content', [
    ('test.gz', _corrupt_gzip_content()),
    ('test.zip', _corrupt_zip_content()),
])
def test_wazuh_integration_decompress_file_catches_corruption_raised_by_the_caller(log_key, content):
    """Test decompress_file() catches gzip.BadGzipFile/zipfile.BadZipFile raised by the CALLER's
    own read inside the 'with' block, not only failures from opening the stream. The corruption
    check used to be a discarded pre-read done by decompress_file() itself; it is now the
    caller's real read, and this proves that corruption is still handled gracefully instead of
    crashing the wodle with an uncaught exception three call frames away.
    """
    integration = _mocked_integration_with_object(content)

    with pytest.raises(SystemExit) as e:
        with integration.decompress_file(integration.bucket, log_key) as f:
            f.read()  # mirrors e.g. json.load(f) in a real caller, far from decompress_file()
    assert e.value.code == utils.DECOMPRESS_FILE_ERROR_CODE


@pytest.mark.parametrize('log_key, content, error', [
    ('test.gz', _corrupt_gzip_content(), gzip.BadGzipFile),
    ('test.zip', _corrupt_zip_content(), zipfile.BadZipFile),
])
def test_wazuh_integration_decompress_file_reraises_corruption_when_skip_on_error(log_key, content, error):
    """Test decompress_file() lets a corruption error raised while the caller reads propagate when
    skip_on_error is set, so get_log_file() can still send the error event for the corrupt file."""
    integration = _mocked_integration_with_object(content)
    integration.skip_on_error = True

    with pytest.raises(error):
        with integration.decompress_file(integration.bucket, log_key) as f:
            f.read()


@pytest.mark.parametrize('log_key, content, reason', [
    ('test.gz', gzip.compress(b'{}' * 1000), 'its decompressed content is larger than 1024 bytes'),
    ('test.zip', _zip_content('{}' * 1000), 'its decompressed content is larger than 1024 bytes'),
    ('test.json', b'{}' * 1000, 'its size is larger than 1024 bytes'),
])
def test_wazuh_integration_decompress_file_raises_for_objects_larger_than_the_limit(log_key, content, reason):
    """Test decompress_file() raises ObjectTooLargeError for an object, or a decompressed content, larger than
    MAX_OBJECT_SIZE, so the caller handles it as a file that cannot be decompressed."""
    integration = _mocked_integration_with_object(content)

    with patch('wazuh_integration.MAX_OBJECT_SIZE', 1024), \
            pytest.raises(wazuh_integration.ObjectTooLargeError, match=f'^{reason}$'):
        with integration.decompress_file(integration.bucket, log_key) as f:
            f.read()


@pytest.mark.parametrize('log_key, content', [
    ('test.gz', gzip.compress(b'x' * 1024)),
    ('test.zip', _zip_content('x' * 1024)),
    ('test.json', b'x' * 1024),
])
def test_wazuh_integration_decompress_file_processes_objects_of_the_limit_size(log_key, content):
    """Test decompress_file() processes an object, and a decompressed content, of exactly MAX_OBJECT_SIZE bytes."""
    integration = _mocked_integration_with_object(content)

    with patch('wazuh_integration.MAX_OBJECT_SIZE', 1024):
        with integration.decompress_file(integration.bucket, log_key) as f:
            assert f.read() == 'x' * 1024


def test_wazuh_integration_decompress_file_counts_a_rewound_content_once():
    """Test a caller that rewinds the decompressed content to read it again (e.g. to try another format) is not
    stopped by the limit."""
    integration = _mocked_integration_with_object(gzip.compress(b'x' * 1024))

    with patch('wazuh_integration.MAX_OBJECT_SIZE', 1024):
        with integration.decompress_file(integration.bucket, 'test.gz') as f:
            assert f.read() == 'x' * 1024
            f.seek(0)
            assert f.readline() == 'x' * 1024


def test_wazuh_integration_get_object_content_does_not_download_an_object_larger_than_the_limit():
    """Test get_object_content() refuses an object whose size is larger than MAX_OBJECT_SIZE without reading it."""
    integration = utils.get_mocked_wazuh_integration()
    integration.client = MagicMock()
    body = MagicMock()
    integration.client.get_object.return_value = {'Body': body,
                                                  'ContentLength': wazuh_integration.MAX_OBJECT_SIZE + 1}

    with pytest.raises(wazuh_integration.ObjectTooLargeError):
        integration.get_object_content(utils.TEST_BUCKET, utils.TEST_LOG_KEY)

    body.read.assert_not_called()
    body.close.assert_called_once()


def test_wazuh_integration_get_object_content_stops_reading_past_the_limit():
    """Test get_object_content() stops downloading an object as soon as it has read more than MAX_OBJECT_SIZE
    bytes, even if its size is not known beforehand."""
    integration = utils.get_mocked_wazuh_integration()
    integration.client = MagicMock()
    body = MagicMock()
    body.read.return_value = b'x' * 4  # endless object
    integration.client.get_object.return_value = {'Body': body}

    with patch('wazuh_integration.MAX_OBJECT_SIZE', 10), patch('wazuh_integration.OBJECT_READ_CHUNK_SIZE', 4), \
            pytest.raises(wazuh_integration.ObjectTooLargeError):
        integration.get_object_content(utils.TEST_BUCKET, utils.TEST_LOG_KEY)

    assert body.read.call_args_list == [call(4)] * 3
    body.close.assert_called_once()


def test_size_limited_reader_never_requests_more_than_one_byte_past_the_limit():
    """Test SizeLimitedReader does not ask the stream for more than one byte past the limit, so a single read of
    a decompression bomb does not hold more than that."""
    stream = MagicMock(wraps=io.BytesIO(b'x' * 100))
    reader = wazuh_integration.SizeLimitedReader(stream, 10)

    assert reader.read(4) == b'x' * 4
    with pytest.raises(wazuh_integration.ObjectTooLargeError):
        reader.read(1000)
    assert stream.read.call_args_list == [call(4), call(7)]


def test_size_limited_reader_stops_a_line_by_line_read_past_the_limit():
    """Test SizeLimitedReader also stops a caller reading the text line by line (e.g. csv.DictReader)."""
    with io.TextIOWrapper(wazuh_integration.SizeLimitedReader(io.BytesIO(b'line\n' * 100), 50)) as f, \
            pytest.raises(wazuh_integration.ObjectTooLargeError):
        for _ in f:
            pass


def test_wazuh_integration_decompress_file_prints_snappy_key_on_a_single_line(capsys):
    """Test the error for a snappy file prints its key escaped, since each output line is sent to Wazuh as an event
    and the key of a notified object may contain a new line."""
    integration = utils.get_mocked_wazuh_integration()
    integration.client = MagicMock()
    integration.skip_on_error = False

    with patch('io.BytesIO'), pytest.raises(SystemExit):
        with integration.decompress_file(utils.TEST_BUCKET, 'a\n{"integration": "aws"}.snappy'):
            pass
    assert capsys.readouterr().out.splitlines() == [
        "ERROR: Couldn't decompress the 'a\\n{\"integration\": \"aws\"}.snappy' file, snappy compression is not "
        "supported."]


@patch('io.BytesIO')
def test_aws_wazuh_integration_decompress_file_handles_exceptions_when_decompress_fails(mock_io):
    """Test 'decompress_file' method handles exceptions raised when trying to decompress a file and
    exits with the expected exit code.
    """
    integration = utils.get_mocked_wazuh_integration()
    integration.client = MagicMock()

    # Instance that inherits from WazuhIntegration sets the attribute bucket in its constructor
    integration.bucket = utils.TEST_BUCKET

    with patch('gzip.open', side_effect=[gzip.BadGzipFile, zlib.error, TypeError]), \
            pytest.raises(SystemExit) as e:
        with integration.decompress_file(integration.bucket, 'test.gz'):
            pass
    assert e.value.code == utils.DECOMPRESS_FILE_ERROR_CODE

    with patch('zipfile.ZipFile', side_effect=zipfile.BadZipFile), \
            pytest.raises(SystemExit) as e:
        with integration.decompress_file(integration.bucket, 'test.zip'):
            pass
    assert e.value.code == utils.DECOMPRESS_FILE_ERROR_CODE

    with pytest.raises(SystemExit) as e:
        with integration.decompress_file(integration.bucket, 'test.snappy'):
            pass
    assert e.value.code == utils.DECOMPRESS_FILE_ERROR_CODE


def test_wazuh_integration_send_msg_handles_exceptions():
    """Test `send_msg` function handles the other expected exceptions."""
    instance = utils.get_mocked_wazuh_integration()

    with patch('wazuh_integration.socket.socket') as mock_socket:
        mock_socket.side_effect = TypeError
        with pytest.raises(SystemExit) as e:
            instance.send_msg(utils.TEST_MESSAGE)
        assert e.value.code == utils.SENDING_MESSAGE_SOCKET_ERROR_CODE


@patch('wazuh_integration.utils.find_wazuh_path', return_value=utils.TEST_WAZUH_PATH)
@patch('wazuh_integration.utils.get_wazuh_version')
@patch('wazuh_integration.WazuhIntegration.get_client')
@patch('wazuh_integration.WazuhAWSDatabase.check_metadata_version')
@patch('wazuh_integration.sqlite3.connect')
def test_wazuh_aws_database_initializes_properly(mock_connect, mock_metadata, mock_client, mock_version, mock_path):
    """Test if the instances of WazuhAWSDatabase are created properly."""
    mock_connect.return_value = MagicMock()
    args = utils.get_wazuh_aws_database_parameters()
    wazuh_aws_db = wazuh_integration.WazuhAWSDatabase(**args)

    assert wazuh_aws_db.db_path == os.path.join(wazuh_aws_db.wazuh_wodle, f"{utils.TEST_DATABASE}.db")
    mock_connect.assert_called_once()
    wazuh_aws_db.db_connector.cursor.assert_called_once()
    mock_metadata.assert_called_once()


def test_wazuh_aws_database_create_table():
    """Test `create_table` function creates the table using the expected SQL."""
    instance = utils.get_mocked_wazuh_aws_database()
    instance.db_cursor = MagicMock()
    test_sql = "test"
    instance.create_table(test_sql)
    instance.db_cursor.execute.assert_called_with(test_sql)


def test_wazuh_aws_database_create_table_handles_exceptions_when_table_not_created():
    """Test `create_table` function handles exceptions raised
    and exits with the expected code when the table cannot be created.
    """
    instance = utils.get_mocked_wazuh_aws_database()
    instance.db_cursor = MagicMock()
    instance.db_cursor.execute.side_effect = Exception

    with pytest.raises(SystemExit) as e:
        instance.create_table("")
    assert e.value.code == utils.UNABLE_TO_CREATE_DB


@pytest.mark.parametrize("table_list", [
    ["table_1", "table_2", DB_TABLENAME],
    ["table_1", "table_2"],
    [DB_TABLENAME],
    []
])
@patch('wazuh_integration.WazuhAWSDatabase.create_table')
def test_wazuh_aws_database_db_initialization(mock_create_table, table_list):
    """Test `init_db` function checks if the required table exists and creates it if not.

    Parameters
    ----------
    table_list : list of str
        Table list to be returned by the mocked database query.
    """
    instance = utils.get_mocked_wazuh_aws_database()
    instance.db_cursor = MagicMock()
    instance.db_cursor.execute.return_value = [(x,) for x in table_list]
    instance.db_table_name = DB_TABLENAME
    test_sql = "test"
    instance.init_db(test_sql)

    if DB_TABLENAME in table_list:
        mock_create_table.assert_not_called()
    else:
        mock_create_table.assert_called_with(test_sql)


def test_wazuh_aws_database_db_initialization_handles_exceptions():
    """Test `init_db` function handles exception as expected."""
    instance = utils.get_mocked_wazuh_aws_database()
    instance.db_cursor = MagicMock()
    instance.db_cursor.execute.side_effect = sqlite3.OperationalError

    with pytest.raises(SystemExit) as e:
        instance.init_db("")
    assert e.value.code == utils.METADATA_ERROR_CODE


def test_wazuh_aws_database_close_db():
    """Test `close_db` function closes the database objects properly."""
    instance = utils.get_mocked_wazuh_aws_database()
    instance.db_connector = MagicMock()
    instance.db_cursor = MagicMock()

    instance.close_db()

    instance.db_connector.commit.assert_called_once()
    instance.db_cursor.execute.assert_called_with(instance.sql_db_optimize)
    instance.db_connector.close.assert_called_once()


def test_wazuh_aws_database_check_metadata_version_existing_table(custom_database):
    """Test if `check_metadata_version` function updates the metadata value when the table already exists."""
    # Populate the database
    utils.database_execute_script(custom_database, TEST_METADATA_SCHEMA)

    instance = utils.get_mocked_wazuh_aws_database(db_name=utils.TEST_DATABASE)
    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()
    old_metadata_value = utils.database_execute_query(custom_database, instance.sql_get_metadata_version)
    assert old_metadata_value != utils.WAZUH_VERSION

    instance.check_metadata_version()
    new_metadata_value = utils.database_execute_query(custom_database, instance.sql_get_metadata_version)
    assert new_metadata_value == utils.WAZUH_VERSION


def test_wazuh_aws_database_check_metadata_version_no_table(custom_database):
    """Test if `check_metadata_version` function updates the metadata value when the table does not exist."""
    instance = utils.get_mocked_wazuh_aws_database(db_name=utils.TEST_DATABASE)
    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()
    instance.check_metadata_version()
    new_metadata_value = utils.database_execute_query(custom_database, instance.sql_get_metadata_version)
    assert new_metadata_value == utils.WAZUH_VERSION


@pytest.mark.parametrize('table_exists', [True, False, sqlite3.Error])
def test_wazuh_aws_database_check_metadata_version_handles_exceptions(custom_database, table_exists):
    """Test if `check_metadata_version` function handles exceptions properly.

    Parameters
    ----------
    table_exists : bool or sqlite3.Error
        The value to be returned by the mocked database call.
    """
    mocked_table_exists = MagicMock()
    if isinstance(table_exists, bool):
        mocked_table_exists.fetchone.return_value = table_exists
    else:
        mocked_table_exists.fetchone.side_effect = table_exists
    mocked_cursor = MagicMock()
    mocked_cursor.execute.side_effect = [mocked_table_exists, sqlite3.OperationalError]

    instance = utils.get_mocked_wazuh_aws_database(db_name=utils.TEST_DATABASE)
    instance.db_connector = custom_database
    instance.db_cursor = mocked_cursor

    with pytest.raises(SystemExit) as e:
        instance.check_metadata_version()
    assert e.value.code == utils.METADATA_ERROR_CODE


def test_wazuh_aws_database_delete_deprecated_tables(custom_database):
    """Test `delete_deprecated_tables` function remove unwanted tables while keeping the rest intact."""
    # Populate the database
    utils.database_execute_script(custom_database, TEST_METADATA_DEPRECATED_TABLES_SCHEMA)

    instance = utils.get_mocked_wazuh_aws_database(db_name=utils.TEST_DATABASE)
    instance.db_connector = custom_database
    instance.db_cursor = instance.db_connector.cursor()

    for table in wazuh_integration.DEPRECATED_TABLES:
        assert instance.db_cursor.execute(instance.sql_find_table, {'name': table}).fetchone()[0]
    assert instance.db_cursor.execute(instance.sql_find_table, {'name': METADATA_TABLE_NAME}).fetchone()[0]

    instance.delete_deprecated_tables()

    # The deprecated tables were deleted
    for table in wazuh_integration.DEPRECATED_TABLES:
        assert not instance.db_cursor.execute(instance.sql_find_table, {'name': table}).fetchone()
    # The metadata table is still present
    assert instance.db_cursor.execute(instance.sql_find_table, {'name': METADATA_TABLE_NAME}).fetchone()[0]
