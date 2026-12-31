#!/usr/bin/env python3
#
# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute
# it and/or modify it under the terms of GPLv2

import json
import sys
from hashlib import md5
from os.path import abspath, dirname, join, realpath
from unittest.mock import MagicMock, patch

import pytest
from dateutil.parser import parse
from requests import HTTPError

sys.path.insert(0, dirname(dirname(dirname(abspath(__file__)))))

from azure_services.graph import (
    LOOKBACK,
    URL_GRAPH,
    build_graph_url,
    event_key,
    get_graph_events,
    start_graph,
)
from db import orm
import os

PAST_DATE = '2022-01-01T12:00:00.000000Z'
PRESENT_DATE = '2022-06-15T12:00:00.000000Z'
FUTURE_DATE = '2022-12-31T12:00:00.000000Z'

TEST_DATA_PATH = join(dirname(dirname(realpath(__file__))), 'data')


@pytest.mark.parametrize('auth_path, offset, query, tag, reparse', [
    (os.environ.get('INSTALLDIR', '/var/wazuh-manager'), '1d', 'query', 'tag', False)
])
@patch('azure_services.graph.get_graph_events')
@patch('azure_services.graph.build_graph_url')
@patch('azure_services.graph.get_token')
@patch('azure_services.graph.read_auth_file')
def test_start_graph(
    mock_auth,
    mock_token,
    mock_build,
    mock_graph,
    auth_path,
    offset,
    query,
    tag,
    reparse,
):
    """Test start_graph attempts to process the logs available for the given authentication, query and offset values."""
    tenant = 'tenant'
    args = MagicMock(
        graph_tenant_domain=tenant,
        graph_auth_path=auth_path,
        graph_time_offset=offset,
        graph_query=query,
        graph_tag=tag,
        reparse=reparse,
    )
    mock_auth.return_value = credentials = ('client', 'secret')
    mock_token.return_value = token = 'token'
    mock_build.return_value = url = 'url'

    start_graph(args)

    mock_auth.assert_called_with(auth_path=auth_path, fields=('application_id', 'application_key'))

    mock_token.assert_called_with(
        client_id=credentials[0],
        secret=credentials[1],
        domain=tenant,
        scope=f'{URL_GRAPH}/.default',
    )
    md5_hash = md5(query.encode()).hexdigest()
    mock_build.assert_called_with(query=query, offset=offset, reparse=reparse, md5_hash=md5_hash)
    mock_graph.assert_called_with(
        url=url,
        headers={'Authorization': f'Bearer {token}'},
        md5_hash=md5_hash,
        query=query,
        tag=tag,
        tenant=tenant,
        reparse=reparse,
    )


@patch('azure_utils.logging.error')
@patch('azure_services.graph.get_graph_events', side_effect=HTTPError)
@patch('azure_services.graph.build_graph_url')
@patch('azure_services.graph.get_token')
@patch('azure_services.graph.read_auth_file', return_value=('client', 'secret'))
def test_start_graph_ko(mock_auth, mock_token, mock_build, mock_get, mock_logging):
    """Test start_graph shows error message if get_log_analytics_events returns an HTTP error."""
    args = MagicMock(graph_auth_path='test', graph_tenant_domain='test', graph_query='')
    start_graph(args)
    mock_logging.assert_called_once()


@patch('azure_utils.logging.error')
def test_start_graph_ko_credentials(mock_logging):
    """Test start_graph stops its execution if no valid credentials are provided."""
    args = MagicMock(graph_tenant_domain=None)
    with pytest.raises(SystemExit) as err:
        start_graph(args)
    assert err.value.code == 1
    mock_logging.assert_called_once()


@patch('azure_utils.logging.error')
def test_start_graph_ko_deprecated_credentials(mock_logging):
    """Test start_graph stops its execution when deprecated credentials are provided instead of auth_path."""
    args = MagicMock(graph_tenant_domain='test', graph_auth_path=None, graph_id='test', graph_key='test')
    with pytest.raises(SystemExit) as err:
        start_graph(args)
    assert err.value.code == 1
    mock_logging.assert_called_once()


@pytest.mark.parametrize(
    'min_date, max_date, desired_date, reparse',
    [
        (PRESENT_DATE, FUTURE_DATE, PAST_DATE, False),
        (PAST_DATE, PRESENT_DATE, FUTURE_DATE, False),
        (PAST_DATE, FUTURE_DATE, PRESENT_DATE, False),
        (PAST_DATE, PAST_DATE, PRESENT_DATE, True),
    ],
)
@patch('azure_services.graph.offset_to_datetime')
@patch('azure_services.graph.create_new_row')
@patch('db.orm.get_row', return_value=None)
def test_build_graph_url(
    mock_get,
    mock_create,
    mock_datetime,
    min_date,
    max_date,
    desired_date,
    reparse,
):
    """Test build_graph_url builds the URL applying the expected filters based on the dates provided."""
    mock_create.return_value = MagicMock(min_processed_date=min_date, max_processed_date=max_date)
    mock_datetime.return_value = parse(desired_date)
    query = 'query'
    offset = '1d'
    md5_hash = ''

    result = build_graph_url(offset=offset, query=query, reparse=reparse, md5_hash=md5_hash)

    mock_get.assert_called_with(orm.Graph, md5=md5_hash)
    mock_create.assert_called_with(table=orm.Graph, query=query, md5_hash=md5_hash, offset=offset)

    filtering_condition = 'createdDateTime' if 'signins' in query.lower() else 'activityDateTime'

    window_start = max(parse(min_date, fuzzy=True), parse(max_date, fuzzy=True) - LOOKBACK)
    window_str = window_start.strftime('%Y-%m-%dT%H:%M:%S.%fZ')
    if reparse:
        expected_str = f'{filtering_condition}+ge+{desired_date}'
    else:
        if parse(desired_date) < parse(min_date, fuzzy=True):
            expected_str = (
                f'({filtering_condition}+lt+{min_date}+and+{filtering_condition}+ge+{desired_date})'
                f'+or+({filtering_condition}+ge+{window_str})'
            )
        elif parse(desired_date) > parse(max_date, fuzzy=True):
            expected_str = f'{filtering_condition}+ge+{desired_date}'
        else:
            expected_str = f'{filtering_condition}+ge+{window_str}'
    assert URL_GRAPH in result
    assert query in result
    assert expected_str in result


@patch('azure_utils.logging.error')
@patch('db.orm.get_row', side_effect=orm.AzureORMError)
def test_build_graph_url_ko(mock_get, mock_logging):
    """Test build_log_analytics_query handles ORM exceptions."""
    with pytest.raises(SystemExit) as err:
        build_graph_url(offset=None, query='query', reparse=False, md5_hash=None)
    assert err.value.code == 1
    mock_logging.assert_called_once()


@patch('azure_services.graph.prune_processed_events')
@patch('azure_services.graph.save_processed_event')
@patch('db.orm.get_row', return_value=None)
@patch('azure_services.graph.get_processed_event_keys', return_value=set())
@patch('azure_services.graph.send_message')
@patch('azure_services.graph.update_row_object')
@patch('azure_services.graph.get')
def test_get_graph_events(mock_get, mock_update, mock_send, mock_keys, mock_row, mock_save, mock_prune):
    """Test get_graph_events recursively request the data using the specified url and process the values present in the
    response."""

    def load_events(path):
        with open(join(TEST_DATA_PATH, path)) as f:
            return json.loads(f.read())

    # The first file contains both values and a nextLink to the following file
    event_list = MagicMock(status_code=200)
    contents = load_events('graph_events')
    event_list.json.return_value = contents
    num_events = len(contents['value'])
    url = contents['@odata.nextLink']

    # The second file has no values nor nextLink
    empty_event_list = MagicMock(status_code=200)
    empty_event_list.json.return_value = load_events('graph_events_no_values')

    mock_get.side_effect = [event_list, empty_event_list]

    headers = 'headers'
    get_graph_events(url=url, headers=headers, md5_hash='', query='query', tag='tag', tenant='tenant')
    mock_get.assert_called_with(url=url, headers=headers, timeout=10)
    assert mock_update.call_count == num_events
    assert mock_send.call_count == num_events
    assert mock_save.call_count == num_events
    mock_prune.assert_called_once_with(md5_hash='')

    for call in mock_send.call_args_list:
        sent_json = json.loads(call[0][0])
        if 'initiatedBy' in sent_json and sent_json['initiatedBy'] is not None:
            app_value = sent_json['initiatedBy'].get('app')
            user_value = sent_json['initiatedBy'].get('user')
            if app_value is not None:
                assert not isinstance(app_value, str)
            if user_value is not None:
                assert not isinstance(user_value, str)
        if 'status' in sent_json:
            status_value = sent_json['status']
            assert isinstance(status_value, dict)

@pytest.mark.parametrize(
    'next_url',
    [
        'https://attacker.com/v1.0/auditLogs/directoryAudits',
        'http://graph.microsoft.com/v1.0/auditLogs/directoryAudits',
        'https://graph.microsoft.com.attacker.com/v1.0/auditLogs/directoryAudits',
        'https://graph.microsoft.com@attacker.com/v1.0/auditLogs/directoryAudits',
        'https://graph.microsoft.com:8443/v1.0/auditLogs/directoryAudits',
        '//attacker.com/v1.0/auditLogs/directoryAudits',
        'nextLink',
    ],
)
@patch('db.orm.get_row', return_value=None)
@patch('azure_services.graph.get_processed_event_keys', return_value=set())
@patch('azure_services.graph.logging.error')
@patch('azure_services.graph.send_message')
@patch('azure_services.graph.update_row_object')
@patch('azure_services.graph.get')
def test_get_graph_events_untrusted_next_link(mock_get, mock_update, mock_send, mock_logging, mock_keys, mock_row,
                                               next_url):
    """Test get_graph_events does not follow a pagination URL outside the Microsoft Graph endpoint."""
    url = f'{URL_GRAPH}/v1.0/auditLogs/directoryAudits'
    headers = {'Authorization': 'Bearer token'}

    event_list = MagicMock(status_code=200)
    event_list.json.return_value = {'value': [], '@odata.nextLink': next_url}
    mock_get.side_effect = [event_list]

    get_graph_events(url=url, headers=headers, md5_hash='', query='query', tag='tag', tenant='tenant')

    mock_get.assert_called_once_with(url=url, headers=headers, timeout=10)
    mock_logging.assert_called_once()


@patch('azure_services.graph.prune_processed_events')
@patch('db.orm.get_row', return_value=None)
@patch('azure_services.graph.get_processed_event_keys', return_value=set())
@patch('azure_services.graph.logging.debug')
@patch('azure_services.graph.get')
def test_get_graph_events_does_not_log_headers(mock_get, mock_logging, mock_keys, mock_row, mock_prune):
    """Test get_graph_events does not write the authentication token to the log."""
    token = 'A_TOKEN_THAT_MUST_NOT_BE_LOGGED'

    event_list = MagicMock(status_code=200)
    event_list.json.return_value = {'value': []}
    mock_get.side_effect = [event_list]

    get_graph_events(
        url=f'{URL_GRAPH}/v1.0/auditLogs/directoryAudits',
        headers={'Authorization': f'Bearer {token}'},
        md5_hash='',
        query='query',
        tag='tag',
        tenant='tenant',
    )

    for call in mock_logging.call_args_list:
        assert token not in call[0][0]

@pytest.mark.parametrize('status_code', [400, 500])
@patch('db.orm.get_row', return_value=None)
@patch('azure_services.graph.get_processed_event_keys', return_value=set())
@patch('azure_utils.logging.error')
@patch('azure_services.graph.get')
def test_get_graph_events_error_responses(mock_get, mock_logging, mock_get_keys, mock_row, status_code):
    """Test get_graph_events handles invalid responses from the request module."""
    response_mock = MagicMock(status_code=status_code)
    mock_get.return_value = response_mock
    get_graph_events(url=None, headers=None, md5_hash=None, query='query', tag='tag', tenant='tenant')

    if status_code == 400:
        assert mock_logging.call_count == 2
    else:
        response_mock.raise_for_status.assert_called_once()


@patch('azure_services.graph.prune_processed_events')
@patch('azure_services.graph.save_processed_event')
@patch('db.orm.get_row', return_value=None)
@patch('azure_services.graph.get_processed_event_keys', return_value=set())
@patch('azure_services.graph.send_message')
@patch('azure_services.graph.update_row_object')
@patch('azure_services.graph.get')
def test_get_graph_events_removes_app_when_none_or_str(mock_get, mock_update, mock_send, mock_keys, mock_row,
                                                       mock_save, mock_prune):
    """Test get_graph_events removes the 'app' key from initiatedBy when it is None or a plain string."""
    for app_value in [None, 'plain-string-app']:
        event = {
            'activityDateTime': '2022-06-21T08:50:10Z',
            'initiatedBy': {'app': app_value, 'user': {'id': 'u1'}},
            'status': {'errorCode': 0}
        }
        response_mock = MagicMock(status_code=200)
        response_mock.json.return_value = {'value': [event]}
        mock_get.return_value = response_mock

        mock_send.reset_mock()
        get_graph_events(url='http://test', headers={}, md5_hash='', query='query', tag='tag', tenant='t')

        sent_json = json.loads(mock_send.call_args[0][0])
        assert 'app' not in sent_json.get('initiatedBy', {})


@patch('azure_services.graph.prune_processed_events')
@patch('azure_services.graph.save_processed_event')
@patch('db.orm.get_row', return_value=None)
@patch('azure_services.graph.get_processed_event_keys', return_value=set())
@patch('azure_services.graph.send_message')
@patch('azure_services.graph.update_row_object')
@patch('azure_services.graph.get')
def test_get_graph_events_removes_status_when_none_or_str(mock_get, mock_update, mock_send, mock_keys, mock_row,
                                                          mock_save, mock_prune):
    """Test get_graph_events removes the 'status' key when its value is None or a plain string."""
    for status_value in [None, 'plain-string-status']:
        event = {
            'activityDateTime': '2022-06-21T08:50:10Z',
            'initiatedBy': {'app': {'appId': 'id'}, 'user': {'id': 'u1'}},
            'status': status_value
        }
        response_mock = MagicMock(status_code=200)
        response_mock.json.return_value = {'value': [event]}
        mock_get.return_value = response_mock

        mock_send.reset_mock()
        get_graph_events(url='http://test', headers={}, md5_hash='', query='query', tag='tag', tenant='t')

        sent_json = json.loads(mock_send.call_args[0][0])
        assert 'status' not in sent_json


def graph_response(values):
    response = MagicMock(status_code=200)
    response.json.return_value = {'value': values}
    return response


@patch('azure_services.graph.prune_processed_events')
@patch('azure_services.graph.save_processed_event')
@patch('azure_services.graph.get_processed_event_keys')
@patch('azure_services.graph.send_message')
@patch('azure_services.graph.update_row_object')
@patch('azure_services.graph.get')
def test_get_graph_events_sends_late_entry_once(mock_get, mock_update, mock_send, mock_keys, mock_save, mock_prune):
    """Test an entry Graph returns late, older than the newest one already sent, is sent, and the entries already
    sent or returned twice are not sent again."""
    already_sent = {'id': 'already', 'activityDateTime': '2022-06-15T12:00:00Z'}
    late = {'id': 'late', 'activityDateTime': '2022-06-15T11:45:00Z'}
    new = {'id': 'new', 'activityDateTime': '2022-06-15T12:30:00Z'}
    mock_keys.return_value = {event_key(already_sent, already_sent['activityDateTime'])}
    mock_get.return_value = graph_response([dict(already_sent), dict(late), dict(new), dict(late)])

    get_graph_events(url='http://test', headers={}, md5_hash='hash', query='query', tag='tag', tenant='t')

    assert [json.loads(call[0][0])['id'] for call in mock_send.call_args_list] == ['late', 'new']
    assert [call.kwargs['event_key'] for call in mock_save.call_args_list] == [
        event_key(late, late['activityDateTime']),
        event_key(new, new['activityDateTime']),
    ]
    assert mock_update.call_count == 2
    mock_prune.assert_called_once_with(md5_hash='hash')


@patch('azure_services.graph.prune_processed_events')
@patch('azure_services.graph.save_processed_event')
@patch('azure_services.graph.get_processed_event_keys')
@patch('azure_services.graph.send_message')
@patch('azure_services.graph.update_row_object')
@patch('azure_services.graph.get')
def test_get_graph_events_reparse_sends_already_sent(mock_get, mock_update, mock_send, mock_keys, mock_save,
                                                     mock_prune):
    """Test reparse sends the entries again without reading the ones already sent."""
    entry = {'id': 'entry', 'activityDateTime': '2022-06-15T12:00:00Z'}
    mock_get.return_value = graph_response([dict(entry)])

    get_graph_events(url='http://test', headers={}, md5_hash='hash', query='query', tag='tag', tenant='t',
                     reparse=True)

    mock_keys.assert_not_called()
    assert mock_send.call_count == 1
    mock_save.assert_called_once_with(md5_hash='hash', event_key=event_key(entry, entry['activityDateTime']),
                                      event_date=entry['activityDateTime'])


@patch('azure_services.graph.prune_processed_events')
@patch('azure_services.graph.save_processed_event')
@patch('db.orm.get_row')
@patch('azure_services.graph.get_processed_event_keys', return_value=set())
@patch('azure_services.graph.send_message')
@patch('azure_services.graph.update_row_object')
@patch('azure_services.graph.get')
def test_get_graph_events_first_run_after_upgrade(mock_get, mock_update, mock_send, mock_keys, mock_row, mock_save,
                                                  mock_prune):
    """Test the first run after upgrading records the entries in the lookback window that a previous version
    already sent, without sending them again, and still sends the backfill and the new entries."""
    mock_row.return_value = MagicMock(min_processed_date='2022-06-15T00:00:00.000000Z',
                                      max_processed_date='2022-06-15T12:00:00.000000Z')
    backfill = {'id': 'backfill', 'activityDateTime': '2022-06-14T23:00:00Z'}
    already_sent = {'id': 'already', 'activityDateTime': '2022-06-15T11:00:00Z'}
    new = {'id': 'new', 'activityDateTime': '2022-06-15T12:30:00Z'}
    mock_get.return_value = graph_response([dict(backfill), dict(already_sent), dict(new)])

    get_graph_events(url='http://test', headers={}, md5_hash='hash', query='query', tag='tag', tenant='t')

    assert [json.loads(call[0][0])['id'] for call in mock_send.call_args_list] == ['backfill', 'new']
    assert [call.kwargs['event_key'] for call in mock_save.call_args_list] == [
        event_key(backfill, backfill['activityDateTime']),
        event_key(already_sent, already_sent['activityDateTime']),
        event_key(new, new['activityDateTime']),
    ]


@patch('azure_services.graph.prune_processed_events')
@patch('azure_services.graph.save_processed_event')
@patch('db.orm.get_row', return_value=None)
@patch('azure_services.graph.get_processed_event_keys', return_value=set())
@patch('azure_services.graph.send_message')
@patch('azure_services.graph.update_row_object')
@patch('azure_services.graph.get')
def test_get_graph_events_entry_without_id(mock_get, mock_update, mock_send, mock_keys, mock_row, mock_save,
                                           mock_prune):
    """Test an entry without an id is told apart by its content and is not sent twice."""
    entry = {'activityDateTime': '2022-06-15T12:00:00Z', 'activityDisplayName': 'Update user'}
    other = {'activityDateTime': '2022-06-15T12:00:00Z', 'activityDisplayName': 'Delete user'}
    mock_get.return_value = graph_response([dict(entry), dict(other), dict(entry)])

    get_graph_events(url='http://test', headers={}, md5_hash='hash', query='query', tag='tag', tenant='t')

    assert mock_send.call_count == 2
    assert event_key(entry, entry['activityDateTime']) != event_key(other, other['activityDateTime'])
    assert event_key({'id': 'same'}, '2022-06-15T12:00:00Z') != event_key({'id': 'same'}, '2022-06-15T12:01:00Z')
