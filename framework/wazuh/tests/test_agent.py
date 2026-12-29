#!/usr/bin/env python
# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import os
import shutil
import stat
import sys
import pytest

from grp import getgrnam
from json import dumps
from pwd import getpwnam
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch, call
from typing import Any

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '../..'))

with patch('wazuh.core.common.wazuh_uid'):
    with patch('wazuh.core.common.wazuh_gid'):
        sys.modules['wazuh.rbac.orm'] = MagicMock()
        import wazuh.rbac.decorators
        from wazuh.tests.util import RBAC_bypasser

        del sys.modules['wazuh.rbac.orm']
        wazuh.rbac.decorators.expose_resources = RBAC_bypasser

        from wazuh.agent import add_agent, assign_agents_to_group, create_group, create_enrollment_token, \
            delete_agents, delete_enrollment_token, delete_enrollment_tokens, delete_groups, get_enrollment_tokens, \
            get_agent_conf, get_agent_groups, get_agents, get_agents_in_group, get_agents_keys, \
            get_agents_summary, get_agents_summary_os, get_agents_summary_status, \
            get_distinct_agents, get_file_conf, get_full_overview, get_group_files, get_outdated_agents, \
            remove_agent_from_group, remove_agent_from_groups, remove_agents_from_group, \
            restart_agents, upgrade_agents, upload_group_file, \
            reload_agents, \
            check_uninstall_permission, ERROR_CODES_UPGRADE_SOCKET
        from wazuh.core.agent import Agent, WazuhDBQueryGroup
        import wazuh.agent as wazuh_agent
        from wazuh import WazuhError, WazuhException, WazuhInternalError
        from wazuh.core.results import WazuhResult, AffectedItemsWazuhResult
        from wazuh.core.tests.test_agent import InitAgent
        from api.util import remove_nones_to_dict
        from wazuh.core.exception import WazuhPermissionError, WazuhResourceNotFound
        from wazuh.core import common
        from wazuh.core.wdb_http import AgentsSummary

test_data_path = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'data')
test_agent_path = os.path.join(test_data_path, 'agent')
test_shared_path = os.path.join(test_agent_path, 'shared')
test_global_bd_path = os.path.join(test_data_path, 'global.db')

test_data = InitAgent(data_path=test_data_path)
full_agent_list = ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010']
short_agent_list = ['001', '002', '003', '004', '005', '010']

def send_msg_to_wdb(msg, raw=False):
    query = ' '.join(msg.split(' ')[2:])
    result = list(map(remove_nones_to_dict, map(dict, test_data.cur.execute(query).fetchall())))
    return ['ok', dumps(result)] if raw else result


@pytest.fixture
def version_db(monkeypatch):
    """Keep the synthetic versions local to each query test."""
    data = InitAgent(data_path=test_data_path)
    monkeypatch.setattr(sys.modules[__name__], 'test_data', data)
    yield data.cur
    data.global_db.close()


@pytest.mark.parametrize('order', ['asc', 'desc'])
@pytest.mark.parametrize('select', [['id'], ['id', 'version']])
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_get_agents_version_pages(socket_mock, send_mock, select, order, version_db):
    """Page boundaries must follow numeric version order, even when version is omitted."""
    versions = ['Wazuh v4.9.2', 'Wazuh v4.14.10', None, 'v4.14.2', '4.9.2', 'v5.0.0']
    version_db.executemany('UPDATE agent SET version = ? WHERE id = ?', [(v, i) for i, v in enumerate(versions, 1)])
    agents = full_agent_list[:len(versions)]
    sort = {'fields': ['version'], 'order': order}
    expected = ['003', '001', '005', '004', '002', '006']
    ids = []
    for offset in range(0, len(agents), 2):
        page = get_agents(agent_list=agents, select=select, sort=sort, offset=offset, limit=2)
        assert page.total_affected_items == len(agents)
        ids.extend(item['id'] for item in page.affected_items)
    assert sort['fields'] == ['version']
    assert ids == (expected if order == 'asc' else expected[::-1])

    # A secondary version sort must not override the primary field.
    result = get_agents(agent_list=agents, select=select, sort={'fields': ['id', 'version'], 'order': order})
    assert [item['id'] for item in result.affected_items] == (agents if order == 'asc' else agents[::-1])


@pytest.mark.parametrize('order', ['asc', 'desc'])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_get_agents_version_normalization(socket_mock, send_mock, monkeypatch, order, version_db):
    """Unparseable values returned as N/A must not sort among valid releases."""
    monkeypatch.setattr(wazuh_agent, 'get_agents_info', lambda: set(full_agent_list))
    versions = ['v4.2.7', 'V6.0.0', ' 4.12.0', 'v4.1x.2', 'v4.14.10', 'v0.0.0',
                'v5.0.0-rc1+build', 'v5.0.0-rc1', None, 'N/A']
    version_db.executemany('UPDATE agent SET version = ? WHERE id = ?', [(v, i) for i, v in enumerate(versions, 1)])
    page = get_agents(agent_list=full_agent_list, select=['id', 'version'], sort={'fields': ['version'], 'order': order})
    expected = ['002', '003', '004', '006', '009', '010', '001', '005', '007', '008']
    assert [item['id'] for item in page.affected_items] == (expected if order == 'asc' else expected[::-1])


@pytest.mark.parametrize('budget', [common.MAX_QUERY_FILTERS_RESERVED_SIZE, 2048, 1024])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_get_agents_version_filtered_page(socket_mock, send_mock, monkeypatch, version_db, budget):
    """Apply both the permitted agent set and q before taking a page near the end."""
    # Exercise the normal, single-copy and oversized RBAC query paths.
    monkeypatch.setattr(common, 'MAX_QUERY_FILTERS_RESERVED_SIZE', budget)
    system_ids = {str(i) for i in range(100, 1300)} | set(full_agent_list)
    monkeypatch.setattr(wazuh_agent, 'get_agents_info', lambda: system_ids)
    version_db.executemany(
        'INSERT INTO agent (id, name, version, date_add) VALUES (?, ?, ?, 1)',
        [(i, f'node-{i}', f'v4.{i % 15}.0') for i in range(100, 1300)]
    )
    permitted = [i for i in range(100, 1300) if i % 4]
    expected = sorted((i for i in permitted if i > 150), key=lambda i: (i % 15, i), reverse=True)
    page = get_agents(agent_list=[str(i) for i in permitted], q='id>150', select=['id'],
                      sort={'fields': ['version', 'id'], 'order': 'desc'}, limit=20, offset=850)
    assert page.total_affected_items == len(expected)
    assert [int(item['id']) for item in page.affected_items] == expected[850:870]


@pytest.mark.parametrize('fields, expected_items', [
    (
            ['os.platform'],
            [{'os': {'platform': 'ubuntu'}, 'count': 4}, {'os': {'platform': 'N/A'}, 'count': 2}]
    ),
    (
            ['version'],
            [{'version': 'v5.0.0', 'count': 1}, {'version': 'v4.2.0', 'count': 1},
             {'version': 'v4.0.0', 'count': 2}, {'version': 'N/A', 'count': 2}
             ]
    ),
    (
            ['os.platform', 'os.major'],
            [{'count': 1, 'os': {'major': '24', 'platform': 'ubuntu'}},
             {'count': 1, 'os': {'major': '18', 'platform': 'ubuntu'}},
             {'count': 2, 'os': {'major': '16', 'platform': 'ubuntu'}},
             {'count': 2, 'os': {'major': 'N/A', 'platform': 'N/A'}}]
    ),
    (
            ['os.name', 'os.platform', 'os.version'],
            [{'count': 1, 'os': {'name': 'Ubuntu', 'platform': 'ubuntu', 'version': '24.04.3 LTS'}},
             {'count': 1, 'os': {'name': 'Ubuntu', 'platform': 'ubuntu', 'version': '18.08.1 LTS'}},
             {'count': 1, 'os': {'name': 'Ubuntu', 'platform': 'ubuntu', 'version': '16.06.1 LTS'}},
             {'count': 1, 'os': {'name': 'Ubuntu', 'platform': 'ubuntu', 'version': '16.04.1 LTS'}},
             {'count': 2, 'os': {'name': 'N/A', 'platform': 'N/A', 'version': 'N/A'}}]
    ),
])
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_distinct_agents(socket_mock, send_mock, fields, expected_items):
    """Test `get_distinct_agents` function from agent module.

    Parameters
    ----------
    fields : list
        List of fields to check their values.
    expected_items : list
        List of expected values for the provided fields.
    """
    distinct = get_distinct_agents(short_agent_list, fields=fields, sort={'fields': fields, 'order': 'desc'})
    assert isinstance(distinct, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
    assert distinct.affected_items == expected_items, f'"Affected_items" does not match. Should be "{expected_items}".'
    # The total counts the rows (combinations), as every other collection does, not the agents grouped in them.
    assert distinct.total_affected_items == len(expected_items)

    # Paginated, the total is still every row, not the page.
    page = get_distinct_agents(short_agent_list, fields=fields, sort={'fields': fields, 'order': 'desc'}, limit=1)
    assert page.total_affected_items == len(expected_items) and len(page.affected_items) == 1


@pytest.mark.parametrize('fields, order, expected_items', [
    (['os.version', 'os.name'], 'asc',
     [
         {'id': '003'},
         {'id': '004'},
         {'id': '009', 'os': {'name': 'Windows', 'version': '10.0.0 XP'}},
         {'id': '002', 'os': {'name': 'Ubuntu', 'version': '16.04.1 LTS'}},
         {'id': '001', 'os': {'name': 'Ubuntu', 'version': '16.06.1 LTS'}},
         {'id': '007', 'os': {'name': 'Ubuntu', 'version': '18.04.1 LTS'}},
         {'id': '008', 'os': {'name': 'Xubuntu', 'version': '18.04.1 LTS'}},
         {'id': '005', 'os': {'name': 'Ubuntu', 'version': '18.08.1 LTS'}},
         {'id': '006', 'os': {'name': 'Xubuntu', 'version': '21.04.1 LTS'}},
         {'id': '010', 'os': {'name': 'Ubuntu', 'version': '24.04.3 LTS'}}
     ]
     ),
    (['os.name', 'os.version'], 'asc',
     [
         {'id': '003'},
         {'id': '004'},
         {'id': '002', 'os': {'name': 'Ubuntu', 'version': '16.04.1 LTS'}},
         {'id': '001', 'os': {'name': 'Ubuntu', 'version': '16.06.1 LTS'}},
         {'id': '007', 'os': {'name': 'Ubuntu', 'version': '18.04.1 LTS'}},
         {'id': '005', 'os': {'name': 'Ubuntu', 'version': '18.08.1 LTS'}},
         {'id': '010', 'os': {'name': 'Ubuntu', 'version': '24.04.3 LTS'}},
         {'id': '009', 'os': {'name': 'Windows', 'version': '10.0.0 XP'}},
         {'id': '008', 'os': {'name': 'Xubuntu', 'version': '18.04.1 LTS'}},
         {'id': '006', 'os': {'name': 'Xubuntu', 'version': '21.04.1 LTS'}},
     ]
     ),
    (['os.platform', 'os.minor', 'os.major'], 'desc',
     [
         {'id': '006', 'os': {'major': '21', 'minor': '04', 'platform': 'xubuntu'}},
         {'id': '008', 'os': {'major': '18', 'minor': '04', 'platform': 'xubuntu'}},
         {'id': '009', 'os': {'major': '10', 'minor': '00', 'platform': 'windows'}},
         {'id': '005', 'os': {'major': '18', 'minor': '08', 'platform': 'ubuntu'}},
         {'id': '001', 'os': {'major': '16', 'minor': '06', 'platform': 'ubuntu'}},
         {'id': '010', 'os': {'major': '24', 'minor': '04', 'platform': 'ubuntu'}},
         {'id': '007', 'os': {'major': '18', 'minor': '04', 'platform': 'ubuntu'}},
         {'id': '002', 'os': {'major': '16', 'minor': '04', 'platform': 'ubuntu'}},
         {'id': '003'},
         {'id': '004'}
     ]
     ),
])
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_sort_order(socket_mock, send_mock, fields, order, expected_items):
    """Test `sort` parameter of GET /agents endpoint with multiples and/or nested fields."""
    sorted_agents = get_agents(agent_list=full_agent_list, select=fields, sort={'fields': fields, 'order': order})
    assert isinstance(sorted_agents, AffectedItemsWazuhResult), 'The returned object is not an ' \
                                                                '"AffectedItemsWazuhResult". '
    assert sorted_agents.affected_items == expected_items, f'"Affected_items" does not match. Should be ' \
                                                           f'"{expected_items}". '


@pytest.mark.parametrize('agent_list, expected_ids', [
    ([], []),
    (['002', '001'], ['001', '002']),
    (['001', '999'], ['001']),
    (['001', '5\n', '١'], ['001']),
])
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.wdb_http.WazuhDBHTTPClient')
async def test_get_agents_summary(wdb_http_client_mock: AsyncMock, agent_list: list, expected_ids: list):
    """Test that get_agents_summary() sends wazuh-db only the ids of agents in the system."""
    summary = AgentsSummary(agents_by_status={'active': 10, 'disconnected': 2})
    wdb_http_client_mock.return_value.close = AsyncMock()
    get_agents_summary_mock = AsyncMock(return_value=summary)
    wdb_http_client_mock.return_value.get_agents_summary = get_agents_summary_mock

    agents_summary = await get_agents_summary.__wrapped__(agent_list)
    assert agents_summary['data'] == summary.to_dict()

    get_agents_summary_mock.assert_called_once_with(expected_ids)


@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_summary_status(socket_mock, send_mock):
    """Test `get_agents_summary` function from agent module."""
    summary = get_agents_summary_status(short_agent_list)
    assert isinstance(summary, WazuhResult), 'The returned object is not an "WazuhResult" instance.'
    # Asserts are based on what it should get from the fake database
    expected_results = {
        'connection': {'active': 3, 'disconnected': 1, 'never_connected': 1, 'pending': 1, 'total': 6}
    }
    summary_data = summary['data']

    assert summary_data == expected_results


@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_summary_os(connect_mock, send_mock):
    """Tests `get_os_summary function`."""
    summary = get_agents_summary_os(short_agent_list)
    assert isinstance(summary, AffectedItemsWazuhResult), 'The returned object is not an "WazuhResult" instance.'
    assert summary.affected_items == ['ubuntu'], f"Expected ['ubuntu'] OS but received '{summary['items']} instead."


@pytest.mark.parametrize('agent_list, failed_ids', [
    (['003', '004'], ['003', '004']),
    (['000', '003'], ['003']),
    (['000'], []),
    ([], []),
    (['999'], []),
    (['003', '999'], ['003']),
    (['001', '003'], [])
])
@patch('wazuh.agent.get_agents_info', return_value=set(short_agent_list))
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_summary_os_unknown_os(connect_mock, send_mock, agents_info_mock, agent_list, failed_ids):
    """Test `get_agents_summary_os` when some of the agents have not reported their OS.

    Parameters
    ----------
    agent_list : list
        List of agent IDs.
    failed_ids : list
        Agent IDs expected in `failed_items`.
    """
    summary = get_agents_summary_os(agent_list)

    assert summary.total_failed_items == len(failed_ids)
    rendered = summary.render()
    if failed_ids:
        assert summary.affected_items == []
        assert rendered['data']['failed_items'][0]['error']['code'] == 1776
        assert rendered['data']['failed_items'][0]['id'] == failed_ids
        assert rendered['error'] == 1
    else:
        assert rendered['data']['failed_items'] == []
        assert rendered['error'] == 0


@pytest.mark.parametrize('system_agents, agent_list, message', [
    (set(), [], 'No agents are registered'),
    (set(short_agent_list), ['999'], 'Could not get the operative system of the agents')
])
@patch('wazuh.agent.WazuhDBQueryAgents.run', return_value={'items': [], 'totalItems': 0})
@patch('socket.socket.connect')
def test_agent_get_agents_summary_os_no_agents(connect_mock, run_mock, system_agents, agent_list, message):
    """Test the message of `get_agents_summary_os` when no registered agent is in scope.

    Parameters
    ----------
    system_agents : set
        IDs of the agents registered in the system.
    agent_list : list
        Agent IDs in scope.
    message : str
        Expected message.
    """
    with patch('wazuh.agent.get_agents_info', return_value=system_agents):
        rendered = get_agents_summary_os(agent_list).render()

    assert rendered['message'] == message
    assert rendered['data']['failed_items'] == []
    assert rendered['error'] == 0


@pytest.mark.parametrize('agent_list, expected_items, error_code', [
    (['010'],        ['010'], None),   # v5.0.0 - succeeds
    (['001', '002'], [],      1761),   # v4.x agents - version guard rejects both
    (['001', '010'], ['010'], 1761),   # mixed - v4.x fails, v5.0 succeeds
    (['010', '500'], ['010'], 1701),   # v5.0 ok, 500 not found
    (['003'],        [],      1761),   # 'N/A' version (rejected startup) - must not raise, must be rejected
    (['004'],        [],      1774),  # no version in this node's DB - task created, answered with 1774
    (['004', '010'], ['010'], 1774),  # ditto, next to an agent this node does know
])
@patch('wazuh.agent.create_restart_tasks')
@patch('wazuh.agent.get_agents_info', return_value=set(short_agent_list))
@patch('wazuh.agent.WazuhDBQueryAgents.run')
@patch('wazuh.agent.WazuhDBQueryAgents.__init__', return_value=None)
@patch('wazuh.agent.WazuhDBQueryAgents.__enter__')
@patch('wazuh.agent.WazuhDBQueryAgents.__exit__')
async def test_agent_restart_agents(exit_mock, enter_mock, init_mock, run_mock, agents_info_mock, create_restart_mock, agent_list,
                              expected_items, error_code):
    """Test `restart_agents` function from agent module.

    Parameters
    ----------
    agent_list : List of str
        List of agent ID's.
    expected_items : List of str
        List of expected agent ID's returned by 'restart_agents'.
    error_code : int
        The expected error code.
    """
    # Mock WazuhDBQueryAgents to return agent info without connection status filtering
    mock_query = MagicMock()
    mock_query.run.return_value = {
        'items': [
            {'id': '001', 'version': 'v4.2.0'},
            {'id': '002', 'version': 'v4.0.0'},
            {'id': '010', 'version': 'v5.0.0'},
            {'id': '003', 'version': 'N/A'},
            # wazuh-db omits NULL columns, so an agent that has never connected to this node comes
            # back with no 'version' key at all -- which is not the same as the 'N/A' sentinel
            # above, and must not be read as a pre-5.0 agent.
            {'id': '004'}
        ]
    }
    enter_mock.return_value = mock_query

    # Mock task creation response. Keyed on the agents the function actually asks to queue, so the
    # result reflects the function's own reporting decisions and not the mock's.
    create_restart_mock.side_effect = \
        lambda agents, chunk_size, request_time: [{"data": [{"agent": agent_id, "error": 0} for agent_id in agents]}]

    result = await restart_agents(agent_list)
    assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
    assert result.affected_items == expected_items, f'"Affected_items" does not match. Should be "{expected_items}".'
    if result.failed_items:
        code = next(iter(result.failed_items.keys())).code
        assert code == error_code, f'"{error_code}" code was expected but "{code}" was received.'

    if '004' in agent_list:
        # This node holds no version for 004: the task is still created, because the agent may poll
        # here next, but the answer is 1774 and never an affected item -- claiming success would
        # override, on a merge, the verdict of the node that does know the agent.
        assert '004' in create_restart_mock.call_args[0][0], 'The task must be created for the agent anyway.'
        assert '004' not in result.affected_items, '004 must not be reported as affected by this node.'
        assert any(error.code == 1774 and '004' in ids for error, ids in result.failed_items.items()), \
            '004 must be reported with 1774 by a node that has no information about it.'


@pytest.mark.parametrize('agent_list, expected_items, error_code', [
    (['010'],        ['010'], None),   # v5.0.0 - succeeds
    (['001', '002'], [],      1761),   # v4.x agents - version guard rejects both
    (['001', '010'], ['010'], 1761),   # mixed - v4.x fails, v5.0 succeeds
    (['010', '500'], ['010'], 1701),   # v5.0 ok, 500 not found
    (['003'],        [],      1761),   # 'N/A' version (rejected startup) - must not raise, must be rejected
    (['004'],        [],      1774),  # no version in this node's DB - task created, answered with 1774
    (['004', '010'], ['010'], 1774),  # ditto, next to an agent this node does know
])
@patch('wazuh.agent.create_reload_tasks')
@patch('wazuh.agent.get_agents_info', return_value=set(short_agent_list))
@patch('wazuh.agent.WazuhDBQueryAgents.run')
@patch('wazuh.agent.WazuhDBQueryAgents.__init__', return_value=None)
@patch('wazuh.agent.WazuhDBQueryAgents.__enter__')
@patch('wazuh.agent.WazuhDBQueryAgents.__exit__')
async def test_agent_reload_agents(exit_mock, enter_mock, init_mock, run_mock, agents_info_mock, create_reload_mock, agent_list,
                                   expected_items, error_code):
    """Test `reload_agents` function from agent module.

    Parameters
    ----------
    agent_list : List of str
        List of agent ID's.
    expected_items : List of str
        List of expected agent ID's returned by 'reload_agents'.
    error_code : int
        The expected error code.
    """
    # Mock WazuhDBQueryAgents to return agent info without connection status filtering
    mock_query = MagicMock()
    mock_query.run.return_value = {
        'items': [
            {'id': '001', 'version': 'v4.2.0'},
            {'id': '002', 'version': 'v4.0.0'},
            {'id': '010', 'version': 'v5.0.0'},
            {'id': '003', 'version': 'N/A'},
            # wazuh-db omits NULL columns, so an agent that has never connected to this node comes
            # back with no 'version' key at all -- which is not the same as the 'N/A' sentinel
            # above, and must not be read as a pre-5.0 agent.
            {'id': '004'}
        ]
    }
    enter_mock.return_value = mock_query

    # Mock task creation response. Keyed on the agents the function actually asks to queue, so the
    # result reflects the function's own reporting decisions and not the mock's.
    create_reload_mock.side_effect = \
        lambda agents, chunk_size, request_time: [{"data": [{"agent": agent_id, "error": 0} for agent_id in agents]}]

    result = await reload_agents(agent_list)
    assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
    assert result.affected_items == expected_items, f'"Affected_items" does not match. Should be "{expected_items}".'
    if result.failed_items:
        code = next(iter(result.failed_items.keys())).code
        assert code == error_code, f'"{error_code}" code was expected but "{code}" was received.'

    if '004' in agent_list:
        # This node holds no version for 004: the task is still created, because the agent may poll
        # here next, but the answer is 1774 and never an affected item -- claiming success would
        # override, on a merge, the verdict of the node that does know the agent.
        assert '004' in create_reload_mock.call_args[0][0], 'The task must be created for the agent anyway.'
        assert '004' not in result.affected_items, '004 must not be reported as affected by this node.'
        assert any(error.code == 1774 and '004' in ids for error, ids in result.failed_items.items()), \
            '004 must be reported with 1774 by a node that has no information about it.'


@pytest.mark.parametrize('func, task_mock_name', [
    (restart_agents, 'wazuh.agent.create_restart_tasks'),
    (reload_agents, 'wazuh.agent.create_reload_tasks'),
])
@patch('wazuh.agent.get_agents_info', return_value=set(short_agent_list))
@patch('wazuh.agent.WazuhDBQueryAgents.run')
@patch('wazuh.agent.WazuhDBQueryAgents.__init__', return_value=None)
@patch('wazuh.agent.WazuhDBQueryAgents.__enter__')
@patch('wazuh.agent.WazuhDBQueryAgents.__exit__')
async def test_agent_restart_reload_agents_request_time(exit_mock, enter_mock, init_mock, run_mock, agents_info_mock,
                                                        func, task_mock_name):
    """Test that the API's timestamp reaches task creation untouched.

    The task id is derived from it, so every cluster node serving the same broadcast request has to
    stamp the identical one: with a per-node timestamp the same logical restart gets a different id
    on each node, and an agent that polls two of them runs it twice -- the agent only skips a task
    id it has already run.
    """
    mock_query = MagicMock()
    mock_query.run.return_value = {'items': [{'id': '010', 'version': 'v5.0.0'}]}
    enter_mock.return_value = mock_query

    with patch(task_mock_name) as create_mock:
        create_mock.return_value = [{'data': [{'agent': '010', 'error': 0}]}]

        await func(['010'], request_time=1700000000)
        assert create_mock.call_args[0][2] == 1700000000, "The caller's timestamp must be the one used."

        # A caller of its own (not the API) still gets a task: the timestamp is only defaulted.
        create_mock.reset_mock()
        await func(['010'])
        assert isinstance(create_mock.call_args[0][2], int)


@pytest.mark.parametrize('func, task_mock_name', [
    (restart_agents, 'wazuh.agent.create_restart_tasks'),
    (reload_agents, 'wazuh.agent.create_reload_tasks'),
])
@patch('wazuh.agent.get_agents_info', return_value=set(short_agent_list))
@patch('wazuh.agent.WazuhDBQueryAgents.run')
@patch('wazuh.agent.WazuhDBQueryAgents.__init__', return_value=None)
@patch('wazuh.agent.WazuhDBQueryAgents.__enter__')
@patch('wazuh.agent.WazuhDBQueryAgents.__exit__')
async def test_agent_restart_reload_agents_task_not_stored(exit_mock, enter_mock, init_mock, run_mock,
                                                           agents_info_mock, func, task_mock_name):
    """A task the manager could not store is answered with 1775, even for an agent this node cannot judge.

    1774 tells the operator the command is queued on this node and will run when the agent connects
    there. With nothing written that is a promise about a row that does not exist, so the creation
    failure is what gets reported -- for an agent with no version here exactly as for any other.
    """
    mock_query = MagicMock()
    mock_query.run.return_value = {'items': [{'id': '004'}, {'id': '010', 'version': 'v5.0.0'}]}
    enter_mock.return_value = mock_query

    with patch(task_mock_name) as create_mock:
        create_mock.return_value = [{'data': [
            {'agent': '004', 'error': 4, 'message': 'The task manager did not store the task'},
            {'agent': '010', 'error': 0},
        ]}]

        result = await func(['004', '010'])

    assert result.affected_items == ['010']
    reported = {error.code: ids for error, ids in result.failed_items.items()}
    assert reported == {1775: {'004'}}, 'A task that was never written must not be answered with 1774.'


@pytest.mark.parametrize('agent_list, expected_items', [
    (['001', '002', '003'], ['001', '002', '003']),
    (['001', '400', '002', '500'], ['001', '002'])
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents(socket_mock, send_mock, agent_list, expected_items):
    """Test `get_agents` function from agent module.

    Parameters
    ----------
    agent_list : List of str
        List of agent ID's.
    expected_items : List of str
        List of expected agent ID's returned by 'get_agents'.
    """
    result = get_agents(agent_list=agent_list, select=['id'])
    assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
    assert result.affected_items
    assert len(result.affected_items) == len(expected_items)
    assert (expected_id == agent_id for expected_id, agent_id in zip(expected_items, result.affected_items))
    if result.failed_items:
        assert (failed_item.message == 'Agent does not exist' for failed_item in result.failed_items.keys())


@pytest.mark.parametrize('group, group_exists, expected_agents', [
    ('default', True, ['001', '002', '005', '010']),
    ('not_exists_group', False, None)
])
@patch('wazuh.agent.get_agents')
@patch('wazuh.agent.get_groups')
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_in_group(socket_mock, send_mock, mock_get_groups, mock_get_agents, group, group_exists,
                                   expected_agents):
    """Test `get_agents_in_group` from agent module.

    Parameters
    ----------
    group : str
        Name of the group to which the agent belongs.
    group_exists : bool
        Value to be returned by the mocked function 'group_exists'.
    expected_agents : List of str
        List of agent ID's that belongs to a given group.
    """
    mock_get_groups.return_value = ['default']
    if group_exists:
        # Since the decorator is mocked, pass `group_list` using `call_args` from mock
        get_agents_in_group(group_list=[group], select=['id'])
        kwargs = mock_get_agents.call_args[1]
        agents = get_agents(agent_list=short_agent_list, **kwargs)
        assert agents.affected_items
        assert len(agents.affected_items) == len(expected_agents)
        for expected_agent, affected_agent in zip(expected_agents, agents.affected_items):
            assert expected_agent == next(iter(affected_agent.values()))
    else:
        # If not `group_exists`, expect an error
        with pytest.raises(WazuhResourceNotFound, match='.* 1710 .*'):
            get_agents_in_group(group_list=[group])


@pytest.mark.parametrize('group, q, expected_q', [
    ('default', '(name~wazuh,status~active)', 'group=default;((name~wazuh,status~active))'),
    ('default', 'name~wazuh,status~active', 'group=default;(name~wazuh,status~active)')
])
@patch('wazuh.agent.get_agents')
@patch('wazuh.agent.get_groups')
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_in_group_q_formats(socket_mock, send_mock, mock_get_groups, mock_get_agents, group,
                                             q, expected_q):
    """Test the formatting of the `q` parameter in `get_agents_in_group` from agent module.

    Parameters
    ----------
    group : str
        Name of the group to which the agent belongs.
    q : str
        Value of the q parameter.
    expected_q : str
        Value of the expected q parameter used in the `get_agents` call.
    """
    mock_get_groups.return_value = ['default']
    # Since the decorator is mocked, pass `group_list` using `call_args` from mock
    get_agents_in_group(group_list=[group], q=q)
    kwargs = mock_get_agents.call_args.kwargs

    assert kwargs['q'] == expected_q


@pytest.mark.parametrize('q', ['name=a),(id>0', '(name=a'])
@patch('wazuh.agent.get_agents')
@patch('wazuh.agent.get_groups', return_value=['default'])
def test_agent_get_agents_in_group_unbalanced_q(mock_get_groups, mock_get_agents, q):
    """A q closing the `group=X;(q)` wrapper from inside would escape the group condition, so it is rejected."""
    with pytest.raises(WazuhError, match='.* 1407 .*'):
        get_agents_in_group(group_list=['default'], q=q)

    mock_get_agents.assert_not_called()


@patch('wazuh.agent.get_agents')
@patch('wazuh.agent.get_groups', return_value=['default', 'null'])
def test_agent_get_agents_in_group_reserved_name(mock_get_groups, mock_get_agents):
    """A group named `null` is rejected: `group=null` would select the agents with no group."""
    with pytest.raises(WazuhError, match='.* 1722 .*'):
        get_agents_in_group(group_list=['null'])

    mock_get_agents.assert_not_called()


@pytest.mark.parametrize('agent_list, expected_items', [
    (['001', '002', '003'], ['001', '002', '003']),
    (['001', '400', '002', '500'], ['001', '002'])
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_keys(socket_mock, send_mock, agent_list, expected_items):
    """Test `get_agents_keys` from agent module.

    Parameters
    ----------
    agent_list : List of str
        List of agent ID's.
    expected_items : List of str
        List of expected agent ID's returned by 'get_agents_keys'.
    """
    agent_keys = get_agents_keys(agent_list=agent_list)
    assert agent_keys.affected_items
    assert len(agent_keys.affected_items) == len(expected_items)
    for expected_id, agent in zip(expected_items, agent_keys.affected_items):
        assert expected_id == agent['id']
        assert agent['key']
        if agent_keys.failed_items:
            assert (failed_item.message == 'Agent does not exist' for failed_item in agent_keys.failed_items.keys())


@pytest.mark.parametrize('agent_list, filters, q, error_code, expected_items', [
    (full_agent_list, {'status': 'all', 'older_than': '1s'}, None, None, full_agent_list),
    (full_agent_list, {'status': 'all', 'older_than': '1s', 'group': 'group-0'}, None, 1731, ['001', '002']),
    (full_agent_list, {'status': 'all', 'older_than': '1s', 'group': 'group-1'}, None, 1731, ['006', '008']),
    (full_agent_list, {'status': 'all', 'older_than': '1s', 'group': 'group-2'}, None, 1731, ['007', '008']),
    (full_agent_list, {'status': 'all', 'older_than': '1s', 'registerIP': 'any'}, None, 1731,
     ['001', '003', '004', '006', '007', '008', '009']),
    (full_agent_list, {'status': 'all', 'older_than': '1s', 'ip': '172.17.0.202'}, None, 1731, ['001']),
    (full_agent_list, {'status': 'all', 'older_than': '1s', 'name': 'agent-6'}, None, 1731, ['006']),
    (full_agent_list, {'status': 'all', 'older_than': '1s', 'version': 'Wazuh v4.2.0'}, None, 1731, ['002']),
    (full_agent_list, {'status': 'all', 'older_than': '1s', 'os.name': 'ubuntu'}, None, 1731,
     ['001', '002', '005', '007', '010']),
    (full_agent_list, {'status': 'all', 'older_than': '1s', 'os.version': '16.04.1 LTS'}, None, 1731, ['002']),
    (full_agent_list, {'status': 'all', 'older_than': '1s', 'os.platform': 'centos'}, None, 1731, []),
    (['001', '500'], {'status': 'all', 'older_than': '1s'}, None, 1701, ['001']),
    (['001', '002'], {'status': 'all', 'older_than': '1s'}, None, WazuhError(1726), None),
])
@patch('wazuh.agent.Agent.remove')
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_delete_agents(socket_mock, send_mock, mock_remove, agent_list, filters, q, error_code, expected_items):
    """Test `delete_agents` function from agent module.

    Parameters
    ----------
    agent_list : List of str
        List of agent ID's.
    filters : dict
        Defines required field filters. Format: {"field1":"value1", "field2":["value2","value3"]}
    q : str
        Defines query to filter in DB.
    error_code : int
        The expected error code.
    expected_items : List of str
        List of expected agent ID's returned by
    """
    if not isinstance(error_code, WazuhException):
        result = delete_agents(agent_list, filters=filters, q=q)
        assert result.affected_items == sorted(expected_items), \
            f'"Affected_items" does not match. Should be "{result.affected_items}".'
        if result.failed_items:
            assert next(iter(result.failed_items)).code == error_code
    else:
        with pytest.raises(error_code.__class__, match=f'.* {error_code.code} .*'):
            mock_remove.side_effect = error_code
            delete_agents(agent_list, filters=filters, q=q)


@pytest.mark.parametrize('name, agent_id, key, force', [
    ('agent-1', '011', 'b3650e11eba2f27er4d160c69de533ee7eed601636a85ba2455d53a90927747f', None),
    ('agent-1', '012', 'b3650e11eba2f27er4d160c69de533ee7eed601636a85ba2455d53a90927747f', {'enabled': True}),
    ('a' * 129, '002', 'f304f582f2417a3fddad69d9ae2b4f3b6e6fda788229668af9a6934d454ef44d', None)
])
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.agent.WazuhSocketJSON')
@patch('wazuh.core.agent.get_manager_status', return_value={'wazuh-manager-authd': 'running'})
def test_agent_add_agent(manager_status_mock, socket_mock, name, agent_id, key, force):
    """Test `add_agent` from agent module.

    Parameters
    ----------
    name : str
        Name of the agent.
    agent_id : str
        ID of the agent whose name is the specified one.
    key : str
        The agent key.
    force : dict
        Force parameters.
    """
    # A caller that may replace agents, so `force` reaches authd whatever an earlier test left in the context
    token = common.rbac.set(CREATE_AND_DELETE)
    try:
        socket_mock.return_value.receive.return_value = {"id": agent_id, "key": key}
        add_result = add_agent(name=name, agent_id=agent_id, key=key, force=force)

        assert add_result.dikt['data']['id'] == agent_id
        assert add_result.dikt['data']['key']
    except WazuhError as e:
        assert e.code == 1738, 'The exception was raised as expected but "error_code" does not match.'
    finally:
        common.rbac.reset(token)


CREATE_ONLY = {'rbac_mode': 'white', 'agent:create': {'*:*:*': 'allow'}}
CREATE_AND_DELETE = {'rbac_mode': 'white', 'agent:create': {'*:*:*': 'allow'},
                     'agent:delete': {'agent:id:*': 'allow'}}
FORCE_ENABLED = {'enabled': True, 'disconnected_time': {'enabled': True, 'value': '1h'},
                 'after_registration_time': '1h'}
FORCE_DISABLED = {'enabled': False, 'disconnected_time': {'enabled': True, 'value': '1h'},
                  'after_registration_time': '1h'}


def _add_agent_as(permissions: dict, force):
    """Run `add_agent` with the given RBAC permissions, returning the message sent to authd or the error."""
    token = common.rbac.set(permissions)
    try:
        with patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys')), \
                patch('wazuh.core.agent.get_manager_status', return_value={'wazuh-manager-authd': 'running'}), \
                patch('wazuh.core.agent.WazuhSocketJSON') as socket_mock:
            socket_mock.return_value.receive.return_value = {'id': '011', 'key': 'a' * 64}
            try:
                add_agent(name='agent-new', ip='any', force=force)
            except WazuhPermissionError as e:
                socket_mock.return_value.send.assert_not_called()
                return None, e
            socket_mock.return_value.send.assert_called_once()
            return socket_mock.return_value.send.call_args.args[0], None
    finally:
        common.rbac.reset(token)


@pytest.mark.parametrize('permissions', [
    CREATE_ONLY,
    # agent:delete over each agent by id, but not over agent:id:*
    {'rbac_mode': 'white', 'agent:create': {'*:*:*': 'allow'},
     'agent:delete': {f'agent:id:{agent_id}': 'allow' for agent_id in full_agent_list}},
    # agent:delete over agent:id:* except one agent
    {'rbac_mode': 'white', 'agent:create': {'*:*:*': 'allow'},
     'agent:delete': {'agent:id:*': 'allow', 'agent:id:003': 'deny'}},
    {'rbac_mode': 'black', 'agent:delete': {'agent:id:*': 'deny'}},
])
def test_agent_add_agent_force_requires_agent_delete(permissions):
    """A `force` that enables replacement is refused, before authd is called, without 'agent:delete' over every
    agent."""
    message, error = _add_agent_as(permissions, dict(FORCE_ENABLED))
    assert message is None
    assert error.code == 4000


@pytest.mark.parametrize('permissions', [
    CREATE_AND_DELETE,
    {'rbac_mode': 'black'},
])
def test_agent_add_agent_force_with_agent_delete(permissions):
    """A `force` that enables replacement reaches authd unchanged when the caller may delete every agent."""
    message, error = _add_agent_as(permissions, dict(FORCE_ENABLED))
    assert error is None
    assert message['arguments']['force']['enabled'] is True


def test_agent_add_agent_force_disabled_needs_only_agent_create():
    """A `force` that disables replacement needs only 'agent:create'."""
    message, error = _add_agent_as(CREATE_ONLY, dict(FORCE_DISABLED))
    assert error is None
    assert message['arguments']['force']['enabled'] is False


@pytest.mark.parametrize('permissions, expected_force', [
    (CREATE_ONLY, False),
    (CREATE_AND_DELETE, None),
])
def test_agent_add_agent_without_force(permissions, expected_force):
    """Without `force`, a caller with only 'agent:create' is served with replacement disabled, and one that may
    delete every agent leaves the node's `auth.force` policy to authd."""
    message, error = _add_agent_as(permissions, None)
    assert error is None
    if expected_force is None:
        assert 'force' not in message['arguments']
    else:
        assert message['arguments']['force']['enabled'] is expected_force


@pytest.mark.parametrize('group_list, q, expected_result', [
    (['group-1', 'group-2'], None, ['group-1', 'group-2']),
    (['invalid_group'], None, []),
    (['group-1', 'group-2'], 'name~1', ['group-1']),
    (['group-1', 'group-2', 'group-3'], 'mergedSum=53639ee219f6ba6854bb0e8f86d5abf1', ['group-1', 'group-2']),
    ([], '', []) # An empty group_list should return nothing
])
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agent_groups(socket_mock, send_mock, group_list, q, expected_result):
    """Test `get_agent_groups` from agent module.

    This will check if the provided groups exists.

    Parameters
    ----------
    group_list : List of str
        List of groups to check if they exists.
    expected_result : List of str
        List of expected groups to be returned by 'get_agent_groups'.
    """
    group_result = get_agent_groups(group_list, q=q)
    assert len(group_result.affected_items) == len(expected_result)
    for item, group_name in zip(group_result.affected_items, group_list):
        assert item['name'] == group_name
        assert item['mergedSum']
        assert item['configSum']


@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.agent.get_groups', return_value={'default', 'group-1', 'group-2', '007'})
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agent_groups_leading_zeros(socket_mock, send_mock, mock_get_groups):
    """Test the RBAC group filter matches the group named 007 and not the group named 7."""
    test_data.cur.execute("INSERT INTO `group` (name) VALUES ('7'), ('007')")
    try:
        # `get_agent_groups` drops names outside the allowed list, so the query result is checked directly.
        with WazuhDBQueryGroup(filters={'rbac_ids': ['007']}, rbac_negate=False, limit=None) as group_query:
            queried_names = [group['name'] for group in group_query.run()['items']]
        group_result = get_agent_groups(['007'])
    finally:
        test_data.cur.execute("DELETE FROM `group` WHERE name IN ('7', '007')")

    assert queried_names == ['007']
    assert [item['name'] for item in group_result.affected_items] == ['007']


@pytest.mark.parametrize('readable', [set(), {'006'}, {'008'}, {'001', '007', '008'}])
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agent_groups_counts_only_readable_agents(socket_mock, send_mock, readable):
    """A group's count leaves out the agents the caller may not read."""
    groups = ['group-1', 'group-2', 'group-empty']
    expected = {group: 0 for group in groups}
    for (group, agent_id) in test_data.cur.execute(
            'SELECT `group`.name, belongs.id_agent FROM `group` JOIN belongs ON `group`.id = belongs.id_group'):
        if group in expected and str(agent_id).zfill(3) in readable:
            expected[group] += 1

    with patch('wazuh.agent.permitted_agent_ids', return_value=readable):
        result = get_agent_groups(groups)

    counts = {item['name']: item['count'] for item in result.affected_items}
    assert {'group-1', 'group-2'} <= counts.keys()
    assert counts == {name: expected[name] for name in counts}


@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agent_groups_counts_every_agent_when_all_readable(socket_mock, send_mock):
    """A caller who may read every agent gets the stored counts, and no extra agent query is run."""
    with patch('wazuh.agent.permitted_agent_ids', side_effect=lambda: wazuh_agent.get_agents_info()), \
            patch('wazuh.agent.WazuhDBQueryAgents') as agent_query:
        result = get_agent_groups(['group-1', 'group-2'])

    agent_query.assert_not_called()
    stored = dict(test_data.cur.execute('SELECT `group`.name, count(belongs.id_agent) FROM `group` LEFT JOIN belongs '
                                        'ON `group`.id = belongs.id_group GROUP BY `group`.name').fetchall())
    counts = {item['name']: item['count'] for item in result.affected_items}
    assert counts == {'group-1': stored['group-1'], 'group-2': stored['group-2']} == {'group-1': 2, 'group-2': 2}


@pytest.mark.parametrize('db_global, system_groups, error_code', [
    (test_global_bd_path, 'invalid_group', 1710)
])
@patch('wazuh.agent.get_groups')
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agent_groups_exceptions(socket_mock, send_mock, mock_get_groups, db_global, system_groups,
                                           error_code):
    """Test `get_agent_groups` function from agent module raises the expected exceptions if an invalid 'global.db' path
    or group is specified.

    """
    mock_get_groups.return_value = {'valid-group'}
    try:
        group_result = get_agent_groups(group_list=[system_groups])
        assert group_result.failed_items
        assert next(iter(group_result.failed_items)).code == error_code
    except WazuhException as e:
        assert e.code == error_code, 'The exception was raised as expected but "error_code" does not match.'


@pytest.mark.parametrize('group_list', [
    ['group-1'],
    ['invalid-group']
])
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
def test_agent_get_group_files(group_list):
    """Test `get_group_files` from agent module.

    Parameters
    ----------
    group_list : List of str
        List of groups to get their files.
    """
    if group_list == ['invalid-group']:
        # A missing group is a missing resource (404), not a 200 with a failed item.
        with pytest.raises(WazuhResourceNotFound, match='.* 1710 .*'):
            get_group_files(group_list=group_list)
    else:
        result = get_group_files(group_list=group_list)
        # Assert 'items' contains agent.conf and merged.mg and 'hash' is not empty
        assert result.total_affected_items == 2
        assert set(item['filename'] for item in result.affected_items).difference(
            set(['agent.conf', 'merged.mg'])) == set()
        for item in result.affected_items:
            assert item['hash']


@pytest.mark.parametrize('shared_path, group_list, group_exists, side_effect, expected_exception', [
    (test_shared_path, ['none'], False, None, WazuhResourceNotFound(1710)),
    ('invalid-path', ['default'], True, None, WazuhResourceNotFound(1006)),
    (test_shared_path, ['default'], True, WazuhError(1405), WazuhError(1405)),
    (test_shared_path, ['default'], True, WazuhException(1400), WazuhInternalError(1727))
])
@patch('wazuh.agent.process_array')
@patch('wazuh.core.agent.Agent.group_exists')
def test_agent_get_group_files_exceptions(mock_group_exists, mock_process_array, shared_path, group_list, group_exists,
                                          side_effect, expected_exception):
    """Test `get_group_files` function from agent module raises the expected exceptions if an invalid 'global.db' path
    is specified.

    Parameters
    ----------
    group_list : List of str
        List of groups to get their files.
    group_exists : bool
        Value to be returned by the mocked function `group_exists`.
    side_effect : Exception
        Exception type to be raised by the mocked `process_array` function.
    expected_exception : Exception
        Exception expected to be raised by `get_group_files` with the given parameters.
    """
    with patch('wazuh.core.common.SHARED_PATH', new=shared_path):
        mock_group_exists.return_value = group_exists
        mock_process_array.side_effect = side_effect
        with pytest.raises(type(expected_exception)) as exc_info:
            get_group_files(group_list=group_list)
        assert exc_info.value.code == expected_exception.code, 'The exception raised is not the one expected.'
        # A missing group or directory is a 404 naming the group, never the absolute path.
        assert 'invalid-path' not in str(exc_info.value)


@pytest.mark.parametrize('group_id', [
    'non-existent-group',
    'invalid-group'
])
@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.core.common.wazuh_gid', return_value=getgrnam('root'))
@patch('wazuh.core.common.wazuh_uid', return_value=getpwnam('root'))
@patch('wazuh.agent.chown_r')
def test_create_group(chown_mock, uid_mock, gid_mock, group_id):
    """Test `create_group` function from agent module.

    When a group is created a folder with the same name is created in `common.SHARED_PATH`.

    Parameters
    ----------
    group_id : str
        Name of the group to be created.
    """
    expected_msg = f"Group '{group_id}' created."
    path_to_group = os.path.join(test_shared_path, group_id)
    try:
        result = create_group(group_id)
        assert isinstance(result, WazuhResult), 'The returned object is not an "WazuhResult" instance.'
        assert len(result.dikt) == 1, \
            f'Result dikt length is "{len(result.dikt)}" instead of "1". Result dikt content is: {result.dikt}'
        assert result.dikt['message'] == expected_msg, \
            f'The "result.dikt[\'message\']" received is not the expected.\n' \
            f'Expected: "{expected_msg}"\n' \
            f'Received: "{result.dikt["message"]}"'
        assert os.path.exists(path_to_group), \
            f'The path "{path_to_group}" does not exists and should be created by "create_group" function.'
    finally:
        # Remove the new folder to avoid affecting other tests
        shutil.rmtree(path_to_group, ignore_errors=True)


@pytest.mark.parametrize('group_id, exception, exception_code', [
    ('default', WazuhError, 1711),
    ('group-1', WazuhError, 1711),
    ('invalid!', WazuhError, 1722),
    ('delete-me', WazuhInternalError, 1005),
    ('agent-template.conf', WazuhError, 1713)
])
@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
def test_create_group_exceptions(group_id, exception, exception_code):
    """Test `create_group` function from agent module raises the expected exceptions if an invalid `group_id` is
    specified.

    Parameters
    ----------
    group_id : str
        The invalid group id to use.
    exception : Exception
        The expected exception to be raised by `create_group`.
    exception_code : int
        Expected error code for the Wazuh Exception object raised by `get_group_files` with the given parameters.
    """
    try:
        create_group(group_id)
    except exception as e:
        assert e.code == exception_code
    finally:
        # Remove the new group file to avoid affecting the next tests
        shutil.rmtree(os.path.join(test_shared_path, 'delete-me'), ignore_errors=True)


def _remove_group_and_tmp_dirs(group_id):
    """Remove a test group directory plus any leftover `create_group` temporary build directories.

    Parameters
    ----------
    group_id : str
        Group ID whose final and temporary directories should be removed.
    """
    shutil.rmtree(os.path.join(test_shared_path, group_id), ignore_errors=True)
    tmp_parent = os.path.dirname(test_shared_path)
    for entry in os.listdir(tmp_parent):
        if entry.startswith('.group.tmp-'):
            shutil.rmtree(os.path.join(tmp_parent, entry), ignore_errors=True)


@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.core.common.wazuh_gid', return_value=1234)
@patch('wazuh.core.common.wazuh_uid', return_value=1000)
@patch('wazuh.agent.chown_r')
def test_create_group_final_ownership_and_mode(chown_mock, uid_mock, gid_mock):
    """Test that `create_group` chowns the directory before it is exposed at its final path, and
    leaves the final directory at mode 0700 with its files at 0660.
    """
    group_id = 'mode-check-group'
    path_to_group = os.path.join(test_shared_path, group_id)
    try:
        create_group(group_id)

        # `chown_r` must run on the hidden build directory, not on the final group path: it has
        # not been renamed into place yet at that point.
        chown_mock.assert_called_once()
        chowned_path, chowned_uid, chowned_gid = chown_mock.call_args[0]
        assert chowned_path != path_to_group
        assert chowned_path.startswith(os.path.join(os.path.dirname(test_shared_path), '.group.tmp-'))
        assert chowned_uid == 1000
        assert chowned_gid == 1234

        assert os.path.exists(path_to_group), 'The group path should exist once `create_group` returns.'
        dir_mode = stat.S_IMODE(os.stat(path_to_group).st_mode)
        file_mode = stat.S_IMODE(os.stat(os.path.join(path_to_group, 'agent.conf')).st_mode)
        assert dir_mode == 0o700, f'Expected group directory mode 0o700, got {oct(dir_mode)}.'
        assert file_mode == 0o660, f'Expected group file mode 0o660, got {oct(file_mode)}.'
    finally:
        _remove_group_and_tmp_dirs(group_id)


@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.core.common.wazuh_gid', return_value=getgrnam('root'))
@patch('wazuh.core.common.wazuh_uid', return_value=getpwnam('root'))
@patch('wazuh.agent.chown_r')
def test_create_group_longest_valid_name(chown_mock, uid_mock, gid_mock):
    """Test that `create_group` accepts a group name of the maximum length the validator allows: the
    temporary build directory's name does not grow with the group name.
    """
    group_id = 'g' * 255
    try:
        create_group(group_id)
        assert os.path.isdir(os.path.join(test_shared_path, group_id))
        chowned_path = chown_mock.call_args[0][0]
        assert group_id not in os.path.basename(chowned_path)
        assert len(os.path.basename(chowned_path)) == len('.group.tmp-') + 32
    finally:
        _remove_group_and_tmp_dirs(group_id)


@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.agent.full_copy', side_effect=OSError('disk full'))
def test_create_group_cleans_up_tmp_dir_when_full_copy_fails(full_copy_mock):
    """Test that `create_group` removes its temporary build directory and never creates the final
    group path if `full_copy` fails partway through the build.
    """
    group_id = 'failed-copy-group'
    path_to_group = os.path.join(test_shared_path, group_id)
    try:
        with pytest.raises(WazuhInternalError) as exc_info:
            create_group(group_id)
        assert exc_info.value.code == 1005
        assert not os.path.exists(path_to_group), \
            f'"{path_to_group}" should not exist after a failed `create_group` call.'
        leftover_tmp_dirs = [entry for entry in os.listdir(os.path.dirname(test_shared_path))
                             if entry.startswith('.group.tmp-')]
        assert not leftover_tmp_dirs, f'Temporary build directories were not cleaned up: {leftover_tmp_dirs}'
    finally:
        _remove_group_and_tmp_dirs(group_id)


@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.agent.chown_r', side_effect=PermissionError('Operation not permitted'))
def test_create_group_cleans_up_tmp_dir_when_chown_fails(chown_mock):
    """Test that `create_group` removes its temporary build directory and never creates the final
    group path if `chown_r` fails, e.g. when the process lacks permission to change ownership.
    """
    group_id = 'failed-chown-group'
    path_to_group = os.path.join(test_shared_path, group_id)
    try:
        with pytest.raises(WazuhInternalError) as exc_info:
            create_group(group_id)
        assert exc_info.value.code == 1005
        assert not os.path.exists(path_to_group), \
            f'"{path_to_group}" should not exist after a failed `create_group` call.'
        leftover_tmp_dirs = [entry for entry in os.listdir(os.path.dirname(test_shared_path))
                             if entry.startswith('.group.tmp-')]
        assert not leftover_tmp_dirs, f'Temporary build directories were not cleaned up: {leftover_tmp_dirs}'
    finally:
        _remove_group_and_tmp_dirs(group_id)


@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.core.common.wazuh_gid', return_value=1234)
@patch('wazuh.core.common.wazuh_uid', return_value=1000)
def test_create_group_final_path_not_visible_until_build_completes(uid_mock, gid_mock):
    """Test that the final group path never appears until the build is done: it must not exist
    while `full_copy`/`chown_r`/`chmod_r` run, only after the atomic rename that follows them.

    This is the regression this fix targets: a process watching `common.SHARED_PATH` (e.g.
    manager-modulesd's inotify-driven group sync) must never observe a partially-built or
    wrong-owned directory at the final group path.
    """
    group_id = 'visibility-check-group'
    path_to_group = os.path.join(test_shared_path, group_id)

    def assert_not_yet_visible(*args, **kwargs):
        assert not os.path.exists(path_to_group), \
            'The final group path must not exist before the build completes and is renamed into place.'

    try:
        with patch('wazuh.agent.full_copy', side_effect=assert_not_yet_visible) as full_copy_mock, \
             patch('wazuh.agent.chown_r', side_effect=assert_not_yet_visible) as chown_mock, \
             patch('wazuh.agent.chmod_r', side_effect=assert_not_yet_visible) as chmod_r_mock:
            create_group(group_id)

        full_copy_mock.assert_called_once()
        chown_mock.assert_called_once()
        chmod_r_mock.assert_called_once()
        assert os.path.exists(path_to_group), 'The group path should exist once `create_group` returns.'
    finally:
        _remove_group_and_tmp_dirs(group_id)


@pytest.mark.parametrize('group_list', [
    ['group-1'],
    ['group-1', 'group-2']
])
@patch('wazuh.agent.get_groups')
@patch('wazuh.agent.Agent.delete_single_group')
def test_agent_delete_groups(mock_delete, mock_get_groups, group_list):
    """Test `delete_groups` function from agent module.

    Parameters
    ----------
    group_list : List of str
        List of groups to be deleted.
    """

    def groups():
        return set(group_list)

    mock_get_groups.side_effect = groups
    result = delete_groups(group_list)
    # Check typing
    assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
    assert isinstance(result.affected_items, list)
    # Check affected items
    assert result.total_affected_items == len(result.affected_items)
    assert result.affected_items == group_list

    mock_delete.assert_has_calls([call(group) for group in group_list])

    # Check failed items
    assert result.total_failed_items == 0


@pytest.mark.parametrize('group_list, expected_errors', [
    (['none-1'], [WazuhResourceNotFound(1710)]),
    (['default'], [WazuhError(1712)]),
    (['none-1', 'none-2'], [WazuhResourceNotFound(1710)]),
    (['default', 'none-1'], [WazuhError(1712), WazuhResourceNotFound(1710)]),
])
@patch('wazuh.agent.get_groups')
def test_agent_delete_groups_other_exceptions(mock_get_groups, group_list, expected_errors):
    """Test `delete_groups` function from agent module returns the expected exceptions when using invalid group lists.

    Parameters
    ----------
    group_list : List of str
        List of groups to be deleted.
    expected_errors : list of WazuhError
        List of expected WazuhError to be raised by delete_groups if a group is not valid. An exception will be returned
        for each invalid group.
    """
    mock_get_groups.side_effect = {'default'}
    result = delete_groups(group_list)
    assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
    assert isinstance(result.failed_items, dict)
    # Check failed items
    assert result.total_failed_items == len(group_list)
    assert len(result.failed_items.keys()) == len(expected_errors)
    assert set(result.failed_items.keys()).difference(set(expected_errors)) == set()


@pytest.mark.parametrize('group_list, agent_list, num_failed', [
    (['group-1'], ['001'], 0),
    (['group-1'], ['001', '002', '003', '100'], 1)
])
@patch('wazuh.agent.Agent.add_group_to_agent')
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('wazuh.core.agent.Agent.group_exists', return_value=True)
@patch('socket.socket.connect')
async def test_assign_agents_to_group(socket_mock, group_exists_mock, send_mock, add_group_mock, group_list, agent_list,
                                num_failed):
    """Test `assign_agents_to_group` function from agent module. Does not check its raised exceptions.

    Parameters
    ----------
    group_list : List of str
        List of group to apply to the agents
    agent_list : List of str
        List of agent ID's.
    num_failed : int
        Number of expected failed_items
    """
    result = await assign_agents_to_group(group_list, agent_list)
    # Check typing
    assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
    assert isinstance(result.affected_items, list)
    # Check affected items
    assert result.total_affected_items == len(result.affected_items)
    assert set(result.affected_items).difference(set(agent_list)) == set()
    # Check if the number of affected items matches the number of times `add_group_to_agent` was called
    # `agent_list` must only have those agent IDs without exceptions at this level
    assert len(result.affected_items) == add_group_mock.call_count
    # Check failed items
    assert result.total_failed_items == num_failed


@patch('wazuh.core.agent.async_invalidate_registry_memberships', new_callable=AsyncMock)
@patch('wazuh.core.agent.invalidate_registry_memberships')
@patch('wazuh.core.agent.WazuhDBConnection')
@patch('wazuh.core.agent.Agent.get_agent_groups', new_callable=AsyncMock, return_value=[])
@patch('wazuh.core.agent.Agent.group_exists', return_value=True)
async def test_assign_agents_to_group_tells_remoted_once(group_exists_mock, agent_groups_mock, wdb_mock,
                                                        invalidate_mock, async_invalidate_mock):
    """Test that one API call that writes several memberships tells the local remoted once, after every write, with
    all the agents it wrote, without blocking the API's event loop."""
    result = await assign_agents_to_group(['group-1'], ['001', '002', '003'])

    assert result.total_affected_items == 3
    assert wdb_mock.return_value.send.call_count == 3
    async_invalidate_mock.assert_awaited_once_with({1, 2, 3})
    invalidate_mock.assert_not_called()


@patch('wazuh.core.agent.invalidate_registry_memberships')
@patch('wazuh.core.agent.WazuhDBConnection')
@patch('wazuh.core.agent.get_group_agent_ids', side_effect=lambda group: {'group-1': [1, 2], 'group-2': [2, 9]}[group])
@patch('wazuh.core.agent.rmtree')
@patch('wazuh.core.agent.path.exists', return_value=True)
@patch('wazuh.agent.get_groups', return_value={'group-1', 'group-2'})
def test_delete_groups_tells_remoted_once(get_groups_mock, exists_mock, rmtree_mock, group_agents_mock, wdb_mock,
                                          invalidate_mock):
    """Test that deleting several groups in one call tells the local remoted once, after every group left
    wazuh-manager-db, about all the agents those groups had."""
    result = delete_groups(['group-1', 'group-2'])

    assert sorted(result.affected_items) == ['group-1', 'group-2']
    assert [c.args[0] for c in wdb_mock.return_value.send.call_args_list] == [
        'global delete-group group-1', 'global delete-group group-2']
    invalidate_mock.assert_called_once_with({1, 2, 9})


@pytest.mark.parametrize('group_list, agent_list, expected_error, catch_exception', [
    (['none-1'], ['001'], WazuhResourceNotFound(1710), True),
    (['group-1'], ['100'], WazuhResourceNotFound(1701), False),
])
@patch('wazuh.agent.Agent.group_exists')
@patch('wazuh.agent.Agent.add_group_to_agent')
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
async def test_agent_assign_agents_to_group_exceptions(socket_mock, send_mock, mock_add_group, mock_group_exists, group_list,
                                                 agent_list, expected_error, catch_exception):
    """Test `assign_agents_to_group` function from agent module raises the expected exceptions when using invalid groups.

    Parameters
    ----------
    group_list : List of str
        List of group to apply to the agents
    agent_list : List of str
        List of agent ID's.
    expected_error : WazuhError
        Expected exception to be raised by `assign_agents_to_group` function using the specified parameters.
    catch_exception : bool
        True if the exception will be raised by the function and must be caught. False if the function must return an
        `AffectedItemsWazuhResult` containing the exceptions in its 'failed_items'.
    """

    def group_exists(group_id):
        return group_id != 'none-1'

    def add_group_to_agent(group_id, agent_id, replace=False, replace_list=None):
        return f"Agent {agent_id} assigned to {group_id}"

    mock_group_exists.side_effect = group_exists
    mock_add_group.side_effect = add_group_to_agent
    try:
        result = await assign_agents_to_group(group_list, agent_list)
        assert not catch_exception
        assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
        assert isinstance(result.failed_items, dict)
        # Check failed items
        assert result.total_failed_items == len(group_list)
        assert result.total_failed_items == len(result.failed_items)
        assert set(result.failed_items.keys()).difference({expected_error}) == set()
    except WazuhException as ex:
        assert catch_exception
        assert ex == expected_error


@pytest.mark.parametrize('group_id, agent_id', [
    ('default', '001'),
    ('group-1', '005')
])
@patch('wazuh.core.agent.Agent.unset_single_group_agent')
@patch('wazuh.agent.get_groups')
@patch('wazuh.agent.get_agents_info')
async def test_agent_remove_agent_from_group(mock_get_agents, mock_get_groups, mock_unset, group_id, agent_id):
    """Test `remove_agent_from_group` function from agent module. Does not check its raised exceptions.

    Parameters
    ----------
    group_id : str
        Name of the group from where the agent will be removed.
    agent_id : str
        ID of the agent to be removed from the group.
    """
    expected_msg = f"Agent '{agent_id}' removed from '{group_id}'"
    mock_get_agents.return_value = short_agent_list
    mock_unset.return_value = expected_msg
    mock_get_groups.return_value = {group_id}

    result = await remove_agent_from_group(group_list=[group_id], agent_list=[agent_id])
    mock_unset.assert_called_once_with(agent_id=agent_id, group_id=group_id, force=True)
    assert isinstance(result, WazuhResult), 'The returned object is not an "WazuhResult" instance.'
    assert result.dikt['message'] == expected_msg


@pytest.mark.parametrize('group_id, agent_id, expected_error', [
    ('any-group', '100', WazuhResourceNotFound(1701)),
    ('group-1', '005', WazuhResourceNotFound(1710)),
])
@patch('wazuh.agent.get_agents_info', return_value=short_agent_list)
@patch('wazuh.agent.get_groups', side_effect={'default'})
async def test_agent_remove_agent_from_group_exceptions(group_mock, agents_info_mock, group_id, agent_id, expected_error):
    """Test `remove_agent_from_group` function from agent module raises the expected exceptions if an invalid 'agent_id'
    or 'group_id' are specified.

    Parameters
    ----------
    group_id : str
        The invalid group id to use.
    agent_id : str
        the invalid agent id to use.
    expected_error : WazuhError
        The WazuhError object expected to be raised by remove_agent_from_group with the given parameters.
    """
    try:
        await remove_agent_from_group(group_list=[group_id], agent_list=[agent_id])
        pytest.fail('An exception should be raised for the given configuration.')
    except (WazuhError, WazuhResourceNotFound) as error:
        assert error == expected_error


@pytest.mark.parametrize('group_list, agent_list', [
    (['group-1'], ['001'])
])
@patch('wazuh.core.agent.Agent.unset_single_group_agent')
@patch('wazuh.agent.get_agents_info', return_value=short_agent_list)
@patch('wazuh.agent.get_groups', return_value={'group-1'})
async def test_agent_remove_agent_from_groups(mock_get_groups, mock_get_agents, mock_unset, group_list, agent_list):
    """Test `remove_agent_from_groups` function from agent module.

    Parameters
    ----------
    group_list : List of str
        List of group names from where the agents will be removed.
    agent_list : List of str
        List of agent ID's.
    """
    expected_msg = f"Agent '{group_list[0]}' removed from '{group_list[0]}'"
    mock_unset.return_value = expected_msg
    result = await remove_agent_from_groups(agent_list=agent_list, group_list=group_list)
    # Check typing
    assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
    assert isinstance(result.affected_items, list)
    # Check affected items
    assert result.total_affected_items == len(result.affected_items)
    assert set(result.affected_items).difference(set(group_list)) == set(), f'received: {result.affected_items}'
    # Check failed items
    assert result.total_failed_items == 0


@pytest.mark.parametrize('group_list, agent_list, expected_error, catch_exception', [
    (['any-group'], ['100'], WazuhResourceNotFound(1701), True),
    (['any-group'], ['005'], WazuhResourceNotFound(1710), False),
])
@patch('wazuh.core.agent.Agent.unset_single_group_agent')
@patch('wazuh.agent.get_agents_info', return_value=short_agent_list)
@patch('wazuh.agent.get_groups', return_value={'group-1'})
async def test_agent_remove_agent_from_groups_exceptions(mock_get_groups, mock_get_agents, mock_unset, group_list, agent_list,
                                                   expected_error, catch_exception):
    """Test `remove_agent_from_groups` function from agent module raises the expected errors when using invalid group
    or agent lists.

    Parameters
    ----------
    group_list : List of str
        List of group names from where the agents will be removed.
    agent_list : List of str
        List of agent ID's.
    expected_error : WazuhError
        The expected error to be raised or returned by the function.
    catch_exception : bool
        True if the exception will be raised by the function and must be caught. False if the function must return an
        `AffectedItemsWazuhResult` containing the exceptions in its 'failed_items'.
    """
    expected_msg = f"Agent '{group_list[0]}' removed from '{group_list[0]}'"
    mock_unset.return_value = expected_msg
    try:
        result = await remove_agent_from_groups(group_list=group_list, agent_list=agent_list)
        assert not catch_exception, \
            'An "WazuhError" exception was expected but was not raised.'
        # Check Typing
        assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
        assert isinstance(result.failed_items, dict), \
            f'"failed_items" should be a dict object but was "{type(result.failed_items)}" instead.'
        # Check Failed Items
        assert result.total_failed_items == len(group_list), \
            f'The number of "failed_items" is "{result.total_failed_items}" but was expected to be ' \
            f'"{len(group_list)}".'
        assert result.total_failed_items == len(result.failed_items), \
            '"total_failed_items" length does not match with "failed_items".'
        assert set(result.failed_items.keys()).difference({expected_error}) == set(), \
            f'The "failed_items" received does not match.\n' \
            f' - The "failed_items" received is: "{set(result.failed_items.keys())}"\n' \
            f' - The "failed_items" expected was "{ {expected_error} }"\n' \
            f' - The difference between them is "{set(result.failed_items.keys()).difference({expected_error})}"\n'
    except (WazuhError, WazuhResourceNotFound) as error:
        assert catch_exception, \
            'No exception should be raised at this point. An AffectedItemsWazuhResult object with at least one ' \
            'failed item was expected instead.'
        assert error == expected_error


@pytest.mark.parametrize('group_list, agent_list', [
    (['group-1'], ['001'])
])
@patch('wazuh.core.agent.Agent.unset_single_group_agent')
@patch('wazuh.agent.get_agents_info', return_value=short_agent_list)
@patch('wazuh.agent.get_groups', return_value={'group-1'})
async def test_agent_remove_agents_from_group(mock_get_groups, mock_get_agents, mock_unset, group_list, agent_list):
    """Test `remove_agents_from_group` function from agent module.

    Parameters
    ----------
    group_list : List of str
        List of group names from where the agents will be removed. The list must contain only one group name.
    agent_list : List of str
        List of agent ID's.
    """
    expected_msg = f"Agent '{group_list[0]}' removed from '{group_list[0]}'"
    mock_unset.return_value = expected_msg
    result = await remove_agents_from_group(agent_list=agent_list, group_list=group_list)
    # Check typing
    assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
    assert isinstance(result.affected_items, list)
    # Check affected items
    assert result.total_affected_items == len(result.affected_items)
    assert set(result.affected_items).difference(set(agent_list)) == set(), f'received: {result.affected_items}'
    # Check failed items
    assert result.total_failed_items == 0


@pytest.mark.parametrize('group_list, agent_list, expected_error, catch_exception', [
    (['group-1'], ['100'], WazuhResourceNotFound(1701), False),
])
@patch('wazuh.agent.get_agents_info', return_value=short_agent_list)
@patch('wazuh.agent.get_groups', return_value={'group-1'})
async def test_agent_remove_agents_from_group_exceptions(group_mock, agents_info_mock, group_list, agent_list,
                                                   expected_error, catch_exception):
    """Test `remove_agents_from_group` function from agent module raises the expected exceptions when using invalid
    parameters.

    Parameters
    ----------
    group_list : List of str
        List of group names from where the agents will be removed.
    agent_list : List of str
        List of agent ID's.
    expected_error : WazuhError
        The expected error to be raised or returned by the function.
    catch_exception : bool
        True if the exception will be raised by the function and must be caught. False if the function must return an
        `AffectedItemsWazuhResult` containing the exceptions in its 'failed_items'.
    """
    try:
        result = await remove_agents_from_group(group_list=group_list, agent_list=agent_list)
        # Ensure no exception was expected
        assert not catch_exception
        assert isinstance(result, AffectedItemsWazuhResult), 'The returned object is not an "AffectedItemsWazuhResult".'
        assert isinstance(result.failed_items, dict)
        # Check failed items
        assert result.total_failed_items == len(group_list)
        assert result.total_failed_items == len(result.failed_items)
        assert set(result.failed_items.keys()).difference({expected_error}) == set()
    except (WazuhError, WazuhResourceNotFound) as error:
        assert catch_exception
        assert error == expected_error


@patch('wazuh.agent.get_agents_info', return_value=set(full_agent_list))
@patch('wazuh.agent.Wazuh')
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_outdated_agents(socket_mock, send_mock, mock_wazuh, mock_get_agents_info):
    """Test get_oudated_agents function from agent module.

    Parameters
    ----------
    outdated_agents : List of str
        List of agent ID's we expect to be outdated.
    """
    # Mock manager version to match agent 010's version (v5.0.0)
    # This ensures agents 001, 002, 005 with older versions are outdated, but agent 010 is up-to-date
    mock_wazuh.return_value.to_dict.return_value = {'version': 'v5.0.0'}

    outdated_agents = ['001', '002', '005']
    result = get_outdated_agents(agent_list=short_agent_list)
    # Check typing
    assert isinstance(result, AffectedItemsWazuhResult)
    assert isinstance(result.affected_items, list)
    # Check affected items
    assert result.total_affected_items == len(outdated_agents)
    for item in result.affected_items:
        assert item['id'] in outdated_agents
    # Check failed items
    assert result.total_failed_items == 0


@pytest.mark.parametrize('version_10, expected', [
    # Stored without the leading 'v': the same version as the manager, so not outdated.
    ('5.0.0', ['001', '002', '005']),
    # Newer than the manager: not outdated either.
    ('v5.1.0', ['001', '002', '005']),
    ('4.14.0', ['001', '002', '005', '010']),
    # A pre-release of the manager's version: the upgrade refuses it as up to date (1820), so it is not outdated.
    ('v5.0.0-rc1', ['001', '002', '005']),
    ('v5.0.0-alpha1', ['001', '002', '005']),
    ('Wazuh v4.14.5', ['001', '002', '005', '010']),
])
@patch('wazuh.agent.Wazuh')
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_outdated_agents_compares_versions(socket_mock, send_mock, mock_wazuh, version_10, expected):
    """An agent is outdated only when its version is older than the manager's, whatever its stored form."""
    # The cases are relative to a v5.0.0 manager, whatever the version of this branch.
    mock_wazuh.return_value.to_dict.return_value = {'version': 'v5.0.0'}
    test_data.cur.execute("UPDATE agent SET version = ? WHERE id = 10", (version_10,))
    try:
        result = get_outdated_agents(agent_list=short_agent_list)
        assert sorted(item['id'] for item in result.affected_items) == expected
        assert result.total_affected_items == len(expected)

        # q still narrows the outdated set.
        result = get_outdated_agents(agent_list=short_agent_list, q='id=002')
        assert [item['id'] for item in result.affected_items] == ['002']
    finally:
        test_data.cur.execute("UPDATE agent SET version = 'v5.0.0' WHERE id = 10")


@patch('wazuh.agent.Wazuh')
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_outdated_agents_none(socket_mock, send_mock, mock_wazuh):
    """Nothing is returned when no permitted agent is older than the manager."""
    # Agent 010 runs v5.0.0, the same version as this manager.
    mock_wazuh.return_value.to_dict.return_value = {'version': 'v5.0.0'}
    result = get_outdated_agents(agent_list=['003', '004', '010'])
    assert result.affected_items == []
    assert result.total_affected_items == 0


@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_distinct_agents_merges_version_forms(socket_mock, send_mock):
    """'5.0.0' and 'v5.0.0' are one version, so they are one group with the counts added up."""
    test_data.cur.execute("UPDATE agent SET version = '5.0.0' WHERE id = 2")
    try:
        result = get_distinct_agents(agent_list=full_agent_list, fields=['version'])
        versions = [item['version'] for item in result.affected_items]
        assert versions.count('v5.0.0') == 1
        assert next(item['count'] for item in result.affected_items if item['version'] == 'v5.0.0') == 2
        # The total counts the rows answered, after the merge, not the agents in them.
        assert result.total_affected_items == len(result.affected_items)
        assert sum(item['count'] for item in result.affected_items) == len(full_agent_list)
    finally:
        test_data.cur.execute("UPDATE agent SET version = 'Wazuh v4.2.0' WHERE id = 2")


@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_outdated_agents_unbalanced_q(socket_mock, send_mock):
    """A q closing the `version!=X;(q)` wrapper from inside would escape the version condition, so it is rejected."""
    with pytest.raises(WazuhError, match='.* 1407 .*'):
        get_outdated_agents(agent_list=short_agent_list, q='id=001),(id>0')


@pytest.mark.parametrize('agent_set, expected_errors_and_items, result_from_socket, filters, raise_error', [
    (
            {'001', '002', '003', '004', '999'},
            {'1701': {'999'}, '1822': {'002'}},
            {'error': 0,
             'data': [{'error': 0, 'message': 'Success', 'agent': 1, 'task_id': 1},
                      {'error': 12,
                       'message': 'Current agent version is greater or equal',
                       'agent': 2},
                      {'error': 0, 'message': 'Success', 'agent': 3, 'task_id': 3},
                      {'error': 0, 'message': 'Success', 'agent': 4, 'task_id': 4}
                      ],
             'message': 'Success'},
            None,
            False
    ),
    (
            {'001', '002'},
            {'1731': {'001', '002'}},
            {},
            {'os.version': 'unknown_version'},
            False
    ),
    (
            {'001', '006'},
            {'1731': {'001'}},
            {'error': 0,
             'data': [{'error': 0, 'message': 'Success', 'agent': 6, 'task_id': 1}],
             'message': 'Success'},
            {'group': 'group-1'},
            False
    ),
    (
            {'001'},
            {'1824': '001'},
            {'error': 1,
             'data': [{'error': 14,
                       'message': 'The repository is not reachable',
                       'agent': 1}
                      ],
             'message': 'Error'},
            None,
            True
    ),
    (
            {'001'},
            {'1828': '001'},
            {'error': 1,
             'data': [{'error': 18,
                       'message': 'Error from socket indicating WazuhInternalError',
                       'agent': 1}
                      ],
             'message': 'Error'},
            None,
            True
    )
])
@patch('wazuh.agent.get_agents_info', return_value=set(full_agent_list))
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_upgrade_agents(mock_socket, mock_wdb, mock_client_keys, agent_set, expected_errors_and_items,
                              result_from_socket, filters, raise_error):
    """Test `upgrade_agents` function from agent module.

    Parameters
    ----------
    agent_set : set
        Set of agent ID's to be updated.
    expected_errors_and_items : dict
        Dictionary containing expected errors and agent IDs.
    result_from_socket : dict
        Dictionary containing the result sent by the socket.
    filters : dict
        Defines required field filters. Format: {"field1":"value1", "field2":["value2","value3"]}
    raise_error : bool
        Boolean variable used to indicate that the
    """
    with patch('wazuh.core.agent.core_upgrade_agents') as core_upgrade_agents_mock:
        core_upgrade_agents_mock.return_value = result_from_socket

        if raise_error:
            # Upgrade expecting a Wazuh Exception
            for error in expected_errors_and_items.keys():
                if int(error) not in (ERROR_CODES_UPGRADE_SOCKET + [1701, 1703, 1731]):
                    with pytest.raises(WazuhInternalError, match=f".* {error} .*"):
                        upgrade_agents(agent_list=list(agent_set), filters=filters)
        else:
            # Upgrade with no Exception
            result = upgrade_agents(agent_list=list(agent_set), filters=filters)

            assert isinstance(result, AffectedItemsWazuhResult)

            # Check affected items
            affected_items = set(result.affected_items)
            values_failed_items = list(expected_errors_and_items.values())
            agents_with_errors = set()
            for value in values_failed_items:
                str_value = list(value)[0]
                if ',' in str_value:
                    agent = str_value.split(', ')
                    agents_with_errors.update(agent)
                    values_failed_items.remove(value)
            [agents_with_errors.update(s) for s in values_failed_items]
            assert affected_items == agent_set - agents_with_errors

            # Check failed items
            error_codes_in_failed_items = [error.code for error in result.failed_items.keys()]
            failed_items = list(result.failed_items.values())
            errors_and_items = {}
            for i, error in enumerate(error_codes_in_failed_items):
                errors_and_items[str(error)] = failed_items[i]
            assert expected_errors_and_items == errors_and_items



@pytest.mark.parametrize('socket_error, error_code', [
    (7, 1817), (8, 1818), (9, 1819), (10, 1820), (11, 1821), (12, 1822), (13, 1823), (14, 1824), (15, 1825),
    (16, 1826), (18, 1828), (19, 1829), (20, 1830)
])
@patch('wazuh.agent.get_agents_info', return_value=set(full_agent_list))
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_upgrade_agents_reports_mixed_outcomes_per_agent(mock_socket, mock_wdb, mock_client_keys,
                                                               socket_error, error_code):
    """One socket answer carrying a success AND a failure must keep both, attributed per agent.

    This is the case the fix exists for. The Task Manager evaluates each agent and answers per
    agent -- `/agents/upgrade` resolves a WPK per package group, so a Linux agent's task is created
    while a Windows one answers 1824 in the SAME response. These two codes used to abort the whole
    loop, which threw the success away.

    Asserting the RESULT rather than an exception is what makes this a test of the fix: dropping
    1824/1826 from the per-agent branch makes affected_items or failed_items wrong here, where it
    left every other test in this file passing.
    """
    result_from_socket = {
        'error': 0,
        'data': [{'error': 0, 'message': 'Success', 'agent': 1},
                 {'error': socket_error, 'message': 'The WPK file does not exist', 'agent': 2}],
        'message': 'Success'}

    with patch('wazuh.core.agent.core_upgrade_agents') as core_upgrade_agents_mock:
        core_upgrade_agents_mock.return_value = result_from_socket
        result = upgrade_agents(agent_list=['001', '002'])

    assert isinstance(result, AffectedItemsWazuhResult), 'these codes must no longer raise'
    assert result.affected_items == ['001'], \
        f'001 had its task created and must survive; got {result.affected_items}'
    assert result.total_affected_items == 1

    failed = {error.code: ids for error, ids in result.failed_items.items()}
    assert failed == {error_code: {'002'}}, \
        f'only 002 failed, and with {error_code}; got {failed}'


def test_agent_upgrade_error_codes_match_task_manager_per_agent_verdicts():
    """The per-agent list is exactly the Task Manager's per-agent and per-package-group verdicts (socket errors
    7 to 16, and 18 to 20), each as 1810 + the socket error; request- and node-level errors stay out of it."""
    from wazuh.agent import ERROR_CODES_UPGRADE_SOCKET

    assert sorted(ERROR_CODES_UPGRADE_SOCKET) == [1810 + error for error in (7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 19, 20)]


@pytest.mark.parametrize('socket_error', [17])
@patch('wazuh.agent.get_agents_info', return_value=set(full_agent_list))
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_upgrade_agents_node_level_error_raises(mock_socket, mock_wdb, mock_client_keys, socket_error):
    """A node-level answer (upgrades disabled on the node) is still raised for the whole request."""
    result_from_socket = {
        'error': 0,
        'data': [{'error': socket_error, 'message': 'Upgrade procedure could not start', 'agent': 1}],
        'message': 'Success'}

    with patch('wazuh.core.agent.core_upgrade_agents', return_value=result_from_socket):
        with pytest.raises(WazuhInternalError) as exc_info:
            upgrade_agents(agent_list=['001'])

    assert exc_info.value.code == 1810 + socket_error


@patch('wazuh.agent.get_agents_info', return_value=set(full_agent_list))
@patch('wazuh.core.common.CLIENT_KEYS', new=os.path.join(test_agent_path, 'client.keys'))
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_upgrade_agents_reports_agent_not_in_local_db(mock_socket, mock_wdb, mock_client_keys):
    """Test `upgrade_agents` reports socket error 6 as a 1816 failed item, without raising.

    It must not kill the whole request, and it must not be skipped either: the Task Manager also
    answers it for an agent whose OS information is incomplete, identically on every node, so a node
    that skips it leaves the agent out of the response everywhere and the refusal invisible. A
    cluster merge drops it for an agent another node reported on.
    """
    result_from_socket = {
        'error': 0,
        'data': [
            {'error': 0, 'message': 'Success', 'agent': 1, 'task_id': 1},
            {'error': 6, 'message': 'Agent information not found in database', 'agent': 2},
        ],
        'message': 'Success'
    }
    with patch('wazuh.core.agent.core_upgrade_agents', return_value=result_from_socket):
        result = upgrade_agents(agent_list=['001', '002'])

    assert result.affected_items == ['001']
    assert result.total_affected_items == 1
    failed = {error.code: ids for error, ids in result.failed_items.items()}
    assert failed == {1816: {'002'}}
    assert result.total_failed_items == 1
    error = next(iter(result.failed_items))
    assert error.message == 'Agent information not found in database', 'the Task Manager\'s reason must reach the user'


@pytest.mark.parametrize('filename, group_list', [
    ('agent.conf', ['default'])
])
@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
def test_agent_get_file_conf(filename, group_list):
    """Test `get_file_conf` from agent module.

    Parameters
    ----------
    filename : str
        Name of the agent.
    group_list : List of str
        List of group names.
    """
    result = get_file_conf(filename=filename, group_list=group_list)
    assert isinstance(result, WazuhResult), 'The returned object is not an "WazuhResult" instance.'
    assert 'data' in result.dikt
    assert isinstance(result.dikt['data'], dict)
    assert 'total_affected_items' in result.dikt['data']
    assert result.dikt['data']['total_affected_items'] == 1


@pytest.mark.parametrize('group_list', [
    ['default']
])
@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
def test_agent_get_agent_conf(group_list):
    """Test `get_agent_agent_conf` function from agent module.

    Parameters
    ----------
    group_list : List of str
        List of group names.
    """
    result = get_agent_conf(group_list=group_list)
    assert isinstance(result, WazuhResult), 'The returned object is not an "WazuhResult" instance.'
    assert 'total_affected_items' in result.dikt['data']
    assert result.dikt['data']['total_affected_items'] == 1


@pytest.mark.parametrize('group_list', [
    ['default']
])
@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.core.configuration.upload_group_configuration')
def test_agent_upload_group_file(mock_upload, group_list):
    """Test `upload_group_file` function from agent module.

    Parameters
    ----------
    group_list : List of str
        List of group names.
    """
    expected_msg = 'Agent configuration was successfully updated'
    mock_upload.return_value = expected_msg
    result = upload_group_file(group_list=group_list, file_data="sample")
    assert isinstance(result, WazuhResult), 'The returned object is not an "WazuhResult" instance.'
    assert 'message' in result.dikt
    assert result.dikt['message'] == expected_msg
    # The masked credentials the group reads serve are restored on write, whoever the caller is
    mock_upload.assert_called_once_with(group_list[0], "sample",
                                        sensitive_names=wazuh.rbac.decorators.SENSITIVE_FIELD_NAMES,
                                        mask_text=wazuh.rbac.decorators.MASK_DEFAULT)


@pytest.mark.parametrize('agent_list, group_list, index_error, last_agent', [
    (['001'], ['group-2'], False, '001'),
    (['001', '002'], ['group-2', 'group-1'], False, '002'),
    (['001', '002', '003'], ['group-2', 'group-1'], False, '002'),
    (full_agent_list, ['group-1'], False, '004'),
    (full_agent_list, ['group-1'], True, None)
])
@patch('wazuh.core.common.SHARED_PATH', new=test_shared_path)
@patch('wazuh.agent.get_distinct_agents')
@patch('wazuh.agent.get_agent_groups')
@patch('wazuh.agent.get_agents_summary_status')
@patch('wazuh.agent.get_agents')
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_full_overview(socket_mock, send_mock, get_mock, summary_mock, group_mock, distinct_mock, agent_list,
                                 group_list, index_error, last_agent):
    """Test `get_full_overview` function from agent module.

    Parameters
    ----------
    agent_list : List of str
        List of agent ID's.
    group_list : List of str
        List of group names.
    index_error : bool
        True if an `index_error` exception must be raised, False otherwise.
    last_agent : str
        ID of the last registered agent.
    """
    expected_fields = ['groups', 'agent_os', 'agent_status', 'agent_version', 'last_registered_agent']

    def mocked_get_distinct_agents(fields, q):
        return get_distinct_agents(agent_list=agent_list, fields=fields, q=q)

    def mocked_get_agent_groups():
        return get_agent_groups(group_list=group_list)

    def mocked_get_agents_summary_status():
        return get_agents_summary_status(agent_list=agent_list)

    def mocked_get_agents(limit, sort, q):
        if index_error:
            raise IndexError()
        else:
            return get_agents(agent_list=agent_list, limit=limit, sort=sort, q=q)

    distinct_mock.side_effect = mocked_get_distinct_agents
    group_mock.side_effect = mocked_get_agent_groups
    summary_mock.side_effect = mocked_get_agents_summary_status
    get_mock.side_effect = mocked_get_agents
    result = get_full_overview()
    assert isinstance(result, WazuhResult), 'The returned object is not an "WazuhResult" instance.'
    assert set(result.dikt['data'].keys()) == set(expected_fields)
    if index_error:
        assert len(result.dikt['data']['last_registered_agent']) == 0
    else:
        assert result.dikt['data']['last_registered_agent'][0]['id'] == last_agent


@pytest.fixture(scope='module')
def insert_agents_db(n_agents=100000):
    """Insert n_agents in the global.db test database.

    All the tests using this fixture should be run in the last place, since
    agent's database is modified.

    Parameters
    ----------
    n_agents : int
        Total number of agents that must be inside the db after running this function.
    """
    last_inserted_id = next(map(list, test_data.cur.execute("select max(id) from agent")), 0)[0]
    for agent_id in range(last_inserted_id + 1, n_agents):
        msg = f"INSERT INTO agent (id, name, ip, date_add) VALUES ({agent_id}, 'test_{agent_id}', 'any', 1621925385)"
        test_data.cur.execute(msg)


@pytest.mark.parametrize('agent_list, params, expected_ids', [
    (range(1, 500), {}, range(1, 500)),
    (range(1, 1000), {}, range(1, 501)),
    (range(1000, 2000), {}, range(1000, 1500)),
    (range(1, 100000), {'limit': 1000}, range(1001)),
    (range(1, 100000), {'offset': 50000}, range(50000, 50501)),
    (range(1, 1000), {'limit': 100, 'offset': 500}, range(500, 601)),
    (range(1, 100000), {'limit': 1000, 'offset': 80000}, range(80000, 81001)),
])
@patch('wazuh.agent.get_agents_info', return_value=['test', 'test2'])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_get_agents_big_env(mock_conn, mock_send, mock_get_agents, insert_agents_db, agent_list, params, expected_ids):
    """Check that the expected number of items is returned when limit is greater than 500.

    Parameters
    ----------
    agent_list : list
        Agents to retrieve.
    params : dict
        Parameters to be passed to get_agents function.
    expected_ids
        IDs that should be returned.
    """

    def agent_ids_format(ids_list):
        return [str(agent_id).zfill(3) for agent_id in ids_list]

    with patch('wazuh.agent.get_agents_info', return_value=set(agent_ids_format(range(1, 100000)))):
        result = get_agents(agent_list=agent_ids_format(agent_list), **params).render()
        expected_ids = agent_ids_format(expected_ids)
        for item in result['data']['affected_items']:
            assert item['id'] in expected_ids, f'Received ID {item["id"]} is not within expected IDs.'


@pytest.mark.parametrize('agent_groups, agent_id, group_id', [
    (['dmz'], '005', 'dmz'),
    (['dmz', 'webserver'], '005', 'dmz'),
    (['dmz', 'webserver', 'database'], '005', 'dmz')
])
@patch('wazuh.core.agent.Agent.get_agent_groups', new_callable=AsyncMock)
@patch('wazuh.core.agent.Agent.set_agent_group_relationship')
async def test_unset_single_group_agent(set_agent_group_patch, get_groups_patch, agent_groups,
                                   agent_id, group_id):
    """Test successfully unsetting a group from an agent.

    Parameters
    ----------
    agent_groups: list
        List of groups an agent belongs to.
    agent_id: str
        Agent ID.
    group_id: str
        Group ID.
    """
    get_groups_patch.return_value = agent_groups

    ret_msg = await Agent.unset_single_group_agent(agent_id, group_id, force=True)

    # Response message is different depending on the remaining group. If the only group is removed, 'default'
    # will be reassigned through wdb and the message will reflect it
    reassigned_msg = " Agent reassigned to group default." \
        if len(agent_groups) == 1 and agent_groups[0] == group_id else ''

    assert ret_msg == f"Agent '{agent_id}' removed from '{group_id}'.{reassigned_msg}"


@pytest.mark.parametrize('agent_id, group_id, force, expected_exc', [
    ('001', 'whatever', False, 1710),
    ('001', 'not_exists', True, 1734),
    ('001', 'default', True, 1745),
])
@patch('wazuh.core.agent.Agent.get_agent_groups', new_callable=AsyncMock)
@patch('wazuh.core.agent.Agent.group_exists', return_value=False)
@patch('wazuh.core.agent.Agent.get_basic_information')
async def test_unset_single_group_agent_ko(agent_basic_mock, group_exists_mock, get_groups_mock, agent_id, group_id,
                                      force, expected_exc):
    """Test `remove_single_group_agent` method exceptions.

    Parameters
    ----------
    agent_id: str
        Agent ID.
    group_id: str
        Group ID.
    force: bool
        Whether to force the agent-group relationship or not.
    expected_exc: int
        Expected WazuhException code error.
    """
    get_groups_mock.return_value = ['default']
    with pytest.raises(WazuhException, match=f".* {expected_exc} .*"):
        await Agent.unset_single_group_agent(agent_id, group_id, force=force)


def test_check_uninstall_permission():
    """Check that agent_check_uninstall_permission returns the expected msg"""

    result = check_uninstall_permission()
    expected = WazuhResult({'message': 'User has permission to uninstall agents'})

    assert result == expected


# Enrollment tokens (issue #38993): the API's view of authd's token verbs. The core module is mocked
# here (framework/wazuh/core/tests/test_enrollment_token.py drives the socket protocol).

TOKEN_ID = 'AAECAwQFBgcICQoLDA0ODw'


@patch('wazuh.agent.enrollment_token.create_token',
       return_value={'token': 'eyJ2ZXIiOjF9', 'id': TOKEN_ID, 'address': 'wazuh-master'})
def test_create_enrollment_token(mock_create):
    """create_enrollment_token() forwards every option to the core and returns its data (token included, once)."""
    result = create_enrollment_token(address='wazuh-master', ttl='2h', max_uses=2)

    mock_create.assert_called_once_with(address='wazuh-master', port=None, prefix=None, ttl='2h', max_uses=2,
                                        description=None, embed_ca=False, no_credential=False)
    assert isinstance(result, WazuhResult)
    assert result.dikt['data'] == mock_create.return_value


def _token(letter, hours, **overrides):
    created = datetime(2023, 11, 14, 12 + hours, 0, tzinfo=timezone.utc)
    token = {'id': letter * 22, 'address': 'wazuh-master', 'created': created,
             'expires': datetime(2023, 12, 14, 12 + hours, 0, tzinfo=timezone.utc), 'max_uses': 0, 'uses': 1,
             'revoked': False, 'credential': True, 'description': f'token {letter}'}
    token.update(overrides)
    return token


ENROLLMENT_TOKENS = [_token('A', 0), _token('B', 1, revoked=True, description='second one'),
                     _token('C', 2, credential=False, description=None)]


@pytest.mark.parametrize('kwargs, expected_ids, expected_total', [
    ({}, ['A' * 22, 'B' * 22, 'C' * 22], 3),                                       # created ascending by default
    ({'sort_by': ['created'], 'sort_ascending': False, 'limit': 1}, ['C' * 22], 3),  # total counts before the limit
    ({'q': 'description=second one'}, ['B' * 22], 1),
    ({'search_text': 'second'}, ['B' * 22], 1),
    ({'select': ['id'], 'offset': 2}, ['C' * 22], 3),
])
@patch('wazuh.agent.enrollment_token.list_tokens')
def test_get_enrollment_tokens(mock_list, kwargs, expected_ids, expected_total):
    """get_enrollment_tokens() pages, sorts, searches, filters and selects over the core's list."""
    mock_list.return_value = [dict(t) for t in ENROLLMENT_TOKENS]

    result = get_enrollment_tokens(**kwargs)

    assert isinstance(result, AffectedItemsWazuhResult)
    assert [t['id'] for t in result.affected_items] == expected_ids
    assert result.total_affected_items == expected_total
    if 'select' in kwargs:
        assert set(result.affected_items[0]) == {'id'}
    else:
        assert 'token' not in result.affected_items[0]


@patch('wazuh.agent.enrollment_token.revoke_token')
def test_delete_enrollment_token(mock_revoke):
    """delete_enrollment_token() revokes through the core and reports the id."""
    result = delete_enrollment_token(token_id=TOKEN_ID)

    mock_revoke.assert_called_once_with(TOKEN_ID)
    assert isinstance(result, AffectedItemsWazuhResult)
    assert result.affected_items == [TOKEN_ID]
    assert result.total_affected_items == 1
    assert result.total_failed_items == 0


@patch('wazuh.agent.enrollment_token.revoke_token', side_effect=WazuhResourceNotFound(1767))
def test_delete_enrollment_token_not_found(mock_revoke):
    """An unknown id is a 1767 (the API answers 404), not a failed item."""
    with pytest.raises(WazuhResourceNotFound, match='.* 1767 .*'):
        delete_enrollment_token(token_id='AAAAAAAAAAAAAAAAAAAAAA')


@patch('wazuh.agent.enrollment_token.purge_tokens', return_value=[TOKEN_ID, 'B' * 22])
def test_delete_enrollment_tokens(mock_purge):
    """delete_enrollment_tokens() purges through the core and reports every id removed."""
    result = delete_enrollment_tokens(scope='all')

    mock_purge.assert_called_once_with('all')
    assert isinstance(result, AffectedItemsWazuhResult)
    assert result.affected_items == [TOKEN_ID, 'B' * 22]
    assert result.total_affected_items == 2
    assert result.total_failed_items == 0


@patch('wazuh.agent.enrollment_token.purge_tokens', return_value=[])
def test_delete_enrollment_tokens_defaults_to_dead(mock_purge):
    """Without a scope the purge only removes what can no longer authorise an enrollment."""
    result = delete_enrollment_tokens()

    mock_purge.assert_called_once_with('dead')
    assert result.affected_items == []
    assert result.total_affected_items == 0
