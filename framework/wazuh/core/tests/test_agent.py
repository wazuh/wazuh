#!/usr/bin/env python
# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import asyncio
import inspect
import os
import sqlite3
from contextlib import closing
from copy import copy
from datetime import datetime
from itertools import product
from unittest.mock import AsyncMock, MagicMock, patch, mock_open, call

import pytest

# Imported here rather than relied on from `wazuh.core.agent import *`. That module used to pull in
# `dumps` for the upgrade socket; the upgrade path is HTTP now and no longer needs it, so this file
# has to name its own dependency.
from json import dumps

with patch('wazuh.core.common.wazuh_uid'):
    with patch('wazuh.core.common.wazuh_gid'):
        from wazuh.core.agent import *
        from wazuh.core.exception import WazuhException
        from wazuh.core.engine_http import RemotedAdminHTTPError
        from api.util import remove_nones_to_dict
        from wazuh.rbac.utils import RESOURCES_CACHE

# all necessary params

test_data_path = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'data', 'test_agent')


# list with Wazuh packages availables with their hash
wpk_versions = [['v3.10.0', '251b1af81d45d291540d8589b124302613f0a4e0'],
                ['v3.9.0', '180e25a1fefafe8d83c763d375cb1a3a387bc08a'],
                ['v3.8.3', '180e25a1fefafe8d83c763d375cb1a3a387bc08a'],
                ['v3.8.2', '7a49d5604e1034d1327c993412433d124274bc7e'],
                ['v3.8.1', '54c55d50f9d88df937fb2b40a4eeec17cbc6ce24'],
                ['v3.8.0', 'e515d2251af9d4830dfa27902896c8d66c4ded2f'],
                ['v3.7.2', 'e28cfb89469b1b8bfabefe714c09b942ebd7a928'],
                ['v3.7.1', '7ef661a92295a02755812e3e10c87bf49bb52114'],
                ['v3.7.0', 'b1a94c212195899be53564e86b69981d4729154e'],
                ['v3.6.1', 'ed01192281797f64c99d53cff91efe936bc31b17'],
                ['v3.6.0', '83fd0e49c6ab47f59c5d75478a371396082613fe'],
                ['v3.5.0', '5e276bd26d76c3c1eebed5ca57094ee957b3ee40'],
                ['v3.4.0', 'f20e4319b9088d534a4655a9136a608800522d50'],
                ['v3.3.9', '180e25a1fefafe8d83c763d375cb1a3a387bc08a']]


class InitAgent:

    def __init__(self, data_path=test_data_path, db_name='schema_global_test.sql'):
        """
        Sets up necessary test environment for agents:
            * One active agent.
            * One pending agent.
            * One never_connected agent.
            * One disconnected agent.

        :return: None
        """
        self.global_db = sqlite3.connect(':memory:')
        self.global_db.row_factory = sqlite3.Row
        self.cur = self.global_db.cursor()
        with open(os.path.join(data_path, db_name)) as f:
            self.cur.executescript(f.read())

        self.never_connected_fields = {'status', 'name', 'ip', 'registerIP', 'dateAdd', 'id',
                                       'status_code'}
        self.pending_fields = self.never_connected_fields | {'lastKeepAlive'}
        self.manager_fields = self.pending_fields | {'version', 'os', 'group'}
        self.active_fields = self.manager_fields | {'group'}
        self.disconnected_fields = self.active_fields | {'disconnection_time'}
        self.manager_fields -= {'registerIP'}


test_data = InitAgent()


def send_msg_to_wdb(msg, raw=False):
    query = ' '.join(msg.split(' ')[2:])
    # Normalize column names from API/query layer to test DB schema
    # (e.g. camelCase -> snake_case, legacy aliases)
    import re
    query = re.sub(r"\bids\b", 'id', query)
    query = re.sub(r"\bregisterIP\b", 'register_ip', query)
    query = re.sub(r"\blastKeepAlive\b", 'last_keepalive', query)

    result = list(map(remove_nones_to_dict, map(dict, test_data.cur.execute(query).fetchall())))

    # Map DB-style snake_case keys back to expected camelCase aliases used by the API
    key_map = {
        'register_ip': 'registerIP',
        'last_keepalive': 'lastKeepAlive',
        'date_add': 'dateAdd',
    }
    for row in result:
        for old, new in list(key_map.items()):
            if old in row and new not in row:
                row[new] = row.pop(old)
    return ['ok', dumps(result)] if raw else result


def check_agent(test_data, agent):
    """Checks a single agent is correct"""
    assert all(map(lambda x: x is not None, agent.values()))
    assert 'status' in agent
    assert 'id' in agent
    if agent['status'] == 'active':
        assert agent.keys() == test_data.active_fields
    elif agent['status'] == 'disconnected':
        assert agent.keys() == test_data.disconnected_fields
    elif agent['status'] == 'pending':
        assert agent.keys() == test_data.pending_fields
    elif agent['status'] == 'never_connected':
        assert agent.keys() == test_data.never_connected_fields
    else:
        raise Exception("Agent status not known: {}".format(agent['status']))


@pytest.mark.parametrize('value', [
    True,
    OSError
])
@patch("wazuh.core.agent.WazuhDBBackend")
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents__init__(socket_mock, send_mock, backend_mock, value):
    """Tests if method __init__ of WazuhDBQueryAgents works properly.

    Parameters
    ----------
    mock_sqli_conn : mock
        Mock of SQLite connection.
    value : boolean
        Boolean to be returned by the method glob.glob().
    """
    socket_mock.side_effect = value
    if value:
        WazuhDBQueryAgents()
        backend_mock.assert_called_once()
    else:
        with pytest.raises(WazuhException, match=".* 2005 .*"):
            WazuhDBQueryAgents()


@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_filter_date(mock_socket_conn):
    """Tests _filter_date of WazuhDBQueryAgents returns expected query"""
    query_agent = WazuhDBQueryAgents()
    query_agent._filter_date({'value': '7d', 'operator': '<', 'field': 'time'}, 'os.name')

    assert ' AND id != 0' in query_agent.query, 'Query returned does not match the expected one'


@pytest.mark.parametrize('field, expected_query', [
    ('os.version', 'CAST(os_major AS INTEGER) asc, CAST(os_minor AS INTEGER) asc'),
    ('status', 'status asc'),
    ('id', 'id asc'),
])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_sort_query(mock_socket_conn, field, expected_query):
    """Tests _sort_query of WazuhDBQueryAgents returns expected result

    Parameters
    ----------
    field : str
        One of the available fields.
    expected_query :
        Query expected after using the field value.
    """
    query_agent = WazuhDBQueryAgents(sort={'order': 'asc'})
    result = query_agent._sort_query(field)

    assert expected_query in result, 'Result does not match the expected one'


@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_add_search_to_query(mock_socket_conn):
    """Tests _add_search_to_query of WazuhDBQueryAgents returns expected query"""
    query_agent = WazuhDBQueryAgents(search={'value': 'test', 'negation': True})
    query_agent._add_search_to_query()

    assert "OR id LIKE :search_id ESCAPE '\\')" in query_agent.query, 'Query returned does not match the expected one'


@pytest.mark.parametrize('value, search, search_id', [
    ('a_b', '%a\\_b%', 'a\\_b'),
    ('50%', '%50\\%%', '50\\%'),
    ('7', '%7%', 7),
])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_add_search_to_query_escapes_wildcards(mock_socket_conn, value, search, search_id):
    """search on agents matches '%' and '_' literally, on every field and on the id."""
    query_agent = WazuhDBQueryAgents(search={'value': value, 'negation': False})
    query_agent._add_search_to_query()

    assert query_agent.request['search'] == search
    assert query_agent.request['search_id'] == search_id
    assert "(name LIKE :search ESCAPE '\\' AND name IS NOT NULL)" in query_agent.query


@pytest.mark.parametrize('negation', [True, False])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_add_search_to_query_skips_internal_key(mock_socket_conn, negation):
    """Tests _add_search_to_query of WazuhDBQueryAgents never matches on the agent key"""
    query_agent = WazuhDBQueryAgents(search={'value': 'test', 'negation': negation})
    query_agent._add_search_to_query()

    assert 'internal_key' not in query_agent.query, 'Search must not match on the agent key'
    assert "(name LIKE :search ESCAPE '\\' AND name IS NOT NULL)" in query_agent.query


@pytest.mark.parametrize('data', [
    [{'id': 0, 'status': 'active', 'group': 'default,group1,group2', 'dateAdd': 1000000000,
      'disconnection_time': 0}],
    [{'id': 3, 'status': 'disconnected', 'group': 'default', 'dateAdd': 1000000000,
      'disconnection_time': 19345809}]
])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_format_data_into_dictionary(mock_socket_conn, data):
    """Tests _format_data_into_dictionary of WazuhDBQueryAgents returns expected data"""
    query_agent = WazuhDBQueryAgents(offset=0, limit=1, sort=None,
                                     search=None, select={'id', 'status', 'group', 'dateAdd',
                                                          'disconnection_time'},
                                     default_sort_field=None, query=None, count=5,
                                     get_data=None, min_select_fields={'os.version'})

    # Mock _data variable with our own data
    d = copy(data[0])
    query_agent._data = data
    result = query_agent._format_data_into_dictionary()

    # Assert format_fields inside _format_data_into_dictionary is working as expected
    res = result['items'][0]

    assert res["id"] == str(d["id"]).zfill(3), "ID is not as expected"
    assert res["status"] == d["status"], "status is not as expected"
    assert isinstance(res["group"], list) and len(res["group"]) == len(d["group"].split(",")), \
        "'group' has different type or length than expected"
    assert isinstance(res["dateAdd"], datetime), "Not date type"
    assert "disconnection_time" not in res if d["disconnection_time"] == 0 \
        else isinstance(res["disconnection_time"], datetime)


@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_parse_legacy_filters(mock_socket_conn):
    """Tests _parse_legacy_filters of WazuhDBQueryAgents returns expected query"""
    query_agent = WazuhDBQueryAgents(filters={'older_than': 'test'})
    query_agent._parse_legacy_filters()

    assert '(lastKeepAlive>test;status!=never_connected,dateAdd>test;status=never_connected)' in query_agent.q, \
        'Query returned does not match the expected one'


@pytest.mark.parametrize('value, expected', [
    ('fd00:e2e::/64', 'FD00:0E2E:0000:0000:0000:0000:0000:0000/64'),
    ('FD00:0E2E:0000:0000:0000:0000:0000:0000/64', 'FD00:0E2E:0000:0000:0000:0000:0000:0000/64'),
    ('::1', '0000:0000:0000:0000:0000:0000:0000:0001'),
    ('fd00::1/0', 'FD00:0000:0000:0000:0000:0000:0000:0001'),
    ('10.99.0.0/24', '10.99.0.0/24'),
    ('any', 'any'),
    ('fd00::zz', 'fd00::zz'),
    ('fd00::1/129', 'fd00::1/129'),
    (None, None),
])
def test_expand_ipv6(value, expected):
    """IPv6 values are written as the registry stores them (OS_ExpandIPv6); anything else is left alone."""
    assert expand_ipv6(value) == expected


@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_expands_ipv6_filters(mock_socket_conn):
    """The ip and registerIP filters match the stored, expanded form of a compact IPv6 value."""
    query_agent = WazuhDBQueryAgents(filters={'ip': 'fd00:e2e::/64', 'registerIP': ['::1', '10.0.0.1'],
                                              'name': 'fd00::1'})

    assert query_agent.legacy_filters['ip'] == 'FD00:0E2E:0000:0000:0000:0000:0000:0000/64'
    assert query_agent.legacy_filters['registerIP'] == ['0000:0000:0000:0000:0000:0000:0000:0001', '10.0.0.1']
    assert query_agent.legacy_filters['name'] == 'fd00::1'


@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_parse_legacy_filters_older_than_keeps_q_grouped(mock_socket_conn):
    """An OR in the user's q must not absorb the older_than condition appended after it."""
    query_agent = WazuhDBQueryAgents(filters={'older_than': 'test'}, query='name=a,name=b')
    query_agent._parse_legacy_filters()

    assert query_agent.q == '(name=a,name=b);' \
        '(lastKeepAlive>test;status!=never_connected,dateAdd>test;status=never_connected)'


@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_parse_legacy_filters_older_than_rejects_unbalanced_q(mock_socket_conn):
    """'(q);(older_than)' is balanced even when q is not, so q is checked before it is wrapped."""
    query_agent = WazuhDBQueryAgents(filters={'older_than': 'test'}, query='name=a),(id>0')

    with pytest.raises(WazuhError, match='.* 1407 .*'):
        query_agent._parse_legacy_filters()


@pytest.mark.parametrize('rbac_negate, rbac_operator', [
    (False, 'IN'),
    (True, 'NOT IN'),
])
@pytest.mark.parametrize('q, expected_where', [
    ('name=a,id>0',
     '((name = :name$0 COLLATE NOCASE) OR (id > :id$1 COLLATE NOCASE))'),
    ('(name=a,name=b);id>0',
     '(((name = :name$0 COLLATE NOCASE) OR (name = :name$1 COLLATE NOCASE)) AND (id > :id$1 COLLATE NOCASE))'),
    ('(((name=a,name=b)),id>0)',
     '(((((name = :name$0 COLLATE NOCASE) OR (name = :name$1 COLLATE NOCASE))) OR (id > :id$1 COLLATE NOCASE)))'),
])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_rbac_filter_is_anded_with_whole_q(mock_socket_conn, q, expected_where,
                                                               rbac_negate, rbac_operator):
    """An OR in q must stay inside the q group, so every branch of it is restricted by the RBAC filter."""
    query_agent = WazuhDBQueryAgents(filters={'rbac_ids': ['001', '002']}, rbac_negate=rbac_negate, query=q)
    query_agent._add_filters_to_query()

    where = query_agent.query.split(' WHERE ', 1)[1].rstrip()
    assert where == f'(id {rbac_operator} (:rbac_id)) AND {expected_where}'
    assert where.count('(') == where.count(')')


@pytest.mark.parametrize('q', [
    'name=a),(id>0',
    'name=a;(id>0',
    '(name=a,id>0))',
])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_unbalanced_q_is_rejected(mock_socket_conn, q):
    """A q that closes a group it never opened could otherwise close the group that holds q."""
    query_agent = WazuhDBQueryAgents(filters={'rbac_ids': ['001']}, rbac_negate=False, query=q)

    with pytest.raises(WazuhError, match='.* 1407 .*'):
        query_agent._add_filters_to_query()


@pytest.mark.parametrize('operator, value, expected', [
    ('=', 'e2e-g2', ['001']),
    ('=', 'E2E-G2', ['002']),
    ('=', 'e2e_g2', []),
    ('!=', 'e2e-g2', ['002', '003']),
])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_group_filter_is_exact(mock_socket_conn, operator, value, expected):
    """'=' and '!=' on group match the name exactly: case-only variants and LIKE wildcards never match."""
    query_agent = WazuhDBQueryAgents()
    query_agent.query = ''
    query_agent._process_filter('group', 'group0', {'value': value, 'operator': operator})

    conn = sqlite3.connect(':memory:')
    conn.execute('CREATE TABLE agent (id TEXT, `group` TEXT)')
    conn.executemany('INSERT INTO agent VALUES (?, ?)',
                     [('001', 'default,e2e-g2'), ('002', 'E2E-G2'), ('003', 'e2e-x2')])
    rows = conn.execute(f'SELECT id FROM agent WHERE {query_agent.query} ORDER BY id',
                        {'group0': query_agent.request['group0']}).fetchall()

    assert [row[0] for row in rows] == expected


@pytest.mark.parametrize('q, expected', [
    ("group=e2e'g2", []),
    ('group=e2e"g2', []),
    ("group!=e2e'g2", ['001', '002', '003']),
])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_group_filter_with_a_quote_is_exact(mock_socket_conn, q, expected):
    """A quote in a q value is matched literally: '=' stays an exact match and '!=' stays a negation (neither is
    turned into a LIKE where the quote is a wildcard)."""
    query_agent = WazuhDBQueryAgents(query=q)
    query_agent.query = 'SELECT id FROM agent'
    query_agent._add_filters_to_query()

    assert 'LIKE' not in query_agent.query
    conn = sqlite3.connect(':memory:')
    conn.execute('CREATE TABLE agent (id TEXT, `group` TEXT)')
    conn.executemany('INSERT INTO agent VALUES (?, ?)',
                     [('001', 'default,e2e-g2'), ('002', 'E2E-G2'), ('003', 'e2e-x2')])
    params = {k: v for k, v in query_agent.request.items() if f':{k}' in query_agent.query}
    rows = conn.execute(f'{query_agent.query} ORDER BY id', params).fetchall()

    assert [row[0] for row in rows] == expected


VERSION_ROWS = [('000', 'Wazuh v5.0.0'), ('001', 'v5.0.0'), ('002', 'Wazuh v4.14.5'), ('003', 'v5.10.1'),
                ('004', 'Wazuh v4.9.0'), ('005', None), ('006', 'N/A'), ('007', 'v5.0.0-rc2')]


@patch('socket.socket.connect')
def test_version_sort_is_scoped_to_agent_lists(mock_socket_conn):
    """Queries such as outdated agents and grouped statistics keep their existing text order."""
    sort = {'fields': ['version'], 'order': 'desc'}
    assert WazuhDBQueryAgents(sort=sort)._sort_query('version') == 'version desc'
    grouped = WazuhDBQueryGroupByAgents(filter_fields=['version'], offset=0, limit=None, sort=sort,
                                        search=None, select=None, query=None, count=True, get_data=True)
    assert grouped._sort_query('version') == 'version desc'


@pytest.mark.parametrize('order', ['asc', 'desc'])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_version_sort(mock_socket_conn, order):
    """Missing versions sort together and pre-releases precede the corresponding release."""
    query = WazuhDBQueryAgentList(sort={'fields': ['version', 'id'], 'order': order})
    query.query = 'SELECT {0} FROM agent'
    query._add_sort_to_query()
    conn = sqlite3.connect(':memory:')
    conn.execute('CREATE TABLE agent (id TEXT, version TEXT)')
    conn.executemany('INSERT INTO agent VALUES (?, ?)', VERSION_ROWS + [
        ('008', '5.0.0-beta1'), ('009', 'v5.0.0-alpha1'), ('010', 'Wazuh v5.0.0-rc1'),
        ('011', ''), ('012', 'unknown'), ('013', 'v5.9.0')
    ])
    expected = ['005', '006', '011', '012', '004', '002', '009', '008', '010', '007', '000', '001', '013', '003']
    assert [row[0] for row in conn.execute(query.query.format('id'))] == (expected if order == 'asc' else expected[::-1])


@pytest.mark.parametrize('order', ['asc', 'desc'])
@pytest.mark.parametrize('fields', [['version', 'id'], ['name', 'version', 'id'], ['version', 'name', 'id']])
@patch('socket.socket.connect')
def test_agent_list_version_sort_matches_wazuh_version(mock_socket_conn, fields, order):
    """Compare SQL ordering with the versions displayed by the framework, including ties."""
    prefixes = ['', 'v', 'Wazuh ', 'Wazuh v']
    releases = ['4.2.7', '4.14.10', '5.0.0', '5.10.1']
    suffixes = ['', '-alpha', '-alpha1', '-beta2', '-rc1', '-rc10', '-rc2', '-rc1+build', '-rc2.2', 'rc3', '-preview']
    versions = [''.join(parts) for parts in product(prefixes, releases, suffixes)]
    versions.extend([None, 'N/A', 'v0.0.0', 'V6.0.0', 'v4.1x.2'])
    items = [{'id': i, 'version': version, 'name': f'node-{i % 7}'} for i, version in enumerate(versions)]

    with WazuhDBQueryAgentList(sort={'fields': fields, 'order': order}) as query:
        query._add_sort_to_query()
        with closing(sqlite3.connect(':memory:')) as conn:
            conn.execute('CREATE TABLE agent (id INTEGER PRIMARY KEY, version TEXT, name TEXT)')
            conn.executemany('INSERT INTO agent VALUES (:id, :version, :name)', items)
            actual = [row[0] for row in conn.execute(query.query.format('id'))]

        query._normalize_retrieved_versions({'items': items})

    for item in items:
        item['version'] = WazuhVersion(item['version'], treat_as_empty=['N/A'])
    expected = sorted(items, key=lambda item: tuple(item[field] for field in fields), reverse=order == 'desc')
    assert actual == [item['id'] for item in expected]


@pytest.mark.parametrize('q, expected', [
    ('version<v5.0.0', ['002', '004']),
    ('version<5.0.0', ['002', '004']),
    ('version<Wazuh v5.0.0', ['002', '004']),
    ('version>v4.14.5', ['000', '001', '003', '007']),
    ('version>v4.9.0', ['000', '001', '002', '003', '007']),
    ('version<v4.10.0', ['004']),
    ('version>v5.9.0', ['003']),
    ('version<v5', ['002', '004']),
    ('version>v5.0', ['003']),
    ('version<v5.0.0,version>v5.0.0', ['002', '003', '004']),
    ('version>v4.14.5;id!=000', ['001', '003', '007']),
])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_version_ordering_is_semantic(mock_socket_conn, q, expected):
    """'<' and '>' on version compare versions, whichever generation stored them: 4.x stores 'Wazuh v4.14.5',
    5.x 'v5.0.0', and agents without a version never match."""
    query_agent = WazuhDBQueryAgents(query=q)
    query_agent.query = 'SELECT id FROM agent'
    query_agent._add_filters_to_query()

    conn = sqlite3.connect(':memory:')
    conn.execute('CREATE TABLE agent (id TEXT, version TEXT)')
    conn.executemany('INSERT INTO agent VALUES (?, ?)', VERSION_ROWS)
    params = {k: v for k, v in query_agent.request.items() if f':{k}' in query_agent.query}
    rows = conn.execute(f'{query_agent.query} ORDER BY id', params).fetchall()

    assert [row[0] for row in rows] == expected


@pytest.mark.parametrize('value', ['latest', 'v5.x', '5..0', ''])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_version_ordering_rejects_a_non_version(mock_socket_conn, value):
    """An operand that is not a version is a malformed query, not a text comparison."""
    query_agent = WazuhDBQueryAgents()
    query_agent.query = ''
    with pytest.raises(WazuhError, match='.* 1407 .*'):
        query_agent._process_filter('version', 'version$0', {'value': value, 'operator': '<'})


@pytest.mark.parametrize('version, expected', [
    ('v5.0.0', 5000000000000),
    ('5.0.0', 5000000000000),
    ('Wazuh v4.14.5', 4000014000005),
    ('wazuh v4.14.5', 4000014000005),
    ('v4.14', 4000014000000),
    ('v4', 4000000000000),
    ('v5.0.0-rc2', 5000000000000),
])
def test_version_order_key(version, expected):
    """version_order_key accepts every form a stored version or a user operand takes."""
    assert version_order_key(version) == expected


@pytest.mark.parametrize('field_name, field_filter, q_filter', [
    ('group', 'field', {'value': '1', 'operator': '='}),
    ('group', 'test', {'value': '1', 'operator': '!='}),
    ('group', 'test', {'value': '1', 'operator': 'LIKE'}),
    ('group', 'test', {'value': '1', 'operator': '<'}),
    ('os.name', 'field', {'value': '1', 'operator': 'LIKE', 'field': 'status$0'}),
])
@patch('socket.socket.connect')
def test_WazuhDBQueryAgents_process_filter(mock_socket_conn, field_name, field_filter, q_filter):
    """Tests _process_filter of WazuhDBQueryAgents returns expected query

    Parameters
    ----------
    field_name : str
        One of the available fields.
    field_filter : str
        Defines field filters required by the user.
    q_filter : dict
        Query to filter in database.
    """
    equal_regex = r"instr\(',' \|\| `group` \|\| ',', :\w+\) > 0"
    not_equal_regex = f"NOT {equal_regex}"
    like_regex = r"[\w`]+ LIKE :\w+"

    query_agent = WazuhDBQueryAgents()
    try:
        query_agent._process_filter(field_name, field_filter, q_filter)
    except WazuhError as e:
        assert e.code == 1409 and q_filter['operator'] not in {'=', '!=', 'LIKE'}
        return

    if field_name == 'group':
        if q_filter['operator'] == '=':
            assert re.search(equal_regex, query_agent.query)
            assert not query_agent.query.startswith('NOT')
            assert query_agent.request[field_filter] == f",{q_filter['value']},"
        elif q_filter['operator'] == '!=':
            assert re.search(not_equal_regex, query_agent.query)
            assert query_agent.request[field_filter] == f",{q_filter['value']},"
        elif q_filter['operator'] == 'LIKE':
            assert re.search(like_regex, query_agent.query)
        else:
            pytest.fail('Unexpected operator')
    else:
        assert "agentos_name LIKE :field ESCAPE '\\' COLLATE NOCASE" in query_agent.query, \
            'Query returned does not match the expected one'


@pytest.mark.parametrize('value', [
    True,
    OSError
])
@patch("wazuh.core.agent.WazuhDBBackend")
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_WazuhDBQueryGroup__init__(socket_mock, send_mock, backend_mock, value):
    """Test if method __init__ of WazuhDBQueryGroup works properly.

    Parameters
    ----------
    mock_sqli_conn : mock
        Mock of SQLite connection.
    value : boolean
        Boolean to be returned by the method glob.glob().
    """
    socket_mock.side_effect = value
    if value:
        WazuhDBQueryGroup()
        backend_mock.assert_called_once()
    else:
        with pytest.raises(WazuhException, match=".* 2005 .*"):
            WazuhDBQueryGroup()


@pytest.mark.parametrize('filters', [
    {'name': 'group-1'},
    {'name': 'group-2'}
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_WazuhDBQueryGroup_filters(socket_mock, send_mock, filters):
    """Test if parameter filters of WazuhDBQueryGroup works properly.

        Parameters
        ----------
        filters : dict
            Dict of filters to apply.
        """
    query_group = WazuhDBQueryGroup(filters=filters)
    result = query_group.run()
    assert result['totalItems'] > 0
    for item in result['items']:
        assert (item[key] == value for key, value in filters.items())


@patch('socket.socket.connect')
def test_WazuhDBQueryGroupByAgents__init__(mock_socket_conn):
    """Tests if method __init__ of WazuhDBQueryGroupByAgents works properly."""
    query_group = WazuhDBQueryGroupByAgents(filter_fields=['name', 'os.name'], offset=0, limit=1, sort={'order': 'asc'},
                                            search={'value': 'test', 'negation': True},
                                            select={'os.name'}, query=None, count=5, get_data=None)

    assert query_group.remove_extra_fields, 'Query returned does not match the expected one'


@patch('socket.socket.connect')
def test_WazuhDBQueryGroupByAgents_format_data_into_dictionary(mock_socket_conn):
    """Tests if method _format_data_into_dictionary of WazuhDBQueryGroupByAgents works properly."""
    query_group = WazuhDBQueryGroupByAgents(filter_fields=['name', 'os.name'], offset=0, limit=1, sort={'order': 'asc'},
                                            search={'value': 'test', 'negation': True},
                                            select={'os.name'}, query=None, count=5, get_data=None)

    query_group.filter_fields = {'fields': set(query_group.filter_fields)}
    query_group._data = [{'count': 1, 'name': 'wazuh-master'},
                         {'count': 1, 'name': 'wazuh-agent1'}]

    result = query_group._format_data_into_dictionary()
    assert all(x['os']['name'] == 'N/A' for x in result['items'])


@patch('socket.socket.connect')
def test_WazuhDBQueryGroupByAgents_keeps_agents_protected_fields(mock_socket_conn):
    """The GROUP BY constructor must not reset the fields WazuhDBQueryAgents protects or parses as dates."""
    query_group = WazuhDBQueryGroupByAgents(filter_fields=None, offset=0, limit=None, sort=None, search=None,
                                            select=None, query='', count=True, get_data=True)

    assert query_group.extra_fields == {'internal_key'}
    assert query_group.date_fields == {'lastKeepAlive', 'dateAdd'}


@pytest.mark.parametrize('kwargs, code', [
    ({'filter_fields': ['internal_key'], 'select': ['internal_key']}, 1724),
    ({'filter_fields': ['name', 'internal_key'], 'select': ['name', 'internal_key']}, 1724),
    ({'sort': {'fields': ['internal_key'], 'order': 'asc'}}, 1403),
    ({'query': 'internal_key=test'}, 1408),
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_WazuhDBQueryGroupByAgents_rejects_internal_key(mock_socket_conn, send_mock, kwargs, code):
    """The agent key cannot be selected, sorted or filtered by through the GROUP BY query."""
    params = {'filter_fields': ['name'], 'offset': 0, 'limit': None, 'sort': None, 'search': None,
              'select': ['name'], 'query': '', 'count': True, 'get_data': True} | kwargs
    query_group = WazuhDBQueryGroupByAgents(**params)

    with pytest.raises(WazuhError, match=f'.* {code} .*'):
        query_group.run()


@pytest.mark.parametrize('negation', [True, False])
@patch('socket.socket.connect')
def test_WazuhDBQueryGroupByAgents_add_search_to_query_skips_internal_key(mock_socket_conn, negation):
    """Search through the GROUP BY query never matches on the agent key."""
    query_group = WazuhDBQueryGroupByAgents(filter_fields=None, offset=0, limit=None, sort=None,
                                            search={'value': 'test', 'negation': negation}, select=None,
                                            query='', count=True, get_data=True)
    query_group._add_search_to_query()

    assert 'internal_key' not in query_group.query, 'Search must not match on the agent key'


@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_WazuhDBQueryGroupByAgents_default_fields_omit_internal_key(mock_socket_conn, send_mock):
    """Without fields, the GROUP BY query returns every column except the agent key."""
    query_group = WazuhDBQueryGroupByAgents(filter_fields=None, offset=0, limit=None, sort=None, search=None,
                                            select=None, query='', count=True, get_data=True)
    result = query_group.run()

    assert result['items'], 'Expected at least one group'
    assert all('internal_key' not in item for item in result['items'])
    assert all('name' in item for item in result['items'])


@pytest.mark.parametrize('filter_fields, expected_response', [
    (['os.major'], [{'os': {'major': '18'}, 'count': 2}, {'os': {'major': '16'}, 'count': 1},
                    {'os': {'major': 'N/A'}, 'count': 2}, {'os': {'major': '5'}, 'count': 2},
                    {'os': {'major': '7'}, 'count': 1}]),
    (['status', 'os.version'], [{'os': {'version': '18.04.1 LTS'}, 'count': 1, 'status': 'active'},
                                {'os': {'version': '16.04.1 LTS'}, 'count': 1, 'status': 'active'},
                                {'os': {'version': 'N/A'}, 'count': 1, 'status': 'never_connected'},
                                {'os': {'version': 'N/A'}, 'count': 1, 'status': 'pending'},
                                {'os': {'version': '18.04.1 LTS'}, 'count': 1, 'status': 'disconnected'},
                                {'os': {'version': '5.2'}, 'count': 2, 'status': 'active'},
                                {'os': {'version': '7.2'}, 'count': 1, 'status': 'active'}])
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_WazuhDBQueryGroupByAgents(mock_socket_conn, send_mock, filter_fields, expected_response):
    """Tests if WazuhDBQueryGroupByAgents works properly."""
    query_group = WazuhDBQueryGroupByAgents(filter_fields=filter_fields, offset=0, limit=None, sort=None,
                                            search=None, select=None, query=None, count=5, get_data=True)
    result = query_group.run()
    assert result['items'] == expected_response


@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_WazuhDBQueryGroup__add_sort_to_query(mock_socket_conn, send_mock):
    """Tests if _add_sort_to_query method of WazuhDBQueryGroup works properly"""
    query_group = WazuhDBQueryGroup()
    query_group._add_sort_to_query()

    assert 'count' in query_group.fields and query_group.fields['count'] == 'count(id_group)'


@pytest.mark.parametrize('id, ip, name, key', [
    ('1', '127.0.0.1', 'test_agent', 'b3650e11eba2f27er4d160c69de533ee7eed6016fga85ba2455d53a90927747D'),
])
@patch('wazuh.core.agent.Agent._add')
def test_agent__init__(mock_add, id, ip, name, key):
    """Tests if method __init__ of Agent works properly.

    Parameters
    ----------
    id : str
        Identifier of agent. It has 3 digits
    ip : str
        Add an agent (generate id and key automatically)
    name : str
        Add an agent (generate id and key automatically)
    key : str
        Key of the agent.
    """
    agent = Agent(id=id, ip=ip, name=name, key=key)

    assert agent.id == id and agent.ip == ip and agent.name == name and agent.internal_key == key, \
        'Query returned does not match the expected one'


def test_agent__str__():
    """Tests if method __str__ of Agent returns a string type."""
    agent = Agent()

    assert isinstance(str(agent), str)


def test_agent_to_dict():
    """Tests if method to_dict() of Agent returns a dict type."""
    agent = Agent()

    assert isinstance(agent.to_dict(), dict), 'Result is not a dict'


@pytest.mark.parametrize('id, expected_ip, expected_name, expected_major', [
    ('001', '172.17.0.202', 'agent-1', '18'),
    ('002', '172.17.0.201', 'agent-2', '16'),
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_load_info_from_db(socket_mock, send_mock, id, expected_ip, expected_name, expected_major):
    """Tests if method load_info_from_db of Agent returns a correct info.

    Parameters
    ----------
    id : str
        Id of the agent to be searched.
    expected_ip : str
        Ip expected on the returned agent.
    expected_name : str
        Name expected on the returned agent.
    expected_major : str
        OS major version expected on the returned agent.
    """
    agent = Agent(id=id)
    agent.load_info_from_db()
    result = agent.to_dict()

    assert result['id'] == id and result['name'] == expected_name and result['ip'] == expected_ip and \
           result['os']['major'] == expected_major


@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_load_info_from_db_ko(socket_mock, send_mock):
    """Tests if method load_info_from_db raises expected exception"""
    with pytest.raises(WazuhResourceNotFound, match='.* 1701 .*'):
        agent = Agent(id=11250)
        agent.load_info_from_db()


@pytest.mark.parametrize('id, select', [
    (3, None),
    (5, {'id', 'ip', 'version'}),
    (2, {'status', 'dateAdd', 'lastKeepAlive'})
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_basic_information(socket_mock, send_mock, id, select):
    """Tests if method get_basic_information returns expected data

    Parameters
    ----------
    id : int
        Id of the agent to be searched.
    select : set
        Fields to return.
    """
    agent = Agent(id)
    result = agent.get_basic_information(select)

    assert isinstance(result, dict), 'Result is not a dict'
    if select is not None:
        assert all((x in select for x in result.keys())) and len(result.keys()) == len(select), \
            'Result does not contain expected keys.'


@pytest.mark.parametrize('id, expected_key', [
    (0, 'MCBOb25lIE5vbmUgTm9uZQ=='),
    (1, 'MSBOb25lIE5vbmUgTm9uZQ=='),
    (2, 'MiBOb25lIE5vbmUgTm9uZQ=='),
    (3, 'MyBOb25lIE5vbmUgTm9uZQ=='),
    (4, 'NCBOb25lIE5vbmUgTm9uZQ=='),
    (5, 'NSBOb25lIE5vbmUgTm9uZQ=='),
])
def test_agent_compute_key(id, expected_key):
    """Tests if method compute_key returns expected key for each agent

    Parameters
    ----------
    id : int
        Id of the agent to be searched.
    expected_key :
        Key that should be returned for given ID.
    """

    agent = Agent(id)
    result = agent.compute_key()

    assert result == expected_key, 'Result does not match with expected key'


@pytest.mark.parametrize('id, expected_key', [
    (1, 'MDAxIGFnZW50LTEgYW55IGIzNjUwZTExZWJhMmYyN2VyNGQxNjBjNjlkZTUzM2VlN2VlZDYwMTYzNmE4NWJhMjQ1NWQ1M2E5MDkyNzc0N2Y='),
    (2,
     'MDAyIGFnZW50LTIgMTcyLjE3LjAuMjAxIGIzNjUwZTExZWJhMmYyN2VyNGQxNjBjNjlkZTUzM2VlN2VlZDYwMTZmZ2E4NWJhMjQ1NWQ1M2E5MDkyNzc0N2Y='),
    (3, 'MDAzIG5jLWFnZW50IGFueSBmMzA0ZjU4MmYyNDE3YTNmZGRhZDY5ZDlhZTJiNGYzYjZlNmZkYTc4ODIyOTY2OGFmOWE2OTM0ZDQ1NGVmNDRk'),
    (4,
     'MDA0IHBlbmRpbmctYWdlbnQgYW55IDI4NTViY2Y0OTI3M2M3NTllZjViMTE2ODI5Y2M1ODJmMTUzYzZjMTk5ZGY3Njc2ZTUzZDU5Mzc4NTVmZjU5MDI='),
    (5,
     'MDA1IGFnZW50LTUgMTcyLjE3LjAuMzAwIGIzNjUwZTExZWJhMmYyN2VyNGQxNjBjNjlkZTUzM2VlN2VlZDYwMTYzNmE0MmJhMjQ1NWQ1M2E5MDkyNzc0N2Y='),
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_key(socket_mock, send_mock, id, expected_key):
    """Tests if method get_key returns expected key for each agent

    Parameters
    ----------
    id : int
        Id of the agent to be searched.
    expected_key :
        Key that should be returned for given ID.
    """
    agent = Agent(id)
    result = agent.get_key()

    assert result == expected_key, 'Result does not match with expected key'


@patch('wazuh.core.agent.Agent._remove_authd', return_value='Agent was successfully deleted')
def test_agent_remove(mock_remove_authd):
    """Tests if method remove() works as expected."""

    with patch('wazuh.core.agent.get_manager_status', return_value={'wazuh-manager-authd': 'running'}):
        agent = Agent('001')
        result = agent.remove()
        assert result == 'Agent was successfully deleted', 'Not expected message'

        mock_remove_authd.assert_called_once_with(False), 'Not expected params'


@patch('wazuh.core.agent.Agent._remove_authd', return_value='Agent was successfully deleted')
def test_agent_remove_ko(mock_remove_authd):
    """Tests if method remove() raises expected exception"""
    with pytest.raises(WazuhError, match='.* 1726 .*'):
        agent = Agent('001')
        agent.remove()


@patch('wazuh.core.agent.WazuhSocketJSON')
def test_agent_remove_authd(mock_wazuh_socket):
    """Tests if method remove_authd() works as expected"""
    agent = Agent('001')
    agent._remove_authd(purge=True)
    mock_wazuh_socket.return_value.send.assert_called_once_with(
        {"function": "remove", "arguments": {"id": str(1).zfill(3), "purge": True}})
    mock_wazuh_socket.return_value.receive.assert_called_once()
    mock_wazuh_socket.return_value.close.assert_called_once()


@pytest.mark.parametrize("authd_status", [
    'running',
    'stopped'
])
@pytest.mark.parametrize("ip, id, key, force", [
    ('192.168.0.0', None, None, {"enabled": False}),
    ('192.168.0.0/28', '002', None, {"enabled": False}),
    ('any', '002', 'WMPlw93l2PnwQMN', {"enabled": False}),
    ('any', '003', 'WMPlw93l2PnwQMN', {"enabled": True}),
])
@patch('wazuh.core.agent.Agent._add_authd')
def test_agent_add(mock_add_authd, authd_status, ip, id, key, force):
    """Test method _add() call other functions with correct params.

    Parameters
    ----------
    authd_status : str
        Status to be returned when calling get_manager_status().
    ip : str
        IP of the new agent. It can be an IP, IP/NET or ANY.
    id : str
        ID of the new agent.
    key : str
        Key of the new agent.
    force : dict
        Remove old agents with same name or IP if conditions are met.
    """
    agent = Agent('001')

    with patch('wazuh.core.agent.get_manager_status', return_value={'wazuh-manager-authd': 'running'}):
        agent._add('test_name', ip, id=id, key=key, force=force)

    mock_add_authd.assert_called_once_with('test_name', ip, id, key, force)


@patch('wazuh.core.agent.get_manager_status', return_value={'wazuh-manager-authd': 'stopped'})
def test_agent_add_ko(mock_maganer_status):
    """Test if _add() method raises expected exception."""
    agent = Agent('001')

    with pytest.raises(WazuhError, match='.* 1706 .*'):
        agent._add('test_name', 'http://jaosdf')

    with pytest.raises(WazuhError, match='.* 1706 .*'):
        agent._add('test_name', '1111')

    with pytest.raises(WazuhError, match='.* 1726 .*'):
        agent._add('test_name', '192.168.0.0')


@pytest.mark.parametrize("name, ip, id, key, force", [
    ('test_agent', '172.19.0.100', None, None, None),
    ('test_agent', 'any', '001', None, None),
    ('test_agent', 'any', None, 'MDAyIHdpbmRvd3MtYWdlbnQyIGFueSAzNDA2MjgyMjEwYmUwOWVlMWViNDAyZTYyODZmNWQ2OTE5MjBkODN'
                                'jNTVjZDE5N2YyMzk3NzA0YWRhNjg1YzQz', None),
    ('test_agent', '172.19.0.100', '002', 'MDAyIHdpbmRvd3MtYWdlbnQyIGFueSAzNDA2MjgyMjEwYmUwOWVlMWViNDAyZTYyODZmNWQ2O'
                                          'TE5MjBkODNjNTVjZDE5N2YyMzk3NzA0YWRhNjg1YzQz',
     {"enabled": True, "disconnected_time": {"enabled": True, "value": "1h"}})
])
@patch('wazuh.core.agent.WazuhSocketJSON')
def test_agent_add_authd(mock_wazuh_socket, name, ip, id, key, force):
    """Tests if method _add_authd() works as expected

    Parameters
    ----------
    name : str
        Name of the new agent.
    ip : str
         IP of the new agent. It can be an IP, IP/NET or ANY.
    id : str
        ID of the new agent.
    key : str
         Key of the new agent.
    force : dict
        Force parameters.
    """
    agent = Agent(id)
    agent._add_authd(name, ip, id, key, force)

    mock_wazuh_socket.return_value.receive.assert_called_once()
    mock_wazuh_socket.return_value.close.assert_called_once()
    socket_msg = {"function": "add", "arguments": {"name": name, "ip": ip}}
    if id:
        socket_msg["arguments"].update({"id": id})
    if key:
        socket_msg["arguments"].update({"key": key})
    if force:
        socket_msg["arguments"].update({"force": {"key_mismatch": True, **force}})

    mock_wazuh_socket.return_value.send.assert_called_once_with(socket_msg)


@pytest.mark.parametrize("mocked_exception, expected_exception", [
    (None, None),
    (WazuhError(9008, cmd_error=True), ".* 1705 .*"),
    (WazuhError(9007, cmd_error=True), ".* 1706 .*"),
    (WazuhError(9012, cmd_error=True), ".* 1708 .*"),
    (WazuhError(9018, cmd_error=True), ".* 1763 .*"),
    (WazuhError(9020, cmd_error=True), ".* 1765 .*"),
    (WazuhError(9021, cmd_error=True), ".* 1766 .*"),
    (WazuhError(9013, cmd_error=True), ".* 1777 .*"),
    (WazuhError(9033, cmd_error=True), ".* 1778 .*"),
    (WazuhError(9000, cmd_error=True), ".* None")
])
@patch('wazuh.core.agent.WazuhSocketJSON')
def test_agent_add_authd_ko(mock_wazuh_socket, mocked_exception, expected_exception):
    """Tests if method _add_authd() raises expected exception"""
    agent = Agent('001')

    if not mocked_exception:
        with pytest.raises(WazuhError, match=".* 1709 .*"):
            agent._add_authd('test_add', '192.168.0.1', '2', 'adsiojew')
    else:
        mock_wazuh_socket.return_value.receive.side_effect = mocked_exception
        with pytest.raises(WazuhError, match=expected_exception):
            agent._add_authd('test_add', '192.168.0.1')


def test_insert_id_error_names_the_seven_digit_cap():
    """Tests that the remediation of error 1765 states the seven-digit insert id cap"""
    from api.validator import _AGENT_INSERT_ID_MAX

    remediation = WazuhError(1765).remediation
    assert re.search(r'\b9999999\b', remediation)
    assert re.search(rf'\b{_AGENT_INSERT_ID_MAX}\b', remediation)
    assert '2147483647' not in remediation


@patch('wazuh.core.agent.WazuhSocketJSON')
def test_agent_add_authd_keeps_the_registered_ip(mock_wazuh_socket):
    """The agent reports the address authd registered, not the spelling the caller sent."""
    agent = Agent()
    agent.ip = '10.30.0.1/32'
    mock_wazuh_socket.return_value.receive.return_value = {'id': '005', 'name': 'test_add', 'ip': '10.30.0.1',
                                                           'key': 'abcd'}

    with patch.object(Agent, 'compute_key', return_value='key'):
        agent._add_authd('test_add', '10.30.0.1/32')

    assert agent.ip == '10.30.0.1'
    assert agent.id == '005'


@patch('wazuh.core.agent.WazuhSocketJSON')
def test_agent_add_authd_unrecorded_transition(mock_wazuh_socket):
    """authd's 9031 means it refused the enrollment rather than hand out credentials it could not
    record (issue #39078, H03), so the API says so instead of leaking the socket's own code."""
    agent = Agent('001')
    mock_wazuh_socket.return_value.receive.side_effect = WazuhError(9031, cmd_error=True)

    with pytest.raises(WazuhInternalError, match=".* 1772 .*"):
        agent._add_authd('test_add', '192.168.0.1')


@patch('wazuh.core.agent.invalidate_registry_memberships')
@patch('wazuh.core.agent.WazuhDBConnection')
@patch('wazuh.core.agent.get_group_agent_ids', return_value=[1, 5])
@patch('wazuh.core.agent.rmtree')
@patch('wazuh.core.agent.path.exists', return_value=True)
@patch('wazuh.core.common.SHARED_PATH', new=os.path.join(test_data_path, 'etc', 'shared'))
def test_agent_delete_single_group(mock_exists, mock_rmtree, mock_group_agents, mock_wdb, mock_invalidate):
    """Test that delete_single_group() removes the group directory, then takes the group out of wazuh-manager-db
    itself, and only then tells remoted about the agents the group had: told earlier, remoted would read their
    old memberships again and keep them."""
    order = MagicMock()
    order.attach_mock(mock_group_agents, 'read_group_agents')
    order.attach_mock(mock_rmtree, 'rmtree')
    order.attach_mock(mock_wdb.return_value.send, 'wdb_send')
    order.attach_mock(mock_invalidate, 'invalidate')
    group = 'test_group'

    result = Agent('001').delete_single_group(group)

    assert isinstance(result, dict), 'Result is not a dict'
    assert result['message'] == f"Group '{group}' deleted.", 'Not expected message'
    assert [name for name, _, _ in order.mock_calls] == ['read_group_agents', 'rmtree', 'wdb_send', 'invalidate']
    mock_group_agents.assert_called_once_with(group)
    mock_rmtree.assert_called_once_with(os.path.join(common.SHARED_PATH, group))
    mock_wdb.return_value.send.assert_called_once_with(f'global delete-group {group}', raw=True)
    mock_wdb.return_value.close.assert_called_once()
    mock_invalidate.assert_called_once_with([1, 5])


@pytest.mark.parametrize('read_error, delete_error, told', [
    (WazuhInternalError(2005), None, []),
    (None, WazuhError(2003), [1, 5]),
    (WazuhInternalError(2005), WazuhInternalError(2005), []),
])
@patch('wazuh.core.agent.logger')
@patch('wazuh.core.agent.invalidate_registry_memberships')
@patch('wazuh.core.agent.WazuhDBConnection')
@patch('wazuh.core.agent.get_group_agent_ids')
@patch('wazuh.core.agent.rmtree')
@patch('wazuh.core.agent.path.exists', return_value=True)
def test_agent_delete_single_group_survives_wazuh_db_errors(mock_exists, mock_rmtree, mock_group_agents, mock_wdb,
                                                          mock_invalidate, mock_logger, read_error, delete_error,
                                                          told):
    """Test that delete_single_group() still deletes the group when wazuh-manager-db fails: the directory is what
    deletes it, and wazuh-manager-modulesd still applies it to the database. A failure is logged, never raised, and
    remoted is told about whatever agents could be read."""
    mock_group_agents.side_effect = read_error or (lambda group: [1, 5])
    mock_wdb.return_value.send.side_effect = delete_error

    result = Agent.delete_single_group('test_group')

    assert result['message'] == "Group 'test_group' deleted."
    mock_rmtree.assert_called_once()
    mock_wdb.return_value.send.assert_called_once_with('global delete-group test_group', raw=True)
    mock_invalidate.assert_called_once_with(told)
    assert mock_logger.warning.call_count == (read_error is not None) + (delete_error is not None)


@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_overview_default(socket_mock, send_mock):
    """Test to get all agents using default parameters"""

    agents = Agent.get_agents_overview()

    # check number of agents
    assert agents['totalItems'] == 8
    # check the return dictionary has all necessary fields

    for agent in agents['items']:
        # check no values are returned as None
        check_agent(test_data, agent)


@pytest.mark.parametrize("select, status, older_than, offset", [
    ({'id', 'dateAdd'}, 'all', None, 0),
    ({'id', 'ip', 'registerIP'}, 'all', None, 1),
    ({'id', 'registerIP'}, 'all', None, 1),
    ({'id', 'ip', 'lastKeepAlive'}, 'active', None, 0),
    ({'id', 'ip', 'lastKeepAlive'}, 'disconnected', None, 1),
    ({'id', 'ip', 'lastKeepAlive'}, 'disconnected', '1s', 1),
    ({'id', 'ip', 'lastKeepAlive'}, 'disconnected', '2h', 0),
    ({'id', 'ip', 'lastKeepAlive'}, 'all', '15m', 2),
    ({'id', 'ip', 'lastKeepAlive'}, 'active', '15m', 0),
    ({'id', 'ip', 'lastKeepAlive'}, 'pending', '15m', 1),
    ({'id', 'ip', 'lastKeepAlive'}, ['active', 'pending'], '15m', 1)
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_overview_select(socket_mock, send_mock, select, status, older_than, offset):
    """Test get_agents_overview function with multiple select parameters

    Parameters
    ----------
    select : set
        Select fields to return.
    status : str
        Filter agents with this status.
    older_than : str
        Filter agents with this value.
    offset : int
        First item to return.
    """
    agents = Agent.get_agents_overview(select=select, filters={'status': status, 'older_than': older_than},
                                       offset=offset)
    assert all(map(lambda x: x.keys() == select, agents['items']))


@pytest.mark.parametrize("search, totalItems", [
    ({'value': 'any', 'negation': 0}, 3),
    ({'value': 'any', 'negation': 1}, 5),
    ({'value': 'Windows', 'negation': 0}, 3),
    ({'value': 'Windows', 'negation': 1}, 5),
    ({'value': 'master', 'negation': 1}, 8),
    ({'value': '停', 'negation': 0}, 0)
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_overview_search(socket_mock, send_mock, search, totalItems):
    """Test searching by IP and Register IP

    Parameters
    ----------
    search : dict
        Select fields to return.
    totalItems : int
        Expected number of items to be returned.
    """
    agents = Agent.get_agents_overview(search=search)
    assert len(agents['items']) == totalItems


@pytest.mark.parametrize("query, totalItems", [
    ("ip=172.17.0.201", 1),
    ("ip=172.17.0.202", 1),
    ("ip=172.17.0.202;registerIP=any", 1),
    ("status=disconnected;lastKeepAlive>34m", 1),
    ("(status=active,status=pending);lastKeepAlive>5m", 4)
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_overview_query(socket_mock, send_mock, query, totalItems):
    """

    Parameters
    ----------
    query : str
        Defines query to filter in DB.
    totalItems : int
        Expected number of items to be returned.
    """
    agents = Agent.get_agents_overview(q=query)
    assert len(agents['items']) == totalItems


@pytest.mark.parametrize("status, older_than, totalItems", [
    ('active', '9m', 4),
    ('all', '1s', 8),
    ('never_connected', '30m', 1)
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_overview_status_olderthan(socket_mock, send_mock, status, older_than, totalItems):
    """Test filtering by status

    Parameters
    ----------
    status : str
        Filter agents with this status.
    older_than : str
        Filter agents with this value.
    totalItems : int
        Expected number of items to be returned.
    """
    kwargs = {'filters': {'status': status, 'older_than': older_than},
              'select': {'name', 'id', 'status', 'lastKeepAlive', 'dateAdd'}}

    agents = Agent.get_agents_overview(**kwargs)
    assert agents['totalItems'] == totalItems


@pytest.mark.parametrize("sort, first_id", [
    ({'fields': ['dateAdd'], 'order': 'asc'}, '005'),
    ({'fields': ['dateAdd'], 'order': 'desc'}, '004')
])
@patch('wazuh.core.wdb.WazuhDBConnection._send', side_effect=send_msg_to_wdb)
@patch('socket.socket.connect')
def test_agent_get_agents_overview_sort(socket_mock, send_mock, sort, first_id):
    """Test sorting.

    Parameters
    ----------
    sort : dict
        Sorts the items. Format: {"fields":["field1","field2"],"order":"asc|desc"}.
    first_id : str
        First expected ID.
    """
    agents = Agent.get_agents_overview(sort=sort, select={'dateAdd'})
    assert agents['items'][0]['id'] == first_id


@pytest.mark.parametrize("agent_id, group_id, replace, replace_list", [
    ('002', 'test_group', False, None),
    ('002', 'test_group', True, ['default']),
])
@patch('wazuh.core.agent.Agent.get_agent_groups', new_callable=AsyncMock)
@patch('wazuh.core.agent.Agent.set_agent_group_relationship')
async def test_agent_add_group_to_agent(set_agent_group_mock, agent_groups_mock, agent_id, group_id, replace, replace_list):
    """Test if add_group_to_agent() works as expected and uses the correct parameters.

    Parameters
    ----------
    agent_id : str
        Id of the agent to be searched.
    group_id : str
        Name of the group to be added.
    replace : bool
        Whether to append new group to current agent's group or replace it.
    replace_list : list
        List of Group names that can be replaced.
    """
    agent_groups_mock.return_value = ['default']
    # Run the method with different options
    result = await Agent.add_group_to_agent(group_id, agent_id, replace, replace_list)
    assert result == f'Agent {agent_id} assigned to {group_id}', 'Result is not the expected one'
    set_agent_group_mock.assert_called_once_with(agent_id, group_id, override=replace)


@patch('wazuh.core.agent.Agent.get_agent_groups', return_value=['default'])
async def test_agent_add_group_to_agent_ko(agent_groups_mock):
    """Test if add_group_to_agent() raises expected exceptions"""
    max_groups_number = 128

    # Error getting agent groups
    with patch('wazuh.core.agent.Agent.get_agent_groups', side_effect=WazuhError(2003)):
        with pytest.raises(WazuhInternalError, match='.* 2007 .*'):
            await Agent.add_group_to_agent('test_group', '002')

    # Group cannot be replaced because it is not in replace_list (not enough permissions in rbac)
    with pytest.raises(WazuhError, match='.* 1752 .*') as exc_info:
        await Agent.add_group_to_agent('test_group', '002', replace=True, replace_list=['other'])
    # The message names the permission, never the agent's groups: the caller may not be allowed to read them
    assert "'group:modify_assignments'" in exc_info.value.message
    assert 'default' not in exc_info.value.message

    # The group already belongs to the agent
    with pytest.raises(WazuhError, match='.* 1751 .*'):
        await Agent.add_group_to_agent('default', '002')

    with patch('wazuh.core.agent.Agent.get_agent_groups',
               return_value=[f'group_{i}' for i in range(max_groups_number)]):
        # Multigroup limit exceeded.
        with pytest.raises(WazuhError, match='.* 1737 .*'):
            await Agent.add_group_to_agent('test_group', '002')


@pytest.mark.parametrize('group_id', ['test_group', 'group_0'])
@patch('wazuh.core.agent.Agent.set_agent_group_relationship')
async def test_agent_add_group_to_agent_replace_at_limit(set_agent_group_mock, group_id):
    """Test that add_group_to_agent() with replace=True is not limited by the agent's current number of groups."""
    agent_groups = [f'group_{i}' for i in range(common.MAX_GROUPS_PER_MULTIGROUP)]
    with patch('wazuh.core.agent.Agent.get_agent_groups', return_value=agent_groups):
        await Agent.add_group_to_agent(group_id, '002', replace=True, replace_list=agent_groups)
    set_agent_group_mock.assert_called_once_with('002', group_id, override=True)


@pytest.mark.parametrize("group_exists", [
    True,
    False,
])
def test_agent_group_exists(group_exists):
    """Test if group_exists() returns True when time from last connection is greater than <seconds>

    Parameters
    ----------
    group_exists : bool
        Expected result
    """
    with patch('os.path.isdir', return_value=group_exists):
        result = Agent.group_exists('default')
        assert result == group_exists, f'Group exists should return {group_exists}'


def test_agent_group_exists_ko():
    """Test if group_exists() raises exception when the name isn't valid"""
    with pytest.raises(WazuhError, match='.* 1722 .*'):
        Agent.group_exists('default**')


@patch('wazuh.core.wdb_http.WazuhDBHTTPClient')
async def test_agent_get_agent_groups(wdb_http_client_mock: AsyncMock):
    """Test if get_agent_groups() asks for agent's groups correctly."""
    agent_id = '001'
    agent_groups = ['default', 'test1', 'test3']
    wdb_http_client_mock.return_value.close = AsyncMock()
    get_agent_groups_mock = AsyncMock(return_value=agent_groups)
    wdb_http_client_mock.return_value.get_agent_groups = get_agent_groups_mock
    agent_groups = await Agent.get_agent_groups(agent_id)

    assert agent_groups == agent_groups
    get_agent_groups_mock.assert_called_once_with(agent_id)


@pytest.mark.parametrize('remove, override, expected_mode', [
    (False, False, 'append'),
    (True, False, 'remove'),
    (True, True, 'remove'),
    (False, True, 'override')
])
@patch('wazuh.core.agent.invalidate_registry_memberships')
@patch('wazuh.core.agent.WazuhDBConnection.send')
@patch('socket.socket.connect')
def test_agent_set_agent_group_relationship(socket_connect_mock, send_mock, invalidate_mock, remove, override,
                                            expected_mode):
    """Test if set_agent_group_relationship() uses the correct command to create/remove the relationship between
    an agent and a group.

    Parameters
    ----------
    remove: bool
        Whether to remove the relationship or not.
    override: bool
        Whether to override the previous groups or not.
    expected_mode: str
        Expected mode to send to wdb to change the relationship between an agent and a group.
    """
    agent_id = '001'
    group_id = 'default'
    wdb_command = r'global set-agent-groups {\"mode\":\"(.+)\",\"sync_status\":\"syncreq\",\"data\":\[{\"id\":(.+),' \
                  r'\"groups\":\[\"(.+)\"]}]}'

    # Default relationship -> add an agent to a group
    Agent.set_agent_group_relationship(agent_id, group_id, remove, override)
    match = re.match(wdb_command, send_mock.call_args[0][0])
    assert match, 'WDB command has changed'
    assert (expected_mode, agent_id, group_id) == match.groups(), 'Unexpected mode when setting agent-group ' \
                                                                  'relationship'
    # Outside a batch, remoted is told about the agent right after the write.
    invalidate_mock.assert_called_once_with([agent_id])


@patch('wazuh.core.agent.invalidate_registry_memberships')
@patch('wazuh.core.agent.WazuhDBConnection.send', side_effect=WazuhError(2003))
@patch('socket.socket.connect')
def test_agent_set_agent_group_relationship_tells_remoted_when_the_write_fails(socket_connect_mock, send_mock,
                                                                                invalidate_mock):
    """Test that a failed write still tells remoted: it may have reached the database, and an extra withdrawal
    costs remoted one read."""
    with pytest.raises(WazuhError, match='.* 2003 .*'):
        Agent.set_agent_group_relationship('002', 'test_group')

    invalidate_mock.assert_called_once_with(['002'])


@patch('wazuh.core.agent.invalidate_registry_memberships')
@patch('socket.socket.connect', side_effect=PermissionError)
def test_agent_set_agent_group_relationship_ko(socket_connect_mock, invalidate_mock):
    """Test if set_agent_group_relationship() raises expected exception."""
    with pytest.raises(WazuhInternalError, match='.* 2005 .*'):
        Agent.set_agent_group_relationship('002', 'test_group')

    invalidate_mock.assert_not_called()  # no connection: nothing could have been written


@pytest.mark.parametrize('agent_id, group_id, force, previous_groups, set_default', [
    ('002', 'test_group', False, ['default', 'test_group', 'another_test'], False),
    ('002', 'test_group', True, ['default', 'test_group', 'another_test'], False),
    ('002', 'test_group', False, ['test_group'], True),
    ('002', 'test_group', False, ['test_group', 'another_test'], False)
])
@patch('wazuh.core.agent.Agent.set_agent_group_relationship')
@patch('wazuh.core.agent.Agent.group_exists', return_value=True)
@patch('wazuh.core.agent.Agent.get_basic_information')
async def test_agent_unset_single_group_agent(agent_info_mock, group_exists_mock, set_agent_group_mock, agent_id, group_id,
                                        force, previous_groups, set_default):
    """Test if unset_single_group_agent() returns expected message and removes group from agent.

    Parameters
    ----------
    agent_id : str
        Id of the agent.
    group_id : str
        Name of the group.
    force : bool
        Do not check if agent or group exists.
    previous_groups : str
        Groups to which the agent belongs.
    set_default : bool
        The agent belongs to 'default' group.
    """
    with patch('wazuh.core.agent.Agent.get_agent_groups', return_value=previous_groups):
        result = await Agent.unset_single_group_agent(agent_id, group_id, force)

    not force and agent_info_mock.assert_called_once()

    set_agent_group_mock.assert_called_once_with(agent_id, group_id, remove=True)
    assert result == f"Agent '{agent_id}' removed from '{group_id}'." + \
           (" Agent reassigned to group default." if set_default else ""), 'Result message not as expected.'


@patch('wazuh.core.agent.Agent.get_basic_information')
@patch('socket.socket.connect')
async def test_agent_unset_single_group_agent_ko(socket_mock, agent_information_mock):
    """Test if unset_single_group_agent() raises expected exceptions."""
    # Group does not exists
    with patch('wazuh.core.agent.Agent.group_exists', return_value=False):
        with pytest.raises(WazuhResourceNotFound, match='.* 1710 .*'):
            await Agent.unset_single_group_agent('002', 'test_group')

    # Agent does not belong to group
    with patch('wazuh.core.agent.Agent.get_agent_groups', return_value=['new_group', 'new_group2']):
        # Group_id is not within group_list
        with pytest.raises(WazuhError, match='.* 1734 .*'):
            await Agent.unset_single_group_agent('002', 'test_group', force=True)

    # Group ID is 'default' and it is the last only one remaining
    with patch('wazuh.core.agent.Agent.get_agent_groups', return_value=['default']):
        # Agent file does not exists
        with pytest.raises(WazuhError, match='.* 1745 .*'):
            await Agent.unset_single_group_agent('002', 'default', force=True)


def test_get_agents_info():
    """Test that get_agents_info() returns expected agent IDs"""
    with open(os.path.join(test_data_path, 'client.keys')) as f:
        client_keys = ''.join(f.readlines())

    expected_result = {'001', '002', '003', '004', '005', '006', '007', '008', '009', '010'}

    with patch('wazuh.core.agent.open', mock_open(read_data=client_keys)) as m:
        result = get_agents_info()
        assert result == expected_result


def test_get_groups():
    """Test that get_groups() returns expected agent groups"""
    expected_result = {'group-1', 'group-2'}
    shared = os.path.join(test_data_path, 'shared')

    with patch('wazuh.core.common.SHARED_PATH', new=shared):
        try:
            for group in list(expected_result):
                os.makedirs(os.path.join(shared, group))
            open(os.path.join(shared, 'non-dir-file'), 'a').close()

            result = get_groups()
            assert result == expected_result
        finally:
            rmtree(shared)


@pytest.mark.parametrize('group, wdb_response, expected_agents', [
    ('default', [('due', '[1,2]'), ('ok', '[3,4]')], {'001', '002', '003', '004'}),
    ('test_group', [('ok', '[1,2,3,999]')], {'001', '002', '003'}),
])
@patch('socket.socket.connect')
def test_expand_group(socket_mock, group, wdb_response, expected_agents):
    """Test that expand_group() returns expected agent IDs.

    Parameters
    ----------
    group : str
        Name of the group to be expanded.
    wdb_response: list
        Mock return values for the `WazuhDBConnection.send` method.
    expected_agents : set
        Expected agent IDs for the selected group.
    """
    # Clear and set get_agents_info cache
    RESOURCES_CACHE.clear()
    test_get_agents_info()

    with patch('wazuh.core.wdb.WazuhDBConnection.send', side_effect=wdb_response):
        assert expand_group(group) == expected_agents, 'Agent IDs do not match with the expected result'


@pytest.mark.parametrize('wdb_response, expected_agents, expected_commands', [
    ([('due', '[1,2]'), ('ok', '[3,4]')], [1, 2, 3, 4],
     ['global get-group-agents g1 last_id 0', 'global get-group-agents g1 last_id 2']),
    ([('ok', '[]')], [], ['global get-group-agents g1 last_id 0']),
    ([('due', '[]')], [], ['global get-group-agents g1 last_id 0']),  # an empty page ends the read
])
@patch('socket.socket.connect')
def test_get_group_agent_ids(socket_mock, wdb_response, expected_agents, expected_commands):
    """Test that get_group_agent_ids() pages through the group's agents and returns them as integers."""
    with patch('wazuh.core.wdb.WazuhDBConnection.send', side_effect=wdb_response) as send_mock:
        assert get_group_agent_ids('g1') == expected_agents

    assert send_mock.call_args_list == [call(command, raw=True) for command in expected_commands]


@patch('wazuh.core.agent.RemotedHTTPClient')
def test_invalidate_registry_memberships_posts_each_agent_once(client_mock):
    """Test that remoted gets one publication with every agent once, as integers."""
    invalidate_registry_memberships(['005', 1, '001', 3])

    client_mock.assert_called_once_with(timeout=REMOTED_PUBLISH_TIMEOUT)
    client_mock.return_value.post_agent_groups.assert_called_once_with({'invalidate': [1, 3, 5]})
    client_mock.return_value.close.assert_called_once()


@patch('wazuh.core.agent.REGISTRY_INVALIDATION_CHUNK', 2)
@patch('wazuh.core.agent.RemotedHTTPClient')
def test_invalidate_registry_memberships_chunks_large_publications(client_mock):
    """Test that a publication larger than the chunk is split, so no body reaches remoted's size limit."""
    invalidate_registry_memberships(range(1, 6))

    assert client_mock.return_value.post_agent_groups.call_args_list == [
        call({'invalidate': [1, 2]}), call({'invalidate': [3, 4]}), call({'invalidate': [5]})]


@patch('wazuh.core.agent.RemotedHTTPClient')
def test_invalidate_registry_memberships_with_nothing_to_tell(client_mock):
    """Test that no agents means no connection to remoted."""
    invalidate_registry_memberships([])

    client_mock.assert_not_called()


@pytest.mark.parametrize('error', [
    WazuhInternalError(2031),       # the admin socket is down
    WazuhInternalError(2030),       # remoted does not answer in time
    RemotedAdminHTTPError(503),     # remoted is stopping
    RemotedAdminHTTPError(404),     # a remoted without the route
    RuntimeError('unexpected'),
])
@patch('wazuh.core.agent.logger')
@patch('wazuh.core.agent.REGISTRY_INVALIDATION_CHUNK', 2)
@patch('wazuh.core.agent.RemotedHTTPClient')
def test_invalidate_registry_memberships_is_best_effort(client_mock, logger_mock, error):
    """Test that a failed publication is logged with the agents it left untold, stops the rest, and never raises:
    the write it follows already happened, and the memberships still expire on their own."""
    client_mock.return_value.post_agent_groups.side_effect = [{'invalidated': 2, 'skipped': 0}, error]

    invalidate_registry_memberships([1, 2, 3, 4, 5])

    assert client_mock.return_value.post_agent_groups.call_count == 2
    logger_mock.warning.assert_called_once()
    assert 'group memberships of 3 agent(s) changed' in logger_mock.warning.call_args[0][0]
    client_mock.return_value.close.assert_called_once()


@patch('wazuh.core.agent.logger')
@patch('wazuh.core.agent.RemotedHTTPClient', side_effect=WazuhInternalError(2028))
def test_invalidate_registry_memberships_survives_a_client_that_cannot_be_built(client_mock, logger_mock):
    """Test that a client that cannot even be built is logged, not raised."""
    invalidate_registry_memberships([7])

    logger_mock.warning.assert_called_once()
    assert 'group memberships of 1 agent(s) changed' in logger_mock.warning.call_args[0][0]


@patch('wazuh.core.agent.invalidate_registry_memberships')
def test_note_registry_memberships_written_outside_a_batch(invalidate_mock):
    """Test that a write outside a batch tells remoted at once."""
    note_registry_memberships_written(['001'])

    invalidate_mock.assert_called_once_with(['001'])


@patch('wazuh.core.agent.invalidate_registry_memberships')
def test_batch_registry_invalidations_tells_remoted_once(invalidate_mock):
    """Test that a batch collects every write, nested batches included, and tells remoted once, at its end."""
    with batch_registry_invalidations():
        note_registry_memberships_written(['001'])
        note_registry_memberships_written(['002', 1])
        with batch_registry_invalidations():
            note_registry_memberships_written([7])
        invalidate_mock.assert_not_called()

    invalidate_mock.assert_called_once_with({1, 2, 7})

    # Once the batch is over, a write tells remoted at once again.
    note_registry_memberships_written([4])
    invalidate_mock.assert_called_with([4])


@patch('wazuh.core.agent.invalidate_registry_memberships')
def test_batch_registry_invalidations_tells_remoted_when_the_block_raises(invalidate_mock):
    """Test that writes made before an error are still told."""
    with pytest.raises(ValueError):
        with batch_registry_invalidations():
            note_registry_memberships_written([3])
            raise ValueError('a later agent failed')

    invalidate_mock.assert_called_once_with({3})


@patch('wazuh.core.agent.invalidate_registry_memberships')
def test_batches_registry_invalidations_sync(invalidate_mock):
    """Test the decorator on a synchronous function: one publication per call."""
    @batches_registry_invalidations
    def write(ids):
        for agent_id in ids:
            note_registry_memberships_written([agent_id])
        return 'done'

    assert write([1, 2]) == 'done'
    invalidate_mock.assert_called_once_with({1, 2})


@patch('wazuh.core.agent.async_invalidate_registry_memberships', new_callable=AsyncMock)
@patch('wazuh.core.agent.invalidate_registry_memberships')
async def test_batches_registry_invalidations_async(invalidate_mock, async_invalidate_mock):
    """Test the decorator on a coroutine function: it stays a coroutine function, the batch spans the awaited
    writes, a nested batch leaves the work to the outer one, and remoted is told through the asynchronous client,
    never blocking the event loop."""
    @batches_registry_invalidations
    async def inner(agent_id):
        note_registry_memberships_written([agent_id])

    @batches_registry_invalidations
    async def write(ids):
        for agent_id in ids:
            await asyncio.sleep(0)
            note_registry_memberships_written([agent_id])
        await inner(9)
        return 'done'

    assert inspect.iscoroutinefunction(write)
    assert await write([1, 2]) == 'done'
    async_invalidate_mock.assert_awaited_once_with({1, 2, 9})
    invalidate_mock.assert_not_called()


@patch('wazuh.core.agent.async_invalidate_registry_memberships', new_callable=AsyncMock)
async def test_batches_registry_invalidations_async_tells_remoted_when_the_call_raises(async_invalidate_mock):
    """Test that writes made before an error are still told."""
    @batches_registry_invalidations
    async def write():
        note_registry_memberships_written([3])
        raise ValueError('a later agent failed')

    with pytest.raises(ValueError):
        await write()

    async_invalidate_mock.assert_awaited_once_with({3})


def _async_remoted_client_mock(post_side_effect=None):
    client = MagicMock()
    client.post_agent_groups = AsyncMock(side_effect=post_side_effect)
    client.close = AsyncMock()
    return client


@patch('wazuh.core.agent.REGISTRY_INVALIDATION_CHUNK', 2)
@patch('wazuh.core.agent.AsyncRemotedHTTPClient')
async def test_async_invalidate_registry_memberships_posts_each_agent_once(client_mock):
    """Test that the asynchronous publication sends each agent once, as integers, in chunks."""
    client_mock.return_value = _async_remoted_client_mock()

    await async_invalidate_registry_memberships(['003', 1, '001', 2, 5])

    client_mock.assert_called_once_with(timeout=REMOTED_PUBLISH_TIMEOUT)
    assert client_mock.return_value.post_agent_groups.await_args_list == [
        call({'invalidate': [1, 2]}), call({'invalidate': [3, 5]})]
    client_mock.return_value.close.assert_awaited_once()


@patch('wazuh.core.agent.AsyncRemotedHTTPClient')
async def test_async_invalidate_registry_memberships_with_nothing_to_tell(client_mock):
    """Test that no agents means no connection to remoted."""
    await async_invalidate_registry_memberships(set())

    client_mock.assert_not_called()


@pytest.mark.parametrize('error', [WazuhInternalError(2031), RemotedAdminHTTPError(503), RuntimeError('unexpected')])
@patch('wazuh.core.agent.logger')
@patch('wazuh.core.agent.REGISTRY_INVALIDATION_CHUNK', 2)
@patch('wazuh.core.agent.AsyncRemotedHTTPClient')
async def test_async_invalidate_registry_memberships_is_best_effort(client_mock, logger_mock, error):
    """Test that a failed asynchronous publication is logged with the agents it left untold, stops the rest, and
    never raises."""
    client_mock.return_value = _async_remoted_client_mock([{'invalidated': 2, 'skipped': 0}, error])

    await async_invalidate_registry_memberships([1, 2, 3, 4, 5])

    assert client_mock.return_value.post_agent_groups.await_count == 2
    logger_mock.warning.assert_called_once()
    assert 'group memberships of 3 agent(s) changed' in logger_mock.warning.call_args[0][0]
    client_mock.return_value.close.assert_awaited_once()


@pytest.mark.parametrize('system_resources, permitted_resources, filters, expected_result', [
    ({'001', '002', '003', '004'}, ['001', '002', '005', '006'], None,
     {'filters': {'rbac_ids': ['004', '003']}, 'rbac_negate': True}),
    ({'001'}, ['002', '005', '006'], None,
     {'filters': {'rbac_ids': ['001']}, 'rbac_negate': True}),
    ({'group1', 'group3', 'group4'}, ['group1', 'group2', 'group5', 'group6'], None,
     {'filters': {'rbac_ids': ['group3', 'group4']}, 'rbac_negate': True}),
    ({'group1', 'group2', 'group3', 'group4', 'group5', 'group6'}, ['group1'], {'testing': 'first'},
     {'filters': {'rbac_ids': {'group1'}, 'testing': 'first'}, 'rbac_negate': False})
])
def test_get_rbac_filters(system_resources, permitted_resources, filters, expected_result):
    """Check that the function get_rbac_filters calculates correctly the list of allowed or denied

    Parameters
    ----------
    system_resources : str
        Id of the agent to be searched.
    permitted_resources : int
        Error code that is expected.
    """
    result = get_rbac_filters(system_resources=system_resources,
                              permitted_resources=permitted_resources, filters=filters)
    result['filters']['rbac_ids'] = set(result['filters']['rbac_ids'])
    expected_result['filters']['rbac_ids'] = set(expected_result['filters']['rbac_ids'])
    assert result == expected_result


@pytest.mark.parametrize('eligible_agents, expected_calls, task_manager_error', [
    ([1, 2, 3, 4],
     [
         call(command='test', agents_chunk=[1, 2, 3, 4], wpk_repo=None, version=None, force=None, use_http=None,
              package_type=None, file_path=None, installer=None, request_time=123456789)
     ],
     False),
    ([i for i in range(16)],
     [
         call(command='test', agents_chunk=[i for i in range(10)], wpk_repo=None, version=None, force=None,
              use_http=None, package_type=None, file_path=None, installer=None, request_time=123456789),
         call(command='test', agents_chunk=[i for i in range(10, 16)], wpk_repo=None, version=None, force=None,
              use_http=None, package_type=None, file_path=None, installer=None, request_time=123456789)
     ],
     False),
    ([i for i in range(13)],
     [
         call(command='test', agents_chunk=[i for i in range(5)], wpk_repo=None, version=None, force=None,
              use_http=None, package_type=None, file_path=None, installer=None, request_time=123456789),
         call(command='test', agents_chunk=[i for i in range(5, 10)], wpk_repo=None, version=None, force=None,
              use_http=None, package_type=None, file_path=None, installer=None, request_time=123456789),
         call(command='test', agents_chunk=[i for i in range(10, 13)], wpk_repo=None, version=None, force=None,
              use_http=None, package_type=None, file_path=None, installer=None, request_time=123456789)
     ],
     True)
])
@patch('wazuh.core.agent.core_upgrade_agents')
def test_create_upgrade_tasks(mock_upgrade, eligible_agents, expected_calls, task_manager_error):
    """Test that the create_upgrade_tasks function and its recursive behaviour work properly.

    Parameters
    ----------
    eligible_agents : list
        List of eligible agents used in the create_upgrade_tasks function.
    expected_calls : list
        List of calls expected for the core_upgrade_agents function.
    task_manager_error : bool
        Boolean variable that indicates whether the mocked function returns a task communication error or not.
    """
    mock_upgrade.side_effect = [{'data': [{'error': 0 if not task_manager_error else 4}]},
                                {'data': [{'error': 0}]}, {'data': [{'error': 0}]}, {'data': [{'error': 0}]}]
    create_upgrade_tasks(eligible_agents=eligible_agents, chunk_size=10, command='test', request_time=123456789)
    mock_upgrade.assert_has_calls(expected_calls, any_order=False)


@pytest.mark.parametrize('given, expected', [
    ('custom.wpk', os.path.join(common.WAZUH_PATH, 'var', 'upgrade', 'custom.wpk')),
    ('var/upgrade/custom.wpk', 'var/upgrade/custom.wpk'),
    ('/var/wazuh-manager/var/upgrade/custom.wpk', '/var/wazuh-manager/var/upgrade/custom.wpk'),
    ('/tmp/custom.wpk', '/tmp/custom.wpk'),
])
def test_upgrade_parameters_resolves_a_bare_wpk_name(given, expected):
    """A file_path with no directory part names a file in var/upgrade/; any other spelling is sent as given."""
    from wazuh.core.agent import _upgrade_parameters

    assert _upgrade_parameters([1], file_path=given)['file_path'] == expected
    assert 'file_path' not in _upgrade_parameters([1])
