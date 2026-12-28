# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import asyncio
import os
import sys
import time as time_module
import zlib
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from time import time
from unittest.mock import ANY, MagicMock, call, mock_open, patch

import pytest
from jsonschema import validators
from wazuh.core import common

with patch('wazuh.common.wazuh_uid'):
    with patch('wazuh.common.wazuh_gid'):
        sys.modules['wazuh.rbac.orm'] = MagicMock()
        import wazuh.rbac.decorators

        del sys.modules['wazuh.rbac.orm']

        from wazuh.tests.util import RBAC_bypasser

        wazuh.rbac.decorators.expose_resources = RBAC_bypasser
        import wazuh.core.cluster.cluster as cluster
        from wazuh.core.cluster.utils import get_cluster_items
        from wazuh import WazuhException
        from wazuh.core.exception import WazuhError, WazuhInternalError

agent_groups = b"default,windows-servers"

# The synchronization keeps every node's own configuration out of the cluster, and the guard that
# does it matches on a file name. Both the name and the list come from production sources so these
# tests break if either side stops covering the real file (see
# test_cluster_json_excludes_the_manager_configuration below).
MANAGER_CONF_FILENAME = os.path.basename(common.MANAGER_CONF)
EXCLUDED_FILES = get_cluster_items()['files']['excluded_files']

# Valid configurations
default_cluster_configuration = {
    'cluster': {
        'disabled': 'yes',
        'node_type': 'master',
        'name': 'wazuh',
        'node_name': 'node01',
        'key': '',
        'port': 1516,
        'bind_addr': '0.0.0.0',
        'nodes': ['NODE_IP'],
        'hidden': 'no'
    }
}

custom_cluster_configuration = {
    'cluster': {
        'disabled': 'no',
        'node_type': 'master',
        'name': 'wazuh',
        'node_name': 'node01',
        'key': 'a' * 32,
        'port': 1516,
        'bind_addr': '0.0.0.0',
        'nodes': ['172.10.0.100'],
        'hidden': False
    }
}

custom_incomplete_configuration = {
    'cluster': {
        'key': 'a' * 32,
        'node_name': 'master'
    }
}


@pytest.mark.parametrize('read_config, message', [
    ({'cluster': {'key': ''}}, "Unspecified key"),
    ({'cluster': {'key': 'a' * 15}}, "Key must be"),
    ({'cluster': {'node_type': 'random', 'key': 'a' * 32}}, "Invalid node type"),
    ({'cluster': {'port': 'string', 'node_type': 'master'}}, "Port has to"),
    ({'cluster': {'port': 90}}, "Port must be"),
    ({'cluster': {'port': 70000}}, "Port must be"),
    ({'cluster': {'port': 1516, 'nodes': ['127.0.1.1'], 'key': 'a' * 32, 'node_type': 'master'}}, "Invalid elements"),
    ({'cluster': {'nodes': ['localhost'], 'key': 'a' * 32, 'node_type': 'master'}}, "Invalid elements"),
    ({'cluster': {'nodes': ['0.0.0.0'], 'key': 'a' * 32, 'node_type': 'master'}}, "Invalid elements"),
    ({'cluster': {'nodes': ['127.0.1.1'], 'key': 'a' * 32, 'node_type': 'master'}}, "Invalid elements"),
    ({'cluster': {'nodes': ['127.0.1.1', '127.0.1.2'], 'key': 'a' * 32, 'node_type': 'master'}}, "Invalid elements"),
])
def test_check_cluster_config_ko(read_config, message):
    """Check wrong configurations to check the proper exceptions are raised."""
    # get_manager_conf() returns the effective section: every option the case omits carries its schema default
    effective_defaults = {'name': 'wazuh', 'node_name': 'node01', 'node_type': 'master', 'key': 'a' * 32, 'port': 1516,
                          'bind_addr': '127.0.0.1', 'nodes': ['127.0.0.1'], 'hidden': False}
    read_config = {'cluster': {**effective_defaults, **read_config['cluster']}}
    wazuh.core.cluster.utils.read_config.cache_clear()  # never reuse a section cached by another test
    with patch('wazuh.core.cluster.utils.get_manager_conf', return_value=read_config) as m:
        with pytest.raises(WazuhException, match=rf'.* 3004 .* {message}'):
            configuration = wazuh.core.cluster.utils.read_config()
            for key in m.return_value["cluster"]:
                if key in configuration:
                    configuration[key] = m.return_value["cluster"][key]

            cluster.check_cluster_config(configuration)


def test_get_node():
    """Check the correct output of the get_node function."""
    test_dict = {"node_name": "master", "name": "master",
                 "node_type": "master"}

    with patch('wazuh.core.cluster.cluster.read_config', return_value=test_dict):
        get_node = cluster.get_node()
        assert isinstance(get_node, dict)
        assert get_node["node"] == test_dict["node_name"]
        assert get_node["cluster"] == test_dict["name"]
        assert get_node["type"] == test_dict["node_type"]


def test_get_known_node():
    """The node information survives a configuration that can no longer be read; it is an error only when it never
    was read."""
    test_dict = {"node_name": "worker1", "name": "wazuh", "node_type": "worker"}
    expected = {"node": "worker1", "cluster": "wazuh", "type": "worker"}

    with patch('wazuh.core.cluster.cluster.read_config', return_value=test_dict):
        assert cluster.get_known_node() == expected

    with patch('wazuh.core.cluster.cluster.read_config', side_effect=WazuhError(3006)):
        assert cluster.get_known_node() == expected
        with patch('wazuh.core.cluster.cluster._known_node', None):
            with pytest.raises(WazuhError, match='.* 3006 .*'):
                cluster.get_known_node()


@pytest.mark.parametrize('filename, expected', [
    ('ossec.conf', True),
    ('x.swp', True),
    ('x.tmp', True),
    ('x.txt~', True),
    ('rules.xml', False),
    ('swp', False),
])
def test_is_excluded(filename, expected):
    """Check that a file is excluded by its name or by its extension."""
    assert cluster.is_excluded(filename, ['ar.conf', 'ossec.conf'], ['~', '.tmp', '.lock', '.swp']) is expected


@patch('os.path.getmtime', return_value=45)
@patch('wazuh.core.cluster.cluster.blake2b', return_value="hash")
@patch("wazuh.core.cluster.cluster.path.join", return_value="/mock/foo/bar")
@patch('wazuh.core.cluster.cluster.walk', return_value=[('/foo/bar', (), ('spam', 'eggs', '.merged'))])
@patch('wazuh.core.cluster.cluster.wire_path', return_value='foo/bar')
@patch('wazuh.core.cluster.cluster.local_path', return_value='/mock/foo/bar')
def test_walk_dir(local_path_mock, wire_path_mock, walk_mock, path_join_mock, blake2b_mock, getmtime_mock):
    """Check the different outputs of the walk_files function."""

    all_mocks = [local_path_mock, wire_path_mock, walk_mock, path_join_mock, blake2b_mock, getmtime_mock]

    def reset_mocks(mocks):
        """Auxiliary function to reset the necessary mocks."""
        for mock in mocks:
            mock.reset_mock()

    # Check the first if and nested else
    assert cluster.walk_dir(dirname="/foo/bar", recursive=False, files=['all'], excluded_files=['ar.conf'],
                            excluded_extensions=[".xml", ".txt"], get_cluster_item_key="") == ({},
                                                                                               {'debug': defaultdict(
                                                                                                   list),
                                                                                                'error': defaultdict(
                                                                                                    list)})
    walk_mock.assert_called_once_with(local_path_mock.return_value, topdown=True)
    local_path_mock.assert_called_once_with('/foo/bar')
    path_join_mock.assert_not_called()
    blake2b_mock.assert_not_called()
    getmtime_mock.assert_not_called()

    reset_mocks(all_mocks)

    # Check nested if
    assert cluster.walk_dir(dirname="/foo/bar", recursive=True, files=['all'], excluded_files=['ar.conf', 'spam'],
                            excluded_extensions=[".xml", ".txt"], get_cluster_item_key="",
                            previous_status={path_join_mock.return_value: {'mod_time': 45}}) == (
               {path_join_mock.return_value: {'mod_time': 45}},
               {'debug': defaultdict(list), 'error': defaultdict(list)})

    walk_mock.assert_called_once_with(path_join_mock.return_value, topdown=True)
    local_path_mock.assert_called_once_with('/foo/bar')
    wire_path_mock.assert_called_with('/foo/bar')
    path_join_mock.assert_has_calls([call('foo/bar', 'eggs'), call('/foo/bar', 'eggs'),
                                     call('foo/bar', '.merged'),
                                     call('/foo/bar', '.merged')], any_order=True)
    blake2b_mock.assert_not_called()
    getmtime_mock.assert_has_calls([call(path_join_mock.return_value), call(path_join_mock.return_value)])

    reset_mocks(all_mocks)

    assert cluster.walk_dir(dirname="/foo/bar", recursive=True, files=['all'], excluded_files=['ar.conf', 'spam'],
                            excluded_extensions=[".xml", ".txt"], get_cluster_item_key="",
                            previous_status={path_join_mock.return_value: {'mod_time': 35}}) == (
               {'/mock/foo/bar': {'mod_time': 45, 'cluster_item_key': '', 'merged': True, 'merge_type': 'TYPE',
                                  'merge_name': '/mock/foo/bar', 'hash': 'hash'}},
               {'debug': defaultdict(list), 'error': defaultdict(list)})

    walk_mock.assert_called_once_with(path_join_mock.return_value, topdown=True)
    local_path_mock.assert_called_once_with('/foo/bar')
    wire_path_mock.assert_called_with('/foo/bar')
    path_join_mock.assert_has_calls([call('foo/bar', 'eggs'), call('/foo/bar', 'eggs'),
                                     call('foo/bar', '.merged'),
                                     call('/foo/bar', '.merged')], any_order=True)
    blake2b_mock.assert_has_calls([call(path_join_mock.return_value), call(path_join_mock.return_value)])
    getmtime_mock.assert_has_calls([call(path_join_mock.return_value), call(path_join_mock.return_value)])

    reset_mocks(all_mocks)

    # Check the key error
    assert cluster.walk_dir(dirname="/foo/bar", recursive=True, files=['all'], excluded_files=['ar.conf', 'spam'],
                            excluded_extensions=[".xml", ".txt"], get_cluster_item_key="",
                            previous_status={path_join_mock.return_value: {'mod_mock_time': 35}}) == (
               {'/mock/foo/bar': {'mod_time': 45, 'cluster_item_key': '', 'merged': True, 'merge_type': 'TYPE',
                                  'merge_name': '/mock/foo/bar', 'hash': 'hash'}},
               {'debug': defaultdict(list), 'error': defaultdict(list)})

    walk_mock.assert_called_once_with(path_join_mock.return_value, topdown=True)
    local_path_mock.assert_called_once_with('/foo/bar')
    wire_path_mock.assert_called_with('/foo/bar')
    path_join_mock.assert_has_calls([call('foo/bar', 'eggs'), call('/foo/bar', 'eggs'),
                                     call('foo/bar', '.merged'),
                                     call('/foo/bar', '.merged')], any_order=True)
    blake2b_mock.assert_has_calls([call(path_join_mock.return_value), call(path_join_mock.return_value)])
    getmtime_mock.assert_has_calls([call(path_join_mock.return_value), call(path_join_mock.return_value)])


@patch('wazuh.core.cluster.cluster.wire_path', return_value='foo/bar')
@patch('wazuh.core.cluster.cluster.local_path', return_value='/foo/bar')
@patch('wazuh.core.cluster.cluster.walk', return_value=[('/foo/bar', (), ['spam'])])
@patch('os.path.join', return_value='/foo/bar')
def test_walk_dir_ko(mock_path_join, mock_walk, mock_local_path, mock_wire_path):
    """Check all errors that can be raised by the function walk_dir."""

    with patch('os.path.getmtime', side_effect=FileNotFoundError):
        _, logs = cluster.walk_dir("/foo/bar", True, ["all"], ["ar.conf"], [".xml", ".txt"], "",
                         {'/foo/bar/': {'mod_time': True}})
        assert logs['debug']['/foo/bar'] == ["File spam was deleted in previous iteration: "]

    with patch('os.path.getmtime', side_effect=PermissionError):
        _, logs = cluster.walk_dir("/foo/bar", True, ["all"], ["ar.conf"], [".xml", ".txt"], "",
                         {'/foo/bar/': {'mod_time': True}})
        assert logs['error']['/foo/bar'] == ["Can't read metadata from file spam: "]

    with patch('wazuh.core.cluster.cluster.walk', side_effect=OSError):
        with pytest.raises(WazuhInternalError, match=r'.* 3015 .*'):
            cluster.walk_dir("/foo/bar", True, ["all"], ["ar.conf"], [".xml", ".txt"], "",
                             {'/foo/bar/': {'mod_time': True}})

    with patch('os.path.getmtime', return_value=35):
        cluster.walk_dir("/foo/bar", True, ["all"], ["ar.conf"], [".xml", ".txt"], "",
                         {'/foo/bar/': {'mod_time': False}})


def test_cluster_json_excludes_the_manager_configuration():
    """Check that cluster.json keeps the node's own configuration out of the synchronization.

    The guards in `walk_dir`, `Master.process_files_from_worker` and
    `WorkerHandler.update_master_files_in_worker` all match a file name against this list, so the
    entry is the contract those tests exercise: without it a node would ship its own configuration
    to the rest of the cluster.
    """
    assert MANAGER_CONF_FILENAME in EXCLUDED_FILES


@patch('wazuh.core.cluster.cluster.blake2b', return_value='hash')
@patch('os.path.getmtime', return_value=45)
@patch('wazuh.core.cluster.cluster.walk')
def test_walk_dir_skips_the_manager_configuration(walk_mock, getmtime_mock, blake2b_mock):
    """Check that walk_dir does not collect the file cluster.json excludes."""
    walk_mock.return_value = [(common.CONF_PATH, (), [MANAGER_CONF_FILENAME, 'client.keys'])]

    walk_files, _ = cluster.walk_dir(dirname='etc', recursive=False, files=['all'],
                                     excluded_files=EXCLUDED_FILES, excluded_extensions=[],
                                     get_cluster_item_key='etc/')

    collected = {os.path.basename(file_path) for file_path in walk_files}
    assert MANAGER_CONF_FILENAME not in collected
    assert 'client.keys' in collected
    assert set(walk_files) == {'etc/client.keys'}


@patch('wazuh.core.cluster.cluster.blake2b', return_value='hash')
@patch('os.path.getmtime', return_value=45)
@patch('wazuh.core.cluster.cluster.walk')
@patch('wazuh.core.common.WAZUH_PATH', new='/var/wazuh-manager')
@patch('wazuh.core.common.CONF_PATH', new='/etc/wazuh-manager')
def test_walk_dir_reads_the_configuration_directory_under_its_wire_keys(walk_mock, getmtime_mock, blake2b_mock):
    """Check that walk_dir walks CONF_PATH for the 'etc' items and keys the files with their wire paths."""
    walk_mock.side_effect = lambda top, topdown: iter([
        ('/etc/wazuh-manager/shared', ('default',), ['ar.conf']),
        ('/etc/wazuh-manager/shared/default', (), ['agent.conf']),
    ])

    walk_files, _ = cluster.walk_dir(dirname='etc/shared/', recursive=True, files=['all'], excluded_files=[],
                                     excluded_extensions=[], get_cluster_item_key='etc/shared/')

    walk_mock.assert_called_once_with('/etc/wazuh-manager/shared', topdown=True)
    assert set(walk_files) == {'etc/shared/ar.conf', 'etc/shared/default/agent.conf'}
    assert all(meta['cluster_item_key'] == 'etc/shared/' for meta in walk_files.values())

    walk_mock.reset_mock()
    walk_mock.side_effect = lambda top, topdown: iter([('/var/wazuh-manager/var/multigroups', (), ['merged.mg'])])
    walk_files, _ = cluster.walk_dir(dirname='var/multigroups/', recursive=True, files=['merged.mg'],
                                     excluded_files=[], excluded_extensions=[],
                                     get_cluster_item_key='var/multigroups/')
    walk_mock.assert_called_once_with('/var/wazuh-manager/var/multigroups', topdown=True)
    assert set(walk_files) == {'var/multigroups/merged.mg'}


@patch('wazuh.core.cluster.cluster.get_cluster_items', return_value={
    "files": {
        "etc/": {
            "permissions": 416,
            "source": "master",
            "files": [
                "client.keys"
            ],
            "recursive": False,
            "restart": False,
            "remove_subdirs_if_empty": False,
            "extra_valid": False,
            "description": "client keys file database"
        },
        "excluded_files": EXCLUDED_FILES,
        "excluded_extensions": [
            "~",
            ".tmp",
            ".lock",
            ".swp"
        ]
    }
})
def test_get_files_status(mock_get_cluster_items):
    """Check the different outputs of the get_files_status function."""

    test_dict = {"path": "metadata"}

    with patch('wazuh.core.cluster.cluster.walk_dir', return_value=(test_dict, {})):
        assert isinstance(cluster.get_files_status(), tuple) and \
               all(isinstance(d, dict) for d in cluster.get_files_status())

        assert cluster.get_files_status()[0]["path"] == (test_dict["path"])

    with patch('wazuh.core.cluster.cluster.walk_dir', side_effect=Exception):
        _, logs = cluster.get_files_status()
        assert logs['warning']['etc/'] == ["Error getting file status: ."]


@pytest.mark.parametrize('failed_item, exists, expected_result', [
    ('/test_file0', False, {'missing': {'/test_file3': 'ok'}, 'shared': {'/test_file1': 'test'},
                            'extra': {'/test_file2': 'test'}}),
    ('/test_file1', False, {'missing': {'/test_file0': 'test', '/test_file3': 'ok'}, 'shared': {},
                             'extra': {'/test_file1': 'test', '/test_file2': 'test'}}),
    ('/test_file2', False, {'missing': {'/test_file0': 'test', '/test_file3': 'ok'}, 'shared': {'/test_file1': 'test'},
                             'extra': {'/test_file2': 'test'}}),
    ('/test_file0', True, {'missing': {'/test_file3': 'ok'}, 'shared': {'/test_file1': 'test'},
                           'extra': {'/test_file2': 'test'}}),
    ('/test_file1', True, {'missing': {'/test_file0': 'test', '/test_file3': 'ok'}, 'shared': {},
                            'extra': {'/test_file2': 'test'}}),
    ('/test_file2', True, {'missing': {'/test_file0': 'test', '/test_file3': 'ok'}, 'shared': {'/test_file1': 'test'},
                            'extra': {'/test_file2': 'test'}}),
])
def test_update_cluster_control(failed_item, exists, expected_result):
    """Check if cluster_control json is updated as expected."""
    ko_files = {
        'missing': {'/test_file0': 'test',
                    '/test_file3': 'ok'},
        'shared': {'/test_file1': 'test'},
        'extra': {'/test_file2': 'test'}
    }
    cluster.update_cluster_control(failed_item, ko_files, exists=exists)
    assert ko_files == expected_result


@patch('zlib.compress', return_value=b'compressed_test_content')
@patch('wazuh.core.cluster.cluster.get_cluster_items')
@patch('wazuh.core.cluster.cluster.mkdir_with_mode')
@patch('wazuh.core.cluster.cluster.path.dirname', return_value='/some/path')
@patch('wazuh.core.cluster.cluster.path.exists', return_value=False)
def test_compress_files_ok(mock_path_exists, mock_path_dirname, mock_mkdir_with_mode, mock_get_cluster_items,
                           mock_zlib):
    """Check if the compressing function is working properly."""
    mock_get_cluster_items.return_value = {'intervals': {'communication': {'max_zip_size': 10000, 'compress_level': 0}}}

    with patch('builtins.open', mock_open(read_data='test_content')) as open_mock:
        assert isinstance(cluster.compress_files('some_name', ['some/path', 'another/path'], {'ko_file': 'file'}),
                          tuple)
        assert open_mock.call_args_list == [call(ANY, 'ab'), call(os.path.join(common.WAZUH_PATH, 'some/path'), 'rb'),
                                            call(os.path.join(common.WAZUH_PATH, 'another/path'), 'rb')]
        assert open_mock.return_value.write.call_args_list == [
            call(f'some/path{cluster.PATH_SEP}compressed_test_content{cluster.FILE_SEP}'.encode()),
            call(f'another/path{cluster.PATH_SEP}compressed_test_content{cluster.FILE_SEP}'.encode()),
            call(f'files_metadata.json{cluster.PATH_SEP}compressed_test_content'.encode())
        ]


@patch('zlib.compress', return_value=b'compressed_test_content')
@patch('wazuh.core.cluster.cluster.get_cluster_items')
@patch('wazuh.core.cluster.cluster.mkdir_with_mode')
@patch('wazuh.core.cluster.cluster.path.exists', return_value=True)
@patch('wazuh.core.common.WAZUH_PATH', new='/var/wazuh-manager')
@patch('wazuh.core.common.CONF_PATH', new='/etc/wazuh-manager')
def test_compress_files_reads_configuration_files_from_conf_path(mock_path_exists, mock_mkdir_with_mode,
                                                                  mock_get_cluster_items, mock_zlib):
    """Check that a wire path under 'etc' is read from CONF_PATH while the zip keeps the wire path."""
    mock_get_cluster_items.return_value = {'intervals': {'communication': {'max_zip_size': 10000, 'compress_level': 0}}}

    with patch('builtins.open', mock_open(read_data='test_content')) as open_mock:
        cluster.compress_files('some_name', ['etc/client.keys', 'var/multigroups/a/merged.mg'], {})
        assert open_mock.call_args_list[1:3] == [call('/etc/wazuh-manager/client.keys', 'rb'),
                                                 call('/var/wazuh-manager/var/multigroups/a/merged.mg', 'rb')]
        assert open_mock.return_value.write.call_args_list[:2] == [
            call(f'etc/client.keys{cluster.PATH_SEP}compressed_test_content{cluster.FILE_SEP}'.encode()),
            call(f'var/multigroups/a/merged.mg{cluster.PATH_SEP}compressed_test_content{cluster.FILE_SEP}'.encode()),
        ]


@patch('wazuh.core.cluster.cluster.get_cluster_items')
@patch('wazuh.core.cluster.cluster.mkdir_with_mode')
@patch('wazuh.core.cluster.cluster.path.dirname', return_value='/some/path')
@patch('wazuh.core.cluster.cluster.path.exists', return_value=False)
def test_compress_files_ko(mock_path_exists, mock_path_dirname, mock_mkdir_with_mode, mock_get_cluster_items):
    """Check if the compressing function is raising every exception."""
    with patch('builtins.open', mock_open(read_data='test_content')):
        mock_get_cluster_items.return_value = {'intervals': {'communication': {'max_zip_size': 5,'compress_level': 0}}}
        _, logs = cluster.compress_files('some_name', ['some/path'], {'missing': {}, 'shared': {}})
        assert logs['warning']['some/path'] == [f'File too large to be synced: '
                                                f'{os.path.join(common.WAZUH_PATH, "some/path")}']

        mock_get_cluster_items.return_value = {'intervals': {'communication': {'max_zip_size': 40, 'compress_level': 0}}
                                               }
        with patch('zlib.compress', side_effect=zlib.error):
            with pytest.raises(WazuhError, match=r'.* 3001 .*'):
                cluster.compress_files('some_name', ['some/path'], {'ko_file': 'file'})

        with patch('zlib.compress', return_value=b'compressed_test_content'):
            _, logs = cluster.compress_files('some_name', ['some/path', 'another/path'], {'ko_file': 'file'})
            assert logs['warning']['some/path'] == ['Maximum zip size exceeded. '
                                                    'Not all files will be compressed during this sync.']

        with patch('zlib.compress', return_value='compressed_test_content'):
            with pytest.raises(WazuhError, match=r'.* 3001 .*'):
                cluster.compress_files('some_name', ['some/path', 'another/path'], {'ko_file': 'file'})

        with patch("json.dumps", side_effect=Exception):
            with patch('zlib.compress', return_value=b'test_content'):
                with pytest.raises(WazuhError, match=r'.* 3001 .*'):
                    cluster.compress_files('some_name', ['some/path'], {'ko_file': 'file'})


@pytest.mark.asyncio
@patch('wazuh.core.cluster.cluster.decompress_files', return_value="OK")
async def test_async_decompress_files(decompress_files_mock):
    """Check if the async wrapper is correctly working."""
    zip_path = '/foo/bar/'
    output = await cluster.async_decompress_files(zip_path=zip_path)
    assert output == decompress_files_mock.return_value
    decompress_files_mock.assert_called_once_with(zip_path, 'files_metadata.json')


@pytest.mark.asyncio
async def test_async_decompress_files_does_not_block_the_loop():
    """While an archive is decompressed, the other tasks of the loop keep running."""
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.01)
            ticks += 1

    def slow_decompress(zip_path, ko_files_name):
        time_module.sleep(0.5)
        return 'OK'

    with patch('wazuh.core.cluster.cluster.decompress_files', side_effect=slow_decompress):
        task = asyncio.create_task(ticker())
        assert await cluster.async_decompress_files(zip_path='/foo/bar/') == 'OK'
        task.cancel()
    assert ticks >= 10


@pytest.mark.asyncio
@patch('wazuh.core.cluster.cluster.get_cluster_items',
       return_value={'intervals': {'communication': {'max_zip_size': 1073741824}}})
@patch('wazuh.core.cluster.cluster.decompress_to_file', side_effect=[100, 200])
@patch('os.makedirs')
@patch('os.path.exists', side_effect=[False, True, True])
@patch('wazuh.core.cluster.cluster.remove')
@patch('wazuh.core.cluster.cluster.mkdir_with_mode')
@patch('json.loads', return_value="some string with files")
async def test_decompress_files_ok(json_loads_mock, mkdir_with_mode_mock, remove_mock, os_path_exists_mock,
                                   mock_makedirs, decompress_to_file_mock, get_cluster_items_mock):
    """Check if the decompressing function is working properly."""
    zip_path = '/foo/bar/'
    compress_data = f'path{cluster.PATH_SEP}content{cluster.FILE_SEP}path2{cluster.PATH_SEP}content2'.encode()

    with patch('builtins.open', new_callable=mock_open, read_data=compress_data) as open_mock:
        handlers = [open_mock.return_value]*4
        open_mock.side_effect = handlers

        ko_files, zip_dir = cluster.decompress_files(compress_path=zip_path)
        assert ko_files == "some string with files"
        assert zip_dir == zip_path + 'dir'
        # The second member's budget must be reduced by the first member's decompressed size,
        # exercising the rolling 'max_zip_size - total_decompressed' aggregate budget.
        decompress_to_file_mock.assert_has_calls([call(b'content', '/foo/bar/dir/path', 1073741824),
                                                  call(b'content2', '/foo/bar/dir/path2', 1073741824 - 100)])
        mock_makedirs.assert_called_once_with(zip_path + 'dir')
        json_loads_mock.assert_called_once()
        mkdir_with_mode_mock.assert_called_once_with(zip_dir)
        remove_mock.assert_called_once_with(zip_path)
        assert open_mock.call_args_list == [call('/foo/bar/', 'rb'), call('/foo/bar/dir/files_metadata.json')]


def test_decompress_to_file_ok(tmp_path):
    """Check that a compressed member is decompressed and written to disk."""
    content = b'A' * 1024
    dest = str(tmp_path / 'out.bin')

    written = cluster.decompress_to_file(zlib.compress(content), dest, max_size=1024 * 1024)

    assert written == len(content)
    with open(dest, 'rb') as f:
        assert f.read() == content


def test_decompress_to_file_exceeds_limit(tmp_path):
    """Check that a decompression bomb is rejected once the size cap is exceeded."""
    # ~100 MiB of 'A' compresses to a few KiB but must be rejected when the cap is lower.
    co = zlib.compressobj(9)
    parts = [co.compress(b'A' * (1024 * 1024)) for _ in range(100)]
    parts.append(co.flush())
    bomb = b''.join(parts)
    dest = str(tmp_path / 'bomb.bin')

    with pytest.raises(WazuhInternalError, match=r'.* 3053 .*'):
        cluster.decompress_to_file(bomb, dest, max_size=10 * 1024 * 1024)


def test_decompress_to_file_truncated(tmp_path):
    """Check that a truncated/corrupted member is rejected instead of silently accepted."""
    compressed = zlib.compress(b'Z' * 4096)
    dest = str(tmp_path / 'trunc.bin')

    with pytest.raises(zlib.error):
        cluster.decompress_to_file(compressed[:-2], dest, max_size=1024 * 1024)


@patch('wazuh.core.cluster.cluster.get_cluster_items',
       return_value={'intervals': {'communication': {'max_zip_size': 1500}}})
def test_decompress_files_aggregate_limit(get_cluster_items_mock, tmp_path):
    """Two members each under the cap but exceeding it in aggregate must be rejected."""
    path_sep = cluster.PATH_SEP.encode()
    file_sep = cluster.FILE_SEP.encode()
    archive = (b'a.txt' + path_sep + zlib.compress(b'A' * 1000) + file_sep +
               b'b.txt' + path_sep + zlib.compress(b'B' * 1000) + file_sep +
               b'pad' + path_sep + zlib.compress(b''))
    zip_path = str(tmp_path / 'agg.zip')
    with open(zip_path, 'wb') as f:
        f.write(archive)

    with pytest.raises(WazuhInternalError, match=r'.* 3053 .*'):
        cluster.decompress_files(zip_path)

    # On rejection, decompress_files must remove the partial decompressed output.
    assert not os.path.exists(zip_path + 'dir')


@pytest.mark.parametrize('sizes, limit, zip_limit, expected_rounds', [
    # The files fit in the archive compressed, but not decompressed.
    ((1000, 1000), 1500, None, [['a'], ['b']]),
    # They fit decompressed only without counting files_metadata.json.
    ((1000, 1000), 2000, None, [['a'], ['b']]),
    ((1000, 1000), 2100, None, [['a', 'b']]),
    # A lower limit for the archive does not lower the decompressed one.
    ((1000, 1000), 2100, 1000, [['a', 'b']]),
    # A file that never fits along with files_metadata.json does not hold back the others.
    ((1000, 10), 1000, None, [['b']]),
])
@patch('wazuh.core.cluster.cluster.get_cluster_items')
def test_compress_files_decompressed_limit(get_cluster_items_mock, sizes, limit, zip_limit, expected_rounds, tmp_path):
    """Every archive must be accepted by decompress_files, leaving what does not fit for the next one."""
    get_cluster_items_mock.return_value = {'intervals': {'communication': {'max_zip_size': limit, 'compress_level': 1}}}
    os.makedirs(tmp_path / 'etc' / 'shared' / 'g')
    pending = {}
    for name, size in zip('ab', sizes):
        pending[f'etc/shared/g/{name}'] = {}
        (tmp_path / 'etc' / 'shared' / 'g' / name).write_bytes(b'A' * size)

    with patch('wazuh.core.common.WAZUH_PATH', new=str(tmp_path)), \
            patch('wazuh.core.common.CONF_PATH', new=str(tmp_path / 'etc')):
        for expected in expected_rounds:
            zip_path, _ = cluster.compress_files('worker1', list(pending), {'missing': dict(pending), 'shared': {}},
                                                 zip_limit)
            ko_files, zip_dir = cluster.decompress_files(zip_path)
            assert list(ko_files['missing']) == [f'etc/shared/g/{name}' for name in expected]
            assert sorted(os.listdir(os.path.join(zip_dir, 'etc', 'shared', 'g'))) == expected
            for file in ko_files['missing']:
                pending.pop(file)


@patch('wazuh.core.cluster.cluster.get_cluster_items',
       return_value={'intervals': {'communication': {'max_zip_size': 1073741824, 'compress_level': 0}}})
def test_compress_decompress_files_non_utf8_name(get_cluster_items_mock, tmp_path):
    """A file name that is not valid UTF-8 must reach the other node with the same bytes."""
    name = os.fsdecode(b'qa5-\xff.txt')
    wire = f'etc/shared/g/{name}'
    os.makedirs(tmp_path / 'etc' / 'shared' / 'g')
    with open(os.path.join(tmp_path, wire), 'wb') as f:
        f.write(b'z')

    with patch('wazuh.core.common.WAZUH_PATH', new=str(tmp_path)), \
            patch('wazuh.core.common.CONF_PATH', new=str(tmp_path / 'etc')):
        zip_path, logs = cluster.compress_files('worker1', [wire], {'missing': {wire: {}}, 'shared': {}})
        assert not logs['debug']
        ko_files, zip_dir = cluster.decompress_files(zip_path)

    assert ko_files == {'missing': {wire: {}}, 'shared': {}}
    assert os.listdir(os.fsencode(os.path.join(zip_dir, 'etc', 'shared', 'g'))) == [b'qa5-\xff.txt']
    with open(os.path.join(zip_dir, wire), 'rb') as f:
        assert f.read() == b'z'


@pytest.mark.asyncio
@patch('wazuh.core.cluster.cluster.get_cluster_items',
       return_value={'intervals': {'communication': {'max_zip_size': 1073741824}}})
@patch('shutil.rmtree')
@patch('wazuh.core.cluster.cluster.decompress_to_file', side_effect=Exception)
@patch('wazuh.core.cluster.cluster.mkdir_with_mode')
async def test_decompress_files_ko(mkdir_with_mode_mock, decompress_to_file_mock, rmtree_mock, get_cluster_items_mock):
    """Check if the decompressing function is raising the necessary exceptions."""

    # Raising the expected Exception
    zip_dir = '/foo/bar/'

    with pytest.raises(Exception):
        with patch('os.path.exists', return_value=True) as os_path_exists_mock:
            assert cluster.decompress_files(zip_dir) == "some string with files", zip_dir + "dir"
            mkdir_with_mode_mock.assert_called_once_with(zip_dir)
            decompress_to_file_mock.assert_called_once()
            os_path_exists_mock.assert_called_once()
            rmtree_mock.assert_called_once()

    with pytest.raises(OSError):
        with patch('builtins.open', mock_open(read_data=f'path{cluster.PATH_SEP}content'.encode())):
            with patch('os.path.exists', return_value=False):
                with patch('os.makedirs', side_effect=PermissionError) as mock_makedirs:
                    with patch('wazuh.core.cluster.cluster.remove'):
                        mock_makedirs.errno = 13  # Errno 13: Permission denied
                        cluster.decompress_files(zip_dir)


@patch('wazuh.core.cluster.cluster.get_cluster_items')
def test_compare_files(mock_get_cluster_items):
    """Check the different outputs of the compare_files function."""
    mock_get_cluster_items.return_value = {'files': {'key': {'extra_valid': True}}}

    seq = {'some/path3/': {'cluster_item_key': 'key', 'hash': 'blake2_hash value'},
           'some/path2/': {'cluster_item_key': "key", 'hash': 'blake2_hash value'}}
    condition = {'some/path2/': {'cluster_item_key': 'key', 'hash': 'blake2_hash def value'},
                 'some/path4/': {'cluster_item_key': "key", 'hash': 'blake2_hash value'}}

    # First condition
    with patch('wazuh.core.cluster.cluster.merge_info', return_values=[1, "random/path/"]):
        files = cluster.compare_files(seq, condition, 'worker1')
        assert len(files["missing"]) == 1
        assert len(files["extra"]) == 0
        assert len(files["shared"]) == 1

    # Second condition
    condition = {'some/path5/': {'cluster_item_key': 'key', 'hash': 'blake2_hash def value'},
                 'some/path4/': {'cluster_item_key': "key", 'hash': 'blake2_hash value'},
                 'PATH': {'cluster_item_key': "key", 'hash': 'blake2_hash value'}}

    files = cluster.compare_files(seq, condition, 'worker1')
    assert len(files["missing"]) == 2
    assert len(files["extra"]) == 0
    assert len(files["shared"]) == 0


@patch('wazuh.core.cluster.cluster.get_cluster_items')
@patch.object(wazuh.core.cluster.cluster.logger, "error")
def test_compare_files_ko(logger_mock, mock_get_cluster_items):
    """Check the different outputs of the compare_files function."""
    mock_get_cluster_items.return_value = {'files': {'key': {'extra_valid': True}}}

    seq = {'some/path3/': {'cluster_item_key': 'key', 'blake_hash': 'blake_hash value'},
           'some/path2/': {'cluster_item_key': "key", 'blake_hash': 'blake_hash value'}}
    condition = {'some/path2/': {'cluster_item_key': 'key', 'blake_hash': 'blake_hash def value'},
                 'some/path4/': {'cluster_item_key': "key", 'blake_hash': 'blake_hash value'},
                 'PATH': {'cluster_item_key': "key", 'blake_hash': 'blake_hash value'}}

    # Test the exception
    with pytest.raises(Exception):
        cluster.compare_files(seq, condition, 'worker1')
        logger_mock.assert_called_once_with(
            "Error getting agent IDs while verifying which extra-valid files are required: ")
        mock_get_cluster_items.assert_called_once_with()
        wazuh_db_query_mock.assert_called_once_with()


# The clean_up tests run against a real installation tree: what is under test is what the operating system does
# with a link planted in queue/, which a mock cannot show.

@pytest.fixture
def cluster_home(tmp_path):
    """Installation tree with queue/cluster/, set as common.WAZUH_PATH."""
    (tmp_path / 'queue' / 'cluster').mkdir(parents=True)
    with patch.object(common, 'WAZUH_PATH', str(tmp_path)):
        yield tmp_path


def test_clean_up_ok(cluster_home):
    """Check that clean_up empties the directory, keeps the bookmark and removes links without following them."""
    node_dir = cluster_home / 'queue' / 'cluster' / 'worker1'
    rm_path = str(node_dir)
    outside = cluster_home / 'outside'
    outside.mkdir()
    (outside / 'kept').write_text('kept')

    with patch.object(wazuh.core.cluster.cluster.logger, "debug") as mock_logger:
        cluster.clean_up("worker1")
        mock_logger.assert_any_call(f"Removing '{rm_path}'.")
        mock_logger.assert_any_call(f"Nothing to remove in '{rm_path}'.")
        mock_logger.assert_called_with(f"Removed '{rm_path}'.")

        node_dir.mkdir()
        bookmark = os.path.basename(common.AR_BOOKMARK_FILEPATH)
        (node_dir / bookmark).write_text('{}')
        (node_dir / 'other_file.txt').write_text('x')
        (node_dir / 'subdir').mkdir()
        (node_dir / 'subdir' / 'inner').write_text('x')
        (node_dir / 'link_to_dir').symlink_to(outside)
        (node_dir / 'link_to_file').symlink_to(outside / 'kept')

        cluster.clean_up("worker1")
        mock_logger.assert_called_with(f"Removed '{rm_path}'.")

    assert sorted(os.listdir(node_dir)) == [bookmark]
    assert (outside / 'kept').read_text() == 'kept'


@pytest.mark.parametrize('linked', ['cluster', 'worker1'])
def test_clean_up_link_not_followed(cluster_home, linked):
    """Check that a link planted in place of queue/cluster or of the node directory is refused, not emptied."""
    decoy = cluster_home / 'decoy'
    (decoy / 'subdir').mkdir(parents=True)
    (decoy / 'victim').write_text('victim')
    (decoy / 'subdir' / 'inner').write_text('inner')

    cluster_dir = cluster_home / 'queue' / 'cluster'
    if linked == 'cluster':
        cluster_dir.rmdir()
        cluster_dir.symlink_to(decoy)
        node_name = ''
    else:
        (cluster_dir / 'worker1').symlink_to(decoy)
        node_name = 'worker1'

    with patch.object(wazuh.core.cluster.cluster.logger, "error") as mock_error_logger:
        cluster.clean_up(node_name)
        mock_error_logger.assert_called_once()
        assert "Error cleaning up" in str(mock_error_logger.call_args)

    assert sorted(os.listdir(decoy)) == ['subdir', 'victim']
    assert (decoy / 'subdir' / 'inner').read_text() == 'inner'


def test_clean_up_ko(cluster_home):
    """Check that an entry that cannot be removed is logged and the others are still removed."""
    node_dir = cluster_home / 'queue' / 'cluster' / 'worker1'
    (node_dir / 'other_dir').mkdir(parents=True)
    (node_dir / 'other_file.txt').write_text('x')
    error_removing = f"Error removing '{node_dir / 'other_dir'}': 'test error'."

    with patch.object(wazuh.core.cluster.cluster.logger, "error") as mock_error_logger:
        with patch.object(wazuh.core.cluster.cluster.logger, "debug") as mock_debug_logger:
            with patch('shutil.rmtree', side_effect=Exception("test error")):
                cluster.clean_up("worker1")
                mock_debug_logger.assert_any_call(f"Removing '{node_dir}'.")
                mock_error_logger.assert_any_call(error_removing)
                mock_debug_logger.assert_called_with(f"Removed '{node_dir}'.")

    assert os.listdir(node_dir) == ['other_dir']


def test_clean_up_node_name_validation():
    """Check that clean_up rejects invalid node names."""
    with patch('wazuh.core.cluster.cluster.safe_join') as safe_join_mock:
        safe_join_mock.side_effect = WazuhInternalError(3003, extra_message="unsafe path")

        with patch.object(wazuh.core.cluster.cluster.logger, "error") as mock_error_logger:
            cluster.clean_up("../../etc")
            mock_error_logger.assert_called_once()
            assert "Error cleaning up" in str(mock_error_logger.call_args)


@patch('wazuh.core.cluster.cluster.listdir', return_value=['005', '006'])
@patch('wazuh.core.cluster.cluster.stat')
def test_merge_info(stat_mock, listdir_mock):
    """Test merge agent info function."""
    stat_mock.return_value.st_mtime = time()
    stat_mock.return_value.st_size = len(agent_groups)

    with patch('builtins.open', mock_open(read_data=agent_groups)) as open_mock:
        files_to_send, output_file = cluster.merge_info('testing', 'worker1', file_type='-shared')
        open_mock.assert_any_call(common.WAZUH_PATH + '/queue/cluster/worker1/testing-shared.merged', 'wb')
        open_mock.assert_any_call(common.WAZUH_PATH + '/queue/testing/005', 'rb')
        open_mock.assert_any_call(common.WAZUH_PATH + '/queue/testing/006', 'rb')

        assert files_to_send == 2
        assert output_file == "queue/cluster/worker1/testing-shared.merged"

        files_to_send, output_file = cluster.merge_info('testing', 'worker1', files=["one", "two"],
                                                        file_type='-shared')

        assert files_to_send == 0


def test_unmerge_info():
    """Tests unmerge agent info function."""
    agent_info = f"23 005 2019-03-29 14:57:29.610934\n{agent_groups}".encode()

    with patch('builtins.open', mock_open(read_data=agent_info)):
        with patch('wazuh.core.cluster.cluster.stat') as stat_mock:
            # Make sure that the function is running correctly
            stat_mock.return_value.st_size = len(agent_info) - 5
            assert list(cluster.unmerge_info("destination", "path/file/", "filename")) == [
                ('queue/destination/005', b"b'default,windows-serve", '2019-03-29 14:57:29.610934')]

            # Make sure that the Exception is being properly called
            stat_mock.return_value.st_size = len(agent_info)
            with patch.object(wazuh.core.cluster.cluster.logger, "warning") as mock_logger:
                list(cluster.unmerge_info("destination", "path/file/", "filename"))
                mock_logger.assert_called_once_with("Malformed file (not enough values to unpack "
                                                    "(expected 3, got 1)). Parsed line: rs'. "
                                                    "Some files won't be synced")


@pytest.mark.parametrize('merge_type, filename, expected_exception', [
    ("../etc", "payload.merged", True),
    ("..\\etc", "payload.merged", True),
    (".hidden", "payload.merged", True),
    ("valid/path", "payload.merged", True),
    ("valid", "../../../etc/wazuh-manager.conf", True),
    ("valid", "..\\..\\..\\etc\\wazuh-manager.conf", True),
    ("valid", ".hidden", True),
    ("valid", "file/with/slash", True),
])
def test_unmerge_info_path_validation(merge_type, filename, expected_exception):
    """Test that unmerge_info validates merge_type and filename parameters."""
    agent_info = b"23 005 2019-03-29 14:57:29.610934\ndefault"

    with patch('builtins.open', mock_open(read_data=agent_info)):
        with patch('wazuh.core.cluster.cluster.stat') as stat_mock:
            stat_mock.return_value.st_size = len(agent_info)

            if expected_exception:
                with pytest.raises(WazuhException, match='3052'):
                    list(cluster.unmerge_info(merge_type, "path/file/", filename))


@pytest.mark.parametrize('header_name, should_skip', [
    ("../../../etc/wazuh-manager.conf", False),
    ("..\\..\\..\\etc\\wazuh-manager.conf", True),
    (".hidden", True),
    ("valid_file.txt", False),
])
def test_unmerge_info_header_name_sanitization(header_name, should_skip):
    """Test that unmerge_info sanitizes file names from merged headers."""
    agent_info = f"12 {header_name} 2019-03-29 14:57:29.610934\ntest_content".encode()

    with patch('builtins.open', mock_open(read_data=agent_info)):
        with patch('wazuh.core.cluster.cluster.stat') as stat_mock:
            stat_mock.return_value.st_size = len(agent_info)

            with patch.object(wazuh.core.cluster.cluster.logger, "warning") as mock_logger:
                result = list(cluster.unmerge_info("valid", "path/file/", "filename"))

                if should_skip:
                    assert len(result) == 0
                    mock_logger.assert_called()
                else:
                    assert len(result) == 1
                    expected_basename = os.path.basename(header_name)
                    assert result[0][0] == f"queue/valid/{expected_basename}"


@pytest.mark.asyncio
async def test_run_in_pool(event_loop):
    """Test if the function is running in a process pool if it exists."""

    def mock_callable(*args, **kwargs):
        """Mock function."""
        return "Mock callable"

    with patch('wazuh.core.cluster.cluster.wait_for', return_value="OK") as wait_for_mock:
        assert await cluster.run_in_pool(event_loop, ProcessPoolExecutor(max_workers=1), mock_callable, None) == wait_for_mock.return_value
        wait_for_mock.assert_called_once()

    # Test the second condition
    assert await cluster.run_in_pool(event_loop, None, mock_callable, None) == "Mock callable"
