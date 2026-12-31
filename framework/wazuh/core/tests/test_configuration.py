# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import json
import os
import subprocess
import sys
import time
import tracemalloc
from types import MappingProxyType
from unittest.mock import mock_open, ANY
from unittest.mock import patch, MagicMock, AsyncMock
from xml.parsers.expat import ExpatError

import pytest
from defusedxml.ElementTree import fromstring


with patch('wazuh.core.common.wazuh_uid'):
    with patch('wazuh.core.common.wazuh_gid'):
        sys.modules['wazuh.rbac.orm'] = MagicMock()
        import wazuh.rbac.decorators

        del sys.modules['wazuh.rbac.orm']
        from wazuh.tests.util import RBAC_bypasser

        wazuh.rbac.decorators.expose_resources = RBAC_bypasser
        from wazuh.core.exception import WazuhError, WazuhInternalError, WazuhResourceNotFound
        from wazuh.core import configuration

parent_directory = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
tmp_path = 'tests/data'


@pytest.fixture(scope='module', autouse=True)
def mock_wazuh_path():
    with patch('wazuh.core.common.WAZUH_PATH', new=os.path.join(parent_directory, tmp_path)):
        yield


@pytest.mark.parametrize("json_dst, section_name, option, value", [
    ({'new': None}, None, 'new', 1),
    ({'new': [None]}, None, 'new', [1]),
    ({}, None, 'new', 1),
    ({}, None, 'new', False),
])
def test_insert(json_dst, section_name, option, value):
    """Checks insert function."""
    configuration._insert(json_dst, section_name, option, value)
    if value:
        if isinstance(value, list):
            assert value in json_dst[option]
        else:
            assert value == json_dst[option]
    else:
        assert json_dst == {}


@pytest.mark.parametrize("json_dst, section_name, section_data", [
    ({'global': {'label': 5}}, 'global', {'label': 4}),
    ({'cluster': {'label': 5}}, 'cluster', {'label': 4})
])
def test_insert_section(json_dst, section_name, section_data):
    """Checks insert_section function."""
    configuration._insert_section(json_dst, section_name, section_data)
    if isinstance(json_dst[section_name], list):
        json_dst[section_name] = json_dst[section_name][0]
    assert json_dst[section_name] == section_data


def test_read_option():
    """Checks insert_section function."""
    with open(os.path.join(parent_directory, tmp_path, 'configuration/default/options.conf')) as f:
        data = fromstring(f.read())
        assert configuration._read_option('syscheck', data)[0] == 'directories'

    with open(os.path.join(parent_directory, tmp_path, 'configuration/default/options1.conf')) as f:
        data = fromstring(f.read())
        assert configuration._read_option('test', data) == ('label', {'name': 'first', 'item': 'test'})

    with open(os.path.join(parent_directory, tmp_path, 'configuration/default/synchronization.conf')) as f:
        data = fromstring(f.read())
        assert configuration._read_option('syscheck', data)[0] == 'synchronization'

    with open(os.path.join(parent_directory, tmp_path, 'configuration/default/vulnerability_detection.conf')) as f:
        data = fromstring(f.read())
        EXPECTED_VALUES = MappingProxyType(
            {'enabled': 'no', 'feed-update-interval': '60m'}
        )
        for section in data:
            assert configuration._read_option('vulnerability-detection', section) == (section.tag,
                                                                                     EXPECTED_VALUES[section.tag])

    with open(os.path.join(parent_directory, tmp_path, 'configuration/default/indexer.conf')) as f:
        data = fromstring(f.read())
        EXPECTED_VALUES = MappingProxyType(
            {
                'hosts': ['http://127.0.0.1:9200', 'http://127.0.0.2:9200'],
                'username': 'admin',
                'password': 'admin',
            }
        )
        for section in data:
            assert configuration._read_option('indexer', section) == (section.tag,
                                                                    EXPECTED_VALUES[section.tag])


def test_read_option_remote_legacy():
    """<remote><legacy> must expose 'protocol' as a list, matching the former flat <remote><protocol>."""
    xml_conf = fromstring(
        '<remote><legacy><port>1514</port><protocol>tcp,udp</protocol></legacy></remote>'
    )

    for section in xml_conf:
        name, value = configuration._read_option('remote', section)
        assert name == 'legacy'
        assert value == {'port': '1514', 'protocol': ['tcp', 'udp']}


def test_read_option_remote_https():
    """<remote><https> options must be exposed as scalars, not wrapped in single-element lists."""
    xml_conf = fromstring(
        '<remote><https><port>9443</port><bind_addr>0.0.0.0</bind_addr>'
        '<certificate>etc/remoted-https/server.crt</certificate>'
        '<verification_mode>full</verification_mode></https></remote>'
    )

    for section in xml_conf:
        name, value = configuration._read_option('remote', section)
        assert name == 'https'
        assert value == {
            'port': '9443',
            'bind_addr': '0.0.0.0',
            'certificate': 'etc/remoted-https/server.crt',
            'verification_mode': 'full',
        }


@pytest.mark.parametrize("configuration_file, expected_values", [
    ('journald.conf', MappingProxyType({
            "location": "journald",
            "log_format": "journald",
            "filter": [{
                "field": "MESSAGE_ID",
                "item": "^8d45620c1a4348dbb17410da57c60c66$"
            }],
            "only-future-events": "no"
        })
     ),
    ('journald1.conf', MappingProxyType({
            "location": "journald",
            "log_format": "journald",
            "filter": [
                {
                    "field": "_SYSTEMD_UNIT",
                    "item": "^cron.service$"
                },
                {

                    "field": "PRIORITY",
                    "ignore_if_missing": "yes",
                    "item": "[0-3]"
                }
            ]
        })
     )
])
def test_read_option_journald(configuration_file, expected_values):
    with open(os.path.join(parent_directory, tmp_path, f'configuration/default/{configuration_file}')) as f:
        data = fromstring(f.read())
        list_of_filters = []

        for section in data:
            if section.tag == 'filter':
                list_of_filters.append(configuration._read_option('localfile', section)[1])
            else:
                assert configuration._read_option('localfile', section) == (section.tag,
                                                                            expected_values[section.tag])

        assert list_of_filters == expected_values["filter"]

def test_agentconf2json():
    xml_conf = configuration.load_wazuh_xml(
        os.path.join(parent_directory, tmp_path, 'configuration/default/agent1.conf'))

    assert configuration._agentconf2json(xml_conf=xml_conf)[0]['filters'] == {'name': 'agent_name'}


def test_agentconf2json_keeps_sections_it_does_not_describe():
    """A section CONF_SECTIONS does not list (<labels>, a wodle, an unknown one) is kept, once per occurrence."""
    xml_conf = fromstring('<root><agent_config>'
                          '<labels><label key="env">prod</label></labels>'
                          '<wodle name="aws-s3"><disabled>no</disabled></wodle>'
                          '<unknown><a>1</a></unknown><unknown><a>2</a></unknown>'
                          '<syscheck><frequency>60</frequency></syscheck>'
                          '</agent_config></root>')

    config = configuration._agentconf2json(xml_conf=xml_conf)[0]['config']

    assert config['labels'] == [{'label': {'key': 'env', 'item': 'prod'}}]
    assert config['aws-s3'] == [{'disabled': 'no'}]
    assert config['unknown'] == [{'a': '1'}, {'a': '2'}]
    assert config['syscheck'] == {'frequency': '60'}


def test_rcl2json():
    with patch('builtins.open', return_value=Exception):
        with pytest.raises(WazuhError, match=".* 1101 .*"):
            configuration._rcl2json(filepath=os.path.join(
                parent_directory, tmp_path, 'configuration/trojan.txt'))

    assert configuration._rcl2json(filepath=os.path.join(
        parent_directory, tmp_path, 'configuration/trojan.txt'))['vars'] == {'trojan': 'trojan'}


def test_merged_mg2json():
    """Checks that _merged_mg2json parses the file content correctly."""
    with patch('builtins.open', return_value=Exception):
        with pytest.raises(WazuhError, match=".* 1101 .*"):
            configuration._merged_mg2json(file_path=os.path.join(
                parent_directory, tmp_path, 'configuration/default/merged.mg'))

    item = configuration._merged_mg2json(file_path=os.path.join(
        parent_directory, tmp_path, 'configuration/default/merged.mg'))[0]

    assert item['file_name'] == 'agent.conf'
    assert item['file_size'] == 76


SCHEMA_PATH = os.path.join(parent_directory, '..', '..', '..', 'src', 'shared_modules', 'manager_config', 'schema',
                           'wazuh-manager.schema.json')
FIXTURE_CONF = os.path.join(parent_directory, tmp_path, 'configuration/wazuh-manager.conf')
FIXTURE_EFFECTIVE = os.path.join(parent_directory, tmp_path, 'configuration/wazuh-manager.effective.json')


def _load_fixture_effective(conf_file=None):
    """Stand-in for load_manager_conf(): the frozen `dump` of the fixture (the CLI itself is covered by
    test_manager_conf.py, including the real-binary parity case)."""
    if conf_file is not None and not os.path.isfile(conf_file):
        raise WazuhError(1101, extra_message=conf_file)
    with open(FIXTURE_EFFECTIVE) as f:
        return json.loads(f.read())


@patch('wazuh.core.common.MANAGER_CONF_SCHEMA', new=SCHEMA_PATH)
@patch('wazuh.core.configuration.load_manager_conf', side_effect=_load_fixture_effective)
def test_get_manager_conf(load_mock):
    """get_manager_conf() returns the effective document (schema defaults applied) or a filtered part of it."""
    with pytest.raises(WazuhError, match=".* 1101 .*"):
        configuration.get_manager_conf(conf_file=os.path.join(parent_directory, tmp_path, 'configuration/noexists.yml'))

    with pytest.raises(WazuhError, match=".* 1102 .*"):
        configuration.get_manager_conf(section='noexists', conf_file=FIXTURE_CONF)

    with pytest.raises(WazuhError, match=".* 1103 .*"):
        configuration.get_manager_conf(section='cluster', field='noexists', conf_file=FIXTURE_CONF)

    whole = configuration.get_manager_conf(conf_file=FIXTURE_CONF)
    assert whole['cluster']['name'] == 'wazuh'
    assert whole['cluster']['hidden'] is False
    # Sections the fixture omits exist with their schema defaults
    assert whole['remote']['https']['port'] == 1517
    assert whole['indexer'] == {'hosts': ['https://127.0.0.1:9200'],
                                'ssl': {'certificate_authorities': [], 'certificate': '', 'key': '',
                                        'verify_certificates': True}}

    assert configuration.get_manager_conf(section='cluster', conf_file=FIXTURE_CONF)['cluster']['node_name'] == 'master-node'
    assert configuration.get_manager_conf(section='cluster', field='name', conf_file=FIXTURE_CONF) == \
        {'cluster': {'name': 'wazuh'}}

    with patch('wazuh.core.configuration.load_manager_conf', return_value={'global': {}}):
        with pytest.raises(WazuhError, match=".* 1106 .*"):
            configuration.get_manager_conf(section='cluster')


def test_get_agent_conf():
    with pytest.raises(WazuhError, match=".* 1710 .*"):
        configuration.get_agent_conf(group_id='noexists')

    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        # A missing file is a missing resource (404), named as requested and never by its absolute path.
        with pytest.raises(WazuhResourceNotFound, match=".* 1006 .*") as exc_info:
            configuration.get_agent_conf(group_id='default', filename='noexists.conf')
        assert exc_info.value.message.endswith(': noexists.conf')

    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with patch('wazuh.core.configuration.load_wazuh_xml', return_value=Exception):
            with pytest.raises(WazuhError, match=".* 1101 .*"):
                assert isinstance(configuration.get_agent_conf(group_id='default'), dict)

    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        assert configuration.get_agent_conf(group_id='default', filename='agent1.conf')['total_affected_items'] == 1


def test_get_file_conf():
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'noexists')):
        with pytest.raises(WazuhError, match=".* 1710 .*"):
            configuration.get_file_conf(filename='wazuh-manager.conf', group_id='default', type_conf='conf',
                                        raw=True)

    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with pytest.raises(WazuhResourceNotFound, match=".* 1006 .*") as exc_info:
            configuration.get_file_conf(filename='noexists.conf', group_id='default', type_conf='conf',
                                        raw=True)
        assert exc_info.value.message.endswith(': noexists.conf')

    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        assert isinstance(configuration.get_file_conf(filename='agent.conf', group_id='default', type_conf='conf'),
                          dict)
        assert isinstance(configuration.get_file_conf(filename='agent.conf', group_id='default', type_conf='rcl'),
                          dict)
        assert isinstance(configuration.get_file_conf(filename='agent.conf', group_id='default',
                                                      raw=True), str)
        rcl = {'vars': {}, 'controls': [{}, {'name': 'NEW_ELEMENT', 'cis': [], 'pci': [], 'condition': 'FOR',
                                             'reference': 'TESTING', 'checks': []}]}
        assert configuration.get_file_conf(filename='rcl.conf', group_id='default') == rcl
        with pytest.raises(WazuhError, match=".* 1104 .*"):
            configuration.get_file_conf(filename='agent.conf', group_id='default', type_conf='noconf')


def test_get_agent_conf_path_traversal():
    """Check that a filename resolving outside the group directory is rejected and not read."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with patch('wazuh.core.configuration.load_wazuh_xml') as mock_load:
            with pytest.raises(WazuhError, match=".* 1006 .*"):
                configuration.get_agent_conf(group_id='default', filename='../ossec.conf')
            mock_load.assert_not_called()


def test_get_file_conf_path_traversal():
    """Check that a filename resolving outside the group directory is rejected and not read."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with patch('builtins.open') as mock_open_fn:
            with pytest.raises(WazuhError, match=".* 1006 .*") as exc_info:
                configuration.get_file_conf(filename='../ossec.conf', group_id='default', raw=True)
            mock_open_fn.assert_not_called()
        # Refused (400), not missing, and without disclosing where the shared directory lives.
        assert not isinstance(exc_info.value, WazuhResourceNotFound)
        assert parent_directory not in exc_info.value.message


INVALID_GROUP_IDS = ['../', '..', '../..', '../../etc', '/etc', 'a/b', '.', '', pytest.param('a' * 256, id='too_long')]


@pytest.mark.parametrize('group_id', INVALID_GROUP_IDS)
def test_get_agent_conf_invalid_group_id(group_id):
    """Check that a group_id that is not a plain group name is rejected before any path is built or read."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with patch('wazuh.core.configuration.load_wazuh_xml') as mock_load, patch('builtins.open') as mock_open_fn:
            with pytest.raises(WazuhError, match=".* 1722 .*"):
                configuration.get_agent_conf(group_id=group_id, filename='agent.conf')
            mock_load.assert_not_called()
            mock_open_fn.assert_not_called()


@pytest.mark.parametrize('group_id', INVALID_GROUP_IDS)
@pytest.mark.parametrize('raw', [True, False])
def test_get_file_conf_invalid_group_id(group_id, raw):
    """Check that a group_id that is not a plain group name is rejected before any path is built or read."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with patch('wazuh.core.configuration.load_wazuh_xml') as mock_load, patch('builtins.open') as mock_open_fn:
            with pytest.raises(WazuhError, match=".* 1722 .*"):
                configuration.get_file_conf(filename='ossec.conf', group_id=group_id, raw=raw)
            mock_load.assert_not_called()
            mock_open_fn.assert_not_called()


@pytest.mark.parametrize('group_id', ['my-group', 'my_group', 'my.group', 'group.1-a_B', '...', '.hidden',
                                      pytest.param('a' * 255, id='max_length')])
def test_get_conf_valid_group_id_format(group_id):
    """Check that group names accepted by the API reach the existence check instead of being rejected."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with pytest.raises(WazuhError, match=".* 1710 .*"):
            configuration.get_agent_conf(group_id=group_id)
        with pytest.raises(WazuhError, match=".* 1710 .*"):
            configuration.get_file_conf(filename='agent.conf', group_id=group_id)
        with pytest.raises(WazuhError, match=".* 1710 .*"):
            configuration.upload_group_configuration(group_id, '<agent_config></agent_config>')
        with pytest.raises(WazuhError, match=".* 1710 .*"):
            configuration.upload_group_file(group_id, '<agent_config></agent_config>')


def test_group_id_symlink_outside_shared(tmp_path_factory):
    """Check that a group directory that is a symlink to a directory outside the shared one is rejected."""
    root = tmp_path_factory.mktemp('symlink')
    (root / 'shared').mkdir()
    (root / 'outside').mkdir()
    (root / 'outside' / 'agent.conf').write_text('<agent_config></agent_config>')
    os.symlink(root / 'outside', root / 'shared' / 'link')

    with patch('wazuh.core.common.SHARED_PATH', new=str(root / 'shared')):
        with pytest.raises(WazuhError, match=".* 1006 .*"):
            configuration.get_agent_conf(group_id='link')
        with pytest.raises(WazuhError, match=".* 1006 .*"):
            configuration.get_file_conf(filename='agent.conf', group_id='link', raw=True)
        with pytest.raises(WazuhError, match=".* 1710 .*"):
            configuration.upload_group_configuration('link', '<agent_config></agent_config>')


def test_parse_internal_options(tmp_path_factory):
    with patch('wazuh.core.common.INTERNAL_OPTIONS_CONF',
               new=os.path.join(parent_directory, tmp_path, 'configuration/noexists.conf')):
        with pytest.raises(WazuhInternalError, match=".* 1107 .*"):
            configuration.parse_internal_options('ossec', 'python')

    # The file is read only when it belongs to root; the test's copy belongs to whoever runs it.
    options = tmp_path_factory.mktemp('internal_options') / 'wazuh-manager-internal-options.conf'
    with open(os.path.join(parent_directory, tmp_path,
                           'configuration/wazuh-manager-internal-options.conf')) as source:
        options.write_text(source.read() + '\nwazuh_clusterd.debug=2\n')
    options.chmod(0o640)

    with patch('wazuh.core.common.INTERNAL_OPTIONS_CONF', new=str(options)), \
            patch('wazuh.core.configuration.INTERNAL_OPTIONS_OWNER_UID', new=os.geteuid()):
        with pytest.raises(WazuhInternalError, match=".* 1108 .*"):
            configuration.parse_internal_options('ossec', 'python')
        assert configuration.parse_internal_options('wazuh_clusterd', 'debug') == '2'


def test_parse_internal_options_reads_only_a_lone_file_of_its_owner(tmp_path_factory):
    """A link, a second name, a writable mode, another owner or a FIFO is not the file to read."""
    directory = tmp_path_factory.mktemp('internal_options')
    target = directory / 'target.conf'
    target.write_text('wazuh_clusterd.debug=2\n')
    target.chmod(0o640)
    options = directory / 'wazuh-manager-internal-options.conf'

    def refused():
        with pytest.raises(WazuhInternalError, match=".* 1107 .*"):
            configuration.parse_internal_options('wazuh_clusterd', 'debug')

    with patch('wazuh.core.common.INTERNAL_OPTIONS_CONF', new=str(options)), \
            patch('wazuh.core.configuration.INTERNAL_OPTIONS_OWNER_UID', new=os.geteuid()):
        options.symlink_to(target)
        refused()
        options.unlink()

        os.link(target, options)
        refused()
        options.unlink()

        for mode in (0o660, 0o646):
            options.write_text('wazuh_clusterd.debug=2\n')
            options.chmod(mode)
            refused()
            options.unlink()

        # Returns at once: a FIFO with no writer would block a plain open
        os.mkfifo(options, 0o640)
        refused()
        options.unlink()

        options.mkdir()
        refused()
        options.rmdir()

        options.write_text('wazuh_clusterd.debug=2\n')
        options.chmod(0o640)
        assert configuration.parse_internal_options('wazuh_clusterd', 'debug') == '2'

    # The same file under another owner than the expected one
    with patch('wazuh.core.common.INTERNAL_OPTIONS_CONF', new=str(options)), \
            patch('wazuh.core.configuration.INTERNAL_OPTIONS_OWNER_UID', new=os.geteuid() + 1):
        refused()


def test_get_internal_options_value():
    with patch('wazuh.core.configuration.parse_internal_options', return_value='str'):
        with pytest.raises(WazuhError, match=".* 1109 .*"):
            configuration.get_internal_options_value('ossec', 'python', 5, 1)

    with patch('wazuh.core.configuration.parse_internal_options', return_value='0'):
        with pytest.raises(WazuhError, match=".* 1110 .*"):
            configuration.get_internal_options_value('ossec', 'python', 5, 1)

    with patch('wazuh.core.configuration.parse_internal_options', return_value='1'):
        assert configuration.get_internal_options_value('ossec', 'python', 5, 1) == 1


@patch('wazuh.core.configuration.common.wazuh_gid')
@patch('wazuh.core.configuration.common.wazuh_uid')
@patch('builtins.open')
def test_upload_group_configuration(mock_open, mock_wazuh_uid, mock_wazuh_gid):
    with pytest.raises(WazuhError, match=".* 1710 .*"):
        configuration.upload_group_configuration('noexists', 'noexists')

    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']):
            with patch('wazuh.core.configuration.open'):
                with pytest.raises(WazuhInternalError, match=".* 1743 .*"):
                    configuration.upload_group_configuration('default', "<agent_config>new_config</agent_config>")
            with patch('wazuh.core.configuration.open', return_value=Exception):
                with pytest.raises(WazuhError, match=".* 1113 .*"):
                    configuration.upload_group_configuration('default', "<agent_config>new_config</agent_config>")
            with patch('builtins.open'):
                with pytest.raises(WazuhError, match=".* 1114 .*"):
                    configuration.upload_group_configuration('default', "this is not a wazuh configuration")
            with patch('builtins.open'):
                with pytest.raises(WazuhError, match=".* 1114 .*"):
                    configuration.upload_group_configuration('default', "<!-- just a comment -->")
            with patch('builtins.open'):
                with patch('wazuh.core.configuration._run_verify_agent_conf', return_value=(0, b'', False)):
                    with patch('wazuh.core.utils.chown', side_effect=None):
                        with patch('wazuh.core.utils.chmod', side_effect=None):
                            with patch('wazuh.core.configuration.safe_move'):
                                assert isinstance(configuration.upload_group_configuration('default',
                                                                                           "<agent_config>new_config"
                                                                                           "</agent_config>"),
                                                  str)
                            with patch('wazuh.core.configuration.safe_move', side_effect=Exception):
                                with pytest.raises(WazuhInternalError, match=".* 1016 .*"):
                                    configuration.upload_group_configuration('default',
                                                                             "<agent_config>new_config</agent_config>")
            with patch('wazuh.core.configuration._run_verify_agent_conf', return_value=(1, b'ERROR', False)):
                with patch('wazuh.core.configuration.re.findall', return_value=[]):
                    with pytest.raises(WazuhError, match=".* 1115 .*"):
                        configuration.upload_group_configuration('default', "<agent_config>new_config</agent_config>")
                with patch('wazuh.core.configuration.re.findall', return_value=[('ERROR', '1230', 'Invalid element')]):
                    with patch('os.path.exists', return_value=True):
                        with patch('wazuh.core.configuration.remove') as mock_remove:
                            with pytest.raises(WazuhError, match=".* 1114 .*"):
                                configuration.upload_group_configuration('default',
                                                                         "<agent_config>new_config</agent_config>")
                                mock_remove.assert_called_once()


VERIFIER_LOG = '2026/10/27 10:00:00 verify-agent-conf: '
OBSOLETE_WARNING = (VERIFIER_LOG + "WARNING: (1223): 'agentless' is no longer supported and will be ignored. "
                    "The wazuh-agentlessd daemon was removed in 5.0.0.\n")
REALTIME_WARNING = (VERIFIER_LOG + "WARNING: (6924): Invalid option 'maybe' for attribute 'realtime'. "
                    "The paths '/etc/x' will not be monitored.\n")
CONFIG_ERROR = VERIFIER_LOG + "ERROR: (1202): Configuration error at '{tmp}'.\n"


@pytest.mark.parametrize('output, expected', [
    # An unknown section: the Syscheck reader's generic line is dropped, the real reason is kept.
    ("2026/10/27 10:00:00 verify-agent-conf: ERROR: (1230): Invalid element in the configuration: 'unknown'.\n"
     "2026/10/27 10:00:00 verify-agent-conf: ERROR: (1207): Syscheck remote configuration in '{tmp}' is corrupted.\n",
     "Invalid element in the configuration: 'unknown'."),
    # The generic line alone is kept, naming the group's file rather than the temporary one.
    ("2026/10/27 10:00:00 verify-agent-conf: ERROR: (1207): Localfile remote configuration in '{tmp}' is corrupted.\n",
     "Localfile remote configuration in 'default/agent.conf' is corrupted."),
    # An unknown <agent_config> attribute: the tool fails on it and the API names the attribute and the group file.
    ("2026/10/27 10:00:00 verify-agent-conf: ERROR: (1233): Invalid attribute 'bogus' in the configuration: "
     "'{tmp}'.\n"
     "2026/10/27 10:00:00 verify-agent-conf: ERROR: (1207): Syscheck remote configuration in '{tmp}' is corrupted.\n",
     "Invalid attribute 'bogus' in the configuration: 'default/agent.conf'."),
    # The issue's output: the failing reader stops right after the warning that names the option and value, which
    # is given with the line naming the reader; the earlier warning did not reject the file.
    (REALTIME_WARNING + VERIFIER_LOG + "WARNING: (1235): Invalid value for element 'frequency': abc.\n" +
     CONFIG_ERROR + VERIFIER_LOG + "ERROR: (1207): Syscheck remote configuration in '{tmp}' is corrupted.\n",
     "Invalid value for element 'frequency': abc. Syscheck remote configuration in 'default/agent.conf' is corrupted."),
    # A specific error is the reason: the warnings of the readers that ran before it are left out.
    (REALTIME_WARNING + OBSOLETE_WARNING * 2 + VERIFIER_LOG + "ERROR: (1235): Invalid value for element 'log_format': "
     "bogus.\n" + CONFIG_ERROR +
     VERIFIER_LOG + "ERROR: (1207): Localfile remote configuration in '{tmp}' is corrupted.\n",
     "Invalid value for element 'log_format': bogus."),
    # A module reader logs under its own tag and gives its reason in an ERROR line without a code.
    (REALTIME_WARNING + "2026/10/27 10:00:00 verify-agent-conf:sca: ERROR: Invalid content for tag 'enabled'\n" +
     CONFIG_ERROR + VERIFIER_LOG + "ERROR: (1207): WModule remote configuration in '{tmp}' is corrupted.\n",
     "Invalid content for tag 'enabled'"),
    # Warnings printed by readers that passed are not the reason; the value is reported whole, whatever printable
    # characters it holds.
    (OBSOLETE_WARNING * 2 + VERIFIER_LOG + "WARNING: Invalid value for 'type': 'bo,gus (*)'.\n" + CONFIG_ERROR +
     VERIFIER_LOG + "ERROR: (1207): Rootcheck remote configuration in '{tmp}' is corrupted.\n",
     "Invalid value for 'type': 'bo,gus (*)'. Rootcheck remote configuration in 'default/agent.conf' is corrupted."),
    # A reader that fails without a message after a warning printed by every reader: only the reader is named.
    (REALTIME_WARNING + OBSOLETE_WARNING * 2 + CONFIG_ERROR +
     VERIFIER_LOG + "ERROR: (1207): WModule remote configuration in '{tmp}' is corrupted.\n",
     "WModule remote configuration in 'default/agent.conf' is corrupted."),
    # Only the generic lines: the one naming the reader is kept, or else the first one.
    (CONFIG_ERROR + VERIFIER_LOG + "ERROR: (1207): Syscheck remote configuration in '{tmp}' is corrupted.\n",
     "Syscheck remote configuration in 'default/agent.conf' is corrupted."),
    (CONFIG_ERROR, "Configuration error at 'default/agent.conf'."),
])
def test_upload_group_configuration_reports_the_reason(output, expected):
    """A refused group configuration names its real cause and the group's file, never the temporary file."""
    tmp_file = os.path.join(parent_directory, tmp_path, 'api_tmp_file_x.xml')
    result = (1, output.format(tmp=tmp_file).encode(), False)
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', tmp_file]), \
            patch('wazuh.core.configuration.open', mock_open()), \
            patch('wazuh.core.configuration._run_verify_agent_conf', return_value=result), \
            pytest.raises(WazuhError, match='.* 1114 .*') as exc:
        configuration.upload_group_configuration('default', '<unknown><a>x</a></unknown>')

    assert exc.value.message == f'Wazuh syntax error: {expected}'
    assert 'api_tmp_file' not in exc.value.message


@pytest.mark.parametrize('output, truncated, code, expected', [
    # A verifier that ends without an ERROR line did not reject the file: its whole output is returned.
    (REALTIME_WARNING + VERIFIER_LOG + "CRITICAL: (1103): Could not open file 'x'.\n",
     False, 1115, "CRITICAL: (1103): Could not open file 'x'."),
    # A truncated output says so.
    (VERIFIER_LOG + "ERROR: (1230): Invalid element in the configuration: 'unknown'.\n",
     True, 1114, "Invalid element in the configuration: 'unknown'. [output truncated]"),
    (VERIFIER_LOG + "CRITICAL: (1103): Could not open file 'x'.\n", True, 1115, "[output truncated]"),
])
def test_upload_group_configuration_without_a_reason(output, truncated, code, expected):
    """A verifier output without a rejection reason is returned whole, and a truncated one is marked."""
    tmp_file = os.path.join(parent_directory, tmp_path, 'api_tmp_file_x.xml')
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', tmp_file]), \
            patch('wazuh.core.configuration.open', mock_open()), \
            patch('wazuh.core.configuration._run_verify_agent_conf', return_value=(1, output.encode(), truncated)), \
            pytest.raises(WazuhError) as exc:
        configuration.upload_group_configuration('default', '<unknown><a>x</a></unknown>')

    assert exc.value.code == code
    assert expected in exc.value.message


def test_run_bounded_returns_exit_code_and_output():
    """A validator that finishes in time gives back its exit code and its merged stdout/stderr."""
    returncode, output, truncated = configuration._run_bounded(
        ['sh', '-c', 'echo out; echo err >&2; exit 3'], timeout=10, output_limit=1024)
    assert returncode == 3
    assert output == b'out\nerr\n'
    assert truncated is False


def test_run_bounded_caps_the_kept_output():
    """The head and the tail of a large output are kept; the middle is drained so the child still finishes."""
    returncode, output, truncated = configuration._run_bounded(
        ['sh', '-c', 'echo first; head -c 1000000 /dev/zero; echo; echo last; exit 1'], timeout=10,
        output_limit=4096)
    assert returncode == 1
    assert len(output) == 4096 + len(configuration.OUTPUT_GAP_MARKER)
    assert truncated is True
    # The tool's ERROR lines come last, after any number of warnings: the end must survive the cap.
    assert output.startswith(b'first\n')
    assert output.endswith(b'\nlast\n')
    assert configuration.OUTPUT_GAP_MARKER in output


def test_run_bounded_keeps_an_output_of_exactly_the_limit_whole():
    """An output that fits is returned as written, with no gap marker."""
    returncode, output, truncated = configuration._run_bounded(
        ['sh', '-c', 'head -c 4096 /dev/zero'], timeout=10, output_limit=4096)
    assert returncode == 0
    assert output == bytes(4096)
    assert truncated is False


def test_run_bounded_kills_the_process_group_on_timeout(tmp_path):
    """A validator that never returns is killed with everything it spawned, and its output stays bounded."""
    pid_file = tmp_path / 'grandchild.pid'
    command = ['sh', '-c', f'sleep 60 & echo $! > {pid_file}; while :; do echo looping; done']
    with pytest.raises(subprocess.TimeoutExpired) as exc:
        configuration._run_bounded(command, timeout=0.5, output_limit=1024)
    assert len(exc.value.output) <= 1024 + len(configuration.OUTPUT_GAP_MARKER)

    grandchild = int(pid_file.read_text())
    for _ in range(50):
        try:
            os.kill(grandchild, 0)
        except ProcessLookupError:
            break
        # A killed but not yet reaped process (zombie) still answers signal 0. It can also be reaped between the
        # signal and the read, which is the same answer.
        try:
            with open(f'/proc/{grandchild}/stat') as stat:
                if stat.read().split(') ')[-1].startswith('Z'):
                    break
        except (FileNotFoundError, ProcessLookupError):
            break
        time.sleep(0.1)
    else:
        pytest.fail('the validator\'s child survived the timeout')


def test_run_verify_agent_conf_timeout_is_1115():
    """A verifier that does not finish in time becomes a 1115 that says so, never a hang."""
    with patch('wazuh.core.configuration._verify_agent_conf_timeout', return_value=7), \
            patch('wazuh.core.configuration._run_bounded',
                  side_effect=subprocess.TimeoutExpired(cmd='verify-agent-conf', timeout=7, output=b'')) as run, \
            pytest.raises(WazuhError, match='.* 1115 .*') as exc:
        configuration._run_verify_agent_conf('/tmp/x.xml')
    assert 'within 7 seconds' in exc.value.message
    command, timeout, limit = run.call_args.args
    assert command[-2:] == ['-f', '/tmp/x.xml']
    assert (timeout, limit) == (7, configuration.VERIFY_AGENT_CONF_OUTPUT_LIMIT)


@pytest.mark.parametrize('api_conf, expected', [
    ({'intervals': {'request_timeout': 10}}, 9),
    ({'intervals': {'request_timeout': 60}}, 59),
    # Never below one second, and the default when the API configuration has no usable value.
    ({'intervals': {'request_timeout': 1}}, 1),
    ({'intervals': {}}, configuration.VERIFY_AGENT_CONF_TIMEOUT),
    ({'intervals': {'request_timeout': None}}, configuration.VERIFY_AGENT_CONF_TIMEOUT),
])
def test_verify_agent_conf_timeout_follows_the_api_request_timeout(api_conf, expected):
    """The verifier's bound stays just below the API's request_timeout, so the caller hears 1115 before a timeout."""
    with patch('api.configuration.api_conf', new=api_conf):
        assert configuration._verify_agent_conf_timeout() == expected


def test_upload_group_configuration_verifier_timeout_removes_tmp_file():
    """A verifier timeout reaches the caller as 1115 (not 1743) and leaves no temporary file behind."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']), \
            patch('wazuh.core.configuration.open', mock_open()), \
            patch('wazuh.core.configuration._run_verify_agent_conf', side_effect=WazuhError(1115, 'timeout')), \
            patch('wazuh.core.configuration.os.path.exists', return_value=True), \
            patch('wazuh.core.configuration.remove') as mock_remove, \
            patch('wazuh.core.configuration.safe_move') as mock_move:
        with pytest.raises(WazuhError, match='.* 1115 .*'):
            configuration.upload_group_configuration('default', '<agent_config><a>x</a></agent_config>')
    mock_remove.assert_called_once_with('mock_tmp_file')
    mock_move.assert_not_called()


def test_upload_group_configuration_truncated_output_is_flagged():
    """An unparsable, truncated verifier output is reported as such."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']), \
            patch('wazuh.core.configuration.open', mock_open()), \
            patch('wazuh.core.configuration._run_verify_agent_conf', return_value=(1, b'noise', True)), \
            patch('wazuh.core.configuration.os.path.exists', return_value=True), \
            patch('wazuh.core.configuration.remove'), \
            pytest.raises(WazuhError, match='.* 1115 .*') as exc:
        configuration.upload_group_configuration('default', '<agent_config><a>x</a></agent_config>')
    assert exc.value.message.endswith('noise [output truncated]')


@pytest.mark.parametrize('prolog', [
    '<?xml version="1.0" encoding="UTF-8"?>\n',
    "<?xml version='1.0'?>",
    '\ufeff  <?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n\n',
])
def test_upload_group_configuration_accepts_xml_declaration(prolog):
    """A standard XML declaration at the start of agent.conf is accepted and not written to the group file."""
    written = []
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']), \
            patch('wazuh.core.configuration.open', mock_open()) as mocked_open, \
            patch('wazuh.core.configuration._run_verify_agent_conf', return_value=(0, b'', False)), \
            patch('wazuh.core.configuration.safe_move'), \
            patch('wazuh.core.configuration.common.wazuh_uid'), \
            patch('wazuh.core.configuration.common.wazuh_gid'):
        mocked_open.return_value.write.side_effect = written.append
        assert isinstance(configuration.upload_group_configuration(
            'default', f"{prolog}<agent_config><localfile>x</localfile></agent_config>"), str)

    assert written and '<?xml' not in ''.join(written)
    assert '<agent_config>' in ''.join(written)


@pytest.mark.parametrize('content', [
    # A DTD or an entity is still refused, with or without a declaration in front of it.
    '<?xml version="1.0"?>\n<!DOCTYPE agent_config [<!ENTITY x "y">]>\n<agent_config>&x;</agent_config>',
    '<!DOCTYPE agent_config [<!ENTITY x "y">]>\n<agent_config>&x;</agent_config>',
    # A declaration anywhere but at the start is not a prolog.
    '<agent_config></agent_config>\n<?xml version="1.0"?>',
])
@patch('builtins.open')
def test_upload_group_configuration_still_refuses_dtd(mock_open_builtin, content):
    """Stripping the declaration does not let a DTD, an entity or a misplaced declaration through."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']), \
            patch('wazuh.core.configuration.os.path.exists', return_value=True), \
            patch('wazuh.core.configuration.remove'):
        with pytest.raises(WazuhError, match=".* 1113 .*"):
            configuration.upload_group_configuration('default', content)


def _nested(levels: int) -> str:
    return '<a>' * levels + '</a>' * levels


@pytest.mark.parametrize('content, reason', [
    # The wrapping <root> is one level of the document; it is not one of the body's nodes.
    (_nested(configuration.AGENT_CONF_MAX_DEPTH), 'nests more than'),
    ('<agent_config>' + '<a/>' * configuration.AGENT_CONF_MAX_NODES + '</agent_config>', 'holds more than'),
    ('<agent_config>' + '<!---->' * configuration.AGENT_CONF_MAX_NODES + '</agent_config>', 'holds more than'),
    ('<agent_config>' + '<?a?>' * configuration.AGENT_CONF_MAX_NODES + '</agent_config>',
     'holds more than .* processing instructions'),
    ('<a/>' * (configuration.AGENT_CONF_MAX_NODES + 1), 'holds more than'),
    # The limit is met before the place where the document stops being well formed.
    (_nested(configuration.AGENT_CONF_MAX_DEPTH) + '<unclosed>', 'nests more than'),
])
@patch('builtins.open')
def test_upload_group_configuration_refuses_a_document_over_the_limits(mock_open, content, reason):
    """A body nested deeper or holding more nodes than an agent.conf may is refused before its tree is built."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']), \
            patch('wazuh.core.configuration.os.path.exists', return_value=True), \
            patch('wazuh.core.configuration.parseString') as mock_parse, \
            patch('wazuh.core.configuration.remove') as mock_remove:
        with pytest.raises(WazuhError, match=f".* 1113 .*{reason}"):
            configuration.upload_group_configuration('default', content)
    mock_parse.assert_not_called()
    mock_remove.assert_called_once_with('mock_tmp_file')


@pytest.mark.parametrize('content', [
    _nested(configuration.AGENT_CONF_MAX_DEPTH - 1),
    '<agent_config>' + '<a/>' * (configuration.AGENT_CONF_MAX_NODES - 1) + '</agent_config>',
    '<a/>' * configuration.AGENT_CONF_MAX_NODES,
    '<!---->' * (configuration.AGENT_CONF_MAX_NODES - 1) + '<?a?>',
    '<agent_config>' + 'text ' * 20000 + '</agent_config>',
])
def test_check_agent_conf_shape_accepts_a_document_at_the_limits(content):
    """A body of exactly the most nodes and levels passes; text is not counted."""
    configuration._check_agent_conf_shape(f'<root>\n{content}\n</root>')


@pytest.mark.parametrize('content', [
    '<agent_config>unclosed',
    '<!DOCTYPE a [<!ENTITY b "c">]><agent_config>&b;</agent_config>',
    '',
])
def test_check_agent_conf_shape_leaves_other_errors_to_the_parser(content):
    """A document that is not well formed, or holds what the parser forbids, is not judged here."""
    configuration._check_agent_conf_shape(content)


@patch('builtins.open')
def test_upload_group_configuration_removes_tmp_file_on_xml_error(mock_open):
    """A body that does not parse as XML must not leave its temporary file behind."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']), \
            patch('wazuh.core.configuration.os.path.exists', return_value=True), \
            patch('wazuh.core.configuration.remove') as mock_remove:
        with pytest.raises(WazuhError, match=".* 1113 .*"):
            configuration.upload_group_configuration('default', "<agent_config>unclosed")
    mock_remove.assert_called_once_with('mock_tmp_file')


STEP_2 = '<agent_config>\n  <localfile><a></b></localfile>\n</agent_config>\n'
STEP_3 = ('<agent_config>\n<localfile>\n<log_format>syslog</log_format>\n<location>/tmp/x</location>\n</localfile>\n'
          '</agent_config>\n<agent_config os="Linux">\n<a>\n</agent_config>\n')


@pytest.mark.parametrize('content, expected', [
    pytest.param(STEP_2, 'mismatched tag: line 2, column 18', id='error-inside'),
    pytest.param(STEP_3, 'mismatched tag: line 9, column 2', id='error-on-last-line'),
    pytest.param(STEP_2.replace('\n', '\r\n'), 'mismatched tag: line 2, column 18', id='crlf'),
    pytest.param(STEP_2.replace('\n', '\r'), 'mismatched tag: line 2, column 18', id='lone-cr'),
    pytest.param('<agent_config>\u2028\x85<a></b>\n</agent_config>', 'mismatched tag: line 1, column 21',
                 id='unicode-separators-are-not-line-breaks'),
    pytest.param('<a>\u2028\n<b></c>\n</a>', 'mismatched tag: line 2, column 5',
                 id='unicode-separator-on-earlier-line'),
    pytest.param('<a>ññññ</b>', 'mismatched tag: line 1, column 9', id='columns-count-characters'),
    pytest.param('<a>\n  <b x></b>\n</a>', 'not well-formed (invalid token): line 2, column 6', id='other-reason'),
    pytest.param('<agent_config><localfile><bogus>x', 'mismatched tag: line 1, column 33', id='unclosed-one-line'),
    pytest.param('<agent_config>\n<a>\n', 'mismatched tag: line 2, column 3', id='unclosed-final-line-break'),
    pytest.param('<agent_config>\r\n<a>\r\n', 'mismatched tag: line 2, column 3', id='unclosed-final-crlf'),
    pytest.param('<agent_config>\n<a>\r', 'mismatched tag: line 2, column 3', id='unclosed-final-lone-cr'),
    pytest.param('<a>\n   \n\t\n', 'mismatched tag: line 3, column 1', id='unclosed-blank-tail'),
    pytest.param('<a x="\r', 'not well-formed (invalid token): line 1, column 6',
                 id='open-attribute-final-lone-cr'),
    pytest.param('<a>\n<b x="\n', 'not well-formed (invalid token): line 2, column 6',
                 id='open-attribute-final-line-break'),
    pytest.param('<agent_config>\n' r'  <a>x\<y</b></a>' '\n</agent_config>', 'mismatched tag: line 2, column 11',
                 id='escape-before'),
    pytest.param('<a>&lt;&gt;</b></a>', 'mismatched tag: line 1, column 13', id='entities-before'),
    pytest.param(r'<a>\<</b>\<\<</a>', 'mismatched tag: line 1, column 7', id='escapes-after'),
    pytest.param('<a>&lt;\x01</a>', 'not well-formed (invalid token): line 1, column 7', id='error-right-after-escape'),
    pytest.param('<a>\n<b></c>' r'\< &gt;' '\n</a>', 'mismatched tag: line 2, column 5', id='escapes-after-same-line'),
    pytest.param('<?xml version="1.0"?>\n' + STEP_2, 'mismatched tag: line 3, column 18', id='declaration'),
    pytest.param('\ufeff\n\n<?xml version="1.0"?><agent_config><a></b></agent_config>',
                 'mismatched tag: line 3, column 40', id='bom-and-line-breaks-before-declaration'),
    pytest.param(r'<?xml v="\>"?><a>&lt;</b>', 'mismatched tag: line 1, column 23', id='escape-in-declaration'),
    pytest.param('<?xml version="1.0" x="&gt;"?>\n<a></b>', 'mismatched tag: line 2, column 5',
                 id='entity-in-declaration'),
    pytest.param('<?xml\nversion="1.0"\n?><a></b>', 'mismatched tag: line 3, column 7',
                 id='line-breaks-in-declaration'),
])
@patch('builtins.open')
def test_upload_group_configuration_error_position(mock_open, content, expected):
    """An XML syntax error is reported at the line and column of the text as uploaded."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']), \
            patch('wazuh.core.configuration.os.path.exists', return_value=True), \
            patch('wazuh.core.configuration.remove') as mock_remove:
        with pytest.raises(WazuhError) as exc:
            configuration.upload_group_configuration('default', content)
    assert exc.value.code == 1113
    assert exc.value.message == f'XML syntax error: {expected}'
    mock_remove.assert_called_once_with('mock_tmp_file')


def _expat_error(message: str, lineno: int, offset: int) -> ExpatError:
    error = ExpatError(message)
    error.lineno, error.offset = lineno, offset
    return error


def test_upload_error_position_wrapper_first_line():
    """An error on the wrapper's opening line holds nothing of the upload: the parser's message is kept."""
    error = _expat_error('mismatched tag: line 1, column 18', 1, 18)
    assert configuration._upload_error_position(error, r'\<<a>', '_custom_open_tag_<a>', 0) == \
        'mismatched tag: line 1, column 18'


def test_upload_error_position_inside_placeholder():
    """A position inside an escape's placeholder is reported at the escape."""
    error = _expat_error('mismatched tag: line 2, column 8', 2, 8)
    assert configuration._upload_error_position(error, r'<a>\<b', '<a>_custom_open_tag_b', 0) == \
        'mismatched tag: line 1, column 3'


def test_upload_error_position_many_line_breaks():
    """The line breaks before the error are walked, not collected: a body of a million lines costs little memory."""
    original = '\n' * 1_000_000 + '<a></b>'
    error = _expat_error('mismatched tag: line 1000002, column 5', 1_000_002, 5)
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()
    tracemalloc.reset_peak()
    baseline, _ = tracemalloc.get_traced_memory()
    try:
        message = configuration._upload_error_position(error, original, original, 0)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        if not was_tracing:
            tracemalloc.stop()
    assert message == 'mismatched tag: line 1000001, column 5'
    # Its only copy of the text is the part up to the error, about 1 MB.
    assert peak - baseline < 8 * 1024 * 1024


@patch('builtins.open')
def test_upload_group_configuration_error_position_helper_failure(mock_open):
    """Should the position not be computed, the caller still gets a 1113 with the parser's own message."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']), \
            patch('wazuh.core.configuration.os.path.exists', return_value=True), \
            patch('wazuh.core.configuration._upload_error_position', side_effect=IndexError), \
            patch('wazuh.core.configuration.remove') as mock_remove:
        with pytest.raises(WazuhError) as exc:
            configuration.upload_group_configuration('default', '<agent_config><localfile><bogus>x')
    assert exc.value.message == 'XML syntax error: mismatched tag: line 3, column 2'
    mock_remove.assert_called_once_with('mock_tmp_file')


@pytest.mark.parametrize('content, words', [
    (r'<a>\<\>&lt;&gt;\<&lt;</a>',
     '<a>_custom_open_tag__custom_close_tag__custom_amp_lt__custom_amp_gt__custom_open_tag__custom_amp_lt_</a>'),
    (r'<a k="&lt;\>">\\<&amp;lt;&lt;\<</a>', None),
    (r'\<?xml version="1.0"?><a>&gt;&gt;\>\></a>', None),
])
@patch('builtins.open')
def test_upload_group_configuration_escape_substitution_single_pass(mock_open, content, words):
    """The escapes are replaced as one left-to-right pass, the assumption the error position relies on."""
    parsed = []

    def record_and_fail(text):
        parsed.append(text)
        raise ExpatError('stop')

    single_pass = configuration.AGENT_CONF_ESCAPE_REGEX.sub(
        lambda match: configuration._AGENT_CONF_PLACEHOLDER_OF[match.group()], content)
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')), \
            patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']), \
            patch('wazuh.core.configuration.os.path.exists', return_value=True), \
            patch('wazuh.core.configuration.parseString', side_effect=record_and_fail), \
            patch('wazuh.core.configuration.remove'):
        with pytest.raises(WazuhError, match='.* 1113 .*'):
            configuration.upload_group_configuration('default', content)
    assert parsed == [f'<root>\n{single_pass}\n</root>']
    if words is not None:
        assert single_pass == words


@pytest.mark.parametrize('content, expected', [
    pytest.param(('<?xml version="1.0" encoding="UTF-8"?>\n'
                  '<agent_config>\n'
                  '  <localfile><location>/tmp/x</location></localfile>\n'
                  '</agent_config>\n'),
                 ('  <agent_config>\n'
                  '    <localfile>\n'
                  '      <location>/tmp/x</location>\n'
                  '    </localfile>\n'
                  '  </agent_config>\n'),
                 id='declaration'),
    pytest.param(('\ufeff  <?xml version="1.0"?>\n'
                  '\n'
                  '<agent_config><localfile><location>y</location></localfile></agent_config>'),
                 ('  <agent_config>\n'
                  '    <localfile>\n'
                  '      <location>y</location>\n'
                  '    </localfile>\n'
                  '  </agent_config>\n'),
                 id='bom_declaration'),
    pytest.param(('<agent_config>\n'
                  '  <localfile><location>x\\<y \\> &lt;z&gt; q</location></localfile>\n'
                  '  <localfile><log_format k="&lt;v&gt;">syslog</log_format></localfile>\n'
                  '</agent_config>\n'),
                 ('  <agent_config>\n'
                  '    <localfile>\n'
                  '      <location>x\\<y \\> &lt;z&gt; q</location>\n'
                  '    </localfile>\n'
                  '    <localfile>\n'
                  '      <log_format k="&lt;v&gt;">syslog</log_format>\n'
                  '    </localfile>\n'
                  '  </agent_config>\n'),
                 id='escapes'),
    pytest.param(('<agent_config>\r\n'
                  '  <localfile>\r\n'
                  '    <location>a</location>\r\n'
                  '  </localfile>\r\n'
                  '</agent_config>\r\n'),
                 ('  <agent_config>\n'
                  '    <localfile>\n'
                  '      <location>a</location>\n'
                  '    </localfile>\n'
                  '  </agent_config>\n'),
                 id='crlf'),
])
def test_upload_group_configuration_valid_output_unchanged(tmp_path, content, expected):
    """A valid upload is written exactly as before: the expected texts come from the code before this check."""
    assert _upload_masked(tmp_path, content, sensitive_names=()) == expected


@patch('wazuh.core.configuration.common.wazuh_gid')
@patch('wazuh.core.configuration.common.wazuh_uid')
@patch('builtins.open')
@patch('wazuh.core.configuration.safe_move')
def test_upload_group_file(mock_safe_move, mock_open, mock_wazuh_uid, mock_wazuh_gid):
    with pytest.raises(WazuhError, match=".* 1710 .*"):
        configuration.upload_group_file('noexists', 'given', 'noexists')

    with patch('wazuh.core.configuration.os_path.exists', return_value=True):
        with pytest.raises(WazuhError, match=".* 1112 .*"):
            configuration.upload_group_file('default', [], 'agent.conf')

    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with patch('wazuh.core.configuration.tempfile.mkstemp', return_value=['mock_handle', 'mock_tmp_file']):
            with patch('wazuh.core.configuration._run_verify_agent_conf', return_value=(0, b'', False)):
                with patch('wazuh.core.utils.chown', side_effect=None):
                    with patch('wazuh.core.utils.chmod', side_effect=None):
                        assert configuration.upload_group_file('default',
                                                               "<agent_config>new_config</agent_config>",
                                                               'agent.conf') == \
                               'Agent configuration was successfully updated'

    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with pytest.raises(WazuhError, match=".* 1111 .*"):
            configuration.upload_group_file('default', [], 'a.conf')


MASK = '*****'
SECRET_NAMES = ('api_token', 'secret_key', 'access_key')
CURRENT_GROUP_CONF = """<agent_config os="Linux">
  <github>
    <api_auth>
      <org_name>acme</org_name>
      <api_token>gh-s3cr&amp;t"1</api_token>
    </api_auth>
  </github>
  <wodle name="aws-s3">
    <bucket type="cloudtrail">
      <name>first</name>
      <access_key>AK1</access_key>
      <secret_key>SK1</secret_key>
    </bucket>
    <bucket type="cloudtrail">
      <name>second</name>
      <access_key>AK2</access_key>
      <secret_key>SK2</secret_key>
    </bucket>
  </wodle>
</agent_config>
"""


def _upload_masked(tmp_dir, new_conf: str, current_conf: str = CURRENT_GROUP_CONF, sensitive_names=SECRET_NAMES):
    """Run upload_group_configuration on a real group directory and return the text it would install."""
    group_dir = tmp_dir / 'grp'
    group_dir.mkdir()
    if current_conf is not None:
        (group_dir / 'agent.conf').write_text(current_conf)
    written = []
    with patch('wazuh.core.common.SHARED_PATH', new=str(tmp_dir)), \
            patch('wazuh.core.common.OSSEC_TMP_PATH', new=str(tmp_dir)), \
            patch('wazuh.core.configuration._run_verify_agent_conf', return_value=(0, b'', False)), \
            patch('wazuh.core.configuration.common.wazuh_uid'), \
            patch('wazuh.core.configuration.common.wazuh_gid'), \
            patch('wazuh.core.configuration.safe_move',
                  side_effect=lambda src, *_args, **_kwargs: written.append(open(src).read())):
        configuration.upload_group_configuration('grp', new_conf, sensitive_names=sensitive_names, mask_text=MASK)
    return written[0]


def test_upload_group_configuration_restores_masked_secrets(tmp_path):
    """The text served masked and sent back unchanged keeps every secret; other edits are applied."""
    masked = (CURRENT_GROUP_CONF.replace('gh-s3cr&amp;t"1', MASK).replace('AK1', MASK).replace('SK1', MASK)
              .replace('AK2', MASK).replace('SK2', MASK).replace('acme', 'other-org')
              .replace('<api_token>', '<API_TOKEN>').replace('</api_token>', '</API_TOKEN>'))
    written = _upload_masked(tmp_path, masked)

    assert MASK not in written
    assert '<API_TOKEN>gh-s3cr&t"1</API_TOKEN>' in written
    assert '<org_name>other-org</org_name>' in written
    # Each repeated option gets the value at its own rank
    assert written.index('AK1') < written.index('SK1') < written.index('AK2') < written.index('SK2')
    assert written.index('<name>first</name>') < written.index('AK1') < written.index('<name>second</name>')


def test_upload_group_configuration_keeps_new_secrets(tmp_path):
    """A caller setting a real value stores it: only the mask is restored."""
    written = _upload_masked(tmp_path, CURRENT_GROUP_CONF.replace('gh-s3cr&amp;t"1', 'new-token')
                             .replace('AK1', MASK))
    assert '<api_token>new-token</api_token>' in written
    assert '<access_key>AK1</access_key>' in written


def test_upload_group_configuration_mask_in_comment_is_left(tmp_path):
    """A mask inside a comment is not an option: it is written as sent, and needs no counterpart."""
    written = _upload_masked(tmp_path, f'<agent_config>\n  <!-- <api_token>{MASK}</api_token> -->\n'
                                       '  <localfile><location>x</location></localfile>\n</agent_config>')
    assert f'<!-- <api_token>{MASK}</api_token> -->' in written


def test_upload_group_configuration_without_sensitive_names_stores_as_sent(tmp_path):
    """With no credential names given, nothing is restored."""
    written = _upload_masked(tmp_path, CURRENT_GROUP_CONF.replace('AK1', MASK), sensitive_names=())
    assert f'<access_key>{MASK}</access_key>' in written


@pytest.mark.parametrize('new_conf, current_conf, where', [
    # Moved to a block with other attributes
    (CURRENT_GROUP_CONF.replace('os="Linux"', 'os="Windows"').replace('gh-s3cr&amp;t"1', MASK), CURRENT_GROUP_CONF,
     'agent_config[os="Windows"]/github/api_auth/api_token'),
    # One more option at that place than the current file holds: which one is meant is not known
    (CURRENT_GROUP_CONF.replace('</wodle>', f'<bucket type="cloudtrail"><name>third</name><access_key>{MASK}'
                                            '</access_key></bucket></wodle>'), CURRENT_GROUP_CONF,
     'agent_config[os="Linux"]/wodle[name="aws-s3"]/bucket[type="cloudtrail"]/access_key'),
    # A new option, nothing to restore it from
    (f'<agent_config><github><api_auth><api_token>{MASK}</api_token></api_auth></github></agent_config>',
     CURRENT_GROUP_CONF, 'agent_config/github/api_auth/api_token'),
    # The current option is not a value
    (f'<agent_config><api_token>{MASK}</api_token></agent_config>',
     '<agent_config><api_token><x>1</x></api_token></agent_config>', 'agent_config/api_token'),
    # No current file
    (f'<agent_config><api_token>{MASK}</api_token></agent_config>', None, 'agent_config/api_token'),
    # A current file that cannot be read as XML
    (f'<agent_config><api_token>{MASK}</api_token></agent_config>', '<agent_config><api_token>',
     'agent_config/api_token'),
])
def test_upload_group_configuration_refuses_unmatched_mask(tmp_path, new_conf, current_conf, where):
    """A mask with no unambiguous counterpart is refused with 1133, naming its place; nothing is written or left."""
    with pytest.raises(WazuhError, match='.* 1133 .*') as exc:
        _upload_masked(tmp_path, new_conf, current_conf)
    assert exc.value.message.endswith(where)
    assert not [name for name in os.listdir(tmp_path) if name.startswith('api_tmp_file_')]
    if current_conf is not None:
        assert (tmp_path / 'grp' / 'agent.conf').read_text() == current_conf

@pytest.mark.parametrize('group_id', INVALID_GROUP_IDS)
@patch('wazuh.core.configuration.safe_move')
@patch('wazuh.core.configuration.tempfile.mkstemp')
@patch('wazuh.core.configuration._run_verify_agent_conf')
def test_upload_group_invalid_group_id(mock_check_output, mock_mkstemp, mock_safe_move, group_id):
    """Check that a group_id that is not a plain group name is rejected before anything is written or moved."""
    with patch('wazuh.core.common.SHARED_PATH', new=os.path.join(parent_directory, tmp_path, 'configuration')):
        with pytest.raises(WazuhError, match=".* 1722 .*"):
            configuration.upload_group_configuration(group_id, '<agent_config></agent_config>')
        with pytest.raises(WazuhError, match=".* 1722 .*"):
            configuration.upload_group_file(group_id, '<agent_config></agent_config>', 'agent.conf')
        with pytest.raises(WazuhError, match=".* 1722 .*"):
            configuration.upload_group_file(group_id, '<agent_config></agent_config>', 'other.conf')
    mock_mkstemp.assert_not_called()
    mock_check_output.assert_not_called()
    mock_safe_move.assert_not_called()


def test_get_active_configuration_reads_authd_pass_from_the_configuration_directory(tmp_path):
    """The enrollment password comes from common.AUTHD_PASS (the configuration directory), not from WAZUH_PATH/etc."""
    authd_pass = tmp_path / 'authd.pass'
    authd_pass.write_text('secret\n')

    with patch('wazuh.core.common.AUTHD_PASS', new=str(authd_pass)), \
            patch('wazuh.core.common.WAZUH_PATH', new='/nonexistent-home'), \
            patch('os.path.exists', return_value=True), \
            patch('wazuh.core.wazuh_socket.WazuhSocket.__init__', return_value=None), \
            patch('wazuh.core.wazuh_socket.WazuhSocket.send'), \
            patch('wazuh.core.wazuh_socket.WazuhSocket.close'), \
            patch('wazuh.core.wazuh_socket.WazuhSocket.receive',
                  return_value=b'ok {"auth": {"use_password": true}}'):
        result = configuration.get_active_configuration(component='auth', configuration='auth')

    assert result['authd.pass'] == 'secret'


@pytest.mark.parametrize("component, socket, socket_dir, rec_msg", [
    ('auth', 'auth.sock', 'sockets', 'ok {"auth": {"use_password": true}}'),
    ('auth', 'auth.sock', 'sockets', 'ok {"auth": {"use_password": false}}'),
    ('auth', 'auth.sock', 'sockets', 'ok {"auth": {"use_password": "yes"}}'),
    ('auth', 'auth.sock', 'sockets', 'ok {"auth": {}}'),
    ('request', 'remote.sock', 'sockets', {"error": 0, "data": {"enabled": "yes"}}),
    ('wazuh-manager-db', 'wdb.sock', 'sockets', {"error": 0, "data": {"enabled": "yes"}}),
    ('wmodules', 'wmodules.sock', 'sockets', 'ok {"wmodules": {"enabled": "yes"}}'),
])
@patch('builtins.open', mock_open(read_data='test_password'))
@patch('wazuh.core.wazuh_socket.create_wazuh_socket_message')
@patch('os.path.exists')
@patch('wazuh.core.common.WAZUH_PATH', new='/var/wazuh-manager')
def test_get_active_configuration(mock_exists, mock_create_wazuh_socket_message, component, socket,
                                  socket_dir, rec_msg):
    """This test checks the proper working of get_active_configuration function."""
    sockets_json_protocol = {'remote.sock', 'wdb.sock'}
    config = MagicMock()

    socket_class = "WazuhSocket" if socket not in sockets_json_protocol else "WazuhSocketJSON"
    with patch(f'wazuh.core.wazuh_socket.{socket_class}.close') as mock_close:
        with patch(f'wazuh.core.wazuh_socket.{socket_class}.send') as mock_send:
            with patch(f'wazuh.core.wazuh_socket.{socket_class}.__init__', return_value=None) as mock__init__:
                with patch(f'wazuh.core.wazuh_socket.{socket_class}.receive',
                           return_value=rec_msg.encode() if socket_class == "WazuhSocket" else rec_msg) as mock_receive:

                    result = configuration.get_active_configuration(component=component, configuration=config)
                    mock__init__.assert_called_with(f"/var/wazuh-manager/queue/{socket_dir}/{socket}")

                    if socket_class == "WazuhSocket":
                        mock_send.assert_called_with(f"getconfig {config}".encode())
                    else:  # socket_class == "WazuhSocketJSON"
                        mock_create_wazuh_socket_message.assert_called_with(
                            origin={'module': ANY}, command="getconfig", parameters={'section': config}
                        )
                        mock_send.assert_called_with(mock_create_wazuh_socket_message.return_value)

                    mock_receive.assert_called_once()
                    mock_close.assert_called_once()

                    if result.get('auth', {}).get('use_password') is True:
                        assert result.get('authd.pass') == 'test_password'
                    else:
                        assert 'authd.pass' not in result


@pytest.mark.parametrize('component, config, socket_exist, socket_class, expected_error, expected_id', [
    ('test_component', None, ANY, 'WazuhSocket', WazuhError, 1307),  # No configuration
    (None, 'test_config', ANY, 'WazuhSocket', WazuhError, 1307),  # No component
    ('test_component', 'test_config', ANY, 'WazuhSocket', WazuhError, 1101),  # Component not in components

    # Simple messages
    ('auth', 'auth', False, 'WazuhSocket', WazuhError, 1121),  # Socket does not exist
    ('auth', 'auth', True, 'WazuhSocket', WazuhInternalError, 1121),  # Error connecting with socket
    ('auth', 'auth', True, 'WazuhSocket', WazuhInternalError, 1118),  # Data could not be received

    # JSON messages
    ('request', 'global', False, 'WazuhSocketJSON', WazuhError, 1121),  # Socket does not exist
    ('request', 'global', True, 'WazuhSocketJSON', WazuhInternalError, 1121),  # Error connecting with socket
    ('request', 'global', True, 'WazuhSocketJSON', WazuhInternalError, 1118),  # Data could not be received
])
@patch('os.path.exists')
def test_get_active_configuration_ko(mock_exists, component, config, socket_exist, socket_class,
                                     expected_error, expected_id):
    """Test all raised exceptions"""
    mock_exists.return_value = socket_exist
    with patch(f'wazuh.core.wazuh_socket.{socket_class}.__init__',
               return_value=MagicMock() if expected_id == 1121 and socket_exist else None):
        with patch(f'wazuh.core.wazuh_socket.{socket_class}.send'):
            with patch(f'wazuh.core.wazuh_socket.{socket_class}.receive',
                       side_effect=ValueError if expected_id == 1118 else None,
                       return_value=b'test 1' if expected_id == 1116 else b'test No such file or directory'):
                with patch(f'wazuh.core.wazuh_socket.{socket_class}.close'):
                    with pytest.raises(expected_error, match=f'.* {expected_id} .*'):
                        configuration.get_active_configuration(component=component, configuration=config)
