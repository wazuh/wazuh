# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import copy
from unittest.mock import patch

import pytest

import api.constants
from api import configuration, api_exception

custom_api_configuration = {
    "host": ["0.0.0.0", "::"],
    "port": 55000,
    "max_upload_size": 10485760,
    "auth_context_max_payload_size": 65536,
    "authentication_pool_size": 2,
    "https": {
        "enabled": True,
        "key": "manager.key",
        "cert": "manager.crt",
        "use_ca": False,
        "ca": "rootCA.pem",
        "ssl_ciphers": "ECDHE+AESGCM:!kRSA"
    },
    "logs": {
        "level": "info",
        "format": "plain"
    },
    "cors": {
        "enabled": False,
        "source_route": "*",
        "expose_headers": "*",
        "allow_headers": "*",
        "allow_credentials": False,
    },
    "access": {
        "max_login_attempts": 50,
        "block_time": 300,
        "max_request_per_minute": 300
    },
    "upload_configuration": {
        "agents": {
            "allow_higher_versions": {
                "allow": True
            }
        },
        "indexer": {
            "allow": True
        }
    }
}

custom_incomplete_configuration = {
    "logs": {
        "level": "DEBUG"
    }
}


def check_config_values(config, read_config, default_config):
    for k in default_config.keys() - read_config.keys():
        if isinstance(default_config[k], str):
            assert config[k].lower() == default_config[k].lower()
        elif isinstance(default_config[k], dict):
            check_config_values(config[k], read_config.get(k, {}), default_config[k])
        else:
            assert config[k] == default_config[k]


@pytest.mark.parametrize('read_config', [
    {},
    configuration.default_api_configuration,
    custom_api_configuration,
    custom_incomplete_configuration
])
@patch('os.path.exists', return_value=True)
@patch('builtins.open')
def test_read_configuration(mock_open, mock_exists, read_config):
    """ Tests reading different API configurations."""
    with patch('api.configuration.yaml.safe_load') as m:
        m.return_value = copy.deepcopy(read_config)
        config = configuration.read_yaml_config()
        # Currently we only add SSL path to HTTPS options
        for section, subsection in [('https', 'key'), ('https', 'cert'), ('https', 'ca')]:
            config[section][subsection] = config[section][subsection].replace(f'{api.constants.CERTS_PATH}/', '')

        # SSL paths (key, cert, ca) and the OpenSSL cipher list must preserve their original case
        if 'https' in read_config and 'ca' in read_config['https']:
            assert config['https']['ca'] == read_config['https']['ca']
        if 'https' in read_config and 'ssl_ciphers' in read_config['https']:
            assert config['https']['ssl_ciphers'] == read_config['https']['ssl_ciphers']

        check_config_values(config, {}, read_config)

        # values not present in the read user configuration will be filled with default values
        check_config_values(config, read_config, configuration.default_api_configuration)


@pytest.mark.parametrize('config', [
    {'invalid_key': 'value'},
    {'host': 1234},
    {'port': 'invalid_type'},
    {'drop_privileges': True},  # removed in 5.0: only -r keeps root
    {'max_upload_size': 'invalid_type'},
    {'auth_context_max_payload_size': 'invalid_type'},
    {'auth_context_max_payload_size': 0},
    {'auth_context_max_payload_size': 2097152},
    {'authentication_pool_size': 'invalid_type'},
    {'authentication_pool_size': 0},
    {'authentication_pool_size': 100},
    {'https': {'enabled': 'invalid_type'}},
    {'https': {'key': 12345}},
    {'https': {'cert': 12345}},
    {'https': {'use_ca': 12345}},
    {'https': {'ca': 12345}},
    {'https': {'ssl_cipher': 12345}},
    {'https': {'invalid_subkey': 'value'}},
    {'logs': {'level': 12345}},
    {'logs': {'path': 12345}},
    {'logs': {'format': 12345}},
    {'logs': {'invalid_subkey': 'value'}},
    {'cors': {'enabled': 'invalid_type'}},
    {'cors': {'source_route': 12345}},
    {'cors': {'source_route': [12345]}},
    {'cors': {'expose_headers': 12345}},
    {'cors': {'allow_headers': 12345}},
    {'cors': {'allow_credentials': 12345}},
    {'cors': {'invalid_subkey': 'value'}},
    {'access': {'max_login_attempts': 'invalid_type'}},
    {'access': {'block_time': 'invalid_type'}},
    {'access': {'max_request_per_minute': 'invalid_type'}},
    {'access': {'invalid_subkey': 'invalid_type'}},
    {'agents': {'allow_higher_versions': {'allow': True}}},
    {'indexer': {'allow': True}},
])
@patch('os.path.exists', return_value=True)
def test_read_wrong_configuration(mock_exists, config):
    """Verify that expected exceptions are raised when incorrect configuration"""
    with patch('api.configuration.yaml.safe_load') as m:
        with pytest.raises(api_exception.APIError, match=r'\b2004\b'):
            configuration.read_yaml_config()

        with patch('builtins.open'):
            m.return_value = config
            with pytest.raises(api_exception.APIError, match=r'\b2000\b'):
                configuration.read_yaml_config()


def test_read_wrong_configuration_names_the_file(tmp_path):
    """Error 2000 names the file that was read, not a placeholder."""
    config_file = tmp_path / 'my-api.yaml'
    config_file.write_text('invalid_option: 1\n')

    with pytest.raises(api_exception.APIError, match=r'\b2000\b') as exc_info:
        configuration.read_yaml_config(config_file=str(config_file))

    assert f'({config_file})' in str(exc_info.value)
    assert 'WAZUH_PATH' not in str(exc_info.value)


def test_read_yaml_config_keeps_default_conf(tmp_path):
    """The file is merged into a copy of `default_conf`, which keeps the defaults."""
    security_file = tmp_path / 'security.yaml'
    security_file.write_text('auth_token_exp_timeout: 1300\nrbac_mode: black\n')
    default_conf = {'auth_token_exp_timeout': 900, 'rbac_mode': 'white'}

    with patch('api.configuration.SECURITY_CONFIG_PATH', str(security_file)):
        config = configuration.read_yaml_config(config_file=str(security_file), default_conf=default_conf)

    assert config == {'auth_token_exp_timeout': 1300, 'rbac_mode': 'black'}
    assert default_conf == {'auth_token_exp_timeout': 900, 'rbac_mode': 'white'}


@pytest.mark.parametrize('config, expected_msg', [
    ({}, False),
    ({'cache': {}}, False),
    ({'cache': {'enabled': True}}, True),
    ({'cache': {'enabled': False}}, False)
])
@patch('os.path.exists', return_value=True)
def test_read_cache_configuration(mock_exists, config, expected_msg):
    """Verify that expected warning is logged when reading the cace API option configuration"""
    with patch('api.configuration.yaml.safe_load') as m, patch('logging.Logger.warning') as mock_logger, \
            patch('builtins.open'):
        m.return_value = config
        configuration.read_yaml_config()


def test_fill_dict():
    """Verify that the function `fill_dict` returns a valid updated API configuration based on the user one."""
    user_configuration = {
        'port': 55555,
        'https': {
            'use_ca': True
        }
    }

    updated_configuration = configuration.fill_dict(configuration.default_api_configuration, user_configuration,
                                                    configuration.api_config_schema)
    # Assert that the user configuration has been applied
    assert updated_configuration['port'] == user_configuration['port']
    assert updated_configuration['https']['use_ca'] == user_configuration['https']['use_ca']

    # Revert the custom user values to check if the rest had been set to default values
    updated_configuration['port'] = configuration.default_api_configuration['port']
    updated_configuration['https']['use_ca'] = configuration.default_api_configuration['https']['use_ca']

    assert updated_configuration == configuration.default_api_configuration


def test_fill_dict_exceptions():
    """Verify that invalid user configurations will raise the expected exception."""
    with pytest.raises(api_exception.APIError, match="2000 .*"):
        configuration.fill_dict(configuration.default_api_configuration, {"invalid": "configuration"},
                                configuration.api_config_schema)
