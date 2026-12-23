# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute
# it and/or modify it under the terms of GPLv2


import hashlib
import io
import json
import socket
from unittest.mock import mock_open, patch

import maltiverse
import pytest

UNABLE_TO_CONNECT_SOCKET_ERROR_CODE = 6
SENDING_MESSAGE_SOCKET_ERROR_CODE = 7

response_example = {
    'blacklist': [
        {
            'description': 'Malicious IP',
            'source': 'Threat Intel Source 1',
            'external_references': [
                {
                    'source_name': 'mitre-attack',
                    'external_id': 'Some_id',
                    'url': 'some_url',
                    'description': 'something',
                }
            ],
        },
        {'description': 'Suspicious Domain', 'source': 'Threat Intel Source 2'},
    ],
    'type': 'ip',
    'creation_time': '2022-01-01T00:00:00Z',
    'modification_time': '2022-01-02T00:00:00Z',
}


def assert_expected_schema(response):
    """Assert that the response contains the expected schema fields."""
    list_of_fields = ['blacklist', 'type', 'creation_time', 'modification_time']
    for f in list_of_fields:
        assert f in response

@pytest.mark.parametrize(
    'example_ip', ['77.53.9.158', '2001:4860:4860::8888'],
)
def test_get_ip(example_ip):
    """Test the `ip_get` method of the Maltiverse class."""
    example_token = 'example_token'
    testing_maltiverse = maltiverse.Maltiverse(auth_token=example_token)

    with patch('maltiverse.requests.Session.get') as mock_get:
        mock_response = mock_get.return_value
        mock_response.json.return_value = response_example

        result = testing_maltiverse.ip_get(example_ip)
        assert_expected_schema(result)
        mock_get.assert_called_once_with(f'https://api.maltiverse.com/ip/{example_ip}')


def test_get_ip_encodes_path_breaking_characters_but_keeps_ipv6_colons():
    """Test `ip_get` percent-encodes path-breaking characters (defense in depth) without
    breaking IPv6 literals, which legitimately contain colons."""
    testing_maltiverse = maltiverse.Maltiverse(auth_token='example_token')

    with patch('maltiverse.requests.Session.get') as mock_get:
        mock_get.return_value.json.return_value = response_example
        testing_maltiverse.ip_get('2001:4860:4860::8888')
        mock_get.assert_called_once_with('https://api.maltiverse.com/ip/2001:4860:4860::8888')

    with patch('maltiverse.requests.Session.get') as mock_get:
        mock_get.return_value.json.return_value = response_example
        testing_maltiverse.ip_get('../admin/secret')
        mock_get.assert_called_once_with('https://api.maltiverse.com/ip/..%2Fadmin%2Fsecret')


def test_get_hostname():
    """Test the `hostname_get` method of the Maltiverse class."""
    example_token = 'example_token'
    example_hostname = 'paypal.com-information-update-activity-account.gq'
    testing_maltiverse = maltiverse.Maltiverse(auth_token=example_token)

    with patch('maltiverse.requests.Session.get') as mock_get:
        mock_response = mock_get.return_value
        mock_response.json.return_value = response_example

        result = testing_maltiverse.hostname_get(example_hostname)
        assert_expected_schema(result)
        mock_get.assert_called_once_with(f'https://api.maltiverse.com/hostname/{example_hostname}')


@pytest.mark.parametrize('hostname, expected_url', [
    # path traversal: percent-encoded, not resolved into a different path
    ('../admin/secret', 'https://api.maltiverse.com/hostname/..%2Fadmin%2Fsecret'),
    # query-string injection: percent-encoded, not interpreted as query syntax
    ('foo?x=1&evil_param=injected', 'https://api.maltiverse.com/hostname/foo%3Fx%3D1%26evil_param%3Dinjected'),
])
def test_get_hostname_encodes_path_breaking_characters(hostname, expected_url):
    """Test `hostname_get` percent-encodes characters that would otherwise change the request's
    path or add query parameters, even when called directly (defense in depth)."""
    testing_maltiverse = maltiverse.Maltiverse(auth_token='example_token')

    with patch('maltiverse.requests.Session.get') as mock_get:
        mock_get.return_value.json.return_value = response_example
        testing_maltiverse.hostname_get(hostname)
        mock_get.assert_called_once_with(expected_url)


def test_get_url():
    """Test the `url_get` method of the Maltiverse class."""
    example_token = 'example_token'
    example_url = 'http://assocolours.com/mu/i/LoginVerification.php'
    example_urlchecksum = hashlib.sha256(example_url.encode('utf-8')).hexdigest()
    testing_maltiverse = maltiverse.Maltiverse(auth_token=example_token)

    with patch('maltiverse.requests.Session.get') as mock_get:
        mock_response = mock_get.return_value
        mock_response.json.return_value = response_example

        result = testing_maltiverse.url_get(example_urlchecksum)
        assert_expected_schema(result)
        mock_get.assert_called_once_with(f'https://api.maltiverse.com/url/{example_urlchecksum}')


@pytest.mark.parametrize(
    'algorithm, mock_path',
    [
        ('md5', 'maltiverse.Maltiverse.sample_get_by_md5'),
        ('sha1', 'maltiverse.Maltiverse.sample_get_by_sha1'),
    ],
)
def test_get_sample(algorithm, mock_path):
    """Test that the `sample_get` method uses the correct algorithm."""
    example_token = 'example_token'
    testing_maltiverse = maltiverse.Maltiverse(auth_token=example_token)
    with patch(mock_path) as mock_lambda:
        mock_lambda.return_value = response_example

        result = testing_maltiverse.sample_get('', algorithm)

        mock_lambda.assert_called_once()
        assert_expected_schema(result)


def test_get_by_md5():
    """Test the `sample_get_by_md5` method of the Maltiverse class."""
    example_token = 'example_token'
    example_sample = 'someSample'
    testing_maltiverse = maltiverse.Maltiverse(auth_token=example_token)

    with patch('maltiverse.requests.Session.get') as mock_get:
        mock_response = mock_get.return_value
        mock_response.json.return_value = response_example

        result = testing_maltiverse.sample_get_by_md5(example_sample)
        assert_expected_schema(result)
        mock_get.assert_called_once_with(f'https://api.maltiverse.com/sample/md5/{example_sample}')


def test_get_by_sha1():
    """Test the `sample_get_by_sha1` method of the Maltiverse class."""
    example_token = 'example_token'
    example_sample = 'someSample'
    testing_maltiverse = maltiverse.Maltiverse(auth_token=example_token)

    with patch('maltiverse.requests.Session.get') as mock_get:
        mock_response = mock_get.return_value
        mock_response.json.return_value = response_example

        result = testing_maltiverse.sample_get_by_sha1(example_sample)
        assert_expected_schema(result)
        mock_get.assert_called_once_with(f'https://api.maltiverse.com/sample/sha1/{example_sample}')


@pytest.mark.parametrize('url,expected', [
    ('http://example.com', True),
    ('https://example.com:8080', True),
    ('https://api.maltiverse.com', True),
    ('http://example.com/<script>', False),
    ('https://192.168.0.1:invalid', False),
    ('malformed://example.com', False),
    ('http://', False),
    ('https://user:some]password[@host.com', False),
    ('https://user:some%5Dpassword%5B@host.com', False)
])
def test_is_valid_url(url, expected):
    """Test the `test_is_valid_url` function works as expected."""
    result = maltiverse.is_valid_url(url)
    assert result == expected


@pytest.mark.parametrize('hostname, expected', [
    ('example.com', True),
    ('sub.example-1.co', True),
    ('localhost', True),
    ('paypal.com-information-update-activity-account.gq', True),
    ('../admin/secret', False),
    ('foo?x=1&evil_param=injected', False),
    ('/etc/passwd', False),
    ('-bad.com', False),
    ('bad-.com', False),
    ('evil.com#frag', False),
    ('evil.com:8080', False),
    ('', False),
    ('a' * 64 + '.com', False),
    (None, False),
])
def test_is_valid_hostname(hostname, expected):
    """Test the `is_valid_hostname` function rejects anything that could change the request path
    or add query parameters when built into the Maltiverse API URL."""
    assert maltiverse.is_valid_hostname(hostname) == expected


@pytest.mark.parametrize('number_of_arguments', [1, 2, 3])
def test_main_exit_with_invalid_number_of_arguments(number_of_arguments):
    """Test that the `main` function exits with the expected code for an invalid number of arguments."""
    with patch('builtins.open', mock_open()):
        with pytest.raises(SystemExit) as excinfo:
            maltiverse.main(list(range(0, number_of_arguments)))

    assert excinfo.value.code == 2


def test_main_enables_debug():
    """Test that the `main` function enables debug mode when 'debug' argument is present."""
    with patch('builtins.open', mock_open()), patch('maltiverse.process_args'):
        maltiverse.main(['a', 'b', 'c', 'd', 'debug'])

    assert maltiverse.debug_enabled
    maltiverse.debug_enabled = False


@pytest.mark.parametrize(
    'invalid_url',
    [
        'example.com',  # Missing schema
        'http://',  # Missing hostname
        ':8080/path',  # Missing netloc
    ],
)
def test_process_args_exit_with_invalid_hook_url(invalid_url):
    """Test that the `process_args` function exits with the expected code for an invalid hook URL."""
    with pytest.raises(SystemExit) as excinfo:
        maltiverse.process_args(['a', 'b', 'c', invalid_url])

    assert excinfo.value.code == 5


def test_load_alert():
    """Test that the `load_alert` function returns the contents of the file as a dictionary."""
    alert_data = {'key': 'value'}
    file_path = 'alert.json'

    with patch('builtins.open', create=True) as mock_open:
        mock_file = mock_open.return_value.__enter__.return_value
        mock_file.read.return_value = json.dumps(alert_data)

        result = maltiverse.load_alert(file_path)

    assert result == alert_data
    mock_open.assert_called_once_with(file_path)


def test_load_alert_exit_with_invalid_file():
    """Test that the `load_alert` function exits with the expected code for an invalid file path."""
    invalid_file_path = 'idontexists.txt'

    with pytest.raises(SystemExit) as excinfo:
        maltiverse.load_alert(invalid_file_path)

    assert excinfo.value.code == 3


def test_load_alert_exit_with_invalid_file_content():
    """Test that the `load_alert` function exits with the expected code for invalid file content."""
    file_path = 'somepath'

    with pytest.raises(SystemExit) as excinfo, patch('builtins.open') as mock_open:
        mock_file = mock_open.return_value.__enter__.return_value
        mock_file.read.return_value = 'invalid json'

        maltiverse.load_alert(file_path)

    assert excinfo.value.code == 4


@pytest.mark.parametrize(
    'data, expected_call',
    [
        (
            {
                'syscheck': {'md5_after': 'some'},
                'id': 'some',
            },
            'maltiverse.Maltiverse.sample_get_by_md5',
        ),
        (
            {
                'syscheck': {'sha1_after': 'some'},
                'id': 'some',
            },
            'maltiverse.Maltiverse.sample_get_by_sha1',
        ),
        ({'data': {'srcip': '8.8.8.8'}, 'id': 'some'}, 'maltiverse.Maltiverse.ip_get'),
        (
            {'data': {'hostname': 'somehostname'}, 'id': 'some'},
            'maltiverse.Maltiverse.hostname_get',
        ),
        ({'data': {'url': 'someurl'}, 'id': 'some'}, 'maltiverse.Maltiverse.url_get'),
    ],
)
def test_request_maltiverse_info_make_expected_calls(data, expected_call):
    """Test that the `request_maltiverse_info` function makes the expected API calls."""
    example_token = 'example_token'
    testing_maltiverse = maltiverse.Maltiverse(example_token)

    with patch('maltiverse.maltiverse_alert') as alert_mock, patch(expected_call) as call_mock:
        alert_mock.return_value = {}
        result = maltiverse.request_maltiverse_info(data, testing_maltiverse)

    assert len(result) == 1
    call_mock.assert_called_once()


@pytest.mark.parametrize(
    'alert, expected', [({}, 0), ({'syscheck': {}}, 0), ({'syscheck': {'md5_after': '1'}, 'id': '1'}, 1)]
)
def test_get_md5_in_alert(alert, expected):
    """Test the function that extracts MD5-related information from an alert."""
    example_token = 'example_token'
    testing_maltiverse = maltiverse.Maltiverse(example_token)

    with patch('maltiverse.maltiverse_alert') as alert_mock:
        alert_mock.return_value = {}
        result = maltiverse.get_md5_in_alert(alert, testing_maltiverse)

    assert len(result) == expected


@pytest.mark.parametrize(
    'alert, expected', [({}, 0), ({'syscheck': {}}, 0), ({'syscheck': {'sha1_after': '1'}, 'id': '1'}, 1)]
)
def test_get_sha1_in_alert(alert, expected):
    """Test the function that extracts SHA-1-related information from an alert."""
    example_token = 'example_token'
    testing_maltiverse = maltiverse.Maltiverse(example_token)

    with patch('maltiverse.maltiverse_alert') as alert_mock:
        alert_mock.return_value = {}
        result = maltiverse.get_sha1_in_alert(alert, testing_maltiverse)

    assert len(result) == expected


@pytest.mark.parametrize(
    'alert, is_private, is_loopback, is_reserved, expected',
    [
        ({}, True, True, True, 0),
        ({'data': {}}, True, True, True, 0),
        ({'data': {}}, False, False, False, 0),
        ({'data': {'srcip': '8.8.8.8'}}, True, True, True, 0),
        ({'data': {'srcip': '8.8.8.8'}}, True, False, True, 0),
        ({'data': {'srcip': '8.8.8.8'}, 'id': '1'}, False, False, False, 1),
        ({'data': {'srcip': '2001:4860:4860::8888'}, 'id': '2'}, False, False, False, 1),
        ({'data': {'srcip': '::1'}, 'id': '3'}, False, True, False, 0),  # loopback IPv6
        ({'data': {'srcip': 'fc00::1'}, 'id': '4'}, True, False, False, 0),  # private IPv6
        ({'data': {'srcip': '100::1'}, 'id': '5'}, False, False, True, 0),  # reserved IPv6
    ],
)
def test_get_source_ip_in_alert(alert, is_private, is_loopback, is_reserved, expected):
    """Test the function responsible for extracting source IP-related information from an alert.

    Private, loopback, and reserved IP addresses are excluded from enrichment by Maltiverse.
    """
    example_token = 'example_token'
    testing_maltiverse = maltiverse.Maltiverse(example_token)

    with patch('maltiverse.maltiverse_alert') as alert_mock, patch('ipaddress.ip_address') as ip_mock, patch(
        'maltiverse.requests.Session.get'
    ) as mock_get:
        alert_mock.return_value = {}
        ip_mock_instance = ip_mock.return_value
        ip_mock_instance.is_private = is_private
        ip_mock_instance.is_loopback = is_loopback
        ip_mock_instance.is_reserved = is_reserved

        mock_response = mock_get.return_value
        mock_response.json.return_value = response_example

        result = maltiverse.get_source_ip_in_alert(alert, testing_maltiverse)

    assert len(result) == expected


@pytest.mark.parametrize(
    'alert, expected', [({}, 0), ({'data': {}}, 0), ({'data': {'hostname': 'somehostname'}, 'id': 1}, 1)]
)
def test_get_hostname_in_alert(alert, expected):
    """Test the function that extracts hostname-related information from an alert."""
    example_token = 'example_token'
    testing_maltiverse = maltiverse.Maltiverse(example_token)

    with patch('maltiverse.maltiverse_alert') as alert_mock:
        alert_mock.return_value = {}
        result = maltiverse.get_hostname_in_alert(alert, testing_maltiverse)

    assert len(result) == expected


@pytest.mark.parametrize('hostname', ['../admin/secret', 'foo?x=1&evil_param=injected', '/etc/passwd'])
def test_get_hostname_in_alert_rejects_malicious_hostname(hostname):
    """Test get_hostname_in_alert rejects a malformed hostname before ever calling the Maltiverse
    API -- no request is sent at all for a path-traversal or query-injection hostname."""
    testing_maltiverse = maltiverse.Maltiverse('example_token')
    alert = {'data': {'hostname': hostname}, 'id': 1}

    with patch('maltiverse.requests.Session.get') as mock_get:
        result = maltiverse.get_hostname_in_alert(alert, testing_maltiverse)

    assert result == []
    mock_get.assert_not_called()


def test_get_hostname_in_alert_still_works_for_a_legitimate_hostname():
    """Test get_hostname_in_alert still queries the API normally for a well-formed hostname."""
    testing_maltiverse = maltiverse.Maltiverse('example_token')
    alert = {'data': {'hostname': 'example.com'}, 'id': 1}

    with patch('maltiverse.requests.Session.get') as mock_get, \
            patch('maltiverse.maltiverse_alert') as alert_mock:
        mock_get.return_value.json.return_value = response_example
        alert_mock.return_value = {}
        result = maltiverse.get_hostname_in_alert(alert, testing_maltiverse)

    mock_get.assert_called_once_with('https://api.maltiverse.com/hostname/example.com')
    assert len(result) == 1


@pytest.mark.parametrize('alert, expected', [({}, 0), ({'data': {}}, 0), ({'data': {'url': 'someurl'}, 'id': 1}, 1)])
def test_get_url_in_alert(alert, expected):
    """Test the function that extracts URL-related information from an alert."""
    example_token = 'example_token'
    testing_maltiverse = maltiverse.Maltiverse(example_token)

    with patch('maltiverse.maltiverse_alert') as alert_mock:
        alert_mock.return_value = {}
        result = maltiverse.get_url_in_alert(alert, testing_maltiverse)

    assert len(result) == expected


@pytest.mark.parametrize(
    'ecs_type, expected',
    [
        ('ip', 'ipv4-addr'),
        ('hostname', 'domain-name'),
        ('sample', 'file'),
        ('url', 'url'),
    ],
)
def test_match_ecs_type(ecs_type, expected):
    """Test that the `match_ecs_type` function correctly maps Maltiverse types to ECS types."""
    assert expected == maltiverse.match_ecs_type(ecs_type)


@pytest.mark.parametrize(
    'data, expected',
    [
        ({'classification': 'malicious', 'blacklist': [1, 2]}, 'High'),
        ({'classification': 'malicious', 'blacklist': [1]}, 'Medium'),
        ({'classification': 'suspicious', 'blacklist': [1, 2]}, 'Medium'),
        ({'classification': 'neutral', 'blacklist': [1, 2]}, 'Low'),
        ({'classification': 'neutral', 'blacklist': []}, 'None'),
        ({'classification': 'whitelist', 'blacklist': [1, 2]}, 'Low'),
        ({'classification': 'whitelist', 'blacklist': []}, 'None'),
        ({}, 'Not Specified'),
    ],
)
def test_get_ioc_confidence(data, expected):
    """Test the `get_ioc_confidence` function to ensure correct confidence ratings are returned."""
    assert expected == maltiverse.get_ioc_confidence(data)


@pytest.mark.parametrize(
    'msg,agent,expected',
    [
        ('msg', {}, '1:maltiverse:"msg"'),
        ('msg', {'id': '000', 'name': 'Agent1', 'ip': '192.168.0.1'}, '1:maltiverse:"msg"'),
        ('msg', {'id': '001', 'name': 'Agent1', 'ip': '192.168.0.1'}, '1:[001] (Agent1) 192.168.0.1->maltiverse:"msg"'),
    ],
)
def test_send_event(msg, agent, expected):
    """Test sending an event to a specific agent."""
    with patch('maltiverse.socket.socket') as mock_socket:
        maltiverse.send_event(msg, agent)

    mock_socket.assert_called_with(socket.AF_UNIX, socket.SOCK_DGRAM)
    mock_socket.return_value.connect.assert_called_once_with(maltiverse.SOCKET_ADDR)
    mock_socket.return_value.send.assert_called_with(expected.encode())
    mock_socket.return_value.close.assert_called()


@pytest.mark.parametrize(
    'error_code, expected_exit_code',
    [
        (111, UNABLE_TO_CONNECT_SOCKET_ERROR_CODE),
        (90, SENDING_MESSAGE_SOCKET_ERROR_CODE),
    ],
)
def test_send_event_exits_when_socket_exception_raised(error_code, expected_exit_code):
    """Test `send_event` function exits with the expected code when socket methods raise an exception.

    Parameters
    ----------
    error_code : int
        Error code number for the socket error to be raised.
    expected_exit_code : int
        Error code number for the expected exit exception.
    """
    test_msg = {}
    error = socket.error()
    error.errno = error_code

    with patch('maltiverse.socket.socket') as mock_socket:
        mock_socket.side_effect = error
        with pytest.raises(SystemExit) as e:
            maltiverse.send_event(test_msg)
        assert e.value.code == expected_exit_code


def test_maltiverse_alert():
    """Test that maltiverse_alert generates the expected alert dictionary."""
    example_ioc_dict = response_example
    example_alert_id = 123
    example_ioc_name = 'some_name'

    expected_result = {
        'integration': 'maltiverse',
        'alert_id': example_alert_id,
        'maltiverse': {'source': response_example},
        'threat': {
            'indicator': {
                'name': example_ioc_name,
                'type': 'ipv4-addr',
                'ip': example_ioc_name,
                'description': 'Malicious IP, Suspicious Domain',
                'provider': 'Threat Intel Source 1, Threat Intel Source 2',
                'first_seen': '2022-01-01T00:00:00Z',
                'modified_at': '2022-01-02T00:00:00Z',
                'last_seen': '2022-01-02T00:00:00Z',
                'confidence': 'Not Specified',
                'sightings': 2,
                'reference': f'https://maltiverse.com/ip/{example_ioc_name}',
            },
            'software': {'id': 'Some_id', 'reference': 'some_url', 'name': 'something'},
        },
    }

    result = maltiverse.maltiverse_alert(example_alert_id, example_ioc_dict, example_ioc_name)

    assert result == expected_result


def test_maltiverse_alert_does_not_include_sources():
    """Test that maltiverse_alert excludes the maltiverse source when include_full_source is False."""
    example_ioc_dict = response_example
    example_alert_id = 123
    example_ioc_name = 'some_name'

    result = maltiverse.maltiverse_alert(
        example_alert_id, example_ioc_dict, example_ioc_name, include_full_source=False
    )
    assert 'maltiverse' not in result


@pytest.mark.parametrize(
    'ioc,expected',
    [
        # Process the mitre information
        (
            {
                'blacklist': [
                    {
                        'external_references': [
                            {
                                'external_id': 'Something',
                                'url': 'some_url',
                                'description': '',
                                'source_name': 'mitre-attack',
                            }
                        ]
                    }
                ]
            },
            {'software': {'id': 'Something', 'reference': 'some_url', 'name': ''}},
        ),
        # Skips the mitre information due to the source name
        (
            {
                'blacklist': [
                    {
                        'external_references': [
                            {
                                'external_id': 'Something',
                                'url': 'some_url',
                                'description': '',
                                'source_name': 'something',
                            }
                        ]
                    }
                ]
            },
            {},
        ),
        # Skips the mitre information due to the external_id name
        (
            {
                'blacklist': [
                    {
                        'external_references': [
                            {
                                'external_id': 'something',
                                'url': 'some_url',
                                'description': '',
                                'source_name': 'mitre-attack',
                            }
                        ]
                    }
                ]
            },
            {},
        ),
        # Skips the mitre information due to being an empty dict
        ({}, {}),
    ],
)
def test_get_mitre_information(ioc, expected):
    """Test that get_mitre_information extracts the expected mitre information from the IOC dictionary."""
    result = maltiverse.get_mitre_information(ioc)

    assert result == expected


def test_debug():
    """Test the correct execution of the debug function, writing the expected log when debug mode enabled."""
    example_msg = 'some message'

    with patch('maltiverse.debug_enabled', return_value=True), patch(
        'maltiverse.open', mock_open()
    ) as open_mock, patch('maltiverse.LOG_FILE', return_value='integrations.log') as log_file:
        maltiverse.debug(example_msg)
        open_mock.assert_called_with(log_file, 'a')
        open_mock().write.assert_called_with(f'{example_msg}\n')


@pytest.mark.parametrize(
    'credentials, expected',
    [
        ('{"api_key":"KEY","hook_url":"https://hooks.example/HOOK"}\n', ['KEY', 'https://hooks.example/HOOK']),
        ('{"api_key":"KEY \\"1\\"","hook_url":""}\n', ['KEY "1"', '']),
        ('', ['', '']),
    ],
)
def test_load_credentials_from_stdin(credentials, expected):
    """Test that empty API key and hook URL arguments are completed from the standard input."""
    args = ['maltiverse.py', '/tmp/maltiverse-1-2.alert', '', '', 'debug', '/tmp/maltiverse-1-2.options', '10', '3']
    with patch('sys.stdin', io.StringIO(credentials)):
        assert maltiverse.load_credentials(args) == [*args[:2], *expected, *args[4:]]


@pytest.mark.parametrize(
    'args',
    [
        ['maltiverse.py', '/tmp/maltiverse-1-2.alert', 'KEY', 'https://hooks.example/HOOK', '', '', '10', '3'],
        ['maltiverse.py', '/tmp/maltiverse-1-2.alert', 'KEY', '', '', '', '10', '3'],
        ['maltiverse.py', '/tmp/maltiverse-1-2.alert', '', 'https://hooks.example/HOOK', '', '', '10', '3'],
        ['maltiverse.py', '/tmp/maltiverse-1-2.alert'],
    ],
)
def test_load_credentials_from_arguments(args):
    """Test that the standard input is not read when the arguments include credentials or are incomplete."""
    with patch('sys.stdin') as stdin:
        assert maltiverse.load_credentials(args) == args
        stdin.readline.assert_not_called()
