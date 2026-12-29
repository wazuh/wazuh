# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

with patch('wazuh.core.common.wazuh_uid'):
    with patch('wazuh.core.common.wazuh_gid'):
        from wazuh.core import enrollment_token
        from wazuh.core.exception import WazuhError, WazuhInternalError, WazuhException, WazuhResourceNotFound

TOKEN_ID = 'AAECAwQFBgcICQoLDA0ODw'
# What authd's `token_create` answers (os_auth/src/enrollment_token_store.c, etoken_store_create()).
CREATED = {'token': 'eyJ2ZXIiOjF9', 'id': TOKEN_ID, 'adr': 'wazuh-master', 'expires': 1700003600, 'pin_hex': 'ab' * 32}
# One `token_list` record (etoken_store_list()): never the token text, never the secret.
LISTED = {'id': TOKEN_ID, 'adr': 'wazuh-master', 'created': 1700000000, 'expires': 1700003600, 'max_uses': 0,
          'uses': 2, 'revoked': 0, 'credential': 1, 'description': None}


@pytest.mark.parametrize('kwargs, expected_arguments', [
    # Only the address: authd applies its own defaults (30 days, unlimited uses, credential, pin).
    ({'address': 'wazuh-master'}, {'address': 'wazuh-master'}),
    # Every option: the ttl travels in seconds, the flags only when set.
    ({'address': 'wazuh-master', 'port': 1517, 'prefix': '/wazuh-manager/', 'ttl': '2h', 'max_uses': 3,
      'description': 'web tier', 'embed_ca': True, 'no_credential': True},
     {'address': 'wazuh-master', 'port': 1517, 'prefix': '/wazuh-manager/', 'ttl': 7200, 'max_uses': 3,
      'description': 'web tier', 'embed_ca': True, 'no_credential': True}),
    # Plain seconds are a timeframe too; false flags are not sent.
    ({'address': '10.0.0.5', 'ttl': '90', 'embed_ca': False, 'no_credential': False},
     {'address': '10.0.0.5', 'ttl': 90}),
])
@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_create_token(mock_socket, kwargs, expected_arguments):
    """create_token() sends authd exactly the `token_create` the CLI would, and normalizes the answer."""
    mock_socket.return_value.receive.return_value = dict(CREATED)

    result = enrollment_token.create_token(**kwargs)

    mock_socket.return_value.send.assert_called_once_with({'function': 'token_create', 'arguments': expected_arguments})
    mock_socket.return_value.close.assert_called_once()
    assert result == {'token': CREATED['token'], 'id': TOKEN_ID, 'address': 'wazuh-master',
                      'expires': datetime(2023, 11, 14, 23, 13, 20, tzinfo=timezone.utc), 'pin_hex': CREATED['pin_hex']}


@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_create_token_invalid_ttl(mock_socket):
    """A ttl that is not a timeframe is refused before authd is asked."""
    with pytest.raises(WazuhError, match='.* 1411 .*'):
        enrollment_token.create_token('wazuh-master', ttl='soon')

    mock_socket.return_value.send.assert_not_called()


@pytest.mark.parametrize('ttl', ['3651d', '315360001', '99999999999999999999d'])
@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_create_token_ttl_above_the_ceiling(mock_socket, ttl):
    """A lifetime past what a token's expiry can hold is refused here, not on the socket.

    Python's integers have no ceiling of their own, so without this the request would carry a number
    authd has to refuse as well -- and a caller would read a refusal that travelled through a socket
    instead of "not a valid timeframe".
    """
    with pytest.raises(WazuhError, match='.* 1411 .*'):
        enrollment_token.create_token('wazuh-master', ttl=ttl)

    mock_socket.return_value.send.assert_not_called()


@pytest.mark.parametrize('ttl', ['0', '0d'])
@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_create_token_ttl_zero_is_sent(mock_socket, ttl):
    """A lifetime of 0 is authd's to read (its default), so it travels as 0."""
    mock_socket.return_value.receive.return_value = dict(CREATED)

    enrollment_token.create_token('wazuh-master', ttl=ttl)

    mock_socket.return_value.send.assert_called_once_with(
        {'function': 'token_create', 'arguments': {'address': 'wazuh-master', 'ttl': 0}})


@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_create_token_ttl_at_the_ceiling_is_sent(mock_socket):
    """The ceiling itself is a lifetime like any other: what is refused is what cannot be stored."""
    mock_socket.return_value.receive.return_value = dict(CREATED)

    enrollment_token.create_token('wazuh-master', ttl='3650d')

    mock_socket.return_value.send.assert_called_once_with(
        {'function': 'token_create', 'arguments': {'address': 'wazuh-master', 'ttl': 315360000}})


@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_list_tokens(mock_socket):
    """list_tokens() renames `adr`, turns epochs into UTC datetimes and booleans into booleans."""
    mock_socket.return_value.receive.return_value = [dict(LISTED)]

    tokens = enrollment_token.list_tokens()

    mock_socket.return_value.send.assert_called_once_with({'function': 'token_list'})
    assert tokens == [{'id': TOKEN_ID, 'address': 'wazuh-master',
                       'created': datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc),
                       'expires': datetime(2023, 11, 14, 23, 13, 20, tzinfo=timezone.utc),
                       'max_uses': 0, 'uses': 2, 'revoked': False, 'credential': True, 'description': None}]
    assert 'token' not in tokens[0] and 'secret' not in tokens[0]


@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_revoke_token(mock_socket):
    """revoke_token() sends `token_revoke` with the id and returns nothing."""
    mock_socket.return_value.receive.return_value = {}

    assert enrollment_token.revoke_token(TOKEN_ID) is None

    mock_socket.return_value.send.assert_called_once_with({'function': 'token_revoke', 'arguments': {'id': TOKEN_ID}})


@pytest.mark.parametrize('authd_code, authd_message, expected_class, expected_code, expected_detail', [
    (9022, 'Enrollment token not found or revoked', WazuhResourceNotFound, 1767, None),
    (9025, "Enrollment token refused: address 'evil' is not in the listener certificate", WazuhError, 1768,
     "address 'evil' is not in the listener certificate"),
    (9004, 'No such argument', WazuhError, 1768, 'the address is required'),
    (9015, 'Cannot execute this request on a worker node', WazuhError, 1769, None),
    # A storage failure is the manager's problem, not the caller's: internal, and worth retrying
    # (issue #39078, H04). Told apart from 9022 on purpose -- the token does exist.
    (9029, 'Enrollment token store write failed', WazuhInternalError, 1771, None),
    # An authd-native code nobody mapped yet, and not one of _AUTHD_FRAMEWORK_FAULT_CODES: still the
    # caller's problem, a 1773 carrying authd's own code and message, instead of the bare exception
    # that used to surface as a 500. 9007 is not reachable by any token verb today (see the module's
    # own comment) but stands in for "some future code the catch-all is meant to be a safety net for".
    (9007, 'Duplicate IP', WazuhError, 1773, 'authd code 9007: Duplicate IP'),
    # AUTHD_INTERNAL (9001) is authd's own fault, not the caller's -- excluded from the 1773
    # catch-all on purpose, so it stays a bare exception (a real 500), not a misleading 400.
    (9001, 'Internal error', WazuhException, 9001, None),
    # 9002/9003/9016 are also excluded from the 1773 catch-all: none of them can mean the caller did
    # anything wrong (see _AUTHD_FRAMEWORK_FAULT_CODES's own comment for why), so they stay bare
    # exceptions too, same as 9001.
    (9002, 'Parsing JSON input', WazuhException, 9002, None),
    (9003, 'No such function', WazuhException, 9003, None),
    (9016, 'Cannot communicate with master node', WazuhException, 9016, None),
    # Below authd's numbering space: a framework socket failure, re-raised untouched.
    (1014, 'Error communicating with socket', WazuhException, 1014, None),
])
@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_authd_errors(mock_socket, authd_code, authd_message, expected_class, expected_code, expected_detail):
    """authd's codes become the API's: 9022 -> 1767, 9025 -> 1768 (with authd's detail), 9015 -> 1769."""
    mock_socket.return_value.receive.side_effect = WazuhException(authd_code, authd_message, cmd_error=True)

    with pytest.raises(expected_class) as exc:
        enrollment_token.create_token('evil')

    assert exc.value.code == expected_code
    if expected_detail:
        assert expected_detail in exc.value.message
        assert 'Enrollment token refused: address' not in exc.value.message.replace(
            'Enrollment token refused: ', '', 1) or expected_code != 1768


@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_description_refusal_remediation(mock_socket):
    """A refused description is a request-field refusal: its remediation does not send the operator to the
    listener certificate alone."""
    mock_socket.return_value.receive.side_effect = WazuhException(
        9025, 'Enrollment token refused: description contains a control character', cmd_error=True)

    with pytest.raises(WazuhError) as exc:
        enrollment_token.create_token('wazuh-master', description='a\nb')

    assert exc.value.code == 1768
    assert exc.value.message.endswith('description contains a control character')
    assert 'description' in exc.value.remediation


@pytest.mark.parametrize('authd_code', [9022, 9025, 9004, 9015, 9029, 9001, 1014])
@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_authd_socket_is_closed_on_every_error(mock_socket, authd_code):
    """The socket is released whichever error the answer carries, mapped or not."""
    mock_socket.return_value.receive.side_effect = WazuhException(authd_code, 'error', cmd_error=True)

    with pytest.raises(WazuhException):
        enrollment_token.create_token('wazuh-master')

    mock_socket.return_value.close.assert_called_once()


@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_authd_socket_is_closed_when_send_fails(mock_socket):
    """The socket is released even when send() itself fails, not only receive()."""
    mock_socket.return_value.send.side_effect = WazuhException(1014, 'Number of sent bytes is 0')

    with pytest.raises(WazuhException):
        enrollment_token.create_token('wazuh-master')

    mock_socket.return_value.close.assert_called_once()


@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_revoke_unknown_token_names_the_id(mock_socket):
    """A DELETE of an unknown id is a 1767 that names the id."""
    mock_socket.return_value.receive.side_effect = WazuhException(9022, 'Enrollment token not found or revoked',
                                                                  cmd_error=True)

    with pytest.raises(WazuhResourceNotFound, match='.* 1767 .*') as exc:
        enrollment_token.revoke_token('AAAAAAAAAAAAAAAAAAAAAA')

    assert 'AAAAAAAAAAAAAAAAAAAAAA' in exc.value.message


@pytest.mark.parametrize('scope', ['dead', 'all'])
@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_purge_tokens(mock_socket, scope):
    """purge_tokens() sends `token_purge` with the scope and returns the ids authd removed."""
    mock_socket.return_value.receive.return_value = {'removed': 2, 'remaining': 3, 'ids': [TOKEN_ID, 'B' * 22]}

    assert enrollment_token.purge_tokens(scope) == [TOKEN_ID, 'B' * 22]

    mock_socket.return_value.send.assert_called_once_with({'function': 'token_purge',
                                                           'arguments': {'scope': scope}})


@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_purge_tokens_defaults_to_dead(mock_socket):
    """Called with no scope, the purge is the one that only removes what cannot enrol anybody."""
    mock_socket.return_value.receive.return_value = {'removed': 0, 'remaining': 4, 'ids': []}

    assert enrollment_token.purge_tokens() == []

    mock_socket.return_value.send.assert_called_once_with({'function': 'token_purge',
                                                           'arguments': {'scope': 'dead'}})


@pytest.mark.parametrize('scope', ['expired', 'ALL', '', None])
@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_purge_tokens_rejects_an_unknown_scope(mock_socket, scope):
    """A scope authd would not understand is refused here, before anything is removed."""
    with pytest.raises(WazuhError, match='.*1770.*'):
        enrollment_token.purge_tokens(scope)

    mock_socket.return_value.send.assert_not_called()


@patch('wazuh.core.enrollment_token.WazuhSocketJSON')
def test_purge_tokens_on_a_worker(mock_socket):
    """The store is written on the master: a worker answers 9015 and the caller sees 1769."""
    mock_socket.return_value.receive.side_effect = WazuhException(9015, 'Cannot execute this request on a worker node')

    with pytest.raises(WazuhError, match='.*1769.*'):
        enrollment_token.purge_tokens('all')
