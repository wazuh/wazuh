# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

from datetime import datetime, timedelta
from unittest.mock import patch, MagicMock, AsyncMock, call
import binascii
import jwt
import pytest

from starlette.responses import Response

from connexion import AsyncApp
from connexion.middleware import MiddlewarePosition
from connexion.testing import TestContext
from connexion.exceptions import ProblemException, OAuthProblem

from content_size_limit_asgi import ContentSizeLimitMiddleware
from freezegun import freeze_time

from api.middlewares import check_rate_limit, check_blocked_ip, settle_login_attempt, \
    MAX_REQUESTS_EVENTS_DEFAULT, UNKNOWN_USER_STRING, \
    LOGIN_ENDPOINT, RUN_AS_LOGIN_ENDPOINT, CheckRateLimitsMiddleware, WazuhAccessLoggerMiddleware, CheckBlockedIP, \
    SecureHeadersMiddleware, CheckExpectHeaderMiddleware, secure_headers, access_log, get_declared_content_length, \
    setup_middlewares
from api.alogging import MAX_LOGGED_BODY_SIZE
from api.api_exception import ExpectFailedException, PayloadTooLargeException

@pytest.fixture
def mock_req():
    """fixture to wrap functions with request"""
    req = MagicMock()
    req.client.host = 'ip'
    req.json = AsyncMock(side_effect=lambda: {'ctx': ''} )
    req.context = MagicMock()
    req.context.get = MagicMock(return_value={})

    return req


@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.asyncio
async def test_middlewares_check_blocked_ip(mock_req):
    """Test check_blocked_ip function.
       Check if the ip_block is emptied when the blocking period has finished, and that the
       current attempt is then counted."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 50}}
    with patch("api.middlewares.ip_stats", new={'ip': {'timestamp': -300}}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new={"ip"}) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        await check_blocked_ip(mock_req)
        assert "ip" not in mock_ip_block
        assert mock_ip_stats == {'ip': {'attempts': 1, 'timestamp': 10.0}}


@patch("api.middlewares.ip_stats", new={"ip": {'timestamp': 5}})
@patch("api.middlewares.ip_block", new={"ip"})
@freeze_time(datetime(1970, 1, 1))
@pytest.mark.asyncio
async def test_middlewares_check_blocked_ip_ko(mock_req):
    """Test if `check_blocked_ip` raises an exception if the IP is still blocked."""
    with patch('api.middlewares.ConnexionRequest.from_starlette_request', returns_value=mock_req):
        with pytest.raises(ProblemException) as exc_info:
            await check_blocked_ip(mock_req)

    assert exc_info.value.status == 403
    assert exc_info.value.title == "Permission Denied"
    assert exc_info.value.detail == (
        "Limit of login attempts reached. The current IP has been blocked due "
        "to a high number of login attempts"
    )
    assert exc_info.value.ext == {'code': 6000}


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize('stats, expected_attempts, expected_timestamp, expect_blocked', [
    ({}, 1, 10.0, False),
    ({'ip': {'attempts': 3, 'timestamp': 5}}, 4, 5, False),
    ({'ip': {'attempts': 4, 'timestamp': 5}}, 5, 5, True),
])
async def test_middlewares_check_blocked_ip_counts_attempt(
        stats, expected_attempts, expected_timestamp, expect_blocked, mock_req):
    """Test that `check_blocked_ip` counts the current attempt atomically with the block
       check (before authentication runs), and blocks the IP once max_login_attempts is
       reached. The timestamp is set when the entry is created and kept afterwards."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 5}}
    with patch("api.middlewares.ip_stats", new=dict(stats)) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        await check_blocked_ip(mock_req)

        assert mock_ip_stats['ip']['attempts'] == expected_attempts
        assert mock_ip_stats['ip']['timestamp'] == expected_timestamp
        assert ('ip' in mock_ip_block) == expect_blocked


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_middlewares_check_blocked_ip_enforces_limit_without_auth_failure(mock_req):
    """Regression test for the check-then-count race: the block must trigger purely from
       attempts counted at the gate, without any request having reached credential
       validation or the (now removed) post-auth counter. This closes the window that
       concurrent requests previously used to bypass max_login_attempts."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 3}}
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        await check_blocked_ip(mock_req)
        await check_blocked_ip(mock_req)
        await check_blocked_ip(mock_req)

        assert mock_ip_stats['ip']['attempts'] == 3
        assert "ip" in mock_ip_block

        with pytest.raises(ProblemException) as exc_info:
            await check_blocked_ip(mock_req)
        assert exc_info.value.status == 403


@pytest.mark.asyncio
@pytest.mark.parametrize('stats, max_login_attempts, expected_stats, expect_blocked', [
    ({'ip': {'attempts': 1, 'timestamp': 10}}, 5, {}, False),
    ({'ip': {'attempts': 3, 'timestamp': 10}}, 5, {'ip': {'attempts': 2, 'timestamp': 10}}, False),
    ({'ip': {'attempts': 5, 'timestamp': 10}, }, 5, {'ip': {'attempts': 4, 'timestamp': 10}}, False),
    ({'ip': {'attempts': 1, 'timestamp': 10}}, 1, {}, False),
])
async def test_middlewares_settle_login_attempt(
        stats, max_login_attempts, expected_stats, expect_blocked, mock_req):
    """Test that `settle_login_attempt` releases the attempt reserved by `check_blocked_ip`
       for a successful login, drops the entry when no attempt is left, and unblocks the IP if
       the release brings it back under max_login_attempts."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': max_login_attempts}}
    starting_block = {'ip'} if stats['ip']['attempts'] >= max_login_attempts else set()
    with patch("api.middlewares.ip_stats", new=dict(stats)) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=starting_block) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        await settle_login_attempt(mock_req)

        assert mock_ip_stats == expected_stats
        assert ('ip' in mock_ip_block) == expect_blocked


@pytest.mark.asyncio
async def test_middlewares_settle_login_attempt_unknown_host(mock_req):
    """Test that `settle_login_attempt` is a no-op for a host with no recorded attempts."""
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new={'access': {'max_login_attempts': 5}}):
        await settle_login_attempt(mock_req)

        assert mock_ip_stats == {}
        assert mock_ip_block == set()


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_middlewares_repeated_successful_logins_never_block_ip(mock_req):
    """Regression test: a client authenticating frequently from a single IP (NAT, load
       balancer, token-per-call automation) must never be blocked as long as every attempt
       succeeds, since check_blocked_ip's reservation is released by settle_login_attempt
       on each successful login."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 3}}
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        for _ in range(20):
            await check_blocked_ip(mock_req)
            await settle_login_attempt(mock_req)

        assert mock_ip_stats == {}
        assert "ip" not in mock_ip_block


@pytest.mark.asyncio
async def test_middlewares_login_traffic_does_not_slide_the_window(mock_req):
    """Regression test: failed attempts older than `block_time` expire even if the IP keeps
       calling the login endpoint, so sporadic failures among successful logins never add up
       to `max_login_attempts`."""
    api_conf = {'access': {'block_time': 60, 'max_login_attempts': 3}}
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf), \
         freeze_time(datetime(1970, 1, 1)) as frozen:
        # (seconds since the first failure, request succeeds)
        for elapsed, succeeds in [(0, False), (20, True), (40, False), (60, True), (80, False)]:
            frozen.move_to(datetime(1970, 1, 1) + timedelta(seconds=elapsed))
            await check_blocked_ip(mock_req)
            if succeeds:
                await settle_login_attempt(mock_req)

        assert mock_ip_stats['ip']['attempts'] == 1
        assert "ip" not in mock_ip_block


@pytest.mark.asyncio
async def test_middlewares_window_starts_at_first_failed_attempt(mock_req):
    """Test that successful logins before the first failure do not anchor the window: three
       failures within `block_time` of each other block the IP even if the first request seen
       from it was a successful login older than `block_time`."""
    api_conf = {'access': {'block_time': 60, 'max_login_attempts': 3}}
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf), \
         freeze_time(datetime(1970, 1, 1)) as frozen:
        await check_blocked_ip(mock_req)
        await settle_login_attempt(mock_req)
        assert mock_ip_stats == {}

        for elapsed in (50, 70, 90):
            frozen.move_to(datetime(1970, 1, 1) + timedelta(seconds=elapsed))
            await check_blocked_ip(mock_req)

        assert mock_ip_stats['ip'] == {'attempts': 3, 'timestamp': 50.0}
        assert "ip" in mock_ip_block


@freeze_time(datetime(1970, 1, 1))
@pytest.mark.parametrize("current_time,max_requests,current_time_key, current_counter_key,expected_error_code", [
    (-80, 300, 'events_current_time', 'events_request_counter', 0),
    (-80, 300, 'general_current_time', 'general_request_counter', 0),
    (0, 0, 'events_current_time', 'events_request_counter', 6005),
    (0, 0, 'general_current_time', 'general_request_counter', 6001),
])
def test_middlewares_check_rate_limit(
    current_time, max_requests, current_time_key, current_counter_key,
    expected_error_code, mock_req):
    """Test if the rate limit mechanism triggers when the `max_requests` are reached."""

    with patch(f"api.middlewares.{current_time_key}", new=current_time):
        code = check_rate_limit(
            current_time_key=current_time_key,
            request_counter_key=current_counter_key,
            max_requests=max_requests,
            error_code=expected_error_code)
        assert code == expected_error_code


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ['/agents', '/events'])
async def test_check_rate_limits_middleware(endpoint, mock_req):
    """Test limits middleware."""
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)
    middleware = CheckRateLimitsMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"
    mock_req.url = MagicMock()
    mock_req.url.path = endpoint
    rq_x_min = 10000
    api_conf = {'access': { 'max_request_per_minute': rq_x_min }}
    with TestContext(operation=operation), \
        patch('api.middlewares.check_rate_limit', return_value=0) as mock_check, \
        patch('api.middlewares.configuration.api_conf', new=api_conf):
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)
        if endpoint == '/events':
            mock_check.assert_has_calls([
                call('general_request_counter', 'general_current_time', rq_x_min, 6001),
                call('events_request_counter', 'events_current_time', MAX_REQUESTS_EVENTS_DEFAULT, 6005),
            ], any_order=False)
        else:
            mock_check.assert_called_once_with(
                'general_request_counter', 'general_current_time', rq_x_min, 6001)
        dispatch_mock.assert_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint, return_code_general, return_code_events", [
    ('/agents', 6001, 0),
    ('/events', 0, 6005),
    ('/events', 6001, 6005),
])
async def test_check_rate_limits_middleware_ko(
    endpoint, return_code_general, return_code_events, mock_req):
    """Test limits middleware."""
    return_value_sequence = [return_code_general, return_code_events]
    def check_rate_limit_side_effect(*_):
        """Side effect function."""
        return return_value_sequence.pop(0)

    dispatch_mock = AsyncMock()
    middleware = CheckRateLimitsMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"
    mock_req.url = MagicMock()
    mock_req.url.path = endpoint
    rq_x_min = 10000
    api_conf = {'access': { 'max_request_per_minute': rq_x_min }}
    with TestContext(operation=operation), \
        patch('api.middlewares.ConnexionRequest.from_starlette_request',
              return_value=mock_req) as mock_from, \
        patch('api.middlewares.configuration.api_conf', api_conf), \
        patch('api.middlewares.check_rate_limit', side_effect=check_rate_limit_side_effect), \
        pytest.raises(ProblemException) as exc_info:
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)
        mock_from.assert_called_once_with(mock_req)
        dispatch_mock.assert_not_awaited()
        assert exc_info.value.status == 429
        assert exc_info.value.title == "Permission Denied"
        assert exc_info.value.detail == return_code_general if endpoint == 'event' else return_code_events
        assert exc_info.ext == mock_req


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize("json_body, q_password, b_password, b_key, c_user, hash, sec_header, endpoint, method, status_code", [
    (True, None, None, None, None, 'hash', ('basic', 'wazuh:pwd'), '/agents', 'GET', 200),
    (False, 'q_pass', 'b_pass', 'b_key', 'wazuh', '', ('basic', 'wazuh:pwd'), LOGIN_ENDPOINT, 'GET', 200),
    (False, None, 'b_pass', 'b_key', 'wazuh', '', ('bearer', {'sub':'wazuh'}), RUN_AS_LOGIN_ENDPOINT, 'POST', 403),
    (False, 'q_pass', None, 'b_key', 'wazuh', '', ('bearer', {'sub':'wazuh'}), RUN_AS_LOGIN_ENDPOINT, 'POST', 403),
    (False, 'q_pass', None, 'b_key', 'wazuh', '', ('other', ''), RUN_AS_LOGIN_ENDPOINT, 'POST', 403),
    (False, None, None, None, 'wazuh', '', ('basic', 'wazuh:pwd'), LOGIN_ENDPOINT, 'HEAD', 403),
])
async def test_access_log(json_body, q_password, b_password, b_key, c_user,
                          hash, sec_header, endpoint, method, status_code, mock_req):
    """Test access_log function."""
    JWT_ALGORITHM = 'ES512'
    response = MagicMock()
    response.status_code = status_code

    operation = MagicMock(name="operation")
    operation.method = "post"

    body = {}
    body.update({'password': 'b_password'} if b_password else {})
    body.update({'key': b_key} if b_key else {})
    if json_body:
        mock_req._json = MagicMock()
    mock_req.json = AsyncMock(return_value=body)
    mock_req.query_params = {'password': q_password} if q_password else {}
    mock_req.method = method
    mock_req.context = {
        'token_info': {'hash_auth_context': hash} if hash else {},
    }
    mock_req.context.update({'user': c_user} if c_user else {})
    mock_req.scope = {'path': endpoint}
    mock_req.headers = {'content-type': 'None'}
    mock_blacke2b = MagicMock()
    mock_blacke2b.return_value.hexdigest.return_value = f"blackeb2 {hash}"
    with TestContext(operation=operation), \
        patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('hashlib.blake2b', mock_blacke2b), \
        patch('api.middlewares.base64.b64decode', return_value=sec_header[1].encode("latin1") \
                  if isinstance(sec_header[1], str) else '') as mock_b64decode, \
        patch('api.middlewares.jwt.decode',
              return_value=sec_header[1])  as mock_jwt_decode, \
        patch('api.middlewares.generate_keypair',
              return_value=(None, None)) as mock_generate_keypair, \
        patch('api.middlewares.logger.warning',
              return_value=(None, None)) as mock_log_warning, \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value',
              return_value=sec_header) as mock_get_headers:
        expected_time = datetime(1970, 1, 1, 0, 0, 10).timestamp()
        await access_log(request=mock_req, response=response, prev_time=expected_time)
        if json_body:
            mock_req.json.assert_awaited_once()
        expected_user = UNKNOWN_USER_STRING if not c_user and not sec_header[0] else 'wazuh'
        if not c_user:
            mock_get_headers.assert_called_once_with(mock_req)
            if sec_header[0] == 'basic':
                mock_b64decode.assert_called_once_with(sec_header[1])
            elif sec_header[0] == 'bearer':
                mock_generate_keypair.assert_called_once()
                mock_jwt_decode.assert_called_once_with(sec_header[1], None, [JWT_ALGORITHM])

        if not hash and endpoint == RUN_AS_LOGIN_ENDPOINT:
            mock_blacke2b.assert_called_once()
            hash = f"blackeb2 {hash}"
        mock_req.query_params.update({'password': '****'} if q_password else {})
        body.update({'password': '****'} if b_key else {})
        body.update({'key': '****'} if b_key and endpoint == '/agents' else {})
        mock_custom_logging.assert_called_once_with(
            expected_user, mock_req.client.host, mock_req.method,
            endpoint, mock_req.query_params, body, 0.0, response.status_code,
            hash_auth_context=hash, headers=mock_req.headers
        )
        if status_code == 403 and \
            endpoint in {LOGIN_ENDPOINT, RUN_AS_LOGIN_ENDPOINT} and \
                method in {'GET', 'HEAD', 'POST'}:
            mock_log_warning.assert_called_once_with(
                f"IP blocked due to exceeded number of logins attempts: {mock_req.client.host}")


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_hash_auth_context(mock_req):
    """Check that `access_log` obtains the authentication context hash from the JWT token."""
    response = MagicMock()
    response.status_code = 200
    user = 'wazuh'
    hash_auth_context = '5a5e646ea0bc6e3653cfc593d62b16f7'
    sec_header = ('bearer', {'sub': user, 'hash_auth_context': hash_auth_context})
    body = {}
    endpoint = '/agents'

    mock_req.json = AsyncMock(return_value=body)
    mock_req.method = 'GET'
    mock_req.scope = {'path': endpoint}
    mock_req.headers = {}
    mock_req.query_params = {}

    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.jwt.decode', return_value=sec_header[1]), \
        patch('api.middlewares.generate_keypair', return_value=(None, None)), \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value', return_value=sec_header):
        await access_log(request=mock_req, response=response, prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

        mock_custom_logging.assert_called_once_with(
            user, mock_req.client.host, mock_req.method, endpoint, mock_req.query_params, body, 0.0,
            response.status_code, hash_auth_context=hash_auth_context, headers=mock_req.headers
        )


@freeze_time(datetime(1970, 1, 1, 0, 0, 0))
@pytest.mark.asyncio
@pytest.mark.parametrize("exception", [
    (OAuthProblem),
    (jwt.exceptions.PyJWTError),
    (KeyError),
    (IndexError),
    (binascii.Error)
])
async def test_access_log_ko(mock_req, exception):
    """Test access_log authorization header decoding exceptions."""
    user = UNKNOWN_USER_STRING
    endpoint = LOGIN_ENDPOINT
    method = 'GET'
    status_code = 401

    response = MagicMock()
    response.status_code = status_code

    operation = MagicMock(name="operation")
    operation.method = "post"

    body = {}
    mock_req.json = AsyncMock(return_value=body)
    mock_req.query_params = {'password': '****'}
    mock_req.method = method
    mock_req.context.update({'user': user})
    mock_req.scope = {'path': endpoint}
    mock_req.headers = {'content-type': 'None'}

    with TestContext(operation=operation), \
        patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value', side_effect=exception):
        expected_time = datetime(1970, 1, 1, 0, 0, 0).timestamp()
        await access_log(request=mock_req, response=response, prev_time=expected_time)
        mock_custom_logging.assert_called_once_with(
            user, mock_req.client.host, mock_req.method,
            endpoint, mock_req.query_params, body, 0.0, response.status_code,
            hash_auth_context='', headers=mock_req.headers
        )


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_wazuh_access_logger_middleware():
    """Test access logger middleware."""
    mock_req = AsyncMock()
    response = MagicMock()
    response.status_code = 200
    dispatch_mock = AsyncMock(return_value=response)

    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)
    operation = MagicMock(name="operation")
    operation.method = "post"

    with TestContext(operation=operation), \
        patch('api.middlewares.access_log') as mock_access_log, \
        patch('api.middlewares.ConnexionRequest.from_starlette_request',
              return_value=mock_req) as mock_from:
        expected_time = datetime(1970, 1, 1, 0, 0, 10).timestamp()
        resp = await middleware.dispatch(request=mock_req, call_next=dispatch_mock)
        mock_from.assert_called_once_with(mock_req)
        mock_access_log.assert_called_once_with(mock_req, response, expected_time)
        dispatch_mock.assert_awaited_once_with(mock_req)
        assert resp == response


@pytest.mark.asyncio
async def test_secure_headers_middleware(mock_req):
    """Test access logging."""
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)

    middleware = SecureHeadersMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"

    with TestContext(operation=operation), patch('api.middlewares.secure_headers') as mock_secure:
        secure_headers.framework.starlette = MagicMock()
        ret_response = await middleware.dispatch(request=mock_req, call_next=dispatch_mock)
        mock_secure.framework.starlette.assert_called_once_with(response)
        dispatch_mock.assert_awaited_once_with(mock_req)
        assert ret_response == response


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint, method, call_check", [
    (LOGIN_ENDPOINT, 'POST', True),
    (RUN_AS_LOGIN_ENDPOINT, 'POST', True),
    (LOGIN_ENDPOINT, 'GET', True),
    (RUN_AS_LOGIN_ENDPOINT, 'GET', True),
    (LOGIN_ENDPOINT, 'HEAD', True),
    (LOGIN_ENDPOINT, 'DELETE', False),
    (RUN_AS_LOGIN_ENDPOINT, 'DELETE', False),
    ('/agents', 'POST', False),
    ('/agents', 'GET', False),
    ('/agents', 'HEAD', False),
    ('/agents', 'DELETE', False),
])
async def test_check_block_ip_middleware(endpoint, method, call_check, mock_req):
    """Test access logging."""
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)

    middleware = CheckBlockedIP(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = method
    mock_req.url.path = endpoint
    mock_req.method = method

    with TestContext(operation=operation), \
        patch('api.middlewares.check_blocked_ip') as mock_block_ip:
        secure_headers.framework.starlette = MagicMock()
        ret_response = await middleware.dispatch(request=mock_req, call_next=dispatch_mock)
        if call_check:
            mock_block_ip.assert_called_once_with(mock_req)
        else:
            mock_block_ip.assert_not_called()
        dispatch_mock.assert_awaited_once_with(mock_req)
        assert ret_response == response

@pytest.mark.asyncio
@pytest.mark.parametrize("expect_value", ['test-value', '100-continue'])
async def test_check_expect_header_middleware(expect_value):
    """Test expect header."""
    middleware = CheckExpectHeaderMiddleware(AsyncApp(__name__))

    mock_request = MagicMock(headers={'Expect': expect_value})

    response = Response("Success")

    call_next_mock = AsyncMock(return_value=response)

    if expect_value != '100-continue':
        with pytest.raises(ExpectFailedException):
            await middleware.dispatch(mock_request, call_next_mock)
        call_next_mock.assert_not_called()
    else:
        returned_response = await middleware.dispatch(mock_request, call_next_mock)
        call_next_mock.assert_called_once_with(mock_request)
        assert returned_response == response


@pytest.mark.asyncio
async def test_check_expect_header_middleware_uses_runtime_max_upload_size():
    """Check Expect header uses current api configuration upload size limit."""
    middleware = CheckExpectHeaderMiddleware(AsyncApp(__name__))

    mock_request = MagicMock(headers={
        'Expect': '100-continue',
        'Content-Length': '10'
    })

    call_next_mock = AsyncMock(return_value=Response("Success"))

    with patch('api.middlewares.configuration.api_conf', new={'max_upload_size': 5}):
        with pytest.raises(PayloadTooLargeException) as exc_info:
            await middleware.dispatch(mock_request, call_next_mock)

    call_next_mock.assert_not_called()
    # The expectation is understood; it is the body it announces that is refused, so this is a 413
    # like every other size ceiling in the API, not the 417 an unmeetable expectation gets.
    assert exc_info.value.status == 413
    assert "Maximum content size limit (5) exceeded" in exc_info.value.detail


@pytest.mark.asyncio
async def test_check_expect_header_middleware_no_limit():
    """A `max_upload_size` of 0 disables the ceiling, so no declared length is refused at the header."""
    middleware = CheckExpectHeaderMiddleware(AsyncApp(__name__))

    mock_request = MagicMock(headers={
        'Expect': '100-continue',
        'Content-Length': str(10 * 1024 * 1024 * 1024)
    })
    response = Response("Success")
    call_next_mock = AsyncMock(return_value=response)

    with patch('api.middlewares.configuration.api_conf', new={'max_upload_size': 0}):
        returned_response = await middleware.dispatch(mock_request, call_next_mock)

    call_next_mock.assert_called_once_with(mock_request)
    assert returned_response == response


@pytest.mark.parametrize('max_upload_size', [0, 10485760])
def test_setup_middlewares_registers_the_ceiling_last(max_upload_size):
    """The size ceiling is the last middleware registered, at BEFORE_VALIDATION, and only when enabled.

    Any BaseHTTPMiddleware registered after it would sit below it and turn its 413 into a 500.
    """
    app = MagicMock()
    api_conf = {'max_upload_size': max_upload_size, 'access': {'max_request_per_minute': 300},
                'cors': {'enabled': False}}

    with patch('api.middlewares.configuration.api_conf', new=api_conf):
        setup_middlewares(app)

    calls = app.add_middleware.call_args_list
    registered = [c.args[0] for c in calls]

    # Every middleware sits at the exact position the fix depends on. Moving any of the readers
    # (validation-level or below) above the ceiling, or the ceiling itself off BEFORE_VALIDATION,
    # is the regression this guards; asserting presence alone would not catch it.
    assert call(CheckRateLimitsMiddleware, MiddlewarePosition.BEFORE_SECURITY) in calls
    assert call(CheckExpectHeaderMiddleware, MiddlewarePosition.BEFORE_VALIDATION) in calls
    assert call(CheckBlockedIP, MiddlewarePosition.BEFORE_SECURITY) in calls
    assert call(WazuhAccessLoggerMiddleware, MiddlewarePosition.BEFORE_EXCEPTION) in calls
    assert call(SecureHeadersMiddleware, MiddlewarePosition.BEFORE_EXCEPTION) in calls

    if max_upload_size:
        # The ceiling is strictly the last middleware registered, so no BaseHTTPMiddleware can end
        # up beneath it and turn its ContentSizeExceeded into a 500.
        assert registered[-1] is ContentSizeLimitMiddleware
        assert calls[-1] == call(ContentSizeLimitMiddleware, MiddlewarePosition.BEFORE_VALIDATION,
                                 max_content_size=max_upload_size)
        assert ContentSizeLimitMiddleware not in registered[:-1]
    else:
        assert ContentSizeLimitMiddleware not in registered


@pytest.mark.parametrize('content_length, expected', [
    ('1024', 1024),
    ('0', 0),
    (None, None),
    ('not-a-number', None),
    ('-1', None),
])
def test_get_declared_content_length(content_length, expected):
    """Check that the declared body length is read from the header and unusable values ignored."""
    request = MagicMock()
    request.headers = {'content-length': content_length} if content_length is not None else {}

    assert get_declared_content_length(request) == expected


def test_get_declared_content_length_ignores_transfer_encoding():
    """Check that a chunked request is treated as unknown-length even with a small Content-Length.

    h11 frames a request that carries `Transfer-Encoding` by chunks whatever `Content-Length` says,
    so that header bounds nothing and must not be trusted as an upper bound on the body size.
    """
    request = MagicMock()
    request.headers = {'content-length': '10', 'transfer-encoding': 'chunked'}

    assert get_declared_content_length(request) is None


@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_shares_extensions_in_scope():
    """Check that dispatch creates `extensions` in the request scope.

    connexion passes a shallow copy of the scope downwards, so `extensions` has to exist here for
    the copy to share it -- otherwise the identity the security handler writes into it never
    becomes visible to `access_log` through `request.context`.
    """
    mock_req = AsyncMock()
    mock_req.headers = {}
    mock_req.scope = {}
    response = MagicMock()
    response.status_code = 200
    dispatch_mock = AsyncMock(return_value=response)

    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch('api.middlewares.access_log'), \
        patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=mock_req):
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)

    assert mock_req.scope['extensions'] == {}


@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_does_not_read_oversized_body():
    """Check that the access logger does not read a body too large to be logged.

    This is the root cause of the memory footprint an unauthenticated caller used to be able to
    set: the middleware is the outermost one, so a body buffered here is paid for before the
    security handler has been consulted.
    """
    mock_req = AsyncMock()
    mock_req.headers = {'content-length': str(9 * 1024 * 1024)}
    response = MagicMock()
    response.status_code = 401
    dispatch_mock = AsyncMock(return_value=response)

    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch('api.middlewares.access_log'), \
        patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=mock_req):
        assert await middleware.dispatch(request=mock_req, call_next=dispatch_mock) == response

    mock_req.body.assert_not_awaited()


@pytest.mark.parametrize('content_length', [None, '0'])
@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_does_not_read_undeclared_body(content_length):
    """Check that the access logger only reads a body whose size the request declares."""
    mock_req = AsyncMock()
    mock_req.headers = {'content-length': content_length} if content_length is not None else {}
    response = MagicMock()
    response.status_code = 200
    dispatch_mock = AsyncMock(return_value=response)

    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch('api.middlewares.access_log'), \
        patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=mock_req):
        assert await middleware.dispatch(request=mock_req, call_next=dispatch_mock) == response

    mock_req.body.assert_not_awaited()


@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_reads_loggable_body():
    """Check that a body small enough to be logged is still read before the stream is consumed."""
    mock_req = AsyncMock()
    mock_req.headers = {'content-length': str(MAX_LOGGED_BODY_SIZE)}
    response = MagicMock()
    response.status_code = 200
    dispatch_mock = AsyncMock(return_value=response)

    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch('api.middlewares.access_log'), \
        patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=mock_req):
        assert await middleware.dispatch(request=mock_req, call_next=dispatch_mock) == response

    mock_req.body.assert_awaited_once()


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_omits_unauthenticated_body(mock_req):
    """Check that the body is logged for an authenticated caller and omitted otherwise."""
    response = MagicMock()
    response.status_code = 401
    body = {'field': 'value'}
    mock_req.json = AsyncMock(return_value=body)
    mock_req.query_params = {}
    mock_req.method = 'POST'
    mock_req.context = {}
    mock_req.scope = {'path': '/agents'}
    mock_req.headers = {'content-type': 'application/json'}

    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value', side_effect=OAuthProblem):
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    assert mock_custom_logging.call_args.args[5] == {}

    response.status_code = 200
    mock_req.context = {'user': 'wazuh'}
    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value', side_effect=OAuthProblem):
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    assert mock_custom_logging.call_args.args[5] == body


@pytest.mark.asyncio
@pytest.mark.parametrize('parsed_body', [None, ['a', 'list']])
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_keeps_a_non_mapping_body_as_is(parsed_body, mock_req):
    """Check that a body that does not parse as a mapping is logged unmasked, not dropped."""
    response = MagicMock()
    response.status_code = 200
    mock_req._body = b'<xml>not json</xml>'
    mock_req.json = AsyncMock(return_value=parsed_body)
    mock_req.query_params = {}
    mock_req.method = 'PUT'
    mock_req.context = {'user': 'wazuh'}
    mock_req.scope = {'path': '/rules/files/local_rules.xml'}
    mock_req.headers = {'content-type': 'application/octet-stream'}

    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value', side_effect=OAuthProblem):
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    assert mock_custom_logging.call_args.args[5] == parsed_body


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_run_as_auth_context_from_controller(mock_req):
    """Check that a run_as auth context that was not cached is taken from the request context."""
    response = MagicMock()
    response.status_code = 200
    auth_context = {'groups': ['g'] * 5000}
    mock_req.query_params = {}
    mock_req.method = 'POST'
    mock_req.context = {'user': 'wazuh', 'run_as_auth_context': auth_context}
    mock_req.scope = {'path': RUN_AS_LOGIN_ENDPOINT}
    mock_req.headers = {'content-type': 'application/json'}
    del mock_req._body

    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value', side_effect=OAuthProblem):
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    assert mock_custom_logging.call_args.args[5] == auth_context
    assert mock_custom_logging.call_args.kwargs['hash_auth_context'] != ''
