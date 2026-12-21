# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

from copy import deepcopy
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch, MagicMock, AsyncMock, call
import asyncio
import base64
import binascii
import hashlib
import json
import jwt
import h11
import pytest
import time

from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route
from uvicorn.config import Config
from uvicorn.server import ServerState

from connexion import AsyncApp
from connexion.middleware import MiddlewarePosition
from content_size_limit_asgi import ContentSizeLimitMiddleware
from connexion.testing import TestContext
from connexion.exceptions import ProblemException, OAuthProblem, Unauthorized

from freezegun import freeze_time

from wazuh.core.exception import WazuhInternalError
from wazuh.core.utils import get_utc_now

from api.middlewares import fail_login_attempt, charge_unauthenticated_request, charge_authenticated_request, \
    is_authenticated_bucket_exhausted, check_blocked_ip, \
    settle_login_attempt, cleanup_general_request_stats, cleanup_login_attempt_stats, get_client_key, \
    get_login_attempt_key, \
    UNKNOWN_USER_STRING, LOGIN_ENDPOINT, \
    RUN_AS_LOGIN_ENDPOINT, AUTH_CONTEXT_MAX_PAYLOAD_SIZE, CheckAuthContextSizeMiddleware, CheckRateLimitsMiddleware, \
    CheckAuthenticatedRateLimitMiddleware, WazuhAccessLoggerMiddleware, CheckBlockedIP, SecureH11Protocol, \
    CheckExpectHeaderMiddleware, secure_headers, access_log, get_declared_content_length, read_capped_body, \
    CACHED_BODY_KEY, AUTH_CONTEXT_NOT_LOGGED, warn_rate_limited, RATE_LIMIT_WARNING_INTERVAL_SECONDS, \
    RATE_LIMIT_CODE_KEY, RETRY_AFTER_HEADER, rate_limited
from api.alogging import MAX_LOGGED_BODY_SIZE
from api.api_exception import ExpectFailedException, MaxRequestsException, PayloadTooLargeException

def build_request(path='/agents', method='POST', content_length=None, receive=None):
    """Build a real starlette request, so what the middlewares read from the socket is observable.

    Parameters
    ----------
    path : str
        Request path.
    method : str
        HTTP method.
    content_length : int
        Value of the `Content-Length` header. Omitted when None, as a chunked request would.
    receive : Callable
        ASGI receive channel.

    Returns
    -------
    Request
        HTTP request.
    """
    headers = [(b'content-type', b'application/json')]
    if content_length is not None:
        headers.append((b'content-length', str(content_length).encode()))

    return Request(
        {
            'type': 'http',
            'http_version': '1.1',
            'method': method,
            'scheme': 'https',
            'server': ('localhost', 55000),
            'client': ('ip', 1234),
            'root_path': '',
            'path': path,
            'raw_path': path.encode(),
            'query_string': b'',
            'headers': headers,
        },
        receive or AsyncMock(side_effect=AssertionError('the request body was read')),
    )


def chunked_receive(chunk, chunks):
    """Build an ASGI receive channel that streams `chunk` `chunks` times.

    Parameters
    ----------
    chunk : bytes
        Body chunk to deliver on every call.
    chunks : int
        Number of chunks the body is split into.

    Returns
    -------
    AsyncMock
        ASGI receive channel.
    """
    return AsyncMock(side_effect=[
        {'type': 'http.request', 'body': chunk, 'more_body': index < chunks - 1}
        for index in range(chunks)
    ])

# Keys the login lockout counts `mock_req` under: it carries no Basic credentials, so no user,
# and the client across all users.
LOGIN_KEY = ('ip', '')
CLIENT_KEY = ('ip', None)


@pytest.fixture
def mock_req():
    """fixture to wrap functions with request"""
    req = MagicMock()
    req.client.host = 'ip'
    req.json = AsyncMock(side_effect=lambda: {'ctx': ''} )
    req.context = MagicMock()
    req.context.get = MagicMock(return_value={})
    # Real attribute get/set semantics (unset attribute raises AttributeError, like
    # starlette.datastructures.State), unlike a plain MagicMock attribute which
    # auto-vivifies a truthy child mock on first read.
    req.state = SimpleNamespace()

    return req


async def _failed_login(request):
    """A login that got through the gate and failed its credentials."""
    await check_blocked_ip(request)
    await fail_login_attempt(request)


@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.asyncio
async def test_middlewares_check_blocked_ip(mock_req):
    """Test check_blocked_ip function.
       Check if the ip_block is emptied when the blocking period has finished, and that the
       current attempt is then counted."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 50}}
    with patch("api.middlewares.ip_stats", new={LOGIN_KEY: {'timestamp': -300}}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new={LOGIN_KEY}) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        await check_blocked_ip(mock_req)
        assert LOGIN_KEY not in mock_ip_block
        assert mock_ip_stats == {LOGIN_KEY: {'attempts': 1, 'pending': 1, 'timestamp': 10.0},
                                 CLIENT_KEY: {'attempts': 1, 'pending': 1, 'timestamp': 10.0}}


@patch("api.middlewares.ip_stats", new={LOGIN_KEY: {'attempts': 50, 'timestamp': 5}})
@patch("api.middlewares.ip_block", new={LOGIN_KEY})
@freeze_time(datetime(1970, 1, 1))
@pytest.mark.asyncio
async def test_middlewares_check_blocked_ip_ko(mock_req):
    """Test if `check_blocked_ip` raises an exception if the IP is still blocked, and logs the block."""
    with patch('api.middlewares.ConnexionRequest.from_starlette_request', returns_value=mock_req), \
         patch('api.middlewares.rate_limit_warnings', new={}), \
         patch('api.middlewares.logger.warning') as mock_log_warning:
        with pytest.raises(ProblemException) as exc_info:
            await check_blocked_ip(mock_req)

    mock_log_warning.assert_called_once_with(
        f"IP blocked due to exceeded number of logins attempts: {mock_req.client.host}. "
        f"User: {get_login_attempt_key(mock_req)[1]!r}.")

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
    ({LOGIN_KEY: {'attempts': 3, 'timestamp': 5}}, 4, 5, False),
    ({LOGIN_KEY: {'attempts': 4, 'timestamp': 5}}, 5, 5, False),
])
async def test_middlewares_check_blocked_ip_counts_attempt(
        stats, expected_attempts, expected_timestamp, expect_blocked, mock_req):
    """Test that `check_blocked_ip` counts the current attempt atomically with the block
       check (before authentication runs), as one in flight: it blocks nothing until it is
       recorded as failed. The timestamp is set when the entry is created and kept afterwards."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 5}}
    with patch("api.middlewares.ip_stats", new=dict(stats)) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        await check_blocked_ip(mock_req)

        assert mock_ip_stats[LOGIN_KEY]['attempts'] == expected_attempts
        assert mock_ip_stats[LOGIN_KEY]['pending'] == 1
        assert mock_ip_stats[LOGIN_KEY]['timestamp'] == expected_timestamp
        assert (LOGIN_KEY in mock_ip_block) == expect_blocked


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_middlewares_check_blocked_ip_enforces_limit_without_auth_failure(mock_req):
    """Regression test for the check-then-count race: attempts are counted at the gate, so once
       those in flight fill `max_login_attempts` no further login is dispatched, without any
       request having reached credential validation. It is refused as retryable and counted
       nowhere: nothing failed its credentials, so nothing is blocked."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 3}}
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        await check_blocked_ip(mock_req)
        await check_blocked_ip(mock_req)
        await check_blocked_ip(mock_req)

        for _ in range(5):
            with pytest.raises(MaxRequestsException) as exc_info:
                await check_blocked_ip(mock_req)
            assert exc_info.value.status == 429
            assert exc_info.value.ext['code'] == 6006

        assert mock_ip_stats[LOGIN_KEY] == {'attempts': 3, 'pending': 3, 'timestamp': 10.0}
        assert mock_ip_block == set()


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_middlewares_concurrent_successful_logins_never_block(mock_req):
    """Logins with the right password that arrive together never block their user, however small
       `max_login_attempts` is: those in flight are released as they succeed, and the next login
       goes through."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 3}}
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        refused = 0
        for _ in range(30):
            try:
                await check_blocked_ip(mock_req)
            except MaxRequestsException:
                refused += 1
        assert refused == 27
        assert mock_ip_block == set()

        for _ in range(3):
            await settle_login_attempt(mock_req)
        assert mock_ip_stats == {}

        await check_blocked_ip(mock_req)
        assert mock_ip_block == set()


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_middlewares_failed_and_in_flight_attempts_share_the_limit(mock_req):
    """Failed attempts and those in flight together never exceed `max_login_attempts`; the block
       comes with the failure that reaches it, not with an attempt still in flight."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 3}}
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        await _failed_login(mock_req)
        await _failed_login(mock_req)
        await check_blocked_ip(mock_req)
        assert mock_ip_stats[LOGIN_KEY] == {'attempts': 3, 'pending': 1, 'timestamp': 10.0}
        assert LOGIN_KEY not in mock_ip_block

        with pytest.raises(MaxRequestsException):
            await check_blocked_ip(mock_req)

        await fail_login_attempt(mock_req)
        assert mock_ip_stats[LOGIN_KEY] == {'attempts': 3, 'pending': 0, 'timestamp': 10.0}
        assert LOGIN_KEY in mock_ip_block
        with pytest.raises(ProblemException) as exc_info:
            await check_blocked_ip(mock_req)
        assert exc_info.value.status == 403


@pytest.mark.asyncio
@pytest.mark.parametrize('stats, max_login_attempts, expected_stats, expect_blocked', [
    ({LOGIN_KEY: {'attempts': 1, 'timestamp': 10}}, 5, {}, False),
    ({LOGIN_KEY: {'attempts': 3, 'timestamp': 10}}, 5, {LOGIN_KEY: {'attempts': 2, 'timestamp': 10}}, False),
    ({LOGIN_KEY: {'attempts': 5, 'timestamp': 10}, }, 5, {LOGIN_KEY: {'attempts': 4, 'timestamp': 10}}, False),
    ({LOGIN_KEY: {'attempts': 1, 'timestamp': 10}}, 1, {}, False),
])
async def test_middlewares_settle_login_attempt(
        stats, max_login_attempts, expected_stats, expect_blocked, mock_req):
    """Test that `settle_login_attempt` releases the attempt reserved by `check_blocked_ip`
       for a successful login, drops the entry when no attempt is left, and unblocks the IP if
       the release brings it back under max_login_attempts."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': max_login_attempts}}
    starting_block = {LOGIN_KEY} if stats[LOGIN_KEY]['attempts'] >= max_login_attempts else set()
    with patch("api.middlewares.ip_stats", new=dict(stats)) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=starting_block) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        await settle_login_attempt(mock_req)

        assert mock_ip_stats == expected_stats
        assert (LOGIN_KEY in mock_ip_block) == expect_blocked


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
        assert LOGIN_KEY not in mock_ip_block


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

        assert mock_ip_stats[LOGIN_KEY]['attempts'] == 1
        assert LOGIN_KEY not in mock_ip_block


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
            await _failed_login(mock_req)

        assert mock_ip_stats[LOGIN_KEY] == {'attempts': 3, 'pending': 0, 'timestamp': 50.0}
        assert LOGIN_KEY in mock_ip_block


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize('stats, max_requests, expected_count, expected_error_code', [
    ({}, 5, 1, 0),
    ({'ip': {'unauthenticated': {'count': 2, 'window_start': 10}}}, 5, 3, 0),
    ({'ip': {'unauthenticated': {'count': 5, 'window_start': 10}}}, 5, 6, 6005),
])
async def test_charge_unauthenticated_request_counts_current_request(
        stats, max_requests, expected_count, expected_error_code, mock_req):
    """Test that `charge_unauthenticated_request` counts the CURRENT request inline (no
       off-by-one: an empty starting bucket must leave count == 1, not 0) and returns the
       error code once the ceiling is exceeded, else 0."""
    with patch("api.middlewares.general_request_stats", new=dict(stats)) as mock_stats:
        code = await charge_unauthenticated_request(mock_req, max_requests, 6005)

        assert mock_stats['ip']['unauthenticated']['count'] == expected_count
        assert code == expected_error_code


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 1, 5))
async def test_charge_unauthenticated_request_window_rollover(mock_req):
    """Regression test for the rollover off-by-one bug in the old `check_rate_limit`: a
       bucket whose window started more than 60s ago must reset to a fresh window that still
       counts the current request (count == 1), not silently let it through uncounted."""
    stats = {'ip': {'unauthenticated': {'count': 42, 'window_start': 0}}}
    with patch("api.middlewares.general_request_stats", new=stats) as mock_stats:
        code = await charge_unauthenticated_request(mock_req, max_requests=5, error_code=6005)

        assert mock_stats['ip']['unauthenticated']['count'] == 1
        assert mock_stats['ip']['unauthenticated']['window_start'] == datetime(1970, 1, 1, 0, 1, 5).timestamp()
        assert code == 0


@pytest.mark.asyncio
async def test_charge_unauthenticated_request_disabled(mock_req):
    """Check that the unauthenticated bucket is disabled (no bucket created, no charge) when
       max_requests is 0."""
    with patch("api.middlewares.general_request_stats", new={}) as mock_stats:
        code = await charge_unauthenticated_request(mock_req, max_requests=0, error_code=6005)

        assert code == 0
        assert mock_stats == {}


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_charge_unauthenticated_request_keys_by_host(mock_req):
    """Core regression test for the issue itself: two distinct hosts get independent
       buckets, so exhausting one host's allowance must not deny the other's requests."""
    # Give both requests their OWN independent `.client` mock (rather than relying on
    # MagicMock()'s attribute auto-vivification) so this test's two hosts can never alias
    # each other, regardless of what other tests in the suite may have done with `.client`.
    mock_req.client = MagicMock()
    mock_req.client.host = 'ip'
    other_req = MagicMock()
    other_req.client = MagicMock()
    other_req.client.host = 'other-ip'
    other_req.state = SimpleNamespace()

    with patch("api.middlewares.general_request_stats", new={}) as mock_stats:
        for _ in range(3):
            code = await charge_unauthenticated_request(mock_req, max_requests=3, error_code=6005)
        assert code == 0

        # A 4th request from the SAME host is now over its ceiling.
        code = await charge_unauthenticated_request(mock_req, max_requests=3, error_code=6005)
        assert code == 6005

        # A DIFFERENT host is entirely unaffected by the first host's exhausted bucket.
        other_code = await charge_unauthenticated_request(other_req, max_requests=3, error_code=6005)
        assert other_code == 0
        assert mock_stats['other-ip']['unauthenticated']['count'] == 1


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize('auth_stats, max_requests, expected_count, expected_error_code', [
    ({}, 5, 1, 0),
    ({'authenticated': {'count': 2, 'window_start': 10}}, 5, 3, 0),
    ({'authenticated': {'count': 5, 'window_start': 10}}, 5, 6, 6001),
])
async def test_charge_authenticated_request_counts_current_request(
        auth_stats, max_requests, expected_count, expected_error_code, mock_req):
    """Test that `charge_authenticated_request` counts the CURRENT request inline and enforces
       its ceiling, mirroring the unauthenticated bucket's counting shape."""
    with patch("api.middlewares.general_request_stats", new={'ip': dict(auth_stats)}) as mock_stats:
        code = await charge_authenticated_request(mock_req, max_requests, 6001)

        assert mock_stats['ip']['authenticated']['count'] == expected_count
        assert code == expected_error_code


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 1, 5))
async def test_charge_authenticated_request_window_rollover(mock_req):
    """Same rollover behavior as the unauthenticated bucket: a stale window resets to a fresh
       one that still counts the current request."""
    stats = {'ip': {'authenticated': {'count': 299, 'window_start': 0}}}
    with patch("api.middlewares.general_request_stats", new=stats) as mock_stats:
        code = await charge_authenticated_request(mock_req, max_requests=300, error_code=6001)

        assert mock_stats['ip']['authenticated']['count'] == 1
        assert mock_stats['ip']['authenticated']['window_start'] == datetime(1970, 1, 1, 0, 1, 5).timestamp()
        assert code == 0


@pytest.mark.asyncio
async def test_charge_authenticated_request_disabled(mock_req):
    """Check that the authenticated bucket is disabled (no bucket created, no charge) when
       max_requests is 0."""
    with patch("api.middlewares.general_request_stats", new={}) as mock_stats:
        code = await charge_authenticated_request(mock_req, max_requests=0, error_code=6001)

        assert code == 0
        assert mock_stats == {}


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize('auth_stats, max_requests, expected', [
    ({}, 300, False),                                                     # unknown host
    ({'authenticated': {'count': 299, 'window_start': 10}}, 300, False),  # below ceiling
    ({'authenticated': {'count': 300, 'window_start': 10}}, 300, True),   # at ceiling
    ({'authenticated': {'count': 350, 'window_start': 10}}, 300, True),   # over ceiling
    ({'authenticated': {'count': 300, 'window_start': -100}}, 300, False),  # expired window
    ({'authenticated': {'count': 300, 'window_start': 10}}, 0, False),    # disabled
])
async def test_is_authenticated_bucket_exhausted(auth_stats, max_requests, expected, mock_req):
    """Parametrized coverage of `is_authenticated_bucket_exhausted`'s read-only branches: unknown
       host, below/at/over ceiling, an expired window, and max_requests=0 (disabled) all resolve
       correctly, and none of them mutate `general_request_stats` -- the whole point of this
       function is that it only reads."""
    stats = {'ip': dict(auth_stats)} if auth_stats else {}
    with patch("api.middlewares.general_request_stats", new=deepcopy(stats)) as mock_stats:
        result = await is_authenticated_bucket_exhausted(mock_req, max_requests)

        assert result is expected
        assert mock_stats == stats


@pytest.mark.asyncio
async def test_check_rate_limits_middleware_rejects_before_call_next_when_authenticated_bucket_exhausted(mock_req):
    """Direct regression test for the finding that an over-quota authenticated caller paid full
       authentication cost before being rejected: with the authenticated bucket already at its
       ceiling, `CheckRateLimitsMiddleware` must raise `MaxRequestsException(code=6001)` WITHOUT
       ever calling `call_next` -- proof the fix actually skips authentication, not just that it
       eventually rejects."""
    dispatch_mock = AsyncMock()
    middleware = CheckRateLimitsMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"
    mock_req.url = MagicMock()
    mock_req.url.path = "/agents"
    max_requests = 300
    api_conf = {'access': {'max_request_per_minute': max_requests, 'max_unauthenticated_request_per_minute': 10}}

    with TestContext(operation=operation), \
        patch('api.middlewares.is_authenticated_bucket_exhausted',
              new=AsyncMock(return_value=True)) as mock_exhausted, \
        patch('api.middlewares.configuration.api_conf', new=api_conf), \
        pytest.raises(ProblemException) as exc_info:
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)

    mock_exhausted.assert_awaited_once_with(mock_req, max_requests)
    dispatch_mock.assert_not_awaited()
    assert exc_info.value.status == 429
    assert exc_info.value.ext.get('code') == 6001


@pytest.mark.asyncio
async def test_check_rate_limits_middleware_still_calls_call_next_when_authenticated_bucket_has_room(mock_req):
    """Guards against the new peek becoming a blanket reject: with the authenticated bucket NOT
       exhausted, `call_next` must still be called."""
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)
    middleware = CheckRateLimitsMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"
    mock_req.url = MagicMock()
    mock_req.url.path = "/agents"
    max_requests = 300
    api_conf = {'access': {'max_request_per_minute': max_requests, 'max_unauthenticated_request_per_minute': 10}}

    with TestContext(operation=operation), \
        patch('api.middlewares.is_authenticated_bucket_exhausted',
              new=AsyncMock(return_value=False)) as mock_exhausted, \
        patch('api.middlewares.configuration.api_conf', new=api_conf):
        result = await middleware.dispatch(request=mock_req, call_next=dispatch_mock)

    mock_exhausted.assert_awaited_once_with(mock_req, max_requests)
    dispatch_mock.assert_awaited_once_with(mock_req)
    assert result is response


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_buckets_are_fully_independent_unauthenticated_noise_never_denies_authenticated_caller(mock_req):
    """Automated regression test for the issue's expected-behavior point 2, and for the T1
       finding this replaces: `charge_authenticated_request` never reads or is affected by the
       unauthenticated bucket at all (structurally, not just probabilistically -- there is no
       shared pre-auth reservation left for the two to race over). Exhausting a host's
       unauthenticated bucket (simulating a failed-auth flood) must not deny an authenticated
       caller sharing that same host, no matter how much noise came first."""
    with patch("api.middlewares.general_request_stats", new={}) as mock_stats:
        for _ in range(10):
            await charge_unauthenticated_request(mock_req, max_requests=10, error_code=6005)
        denied_code = await charge_unauthenticated_request(mock_req, max_requests=10, error_code=6005)
        assert denied_code == 6005

        # An authenticated request from the SAME host must still succeed: charge_authenticated_
        # request only ever touches the 'authenticated' key, never 'unauthenticated'.
        charge_code = await charge_authenticated_request(mock_req, max_requests=300, error_code=6001)
        assert charge_code == 0
        assert mock_stats['ip']['authenticated']['count'] == 1


@pytest.mark.asyncio
async def test_cleanup_general_request_stats_removes_fully_expired_host():
    """A host whose only bucket is older than the window is dead weight - the next request
       from it would recreate the bucket from scratch anyway - so cleanup must drop it."""
    stats = {'stale-ip': {'unauthenticated': {'count': 5, 'window_start': 0}}}
    with patch("api.middlewares.general_request_stats", new=stats) as mock_stats:
        await cleanup_general_request_stats(now=100)

        assert mock_stats == {}


@pytest.mark.asyncio
async def test_cleanup_general_request_stats_keeps_host_with_live_bucket():
    """A host with at least one bucket still inside its window must survive cleanup, even if
       its other bucket has already expired."""
    stats = {
        'active-ip': {
            'unauthenticated': {'count': 1, 'window_start': 90},
            'authenticated': {'count': 1, 'window_start': 0},
        },
    }
    with patch("api.middlewares.general_request_stats", new=stats) as mock_stats:
        await cleanup_general_request_stats(now=100)

        assert 'active-ip' in mock_stats


@pytest.mark.asyncio
async def test_cleanup_general_request_stats_noop_on_empty_dict():
    """Cleanup must be a no-op (no error) when there is nothing to prune."""
    with patch("api.middlewares.general_request_stats", new={}) as mock_stats:
        await cleanup_general_request_stats(now=100)

        assert mock_stats == {}


@pytest.mark.parametrize('host, expected', [
    ('192.0.2.7', '192.0.2.7'),
    ('2001:db8:1:2:aaaa:bbbb:cccc:dddd', '2001:db8:1:2::/64'),
    ('2001:db8:1:2::1', '2001:db8:1:2::/64'),
    ('2001:DB8:1:2::1', '2001:db8:1:2::/64'),
    ('::ffff:192.0.2.7', '192.0.2.7'),
    ('::1', '::/64'),
    ('testclient', 'testclient'),
])
def test_get_client_key(host, expected):
    """IPv4 is kept as is, IPv6 is grouped by its /64, an IPv4-mapped address folds to its IPv4
       address, and anything that is not an address is used unchanged."""
    assert get_client_key(host) == expected


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_check_blocked_ip_groups_an_ipv6_client_by_its_64():
    """Rotating the interface identifier of an IPv6 address must not reset the login lockout:
       every address of the /64 is charged to, and blocked under, one key."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 3}}
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        for suffix in ('1', '2', '3'):
            await _failed_login(SimpleNamespace(client=SimpleNamespace(host=f'2001:db8::{suffix}'), headers={}))

        assert mock_ip_stats == {('2001:db8::/64', ''): {'attempts': 3, 'pending': 0, 'timestamp': 10.0},
                                 ('2001:db8::/64', None): {'attempts': 3, 'pending': 0, 'timestamp': 10.0}}
        assert mock_ip_block == {('2001:db8::/64', '')}

        with pytest.raises(ProblemException) as exc_info:
            await check_blocked_ip(SimpleNamespace(client=SimpleNamespace(host='2001:db8::ffff'), headers={}))
        assert exc_info.value.status == 403

        # A different /64 is a different client.
        await check_blocked_ip(SimpleNamespace(client=SimpleNamespace(host='2001:db8:0:1::1'), headers={}))
        assert mock_ip_stats[('2001:db8:0:1::/64', '')]['attempts'] == 1


@pytest.mark.asyncio
async def test_settle_login_attempt_uses_the_client_key():
    """A successful login releases the attempt under the same key it was charged to."""
    with patch("api.middlewares.ip_stats", new={('2001:db8::/64', ''): {'attempts': 2, 'timestamp': 10}}) as stats, \
         patch("api.middlewares.ip_block", new=set()), \
         patch("api.middlewares.configuration.api_conf", new={'access': {'max_login_attempts': 5}}):
        await settle_login_attempt(SimpleNamespace(client=SimpleNamespace(host='2001:db8::99'), headers={}))

        assert stats[('2001:db8::/64', '')]['attempts'] == 1


def _login_request(host: str, authorization: str = None) -> SimpleNamespace:
    """Request to a login endpoint from `host`, with `authorization` as its Authorization header."""
    return SimpleNamespace(client=SimpleNamespace(host=host),
                           headers={'Authorization': authorization} if authorization else {})


def _basic(user: str, password: str = 'pass') -> str:
    return 'Basic ' + base64.b64encode(f'{user}:{password}'.encode('latin1')).decode()


@pytest.mark.parametrize('authorization, expected_user', [
    (None, ''),
    (_basic('wazuh'), 'wazuh'),
    (_basic('wazuh-internal-client', 'a:b'), 'wazuh-internal-client'),
    (_basic('u' * 1000), 'u' * 64),
    ('Basic not-base64!', ''),
    ('Basic ñ', ''),
    ('Bearer token', ''),
    ('Basic', ''),
])
def test_get_login_attempt_key(authorization, expected_user):
    """The lockout key is the client key and the user of the Basic credentials, truncated; a
       request without readable Basic credentials has no user."""
    assert get_login_attempt_key(_login_request('2001:db8::1', authorization)) == ('2001:db8::/64', expected_user)


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_check_blocked_ip_blocks_per_user():
    """Failures for one user block that user from the address, not another one logging in from it."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 3}}
    with patch("api.middlewares.ip_stats", new={}), \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        for _ in range(3):
            await _failed_login(_login_request('127.0.0.1', _basic('wazuh', 'wrong')))

        assert mock_ip_block == {('127.0.0.1', 'wazuh')}
        with pytest.raises(ProblemException):
            await check_blocked_ip(_login_request('127.0.0.1', _basic('wazuh')))

        await check_blocked_ip(_login_request('127.0.0.1', _basic('wazuh-internal-client')))
        await settle_login_attempt(_login_request('127.0.0.1', _basic('wazuh-internal-client')))
        assert mock_ip_block == {('127.0.0.1', 'wazuh')}


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_check_blocked_ip_blocks_a_client_trying_many_users():
    """A client failing for many user names is blocked for all of them once its failures across
       users reach LOGIN_CLIENT_ATTEMPTS_FACTOR times max_login_attempts, which also bounds the
       entries it can create."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 2}}
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.LOGIN_CLIENT_ATTEMPTS_FACTOR", new=3), \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        for user in ('a', 'b', 'c', 'd', 'e'):
            await _failed_login(_login_request('10.0.0.1', _basic(user)))
        assert ('10.0.0.1', None) not in mock_ip_block

        await _failed_login(_login_request('10.0.0.1', _basic('f')))
        assert ('10.0.0.1', None) in mock_ip_block
        with pytest.raises(ProblemException):
            await check_blocked_ip(_login_request('10.0.0.1', _basic('g')))
        assert len(mock_ip_stats) == 7

        # Another client is not affected, and a success gives the attempt back on both keys.
        await check_blocked_ip(_login_request('10.0.0.2', _basic('a')))
        await settle_login_attempt(_login_request('10.0.0.2', _basic('a')))
        assert not any(key[0] == '10.0.0.2' for key in mock_ip_stats)


@pytest.mark.asyncio
async def test_charge_unauthenticated_request_groups_an_ipv6_client_by_its_64():
    """The unauthenticated bucket is charged per /64, so rotating addresses share one budget."""
    with patch("api.middlewares.general_request_stats", new={}) as mock_stats:
        assert await charge_unauthenticated_request(
            SimpleNamespace(client=SimpleNamespace(host='2001:db8::1')), max_requests=1, error_code=6005) == 0
        assert await charge_unauthenticated_request(
            SimpleNamespace(client=SimpleNamespace(host='2001:db8::2')), max_requests=1, error_code=6005) == 6005

        assert list(mock_stats) == ['2001:db8::/64']


@pytest.mark.asyncio
async def test_charge_authenticated_request_keeps_the_full_address():
    """The authenticated bucket stays per address: rotating there requires valid credentials."""
    with patch("api.middlewares.general_request_stats", new={}) as mock_stats:
        await charge_authenticated_request(
            SimpleNamespace(client=SimpleNamespace(host='2001:db8::1')), max_requests=10, error_code=6001)

        assert list(mock_stats) == ['2001:db8::1']


@pytest.mark.asyncio
async def test_cleanup_login_attempt_stats():
    """Entries whose block_time has elapsed are dropped, with their block; live ones are kept."""
    stats = {
        'expired-blocked': {'attempts': 50, 'timestamp': 0},
        'expired': {'attempts': 1, 'timestamp': 100},
        'live-blocked': {'attempts': 50, 'timestamp': 101},
        'live': {'attempts': 1, 'timestamp': 350},
    }
    with patch("api.middlewares.ip_stats", new=stats) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new={'expired-blocked', 'live-blocked'}) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new={'access': {'block_time': 300}}):
        await cleanup_login_attempt_stats(now=400)

        assert set(mock_ip_stats) == {'live-blocked', 'live'}
        assert mock_ip_block == {'live-blocked'}


@pytest.mark.asyncio
async def test_cleanup_login_attempt_stats_noop_on_empty_dict():
    """Cleanup must be a no-op (no error) when there is nothing to prune."""
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new={'access': {'block_time': 300}}):
        await cleanup_login_attempt_stats(now=400)

        assert mock_ip_stats == {}
        assert mock_ip_block == set()


@pytest.mark.asyncio
async def test_check_rate_limits_middleware_passes_through_on_success(mock_req):
    """Test that `CheckRateLimitsMiddleware` never charges the unauthenticated bucket for a
       request that authenticates successfully -- it just returns call_next()'s response
       unchanged. This is the structural fix for the T1 finding: a successful request no longer
       makes any pre-auth reservation for unauthenticated noise sharing its address to collide
       with."""
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)
    middleware = CheckRateLimitsMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"
    mock_req.url = MagicMock()
    mock_req.url.path = "/agents"
    api_conf = {'access': {'max_unauthenticated_request_per_minute': 10, 'max_request_per_minute': 300}}

    with TestContext(operation=operation), \
        patch('api.middlewares.is_authenticated_bucket_exhausted',
              new=AsyncMock(return_value=False)), \
        patch('api.middlewares.charge_unauthenticated_request',
              new=AsyncMock(return_value=0)) as mock_charge, \
        patch('api.middlewares.configuration.api_conf', new=api_conf):
        result = await middleware.dispatch(request=mock_req, call_next=dispatch_mock)

        assert result is response
        mock_charge.assert_not_awaited()
        dispatch_mock.assert_awaited_once_with(mock_req)


@pytest.mark.asyncio
async def test_check_rate_limits_middleware_charges_on_auth_failure(mock_req):
    """Test that `CheckRateLimitsMiddleware` charges/checks the unauthenticated bucket only once
       `call_next()` raises `Unauthorized` (i.e. authentication genuinely failed), then
       re-raises the ORIGINAL exception unchanged when the bucket still has room."""
    dispatch_mock = AsyncMock(side_effect=Unauthorized(detail="Invalid credentials"))
    middleware = CheckRateLimitsMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"
    mock_req.url = MagicMock()
    mock_req.url.path = "/agents"
    max_unauth = 10
    api_conf = {'access': {'max_unauthenticated_request_per_minute': max_unauth, 'max_request_per_minute': 300}}

    with TestContext(operation=operation), \
        patch('api.middlewares.is_authenticated_bucket_exhausted',
              new=AsyncMock(return_value=False)), \
        patch('api.middlewares.charge_unauthenticated_request',
              new=AsyncMock(return_value=0)) as mock_charge, \
        patch('api.middlewares.configuration.api_conf', new=api_conf), \
        pytest.raises(Unauthorized):
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)

    mock_charge.assert_awaited_once_with(mock_req, max_unauth, 6005)


@pytest.mark.asyncio
@pytest.mark.parametrize('charged, expected_code', [(0, 6006), (6005, 6005)])
async def test_check_rate_limits_middleware_charges_a_login_refused_by_the_queue(mock_req, charged, expected_code):
    """A login refused because the password checks are queued up (6006) is charged to the unauthenticated bucket
       like a failed one: the refusal stands while the bucket has room, and becomes the bucket's own once it is
       spent. The limit that refused it is recorded for the access log."""
    dispatch_mock = AsyncMock(side_effect=MaxRequestsException(code=6006))
    middleware = CheckRateLimitsMiddleware(AsyncApp(__name__))
    mock_req.scope = {'extensions': {}}
    max_unauth = 10
    api_conf = {'access': {'max_unauthenticated_request_per_minute': max_unauth, 'max_request_per_minute': 300}}

    with TestContext(operation=MagicMock(name="operation")), \
        patch('api.middlewares.is_authenticated_bucket_exhausted', new=AsyncMock(return_value=False)), \
        patch('api.middlewares.charge_unauthenticated_request',
              new=AsyncMock(return_value=charged)) as mock_charge, \
        patch('api.middlewares.configuration.api_conf', new=api_conf), \
        pytest.raises(ProblemException) as exc_info:
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)

    mock_charge.assert_awaited_once_with(mock_req, max_unauth, 6005)
    assert exc_info.value.status == 429
    assert exc_info.value.ext.get('code') == expected_code
    assert mock_req.scope['extensions'] == {RATE_LIMIT_CODE_KEY: expected_code}


@pytest.mark.asyncio
async def test_check_rate_limits_middleware_leaves_other_rate_refusals_alone(mock_req):
    """A 429 raised further in for any other limit is passed on as it is, without a charge here."""
    refusal = MaxRequestsException(code=6001)
    dispatch_mock = AsyncMock(side_effect=refusal)
    middleware = CheckRateLimitsMiddleware(AsyncApp(__name__))
    api_conf = {'access': {'max_unauthenticated_request_per_minute': 10, 'max_request_per_minute': 300}}

    with TestContext(operation=MagicMock(name="operation")), \
        patch('api.middlewares.is_authenticated_bucket_exhausted', new=AsyncMock(return_value=False)), \
        patch('api.middlewares.charge_unauthenticated_request', new=AsyncMock(return_value=0)) as mock_charge, \
        patch('api.middlewares.configuration.api_conf', new=api_conf), \
        pytest.raises(ProblemException) as exc_info:
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)

    assert exc_info.value is refusal
    mock_charge.assert_not_awaited()


@freeze_time(datetime(1970, 1, 1, 0, 1, 5))
@pytest.mark.parametrize('code, stats, expected', [
    # 40.5 s of the window are left: rounded up
    (6001, {'ip': {'authenticated': {'count': 301, 'window_start': 45.5}}}, '41'),
    (6005, {'ip': {'unauthenticated': {'count': 11, 'window_start': 45.5}}}, '41'),
    # Never less than a second, although the window is about to end
    (6001, {'ip': {'authenticated': {'count': 301, 'window_start': 5.5}}}, '1'),
    # Each limit reads its own bucket
    (6005, {'ip': {'authenticated': {'count': 301, 'window_start': 45.5}}}, None),
    (6001, {}, None),
    # The login queue has no window
    (6006, {'ip': {'authenticated': {'count': 301, 'window_start': 45.5},
                   'unauthenticated': {'count': 11, 'window_start': 45.5}}}, None),
])
def test_rate_limited_sets_retry_after(mock_req, code, stats, expected):
    """A request refused by a request limit is told the seconds left of its bucket's window."""
    mock_req.scope = {'extensions': {}}
    with patch('api.middlewares.general_request_stats', new=stats):
        exc = rate_limited(mock_req, code)

    assert exc.status == 429
    assert exc.ext.get('code') == code
    assert mock_req.scope['extensions'][RATE_LIMIT_CODE_KEY] == code
    assert exc.headers == ({RETRY_AFTER_HEADER: expected} if expected else None)


@freeze_time(datetime(1970, 1, 1, 0, 1, 5))
def test_rate_limited_retry_after_uses_the_client_key():
    """The unauthenticated bucket of an IPv6 client is the one of its /64."""
    request = SimpleNamespace(client=SimpleNamespace(host='2001:db8::2'), scope={})
    stats = {'2001:db8::/64': {'unauthenticated': {'count': 11, 'window_start': 35}}}
    with patch('api.middlewares.general_request_stats', new=stats):
        assert rate_limited(request, 6005).headers == {RETRY_AFTER_HEADER: '30'}


@pytest.mark.asyncio
async def test_check_rate_limits_middleware_ko(mock_req):
    """Test that `CheckRateLimitsMiddleware` raises `MaxRequestsException(code=6005)` instead of
       the original `Unauthorized` once `charge_unauthenticated_request` reports the ceiling
       exceeded."""
    dispatch_mock = AsyncMock(side_effect=Unauthorized(detail="Invalid credentials"))
    middleware = CheckRateLimitsMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"
    mock_req.url = MagicMock()
    mock_req.url.path = "/agents"
    api_conf = {'access': {'max_unauthenticated_request_per_minute': 10, 'max_request_per_minute': 300}}

    with TestContext(operation=operation), \
        patch('api.middlewares.configuration.api_conf', new=api_conf), \
        patch('api.middlewares.is_authenticated_bucket_exhausted',
              new=AsyncMock(return_value=False)), \
        patch('api.middlewares.charge_unauthenticated_request',
              new=AsyncMock(return_value=6005)), \
        pytest.raises(ProblemException) as exc_info:
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)

    assert exc_info.value.status == 429
    assert exc_info.value.ext.get('code') == 6005


@pytest.mark.asyncio
async def test_check_authenticated_rate_limit_middleware_calls_charge(mock_req):
    """Test that `CheckAuthenticatedRateLimitMiddleware` calls `charge_authenticated_request`
       with the configured `max_request_per_minute`, and raises `MaxRequestsException(code=6001)`
       without calling `call_next` when it returns non-zero."""
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)
    middleware = CheckAuthenticatedRateLimitMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"
    mock_req.url = MagicMock()
    mock_req.url.path = "/agents"
    # Real dict, not an auto-vivified MagicMock chain: a MagicMock's `.get` method can be
    # polluted at the CLASS level by an unrelated test (see test_security_controller.py's
    # `patch(..., MagicMock)` + `m_req.get = MagicMock(...)`, a known, deliberately out-of-scope
    # pre-existing issue), which would silently make `request.scope.get(...)` return something
    # other than this request's own data depending on test run order.
    mock_req.scope = {'extensions': {'connexion_context': {'user': 'wazuh', 'token_info': {}},
                                     **ROUTED_SCOPE['extensions']}}
    max_requests = 300
    api_conf = {'access': {'max_request_per_minute': max_requests}}

    with TestContext(operation=operation), \
        patch('api.middlewares.charge_authenticated_request',
              new=AsyncMock(return_value=0)) as mock_charge, \
        patch('api.middlewares.configuration.api_conf', new=api_conf):
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)
        mock_charge.assert_awaited_once_with(mock_req, max_requests, 6001)
        dispatch_mock.assert_awaited()

    with TestContext(operation=operation), \
        patch('api.middlewares.configuration.api_conf', new=api_conf), \
        patch('api.middlewares.charge_authenticated_request',
              new=AsyncMock(return_value=6001)), \
        pytest.raises(ProblemException) as exc_info:
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)

    assert exc_info.value.status == 429
    assert exc_info.value.ext.get('code') == 6001


@pytest.mark.asyncio
async def test_check_authenticated_rate_limit_middleware_uncredentialed_context_charges_unauthenticated(mock_req):
    """Test that `CheckAuthenticatedRateLimitMiddleware` charges the UNAUTHENTICATED bucket, not
       the authenticated one, when `connexion_context` carries no `user` -- the case of a routed
       `security: []` operation. Regression test for the finding that reaching this middleware
       does not, by itself, prove authentication succeeded."""
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)
    middleware = CheckAuthenticatedRateLimitMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"
    mock_req.url = MagicMock()
    mock_req.url.path = "/agents"
    mock_req.scope = {'extensions': {'connexion_context': {}, **ROUTED_SCOPE['extensions']}}
    max_unauth = 10
    api_conf = {'access': {'max_request_per_minute': 300, 'max_unauthenticated_request_per_minute': max_unauth}}

    with TestContext(operation=operation), \
        patch('api.middlewares.charge_unauthenticated_request',
              new=AsyncMock(return_value=0)) as mock_charge_unauth, \
        patch('api.middlewares.charge_authenticated_request',
              new=AsyncMock(return_value=0)) as mock_charge_auth, \
        patch('api.middlewares.configuration.api_conf', new=api_conf):
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)
        mock_charge_unauth.assert_awaited_once_with(mock_req, max_unauth, 6005)
        mock_charge_auth.assert_not_awaited()
        dispatch_mock.assert_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize('scope', [{}, {'extensions': None}, {'extensions': {'connexion_context': {}}}],
                         ids=['no-extensions', 'none-extensions', 'no-routing'])
async def test_check_authenticated_rate_limit_middleware_unrouted_request_is_not_charged(scope, mock_req):
    """A request whose path matched no operation never went through SecurityMiddleware: it is left uncharged,
       for `http_error_handler` to charge once it has checked the token, and passed on."""
    dispatch_mock = AsyncMock(return_value=MagicMock())
    middleware = CheckAuthenticatedRateLimitMiddleware(AsyncApp(__name__))
    mock_req.scope = scope
    api_conf = {'access': {'max_request_per_minute': 300, 'max_unauthenticated_request_per_minute': 10}}

    with patch('api.middlewares.charge_unauthenticated_request', new=AsyncMock(return_value=0)) as mock_charge_unauth, \
            patch('api.middlewares.charge_authenticated_request', new=AsyncMock(return_value=0)) as mock_charge_auth, \
            patch('api.middlewares.configuration.api_conf', new=api_conf):
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)

    mock_charge_unauth.assert_not_awaited()
    mock_charge_auth.assert_not_awaited()
    dispatch_mock.assert_awaited_once_with(mock_req)


@pytest.mark.asyncio
async def test_check_authenticated_rate_limit_middleware_authenticated_context_charges_authenticated(mock_req):
    """Test that `CheckAuthenticatedRateLimitMiddleware` still charges the authenticated bucket,
       not the unauthenticated one, when `connexion_context['user']` is set -- the ordinary,
       already-shipped case of a request that genuinely authenticated. Regression guard for the
       Finding-1 fix not breaking the already-working authenticated-caller path."""
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)
    middleware = CheckAuthenticatedRateLimitMiddleware(AsyncApp(__name__))
    operation = MagicMock(name="operation")
    operation.method = "post"
    mock_req.url = MagicMock()
    mock_req.url.path = "/agents"
    mock_req.scope = {'extensions': {'connexion_context': {'user': 'wazuh', 'token_info': {}},
                                     **ROUTED_SCOPE['extensions']}}
    max_requests = 300
    api_conf = {'access': {'max_request_per_minute': max_requests, 'max_unauthenticated_request_per_minute': 10}}

    with TestContext(operation=operation), \
        patch('api.middlewares.charge_authenticated_request',
              new=AsyncMock(return_value=0)) as mock_charge_auth, \
        patch('api.middlewares.charge_unauthenticated_request',
              new=AsyncMock(return_value=0)) as mock_charge_unauth, \
        patch('api.middlewares.configuration.api_conf', new=api_conf):
        await middleware.dispatch(request=mock_req, call_next=dispatch_mock)
        mock_charge_auth.assert_awaited_once_with(mock_req, max_requests, 6001)
        mock_charge_unauth.assert_not_awaited()


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize("json_body, q_password, b_password, b_key, c_user, hash, sec_header, endpoint, method, status_code", [
    (True, None, None, None, None, 'hash', ('basic', 'wazuh:pwd'), '/agents', 'GET', 200),
    (False, 'q_pass', 'b_pass', 'b_key', 'wazuh', '', ('basic', 'wazuh:pwd'), LOGIN_ENDPOINT, 'GET', 200),
    (False, None, 'b_pass', 'b_key', 'wazuh', '', ('bearer', {'sub':'wazuh'}), RUN_AS_LOGIN_ENDPOINT, 'POST', 403),
    (False, 'q_pass', None, 'b_key', 'wazuh', '', ('bearer', {'sub':'wazuh'}), RUN_AS_LOGIN_ENDPOINT, 'POST', 403),
    (False, 'q_pass', None, 'b_key', 'wazuh', '', ('other', ''), RUN_AS_LOGIN_ENDPOINT, 'POST', 403),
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
        # `access_log` no longer masks anything itself: `custom_logging` redacts the query and the
        # body, recursively and on a copy. What is left here is the body gate -- only a caller the
        # security handler accepted, which the fixture signals through the request context, gets
        # its payload recorded -- and the run_as authorization context, which is not written out
        # below debug level.
        if not (mock_req.context.get('user') or mock_req.context.get('token_info')):
            expected_body = {}
        elif endpoint == RUN_AS_LOGIN_ENDPOINT:
            expected_body = AUTH_CONTEXT_NOT_LOGGED
        else:
            expected_body = body
        mock_custom_logging.assert_called_once_with(
            expected_user, mock_req.client.host, mock_req.method,
            endpoint, mock_req.query_params, expected_body, 0.0, response.status_code,
            hash_auth_context=hash, headers=mock_req.headers
        )
        # A 403 on a login endpoint is not necessarily a blocked client (an RBAC or run_as refusal is
        # also a 403): the block is logged by `check_blocked_ip`, never here.
        assert not any('IP blocked' in str(c) for c in mock_log_warning.call_args_list)


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize('body', [
    {'nested': {'password': 'SuperSecret123'}, 'username': 'x'},
    {'password': 'SuperSecret123'},
    {'id': '001', 'key': 'agent_key'},
    None,
    [],
    ['password'],
    'password',
    0,
    False,
])
async def test_access_log_passes_the_body_through_untouched(body, mock_req):
    """Check that `access_log` neither masks nor mutates the parsed body.

    Redaction moved into `custom_logging`, which works on a copy. `access_log` must hand it the
    body exactly as the request parsed it, whatever its JSON type: `null`, a list and bare scalars
    are all valid bodies, and testing membership on one of them used to raise a `TypeError` here
    that turned the validator's 400 into an unhandled 500.
    """
    response = MagicMock()
    response.status_code = 400
    original = deepcopy(body)

    mock_req._body = json.dumps(body).encode()
    mock_req.json = AsyncMock(return_value=body)
    mock_req.query_params = {'password': 'q_secret'}
    mock_req.method = 'POST'
    mock_req.context = {'user': 'wazuh', 'token_info': {'hash_auth_context': 'hash'}}
    mock_req.scope = {'path': '/security/users'}
    mock_req.headers = {'content-type': 'None'}

    with patch('api.middlewares.custom_logging') as mock_custom_logging:
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

        mock_custom_logging.assert_called_once_with(
            'wazuh', mock_req.client.host, 'POST', '/security/users',
            {'password': 'q_secret'}, body, 0.0, 400,
            hash_auth_context='hash', headers=mock_req.headers
        )
    assert body == original


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_hashes_the_unredacted_auth_context(mock_req):
    """Check that the run_as fallback hash is taken over the context as received.

    `api/api/authentication.py` stamps the issued token with the blake2b of the raw authorization
    context. The access log's fallback hash is the only thing that correlates a run_as log line
    with the token it produced, so it has to hash the same bytes. It did not: the redaction used
    to rewrite the body in place before this point, so a context carrying a `password` was hashed
    as `****`.
    """
    response = MagicMock()
    response.status_code = 200
    auth_context = {'user_name': 'wazuh-admin', 'password': 'SuperSecret123'}
    expected_hash = hashlib.blake2b(json.dumps(auth_context).encode(), digest_size=16).hexdigest()

    mock_req._body = json.dumps(auth_context).encode()
    mock_req.json = AsyncMock(return_value=auth_context)
    mock_req.query_params = {}
    mock_req.method = 'POST'
    mock_req.context = {'user': 'wazuh-internal-client', 'token_info': {}}
    mock_req.scope = {'path': RUN_AS_LOGIN_ENDPOINT}
    mock_req.headers = {'content-type': 'None'}

    with patch('api.middlewares.custom_logging') as mock_custom_logging:
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    assert mock_custom_logging.call_args.kwargs['hash_auth_context'] == expected_hash


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize('debug_enabled', [False, True])
async def test_access_log_run_as_context_only_logged_at_debug(debug_enabled, mock_req):
    """Check that the run_as authorization context is not written out below debug level.

    The context is arbitrary third-party JSON under names no list of sensitive fields can know.
    `hash_auth_context` identifies it on the same line, and the hash must not depend on the level.

    Parameters
    ----------
    debug_enabled : bool
        Whether the logger is enabled for the debug level.
    """
    response = MagicMock()
    response.status_code = 200
    auth_context = {'user_name': 'wazuh-admin', 'saml_assertion': 'not-a-known-field-name'}
    expected_hash = hashlib.blake2b(json.dumps(auth_context).encode(), digest_size=16).hexdigest()

    mock_req._body = json.dumps(auth_context).encode()
    mock_req.json = AsyncMock(return_value=auth_context)
    mock_req.query_params = {}
    mock_req.method = 'POST'
    mock_req.context = {'user': 'wazuh-internal-client', 'token_info': {}}
    mock_req.scope = {'path': RUN_AS_LOGIN_ENDPOINT}
    mock_req.headers = {'content-type': 'None'}

    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
            patch('api.middlewares.logger.isEnabledFor', return_value=debug_enabled):
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    logged_body = mock_custom_logging.call_args.args[5]
    assert logged_body == (auth_context if debug_enabled else AUTH_CONTEXT_NOT_LOGGED)
    assert mock_custom_logging.call_args.kwargs['hash_auth_context'] == expected_hash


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


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_unreadable_keypair(mock_req):
    """An unreadable keypair must not turn an already-served response into a 500.

    `access_log` runs after the response has been produced and `generate_keypair` is no longer
    memoized for the life of the process, so it can raise 6003 on any call: an error escaping here
    would discard a successful response.
    """
    response = MagicMock()
    response.status_code = 200
    body = {}
    endpoint = '/agents'

    mock_req.json = AsyncMock(return_value=body)
    mock_req.method = 'GET'
    mock_req.scope = {'path': endpoint}
    mock_req.headers = {}
    mock_req.query_params = {}

    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.generate_keypair', side_effect=WazuhInternalError(6003)), \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value',
              return_value=('bearer', 'token')):
        await access_log(request=mock_req, response=response, prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

        mock_custom_logging.assert_called_once_with(
            UNKNOWN_USER_STRING, mock_req.client.host, mock_req.method, endpoint, mock_req.query_params,
            body, 0.0, response.status_code, hash_auth_context='', headers=mock_req.headers
        )


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_deeply_nested_token(mock_req):
    """A bearer token whose header is nested too deep to decode must not turn the response into a 500.

    PyJWT lets the decoder's RecursionError escape instead of raising a PyJWTError, and `access_log` runs
    after the response has been produced: the logged user degrades to unknown.
    """
    response = MagicMock()
    response.status_code = 401
    endpoint = '/agents'

    mock_req.json = AsyncMock(return_value={})
    mock_req.method = 'GET'
    mock_req.scope = {'path': endpoint}
    mock_req.headers = {}
    mock_req.query_params = {}

    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.generate_keypair', return_value=('private', 'public')), \
        patch('api.middlewares.jwt.decode', side_effect=RecursionError), \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value',
              return_value=('bearer', 'token')):
        await access_log(request=mock_req, response=response, prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

        mock_custom_logging.assert_called_once_with(
            UNKNOWN_USER_STRING, mock_req.client.host, mock_req.method, endpoint, mock_req.query_params,
            {}, 0.0, response.status_code, hash_auth_context='', headers=mock_req.headers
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


@freeze_time(datetime(1970, 1, 1, 0, 0, 0))
@pytest.mark.asyncio
@pytest.mark.parametrize('authorization', [
    'Basic YWJj',                                     # 'abc': no colon
    'Basic ' + base64.b64encode(b'wazuh').decode(),   # a bare user name, no colon
    'Basic !!!!',                                     # not base64: decodes to nothing
    'Basic =',                                        # bad padding
    'Basic ',                                         # empty value
    'Basic',                                          # no value at all
], ids=['no-colon', 'user-only', 'not-base64', 'bad-padding', 'empty', 'no-value'])
@pytest.mark.parametrize('status_code', [401, 429])
async def test_access_log_malformed_basic_credentials(authorization, status_code, mock_req):
    """A Basic credential that names no user is logged as an unknown user, never raised.

    `access_log` runs after connexion has refused the request (401), or after the unauthenticated
    limit has (429): an exception here would replace that response with a 500 and drop the access
    line, so a flood of such requests would go unthrottled.
    """
    response = MagicMock()
    response.status_code = status_code

    mock_req.json = AsyncMock(return_value={})
    mock_req.query_params = {}
    mock_req.method = 'GET'
    mock_req.context = {}
    mock_req.scope = {'path': '/agents', 'extensions': {RATE_LIMIT_CODE_KEY: 6005}}
    mock_req.headers = {'Authorization': authorization}

    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.warn_rate_limited') as mock_warn_rate_limited:
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 0).timestamp())

    mock_custom_logging.assert_called_once_with(
        UNKNOWN_USER_STRING, mock_req.client.host, 'GET', '/agents', {}, {}, 0.0, status_code,
        hash_auth_context='', headers=mock_req.headers
    )
    if status_code == 429:
        mock_warn_rate_limited.assert_called_once_with(mock_req.client.host, UNKNOWN_USER_STRING,
                                                       authenticated=False)
    else:
        mock_warn_rate_limited.assert_not_called()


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


@pytest.mark.asyncio
async def test_read_capped_body():
    """Check that a body within the limit is read in full and cached for the rest of the stack."""
    request = build_request(receive=chunked_receive(b'a' * 16, 4))

    assert await read_capped_body(request, AUTH_CONTEXT_MAX_PAYLOAD_SIZE, 'too large') == b'a' * 64
    # Cached the way `Request.body()` caches it, so the body is still replayed downstream.
    assert request._body == b'a' * 64
    # Reading it again does not touch the socket.
    assert await read_capped_body(request, AUTH_CONTEXT_MAX_PAYLOAD_SIZE, 'too large') == b'a' * 64


@pytest.mark.asyncio
async def test_read_capped_body_ko():
    """Check that `read_capped_body` abandons the stream instead of buffering the whole body."""
    # Ten times the limit, in chunks of an eighth of it.
    chunk_size = AUTH_CONTEXT_MAX_PAYLOAD_SIZE // 8
    receive = chunked_receive(b'a' * chunk_size, 80)
    request = build_request(receive=receive)

    with pytest.raises(PayloadTooLargeException) as exc_info:
        await read_capped_body(request, AUTH_CONTEXT_MAX_PAYLOAD_SIZE, 'too large')

    assert exc_info.value.status == 413
    assert exc_info.value.detail == 'too large'
    # It stopped on the chunk that crossed the limit, not at the end of the body.
    assert receive.await_count == 9


@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_does_not_read_oversized_body():
    """Check that the access logger does not read a body too large to be logged.

    This is the root cause of the memory footprint an unauthenticated caller used to be able to
    set: the middleware is the outermost one, so a body buffered and deserialised here is paid for
    before the security handler has been consulted. `build_request` fails the read, so the
    assertion is that nothing is pulled from the socket at all.
    """
    response = MagicMock()
    response.status_code = 401
    dispatch_mock = AsyncMock(return_value=response)
    request = build_request(content_length=9 * 1024 * 1024)
    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch('api.middlewares.access_log') as mock_access_log, \
         patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=request):
        assert await middleware.dispatch(request=request, call_next=dispatch_mock) == response

    assert not hasattr(request, '_body')
    assert not hasattr(request, '_json')
    mock_access_log.assert_called_once()


@pytest.mark.parametrize('content_length', [
    None,  # A chunked request declares no length, so there is no bound on what reading would cost.
    0,
])
@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_does_not_read_undeclared_body(content_length):
    """Check that the access logger only reads a body whose size the request declares."""
    response = MagicMock()
    response.status_code = 200
    dispatch_mock = AsyncMock(return_value=response)
    request = build_request(content_length=content_length)
    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch('api.middlewares.access_log'), \
         patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=request):
        assert await middleware.dispatch(request=request, call_next=dispatch_mock) == response

    assert not hasattr(request, '_json')


@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_reads_loggable_body():
    """Check that a body small enough to be logged is still parsed before the stream is consumed."""
    body = b'{"a": "b"}'
    response = MagicMock()
    response.status_code = 200
    dispatch_mock = AsyncMock(return_value=response)
    request = build_request(content_length=len(body), receive=chunked_receive(body, 1))
    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch('api.middlewares.access_log'), \
         patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=request):
        assert await middleware.dispatch(request=request, call_next=dispatch_mock) == response

    # Cached for `access_log` to report, but not deserialised: nothing has authenticated the caller
    # at this point, so the object graph is not built here.
    assert request._body == body
    assert not hasattr(request, '_json')


@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_continues_after_client_disconnect():
    """A disconnected body still reaches rate limiting and produces an access-log attempt."""
    response = MagicMock()
    response.status_code = 400
    request = build_request(content_length=12, receive=AsyncMock(return_value={'type': 'http.disconnect'}))
    request.scope['extensions'] = {**ROUTED_SCOPE['extensions']}
    endpoint = AsyncMock(return_value=response)
    rate_limits = CheckAuthenticatedRateLimitMiddleware(AsyncApp(__name__), dispatch=endpoint)

    async def dispatch_with_rate_limits(request):
        return await rate_limits.dispatch(request, endpoint)

    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_with_rate_limits)

    with patch('api.middlewares.charge_unauthenticated_request', new=AsyncMock(return_value=0)) as charge, \
         patch('api.middlewares.access_log') as mock_access_log, \
         patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=request):
        assert await middleware.dispatch(request=request, call_next=dispatch_with_rate_limits) == response

    assert request._body == b''
    charge.assert_awaited_once()
    endpoint.assert_awaited_once()
    mock_access_log.assert_awaited_once()


@pytest.mark.parametrize('body', [
    b'{"a": ',                          # unparsable
    b'[' * 4000 + b']' * 4000,          # nested past the interpreter's recursion limit
])
@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_does_not_parse(body):
    """Check that the middleware buffers a body without ever deserialising it."""
    response = MagicMock()
    response.status_code = 400
    dispatch_mock = AsyncMock(return_value=response)
    request = build_request(content_length=len(body), receive=chunked_receive(body, 1))
    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch('api.middlewares.access_log'), \
         patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=request):
        assert await middleware.dispatch(request=request, call_next=dispatch_mock) == response

    assert not hasattr(request, '_json')


@pytest.mark.asyncio
async def test_check_auth_context_size_middleware_rejects_declared_length():
    """Check that an oversized auth context is refused at the header, before it is read."""
    dispatch_mock = AsyncMock()
    request = build_request(path=RUN_AS_LOGIN_ENDPOINT, content_length=9 * 1024 * 1024)
    middleware = CheckAuthContextSizeMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with pytest.raises(PayloadTooLargeException) as exc_info:
        await middleware.dispatch(request=request, call_next=dispatch_mock)

    assert exc_info.value.status == 413
    assert exc_info.value.detail == f'Auth context payload exceeds the maximum allowed size of ' \
                                   f'{AUTH_CONTEXT_MAX_PAYLOAD_SIZE} bytes.'
    dispatch_mock.assert_not_awaited()
    assert not hasattr(request, '_body')


@pytest.mark.asyncio
async def test_check_auth_context_size_middleware_caps_undeclared_length():
    """Check that an auth context declaring no length is capped as it is read, not afterwards."""
    chunk_size = AUTH_CONTEXT_MAX_PAYLOAD_SIZE // 8
    receive = chunked_receive(b'a' * chunk_size, 80)
    dispatch_mock = AsyncMock()
    request = build_request(path=RUN_AS_LOGIN_ENDPOINT, receive=receive)
    middleware = CheckAuthContextSizeMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with pytest.raises(PayloadTooLargeException) as exc_info:
        await middleware.dispatch(request=request, call_next=dispatch_mock)

    assert exc_info.value.status == 413
    dispatch_mock.assert_not_awaited()
    assert receive.await_count == 9


@pytest.mark.parametrize('path, content_length, receive_chunks', [
    # An auth context within the limit: nothing to read when the length is declared, capped read
    # when it is not.
    (RUN_AS_LOGIN_ENDPOINT, AUTH_CONTEXT_MAX_PAYLOAD_SIZE, 0),
    (RUN_AS_LOGIN_ENDPOINT, None, 1),
    # Every other endpoint is left alone, whatever it declares.
    ('/agents', 9 * 1024 * 1024, 0),
    ('/agents', None, 0),
])
@pytest.mark.asyncio
async def test_check_auth_context_size_middleware_allowed(path, content_length, receive_chunks):
    """Check that the auth context limit does not stand in the way of the requests it does not own."""
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)
    receive = chunked_receive(b'{"a": "b"}', 1) if receive_chunks else None
    request = build_request(path=path, content_length=content_length, receive=receive)
    middleware = CheckAuthContextSizeMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    assert await middleware.dispatch(request=request, call_next=dispatch_mock) == response
    assert (receive.await_count if receive else 0) == receive_chunks


@pytest.mark.asyncio
async def test_check_auth_context_size_middleware_publishes_the_capped_body():
    """Check that the body read here is published for the access logger, which sits above."""
    body = b'{"auth": "context"}'
    dispatch_mock = AsyncMock(return_value=MagicMock())
    request = build_request(path=RUN_AS_LOGIN_ENDPOINT, receive=chunked_receive(body, 1))
    middleware = CheckAuthContextSizeMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    await middleware.dispatch(request=request, call_next=dispatch_mock)

    assert request.scope['extensions'][CACHED_BODY_KEY] == body


@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_adopts_a_body_read_below():
    """Check that a body only an inner middleware could read still reaches the log.

    A chunked run_as auth context is read by `CheckAuthContextSizeMiddleware`, below this layer,
    and a body cached in one `BaseHTTPMiddleware` request is replayed downwards but is invisible
    upwards. Without the hand-off through the scope, the attempt would be logged as an empty body.
    """
    body = b'{"auth": "context"}'
    response = MagicMock()
    response.status_code = 200

    async def call_next(request):
        # What `CheckAuthContextSizeMiddleware` does with the chunked body it caps.
        request.scope['extensions'][CACHED_BODY_KEY] = body
        return response

    request = build_request(path=RUN_AS_LOGIN_ENDPOINT)
    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=call_next)

    with patch('api.middlewares.access_log') as mock_access_log:
        assert await middleware.dispatch(request=request, call_next=call_next) == response

    assert request._body == body
    assert await mock_access_log.call_args.args[0].json() == {'auth': 'context'}


@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_keeps_the_body_it_read_itself():
    """Check that a published body never overwrites the bytes this layer already read."""
    body = b'{"a": "b"}'
    response = MagicMock()

    async def call_next(request):
        request.scope['extensions'][CACHED_BODY_KEY] = b'{"other": "body"}'
        return response

    request = build_request(content_length=len(body), receive=chunked_receive(body, 1))
    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=call_next)

    with patch('api.middlewares.access_log'), \
         patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=request):
        assert await middleware.dispatch(request=request, call_next=call_next) == response

    assert request._body == body


@pytest.mark.parametrize('context, status_code, path, expected_body', [
    # The security handler accepted the caller, so the payload is worth auditing -- whatever status
    # the request ends up with. 404 (a group that does not exist), 413 (above max_upload_size) and
    # 417 (a rejected Expect header) are all reachable only from below the security handler, and
    # were previously misread as unauthenticated because they were judged by status code alone.
    ({'user': 'wazuh', 'token_info': {}}, 200, '/agents', {'field': 'value'}),
    ({'user': 'wazuh', 'token_info': {}}, 400, '/agents', {'field': 'value'}),
    ({'user': 'wazuh', 'token_info': {}}, 403, '/agents', {'field': 'value'}),
    ({'user': 'wazuh', 'token_info': {}}, 404, '/groups/x/configuration', {'field': 'value'}),
    ({'user': 'wazuh', 'token_info': {}}, 413, '/agents', {'field': 'value'}),
    ({'user': 'wazuh', 'token_info': {}}, 417, '/agents', {'field': 'value'}),
    ({'token_info': {'rbac_policies': {}}}, 200, '/agents', {'field': 'value'}),
    # Nobody vouched for these payloads, so they must not reach api.log or api.json.
    ({}, 401, '/agents', {}),
    ({}, 405, '/agents', {}),
    ({}, 429, '/agents', {}),
    ({}, 413, RUN_AS_LOGIN_ENDPOINT, {}),
    ({}, 403, LOGIN_ENDPOINT, {}),
])
@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_omits_unauthenticated_body(context, status_code, path, expected_body,
                                                     mock_req):
    """Check that the body is logged for an authenticated caller and omitted otherwise."""
    response = MagicMock()
    response.status_code = status_code
    mock_req._body = b'{"field": "value"}'
    mock_req.json = AsyncMock(return_value={'field': 'value'})
    mock_req.query_params = {}
    mock_req.method = 'POST'
    mock_req.context = context
    mock_req.scope = {'path': path}
    mock_req.headers = {'content-type': 'application/json'}

    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
         patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value',
               side_effect=OAuthProblem):
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    assert mock_custom_logging.call_args.args[5] == expected_body


@pytest.mark.parametrize('context, path, should_parse', [
    # Reached the endpoint: the body is logged, so it has to be parsed.
    ({'user': 'wazuh'}, '/agents', True),
    # Never authenticated: nothing will use the body, so it is not deserialised at all. This is
    # what keeps an unauthenticated caller from paying for `json.loads` on a payload nobody
    # vouched for.
    ({}, '/agents', False),
    # A failed run_as is still hashed into an auth context identifier, which needs the parse.
    ({}, RUN_AS_LOGIN_ENDPOINT, True),
])
@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_only_parses_the_body_it_uses(context, path, should_parse, mock_req):
    """Check that the body is deserialised only where the result is actually used."""
    response = MagicMock()
    response.status_code = 200
    mock_req._body = b'{"field": "value"}'
    mock_req.json = AsyncMock(return_value={'field': 'value'})
    mock_req.query_params = {}
    mock_req.method = 'POST'
    mock_req.context = context
    mock_req.scope = {'path': path}
    mock_req.headers = {'content-type': 'application/json'}

    with patch('api.middlewares.custom_logging'), \
         patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value',
               side_effect=OAuthProblem):
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    assert mock_req.json.await_count == (1 if should_parse else 0)


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_survives_an_unparsable_body(mock_req):
    """Check that a body that will not parse does not turn a served response into a 500.

    `access_log` runs after the response has been produced, and now owns the deserialisation, so a
    payload the endpoint already rejected must not raise here.
    """
    response = MagicMock()
    response.status_code = 200
    mock_req._body = b'[' * 4000
    mock_req.json = AsyncMock(side_effect=RecursionError)
    mock_req.query_params = {}
    mock_req.method = 'POST'
    mock_req.context = {}
    mock_req.scope = {'path': '/agents'}
    mock_req.headers = {'content-type': 'application/json'}

    with patch('api.middlewares.custom_logging') as mock_custom_logging, \
         patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value',
               side_effect=OAuthProblem):
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    assert mock_custom_logging.call_args.args[5] == {}


class FakeTransport:
    """asyncio transport that keeps what the protocol writes, so no socket is opened."""

    def __init__(self):
        self.output = b''
        self.closed = False

    def get_extra_info(self, name, default=None):
        return {'sockname': ('127.0.0.1', 55000), 'peername': ('127.0.0.1', 4000),
                'sslcontext': None}.get(name, default)

    def write(self, data):
        self.output += data

    def close(self):
        self.closed = True

    def is_closing(self):
        return self.closed

    def pause_reading(self):
        pass

    def resume_reading(self):
        pass

    def set_protocol(self, protocol):
        pass


async def unreachable_app(scope, receive, send):
    """ASGI app for the requests the parser rejects before any ASGI call."""
    raise AssertionError('the ASGI app was called')


def build_secure_h11_protocol(app=unreachable_app, **config_kwargs):
    """Build a `SecureH11Protocol` connected to a `FakeTransport`, as `uvicorn.Server` would serve it.

    Parameters
    ----------
    app : Callable
        ASGI application.
    config_kwargs : dict
        Extra `uvicorn.Config` arguments.

    Returns
    -------
    tuple
        Protocol, transport and the `ServerState` they share.
    """
    config = Config(app, headers=secure_headers.headers_tuple(), http=SecureH11Protocol, ws='none',
                    lifespan='off', log_config=None, **config_kwargs)
    config.load()
    state = ServerState()
    state.default_headers = config.encoded_headers
    protocol = config.http_protocol_class(config=config, server_state=state, app_state={},
                                          _loop=asyncio.get_running_loop())
    transport = FakeTransport()
    protocol.connection_made(transport)

    return protocol, transport, state


async def wait_for_tasks(state):
    """Let the request-response cycles the protocol scheduled run to completion.

    Parameters
    ----------
    state : ServerState
        Server state holding the cycles' tasks.
    """
    # Bounded by time, not by loop iterations: Starlette runs a sync endpoint in a worker thread.
    if state.tasks:
        await asyncio.wait(set(state.tasks), timeout=10)
    if state.tasks:
        pytest.fail('the request-response cycle did not finish')


def parse_response(transport):
    """Parse what the server wrote to the transport as an HTTP/1.1 response.

    Parameters
    ----------
    transport : FakeTransport
        Transport the protocol wrote to.

    Returns
    -------
    tuple
        Status code, header list and body.
    """
    client = h11.Connection(h11.CLIENT)
    client.send(h11.Request(method='GET', target='/', headers=[('Host', 'x')]))
    client.receive_data(transport.output)
    if transport.closed:
        # Marks the end of a body delimited by the connection close, as the 400's is
        client.receive_data(b'')
    response, body = None, b''
    while True:
        event = client.next_event()
        if isinstance(event, h11.Response):
            response = event
        elif isinstance(event, h11.Data):
            body += event.data
        elif isinstance(event, h11.EndOfMessage):
            break
        else:
            pytest.fail(f'unexpected h11 event {event!r}')

    return response.status_code, list(response.headers), body


def assert_each_security_header_once(headers):
    """Check that every pair of `secure_headers` is in `headers` exactly once.

    Parameters
    ----------
    headers : list
        Response headers, as h11 parses them (lowercase names).
    """
    names = [name for name, _ in headers]
    for name, value in secure_headers.headers_tuple():
        assert names.count(name.lower().encode()) == 1, name
        assert (name.lower().encode(), value.encode()) in headers, name


@pytest.mark.asyncio
async def test_access_log_survives_client_disconnect_while_parsing_body(mock_req):
    """A disconnect during access-log body parsing must not suppress the log line."""
    response = MagicMock()
    response.status_code = 400
    mock_req._body = b''
    mock_req.json = AsyncMock(side_effect=ClientDisconnect)
    mock_req.query_params = {}
    mock_req.method = 'POST'
    mock_req.context = {'user': 'wazuh'}
    mock_req.scope = {'path': '/agents'}
    mock_req.headers = {'content-type': 'application/json'}

    with patch('api.middlewares.custom_logging') as mock_custom_logging:
        await access_log(request=mock_req, response=response,
                         prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    mock_custom_logging.assert_called_once()
    assert mock_custom_logging.call_args.args[5] == {}


@pytest.mark.asyncio
@pytest.mark.parametrize('chunks', [
    [b'GET / HTTP/1.1\r\nHost: x\r\nE2-header-without-colon\r\n\r\n'],
    [request[i:i + 64 * 1024]
     for request in [b'GET / HTTP/1.1\r\nHost: x\r\nX-Big: ' + b'a' * 300 * 1024 + b'\r\n\r\n']
     for i in range(0, len(request), 64 * 1024)],
], ids=['header-without-colon', 'oversized-header'])
async def test_secure_h11_protocol_400_carries_the_security_headers(chunks):
    """Check that the 400 uvicorn writes for a request h11 rejects carries the security headers.

    That response is written straight to the transport, outside the ASGI cycle that prepends the
    server's default headers to every other response.
    """
    protocol, transport, _ = build_secure_h11_protocol()

    for chunk in chunks:
        if transport.is_closing():
            break
        protocol.data_received(chunk)

    status, headers, body = parse_response(transport)
    assert status == 400
    assert body == b'Invalid HTTP request received.'
    assert (b'connection', b'close') in headers
    assert_each_security_header_once(headers)
    assert transport.closed


@pytest.mark.asyncio
async def test_secure_h11_protocol_closes_without_a_400_once_a_response_went_out():
    """Check that a parser error after the response was sent closes the connection without raising.

    The application answers before reading the chunked body, so the server's h11 state is already past
    the response when the malformed chunk size arrives, and h11 refuses to send a 400 then.
    """
    async def unread_body_app(scope, receive, send):
        await send({'type': 'http.response.start', 'status': 401, 'headers': [(b'content-length', b'0')]})
        await send({'type': 'http.response.body', 'body': b''})

    protocol, transport, state = build_secure_h11_protocol(app=unread_body_app)
    protocol.data_received(b'POST /agents HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n')
    await wait_for_tasks(state)
    sent = transport.output

    protocol.data_received(b'ZZZ\r\n')

    assert transport.closed
    assert transport.output == sent


@pytest.mark.asyncio
async def test_secure_h11_protocol_400_for_a_malformed_body_carries_the_security_headers():
    """Check that a malformed chunk while the application still reads the body gets the 400."""
    async def reading_app(scope, receive, send):
        while (await receive())['type'] != 'http.disconnect':
            pass

    protocol, transport, state = build_secure_h11_protocol(app=reading_app)
    protocol.data_received(b'POST /agents HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n')
    protocol.data_received(b'ZZZ\r\n')
    # FakeTransport.close() does not call back, so the application is told about the disconnection here
    protocol.connection_lost(None)
    await wait_for_tasks(state)

    status, headers, body = parse_response(transport)
    assert status == 400
    assert body == b'Invalid HTTP request received.'
    assert_each_security_header_once(headers)
    assert transport.closed


@pytest.mark.asyncio
async def test_secure_h11_protocol_400_after_a_keep_alive_response_carries_the_security_headers():
    """Check that a malformed request following a completed keep-alive exchange still gets the 400."""
    app = Starlette(routes=[Route('/', lambda request: PlainTextResponse('ok'))])
    protocol, transport, state = build_secure_h11_protocol(app=app)
    protocol.data_received(b'GET / HTTP/1.1\r\nHost: x\r\n\r\n')
    await wait_for_tasks(state)
    protocol.data_received(b'GET / HTTP/1.1\r\nHost: x\r\nE2-header-without-colon\r\n\r\n')

    client = h11.Connection(h11.CLIENT)
    client.send(h11.Request(method='GET', target='/', headers=[('Host', 'x')]))
    client.send(h11.EndOfMessage())
    client.receive_data(transport.output)
    client.receive_data(b'')
    while not isinstance(client.next_event(), h11.EndOfMessage):
        pass
    client.start_next_cycle()
    client.send(h11.Request(method='GET', target='/', headers=[('Host', 'x')]))
    response = client.next_event()

    assert response.status_code == 400
    assert_each_security_header_once(list(response.headers))
    assert transport.closed


@pytest.mark.asyncio
async def test_secure_h11_protocol_500_carries_the_security_headers():
    """Check that the 500 uvicorn sends for an app that fails before starting its response carries
    the security headers."""
    async def failing_app(scope, receive, send):
        raise RuntimeError('failed before http.response.start')

    protocol, transport, state = build_secure_h11_protocol(app=failing_app)
    protocol.data_received(b'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
    await wait_for_tasks(state)

    status, headers, _ = parse_response(transport)
    assert status == 500
    assert_each_security_header_once(headers)


@pytest.mark.asyncio
async def test_secure_h11_protocol_503_carries_the_security_headers():
    """Check that the 503 uvicorn sends when `limit_concurrency` is exceeded carries the security headers."""
    protocol, transport, state = build_secure_h11_protocol(limit_concurrency=0)
    protocol.data_received(b'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
    await wait_for_tasks(state)

    status, headers, _ = parse_response(transport)
    assert status == 503
    assert_each_security_header_once(headers)


@pytest.mark.asyncio
async def test_secure_h11_protocol_200_carries_each_security_header_once():
    """Check that an application response carries each security header once and no uvicorn `server`."""
    app = Starlette(routes=[Route('/', lambda request: PlainTextResponse('ok'))])
    protocol, transport, state = build_secure_h11_protocol(app=app)
    protocol.data_received(b'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
    await wait_for_tasks(state)

    status, headers, _ = parse_response(transport)
    assert status == 200
    assert_each_security_header_once(headers)
    assert (b'server', b'uvicorn') not in headers


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint, method, call_check", [
    (LOGIN_ENDPOINT, 'POST', True),
    (RUN_AS_LOGIN_ENDPOINT, 'POST', True),
    (LOGIN_ENDPOINT, 'GET', True),
    (RUN_AS_LOGIN_ENDPOINT, 'GET', True),
    (LOGIN_ENDPOINT, 'DELETE', False),
    (RUN_AS_LOGIN_ENDPOINT, 'DELETE', False),
    ('/agents', 'POST', False),
    ('/agents', 'GET', False),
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
        ret_response = await middleware.dispatch(request=mock_req, call_next=dispatch_mock)
        if call_check:
            mock_block_ip.assert_called_once_with(mock_req)
        else:
            mock_block_ip.assert_not_called()
        dispatch_mock.assert_awaited_once_with(mock_req)
        assert ret_response == response

# A request the router matched to an operation, as `CheckExpectHeaderMiddleware` expects to judge one
ROUTED_SCOPE = {'extensions': {'connexion_routing': {'operation_id': 'api.controllers.agent_controller.get_agents'}}}


def _login_scope_request(user: str = 'wazuh') -> Request:
    """A real login request (dict scope) carrying Basic credentials for `user`."""
    request = build_request(path=LOGIN_ENDPOINT)
    request.scope['headers'].append((b'authorization', _basic(user).encode()))
    return request


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize('refusal', [
    MaxRequestsException(code=6006),
    MaxRequestsException(code=6001),
    WazuhInternalError(1000),
    asyncio.CancelledError(),
])
async def test_check_block_ip_middleware_releases_non_credential_refusals(refusal):
    """A login refused for anything but its credentials (login queue full, rate limit, an error after
       authentication, a cancelled request) never counts towards the lockout, however many arrive at once."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 3}}
    middleware = CheckBlockedIP(AsyncApp(__name__))
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        for _ in range(10):
            with pytest.raises(type(refusal)):
                await middleware.dispatch(request=_login_scope_request(), call_next=AsyncMock(side_effect=refusal))

        assert mock_ip_stats == {}
        assert mock_ip_block == set()


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_check_block_ip_middleware_counts_credential_failures():
    """A login that fails its credentials (401) keeps its attempt and ends up blocking the user."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 3}}
    middleware = CheckBlockedIP(AsyncApp(__name__))
    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()) as mock_ip_block, \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        for _ in range(3):
            with pytest.raises(Unauthorized):
                await middleware.dispatch(request=_login_scope_request(),
                                          call_next=AsyncMock(side_effect=OAuthProblem(detail='bad')))

        assert mock_ip_stats[('ip', 'wazuh')]['attempts'] == 3
        assert ('ip', 'wazuh') in mock_ip_block
        with pytest.raises(ProblemException) as exc_info:
            await middleware.dispatch(request=_login_scope_request(), call_next=AsyncMock())
        assert exc_info.value.status == 403


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_check_block_ip_middleware_releases_an_attempt_once():
    """A login the controller already settled is not released a second time when it fails afterwards."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 5}}
    middleware = CheckBlockedIP(AsyncApp(__name__))
    previous_failures = {('ip', 'wazuh'): {'attempts': 2, 'pending': 0, 'timestamp': 10},
                         ('ip', None): {'attempts': 2, 'pending': 0, 'timestamp': 10}}

    async def handler_settles_then_fails(request):
        await settle_login_attempt(request)
        raise WazuhInternalError(1000)

    with patch("api.middlewares.ip_stats", new=deepcopy(previous_failures)) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()), \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        with pytest.raises(WazuhInternalError):
            await middleware.dispatch(request=_login_scope_request(), call_next=handler_settles_then_fails)

        assert mock_ip_stats == previous_failures


@pytest.mark.asyncio
async def test_check_block_ip_middleware_does_not_release_from_a_later_window():
    """A login whose window expired while it was in flight releases nothing: the entry now under its key
       counts other requests' failed attempts."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 5}}
    middleware = CheckBlockedIP(AsyncApp(__name__))
    later_window = {('ip', 'wazuh'): {'attempts': 1, 'timestamp': 400}, ('ip', None): {'attempts': 1, 'timestamp': 400}}

    async def handler_outlives_its_window(request):
        # block_time went by and a failed attempt of another request opened a new window.
        mock_ip_stats.clear()
        mock_ip_stats.update(deepcopy(later_window))
        raise WazuhInternalError(1000)

    with patch("api.middlewares.ip_stats", new={}) as mock_ip_stats, \
         patch("api.middlewares.ip_block", new=set()), \
         patch("api.middlewares.configuration.api_conf", new=api_conf):
        with freeze_time(datetime(1970, 1, 1, 0, 0, 10)), pytest.raises(WazuhInternalError):
            await middleware.dispatch(request=_login_scope_request(), call_next=handler_outlives_its_window)

        assert mock_ip_stats == later_window


@pytest.mark.asyncio
@pytest.mark.parametrize("expect_value", ['test-value', '100-continue'])
async def test_check_expect_header_middleware(expect_value):
    """Test expect header."""
    middleware = CheckExpectHeaderMiddleware(AsyncApp(__name__))

    mock_request = MagicMock(scope=ROUTED_SCOPE, headers={'Expect': expect_value})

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

    mock_request = MagicMock(scope={**ROUTED_SCOPE, 'path': '/agents'}, headers={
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
async def test_check_expect_header_middleware_escapes_the_logged_path():
    """The refused path is logged escaped: a percent-encoded line break must not forge an api.log entry."""
    middleware = CheckExpectHeaderMiddleware(AsyncApp(__name__))

    mock_request = MagicMock(headers={'Expect': '100-continue', 'Content-Length': '10'},
                             scope={**ROUTED_SCOPE, 'path': '/x\n2026/11/06 12:00:01 ERROR: FORGED-LINE'})

    with patch('api.middlewares.configuration.api_conf', new={'max_upload_size': 5}), \
            patch('api.middlewares.logger') as mock_logger:
        with pytest.raises(PayloadTooLargeException):
            await middleware.dispatch(mock_request, AsyncMock())

    args = mock_logger.warning.call_args.args
    assert args[1] == '/x\\n2026/11/06 12:00:01 ERROR: FORGED-LINE'
    assert '\n' not in args[0] % args[1:]


@pytest.mark.asyncio
async def test_check_expect_header_middleware_no_limit():
    """A `max_upload_size` of 0 disables the ceiling, so no declared length is refused at the header."""
    middleware = CheckExpectHeaderMiddleware(AsyncApp(__name__))

    mock_request = MagicMock(scope=ROUTED_SCOPE, headers={
        'Expect': '100-continue',
        'Content-Length': str(10 * 1024 * 1024 * 1024)
    })
    response = Response("Success")
    call_next_mock = AsyncMock(return_value=response)

    with patch('api.middlewares.configuration.api_conf', new={'max_upload_size': 0}):
        returned_response = await middleware.dispatch(mock_request, call_next_mock)

    call_next_mock.assert_called_once_with(mock_request)
    assert returned_response == response


@pytest.mark.asyncio
@pytest.mark.parametrize('headers', [
    {'Expect': 'test-value'},
    {'Expect': '100-continue', 'Content-Length': str(10 * 1024 * 1024 * 1024)},
], ids=['unmeetable', 'oversized'])
@pytest.mark.parametrize('scope, refused', [
    ({'extensions': {'connexion_routing': {'operation_id': 'api.controllers.agent_controller.get_agents'}}}, True),
    ({'extensions': {'connexion_routing': {'operation_id': None}}}, False),
    ({}, False),
    ({'extensions': None}, False),
], ids=['operation', 'no-operation', 'no-routing', 'none-extensions'])
async def test_check_expect_header_middleware_skips_a_request_with_no_operation(headers, scope, refused):
    """A request that matched no operation skipped security, so it is not refused 417 or 413 here."""
    middleware = CheckExpectHeaderMiddleware(AsyncApp(__name__))
    mock_request = MagicMock(headers=headers, scope=scope)
    response = Response("Success")
    call_next_mock = AsyncMock(return_value=response)

    with patch('api.middlewares.configuration.api_conf', new={'max_upload_size': 5}):
        if refused:
            with pytest.raises((ExpectFailedException, PayloadTooLargeException)):
                await middleware.dispatch(mock_request, call_next_mock)
            call_next_mock.assert_not_called()
        else:
            assert await middleware.dispatch(mock_request, call_next_mock) == response
            call_next_mock.assert_called_once_with(mock_request)


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize("username_with_special_chars", [
    'user\nname',
    'user\r\nname',
    'user\tname',
    'multi\n\r\tline',
    'normal_user',
])
async def test_access_log_forwards_raw_username_basic_auth(username_with_special_chars, mock_req):
    """Test that access_log forwards the Basic auth username untouched: custom_logging escapes it."""
    response = MagicMock()
    response.status_code = 401

    operation = MagicMock(name="operation")
    operation.method = "post"

    body = {}
    mock_req.json = AsyncMock(return_value=body)
    mock_req.query_params = {}
    mock_req.method = 'GET'
    mock_req.context = {}
    mock_req.scope = {'path': LOGIN_ENDPOINT}
    mock_req.headers = {'content-type': 'None'}

    encoded_creds = f'{username_with_special_chars}:password'
    sec_header = ('basic', encoded_creds)

    with TestContext(operation=operation), \
        patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.base64.b64decode', return_value=encoded_creds.encode("latin1")), \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value', return_value=sec_header):
        expected_time = datetime(1970, 1, 1, 0, 0, 10).timestamp()
        await access_log(request=mock_req, response=response, prev_time=expected_time)

        mock_custom_logging.assert_called_once()
        logged_username = mock_custom_logging.call_args[0][0]
        assert logged_username == username_with_special_chars


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize("username_with_special_chars", [
    'user\nname',
    'user\r\nname',
    'user\tname',
])
async def test_access_log_forwards_raw_username_jwt(username_with_special_chars, mock_req):
    """Test that access_log forwards the JWT username untouched: custom_logging escapes it."""
    response = MagicMock()
    response.status_code = 200

    operation = MagicMock(name="operation")
    operation.method = "post"

    body = {}
    mock_req.json = AsyncMock(return_value=body)
    mock_req.query_params = {}
    mock_req.method = 'GET'
    mock_req.context = {}
    mock_req.scope = {'path': '/agents'}
    mock_req.headers = {'content-type': 'None'}

    sec_header = ('bearer', {'sub': username_with_special_chars})

    with TestContext(operation=operation), \
        patch('api.middlewares.custom_logging') as mock_custom_logging, \
        patch('api.middlewares.jwt.decode', return_value=sec_header[1]), \
        patch('api.middlewares.generate_keypair', return_value=(None, None)), \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value', return_value=sec_header):
        expected_time = datetime(1970, 1, 1, 0, 0, 10).timestamp()
        await access_log(request=mock_req, response=response, prev_time=expected_time)

        mock_custom_logging.assert_called_once()
        logged_username = mock_custom_logging.call_args[0][0]
        assert logged_username == username_with_special_chars


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize("username_with_special_chars", [
    'user\nname',
    'user\r\nname',
    'user\tname',
    'user\x1b[2Jname',
])
async def test_access_log_warns_on_control_characters(username_with_special_chars, mock_req):
    """Test that access_log logs a one-line warning when usernames contain control characters."""
    response = MagicMock()
    response.status_code = 200

    operation = MagicMock(name="operation")
    operation.method = "post"

    body = {}
    mock_req.json = AsyncMock(return_value=body)
    mock_req.query_params = {}
    mock_req.method = 'GET'
    mock_req.context = {}
    mock_req.scope = {'path': '/agents\nforged'}
    mock_req.headers = {'content-type': 'None'}

    encoded_creds = f'{username_with_special_chars}:password'
    sec_header = ('basic', encoded_creds)

    with TestContext(operation=operation), \
        patch('api.middlewares.custom_logging'), \
        patch('api.middlewares.base64.b64decode', return_value=encoded_creds.encode("latin1")), \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value', return_value=sec_header), \
        patch('api.middlewares.logger.warning') as mock_warning:
        expected_time = datetime(1970, 1, 1, 0, 0, 10).timestamp()
        await access_log(request=mock_req, response=response, prev_time=expected_time)

        mock_warning.assert_called_once()
        warning_message = mock_warning.call_args[0][0]
        assert 'Username contains control characters' in warning_message
        assert 'Path: /agents\\nforged.' in warning_message
        assert '\n' not in warning_message


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_no_warning_for_normal_username(mock_req):
    """Test that access_log does not log a warning for normal usernames without control characters."""
    response = MagicMock()
    response.status_code = 200

    operation = MagicMock(name="operation")
    operation.method = "post"

    body = {}
    mock_req.json = AsyncMock(return_value=body)
    mock_req.query_params = {}
    mock_req.method = 'GET'
    mock_req.context = {}
    mock_req.scope = {'path': '/agents'}
    mock_req.headers = {'content-type': 'None'}

    encoded_creds = 'normal_user:password'
    sec_header = ('basic', encoded_creds)

    with TestContext(operation=operation), \
        patch('api.middlewares.custom_logging'), \
        patch('api.middlewares.base64.b64decode', return_value=encoded_creds.encode("latin1")), \
        patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value', return_value=sec_header), \
        patch('api.middlewares.logger.warning') as mock_warning:
        expected_time = datetime(1970, 1, 1, 0, 0, 10).timestamp()
        await access_log(request=mock_req, response=response, prev_time=expected_time)

        mock_warning.assert_not_called()


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_warns_on_429(mock_req):
    """Test that `access_log` logs a WARNING naming the IP and user when the response is a
       429 (rate-limit exhaustion), covering rejections from both the gate (code 6005) and
       the settle step (code 6001)."""
    response = MagicMock()
    response.status_code = 429

    operation = MagicMock(name="operation")
    operation.method = "post"

    body = {}
    mock_req.json = AsyncMock(return_value=body)
    mock_req.query_params = {}
    mock_req.method = 'GET'
    mock_req.context = {'user': 'wazuh'}
    mock_req.scope = {'path': '/agents'}
    mock_req.headers = {'content-type': 'None'}

    with TestContext(operation=operation), \
        patch('api.middlewares.custom_logging'), \
        patch('api.middlewares.rate_limit_warnings', new={}), \
        patch('api.middlewares.logger.warning') as mock_warning:
        expected_time = datetime(1970, 1, 1, 0, 0, 10).timestamp()
        await access_log(request=mock_req, response=response, prev_time=expected_time)

        mock_warning.assert_called_once_with(
            f'Maximum number of requests per minute reached. IP: {mock_req.client.host}. User: wazuh.')


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
@pytest.mark.parametrize('code, context, expected', [
    # Refused by the authenticated limit before authentication ran: no identity yet, still authenticated
    (6001, {}, 'Maximum number of requests per minute reached. IP: ip. User: wazuh.'),
    (6001, {'user': 'wazuh'}, 'Maximum number of requests per minute reached. IP: ip. User: wazuh.'),
    (6005, {}, 'Maximum number of unauthenticated requests per minute reached. IP: ip.'),
])
async def test_access_log_names_the_limit_that_refused(mock_req, code, context, expected):
    """The 429 warning names the limit the request hit, not whether the context carries an identity."""
    middleware = CheckRateLimitsMiddleware(AsyncApp(__name__))
    mock_req.url = MagicMock()
    mock_req.url.path = '/agents'
    mock_req.scope = {'path': '/agents', 'extensions': {}}
    api_conf = {'access': {'max_request_per_minute': 300, 'max_unauthenticated_request_per_minute': 10}}

    with patch('api.middlewares.configuration.api_conf', new=api_conf), \
            patch('api.middlewares.is_authenticated_bucket_exhausted', new=AsyncMock(return_value=code == 6001)), \
            patch('api.middlewares.charge_unauthenticated_request', new=AsyncMock(return_value=code)), \
            pytest.raises(ProblemException) as exc_info:
        await middleware.dispatch(request=mock_req, call_next=AsyncMock(side_effect=Unauthorized()))
    assert exc_info.value.ext.get('code') == code

    response = MagicMock()
    response.status_code = 429
    mock_req.json = AsyncMock(return_value={})
    mock_req.query_params = {}
    mock_req.method = 'GET'
    mock_req.context = context
    mock_req.headers = {'Authorization': 'Basic ' + base64.b64encode(b'wazuh:pass').decode()}

    with patch('api.middlewares.custom_logging'), \
            patch('api.middlewares.rate_limit_warnings', new={}), \
            patch('api.middlewares.logger.warning') as mock_warning:
        await access_log(request=mock_req, response=response, prev_time=datetime(1970, 1, 1, 0, 0, 10).timestamp())

    mock_warning.assert_called_once_with(expected)


def test_warn_rate_limited_is_throttled():
    """One WARNING per client and user and interval, carrying the count of the refusals it stood for."""
    with patch('api.middlewares.rate_limit_warnings', new={}), \
            patch('api.middlewares.logger.warning') as mock_warning, \
            freeze_time(datetime(1970, 1, 1, 0, 0, 10)) as frozen:
        for _ in range(5):
            warn_rate_limited('1.2.3.4', 'wazuh')
        warn_rate_limited('1.2.3.4', 'other')
        assert mock_warning.call_args_list == [
            call('Maximum number of requests per minute reached. IP: 1.2.3.4. User: wazuh.'),
            call('Maximum number of requests per minute reached. IP: 1.2.3.4. User: other.'),
        ]

        mock_warning.reset_mock()
        frozen.tick(RATE_LIMIT_WARNING_INTERVAL_SECONDS)
        warn_rate_limited('1.2.3.4', 'wazuh')
        mock_warning.assert_called_once_with(
            'Maximum number of requests per minute reached. IP: 1.2.3.4. User: wazuh. '
            '4 more request(s) refused since the previous warning.')


def test_warn_rate_limited_unauthenticated_is_keyed_by_client():
    """An unauthenticated caller rotating the user it claims still gets one WARNING per client and interval."""
    with patch('api.middlewares.rate_limit_warnings', new={}), \
            patch('api.middlewares.logger.warning') as mock_warning, \
            freeze_time(datetime(1970, 1, 1, 0, 0, 10)) as frozen:
        for i in range(16):
            warn_rate_limited('1.2.3.4', f'user{i}', authenticated=False)
        # Another address of the same IPv6 /64 is the same client.
        warn_rate_limited('2001:db8::1', 'a', authenticated=False)
        warn_rate_limited('2001:db8::2', 'b', authenticated=False)
        assert mock_warning.call_args_list == [
            call('Maximum number of unauthenticated requests per minute reached. IP: 1.2.3.4.'),
            call('Maximum number of unauthenticated requests per minute reached. IP: 2001:db8::1.'),
        ]

        mock_warning.reset_mock()
        frozen.tick(RATE_LIMIT_WARNING_INTERVAL_SECONDS)
        warn_rate_limited('1.2.3.4', 'user99', authenticated=False)
        mock_warning.assert_called_once_with(
            'Maximum number of unauthenticated requests per minute reached. IP: 1.2.3.4. '
            '15 more request(s) refused since the previous warning.')


@pytest.mark.asyncio
async def test_access_log_unauthenticated_429_is_keyed_by_client(mock_req):
    """A 429 for a caller the API did not authenticate is not keyed by the user it claims."""
    response = MagicMock()
    response.status_code = 429
    mock_req.query_params = {}
    mock_req.method = 'POST'
    mock_req.context = {}
    mock_req.scope = {'path': '/security/user/authenticate'}
    mock_req.headers = {'content-type': 'None'}

    with TestContext(operation=MagicMock()), \
            patch('api.middlewares.custom_logging'), \
            patch('api.middlewares.rate_limit_warnings', new={}), \
            patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value') as mock_auth, \
            patch('api.middlewares.logger.warning') as mock_warning:
        for name in ('alice', 'bob', 'carol'):
            mock_auth.return_value = ('basic', base64.b64encode(f'{name}:x'.encode()).decode())
            await access_log(request=mock_req, response=response, prev_time=time.time())

    mock_warning.assert_called_once_with(
        f'Maximum number of unauthenticated requests per minute reached. IP: {mock_req.client.host}.')


@pytest.mark.asyncio
async def test_access_log_names_a_login_refused_by_the_queue(mock_req):
    """A 429 for a full login queue is logged as that, once per client and interval, not as a request rate."""
    response = MagicMock()
    response.status_code = 429
    mock_req.query_params = {}
    mock_req.method = 'POST'
    mock_req.context = {}
    mock_req.scope = {'path': '/security/user/authenticate', 'extensions': {RATE_LIMIT_CODE_KEY: 6006}}
    mock_req.headers = {'content-type': 'None'}

    with TestContext(operation=MagicMock()), \
            patch('api.middlewares.custom_logging'), \
            patch('api.middlewares.rate_limit_warnings', new={}), \
            patch('api.middlewares.AbstractSecurityHandler.get_auth_header_value') as mock_auth, \
            patch('api.middlewares.logger.warning') as mock_warning:
        for name in ('alice', 'bob'):
            mock_auth.return_value = ('basic', base64.b64encode(f'{name}:x'.encode()).decode())
            await access_log(request=mock_req, response=response, prev_time=time.time())

    mock_warning.assert_called_once_with(f'Too many login attempts are being processed. IP: {mock_req.client.host}.')


@pytest.mark.asyncio
async def test_check_blocked_ip_warning_is_throttled(mock_req):
    """A blocked client retrying, under any user name, logs one WARNING per interval."""
    api_conf = {'access': {'block_time': 300, 'max_login_attempts': 50}}
    now = get_utc_now().timestamp()
    with patch('api.middlewares.ip_stats', new={CLIENT_KEY: {'attempts': 500, 'timestamp': now}}), \
            patch('api.middlewares.ip_block', new={CLIENT_KEY}), \
            patch('api.middlewares.configuration.api_conf', new=api_conf), \
            patch('api.middlewares.rate_limit_warnings', new={}), \
            patch('api.middlewares.logger.warning') as mock_warning:
        for _ in range(6):
            with pytest.raises(ProblemException):
                await check_blocked_ip(mock_req)

    mock_warning.assert_called_once()
    assert 'IP blocked due to exceeded number of logins attempts' in mock_warning.call_args[0][0]


def test_warn_rate_limited_bounds_its_memory():
    """The tracked clients never exceed RATE_LIMIT_WARNING_MAX_KEYS."""
    with patch('api.middlewares.rate_limit_warnings', new={}) as warnings, \
            patch('api.middlewares.RATE_LIMIT_WARNING_MAX_KEYS', 3), \
            patch('api.middlewares.logger.warning') as mock_warning:
        for i in range(10):
            warn_rate_limited(f'10.0.0.{i}', 'wazuh')
        assert len(warnings) <= 3
        assert mock_warning.call_count == 10


@pytest.mark.asyncio
@freeze_time(datetime(1970, 1, 1, 0, 0, 10))
async def test_access_log_no_warning_for_200(mock_req):
    """Guard against a too-broad condition: a normal 200 response must not trigger the new
       429 WARNING branch."""
    response = MagicMock()
    response.status_code = 200

    operation = MagicMock(name="operation")
    operation.method = "post"

    body = {}
    mock_req.json = AsyncMock(return_value=body)
    mock_req.query_params = {}
    mock_req.method = 'GET'
    mock_req.context = {'user': 'wazuh'}
    mock_req.scope = {'path': '/agents'}
    mock_req.headers = {'content-type': 'None'}

    with TestContext(operation=operation), \
        patch('api.middlewares.custom_logging'), \
        patch('api.middlewares.logger.warning') as mock_warning:
        expected_time = datetime(1970, 1, 1, 0, 0, 10).timestamp()
        await access_log(request=mock_req, response=response, prev_time=expected_time)

        mock_warning.assert_not_called()


def default_auth_context_limit():
    """Pin the live auth context limit to its default, so the host's installed api.yaml can't skew the test."""
    return patch.dict('api.middlewares.configuration.api_conf',
                      {'auth_context_max_payload_size': AUTH_CONTEXT_MAX_PAYLOAD_SIZE})


def build_ad_ldap_payload(group_count):
    """Build an AD/LDAP-shaped run_as authentication context with `group_count` group entries.

    Parameters
    ----------
    group_count : int
        Number of group entries in the context.

    Returns
    -------
    bytes
        Serialised authentication context.
    """
    auth_context = {
        'auth_context': {
            'user': 'jdoe@example.com',
            'department': 'Security Operations',
            'groups': [
                {
                    'name': f'CN=WazuhGroup{i:04d},OU=Groups,DC=example,DC=com',
                    'sid': f'S-1-5-21-1234567890-987654321-1122334455-{10000 + i}',
                }
                for i in range(group_count)
            ],
        }
    }
    return json.dumps(auth_context).encode()


@pytest.mark.asyncio
async def test_check_auth_context_size_middleware_honours_the_configured_limit():
    """Check that the live `auth_context_max_payload_size` governs, not the module default."""
    custom_limit = 2048
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)
    request = build_request(path=RUN_AS_LOGIN_ENDPOINT, content_length=custom_limit + 1)
    middleware = CheckAuthContextSizeMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch.dict('api.middlewares.configuration.api_conf',
                    {'auth_context_max_payload_size': custom_limit}), \
         pytest.raises(PayloadTooLargeException) as exc_info:
        await middleware.dispatch(request=request, call_next=dispatch_mock)

    assert exc_info.value.status == 413
    assert str(custom_limit) in exc_info.value.detail
    dispatch_mock.assert_not_awaited()

    # The same declared length is below the default limit, so it goes through untouched.
    with default_auth_context_limit():
        assert await middleware.dispatch(request=request, call_next=dispatch_mock) == response


@pytest.mark.asyncio
async def test_check_auth_context_size_middleware_admits_an_ad_ldap_context():
    """Check that an AD/LDAP context larger than the logging limit is not refused."""
    body = build_ad_ldap_payload(200)
    assert MAX_LOGGED_BODY_SIZE < len(body) < AUTH_CONTEXT_MAX_PAYLOAD_SIZE
    response = MagicMock()
    dispatch_mock = AsyncMock(return_value=response)
    request = build_request(path=RUN_AS_LOGIN_ENDPOINT, content_length=len(body))
    middleware = CheckAuthContextSizeMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with default_auth_context_limit():
        assert await middleware.dispatch(request=request, call_next=dispatch_mock) == response


@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_caches_an_auth_context_over_the_logging_limit():
    """Check that the run_as path is bounded by the auth context limit, not by the logging one.

    `CheckAuthContextSizeMiddleware` admits a context up to `auth_context_max_payload_size`, and a
    body this layer does not cache reaches `access_log` with nothing to hash: the attempt would be
    logged without its auth context hash.
    """
    body = build_ad_ldap_payload(120)
    assert MAX_LOGGED_BODY_SIZE < len(body) < AUTH_CONTEXT_MAX_PAYLOAD_SIZE
    response = MagicMock()
    response.status_code = 200
    dispatch_mock = AsyncMock(return_value=response)
    request = build_request(path=RUN_AS_LOGIN_ENDPOINT, content_length=len(body),
                            receive=chunked_receive(body, 1))
    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch('api.middlewares.access_log'), \
         patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=request), \
         default_auth_context_limit():
        assert await middleware.dispatch(request=request, call_next=dispatch_mock) == response

    assert request._body == body


@pytest.mark.asyncio
async def test_wazuh_access_logger_middleware_respects_the_configured_auth_context_limit():
    """Check that lowering the option also lowers what this layer is willing to buffer."""
    custom_limit = 2048
    response = MagicMock()
    response.status_code = 200
    dispatch_mock = AsyncMock(return_value=response)
    # `build_request` fails the read, so caching anything at all shows up as an error.
    request = build_request(path=RUN_AS_LOGIN_ENDPOINT, content_length=custom_limit + 1)
    middleware = WazuhAccessLoggerMiddleware(AsyncApp(__name__), dispatch=dispatch_mock)

    with patch('api.middlewares.access_log'), \
         patch('api.middlewares.ConnexionRequest.from_starlette_request', return_value=request), \
         patch.dict('api.middlewares.configuration.api_conf',
                    {'auth_context_max_payload_size': custom_limit}):
        assert await middleware.dispatch(request=request, call_next=dispatch_mock) == response

    assert not hasattr(request, '_body')

