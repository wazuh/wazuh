# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import binascii
import json
import hashlib
import time
import logging
import base64
import jwt
import asyncio

from typing import Optional

from starlette.requests import Request
from starlette.responses import Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.middleware.cors import CORSMiddleware

from connexion import AsyncApp
from connexion.exceptions import OAuthProblem
from connexion.lifecycle import ConnexionRequest
from connexion.middleware import MiddlewarePosition
from connexion.security import AbstractSecurityHandler

from content_size_limit_asgi import ContentSizeLimitMiddleware

from secure import Secure, ContentSecurityPolicy, XFrameOptions, Server

from wazuh.core.utils import get_utc_now

from api import configuration
from api.alogging import MAX_LOGGED_BODY_SIZE, custom_logging
from api.authentication import generate_keypair, JWT_ALGORITHM
from api.api_exception import BlockedIPException, MaxRequestsException, ExpectFailedException, \
    PayloadTooLargeException

# Default of the max event requests allowed per minute
MAX_REQUESTS_EVENTS_DEFAULT = 30

# Variable used to specify an unknown user
UNKNOWN_USER_STRING = "unknown_user"

# Run_as login endpoint path
RUN_AS_LOGIN_ENDPOINT = "/security/user/authenticate/run_as"
LOGIN_ENDPOINT = '/security/user/authenticate'
# Starlette also serves HEAD on every GET route, so the GET login accepts it
LOGIN_METHODS = {'GET', 'HEAD', 'POST'}

# Authentication context hash key
HASH_AUTH_CONTEXT_KEY = 'hash_auth_context'

# API secure headers
server = Server().set("Wazuh")
csp = ContentSecurityPolicy().set('none')
xfo = XFrameOptions().deny()
secure_headers = Secure(server=server, csp=csp, xfo=xfo)

logger = logging.getLogger('wazuh-api')
start_stop_logger = logging.getLogger('start-stop-api')

ip_stats = dict()
ip_block = set()
ip_lock = asyncio.Lock()
general_request_counter = 0
general_current_time = None
events_request_counter = 0
events_current_time = None


def get_declared_content_length(request: Request) -> Optional[int]:
    """Return the declared Content-Length, or None if absent, invalid, negative or chunked."""
    if 'transfer-encoding' in request.headers:
        return None

    try:
        declared_length = int(request.headers.get('content-length'))
    except (TypeError, ValueError):
        return None

    return declared_length if declared_length >= 0 else None


async def access_log(request: ConnexionRequest, response: Response, prev_time: time):
    """Generate Log message from the request."""

    time_diff = time.time() - prev_time

    context = request.context if hasattr(request, 'context') else {}
    headers = request.headers if hasattr(request, 'headers') else {}
    path = request.scope.get('path', '') if hasattr(request, 'scope') else ''
    host = request.client.host if hasattr(request, 'client') else ''
    method = request.method if hasattr(request, 'method') else ''
    query = dict(request.query_params) if hasattr(request, 'query_params') else {}
    hash_auth_context = context.get('token_info', {}).get(HASH_AUTH_CONTEXT_KEY, '')

    # The identity is only in the context once authentication has succeeded
    log_body = bool(context.get('user', None) or context.get('token_info', None))

    # Parse only the bytes cached by the middleware, and only if they are going to be used
    body_read = hasattr(request, '_body')
    body = {}
    if body_read and (log_body or path == RUN_AS_LOGIN_ENDPOINT):
        try:
            body = await request.json()
        except RecursionError:
            body = {}
    if not body_read and path == RUN_AS_LOGIN_ENDPOINT and 'run_as_auth_context' in context:
        body, body_read = dict(context['run_as_auth_context']), True

    if 'password' in query:
        query['password'] = '****'
    # request.json() can return None or a non-dict for malformed or non-object payloads
    if isinstance(body, dict):
        if 'password' in body:
            body['password'] = '****'
        if 'key' in body and '/agents' in path:
            body['key'] = '****'

    # Get the username from the request. If it is not found in the context, try
    # to get it from the headers using basic or bearer authentication methods.
    if not (user := context.get('user', None)):
        try:
            auth_type, user_passw = AbstractSecurityHandler.get_auth_header_value(request)
            if auth_type == 'basic':
                user, _ = base64.b64decode(user_passw).decode("latin1").split(":", 1)
            elif auth_type == 'bearer':
                s = jwt.decode(user_passw, generate_keypair()[1],
                            algorithms=[JWT_ALGORITHM],
                            audience='Wazuh API REST',
                            options={'verify_exp': False})
                user = s['sub']
                if HASH_AUTH_CONTEXT_KEY in s:
                    hash_auth_context = s[HASH_AUTH_CONTEXT_KEY]
        except (KeyError, IndexError, binascii.Error, jwt.exceptions.PyJWTError, OAuthProblem):
            user = UNKNOWN_USER_STRING

    # Create hash if run_as login
    if not hash_auth_context and path == RUN_AS_LOGIN_ENDPOINT and body_read:
        hash_auth_context = hashlib.blake2b(json.dumps(body).encode(),
                                            digest_size=16).hexdigest()

    # The hash is kept even when the body is not logged
    if not log_body:
        body = {}

    custom_logging(user, host, method, path, query, body, time_diff, response.status_code,
                   hash_auth_context=hash_auth_context, headers=headers)
    if response.status_code == 403 and \
        path in {LOGIN_ENDPOINT, RUN_AS_LOGIN_ENDPOINT} and \
            method in LOGIN_METHODS:
        logger.warning(f'IP blocked due to exceeded number of logins attempts: {host}')


async def check_blocked_ip(request: Request):
    """Blocks/unblocks the IPs that are requesting an API token, counting the attempt.

    The attempt is counted in the same locked section that checks the block, before the
    request is dispatched to authentication, so concurrent requests observe each other's
    in-flight attempts instead of only already-recorded failures.

    Parameters
    ----------
    request : Request
        HTTP request.
    block_time : int
        Block time used to decide if the IP is going to be unlocked.

    """
    global ip_block, ip_stats
    access_conf = configuration.api_conf['access']
    block_time = access_conf['block_time']
    max_login_attempts = access_conf['max_login_attempts']
    host = request.client.host

    async with ip_lock:
        try:
            if get_utc_now().timestamp() - block_time >= ip_stats[host]['timestamp']:
                del ip_stats[host]
                ip_block.remove(host)
        except (KeyError, ValueError):
            pass

        if host in ip_block:
            raise BlockedIPException(
                status=403,
                title="Permission Denied",
                detail="Limit of login attempts reached. The current IP has been blocked due "
                       "to a high number of login attempts"
            )

        # The timestamp is only set when the entry is created so `block_time` counts from the first attempt.
        if host not in ip_stats:
            ip_stats[host] = {'attempts': 1, 'timestamp': get_utc_now().timestamp()}
        else:
            ip_stats[host]['attempts'] += 1

        if ip_stats[host]['attempts'] >= max_login_attempts:
            ip_block.add(host)


async def settle_login_attempt(request: Request):
    """Release the attempt reserved by `check_blocked_ip` for a successful login.

    Only failed login attempts should count towards `max_login_attempts`, so a
    successful authentication releases the attempt that was counted at the gate
    before credential validation ran.

    Parameters
    ----------
    request : Request
        HTTP request.
    """
    global ip_block, ip_stats
    max_login_attempts = configuration.api_conf['access']['max_login_attempts']
    host = request.client.host

    async with ip_lock:
        if host not in ip_stats:
            return

        attempts = ip_stats[host]['attempts'] - 1
        # An entry with no outstanding attempts is dropped so the next window starts at the next attempt.
        if attempts > 0:
            ip_stats[host]['attempts'] = attempts
        else:
            del ip_stats[host]
        if attempts < max_login_attempts:
            ip_block.discard(host)


def check_rate_limit(
    request_counter_key: str,
    current_time_key: str,
    max_requests: int,
    error_code: int
) -> int:
    """Check that the maximum number of requests per minute
    passed in `max_requests` is not exceeded.

    Parameters
    ----------
    request_counter_key : str
        Key of the request counter variable to get from globals() dict.
    current_time_key : str
        Key of the current time variable to get from globals() dict.
    max_requests : int
        Maximum number of requests per minute permitted.
    error_code : int
        error code to return if the counter is greater than max_requests.

    Return
    ------
        0 if the counter is greater than max_requests
        else error_code.
    """
    if not globals()[current_time_key]:
        globals()[current_time_key] = get_utc_now().timestamp()

    if get_utc_now().timestamp() - 60 <= globals()[current_time_key]:
        globals()[request_counter_key] += 1
    else:
        globals()[request_counter_key] = 0
        globals()[current_time_key] = get_utc_now().timestamp()

    if globals()[request_counter_key] > max_requests:
        return error_code

    return 0


class CheckRateLimitsMiddleware(BaseHTTPMiddleware):
    """Rate Limits Middleware."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """"Check request limits per minute."""
        max_request_per_minute = configuration.api_conf['access']['max_request_per_minute']
        error_code = check_rate_limit(
            'general_request_counter',
            'general_current_time',
            max_request_per_minute,
            6001)

        if request.url.path == '/events':
            error_code = check_rate_limit(
                'events_request_counter',
                'events_current_time',
                MAX_REQUESTS_EVENTS_DEFAULT,
                6005)

        if error_code:
            raise MaxRequestsException(code=error_code)
        else:
            return await call_next(request)


class CheckBlockedIP(BaseHTTPMiddleware):
    """Rate Limits Middleware."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """"Update and check if the client IP is locked."""
        if request.url.path in {LOGIN_ENDPOINT, RUN_AS_LOGIN_ENDPOINT} \
           and request.method in LOGIN_METHODS:
            await check_blocked_ip(request)
        return await call_next(request)


class WazuhAccessLoggerMiddleware(BaseHTTPMiddleware):
    """Middleware to log custom Access messages."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Log Wazuh access information.

        Parameters
        ----------
        request : Request
            HTTP Request received.
        call_next :  RequestResponseEndpoint
            Endpoint callable to be executed.

        Returns
        -------
        Response
            Returned response.
        """
        prev_time = time.time()

        # Shared with connexion's copy of the scope, so access_log sees the identity set by the security handler
        request.scope.setdefault('extensions', {})

        # Buffer only small bodies, so access_log can still log them after the stream is consumed.
        # Larger or chunked ones are left for the endpoint and are not logged.
        content_length = get_declared_content_length(request)
        if content_length is not None and 0 < content_length <= MAX_LOGGED_BODY_SIZE:
            # Related to https://github.com/wazuh/wazuh/issues/24060.
            await request.body()

        response = await call_next(request)
        await access_log(ConnexionRequest.from_starlette_request(request), response, prev_time)
        return response


class SecureHeadersMiddleware(BaseHTTPMiddleware):
    """Secure headers Middleware."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Check and modifies the response headers with secure package.

        Parameters
        ----------
        request : Request
            HTTP Request received.
        call_next :  RequestResponseEndpoint
            Endpoint callable to be executed.

        Returns
        -------
        Response
            Returned response.
        """
        resp = await call_next(request)
        secure_headers.framework.starlette(resp)
        return resp

class CheckExpectHeaderMiddleware(BaseHTTPMiddleware):
    """Middleware to check for the 'Expect' header in incoming requests."""

    async def dispatch(self, request: ConnexionRequest, call_next: RequestResponseEndpoint) -> Response:
        """Refuse an expectation this API cannot meet, before the body behind it is read.

        An expectation other than `100-continue` is refused with 417, the status RFC 9110 reserves
        for one the server will not meet. A `100-continue` whose declared length is already above
        `max_upload_size` is refused with 413 instead: the expectation itself is understood, it is
        the body it announces that is too large, and 413 is the status every other size ceiling in
        this API answers with.

        Parameters
        ----------
            request : Request
            HTTP Request received.
        call_next :  RequestResponseEndpoint
            Endpoint callable to be executed.
        
        Returns
        -------
            Returned response.

        Raises
        ------
        ExpectFailedException
            If the request expects something other than `100-continue`.
        PayloadTooLargeException
            If the request declares a body above `max_upload_size`.
        """
        
        if 'Expect' not in request.headers:
            response = await call_next(request)
            return response
        else:
            expect_value = request.headers["Expect"].lower()
            
            if expect_value != '100-continue':
                raise ExpectFailedException(status=417, title="Expectation failed", detail="Unknown Expect")
            
            if 'Content-Length' in request.headers:
                content_length = int(request.headers["Content-Length"])
                max_upload_size = configuration.api_conf["max_upload_size"]
                if max_upload_size and content_length > max_upload_size:
                    logger.warning(
                        "Rejected a request to %s: Maximum content size limit (%s) exceeded (%s bytes declared)",
                        request.scope.get('path', ''), max_upload_size, content_length)
                    raise PayloadTooLargeException(
                        title="Request Entity Too Large",
                        detail=f"Maximum content size limit ({max_upload_size}) exceeded "
                               f"({content_length} bytes declared)")
                
        response = await call_next(request)
        return response


def setup_middlewares(app: AsyncApp):
    """Register every API middleware on `app`, in the only order that keeps the size ceiling a 413.

    `ContentSizeLimitMiddleware` enforces `max_upload_size` by wrapping the ASGI receive channel and
    raising `ContentSizeExceeded` from inside the receive call that crosses the limit. That exception
    has to reach connexion's exception middleware to become a 413, and a `BaseHTTPMiddleware` runs
    everything below it inside its own anyio task group: an exception crossing that boundary arrives
    wrapped in an `ExceptionGroup` the exception middleware does not handle, and `ServerErrorMiddleware`
    renders it as a 500. A `BaseHTTPMiddleware` registered *above* the ceiling is harmless; one *below*
    it turns every oversized body into a 500.

    connexion inserts a middleware immediately before the class named by its position, so two
    registered at the same position stack in registration order, the later one landing below the
    earlier. Registering the ceiling last is therefore what keeps every `BaseHTTPMiddleware` above it,
    and `BEFORE_VALIDATION` is what keeps it above `RequestValidationMiddleware`, the layer that reads
    the body of every endpoint that declares a JSON schema.

    A middleware added after this function, or at a position below `BEFORE_VALIDATION`, silently takes
    the ceiling back to answering 500. Add it inside this function instead, before the ceiling.

    Parameters
    ----------
    app : AsyncApp
        Connexion application to register the middlewares on.
    """
    api_conf = configuration.api_conf

    if api_conf['access']['max_request_per_minute'] > 0:
        app.add_middleware(CheckRateLimitsMiddleware, MiddlewarePosition.BEFORE_SECURITY)
    # Judged before request validation reads the body, and above the ceiling. Its default position,
    # BEFORE_CONTEXT, left it below every reader of the body, where it swallowed the ceiling's
    # ContentSizeExceeded for the endpoints request validation does not read -- the XML and
    # octet-stream configuration uploads, the very requests max_upload_size exists to bound.
    app.add_middleware(CheckExpectHeaderMiddleware, MiddlewarePosition.BEFORE_VALIDATION)
    app.add_middleware(CheckBlockedIP, MiddlewarePosition.BEFORE_SECURITY)
    app.add_middleware(WazuhAccessLoggerMiddleware, MiddlewarePosition.BEFORE_EXCEPTION)
    # Its default position, BEFORE_CONTEXT, is below the ceiling, where it turns every oversized
    # body into a 500.
    app.add_middleware(SecureHeadersMiddleware, MiddlewarePosition.BEFORE_EXCEPTION)

    # Enable CORS
    if api_conf['cors']['enabled']:
        app.add_middleware(
            CORSMiddleware,
            position=MiddlewarePosition.BEFORE_EXCEPTION,
            allow_origins=api_conf['cors']['source_route'],
            expose_headers=api_conf['cors']['expose_headers'],
            allow_headers=api_conf['cors']['allow_headers'],
            allow_credentials=api_conf['cors']['allow_credentials'],
        )

    # Maximum body size that the API accepts, in bytes (0 disables the ceiling). This must stay the
    # last middleware registered -- see this function's docstring.
    if api_conf['max_upload_size']:
        app.add_middleware(ContentSizeLimitMiddleware, MiddlewarePosition.BEFORE_VALIDATION,
                           max_content_size=api_conf['max_upload_size'])
    