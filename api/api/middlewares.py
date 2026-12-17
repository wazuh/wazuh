# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import ipaddress
import json
import hashlib
import time
import logging
import math
import base64
import jwt
import asyncio
import anyio

from typing import Optional

import h11

from starlette.requests import ClientDisconnect, Request
from starlette.responses import Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.middleware.cors import CORSMiddleware

from connexion import AsyncApp
from connexion.exceptions import OAuthProblem, Unauthorized
from connexion.lifecycle import ConnexionRequest
from connexion.middleware import MiddlewarePosition
from connexion.security import AbstractSecurityHandler

from content_size_limit_asgi import ContentSizeLimitMiddleware

from secure import Secure, ContentSecurityPolicy, XFrameOptions, Server

from uvicorn.protocols.http.h11_impl import H11Protocol, STATUS_PHRASES

from wazuh.core.exception import WazuhInternalError
from wazuh.core.utils import get_utc_now

from api import configuration
from api.alogging import MAX_LOGGED_BODY_SIZE, control_chars_pattern, custom_logging, escape_control_chars
from api.authentication import generate_keypair, JWT_ALGORITHM
from api.api_exception import BlockedIPException, ExpectFailedException, MaxRequestsException, PayloadTooLargeException

# Variable used to specify an unknown user
UNKNOWN_USER_STRING = "unknown_user"

# Run_as login endpoint path
RUN_AS_LOGIN_ENDPOINT = "/security/user/authenticate/run_as"
LOGIN_ENDPOINT = '/security/user/authenticate'

# Authentication context hash key
HASH_AUTH_CONTEXT_KEY = 'hash_auth_context'

# Default of the max auth_context payload size in bytes (see api.yaml `auth_context_max_payload_size`).
# Literal on purpose: `read_yaml_config()` merges the installed api.yaml into `default_api_configuration`
# in place, so that dict stops holding the default as soon as the option is set.
AUTH_CONTEXT_MAX_PAYLOAD_SIZE = 64 * 1024

# Scope extensions key under which a middleware leaves a body it has already read, for the layers
# above it -- which never see the stream -- to report
CACHED_BODY_KEY = 'wazuh_cached_body'

# Written to the access log in place of the run_as authorization context below debug level
AUTH_CONTEXT_NOT_LOGGED = '<authorization context not logged; see hash_auth_context>'

# API secure headers
server = Server().set("Wazuh")
csp = ContentSecurityPolicy().default_src("'none'").frame_ancestors("'none'")
xfo = XFrameOptions().deny()
secure_headers = Secure(server=server, csp=csp, xfo=xfo)

logger = logging.getLogger('wazuh-api')
start_stop_logger = logging.getLogger('start-stop-api')

ip_stats = dict()
ip_block = set()
ip_lock = asyncio.Lock()
general_request_stats: dict = {}
general_request_lock = asyncio.Lock()

# Rolling-window length used by the general_request_stats buckets below
RATE_LIMIT_WINDOW_SECONDS = 60
# Error code of the authenticated request limit, and the scope `extensions` key recording which limit refused a request
AUTHENTICATED_RATE_LIMIT_CODE = 6001
RATE_LIMIT_CODE_KEY = 'wazuh_rate_limit_code'
# Error code of the unauthenticated request limit
UNAUTHENTICATED_RATE_LIMIT_CODE = 6005
# Header a request refused by one of the two request limits is answered with: the seconds until its window ends
RETRY_AFTER_HEADER = 'Retry-After'
# Error code of a login refused because too many password checks are already waiting (`api.authentication.LoginGate`)
LOGIN_QUEUE_FULL_CODE = 6006

# Prefix length an IPv6 client is grouped by in the pre-authentication limiters
CLIENT_IPV6_PREFIX = 64

# Longest user name the login lockout keys on, the API's own limit for a user name
LOGIN_USERNAME_MAX_LENGTH = 64

# How many times `max_login_attempts` a client may fail across all user names before it is blocked
# for all of them
LOGIN_CLIENT_ATTEMPTS_FACTOR = 10
# ASGI scope key of the marker `CheckBlockedIP` sets on a counted login, so its attempt is released at most once.
LOGIN_ATTEMPT_SCOPE_KEY = 'wazuh.login_attempt'

# A client over its rate limit gets a 429 per request, and a blocked one a 403 per login; the WARNING naming it is
# written at most once per this many seconds for each key (see `warn_rate_limited` and `check_blocked_ip`), with the
# count of the refusals in between.
RATE_LIMIT_WARNING_INTERVAL_SECONDS = 60
# Most keys that interval is tracked for at once.
RATE_LIMIT_WARNING_MAX_KEYS = 10000
rate_limit_warnings: dict = {}


def warn_throttled(key: tuple, message: str):
    """Log `message` as a WARNING at most once per interval for `key`.

    The calls that are not logged are counted and reported on the next warning for the same key.

    Parameters
    ----------
    key : tuple
        What the warning is throttled by.
    message : str
        Warning to log.
    """
    now = time.time()
    entry = rate_limit_warnings.get(key)
    if entry is not None and now - entry['since'] < RATE_LIMIT_WARNING_INTERVAL_SECONDS:
        entry['suppressed'] += 1
        return

    suppressed = entry['suppressed'] if entry is not None else 0
    if entry is None and len(rate_limit_warnings) >= RATE_LIMIT_WARNING_MAX_KEYS:
        for expired in [k for k, v in rate_limit_warnings.items()
                        if now - v['since'] >= RATE_LIMIT_WARNING_INTERVAL_SECONDS]:
            del rate_limit_warnings[expired]
        if len(rate_limit_warnings) >= RATE_LIMIT_WARNING_MAX_KEYS:
            rate_limit_warnings.clear()
    rate_limit_warnings[key] = {'since': now, 'suppressed': 0}

    if suppressed:
        message += f' {suppressed} more request(s) refused since the previous warning.'
    logger.warning(message)


def rate_limited(request: Request, code: int) -> MaxRequestsException:
    """Build the 429 for `request` and record which limit refused it, for `access_log`.

    The record goes into the scope's `extensions`, the dict `WazuhAccessLoggerMiddleware` creates before dispatching,
    which every copy of the scope shares.

    Parameters
    ----------
    request : Request
        Request refused.
    code : int
        Wazuh error code of the limit hit (6001 authenticated, 6005 unauthenticated, 6006 login queue).

    Returns
    -------
    MaxRequestsException
        Exception to raise.
    """
    extensions = request.scope.get('extensions')
    if isinstance(extensions, dict):
        extensions[RATE_LIMIT_CODE_KEY] = code
    exc = MaxRequestsException(code=code)
    if (retry_after := get_retry_after(request, code)) is not None:
        exc.headers = {RETRY_AFTER_HEADER: str(retry_after)}
    return exc


def get_retry_after(request: Request, code: int) -> Optional[int]:
    """Return the seconds until the window of the bucket that refused `request` ends.

    Only the two request rate limits have a window. A login refused because too many are being checked (6006) is
    admitted again as soon as one of those in flight ends, which is not known here.

    Parameters
    ----------
    request : Request
        Request refused.
    code : int
        Wazuh error code of the limit hit.

    Returns
    -------
    Optional[int]
        Whole seconds, at least 1, or None if the limit has no window or its bucket is gone.
    """
    if code == AUTHENTICATED_RATE_LIMIT_CODE:
        host, kind = request.client.host, 'authenticated'
    elif code == UNAUTHENTICATED_RATE_LIMIT_CODE:
        host, kind = get_client_key(request.client.host), 'unauthenticated'
    else:
        return None

    bucket = general_request_stats.get(host, {}).get(kind)
    if bucket is None:
        return None
    remaining = bucket['window_start'] + RATE_LIMIT_WINDOW_SECONDS - get_utc_now().timestamp()
    return min(max(math.ceil(remaining), 1), RATE_LIMIT_WINDOW_SECONDS)


def warn_rate_limited(host: str, user: str, authenticated: bool = True):
    """Log that a client was refused for exceeding the request rate, at most once per interval.

    An authenticated caller is tracked per client and user. An unauthenticated one is tracked per client only (see
    `get_client_key`): the user it claims is whatever it sent, so keying on it would let a caller rotating names get a
    WARNING per request.

    Parameters
    ----------
    host : str
        Client address.
    user : str
        User the request was made as, or claimed.
    authenticated : bool
        Whether the API authenticated the caller.
    """
    if authenticated:
        warn_throttled(('rate', host, user),
                       f'Maximum number of requests per minute reached. IP: {host}. User: {user}.')
    else:
        warn_throttled(('rate', get_client_key(host)),
                       f'Maximum number of unauthenticated requests per minute reached. IP: {host}.')


def get_client_key(host: str) -> str:
    """Return the key the pre-authentication limiters charge `host` under.

    A single IPv6 subscriber is routinely delegated a whole /64, so keying the login lockout and the
    unauthenticated bucket on the full address let one client rotate through 2^64 fresh counters.
    An IPv6 client is grouped by its /64 instead, and an IPv4-mapped address (`::ffff:a.b.c.d`, as a
    dual-stack listener reports an IPv4 peer) by the IPv4 address it carries, so the same peer is
    never counted under two keys. Anything that does not parse as an address is used as is.

    Parameters
    ----------
    host : str
        Client address, as `request.client.host` reports it.

    Returns
    -------
    str
        The IPv4 address, the IPv6 /64 network in CIDR notation, or `host` unchanged.
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    if address.version == 4:
        return str(address)
    if address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(ipaddress.IPv6Network((address, CLIENT_IPV6_PREFIX), strict=False))


def get_declared_content_length(request: Request) -> Optional[int]:
    """Get the body size the request declares in its `Content-Length` header.

    The header is readable before a single byte of the body is consumed, and the ASGI server never
    delivers more body than the request declares, so it is a sound upper bound on what reading the
    body would cost. Requests that declare no length at all, i.e. chunked transfer encoding, have to
    be capped while they are read instead.

    Parameters
    ----------
    request : Request
        HTTP request.

    Returns
    -------
    Optional[int]
        Declared body length, or None when the header is absent, malformed or negative.
    """
    try:
        declared_length = int(request.headers.get('content-length'))
    except (TypeError, ValueError):
        return None

    # A negative length is not a length at all: treating it as unknown sends the request down the
    # capped-read path instead of letting it slip past an upper-bound comparison it cannot fail.
    return declared_length if declared_length >= 0 else None


async def read_capped_body(request: Request, limit: int, detail: str) -> bytes:
    """Read the request body, abandoning the stream as soon as `limit` bytes are exceeded.

    `Request.body()` materialises the whole payload and leaves the caller to measure it afterwards,
    so an oversized body has already been paid for by the time it is refused. This pulls the stream
    chunk by chunk and stops reading from the socket at the limit instead.

    A body that fits is cached in the request the same way `Request.body()` caches it, so it is
    still replayed to the middleware stack below. That cache is per `Request` object and travels
    downwards only, so a caller that also needs the bytes read here to be visible to an outer
    middleware has to publish them with `set_cached_body`.

    Parameters
    ----------
    request : Request
        HTTP request.
    limit : int
        Maximum body size allowed, in bytes.
    detail : str
        Detail reported in the exception when the body is too large.

    Returns
    -------
    bytes
        Request body.

    Raises
    ------
    PayloadTooLargeException
        If the body exceeds `limit` bytes.
    """
    if not hasattr(request, '_body'):
        chunks = []
        read = 0
        async for chunk in request.stream():
            read += len(chunk)
            if read > limit:
                raise PayloadTooLargeException(title="Request Entity Too Large", detail=detail)
            chunks.append(chunk)
        request._body = b''.join(chunks)

    if len(request._body) > limit:
        raise PayloadTooLargeException(title="Request Entity Too Large", detail=detail)

    return request._body


def set_cached_body(request: Request, body: bytes):
    """Publish a body already read for this request to the middlewares above.

    Every `BaseHTTPMiddleware` layer builds its own `Request`, and the body one of them caches is
    replayed downwards but is invisible upwards: the outer layer holds a different object, and by
    the time it runs again the stream is gone. The ASGI scope is the one thing both layers share,
    so the bytes travel up through the `extensions` dict the access logger creates before
    dispatching -- the same channel that carries the authenticated identity back out.

    Parameters
    ----------
    request : Request
        HTTP request.
    body : bytes
        Body already read for this request.
    """
    request.scope.setdefault('extensions', {})[CACHED_BODY_KEY] = body


def get_cached_body(request: Request) -> Optional[bytes]:
    """Get the body an inner middleware published for this request.

    Parameters
    ----------
    request : Request
        HTTP request.

    Returns
    -------
    Optional[bytes]
        Body read below, or None when no layer published one and the stream was left to the endpoint.
    """
    return request.scope.get('extensions', {}).get(CACHED_BODY_KEY)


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

    # Only a caller the security handler accepted gets its payload recorded. connexion writes the
    # identity into the request context once, and only once, authentication has succeeded, so its
    # presence is the answer -- not the response status, which cannot distinguish a rejection issued
    # above the security handler from the same code returned to an authenticated caller further
    # down. `WazuhAccessLoggerMiddleware` is what makes the context readable from out here.
    log_body = bool(context.get('user', None) or context.get('token_info', None))

    # The body is deserialised here, after the response, and no longer in the middleware before the
    # request was dispatched: nothing should build an object graph out of a payload for a caller
    # nobody has authenticated yet. It is parsed only where the result is used -- written to the
    # logs, or hashed into a run_as auth context identifier -- and only from bytes the middleware
    # already cached, never by reading the stream again. This runs after the response has been
    # produced, so a payload that will not parse degrades to an empty body rather than turning a
    # served response into a 500.
    body_read = hasattr(request, '_body')
    body = {}
    if body_read and (log_body or path == RUN_AS_LOGIN_ENDPOINT):
        try:
            body = await request.json()
        except (ClientDisconnect, ValueError, RecursionError):
            body = {}

    # Neither the query nor the body is masked here. `custom_logging` redacts both, recursively
    # and against a set of sensitive names, on a copy -- which leaves the body below untouched for
    # the authorization-context hash.

    # Get the username from the request. If it is not found in the context, try
    # to get it from the headers using basic or bearer authentication methods.
    if not (user := context.get('user', None)):
        try:
            auth_type, user_passw = AbstractSecurityHandler.get_auth_header_value(request)
            if auth_type == 'basic':
                # A credential with no colon -- including a value that decodes to nothing, as
                # non-alphabet characters are discarded -- names no user. connexion refuses it with a
                # 401; it must not be turned into a 500 here, after the response was produced.
                user, separator, _ = base64.b64decode(user_passw).decode("latin1").partition(":")
                if not separator:
                    user = UNKNOWN_USER_STRING
            elif auth_type == 'bearer':
                s = jwt.decode(user_passw, generate_keypair()[1],
                            algorithms=[JWT_ALGORITHM],
                            audience='Wazuh API REST',
                            options={'verify_exp': False})
                user = s['sub']
                if HASH_AUTH_CONTEXT_KEY in s:
                    hash_auth_context = s[HASH_AUTH_CONTEXT_KEY]
        # `WazuhInternalError` covers a keypair that could not be read (6003), and `RecursionError` a
        # token header nested too deep for the JSON decoder, which PyJWT does not wrap in a PyJWTError.
        # This runs after the response has already been produced, so a transient failure here must
        # degrade the logged username, never turn a served response into a 500.
        except (KeyError, IndexError, ValueError, RecursionError, jwt.exceptions.PyJWTError, OAuthProblem,
                WazuhInternalError):
            user = UNKNOWN_USER_STRING

    # custom_logging() escapes every field it writes; this only flags the attempt.
    if user and user != UNKNOWN_USER_STRING and control_chars_pattern.search(user):
        logger.warning(
            f'Username contains control characters. User: {user!r}, IP: {host}, '
            f'Path: {escape_control_chars(path)}.'
        )

    # Create hash if run_as login. Only from an auth context that was actually read: hashing the
    # empty body that stands in for a payload no layer cached would stamp every such attempt with
    # the same constant, valid-looking digest instead of leaving the field empty.
    if not hash_auth_context and path == RUN_AS_LOGIN_ENDPOINT and body_read:
        # Hash the context exactly as received. `api/api/authentication.py` stamps the issued token
        # with the hash of the same unredacted object, and the log line and the token only
        # correlate if the two hash the same bytes.
        hash_auth_context = hashlib.blake2b(json.dumps(body).encode(),
                                            digest_size=16).hexdigest()

    # The auth context hash computed above is kept even when the body is not logged: it is a
    # fixed-size digest, and it is precisely the useful field for a run_as attempt that failed.
    if not log_body:
        body = {}
    # The authorization context is arbitrary third-party JSON: whatever the identity provider put
    # in it, under names no list of sensitive fields can be expected to know, plus whatever PII the
    # claims carry. It is not written out at INFO -- `hash_auth_context` on the same line
    # identifies it -- and stays available to an operator who raises the level to debug in order to
    # inspect a role-mapping decision.
    elif path == RUN_AS_LOGIN_ENDPOINT and not logger.isEnabledFor(logging.DEBUG):
        body = AUTH_CONTEXT_NOT_LOGGED

    custom_logging(user, host, method, path, query, body, time_diff, response.status_code,
                   hash_auth_context=hash_auth_context, headers=headers)
    # A blocked client (6000) is logged where the block is enforced, `check_blocked_ip`: a 403 here can
    # equally be an RBAC or run_as refusal.
    if response.status_code == 429:
        # A request refused by the authenticated limit before authentication ran (its bucket was already
        # exhausted) has no identity in the context, but it is an authenticated caller's: go by the limit hit.
        extensions = request.scope.get('extensions') if hasattr(request, 'scope') else None
        rate_limit_code = extensions.get(RATE_LIMIT_CODE_KEY) if isinstance(extensions, dict) else None
        if rate_limit_code == LOGIN_QUEUE_FULL_CODE:
            warn_throttled(('login-queue', get_client_key(host)),
                           f'Too many login attempts are being processed. IP: {host}.')
        else:
            authenticated = log_body if rate_limit_code is None else rate_limit_code == AUTHENTICATED_RATE_LIMIT_CODE
            warn_rate_limited(host, user, authenticated=authenticated)


def get_login_attempt_key(request: Request) -> tuple:
    """Return the key the login lockout counts `request` under: its client key and the user it names.

    Every client on the manager host, the dashboard included, logs in from the same address, so
    keying on the address alone let failures for any user lock out all of them. The user is the one
    in the Basic credentials, as sent, since no attempt has been authenticated yet; it is truncated so
    that a caller varying it cannot grow an entry, and a request without readable Basic credentials
    is counted under an empty name.

    Parameters
    ----------
    request : Request
        HTTP request.

    Returns
    -------
    tuple
        Client key (see `get_client_key`) and user name.
    """
    user = ''
    try:
        auth_type, credentials = AbstractSecurityHandler.get_auth_header_value(request)
        if auth_type == 'basic':
            user = base64.b64decode(credentials).decode('latin1').split(':', 1)[0]
    except (KeyError, IndexError, ValueError, OAuthProblem):
        pass
    return get_client_key(request.client.host), user[:LOGIN_USERNAME_MAX_LENGTH]


def _login_attempt_limits(request: Request, max_login_attempts: int) -> dict:
    """Map each lockout key `request` is counted under to its limit: the client and user (see
    `get_login_attempt_key`), and the client across all users (user `None`)."""
    client, user = get_login_attempt_key(request)
    return {(client, user): max_login_attempts,
            (client, None): max_login_attempts * LOGIN_CLIENT_ATTEMPTS_FACTOR}


async def check_blocked_ip(request: Request) -> dict:
    """Blocks/unblocks the clients that are requesting an API token, counting the attempt.

    Attempts are counted per client key and user (see `get_login_attempt_key`), so an IPv6 client
    is limited by its /64 rather than by each address it can rotate through, and failures for one
    user do not block another one logging in from the same address. They are also counted per
    client key across all users, under a limit `LOGIN_CLIENT_ATTEMPTS_FACTOR` times higher, which
    bounds what a client trying many user names can guess and keep in memory.

    The attempt is reserved in the same locked section that checks the block, before the
    request is dispatched to authentication, so concurrent requests observe each other's
    in-flight attempts instead of only already-recorded failures. A reserved attempt is not a
    failure yet: only `fail_login_attempt` turns it into one, and only failures block. While the
    failures recorded plus the attempts still in flight fill the limit, a further login is not
    dispatched and answers 429 (6006) without being counted: no more credential checks than the
    limit leaves room for ever run at once, and logins that are merely concurrent never block
    their user.

    Parameters
    ----------
    request : Request
        HTTP request.

    Returns
    -------
    dict
        The window each key's attempt was counted in (its entry's timestamp), for `settle_login_attempt`
        and `fail_login_attempt`.

    Raises
    ------
    BlockedIPException
        If one of the request's keys is blocked (403, 6000).
    MaxRequestsException
        If the attempts in flight leave no room for another one (429, 6006).
    """
    global ip_block, ip_stats
    access_conf = configuration.api_conf['access']
    block_time = access_conf['block_time']
    limits = _login_attempt_limits(request, access_conf['max_login_attempts'])

    async with ip_lock:
        now = get_utc_now().timestamp()
        for key, limit in limits.items():
            if key not in ip_stats:
                continue
            if now - block_time >= ip_stats[key]['timestamp']:
                del ip_stats[key]
                ip_block.discard(key)
            elif _failed_login_attempts(ip_stats[key]) >= limit:
                ip_block.add(key)

        if any(key in ip_block for key in limits):
            host = request.client.host if request.client else ''
            # Once per interval per client: the user is the one claimed, so it cannot key the throttle.
            warn_throttled(('blocked', get_login_attempt_key(request)[0]),
                           f'IP blocked due to exceeded number of logins attempts: {host}. '
                           f'User: {get_login_attempt_key(request)[1]!r}.')
            raise BlockedIPException(
                status=403,
                title="Permission Denied",
                detail="Limit of login attempts reached. The current IP has been blocked due "
                       "to a high number of login attempts"
            )

        if any(key in ip_stats and ip_stats[key]['attempts'] >= limit for key, limit in limits.items()):
            raise MaxRequestsException(code=LOGIN_QUEUE_FULL_CODE)

        for key in limits:
            # The timestamp is only set when the entry is created so `block_time` counts from the first attempt.
            if key not in ip_stats:
                ip_stats[key] = {'attempts': 1, 'pending': 1, 'timestamp': now}
            else:
                ip_stats[key]['attempts'] += 1
                ip_stats[key]['pending'] = ip_stats[key].get('pending', 0) + 1

        return {key: ip_stats[key]['timestamp'] for key in limits}


def _failed_login_attempts(entry: dict) -> int:
    """Attempts of a lockout entry that failed their credentials: all those counted but the ones in flight."""
    return entry['attempts'] - entry.get('pending', 0)


def _login_attempt_marker(request: Request) -> Optional[dict]:
    """The marker `CheckBlockedIP` leaves in the ASGI scope of a login it counted, or None.

    It is a dict, so the shallow scope copies connexion makes downstream still share it with the
    controller's request."""
    scope = getattr(request, 'scope', None)
    return scope.get(LOGIN_ATTEMPT_SCOPE_KEY) if isinstance(scope, dict) else None


async def settle_login_attempt(request: Request):
    """Release the attempt reserved by `check_blocked_ip` for a login that was not a credential failure.

    Only failed credential checks count towards `max_login_attempts`: a successful authentication
    (the login controllers) and a login refused before or after its credentials were judged
    (`CheckBlockedIP`: 6006 login queue full, 6001 rate limit, any other non-401 error, a cancelled
    request) release
    the attempt that was counted at the gate. An attempt is released at most once per request, and
    only from the window it was counted in: if that entry expired while the request was in flight,
    the entry now under the key holds other requests' attempts and is left alone.

    Parameters
    ----------
    request : Request
        HTTP request.
    """
    global ip_block, ip_stats
    marker = _login_attempt_marker(request)
    limits = _login_attempt_limits(request, configuration.api_conf['access']['max_login_attempts'])

    async with ip_lock:
        # Marked only once the lock is held, and nothing below awaits: a release interrupted while it
        # waited for the lock has released nothing, so it must not look settled.
        if marker is not None:
            if marker['settled']:
                return
            marker['settled'] = True
        windows = marker.get('windows') if marker is not None else None
        for key, limit in limits.items():
            if key not in ip_stats:
                continue
            if isinstance(windows, dict) and windows.get(key) != ip_stats[key]['timestamp']:
                continue

            attempts = ip_stats[key]['attempts'] - 1
            # An entry with no outstanding attempts is dropped so the next window starts at the next attempt.
            if attempts > 0:
                ip_stats[key]['attempts'] = attempts
                if 'pending' in ip_stats[key]:
                    ip_stats[key]['pending'] = max(ip_stats[key]['pending'] - 1, 0)
                if _failed_login_attempts(ip_stats[key]) < limit:
                    ip_block.discard(key)
            else:
                del ip_stats[key]
                ip_block.discard(key)


async def fail_login_attempt(request: Request):
    """Record that the attempt reserved by `check_blocked_ip` failed its credentials.

    The attempt stops being in flight and stays counted; a key whose failed attempts reach its
    limit is blocked. Like a release, it happens at most once per request and only in the window
    the attempt was counted in.

    Parameters
    ----------
    request : Request
        HTTP request.
    """
    global ip_block, ip_stats
    marker = _login_attempt_marker(request)
    limits = _login_attempt_limits(request, configuration.api_conf['access']['max_login_attempts'])

    async with ip_lock:
        if marker is not None:
            if marker['settled']:
                return
            marker['settled'] = True
        windows = marker.get('windows') if marker is not None else None
        for key, limit in limits.items():
            if key not in ip_stats:
                continue
            if isinstance(windows, dict) and windows.get(key) != ip_stats[key]['timestamp']:
                continue

            ip_stats[key]['pending'] = max(ip_stats[key].get('pending', 0) - 1, 0)
            if _failed_login_attempts(ip_stats[key]) >= limit:
                ip_block.add(key)


async def charge_unauthenticated_request(request: Request, max_requests: int, error_code: int) -> int:
    """Charge and check the unauthenticated bucket of the client's key (see `get_client_key`).

    Called through `charge_request` once a request has failed authentication, or reached a
    `security: []` operation. A request that authenticates successfully never calls this at all
    (see `charge_authenticated_request` instead), so unauthenticated/failed-auth noise sharing an
    address can never deny an authenticated caller: there is no pre-auth reservation for a
    successful request to get caught behind.

    Parameters
    ----------
    request : Request
        HTTP request.
    max_requests : int
        Maximum number of unauthenticated requests per minute permitted.
    error_code : int
        Error code to return if the bucket's count exceeds max_requests.

    Return
    ------
    int
        0 if the request is allowed, else error_code.
    """
    if max_requests == 0:
        return 0

    host = get_client_key(request.client.host)
    now = get_utc_now().timestamp()

    async with general_request_lock:
        entry = general_request_stats.setdefault(host, {})
        bucket = entry.get('unauthenticated')
        if bucket is None or now - bucket['window_start'] >= RATE_LIMIT_WINDOW_SECONDS:
            bucket = {'count': 0, 'window_start': now}
            entry['unauthenticated'] = bucket

        bucket['count'] += 1
        if bucket['count'] > max_requests:
            return error_code

    return 0


async def charge_authenticated_request(request: Request, max_requests: int, error_code: int) -> int:
    """Charge and check `request.client.host`'s authenticated bucket.

    Called through `charge_request` only for a request that authenticated successfully, so
    reaching this function is genuine proof of a successful authentication.

    Parameters
    ----------
    request : Request
        HTTP request.
    max_requests : int
        Maximum number of authenticated requests per minute permitted.
    error_code : int
        Error code to return if the bucket's count exceeds max_requests.

    Return
    ------
    int
        0 if the request is allowed, else error_code.
    """
    if max_requests == 0:
        return 0

    host = request.client.host
    now = get_utc_now().timestamp()

    async with general_request_lock:
        entry = general_request_stats.setdefault(host, {})
        bucket = entry.get('authenticated')
        if bucket is None or now - bucket['window_start'] >= RATE_LIMIT_WINDOW_SECONDS:
            bucket = {'count': 0, 'window_start': now}
            entry['authenticated'] = bucket

        bucket['count'] += 1
        if bucket['count'] > max_requests:
            return error_code

    return 0


async def is_authenticated_bucket_exhausted(request: Request, max_requests: int) -> bool:
    """Read `request.client.host`'s authenticated bucket without charging it.

    Lets `CheckRateLimitsMiddleware` reject a request already over its authenticated ceiling
    before authentication runs, instead of paying the full authentication cost only to reject it
    afterward in `CheckAuthenticatedRateLimitMiddleware`. Never mutates `general_request_stats` --
    the durable charge/check for a request that goes on to authenticate still happens where it
    always has, in `charge_authenticated_request`.

    Parameters
    ----------
    request : Request
        HTTP request.
    max_requests : int
        Maximum number of authenticated requests per minute permitted.

    Return
    ------
    bool
        True if the bucket is already at or over max_requests for the current window.
    """
    if max_requests == 0:
        return False

    host = request.client.host
    now = get_utc_now().timestamp()

    async with general_request_lock:
        entry = general_request_stats.get(host)
        if entry is None:
            return False
        bucket = entry.get('authenticated')
        if bucket is None or now - bucket['window_start'] >= RATE_LIMIT_WINDOW_SECONDS:
            return False
        return bucket['count'] >= max_requests


def matched_operation(request: Request) -> Optional[str]:
    """Return the operation connexion's router matched `request` to, or None if no operation declares its path
    and method.

    Parameters
    ----------
    request : Request
        HTTP request.

    Returns
    -------
    Optional[str]
        `operation_id` of the matched operation.
    """
    return ((request.scope.get('extensions') or {}).get('connexion_routing') or {}).get('operation_id')


async def refuse_before_authentication(request: Request) -> int:
    """Return the error code `CheckRateLimitsMiddleware` refuses `request` with before authentication runs.

    That middleware is registered only while `max_unauthenticated_request_per_minute` is set, so nothing is refused
    otherwise.

    Parameters
    ----------
    request : Request
        HTTP request.

    Returns
    -------
    int
        `AUTHENTICATED_RATE_LIMIT_CODE` while the client's authenticated bucket is exhausted, else 0.
    """
    access = configuration.api_conf['access']
    if access['max_unauthenticated_request_per_minute'] and \
            await is_authenticated_bucket_exhausted(request, access['max_request_per_minute']):
        return AUTHENTICATED_RATE_LIMIT_CODE
    return 0


async def charge_request(request: Request, authenticated: bool) -> int:
    """Charge `request` to the bucket its authentication outcome selects.

    Parameters
    ----------
    request : Request
        HTTP request.
    authenticated : bool
        Whether the request carries an identity the API accepted.

    Returns
    -------
    int
        0 if the request is allowed, else the error code to refuse it with.
    """
    access = configuration.api_conf['access']
    if authenticated:
        return await charge_authenticated_request(request, access['max_request_per_minute'],
                                                  AUTHENTICATED_RATE_LIMIT_CODE)
    return await charge_unauthenticated_request(request, access['max_unauthenticated_request_per_minute'],
                                                UNAUTHENTICATED_RATE_LIMIT_CODE)


async def cleanup_general_request_stats(now: float = None) -> None:
    """Prune host entries from general_request_stats whose buckets have all expired.

    general_request_stats gains one entry per distinct client address ever seen (unlike
    ip_stats, which only tracks failed login attempts), so without an active sweep it would
    grow without bound for traffic from many/rotating addresses. A bucket older than
    RATE_LIMIT_WINDOW_SECONDS is dead weight: charge_unauthenticated_request and
    charge_authenticated_request already discard and recreate a bucket that old from scratch,
    so removing it here changes no rate-limiting behavior.

    Parameters
    ----------
    now : float
        Current UTC timestamp; defaults to the real current time. Overridable for tests.
    """
    now = now if now is not None else get_utc_now().timestamp()

    async with general_request_lock:
        stale_hosts = [
            host for host, entry in general_request_stats.items()
            if all(now - bucket['window_start'] >= RATE_LIMIT_WINDOW_SECONDS for bucket in entry.values())
        ]
        for host in stale_hosts:
            del general_request_stats[host]


async def cleanup_login_attempt_stats(now: float = None) -> None:
    """Drop the login-attempt entries, and blocks, whose `block_time` has elapsed.

    `check_blocked_ip` only expires an entry when the same client key comes back, so every key
    that tried once and never returned stayed in ip_stats for good. The condition here is the one
    that function applies, so the sweep changes no lockout decision.

    Parameters
    ----------
    now : float
        Current UTC timestamp; defaults to the real current time. Overridable for tests.
    """
    global ip_block, ip_stats
    now = now if now is not None else get_utc_now().timestamp()
    block_time = configuration.api_conf['access']['block_time']

    async with ip_lock:
        stale_hosts = [host for host, entry in ip_stats.items() if now - block_time >= entry['timestamp']]
        for host in stale_hosts:
            del ip_stats[host]
            ip_block.discard(host)


class CheckRateLimitsMiddleware(BaseHTTPMiddleware):
    """Rate Limits Middleware. Registered `BEFORE_SECURITY`, wrapping connexion's
    `SecurityMiddleware`: rejects a request outright if `request.client.host`'s authenticated
    bucket is already exhausted, before authentication runs; otherwise charges the small
    unauthenticated bucket only once a request has actually failed authentication, instead of
    guessing pessimistically before the outcome is known.

    `call_next()` runs the entire downstream pipeline (security, validation, the handler), but
    for a request that fails authentication that pipeline barely runs at all — `SecurityMiddleware`
    raises `Unauthorized` immediately, before invoking anything nested further (verified against
    pinned `starlette==1.3.1`'s `BaseHTTPMiddleware.call_next`, which re-raises the inner app's
    exception to the caller) — so this still rejects a flood of invalid-auth requests without
    paying any cost beyond the authentication check itself. A request that succeeds is never
    charged here at all, so unauthenticated/failed-auth noise sharing an address can no longer
    deny it — see `CheckAuthenticatedRateLimitMiddleware` for the authenticated side.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Reject a request already over its authenticated ceiling before auth runs; otherwise
        charge the unauthenticated bucket only for a request that just failed authentication."""
        if error_code := await refuse_before_authentication(request):
            raise rate_limited(request, error_code)

        try:
            return await call_next(request)
        except Unauthorized:
            if error_code := await charge_request(request, authenticated=False):
                raise rate_limited(request, error_code)
            raise
        except MaxRequestsException as exc:
            # A login refused because the password checks are queued up was not authenticated either: it is
            # charged like a failed one, so a client that keeps asking is refused by its own bucket.
            if exc.ext.get('code') != LOGIN_QUEUE_FULL_CODE:
                raise
            if error_code := await charge_request(request, authenticated=False):
                raise rate_limited(request, error_code)
            raise rate_limited(request, LOGIN_QUEUE_FULL_CODE)


class CheckAuthenticatedRateLimitMiddleware(BaseHTTPMiddleware):
    """Rate Limits Middleware (post-security). Registered at BEFORE_VALIDATION, i.e. immediately
    after connexion's SecurityMiddleware. Charges the authenticated bucket only when the request
    actually carries an authenticated identity; a `security: []` operation is charged into the
    smaller unauthenticated bucket instead, mirroring a genuine auth failure. A request whose
    path matched no operation never went through SecurityMiddleware and is left uncharged:
    `http_error_handler` charges it once it has checked the token.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Charge the bucket matching the request's actual auth outcome and enforce its ceiling."""
        if matched_operation(request) is None:
            return await call_next(request)

        context = (request.scope.get('extensions') or {}).get('connexion_context') or {}
        if error_code := await charge_request(request, authenticated=bool(context.get('user'))):
            raise rate_limited(request, error_code)
        return await call_next(request)


class CheckAuthContextSizeMiddleware(BaseHTTPMiddleware):
    """Reject run_as requests whose body exceeds auth_context_max_payload_size.

    The option governs the access logger's caching threshold on this path too
    (`WazuhAccessLoggerMiddleware`): a body this class admits but that layer does not cache reaches
    `access_log` with nothing to hash, and the attempt is logged without its auth context hash.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Refuse an oversized auth context without paying for it first.

        The declared `Content-Length` is checked before the body is touched, so a payload a
        thousand times the endpoint's limit is refused at the header. A request that declares no
        length is read with a cap and abandoned at the limit, rather than materialised in full and
        measured afterwards.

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
        if request.url.path == RUN_AS_LOGIN_ENDPOINT and request.method == "POST":
            max_size = configuration.api_conf['auth_context_max_payload_size']
            detail = f"Auth context payload exceeds the maximum allowed size of " \
                     f"{max_size} bytes."
            declared_length = get_declared_content_length(request)
            if declared_length is None:
                # This is the only layer that reads a chunked auth context, and the access logger
                # above it will never see the stream, so the bytes are handed over explicitly.
                # Without this, a chunked run_as attempt is logged with an empty body.
                set_cached_body(request, await read_capped_body(request, max_size, detail))
            elif declared_length > max_size:
                raise PayloadTooLargeException(title="Request Entity Too Large", detail=detail)
        return await call_next(request)


class CheckBlockedIP(BaseHTTPMiddleware):
    """Login lockout middleware: reserves every login attempt at the gate, records it as failed if
    the request ended in a credential failure (`Unauthorized`, a 401), and releases it otherwise."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        """"Update and check if the client IP is locked.

        A login refused for any other reason (the login queue being full, 6006; the authenticated
        rate limit, 6001; an error after the credentials were accepted) did not fail its
        credentials, so its attempt is released. Only attempts recorded as failed block, so
        logins with the right password never lock their own user out, however many run at once;
        those the limit leaves no room for while others are in flight answer 429 (6006) at the
        gate. The 6005 rate limit is only raised above this layer for a request that already
        failed authentication, which stays counted.
        """
        if request.url.path not in {LOGIN_ENDPOINT, RUN_AS_LOGIN_ENDPOINT} \
           or request.method not in {'GET', 'POST'}:
            return await call_next(request)

        windows = await check_blocked_ip(request)
        request.scope[LOGIN_ATTEMPT_SCOPE_KEY] = {'settled': False, 'windows': windows}
        try:
            return await call_next(request)
        except Unauthorized:
            # Shielded like the release below: an attempt left in flight would hold its slot until its window ends.
            with anyio.CancelScope(shield=True):
                await fail_login_attempt(request)
            raise
        except Exception:
            await settle_login_attempt(request)
            raise
        except asyncio.CancelledError:
            # A cancelled login (the client went away, the request timed out) did not fail its
            # credentials either. The release waits for `ip_lock`, and a cancel scope delivers the
            # cancellation again at every await, so it runs shielded.
            with anyio.CancelScope(shield=True):
                await settle_login_attempt(request)
            raise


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

        # connexion's routing middleware passes a shallow copy of the scope downwards, so the
        # request context that the security handler writes into the copy's `extensions` is invisible
        # from out here -- which is why the username below has to be recovered from the authorization
        # header. Creating `extensions` before the request is dispatched makes the copy share this
        # very dict, so `access_log` can read the identity the security handler settled on and does
        # not have to guess it from the response status.
        request.scope.setdefault('extensions', {})

        # This is the outermost middleware, so reading every body here handed an unauthenticated
        # caller a max_upload_size buffer plus the object graph deserialised from it, once per
        # request, before the security handler had been asked who was calling.
        #
        # Only the bytes are buffered, and only when they are small enough to be worth logging.
        # `access_log` runs after the response, when the stream is gone, so they have to be cached
        # here for it to report them; the deserialisation is deferred to `access_log`, which by then
        # knows whether the result is needed at all. Reading is bounded by the declared length, since
        # the ASGI server never delivers more body than the request declares; a request that declares
        # none, or declares more than is worth logging, is left for the endpoint to read and its body
        # does not reach the log.
        #
        # The run_as login path is bounded by `auth_context_max_payload_size` rather than by the
        # logging limit: `CheckAuthContextSizeMiddleware` admits an auth context up to that size, and
        # a body that reaches no cache is hashed by nothing, so the attempt would be logged without
        # its auth context hash. Anything above it is refused below, and custom_logging() still omits
        # a payload larger than MAX_LOGGED_BODY_SIZE from the log line.
        max_cached_body = (configuration.api_conf['auth_context_max_payload_size']
                           if request.url.path == RUN_AS_LOGIN_ENDPOINT else MAX_LOGGED_BODY_SIZE)
        content_length = get_declared_content_length(request)
        if content_length is not None and 0 < content_length <= max_cached_body:
            # Related to https://github.com/wazuh/wazuh/issues/24060.
            try:
                await request.body()
            except ClientDisconnect:
                # Keep the request flowing through authentication and rate limiting even when the
                # peer disappears before sending its declared body. BaseHTTPMiddleware replays this
                # cached empty body downstream, so neither the endpoint nor access_log reads the
                # disconnected receive channel again.
                request._body = b''

        response = await call_next(request)

        # A chunked run_as auth context is read by `CheckAuthContextSizeMiddleware`, which caps it
        # while reading because there is no length to check. That happens below this layer, and a
        # body cached in one `BaseHTTPMiddleware` request travels downwards only, so adopt the
        # bytes it published; otherwise the attempt is logged, and hashed, as an empty body.
        if not hasattr(request, '_body') and (cached_body := get_cached_body(request)) is not None:
            request._body = cached_body

        await access_log(ConnexionRequest.from_starlette_request(request), response, prev_time)
        return response


class SecureH11Protocol(H11Protocol):
    """uvicorn h11 protocol whose parser-error 400 carries the server's default headers.

    uvicorn prepends its default headers (`uvicorn.Config(headers=...)`, i.e. `secure_headers`) to every
    response that goes through the ASGI cycle, but writes the 400 for a request h11 rejects straight to
    the transport, before any ASGI call, with only its own two headers.
    """

    def send_400_response(self, msg: str) -> None:
        """Send the 400 for a request the HTTP parser rejected.

        Copy of `H11Protocol.send_400_response` (uvicorn 0.31.0) with the default headers prepended, as
        `RequestResponseCycle.send()` does for every other response, and no 400 once our response has
        started, where h11 refuses one.

        Parameters
        ----------
        msg : str
            Response body.
        """
        if self.conn.our_state not in (h11.IDLE, h11.SEND_RESPONSE):
            # h11 sends a Response only in IDLE or SEND_RESPONSE; past that, closing is all that is left.
            self.transport.close()
            return
        headers = self.server_state.default_headers + [
            (b"content-type", b"text/plain; charset=utf-8"),
            (b"connection", b"close"),
        ]
        event = h11.Response(status_code=400, headers=headers, reason=STATUS_PHRASES[400])
        self.transport.write(self.conn.send(event))
        self.transport.write(self.conn.send(event=h11.Data(data=msg.encode("ascii"))))
        self.transport.write(self.conn.send(event=h11.EndOfMessage()))
        self.transport.close()


class CheckExpectHeaderMiddleware(BaseHTTPMiddleware):
    """Middleware to check for the 'Expect' header in incoming requests."""

    async def dispatch(self, request: ConnexionRequest, call_next: RequestResponseEndpoint) -> Response:
        """Refuse an expectation this API cannot meet, before the body behind it is read.

        An expectation other than `100-continue` is refused with 417, the status RFC 9110 reserves
        for one the server will not meet. A `100-continue` whose declared length is already above
        `max_upload_size` is refused with 413 instead: the expectation itself is understood, it is
        the body it announces that is too large, and 413 is the status every other size ceiling in
        this API answers with.

        A request that matched no operation is not judged: it skipped the security handler and nothing
        reads its body, so refusing it here would answer an unauthenticated caller 417 or 413 where a
        declared route answers 401.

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

        if 'Expect' not in request.headers or matched_operation(request) is None:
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
                    # The path is percent-decoded and comes from a client that may not be authenticated
                    # (an unmatched route skips SecurityMiddleware): escape it, as the access log does.
                    logger.warning(
                        "Rejected a request to %s: Maximum content size limit (%s) exceeded (%s bytes declared)",
                        escape_control_chars(request.scope.get('path', '')), max_upload_size, content_length)
                    raise PayloadTooLargeException(
                        title="Request Entity Too Large",
                        detail=f"Maximum content size limit ({max_upload_size}) exceeded "
                               f"({content_length} bytes declared)")

        response = await call_next(request)
        return response


class StripTrailingSlashMiddleware:
    """Route `/path/` as `/path`.

    starlette's router answers a declared path written with a trailing slash with a 307 before
    security runs, so it would tell an unauthenticated caller which routes exist. connexion does
    not expose the router's `redirect_slashes`.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http' and scope['path'] != '/' and scope['path'].endswith('/'):
            scope = {**scope, 'path': scope['path'].rstrip('/') or '/'}
        await self.app(scope, receive, send)


# Methods a CORS preflight is answered for: every method spec.yaml declares. Without it CORSMiddleware
# answers the preflight of GET only, refusing a cross-origin write even from an allowed origin.
CORS_ALLOW_METHODS = ['GET', 'POST', 'PUT', 'DELETE']


def cors_list(value) -> list:
    """Return a CORS setting of api.yaml (`source_route`, `expose_headers`, `allow_headers`) as a list.

    `CORSMiddleware` expects sequences: given a string, it tests an origin with `origin in value`, a
    substring match that allows any origin contained in the configured one (`https://dashboard.example.co`
    for `https://dashboard.example.com`), and turns a header string into its characters. A string is
    therefore split on commas, so `"https://a.example, https://b.example"` allows exactly those two.

    Parameters
    ----------
    value : str or list
        Value of the setting.

    Returns
    -------
    list
        One entry per origin or header, stripped, empty entries dropped.
    """
    items = value.split(',') if isinstance(value, str) else value
    return [item.strip() for item in items if item.strip()]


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

    # CheckRateLimitsMiddleware (wraps SecurityMiddleware) charges the unauthenticated bucket only
    # once a request has actually failed authentication; CheckAuthenticatedRateLimitMiddleware
    # (runs right after SecurityMiddleware) charges the authenticated bucket for one that
    # succeeded. Each is independent -- neither reserves anything for the other to release.
    if api_conf['access']['max_unauthenticated_request_per_minute'] > 0:
        app.add_middleware(CheckRateLimitsMiddleware, MiddlewarePosition.BEFORE_SECURITY)
    if api_conf['access']['max_request_per_minute'] > 0:
        app.add_middleware(CheckAuthenticatedRateLimitMiddleware, MiddlewarePosition.BEFORE_VALIDATION)
    # Judged before request validation reads the body, and above the ceiling. Its default position,
    # BEFORE_CONTEXT, left it below every reader of the body, where it swallowed the ceiling's
    # ContentSizeExceeded for the endpoints request validation does not read -- the XML and
    # octet-stream configuration uploads, the very requests max_upload_size exists to bound.
    app.add_middleware(CheckExpectHeaderMiddleware, MiddlewarePosition.BEFORE_VALIDATION)
    app.add_middleware(CheckBlockedIP, MiddlewarePosition.BEFORE_SECURITY)
    app.add_middleware(CheckAuthContextSizeMiddleware, MiddlewarePosition.BEFORE_SECURITY)
    # Outermost, so that the access log and the error handlers see the same path as every layer
    # below, which compare it with the login endpoints
    app.add_middleware(StripTrailingSlashMiddleware, MiddlewarePosition.BEFORE_EXCEPTION)
    app.add_middleware(WazuhAccessLoggerMiddleware, MiddlewarePosition.BEFORE_EXCEPTION)

    # Enable CORS
    if api_conf['cors']['enabled']:
        app.add_middleware(
            CORSMiddleware,
            position=MiddlewarePosition.BEFORE_EXCEPTION,
            allow_origins=cors_list(api_conf['cors']['source_route']),
            allow_methods=CORS_ALLOW_METHODS,
            expose_headers=cors_list(api_conf['cors']['expose_headers']),
            allow_headers=cors_list(api_conf['cors']['allow_headers']),
            allow_credentials=api_conf['cors']['allow_credentials'],
        )

    # Maximum body size that the API accepts, in bytes (0 disables the ceiling). This must stay the
    # last middleware registered -- see this function's docstring.
    if api_conf['max_upload_size']:
        app.add_middleware(ContentSizeLimitMiddleware, MiddlewarePosition.BEFORE_VALIDATION,
                           max_content_size=api_conf['max_upload_size'])
