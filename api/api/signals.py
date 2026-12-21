# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2
import asyncio
import contextlib
import errno
import logging
from functools import wraps
from typing import Callable, Optional

from connexion import ConnexionMiddleware
from asyncinotify import Inotify, Mask

from api import configuration
from api.constants import (SECURITY_PATH)
from api.authentication import generate_keypair, _private_key_path, _public_key_path
from api.middlewares import cleanup_general_request_stats, cleanup_login_attempt_stats, RATE_LIMIT_WINDOW_SECONDS

logger = logging.getLogger('wazuh-api')

# Addresses the API bound, set by the process that bound them before the server starts. A configured address the
# host cannot bind is skipped, so the configured list is only what is logged while this is not set.
listening_hosts: Optional[list] = None

def cancel_signal_handler(func: Callable) -> Callable:
    """Decorator to handle asyncio.CancelledError for signals coroutines.

    Parameters
    ----------
    func : Callable
        Coroutine to handle.

    Returns
    -------
    Callable
        Wrapped coroutine with exception handled.
    """

    @wraps(func)
    async def wrapper(*args, **kwargs):
        try:
            await func(*args, **kwargs)
        except asyncio.CancelledError:
            pass
    return wrapper


@cancel_signal_handler
async def clean_auth_keys_cache():
    """Watch for changes in authentication key files and clear the cache of generated keys."""

    FILES = {_private_key_path, _public_key_path}

    # The watch only drops the cached key pair early: `generate_keypair` checks its cache against the files on
    # every call, so the API serves the same without it. A host with no inotify instance or watch left must not
    # keep the API from starting.
    try:
        with Inotify() as inotify:
            inotify.add_watch(SECURITY_PATH, Mask.MODIFY | Mask.CREATE )
            async for event in inotify:
                if event.path and event.path.as_posix() in FILES:
                    generate_keypair.cache_clear()
    except OSError as exc:
        hint = ' (the inotify limits of the host, fs.inotify.max_user_instances or max_user_watches, are ' \
               'exhausted)' if exc.errno in (errno.EMFILE, errno.ENOSPC) else ''
        logger.warning(f"Could not watch '{SECURITY_PATH}' for changes of the JWT key pair: {exc}{hint}. "
                       'The API continues without the watch; a changed key pair is still detected when it is used.')


@cancel_signal_handler
async def clean_general_request_stats():
    """Periodically prune expired per-address entries from the rate limiter and login-attempt stats."""

    while True:
        await asyncio.sleep(RATE_LIMIT_WINDOW_SECONDS)
        await cleanup_general_request_stats()
        await cleanup_login_attempt_stats()


@contextlib.asynccontextmanager
async def lifespan_handler(_: ConnexionMiddleware):
    """Logs the API startup/shutdown messages and register background tasks."""

    tasks: list[asyncio.Task] = []
    tasks.append(asyncio.create_task(clean_auth_keys_cache()))
    tasks.append(asyncio.create_task(clean_general_request_stats()))

    # Log the initial server startup message.
    hosts = configuration.api_conf["host"] if listening_hosts is None else listening_hosts
    logger.info(f'Listening on {hosts}:{configuration.api_conf["port"]}.')

    yield

    for task in tasks:
        task.cancel()
        await task

    logger.info('Shutdown wazuh-manager-apid server.')
