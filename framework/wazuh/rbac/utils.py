# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

from cachetools import TTLCache, cached
from cachetools.keys import hashkey
from functools import partial, wraps
from os import walk

from wazuh.core import common

from api.configuration import security_conf

TOKENS_CACHE = TTLCache(maxsize=4500, ttl=security_conf['auth_token_exp_timeout'])
RESOURCES_CACHE = TTLCache(maxsize=100, ttl=10)


def clear_tokens_cache():
    """Invalidate the authorization tokens cache in every process sharing the counter."""
    with common.token_cache_generation.get_lock():
        common.token_cache_generation.value += 1


def token_cache(cache: TTLCache = TOKENS_CACHE):
    """Apply cache depending on whether the request comes from the master node or from a worker node.

    Parameters
    ----------
    cache : TTLCache
        Cache object.

    Returns
    -------
    Requested function
    """

    def decorator(func):
        # Last generation applied to this process's copy of the cache.
        applied_generation = 0

        @wraps(func)
        def wrapper(*args, **kwargs):
            nonlocal applied_generation
            origin_node_type = kwargs.pop('origin_node_type')

            current_generation = common.token_cache_generation.value
            if current_generation != applied_generation:
                cache.clear()
                applied_generation = current_generation

            @cached(cache=cache)
            def f(*_args, **_kwargs):
                return func(*_args, **_kwargs)

            if origin_node_type == 'master':
                return f(*args, **kwargs)

            return func(*args, **kwargs)

        return wrapper

    return decorator


def resource_cache(cache: TTLCache = RESOURCES_CACHE):
    """Apply cache depending on the decorated function name.

    Parameters
    ----------
    cache : TTLCache
        Cache object.

    Returns
    -------
    Requested function
    """

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):

            # Use different keys for each function to avoid collisions
            @cached(cache=cache, key=partial(hashkey, func.__name__))
            def f(*_args, **_kwargs):
                return func(*_args, **_kwargs)

            return f(*args, **kwargs)

        return wrapper

    return decorator


@resource_cache()
def expand_rules() -> set:
    """Return all ruleset rule files in the system.

    Returns
    -------
    set
        Rule files.
    """
    folders = [common.RULES_PATH, common.USER_RULES_PATH]
    rules = set()
    for folder in folders:
        for _, _, files in walk(folder):
            for f in filter(lambda x: x.endswith(common.RULES_EXTENSION), files):
                rules.add(f)

    return rules


@resource_cache()
def expand_decoders() -> set:
    """Return all ruleset decoder files in the system.

    Returns
    -------
    set
        Decoder files.
    """
    folders = [common.DECODERS_PATH, common.USER_DECODERS_PATH]
    decoders = set()
    for folder in folders:
        for _, _, files in walk(folder):
            for f in filter(lambda x: x.endswith(common.DECODERS_EXTENSION), files):
                decoders.add(f)

    return decoders


@resource_cache()
def expand_lists() -> set:
    """Return all CDB list files in the system.

    Returns
    -------
    set
        CDB list files.
    """
    folders = [common.LISTS_PATH, common.USER_LISTS_PATH]
    lists = set()
    for folder in folders:
        for _, _, files in walk(folder):
            for f in filter(lambda x: x.endswith(common.LISTS_EXTENSION), files):
                # List files do not have an extension at the moment
                if '.' not in f:
                    lists.add(f)

    return lists


# Resource types whose ids are integers in their store (rbac.db).
INTEGER_RESOURCES = ('user:id', 'role:id', 'rule:id', 'policy:id')

# Agent ids are integers in global.db and zero-padded to three digits everywhere else.
AGENT_RESOURCE = 'agent:id'


def canonical_id(resource_type: str, value):
    """Return the one spelling RBAC compares for a numeric resource id.

    The RBAC decorator matches ids as strings, while the functions behind it cast them to integers
    or feed them to an INTEGER column. Both must see the same value, so that a policy written for an
    id applies to every spelling of it (`1` and `01`, or `005` and `5`).

    Parameters
    ----------
    resource_type : str
        Resource type, e.g. "role:id".
    value : Any
        Resource value.

    Returns
    -------
    Any
        The integer value as a string without leading zeros for the integer resources, zero-padded to
        three digits for agents, or the value unchanged when it is not a non-negative integer
        (wildcards, names, None) or it belongs to any other resource type.

    Notes
    -----
    Every string `int()` accepts is rewritten, not only ASCII digits: `int()` also reads surrounding
    whitespace, non-ASCII decimal digits, `+` and `_`, and the framework functions cast whatever the
    decorator lets through.
    """
    if not isinstance(value, str) or (resource_type != AGENT_RESOURCE and resource_type not in INTEGER_RESOURCES):
        return value
    if value.isascii() and value.isdigit():
        # Not int(): it refuses more than 4300 digits, and SQLite still reads such a zero-padded id as the one it pads.
        number = value.lstrip('0') or '0'
    else:
        try:
            number = int(value)
        except ValueError:
            return value
        if number < 0:
            return value
        number = str(number)
    return number.zfill(3) if resource_type == AGENT_RESOURCE else number


def canonical_resource(resource: str) -> str:
    """Return a single `type:attribute:value` resource with its value in canonical form.

    Parameters
    ----------
    resource : str
        Resource, e.g. "agent:id:5".

    Returns
    -------
    str
        The resource with `canonical_id` applied to its value, e.g. "agent:id:005".
    """
    resource_type, separator, value = resource.rpartition(':')
    if not separator:
        return resource
    return f'{resource_type}:{canonical_id(resource_type, value)}'
