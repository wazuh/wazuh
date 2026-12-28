# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

from functools import wraps

from cachetools import TTLCache, cached
from wazuh.core.common import cache_event

from api.configuration import security_conf

# Tokens cache
tokens_cache = TTLCache(maxsize=4500, ttl=security_conf['auth_token_exp_timeout'])


def clear_cache():
    """This function clear the authorization tokens cache."""
    cache_event.set()


def token_cache(cache: TTLCache):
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
        @wraps(func)
        def wrapper(*args, **kwargs):
            origin_node_type = kwargs.pop('origin_node_type')

            if cache_event.is_set():
                cache.clear()
                cache_event.clear()

            @cached(cache=cache)
            def f(*_args, **_kwargs):
                return func(*_args, **_kwargs)

            if origin_node_type == 'master':
                return f(*args, **kwargs)

            return func(*args, **kwargs)
        return wrapper
    return decorator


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
