# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import os
import re
from types import MappingProxyType
from typing import Dict, List

from jsonschema import Draft4Validator

from wazuh.core import common
from wazuh.core.exception import WazuhError

_alphanumeric_param = re.compile(r'^[\w,\-.+\s:]+$')
# IPv4, IPv6 or a CIDR range (an agent registered for a range keeps it as its registerIP).
_ip_filter = re.compile(r'^[\w,\-.\s:/]+$')
_symbols_alphanumeric_param = re.compile(r'^[\w,*<>!\-.+\s:/()\[\]\'\"|=~#]+$')
_base64 = re.compile(r'^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$')
_group_names = re.compile(r'^(?!^(\.{1,2}|all|null)$)[A-Za-z0-9.\-_]+$')
_group_names_or_all = re.compile(r'^(?!^\.{1,2}$)[A-Za-z0-9.\-_]+$')
_hashes = re.compile(r'^(?:[\da-fA-F]{32})?$|(?:[\da-fA-F]{40})?$|(?:[\da-fA-F]{56})?$|(?:[\da-fA-F]{64})?$|(?:['
                     r'\da-fA-F]{96})?$|(?:[\da-fA-F]{128})?$', re.ASCII)
_iso8601_date = re.compile(r'^([0-9]{4})-(1[0-2]|0[1-9])-(3[01]|0[1-9]|[12][0-9])$')
_iso8601_date_time = re.compile(
    r'^([0-9]{4})-(1[0-2]|0[1-9])-(3[01]|0[1-9]|[12][0-9])[tT](2[0-3]|[01][0-9]):([0-5][0-9]):([0-5][0-9])(\.['
    r'0-9]+)?([zZ]|[+-](?:2[0-3]|[01][0-9]):[0-5][0-9])$')
_names = re.compile(r'^[\w\-.%]+$', re.ASCII)
# Without re.ASCII, \d also matches non-ASCII decimal digits, which int() reads as ASCII ones.
_numbers = re.compile(r'^\d+$', re.ASCII)
_numbers_or_all = re.compile(r'^(\d+|all)$', re.ASCII)
_wazuh_key = re.compile(r'^[0-9a-f]+$')
_wazuh_version = re.compile(r'^(?:wazuh |)v?\d+\.\d+\.\d+$', re.IGNORECASE | re.ASCII)
_paths = re.compile(r'^[\w\-.\\/:]+$')
# Control characters (CR/LF, NUL...) are refused: they are inlined into the wazuh-db query. `\Z`, not `$`, so a
# trailing newline does not pass either.
_search_param = re.compile(r'^[^;|&^*>\x00-\x1f\x7f]+\Z')
_sort_param = re.compile(r'^[\w_\-,\s+.]+$')
_timeframe_type = re.compile(r'^(\d+[dhms]?)$', re.ASCII)
_wpk_path = re.compile(r'^[\w\-.\\/:\s]*[^\/]\.wpk$')
# The file name remoted delivers to agents: ASCII letters, digits, '.', '_' and '-', no leading dot, ending in
# '.wpk', at most 255 characters.
_wpk_name = re.compile(r'^[\w-][\w.-]{0,250}\.wpk\Z', re.ASCII)

security_config_schema = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "auth_token_exp_timeout": {"type": "integer", "maximum": 2147483647},
        "rbac_mode": {"type": "string", "enum": ["white", "black"]}
    }
}

api_config_schema = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "host": {"type": "array", "items": {"type": "string"}},
        "port": {"type": "number"},
        "max_upload_size": {"type": "integer", "minimum": 0},
        "auth_context_max_payload_size": {"type": "integer", "minimum": 1024, "maximum": 1048576},
        "authentication_pool_size": {"type": "integer", "minimum": 1, "maximum": 50},
        "intervals": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "request_timeout": {"type": "number", "minimum": 0}
            },
        },
        "https": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "enabled": {"type": "boolean"},
                "key": {"type": "string",
                        "pattern": r"^[\w\-.]+$"},
                "cert": {"type": "string",
                         "pattern": r"^[\w\-.]+$"},
                "use_ca": {"type": "boolean"},
                "ca": {"type": "string",
                       "pattern": r"^[\w\-.]+$"},
                "ssl_ciphers": {"type": "string"}
            },
        },
        "logs": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "level": {"type": "string"},
                "format": {"type": "string", "enum": ["plain", "json", "plain,json", "json,plain"]},
                "max_size": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "enabled": {"type": "boolean"},
                        "size": {"type": "string"}
                    }
                }
            },
        },
        "cors": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "enabled": {"type": "boolean"},
                "source_route": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}}
                    ]
                },
                "expose_headers": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}}
                    ]
                },
                "allow_headers": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}}
                    ]
                },
                "allow_credentials": {"type": "boolean"},
            },
        },
        "cache": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "enabled": {"type": "boolean"},
                "time": {"type": "number"},
            },
        },
        "access": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "max_login_attempts": {"type": "integer"},
                "block_time": {"type": "integer"},
                "max_request_per_minute": {"type": "integer"},
                "max_unauthenticated_request_per_minute": {"type": "integer"},
            },
        },
        "upload_configuration": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "remote_commands": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "localfile": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "allow": {"type": "boolean"},
                                "exceptions": {"type": "array", "items": {"type": "string"}},
                            },
                        },
                        "wodle_command": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "allow": {"type": "boolean"},
                                "exceptions": {"type": "array", "items": {"type": "string"}},
                            },
                        },
                    },
                },
                "limits": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "eps": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "allow": {
                                    "type": "boolean"
                                }
                            }
                        }
                    }
                },
                "agents": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "allow_higher_versions": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "allow": {
                                    "type": "boolean"
                                }
                            },
                        }
                    }
                },
                "indexer": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "allow": {
                            "type": "boolean"
                        }
                    }
                }
            }
        }
    }
}

WAZUH_AGENT_COMPONENT_CONFIGURATION_MAPPING = MappingProxyType(
    {
        'agent': {"client", "buffer", "internal", "anti_tampering"},
        'com': {"active-response", "logging", "internal"},
        'logcollector': {"localfile", "socket", "internal"},
        'syscheck': {"syscheck", "rootcheck", "internal"},
        'wmodules': {"wmodules"}
    }
)

WAZUH_MANAGER_COMPONENT_CONFIGURATION_MAPPING = MappingProxyType(
    {
        'auth': {"auth"},
        'request': {"global", "remote", "internal"},
        'wazuh-manager-db': {"wdb", "internal"},
        'wmodules': {"wmodules"}
    }
)



def check_exp(exp: str, regex: re.Pattern) -> bool:
    """Function to check if an expression matches a regex.

    Parameters
    ----------
    exp : str
        Expression to check.
    regex : re.Pattern
        Regular Expression used to do the matching.

    Returns
    -------
    bool
        True if expression is matched. False otherwise.
    """
    if not isinstance(exp, str):
        return True
    # fullmatch, not match: with match a pattern's trailing `$` also matches before a final newline,
    # so "5\n" passed as a number and int() then read it as 5.
    return regex.fullmatch(exp) is not None


def allowed_fields(filters: Dict) -> List:
    """Return a list with allowed fields.

    Parameters
    ----------
    filters : dict
        Dictionary with valid fields.

    Returns
    -------
    list
        List with allowed filters.
    """
    return [field for field in filters]


def is_safe_path(path: str, basedir: str = common.WAZUH_PATH, relative: bool = True) -> bool:
    """Check if a path is correct.

    Parameters
    ----------
    path : str
        Path to be checked.
    basedir : str
        Wazuh installation directory.
    relative : bool
        True if path is relative. False otherwise (absolute).

    Returns
    -------
    bool
        True if path is correct. False otherwise.
    """
    # A NUL byte names no file, and os.path.realpath() raises ValueError on it: refused here, so the format
    # checkers built on this function answer 400 instead of letting the exception surface as a 500.
    if "\0" in path:
        return False

    # Protect path
    forbidden_paths = ["../", "..\\", "/..", "\\.."]
    if any([forbidden_path in path for forbidden_path in forbidden_paths]):
        return False

    # Resolve symbolic links if present
    full_path = os.path.realpath(os.path.join(basedir, path.lstrip("/")) if relative else path)
    full_basedir = os.path.abspath(basedir)

    return os.path.commonpath([full_path, full_basedir]) == full_basedir


def check_component_configuration_pair(component: str, configuration: str, is_manager: bool = False) -> WazuhError:
    """

    Parameters
    ----------
    component : str
        Wazuh component name.
    configuration : str
        Component configuration.
    is_manager : bool
        True if the component is a manager component. False if it is an agent component. Default is False.

    Returns
    -------
    WazuhError
        It can either return a `WazuhError` or `None`, depending on the given component and configuration. The exception
        is returned and not raised because we use the object to create a problem on API level.
    """
    mapping = WAZUH_MANAGER_COMPONENT_CONFIGURATION_MAPPING if is_manager else WAZUH_AGENT_COMPONENT_CONFIGURATION_MAPPING

    if component not in mapping:
        return WazuhError(1118, extra_message=f"Valid components: {list(mapping.keys())}")
    if configuration not in mapping[component]:
        return WazuhError(1128, extra_message=f"Valid configuration values for '{component}': "
                                              f"{mapping[component]}")


@Draft4Validator.FORMAT_CHECKER.checks("alphanumeric")
def format_alphanumeric(value):
    return check_exp(value, _alphanumeric_param)


@Draft4Validator.FORMAT_CHECKER.checks("ip_filter")
def format_ip_filter(value):
    return check_exp(value, _ip_filter)


@Draft4Validator.FORMAT_CHECKER.checks("alphanumeric_symbols")
def format_alphanumeric_symbols(value):
    return check_exp(value, _symbols_alphanumeric_param)


@Draft4Validator.FORMAT_CHECKER.checks("base64")
def format_base64(value):
    return check_exp(value, _base64)


@Draft4Validator.FORMAT_CHECKER.checks("hash")
def format_hash(value):
    return check_exp(value, _hashes)


@Draft4Validator.FORMAT_CHECKER.checks("names")
def format_names(value):
    return check_exp(value, _names)


@Draft4Validator.FORMAT_CHECKER.checks("numbers")
def format_numbers(value):
    return check_exp(value, _numbers)


@Draft4Validator.FORMAT_CHECKER.checks("numbers_or_all")
def format_numbers_or_all(value):
    return check_exp(value, _numbers_or_all)


# The ids of the security resources (users, roles, rules, policies) are SQLite row ids: one that does not fit a
# signed 64-bit integer cannot be bound to a query, and none can exist. The length bound keeps int() under
# Python's integer string conversion limit.
_SECURITY_ID_MAX = 2 ** 63 - 1
_SECURITY_ID_MAX_LENGTH = 32


def _is_security_id(value) -> bool:
    return (isinstance(value, str) and len(value) <= _SECURITY_ID_MAX_LENGTH and check_exp(value, _numbers)
            and int(value) <= _SECURITY_ID_MAX)


@Draft4Validator.FORMAT_CHECKER.checks("security_id")
def format_security_id(value):
    return _is_security_id(value)


@Draft4Validator.FORMAT_CHECKER.checks("security_id_or_all")
def format_security_id_or_all(value):
    return value == 'all' or _is_security_id(value)


# An inserted id above the id counter raises it, the counter never goes down, and the ids that follow must fit the 8
# digits agents accept. Mirrors AGENT_INSERT_ID_MAX in src/shared/include/agent_validate_op.h and in
# tools/migration/wazuh-migrate-identity.py.
_AGENT_INSERT_ID_MAX = 9999999
_AGENT_INSERT_ID_MAX_LENGTH = 32


@Draft4Validator.FORMAT_CHECKER.checks("agent_id")
def format_agent_id(value):
    # Leading zeros are allowed, as authd accepts them. The length bound keeps the request within what
    # authd reads (OS_MAXSTR) and int() under Python's integer string conversion limit.
    return (isinstance(value, str) and len(value) <= _AGENT_INSERT_ID_MAX_LENGTH and check_exp(value, _numbers)
            and 0 < int(value) <= _AGENT_INSERT_ID_MAX)


@Draft4Validator.FORMAT_CHECKER.checks("path")
def format_path(value):
    if not is_safe_path(value):
        return False
    return check_exp(value, _paths)


@Draft4Validator.FORMAT_CHECKER.checks("wpk_path")
def format_wpk_path(value):
    if not is_safe_path(value, relative=False):
        return False
    return check_exp(value, _wpk_path) and check_exp(value.rsplit('/', 1)[-1], _wpk_name)


@Draft4Validator.FORMAT_CHECKER.checks("search")
def format_search(value):
    return check_exp(value, _search_param)


@Draft4Validator.FORMAT_CHECKER.checks("sort")
def format_sort(value):
    return check_exp(value, _sort_param)


@Draft4Validator.FORMAT_CHECKER.checks("timeframe")
def format_timeframe(value):
    return check_exp(value, _timeframe_type)


@Draft4Validator.FORMAT_CHECKER.checks("wazuh_key")
def format_wazuh_key(value):
    return check_exp(value, _wazuh_key)


@Draft4Validator.FORMAT_CHECKER.checks("wazuh_version")
def format_wazuh_version(value):
    return check_exp(value, _wazuh_version)


@Draft4Validator.FORMAT_CHECKER.checks("date")
def format_date(value):
    return check_exp(value, _iso8601_date)


@Draft4Validator.FORMAT_CHECKER.checks("date-time")
def format_datetime(value):
    return check_exp(value, _iso8601_date_time)


@Draft4Validator.FORMAT_CHECKER.checks("group_names")
def format_group_names(value):
    return check_exp(value, _group_names)


@Draft4Validator.FORMAT_CHECKER.checks("group_names_or_all")
def format_group_names_or_all(value):
    return check_exp(value, _group_names_or_all)
