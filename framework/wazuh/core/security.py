# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GP

import os
from functools import lru_cache

import yaml

import api.middlewares as middlewares
from api import __path__ as api_path
from api.authentication import change_keypair
from api.constants import SECURITY_CONFIG_PATH
from wazuh import WazuhInternalError, WazuhError
from wazuh.core.decorators import dapi_allower
from wazuh.rbac.orm import TokenManager, check_database_integrity, DB_FILE
from wazuh.rbac.preprocessor import check_policy_resource

REQUIRED_FIELDS = ['id']
SORT_FIELDS = ['id', 'name']
SORT_FIELDS_GET_USERS = ['id', 'username']


@lru_cache(maxsize=None)
def load_spec():
    with open(os.path.join(api_path[0], 'spec', 'spec.yaml'), 'r', encoding='utf-8') as stream:
        return yaml.safe_load(stream)


def update_security_conf(new_config: dict):
    """Write the given fields in the configuration file, keeping the rest of its content.

    Parameters
    ----------
    new_config : dict
        Dictionary with the fields to change.

    Raises
    ------
    WazuhInternalError(1005)
        Error reading security conf file.
    WazuhError(4021)
        No new_config provided.
    """
    if new_config:
        try:
            # Created for the service user and its group only, and brought back to that if it was wider.
            fd = os.open(SECURITY_CONFIG_PATH, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o640)
            with os.fdopen(fd, 'r+') as f:
                os.fchmod(fd, 0o640)
                # Fields left out of `new_config` keep the value already in the file.
                config = (yaml.safe_load(f) or {}) | new_config
                f.seek(0)
                f.truncate()
                yaml.dump(config, f)
        except IOError:
            raise WazuhInternalError(1005)
    else:
        raise WazuhError(4021)
    if 'max_login_attempts' in new_config.keys():
        middlewares.ip_stats = dict()
        middlewares.ip_block = set()
    if 'max_request_per_minute' in new_config.keys():
        middlewares.request_counter = 0


def invalid_run_as_tokens():
    """Add the necessary rules to invalidate all affected run_as's tokens."""
    with TokenManager() as tm:
        tm.add_user_roles_rules(run_as=True)


def invalid_run_as_context_tokens(contexts: list = None):
    """Add the necessary rules to invalidate the run_as tokens granted for the given authorization contexts.

    Parameters
    ----------
    contexts : list
        List of hashes of the affected authorization contexts.
    """
    with TokenManager() as tm:
        tm.add_user_roles_rules(contexts=set(contexts))


def invalid_users_tokens(users: list = None):
    """Add the necessary rules to invalidate all affected user's tokens.

    Parameters
    ----------
    users : list
        List of modified users
    """
    with TokenManager() as tm:
        tm.add_user_roles_rules(users=set(users))


def invalid_roles_tokens(roles: list = None):
    """Add the necessary rules to invalidate all affected role's tokens

    Parameters
    ----------
    roles : list
        List of modified roles
    """
    with TokenManager() as tm:
        tm.add_user_roles_rules(roles=set(roles))

@dapi_allower()
def revoke_tokens() -> dict:
    """Revoke all tokens in current node.

    Returns
    -------
    dict
        Confirmation message.
    """
    change_keypair()
    with TokenManager() as tm:
        tm.delete_all_rules()

    return {'result': 'True'}


def sanitize_rbac_policy(policy):
    # Sanitize actions
    if 'actions' in policy:
        policy['actions'] = [action for action in map(str.lower, policy['actions'])]

    # Sanitize resources
    if 'resources' in policy:
        for i, resource in enumerate(policy['resources']):
            sanitized_resources = list()
            for nested_resource in resource.split('&'):
                split_resource = nested_resource.split(':')
                sanitized_resources.append(':'.join([r.lower() for r in split_resource[:-1]] + split_resource[-1:]))

            policy['resources'][i] = '&'.join(sanitized_resources)

    # Sanitize effect
    if 'effect' in policy:
        policy['effect'] = policy['effect'].lower()


POLICY_EFFECTS = ('allow', 'deny')
RULE_LOGICAL_OPERATORS = ('AND', 'OR', 'NOT')
RULE_FUNCTIONS = ('MATCH', 'MATCH$', 'FIND', 'FIND$')


def is_valid_rbac_policy(policy: dict) -> bool:
    """Check a sanitized policy body against the RBAC catalog of the API specification.

    The structure (keys, value types) is checked by the ORM. This adds what it cannot know: the effect is
    one the decorators evaluate (anything but `allow` is read as a deny, so a typo silently denies), every
    action exists, every resource type exists, neither list is empty, as a policy with no action or no
    resource grants or denies nothing, and every resource passes `check_policy_resource`, the check a token
    is built with: the ORM's own syntax check accepts non-ASCII `\\w` values and any number of `&`
    combinations, which a holder of a linked role would then fail authorization on (4500).

    Parameters
    ----------
    policy : dict
        Policy body, already passed through `sanitize_rbac_policy`.

    Returns
    -------
    bool
        True if the policy can be stored.
    """
    if not isinstance(policy, dict):
        return False
    actions, resources, effect = policy.get('actions'), policy.get('resources'), policy.get('effect')
    if effect not in POLICY_EFFECTS or not isinstance(actions, list) or not isinstance(resources, list) \
            or not actions or not resources:
        return False

    catalog = load_spec()['x-rbac-catalog']
    if not all(isinstance(action, str) and action in catalog['actions'] for action in actions):
        return False
    for resource in resources:
        try:
            check_policy_resource(resource)
        except WazuhError:
            return False
        for nested_resource in resource.split('&'):
            parts = nested_resource.split(':')
            if len(parts) != 3 or ':'.join(parts[:2]) not in catalog['resources']:
                return False

    return True


def is_valid_security_rule(rule) -> bool:
    """Check that a security rule body only uses the operators the authorization context evaluates.

    A rule is a non-empty object whose keys are logical operators (AND, OR, NOT), holding one rule or a
    non-empty list of rules, or functions (MATCH, MATCH$, FIND, FIND$), holding a non-empty object.
    Any other key is never evaluated, an empty rule or operator never matches, and an empty function
    object matches every authorization context.

    Parameters
    ----------
    rule : dict
        Rule body, or a nested part of it.

    Returns
    -------
    bool
        True if the rule can be stored.
    """
    if not isinstance(rule, dict) or not rule:
        return False
    for key, value in rule.items():
        if key in RULE_LOGICAL_OPERATORS:
            if isinstance(value, list):
                if not value or not all(is_valid_security_rule(item) for item in value):
                    return False
            elif not is_valid_security_rule(value):
                return False
        elif key in RULE_FUNCTIONS:
            if not isinstance(value, dict) or not value:
                return False
        else:
            return False

    return True


def rbac_db_factory_reset():
    """Reset the RBAC database to default values.

    Each default user is given a newly generated password rather than a shipped one, so a reset
    deployment is as unique as a freshly installed one. The new values are not returned or logged:
    recover access with `rbac_control change-password`.
    """
    try:
        os.remove(DB_FILE)
    except FileNotFoundError:
        pass

    check_database_integrity()
    revoke_tokens()
    return {'reset': True}
