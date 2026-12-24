# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import json
import os
import regex
from unittest.mock import patch, MagicMock

import pytest
from sqlalchemy import create_engine

from wazuh.rbac.tests.utils import init_db

test_path = os.path.dirname(os.path.realpath(__file__))
test_data_path = os.path.join(test_path, 'data/')


@pytest.fixture(scope='function')
def db_setup():
    with patch('wazuh.core.common.wazuh_uid'), patch('wazuh.core.common.wazuh_gid'):
        with patch('sqlalchemy.create_engine', return_value=create_engine("sqlite://")):
            with patch('shutil.chown'), patch('os.chmod'):
                with patch('api.constants.SECURITY_PATH', new=test_data_path):
                    from wazuh.rbac.auth_context import RBAChecker
    init_db('schema_security_test.sql', test_data_path)

    yield RBAChecker


class Map(dict):
    def __init__(self, *args, **kwargs):
        super(Map, self).__init__(*args, **kwargs)
        for arg in args:
            if isinstance(arg, dict):
                for k, v in arg.items():
                    self[k] = v

        if kwargs:
            for k, v in kwargs.items():
                self[k] = v

    def __getattr__(self, attr):
        return self.get(attr)

    def __setattr__(self, key, value):
        self.__setitem__(key, value)

    def __setitem__(self, key, value):
        super(Map, self).__setitem__(key, value)
        self.__dict__.update({key: value})

    def __delattr__(self, item):
        self.__delitem__(item)

    def __delitem__(self, key):
        super(Map, self).__delitem__(key)
        del self.__dict__[key]


def values():
    authorization_contexts = list()
    roles = list()
    results = list()
    with open(test_data_path + 'RBAC_authorization_contexts.json') as f:
        for auth in json.load(f):
            authorization_contexts.append(Map(auth))
    with open(test_data_path + 'RBAC_rules_roles.json') as f:
        for role in json.load(f):
            roles.append(Map(role))
    with open(test_data_path + 'RBAC_auth-roles.json') as f:
        for result in json.load(f):
            results.append(Map(result))

    return authorization_contexts, roles, results


def test_load_files(db_setup):
    authorization_contexts, roles, results = values()
    assert len(authorization_contexts) > 0
    assert len(roles)
    for auth in authorization_contexts:
        assert type(auth) == Map
    for role in roles:
        assert type(role) == Map


def test_auth_roles(db_setup):
    authorization_contexts, roles, results = values()
    for index, auth in enumerate(authorization_contexts):
        for role in roles:
            with patch('wazuh.rbac.orm.RolesManager.get_role_id') as _role_rules:
                with patch('wazuh.rbac.orm.RulesManager.get_rule') as _rule:
                    list_rules = [{'rule': role.rules[i]} for i, _ in enumerate(role.rules)]
                    role.rules = list_rules
                    _role_rules.return_value = {'rules': list_rules}
                    _rule.side_effect = role.rules
                    initial_index = 100
                    for rule in role['rules']:
                        rule['id'] = initial_index
                        initial_index += 1
                    test = db_setup(json.dumps(auth.auth), role)
                    if role.name in results[index].roles:
                        assert test.get_user_roles()[0] == role.id
                    else:
                        assert len(test.get_user_roles()) == 0
        roles = values()[1]


def _make_checker(auth_context=None):
    """Return an RBAChecker with no DB interaction."""
    # Imported lazily (not at module scope) so collecting this file does not import
    # wazuh.rbac.orm before sibling tests that reload it under patched engines; a
    # module-level import leaves a stale orm reference and breaks test_auth_roles.
    from wazuh.rbac.auth_context import RBAChecker
    with patch('wazuh.rbac.auth_context.orm.RolesManager') as mock_rm, \
         patch('wazuh.rbac.auth_context.orm.RulesManager'):
        mock_rm.return_value.__enter__.return_value.get_roles.return_value = []
        return RBAChecker(auth_context=auth_context or {})


def test_find_item_depth_limit_raises():
    """find_item must raise AuthContextDepthExceeded when nesting exceeds MAX_FIND_ITEM_DEPTH."""
    from wazuh.rbac.auth_context import AuthContextDepthExceeded, MAX_FIND_ITEM_DEPTH
    checker = _make_checker()
    # Build a dict nested one level deeper than the allowed maximum
    deep = {"leaf": "value"}
    for _ in range(MAX_FIND_ITEM_DEPTH + 1):
        deep = {"level": deep}

    with pytest.raises(AuthContextDepthExceeded):
        checker.find_item({"leaf": "value"}, auth_context=deep, mode='FIND')


def test_get_user_roles_denies_when_depth_exceeded():
    """get_user_roles must not grant a role when find_item hits the depth limit.

    A NOT+FIND rule would incorrectly grant access if the truncated search returned
    False (no match found), because NOT(False) evaluates to True. Raising
    AuthContextDepthExceeded instead causes get_user_roles to skip the role entirely.
    """
    from wazuh.rbac.auth_context import MAX_FIND_ITEM_DEPTH
    deep = {"leaf": "value"}
    for _ in range(MAX_FIND_ITEM_DEPTH + 1):
        deep = {"level": deep}
    checker = _make_checker(auth_context=deep)
    checker.user_id = 2
    checker.roles_list = [{"id": 1, "rules": [{"id": 1, "rule": {"NOT": [{"FIND": {"leaf": "value"}}]}}]}]

    assert checker.get_user_roles() == []


def test_process_lists_handles_regex_timeout():
    """process_lists must not propagate a regex timeout; it should skip and continue."""
    checker = _make_checker()
    fake_pattern = MagicMock()
    fake_pattern.fullmatch.side_effect = TimeoutError('regex timed out')
    with patch.object(checker, 'check_regex', return_value=fake_pattern):
        result = checker.process_lists(["ignored"], ["anything"], 'MATCH')
    assert result == 0


def test_match_item_survives_catastrophic_backtracking():
    """match_item must not hang or raise when a role regex causes catastrophic backtracking.

    (a|a)+$ against a string of 'a's with no terminating match is a classic ReDoS pattern;
    without the timeout it would hang for minutes. check_regex is patched to bypass the
    'r\\'...\\'' marker parsing so this test exercises the timeout handling directly, not the
    marker string slicing.
    """
    checker = _make_checker()
    evil_pattern = regex.compile(r'(a|a)+$')
    evil_input = "a" * 30 + "!"  # never matches; triggers exponential backtracking
    with patch.object(checker, 'check_regex', return_value=evil_pattern):
        result = checker.match_item("irrelevant", [evil_input], 'MATCH')
    assert result in (0, False)


def test_check_regex_keeps_trailing_anchor():
    """check_regex must strip only the closing quote, keeping the pattern's own trailing '$'."""
    checker = _make_checker()
    assert checker.check_regex(r"r'^admin$'").pattern == "^admin$"


@pytest.mark.parametrize('candidate, expected', [
    ('admin', 1),
    ('administrator', 0),
    ('admin-prod', 0),
])
def test_check_regex_rejects_prefix_extension(candidate, expected):
    """A '$'-anchored rule must only match the exact value, not values extending it as a prefix."""
    checker = _make_checker()
    assert checker.match_item(r"r'^admin$'", [candidate], mode='MATCH') == expected


def test_check_regex_requires_full_match_without_anchor():
    """A rule regex without a trailing '$' must still match the whole value, not just a prefix."""
    checker = _make_checker()
    assert checker.match_item(r"r'^admin'", ["admin"], mode='MATCH') == 1
    assert checker.match_item(r"r'^admin'", ["administrator"], mode='MATCH') == 0
    assert checker.process_lists([r"r'^admin'"], ["administrator"], 'MATCH') == 0


def test_match_item_regex_key_requires_full_match():
    """A regex rule key must match the whole authorization-context key, not just a prefix of it."""
    checker = _make_checker()
    assert checker.match_item({"r'^auth$'": "x"}, {"auth": "x"}) == 1
    assert checker.match_item({"r'^auth$'": "x"}, {"authx": "x"}) == 0
    assert checker.match_item({"r'^auth'": "x"}, {"authx": "x"}) == 0


def test_match_item_rejects_trailing_newline():
    """`$` matches before a trailing newline, so only a full match rejects `admin\\n`."""
    checker = _make_checker()
    assert checker.match_item("r'^admin$'", "admin") == 1
    assert checker.match_item("r'^admin$'", "admin\n") == 0
    assert checker.match_item({"r'^auth$'": "x"}, {"auth\n": "x"}) == 0
    assert checker.process_lists(["r'^admin$'"], ["admin\n"], "MATCH") == 0


@pytest.mark.parametrize('expression', ["r'^a|b", "r'", "r'^admin$"])
def test_check_regex_rejects_unterminated_expression(expression):
    """A rule without its closing quote is not a regex and must not be compiled from a partial pattern."""
    checker = _make_checker()
    assert checker.check_regex(expression) is False
    assert checker.match_item(expression, "") == 0
    assert checker.process_lists([expression], [""], "MATCH") == 0


@pytest.mark.parametrize('role_chunk, auth_chunk, mode, expected', [
    # A rule item not satisfied by any value must not be compensated by another item matching twice
    (["r'^team-.*$'", "admin"], ["team-a", "team-b"], 'MATCH', 0),
    (["r'^team-.*$'", "admin"], ["team-a", "team-b"], 'MATCH$', 0),
    (["admin", "x"], ["admin", "admin"], 'MATCH', 0),
    (["admin", "x"], ["admin", "admin"], 'MATCH$', 0),
    # Every rule item satisfied
    (["r'^team-.*$'", "admin"], ["team-a", "admin"], 'MATCH', 1),
    (["r'^team-.*$'", "admin"], ["team-a", "admin"], 'MATCH$', 1),
    # An empty rule list grants nothing
    ([], ["a"], 'MATCH', 0),
    ([], ["a"], 'MATCH$', 0),
    # MATCH$ needs as many context values as rule items
    (["r'^team-.*$'"], ["team-a", "team-b"], 'MATCH$', 0),
    (["admin"], ["admin", "admin"], 'MATCH$', 0),
    # MATCH accepts extra context values, MATCH$ does not
    (["admin"], ["admin", "other"], 'MATCH', 1),
    (["admin"], ["admin", "other"], 'MATCH$', 0),
])
def test_process_lists_requires_every_rule_item(role_chunk, auth_chunk, mode, expected):
    """Each item of the rule must be satisfied by some value, not just reach the same number of matches."""
    checker = _make_checker()
    assert checker.process_lists(role_chunk, auth_chunk, mode) == expected


@pytest.mark.parametrize('role_chunk, auth_chunk, expected', [
    # A regex key matching several context keys must not compensate an unsatisfied key
    ({"r'g.*'": ["a"], "other": ["z"]}, {"g1": ["a"]}, False),
    ({"r'g.*'": ["a"], "other": ["z"]}, {"g1": ["a"], "g2": ["a"]}, False),
    ({"r'g.*'": ["a"], "other": ["z"]}, {"g1": ["a"], "other": ["z"]}, True),
    # A regex key is satisfied by any one matching context key, however many match
    ({"r'g.*'": ["a"]}, {"g1": ["a"]}, True),
    ({"r'g.*'": ["a"]}, {"g1": ["a"], "g2": ["a"]}, True),
    ({"r'g.*'": ["a"]}, {"g1": ["b"], "g2": ["a"]}, True),
    # A context key matching the regex key but not its value does not satisfy it
    ({"r'g.*'": ["a"]}, {"g1": ["b"]}, False),
    # A regex key that is also a literal context key counts once
    ({"r'g.*'": ["a"], "g1": ["a"], "other": ["z"]}, {"g1": ["a"]}, False),
    ({"r'g.*'": ["a"], "g1": ["a"]}, {"g1": ["a"]}, True),
    # Nested dictionaries follow the same rule
    ({"r'g.*'": {"k": ["a"]}, "other": ["z"]}, {"g1": {"k": ["a"]}, "g2": {"k": ["a"]}}, False),
    ({"r'g.*'": {"k": ["a"]}}, {"g1": {"k": ["b"]}, "g2": {"k": ["a"]}}, True),
])
def test_match_item_requires_every_rule_key(role_chunk, auth_chunk, expected):
    """Each key of the rule must be satisfied by some context key, not just reach the same number of matches."""
    checker = _make_checker()
    assert bool(checker.match_item(role_chunk, auth_chunk)) is expected


@pytest.mark.parametrize('rule, auth_context, expected', [
    ({"MATCH$": {"r'g.*'": ["a"], "other": ["z"]}}, {"g1": ["a"], "g2": ["a"]}, False),
    ({"MATCH$": {"r'g.*'": ["a"], "other": ["z"]}}, {"g1": ["a"], "other": ["z"]}, True),
    ({"MATCH$": {"r'g.*'": ["a"]}}, {"g1": ["a"], "g2": ["a"]}, True),
    ({"AND": [{"MATCH": {"r'g.*'": ["a"], "other": ["z"]}}, {"MATCH": {"x": ["1"]}}]},
     {"g1": ["a"], "g2": ["a"], "x": ["1"]}, False),
    ({"OR": [{"MATCH": {"r'g.*'": ["a"], "other": ["z"]}}, {"MATCH": {"x": ["9"]}}]},
     {"g1": ["a"], "g2": ["a"], "x": ["1"]}, False),
    ({"NOT": [{"MATCH": {"r'g.*'": ["a"], "other": ["z"]}}]}, {"g1": ["a"], "g2": ["a"]}, True),
])
def test_check_rule_requires_every_rule_key(rule, auth_context, expected):
    """MATCH$ and logical operators evaluate dictionary rules with each rule key counted once."""
    checker = _make_checker(auth_context)
    assert bool(checker.check_rule(rule)) is expected


_MULTI_KEY_CLAUSE = {"MATCH": {"team": "x"}, "FIND": {"level": "y"}}


@pytest.mark.parametrize('operator, auth_context, expected', [
    ('AND', {"team": "x", "level": "y"}, True),
    ('AND', {"team": "x"}, False),
    ('AND', {"level": "y"}, False),
    ('AND', {"other": "z"}, False),
    ('OR', {"team": "x", "level": "y"}, True),
    ('OR', {"team": "x"}, True),
    ('OR', {"level": "y"}, True),
    ('OR', {"other": "z"}, False),
    ('NOT', {"team": "x", "level": "y"}, False),
    ('NOT', {"team": "x"}, True),
    ('NOT', {"level": "y"}, True),
    ('NOT', {"other": "z"}, True),
])
def test_check_rule_multi_key_operand_one_clause_per_function(operator, auth_context, expected):
    """Each function of an object operand is a clause of its own, as in the list of those functions."""
    checker = _make_checker(auth_context)
    as_object = bool(checker.check_rule({operator: _MULTI_KEY_CLAUSE}))
    as_list = bool(checker.check_rule({operator: [{key: value} for key, value in _MULTI_KEY_CLAUSE.items()]}))
    assert as_object is expected
    assert as_object is as_list


@pytest.mark.parametrize('rule', [
    {"NOT": {}}, {"AND": {}}, {"OR": {}}, {"NOT": []}, {"AND": []}, {"OR": []},
])
@pytest.mark.parametrize('auth_context', [{"team": "x"}, {}])
def test_check_rule_empty_operator_never_matches(rule, auth_context):
    """An empty operator, which the API refuses but a migrated database can hold, never matches."""
    checker = _make_checker(auth_context)
    assert not checker.check_rule(rule)


@pytest.mark.parametrize('auth_context, expected', [
    ({"team": "x", "level": "y"}, []),
    ({"team": "x"}, [100]),
    ({"other": "z"}, [100]),
])
def test_get_user_roles_not_multi_key_operand(auth_context, expected):
    """A user rule with NOT over an object of several functions does not grant its role to the context it excludes."""
    checker = _make_checker(auth_context)
    checker.user_id = 100
    checker.roles_list = [{"id": 100, "rules": [{"id": 100, "rule": {"NOT": _MULTI_KEY_CLAUSE}}]}]

    assert checker.get_user_roles() == expected
