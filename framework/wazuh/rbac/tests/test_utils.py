
import glob
import multiprocessing
import os
from unittest.mock import patch

import pytest
from cachetools import TTLCache

from wazuh.core.utils import common
from wazuh.rbac.utils import RESOURCES_CACHE, canonical_id, canonical_resource, clear_tokens_cache, expand_decoders, \
    expand_lists, expand_rules, token_cache

test_data_path = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'data')
test_files_path = os.path.join(test_data_path, 'utils')


@patch('wazuh.core.utils.common.RULES_PATH', new=test_files_path)
@patch('wazuh.core.utils.common.USER_RULES_PATH', new=test_files_path)
def test_expand_rules():
    RESOURCES_CACHE.clear()
    rules = expand_rules()
    assert rules == set(map(os.path.basename, glob.glob(os.path.join(test_files_path,
                                                                     f'*{common.RULES_EXTENSION}'))))


@patch('wazuh.core.utils.common.DECODERS_PATH', new=test_files_path)
@patch('wazuh.core.utils.common.USER_DECODERS_PATH', new=test_files_path)
def test_expand_decoders():
    RESOURCES_CACHE.clear()
    decoders = expand_decoders()
    assert decoders == set(map(os.path.basename, glob.glob(os.path.join(test_files_path,
                                                                        f'*{common.DECODERS_EXTENSION}'))))


@patch('wazuh.core.utils.common.LISTS_PATH', new=test_files_path)
@patch('wazuh.core.utils.common.USER_LISTS_PATH', new=test_files_path)
def test_expand_lists():
    RESOURCES_CACHE.clear()
    lists = expand_lists()
    assert lists == set(filter(lambda x: len(x.split('.')) == 1, map(os.path.basename, glob.glob(os.path.join(
        test_files_path, f'*{common.LISTS_EXTENSION}')))))


def _token_cache_worker(conn, revoked):
    @token_cache(cache=TTLCache(maxsize=10, ttl=900))
    def check_token(username):
        return {'valid': not revoked.value}

    while conn.recv():
        conn.send(check_token(username='alice', origin_node_type='master'))


def _make_check_token(cache, backing):
    @token_cache(cache=cache)
    def check_token(username):
        return backing[username]

    return check_token


@pytest.fixture
def reset_generation():
    with common.token_cache_generation.get_lock():
        common.token_cache_generation.value = 0
    yield
    with common.token_cache_generation.get_lock():
        common.token_cache_generation.value = 0


def test_clear_tokens_cache(reset_generation):
    clear_tokens_cache()
    clear_tokens_cache()
    assert common.token_cache_generation.value == 2


def test_token_cache_recomputes_after_invalidation(reset_generation):
    backing = {'alice': {'valid': True}}
    check_token = _make_check_token(TTLCache(maxsize=10, ttl=900), backing)

    assert check_token(username='alice', origin_node_type='master') == {'valid': True}
    backing['alice'] = {'valid': False}
    assert check_token(username='alice', origin_node_type='master') == {'valid': True}

    clear_tokens_cache()
    assert check_token(username='alice', origin_node_type='master') == {'valid': False}


def test_token_cache_invalidation_reaches_every_cache(reset_generation):
    backing = {'alice': {'valid': True}}
    workers = [_make_check_token(TTLCache(maxsize=10, ttl=900), backing) for _ in range(2)]
    for check_token in workers:
        assert check_token(username='alice', origin_node_type='master') == {'valid': True}

    backing['alice'] = {'valid': False}
    clear_tokens_cache()

    for check_token in workers:
        assert check_token(username='alice', origin_node_type='master') == {'valid': False}


def test_token_cache_invalidation_reaches_forked_workers(reset_generation):
    ctx = multiprocessing.get_context('fork')
    revoked = ctx.Value('b', 0)
    conns, workers = [], []
    for _ in range(2):
        conn, child_conn = ctx.Pipe()
        worker = ctx.Process(target=_token_cache_worker, args=(child_conn, revoked), daemon=True)
        worker.start()
        child_conn.close()
        conns.append(conn)
        workers.append(worker)

    def check_all():
        # Sequential, so each worker sees the invalidation only after the other one has handled it.
        results = []
        for conn in conns:
            conn.send(True)
            results.append(conn.recv()['valid'])
        return results

    try:
        assert check_all() == [True, True]
        revoked.value = 1
        assert check_all() == [True, True]

        clear_tokens_cache()
        assert check_all() == [False, False]
    finally:
        for conn in conns:
            conn.send(False)
        for worker in workers:
            worker.join(timeout=5)


def test_token_cache_not_master(reset_generation):
    calls = []
    cache = TTLCache(maxsize=10, ttl=900)

    @token_cache(cache=cache)
    def check_token(username):
        calls.append(username)
        return {'valid': True}

    check_token(username='alice', origin_node_type='worker')
    check_token(username='alice', origin_node_type='worker')

    assert calls == ['alice', 'alice']
    assert len(cache) == 0


@pytest.mark.parametrize('resource_type, value, expected', [
    ('agent:id', '5', '005'),
    ('agent:id', '0005', '005'),
    ('agent:id', '000', '000'),
    ('agent:id', '01000', '1000'),
    ('role:id', '01', '1'),
    ('user:id', '0100', '100'),
    ('rule:id', '000', '0'),
    ('policy:id', '7', '7'),
    ('agent:id', '*', '*'),
    ('role:id', None, None),
    ('role:id', 1, 1),
    ('role:id', '\u0661', '1'),
    ('user:id', '\uff15', '5'),
    ('agent:id', '\u0665', '005'),
    ('user:id', '5\n', '5'),
    ('role:id', ' 01 ', '1'),
    ('policy:id', '+7', '7'),
    ('rule:id', '1_0', '10'),
    pytest.param('policy:id', '0' * 4300 + '7', '7', id='policy-4300-zeros'),
    pytest.param('agent:id', '0' * 4300 + '5', '005', id='agent-4300-zeros'),
    ('role:id', '-1', '-1'),
    ('role:id', '5a', '5a'),
    ('agent:group', '\u0665', '\u0665'),
    ('agent:group', '007', '007'),
    ('group:id', '01', '01'),
    ('node:id', '01', '01'),
])
def test_canonical_id(resource_type, value, expected):
    """Numeric resource ids are rewritten to what int() reads them as; anything else is left alone."""
    assert canonical_id(resource_type, value) == expected


@pytest.mark.parametrize('resource, expected', [
    ('agent:id:5', 'agent:id:005'),
    ('role:id:01', 'role:id:1'),
    ('user:id:5\n', 'user:id:5'),
    ('agent:id:*', 'agent:id:*'),
    ('agent:group:007', 'agent:group:007'),
    ('*:*:*', '*:*:*'),
    ('*', '*'),
])
def test_canonical_resource(resource, expected):
    """Only the value of a numeric resource is rewritten."""
    assert canonical_resource(resource) == expected
