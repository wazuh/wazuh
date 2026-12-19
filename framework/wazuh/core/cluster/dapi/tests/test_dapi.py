# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import asyncio
import json
import logging
import os
import sys
from asyncio import TimeoutError
from unittest.mock import call, MagicMock, patch

import pytest
from connexion import ProblemException
from sqlalchemy.exc import OperationalError
from sqlite3 import OperationalError as SQLiteOperationalError, DatabaseError, Error

from wazuh.core import common

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), '../../../../../../api'))

with patch('wazuh.common.wazuh_uid'):
    with patch('wazuh.common.wazuh_gid'):
        sys.modules['wazuh.rbac.orm'] = MagicMock()
        import wazuh.rbac.decorators

        del sys.modules['wazuh.rbac.orm']

        from wazuh.tests.util import RBAC_bypasser

        wazuh.rbac.decorators.expose_resources = RBAC_bypasser
        from wazuh.core.cluster.dapi.dapi import DistributedAPI, APIRequestQueue, SendSyncRequestQueue, \
            WazuhRequestQueue, is_coroutine_function
        from wazuh.core.manager import get_manager_status
        from wazuh.core.results import WazuhResult, AffectedItemsWazuhResult
        from wazuh import agent, cluster, manager, WazuhError, WazuhInternalError
        from wazuh.core.exception import WazuhClusterError, WazuhException, WazuhResourceNotFound
        from api.util import raise_if_exc
        from wazuh.core.cluster import local_client
        from wazuh.core.cluster.common import WazuhJSONEncoder, as_wazuh_object

logger = logging.getLogger('wazuh')
loop = asyncio.new_event_loop()
asyncio.set_event_loop(loop)

DEFAULT_REQUEST_TIMEOUT = 10


def AsyncMock(*args, **kwargs):
    m = MagicMock(*args, **kwargs)

    async def mock_coro(*args, **kwargs):
        return m(*args, **kwargs)

    mock_coro.mock = m
    return mock_coro


def raise_if_exc_routine(dapi_kwargs, expected_error=None):
    dapi = DistributedAPI(**dapi_kwargs)
    try:
        raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
        if expected_error:
            assert False, f'Expected exception not generated: {expected_error}'
    except ProblemException as e:
        if expected_error:
            assert e.ext['code'] == expected_error
        else:
            assert False, f'Unexpected exception: {e.ext}'


class TestingLoggerParent:
    """Class used to create the parent attribute of TestingLogger objects."""
    __test__ = False

    def __init__(self):
        self.handlers = []


class TestingLogger:
    """Class used to create custom Logger objects for testing purposes."""
    __test__ = False
    
    def __init__(self, logger_name):
        self.name = logger_name
        self.handlers = []
        self.parent = TestingLoggerParent()

    def error(self, message):
        pass

    def debug(self, message):
        pass

    def debug2(self, message):
        pass


@pytest.mark.parametrize('kwargs', [
    {'f_kwargs': {'select': ['id']}, 'rbac_permissions': {'mode': 'black'}, 'nodes': ['worker1'],
     'basic_services': ('wazuh-manager-modulesd', 'wazuh-manager-db'), 'request_type': 'local_master'},
    {'request_type': 'local_master'},
    {'api_timeout': 15},
    {'api_timeout': 5}
])
def test_DistributedAPI(kwargs):
    """Test constructor from DistributedAPI class.

    Parameters
    ----------
    kwargs : dict
        Dict with some kwargs to pass when instancing the class.
    """
    dapi = DistributedAPI(f=agent.get_agents_summary_status, logger=logger, **kwargs)
    assert isinstance(dapi, DistributedAPI)
    assert dapi.api_request_timeout == max(kwargs.get('api_timeout', 0), DEFAULT_REQUEST_TIMEOUT)


def test_DistributedAPI_debug_log():
    """Check that error messages are correctly sent to the logger in the DistributedAPI class."""
    logger_ = TestingLogger(logger_name="wazuh-api")
    message = "Testing debug2"
    with patch.object(logger_, "debug2") as debug2_mock:
        dapi = DistributedAPI(f=agent.get_agents_summary_status, logger=logger_)
        dapi.debug_log(message)
        debug2_mock.assert_called_once_with(message)

    logger_ = TestingLogger(logger_name="wazuh")
    message = "Testing debug"
    with patch.object(logger_, "debug") as debug_mock:
        dapi = DistributedAPI(f=agent.get_agents_summary_status, logger=logger_)
        dapi.debug_log(message)
        debug_mock.assert_called_once_with(message)


@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.execute_local_request',
       new=AsyncMock(return_value=WazuhResult({'result': 'local'})))
@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.forward_request',
       new=AsyncMock(return_value=WazuhResult({'result': 'forward'})))
@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.execute_remote_request',
       new=AsyncMock(return_value=WazuhResult({'result': 'remote'})))
@pytest.mark.parametrize('api_request, request_type, node, expected, f_kwargs', [
    (agent.get_agents_summary_status, 'local_master', 'master', 'local', None),
    (agent.get_agents, 'distributed_master', 'master', 'forward', None),
    (cluster.get_node_wrapper, 'local_any', 'worker', 'local', 'token_nbf_time'),
])
def test_DistributedAPI_distribute_function(api_request, request_type, node, expected, f_kwargs):
    """Test distribute_function functionality with different test cases.

    Parameters
    ----------
    api_request : callable
        Function to be executed.
    request_type : str
        Request type (local_master, distributed_master, local_any).
    node : str
        Node type (Master and Workers).
    expected : str
        Expected result.
    """
    # Mock get_node
    with patch('wazuh.core.cluster.cluster.get_node', return_value={'type': node}):
        dapi = DistributedAPI(f=api_request, logger=logger, request_type=request_type, f_kwargs=f_kwargs)
        data = raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
        assert data.render()['result'] == expected


@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.execute_local_request',
       new=AsyncMock(return_value=WazuhResult({'result': 'local'})))
@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.get_solver_node',
       new=AsyncMock(return_value=WazuhResult({'unknown': ['001', '002']})))
@pytest.mark.parametrize('api_request, request_type, node, expected', [
    (agent.get_agents, 'distributed_master', 'master', 'local')
])
def test_DistributedAPI_distribute_function_mock_solver(api_request, request_type, node, expected):
    """Test distribute_function functionality with unknown node.

    Parameters
    ----------
    api_request : callable
        Function to be executed
    request_type : str
        Request type (local_master, distributed_master, local_any)
    node : str
        Node type (Master and Workers)
    expected : str
        Expected result
    """
    with patch('wazuh.core.cluster.cluster.get_node', return_value={'type': node, 'node': 'master'}):
        dapi = DistributedAPI(f=api_request, logger=logger, request_type=request_type, from_cluster=False)
        data = raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
        assert data.render()['result'] == expected


def test_DistributedAPI_distribute_function_exception():
    """Test distribute_function when an exception is raised."""

    class NodeWrapper:
        def __init__(self):
            self.affected_items = []
            self.failed_items = {Exception("test_get_error_info"): "abc"}

    dapi_kwargs = {'f': manager.get_basic_info, 'logger': logger}
    raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1017)

    logger_ = logging.getLogger("wazuh")
    with patch("wazuh.core.cluster.dapi.dapi.get_node_wrapper", side_effect=WazuhError(4000)):
        dapi = DistributedAPI(f=agent.get_agents_summary_status, logger=logger_)
        get_error_result = dapi.get_error_info(Exception("testing"))
        assert 'unknown-node' in get_error_result
        assert get_error_result['unknown-node']['error'] == 'Wazuh Internal Error. See log for more detail'

    with patch("wazuh.core.cluster.dapi.dapi.get_node_wrapper", side_effect=WazuhError(4001)):
        dapi = DistributedAPI(f=agent.get_agents_summary_status, logger=logger_)
        with pytest.raises(WazuhError, match='.* 4001 .*'):
            dapi.get_error_info(Exception("testing"))

    # A node that cannot read its own configuration still reports the error it was asked about, under the name it
    # read when it started.
    with patch("wazuh.core.cluster.dapi.dapi.get_node_wrapper", return_value=NodeWrapper()):
        dapi = DistributedAPI(f=agent.get_agents_summary_status, logger=logger_)
        get_error_result = dapi.get_error_info(WazuhError(3006))
        assert list(get_error_result) == [dapi.node_info['node']]
        assert get_error_result[dapi.node_info['node']]['error'] == WazuhError(3006).message


@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.execute_local_request',
       new=AsyncMock(return_value='{wrong\': json}'))
def test_DistributedAPI_invalid_json():
    """Check the behaviour of DistributedAPI when an invalid JSON is received."""
    dapi_kwargs = {'f': agent.get_agents_summary_status, 'logger': logger}
    assert raise_if_exc_routine(dapi_kwargs=dapi_kwargs) is None


def test_DistributedAPI_local_request_errors():
    """Check the behaviour when the local_request function raised an error."""
    with patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.execute_local_request',
               new=AsyncMock(side_effect=WazuhInternalError(1001))):
        dapi_kwargs = {'f': agent.get_agents_summary_status, 'logger': logger}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1001)

        dapi_kwargs['debug'] = True
        dapi = DistributedAPI(f=agent.get_agents_summary_status, logger=logger, debug=True)
        try:
            raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
        except WazuhInternalError as e:
            assert e.code == 1001

    with patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.execute_local_request',
               new=AsyncMock(side_effect=KeyError('Testing'))):
        dapi_kwargs = {'f': agent.get_agents_summary_status, 'logger': logger}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1000)  # Specify KeyError

        dapi = DistributedAPI(f=agent.get_agents_summary_status, logger=logger, debug=True)
        try:
            raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
        except KeyError as e:
            assert 'KeyError' in repr(e)

    # Test execute_local_request when the dapi function (dapi.f) raises a JSONDecodeError
    with patch('wazuh.cluster.get_nodes_info', side_effect=json.decoder.JSONDecodeError('test', 'test', 1)):
        with patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.check_wazuh_status'):
            dapi_kwargs = {'f': cluster.get_nodes_info, 'logger': logger, 'is_async': True}
            raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=3036)


def test_redact_secrets():
    """Check the parameters that carry a secret or a whole file are hidden at every level, and nothing else is."""
    from wazuh.core.cluster.dapi.dapi import redact_secrets

    kwargs = {'group_list': ['default'], 'file_data': '<agent_config/>', 'new_conf': '<wazuh_config/>',
              'user': 'wazuh', 'password': 'secret', 'nested': [{'token': 'abc', 'name': 'x'}]}

    assert redact_secrets(kwargs) == {'group_list': ['default'], 'file_data': '****', 'new_conf': '****',
                                      'user': 'wazuh', 'password': '****',
                                      'nested': [{'token': '****', 'name': 'x'}]}
    assert kwargs['file_data'] == '<agent_config/>'


def test_replace_broken_pool():
    """Check a broken pool is replaced once, only where it is registered and only when it can be built again."""
    from wazuh.core.cluster.dapi import dapi as dapi_module

    broken, other, created = MagicMock(), MagicMock(), MagicMock()
    factory = MagicMock(return_value=created)

    with patch.dict(dapi_module.pools, {'process_pool': broken, 'authentication_pool': other}, clear=True), \
            patch.dict(common.mp_pool_factories, {'process_pool': factory}, clear=True):
        assert dapi_module.replace_broken_pool(broken) is True
        assert dapi_module.pools == {'process_pool': created, 'authentication_pool': other}
        broken.shutdown.assert_called_once_with(wait=False, cancel_futures=True)

        # A second request that failed on the same pool finds the new one registered.
        assert dapi_module.replace_broken_pool(broken) is False
        factory.assert_called_once_with()

        # A pool nobody registered a way to build again stays.
        assert dapi_module.replace_broken_pool(other) is False
        assert dapi_module.pools['authentication_pool'] is other
        other.shutdown.assert_not_called()

        # A pool that cannot be built keeps the broken one registered.
        factory.side_effect = PermissionError
        assert dapi_module.replace_broken_pool(created) is False
        assert dapi_module.pools['process_pool'] is created
        created.shutdown.assert_not_called()


@pytest.mark.parametrize('raised_by, expected_error', [
    ('asyncio.wait_for', 901),
    ('asyncio.get_running_loop', 900),
])
@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.check_wazuh_status', side_effect=None)
def test_DistributedAPI_local_request_replaces_a_broken_pool(mock_status, raised_by, expected_error):
    """Check a request that finds its pool broken fails and leaves a new pool for the next one."""
    from concurrent.futures.process import BrokenProcessPool
    from wazuh.core.cluster.dapi import dapi as dapi_module

    broken, created = MagicMock(), MagicMock()
    # The pool is found broken either when the request is handed to it or while its result is awaited.
    submit = MagicMock(side_effect=BrokenProcessPool if raised_by == 'asyncio.get_running_loop' else None)
    wait = AsyncMock(side_effect=BrokenProcessPool if raised_by == 'asyncio.wait_for' else None)

    logger_ = MagicMock()
    with patch.dict(dapi_module.pools, {'process_pool': broken}, clear=True), \
            patch.dict(common.mp_pool_factories, {'process_pool': MagicMock(return_value=created)}, clear=True), \
            patch('asyncio.get_running_loop', return_value=MagicMock(run_in_executor=submit)), \
            patch('asyncio.wait_for', new=wait):
        dapi = DistributedAPI(f=manager.status, logger=logger_)
        result = json.loads(loop.run_until_complete(dapi.execute_local_request()), object_hook=as_wazuh_object)

        assert isinstance(result, WazuhInternalError) and result.code == expected_error
        assert dapi_module.pools == {'process_pool': created}
        broken.shutdown.assert_called_once_with(wait=False, cancel_futures=True)
        logger_.warning.assert_called_once()


@pytest.mark.parametrize('function', [
    agent.assign_agents_to_group, agent.get_agents_summary, agent.reload_agents, agent.reload_agents_by_group,
    agent.remove_agent_from_group, agent.remove_agent_from_groups, agent.remove_agents_from_group,
    agent.restart_agents, agent.restart_agents_by_group, cluster.get_health_nodes, cluster.get_nodes_info
])
def test_is_coroutine_function_knows_the_functions_requested_as_async(function):
    """Every SDK function the API and the scripts request with `is_async` is seen as a coroutine function."""
    assert is_coroutine_function(function)


def test_is_coroutine_function():
    """A coroutine function is recognised through a decorator, a partial and a bound method; nothing else is."""
    from functools import partial, wraps

    async def coroutine_function():
        pass

    def plain_function():
        pass

    @wraps(coroutine_function)
    def decorated(*args, **kwargs):
        return coroutine_function(*args, **kwargs)

    class Holder:
        async def method(self):
            pass

    assert is_coroutine_function(coroutine_function)
    assert is_coroutine_function(decorated)
    assert is_coroutine_function(partial(decorated))
    assert is_coroutine_function(Holder().method)
    assert not is_coroutine_function(plain_function)
    assert not is_coroutine_function(partial(plain_function))
    assert not is_coroutine_function(agent.get_agents_summary_status)
    assert not is_coroutine_function(MagicMock())


@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.check_wazuh_status', side_effect=None)
def test_DistributedAPI_local_request_runs_only_coroutine_functions_on_the_loop(mock_check_status):
    """`is_async` comes with the request: a plain function requested with it still runs off the event loop."""
    import threading
    ran_in = {}

    def plain_function():
        ran_in['plain'] = threading.get_ident()
        return WazuhResult({'data': 'plain'})

    async def coroutine_function():
        ran_in['coroutine'] = threading.get_ident()
        return WazuhResult({'data': 'coroutine'})

    for function in (plain_function, coroutine_function):
        dapi = DistributedAPI(f=function, logger=logger, is_async=True)
        result = loop.run_until_complete(dapi.execute_local_request())
        assert result == WazuhResult({'data': function.__name__.split('_')[0]})

    assert ran_in['plain'] != threading.get_ident()
    assert ran_in['coroutine'] == threading.get_ident()


@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.check_wazuh_status', side_effect=None)
@patch('asyncio.wait_for', new=AsyncMock(return_value='Testing'))
def test_DistributedAPI_local_request(mock_local_request):
    """Test `local_request` method from class DistributedAPI and check the behaviour when an error raises."""
    dapi_kwargs = {'f': manager.status, 'logger': logger}
    raise_if_exc_routine(dapi_kwargs=dapi_kwargs)

    dapi_kwargs = {'f': cluster.get_nodes_info, 'logger': logger, 'local_client_arg': 'lc'}
    raise_if_exc_routine(dapi_kwargs=dapi_kwargs)

    dapi_kwargs['is_async'] = True
    raise_if_exc_routine(dapi_kwargs=dapi_kwargs)

    with patch('asyncio.wait_for', new=AsyncMock(side_effect=TimeoutError('Testing'))):
        dapi = DistributedAPI(f=manager.status, logger=logger, f_kwargs={'agent_list': '*'})
        try:
            raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
        except ProblemException as e:
            assert 'agent_list' not in dapi.f_kwargs
            assert e.ext['dapi_errors'][list(e.ext['dapi_errors'].keys())[0]]['error'] == \
                   'Timeout executing API request'

    with patch('asyncio.wait_for', new=AsyncMock(side_effect=WazuhError(1001))):
        dapi_kwargs = {'f': manager.status, 'logger': logger}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1001)

        dapi_kwargs['debug'] = True
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1001)

    with patch('asyncio.wait_for', new=AsyncMock(side_effect=asyncio.TimeoutError())):
        dapi_kwargs = {'f': manager.status, 'logger': logger}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=3021)

    orig_message = 'database or disk is full'
    orig = SQLiteOperationalError(DatabaseError(Error(Exception(orig_message))))
    with patch('asyncio.wait_for', new=AsyncMock(side_effect=OperationalError(statement=None, params=[], orig=orig))):
        dapi_kwargs = {'f': manager.status, 'logger': logger}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=2008)

        dapi = DistributedAPI(f=manager.status, logger=logger, debug=True)
        try:
            raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
        except WazuhInternalError as e:
            assert e.code == 2008
            assert str(e).endswith(orig_message)

    with patch('asyncio.wait_for', new=AsyncMock(side_effect=WazuhInternalError(1001))):
        dapi_kwargs = {'f': manager.status, 'logger': logger}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1001)

        dapi = DistributedAPI(f=manager.status, logger=logger, debug=True)
        try:
            raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
        except WazuhInternalError as e:
            assert e.code == 1001

    with patch('asyncio.wait_for', new=AsyncMock(side_effect=KeyError('Testing'))):
        dapi_kwargs = {'f': manager.status, 'logger': logger}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1000)

        dapi = DistributedAPI(f=manager.status, logger=logger, debug=True)
        try:
            raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
        except Exception as e:
            assert type(e) == KeyError

    testing_logger = TestingLogger('test')
    exc_code = 3000
    cluster_exc = WazuhClusterError(exc_code)
    with patch('asyncio.wait_for', new=AsyncMock(side_effect=cluster_exc)):
        with patch.object(TestingLogger, "error") as logger_error_mock:
            # Test WazuhClusterError caught in execute_local_request and ProblemException raised
            dapi_kwargs = {'f': manager.status, 'logger': testing_logger}
            raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=exc_code)

            # Test WazuhClusterError is raised when using debug in execute_local_request and distribute_function
            dapi = DistributedAPI(f=manager.status, logger=testing_logger, debug=True)
            try:
                raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
            except WazuhClusterError as e:
                assert e.dapi_errors == dapi.get_error_info(e)

            # Test the logger `error` method was called for both distribute_function calls
            logger_error_mock.assert_has_calls([call(f"{cluster_exc.message}", exc_info=False),
                                                call(f"{cluster_exc.message}", exc_info=False)])


@patch("asyncio.get_running_loop")
def test_DistributedAPI_get_client(loop_mock):
    """Test get_client function from DistributedAPI."""

    class Node:
        def __init__(self):
            self.cluster_items = {"cluster_items": ["worker1", "worker2"]}

        def get_node(self):
            pass

    logger = logging.getLogger("test")
    dapi = DistributedAPI(f=agent.get_agents_summary_status, logger=logger)
    assert isinstance(dapi.get_client(), local_client.LocalClient)

    node = Node()
    dapi = DistributedAPI(f=agent.get_agents_summary_status, node=node, logger=logger)
    assert dapi.get_client()


@patch('wazuh.core.cluster.dapi.dapi.node_info', {'type': 'worker'})
@patch('wazuh.core.cluster.local_client.LocalClient.execute', return_value='invalid_json')
def test_DistributedAPI_remote_request_errors(mock_client_execute):
    """Check the behaviour when the execute_remote_request function raised an error"""
    # Test execute_remote_request when it raises a JSONDecodeError
    dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'local_master'}
    raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=3036)


@patch('wazuh.core.cluster.local_client.LocalClient.execute', new=AsyncMock(return_value='{"Testing": 1}'))
def test_DistributedAPI_remote_request():
    """Test `execute_remote_request` method from class DistributedAPI."""
    dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'remote'}
    raise_if_exc_routine(dapi_kwargs=dapi_kwargs)


@patch('wazuh.core.cluster.cluster.get_node', return_value={'type': 'master', 'node': 'master-node'})
@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.get_solver_node', return_value={'worker1': ['001', '002']})
@patch('wazuh.core.cluster.local_client.LocalClient.execute', return_value='invalid_json')
def test_DistributedAPI_forward_request_errors(mock_client_execute, mock_get_solver_node, mock_get_node):
    """Check the behaviour when the forward_request function raised an error"""
    # Test forward_request when it raises a JSONDecodeError
    dapi_kwargs = {'f': agent.get_agents, 'logger': logger, 'request_type': 'distributed_master'}
    raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=3036)


def test_DistributedAPI_forward_request_one_unreadable_answer_among_several():
    """When several nodes are asked, an answer that is not JSON fails its own node and keeps the others' answers."""
    good = AffectedItemsWazuhResult(affected_items=[{'name': 'worker1', 'status': 'OK'}])

    async def execute(command, data):
        return 'not json' if data.startswith(b'worker2 ') else json.dumps(good, cls=WazuhJSONEncoder)

    nodes_info = AffectedItemsWazuhResult(affected_items=[{'name': 'worker1'}, {'name': 'worker2'}])
    with patch('wazuh.core.cluster.dapi.dapi.node_info', {'type': 'master', 'node': 'master-node'}), \
            patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.get_solver_node',
                  new=AsyncMock(return_value={'worker1': [], 'worker2': []})), \
            patch('wazuh.core.cluster.dapi.dapi.get_nodes_info', new=AsyncMock(return_value=nodes_info)), \
            patch('wazuh.core.cluster.local_client.LocalClient.execute', side_effect=execute):
        dapi = DistributedAPI(f=manager.validation, logger=logger, request_type='distributed_master',
                              f_kwargs={'node_list': ['worker1', 'worker2']}, nodes=['master-node', 'worker1', 'worker2'])
        result = loop.run_until_complete(dapi.distribute_function())

    assert isinstance(result, AffectedItemsWazuhResult)
    assert result.affected_items == [{'name': 'worker1', 'status': 'OK'}]
    (error, ids), = result.failed_items.items()
    assert error.code == 3036 and ids == {'worker2'}


@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.execute_local_request',
       new=AsyncMock(side_effect=WazuhInternalError(1001)))
def test_DistributedAPI_logger():
    """Test custom logger inside DistributedAPI class."""
    log_file_path = '/tmp/dapi_test.log'
    try:
        new_logger = logging.getLogger('dapi_test')
        fh = logging.FileHandler(log_file_path)
        fh.setLevel(logging.DEBUG)
        new_logger.addHandler(fh)
        dapi_kwargs = {'f': agent.get_agents_summary_status, 'logger': new_logger}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1001)
    finally:
        os.remove(log_file_path)


@patch('wazuh.core.cluster.local_client.LocalClient.send_file', new=AsyncMock(return_value='{"Testing": 1}'))
@patch('wazuh.core.cluster.local_client.LocalClient.execute', new=AsyncMock(return_value='{"Testing": 1}'))
@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.get_solver_node',
       new=AsyncMock(return_value=WazuhResult({'testing': ['001', '002']})))
def test_DistributedAPI_tmp_file():
    """Test the behaviour when processing temporal files to be send. Master node and unknown node."""
    tmp_file_path = os.path.join(common.OSSEC_TMP_PATH, 'dapi_file.txt')
    os.makedirs(common.OSSEC_TMP_PATH, exist_ok=True)
    open(tmp_file_path, 'a').close()
    with patch('wazuh.core.cluster.cluster.get_node', return_value={'type': 'master', 'node': 'unknown'}):
        with patch('wazuh.core.cluster.dapi.dapi.get_node_wrapper',
                   return_value=AffectedItemsWazuhResult(affected_items=[{'type': 'master', 'node': 'unknown'}])):
            dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                           'f_kwargs': {'tmp_file': 'dapi_file.txt'}}
            raise_if_exc_routine(dapi_kwargs=dapi_kwargs)

    open(tmp_file_path, 'a').close()
    with patch('wazuh.core.cluster.cluster.get_node', return_value={'type': 'unk', 'node': 'master'}):
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs)


@patch('wazuh.core.cluster.local_client.LocalClient.send_file', new=AsyncMock(return_value='{"Testing": 1}'))
@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.get_solver_node',
       new=AsyncMock(return_value=WazuhResult({'testing': ['001', '002']})))
def test_DistributedAPI_tmp_file_cluster_error():
    """Test the behaviour when an error raises with temporal files function."""
    tmp_file_path = os.path.join(common.OSSEC_TMP_PATH, 'dapi_file.txt')
    os.makedirs(common.OSSEC_TMP_PATH, exist_ok=True)
    open(tmp_file_path, 'a').close()
    with patch('wazuh.core.cluster.cluster.get_node', return_value={'type': 'master', 'node': 'unknown'}):
        with patch('wazuh.core.cluster.dapi.dapi.get_node_wrapper',
                   return_value=AffectedItemsWazuhResult(affected_items=[{'type': 'master', 'node': 'unknown'}])):
            with patch('wazuh.core.cluster.local_client.LocalClient.execute',
                       new=AsyncMock(side_effect=WazuhClusterError(3022))):
                dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                               'f_kwargs': {'tmp_file': 'dapi_file.txt'}}
                raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=3022)

            open(tmp_file_path, 'a').close()
            with patch('wazuh.core.cluster.local_client.LocalClient.execute',
                       new=AsyncMock(side_effect=WazuhClusterError(1000))):
                dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                               'f_kwargs': {'tmp_file': 'dapi_file.txt'}}
                raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1000)


@pytest.mark.parametrize('sync_guard_code', [3061, 3062])
@patch('wazuh.core.cluster.local_client.LocalClient.send_file', new=AsyncMock(return_value='{"Testing": 1}'))
@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.get_solver_node',
       new=AsyncMock(return_value=WazuhResult({'testing': ['001', '002']})))
def test_DistributedAPI_sync_guard_error_is_not_enriched_as_node_error(sync_guard_code):
    """Check that synchronization guard errors are not treated as unknown node IDs.

    Only 3022 means 'Unknown node ID', so only 3022 may trigger the get_nodes_info enrichment.
    """
    tmp_file_path = os.path.join(common.OSSEC_TMP_PATH, 'dapi_file.txt')
    os.makedirs(common.OSSEC_TMP_PATH, exist_ok=True)
    open(tmp_file_path, 'a').close()
    with patch('wazuh.core.cluster.cluster.get_node', return_value={'type': 'master', 'node': 'unknown'}):
        with patch('wazuh.core.cluster.dapi.dapi.get_node_wrapper',
                   return_value=AffectedItemsWazuhResult(affected_items=[{'type': 'master', 'node': 'unknown'}])):
            with patch('wazuh.core.cluster.local_client.LocalClient.execute',
                       new=AsyncMock(side_effect=WazuhClusterError(sync_guard_code))):
                with patch('wazuh.core.cluster.dapi.dapi.get_nodes_info') as get_nodes_info_mock:
                    dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                                   'f_kwargs': {'tmp_file': 'dapi_file.txt'}}
                    raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=sync_guard_code)
                    get_nodes_info_mock.assert_not_called()


@pytest.mark.parametrize('f_kwargs, expected', [
    ({'agent_list': ['001', '002']}, {}),
    ({'agent_list': '*'}, {}),
    ({'group_id': 'default'}, {}),
    ({'node_id': 'worker1'}, {'worker1': []}),
    ({'node_list': ['worker1', 'worker2']}, {'worker1': [], 'worker2': []}),
    ({'node_list': '*'}, {}),
])
def test_DistributedAPI_get_solver_node(f_kwargs, expected):
    """Test `get_solver_node` returns node routing only for node-targeted requests, broadcasting otherwise.

    Agents have no fixed owning node under the stateless HTTPS architecture, so agent-targeted
    requests must resolve to an empty dict (broadcast to every node by `forward_request`), while
    requests explicitly targeting node(s) must resolve to those exact nodes.
    """
    dapi = DistributedAPI(f=manager.status, logger=logger, request_type='distributed_master', f_kwargs=f_kwargs)
    assert loop.run_until_complete(dapi.get_solver_node()) == expected


@patch('wazuh.core.cluster.local_client.LocalClient.execute',
       new=AsyncMock(return_value='{"items": [{"name": "master"}], "totalItems": 1}'))
def test_DistributedAPI_forward_request_broadcasts_agent_targeted_requests():
    """Test `forward_request` broadcasts agent-targeted requests to every cluster node unmodified."""
    nodes_info_result = AffectedItemsWazuhResult()
    nodes_info_result.affected_items.append({'name': 'master'})
    common.cluster_nodes.set(['master'])

    # get_nodes_info() is RBAC-decorated: with RBAC bypassed in this test module, its own
    # 'node:id:*' wildcard is never resolved to a concrete node list, so explicitly mock it for
    # the node_id/node_list-targeted sub-cases below (the agent-targeted broadcast sub-cases don't
    # use get_nodes_info() at all -- they go through the plain, undecorated get_nodes() instead,
    # covered by the LocalClient.execute mock above).
    with patch('wazuh.core.cluster.dapi.dapi.get_nodes_info', new=AsyncMock(return_value=nodes_info_result)), \
            patch('wazuh.core.cluster.dapi.dapi.node_info', {'type': 'master', 'node': 'unknown'}):
        dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                       'f_kwargs': {'agent_list': ['001', '002']}, 'nodes': ['master']}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs)

        dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                       'f_kwargs': {'agent_list': ['003', '004'], 'node_id': 'worker1'}, 'nodes': ['master']}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs)

        dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                       'f_kwargs': {'agent_list': '*'}, 'nodes': ['master']}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs)

        dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                       'f_kwargs': {'node_id': 'master'}, 'nodes': ['master']}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs)

        expected = AffectedItemsWazuhResult()
        expected.affected_items = [{'id': '001'}]
        with patch('wazuh.agent.get_agents_in_group', return_value=expected):
            dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                           'f_kwargs': {'group_id': 'default'}, 'nodes': ['master']}
            raise_if_exc_routine(dapi_kwargs=dapi_kwargs)

        expected.affected_items = []
        with patch('wazuh.agent.get_agents_in_group', return_value=expected):
            dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                           'f_kwargs': {'group_id': 'noexist'}, 'nodes': ['master']}
            raise_if_exc_routine(dapi_kwargs=dapi_kwargs)

        dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                       'f_kwargs': {'node_list': '*'}, 'broadcasting': True, 'nodes': ['master']}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs)


@patch('wazuh.core.cluster.local_client.LocalClient.execute',
       new=AsyncMock(return_value='{"items": [{"name": "master"}], "totalItems": 1}'))
def test_DistributedAPI_forward_request_node_id_that_does_not_exist_is_not_found():
    """Test a request scoped to a single nonexistent node fails as 1730 instead of answering empty.

    The node is a path parameter, so it must behave like a nonexistent group. A `node_list` request
    keeps reporting the failure per node rather than failing as a whole.
    """
    nodes_info_result = AffectedItemsWazuhResult()
    nodes_info_result.affected_items.append({'name': 'master'})
    nodes_info_result.add_failed_item(id_='nonexistent', error=WazuhResourceNotFound(1730))
    common.cluster_nodes.set(['master'])

    with patch('wazuh.core.cluster.dapi.dapi.get_nodes_info', new=AsyncMock(return_value=nodes_info_result)), \
            patch('wazuh.core.cluster.dapi.dapi.node_info', {'type': 'master', 'node': 'master'}):
        dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                       'f_kwargs': {'node_id': 'nonexistent'}, 'nodes': ['master']}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1730)

        dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                       'f_kwargs': {'node_list': ['nonexistent']}, 'nodes': ['master']}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs)


@patch('wazuh.core.cluster.local_client.LocalClient.execute',
       new=AsyncMock(return_value='{"items": [{"name": "master"}], "totalItems": 1}'))
def test_DistributedAPI_forward_request_node_id_unknown_is_a_node_name():
    """Test a node_id of 'unknown' is read as a node name, not as the internal sentinel.

    The sentinel falls back to the local node, which would answer the master's own data for a name
    the cluster does not have.
    """
    nodes_info_result = AffectedItemsWazuhResult()
    nodes_info_result.affected_items.append({'name': 'master'})
    nodes_info_result.add_failed_item(id_='unknown', error=WazuhResourceNotFound(1730))
    common.cluster_nodes.set(['master'])

    with patch('wazuh.core.cluster.dapi.dapi.get_nodes_info', new=AsyncMock(return_value=nodes_info_result)), \
            patch('wazuh.core.cluster.dapi.dapi.node_info', {'type': 'master', 'node': 'master'}):
        dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                       'f_kwargs': {'node_id': 'unknown'}, 'nodes': ['master']}
        raise_if_exc_routine(dapi_kwargs=dapi_kwargs, expected_error=1730)


def test_DistributedAPI_forward_request_merges_all_broadcast_responses():
    """Test `forward_request` merges responses from every broadcast node, not just the first one.

    Regression test: when `get_solver_node` returns `{}` for an agent-targeted request (broadcast to
    every cluster node, since agents have no fixed owning node), `allowed_nodes.total_affected_items`
    must reflect the actual number of broadcast targets. If it were computed from the (always empty)
    `get_solver_node` result instead, `forward_request` would wrongly treat the broadcast as a
    single-node request and silently drop every node's response except the first.
    """
    node1_result = AffectedItemsWazuhResult()
    node1_result.affected_items = ['001']
    node1_result.total_affected_items = 1

    node2_result = AffectedItemsWazuhResult()
    node2_result.affected_items = ['002']
    node2_result.total_affected_items = 1

    # First LocalClient.execute call is get_nodes()'s own 'get_nodes' command (used to discover the
    # broadcast target list); the next two are the per-node 'dapi_fwd' forwards.
    responses = ['{"items": [{"name": "worker1"}, {"name": "worker2"}], "totalItems": 2}',
                json.dumps(node1_result, cls=WazuhJSONEncoder), json.dumps(node2_result, cls=WazuhJSONEncoder)]

    with patch('wazuh.core.cluster.dapi.dapi.node_info', {'type': 'master', 'node': 'master'}):
        with patch('wazuh.core.cluster.local_client.LocalClient.execute', new=AsyncMock(side_effect=responses)):
            dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                           'f_kwargs': {'agent_list': ['001', '002']}, 'nodes': ['worker1', 'worker2']}
            dapi = DistributedAPI(**dapi_kwargs)
            result = raise_if_exc(loop.run_until_complete(dapi.distribute_function()))
            assert set(result.affected_items) == {'001', '002'}


@patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.check_wazuh_status', side_effect=None)
def test_DistributedAPI_forward_request_local_execution_does_not_corrupt_remote_broadcast_payload(mock_status):
    """Test that the local broadcast execution can't corrupt a concurrently forwarded remote payload.

    Regression test: `execute_local_request` mutates `self.f_kwargs` in place (it deletes a wildcard
    '*' agent list before executing locally). The local and remote forwards in `forward_request` run
    concurrently via `asyncio.gather`; if a remote node's request payload were built by reading that
    same shared `self.f_kwargs` at call time instead of an independent snapshot taken up front, the
    local branch's in-flight mutation could race ahead of the remote branch and corrupt what gets
    sent -- e.g. the remote node would receive a request with no 'agent_list' at all instead of the
    original '*', silently turning a targeted broadcast into an unfiltered one on that node.
    """
    sent_payloads = []

    def capture_execute(_self, command, data=b''):
        if command == b'get_nodes':
            return '{"items": [{"name": "master"}, {"name": "worker1"}], "totalItems": 2}'
        _, payload = data.decode().split(' ', 1)
        sent_payloads.append(json.loads(payload))
        node_result = AffectedItemsWazuhResult()
        node_result.affected_items = ['001']
        node_result.total_affected_items = 1
        return json.dumps(node_result, cls=WazuhJSONEncoder)

    local_result = AffectedItemsWazuhResult()
    local_result.affected_items = ['002']
    local_result.total_affected_items = 1

    with patch('wazuh.core.cluster.dapi.dapi.node_info', {'type': 'master', 'node': 'master'}), \
            patch('asyncio.wait_for', new=AsyncMock(return_value=local_result)), \
            patch('wazuh.core.cluster.local_client.LocalClient.execute', new=AsyncMock(side_effect=capture_execute)):
        dapi_kwargs = {'f': manager.status, 'logger': logger, 'request_type': 'distributed_master',
                       'f_kwargs': {'agent_list': '*'}}
        dapi = DistributedAPI(**dapi_kwargs)
        result = raise_if_exc(loop.run_until_complete(dapi.distribute_function()))

    assert len(sent_payloads) == 1
    assert sent_payloads[0]['f_kwargs'].get('agent_list') == '*'
    assert set(result.affected_items) == {'001', '002'}


@pytest.mark.parametrize('api_request', [
    agent.get_agents_summary_status,
    wazuh.core.manager.status
])
@patch('wazuh.core.manager.get_manager_status', return_value={process: 'running' for process in get_manager_status()})
def test_DistributedAPI_check_wazuh_status(status_mock, api_request):
    """Test `check_wazuh_status` method from class DistributedAPI."""
    dapi = DistributedAPI(f=api_request, logger=logger)
    data = dapi.check_wazuh_status()
    assert data is None


@pytest.mark.parametrize('status_value', [
    'failed',
    'restarting',
    'stopped'
])
@patch('wazuh.core.cluster.dapi.dapi.node_info', {'node': 'random_node'})
def test_DistributedAPI_check_wazuh_status_exception(status_value):
    """Test exceptions from `check_wazuh_status` method from class DistributedAPI."""
    statuses = {process: status_value for process in sorted(get_manager_status())}
    with patch('wazuh.core.manager.get_manager_status',
               return_value=statuses):
        dapi = DistributedAPI(f=agent.get_agents_summary_status, logger=logger)
        try:
            dapi.check_wazuh_status()
        except WazuhInternalError as e:
            assert e.code == 1017
            assert statuses
            assert e._extra_message['node_name'] == 'random_node'
            extra_message = ', '.join([f'{key}->{statuses[key]}' for key in dapi.basic_services if key in statuses])
            assert e._extra_message['not_ready_daemons'] == extra_message


@pytest.mark.parametrize('api_request', [manager.restart, manager.reload, manager.get_status,
                                         cluster.get_status_json, cluster.get_health_nodes])
@patch('wazuh.core.cluster.dapi.dapi.node_info', {'node': 'random_node'})
def test_DistributedAPI_check_wazuh_status_recovery_funcs_allowed(api_request):
    """Status, health and restart requests run while a basic service is down, so a node can be recovered."""
    statuses = {process: 'stopped' for process in get_manager_status()}
    with patch('wazuh.core.manager.get_manager_status', return_value=statuses):
        assert DistributedAPI(f=api_request, logger=logger).check_wazuh_status() is None


@patch('wazuh.core.cluster.dapi.dapi.node_info', {'node': 'random_node'})
def test_DistributedAPI_check_wazuh_status_other_funcs_refused():
    """Every function outside the recovery set is still refused with 1017 while a basic service is down."""
    statuses = {process: 'stopped' for process in get_manager_status()}
    with patch('wazuh.core.manager.get_manager_status', return_value=statuses):
        with pytest.raises(WazuhInternalError, match='.* 1017 .*'):
            DistributedAPI(f=manager.get_basic_info, logger=logger).check_wazuh_status()


def test_DistributedAPI_service_recovery_funcs_exist():
    """Every (module, name) pair in the recovery set names a real function, so a rename cannot silently
    drop login, logout or restart back behind the 1017 guard."""
    import importlib
    from wazuh.core.cluster.dapi.dapi import SERVICE_RECOVERY_FUNCS

    for module_name, func_name in SERVICE_RECOVERY_FUNCS:
        with patch('wazuh.common.wazuh_uid'), patch('wazuh.common.wazuh_gid'):
            module = importlib.import_module(module_name)
        func = getattr(module, func_name)
        assert (func.__module__, func.__name__) == (module_name, func_name)


class TestDistributedAPIRunLocal:
    """Test suite for DistributedAPI.run_local static method."""

    @pytest.fixture
    def mock_function(self):
        """Create a mock function for testing."""
        return MagicMock(return_value="test_result")

    @pytest.fixture
    def sample_kwargs(self):
        """Sample function kwargs."""
        return {"arg1": "value1", "arg2": "value2"}

    @pytest.fixture
    def sample_context_vars(self):
        """Sample context variables."""
        return {
            "rbac_permissions": {"rbac_mode": "black"},
            "broadcasting": False,
            "nodes": ["node1", "node2"],
            "current_user": "test_user",
            "origin_module": "framework",
        }

    @patch("wazuh.core.common.reset_context_cache")
    @patch("wazuh.core.common.cluster_nodes")
    @patch("wazuh.core.common.origin_module")
    @patch("wazuh.core.common.current_user")
    @patch("wazuh.core.common.broadcast")
    @patch("wazuh.core.common.rbac")
    def test_run_local_successful_execution(
        self,
        mock_rbac_ctx,
        mock_broadcast_ctx,
        mock_current_user_ctx,
        mock_origin_module_ctx,
        mock_cluster_nodes_ctx,
        mock_reset_context_cache,
        mock_function,
        sample_kwargs,
        sample_context_vars,
    ):
        """Test successful execution of run_local method."""
        # Arrange
        mock_broadcast_token = "test_token"
        mock_broadcast_ctx.set.return_value = mock_broadcast_token

        result = DistributedAPI.run_local(
            f=mock_function, f_kwargs=sample_kwargs, **sample_context_vars
        )

        # Assert
        # Verify all context variables are set
        mock_rbac_ctx.set.assert_called_once_with(
            sample_context_vars["rbac_permissions"]
        )
        mock_broadcast_ctx.set.assert_called_once_with(
            sample_context_vars["broadcasting"]
        )
        mock_cluster_nodes_ctx.set.assert_called_once_with(
            sample_context_vars["nodes"]
        )
        mock_current_user_ctx.set.assert_called_once_with(
            sample_context_vars["current_user"]
        )
        mock_origin_module_ctx.set.assert_called_once_with(
            sample_context_vars["origin_module"]
        )

        # Verify function is called with correct kwargs
        mock_function.assert_called_once_with(**sample_kwargs)

        # Verify cleanup is called
        mock_reset_context_cache.assert_called_once()
        mock_broadcast_ctx.reset.assert_called_once_with(mock_broadcast_token)

        # Verify return value
        assert result == "test_result"

    @patch("wazuh.core.common.reset_context_cache")
    @patch("wazuh.core.common.cluster_nodes")
    @patch("wazuh.core.common.origin_module")
    @patch("wazuh.core.common.current_user")
    @patch("wazuh.core.common.broadcast")
    @patch("wazuh.core.common.rbac")
    def test_run_local_with_wazuh_exception(
        self,
        mock_rbac_ctx,
        mock_broadcast_ctx,
        mock_current_user_ctx,
        mock_origin_module_ctx,
        mock_cluster_nodes_ctx,
        mock_reset_context_cache,
        mock_function,
        sample_kwargs,
        sample_context_vars,
    ):
        """Test that WazuhException is re-raised properly."""
        mock_broadcast_token = "test_token"
        mock_broadcast_ctx.set.return_value = mock_broadcast_token

        wazuh_exception = WazuhException("Test error")
        mock_function.side_effect = wazuh_exception

        with pytest.raises(WazuhException) as exc_info:
            DistributedAPI.run_local(
                f=mock_function, f_kwargs=sample_kwargs, **sample_context_vars
            )

        # Verify it's the same exception instance
        assert exc_info.value is wazuh_exception

        # Verify all context variables were set before exception
        mock_rbac_ctx.set.assert_called_once_with(
            sample_context_vars["rbac_permissions"]
        )
        mock_broadcast_ctx.set.assert_called_once_with(
            sample_context_vars["broadcasting"]
        )
        mock_cluster_nodes_ctx.set.assert_called_once_with(
            sample_context_vars["nodes"]
        )
        mock_current_user_ctx.set.assert_called_once_with(
            sample_context_vars["current_user"]
        )
        mock_origin_module_ctx.set.assert_called_once_with(
            sample_context_vars["origin_module"]
        )

        # Verify cleanup is still called in finally block
        mock_reset_context_cache.assert_called_once()
        mock_broadcast_ctx.reset.assert_called_once_with(mock_broadcast_token)

    @patch("wazuh.core.common.reset_context_cache")
    @patch("wazuh.core.common.broadcast")
    def test_run_local_with_other_exception(
        self, 
        mock_broadcast_ctx,
        mock_reset_context_cache,
        mock_function, 
        sample_kwargs, 
        sample_context_vars
    ):
        """Test that non-WazuhException exceptions are not caught."""
        mock_broadcast_token = "test_token"
        mock_broadcast_ctx.set.return_value = mock_broadcast_token

        other_exception = ValueError("Some other error")
        mock_function.side_effect = other_exception

        with pytest.raises(ValueError) as exc_info:
            with (
                patch("wazuh.core.common.cluster_nodes"),
                patch("wazuh.core.common.origin_module"),
                patch("wazuh.core.common.current_user"),
                patch("wazuh.core.common.rbac"),
            ):
                DistributedAPI.run_local(
                    f=mock_function, f_kwargs=sample_kwargs, **sample_context_vars
                )

        # Verify it's the same exception instance
        assert exc_info.value is other_exception

        # Verify cleanup is still called in finally block
        mock_reset_context_cache.assert_called_once()
        mock_broadcast_ctx.reset.assert_called_once_with(mock_broadcast_token)

    @patch("wazuh.core.common.reset_context_cache")
    @patch("wazuh.core.common.broadcast")
    def test_run_local_cleanup_called_even_if_reset_context_cache_fails(
        self, 
        mock_broadcast_ctx,
        mock_reset_context_cache,
        mock_function, 
        sample_kwargs, 
        sample_context_vars
    ):
        """Test that broadcast.reset is called even if reset_context_cache fails."""
        mock_broadcast_token = "test_token"
        mock_broadcast_ctx.set.return_value = mock_broadcast_token
        mock_reset_context_cache.side_effect = Exception("Reset failed")

        with pytest.raises(Exception):
            with (
                patch("wazuh.core.common.cluster_nodes"),
                patch("wazuh.core.common.origin_module"),
                patch("wazuh.core.common.current_user"),
                patch("wazuh.core.common.rbac"),
            ):
                DistributedAPI.run_local(
                    f=mock_function, f_kwargs=sample_kwargs, **sample_context_vars
                )

        # Verify both cleanup methods were attempted
        mock_reset_context_cache.assert_called_once()
        mock_broadcast_ctx.reset.assert_called_once_with(mock_broadcast_token)


@patch("asyncio.Queue")
def test_APIRequestQueue_init(queue_mock):
    """Test `APIRequestQueue` constructor."""
    server = DistributedAPI(f=agent.get_agents_summary_status, logger=logger)
    api_request_queue = APIRequestQueue(server=server)
    api_request_queue.add_request(b'testing')
    assert api_request_queue.server == server
    queue_mock.assert_called_once()


@patch("wazuh.core.cluster.common.import_module", return_value="os.path")
@patch("asyncio.get_running_loop")
async def test_APIRequestQueue_process(loop_mock, import_module_mock):
    """Test `APIRequestQueue.process` function."""

    class DistributedAPI_mock:
        def __init__(self):
            pass

        async def distribute_function(self):
            pass

    class NodeMock:
        async def send_request(self, command, data):
            pass

        async def send_string(self, command):
            return command

    class ServerMock:
        def __init__(self):
            self.clients = {'names': ['w1', 'w2']}
            self.configuration = {'node_type': 'master'}
            self.tasks_event = asyncio.Event()
            self.tasks_event.set()

    class RequestQueueMock:
        async def get(self):
            return 'wazuh*request_queue*test ' \
                   '{"f": {"__callable__": {"__name__": "join", "__qualname__": "join", "__module__": "join"}}}'

    with patch.object(logger, "error", side_effect=Exception("break while true")) as logger_mock:
        server = ServerMock()
        apirequest = APIRequestQueue(server=server)
        apirequest.logger = logger
        apirequest.request_queue = RequestQueueMock()
        with pytest.raises(Exception, match=".*break while true.*"):
            await apirequest.process(await apirequest.request_queue.get())
        logger_mock.assert_called_once_with("Error in DAPI request. The destination node is "
                                            "not connected or does not exist: 'wazuh'.")

        node = NodeMock()
        with patch.object(node, "send_request", side_effect=WazuhClusterError(3020, extra_message="test")):
            with patch.object(node, "send_string", return_value=b"noerror"):
                with patch("wazuh.core.cluster.dapi.dapi.DistributedAPI", return_value=DistributedAPI_mock()):
                    server.clients = {"wazuh": node}
                    with pytest.raises(Exception):
                        await apirequest.process(await apirequest.request_queue.get())

            with patch.object(node, "send_string", Exception("break while true")):
                with patch("wazuh.core.cluster.dapi.dapi.DistributedAPI", return_value=DistributedAPI_mock()):
                    with patch("wazuh.core.cluster.dapi.dapi.contextlib.suppress", side_effect=Exception()):
                        apirequest.logger = logging.getLogger("apirequest")
                        with pytest.raises(Exception):
                            await apirequest.process(await apirequest.request_queue.get())


@pytest.mark.parametrize('raised, code', [(WazuhError(3006, extra_message='bogus_option'), 3006),
                                         (ValueError('boom'), 1000)])
@patch("asyncio.get_running_loop")
async def test_APIRequestQueue_process_answers_an_error_as_json(loop_mock, raised, code):
    """A request that fails on this node is answered with an error the requester can load, which keeps its code."""
    sent = []

    class NodeMock:
        async def send_request(self, command, data):
            sent.append((command, data))

    class ServerMock:
        def __init__(self):
            self.clients = {'wazuh': NodeMock()}
            self.configuration = {'node_type': 'master'}

    class FailingDistributedAPI:
        async def distribute_function(self):
            raise raised

    request = 'wazuh*request_queue*test ' + json.dumps({'f': manager.validation}, cls=WazuhJSONEncoder)
    with patch("wazuh.core.cluster.dapi.dapi.DistributedAPI", return_value=FailingDistributedAPI()):
        apirequest = APIRequestQueue(server=ServerMock())
        apirequest.logger = MagicMock()
        await apirequest.process(request)

    (command, data), = sent
    assert command == b'dapi_err'
    client, answer = data.decode().split(' ', 1)
    assert client == 'request_queue*test'
    error = json.loads(answer, object_hook=as_wazuh_object)
    assert isinstance(error, WazuhException)
    assert error.code == code


@patch("wazuh.core.cluster.dapi.dapi.contextlib.suppress", side_effect=Exception())
@patch("asyncio.get_running_loop")
async def test_SendSyncRequestQueue_process(loop_mock, contexlib_mock):
    """Test `SendSyncRequestQueue.process` function."""

    class NodeMock:
        async def send_request(self, command, data):
            pass

        async def send_string(self, command):
            return command

    class ServerMock:
        def __init__(self):
            self.clients = {'names': ['w1', 'w2']}
            self.configuration = {'node_type': 'master'}
            self.tasks_event = asyncio.Event()
            self.tasks_event.set()
            self.cluster_items = {'intervals': {'communication': {'timeout_sendsync_request': 600}}}

    class RequestQueueMock:
        async def get(self):
            return "wazuh*request_queue*test {\"daemon_name\": \"test\"}"

    with patch.object(logger, "error", side_effect=Exception("break while true")) as logger_mock:
        server = ServerMock()
        sendsync = SendSyncRequestQueue(server=server)
        sendsync.logger = logger
        sendsync.request_queue = RequestQueueMock()
        with pytest.raises(Exception, match=".*break while true.*"):
            await sendsync.process(await sendsync.request_queue.get())
        logger_mock.assert_called_once_with("Error in Sendsync. The destination node is "
                                            "not connected or does not exist: 'wazuh'.")

        node = NodeMock()
        with patch.object(node, "send_request", Exception("break while true")):
            with patch("wazuh.core.cluster.dapi.dapi.wazuh_sendsync", side_effect=Exception("break while true")):
                server.clients = {"wazuh": node}
                sendsync.logger = logging.getLogger("sendsync")
                with pytest.raises(Exception):
                    await sendsync.process(await sendsync.request_queue.get())

            with patch("wazuh.core.cluster.dapi.dapi.wazuh_sendsync", side_effect="noerror"):
                with pytest.raises(Exception):
                    await sendsync.process(await sendsync.request_queue.get())


@pytest.mark.parametrize('arguments, timeout', [({'name': 'agent1'}, 600),
                                                ({'name': 'agent1', 'deadline_ms': 1_000_010_000}, 10)])
@patch('wazuh.core.cluster.dapi.dapi.time.time', return_value=1_000_000)
async def test_SendSyncRequestQueue_process_timeout(time_mock, arguments, timeout):
    """The daemon is given the configured time, or until the request's deadline, and its answer goes back."""
    message = {'function': 'add', 'arguments': arguments}
    node = MagicMock(send_string=AsyncMock(return_value=b'task1'), send_request=AsyncMock())
    server = MagicMock(clients={'worker1': node},
                       cluster_items={'intervals': {'communication': {'timeout_sendsync_request': 600}}})
    sendsync = SendSyncRequestQueue(server=server)

    with patch('wazuh.core.cluster.dapi.dapi.wazuh_sendsync', return_value='ok') as wazuh_sendsync_mock:
        await sendsync.process('worker1*abc ' + json.dumps({'daemon_name': 'authd', 'message': message}))

    wazuh_sendsync_mock.assert_awaited_once_with(daemon_name='authd', message=message, timeout=timeout)
    node.send_string.mock.assert_called_once_with(b'ok')
    node.send_request.mock.assert_called_once_with(b'sendsyn_res', b'abc task1')


@pytest.mark.parametrize('arguments, expected', [
    ({'deadline_ms': 1_000_010_000}, 10),   # 10 seconds left
    ({'deadline_ms': 1_000_900_000}, 600),  # further than the default: the default
    ({'deadline_ms': 999_990_000}, 1),      # expired: authd still gets to refuse it
    ({'deadline_ms': 0}, 600),
    ({'deadline_ms': -5}, 600),
    ({'deadline_ms': 'soon'}, 600),
    ({'deadline_ms': True}, 600),
    ({'deadline_ms': 10 ** 400}, 600),
    ({'deadline_ms': float('nan')}, 600),
    ({'deadline_ms': float('inf')}, 600),
    ({'name': 'agent1'}, 600),
    (None, 600),
])
@patch('wazuh.core.cluster.dapi.dapi.time.time', return_value=1_000_000)
def test_SendSyncRequestQueue_request_timeout(time_mock, arguments, expected):
    """Check that a request waits until its deadline, and for the default time when it has none."""
    request = {'daemon_name': 'authd', 'message': {'function': 'add', 'arguments': arguments}}
    assert SendSyncRequestQueue.request_timeout(request, 600) == expected
    assert SendSyncRequestQueue.request_timeout({'daemon_name': 'authd', 'message': '{"function": "add"}'}, 600) == 600


@pytest.mark.parametrize('raw_request, expected', [
    ('worker1*abc {"f": 1}', (['worker1', 'abc'], '{"f": 1}')),
    ('wazuh-apid {"f": 1}', (['wazuh-apid'], '{"f": 1}')),
    ('worker1*abc ', (['worker1', 'abc'], '')),
    ('worker1*abc', None),
    ('', None),
    (' {"f": 1}', None),
])
def test_WazuhRequestQueue_split_request(raw_request, expected):
    """Check that `split_request` rejects a request with no sender or no payload instead of raising."""
    assert WazuhRequestQueue.split_request(raw_request) == expected


class _ScriptedQueue:
    """Request queue returning the given items in order, then cancelling the consumer."""

    def __init__(self, items):
        self.items = list(items)

    async def get(self):
        if not self.items:
            raise asyncio.CancelledError
        return self.items.pop(0)


class _QueueServerMock:
    def __init__(self):
        self.client = None
        self.clients = {}
        self.configuration = {'node_type': 'master'}
        self.tasks_event = asyncio.Event()
        self.tasks_event.set()


@pytest.mark.parametrize('queue_class, label', [
    (APIRequestQueue, 'DAPI'),
    (SendSyncRequestQueue, 'SendSync'),
])
async def test_request_queue_process_discards_payload_without_space(queue_class, label):
    """A request with no payload is logged and dropped, never raised."""
    request_queue = queue_class(server=_QueueServerMock())
    with patch.object(request_queue.logger, 'error') as error_mock:
        await request_queue.process('worker1*no-space-at-all')
    error_mock.assert_called_once_with(
        f"Discarding malformed {label} request from 'worker1': no request payload.")


@pytest.mark.parametrize('queue_class', [APIRequestQueue, SendSyncRequestQueue])
async def test_request_queue_run_survives_malformed_request(queue_class):
    """A malformed request must not end the queue: the next request is still processed."""
    request_queue = queue_class(server=_QueueServerMock())
    request_queue.request_queue = _ScriptedQueue(['worker1*no-space', 'worker1*abc {}'])
    with patch.object(request_queue.logger, 'error') as error_mock:
        with pytest.raises(asyncio.CancelledError):
            await request_queue.run()
    assert error_mock.call_count == 2
    assert 'not connected or does not exist' in error_mock.call_args_list[1].args[0]


@pytest.mark.parametrize('queue_class', [APIRequestQueue, SendSyncRequestQueue])
async def test_request_queue_run_survives_unexpected_error(queue_class):
    """An exception escaping `process` is logged and the loop carries on with the next request."""
    request_queue = queue_class(server=_QueueServerMock())
    request_queue.request_queue = _ScriptedQueue(['first', 'second'])
    with patch.object(request_queue, 'process', side_effect=[ValueError('boom'), None]) as process_mock, \
            patch.object(request_queue.logger, 'error') as error_mock:
        with pytest.raises(asyncio.CancelledError):
            await request_queue.run()
    assert process_mock.call_args_list == [call('first'), call('second')]
    error_mock.assert_called_once()
    assert 'boom' in error_mock.call_args.args[0]


@pytest.mark.asyncio
@pytest.mark.parametrize('tmp_file, expected_error', [
    ('../../etc/ossec.conf', WazuhClusterError),
    ('../../../etc/passwd', WazuhClusterError),
    ('/etc/passwd', WazuhClusterError),
    ('../api/configuration/security/private_key.pem', WazuhClusterError),
    ('/var/ossec/api/configuration/security/private_key.pem', WazuhClusterError),
    ('valid_file.txt', None),
    ('subdir/valid_file.txt', None),
])
async def test_send_tmp_file_path_validation(tmp_file, expected_error):
    """Test send_tmp_file with various path formats."""
    with patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.__init__', return_value=None):
        dapi = DistributedAPI()
        dapi.f_kwargs = {'tmp_file': tmp_file}
        dapi.logger = TestingLogger('test')

        mock_client = MagicMock()

        with patch.object(dapi, 'get_client', return_value=mock_client):
            if expected_error:
                with pytest.raises(expected_error):
                    await dapi.send_tmp_file()
            else:
                with patch('os.path.realpath') as mock_realpath:
                    with patch('os.remove'):
                        def mock_realpath_func(p):
                            if common.OSSEC_TMP_PATH in p:
                                return os.path.join(common.OSSEC_TMP_PATH, tmp_file)
                            return p

                        mock_realpath.side_effect = mock_realpath_func
                        mock_client.send_file = AsyncMock(return_value=json.dumps(123))

                        await dapi.send_tmp_file()

                        assert mock_client.send_file.mock.called


@pytest.mark.asyncio
async def test_send_tmp_file_empty_parameter():
    """Test send_tmp_file with missing tmp_file parameter."""
    with patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.__init__', return_value=None):
        dapi = DistributedAPI()
        dapi.f_kwargs = {}
        dapi.logger = TestingLogger('test')

        with pytest.raises(WazuhClusterError) as exc_info:
            await dapi.send_tmp_file()

        assert 'tmp_file parameter is required' in str(exc_info.value)


@pytest.mark.asyncio
async def test_send_tmp_file_absolute_path():
    """Test send_tmp_file with absolute path."""
    with patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.__init__', return_value=None):
        dapi = DistributedAPI()
        dapi.f_kwargs = {'tmp_file': '/var/ossec/api/configuration/security/private_key.pem'}
        dapi.logger = TestingLogger('test')

        with pytest.raises(WazuhClusterError) as exc_info:
            await dapi.send_tmp_file()

        assert 'Invalid tmp_file path' in str(exc_info.value)


@pytest.mark.asyncio
async def test_send_tmp_file_parent_directory():
    """Test send_tmp_file with parent directory reference."""
    with patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.__init__', return_value=None):
        dapi = DistributedAPI()
        dapi.f_kwargs = {'tmp_file': '../etc/ossec.conf'}
        dapi.logger = TestingLogger('test')

        with pytest.raises(WazuhClusterError) as exc_info:
            await dapi.send_tmp_file()

        assert 'Invalid tmp_file path' in str(exc_info.value)


@pytest.mark.asyncio
async def test_send_tmp_file_symlink_resolution():
    """Test send_tmp_file with symlink resolution."""
    with patch('wazuh.core.cluster.dapi.dapi.DistributedAPI.__init__', return_value=None):
        dapi = DistributedAPI()
        dapi.f_kwargs = {'tmp_file': 'symlink_to_file'}
        dapi.logger = TestingLogger('test')

        with patch('os.path.realpath') as mock_realpath:
            mock_realpath.side_effect = lambda p: '/var/ossec/api/configuration/security/private_key.pem' if 'symlink' in p else p

            with pytest.raises(WazuhClusterError) as exc_info:
                await dapi.send_tmp_file()

            assert 'Invalid tmp_file path' in str(exc_info.value)
