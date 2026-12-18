# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import logging
import sys
import asyncio
from contextvars import ContextVar
from unittest.mock import AsyncMock, MagicMock
from unittest.mock import patch

import pytest
from uvloop import Loop

with patch('wazuh.common.wazuh_uid'):
    with patch('wazuh.common.wazuh_gid'):
        sys.modules['wazuh.rbac.orm'] = MagicMock()
        import wazuh.rbac.decorators

        del sys.modules['wazuh.rbac.orm']
        from wazuh.tests.util import RBAC_bypasser

        wazuh.rbac.decorators.expose_resources = RBAC_bypasser
        from wazuh.core.cluster.local_server import *
        from wazuh.core.cluster.dapi import dapi
        from wazuh.core.exception import WazuhClusterError, WazuhError, WazuhInternalError, \
            WazuhResourceNotFound

async def wait_function_called(func_mock):
    while not func_mock.call_count:
        await asyncio.sleep(0.01)

@pytest.mark.asyncio
async def test_LocalServerHandler_connection_made(event_loop):
    """Check that the process for accepting a connection is correctly defined."""

    class ServerMock:
        def __init__(self):
            self.clients = {}

    transport = "testing"
    logger = logging.getLogger("connection_made")
    with patch.object(logger, "debug") as logger_debug_mock:
        with patch("wazuh.core.cluster.local_server.context_tag", ContextVar("tag", default="")) as mock_contextvar:
            lsh = LocalServerHandler(server=ServerMock(), loop=event_loop, fernet_key=None, cluster_items={}, logger=logger)
            lsh.connection_made(transport=transport)
            assert isinstance(lsh.name, str)
            assert lsh.transport == transport
            assert lsh.server.clients == {lsh.name: lsh}
            assert lsh.tag == f"Local {lsh.name}"
            assert mock_contextvar.get() == lsh.tag

            logger_debug_mock.assert_called_once_with("Connection received in local server.")


@pytest.mark.asyncio
async def test_LocalServerHandler_connection_made_draws_a_free_id(event_loop):
    """Check a new local client never takes the id of a connected one."""

    class ServerMock:
        def __init__(self):
            self.clients = {"7": "connected client"}

    random_mock = MagicMock()
    random_mock.randint.side_effect = [7, 7, 9]
    with patch("wazuh.core.cluster.local_server.random.SystemRandom", return_value=random_mock), \
            patch("wazuh.core.cluster.local_server.context_tag", ContextVar("tag", default="")):
        lsh = LocalServerHandler(server=ServerMock(), loop=event_loop, fernet_key=None, cluster_items={},
                                 logger=logging.getLogger("connection_made"))
        lsh.connection_made(transport="testing")

    assert lsh.name == "9"
    assert lsh.server.clients == {"7": "connected client", "9": lsh}


@pytest.mark.asyncio
async def test_LocalServerHandler_refuses_hello(event_loop):
    """Check a local client, named when it connects, cannot take another name."""

    class ServerMock:
        def __init__(self):
            self.clients = {}
            self.configuration = {"node_name": "master"}

    with patch("wazuh.core.cluster.local_server.context_tag", ContextVar("tag", default="")):
        lsh = LocalServerHandler(server=ServerMock(), loop=event_loop, fernet_key=None, cluster_items={},
                                 logger=logging.getLogger("connection_made"))
        transport = MagicMock()
        transport.is_closing.return_value = False
        lsh.connection_made(transport=transport)
        name = lsh.name

        with pytest.raises(WazuhClusterError, match=".* 3063 .*"):
            lsh.hello(b"worker1")
        transport.close.assert_not_called()

        # The close runs after the request that was refused has been answered.
        await asyncio.sleep(0)
        transport.close.assert_called_once_with()

    assert lsh.name == name
    assert lsh.server.clients == {name: lsh}


@pytest.mark.asyncio
@patch("wazuh.core.cluster.local_server.server.AbstractServerHandler.process_request")
async def test_LocalServerHandler_process_request(process_request_mock, event_loop):
    """Check the functions that are executed according to the command received."""
    lsh = LocalServerHandler(server=None, loop=event_loop, fernet_key=None, cluster_items={})
    with patch.object(lsh, "get_config") as get_config_mock:
        lsh.process_request(command=b"get_config", data=b"test")
        get_config_mock.assert_called_once()

    with patch.object(lsh, "get_nodes") as get_nodes_mock:
        lsh.process_request(command=b"get_nodes", data=b"test")
        get_nodes_mock.assert_called_once()

    with patch.object(lsh, "get_health") as get_health_mock:
        lsh.process_request(command=b"get_health", data=b"test")
        get_health_mock.assert_called_once()

    with patch.object(lsh, "send_file_request") as send_file_mock:
        lsh.process_request(command=b"send_file", data=b"test send_file")
        send_file_mock.assert_called_with("test", "send_file")

    lsh.process_request(command=b"process_request", data=b"test process_request")
    process_request_mock.assert_called_with(b"process_request", b"test process_request")


@pytest.mark.asyncio
async def test_LocalServerHandler_get_config(event_loop):
    """Set the behavior of the get_config function."""

    class ServerMock:
        def __init__(self):
            self.configuration = {"test": "get_config"}

    lsh = LocalServerHandler(server=ServerMock(), loop=event_loop, fernet_key=None, cluster_items={})
    assert lsh.get_config() == (b"ok", b'{"test": "get_config"}')


@pytest.mark.asyncio
async def test_LocalServerHandler_get_node(event_loop):
    """Set the behavior of the get_node function."""

    class NodeMock:
        def get_node(self):
            pass

    class ServerMock:
        def __init__(self):
            self.node = NodeMock()

    server_mock = ServerMock()
    lsh = LocalServerHandler(server=server_mock, loop=event_loop, fernet_key=None, cluster_items={})
    with patch.object(server_mock.node, "get_node", return_value="test_get_node"):
        assert lsh.get_node() == "test_get_node"


@pytest.mark.asyncio
async def test_LocalServerHandler_get_nodes(event_loop):
    """Set the behavior of the get_nodes function."""
    lsh = LocalServerHandler(server=None, loop=event_loop, fernet_key=None, cluster_items={})
    with pytest.raises(NotImplementedError):
        lsh.get_nodes(filter_nodes=b"a")


@pytest.mark.asyncio
async def test_LocalServerHandler_get_health(event_loop):
    """Set the behavior of the get_health function."""
    lsh = LocalServerHandler(server=None, loop=event_loop, fernet_key=None, cluster_items={})
    with pytest.raises(NotImplementedError):
        lsh.get_health(filter_nodes=b"a")


@pytest.mark.asyncio
async def test_LocalServerHandler_send_file_request(event_loop):
    """Set the behavior of the send_file_request function."""
    lsh = LocalServerHandler(server=None, loop=event_loop, fernet_key=None, cluster_items={})
    with pytest.raises(NotImplementedError):
        lsh.send_file_request(path="a", node_name="b")


@pytest.mark.asyncio
@patch("wazuh.core.cluster.local_server.LocalServerHandler.send_request", return_value='changed')
async def test_LocalServerHandler_get_send_file_response(send_request_mock:AsyncMock, event_loop: Loop):
    """Check that send_file response is sent to the API."""

    def callback_mock(future: asyncio.Future):
        assert future.result() == 'anydata'

    async def wait_callback_called(callback_mock):
        while not callback_mock.call_count:
            await asyncio.sleep(0.01)

    future = asyncio.Future(loop=event_loop)
    future.set_result('test_get_send_file_response')
    lsh = LocalServerHandler(server=None, loop=event_loop, fernet_key=None, cluster_items={})
    with patch.object(lsh, 'send_res_callback', side_effect=callback_mock) as send_res_callback_mock:
        lsh.get_send_file_response(future=future)
        await wait_callback_called(send_res_callback_mock)
        send_request_mock.assert_awaited_once_with(command=b"send_f_res", data="test_get_send_file_response")
        send_res_callback_mock.assert_called_once()


@pytest.mark.asyncio
async def test_LocalServerHandler_send_res_callback(event_loop):
    """Check that any future exceptions created are sent to the logger."""

    def cancelled_mock():
        return False

    exc = Exception('Testing')
    future = asyncio.Future()
    with patch.object(future, "cancelled", cancelled_mock):
        with patch.object(future, "exception", return_value=exc):
            logger = logging.getLogger("connection_made")
            with patch.object(logger, "error") as logger_error_mock:
                lsh = LocalServerHandler(server=None, loop=event_loop, fernet_key=None, cluster_items={},
                                         logger=logger)
                lsh.send_res_callback(future=future)

                logger_error_mock.assert_called_once_with(exc, exc_info=False)


@pytest.mark.asyncio
async def test_LocalServer_init(event_loop):
    """Check and set the behaviour of the LocalServer's constructor."""

    class NodeMock:
        def __init__(self):
            self.local_server = None

    node = NodeMock()

    with patch("asyncio.get_running_loop", return_value=event_loop):
        ls = LocalServer(node=node, performance_test=0, concurrency_test=0,
                        configuration={}, cluster_items={})
        assert ls.node == node
        assert ls.node.local_server == ls
        assert ls.handler_class == LocalServerHandler


@pytest.mark.asyncio
@patch("asyncio.gather", side_effect=AsyncMock())
@patch("os.path.join", return_value="test_path")
async def test_LocalServer_start(join_mock, gather_mock, event_loop):
    """Check that the server (LocalServer) and the necessary asynchronous tasks are correctly started."""

    class SocketMock:
        def getsockname(self):
            return "socket_test"

    class LocalServerMock:
        def __init__(self):
            self.sockets = [SocketMock(), "1"]
            self.serve_forever = SocketMock

        async def __aenter__(self):
            pass

        async def __aexit__(self, exc_type, exc_val, exc_tb):
            pass

    class NodeMock:
        def __init__(self):
            self.local_server = None

    async def create_unix_server_mock(protocol_factory, path):
        return LocalServerMock()

    def handler_class_mock(server=None, loop=None, fernet_key='', logger=None, cluster_items={}):
        pass

    logger = logging.getLogger("connection_made")
    with patch.object(logger, "error") as logger_error_mock:
        ls = LocalServer(node=NodeMock(), performance_test=0, concurrency_test=0,
                         configuration={}, cluster_items={}, logger=logger)

    with patch.object(ls, "handler_class", handler_class_mock):
        with patch.object(event_loop, "create_unix_server", create_unix_server_mock):
            with pytest.raises(KeyboardInterrupt):
                await ls.start()
                logger_error_mock.assert_called_once_with(
                    "Could not create server: [Errno 2] No such file or directory: 'test_path'")

            with patch.object(logger, "info") as logger_info_mock:
                with patch("os.chmod"):
                    ls.tasks = []
                    await ls.start()
                    logger_info_mock.assert_called_once_with("Serving on socket_test")
                    assert ls.tasks == [SocketMock]


@pytest.mark.asyncio
@patch("wazuh.core.cluster.local_server.server.AbstractServerHandler.process_request")
async def test_LocalServerHandlerMaster_process_request(process_request_mock, event_loop):
    """Check that all available responses are defined on the local master server."""

    class ClientMock:
        async def send_request(self, request):
            pass

    class DAPIMock:
        def add_request(self, request):
            pass

    class NodeMock:
        def __init__(self):
            self.clients = {"dapi": ClientMock}

    class ServerMock:
        def __init__(self):
            self.dapi = DAPIMock()
            self.node = NodeMock()

    server_mock = ServerMock()
    lshm = LocalServerHandlerMaster(server=server_mock, loop=event_loop, fernet_key=None, cluster_items={})

    with patch("wazuh.core.cluster.local_server.context_tag", ContextVar("tag", default="")) as mock_contextvar:
        lshm.name = "test1"
        lshm.process_request(command=b"hello", data=b"bye")
        assert mock_contextvar.get() == f"Local {lshm.name}"
        process_request_mock.assert_called_with(b"hello", b"bye")

    with patch.object(server_mock.dapi, "add_request") as add_request_mock:
        assert lshm.process_request(command=b"dapi", data=b"bye") == (b"ok", b"Added request to API requests queue")
        add_request_mock.assert_called_once_with(b"test1 bye")

    with patch.object(server_mock.node.clients["dapi"], "send_request") as send_request_mock:
        assert lshm.process_request(command=b"dapi_fwd", data=b"dapi fwd") == (
            b"ok", b"Request forwarded to worker node")
        send_request_mock.assert_called_once_with(b"dapi", b"test1 fwd")

    with pytest.raises(WazuhClusterError, match=".* 3022 .*"):
        lshm.process_request(command=b"dapi_fwd", data=b"no fwd")


@pytest.mark.asyncio
async def test_LocalServerHandlerMaster_get_nodes(event_loop):
    """Set the behavior of the get_nodes function of the LocalServerHandlerMaster class."""

    class NodeMock:
        def get_connected_nodes(self, test):
            return {"get_node": test}

    class ServerMock:
        def __init__(self):
            self.node = NodeMock()

    lshm = LocalServerHandlerMaster(server=ServerMock(), loop=event_loop, fernet_key=None, cluster_items={})
    assert lshm.get_nodes(arguments=b"{\"test\": \"a\"}") == (b'ok', b'{"get_node": "a"}')


@pytest.mark.asyncio
@pytest.mark.parametrize('error, level', [
    (WazuhResourceNotFound(1730), 'debug'),
    (WazuhError(1728), 'debug'),
    (WazuhInternalError(1000), 'error'),
    (WazuhClusterError(3022), 'error'),
])
async def test_LocalServerHandler_log_request_error(event_loop, error, level):
    """A local caller's own mistake (a WazuhError, such as an unknown node) is not logged as an error of the node."""
    logger = logging.getLogger('test_log_request_error')
    lshm = LocalServerHandlerMaster(server=None, loop=event_loop, fernet_key=None, cluster_items={}, logger=logger)
    with patch.object(logger, 'debug') as debug_mock, patch.object(logger, 'error') as error_mock:
        lshm.log_request_error(b'get_nodes', error)

    if level == 'debug':
        debug_mock.assert_called_once_with(f"Request '{b'get_nodes'}' refused: {error}")
        error_mock.assert_not_called()
    else:
        error_mock.assert_called_once_with(f"Internal error processing request '{b'get_nodes'}': {error}")


@pytest.mark.asyncio
async def test_LocalServerHandlerMaster_get_health(event_loop):
    """Set the behavior of the get_health function of the LocalServerHandlerMaster class."""

    class NodeMock:
        def get_health(self, test):
            return {"get_health": test}

    class ServerMock:
        def __init__(self):
            self.node = NodeMock()

    lshm = LocalServerHandlerMaster(server=ServerMock(), loop=event_loop, fernet_key=None, cluster_items={})
    assert lshm.get_health(filter_nodes=b"{\"get_health\": \"a\"}") == (b'ok', b'{"get_health": {"get_health": "a"}}')


@pytest.mark.asyncio
async def test_LocalServerHandlerMaster_send_file_request(event_loop):
    """Check that the task for sending files is created."""

    class ClientMock:
        async def send_file(self, path):
            return "send_testing"

    class NodeMock:
        def __init__(self):
            self.clients = {"dapi": ClientMock}

    class ServerMock:
        def __init__(self):
            self.node = NodeMock()

    async def wait_callback_called(callback_mock):
        while not callback_mock.call_count:
            await asyncio.sleep(0.01)

    def callback_mock(future: asyncio.Future):
        assert future.result() == 'send_file_return_value'

    server_mock = ServerMock()
    lshm = LocalServerHandlerMaster(server=server_mock, loop=event_loop, fernet_key=None, cluster_items={})
    with pytest.raises(WazuhClusterError, match=".* 3022 .*"):
        lshm.send_file_request(path="/tmp", node_name="no exists")

    with patch.object(server_mock.node.clients["dapi"], "send_file", return_value = 'send_file_return_value') as send_file_mock:
        with patch.object(lshm, 'get_send_file_response', side_effect=callback_mock) as get_send_file_response_callback_mock:
            assert lshm.send_file_request(path="/tmp", node_name="dapi") == \
                    (b'ok', b'Forwarding file to master node')
            await wait_callback_called(get_send_file_response_callback_mock)
            await wait_callback_called(send_file_mock)
            send_file_mock.assert_awaited_with("/tmp")


@pytest.mark.asyncio
async def test_LocalServerMaster_init(event_loop):
    """Check and set the behaviour of the LocalServerMaster's constructor."""

    class NodeMock:
        def __init__(self):
            self.local_server = None

    node = NodeMock()
    with patch("asyncio.get_running_loop", return_value=event_loop):
        lsm = LocalServerMaster(node=node, performance_test=0, concurrency_test=0,
                                configuration={}, cluster_items={})
        assert lsm.handler_class == LocalServerHandlerMaster
        assert isinstance(lsm.dapi, dapi.APIRequestQueue)
        assert isinstance(lsm.sendsync, dapi.SendSyncRequestQueue)


@pytest.mark.asyncio
@patch("wazuh.core.cluster.local_server.LocalServerHandler.process_request")
async def test_LocalServerHandlerWorker_process_request(process_request_mock, event_loop):
    """Check that all available responses are defined on the local worker server."""

    class LoggerMock:
        def debug2(self, msg):
            pass

    class ClientMock:
        async def send_request(self, request):
            pass

    class NodeMock:
        def __init__(self):
            self.client = None

    class ServerMock:
        def __init__(self):
            self.node = NodeMock()

    logger = LoggerMock()
    server_mock = ServerMock()
    lshw = LocalServerHandlerWorker(server=server_mock, loop=event_loop, fernet_key=None, cluster_items={}, logger=logger)

    with patch("wazuh.core.cluster.local_server.context_tag", ContextVar("tag", default="")) as mock_contextvar:
        lshw.name = "test1"
        lshw.process_request(command=b"hello", data=b"bye")
        assert mock_contextvar.get() == f"Local {lshw.name}"
        process_request_mock.assert_called_with(b"hello", b"bye")

    with pytest.raises(WazuhClusterError, match=".* 3023 .*"):
        lshw.process_request(command=b"dapi", data=b"bye")

    with pytest.raises(WazuhClusterError, match=".* 3023 .*"):
        lshw.process_request(command=b"sendsync", data=b"bye")

    with pytest.raises(WazuhClusterError, match=".* 3023 .*"):
        lshw.process_request(command=b"sendasync", data=b"bye")

    server_mock.node.client = ClientMock()
    with patch.object(server_mock.node.client, "send_request", return_value='') as send_request_mock:
        results = lshw.process_request(command=b"dapi", data=b"bye")
        assert results == (b"ok", b"Added request to API requests queue")
        await asyncio.sleep(0.1)
        send_request_mock.assert_awaited_once_with(b"dapi", b"test1 bye")
        send_request_mock.reset_mock()

        results = lshw.process_request(command=b"sendsync", data=b"bye")
        assert results == (None, None)
        await asyncio.sleep(0.1)
        send_request_mock.assert_awaited_once_with(b"sendsync", b"test1 bye")
        send_request_mock.reset_mock()

        results = lshw.process_request(command=b"sendasync", data=b"bye")
        assert results == (b"ok", b"Added request to sendsync requests queue")
        await asyncio.sleep(0.1)
        send_request_mock.assert_awaited_once_with(b"sendsync", b"test1 bye")


def _done_future(event_loop, result=None, exception=None, cancel=False):
    """Auxiliary function: a finished future with the given outcome."""
    future = asyncio.Future(loop=event_loop)
    if cancel:
        future.cancel()
    elif exception is not None:
        future.set_exception(exception)
    else:
        future.set_result(result)
    return future


@pytest.mark.asyncio
async def test_LocalServerHandler_relay_error(event_loop):
    """Check that the error of a relayed request is extracted whether the peer answered with it or it was raised."""
    not_found = WazuhResourceNotFound(1730)
    assert LocalServerHandler.relay_error(_done_future(event_loop, result=b'{"items": []}')) is None
    assert LocalServerHandler.relay_error(_done_future(event_loop, result=not_found)) is not_found
    assert LocalServerHandler.relay_error(_done_future(event_loop, exception=not_found)) is not_found

    error = LocalServerHandler.relay_error(_done_future(event_loop, exception=ValueError('boom')))
    assert isinstance(error, WazuhInternalError) and error.code == 1000

    error = LocalServerHandler.relay_error(_done_future(event_loop, cancel=True))
    assert isinstance(error, WazuhClusterError) and error.code == 3020


@pytest.mark.asyncio
@patch("wazuh.core.cluster.local_server.LocalServerHandler.send_request", return_value=b'ok')
async def test_LocalServerHandler_send_error_to_local_client(send_request_mock, event_loop):
    """Check that a relay error is sent to the local client as an `err` reply it can decode and raise."""
    logger = logging.getLogger('test_send_error_to_local_client')
    lsh = LocalServerHandler(server=None, loop=event_loop, fernet_key=None, cluster_items={}, logger=logger)
    with patch.object(lsh, 'send_res_callback') as send_res_callback_mock, \
            patch.object(logger, 'debug') as debug_mock:
        lsh.send_error_to_local_client(b'get_nodes', WazuhResourceNotFound(1730))
        await wait_function_called(send_res_callback_mock)

    debug_mock.assert_called_once()
    send_request_mock.assert_awaited_once()
    assert send_request_mock.await_args.kwargs['command'] == b'err'
    received = json.loads(send_request_mock.await_args.kwargs['data'], object_hook=c_common.as_wazuh_object)
    assert isinstance(received, WazuhResourceNotFound) and received.code == 1730


@pytest.mark.asyncio
@pytest.mark.parametrize('in_command, res_command', [(b'get_nodes', b'control_res'), (b'get_health', b'control_res'),
                                                     (b'dapi', b'dapi_res')])
async def test_LocalServerHandlerWorker_get_api_response_ok(in_command, res_command, event_loop):
    """Check that the master's answer is forwarded to the local client."""
    lshw = LocalServerHandlerWorker(server=None, loop=event_loop, fernet_key=None, cluster_items={})
    with patch.object(lshw, 'send_request', AsyncMock(return_value=b'ok')) as send_request_mock, \
            patch.object(lshw, 'send_res_callback') as send_res_callback_mock, \
            patch.object(lshw, 'send_error_to_local_client') as send_error_mock:
        lshw.get_api_response(in_command, _done_future(event_loop, result=b'{"items": []}'))
        await wait_function_called(send_res_callback_mock)

    send_request_mock.assert_awaited_once_with(command=res_command, data=b'{"items": []}')
    send_error_mock.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize('outcome', [
    {'result': WazuhResourceNotFound(1730)},
    {'exception': WazuhClusterError(3020)},
    {'exception': WazuhClusterError(3023)},
])
async def test_LocalServerHandlerWorker_get_api_response_error(outcome, event_loop):
    """Check that an error answered by the master, or raised by the relay, reaches the local client at once."""
    lshw = LocalServerHandlerWorker(server=None, loop=event_loop, fernet_key=None, cluster_items={})
    error = outcome.get('result') or outcome.get('exception')
    with patch.object(lshw, 'send_request', AsyncMock()) as send_request_mock, \
            patch.object(lshw, 'send_error_to_local_client') as send_error_mock:
        lshw.get_api_response(b'get_nodes', _done_future(event_loop, **outcome))

    send_error_mock.assert_called_once_with(b'get_nodes', error)
    send_request_mock.assert_not_called()


@pytest.mark.asyncio
async def test_LocalServerHandlerWorker_send_request_to_master(event_loop):
    """Check that a request is relayed to the master and its answer handed to get_api_response."""

    class NodeMock:
        def __init__(self):
            self.client = None

    class ServerMock:
        def __init__(self):
            self.node = NodeMock()

    server_mock = ServerMock()
    lshw = LocalServerHandlerWorker(server=server_mock, loop=event_loop, fernet_key=None, cluster_items={})
    with pytest.raises(WazuhClusterError, match=".* 3023 .*"):
        lshw.send_request_to_master(b'get_nodes', b'{}')

    not_found = WazuhResourceNotFound(1730)
    server_mock.node.client = MagicMock()
    server_mock.node.client.send_request = AsyncMock(return_value=not_found)
    with patch.object(lshw, 'get_api_response') as get_api_response_mock:
        assert lshw.send_request_to_master(b'get_nodes', b'{}') == (b'ok', b'Sent request to master node')
        await wait_function_called(get_api_response_mock)

    server_mock.node.client.send_request.assert_awaited_once_with(b'get_nodes', b'{}')
    in_command, future = get_api_response_mock.call_args.args
    assert in_command == b'get_nodes' and future.result() is not_found


@pytest.mark.asyncio
@pytest.mark.parametrize('outcome, expected', [
    ({'result': b'Added request to API requests queue'}, None),
    ({'result': WazuhClusterError(3022)}, WazuhClusterError),
    ({'exception': WazuhClusterError(3020)}, WazuhClusterError),
])
async def test_LocalServerHandler_get_dapi_relay_response(outcome, expected, event_loop):
    """Check that a DAPI request that could not be relayed is answered to the local client."""
    lsh = LocalServerHandler(server=None, loop=event_loop, fernet_key=None, cluster_items={})
    with patch.object(lsh, 'send_error_to_local_client') as send_error_mock:
        lsh.get_dapi_relay_response(b'dapi', _done_future(event_loop, **outcome))

    if expected is None:
        send_error_mock.assert_not_called()
    else:
        send_error_mock.assert_called_once()
        assert send_error_mock.call_args.args[0] == b'dapi'
        assert isinstance(send_error_mock.call_args.args[1], expected)


@pytest.mark.asyncio
async def test_LocalServerHandlerWorker_dapi_relay_error(event_loop):
    """Check that the worker answers the local client when the master refuses a relayed DAPI request."""

    class NodeMock:
        def __init__(self):
            self.client = MagicMock()

    class ServerMock:
        def __init__(self):
            self.node = NodeMock()

    class LoggerMock:
        def debug2(self, msg):
            pass

    server_mock = ServerMock()
    refused = WazuhClusterError(3020)
    server_mock.node.client.send_request = AsyncMock(side_effect=refused)
    lshw = LocalServerHandlerWorker(server=server_mock, loop=event_loop, fernet_key=None, cluster_items={},
                                    logger=LoggerMock())
    lshw.name = "test1"
    with patch.object(lshw, 'send_error_to_local_client') as send_error_mock:
        assert lshw.process_request(command=b"dapi", data=b"bye") == (b"ok", b"Added request to API requests queue")
        await wait_function_called(send_error_mock)

    send_error_mock.assert_called_once_with(b'dapi', refused)
