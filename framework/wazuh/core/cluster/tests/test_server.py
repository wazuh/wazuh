# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

from asyncio import Transport
from asyncio import AbstractServer as AsyncioAbstractServer
from contextvars import ContextVar
from logging import Logger
from unittest.mock import call, patch, ANY, Mock, AsyncMock, MagicMock

import pytest
from freezegun import freeze_time
from uvloop import EventLoopPolicy


with patch('wazuh.common.wazuh_uid'):
    with patch('wazuh.common.wazuh_gid'):
        from wazuh.core.cluster.server import *
        from wazuh.core.cluster import common as c_common
        from wazuh.core.exception import WazuhClusterError, WazuhError, WazuhResourceNotFound

fernet_key = "00000000000000000000000000000000"
asyncio.set_event_loop_policy(EventLoopPolicy())


@pytest.mark.asyncio
async def test_AbstractServerHandler_init(event_loop):
    """Check the correct initialization of the AbstractServerHandler object."""
    with patch("wazuh.core.cluster.server.context_tag", ContextVar("tag", default="")) as mock_contextvar:
        abstract_server_handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                                        cluster_items={"test": "server"})
        assert abstract_server_handler.server == "Test"
        assert abstract_server_handler.loop == event_loop
        assert isinstance(abstract_server_handler.last_keepalive, float)
        assert abstract_server_handler.tag == "Client"
        assert mock_contextvar.get() == "Client"
        assert abstract_server_handler.name is None
        assert abstract_server_handler.ip is None
        assert abstract_server_handler.transport is None

        abstract_server_handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                                        cluster_items={"test": "server"},
                                                        logger=Logger(name="test_logger"),
                                                        tag="NoClient")
        assert abstract_server_handler.server == "Test"
        assert abstract_server_handler.loop == event_loop
        assert isinstance(abstract_server_handler.last_keepalive, float)
        assert abstract_server_handler.tag == "NoClient"
        assert mock_contextvar.get() == "NoClient"
        assert abstract_server_handler.handler_tasks == []
        assert isinstance(abstract_server_handler.broadcast_queue, asyncio.Queue)


@pytest.mark.asyncio
async def test_AbstractServerHandler_to_dict(event_loop):
    """Check the correct transformation of an AbstractServerHandler to a dict."""
    abstract_server_handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                                    cluster_items={"test": "server"})
    abstract_server_handler.ip = "111.111.111.111"
    abstract_server_handler.name = "to_dict_testing"
    assert abstract_server_handler.to_dict() == {"info": {"ip": "111.111.111.111", "name": "to_dict_testing"}}


def test_AbstractServerHandler_connection_made(event_loop):
    """Check that the connection_made function correctly assigns the IP and the transport."""

    class ServerMock:
        def __init__(self):
            self.connection_counts = {}
            self.total_connections = 0

    def get_extra_info(self, name):
        return ["peername", "mock"]

    transport = Transport()
    logger = Logger("test_connection_made")
    server_mock = ServerMock()
    with patch("logging.getLogger", return_value=logger):
        with patch.object(logger, "info") as mock_logger:
            abstract_server_handler = AbstractServerHandler(server=server_mock, loop=event_loop,
                                                            fernet_key=fernet_key,
                                                            cluster_items={"test": "server"})
            with patch.object(asyncio.Transport, "get_extra_info", get_extra_info), \
                    patch.object(asyncio.Transport, "write") as write_mock:
                abstract_server_handler.connection_made(transport=transport)
                # The accepted connection opens with the protocol preamble
                write_mock.assert_called_once()
                assert write_mock.call_args[0][0][:5] == c_common.PROTOCOL_MAGIC + b'\x01'
                assert abstract_server_handler.ip == "peername"
                assert abstract_server_handler.transport == transport
                assert abstract_server_handler._counted_connection is True
                assert server_mock.connection_counts == {"peername": 1}
                assert server_mock.total_connections == 1
                mock_logger.assert_called_once_with("Connection from ['peername', 'mock']")

    # Verify that a second handler from the same IP up to the limit is accepted,
    # and that a connection that exceeds MAX_CONNECTIONS_PER_IP is rejected.
    with patch("logging.getLogger", return_value=logger):
        server_mock2 = ServerMock()
        server_mock2.connection_counts = {"1.2.3.4": MAX_CONNECTIONS_PER_IP}

        rejected_handler = AbstractServerHandler(server=server_mock2, loop=event_loop,
                                                 fernet_key=fernet_key,
                                                 cluster_items={"test": "server"})
        mock_transport = Mock()
        mock_transport.get_extra_info = lambda name: ["1.2.3.4", 9999]
        rejected_handler.connection_made(transport=mock_transport)
        mock_transport.close.assert_called_once()
        # A rejected connection is not offered a session
        mock_transport.write.assert_not_called()
        assert rejected_handler._counted_connection is False
        assert rejected_handler.close_reason_logged is True
        # Count must not have been incremented for the rejected connection.
        assert server_mock2.connection_counts["1.2.3.4"] == MAX_CONNECTIONS_PER_IP
        assert server_mock2.total_connections == 0


def test_AbstractServerHandler_connection_made_total_limit(event_loop):
    """Check that a connection is rejected when the global connection limit is reached."""

    class ServerMock:
        def __init__(self):
            self.connection_counts = {}
            self.total_connections = MAX_TOTAL_CONNECTIONS

    logger = Logger("test_connection_made_total_limit")
    server_mock = ServerMock()
    with patch("logging.getLogger", return_value=logger):
        handler = AbstractServerHandler(server=server_mock, loop=event_loop, fernet_key=fernet_key,
                                        cluster_items={"test": "server"})
        transport = Mock()
        transport.get_extra_info = lambda name: ["5.6.7.8", 9999]
        handler.connection_made(transport=transport)

        transport.close.assert_called_once()
        assert handler._counted_connection is False
        assert handler.close_reason_logged is True
        # A source IP under its own limit must not be counted when the global limit is reached.
        assert server_mock.connection_counts == {}
        assert server_mock.total_connections == MAX_TOTAL_CONNECTIONS
        assert handler._handshake_deadline is None


def test_AbstractServerHandler_handshake_deadline(event_loop):
    """Check that a connection that never completes the handshake is closed by the deadline."""

    class ServerMock:
        def __init__(self):
            self.connection_counts = {}
            self.total_connections = 0
            self.clients = {}
            self.configuration = {"node_name": "master"}

    logger = Logger("test_handshake_deadline")
    with patch("logging.getLogger", return_value=logger):
        handler = AbstractServerHandler(server=ServerMock(), loop=event_loop, fernet_key=fernet_key,
                                        cluster_items={"test": "server"})
        assert handler._handshake_deadline is None

        handler.loop = Mock()
        transport = Mock()
        transport.get_extra_info = lambda name: ["1.2.3.4", 9999]
        handler.connection_made(transport=transport)

        # The deadline is armed as soon as the connection is accepted.
        handler.loop.call_later.assert_called_once_with(c_common.PRE_AUTH_PAYLOAD_TIMEOUT,
                                                        handler._close_on_handshake_deadline)
        assert handler._handshake_deadline is not None

        # A connection with no completed handshake is closed when the deadline expires, and the reason is logged.
        assert not handler.close_reason_logged
        handler._close_on_handshake_deadline()
        transport.close.assert_called_once()
        assert handler._handshake_deadline is None
        assert handler.close_reason_logged

        # A connection that completed the handshake is not closed.
        handler.name = "worker1"
        transport.close.reset_mock()
        handler._close_on_handshake_deadline()
        transport.close.assert_not_called()


def test_AbstractServerHandler_handshake_deadline_cancelled(event_loop):
    """Check that the handshake deadline is cancelled after 'hello' and when the connection is lost."""

    class ServerMock:
        def __init__(self):
            self.connection_counts = {"1.2.3.4": 1}
            self.total_connections = 1
            self.clients = {}
            self.configuration = {"node_name": "master"}

    logger = Logger("test_handshake_deadline_cancelled")
    with patch("logging.getLogger", return_value=logger):
        handler = AbstractServerHandler(server=ServerMock(), loop=event_loop, fernet_key=fernet_key,
                                        cluster_items={"test": "server"})
        handler.loop = Mock()
        handler.broadcast_reader = Mock()
        handler.ip = "1.2.3.4"
        handler._counted_connection = True
        deadline = Mock()
        handler._handshake_deadline = deadline

        # A completed handshake disarms the deadline.
        handler.hello(b"worker1")
        deadline.cancel.assert_called_once()
        assert handler._handshake_deadline is None

        # A lost connection disarms the deadline and releases the global slot.
        handler._handshake_deadline = deadline = Mock()
        handler.connection_lost(exc=None)
        deadline.cancel.assert_called_once()
        assert handler._handshake_deadline is None
        assert handler.server.total_connections == 0
        assert "1.2.3.4" not in handler.server.connection_counts


@pytest.mark.asyncio
@patch("wazuh.core.cluster.server.AbstractServerHandler.hello")
@patch("wazuh.core.cluster.server.AbstractServerHandler.echo_master")
@patch("wazuh.core.cluster.common.Handler.process_request")
async def test_AbstractServerHandler_process_request(mock_process_request, mock_echo_master, mock_hello, event_loop):
    """Check the behavior of the process_request function for the different commands that can be sent to it."""
    abstract_server_handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                                    cluster_items={"test": "server"})

    abstract_server_handler.process_request(command=b"echo-c", data=b"wazuh")
    mock_echo_master.assert_called_once_with(b"wazuh")

    abstract_server_handler.process_request(command=b"hello", data=b"hi")
    mock_hello.assert_called_once_with(b"hi")

    abstract_server_handler.process_request(command=b"process", data=b"request")
    mock_process_request.assert_called_once_with(b"process", b"request")


@pytest.mark.asyncio
@freeze_time("1970-01-01")
async def test_AbstractServerHandler_echo_master(event_loop):
    """Check that the echo_master function updates the last_keepalive variable and returns a confirmation message."""

    abstract_server_handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                                    cluster_items={"test": "server"})

    assert abstract_server_handler.echo_master(data=b"wazuh") == (b"ok-m ", b"wazuh")
    abstract_server_handler.echo_master(data=b"wazuh")
    assert abstract_server_handler.last_keepalive == 0.0


@patch("asyncio.create_task")
def test_AbstractServerHandler_hello(event_loop):
    """Check that the information of the new client invoking this function is stored correctly."""

    class ServerMock:
        def __init__(self):
            self.clients = {}
            self.configuration = {"node_name": "elif_test"}

    event_loop.create_task = Mock()
    abstract_server_handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                                    cluster_items={"test": "server"})
    abstract_server_handler.server = ServerMock()
    abstract_server_handler.tag = "Unidentified"
    abstract_server_handler.peer_tag = "FixBehaviour"
    abstract_server_handler.broadcast_reader = Mock()

    with patch("wazuh.core.cluster.server.context_tag", ContextVar("tag", default="")) as mock_contextvar:
        assert abstract_server_handler.hello(b"else_test") == (b"ok",
                                                               f"Client {abstract_server_handler.name} added".encode())
        assert abstract_server_handler.name == "else_test"
        assert abstract_server_handler.server.clients["else_test"] == abstract_server_handler
        assert abstract_server_handler.tag == f"FixBehaviour {abstract_server_handler.name}"
        assert mock_contextvar.get() == abstract_server_handler.tag
        event_loop.create_task.assert_called_once()

    # A connection that has a name is not named again, whatever the name it asks for.
    event_loop.call_soon = Mock()
    for name in (b"another_name", b"else_test", b"elif_test", b"../../etc"):
        with pytest.raises(WazuhClusterError, match=".* 3063 .*"):
            abstract_server_handler.hello(name)
    # Each refusal queues the close of the connection behind its answer.
    assert event_loop.call_soon.call_args_list == [call(abstract_server_handler.close_refused_connection)] * 4
    assert abstract_server_handler.name == "else_test"
    assert abstract_server_handler.server.clients == {"else_test": abstract_server_handler}
    event_loop.create_task.assert_called_once()

    # The refusals of a connection that has no name yet leave it open.
    event_loop.call_soon.reset_mock()
    abstract_server_handler.name = None
    with pytest.raises(WazuhClusterError, match=".* 3029 .*"):
        abstract_server_handler.hello(b"elif_test")

    abstract_server_handler.server.clients["if_test"] = "testing"
    with pytest.raises(WazuhClusterError, match=f".* 3028 .* if_test"):
        abstract_server_handler.hello(b"if_test")

    with pytest.raises(WazuhClusterError, match=".* 3060 .*"):
        abstract_server_handler.hello(b"../../etc")

    with pytest.raises(WazuhClusterError, match=".* 3060 .*"):
        abstract_server_handler.hello(b"test/node")

    with pytest.raises(WazuhClusterError, match=".* 3060 .*"):
        abstract_server_handler.hello(b"test\\node")

    with pytest.raises(WazuhClusterError, match=".* 3060 .*"):
        abstract_server_handler.hello(b".")

    with pytest.raises(WazuhClusterError, match=".* 3060 .*"):
        abstract_server_handler.hello(b"..")

    event_loop.call_soon.assert_not_called()


def test_AbstractServerHandler_close_refused_connection(event_loop):
    """Check a refused connection is closed once, and only while it has an open transport."""
    handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                    cluster_items={"test": "server"})
    handler.transport = None
    handler.close_refused_connection()

    handler.transport = Mock()
    handler.transport.is_closing.return_value = True
    handler.close_refused_connection()
    handler.transport.close.assert_not_called()

    handler.transport.is_closing.return_value = False
    handler.close_refused_connection()
    handler.transport.close.assert_called_once_with()


@pytest.mark.asyncio
@patch("wazuh.core.cluster.common.Handler.process_response")
async def test_AbstractServerHandler_process_response(process_response_mock, event_loop):
    """Check that the process_response function processes the response according to the command sent."""
    abstract_server_handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                                    cluster_items={"test": "server"})
    assert abstract_server_handler.process_response(command=b"ok-c", payload=b"test") == \
           b"Successful response from client: test"

    abstract_server_handler.process_response(command=b"else", payload=b"test")
    process_response_mock.assert_called_once_with(b"else", b"test")


def test_AbstractServerHandler_connection_lost_discards_incoming_transfers(event_loop):
    """A client that disconnects leaves nothing of the files and strings it was sending."""
    with patch("logging.getLogger", return_value=Logger("test_connection_lost")):
        handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                        cluster_items={"test": "server"})
    handler.ip = "1.2.3.4"
    handler.in_str[b"1"] = "pending"
    with patch.object(handler, "discard_incoming_transfers", wraps=handler.discard_incoming_transfers) as discard:
        handler.connection_lost(exc=None)
    discard.assert_called_once_with()
    assert handler.in_str == {}


@pytest.mark.asyncio
async def test_AbstractServerHandler_connection_lost(event_loop):
    """Check that the process of client disconnection is done correctly. Removing all the information of this one."""

    class ServerMock:
        def __init__(self):
            self.clients = {"unit": "test"}
            self.configuration = {"node_name": "elif_test"}

    logger = Logger("test_connection_made")
    with patch("logging.getLogger", return_value=logger):
        abstract_server_handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                                        cluster_items={"test": "server"})
        # A peer that closes before the handshake, with no reason logged by this side, is not an error.
        abstract_server_handler.ip = "1.2.3.4"
        with patch.object(logger, "error") as mock_error_logger, patch.object(logger, "info") as mock_info_logger:
            abstract_server_handler.connection_lost(exc=None)
            mock_error_logger.assert_not_called()
            mock_info_logger.assert_called_once_with("Connection from 1.2.3.4 closed before the handshake completed.")

        # When this side already logged why it closed the connection, nothing else is logged.
        abstract_server_handler.close_reason_logged = True
        with patch.object(logger, "error") as mock_error_logger, patch.object(logger, "info") as mock_info_logger:
            abstract_server_handler.connection_lost(exc=None)
            mock_error_logger.assert_not_called()
            mock_info_logger.assert_not_called()
        abstract_server_handler.close_reason_logged = False

        with patch.object(logger, "error") as mock_error_logger:
            abstract_server_handler.connection_lost(exc=Exception("Test_connection_lost"))
            mock_error_logger.assert_called_once_with(
                "Error during handshake with incoming connection: Test_connection_lost. \n", exc_info=False)

        abstract_server_handler.name = "unit"
        abstract_server_handler.server = ServerMock()
        with patch.object(logger, "error") as mock_error_logger:
            abstract_server_handler.connection_lost(exc=Exception("Test_connection_lost_if"))
            mock_error_logger.assert_called_once_with("Error during connection with 'unit': Test_connection_lost_if.\n",
                                                      exc_info=False)
            assert "unit" not in abstract_server_handler.server.clients.keys()

        with patch.object(logger, "debug") as mock_debug_logger:
            task_mock = Mock()
            abstract_server_handler.handler_tasks = [task_mock]
            abstract_server_handler.connection_lost(exc=None)
            mock_debug_logger.assert_called_once_with("Disconnected unit.")
            task_mock.cancel.assert_called_once()

    # Verify that connection_counts is decremented when _counted_connection is True.
    class ServerMockCounts:
        def __init__(self):
            self.clients = {}
            self.configuration = {"node_name": "elif_test"}
            self.connection_counts = {"1.2.3.4": 3}
            self.total_connections = 3

    with patch("logging.getLogger", return_value=logger):
        counted_handler = AbstractServerHandler(server=ServerMockCounts(), loop=event_loop,
                                                fernet_key=fernet_key,
                                                cluster_items={"test": "server"})
        counted_handler.ip = "1.2.3.4"
        counted_handler._counted_connection = True
        counted_handler.connection_lost(exc=None)
        assert counted_handler.server.connection_counts["1.2.3.4"] == 2
        assert counted_handler.server.total_connections == 2

        # When count reaches 1, the key is removed entirely.
        counted_handler.server.connection_counts["1.2.3.4"] = 1
        counted_handler._counted_connection = True
        counted_handler.connection_lost(exc=None)
        assert "1.2.3.4" not in counted_handler.server.connection_counts
        assert counted_handler.server.total_connections == 1


@pytest.mark.asyncio
@patch("asyncio.Queue")
@patch("wazuh.core.cluster.server.functools")
async def test_AbstractServerHandler_add_request(functools_mock, queue_mock, event_loop):
    """Check that requests are added to asyncio queue with expected parameters."""
    abstract_server_handler = AbstractServerHandler(server="Test", loop=event_loop, fernet_key=fernet_key,
                                                    cluster_items={"test": "server"})
    abstract_server_handler.add_request('test_id', 'test_f', 'test_param', keyword_param='test')
    queue_mock.return_value.put_nowait.assert_called_with({'broadcast_id': 'test_id', 'func': ANY})
    functools_mock.partial.assert_called_with('test_f', abstract_server_handler, 'test_param', keyword_param='test')


@pytest.mark.asyncio
async def test_AbstractServerHandler_broadcast_reader(event_loop):
    """Check that requests are read from the queue and executed with expected parameters."""
    async def async_mock_func():
        return 'Coroutine result'

    def sync_mock_func():
        return 'Result'

    server_mock = Mock()
    logger_mock = Mock()
    server_mock.broadcast_results = {'test1': {'worker1': {}}, 'test2': {'worker1': {}}, 'test3': {'worker1': {}}}
    abstract_server_handler = AbstractServerHandler(server=server_mock, loop=event_loop, fernet_key=fernet_key,
                                                    cluster_items={"test": "server"}, logger=logger_mock)
    abstract_server_handler.name = 'worker1'

    with patch("asyncio.Queue.get", side_effect=[{'broadcast_id': 'test1', 'func': async_mock_func},
                                                 {'broadcast_id': 'test2', 'func': sync_mock_func},
                                                 {'broadcast_id': 'test3', 'func': 'ko_func'},
                                                 {'broadcast_id': None, 'func': sync_mock_func}]):
        with pytest.raises(Exception):
            await abstract_server_handler.broadcast_reader()
        assert server_mock.broadcast_results == {'test1': {'worker1': 'Coroutine result'},
                                                 'test2': {'worker1': 'Result'},
                                                 'test3': {'worker1': ANY}}
        logger_mock.error.assert_called_once_with("Error while broadcasting function. ID: test3. Error: 'str' object"
                                                  " is not callable.")


@patch("asyncio.get_running_loop", new=Mock())
@patch('wazuh.core.cluster.server.AbstractServer.check_clients_keepalive')
@patch('wazuh.core.cluster.server.AbstractServerHandler')
def test_AbstractServer_init(AbstractServerHandler_mock, keepalive_mock):
    """Check the correct initialization of the AbstractServer object."""
    with patch("wazuh.core.cluster.server.context_tag", ContextVar("tag", default="")) as mock_contextvar:
        abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                         cluster_items={"test4": 4})

        assert abstract_server.clients == {}
        assert abstract_server.performance == 1
        assert abstract_server.concurrency == 2
        assert abstract_server.configuration == {"test3": 3}
        assert abstract_server.cluster_items == {"test4": 4}
        assert abstract_server.tag == "Abstract Server"
        assert mock_contextvar.get() == "Abstract Server"
        assert isinstance(abstract_server.logger, Logger)

        logger = Logger("abs")
        abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                         cluster_items={"test4": 4}, logger=logger, tag="test")
        assert abstract_server.tag == "test"
        assert mock_contextvar.get() == "test"
        assert abstract_server.logger == logger
        assert abstract_server.broadcast_results == {}
        assert abstract_server.connection_counts == {}
        assert abstract_server.total_connections == 0


@patch("asyncio.get_running_loop", new=Mock())
@patch('wazuh.core.cluster.server.AbstractServer.check_clients_keepalive')
@patch('wazuh.core.cluster.server.AbstractServerHandler')
def test_AbstractServer_broadcast(AbstractServerHandler_mock, asynckeepalive_mock):
    """Check that add_request is called with expected parameters."""
    def test_func():
        pass

    logger_mock = Mock()
    worker1_instance = Mock()
    worker2_instance = Mock()
    abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                     cluster_items={"test4": 4}, logger=logger_mock)
    abstract_server.clients = {"worker1": worker1_instance, "worker2": worker2_instance}

    abstract_server.broadcast(test_func, "test_param", keyword_param="param")
    worker1_instance.add_request.assert_called_once_with(None, ANY, "test_param", keyword_param="param")
    worker2_instance.add_request.assert_called_once_with(None, ANY, "test_param", keyword_param="param")
    logger_mock.debug2.call_args_list == [call('Added broadcast request to execute "test_func" in worker1.'),
                                          call('Added broadcast request to execute "test_func" in worker2.')]


@patch("asyncio.get_running_loop", new=Mock())
def test_AbstractServer_broadcast_ko():
    """Verify that expected error log is printed when an exception is raised."""
    logger_mock = Mock()
    abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                     cluster_items={"test4": 4}, logger=logger_mock)
    abstract_server.clients = {"worker1": "test"}

    abstract_server.broadcast("test_f", "test_param", keyword_param="param")
    logger_mock.error.assert_called_once_with("Error while adding broadcast request in worker1: 'str' object "
                                              "has no attribute 'add_request'", exc_info=False)


@patch("wazuh.core.cluster.server.uuid4", return_value="abc123")
@patch("asyncio.get_running_loop", new=Mock())
def test_AbstractServer_broadcast_add(uuid_mock):
    """Check that add_request is called with expected parameters."""
    def test_func():
        pass

    logger_mock = Mock()
    worker1_instance = Mock()
    worker2_instance = Mock()
    abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                     cluster_items={"test4": 4}, logger=logger_mock)
    abstract_server.broadcast_results = {}
    abstract_server.clients = {"worker1": worker1_instance, "worker2": worker2_instance}

    assert abstract_server.broadcast_add(test_func, "test_param", keyword_param="param") == "abc123"
    assert abstract_server.broadcast_results == {"abc123": {"worker1": "no_result", "worker2": "no_result"}}
    logger_mock.debug2.call_args_list == [call('Added broadcast request to execute "test_func" in worker1.'),
                                          call('Added broadcast request to execute "test_func" in worker2.')]


@patch("wazuh.core.cluster.server.uuid4", return_value="abc123")
@patch("asyncio.get_running_loop", new=Mock())
def test_AbstractServer_broadcast_add_ko(uuid_mock):
    """Check that expected error log is printed and that broadcast_results is deleted."""
    logger_mock = Mock()
    abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                     cluster_items={"test4": 4}, logger=logger_mock)
    abstract_server.broadcast_results = {}
    abstract_server.clients = {"worker1": "test"}

    assert abstract_server.broadcast_add("test_f", "test_param", keyword_param="param") is None
    logger_mock.error.assert_called_once_with("Error while adding broadcast request in worker1: 'str' object "
                                              "has no attribute 'add_request'", exc_info=False)
    assert abstract_server.broadcast_results == {}


@pytest.mark.parametrize('broadcast_results, expected_response', [
    ({"abc123": {"worker1": "no_result", "worker2": "no_result"}}, False),
    ({"abc123": {"worker1": "Response", "worker2": "no_result"}}, False),
    ({"unknown": {}}, True),
    ({"abc123": {"worker1": "Response", "worker2": "Response"}}, {"worker1": "Response", "worker2": "Response"}),
    ({"abc123": {"worker1": "Response", "worker2": "Response", "worker3": "Response"}},
     {"worker1": "Response", "worker2": "Response", "worker3": "Response"}),
])
@patch("asyncio.get_running_loop", new=Mock())
def test_AbstractServer_broadcast_pop(broadcast_results, expected_response):
    """Check that expected response is returned for each case."""
    logger_mock = Mock()
    abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                     cluster_items={"test4": 4}, logger=logger_mock)
    abstract_server.broadcast_results = broadcast_results
    abstract_server.clients = {"worker1": "test", "worker2": "test"}

    assert abstract_server.broadcast_pop("abc123") == expected_response


@patch("asyncio.get_running_loop", new=Mock())
def test_AbstractServer_to_dict():
    """Check the correct transformation of an AbstractServer to a dict."""
    configuration = {"test_to_dict": 0,
                     "nodes": [0, 1],
                     "node_name": "worker2"}
    abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration=configuration,
                                     cluster_items={"test4": 4})
    assert abstract_server.to_dict() == {"info": {"ip": configuration["nodes"][0], "name": configuration['node_name']}}


@patch("asyncio.get_running_loop", new=Mock())
def test_AbstractServer_setup_task_logger():
    """Check that a logger is created with a specific tag."""
    logger = Logger("setup_task_logger")
    abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                     cluster_items={"test4": 4}, logger=logger)
    assert abstract_server.setup_task_logger(task_tag="zxf").name == "setup_task_logger.zxf"

    with patch.object(abstract_server.logger, "getChild") as mock_child:
        abstract_server.setup_task_logger(task_tag="fxz")
        mock_child.assert_called_with("fxz")


@patch("wazuh.core.cluster.server.utils.process_array")
@patch("asyncio.get_running_loop", new=Mock())
def test_AbstractServer_get_connected_nodes(mock_process_array):
    """Check that all the necessary data is sent to the utils.process_array
    function to return all the information of the connected nodes."""
    abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                     cluster_items={"test4": 4})
    basic_dict = {"info": {"first": "test"}}

    with patch.object(abstract_server, "to_dict", return_value=basic_dict):
        abstract_server.get_connected_nodes(search={"value": "wazuh", "negation": True},
                                            sort={"fields": ["nothing"], "order": "desc"}, limit=501, offset=1)
        mock_process_array.assert_called_once_with([basic_dict["info"]], search_text="wazuh", complementary_search=True,
                                                   sort_by=["nothing"], sort_ascending=False,
                                                   allowed_sort_fields=basic_dict["info"].keys(), offset=1, limit=501,
                                                   distinct=False)
        mock_process_array.reset_mock()


@patch("wazuh.core.cluster.server.utils.process_array")
@patch("asyncio.get_running_loop", new=Mock())
def test_AbstractServer_get_connected_nodes_ko(mock_process_array):
    """Check all exceptions that can be returned by the get_connected_nodes function."""
    abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                     cluster_items={"test4": 4})
    basic_dict = {"info": {"first": "test"}}

    with patch.object(abstract_server, "to_dict", return_value=basic_dict):
        abstract_server.get_connected_nodes()
        mock_process_array.assert_called_once_with([basic_dict["info"]], search_text=None, complementary_search=False,
                                                   sort_by=None, sort_ascending=True,
                                                   allowed_sort_fields=basic_dict["info"].keys(), offset=0, limit=500,
                                                   distinct=False)
        mock_process_array.reset_mock()

        with pytest.raises(WazuhError, match=".* 1724 .* Not a valid select field: no"):
            abstract_server.get_connected_nodes(select={"no": "exists"})

        with pytest.raises(WazuhError, match=".* 1728 .*"):
            abstract_server.get_connected_nodes(filter_type="None")

        abstract_server.configuration = {"node_name": "master"}
        with pytest.raises(WazuhResourceNotFound, match=".* 1730 .*"):
            abstract_server.get_connected_nodes(filter_node="worker")


@pytest.mark.asyncio
@patch("asyncio.sleep", side_effect=IndexError)
@patch("asyncio.get_running_loop", new=Mock())
async def test_AbstractServer_check_clients_keepalive(sleep_mock):
    """Check that the function check_clients_keepalive checks the date of the
    last last_keepalive of the clients to verify if they are connected or not."""

    class TransportMock:
        def close(self):
            pass

    class ClientMock:
        def __init__(self):
            self.last_keepalive = 0
            self.transport = TransportMock()

    logger = Logger("test_check_clients_keepalive")
    with patch.object(logger, "debug") as mock_debug:
        with patch.object(logger, "error") as mock_error:
            with patch("wazuh.core.cluster.server.AbstractServer.setup_task_logger",
                       return_value=logger):
                abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                                 cluster_items={"test4": 4}, logger=logger)
                abstract_server.tasks_event.set()
                tester = "check_clients_keepalive"
                abstract_server.cluster_items = {"intervals": {"master": {"check_worker_lastkeepalive": tester}}}
                try:
                    await abstract_server.check_clients_keepalive()
                except IndexError:
                    pass
                mock_debug.assert_has_calls([call("Calculated."), call("Calculating.")], any_order=True)
                sleep_mock.assert_called_once_with(tester)

                abstract_server.cluster_items = {"intervals": {"master": {"max_allowed_time_without_keepalive": 0,
                                                                          "check_worker_lastkeepalive": tester}}}
                abstract_server.clients = {"worker_test": ClientMock()}
                try:
                    await abstract_server.check_clients_keepalive()
                except IndexError:
                    pass
                mock_error.assert_called_once_with("No keep alives have been received from "
                                                   "worker_test in the last 0 seconds. Disconnecting", exc_info=False)

@pytest.mark.asyncio
@freeze_time("2022-01-01")
@patch("asyncio.sleep", side_effect=IndexError)
@patch("asyncio.get_running_loop", new=Mock())
@patch('wazuh.core.cluster.server.perf_counter', return_value=0)
async def test_AbstractServer_performance_test(perf_counter_mock, sleep_mock):
    """Check that the function performance_test sends a big message to all clients
     and then get the time it took to send them."""

    class ClientMock:
        async def send_request(self, command, data):
            return data * 10

    logger = Logger("test_echo")
    with patch.object(logger, "info") as mock_info:
        abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                         cluster_items={"test4": 4}, logger=logger)
        abstract_server.clients = {b"worker_test": ClientMock()}
        abstract_server.performance = 2
        try:
            await abstract_server.performance_test()
        except IndexError:
            pass
        mock_info.assert_called_once_with("Received size: 20 // Time: 0")


@pytest.mark.asyncio
@freeze_time("2022-01-01")
@patch("asyncio.sleep", side_effect=IndexError)
@patch("asyncio.get_running_loop", new=Mock())
@patch('wazuh.core.cluster.server.perf_counter', return_value=0)
async def test_AbstractServer_concurrency_test(perf_counter_mock, sleep_mock):
    """Check that the function concurrency_test sends messages to all clients
     and then get the time it took to send them."""

    class ClientMock:
        async def send_request(self, command, data):
            pass

    logger = Logger("test_echo")
    with patch.object(logger, "info") as mock_info:
        abstract_server = AbstractServer(performance_test=1, concurrency_test=2, configuration={"test3": 3},
                                         cluster_items={"test4": 4}, logger=logger)
        abstract_server.clients = {b"worker_test": ClientMock()}
        abstract_server.concurrency = 777
        try:
            await abstract_server.concurrency_test()
        except IndexError:
            pass
        mock_info.assert_called_once_with("Time sending 777 messages: 0")


@pytest.mark.asyncio
@patch("os.path.join", return_value="testing_path")
@patch('wazuh.core.cluster.server.AbstractServer.check_clients_keepalive')
async def test_AbstractServer_start(keepalive_mock, mock_path_join):
    """Check that the start function starts infinite asynchronous tasks according
    to the parameters with which the AbstractServer object has been created."""

    class SSLMock:
        def load_cert_chain(self):
            pass

    async def create_server(*args, **kwargs):
        server = AsyncioAbstractServer()
        server.sockets = [Mock()]
        patch.object(server.sockets[0], 'getsockname', return_value='socket')
        server.start = AsyncMock()
        server.close = Mock()
        server.wait_closed = AsyncMock()
        server.serve_forever = AsyncMock()
        return server

    logger = Logger("test_echo")

    loop = Mock()
    loop.create_server = AsyncMock(side_effect = create_server)
    loop.set_exception_handler = MagicMock()

    cluster_items = {"intervals": {"master": {"check_worker_lastkeepalive": 987}}}
    abstract_server = AbstractServer(performance_test=1, concurrency_test=2,
                                        configuration={"bind_addr": "localhost", "port": 10000},
                                        cluster_items=cluster_items, logger=logger)
    with patch("wazuh.core.cluster.server.context_tag", ContextVar("tag", default="")) as mock_contextvar:
        with patch.object(abstract_server, "handler_class"):
            abstract_server.loop = loop
            abstract_server.configuration["key"] = fernet_key
            abstract_server.tag = "start_test"
            await abstract_server.start()
            assert mock_contextvar.get() == "start_test"
            loop.set_exception_handler.assert_called_once_with(c_common.asyncio_exception_handler)
            loop.create_server.assert_awaited_once()



@pytest.mark.asyncio
@patch("wazuh.core.cluster.server.AbstractServerHandler")
@patch("uvloop.EventLoopPolicy")
@patch("asyncio.set_event_loop_policy")
@patch('wazuh.core.cluster.server.AbstractServer.check_clients_keepalive')
async def test_AbstractServer_start_ko(keepalive_mock, set_event_loop_policy_mock, eventlooppolicy_mock,
                                       mock_AbstractServerHandler):
    """Check for exceptions that may arise inside the start function."""

    class LoopMock:
        def set_exception_handler(self, handler):
            pass

        async def create_server(self, protocol_factory, host, port):
            raise OSError("test_start")

    logger = Logger("start")
    with patch("asyncio.get_running_loop", return_value=LoopMock()):
        with patch("logging.getLogger", return_value=logger):
            with patch.object(logger, "error") as mock_logger:
                with pytest.raises(KeyboardInterrupt):
                    abstract_server = AbstractServer(performance_test=1, concurrency_test=2,
                                                     configuration={"bind_addr": 3, "port": 10000},
                                                     cluster_items={"intervals":
                                                                        {"master":
                                                                             {"check_worker_lastkeepalive": 987}
                                                                         }
                                                                    },
                                                     logger=logger)
                    abstract_server.configuration["key"] = fernet_key
                    await abstract_server.start()
                    mock_logger.assert_called_once_with("Could not start master: ")
