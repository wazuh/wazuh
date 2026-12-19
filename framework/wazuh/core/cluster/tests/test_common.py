# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import _hashlib
import abc
import asyncio
import hashlib
import json
import logging
import os
import struct
import sys
from contextvars import ContextVar
from datetime import datetime
from unittest.mock import patch, MagicMock, Mock, call, ANY, AsyncMock, mock_open

import cryptography
import pytest
from freezegun import freeze_time
from uvloop import EventLoopPolicy, new_event_loop

from wazuh import Wazuh
from wazuh.core import exception

with patch('wazuh.common.wazuh_uid'):
    with patch('wazuh.common.wazuh_gid'):
        sys.modules['wazuh.rbac.orm'] = MagicMock()
        import wazuh.rbac.decorators

        del sys.modules['wazuh.rbac.orm']
        from wazuh.tests.util import RBAC_bypasser

        wazuh.rbac.decorators.expose_resources = RBAC_bypasser
        import wazuh.core.cluster.common as cluster_common
        import wazuh.core.results as wresults
        from wazuh.core import common
        from wazuh.core.wdb import AsyncWazuhDBConnection

# Globals
cluster_items = {"etc/": {"permissions": "0o640", "source": "master", "files": ["client.keys"],
                          "description": "client keys file database"},
                 "intervals": {"worker": {"sync_integrity": 9, "sync_agent_info": 10, "sync_agent_groups": 10,
                                          "keep_alive": 60, "connection_retry": 10, "max_failed_keepalive_attempts": 2,
                                          "timeout_agent_groups": 40},
                               "master": {"recalculate_integrity": 8, "check_worker_lastkeepalive": 60,
                                          "max_allowed_time_without_keepalive": 120},
                               "communication": {"timeout_cluster_request": 20, "timeout_dapi_request": 200,
                                                 "timeout_receiving_file": 120, "max_zip_size": 1073741824,
                                                 "min_zip_size": 31457280, "zip_limit_tolerance": 0.2}
                               }
                 }

fernet_key = "00000000000000000000000000000000"
wazuh_common = cluster_common.WazuhCommon()
in_buffer = cluster_common.InBuffer()

asyncio.set_event_loop_policy(EventLoopPolicy())
loop = new_event_loop()


class ConnectorHandler(cluster_common.Handler):
    """Handler on the side that opens the connection."""
    is_connector = True


def established(handler):
    """Complete the handler's handshake against a random peer nonce, without any transport."""
    handler.local_nonce = os.urandom(cluster_common.SESSION_NONCE_SIZE)
    handler._establish_session(os.urandom(cluster_common.SESSION_NONCE_SIZE))
    return handler


def wire(handler):
    """Attach a mock transport to the handler and return the list collecting every write."""
    written = []
    handler.transport = MagicMock()
    handler.transport.write.side_effect = lambda data: written.append(bytes(data))
    handler.logger = MagicMock()
    return written


def connected_pair():
    """Return a connector and an acceptor whose handshake completed through their real preambles.

    The acceptor dispatches into its 'received' list instead of processing requests.
    """
    connector, acceptor = ConnectorHandler(fernet_key, cluster_items), cluster_common.Handler(fernet_key, cluster_items)
    connector.sent, acceptor.sent = wire(connector), wire(acceptor)
    acceptor.received = []
    acceptor.dispatch = lambda command, counter, payload: acceptor.received.append((command, counter, payload))
    connector.start_session()
    acceptor.start_session()
    connector.data_received(acceptor.sent.pop())
    acceptor.data_received(connector.sent.pop())
    return connector, acceptor


def frames(handler, command, counter, data):
    """Build a message with the handler and return its frames as one byte string."""
    return b''.join(bytes(frame) for frame in handler.msg_build(command, counter, data))


# Test Response class methods

@pytest.mark.asyncio
async def test_response_init():
    """Test for the 'init' method that belongs to the Response class"""
    event = asyncio.Event()
    with patch('asyncio.Event', return_value=event):
        response = cluster_common.Response()
        assert response.received_response == event
        assert response.content is None


@pytest.mark.asyncio
async def test_response_read():
    """Test for the 'read' method that belongs to the Response class. This method waits until a response is received."""

    with patch('asyncio.Event.wait') as wait_mock:
        response = cluster_common.Response()
        response.content = 'Testing'
        assert await response.read() == 'Testing'
        wait_mock.assert_called_once()


@pytest.mark.asyncio
async def test_response_write():
    """Test for the 'write' method that belongs to the Response class. It sets the content of a response and its
    availability."""

    with patch('asyncio.Event.wait') as wait_mock:
        with patch('asyncio.Event.set') as set_mock:
            response = cluster_common.Response()
            await response.read()
            response.write(b"some content")

            assert response.content == b"some content"
            wait_mock.assert_called_once()
            set_mock.assert_called_once()


# Test InBuffer class methods

def test_inbuffer_init():
    """Test the method '__init__' that belongs to InBuffer class."""

    assert in_buffer.counter == 0
    assert in_buffer.total == 0
    assert in_buffer.cmd == ""
    assert in_buffer.flag_divided == b""
    assert in_buffer.payload == bytearray(bytearray(in_buffer.total))
    assert in_buffer.header_received is False


def test_inbuffer_init_ko():
    """Test if the exception is being properly raised when 'total' exceeds MAX_TOTAL_SIZE in InBuffer class."""
    with pytest.raises(exception.WazuhClusterError, match=r'.* 3050 .*'):
        cluster_common.InBuffer(total=cluster_common.MAX_TOTAL_SIZE + 1)


@patch('struct.unpack')
def test_inbuffer_get_info_from_header(unpack_mock):
    """Test if the information contained in a request's header is properly extracted."""

    unpack_mock.return_value = (0, 2048, b'pwd')

    assert isinstance(in_buffer.get_info_from_header(b"header", "hhl", 1), bytes)
    assert in_buffer.get_info_from_header(b"header", "hhl", 1) == b"eader"

    assert in_buffer.counter == 0
    assert in_buffer.total == 2048
    assert in_buffer.header_received is True
    # Test how the first part of the command is being taken as the command, while the second corresponds to the value.
    # If the flag value is the same as divide_flag, we will forward this value to the flag_divided attribute.
    assert in_buffer.cmd == b"pw"
    assert in_buffer.flag_divided == b"d"
    # Payload starts empty; memory is committed only as bytes arrive (lazy allocation).
    assert in_buffer.payload == bytearray()

    unpack_mock.return_value = (0, 2048, b'echo')
    in_buffer.get_info_from_header(b"header", "hhl", 1)
    # In this case the flag value is not equal to divide_flag, thus the flag_divided value will be the default one, b"".
    assert in_buffer.flag_divided == b""
    assert in_buffer.cmd == b"ech"


@patch('struct.unpack')
def test_inbuffer_get_info_from_header_zero_size_ok(unpack_mock):
    """Validate that zero-size payloads in header are accepted."""
    unpack_mock.return_value = (1, 0, b'echo')

    remaining_data = in_buffer.get_info_from_header(b"header", "hhl", 1)

    assert remaining_data == b"eader"
    assert in_buffer.counter == 1
    assert in_buffer.total == 0
    assert in_buffer.payload == bytearray(0)


@patch('struct.unpack')
def test_inbuffer_get_info_from_header_ko(unpack_mock):
    """Test if the exception is being properly raised when 'total' exceeds MAX_CHUNK_SIZE in InBuffer class."""
    unpack_mock.return_value = (0, cluster_common.MAX_TOTAL_SIZE + 1, b'pwd')

    with pytest.raises(exception.WazuhClusterError,
                       match=r'.*Header total size out of range.*'):
        in_buffer.get_info_from_header(b"header", "hhl", 1)


def test_inbuffer_receive_data():
    """Test if the data is being correctly added to the payload bytearray."""

    in_buffer.total = 2048
    in_buffer.received = 1024

    assert isinstance(in_buffer.receive_data(b"data"), bytes)
    assert in_buffer.received == 1028


def test_inbuffer_lazy_allocation():
    """Validate that get_info_from_header does not pre-allocate the full declared payload.

    A peer can declare any size up to MAX_TOTAL_SIZE.  Memory must only be
    committed as bytes actually arrive, so that a connection that sends only
    the 20-byte header cannot pin the full declared amount.
    """
    buf = cluster_common.InBuffer()
    # Simulate parsing a header that declares the maximum allowed payload size.
    with patch('struct.unpack', return_value=(1, cluster_common.MAX_TOTAL_SIZE, b'cmd---------')):
        buf.get_info_from_header(b'x' * 20, '!2I12s', 20)

    # Payload buffer must be empty immediately after header parsing — no pre-allocation.
    assert buf.total == cluster_common.MAX_TOTAL_SIZE
    assert len(buf.payload) == 0

    # After receiving some bytes the payload grows by exactly that amount.
    remaining = buf.receive_data(b'hello')
    assert len(buf.payload) == 5
    assert buf.received == 5
    assert remaining == b''


@pytest.mark.asyncio
async def test_handler_payload_deadline_fires():
    """Validate that a connection is closed if declared payload bytes never arrive.

    The deadline must fire after PRE_AUTH_PAYLOAD_TIMEOUT and call
    transport.close() so memory for the outstanding payload is released.
    """
    handler = cluster_common.Handler(fernet_key, cluster_items)
    transport_mock = Mock()
    handler.transport = transport_mock

    handler._start_payload_deadline()
    assert handler._payload_deadline is not None

    # Advance the event loop past the deadline.
    await asyncio.sleep(cluster_common.PRE_AUTH_PAYLOAD_TIMEOUT + 0.1)

    transport_mock.close.assert_called_once()
    # Timer handle is consumed once it fires.
    assert handler._payload_deadline is None


@pytest.mark.asyncio
async def test_handler_payload_deadline_cancelled_on_complete():
    """Validate that the deadline is cancelled once the full payload arrives."""
    handler = cluster_common.Handler(fernet_key, cluster_items)
    transport_mock = Mock()
    handler.transport = transport_mock

    handler._start_payload_deadline()
    assert handler._payload_deadline is not None

    handler._cancel_payload_deadline()
    assert handler._payload_deadline is None

    # Give the loop a turn — transport must not be closed.
    await asyncio.sleep(0)
    transport_mock.close.assert_not_called()


# Test SendStringTask methods

@patch("asyncio.create_task")
@patch("wazuh.core.cluster.common.SendStringTask.set_up_coro")
def test_sst_init(setup_coro_mock, create_task_mock):
    """Test the '__init__' method."""

    class TaskMock:

        def __init__(self):
            pass

        def add_done_callback(self):
            pass

    create_task_mock.return_value = TaskMock()

    with patch.object(TaskMock, "add_done_callback") as done_callback_mock:
        sst_task = cluster_common.SendStringTask(wazuh_common=cluster_common.WazuhCommon(), logger='')
        assert sst_task.logger == ''
        assert sst_task.task in sst_task.tasks_hard_reference
        assert isinstance(sst_task.wazuh_common, cluster_common.WazuhCommon)
        setup_coro_mock.assert_called_once()
        done_callback_mock.assert_called_once()


@patch("asyncio.create_task")
@patch("wazuh.core.cluster.common.SendStringTask.set_up_coro")
def test_sst_done_callback(setup_coro_mock, create_task_mock):
    """Test if this function is properly removing the finished tasks from the queue."""

    class TaskMock:

        def __init__(self):
            pass

        def add_done_callback(self):
            pass

        def cancelled(self):
            return False

        def exception(self):
            return Exception

    class WazuhCommon:

        def __init__(self):
            self.in_str = {b"010": b"123456789", b"011": b"123456789"}
            self.sync_tasks = {b"010": b"123456789", b"011": b"123456789"}

    create_task_mock.return_value = TaskMock()
    wazuh_common_mock = WazuhCommon()

    with patch.object(TaskMock, "add_done_callback"):
        logger = logging.getLogger('wazuh')
        with patch.object(logger, "error") as logger_mock:
            sst_task = cluster_common.SendStringTask(wazuh_common=wazuh_common_mock, logger=logger)
            assert sst_task.task in sst_task.tasks_hard_reference
            sst_task.done_callback()
            logger_mock.assert_called_once_with(Exception)
            assert sst_task.task not in sst_task.tasks_hard_reference


# Test ReceiveStringTask methods

@patch("asyncio.create_task")
@patch("wazuh.core.cluster.common.ReceiveStringTask.set_up_coro")
def test_rst_init(setup_coro_mock, create_task_mock):
    """Test the '__init__' method."""

    class TaskMock:

        def __init__(self):
            pass

        def add_done_callback(self):
            pass

    create_task_mock.return_value = TaskMock()

    with patch.object(TaskMock, "add_done_callback") as done_callback_mock:
        string_task = cluster_common.ReceiveStringTask(wazuh_common=cluster_common.WazuhCommon(), logger='',
                                                       info_type='testing', task_id=b"010")
        assert isinstance(string_task.wazuh_common, cluster_common.WazuhCommon)
        setup_coro_mock.assert_called_once()
        done_callback_mock.assert_called_once()
        assert string_task.info_type == 'testing'
        assert string_task.task_id == b"010"
        assert isinstance(string_task.task, TaskMock)


@pytest.mark.asyncio
@patch('logging.Logger')
async def test_rst_str_method(logger_mock, event_loop):
    """Test the proper output of the '__str__' method."""
    async def coro(task_id: str, data: str):
        return ''

    def return_coro():
        return coro

    with patch('wazuh.core.cluster.common.ReceiveStringTask.set_up_coro', side_effect = return_coro) as setup_coro_mock:
        string_task = cluster_common.ReceiveStringTask(cluster_common.WazuhCommon(), '', b"task", logger_mock)
        assert isinstance(string_task.__str__(), str)
        assert string_task.__str__() == "task"
        await string_task.coro('task', 'data' )


@patch('logging.Logger')
@patch('wazuh.core.cluster.common.WazuhCommon')
def test_rst_set_up_coro_ko(wazuh_common_mock, logger_mock):
    """Test if the exception is being properly raised when an Exception takes place."""

    with pytest.raises(NotImplementedError):
        cluster_common.ReceiveStringTask(wazuh_common_mock, logger_mock, b"task")


@patch("asyncio.create_task")
@patch("wazuh.core.cluster.common.ReceiveStringTask.set_up_coro")
def test_rst_done_callback(setup_coro_mock, create_task_mock):
    """Test if this function is properly removing the finished tasks from the queue."""

    class TaskMock:

        def __init__(self):
            pass

        def add_done_callback(self):
            pass

        def cancelled(self):
            return False

        def exception(self):
            return Exception

    class WazuhCommon:

        def __init__(self):
            self.in_str = {b"010": b"123456789", b"011": b"123456789"}
            self.sync_tasks = {b"010": b"123456789", b"011": b"123456789"}

    create_task_mock.return_value = TaskMock()
    wazuh_common_mock = WazuhCommon()

    with patch.object(TaskMock, "add_done_callback"):
        logger = logging.getLogger('wazuh')
        with patch.object(logger, "error") as logger_mock:
            string_task = cluster_common.ReceiveStringTask(wazuh_common=wazuh_common_mock, logger=logger,
                                                           info_type='agent-groups', task_id=b"010")
            string_task.done_callback()
            assert string_task.wazuh_common.in_str == {b"011": b"123456789"}
            assert string_task.wazuh_common.sync_tasks == {b"011": b"123456789"}
            logger_mock.assert_called_once_with(Exception, exc_info=False)


# Test ReceiveFileTask methods

@patch('asyncio.Event')
@patch("asyncio.create_task")
@patch.object(logging.getLogger("wazuh"), "error")
@patch("wazuh.core.cluster.common.ReceiveFileTask.set_up_coro")
@patch("wazuh.core.cluster.common.uuid4", return_value="e6c45993-b0ae-438f-8914-3b5175b2bbfd")
def test_rft_init(uuid_mock, setup_coro_mock, logger_mock, create_task_mock, event_mock):
    """Test the '__init__' method."""

    class TaskMock:

        def __init__(self):
            pass

        def add_done_callback(self):
            pass

    create_task_mock.return_value = TaskMock()

    with patch.object(TaskMock, "add_done_callback") as done_callback_mock:
        file_task = cluster_common.ReceiveFileTask(wazuh_common=cluster_common.WazuhCommon(), logger=logger_mock,
                                                   task_id=b"010")
        assert isinstance(file_task.wazuh_common, cluster_common.WazuhCommon)
        setup_coro_mock.assert_called_once()
        done_callback_mock.assert_called_once()
        assert file_task.logger == logger_mock
        assert file_task.task_id == "010"
        assert isinstance(file_task.task, TaskMock)
        event_mock.assert_called_once()
        file_task.filename = ""

        # Test if task_id is None
        string_task = cluster_common.ReceiveFileTask(wazuh_common=cluster_common.WazuhCommon(), logger=logger_mock,
                                                     task_id="")
        assert string_task.task_id == uuid_mock.return_value


@patch('asyncio.Event')
@patch('logging.Logger')
@patch("asyncio.create_task")
@patch("wazuh.core.cluster.common.ReceiveFileTask.set_up_coro")
def test_rft_str_method(set_up_coro_mock, create_task_mock, logger_mock, event_mock):
    """Test the '__str__' method."""

    class TaskMock:

        def __init__(self):
            pass

        def add_done_callback(self):
            pass

    create_task_mock.return_value = TaskMock()

    with patch.object(TaskMock, "add_done_callback"):
        file_task = cluster_common.ReceiveFileTask(wazuh_common=cluster_common.WazuhCommon(), logger=logger_mock,
                                                   task_id=b"010")
        assert isinstance(file_task.__str__(), str)


@patch('logging.Logger')
@patch('wazuh.core.cluster.common.WazuhCommon')
def test_rft_set_up_coro(wazuh_common_mock, logger_mock):
    """Test if the exception is being properly raised when an Exception takes place."""

    with pytest.raises(NotImplementedError):
        cluster_common.ReceiveFileTask(wazuh_common_mock, logger_mock, b"task")


@patch('asyncio.Event')
@patch("asyncio.create_task")
@patch("wazuh.core.cluster.common.ReceiveFileTask.set_up_coro")
def test_rft_done_callback(set_up_coro_mock, create_task_mock, event_mock):
    """Test if this function is properly removing the finished tasks from the queue."""

    class TaskMock:

        def __init__(self):
            pass

        def add_done_callback(self):
            pass

        @staticmethod
        def cancelled():
            return False

        @staticmethod
        def exception():
            return Exception

    class WazuhCommon:

        def __init__(self):
            self.sync_tasks = {"010": b"123456789", "011": b"123456789"}

    create_task_mock.return_value = TaskMock()
    wazuh_common_mock = WazuhCommon()

    with patch.object(TaskMock, "add_done_callback"):
        with patch.object(logging.getLogger('wazuh'), "error") as logger_mock:
            file_task = cluster_common.ReceiveFileTask(wazuh_common=wazuh_common_mock,
                                                       logger=logging.getLogger('wazuh'), task_id=b"010")
            file_task.done_callback()
            assert file_task.wazuh_common.sync_tasks == {"011": b"123456789"}
            logger_mock.assert_called_once_with(Exception, exc_info=False)


# Test Handler class methods

def test_handler_init():
    """Test the '__init__' method."""

    class LoggerMock:

        def __init__(self):
            pass

    with patch('wazuh.core.cluster.utils.context_tag', ContextVar('', default="")) as cv:
        handler = cluster_common.Handler(None, cluster_items)

        assert isinstance(handler.counter, int)
        assert handler.box == {}
        assert handler.div_msg_box == {}
        assert handler.cmd_len == 12
        assert handler.header_len == handler.cmd_len + 8
        assert handler.header_format == f'!2I{handler.cmd_len}s'
        assert handler.in_buffer == b''
        assert isinstance(handler.in_msg, cluster_common.InBuffer)
        assert handler.in_file == {}
        assert handler.in_str == {}
        assert handler.request_chunk == 5242880
        assert handler.cluster_key is None
        assert handler.local_nonce is None
        assert handler.send_fernet is None and handler.recv_fernet is None
        assert handler.send_seq == handler.recv_seq == 0
        assert handler.logger == logging.getLogger("wazuh")
        assert handler.tag == "Handler"
        assert handler.cluster_items == cluster_items
        assert handler.transport is None
        assert handler.interrupted_tasks == set()
        assert cv.get() == handler.tag

    # Check other logger and key behaviors: no session key exists before the handshake
    keyed = cluster_common.Handler(fernet_key, cluster_items)
    assert keyed.cluster_key == fernet_key.encode()
    assert keyed.send_fernet is None and keyed.recv_fernet is None
    assert isinstance(cluster_common.Handler(None, cluster_items, logger=LoggerMock()).logger, LoggerMock)


def test_handler_push():
    """Test if a message is being properly sent to peer."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    handler.transport = asyncio.WriteTransport
    with patch('asyncio.WriteTransport.write') as write_mock:
        handler.push(b"message")
        write_mock.assert_called_once_with(b"message")


def test_handler_next_counter():
    """Test if the counter is being properly increased."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    assert handler.next_counter() == (handler.counter + 1) % (2 ** 32) - 1


@patch('struct.pack', return_value=b"v1")
def test_handler_msg_build_ok(pack_mock):
    """Test if a message is being built with the right header and payload."""
    handler = established(cluster_common.Handler(fernet_key, cluster_items))

    # Test first if
    assert isinstance(handler.msg_build(b"command", 12345, b"data"), list)
    assert isinstance(handler.msg_build(b"command", 12345, b"data")[0], bytearray)

    # Test first else
    handler.header_len = 1
    handler.request_chunk = 20

    assert isinstance(handler.msg_build(b"command", 12345, b"000000000000000000000"), list)
    assert isinstance(handler.msg_build(b"command", 12345, b"data")[0], bytearray)

    # One sealed header per message plus one header per frame: 2 + 2 + (1 + 7 divided frames) + 2
    assert pack_mock.call_count == 14
    # Every built message consumes one sequence number
    assert handler.send_seq == 4


def test_handler_msg_build_ko():
    """Test the 'message_build' method and check if it is raising the exceptions properly."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with pytest.raises(exception.WazuhClusterError, match=r'.* 3024 .*'):
        handler.msg_build(b"much much longer command", 12345, b"data")


def test_handler_msg_parse():
    """Test if an incoming message is being properly parsed."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    # self.in_buffer is False
    assert handler.msg_parse() is False

    # Test nested if
    handler.in_buffer = struct.pack(handler.header_format, 1, 10, b"command")
    assert len(handler.in_buffer) >= handler.header_len
    assert handler.msg_parse() is True

    # Test nested else
    assert handler.in_msg.header_received is True
    handler.in_buffer = b"command"
    assert len(handler.in_buffer) < handler.header_len
    assert handler.msg_parse() is True


def test_handler_msg_parse_header_at_read_boundary():
    """Payload bytes that arrive after a read ending exactly at the header are taken as payload, not as a header."""
    handler = cluster_common.Handler(None, cluster_items)
    payload = b"P" * (handler.header_len + 5)
    message = struct.pack(handler.header_format, 1, len(payload), b"echo -------") + payload

    with patch.object(handler, 'dispatch') as dispatch_mock:
        handler.data_received(message[:handler.header_len])
        assert handler.in_msg.header_received is True and handler.in_msg.received == 0
        handler.data_received(message[handler.header_len:])

        dispatch_mock.assert_called_once_with(b"echo", 1, payload)


def test_handler_get_messages_ok():
    """Test the proper decryption of the received data and returns it in separate yields."""
    handler = cluster_common.Handler(fernet_key, cluster_items)
    yield_value = None

    with patch('wazuh.core.cluster.common.Handler._open', return_value="decrypted payload"):
        with patch('wazuh.core.cluster.common.Handler.msg_parse', return_value=True) as handler_mock:

            # Test if
            handler.in_msg.total = handler.in_msg.received
            for i in handler.get_messages():
                handler_mock.return_value = False
                yield_value = i
            assert yield_value == ('', 0, 'decrypted payload', b'')

            # Test else
            handler.in_msg.total = handler.in_msg.received + 10
            handler_mock.return_value = True
            for _ in handler.get_messages():
                handler_mock.return_value = False


@patch('wazuh.core.cluster.common.Handler.msg_parse', return_value=True)
@patch('cryptography.fernet.Fernet.decrypt', side_effect=cryptography.fernet.InvalidToken)
def test_handler_get_messages_ko(decrypt_mock, msg_parse_mock):
    """Test whether the exception were correctly raised."""
    handler = established(cluster_common.Handler(fernet_key, cluster_items))

    with pytest.raises(exception.WazuhClusterError, match=r'.* 3025 .*'):
        handler.in_msg.total = 0
        list(handler.get_messages())


@pytest.mark.asyncio
@patch('wazuh.core.cluster.common.Handler.push')
@patch('wazuh.core.cluster.common.Handler.next_counter', return_value=30)
@patch('wazuh.core.cluster.common.Handler.msg_build', return_value=["some", "messages"])
async def test_handler_send_request_ok(msg_build_mock, next_counter_mock, push_mock):
    """Test if a request is being properly sent."""

    async def delay():
        await asyncio.sleep(0.5)

    handler = cluster_common.Handler(fernet_key, cluster_items)

    with patch('wazuh.core.cluster.common.Response.read', return_value="some value") as read_mock:
        assert (await handler.send_request(b'some bytes', b'some data') == "some value")
        assert next_counter_mock.return_value not in handler.box
        read_mock.assert_awaited_once()

    handler.cluster_items['intervals']['communication']['timeout_cluster_request'] = 0.01
    with patch('wazuh.core.cluster.common.Response.read', side_effect=delay):
        with pytest.raises(exception.WazuhClusterError, match=r'\b3020\b'):
            await handler.send_request(b'some bytes', b'some data')
        read_mock.assert_awaited_once()
        assert handler.box[next_counter_mock.return_value] is None


    msg_build_mock.assert_called_with(b'some bytes', 30, b'some data')
    next_counter_mock.assert_called_with()

    push_mock.assert_called_with("messages")


@pytest.mark.asyncio
async def test_handler_send_request_ko():
    """Test the 'send_request' method proper exception raise."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with patch('wazuh.core.cluster.common.Handler.msg_build', side_effect=MemoryError):
        with pytest.raises(exception.WazuhClusterError, match=r'.* 3026 .*'):
            await handler.send_request(b'some bytes', b'some data')

    with pytest.raises(exception.WazuhClusterError, match=r'.* 3018 .*'):
        await handler.send_request(b'some bytes', b'some data')


def test_handler_data_received_max_concurrent_divided_msgs():
    """
    Validate that error 3051 is raised if the maximum number of
    concurrent divided messages is exceeded (DoS mitigation).
    """
    handler = established(cluster_common.Handler(fernet_key, cluster_items))

    handler.div_msg_box = {i: b"data" for i in range(cluster_common.MAX_CONCURRENT_DIVIDED_MSGS)}
    handler.logger = MagicMock()

    new_counter = 999
    with patch.object(handler, 'get_messages', return_value=[(b'cmd', new_counter, b'payload', cluster_common.InBuffer.divide_flag)]):
        with pytest.raises(cluster_common.WazuhClusterError, match=r'.* 3051 .*'):
            handler.data_received(b"raw_data_trigger")


def test_handler_data_received_payload_limit_warning():
    """
    Validate that if accumulating fragments exceeds MAX_TOTAL_SIZE,
    a warning is logged and the connection is closed (Error 3050).
    """
    handler = established(cluster_common.Handler(fernet_key, cluster_items))
    handler.transport = MagicMock()
    handler.logger = MagicMock()

    counter = 5
    handler.div_msg_box[counter] = b"A" * (cluster_common.MAX_TOTAL_SIZE - 5)

    payload_extra = b"B" * 10

    with patch.object(handler, 'get_messages', return_value=[(b'cmd', counter, payload_extra, cluster_common.InBuffer.divide_flag)]):
        handler.data_received(b"trigger")

        handler.logger.warning.assert_called()
        assert "Payload too large" in handler.logger.warning.call_args[0][0]

        handler.transport.close.assert_called_once()


def test_handler_msg_parse_updated():
    """Test to validate parsing with struct pack according to the Handler requirements."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    assert handler.msg_parse() is False

    handler.in_buffer = struct.pack(handler.header_format, 1, 10, b"command")
    assert len(handler.in_buffer) >= handler.header_len
    assert handler.msg_parse() is True


@pytest.mark.asyncio
@patch('wazuh.core.cluster.common.Handler.send_request')
async def test_handler_get_chunks_in_task_id(send_request_mock):
    """Test if all chunks are collected from task_id."""

    class TaskMock:
        def __init__(self):
            self.payload = b'{"Objective": "fix_behavior"}'

    handler = cluster_common.Handler(fernet_key, cluster_items)
    handler.in_str[b'17'] = TaskMock()
    assert await handler.get_chunks_in_task_id(task_id=b'17', error_command=b'') == {"Objective": "fix_behavior"}

    # Test KeyError
    with pytest.raises(exception.WazuhClusterError, match='.* 3035 .*'):
        await handler.get_chunks_in_task_id(task_id=b'18', error_command=b'test_error')

    send_request_mock.assert_called_with(
        command=b'test_error', data=b'error while trying to access string under task_id b\'18\'.')

    # Test ValueError
    send_request_mock.reset_mock()
    handler.in_str[b'17'].payload = b'{"Objective": \'fix_behavior"}'
    with pytest.raises(exception.WazuhClusterError, match='.* 3036 .*'):
        await handler.get_chunks_in_task_id(task_id=b'17', error_command=b'test_error')

    send_request_mock.assert_called_with(
        command=b'test_error', data=b'error while trying to load JSON: Expecting value: line 1 column 15 (char 14)')


@pytest.mark.asyncio
@patch('wazuh.core.cluster.common.Handler.send_request')
async def test_handler_update_chunks_wdb(send_request_mock):
    """Test that the received chunks are sent correctly to wdb."""

    class LoggerMock:
        """Auxiliary class."""

        def __init__(self):
            self._debug = []
            self._debug2 = []
            self._error = []

        def debug(self, data):
            """Auxiliary method."""
            self._debug.append(data)

        def debug2(self, data):
            """Auxiliary method."""
            self._debug2.append(data)

        def error(self, data):
            """Auxiliary method."""
            self._error.append(data)

    class ServerMock:
        def __init__(self, task_pool):
            self.task_pool = task_pool

    logger = LoggerMock()
    handler = cluster_common.Handler(fernet_key, cluster_items)
    handler.server = ServerMock(None)

    with patch('wazuh.core.cluster.common.send_data_to_wdb', new_callable=AsyncMock) as send_data_to_wdb_mock:
        with patch.object(LoggerMock, "debug") as logger_debug_mock:
            with patch.object(LoggerMock, "debug2") as logger_debug2_mock:
                with patch.object(LoggerMock, "error") as logger_error_mock:
                    send_data_to_wdb_mock.return_value = {
                        'total_updated': 0, 'errors_per_folder': {'key': 'value'}, 'generic_errors': ['ERR'],
                        'updated_chunks': 2, 'time_spent': 6,
                        'error_messages': {'chunks': [[0, 0], [1, 1]], 'others': ['other1', 'other2']}}
                    assert await handler.update_chunks_wdb(
                        data={'chunks': [0, 1, 2, 3, 4]}, info_type='agent-groups',
                        logger=logger, error_command=b'ERROR', timeout=10) == {'error_messages': [0, 1],
                                                                               'errors_per_folder': {'key': 'value'},
                                                                               'generic_errors': ['ERR'],
                                                                               'time_spent': 6,
                                                                               'total_updated': 0, 'updated_chunks': 2}
                    logger_debug_mock.assert_has_calls([call('2/5 chunks updated in wazuh-manager-db in 6.000s.')])
                    logger_debug2_mock.assert_has_calls([call('Chunk 1/5: 0'), call('Chunk 2/5: 1')])
                    logger_error_mock.assert_has_calls([call('other1'), call('other2'),
                                                        call('Wazuh-db response for chunk 1/5 was not "ok": 0'),
                                                        call('Wazuh-db response for chunk 2/5 was not "ok": 1')])

    # Test chunk errors logged with debug level when 'chunk_errors_as_debug' is enabled
    with patch('wazuh.core.cluster.common.send_data_to_wdb', new_callable=AsyncMock) as send_data_to_wdb_mock:
        with patch.object(LoggerMock, "debug") as logger_debug_mock:
            with patch.object(LoggerMock, "error") as logger_error_mock:
                send_data_to_wdb_mock.return_value = {
                    'updated_chunks': 2, 'time_spent': 6,
                    'error_messages': {'chunks': [[0, 0], [1, 1]], 'others': ['other1']}}
                await handler.update_chunks_wdb(
                    data={'chunks': [0, 1, 2, 3, 4]}, info_type='agent-groups', logger=logger,
                    error_command=b'ERROR', timeout=10, chunk_errors_as_debug=True)
                logger_debug_mock.assert_has_calls([call('Wazuh-db response for chunk 1/5 was not "ok": 0'),
                                                    call('Wazuh-db response for chunk 2/5 was not "ok": 1')])
                logger_error_mock.assert_called_once_with('other1')

    # Test Exception
    send_request_mock.reset_mock()
    error_message = 'error'
    with patch('wazuh.core.cluster.common.send_data_to_wdb', side_effect=Exception(error_message)):
        with pytest.raises(exception.WazuhClusterError,
                        match=r'.*Error 3037 - Error while processing Agent-info chunks: .*'):
            await handler.update_chunks_wdb(data={'chunks': [0, 1, 2, 3, 4]}, info_type='info',
                                            logger=logger, error_command=b'ERROR', timeout=10)

    send_request_mock.assert_has_calls(
        [call(command=b'ERROR',
              data=f'error processing info chunks in process pool: {error_message}'.encode())])


@pytest.mark.asyncio
@patch('os.path.exists', return_value=True)
@patch('builtins.open', mock_open(read_data=b'chunks'))
@patch('wazuh.core.cluster.common.Handler.send_request', return_value=b'some data')
async def test_handler_send_file_ok(send_request_mock, os_path_exists_mock):
    """Test if a file is being correctly sent to peer."""

    class MockHash:
        """Mock class."""

        def update(self, chunk=""):
            """Auxiliary method."""
            pass

        @staticmethod
        def digest():
            """Auxiliary method."""
            return b""

    handler = cluster_common.Handler(fernet_key, cluster_items)
    handler.request_chunk = 17
    handler.interrupted_tasks.add(b'abcd')

    with patch('hashlib.sha256', return_value=MockHash()):
        assert (await handler.send_file('some_file.txt', task_id=b'abcd') == 3)
        send_request_mock.assert_has_calls([call(command=b'file_upd', data=b'some_file.txt chu'),
                                            call(command=b'file_end', data=b'some_file.txt ')])
        assert send_request_mock.call_count == 3
        os_path_exists_mock.assert_called_once_with('some_file.txt')


@pytest.mark.asyncio
async def test_handler_send_file_ko():
    """Test the 'send_file' method exception raise."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with pytest.raises(exception.WazuhClusterError, match=r'.* 3034 .*'):
        await handler.send_file("some_file.txt")


@pytest.mark.asyncio
async def test_handler_send_string():
    """Test if a large string can be correctly sent to peer."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with patch('wazuh.core.cluster.common.Handler.send_request', return_value=b"some data"):
        assert (await handler.send_string(b"something") == b"some data")

    with patch('wazuh.core.cluster.common.Handler.send_request', side_effect=exception.WazuhClusterError(3020)):
        with patch.object(logging.getLogger("wazuh"), "error") as logger_mock:
            assert exception.WazuhClusterError(3020).message.encode() in await handler.send_string(b"something")
            logger_mock.assert_called_once_with(
                'There was an error while trying to send a string: Error 3020 - Timeout sending request',
                exc_info=False)

    # The peer refusing the string: send_request() returns the error, it does not raise it
    refusal = exception.WazuhClusterError(3000, extra_message="Requested size exceeds maximum allowed limit")
    with patch('wazuh.core.cluster.common.Handler.send_request', return_value=refusal) as send_request_mock:
        with patch.object(logging.getLogger("wazuh"), "error") as logger_mock:
            result = await handler.send_string(b"something")
    assert result.startswith(b'Error 3000') and b"Requested size exceeds maximum allowed limit" in result
    logger_mock.assert_called_once()
    assert [call.kwargs['command'] for call in send_request_mock.call_args_list] == [b'new_str', b'err_str']


def test_handler_get_manager():
    """Test if the exception is being properly raised."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with pytest.raises(NotImplementedError):
        handler.get_manager()


@pytest.mark.asyncio
async def test_handler_forward_dapi_response_ok():
    """Test if a response is being properly forwarded to the manager."""

    class ParentManager:
        def __init__(self) -> None:
            self.local_server = self.LocalServer()

        class LocalServer:
            def __init__(self) -> None:
                self.clients = {"client": self}

            @staticmethod
            async def send_string(data):
                return data

            @staticmethod
            async def send_request(data, res):
                return res

    handler = cluster_common.Handler(fernet_key, cluster_items)
    handler.in_str = {b"string_id": in_buffer, b"other_string": "some value"}
    mock_manager = ParentManager()

    with patch('wazuh.core.cluster.common.Handler.get_manager', return_value=mock_manager):
        await handler.forward_dapi_response(b"client string_id")
        assert handler.in_str == {b'other_string': 'some value'}


@pytest.mark.asyncio
async def test_handler_forward_dapi_response_ko():
    """Test the exceptions present in 'forward_dapi_response' method."""

    class ParentManager:
        def __init__(self) -> None:
            self.local_server = self.LocalServer()

        class LocalServer:
            def __init__(self) -> None:
                self.clients = {"client": self}

            @staticmethod
            async def send_string(data):
                return data

    handler = cluster_common.Handler(fernet_key, cluster_items)
    handler.in_str = {b"string_id": in_buffer, b"other_string": "some value"}
    mock_manager = ParentManager()

    with patch('wazuh.core.cluster.common.Handler.get_manager', return_value=mock_manager):
        # Mock the functions with the expected exceptions
        with patch.object(mock_manager.local_server, "send_string",
                          side_effect=exception.WazuhException(1001)) as send_string_mock:
            with patch.object(logging.getLogger('wazuh'), "error") as logger_mock:
                with patch('wazuh.core.cluster.common.Handler.send_request', return_value="some value"):
                    with patch('json.dumps', return_value="some value"):
                        await handler.forward_dapi_response(b"client string_id")
                        assert handler.in_str == {b'other_string': 'some value'}
                        logger_mock.assert_called_once_with(f"Error sending API response to local client: "
                                                            f"{exception.WazuhException(1001)}")

                        send_string_mock.side_effect = Exception
                        await handler.forward_dapi_response(b"client string_id")
                        logger_mock.assert_called_with("Error sending API response to local client: "
                                                       "b'string_id'")


@pytest.mark.asyncio
async def test_handler_forward_sendsync_response_ok():
    """Test if a 'sendsync' response is being properly forwarded from the master node."""

    class ParentManager:
        def __init__(self) -> None:
            self.local_server = self.LocalServer()

        class LocalServer:
            def __init__(self) -> None:
                self.clients = {"client": self}

            @staticmethod
            async def send_request(data, res):
                return res

    handler = cluster_common.Handler(fernet_key, cluster_items)
    handler.in_str = {b"string_id": in_buffer, b"other_string": "some value"}
    mock_manager = ParentManager()

    with patch('wazuh.core.cluster.common.Handler.get_manager', return_value=mock_manager):
        await handler.forward_sendsync_response(b"client string_id")
        assert handler.in_str == {b'other_string': 'some value'}


@pytest.mark.asyncio
@pytest.mark.parametrize('exception, expected_error', [
    (exception.WazuhException(1001), exception.WazuhException(1001)),
    (exception.WazuhClusterError(3020), None),
    (Exception('Test'), exception.WazuhClusterError(1000, extra_message='Test'))
])
async def test_handler_forward_sendsync_response_ko(exception, expected_error):
    """Test the exceptions present in 'forward_sendsync_response' method."""

    class ParentManager:
        def __init__(self) -> None:
            self.local_server = self.LocalServer()

        class LocalServer:
            def __init__(self) -> None:
                self.clients = {"client": self}

            @staticmethod
            async def send_request(data, res):
                return res

    handler = cluster_common.Handler(fernet_key, cluster_items)
    handler.in_str = {b"string_id": in_buffer, b"other_string": "some value"}
    mock_manager = ParentManager()

    with patch('wazuh.core.cluster.common.Handler.get_manager', return_value=mock_manager):
        # Mock the functions with the expected exceptions
        with patch.object(mock_manager.local_server, "send_request", side_effect=exception):
            with patch.object(logging.getLogger('wazuh'), "error") as logger_mock:
                with patch('wazuh.core.cluster.common.Handler.send_request',
                           return_value="some value") as send_request_mock:
                    await handler.forward_sendsync_response(b"client string_id")
                    assert handler.in_str == {b'other_string': 'some value'}

                    if expected_error:
                        logger_mock.assert_called_once_with(f"Error sending sendsync response to local client: "
                                                            f"{str(exception)}")
                        send_request_mock.assert_called_once_with(
                            b'sendsync_err',
                            json.dumps(expected_error, cls=cluster_common.WazuhJSONEncoder).encode()
                        )
                    else:
                        logger_mock.assert_not_called()


def test_handler_data_received_ok():
    """Test if the data received from other peers is being properly handled."""
    handler = established(cluster_common.Handler(fernet_key, cluster_items))

    # Test first if
    with patch('wazuh.core.cluster.common.Handler.get_messages', return_value=[(b"bytes1", 123, b"bytes2", b"d")]):
        # Test try
        handler.data_received(b"message")
        assert handler.div_msg_box[123] == b'bytes2'

        # Test except
        handler.div_msg_box = {123: bytearray(b"bytes")}
        handler.data_received(b"message")
        assert handler.div_msg_box[123] == b'bytesbytes2'

    # Test first else and first nested if
    with patch('wazuh.core.cluster.common.Handler.get_messages', return_value=[(b"bytes1", 123, b"bytes2", b"bytes3")]):
        with patch('wazuh.core.cluster.common.Handler._open', return_value="decrypted payload"):
            # Test second nested if and the else inside of it
            with patch('asyncio.WriteTransport.write') as write_mock:
                handler.box = {123: asyncio.WriteTransport}
                handler.data_received(b"message")
                write_mock.assert_called_once()

            # Test second nested if and the if inside of it
            handler.box = {123: None}
            handler.data_received(b"message")
            assert 123 not in handler.box

            # Test second nested else
            with patch('wazuh.core.cluster.common.Handler.dispatch') as dispatch_mock:
                handler.data_received(b"message")
                dispatch_mock.assert_called_once_with(b"bytes1", 123, b"bytes2")


def test_handler_data_received_ko():
    """Test that a message failing decryption closes the connection instead of being dispatched."""
    handler = established(cluster_common.Handler(fernet_key, cluster_items))
    wire(handler)

    with patch('wazuh.core.cluster.common.Handler.get_messages', return_value=[(b"bytes1", 123, b"bytes2", b"bytes3")]):
        with patch('cryptography.fernet.Fernet.decrypt', side_effect=cryptography.fernet.InvalidToken):
            with patch('wazuh.core.cluster.common.Handler.dispatch') as dispatch_mock:
                handler.div_msg_box = {123: bytearray(b"bytes")}
                handler.data_received(b"message")

                dispatch_mock.assert_not_called()
                handler.transport.close.assert_called_once()
                assert '3025' in handler.logger.error.call_args[0][0]
                # The reason is logged here, so the server's connection_lost does not log a second line.
                assert handler.close_reason_logged

    # Any other cluster error is still propagated
    with patch('wazuh.core.cluster.common.Handler.get_messages',
               side_effect=exception.WazuhClusterError(3024)):
        with pytest.raises(exception.WazuhClusterError, match=r'.* 3024 .*'):
            handler.data_received(b"message")


# Test the session protocol (docs/ref/security/cluster-model.md, "Transport Protection")

def test_handler_start_session_sends_preamble():
    """A keyed handler opens with its preamble and waits; a handler without key is established right away."""
    handler = cluster_common.Handler(fernet_key, cluster_items)
    written = wire(handler)
    with patch.object(handler, 'session_established') as established_mock:
        handler.start_session()
        established_mock.assert_not_called()

    assert written == [struct.pack(cluster_common.PREAMBLE_FORMAT, b'WZCP', 1, handler.local_nonce)]
    assert len(written[0]) == cluster_common.PREAMBLE_SIZE == 37

    local = cluster_common.Handler('', cluster_items)
    written = wire(local)
    with patch.object(local, 'session_established') as established_mock:
        local.start_session()
        established_mock.assert_called_once_with()
    assert written == []
    assert local.local_nonce is None


def test_handler_session_round_trip():
    """Messages of both directions, including divided ones, are delivered in order after the handshake."""
    connector, acceptor = connected_pair()
    assert connector.send_fernet is not None and acceptor.recv_fernet is not None

    # Commands whose header form differs from the name: trailing space, and the full 11 bytes
    acceptor.data_received(frames(connector, b'hello', 7, b'worker1'))
    acceptor.data_received(frames(connector, b'ok-m ', 8, b'pong'))
    acceptor.data_received(frames(connector, b'syn_i_w_m_e', 9, b'x'))

    # A divided message, fed one byte at a time: every frame header ends at a read boundary
    connector.request_chunk = acceptor.request_chunk = 64
    divided = frames(connector, b'sendsync', 10, b'B' * 500)
    assert len(divided) > connector.request_chunk
    for byte in divided:
        acceptor.data_received(bytes([byte]))

    assert acceptor.received == [(b'hello', 7, b'worker1'), (b'ok-m', 8, b'pong'), (b'syn_i_w_m_e', 9, b'x'),
                                 (b'sendsync', 10, b'B' * 500)]
    assert connector.send_seq == acceptor.recv_seq == 4

    # The other direction uses its own key and sequence
    connector.received = []
    connector.dispatch = lambda command, counter, payload: connector.received.append((command, counter, payload))
    connector.data_received(frames(acceptor, b'dapi', 3, b'request'))
    assert connector.received == [(b'dapi', 3, b'request')]
    acceptor.transport.close.assert_not_called()
    connector.transport.close.assert_not_called()


def test_handler_session_divided_before_handshake_refused():
    """A divided message from a peer that has not proven the key is refused at its first frame header."""
    connector, acceptor = connected_pair()
    connector.request_chunk = acceptor.request_chunk = 64
    divided = frames(connector, b'sendsync', 10, b'B' * 500)

    # Header of the first frame only: nothing of its payload has to arrive to be refused
    acceptor.data_received(divided[:acceptor.header_len])

    acceptor.transport.close.assert_called_once()
    assert '3063' in acceptor.logger.error.call_args[0][0]
    assert acceptor.div_msg_box == {}
    assert acceptor.received == []


def test_handler_session_large_undivided_before_handshake_refused():
    """A non-divided frame larger than a chunk, before the key is proven, is refused at its header: an
    unauthenticated peer cannot make the event loop buffer and decrypt a single large frame."""
    connector, acceptor = connected_pair()
    assert acceptor.recv_seq == 0

    header = struct.pack(acceptor.header_format, 8, cluster_common.MAX_CHUNK_SIZE + 1,
                         b'sendsync'.ljust(acceptor.cmd_len))
    acceptor.data_received(header)

    acceptor.transport.close.assert_called_once()
    assert '3063' in acceptor.logger.error.call_args[0][0]
    assert acceptor.div_msg_box == {}
    assert acceptor.received == []


def test_handler_session_divided_chunk_too_large_refused():
    """After the handshake, a divided frame declaring more than MAX_CHUNK_SIZE is refused at its header."""
    connector, acceptor = connected_pair()
    acceptor.data_received(frames(connector, b'hello', 7, b'worker1'))
    assert acceptor.recv_seq == 1

    header = struct.pack(acceptor.header_format, 8, cluster_common.MAX_CHUNK_SIZE + 1,
                         b'sendsync --' + cluster_common.InBuffer.divide_flag)
    acceptor.data_received(header)

    acceptor.transport.close.assert_called_once()
    assert '3063' in acceptor.logger.error.call_args[0][0]
    assert acceptor.div_msg_box == {}


def test_handler_session_divided_accumulated_in_place():
    """The chunks of a divided message are appended to one buffer, not copied into a new one per chunk."""
    connector, acceptor = connected_pair()
    acceptor.data_received(frames(connector, b'hello', 7, b'worker1'))
    connector.request_chunk = acceptor.request_chunk = 64
    divided = frames(connector, b'sendsync', 10, b'B' * 500)
    frame_len = connector.request_chunk

    acceptor.data_received(divided[:frame_len])
    buffer = acceptor.div_msg_box[10]
    assert isinstance(buffer, bytearray)
    acceptor.data_received(divided[frame_len:2 * frame_len])
    assert acceptor.div_msg_box[10] is buffer

    acceptor.data_received(divided[2 * frame_len:])
    assert acceptor.received[-1] == (b'sendsync', 10, b'B' * 500)
    assert acceptor.div_msg_box == {}


def test_handler_session_preamble_split_across_reads():
    """A preamble and the first frame may arrive in any split of reads."""
    connector, acceptor = ConnectorHandler(fernet_key, cluster_items), cluster_common.Handler(fernet_key, cluster_items)
    wire(connector)
    acceptor_sent = wire(acceptor)
    acceptor.received = []
    acceptor.dispatch = lambda command, counter, payload: acceptor.received.append((command, counter, payload))
    connector.start_session()
    acceptor.start_session()
    connector.data_received(acceptor_sent.pop())
    preamble = bytes(connector.transport.write.call_args_list[0][0][0])

    stream = preamble + frames(connector, b'echo', 1, b'ping')
    acceptor.data_received(stream[:10])
    assert acceptor.recv_fernet is None
    acceptor.data_received(stream[10:40])
    acceptor.data_received(stream[40:])
    assert acceptor.received == [(b'echo', 1, b'ping')]


@pytest.mark.parametrize('preamble', [
    struct.pack(cluster_common.PREAMBLE_FORMAT, b'XXXX', 1, bytes(32)),
    struct.pack(cluster_common.PREAMBLE_FORMAT, b'WZCP', 2, bytes(32)),
    # A peer that speaks the previous protocol starts with a frame header instead of a preamble
    struct.pack('!2I12s', 1, 200, b'hello ------') + b'A' * 17,
])
def test_handler_session_rejects_unknown_preamble(preamble):
    """A wrong magic or version closes the connection with 3063 before any frame is parsed."""
    handler = cluster_common.Handler(fernet_key, cluster_items)
    wire(handler)
    handler.start_session()
    with patch.object(handler, 'dispatch') as dispatch_mock:
        handler.data_received(preamble)

    dispatch_mock.assert_not_called()
    handler.transport.close.assert_called_once()
    assert '3063' in handler.logger.error.call_args[0][0]
    assert handler.recv_fernet is None


def test_handler_session_rejects_cross_connection_replay():
    """Frames captured from one connection do not decrypt on another one."""
    connector, _ = connected_pair()
    captured = frames(connector, b'hello', 1, b'worker1') + frames(connector, b'dapi', 2, b'delete agents')

    _, acceptor = connected_pair()
    acceptor.data_received(captured)

    assert acceptor.received == []
    acceptor.transport.close.assert_called_once()
    assert '3025' in acceptor.logger.error.call_args[0][0]


def test_handler_session_rejects_replay_within_connection():
    """Delivering a frame a second time on the same connection fails the sequence check."""
    connector, acceptor = connected_pair()
    message = frames(connector, b'dapi', 2, b'delete agents')
    acceptor.data_received(message)
    acceptor.data_received(message)

    assert acceptor.received == [(b'dapi', 2, b'delete agents')]
    acceptor.transport.close.assert_called_once()
    assert '3064' in acceptor.logger.error.call_args[0][0]


def test_handler_session_rejects_reordering():
    """A message delivered before the previous one fails the sequence check."""
    connector, acceptor = connected_pair()
    frames(connector, b'echo', 1, b'first')  # built (sequence 0) but never delivered
    second = frames(connector, b'echo', 2, b'second')
    acceptor.data_received(second)

    assert acceptor.received == []
    assert 'expected message 0, got 1' in acceptor.logger.error.call_args[0][0]


def test_handler_session_rejects_reflection():
    """A frame sent back to its sender does not decrypt, because each direction has its own key."""
    connector, acceptor = connected_pair()
    acceptor.data_received(frames(acceptor, b'dapi', 5, b'request'))

    assert acceptor.received == []
    assert '3025' in acceptor.logger.error.call_args[0][0]


@pytest.mark.parametrize('header', [
    struct.pack('!2I12s', 2, 0, b'sendsync ---'),   # relabelled command
    struct.pack('!2I12s', 99, 0, b'dapi -------'),  # relabelled counter
])
def test_handler_session_rejects_relabelled_header(header):
    """A valid token under another command or counter fails the sealed header check."""
    connector, acceptor = connected_pair()
    original = frames(connector, b'dapi', 2, b'request')
    token = original[connector.header_len:]
    relabelled = header[:4] + struct.pack('!I', len(token)) + header[8:] + token

    acceptor.data_received(relabelled)

    assert acceptor.received == []
    acceptor.transport.close.assert_called_once()
    assert 'header does not match the sealed header' in acceptor.logger.error.call_args[0][0]


def test_handler_session_rejects_truncated_sealed_header():
    """A token whose plaintext is shorter than the sealed header is rejected."""
    connector, acceptor = connected_pair()
    token = connector.send_fernet.encrypt(b'short')

    with pytest.raises(exception.WazuhClusterError, match=r'.* 3064 .*'):
        acceptor._open(token, 1, b'echo')


def test_handler_session_not_established():
    """A keyed handler neither builds nor opens a message before the handshake completes."""
    handler = cluster_common.Handler(fernet_key, cluster_items)
    with pytest.raises(exception.WazuhClusterError, match=r'.* 3063 .*'):
        handler.msg_build(b'hello', 1, b'worker1')
    with pytest.raises(exception.WazuhClusterError, match=r'.* 3063 .*'):
        handler._open(b'token', 1, b'hello')
    # A peer preamble cannot be accepted before ours is sent
    with pytest.raises(exception.WazuhClusterError, match=r'.* 3063 .*'):
        handler._establish_session(bytes(32))


def test_handler_session_failed_build_keeps_sequence():
    """A message whose frames could not be built does not consume a sequence number."""
    connector, acceptor = connected_pair()
    with patch('wazuh.core.cluster.common.bytearray', side_effect=MemoryError, create=True):
        with pytest.raises(MemoryError):
            connector.msg_build(b'echo', 1, b'lost')
    assert connector.send_seq == 0

    acceptor.data_received(frames(connector, b'echo', 2, b'kept'))
    assert acceptor.received == [(b'echo', 2, b'kept')]


def test_handler_session_keys_are_per_connection_and_direction():
    """Both ends derive the same keys for one connection; every connection and direction differs."""
    first_connector, first_acceptor = connected_pair()
    second_connector, _ = connected_pair()

    token = first_connector.send_fernet.encrypt(b'x')
    assert first_acceptor.recv_fernet.decrypt(token) == b'x'
    for other in (first_connector.recv_fernet, second_connector.send_fernet):
        with pytest.raises(cryptography.fernet.InvalidToken):
            other.decrypt(token)


def test_handler_without_key_stays_plaintext():
    """The local socket handler sends and parses frames with no preamble and no encryption."""
    sender, receiver = cluster_common.Handler('', cluster_items), cluster_common.Handler(None, cluster_items)
    message = frames(sender, b'dapi', 4, b'{"f": 1}')
    assert message.endswith(b'{"f": 1}')

    with patch.object(receiver, 'dispatch') as dispatch_mock:
        receiver.data_received(message)
        dispatch_mock.assert_called_once_with(b'dapi', 4, b'{"f": 1}')


@patch('wazuh.core.cluster.common.Handler.msg_build', return_value=["msg"])
@patch('wazuh.core.cluster.common.Handler.push')
@patch('wazuh.core.cluster.common.Handler.process_request', return_value=(b"command", b"payload"))
def test_handler_dispatch(process_request_mock, push_mock, msg_build_mock):
    """Test if a message is properly processed and a response is sent."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    # Test the first try and if
    handler.dispatch(b"command", 123, b"payload")
    process_request_mock.assert_called_once_with(b"command", b"payload")
    push_mock.assert_called_once_with("msg")
    msg_build_mock.assert_called_once_with(b"command", 123, b"payload")

    # Test the first except
    process_request_mock.side_effect = exception.WazuhException(1001)
    with patch.object(logging.getLogger('wazuh'), "error") as logger_mock:
        handler.dispatch(None, 123, b"payload")
        logger_mock.assert_called_with(f"Internal error processing request '{None}': {exception.WazuhException(1001)}")

        # Test the second except
        process_request_mock.side_effect = Exception
        handler.dispatch(None, 123, b"payload")
        logger_mock.assert_called_with(f"Unhandled error processing request '{None}': ", exc_info=True)


def test_handler_close():
    """Test if the connection is properly closed."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    class TransportMock:

        def __init__(self):
            pass

        @staticmethod
        def close(self):
            pass

    handler.transport = TransportMock()

    with patch.object(TransportMock, "close") as close_mock:
        handler.close()
        close_mock.assert_called_once()


def test_handler_process_request():
    """Check if request commands are correctly defined."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with patch('wazuh.core.cluster.common.Handler.echo') as echo_mock:
        handler.process_request(b"echo", b"data")
        echo_mock.assert_called_once_with(b"data")
    with patch('wazuh.core.cluster.common.Handler.receive_file') as receive_file_mock:
        handler.process_request(b"new_file", b"data")
        receive_file_mock.assert_called_once_with(b"data")
    with patch('wazuh.core.cluster.common.Handler.receive_str') as receive_str_mock:
        handler.process_request(b"new_str", b"data")
        receive_str_mock.assert_called_once_with(b"data")
    with patch('wazuh.core.cluster.common.Handler.update_file') as update_file_mock:
        handler.process_request(b"file_upd", b"data")
        update_file_mock.assert_called_once_with(b"data")
    with patch('wazuh.core.cluster.common.Handler.str_upd') as str_upd_mock:
        handler.process_request(b"str_upd", b"data")
        str_upd_mock.assert_called_once_with(b"data")
    with patch('wazuh.core.cluster.common.Handler.process_error_str') as process_error_str_mock:
        handler.process_request(b"err_str", b"data")
        process_error_str_mock.assert_called_once_with(b"data")
    with patch('wazuh.core.cluster.common.Handler.end_file') as end_file_mock:
        handler.process_request(b"file_end", b"data")
        end_file_mock.assert_called_once_with(b"data")
    with patch('wazuh.core.cluster.common.Handler.cancel_task') as cancel_task_mock:
        handler.process_request(b"cancel_task", b"data")
        cancel_task_mock.assert_called_once_with(b"data")
    with patch('wazuh.core.cluster.common.Handler.process_dapi_error') as process_dapi_err_mock:
        handler.process_request(b"dapi_err", b"dapi_client error_msg")
        process_dapi_err_mock.assert_called_once_with(b"dapi_client error_msg")
    with patch('wazuh.core.cluster.common.Handler.process_unknown_cmd') as process_unknown_cmd_mock:
        handler.process_request(b"something random", b"data")
        process_unknown_cmd_mock.assert_called_once_with(b"something random")


def test_handler_process_response():
    """Check if response commands are correctly defined."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    assert handler.process_response(b'ok', b"payload") == b"payload"

    with patch('wazuh.core.cluster.common.Handler.process_error_from_peer', return_value=b"payload"):
        assert handler.process_response(b"err", b"payload") == b"payload"

    assert handler.process_response(b"command", b"payload") == b"Unkown response command received: command"


def test_handler_echo():
    """Test if response command to 'echo' are defined."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    assert handler.echo(b"data") == (b"ok", b"data")


def test_handler_receive_file():
    """Test if a descriptor file is created for an incoming file."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    path = b"/queue/cluster/testfile"

    with patch('wazuh.core.cluster.common.os.open', return_value=3) as open_mock, \
            patch('wazuh.core.cluster.common.os.fdopen') as fdopen_mock:
        assert handler.receive_file(path) == (b"ok ", b"Ready to receive new file")
    assert open_mock.call_args.args[1] & os.O_NOFOLLOW
    fdopen_mock.assert_called_once_with(3, "wb")
    assert "fd" in handler.in_file[path]
    assert handler.in_file[path]["fd"] == fdopen_mock.return_value
    assert "checksum" in handler.in_file[path]
    assert isinstance(handler.in_file[path]["checksum"], _hashlib.HASH)


def test_handler_receive_file_rejects_invalid_and_disallowed_paths():
    """Ensure receive_file rejects invalid paths and writes outside allowed cluster directories."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    # Disallowed path (attempt to write into /etc)
    assert handler.receive_file(b"/etc/wazuh-manager.conf") == (b"err", b"Write path not allowed")


def test_handler_receive_file_refuses_link(tmp_path):
    """Check that a destination turned into a symbolic link is refused and its target left untouched."""
    handler = cluster_common.Handler(fernet_key, cluster_items)
    cluster_dir = tmp_path / "queue" / "cluster"
    cluster_dir.mkdir(parents=True)
    target = tmp_path / "target"
    target.write_bytes(b"original")
    (cluster_dir / "testfile").symlink_to(target)
    path = b"/queue/cluster/testfile"

    # realpath returning the link itself stands for a link swapped in after the path check.
    with patch('wazuh.core.cluster.common.common.WAZUH_PATH', str(tmp_path)), \
            patch('wazuh.core.cluster.common._ALLOWED_PREFIXES', (str(cluster_dir),)), \
            patch('wazuh.core.cluster.common.os.path.realpath', side_effect=lambda p: p):
        result, _ = handler.receive_file(path)

    assert result == b"err"
    assert path not in handler.in_file
    assert target.read_bytes() == b"original"


def test_handler_update_file():
    """Test if a file's content is being updated."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with patch('builtins.open'):
        with open(os.path.join(os.getcwd(), "no_file.txt")) as f:
            handler.in_file = {b"filepath": {"fd": f, "checksum": hashlib.sha256()}}
            assert handler.update_file(b"filepath data") == (b"ok", b"File updated")


def test_handler_end_file():
    """Test if a file descriptor is closed and MD5 checked."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    class ChecksumMock:

        def __init__(self):
            pass

        @staticmethod
        def digest():
            return b"checksum"

    with patch('builtins.open'):
        with open(os.path.join(os.getcwd(), "no_file.txt")) as f:
            handler.in_file = {b"name": {"fd": f, "checksum": ChecksumMock(), "path": "/full/path"}}
            # Test the first condition
            assert handler.end_file(b"name checksum") == (b"ok", b"File received correctly")
            assert handler.received_files == {"/full/path"}

            handler.in_file = {b"name": {"fd": f, "checksum": hashlib.sha256(), "path": "/other/path"}}
            # Test the second condition
            assert handler.end_file(b"name checksum") == (b"err",
                                                          b"File wasn't correctly received. Checksums aren't equal.")
            assert handler.received_files == {"/full/path"}


@pytest.mark.parametrize('task_name', [
    'abcd', 'None'
])
@patch('json.loads')
def test_handler_cancel_task(json_loads_mock, task_name):
    """Test if task_id is added to handler.interrupted_tasks when cancel_task() is executed."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    assert handler.cancel_task(f'{task_name} error_details'.encode()) == (b'ok', b'Request received correctly')
    json_loads_mock.assert_called_once_with(b'error_details', object_hook=ANY)
    if task_name != 'None':
        assert b'abcd' in handler.interrupted_tasks
    else:
        assert b'abcd' not in handler.interrupted_tasks


def test_handler_receive_str():
    """Test if a bytearray is created with the string size."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    reply, name = handler.receive_str(b"10")
    assert reply == b"ok"
    assert isinstance(name, bytes)
    assert isinstance(handler.in_str[list(handler.in_str.keys())[0]], cluster_common.InBuffer)


def test_handler_receive_str_ko():
    """Test if the proper error message is being returned when requested size exceeds maximum allowed limit."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    reply, name = handler.receive_str(str(cluster_common.MAX_TOTAL_SIZE + 1).encode())
    # `err`, the command the sender takes as a refusal
    assert reply == b"err"
    assert name == b"Requested size exceeds maximum allowed limit"
    assert handler.in_str == {}


def test_handler_receive_str_limit():
    """Past the limit of strings in progress, the oldest one makes room for the new one."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with patch('wazuh.core.cluster.common.MAX_INCOMING_STRINGS', 3):
        names = [handler.receive_str(b"10")[1] for _ in range(3)]
        assert list(handler.in_str) == names

        reply, newest = handler.receive_str(b"10")
        assert reply == b"ok"
        assert list(handler.in_str) == names[1:] + [newest]


@pytest.fixture
def cluster_dir(tmp_path):
    """A queue/cluster directory of its own for the handlers that receive files."""
    directory = tmp_path / "queue" / "cluster"
    directory.mkdir(parents=True)
    with patch('wazuh.core.cluster.common.common.WAZUH_PATH', str(tmp_path)), \
            patch('wazuh.core.cluster.common._ALLOWED_PREFIXES', (str(directory),)), \
            patch('wazuh.core.cluster.common._incoming_file_paths', set()):
        yield directory


def test_handler_end_file_wrong_checksum_removes_the_file(cluster_dir):
    """A file whose checksum does not match is closed and removed, and its path can be received again."""
    handler = cluster_common.Handler(fernet_key, cluster_items)
    name = b"/queue/cluster/node/archive.zip"
    (cluster_dir / "node").mkdir()

    assert handler.receive_file(name)[0] == b"ok "
    assert handler.update_file(name + b" content") == (b"ok", b"File updated")
    descriptor = handler.in_file[name]["fd"]

    assert handler.end_file(name + b" not the checksum")[0] == b"err"
    assert descriptor.closed
    assert not (cluster_dir / "node" / "archive.zip").exists()
    assert handler.in_file == {} and handler.received_files == set()
    assert cluster_common._incoming_file_paths == set()

    # And a transfer that ends well keeps the file
    assert handler.receive_file(name)[0] == b"ok "
    handler.update_file(name + b" content")
    assert handler.end_file(name + b" " + hashlib.sha256(b"content").digest())[0] == b"ok"
    assert (cluster_dir / "node" / "archive.zip").read_bytes() == b"content"
    assert handler.received_files == {str(cluster_dir / "node" / "archive.zip")}
    # The path stays taken until a command claims the file
    assert cluster_common._incoming_file_paths == {str(cluster_dir / "node" / "archive.zip")}


def test_handler_receive_file_one_transfer_per_path(cluster_dir):
    """A path being received is not opened by another connection, which would empty it under the transfer."""
    first = cluster_common.Handler(fernet_key, cluster_items)
    second = cluster_common.Handler(fernet_key, cluster_items)
    name = b"/queue/cluster/archive.zip"

    assert first.receive_file(name)[0] == b"ok "
    first.update_file(name + b" content")
    first.in_file[name]["fd"].flush()

    assert second.receive_file(name) == (b"err", b"File is already being received")
    assert second.in_file == {}
    assert (cluster_dir / "archive.zip").read_bytes() == b"content"

    # The same name again on the same connection starts the transfer over
    previous = first.in_file[name]["fd"]
    assert first.receive_file(name)[0] == b"ok "
    assert previous.closed
    assert (cluster_dir / "archive.zip").read_bytes() == b""

    # Received whole and not claimed yet, the file still belongs to the first connection: another one that
    # opened the path would have its file removed when the first connection is lost.
    first.update_file(name + b" whole")
    assert first.end_file(name + b" " + hashlib.sha256(b"whole").digest())[0] == b"ok"
    assert second.receive_file(name) == (b"err", b"File is already being received")
    assert (cluster_dir / "archive.zip").read_bytes() == b"whole"

    # The connection that holds it may send it again
    assert first.receive_file(name)[0] == b"ok "
    assert first.received_files == set()
    assert first.end_file(name + b" " + hashlib.sha256(b"").digest())[0] == b"ok"

    # Once the first connection is lost, the path is free for anyone, and losing it removes nothing of theirs
    first.discard_incoming_transfers()
    assert not (cluster_dir / "archive.zip").exists()
    assert second.receive_file(name)[0] == b"ok "
    second.update_file(name + b" theirs")
    first.discard_incoming_transfers()
    assert second.end_file(name + b" " + hashlib.sha256(b"theirs").digest())[0] == b"ok"
    assert (cluster_dir / "archive.zip").read_bytes() == b"theirs"
    second.discard_incoming_transfers()


def test_handler_receive_file_limit(cluster_dir):
    """Past the limit of files in progress, the oldest one is given up to make room for the new one."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with patch('wazuh.core.cluster.common.MAX_INCOMING_FILES', 2):
        for name in (b"/queue/cluster/a", b"/queue/cluster/b"):
            assert handler.receive_file(name)[0] == b"ok "
        oldest = handler.in_file[b"/queue/cluster/a"]["fd"]

        assert handler.receive_file(b"/queue/cluster/c")[0] == b"ok "

    assert list(handler.in_file) == [b"/queue/cluster/b", b"/queue/cluster/c"]
    assert oldest.closed
    assert not (cluster_dir / "a").exists()
    assert cluster_common._incoming_file_paths == {str(cluster_dir / "b"), str(cluster_dir / "c")}
    handler.discard_incoming_transfers()


def test_handler_discard_incoming_transfers(cluster_dir):
    """A lost connection leaves no descriptor open, no partial file, no path taken and no string."""
    handler = cluster_common.Handler(fernet_key, cluster_items)
    names = (b"/queue/cluster/a", b"/queue/cluster/b")
    for name in names:
        assert handler.receive_file(name)[0] == b"ok "
        handler.update_file(name + b" partial")
    descriptors = [handler.in_file[name]["fd"] for name in names]
    handler.receive_str(b"10")
    handler.received_files.add(str(cluster_dir / "complete"))

    handler.discard_incoming_transfers()

    assert all(descriptor.closed for descriptor in descriptors)
    assert list(cluster_dir.iterdir()) == []
    assert handler.in_file == {} and handler.in_str == {} and handler.received_files == set()
    assert cluster_common._incoming_file_paths == set()

    # Nothing left to do a second time
    handler.discard_incoming_transfers()


def test_handler_discard_incoming_transfers_removes_unclaimed_files(cluster_dir):
    """A file received whole that no command claimed before the connection was lost is removed too."""
    handler = cluster_common.Handler(fernet_key, cluster_items)
    name = b"/queue/cluster/complete.zip"
    assert handler.receive_file(name)[0] == b"ok "
    handler.update_file(name + b" content")
    assert handler.end_file(name + b" " + hashlib.sha256(b"content").digest())[0] == b"ok"
    assert (cluster_dir / "complete.zip").exists()

    handler.discard_incoming_transfers()

    assert not (cluster_dir / "complete.zip").exists()
    assert handler.received_files == set()


def test_handler_unknown_transfer_is_answered_not_raised():
    """A chunk or an end for a transfer that is not in progress (given up, or never started) is an `err` answer."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    assert handler.update_file(b"/queue/cluster/gone data") == (b"err", b"File is not being received")
    assert handler.end_file(b"/queue/cluster/gone checksum") == (b"err", b"File is not being received")
    assert handler.str_upd(b"12345 data") == (b"err", b"String is not being received")


def test_handler_str_upd():
    """Test if a string content is updated."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with patch('wazuh.core.cluster.common.InBuffer.receive_data'):
        handler.in_str = {b"string_id": in_buffer}
        assert handler.str_upd(b"string_id data") == (b"ok", b"String updated")


def test_handler_process_error_str():
    """Test if an item is being deleted from self.in_str."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    # Test no conditioned return
    assert handler.process_error_str(b"120") == (b'ok', b'None')
    assert handler.in_str == {}

    # Test return inside loop and condition
    local_in_buffer = cluster_common.InBuffer()
    handler.in_str = {b"string_id": local_in_buffer}
    assert handler.process_error_str(b"0") == (b'ok', b'string_id')
    assert handler.in_str == {}


def test_handler_process_unknown_cmd():
    """Test if a message is defined when an unknown command is received."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    assert handler.process_unknown_cmd(b"unknown") == (b'err', "unknown command 'b'unknown''".encode())


def test_handler_process_dapi_error():
    """Test if 'dapi_err' command is properly handled in 'process_dapi_error'."""

    handler = cluster_common.Handler(fernet_key, cluster_items)

    class ClientsMock:
        """Auxiliary class."""

        def send_request(self, command, error_msg):
            pass

    class LocalServerDapiMock:
        """Auxiliary class."""

        def __init__(self):
            self.clients = {"dapi_client": ClientsMock()}

    class ManagerMock:
        """Auxiliary class."""

        def __init__(self):
            self.local_server = LocalServerDapiMock()

    with patch("asyncio.create_task", return_value=b"ok") as create_task_mock:
        handler.server = ManagerMock()
        with patch.object(ClientsMock, "send_request") as send_request_mock:
            handler.process_dapi_error(b"dapi_client error_msg")
            send_request_mock.assert_called_once_with(b"dapi_err", b"error_msg")
            create_task_mock.assert_called_once()


def test_handler_process_dapi_error_ko():
    """Test the correct exception raise at method 'process_dapi_error'."""

    class ClientsMock:
        """Auxiliary class."""

        def send_request(self, command, error_msg):
            pass

    class LocalServerDapiMock:
        """Auxiliary class."""

        def __init__(self):
            self.clients = {"not_data": ClientsMock()}

    class ManagerMock:
        """Auxiliary class."""

        def __init__(self):
            self.local_server = LocalServerDapiMock()

    handler = cluster_common.Handler(fernet_key, cluster_items)
    with pytest.raises(exception.WazuhClusterError, match=r".* 3032 .*"):
        handler.server = ManagerMock()
        handler.process_dapi_error(data=b"data 2")

    with pytest.raises(exception.WazuhClusterError, match=r".* 3025 .*"):
        with patch("asyncio.create_task", side_effect=exception.WazuhClusterError(1001)):
            handler.server = ManagerMock()
            handler.server.local_server.clients = {"data": ClientsMock()}
            handler.process_dapi_error(data=b"data 2")


def test_handler_process_error_from_peer():
    """Test if errors in requests are properly handled."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    with patch('json.loads', return_value="some value"):
        assert handler.process_error_from_peer(b"data to decode") == "some value"

    assert isinstance(handler.process_error_from_peer(b"data to decode"), exception.WazuhClusterError)


def test_handler_setup_task_logger():
    """Test if a logger is being defined."""
    handler = cluster_common.Handler(fernet_key, cluster_items)

    class TaskLoggerMock:
        def __init__(self):
            pass

        @staticmethod
        def addFilter(info):
            pass

    with patch.object(logging.getLogger("wazuh"), "getChild", return_value=TaskLoggerMock()) as get_child_mock:
        with patch.object(TaskLoggerMock, "addFilter") as add_filter_mock:
            handler.setup_task_logger("task_tag")
            get_child_mock.assert_called_once_with("task_tag")
            add_filter_mock.assert_called_once()
            assert isinstance(handler.setup_task_logger("task_tag"), TaskLoggerMock)


@pytest.mark.asyncio
async def test_handler_wait_for_file():
    """Check if wait_for is called with expected parameters.

       The implementation is complex because asyncio.wait_for is patched.
       Handler.wait_for_file and and unlocking coroutine are run using asyncio.gather
       The unlocking coroutine waits 0.5 seconds, while the timeout is set to 10 seconds
       The test must not raise any exception.
       '"""

    async def unlock_file(event: asyncio.Event):
        await asyncio.sleep(0.5)
        event.set()

    file_event = asyncio.Event()
    handler = cluster_common.Handler(fernet_key, cluster_items)
    handler.cluster_items['intervals']['communication']['timeout_receiving_file'] = 10
    await asyncio.gather(handler.wait_for_file(file_event, 'test'), unlock_file(file_event))

@pytest.mark.asyncio
@patch('wazuh.core.cluster.common.Handler.send_request')
async def test_handler_wait_for_file_ko(send_request_mock):
    """Check if expected exception is raised.
        Condition 1: when event.wait() exceeds the timeout, WazuhClusterError 3039 is raised
        Condition 2: when any other exception occurs, WazuhClusterError 3040  is raised"""

    async def delay():
        await asyncio.sleep(0.5)

    send_request_mock.return_value = ''
    handler = cluster_common.Handler(fernet_key, cluster_items)
    handler.cluster_items['intervals']['communication']['timeout_receiving_file'] = 0.4
    file_event = AsyncMock()
    with pytest.raises(exception.WazuhClusterError, match=r'.* 3039 .*'):
        with patch.object(file_event, 'wait', side_effect = delay):
            await handler.wait_for_file(file_event, 'test')
    send_request_mock.assert_called_once_with(command=b'cancel_task', data=ANY)

    with pytest.raises(exception.WazuhClusterError, match=r".* 3040 .*"):
        with patch.object(file_event, 'wait', side_effect = Exception('any')):
            await handler.wait_for_file(file_event, "task_id")
    send_request_mock.assert_called_with(command=b'cancel_task', data=ANY)


# Test 'WazuhCommon' class methods

def test_wazuh_common_init():
    """Test the '__init__' method correct functioning."""

    wazuh_common_test = cluster_common.WazuhCommon()
    assert wazuh_common_test.sync_tasks == {}


@pytest.mark.asyncio
@patch("wazuh.core.cluster.common.AsyncWazuhDBConnection", return_value=AsyncMock())
async def test_wazuh_common_recalculate_group_hash(asyncwazuhdbconnection_mock):
    class LoggerMock:
        """Auxiliary class."""

        def __init__(self):
            self._debug = []

        def debug(self, data):
            """Auxiliary method."""
            self._debug.append(data)

    logger = LoggerMock()
    await wazuh_common.recalculate_group_hash(logger)
    assert logger._debug == ['Recalculating agent-group hash.']


@pytest.mark.asyncio
@patch("wazuh.core.cluster.common.AsyncWazuhDBConnection")
async def test_wazuh_common_recalculate_group_hash_ko(asyncwazuhdbconnection_mock):
    class LoggerMock:
        """Auxiliary class."""

        def __init__(self):
            self._warning = []
            self._debug = []

        def debug(self, data):
            """Auxiliary method."""
            self._debug.append(data)

        def warning(self, data):
            """Auxiliary method."""
            self._warning.append(data)

    logger = LoggerMock()
    asyncwazuhdbconnection_mock.side_effect = [exception.WazuhInternalError(2007), exception.WazuhError(2003)]

    await wazuh_common.recalculate_group_hash(logger)
    assert logger._debug == ['Recalculating agent-group hash.']
    assert logger._warning == ['Error 2007 executing recalculate agent-group hash command: '
                               'Error retrieving data from Wazuh DB']

    logger = LoggerMock()
    await wazuh_common.recalculate_group_hash(logger)
    assert logger._debug == ['Recalculating agent-group hash.']
    assert logger._warning == ['Error 2003 executing recalculate agent-group hash command: Error in wazuhdb request']

def test_wazuh_common_get_logger():
    """Check if a Logger object is properly returned."""

    with pytest.raises(NotImplementedError):
        wazuh_common.get_logger()


def test_wazuh_common_setup_send_info():
    """Check if SendTaskClass class is created and returned."""

    class MyTaskMock:

        def __init__(self) -> None:
            self.task_id = "key"

    my_task = MyTaskMock()
    mock_object = MagicMock(return_value=my_task)

    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        first_output, second_output = wazuh_common.setup_send_info(mock_object)
        assert first_output == b'ok'
        assert isinstance(second_output, bytes)


def test_wazuh_common_setup_receive_file():
    """Check if ReceiveFileTask class is created and added to the task dictionary."""

    class MyTaskMock:

        def __init__(self) -> None:
            self.task_id = "key"

    my_task = MyTaskMock()
    mock_object = MagicMock(return_value=my_task)

    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        first_output, second_output = wazuh_common.setup_receive_file(mock_object)
        assert first_output == b'ok'
        assert isinstance(second_output, bytes)
        assert MyTaskMock().task_id in wazuh_common.sync_tasks
        assert isinstance(wazuh_common.sync_tasks[MyTaskMock().task_id], MyTaskMock)


@patch('wazuh.core.cluster.common.WazuhCommon')
@patch('logging.Logger')
def test_wazuh_common_end_receiving_file_ok(logger_mock, wazuh_common_mock):
    """Check if the full path to the received file is properly stored and availability is notified."""

    with patch('wazuh.core.cluster.common.ReceiveFileTask.set_up_coro'):
        with patch('asyncio.create_task'):
            file_task = cluster_common.ReceiveFileTask(wazuh_common_mock, logger_mock, b"task")

    received = os.path.join(common.WAZUH_PATH, "queue/cluster/filepath")
    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        wazuh_common.sync_tasks = {'task_ID': file_task}
        wazuh_common.received_files = {received}
        cluster_common._incoming_file_paths.add(received)
        # Use a path within queue/cluster to pass validation
        assert wazuh_common.end_receiving_file("task_ID queue/cluster/filepath") == (b'ok', b'File correctly received')
        assert isinstance(wazuh_common.sync_tasks["task_ID"], cluster_common.ReceiveFileTask)
        assert wazuh_common.sync_tasks["task_ID"].filename == received
        # The path can be claimed once, and claiming it frees the path for another transfer
        assert wazuh_common.received_files == set()
        assert received not in cluster_common._incoming_file_paths


@pytest.mark.parametrize('filename', ['queue/cluster/c-internal.sock', 'queue/cluster/other-node/integrity.zip'])
def test_wazuh_common_end_receiving_file_not_received(filename):
    """Check that a path under the allowed prefix is rejected when no transfer for it completed."""

    task = MagicMock(filename='')
    wazuh_common.sync_tasks = {'task_ID': task}
    wazuh_common.received_files = {os.path.join(common.WAZUH_PATH, 'queue/cluster/task_ID.zip')}
    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        with pytest.raises(exception.WazuhClusterError, match=r'.* 3027 .*'):
            wazuh_common.end_receiving_file(f"task_ID {filename}")

    assert task.filename == ''
    task.received_information.set.assert_not_called()


def test_wazuh_common_end_receiving_file_ko():
    """Test the 'end_receiving_file' correct functioning in a failure scenario."""

    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        with pytest.raises(exception.WazuhClusterError, match=r'.* 3027 .*'):
            wazuh_common.end_receiving_file("not_task_ID queue/cluster/filepath")


@patch('json.loads')
def test_wazuh_common_error_receiving_file_ok(json_loads_mock):
    """Check how error are handled by peer in the sent file process."""

    json_loads_mock.return_value = Exception("error_details")
    with patch('os.path.exists', return_value=True):
        with patch('os.remove'):
            # Test first condition and its nested condition
            assert wazuh_common.error_receiving_file("task_ID error_details") == (b'ok', b'Error received')

    # Test second condition
    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        assert wazuh_common.error_receiving_file("not_task_ID error_details") == (b'ok', b'Error received')


def test_wazuh_common_error_receiving_file_ko():
    """Test the 'error_receiving_file' when removing the received file fails."""

    task = MagicMock(filename='/received/file')
    wazuh_common.sync_tasks = {'task_ID': task}
    with patch('json.loads', return_value=Exception("error_details")):
        with patch('os.path.exists', return_value=True):
            with patch('os.remove', side_effect=Exception) as remove_mock:
                with patch('wazuh.core.cluster.common.WazuhCommon.get_logger') as logger_mock:
                    assert wazuh_common.error_receiving_file("task_ID error_details") == (b'ok', b'Error received')

    remove_mock.assert_called_once_with('/received/file')
    logger_mock.return_value.error.assert_called_once()
    assert isinstance(task.filename, Exception)


@pytest.mark.parametrize('error_details', ['"etc/client.keys"', '["etc/client.keys"]', '{"a": 1}', 'null'])
def test_wazuh_common_error_receiving_file_rejects_non_exception(error_details):
    """Check that error details which are not a serialized exception are not stored nor remove any file."""

    task = MagicMock(filename='')
    wazuh_common.sync_tasks = {'task_ID': task}
    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger') as logger_mock:
        with patch('os.remove') as remove_mock:
            assert wazuh_common.error_receiving_file(f"task_ID {error_details}") == (b'ok', b'Error received')

    remove_mock.assert_not_called()
    logger_mock.return_value.error.assert_called_once()
    assert task.filename == ''
    task.received_information.set.assert_not_called()


def test_wazuh_common_error_receiving_file_stores_exception():
    """Check that a serialized exception is stored in the task and its availability is notified."""

    task = MagicMock(filename='')
    wazuh_common.sync_tasks = {'task_ID': task}
    error = json.dumps(exception.WazuhClusterError(1000), cls=cluster_common.WazuhJSONEncoder)
    assert wazuh_common.error_receiving_file(f"task_ID {error}") == (b'ok', b'Error received')

    assert isinstance(task.filename, exception.WazuhClusterError)
    task.received_information.set.assert_called_once()


def test_wazuh_common_error_receiving_file_second_error_for_same_task():
    """Check that a second error for a task whose filename is already an exception is ignored."""

    stored_error = exception.WazuhClusterError(1000)
    task = MagicMock(filename=stored_error)
    wazuh_common.sync_tasks = {'task_ID': task}
    error = json.dumps(exception.WazuhClusterError(1001), cls=cluster_common.WazuhJSONEncoder)
    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger') as logger_mock:
        with patch('os.remove') as remove_mock:
            assert wazuh_common.error_receiving_file(f"task_ID {error}") == (b'ok', b'Error received')

    remove_mock.assert_not_called()
    logger_mock.return_value.error.assert_called_once()
    assert task.filename is stored_error
    task.received_information.set.assert_not_called()


def test_wazuh_common_end_receiving_file_invalid_absolute_path():
    """Test that end_receiving_file rejects absolute paths."""

    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        with pytest.raises(exception.WazuhClusterError, match=r'.* 3027 .*'):
            wazuh_common.end_receiving_file("not_task_ID /etc/passwd")


def test_wazuh_common_end_receiving_file_invalid_relative_path():
    """Test that end_receiving_file rejects paths outside allowed prefix."""

    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        with pytest.raises(exception.WazuhClusterError, match=r'.* 3027 .*'):
            wazuh_common.end_receiving_file("not_task_ID ../../../../etc/passwd")


def test_wazuh_common_end_receiving_file_invalid_nested_path():
    """Test that end_receiving_file validates nested path components."""

    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        with pytest.raises(exception.WazuhClusterError, match=r'.* 3027 .*'):
            wazuh_common.end_receiving_file("not_task_ID ../../../tmp/evil.sh")


@patch('os.path.exists', return_value=False)
def test_wazuh_common_end_receiving_file_path_validation_with_valid_task(path_exists_mock):
    """Test that path validation is applied regardless of task_id validity."""

    from unittest.mock import MagicMock

    with patch('wazuh.core.cluster.common.ReceiveFileTask.set_up_coro'):
        with patch('asyncio.create_task'):
            with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
                file_task = cluster_common.ReceiveFileTask(wazuh_common, MagicMock(), b"task")

    wazuh_common.sync_tasks = {'valid_task_id': file_task}

    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        with pytest.raises(exception.WazuhClusterError, match=r'.* 3027 .*'):
            wazuh_common.end_receiving_file("valid_task_id /etc/passwd")


@patch('os.remove')
@patch('os.path.exists', return_value=True)
def test_wazuh_common_end_receiving_file_no_deletion_on_invalid_task(path_exists_mock, os_remove_mock):
    """Test that no file deletion occurs when task_id is not found (CVE fix)."""

    with patch('wazuh.core.cluster.common.WazuhCommon.get_logger'):
        # Attempt to use end_receiving_file with non-existent task_id
        with pytest.raises(exception.WazuhClusterError, match=r'.* 3027 .*'):
            wazuh_common.end_receiving_file("non_existent_task /var/wazuh-manager/api/configuration/security/rbac.db")

        assert os_remove_mock.call_count == 0, "File deletion should not occur when task_id is not found"


def test_wazuh_common_get_node():
    """Check if it is possible to obtain basic information about the node."""

    class MockClass(cluster_common.WazuhCommon, cluster_common.Handler, abc.ABC):
        def __init__(self):
            super().__init__()

    class MockManager:
        def __init__(self):
            pass

        def get_node(self):
            pass

    mock_class = MockClass()
    mock_manager = MockManager()

    with patch('wazuh.core.cluster.common.Handler.get_manager', return_value=mock_manager) as manager_mock:
        mock_class.get_node()
        manager_mock.assert_called_once()


# Test SyncWazuhdb class

def test_sync_wazuh_db_init():
    """Test the '__init__' method from the SyncWazuhdb class."""

    sync_wazuh_db = cluster_common.SyncWazuhdb(
        manager=cluster_common.Handler(fernet_key, cluster_items), logger=logging.getLogger("wazuh"), cmd=b"cmd",
        data_retriever=None, get_data_command="get_command", set_data_command="set_command", pivot_key=None)

    assert sync_wazuh_db.get_data_command == "get_command"
    assert sync_wazuh_db.set_data_command == "set_command"
    assert sync_wazuh_db.data_retriever is None


@pytest.mark.asyncio
@patch("wazuh.core.wdb.socket.socket")
async def test_sync_wazuh_db_retrieve_information(socket_mock):
    """Check the proper functionality of the function in charge of
    obtaining the information from the database of the manager nodes."""
    counter = 0

    def data_generator(command):
        nonlocal counter
        counter += 1
        if counter < 3:
            return 'due', {'id': counter}
        else:
            return 'ok', {'id': counter}

    wdb_conn = AsyncWazuhDBConnection()
    logger = logging.getLogger("wazuh")
    handler = cluster_common.Handler(fernet_key, cluster_items)
    sync_object = cluster_common.SyncWazuhdb(manager=handler, logger=logger, cmd=b'syn_a_w_m',
                                             data_retriever=wdb_conn.run_wdb_command,
                                             get_data_command='global sync-agent-info-get ',
                                             set_data_command='global sync-agent-info-set')

    with patch.object(sync_object, 'data_retriever', side_effect=data_generator):
        assert await sync_object.retrieve_information() == [{'id': 1}, {'id': 2}, {'id': 3}]

    sync_object = cluster_common.SyncWazuhdb(manager=handler, logger=logger, cmd=b'syn_a_w_m',
                                             data_retriever=wdb_conn.run_wdb_command,
                                             get_data_command='global sync-agent-info-get ', get_payload={'last_id': 0},
                                             set_data_command='global sync-agent-info-set', pivot_key='last_id')

    with patch.object(sync_object, 'data_retriever', return_value=('ok', '[{"data": [{"id": 45}]}]')):
        assert await sync_object.retrieve_information() == ['[{"data": [{"id": 45}]}]']
        assert sync_object.get_payload == {'last_id': 45}

    # data_retriever returns a JSON that does not follow the pivoting scheme
    with patch.object(sync_object, 'data_retriever', return_value=('ok', '[{"data": {"id": 45}}]')):
        assert await sync_object.retrieve_information() == ['[{"data": {"id": 45}}]']
        assert sync_object.get_payload == {'last_id': 0}

    # data_retriever returns a JSON that does not follow the pivoting scheme
    with patch.object(sync_object, 'data_retriever', side_effect=exception.WazuhException(1000)):
        with patch.object(sync_object.logger, 'error') as logger_error_mock:
            assert await sync_object.retrieve_information() == []
            logger_error_mock.assert_called_with(
                'Could not obtain data from wazuh-manager-db: Error 1000 - Wazuh Internal Error')


@patch('wazuh.core.wdb_http.WazuhDBHTTPClient')
async def test_sync_wazuh_db_retrieve_agents_information(wdb_http_client_mock):
    """Validate that the `retrieve_agents_information` method works as expected."""
    logger = logging.getLogger('wazuh')
    handler = cluster_common.Handler(fernet_key, cluster_items)
    sync_object = cluster_common.SyncWazuhdb(manager=handler, logger=logger, cmd=b'syn_a_w_m',
                                             data_retriever=None,
                                             get_data_command='global sync-agent-info-get ',
                                             set_data_command='global sync-agent-info-set')

    agents_info = {'id': 1, 'name': 'test'}
    wdb_http_client_mock.return_value.close = AsyncMock()
    get_agents_sync_mock = AsyncMock(return_value=agents_info)
    wdb_http_client_mock.return_value.get_agents_sync = get_agents_sync_mock

    assert await sync_object.retrieve_agents_information() == {'id': 1, 'name': 'test'}


async def test_sync_wazuh_db_retrieve_agents_information_ko():
    """Validate that the `retrieve_agents_information` method handles exceptions successfully."""
    logger = logging.getLogger('wazuh')
    handler = cluster_common.Handler(fernet_key, cluster_items)
    sync_object = cluster_common.SyncWazuhdb(manager=handler, logger=logger, cmd=b'syn_a_w_m',
                                             data_retriever=None,
                                             get_data_command='global sync-agent-info-get ',
                                             set_data_command='global sync-agent-info-set')

    with patch('wazuh.core.wdb_http.WazuhDBHTTPClient', side_effect=exception.WazuhException(1000)):
        with patch.object(sync_object.logger, 'error') as logger_error_mock:
            assert await sync_object.retrieve_agents_information() is None
            logger_error_mock.assert_called_with(
                'Could not obtain data from wazuh-manager-db: Error 1000 - Wazuh Internal Error')


@pytest.mark.asyncio
@freeze_time('1970-01-01')
@patch("json.dumps", return_value="")
@patch('wazuh.core.cluster.common.time.perf_counter', return_value=0)
async def test_sync_wazuh_db_sync_ok(perf_counter_mock, json_dumps_mock):
    """Check if the information is being properly sent to the master/worker node."""

    sync_wazuh_db = cluster_common.SyncWazuhdb(
        manager=cluster_common.Handler(fernet_key, cluster_items), logger=logging.getLogger("wazuh"), cmd=b"cmd",
        data_retriever=None, get_data_command="get_command", set_data_command="set_command", pivot_key=None)

    # Test try and if
    with patch.object(sync_wazuh_db.logger, "debug") as logger_debug_mock:
        with patch("wazuh.core.cluster.common.Handler.send_string", return_value=b"OK") as send_string_mock:
            with patch("wazuh.core.cluster.common.Handler.send_request",
                       side_effect=None) as send_request_mock:
                assert await sync_wazuh_db.sync(start_time=10, chunks=['a', 'b']) is True
                send_request_mock.assert_called_once_with(command=b"cmd", data=b"OK")
                json_dumps_mock.assert_called_with({'set_data_command': 'set_command',
                                                    'payload': {}, 'chunks': ['a', 'b']})
                logger_debug_mock.assert_has_calls([call("Sending chunks.")])

            send_string_mock.assert_called_with(b"")

    # Test else
    with patch.object(sync_wazuh_db.logger, "info") as logger_info_mock:
        assert await sync_wazuh_db.sync(start_time=-10, chunks=[]) is True
        logger_info_mock.assert_called_once_with("Finished in 10.000s. Updated 0 chunks.")

    # Test except
    with patch("wazuh.core.cluster.common.Handler.send_string", return_value=b'Error 1'):
        sync_wazuh_db.server = cluster_common.Handler(fernet_key, cluster_items)
        with pytest.raises(exception.WazuhClusterError, match=r".* 3016 .*"):
            await sync_wazuh_db.sync(start_time=10, chunks=['a'])


@patch("json.loads", return_value={"updated_chunks": 10, "error_messages": None})
@patch('wazuh.core.cluster.common.time.perf_counter', return_value=0)
def test_end_sending_agent_information(perf_counter_mock, json_loads_mock):
    """Check the correct output message when a command "syn_m_a_e", "syn_m_g_e" or "syn_w_g_e" takes place."""

    class get_utc_now_mock:
        def __init__(self):
            pass

        def timestamp(self):
            return 0

    logger = logging.getLogger('testing')
    with patch('wazuh.core.cluster.common.utils.get_utc_now', side_effect=get_utc_now_mock):
        with patch.object(logger, "info") as logger_info_mock:
            assert cluster_common.end_sending_agent_information(
                logger,
                datetime.fromtimestamp(0),
                "response"
                ) == (b'ok', b'Thanks')
            json_loads_mock.assert_called_once_with("response")
            logger_info_mock.assert_called_once_with("Finished in 0.000s. Updated 10 chunks.")

        with patch.object(logger, "error") as logger_error_mock:
            json_loads_mock.return_value = {"updated_chunks": 10, "error_messages": "error"}
            assert cluster_common.end_sending_agent_information(
                logger,
                datetime.fromtimestamp(0),
                "response"
                ) == (b'ok', b'Thanks')
            logger_error_mock.assert_called_once_with(
                "Finished in 0.000s. Updated 10 chunks. There were 5 chunks with errors: error")

        # A peer that keeps and retries the rejected chunks reports progress, not a failure.
        with patch.object(logger, "info") as logger_info_mock:
            with patch.object(logger, "error") as logger_error_mock:
                json_loads_mock.return_value = {"updated_chunks": 10, "error_messages": "error",
                                                "retrying_chunks": True}
                assert cluster_common.end_sending_agent_information(
                    logger,
                    datetime.fromtimestamp(0),
                    "response"
                    ) == (b'ok', b'Thanks')
                logger_info_mock.assert_called_once_with(
                    "Finished in 0.000s. Updated 10 chunks. 5 chunks could not be applied yet and are being "
                    "retried on the peer.")
                logger_error_mock.assert_not_called()


def test_error_receiving_agent_information():
    """Check the correct output message when a command
    "syn_m_a_err", "syn_m_g_err", "syn_w_g_err" or "syn_w_g_err" takes place."""

    logger = logging.getLogger('testing')
    with patch.object(logger, "error") as logger_error_mock:
        assert cluster_common.error_receiving_agent_information(logger, "response", "info") == (b'ok', b'Thanks')
        logger_error_mock.assert_called_once_with("There was an error while processing info on the peer: response")


@patch("wazuh.core.cluster.common.WazuhDBConnection")
async def test_send_data_to_wdb(WazuhDBConnection_mock):
    """Check if the data chunks are being properly forward to the Wazuh-db socket."""

    class MockWazuhDBConnection:
        """Auxiliary class."""

        def __init__(self):
            self.exceptions = 0

        def send(self, data, raw, error_log_level=None):
            """Auxiliary method."""
            if self.exceptions == 0:
                raise TimeoutError
            elif self.exceptions == 1:
                return ''
            elif self.exceptions == 2:
                raise Exception('Cannot execute Global database query; FOREIGN KEY constraint failed')
            else:
                raise Exception

        def close(self):
            """Auxiliary method."""
            pass

    WazuhDBConnection_mock.return_value = MockWazuhDBConnection()
    chunks = ['[{"data": "1chunk"}]', '[{"data": "2chunk"}]']

    result = await cluster_common.send_data_to_wdb(data={'chunks': ['[{"data": ""}]'], 'payload': {},
                                                         'set_data_command': ''}, timeout=15, info_type='agent-groups')
    assert result['error_messages']['others'] == ['Timeout while processing agent-groups chunks.']

    WazuhDBConnection_mock.return_value.exceptions += 1
    result = await cluster_common.send_data_to_wdb(data={'chunks': chunks,
                                                         'payload': {}, 'set_data_command': ''},
                                                         timeout=15, info_type='agent-groups')
    assert result['updated_chunks'] == 2

    WazuhDBConnection_mock.return_value.exceptions += 1
    result = await cluster_common.send_data_to_wdb(data={'chunks': chunks, 'set_data_command': ''},
                                             timeout=15, info_type='agent-groups')
    assert result['updated_chunks'] == 0

    WazuhDBConnection_mock.return_value.exceptions += 1
    result = await cluster_common.send_data_to_wdb(data={'chunks': chunks, 'payload': {}, 'set_data_command': ''},
                                             timeout=15, info_type='agent-groups')
    assert result['error_messages']['chunks'] == [(0, ''), (1, '')]

    with patch('wazuh.core.cluster.master.utils.Timeout', side_effect=Exception):
        result = await cluster_common.send_data_to_wdb(data={'chunks': chunks, 'set_data_command': ''},
                                                 timeout=15, info_type='agent-groups')
        assert result['error_messages']['others'] == ['Error while processing agent-groups chunks: ']


class _ScriptedWazuhDBConnection:
    """A WazuhDBConnection whose `send` answers each chunk from a script: None (ok) or an exception to raise."""

    def __init__(self, script):
        self.script = list(script)
        self.sent = []

    def send(self, data, raw, error_log_level=None):
        self.sent.append(data)
        outcome = self.script.pop(0) if self.script else None
        if outcome is not None:
            raise outcome
        return ''

    def close(self):
        pass


def _agent_groups_chunk(*agents):
    """One agent-groups chunk as the master sends it: `[{"data": [{"id": ..., "groups": [...]}, ...]}]`."""
    return json.dumps([{'data': [{'id': agent_id, 'groups': groups} for agent_id, groups in agents]}])


def _agent_groups_data(*chunks):
    return {'chunks': list(chunks), 'payload': {'mode': 'override', 'sync_status': 'synced'},
            'set_data_command': 'global set-agent-groups'}


@pytest.mark.asyncio
@patch("wazuh.core.cluster.common.WazuhDBConnection")
async def test_send_data_to_wdb_publishes_each_applied_chunk(WazuhDBConnection_mock):
    """Every applied agent-groups chunk yields one publication invalidating its agents, in chunk order: never groups."""
    WazuhDBConnection_mock.return_value = _ScriptedWazuhDBConnection([None, None])
    data = _agent_groups_data(_agent_groups_chunk((1, ['web', 'default']), (2, [])),
                              _agent_groups_chunk((3, ['db'])))

    result = await cluster_common.send_data_to_wdb(data=data, timeout=15, info_type='agent-groups')

    assert result['updated_chunks'] == 2
    assert result['registry_publications'] == [{'invalidate': [1, 2]}, {'invalidate': [3]}]


@pytest.mark.asyncio
@pytest.mark.parametrize('error', [
    Exception('Cannot execute Global database query; some other failure'),
    # The ignored error is not reported as a chunk error, but its effect is just as uncertain.
    Exception('Cannot execute Global database query; FOREIGN KEY constraint failed'),
])
@patch("wazuh.core.cluster.common.WazuhDBConnection")
async def test_send_data_to_wdb_publishes_an_errored_chunk_as_invalidate(WazuhDBConnection_mock, error):
    """A chunk whose apply raised invalidates its agents, like the applied chunks around it."""
    WazuhDBConnection_mock.return_value = _ScriptedWazuhDBConnection([None, error, None])
    data = _agent_groups_data(_agent_groups_chunk((1, ['a'])), _agent_groups_chunk((2, ['b']), (3, ['c'])),
                              _agent_groups_chunk((4, ['d'])))

    result = await cluster_common.send_data_to_wdb(data=data, timeout=15, info_type='agent-groups')

    assert result['registry_publications'] == [{'invalidate': [1]}, {'invalidate': [2, 3]}, {'invalidate': [4]}]


@pytest.mark.asyncio
@patch("wazuh.core.cluster.common.WazuhDBConnection")
async def test_send_data_to_wdb_timeout_invalidates_the_chunk_and_stops(WazuhDBConnection_mock):
    """A timeout on a chunk invalidates that chunk; the chunks never sent yield nothing."""
    WazuhDBConnection_mock.return_value = _ScriptedWazuhDBConnection([None, TimeoutError()])
    data = _agent_groups_data(_agent_groups_chunk((1, ['a'])), _agent_groups_chunk((2, ['b'])),
                              _agent_groups_chunk((3, ['c'])))

    result = await cluster_common.send_data_to_wdb(data=data, timeout=15, info_type='agent-groups')

    assert result['error_messages']['others'] == ['Timeout while processing agent-groups chunks.']
    assert result['registry_publications'] == [{'invalidate': [1]}, {'invalidate': [2]}]
    assert len(WazuhDBConnection_mock.return_value.sent) == 2


@pytest.mark.asyncio
@patch("wazuh.core.cluster.common.WazuhDBConnection")
async def test_send_data_to_wdb_publication_keeps_only_agent_ids(WazuhDBConnection_mock):
    """A publication names the chunk's valid agent ids and nothing else; items without one are left out."""
    # The unparseable chunk never reaches send(): the script's second entry is the third chunk's.
    WazuhDBConnection_mock.return_value = _ScriptedWazuhDBConnection([None, Exception('boom')])
    applied = json.dumps([{'data': [
        {'id': 'x', 'groups': ['a']},        # no numeric id: wazuh-db skips it
        {'id': True, 'groups': ['a']},       # a bool is not an id
        {'id': 0, 'groups': ['a']},          # the manager, never an agent
        {'id': 4, 'groups': 'a'},            # the groups are never published, whatever their shape
        {'id': 5, 'groups': ['a,b']},
        {'id': 6, 'groups': ['']},
        {'id': 7, 'groups': ['ok']},
    ]}])
    data = _agent_groups_data(applied, 'not json', json.dumps([{'data': [{'groups': ['a']}]}]))

    result = await cluster_common.send_data_to_wdb(data=data, timeout=15, info_type='agent-groups')

    # The unparseable chunk and the errored chunk that names no agent yield nothing.
    assert result['registry_publications'] == [{'invalidate': [4, 5, 6, 7]}]


@pytest.mark.asyncio
@patch("wazuh.core.cluster.common.get_wdb_http_client")
async def test_send_data_to_wdb_agent_info_publishes_nothing(get_wdb_http_client_mock):
    """Only agent-groups applies are published: agent-info carries no publications."""
    get_wdb_http_client_mock.return_value.__aenter__.return_value = AsyncMock()

    result = await cluster_common.send_data_to_wdb(data={'chunks': ['{}']}, timeout=15, info_type='agent-info')

    assert result['updated_chunks'] == 1
    assert 'registry_publications' not in result


@pytest.mark.asyncio
@patch('wazuh.core.cluster.common.Handler.send_request')
async def test_handler_update_chunks_wdb_hands_publications_over(send_request_mock):
    """The publications go to publish_agent_groups, once, and never back to the peer with the result."""
    handler = cluster_common.Handler(fernet_key, cluster_items)
    publications = [{'invalidate': [1]}, {'invalidate': [2]}]

    with patch('wazuh.core.cluster.common.send_data_to_wdb', new_callable=AsyncMock) as send_data_to_wdb_mock, \
            patch.object(cluster_common.Handler, 'publish_agent_groups') as publish_mock:
        send_data_to_wdb_mock.return_value = {'updated_chunks': 2, 'time_spent': 1,
                                              'error_messages': {'chunks': [], 'others': []},
                                              'registry_publications': publications}
        result = await handler.update_chunks_wdb(data={'chunks': [0, 1]}, info_type='agent-groups',
                                                 logger=logging.getLogger('testing'), error_command=b'ERROR',
                                                 timeout=10)

    publish_mock.assert_called_once_with(publications)
    assert result == {'updated_chunks': 2, 'time_spent': 1, 'error_messages': []}

    # The base class publishes nothing: only a worker does.
    assert cluster_common.Handler(fernet_key, cluster_items).publish_agent_groups(publications) is None


@patch.object(logging, "error")
@patch('asyncio.new_event_loop')
@patch('traceback.format_tb', return_value="traceback")
def test_asyncio_exception_handler(format_tb, mock_loop, mock_logging):
    """Test logger.error proper message."""

    cluster_common.asyncio_exception_handler(mock_loop, {'exception': Exception, 'message': "Some message"})
    output = "tUnhandled exception: <class 'Exception'> Some message\n" \
             "rUnhandled exception: <class 'Exception'> Some message\n" \
             "aUnhandled exception: <class 'Exception'> Some message\n" \
             "cUnhandled exception: <class 'Exception'> Some message\n" \
             "eUnhandled exception: <class 'Exception'> Some message\n" \
             "bUnhandled exception: <class 'Exception'> Some message\n" \
             "aUnhandled exception: <class 'Exception'> Some message\n" \
             "cUnhandled exception: <class 'Exception'> Some message\n" \
             "k"

    mock_logging.assert_called_once_with(output)


@patch('wazuh.core.common.os.chmod')
@patch('wazuh.core.common.os.chown')
@patch('wazuh.core.common.wazuh_gid', return_value=0)
def test_wazuh_json_encoder_default(mock_gid, mock_chown, mock_chmod):
    """Test if a special JSON encoder is defined for Wazuh."""

    wazuh_encoder = cluster_common.WazuhJSONEncoder()

    # Test first condition
    assert isinstance(wazuh_encoder.default(object), dict)
    assert wazuh_encoder.default(object) == {'__callable__': {'__name__': 'object', '__module__': 'builtins',
                                                              '__qualname__': 'object', '__type__': 'type'}}

    class WazuhMock(json.JSONEncoder):
        __self__ = Wazuh()
        a = 0
        b = 0

        def __init__(self) -> None:
            super().__init__()
            self.a = 0
            self.b = 0

    wazuh_encoder.default(WazuhMock)

    with patch('builtins.callable', return_value=False):
        # Test second condition
        assert isinstance(wazuh_encoder.default(exception.WazuhException(3009)), dict)
        assert wazuh_encoder.default(exception.WazuhException(3009)) == \
               {'__wazuh_exception__': {'__class__': 'WazuhException',
                                        '__object__': {'type': 'about:blank', 'title': 'WazuhException', 'code': 3009,
                                                       'extra_message': None, 'extra_remediation': None,
                                                       'cmd_error': False, 'dapi_errors': {}}}}

        # Test third condition
        abstract_wazuh_result = wresults.AffectedItemsWazuhResult()

        assert isinstance(wazuh_encoder.default(abstract_wazuh_result), dict)
        assert wazuh_encoder.default(abstract_wazuh_result) == \
               {'__wazuh_result__': {'__class__': 'AffectedItemsWazuhResult',
                                     '__object__': {'affected_items': [], 'sort_fields': None, 'sort_casting': ['int'],
                                                    'sort_ascending': [True], 'total_affected_items': 0,
                                                    'total_failed_items': 0, 'dikt': {}, 'all_msg': '', 'some_msg': '',
                                                    'none_msg': '', 'failed_items_keys': [],
                                                    'failed_items_values': []}}}

        # Test fourth condition
        date = datetime(2021, 10, 15)
        assert isinstance(wazuh_encoder.default(date), dict)
        assert wazuh_encoder.default(date) == {'__wazuh_datetime__': '2021-10-15T00:00:00'}

        # Test fifth condition
        exc = ValueError('test')
        assert isinstance(wazuh_encoder.default(exc), dict)
        assert wazuh_encoder.default(exc) == {'__unhandled_exc__': {'__class__': 'ValueError',
                                                                    '__args__': ('test',)}}

        # Test simple return
        with pytest.raises(TypeError):
            wazuh_encoder.default({"key": "value"})


@patch('wazuh.core.common.os.chmod')
@patch('wazuh.core.common.os.chown')
@patch('wazuh.core.common.wazuh_gid', return_value=0)
def test_as_wazuh_object_ok(mock_gid, mock_chown, mock_chmod):
    """Test the different outputs taking into account the input values."""

    # Test the first condition - Wazuh methods without @dapi_allower must be blocked
    with pytest.raises(exception.WazuhInternalError) as err:
        cluster_common.as_wazuh_object({"__callable__": {"__name__": "to_dict", "__wazuh__": "version"}})
    assert "is not exposed with @dapi_allower decorator" in str(err.value)

    # Test the first condition and nested else
    with pytest.raises(exception.WazuhInternalError) as err:
        cluster_common.as_wazuh_object({
            "__callable__": {
                "__name__": "join",
                "__qualname__": "path.join",
                "__module__": "os"
            }
        })
    assert "Decoding callable from module 'os' is not allowed" in str(err.value)

    with pytest.raises(exception.WazuhInternalError) as err:
        cluster_common.as_wazuh_object({"__callable__": {"__name__": "__name__", "__qualname__": "value",
                                                        "__module__": "itertools"}})
    assert "Decoding callable from module" in str(err.value)

    # Test the first condition - non-exposed callables must be blocked (no @dapi_allower)
    with pytest.raises(exception.WazuhInternalError) as err:
        cluster_common.as_wazuh_object({"__callable__": {"__name__": "check_user",
                                                         "__module__": "api.authentication",
                                                         "__qualname__": "check_user",
                                                         "__type__": "function"}})
    assert "is not exposed with @dapi_allower decorator" in str(err.value)

    with pytest.raises(exception.WazuhInternalError) as err:
        cluster_common.as_wazuh_object({"__callable__": {"__name__": "get_node",
                                                         "__module__": "wazuh.core.cluster.cluster",
                                                         "__qualname__": "get_node",
                                                         "__type__": "function"}})
    assert "is not exposed with @dapi_allower decorator" in str(err.value)

    # Test that functions with @dapi_allower decorator are allowed
    func =  cluster_common.as_wazuh_object({"__callable__": {"__name__": "read_config_wrapper",
                                                             "__module__": "wazuh.cluster",
                                                             "__qualname__": "read_config_wrapper",
                                                             "__type__": "function"}})
    assert callable(func)
    assert func.__module__ == "wazuh.cluster"
    assert func.__name__ == "read_config_wrapper"

    # Test the second condition
    assert isinstance(cluster_common.as_wazuh_object(
        {"__wazuh_exception__": {"__class__": "WazuhException", "__object__": {"code": 1001}}}),
        exception.WazuhException)

    # Test the third condition
    with patch('wazuh.core.results.AbstractWazuhResult.decode_json', return_value=wresults.AbstractWazuhResult):
        assert isinstance(cluster_common.as_wazuh_object(
            {"__wazuh_result__": {"__class__": "AbstractWazuhResult", "__object__": {"code": 1001}}}), abc.ABCMeta)

    # Test the fourth condition
    assert isinstance(cluster_common.as_wazuh_object({"__wazuh_datetime__": "2021-10-14"}), datetime)
    assert cluster_common.as_wazuh_object({"__wazuh_datetime__": "2021-10-14"}) == datetime(2021, 10, 14)

    # Test the fifth condition
    result = cluster_common.as_wazuh_object({'__unhandled_exc__': {'__class__': 'ValueError',
                                                                   '__args__': ('test',)}})
    assert result == {"ValueError": ["test"]}

    result = cluster_common.as_wazuh_object({'__unhandled_exc__': {'__class__': 'exit',
                                                                   '__args__': []}})
    assert result == {"exit": []}

    # No condition fulfilled
    assert isinstance(cluster_common.as_wazuh_object({"__wazuh_datetime_bad__": "2021-10-14"}), dict)
    assert cluster_common.as_wazuh_object({"__wazuh_datetime_bad__": "2021-10-14"}) == \
           {"__wazuh_datetime_bad__": "2021-10-14"}


@patch('wazuh.core.common.os.chmod')
@patch('wazuh.core.common.os.chown')
@patch('wazuh.core.common.wazuh_gid', return_value=0)
def test_as_wazuh_object_ko(mock_chmod, mock_chown, mock_gid):
    """Test if the exceptions are correctly raised."""

    with pytest.raises(exception.WazuhInternalError, match=r'.* 1000 .*'):
        cluster_common.as_wazuh_object({"__callable__": {"__name__": "value", "__wazuh__": "value"}})


def get_handler():
    """Return a Handler object. This is an auxiliary method."""
    return cluster_common.Handler(fernet_key=fernet_key, cluster_items=cluster_items, logger=logging.getLogger("wazuh"))


# Test SyncTask class methods

def test_sync_task_init():
    """Test '__init__' method from the SyncTask class."""
    sync_task = cluster_common.SyncTask(b"cmd", logging.getLogger("wazuh"), get_handler())

    assert sync_task.cmd == b"cmd"
    assert sync_task.logger == logging.getLogger("wazuh")
    assert isinstance(sync_task.server, cluster_common.Handler)


@pytest.mark.asyncio
@patch('wazuh.core.cluster.common.Handler.send_request', side_effect=Exception())
async def test_sync_task_request_permission(send_request_mock):
    """Check if a True value is returned once a permission to start synchronization is granted or a False when it
    is not."""
    sync_task = cluster_common.SyncTask(b"cmd", logging.getLogger("wazuh"), get_handler())

    # Test first condition
    with patch.object(logging.getLogger("wazuh"), "error") as logger_mock:
        assert await sync_task.request_permission() is False
        send_request_mock.assert_called_with(command=b"cmd" + b"_p", data=b"")
        logger_mock.assert_called_once_with(f"Error asking for permission: {Exception()}")

    with patch.object(logging.getLogger("wazuh"), "debug") as logger_mock:
        # Test second condition
        send_request_mock.side_effect = None
        send_request_mock.return_value = b"True"
        assert await sync_task.request_permission() is True
        send_request_mock.assert_called_with(command=b"cmd" + b"_p", data=b"")
        logger_mock.assert_called_once_with("Permission to synchronize granted.")

        # Test third condition
        send_request_mock.return_value = b"False"
        assert await sync_task.request_permission() is False
        send_request_mock.assert_called_with(command=b"cmd" + b"_p", data=b"")
        logger_mock.assert_called_with("Master didn't grant permission to start a new synchronization: b'False'")


@pytest.mark.asyncio
async def test_sync_task_sync():
    """Test if an Exception is raised when an error takes place."""
    sync_task = cluster_common.SyncTask(b"cmd", logging.getLogger("wazuh"), get_handler())

    with pytest.raises(NotImplementedError):
        await sync_task.sync()


# Test SyncFiles class methods

@pytest.mark.asyncio
@patch("json.dumps", return_value='')
@patch("os.path.relpath", return_value="path")
@patch("os.unlink", return_value="unlinked path")
@patch("wazuh.core.cluster.cluster.compress_files", return_value=("files/path/", {}))
@patch("wazuh.core.cluster.utils.log_subprocess_execution")
async def test_sync_files_sync_ok(log_subprocess_mock, compress_files_mock, unlink_mock, relpath_mock, json_dumps_mock):
    """Check if the methods to synchronize files are defined."""
    files_to_sync = {"path1": "metadata1"}
    files_metadata = {"path2": "metadata2"}

    class WorkerMock:
        """Class used to mock the self.worker value and enter the conditions inside the try."""

        def __init__(self):
            self.name = "Testing"
            self.count = 1
            self.loop = loop
            self.current_zip_limit = cluster_items['intervals']['communication']['max_zip_size']
            self.interrupted_tasks = {b'OK', b'abcd'}
            self.cluster_items = cluster_items

        async def send_request(self, command, data):
            """Decide with will be the right output depending on the scenario."""
            if command == b"cmd" and data == b"" and self.count == 1:
                raise exception.WazuhClusterError(3020, extra_message=command.decode())
            elif command == b"cmd" and data == b"" and self.count == 2:
                return b"OK"
            elif command == b"cmd_e" and b"OK path" and self.count == 2:
                raise Exception()
            elif command == b"cmd" and data == b"" and self.count == 3:
                return b"OK"
            elif command == b"cmd_e" and b"OK path" and self.count == 3:
                raise exception.WazuhClusterError(3016, extra_message=command.decode())
            elif command == b"cmd" and data == b"" and self.count == 4:
                return b"OK"
            elif command == b"cmd_e" and b"OK path" and self.count == 4:
                return b"OK"

        async def send_file(self, filename, task_id):
            """Auxiliary method."""
            pass

    worker_mock = WorkerMock()
    sync_files = cluster_common.SyncFiles(b"cmd", logging.getLogger("wazuh"), worker_mock)

    # Test second condition
    with patch.object(logging.getLogger("wazuh"), "error") as logger_mock:
        await sync_files.sync(files_to_sync, files_metadata, 1, task_pool=None)
        log_subprocess_mock.assert_called()
        json_dumps_mock.assert_called_once_with(
            exception.WazuhClusterError(code=3020, extra_message="cmd"),
            cls=cluster_common.WazuhJSONEncoder)
        logger_mock.assert_called_once_with("Error sending zip file: Error 3020 - Timeout sending request: cmd")

    worker_mock.count = 2
    with patch.object(WorkerMock, "send_file", return_value=1000) as send_file_mock:
        # Test if present in try and second exception
        with patch.object(logging.getLogger("wazuh"), "debug") as logger_debug_mock:
            with patch.object(logging.getLogger("wazuh"), "error") as logger_error_mock:
                await sync_files.sync(files_to_sync, files_metadata, 1, task_pool=None)
                send_file_mock.assert_called_once_with('files/path/', b'OK')
                logger_debug_mock.assert_has_calls([call(
                    f"Compressing {'files and ' if files_to_sync else ''}'files_metadata.json' of 1 files."),
                    call("Sending zip file."), call("Zip file sent."), call("Decreasing sync size limit to 30.00 MB.")])
                log_subprocess_mock.assert_called()
                logger_error_mock.assert_called_once_with("Error sending zip file: ")
                compress_files_mock.assert_has_calls([call('Testing', {'path1': 'metadata1'},
                                                           {'path2': 'metadata2'}, None)] * 2)
                unlink_mock.assert_called_with("files/path/")
                relpath_mock.assert_called_once_with('files/path/', common.WAZUH_PATH)
                assert json_dumps_mock.call_count == 2

                # Reset all mocks
                all_mocks = [send_file_mock, logger_debug_mock, logger_error_mock, compress_files_mock, unlink_mock,
                             relpath_mock, json_dumps_mock]
                for mock in all_mocks:
                    mock.reset_mock()

                # Test elif present in try and first exception
                worker_mock.count = 3
                await sync_files.sync(files_to_sync, files_metadata, 1, task_pool=None)
                send_file_mock.assert_called_once_with('files/path/', b'OK')
                logger_debug_mock.assert_has_calls([call(
                    f"Compressing {'files and ' if files_to_sync else ''}'files_metadata.json' of 1 files."),
                    call("Sending zip file."), call("Zip file sent."), call('Increasing sync size limit to 37.50 MB.')])
                log_subprocess_mock.assert_called()
                logger_error_mock.assert_called_once_with(
                    f"Error sending zip file: {exception.WazuhException(3016, 'cmd_e')}")
                compress_files_mock.assert_called_once_with('Testing', {'path1': 'metadata1'},
                                                            {'path2': 'metadata2'}, None)
                unlink_mock.assert_called_once_with("files/path/")
                relpath_mock.assert_called_once_with('files/path/', common.WAZUH_PATH)
                json_dumps_mock.assert_called_once()

                # Reset all mocks
                all_mocks = [send_file_mock, logger_debug_mock, logger_error_mock, compress_files_mock, unlink_mock,
                             relpath_mock, json_dumps_mock]
                for mock in all_mocks:
                    mock.reset_mock()

            # Test return
            worker_mock.count = 4
            await sync_files.sync(files_to_sync, files_metadata, 1, task_pool=None)
            send_file_mock.assert_called_once_with('files/path/', b'OK')
            logger_debug_mock.assert_has_calls([call(
                f"Compressing {'files and ' if files_to_sync else ''}'files_metadata.json' of 1 files."),
                call("Sending zip file."), call("Zip file sent."), call("Increasing sync size limit to 46.88 MB.")])
            log_subprocess_mock.assert_called()
            compress_files_mock.assert_called_once_with('Testing', {'path1': 'metadata1'}, {'path2': 'metadata2'}, None)
            unlink_mock.assert_called_once_with("files/path/")
            relpath_mock.assert_called_once_with('files/path/', common.WAZUH_PATH)

            assert worker_mock.interrupted_tasks == {b'abcd'}


@pytest.mark.asyncio
@patch("wazuh.core.cluster.common.Handler.send_request", side_effect=Exception())
async def test_sync_files_sync_ko(send_request_mock):
    """Test if the right exceptions are being risen when necessary."""
    files_to_sync = {"path1": "metadata1"}
    files_metadata = {"path2": "metadata2"}
    handler = get_handler()
    handler.loop = None
    handler.name = "Test"
    handler.current_zip_limit = 1000

    sync_files = cluster_common.SyncFiles(b"cmd", logging.getLogger("wazuh"), handler)

    # Test first condition
    await sync_files.sync(files_to_sync, files_metadata, 1, task_pool=None)
    send_request_mock.assert_has_calls([call(command=b'cmd', data=b''), call(command=b'cmd_r', data=ANY)])

    # Test FileNotFoundError raised when deleting compressed_data file
    with patch('os.unlink', side_effect=FileNotFoundError):
        compressed_data = "files/path/"
        with patch("wazuh.core.cluster.cluster.compress_files", return_value=(compressed_data, {})):
            send_request_mock.side_effect = None
            logger = logging.getLogger('wazuh')
            with patch.object(logger, "warning") as logger_mock:
                await sync_files.sync(files_to_sync, files_metadata, 1, task_pool=None)
                logger_mock.assert_called_with(f"File {compressed_data} could not be removed/not found. "
                                               f"May be due to a lost connection.")


@pytest.mark.asyncio
async def test_manage_indexer_tasks_logs_traceback_on_failure():
    """A deterministic bug in get_indexer_client() (e.g. a config-shape mismatch) and a
    transient indexer outage produce the same one-line warning; the traceback has to go
    with it at a level that reaches cluster.log on a default install."""
    manager = cluster_common.IndexerTaskManager()
    manager.logger = MagicMock()

    with (
        patch(
            "wazuh.core.cluster.common.get_indexer_client",
            side_effect=AttributeError("'str' object has no attribute 'get'"),
        ),
        patch(
            "wazuh.core.cluster.common.asyncio.sleep",
            side_effect=asyncio.CancelledError,
        ),
    ):
        with pytest.raises(asyncio.CancelledError):
            await manager.manage_indexer_tasks([])

    manager.logger.warning.assert_called_once_with(
        "Indexer is not configured or unavailable: 'str' object has no attribute 'get'.",
        exc_info=True,
    )
    manager.logger.debug.assert_not_called()


def _indexer_client_ok():
    """An async context manager standing in for get_indexer_client() when the indexer is reachable."""
    client = MagicMock()
    client.healthcheck = AsyncMock(return_value=True)
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=client)
    context.__aexit__ = AsyncMock(return_value=False)
    return context


@pytest.mark.asyncio
async def test_manage_indexer_tasks_reports_a_configuration_error_once_and_does_not_back_off():
    """A configuration error cannot heal by itself: it is logged once as an error (no traceback), every
    retry waits base_delay instead of doubling, a different error is logged again, and the tasks start as
    soon as the configuration is usable."""
    from wazuh.core.exception import IndexerConfigurationError

    manager = cluster_common.IndexerTaskManager()
    manager.logger = MagicMock()
    missing = IndexerConfigurationError(2200, extra_message="indexer.ssl.certificate and indexer.ssl.key must be set together")
    other = IndexerConfigurationError(2200, extra_message="No hosts specified in indexer configuration")
    outcomes = [missing, missing, missing, other, _indexer_client_ok()]

    def client():
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    factory = AsyncMock()
    waits = []

    async def wait_for_retry(delay):
        waits.append(delay)

    with (
        patch("wazuh.core.cluster.common.get_indexer_client", side_effect=client),
        patch.object(manager, "_wait_for_retry", side_effect=wait_for_retry),
        patch("wazuh.core.cluster.common.asyncio.sleep", side_effect=asyncio.CancelledError),
    ):
        with pytest.raises(asyncio.CancelledError):
            await manager.manage_indexer_tasks([factory], base_delay=300, max_delay=3600)

    assert waits == [300, 300, 300, 300]
    errors = [c.args[0] for c in manager.logger.error.call_args_list]
    assert len(errors) == 2
    assert "must be set together" in errors[0] and "No hosts specified" in errors[1]
    assert all("exc_info" not in c.kwargs for c in manager.logger.error.call_args_list)
    manager.logger.warning.assert_not_called()
    manager.logger.info.assert_any_call("Indexer is available. Starting indexer tasks.")
    factory.assert_called_once()


@pytest.mark.asyncio
async def test_manage_indexer_tasks_keeps_backing_off_on_an_outage():
    """An outage (anything that is not a configuration error) keeps the doubling backoff, capped."""
    from wazuh.core.exception import IndexerUnavailableError

    manager = cluster_common.IndexerTaskManager()
    manager.logger = MagicMock()
    waits = []

    async def wait_for_retry(delay):
        waits.append(delay)
        if len(waits) == 4:
            raise asyncio.CancelledError

    with (
        patch("wazuh.core.cluster.common.get_indexer_client",
              side_effect=IndexerUnavailableError(2200, extra_message="Indexer unavailable after 3 retries")),
        patch.object(manager, "_wait_for_retry", side_effect=wait_for_retry),
    ):
        with pytest.raises(asyncio.CancelledError):
            await manager.manage_indexer_tasks([], base_delay=300, max_delay=1000)

    assert waits == [300, 600, 1000, 1000]
    assert manager.logger.warning.call_count == 4


@pytest.mark.asyncio
@pytest.mark.parametrize("changes_at, expected_sleeps", [
    (None, [10, 10, 5]),
    (2, [10, 10]),
], ids=["unchanged", "changed-after-two-polls"])
async def test_wait_for_retry_returns_early_when_the_configuration_changes(changes_at, expected_sleeps):
    """The wait polls wazuh-manager.conf's mtime and ends as soon as it changes."""
    manager = cluster_common.IndexerTaskManager()
    manager.logger = MagicMock()
    sleeps = []

    async def fake_sleep(seconds):
        sleeps.append(seconds)

    def fake_stat(_path):
        mtime = 2 if changes_at is not None and len(sleeps) >= changes_at else 1
        return MagicMock(st_mtime_ns=mtime)

    with (
        patch("wazuh.core.cluster.common.asyncio.sleep", side_effect=fake_sleep),
        patch("wazuh.core.cluster.common.os.stat", side_effect=fake_stat),
    ):
        await manager._wait_for_retry(25)

    assert sleeps == expected_sleeps
    if changes_at is None:
        manager.logger.info.assert_not_called()
    else:
        manager.logger.info.assert_called_once()
