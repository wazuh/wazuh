# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

from wazuh.core.exception import WazuhClusterError
import ast
import asyncio
import base64
import contextlib
import datetime
import hashlib
import json
import logging
import os
import random
import re
import struct
import time
import traceback
from importlib import import_module
from typing import Any, Callable, Coroutine, Dict, Iterable, List, Tuple, Union
from uuid import uuid4

import cryptography.fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import wazuh.core.results as wresults
from wazuh import Wazuh
from wazuh.core import common, exception, utils
from wazuh.core.cluster import cluster
from wazuh.core.cluster import utils as cluster_utils
from wazuh.core.indexer.indexer import IndexerConfigurationError, get_indexer_client
from wazuh.core.wdb import AsyncWazuhDBConnection, WazuhDBConnection
from wazuh.core.wdb_http import get_wdb_http_client

IGNORED_WDB_EXCEPTIONS = ['Cannot execute Global database query; FOREIGN KEY constraint failed']

_ALLOWED_PREFIXES = (
    os.path.join(common.WAZUH_PATH, "queue/cluster"),
)

ALLOWED_CALLABLES_PACKAGES = ["wazuh", "api"]

MAX_TOTAL_SIZE = 268435456  # maximum total size of the message to receive in bytes (256 MiB)

MAX_CHUNK_SIZE = 10485760  # maximum chunk size of the message to receive in bytes (10 MiB)

# Seconds a connection may hold an open header (sent header bytes but not yet
# the declared payload) before being closed.  Bounds memory hold-time for
# half-open messages regardless of source IP.
PRE_AUTH_PAYLOAD_TIMEOUT = 30

# Cluster protocol preamble: each side of a keyed connection sends it before any frame, and the session keys
# are derived from both nonces. See docs/ref/security/cluster-model.md, "Transport Protection".
PROTOCOL_MAGIC = b'WZCP'
PROTOCOL_VERSION = 1
SESSION_NONCE_SIZE = 32
PREAMBLE_FORMAT = f'!4sB{SESSION_NONCE_SIZE}s'
PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)

# Header encrypted at the start of every token: per-direction sequence number, counter and command name.
SEALED_HEADER_FORMAT = '!QI11s'
SEALED_HEADER_SIZE = struct.calcsize(SEALED_HEADER_FORMAT)

# Errors that make the peer untrustworthy: the connection is closed instead of answered.
SESSION_ERROR_CODES = (3025, 3063, 3064)

MAX_CONCURRENT_DIVIDED_MSGS = 10  # maximum number of concurrent divided messages being received. This is used to mitigate DoS attacks with many divided messages.

# Files and strings one connection may have in progress at once. A transfer whose sender gave up is never
# ended, so past the limit the oldest one in progress makes room for the new one.
MAX_INCOMING_FILES = 8
MAX_INCOMING_STRINGS = 256

# Destination paths of the files being received right now, or received whole and not yet claimed by the
# command that uses them, by any connection of this process: a path belongs to one transfer at a time.
_incoming_file_paths = set()

class Response:
    """
    Define and store a response from a request.
    """

    def __init__(self):
        """Class constructor."""
        # Event object which will be set when the response is received.
        self.received_response = asyncio.Event()
        # Response content.
        self.content = None

    async def read(self) -> bytes:
        """Wait until a response is received."""
        await self.received_response.wait()
        return self.content

    def write(self, content):
        """Set the content of a response and notify its availability.

        Parameters
        ----------
        content : bytes
            Content to store in the response.
        """
        self.content = content
        self.received_response.set()


class InBuffer:
    """
    Define a buffer to receive incoming requests.
    """

    divide_flag = b'd'  # flag used to indicate the message is divided

    def __init__(self, total=0):
        """Class constructor.

        Parameters
        ----------
        total : int
            Size of the payload buffer in bytes.
        """
        if total > MAX_TOTAL_SIZE:
            raise exception.WazuhClusterError(3050, extra_message=str(total))
        self.payload = bytearray()  # grows incrementally as data is received
        self.total = total  # total of bytes to receive
        self.received = 0  # number of received bytes
        self.cmd = ''  # request's command in header
        self.flag_divided = b''  # request's command flag to indicate a msg division
        self.counter = 0  # request's counter in the box
        # Whether the header was parsed. A header may end exactly at a read boundary, so 'received == 0'
        # does not tell a new message from one whose payload has not started arriving yet.
        self.header_received = False

    def get_info_from_header(self, header: bytes, header_format: str, header_size: int) -> bytes:
        """Get information contained in the request's header.

        Parameters
        ----------
        header : bytes
            Raw header to process.
        header_format : str
            Struct format of the header.
        header_size : int
            Size in bytes of the header.

        Returns
        -------
        header : bytes
            Buffer without the content of the header.
        """
        self.counter, self.total, cmd = struct.unpack(header_format, header[:header_size])
        self.header_received = True
        # The last Byte of the command is the flag indicating the division
        flag = cmd[-1:]
        self.flag_divided = flag if flag == InBuffer.divide_flag else b''

        # Command is the first 11 B of command without dashes (in case they were added)
        self.cmd = cmd[:-1].split(b' ')[0]
        if self.total > MAX_TOTAL_SIZE :
            raise exception.WazuhClusterError(3050, extra_message=f"Header total size out of range: {self.total}")
        self.payload = bytearray()  # grows incrementally; no pre-allocation on peer-controlled size
        return header[header_size:]

    def receive_data(self, data: bytes) -> bytes:
        """Add received data to payload bytearray.

        Parameters
        ----------
        data : bytes
            Received data.

        Returns
        -------
            Extended data buffer.
        """
        chunk = data[:self.total - self.received]
        len_data = len(chunk)
        self.payload.extend(chunk)
        self.received += len_data
        return data[len_data:]


class SendStringTask:
    """
    Create an asyncio task that can be identified by a task_id specified in advance.
    """
    # Due to a CPython bug in the asyncio library, tasks must be hard-referenced so that they are not deleted
    # by the garbage collector (https://github.com/python/cpython/issues/91887).
    tasks_hard_reference = set()

    def __init__(self, wazuh_common, logger):
        """Class constructor.

        Parameters
        ----------
        wazuh_common : WazuhCommon object
            Instance of WazuhCommon.
        logger : Logger object
            Logger to use during the reception process.
        """
        self.wazuh_common = wazuh_common
        self.coro = self.set_up_coro()
        self.task = asyncio.create_task(self.coro())
        self.tasks_hard_reference.add(self.task)
        self.task.add_done_callback(self.done_callback)
        self.logger = logger

    def set_up_coro(self) -> Callable:
        """Define set_up_coro method. It is implemented differently for master, workers and synchronization types.

        Raises
        -------
        NotImplementedError
            If the method is not implemented.
        """
        raise NotImplementedError

    def done_callback(self, future=None):
        """Function to call when the task is finished.

        Remove string and task_id (if exist) from sync_tasks dict. If task was not cancelled, raise stored exception.
        """
        self.tasks_hard_reference.discard(self.task)
        if not self.task.cancelled():
            task_exc = self.task.exception()
            if task_exc:
                self.logger.error(task_exc)


class ReceiveStringTask:
    """
    Create an asyncio task that can be identified by a task_id specified in advance.
    """

    def __init__(self, wazuh_common, logger, task_id, info_type='agent-info'):
        """Class constructor.

        Parameters
        ----------
        wazuh_common : WazuhCommon object
            Instance of WazuhCommon.
        logger : Logger object
            Logger to use during the receive process.
        task_id : bytes
            Pre-defined task_id to identify this object.
        info_type : str
            Information type handled.
        """
        self.wazuh_common = wazuh_common
        self.coro = self.set_up_coro()
        self.task_id = task_id
        self.info_type = info_type
        self.task = asyncio.create_task(self.coro(self.task_id, self.info_type))
        self.task.add_done_callback(self.done_callback)
        self.logger = logger

    def __str__(self) -> str:
        """Magic method str.

        Returns
        -------
        str
            Task id of this object.
        """
        return self.task_id.decode()

    def set_up_coro(self) -> Callable:
        """Define set_up_coro method. It is implemented differently for master, workers and synchronization types.

        Raises
        -------
        NotImplementedError
            If the method is not implemented.
        """
        raise NotImplementedError

    def done_callback(self, future=None):
        """Function to call when the task is finished.

        Remove string and task_id (if exist) from sync_tasks dict. If task was not cancelled, raise stored exception.
        """
        if self.task_id in self.wazuh_common.in_str:
            # pop() is used instead of 'del' so an exception is never raised here
            self.wazuh_common.in_str.pop(self.task_id, None)
        if self.task_id in self.wazuh_common.sync_tasks:
            del self.wazuh_common.sync_tasks[self.task_id]
        if not self.task.cancelled():
            task_exc = self.task.exception()
            if task_exc:
                self.logger.error(task_exc, exc_info=False)


class ReceiveFileTask:
    """
    Create an asyncio task that can be identified by a task_id.
    """

    def __init__(self, wazuh_common, logger, task_id: bytes = b''):
        """Class constructor.

        Parameters
        ----------
        wazuh_common : WazuhCommon object
            Instance of WazuhCommon.
        logger : Logger object
            Logger to use during the reception process.
        task_id : bytes
            Pre-defined task_id to identify this object. If not specified, a random task_id will be used.
        """
        self.wazuh_common = wazuh_common
        self.coro = self.set_up_coro()
        self.task_id = task_id.decode() if task_id else str(uuid4())
        self.received_information = asyncio.Event()
        self.task = asyncio.create_task(self.coro(self.task_id, self.received_information))
        self.task.add_done_callback(self.done_callback)
        self.filename = ''
        self.logger = logger

    def __str__(self) -> str:
        """Magic method str.

        Returns
        -------
        str
            Task id of this object.
        """
        return self.task_id

    def set_up_coro(self) -> Callable:
        """Define set_up_coro method. It is implemented differently for master, workers and synchronization types.

        Raises
        -------
        NotImplementedError
            If the method is not implemented.
        """
        raise NotImplementedError

    def done_callback(self, future=None):
        """Function to call when the task is finished.

        Remove task_id (if exists) from sync_tasks dict. If task was not cancelled, raise stored exception.
        """
        if self.task_id in self.wazuh_common.sync_tasks:
            del self.wazuh_common.sync_tasks[self.task_id]
        if not self.task.cancelled():
            task_exc = self.task.exception()
            if task_exc:
                self.logger.error(task_exc, exc_info=False)


class Handler(asyncio.Protocol):
    """
    Define common methods for echo clients and servers.
    """

    # Whether this side opened the connection. It selects which derived key is used for sending.
    is_connector = False

    def __init__(self, fernet_key: str, cluster_items: Dict, logger: logging.Logger = None, tag: str = "Handler"):
        """Class constructor.

        Parameters
        ----------
        fernet_key : str
            32 length string used as key to initialize cryptography's Fernet.
        cluster_items : dict
            Cluster.json object containing cluster internal variables.
        logger : Logger object
            Logger object to use.
        tag : str
            Log tag.
        """
        super().__init__()
        # The counter is used to identify each message. If an incoming request has a known ID,
        # it is processed as a response.
        self.counter = random.SystemRandom().randint(0, 2 ** 32 - 1)
        # The box stores all sent messages IDs.
        self.box = {}
        # The div_msg_box stores all divided messages under its IDs.
        self.div_msg_box = {}
        # Defines command length.
        self.cmd_len = 12
        # Defines header length.
        self.header_len = self.cmd_len + 8  # 4 bytes of counter and 4 bytes of message size
        # Defines header format.
        self.header_format = f'!2I{self.cmd_len}s'
        # Stores received data.
        self.in_buffer = b''
        # Stores last received message.
        self.in_msg = InBuffer()
        # Stores incoming file information from file commands.
        self.in_file = {}
        # Full paths of files whose transfer completed with a valid checksum and that no task has claimed yet.
        self.received_files = set()
        # Stores incoming string information from string commands.
        self.in_str = {}
        # Maximum message length to send in a single request.
        self.request_chunk = 5242880
        # Static cluster key. Messages are never encrypted with it directly: the per-connection keys below are
        # derived from it once both preambles are exchanged. None for the plaintext local socket.
        self.cluster_key = fernet_key.encode() if fernet_key else None
        # Nonce sent in our preamble; None until the preamble is sent.
        self.local_nonce = None
        # Fernet objects for each direction of this connection; None until the handshake completes.
        self.send_fernet = None
        self.recv_fernet = None
        # Per-direction sequence numbers of the next message to seal and to open.
        self.send_seq = 0
        self.recv_seq = 0
        # Logging.Logger object used to write logs.
        self.logger = logging.getLogger('wazuh') if not logger else logger
        # Logging tag.
        self.tag = tag
        # Modify filter tags with context vars.
        cluster_utils.context_tag.set(self.tag)
        self.cluster_items = cluster_items
        # Transports in asyncio are an abstraction of sockets.
        self.transport = None
        # Tasks to be interrupted.
        self.interrupted_tasks = set()
        # Asyncio event loop object.
        self.loop = None
        # Abstract server object.
        self.server = None
        # Handle for the per-message payload-completion deadline timer.
        self._payload_deadline = None
        # Whether the reason this connection is being closed was already logged, so connection_lost does not log
        # a second, reason-less line for it.
        self.close_reason_logged = False

    def _start_payload_deadline(self) -> None:
        """Arm a timer that closes this connection if the payload never completes."""
        self._cancel_payload_deadline()
        try:
            loop = asyncio.get_running_loop()
            self._payload_deadline = loop.call_later(PRE_AUTH_PAYLOAD_TIMEOUT, self._close_on_payload_deadline)
        except RuntimeError:
            pass  # no running event loop (e.g. unit tests calling msg_parse directly)

    def _cancel_payload_deadline(self) -> None:
        """Cancel an armed payload-completion deadline, if any."""
        if self._payload_deadline is not None:
            self._payload_deadline.cancel()
            self._payload_deadline = None

    def _close_on_payload_deadline(self) -> None:
        """Close the transport when a declared payload never arrives within the deadline."""
        self.logger.warning("Closing connection: incomplete message payload not received within deadline.")
        self.close_reason_logged = True
        if self.transport is not None:
            self.transport.close()
        self._payload_deadline = None

    def push(self, message: bytes):
        """Send a message to peer.

        Parameters
        ----------
        message : bytes
            Message to send.
        """
        self.transport.write(message)

    def start_session(self) -> None:
        """Start the protocol session once the connection is established.

        A keyed handler sends its preamble and waits for the peer's one before any frame is exchanged. A handler
        without key (the local socket) has nothing to negotiate, so its session is established right away.
        """
        if self.cluster_key is None:
            self.session_established()
            return

        self.local_nonce = os.urandom(SESSION_NONCE_SIZE)
        self.push(struct.pack(PREAMBLE_FORMAT, PROTOCOL_MAGIC, PROTOCOL_VERSION, self.local_nonce))

    def session_established(self) -> None:
        """Hook called once frames can be exchanged. Connectors override it to start their own requests."""
        pass

    def _consume_preamble(self) -> bool:
        """Read the peer's preamble from the input buffer, if it has not been read yet.

        Returns
        -------
        bool
            Whether frames can be parsed from the input buffer.

        Raises
        ------
        WazuhClusterError(3063)
            If the preamble does not carry the supported protocol magic and version.
        """
        if self.cluster_key is None or self.recv_fernet is not None:
            return True
        if len(self.in_buffer) < PREAMBLE_SIZE:
            return False

        magic, version, peer_nonce = struct.unpack(PREAMBLE_FORMAT, self.in_buffer[:PREAMBLE_SIZE])
        if magic != PROTOCOL_MAGIC or version != PROTOCOL_VERSION:
            raise exception.WazuhClusterError(3063, extra_message='unsupported protocol preamble')
        self.in_buffer = self.in_buffer[PREAMBLE_SIZE:]
        self._establish_session(peer_nonce)
        self.session_established()
        return True

    def _establish_session(self, peer_nonce: bytes) -> None:
        """Derive this connection's keys from the cluster key and both preamble nonces.

        Parameters
        ----------
        peer_nonce : bytes
            Nonce received in the peer's preamble.

        Raises
        ------
        WazuhClusterError(3063)
            If our own preamble was never sent.
        """
        if self.local_nonce is None:
            raise exception.WazuhClusterError(3063, extra_message='preamble received before sending ours')

        connector_nonce, acceptor_nonce = (self.local_nonce, peer_nonce) if self.is_connector \
            else (peer_nonce, self.local_nonce)
        salt = connector_nonce + acceptor_nonce

        def derive(direction: bytes) -> cryptography.fernet.Fernet:
            key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                       info=b'wazuh-cluster/1 ' + direction).derive(self.cluster_key)
            return cryptography.fernet.Fernet(base64.urlsafe_b64encode(key))

        c2s, s2c = derive(b'c2s'), derive(b's2c')
        self.send_fernet, self.recv_fernet = (c2s, s2c) if self.is_connector else (s2c, c2s)
        self.send_seq = self.recv_seq = 0

    def _seal(self, command: bytes, counter: int, data: bytes) -> bytes:
        """Encrypt a message bound to this connection, its position and its header.

        The sequence number is not consumed here: msg_build consumes it once all frames are built.

        Parameters
        ----------
        command : bytes
            Command name, without padding.
        counter : int
            Message ID written in the header.
        data : bytes
            Payload to encrypt.

        Returns
        -------
        bytes
            Token to send, or the data itself when the handler has no key.

        Raises
        ------
        WazuhClusterError(3063)
            If the handshake has not completed yet.
        """
        if self.cluster_key is None:
            return data
        if self.send_fernet is None:
            raise exception.WazuhClusterError(3063, extra_message='message built before the handshake completed')

        return self.send_fernet.encrypt(struct.pack(SEALED_HEADER_FORMAT, self.send_seq, counter, command) + data)

    def _open(self, token: bytes, counter: int, command: bytes) -> bytes:
        """Decrypt a received message and check that it is the next one of this connection with this header.

        Parameters
        ----------
        token : bytes
            Received token, already reassembled if the message was divided.
        counter : int
            Message ID read from the header.
        command : bytes
            Command name read from the header.

        Returns
        -------
        bytes
            Decrypted payload, or the token itself when the handler has no key.

        Raises
        ------
        WazuhClusterError(3025)
            If the token cannot be decrypted with this connection's receiving key.
        WazuhClusterError(3063)
            If the handshake has not completed yet.
        WazuhClusterError(3064)
            If the sequence number, counter or command bound in the token do not match.
        """
        if self.cluster_key is None:
            return token
        if self.recv_fernet is None:
            raise exception.WazuhClusterError(3063, extra_message='message received before the handshake completed')

        try:
            plaintext = self.recv_fernet.decrypt(token)
        except cryptography.fernet.InvalidToken:
            raise exception.WazuhClusterError(3025)

        if len(plaintext) < SEALED_HEADER_SIZE:
            raise exception.WazuhClusterError(3064, extra_message='sealed header is truncated')
        seq, sealed_counter, sealed_command = struct.unpack(SEALED_HEADER_FORMAT, plaintext[:SEALED_HEADER_SIZE])
        if seq != self.recv_seq:
            raise exception.WazuhClusterError(3064, extra_message=f'expected message {self.recv_seq}, got {seq}')
        if sealed_counter != counter or sealed_command.rstrip(b'\0') != command:
            raise exception.WazuhClusterError(3064, extra_message='header does not match the sealed header')

        self.recv_seq += 1
        return plaintext[SEALED_HEADER_SIZE:]

    def next_counter(self) -> int:
        """Increase the message ID counter.

        Returns
        -------
        self.counter : int
            New counter.
        """
        self.counter = (self.counter + 1) % (2 ** 32)
        return self.counter

    def msg_build(self, command: bytes, counter: int, data: bytes) -> List[bytearray]:
        """Build messages with header + payload.

        Each message contains a header in self.header_format format that includes self.counter, the data size and the
        command. The data is also encrypted and added to the bytearray starting from the position self.header_len.
        The token also carries the connection's next sequence number, the counter and the command, so the frames
        returned must be pushed in order and before any other message is built.

        Parameters
        ----------
        command : bytes
            Command to send to peer.
        counter : int
            Message ID.
        data : bytes
            Data to send to peer.

        Returns
        -------
        list
            List of Bytes, built messages.
        """
        cmd_len = len(command)
        # cmd_len must be 12 - 1 (Byte reserved for the flag used in message division)
        if cmd_len > self.cmd_len - len(InBuffer.divide_flag):
            raise exception.WazuhClusterError(3024, extra_message=command)

        # Seal the command name as the receiver parses it from the header (up to the first space)
        encrypted_data = self._seal(command.split(b' ')[0], counter, data)
        # Adds - to command until it reaches cmd length
        command = command + b' ' + b'-' * (self.cmd_len - cmd_len - 1)
        encrypted_message_size = self.header_len + len(encrypted_data)

        # Message size is <= request_chunk, send the message
        if len(data) <= self.request_chunk:
            msg = bytearray(encrypted_message_size)
            msg[:self.header_len] = struct.pack(self.header_format, counter, len(encrypted_data), command)
            msg[self.header_len:encrypted_message_size] = encrypted_data
            msg_list = [msg]

        # Message size > request_chunk, send the message divided
        else:
            # Command with the flag d (divided)
            command = command[:-len(InBuffer.divide_flag)] + InBuffer.divide_flag
            msg_list = []
            partial_data_size = 0
            data_size = len(encrypted_data)
            while partial_data_size < data_size:
                message_size = self.request_chunk \
                    if data_size - partial_data_size + self.header_len >= self.request_chunk \
                    else data_size - partial_data_size + self.header_len

                # Last divided message, remove the flag
                if message_size == data_size - partial_data_size + self.header_len:
                    command = command[:-len(InBuffer.divide_flag)] + b'-' * len(InBuffer.divide_flag)

                msg = bytearray(message_size)
                msg[:self.header_len] = struct.pack(self.header_format, counter, message_size - self.header_len,
                                                    command)
                msg[self.header_len:message_size] = encrypted_data[
                                                    partial_data_size:partial_data_size + message_size - self.header_len]
                partial_data_size += message_size - self.header_len
                msg_list.append(msg)

        # Consume the sequence number only once every frame is built, so a failed build leaves no gap
        if self.send_fernet is not None:
            self.send_seq += 1
        return msg_list

    def _check_incoming_frame(self, size: int, divided: bool) -> None:
        """Refuse a frame a peer that has not proven the cluster key must not be allowed to send, or one too large.

        Until a whole message of this peer has decrypted under the session key (recv_seq advances only in _open), a
        keyed connection accepts only the hello, which is a single small frame: it must not make the event loop
        buffer and join a divided message, nor buffer and decrypt a single frame larger than one chunk. A divided
        frame is a piece of one token and cannot be authenticated on its own; the hello, on both sides, is never
        divided. No sender builds a frame larger than request_chunk, which MAX_CHUNK_SIZE bounds.

        Parameters
        ----------
        size : int
            Payload size declared in the frame header.
        divided : bool
            Whether the frame carries the division flag.

        Raises
        ------
        WazuhClusterError(3063)
            If the peer has not proven the key yet, or the frame is larger than MAX_CHUNK_SIZE.
        """
        if self.cluster_key is not None and self.recv_seq == 0:
            if divided:
                raise exception.WazuhClusterError(3063, extra_message='divided message received before the handshake '
                                                                      'completed')
            if size > MAX_CHUNK_SIZE:
                raise exception.WazuhClusterError(3063, extra_message=f'message of {size} bytes received before the '
                                                                      f'handshake exceeds the maximum of '
                                                                      f'{MAX_CHUNK_SIZE}')
        if divided and size > MAX_CHUNK_SIZE:
            raise exception.WazuhClusterError(3063, extra_message=f'divided message chunk of {size} bytes exceeds '
                                                                  f'the maximum of {MAX_CHUNK_SIZE}')

    def msg_parse(self) -> bool:
        """Parse an incoming message.

        Returns
        -------
        bool
            Whether a message was parsed or not.
        """
        if self.in_buffer:
            # Check if a new message was received.
            if not self.in_msg.header_received and len(self.in_buffer) >= self.header_len:
                # A new message has been received. Both header and payload must be processed.
                self.in_buffer = self.in_msg.get_info_from_header(header=self.in_buffer,
                                                                  header_format=self.header_format,
                                                                  header_size=self.header_len)
                self._check_incoming_frame(self.in_msg.total, bool(self.in_msg.flag_divided))
                self.in_buffer = self.in_msg.receive_data(data=self.in_buffer)
                # If payload bytes are still outstanding, arm the completion deadline so a
                # peer that stops after the header cannot hold memory indefinitely.
                if self.in_msg.total > 0 and self.in_msg.received < self.in_msg.total:
                    self._start_payload_deadline()
                return True
            elif self.in_msg.header_received:
                # The previous message has not been completely received yet. No header to parse, just payload.
                self.in_buffer = self.in_msg.receive_data(data=self.in_buffer)
                return True

        return False

    def get_messages(self) -> Tuple[bytes, int, bytes, bytes]:
        """Get received command, counter, payload and flag_divided.

        Called when data is received in the transport. It decrypts the received data and returns it using generators.
        If the data received in the transport contains multiple separated messages, it will return all of them in
        separate yields.

        Yields
        -------
        bytes
            Last received message command.
        int
            Counter.
        bytes
            Payload.
        bytes
            Flag_divided.
        """
        parsed = self.msg_parse()

        while parsed:
            if self.in_msg.received == self.in_msg.total:
                # Full payload received — cancel any outstanding completion deadline.
                self._cancel_payload_deadline()
                # Decrypt received message if it is not a part of a divided message
                decrypted_payload = \
                    self._open(bytes(self.in_msg.payload), self.in_msg.counter, self.in_msg.cmd) \
                        if not self.in_msg.flag_divided and self.in_msg.counter not in self.div_msg_box \
                        else bytes(self.in_msg.payload)
                yield self.in_msg.cmd, self.in_msg.counter, decrypted_payload, self.in_msg.flag_divided
                self.in_msg = InBuffer()
            else:
                break
            parsed = self.msg_parse()

    async def send_request(self, command: bytes, data: bytes) -> Union[exception.WazuhClusterError, Any]:
        """Send a request to peer and wait for the response to be received and processed.

        Parameters
        ----------
        command : bytes
            Command to send.
        data : bytes
            Data to send.

        Returns
        -------
        response_data : bytes
            Response from peer.
        """
        response = Response()
        msg_counter = self.next_counter()
        self.box[msg_counter] = response
        try:
            msgs = self.msg_build(command, msg_counter, data)
            for msg in msgs:
                self.push(msg)
        except MemoryError:
            self.request_chunk //= 2
            raise exception.WazuhClusterError(3026)
        except Exception as e:
            raise exception.WazuhClusterError(3018, extra_message=str(e))
        try:
            # A lock is hold until response.write() is called inside data_received() method.
            response_data = await asyncio.wait_for(response.read(),
                                                   timeout=self.cluster_items['intervals']['communication'][
                                                       'timeout_cluster_request'])
            del self.box[msg_counter]
        except asyncio.TimeoutError:
            self.box[msg_counter] = None
            raise exception.WazuhClusterError(3020, extra_message=command.decode())
        return response_data

    async def get_chunks_in_task_id(self, task_id: bytes, error_command: bytes) -> dict:
        """Function in charge of collecting the chunks stored under task_id.

        Parameters
        ----------
        task_id : bytes
            Pre-defined task_id to identify this object.
        error_command : bytes
            Command sent to the sender node in case of error.

        Returns
        -------
        data : dict
            Chunks collected through task_id.
        """
        try:
            # Chunks were stored under 'task_id' as an string.
            received_string = self.in_str[task_id].payload
            data = json.loads(received_string.decode())
        except KeyError as e:
            with contextlib.suppress(Exception):
                await self.send_request(command=error_command,
                                        data=f'error while trying to access string under task_id {str(e)}.'.encode())
            raise exception.WazuhClusterError(3035, extra_message=f"it should be under task_id {str(e)}, "
                                                                  f"but it's empty.")
        except ValueError as e:
            with contextlib.suppress(Exception):
                await self.send_request(command=error_command,
                                        data=f'error while trying to load JSON: {str(e)}'.encode())
            raise exception.WazuhClusterError(3036, extra_message=str(e))

        return data

    async def update_chunks_wdb(self, data: dict, info_type: str, logger: logging.Logger, error_command: bytes,
                                timeout: int, chunk_errors_as_debug: bool = False) -> dict:
        """Send the received data to WDB and returns the result of the operation.

        Parameters
        ----------
        data : dict
            Dict containing command and list of chunks to be sent to wazuh-manager-db.
        info_type : str
            Information type handled.
        logger : Logger object
            Logger to use.
        error_command : bytes
            Command sent to the sender node in case of error.
        timeout : int
            Seconds to wait before stopping the task.
        chunk_errors_as_debug : bool
            Whether to log chunk errors with debug level instead of error. Used when the caller
            retries rejected chunks and the rejection is expected to be transient.

        Returns
        -------
        result : dict
            Dict containing number of updated chunks, error messages (if any) and time spent.
        """
        try:
            result = await send_data_to_wdb(data, timeout, info_type=info_type)
        except Exception as e:
            print(f'error processing {info_type} chunks in process pool: {str(e)}'.encode())
            with contextlib.suppress(Exception):
                await self.send_request(command=error_command,
                                        data=f'error processing {info_type} chunks in process pool: {str(e)}'.encode())
            raise exception.WazuhClusterError(3037, extra_message=str(e))

        # Log information about the results
        for error in result['error_messages']['others']:
            logger.error(error)

        for error in result['error_messages']['chunks']:
            logger.debug2(f'Chunk {error[0] + 1}/{len(data["chunks"])}: {data["chunks"][error[0]]}')
            error_log = f'Wazuh-db response for chunk {error[0] + 1}/{len(data["chunks"])} was not "ok": {error[1]}'
            logger.debug(error_log) if chunk_errors_as_debug else logger.error(error_log)

        logger.debug(f'{result["updated_chunks"]}/{len(data["chunks"])} chunks updated in wazuh-manager-db '
                     f'in {result["time_spent"]:.3f}s.')
        result['error_messages'] = [error[1] for error in result['error_messages']['chunks']]

        # Handed to the local remoted and never sent back: callers serialize this dict to the peer as the apply's
        # result, and that reply stays what it was.
        self.publish_agent_groups(result.pop('registry_publications', []))

        return result

    def publish_agent_groups(self, publications: list) -> None:
        """Hand the per-chunk publications of an agent-groups apply to the local remoted's registry.

        A no-op here: only a worker publishes (`WorkerHandler` overrides it). Must never block nor raise.

        Parameters
        ----------
        publications : list of dict
            One publication per chunk, in chunk order (see `send_data_to_wdb`).
        """

    async def send_file(self, filename: str, task_id: bytes = None) -> int:
        """Send a file to peer, slicing it into chunks.

        Parameters
        ----------
        filename : str
            Full path of the file to send.
        task_id : bytes
            Task identifier to stop sending file if needed.

        Returns
        -------
        sent_size : int
            Number of bytes that were successfully sent.
        """
        if not os.path.exists(filename):
            raise exception.WazuhClusterError(3034, extra_message=filename)

        sent_size = 0
        filename = filename.encode()
        relative_path = filename.replace(common.WAZUH_PATH.encode(), b'')

        try:
            # Tell to the destination node where (inside wazuh_path) the file has to be written.
            await self.send_request(command=b'new_file', data=relative_path)
        except exception.WazuhClusterError as e:
            if e.code != 3020:
                raise e

        # Send each chunk so it is updated in the destination.
        file_hash = hashlib.sha256()
        with open(filename, 'rb') as f:
            for chunk in iter(lambda: f.read(self.request_chunk - len(relative_path) - 1), b''):
                try:
                    await self.send_request(command=b'file_upd', data=relative_path + b' ' + chunk)
                except exception.WazuhClusterError as e:
                    if e.code != 3020:
                        raise e
                file_hash.update(chunk)
                sent_size += len(chunk)
                if task_id in self.interrupted_tasks:
                    break

        try:
            # Close the destination file descriptor so the file in memory is dumped to disk.
            await self.send_request(command=b'file_end', data=relative_path + b' ' + file_hash.digest())
        except exception.WazuhClusterError as e:
            if e.code != 3020:
                raise e

        return sent_size

    async def send_string(self, my_str: bytes) -> bytes:
        """Send a large string to peer, slicing it into chunks.

        Parameters
        ----------
        my_str : bytes
            String to send.

        Returns
        -------
        task_id : bytes
             Whether sending was successful or not.
        """
        # Reserve space in destination node and obtain ID to send this string to.
        total = len(my_str)
        try:
            task_id = await self.send_request(command=b'new_str', data=str(total).encode())
            # A refusal is returned, not raised: it is handled like any other failure to reserve the string.
            if isinstance(task_id, exception.WazuhException):
                raise task_id
        except exception.WazuhException as e:
            task_id = str(e).encode()
            self.logger.error(f'There was an error while trying to send a string: {str(e)}', exc_info=False)
            with contextlib.suppress(exception.WazuhClusterError):
                await self.send_request(command=b'err_str', data=str(total).encode())
        else:
            # Send chunks of the string to the destination node, indicating the ID of the string.
            local_req_chunk = self.request_chunk - len(task_id) - 1
            for c in range(0, total, local_req_chunk):
                with contextlib.suppress(exception.WazuhClusterError):
                    await self.send_request(command=b'str_upd', data=task_id + b' ' + my_str[c:c + local_req_chunk])

        return task_id

    def get_manager(self):
        """Get the manager object that created this Handler.

        Raises
        -------
        NotImplementedError
            If the method is not implemented.
        """
        raise NotImplementedError

    async def forward_dapi_response(self, data: bytes):
        """Forward a distributed API response from master node.

        Parameters
        ----------
        data : bytes
            Bytes containing local client name and string id separated by ' '.
        """
        client, string_id = data.split(b' ', 1)
        client = client.decode()
        try:
            res = await self.get_manager().local_server.clients[client].send_string(self.in_str[string_id].payload)
            await self.get_manager().local_server.clients[client].send_request(b'dapi_res', res)
        except Exception as e:
            self.logger.error(f"Error sending API response to local client: {e}")
            if isinstance(e, exception.WazuhException):
                exc = json.dumps(e, cls=WazuhJSONEncoder)
            else:
                exc = json.dumps(exception.WazuhClusterError(1000, extra_message=str(e)), cls=WazuhJSONEncoder)
            with contextlib.suppress(Exception):
                await self.send_request(b'dapi_err', exc.encode())
        finally:
            # Remove the string after using it
            self.in_str.pop(string_id, None)

    async def forward_sendsync_response(self, data: bytes):
        """Forward a sendsync response from master node.

        Parameters
        ----------
        data : bytes
            Bytes containing local client name and string id separated by ' '.
        """
        client, string_id = data.split(b' ', 1)
        client = client.decode()
        try:
            await self.get_manager().local_server.clients[client].send_request(b'ok', self.in_str[string_id].payload)
        except Exception as e:
            if isinstance(e, exception.WazuhException):
                if e.code == 3020:
                    return
                else:
                    exc = json.dumps(e, cls=WazuhJSONEncoder)
            else:
                exc = json.dumps(exception.WazuhClusterError(1000, extra_message=str(e)), cls=WazuhJSONEncoder)
            with contextlib.suppress(Exception):
                self.logger.error(f"Error sending sendsync response to local client: {e}")
                await self.send_request(b'sendsync_err', exc.encode())
        finally:
            # Remove the string after using it
            self.in_str.pop(string_id, None)

    def data_received(self, message: bytes) -> None:
        """Handle received data from other peer.

        This method overrides asyncio.protocols.Protocol.data_received. It parses the message received, process
        the response and notify that the corresponding Response object (inside self.box[counter]) is available.

        Parameters
        ----------
        message : bytes
            Received data.
        """
        self.in_buffer += message
        try:
            if not self._consume_preamble():
                return
            for command, counter, payload, flag_divided in self.get_messages():
                # If the message is a divided one
                if flag_divided == InBuffer.divide_flag:
                    # Check number of concurrent divided messages
                    if len(self.div_msg_box) >= MAX_CONCURRENT_DIVIDED_MSGS and counter not in self.div_msg_box:
                        raise WazuhClusterError(3051, extra_message=str(len(self.div_msg_box)))

                    current_size = len(self.div_msg_box.get(counter, b''))
                    if current_size + len(payload) > MAX_TOTAL_SIZE:
                        raise WazuhClusterError(3050, extra_message=str(current_size + len(payload)))
                    # Extended in place: concatenating would copy the whole accumulated message on every chunk,
                    # which is quadratic in the number of chunks.
                    self.div_msg_box.setdefault(counter, bytearray()).extend(payload)

                else:
                    # If the message is the last part of a division, join it.
                    if counter in self.div_msg_box:
                        self.div_msg_box[counter].extend(payload)
                        payload = self.div_msg_box.pop(counter)
                        # Decrypt the joined payload
                        payload = self._open(bytes(payload), counter, command)
                    # If the message is the response of a previously sent request.
                    if counter in self.box:
                        if self.box[counter] is None:
                            # Delete entry for previously expired request, just in case is received too late.
                            del self.box[counter]
                        else:
                            # If the message is not related to any previously sent request.
                            self.box[counter].write(self.process_response(command, payload))
                    else:
                        self.dispatch(command, counter, payload)

        except exception.WazuhClusterError as e:
            if e.code == 3050:
                self.logger.warning(
                    f"[Cluster] Payload too large. Possible DoS attempt. "
                    f"Details: {e.message} bytes received, but the maximum allowed is {MAX_TOTAL_SIZE} bytes. "
                    f"Closing connection."
                )
                self.close_reason_logged = True
                if self.transport:
                    self.close()
                return
            elif e.code in SESSION_ERROR_CODES:
                self.logger.error(f"[Cluster] {e}. Closing connection.")
                self.close_reason_logged = True
                if self.transport:
                    self.close()
                return
            else:
                raise e

        except Exception:
            self.logger.exception("[Cluster] Unexpected error in data_received")

    def dispatch(self, command: bytes, counter: int, payload: bytes) -> None:
        """Process a received message and send a response.

        Parameters
        ----------
        command : bytes
            Command received.
        counter : int
            Message ID.
        payload : bytes
            Data received.
        """
        try:
            command, payload = self.process_request(command, payload)
        except exception.WazuhException as e:
            self.log_request_error(command, e)
            command, payload = b'err', json.dumps(e, cls=WazuhJSONEncoder).encode()
        except Exception as e:
            self.logger.error(f"Unhandled error processing request '{command}': {e}", exc_info=True)
            command, payload = b'err', json.dumps(exception.WazuhInternalError(1000, extra_message=str(e)),
                                                  cls=WazuhJSONEncoder).encode()
        if command is not None:
            msgs = self.msg_build(command, counter, payload)
            for msg in msgs:
                self.push(msg)

    def log_request_error(self, command: bytes, error: exception.WazuhException) -> None:
        """Log an error raised while processing a request. The error is sent back to the requester either way.

        Parameters
        ----------
        command : bytes
            Command being processed.
        error : WazuhException
            Error raised.
        """
        self.logger.error(f"Internal error processing request '{command}': {error}")

    def close(self):
        """Close the connection."""
        self.transport.close()

    def process_request(self, command: bytes, data: bytes) -> Tuple[bytes, bytes]:
        """Define available commands for both master and clients.

        Parameters
        ----------
        command : bytes
            Received command from other peer.
        data : bytes
            Received data from other peer.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        if command == b'echo':
            return self.echo(data)
        elif command == b'new_file':
            return self.receive_file(data)
        elif command == b'new_str':
            return self.receive_str(data)
        elif command == b'file_upd':
            return self.update_file(data)
        elif command == b'str_upd':
            return self.str_upd(data)
        elif command == b'err_str':
            return self.process_error_str(data)
        elif command == b'file_end':
            return self.end_file(data)
        elif command == b'cancel_task':
            return self.cancel_task(data)
        elif command == b'dapi_err':
            return self.process_dapi_error(data)
        else:
            return self.process_unknown_cmd(command)

    def process_response(self, command: bytes, payload: bytes) -> bytes:
        """Define response commands for both master and client.

        Parameters
        ----------
        command : bytes
            Received response command from other peer.
        payload : bytes
            Received data from other peer.

        Returns
        -------
        bytes
            Result message.
        """
        if command == b'ok':
            return payload
        elif command == b'err':
            return self.process_error_from_peer(payload)
        else:
            return b"Unkown response command received: " + command

    def echo(self, data: bytes) -> Tuple[bytes, bytes]:
        """Define response to 'echo' command.

        Parameters
        ----------
        data : bytes
            Message to send.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        return b'ok', data

    def process_dapi_error(self, data: bytes) -> Tuple[bytes, bytes]:
        """Send DAPI error command to client.

        Parameters
        ----------
        data : bytes
            Bytes containing client and error message separated by ' '.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        dapi_client, error_msg = data.split(b' ', 1)
        if dapi_client.decode() in self.server.local_server.clients:
            try:
                asyncio.create_task(
                    self.server.local_server.clients[dapi_client.decode()].send_request(b'dapi_err', error_msg))
            except exception.WazuhClusterError:
                raise exception.WazuhClusterError(3025)
        else:
            raise exception.WazuhClusterError(3032, extra_message=dapi_client.decode())
        return b'ok', b'DAPI error forwarded to worker'

    def receive_file(self, data: bytes) -> Tuple[bytes, bytes]:
        """Create a file descriptor to store the incoming file.

        Parameters
        ----------
        data : bytes
            Relative path to the file.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        # Decode path requested by peer node
        rel = data.decode()

        dst = os.path.realpath(os.path.join(common.WAZUH_PATH, rel.lstrip("/")))

        if not any(os.path.commonpath([dst, root]) == root for root in _ALLOWED_PREFIXES):
            return b"err", b"Write path not allowed"

        # The same name again on this connection starts the transfer over. A path another connection is
        # writing is left to it: opening it here would empty the file under that transfer.
        if data in self.in_file:
            self.discard_incoming_file(data, "the peer started it again")
        elif dst in self.received_files:
            # Received whole on this connection and never claimed: the peer sends it again.
            self.received_files.discard(dst)
            _incoming_file_paths.discard(dst)
        elif dst in _incoming_file_paths:
            return b"err", b"File is already being received"

        # A sender that gave up never ends its transfer: the oldest one in progress makes room.
        while len(self.in_file) >= MAX_INCOMING_FILES:
            self.discard_incoming_file(next(iter(self.in_file)),
                                       f"the peer has {MAX_INCOMING_FILES} files in progress and started another")

        # O_NOFOLLOW refuses a link swapped in after the check above, as the last component only.
        try:
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o666)
        except OSError as e:
            return b"err", f"Cannot open file: {e.strerror}".encode()

        self.in_file[data] = {"fd": os.fdopen(fd, "wb"), "checksum": hashlib.sha256(), "path": dst}
        _incoming_file_paths.add(dst)

        return b"ok ", b"Ready to receive new file"

    def discard_incoming_file(self, name: bytes, reason: str):
        """Give up a file that is being received: close it and remove what was written of it.

        Parameters
        ----------
        name : bytes
            Name the peer gave the file in its `new_file` command.
        reason : str
            Why it is given up, for the log.
        """
        incoming = self.in_file.pop(name, None)
        if incoming is None:
            return
        self.logger.debug(f"Discarding the unfinished file {incoming['path']}: {reason}.")
        _incoming_file_paths.discard(incoming['path'])
        with contextlib.suppress(Exception):
            incoming['fd'].close()
        with contextlib.suppress(OSError):
            os.unlink(incoming['path'])

    def discard_incoming_transfers(self):
        """Give up every file and string this connection was receiving. Called when the connection is lost.

        Nothing else would: the descriptors stayed open, and the partial files on disk, for as long as the
        handler object lived.
        """
        for name in list(self.in_file):
            self.discard_incoming_file(name, "the connection was lost")
        if self.in_str:
            self.logger.debug(f"Discarding {len(self.in_str)} unfinished string(s): the connection was lost.")
        self.in_str.clear()
        # Received whole, but the command that would have used them never came.
        for path in self.received_files:
            self.logger.debug(f"Removing the unclaimed file {path}: the connection was lost.")
            _incoming_file_paths.discard(path)
            with contextlib.suppress(OSError):
                os.unlink(path)
        self.received_files.clear()

    def update_file(self, data: bytes) -> Tuple[bytes, bytes]:
        """Update file content.

        Parameters
        ----------
        data : bytes
            Bytes containing filepath and data separated by ' '.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        name, file_content = data.split(b' ', 1)
        if name not in self.in_file:
            return b"err", b"File is not being received"
        self.in_file[name]['fd'].write(file_content)
        self.in_file[name]['checksum'].update(file_content)
        return b"ok", b"File updated"

    def end_file(self, data: bytes) -> Tuple[bytes, bytes]:
        """Close file descriptor (write file in disk) and check its SHA256.

        A file whose checksum does not match is removed: nothing would ever use it.

        Parameters
        ----------
        data : bytes
            File SHA256.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        name, checksum = data.split(b' ', 1)
        if name not in self.in_file:
            return b"err", b"File is not being received"
        if self.in_file[name]['checksum'].digest() == checksum:
            incoming = self.in_file.pop(name)
            incoming['fd'].close()
            # The path stays taken until a command claims the file or the connection is lost.
            self.received_files.add(incoming['path'])
            return b"ok", b"File received correctly"
        else:
            self.discard_incoming_file(name, "its checksum does not match")
            return b"err", b"File wasn't correctly received. Checksums aren't equal."

    def cancel_task(self, data: bytes) -> Tuple[bytes, bytes]:
        """Add task_id to interrupted_tasks and log the error message.

        Parameters
        ----------
        data : bytes
            String containing task_id and WazuhJSONEncoded object with the exception details.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        task_id, error_details = data.split(b' ', 1)
        error_json = json.loads(error_details, object_hook=as_wazuh_object)
        if task_id != b'None':
            self.interrupted_tasks.add(task_id)
            self.logger.error(f'The task was canceled due to the following error on the remote node: {error_json}',
                              exc_info=False)
        else:
            self.logger.error(f'The task was requested to be canceled but no task_id was received: {error_json}',
                              exc_info=False)

        return b'ok', b'Request received correctly'

    def receive_str(self, data: bytes) -> Tuple[bytes, bytes]:
        """Create a bytearray with the string size.

        Parameters
        ----------
        data : bytes
            String size.

        Returns
        -------
        bytes
            Result.
        bytes
            String ID.
        """
        requested_size = int(data)

        if requested_size > MAX_TOTAL_SIZE:
            return b"err", b"Requested size exceeds maximum allowed limit"

        # A string whose sender gave up, or that no command ever claimed, is never removed: the oldest one
        # in progress makes room.
        while len(self.in_str) >= MAX_INCOMING_STRINGS:
            self.in_str.pop(next(iter(self.in_str)), None)
            self.logger.debug(f"Discarding the oldest unfinished string: the peer has {MAX_INCOMING_STRINGS} "
                              "in progress and started another.")

        name = str(random.SystemRandom().randint(0, 2 ** 32 - 1)).encode()
        self.in_str[name] = InBuffer(total=requested_size)

        return b"ok", name

    def str_upd(self, data: bytes) -> Tuple[bytes, bytes]:
        """Update string contents.

        Parameters
        ----------
        data : bytes
            Bytes containing string ID and data separated by ' '.

        Returns
        -------
        bytes
            Result.
        bytes
            String ID.
        """
        name, str_data = data.split(b' ', 1)
        if name not in self.in_str:
            return b"err", b"String is not being received"
        self.in_str[name].receive_data(str_data)
        return b"ok", b"String updated"

    def process_error_str(self, expected_len: bytes) -> Tuple[bytes, bytes]:
        """Search and delete item inside self.in_str.

        If null byetearray is created inside self.in_str and its len is the same as 'expected_len', it can be
        inferred that said item is garbage consequence of an incorrect communication and should be deleted.

        Parameters
        ----------
        expected_len : bytes
            Expected length of bytearray. If any bytearray has this length and its content is null, it will be deleted.

        Returns
        -------
        bytes
            Result.
        bytes
            Task_id of deleted item, if found.
        """
        # Regex to find any character different to '\x00' (null) inside a string.
        regex = re.compile(b'[^\x00]')
        expected_len = int(expected_len.decode())

        for item in list(self.in_str):
            if self.in_str.get(item, None) and self.in_str.get(item).total == expected_len and not \
                    regex.match(self.in_str.get(item).payload):
                self.in_str.pop(item, None)
                return b'ok', item

        return b'ok', b'None'

    def process_unknown_cmd(self, command: bytes) -> Tuple[bytes, bytes]:
        """Define message when an unknown command is received.

        Parameters
        ----------
        command : bytes
            Command received from peer.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        return b'err', f"unknown command '{command}'".encode()

    def process_error_from_peer(self, data: bytes) -> bytes:
        """Handle errors in requests.

        Parameters
        ----------
        data : bytes
            Error message from peer.

        Returns
        -------
        exc : dict, Exception
            Received error.
        """
        try:
            exc = json.loads(data.decode(), object_hook=as_wazuh_object)
        except json.JSONDecodeError:
            exc = exception.WazuhClusterError(3000, extra_message=data.decode())

        return exc

    def setup_task_logger(self, task_tag: str):
        """Create logger with a task_tag.

        Parameters
        ----------
        task_tag : str
            Tag describing the synchronization process.

        Returns
        -------
        task_logger : logging.Logger
            Logger created.
        """
        task_logger = self.logger.getChild(task_tag)
        task_logger.addFilter(cluster_utils.ClusterFilter(tag=self.tag, subtag=task_tag))
        return task_logger

    async def wait_for_file(self, file, task_id):
        """Wait until asyncio event is set.

        Parameters
        ----------
        file : asyncio.Event
            Event that will be set when a file is completely received.
        task_id : str
            ID of the task related to the file received.

        Raises
        -------
        exc : WazuhClusterError
            Timeout exception.
        """
        try:
            await asyncio.wait_for(file.wait(),
                                   timeout=self.cluster_items['intervals']['communication']['timeout_receiving_file'])
        except Exception as e:
            if isinstance(e, asyncio.TimeoutError):
                exc = exception.WazuhClusterError(3039)
            else:
                exc = exception.WazuhClusterError(3040, extra_message=str(e))
            # Notify the sending node to stop its task.
            with contextlib.suppress(Exception):
                await self.send_request(command=b"cancel_task",
                                        data=f"{task_id} {json.dumps(exc, cls=WazuhJSONEncoder)}".encode())
            raise exc

    async def log_exceptions(self, f):
        """Catch and log any exception raised while calling 'f'.

        Parameters
        ----------
        f : Coroutine
            Function to run.
        """
        try:
            return await f
        except Exception as e:
            self.logger.error(str(e))


class WazuhCommon:
    """
    Task implementing common methods for both clients and servers that are Wazuh specific.
    """

    def __init__(self):
        """Class constructor."""
        self.sync_tasks = {}

    @staticmethod
    async def recalculate_group_hash(logger) -> None:
        """Recalculate agent-group hash in the DB.

        Parameters
        ----------
        logger : Logger object
            Logger to use during the recalculation process.
        """
        try:
            # Recalculate group hashes before retrieving agent groups info
            logger.debug('Recalculating agent-group hash.')
            await AsyncWazuhDBConnection().run_wdb_command(command='global recalculate-agent-group-hashes')
        except (exception.WazuhInternalError, exception.WazuhError) as e:
            logger.warning(f'Error {e.code} executing recalculate agent-group hash command: {e.message}')

    def get_logger(self, logger_tag: str = '') -> logging.Logger:
        """Get a logger object.

        Parameters
        ----------
        logger_tag : str
            Logger task to return. If empty, it will return main class logger.

        Raises
        -------
        NotImplementedError
            If the method is not implemented.
        """
        raise NotImplementedError

    def setup_send_info(self, send_task_class: Callable, data: bytes = b'', logger_tag: str = ''):
        """Create SendTaskClass object.

        Parameters
        ----------
        send_task_class : Callable
            Class used to create an object.
        data : bytes
            Information used to create the object.
        logger_tag : str
            Logger task to use. If empty, it will use main class logger.

        Returns
        -------
        bytes
            Result.
        bytes
            Task ID.
        """
        my_task = send_task_class(self, self.get_logger(logger_tag))
        return b'ok', str(my_task).encode()

    def setup_receive_file(self, receive_task_class: Callable, data: bytes = b'', logger_tag: str = ''):
        """Create ReceiveTaskClass object and add it to sync_tasks dict.

        Parameters
        ----------
        receive_task_class : Callable
            Class used to create an object.
        data : bytes
            Information used to create the object.
        logger_tag : str
            Logger task to use. If empty, it will use main class logger.

        Returns
        -------
        bytes
            Result.
        bytes
            Task ID.
        """
        my_task = receive_task_class(self, self.get_logger(logger_tag), data)
        self.sync_tasks[my_task.task_id] = my_task
        return b'ok', str(my_task).encode()

    def end_receiving_file(self, task_and_file_names: str, logger_tag: str = '') -> Tuple[bytes, bytes]:
        """Store full path to the received file in task_id and notify its availability.

        Parameters
        ----------
        task_and_file_names : str
            String containing task ID and relative filepath separated by ' '.
        logger_tag : str
            Logger task to use. If empty, it will use main class logger.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        task_id, filename = task_and_file_names.split(' ', 1)

        safe_path = os.path.realpath(os.path.join(common.WAZUH_PATH, filename.lstrip("/")))

        if not any(os.path.commonpath([safe_path, root]) == root for root in _ALLOWED_PREFIXES):
            self.get_logger(logger_tag).error(f"Write path not allowed")
            raise exception.WazuhClusterError(3027, extra_message=task_id)

        if task_id not in self.sync_tasks:
            self.get_logger(logger_tag).error(f"Task {task_id} not found in sync_tasks")
            raise exception.WazuhClusterError(3027, extra_message=task_id)

        if safe_path not in self.received_files:
            self.get_logger(logger_tag).error(f"File {safe_path} was not received for task {task_id}")
            raise exception.WazuhClusterError(3027, extra_message=task_id)
        self.received_files.discard(safe_path)
        _incoming_file_paths.discard(safe_path)

        # Set full path to file for task 'task_id' and notify it is ready to be read, so the lock is released.
        self.sync_tasks[task_id].filename = safe_path
        self.sync_tasks[task_id].received_information.set()
        return b'ok', b'File correctly received'

    def error_receiving_file(self, task_id_and_error_details: str, logger_tag: str = '') -> Tuple[bytes, bytes]:
        """Handle reported error by peer in the send file process.

        Remove received file if taskname was specified. Replace filepath with the received error details and notify
        its availability.

        Parameters
        ----------
        task_id_and_error_details : str
             WazuhJSONEncoded object with the exception details.
        logger_tag : str
            Logger task to use. If empty, it will use main class logger.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        task_id, error_details = task_id_and_error_details.split(' ', 1)
        error_details_json = json.loads(error_details, object_hook=as_wazuh_object)
        if not isinstance(error_details_json, Exception):
            self.get_logger(logger_tag).error(f"Invalid error details received for task {task_id}")
            return b'ok', b'Error received'
        if task_id in self.sync_tasks:
            if not isinstance(self.sync_tasks[task_id].filename, str):
                self.get_logger(logger_tag).error(f"Task {task_id} already holds an error, ignoring additional report")
                return b'ok', b'Error received'

            # Remove filename if exists
            if os.path.exists(self.sync_tasks[task_id].filename):
                try:
                    os.remove(self.sync_tasks[task_id].filename)
                except Exception as e:
                    self.get_logger(logger_tag).error(f"Attempt to delete file {self.sync_tasks[task_id].filename} "
                                                      f"failed: {e}")
            self.sync_tasks[task_id].filename = error_details_json
            self.sync_tasks[task_id].received_information.set()
        else:
            self.get_logger(logger_tag).error(f"Error in synchronization process: {error_details_json}")
        return b'ok', b'Error received'

    def get_node(self):
        """Get basic information about the node.

        Returns
        -------
        dict
            Basic node information.
        """
        return self.get_manager().get_node()


class SyncTask:
    """
    Common class for master/worker sync tasks.
    """

    def __init__(self, cmd: bytes, logger, manager):
        """Class constructor.

        Parameters
        ----------
        cmd : bytes
            Request command to send to the master/worker.
        logger : Logger object
            Logger to use during synchronization process.
        manager : MasterHandler/WorkerHandler object
            The MasterHandler/WorkerHandler object that creates this one.
        """
        self.cmd = cmd
        self.logger = logger
        self.server = manager

    async def request_permission(self):
        """Request permission to start synchronization process with the master.

        Returns
        -------
        bool
            Whether permission is granted.
        """
        try:
            result = await self.server.send_request(command=self.cmd + b'_p', data=b'')
        except Exception as e:
            self.logger.error(f"Error asking for permission: {e}")
        else:
            if result == b'True':
                self.logger.debug("Permission to synchronize granted.")
                return True
            else:
                self.logger.debug(f"Master didn't grant permission to start a new synchronization: {result}")

        return False

    async def sync(self, *args, **kwargs):
        """Define sync() method. It is implemented differently for files and strings synchronization.

        Parameters
        ----------
        args
            Positional arguments for parent constructor class.
        kwargs
            Keyword arguments for parent constructor class.

        Raises
        -------
        NotImplementedError
            If the method is not implemented.
        """
        raise NotImplementedError


class SyncFiles(SyncTask):
    """
    Define methods to synchronize files with a remote node.
    """

    async def sync(self, files: Iterable, files_metadata: Dict, metadata_len: int, task_pool=None,
                   zip_limit: int = None):
        """Send metadata and files to other node.

        Parameters
        ----------
        files : Iterable
            File paths which will be zipped and sent to the receiving node.
        files_metadata : dict
            Paths (keys) and metadata (values) of the files to be sent. This dict is included as a JSON
            named "files_metadata.json".
        metadata_len : int
            Number of files inside 'files_metadata'.
        zip_limit : int
            Maximum size in the zip. No new files are added to the zip when this limit is about to be exceeded.
        task_pool : ProcessPoolExecutor or None
            Process pool object in charge of running compress function.

        Returns
        -------
        bool
            True if files were correctly sent to the remote node, None otherwise.
        """
        task_id = b'None'
        sent_size = 0
        time_to_send = 0
        min_zip_size = self.server.cluster_items['intervals']['communication']['min_zip_size']
        max_zip_size = self.server.cluster_items['intervals']['communication']['max_zip_size']
        zip_limit_tolerance = self.server.cluster_items['intervals']['communication']['zip_limit_tolerance']
        timeout_receiving_file = self.server.cluster_items['intervals']['communication']['timeout_receiving_file']

        self.logger.debug(f"Compressing {'files and ' if files else ''}"
                          f"'files_metadata.json' of {metadata_len} files.")
        compressed_data, logs = await cluster.run_in_pool(self.server.loop, task_pool, cluster.compress_files,
                                                          self.server.name, files, files_metadata, zip_limit)

        cluster_utils.log_subprocess_execution(self.logger, logs)

        try:
            # Start the synchronization process with peer node and get a taskID.
            try:
                task_id = await self.server.send_request(command=self.cmd, data=b'')
            except Exception:
                task_id = b'None'
                raise

            # Send zip file to the master into chunks.
            self.logger.debug("Sending zip file.")
            time_to_send = time.perf_counter()
            sent_size = await self.server.send_file(compressed_data, task_id)
            time_to_send = time.perf_counter() - time_to_send
            self.logger.debug("Zip file sent.")

            # Notify what is the zip path for the current taskID.
            await self.server.send_request(
                command=self.cmd + b'_e',
                data=task_id + b' ' + os.path.relpath(compressed_data, common.WAZUH_PATH).encode()
            )
        except Exception as e:
            self.logger.error(f"Error sending zip file: {e}")
            if isinstance(e, exception.WazuhException):
                exc = json.dumps(e, cls=WazuhJSONEncoder).encode()
            else:
                exc = json.dumps(exception.WazuhClusterError(1000, extra_message=str(e)), cls=WazuhJSONEncoder).encode()
            with contextlib.suppress(Exception):
                # Notify error to master and delete its received file.
                await self.server.send_request(command=self.cmd + b'_r', data=task_id + b' ' + exc)
        finally:
            try:
                # Decrease max zip size if task was interrupted (otherwise, KeyError exception raised).
                self.server.interrupted_tasks.remove(task_id)
                self.server.current_zip_limit = max(min_zip_size, sent_size * (1 - zip_limit_tolerance))
                self.logger.debug(f"Decreasing sync size limit to {self.server.current_zip_limit / (1024**2):.2f} MB.")
            except KeyError:
                # Increase max zip size if two conditions are met:
                #   1. Current zip limit is lower than default.
                #   2. Time to send zip was far under timeout_receiving_file.
                if (self.server.current_zip_limit < max_zip_size and
                        time_to_send < timeout_receiving_file * (1 - zip_limit_tolerance)):
                    self.server.current_zip_limit = min(max_zip_size,
                                                        self.server.current_zip_limit * (1 / (1 - zip_limit_tolerance)))
                    self.logger.debug(f"Increasing sync size limit to {self.server.current_zip_limit / (1024**2):.2f}"
                                      f" MB.")

            try:
                # Remove local file.
                os.unlink(compressed_data)
            except FileNotFoundError:
                # Expected when a connection reset triggers connection_lost's cluster.clean_up(),
                # which wipes this same file while this task is still in flight.
                self.logger.warning(f"File {compressed_data} could not be removed/not found. "
                                    f"May be due to a lost connection.")


class SyncWazuhdb(SyncTask):
    """
    Define methods to send information to the master/worker node (wazuh-manager-db) through send_string protocol.
    """

    def __init__(self, manager, logger, data_retriever: Callable, cmd: bytes = b'', get_data_command: str = '',
                 set_data_command: str = '', get_payload: dict = None, set_payload: dict = None, pivot_key: str = ''):
        """Class constructor.

        Parameters
        ----------
        manager : MasterHandler/WorkerHandler object
            The MasterHandler/WorkerHandler object that creates this one.
        cmd : bytes
            Request command to send to the master/worker.
        get_data_command : str
            Command to retrieve data from local wazuh-manager-db.
        set_data_command : str
            Command to set data in master/worker's wazuh-manager-db.
        logger : Logger object
            Logger to use during synchronization process.
        data_retriever : Callable
            Function to be called to obtain chunks of data. It must return a list of chunks.
        get_payload : dict
            Payload to request information with "get" command.
        set_payload : dict
            Payload to write the information with the "set" command.
        pivot_key : str
            Key to request the information from the database in case it is not fully contained in a single request.
        """
        super().__init__(manager=manager, logger=logger, cmd=cmd)
        self.get_data_command = get_data_command
        if get_payload is None:
            get_payload = {}
        self.get_payload = get_payload
        self.set_data_command = set_data_command
        if set_payload is None:
            set_payload = {}
        self.set_payload = set_payload
        self.pivot_key = pivot_key
        self.data_retriever = data_retriever

    async def retrieve_information(self):
        """Collect the required information from the local node's database. This function will collect
        information until the status is 'ok' or 'err', in which case an exception will be raised.

        The function will determine when it is necessary to use a parameter in the request payload
        to specify the first value to get in the next query to WDB.

        Returns
        -------
        chunks : list
            List of results obtained from WDB.
        """
        pivoting = self.get_payload != {} and self.pivot_key != ''
        status = ''
        chunks = []
        last_pivot_value = 0
        if pivoting:
            self.get_payload[self.pivot_key] = last_pivot_value

        try:
            # Retrieve information from local wazuh-manager-db
            start_time = time.perf_counter()
            while status != 'ok':
                command = self.get_data_command + json.dumps(self.get_payload)
                result = await self.data_retriever(command=command)
                status = result[0]
                if result[1] not in ['[]', '[{"data":[]}]']:
                    chunks.append(result[1])
                if pivoting:
                    try:
                        last_pivot_value = json.loads(result[1])[-1]['data'][-1]['id']
                        self.get_payload[self.pivot_key] = last_pivot_value
                    except (IndexError, KeyError):
                        pass
        except exception.WazuhException as e:
            self.logger.error(f"Could not obtain data from wazuh-manager-db: {e}")
            return []

        self.logger.debug(f"Obtained {len(chunks)} chunks of data in {(time.perf_counter() - start_time):.3f}s.")
        return chunks

    async def retrieve_agents_information(self) -> dict | None:
        """Collect the agents required information from the local node's database.

        Returns
        -------
        dict | None
            Agents synchronization information or None if there was an error.
        """
        start_time = time.perf_counter()
        try:
            async with get_wdb_http_client() as wdb_client:
                agents_sync = await wdb_client.get_agents_sync()
        except exception.WazuhException as e:
            self.logger.error(f"Could not obtain data from wazuh-manager-db: {e}")
            return

        now = time.perf_counter()
        self.logger.debug(f"Obtained agents synchronization information in {(now - start_time):.3f}s.")

        return agents_sync


    async def sync(self, start_time: float, chunks: List):
        """Start sending information to master/worker node.

        Parameters
        ----------
        start_time : float
            Start time to be used when logging task duration if master/worker's response is not expected.
        chunks : list
            Data gathered from the database.

        Returns
        -------
        bool
            True if data was correctly sent to the master/worker node, None otherwise.
        """
        if chunks:
            # Send list of chunks as a JSON string
            data = json.dumps({'set_data_command': self.set_data_command,
                               'payload': self.set_payload, 'chunks': chunks}).encode()
            task_id = await self.server.send_string(data)
            if task_id.startswith(b'Error'):
                raise exception.WazuhClusterError(3016, extra_message=f'String with agents information could '
                                                                      f'not be sent to the master node: {task_id}')

            # Specify under which task_id the JSON can be found in the master/worker.
            self.logger.debug("Sending chunks.")
            await self.server.send_request(command=self.cmd, data=task_id)
        else:
            self.logger.info(f"Finished in {(utils.get_utc_now().timestamp() - start_time):.3f}s. Updated 0 chunks.")
        return True


def end_sending_agent_information(logger: logging.Logger, start_time: datetime.datetime,
                                  response: str) -> Tuple[bytes, bytes]:
    """Function called when the master/worker sends the "syn_m_a_e" or "syn_w_g_e" command.

    This method is called once the master finishes processing the agent-info/agent-groups. It logs
    information like the number of chunks that were updated and any error message. A response
    carrying 'retrying_chunks' means the peer is reapplying the rejected chunks itself, so the
    rejection is reported as a synchronization still in progress instead of a failed one.

    Parameters
    ----------
    logger : logging.Logger
        Logger to use during synchronization process.
    start_time : datetime.datetime
        Time collected at the start of the end process of an agent-information task.
    response : str
        JSON containing information about agent-info/agent-groups sync status.

    Returns
    -------
    bytes
        Result.
    bytes
        Response message.
    """
    data = json.loads(response)
    msg = f"Finished in {(utils.get_utc_now().timestamp() - start_time.timestamp()):.3f}s. " + \
    f"Updated {data['updated_chunks']} chunks."

    if not data['error_messages']:
        logger.info(msg)
    elif data.get('retrying_chunks'):
        # The peer rejected the chunks but keeps them and is reapplying them locally, so the
        # synchronization is still in progress rather than failed. Reporting it as an error here
        # would page for a condition that resolves itself, and the peer already reports the
        # outcome: nothing if a retry applies them, a warning if every retry is exhausted.
        logger.info(msg + f" {len(data['error_messages'])} chunks could not be applied yet and are being "
                          f"retried on the peer.")
    else:
        logger.error(msg + f" There were {len(data['error_messages'])} chunks with errors: "
                           f"{data['error_messages']}")

    return b'ok', b'Thanks'


def error_receiving_agent_information(logger, response, info_type):
    """Function called when the master/worker sends the
    "syn_m_a_err", "syn_w_g_err" or "syn_w_g_err" command.

    Parameters
    ----------
    logger : Logger object
        Logger to use.
    response : str
        Message with extra information of the error.
    info_type : str
        Information type handled.

    Returns
    -------
    bytes
        Result.
    bytes
        Response message.
    """
    logger.error(f"There was an error while processing {info_type} on the peer: {response}")

    return b'ok', b'Thanks'


# The agent ids remoted's POST /_internal/agents/groups accepts (an unsigned 32-bit id; 0 is the manager).
_REGISTRY_MAX_AGENT_ID = 2 ** 32 - 1


def _registry_agent_id(item: Any) -> Union[int, None]:
    """Return the agent id of an agent-groups item, or None when it has none the local remoted would accept."""
    agent_id = item.get('id') if isinstance(item, dict) else None
    if isinstance(agent_id, bool) or not isinstance(agent_id, int) or not 0 < agent_id <= _REGISTRY_MAX_AGENT_ID:
        return None
    return agent_id


def _registry_publication(agents: Any) -> dict:
    """Build the publication of a chunk sent to wazuh-manager-db: invalidate every agent it names.

    The same for an applied chunk and for one whose effect is unknown (an error or a timeout): a publication never
    carries groups, only which agents changed. It describes the database as it was when this chunk was written, and
    the local remoted may already hold a newer read, so remoted only withdraws those agents' cached memberships and
    reads them from wazuh-manager-db on their next request.

    Parameters
    ----------
    agents : Any
        The chunk's `data` list, or None when the chunk could not be parsed (then there is nothing to publish).

    Returns
    -------
    dict
        `{"invalidate": [ids]}`, or empty when the chunk names no agent.
    """
    ids = [agent_id for agent_id in map(_registry_agent_id, agents if isinstance(agents, list) else [])
           if agent_id is not None]
    return {'invalidate': ids} if ids else {}


def _append_registry_publication(publications: list, publication: dict) -> None:
    """Append `publication` to `publications` unless it is empty."""
    if publication:
        publications.append(publication)


async def send_data_to_wdb(data, timeout, info_type='agent-info'):
    """Send chunks of data to Wazuh-db socket.

    Parameters
    ----------
    data : dict
        Dict containing command and list of chunks to be sent to wazuh-manager-db.
    timeout : int
        Seconds to wait before stopping the task.
    info_type : str
        Information type handled.

    Returns
    -------
    result : dict
        Dict containing number of updated chunks, error messages (if any) and time spent. For `agent-groups` it also
        carries `registry_publications`: one publication per chunk, in chunk order, for the local remoted -- an
        `invalidate` of the chunk's agents for every chunk sent, applied or not, none for the chunks never sent.
    """
    result = {'updated_chunks': 0, 'error_messages': {'chunks': [], 'others': []}, 'time_spent': 0}
    before = time.perf_counter()

    try:
        with utils.Timeout(timeout):
            if info_type == 'agent-info':
                agents_sync = data['chunks']
                async with get_wdb_http_client() as wdb_client:
                    await wdb_client.set_agents_sync(agents_sync)

                result['updated_chunks'] += len(agents_sync)
            elif info_type == 'agent-groups':
                # What each chunk did to the local database, in chunk order, for the local remoted's registry of
                # memberships (see update_chunks_wdb). Filled as the loop goes, so a timeout keeps what came before.
                publications = result.setdefault('registry_publications', [])
                wdb_conn = WazuhDBConnection()

                for i, chunk in enumerate(data['chunks']):
                    agents = None
                    published = False
                    try:
                        agents = json.loads(chunk)[0]['data']
                        data['payload']['data'] = agents
                        # A chunk refused because its agent is not in this node's database yet is the normal race
                        # with the agent-info synchronization. The caller retries it and reports the agents that
                        # stay unapplied, so the refusal itself is not an error line.
                        wdb_conn.send(
                            f"{data['set_data_command']} {json.dumps(data['payload'], separators=(',', ':'))}",
                            raw=True,
                            error_log_level=logging.DEBUG
                        )
                        _append_registry_publication(publications, _registry_publication(agents))
                        published = True
                        result['updated_chunks'] += 1
                    except TimeoutError as e:
                        # The chunk may or may not have been applied: remoted must read those agents again.
                        if not published:
                            _append_registry_publication(publications, _registry_publication(agents))
                        wdb_conn.close()
                        raise e
                    except Exception as e:
                        # Errored chunks may be partially applied; the ignored errors are uncertain too.
                        if not published:
                            _append_registry_publication(publications, _registry_publication(agents))
                        error = str(e)

                        if any(ignored_exception in error for ignored_exception in IGNORED_WDB_EXCEPTIONS):
                            continue

                        result['error_messages']['chunks'].append((i, error))

                wdb_conn.close()
    except TimeoutError:
        result['error_messages']['others'].append(f'Timeout while processing {info_type} chunks.')
    except Exception as e:
        result['error_messages']['others'].append(f'Error while processing {info_type} chunks: {e}')

    result['time_spent'] = time.perf_counter() - before
    return result


def asyncio_exception_handler(loop, context: Dict):
    """Exception handler used in the protocol.

    Asyncio's default raises an exception and closes the transport. The desired behaviour in
    this case is just to show the error in the logs.

    Parameters
    ----------
    loop : Asyncio event loop object
        Event loop.
    context : dict
        Dictionary containing fields explained in
        https://docs.python.org/3/library/asyncio-eventloop.html#asyncio.loop.call_exception_handler.
    """
    logging.error(f"Unhandled exception: {context['exception']} {context['message']}\n"
                  ''.join(traceback.format_tb(context['exception'].__traceback__)))


class WazuhJSONEncoder(json.JSONEncoder):
    """
    Define special JSON encoder for Wazuh.
    """

    def default(self, obj):
        if callable(obj):
            result = {'__callable__': {}}
            attributes = result['__callable__']
            if hasattr(obj, '__name__'):
                attributes['__name__'] = obj.__name__
            if hasattr(obj, '__module__'):
                attributes['__module__'] = obj.__module__
            if hasattr(obj, '__qualname__'):
                attributes['__qualname__'] = obj.__qualname__
            if hasattr(obj, '__self__'):
                if isinstance(obj.__self__, Wazuh):
                    attributes['__wazuh__'] = obj.__self__.to_dict()
            attributes['__type__'] = type(obj).__name__
            return result
        elif isinstance(obj, exception.WazuhException):
            result = {'__wazuh_exception__': {'__class__': obj.__class__.__name__,
                                              '__object__': obj.to_dict()}}
            return result
        elif isinstance(obj, wresults.AbstractWazuhResult):
            result = {'__wazuh_result__': {'__class__': obj.__class__.__name__,
                                           '__object__': obj.encode_json()}
                      }
            return result
        elif isinstance(obj, (datetime.datetime, datetime.date)):
            return {'__wazuh_datetime__': obj.isoformat()}
        elif isinstance(obj, Exception):
            return {'__unhandled_exc__': {'__class__': obj.__class__.__name__,
                                          '__args__': obj.args}}

        return json.JSONEncoder.default(self, obj)


def as_wazuh_object(dct: Dict):
    try:
        if '__callable__' in dct:
            encoded_callable = dct['__callable__']
            funcname = encoded_callable['__name__']
            if '__wazuh__' in encoded_callable:
                # Encoded Wazuh instance method.
                wazuh = Wazuh()
                func = getattr(wazuh, funcname)
                # Verify that the method has the @expose_resources decorator
                # Check the underlying function for methods
                underlying_func = getattr(func, '__func__', func)
                if not getattr(underlying_func, '__wazuh_exposed__', False):
                    raise exception.WazuhInternalError(
                        1000,
                        extra_message=f"Method '{funcname}' is not exposed with @dapi_allower decorator",
                        cmd_error=True
                    )
                return func
            else:
                # Encoded function or static method.
                qualname = encoded_callable['__qualname__'].split('.')
                classname = qualname[0] if len(qualname) > 1 else None
                module_path = encoded_callable['__module__']

                package_name = module_path.split('.')[0]
                if package_name not in ALLOWED_CALLABLES_PACKAGES:
                    raise exception.WazuhInternalError(
                        1000,
                        extra_message=f"Decoding callable from module '{module_path}' is not allowed",
                        cmd_error=True
                    )

                relative_mod = module_path.removeprefix(package_name)
                module = import_module(relative_mod, package=package_name)

                if classname is None:
                    func = getattr(module, funcname)
                else:
                    func = getattr(getattr(module, classname), funcname)

                # Verify that the function has the @expose_resources decorator
                # The decorator sets a specific __wazuh_exposed__ marker
                # For methods, check the underlying function via __func__
                underlying_func = getattr(func, '__func__', func)
                if not getattr(underlying_func, '__wazuh_exposed__', False):
                    raise exception.WazuhInternalError(
                        1000,
                        extra_message=f"Function '{funcname}' from module '{module_path}' is not exposed with @dapi_allower decorator",
                        cmd_error=True
                    )

                return func

        elif '__wazuh_exception__' in dct:
            wazuh_exception = dct['__wazuh_exception__']
            return getattr(exception, wazuh_exception['__class__']).from_dict(wazuh_exception['__object__'])
        elif '__wazuh_result__' in dct:
            wazuh_result = dct['__wazuh_result__']
            return getattr(wresults, wazuh_result['__class__']).decode_json(wazuh_result['__object__'])
        elif '__wazuh_datetime__' in dct:
            return datetime.datetime.fromisoformat(dct['__wazuh_datetime__'])
        elif '__unhandled_exc__' in dct:
            exc_data = dct['__unhandled_exc__']
            exc_dict = {exc_data['__class__']: exc_data['__args__']}
            return ast.literal_eval(json.dumps(exc_dict))
        return dct

    except exception.WazuhInternalError:
        # Re-raise Wazuh internal errors (including our security checks)
        raise
    except (KeyError, AttributeError, TypeError, ValueError):
        raise exception.WazuhInternalError(1000,
                                           extra_message=f"Wazuh object cannot be decoded from JSON {dct}",
                                           cmd_error=True)
class IndexerTaskManager:
    """
    Mixin class for managing the lifecycle of indexer-dependent tasks.

    Supervises a set of asyncio tasks that require the Wazuh Indexer to be
    available, starting them when the indexer is reachable and stopping them
    with exponential backoff when it is not.

    This class is intended to be used as a mixin alongside classes that already
    expose a ``self.logger`` attribute (e.g. ``Master``, ``Worker``). If no
    logger is found on the instance, a fallback logger named ``'wazuh'`` is
    created automatically.
    """

    # Seconds between checks of wazuh-manager.conf's mtime while waiting to retry the indexer.
    CONF_POLL_INTERVAL = 10

    def __init__(self):
        """Class constructor.

        Initializes the internal task registry and sets up a fallback logger.
        """
        self.indexer_tasks: Dict[str, asyncio.Task] = {}
        self.logger = logging.getLogger('wazuh')

    async def manage_indexer_tasks(
        self,
        task_factories: List[Callable[[], Coroutine[Any, Any, None]]],
        base_delay: int = 300,
        max_delay: int = 3600
    ) -> None:
        """Manage the lifecycle of indexer-dependent asyncio tasks.

        Runs an infinite loop that periodically checks indexer availability.
        When the indexer is reachable and no tasks are running, it creates and
        starts a task for each factory in ``task_factories``. If the indexer
        becomes unavailable, any active tasks are cancelled and an exponential
        backoff strategy is applied before the next retry.

        Parameters
        ----------
        task_factories : list of callable
            Zero-argument callables, each returning a coroutine to be wrapped
            in an ``asyncio.Task``.
        base_delay : int, optional
            Seconds to wait between availability checks when the indexer is
            reachable, and between checks while the indexer configuration is
            unusable, by default 300.
        max_delay : int, optional
            Upper bound in seconds for the exponential backoff delay applied
            when the indexer is unavailable, by default 3600.

        Notes
        -----
        A configuration error (the indexer section or the keystore credentials) is not an outage:
        it is logged once, as an error, and checked again every ``base_delay`` seconds without
        doubling. Any wait after a failure ends early when wazuh-manager.conf changes, so a fixed
        configuration is picked up within ``CONF_POLL_INTERVAL`` seconds.

        Returns
        -------
        None
        """
        delay = base_delay
        active_tasks: List[asyncio.Task] = []
        config_error = None

        while True:
            try:
                if config_error is None:
                    self.logger.info("Checking if the indexer is available to initiate indexer tasks.")
                else:
                    self.logger.debug("Checking if the indexer configuration is usable.")
                async with get_indexer_client() as client:
                    await client.healthcheck()

                is_running = any(not t.done() for t in active_tasks) if active_tasks else False

                if not is_running:
                    if active_tasks:
                        await self._stop_indexer_tasks(active_tasks)
                    self.logger.info("Indexer is available. Starting indexer tasks.")
                    active_tasks = [asyncio.create_task(factory()) for factory in task_factories]
                    self.indexer_tasks = {
                        getattr(f, '__name__', repr(f)): t
                        for f, t in zip(task_factories, active_tasks)
                    }

                delay = base_delay
                config_error = None
                await asyncio.sleep(base_delay)

            except IndexerConfigurationError as e:
                if str(e) != config_error:
                    self.logger.error(f"Indexer tasks cannot start, the indexer configuration is not usable: {e}. "
                                      f"Checking again when {common.MANAGER_CONF} changes, or every {base_delay} "
                                      f"seconds.")
                config_error = str(e)

                if active_tasks:
                    await self._stop_indexer_tasks(active_tasks)
                    active_tasks = []
                    self.indexer_tasks = {}

                delay = base_delay
                await self._wait_for_retry(base_delay)

            except Exception as e:
                config_error = None
                self.logger.warning(f"Indexer is not configured or unavailable: {e}.", exc_info=True)

                if active_tasks:
                    await self._stop_indexer_tasks(active_tasks)
                    active_tasks = []
                    self.indexer_tasks = {}

                self.logger.info(f"Retrying indexer check in {delay} seconds.")
                await self._wait_for_retry(delay)
                delay = min(delay * 2, max_delay)

    async def _wait_for_retry(self, delay: int) -> None:
        """Wait up to ``delay`` seconds, returning early when wazuh-manager.conf changes.

        Parameters
        ----------
        delay : int
            Longest wait, in seconds.
        """
        def conf_mtime():
            try:
                return os.stat(common.MANAGER_CONF).st_mtime_ns
            except OSError:
                return None

        initial = conf_mtime()
        remaining = delay
        while remaining > 0:
            step = min(self.CONF_POLL_INTERVAL, remaining)
            await asyncio.sleep(step)
            remaining -= step
            if conf_mtime() != initial:
                self.logger.info(f"{common.MANAGER_CONF} changed. Checking the indexer again.")
                return

    async def _stop_indexer_tasks(self, tasks: List[asyncio.Task]) -> None:
        """Cancel and await all active indexer tasks.

        Parameters
        ----------
        tasks : list of asyncio.Task
            Tasks to cancel and clean up.

        Returns
        -------
        None
        """
        for t in tasks:
            if not t.done():
                t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
