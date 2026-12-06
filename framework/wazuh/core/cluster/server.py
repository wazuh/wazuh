# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import asyncio
import contextlib
import functools
import inspect
import itertools
import logging
import re
import traceback
from time import perf_counter
from typing import Tuple, Dict
from uuid import uuid4

import uvloop

from wazuh.core import common, exception, utils
from wazuh.core.cluster import common as c_common
from wazuh.core.cluster.utils import ClusterFilter, context_tag

# Maximum simultaneous cluster TCP connections accepted from a single source IP.
MAX_CONNECTIONS_PER_IP = 10

# Maximum simultaneous cluster TCP connections accepted from all source IPs.
MAX_TOTAL_CONNECTIONS = 1024


class AbstractServerHandler(c_common.Handler):
    """
    Define abstract server protocol. Handle communication with a single client.
    """

    def __init__(self, server, loop: asyncio.AbstractEventLoop, fernet_key: str,
                 cluster_items: Dict, logger: logging.Logger = None, tag: str = "Client"):
        """Class constructor.

        Parameters
        ----------
        server : AbstractServer object
            Abstract server object that created this handler.
        loop : asyncio.AbstractEventLoop
            Asyncio loop.
        fernet_key : str
            Key used to encrypt and decrypt messages.
        cluster_items : dict
            Cluster.json object containing cluster internal variables.
        logger : Logger object
            Logger object to use.
        tag : str
            Log tag.
        """
        super().__init__(fernet_key=fernet_key, logger=logger, tag=f"{tag} {str(uuid4().hex[:8])}",
                         cluster_items=cluster_items)
        self.server = server
        self.loop = loop
        self.last_keepalive = utils.get_utc_now().timestamp()
        # What the peer is once its hello identifies it; until then a subclass may log it under a neutral tag.
        self.peer_tag = tag
        self.tag = tag
        context_tag.set(self.tag)
        self.name = None
        self.ip = None
        self.transport = None
        self.handler_tasks = []
        self.broadcast_queue = asyncio.Queue()
        # Tracks whether this handler was counted in server.connection_counts.
        self._counted_connection = False
        # Handle for the handshake-completion deadline timer.
        self._handshake_deadline = None

    def to_dict(self) -> Dict:
        """Get basic info from AbstractServerHandler instance.

        Returns
        -------
        dict
            Basic information (ip, name).
        """
        return {'info': {'ip': self.ip, 'name': self.name}}

    def connection_made(self, transport):
        """Define the process of accepting a connection.

        Parameters
        ----------
        transport : asyncio.Transport
            Socket to write data on.
        """
        peername = transport.get_extra_info('peername')
        self.ip = peername[0]
        count = self.server.connection_counts.get(self.ip, 0)
        if count >= MAX_CONNECTIONS_PER_IP:
            self.logger.warning(f"Too many connections from {self.ip} ({count}), rejecting.")
            self.close_reason_logged = True
            transport.close()
            return
        if self.server.total_connections >= MAX_TOTAL_CONNECTIONS:
            self.logger.warning(f"Too many total connections ({self.server.total_connections}), "
                                f"rejecting connection from {self.ip}.")
            self.close_reason_logged = True
            transport.close()
            return
        self.server.connection_counts[self.ip] = count + 1
        self.server.total_connections += 1
        self._counted_connection = True
        self.logger.info(f'Connection from {peername}')
        self.transport = transport
        self._start_handshake_deadline()
        self.start_session()

    def _start_handshake_deadline(self) -> None:
        """Arm a timer that closes this connection if the handshake is never completed."""
        self._cancel_handshake_deadline()
        self._handshake_deadline = self.loop.call_later(c_common.PRE_AUTH_PAYLOAD_TIMEOUT,
                                                        self._close_on_handshake_deadline)

    def _cancel_handshake_deadline(self) -> None:
        """Cancel an armed handshake deadline, if any."""
        if self._handshake_deadline is not None:
            self._handshake_deadline.cancel()
            self._handshake_deadline = None

    def _close_on_handshake_deadline(self) -> None:
        """Close the transport when the handshake is not completed within the deadline."""
        self._handshake_deadline = None
        if self.name is None:
            self.logger.warning("Closing connection: handshake not completed within deadline.")
            self.close_reason_logged = True
            if self.transport is not None:
                self.transport.close()

    def process_request(self, command: bytes, data: bytes) -> Tuple[bytes, bytes]:
        """Define commands for servers.

        Parameters
        ----------
        command : bytes
            Received command from client.
        data : bytes
            Received payload from client.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        if command == b"echo-c":
            return self.echo_master(data)
        elif command == b'hello':
            return self.hello(data)
        else:
            return super().process_request(command, data)

    def echo_master(self, data: bytes) -> Tuple[bytes, bytes]:
        """Update last_keepalive.

        Parameters
        ----------
        data : bytes
            Data to echo.

        Returns
        -------
        bytes
            Result.
        data : bytes
            Response message.
        """
        self.last_keepalive = utils.get_utc_now().timestamp()
        return b'ok-m ', data

    def close_refused_connection(self):
        """Close a connection whose peer was refused, if it is still open."""
        if self.transport is not None and not self.transport.is_closing():
            self.close()

    def hello(self, data: bytes) -> Tuple[bytes, bytes]:
        """Add a client's data to global clients dictionary.

        Parameters
        ----------
        data : bytes
            Client's name.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.

        Raises
        ------
        WazuhClusterError(3063)
            The connection already has a name. It is closed once the refusal is sent.
        WazuhClusterError(3060)
            The name has characters a node name cannot have.
        WazuhClusterError(3028)
            Another connection has that name.
        WazuhClusterError(3029)
            The name is this node's own.
        """
        # A connection is named once. Naming it again would leave its first name registered, pointing at this
        # handler, after the connection is gone.
        if self.name is not None:
            # The refusal is answered first: the close is queued behind the reply this request is about to push.
            self.loop.call_soon(self.close_refused_connection)
            raise exception.WazuhClusterError(3063, extra_message='hello request on a connection that has a name')

        node_name = data.decode()
        if not re.fullmatch(r'[A-Za-z0-9_-]+', node_name):
            raise exception.WazuhClusterError(3060, extra_message=node_name)
        elif node_name in self.server.clients:
            raise exception.WazuhClusterError(3028, extra_message=node_name)
        elif node_name == self.server.configuration['node_name']:
            raise exception.WazuhClusterError(3029)
        else:
            self.name = node_name
            self._cancel_handshake_deadline()
            self.server.clients[self.name] = self
            self.tag = f'{self.peer_tag} {self.name}'
            context_tag.set(self.tag)
            self.handler_tasks.append(self.loop.create_task(self.broadcast_reader()))
            return b'ok', f'Client {self.name} added'.encode()

    def process_response(self, command: bytes, payload: bytes) -> bytes:
        """Define response commands for servers.

        Parameters
        ----------
        command : bytes
            Response command received.
        payload : bytes
            Data received.

        Returns
        -------
        bytes
            Result message.
        """
        if command == b'ok-c':
            return b"Successful response from client: " + payload
        else:
            return super().process_response(command, payload)

    def connection_lost(self, exc):
        """Define process of closing connection with the server.

        Remove client from global clients dictionary and log the exception if any.

        Parameters
        ----------
        exc : Exception
            In case the connection was lost due to an exception, it will be contained in this variable.
        """
        self._cancel_payload_deadline()
        self._cancel_handshake_deadline()
        self.discard_incoming_transfers()
        if self._counted_connection:
            count = self.server.connection_counts.get(self.ip, 0)
            if count <= 1:
                self.server.connection_counts.pop(self.ip, None)
            else:
                self.server.connection_counts[self.ip] = count - 1
            self.server.total_connections = max(0, self.server.total_connections - 1)
        if self.name:
            if exc is None:
                self.logger.debug(f"Disconnected {self.name}.")
            else:
                self.logger.error(f"Error during connection with '{self.name}': {exc}.\n"
                                  f"{''.join(traceback.format_tb(exc.__traceback__))}", exc_info=False)
            if self.name in self.server.clients:
                del self.server.clients[self.name]
            for task in self.handler_tasks:
                task.cancel()
        elif exc is not None:
            self.logger.error(f"Error during handshake with incoming connection: {exc}. \n"
                              f"{''.join(traceback.format_tb(exc.__traceback__))}", exc_info=False)
        elif not self.close_reason_logged:
            # The peer closed the connection before identifying itself and nothing on this side refused it (a port
            # probe or a load-balancer health check, for instance): there is no error to report. When this side
            # refused it, the reason was already logged.
            self.logger.info(f"Connection from {self.ip} closed before the handshake completed.")

    def add_request(self, broadcast_id, f, *args, **kwargs):
        """Add a request to the queue to execute a function in this server handler.

        Parameters
        ----------
        broadcast_id : Str or None
            Request identifier to be included in the queue.
        f : callable
            Function reference to be run. The function should be defined in this or in any inheriting class.
        *args
            Arguments to be passed to function `f`.
        **kwargs
            Keyword arguments to be passed to function `f`.
        """
        self.broadcast_queue.put_nowait(
            {'broadcast_id': broadcast_id, 'func': functools.partial(f, self, *args, **kwargs)}
        )

    async def broadcast_reader(self):
        """Execute functions added to the broadcast_queue of this server handler.

        Wait until something with this structure is added to the queue:
        {'broadcast_id': Union[Str, None], 'func': Callable}.

        The function 'func' is executed and its result is stored in a dict
        under the key 'broadcast_id', if it exists.
        """
        while True:
            q_item = await self.broadcast_queue.get()

            try:
                if inspect.iscoroutinefunction(q_item['func']):
                    result = await q_item['func']()
                else:
                    result = q_item['func']()
            except Exception as e:
                self.logger.error(f"Error while broadcasting function. ID: {q_item['broadcast_id']}. Error: {e}.")
                result = e

            with contextlib.suppress(KeyError):
                self.server.broadcast_results[q_item['broadcast_id']][self.name] = result


class AbstractServer:
    """
    Define an asynchronous server. Handle connections from all clients.
    """

    NO_RESULT = 'no_result'

    def __init__(self, performance_test: int, concurrency_test: int, configuration: Dict, cluster_items: Dict,
                 logger: logging.Logger = None, tag: str = "Abstract Server"):
        """Class constructor.

        Parameters
        ----------
        performance_test : int
            Message length to use in the performance test.
        concurrency_test : int
            Number of requests to do in the concurrency test.
        configuration : dict
            wazuh-manager.conf cluster configuration.
        cluster_items : dict
            cluster.json cluster internal configuration.
        logger : Logger object
            Logger to use.
        tag : str
            Log tag.
        """
        self.clients = {}
        self.performance = performance_test
        self.concurrency = concurrency_test
        self.configuration = configuration
        self.cluster_items = cluster_items
        self.tag = tag
        self.logger = logging.getLogger('wazuh') if not logger else logger
        # logging tag
        context_tag.set(self.tag)
        self.tasks = [self.check_clients_keepalive]
        self.tasks_event = asyncio.Event()
        self.handler_class = AbstractServerHandler
        self.loop = asyncio.get_running_loop()
        self.broadcast_results = {}
        # Per-source-IP connection counts; bounded by MAX_CONNECTIONS_PER_IP.
        self.connection_counts = {}
        # Total accepted connections; bounded by MAX_TOTAL_CONNECTIONS.
        self.total_connections = 0

    def broadcast(self, f, *args, **kwargs):
        """Add a function to the broadcast_queue of each server handler.

        Parameters
        ----------
        f : Callable
            Function to be run in each server handler.
        *args
            Arguments to be passed to function `f`.
        **kwargs
            Keyword arguments to be passed to function `f`.

        Notes
        -----
        This method does not allow determining whether the function has been
        executed in all server handlers or the result for each one. For those
        features, see `broadcast_add` and `broadcast_pop`.
        """
        for name, client in self.clients.items():
            try:
                client.add_request(None, f, *args, **kwargs)
                self.logger.debug2(f'Added broadcast request to execute "{f.__name__}" in {name}.')
            except Exception as e:
                self.logger.error(f'Error while adding broadcast request in {name}: {e}', exc_info=False)

    def broadcast_add(self, f, *args, **kwargs):
        """Add a function to the broadcast_queue of each server handler and obtain an identifier.

        Parameters
        ----------
        f : Callable
            Function to be run in each server handler.
        *args
            Arguments to be passed to function `f`.
        **kwargs
            Keyword arguments to be passed to function `f`.

        Returns
        -------
        broadcast_id : str
            Identifier to check the status of the broadcast request.

        Notes
        -----
        It is important to run `broadcast_pop` to remove the result entry from the
        broadcast_results dict after using this method. Otherwise, it will be kept
        until restarting the server. See `broadcast` method if broadcast results
        are not needed.
        """
        if self.clients:
            broadcast_id = str(uuid4())
            self.broadcast_results[broadcast_id] = {}

            for name, client in self.clients.items():
                try:
                    self.broadcast_results[broadcast_id][name] = AbstractServer.NO_RESULT
                    client.add_request(broadcast_id, f, *args, **kwargs)
                    self.logger.debug2(f'Added broadcast request to execute "{f.__name__}" in {name}.')
                except Exception as e:
                    self.broadcast_results[broadcast_id].pop(name, None)
                    self.logger.error(f'Error while adding broadcast request in {name}: {e}', exc_info=False)

            if not self.broadcast_results[broadcast_id]:
                self.broadcast_results.pop(broadcast_id, None)
            else:
                return broadcast_id

    def broadcast_pop(self, broadcast_id):
        """Get the broadcast result of all server handlers, if ready.

        Return False if `broadcast_id` exists but the requested function was not
        executed in all the server handlers. Otherwise, return a dictionary
        with the execution result in each server handler or True if the `broadcast_id`
        is unknown.

        If the dict is returned, said entry is removed from the broadcast_results dict.

        Parameters
        ----------
        broadcast_id : str
            Identifier to check the status of the broadcast request.

        Returns
        -------
        Dict, bool
            False if the `broadcast_id` exists but the request was not executed in all server handlers.
            True if the `broadcast_id` is unknown. Dict with results if the `broadcast_id` exists and
            the results are ready, it is, the request was executed in all server handlers.
        """
        for name, result in self.broadcast_results.get(broadcast_id, {}).items():
            if name in self.clients and result == AbstractServer.NO_RESULT:
                return False

        return self.broadcast_results.pop(broadcast_id, True)

    def to_dict(self) -> Dict:
        """Get basic info from AbstractServer instance.

        Returns
        -------
        dict
            Basic information (ip, name).
        """
        return {'info': {'ip': self.configuration['nodes'][0], 'name': self.configuration['node_name']}}

    def setup_task_logger(self, task_tag: str) -> logging.Logger:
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
        task_logger.addFilter(ClusterFilter(tag=self.tag, subtag=task_tag))
        return task_logger

    def get_connected_nodes(self, filter_node: str = None, offset: int = 0, limit: int = common.DATABASE_LIMIT,
                            sort: Dict = None, search: Dict = None, select: Dict = None,
                            filter_type: str = 'all', distinct: bool = False) -> Dict:
        """Get all connected nodes, including the master node.

        Parameters
        ----------
        filter_node : str, list
            Node to return.
        offset : int
            First element to return.
        limit : int
            Maximum number of elements to return.
        sort : dict
            Sorts the collection by a field or fields.
        search : dict
            Looks for elements with the specified string.
        select : dict
            Select which fields to return (separated by comma).
        filter_type : str
            Type of node (worker/master).
        distinct : bool
            Look for distinct values.

        Returns
        -------
        dict
            Data from each node.
        """

        def return_node(node_info: Dict) -> bool:
            """Return whether the node must be added to the result or not.

            Parameters
            ----------
            node_info : dict
                Node information.

            Returns
            -------
            bool
                Whether the node must be added to the result or not.
            """
            return (filter_node is None or node_info['name'] in filter_node) and (
                        filter_type == 'all' or node_info['type'] == filter_type)

        default_fields = self.to_dict()['info'].keys()
        if select is None:
            select = default_fields
        else:
            if not set(select).issubset(default_fields):
                raise exception.WazuhError(1724, extra_message=', '.join(set(select) - default_fields),
                                           extra_remediation=', '.join(default_fields))

        if filter_type != 'all' and filter_type not in {'worker', 'master'}:
            raise exception.WazuhError(1728)

        if filter_node is not None:
            filter_node = set(filter_node) if isinstance(filter_node, list) else {filter_node}
            if not filter_node.issubset(set(itertools.chain(self.clients.keys(), [self.configuration['node_name']]))):
                raise exception.WazuhResourceNotFound(1730)

        res = [val.to_dict()['info'] for val in itertools.chain([self], self.clients.values())
               if return_node(val.to_dict()['info'])]

        return utils.process_array([{k: v[k] for k in select} for v in res],
                                   search_text=search['value'] if search is not None else None,
                                   complementary_search=search['negation'] if search is not None else False,
                                   sort_by=sort['fields'] if sort is not None else None,
                                   sort_ascending=False if sort is not None and sort['order'] == 'desc' else True,
                                   allowed_sort_fields=default_fields,
                                   offset=offset,
                                   limit=limit,
                                   distinct=distinct)

    async def check_clients_keepalive(self):
        """Check date of the last received keep alive.

        Task to check the date of the last received keep alive from clients. It is started when
        the server starts and it runs every self.cluster_items['intervals']['master']['check_worker_lastkeepalive']
        seconds.
        """
        keep_alive_logger = self.setup_task_logger("Keep alive")
        while True:
            await self.tasks_event.wait()
            
            keep_alive_logger.debug("Calculating.")
            curr_timestamp = utils.get_utc_now().timestamp()
            # Iterate all clients and close the connection when their last keepalive is older than allowed.
            for client_name, client in self.clients.copy().items():
                max_allowed = self.cluster_items['intervals']['master']['max_allowed_time_without_keepalive']
                if curr_timestamp - client.last_keepalive > max_allowed:
                    keep_alive_logger.error("No keep alives have been received from {} in the last {} seconds. "
                                            "Disconnecting".format(client_name, max_allowed), exc_info=False)
                    client.transport.close()
            keep_alive_logger.debug("Calculated.")
            await asyncio.sleep(self.cluster_items['intervals']['master']['check_worker_lastkeepalive'])

    async def performance_test(self):
        """Send a big message to all clients every 3 seconds."""
        while True:
            for client_name, client in self.clients.items():
                try:
                    before = perf_counter()
                    response = await client.send_request(b'echo', b'a' * self.performance)
                    after = perf_counter()
                    self.logger.info(f"Received size: {len(response)} // Time: {after - before}")
                except Exception as e:
                    self.logger.error(f"Error during performance test: {e}")
            await asyncio.sleep(3)

    async def concurrency_test(self):
        """Send lots of messages in a row to all clients. Then rests for 10 seconds."""
        while True:
            before = perf_counter()
            for i in range(self.concurrency):
                for client_name, client in self.clients.items():
                    try:
                        await client.send_request(b'echo', f'concurrency {i} client {client_name}'.encode())
                    except Exception as e:
                        self.logger.error(f"Error during concurrency test ({i+1}/{self.concurrency}, {client_name}): "
                                          f"{e}")
            after = perf_counter()
            self.logger.info(f"Time sending {self.concurrency} messages: {after - before}")
            await asyncio.sleep(10)

    async def start(self):
        """Start the server and the infinite asynchronous tasks."""
        # Get a reference to the event loop as we plan to use low-level APIs.
        context_tag.set(self.tag)
        asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
        self.loop.set_exception_handler(c_common.asyncio_exception_handler)

        try:
            server = await self.loop.create_server(
                protocol_factory=lambda: self.handler_class(server=self, loop=self.loop, logger=self.logger,
                                                            fernet_key=self.configuration['key'],
                                                            cluster_items=self.cluster_items),
                host=self.configuration['bind_addr'], port=self.configuration['port'])
        except OSError as e:
            self.logger.error(f"Could not start master: {e}")
            raise KeyboardInterrupt

        self.logger.info(f'Serving on {server.sockets[0].getsockname()}')
        self.tasks.append(server.serve_forever)

        async with server:
            # Use asyncio.gather to run both tasks in parallel.
            await asyncio.gather(*map(lambda x: x(), self.tasks))
