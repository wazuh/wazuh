# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import asyncio
import contextlib
import inspect
import json
import logging
import os
import time
from concurrent.futures import process, ProcessPoolExecutor
from copy import copy, deepcopy
from functools import reduce, partial
from operator import or_
from typing import Callable, Dict, Tuple, List, Optional

from sqlalchemy.exc import OperationalError

import api.configuration as aconf
import wazuh.core.cluster.cluster
import wazuh.core.manager
import wazuh.core.results as wresults
from wazuh.cluster import get_node_wrapper, get_nodes_info
from wazuh.core import common, exception
from wazuh.core.cluster import local_client, common as c_common
from wazuh.core.cluster.control import get_nodes
from wazuh.core.exception import WazuhException, WazuhClusterError, WazuhError
from wazuh.core.pyDaemonModule import spawn_process_pool_worker, API_AUTHENTICATION_PROCESS
from wazuh.core.wazuh_socket import wazuh_sendsync


authentication_funcs = {'check_token', 'check_user_master', 'get_permissions', 'get_security_conf'}

# Functions that run even while a basic service is down, so that an operator can still log in, see what is
# wrong and restart the manager through the API. Identified by (module, name) rather than by object, because
# importing api.authentication or wazuh.security here would be circular, and because a request forwarded
# through the cluster is rebuilt from exactly these two attributes.
SERVICE_RECOVERY_FUNCS = frozenset({
    # Token issuance and validation (login, run_as login, every authenticated request).
    ('api.authentication', 'check_user_master'),
    ('api.authentication', 'check_token'),
    ('api.authentication', 'get_security_conf'),
    ('wazuh.rbac.preprocessor', 'get_permissions'),
    # Logout.
    ('wazuh.security', 'revoke_current_user_tokens'),
    # Status and health.
    ('wazuh.core.manager', 'status'),
    ('wazuh.manager', 'get_status'),
    ('wazuh.cluster', 'get_status_json'),
    ('wazuh.cluster', 'get_health_nodes'),
    # Recovery.
    ('wazuh.manager', 'restart'),
    ('wazuh.manager', 'reload'),
})

def new_authentication_pool() -> ProcessPoolExecutor:
    """Build the pool that runs the authentication functions."""
    return ProcessPoolExecutor(
        max_workers=aconf.api_conf['authentication_pool_size'],
        initializer=partial(spawn_process_pool_worker, API_AUTHENTICATION_PROCESS)
    )


node_info = wazuh.core.cluster.cluster.get_node()
pools = common.mp_pools.get()
if node_info['type'] == 'master':
    # Suppress exception when the user running Wazuh cannot access /dev/shm.
    with contextlib.suppress(FileNotFoundError, PermissionError):
        pools.update({'authentication_pool': new_authentication_pool()})
        common.mp_pool_factories['authentication_pool'] = new_authentication_pool


def replace_broken_pool(broken) -> bool:
    """Put a new pool where `broken` is registered, so the requests that follow do not find it.

    A process pool is unusable for good once one of its workers dies. The pool is replaced only while it is still
    the registered one: of several requests that fail on the same pool, the first replaces it and the rest find the
    new one in place.

    Parameters
    ----------
    broken : concurrent.futures.Executor
        The pool that raised BrokenProcessPool.

    Returns
    -------
    bool
        True if a new pool was registered by this call.
    """
    for name, pool in pools.items():
        if pool is not broken:
            continue
        factory = common.mp_pool_factories.get(name)
        if factory is None:
            return False
        try:
            pools[name] = factory()
        except OSError:
            return False
        broken.shutdown(wait=False, cancel_futures=True)
        return True

    return False


SECRET_PARAMETERS = frozenset({'password', 'new_conf', 'file_data', 'key', 'key_hash', 'bearer', 'secret', 'token'})


def redact_secrets(value):
    """Copy of a request's parameters fit for a log line: every secret in it, at any depth, is masked.

    Parameters
    ----------
    value : any
        Parameters of a request, or a value nested in them.

    Returns
    -------
    any
        The same structure with the value of each key in SECRET_PARAMETERS replaced by '****'.
    """
    if isinstance(value, dict):
        return {k: '****' if k in SECRET_PARAMETERS else redact_secrets(v) for k, v in value.items()}
    if type(value) in (list, tuple):
        return type(value)(redact_secrets(v) for v in value)
    return value


def is_coroutine_function(f: Callable) -> bool:
    """Whether calling `f` gives a coroutine, looking through what the SDK wraps its functions in.

    The RBAC decorators wrap a coroutine function in a plain one (`functools.wraps`), and a request may name
    a bound method or carry a `functools.partial`.

    Parameters
    ----------
    f : Callable
        Function a request asks to run.

    Returns
    -------
    bool
        True if `f`, or the function it wraps, is a coroutine function.
    """
    for _ in range(16):
        if inspect.iscoroutinefunction(f):
            return True
        if isinstance(f, partial):
            f = f.func
        elif inspect.ismethod(f):
            f = f.__func__
        elif callable(getattr(f, '__dict__', {}).get('__wrapped__')):
            f = f.__dict__['__wrapped__']
        else:
            return False
    return False


class DistributedAPI:
    """Represents a distributed API request."""

    def __init__(self, f: Callable, logger: logging.getLogger, f_kwargs: Dict = None, node: c_common.Handler = None,
                 debug: bool = False, request_type: str = 'local_master', current_user: str = '',
                 wait_for_complete: bool = False, from_cluster: bool = False, is_async: bool = False,
                 broadcasting: bool = False, basic_services: tuple = None, local_client_arg: str = None,
                 rbac_permissions: Dict = None, nodes: list = None, api_timeout: int = None,
                 remove_denied_nodes: bool = False):
        """Class constructor.

        Parameters
        ----------
        f : callable
            Function to be executed.
        logger : logging.getLogger
            Logging logger to use.
        f_kwargs : dict, optional
            Arguments to be passed to function `f`. Default `None`
        node : c_common.Handler, optional
            Asyncio protocol object to use when sending requests to other nodes. Default `None`
        debug : bool, optional
            Enable debug messages and raise exceptions. Default `False`
        request_type : str, optional
            Default `"local_master"`
        wait_for_complete : bool, optional
            True to disable timeout, false otherwise. Default `False`
        from_cluster : bool, optional
            Default `False`, specify if the request goes from cluster or not
        is_async : bool, optional
            Default `False`, specify if the request is asynchronous or not
        broadcasting : bool, optional
            Default `False`, True if the request need to be executed in all managers
        basic_services : tuple, optional
            Default `None`, services that must be started for correct behaviour
        local_client_arg: str, optional
            Default `None`, LocalClient additional arguments
        rbac_permissions : dict, optional
            Default `None`, RBAC user's permissions
        nodes : list, optional
            Default `None`, list of system nodes
        current_user : str
            User who started the request
        api_timeout : int
            Timeout set in source API for the request
        remove_denied_nodes : bool
            Whether to remove denied (RBAC) nodes from response's failed items or not.
        """
        self.logger = logger
        self.f = f
        self.f_kwargs = f_kwargs if f_kwargs is not None else {}
        self.node = node if node is not None else local_client
        self.cluster_items = wazuh.core.cluster.utils.get_cluster_items() if node is None else node.cluster_items
        self.debug = debug
        self.node_info = node_info if node is None else node.get_node()
        self.request_type = request_type
        self.wait_for_complete = wait_for_complete
        self.from_cluster = from_cluster
        self.is_async = is_async
        self.broadcasting = broadcasting
        self.rbac_permissions = rbac_permissions if rbac_permissions is not None else {'rbac_mode': 'black'}
        self.current_user = current_user
        self.origin_module = 'API'
        self.nodes = nodes if nodes is not None else list()
        if not basic_services:
            self.basic_services = ('wazuh-manager-modulesd', 'wazuh-manager-analysisd',
                                   'wazuh-manager-db', 'wazuh-manager-remoted')
        else:
            self.basic_services = basic_services

        self.local_clients = []
        self.local_client_arg = local_client_arg
        self.api_request_timeout = max(api_timeout, aconf.api_conf['intervals']['request_timeout']) \
            if api_timeout else aconf.api_conf['intervals']['request_timeout']
        self.remove_denied_nodes = remove_denied_nodes

    def debug_log(self, message):
        """Use debug or debug2 depending on the log type.

        Parameters
        ----------
        message : str
            Full log message.
        """
        if self.logger.name == 'wazuh-api':
            self.logger.debug2(message)
        else:
            self.logger.debug(message)

    async def distribute_function(self) -> [Dict, exception.WazuhException]:
        """
        Distribute an API call.

        Returns
        -------
        dict or WazuhException
            Dictionary with API response or WazuhException in case of error.
        """
        try:
            if 'token_nbf_time' in self.f_kwargs:
                self.logger.debug(f"Decoded token {self.f_kwargs}")
            else:
                self.debug_log(f"Receiving parameters {redact_secrets(self.f_kwargs)}")

            is_dapi_enabled = self.cluster_items['distributed_api']['enabled']

            # First case: execute the request locally.
            # If the distributed api is not enabled
            # If the cluster is disabled or the request type is local_any
            # if the request was made in the master node and the request type is local_master
            # if the request came forwarded from the master node and its type is distributed_master
            if not is_dapi_enabled or self.request_type == 'local_any' or \
                    (self.request_type == 'local_master' and self.node_info['type'] == 'master') or \
                    (self.request_type == 'distributed_master' and self.from_cluster):

                response = await self.execute_local_request()

            # Second case: forward the request
            # Only the master node will forward a request, and it will only be forwarded if its type is distributed_
            # master
            elif self.request_type == 'distributed_master' and self.node_info['type'] == 'master':
                response = await self.forward_request()

            # Last case: execute the request remotely.
            # A request will only be executed remotely if it was made in a worker node and its type isn't local_any
            else:
                response = await self.execute_remote_request()

            try:
                response = json.loads(response, object_hook=c_common.as_wazuh_object) \
                    if isinstance(response, str) else response
            except json.decoder.JSONDecodeError:
                response = {'message': response}

            return response if isinstance(response, (wresults.AbstractWazuhResult, exception.WazuhException)) \
                else wresults.WazuhResult(response)

        except json.decoder.JSONDecodeError:
            e = exception.WazuhInternalError(3036)
            e.dapi_errors = self.get_error_info(e)
            if self.debug:
                raise
            self.logger.error(f"{e.message}")
            return e
        except exception.WazuhInternalError as e:
            e.dapi_errors = self.get_error_info(e)
            if self.debug:
                raise
            self.logger.error(f"{e.message}", exc_info=not isinstance(e, exception.WazuhClusterError))
            return e
        except exception.WazuhError as e:
            e.dapi_errors = self.get_error_info(e)
            return e
        except Exception as e:
            if self.debug:
                raise

            self.logger.error(f'Unhandled exception: {str(e)}', exc_info=True)
            return exception.WazuhInternalError(1000,
                                                dapi_errors=self.get_error_info(e))

    def check_wazuh_status(self):
        """
        There are some services that are required for wazuh to correctly process API requests. If any of those services
        is not running, the API must raise an exception indicating that:
            * It's not ready yet to process requests if services are restarting
            * There's an error in any of those services that must be addressed before using the API if any service is
              in failed status.
            * Wazuh must be started before using the API is the services are stopped.

        The basic services wazuh needs to be running are: wazuh-manager-modulesd, wazuh-manager-remoted,
        wazuh-manager-analysisd
        and wazuh-manager-db

        Login, logout, the status and health checks and the restart/reload of the manager are not refused (see
        SERVICE_RECOVERY_FUNCS): they are what an operator needs to recover a node remotely.
        """
        if (getattr(self.f, '__module__', None), getattr(self.f, '__name__', None)) in SERVICE_RECOVERY_FUNCS:
            return

        status = wazuh.core.manager.status()

        not_ready_daemons = {k: status[k] for k in self.basic_services if status[k] in ('failed',
                                                                                        'restarting',
                                                                                        'stopped')}

        if not_ready_daemons:
            extra_info = {
                'node_name': self.node_info.get('node', 'UNKNOWN NODE'),
                'not_ready_daemons': ', '.join([f'{key}->{value}' for key, value in not_ready_daemons.items()])
            }
            raise exception.WazuhInternalError(1017, extra_message=extra_info)

    @staticmethod
    def run_local(f, f_kwargs, rbac_permissions, broadcasting, nodes, current_user, origin_module):
        """Run framework SDK function locally in another process."""
        try:
            common.rbac.set(rbac_permissions)
            broadcast_token = common.broadcast.set(broadcasting)
            common.cluster_nodes.set(nodes)
            common.current_user.set(current_user)
            common.origin_module.set(origin_module)
            data = f(**f_kwargs)
        except WazuhException as e:
            raise e
        finally:
            common.broadcast.reset(broadcast_token)
            common.reset_context_cache()

        return data

    def replace_pool(self, pool):
        """Replace the pool a request has just found broken and log it. The request itself still fails."""
        if pool is not None and replace_broken_pool(pool):
            self.logger.warning('A process pool of the API stopped working and was created again.')

    async def execute_local_request(self) -> str:
        """Execute an API request locally.

        Returns
        -------
        str
            JSON response.
        """
        try:
            if self.f_kwargs.get('agent_list') == '*':
                del self.f_kwargs['agent_list']

            before = time.time()
            self.check_wazuh_status()

            timeout = self.api_request_timeout if not self.wait_for_complete else None

            # LocalClient only for control functions
            if self.local_client_arg is not None:
                lc = local_client.LocalClient()
                self.f_kwargs[self.local_client_arg] = lc
            pool = None
            try:
                # Only a coroutine function runs on the event loop. Whether it is one is read from the function
                # itself: `is_async` comes with the request, and a synchronous function run here would hold
                # the loop, outside the timeout below.
                if self.is_async and is_coroutine_function(self.f):
                    task = self.run_local(self.f, self.f_kwargs, self.rbac_permissions, self.broadcasting,
                                          self.nodes, self.current_user, self.origin_module)

                else:
                    loop = asyncio.get_running_loop()
                    if 'thread_pool' in pools:
                        pool = pools.get('thread_pool')
                    elif getattr(self.f, '__name__', None) in authentication_funcs:
                        pool = pools.get('authentication_pool')
                    else:
                        pool = pools.get('process_pool')

                    task = loop.run_in_executor(pool, partial(self.run_local, self.f, self.f_kwargs,
                                                              self.rbac_permissions, self.broadcasting, self.nodes,
                                                              self.current_user, self.origin_module))
                try:
                    self.debug_log("Starting to execute request locally")
                    data = await asyncio.wait_for(task, timeout=timeout)
                    self.debug_log("Finished executing request locally")
                except asyncio.TimeoutError:
                    raise exception.WazuhInternalError(3021)
                except OperationalError as exc:
                    raise exception.WazuhInternalError(2008, extra_message=str(exc.orig))
                except process.BrokenProcessPool:
                    self.replace_pool(pool)
                    raise exception.WazuhInternalError(901)
            except json.decoder.JSONDecodeError:
                raise exception.WazuhInternalError(3036)
            except process.BrokenProcessPool:
                self.replace_pool(pool)
                raise exception.WazuhInternalError(900)

            self.debug_log(f"Time calculating request ({self.f.__name__}) result: {time.time() - before:.3f}s")
            return data
        except exception.WazuhInternalError as e:
            e.dapi_errors = self.get_error_info(e)
            # Avoid exception info if it is an asyncio timeout error, JSONDecodeError, /proc availability error or
            # WazuhClusterError
            self.logger.error(f"{e.message}",
                              exc_info=e.code not in {3021, 3036, 1913, 1017} and not isinstance(e,
                                                                                           exception.WazuhClusterError))
            if self.debug:
                raise
            return json.dumps(e, cls=c_common.WazuhJSONEncoder)
        except (exception.WazuhError, exception.WazuhResourceNotFound) as e:
            e.dapi_errors = self.get_error_info(e)
            if self.debug:
                raise
            return json.dumps(e, cls=c_common.WazuhJSONEncoder)
        except Exception as e:
            self.logger.error(f'Error executing API request locally: {str(e)}', exc_info=True)
            if self.debug:
                raise
            return json.dumps(exception.WazuhInternalError(1000,
                                                           dapi_errors=self.get_error_info(e)),
                              cls=c_common.WazuhJSONEncoder)

    def get_client(self) -> c_common.Handler:
        """
        Create another LocalClient if necessary and stores it to be closed later.

        :return: client. Maybe an instance of LocalClient, WorkerHandler or MasterHandler
        """
        if self.node == local_client:
            client = local_client.LocalClient()
            self.local_clients.append(client)
        else:
            client = self.node

        return client

    def to_dict(self):
        return {"f": self.f,
                "f_kwargs": self.f_kwargs,
                "request_type": self.request_type,
                "wait_for_complete": self.wait_for_complete,
                "from_cluster": self.from_cluster,
                "is_async": self.is_async,
                "local_client_arg": self.local_client_arg,
                "basic_services": self.basic_services,
                "rbac_permissions": self.rbac_permissions,
                "current_user": self.current_user,
                "broadcasting": self.broadcasting,
                "nodes": self.nodes,
                "api_timeout": self.api_request_timeout
                }

    def get_error_info(self, e) -> Dict:
        """Build a response given an Exception.

        Parameters
        ----------
        e : Exception

        Returns
        -------
        dict
            Dict where keys are nodes and values are error information.
        """
        try:
            common.rbac.set(self.rbac_permissions)
            node_wrapper = get_node_wrapper()
            if node_wrapper is None:
                node = 'unknown-node'
            else:
                node = node_wrapper.affected_items[0]['node']
        except exception.WazuhException as rbac_exception:
            if rbac_exception.code == 4000:
                node = 'unknown-node'
            else:
                raise rbac_exception
        except IndexError:
            # The node cannot read its own configuration. The error being reported must still reach the caller, so
            # the name comes from what this process read when it started.
            node = self.node_info.get('node', 'unknown-node')

        error_message = e.message if isinstance(e, exception.WazuhException) else exception.GENERIC_ERROR_MSG
        result = {node: {'error': error_message}
                  }

        # Give log path only in case of WazuhInternalError
        if isinstance(e, exception.WazuhInternalError):
            log_filename = None
            for h in self.logger.handlers or self.logger.parent.handlers:
                if hasattr(h, 'baseFilename'):
                    log_filename = os.path.join('WAZUH_HOME', os.path.relpath(h.baseFilename, start=common.WAZUH_PATH))
            result[node]['logfile'] = log_filename

        return result

    async def send_tmp_file(self, node_name=None):
        # POST/agent/group/:group_id/configuration and POST/agent/group/:group_id/file/:file_name API calls write
        # a temporary file in /var/wazuh-manager/tmp which needs to be sent to the master before forwarding the request
        tmp_file = self.f_kwargs.get('tmp_file', '')
        if not tmp_file:
            raise exception.WazuhClusterError(3034, extra_message='tmp_file parameter is required')

        tmp_path = os.path.join(common.OSSEC_TMP_PATH, tmp_file)
        resolved_path = os.path.realpath(tmp_path)

        allowed_tmp_dir = os.path.realpath(common.OSSEC_TMP_PATH)
        if not resolved_path.startswith(allowed_tmp_dir + os.sep) and resolved_path != allowed_tmp_dir:
            raise exception.WazuhClusterError(3034,
                extra_message=f'Invalid tmp_file path: {tmp_file}. Path must be within tmp directory')

        client = self.get_client()
        res = json.loads(await client.send_file(resolved_path, node_name),
                         object_hook=c_common.as_wazuh_object)
        os.remove(resolved_path)

    async def execute_remote_request(self) -> Dict:
        """Execute a remote request. This function is used by worker nodes to execute master_only API requests.

        Returns
        -------
        dict
            JSON response.
        """
        if 'tmp_file' in self.f_kwargs:
            await self.send_tmp_file()

        client = self.get_client()
        node_response = await client.execute(command=b'dapi',
                                             data=json.dumps(self.to_dict(),
                                                             cls=c_common.WazuhJSONEncoder).encode())
        return json.loads(node_response,
                          object_hook=c_common.as_wazuh_object)

    async def forward_request(self) -> [wresults.AbstractWazuhResult, exception.WazuhException]:
        """Forward a request to the node who has all available information to answer it.

        This function is called when a distributed_master function is used. Only the master node calls this function.
        An API request will only be forwarded to worker nodes.

        Returns
        -------
        wresults.AbstractWazuhResult or exception.WazuhException
        """

        async def forward(node_name: Tuple) -> [wresults.AbstractWazuhResult, exception.WazuhException]:
            """Forward a request to a node.

            Parameters
            ----------
            node_name : tuple
                Node and its already-resolved f_kwargs to forward a request with.

            Returns
            -------
            wresults.AbstractWazuhResult or exception.WazuhException
            """
            node_name, node_f_kwargs = node_name
            if node_name == self.node_info['node']:
                # The request will be executed locally if the the node to forward to is unknown, empty or the master
                # itself
                self.f_kwargs = node_f_kwargs
                result = await self.distribute_function()
            else:
                if 'tmp_file' in node_f_kwargs:
                    await self.send_tmp_file(node_name)
                client = self.get_client()
                try:
                    kcopy = deepcopy(self.to_dict())
                    kcopy['f_kwargs'] = node_f_kwargs

                    result = json.loads(await client.execute(b'dapi_fwd',
                                                             "{} {}".format(node_name,
                                                                            json.dumps(kcopy,
                                                                                       cls=c_common.WazuhJSONEncoder)
                                                                            ).encode()
                                                             ),
                                        object_hook=c_common.as_wazuh_object)
                except json.decoder.JSONDecodeError:
                    # Among several nodes, one unreadable answer is that node's failure, not the request's.
                    if len(resolved_nodes) == 1:
                        raise
                    self.logger.error(f"The answer of node '{node_name}' could not be loaded as JSON.")
                    result = WazuhError(3036, extra_message=f"answer of node '{node_name}'", ids={node_name})
                except WazuhClusterError as e:
                    # 3022 is the node-identity error; any other cluster error is not about the node name.
                    if e.code == 3022:
                        result = e
                    else:
                        raise e
                # Convert a non existing node into a WazuhError exception
                if isinstance(result, WazuhClusterError) and result.code == 3022:
                    common.rbac.set(self.rbac_permissions)
                    try:
                        await get_nodes_info(client, filter_node=[node_name])
                    except WazuhError as e:
                        if e.code == 4000:
                            result = e
                    dikt = result.to_dict()
                    # Add node ID to error message
                    dikt['ids'] = {node_name}
                    result = WazuhError.from_dict(dikt)

            return result if isinstance(result, (wresults.AbstractWazuhResult, exception.WazuhException)) \
                else wresults.WazuhResult(result)

        async def clean_valid_nodes(nodes_to_clean: List[Tuple]) -> List[Tuple]:
            """Clean nodes response to forward only to real nodes in a single petition for each one.

            Parameters
            ----------
            nodes_to_clean : list
                List of nodes to clean.

            Returns
            -------
            list
                Cleaned list of nodes.
            """
            # We run through the list of nodes to find unknown and '' entries
            indexes_to_delete = set()
            myself_index = None
            for i, node in enumerate(nodes_to_clean):
                if node[0] == 'unknown' or node[0] == '' or node[0] is None:
                    indexes_to_delete.add(i)
                if node[0] == self.node_info['node']:
                    myself_index = i

            # We add found entries to local node and remove them from the list of tuples
            if myself_index is None and indexes_to_delete:
                nodes_to_clean.append((self.node_info['node'], list()))
                for index in indexes_to_delete:
                    nodes_to_clean[-1][1].extend(nodes_to_clean[index][1])
            elif myself_index is not None and indexes_to_delete:
                for index in indexes_to_delete:
                    nodes_to_clean[myself_index][1].extend(nodes_to_clean[index][1])

            return [node for i, node in enumerate(nodes_to_clean) if i not in indexes_to_delete]

        # get the node(s) who has all available information to answer the request.
        nodes = await self.get_solver_node()
        self.from_cluster = True
        common.rbac.set(self.rbac_permissions)
        common.cluster_nodes.set(self.nodes)
        common.broadcast.set(self.broadcasting)
        if 'node_id' in self.f_kwargs or 'node_list' in self.f_kwargs:
            # Check cluster:read permissions for each node
            filter_node_kwarg = {'filter_node': list(nodes)} if nodes else {}
            allowed_nodes = await get_nodes_info(self.get_client(), **filter_node_kwarg)

            valid_nodes = list()
            if not nodes:
                nodes = {node_name['name']: [] for node_name in allowed_nodes.affected_items}
            for node in nodes.items():
                # 'unknown' is the sentinel for an agent whose node is not known, and it makes the
                # request fall back to the local node. Asked for as a node_id it is a name like any
                # other, and the cluster does not have it.
                if node[0] in [node_name['name'] for node_name in allowed_nodes.affected_items] or \
                        ('node_id' not in self.f_kwargs and node[0] == 'unknown'):
                    valid_nodes.append(node)
            if 'node_id' in self.f_kwargs and not valid_nodes:
                # A node_id is a path parameter: a name the cluster does not have is a 404, as a
                # nonexistent group is. get_nodes_info() classified it and denied unreadable nodes
                # first. The cluster's node universe is get_connected_nodes(), so a configured node
                # that is disconnected right now is reported the same way, as the specification states.
                not_found = next((e for e in allowed_nodes.failed_items if e.code == 1730), None)
                if not_found is not None:
                    raise not_found
            del self.f_kwargs['node_id' if 'node_id' in self.f_kwargs else 'node_list']
        else:
            if nodes:
                valid_nodes = list(nodes.items())
            else:
                # No specific agent/node grouping to route by: broadcast the request, unmodified,
                # to every cluster node (None leaves the original agent_id/agent_list untouched).
                # Uses the low-level get_nodes() (not the RBAC-decorated get_nodes_info()) since this
                # is purely internal request-routing, not a user-facing node listing: get_nodes_info()'s
                # own 'cluster:read'/'node:id:*' check expands the wildcard from common.cluster_nodes,
                # which is only populated from self.nodes -- empty here, since agent-targeted requests
                # (restart/reload/upgrade, etc.) never populate it, making that check circular and always
                # deny everything.
                broadcasted_nodes = await get_nodes(self.get_client())
                valid_nodes = [(n['name'], None) for n in broadcasted_nodes['items']]
            allowed_nodes = wresults.AffectedItemsWazuhResult()
            allowed_nodes.affected_items = [node_name for node_name, _ in valid_nodes]
            allowed_nodes.total_affected_items = len(allowed_nodes.affected_items)

        cleaned_valid_nodes = await clean_valid_nodes(valid_nodes)

        # Resolve each node's f_kwargs into its own independent dict synchronously, before any
        # concurrent execution starts. `execute_local_request()` mutates `self.f_kwargs` in place
        # (e.g. it clears a wildcard '*' agent list), and the local and remote forwards below all run
        # concurrently via asyncio.gather. Building each node's payload lazily from the shared
        # `self.f_kwargs` at call time let the local branch's in-flight mutation race ahead of a
        # remote branch's snapshot of that same dict -- e.g. clearing '*' right before a worker's copy
        # was taken, making that worker treat the request as unfiltered instead of using the real
        # agent list. Resolving every node's kwargs up front removes the shared mutable state.
        resolved_nodes = []
        for node_name, agent_list in cleaned_valid_nodes:
            node_f_kwargs = deepcopy(self.f_kwargs)
            if agent_list is not None and set(node_f_kwargs) & {'agent_id', 'agent_list'}:
                node_f_kwargs['agent_id' if 'agent_id' in node_f_kwargs else 'agent_list'] = agent_list
            resolved_nodes.append((node_name, node_f_kwargs))

        response = await asyncio.shield(asyncio.gather(*[forward(node) for node in resolved_nodes]))

        # Record who answered what, before the reduce below merges the answers. An operation
        # distributed across the cluster can succeed on some nodes and fail on others for reasons
        # that are genuinely per node -- var/upgrade/ is not replicated, verification_mode is per
        # node -- and the merge resolves those disagreements in favour of the success, which is
        # right for the item's outcome and wrong for the operator, who is left without the one
        # thing they need: which node could not serve it (#39428).
        #
        # Exceptions are skipped: they already carry dapi_errors, which is the same information on
        # the error path and is rendered by the API's own handler.
        for (node_name, _), node_response in zip(resolved_nodes, response):
            if isinstance(node_response, wresults.AffectedItemsWazuhResult):
                node_response.attribute_to_node(node_name)

        if allowed_nodes.total_affected_items > 1:
            response = reduce(or_, response)
            if isinstance(response, wresults.AffectedItemsWazuhResult):
                # A node asked about an agent that has never connected to it answers 1774, which
                # says it has nothing to say rather than anything about the agent. Every node the
                # agent has not connected to answers it, so once the merge above has collected the
                # nodes that DO know the agent -- an affected item, or a real error such as 1761 --
                # the placeholder would list that agent a second time and count it a second time.
                # Dropped here and not in the merge itself: each node's own answer stays untouched
                # in `nodes`, where "this node has no information about it" is the point. 1816 is
                # the upgrade endpoints' equivalent, from the Task Manager.
                #
                # 1701 goes first. client.keys is replicated, so every node normally agrees on it,
                # but a worker the latest copy has not reached yet answers 1701 for an agent the
                # master knows -- and any other node's verdict about an agent proves it exists. It
                # must yield before the placeholders are judged, or it would be the "real" answer
                # that removes a 1774 standing alone, and the agent would be reported as missing.
                response.drop_uninformative_failures(common.AGENT_DOES_NOT_EXIST_ERROR_CODE)
                response.drop_uninformative_failures(common.AGENT_NOT_IN_LOCAL_DB_ERROR_CODE)
                response.drop_uninformative_failures(common.UPGRADE_AGENT_NOT_IN_LOCAL_DB_ERROR_CODE)
            if isinstance(response, wresults.AbstractWazuhResult):
                response = response.limit(limit=self.f_kwargs.get('limit', common.DATABASE_LIMIT),
                                          offset=self.f_kwargs.get('offset', 0)) \
                    .sort(fields=self.f_kwargs.get('fields', []),
                          order=self.f_kwargs.get('order', 'asc'))
        elif response:
            response = response[0]
        else:
            response = deepcopy(allowed_nodes)

        # It might be a WazuhError after reducing
        if isinstance(response, wresults.AffectedItemsWazuhResult):
            for failed in copy(allowed_nodes.failed_items):
                # Avoid errors coming from 'unknown' node (they are included in the forward)
                if allowed_nodes.failed_items[failed] == {'unknown'} or \
                        (failed.code == 4000 and self.remove_denied_nodes):
                    del allowed_nodes.failed_items[failed]
            response.add_failed_items_from(allowed_nodes)

        return response

    async def get_solver_node(self) -> Dict:
        """Get the node(s) that can solve a request.

        Get the node(s) that have all the necessary information to answer the request. Only called when the request type
        is 'master_distributed' and the node_type is master.

        Agents have no fixed owning node (5.x agents connect over a stateless, load-balanced HTTPS
        session, so there is no single node to route to), so any request targeting specific agents
        is broadcast to every cluster node instead. Requests that explicitly target node(s) (not
        agents) are still routed to those exact nodes.

        Returns
        -------
        dict
            Dict with node names with agents.
        """
        if 'node_id' in self.f_kwargs or ('node_list' in self.f_kwargs and self.f_kwargs['node_list'] != '*'):
            requested_nodes = self.f_kwargs.get('node_list', None) or [self.f_kwargs['node_id']]
            return {node_id: [] for node_id in requested_nodes}

        return {}


class WazuhRequestQueue:
    """Represents a queue of Wazuh requests"""

    def __init__(self, server):
        self.request_queue = asyncio.Queue()
        self.server = server

    def add_request(self, request: bytes):
        """Add a request to the queue.

        Parameters
        ----------
        request : bytes
            Request to add.
        """
        # The size only: a request carries whatever its caller sent (an enrollment's agent key and
        # re-enrollment bearer, an uploaded configuration with the cluster key).
        self.logger.debug(f"Received request ({len(request)} bytes)")
        self.request_queue.put_nowait(request.decode())

    @staticmethod
    def split_request(raw_request: str) -> Optional[Tuple[List[str], str]]:
        """Split a queued request into its sender names and its payload.

        Parameters
        ----------
        raw_request : str
            Queued request, shaped `<node>[*<origin>] <payload>`.

        Returns
        -------
        tuple or None
            Sender names and payload, or None when the request has no sender or no payload.
        """
        names, separator, request = raw_request.partition(' ')
        if not separator or not names:
            return None
        return names.split('*', 1), request

    async def run(self):
        """Process queued requests forever. A request that fails is logged and dropped; it never ends the loop."""
        while True:
            await self.wait_until_ready()
            raw_request = await self.request_queue.get()
            try:
                await self.process(raw_request)
            except Exception as e:
                self.logger.error(f"Unexpected error processing a queued request, request discarded: {e}",
                                  exc_info=True)

    async def wait_until_ready(self):
        """Block until the queue may take its next request."""

    async def process(self, raw_request: str):
        """Process one queued request.

        Parameters
        ----------
        raw_request : str
            Queued request, shaped `<node>[*<origin>] <payload>`.
        """
        raise NotImplementedError


class APIRequestQueue(WazuhRequestQueue):
    """
    Represents a queue of API requests. This thread will be always in background, it will remain blocked until a
    request is pushed into its request_queue. Then, it will answer the request and get blocked again.
    """

    def __init__(self, server):
        super().__init__(server)
        self.logger = logging.getLogger('wazuh').getChild('dapi')
        self.logger.addFilter(wazuh.core.cluster.utils.ClusterFilter(tag='Cluster', subtag='D API'))

    async def process(self, raw_request: str):
        parsed = self.split_request(raw_request)
        if parsed is None:
            self.logger.error(f"Discarding malformed DAPI request from '{raw_request.partition('*')[0][:64]}': "
                              f"no request payload.")
            return
        names, request = parsed
        # name    -> node name the request must be sent to. None if called from a worker node.
        # id      -> id of the request.
        # request -> JSON containing request's necessary information
        name_2 = '' if len(names) == 1 else names[1] + ' '

        # Get reference to MasterHandler or WorkerHandler
        try:
            node = self.server.client if names[0] == 'master' else self.server.clients[names[0]]
        except KeyError as e:
            self.logger.error(
                f"Error in DAPI request. The destination node is not connected or does not exist: {e}.")
            return

        try:
            request = json.loads(request, object_hook=c_common.as_wazuh_object)
            self.logger.info("Receiving request: {} from {}".format(
                request['f'].__name__, names[0] if not name_2 else '{} ({})'.format(names[0], names[1])))
            result = await DistributedAPI(**request,
                                          logger=self.logger,
                                          node=node).distribute_function()
            task_id = await node.send_string(json.dumps(result, cls=c_common.WazuhJSONEncoder).encode())
        except Exception as e:
            self.logger.error(f"Error in distributed API: {e}", exc_info=True)
            # The requester loads the answer as JSON: plain text would be reported as its own failure (3036).
            error = e if isinstance(e, WazuhException) else exception.WazuhInternalError(1000, extra_message=str(e))
            with contextlib.suppress(Exception):
                await node.send_request(b"dapi_err",
                                        f"{name_2}{json.dumps(error, cls=c_common.WazuhJSONEncoder)}".encode())
        else:
            try:
                await node.send_request(b"dapi_res", name_2.encode() + task_id)
            except WazuhException as e:
                self.logger.error(e.message, exc_info=False)


class SendSyncRequestQueue(WazuhRequestQueue):
    """
    Represents a queue of SSync requests. This thread will be always in background, it will remain blocked until a
    request is pushed into its request_queue. Then, it will answer the request and get blocked again.
    """

    def __init__(self, server):
        super().__init__(server)
        self.logger = logging.getLogger('wazuh').getChild('sendsync')
        self.logger.addFilter(wazuh.core.cluster.utils.ClusterFilter(tag='Cluster', subtag='SendSync'))

    async def wait_until_ready(self):
        if self.server.configuration['node_type'] == 'master':
            await self.server.tasks_event.wait()

    @staticmethod
    def request_timeout(request: dict, default: float) -> float:
        """Get how long to wait for the daemon's answer to a request.

        An enrollment carries `deadline_ms`, the instant (milliseconds since the epoch) after which authd discards
        it instead of applying it. Waiting until then and no longer is what keeps the worker's resend of a request
        the master gave up on from enrolling the agent twice: the resend carries the same deadline.

        Parameters
        ----------
        request : dict
            SendSync request.
        default : float
            Seconds to wait for a request without a deadline. No request waits longer.

        Returns
        -------
        float
            Seconds to wait.
        """
        try:
            deadline_ms = request['message']['arguments']['deadline_ms']
            if type(deadline_ms) in (int, float) and deadline_ms > 0:  # authd reads anything else as no deadline
                # At least 1 second, so that authd itself answers an expired request with its own error.
                return min(default, max(deadline_ms / 1000 - time.time(), 1))
        except (KeyError, TypeError, OverflowError):
            pass
        return default

    async def process(self, raw_request: str):
        parsed = self.split_request(raw_request)
        if parsed is None:
            self.logger.error(f"Discarding malformed SendSync request from '{raw_request.partition('*')[0][:64]}': "
                              f"no request payload.")
            return
        names, request = parsed
        # name    -> node name the request must be sent to. None if called from a worker node.
        # id      -> id of the request.
        # request -> JSON containing request's necessary information
        name_2 = '' if len(names) == 1 else names[1] + ' '

        try:
            node = self.server.clients[names[0]]
        except KeyError as e:
            self.logger.error(f"Error in Sendsync. The destination node is not connected or does not exist: {e}.")
            return

        try:
            request = json.loads(request, object_hook=c_common.as_wazuh_object)
            self.logger.debug(f"Receiving SendSync request ({request['daemon_name']}) from {names[0]} ({names[1]})")
            result = await wazuh_sendsync(**request, timeout=self.request_timeout(
                request, self.server.cluster_items['intervals']['communication']['timeout_sendsync_request']))
            task_id = await node.send_string(result.encode())
        except Exception as e:
            # The daemon only, never the message: an enrollment forwarded to authd carries the agent's
            # key and its re-enrollment bearer.
            daemon_name = request.get('daemon_name') if isinstance(request, dict) else None
            self.logger.error(f"Error in SendSync (daemon {daemon_name}): {str(e)}", exc_info=False)
            with contextlib.suppress(Exception):
                await node.send_request(b"sendsyn_err", f"{name_2}{str(e)}".encode())
        else:
            try:
                await node.send_request(b"sendsyn_res", name_2.encode() + task_id)
            except WazuhException as e:
                self.logger.error(e.message, exc_info=False)
