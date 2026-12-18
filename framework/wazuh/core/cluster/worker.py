# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import asyncio
import contextlib
import errno
import json
import logging
import os
import shutil
from collections import defaultdict
from datetime import datetime, timezone
from time import perf_counter
from typing import Awaitable, Any, Tuple, Dict, Callable, List, Set
from typing import Union

from wazuh.core import cluster as metadata, common, exception, utils
from wazuh.core.cluster import client, cluster, common as c_common
from wazuh.core.cluster import utils as cluster_utils
from wazuh.core.cluster.common import IndexerTaskManager
from wazuh.core.cluster.dapi import dapi
from wazuh.core.cluster.registry_publisher import RegistryPublisher
from wazuh.core.cluster.utils import local_path, log_subprocess_execution, manager_reload, safe_join
from wazuh.core.configuration import get_manager_conf
from wazuh.core.engine_http import VdHTTPClient
from wazuh.core.exception import WazuhException
from wazuh.core.indexer.active_response import ActiveResponseFetchTask
from wazuh.core.utils import safe_move, get_utc_now
from wazuh.core.wdb import AsyncWazuhDBConnection


# Where a worker keeps the master's `vulnerability-detection.enabled`. wazuh-manager-modulesd reads it when it starts
# and applies it instead of the local value (src/config/src/wmodules-vulnerability-detection.c).
MASTER_VD_ENABLED_PATH = os.path.join(common.WAZUH_PATH, 'queue', 'vd', 'master_enabled')
# The value this node last reloaded itself for. Stops a node that cannot apply the master's value from reloading
# on every reconnection.
MASTER_VD_RELOADED_PATH = MASTER_VD_ENABLED_PATH + '.reloaded'
# Seconds between two attempts to ask the local vulnerability scanner for its status.
LOCAL_VD_STATUS_INTERVAL = 5
# Failed attempts after which the silence of the local scanner is reported once, at warning level.
LOCAL_VD_STATUS_WARN_AFTER = 12


def write_text_atomically(path: str, content: str) -> None:
    """Replace `path` with `content` so a reader never sees half of it.

    Parameters
    ----------
    path : str
        File to write.
    content : str
        Its new content.
    """
    tmp_path = f'{path}.tmp'
    with open(tmp_path, 'w') as f:
        f.write(content)
    os.chmod(tmp_path, 0o640)
    os.replace(tmp_path, path)


def read_text(path: str) -> str:
    """Return the stripped content of `path`, or an empty string when it cannot be read."""
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ''


def local_vulnerability_detection_enabled() -> bool:
    """Ask this node's vulnerability scanner whether it is running enabled.

    Returns
    -------
    bool
        The `enabled` field of the scanner's status; a scanner that does not report it is enabled.
    """
    vd_client = VdHTTPClient()
    try:
        return bool(vd_client.get_status().get('enabled', True))
    finally:
        vd_client.close()


class ReceiveAgentGroupsTask(c_common.ReceiveStringTask):
    """
    Define the process and variables necessary to receive and process Agent groups (periodic) from the master.

    This task is created when the master finishes sending Agent groups chunks and its destroyed once the worker has
    updated all the received information.
    """

    def __init__(self, *args, **kwargs):
        """Class constructor.

        Parameters
        ----------
        args
            Positional arguments for parent constructor class.
        kwargs
            Keyword arguments for parent constructor class.
        """
        super().__init__(*args, **kwargs, info_type='agent-groups')

    def set_up_coro(self) -> Callable:
        """Set up the function to be called when the worker sends its Agent groups."""
        return self.wazuh_common.recv_agent_groups_periodic_information

    def done_callback(self, future=None):
        """Check whether the synchronization process was correct and free its lock.

        Parameters
        ----------
        future : asyncio.Future object
            Synchronization process result.
        """
        super().done_callback(future)
        self.wazuh_common.sync_agent_groups_free = True


class ReceiveEntireAgentGroupsTask(c_common.ReceiveStringTask):
    """
    Define the process and variables necessary to receive and process Agent groups (entire) from the master.

    This task is created when the master finishes sending Agent groups chunks and its destroyed once the worker has
    updated all the received information.
    """

    def __init__(self, *args, **kwargs):
        """Class constructor.

        Parameters
        ----------
        args
            Positional arguments for parent constructor class.
        kwargs
            Keyword arguments for parent constructor class.
        """
        super().__init__(*args, **kwargs, info_type='agent-groups')

    def set_up_coro(self) -> Callable:
        """Set up the function to be called when the worker sends its Agent groups."""
        return self.wazuh_common.recv_agent_groups_entire_information

    def done_callback(self, future=None):
        """Check whether the synchronization process was correct and free its lock.

        Parameters
        ----------
        future : asyncio.Future object
            Synchronization process result.
        """
        super().done_callback(future)
        self.wazuh_common.sync_agent_groups_free = True


class ReceiveIntegrityTask(c_common.ReceiveFileTask):
    """
    Create an asyncio.Task that waits until the master sends its integrity information and processes the
    received information.
    """

    def set_up_coro(self) -> Callable:
        """Set up the function to process the integrity files received from master."""
        return self.wazuh_common.process_files_from_master

    def done_callback(self, future=None):
        """Free the integrity sync lock and remove the task_id.

        Parameters
        ----------
        future : asyncio.Future object
            Synchronization process result.
        """
        self.wazuh_common.check_integrity_free = True
        super().done_callback(future)


class WorkerHandler(client.AbstractClient, c_common.WazuhCommon):
    """
    Handle connection with the master node.
    """

    def __init__(self, version, node_type, cluster_name, **kwargs):
        """Class constructor.

        Parameters
        ----------
        version : str
            Wazuh version. E.g., '4.0.0'.
        node_type : str
            Type of node (will always be worker but it's set as a variable in case more types are added in the future).
        cluster_name : str
            The cluster name.
        **kwargs
            Arguments for the parent class constructor.
        """
        super().__init__(**kwargs, tag="Worker")
        # The self.client_data will be sent to the master when doing a hello request.
        self.client_data = f"{self.name} {cluster_name} {node_type} {version}".encode()

        # Flag to prevent a new Integrity check if Integrity sync is in progress.
        self.check_integrity_free = True

        # Every task logger is configured to log using a tag describing the synchronization process. For example,
        # a log coming from the "Integrity" logger will look like this:
        # [Worker name] [Integrity] Log information
        # this way the same code can be shared among all sync tasks and logs will differentiate.
        self.task_loggers = {'Agent-info sync': self.setup_task_logger('Agent-info sync'),
                             'Agent-groups recv': self.setup_task_logger('Agent-groups recv'),
                             'Agent-groups recv full': self.setup_task_logger('Agent-groups recv full'),
                             'Integrity check': self.setup_task_logger('Integrity check'),
                             'Integrity sync': self.setup_task_logger('Integrity sync')}
        default_date = datetime.fromtimestamp(0, tz=timezone.utc)
        self.sync_agent_groups_from_master = {'date_start_worker': default_date, 'date_end_worker': default_date,
                                              'n_synced_chunks': 0}
        self.agent_info_sync_status = {'date_start': 0.0}
        self.integrity_check_status = {'date_start': 0.0}
        self.integrity_sync_status = {'date_start': 0.0}
        self.agent_groups_mismatch_counter = 0
        self.agent_groups_mismatch_limit = self.cluster_items['intervals']['worker']['agent_groups_mismatch_limit']
        # Incremented on every agent-groups reception and used to stamp 'agent_groups_generation_by_agent'.
        self.agent_groups_recv_generation = 0
        # Generation that last carried data for each agent, so a pending retry only aborts when a newer
        # reception carries data for one of its own agents, not on every unrelated agent-groups push.
        self.agent_groups_generation_by_agent: Dict[int, int] = {}
        # Handle on the most recent detached agent-groups retry task, if any.
        self.agent_groups_retry_task = None

        # Maximum zip size allowed when syncing Integrity files.
        self.current_zip_limit = self.cluster_items['intervals']['communication']['max_zip_size']

    def connection_result(self, future_result):
        """Callback function called when the master sends a response to the hello command sent by the worker.

        Parameters
        ----------
        future_result : asyncio.Future object
            Result of the hello request.
        """
        super().connection_result(future_result)
        if self.connected:
            # create directory for temporary files
            worker_tmp_files = os.path.join(common.WAZUH_PATH, 'queue', 'cluster', self.name)
            if not os.path.exists(worker_tmp_files):
                utils.mkdir_with_mode(worker_tmp_files)

    def connection_lost(self, exc):
        """Define process of closing connection with the server.

        Cancel all tasks and set 'on_con_lost' as True if not already.

        Parameters
        ----------
        exc : Exception, None
            'None' means a regular EOF is received, or the connection was aborted or closed
            by this side of the connection.
        """
        super().connection_lost(exc)

        # Clean cluster files from previous executions.
        cluster.clean_up(node_name=self.name)

    def process_request(self, command: bytes, data: bytes) -> Union[bytes, Tuple[bytes, bytes]]:
        """Define all commands that a worker can receive from the master.

        Parameters
        ----------
        command : bytes
            Received command.
        data : bytes
            Received payload.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        self.logger.debug(f"Command received: '{command}'")
        if command == b'syn_m_c_ok':
            asyncio.create_task(self.log_exceptions(self.sync_integrity_ok_from_master()))
            return b'ok', b'Thanks'
        elif command == b'syn_m_c':
            return self.setup_receive_files_from_master()
        elif command == b'syn_m_c_e':
            return self.end_receiving_integrity(data.decode())
        elif command == b'syn_m_c_r':
            return self.error_receiving_integrity(data.decode())
        elif command == b'syn_g_m_w' or command == b'syn_g_m_w_c':
            return self.setup_sync_integrity(command, data)
        elif command == b'syn_m_a_e':
            logger = self.task_loggers['Agent-info sync']
            start_time = datetime.fromtimestamp(self.agent_info_sync_status['date_start'], tz=timezone.utc)
            return c_common.end_sending_agent_information(logger, start_time, data.decode())
        elif command == b'syn_m_a_err':
            logger = self.task_loggers['Agent-info sync']
            return c_common.error_receiving_agent_information(logger, data.decode(), info_type='agent-info')
        elif command == b'dapi_res':
            asyncio.create_task(self.forward_dapi_response(data))
            return b'ok', b'Response forwarded to worker'
        elif command == b'sendsyn_res':
            asyncio.create_task(self.forward_sendsync_response(data))
            return b'ok', b'Response forwarded to worker'
        elif command == b'sendsyn_err':
            sendsync_client, error_msg = data.split(b' ', 1)
            asyncio.create_task(self.log_exceptions(
                self.server.local_server.clients[sendsync_client.decode()].send_request(b'err', error_msg)))
            return b'ok', b'SendSync error forwarded to worker'
        elif command == b'dapi':
            self.server.dapi.add_request(b'master*' + data)
            return b'ok', b'Added request to API requests queue'
        else:
            return super().process_request(command, data)

    def get_manager(self):
        """Get the Worker object that created this WorkerHandler. Used in the class WazuhCommon.

        Returns
        -------
        AbstractClientManager
            Worker object.
        """
        return self.server

    def setup_sync_integrity(self, sync_type: bytes, data: bytes = None) -> Tuple[bytes, bytes]:
        """Start synchronization process.

        Parameters
        ----------
        sync_type : bytes
            Sync process to start.
        data : bytes
            Data to be sent.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        if sync_type == b'syn_g_m_w':
            sync_function = ReceiveAgentGroupsTask
            logger_tag = 'Agent-groups recv'
        elif sync_type == b'syn_g_m_w_c':
            sync_function = ReceiveEntireAgentGroupsTask
            logger_tag = 'Agent-groups recv full'
        else:
            sync_function = None
            logger_tag = ''

        return super().setup_receive_file(receive_task_class=sync_function, data=data, logger_tag=logger_tag)

    def setup_receive_files_from_master(self):
        """Set up a task to wait until integrity information has been received from the master and process it.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        integrity_logger = self.task_loggers['Integrity check']
        integrity_logger.info(
            f"Finished in {(get_utc_now().timestamp() - self.integrity_check_status['date_start']):.3f}s. "
            f"Sync required.")
        self.check_integrity_free = False
        return super().setup_receive_file(receive_task_class=ReceiveIntegrityTask, logger_tag='Integrity sync')

    def end_receiving_integrity(self, task_and_file_names: str) -> Tuple[bytes, bytes]:
        """Notify to the corresponding task that information has been received.

        The master notifies to this the worker that the integrity information has already been sent.
        Then, the worker notifies the previously created task that the information has been received.

        Parameters
        ----------
        task_and_file_names : str
            Task ID and a filename, separated by a space (' ').

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        return super().end_receiving_file(task_and_file_names=task_and_file_names, logger_tag='Integrity sync')

    def error_receiving_integrity(self, data: str) -> Tuple[bytes, bytes]:
        """Notify to the corresponding task that an error has occurred during the process.

        Parameters
        ----------
        data : str
            Task ID and error formatted as WazuhJSONEncoder.

        Returns
        -------
        bytes
            Result.
        bytes
            Response message.
        """
        return super().error_receiving_file(task_id_and_error_details=data, logger_tag='Integrity sync')

    async def sync_integrity_ok_from_master(self):
        """Function called when the master sends the "syn_m_c_ok" command."""
        integrity_logger = self.task_loggers['Integrity check']
        integrity_logger.info(
            f"Finished in {(get_utc_now().timestamp() - self.integrity_check_status['date_start']):.3f}s. "
            f"Sync not required.")

    async def compare_agent_groups_checksums(self, master_checksum, logger):
        """Compare the checksum of the local database with the checksum of the master node to check if these differ.

        Parameters
        ----------
        master_checksum : str
            Master node checksum.
        logger : Logger object
            Logger to use.

        Returns
        -------
        ck_equal : bool
            True if both checksums are equal.
        """
        wdb_conn = AsyncWazuhDBConnection()
        sync_object = c_common.SyncWazuhdb(manager=self, logger=logger, cmd=b'syn_g_m_w',
                                           data_retriever=wdb_conn.run_wdb_command,
                                           get_data_command='global sync-agent-groups-get ',
                                           get_payload={"get_global_hash": True})

        local_agent_groups = await sync_object.retrieve_information()
        if not local_agent_groups:
            return False

        try:
            local_checksum = json.loads(local_agent_groups[0])[-1]['hash']
            ck_equal = master_checksum == local_checksum
        except KeyError:
            local_checksum = 'UNABLE TO COLLECT FROM DB'
            ck_equal = False

        if not ck_equal:
            logger.debug(f"The checksum of master ({master_checksum}) and worker ({local_checksum}) are different.")

        return ck_equal

    async def check_agent_groups_checksums(self, data, logger):
        """Checksum comparison limit controller function for agent-groups.

        This function is in charge of requesting to the master node the information of
        the database related to agent-groups if the limit of comparative checksums is exceeded.

        Parameters
        ----------
        data : dict
            Dictionary with the data obtained through the task_id.
        logger : Logger object
            Logger to use.
        """
        try:
            master_checksum = json.loads(data['chunks'][-1])[0]['hash']
        except KeyError:
            return

        same_checksum = await self.compare_agent_groups_checksums(master_checksum=master_checksum, logger=logger)
        if same_checksum:
            logger.debug(f'The checksum of both databases match. '
                         f'{"Counter reset." if self.agent_groups_mismatch_counter else ""}')
            self.agent_groups_mismatch_counter = 0

        else:
            self.agent_groups_mismatch_counter += 1
            logger.debug(
                f'Checksum comparison failed ({self.agent_groups_mismatch_counter}/{self.agent_groups_mismatch_limit}).'
            )
            if self.agent_groups_mismatch_counter >= self.agent_groups_mismatch_limit:
                await self.send_request(command=b'syn_w_g_c', data=b'')
                self.agent_groups_mismatch_counter = 0
                logger.info('Sent request to obtain all agent-groups information from the master node.')

    async def recv_agent_groups_periodic_information(self, task_id: bytes, info_type: str):
        """Create a process to receive the master periodic agent-groups information.

        Parameters
        ----------
        task_id : bytes
            ID of the string where the JSON chunks are stored.
        info_type : str
            Information type handled.

        Returns
        -------
        result : bytes
            Master's response after finishing the synchronization.
        """
        logger = self.task_loggers['Agent-groups recv']
        command = b'syn_w_g_e'
        error_command = b'syn_w_g_err'
        timeout = self.cluster_items['intervals']['worker']['timeout_agent_groups']

        return await self.recv_agent_groups_information(task_id, info_type, logger, command, error_command, timeout)

    async def recv_agent_groups_entire_information(self, task_id: bytes, info_type: str):
        """Create a process to receive the master entire agent-groups information.

        Parameters
        ----------
        task_id : bytes
            ID of the string where the JSON chunks are stored.
        info_type : str
            Information type handled.

        Returns
        -------
        result : bytes
            Master's response after finishing the synchronization.
        """
        logger = self.task_loggers['Agent-groups recv full']
        command = b'syn_wgc_e'
        error_command = b'syn_wgc_err'
        timeout = self.cluster_items['intervals']['worker']['timeout_agent_groups']

        master_groups_info = await self.recv_agent_groups_information(task_id, info_type, logger,
                                                                      command, error_command, timeout)
        await self.recalculate_group_hash(logger)

        return master_groups_info

    async def recv_agent_groups_information(self, task_id: bytes, info_type: str, logger: logging.Logger,
                                            command: bytes, error_command: bytes, timeout: int):
        """Create a process to receive the master agent-groups information.

        Parameters
        ----------
        task_id : bytes
            ID of the string where the JSON chunks are stored.
        info_type : str
            Information type handled.
        logger : logging.Logger
            Logger used to print the function messages.
        command : bytes
            Command that will be sent to the master node to indicate the end of the task.
        error_command : bytes
            Command that will be sent to the master node in case of error.
        timeout : int
            Maximum time to send the information to the database.

        Returns
        -------
        result : bytes
            Master's response after finishing the synchronization.
        """
        logger.info('Starting.')
        start_time = datetime.now(timezone.utc)
        self.agent_groups_recv_generation += 1
        generation = self.agent_groups_recv_generation
        data = await super().get_chunks_in_task_id(task_id, error_command)
        self._mark_agent_groups_generation(data, generation)
        result = await super().update_chunks_wdb(data, info_type, logger, error_command, timeout,
                                                 chunk_errors_as_debug=True)
        # 'retrying_chunks' tells the master the rejected chunks are kept and reapplied here, so it
        # reports them as a synchronization in progress instead of logging an error for a condition
        # this node recovers on its own.
        payload = {**result, 'retrying_chunks': True} if result['error_messages'] else result
        response = await self.send_request(command=command, data=json.dumps(payload).encode())
        await self.check_agent_groups_checksums(data, logger)

        end_time = datetime.now(timezone.utc)
        logger.info(f'Finished in {(end_time - start_time).total_seconds():.3f}s. '
                    f'Updated {result["updated_chunks"]} chunks.')

        if result['error_messages']:
            # Run detached: the master already got 'response' above, and retrying can take up to
            # agent_groups_mismatch_limit * sync_integrity seconds, well past this reception's own lifetime.
            # The handle is kept so the task is observable instead of fire-and-forget.
            self.agent_groups_retry_task = asyncio.create_task(self.log_exceptions(
                self.retry_agent_groups_chunks(data, info_type, logger, error_command, timeout, generation, result)))

        return response

    def publish_agent_groups(self, publications: list) -> None:
        """Queue the per-chunk publications of an agent-groups apply for the local remoted.

        Called by `update_chunks_wdb` after every apply -- the periodic reception, the full resync and the retry of
        rejected chunks -- so remoted's registry of memberships follows this node's wazuh-manager-db without waiting
        for its cached memberships to expire. Synchronous and never raises: the publisher posts them from its own task.

        Parameters
        ----------
        publications : list of dict
            One publication per chunk, in chunk order.
        """
        publisher = getattr(self.server, 'registry_publisher', None)
        if publisher is not None:
            publisher.enqueue(publications)

    @staticmethod
    def _agent_groups_chunk_agent_ids(data: dict) -> Set[int]:
        """Collect the IDs of every agent referenced in an agent-groups chunk list.

        Parameters
        ----------
        data : dict
            Dict containing the list of chunks received from the master node.

        Returns
        -------
        Set[int]
            Agent IDs present in 'data'.
        """
        agent_ids = set()
        for chunk in data.get('chunks', []):
            try:
                agent_ids.update(agent['id'] for agent in json.loads(chunk)[0]['data'])
            except (KeyError, IndexError, TypeError, ValueError):
                continue

        return agent_ids

    def _mark_agent_groups_generation(self, data: dict, generation: int):
        """Record 'generation' as the last reception that carried data for every agent in 'data'.

        Parameters
        ----------
        data : dict
            Dict containing the list of chunks received from the master node.
        generation : int
            Value of 'agent_groups_recv_generation' for this reception.
        """
        for agent_id in self._agent_groups_chunk_agent_ids(data):
            self.agent_groups_generation_by_agent[agent_id] = generation

    async def retry_agent_groups_chunks(self, data: dict, info_type: str, logger: logging.Logger,
                                        error_command: bytes, timeout: int, generation: int, result: dict) -> dict:
        """Retry updating the agent-groups chunks that wazuh-manager-db rejected.

        On worker nodes, the agent-groups information sent by the master node can reference a group
        whose files have not arrived through the integrity synchronization yet, making
        wazuh-manager-db reject the chunk. Since the chunks are already available locally, they are
        retried periodically instead of waiting for the checksum mismatch limit to trigger a full
        resync. Chunk errors themselves stay at debug level: they name neither the agents nor the
        cause, and the condition is recovered either by a retry or by the checksum comparison. Only
        exhausting every retry is reported, as a warning naming the agents that stayed unapplied.

        Parameters
        ----------
        data : dict
            Dict containing command and list of chunks to be sent to wazuh-manager-db.
        info_type : str
            Information type handled.
        logger : logging.Logger
            Logger used to print the function messages.
        error_command : bytes
            Command that will be sent to the master node in case of error.
        timeout : int
            Maximum time to send the information to the database.
        generation : int
            Value of 'agent_groups_recv_generation' when the chunks were received. Retries stop as soon
            as a newer reception carries data for one of these same agents.
        result : dict
            Result of the first attempt, returned unchanged if no retry is performed.

        Returns
        -------
        result : dict
            Result of the last attempt performed.
        """
        retry_interval = self.cluster_items['intervals']['worker']['sync_integrity']
        agent_ids = self._agent_groups_chunk_agent_ids(data)
        logger.info(f'wazuh-manager-db could not apply {len(result["error_messages"])} chunk(s), possibly due to '
                    f'groups not synchronized yet. Retrying every {retry_interval}s up to '
                    f'{self.agent_groups_mismatch_limit} times.')

        for attempt in range(1, self.agent_groups_mismatch_limit + 1):
            await asyncio.sleep(retry_interval)
            if any(self.agent_groups_generation_by_agent.get(agent_id, generation) > generation
                   for agent_id in agent_ids):
                logger.info('More recent agent-groups information was received for one of these agents. '
                            'Stopping retries.')
                break
            result = await super().update_chunks_wdb(data, info_type, logger, error_command, timeout,
                                                     chunk_errors_as_debug=True)
            if not result['error_messages']:
                logger.info(f'Agent-groups information was successfully applied on retry {attempt}.')
                break
        else:
            agents = ', '.join(f'{agent_id:03d}' for agent_id in sorted(agent_ids)) or 'unknown'
            logger.warning(f'wazuh-manager-db still rejects {len(result["error_messages"])} agent-groups chunk(s) for '
                           f'agent(s) {agents} after {self.agent_groups_mismatch_limit} retries over '
                           f'{self.agent_groups_mismatch_limit * retry_interval}s. Their groups are still missing '
                           f'locally, so the checksum comparison will request the entire agent-groups database from '
                           f'the master node to recover them.')

        return result

    async def sync_integrity(self):
        """Obtain files status and send it to the master.

        Asynchronous task that is started when the worker connects to the master. It starts an integrity synchronization
        process every self.cluster_items['intervals']['worker']['sync_integrity'] seconds.

        A dictionary like {'file_path': {<BLAKE2b, merged, merged_name, etc>}, ...} is created and sent to the master,
        containing the information of all the files inside the directories specified in cluster.json. The master
        compares it with its own information.
        """
        logger = self.task_loggers["Integrity check"]
        integrity_check = c_common.SyncFiles(cmd=b'syn_i_w_m', logger=logger, manager=self)

        while True:
            try:
                if self.connected:
                    start_time = get_utc_now().timestamp()
                    if self.check_integrity_free and await integrity_check.request_permission():
                        logger.info("Starting.")
                        self.integrity_check_status['date_start'] = start_time
                        self.server.integrity_control, logs = await cluster.run_in_pool(
                                                                                    self.loop, self.server.task_pool,
                                                                                    cluster.get_files_status,
                                                                                    self.server.integrity_control)
                        log_subprocess_execution(logger, logs)
                        await integrity_check.sync(files={}, files_metadata=self.server.integrity_control,
                                                   metadata_len=len(self.server.integrity_control),
                                                   task_pool=self.server.task_pool)
            # If exception is raised during sync process, notify the master so it removes the file if received.
            except Exception as e:
                logger.error(f"Error synchronizing integrity: {e}")
                if isinstance(e, exception.WazuhException):
                    exc = json.dumps(e, cls=c_common.WazuhJSONEncoder)
                else:
                    exc = json.dumps(exception.WazuhClusterError(1000, extra_message=str(e)),
                                     cls=c_common.WazuhJSONEncoder)
                with contextlib.suppress(Exception):
                    await self.send_request(command=b'syn_i_w_m_r', data=f"None {exc}".encode())

            await asyncio.sleep(self.cluster_items['intervals']['worker']['sync_integrity'])

    async def follow_master_vulnerability_detection(self):
        """Apply the master's `vulnerability-detection.enabled` on this node.

        Vulnerability detection is on or off for the whole cluster and the master decides. A node that stores the
        agents' inventory without scanning it while another node scans leaves findings that depend on which node the
        load balancer picked for each agent.

        Asynchronous task that runs once per connection to the master:

        1. Ask the master for its setting and keep it in `queue/vd/master_enabled`, which the vulnerability scanner
           reads at its next start. The file is also the answer while the master cannot be reached.
        2. Compare it with what the local scanner is running with. When they differ, reload this node so the scanner
           starts again with the master's value.

        A node is never reloaded twice in a row for the same value: if the first reload did not make the scanner
        follow, a second one will not either, and the mismatch is reported as an error instead. A reload request that
        was refused does not count as one.

        The local scanner is asked until it answers or the connection to the master is lost.

        Nothing here may raise: the tasks of a connection are gathered, and an exception would close it.
        """
        logger = self.logger

        try:
            while not self.connected:
                await asyncio.sleep(1)

            answer = (await self.send_request(command=b'vd_enabled', data=b'')).decode()
            if answer not in ('yes', 'no'):
                logger.debug(f"The master did not report its vulnerability detection setting ('{answer}'); "
                             "this node keeps its own.")
                return
            master_enabled = answer == 'yes'

            write_text_atomically(MASTER_VD_ENABLED_PATH, answer + '\n')

            # Asked until it answers, for as long as this connection lasts: the scanner's socket is not up right
            # after a start, and giving up would leave this node on the other value until its next reconnection,
            # which may be days away.
            local_enabled = None
            attempts = 0
            while local_enabled is None:
                if not self.connected:
                    return
                try:
                    local_enabled = await self.loop.run_in_executor(None, local_vulnerability_detection_enabled)
                except Exception as e:
                    attempts += 1
                    if attempts == LOCAL_VD_STATUS_WARN_AFTER:
                        logger.warning("The local vulnerability scanner is not answering; it cannot be checked that it "
                                       "follows the master's setting (vulnerability detection "
                                       f"{'enabled' if master_enabled else 'disabled'}) yet. Still trying.")
                    else:
                        logger.debug(f"Could not ask the local vulnerability scanner for its status: {e}")
                    await asyncio.sleep(LOCAL_VD_STATUS_INTERVAL)

            if local_enabled == master_enabled:
                with contextlib.suppress(OSError):
                    os.remove(MASTER_VD_RELOADED_PATH)
                return

            states = {True: 'enabled', False: 'disabled'}
            if read_text(MASTER_VD_RELOADED_PATH) == answer:
                logger.error(f"Vulnerability detection is {states[master_enabled]} on the master node and still "
                             f"{states[local_enabled]} on this node after reloading it. Check that "
                             f"'{MASTER_VD_ENABLED_PATH}' can be read by wazuh-manager-modulesd and restart this node.")
                return

            logger.warning(f"Vulnerability detection is {states[master_enabled]} on the master node and "
                           f"{states[local_enabled]} on this node. Reloading this node to apply the master's setting.")
            # Recorded before the request, not after: a reload stops this daemon, and a node that reloaded without
            # the record would reload again on every connection if its scanner cannot follow. A request that was
            # refused is not a reload, so the record is taken back and the next connection tries again.
            write_text_atomically(MASTER_VD_RELOADED_PATH, answer + '\n')
            try:
                await self.loop.run_in_executor(None, manager_reload)
            except Exception:
                with contextlib.suppress(OSError):
                    os.remove(MASTER_VD_RELOADED_PATH)
                raise
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error(f"Could not apply the master's vulnerability detection setting: {e}")

    async def sync_agent_info(self):
        """Obtain information from agents reporting this worker and send it to the master.

        Asynchronous task that is started when the worker connects to the master. It starts an agent-info
        synchronization process every 'sync_agent_info' seconds.

        A JSON object with the information of all local agents is retrieved from local wazuh-manager-db socket
        and sent to the master's wazuh-manager-db.
        """
        logger = self.task_loggers["Agent-info sync"]
        agent_info = c_common.SyncWazuhdb(manager=self, logger=logger, data_retriever=None, cmd=b'syn_a_w_m',
                                          get_data_command='global sync-agent-info-get ',
                                          set_data_command='global sync-agent-info-set')

        while True:
            try:
                if self.connected:
                    if await agent_info.request_permission():
                        logger.info("Starting.")
                        start_time = get_utc_now().timestamp()
                        self.agent_info_sync_status['date_start'] = start_time

                        agents_sync = await agent_info.retrieve_agents_information()
                        if agents_sync is None:
                            raise WazuhException(code=2017)

                        sync_sum = len(agents_sync.get('syncreq', [])) + \
                            len(agents_sync.get('syncreq_keepalive', [])) + \
                            len(agents_sync.get('syncreq_status', []))

                        if sync_sum > 0:
                            await agent_info.sync(start_time=start_time, chunks=agents_sync)
                        else:
                            logger.info('No synchronization required, skipping.')
            except Exception as e:
                logger.error(f"Error synchronizing agent info: {e}")

            await asyncio.sleep(self.cluster_items['intervals']['worker']['sync_agent_info'])

    async def sync_extra_valid(self, extra_valid: Dict):
        """Merge and send files of the worker node that are missing in the master node.

        Asynchronous task that is started when the master requests any extra valid files to be synchronized.
        That means, it is started in the sync_integrity process.

        Parameters
        ----------
        extra_valid : dict
            Keys are paths of files missing in the master node.
        """
        logger = self.task_loggers["Integrity sync"]

        try:
            start_time = perf_counter()
            logger.debug("Starting sending extra valid files to master.")
            extra_valid_sync = c_common.SyncFiles(cmd=b'syn_e_w_m', logger=logger, manager=self)

            # Merge all agent-groups files into one and create metadata dict with it (key->filepath, value->metadata).
            # The 'TYPE' and 'RELATIVE_PATH' strings are placeholders to specify the type of merge we want to perform.
            n_files, merged_file = cluster.merge_info(merge_type='TYPE', node_name=self.name,
                                                      files=extra_valid.keys())
            files_to_sync = {merged_file: {'merged': True, 'merge_type': 'TYPE', 'merge_name': merged_file,
                                           'cluster_item_key': 'RELATIVE_PATH'}} if n_files else {}

            # Permission is not requested since it was already granted in the 'Integrity check' task.
            await extra_valid_sync.sync(files=files_to_sync, files_metadata=files_to_sync,
                                        metadata_len=len(files_to_sync), task_pool=self.server.task_pool)
            logger.debug(f"Finished sending extra valid files in {(perf_counter() - start_time):.3f}s.")
            logger.info(f"Finished in {(get_utc_now().timestamp() - self.integrity_sync_status['date_start']):.3f}s.")

        # If exception is raised during sync process, notify the master, so it removes the file if received.
        except Exception as e:
            logger.error(f"Error synchronizing extra valid files: {e}")
            if isinstance(e, exception.WazuhException):
                exc = json.dumps(e, cls=c_common.WazuhJSONEncoder)
            else:
                exc = json.dumps(exception.WazuhClusterError(1000, extra_message=str(e)), cls=c_common.WazuhJSONEncoder)
            with contextlib.suppress(Exception):
                await self.send_request(command=b'syn_i_w_m_r', data=f"None {exc}".encode())

    async def process_files_from_master(self, name: str, file_received: asyncio.Event):
        """Perform relevant actions for each file according to its status.

        Process integrity files coming from the master. It updates necessary information and sends the master
        any required extra_valid files.

        Parameters
        ----------
        name : str
            Task ID that was waiting for the file to be received.
        file_received : asyncio.Event
            Asyncio event that is unlocked once the file has been received.
        """
        logger = self.task_loggers['Integrity sync']

        await self.wait_for_file(file=file_received, task_id=name)

        # Path of the zip containing a JSON with metadata and files to be updated in this worker node.
        received_filename = self.sync_tasks[name].filename
        if isinstance(received_filename, Exception):
            exc_info = json.dumps(exception.WazuhClusterError(
                1000, extra_message=str(self.sync_tasks[name].filename)), cls=c_common.WazuhJSONEncoder)
            with contextlib.suppress(Exception):
                await self.send_request(command=b'syn_i_w_m_r', data=b'None ' + exc_info.encode())
            raise received_filename

        zip_path = ""

        try:
            self.integrity_sync_status['date_start'] = get_utc_now().timestamp()
            logger.info("Starting.")

            """
            - zip_path contains the path of the unzipped directory
            - ko_files contains a Dict with this structure:
              {'missing': {'<file_path>': {<BLAKE2b, merged, merged_name, etc>}, ...},
               'shared': {...}, 'extra': {...}, 'extra_valid': {...}}
            """
            ko_files, zip_path = await cluster.run_in_pool(self.loop, self.server.task_pool, cluster.decompress_files,
                                                           received_filename)
            logger.info(f"Files to create: {len(ko_files['missing'])} | Files to update: {len(ko_files['shared'])} "
                        f"| Files to delete: {len(ko_files['extra'])}")

            if ko_files['shared'] or ko_files['missing'] or ko_files['extra']:
                # Update or remove files in this worker node according to their status (missing, extra or shared).
                logger.debug("Worker does not meet integrity checks. Actions required.")
                logger.debug("Updating local files: Start.")
                logs = await cluster.run_in_pool(self.loop, self.server.task_pool, self.update_master_files_in_worker,
                                                 ko_files, zip_path, self.cluster_items)
                log_subprocess_execution(self.task_loggers['Integrity sync'], logs)
                logger.debug("Updating local files: End.")

            logger.info(f"Finished in {get_utc_now().timestamp() - self.integrity_sync_status['date_start']:.3f}s.")
        except Exception as e:
            logger.error(f"Error synchronizing files: {e}")
            if isinstance(e, exception.WazuhException):
                exc = json.dumps(e, cls=c_common.WazuhJSONEncoder)
            else:
                exc = json.dumps(exception.WazuhClusterError(1000, extra_message=str(e)), cls=c_common.WazuhJSONEncoder)
            with contextlib.suppress(Exception):
                await self.send_request(command=b'syn_i_w_m_r', data=f"None {exc}".encode())
        finally:
            zip_path and shutil.rmtree(zip_path)

    @staticmethod
    def update_master_files_in_worker(ko_files: Dict, zip_path: str, cluster_items: Dict):
        """Iterate over received files and updates them locally.

        Parameters
        ----------
        ko_files : dict
            File metadata coming from the master.
        zip_path : str
            Pathname of the unzipped directory received from master and containing the files to update.
        cluster_items : dict
            Object containing cluster internal variables from the cluster.json file.

        Returns
        -------
        result_logs : dict
            Dict containing debug or any error messages emitted in the process.
        """

        def overwrite_or_create_files(filename_: str, data_: Dict):
            """Update a file coming from the master.

            Move a file which is inside the unzipped directory that comes from master to the path
            specified in 'filename'. If the file is 'merged' type, it is first split into files
            and then moved to their final directory.

            Parameters
            ----------
            filename_ : str
                Filename inside unzipped dir to update.
            data_ : dict
                File metadata such as modification time, whether it's a merged file or not, etc.
            """
            full_filename_path = local_path(filename)

            if data_['merged']:  # worker nodes can only receive agent-groups files
                item_key = data_['cluster_item_key']
                if item_key not in cluster_items['files']:
                    raise exception.WazuhClusterError(3061, extra_message=item_key)

                # Split merged file into individual files inside zipdir (directory containing unzipped files),
                # and then move each one to the destination directory (local_path(filename)).
                # The TYPE string used in the 'unmerge_info' function is a placeholder. It corresponds to the
                # directory inside '{wazuh_path}/queue/' path.
                for name, content, _ in cluster.unmerge_info('TYPE', zip_path, filename_):
                    full_unmerged_name = local_path(name)
                    expected_base = local_path(item_key)
                    if not os.path.commonpath([full_unmerged_name, expected_base]).startswith(expected_base):
                        raise exception.WazuhClusterError(3062,
                            extra_message=f"File path outside allowed directory: {name}")
                    tmp_unmerged_path = full_unmerged_name + '.tmp'
                    with open(tmp_unmerged_path, 'wb') as f:
                        f.write(content)
                    safe_move(tmp_unmerged_path, full_unmerged_name,
                              permissions=cluster_items['files'][data_['cluster_item_key']]['permissions'],
                              ownership=(common.wazuh_uid(), common.wazuh_gid())
                              )
            else:
                item_key = data_['cluster_item_key']
                if item_key not in cluster_items['files']:
                    raise exception.WazuhClusterError(3061, extra_message=item_key)
                expected_base = local_path(item_key)
                if not os.path.commonpath([full_filename_path, expected_base]).startswith(expected_base):
                    raise exception.WazuhClusterError(3062,
                        extra_message=f"File path outside allowed directory: {filename_}")
                if cluster.is_excluded(os.path.basename(full_filename_path),
                                       cluster_items['files'].get('excluded_files', []),
                                       cluster_items['files'].get('excluded_extensions', [])):
                    raise exception.WazuhClusterError(3062, extra_message=f"File is in excluded list: {filename_}")
                # Create destination dir if it doesn't exist. A group directory directly under shared/
                # gets 0700, the mode the API gives it on the master.
                dest_dir = os.path.dirname(full_filename_path)
                if not os.path.exists(dest_dir):
                    is_group_dir = os.path.dirname(os.path.normpath(dest_dir)) == os.path.normpath(common.SHARED_PATH)
                    utils.mkdir_with_mode(dest_dir, 0o700 if is_group_dir else 0o770)
                # Move the file from zipdir (directory containing unzipped files) to local_path(filename).
                safe_move(safe_join(zip_path, filename_), full_filename_path,
                          permissions=cluster_items['files'][item_key]['permissions'],
                          ownership=(common.wazuh_uid(), common.wazuh_gid())
                          )

        errors = {'shared': 0, 'missing': 0, 'extra': 0}
        result_logs = {'debug2': defaultdict(list), 'error': defaultdict(list), 'generic_errors': []}
        validated_extra = {}  # extra entries that cleared all security checks, used for dir cleanup

        for filetype, files in ko_files.items():
            # Overwrite local files marked as shared or missing.
            if filetype == 'shared' or filetype == 'missing':
                for filename, data in files.items():
                    try:
                        result_logs['debug2'][filename].append(f"Processing file {filename}")
                        overwrite_or_create_files(filename, data)
                    except Exception as e:
                        errors[filetype] += 1
                        result_logs['error'][filetype].append(f"Error processing {filetype} "
                                                              f"file '{filename}': {e}")
                        continue
            # Remove local files marked as extra.
            elif filetype == 'extra':
                for file_to_remove, file_data in files.items():
                    try:
                        result_logs['debug2'][file_to_remove].append(f"Remove file: '{file_to_remove}'")
                        item_key = file_data['cluster_item_key']
                        if item_key not in cluster_items['files']:
                            raise exception.WazuhClusterError(3061, extra_message=item_key)
                        file_path = local_path(file_to_remove)
                        expected_base = local_path(item_key)
                        if not os.path.commonpath([file_path, expected_base]).startswith(expected_base):
                            raise exception.WazuhClusterError(3062,
                                extra_message=f"File path outside allowed directory: {file_to_remove}")
                        if cluster.is_excluded(os.path.basename(file_path),
                                               cluster_items['files'].get('excluded_files', []),
                                               cluster_items['files'].get('excluded_extensions', [])):
                            raise exception.WazuhClusterError(3062,
                                extra_message=f"File is in excluded list: {file_to_remove}")
                        try:
                            os.remove(file_path)
                            validated_extra[file_to_remove] = file_data
                        except OSError as e:
                            if e.errno == errno.ENOENT:
                                validated_extra[file_to_remove] = file_data
                                result_logs['debug2'][file_to_remove].append(f"File {file_to_remove} "
                                                                             f"doesn't exist.")
                                continue
                            else:
                                raise e
                    except Exception as e:
                        errors['extra'] += 1
                        result_logs['error']['extra'].append(f"Error removing file '{file_to_remove}': {e}")
                        continue

        # Once files are deleted, check and remove subdirectories which are now empty, as specified in cluster.json.
        # A directory may already be gone (the worker's remoted removes stale multigroup directories on its own) or
        # hold a file again by the time it is removed: neither leaves the worker out of sync, so neither is an error.
        # Every ancestor below the item root is a candidate, deepest first: a directory whose only content was
        # another directory is emptied only once that one is removed.
        directories_to_check = set()
        for f, data in validated_extra.items():
            if not cluster_items['files'][data['cluster_item_key']]['remove_subdirs_if_empty']:
                continue
            item_root = data['cluster_item_key'].rstrip('/')
            directory = os.path.dirname(f)
            while directory.startswith(item_root + '/'):
                directories_to_check.add(directory)
                directory = os.path.dirname(directory)
        for directory in sorted(directories_to_check, key=lambda d: d.count('/'), reverse=True):
            try:
                full_path = local_path(directory)
                if not os.listdir(full_path):
                    os.rmdir(full_path)
            except OSError as e:
                if e.errno == errno.ENOENT:
                    result_logs['debug2'][directory].append(f"Directory {directory} doesn't exist.")
                elif e.errno in (errno.ENOTEMPTY, errno.EEXIST):
                    result_logs['debug2'][directory].append(f"Directory {directory} is not empty.")
                else:
                    errors['extra'] += 1
                    result_logs['error']['extra'].append(f"Error removing directory '{directory}': {e}")
            except Exception as e:
                errors['extra'] += 1
                result_logs['error']['extra'].append(f"Error removing directory '{directory}': {e}")

        if sum(errors.values()) > 0:
            result_logs['generic_errors'].append(f"Found errors: {errors['shared']} overwriting, "
                                                 f"{errors['missing']} creating and "
                                                 f"{errors['extra']} removing")
        return result_logs

    def get_logger(self, logger_tag: str = ''):
        """Get current logger. In workers it will always return the main logger.

        Parameters
        ----------
        logger_tag : str
            Logger tag to return.

        Returns
        -------
        Logger object
            A logger object.
        """
        return self.logger


class Worker(client.AbstractClientManager):
    """
    Initialize worker variables, connect to the master and run the DAPI request queue.
    """

    def __init__(self, **kwargs):
        """Class constructor.

        Parameters
        ----------
        kwargs
            Arbitrary keyword arguments to be sent as parameter to data_retriever callable.
        """
        self.task_pool = kwargs.pop('task_pool')
        super().__init__(**kwargs, tag="Worker")
        self.cluster_name = self.configuration['name']
        self.version = metadata.__version__
        self.node_type = self.configuration['node_type']
        self.handler_class = WorkerHandler
        self.extra_args = {'cluster_name': self.cluster_name, 'version': self.version, 'node_type': self.node_type}
        self.dapi = dapi.APIRequestQueue(server=self)
        self.integrity_control = {}
        self.run_active_response_job = None
        self.active_response_task = ActiveResponseFetchTask(self)
        self.indexer_task_manager = IndexerTaskManager()
        # Publishes the agent-groups memberships this node applies to the local remoted. Owned here, not by the
        # handler, so its queue survives reconnections to the master.
        publisher_logger = self.logger.getChild('Registry publish')
        publisher_logger.addFilter(cluster_utils.ClusterFilter(tag=self.tag, subtag='Registry publish'))
        self.registry_publisher = RegistryPublisher(logger=publisher_logger)

    def add_tasks(self) -> List[Tuple[Awaitable[Any], Tuple]]:
        """Define the tasks that the worker will always run in an infinite loop.

        Returns
        -------
        List of tuples
            The first item is the coroutine to run and the second is the arguments it needs. In this case,
            all coroutines don't need arguments.
        """
        tasks = super().add_tasks() + [(self.client.sync_integrity, tuple()),
                                      (self.client.sync_agent_info, tuple()),
                                      (self.client.follow_master_vulnerability_detection, tuple()),
                                      (self.dapi.run, tuple()),
                                      (self.registry_publisher.run, tuple())]
        try:
            _indexer_conf = get_manager_conf(section="indexer")["indexer"].get("hosts")
        except Exception:
            _indexer_conf = {}

        if _indexer_conf:
            self.run_active_response_job = lambda: self.indexer_task_manager.manage_indexer_tasks(
                [self.active_response_task.run]
            )
        else:
            self.logger.warning("Indexer configuration is unavailable; Indexer tasks will not be started.")
        if self.run_active_response_job:
            tasks.append((self.run_active_response_job, tuple()))
        return tasks

    def get_node(self) -> Dict:
        """Get basic information about the worker node. Used in the GET/cluster/node API call.

        Returns
        -------
        dict
            Basic node information.
        """
        return {'type': self.configuration['node_type'], 'cluster': self.configuration['name'],
                'node': self.configuration['node_name']}
