# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import logging

from connexion import request
from connexion.lifecycle import ConnexionResponse

import wazuh.cluster as cluster
import wazuh.manager as manager
import wazuh.stats as stats
from api.controllers.util import json_response, XML_CONTENT_TYPE
from api.models.base_model_ import Body
from api.util import remove_nones_to_dict, parse_api_param, raise_if_exc
from api.validator import check_component_configuration_pair
from wazuh.core.cluster.control import get_system_nodes
from wazuh.core.cluster.dapi.dapi import DistributedAPI
from wazuh.core.cluster.cluster import get_node
from wazuh.core.exception import WazuhError, WazuhException, WazuhPermissionError
from wazuh.core.results import AffectedItemsWazuhResult
from wazuh.rbac.decorators import holds_action_on_any_node

logger = logging.getLogger('wazuh-api')

# Content types accepted by PUT /cluster/{node_id}/configuration (the body is the XML text either way)
CONFIGURATION_CONTENT_TYPES = ('application/octet-stream', 'application/xml')


# The cluster daemon cannot be reached through its local socket (it is not running).
CLUSTER_UNREACHABLE_CODE = 3009


class ClusterUnreachable(Exception):
    """The names of the cluster nodes cannot be asked for: the cluster daemon of this node does not answer."""

    def __init__(self, error: WazuhException):
        super().__init__(error.message)
        self.error = error


async def _system_nodes(local_fallback: bool = False) -> list:
    """Get the names of the cluster nodes, the master first.

    A failure is logged and answered as the error it is, with its code and text, never as a bare 500. With
    `local_fallback` an unreachable cluster daemon is the caller's to answer or to log (`_answer_unreachable`).

    Parameters
    ----------
    local_fallback : bool
        Raise `ClusterUnreachable` when the cluster daemon does not answer, for the operations that can still be
        served by this node alone.

    Returns
    -------
    list
        Name of each cluster node.
    """
    try:
        return raise_if_exc(await get_system_nodes())
    except WazuhException as e:
        if local_fallback and e.code == CLUSTER_UNREACHABLE_CODE:
            raise ClusterUnreachable(e)
        _answer_unreachable(e)


def _answer_unreachable(error: WazuhException):
    """Log why the cluster nodes could not be listed and answer that error.

    Parameters
    ----------
    error : WazuhException
        The failure of the node listing.
    """
    logger.error(f'The cluster nodes could not be listed: {error.message}')
    raise_if_exc(error)


async def get_cluster_node(pretty: bool = False, wait_for_complete: bool = False) -> ConnexionResponse:
    """Get basic information about the local node.

    Parameters
    ----------
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=cluster.get_node_wrapper,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='local_any',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_cluster_nodes(pretty: bool = False, wait_for_complete: bool = False, offset: int = 0,
                            limit: int = None, sort: str = None, search: str = None, select: str = None,
                            nodes_list: str = None, q: str = None, distinct: bool = False) -> ConnexionResponse:
    """Get information about all nodes in the cluster or a list of them.

    Parameters
    ----------
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.
    offset : int
        First element to return in the collection.
    limit : int
        Maximum number of elements to return.
    select : list
        Select which fields to return (separated by comma).
    sort : str
        Sort the collection by a field or fields (separated by comma). Use +/- at the beginning
        to list in ascending or descending order.
    search : str
        Look for elements with the specified string.
    nodes_list : str
        List of node IDs.
    q : str
        Query to filter results by.
    distinct : bool
        Look for distinct values.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    # Get type parameter from query
    type_ = request.query_params.get('type', 'all')

    f_kwargs = {'filter_node': nodes_list,
                'offset': offset,
                'limit': limit,
                'sort': parse_api_param(sort, 'sort'),
                'search': parse_api_param(search, 'search'),
                'select': select,
                'filter_type': type_,
                'q': q,
                'distinct': distinct}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=cluster.get_nodes_info,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='local_master',
                          is_async=True,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          local_client_arg='lc',
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_healthcheck(pretty: bool = False, wait_for_complete: bool = False,
                          nodes_list: str = None) -> ConnexionResponse:
    """Get cluster healthcheck.

    Returns cluster healthcheck information for all nodes or a list of them. Such information includes last keep alive,
    last synchronization time and number of agents reporting on each node.

    Parameters
    ----------
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.
    nodes_list : str
        List of node IDs.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {'filter_node': nodes_list}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=cluster.get_health_nodes,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='local_master',
                          is_async=True,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          local_client_arg='lc',
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_status(pretty: bool = False, wait_for_complete: bool = False) -> ConnexionResponse:
    """Get cluster status.

    Parameters
    ----------
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {}
    dapi = DistributedAPI(f=cluster.get_status_json,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='local_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies']
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_config(pretty: bool = False, wait_for_complete: bool = False) -> ConnexionResponse:
    """Get the current node cluster configuration.

    Parameters
    ----------
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=cluster.read_config_wrapper,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='local_any',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          current_user=request.context['token_info'].get('sub', ''),
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_status_node(node_id: str, pretty: bool = False, wait_for_complete: bool = False) -> ConnexionResponse:
    """Get a specified node's status (whether it is ready to process events).

    Reports per-daemon status (`ready` + `running`); analysisd embeds the engine resources
    (spaces/IOC/geo) and modulesd embeds vulnerability-detector. The node is ready only when every
    daemon is ready.

    Parameters
    ----------
    node_id : str
        Cluster node name.
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {'node_id': node_id}

    try:
        nodes = await _system_nodes(local_fallback=True)
    except ClusterUnreachable as unreachable:
        # The status of this node does not need the cluster daemon, and is what tells that it is the one down.
        if node_id != get_node()['node']:
            _answer_unreachable(unreachable.error)
        dapi = DistributedAPI(f=manager.get_status,
                              request_type='local_master',
                              is_async=False,
                              wait_for_complete=wait_for_complete,
                              logger=logger,
                              rbac_permissions=request.context['token_info']['rbac_policies'],
                              nodes=[node_id]
                              )
        return json_response(raise_if_exc(await dapi.distribute_function()), pretty=pretty)

    dapi = DistributedAPI(f=manager.get_status,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_info_node(node_id: str, pretty: bool = False, wait_for_complete: bool = False) -> ConnexionResponse:
    """Get a specified node's information.

    Returns basic information about a specified node such as version, compilation date, installation path.

    Parameters
    ----------
    node_id : str
        Cluster node name.
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {'node_id': node_id}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=manager.get_basic_info,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_configuration_node(node_id: str, pretty: bool = False, wait_for_complete: bool = False,
                                 section: str = None, field: str = None,
                                 raw: bool = False) -> ConnexionResponse:
    """Get a specified node's configuration (etc/wazuh-manager.conf).

    Parameters
    ----------
    node_id : str
        Cluster node name.
    pretty : bool
        Show results in human-readable format. It only works when `raw` is False (JSON format). Default `False`
    wait_for_complete : bool
        Disable response timeout or not. Default `False`
    section : str
        Indicates the wazuh configuration section.
    field : str
        Indicates a section child.
    raw : bool, optional
        Whether to return the file content in raw or JSON format. Default `False`

    Returns
    -------
    ConnexionResponse
        Depending on the `raw` parameter, it will return a ConnexionResponse object:
            raw=True            -> ConnexionResponse (application/xml)
            raw=False (default) -> ConnexionResponse (application/json)
        If any exception was raised, it will return a ConnexionResponse with details.
    """
    if field is not None and section is None and not raw:
        # A field is looked up inside a section: without one it would be silently ignored.
        raise_if_exc(WazuhError(1103, extra_message="'field' requires 'section'"))

    f_kwargs = {'node_id': node_id,
                'section': section,
                'field': field,
                'raw': raw}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=manager.read_manager_conf,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          current_user=request.context['token_info'].get('sub', ''),
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    if isinstance(data, AffectedItemsWazuhResult):
        response = json_response(data, pretty=pretty)
    else:
        response = ConnexionResponse(body=data["message"],
                                     content_type=XML_CONTENT_TYPE)
    return response


async def get_daemon_stats_node(node_id: str, pretty: bool = False, wait_for_complete: bool = False,
                                daemons_list: list = None):
    """Get Wazuh statistical information from the specified daemons of a specified cluster node.

    Parameters
    ----------
    node_id : str
        Cluster node name.
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.
    daemons_list : list
        List of the daemons to get statistical information from.
    """
    daemons_list = daemons_list or []
    f_kwargs = {'node_id': node_id,
                'daemons_list': daemons_list}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=stats.get_daemons_stats,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes)
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_remoted_tls_node(node_id: str, pretty: bool = False,
                               wait_for_complete: bool = False) -> ConnexionResponse:
    """Get the TLS certificate material remoted serves on a specified cluster node.

    The listener certificate and the CA bundle handed out to agents, with their validity, identities
    and which CA signs the leaf. Per node (`distributed_master`): certificate material is node
    specific and nodes legitimately differ during a rotation. One affected item, `available: false`
    with a `reason` when remoted on that node cannot describe itself.

    Parameters
    ----------
    node_id : str
        Cluster node name.
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {'node_id': node_id}

    nodes = await _system_nodes()
    # Without remoted: it is what this endpoint reports on, and the default basic_services would have
    # check_wazuh_status() answer 1017 for the one state the contract above promises to describe.
    dapi = DistributedAPI(f=manager.get_remoted_tls,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          basic_services=('wazuh-manager-modulesd', 'wazuh-manager-analysisd', 'wazuh-manager-db'),
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes)
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_log_node(node_id: str, pretty: bool = False, wait_for_complete: bool = False, offset: int = 0,
                       limit: int = None, sort: str = None, search: str = None, tag: str = None, level: str = None,
                       q: str = None, select: str = None, distinct: bool = False) -> ConnexionResponse:
    """Get a specified node's wazuh logs.

    Returns the last 2000 wazuh log entries in node {node_id}.

    Parameters
    ----------
    node_id : str
        Cluster node name.
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.
    offset : int
        First element to return in the collection.
    limit : int
        Maximum number of elements to return.
    sort : str
        Sort the collection by a field or fields (separated by comma). Use +/- at the beginning
        to list in ascending or descending order.
    search : str
        Look for elements with the specified string.
    tag : str
        Filters by category/tag of log.
    level : str
        Filters by log level.
    q : str
        Query to filter results by.
    select : str
        Select which fields to return (separated by comma).
    distinct : bool
        Look for distinct values.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {'node_id': node_id,
                'offset': offset,
                'limit': limit,
                'sort_by': parse_api_param(sort, 'sort')['fields'] if sort is not None else ['timestamp'],
                'sort_ascending': False if sort is None or parse_api_param(sort, 'sort')['order'] == 'desc' else True,
                'search_text': parse_api_param(search, 'search')['value'] if search is not None else None,
                'complementary_search': parse_api_param(search, 'search')['negation'] if search is not None else None,
                'tag': tag,
                'level': level,
                'q': q,
                'select': select,
                'distinct': distinct}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=manager.ossec_log,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_log_summary_node(node_id: str, pretty: bool = False,
                               wait_for_complete: bool = False) -> ConnexionResponse:
    """Get a summary of a specified node's wazuh logs.

    Parameters
    ----------
    node_id : str
        Cluster node name.
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {'node_id': node_id}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=manager.ossec_log_summary,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_api_config(pretty: bool = False, wait_for_complete: bool = False,
                         nodes_list: str = '*') -> ConnexionResponse:
    """Get active API configuration in manager or local_node.

    Parameters
    ----------
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.
    nodes_list : str
        List of node IDs.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {'node_list': nodes_list}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=manager.get_api_config,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          broadcasting=nodes_list == '*',
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


def _use_operation_messages(result: AffectedItemsWazuhResult, result_kwargs: dict):
    """Give the merged answer of the workers the messages of the operation it reports.

    When no worker is selected (a single node, or only the master), the distributed request answers with the
    node listing it was resolved against, whose messages are about returning node information.

    Parameters
    ----------
    result : AffectedItemsWazuhResult
        Merged answer of the workers.
    result_kwargs : dict
        Default result arguments of the operation, with its `all_msg`, `some_msg` and `none_msg`.
    """
    if isinstance(result, AffectedItemsWazuhResult):
        result.all_msg = result_kwargs['all_msg']
        result.some_msg = result_kwargs['some_msg']
        result.none_msg = result_kwargs['none_msg']


async def _restart_or_reload_this_node(f: callable, nodes_list, error: WazuhException,
                                       pretty: bool) -> ConnexionResponse:
    """Restart or reload this node alone, when its cluster daemon does not answer.

    Restarting the node is what brings the cluster daemon back, so the operation must not depend on it. The workers
    cannot be reached meanwhile: the ones asked for by name are reported as failed, with the reason, and a request
    for every node says in its message that only this one was reached.

    Parameters
    ----------
    f : callable
        Framework function of the operation, `manager.restart` or `manager.reload`.
    nodes_list : list or str
        List of node IDs, or '*' for every node.
    error : WazuhException
        Why the cluster daemon could not be reached.
    pretty : bool
        Show results in human-readable format.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    this_node = get_node()['node']
    requested = [] if nodes_list == '*' else [nodes_list] if isinstance(nodes_list, str) else list(nodes_list)
    if requested and this_node not in requested:
        _answer_unreachable(error)

    dapi = DistributedAPI(f=f,
                          request_type='local_master',
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=[this_node]
                          )
    result = raise_if_exc(await dapi.distribute_function())
    for node in dict.fromkeys(requested):
        if node != this_node:
            result.add_failed_item(id_=node, error=error)
    if not requested and isinstance(result, AffectedItemsWazuhResult):
        # Every node was asked for and the others cannot even be listed: the answer must not read as if they
        # had been reached.
        result.all_msg = (f'{f.__name__.capitalize()} request sent to this node only: its cluster daemon is not '
                          f'running, so the other nodes could not be reached')

    return json_response(result, pretty=pretty, status_code=202)


async def _restart_or_reload(f: callable, result_kwargs: dict, nodes_list, pretty: bool) -> ConnexionResponse:
    """Send a restart or reload request to all nodes in the cluster or a list of them.

    The workers are reached through the distributed API first and the master runs the operation last, locally, so
    that a master restart does not cut the request to the workers.

    Parameters
    ----------
    f : callable
        Framework function of the operation, `manager.restart` or `manager.reload`.
    result_kwargs : dict
        Default result arguments of the operation.
    nodes_list : list or str
        List of node IDs, or '*' for every node.
    pretty : bool
        Show results in human-readable format.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    try:
        nodes = await _system_nodes(local_fallback=True)
    except ClusterUnreachable as unreachable:
        return await _restart_or_reload_this_node(f, nodes_list, unreachable.error, pretty)
    # Remove the master from the list to reach all workers without issuing the command locally yet.
    # The master node is always the first item in the list.
    master_node = nodes.pop(0)

    broadcasting = nodes_list == '*'
    if broadcasting:
        includes_master = True
        worker_list = '*'
    else:
        requested = [nodes_list] if isinstance(nodes_list, str) else nodes_list
        # A node judges the caller's right to restart it, and a name the cluster does not have reaches no
        # node: a caller entitled to restart none is denied here, as it would be for a node that exists.
        rbac_policies = request.context['token_info']['rbac_policies']
        if any(node != master_node and node not in nodes for node in requested) \
                and not holds_action_on_any_node('cluster:restart', [master_node, *nodes], rbac_policies):
            raise_if_exc(WazuhPermissionError(4000, extra_message='Resource type: node:id',
                                              title='Permission Denied'))
        includes_master = master_node in requested
        # The distributed request only knows the workers: a master left in its node list is reported
        # as a node that does not exist (1730) while the local request below restarts it.
        worker_list = list(dict.fromkeys(node for node in requested if node != master_node))

    def local_master_dapi():
        return DistributedAPI(
            f=f,
            request_type='local_master',
            logger=logger,
            rbac_permissions=request.context['token_info']['rbac_policies'],
        )

    if not worker_list:
        result = raise_if_exc(await local_master_dapi().distribute_function())
        return json_response(result, pretty=pretty, status_code=202)

    dapi = DistributedAPI(f=f,
                          f_kwargs=remove_nones_to_dict({'node_list': worker_list}),
                          request_type='distributed_master',
                          is_async=False,
                          logger=logger,
                          broadcasting=broadcasting,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          wait_for_complete=True,
                          nodes=nodes
                          )
    result = raise_if_exc(await dapi.distribute_function())
    _use_operation_messages(result, result_kwargs)

    if includes_master:
        master_result = raise_if_exc(await local_master_dapi().distribute_function())
        if master_result.total_affected_items > 0:
            result.affected_items.insert(0, master_node)
            result.total_affected_items += 1
        if master_result.total_failed_items > 0:
            result.add_failed_items_from(master_result)

    return json_response(result, pretty=pretty, status_code=202)


async def put_restart(pretty: bool = False, nodes_list: str = '*') -> ConnexionResponse:
    """Restarts all nodes in the cluster or a list of them.

    Parameters
    ----------
    pretty : bool
        Show results in human-readable format.
    nodes_list : str
        List of node IDs.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    return await _restart_or_reload(manager.restart, manager._restart_default_result_kwargs, nodes_list, pretty)


async def put_reload(pretty: bool = False, nodes_list: str = '*') -> ConnexionResponse:
    """Reloads configuration in all nodes in the cluster or a list of them.

    Parameters
    ----------
    pretty : bool
        Show results in human-readable format.
    nodes_list : str
        List of node IDs.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    return await _restart_or_reload(manager.reload, manager._reload_default_result_kwargs, nodes_list, pretty)


async def get_conf_validation(pretty: bool = False, wait_for_complete: bool = False,
                              nodes_list: str = '*') -> ConnexionResponse:
    """Check whether the Wazuh configuration in a list of cluster nodes is correct or not.


    Parameters
    ----------
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.
    nodes_list : str
        List of node IDs.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {'node_list': nodes_list}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=manager.validation,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          broadcasting=nodes_list == '*',
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def get_node_config(node_id: str, component: str, wait_for_complete: bool = False, pretty: bool = False,
                          **kwargs: dict) -> ConnexionResponse:
    """Get active configuration in node node_id [on demand]

    Parameters
    ----------
    node_id : str
        Node ID.
    component : str
        Filters by specified component.
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.


    Returns
    -------
    ConnexionResponse
        API response.
    """
    f_kwargs = {'node_id': node_id,
                'component': component,
                'config': kwargs.get('configuration', None)
                }

    nodes = await _system_nodes()
    raise_if_exc(check_component_configuration_pair(f_kwargs['component'], f_kwargs['config'], True))

    dapi = DistributedAPI(f=manager.get_config,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          current_user=request.context['token_info'].get('sub', ''),
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)


async def update_configuration(node_id: str, body: bytes, pretty: bool = False,
                               wait_for_complete: bool = False) -> ConnexionResponse:
    """Update the manager configuration (etc/wazuh-manager.conf) in node node_id.

    Parameters
    ----------
    node_id : str
        Node ID.
    body : bytes
        New content for the manager configuration (etc/wazuh-manager.conf), as `application/xml` or
        `application/octet-stream`.
    pretty : bool
        Show results in human-readable format.
    wait_for_complete : bool
        Disable timeout response.

    Returns
    -------
    ConnexionResponse
        API response.
    """
    # Parse body to utf-8
    Body.validate_content_type(request, expected_content_type=CONFIGURATION_CONTENT_TYPES)
    parsed_body = Body.decode_body(body, unicode_error=1911, attribute_error=1912)

    f_kwargs = {'node_id': node_id,
                'new_conf': parsed_body}

    nodes = await _system_nodes()
    dapi = DistributedAPI(f=manager.update_manager_conf,
                          f_kwargs=remove_nones_to_dict(f_kwargs),
                          request_type='distributed_master',
                          is_async=False,
                          wait_for_complete=wait_for_complete,
                          logger=logger,
                          rbac_permissions=request.context['token_info']['rbac_policies'],
                          nodes=nodes
                          )
    data = raise_if_exc(await dapi.distribute_function())

    return json_response(data, pretty=pretty)
# AC-2 of #39594: trigger the cluster tests on a branch cut before #39410
