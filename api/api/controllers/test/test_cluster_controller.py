# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import json
import sys
from unittest.mock import ANY, AsyncMock, MagicMock, call, patch

import pytest
from connexion.exceptions import ProblemException
from connexion.lifecycle import ConnexionResponse

from api.controllers.test.utils import CustomAffectedItems

with patch('wazuh.common.wazuh_uid'):
    with patch('wazuh.common.wazuh_gid'):
        sys.modules['wazuh.rbac.orm'] = MagicMock()
        import wazuh.rbac.decorators
        from api.controllers.util import YAML_CONTENT_TYPE
        from api.controllers.cluster_controller import (
            get_api_config, get_cluster_node, get_cluster_nodes,
            get_conf_validation, get_config, get_configuration_node,
            get_healthcheck, get_info_node, get_log_node, get_log_summary_node,
            get_node_config, get_daemon_stats_node, get_remoted_tls_node,
            get_status, get_status_node, put_restart, put_reload, update_configuration)
        from wazuh import cluster, manager, stats
        from wazuh.core.cluster.dapi.dapi import DistributedAPI
        from wazuh.tests.util import RBAC_bypasser

        wazuh.rbac.decorators.expose_resources = RBAC_bypasser
        del sys.modules['wazuh.rbac.orm']


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_cluster_node(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_cluster_node' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_cluster_node()
        mock_dapi.assert_called_once_with(f=cluster.get_node_wrapper,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='local_any',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with({})
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_cluster_nodes(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_cluster_nodes' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_cluster_nodes()
        f_kwargs = {'filter_node': None,
                    'offset': 0,
                    'limit': None,
                    'sort': None,
                    'search': None,
                    'select': None,
                    'filter_type': mock_request.query_params.get('type', 'all'),
                    'q': None,
                    'distinct': False
                    }
        mock_dapi.assert_called_once_with(f=cluster.get_nodes_info,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='local_master',
                                          is_async=True,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          local_client_arg='lc',
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_healthcheck(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_healthcheck' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_healthcheck()
        f_kwargs = {'filter_node': None}
        mock_dapi.assert_called_once_with(f=cluster.get_health_nodes,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='local_master',
                                          is_async=True,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          local_client_arg='lc',
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)

@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_status(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_status' endpoint is working as expected."""
    result = await get_status()
    mock_dapi.assert_called_once_with(f=cluster.get_status_json,
                                      f_kwargs=mock_remove.return_value,
                                      request_type='local_master',
                                      is_async=False,
                                      wait_for_complete=False,
                                      logger=ANY,
                                      rbac_permissions=mock_request.context['token_info']['rbac_policies']
                                      )
    mock_exc.assert_called_once_with(mock_dfunc.return_value)
    mock_remove.assert_called_once_with({})
    assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_config(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_config' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_config()
        mock_dapi.assert_called_once_with(f=cluster.read_config_wrapper,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='local_any',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          current_user=mock_request.context['token_info'].get('sub', ''),
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with({})
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_status_node(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_status_node' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_status_node(node_id='001')
        f_kwargs = {'node_id': '001'}
        mock_dapi.assert_called_once_with(f=manager.get_status,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_info_node(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_info_node' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_info_node(node_id='001')
        f_kwargs = {'node_id': '001'}
        mock_dapi.assert_called_once_with(f=manager.get_basic_info,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
@pytest.mark.parametrize('mock_bool', [True, False])
async def test_get_configuration_node(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_bool,
                                      mock_request):
    """Verify 'get_configuration_node' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        with patch('api.controllers.cluster_controller.isinstance', return_value=mock_bool) as mock_isinstance:
            result = await get_configuration_node(node_id='001')
            f_kwargs = {'node_id': '001',
                        'section': None,
                        'field': None,
                        'raw': False
                        }
            mock_dapi.assert_called_once_with(f=manager.read_manager_conf,
                                              f_kwargs=mock_remove.return_value,
                                              request_type='distributed_master',
                                              is_async=False,
                                              wait_for_complete=False,
                                              logger=ANY,
                                              rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                              current_user=mock_request.context['token_info'].get('sub', ''),
                                              nodes=mock_exc.return_value
                                              )
            mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                       call(mock_dfunc.return_value)])
            assert mock_exc.call_count == 2
            mock_remove.assert_called_once_with(f_kwargs)
            assert isinstance(result, ConnexionResponse)
            if not mock_isinstance.return_value:
                # raw=True: the file text is returned as YAML
                assert result.content_type == YAML_CONTENT_TYPE == 'application/yaml'


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_get_configuration_node_field_requires_section(mock_dapi, mock_request):
    """'field' without 'section' is refused with a 400 instead of being silently ignored."""
    with pytest.raises(ProblemException) as exc_info:
        await get_configuration_node(node_id='001', field='name')

    assert exc_info.value.status == 400
    assert exc_info.value.ext['code'] == 1103
    mock_dapi.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_remoted_tls_node(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_remoted_tls_node' distributes manager.get_remoted_tls per node."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_remoted_tls_node(node_id='worker1')
        f_kwargs = {'node_id': 'worker1'}
        mock_dapi.assert_called_once_with(f=manager.get_remoted_tls,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          basic_services=('wazuh-manager-modulesd', 'wazuh-manager-analysisd',
                                                          'wazuh-manager-db'),
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
async def test_get_remoted_tls_node_does_not_require_remoted(mock_request):
    """The endpoint reports on remoted, so remoted being down is a state it must describe: the daemons it
    declares to the DAPI leave it out, and the status check over them does not raise 1017 (PR #39410 review)."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()), \
            patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems()), \
            patch('api.controllers.cluster_controller.remove_nones_to_dict'), \
            patch('api.controllers.cluster_controller.DistributedAPI.distribute_function',
                  return_value=AsyncMock()), \
            patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None) as mock_dapi:
        await get_remoted_tls_node(node_id='worker1')

    basic_services = mock_dapi.call_args.kwargs['basic_services']
    assert 'wazuh-manager-remoted' not in basic_services

    # The guard itself, run over what the endpoint declared: `get_remoted_tls` gets to answer.
    dapi = DistributedAPI(f=manager.get_remoted_tls, logger=MagicMock(), basic_services=basic_services)
    with patch('wazuh.core.manager.status',
               return_value={'wazuh-manager-modulesd': 'running', 'wazuh-manager-analysisd': 'running',
                             'wazuh-manager-db': 'running', 'wazuh-manager-remoted': 'stopped'}):
        assert dapi.check_wazuh_status() is None


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_daemon_stats_node(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_daemon_stats_node' function is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_daemon_stats_node(node_id='worker1',
                                             daemons_list=['daemon_1', 'daemon_2'])

        f_kwargs = {'node_id': 'worker1',
                    'daemons_list': ['daemon_1', 'daemon_2']}
        mock_dapi.assert_called_once_with(f=stats.get_daemons_stats,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value)
        mock_remove.assert_called_once_with(f_kwargs)
        mock_exc.assert_has_calls([call(mock_snodes.return_value), call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2

        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_log_node(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_log_node' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_log_node(node_id='001')
        f_kwargs = {'node_id': '001',
                    'offset': 0,
                    'limit': None,
                    'sort_by': ['timestamp'],
                    'sort_ascending': False,
                    'search_text': None,
                    'complementary_search': None,
                    'tag': None,
                    'level': None,
                    'q': None,
                    'select': None,
                    'distinct': False
                    }
        mock_dapi.assert_called_once_with(f=manager.ossec_log,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_log_summary_node(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_log_summary_node' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_log_summary_node(node_id='001')
        f_kwargs = {'node_id': '001'}
        mock_dapi.assert_called_once_with(f=manager.ossec_log_summary,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_api_config(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_api_config' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_api_config()
        f_kwargs = {'node_list': '*'}
        mock_dapi.assert_called_once_with(f=manager.get_api_config,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          broadcasting=True,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_put_restart(mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'put_restart' endpoint is working as expected."""
    system_nodes_mock = AsyncMock()
    system_nodes_mock.return_value = ['master-node', 'worker-node']
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=system_nodes_mock), \
    patch('api.controllers.cluster_controller.raise_if_exc', return_value=system_nodes_mock.return_value), \
    patch('wazuh.manager.manager_restart'):
        result = await put_restart(nodes_list='worker-node')
        f_kwargs = {'node_list': ['worker-node']}
        mock_dapi.assert_called_once_with(f=manager.restart,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          logger=ANY,
                                          broadcasting=False,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          wait_for_complete=True,
                                          nodes=system_nodes_mock.return_value
                                          )
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@pytest.mark.parametrize('endpoint, operation, verb', [
    (put_restart, 'restart', 'restart'),
    (put_reload, 'reload', 'reload'),
])
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_put_restart_reload_messages(mock_dapi, endpoint, operation, verb, mock_request):
    """With no worker selected, the answer still speaks of the operation, not of returning node information."""
    from wazuh.core.results import AffectedItemsWazuhResult

    workers_result = AffectedItemsWazuhResult(all_msg='All selected nodes information was returned',
                                              some_msg='Some nodes information was not returned',
                                              none_msg='No information was returned')
    master_result = AffectedItemsWazuhResult(affected_items=['master-node'])

    with patch('api.controllers.cluster_controller.get_system_nodes', new=AsyncMock(return_value=['master-node'])), \
            patch('api.controllers.cluster_controller.DistributedAPI.distribute_function',
                  new=AsyncMock(side_effect=[workers_result, master_result])), \
            patch(f'wazuh.manager.manager_{operation}'):
        response = await endpoint(nodes_list='*')

    body = json.loads(response.body)
    assert body['message'] == f'{verb.capitalize()} request sent to all specified nodes'
    assert body['data']['affected_items'] == ['master-node']


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@pytest.mark.parametrize('endpoint, operation', [(put_restart, 'restart'), (put_reload, 'reload')])
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_put_restart_reload_master_failure(mock_dapi, endpoint, operation, mock_request):
    """A refusal on the master is reported as a failed item, not dropped."""
    from wazuh.core.exception import WazuhError
    from wazuh.core.results import AffectedItemsWazuhResult

    workers_result = AffectedItemsWazuhResult(none_msg='none')
    master_result = AffectedItemsWazuhResult(none_msg='none')
    master_result.add_failed_item(id_='master-node',
                                  error=WazuhError(1904, extra_message={'action': operation, 'detail': 'exit code 1'}))

    with patch('api.controllers.cluster_controller.get_system_nodes', new=AsyncMock(return_value=['master-node'])), \
            patch('api.controllers.cluster_controller.DistributedAPI.distribute_function',
                  new=AsyncMock(side_effect=[workers_result, master_result])):
        response = await endpoint(nodes_list='*')

    body = json.loads(response.body)
    assert body['data']['affected_items'] == []
    assert body['data']['failed_items'][0]['error']['code'] == 1904
    assert body['data']['failed_items'][0]['id'] == ['master-node']


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@pytest.mark.parametrize('endpoint, operation', [(put_restart, 'restart'), (put_reload, 'reload')])
@pytest.mark.parametrize('nodes_list, worker_list', [
    (['master-node', 'nonode'], ['nonode']),
    (['master-node', 'worker-node', 'nonode'], ['worker-node', 'nonode']),
    (['worker-node', 'master-node', 'worker-node'], ['worker-node']),
])
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_put_restart_reload_master_not_sent_to_workers(mock_dapi, nodes_list, worker_list, endpoint,
                                                             operation, mock_request):
    """The master is handled locally only: it never reaches the workers' request, where it would be a 1730."""
    from wazuh.core.exception import WazuhResourceNotFound
    from wazuh.core.results import AffectedItemsWazuhResult

    workers_result = AffectedItemsWazuhResult(none_msg='none')
    if 'nonode' in worker_list:
        workers_result.add_failed_item(id_='nonode', error=WazuhResourceNotFound(1730))
    master_result = AffectedItemsWazuhResult(affected_items=['master-node'])

    with patch('api.controllers.cluster_controller.get_system_nodes',
               new=AsyncMock(return_value=['master-node', 'worker-node'])), \
            patch('api.controllers.cluster_controller.holds_action_on_any_node', return_value=True), \
            patch('api.controllers.cluster_controller.DistributedAPI.distribute_function',
                  new=AsyncMock(side_effect=[workers_result, master_result])):
        response = await endpoint(nodes_list=nodes_list)

    assert mock_dapi.call_args_list[0].kwargs['f_kwargs'] == {'node_list': worker_list}
    assert mock_dapi.call_args_list[0].kwargs['nodes'] == ['worker-node']
    body = json.loads(response.body)
    assert body['data']['affected_items'] == ['master-node']
    failed_ids = [node for item in body['data']['failed_items'] for node in item['id']]
    assert 'master-node' not in failed_ids
    assert body['data']['total_failed_items'] == len(failed_ids)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@pytest.mark.parametrize('endpoint', [put_restart, put_reload])
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_put_restart_reload_only_master(mock_dapi, endpoint, mock_request):
    """A list naming only the master, even repeated, sends no request to the workers."""
    from wazuh.core.results import AffectedItemsWazuhResult

    master_result = AffectedItemsWazuhResult(affected_items=['master-node'])
    with patch('api.controllers.cluster_controller.get_system_nodes',
               new=AsyncMock(return_value=['master-node', 'worker-node'])), \
            patch('api.controllers.cluster_controller.DistributedAPI.distribute_function',
                  new=AsyncMock(return_value=master_result)):
        response = await endpoint(nodes_list=['master-node', 'master-node'])

    mock_dapi.assert_called_once()
    assert mock_dapi.call_args.kwargs['request_type'] == 'local_master'
    assert json.loads(response.body)['data']['affected_items'] == ['master-node']


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_put_reload(mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'put_reload' endpoint is working as expected."""
    system_nodes_mock = AsyncMock()
    system_nodes_mock.return_value = ['master-node', 'worker-node']
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=system_nodes_mock), \
    patch('api.controllers.cluster_controller.raise_if_exc', return_value=system_nodes_mock.return_value), \
    patch('wazuh.manager.manager_reload'):
        result = await put_reload(nodes_list='worker-node')
        f_kwargs = {'node_list': ['worker-node']}
        mock_dapi.assert_called_once_with(f=manager.reload,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          logger=ANY,
                                          broadcasting=False,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          wait_for_complete=True,
                                          nodes=system_nodes_mock.return_value
                                          )
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_get_conf_validation(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_conf_validation' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        result = await get_conf_validation()
        f_kwargs = {'node_list': '*'}
        mock_dapi.assert_called_once_with(f=manager.validation,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          broadcasting=True,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 2
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
@patch('api.controllers.cluster_controller.check_component_configuration_pair')
async def test_get_node_config(mock_check_pair, mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'get_node_config' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        kwargs_param = {'configuration': 'configuration_value'}
        result = await get_node_config(node_id='001',
                                       component='component_value',
                                       **kwargs_param)
        f_kwargs = {'node_id': '001',
                    'component': 'component_value',
                    'config': kwargs_param.get('configuration', None)
                    }

        mock_dapi.assert_called_once_with(f=manager.get_config,
                                          f_kwargs=mock_remove.return_value,
                                          request_type='distributed_master',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          current_user=mock_request.context['token_info'].get('sub', ''),
                                          nodes=mock_exc.return_value
                                          )
        mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                   call(mock_check_pair.return_value),
                                   call(mock_dfunc.return_value)])
        assert mock_exc.call_count == 3
        mock_remove.assert_called_once_with(f_kwargs)
        assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.distribute_function', return_value=AsyncMock())
@patch('api.controllers.cluster_controller.remove_nones_to_dict')
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
@patch('api.controllers.cluster_controller.raise_if_exc', return_value=CustomAffectedItems())
async def test_update_configuration(mock_exc, mock_dapi, mock_remove, mock_dfunc, mock_request):
    """Verify 'update_configuration' endpoint is working as expected."""
    with patch('api.controllers.cluster_controller.get_system_nodes', return_value=AsyncMock()) as mock_snodes:
        with patch('api.controllers.cluster_controller.Body.validate_content_type') as mock_ctype:
            with patch('api.controllers.cluster_controller.Body.decode_body') as mock_dbody:
                result = await update_configuration(node_id='001',
                                                    body={})
                # Both application/octet-stream and application/yaml carry the YAML text
                mock_ctype.assert_called_once_with(
                    mock_request, expected_content_type=('application/octet-stream', 'application/yaml'))
                f_kwargs = {'node_id': '001',
                            'new_conf': mock_dbody.return_value
                            }
                mock_dapi.assert_called_once_with(f=manager.update_manager_conf,
                                                  f_kwargs=mock_remove.return_value,
                                                  request_type='distributed_master',
                                                  is_async=False,
                                                  wait_for_complete=False,
                                                  logger=ANY,
                                                  rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                                  nodes=mock_exc.return_value
                                                  )
                mock_exc.assert_has_calls([call(mock_snodes.return_value),
                                           call(mock_dfunc.return_value)])
                assert mock_exc.call_count == 2
                mock_remove.assert_called_once_with(f_kwargs)
                assert isinstance(result, ConnexionResponse)


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@pytest.mark.parametrize('endpoint', [put_restart, put_reload])
@pytest.mark.parametrize('nodes_list', [['nonode'], ['worker-node', 'nonode'], ['master-node', 'nonode']])
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_put_restart_reload_unknown_node_without_permission(mock_dapi, nodes_list, endpoint, mock_request):
    """A caller entitled to restart no node is denied when it names a node the cluster does not have, as it is
    for a node that exists; nothing is sent to any node."""
    from connexion.exceptions import ProblemException

    with patch('api.controllers.cluster_controller.get_system_nodes',
               new=AsyncMock(return_value=['master-node', 'worker-node'])), \
            patch('api.controllers.cluster_controller.holds_action_on_any_node', return_value=False) as mock_holds, \
            patch('api.controllers.cluster_controller.DistributedAPI.distribute_function',
                  new=AsyncMock()) as mock_distribute:
        with pytest.raises(ProblemException) as exc_info:
            await endpoint(nodes_list=nodes_list)

    assert exc_info.value.status == 403
    assert exc_info.value.ext['code'] == 4000
    mock_holds.assert_called_once_with('cluster:restart', ['master-node', 'worker-node'],
                                       mock_request.context['token_info']['rbac_policies'])
    mock_distribute.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@pytest.mark.parametrize('endpoint', [put_restart, put_reload])
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_put_restart_reload_known_nodes_are_judged_by_the_nodes(mock_dapi, endpoint, mock_request):
    """A request naming only nodes of the cluster is not judged by the controller: each node answers for itself."""
    from wazuh.core.results import AffectedItemsWazuhResult

    with patch('api.controllers.cluster_controller.get_system_nodes',
               new=AsyncMock(return_value=['master-node', 'worker-node'])), \
            patch('api.controllers.cluster_controller.holds_action_on_any_node') as mock_holds, \
            patch('api.controllers.cluster_controller.DistributedAPI.distribute_function',
                  new=AsyncMock(return_value=AffectedItemsWazuhResult(none_msg='none'))):
        await endpoint(nodes_list=['worker-node', 'master-node'])

    mock_holds.assert_not_called()


def _clusterd_down():
    """get_system_nodes() as it fails while the cluster daemon of the node is not running."""
    from wazuh.core.exception import WazuhInternalError
    return AsyncMock(side_effect=WazuhInternalError(3009, 'Connection refused'))


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
async def test_cluster_route_names_the_error_when_clusterd_is_down(mock_request):
    """A route that needs the cluster daemon answers the error with its code and logs it, not a bare 500."""
    from connexion.exceptions import ProblemException

    with patch('api.controllers.cluster_controller.get_system_nodes', new=_clusterd_down()), \
            patch('api.controllers.cluster_controller.logger') as mock_logger:
        with pytest.raises(ProblemException) as exc_info:
            await get_cluster_nodes()

    assert exc_info.value.status == 500
    assert exc_info.value.ext['code'] == 3009
    assert 'Connection refused' in exc_info.value.detail
    mock_logger.error.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@pytest.mark.parametrize('endpoint, operation', [(put_restart, 'restart'), (put_reload, 'reload')])
@pytest.mark.parametrize('nodes_list, failed', [('*', []), (['master-node', 'worker-node'], ['worker-node'])])
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_put_restart_reload_without_clusterd(mock_dapi, endpoint, operation, nodes_list, failed, mock_request):
    """With the cluster daemon down the node still restarts or reloads itself; a worker asked for by name is a failed
    item carrying the reason."""
    from wazuh.core.results import AffectedItemsWazuhResult

    with patch('api.controllers.cluster_controller.get_system_nodes', new=_clusterd_down()), \
            patch('api.controllers.cluster_controller.get_node', return_value={'node': 'master-node'}), \
            patch('api.controllers.cluster_controller.DistributedAPI.distribute_function',
                  new=AsyncMock(return_value=AffectedItemsWazuhResult(affected_items=['master-node']))):
        response = await endpoint(nodes_list=nodes_list)

    mock_dapi.assert_called_once_with(f=getattr(manager, operation),
                                      request_type='local_master',
                                      logger=ANY,
                                      rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                      nodes=['master-node'])
    body = json.loads(response.body)
    assert response.status_code == 202
    assert body['data']['affected_items'] == ['master-node']
    assert [item['id'] for item in body['data']['failed_items']] == ([failed] if failed else [])
    if failed:
        assert body['data']['failed_items'][0]['error']['code'] == 3009
    else:
        assert body['message'] == (f'{operation.capitalize()} request sent to this node only: its cluster daemon '
                                   f'is not running, so the other nodes could not be reached')


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@pytest.mark.parametrize('endpoint', [put_restart, put_reload])
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_put_restart_reload_of_a_worker_without_clusterd(mock_dapi, endpoint, mock_request):
    """A request that names only workers cannot be served without the cluster daemon: it answers the error."""
    from connexion.exceptions import ProblemException

    with patch('api.controllers.cluster_controller.get_system_nodes', new=_clusterd_down()), \
            patch('api.controllers.cluster_controller.get_node', return_value={'node': 'master-node'}):
        with pytest.raises(ProblemException) as exc_info:
            await endpoint(nodes_list=['worker-node'])

    assert exc_info.value.ext['code'] == 3009
    mock_dapi.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("mock_request", ["cluster_controller"], indirect=True)
@patch('api.controllers.cluster_controller.DistributedAPI.__init__', return_value=None)
async def test_get_status_node_without_clusterd(mock_dapi, mock_request):
    """The status of the node itself is answered locally; another node's is the error."""
    from connexion.exceptions import ProblemException
    from wazuh.core.results import AffectedItemsWazuhResult

    with patch('api.controllers.cluster_controller.get_system_nodes', new=_clusterd_down()), \
            patch('api.controllers.cluster_controller.get_node', return_value={'node': 'master-node'}), \
            patch('api.controllers.cluster_controller.DistributedAPI.distribute_function',
                  new=AsyncMock(return_value=AffectedItemsWazuhResult(affected_items=[{'ready': False}]))):
        with patch('api.controllers.cluster_controller.logger') as mock_logger:
            response = await get_status_node(node_id='master-node')
        # Served by this node: the unreachable cluster daemon is not an error of this request.
        mock_logger.error.assert_not_called()
        mock_dapi.assert_called_once_with(f=manager.get_status,
                                          request_type='local_master',
                                          is_async=False,
                                          wait_for_complete=False,
                                          logger=ANY,
                                          rbac_permissions=mock_request.context['token_info']['rbac_policies'],
                                          nodes=['master-node'])
        assert json.loads(response.body)['data']['affected_items'] == [{'ready': False}]

        with pytest.raises(ProblemException) as exc_info:
            await get_status_node(node_id='worker-node')
        assert exc_info.value.ext['code'] == 3009
