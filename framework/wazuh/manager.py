# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import json
import logging
import re
from os import remove
from os.path import exists
from secrets import token_hex

from wazuh import Wazuh
from wazuh.core import common, configuration
from wazuh.core.cluster.cluster import get_node
from wazuh.core.cluster.utils import manager_restart, manager_reload
from wazuh.core.configuration import get_manager_conf
from wazuh.core.engine_http import (EngineHTTPClient, RemotedAdminHTTPError, RemotedHTTPClient, VdHTTPClient,
                                    WazuhDBStatusHTTPClient)
from wazuh.core.exception import WazuhError, WazuhException, WazuhInternalError
from wazuh.core.manager import status, get_api_conf, get_wazuh_logs, \
    get_logs_summary, validate_manager_conf, WAZUH_LOG_FIELDS
from wazuh.core.results import AffectedItemsWazuhResult
from wazuh.core.manager_conf import load_manager_conf, load_manager_conf_text, write_manager_conf
from wazuh.core.manager_conf_policy import (SECRET_SECTIONS, check_protected_sections, check_secret_sections,
                                            check_upload_without_current)
from wazuh.core.utils import process_array, safe_move, full_copy
from wazuh.rbac.decorators import (MASK_DEFAULT, can_read_secrets, expose_resources, mask_sensitive_config,
                                   unmask_xml_by_path)

logger = logging.getLogger('wazuh')

node_id = get_node().get('node')


def _analysisd_status(running: bool) -> dict:
    """Build the status entry for analysisd from the Engine `/status` endpoint.

    The engine reports the global `ready` flag plus the per-resource state of spaces, IOC and geo
    databases. If analysisd is not running or the engine is unreachable, the daemon is not ready.
    """
    if not running:
        return {'ready': False}

    client = None
    try:
        client = EngineHTTPClient()
        engine = client.get_status()
    except WazuhException:
        # Engine unreachable / error → analysisd cannot be considered ready.
        return {'ready': False}
    finally:
        if client is not None:
            client.close()

    return {
        'ready': bool(engine.get('ready', False)),
        'spaces': engine.get('spaces', {}),
        'ioc': engine.get('ioc', {}),
        'geo': engine.get('geo', {}),
    }


def _modulesd_status(running: bool) -> dict:
    """Build the status entry for modulesd from the `/vulnerability-detector/status` endpoint.

    Queries the modulesd Unix socket. The node is ready when the vulnerability-detector feed is
    fully loaded (available=True, status='ready'). A disabled VD is not a readiness blocker.
    """
    if not running:
        return {'ready': False}

    infrastructure_modules = {
        'inventory-sync': {'available': True},
        'content-manager': {'available': True},
        'task-manager': {'available': True},
    }

    client = None
    try:
        client = VdHTTPClient()
        vd = client.get_status()
    except WazuhException as exc:
        logger.warning('Could not retrieve modulesd VD status: %s', exc)
        return {
            'ready': False,
            'modules': {
                'vulnerability-detector': {'available': False, 'status': 'failed'},
                **infrastructure_modules,
            },
        }
    finally:
        if client is not None:
            client.close()

    enabled = vd.get('enabled', True)
    ready = (not enabled) or (bool(vd.get('available', False)) and vd.get('status') == 'ready')

    return {
        'ready': ready,
        'modules': {
            'vulnerability-detector': vd,
            **infrastructure_modules,
        },
    }


def _wdb_status(running: bool) -> dict:
    """Build the status entry for wazuh-db from its own GET /v1/status endpoint.

    A PID check cannot answer this one: wazuh-manager-db can be running, accepting connections on
    its socket, and still unable to query `global.db`. In that state `remoted`'s POST /control
    answers `503` for every agent it serves while events keep flowing, and nothing else reports the
    node as degraded (issue #39429). This is what makes that visible here.

    Unlike remoted's admin plane, this socket is not optional: it is the same daemon answering, so
    being unable to reach it while the process runs is a real unready state, not an unreachable
    side channel. It is reported as such rather than falling back to plain liveness.
    """
    if not running:
        return {'ready': False}

    client = None
    try:
        client = WazuhDBStatusHTTPClient()
        wdb = client.get_status()
    except WazuhException as exc:
        return {'ready': False, 'reason': f'status endpoint unreachable: {exc}'}
    finally:
        if client is not None:
            client.close()

    entry = {'ready': wdb.get('status') == 'ok'}
    global_db = wdb.get('global')
    if isinstance(global_db, dict):
        entry['global'] = global_db
    return entry


def _remoted_status(running: bool) -> dict:
    """Build the status entry for remoted from its local admin GET /status endpoint.

    `ready` reflects only `enrollment_password` readiness when Password-mode
    enrollment is enabled (never grace-window masked); `keystore` is always
    informational, never gating. If the admin socket itself is unreachable while
    remoted is running, that is not the same as remoted being unready: the admin
    plane is optional and can fail to come up independently of the daemon, so this
    falls back to plain liveness and surfaces why, instead of reporting `ready: false`.
    """
    if not running:
        return {'ready': False}

    client = None
    try:
        client = RemotedHTTPClient()
        remoted = client.get_status()
    except WazuhInternalError as exc:
        if exc.code == 2031:
            # ConnectError specifically: the admin socket never came up. Every other
            # failure (timeout, bad response, malformed JSON, client construction)
            # keeps today's `ready: false`.
            return {'ready': running, 'reason': 'admin socket unreachable'}
        return {'ready': False}
    except WazuhException:
        return {'ready': False}
    finally:
        if client is not None:
            client.close()

    entry = {'ready': bool(remoted.get('ready', False)), 'keystore': remoted.get('keystore', {})}
    if 'enrollment_password' in remoted:
        entry['enrollment_password'] = remoted['enrollment_password']
    return entry


# Why remoted could not describe its certificates, by the code RemotedHTTPClient raised. Every
# entry is remoted's own state (down, no admin plane, slow, garbled), never the caller's fault.
_REMOTED_TLS_REASONS = {
    2013: 'request failed',
    2028: 'admin client unavailable',
    2030: 'timeout',
    2031: 'admin socket unreachable',
    2032: 'invalid response',
}


def _remoted_tls(running: bool) -> dict:
    """Fetch remoted's `GET /tls` document, or say why it is not available.

    Anything that is remoted's own state -- not running, admin socket never came up, HTTPS
    listener not started (the route's 503), a timeout, a garbled answer -- becomes an explicit
    `{'available': False, 'reason': ...}` instead of an exception: a consumer must never read a
    missing document as "no certificate to worry about", and an error would leave no node to hang
    that state on. The document itself passes through untouched, `seconds_until_expiry` negative
    once expired included.
    """
    if not running:
        return {'available': False, 'reason': 'remoted not running'}

    client = None
    try:
        client = RemotedHTTPClient()
        document = client.get_tls()
    except RemotedAdminHTTPError as exc:
        # remoted is up but its HTTPS listener is not (yet): the route answers 503 by contract.
        reason = 'listener not started' if exc.status_code == 503 else 'unexpected response'
        return {'available': False, 'reason': reason}
    except WazuhInternalError as exc:
        return {'available': False, 'reason': _REMOTED_TLS_REASONS.get(exc.code, 'invalid response')}
    except WazuhError as exc:
        return {'available': False, 'reason': _REMOTED_TLS_REASONS.get(exc.code, 'unexpected response')}
    except WazuhException:
        return {'available': False, 'reason': 'unexpected response'}
    finally:
        if client is not None:
            client.close()

    return {'available': True, **document}


@expose_resources(actions=['cluster:read'], resources=[f'node:id:{node_id}'])
def get_remoted_tls() -> AffectedItemsWazuhResult:
    """Report the TLS certificate material remoted serves on this node.

    The certificate the HTTPS listener presents to agents and the CA bundle `GET /cacerts` hands
    out, as remoted's admin `GET /tls` describes them: dates, identities, which CA signs the leaf,
    sizes against their limits. No thresholds: the consumer decides what "soon" means. The CA half
    is read on this request; the listener's certificate is the one loaded when remoted started
    (`listener.loaded_at`), so a replaced file shows only after a restart.

    Returns
    -------
    AffectedItemsWazuhResult
        Exactly one affected item, always carrying `node`: the document with `available: true`, or
        `{'node', 'available': False, 'reason'}` when remoted could not describe itself (not
        running, admin socket unreachable, listener not started, timeout, invalid response). Never a
        failed item: the state is the node's answer, not an error of the request.
    """
    result = AffectedItemsWazuhResult(
        all_msg=f"TLS certificate information was returned{' in specified node' if node_id != 'manager' else ''}",
        none_msg=f"Could not read TLS certificate information{' in specified node' if node_id != 'manager' else ''}",
    )

    running = status().get('wazuh-manager-remoted') == 'running'
    result.affected_items.append({'node': node_id, **_remoted_tls(running)})
    result.total_affected_items = len(result.affected_items)

    return result


@expose_resources(actions=['cluster:read'], resources=[f'node:id:{node_id}'])
def get_status() -> AffectedItemsWazuhResult:
    """Report the node status: whether it is ready to process events, per daemon.

    Each daemon exposes `running` (PID check by the framework) and `ready`. analysisd embeds the
    Engine `/status` resources (spaces/IOC/geo); modulesd embeds vulnerability-detector status.
    Daemons without a richer status contract are ready when running. The node-level `ready` is true
    only when every daemon is ready.

    Returns
    -------
    AffectedItemsWazuhResult
        Single affected item: the node status object.
    """
    result = AffectedItemsWazuhResult(
        all_msg=f"Node status was successfully read{' in specified node' if node_id != 'manager' else ''}",
        none_msg=f"Could not read node status{' in specified node' if node_id != 'manager' else ''}",
    )

    daemons = status()  # {daemon_name: status_string}
    node_status = {}
    node_ready = True

    for daemon, daemon_status in daemons.items():
        running = daemon_status == 'running'
        entry = {'ready': running, 'running': running}

        if daemon == 'wazuh-manager-analysisd':
            entry.update(_analysisd_status(running))
        elif daemon == 'wazuh-manager-modulesd':
            entry.update(_modulesd_status(running))
        elif daemon == 'wazuh-manager-remoted':
            entry.update(_remoted_status(running))
        elif daemon == 'wazuh-manager-db':
            entry.update(_wdb_status(running))

        node_ready = node_ready and bool(entry['ready'])
        node_status[daemon] = entry

    node_status['ready'] = node_ready

    result.affected_items.append(node_status)
    result.total_affected_items = len(result.affected_items)

    return result


@expose_resources(actions=['cluster:read'], resources=[f'node:id:{node_id}'])
def ossec_log(level: str = None, tag: str = None, offset: int = 0, limit: int = common.DATABASE_LIMIT,
              sort_by: dict = None, sort_ascending: bool = True, search_text: str = None,
              complementary_search: bool = False, search_in_fields: list = None,
              q: str = '', select: str = None, distinct: bool = False) -> AffectedItemsWazuhResult:
    """Get logs from wazuh-manager.log.

    Parameters
    ----------
    offset : int
        First element to return in the collection.
    limit : int
        Maximum number of elements to return.
    tag : str
        Filters by category/tag of log.
    level : str
        Filters by log level.
    sort_by : dict
        Fields to sort the items by. Format: {"fields":["field1","field2"],"order":"asc|desc"}
    sort_ascending : bool
        Sort in ascending (true) or descending (false) order.
    search_text : str
        Text to search.
    complementary_search : bool
        Find items without the text to search.
    search_in_fields : list
        Fields to search in.
    q : str
        Query to filter results by.
    select : str
        Select which fields to return (separated by comma).
    distinct : bool
        Look for distinct values.

    Returns
    -------
    AffectedItemsWazuhResult
        Affected items.
    """
    result = AffectedItemsWazuhResult(all_msg=f"Logs were successfully read"
                                              f"{' in specified node' if node_id != 'manager' else ''}",
                                      some_msg='Could not read logs in some nodes',
                                      none_msg=f"Could not read logs"
                                               f"{' in specified node' if node_id != 'manager' else ''}"
                                      )
    # level and tag are applied apart from q: q has no grouping, so an OR in it would escape them
    logs = [log for log in get_wazuh_logs()
            if (not level or log['level'] == level) and (not tag or log['tag'] == tag)]

    data = process_array(logs, search_text=search_text, search_in_fields=search_in_fields,
                         complementary_search=complementary_search, sort_by=sort_by,
                         sort_ascending=sort_ascending, offset=offset, limit=limit, q=q,
                         select=select, allowed_select_fields=WAZUH_LOG_FIELDS, distinct=distinct)
    result.affected_items.extend(data['items'])
    result.total_affected_items = data['totalItems']

    return result


@expose_resources(actions=['cluster:read'], resources=[f'node:id:{node_id}'])
def ossec_log_summary() -> AffectedItemsWazuhResult:
    """Summary of wazuh-manager.log.

    Returns
    -------
    AffectedItemsWazuhResult
        Affected items.
    """
    result = AffectedItemsWazuhResult(all_msg=f"Log was successfully summarized"
                                              f"{' in specified node' if node_id != 'manager' else ''}",
                                      some_msg='Could not summarize the log in some nodes',
                                      none_msg=f"Could not summarize the log"
                                               f"{' in specified node' if node_id != 'manager' else ''}"
                                      )

    logs_summary = get_logs_summary()

    for k, v in logs_summary.items():
        result.affected_items.append({k: v})
    result.affected_items = sorted(result.affected_items, key=lambda i: list(i.keys())[0])
    result.total_affected_items = len(result.affected_items)

    return result


_get_config_default_result_kwargs = {
    'all_msg': f"API configuration was successfully read{' in all specified nodes' if node_id != 'manager' else ''}",
    'some_msg': 'Not all API configurations could be read',
    'none_msg': f"Could not read API configuration{' in any node' if node_id != 'manager' else ''}",
    'sort_casting': ['str']
}


@expose_resources(actions=['cluster:read_api_config'],
                  resources=[f'node:id:{node_id}'],
                  post_proc_kwargs={'default_result_kwargs': _get_config_default_result_kwargs})
def get_api_config() -> AffectedItemsWazuhResult:
    """Return current API configuration.

    Returns
    -------
    AffectedItemsWazuhResult
        Current API configuration of the manager.
    """
    result = AffectedItemsWazuhResult(**_get_config_default_result_kwargs)

    try:
        api_config = {'node_name': node_id,
                      'node_api_config': get_api_conf()}
        result.affected_items.append(api_config)
    except WazuhError as e:
        result.add_failed_item(id_=node_id, error=e)
    result.total_affected_items = len(result.affected_items)

    return result


_restart_default_result_kwargs = {
    'all_msg': f"Restart request sent to {'all specified nodes' if node_id != 'manager' else ''}",
    'some_msg': "Could not send restart request to some specified nodes",
    'none_msg': "Could not send restart request to any node",
    'sort_casting': ['str']
}


@expose_resources(actions=['cluster:read'], resources=[f'node:id:{node_id}'])
@expose_resources(actions=['cluster:restart'], resources=[f'node:id:{node_id}'],
                  post_proc_kwargs={'default_result_kwargs': _restart_default_result_kwargs})
def restart() -> AffectedItemsWazuhResult:
    """Wrapper for 'restart_manager' function due to interdependence with cluster module and permission access.

    Returns
    -------
    AffectedItemsWazuhResult
        Affected items.
    """
    result = AffectedItemsWazuhResult(**_restart_default_result_kwargs)
    try:
        manager_restart()
        result.affected_items.append(node_id)
    except WazuhError as e:
        result.add_failed_item(id_=node_id, error=e)
    result.total_affected_items = len(result.affected_items)

    return result


_reload_default_result_kwargs = {
    'all_msg': f"Reload request sent to {'all specified nodes' if node_id != 'manager' else ''}",
    'some_msg': "Could not send reload request to some specified nodes",
    'none_msg': "Could not send reload request to any node",
    'sort_casting': ['str']
}


@expose_resources(actions=['cluster:read'], resources=[f'node:id:{node_id}'])
@expose_resources(actions=['cluster:restart'], resources=[f'node:id:{node_id}'],
                  post_proc_kwargs={'default_result_kwargs': _reload_default_result_kwargs})
def reload() -> AffectedItemsWazuhResult:
    """Wrapper for 'reload_manager' function due to interdependence with cluster module and permission access.

    Returns
    -------
    AffectedItemsWazuhResult
        Affected items.
    """
    result = AffectedItemsWazuhResult(**_reload_default_result_kwargs)
    try:
        manager_reload()
        result.affected_items.append(node_id)
    except (WazuhError, WazuhInternalError) as e:
        result.add_failed_item(id_=node_id, error=e)
    result.total_affected_items = len(result.affected_items)

    return result


_validation_default_result_kwargs = {
    'all_msg': f"Validation was successfully checked{' in all nodes' if node_id != 'manager' else ''}",
    'some_msg': 'Could not check validation in some nodes',
    'none_msg': f"Could not check validation{' in any node' if node_id != 'manager' else ''}",
    'sort_fields': ['name'],
    'sort_casting': ['str'],
}


@expose_resources(actions=['cluster:read'],
                  resources=[f'node:id:{node_id}'],
                  post_proc_kwargs={'default_result_kwargs': _validation_default_result_kwargs})
def validation() -> AffectedItemsWazuhResult:
    """Check if Wazuh configuration is OK.

    Returns
    -------
    AffectedItemsWazuhResult
        Affected items.
    """
    result = AffectedItemsWazuhResult(**_validation_default_result_kwargs)

    try:
        response = validate_manager_conf()
        result.affected_items.append({'name': node_id, **response})
        result.total_affected_items += 1
    except WazuhError as e:
        result.add_failed_item(id_=node_id, error=e)

    return result


@mask_sensitive_config()
@expose_resources(actions=["cluster:read"], resources=[f'node:id:{node_id}'])
def get_config(component: str = None, config: str = None) -> AffectedItemsWazuhResult:
    """Wrapper for get_active_configuration.

    Parameters
    ----------
    component : str
        Selected component.
    config : str
        Configuration to get, written on disk.


    Returns
    -------
    AffectedItemsWazuhResult
        Affected items.
    """
    result = AffectedItemsWazuhResult(all_msg=f"Active configuration was successfully read"
                                              f"{' in specified node' if node_id != 'manager' else ''}",
                                      some_msg='Could not read active configuration in some nodes',
                                      none_msg=f"Could not read active configuration"
                                               f"{' in specified node' if node_id != 'manager' else ''}"
                                      )

    try:
        data = configuration.get_active_configuration(component=component, configuration=config)
        len(data.keys()) > 0 and result.affected_items.append(data)
    except WazuhError as e:
        result.add_failed_item(id_=node_id, error=e)
    result.total_affected_items = len(result.affected_items)

    return result


@mask_sensitive_config()
@expose_resources(actions=["cluster:read"], resources=[f'node:id:{node_id}'])
def read_manager_conf(section: str = None, field: str = None, raw: bool = False,
                    distinct: bool = False) -> AffectedItemsWazuhResult:
    """Wrapper for get_manager_conf.

    Parameters
    ----------
    section : str
        Filters by section
    field : str
        Filters by field in section (i.e. included).
    raw : bool
        Whether to return the file content in raw or JSON format.
    distinct : bool
        Look for distinct values.

    Returns
    -------
    AffectedItemsWazuhResult
        Affected items.
    """
    result = AffectedItemsWazuhResult(all_msg=f"Configuration was successfully read"
                                              f"{' in specified node' if node_id != 'manager' else ''}",
                                      some_msg='Could not read configuration in some nodes',
                                      none_msg=f"Could not read configuration"
                                               f"{' in specified node' if node_id != 'manager' else ''}"
                                      )

    try:
        if raw:
            with open(common.MANAGER_CONF) as f:
                return f.read()
        result.affected_items.append(get_manager_conf(section=section, field=field))
    except WazuhError as e:
        result.add_failed_item(id_=node_id, error=e)
    result.total_affected_items = len(result.affected_items)

    return result


@expose_resources(actions=['cluster:read'], resources=[f'node:id:{node_id}'])
def get_basic_info() -> AffectedItemsWazuhResult:
    """Wrapper for Wazuh().to_dict

    Returns
    -------
    AffectedItemsWazuhResult
        Affected items.
    """
    result = AffectedItemsWazuhResult(all_msg=f"Basic information was successfully read"
                                              f"{' in specified node' if node_id != 'manager' else ''}",
                                      some_msg='Could not read basic information in some nodes',
                                      none_msg=f"Could not read basic information"
                                               f"{' in specified node' if node_id != 'manager' else ''}"
                                      )

    try:
        result.affected_items.append(Wazuh().to_dict())
    except WazuhError as e:
        result.add_failed_item(id_=node_id, error=e)
    result.total_affected_items = len(result.affected_items)

    return result


# What the configuration loader reads at most (MAX_XML_BYTES in manager_config).
MANAGER_CONF_MAX_BYTES = 1024 * 1024

# A placeholder of `_placeholder_masked_secrets`: token_hex(16), bounded so that a longer run is not cut into one.
_PLACEHOLDER_REGEX = re.compile(r'(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])')


def _placeholder_masked_secrets(new_conf: str, current_document: dict) -> tuple:
    """Replace every masked secret option of `new_conf` with a one-time placeholder, never with the secret itself.

    The text scan that finds the masks (`unmask_xml_by_path`) cannot tell the real option from a same-named leaf in
    another section, a comment or a CDATA section, and a crafted text can widen its span at will. So the secret is not
    put back here: each mask gets its own random placeholder, valid for the option's schema, and
    `_restore_masked_secrets` decides from the parsed document which one, if any, is the option.

    Parameters
    ----------
    new_conf : str
        Configuration text as sent by the caller.
    current_document : dict
        Effective document currently on disk.

    Returns
    -------
    tuple
        The text with the placeholders, and {pointer: (current value, [placeholders])} for every secret option that had
        a mask to replace.
    """
    placeholders = {}
    for pointer in SECRET_SECTIONS:
        parts = pointer.strip('/').split('/')
        current = current_document
        for part in parts:
            current = current.get(part) if isinstance(current, dict) else None
        if not isinstance(current, str):
            continue

        marker = token_hex(16)
        chunks = unmask_xml_by_path(new_conf, '.'.join(parts), marker).split(marker)
        if len(chunks) == 1:
            continue

        # 32 hex characters: what the cluster key's schema accepts, so the text still parses.
        tokens = [token_hex(16) for _ in chunks[1:]]
        new_conf = chunks[0] + ''.join(token + chunk for token, chunk in zip(tokens, chunks[1:]))
        placeholders[pointer] = (current, tokens)

    return new_conf, placeholders


def _restore_masked_secrets(new_conf: str, new_document: dict, placeholders: dict) -> str:
    """Put the current secret back at the one placeholder the parsed document holds at the secret's own option.

    Placeholders the parser dropped (comments) become the mask again. A placeholder that reached the document anywhere
    else -- another option, a CDATA section -- is a decoy built to copy the secret into a field served unmasked, and
    the text is refused.

    Parameters
    ----------
    new_conf : str
        Configuration text returned by `_placeholder_masked_secrets`.
    new_document : dict
        Effective document of that text. Updated in place with the restored values.
    placeholders : dict
        Placeholders returned by `_placeholder_masked_secrets`.

    Raises
    ------
    WazuhError(1132)
        A masked secret was placed outside its own option.

    Returns
    -------
    str
        The text with the secret restored at its option and the mask everywhere else.
    """
    serialized = json.dumps(new_document)
    replacements = {}
    for pointer, (value, tokens) in placeholders.items():
        parts = pointer.strip('/').split('/')
        parent = new_document
        for part in parts[:-1]:
            parent = parent.get(part) if isinstance(parent, dict) else None

        parsed = [token for token in tokens if token in serialized]
        if not parsed:
            restored = None
        elif len(parsed) == 1 and isinstance(parent, dict) and parent.get(parts[-1]) == parsed[0]:
            restored = parsed[0]
            parent[parts[-1]] = value
        else:
            raise WazuhError(1132, extra_message=f'{pointer}: a masked value is only restored at that option')

        replacements.update({token: value if token == restored else MASK_DEFAULT for token in tokens})

    if not replacements:
        return new_conf

    # One pass over the text whatever the number of placeholders. A placeholder is 32 hexadecimal characters, and
    # any other run of them is left as written.
    return _PLACEHOLDER_REGEX.sub(lambda match: replacements.get(match.group(0), match.group(0)), new_conf)


@expose_resources(actions=['cluster:update_config'], resources=[f'node:id:{node_id}'])
def update_manager_conf(new_conf: str = None) -> AffectedItemsWazuhResult:
    """Replace the manager configuration (etc/wazuh-manager.conf) with the provided one.

    The new text is checked before anything is written (XML syntax, schema, protected sections, secret options); the
    file is then replaced atomically and validated by `bin/wazuh-manager-conf` (cross-field semantics). Any failure
    restores the previous file.

    A secret option (the cluster key) sent back masked, as the API serves it to a caller without
    `cluster:read_secrets`, keeps its current value; changing it to anything else requires that action. So does
    changing the indexer section: its hosts receive the manager's indexer credential.

    When the file on disk is not a valid configuration there is nothing to compare the new one with: the upload is
    then accepted only from a caller holding `cluster:read_secrets`, with every `upload_configuration` protection
    allowed, and a masked secret is refused by the schema.

    Parameters
    ----------
    new_conf: str
        The new configuration to be applied.

    Returns
    -------
    AffectedItemsWazuhResult
        Affected items.
    """
    result = AffectedItemsWazuhResult(all_msg=f"Configuration was successfully updated"
                                              f"{' in specified node' if node_id != 'manager' else ''}",
                                      some_msg='Could not update configuration in some nodes',
                                      none_msg=f"Could not update configuration"
                                               f"{' in specified node' if node_id != 'manager' else ''}"
                                      )
    backup_file = f'{common.MANAGER_CONF}.backup'
    try:
        # Check a configuration has been provided
        if not new_conf:
            raise WazuhError(1125)

        # The loader refuses a larger file, so it is refused here before the text is scanned for masked secrets.
        if len(new_conf.encode('utf-8', errors='surrogatepass')) > MANAGER_CONF_MAX_BYTES:
            raise WazuhError(1130, extra_message=f'configuration file larger than {MANAGER_CONF_MAX_BYTES} bytes')

        # A secret sent back masked keeps the current value: the mask would not even pass the schema. It is parsed
        # behind a placeholder and restored only where the parser puts the option itself.
        try:
            current_document = load_manager_conf()
        except WazuhError as e:
            if e.code not in (1130, 1131):
                raise
            # The file on disk is not a valid configuration, and this upload is how it is repaired through the
            # API. There is nothing to compare the new text with, so it is accepted only from a caller who could
            # change every protected and secret option anyway; a masked secret has no value to be restored to.
            check_upload_without_current(can_read_secrets())
            current_document = None

        placeholders = {}
        if current_document is not None:
            new_conf, placeholders = _placeholder_masked_secrets(new_conf, current_document)

        # XML syntax (1131), schema (1130), protected sections (1127/1129) and secret options (1132), before
        # touching the file. One CLI call parses, validates and applies the defaults (the certificate files it
        # names are not required to exist yet: validate_manager_conf() checks them against the written file).
        new_document = load_manager_conf_text(new_conf)
        new_conf = _restore_masked_secrets(new_conf, new_document, placeholders)
        if current_document is not None:
            check_protected_sections(new_document, current_document)
            check_secret_sections(new_document, current_document, can_read_secrets())

        # Create a backup of the current configuration before attempting to replace it
        try:
            full_copy(common.MANAGER_CONF, backup_file)
        except IOError:
            raise WazuhError(1019)

        # Write the new configuration and validate it with the daemons' loader (cross-field semantics)
        write_manager_conf(new_conf)
        is_valid = validate_manager_conf()
        if is_valid.get('status') != 'OK':
            raise WazuhError(1125)

        result.affected_items.append(node_id)
        exists(backup_file) and remove(backup_file)
    except WazuhError as e:
        result.add_failed_item(id_=node_id, error=e)
    finally:
        exists(backup_file) and safe_move(backup_file, common.MANAGER_CONF)

    result.total_affected_items = len(result.affected_items)
    return result
