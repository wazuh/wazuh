# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

"""Options of etc/wazuh-manager.conf the API refuses to change unless api.yaml `upload_configuration` allows it.

Declarative replacement of the XML checks (check_indexer, check_agents_allow_higher_versions): each protected subtree
is a JSON pointer into the effective document, compared between the new and the current configuration.
"""

from api import configuration as api_configuration
from wazuh.core.exception import WazuhError

# (JSON pointer, path of the knob inside api_conf['upload_configuration'], error code when the subtree changes)
PROTECTED_SECTIONS = (
    ('/indexer', ('indexer', 'allow'), 1127),
    ('/auth/agents/allow_higher_versions', ('agents', 'allow_higher_versions', 'allow'), 1129),
    ('/remote/agents/allow_higher_versions', ('agents', 'allow_higher_versions', 'allow'), 1129),
)

# Options that only a caller allowed to READ them in clear may change: the write-side twin of the read-side masking.
# Knowing the cluster key is what lets a host join the cluster as a peer, so a caller who may not read it must not be
# able to choose it either. Unlike PROTECTED_SECTIONS this is RBAC (`cluster:read_secrets`), not an api.yaml knob.
SECRET_SECTIONS = ('/cluster/key',)

# Options that choose where the manager sends a secret it never serves: every indexer client (clusterd, modulesd, the
# engine) authenticates to each `indexer.hosts` entry with the manager's indexer service-account credential from the
# keystore, and `indexer.ssl` decides whether that peer is trusted. Changing them hands the credential to a host of the
# caller's choosing, so they take the same RBAC as the secrets. Not masked on read: a host list is not itself a secret.
SECRET_DESTINATION_SECTIONS = ('/indexer',)


def _resolve_pointer(document: dict, pointer: str):
    node = document
    for part in pointer.strip('/').split('/'):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _knob(upload_configuration: dict, path: tuple) -> bool:
    node = upload_configuration
    for part in path:
        if not isinstance(node, dict) or part not in node:
            return True  # unknown knob: not protected
        node = node[part]
    return bool(node)


def check_protected_sections(new_document: dict, current_document: dict, upload_configuration: dict = None):
    """Raise if a protected subtree differs between the new and the current effective documents.

    Parameters
    ----------
    new_document : dict
        Effective document about to be written (defaults applied).
    current_document : dict
        Effective document currently on disk.
    upload_configuration : dict
        `upload_configuration` block of the API configuration. Default: the running api_conf.

    Raises
    ------
    WazuhError(1127)
        The indexer section was modified and `upload_configuration.indexer.allow` is false.
    WazuhError(1129)
        `agents.allow_higher_versions` (auth or remote) was modified and
        `upload_configuration.agents.allow_higher_versions.allow` is false.
    """
    if upload_configuration is None:
        upload_configuration = api_configuration.api_conf['upload_configuration']

    for pointer, knob, code in PROTECTED_SECTIONS:
        if _knob(upload_configuration, knob):
            continue
        if _resolve_pointer(new_document, pointer) != _resolve_pointer(current_document, pointer):
            raise WazuhError(code, extra_message=pointer)


def check_secret_sections(new_document: dict, current_document: dict, can_read_secrets: bool):
    """Raise if a secret option, or an option choosing where a secret is sent, differs between the new and the current
    effective documents and the caller may not read secrets.

    Parameters
    ----------
    new_document : dict
        Effective document about to be written (defaults applied).
    current_document : dict
        Effective document currently on disk.
    can_read_secrets : bool
        Whether the caller holds `cluster:read_secrets` over the node being served.

    Raises
    ------
    WazuhError(1132)
        A secret option (the cluster key) or the indexer section was modified by a caller without
        `cluster:read_secrets`.
    """
    if can_read_secrets:
        return

    for pointer in SECRET_SECTIONS + SECRET_DESTINATION_SECTIONS:
        if _resolve_pointer(new_document, pointer) != _resolve_pointer(current_document, pointer):
            raise WazuhError(1132, extra_message=pointer)


def check_upload_without_current(can_read_secrets: bool, upload_configuration: dict = None):
    """Raise unless the caller may change every protected and secret option.

    Used when the configuration on disk cannot be loaded, so the new one has nothing to be compared with: any
    protected or secret option may be changing.

    Parameters
    ----------
    can_read_secrets : bool
        Whether the caller holds `cluster:read_secrets` over the node being served.
    upload_configuration : dict
        `upload_configuration` block of the API configuration. Default: the running api_conf.

    Raises
    ------
    WazuhError(1127), WazuhError(1129)
        A protected section is not allowed to change by `upload_configuration`.
    WazuhError(1132)
        The caller does not hold `cluster:read_secrets`.
    """
    if upload_configuration is None:
        upload_configuration = api_configuration.api_conf['upload_configuration']

    reason = 'the current configuration is not valid, so it cannot be told whether {} changes'
    for pointer, knob, code in PROTECTED_SECTIONS:
        if not _knob(upload_configuration, knob):
            raise WazuhError(code, extra_message=reason.format(pointer))

    if not can_read_secrets:
        raise WazuhError(1132, extra_message=reason.format(', '.join(SECRET_SECTIONS + SECRET_DESTINATION_SECTIONS)))
