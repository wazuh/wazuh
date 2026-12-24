# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import json
import logging
import os
import re
import selectors
import signal
import stat
import subprocess  # nosec B404 - runs the fixed verify-agent-conf binary with a list argv, never a shell
import tempfile
import time
from configparser import NoOptionError, RawConfigParser
from io import BytesIO, StringIO
from os import path as os_path
from os import remove
from types import MappingProxyType
from typing import List, Union
from xml.parsers.expat import ExpatError

from defusedxml.ElementTree import tostring
from defusedxml.expatreader import DefusedExpatParser
from defusedxml.minidom import parseString
from wazuh.core import common, wazuh_socket
from wazuh.core.InputValidator import InputValidator
from wazuh.core.exception import WazuhError, WazuhInternalError, WazuhResourceNotFound
from wazuh.core.manager_conf import load_manager_conf, schema as manager_conf_schema
from wazuh.core.utils import cut_array, load_wazuh_xml, safe_move

logger = logging.getLogger('wazuh')

# Aux functions

# Type of configuration sections:
#   * Duplicate -> there can be multiple independent sections. Must be returned as multiple json entries.
#   * Merge -> there can be multiple sections but all are dependent with each other. Must be returned as a single json
#   entry.
#   * Last -> there can be multiple sections in the configuration but only the last one will be returned.
#   The rest are ignored.
CONF_SECTIONS = MappingProxyType({
    'active-response': {'type': 'duplicate', 'list_options': []},
    'command': {'type': 'duplicate', 'list_options': []},
    'localfile': {'type': 'duplicate', 'list_options': ["filter", "ignore"]},
    'remote': {'type': 'duplicate', 'list_options': []},

    'client': {'type': 'merge', 'list_options': []},
    'global': {
        'type': 'merge',
        'list_options': []
    },
    'syscollector': {
        'type': 'merge',
        'list_options': []
    },
    'rootcheck': {
        'type': 'merge',
        'list_options': ['windows_audit', 'system_audit', 'windows_apps', 'windows_malware']
    },
    'syscheck': {
        'type': 'merge',
        'list_options': ['directories', 'ignore', 'nodiff']
    },
    'auth': {
        'type': 'merge',
        'list_options': []
    },

    'logging': {
        'type': 'last',
        'list_options': []
    },
    'cluster': {
        'type': 'last',
        'list_options': ['nodes']
    },
    'sca': {
        'type': 'merge',
        'list_options': ['policies']
    },
    'vulnerability-detection': {
        'type': 'last',
        'list_options': []
    },
    'indexer': {
        'type': 'last',
        'list_options': ['hosts']
    },
    'anti_tampering': {
        'type': 'last',
        'list_options': []
    }
})

GETCONFIG_COMMAND = "getconfig"


def _insert(json_dst: dict, section_name: str, option: str, value: str):
    """Insert element (option:value) in a section (json_dst) called section_name.

    Parameters
    ----------
    json_dst : dict
        Destination.
    section_name : str
        Name of the section.
    option : str
        Option to be updated or added.
    value : str
        Value of the option to be updated / added.
    """

    if not value:
        return

    if option in json_dst:
        if type(json_dst[option]) is list:
            json_dst[option].append(value)  # Append new values
        else:
            json_dst[option] = value  # Update values
    else:
        if option in CONF_SECTIONS.get(section_name, {}).get('list_options', []):
            json_dst[option] = [value]  # Create as list
        else:
            json_dst[option] = value  # Update values


def _insert_section(json_dst: dict, section_name: str, section_data: dict):
    """Insert a new section (section_data) called section_name in json_dst.

    Parameters
    ----------
    json_dst : dict
        Destination.
    section_name : str
        Name of the section.
    section_data : dict
        Section be added.
    """

    # A section this table does not describe (for example <labels> or a wodle such as aws-s3) is kept as written,
    # one entry per occurrence, as a 'duplicate' section is: dropping it would hide part of the configuration.
    if CONF_SECTIONS.get(section_name, {}).get('type', 'duplicate') == 'duplicate':
        if section_name in json_dst:
            json_dst[section_name].append(section_data)  # Append new values
        else:
            json_dst[section_name] = [section_data]  # Create as list
    elif CONF_SECTIONS.get(section_name, {}).get('type') == 'merge':
        if section_name in json_dst:
            for option in section_data:
                if option in json_dst[section_name] and option in CONF_SECTIONS[section_name].get('list_options', []):
                    json_dst[section_name][option].extend(section_data[option])  # Append new values
                else:
                    json_dst[section_name][option] = section_data[option]  # Update values
        else:
            json_dst[section_name] = section_data  # Create
    elif CONF_SECTIONS.get(section_name, {}).get('type') == 'last':
        if section_name in json_dst:
            # if the option already exists it is overwritten. But a warning is shown.
            logger.warning(f'There are multiple {section_name} sections in configuration. Using only last section.')
        json_dst[section_name] = section_data  # Create


def _read_option(section_name: str, opt: str) -> tuple:
    """Read an option (inside a section) and returns the name and the value.

    Parameters
    ----------
    section_name : str
        Name of the section to be read.
    opt : str
        Option to be read.

    Returns
    -------
    tuple
        Name and value of the option.
    """

    opt_name = opt.tag.lower()

    if section_name == 'syscheck' and opt_name == 'directories':
        opt_value = []

        json_attribs = {}
        for a in opt.attrib:
            json_attribs[a] = opt.attrib[a]

        if opt.text:
            for path in opt.text.split(','):
                json_path = json_attribs.copy()
                json_path['path'] = path.strip()
                opt_value.append(json_path)
    elif (section_name == 'syscheck' and opt_name in ('synchronization', 'whodata')):
        opt_value = {}
        for child in opt:
            child_section, child_config = _read_option(child.tag.lower(), child)
            opt_value[child_section] = child_config.split(',') if child_config.find(',') > 0 else child_config
    elif (section_name == 'cluster' and opt_name == 'nodes') or \
            (section_name == 'sca' and opt_name == 'policies') or \
            (section_name == 'indexer' and opt_name == 'hosts')    :
        opt_value = [child.text for child in opt]
    elif section_name == 'localfile' and opt_name == 'query':
        # Remove new lines, empty spaces and backslashes
        regex = rf'<{opt_name}>(.*)</{opt_name}>'
        opt_value = re.match(regex,
                             re.sub('(?:(\n) +)', '',
                                    tostring(opt, encoding='unicode').replace('\\<', '<').replace('\\>', '>')
                                    ).strip()).group(1)
    elif section_name == 'remote' and opt_name == 'protocol':
        opt_value = [elem.strip() for elem in opt.text.split(',')]
    elif section_name == 'remote' and opt_name == 'legacy':
        # <remote><legacy> nests the classic TCP/UDP options (including <protocol>, a
        # comma-separated list). The generic branch below would recurse with the
        # child's own tag as section_name, losing the fact that it's inside 'legacy',
        # so 'protocol' is special-cased here instead of relying on that recursion.
        opt_value = {}
        for child in opt:
            child_name = child.tag.lower()
            if child_name == 'protocol':
                opt_value[child_name] = [elem.strip() for elem in child.text.split(',')]
            else:
                _, opt_value[child_name] = _read_option(child_name, child)
    elif section_name == 'remote' and opt_name == 'https':
        # <remote><https> only has scalar leaf options (port, bind_addr, certificate,
        # key, ca, verification_mode, ciphers, groups, max_body_size). The generic branch below
        # wraps every child value in a list, which is meant for repeatable elements, so
        # it's bypassed here the same way as <legacy>.
        opt_value = {}
        for child in opt:
            child_name = child.tag.lower()
            _, opt_value[child_name] = _read_option(child_name, child)
    else:
        if opt.attrib or list(opt):
            opt_value = {}
            for a in opt.attrib:
                opt_value[a] = opt.attrib[a]
            if list(opt):
                for child in opt:
                    child_section, child_config = _read_option(child.tag.lower(), child)
                    try:
                        opt_value[child_section].append(child_config)
                    except KeyError:
                        opt_value[child_section] = [child_config]

            else:
                opt_value['item'] = opt.text
        else:
            opt_value = opt.text

    return opt_name, _replace_custom_values(opt_value)


def _replace_custom_values(opt_value: Union[list, dict, str]) -> Union[list, dict, str]:
    """Replace custom values introduced by 'load_wazuh_xml' with their real values.

    Parameters
    ----------
    opt_value : list or dict or str
        Value to be replaced.
    """
    if type(opt_value) is list:
        for i in range(0, len(opt_value)):
            opt_value[i] = _replace_custom_values(opt_value[i])
    elif type(opt_value) is dict:
        for key in opt_value.keys():
            opt_value[key] = _replace_custom_values(opt_value[key])
    elif type(opt_value) is str:
        return opt_value.replace('_custom_amp_lt_', '&lt;').replace('_custom_amp_gt_', '&gt;')
    return opt_value


def _conf2json(src_xml: str, dst_json: dict):
    """Parse src_xml to JSON. It is inserted in dst_json.

    Parameters
    ----------
    src_xml : str
        Configuration to be parsed to JSON.
    dst_json : dict
        Destination.
    """

    for section in list(src_xml):
        section_name = section.attrib['name'] if section.tag.lower() == 'wodle' else section.tag.lower()
        section_json = {}

        for option in list(section):
            option_name, option_value = _read_option(section_name, option)
            if type(option_value) is list and not (section_name == 'remote' and option_name == 'protocol'):
                for ov in option_value:
                    _insert(section_json, section_name, option_name, ov)
            else:
                _insert(section_json, section_name, option_name, option_value)

        _insert_section(dst_json, section_name, section_json)


def _agentconf2json(xml_conf: str) -> dict:
    """Return agent.conf in JSON from XML.

    Parameters
    ----------
    xml_conf : str
        Configuration to be parsed to JSON.

    Returns
    -------
    dict
        Final JSON with the agent.conf content.
    """

    final_json = []

    for root in xml_conf.iter():
        if root.tag.lower() == "agent_config":
            # Get attributes (os, name, profile)
            filters = {}
            for attr in root.attrib:
                filters[attr] = root.attrib[attr]

            # Check if we have read the same filters before (we will need to merge them)
            previous_config = -1
            for idx, item in enumerate(final_json):
                if 'filters' in item and item['filters'] == filters:
                    previous_config = idx
                    break

            if previous_config != -1:
                _conf2json(root, final_json[previous_config]['config'])
            else:
                config = {}
                _conf2json(root, config)
                final_json.append({'filters': filters, 'config': config})

    return final_json


def _rcl2json(filepath: str) -> dict:
    """
    Returns the RCL file as dictionary.

    Parameters
    ----------
    filepath : str
        Path to the RCL file.

    Raises
    ------
    WazuhError(1101)
        Requested component does not exist.

    Returns
    -------
    dict
        RCL file (system_audit, windows_audit) as dictionary.
    """

    data = {'vars': {}, 'controls': []}
    # [Application name] [any or all] [reference]
    # type: '<entry name>;'
    regex_comment = re.compile(r"^\s*#")
    regex_title = re.compile(r"^\s*\[(.*)\]\s*\[(.*)\]\s*\[(.*)\]\s*")
    regex_name_groups = re.compile(r"({\w+:\s+\S+\s*\S*\})")
    regex_check = re.compile(r"^\s*(\w:.+)")
    regex_var = re.compile(r"^\s*\$(\w+)=(.+)")

    try:
        item = {}

        with open(filepath) as f:
            for line in f:
                if re.search(regex_comment, line):
                    continue

                match_title = re.search(regex_title, line)
                if match_title:
                    # Previous
                    data['controls'].append(item)

                    # New
                    name = match_title.group(1)
                    condition = match_title.group(2)
                    reference = match_title.group(3)

                    item = {}

                    # Name
                    end_name = name.find('{')
                    item['name'] = name[:end_name].strip()

                    # Extract PCI and CIS from name
                    name_groups = list()
                    name_groups.extend(re.findall(regex_name_groups, name))

                    cis, pci = list(), list()

                    for group in name_groups:
                        # {CIS: 1.1.2 RHEL7}
                        g_value = group.split(':')[-1][:-1].strip()
                        if 'CIS' in group:
                            cis.append(g_value)
                        elif 'PCI' in group:
                            pci.append(g_value)

                    item['cis'] = cis
                    item['pci'] = pci

                    # Conditions
                    if condition:
                        item['condition'] = condition
                    if reference:
                        item['reference'] = reference
                    item['checks'] = []

                    continue

                match_checks = re.search(regex_check, line)
                if match_checks:
                    item['checks'].append(match_checks.group(1))
                    continue

                match_var = re.search(regex_var, line)
                if match_var:
                    data['vars'][match_var.group(1)] = match_var.group(2)
                    continue

            # Last item
            data['controls'].append(item)

    except Exception as e:
        raise WazuhError(1101, str(e))

    return data


def _merged_mg2json(file_path: str) -> List[dict]:
    """Parse the merged.mg file.

    Parameters
    ----------
    file_path : str
        Path to the merged.mg file.

    Returns
    -------
    dict
        merged.mg file as a list of dictionaries.
    """
    data = []

    # ![file_size] [file_name]
    regex_header = re.compile(r"^!(\d+)\s*(.*)")

    try:
        item = {}
        file_content = []

        with open(file_path) as f:
            # Skip first line
            next(f)

            for line in f:
                if match_header := re.search(regex_header, line):
                    if item:
                        # Append previous item
                        item['file_content'] = ''.join(file_content)
                        data.append(item)

                    file_size = match_header.group(1)
                    file_name = match_header.group(2)
                    file_content = []
                    item = {'file_name': file_name, 'file_size': int(file_size)}
                    continue

                file_content.append(line)

        # Append last item
        data.append(item)
    except Exception as e:
        raise WazuhError(1101, str(e))

    return data


# Main functions
def get_manager_conf(section: str = None, field: str = None, conf_file: str = None) -> dict:
    """Return the effective manager configuration (etc/wazuh-manager.conf, schema defaults applied) as a dictionary.

    Parameters
    ----------
    section : str
        Filters by section (a top-level key of the schema).
    field : str
        Filters by field in section.
    conf_file : str
        Path of the configuration file to read. Default: common.MANAGER_CONF

    Raises
    ------
    WazuhError(1101)
        The configuration file does not exist.
    WazuhError(1005)
        The configuration file cannot be read.
    WazuhError(1102)
        Invalid section (not defined by the schema).
    WazuhError(1103)
        Invalid field in section.
    WazuhError(1106)
        Requested section not present in configuration.
    WazuhError(1130)
        The file does not match the schema.
    WazuhError(1131)
        XML syntax error.

    Returns
    -------
    dict
        Effective configuration as dictionary.
    """
    data = load_manager_conf(conf_file)

    if section:
        if section not in manager_conf_schema().get('properties', {}):
            raise WazuhError(1102, extra_message=section)
        try:
            data = {section: data[section]}
        except KeyError as e:
            raise WazuhError(1106, extra_message=e.args[0])

    if section and field:
        try:
            data = {section: {field: data[section][field]}}
        except (KeyError, TypeError):
            raise WazuhError(1103)

    return data


def get_agent_conf(group_id: str = None, offset: int = 0, limit: int = common.DATABASE_LIMIT,
                   filename: str = 'agent.conf', raw: bool = False) -> Union[dict, str]:
    """Return agent.conf as dictionary.

    Parameters
    ----------
    group_id : str
        ID of the group with the agent.conf we want to get.
    offset : int
        First element to return in the collection.
    limit : int
        Maximum number of elements to return.
    filename : str
        Name of the file to get. Default: 'agent.conf'
    raw : bool
        Respond in raw format.

    Raises
    ------
    WazuhError(1722)
        Incorrect format for group_id.
    WazuhResourceNotFound(1710)
        Group was not found.
    WazuhError(1006)
        The file resolves outside the group directory.
    WazuhResourceNotFound(1006)
        The file does not exist.
    WazuhError(1101)
        Requested component does not exist.

    Returns
    -------
    dict or str
        agent.conf as dictionary.
    """
    if not InputValidator().group(group_id):
        raise WazuhError(1722)
    if not os_path.exists(os_path.join(common.SHARED_PATH, group_id)):
        raise WazuhResourceNotFound(1710, group_id)
    agent_conf = os_path.join(common.SHARED_PATH, group_id if group_id is not None else '', filename)

    # Ensure the resolved path stays inside the group directory.
    base_path = os_path.join(common.SHARED_PATH, group_id if group_id is not None else '')
    shared_path = os_path.realpath(common.SHARED_PATH)
    base_path = os_path.realpath(base_path)
    if os_path.commonpath([base_path, shared_path]) != shared_path or \
            os_path.commonpath([os_path.realpath(agent_conf), base_path]) != base_path:
        raise WazuhError(1006, filename)

    # Name the file as requested: the absolute path would disclose the installation layout.
    if not os_path.exists(agent_conf):
        raise WazuhResourceNotFound(1006, filename)

    try:
        # Read RAW file
        if filename == 'agent.conf' and raw:
            with open(agent_conf, 'r') as raw_data:
                data = raw_data.read()
                return data
        # Parse XML to JSON
        else:
            # Read XML
            xml_data = load_wazuh_xml(agent_conf)

            data = _agentconf2json(xml_data)
    except Exception as e:
        raise WazuhError(1101, str(e))

    return {'total_affected_items': len(data), 'affected_items': cut_array(data, offset=offset, limit=limit)}


def get_file_conf(filename: str, group_id: str = None, type_conf: str = None, raw: bool = False) -> dict | str:
    """Return the configuration file content.

    Parameters
    ----------
    group_id : str
        ID of the group with the file we want to get.
    filename : str
        Name of the file to get.
    type_conf : str
        Type of the configuration we want to get.
    raw : bool
        Respond in raw format.

    Raises
    ------
    WazuhError(1722)
        Incorrect format for group_id.
    WazuhResourceNotFound(1710)
        Group was not found.
    WazuhError(1006)
        The file resolves outside the group directory.
    WazuhResourceNotFound(1006)
        The file does not exist.
    WazuhError(1104)
        Invalid file type.

    Returns
    -------
    dict or str
        File content as plain text or dictionary.
    """
    if not InputValidator().group(group_id):
        raise WazuhError(1722)
    if not os_path.exists(os_path.join(common.SHARED_PATH, group_id)):
        raise WazuhResourceNotFound(1710, group_id)

    file_path = os_path.join(common.SHARED_PATH, group_id, filename)

    # Ensure the resolved path stays inside the group directory.
    base_path = os_path.join(common.SHARED_PATH, group_id if not filename == 'ar.conf' else '')
    shared_path = os_path.realpath(common.SHARED_PATH)
    base_path = os_path.realpath(base_path)
    if os_path.commonpath([base_path, shared_path]) != shared_path or \
            os_path.commonpath([os_path.realpath(file_path), base_path]) != base_path:
        raise WazuhError(1006, filename)

    # Name the file as requested: the absolute path would disclose the installation layout.
    if not os_path.exists(file_path):
        raise WazuhResourceNotFound(1006, filename)

    if raw:
        with open(file_path, 'r') as raw_data:
            data = raw_data.read()
            return data

    types = {
        'conf': get_agent_conf,
        'rcl': _rcl2json
    }

    if type_conf:
        if type_conf in types:
            if type_conf == 'conf':
                data = types[type_conf](group_id, limit=None, filename=filename, raw=raw)
            else:
                data = types[type_conf](file_path)
        else:
            raise WazuhError(1104, f'{type_conf}. Valid types: {types.keys()}')
    else:
        if filename == 'agent.conf':
            data = get_agent_conf(group_id, limit=None, filename=filename, raw=raw)
        elif filename == 'merged.mg':
            data = _merged_mg2json(file_path)
        else:
            data = _rcl2json(file_path)

    return data


# Who the internal options file must belong to. The C daemons and the engine apply the same rule.
INTERNAL_OPTIONS_OWNER_UID = 0


def open_internal_options(config_path: str):
    """Open the internal options file, only if it is the file an administrator wrote.

    The file sits in a directory the service group can write, so it is read only when it is a regular
    file with a single link, owned by root and not writable by group or others. A symbolic link at its
    name is not followed, and a FIFO is not waited on.

    Parameters
    ----------
    config_path : str
        Path of the internal options file.

    Raises
    ------
    WazuhInternalError(1107)
        The file does not exist, cannot be opened, or is not a file to read.

    Returns
    -------
    TextIO
        The open file.
    """
    try:
        fd = os.open(config_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise WazuhInternalError(1107)

    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode) or status.st_nlink != 1 \
                or status.st_uid != INTERNAL_OPTIONS_OWNER_UID or status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise WazuhInternalError(1107)
        os.set_blocking(fd, True)
        return os.fdopen(fd)
    except BaseException:
        os.close(fd)
        raise


def parse_internal_options(high_name: str, low_name: str) -> str:
    """Parse wazuh-manager-internal-options.conf file.

    Parameters
    ----------
    high_name : str
        Name of the daemon with the option we want to parse.
    low_name : str
        Option we want to parse.

    Raises
    ------
    WazuhInternalError(1107)
        Internal options file not found, or not a file to read (see `open_internal_options`).
    WazuhInternalError(1108)
        Value not found in wazuh-manager-internal-options.conf.

    Returns
    -------
    str
        Value of the wazuh-manager-internal-options.conf option.
    """

    def get_config(config_path: str) -> dict:
        """Read configuration given by its path.

        Parameters
        ----------
        config_path : str
            Configuration path.

        Returns
        -------
        dict
            Configuration as a dictionary.
        """
        with open_internal_options(config_path) as f:
            str_config = StringIO('[root]\n' + f.read())

        config = RawConfigParser()
        config.read_file(str_config)

        return config

    try:
        return get_config(common.INTERNAL_OPTIONS_CONF).get('root', f'{high_name}.{low_name}')
    except NoOptionError as e:
        raise WazuhInternalError(1108, e.args[0])


def get_internal_options_value(high_name: str, low_name: str, max_: int, min_: int) -> int:
    """Get value of a specific internal option from wazuh-manager-internal-options.conf.

    Parameters
    ----------
    high_name : str
        Name of the daemon with the option we want to get.
    low_name : str
        Option we want to get.
    max_ : int
        Maximum value of the option.
    min_ : int
        Minimum value of the option.

    Raises
    ------
    WazuhError(1109)
        Option must be a digit.
    WazuhError(1110)
        Option value is out of the limits.

    Returns
    -------
    int
        Value of the wazuh-manager-internal-options.conf option.
    """
    option = parse_internal_options(high_name, low_name)
    if not option.isdigit():
        raise WazuhError(1109, f'Option: {high_name}.{low_name}. Value: {option}')

    option = int(option)
    if option < min_ or option > max_:
        raise WazuhError(1110, f'Max value: {max_}. Min value: {min_}. Found: {option}.')

    return option


# Limits of an uploaded agent.conf. The depth is counted on the wrapped document, its <root> included; the nodes
# (elements, comments and processing instructions) are those of the body. The upload builds a
# document tree and an indented copy of it, whose size grows with the nesting depth times the number of lines, so
# both are bounded before either is built. An agent.conf nests a handful of levels and holds hundreds of nodes.
AGENT_CONF_MAX_DEPTH = 32
AGENT_CONF_MAX_NODES = 50000
# Property of a SAX parser that receives the comments (xml.sax.handler.property_lexical_handler).
SAX_LEXICAL_HANDLER = 'http://xml.org/sax/properties/lexical-handler'
# A leading XML declaration (`<?xml version="1.0" encoding="UTF-8"?>`), optionally after a byte order mark and
# whitespace.
XML_DECLARATION_REGEX = re.compile(r'\A\ufeff?\s*<\?xml(?:\s[^<>]*)?\?>')
# The word each escape of an uploaded agent.conf is replaced by while it is parsed, and put back afterwards. No escape
# overlaps another and no word holds an escape, so replacing them one after the other equals one left-to-right pass.
AGENT_CONF_PLACEHOLDERS = MappingProxyType({
    '_custom_open_tag_': '\\<',
    '_custom_close_tag_': '\\>',
    '_custom_amp_lt_': '&lt;',
    '_custom_amp_gt_': '&gt;'
})
_AGENT_CONF_PLACEHOLDER_OF = MappingProxyType({escape: word for word, escape in AGENT_CONF_PLACEHOLDERS.items()})
AGENT_CONF_ESCAPE_REGEX = re.compile('|'.join(re.escape(escape) for escape in AGENT_CONF_PLACEHOLDERS.values()))
# What expat counts as a line break, and nothing else (not the Unicode separators str.splitlines() also splits on).
EXPAT_LINE_BREAK_REGEX = re.compile(r'\r\n|\r|\n')
# verify-agent-conf's "Configuration error at '<file>'." (CONFIG_ERROR) and "<reader> remote configuration in '<file>'
# is corrupted." (RCONFIG_ERROR): they follow any failure and never name its cause.
CONFIG_ERROR_CODE = '1202'
REMOTE_CONFIG_CORRUPTED_CODE = '1207'
# verify-agent-conf parses a few kilobytes in milliseconds; the bound exists so a verifier that never returns cannot
# hold an API worker. It follows the API's `intervals.request_timeout`, staying this margin below it: the caller is
# told 1115 "not applied" while its request is still alive, never a timeout for an upload that is applied afterwards,
# and raising request_timeout raises the bound for a manager that needs longer.
VERIFY_AGENT_CONF_TIMEOUT_MARGIN = 1
# The bound when the API configuration cannot be read: the default request_timeout (10 s) less the margin.
VERIFY_AGENT_CONF_TIMEOUT = 9
# The tool stops at the first failing reader, so its ERROR lines are the last thing it prints, after any warnings:
# the tail of a long output is kept as well as its head. The middle is read and discarded, so a chatty verifier
# never blocks on a full pipe nor grows the worker's memory.
VERIFY_AGENT_CONF_OUTPUT_LIMIT = 64 * 1024
# What replaces the discarded middle of a truncated output.
OUTPUT_GAP_MARKER = b'\n[...]\n'


def _kill_process_group(process: subprocess.Popen):
    """Kill a child started with start_new_session=True together with everything it spawned, then reap it."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        process.kill()
    except OSError:
        pass
    process.wait()


def _run_bounded(command: list, timeout: float, output_limit: int) -> tuple:
    """Run a validator with a hard deadline and a bounded copy of its output.

    stdout and stderr are merged. The child runs in its own session, so on timeout (or any error while waiting) its
    whole process group is killed and reaped before returning.

    Parameters
    ----------
    command : list
        argv of the program (never run through a shell).
    timeout : float
        Seconds the program may run, output included.
    output_limit : int
        Bytes of output kept: the first half of the limit and the last half, joined by OUTPUT_GAP_MARKER when
        something in between was dropped. The rest is drained and dropped.

    Raises
    ------
    subprocess.TimeoutExpired
        The program did not finish in time; it has been killed. `output` holds the kept output.
    OSError
        The program could not be started.

    Returns
    -------
    tuple
        (exit code, kept output as bytes, whether the output was truncated).
    """
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,  # nosec B603
                               stderr=subprocess.STDOUT, start_new_session=True)
    head_limit = output_limit // 2
    tail_limit = output_limit - head_limit
    head = bytearray()
    tail = bytearray()
    truncated = False

    def kept() -> bytes:
        return bytes(head + OUTPUT_GAP_MARKER + tail) if truncated else bytes(head + tail)

    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout, output=kept())
                if not selector.select(remaining):
                    continue
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    break
                room = head_limit - len(head)
                head += chunk[:room]
                tail += chunk[room:]
                if len(tail) > tail_limit:
                    truncated = True
                    del tail[:len(tail) - tail_limit]
        try:
            returncode = process.wait(timeout=max(deadline - time.monotonic(), 0))
        except subprocess.TimeoutExpired as e:
            e.output = kept()
            raise
    except BaseException:
        _kill_process_group(process)
        raise
    finally:
        process.stdout.close()
    return returncode, kept(), truncated


def _verify_agent_conf_timeout() -> int:
    """Seconds verify-agent-conf may run: the API's request_timeout less VERIFY_AGENT_CONF_TIMEOUT_MARGIN, at least 1.

    Returns
    -------
    int
        The bound, or VERIFY_AGENT_CONF_TIMEOUT when the API configuration holds no usable request_timeout.
    """
    try:
        # Imported here: the API configuration module imports the framework.
        from api import configuration as api_configuration
        request_timeout = api_configuration.api_conf['intervals']['request_timeout']
        return max(int(request_timeout) - VERIFY_AGENT_CONF_TIMEOUT_MARGIN, 1)
    except (ImportError, AttributeError, KeyError, TypeError, ValueError):
        return VERIFY_AGENT_CONF_TIMEOUT


def _run_verify_agent_conf(conf_path: str) -> tuple:
    """Run bin/verify-agent-conf on a file, bounded in time and output.

    Raises
    ------
    WazuhError(1115)
        The verifier did not finish within `_verify_agent_conf_timeout()` seconds (it has been killed).

    Returns
    -------
    tuple
        (exit code, kept part of the merged output as bytes, whether the output was truncated).
    """
    command = [os_path.join(common.WAZUH_PATH, 'bin', 'verify-agent-conf'), '-f', conf_path]
    timeout = _verify_agent_conf_timeout()
    try:
        return _run_bounded(command, timeout, VERIFY_AGENT_CONF_OUTPUT_LIMIT)
    except subprocess.TimeoutExpired:
        logger.error(f"verify-agent-conf did not finish within {timeout} seconds and was killed")
        raise WazuhError(1115, extra_message=f'the configuration could not be verified within '
                                             f'{timeout} seconds; it was not applied')


def _section_path(tag: str, attributes, parent: tuple) -> tuple:
    """Position key of an element: the tag (read case-insensitively, as the mask is applied) and the attributes of the
    element and of each of its ancestors."""
    return parent + ((tag.lower(), tuple(sorted(attributes))),)


def _format_section_path(path: tuple) -> str:
    """Human-readable form of a `_section_path` key, e.g. `agent_config[os="Linux"]/github/api_auth/api_token`."""
    return '/'.join(tag + ''.join(f'[{name}="{value}"]' for name, value in attributes) for tag, attributes in path)


def _restore_masked_values(document, current_conf_path: str, sensitive_names: tuple, mask_text: str):
    """Put the current value back in every credential option of `document` that holds only the mask.

    The API serves a group's agent.conf with its credential options (`sensitive_names`) masked as `mask_text` to a
    caller without the read-secrets action. Sending that text back unchanged must keep the secrets, never store the
    mask over them. A masked option is matched with the current file's option at the same place: same element names
    and attributes from the top of the file down, and the same rank among the options found there. That needs the
    current file to hold exactly as many options at that place as the new text; anything else is ambiguous and is
    refused rather than guessed. A mask inside a comment is not an option and stays as written.

    Parameters
    ----------
    document : xml.dom.minidom.Document
        Parsed new configuration, wrapped in a single root element. Updated in place.
    current_conf_path : str
        Path of the group's current agent.conf.
    sensitive_names : tuple
        Names of the credential options, matched case-insensitively.
    mask_text : str
        The mask the API serves in place of a credential.

    Raises
    ------
    WazuhError(1133)
        A masked option has no unambiguous counterpart in the current file.
    """
    names = {name.lower() for name in sensitive_names}
    if not names or not mask_text:
        return

    def text_of(element) -> str:
        return ''.join(node.data for node in element.childNodes
                       if node.nodeType in (node.TEXT_NODE, node.CDATA_SECTION_NODE))

    def is_masked(element) -> bool:
        return element.tagName.lower() in names and \
            not any(node.nodeType == node.ELEMENT_NODE for node in element.childNodes) and \
            text_of(element).strip() == mask_text

    # Every element of the new text by position, and the positions that hold a mask
    new_elements = {}
    masked = []

    def walk_new(element, parent: tuple):
        for child in element.childNodes:
            if child.nodeType != child.ELEMENT_NODE:
                continue
            path = _section_path(child.tagName, child.attributes.items(), parent)
            new_elements.setdefault(path, []).append(child)
            if is_masked(child):
                masked.append((path, len(new_elements[path]) - 1, child))
            walk_new(child, path)

    walk_new(document.documentElement, ())
    if not masked:
        return

    # The current file, read as every reader of a group file reads it. A file that cannot be read holds no counterpart
    current_elements = {}
    try:
        current_root = load_wazuh_xml(current_conf_path)
    except Exception:
        current_root = None

    def walk_current(element, parent: tuple):
        for child in element:
            if not isinstance(child.tag, str):
                continue
            path = _section_path(child.tag, child.attrib.items(), parent)
            current_elements.setdefault(path, []).append(child)
            walk_current(child, path)

    if current_root is not None:
        walk_current(current_root, ())

    for path, rank, element in masked:
        candidates = current_elements.get(path, [])
        if len(candidates) != len(new_elements[path]) or len(candidates[rank]) != 0:
            raise WazuhError(1133, extra_message=_format_section_path(path))
        for node in list(element.childNodes):
            element.removeChild(node)
        element.appendChild(document.createTextNode(candidates[rank].text or ''))


class _AgentConfShape:
    """SAX content and lexical handler that counts the nodes and the nesting depth of a document, and stops the
    parser with WazuhError(1113) at the first one over `AGENT_CONF_MAX_NODES` or `AGENT_CONF_MAX_DEPTH`. Every other
    event of the two handler interfaces is ignored."""

    def __init__(self):
        self.depth = 0
        self.nodes = 0

    def _count_node(self):
        self.nodes += 1
        if self.nodes > AGENT_CONF_MAX_NODES:
            raise WazuhError(1113, f'the configuration holds more than {AGENT_CONF_MAX_NODES} elements, comments and '
                                   'processing instructions')

    def startElement(self, name, attrs):
        self.depth += 1
        # The wrapping <root> is a level of the document, not a node of the body.
        if self.depth > 1:
            self._count_node()
        if self.depth > AGENT_CONF_MAX_DEPTH:
            raise WazuhError(1113, f'the configuration nests more than {AGENT_CONF_MAX_DEPTH - 1} levels of elements')

    def endElement(self, name):
        self.depth -= 1

    def comment(self, content):
        self._count_node()

    def processingInstruction(self, target, data):
        self._count_node()

    def __getattr__(self, name):
        if name.startswith('__'):
            raise AttributeError(name)
        return lambda *args, **kwargs: None


def _check_agent_conf_shape(content: str):
    """Refuse a document deeper or with more nodes than an agent.conf may have, reading it once as a stream.

    Only the two limits are judged here. A document that is not well formed, or that holds what the parser forbids,
    is left to `parseString`, which reports it as it always did.

    Parameters
    ----------
    content : str
        The wrapped document `upload_group_configuration` is about to parse.

    Raises
    ------
    WazuhError(1113)
        The document is over `AGENT_CONF_MAX_DEPTH` or `AGENT_CONF_MAX_NODES`.
    """
    shape = _AgentConfShape()
    parser = DefusedExpatParser()
    parser.setContentHandler(shape)
    parser.setProperty(SAX_LEXICAL_HANDLER, shape)
    try:
        parser.parse(BytesIO(content.encode('utf-8', errors='surrogatepass')))
    except WazuhError:
        raise
    except Exception:
        # Not well formed, or refused by the parser: parseString() raises the error the caller is told.
        return


def _upload_error_position(error: ExpatError, original: str, content: str, prefix_len: int) -> str:
    """Rewrite the parser's message about an uploaded agent.conf with the line and column of the text as uploaded.

    `upload_group_configuration` parses `<root>\n{content}\n</root>`, where content is the upload with every escape
    replaced by its placeholder (AGENT_CONF_PLACEHOLDERS) and a leading XML declaration removed. The parser's position
    (line from 1, column from 0, both counted the way expat counts them) is taken back through those three changes. An
    error the parser finds in the closing wrapper, because the upload ends before its elements are closed, is reported
    at the end of the upload's last line, its trailing line breaks left out: never at a line the upload does not have.

    Parameters
    ----------
    error : ExpatError
        The parser's error.
    original : str
        The uploaded text, before any change.
    content : str
        The text the parser read inside the wrapper: the upload escaped, its declaration removed.
    prefix_len : int
        Length of the declaration prefix removed from the escaped text (escaped coordinates, not the upload's).

    Returns
    -------
    str
        The parser's message with the upload's line and column, or as it was when the error lies in the wrapper's
        opening line, which holds nothing of the upload.
    """
    if error.lineno < 2:
        return str(error)
    reason = str(error).rsplit(': line ', 1)[0]

    # A body may hold millions of line breaks: they are walked, never collected.
    content_line = error.lineno - 2
    line_start = 0
    if content_line > 0:
        line_start = None
        for number, match in enumerate(EXPAT_LINE_BREAK_REGEX.finditer(content), 1):
            if number == content_line:
                line_start = match.end()
                break
    if line_start is not None and line_start + error.offset < len(content):
        # Walk the escapes before the error, each of which made the text longer by its placeholder's extra length; a
        # position inside a placeholder is the position of its escape.
        escaped_index = prefix_len + line_start + error.offset
        index, shift = None, 0
        for match in AGENT_CONF_ESCAPE_REGEX.finditer(original):
            placeholder_start = match.start() + shift
            if escaped_index < placeholder_start:
                break
            placeholder_len = len(_AGENT_CONF_PLACEHOLDER_OF[match.group()])
            if escaped_index < placeholder_start + placeholder_len:
                index = match.start()
                break
            shift += placeholder_len - len(match.group())
        if index is None:
            index = escaped_index - shift
    else:
        index = len(original.rstrip('\r\n'))

    head = original[:index]
    line = head.count('\n') + head.count('\r') - head.count('\r\n') + 1
    column = index - (max(head.rfind('\n'), head.rfind('\r')) + 1)
    return f'{reason}: line {line}, column {column}'


def upload_group_configuration(group_id: str, file_content: str, sensitive_names: tuple = (),
                               mask_text: str = None) -> str:
    """Update group configuration.

    A credential option (named in `sensitive_names`) whose value is exactly `mask_text`, as the API serves it to a
    caller without the read-secrets action, keeps the value the group's current agent.conf holds at the same place
    (see `_restore_masked_values`).

    Parameters
    ----------
    group_id : str
        Group to update.
    file_content : str
        File content of the new configuration in a string.
    sensitive_names : tuple
        Names of the credential options whose mask is restored. Empty: none is.
    mask_text : str
        The mask the API serves in place of a credential.

    Raises
    ------
    WazuhError(1722)
        Incorrect format for group_id.
    WazuhResourceNotFound(1710)
        Group was not found.
    WazuhError(1113)
        XML syntax error, or the content has no XML elements at all (plain text or a comment-only body).
    WazuhError(1133)
        A credential option sent back masked has no unambiguous counterpart in the current file.
    WazuhError(1114)
        Wazuh syntax error.
    WazuhError(1115)
        verify-agent-conf failed without a parsable reason, or did not finish within its time bound.
    WazuhInternalError(1743)
        Error running Wazuh syntax validator.
    WazuhInternalError(1016)
        Error moving file.

    Returns
    -------
    str
        Confirmation message.
    """
    if not InputValidator().group(group_id):
        raise WazuhError(1722)
    shared_path = os_path.realpath(common.SHARED_PATH)
    group_path = os_path.realpath(os_path.join(common.SHARED_PATH, group_id))
    if not os_path.exists(group_path) or os_path.commonpath([group_path, shared_path]) != shared_path:
        raise WazuhResourceNotFound(1710, group_id)
    # path of temporary files for parsing xml input
    handle, tmp_file_path = tempfile.mkstemp(prefix='api_tmp_file_', suffix='.xml', dir=common.OSSEC_TMP_PATH)
    # create temporary file for parsing xml input and validate XML format
    original, prefix_len = file_content, 0
    try:
        with open(handle, 'w') as tmp_file:
            # Replace every custom entity
            for character, replacement in AGENT_CONF_PLACEHOLDERS.items():
                file_content = re.sub(replacement.replace('\\', '\\\\'), character, file_content)

            # A standard XML declaration is only valid at the very start of a document, and the content is wrapped
            # below, so drop a leading one. Nothing else is stripped: a DTD or an entity is still refused.
            escaped_length = len(file_content)
            file_content = XML_DECLARATION_REGEX.sub('', file_content, count=1)
            prefix_len = escaped_length - len(file_content)

            # The document tree and its indented copy are built in memory: bound what they are built from first.
            wrapped_content = f'<root>\n{file_content}\n</root>'
            _check_agent_conf_shape(wrapped_content)

            # Beautify xml file using a defusedxml.minidom.parseString
            xml = parseString(wrapped_content)

            # A credential sent back masked keeps its current value (1133 when there is no unambiguous one)
            _restore_masked_values(xml, os_path.join(group_path, 'agent.conf'), sensitive_names, mask_text)

            # Remove first line (XML specification: <? xmlversion="1.0" ?>), <root> and </root> tags, and empty lines
            pretty_xml = '\n'.join(filter(lambda x: x.strip(), xml.toprettyxml(indent='  ').split('\n')[2:-2])) + '\n'

            # Revert xml.dom replacements and remove any whitespaces and '\n' between '\' and '<' if present
            # github.com/python/cpython/blob/8e0418688906206fe59bd26344320c0fc026849e/Lib/xml/dom/minidom.py#L305
            pretty_xml = re.sub(r'(?:(?<=\\) +)', '', pretty_xml.replace("&amp;", "&").replace("&lt;", "<")
                                .replace("&quot;", "\"", ).replace("&gt;", ">").replace("\\\n", "\\"))

            # Restore the replaced custom entities
            for replacement, character in AGENT_CONF_PLACEHOLDERS.items():
                pretty_xml = re.sub(replacement, character.replace('\\', '\\\\'), pretty_xml)

            tmp_file.write(pretty_xml)
    except WazuhError:
        # remove created temporary file
        if os.path.exists(tmp_file_path):
            remove(tmp_file_path)
        raise
    except ExpatError as e:
        # remove created temporary file
        if os.path.exists(tmp_file_path):
            remove(tmp_file_path)
        # The parser's line and column are those of the wrapped, escaped text: tell the caller where the error is in
        # the text it sent, or, should that fail, what the parser said.
        try:
            message = _upload_error_position(e, original, file_content, prefix_len)
        except Exception:
            message = str(e)
        raise WazuhError(1113, message)
    except Exception as e:
        # remove created temporary file
        if os.path.exists(tmp_file_path):
            remove(tmp_file_path)
        raise WazuhError(1113, str(e))

    try:
        if not any(n.nodeType == n.ELEMENT_NODE for n in xml.documentElement.childNodes):
            raise WazuhError(1114, 'Configuration must contain at least one element')

        # check Wazuh xml format
        try:
            returncode, raw_output, truncated = _run_verify_agent_conf(tmp_file_path)
        except WazuhError:
            raise
        except Exception as e:
            raise WazuhInternalError(1743, str(e))
        if returncode != 0:
            # The temporary file is reported as the group's file. Without an ERROR line the tool did not reject the
            # file but failed otherwise, so its whole output is returned.
            output = raw_output.decode(errors='replace').replace(tmp_file_path, f"{group_id}/agent.conf")
            truncated_mark = ' [output truncated]' if truncated else ''
            lines = re.findall(pattern=r"\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2} verify-agent-conf(?::[^:\s]+)?: "
                                       r"(ERROR|WARNING): (?:\((\d+)\): )?([^\n]+)", string=output)
            first_error = next((i for i, (level, _, _) in enumerate(lines) if level == 'ERROR'), None)
            if first_error is None:
                raise WazuhError(1115, output + truncated_mark)
            # The tool runs its readers in turn; the one that fails adds the (1202) and (1207) lines whatever the cause.
            # Any other ERROR line is the reason. Otherwise the failing reader stopped right after a WARNING naming the
            # option and value, given with the (1207) line, unless it was printed more than once (by every reader, as
            # for an obsolete element). A reader that fails without a message is then attributed to that warning.
            messages = [message for level, code, message in lines
                        if level == 'ERROR' and code not in (CONFIG_ERROR_CODE, REMOTE_CONFIG_CORRUPTED_CODE)]
            if not messages:
                warning = lines[first_error - 1][2] if first_error else None
                if warning and [message for _, _, message in lines].count(warning) == 1:
                    messages.append(warning)
                messages += [message for _, code, message in lines if code == REMOTE_CONFIG_CORRUPTED_CODE] or \
                            [lines[first_error][2]]
            raise WazuhError(1114, ' '.join(messages) + truncated_mark)

        # move temporary file to group folder
        try:
            new_conf_path = os_path.join(common.SHARED_PATH, group_id, "agent.conf")
            safe_move(tmp_file_path, new_conf_path, ownership=(common.wazuh_uid(), common.wazuh_gid()),
                      permissions=0o660)
        except Exception as e:
            raise WazuhInternalError(1016, extra_message=str(e))

        return 'Agent configuration was successfully updated'
    except Exception as e:
        # remove created temporary file
        if os.path.exists(tmp_file_path):
            remove(tmp_file_path)
        raise e


def upload_group_file(group_id: str, file_data: str, file_name: str = 'agent.conf', sensitive_names: tuple = (),
                      mask_text: str = None) -> str:
    """Update a group file.

    Parameters
    ----------
    group_id : str
        Group to update.
    file_data : str
        Upload data.
    file_name : str
        File name to update. Default: 'agent.conf'
    sensitive_names : tuple
        Names of the credential options whose mask is restored (see `upload_group_configuration`).
    mask_text : str
        The mask the API serves in place of a credential.

    Raises
    ------
    WazuhError(1722)
        Incorrect format for group_id.
    WazuhResourceNotFound(1710)
        Group was not found.
    WazuhError(1112)
        Empty files are not supported.
    WazuhError(1111)
        Remote group file updates are only available in 'agent.conf' file.

    Returns
    -------
    str
        Confirmation message in string.
    """
    if not InputValidator().group(group_id):
        raise WazuhError(1722)
    # Check if the group exists
    if not os_path.exists(os_path.join(common.SHARED_PATH, group_id)):
        raise WazuhResourceNotFound(1710, group_id)

    if file_name == 'agent.conf':
        if len(file_data) == 0:
            raise WazuhError(1112)

        return upload_group_configuration(group_id, file_data, sensitive_names=sensitive_names, mask_text=mask_text)
    else:
        raise WazuhError(1111)


def get_active_configuration(component: str, configuration: str) -> dict:
    """Get manager component active configuration.

    Parameters
    ----------
    component : str
        Selected component.
    configuration : str
        Configuration to get, written on disk.

    Raises
    ------
    WazuhError(1307)
        If the component or configuration are not specified.
    WazuhError(1101)
        If the specified component is not valid.
    WazuhError(1121)
        If the component is not properly configured.
    WazuhInternalError(1121)
        If the socket cant be created.
    WazuhInternalError(1118)
        If the socket is not able to receive a response.
    WazuhError(1117)
        If there's no such file or directory, or the socket cannot send the request.
    WazuhError(1116)
        If the reply from the node contains an error.

    Returns
    -------
    dict
        The active configuration the manager is currently using.
    """
    sockets_json_protocol = {'remote.sock', 'wdb.sock'}
    # Only the daemons of the 5.x manager answer `getconfig`; the sections they return are the effective
    # ones of etc/wazuh-manager.conf (native booleans and integers, durations as written).
    component_socket_mapping = {'auth': 'auth.sock', 'request': 'remote.sock',
                                'wazuh-manager-db': 'wdb.sock', 'wmodules': 'wmodules.sock'}
    component_socket_dir_mapping = {'auth': 'sockets', 'request': 'sockets',
                                    'wazuh-manager-db': 'sockets', 'wmodules': 'sockets'}

    if not component or not configuration:
        raise WazuhError(1307)

    # Check if the component is correct
    components = component_socket_mapping.keys()
    if component not in components:
        raise WazuhError(1101, f'Valid components: {", ".join(components)}')

    def get_active_configuration_manager():
        """Get manager active configuration."""
        # Communicate with the socket that corresponds to the component requested
        dest_socket = os_path.join(common.WAZUH_PATH, "queue", component_socket_dir_mapping[component],
                                   component_socket_mapping[component])

        # Verify component configuration
        if not os.path.exists(dest_socket):
            raise WazuhError(1121,
                             extra_message=f"Please verify that the component '{component}' is properly configured")

        # Simple socket message
        if component_socket_mapping[component] not in sockets_json_protocol:
            msg = f"{GETCONFIG_COMMAND} {configuration}"

            # Socket connection
            try:
                s = wazuh_socket.WazuhSocket(dest_socket)
            except WazuhInternalError:
                raise
            except Exception as unhandled_exc:
                raise WazuhInternalError(1121, extra_message=str(unhandled_exc))

            # Send message
            s.send(msg.encode())

            # Receive response
            try:
                # Receive data length
                rec_msg_ok, rec_msg = s.receive().decode().split(" ", 1)
            except ValueError:
                raise WazuhInternalError(1118, extra_message="Data could not be received")
            finally:
                s.close()

            return rec_msg_ok, rec_msg

        # JSON socket message
        else:  # component_socket_mapping[component] in sockets_json_protocol
            msg = wazuh_socket.create_wazuh_socket_message(origin={'module': common.origin_module.get()},
                                                           command=GETCONFIG_COMMAND,
                                                           parameters={'section': configuration})

            # Socket connection
            try:
                s = wazuh_socket.WazuhSocketJSON(dest_socket)
            except WazuhInternalError:
                raise
            except Exception as unhandled_exc:
                raise WazuhInternalError(1121, extra_message=str(unhandled_exc))

            # Send message
            s.send(msg)

            # Receive response
            try:
                response = s.receive(raw=True)
            except ValueError:
                raise WazuhInternalError(1118, extra_message="Data could not be received")
            finally:
                s.close()

            return response['error'], response['data']

    rec_error, rec_data = get_active_configuration_manager()

    if rec_error == 'ok' or rec_error == 0:
        data = json.loads(rec_data) if isinstance(rec_data, str) else rec_data

        # Include password if auth.use_password is enabled (a boolean in the effective section) and authd.pass exists
        if data.get('auth', {}).get('use_password') is True:
            try:
                with open(common.AUTHD_PASS, 'r') as f:
                    data['authd.pass'] = f.read().rstrip()
            except IOError:
                pass

        return data
    else:
        raise WazuhError(1117 if "No such file or directory" in rec_data or "Cannot send request" in rec_data else 1116,
                         extra_message=f'{component}:{configuration}')
