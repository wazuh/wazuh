# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

"""Reader and writer of the manager configuration file (/etc/wazuh-manager/wazuh-manager.yml; `<repo>/etc` only in a checkout, see `common.find_conf_path`).

Consumer of `bin/wazuh-manager-conf`, the CLI of shared_modules/manager_config — the same loader the C
daemons and the engine use — so there is exactly one implementation of the configuration language
(YAML, JSON Schema, defaults, cross-field semantics): load_manager_conf() returns the effective
document `bin/wazuh-manager-conf dump` prints, and load_manager_conf_text() validates and parses a
candidate text (the API upload) through a temporary file. Like the daemons' own loader
(w_mconf_load), reading here never requires the certificate/key files the document names to exist:
that check belongs to `-t`/wazuh.core.manager.validate_manager_conf(). The schema copy is read only
to enumerate the valid section names (the installed etc/wazuh-manager.schema.json, or its source in a
repository checkout).
"""

import json
import os
import subprocess  # nosec B404 - runs the fixed wazuh-manager-conf CLI with a list argv, never a shell
import tempfile
from functools import lru_cache

from wazuh.core import common
from wazuh.core.exception import WazuhError
from wazuh.core.utils import safe_move

# Detail prefixes of the CLI error line: "(1244): Invalid configuration at '<subject>': <detail>." and
# "(1239): Configuration file not found: '<file>'.". Under 1244 the subject is always a JSON pointer
# ('/' for a syntax problem, which carries the "invalid YAML" marker with the line embedded); a missing
# file is 1239 with no subject.
_NOT_FOUND_MARKER = 'Configuration file not found'
_SYNTAX_MARKER = 'invalid YAML'


# Where the CLI lives in a repository checkout (WAZUH_PATH is then the repository root, see find_wazuh_path()).
_SOURCE_CLI = os.path.join('src', 'build', 'bin', 'wazuh-manager-conf')


_resolved_cli_paths = {}


def cli_path() -> str:
    """Path of the manager configuration CLI: the installed bin/wazuh-manager-conf, or the built one of a
    development checkout (src/build/bin). Like schema_path(), the resolution is remembered per configured path."""
    configured = os.path.join(common.WAZUH_PATH, 'bin', 'wazuh-manager-conf')
    if configured not in _resolved_cli_paths:
        resolved = configured
        if not os.path.isfile(configured):
            source = os.path.join(common.WAZUH_PATH, _SOURCE_CLI)
            if os.path.isfile(source):
                resolved = source
        _resolved_cli_paths[configured] = resolved
    return _resolved_cli_paths[configured]


def _run_cli(arguments: list) -> subprocess.CompletedProcess:
    """Run the CLI. Raises WazuhError(1908) when it cannot be executed at all."""
    try:
        return subprocess.run([cli_path(), *arguments], capture_output=True, text=True, timeout=30)  # nosec B603
    except (OSError, subprocess.SubprocessError) as e:
        raise WazuhError(1908, extra_message=str(e))


def _error_detail(completed: subprocess.CompletedProcess) -> str:
    """The CLI error line, reduced to '<pointer>: <message>' (validation) or '<message>' (syntax).

    The CLI's 1244 line always puts a JSON pointer in the quoted subject of
    "Invalid configuration at '<subject>'": the offending option's, or the bare root '/' for a
    problem with no option (a syntax error, whose message embeds the line on its own), which is
    dropped. A missing file is the separate 1239 line, which has no quoted subject.
    """
    return _reduce_error_line((completed.stderr or completed.stdout).strip())


def _reduce_error_line(detail: str) -> str:
    """One CLI error line reduced as `_error_detail` describes."""
    prefix = "Invalid configuration at '"
    start = detail.find(prefix)
    if start != -1:
        rest = detail[start + len(prefix):]
        end = rest.find("': ")
        if end != -1:
            subject, message = rest[:end], rest[end + 3:]
            # A validation error carries the option's JSON pointer as the subject; a problem with
            # no option (a syntax or structural error) is rendered by the CLI as the bare root '/',
            # which is meaningless to keep.
            is_pointer = subject.startswith('/') and subject != '/'
            detail = f'{subject}: {message}' if is_pointer else message
    return detail.rstrip('.')


def _raise_dump_error(completed: subprocess.CompletedProcess, conf_file: str):
    detail = _error_detail(completed)
    if completed.returncode != 1:
        raise WazuhError(1908, extra_message=detail)
    if _NOT_FOUND_MARKER in detail:
        raise WazuhError(1101, extra_message=conf_file)
    if _SYNTAX_MARKER in detail:
        raise WazuhError(1131, extra_message=detail)
    raise WazuhError(1130, extra_message=detail)


def load_manager_conf(conf_file: str = None) -> dict:
    """Load the effective manager configuration (parsed, validated, defaults applied).

    Parameters
    ----------
    conf_file : str
        File to read. Default: common.MANAGER_CONF.

    Raises
    ------
    WazuhError(1101)
        The file does not exist or cannot be read.
    WazuhError(1131)
        YAML syntax error (the message embeds the line).
    WazuhError(1130)
        Schema or cross-field violation (the message starts with the JSON pointer).

    Returns
    -------
    dict
        The effective document, exactly what `bin/wazuh-manager-conf dump` prints.
    """
    conf_file = conf_file or common.MANAGER_CONF
    completed = _run_cli(['-H', common.WAZUH_PATH, '-f', conf_file, '--skip-file-checks', 'dump'])
    if completed.returncode != 0:
        _raise_dump_error(completed, conf_file)
    try:
        return json.loads(completed.stdout)
    except ValueError as e:
        raise WazuhError(1908, extra_message=str(e))


def load_manager_conf_text(text: str) -> dict:
    """Validate and parse the text of a candidate configuration file (the API upload).

    One CLI call checks the syntax and the schema and applies the defaults; the certificate/key files
    the text names are not required to exist yet (they are checked against the written file by
    wazuh.core.manager.validate_manager_conf()).

    Parameters
    ----------
    text : str
        Content of a whole configuration file.

    Raises
    ------
    WazuhError(1131)
        YAML syntax error.
    WazuhError(1130)
        Schema or cross-field violation.

    Returns
    -------
    dict
        The effective document of the candidate text.
    """
    completed = _run_cli_on_text(text, ['dump'])

    if completed.returncode != 0:
        _raise_dump_error(completed, 'the configuration text')
    try:
        return json.loads(completed.stdout)
    except ValueError as e:
        raise WazuhError(1908, extra_message=str(e))


def _run_cli_on_text(text: str, command: list) -> subprocess.CompletedProcess:
    """Run a CLI command on `text` through a temporary file (UTF-8, as the CLI reads it), removed afterwards. The
    certificate/key files the text names are not required to exist. A temporary file that cannot be created or
    written (tmp/ missing, full or read-only) raises WazuhError(1908), as a CLI that cannot run does."""
    try:
        fd, tmp_file = tempfile.mkstemp(prefix='wazuh-manager.yml.', dir=common.OSSEC_TMP_PATH)
    except OSError as e:
        raise WazuhError(1908, extra_message=str(e))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
        return _run_cli(['-H', common.WAZUH_PATH, '-f', tmp_file, '--skip-file-checks', *command])
    except OSError as e:
        raise WazuhError(1908, extra_message=str(e))
    finally:
        if os.path.exists(tmp_file):
            os.remove(tmp_file)


def locate_values(text: str, pointers: list) -> list:
    """Where each value named by a JSON pointer sits in `text`, as `wazuh-manager-conf locate` reports it.

    Parameters
    ----------
    text : str
        Content of a whole configuration file.
    pointers : list
        JSON pointers (`/cluster/key`).

    Raises
    ------
    WazuhError(1131)
        YAML syntax error.
    WazuhError(1908)
        The CLI could not be run or its answer read.

    Returns
    -------
    list
        One dict per value found, in the order of the text: `pointer`, and `begin`/`end` as offsets into the UTF-8
        bytes of `text`.
    """
    completed = _run_cli_on_text(text, ['locate', *pointers])
    if completed.returncode != 0:
        _raise_dump_error(completed, 'the configuration text')
    try:
        return json.loads(completed.stdout)
    except ValueError as e:
        raise WazuhError(1908, extra_message=str(e))


def _yaml_quoted(value: str) -> str:
    """`value` as a YAML double-quoted scalar, escaped as the converter writes it."""
    escaped = []
    for character in value:
        code = ord(character)
        if character in '\\"':
            escaped.append('\\' + character)
        elif code < 0x20 or code == 0x7f or 0x80 <= code <= 0x9f:
            escaped.append(f'\\x{code:02X}')
        elif code in (0x2028, 0x2029, 0xfeff, 0xfffe, 0xffff):
            escaped.append(f'\\u{code:04X}')
        else:
            escaped.append(character)
    return '"' + ''.join(escaped) + '"'


# A secret shorter than this is no value the schema accepts for one (the cluster key is 32 characters): its other
# copies are not masked, since replacing every occurrence of a few characters would garble the text.
_MIN_COPY_LENGTH = 8


def _value_at(document, pointer: str):
    """The value at JSON pointer `pointer` in `document`, or None when there is none."""
    for token in pointer.split('/')[1:]:
        token = token.replace('~1', '/').replace('~0', '~')
        if not isinstance(document, dict) or token not in document:
            return None
        document = document[token]
    return document


def _validation_problems(text: str) -> list:
    """Every problem `validate` reports in `text`, as (pointer, detail): the option's JSON pointer ('' for a problem
    with no option) and the line reduced as the loader's errors carry it."""
    completed = _run_cli_on_text(text, ['validate'])
    if completed.returncode not in (0, 1):
        _raise_dump_error(completed, 'the configuration text')
    prefix = "Invalid configuration at '"
    problems = []
    for line in (completed.stderr or completed.stdout).splitlines():
        start = line.find(prefix)
        if start != -1:
            subject = line[start + len(prefix):].split("': ", 1)[0]
            problems.append(('' if subject == '/' else subject, _reduce_error_line(line)))
    return problems


def _written_as_value(writing: str) -> bool:
    """Whether a scalar's writing is its value: plain on one line, or quoted with nothing to unescape."""
    if any(brk in writing for brk in ('\n', '\r', '\x85', '\u2028', '\u2029')):
        return False
    if writing[:1] == '"':
        return '\\' not in writing
    if writing[:1] == "'":
        return "''" not in writing[1:-1]
    return writing[:1] not in ('|', '>', '{', '[', '!', '&', '*')


def _refuse_unless_servable(text: str, located_values: list, error: WazuhError):
    """Raise WazuhError(1130) unless a text that does not validate can be served masked: every problem sits at a
    located secret (an empty key while editing, say), and each located secret is written as its value, so that its
    copies are found by their writing. Anything else may hold a secret no range covers (a `key:` under a mistyped
    section, a copy of an escaped key), so the caller gets the first problem that blocks it instead of the text."""
    located_pointers = [item['pointer'] for item in located_values]
    problems = _validation_problems(text)
    if not problems:
        raise error
    for pointer, detail in problems:
        if not any(pointer == located or pointer.startswith(located + '/') for located in located_pointers):
            raise WazuhError(1130, extra_message=detail)
    data = text.encode('utf-8')
    for item in located_values:
        if not _written_as_value(data[item['begin']:item['end']].decode('utf-8')):
            detail = next((detail for pointer, detail in problems if pointer == item['pointer']), problems[0][1])
            raise WazuhError(1130, extra_message=detail)


def mask_secrets(text: str, pointers: list, mask: str) -> str:
    """Replace each secret of `text` with `mask`: the value at its pointer, by its located range, and then every other
    copy of that value, comments included (comments are not values, so no range covers them). A copy is the value the
    text parses to, not its writing (a block scalar, escapes); a text that does not validate gives no parsed value, and
    the writing, unquoted, stands in for it, so such a text is served only as `_refuse_unless_servable` allows.

    Parameters
    ----------
    text : str
        Content of a whole configuration file.
    pointers : list
        JSON pointers of the secrets to hide.
    mask : str
        Replacement text.

    Raises
    ------
    WazuhError(1131), WazuhError(1908)
        As `locate_values`: the text cannot be located, so it is not served.
    WazuhError(1130)
        The text does not validate and may hold a secret no range covers (see `_refuse_unless_servable`), so it is not
        served.

    Returns
    -------
    str
        The text with every copy of each secret replaced; nothing else changes.
    """
    located_values = locate_values(text, pointers)
    try:
        document = load_manager_conf_text(text)
    except WazuhError as error:
        if error.code != 1130:
            raise
        _refuse_unless_servable(text, located_values, error)
        document = None
    if not located_values:
        return text
    data = text.encode('utf-8')
    quoted_mask = _yaml_quoted(mask).encode('utf-8')
    copies = set()
    for located in sorted(located_values, key=lambda item: item['begin'], reverse=True):
        value = _value_at(document, located['pointer'])
        if not isinstance(value, str):
            value = data[located['begin']:located['end']].decode('utf-8')
            if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
                value = value[1:-1]
        copies.add(value)
        begin, end = located['begin'], located['end']
        # An empty value's range is zero-width just after its colon: without a space the mask would join the key.
        separator = b' ' if begin == end and data[begin - 1:begin] == b':' else b''
        data = data[:begin] + separator + quoted_mask + data[end:]
    masked = data.decode('utf-8')
    for value in copies:
        if len(value) >= _MIN_COPY_LENGTH:
            masked = masked.replace(value, mask)
    return masked


def restore_masked_secret(text: str, pointer: str, value: str, mask: str) -> str:
    """Put `value` back at `pointer` when the caller sent it masked: only the scalar located at the pointer itself, and
    only when it is exactly the mask (quoted, as `mask_secrets` writes it). A mask anywhere else is ordinary text.

    Parameters
    ----------
    text : str
        Configuration text as sent by the caller.
    pointer : str
        JSON pointer of the secret.
    value : str
        Current value of the secret.
    mask : str
        The mask `mask_secrets` wrote.

    Raises
    ------
    WazuhError(1131), WazuhError(1908)
        As `locate_values`.

    Returns
    -------
    str
        The text, with the secret restored when it was masked at its own option.
    """
    located = locate_values(text, [pointer])
    if len(located) != 1:
        return text
    data = text.encode('utf-8')
    begin, end = located[0]['begin'], located[0]['end']
    if data[begin:end].decode('utf-8') not in (f'"{mask}"', f"'{mask}'"):
        return text
    return (data[:begin] + _yaml_quoted(value).encode('utf-8') + data[end:]).decode('utf-8')


@lru_cache(maxsize=4)
def _load_schema(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


# Where the schema lives in a repository checkout (WAZUH_PATH is then the repository root, see find_wazuh_path()).
_SOURCE_SCHEMA = os.path.join('src', 'shared_modules', 'manager_config', 'schema', 'wazuh-manager.schema.json')


_resolved_schema_paths = {}


def schema_path() -> str:
    """Path of the JSON Schema: the installed copy (etc/wazuh-manager.schema.json), or its source in a development checkout.

    The resolution is remembered per configured path: it happens once per process (usually at import time, through
    wazuh.manager), so patched `os.path.exists`/`open` in unit tests cannot redirect it afterwards.
    """
    configured = common.MANAGER_CONF_SCHEMA
    if configured not in _resolved_schema_paths:
        resolved = configured
        if not os.path.isfile(configured):
            source = os.path.join(common.WAZUH_PATH, _SOURCE_SCHEMA)
            if os.path.isfile(source):
                resolved = source
        _resolved_schema_paths[configured] = resolved
    return _resolved_schema_paths[configured]


def schema() -> dict:
    """The JSON Schema (draft-04) of the manager configuration (cached per resolved path)."""
    return _load_schema(schema_path())


def write_manager_conf(new_conf: str, conf_file: str = None):
    """Replace the manager configuration file atomically, keeping its owner and mode.

    Parameters
    ----------
    new_conf : str
        New file content (validated by the caller).
    conf_file : str
        File to replace. Default: common.MANAGER_CONF.

    Raises
    ------
    WazuhError(1126)
        The file could not be written.
    """
    conf_file = conf_file or common.MANAGER_CONF
    try:
        current = os.stat(conf_file) if os.path.exists(conf_file) else None
        permissions = (current.st_mode & 0o777) if current else 0o660
        # Only root may hand the file to another owner; the API daemon (wazuh-manager) keeps its own uid, the
        # group and the mode are what the other daemons need to read it.
        ownership = None
        if os.geteuid() == 0:
            ownership = (current.st_uid, current.st_gid) if current else (common.wazuh_uid(), common.wazuh_gid())

        fd, tmp_file = tempfile.mkstemp(prefix='wazuh-manager.yml.', dir=common.OSSEC_TMP_PATH)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(new_conf)
        safe_move(tmp_file, conf_file, ownership=ownership, permissions=permissions)
    except Exception as e:
        raise WazuhError(1126, extra_message=str(e))
