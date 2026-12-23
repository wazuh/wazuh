# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

"""Tests for wazuh.core.manager_conf: the consumer of bin/wazuh-manager-conf.

The unit cases mock the CLI (subprocess.run); one parity case runs the real binary of a repository
build (src/build/bin) against the fixture and compares with the frozen effective document.
"""

import json
import os
import stat
import subprocess
from unittest.mock import patch

import pytest

from wazuh.core import common
from wazuh.core import manager_conf
from wazuh.core.exception import WazuhError

TEST_DATA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'configuration')
FIXTURE = os.path.join(TEST_DATA_PATH, 'wazuh-manager.yml')
EFFECTIVE = os.path.join(TEST_DATA_PATH, 'wazuh-manager.effective.json')
REAL_CLI = os.path.join(common.WAZUH_PATH, 'src', 'build', 'bin', 'wazuh-manager-conf')


def _completed(returncode: int, stdout: str = '', stderr: str = '') -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def test_load_manager_conf_returns_the_effective_document():
    """load_manager_conf() is `dump` of the CLI: same JSON, --skip-file-checks like the daemons' loader."""
    with open(EFFECTIVE) as f:
        effective_text = f.read()

    with patch('wazuh.core.manager_conf.subprocess.run', return_value=_completed(0, stdout=effective_text)) as run:
        document = manager_conf.load_manager_conf()

    assert document == json.loads(effective_text)
    argv = run.call_args.args[0]
    assert argv[0] == manager_conf.cli_path()
    assert argv[1:] == ['-H', common.WAZUH_PATH, '-f', common.MANAGER_CONF, '--skip-file-checks', 'dump']


def test_load_manager_conf_missing_file_is_1101():
    stderr = "(1239): Configuration file not found: 'etc/wazuh-manager.yml'.\n"
    with patch('wazuh.core.manager_conf.subprocess.run', return_value=_completed(1, stderr=stderr)):
        with pytest.raises(WazuhError, match='.* 1101 .*'):
            manager_conf.load_manager_conf()


def test_load_manager_conf_syntax_error_is_1131():
    # The real CLI renders a structural error with the bare root '/' as the subject (no pointer,
    # no file path) -- reportInvalid() defaults the empty pointer to "/".
    stderr = ("(1244): Invalid configuration at '/': invalid YAML: line 2, column 1: did not find expected node "
              "content (while parsing a flow node).\n")
    with patch('wazuh.core.manager_conf.subprocess.run', return_value=_completed(1, stderr=stderr)):
        with pytest.raises(WazuhError, match='.* 1131 .*') as exc:
            manager_conf.load_manager_conf()
    assert 'line 2' in exc.value.message
    # The meaningless '/' subject is dropped, not kept as a fake pointer prefix.
    assert '/: ' not in exc.value.message


def test_load_manager_conf_schema_error_is_1130_with_the_pointer():
    stderr = ("(1244): Invalid configuration at '/auth/use_password': wrong value type "
              "(does not satisfy 'type'); booleans are true/false [schema /properties/auth/properties/use_password].\n")
    with patch('wazuh.core.manager_conf.subprocess.run', return_value=_completed(1, stderr=stderr)):
        with pytest.raises(WazuhError, match='.* 1130 .*') as exc:
            manager_conf.load_manager_conf()
    assert '/auth/use_password: ' in exc.value.message  # the pointer is kept, the boilerplate prefix is not
    assert 'Invalid configuration at' not in exc.value.message


@pytest.mark.parametrize('problem', [OSError('no such file'), subprocess.TimeoutExpired(cmd='x', timeout=30)])
def test_load_manager_conf_cli_unavailable_is_1908(problem):
    with patch('wazuh.core.manager_conf.subprocess.run', side_effect=problem):
        with pytest.raises(WazuhError, match='.* 1908 .*'):
            manager_conf.load_manager_conf()


def test_load_manager_conf_unexpected_exit_is_1908():
    with patch('wazuh.core.manager_conf.subprocess.run', return_value=_completed(2, stderr='key not set')):
        with pytest.raises(WazuhError, match='.* 1908 .*'):
            manager_conf.load_manager_conf()


def test_load_manager_conf_text_runs_the_cli_on_a_temporary_file(tmp_path):
    """The uploaded text reaches the CLI through a temporary file that never survives the call."""
    seen = {}

    def fake_run(argv, **_):
        tmp_file = argv[argv.index('-f') + 1]
        with open(tmp_file) as f:
            seen['text'] = f.read()
        seen['file'] = tmp_file
        return _completed(0, stdout='{"cluster": {"name": "wazuh"}}')

    with patch('wazuh.core.common.OSSEC_TMP_PATH', new=str(tmp_path)), \
            patch('wazuh.core.manager_conf.subprocess.run', side_effect=fake_run):
        document = manager_conf.load_manager_conf_text('cluster:\n  name: "wazuh"\n')

    assert document == {'cluster': {'name': 'wazuh'}}
    assert seen['text'] == 'cluster:\n  name: "wazuh"\n'
    assert not os.path.exists(seen['file'])


def test_load_manager_conf_text_schema_error_is_1130(tmp_path):
    stderr = "(1244): Invalid configuration at '/remote/connection': unknown option (does not satisfy 'additionalProperties') [schema /properties/remote].\n"
    with patch('wazuh.core.common.OSSEC_TMP_PATH', new=str(tmp_path)), \
            patch('wazuh.core.manager_conf.subprocess.run', return_value=_completed(1, stderr=stderr)):
        with pytest.raises(WazuhError, match='.* 1130 .*') as exc:
            manager_conf.load_manager_conf_text('remote:\n  connection: "secure"\n')
    assert '/remote/connection: unknown option' in exc.value.message
    assert [p for p in tmp_path.iterdir()] == []


@pytest.mark.skipif(not os.path.isfile(REAL_CLI), reason='src/build/bin/wazuh-manager-conf not built')
def test_parity_with_the_real_cli():
    """The wrapper returns exactly what the built CLI prints for the fixture (frozen in the effective file)."""
    with patch('wazuh.core.manager_conf.cli_path', return_value=REAL_CLI):
        document = manager_conf.load_manager_conf(FIXTURE)

    with open(EFFECTIVE) as f:
        assert document == json.load(f)


# ---------------------------------------------------------------------------
# Value ranges, masking and restoring of secrets, against the real CLI
# ---------------------------------------------------------------------------

_KEY = 'c98b62a9b6169ac5f67dae55ae4a9088'
_OTHER_KEY = 'fedcba9876543210fedcba9876543210'
_needs_cli = pytest.mark.skipif(not os.path.isfile(REAL_CLI), reason='src/build/bin/wazuh-manager-conf not built')


@pytest.fixture
def real_cli(tmp_path):
    with patch('wazuh.core.manager_conf.cli_path', return_value=REAL_CLI), \
            patch('wazuh.core.common.OSSEC_TMP_PATH', new=str(tmp_path)):
        yield tmp_path


@_needs_cli
def test_locate_values_reports_byte_ranges(real_cli):
    """Offsets are into the UTF-8 bytes, so text before the value with multi-byte characters does not shift them."""
    text = f'cluster:\n  name: "nodo-ñandú"\n  key: "{_KEY}"\n'

    located = manager_conf.locate_values(text, ['/cluster/key', '/cluster/absent'])

    assert [item['pointer'] for item in located] == ['/cluster/key']
    assert text.encode('utf-8')[located[0]['begin']:located[0]['end']] == f'"{_KEY}"'.encode('utf-8')
    assert list(real_cli.iterdir()) == []


@_needs_cli
def test_locate_values_syntax_error_is_1131(real_cli):
    with pytest.raises(WazuhError, match='.* 1131 .*'):
        manager_conf.locate_values('cluster:\n  name: [\n', ['/cluster/key'])


def test_locate_values_cli_unavailable_is_1908(tmp_path):
    with patch('wazuh.core.common.OSSEC_TMP_PATH', new=str(tmp_path)), \
            patch('wazuh.core.manager_conf.subprocess.run', side_effect=OSError('no such file')):
        with pytest.raises(WazuhError, match='.* 1908 .*'):
            manager_conf.locate_values('cluster: {}\n', ['/cluster/key'])


@pytest.mark.parametrize('call', [lambda: manager_conf.locate_values('cluster: {}\n', ['/cluster/key']),
                                  lambda: manager_conf.load_manager_conf_text('cluster: {}\n')])
def test_text_commands_without_a_usable_tmp_dir_are_1908(tmp_path, call):
    """The temporary file the CLI reads cannot be created: the same error as a CLI that cannot run, not an OSError."""
    with patch('wazuh.core.common.OSSEC_TMP_PATH', new=str(tmp_path / 'missing')), \
            patch('wazuh.core.manager_conf.subprocess.run') as run:
        with pytest.raises(WazuhError, match='.* 1908 .*'):
            call()
    run.assert_not_called()


def test_text_commands_temporary_file_not_written_is_1908(tmp_path):
    """A temporary file that cannot be written (a full tmp/) is the same error, and the file is not left behind."""
    with patch('wazuh.core.common.OSSEC_TMP_PATH', new=str(tmp_path)), \
            patch('wazuh.core.manager_conf.os.fdopen', side_effect=OSError(28, 'No space left on device')):
        with pytest.raises(WazuhError, match='.* 1908 .*'):
            manager_conf.load_manager_conf_text('cluster: {}\n')
    assert list(tmp_path.iterdir()) == []


@_needs_cli
@pytest.mark.parametrize('written', [f'"{_KEY}"', f"'{_KEY}'", _KEY])
def test_mask_secrets_masks_the_value_and_every_copy(real_cli, written):
    """The value at the pointer becomes the quoted mask, whatever its style; a copy in a comment or in another option
    becomes the mask too; nothing else changes."""
    text = (f'cluster:\n  # previous key: {_KEY}\n  name: "{_KEY}-node"\n  key: {written}\n  port: 1516\n'
            'indexer:\n  hosts: ["https://127.0.0.1:9200"]\n')

    masked = manager_conf.mask_secrets(text, ['/cluster/key'], '*****')

    assert _KEY not in masked
    assert masked == ('cluster:\n  # previous key: *****\n  name: "*****-node"\n  key: "*****"\n  port: 1516\n'
                      'indexer:\n  hosts: ["https://127.0.0.1:9200"]\n')


@_needs_cli
@pytest.mark.parametrize('written', [f'|-\n    {_KEY}', f'"\\x{ord(_KEY[0]):02X}{_KEY[1:]}"'])
def test_mask_secrets_masks_the_copies_of_the_value_not_of_its_writing(real_cli, written):
    """A key written as a block scalar or with escapes: its copies are those of the value it parses to."""
    indexer = 'indexer:\n  hosts: ["https://127.0.0.1:9200"]\n'
    text = f'cluster:\n  # previous key: {_KEY}\n  key: {written}\n  port: 1516\n' + indexer

    masked = manager_conf.mask_secrets(text, ['/cluster/key'], '*****')

    assert masked == 'cluster:\n  # previous key: *****\n  key: "*****"\n  port: 1516\n' + indexer


@_needs_cli
def test_mask_secrets_flow_style(real_cli):
    indexer = 'indexer:\n  hosts: ["https://127.0.0.1:9200"]\n'
    masked = manager_conf.mask_secrets(f'cluster: {{name: "wazuh", key: "{_KEY}"}}\n' + indexer, ['/cluster/key'],
                                       '*****')

    assert masked == 'cluster: {name: "wazuh", key: "*****"}\n' + indexer


@_needs_cli
@pytest.mark.parametrize('text, expected', [
    ('cluster:\n  name: "wazuh"\n  key:\n  port: 1516\n', 'cluster:\n  name: "wazuh"\n  key: "*****"\n  port: 1516\n'),
    ('cluster:\n  key:  # set later\n', 'cluster:\n  key: "*****"  # set later\n'),
    ('cluster: {name: "wazuh", key: }\n', 'cluster: {name: "wazuh", key: "*****"}\n'),
])
def test_mask_secrets_empty_value(real_cli, text, expected):
    """An empty value has a zero-width range: the mask written there is still the option's value, and the text still
    reads. The empty key is the text's only problem, and it sits at the secret, so the text is served."""
    indexer = 'indexer:\n  hosts: ["https://127.0.0.1:9200"]\n'
    masked = manager_conf.mask_secrets(text + indexer, ['/cluster/key'], '*****')

    assert masked == expected + indexer
    located = manager_conf.locate_values(masked, ['/cluster/key'])
    assert [masked.encode('utf-8')[item['begin']:item['end']] for item in located] == [b'"*****"']


@_needs_cli
def test_mask_secrets_valid_text_without_the_secret(real_cli):
    """A text that validates and has nothing at the pointer is returned as it is."""
    text = f'cluster:\n  key: "{_KEY}"\nindexer:\n  hosts: ["https://127.0.0.1:9200"]\n'

    assert manager_conf.mask_secrets(text, ['/remote/https/certificate'], '*****') == text


@_needs_cli
@pytest.mark.parametrize('text, reason', [
    (f'key: "{_KEY}"\ncluster:\n  name: "wazuh"\nindexer:\n  hosts: ["https://127.0.0.1:9200"]\n',
     '/key: unknown option'),
    (f'cluster:\n  name: "wazuh"\nindexer:\n  key: "{_KEY}"\n  hosts: ["https://127.0.0.1:9200"]\n',
     '/cluster: missing mandatory option'),
    # The key at its option is located, but a second one under a mistyped section or an unknown option is not.
    (f'cluster:\n  name: "wazuh"\n  key: "{_KEY}"\nclusterr:\n  key: "{_OTHER_KEY}"\n'
     'indexer:\n  hosts: ["https://127.0.0.1:9200"]\n', '/clusterr: unknown option'),
    (f'cluster:\n  name: "wazuh"\n  key: "{_KEY}"\n  extra:\n    key: "{_OTHER_KEY}"\n'
     'indexer:\n  hosts: ["https://127.0.0.1:9200"]\n', '/cluster/extra: unknown option'),
    # The reason given is the problem away from the secret, not the empty key the text also has.
    (f'cluster:\n  name: "wazuh"\n  key:\nclusterr:\n  key: "{_OTHER_KEY}"\n'
     'indexer:\n  hosts: ["https://127.0.0.1:9200"]\n', '/clusterr: unknown option'),
    # A problem with no option, such as a missing section, can be anywhere in the text.
    (f'cluster:\n  name: "wazuh"\n  key: "{_KEY}"\n', 'missing mandatory option'),
])
def test_mask_secrets_misplaced_secret_is_refused(real_cli, text, reason):
    """A key written outside its option is found at no pointer, so nothing would mask it: a text that does not validate
    is served only when every problem sits at a located secret, and refused with the first other problem instead."""
    with pytest.raises(WazuhError, match=f'1130 .*{reason}'):
        manager_conf.mask_secrets(text, ['/cluster/key'], '*****')


@_needs_cli
@pytest.mark.parametrize('written', [f'"\\x{ord(_KEY[0]):02X}{_KEY[1:-1]}"', f'|-\n    {_KEY[:-1]}',
                                     f"'{_KEY[:-1]}'''"])
def test_mask_secrets_invalid_secret_not_written_as_its_value_is_refused(real_cli, written):
    """An invalid key written with escapes or as a block scalar has no parsed value to find its copies by, and its
    writing is not that value: a copy written as is would be served, so the text is refused at the key."""
    text = (f'cluster:\n  # previous key: {_KEY[:-1]}\n  key: {written}\n'
            'indexer:\n  hosts: ["https://127.0.0.1:9200"]\n')

    with pytest.raises(WazuhError, match='1130 .*/cluster/key: '):
        manager_conf.mask_secrets(text, ['/cluster/key'], '*****')


@_needs_cli
def test_mask_secrets_unreadable_text_is_refused(real_cli):
    """Text the loader cannot locate is never returned, masked or not."""
    with pytest.raises(WazuhError, match='.* 1131 .*'):
        manager_conf.mask_secrets(f'cluster:\n  key: "{_KEY}"\n  name: [\n', ['/cluster/key'], '*****')


@_needs_cli
@pytest.mark.parametrize('sent, expected', [
    # What GET served comes back unchanged: the key is put back, byte for byte.
    ('cluster:\n  key: "*****"\n', f'cluster:\n  key: "{_KEY}"\n'),
    ("cluster:\n  key: '*****'\n", f'cluster:\n  key: "{_KEY}"\n'),
    # Anything else at the option, even close to the mask, is the caller's value.
    ('cluster:\n  key: "d4f1e0a57c2b9368a1e4f7c0b2d85e19"\n', 'cluster:\n  key: "d4f1e0a57c2b9368a1e4f7c0b2d85e19"\n'),
    ('cluster:\n  key: "****"\n', 'cluster:\n  key: "****"\n'),
    ('cluster:\n  key: "*****x"\n', 'cluster:\n  key: "*****x"\n'),
    # A mask elsewhere stays text: in a comment, at another option, or with no key option at all.
    ('cluster:\n  # key: "*****"\n  name: "*****"\n', 'cluster:\n  # key: "*****"\n  name: "*****"\n'),
])
def test_restore_masked_secret(real_cli, sent, expected):
    assert manager_conf.restore_masked_secret(sent, '/cluster/key', _KEY, '*****') == expected


@_needs_cli
def test_masking_round_trip(real_cli):
    """GET (masked) then PUT of the same text restores the file exactly, comments aside (they keep the mask)."""
    original = f'cluster:\n  name: "wazuh"\n  key: "{_KEY}"\nindexer:\n  hosts: ["https://127.0.0.1:9200"]\n'

    masked = manager_conf.mask_secrets(original, ['/cluster/key'], '*****')

    assert manager_conf.restore_masked_secret(masked, '/cluster/key', _KEY, '*****') == original


def _with_bom(text: str) -> str:
    return '\ufeff' + text


def _with_crlf(text: str) -> str:
    return text.replace('\n', '\r\n')


@_needs_cli
@pytest.mark.parametrize('variant', [
    pytest.param(lambda text: text, id='lf'),
    pytest.param(_with_bom, id='byte-order-mark'),
    pytest.param(_with_crlf, id='crlf'),
    pytest.param(lambda text: _with_bom(_with_crlf(text)), id='byte-order-mark-and-crlf'),
])
def test_masking_round_trip_with_bom_crlf_and_multibyte_text(real_cli, variant):
    """The ranges are byte offsets into the text as written: a byte order mark, CRLF line ends and multi-byte
    characters before the key shift nothing, and only the bytes of the key and of its copies change."""
    indexer = 'indexer:\n  hosts: ["https://127.0.0.1:9200"]\n'
    template = 'cluster:\n  name: "ñandú-🛡"\n  # previous key: {} — ✓\n  key: "{}"\n  nodes: ["añil"]\n' + indexer
    original = variant(template.format(_KEY, _KEY))

    masked = manager_conf.mask_secrets(original, ['/cluster/key'], '*****')

    assert masked == variant(template.format('*****', '*****'))
    # The comment keeps the mask; the option gets the key back.
    assert manager_conf.restore_masked_secret(masked, '/cluster/key', _KEY, '*****') == \
        variant(template.format('*****', _KEY))


def test_write_manager_conf_is_atomic(tmp_path):
    target = tmp_path / 'wazuh-manager.yml'
    target.write_text('cluster: {}\n')
    os.chmod(target, 0o660)

    new_text = 'cluster:\n  key: "9d273b53510fef702b54a92e9cffc82e"\n'
    with patch('wazuh.core.common.OSSEC_TMP_PATH', new=str(tmp_path)):
        manager_conf.write_manager_conf(new_text, str(target))

    assert target.read_text() == new_text
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o660
    assert [p.name for p in tmp_path.iterdir()] == ['wazuh-manager.yml']  # no temporary file left behind


def test_write_manager_conf_failure_is_1126(tmp_path):
    with patch('wazuh.core.common.OSSEC_TMP_PATH', new=str(tmp_path)), \
            patch('wazuh.core.manager_conf.safe_move', side_effect=OSError('disk full')):
        with pytest.raises(WazuhError, match='.* 1126 .*'):
            manager_conf.write_manager_conf('cluster: {}\n', str(tmp_path / 'wazuh-manager.yml'))


def test_schema_path_falls_back_to_the_repository_source():
    """Without the installed copy, the schema comes from src/shared_modules (a development checkout)."""
    manager_conf._resolved_schema_paths.clear()
    try:
        with patch('wazuh.core.common.MANAGER_CONF_SCHEMA', new='/nonexistent/wazuh-manager.schema.json'):
            resolved = manager_conf.schema_path()
            assert resolved.endswith(os.path.join('schema', 'wazuh-manager.schema.json'))
            assert os.path.isfile(resolved)
            assert 'properties' in manager_conf.schema()
    finally:
        manager_conf._resolved_schema_paths.clear()
