# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

# run test: python3 -m pytest tests/test_scripts.py -v

"""Tests for the manager preparation and agent cleanup scripts, and for how the scripts read the configuration.

prepare_manager.sh must never write a configuration the manager refuses (the enrollment cap is an
internal option, not an auth option), and cleanup_agents.sh must never fail quietly: a cleanup
that did not run leaves the previous fleet registered and the next enrollment fails. Both scripts
read options through the manager's own wazuh-manager-conf, as the manager resolves them.
"""
import http.server
import os
import subprocess
import sys
import threading

import pytest
import yaml

import fake_conf_cli

HERE = os.path.dirname(os.path.realpath(__file__))
ROOT = os.path.join(HERE, '..')
PREPARE = os.path.join(ROOT, 'prepare_manager.sh')
RUN_BENCHMARK = os.path.join(ROOT, 'run_benchmark.sh')
SCENARIO = 'real_first_connect_uds.json'
CLEANUP = os.path.join(ROOT, 'cleanup_agents.sh')

CONF = """remote:
  https:
    enabled: true
    port: 1517
auth:
  disabled: true
  max_agents: 50
cluster:
  name: "0o17"
"""


def _env(**extra):
    """A minimal environment: no inherited WAZUH_* value can satisfy what a test checks."""
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'PYTHON': sys.executable}
    env.update(extra)
    return env


def _prepare(tmp_path, *args, validate_rc=0):
    conf = tmp_path / 'wazuh-manager.yml'
    if not conf.exists():
        conf.write_text(CONF)
    home = tmp_path / 'home'
    fake_conf_cli.install(str(home), validate_rc=validate_rc)
    return subprocess.run(['bash', PREPARE, '--conf', str(conf), '--no-restart', '--no-mint', *args],
                          env=_env(WAZUH_MANAGER_HOME=str(home)), capture_output=True, text=True, timeout=60)


def _document(tmp_path):
    return yaml.safe_load((tmp_path / 'wazuh-manager.yml').read_text())


def test_prepare_never_writes_max_agents_into_the_configuration(tmp_path):
    options = tmp_path / 'internal-options.conf'
    options.write_text('# shipped comments\n')

    result = _prepare(tmp_path, '--internal-options', str(options), '--max-agents', '1000')

    assert result.returncode == 0, result.stderr
    auth = _document(tmp_path)['auth']
    # The stale option an earlier version wrote is gone, and no new one is added.
    assert auth == {'disabled': False, 'remote_enrollment': True}
    assert options.read_text() == '# shipped comments\nauthd.max_agents=1000\n'


def test_prepare_replaces_an_earlier_max_agents_internal_option(tmp_path):
    options = tmp_path / 'internal-options.conf'
    options.write_text('authd.max_agents=5\nauthd.purge_delay=0\n  authd.max_agents = 7\n')

    result = _prepare(tmp_path, '--internal-options', str(options), '--max-agents', '0')

    assert result.returncode == 0, result.stderr
    assert options.read_text() == 'authd.purge_delay=0\nauthd.max_agents=0\n'


def test_prepare_leaves_the_internal_options_alone_without_max_agents(tmp_path):
    options = tmp_path / 'internal-options.conf'
    options.write_text('authd.max_agents=5\n')

    result = _prepare(tmp_path, '--internal-options', str(options))

    assert result.returncode == 0, result.stderr
    assert options.read_text() == 'authd.max_agents=5\n'


@pytest.mark.parametrize('value', ['abc', '-1', '2147483648', '10k'])
def test_prepare_refuses_a_max_agents_authd_would_exit_on(tmp_path, value):
    options = tmp_path / 'internal-options.conf'
    options.write_text('')

    result = _prepare(tmp_path, '--internal-options', str(options), '--max-agents', value)

    assert result.returncode == 1
    assert '--max-agents must be an integer' in result.stderr
    # Refused before anything is written.
    assert (tmp_path / 'wazuh-manager.yml').read_text() == CONF
    assert options.read_text() == ''


def test_prepare_sets_the_rate_limits_and_keeps_strings_quoted(tmp_path):
    result = _prepare(tmp_path)

    assert result.returncode == 0, result.stderr
    document = _document(tmp_path)
    assert document['remote']['https'] == {'enabled': True, 'port': 1517, 'enroll_rate_limit': 0,
                                           'cacerts_rate_limit': 0}
    # A string the manager would read as a number if it were written plain stays a string.
    assert document['cluster'] == {'name': '0o17'}
    assert 'name: "0o17"' in (tmp_path / 'wazuh-manager.yml').read_text()


def test_prepare_creates_the_https_block(tmp_path):
    (tmp_path / 'wazuh-manager.yml').write_text('auth:\n  disabled: true\n')

    result = _prepare(tmp_path)

    assert result.returncode == 0, result.stderr
    assert _document(tmp_path)['remote'] == {'https': {'enroll_rate_limit': 0, 'cacerts_rate_limit': 0}}


def test_prepare_reads_plain_scalars_as_yaml_1_2_does(tmp_path):
    # PyYAML's YAML 1.1 rules would read 01514 as octal (844), yes as a boolean and 1:30 as 90.
    (tmp_path / 'wazuh-manager.yml').write_text(CONF + "  node_name: yes\n"
                                                "  port: 01514\n"
                                                "  bind_addr: 1:30\n")
    result = _prepare(tmp_path)

    assert result.returncode == 0, result.stderr
    text = (tmp_path / 'wazuh-manager.yml').read_text()
    assert 'node_name: "yes"' in text and 'port: 1514' in text and 'bind_addr: "1:30"' in text, text


def test_every_yaml_writer_carries_the_same_core_schema_loader_and_dumper():
    """The tooling's YAML writers run as standalone scripts (some inside containers), so each embeds the loader and
    the dumper; the dumper's docstring may differ, its methods may not."""
    repo = os.path.join(ROOT, '..', '..')
    writers = ['tools/manager_benchmark/prepare_manager.sh', 'tools/devContainer/e2e/init.sh',
               'tools/devContainer/e2e/cluster/node/entrypoint.sh', 'tools/devContainer/e2e/cluster/setup-master.sh',
               'api/tools/env/wazuh-manager/entrypoint.sh', 'api/test/integration/env/tools/merge_manager_conf.py',
               'src/remoted/remoted_module/tools/load_balancer/base/manager/entrypoint.sh']
    loaders, dumpers = set(), set()
    for writer in writers:
        text = open(os.path.join(repo, writer)).read()
        assert 'safe_load' not in text, writer
        start = text.index('class YamlCore(yaml.SafeLoader):')
        end = text.index('YamlCore.add_constructor("tag:yaml.org,2002:int", _core_int)\n', start)
        loaders.add(text[start:end])
        start = text.index('    def represent_str(self, data):', text.index('class QuotedStrings(yaml.SafeDumper):'))
        end = text.index('QuotedStrings.add_representer(dict, QuotedStrings.represent_dict)\n', start)
        dumpers.add(text[start:end])
    assert len(loaders) == 1
    assert len(dumpers) == 1


INIT = os.path.join(ROOT, '..', 'devContainer', 'e2e', 'init.sh')
INIT_CONF = '# the operator\'s note\nremote:\n  legacy:\n    local_ip: "127.0.0.1"\n'


def _init_conf_edit(tmp_path, validate_rc=0):
    """init.sh's conf_edit() on its own (the script around it installs certificates and drives Docker), called as
    init.sh calls it: behind `||`, so errexit is off inside the function."""
    home = tmp_path / 'home'
    log = fake_conf_cli.install(str(home), validate_rc=validate_rc)
    conf = tmp_path / 'wazuh-manager.yml'
    conf.write_text(INIT_CONF)
    script = (f'set -euo pipefail; eval "$(sed -n \'/^function conf_edit() {{/,/^}}/p\' {INIT})"; '
              f'CONF_PYTHON={sys.executable}; CONF_TOOL={home}/bin/wazuh-manager-conf; '
              'rc=0; conf_edit "$CONF" "$EDIT" || rc=$?; echo "rc=$rc"')
    result = subprocess.run(['bash', '-c', script],
                            env=_env(CONF=str(conf), EDIT='doc["remote"]["legacy"]["local_ip"] = "0.0.0.0"'),
                            capture_output=True, text=True, timeout=30)
    return result, conf, open(log).read().splitlines() if os.path.exists(log) else []


def test_init_conf_edit_publishes_a_validated_edit_and_keeps_the_original(tmp_path):
    result, conf, calls = _init_conf_edit(tmp_path)

    assert result.stdout == 'rc=0\n', result.stderr
    assert yaml.safe_load(conf.read_text())['remote']['legacy']['local_ip'] == '0.0.0.0'
    assert (tmp_path / 'wazuh-manager.yml.bak').read_text() == INIT_CONF
    assert not (tmp_path / 'wazuh-manager.yml.new').exists()
    assert calls == [f'-f {conf}.new validate']


def test_init_conf_edit_leaves_the_file_alone_when_validation_refuses_the_edit(tmp_path):
    result, conf, _ = _init_conf_edit(tmp_path, validate_rc=1)

    assert result.stdout == 'rc=1\n'
    assert 'does not validate' in result.stderr, result.stderr
    assert conf.read_text() == INIT_CONF
    assert not (tmp_path / 'wazuh-manager.yml.bak').exists()
    assert not (tmp_path / 'wazuh-manager.yml.new').exists()


def test_init_conf_edit_leaves_the_file_alone_when_the_backup_cannot_be_written(tmp_path):
    """The comments of the file live only in the backup, so an edit that cannot keep one is not published."""
    (tmp_path / 'wazuh-manager.yml.bak').symlink_to(tmp_path / 'missing' / 'wazuh-manager.yml.bak')

    result, conf, _ = _init_conf_edit(tmp_path)

    assert result.stdout == 'rc=1\n'
    assert 'could not keep the original' in result.stderr, result.stderr
    assert conf.read_text() == INIT_CONF
    assert not (tmp_path / 'wazuh-manager.yml.new').exists()


def _prepare_mint(tmp_path, values):
    """prepare_manager.sh up to the mint, with no certificate on disk: it stops naming the listener certificate it
    resolved, before anything is minted."""
    conf = tmp_path / 'wazuh-manager.yml'
    conf.write_text(CONF)
    home = tmp_path / 'home'
    log = fake_conf_cli.install(str(home), values=values)
    result = subprocess.run(['bash', PREPARE, '--conf', str(conf), '--no-restart'],
                            env=_env(WAZUH_MANAGER_HOME=str(home), AB_CONF_DIR=str(tmp_path / 'etc')),
                            capture_output=True, text=True, timeout=60)
    return result, open(log).read().splitlines()


@pytest.mark.parametrize('configured, expected', [
    ('/etc/wazuh-manager/certs/custom.pem', '/etc/wazuh-manager/certs/custom.pem'),
    ('certs/custom.pem', '{home}/certs/custom.pem'),  # relative to the home
    (None, '{etc}/certs/remoted.pem'),               # the tool answers nothing: the default pair
])
def test_prepare_reads_the_listener_certificate_from_the_configuration(tmp_path, configured, expected):
    values = {} if configured is None else {'remote.https.certificate': configured}

    result, calls = _prepare_mint(tmp_path, values)

    expected = expected.format(home=tmp_path / 'home', etc=tmp_path / 'etc')
    assert result.returncode == 1
    assert f'could not read an address from the listener certificate {expected}.' in result.stderr, result.stderr
    assert f'-f {tmp_path}/wazuh-manager.yml -H {tmp_path}/home --skip-file-checks get remote.https.certificate' \
        in calls


def _conf_value(tmp_path, key, values):
    """run_benchmark.sh's conf_value on its own: the script that calls it goes on to build and run the sender."""
    log = fake_conf_cli.install(str(tmp_path / 'home'), values=values)
    conf = tmp_path / 'wazuh-manager.yml'
    conf.write_text('cluster: {}\n')
    script = (f'set -euo pipefail; eval "$(sed -n \'/^conf_value() {{/,/^}}/p\' {RUN_BENCHMARK})"; '
              f'MANAGER_CONF={conf}; value="$(conf_value {key})"; echo "rc=$? value=$value"')
    result = subprocess.run(['bash', '-c', script], env=_env(WAZUH_MANAGER_HOME=str(tmp_path / 'home')),
                            capture_output=True, text=True, timeout=30)
    return result, open(log).read().splitlines()


def test_run_benchmark_reads_an_option_as_the_manager_resolves_it(tmp_path):
    result, calls = _conf_value(tmp_path, 'remote.https.global_prefix',
                                {'remote.https.global_prefix': '/wazuh-manager/'})

    assert result.stdout == 'rc=0 value=/wazuh-manager/\n', result.stderr
    assert calls == [f'-f {tmp_path}/wazuh-manager.yml --skip-file-checks get remote.https.global_prefix']


def test_run_benchmark_reads_nothing_from_a_configuration_the_tool_refuses(tmp_path):
    """A refused file, or an option without a value, is "not detected", never an error of the reader."""
    result, _ = _conf_value(tmp_path, 'cluster.name', {})

    assert result.stdout == 'rc=0 value=\n', result.stderr


def test_run_benchmark_stops_when_the_cluster_name_cannot_be_read(tmp_path):
    """Without --cluster and with a configuration the tool refuses, the run stops before anything is built or sent."""
    home = tmp_path / 'home'
    log = fake_conf_cli.install(str(home), values={})
    conf = tmp_path / 'wazuh-manager.yml'
    conf.write_text('cluster: {}\n')

    result = subprocess.run(['bash', RUN_BENCHMARK, '--scenario', os.path.join(ROOT, 'scenarios', SCENARIO),
                             '--conf', str(conf)],
                            env=_env(WAZUH_MANAGER_HOME=str(home)), capture_output=True, text=True, timeout=60)

    assert result.returncode == 1
    assert 'could not determine the cluster name' in result.stderr, result.stderr
    assert open(log).read().splitlines() == [f'-f {conf} --skip-file-checks get cluster.name']


def test_prepare_keeps_the_rate_limits_when_asked(tmp_path):
    result = _prepare(tmp_path, '--keep-rate-limits', '--open-1515')

    assert result.returncode == 0, result.stderr
    document = _document(tmp_path)
    assert document['remote']['https'] == {'enabled': True, 'port': 1517}
    assert document['auth']['use_password'] is False


def test_prepare_validates_the_new_file_before_publishing(tmp_path):
    result = _prepare(tmp_path)

    assert result.returncode == 0, result.stderr
    calls = (tmp_path / 'home' / 'wazuh-manager-conf.log').read_text().splitlines()
    assert calls == [f'-f {tmp_path}/wazuh-manager.yml.new -H {tmp_path}/home validate']
    assert (tmp_path / 'wazuh-manager.yml.bak').read_text() == CONF
    assert not (tmp_path / 'wazuh-manager.yml.new').exists()


def test_prepare_does_not_publish_a_configuration_that_fails_validation(tmp_path):
    result = _prepare(tmp_path, validate_rc=1)

    assert result.returncode == 1
    assert 'does not validate' in result.stderr
    assert (tmp_path / 'wazuh-manager.yml').read_text() == CONF
    assert not (tmp_path / 'wazuh-manager.yml.new').exists()
    assert not (tmp_path / 'wazuh-manager.yml.bak').exists()


def test_prepare_refuses_a_configuration_that_is_not_a_mapping(tmp_path):
    (tmp_path / 'wazuh-manager.yml').write_text('- auth\n')

    result = _prepare(tmp_path)

    assert result.returncode == 2
    assert 'not a YAML mapping' in result.stderr
    assert (tmp_path / 'wazuh-manager.yml').read_text() == '- auth\n'


def _unused_port():
    import socket
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _cleanup(**extra):
    return subprocess.run(['bash', CLEANUP], env=_env(**extra), capture_output=True, text=True,
                          timeout=60)


def test_cleanup_has_no_default_password():
    # Pointed at a closed port, so even a host whose published credentials.env is readable
    # (a root shell on an installed manager) never reaches a real API from this test.
    result = _cleanup(WAZUH_API_URL=f'http://127.0.0.1:{_unused_port()}')

    assert result.returncode == 1
    assert ('no Server API password' in result.stderr) or ('not reachable' in result.stderr)
    assert 'No agents to remove' not in result.stdout


def test_cleanup_reports_an_unreachable_api():
    result = _cleanup(WAZUH_API_PASS='x', WAZUH_API_URL=f'http://127.0.0.1:{_unused_port()}')

    assert result.returncode == 1
    assert 'is not reachable' in result.stderr


@pytest.fixture
def refusing_api():
    """An API that answers every authentication with 401."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = b'{"title": "Unauthorized", "detail": "Invalid credentials"}'
            self.send_response(401)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f'http://127.0.0.1:{server.server_address[1]}'
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize('variable', ['WAZUH_API_PASS', 'WAZUH_MANAGER_API_PASSWORD'])
def test_cleanup_reports_a_refused_password(refusing_api, variable):
    result = _cleanup(WAZUH_API_URL=refusing_api, **{variable: 'wrong'})

    assert result.returncode == 1
    assert 'HTTP 401' in result.stderr
    assert 'WAZUH_MANAGER_API_PASSWORD' in result.stderr
