# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

SPEC_PATH = Path(__file__).resolve().parents[1] / 'spec' / 'spec.yaml'


@pytest.fixture(scope='module')
def schemas():
    return yaml.safe_load(SPEC_PATH.read_text(encoding='utf-8'))['components']['schemas']


def test_agent_summary_status_models_are_distinct(schemas):
    """An inline AgentsSummary.status generates the same model name as AgentsSummaryStatus."""
    status = schemas['AgentsSummary']['properties']['status']
    assert '$ref' in status
    counts = status['$ref'].split('/')[-1]
    assert counts != 'AgentsSummaryStatus'
    counters = schemas[counts]['properties']
    assert set(counters) == {'active', 'disconnected', 'never_connected', 'pending'}
    for counter in counters.values():
        assert counter['type'] == 'integer'
        assert counter['format'] == 'int32'
    assert 'connection' in schemas['AgentsSummaryStatus']['properties']


def test_api_error_uses_named_dapi_errors(schemas):
    """An inline map prevents openapi-python-client from generating the shared 403 model."""
    errors = schemas['ApiError']['properties']['dapi_errors']
    assert errors == {'$ref': '#/components/schemas/DapiErrors'}
    entry = schemas['DapiErrors']['additionalProperties']
    assert entry['type'] == 'object'
    assert entry['properties'] == {
        'error': {'type': 'string'},
        'logfile': {'type': 'string', 'format': 'path'},
    }


def test_generated_agent_summary_responses(tmp_path, monkeypatch):
    """Run in a separate environment with pytest, PyYAML and openapi-python-client==0.30.0."""
    pytest.importorskip('openapi_python_client', minversion='0.30.0')
    import httpx2

    config = tmp_path / 'config.yaml'
    config.write_text('post_hooks: []\n', encoding='utf-8')
    output = tmp_path / 'client'
    subprocess.run([sys.executable, '-m', 'openapi_python_client', 'generate', '--path', str(SPEC_PATH),
                    '--config', str(config), '--output-path', str(output)], cwd=tmp_path, check=True)
    monkeypatch.syspath_prepend(str(output))
    from wazuh_api_rest_client.api.agents import (
        api_controllers_agent_controller_get_agent_summary_status as status,
    )
    from wazuh_api_rest_client.api.agents import (
        api_controllers_agent_controller_get_agents_summary as summary,
    )

    counts = {'active': 2, 'disconnected': 1, 'never_connected': 0, 'pending': 0}
    error = {'title': 'Forbidden', 'detail': 'Example',
             'dapi_errors': {'node1': {'error': 'Example', 'logfile': 'example.log'}}}
    client = SimpleNamespace(raise_on_unexpected_status=True)
    for endpoint, data in [(summary, {'status': counts, 'os': {'linux': 3}, 'groups': {'default': 3}}),
                           (status, {'connection': {**counts, 'total': 3}})]:
        for code, body in [(200, {'error': 0, 'data': data}), (403, error)]:
            response = httpx2.Response(code, json=body)
            parsed = endpoint._parse_response(client=client, response=response)
            assert parsed.to_dict() == body
            if code == 403:
                assert parsed.dapi_errors['node1'].error == 'Example'
                assert parsed.dapi_errors['node1'].logfile == 'example.log'
            elif endpoint is summary:
                assert parsed.data.status.active == counts['active']
            else:
                assert parsed.data.connection.total == 3
