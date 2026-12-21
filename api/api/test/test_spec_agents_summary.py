# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

from pathlib import Path

import pytest
import yaml


@pytest.fixture(scope='module')
def schemas():
    spec_path = Path(__file__).resolve().parents[1] / 'spec' / 'spec.yaml'
    return yaml.safe_load(spec_path.read_text(encoding='utf-8'))['components']['schemas']


def test_agent_summary_status_models_are_distinct(schemas):
    """An inline AgentsSummary.status generates the same model name as AgentsSummaryStatus."""
    status = schemas['AgentsSummary']['properties']['status']
    assert '$ref' in status
    counts = status['$ref'].split('/')[-1]
    assert counts != 'AgentsSummaryStatus'
    assert set(schemas[counts]['properties']) == {'active', 'disconnected', 'never_connected', 'pending'}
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
