# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

from pathlib import Path

import yaml


def test_agent_summary_status_models_are_distinct():
    """An inline AgentsSummary.status generates the same model name as AgentsSummaryStatus."""
    spec_path = Path(__file__).resolve().parents[1] / 'spec' / 'spec.yaml'
    schemas = yaml.safe_load(spec_path.read_text(encoding='utf-8'))['components']['schemas']

    status = schemas['AgentsSummary']['properties']['status']
    assert '$ref' in status
    counts = status['$ref'].split('/')[-1]
    assert counts != 'AgentsSummaryStatus'
    assert set(schemas[counts]['properties']) == {'active', 'disconnected', 'never_connected', 'pending'}
    assert 'connection' in schemas['AgentsSummaryStatus']['properties']
