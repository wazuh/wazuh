# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml
from api.error_handler import wazuh_error_handler
from connexion.lifecycle import ConnexionRequest
from wazuh.core.exception import WazuhPermissionError, WazuhResourceNotFound


@pytest.fixture(scope='module')
def components():
    spec = Path(__file__).resolve().parents[1] / 'spec' / 'spec.yaml'
    return yaml.safe_load(spec.read_text(encoding='utf-8'))['components']


@pytest.mark.asyncio
@pytest.mark.parametrize('exc, status, response_name', [
    (WazuhPermissionError(4000), 403, 'PermissionDeniedResponse'),
    (WazuhResourceNotFound(1710), 404, 'ResourceNotFoundResponse'),
])
async def test_api_error_matches_response(components, exc, status, response_name):
    """The handler exposes the framework code as a top-level error in both responses."""
    request = MagicMock(spec=ConnexionRequest)
    request.query_params = {}
    response = await wazuh_error_handler(request, exc)
    body = json.loads(response.body)
    assert response.status_code == status
    assert body['error'] == exc.code

    content = components['responses'][response_name]['content']['application/json']
    assert content['schema']['$ref'] == '#/components/schemas/ApiError'
    assert content['example']['error'] == body['error']
    assert 'code' not in content['example']

    properties = components['schemas']['ApiError']['properties']
    assert 'code' not in properties
    assert properties['error']['type'] == 'integer'
    assert properties['error']['format'] == 'int32'
