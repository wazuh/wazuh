# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import pytest

from wazuh.rbac.utils import canonical_id, canonical_resource


@pytest.mark.parametrize('resource_type, value, expected', [
    ('agent:id', '5', '005'),
    ('agent:id', '0005', '005'),
    ('agent:id', '000', '000'),
    ('agent:id', '01000', '1000'),
    ('role:id', '01', '1'),
    ('user:id', '0100', '100'),
    ('rule:id', '000', '0'),
    ('policy:id', '7', '7'),
    ('agent:id', '*', '*'),
    ('role:id', None, None),
    ('role:id', 1, 1),
    ('role:id', '\u0661', '1'),
    ('user:id', '\uff15', '5'),
    ('agent:id', '\u0665', '005'),
    ('user:id', '5\n', '5'),
    ('role:id', ' 01 ', '1'),
    ('policy:id', '+7', '7'),
    ('rule:id', '1_0', '10'),
    pytest.param('policy:id', '0' * 4300 + '7', '7', id='policy-4300-zeros'),
    pytest.param('agent:id', '0' * 4300 + '5', '005', id='agent-4300-zeros'),
    ('role:id', '-1', '-1'),
    ('role:id', '5a', '5a'),
    ('agent:group', '\u0665', '\u0665'),
    ('agent:group', '007', '007'),
    ('group:id', '01', '01'),
    ('node:id', '01', '01'),
])
def test_canonical_id(resource_type, value, expected):
    """Numeric resource ids are rewritten to what int() reads them as; anything else is left alone."""
    assert canonical_id(resource_type, value) == expected


@pytest.mark.parametrize('resource, expected', [
    ('agent:id:5', 'agent:id:005'),
    ('role:id:01', 'role:id:1'),
    ('user:id:5\n', 'user:id:5'),
    ('agent:id:*', 'agent:id:*'),
    ('agent:group:007', 'agent:group:007'),
    ('*:*:*', '*:*:*'),
    ('*', '*'),
])
def test_canonical_resource(resource, expected):
    """Only the value of a numeric resource is rewritten."""
    assert canonical_resource(resource) == expected
