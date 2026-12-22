# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import json
import os
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine

from framework.wazuh.rbac.tests.utils import init_db

test_path = os.path.dirname(os.path.realpath(__file__))
test_data_path = os.path.join(test_path, 'data/')


@pytest.fixture(scope='function')
def db_setup():
    with patch('wazuh.core.common.wazuh_uid'), patch('wazuh.core.common.wazuh_gid'):
        with patch('sqlalchemy.create_engine', return_value=create_engine("sqlite://")):
            with patch('shutil.chown'), patch('os.chmod'):
                with patch('api.constants.SECURITY_PATH', new=test_data_path):
                    from wazuh.rbac.preprocessor import PreProcessor
    init_db('schema_security_test.sql', test_data_path)

    yield PreProcessor


permissions = list()
results = list()
actual_test = 0
with open(test_data_path + 'RBAC_preprocessor_policies.json') as f:
    file = json.load(f)

inputs = [test_case['no_processed_policies'] for test_case in file]
outputs = [test_case['processed_policies'] for test_case in file]


@pytest.mark.parametrize('input_, output', zip(inputs, outputs))
def test_expose_resources(db_setup, input_, output):
    preprocessor = db_setup()
    for policy in input_:
        preprocessor.process_policy(policy)
    preprocessed_policies = preprocessor.get_optimize_dict()
    assert preprocessed_policies == output


def test_process_policy_canonicalizes_numeric_ids(db_setup):
    """Policies store numeric ids as the decorator compares them, so a later policy spelled differently
    still overrides an earlier one."""
    preprocessor = db_setup()
    preprocessor.process_policy({'actions': ['agent:read'], 'resources': ['agent:id:*'], 'effect': 'allow'})
    preprocessor.process_policy({'actions': ['agent:read'], 'resources': ['agent:id:5', 'agent:group:007'],
                                 'effect': 'deny'})
    preprocessor.process_policy({'actions': ['security:update'], 'resources': ['role:id:01&user:id:0100'],
                                 'effect': 'deny'})
    preprocessor.process_policy({'actions': ['security:update'], 'resources': ['role:id:1&user:id:100'],
                                 'effect': 'allow'})

    assert preprocessor.get_optimize_dict() == {
        'agent:read': {'agent:id:*': 'allow', 'agent:id:005': 'deny', 'agent:group:007': 'deny'},
        'security:update': {'role:id:1&user:id:100': 'allow'},
    }
