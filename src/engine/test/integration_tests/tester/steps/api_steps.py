# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import Optional, Tuple

from behave import given, when, then
from google.protobuf.json_format import MessageToJson, ParseDict
from google.protobuf.struct_pb2 import Struct

from api_communication.client import APIClient
from api_communication.proto import tester_pb2 as api_tester
from api_communication.proto import engine_pb2 as api_engine
from api_communication.proto import crud_pb2 as api_crud

# ===================================================================
#  Environment / API client
# ===================================================================

ENV_DIR = os.environ.get("ENV_DIR", "")
SOCKET_PATH = ENV_DIR + "/queue/sockets/engine-api-http.sock"

api_client = APIClient(SOCKET_PATH)

# ===================================================================
#  Constants shared with init.py
# ===================================================================

POLICY_NS = "testing"

DECODER_TEST_UUID = "2faeea8b-672b-4b42-8f91-657d7810d636"
DECODER_OTHER_UUID = "594ea807-a037-408d-95b8-9a124ea333df"

INTEG_WAZUH_CORE_UUID = "9b1a1ef2-1a70-4a8b-a89b-38b34174c2d1"
INTEG_OTHER_WAZUH_CORE_UUID = "a15bbd77-8cb0-488f-94cd-4783d689a72f"

LOGTEST_DECODER_UUID = "a1f330f4-8012-48ab-9949-c5d76edaf9b1"
LOGTEST_INTEG_UUID = "a1f330f4-8012-48ab-9949-c5d76edaf9b2"
LOGTEST_SPACE = "test"

KVDB_NS_DECODER_UUID = "c7d1a4e2-5b3f-4a86-9e0d-1f2b3c4d5e61"
KVDB_NS_INTEG_UUID = "c7d1a4e2-5b3f-4a86-9e0d-1f2b3c4d5e62"
KVDB_NS_KVDB_UUID = "c7d1a4e2-5b3f-4a86-9e0d-1f2b3c4d5e63"


# ===================================================================
#  Generic helpers
# ===================================================================

def run_command(command):
    result = subprocess.run(
        command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    assert result.returncode == 0, f"{result.stderr}"


def send_recv(request, expected_response_type) -> Tuple[Optional[str], object, dict]:
    """
    Generic helper for engine-api:
      - Returns (error_string, parsed_response, raw_output_dict)
      - error_string is None if status != ERROR
      - If status == ERROR, error_string = parsed_response.error
      - raw_output_dict preserves integer types from the original response (only for RunPost_Response)
    """
    error, response = api_client.send_recv(request)
    print(f"Request: {request}")
    print(f"Error: {error}")
    print(f"Response: {response}")
    assert error is None, f"{error}"

    parsed = ParseDict(response, expected_response_type)
    status = getattr(parsed, "status", None)
    if status == api_engine.ERROR:
        return parsed.error, parsed, {}

    # Preserve raw output with correct integer types for RunPost_Response
    raw_output = {}
    if isinstance(parsed, api_tester.RunPost_Response):
        raw_output = response.get('result', {}).get('output', {})

    return None, parsed, raw_output


def send_recv_json(json_body: dict, request, expected_response_type) -> Tuple[Optional[str], object, dict]:
    error, response = api_client.jsend(json_body, request, expected_response_type)
    print(f"Request body: {json_body}")
    print(f"Error: {error}")
    print(f"Response: {response}")
    assert error is None, f"{error}"

    parsed = ParseDict(response, expected_response_type)
    raw_output = {}
    if isinstance(parsed, api_tester.RunPost_Response):
        raw_output = response.get('result', {}).get('output', {})

    return None, parsed, raw_output


def _set_json_content(req, payload: str):
    req.jsonContent.CopyFrom(ParseDict(json.loads(payload), Struct()))


# ===================================================================
#  CMCRUD helpers (policy only)
# ===================================================================


def build_policy_json(default_parent: str, root_decoder: str, integration_uuids):
    return json.dumps(
        {
            "type": "policy",
            "enabled": True,
            "metadata": {"title": "Development 0.0.1"},
            "hash": "tester-test-hash",
            "enrichments": [],
            "filters": [],
            "index_unclassified_events": True,
            "index_discarded_events": False,
            "default_parent": default_parent,
            "root_decoder": root_decoder,
            "integrations": list(integration_uuids),
        },
        separators=(",", ":"),
    )


def cm_policy_upsert(space: str, payload: str):
    req = api_crud.policyPost_Request()
    req.space = space
    _set_json_content(req, payload)
    err, resp, _ = send_recv(req, api_engine.GenericStatus_Response())
    assert err is None, f"Error upserting policy in '{space}': {err}"
    assert resp.status == api_engine.OK, f"{resp}"


def cm_policy_delete(space: str):
    req = api_crud.policyDelete_Request()
    req.space = space
    err, resp, _ = send_recv(req, api_engine.GenericStatus_Response())
    assert err is None, f"Error deleting policy '{space}': {err}"
    assert resp.status == api_engine.OK, f"{resp}"


def add_integration_to_policy(integration_name: str, policy_name: str):
    """
    "Add integration" is done as a policy upsert, leaving
    both integrations in the document.
    It is used in the scenario where sync becomes OUTDATED.
    """
    assert policy_name == POLICY_NS, "This step is intended for policy 'testing'"

    integ_list = [INTEG_WAZUH_CORE_UUID, INTEG_OTHER_WAZUH_CORE_UUID]
    policy_json = build_policy_json(
        default_parent=DECODER_TEST_UUID,
        root_decoder=DECODER_TEST_UUID,
        integration_uuids=integ_list,
    )
    cm_policy_upsert(POLICY_NS, policy_json)


def delete_policy(policy_name: str):
    assert policy_name == POLICY_NS, "This step is intended for policy 'testing'"
    cm_policy_delete(POLICY_NS)


# ===================================================================
#  Tester helpers (sessions)
# ===================================================================

def create_session(session_name: str, policy_name: str) -> api_engine.GenericStatus_Response:
    """
    In the new tester, the session references the namespace/policy
    via namespaceId.
    """
    request = api_tester.SessionPost_Request()
    request.session.name = session_name
    request.session.namespaceId = policy_name
    _, response, _ = send_recv(request, api_engine.GenericStatus_Response())
    return response


def get_session(context, session_name: str):
    request = api_tester.SessionGet_Request()
    request.name = session_name
    error, context.result, _ = send_recv(request, api_tester.SessionGet_Response())
    assert error is None, f"{error}"


def session_tear_down():
    # Check if there are sessions to delete
    request = api_tester.TableGet_Request()
    error, response, _ = send_recv(request, api_tester.TableGet_Response())
    assert error is None, f"{error}"
    if len(response.sessions) == 0:
        return

    # Delete all sessions
    for session in response.sessions:
        req = api_tester.SessionDelete_Request()
        req.name = session.name
        _, _, _ = send_recv(req, api_engine.GenericStatus_Response())


# ===================================================================
#  GIVEN steps
# ===================================================================

@given('I have a policy "{policy_name}" that has an integration called "{integration_name}" loaded')
def step_impl(context, policy_name: str, integration_name: str):
    """
    - policy_name must be 'testing' (namespace/policy in CM)
    - integration_name: 'wazuh-core-test' or 'other-wazuh-core-test'
    Here we DO NOT create decoders or integrations (that is done by init.py),
    we only upsert the policy in CM with the corresponding integration.
    """
    assert policy_name == POLICY_NS, (
        f"Tester steps currently only support policy '{POLICY_NS}', got '{policy_name}'"
    )

    # Session cleanup so each scenario starts clean
    session_tear_down()

    if integration_name == "wazuh-core-test":
        integ_list = [INTEG_WAZUH_CORE_UUID]
        default_parent = DECODER_TEST_UUID
        root_decoder = DECODER_TEST_UUID
    elif integration_name == "other-wazuh-core-test":
        integ_list = [INTEG_OTHER_WAZUH_CORE_UUID]
        default_parent = DECODER_OTHER_UUID
        root_decoder = DECODER_OTHER_UUID
    else:
        raise AssertionError(f"Unsupported integration name: {integration_name}")

    policy_json = build_policy_json(
        default_parent=default_parent,
        root_decoder=root_decoder,
        integration_uuids=integ_list,
    )
    cm_policy_upsert(POLICY_NS, policy_json)


@given("I have no tester sessions")
def step_impl(context):
    session_tear_down()


@given('I create a "{session_name}" session that points to policy "{policy_name}"')
def step_impl(context, session_name: str, policy_name: str):
    # Session cleanup
    session_tear_down()

    # Create the session pointing to namespaceId == policy_name
    response = create_session(session_name, policy_name)
    assert response.status == api_engine.OK, f"{response}"


# ===================================================================
#  WHEN steps
# ===================================================================

@when('I send a request to the tester to add a new session called "{session_name}" with the data from policy:"{policy_name}"')
def step_impl(context, session_name: str, policy_name: str):
    context.result = create_session(session_name, policy_name)


@when('I send a request to the tester to add {sessions} sessions called "{session_name}" with policy "{policy_name}"')
def step_impl(context, sessions: str, session_name: str, policy_name: str):
    for i in range(int(sessions)):
        create_session(session_name + str(i), policy_name)


@when('I send a request to the tester to delete the session "{session_name}"')
def step_impl(context, session_name: str):
    request = api_tester.SessionDelete_Request()
    request.name = session_name
    error, context.result, _ = send_recv(request, api_engine.GenericStatus_Response())


@when('I send a request to the tester to get the session "{session_name}"')
def step_impl(context, session_name: str):
    get_session(context, session_name)


@when('I send a request to the policy "{policy_name}" to add an integration called "{integration_name}"')
def step_impl(context, policy_name: str, integration_name: str):
    # Update the policy in CM so that it has both integrations
    add_integration_to_policy(integration_name, policy_name)


@when('I send a request to delete the policy "{policy_name}"')
def step_impl(context, policy_name: str):
    delete_policy(policy_name)


def _logtest_full_policy(extra_map: Optional[list] = None) -> dict:
    return {
        "policy": {
            "metadata": {"title": "test"},
            "enabled": True,
            "root_decoder": LOGTEST_DECODER_UUID,
            "integrations": [LOGTEST_INTEG_UUID],
            "filters": [],
            "enrichments": [],
            "index_unclassified_events": False,
            "index_discarded_events": False,
            "outputs": [],
        },
        "resources": {
            "kvdbs": [],
            "decoders": [
                {
                    "id": LOGTEST_DECODER_UUID,
                    "name": "decoder/root/0",
                    "enabled": True,
                    "normalize": [{"map": [{"@timestamp": "now()"}] + (extra_map or [])}],
                }
            ],
            "integrations": [
                {
                    "id": LOGTEST_INTEG_UUID,
                    "metadata": {"title": "integrations_test"},
                    "enabled": True,
                    "category": "security",
                    "decoders": [LOGTEST_DECODER_UUID],
                    "kvdbs": [],
                }
            ],
            "filters": [],
            "outputs": [],
        },
    }


def _promote_logtest_policy(client: APIClient, extra_map: Optional[list] = None) -> Optional[str]:
    body = {
        "load_in_tester": True,
        "space": LOGTEST_SPACE,
        "full_policy": _logtest_full_policy(extra_map),
    }
    error, response = client.jsend(body, api_crud.policyValidate_Request(), api_engine.GenericStatus_Response())
    if error is not None:
        return error
    parsed = ParseDict(response, api_engine.GenericStatus_Response())
    if parsed.status != api_engine.OK:
        return parsed.error
    return None


def _kvdb_document(name: str, key: str, value: str) -> dict:
    return {
        "id": KVDB_NS_KVDB_UUID,
        "metadata": {"title": name},
        "enabled": True,
        "content": {key: value},
    }


def _kvdb_namespace_document(kvdb_name: str, key: str, value: str, field: str) -> dict:
    """A namespace whose only decoder copies the value of `key` in the KVDB to `field`."""
    return {
        "policy": {
            "metadata": {"title": "kvdb lookup"},
            "enabled": True,
            "root_decoder": KVDB_NS_DECODER_UUID,
            "integrations": [KVDB_NS_INTEG_UUID],
            "filters": [],
            "enrichments": [],
            "index_unclassified_events": False,
            "index_discarded_events": False,
            "outputs": [],
        },
        "resources": {
            "kvdbs": [_kvdb_document(kvdb_name, key, value)],
            "decoders": [
                {
                    "id": KVDB_NS_DECODER_UUID,
                    "name": "decoder/root/0",
                    "enabled": True,
                    "normalize": [{"map": [{field: f"kvdb_lookup({kvdb_name}, {key})"}]}],
                }
            ],
            "integrations": [
                {
                    "id": KVDB_NS_INTEG_UUID,
                    "metadata": {"title": "integration_kvdb_lookup"},
                    "enabled": True,
                    "category": "security",
                    "decoders": [KVDB_NS_DECODER_UUID],
                    "kvdbs": [KVDB_NS_KVDB_UUID],
                }
            ],
            "filters": [],
            "outputs": [],
        },
    }


@given('a namespace "{space}" with a KVDB "{kvdb_name}" that maps "{key}" to "{value}" and a decoder that copies it to "{field}"')
def step_impl(context, space: str, kvdb_name: str, key: str, value: str, field: str):
    # Start from scratch: the namespace may be left from a previous run
    delete_req = api_crud.namespaceDelete_Request()
    delete_req.space = space
    err, _, _ = send_recv(delete_req, api_engine.GenericStatus_Response())
    assert err is None or "does not exist" in err, f"Error deleting namespace '{space}': {err}"

    req = api_crud.namespaceImport_Request()
    req.space = space
    req.jsonContent = json.dumps(_kvdb_namespace_document(kvdb_name, key, value, field))
    req.force = False
    err, resp, _ = send_recv(req, api_engine.GenericStatus_Response())
    assert err is None, f"Error importing namespace '{space}': {err}"
    assert resp.status == api_engine.OK, f"{resp}"

    def remove_namespace():
        # The sessions of this namespace go first: the store keeps a namespace that something still uses
        err, table, _ = send_recv(api_tester.TableGet_Request(), api_tester.TableGet_Response())
        assert err is None, f"Error listing the tester sessions: {err}"
        for session in table.sessions:
            if session.namespaceId != space:
                continue
            session_req = api_tester.SessionDelete_Request()
            session_req.name = session.name
            err, _, _ = send_recv(session_req, api_engine.GenericStatus_Response())
            assert err is None, f"Error deleting session '{session.name}': {err}"
        err, _, _ = send_recv(delete_req, api_engine.GenericStatus_Response())
        assert err is None, f"Error deleting namespace '{space}': {err}"

    context.add_cleanup(remove_namespace)


@when('I upsert the KVDB "{kvdb_name}" of namespace "{space}" mapping "{key}" to "{value}"')
def step_impl(context, kvdb_name: str, space: str, key: str, value: str):
    req = api_crud.resourcePost_Request()
    req.space = space
    req.type = "kvdb"
    req.jsonContent.CopyFrom(ParseDict(_kvdb_document(kvdb_name, key, value), Struct()))
    err, resp, _ = send_recv(req, api_engine.GenericStatus_Response())
    assert err is None, f"Error upserting KVDB '{kvdb_name}' in '{space}': {err}"
    assert resp.status == api_engine.OK, f"{resp}"


@when("I validate a full policy with load_in_tester enabled")
def step_impl(context):
    err = _promote_logtest_policy(api_client)
    assert err is None, f"{err}"


@when('I validate a full policy that maps "{field}" to the integer {value:d} with load_in_tester enabled')
def step_impl(context, field: str, value: int):
    err = _promote_logtest_policy(api_client, [{field: value}])
    assert err is None, f"{err}"


@when("I validate a full policy with load_in_tester enabled {count:d} times concurrently")
def step_impl(context, count: int):
    # One client per request so the requests really overlap inside the engine.
    with ThreadPoolExecutor(max_workers=count) as pool:
        errors = list(pool.map(lambda _: _promote_logtest_policy(APIClient(SOCKET_PATH)), range(count)))
    failures = [e for e in errors if e is not None]
    assert not failures, f"{len(failures)}/{count} concurrent promotes failed: {failures}"


@when('I send the event "{message}" to logtest')
def step_impl(context, message: str):
    body = {
        "queue": 1,
        "location": "any->SomeModule",
        "event": message,
        "trace_level": "NONE",
        "space": LOGTEST_SPACE,
    }
    error, context.result, context.raw_output = send_recv_json(body, api_tester.PublicRunPost_Request(), api_tester.RunPost_Response())
    assert error is None, f"{error}"


@when("I request logtest cleanup")
def step_impl(context):
    req = api_tester.LogtestDelete_Request()
    req.space = LOGTEST_SPACE
    err, resp, _ = send_recv(req, api_engine.GenericStatus_Response())
    assert err is None, f"{err}"
    assert resp.status == api_engine.OK, f"{resp}"


@when('I send a request to send the event "{message}" from "{session_name}" session with "{debug_level}" debug, agent.id "{agent_id}", agent.name "{agent_name}", agent.type "{agent_type}" and "{asset_trace}" asset trace')
def step_send_event_with_extended_metadata(context, message: str, session_name: str, debug_level: str, agent_id: str, agent_name: str, agent_type: str, asset_trace: str):
    LOCATION = f"[{agent_id}] ({agent_name}) any->SomeModule"
    QUEUE = 1
    body = {
        "name": session_name,
        "trace_level": debug_level,
        "event": f"{QUEUE}:{LOCATION}:{message}",
        "agent_metadata": {
            "wazuh": {
                "agent": {
                    "id": agent_id,
                    "name": agent_name,
                    "type": agent_type,
                }
            }
        },
    }
    if not asset_trace == "ALL":
        body["asset_trace"] = [asset_trace]
    error, context.result, context.raw_output = send_recv_json(body, api_tester.RunPost_Request(), api_tester.RunPost_Response())
    assert error is None, f"{error}"


@when('I send a request to send the event "{message}" from "{session_name}" session with "{debug_level}" debug, agent.id "{agent_id}", agent.name "{agent_name}" and "{asset_trace}" asset trace')
def step_send_event_with_basic_metadata(context, message: str, session_name: str, debug_level: str, agent_id: str, agent_name: str, asset_trace: str):
    LOCATION = f"[{agent_id}] ({agent_name}) any->SomeModule"
    QUEUE = 1
    body = {
        "name": session_name,
        "trace_level": debug_level,
        "event": f"{QUEUE}:{LOCATION}:{message}",
        "agent_metadata": {
            "wazuh": {
                "agent": {
                    "id": agent_id,
                    "name": agent_name,
                }
            }
        },
    }
    if not asset_trace == "ALL":
        body["asset_trace"] = [asset_trace]
    error, context.result, context.raw_output = send_recv_json(body, api_tester.RunPost_Request(), api_tester.RunPost_Response())
    assert error is None, f"{error}"


@when('I send a request to send the event "{message}" from "{session_name}" session with "{debug_level}" debug and no agent metadata')
def step_impl(context, message: str, session_name: str, debug_level: str):
    debug_level_to_int = {
        "NONE": 0,
        "ASSET_ONLY": 1,
        "ALL": 2
    }

    request = api_tester.RunPost_Request()
    request.name = session_name
    request.trace_level = debug_level_to_int[debug_level]

    # Do not set agent_metadata - it should default to empty struct
    LOCATION = "[] () any->SomeModule"
    QUEUE = 1
    request.event = f"{QUEUE}:{LOCATION}:{message}"
    error, context.result, context.raw_output = send_recv(request, api_tester.RunPost_Response())
    assert error is None, f"{error}"


# ===================================================================
#  THEN steps
# ===================================================================

@then('I should receive a {status} response indicating that "{message}"')
def step_impl(context, status: str, message: str):
    if status == "failture":
        assert context.result.status == api_engine.ERROR, f"{context.result}"
        assert context.result.error == message, f"{context.result}"


@then('I should receive a {status} response')
def step_impl(context, status: str):
    if status == "success":
        assert context.result.status == api_engine.OK, f"{context.result}"


@then('I should receive a size list of {size}')
def step_impl(context, size: str):
    request = api_tester.TableGet_Request()
    error, response, _ = send_recv(request, api_tester.TableGet_Response())
    assert error is None, f"{error}"
    assert len(response.sessions) == int(size), f"{response.sessions}"


@then('I should receive a session with name "{session_name}"')
def step_impl(context, session_name: str):
    assert context.result.session.name == session_name, f"{context.result}"


@then('the "{session_name}" session should not exist')
def step_impl(context, session_name: str):
    req = api_tester.SessionGet_Request()
    req.name = session_name
    err, resp, _ = send_recv(req, api_tester.SessionGet_Response())
    assert err is not None, "Expected session to be missing"
    expected_error = f"The '{session_name}' environment does not exist."
    assert err == expected_error, f"Unexpected error: {err}"


@then('the "{session_name}" session should exist')
def step_impl(context, session_name: str):
    req = api_tester.SessionGet_Request()
    req.name = session_name
    err, resp, _ = send_recv(req, api_tester.SessionGet_Response())
    assert err is None, f"{err}"
    assert resp.session.name == session_name, f"{resp}"


@then('exactly one "logtest_" namespace should exist')
def step_impl(context):
    req = api_crud.namespaceGet_Request()
    err, resp, _ = send_recv(req, api_crud.namespaceGet_Response())
    assert err is None, f"{err}"
    temp = [space for space in resp.spaces if space.startswith("logtest_")]
    assert len(temp) == 1, f"Expected one temp namespace, found: {temp}"


@then('no "logtest_" namespaces should exist')
def step_impl(context):
    req = api_crud.namespaceGet_Request()
    err, resp, _ = send_recv(req, api_crud.namespaceGet_Response())
    assert err is None, f"{err}"
    for space in resp.spaces:
        assert not space.startswith("logtest_"), f"Found temp namespace: {space}"


@then('I should receive a session with sync "{policy_sync}"')
def step_impl(context, policy_sync: str):
    return


@then('I send a request to the tester to reload the "{session_name}" session and the sync change to "{policy_sync}" again')
def step_impl(context, session_name: str, policy_sync: str):
    request = api_tester.SessionReload_Request()
    request.name = session_name
    error, response, _ = send_recv(request, api_engine.GenericStatus_Response())
    assert error is None, f"{error}"

    get_session(context, session_name)


@then('I send a request to the tester to reload the "{session_name}"')
def step_impl(context, session_name: str):
    request = api_tester.SessionReload_Request()
    request.name = session_name
    error, context.result, _ = send_recv(
        request, api_engine.GenericStatus_Response()
    )


@then('the output field "{path}" should be the integer {value:d}')
def step_impl(context, path: str, value: int):
    field = context.raw_output
    for key in path.split('.'):
        assert isinstance(field, dict) and key in field, f"'{path}' is not in the output: {context.raw_output}"
        field = field[key]
    assert type(field) is int and field == value, f"'{path}' is {field!r}, expected the integer {value}"


@then('the output field "{path}" should be "{value}"')
def step_impl(context, path: str, value: str):
    field = context.raw_output
    for key in path.split('.'):
        assert isinstance(field, dict) and key in field, f"'{path}' is not in the output: {context.raw_output}"
        field = field[key]
    assert field == value, f"'{path}' is {field!r}, expected {value!r}"


@then('I should receive an error response')
def step_impl(context):
    assert context.result.status == api_engine.ERROR, f"{context.result}"


@then('I should receive the next output: "{response}"')
def step_impl(context, response: str):
    """
    Compare the expected and actual JSON, ensuring:
      - the full wrapper is validated (e.g., assetTraces + output)
      - the output field uses raw dict to preserve integer types
    """
    # 1. Parse the expected wrapper
    expected_wrapper = json.loads(response)

    # 2. Build actual wrapper manually to preserve types
    from google.protobuf.json_format import MessageToDict
    actual_wrapper = {
        'output': context.raw_output  # Use raw dict instead of Struct
    }
    # Only include assetTraces if they exist
    if context.result.result.asset_traces:
        actual_wrapper['assetTraces'] = [MessageToDict(trace) for trace in context.result.result.asset_traces]

    # 3. Extract outputs
    expected_output = expected_wrapper.get('output', {})
    actual_output = actual_wrapper.get('output', {})

    # 4. Remove manager_name from both outputs
    expected_output.get('agent', {}).pop('manager_name', None)
    actual_output.get('agent', {}).pop('manager_name', None)

    # 4b. Remove dynamic fields stamped by TesterWorker (@timestamp, wazuh.event.id).
    # The stamp is always present and must keep the nanosecond ISO-8601 format (9 decimals, UTC).
    if '@timestamp' not in expected_output:
        stamp = actual_output.get('@timestamp')
        assert stamp is not None, "the tester output has no @timestamp (TesterWorker always stamps it)"
        assert re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z', stamp), \
            f"@timestamp is not a nanosecond ISO-8601 UTC stamp: {stamp!r}"
        actual_output.pop('@timestamp')
    if 'wazuh' in actual_output and 'event' in actual_output['wazuh']:
        actual_output['wazuh']['event'].pop('id', None)
        if not actual_output['wazuh']['event']:
            del actual_output['wazuh']['event']

    # 5. Re-serialize with sorted keys
    def normalize(obj): return json.dumps(obj, sort_keys=True, separators=(",", ":"))
    expected_wrapper['output'] = normalize(expected_output)
    actual_wrapper['output'] = normalize(actual_output)

    # 6. Compare
    norm_expected = normalize(expected_wrapper)
    norm_actual = normalize(actual_wrapper)

    assert norm_actual == norm_expected, f"Responses do not match: {norm_actual} != {norm_expected}"
