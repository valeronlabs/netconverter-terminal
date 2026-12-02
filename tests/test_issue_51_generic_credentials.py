"""#51 (frozen): generic credential fields never cross the bridge to the model.

The bridge filter is the second layer behind the server's own redaction and must
not depend on it. Values here are synthetic markers, assembled so that no secret
scanner reads them as a real credential.
"""
import copy
import json

import pytest

from netconverter_cli import exposure
from netconverter_cli.mcp_server import apply_exposure
from netconverter_cli.remote_mcp import RemoteError
from tests import test_exposure_levels_013 as harness
from tests.test_issue_2194_prescan_receipts import make_bridge

MARKER = "SYNTHETIC_" + "GENERIC_CREDENTIAL_51"
NUMERIC = 928317406291
GENERIC_KEYS = [
    "credential", "credentials", "Credentials", "creds", "token", "TOKEN", "key", "authorization",
    "Authorization", "cookie", "cookies", "set-cookie", "bearer", "passcode", "pwd", "id_token", "idToken",
    "session_token", "csrf-token", "auth_token", "sessionKey", "session_key", "encryption_key",
    "tacacs_key", "radius-key", "hmac_key", "signing_key", "license_key", "client_key", "access_key",
]


def _report(tmp_path, monkeypatch, level, data):
    payload = copy.deepcopy(harness.RESULT)
    payload["data"]["extra"] = data
    monkeypatch.setattr(harness, "RESULT", payload)
    result, _ = harness.report(tmp_path, level)
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
    return result


@pytest.mark.parametrize("level", exposure.LEVELS)
@pytest.mark.parametrize("key", GENERIC_KEYS)
def test_generic_credential_field_is_removed_at_every_level(tmp_path, monkeypatch, level, key):
    result = _report(tmp_path, monkeypatch, level, {key: MARKER})
    assert MARKER not in json.dumps(result)


@pytest.mark.parametrize("level", exposure.LEVELS)
def test_auth_token_from_the_issue_is_removed(tmp_path, monkeypatch, level):
    data = {"auth": {"token": MARKER, "kind": "synthetic_kind"}, "credential": MARKER,
            "credentials": [{"user": "synthetic-user", "value": MARKER}]}
    assert MARKER not in json.dumps(_report(tmp_path, monkeypatch, level, data))


@pytest.mark.parametrize("key", ["credential", "credentials", "token", "key", "cookie"])
@pytest.mark.parametrize("shape", ["dict", "list", "nested-list", "deep"])
def test_generic_credential_containers_and_lists_at_any_depth(key, shape):
    value = {"dict": {"label": "synthetic", "value": MARKER},
             "list": [MARKER, MARKER],
             "nested-list": [[{"inner": MARKER}]],
             "deep": {"a": [{"b": {"c": MARKER}}]}}[shape]
    source = {"devices": [{"aaa": [{"servers": [{"host": "edge-a", key: value}]}]}]}
    projected = exposure.strip_secrets(source)
    assert MARKER not in json.dumps(projected)
    assert projected["devices"][0]["aaa"][0]["servers"][0]["host"] == "edge-a"


@pytest.mark.parametrize("key", ["key", "token", "credential", "tacacs_key", "pre_shared_key",
                                 "snmp_community", "radius-key", "session_token"])
def test_numeric_generic_credentials_are_secret(key):
    projected = exposure.strip_secrets({key: NUMERIC})
    assert projected == {key: exposure.SECRET}


@pytest.mark.parametrize("pair", [
    {"name": "password", "value": MARKER}, {"name": "API-Key", "value": MARKER},
    {"key": "snmp_community", "value": MARKER}, {"key": "token", "value": MARKER},
    {"attribute": "pre-shared-key", "value": MARKER}, {"field": "psk", "values": [MARKER]},
    {"parameter": "credential", "val": MARKER}, {"setting": "tacacs_key", "data": {"x": MARKER}},
    {"property": "client_secret", "current_value": NUMERIC},
])
def test_name_value_pairs_that_name_a_credential_hide_the_value(pair):
    projected = exposure.strip_secrets({"settings": [pair]})
    wire = json.dumps(projected)
    assert MARKER not in wire and str(NUMERIC) not in wire


def test_ordinary_name_value_pairs_and_object_names_survive():
    source = {"settings": [{"key": "hostname", "value": "edge-1"}, {"name": "mtu", "value": 1500},
                           {"name": "secret-server", "value": "host-a"},
                           {"attribute": "description", "value": "branch link"}]}
    assert exposure.strip_secrets(source) == source


def test_nonsecret_handles_and_metadata_survive():
    controls = {
        "confirm_token": "opaque-local-confirmation", "next_page_token": "opaque-page",
        "page_token": "opaque-page", "next_token": "opaque-page", "idempotency_key": "synthetic-stable-request",
        "draft_id": "draft_" + "a" * 32, "approval_ref": "approval_" + "b" * 32, "cursor": "opaque",
        "key_chain_name": "SYNTHETIC-CHAIN", "key_id": 1, "credential_source": "keyring",
        "credential_present": True, "has_token": True, "auth_kind": "api_key", "auth_method": "radius",
        "authentication_type": "md5", "token_type": "Bearer", "max_tokens": 4096, "tokens_used": 1200,
        "token_count": 3, "key_length": 32, "tacacs_key_count": 2, "password_length": 12,
        "stage_key": "cp3", "sort_key": "name", "document_sha256": "c" * 64,
    }
    assert exposure.strip_secrets(controls) == controls


@pytest.mark.parametrize("prose", [
    "Rotate the token and the key in the credential store before cutover.",
    "Bearer token authentication is used for the API; the cookie is session scoped.",
    "Each key-chain entry has a key id and a lifetime.",
    "Authorization: pending review by the change board.",
])
def test_ordinary_prose_with_generic_words_is_unchanged(prose):
    assert exposure.strip_secrets(prose) == prose
    assert exposure.strip_secrets({"message": prose}) == {"message": prose}


def test_bearer_value_in_any_text_is_removed():
    value = "synthetic" + "x" * 24
    text = f"upstream said: Authorization: Bearer {value} was rejected"
    out = exposure.strip_secrets({"message": text})["message"]
    assert value not in out and "Bearer" in out


@pytest.mark.parametrize("level", exposure.LEVELS)
def test_top_level_result_fields_beside_content_are_filtered(level):
    result = {"content": [{"type": "text", "text": "{}"}], "isError": False,
              "_meta": {"token": MARKER, "trace": {"credential": MARKER}}}
    out = apply_exposure(result, exposure.Exposure(level))
    assert MARKER not in json.dumps(out)
    assert out["isError"] is False


@pytest.mark.parametrize("level", ["full", "masked"])
def test_remote_error_text_is_secret_stripped(tmp_path, level):
    bridge, remote = make_bridge(tmp_path, level=level)

    def call_tool(name, arguments):
        raise RemoteError("upstream_error", f"refused: password {MARKER} and Bearer {'synthetic' + 'y' * 24}")

    remote.call_tool = call_tool
    result = bridge.call("get_submission_approval", {"job_id": "psc_synthetic"})
    assert result["isError"] is True
    wire = json.dumps(result)
    assert MARKER not in wire and "y" * 24 not in wire


def test_key_beside_a_non_value_field_is_still_a_credential():
    source = {"name": "synthetic-gateway", "key": MARKER, "data": {"peer": "edge-b"}}
    projected = exposure.strip_secrets(source)
    assert MARKER not in json.dumps(projected)
    assert projected["data"] == {"peer": "edge-b"} and projected["name"] == "synthetic-gateway"


def test_redaction_is_idempotent_on_generic_and_pair_cases():
    source = {"settings": [{"name": "password", "value": MARKER}, {"key": "hostname", "value": "edge-1"}],
              "credentials": [MARKER], "auth": {"token": MARKER}, "tacacs_key": NUMERIC}
    projected = exposure.strip_secrets(source)
    assert exposure.strip_secrets(projected) == projected


# -- review follow-ups on PR #102 ------------------------------------------------

@pytest.mark.parametrize("pair", [
    {"Name": "password", "Value": MARKER}, {"NAME": "PASSWORD", "VALUE": MARKER},
    {"Key": "Token", "Value": MARKER}, {"KEY": "snmp_community", "VALUES": [MARKER]},
    {"Attribute": "Pre-Shared-Key", "Current-Value": MARKER}, {"field": "psk", "currentValue": MARKER},
    {"name": "x", "Name": "password", "value": MARKER},
])
@pytest.mark.parametrize("wrap", ["flat", "deep-list"])
def test_pair_labels_and_values_match_regardless_of_case_or_separator(pair, wrap):
    source = pair if wrap == "flat" else {"a": [{"b": [[pair]]}]}
    projected = exposure.strip_secrets(source)
    assert MARKER not in json.dumps(projected)
    assert exposure.strip_secrets(projected) == projected


def test_mixed_case_ordinary_pair_survives():
    source = {"Key": "Hostname", "Value": "edge-1"}
    assert exposure.strip_secrets(source) == source


@pytest.mark.parametrize("level", exposure.LEVELS)
@pytest.mark.parametrize("field", ["token", "password", "credential", "Authorization", "api_key"])
def test_top_level_credential_named_scalar_beside_content_is_redacted(level, field):
    result = {"content": [{"type": "text", "text": "{}"}], "isError": False, field: MARKER}
    out = apply_exposure(result, exposure.Exposure(level))
    assert MARKER not in json.dumps(out)
    assert out["isError"] is False


@pytest.mark.parametrize("sent", ["false", 0, None, {"x": MARKER}, "true", 1])
def test_non_bool_is_error_is_coerced(sent):
    out = apply_exposure({"content": [], "isError": sent}, exposure.Exposure("full"))
    assert out["isError"] is False
    assert MARKER not in json.dumps(out)


@pytest.mark.parametrize("level", exposure.LEVELS)
def test_structured_content_shape_is_kept_at_every_level(level):
    payload = {"verdict": "passed", "counts": {"rules": 3}, "token": MARKER}
    result = {"content": [{"type": "text", "text": json.dumps(payload)}], "structuredContent": payload,
              "isError": True}
    out = apply_exposure(result, exposure.Exposure(level))
    assert out["isError"] is True and "structuredContent" in out
    assert out["structuredContent"]["counts"] == {"rules": 3}
    assert MARKER not in json.dumps(out)


# -- independent review of PR #102 (security lens) --------------------------------

class _OrdinaryRemote:
    """A remote whose ordinary tool raises, so the error takes the level's own path."""
    view_mode = "full"

    def list_tools(self):
        return [{"name": "get_job_brief", "inputSchema": {"type": "object", "properties": {}}}]

    def call_tool(self, name, arguments):
        raise RemoteError("upstream_error", f"refused: password {MARKER} and Bearer {'synthetic' + 'z' * 24}")

    def account_view(self):
        return "default"


@pytest.mark.parametrize("level", ["full", "masked", "selected"])
def test_remote_error_text_is_secret_stripped_on_every_level_path(tmp_path, level):
    from netconverter_cli.mcp_server import Bridge
    bridge = Bridge(tmp_path, "https://api.example/external/v1", remote=_OrdinaryRemote(), level=level)
    result = bridge.call("get_job_brief", {"job_id": "tra_synthetic"})
    assert result["isError"] is True
    wire = json.dumps(result)
    assert MARKER not in wire and "z" * 24 not in wire


ACCOUNT_ROWS = [
    {"credential": "oauth (you)", "kind": "clerk_oauth", "you": True, "tool_calls": 4},
    {"credential": "oauth (same user as this key)", "kind": "clerk_oauth", "you": False, "tool_calls": 1},
    {"credential": "oauth (other credential)", "kind": "clerk_oauth", "you": False, "tool_calls": 1},
    {"credential": "api key synthab1", "kind": "api_key", "you": False, "tool_calls": 2},
]


@pytest.mark.parametrize("level", ["full", "masked", "selected"])
def test_get_account_usage_labels_stay_visible(level):
    # get_account labels each credential by kind and key-id prefix; the label is not a credential.
    payload = {"auth": "clerk_oauth", "view_mode": "default",
               "today": {"usage": {"by_credential": ACCOUNT_ROWS, "your_calls_by_tool": {"get_account": 1}}}}
    result = {"content": [{"type": "text", "text": json.dumps(payload)}], "structuredContent": payload,
              "isError": False}
    out = apply_exposure(copy.deepcopy(result), exposure.Exposure(level))
    assert out["structuredContent"] == payload
    assert json.loads(out["content"][0]["text"]) == payload


@pytest.mark.parametrize("row", [
    {"credential": MARKER, "kind": "api_key", "tool_calls": 2},
    {"credential": "api key " + MARKER, "kind": "api_key", "tool_calls": 2},
    {"credential": "oauth (you) " + MARKER, "tool_calls": 2},
    {"credential": "api key synthab1", "kind": "api_key"},  # no usage count: not a usage row
    {"credential": ["oauth (you)", MARKER], "tool_calls": 2},
])
def test_other_credential_values_stay_secret(row):
    projected = exposure.strip_secrets({"by_credential": [row]})
    assert MARKER not in json.dumps(projected) and "synthab1" not in json.dumps(projected)


SCHEMA_NAMES = ["password", "key", "token", "pre_shared_key", "community", "community_list", "api_key"]


@pytest.mark.parametrize("name", SCHEMA_NAMES)
def test_json_schema_property_named_like_a_credential_stays_visible(name):
    # list_operations advertises executable JSON Schemas; a property NAME is not a value.
    schema = {"type": "object", "required": [name], "properties": {
        name: {"type": "string", "minLength": 8, "description": "Shared secret for the peer"}}}
    row = {"operation_id": "synthetic_op", "parameters": schema}
    kept = exposure.strip_secrets({"operations": [row]})["operations"][0]["parameters"]
    assert kept["required"] == [name]
    assert kept["properties"][name] == {"type": "string", "minLength": 8, "description": exposure.SECRET}


@pytest.mark.parametrize("name", SCHEMA_NAMES)
@pytest.mark.parametrize("schema", [
    {"type": "string", "default": MARKER}, {"type": "string", "const": MARKER},
    {"type": "string", "enum": [MARKER]}, {"type": "string", "examples": [MARKER]},
    {"type": "string", "value": MARKER}, {"value": MARKER}, MARKER, [MARKER],
])
def test_values_under_properties_are_still_secret(name, schema):
    projected = exposure.strip_secrets({"properties": {name: schema}})
    assert MARKER not in json.dumps(projected)


# Security review of 63e3699: the schema exemption needs real schema context and
# keeps only fields that cannot carry a value under a credential-named property.
@pytest.mark.parametrize("schema", [
    {"type": "object", "properties": {"password": {"type": "string", "description": MARKER}}},
    {"type": "object", "properties": {"token": {"type": MARKER}}},
    {"type": "object", "properties": {"password": {"type": "string", "title": MARKER, "format": MARKER,
                                                    "pattern": MARKER}}},
    {"type": "object", "properties": {"api_key": {"type": "string", "minLength": MARKER}}},
    {"type": "object", "properties": {"peer": {"type": "object", "properties": {
        "pre_shared_key": {"type": "string", "description": MARKER}}}}},
])
def test_schema_descriptor_under_a_credential_name_never_carries_text(schema):
    assert MARKER not in json.dumps(exposure.strip_secrets({"parameters": schema}))


def test_list_operations_parameters_keep_credential_property_type_only():
    params = {"type": "object", "required": ["pre_shared_key"], "properties": {
        "pre_shared_key": {"type": "string", "minLength": 8, "description": "Shared secret for the peer"},
        "peer": {"type": "object", "properties": {"token": {"type": ["string", "null"]}}},
        "mode": {"type": "string", "enum": ["main", "aggressive"], "description": "IKE mode"}}}
    out = exposure.strip_secrets({"operations": [{"operation_id": "synthetic_op", "parameters": params}]})
    got = out["operations"][0]["parameters"]
    assert got["properties"]["pre_shared_key"] == {"type": "string", "minLength": 8,
                                                   "description": exposure.SECRET}
    assert got["properties"]["peer"]["properties"]["token"] == {"type": ["string", "null"]}
    assert got["properties"]["mode"] == params["properties"]["mode"]
    assert exposure.strip_secrets(out) == out


@pytest.mark.parametrize("row", [
    {"properties": {"password": {"type": "string"}}},  # no "type": "object" beside it
    {"name": "edge-a", "properties": {"password": {"type": "string"}, "key": {"type": "md5"}}},
])
def test_config_object_with_a_properties_key_stays_redacted(row):
    out = exposure.strip_secrets(row)
    assert all(value == exposure.SECRET for value in out["properties"].values())
