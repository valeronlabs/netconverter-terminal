"""#51 (frozen): residual credential shapes the PR #102 review found past ``strip_secrets``.

A. lookalike key names (fullwidth, Cyrillic or Greek letters, zero-width characters);
B. name/value pairs under labels the filter did not know (``k``/``v``, ``label``/``value``,
   ``id``/``value``);
C. ``key=value`` and ``key: value`` text, and the Authorization and Cookie header forms;
D. a JSON document encoded as a string inside a text field.

Values are synthetic markers assembled at runtime so no secret scanner reads them as a
real credential. Prose and hosted fields that must stay visible are tested beside them.
"""
import json
import time

import pytest

from netconverter_cli import exposure
from netconverter_cli.mcp_server import apply_exposure

MARKER = "SYNTHETIC_" + "RESIDUAL_" + "LEAK_51"
WORDS = "SYNTHETIC_" + "TWO " + "WORD_51"


def _strip(value):
    return exposure.strip_secrets(value)


def _visible(value):
    return MARKER in json.dumps(value, ensure_ascii=False)


# -- A. lookalike key names ----------------------------------------------------

LOOKALIKE_KEYS = {
    "fullwidth key": "ｋｅｙ",
    "cyrillic e in token": "tokеn",
    "cyrillic a in password": "pаssword",
    "zero-width space in password": "pass​word",
    "zero-width joiner in secret": "sec‍ret",
    "soft hyphen in psk": "ps­k",
    "greek omicron in password": "passwοrd",
    "cyrillic capitals in TOKEN": "ТОКЕN",
    "fullwidth api_key": "ａｐｉ＿ｋｅｙ",
    "combining accent in password": "pássword",
    "cyrillic o in community": "cоmmunity",
}


@pytest.mark.parametrize("key", LOOKALIKE_KEYS.values(), ids=list(LOOKALIKE_KEYS))
def test_lookalike_credential_key_is_redacted_and_keeps_its_original_name(key):
    out = _strip({"row": {key: MARKER, "host": "edge-a"}})
    assert not _visible(out)
    assert out["row"] == {key: exposure.SECRET, "host": "edge-a"}


@pytest.mark.parametrize("level", ["full", "masked"])
@pytest.mark.parametrize("key", LOOKALIKE_KEYS.values(), ids=list(LOOKALIKE_KEYS))
def test_lookalike_credential_key_is_redacted_through_the_bridge(level, key):
    data = {"items": [{key: MARKER}]}
    result = {"content": [{"type": "text", "text": json.dumps(data)}], "structuredContent": data}
    out = apply_exposure(json.loads(json.dumps(result)), exposure.Exposure(level))
    assert MARKER not in json.dumps(out)
    assert json.loads(out["content"][0]["text"]) == out["structuredContent"]


@pytest.mark.parametrize("key", ["кеу_chain", "hоst", "nаme", "ｎａｍｅ",
                                 "status​"])
def test_lookalike_ordinary_key_is_not_a_credential(key):
    assert _strip({key: "edge-a"}) == {key: "edge-a"}


# -- B. pair labels ------------------------------------------------------------

@pytest.mark.parametrize("row", [
    {"k": "password", "v": MARKER},
    {"label": "password", "value": MARKER},
    {"id": "psk", "value": MARKER},
    {"Label": "Pre-shared key", "Value": MARKER},
    {"field": "tacacs-key", "content": MARKER},
    {"attribute": "api_key", "text": MARKER},
    {"param": "community", "secret": MARKER},
    {"label": "pаssword", "value": MARKER},
    {"k": "password", "v": MARKER, "id": "row-1"},
    {"setting": "radius-key", "val": MARKER, "data": MARKER},
], ids=lambda row: "/".join(row))
def test_pair_under_a_new_label_or_value_field_is_redacted(row):
    out = _strip({"rows": [row]})
    assert not _visible(out)


@pytest.mark.parametrize("row", [
    {"name": "password", "value": MARKER},
    {"key": "psk", "value": MARKER},
    {"field": "password", "data": MARKER},
    {"parameter": "pre-shared-key", "default": MARKER},
], ids=lambda row: "/".join(row))
def test_existing_pair_shapes_stay_redacted(row):
    assert not _visible(_strip(row))


@pytest.mark.parametrize("row", [
    {"id": "EG-ROUTING-TABLE", "value": "static 0.0.0.0/0"},
    {"name": "outside_in_line1", "value": "permit tcp any any"},
    {"label": "Zone", "value": "inside"},
    {"k": "mtu", "v": 1500},
    {"id": "psk-tunnel-1", "text": "Tunnel uses IKEv2"},
    {"name": "secret-server", "value": "edge-a"},
    {"attribute": "description", "text": "Tunnel to the branch office"},
])
def test_pair_rule_does_not_fire_when_the_label_is_not_a_credential_name(row):
    assert _strip(row) == row


# -- C. text forms -------------------------------------------------------------

def _texts():
    m = MARKER
    return {
        "api_key=": f"api_key={m}",
        "api-key = quoted": f'api-key = "{m}"',
        "token:": f"token: {m}",
        "password=": f"password={m}",
        "password: single quoted": f"password: '{m}'",
        "Password colon no space": f"Password:{m}",
        "secret in a sentence": f"the device sent secret={m} during setup",
        "json-ish text": f'{{"password": "{m}", "host": "edge-a"',
        "python repr": f"{{'token': '{m}'}}",
        "client_secret query": f"https://idp.example.com/cb?client_secret={m}&state=abc",
        "access_token query": f"https://example.com/cb#access_token={m}",
        "x-auth-token header": f"X-Auth-Token: {m}",
        "Authorization Basic": f"Authorization: Basic {m}",
        "Authorization Bearer short": f"Authorization: Bearer {m}",
        "Authorization Digest": f'Authorization: Digest username="u", response="{m}"',
        "Authorization one token": f"Authorization: {m}",
        "Authorization unknown scheme": f"Authorization: Custom {m}",
        "Authorization SSWS": f"Authorization: SSWS {m} trailing words",
        "Proxy-Authorization": f"Proxy-Authorization: Basic {m}",
        "Cookie": f"Cookie: session={m}; theme=dark",
        "Set-Cookie": f"Set-Cookie: sid={m}; Path=/; HttpOnly",
        "lookalike-free psk yaml": f"  psk: {m}",
        "community equals": f"snmp_community={m}",
        "cli flag": f"run --password={m} --host edge-a",
        "lookalike name in text": f"pаssword={m}",
        "zero-width name in text": f"pass​word: {m}",
        "fullwidth name and separator": f"ａｐｉ＿ｋｅｙ＝{m}",
    }


@pytest.mark.parametrize("text", list(_texts().values()), ids=list(_texts()))
def test_assignment_and_header_text_forms_are_cut(text):
    assert MARKER not in _strip(text)
    assert MARKER not in json.dumps(_strip({"message": text}))


def test_the_whole_value_token_is_cut_never_a_prefix():
    value = MARKER + "-tail/with+chars=="
    assert _strip(f"api_key={value} next") == f"api_key={exposure.SECRET} next"
    assert "tail" not in _strip(f'password: "{MARKER} tail" end')


def test_a_cut_never_eats_the_following_line():
    text = f"Cookie: session={MARKER}\nhost: edge-a\nAuthorization: Basic {MARKER}\nstatus: PASSED"
    out = _strip(text)
    assert MARKER not in out
    assert out.splitlines()[1] == "host: edge-a"
    assert out.splitlines()[3] == "status: PASSED"
    assert out.splitlines()[0] == f"Cookie: {exposure.SECRET}"
    assert out.splitlines()[2] == f"Authorization: Basic {exposure.SECRET}"


def test_multi_word_quoted_value_is_cut_whole():
    assert WORDS not in _strip(f'password = "{WORDS}"')
    assert "WORD_51" not in _strip(f"secret: '{WORDS}'")


PROSE_KEPT = [
    "The token: field is optional",
    "password: required",
    "password: required.",
    "Authorization is checked per call",
    "Authorization: the bridge checks every call",
    "Authorization: pending review by the change board.",
    "Cookie: the session cookie is scoped to the portal",
    "Authorization: Bearer <secret>",
    "key = value pairs are listed below",
    "set the cookie policy to strict",
    "https://docs.example.com/api/token/refresh",
    "pre-shared key: not migrated",
    "snmp community: not migrated",
    "token: optional, password: required.",
    "api_key: enabled",
    "secret: true",
    "psk: disabled",
    "Cookie: none",
    "password=",
    'password=""',
    "max_tokens: 4096",
    "token_count: 12",
    "password_length: 12",
    "keyboard: us",
    "monkey=banana",
    "author: synthetic",
    "next_page_token=abc",
    "confirm_token: opaque",
    "The password: field must be set",
    "Bearer token authentication is used",
]


@pytest.mark.parametrize("text", PROSE_KEPT)
def test_prose_and_status_words_are_not_cut(text):
    assert _strip(text) == text


# Fail-closed decisions: a credential name followed by "=" or ":" and a word that is
# not a status word is cut, even when a person wrote it as prose. Listed in the PR.
PROSE_NOW_CUT = {
    "authentication-key: 7 removed": f"authentication-key: {exposure.SECRET} removed",
    "Authorization: pending": f"Authorization: {exposure.SECRET}",
    "key=alias": f"key={exposure.SECRET}",
    'credential: "oauth"': f'credential: "{exposure.SECRET}"',
    '"password_policy": "strict"': f'"password_policy": "{exposure.SECRET}"',
}


@pytest.mark.parametrize("text", list(PROSE_NOW_CUT), ids=list(PROSE_NOW_CUT))
def test_prose_that_reads_as_an_assignment_is_cut_fail_closed(text):
    assert _strip(text) == PROSE_NOW_CUT[text]


# Second review of PR #102 (measured over the KB, customer docs and engine templates):
# in free text a bare "name: value" is an identifier label far more often than a
# credential when the name is the ambiguous "key" or "credential", or a compound that
# only contains a credential word. Those need "=" or a quoted value; names that end
# in a credential word keep the ":" form.
IDENTIFIER_TEXT_KEPT = [
    "Missing key: ike-gw-1",
    "Section key: Cutover",
    "status: PASSED, key: zones.inside",
    "credential: oauth (you)",
    "Key: inside-zone mapped",
    "- key: zones.inside",
    "rule_lists: {key: acl_rules_dropped, name: acl}",
    "Dispatch with principal key:id and tenant from the key",
    "password_policy: strict",
    "password_encryption_disabled: medium",
    "no_aaa_line_password_login: high",
    "snmp-community-acl-not-carried:mgmt-acl",
    "ntp-authentication-key-not-carried:7",
    "community-list-deny:cl-deny-1",
    "the configuration stores reversible (type 0/7) passwords: admin, ops. They are readable",
    "secrets: do not copy them into documents or tickets.",
    "action_token: allow",
    "asa_token: nat",
    "creds: see the vault entry",
    'asa_token: "nat (<iface>) 0"',
    'password_policy: "strict"',
]


@pytest.mark.parametrize("text", IDENTIFIER_TEXT_KEPT)
def test_identifier_labels_in_free_text_stay_visible(text):
    assert _strip(text) == text


@pytest.mark.parametrize("level", ["full", "masked"])
def test_declared_prerequisite_ids_stay_visible_through_the_bridge(level):
    data = {"declared_prerequisites": ["snmp-community-acl-not-carried:mgmt-acl",
                                       "ntp-authentication-key-not-carried:7"],
            "message": "Missing key: ike-gw-1"}
    result = {"content": [{"type": "text", "text": json.dumps(data)}], "structuredContent": data}
    out = apply_exposure(json.loads(json.dumps(result)), exposure.Exposure(level))
    assert out["structuredContent"] == data
    assert json.loads(out["content"][0]["text"]) == data


def _colon_forms():
    m = MARKER
    return {
        "bind_password": f"bind_password: {m}",
        "client_secret": f"client_secret: {m}",
        "snmp_community": f"snmp_community: {m}",
        "community": f"community: {m}",
        "X-Auth-Token": f"X-Auth-Token: {m}",
        "X-API-Key": f"X-API-Key: {m}",
        "session_token": f"session_token: {m}",
        "psk": f"psk: {m}",
        "token": f"token: {m}",
        "pwd": f"pwd: {m}",
        "pre-shared-key": f"pre-shared-key: {m}",
        "password_cleartext": f"password_cleartext: {m}",
        "secret_value": f"secret_value: {m}",
        "key equals": f"key={m}",
        "key colon-equals": f"key := {m}",
        "key quoted": f'key: "{m}"',
        "credential equals": f"credential = {m}",
        "credential single quoted": f"credential: '{m}'",
        "compound equals": f"password_policy={m}",
    }


@pytest.mark.parametrize("text", list(_colon_forms().values()), ids=list(_colon_forms()))
def test_specific_names_keep_the_colon_form_and_ambiguous_names_the_equals_form(text):
    assert MARKER not in _strip(text)


def test_issue_45_over_redaction_is_not_widened():
    assert _strip("community strings") == f"community {exposure.SECRET}"
    assert _strip("community list") == f"community {exposure.SECRET}"
    assert _strip("community: not migrated") == "community: not migrated"


# -- D. JSON encoded as a string -----------------------------------------------

def test_json_object_inside_a_text_field_is_projected():
    inner = json.dumps({"password": MARKER, "host": "edge-a"})
    out = _strip({"message": inner})
    assert not _visible(out)
    assert json.loads(out["message"]) == {"password": exposure.SECRET, "host": "edge-a"}


def test_json_array_with_leading_whitespace_is_projected():
    inner = "  \n" + json.dumps([{"k": "password", "v": MARKER}, {"label": "zone", "value": "inside"}])
    out = _strip([inner])
    assert not _visible(out)
    assert json.loads(out[0])[1] == {"label": "zone", "value": "inside"}


def test_doubly_encoded_json_is_projected():
    inner = json.dumps({"note": json.dumps({"token": MARKER})})
    assert not _visible(_strip({"text": inner}))


def test_json_string_without_a_secret_is_returned_byte_for_byte():
    inner = '{"host":  "edge-a", "zones": ["inside"]}'
    assert _strip({"message": inner}) == {"message": inner}


def test_unparseable_json_like_text_falls_back_to_the_text_rules():
    inner = '{"password": "' + MARKER + '", "host": '  # truncated
    out = _strip({"message": inner})
    assert not _visible(out)


@pytest.mark.parametrize("level", ["full", "masked"])
def test_json_inside_content_text_keeps_structured_and_text_copies_consistent(level):
    data = {"result": {"message": json.dumps({"api_key": MARKER, "count": 3})}}
    result = {"content": [{"type": "text", "text": json.dumps(data)}], "structuredContent": data}
    out = apply_exposure(json.loads(json.dumps(result)), exposure.Exposure(level))
    assert MARKER not in json.dumps(out)
    assert json.loads(out["content"][0]["text"]) == out["structuredContent"]


@pytest.mark.parametrize("level", ["full", "masked"])
def test_non_json_content_text_with_an_embedded_json_document(level):
    text = "Device reply follows: " + json.dumps({"password": MARKER})
    result = {"content": [{"type": "text", "text": text}]}
    out = apply_exposure(result, exposure.Exposure(level))
    assert MARKER not in json.dumps(out)


def test_oversized_json_string_still_goes_through_the_text_rules():
    rows = [{"n": i, "pad": "x" * 64} for i in range(4000)]
    inner = json.dumps({"rows": rows, "password": MARKER})
    assert len(inner) > 200_000
    assert not _visible(_strip({"message": inner}))


def test_nested_json_respects_the_depth_limit():
    inner = {"token": MARKER}
    for _ in range(60):
        inner = {"x": inner}
    out = _strip({"message": json.dumps(inner)})
    assert not _visible(out)


# -- must not break --------------------------------------------------------------

H = "a" * 64
HOSTED = {
    "list_jobs": {"jobs": [{"job_id": "job_synth1", "status": "completed"}], "next_cursor": "opaque-cursor-1"},
    "get_decision_document": {"job_id": "psc_synth", "revision": 3, "expected_sha256": H, "base_sha256": H,
                              "items": [{"item_id": "zones.inside", "kind": "zone", "decision": "keep"}],
                              "page": {"next_cursor": "c2", "size": 50}},
    "propose_operations": {"draft_id": "draft_" + "b" * 32, "idempotency_key": "synthetic-stable-req",
                           "base_sha256": H, "revision": 4},
    "submit_conversion": {"job_id": "job_synth2", "approval_ref": "approval_" + "c" * 32,
                          "idempotency_key": "synthetic-stable-req", "confirm_token": "opaque-confirm",
                          "draft_id": "draft_" + "b" * 32, "status": "queued"},
    "list_operations": {"operations": [{"operation_id": "rename_zone", "decision_path": "zones.*.name",
                                        "kb_refs": [{"entry": "kb:zones", "title": "Zones"}],
                                        "parameters": {"type": "object", "properties": {
                                            "mode": {"type": "string", "enum": ["a", "b"]}}}}]},
    "get_evidence": {"decision_cards": [{"decision_id": "d1", "gap_id": "g1", "subject": "NAT order"}],
                     "ledgers": {"per_kind": {"address": 4, "key_chain": 1}}},
    "query_ir": {"matches": [{"object_id": "addr:web",
                              "attrs": {"name": "web", "type": "host", "key_chain_name": "KC1"}}]},
    "kb_search": {"results": [{"doc_id": "kb_synth_1", "title": "IPsec mapping", "score": 0.8}]},
    "get_account": {"auth": "clerk_oauth", "view_mode": "default",
                    "today": {"usage": {"by_credential": [
                        {"credential": "oauth (you)", "kind": "oauth", "tool_calls": 4},
                        {"credential": "api key nck1abcd", "kind": "api_key", "tool_calls": 2},
                        {"credential": "oauth (same user as this key)", "kind": "oauth", "tool_calls": 1},
                        {"credential": "oauth (other credential)", "kind": "oauth", "tool_calls": 1}],
                        "your_calls_by_tool": {"get_account": 3, "list_jobs": 1}}}},
    "rows": {"rows": [{"id": "EG-ROUTING-TABLE", "value": "static"},
                      {"name": "outside_in_line1", "value": "permit tcp any any"}]},
}


@pytest.mark.parametrize("level", ["full", "masked"])
@pytest.mark.parametrize("tool", list(HOSTED))
def test_hosted_fields_stay_visible(level, tool):
    data = HOSTED[tool]
    result = {"content": [{"type": "text", "text": json.dumps(data)}], "structuredContent": data,
              "isError": False}
    out = apply_exposure(json.loads(json.dumps(result)), exposure.Exposure(level))
    assert out["structuredContent"] == data
    assert json.loads(out["content"][0]["text"]) == data


def test_schema_descriptor_exception_is_unchanged():
    schema = {"type": "object", "properties": {"pre_shared_key": {"type": "string", "minLength": 8,
                                                                 "description": "the key"}}}
    assert _strip(schema)["properties"]["pre_shared_key"] == {"type": "string", "minLength": 8,
                                                             "description": exposure.SECRET}
    assert _strip({"properties": {"token": {"type": MARKER}}}) == {"properties": {"token": exposure.SECRET}}


# -- performance -------------------------------------------------------------------

HOSTILE = {
    "repeated keyword and equals": "password=" * 6000,
    "repeated keyword colon space": "token: " * 8000,
    "repeated separators": "api_key" + "=" * 50000,
    "keyword then spaces": "password" + " " * 50000 + "=x",
    "unclosed quotes": 'secret="' * 7000,
    "alternating quotes": ("password: \"a password: 'b " * 2500),
    "long key token": "a" * 50000 + "=x",
    "dotted key": "a." * 25000 + "=x",
    "authorization headers": "Authorization: " * 4000,
    "cookie no newline": "Cookie: " + "s=1; " * 10000,
    "json-looking": "{" * 50000,
    "json array open": "[" + '"password: x",' * 3500,
    "bearer runs": "Bearer " * 7500,
    "keyword words": "password " * 6000,
}


@pytest.mark.parametrize("text", list(HOSTILE.values()), ids=list(HOSTILE))
def test_hostile_lines_finish_fast(text):
    assert len(text) >= 40_000
    start = time.perf_counter()
    _strip(text)
    _strip({"message": text})
    assert time.perf_counter() - start < 1.0


# -- second review of PR #102: pair labels that describe a credential setting ----

@pytest.mark.parametrize("row", [
    {"name": "password-policy", "value": "strict"},
    {"label": "password policy", "value": "strict"},
    {"setting": "password-min-length", "value": 8},
    {"k": "password_complexity", "v": "high"},
    {"field": "psk-encryption", "value": "aes-256"},
    {"option": "community_type", "text": "read-only"},
])
def test_pair_label_naming_a_credential_setting_keeps_its_value(row):
    assert _strip(row) == row


@pytest.mark.parametrize("row", [
    {"label": "password", "value": MARKER},
    {"label": "Admin password", "value": MARKER},
    {"field": "community", "value": MARKER},
    {"k": "api_key", "v": MARKER},
    {"setting": "pre-shared-key", "content": MARKER},
    {"label": "password policy", "name": "password", "value": MARKER},
    {"label": "password_admin", "value": MARKER},
    {"setting": "enable-secret-level15", "value": MARKER},
])
def test_pair_label_naming_the_credential_itself_still_redacts(row):
    assert not _visible(_strip(row))


def test_json_string_with_duplicate_keys_falls_back_to_the_text_rules():
    # json.loads keeps the last duplicate, so the projection alone would not see
    # the first value; the original text must not be returned as it is.
    inner = '{"password": "' + MARKER + '", "password": ""}'
    assert not _visible(_strip({"message": inner}))
    # #110: the text rules cannot see a credential named by a sibling field (the pair
    # rule), so a repeated key is withheld rather than text-stripped, even when clean.
    clean = '{"zone": "inside", "zone": "outside"}'
    assert _strip({"message": clean}) == {"message": exposure.UNFILTERABLE}
