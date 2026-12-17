"""#81: the two guided writes reach the server only after the bridge's confirmation.

Before this, ``propose_operations`` (stores a new decision revision) and
``request_submission_review`` (opens a human portal review) were proxied as soon as
the model called them: they were in ``REMOTE_TOOLS_DEFAULT`` and ``GUIDED_WRITE_TOOLS``
but not in ``CONFIRM_REMOTE``. Now both are asked like every other remote write, by
the client's form or by the single-use in-conversation ``confirm_token`` (#121), and
the question names what is written: the prescan id, the base sha256, how many changes
and a bounded, secret-stripped preview (propose_operations); the prescan id, the
revision, the target override and the skipped decisions (request_submission_review).

Unchanged: ``--no-upload-confirm`` / ``NETCONVERTER_MCP_UPLOAD_CONFIRM=0`` (the
operator's documented choice), the server approval-receipt path of
``submit_conversion``. A ``netconverter authorize`` grant never covers either tool.
Synthetic data only.
"""

import copy
import io
import json

import pytest

from netconverter_cli import authorization, cli
from netconverter_cli import mcp_client_features as features
from netconverter_cli.mcp_server import CONFIRM_REMOTE, GUIDED_WRITE_TOOLS, StdioServer
from tests.test_guided_prescan_037 import ADVERTISED, bridge_for, payload, remote_calls
from tests.test_mcp import CONFIG

PSC_A = "psc_0123456789ab"
PSC_B = "psc_0123456789cd"
BASE = "ab" * 32
SECRET = "synthetic-secret-81"
PROPOSE = {"job_id": PSC_A, "base_sha256": BASE, "changes": [
    {"operation": "policy.implicit_deny", "parameters": "deny"},
    {"operation": "zones.map", "parameters": {"source": "inside", "target": "trust"}},
    {"operation": "vpn.peer", "parameters": {"pre_shared_key": SECRET}},
]}
REVIEW = {"job_id": PSC_A, "revision": 4, "idempotency_key": "synthetic-review-81",
          "acknowledge": ["nat_order"], "target_vendor": "fortinet"}
CALLS = {"propose_operations": PROPOSE, "request_submission_review": REVIEW}
# What each question must name, in the form and in the token message.
FACTS = {
    "propose_operations": [PSC_A, BASE, "3 changes", "policy.implicit_deny = deny",
                           "zones.map = ", "vpn.peer = "],
    "request_submission_review": [PSC_A, "decision revision 4", " to fortinet",
                                  "1 decision marked skipped: nat_order"],
}


@pytest.fixture
def workspace(tmp_path):
    (tmp_path / "configs").mkdir()
    (tmp_path / "configs" / "asa.cfg").write_bytes(CONFIG)
    return tmp_path


def sent(remote, name):
    return [c["arguments"] for c in remote_calls(remote) if c["name"] == name]


def args(name, **change):
    return {**copy.deepcopy(CALLS[name]), **change}


def token_required(result, reason="client_has_no_forms"):
    out = payload(result)
    assert result["isError"] is True
    assert out["error"] == "confirmation_required" and out["reason"] == reason, out
    assert isinstance(out["confirm_token"], str) and out["expires_in_s"] == 600
    return out


def test_both_guided_writes_are_confirmed():
    assert set(GUIDED_WRITE_TOOLS) <= CONFIRM_REMOTE
    assert {"propose_operations", "request_submission_review"} <= CONFIRM_REMOTE


def test_their_advertised_schema_takes_a_token_and_requires_the_job(workspace):
    bridge, _, _ = bridge_for(workspace)
    tools = {t["name"]: t for t in bridge.list_tools()}
    for name, needed in (("propose_operations", {"job_id", "changes"}),
                         ("request_submission_review", {"job_id", "revision", "idempotency_key"})):
        schema = tools[name]["inputSchema"]
        assert "confirm_token" in schema["properties"], name
        assert needed <= set(schema["required"]), name


# -- the form path -------------------------------------------------------------------

@pytest.mark.parametrize("name", CALLS)
def test_a_form_accept_sends_once_and_the_question_names_what_is_written(workspace, name):
    bridge, _, remote = bridge_for(workspace)
    seen = []
    bridge.confirm_apply = lambda details: seen.append(details) or "accept"
    result = bridge.call(name, args(name))
    assert result["isError"] is False, result
    assert sent(remote, name) == [CALLS[name]]
    assert len(seen) == 1 and seen[0]["tool"] == name and seen[0]["job_id"] == PSC_A
    message = features.apply_request(seen[0], "2025-11-25")["message"]
    for fact in FACTS[name]:
        assert fact in message, (fact, message)
    assert SECRET not in json.dumps(seen) and SECRET not in message
    assert "\n" not in message


@pytest.mark.parametrize("name", CALLS)
@pytest.mark.parametrize("decision, reason", [("decline", "user_declined"), ("cancel", "form_dismissed")])
def test_a_form_decline_or_dismissal_sends_nothing(workspace, name, decision, reason):
    bridge, _, remote = bridge_for(workspace)
    bridge.confirm_apply = lambda details: decision
    out = payload(bridge.call(name, args(name)))
    assert out["error"] == "apply_declined" and out["reason"] == reason
    assert "confirm_token" not in out
    assert sent(remote, name) == []


@pytest.mark.parametrize("name", CALLS)
def test_a_form_answered_unseen_becomes_a_token_and_sends_nothing(workspace, name):
    bridge, _, remote = bridge_for(workspace)
    bridge.confirm_apply = lambda details: "client_declined"
    out = token_required(bridge.call(name, args(name)), reason="client_declined_form")
    assert sent(remote, name) == []
    assert bridge.call(name, args(name, confirm_token=out["confirm_token"]))["isError"] is False
    assert sent(remote, name) == [CALLS[name]]


# -- the no-forms path (#121) ----------------------------------------------------------

@pytest.mark.parametrize("name", CALLS)
def test_no_forms_returns_a_token_naming_the_write_and_sends_nothing(workspace, name):
    bridge, _, remote = bridge_for(workspace)
    assert bridge.confirm_apply is None
    out = token_required(bridge.call(name, args(name)))
    for fact in FACTS[name]:
        assert fact in out["message"], (fact, out["message"])
    assert SECRET not in out["message"]
    assert sent(remote, name) == []
    # With the token: sent exactly once, without the token; a replay is refused.
    assert bridge.call(name, args(name, confirm_token=out["confirm_token"]))["isError"] is False
    assert sent(remote, name) == [CALLS[name]]
    replay = payload(bridge.call(name, args(name, confirm_token=out["confirm_token"])))
    assert replay["error"] == "invalid_confirm_token"
    assert sent(remote, name) == [CALLS[name]]


@pytest.mark.parametrize("name, change", [
    ("propose_operations", {"changes": [{"operation": "policy.implicit_deny", "parameters": "allow"}]}),
    ("propose_operations", {"base_sha256": "cd" * 32}),
    ("request_submission_review", {"revision": 5}),
    ("request_submission_review", {"acknowledge": []}),
    ("request_submission_review", {"target_vendor": "palo_alto_xml"}),
])
def test_a_token_is_refused_for_mutated_arguments(workspace, name, change):
    bridge, _, remote = bridge_for(workspace)
    token = token_required(bridge.call(name, args(name)))["confirm_token"]
    refused = payload(bridge.call(name, args(name, **change, confirm_token=token)))
    assert refused["error"] == "invalid_confirm_token"
    assert sent(remote, name) == []


@pytest.mark.parametrize("name", CALLS)
def test_a_token_for_one_job_is_refused_for_another(workspace, name):
    bridge, _, remote = bridge_for(workspace)
    token = token_required(bridge.call(name, args(name)))["confirm_token"]
    refused = payload(bridge.call(name, args(name, job_id=PSC_B, confirm_token=token)))
    assert refused["error"] == "invalid_confirm_token"
    other = next(n for n in CALLS if n != name)
    assert payload(bridge.call(other, args(other, confirm_token=token)))["error"] == "invalid_confirm_token"
    assert sent(remote, name) == [] and sent(remote, other) == []


@pytest.mark.parametrize("name", CALLS)
@pytest.mark.parametrize("missing", [None, "", "absent"])
def test_a_call_without_an_explicit_job_is_refused_before_asking(workspace, name, missing):
    bridge, _, remote = bridge_for(workspace)
    bridge.confirm_apply = lambda details: pytest.fail("refused before the question")
    call = args(name)
    if missing == "absent":
        del call["job_id"]
    else:
        call["job_id"] = missing
    out = payload(bridge.call(name, call))
    assert out["error"] == "invalid_arguments" and "job_id" in out["message"]
    assert "confirm_token" not in out and not bridge._confirm_tokens
    assert sent(remote, name) == []


def test_request_submission_review_needs_an_explicit_revision_and_key(workspace):
    bridge, _, remote = bridge_for(workspace)
    bridge.confirm_apply = lambda details: pytest.fail("refused before the question")
    for change in ({"revision": None}, {"revision": "4"}, {"revision": 10001},
                   {"idempotency_key": None}, {"idempotency_key": "short"},
                   {"acknowledge": ["x" * 121]}):
        out = payload(bridge.call("request_submission_review", args("request_submission_review", **change)))
        assert out["error"] == "invalid_arguments", change
    assert sent(remote, "request_submission_review") == []


def test_propose_operations_refuses_changes_it_cannot_show(workspace):
    bridge, _, remote = bridge_for(workspace)
    bridge.confirm_apply = lambda details: pytest.fail("refused before the question")
    for change in ({"changes": "policy.implicit_deny=deny"}, {"changes": [{"operation": "a.b", "parameters": 1}] * 51},
                   {"base_sha256": "not-a-sha"}):
        out = payload(bridge.call("propose_operations", args("propose_operations", **change)))
        assert out["error"] == "invalid_arguments", change
    assert sent(remote, "propose_operations") == []


def test_the_preview_is_bounded_and_escaped(workspace):
    bridge, _, remote = bridge_for(workspace)
    seen = []
    bridge.confirm_apply = lambda details: seen.append(details) or "decline"
    changes = [{"operation": f"zones.map_{i}", "parameters": "trust"} for i in range(40)]
    changes[0] = {"operation": "zones.map", "parameters": "trust\nApprove: yes‮" + "x" * 500}
    bridge.call("propose_operations", args("propose_operations", changes=changes))
    message = features.apply_request(seen[0], "2025-11-25")["message"]
    assert "40 changes" in message and "and 30 more" in message
    assert "\n" not in message and "‮" not in message and "x" * 100 not in message
    assert len(message) < 2000
    assert sent(remote, "propose_operations") == []


# -- the escape hatch stays --------------------------------------------------------------

@pytest.mark.parametrize("name", CALLS)
def test_no_upload_confirm_sends_them_unasked(workspace, name):
    bridge, _, remote = bridge_for(workspace, upload_confirm=False)
    bridge.confirm_apply = None
    assert bridge.call(name, args(name))["isError"] is False
    assert sent(remote, name) == [CALLS[name]]


def test_the_environment_switch_is_the_same_flag(monkeypatch):
    monkeypatch.setenv("NETCONVERTER_MCP_UPLOAD_CONFIRM", "0")
    assert cli.mcp_upload_confirm_default() is False
    monkeypatch.setenv("NETCONVERTER_MCP_UPLOAD_CONFIRM", "1")
    assert cli.mcp_upload_confirm_default() is True


# -- a terminal grant does not cover them ------------------------------------------------

@pytest.mark.skipif(not authorization.supported(), reason="grants are POSIX-only")
@pytest.mark.parametrize("name", CALLS)
def test_a_terminal_grant_never_covers_the_guided_writes(workspace, name):
    from tests.test_issue_2194_scoped_authorization import UPLOAD, asked_as_today, grant, make, uses_left

    grant(workspace)
    env = make(workspace)
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False  # the grant covers the upload
    assert uses_left(workspace) == [19]
    asked_as_today(env.bridge.call(name, args(name)))
    assert sent(env.remote, name) == [] and uses_left(workspace) == [19]
    assert [kind for kind, _ in env.asked] == ["apply"]


# -- over stdio ---------------------------------------------------------------------------

def stdio(bridge, *lines, clock=None):
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {"elicitation": {"form": {}}},
                       "clientInfo": {"name": "synthetic-client"}}}
    out = io.StringIO()
    server = StdioServer(bridge)
    if clock is not None:
        server._clock = clock
    server.serve(io.StringIO("".join(json.dumps(m) + "\n" for m in (init, *lines))), out)
    return [json.loads(line) for line in out.getvalue().splitlines()]


def call(request_id, name, arguments):
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}


def reply(messages, request_id):
    result = next(m for m in messages if m.get("id") == request_id)["result"]
    return result, json.loads(result["content"][0]["text"])


@pytest.mark.parametrize("name", CALLS)
def test_over_stdio_the_form_is_shown_and_a_considered_decline_sends_nothing(workspace, name):
    bridge, _, remote = bridge_for(workspace, tools=ADVERTISED)
    decline = {"jsonrpc": "2.0", "id": "nc-elicit-1", "result": {"action": "decline"}}
    messages = stdio(bridge, call(2, name, args(name)), decline, clock=iter(range(0, 1000, 5)).__next__)
    ask = next(m for m in messages if m.get("method") == "elicitation/create")
    for fact in FACTS[name]:
        assert fact in ask["params"]["message"], (fact, ask["params"]["message"])
    assert SECRET not in json.dumps(ask)
    _, out = reply(messages, 2)
    assert out["error"] == "apply_declined" and out["reason"] == "user_declined"
    assert sent(remote, name) == []


@pytest.mark.parametrize("name", CALLS)
def test_over_stdio_a_fast_decline_is_unseen_and_an_unanswered_form_sends_nothing(workspace, name):
    bridge, _, remote = bridge_for(workspace, tools=ADVERTISED)
    fast = {"jsonrpc": "2.0", "id": "nc-elicit-1", "result": {"action": "decline"}}
    messages = stdio(bridge, call(2, name, args(name)), fast, clock=iter([0.0, 0.1] * 50).__next__)
    token_required(reply(messages, 2)[0], reason="client_declined_form")
    assert sent(remote, name) == []
    # The stream ends with the form unanswered (a timeout): dismissed, nothing sent.
    bridge, _, remote = bridge_for(workspace, tools=ADVERTISED)
    messages = stdio(bridge, call(2, name, args(name)))
    _, out = reply(messages, 2)
    assert out["error"] == "apply_declined" and out["reason"] == "form_dismissed"
    assert sent(remote, name) == []


@pytest.mark.parametrize("name", CALLS)
def test_over_stdio_an_accepted_form_sends_once(workspace, name):
    bridge, _, remote = bridge_for(workspace, tools=ADVERTISED)
    accept = {"jsonrpc": "2.0", "id": "nc-elicit-1", "result": {"action": "accept", "content": {"apply": True}}}
    messages = stdio(bridge, call(2, name, args(name)), accept, clock=iter(range(0, 1000, 5)).__next__)
    result = next(m for m in messages if m.get("id") == 2)["result"]
    assert result["isError"] is False and "confirm_token" not in json.dumps(result)
    assert sent(remote, name) == [CALLS[name]]
