"""#123: apply_mapping_answers through the bridge names an explicit job and shows the answers.

Before this, a call without ``job_id`` was asked as "the selected job" and the token
(and the form) covered only the arguments: a ``select_job`` between the question and
the confirmed call moved the yes to another job. The question showed only how many
answers there were. Option 1 of the issue (owner decision, flagged on the PR): the
bridge requires an explicit ``job_id``, as it already does for ``rerun_job``. A call
without one is refused locally before anything is asked or sent; the question shows the
job id and a bounded, secret-stripped preview of the answers; the token is bound to the
tool, the exact arguments and that job. Synthetic data only.
"""

import copy
import io
import json

import pytest

from netconverter_cli import mcp_client_features as features
from netconverter_cli.mcp_server import StdioServer
from tests.test_guided_mapping_012 import ANSWERS, bridge_at

JOB_A = "tra_0123456789abcdef"
JOB_B = "tra_fedcba9876543210"
CRYPT = "$1$synth$abcdefgh12"
CALL = {"job_id": JOB_A, "idempotency_key": "synthetic-apply-123", "answers": [
    {"decision_id": "zone:<name:zone-a1b2>", "value": "trust"},
    {"decision_id": "nat:<name:nat-c3d4>", "value": True},
    {"decision_id": "user:<name:user-e5f6>", "value": CRYPT},
]}


def payload(result):
    return json.loads(result["content"][0]["text"])


def applied(server):
    return [json.loads(r.content)["params"]["arguments"] for r in server.requests
            if json.loads(r.content).get("method") == "tools/call"
            and json.loads(r.content)["params"]["name"] == "apply_mapping_answers"]


def call(**change):
    out = {**copy.deepcopy(CALL), **change}
    return {k: v for k, v in out.items() if v is not ...}


@pytest.mark.parametrize("job_id", [..., None, "", "the selected job", 7])
@pytest.mark.parametrize("forms", [True, False])
def test_a_call_without_an_explicit_job_is_refused_before_asking(tmp_path, job_id, forms):
    bridge, server = bridge_at(tmp_path, "masked")
    if forms:
        bridge.confirm_apply = lambda details: pytest.fail("refused before the question")
    out = payload(bridge.call("apply_mapping_answers", call(job_id=job_id)))
    assert out["error"] == "invalid_arguments" and "job_id" in out["message"]
    assert "nothing was asked or sent" in out["message"]
    assert "confirm_token" not in out and not bridge._confirm_tokens
    assert applied(server) == []


def test_the_advertised_schema_requires_the_job(tmp_path):
    bridge, _ = bridge_at(tmp_path, "masked")
    tool = next(t for t in bridge.list_tools() if t["name"] == "apply_mapping_answers")
    assert "job_id" in tool["inputSchema"]["required"]
    assert "confirm_token" in tool["inputSchema"]["properties"]


def test_the_question_names_the_job_and_previews_the_answers(tmp_path):
    bridge, server = bridge_at(tmp_path, "masked")
    seen = []
    bridge.confirm_apply = lambda details: seen.append(details) or "decline"
    bridge.call("apply_mapping_answers", call())
    assert seen[0]["job_id"] == JOB_A and seen[0]["answers"] == 3
    message = features.apply_request(seen[0], "2025-11-25")["message"]
    for fact in (JOB_A, "3 mapping answers", "zone:<name:zone-a1b2> = trust", "nat:<name:nat-c3d4> = true",
                 "user:<name:user-e5f6> = "):
        assert fact in message, (fact, message)
    assert "the selected job" not in message and CRYPT not in message and CRYPT not in json.dumps(seen)
    assert applied(server) == []


def test_without_forms_the_token_message_names_the_job_and_the_answers(tmp_path):
    bridge, server = bridge_at(tmp_path, "masked")
    out = payload(bridge.call("apply_mapping_answers", call()))
    assert out["error"] == "confirmation_required"
    for fact in (JOB_A, "zone:<name:zone-a1b2> = trust"):
        assert fact in out["message"], fact
    assert CRYPT not in out["message"] and applied(server) == []
    assert bridge.call("apply_mapping_answers", call(confirm_token=out["confirm_token"]))["isError"] is False
    assert applied(server) == [CALL]


def test_a_token_issued_for_one_job_is_refused_for_another(tmp_path):
    bridge, server = bridge_at(tmp_path, "masked")
    token = payload(bridge.call("apply_mapping_answers", call()))["confirm_token"]
    refused = payload(bridge.call("apply_mapping_answers", call(job_id=JOB_B, confirm_token=token)))
    assert refused["error"] == "invalid_confirm_token"
    # Nor without a job: that is refused as a missing job, the token stays unused.
    token = payload(bridge.call("apply_mapping_answers", call()))["confirm_token"]
    missing = payload(bridge.call("apply_mapping_answers", call(job_id=..., confirm_token=token)))
    assert missing["error"] == "invalid_arguments"
    changed = call(answers=[{"decision_id": "zone:<name:zone-a1b2>", "value": "untrust"}], confirm_token=token)
    assert payload(bridge.call("apply_mapping_answers", changed))["error"] == "invalid_confirm_token"
    assert applied(server) == []


def test_answers_it_cannot_show_are_refused_before_asking(tmp_path):
    bridge, server = bridge_at(tmp_path, "masked")
    bridge.confirm_apply = lambda details: pytest.fail("refused before the question")
    for answers in ("zone=trust", [ANSWERS["answers"][0]] * 201):
        out = payload(bridge.call("apply_mapping_answers", call(answers=answers)))
        assert out["error"] == "invalid_arguments", answers
    assert applied(server) == []


def test_over_stdio_the_form_shows_the_job_and_the_answers(tmp_path):
    bridge, server = bridge_at(tmp_path, "masked")
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-11-25", "capabilities": {"elicitation": {"form": {}}}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "apply_mapping_answers", "arguments": call()}},
        {"jsonrpc": "2.0", "id": "nc-elicit-1", "result": {"action": "accept", "content": {"apply": True}}},
    ]
    out = io.StringIO()
    stdio = StdioServer(bridge)
    stdio._clock = iter(range(0, 1000, 5)).__next__
    stdio.serve(io.StringIO("\n".join(json.dumps(m) for m in lines) + "\n"), out)
    sent = [json.loads(line) for line in out.getvalue().splitlines()]
    ask = next(m for m in sent if m.get("method") == "elicitation/create")["params"]["message"]
    assert JOB_A in ask and "zone:<name:zone-a1b2> = trust" in ask and CRYPT not in ask
    assert next(m for m in sent if m.get("id") == 2)["result"]["isError"] is False
    assert applied(server) == [CALL]
