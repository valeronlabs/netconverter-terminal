"""#123 review: submit_conversion through the bridge names an explicit prescan, as the other writes do.

The #123 fix required an explicit ``job_id`` for apply_mapping_answers,
propose_operations and request_submission_review, but an ordinary
``submit_conversion`` without one was still asked as "the selected job". The server
resolves a missing id from the ``select_job`` binding (following a selected
conversion back to its prescan), and the token covered only the arguments, so a
``select_job`` between the question and the confirmed call moved the yes to another
prescan: the same defect class. The bridge now refuses a call without an explicit
``job_id`` before anything is asked or sent (also under --no-upload-confirm, like the
others), advertises ``job_id`` as required, and no question says "the selected job".
The server approval-receipt path already required the job and is unchanged.
Synthetic data only.
"""

import copy
import json

import pytest

from netconverter_cli import mcp_client_features as features
from tests.test_guided_prescan_037 import bridge_for, payload, remote_calls

PSC_A = "psc_0123456789ab"
PSC_B = "psc_0123456789cd"
SUBMIT = {"job_id": PSC_A, "revision": 3, "acknowledge": ["nat_order"]}


@pytest.fixture
def workspace(tmp_path):
    return tmp_path


def sent(remote):
    return [c["arguments"] for c in remote_calls(remote) if c["name"] == "submit_conversion"]


def submit(**change):
    out = {**copy.deepcopy(SUBMIT), **change}
    return {k: v for k, v in out.items() if v is not ...}


@pytest.mark.parametrize("job_id", [..., None, "", "the selected job", 7])
@pytest.mark.parametrize("upload_confirm", [True, False])
def test_an_ordinary_submission_without_an_explicit_job_is_refused_before_asking(workspace, job_id,
                                                                                 upload_confirm):
    bridge, _, remote = bridge_for(workspace, upload_confirm=upload_confirm)
    bridge.confirm_apply = lambda details: pytest.fail("refused before the question")
    out = payload(bridge.call("submit_conversion", submit(job_id=job_id)))
    assert out["error"] == "invalid_arguments" and "job_id" in out["message"], out
    assert "nothing was asked or sent" in out["message"]
    assert "confirm_token" not in out and not bridge._confirm_tokens
    assert sent(remote) == []


def test_the_advertised_schema_requires_the_job(workspace):
    bridge, _, _ = bridge_for(workspace)
    tool = next(t for t in bridge.list_tools() if t["name"] == "submit_conversion")
    assert {"job_id", "revision"} <= set(tool["inputSchema"]["required"])


def test_the_question_names_the_prescan_and_a_token_is_bound_to_it(workspace):
    bridge, _, remote = bridge_for(workspace)
    seen = []
    bridge.confirm_apply = lambda details: seen.append(details) or "decline"
    bridge.call("submit_conversion", submit())
    message = features.apply_request(seen[0], "2025-11-25")["message"]
    assert PSC_A in message and "the selected job" not in message
    bridge.confirm_apply = None
    out = payload(bridge.call("submit_conversion", submit()))
    assert PSC_A in out["message"] and "the selected job" not in out["message"]
    refused = payload(bridge.call("submit_conversion", submit(job_id=PSC_B, confirm_token=out["confirm_token"])))
    assert refused["error"] == "invalid_confirm_token" and sent(remote) == []
    token = payload(bridge.call("submit_conversion", submit()))["confirm_token"]  # the refusal spent the first
    assert bridge.call("submit_conversion", submit(confirm_token=token))["isError"] is False
    assert sent(remote) == [SUBMIT]


@pytest.mark.parametrize("name, arguments", [
    ("submit_conversion", {"revision": 3}),
    ("propose_operations", {"changes": [{"operation": "policy.implicit_deny", "parameters": "deny"}]}),
    ("request_submission_review", {"revision": 3, "idempotency_key": "synthetic-review-123"}),
])
def test_no_job_tool_is_asked_for_the_selected_job(workspace, name, arguments):
    """A job-less call is refused before any question by form or token, never asked for "the selected job"."""
    bridge, _, remote = bridge_for(workspace)
    asked = []
    bridge.confirm_apply = lambda details: asked.append(details) or "accept"
    out = payload(bridge.call(name, copy.deepcopy(arguments)))
    assert out["error"] == "invalid_arguments" and asked == []
    bridge.confirm_apply = None
    out = payload(bridge.call(name, copy.deepcopy(arguments)))
    assert out["error"] == "invalid_arguments" and "the selected job" not in json.dumps(out)
    assert remote_calls(remote) == []
