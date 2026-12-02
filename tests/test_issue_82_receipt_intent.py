"""#82 (frozen): receipt intent comes from a real draft_id or approval_ref, never from a retry key.

Assistants commonly fill every optional schema field, sending ``draft_id: null`` or
``approval_ref: ""`` beside an ordinary ``job_id``/``revision``/``idempotency_key``
submission. Such a request carries no receipt: it takes the ordinary confirmed path
on any server, and the empty handles are not forwarded. A real handle beside an
empty one is still an incomplete receipt and is refused without local fallback.
"""
import json

import pytest

from tests.test_issue_2194_prescan_receipts import REQUEST, error, make_bridge


ORDINARY = {key: REQUEST[key] for key in ("job_id", "revision", "idempotency_key")}
EMPTY_HANDLES = [{"draft_id": None}, {"approval_ref": None}, {"draft_id": None, "approval_ref": None},
                 {"draft_id": "", "approval_ref": ""}, {"draft_id": None, "approval_ref": ""}]


@pytest.mark.parametrize("empty", EMPTY_HANDLES)
@pytest.mark.parametrize("offered", [False, True])
def test_empty_receipt_handles_are_an_ordinary_confirmed_submission(tmp_path, empty, offered):
    bridge, remote = make_bridge(tmp_path, offered=offered)
    asked = []
    bridge.confirm_apply = lambda details: asked.append(details) or "accept"

    result = bridge.call("submit_conversion", {**ORDINARY, **empty})

    assert result["isError"] is False, result
    assert len(asked) == 1 and asked[0]["revision"] == ORDINARY["revision"]
    # Empty handles are not forwarded: a receipt-aware server sees an ordinary request.
    assert remote.calls == [("submit_conversion", ORDINARY)]


@pytest.mark.parametrize("empty", EMPTY_HANDLES)
def test_empty_receipt_handles_keep_the_declined_confirmation(tmp_path, empty):
    bridge, remote = make_bridge(tmp_path, offered=False)
    bridge.confirm_apply = lambda _: "decline"
    assert error(bridge.call("submit_conversion", {**ORDINARY, **empty})) == "apply_declined"
    assert not remote.calls


def test_empty_receipt_handles_keep_the_confirm_token_round_trip(tmp_path):
    bridge, remote = make_bridge(tmp_path, offered=False)
    bridge.confirm_apply = lambda _: "client_declined"
    request = {**ORDINARY, "draft_id": None, "approval_ref": None}
    pending = bridge.call("submit_conversion", dict(request))
    assert error(pending) == "confirmation_required"
    token = json.loads(pending["content"][0]["text"])["confirm_token"]
    result = bridge.call("submit_conversion", {**request, "confirm_token": token})
    assert result["isError"] is False, result
    assert remote.calls == [("submit_conversion", ORDINARY)]


@pytest.mark.parametrize("real, empty", [("draft_id", "approval_ref"), ("approval_ref", "draft_id")])
@pytest.mark.parametrize("blank", [None, ""])
@pytest.mark.parametrize("offered", [False, True])
def test_one_real_handle_is_still_an_incomplete_receipt(tmp_path, real, empty, blank, offered):
    bridge, remote = make_bridge(tmp_path, offered=offered)
    result = bridge.call("submit_conversion", {**ORDINARY, real: REQUEST[real], empty: blank})
    assert error(result) == ("invalid_arguments" if offered else "server_upgrade_required")
    assert not remote.calls


def test_complete_receipt_and_server_refusal_are_unchanged(tmp_path):
    bridge, remote = make_bridge(tmp_path, accepted=False)
    assert error(bridge.call("submit_conversion", dict(REQUEST))) == "approval_required"
    assert remote.calls == [("submit_conversion", REQUEST)]


@pytest.mark.parametrize("handle", ["draft_id", "approval_ref"])
@pytest.mark.parametrize("value", [0, False, [], {}, "   "])
def test_non_string_or_blank_text_handles_are_not_silently_dropped(tmp_path, handle, value):
    # Only None and "" mean "absent"; any other value is receipt-shaped and validated.
    bridge, remote = make_bridge(tmp_path, offered=True)
    assert error(bridge.call("submit_conversion", {**ORDINARY, handle: value})) == "invalid_arguments"
    assert not remote.calls
