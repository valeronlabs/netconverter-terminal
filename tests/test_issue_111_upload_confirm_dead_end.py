"""#111: a user who names a file gets an upload or exact next steps, never a bare "declined".

Residual of #37 (demo 2026-12-01): the client accepted the confirmation without the
form's box, or declined without showing the form but slower than 1.5 s, and the bridge
told the assistant "the user declined ... do not retry". Nothing may be sent without a
ticked box, a conversation token or --no-upload-confirm; that does not change.
Synthetic data only.
"""

import json

import pytest

from netconverter_cli import activity
from tests.test_guided_prescan_037 import PRESCAN, bridge_for, reply, run, submit
from tests.test_mcp import CONFIG


@pytest.fixture
def workspace(tmp_path):
    (tmp_path / "configs").mkdir()
    (tmp_path / "configs" / "asa.cfg").write_bytes(CONFIG)
    return tmp_path


def _answer(action, content=None):
    result = {"action": action}
    if content is not None:
        result["content"] = content
    return {"jsonrpc": "2.0", "id": "nc-elicit-1", "result": result}


CONVERT = {"job_type": "convert", "target_vendor": "palo_alto_xml"}  # the demo's request


def _slow():
    return iter(range(0, 1000, 5)).__next__  # every answer takes 5 s: a person's pace


def test_accept_without_the_box_is_not_a_decline_and_the_conversation_yes_uploads(workspace):
    bridge, upstream, _ = bridge_for(workspace)
    sent = run(bridge, submit(2), _answer("accept"), submit(3), clock=_slow())
    first = reply(sent, 2)
    assert first["error"] == "confirmation_required" and first["reason"] == "client_declined_form"
    assert "user declined" not in first["message"].lower()
    # The client cannot show the box: no second form this session.
    assert sum(1 for m in sent if m.get("method") == "elicitation/create") == 1
    assert upstream.bodies() == []
    result = bridge.call("submit_file", {**PRESCAN, "confirm_token": first["confirm_token"]})
    assert result["isError"] is False and len(upstream.bodies()) == 1


def test_accept_with_an_empty_content_object_is_the_same(workspace):
    bridge, upstream, _ = bridge_for(workspace)
    out = reply(run(bridge, submit(2), _answer("accept", {}), clock=_slow()), 2)
    assert out["error"] == "confirmation_required" and upstream.bodies() == []


def test_an_unticked_box_stays_a_decline_and_says_what_to_do(workspace):
    bridge, upstream, _ = bridge_for(workspace)
    out = reply(run(bridge, submit(2, **CONVERT), _answer("accept", {"upload": False}), clock=_slow()), 2)
    assert out["error"] == "upload_declined" and "confirm_token" not in out and upstream.bodies() == []
    assert "--no-upload-confirm" in out["fix"] and "netconverter --workspace" in out["fix"]


def test_a_slow_decline_says_what_to_do_when_no_dialog_was_shown(workspace):
    bridge, upstream, _ = bridge_for(workspace)
    out = reply(run(bridge, submit(2, **CONVERT), _answer("decline"), clock=_slow()), 2)
    assert out["error"] == "upload_declined" and out["reason"] == "user_declined"
    assert "confirm_token" not in out and upstream.bodies() == []
    message = out["message"]
    assert "did not see" in message and "--no-upload-confirm" in message
    assert "NETCONVERTER_MCP_UPLOAD_CONFIRM=0" in out["fix"]
    assert out["command"].endswith("convert configs/asa.cfg --vendor cisco_asa --to palo_alto_xml")


def test_a_slow_dismissal_says_what_to_do(workspace):
    bridge, upstream, _ = bridge_for(workspace)
    out = reply(run(bridge, submit(2), _answer("cancel"), clock=_slow()), 2)
    assert out["error"] == "upload_declined" and out["reason"] == "form_dismissed"
    assert "--no-upload-confirm" in out["fix"] and upstream.bodies() == []


def test_a_declined_upload_leaves_a_metadata_line(workspace):
    bridge, _, _ = bridge_for(workspace)
    run(bridge, submit(2), _answer("decline"), clock=_slow())
    lines = activity.recent(workspace / ".netconverter")
    assert lines and lines[-1]["tool"] == "submit_file" and lines[-1]["status"] == "upload_declined"
    assert lines[-1]["error"] == "user_declined" and lines[-1]["path"] == "configs/asa.cfg"
    raw = (workspace / ".netconverter" / "bridge.jsonl").read_text()
    assert "hostname" not in raw.lower()  # metadata only, never the file's text


def test_a_path_outside_the_workspace_names_the_folder_and_the_fix(workspace, tmp_path_factory):
    outside = tmp_path_factory.mktemp("elsewhere") / "edge.cfg"
    outside.write_text("hostname synthetic-edge\n")
    bridge, upstream, _ = bridge_for(workspace)
    out = json.loads(bridge.call("submit_file", {**PRESCAN, "path": str(outside)})["content"][0]["text"])
    assert out["error"] == "invalid_path" and out["reason"] == "outside_workspace"
    assert out["workspace"] == str(workspace.resolve())
    assert str(workspace.resolve()) in out["message"] and "--workspace" in out["message"]
    assert upstream.bodies() == []
    lines = activity.recent(workspace / ".netconverter")
    assert lines[-1]["status"] == "invalid_path" and lines[-1]["error"] == "outside_workspace"
    assert "path" not in lines[-1]  # an outside path is not a workspace path: not logged


# -- review of PR #112: the pasteable command and what the fix text reveals ----------

import shlex  # noqa: E402
import sys  # noqa: E402

from netconverter_cli import mcp_server  # noqa: E402

# These file names (quotes, newlines) cannot exist on Windows; the Windows quoting is tested by the hook.
posix_names = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file names")


def _decline_for(workspace, name, level="full", **extra):
    (workspace / "configs" / name).write_bytes(CONFIG)
    bridge, upstream, _ = bridge_for(workspace, level=level)
    sent = run(bridge, submit(2, **{**CONVERT, "path": f"configs/{name}", **extra}), _answer("decline"),
               clock=_slow())
    out = reply(sent, 2)
    assert out["error"] == "upload_declined" and upstream.bodies() == []
    return out


@posix_names
@pytest.mark.parametrize("name", ['a"b.cfg', "$(touch pwned).cfg", "a`id`.cfg", "a;b.cfg", "it's.cfg",
                                  "a b&c|d>e.cfg"])
def test_the_terminal_command_is_quoted_for_the_shell(workspace, name, monkeypatch):
    monkeypatch.setattr(mcp_server, "_windows_shell", lambda: False)
    out = _decline_for(workspace, name)
    assert out["command"] in out["fix"]
    assert shlex.split(out["command"]) == [
        "netconverter", "--workspace", str(workspace.resolve()), "convert", f"configs/{name}",
        "--vendor", "cisco_asa", "--to", "palo_alto_xml"]


@posix_names
def test_a_workspace_folder_with_shell_characters_is_quoted_too(tmp_path, monkeypatch):
    monkeypatch.setattr(mcp_server, "_windows_shell", lambda: False)
    root = tmp_path / 'ws "$(id)" `x`;y'
    (root / "configs").mkdir(parents=True)
    out = _decline_for(root, "asa.cfg")
    assert shlex.split(out["command"])[:3] == ["netconverter", "--workspace", str(root.resolve())]


@posix_names
def test_a_file_name_that_looks_like_an_option_is_not_one(workspace, monkeypatch):
    monkeypatch.setattr(mcp_server, "_windows_shell", lambda: False)
    (workspace / "--server=https:").mkdir()
    out = _decline_for(workspace, "../--server=https:/x.cfg")
    argv = shlex.split(out["command"])
    assert argv[4] == "./--server=https:/x.cfg" and not any(a.startswith("--server") for a in argv)


@posix_names
@pytest.mark.parametrize("name", ["a\nb.cfg", "a\rb.cfg", "a\tb.cfg", "a\x1bb.cfg"])
def test_a_control_character_drops_the_command_but_keeps_the_advice(workspace, name, monkeypatch):
    monkeypatch.setattr(mcp_server, "_windows_shell", lambda: False)
    out = _decline_for(workspace, name)
    assert "command" not in out and "run this in a terminal" not in out["fix"]
    assert "--no-upload-confirm" in out["fix"]


@posix_names
def test_windows_gets_double_quotes_only_for_plain_names(workspace, monkeypatch):
    monkeypatch.setattr(mcp_server, "_windows_shell", lambda: True)
    plain = _decline_for(workspace, "edge 1.cfg")
    assert '"configs/edge 1.cfg"' in plain["command"]
    for name in ('a"b.cfg', "a%PATH%.cfg", "a$(x).cfg", "a`x.cfg", "a&b.cfg", "a!b.cfg", "a^b.cfg"):
        assert "command" not in _decline_for(workspace, name)


def test_the_disable_flag_is_not_the_first_resort(workspace, monkeypatch):
    monkeypatch.setattr(mcp_server, "_windows_shell", lambda: False)
    fix = _decline_for(workspace, "asa.cfg")["fix"]
    assert fix.index("run this in a terminal") < fix.index("--no-upload-confirm")
    assert "do not change the MCP server configuration yourself" in fix


@pytest.mark.parametrize("level", ["masked", "none"])
def test_below_full_the_workspace_folder_is_not_named(workspace, level, tmp_path_factory, monkeypatch):
    monkeypatch.setattr(mcp_server, "_windows_shell", lambda: False)
    root = str(workspace.resolve())
    out = _decline_for(workspace, "asa.cfg", level=level)
    assert root not in json.dumps(out)
    assert shlex.split(out["command"])[:2] == ["netconverter", "convert"]
    outside = tmp_path_factory.mktemp("elsewhere") / "edge.cfg"
    outside.write_text("hostname synthetic-edge\n")
    bridge, _, _ = bridge_for(workspace, level=level)
    refused = json.loads(bridge.call("submit_file", {**PRESCAN, "path": str(outside)})["content"][0]["text"])
    assert refused["reason"] == "outside_workspace" and root not in json.dumps(refused)
    assert "workspace" not in refused


def test_outside_the_workspace_says_nothing_about_whether_the_file_exists(workspace, tmp_path_factory):
    elsewhere = tmp_path_factory.mktemp("elsewhere")
    (elsewhere / "edge.cfg").write_text("hostname synthetic-edge\n")
    bridge, _, _ = bridge_for(workspace)
    answers = [json.loads(bridge.call("submit_file", {**PRESCAN, "path": str(elsewhere / name)})["content"][0]["text"])
               for name in ("edge.cfg", "missing.cfg")]
    assert answers[0] == answers[1]
