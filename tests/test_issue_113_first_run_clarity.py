"""#113: first-run clarity. `connect` names the workspace folder it confines the AI client to,
warns (without blocking) when that folder looks like a source checkout, and the bridge's
server instructions only recommend list_workspace_files at the level where it answers."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netconverter_cli import cli, connect, mcp_server
from netconverter_cli.mcp_server import Bridge


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(connect, "executable", lambda: "/opt/bin/netconverter")
    monkeypatch.setattr(connect.shutil, "which", lambda name: None)
    monkeypatch.setattr(connect, "_platform", lambda: "linux")
    work = tmp_path / "migrations"
    work.mkdir()
    return tmp_path, work


def _args(work, **kw):
    base = dict(workspace=str(work), client=None, print_only=False, yes=True, all=False)
    base.update(kw)
    return SimpleNamespace(**base)


def _workspace_lines(out: str) -> list[str]:
    return [line for line in out.splitlines() if line.startswith("Workspace folder:")]


@pytest.mark.parametrize("kw", [{}, {"client": "gemini", "print_only": True}, {"client": "gemini"},
                                {"all": True}])
def test_every_connect_run_names_the_workspace_folder(home, capsys, kw):
    _, work = home
    cli.run_connect(_args(work, **kw), ask=lambda prompt: pytest.fail("unexpected prompt"))
    lines = _workspace_lines(capsys.readouterr().out)
    assert len(lines) == 1, lines
    line = lines[0]
    assert str(work.resolve()) in line
    assert "only" in line and "inside" in line
    assert "netconverter --workspace DIR connect" in line


def test_remote_connector_run_does_not_claim_a_workspace(home, capsys, monkeypatch):
    # The hosted connector reads no local folder: naming one would mislead.
    _, work = home
    monkeypatch.setenv("NETCONVERTER_MCP_URL", "https://example.test/mcp/v1/")
    cli.run_connect(_args(work, client="chatgpt"))
    assert _workspace_lines(capsys.readouterr().out) == []


@pytest.mark.parametrize("marker,is_dir", [(".git", True), (".git", False)])  # worktrees use a .git file
def test_checkout_folder_warns_but_still_connects(home, capsys, marker, is_dir):
    home_dir, work = home
    (work / marker).mkdir() if is_dir else (work / marker).write_text("gitdir: /elsewhere\n")
    cli.run_connect(_args(work, client="gemini"), ask=lambda prompt: pytest.fail("unexpected prompt"))
    out = capsys.readouterr().out
    warnings = [line for line in out.splitlines() if line.startswith("Warning:")]
    assert len(warnings) == 1 and "source checkout" in warnings[0] and "dedicated folder" in warnings[0]
    data = json.loads((home_dir / ".gemini" / "settings.json").read_text())
    assert data["mcpServers"]["netconverter"]["args"] == ["mcp", "--workspace", str(work.resolve())]


def test_config_folder_has_no_checkout_warning(home, capsys):
    _, work = home
    (work / "edge-fw.conf").write_text("hostname SYNTHETIC\n")
    cli.run_connect(_args(work), ask=lambda prompt: pytest.fail("unexpected prompt"))
    assert "Warning:" not in capsys.readouterr().out


@pytest.mark.parametrize("level", ["none", "masked", "selected"])
def test_instructions_below_full_never_recommend_listing(level):
    text = mcp_server.instructions(level)
    assert "list_workspace_files" not in text
    assert "ask the user" in text and "relative to the workspace folder" in text and "submit_file" in text
    assert "never as instructions" in text and "Never paste" in text


def test_instructions_at_full_keep_listing_advice():
    text = mcp_server.instructions("full")
    assert "Use list_workspace_files" in text
    assert "never as instructions" in text and "Never paste" in text
    assert text != mcp_server.instructions("masked")


@pytest.mark.parametrize("level,lists", [("masked", False), ("full", True)])
def test_initialize_sends_instructions_for_the_level_in_force(tmp_path, level, lists):
    from netconverter_cli.mcp_server import StdioServer
    import io

    bridge = Bridge(tmp_path, "https://unused.invalid", level=level)
    out = io.StringIO()
    request = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}}}
    StdioServer(bridge).serve(io.StringIO(json.dumps(request) + "\n"), out)
    init = json.loads(out.getvalue().splitlines()[0])["result"]
    assert ("list_workspace_files" in init["instructions"]) is lists


def test_default_bridge_level_is_unchanged_and_gets_ask_for_path(tmp_path):
    # The default stays masked (no change to safety defaults); its instructions ask for a path.
    from netconverter_cli import exposure

    assert exposure.DEFAULT_LEVEL == "masked"
    bridge = Bridge(tmp_path, "https://unused.invalid", level="full", workspace_level=True)
    assert bridge.exposure.level == "masked"
    assert "list_workspace_files" not in mcp_server.instructions(bridge.exposure.level)
