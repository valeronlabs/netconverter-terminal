"""Frozen #84 (second part): reconnect works for every local client that can already hold the entry.

Synthetic temporary homes only; the real user's client configs are never read or written.
Claude Code is a fake ``claude`` program on PATH that keeps its user MCP servers in the
file the real CLI uses (``<config home>/.config.json`` when that legacy file exists, else
``.claude.json``) and refuses a second ``mcp add`` with the real CLI's message.
"""

import json
import os
import stat
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netconverter_cli import cli, connect, connect_openclaw

FAKE_CLAUDE = r'''#!{python}
import json, os, sys
from pathlib import Path
home = Path(os.environ["HOME"])
config_home = Path(os.environ.get("CLAUDE_CONFIG_DIR") or home / ".claude")
legacy = config_home / ".config.json"
path = legacy if legacy.exists() else Path(os.environ.get("CLAUDE_CONFIG_DIR") or home) / ".claude.json"
argv = sys.argv[1:]
with open(home / "claude-calls.jsonl", "a") as log:
    log.write(json.dumps(argv) + "\n")
if argv[:4] != ["mcp", "add", "--scope", "user"]:
    sys.exit(2)
name, command, args = argv[4], argv[6], argv[7:]
data = json.loads(path.read_text()) if path.exists() else {{}}
if name in (data.get("mcpServers") or {{}}):
    print(f"MCP server {{name}} already exists in user config", file=sys.stderr)
    sys.exit(1)
data.setdefault("mcpServers", {{}})[name] = {{"type": "stdio", "command": command, "args": args, "env": {{}}}}
path.write_text(json.dumps(data))
'''

OLD = {"type": "stdio", "command": "/old/netconverter", "args": ["mcp", "--workspace", "/old"],
       "env": {"NETCONVERTER_AUTH": "keyring"}}
OTHER = {"type": "http", "url": "https://example.test/mcp", "headers": {"Authorization": "synthetic-private-marker"}}


@pytest.fixture
def home(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "claude"
    fake.write_text(FAKE_CLAUDE.format(python=sys.executable))
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + "/usr/bin" + os.pathsep + "/bin")
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(connect, "executable", lambda: "/opt/bin/netconverter")
    monkeypatch.setattr(connect, "_platform", lambda: "darwin")
    work = tmp_path / "migration"
    work.mkdir()
    return tmp_path, work


def connect_yes(work, client):
    cli.run_connect(SimpleNamespace(workspace=str(work), client=client, yes=True, print_only=False),
                    ask=lambda prompt: pytest.fail("unexpected prompt"))


def claude_calls(home_dir):
    log = home_dir / "claude-calls.jsonl"
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


@pytest.mark.skipif(sys.platform == "win32", reason="the fake claude is a POSIX script")
@pytest.mark.parametrize("config_dir", [False, True], ids=["home", "CLAUDE_CONFIG_DIR"])
def test_claude_reconnect_updates_the_legacy_config_file_claude_actually_reads(home, monkeypatch, config_dir):
    home_dir, work = home
    base = home_dir / "custom-claude" if config_dir else home_dir / ".claude"
    base.mkdir(parents=True)
    if config_dir:
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(base))
    legacy = base / ".config.json"
    before = {"theme": "dark", "mcpServers": {"netconverter": OLD, "other": OTHER}}
    legacy.write_text(json.dumps(before))
    assert connect._claude_configured()

    connect_yes(work, "claude-code")

    after = json.loads(legacy.read_text())
    assert after["theme"] == "dark" and after["mcpServers"]["other"] == OTHER
    assert after["mcpServers"]["netconverter"] == {**OLD, "command": "/opt/bin/netconverter",
                                                   "args": ["mcp", "--workspace", str(work.resolve())]}
    assert json.loads((base / ".config.json.bak").read_text()) == before
    assert not (home_dir / ".claude.json").exists() and not (base / ".claude.json").exists()
    assert claude_calls(home_dir) == []  # an update never runs a remove/add pair


@pytest.mark.skipif(sys.platform == "win32", reason="the fake claude is a POSIX script")
def test_claude_first_connect_still_uses_claude_mcp_add(home):
    home_dir, work = home
    connect_yes(work, "claude-code")
    entry = json.loads((home_dir / ".claude.json").read_text())["mcpServers"]["netconverter"]
    assert entry["command"] == "/opt/bin/netconverter"
    assert claude_calls(home_dir)[0][:5] == ["mcp", "add", "--scope", "user", "netconverter"]
    connect_yes(work, "claude-code")  # a second run is an update, not a duplicate add
    assert len(claude_calls(home_dir)) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="the fake claude is a POSIX script")
def test_claude_duplicate_refusal_names_the_way_out(home, monkeypatch, capsys):
    """If claude still says the entry exists (a file the terminal cannot see), say what to do."""
    home_dir, work = home
    monkeypatch.setattr(connect, "_claude_user_path", lambda: home_dir / "elsewhere" / ".claude.json")
    (home_dir / ".claude.json").write_text(json.dumps({"mcpServers": {"netconverter": OLD}}))
    with pytest.raises(SystemExit) as failed:
        connect_yes(work, "claude-code")
    assert failed.value.code == 1
    err = capsys.readouterr().err
    assert "already exists" in err and "claude mcp remove netconverter -s user" in err
    assert json.loads((home_dir / ".claude.json").read_text()) == {"mcpServers": {"netconverter": OLD}}


CODEX_BEFORE = '''# synthetic codex config
model = "synthetic-model"

[mcp_servers.netconverter]
command = "/old/netconverter"
args = [
  "mcp",
  "--workspace",
  "/old",
]
env_vars = ["NETCONVERTER_AUTH", "SYNTHETIC_EXTRA"]
startup_timeout_sec = 30

[mcp_servers.netconverter.env]
SYNTHETIC_FLAG = "1"

[mcp_servers.other]
command = "other-server"  # keep me
args = ["serve"]
'''


def test_codex_reconnect_updates_the_table_in_place(home, capsys):
    home_dir, work = home
    path = home_dir / ".codex" / "config.toml"
    path.parent.mkdir()
    path.write_text(CODEX_BEFORE)
    before = tomllib.loads(CODEX_BEFORE)

    connect_yes(work, "codex")

    text = path.read_text()
    after = tomllib.loads(text)
    ours = after["mcp_servers"]["netconverter"]
    assert ours["command"] == "/opt/bin/netconverter"
    assert ours["args"] == ["mcp", "--workspace", str(work.resolve())]
    assert ours["env_vars"][:2] == ["NETCONVERTER_AUTH", "SYNTHETIC_EXTRA"]
    assert {"NETCONVERTER_API_KEY", "DBUS_SESSION_BUS_ADDRESS"} <= set(ours["env_vars"])
    assert ours["startup_timeout_sec"] == 30 and ours["env"] == {"SYNTHETIC_FLAG": "1"}
    for name in ("command", "args", "env_vars"):
        ours.pop(name), before["mcp_servers"]["netconverter"].pop(name)
    assert after == before  # nothing else changed
    assert "# synthetic codex config" in text and 'command = "other-server"  # keep me' in text
    assert (path.parent / "config.toml.bak").read_text() == CODEX_BEFORE

    connect_yes(work, "codex")  # already pointing here: nothing to change, not a failure
    assert path.read_text() == text
    assert "already" in capsys.readouterr().out


def test_codex_failed_update_keeps_the_original(home, monkeypatch):
    home_dir, work = home
    path = home_dir / ".codex" / "config.toml"
    path.parent.mkdir()
    path.write_text(CODEX_BEFORE)

    def fail(source, destination):
        raise OSError("synthetic replace failure")

    monkeypatch.setattr(connect.os, "replace", fail)
    with pytest.raises(SystemExit):
        connect_yes(work, "codex")
    assert path.read_text() == CODEX_BEFORE
    assert not list(path.parent.glob(".nc-*"))


def test_codex_inline_definition_is_left_for_a_hand_edit(home):
    home_dir, work = home
    path = home_dir / ".codex" / "config.toml"
    path.parent.mkdir()
    original = '[mcp_servers]\nnetconverter = { command = "/old/netconverter", args = ["mcp"] }\n'
    path.write_text(original)
    change = connect.plan("codex", work)
    assert not change.can_apply and str(path) in change.manual
    assert path.read_text() == original


@pytest.mark.parametrize("client,relative", [
    ("claude-desktop", "Library/Application Support/Claude/claude_desktop_config.json"),
    ("cursor", ".cursor/mcp.json"),
    ("gemini", ".gemini/settings.json"),
])
def test_json_clients_reconnect_preserving_other_servers(home, client, relative):
    home_dir, work = home
    path = home_dir / relative
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"keep": {"a": 1}, "mcpServers": {"netconverter": OLD, "other": OTHER}}))
    connect_yes(work, client)
    connect_yes(work, client)
    after = json.loads(path.read_text())
    assert after["keep"] == {"a": 1} and after["mcpServers"]["other"] == OTHER
    assert after["mcpServers"]["netconverter"]["args"] == ["mcp", "--workspace", str(work.resolve())]


def test_openclaw_already_connected_is_not_a_failure(home, monkeypatch, capsys):
    _, work = home
    monkeypatch.setattr(connect_openclaw.shutil, "which", lambda name: "/opt/bin/openclaw")
    monkeypatch.setattr(connect_openclaw, "current_entry", lambda: {
        "command": "/opt/bin/netconverter", "args": ["mcp", "--workspace", str(work.resolve())]})
    monkeypatch.setattr(connect_openclaw.subprocess, "run", lambda *a, **k: pytest.fail("no command runs"))
    connect_yes(work, "openclaw")
    assert "already" in capsys.readouterr().out


def test_codex_update_keeps_windows_line_endings(home):
    home_dir, work = home
    path = home_dir / ".codex" / "config.toml"
    path.parent.mkdir()
    path.write_bytes(CODEX_BEFORE.replace("\n", "\r\n").encode())
    connect_yes(work, "codex")
    raw = path.read_bytes()
    assert b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b"")
    assert tomllib.loads(raw.decode())["mcp_servers"]["netconverter"]["command"] == "/opt/bin/netconverter"


# Review pass (PR #103): the cases below pin what the first tests left unbitten.

def codex_config(home_dir, text):
    path = home_dir / ".codex" / "config.toml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)
    return path


def test_codex_same_command_other_folder_is_updated_not_already_connected(home, capsys):
    """'Already connected' needs command, args (the workspace) and env_vars to match, not the command alone."""
    home_dir, work = home
    path = codex_config(home_dir, CODEX_BEFORE.replace('"/old/netconverter"', '"/opt/bin/netconverter"'))
    connect_yes(work, "codex")
    ours = tomllib.loads(path.read_text())["mcp_servers"]["netconverter"]
    assert ours["args"] == ["mcp", "--workspace", str(work.resolve())]
    assert "already" not in capsys.readouterr().out


def test_codex_unrecognised_next_header_is_never_edited(home):
    """The re-parse check is the safety net: a header the line scanner cannot see is left for a hand edit."""
    home_dir, work = home
    original = CODEX_BEFORE.replace("[mcp_servers.netconverter.env]\nSYNTHETIC_FLAG = \"1\"\n\n", "").replace(
        "[mcp_servers.other]", '[mcp_servers."team/tools"]')
    path = codex_config(home_dir, original)
    change = connect.plan("codex", work)
    assert not change.can_apply and str(path) in change.manual
    assert path.read_text() == original


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need a privilege on Windows")
def test_codex_symlinked_config_is_written_through_the_link(home):
    """A dotfile-managed config stays a link to the managed file, which receives the update."""
    home_dir, work = home
    managed = home_dir / "dotfiles" / "codex.toml"
    managed.parent.mkdir()
    managed.write_text(CODEX_BEFORE)
    link = home_dir / ".codex" / "config.toml"
    link.parent.mkdir()
    link.symlink_to(managed)
    connect_yes(work, "codex")
    assert link.is_symlink() and link.resolve() == managed.resolve()
    assert tomllib.loads(managed.read_text())["mcp_servers"]["netconverter"]["command"] == "/opt/bin/netconverter"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
@pytest.mark.parametrize("client,relative", [("codex", ".codex/config.toml"), ("cursor", ".cursor/mcp.json")])
def test_read_only_config_is_refused_and_left_intact(home, capsys, client, relative):
    home_dir, work = home
    path = home_dir / relative
    path.parent.mkdir(parents=True)
    original = CODEX_BEFORE if client == "codex" else json.dumps({"mcpServers": {"netconverter": OLD}})
    path.write_text(original)
    path.chmod(0o444)
    try:
        with pytest.raises(SystemExit) as failed:
            connect_yes(work, client)
        assert failed.value.code == 1 and "read-only" in capsys.readouterr().err
        assert path.read_text() == original and not path.with_name(path.name + ".bak").exists()
    finally:
        path.chmod(0o644)


@pytest.mark.skipif(sys.platform == "win32", reason="the fake claude is a POSIX script")
def test_claude_empty_legacy_file_does_not_hide_claude_json(home):
    """Claude Code 2.1.x reads an empty legacy .config.json only when .claude.json is absent or unusable."""
    home_dir, work = home
    (home_dir / ".claude").mkdir()
    (home_dir / ".claude" / ".config.json").write_text("")
    (home_dir / ".claude.json").write_text(json.dumps({"mcpServers": {"netconverter": OLD, "other": OTHER}}))
    connect_yes(work, "claude-code")
    servers = json.loads((home_dir / ".claude.json").read_text())["mcpServers"]
    assert servers["netconverter"]["command"] == "/opt/bin/netconverter" and servers["other"] == OTHER
    assert (home_dir / ".claude" / ".config.json").read_text() == ""
