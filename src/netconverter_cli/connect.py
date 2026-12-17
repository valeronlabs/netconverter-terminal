"""Wire an AI assistant to the local bridge (`netconverter mcp`) for one folder.

Every change is shown first and applied only after an explicit yes. Reading a
client's config to see whether it is already connected never modifies it. An
edited JSON file keeps a ``.bak`` copy of what it replaced. Claude Code's new
MCP entries use ``claude mcp add``; existing user entries are updated atomically.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

SERVER_NAME = "netconverter"
# Variables the bridge reads whose names Gemini CLI strips from an MCP server's
# environment (it drops names containing KEY, TOKEN, AUTH, SECRET, PASSWORD,
# CREDENTIAL, ... unless the server's `env` lists them) and that Codex CLI never
# passes (it clears the environment except `env_vars`). Written as references
# ("$NAME"), never values (#14).
BRIDGE_ENV = (
    "NETCONVERTER_API_KEY", "NETCONVERTER_AUTH", "NETCONVERTER_MCP_AUTH",
    "NETCONVERTER_KEYRING_TIMEOUT_S", "NETCONVERTER_CREDENTIAL_STORE", "NETCONVERTER_CREDENTIAL_FILE",
    "NETCONVERTER_CREDENTIAL_PASSPHRASE", "NETCONVERTER_CREDENTIAL_PASSPHRASE_FILE",
)
# Managed egress (#156). Codex clears the environment, so it forwards these by name (the proxy URL and
# any userinfo stay in your environment). Gemini passes them through already (no sensitive word in the
# name), except a proxy URL with userinfo, which its value filter removes (documented as a manual
# step); a "$NAME" reference to an unset variable could reach the bridge as literal text, which
# the egress check refuses; so they are not written into Gemini's env.
EGRESS_ENV = ("NETCONVERTER_HTTPS_PROXY", "NETCONVERTER_CA_BUNDLE")
GEMINI_TRUST = ("Gemini CLI starts MCP servers only in a trusted folder: trust the folder you run "
                "gemini in when it asks, or with /permissions (or `gemini trust`).")


def executable() -> str:
    found = shutil.which("netconverter")
    if found:
        return str(Path(found).resolve())
    script = Path(sys.argv[0])
    return str(script.resolve()) if script.name == "netconverter" and script.exists() else "netconverter"


def _args(root: Path) -> list[str]:
    # No view flag (#13): the folder's exposure level (`netconverter privacy level`,
    # default masked) governs, and no flag or environment variable can raise it.
    # 0.4.4 wrote --strict, which would hold a connected assistant at masked.
    return ["mcp", "--workspace", str(root)]


def _program(command) -> str:
    """The program name of a command on any platform: C:\\...\\netconverter.exe -> netconverter."""
    name = re.split(r"[\\/]", str(command or ""))[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", name)


def _is_ours(entry) -> bool:
    if not isinstance(entry, dict):
        return False
    args = entry.get("args") or []
    return _program(entry.get("command")) == "netconverter" and bool(args) and args[0] == "mcp"


def _runs_bridge(entry) -> bool:
    """The entry starts the NetConverter bridge, however it is launched."""
    if _is_ours(entry):
        return True
    if not isinstance(entry, dict):
        return False
    args = [str(a).lower() for a in (entry.get("args") or [])]
    launcher = _program(entry.get("command")) in {"uvx", "uv", "pipx", "python", "python3", "py"}
    return launcher and "mcp" in args and any("netconverter-cli" in a or a == "netconverter" or
                                              a == "netconverter_cli.cli" for a in args)


def _read_json(path: Path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _write_text(path: Path, text: str, newline: str | None = None) -> None:
    """Replace ``path`` atomically, keeping a ``.bak`` of what it held; a failure leaves it as it was.

    A symlinked config (a dotfile manager's) is written through the link, which stays a link;
    a read-only one is refused, never replaced.
    """
    if path.is_symlink():
        path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not os.access(path, os.W_OK):
        raise RuntimeError(f"{path} is read-only; nothing was changed")
    if path.exists():
        shutil.copy2(path, path.with_name(path.name + ".bak"))
    fd, name = tempfile.mkstemp(prefix=".nc-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline=newline) as stream:
            stream.write(text)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def _write_json(path: Path, data: dict) -> None:
    _write_text(path, json.dumps(data, indent=2) + "\n")


@dataclass
class Change:
    key: str
    title: str
    where: str
    summary: str
    preview: str
    can_apply: bool = True
    manual: str = ""
    apply: Callable[[], str] = field(default=lambda: "")
    # Optional extra changes offered after this one applies, each with its own prompt.
    followups: list = field(default_factory=list)
    default_yes: bool = False
    # Already connected exactly so: nothing to apply, and not a failure (#84).
    unchanged: bool = False


def _diff(path: Path, before, after: dict) -> str:
    """A unified diff of a JSON file's change (before=None for a new file)."""
    old = [] if before is None else (json.dumps(before, indent=2) + "\n").splitlines(keepends=True)
    new = (json.dumps(after, indent=2) + "\n").splitlines(keepends=True)
    label = str(path)
    text = "".join(difflib.unified_diff(old, new, "/dev/null" if before is None else label, label))
    return text.rstrip("\n") or "(no change)"


@dataclass
class ClientSpec:
    title: str
    configured: Callable[[], bool]
    # "local" clients start the bridge themselves; "remote" ones (ChatGPT, claude.ai)
    # can only reach an HTTPS MCP server, so connect prints their setup steps.
    kind: str = "local"
    installed: Callable[[], bool] = lambda: True


def _claude_config_home() -> Path:
    directory = os.getenv("CLAUDE_CONFIG_DIR")
    return Path(directory) if directory else Path.home() / ".claude"


def _claude_user_path() -> Path:
    """The file Claude Code keeps user-scope MCP servers in, found the way Claude Code finds it.

    A non-empty legacy ``.config.json`` in Claude's config folder wins (#84: reading
    ``.claude.json`` instead missed the entry, so `claude mcp add` refused a duplicate);
    otherwise ``.claude.json`` in CLAUDE_CONFIG_DIR, or in the home folder. An empty legacy
    file does not hide ``.claude.json`` (Claude Code 2.1.x reads it then only when
    ``.claude.json`` is missing, and a missing entry goes through `claude mcp add` anyway).
    """
    legacy = _claude_config_home() / ".config.json"
    if legacy.is_file() and legacy.stat().st_size > 0:
        return legacy
    directory = os.getenv("CLAUDE_CONFIG_DIR")
    return (Path(directory) if directory else Path.home()) / ".claude.json"


def _claude_configured() -> bool:
    data = _read_json(_claude_user_path()) or {}
    scopes = [data.get("mcpServers") or {}]
    scopes += [(p or {}).get("mcpServers") or {} for p in (data.get("projects") or {}).values()
               if isinstance(p, dict)]
    return any(_is_ours(entry) for scope in scopes if isinstance(scope, dict) for entry in scope.values())


def _cursor_path() -> Path:
    return Path.home() / ".cursor" / "mcp.json"


def _cursor_configured() -> bool:
    data = _read_json(_cursor_path()) or {}
    return any(_is_ours(e) for e in (data.get("mcpServers") or {}).values())


def _codex_path() -> Path:
    return Path.home() / ".codex" / "config.toml"


def _codex_servers() -> dict:
    try:
        return tomllib.loads(_codex_path().read_text(encoding="utf-8")).get("mcp_servers") or {}
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def _codex_configured() -> bool:
    return any(_is_ours(e) for e in _codex_servers().values())


_TOML_HEADER = re.compile(r"^\s*\[\[?\s*[A-Za-z0-9_.\"' -]+\]\]?\s*(#.*)?$")
_CODEX_OWN_HEADER = re.compile(rf"^\s*\[\s*mcp_servers\s*\.\s*\"?{SERVER_NAME}\"?\s*\]\s*(#.*)?$")
_CODEX_KEYS = re.compile(r"^\s*\"?(command|args|env_vars)\"?\s*=")


def _codex_update(text: str, values: dict) -> str | None:
    """``text`` with command/args/env_vars of [mcp_servers.netconverter] set to ``values`` (#84).

    Only those keys change: the table's other keys and sub-tables, every other table, comments
    and line endings stay as written. None when the table is not one plain ``[...]`` table or
    the result would parse to anything but that change; the caller then asks for a hand edit.
    """
    try:
        expected = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None
    lines = text.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if _CODEX_OWN_HEADER.match(line.rstrip("\r\n"))]
    if len(starts) != 1:
        return None
    start = starts[0]
    end = next((i for i in range(start + 1, len(lines)) if _TOML_HEADER.match(lines[i].rstrip("\r\n"))),
               len(lines))
    eol = "\r\n" if lines[start].endswith("\r\n") else "\n"
    body, i = [], start + 1
    while i < end:
        if not _CODEX_KEYS.match(lines[i]):
            body.append(lines[i])
            i += 1
            continue
        for j in range(i + 1, end + 1):  # a value may span lines (a multi-line array)
            try:
                tomllib.loads("".join(lines[i:j]))
                break
            except tomllib.TOMLDecodeError:
                continue
        else:
            return None
        i = j
    header = lines[start] if lines[start].endswith(("\n", "\r")) else lines[start] + eol
    keys = [f"{name} = {json.dumps(value)}{eol}" for name, value in values.items()]
    updated = "".join(lines[:start] + [header] + keys + body + lines[end:])
    table = (expected.get("mcp_servers") or {}).get(SERVER_NAME)
    if not isinstance(table, dict):
        return None
    table.update(values)
    try:
        return updated if tomllib.loads(updated) == expected else None
    except tomllib.TOMLDecodeError:
        return None


def _platform() -> str:
    return sys.platform


def _desktop_path() -> Path | None:
    """Claude Desktop's config file; None where Claude Desktop does not run."""
    platform = _platform()
    if platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    if platform == "win32":
        appdata = os.getenv("APPDATA")
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        return base / "Claude" / "claude_desktop_config.json"
    return None


def _desktop_configured() -> bool:
    path = _desktop_path()
    data = (_read_json(path) or {}) if path else {}
    return any(_is_ours(e) for e in (data.get("mcpServers") or {}).values())


def _claude_settings_path() -> Path:
    return _claude_config_home() / "settings.json"


def read_deny_rule(root: Path) -> str:
    """Claude Code permission rule denying direct reads under ``root``.

    In Claude Code rules ``//`` marks an absolute path (``/x`` alone is relative
    to the settings file); a Windows drive ``C:\\x`` is written ``//c/x``.
    """
    posix = Path(root).as_posix()
    drive = re.match(r"([A-Za-z]):/?(.*)", posix)
    path = f"//{drive.group(1).lower()}/{drive.group(2)}" if drive else "/" + posix
    return f"Read({path.rstrip('/')}/**)"


def edit_deny_rule(root: Path) -> str:
    """The matching Edit rule (Claude Code's Edit rules cover every file-editing tool)."""
    return "Edit" + read_deny_rule(root)[len("Read"):]


def _too_broad_for_deny(root: Path) -> bool:
    """A deny rule on the home folder (or anything containing it, or a filesystem root)
    would stop Claude Code reading every project; it is only offered for a dedicated folder."""
    root = Path(root).resolve()
    home = Path.home().resolve()
    return root == home or home.is_relative_to(root) or root.parent == root


def plan_claude_read_deny(root: Path, rules: list[str] | None = None) -> Change:
    """Merge deny ``rules`` (default: the folder's Read rule) into Claude Code's user settings.

    `netconverter privacy apply --client claude-code` passes the Read and Edit rules (#13).
    """
    path = _claude_settings_path()
    wanted = list(rules) if rules else [read_deny_rule(root)]
    rule = ", ".join(wanted)
    title, where = "Claude Code read rule", str(path)
    if _too_broad_for_deny(root):
        return Change("claude-code-deny", title, where,
                      f"Skipped: {root} is your home folder (or contains it), and a read rule there "
                      "would stop Claude Code reading every project. Use a dedicated folder for "
                      "configurations, e.g. `netconverter --workspace ~/migrations connect claude-code`.",
                      rule, can_apply=False, manual="Nothing was changed.")
    data = _read_json(path)
    permissions = data.get("permissions", {}) if isinstance(data, dict) else None
    deny = permissions.get("deny", []) if isinstance(permissions, dict) else None
    if not isinstance(deny, list):
        block = json.dumps({"permissions": {"deny": wanted}}, indent=2)
        return Change("claude-code-deny", title, where,
                      f"{path} could not be merged safely; add the deny rule by hand.",
                      block, can_apply=False, manual=f"Add {rule} to permissions.deny in {path}.")
    if all(r in deny for r in wanted):
        return Change("claude-code-deny", title, where, f"{path} already denies {rule}.", rule,
                      can_apply=False, manual="Nothing to change.")
    after = json.loads(json.dumps(data))
    after_deny = after.setdefault("permissions", {}).setdefault("deny", [])
    after_deny.extend(r for r in wanted if r not in after_deny)

    def write() -> str:
        current = _read_json(path)  # re-read: never drop a change made since the preview
        if not isinstance(current, dict):
            raise RuntimeError(f"{path} is no longer valid JSON; nothing was changed")
        rules = current.setdefault("permissions", {}).setdefault("deny", [])
        if not isinstance(rules, list):
            raise RuntimeError(f"{path} permissions.deny is not a list; nothing was changed")
        rules.extend(r for r in wanted if r not in rules)
        _write_json(path, current)
        return (f"Claude Code will not read files in this folder directly ({rule}); "
                "it works on them through the bridge. Restart Claude Code to apply.")
    return Change("claude-code-deny", title, where,
                  "Stop Claude Code reading this folder's files directly. The bridge uploads "
                  "configurations by path, so the assistant never needs their text.",
                  _diff(path, data if path.exists() else None, after), apply=write, default_yes=True)


def _json_servers_configured(path: Path | None) -> bool:
    data = (_read_json(path) or {}) if path else {}
    servers = data.get("mcpServers") or {}
    return isinstance(servers, dict) and any(_is_ours(e) for e in servers.values())


def _gemini_path() -> Path:
    return Path.home() / ".gemini" / "settings.json"


def _windsurf_path() -> Path:
    """Legacy Windsurf Cascade; Windsurf is now Devin Desktop (2026-06)."""
    return Path.home() / ".codeium" / "windsurf" / "mcp_config.json"


def _devin_path() -> Path:
    """Devin CLI and Devin Desktop's default agent (docs.devin.ai, checked 2026-10-29)."""
    if _platform() == "win32":
        appdata = os.getenv("APPDATA")
        return (Path(appdata) if appdata else Path.home() / "AppData" / "Roaming") / "devin" / "mcp_config.json"
    base = os.getenv("XDG_CONFIG_HOME")
    return (Path(base) if base else Path.home() / ".config") / "devin" / "mcp_config.json"


def _lmstudio_path() -> Path:
    return Path.home() / ".lmstudio" / "mcp.json"


def _exists(path_of: Callable[[], Path]) -> Callable[[], bool]:
    """Installed when the client's config folder exists (resolved per call, never at import)."""
    return lambda: path_of().parent.exists()


def _direct_server_names(servers: dict) -> list[str]:
    """Older NetConverter entries that one `netconverter` bridge entry replaces.

    Two kinds, judged by what an entry runs or points at, never by its name:
    - a direct entry for the NetConverter MCP server, which honours only known
      apps (the bridge's own client and enrolled client-metadata URLs), so a
      desktop assistant's direct entry is refused with oauth_client_not_enrolled;
    - another bridge entry under a different name (netconverter-local, a uvx
      netconverter-cli launch, ...), which shows the assistant the same tools twice.
    """
    hosts = {urlparse(remote_url()).hostname, "api.netconverter.ai"}
    names = []
    for name, entry in (servers or {}).items():
        if name == SERVER_NAME or not isinstance(entry, dict):
            continue
        url = entry.get("url") or entry.get("serverUrl")
        if (isinstance(url, str) and urlparse(url).hostname in hosts) or _runs_bridge(entry):
            names.append(name)
    return sorted(names)


def _replacing(names: list[str]) -> str:
    if not names:
        return ""
    return (f" Removes {len(names)} older NetConverter entr{'y' if len(names) == 1 else 'ies'} "
            f"({', '.join(names)}), so the assistant sees one NetConverter server: the bridge. "
            "A direct server entry is refused by NetConverter, and a second bridge entry is a duplicate.")


def _plan_json_servers(key: str, title: str, path: Path, entry: dict, done: str) -> Change:
    """Merge mcpServers.netconverter into a client's JSON config, keeping every other key."""
    block = json.dumps({"mcpServers": {SERVER_NAME: entry}}, indent=2)
    data = _read_json(path)
    if data is None or not isinstance(data.get("mcpServers", {}), dict):
        return Change(key, title, str(path),
                      f"{title}'s config is not valid JSON (or mcpServers is not an object); edit it by hand.",
                      block, can_apply=False, manual=f"Add the block above to {path}.")
    after = json.loads(json.dumps(data))
    direct = _direct_server_names(after.get("mcpServers"))
    for name in direct:
        after["mcpServers"].pop(name)
    after.setdefault("mcpServers", {})[SERVER_NAME] = entry

    def write() -> str:
        current = _read_json(path)  # re-read: never drop a change made since the preview
        if current is None or not isinstance(current.get("mcpServers", {}), dict):
            raise RuntimeError(f"{path} is no longer valid JSON; nothing was changed")
        for name in _direct_server_names(current.get("mcpServers")):
            current["mcpServers"].pop(name)
        current.setdefault("mcpServers", {})[SERVER_NAME] = entry
        _write_json(path, current)
        return f"Updated {path}. {done}"
    return Change(key, title, str(path),
                  f"Sets mcpServers.{SERVER_NAME} in {path}, keeping everything else (backup: .bak)."
                  + _replacing(direct),
                  _diff(path, data if path.exists() else None, after), apply=write)


def _plan_codex_update(path: Path, existing, exe: str, args: list[str], forward: list[str], block: str) -> Change:
    """Reconnect Codex: point the existing [mcp_servers.netconverter] at this folder in place (#84)."""
    title, table = "Codex CLI", f"[mcp_servers.{SERVER_NAME}]"

    def values(current) -> dict:
        names = current.get("env_vars") if isinstance(current, dict) else None
        names = [n for n in names if isinstance(n, str)] if isinstance(names, list) else []
        return {"command": exe, "args": args, "env_vars": names + [n for n in forward if n not in names]}

    wanted = values(existing)
    if isinstance(existing, dict) and all(existing.get(k) == v for k, v in wanted.items()):
        return Change("codex", title, str(path), f"{path} already has {table} for this folder.",
                      block.strip(), can_apply=False, manual="Nothing to change.", unchanged=True)
    try:
        before = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        before = None
    after = _codex_update(before, wanted) if before is not None else None
    if after is None:
        return Change("codex", title, str(path), f"{path} already has {table}, written in a form "
                      "connect does not rewrite safely.", block.strip(), can_apply=False,
                      manual=f"Edit {table} in {path} so command, args and env_vars match the block above.")

    def write() -> str:
        try:  # re-read: never drop a change made since the preview
            current = path.read_bytes().decode("utf-8")
            servers = tomllib.loads(current).get("mcp_servers") or {}
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            raise RuntimeError(f"{path} can no longer be read as TOML; nothing was changed") from None
        updated = _codex_update(current, values(servers.get(SERVER_NAME)))
        if updated is None:
            raise RuntimeError(f"{path} changed since the preview and cannot be updated safely; "
                               "nothing was changed")
        _write_text(path, updated, newline="")
        return f"Updated {table} in {path} (backup: .bak). Restart Codex."
    diff = "".join(difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True),
                                        str(path), str(path))).rstrip("\n")
    return Change("codex", title, str(path),
                  f"Points {table} in {path} at this folder, keeping its other keys, every other "
                  "server and setting (backup: .bak).", diff or block.strip(), apply=write)


def remote_url() -> str:
    from .remote_mcp import DEFAULT_MCP_URL
    return os.getenv("NETCONVERTER_MCP_URL", DEFAULT_MCP_URL).rstrip("/")


REMOTE_STEPS = {
    "chatgpt": (
        "ChatGPT",
        "In ChatGPT: Settings → Apps & Connectors → Advanced settings → turn on Developer mode, "
        "then Create (custom connector).\n"
        "  Name:            NetConverter\n"
        "  MCP server URL:  {url}\n"
        "  Authentication:  OAuth. Under advanced OAuth settings enter the NetConverter OAuth\n"
        "                   client ID your administrator gives you, then sign in with your\n"
        "                   NetConverter account when asked.\n"
        "Then enable NetConverter in a chat from the + menu (Developer mode).\n"
        "For local files, use a local MCP connection (Codex or a compatible ChatGPT desktop\n"
        "execution mode), distinct from this hosted connector. In your migrations folder run\n"
        "`netconverter connect codex` and, for the guided-migration tools,\n"
        "`netconverter privacy level full`; then reconnect that client's MCP session. Verify\n"
        "submit_file is listed. Running Terminal alone does not pair a folder to the hosted\n"
        "connector. See docs/connect/chatgpt.md for the local/hosted distinction and approval flow."),
    "claude-ai": (
        "claude.ai (web and mobile)",
        "On claude.ai: Settings → Connectors → Add custom connector.\n"
        "  Name:  NetConverter\n"
        "  URL:   {url}\n"
        "  Advanced settings → OAuth Client ID: the NetConverter OAuth client ID your\n"
        "  administrator gives you.\n"
        "Click Connect and sign in with your NetConverter account."),
}


def plan_remote(key: str) -> Change:
    title, steps = REMOTE_STEPS[key]
    url = remote_url()
    return Change(key, title, title,
                  f"This {title} connection uses NetConverter's hosted MCP rather than this folder's "
                  "bridge. You get server-side jobs, results, account and knowledge tools; available "
                  "guided operations depend on the server and your account. It does not expose this "
                  "computer's files. To submit a local configuration, use a local client "
                  "(Claude Desktop, Claude Code, Cursor, Gemini CLI …) with this bridge. "
                  "Your NetConverter administrator must have MCP access enabled for your account.",
                  steps.format(url=url), can_apply=False,
                  manual="Follow the steps above in the app; nothing on this computer needs to change.")


def _vscode_configured(root: Path | None = None) -> bool:
    data = _read_json((root or Path.cwd()) / ".vscode" / "mcp.json") or {}
    return any(_is_ours(e) for e in (data.get("servers") or {}).values())


CLIENTS = {
    "claude-code": ClientSpec("Claude Code", _claude_configured,
                              installed=lambda: bool(shutil.which("claude")) or _claude_user_path().exists()),
    "claude-desktop": ClientSpec("Claude Desktop", _desktop_configured,
                                 installed=lambda: bool(_desktop_path()) and _desktop_path().parent.exists()),
    "cursor": ClientSpec("Cursor", _cursor_configured, installed=_exists(_cursor_path)),
    "vscode": ClientSpec("VS Code", _vscode_configured,
                         installed=lambda: bool(shutil.which("code"))),
    "codex": ClientSpec("Codex CLI", _codex_configured, installed=_exists(_codex_path)),
    "gemini": ClientSpec("Gemini CLI", lambda: _json_servers_configured(_gemini_path()),
                         installed=lambda: bool(shutil.which("gemini")) or _gemini_path().parent.exists()),
    "windsurf": ClientSpec("Windsurf", lambda: _json_servers_configured(_windsurf_path()),
                           installed=_exists(_windsurf_path)),
    "devin": ClientSpec("Devin Desktop / Devin CLI", lambda: _json_servers_configured(_devin_path()),
                        installed=lambda: bool(shutil.which("devin")) or _devin_path().parent.exists()),
    "lmstudio": ClientSpec("LM Studio", lambda: _json_servers_configured(_lmstudio_path()),
                           installed=lambda: (Path.home() / ".lmstudio").exists()),
    "openclaw": ClientSpec("OpenClaw", lambda: _openclaw().current_entry() is not None
                           and _is_ours(_openclaw().current_entry()),
                           installed=lambda: _openclaw().installed()),
    "chatgpt": ClientSpec("ChatGPT", lambda: False, kind="remote"),
    "claude-ai": ClientSpec("claude.ai (web and mobile)", lambda: False, kind="remote"),
}


def _openclaw():
    from . import connect_openclaw
    return connect_openclaw


def plan_remove(key: str, root: Path) -> Change:
    """Undo `connect <client>`; only OpenClaw has a remove path so far (#14)."""
    if key == "openclaw":
        return _openclaw().plan_remove(Change)
    return Change(key, CLIENTS[key].title if key in CLIENTS else key, key,
                  f"--remove is not available for {key} yet; delete its '{SERVER_NAME}' entry by hand.",
                  "", can_apply=False, manual="Nothing was changed.")


def installed_local_clients() -> list[str]:
    """Local clients that look installed on this computer (for connect --all)."""
    out = []
    for key, spec in CLIENTS.items():
        if spec.kind != "local" or key == "vscode":  # VS Code is per folder, not per user
            continue
        try:
            if spec.installed():
                out.append(key)
        except Exception:
            continue
    return out


def plan(key: str, root: Path) -> Change:
    root = Path(root).resolve()
    exe = executable()
    if key == "claude-code":
        argv = ["claude", "mcp", "add", "--scope", "user", SERVER_NAME, "--", exe, *_args(root)]
        found = shutil.which("claude")
        path = _claude_user_path()
        entry = {"type": "stdio", "command": exe, "args": _args(root)}
        data = _read_json(path)
        if data is None or not isinstance(data.get("mcpServers", {}), dict):
            return Change(key, "Claude Code", str(path),
                          "Claude Code's user config cannot be merged safely; nothing was changed.",
                          json.dumps({"mcpServers": {SERVER_NAME: entry}}, indent=2),
                          can_apply=False, manual=f"Repair the JSON object and mcpServers object in {path}, then retry.")
        replacing = SERVER_NAME in data.get("mcpServers", {})

        def run() -> str:
            current = _read_json(path)  # keep changes made after the preview
            if current is None or not isinstance(current.get("mcpServers", {}), dict):
                raise RuntimeError(f"{path} cannot be merged safely; nothing was changed")
            servers = current.get("mcpServers", {})
            if SERVER_NAME in servers:
                # Claude has no replace flag. Never remove first: a failed add
                # would strand the user's working entry. Only replace our key.
                replacement = dict(entry)
                previous = servers[SERVER_NAME]
                if isinstance(previous, dict) and isinstance(previous.get("env"), dict):
                    replacement["env"] = previous["env"]
                if previous != replacement:
                    servers[SERVER_NAME] = replacement
                    _write_json(path, current)
                return "Claude Code: restart it or run /mcp to see the netconverter tools."
            done = subprocess.run([found, *argv[1:]], capture_output=True, text=True, timeout=60)
            if done.returncode != 0:
                message = (done.stderr or done.stdout or "claude mcp add failed").strip()[:300]
                if "already exists" in message:  # an entry in a file this terminal did not find (#84)
                    message += (f". Claude Code keeps a '{SERVER_NAME}' entry outside {path}; nothing was "
                                f"changed. Run `claude mcp remove {SERVER_NAME} -s user`, then "
                                "`netconverter connect claude-code` again.")
                raise RuntimeError(message)
            return "Claude Code: restart it or run /mcp to see the netconverter tools."
        return Change(key, "Claude Code", "Claude Code (user scope)",
                      (f"Updates mcpServers.{SERVER_NAME} in {path}, keeping its environment and all "
                       "other servers and settings (backup: .bak)." if replacing else
                       f"Adds the '{SERVER_NAME}' MCP server for this folder."),
                      (json.dumps({"mcpServers": {SERVER_NAME: entry}}, indent=2) if replacing else
                       " ".join(argv)), can_apply=bool(found),
                      manual="Claude Code is not on PATH. Run the command above in a terminal where it is.",
                      apply=run, followups=[plan_claude_read_deny(root)])
    if key == "claude-desktop":
        path = _desktop_path()
        entry = {"command": exe, "args": _args(root)}
        block = json.dumps({"mcpServers": {SERVER_NAME: entry}}, indent=2)
        if path is None:
            return Change(key, "Claude Desktop", "Claude Desktop",
                          "Claude Desktop for Linux is a beta whose config file location is not documented, "
                          "so connect does not edit it.", block, can_apply=False,
                          manual="In Claude Desktop: Settings → Developer → Edit Config, add the block above "
                                 "to claude_desktop_config.json, then restart Claude Desktop.")
        return _plan_json_servers(key, "Claude Desktop", path, entry,
                                  "Quit and reopen Claude Desktop to load the netconverter tools.")
    if key == "gemini":
        entry = {"command": exe, "args": _args(root), "env": {name: "$" + name for name in BRIDGE_ENV}}
        change = _plan_json_servers(key, "Gemini CLI", _gemini_path(), entry,
                                    "Restart gemini, then run /mcp to see the netconverter tools. " + GEMINI_TRUST)
        change.summary += (" Lists the NetConverter variables in env (Gemini removes variables named like "
                           "KEY, AUTH or CREDENTIAL otherwise). " + GEMINI_TRUST)
        return change
    if key == "windsurf":
        change = _plan_json_servers(key, "Windsurf", _windsurf_path(), {"command": exe, "args": _args(root)},
                                    "Refresh MCP servers in Windsurf (Cascade → MCP) or restart it.")
        change.summary += (" This is the legacy Windsurf Cascade config; Windsurf is now Devin Desktop, "
                           "whose default agent reads `connect devin`'s file.")
        return change
    if key == "devin":
        return _plan_json_servers(key, "Devin Desktop / Devin CLI", _devin_path(),
                                  {"command": exe, "args": _args(root)},
                                  "Restart Devin Desktop (or devin); `devin mcp list` shows the server.")
    if key == "lmstudio":
        return _plan_json_servers(key, "LM Studio", _lmstudio_path(), {"command": exe, "args": _args(root)},
                                  "Restart LM Studio; use a tool-capable model to call the netconverter tools.")
    if key in REMOTE_STEPS:
        return plan_remote(key)
    if key == "openclaw":
        return _openclaw().plan(Change, root, exe, _args(root))
    if key == "cursor":
        path = _cursor_path()
        data = _read_json(path)
        entry = {"command": exe, "args": _args(root)}
        preview = json.dumps({"mcpServers": {SERVER_NAME: entry}}, indent=2)
        if data is None:
            return Change(key, "Cursor", str(path), "Cursor's mcp.json is not valid JSON; edit it by hand.",
                          preview, can_apply=False, manual=f"Add the block above to {path}.")

        direct = _direct_server_names(data.get("mcpServers"))

        def write() -> str:
            servers = data.setdefault("mcpServers", {})
            for name in _direct_server_names(servers):
                servers.pop(name)
            servers[SERVER_NAME] = entry
            _write_json(path, data)
            return f"Updated {path}. Cursor picks it up after a reload."
        return Change(key, "Cursor", str(path), f"Sets mcpServers.{SERVER_NAME} in {path}." + _replacing(direct),
                      preview, apply=write)
    if key == "vscode":
        path = root / ".vscode" / "mcp.json"
        data = _read_json(path)
        entry = {"type": "stdio", "command": exe, "args": _args(root)}
        preview = json.dumps({"servers": {SERVER_NAME: entry}}, indent=2)
        if data is None:
            return Change(key, "VS Code", str(path), "This folder's .vscode/mcp.json is not valid JSON.",
                          preview, can_apply=False, manual=f"Add the block above to {path}.")

        def write() -> str:
            data.setdefault("servers", {})[SERVER_NAME] = entry
            _write_json(path, data)
            return f"Updated {path}. Open this folder in VS Code and start the server from MCP: List Servers."
        return Change(key, "VS Code", str(path), f"Sets servers.{SERVER_NAME} in this folder's .vscode/mcp.json.",
                      preview, apply=write)
    if key == "codex":
        path = _codex_path()
        # Codex clears the server's environment; env_vars forwards these by name (values stay in yours).
        forward = [*BRIDGE_ENV, *EGRESS_ENV, "DBUS_SESSION_BUS_ADDRESS"]
        block = (f"\n[mcp_servers.{SERVER_NAME}]\ncommand = {json.dumps(exe)}\n"
                 f"args = {json.dumps(_args(root))}\nenv_vars = {json.dumps(forward)}\n")
        existing = _codex_servers().get(SERVER_NAME)
        if existing is not None:
            return _plan_codex_update(path, existing, exe, _args(root), forward, block)

        def append() -> str:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                shutil.copy2(path, path.with_name(path.name + ".bak"))
            with path.open("a", encoding="utf-8") as stream:
                stream.write(block)
            return f"Appended [mcp_servers.{SERVER_NAME}] to {path}. Restart Codex."
        return Change(key, "Codex CLI", str(path), f"Appends [mcp_servers.{SERVER_NAME}] to {path}.",
                      block.strip(), apply=append)
    raise ValueError(f"Unknown AI client {key!r}; choose one of {', '.join(CLIENTS)}")


def configured_clients(root: Path | None = None) -> list[str]:
    out = []
    for key, spec in CLIENTS.items():
        if spec.kind != "local":
            continue
        try:
            ok = _vscode_configured(root) if key == "vscode" else spec.configured()
        except Exception:
            ok = False
        if ok:
            out.append(spec.title)
    return out
