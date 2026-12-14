"""A running Windows launcher must survive an update attempt (#129)."""

import hashlib
import os
import subprocess
from pathlib import Path

import httpx
import pytest

from netconverter_cli import update
from test_update import GitHub, WHEEL, WHEEL_NAME, args, receipt


def windows_run(monkeypatch, github, *, pypi=False):
    monkeypatch.setattr(update, "_WINDOWS", True, raising=False)
    return update.run(args(yes=True), transport=httpx.MockTransport(github),
                      which=lambda _: "uv", pypi=lambda: pypi,
                      runner=lambda argv: pytest.fail(f"attempted in-process installation: {argv}"))


def test_windows_leaves_verified_wheel_for_external_update(monkeypatch, capsys):
    assert windows_run(monkeypatch, GitHub()) == 1
    wheel = update.cache_dir() / "wheels" / WHEEL_NAME
    assert wheel.read_bytes() == WHEEL
    out = capsys.readouterr().out
    assert str(wheel) in out
    assert "uv tool install" in out and "& $launcher --version" in out
    assert f"-eq '{hashlib.sha256(WHEEL).hexdigest()}') {{ uv tool install --upgrade $wheel }}" in out


def test_windows_refuses_damaged_wheel(monkeypatch):
    assert windows_run(monkeypatch, GitHub(wheel=b"damaged")) == 1
    assert not (update.cache_dir() / "wheels" / WHEEL_NAME).exists()


def test_windows_missing_uv_keeps_the_guarded_update_path(monkeypatch, capsys):
    monkeypatch.setattr(update, "_WINDOWS", True)
    assert update.run(args(yes=True), transport=httpx.MockTransport(GitHub()), which=lambda _: None) == 1
    out = capsys.readouterr().out
    assert "netconverter update" in out and "uv tool install" not in out


def test_windows_preserves_pypi_requirement(monkeypatch, tmp_path, capsys):
    pinned = receipt(tmp_path / "pin", '{name = "netconverter-cli", specifier = "==0.8.7"}')
    monkeypatch.setattr(update.sys, "prefix", str(pinned))
    assert windows_run(monkeypatch, GitHub(), pypi=True) == 1
    out = capsys.readouterr().out
    assert "==0.8.7" in out and "exact" in out


@pytest.mark.skipif(os.name != "nt", reason="Windows file sharing")
@pytest.mark.parametrize("pypi", [False, True])
def test_printed_commands_stop_before_uv_mutation_while_busy(monkeypatch, tmp_path, capsys, pypi):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(update, "cache_dir", lambda: tmp_path / "netconverter" / "Cache")
    assert windows_run(monkeypatch, GitHub(), pypi=pypi) == 1
    block = "& {" + capsys.readouterr().out.split("\n& {", 1)[1]
    scripts = tmp_path / "netconverter-cli" / "Scripts"
    scripts.mkdir(parents=True)
    locked = scripts / "python.exe"
    locked.touch()
    harness = """
    $ErrorActionPreference = 'Stop'
    Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psd1')
    function uv {
        if (($args -join ' ') -eq 'tool dir') { $env:UV_TOOL_DIR; return }
        if (($args -join ' ') -eq 'tool dir --bin') { $env:UV_TOOL_BIN_DIR; return }
        & $env:ComSpec /d /c 'exit 23'
    }
    """
    env = {**os.environ, "UV_TOOL_DIR": str(tmp_path), "UV_TOOL_BIN_DIR": str(tmp_path / "bin"),
           "TEST_LOCK": str(locked)}
    for busy, expected in [(True, "Close NetConverter"), (False, "uv could not update NetConverter")]:
        lock = "$lock = [IO.File]::Open($env:TEST_LOCK, 'Open', 'Read', 'Read')\n" if busy else ""
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                                 harness + lock + block], env=env, capture_output=True, text=True, timeout=20)
        assert result.returncode != 0
        assert expected in result.stderr


@pytest.mark.skipif(os.name != "nt", reason="Windows file sharing")
def test_installer_stops_before_install_when_tool_python_is_locked(tmp_path):
    installer = Path(__file__).resolve().parents[1] / "scripts" / "install.ps1"
    scripts = tmp_path / "netconverter-cli" / "Scripts"
    scripts.mkdir(parents=True)
    python = scripts / "python.exe"
    python.touch()
    command = """
    $ErrorActionPreference = 'Stop'
    function uv {
        if ($args[0] -eq '--version') { 'uv 0.12.5'; return }
        if (($args -join ' ') -eq 'tool dir') { $env:UV_TOOL_DIR; return }
        if (($args -join ' ') -eq 'tool dir --bin') { $env:UV_TOOL_BIN_DIR; return }
        throw 'installer attempted to change the environment'
    }
    $lock = [IO.File]::Open($env:TEST_PYTHON, 'Open', 'Read', 'Read')
    try { & $env:TEST_INSTALLER -NoConnect -Workspace $env:UV_TOOL_DIR }
    finally { $lock.Dispose() }
    """
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                            env={**os.environ, "UV_TOOL_DIR": str(tmp_path),
                                 "UV_TOOL_BIN_DIR": str(tmp_path / "bin"),
                                 "TEST_PYTHON": str(python), "TEST_INSTALLER": str(installer)},
                            capture_output=True, text=True, timeout=20)
    assert result.returncode != 0
    assert "Close NetConverter" in result.stderr
