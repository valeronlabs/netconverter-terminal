"""The download destination refuses every spelling of the client state folder.

macOS and Windows file systems are case-insensitive, so `.NetConverter` is the
`.netconverter` state folder there. The bridge's `download` tool used to compare the
state folder case-sensitively and created the destination folder before any server
call. The rule now matches `Workspace.locate`: the first path component is compared
with `casefold()`, before any `mkdir`, on every platform. On a case-sensitive file
system the case variants are different folders; they are refused as well.

Synthetic data only.
"""

from __future__ import annotations

import unicodedata

import pytest

from netconverter_cli import exposure
from netconverter_cli.mcp_server import Bridge
from tests.test_mcp import SERVER, QuickServer, call, make_bridge

JOB = "trm_" + "b" * 12
STATE = ".netconverter"
LOG = "bridge.jsonl"  # the bridge's own activity line for the call itself

VARIANTS = [
    ".NetConverter",
    ".NETCONVERTER/submissions",
    "configs/../.Netconverter",
    ".NetConverter/privacy.json",
    ".nEtCoNvErTeR/session.json",
    ".NetConverter/.",
    "configs/../.NETCONVERTER/connection.json",
]


def _tree(workspace):
    """Every path under the workspace, as on-disk names, without the bridge's activity log."""
    return sorted(str(p.relative_to(workspace)) for p in workspace.rglob("*")
                  if not (p.name == LOG and p.parent.name == STATE))


def _state_spellings(workspace):
    return sorted(p.name for p in workspace.iterdir() if p.name.casefold() == STATE)


@pytest.fixture
def workspace(tmp_path):
    (tmp_path / "configs").mkdir()
    (tmp_path / "configs" / "asa.cfg").write_bytes(b"hostname fw-synthetic\n")
    return tmp_path


@pytest.mark.parametrize("existing_state", [True, False], ids=["state-folder-exists", "no-state-folder"])
@pytest.mark.parametrize("dest", VARIANTS)
def test_download_refuses_every_spelling_of_the_state_folder(workspace, dest, existing_state):
    if existing_state:
        (workspace / STATE).mkdir(mode=0o700)
    bridge = make_bridge(workspace, QuickServer())
    before = _tree(workspace)
    result, payload = call(bridge, "download", job_id=JOB, dest_dir=dest)
    assert result["isError"] is True
    assert payload["error"] == "invalid_path"
    # Nothing written or created, under any spelling of the state folder.
    assert _tree(workspace) == before
    assert _state_spellings(workspace) == ([STATE] if existing_state else [])
    assert not any(p.name.startswith(JOB) for p in workspace.rglob("*"))


@pytest.mark.parametrize("dest", VARIANTS)
def test_absolute_spellings_of_the_state_folder_are_refused(workspace, dest):
    (workspace / STATE).mkdir(mode=0o700)
    bridge = make_bridge(workspace, QuickServer())
    before = _tree(workspace)
    _, payload = call(bridge, "download", job_id=JOB, dest_dir=str(workspace / dest))
    assert payload["error"] == "invalid_path"
    assert _tree(workspace) == before


@pytest.mark.parametrize("dest", VARIANTS)
def test_destination_refuses_before_any_mkdir(workspace, dest):
    bridge = Bridge(workspace, SERVER, None, None)
    with pytest.raises(Exception) as raised:
        bridge._destination(dest)
    assert "state folder" in str(raised.value)
    assert _state_spellings(workspace) == []


@pytest.mark.parametrize("dest", ["link/x", "configs/../link/sub", "up/.NetConverter/x"])
def test_the_rule_applies_to_the_resolved_path_through_a_symlink(workspace, dest):
    # The first component is taken after `..` and symlinks are resolved: a link inside the
    # workspace to another spelling of the state folder (or to the root) does not reach it.
    (workspace / STATE).mkdir(mode=0o700)
    (workspace / "link").symlink_to(".NetConverter")
    (workspace / "up").symlink_to(".")
    bridge = make_bridge(workspace, QuickServer())
    before = _tree(workspace)
    _, payload = call(bridge, "download", job_id=JOB, dest_dir=dest)
    assert payload["error"] == "invalid_path"
    assert "state folder" in payload["message"]
    assert _tree(workspace) == before


def test_ordinary_destinations_still_work(workspace):
    bridge = make_bridge(workspace, QuickServer())
    for dest in (".", "out", "out/nested", "configs/../out2", "netconverter", "my.netconverter",
                 ".netconverter-exports", "sub/.netconverterx"):
        result, payload = call(bridge, "download", job_id=JOB, dest_dir=dest)
        assert result["isError"] is False, (dest, payload)
        assert len(payload["files"]) == 1


def test_the_state_folder_name_has_no_unicode_normalisation_variant():
    # APFS and NTFS compare names after case folding (APFS also after canonical
    # normalisation). The reserved name is plain ASCII, so NFC/NFD spellings are the
    # same string and `casefold()` covers every spelling these file systems equate.
    for form in ("NFC", "NFD"):
        assert unicodedata.normalize(form, STATE) == STATE
    assert STATE.isascii()


def test_a_directory_in_place_of_privacy_json_fails_closed(workspace, capsys):
    # What a model could leave behind on macOS before the fix: a folder named privacy.json.
    (workspace / STATE / "privacy.json").mkdir(parents=True)
    level = exposure.load(workspace)
    assert level.level == exposure.DEFAULT_LEVEL == "masked"
    assert "is not a valid exposure setting" in capsys.readouterr().err
    # A bridge that reads the folder's level (as `netconverter mcp` does) serves at
    # masked, never wider, even with a full cap.
    bridge = Bridge(workspace, SERVER, None, None, level="full", workspace_level=True)
    assert bridge.exposure.level == "masked"
    # The human can still raise the level afterwards only by removing the folder:
    # the typed raise cannot replace a directory, so it fails rather than widening.
    with pytest.raises(Exception):
        exposure.set_level(workspace, "full", interactive=True, ask=lambda prompt: "raise to full", user="synthetic")
    assert exposure.load(workspace).level == "masked"
