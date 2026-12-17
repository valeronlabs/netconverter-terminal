"""release.yml: the changelog guard and the GitHub Release step that survives API errors (#150).

Two failures this pins:

* 0.8.9 shipped a change above the top version heading, so it was in the package and not in
  the release notes (#136). The private publisher refuses that; the public workflow only
  checked that a ``## <version> `` heading existed somewhere.
* On v0.8.11 the releases API answered HTTP 500 twice after PyPI had published. One answer
  still created the release as a draft. The job failed and the Release was finished by hand.
"""
import importlib.util
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts" / "check_release_changelog.py"
RELEASE_SH = ROOT / "scripts" / "github_release.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look the module up while it is being executed
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(name, None)
    return module


def _check(version: str, text: str, tmp_path: Path) -> subprocess.CompletedProcess:
    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_bytes(text.encode("utf-8"))
    return subprocess.run([sys.executable, str(CHECK), version, str(changelog)],
                          capture_output=True, text=True, timeout=30)


GOOD = "# Changelog\n\n## 1.2.3 — 2026-01-01\n\n- A change.\n\n## 1.2.2 — 2025-12-01\n\n- Older.\n"

BAD = {
    "bullet above the top heading": "# Changelog\n\n- Shipped but not in the notes.\n\n## 1.2.3 — 2026-01-01\n\n- A change.\n",
    "prose above the top heading": "# Changelog\n\nUnreleased: something.\n\n## 1.2.3 — 2026-01-01\n\n- A change.\n",
    "unreleased marker with text under it": "# Changelog\n\n**Unreleased**\n\n- Pending.\n\n## 1.2.3 — 2026-01-01\n\n- A change.\n",
    "top heading is another version": "# Changelog\n\n## 1.2.4 — 2026-01-02\n\n- Next.\n\n## 1.2.3 — 2026-01-01\n\n- A change.\n",
    "an Unreleased section heading on top": "# Changelog\n\n## Unreleased\n\n- Pending.\n\n## 1.2.3 — 2026-01-01\n\n- A change.\n",
    "version only as a prefix of the top heading": "# Changelog\n\n## 1.2.30 — 2026-01-01\n\n- A change.\n",
    "no version heading": "# Changelog\n\nNothing yet.\n",
    "lone carriage return": "# Changelog\n\n## 1.2.3 — 2026-01-01\n\n- A change.\r- Hidden from LF readers.\n",
    "line separator U+2028": "# Changelog\n\n## 1.2.3 — 2026-01-01\n\n- A change. - Hidden.\n",
    "next line U+0085": "# Changelog\n\n## 1.2.3 — 2026-01-01\n\n- A change.\u0085- Hidden.\n",
}


def test_check_accepts_a_release_ready_changelog(tmp_path):
    result = _check("1.2.3", GOOD, tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""


def test_check_accepts_crlf_and_an_empty_unreleased_marker(tmp_path):
    text = "# Changelog\r\n\r\n**Unreleased**\r\n\r\n## 1.2.3 — 2026-01-01\r\n\r\n- A change.\r\n"
    assert _check("1.2.3", text, tmp_path).returncode == 0


@pytest.mark.parametrize("label", sorted(BAD))
def test_check_refuses(label, tmp_path):
    result = _check("1.2.3", BAD[label], tmp_path)
    assert result.returncode == 1, f"{label}: accepted"
    assert "CHANGELOG.md" in result.stderr


def test_check_refuses_bytes_that_are_not_utf8(tmp_path):
    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_bytes(b"# Changelog\n\n## 1.2.3 \xff\n")
    result = subprocess.run([sys.executable, str(CHECK), "1.2.3", str(changelog)],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 1


def test_check_usage_error_without_a_version():
    result = subprocess.run([sys.executable, str(CHECK)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 64


def test_this_repository_changelog_passes_for_its_own_version():
    import tomllib
    version = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    result = subprocess.run([sys.executable, str(CHECK), version, str(ROOT / "CHANGELOG.md")],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr


def test_check_agrees_with_the_private_publisher():
    """The public check and the publisher must refuse the same changelogs."""
    publisher_path = ROOT / "scripts" / "publish_public.py"
    if not publisher_path.exists():
        pytest.skip("the publisher is not part of the public tree")
    publisher = _load(publisher_path, "publish_public_for_150")
    check = _load(CHECK, "check_release_changelog_for_150")
    samples = [GOOD, *BAD.values(), "a\x0bb", "a\x0cb", "a\x1cb", "a\x1db", "a\x1eb", "a\u2029b",
               "a\r\nb", "a\rb", "a\nb"]
    for text in samples:
        assert bool(check.ODD_LINE_BREAK.search(text)) == bool(publisher._ODD_LINE_BREAK.search(text)), repr(text)
    for text in [GOOD, *BAD.values()]:
        lines = text.replace("\r\n", "\n").split("\n")
        assert check.text_above_top(lines) == publisher._changelog_text_above_top(lines)


# ------------------------------------------------------------- the GitHub Release step

needs_bash = pytest.mark.skipif(sys.platform == "win32" or shutil.which("bash") is None
                                or shutil.which("jq") is None,
                                reason="the release step runs in bash on a Linux runner; the stub applies --jq with jq")

WHEEL = "netconverter_cli-9.9.9-py3-none-any.whl"

STUB = r"""#!/usr/bin/env bash
# Test double for `gh`: state lives in $GH_STATE, every call is appended to $GH_STATE/calls.
# Assets are files $GH_STATE/asset.<name> holding their state ("uploaded" or "starter").
# Like gh: create refuses when a published release has the tag, upload refuses an existing
# asset without --clobber, and --clobber deletes the old asset before uploading.
set -u
state="$GH_STATE"
echo "$*" >> "$state/calls"
count() { local f="$state/$1.n"; local n=0; [ -f "$f" ] && n=$(cat "$f"); n=$((n + 1)); echo "$n" > "$f"; echo "$n"; }
uploaded() { local name; for name in "$@"; do echo uploaded > "$state/asset.$name"; done; }
[ "$1" = release ] || exit 97
case "$2" in
  view)
    [ -f "$state/exists" ] || { echo "release not found" >&2; exit 1; }
    if [ "${GH_SCENARIO}" = readback_fails_once ] && [ -f "$state/published" ]; then
      [ "$(count readback)" -lt 2 ] && { echo "HTTP 502" >&2; exit 1; }
    fi
    draft=true; [ -f "$state/published" ] && draft=false
    assets=""
    for f in "$state"/asset.*; do
      [ -e "$f" ] || continue
      assets="${assets:+$assets,}{\"name\":\"${f##*/asset.}\",\"state\":\"$(cat "$f")\"}"
    done
    json="{\"assets\":[${assets}],\"isDraft\":${draft}}"
    jq_expr=""; prev=""
    for arg in "$@"; do [ "$prev" = --jq ] && jq_expr="$arg"; prev="$arg"; done
    if [ -n "$jq_expr" ]; then printf '%s\n' "$json" | jq -r "$jq_expr"; else echo "$json"; fi
    exit 0 ;;
  create)
    n=$(count create)
    [ -f "$state/published" ] && { echo "a release with the same tag name already exists: $3" >&2; exit 1; }
    case "${GH_SCENARIO}" in
      create_ok|readback_fails_once) touch "$state/exists" "$state/published"; uploaded WHEEL SHA256SUMS; exit 0 ;;
      create_fails_then_ok)
        [ "$n" -lt 3 ] && { echo "HTTP 500" >&2; exit 1; }
        touch "$state/exists" "$state/published"; uploaded WHEEL SHA256SUMS; exit 0 ;;
      create_500_leaves_draft)  # the draft holds the wheel only, and its upload never completed
        touch "$state/exists"; echo starter > "$state/asset.WHEEL"; echo "HTTP 500" >&2; exit 1 ;;
      always_fails) echo "HTTP 500" >&2; exit 1 ;;
    esac
    exit 96 ;;
  upload)
    n=$(count upload)
    [ "${GH_SCENARIO}" = upload_fails_once ] && [ "$n" -lt 2 ] && { echo "HTTP 502" >&2; exit 1; }
    clobber=no; names=()
    for arg in "${@:4}"; do
      case "$arg" in --clobber) clobber=yes ;; -*) ;; *) names+=("${arg##*/}") ;; esac
    done
    for name in "${names[@]}"; do
      if [ -f "$state/asset.$name" ]; then
        [ "$clobber" = yes ] || { echo "HTTP 422: asset $name already exists" >&2; exit 1; }
        [ -f "$state/published" ] && echo "$name" >> "$state/live_deletes"
      fi
    done
    [ "${GH_SCENARIO}" = upload_loses_sums ] && { uploaded "${names[0]}"; rm -f "$state/asset.SHA256SUMS"; exit 0; }
    uploaded "${names[@]}"; exit 0 ;;
  edit)
    case " $* " in *" --draft=false "*) touch "$state/published" ;; esac
    [ "${GH_SCENARIO}" = edit_never_publishes ] && rm -f "$state/published"
    exit 0 ;;
esac
exit 95
""".replace("WHEEL", WHEEL)


def _run_release(tmp_path: Path, scenario: str, *, exists=False, published=False, assets=(), attempts="4"):
    """``assets``: names already uploaded, or ``{name: state}``."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(STUB, encoding="utf-8")
    gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
    state = tmp_path / "state"
    state.mkdir()
    (state / "calls").write_text("")
    for name, on in (("exists", exists), ("published", published)):
        if on:
            (state / name).touch()
    for name, asset_state in (assets.items() if isinstance(assets, dict) else ((a, "uploaded") for a in assets)):
        (state / f"asset.{name}").write_text(asset_state + "\n")
    release = tmp_path / "release"
    release.mkdir()
    (release / WHEEL).write_bytes(b"synthetic wheel bytes")
    (release / "SHA256SUMS").write_text("0" * 64 + f"  {WHEEL}\n")
    (release / "NOTES.md").write_text("**NetConverter CLI 9.9.9**\n\n- A change.\n")
    env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "GH_STATE": str(state), "GH_SCENARIO": scenario,
           "GITHUB_REF_NAME": "v9.9.9", "RELEASE_DIR": str(release), "GH_RELEASE_ATTEMPTS": attempts,
           "GH_RELEASE_DELAY_S": "0", "HOME": str(tmp_path)}
    result = subprocess.run(["bash", str(RELEASE_SH)], capture_output=True, text=True, env=env, timeout=60)
    calls = [line.split()[1] for line in (state / "calls").read_text().splitlines() if line.strip()]
    return result, calls, state


def _uploads(state: Path) -> list[str]:
    return [line for line in (state / "calls").read_text().splitlines() if line.startswith("release upload ")]


def _live_deletes(state: Path) -> list[str]:
    path = state / "live_deletes"
    return path.read_text().split() if path.exists() else []


@needs_bash
def test_release_is_created_when_none_exists(tmp_path):
    result, calls, state = _run_release(tmp_path, "create_ok")
    assert result.returncode == 0, result.stderr
    assert calls.count("create") == 1 and "upload" not in calls
    text = (state / "calls").read_text()
    assert "--verify-tag" in text and "--notes-file" in text and "NetConverter CLI v9.9.9" in text


@needs_bash
def test_release_step_retries_after_api_errors(tmp_path):
    result, calls, _ = _run_release(tmp_path, "create_fails_then_ok")
    assert result.returncode == 0, result.stderr
    assert calls.count("create") == 3


@needs_bash
def test_a_draft_left_by_a_failed_create_is_completed_and_published(tmp_path):
    """The v0.8.11 case: the API answered 500 and the release existed as a draft, here with a
    half-uploaded wheel."""
    result, calls, state = _run_release(tmp_path, "create_500_leaves_draft")
    assert result.returncode == 0, result.stderr
    assert calls.count("create") == 1, "a second create would make a duplicate release"
    assert "upload" in calls and "edit" in calls
    text = (state / "calls").read_text()
    assert "--clobber" in text and "--draft=false" in text and "--latest" in text
    assert (state / "published").exists()
    assert (state / f"asset.{WHEEL}").read_text().strip() == "uploaded"


@needs_bash
def test_a_published_release_keeps_the_assets_it_has(tmp_path):
    """A re-run on a complete release: no create, and no asset is deleted while customers may read it."""
    result, calls, state = _run_release(tmp_path, "create_ok", exists=True, published=True,
                                        assets=(WHEEL, "SHA256SUMS"))
    assert result.returncode == 0, result.stderr
    assert "create" not in calls and "upload" not in calls and "edit" in calls
    assert _live_deletes(state) == []


@needs_bash
def test_a_published_release_gets_only_what_it_lacks(tmp_path):
    result, _, state = _run_release(tmp_path, "create_ok", exists=True, published=True, assets=(WHEEL,))
    assert result.returncode == 0, result.stderr
    assert len(_uploads(state)) == 1 and WHEEL not in _uploads(state)[0] and "SHA256SUMS" in _uploads(state)[0]
    assert _live_deletes(state) == []


@needs_bash
def test_a_published_asset_whose_upload_never_completed_is_replaced(tmp_path):
    result, _, state = _run_release(tmp_path, "create_ok", exists=True, published=True,
                                    assets={WHEEL: "starter", "SHA256SUMS": "uploaded"})
    assert result.returncode == 0, result.stderr
    assert len(_uploads(state)) == 1 and WHEEL in _uploads(state)[0] and "SHA256SUMS" not in _uploads(state)[0]
    assert (state / f"asset.{WHEEL}").read_text().strip() == "uploaded"


@needs_bash
def test_upload_failure_is_retried(tmp_path):
    result, calls, _ = _run_release(tmp_path, "upload_fails_once", exists=True)
    assert result.returncode == 0, result.stderr
    assert calls.count("upload") == 2
    assert calls.count("edit") == 1, "a draft is never published (made latest) before its assets are up"


@needs_bash
def test_release_step_fails_after_the_last_attempt(tmp_path):
    result, calls, _ = _run_release(tmp_path, "always_fails", attempts="3")
    assert result.returncode == 1
    assert calls.count("create") == 3
    assert "not published after 3 attempts" in result.stderr


@needs_bash
def test_release_step_fails_when_the_release_is_still_a_draft(tmp_path):
    result, _, _ = _run_release(tmp_path, "edit_never_publishes", exists=True)
    assert result.returncode == 1
    assert "still a draft" in result.stderr


@needs_bash
def test_release_step_fails_when_an_asset_is_missing_after_publishing(tmp_path):
    result, _, _ = _run_release(tmp_path, "upload_loses_sums", exists=True)
    assert result.returncode == 1
    assert "has no uploaded SHA256SUMS" in result.stderr


@needs_bash
def test_a_failed_read_back_is_retried_not_fatal(tmp_path):
    result, calls, _ = _run_release(tmp_path, "readback_fails_once")
    assert result.returncode == 0, result.stderr
    assert calls.count("create") == 1 and "upload" not in calls


@needs_bash
def test_release_step_refuses_without_its_files(tmp_path):
    env = {"PATH": os.environ["PATH"], "GITHUB_REF_NAME": "v9.9.9", "RELEASE_DIR": str(tmp_path / "nothing"),
           "HOME": str(tmp_path)}
    result = subprocess.run(["bash", str(RELEASE_SH)], capture_output=True, text=True, env=env, timeout=30)
    assert result.returncode == 2
    assert "missing release file" in result.stderr


# ------------------------------------------------------------------- workflow wiring

def test_workflow_runs_the_changelog_check_before_the_build():
    text = WORKFLOW.read_text("utf-8")
    check_at = text.index("scripts/check_release_changelog.py")
    assert check_at < text.index("uv build"), "the check must run before anything is built"
    assert check_at < text.index("gh-action-pypi-publish"), "and before PyPI"


def test_workflow_publishes_the_release_through_the_script():
    text = WORKFLOW.read_text("utf-8")
    assert "cp scripts/github_release.sh release/" in text, "the script travels with the release artifact"
    job = text[text.index("github-release:"):]
    assert "bash release/github_release.sh" in job
    assert "gh release create" not in job, "the inline create has no retry and no draft handling"


def test_release_script_is_not_attached_to_the_release():
    text = RELEASE_SH.read_text("utf-8")
    assert "github_release.sh" not in text.split("publish()")[1], "only the wheel and SHA256SUMS are assets"


def test_workflow_passes_actionlint_when_available():
    actionlint = shutil.which("actionlint")
    if actionlint is None:
        pytest.skip("actionlint is not installed")
    result = subprocess.run([actionlint, str(WORKFLOW)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
