"""Issue #135: uv.lock must not pin a certifi older than the supported floor."""

from __future__ import annotations

import tomllib
from pathlib import Path

FLOOR = (2026, 10, 19)
LOCK = Path(__file__).resolve().parent.parent / "uv.lock"


def _locked_versions(text: str, name: str) -> list[str]:
    """Every locked version of `name`; a forked resolution can lock more than one."""
    packages = tomllib.loads(text).get("package", [])
    return [p["version"] for p in packages if p.get("name") == name]


def _below_floor(versions: list[str]) -> list[str]:
    return [v for v in versions if tuple(int(p) for p in v.split(".")[:3]) < FLOOR]


def test_locked_certifi_meets_floor() -> None:
    versions = _locked_versions(LOCK.read_text(encoding="utf-8"), "certifi")
    assert versions, "certifi not found in uv.lock"
    assert not _below_floor(versions), f"uv.lock pins certifi {versions}; need >= 2026.10.19"


def test_every_locked_certifi_is_checked() -> None:
    # A forked resolution can lock one package at two versions; the older one must not hide.
    lock = (
        'version = 1\n\n'
        '[[package]]\nname = "certifi"\nversion = "2026.11.20"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        'resolution-markers = ["python_full_version >= \'3.13\'"]\n\n'
        '[[package]]\nname = "certifi"\nversion = "2026.7.22"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        'resolution-markers = ["python_full_version < \'3.13\'"]\n'
    )
    versions = _locked_versions(lock, "certifi")
    assert sorted(versions) == ["2026.11.20", "2026.7.22"]
    assert _below_floor(versions) == ["2026.7.22"]


def test_floor_compares_numerically() -> None:
    # As strings "2026.7.22" > "2026.10.19"; numerically it is older.
    assert _below_floor(["2026.7.22", "2026.10.18"]) == ["2026.7.22", "2026.10.18"]
    assert _below_floor(["2026.10.19", "2026.11.20", "2027.1.4"]) == []
