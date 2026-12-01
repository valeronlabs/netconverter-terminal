"""#96: the built wheel must not name internal engine paths."""

from __future__ import annotations

import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Exact strings that shipped in the 0.8.3 wheel (issue #96).
INTERNAL_ENGINE_PATHS = (
    "aws-" + "netconverter.ai",
    "app/api/v1/public/" + "jobs.py",
    "app/services/" + "terminal_quick/engine.py",
    "app/api/v1/public/" + "ci_output.py",
)


def test_built_wheel_has_no_internal_engine_paths(tmp_path: Path) -> None:
    out = tmp_path / "dist"
    result = subprocess.run(
        ["uv", "build", "--wheel", "--out-dir", str(out)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout
    wheels = list(out.glob("netconverter_cli-*.whl"))
    assert len(wheels) == 1, wheels
    hits: list[str] = []
    with zipfile.ZipFile(wheels[0]) as zf:
        for name in zf.namelist():
            text = zf.read(name).decode("utf-8", "replace")
            for needle in INTERNAL_ENGINE_PATHS:
                if needle in text:
                    hits.append(f"{name}: {needle}")
    assert hits == [], "internal engine paths in the wheel:\n" + "\n".join(hits)
