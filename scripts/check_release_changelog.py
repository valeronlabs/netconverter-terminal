#!/usr/bin/env python3
"""Refuse a release whose CHANGELOG.md would not become its release notes (#136, #150).

release.yml cuts the notes from the ``## <version> `` section and reads the file as
LF-separated lines. This check runs in that workflow before anything is built or
published, with the same three rules the private publisher applies:

* the first ``## `` heading is ``## <version> ...``;
* nothing sits above it except blank lines, the ``# `` title and one empty
  ``**Unreleased**`` marker (entry text there would ship without being in the notes);
* the file has no line break other than LF or CRLF.

Usage: ``python scripts/check_release_changelog.py <version> [CHANGELOG.md]``.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ODD_LINE_BREAK = re.compile(r"\r(?!\n)|[\x0b\x0c\x1c-\x1e\x85  ]")


def text_above_top(lines: list[str]) -> list[int]:
    """1-based numbers of lines above the first ``## `` heading that are entry text."""
    stray: list[int] = []
    title = marker = False
    for number, line in enumerate(lines, 1):
        if line.startswith("## "):
            break
        text = line.strip()
        if not text:
            continue
        if not (title or marker or stray) and line.startswith("# "):
            title = True
        elif not marker and text.casefold() == "**unreleased**":
            marker = True
        else:
            stray.append(number)
    return stray


def problems(version: str, text: str) -> list[str]:
    found: list[str] = []
    odd = ODD_LINE_BREAK.search(text)
    if odd:
        line = text.count("\n", 0, odd.start()) + 1
        found.append(f"line {line} has a line break other than LF or CRLF (U+{ord(odd.group()):04X})")
    lines = text.replace("\r\n", "\n").split("\n")
    stray = text_above_top(lines)
    if stray:
        found.append("entry text above the first '## ' heading at line(s) "
                     + ", ".join(map(str, stray)) + ": it would ship without being in the release notes")
    top = next((line for line in lines if line.startswith("## ")), None)
    if top is None:
        found.append("no '## ' version heading")
    elif not top.startswith(f"## {version} "):
        found.append(f"the top heading is {top!r}, not '## {version} ...'")
    return found


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 64
    path = Path(argv[2] if len(argv) == 3 else "CHANGELOG.md")
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"{path}: cannot read as UTF-8: {exc}", file=sys.stderr)
        return 1
    found = problems(argv[1], text)
    for problem in found:
        print(f"{path}: {problem}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
