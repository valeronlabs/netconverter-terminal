# Releasing the NetConverter CLI

Releases are prepared in a private source repository and published here, one way; this
repository is the public copy. A release is a `v<version>` tag on
`valeronlabs/netconverter-terminal`. The [Release workflow](../.github/workflows/release.yml)
then tests and builds the package, publishes it to PyPI as
[`netconverter-cli`](https://pypi.org/project/netconverter-cli/) with trusted publishing
(no API token anywhere), and only then creates the GitHub Release with the wheel and
`SHA256SUMS`. `netconverter update` reads that GitHub Release; PyPI installs upgrade with
`uv tool upgrade netconverter-cli`.

The workflow runs only in this public repository.

## What a release contains

- The version is set in `pyproject.toml`, `src/netconverter_cli/__init__.py` and the project
  entry of `uv.lock`, and the README version banner matches
  (`python3 scripts/sync_readme_version.py`; a test fails when it differs).
- `CHANGELOG.md` has a `## <version> — <date>` section at the top; it becomes the release notes.
- The test suite (`uv run pytest tests -q`), `uv build` and `uvx twine check --strict dist/*`
  pass before the tag.

## What the tag does

Pushing a `v<version>` tag starts the Release workflow. It refuses a tag that does not match
`pyproject.toml`, `__init__.py` and a `CHANGELOG.md` section. The PyPI publish runs in the
`pypi` GitHub environment, which can require a maintainer's approval before it proceeds.

## Verifying a release

```sh
uvx --from netconverter-cli==<version> netconverter --version
netconverter update --check
```

and check that the GitHub Release has `netconverter_cli-<version>-py3-none-any.whl` and
`SHA256SUMS`. Package publication and the website's install and release pages are separate
statuses; a published version does not by itself mean a platform or assistant workflow was
newly tested.

A version already on PyPI cannot be uploaded again. If the PyPI job fails after the
upload (rare), re-run only the `github-release` job; to fix a bad release, publish the
next patch version.

## Installers

`scripts/install.sh` and `scripts/install.ps1` are the sources of
<https://netconverter.ai/install.sh> and <https://netconverter.ai/install.ps1>. The website
serves them unchanged, as `text/plain`; copy them over whenever they change here. They
install from PyPI and fall back to the latest GitHub Release wheel (after a SHA-256
check), so they also work before the first PyPI publish.

## MCP Registry

The README carries `<!-- mcp-name: ai.netconverter/netconverter -->`, which the
[Official MCP Registry](https://registry.modelcontextprotocol.io) checks in the PyPI
description to prove the package belongs to the server entry. After the first PyPI
release, publish a `server.json` for `ai.netconverter/netconverter` (package
`netconverter-cli`, registry `pypi`, transport `stdio`, arguments `mcp`) with
`mcp-publisher`, authenticating the `ai.netconverter` namespace through the
`netconverter.ai` domain (DNS TXT record).
