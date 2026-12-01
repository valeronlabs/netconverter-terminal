# AGENTS.md

This repository is the public copy of the NetConverter CLI (NetConverter — by ValeronLabs
LLC). It is generated and published one way from a private source repository, so do not
rely on changes made only here: issues and pull requests are welcome, and accepted changes
are applied upstream and then published to this tree.

Development follows [CONTRIBUTING.md](CONTRIBUTING.md): Python 3.12+,
`uv sync --frozen --group dev`, `uv run pytest tests -q`, `uv run python -m build --wheel`.
Tests use synthetic data and mocks only. Never commit keys, customer configurations,
workspace state or conversion outputs. Security reports: [SECURITY.md](SECURITY.md).

Releases: a `v<version>` tag in this repository runs `.github/workflows/release.yml`
(PyPI trusted publishing, then the GitHub Release); see [docs/RELEASING.md](docs/RELEASING.md).
