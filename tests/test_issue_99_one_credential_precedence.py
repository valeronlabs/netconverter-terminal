"""#99: plain commands and the MCP bridge resolve the same principal.

Reproduced live 2026-12-01 (Terminal 0.8.3): with an API key and a Clerk
sign-in both stored, `netconverter convert` submitted as the key's account and
the bridge read as the sign-in's account, so `wait_for_job` said "not found".

One precedence for the whole client (``cli.resolve_principal``):

- ``NETCONVERTER_AUTH=clerk``: the sign-in, on a trusted host only.
- ``NETCONVERTER_AUTH=key``: the API key (environment, else the store).
- unset (auto): a key exported as ``NETCONVERTER_API_KEY`` in this process's
  environment is an explicit choice and wins; otherwise a sign-in usable on the
  host wins; otherwise a stored key; otherwise none.

Fakes only: no real keyring, no real sign-in, no server. Synthetic key values.
"""
import itertools
import json

import pytest

from netconverter_cli import cli

PROD = "https://api.netconverter.ai/external/v1"
UNTRUSTED = "https://pilot.example/external/v1"
# Built so a secret scanner never sees a key-shaped literal.
STORED = "nck" + "_" + "synthetic-stored-99"
EXPORTED = "nck" + "_" + "synthetic-exported-99"


class FakeSession:
    kind = "clerk"
    signed_in = True

    def userinfo(self):
        return {"email": "user@example.com"}


def install(monkeypatch, *, stored, exported, signed_in, auth):
    for name in ("NETCONVERTER_AUTH", "NETCONVERTER_MCP_AUTH", "NETCONVERTER_API_KEY",
                 "NETCONVERTER_TRUSTED_HOSTS"):
        monkeypatch.delenv(name, raising=False)
    if exported:
        monkeypatch.setenv("NETCONVERTER_API_KEY", EXPORTED)
    if auth:
        monkeypatch.setenv("NETCONVERTER_AUTH", auth)
    session = FakeSession() if signed_in else None

    def get_secret(name, *, prompt=True, label=None):  # the real lookup order: environment, then store
        return EXPORTED if exported else (STORED if stored else "")

    monkeypatch.setattr(cli, "get_secret", get_secret)
    monkeypatch.setattr(cli, "load_secret", lambda name: STORED if stored else "")
    monkeypatch.setattr(cli, "_clerk_session", lambda: session)
    monkeypatch.setattr(cli, "keyring_available", lambda: True)
    monkeypatch.setattr(cli, "keyring_problem", lambda: "")
    return session


def label(credential, session):
    if credential is None:
        return "none"
    if credential is session:
        return "clerk_session"
    if credential == EXPORTED:
        return "api_key_environment"
    if credential == STORED:
        return "api_key_stored"
    raise AssertionError(f"unexpected credential type {type(credential).__name__}")


def plain(server, session):
    try:
        return label(cli.rest_credential(server, {}), session)
    except SystemExit:
        return "none"


def bridge(server, session):
    rest, remote, _source, _notes = cli._choose_mcp_credential(
        cli.mcp_auth_default(), server, cli.mcp_url_for(server))
    assert rest is None or remote is None or label(rest, session) == label(remote, session), \
        "the bridge must never use two principals"
    return label(rest, session)


def expected(*, stored, exported, signed_in, auth, trusted):
    usable_sign_in = signed_in and trusted
    if auth == "clerk":
        return "clerk_session" if usable_sign_in else "none"
    if auth == "key":
        return "api_key_environment" if exported else ("api_key_stored" if stored else "none")
    if exported:
        return "api_key_environment"
    if usable_sign_in:
        return "clerk_session"
    return "api_key_stored" if stored else "none"


MATRIX = [
    pytest.param(key, signed_in, auth, host, id=f"{key}-{'signed_in' if signed_in else 'signed_out'}-"
                                                f"auth_{auth or 'unset'}-{'trusted' if host == PROD else 'untrusted'}")
    for key, signed_in, auth, host in itertools.product(
        ("key_stored", "key_in_environment", "no_key"), (True, False), (None, "key", "clerk"), (PROD, UNTRUSTED))
]


@pytest.mark.parametrize("key,signed_in,auth,host", MATRIX)
def test_plain_commands_and_the_bridge_resolve_the_same_principal(monkeypatch, key, signed_in, auth, host):
    stored, exported = key == "key_stored", key == "key_in_environment"
    session = install(monkeypatch, stored=stored, exported=exported, signed_in=signed_in, auth=auth)
    want = expected(stored=stored, exported=exported, signed_in=signed_in, auth=auth, trusted=host == PROD)
    assert plain(host, session) == bridge(host, session) == want


def test_exported_key_with_a_stored_key_and_sign_in_still_wins(monkeypatch):
    """CI exporting a key on a signed-in machine keeps its account (no silent switch)."""
    session = install(monkeypatch, stored=True, exported=True, signed_in=True, auth=None)
    assert plain(PROD, session) == bridge(PROD, session) == "api_key_environment"


def test_sign_in_wins_over_a_stored_key_and_says_so_on_stderr(monkeypatch, capsys):
    session = install(monkeypatch, stored=True, exported=False, signed_in=True, auth=None)
    assert cli.rest_credential(PROD, {}) is session
    captured = capsys.readouterr()
    assert captured.out == ""
    lines = [line for line in captured.err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert "sign-in" in lines[0] and "not used" in lines[0] and "NETCONVERTER_AUTH=key" in lines[0]
    assert STORED not in captured.err and "nck_" not in captured.err


def test_exported_key_while_signed_in_names_the_key_on_stderr(monkeypatch, capsys):
    install(monkeypatch, stored=False, exported=True, signed_in=True, auth=None)
    assert cli.rest_credential(PROD, {}) == EXPORTED
    captured = capsys.readouterr()
    assert captured.out == ""
    lines = [line for line in captured.err.splitlines() if line.strip()]
    assert len(lines) == 1 and "NETCONVERTER_API_KEY" in lines[0] and "sign-in" in lines[0]
    assert EXPORTED not in captured.err and "nck_" not in captured.err


def test_forced_key_while_signed_in_names_the_key_on_stderr(monkeypatch, capsys):
    install(monkeypatch, stored=True, exported=False, signed_in=True, auth="key")
    assert cli.rest_credential(PROD, {}) == STORED
    err = capsys.readouterr().err
    assert len([line for line in err.splitlines() if line.strip()]) == 1
    assert "NETCONVERTER_AUTH=key" in err and "sign-in" in err and "nck_" not in err


def test_forced_sign_in_while_a_key_is_stored_says_so_on_stderr(monkeypatch, capsys):
    session = install(monkeypatch, stored=True, exported=False, signed_in=True, auth="clerk")
    assert cli.rest_credential(PROD, {}) is session
    err = capsys.readouterr().err
    assert len([line for line in err.splitlines() if line.strip()]) == 1
    assert "NETCONVERTER_AUTH=clerk" in err and "API key" in err and "nck_" not in err


@pytest.mark.parametrize("stored,exported,signed_in", [(True, False, False), (False, True, False),
                                                       (False, False, True)])
def test_one_credential_only_prints_nothing(monkeypatch, capsys, stored, exported, signed_in):
    install(monkeypatch, stored=stored, exported=exported, signed_in=signed_in, auth=None)
    cli.rest_credential(PROD, {})
    assert capsys.readouterr().err == ""


def test_key_only_install_never_loads_a_sign_in_it_cannot_use(monkeypatch):
    """A key-only CI install on an untrusted host behaves as before: the key, no sign-in read."""
    install(monkeypatch, stored=True, exported=False, signed_in=False, auth=None)
    monkeypatch.setattr(cli, "_clerk_session", lambda: pytest.fail("untrusted host: sign-in must not be loaded"))
    assert cli.rest_credential(UNTRUSTED, {}) == STORED


def test_a_broken_sign_in_probe_never_breaks_an_exported_key(monkeypatch):
    install(monkeypatch, stored=False, exported=True, signed_in=False, auth=None)

    def locked():
        raise cli.KeyringLocked("synthetic locked keyring")

    monkeypatch.setattr(cli, "_clerk_session", locked)
    assert cli.rest_credential(PROD, {}) == EXPORTED
    assert cli._choose_mcp_credential("auto", PROD, cli.mcp_url_for(PROD))[0] == EXPORTED


def test_json_output_stays_parseable_when_the_credential_line_prints(tmp_path, monkeypatch, capsys):
    from unittest.mock import Mock

    session = install(monkeypatch, stored=True, exported=False, signed_in=True, auth=None)
    factory = Mock(return_value=(Mock(), "external"))
    monkeypatch.setattr(cli, "open_client", factory)
    monkeypatch.setattr(cli.Controller, "capabilities", lambda self: {"vendors": ["cisco_asa"]})
    cli.main(["--workspace", str(tmp_path), "--server", PROD, "capabilities"])
    factory.assert_called_once_with(session, PROD)
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {"vendors": ["cisco_asa"]}
    assert "credential:" in captured.err


@pytest.mark.parametrize("stored,exported,signed_in,auth,want,unused", [
    (True, False, True, None, "clerk_session", ["api_key_stored"]),
    (False, True, True, None, "api_key_environment", ["clerk_session"]),
    (True, False, True, "key", "api_key_stored", ["clerk_session"]),
    (True, False, False, None, "api_key_stored", []),
    (False, False, True, None, "clerk_session", []),
    (False, False, False, None, "none", []),
])
def test_whoami_names_the_credential_commands_and_the_bridge_use(monkeypatch, capsys, stored, exported,
                                                                 signed_in, auth, want, unused):
    install(monkeypatch, stored=stored, exported=exported, signed_in=signed_in, auth=auth)
    args = cli.parser().parse_args(["--server", PROD, "whoami"])
    args.server = PROD
    cli.whoami(args)
    out = capsys.readouterr().out
    report = json.loads(out)
    credential = report["credential"]
    assert credential["commands"] == credential["bridge"] == want
    assert credential["same"] is True
    assert credential["unused"] == unused
    if unused:
        assert "not used" in credential["note"]
    assert "nck_" not in out and STORED not in out and EXPORTED not in out


# Review pass (PR #106): pins the mutants that survived the tests above.

@pytest.mark.parametrize("failure", ["keyring_locked", "clerk_error"])
def test_unreadable_sign_in_never_falls_back_to_a_stored_key_for_commands(monkeypatch, failure):
    """#58 for plain commands: in auto a stored key is only the fallback, so an unreadable
    sign-in fails the command instead of switching it to the key's account."""
    from netconverter_cli.clerk import ClerkError

    install(monkeypatch, stored=True, exported=False, signed_in=False, auth=None)

    def unreadable():
        if failure == "keyring_locked":
            raise cli.KeyringLocked()
        raise ClerkError("synthetic unreadable sign-in")

    monkeypatch.setattr(cli, "_clerk_session", unreadable)
    with pytest.raises((cli.KeyringLocked, ClerkError)):
        cli.rest_credential(PROD, {})


def test_whoami_never_reports_a_sign_in_for_an_untrusted_host(monkeypatch, capsys):
    """NETCONVERTER_AUTH=clerk on an untrusted server: commands refuse and the bridge sends no
    sign-in there, so whoami must say none, not clerk_session."""
    install(monkeypatch, stored=True, exported=False, signed_in=True, auth="clerk")
    args = cli.parser().parse_args(["--server", UNTRUSTED, "whoami"])
    args.server = UNTRUSTED
    cli.whoami(args)
    credential = json.loads(capsys.readouterr().out)["credential"]
    assert credential["commands"] == credential["bridge"] == "none"
    assert plain(UNTRUSTED, None) == "none"


def test_whoami_reports_a_deliberate_bridge_split(monkeypatch, capsys):
    """NETCONVERTER_MCP_AUTH=key with a sign-in: the split is real and whoami says so (same: false)."""
    session = install(monkeypatch, stored=True, exported=False, signed_in=True, auth=None)
    monkeypatch.setenv("NETCONVERTER_MCP_AUTH", "key")
    assert plain(PROD, session) == "clerk_session" and bridge(PROD, session) == "api_key_stored"
    args = cli.parser().parse_args(["--server", PROD, "whoami"])
    args.server = PROD
    cli.whoami(args)
    out = capsys.readouterr().out
    credential = json.loads(out)["credential"]
    assert (credential["commands"], credential["bridge"], credential["same"]) == \
        ("clerk_session", "api_key_stored", False)
    assert "may not be visible" in credential["note"]
    assert "nck_" not in out


def test_whoami_warns_that_a_desktop_ai_client_does_not_see_an_exported_key(monkeypatch, capsys):
    """An exported key wins only where it is exported: a desktop AI client (Claude Desktop,
    Cursor, VS Code, Windsurf) started from the Dock or Start menu does not inherit the
    shell's NETCONVERTER_API_KEY, so its bridge uses the sign-in. whoami must not claim
    one principal without saying so."""
    install(monkeypatch, stored=False, exported=True, signed_in=True, auth=None)
    args = cli.parser().parse_args(["--server", PROD, "whoami"])
    args.server = PROD
    cli.whoami(args)
    out = capsys.readouterr().out
    note = json.loads(out)["credential"]["note"]
    assert "desktop" in note and "NETCONVERTER_API_KEY" in note and "sign-in" in note
    assert EXPORTED not in out and "nck_" not in out
