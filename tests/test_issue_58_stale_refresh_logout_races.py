"""Frozen reproducer for #58: an old refresh or logout never loses a newer Clerk login.

The three races from the issue (found on 0.7.3):

1. A failed refresh of the OLD credential loads the store, a newer login saves,
   then the failed refresh clears the store and deletes the newer login.
2. An OLD logout loads the store, a newer login saves, then the logout clears
   the store and deletes the newer login.
3. A successful refresh of the OLD credential saves its returned tokens over a
   newer login that finished while the refresh was in flight.

Two interleavings, both deterministic (no sleeps):

* ``http`` window: the newer login lands while the old operation's OAuth
  request is in flight (injected from the mocked token/revocation endpoint).
  Single process, in-memory keyring.
* ``store`` window: the newer login is a separate, spawned ``clerk.login``
  process on a real encrypted credential file, released at the exact moment
  the old operation has loaded the stored record and is about to mutate it
  (its first store write after the OAuth call). Its save must wait for the old
  operation's cross-process transaction, so it can only land afterwards and
  survive. On 0.7.3 all three store-window cases fail as the issue describes
  (deleted, deleted, overwritten); the http window caught race 3 only.

Synthetic tokens only; no OS credential store, no real OAuth traffic.
"""
import multiprocessing
import os

import httpx
import pytest

from netconverter_cli import clerk, credential_file, credentials
from netconverter_cli.clerk import ClerkError, ClerkSession, TokenSet, TokenStore
from tests.test_clerk import oauth_server, vault  # noqa: F401

PASSPHRASE = "synthetic-only-passphrase-issue58"
# How long the old operation keeps its store window open for the other process.
# Without cross-process exclusion the other login saves within milliseconds.
STORE_WINDOW_S = 1.0
RACES = ["failed_refresh", "logout", "successful_refresh"]


def _tokens(name, *, expired=False):
    return TokenSet("synthetic-access-" + name, "synthetic-refresh-" + name,
                    0.0 if expired else 4102444800.0)  # 2100-01-01


OLD_EXPIRED, OLD_VALID, NEWER = _tokens("old", expired=True), _tokens("old"), _tokens("newer-login")
STALE_REFRESHED = {"access_token": "synthetic-access-stale-refresh",
                   "refresh_token": "synthetic-refresh-stale-refresh", "expires_in": 3600}


@pytest.fixture(autouse=True)
def _reset_keyring_cooldown(monkeypatch):
    monkeypatch.setattr(credentials, "_locked_at", None, raising=False)


def _old_operation(race, transport, store):
    """Run the old operation; True when it raised a (safe) ClerkError."""
    session = ClerkSession(store, transport=transport)
    try:
        if race == "logout":
            session.revoke_and_clear()
        else:
            session.token()
    except ClerkError as exc:
        assert "synthetic-" not in str(exc)
        return session, True
    return session, False


def _transport(race, during_http):
    """Mock sign-in server whose token or revocation call runs ``during_http`` first."""
    def token(request):
        during_http()
        if race == "failed_refresh":
            return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(200, json=STALE_REFRESHED)

    transport, _ = oauth_server(token)
    if race == "logout":
        inner = transport.handler

        def handler(request):
            if request.url.path.endswith("/revoke"):
                during_http()
            return inner(request)
        transport = httpx.MockTransport(handler)
    return transport


def _start(race):
    return OLD_VALID if race == "logout" else OLD_EXPIRED


# -- http window ------------------------------------------------------------


@pytest.mark.parametrize("race", RACES)
def test_newer_login_during_old_oauth_call_survives(vault, race):
    store = TokenStore()
    assert store.save(_start(race))
    injected = []

    def newer_login():
        if not injected:  # a separate `netconverter login` finishes now
            injected.append(TokenStore().save(NEWER))

    session, _ = _old_operation(race, _transport(race, newer_login), store)
    assert injected == [True]
    saved = TokenStore().load()
    assert saved is not None, "the old operation deleted the newer login"
    assert saved.access_token == NEWER.access_token, "the old operation overwrote the newer login"
    assert session.token() == NEWER.access_token  # and the running session adopts it


@pytest.mark.parametrize("race", RACES)
def test_without_a_newer_login_the_old_operation_still_takes_effect(vault, race):
    """Guard against an over-fix: no newer login means refresh/logout behave as before."""
    store = TokenStore()
    assert store.save(_start(race))
    session, raised = _old_operation(race, _transport(race, lambda: None), store)
    saved = TokenStore().load()
    if race == "successful_refresh":
        assert not raised and saved.access_token == STALE_REFRESHED["access_token"]
        assert session.token() == STALE_REFRESHED["access_token"]
    else:
        assert saved is None
        assert raised == (race == "failed_refresh")
        with pytest.raises(ClerkError):
            session.token()


# -- store window, separate process -----------------------------------------


def _login_process(path, ready, go, done, result):
    """A separate `netconverter login` process on the encrypted file (spawn-safe)."""
    os.environ["NETCONVERTER_CREDENTIAL_STORE"] = "file"
    os.environ["NETCONVERTER_CREDENTIAL_FILE"] = path
    os.environ["NETCONVERTER_CREDENTIAL_PASSPHRASE"] = PASSPHRASE
    credential_file.SCRYPT_N = 4096
    clerk.browser_login = lambda *args, **kwargs: NEWER
    transport, _ = oauth_server()
    # Interpreter start and imports are done: the store window now times the
    # login alone, so a slow host cannot hide a missing cross-process lock.
    ready.set()
    try:
        if not go.wait(30):
            result.put("never released")
            return
        clerk.login(transport=transport, notify=lambda *args: None)
        result.put("saved")
    except Exception as exc:  # report the class only, never a message with values
        result.put(type(exc).__name__)
    finally:
        done.set()


@pytest.mark.parametrize("race", RACES)
def test_other_process_login_inside_store_window_survives(tmp_path, monkeypatch, race):
    path = tmp_path / "credentials.enc"
    monkeypatch.setenv("NETCONVERTER_CREDENTIAL_STORE", "file")
    monkeypatch.setenv("NETCONVERTER_CREDENTIAL_FILE", str(path))
    monkeypatch.setenv("NETCONVERTER_CREDENTIAL_PASSPHRASE", PASSPHRASE)
    monkeypatch.setattr(credential_file, "SCRYPT_N", 4096)
    store = TokenStore()
    assert store.save(_start(race))

    context = multiprocessing.get_context("spawn")
    ready, go, done, result = context.Event(), context.Event(), context.Event(), context.Queue()
    process = context.Process(target=_login_process, args=(str(path), ready, go, done, result))
    window = {"armed": False, "opened": False, "login_finished_inside": None}
    originals = {name: getattr(credential_file.EncryptedFileStore, name) for name in ("set", "delete")}

    def open_window():
        # First store mutation after the old OAuth call: the old operation has
        # loaded the record and decided what to do, and has not changed it yet.
        if window["armed"] and not window["opened"]:
            window["opened"] = True
            go.set()
            window["login_finished_inside"] = done.wait(STORE_WINDOW_S)

    def seam(name):
        def mutate(self, *args):
            open_window()
            return originals[name](self, *args)
        return mutate

    for name in originals:
        monkeypatch.setattr(credential_file.EncryptedFileStore, name, seam(name))
    try:
        process.start()
        assert ready.wait(60), "the login process did not start"
        session, _ = _old_operation(race, _transport(race, lambda: window.update(armed=True)), store)
        go.set()  # a version with no mutation after the OAuth call never opens the window
        assert result.get(timeout=30) == "saved"
        process.join(10)
        assert process.exitcode == 0
    finally:
        if process.is_alive():
            process.terminate()
            process.join(2)
    for name, original in originals.items():
        monkeypatch.setattr(credential_file.EncryptedFileStore, name, original)

    saved = TokenStore().load()
    assert saved is not None, "the old operation deleted the newer login"
    assert saved.access_token == NEWER.access_token, "the old operation overwrote the newer login"
    assert session.token() == NEWER.access_token
    # The window was really exercised, and the other process's save had to wait
    # for the old operation's transaction (cross-process exclusion, not luck).
    assert window["opened"], "the old operation never changed the store after its OAuth call"
    assert window["login_finished_inside"] is False
    assert b"synthetic-" not in path.read_bytes()
