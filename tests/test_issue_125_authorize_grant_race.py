"""#125: grant create, spend and revoke are one at a time per state folder; an exposure change ends a grant.

Review of 0.8.8 (aws#2194, PR #104): each of create, spend and revoke read the grant
file and wrote it back with no lock. A spend in flight could restore a grant that
`authorize --revoke` had just removed, overlapping spends could each use the same
remaining use, and a create could lose to a spend. The races are made deterministic
here: a spend is held between its read and its write, and the other side either
finishes or is seen waiting for the lock before the spend goes on. No sleep decides
an outcome. Synthetic data only.
"""

import hashlib
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from netconverter_cli import _journal_directory as journal_io
from netconverter_cli import authorization, exposure
from netconverter_cli.api import StaticCredential
from netconverter_cli.submission_journal import credential_scope
from tests.test_issue_2194_scoped_authorization import CONFIG, SERVER, T0, TARGET, UPLOAD, asked_as_today, make

pytestmark = pytest.mark.skipif(not authorization.supported(), reason="grants are POSIX-only")

SCOPE = credential_scope(StaticCredential("nck_synthetic"))
NOW = T0 + 60
WAIT = 20  # an upper bound for a hung thread, never an outcome


@pytest.fixture
def workspace(tmp_path):
    (tmp_path / "configs").mkdir()
    (tmp_path / "configs" / "asa.cfg").write_bytes(CONFIG)
    return tmp_path


def make_grant(workspace, uses=20, path="configs/asa.cfg"):
    return authorization.create(
        workspace, server=SERVER, credential=SCOPE, exposure="full", exposure_sections=(),
        files=[(path, hashlib.sha256(CONFIG).hexdigest())], source_vendor="cisco_asa", target_vendor=TARGET,
        max_uses=uses, now=T0)


class Gate:
    """Holds threads named ``spender*`` after they read the grant file, until released."""

    def __init__(self, monkeypatch, *, release_when=None):
        self.read = threading.Event()
        self.go = threading.Event()
        self.waiting = set()  # threads seen waiting for the lock
        self.arrived = set()  # spender threads that read the file
        self.changed = threading.Condition()
        self.release_when = release_when
        # getattr: against a helper without _pause the race tests fail on the race, not here.
        real_read, real_pause = authorization._read_in, getattr(journal_io, "_pause", time.sleep)

        def read_in(directory):
            grants = real_read(directory)
            name = threading.current_thread().name
            if name.startswith("spender"):
                with self.changed:
                    self.arrived.add(name)
                    self.changed.notify_all()
                self.read.set()
                if self.release_when is not None:
                    with self.changed:
                        self.changed.wait_for(lambda: self.release_when(self), timeout=WAIT)
                else:
                    self.go.wait(WAIT)
            return grants

        def pause(seconds):
            with self.changed:
                self.waiting.add(threading.current_thread().name)
                self.changed.notify_all()
            real_pause(min(seconds, 0.005))

        monkeypatch.setattr(authorization, "_read_in", read_in)
        monkeypatch.setattr(journal_io, "_pause", pause, raising=False)

    def finished_or_waiting(self, name, done: threading.Event):
        with self.changed:
            return self.changed.wait_for(lambda: done.is_set() or name in self.waiting, timeout=WAIT)


def run(name, results, fn, *args, **kwargs):
    done = threading.Event()

    def body():
        try:
            results[name] = fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - the test reads it
            results[name] = exc
        finally:
            done.set()
            gate = getattr(run, "gate", None)
            if gate is not None:
                with gate.changed:
                    gate.changed.notify_all()

    thread = threading.Thread(target=body, name=name, daemon=True)
    thread.start()
    return thread, done


@pytest.fixture(autouse=True)
def _no_gate():
    yield
    run.gate = None


def test_a_spend_in_flight_cannot_bring_back_a_revoked_grant(workspace, monkeypatch):
    g = make_grant(workspace, uses=5)
    gate = run.gate = Gate(monkeypatch)
    results = {}
    spender, _ = run("spender", results, authorization.spend, workspace, g.grant_id, NOW, tool="submit_file")
    assert gate.read.wait(WAIT)  # the spend has read the file and holds its uses in memory
    revoker, revoked = run("revoker", results, authorization.revoke, workspace, now=NOW)
    assert gate.finished_or_waiting("revoker", revoked)
    gate.go.set()
    spender.join(WAIT)
    revoker.join(WAIT)
    assert results["revoker"] == 1, results
    assert results["spender"] is True, results  # it started before the revoke
    # After revoke returned, the grant is gone for good: the spend did not write it back.
    assert not authorization.grant_path(workspace).exists()
    assert authorization.active_grants(workspace, NOW) == []
    assert authorization.spend(workspace, g.grant_id, NOW) is False


def test_concurrent_spends_never_exceed_the_use_budget(workspace, monkeypatch):
    uses, spenders = 3, 8
    g = make_grant(workspace, uses=uses)
    # Each spender goes on only once every spender has read the file or is waiting for the lock.
    run.gate = Gate(monkeypatch, release_when=lambda s: len(s.arrived | s.waiting) >= spenders)
    results = {}
    threads = [run(f"spender-{i}", results, authorization.spend, workspace, g.grant_id, NOW, tool="submit_file")
               for i in range(spenders)]
    for thread, _ in threads:
        thread.join(WAIT)
    assert all(isinstance(v, bool) for v in results.values()), results
    spent = sum(results.values())
    assert 1 <= spent <= uses, results
    left = [x.uses_left for x in authorization._read_raw(workspace)]
    assert left == [uses - spent]
    use_lines = [e for e in authorization.audit_entries(workspace, 100) if e["event"] == "use"]
    assert len(use_lines) == spent


def test_a_create_racing_a_spend_loses_nothing(workspace, monkeypatch):
    first = make_grant(workspace, uses=5)
    gate = run.gate = Gate(monkeypatch)
    results = {}
    spender, _ = run("spender", results, authorization.spend, workspace, first.grant_id, NOW, tool="submit_file")
    assert gate.read.wait(WAIT)
    creator, created = run("creator", results, make_grant, workspace, 7)
    assert gate.finished_or_waiting("creator", created)
    gate.go.set()
    spender.join(WAIT)
    creator.join(WAIT)
    assert results["spender"] is True, results
    second = results["creator"]
    assert isinstance(second, authorization.Grant), results
    on_disk = {x.grant_id: x.uses_left for x in authorization._read_raw(workspace)}
    assert on_disk == {first.grant_id: 4, second.grant_id: 7}


HOLD = """
import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR)
fcntl.flock(fd, fcntl.LOCK_EX)
print("held", flush=True)
sys.stdin.read()
"""


def test_a_lock_held_by_another_process_is_no_grant_and_a_clear_error(workspace, monkeypatch):
    g = make_grant(workspace, uses=5)
    monkeypatch.setattr(authorization, "SPEND_LOCK_SECONDS", 0.2, raising=False)
    monkeypatch.setattr(authorization, "CHANGE_LOCK_SECONDS", 0.2, raising=False)
    lock = authorization._state_dir(workspace) / "authorizations.lock"
    assert lock.exists()  # create took it, and it stays: waiters name one inode
    child = subprocess.Popen([sys.executable, "-c", HOLD, str(lock)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "held"
        assert authorization.spend(workspace, g.grant_id, NOW) is False  # uncertain: no grant
        with pytest.raises(authorization.AuthorizationError, match="nothing was revoked"):
            authorization.revoke(workspace, now=NOW)
        with pytest.raises(authorization.AuthorizationError, match="no authorization was created"):
            make_grant(workspace)
        assert [x.uses_left for x in authorization._read_raw(workspace)] == [5]
    finally:
        child.stdin.close()
        child.wait(WAIT)
    assert authorization.spend(workspace, g.grant_id, NOW) is True
    assert authorization.revoke(workspace, now=NOW) == 1


def test_an_unsafe_lock_file_is_no_grant(workspace):
    g = make_grant(workspace, uses=5)
    lock = authorization._state_dir(workspace) / "authorizations.lock"
    lock.unlink()
    lock.symlink_to(workspace / "configs" / "asa.cfg")
    assert authorization.spend(workspace, g.grant_id, NOW) is False
    with pytest.raises(authorization.AuthorizationError, match="nothing was revoked"):
        authorization.revoke(workspace, now=NOW)
    lock.unlink()
    lock.write_bytes(b"")
    lock.chmod(0o644)
    assert authorization.spend(workspace, g.grant_id, NOW) is False


# -- an exposure change ends a grant, used or not (finding 2) ---------------------------

def raise_to(workspace, level):
    exposure.set_level(workspace, level, interactive=True, ask=lambda _: f"raise to {level}")


def test_an_exposure_change_ends_an_unused_grant_even_when_changed_back(workspace):
    raise_to(workspace, "full")
    make_grant(workspace)
    exposure.set_level(workspace, "full")  # the same level: no change, the grant stays
    assert len(authorization.active_grants(workspace, NOW)) == 1
    exposure.set_level(workspace, "masked")
    raise_to(workspace, "full")  # back exactly where the grant was typed
    assert authorization.active_grants(workspace, NOW) == []
    env = make(workspace)  # a bridge that never used it, or one started afterwards
    asked_as_today(env.bridge.call("submit_file", dict(UPLOAD)))
    assert [e["event"] for e in authorization.audit_entries(workspace)] == ["create"]
    # A grant typed after the change is honoured.
    make_grant(workspace)
    env.asked.clear()
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    assert env.asked == []


def test_a_grant_made_before_any_level_was_set_ends_when_one_is_set(workspace):
    g = make_grant(workspace)  # no privacy.json yet: the default level
    exposure.set_level(workspace, "none")
    assert authorization.active_grants(workspace, NOW) == []
    assert authorization.spend(workspace, g.grant_id, NOW) is False


def test_a_change_and_its_reversal_end_a_grant_where_the_setting_file_identity_repeats(workspace, monkeypatch):
    """Review of #125: ext4 reuses the freed inode for the next replace of privacy.json, and a
    filesystem with coarse (jiffy or whole-second) times can give the reversal the same mtime,
    so the file's identity alone can repeat. The exposure audit log grows on every change."""
    real_stat = authorization.os.stat

    def stat(path, *args, **kwargs):
        info = real_stat(path, *args, **kwargs)
        if path == exposure.STATE_FILE and kwargs.get("dir_fd") is not None:
            return SimpleNamespace(st_dev=1, st_ino=4242, st_size=info.st_size, st_mtime_ns=1_700_000_000 * 10**9)
        return info

    raise_to(workspace, "full")
    monkeypatch.setattr(authorization.os, "stat", stat)
    make_grant(workspace)
    exposure.set_level(workspace, "full")  # the same level: nothing written, the grant stays
    assert len(authorization.active_grants(workspace, NOW)) == 1
    exposure.set_level(workspace, "masked")
    raise_to(workspace, "full")  # the replaced file has the identity the grant saw
    assert authorization.active_grants(workspace, NOW) == []
