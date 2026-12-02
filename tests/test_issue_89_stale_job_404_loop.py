"""#89: a remembered job the signed-in account cannot see must not be polled in a loop.

Synthetic session files only: a workspace whose ``.netconverter/session.json``
remembers a job (as a file-synced folder or a different sign-in would leave it).
"""
import json

import pytest

from netconverter_cli.api import APIError, StaticCredential
from netconverter_cli.controller import Controller
from netconverter_cli.workspace import WorkspaceError

JOB = "job_" + "c" * 12
CONFIG = "cfg_" + "a" * 32


class FakeClient:
    """Pilot-shaped client; ``answer`` decides what GET status returns."""

    def __init__(self, key="synthetic-key-account-b", answer="missing"):
        self.credential = StaticCredential(key)
        self.answer = answer
        self.status_calls = []

    def status(self, job):
        self.status_calls.append(job)
        if self.answer == "missing":
            raise APIError(404, "not_found", "req_synthetic", message="job not found")
        if self.answer == "unavailable":
            raise APIError(503, "service_unavailable", "req_synthetic")
        return {"job_id": job, "status": "running", "progress": 40}

    def capabilities(self):
        return {"remaining": {"convert": 3}}

    def jobs(self):
        return []


def remember(tmp_path, **entry):
    """An old (pre-#89) or new session file that remembers JOB as the active job."""
    state_dir = tmp_path / ".netconverter"
    state_dir.mkdir()
    job = {"configuration_id": CONFIG, "operation": "validate", "options": {},
           "submitted_at": 1_700_000_000.0, **entry}
    (state_dir / "session.json").write_text(json.dumps(
        {"version": 1, "configurations": {}, "jobs": {JOB: job}, "active_job": JOB}))


def stored(tmp_path):
    return json.loads((tmp_path / ".netconverter" / "session.json").read_text())


def test_404_on_remembered_job_stops_after_one_answer(tmp_path):
    remember(tmp_path)  # an old session file: no account recorded
    api = FakeClient()
    c = Controller(tmp_path, api)
    assert c.unavailable_reason(JOB) is None  # unknown owner: check it once
    with pytest.raises(WorkspaceError) as first:
        c.resume()
    message = str(first.value)
    assert JOB in message and "HTTP 404" in message
    assert "Next step:" in message and "sign in" in message.lower()
    assert api.status_calls == [JOB]
    # Kept, not deleted: marked unavailable for this account only.
    state = stored(tmp_path)
    assert state["active_job"] == JOB and state["jobs"][JOB]["configuration_id"] == CONFIG
    assert state["jobs"][JOB]["not_found_for"]
    # No further polls, also after a restart in the same folder.
    for controller in (c, Controller(tmp_path, api)):
        assert controller.unavailable_reason(JOB)
        with pytest.raises(WorkspaceError):
            controller.resume()
    assert api.status_calls == [JOB]


def test_job_remembered_under_another_account_is_not_polled(tmp_path):
    remember(tmp_path, account="f" * 64)
    api = FakeClient()
    c = Controller(tmp_path, api)
    reason = c.unavailable_reason(JOB)
    assert reason and "another NetConverter account" in reason and "Next step:" in reason
    with pytest.raises(WorkspaceError):
        c.resume()
    assert api.status_calls == []
    assert stored(tmp_path)["jobs"][JOB]["account"] == "f" * 64  # the other account's record stays


def test_explicit_resume_still_checks_and_rebinds_when_visible(tmp_path):
    remember(tmp_path, account="f" * 64)
    api = FakeClient(answer="running")
    c = Controller(tmp_path, api)
    assert c.resume(JOB)["status"] == "running"  # the person asked for this job by id
    assert api.status_calls == [JOB]
    assert c.unavailable_reason(JOB) is None  # the server showed it to this account
    assert stored(tmp_path)["jobs"][JOB]["account"] == c.account_scope()


def test_transient_errors_keep_retrying(tmp_path):
    remember(tmp_path)
    api = FakeClient(answer="unavailable")
    c = Controller(tmp_path, api)
    for _ in range(3):
        with pytest.raises(APIError):
            c.resume()
    assert api.status_calls == [JOB] * 3
    assert c.unavailable_reason(JOB) is None
    assert "not_found_for" not in stored(tmp_path)["jobs"][JOB]


def test_old_session_file_without_account_still_polls_and_binds(tmp_path):
    remember(tmp_path)
    api = FakeClient(answer="running")
    c = Controller(tmp_path, api)
    assert c.resume()["status"] == "running"
    assert stored(tmp_path)["jobs"][JOB]["account"] == c.account_scope()
    # The same account on the next start keeps polling it.
    assert Controller(tmp_path, FakeClient(answer="running")).unavailable_reason(JOB) is None


def test_submit_records_an_opaque_account(tmp_path):
    (tmp_path / "asa.cfg").write_text("hostname synthetic\n")

    class Submitting(FakeClient):
        def upload(self, content, vendor):
            import hashlib
            return {"configuration_id": CONFIG, "source_sha256": hashlib.sha256(content).hexdigest(),
                    "vendor": vendor}

        def submit(self, config, op, options, key):
            return {"job_id": JOB, "status": "queued"}

    c = Controller(tmp_path, Submitting())
    c.select("asa.cfg", "cisco_asa")
    c.submit("analyze")
    account = stored(tmp_path)["jobs"][JOB]["account"]
    assert len(account) == 64 and "synthetic-key" not in json.dumps(stored(tmp_path))
    assert Controller(tmp_path, FakeClient(key="synthetic-key-account-c")).unavailable_reason(JOB)


def _log_text(app):
    from textual.widgets import RichLog
    lines = [line.text.replace("\u258d", " ").strip() for line in app.query_one(RichLog).lines]
    return " ".join(" ".join(lines).split())  # unwrap the log for phrase checks


@pytest.mark.asyncio
async def test_terminal_shows_one_message_and_stops_polling(tmp_path):
    from netconverter_cli.tui import Terminal

    remember(tmp_path)
    api = FakeClient()
    app = Terminal(Controller(tmp_path, api))
    async with app.run_test() as pilot:
        await pilot.pause()
        for _ in range(5):  # five poll ticks
            app.poll()
            await app.workers.wait_for_complete()
            await pilot.pause()
        text = _log_text(app)
    assert api.status_calls == [JOB]
    assert text.count("! Next step") == 1  # one card
    assert text.count("HTTP 404") == 1
    assert "Next step: sign in with the account that submitted it" in text  # never empty


@pytest.mark.asyncio
async def test_terminal_announces_another_accounts_job_once_without_polling(tmp_path):
    from netconverter_cli.tui import Terminal

    remember(tmp_path, account="f" * 64)
    api = FakeClient()
    app = Terminal(Controller(tmp_path, api))
    async with app.run_test() as pilot:
        await pilot.pause()
        for _ in range(3):
            app.poll()
            await app.workers.wait_for_complete()
            await pilot.pause()
        text = _log_text(app)
    assert api.status_calls == []
    assert text.count("! Next step") == 1
    assert text.count("under another NetConverter account") == 1


@pytest.mark.asyncio
async def test_poll_never_reads_the_credential_on_the_ui_thread(tmp_path):
    """A Clerk token() may read the keyring or refresh; the 3 s poll must not block on it."""
    import threading

    from netconverter_cli.tui import Terminal

    class Recording(StaticCredential):
        def __init__(self, key):
            super().__init__(key)
            self.ui_thread_reads = 0

        def token(self):
            if threading.current_thread() is threading.main_thread():
                self.ui_thread_reads += 1
            return super().token()

    remember(tmp_path, account="f" * 64)
    api = FakeClient()
    api.credential = Recording("synthetic-key-account-b")
    app = Terminal(Controller(tmp_path, api))
    async with app.run_test() as pilot:
        await pilot.pause()
        for _ in range(3):
            app.poll()
            await app.workers.wait_for_complete()
            await pilot.pause()
        text = _log_text(app)
    assert api.credential.ui_thread_reads == 0
    assert api.status_calls == []
    assert text.count("under another NetConverter account") == 1


def test_explicit_resume_after_a_404_clears_the_mark_and_polling_resumes(tmp_path):
    """Review of #100: a 404 mark must not outlive a later answer that shows the job."""
    remember(tmp_path)
    api = FakeClient()
    c = Controller(tmp_path, api)
    with pytest.raises(WorkspaceError):
        c.resume()
    assert c.unavailable_reason(JOB)
    api.answer = "running"  # the job became visible (for example the row was restored)
    assert c.resume(JOB)["status"] == "running"
    assert "not_found_for" not in stored(tmp_path)["jobs"][JOB]
    assert c.unavailable_reason(JOB) is None
    assert c.resume()["status"] == "running"  # the automatic check runs again
    assert api.status_calls == [JOB] * 3


@pytest.mark.parametrize("entry", ["hand-edited", 7, ["x"], None])
def test_hand_edited_job_entry_still_stops_after_one_404(tmp_path, entry):
    """Review of #100: a non-object job entry must not turn the 404 into a TypeError loop."""
    state_dir = tmp_path / ".netconverter"
    state_dir.mkdir()
    (state_dir / "session.json").write_text(json.dumps(
        {"version": 1, "configurations": {}, "jobs": {JOB: entry}, "active_job": JOB}))
    api = FakeClient()
    c = Controller(tmp_path, api)
    for _ in range(3):
        with pytest.raises(WorkspaceError) as raised:
            c.resume()
        assert "HTTP 404" in str(raised.value)
    assert api.status_calls == [JOB]
    assert stored(tmp_path)["jobs"][JOB]["not_found_for"]


@pytest.mark.asyncio
async def test_unreadable_credential_still_shows_one_card(tmp_path):
    """Review of #100: while the account cannot be told, a quiet poll never repeats the notice."""
    from netconverter_cli.tui import Terminal

    class Locked(StaticCredential):
        def token(self):
            raise RuntimeError("keyring locked")

    remember(tmp_path)
    api = FakeClient()
    api.credential = Locked("synthetic-key-account-b")
    app = Terminal(Controller(tmp_path, api))
    async with app.run_test() as pilot:
        await pilot.pause()
        for _ in range(5):
            app.poll()
            await app.workers.wait_for_complete()
            await pilot.pause()
        text = _log_text(app)
    assert api.status_calls == [JOB]
    assert text.count("HTTP 404") == 1
