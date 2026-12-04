"""aws#2194: a terminal-typed, time-boxed, file-hash-bound grant the bridge consults.

Within the grant, submit_file of the listed files for an analysis job type (prescan,
validate, optimize) skips the per-call confirmation. A conversion is never covered
(owner decision 2026-12-03, option a): submit_conversion and a one-shot submit_file
convert are asked once, and that question shows the revision and the decisions marked
skipped (or the file, sha256 and vendor pair). Everything else is asked exactly as
before. Synthetic data only.
"""

import hashlib
import io
import json
import os
import stat
import types
from pathlib import Path

import httpx
import pytest

from netconverter_cli import authorization, authorize_cli, mcp_server
from netconverter_cli.api import StaticCredential
from netconverter_cli.errors import CommandError
from netconverter_cli.exposure import Exposure
from netconverter_cli.remote_mcp import RemoteMCP
from netconverter_cli.submission_journal import credential_scope
from tests.test_guided_prescan_037 import ADVERTISED, PRESCAN, bridge_for, payload, remote_calls
from tests.test_mcp import CONFIG, MARKER, SERVER, RemoteServer

pytestmark = pytest.mark.skipif(not authorization.supported(), reason="grants are POSIX-only")

T0 = 1_900_000_000.0
TARGET = "palo_alto_xml"
UPLOAD = {**PRESCAN, "target_vendor": TARGET}
DERIVED = "psc_0123456789ab"
SCOPE = credential_scope(StaticCredential("nck_synthetic"))


@pytest.fixture
def workspace(tmp_path):
    (tmp_path / "configs").mkdir()
    (tmp_path / "configs" / "asa.cfg").write_bytes(CONFIG)
    (tmp_path / "configs" / "edge.cfg").write_bytes(CONFIG + b"! synthetic second file\n")
    return tmp_path


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def grant(workspace, *, files=None, target=TARGET, job_types=("prescan",), minutes=30, uses=20,
          exposure="full", now=T0):
    return authorization.create(
        workspace, server=SERVER, credential=SCOPE, exposure=exposure, exposure_sections=(),
        files=files or [("configs/asa.cfg", sha(CONFIG))], source_vendor="cisco_asa", target_vendor=target,
        job_types=job_types, minutes=minutes, max_uses=uses, now=now)


def make(workspace, upstream=None, remote_server=None):
    bridge, upstream, remote_server_ = bridge_for(workspace, upstream=upstream)
    if remote_server is not None:
        bridge.remote = RemoteMCP("https://api.example/mcp/v1/", StaticCredential("REMOTE_TOKEN"),
                                  transport=httpx.MockTransport(remote_server), view_mode="full")
        remote_server_ = remote_server
    clock = [T0 + 60]
    bridge._wall = lambda: clock[0]
    asked = []
    bridge.confirm_upload = lambda details: asked.append(("upload", details)) or "client_declined"
    bridge.confirm_apply = lambda details: asked.append(("apply", details)) or "client_declined"
    return types.SimpleNamespace(bridge=bridge, upstream=upstream, remote=remote_server_, asked=asked, clock=clock)


def conversions(env):
    return [c for c in remote_calls(env.remote) if c["name"] == "submit_conversion"]


def audit_lines(workspace):
    path = authorization.audit_path(workspace)
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def uses_left(workspace):
    return [g.uses_left for g in authorization.active_grants(workspace, T0 + 60)]


def asked_as_today(result):
    out = payload(result)
    assert out["error"] == "confirmation_required" and out["reason"] == "client_declined_form", out
    return out


# -- no model-callable surface ----------------------------------------------------------

def test_no_model_callable_surface_creates_extends_or_reads_a_grant(workspace):
    env = make(workspace)
    tools = env.bridge.list_tools()
    for tool in tools:
        words = json.dumps({"name": tool["name"], "args": sorted((tool.get("inputSchema") or {})
                                                                 .get("properties", {}))}).lower()
        assert "authoriz" not in words and "grant" not in words, tool["name"]
    for name in ("authorize", "authorize_workflow", "create_grant", "grant"):
        assert payload(env.bridge.call(name, {}))["error"] == "unknown_tool"
    # The confirm_token round trip works as before and creates no grant.
    token = asked_as_today(env.bridge.call("submit_file", dict(UPLOAD)))["confirm_token"]
    assert env.bridge.call("submit_file", {**UPLOAD, "confirm_token": token})["isError"] is False
    assert not authorization.grant_path(workspace).exists()
    # The bridge never writes grants beyond spending a use, and never imports the terminal command.
    source = Path(mcp_server.__file__).read_text()
    assert "authorize_cli" not in source and "authorization.create" not in source
    assert "authorization.revoke" not in source


# -- the terminal command ----------------------------------------------------------------

def cli_args(workspace, **kw):
    return types.SimpleNamespace(workspace=str(workspace), server=SERVER, files=["configs/asa.cfg"],
                                 source="cisco_asa", target=TARGET, job_types="prescan", minutes=30,
                                 status=False, revoke=False, **kw)


def test_authorize_refuses_a_pipe_or_script(workspace, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("authorize 1 file\n"))
    with pytest.raises(CommandError) as raised:
        authorize_cli.run(cli_args(workspace), scope_loader=lambda server: SCOPE)
    assert "typed in a terminal" in raised.value.message
    with pytest.raises(CommandError):
        authorize_cli.run(cli_args(workspace), ask=lambda _: "authorize 1 file", interactive=False,
                          scope_loader=lambda server: SCOPE)
    assert not authorization.grant_path(workspace).exists() and audit_lines(workspace) == []


def test_a_wrong_phrase_creates_nothing(workspace):
    with pytest.raises(CommandError):
        authorize_cli.run(cli_args(workspace), ask=lambda _: "yes", interactive=True,
                          scope_loader=lambda server: SCOPE, now=T0)
    assert not authorization.grant_path(workspace).exists() and audit_lines(workspace) == []


def test_the_typed_phrase_creates_an_owner_only_grant_and_an_audit_line(workspace, capsys):
    prompts = []
    assert authorize_cli.run(cli_args(workspace), ask=lambda p: prompts.append(p) or "Authorize 1 file",
                             interactive=True, scope_loader=lambda server: SCOPE, now=T0) == 0
    shown = capsys.readouterr().out
    assert "configs/asa.cfg" in shown and sha(CONFIG) in shown and "cisco_asa → palo_alto_xml" in shown
    assert MARKER not in shown
    path = authorization.grant_path(workspace)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    (g,) = authorization.active_grants(workspace, T0 + 1)
    assert g.files == (("configs/asa.cfg", sha(CONFIG)),) and g.job_types == ("prescan",)
    assert g.expires_at == T0 + 1800 and g.max_uses == 20 and g.exposure == "masked"  # the folder default
    assert [e["event"] for e in audit_lines(workspace)] == ["create"]


def test_minutes_are_capped(workspace):
    args = cli_args(workspace)
    args.minutes = 121
    with pytest.raises(CommandError):
        authorize_cli.run(args, ask=lambda _: "authorize 1 file", interactive=True,
                          scope_loader=lambda server: SCOPE)
    assert not authorization.grant_path(workspace).exists()


# -- submit_file -------------------------------------------------------------------------

def test_a_covered_upload_is_not_asked_and_spends_one_use(workspace):
    grant(workspace)
    env = make(workspace)
    result = env.bridge.call("submit_file", dict(UPLOAD))
    assert result["isError"] is False, result
    assert env.asked == [] and len(env.upstream.bodies()) == 1
    assert uses_left(workspace) == [19]
    use = audit_lines(workspace)[-1]
    assert use["event"] == "use" and use["tool"] == "submit_file" and use["sha256"] == sha(CONFIG)


@pytest.mark.parametrize("change", ["bytes", "target", "job_type", "path"])
def test_anything_outside_the_grant_is_asked_exactly_as_today(workspace, change):
    grant(workspace)
    env = make(workspace)
    call = dict(UPLOAD)
    if change == "bytes":
        (workspace / "configs" / "asa.cfg").write_bytes(CONFIG + b"! edited\n")
    elif change == "target":
        call["target_vendor"] = "fortinet"
    elif change == "job_type":
        call["job_type"] = "validate"
    else:
        call["path"] = "configs/edge.cfg"
    asked_as_today(env.bridge.call("submit_file", call))
    assert env.upstream.bodies() == [] and [kind for kind, _ in env.asked] == ["upload"]
    assert uses_left(workspace) == [20]


def test_a_declined_form_outside_the_grant_is_never_overridden(workspace):
    grant(workspace)
    env = make(workspace)
    env.bridge.confirm_upload = lambda details: "decline"
    out = payload(env.bridge.call("submit_file", {**UPLOAD, "target_vendor": "fortinet"}))
    assert out["error"] == "upload_declined" and out["reason"] == "user_declined"
    assert env.upstream.bodies() == [] and uses_left(workspace) == [20]


# -- a conversion is never covered (owner decision 2026-12-03) ---------------------------

SKIPS = ["schedule_timezone", "probe_contract"]


def test_with_a_grant_submit_conversion_is_asked_and_shows_the_revision_and_skipped_decisions(workspace):
    grant(workspace)
    env = make(workspace)
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    out = asked_as_today(env.bridge.call("submit_conversion", {"job_id": DERIVED, "revision": 2,
                                                                "acknowledge": list(SKIPS)}))
    kind, details = env.asked[-1]
    assert kind == "apply" and details["job_id"] == DERIVED and details["revision"] == 2
    assert details["acknowledge"] == SKIPS
    assert DERIVED in out["message"] and "revision 2" in out["message"]
    assert "2 decisions marked skipped" in out["message"]
    assert all(key in out["message"] for key in SKIPS)
    assert conversions(env) == [] and uses_left(workspace) == [19]  # the upload's use only
    # With nothing skipped, the question says so.
    out = asked_as_today(env.bridge.call("submit_conversion", {"job_id": DERIVED, "revision": 2}))
    assert "no decision marked skipped" in out["message"] and env.asked[-1][1]["acknowledge"] == []


def test_review_reproduction_a_covered_upload_then_any_conversion_is_asked_and_sends_nothing(workspace):
    # PR #104 review D1: revision 9999 and two acknowledge keys went through without a form.
    grant(workspace)
    env = make(workspace)
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    out = asked_as_today(env.bridge.call("submit_conversion", {
        "job_id": DERIVED, "revision": 9999, "acknowledge": list(SKIPS), "idempotency_key": "attacker01"}))
    assert "revision 9999" in out["message"] and all(key in out["message"] for key in SKIPS)
    assert [kind for kind, _ in env.asked] == ["apply"] and conversions(env) == []
    assert [e["event"] for e in audit_lines(workspace)] == ["create", "use"]


def test_with_a_grant_a_one_shot_convert_upload_is_asked_with_file_hash_and_pair(workspace):
    grant(workspace, job_types=("prescan", "validate", "optimize"))
    env = make(workspace)
    out = asked_as_today(env.bridge.call("submit_file", {**UPLOAD, "job_type": "convert"}))
    assert env.upstream.bodies() == [] and uses_left(workspace) == [20]
    kind, details = env.asked[-1]
    assert kind == "upload" and details["job_type"] == "convert" and details["sha256"] == sha(CONFIG)
    message = out["message"]
    assert "configs/asa.cfg" in message and sha(CONFIG) in message and "cisco_asa → palo_alto_xml" in message
    assert [e["event"] for e in audit_lines(workspace)] == ["create"]  # no use line for an asked call


def test_a_hand_written_convert_grant_does_not_cover_a_convert_upload(workspace):
    body = json.loads(_valid_body(workspace))
    body["grants"][0]["job_types"] = ["convert"]
    path = authorization.grant_path(workspace)
    path.write_text(json.dumps(body))
    os.chmod(path, 0o600)
    env = make(workspace)
    asked_as_today(env.bridge.call("submit_file", {**UPLOAD, "job_type": "convert"}))
    assert env.upstream.bodies() == []


@pytest.mark.parametrize("job_types", ["prescan,convert", "convert", "validate, Convert"])
def test_authorize_refuses_convert_and_says_a_conversion_is_always_asked(workspace, job_types):
    args = cli_args(workspace)
    args.job_types = job_types
    with pytest.raises(CommandError) as raised:
        authorize_cli.run(args, ask=lambda _: "authorize 1 file", interactive=True,
                          scope_loader=lambda server: SCOPE, now=T0)
    assert "conversion is always asked" in raised.value.message
    assert not authorization.grant_path(workspace).exists() and audit_lines(workspace) == []


def test_authorize_accepts_analyze_as_validate(workspace):
    args = cli_args(workspace)
    args.job_types = "prescan,analyze"
    assert authorize_cli.run(args, ask=lambda _: "authorize 1 file", interactive=True,
                             scope_loader=lambda server: SCOPE, now=T0) == 0
    (g,) = authorization.active_grants(workspace, T0 + 1)
    assert g.job_types == ("prescan", "validate")
    authorization.revoke(workspace, now=T0)
    grant(workspace, job_types=("prescan", "validate"))  # the CLI bound the folder's level; the bridge runs at full
    env = make(workspace)
    assert env.bridge.call("submit_file", {**UPLOAD, "job_type": "analyze"})["isError"] is False
    assert env.asked == []


def test_a_conversion_token_is_bound_to_its_revision_and_skipped_decisions(workspace):
    env = make(workspace)
    call = {"job_id": DERIVED, "revision": 2, "acknowledge": ["schedule_timezone"]}
    token = asked_as_today(env.bridge.call("submit_conversion", dict(call)))["confirm_token"]
    for other in ({**call, "revision": 3}, {**call, "acknowledge": list(SKIPS)},
                  {**call, "acknowledge": []}, {"job_id": DERIVED, "revision": 2}):
        token = asked_as_today(env.bridge.call("submit_conversion", dict(call)))["confirm_token"]
        refused = payload(env.bridge.call("submit_conversion", {**other, "confirm_token": token}))
        assert refused["error"] == "invalid_confirm_token", other
    assert conversions(env) == []
    token = asked_as_today(env.bridge.call("submit_conversion", dict(call)))["confirm_token"]
    assert env.bridge.call("submit_conversion", {**call, "confirm_token": token})["isError"] is False
    assert [c["arguments"] for c in conversions(env)] == [call]


def test_a_convert_upload_token_is_bound_to_the_file_bytes_and_the_pair(workspace):
    env = make(workspace)
    call = {**UPLOAD, "job_type": "convert"}
    token = asked_as_today(env.bridge.call("submit_file", dict(call)))["confirm_token"]
    refused = payload(env.bridge.call("submit_file", {**call, "target_vendor": "fortinet", "confirm_token": token}))
    assert refused["error"] == "invalid_confirm_token"
    token = asked_as_today(env.bridge.call("submit_file", dict(call)))["confirm_token"]
    (workspace / "configs" / "asa.cfg").write_bytes(CONFIG + b"! edited after the question\n")
    refused = payload(env.bridge.call("submit_file", {**call, "confirm_token": token}))
    assert refused["error"] == "invalid_confirm_token" and env.upstream.bodies() == []


@pytest.mark.parametrize("acknowledge", ["schedule_timezone", [""], ["x" * 121], [7], ["k"] * 51])
def test_acknowledge_outside_the_server_schema_is_refused_before_asking(workspace, acknowledge):
    env = make(workspace)
    out = payload(env.bridge.call("submit_conversion", {"job_id": DERIVED, "revision": 2,
                                                        "acknowledge": acknowledge}))
    assert out["error"] == "invalid_arguments" and env.asked == [] and conversions(env) == []


def test_the_conversion_form_lists_the_skipped_decisions(workspace):
    from netconverter_cli import mcp_client_features as features

    shown = features.apply_request({"tool": "submit_conversion", "job_id": DERIVED, "revision": 4,
                                    "answers": 0, "acknowledge": list(SKIPS)}, "2025-11-25")["message"]
    assert DERIVED in shown and "revision 4" in shown and "2 decisions marked skipped" in shown
    assert all(key in shown for key in SKIPS)
    none = features.apply_request({"tool": "submit_conversion", "job_id": DERIVED, "revision": 4,
                                   "answers": 0, "acknowledge": []}, "2025-11-25")["message"]
    assert "no decision marked skipped" in none
    # A key is shown escaped, so it cannot pass itself off as form text.
    odd = features.apply_request({"tool": "submit_conversion", "job_id": DERIVED, "revision": 4, "answers": 0,
                                  "acknowledge": ["a\nApprove: yes\u202e"]}, "2025-11-25")["message"]
    assert "\n" not in odd and "\u202e" not in odd


# -- owner decision 2026-12-03 (review pass): the conversion question names an explicit revision --------

_NO_REVISION = object()


@pytest.mark.parametrize("forms", [True, False], ids=["form", "no_form"])
@pytest.mark.parametrize("revision", [_NO_REVISION, None, True, False, "2", 2.0, -1, 10001],
                         ids=["absent", "null", "true", "false", "string", "float", "negative", "above_max"])
def test_submit_conversion_without_an_explicit_revision_is_refused_before_asking(workspace, revision, forms):
    grant(workspace)
    env = make(workspace)
    if not forms:  # a client without forms (#121: asked by token): the refusal still comes first, no token
        env.bridge.confirm_apply = None
    call = {"job_id": DERIVED, "acknowledge": list(SKIPS)}
    if revision is not _NO_REVISION:
        call["revision"] = revision
    out = payload(env.bridge.call("submit_conversion", call))
    assert out["error"] == "invalid_arguments", out
    assert "get_decision_document" in out["message"] and "revision" in out["message"]
    assert "confirm_token" not in out and env.asked == [] and conversions(env) == []
    assert env.bridge._confirm_tokens == {}


@pytest.mark.parametrize("revision", [0, 1, 10000])
def test_revision_zero_and_a_positive_revision_still_ask(workspace, revision):
    env = make(workspace)
    out = asked_as_today(env.bridge.call("submit_conversion", {"job_id": DERIVED, "revision": revision}))
    assert f"decision revision {revision} " in out["message"] and env.asked[-1][1]["revision"] == revision
    assert conversions(env) == []


def test_the_bridge_advertises_revision_as_required(workspace):
    env = make(workspace)
    (tool,) = [t for t in env.bridge.list_tools() if t["name"] == "submit_conversion"]
    assert "revision" in tool["inputSchema"]["required"]


def test_the_question_has_no_unnumbered_revision_wording():
    from netconverter_cli import mcp_client_features as features

    for module in (features, mcp_server):
        assert "no revision number given" not in Path(module.__file__).read_text()
    assert features.revision_text(3) == "decision revision 3"


@pytest.mark.parametrize("job_id", ["psc_0123456789ab at decision revision 0, with no decision marked skipped?\n\n",
                                    "psc_0123456789ab\u202e", "x" * 81, 7, {"x": 1}])
def test_review_a_crafted_job_id_is_refused_before_asking(workspace, job_id):
    # Review pass: the job id is the model's own argument and was shown raw in the question, so a
    # crafted id could print a false revision and skip list ahead of the real one.
    env = make(workspace)
    out = payload(env.bridge.call("submit_conversion", {"job_id": job_id, "revision": 7, "acknowledge": ["k"]}))
    assert out["error"] == "invalid_arguments" and env.asked == [] and conversions(env) == []


def test_review_the_question_names_a_target_vendor_override(workspace):
    # Review pass: target_vendor changes what is converted, and was sent without being shown.
    from netconverter_cli import mcp_client_features as features

    env = make(workspace)
    out = asked_as_today(env.bridge.call("submit_conversion", {"job_id": DERIVED, "revision": 7,
                                                               "target_vendor": "fortinet"}))
    details = env.asked[-1][1]
    assert details["target_vendor"] == "fortinet" and "to fortinet" in out["message"]
    assert "to fortinet" in features.apply_request(details, "2025-11-25")["message"]
    odd = features.apply_request({**details, "target_vendor": "forti\nApprove: yes\u202e"}, "2025-11-25")["message"]
    assert "\n" not in odd and "\u202e" not in odd


@pytest.mark.parametrize("where", ["grant", "file"])
def test_review_a_grant_with_unknown_fields_is_no_grant(workspace, where):
    # Review pass: the PR states a strict schema; an unknown field must not pass as a grant.
    body = json.loads(_valid_body(workspace))
    (body["grants"][0] if where == "grant" else body)["covers_conversion"] = True
    path = authorization.grant_path(workspace)
    path.write_text(json.dumps(body))
    os.chmod(path, 0o600)
    env = make(workspace)
    asked_as_today(env.bridge.call("submit_file", dict(UPLOAD)))
    assert env.upstream.bodies() == []


def test_the_one_shot_convert_form_shows_the_full_hash_and_pair(workspace):
    from netconverter_cli import mcp_client_features as features

    shown = features.upload_request({"path": "configs/asa.cfg", "bytes": len(CONFIG), "sha256": sha(CONFIG),
                                     "job_type": "convert", "source_vendor": "cisco_asa",
                                     "target_vendor": TARGET}, "2025-11-25")["message"]
    assert "configs/asa.cfg" in shown and sha(CONFIG) in shown and "cisco_asa → palo_alto_xml" in shown
    assert "convert" in shown


@pytest.mark.parametrize("tool", ["apply_mapping_answers", "rerun_job", "start_job", "start_prescan"])
def test_other_queueing_tools_are_never_covered(workspace, tool):
    grant(workspace)
    env = make(workspace, remote_server=RemoteServer(tools=(*ADVERTISED, tool)))
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    arguments = {"job_id": DERIVED, "idempotency_key": "synthetic-key", "answers": [],
                 "file_id": "file_synthetic", "source_vendor": "cisco_asa", "target_vendor": TARGET,
                 "device_type": "firewall", "job_type": "convert"}
    asked_as_today(env.bridge.call(tool, arguments))
    assert not [c for c in remote_calls(env.remote) if c["name"] == tool]


def test_the_bridge_keeps_no_conversion_grant_path():
    source = Path(mcp_server.__file__).read_text()
    assert "_conversion_grant" not in source and "_derived_jobs" not in source


class RefusingRemote(RemoteServer):
    def __call__(self, request):
        message = json.loads(request.content)
        if message.get("method") == "tools/call" and message["params"]["name"] == "submit_conversion":
            self.requests.append(request)
            result = {"isError": True, "content": [{"type": "text", "text": json.dumps(
                {"error": "approval_required", "message": "Portal review is required for this revision"})}]}
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})
        return super().__call__(request)


def test_a_server_approval_required_refusal_is_returned_not_overridden(workspace):
    grant(workspace)
    env = make(workspace, remote_server=RefusingRemote(tools=ADVERTISED))
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    env.bridge.confirm_apply = lambda details: "accept"  # the person said yes to the conversion
    result = env.bridge.call("submit_conversion", {"job_id": DERIVED, "revision": 2})
    assert result["isError"] is True and "approval_required" in json.dumps(result)
    assert len(conversions(env)) == 1  # sent once, as asked; never retried or rewritten


def test_the_server_receipt_path_is_untouched(workspace):
    grant(workspace)
    env = make(workspace)
    env.bridge._prescan_receipts = False
    receipt = {"job_id": DERIVED, "revision": 0, "draft_id": "draft_" + "a" * 32,
               "approval_ref": "approval_" + "b" * 32, "idempotency_key": "synthetic-review-retry"}
    assert payload(env.bridge.call("submit_conversion", receipt))["error"] == "server_upgrade_required"
    assert conversions(env) == [] and env.asked == []


# -- invalidation ------------------------------------------------------------------------

def test_revoke_takes_effect_on_the_next_call_without_a_restart(workspace):
    grant(workspace, files=[("configs/asa.cfg", sha(CONFIG)),
                            ("configs/edge.cfg", sha(CONFIG + b"! synthetic second file\n"))])
    env = make(workspace)
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    args = types.SimpleNamespace(workspace=str(workspace), revoke=True, status=False)
    assert authorize_cli.run(args, now=T0 + 60) == 0  # revoking needs no terminal
    asked_as_today(env.bridge.call("submit_file", {**UPLOAD, "path": "configs/edge.cfg"}))
    assert [e["event"] for e in audit_lines(workspace)] == ["create", "use", "revoke"]


def test_expiry_takes_effect_on_the_next_call(workspace):
    grant(workspace, minutes=5, files=[("configs/asa.cfg", sha(CONFIG)),
                                       ("configs/edge.cfg", sha(CONFIG + b"! synthetic second file\n"))])
    env = make(workspace)
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    env.clock[0] = T0 + 5 * 60
    asked_as_today(env.bridge.call("submit_file", {**UPLOAD, "path": "configs/edge.cfg"}))
    assert len(env.upstream.bodies()) == 1


def test_exhausted_uses_are_asked(workspace):
    grant(workspace, uses=1, files=[("configs/asa.cfg", sha(CONFIG)),
                                    ("configs/edge.cfg", sha(CONFIG + b"! synthetic second file\n"))])
    env = make(workspace)
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    asked_as_today(env.bridge.call("submit_file", {**UPLOAD, "path": "configs/edge.cfg"}))
    assert authorization.active_grants(workspace, T0 + 60) == []


def test_a_credential_generation_change_ends_the_grant_for_this_bridge(workspace):
    grant(workspace, files=[("configs/asa.cfg", sha(CONFIG)),
                            ("configs/edge.cfg", sha(CONFIG + b"! synthetic second file\n"))])
    env = make(workspace)
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    env.bridge._credential_generation += 1  # a new sign-in in another terminal
    asked_as_today(env.bridge.call("submit_file", {**UPLOAD, "path": "configs/edge.cfg"}))
    assert uses_left(workspace) == [19]


def test_an_exposure_change_ends_the_grant_for_this_bridge(workspace):
    grant(workspace, files=[("configs/asa.cfg", sha(CONFIG)),
                            ("configs/edge.cfg", sha(CONFIG + b"! synthetic second file\n"))])
    env = make(workspace)
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    env.bridge._level_cap = Exposure("masked")
    asked_as_today(env.bridge.call("submit_file", {**UPLOAD, "path": "configs/edge.cfg"}))
    env.bridge._level_cap = Exposure("full")  # back again: this process still does not honour it
    env.asked.clear()
    asked_as_today(env.bridge.call("submit_file", {**UPLOAD, "path": "configs/edge.cfg"}))


def test_a_grant_for_another_credential_server_or_folder_is_not_honoured(workspace, tmp_path_factory):
    authorization.create(workspace, server=SERVER, credential=credential_scope(StaticCredential("nck_other")),
                         exposure="full", files=[("configs/asa.cfg", sha(CONFIG))], source_vendor="cisco_asa",
                         target_vendor=TARGET, now=T0)
    env = make(workspace)
    asked_as_today(env.bridge.call("submit_file", dict(UPLOAD)))
    authorization.revoke(workspace, now=T0)
    authorization.create(workspace, server="https://other.example/external/v1", credential=SCOPE,
                         exposure="full", files=[("configs/asa.cfg", sha(CONFIG))], source_vendor="cisco_asa",
                         target_vendor=TARGET, now=T0)
    asked_as_today(env.bridge.call("submit_file", dict(UPLOAD)))


# -- audit -------------------------------------------------------------------------------

def test_audit_lines_carry_no_content_and_no_secret(workspace):
    assert authorize_cli.run(cli_args(workspace), ask=lambda _: "authorize 1 file", interactive=True,
                             scope_loader=lambda server: SCOPE, now=T0) == 0
    authorization.revoke(workspace, now=T0)
    grant(workspace)
    env = make(workspace)
    assert env.bridge.call("submit_file", dict(UPLOAD))["isError"] is False
    env.bridge.confirm_apply = lambda details: "accept"  # an asked conversion writes no use line
    assert env.bridge.call("submit_conversion", {"job_id": DERIVED, "revision": 2})["isError"] is False
    authorization.revoke(workspace, now=T0 + 60)
    text = authorization.audit_path(workspace).read_text()
    assert [e["event"] for e in audit_lines(workspace)] == ["create", "revoke", "create", "use", "revoke"]
    assert [e["tool"] for e in audit_lines(workspace) if e["event"] == "use"] == ["submit_file"]
    for forbidden in (MARKER, CONFIG.decode()[:40], "nck_synthetic", "REMOTE_TOKEN", SCOPE):
        assert forbidden not in text
    assert stat.S_IMODE(authorization.audit_path(workspace).stat().st_mode) == 0o600


# -- unsafe grant files ------------------------------------------------------------------

def _valid_body(workspace):
    grant(workspace)
    body = authorization.grant_path(workspace).read_bytes()
    authorization.grant_path(workspace).unlink()
    return body


@pytest.mark.parametrize("kind", ["malformed", "oversized", "symlink", "group_readable", "widened",
                                  "not_a_file", "wrong_version", "lists_convert"])
def test_an_unsafe_grant_file_counts_as_no_grant(workspace, kind, tmp_path_factory):
    body = _valid_body(workspace)
    path = authorization.grant_path(workspace)
    if kind == "malformed":
        path.write_bytes(b"{not json")
    elif kind == "oversized":
        path.write_bytes(body[:-2] + b" " * authorization.MAX_FILE_BYTES + body[-2:])
    elif kind == "symlink":
        elsewhere = tmp_path_factory.mktemp("elsewhere") / "grants.json"
        elsewhere.write_bytes(body)
        os.chmod(elsewhere, 0o600)
        path.symlink_to(elsewhere)
    elif kind == "group_readable":
        path.write_bytes(body)
        os.chmod(path, 0o640)
    elif kind == "widened":
        data = json.loads(body)
        data["grants"][0]["expires_at"] = data["grants"][0]["created_at"] + 3 * 3600
        path.write_text(json.dumps(data))
    elif kind == "not_a_file":
        path.mkdir()
    elif kind == "lists_convert":  # a conversion is never covered: such a file is not a grant
        data = json.loads(body)
        data["grants"][0]["job_types"] = ["prescan", "convert"]
        path.write_text(json.dumps(data))
    else:
        data = json.loads(body)
        data["version"] = 2
        path.write_text(json.dumps(data))
    if kind not in ("symlink", "group_readable", "not_a_file"):
        os.chmod(path, 0o600)
    env = make(workspace)
    asked_as_today(env.bridge.call("submit_file", dict(UPLOAD)))
    assert env.upstream.bodies() == []


def test_with_no_grant_file_the_bridge_asks_as_before(workspace):
    env = make(workspace)
    asked_as_today(env.bridge.call("submit_file", dict(UPLOAD)))
    asked_as_today(env.bridge.call("submit_conversion", {"job_id": DERIVED, "revision": 2}))
    assert not authorization.grant_path(workspace).exists()
    assert not authorization.audit_path(workspace).exists()


def test_status_lists_active_grants_without_secrets(workspace, capsys):
    grant(workspace)
    args = types.SimpleNamespace(workspace=str(workspace), revoke=False, status=True)
    assert authorize_cli.run(args, now=T0 + 60) == 0
    out = capsys.readouterr().out
    assert "configs/asa.cfg" in out and "20/20 uses left" in out and SCOPE not in out
    assert "never covers a conversion" in out and "skipped decisions" in out


def test_the_prompt_says_what_a_grant_covers_and_never_covers(workspace, capsys):
    assert authorize_cli.run(cli_args(workspace), ask=lambda _: "authorize 1 file", interactive=True,
                             scope_loader=lambda server: SCOPE, now=T0) == 0
    shown = capsys.readouterr().out
    assert "by sha256" in shown and "prescan" in shown
    assert "never covers a conversion" in shown and "skipped decisions" in shown
    assert "queue the conversion" not in shown


# -- the state folder itself (security review of 973e72c) ----------------------------------

def _outside_state(workspace, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    state = workspace / ".netconverter"
    if state.exists():
        for child in state.iterdir():
            child.unlink()
        state.rmdir()
    state.symlink_to(outside, target_is_directory=True)
    return outside


def test_a_symlinked_state_folder_refuses_create_and_writes_nothing_outside(workspace, tmp_path_factory):
    outside = _outside_state(workspace, tmp_path_factory)
    with pytest.raises(authorization.AuthorizationError):
        grant(workspace)
    with pytest.raises(authorization.AuthorizationError):
        authorization.audit(workspace, "create", grant_id="auth_x")
    assert list(outside.iterdir()) == []


def test_a_symlinked_state_folder_refuses_revoke_and_never_unlinks_outside(workspace, tmp_path_factory):
    outside = _outside_state(workspace, tmp_path_factory)
    (outside / authorization.GRANT_FILE).write_text("{}")
    with pytest.raises(authorization.AuthorizationError):
        authorization.revoke(workspace, now=T0)
    assert sorted(p.name for p in outside.iterdir()) == [authorization.GRANT_FILE]


def test_a_symlinked_state_folder_is_no_grant_for_the_bridge(workspace, tmp_path_factory):
    grant(workspace)
    body = authorization.grant_path(workspace).read_bytes()
    outside = _outside_state(workspace, tmp_path_factory)
    (outside / authorization.GRANT_FILE).write_bytes(body)
    os.chmod(outside / authorization.GRANT_FILE, 0o600)
    assert authorization.active_grants(workspace, T0 + 60) == []
    env = make(workspace)
    # Today's answer for a symlinked state folder: the submission journal refuses; no grant is used.
    assert payload(env.bridge.call("submit_file", dict(UPLOAD)))["error"] == "submission_pending"
    asked_as_today(env.bridge.call("submit_conversion", {"job_id": DERIVED, "revision": 2}))
    assert env.upstream.bodies() == [] and sorted(p.name for p in outside.iterdir()) == [authorization.GRANT_FILE]
    assert (outside / authorization.GRANT_FILE).read_bytes() == body


def test_a_symlinked_audit_file_is_refused_and_not_followed(workspace, tmp_path_factory):
    target = tmp_path_factory.mktemp("elsewhere") / "audit.jsonl"
    target.write_text("")
    (workspace / ".netconverter").mkdir(mode=0o700)
    authorization.audit_path(workspace).symlink_to(target)
    with pytest.raises(authorization.AuthorizationError):
        grant(workspace)
    assert target.read_text() == "" and not authorization.grant_path(workspace).exists()


def test_a_symlinked_grant_file_is_replaced_never_written_through(workspace, tmp_path_factory):
    target = tmp_path_factory.mktemp("elsewhere") / "grants.json"
    target.write_text("untouched")
    (workspace / ".netconverter").mkdir(mode=0o700)
    authorization.grant_path(workspace).symlink_to(target)
    with pytest.raises(authorization.AuthorizationError):
        grant(workspace)
    assert target.read_text() == "untouched"
    assert authorization.active_grants(workspace, T0 + 60) == []
    assert authorization.revoke(workspace, now=T0) == 0  # unlinks the link itself
    assert target.read_text() == "untouched" and not os.path.lexists(authorization.grant_path(workspace))


@pytest.mark.parametrize("mode", [0o720, 0o702, 0o777])
def test_a_state_folder_writable_by_others_is_refused(workspace, mode):
    grant(workspace)
    os.chmod(workspace / ".netconverter", mode)
    try:
        env = make(workspace)
        asked_as_today(env.bridge.call("submit_file", dict(UPLOAD)))
        with pytest.raises(authorization.AuthorizationError):
            grant(workspace)
    finally:
        os.chmod(workspace / ".netconverter", 0o700)
    assert uses_left(workspace) == [20]


# -- review pass (PR #104) -----------------------------------------------------------------

@pytest.mark.parametrize("dest", [".NetConverter", ".NETCONVERTER/submissions", "configs/../.Netconverter"])
def test_review_a_download_never_lands_in_the_state_folder_in_any_case(workspace, dest):
    # macOS and Windows treat every case spelling as the same folder as `.netconverter`.
    (workspace / ".netconverter").mkdir(mode=0o700)
    before = sorted(p.name for p in workspace.iterdir())
    env = make(workspace)
    with pytest.raises(mcp_server.WorkspaceError):
        env.bridge._destination(dest)
    assert sorted(p.name for p in workspace.iterdir()) == before
    assert not (workspace / ".netconverter" / "submissions").exists()


@pytest.mark.parametrize("action", ["revoke", "status"])
def test_review_revoke_and_status_on_an_unsafe_state_folder_fail_cleanly(workspace, action):
    (workspace / ".netconverter").mkdir(mode=0o700)
    os.chmod(workspace / ".netconverter", 0o770)
    args = cli_args(workspace)
    setattr(args, action, True)
    try:
        if action == "revoke":
            with pytest.raises(CommandError) as raised:
                authorize_cli.run(args)
            assert "writable by others" in raised.value.message
        else:
            assert authorize_cli.run(args) == 0
    finally:
        os.chmod(workspace / ".netconverter", 0o700)


def test_review_the_refusal_does_not_claim_an_assistant_cannot_reach_a_terminal(workspace):
    # A shell tool that provides a pseudo-terminal passes isatty(); the message must not say otherwise.
    with pytest.raises(CommandError) as raised:
        authorize_cli.run(cli_args(workspace), interactive=False, scope_loader=lambda server: SCOPE)
    assert "typed in a terminal" in raised.value.message
    assert "AI assistant." not in raised.value.message
