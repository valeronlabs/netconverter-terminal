"""The saved translated configuration takes its extension from the server (#115).

Up to 0.8.6 every translated configuration was saved as ``<job>.translated.txt``,
whatever the target format. Since engine build 2e0b2c5c,
``GET /external/v1/jobs/{id}/translated`` answers with
``Content-Disposition: attachment; filename="<job_id>.<ext>"`` (``xml`` for an
XML configuration such as Palo Alto XML or Panorama, ``json`` for a JSON one such
as Cisco FMC or Palo Alto SCM, ``cfg`` otherwise).

Naming rule: ``<job_id>.translated.<ext>``, where ``<ext>`` is the extension of
the server's file name when it is in a short allowlist, else ``txt`` (today's
name). The server's name is never used as a path: only an extension is taken,
and only from a plain ``attachment; filename=...`` header of bounded length.
All data here is synthetic.
"""
import hashlib
import json

import httpx
import pytest

from netconverter_cli import api
from netconverter_cli.api import ExternalClient, StaticCredential
from netconverter_cli.backend import download_external, download_external_resumable
from netconverter_cli.controller import Controller
from netconverter_cli.mcp_server import Bridge
from netconverter_cli.workspace import Workspace, WorkspaceError

SERVER = "https://api.example/external/v1"
JOB = "tra_115a5e892d3d"
XML = b'<?xml version="1.0"?>\n<config><address name="h1">192.0.2.10/32</address></config>\n'
FMC = b'{"objects": [{"name": "h1", "value": "192.0.2.10"}]}\n'
CFG = b"set system host-name fw-synthetic\n"
WORKBOOK = b"PK\x03\x04synthetic-workbook"


def envelope(data):
    return httpx.Response(200, json={"success": True, "data": data})


def server_for(content, disposition=None):
    def server(request):
        path = request.url.path.removeprefix("/external/v1/")
        if path == "me":
            return envelope({"tenant_id": "t", "key": {"scopes": ["write:jobs", "read:jobs"]}})
        if path.endswith("/translated"):
            # Raw UTF-8 bytes on the wire: the client decodes them as a real response would.
            headers = {"Content-Disposition": disposition.encode()} if disposition is not None else {}
            return httpx.Response(200, content=content, headers=headers)
        if path.endswith("/report"):
            return envelope({"job_id": JOB, "translation_report": {}})
        if "/exports/evidence.xlsx" in path:
            digest = hashlib.sha256(WORKBOOK).hexdigest()
            if path.endswith("/content"):
                return httpx.Response(200, content=WORKBOOK, headers={
                    "X-Content-SHA256": digest, "Content-Type": api.WORKBOOK_MIME})
            return envelope({"job_id": JOB, "export_id": "exp_" + "c" * 32, "state": "ready",
                             "retry_after_seconds": 3, "content_sha256": digest,
                             "bytes": len(WORKBOOK)})
        if path.endswith("/evidence.xlsx"):
            return httpx.Response(200, content=WORKBOOK)
        if path.startswith("jobs/"):
            return envelope({"job_id": JOB, "job_type": "convert", "status": "completed",
                             "source_vendor": "cisco_asa", "target_vendor": "palo_alto"})
        return httpx.Response(404, json={})
    return server


def client_for(content, disposition=None):
    return ExternalClient(StaticCredential("nck_synthetic"), SERVER,
                          transport=httpx.MockTransport(server_for(content, disposition)))


def translated_names(paths):
    return [p.name for p in paths if ".translated." in p.name]


# -- the extension the server names ------------------------------------------

@pytest.mark.parametrize("content,ext", [(XML, "xml"), (FMC, "json"), (CFG, "cfg")], ids=["xml", "json", "cfg"])
def test_cli_download_uses_server_extension(tmp_path, content, ext):
    client = client_for(content, f'attachment; filename="{JOB}.{ext}"')
    try:
        saved = download_external(client, JOB, Workspace(tmp_path))
    finally:
        client.close()
    assert translated_names(saved) == [f"{JOB}.translated.{ext}"]
    assert (tmp_path / f"{JOB}.translated.{ext}").read_bytes() == content
    assert not (tmp_path / f"{JOB}.translated.txt").exists()


@pytest.mark.parametrize("content,ext", [(XML, "xml"), (FMC, "json"), (CFG, "cfg")], ids=["xml", "json", "cfg"])
def test_resumable_download_uses_server_extension(tmp_path, content, ext):
    """The `convert` / `download` CLI paths and the TUI /download share this."""
    client = client_for(content, f'attachment; filename="{JOB}.{ext}"')
    try:
        outcome = download_external_resumable(client, JOB, Workspace(tmp_path))
    finally:
        client.close()
    assert outcome.complete
    assert translated_names(outcome.paths) == [f"{JOB}.translated.{ext}"]
    assert f"{JOB}.evidence.xlsx" in [p.name for p in outcome.paths]


def test_old_server_without_header_keeps_txt(tmp_path):
    client = client_for(XML)
    try:
        saved = download_external(client, JOB, Workspace(tmp_path))
        again = download_external_resumable(client, JOB, Workspace(tmp_path))
    finally:
        client.close()
    assert translated_names(saved) == [f"{JOB}.translated.txt"]
    assert translated_names(again.paths) == [f"{JOB}.translated.txt"]


def test_two_jobs_never_collide(tmp_path):
    other = "tra_115bbbbbbbbb"
    for job in (JOB, other):
        client = client_for(XML, f'attachment; filename="{job}.xml"')
        try:
            download_external(client, job, Workspace(tmp_path))
        finally:
            client.close()
    assert sorted(p.name for p in tmp_path.glob("*.translated.*")) == [
        f"{JOB}.translated.xml", f"{other}.translated.xml"]


def test_a_different_existing_file_is_not_overwritten(tmp_path):
    (tmp_path / f"{JOB}.translated.xml").write_bytes(b"customer edit\n")
    client = client_for(XML, f'attachment; filename="{JOB}.xml"')
    try:
        with pytest.raises(WorkspaceError, match="without replacing"):
            download_external(client, JOB, Workspace(tmp_path))
    finally:
        client.close()
    assert (tmp_path / f"{JOB}.translated.xml").read_bytes() == b"customer edit\n"


def test_upgrade_keeps_the_old_txt_and_redownload_is_idempotent(tmp_path):
    """A job saved before the upgrade keeps its .txt; the .xml lands beside it, once."""
    old = client_for(XML)
    new = client_for(XML, f'attachment; filename="{JOB}.xml"')
    try:
        download_external(old, JOB, Workspace(tmp_path))
        first = download_external(new, JOB, Workspace(tmp_path))
        again = download_external(new, JOB, Workspace(tmp_path))
    finally:
        old.close()
        new.close()
    assert translated_names(first) == translated_names(again) == [f"{JOB}.translated.xml"]
    assert sorted(p.name for p in tmp_path.glob("*.translated.*")) == [
        f"{JOB}.translated.txt", f"{JOB}.translated.xml"]
    assert (tmp_path / f"{JOB}.translated.xml").read_bytes() == XML


# -- hostile or unusual headers fall back to today's name ---------------------

HOSTILE = [
    'attachment; filename="../../x.sh"',
    'attachment; filename="../../x.xml"',
    'attachment; filename="a.xml\r\nX: y"',
    "attachment; filename*=UTF-8''%2e%2e%2fevil.xml",
    'attachment; filename="a.txt"; filename*=UTF-8\'\'evil.xml',
    'attachment; filename="tra_x.exe"',
    'attachment; filename="tra_x.sh"',
    'attachment; filename="tra_x.xml.sh"',
    'attachment; filename="tra_x"',
    'attachment; filename=""',
    'attachment; filename="' + "a" * 5000 + '.xml"',
    'attachment; filename="..\\..\\evil.xml"',
    'attachment; filename="C:\\Windows\\evil.xml"',
    'attachment; filename="sub/evil.xml"',
    'attachment; filename="tra_x.xml\x00.sh"',
    'inline; filename="tra_x.xml"',
    "attachment",
    "",
    "   ",
    'attachment; filename="tra_x.xml"\n',
    'attachment; filename="tra_x.xml";',
    'attachment; filename="tra_x\uff0exml"',
    'attachment; filename="tra_x.\u017fet"',
    'attachment; filename="tra_x.\u0445ml"',
    'attachment; filename="tra_x.xml", attachment; filename="tra_x.json"',
]


@pytest.mark.parametrize("header", HOSTILE, ids=[f"hostile{i}" for i in range(len(HOSTILE))])
def test_hostile_header_yields_no_extension(header):
    assert api.translated_extension(header) is None


SENDABLE = [h for h in HOSTILE if "\r" not in h and "\x00" not in h]


@pytest.mark.parametrize("header", SENDABLE, ids=[f"sendable{i}" for i in range(len(SENDABLE))])
def test_hostile_header_download_falls_back_to_txt(tmp_path, header):
    client = client_for(XML, header)
    try:
        saved = download_external(client, JOB, Workspace(tmp_path))
    finally:
        client.close()
    assert translated_names(saved) == [f"{JOB}.translated.txt"]
    # Every file stays directly in the destination folder.
    assert all(p.parent == tmp_path for p in saved)
    assert sorted(p.name for p in tmp_path.iterdir() if p.name != ".netconverter") == sorted(
        p.name for p in saved)


@pytest.mark.parametrize("header,ext", [
    (f'attachment; filename="{JOB}.xml"', "xml"),
    (f"attachment; filename={JOB}.json", "json"),
    (f'Attachment;filename="{JOB}.CFG"', "cfg"),
    (f'attachment; filename="{JOB}.set"', "set"),
    (f'attachment; filename="{JOB}.txt"', "txt"),
])
def test_allowed_headers(header, ext):
    assert api.translated_extension(header) == ext


def test_duplicate_headers_through_a_real_response_fall_back(tmp_path):
    def server(request):
        if request.url.path.endswith("/translated"):
            return httpx.Response(200, content=XML, headers=[
                ("Content-Disposition", f'attachment; filename="{JOB}.xml"'),
                ("Content-Disposition", f'attachment; filename="{JOB}.json"')])
        return server_for(XML)(request)
    client = ExternalClient(StaticCredential("nck_synthetic"), SERVER,
                            transport=httpx.MockTransport(server))
    try:
        assert client.translated_artifact(JOB) == (XML, "translated.txt")
    finally:
        client.close()


def test_non_string_header_is_ignored():
    assert api.translated_extension(None) is None
    assert api.translated_extension(b'attachment; filename="a.xml"') is None


# -- the bridge `download` tool and the TUI /target ---------------------------

def test_bridge_download_reports_the_saved_name(tmp_path):
    server = server_for(FMC, f'attachment; filename="{JOB}.json"')
    bridge = Bridge(tmp_path, SERVER, StaticCredential("nck_synthetic"), None,
                    transport=httpx.MockTransport(server))
    result = bridge.call("download", {"job_id": JOB})
    payload = json.loads(result["content"][0]["text"])
    names = [f["name"] for f in payload["files"]]
    assert names[0] == f"{JOB}.translated.json"
    item = payload["files"][0]
    assert item["sha256"] == hashlib.sha256(FMC).hexdigest()
    assert (tmp_path / item["name"]).read_bytes() == FMC
    assert b"192.0.2.10" not in result["content"][0]["text"].encode()


def test_bridge_download_hostile_header_stays_in_dest(tmp_path):
    (tmp_path / "out").mkdir()
    server = server_for(XML, 'attachment; filename="../../x.sh"')
    bridge = Bridge(tmp_path, SERVER, StaticCredential("nck_synthetic"), None,
                    transport=httpx.MockTransport(server))
    payload = json.loads(bridge.call("download", {"job_id": JOB, "dest_dir": "out"})["content"][0]["text"])
    assert payload["files"][0]["name"].replace("\\", "/") == f"out/{JOB}.translated.txt"
    assert not (tmp_path.parent / "x.sh").exists()


def test_tui_target_saves_with_server_extension(tmp_path):
    client = client_for(XML, f'attachment; filename="{JOB}.xml"')
    try:
        controller = Controller(tmp_path, client, kind="external")
        controller.state["active_job"] = JOB
        result = controller.target()
    finally:
        client.close()
    path = controller.state["configurations"][result["configuration_id"]]["path"]
    assert path == f"{JOB}.translated.xml"
    assert (tmp_path / path).read_bytes() == XML
