"""Frozen #78 (second part): a vendor the server's capabilities list works without a terminal release.

The codes below are synthetic and absent from the built-in identity table on purpose: the
client must take their device type and roles from GET /capabilities, refuse a server-listed
target-only code as a source, and still refuse a code the server does not list, all before
any upload, confirmation or local submission record. Mock server: client boundary only.
"""
import json

import httpx
import pytest

from netconverter_cli import catalog, cli
from netconverter_cli.api import ExternalClient, StaticCredential
from tests.test_issue_2195_file_transport import SERVER, UploadServer
from tests.test_issue_63_64_submission_boundary import launch

NEW_TARGET = "examplenet_dc_switch"  # listed by the server as a switch target only
NEW_ROUTER = "examplenet_os_router"  # listed by the server as a router source and target
OLD_ROUTER = "examplenet_legacy_router"  # listed by the server as a router source only
BARE_ROUTER = "examplenet_bare_router"  # listed by the server with no roles at all
VENDORS = [
    {"code": "juniper_set_switch", "name": "Juniper (Set)", "device_type": "switch", "roles": ["source", "target"]},
    {"code": "cisco_ios_xe_router", "name": "Cisco IOS-XE", "device_type": "router", "roles": ["source", "target"]},
    {"code": NEW_TARGET, "name": "ExampleNet DC", "device_type": "switch", "roles": ["target"]},
    {"code": NEW_ROUTER, "name": "ExampleNet OS", "device_type": "router", "roles": ["source", "target"]},
    {"code": OLD_ROUTER, "name": "ExampleNet Legacy", "device_type": "router", "roles": ["source"]},
    {"code": BARE_ROUTER, "name": "ExampleNet Bare", "device_type": "router"},
]
PATHS = [{"source": "juniper_set_switch", "target": NEW_TARGET},
         {"source": NEW_ROUTER, "target": "cisco_ios_xe_router"}]


class CatalogServer(UploadServer):
    """UploadServer whose capabilities also list vendors and paths, like production."""

    def __call__(self, request):
        response = super().__call__(request)
        if request.url.path.endswith("/capabilities"):
            data = json.loads(response.content)["data"]
            data.update(vendors=VENDORS, paths=PATHS, job_types=["convert", "prescan", "validate", "optimize"])
            return httpx.Response(200, json={"success": True, "data": data})
        return response


def nothing_sent(tmp_path, server, confirmations):
    assert not confirmations and not server.writes()
    assert not (tmp_path / ".netconverter/submissions").exists()


@pytest.mark.parametrize("source,target,kind", [
    ("juniper_set_switch", NEW_TARGET, "switch"),
    (NEW_ROUTER, "cisco_ios_xe_router", "router"),
])
def test_bridge_submits_a_server_listed_code_missing_from_the_built_in_table(tmp_path, monkeypatch, source, target,
                                                                          kind):
    assert NEW_TARGET not in catalog.VENDOR_IDENTITIES and NEW_ROUTER not in catalog.VENDOR_IDENTITIES
    content = b"hostname synthetic-78-server-listed\n"
    (tmp_path / "source.cfg").write_bytes(content)
    server = CatalogServer(content)
    result, confirmations = launch(tmp_path, monkeypatch, server, {
        "path": "source.cfg", "source_vendor": source, "target_vendor": target, "job_type": "prescan"})
    assert not result["isError"], result
    assert confirmations[0]["source_vendor"] == source and confirmations[0]["target_vendor"] == target
    job = server.jobs()[0]
    assert (job["source_vendor"], job["target_vendor"], job["technology"]) == (source, target, kind)


@pytest.mark.parametrize("target", [None, "cisco_ios_xe_switch", NEW_TARGET])
def test_bridge_refuses_a_server_listed_target_only_code_as_a_source(tmp_path, monkeypatch, target):
    (tmp_path / "source.cfg").write_bytes(b"hostname synthetic-78-target-only\n")
    server = CatalogServer(b"hostname synthetic-78-target-only\n")
    result, confirmations = launch(tmp_path, monkeypatch, server, {
        "path": "source.cfg", "source_vendor": NEW_TARGET, "target_vendor": target,
        "job_type": "prescan" if target else "validate"})
    assert result["isError"] and "target only" in json.dumps(result)
    nothing_sent(tmp_path, server, confirmations)


@pytest.mark.parametrize("source,target", [
    ("invented_switch", "juniper_set_switch"), ("juniper_set_switch", "invented_switch"),
    ("cisco_ios_xe_router", NEW_TARGET),  # listed, but a switch: device types must match
])
def test_bridge_refuses_unlisted_or_cross_device_codes_before_side_effects(tmp_path, monkeypatch, source, target):
    (tmp_path / "source.cfg").write_bytes(b"hostname synthetic-78-refusal\n")
    server = CatalogServer(b"hostname synthetic-78-refusal\n")
    result, confirmations = launch(tmp_path, monkeypatch, server, {
        "path": "source.cfg", "source_vendor": source, "target_vendor": target, "job_type": "prescan"})
    assert result["isError"]
    nothing_sent(tmp_path, server, confirmations)


def cli_run(tmp_path, monkeypatch, server, argv):
    client = ExternalClient(StaticCredential("nck_synthetic_78"), SERVER, transport=httpx.MockTransport(server))
    monkeypatch.setattr(cli, "open_client", lambda credential, url: (client, "external"))
    monkeypatch.setattr(cli, "get_secret", lambda *a, **k: "nck_synthetic_78")
    cli.main(["--workspace", str(tmp_path), "--server", SERVER, *argv])


def test_cli_convert_to_a_server_listed_target(tmp_path, monkeypatch):
    content = b"set system host-name synthetic-78-cli\n"
    (tmp_path / "leaf.set").write_bytes(content)
    server = CatalogServer(content)
    try:
        cli_run(tmp_path, monkeypatch, server, ["convert", "leaf.set", "--vendor", "juniper_set_switch",
                                                "--to", NEW_TARGET])
    except SystemExit as exc:
        assert not exc.code, exc
    job = server.jobs()[0]
    assert (job["source_vendor"], job["target_vendor"], job["technology"]) == (
        "juniper_set_switch", NEW_TARGET, "switch")


def test_cli_refuses_a_server_listed_target_only_source(tmp_path, monkeypatch, capsys):
    (tmp_path / "leaf.set").write_bytes(b"set system host-name synthetic-78-cli\n")
    server = CatalogServer(b"set system host-name synthetic-78-cli\n")
    with pytest.raises(SystemExit) as refused:
        cli_run(tmp_path, monkeypatch, server, ["validate", "leaf.set", "--vendor", NEW_TARGET])
    assert refused.value.code == 2
    assert "target only" in capsys.readouterr().err
    assert not server.writes()


def test_without_a_server_answer_the_built_in_table_still_decides():
    """Offline (no capabilities source): table identities pass, other codes are refused."""
    assert catalog.submission_vendors("juniper_set_switch", "cisco_nxos_switch") == (
        "juniper_set_switch", "cisco_nxos_switch")
    with pytest.raises(ValueError, match="target only"):
        catalog.submission_vendors("cisco_nxos_switch", None)
    for source, target in (("juniper_set_switch", NEW_TARGET), (NEW_ROUTER, "cisco_ios_xe_router")):
        with pytest.raises(ValueError):
            catalog.submission_vendors(source, target)


# Review pass (PR #103): roles the server does not list are never assumed, and an answer is
# never reused for another sign-in.

@pytest.mark.parametrize("source,target,refusal", [
    (NEW_ROUTER, OLD_ROUTER, "source only"),  # source-only code as a target
    (BARE_ROUTER, None, "not listed as a source"),  # no roles listed: not a source
    (NEW_ROUTER, BARE_ROUTER, "not listed as a target"),  # no roles listed: not a target
])
def test_bridge_refuses_a_role_the_server_does_not_list(tmp_path, monkeypatch, source, target, refusal):
    (tmp_path / "source.cfg").write_bytes(b"hostname synthetic-78-roles\n")
    server = CatalogServer(b"hostname synthetic-78-roles\n")
    result, confirmations = launch(tmp_path, monkeypatch, server, {
        "path": "source.cfg", "source_vendor": source, "target_vendor": target,
        "job_type": "prescan" if target else "validate"})
    assert result["isError"] and refusal in json.dumps(result)
    nothing_sent(tmp_path, server, confirmations)


def test_bridge_capabilities_answer_is_not_reused_for_another_sign_in():
    class Answer:
        def __init__(self, vendors):
            self.vendors = vendors

        def capabilities(self):
            return {"vendors": self.vendors}

        def close(self):
            pass

    class FakeBridge:
        _credential_generation = 1

        def __init__(self):
            self.rest_credential = "account-a"

        def profile(self):
            return "external", frozenset()

        def _client(self, cls):
            listed = self.rest_credential == "account-a" or self._credential_generation == 2
            return Answer(VENDORS if listed else VENDORS[:2])

    bridge = FakeBridge()
    identities = cli._bridge_identities(bridge, ttl_s=3600)
    assert NEW_ROUTER in identities()
    bridge.rest_credential = "account-b"  # a different sign-in inside the cache window
    assert NEW_ROUTER not in identities()
    bridge._credential_generation = 2  # same credential object, a new sign-in session
    assert NEW_ROUTER in identities()
