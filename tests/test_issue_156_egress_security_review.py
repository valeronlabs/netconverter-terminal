"""#156 security review: managed-egress repairs and guards for regressions the first tests missed.

Synthetic values only: proxy hosts under `.example.test`, certificates generated in tmp_path.
"""

from __future__ import annotations

import os
import threading

import httpx
import pytest

from netconverter_cli import cli, egress, remote_mcp
from test_issue_156_managed_egress import AMBIENT, make_ca

UV_NAMES = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy")


@pytest.fixture
def env(monkeypatch):
    for name in (*AMBIENT, egress.PROXY_VAR, egress.CA_VAR):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


# -- uv gets a URL it parses exactly as we did ----------------------------------------


@pytest.mark.parametrize("value, expected", [
    ("HTTP://us%40er:p%3Aw%2F%C3%A9@proxy.example.test:3128/",
     "http://us%40er:p%3Aw%2F%C3%A9@proxy.example.test:3128"),
    # Raw non-ASCII userinfo: uv cannot parse it and silently connected directly.
    ("http://ü:pé@proxy.example.test", "http://%C3%BC:p%C3%A9@proxy.example.test:80"),
    ("HTTPS://u@[2001:db8::1]", "https://u@[2001:db8::1]:443"),
    ("http://proxy.example.test:3128", "http://proxy.example.test:3128"),
])
def test_uv_receives_the_validated_proxy_rebuilt_not_the_raw_value(env, value, expected):
    env.setenv(egress.PROXY_VAR, value)
    with egress.subprocess_environment() as child:
        assert {child[name] for name in UV_NAMES} == {expected}


@pytest.mark.parametrize("value", [
    # Python reads proxy.example.test:3128; a WHATWG parser (uv) reads evil.example.test:9.
    "http://evil.example.test:9\\@proxy.example.test:3128",
    "http://u:pw\\x@proxy.example.test:3128",
    # An IPv6 zone: a WHATWG parser cannot read it, and uv then connects directly.
    "http://[fe80::1%25en0]:3128",
])
def test_values_other_url_parsers_read_differently_are_refused(env, value):
    env.setenv(egress.PROXY_VAR, value)
    with pytest.raises(egress.EgressError) as info:
        egress.current()
    assert egress.PROXY_VAR in str(info.value) and value not in str(info.value)


def test_uv_environment_overrides_ambient_proxy_settings(env):
    for name in AMBIENT:
        env.setenv(name, "http://ambient.example.test:1")
    env.setenv("NO_PROXY", "*")
    env.setenv("no_proxy", "*")
    env.setenv(egress.PROXY_VAR, "http://proxy.example.test:3128")
    with egress.subprocess_environment() as child:
        assert {child[name] for name in UV_NAMES} == {"http://proxy.example.test:3128"}
        assert child["NO_PROXY"] == child["no_proxy"] == "localhost,127.0.0.1,::1"


# -- the bridge refuses to start in every mode -----------------------------------------


@pytest.mark.parametrize("extra", [["--no-remote"], []])
def test_mcp_bridge_refuses_to_start_without_remote_or_credential(env, tmp_path, capsys, extra):
    env.delenv("NETCONVERTER_API_KEY", raising=False)
    env.setenv("NETCONVERTER_ACCEPT_LICENSE", "1")
    env.setenv(egress.PROXY_VAR, "socks5://u:Marker156pw@proxy.example.test:1080")
    with pytest.raises(SystemExit) as done:
        cli.main(["--workspace", str(tmp_path), "mcp", *extra])
    assert done.value.code == cli.EXIT_INPUT
    out, err = capsys.readouterr()
    assert out == ""  # nothing on the JSON-RPC channel
    assert egress.PROXY_VAR in err and "Marker156pw" not in err and "Traceback" not in err


# -- the bundle file: a swap after the check neither hangs nor follows a link ------------


def _pretend_regular(monkeypatch, tmp_path):
    regular = tmp_path / "regular.pem"
    regular.write_bytes(b"x")
    real = os.lstat(regular)
    monkeypatch.setattr(egress.os, "lstat", lambda path: real)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this platform")
def test_bundle_swapped_for_a_fifo_after_the_check_does_not_hang(env, tmp_path):
    fifo = tmp_path / "bundle.pem"
    os.mkfifo(fifo)
    _pretend_regular(env, tmp_path)
    outcome: list = []

    def read():
        try:
            egress._read_bundle(str(fifo))
        except egress.EgressError as exc:
            outcome.append(exc)

    worker = threading.Thread(target=read, daemon=True)
    worker.start()
    worker.join(5)
    try:
        assert not worker.is_alive(), "opening the bundle blocked on a FIFO"
        assert outcome and "not a regular file" in str(outcome[0])
    finally:
        if worker.is_alive():  # release the blocked open so the test run can finish
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="no O_NOFOLLOW on this platform")
def test_bundle_swapped_for_a_symlink_after_the_check_is_refused(env, tmp_path):
    real_bundle, _, _ = make_ca(tmp_path)
    link = tmp_path / "link.pem"
    link.symlink_to(real_bundle)
    _pretend_regular(env, tmp_path)
    with pytest.raises(egress.EgressError):
        egress._read_bundle(str(link))


# -- loopback is decided on the literal host, never by a prefix or DNS ------------------


@pytest.mark.parametrize("host", ["localhost.attacker.example.test", "127.0.0.1.nip.io", "localhost.",
                                  "0.0.0.0", "2130706433", "0x7f000001", "127.1", "[::]"])
def test_hosts_that_only_look_local_go_through_the_proxy(env, host):
    assert not egress.is_loopback(host.strip("[]"))
    env.setenv(egress.PROXY_VAR, "http://proxy.example.test:3128")
    client = remote_mcp.RemoteMCP(f"https://{host}/mcp/v1", "nck_synthetic").http
    assert client._transport_for_url(httpx.URL(f"https://{host}/mcp/v1")) is not client._transport


@pytest.mark.parametrize("host", ["localhost", "LOCALHOST", "127.0.0.1", "127.5.6.7", "::1", "[::1]"])
def test_literal_loopback_hosts_are_loopback(host):
    assert egress.is_loopback(host)


# -- every context the module makes is at least as strict as httpx's default -------------


def _strictness(context):
    return (context.check_hostname, context.verify_mode, context.minimum_version, context.maximum_version,
            context.options, context.verify_flags, sorted(c["name"] for c in context.get_ciphers()))


def test_origin_and_https_proxy_contexts_match_httpx_defaults_plus_the_bundle(env, tmp_path):
    bundle, _, _ = make_ca(tmp_path)
    env.setenv(egress.PROXY_VAR, "https://proxy.example.test:8443")
    env.setenv(egress.CA_VAR, str(bundle))
    reference = httpx.create_ssl_context(trust_env=False)
    options = egress.current().httpx_options("https://api.netconverter.ai/external/v1")
    for context in (options["verify"], options["proxy"].ssl_context):
        assert _strictness(context) == _strictness(reference)
        assert context.cert_store_stats()["x509_ca"] == reference.cert_store_stats()["x509_ca"] + 1
