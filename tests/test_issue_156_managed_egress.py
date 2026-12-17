"""#156: managed egress — an explicit proxy and an extra CA bundle for every HTTP client.

Synthetic data only: proxy hosts under `.example.test`, certificates generated in tmp_path.
"""

from __future__ import annotations

import datetime
import json
import os
import ssl
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from netconverter_cli import api, clerk, cli, egress, providers, remote_mcp, update

SECRET_USER = "alice-proxyuser"
SECRET_PASS = "S3cretPw-156"
PROXY_WITH_AUTH = f"http://{SECRET_USER}:{SECRET_PASS}@proxy.example.test:3128"
AMBIENT = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
           "all_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")


def make_ca(tmp_path: Path, name: str = "NC Test Root 156") -> tuple[Path, object, object]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256()))
    path = tmp_path / f"{name.replace(' ', '-')}.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path, cert, key


@pytest.fixture
def clean(monkeypatch):
    for name in (*AMBIENT, egress.PROXY_VAR, egress.CA_VAR):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


@pytest.fixture
def recorder(monkeypatch):
    """Replace httpx.Client so each construction's keyword arguments are visible."""
    seen: list[dict] = []
    real = httpx.Client

    class Recording(real):
        def __init__(self, *args, **kwargs):
            seen.append(kwargs)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", Recording)
    return seen


def build_all() -> None:
    """Construct each of the five clients without an injected transport, in a fixed order."""
    for make in (
        lambda: api.Client("nc_synthetic", "https://api.netconverter.ai/external/v1"),
        clerk._http,
        lambda: remote_mcp.RemoteMCP("https://api.netconverter.ai/mcp/v1", "nc_synthetic"),
        lambda: providers.Provider("openai", "gpt-synthetic", "sk-synthetic"),
        update._http,
    ):
        made = make()
        getattr(made, "http", made).close()


def kwargs_by_client(recorder) -> dict[str, dict]:
    recorder.clear()
    build_all()
    assert len(recorder) == 5
    return dict(zip(("api", "clerk", "remote_mcp", "providers", "update"), recorder))


# -- each client, set and unset ---------------------------------------------------


def test_unset_means_todays_behaviour_for_every_client(clean, recorder):
    for name, kwargs in kwargs_by_client(recorder).items():
        assert kwargs.get("trust_env") is False, name
        assert "proxy" not in kwargs and "verify" not in kwargs and "mounts" not in kwargs, name


def test_set_gives_every_client_the_proxy_and_the_trust_context(clean, recorder, tmp_path):
    bundle, _, _ = make_ca(tmp_path)
    clean.setenv(egress.PROXY_VAR, "http://proxy.example.test:3128")
    clean.setenv(egress.CA_VAR, str(bundle))
    for name, kwargs in kwargs_by_client(recorder).items():
        assert kwargs.get("trust_env") is False, name
        assert isinstance(kwargs.get("proxy"), httpx.Proxy), name
        assert kwargs["proxy"].url.host == "proxy.example.test" and kwargs["proxy"].url.port == 3128
        assert isinstance(kwargs.get("verify"), ssl.SSLContext), name
        assert kwargs["verify"].verify_mode == ssl.CERT_REQUIRED and kwargs["verify"].check_hostname


def test_extra_bundle_adds_to_the_public_roots(clean, tmp_path):
    bundle, cert, _ = make_ca(tmp_path)
    clean.setenv(egress.CA_VAR, str(bundle))
    ctx = egress.current().ssl_context
    names = [dict(x[0] for x in c["subject"]).get("commonName") for c in ctx.get_ca_certs()]
    assert "NC Test Root 156" in names
    assert len(names) > 50  # certifi's public roots are still there


def test_ca_only_gives_trust_without_a_proxy(clean, recorder, tmp_path):
    bundle, _, _ = make_ca(tmp_path)
    clean.setenv(egress.CA_VAR, str(bundle))
    for name, kwargs in kwargs_by_client(recorder).items():
        assert "proxy" not in kwargs, name
        assert isinstance(kwargs.get("verify"), ssl.SSLContext), name


def test_an_injected_transport_still_validates_and_wins(clean, tmp_path):
    clean.setenv(egress.PROXY_VAR, "socks5://proxy.example.test:1080")
    with pytest.raises(egress.EgressError):
        api.Client("nc_synthetic", "https://api.netconverter.ai/external/v1",
                   transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    clean.setenv(egress.PROXY_VAR, "http://proxy.example.test:3128")
    seen = []
    client = api.Client("nc_synthetic", "https://api.netconverter.ai/external/v1",
                        transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200, json={})))
    client.http.get("quick/ping")
    assert seen and seen[0].url.host == "api.netconverter.ai"


# -- ambient variables -----------------------------------------------------------


def test_ambient_proxy_and_ca_variables_alone_change_nothing(clean, recorder, tmp_path):
    bundle, _, _ = make_ca(tmp_path)
    for name in AMBIENT:
        value = str(bundle) if "CERT" in name or "BUNDLE" in name else "http://ambient.example.test:8080"
        clean.setenv(name, value if "NO_PROXY" not in name.upper() else "*")
    for name, kwargs in kwargs_by_client(recorder).items():
        assert "proxy" not in kwargs and "verify" not in kwargs, name
    assert egress.current().describe()["mode"] == "direct"
    with egress.subprocess_environment() as env:
        assert env is None  # uv inherits exactly as before


# -- invalid forms fail closed ------------------------------------------------------


@pytest.mark.parametrize("value, fragment", [
    ("socks5://proxy.example.test:1080", "socks"),
    ("socks5h://proxy.example.test:1080", "socks"),
    ("ftp://proxy.example.test", "http:// or https://"),
    ("proxy.example.test:3128", "http:// or https://"),
    ("http://", "host"),
    ("http://proxy.example.test:3128/path", "path"),
    ("http://proxy.example.test:3128/?a=1", "query"),
    ("http://proxy.example.test:3128#frag", "fragment"),
    ("http://proxy.example.test:99999", "port"),
    ("http://proxy.example.test:31x8", "port"),
    ("http://proxy.exa\nmple.test:3128", "control"),
    ("http://proxy.example.test\x7f:3128", "control"),
    (" http://proxy.example.test:3128", "control"),
])
def test_invalid_proxy_refuses_naming_the_variable(clean, value, fragment):
    clean.setenv(egress.PROXY_VAR, value)
    with pytest.raises(egress.EgressError) as info:
        egress.current()
    assert egress.PROXY_VAR in str(info.value) and fragment in str(info.value)
    assert value.strip() not in str(info.value)


def test_invalid_proxy_with_userinfo_never_echoes_it(clean):
    clean.setenv(egress.PROXY_VAR, f"socks5://{SECRET_USER}:{SECRET_PASS}@proxy.example.test:1080")
    with pytest.raises(egress.EgressError) as info:
        egress.current()
    assert SECRET_USER not in str(info.value) and SECRET_PASS not in str(info.value)
    assert SECRET_PASS not in repr(info.value)


def _pem_key() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


@pytest.mark.parametrize("case, fragment", [
    ("relative", "absolute"), ("missing", "cannot be read"), ("directory", "regular file"),
    ("empty", "no certificate"), ("garbage", "no certificate"), ("key", "private key"),
    ("too_big", "larger than"), ("symlink", "symbolic link"), ("bad_block", "certificate"),
])
def test_invalid_ca_bundle_refuses_naming_the_variable(clean, tmp_path, case, fragment):
    good, _, _ = make_ca(tmp_path)
    path = tmp_path / "bundle.pem"
    if case == "relative":
        value = "bundle.pem"
    elif case == "missing":
        value = str(tmp_path / "absent.pem")
    elif case == "directory":
        value = str(tmp_path)
    else:
        value = str(path)
        if case == "empty":
            path.write_bytes(b"")
        elif case == "garbage":
            path.write_bytes(b"not a certificate\n")
        elif case == "key":
            path.write_bytes(good.read_bytes() + _pem_key())
        elif case == "too_big":
            path.write_bytes(good.read_bytes() + b"#" * (egress.MAX_BUNDLE_BYTES + 1))
        elif case == "symlink":
            if os.name == "nt":
                pytest.skip("symlinks need privileges on Windows")
            path.symlink_to(good)
        elif case == "bad_block":
            path.write_bytes(good.read_bytes()
                             + b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    clean.setenv(egress.CA_VAR, value)
    with pytest.raises(egress.EgressError) as info:
        egress.current()
    assert egress.CA_VAR in str(info.value) and fragment in str(info.value)


def test_invalid_setting_fails_closed_at_the_client_and_on_the_cli(clean, tmp_path, capsys):
    clean.setenv(egress.PROXY_VAR, "socks5://proxy.example.test:1080")
    for make in (lambda: api.Client("k", "https://api.netconverter.ai/external/v1"), clerk._http,
                 lambda: remote_mcp.RemoteMCP("https://api.netconverter.ai/mcp/v1", "k"),
                 lambda: providers.Provider("openai", "gpt-synthetic", "sk-synthetic"), update._http):
        with pytest.raises(egress.EgressError):
            make()
    # Offline paths still work.
    with pytest.raises(SystemExit) as done:
        cli.main(["--version"])
    assert done.value.code in (0, None)
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    capsys.readouterr()


def test_mcp_bridge_refuses_to_start_with_a_clear_message(clean, tmp_path, capsys):
    clean.setenv("NETCONVERTER_API_KEY", "nc_synthetic_156")
    clean.setenv(egress.PROXY_VAR, f"socks5://{SECRET_USER}:{SECRET_PASS}@proxy.example.test:1080")
    with pytest.raises(SystemExit) as done:
        cli.main(["--workspace", str(tmp_path), "mcp"])
    assert done.value.code == cli.EXIT_INPUT
    err = capsys.readouterr().err
    assert egress.PROXY_VAR in err and "Traceback" not in err
    assert SECRET_USER not in err and SECRET_PASS not in err


def test_no_tls_off_switch_exists(clean):
    for value in ("0", "false", "off", "insecure", "none"):
        clean.setenv(egress.CA_VAR, value)
        with pytest.raises(egress.EgressError):
            egress.current()


# -- loopback ---------------------------------------------------------------------


@pytest.mark.parametrize("url", ["http://127.0.0.1:11434", "http://localhost:11434", "http://[::1]:11434",
                                 "http://127.8.9.10:11434"])
def test_loopback_destinations_bypass_the_proxy(clean, url):
    clean.setenv(egress.PROXY_VAR, "http://proxy.example.test:3128")
    options = egress.client_options(url)
    assert "proxy" not in options


def test_local_model_provider_never_uses_the_proxy(clean, recorder):
    clean.setenv(egress.PROXY_VAR, "http://proxy.example.test:3128")
    recorder.clear()
    providers.Provider("ollama", "llama-synthetic", endpoint="http://127.0.0.1:11434").close()
    assert "proxy" not in recorder[-1]


def test_loopback_hosts_are_mounted_direct_on_a_proxied_client(clean, recorder):
    clean.setenv(egress.PROXY_VAR, "http://proxy.example.test:3128")
    recorder.clear()
    http = update._http()
    try:
        for url in ("http://127.0.0.1:9/x", "http://localhost:9/x", "http://[::1]:9/x"):
            assert http._transport_for_url(httpx.URL(url)) is http._transport, url
        assert http._transport_for_url(httpx.URL("https://api.github.com/")) is not http._transport
    finally:
        http.close()


# -- credentials never shown --------------------------------------------------------


def test_userinfo_never_appears_in_description_or_repr(clean):
    clean.setenv(egress.PROXY_VAR, PROXY_WITH_AUTH)
    policy = egress.current()
    for text in (repr(policy), str(policy), json.dumps(policy.describe()), policy.summary()):
        assert SECRET_USER not in text and SECRET_PASS not in text
    described = policy.describe()
    assert described["proxy"] == "http://proxy.example.test:3128"
    assert described["proxy_source"] == egress.PROXY_VAR and described["proxy_auth"] is True
    options = egress.client_options("https://api.netconverter.ai/")
    assert SECRET_PASS not in repr(options)


def test_proxy_failure_does_not_echo_userinfo(clean, capsys):
    clean.setenv(egress.PROXY_VAR, f"http://{SECRET_USER}:{SECRET_PASS}@127.0.0.1:1")
    client = api.Client("nc_synthetic", "https://api.netconverter.ai/external/v1")
    with pytest.raises(api.APIError) as info:
        client._send("GET", "quick/ping")
    client.close()
    for text in (str(info.value), repr(info.value), str(info.value.__cause__), str(info.value.__context__)):
        assert SECRET_USER not in text and SECRET_PASS not in text
    out = capsys.readouterr()
    assert SECRET_PASS not in out.out + out.err


def test_whoami_reports_egress_without_credentials(clean, tmp_path, capsys):
    bundle, _, _ = make_ca(tmp_path)
    clean.setenv(egress.PROXY_VAR, PROXY_WITH_AUTH)
    clean.setenv(egress.CA_VAR, str(bundle))
    cli.main(["--workspace", str(tmp_path), "whoami"])
    out = capsys.readouterr().out
    assert SECRET_USER not in out and SECRET_PASS not in out
    data = json.loads(out)
    assert data["egress"]["mode"] == "proxy"
    assert data["egress"]["proxy"] == "http://proxy.example.test:3128"
    assert data["egress"]["proxy_source"] == egress.PROXY_VAR
    assert data["egress"]["ca_bundle"] == str(bundle) and data["egress"]["ca_certificates"] == 1


def test_whoami_reports_direct_and_invalid(clean, tmp_path, capsys):
    cli.main(["--workspace", str(tmp_path), "whoami"])
    assert json.loads(capsys.readouterr().out)["egress"] == {"mode": "direct"}
    clean.setenv(egress.PROXY_VAR, f"socks5://{SECRET_USER}:{SECRET_PASS}@proxy.example.test:1080")
    cli.main(["--workspace", str(tmp_path), "whoami"])
    out = capsys.readouterr().out
    assert SECRET_PASS not in out and SECRET_USER not in out
    data = json.loads(out)["egress"]
    assert data["mode"] == "invalid" and egress.PROXY_VAR in data["error"]


# -- the uv subprocess --------------------------------------------------------------


def test_uv_environment_carries_proxy_and_combined_bundle(clean, tmp_path):
    bundle, _, _ = make_ca(tmp_path)
    clean.setenv(egress.PROXY_VAR, PROXY_WITH_AUTH)
    clean.setenv(egress.CA_VAR, str(bundle))
    clean.setenv("SSL_CERT_DIR", str(tmp_path))
    with egress.subprocess_environment() as env:
        for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
            assert env[name] == PROXY_WITH_AUTH
        assert "127.0.0.1" in env["NO_PROXY"] and "localhost" in env["NO_PROXY"]
        combined = Path(env["SSL_CERT_FILE"])
        assert combined != bundle and combined.is_file()
        if os.name != "nt":
            assert combined.stat().st_mode & 0o077 == 0
        text = combined.read_text()
        assert bundle.read_text().strip() in text
        assert text.count("BEGIN CERTIFICATE") > 50  # public roots plus the extra one
        assert "SSL_CERT_DIR" not in env
        assert env.get("PATH") == os.environ.get("PATH")
    assert not combined.exists()


def test_update_runs_uv_with_the_egress_environment(clean, tmp_path):
    clean.setenv(egress.PROXY_VAR, PROXY_WITH_AUTH)
    calls = []
    done = update._run_uv(lambda argv, **kw: calls.append((argv, kw)) or type("R", (), {"returncode": 0})(),
                          ["uv", "tool", "upgrade", "netconverter-cli"])
    assert done.returncode == 0
    argv, kw = calls[0]
    assert all(SECRET_PASS not in part for part in argv)
    assert kw["env"]["HTTPS_PROXY"] == PROXY_WITH_AUTH
    # Unset: the runner is called exactly as before (no env keyword).
    clean.delenv(egress.PROXY_VAR)
    calls.clear()
    update._run_uv(lambda argv: calls.append(argv) or type("R", (), {"returncode": 0})(), ["uv"])
    assert calls == [["uv"]]


# -- connect carries the names, never the values --------------------------------------


def test_connect_forwards_the_variables_by_name_only(clean, tmp_path):
    """Applied configs, not source text: Codex gets both names in env_vars and no value; Gemini's
    env gets no "$NAME" reference for them (an unset one would reach the bridge as literal text)."""
    import tomllib

    from netconverter_cli import connect

    clean.setattr(Path, "home", lambda: tmp_path)
    clean.setattr(connect, "executable", lambda: "/opt/bin/netconverter")
    clean.setattr(connect.shutil, "which", lambda name: None)
    clean.setattr(connect, "_platform", lambda: "linux")
    clean.delenv("XDG_CONFIG_HOME", raising=False)
    clean.setenv(egress.PROXY_VAR, PROXY_WITH_AUTH)
    work = tmp_path / "migrations"
    work.mkdir()
    connect.plan("codex", work).apply()
    raw = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert SECRET_PASS not in raw and SECRET_USER not in raw and "proxy.example.test" not in raw
    table = tomllib.loads(raw)["mcp_servers"]["netconverter"]
    assert {egress.PROXY_VAR, egress.CA_VAR} <= set(table["env_vars"])
    connect.plan("gemini", work).apply()
    raw = (tmp_path / ".gemini" / "settings.json").read_text(encoding="utf-8")
    assert SECRET_PASS not in raw and "proxy.example.test" not in raw
    env = json.loads(raw)["mcpServers"]["netconverter"]["env"]
    assert egress.PROXY_VAR not in env and egress.CA_VAR not in env


def test_whoami_reports_invalid_egress_when_signed_in(clean, tmp_path, monkeypatch, capsys):
    """A Clerk sign-in makes whoami read the profile over the network; an invalid setting must
    still be reported in the JSON (exit 0), not stop whoami with exit 4 (#156 review)."""
    import keyring

    class MemoryKeyring:
        def __init__(self):
            self.items = {}

        def get_password(self, service, name):
            return self.items.get((service, name))

        def set_password(self, service, name, value):
            self.items[(service, name)] = value

        def delete_password(self, service, name):
            self.items.pop((service, name), None)

    MemoryKeyring.__module__ = "keyring.backends.macOS"
    backend = MemoryKeyring()
    monkeypatch.setattr(keyring, "get_keyring", lambda: backend)
    clean.delenv("NETCONVERTER_API_KEY", raising=False)
    clerk.TokenStore().save(clerk.TokenSet("TOKEN_SYNTHETIC_156", "REFRESH_SYNTHETIC_156", 4102444800.0))
    monkeypatch.setattr(cli, "_clerk_session", lambda: clerk.ClerkSession())  # conftest stubs it to None
    assert clerk.ClerkSession().signed_in
    clean.setenv(egress.PROXY_VAR, f"socks5://{SECRET_USER}:{SECRET_PASS}@proxy.example.test:1080")
    cli.main(["--workspace", str(tmp_path), "whoami"])
    out = capsys.readouterr().out
    assert SECRET_PASS not in out and SECRET_USER not in out and "TOKEN_SYNTHETIC_156" not in out
    data = json.loads(out)
    assert data["egress"]["mode"] == "invalid" and egress.PROXY_VAR in data["egress"]["error"]
    assert data["clerk"]["signed_in"] is False and egress.PROXY_VAR in data["clerk"]["message"]


def test_first_run_setup_stops_on_an_invalid_setting(clean, tmp_path, capsys):
    """setup checks the server URL with `except ValueError` in a prompt loop; an invalid egress
    setting must stop setup with the variable named, not loop on "Enter an HTTPS server URL"."""
    from netconverter_cli import setup

    clean.setenv(egress.PROXY_VAR, "socks5://proxy.example.test:1080")
    asked = []

    def ask(prompt):
        asked.append(prompt)
        if len(asked) > 3:
            raise AssertionError("setup kept asking for the server URL")
        return ""

    with pytest.raises(egress.EgressError) as info:
        setup.configure(str(tmp_path), {}, ask=ask, secret=lambda prompt: "", signin=lambda *a, **k: None)
    assert egress.PROXY_VAR in str(info.value)
    assert len(asked) == 1
    assert "Enter an HTTPS server URL" not in capsys.readouterr().out
