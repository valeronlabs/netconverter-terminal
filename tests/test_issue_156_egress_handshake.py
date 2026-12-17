"""#156: a real TLS handshake through a local CONNECT proxy, with a test CA made at test time.

The destination name `nc-tls.example.test` does not resolve; only the proxy maps it to the
loopback server, so a successful response proves the request went through the proxy. No key
material is stored in the repository: everything is generated in tmp_path.
"""

from __future__ import annotations

import base64
import datetime
import logging
import select
import socket
import socketserver
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from netconverter_cli import egress, update

HOST = "nc-tls.example.test"
USER, PASSWORD = "bob-proxyuser", "Pr0xyPass-156"


def _cert(subject_cn, issuer_cn, key, issuer_key, *, ca, san=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
               .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(days=1))
               .not_valid_after(now + datetime.timedelta(days=2))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                              critical=False))
    if ca:
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            encipher_only=False, decipher_only=False), critical=True)
    else:
        builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    return builder.sign(issuer_key, hashes.SHA256())


@pytest.fixture
def tls_server(tmp_path):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert("NC Handshake Test CA 156", "NC Handshake Test CA 156", ca_key, ca_key, ca=True)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = _cert(HOST, "NC Handshake Test CA 156", leaf_key, ca_key, ca=False, san=HOST)
    (tmp_path / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "leaf.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "leaf.key").write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    class Hello(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = b"ok-156"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Hello)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "leaf.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield {"port": server.server_address[1], "ca": tmp_path / "ca.pem"}
    server.shutdown()
    server.server_close()


class _Proxy(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


@pytest.fixture
def connect_proxy(tls_server):
    """A CONNECT-only proxy that maps HOST to the loopback TLS server and records each tunnel."""
    seen: list[dict] = []
    expected_auth: dict = {"value": None}

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                data += chunk
            head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
            method, target, _ = head[0].split(" ", 2)
            headers = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in head[1:] if ":" in line)}
            seen.append({"method": method, "target": target, "auth": headers.get("proxy-authorization")})
            if expected_auth["value"] and headers.get("proxy-authorization") != expected_auth["value"]:
                self.request.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                return
            host, port = target.rsplit(":", 1)
            if method != "CONNECT" or host != HOST:
                self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            upstream = socket.create_connection(("127.0.0.1", int(port)), timeout=5)
            self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            pair = [self.request, upstream]
            try:
                while True:
                    ready, _, _ = select.select(pair, [], [], 5)
                    if not ready:
                        return
                    for sock in ready:
                        chunk = sock.recv(65536)
                        if not chunk:
                            return
                        (upstream if sock is self.request else self.request).sendall(chunk)
            except OSError:
                return  # the client hung up (for example after refusing the certificate)
            finally:
                upstream.close()

    server = _Proxy(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield {"port": server.server_address[1], "seen": seen, "expected_auth": expected_auth}
    server.shutdown()
    server.server_close()


@pytest.fixture
def clean(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
                 egress.PROXY_VAR, egress.CA_VAR):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def _get(port):
    with update._http(timeout=10.0) as http:
        return http.get(f"https://{HOST}:{port}/")


def test_handshake_through_the_proxy_with_the_extra_ca(clean, tls_server, connect_proxy):
    clean.setenv(egress.PROXY_VAR, f"http://127.0.0.1:{connect_proxy['port']}")
    clean.setenv(egress.CA_VAR, str(tls_server["ca"]))
    response = _get(tls_server["port"])
    assert response.status_code == 200 and response.text == "ok-156"
    assert connect_proxy["seen"][-1] == {"method": "CONNECT", "target": f"{HOST}:{tls_server['port']}",
                                         "auth": None}


def test_without_the_bundle_the_certificate_is_refused(clean, tls_server, connect_proxy):
    clean.setenv(egress.PROXY_VAR, f"http://127.0.0.1:{connect_proxy['port']}")
    with pytest.raises(httpx.ConnectError) as info:
        _get(tls_server["port"])
    assert "CERTIFICATE_VERIFY_FAILED" in str(info.value)
    assert connect_proxy["seen"], "the request should still have gone through the proxy"


def test_without_the_proxy_the_name_is_not_reached(clean, tls_server, connect_proxy):
    clean.setenv(egress.CA_VAR, str(tls_server["ca"]))
    clean.setenv("HTTPS_PROXY", f"http://127.0.0.1:{connect_proxy['port']}")  # ambient: ignored
    with pytest.raises(httpx.HTTPError):
        _get(tls_server["port"])
    assert connect_proxy["seen"] == []


def test_proxy_auth_is_sent_and_not_logged(clean, tls_server, connect_proxy, caplog):
    caplog.set_level(logging.DEBUG)
    token = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
    connect_proxy["expected_auth"]["value"] = token
    clean.setenv(egress.PROXY_VAR, f"http://{USER}:{PASSWORD}@127.0.0.1:{connect_proxy['port']}")
    clean.setenv(egress.CA_VAR, str(tls_server["ca"]))
    response = _get(tls_server["port"])
    assert response.status_code == 200
    assert connect_proxy["seen"][-1]["auth"] == token
    assert PASSWORD not in caplog.text and USER not in caplog.text
    assert token.split()[1] not in caplog.text
