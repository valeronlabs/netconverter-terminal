"""Managed egress (#156): one explicit proxy and one extra CA bundle for every HTTP client.

Every client is built with ``trust_env=False`` so an ambient ``HTTPS_PROXY``,
``SSL_CERT_FILE`` and the like, set by some other tool, cannot redirect or intercept
traffic that carries keys and configurations. A managed network sets two
NetConverter-specific variables instead:

- ``NETCONVERTER_HTTPS_PROXY``: ``http://`` or ``https://`` proxy URL; host, optional
  port, optional userinfo; no path, query or fragment. SOCKS is refused.
- ``NETCONVERTER_CA_BUNDLE``: absolute path of a PEM file of CA certificates, trusted
  in addition to the bundled public roots (certifi), never instead of them.

This module is the only reader of both. An invalid value raises :class:`EgressError`
(naming the variable, never echoing the value) when a client is built; nothing falls
back to a direct or an unverified connection. TLS verification cannot be switched off.
Loopback destinations never use the proxy. The proxy userinfo is a credential: it is
kept out of every description, message and ``repr``; only the ``uv`` subprocess
environment carries it (an environment, never a command line).
"""

from __future__ import annotations

import contextlib
import functools
import ipaddress
import os
import re
import ssl
import stat
import tempfile
from urllib.parse import quote, unquote, urlsplit

import certifi
import httpx

PROXY_VAR = "NETCONVERTER_HTTPS_PROXY"
CA_VAR = "NETCONVERTER_CA_BUNDLE"
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
LOOPBACK_NAMES = ("localhost", "127.0.0.1", "::1")
# Requests from a proxied client to these hosts use the direct transport.
_LOOPBACK_MOUNTS = ("all://localhost", "all://127.0.0.1", "all://[::1]")
_UV_PROXY_NAMES = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy")
_CONTROL = re.compile(r"[\x00-\x20\x7f-\x9f]")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")
_PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n.*?-----END CERTIFICATE-----", re.S)


class EgressError(Exception):
    """An invalid egress setting; the message names the variable and never contains its value.

    Not a ValueError: handlers that turn a ValueError into their own advice (setup's server-URL
    prompt loop, a provider "configuration" message) must not swallow it; ``cli.main`` reports it.
    """


def is_loopback(host: str | None) -> bool:
    name = (host or "").strip("[]").lower()
    if name == "localhost":
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


class _Proxy:
    __slots__ = ("scheme", "host", "port", "_user", "_password", "_url")

    def __init__(self, scheme, host, port, user, password, url):
        self.scheme, self.host, self.port = scheme, host, port
        self._user, self._password, self._url = user, password, url

    @property
    def display(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"

    @property
    def has_auth(self) -> bool:
        return self._user is not None

    def httpx(self, context: ssl.SSLContext) -> httpx.Proxy:
        auth = (self._user, self._password or "") if self._user is not None else None
        return httpx.Proxy(self.display, auth=auth, ssl_context=context if self.scheme == "https" else None)

    def __repr__(self) -> str:
        return f"<proxy {self.display}{' with credentials' if self.has_auth else ''}>"


def _proxy_error(problem: str) -> EgressError:
    return EgressError(f"{PROXY_VAR} is not valid: {problem}. Nothing was sent; fix or unset it.")


def _subprocess_url(scheme: str, host: str, port: int, user: str | None, password: str | None) -> str:
    """The proxy URL rebuilt from the validated parts, userinfo percent-encoded once, for uv only.

    uv reads proxy variables with a WHATWG URL parser and, when it cannot use one, connects
    directly without a word; so it never receives the raw value, only this unambiguous form.
    """
    userinfo = ""
    if user is not None:
        userinfo = quote(user, safe="") + (":" + quote(password, safe="") if password is not None else "") + "@"
    return f"{scheme}://{userinfo}{f'[{host}]' if ':' in host else host}:{port}"


def _parse_proxy(value: str) -> _Proxy:
    if _CONTROL.search(value):
        raise _proxy_error("it contains spaces or control characters")
    if "\\" in value:  # a WHATWG parser (uv) reads a backslash as "/" and would pick another host
        raise _proxy_error("a backslash is not allowed")
    lowered = value.lower()
    if lowered.startswith("socks"):
        raise _proxy_error("socks proxies are not supported; use an http:// or https:// proxy")
    try:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
    except ValueError:
        raise _proxy_error("it is not a URL") from None
    if scheme not in {"http", "https"} or not lowered.startswith(scheme + "://"):
        raise _proxy_error("it must start with http:// or https://")
    if parts.fragment or "#" in parts.netloc:
        raise _proxy_error("a fragment (#...) is not allowed")
    if parts.query or "?" in value:
        raise _proxy_error("a query (?...) is not allowed")
    if parts.path not in ("", "/"):
        raise _proxy_error("a path is not allowed; give only scheme, host and port")
    host = parts.hostname or ""
    if not host:
        raise _proxy_error("a host is required")
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise _proxy_error("the host is not valid") from None
        if "%" in host:  # an IPv6 zone: uv cannot parse it and would connect directly
            raise _proxy_error("an IPv6 zone (%...) is not allowed")
    elif not _HOST.match(host):
        raise _proxy_error("the host is not valid")
    try:
        port = parts.port
    except ValueError:
        raise _proxy_error("the port is not a number from 1 to 65535") from None
    if port == 0 or (port is None and parts.netloc.rsplit("@", 1)[-1].endswith(":")):
        raise _proxy_error("the port is not a number from 1 to 65535")
    user = unquote(parts.username) if parts.username is not None else None
    password = unquote(parts.password) if parts.password is not None else None
    port = port or (443 if scheme == "https" else 80)
    return _Proxy(scheme, host, port, user, password, _subprocess_url(scheme, host, port, user, password))


def _ca_error(problem: str) -> EgressError:
    return EgressError(f"{CA_VAR} is not valid: {problem}. Nothing was sent; fix or unset it.")


def _read_bundle(value: str) -> tuple[str, int]:
    """Validated PEM text (certificates only) and the certificate count."""
    if not os.path.isabs(value):
        raise _ca_error("it must be an absolute path to a PEM file of CA certificates")
    try:
        info = os.lstat(value)
    except OSError:
        raise _ca_error("the file cannot be read") from None
    if stat.S_ISLNK(info.st_mode):
        raise _ca_error("it is a symbolic link; point it at the certificate file itself")
    if not stat.S_ISREG(info.st_mode):
        raise _ca_error("it is not a regular file")
    # O_NONBLOCK: a file swapped for a FIFO after lstat must not block the long-running bridge.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(value, flags)
    except OSError:
        raise _ca_error("the file cannot be read") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _ca_error("it is not a regular file")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = stream.read(MAX_BUNDLE_BYTES + 1)
    except OSError:
        raise _ca_error("the file cannot be read") from None
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > MAX_BUNDLE_BYTES:
        raise _ca_error(f"the file is larger than {MAX_BUNDLE_BYTES // (1024 * 1024)} MiB")
    if b"PRIVATE KEY-----" in data:
        raise _ca_error("the file contains a private key; it must hold CA certificates only. "
                        "Remove the key and keep the certificates")
    blocks = _PEM_CERT.findall(data)
    if not blocks:
        raise _ca_error("the file contains no certificate (PEM -----BEGIN CERTIFICATE----- blocks)")
    from cryptography import x509

    for number, block in enumerate(blocks, 1):
        try:
            x509.load_pem_x509_certificate(block)
        except ValueError:
            raise _ca_error(f"certificate {number} in the file cannot be parsed") from None
    pem = "\n".join(block.decode("ascii", "replace") for block in blocks) + "\n"
    try:
        ssl.create_default_context(cadata=pem)
    except (ssl.SSLError, ValueError):
        raise _ca_error("the certificates could not be loaded") from None
    return pem, len(blocks)


class Egress:
    """The validated policy. Safe to print: no field or representation holds proxy userinfo."""

    __slots__ = ("proxy", "ca_bundle", "ca_pem", "ca_count")

    def __init__(self, proxy: _Proxy | None, ca_bundle: str | None, ca_pem: str | None, ca_count: int):
        self.proxy, self.ca_bundle, self.ca_pem, self.ca_count = proxy, ca_bundle, ca_pem, ca_count

    @property
    def ssl_context(self) -> ssl.SSLContext:
        """A fresh verifying context: the bundled public roots plus the extra bundle, if any."""
        context = ssl.create_default_context(cafile=certifi.where())
        if self.ca_pem:
            context.load_verify_locations(cadata=self.ca_pem)
        return context

    def httpx_options(self, destination: str | None = None) -> dict:
        """Keyword arguments for ``httpx.Client`` (empty when nothing is set)."""
        options: dict = {}
        context = self.ssl_context if (self.ca_pem or self.proxy) else None
        if self.ca_pem:
            options["verify"] = context
        host = urlsplit(destination).hostname if destination else None
        if self.proxy and not is_loopback(host):
            options["proxy"] = self.proxy.httpx(context)
            options["mounts"] = {pattern: None for pattern in _LOOPBACK_MOUNTS}
        return options

    def describe(self) -> dict:
        out: dict = {"mode": "proxy" if self.proxy else "direct"}
        if self.proxy:
            out.update(proxy=self.proxy.display, proxy_source=PROXY_VAR, proxy_auth=self.proxy.has_auth,
                       loopback="direct")
        if self.ca_bundle:
            out.update(ca_bundle=self.ca_bundle, ca_certificates=self.ca_count, ca_source=CA_VAR)
        return out

    def summary(self) -> str:
        parts = [f"proxy {self.proxy.display} ({PROXY_VAR}{', with credentials' if self.proxy.has_auth else ''})"
                 if self.proxy else "direct"]
        if self.ca_bundle:
            parts.append(f"extra CA bundle {self.ca_bundle} ({self.ca_count} certificate"
                         f"{'' if self.ca_count == 1 else 's'})")
        return "; ".join(parts)

    def __repr__(self) -> str:
        return f"<Egress {self.summary()}>"

    __str__ = __repr__


@functools.lru_cache(maxsize=8)
def _load(proxy_value: str, ca_value: str) -> Egress:
    proxy = _parse_proxy(proxy_value) if proxy_value else None
    pem, count = _read_bundle(ca_value) if ca_value else (None, 0)
    return Egress(proxy, ca_value or None, pem, count)


def current(environ=None) -> Egress:
    """The policy from the two variables; raises :class:`EgressError` on an invalid value."""
    env = os.environ if environ is None else environ
    return _load(env.get(PROXY_VAR, ""), env.get(CA_VAR, ""))


def client_options(destination: str | None = None, *, transport=None) -> dict:
    """What every client passes to ``httpx.Client`` after ``trust_env=False``.

    Validation always runs (an invalid setting refuses even with an injected test transport);
    an explicit transport replaces the proxy and trust options, as httpx itself would.
    """
    policy = current()
    if transport is not None:
        return {"transport": transport}
    return policy.httpx_options(destination)


def describe() -> dict:
    """The effective egress for diagnostics; an invalid setting is reported, not raised."""
    try:
        return current().describe()
    except EgressError as exc:
        return {"mode": "invalid", "error": str(exc)}


@contextlib.contextmanager
def subprocess_environment():
    """The environment for a ``uv`` subprocess, or None when nothing is set (it inherits as before).

    uv reads the standard proxy variables, and ``SSL_CERT_FILE`` *replaces* its roots, so the
    extra bundle is written after the bundled public roots to a private temporary file that is
    removed afterwards.
    """
    policy = current()
    if not policy.proxy and not policy.ca_pem:
        yield None
        return
    env = dict(os.environ)
    if policy.proxy:
        for name in _UV_PROXY_NAMES:
            env[name] = policy.proxy._url
        env["NO_PROXY"] = env["no_proxy"] = ",".join(LOOPBACK_NAMES)
    path = None
    try:
        if policy.ca_pem:
            fd, path = tempfile.mkstemp(prefix="netconverter-ca-", suffix=".pem")
            with os.fdopen(fd, "wb") as stream:
                with open(certifi.where(), "rb") as roots:
                    stream.write(roots.read())
                stream.write(b"\n" + policy.ca_pem.encode("ascii"))
            env["SSL_CERT_FILE"] = path
            env.pop("SSL_CERT_DIR", None)
        yield env
    finally:
        if path:
            with contextlib.suppress(OSError):
                os.unlink(path)
