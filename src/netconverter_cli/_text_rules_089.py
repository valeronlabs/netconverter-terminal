"""The 0.8.9 text rules, frozen (#110).

This module is a byte-for-byte copy of the text secret filter of release 0.8.9
(commit a650af9, ``exposure.py``). It is kept so that no later rule can return a
credential that 0.8.9 removed: ``exposure._strip_text`` adds every span listed by
``cuts`` to its own cuts on the first pass. Do not edit the rules here; changes to
detection belong in ``exposure.py``. A test pins the SHA-256 of the copied block.

Why the floor holds: the bridge's output is the original text with a union of spans
replaced by markers, and that union contains every span 0.8.9 replaced. So any run of
original characters in the output lies inside a run that 0.8.9 also kept as written,
and a credential 0.8.9 removed can only reappear across a marker, never as returned
text. ``cuts`` tracks 0.8.9's six sequential steps back to original positions (a
whitespace run after ``ENC`` that 0.8.9 rewrote to one space is inside the span).

What this does not cover: JSON that is projected as data (``strip_secrets`` on a
parsed value, structured content) is a separate path; the claim is for text that
reaches ``_strip_text``.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_right
from functools import lru_cache

# ---- frozen: release 0.8.9 (a650af9) exposure.py text rules, verbatim. Do not edit. ----
SECRET = "<secret>"
_SECRET_KEY_WORDS = ("password", "passwd", "passphrase", "secret", "psk", "preshared", "pre_shared",
                     "community", "private_key", "auth_key", "authentication_key", "key_string",
                     "md5_key", "shared_key", "api_key", "access_token", "refresh_token", "bearer_token")
_SECRET_KEY_COMPACT = tuple(word.replace("_", "") for word in _SECRET_KEY_WORDS)
# #51: credential-bearing "<purpose>_key" names (a substring match, like the list above).
_SECRET_KEY_COMPACT += tuple(f"{prefix}key" for prefix in (
    "session", "encryption", "signing", "license", "client", "access", "master", "hmac", "tacacs",
    "radius", "ntp", "ike", "ipsec", "wpa", "ssh", "server", "enable", "crypto"))
# #51: generic names that hold a credential when they are the whole field name.
_SECRET_KEY_EXACT = frozenset({"key", "token", "credential", "credentials", "creds", "authorization",
                               "cookie", "cookies", "setcookie", "bearer", "passcode", "pwd"})
# Names ending in "token" are credentials (id_token, session_token, csrf-token) unless
# they are one of these opaque paging or local-confirmation handles.
_HANDLE_TOKENS = frozenset({"confirmtoken", "pagetoken", "nextpagetoken", "nexttoken",
                            "continuationtoken", "resumetoken", "cursortoken", "synctoken"})
# Numeric metadata about a credential (password_length, api_key_count) is not the credential.
_NUMERIC_METADATA = re.compile(
    r"(length|len|count|min|max|age|expiry|expires|lifetime|size|bits|strength|complexity|history|"
    r"attempts|retries|index|id|version|revision|days|seconds|timeout|ttl|rounds|iterations|"
    r"level|priority|sequence|seq|number|total)$")


_SECRET_WORDS = (r"pre-shared-key|preshared-key|pre_shared_key|key-string|authentication-key|auth-key|"
                 r"md5-key|passphrase|password|passwd|community|secret|psk")
_KEYWORD_VALUE = re.compile(
    rf"(?i)\b({_SECRET_WORDS})(\s+(?:[0-9]\s+)?)(\"[^\"]*\"|'[^']*'|[^\s,;]+)")
_NOT_A_VALUE = frozenset({
    "a", "an", "and", "are", "as", "be", "by", "change", "changes", "complexity", "configured", "count",
    "encrypted", "encryption", "expiry", "field", "fields", "for", "from", "hash", "hashes", "in", "is",
    "length", "level", "management", "missing", "must", "not", "of", "on", "or", "policies", "policy",
    "present", "profile", "redacted", "removed", "required", "reset", "rule", "rules", "set", "should",
    "strength", "string", "stripped", "the", "to", "type", "used", "uses", "value", "values", "was",
    "were", "with", SECRET,
})
_CRYPT = re.compile(r"\$(?:1|2[aby]?|5|6|7|8|9|y|sha1|sha512|md5)\$[^\s\"',;]+")
_FORTINET_ENC = re.compile(r"\b(ENC)\s+[A-Za-z0-9+/=]{8,}")
_PANOS_ENC = re.compile(r"-AQ==[A-Za-z0-9+/=]+")
# A bearer credential echoed in any text (#51). Prose ("Bearer token authentication")
# has no 16-character credential after the scheme and is left alone.
_HTTP_AUTH = re.compile(r"(?i)\b(bearer)(\s+)[A-Za-z0-9\-._~+/]{16,}=*")
# #51 (review of PR #102): "api_key=X", "token: X", "password = 'X'", "--secret=X",
# '"password": "X"'. Only the name and the separator are matched here (linear: a name
# starts only where no name character precedes it); _assignment_cuts finds the value.
# Zero-width and format characters count as name characters ("pass​word=X"), and
# fullwidth "=" and ":" as separators; _norm_key folds the name before matching.
_NAME_CHARS = r"\w.\-­​-‏⁠-⁤﻿"
_ASSIGN = re.compile(rf"(?<![{_NAME_CHARS}])-*([^\W\d][{_NAME_CHARS}]*)"
                     r"([\"']?[ \t]{0,16}(?::=|=>|==|[:=：＝])[ \t]{0,16})")
_NON_SPACE = re.compile(r"\S+")
_QUOTED_MAX = 4096
# Header forms whose whole remaining line is the credential.
_HEADER_NAMES = frozenset({"authorization", "proxyauthorization", "cookie", "cookies", "setcookie"})
_AUTH_SCHEME = re.compile(r"(?i)(?:basic|bearer|digest|negotiate|ntlm|token|api-?key|ssws|hoba|mutual|vapid|"
                          r"aws4-hmac-sha256|hmac|sharedkey|signature|oauth|kerberos)[ \t]+")
# Words after a separator that describe a field rather than fill it ("password: required").
_STATUS_WORDS = frozenset({"required", "optional", "none", "null", "true", "false", "enabled",
                           "disabled", "not", "is", "are", "was"})
# Second review of PR #102, measured over the KB, customer docs and engine templates: in
# free text a bare "name: value" is an identifier label far more often than a credential
# ("Missing key: ike-gw-1", "snmp-community-acl-not-carried:acl-1", "password_policy:
# strict"). There the name must end in a credential word, optionally followed by one of
# these value suffixes; "=" or a quoted value keeps the field-name rule.
_COLON_EXACT = frozenset({"token", "pwd", "passcode", "bearer"})
_COLON_WORDS = _SECRET_KEY_COMPACT + ("authtoken", "sessiontoken", "idtoken", "apitoken", "csrftoken",
                                      "xsrftoken", "secretkey")
_COLON_SUFFIXES = frozenset({"", "value", "val", "string", "str", "text", "cleartext", "plaintext",
                             "plain", "encrypted", "hash"})


# Cyrillic and Greek letters that look like Latin ones, in both cases (#51, review of
# PR #102): "pаssword" with a Cyrillic "a" must still name a password.
_CONFUSABLES = str.maketrans(
    "аАвВеЕёЁкКмМнНоО"
    "рРсСтТуУхХѕЅіІјЈ"
    "ԁһԛԝү"
    "αΑΒεΕΖΗηιΙκΚΜΝν"
    "οΟρΡτΤυΥχΧϲ",
    "aabbeeeekkmmhhoo"
    "ppccttyyxxssiijj"
    "dhqwy"
    "aabeezhnii" "kkmnv"
    "ooppttuyxxc")
_SEPARATORS = re.compile(r"[-_\s.]")


@lru_cache(maxsize=8192)
def _norm_key(key: str) -> str:
    """The matching skeleton of a name; the original name is what is emitted.

    NFKC (fullwidth forms), no format or zero-width characters (category Cf), no
    combining marks, lookalike Cyrillic and Greek letters folded to Latin, casefolded,
    and no "-", "_", whitespace or ".".
    """
    if not key.isascii():
        key = "".join(ch for ch in unicodedata.normalize("NFKC", key) if unicodedata.category(ch) != "Cf")
        key = "".join(ch for ch in unicodedata.normalize("NFKD", key) if unicodedata.category(ch) != "Mn")
        key = key.translate(_CONFUSABLES)
    return _SEPARATORS.sub("", key.casefold())


def _secret_key(key, *, exact: bool = False) -> bool:
    if not isinstance(key, str):
        return False
    norm = _norm_key(key)
    if norm in _SECRET_KEY_EXACT or (norm.endswith("token") and norm not in _HANDLE_TOKENS):
        return True
    return norm in _SECRET_KEY_COMPACT if exact else any(word in norm for word in _SECRET_KEY_COMPACT)


@lru_cache(maxsize=8192)
def _colon_secret_name(norm: str) -> bool:
    """A normalised name that is a credential label even in a bare ``name: value``."""
    if norm in _COLON_EXACT:
        return True
    for word in _COLON_WORDS:
        at = norm.rfind(word)
        if at >= 0 and norm[at + len(word):] in _COLON_SUFFIXES:
            return True
    return False


def _not_a_value(word: str) -> bool:
    word = word.strip("\"'").rstrip(".,;:)!?").lower()
    return not word or word in _NOT_A_VALUE or word in _STATUS_WORDS


def _assignment_cuts(text: str) -> list[tuple[int, int]]:
    """Spans of credential values in ``name=value`` / ``name: value`` text and HTTP headers.

    Only the name and separator are matched by a regular expression; the value span is
    found by bounded string scans, so no input backtracks. The whole value token is cut
    (a quoted value up to its closing quote on the same line), never the next line.
    """
    cuts: list[tuple[int, int]] = []
    covered = 0
    for m in _ASSIGN.finditer(text):
        start = m.end()
        if m.start(1) < covered:
            continue  # inside a value already cut
        norm = _norm_key(m.group(1))
        header = norm in _HEADER_NAMES and ":" in m.group(2)
        if not header and not _secret_key(m.group(1)):
            continue
        # Every scan before a cut is bounded, so many names on one line stay linear.
        near = text.find("\n", start, start + _QUOTED_MAX)
        near = min(len(text), start + _QUOTED_MAX) if near < 0 else near
        if header:
            scheme = _AUTH_SCHEME.match(text, start, near) if norm.endswith("authorization") else None
            if scheme:
                start = scheme.end()
            words = text[start:min(near, start + 256)].split(None, 2)
            if not words or _not_a_value(words[0]):
                continue
            # A credential: after a scheme, a cookie pair, or one token (two with a long
            # second one); "Authorization: pending review by the board" is prose.
            if not (scheme or "=" in words[0] or len(words) == 1
                    or (len(words) == 2 and len(words[1]) >= 12)):
                continue
            line_end = text.find("\n", start)
            line_end = len(text) if line_end < 0 else line_end
            end = start + len(text[start:line_end].rstrip())
        else:
            quote = text[start:start + 1]
            sep = m.group(2)
            # "=" or a quoted name ('"x": ...', JSON or a repr) keeps the field-name rule.
            # A bare "name: value" needs a specific credential name; a quoted value
            # also allows the exact generic names ('key: "X"', 'credential: "X"').
            if not any(ch in sep for ch in "=＝\"'") and not (
                    _colon_secret_name(norm)
                    or (quote in ("\"", "'") and norm in _SECRET_KEY_EXACT)):
                continue
            close = -1
            if quote in ("\"", "'"):
                close = text.find(quote, start + 1, near)
            if close > 0:
                if _not_a_value(text[start:close + 1]):
                    continue
                start, end = start + 1, close  # keep the quotes, cut what is inside
            else:
                token = _NON_SPACE.match(text, start)
                end = token.end() if token else start
                value = text[start:end]
                if _not_a_value(value) or (value.isdigit() and _NUMERIC_METADATA.search(norm)):
                    continue  # status words; numeric metadata such as password_length: 12
        cuts.append((start, end))
        covered = end
    return cuts


def _strip_text(text: str) -> str:
    def keyword(m):
        value = m.group(3)
        if value.strip("\"'").lower() in _NOT_A_VALUE or value[:1] in ("=", ":"):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}{SECRET}"

    text = _CRYPT.sub(SECRET, text)
    text = _HTTP_AUTH.sub(lambda m: f"{m.group(1)}{m.group(2)}{SECRET}", text)
    text = _PANOS_ENC.sub(SECRET, text)
    text = _FORTINET_ENC.sub(lambda m: f"{m.group(1)} {SECRET}", text)
    cuts = _assignment_cuts(text)
    if cuts:
        parts, last = [], 0
        for start, end in cuts:
            parts += [text[last:start], SECRET]
            last = end
        parts.append(text[last:])
        text = "".join(parts)
    return _KEYWORD_VALUE.sub(keyword, text)
# ---- end of the frozen 0.8.9 rules ----


strip_text = _strip_text  # the verbatim 0.8.9 function; the tests use it as the oracle


def _keyword_edits(text: str) -> list:
    edits = []
    for m in _KEYWORD_VALUE.finditer(text):
        value = m.group(3)
        if value.strip("\"'").lower() in _NOT_A_VALUE or value[:1] in ("=", ":"):
            continue
        edits.append((m.start(3), m.end(3), SECRET))
    return edits


def _fortinet_edits(text: str) -> list:
    edits = []
    for m in _FORTINET_ENC.finditer(text):
        rest = m.group()[3:]
        value = m.end(1) + len(rest) - len(rest.lstrip())
        if value == m.end(1) + 1 and text[m.end(1)] == " ":
            edits.append((value, m.end(), SECRET))  # "ENC <secret>": the space stays
        else:
            edits.append((m.end(1), m.end(), f" {SECRET}"))  # 0.8.9 rewrote the whitespace
    return edits


# The six 0.8.9 steps in order, each as edits (start, end, replacement) on the text
# the step before produced; replacing them gives exactly what _strip_text builds.
_STEPS = (
    lambda text: [(m.start(), m.end(), SECRET) for m in _CRYPT.finditer(text)],
    lambda text: [(m.end(2), m.end(), SECRET) for m in _HTTP_AUTH.finditer(text)],
    lambda text: [(m.start(), m.end(), SECRET) for m in _PANOS_ENC.finditer(text)],
    _fortinet_edits,
    lambda text: [(start, end, SECRET) for start, end in _assignment_cuts(text)],
    _keyword_edits,
)


def _tracked(text: str):
    """``(output, segments)``: 0.8.9's output, and per replacement left in it,
    ``(start, end, original_start, original_end)``, ascending by ``start``.

    Between two replacements the output is the original text as written, so a position
    maps back by the offset after the replacement before it. A position inside (or at
    the start of) a replacement maps to the edge of the original span it replaced, so
    a later step's edit over an earlier marker covers what that marker replaced.
    """
    starts: list[int] = []
    ends: list[int] = []
    o_starts: list[int] = []
    o_ends: list[int] = []

    def original(at: int, *, end: bool) -> int:
        char = at - 1 if end else at  # the last or the first character of the edit
        i = bisect_right(starts, char) - 1
        if i < 0:
            return at
        if char < ends[i]:
            return o_ends[i] if end else o_starts[i]
        return at - ends[i] + o_ends[i]

    for step in _STEPS:
        edits = step(text)
        if not edits:
            continue
        parts: list[str] = []
        n_starts: list[int] = []
        n_ends: list[int] = []
        n_o_starts: list[int] = []
        n_o_ends: list[int] = []

        def keep(start, stop, o_start, o_stop):
            n_starts.append(start)
            n_ends.append(stop)
            n_o_starts.append(o_start)
            n_o_ends.append(o_stop)

        # Old replacements are copied, shifted, unless an edit covers them; a part of
        # one left outside an edit (never seen in practice) keeps a zero-length span
        # at the edge on its side.
        old = list(zip(starts, ends, o_starts, o_ends))
        j, shift, last = 0, 0, 0
        for start, stop, replacement in edits:
            o_start = original(start, end=False)
            o_stop = original(stop, end=True) if stop > start else o_start
            while j < len(old) and old[j][1] <= start:
                s, e, os_, oe = old[j]
                keep(s + shift, e + shift, os_, oe)
                j += 1
            while j < len(old) and old[j][0] < stop:  # overlaps the edit
                s, e, os_, oe = old[j]
                if s < start:
                    keep(s + shift, start + shift, os_, os_)
                if e > stop:
                    old[j] = (stop, e, oe, oe)
                    break
                j += 1
            parts += [text[last:start], replacement]
            keep(start + shift, start + shift + len(replacement), o_start, o_stop)
            shift += len(replacement) - (stop - start)
            last = stop
        for s, e, os_, oe in old[j:]:
            keep(s + shift, e + shift, os_, oe)
        parts.append(text[last:])
        text = "".join(parts)
        starts, ends, o_starts, o_ends = n_starts, n_ends, n_o_starts, n_o_ends
    return text, list(zip(starts, ends, o_starts, o_ends))


def cuts(text: str) -> list[tuple[int, int]]:
    """Spans of ``text`` (ascending, not overlapping) that the 0.8.9 text filter
    replaces with ``<secret>``, in the coordinates of ``text`` as given."""
    out: list[tuple[int, int]] = []
    for _, _, start, stop in sorted(_tracked(text)[1], key=lambda seg: (seg[2], -seg[3])):
        if stop <= start:
            continue
        if out and start < out[-1][1]:
            if stop > out[-1][1]:
                out[-1] = (out[-1][0], stop)
            continue
        out.append((start, stop))
    return out
