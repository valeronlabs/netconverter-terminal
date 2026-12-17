"""User-controlled exposure levels for the local MCP bridge (#13).

The level says how much of a job's results an AI assistant may see:

* ``none``     verdicts, statuses, counts and ids only;
* ``masked``   the server's strict view (names as tokens), addresses masked here too;
* ``selected`` masked, plus the result sections the user chose;
* ``full``     the results as the server serves them for this tenant.

Secrets (pre-shared keys, SNMP communities, password hashes, passwords) are
stripped from every result at every level, here on the client.

The level is stored per workspace in ``.netconverter/privacy.json`` (default
``masked``). Lowering it needs nothing; raising it needs a phrase typed in a real
terminal, so neither an MCP tool nor a model can raise it. Every change is
appended to ``.netconverter/privacy-audit.jsonl``. The workspace state folder is
never a path the bridge reads or writes for a model. This module is never
exposed as a model tool.
"""

from __future__ import annotations

import getpass
import json
import os
import re
import sys
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from datetime import datetime, timezone
from pathlib import Path

from . import _text_rules_089

LEVELS = ("none", "masked", "selected", "full")
RANK = {level: rank for rank, level in enumerate(LEVELS)}
DEFAULT_LEVEL = "masked"
# 0.4.x view names: strict is masked, full is full.
ALIASES = {"strict": "masked", "default": "full"}
STATE_FILE = "privacy.json"
AUDIT_FILE = "privacy-audit.jsonl"
MAX_STATE_BYTES = 64_000

# Sections a user can add to ``selected``: remote tools beyond the strict set, and
# the content calls the strict view refuses (#13: per section now, per object later).
SECTIONS = {
    "interfaces": frozenset({"get_interface_summary", "get_zone_summary"}),
    "routes": frozenset({"get_route_summary"}),
    "policy": frozenset({"get_acl_summary", "list_rules_matching", "simulate_flow"}),
    "nat": frozenset({"get_nat_summary"}),
    "vpn": frozenset({"get_vpn_summary"}),
    "objects": frozenset({"get_object_summary", "get_object_dependencies", "get_unused_objects",
                          "list_objects_with_attribute", "get_dependency_chains",
                          "get_critical_object_impact"}),
    "management": frozenset({"get_management_config"}),
    "translation": frozenset({"get_translation_edge_summary", "compare_against_intent", "query_ir"}),
    # Content the strict view refuses: get_evidence section=unparsed_lines,
    # get_job_brief focus=target and get_target_config, fetch of a job (not kb:) id.
    "unparsed_lines": frozenset(),
    "target": frozenset({"get_target_config"}),
    "reports": frozenset(),
}


class ExposureError(ValueError):
    """A level change that was refused; the message is safe to print."""


@dataclass(frozen=True)
class Exposure:
    level: str
    sections: tuple = ()

    def __post_init__(self):
        if self.level not in RANK:
            raise ExposureError(f"Unknown exposure level {self.level!r}; choose one of {', '.join(LEVELS)}")
        sections = tuple(sorted(set(self.sections))) if self.level == "selected" else ()
        unknown = [s for s in sections if s not in SECTIONS]
        if unknown:
            raise ExposureError(f"Unknown section {unknown[0]!r}; choose from {', '.join(SECTIONS)}")
        object.__setattr__(self, "sections", sections)

    @property
    def strict(self) -> bool:
        return self.level != "full"

    def section_tools(self) -> frozenset:
        return frozenset().union(*(SECTIONS[s] for s in self.sections)) if self.sections else frozenset()

    def lifts(self, name: str, arguments) -> bool:
        """A chosen section lifts the strict view's refusal of this content call."""
        if self.level != "selected":
            return False
        args = arguments if isinstance(arguments, dict) else {}
        if name == "get_evidence" and str(args.get("section", "")).strip() == "unparsed_lines":
            return "unparsed_lines" in self.sections
        if name == "get_job_brief" and str(args.get("focus", "")) == "target":
            return "target" in self.sections
        if name == "fetch":
            return "reports" in self.sections
        return False

    def describe(self) -> str:
        if self.level == "selected":
            return f"selected ({', '.join(self.sections) or 'no sections'})"
        return self.level


def normalize(level) -> str:
    text = str(level or "").strip().lower()
    text = ALIASES.get(text, text)
    if text not in RANK:
        raise ExposureError(f"Unknown exposure level {level!r}; choose one of {', '.join(LEVELS)}")
    return text


def lower(a: Exposure, b: Exposure) -> Exposure:
    """The narrower of two exposures; two ``selected`` keep only the sections both chose."""
    if RANK[a.level] != RANK[b.level]:
        return a if RANK[a.level] < RANK[b.level] else b
    if a.level == "selected":
        return Exposure("selected", tuple(set(a.sections) & set(b.sections)))
    return a


def is_raise(old: Exposure, new: Exposure) -> bool:
    if RANK[new.level] != RANK[old.level]:
        return RANK[new.level] > RANK[old.level]
    return new.level == "selected" and not set(new.sections) <= set(old.sections)


def _state_dir(root) -> Path:
    return Path(root if root is not None else ".").resolve() / ".netconverter"


def state_path(root) -> Path:
    return _state_dir(root) / STATE_FILE


def audit_path(root) -> Path:
    return _state_dir(root) / AUDIT_FILE


_warned: set = set()


def _warn_once(key, message: str) -> None:
    if key not in _warned:
        _warned.add(key)
        print(f"netconverter: {message}", file=sys.stderr)


def _audit_tail(root) -> list[dict]:
    try:
        with audit_path(root).open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            stream.seek(max(0, stream.tell() - 65536))
            lines = stream.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            out.append(entry)
    return out


def _audited(root, stored: Exposure) -> bool:
    """The stored level is the audit log's latest, reached by a typed raise at or above it."""
    entries = _audit_tail(root)
    try:
        last = Exposure(entries[-1]["new"], tuple(entries[-1].get("sections") or ()))
    except (IndexError, KeyError, TypeError, ExposureError):
        return False
    if last != stored:
        return False
    for entry in entries:
        try:
            reached = Exposure(entry["new"], tuple(entry.get("sections") or ()))
        except (KeyError, TypeError, ExposureError):
            continue
        if entry.get("confirmed") == "tty" and not is_raise(reached, stored):
            return True
    return False


def load(root) -> Exposure:
    """The workspace's level. A raise without its confirmed audit entry counts as masked."""
    path = state_path(root)
    default = Exposure(DEFAULT_LEVEL)
    try:
        if path.is_symlink() or path.stat().st_size > MAX_STATE_BYTES:
            raise ValueError
        data = json.loads(path.read_text(encoding="utf-8"))
        stored = Exposure(normalize(data["level"]), tuple(data.get("sections") or ()))
    except FileNotFoundError:
        return default
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        _warn_once(("invalid", str(path)), f"{path} is not a valid exposure setting; using {DEFAULT_LEVEL}")
        return default
    if is_raise(default, stored) and not _audited(root, stored):
        _warn_once(("unaudited", str(path)),
                   f"{path} says {stored.describe()}, but the audit log has no confirmed raise to it; "
                   f"using {DEFAULT_LEVEL}. Set it with `netconverter privacy level` in a terminal.")
        return default
    return stored


def _interactive() -> bool:
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def set_level(root, level, sections=None, *, interactive=None, ask=None, user=None):
    """Change the workspace level; returns (old, new). Raising needs a typed confirmation in a TTY."""
    new = Exposure(normalize(level), tuple(sections or ()))
    if sections and new.level != "selected":
        raise ExposureError("Sections apply only to the selected level")
    old = load(root)
    if new == old:
        return old, new
    confirmed = "not_needed"
    if is_raise(old, new):
        if not (_interactive() if interactive is None else interactive):
            raise ExposureError(
                f"Raising the exposure level ({old.describe()} → {new.describe()}) needs a confirmation "
                "typed in a terminal; it cannot be done from a script, a pipe or an AI assistant.")
        phrase = f"raise to {new.level}"
        answer = (ask or input)(f"The assistant will see more of this folder's job results ({old.describe()} → "
                     f"{new.describe()}). Type \"{phrase}\" to confirm: ")
        if str(answer or "").strip().lower() != phrase:
            raise ExposureError(f"Raise not confirmed; the level stays {old.describe()}.")
        confirmed = "tty"
    from . import __version__

    state = _state_dir(root)
    state.mkdir(mode=0o700, exist_ok=True)
    entry = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "old": old.level, "old_sections": list(old.sections),
             "new": new.level, "sections": list(new.sections),
             "user": user or _user(), "workspace": str(state.parent), "confirmed": confirmed,
             "client_version": __version__}
    audit = audit_path(root)
    if audit.is_symlink():
        raise ExposureError(f"{audit} is a symbolic link; nothing was changed")
    fd = os.open(audit, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as stream:  # append-only: earlier lines never change
        stream.write(json.dumps(entry, sort_keys=True) + "\n")
    from .workspace import Workspace

    Workspace._atomic_replace(state_path(root), json.dumps(
        {"version": 1, "level": new.level, "sections": list(new.sections)}, indent=2).encode())
    return old, new


def _user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no login name on this platform
        return "unknown"


def audit_entries(root, limit: int = 20) -> list[dict]:
    """The newest audit entries, for `privacy status` in a terminal only."""
    try:
        lines = audit_path(root).read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


# -- result filters -----------------------------------------------------------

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
# Fields that label a name/value pair; their sibling value is a credential when the label names one.
_PAIR_LABELS = ("key", "name", "field", "attribute", "param", "parameter", "setting", "option", "property",
                "label", "k", "id")
# "name" and "id" usually name an object (secret-server, psk-tunnel-1), so they count
# only on an exact credential name; the other labels exist to name a field.
_PAIR_EXACT_LABELS = frozenset({"name", "id"})
# A broad label that describes a credential setting rather than the credential
# ("password-policy", "password_min_length", "psk-encryption") does not mark its value.
_LABEL_METADATA = re.compile(
    r"(policy|policies|profile|complexity|strength|history|type|mode|format|encryption|"
    r"algorithm|rule|rules|requirement|requirements|length|count|expiry|lifetime|timeout|"
    r"enabled|required|status)$")  # no short suffixes: "admin" must not read as "min"
# Both sets hold normalised names (_norm_key: casefolded, no "-", "_", " " or ".").
_PAIR_VALUES = frozenset({"value", "values", "val", "data", "currentvalue", "default", "defaultvalue",
                          "raw", "rawvalue", "settingvalue", "v", "content", "text", "secret"})
# Only an explicit value field makes "key" a pair label rather than a credential field.
_PAIR_EXPLICIT_VALUES = frozenset({"value", "values", "val", "currentvalue", "defaultvalue",
                                   "settingvalue"})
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
# A JSON document inside a string is projected as data when it is at most this long.
_JSON_TEXT_MAX = 200_000
_JSON_START = re.compile(r"\s*[\[{]")
# get_account usage rows label each credential by kind and key-id prefix, never by
# value: only these exact server forms, in a row that carries a tool_calls count.
_ACCOUNT_CREDENTIAL_LABEL = re.compile(
    r"oauth \((?:you|same user as this key|other credential)\)|api key [A-Za-z0-9_-]{1,8}")
# A JSON Schema property under a credential name (list_operations parameters): only
# the field's type, numeric bounds and flags are kept; text fields could carry the value.
_SCHEMA_TYPES = frozenset({"string", "number", "integer", "boolean", "object", "array", "null"})
_SCHEMA_BOUNDS = frozenset({"minLength", "maxLength", "minimum", "maximum", "exclusiveMinimum",
                            "exclusiveMaximum", "multipleOf", "minItems", "maxItems"})
_SCHEMA_FLAGS = frozenset({"nullable", "readOnly", "writeOnly", "deprecated"})
_SCHEMA_TEXT = frozenset({"description", "title", "format", "pattern"})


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

# #110: free text is matched on a detection view, never rewritten by it. The view
# drops invisible characters (every format character, category Cf, as _norm_key
# does for names; combining diacritics and variation selectors) and folds, one
# character for one, fullwidth ASCII, colon and equals lookalikes, Unicode spaces
# and lookalike letters to ASCII. Cuts found on the view are mapped back to the
# original text, so everything that is not a credential comes out as written.
# Category Cf as of Unicode 15.0-17.0 (Python 3.12-3.15); a test compares it with
# the running Python's unicodedata.
_CF_RANGES = ((0x00AD, 0x00AD), (0x0600, 0x0605), (0x061C, 0x061C), (0x06DD, 0x06DD), (0x070F, 0x070F),
              (0x0890, 0x0891), (0x08E2, 0x08E2), (0x180E, 0x180E), (0x200B, 0x200F), (0x202A, 0x202E),
              (0x2060, 0x2064), (0x2066, 0x206F), (0xFEFF, 0xFEFF), (0xFFF9, 0xFFFB), (0x110BD, 0x110BD),
              (0x110CD, 0x110CD), (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A),
              (0xE0001, 0xE0001), (0xE0020, 0xE007F))
_INVISIBLE_RANGES = _CF_RANGES + ((0x0300, 0x036F), (0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
_INVISIBLE_CHARS = frozenset(chr(c) for low, high in _INVISIBLE_RANGES for c in range(low, high + 1))
_INVISIBLE = re.compile("[" + "".join(f"{re.escape(chr(low))}-{re.escape(chr(high))}"
                                      for low, high in _INVISIBLE_RANGES) + "]")
_FOLD = {chr(c): chr(c - 0xFEE0) for c in range(0xFF01, 0xFF5F)}  # fullwidth ASCII
# Colon and equals lookalikes (small, presentation, modifier, ratio, Hebrew, Armenian,
# IPA length) and Unicode spaces, written as escapes so the source shows them.
_FOLD.update(dict.fromkeys("\ufe55\ufe13\ua789\u2236\u02f8\u05c3\u0589\u02d0", ":"))
_FOLD.update(dict.fromkeys("\ufe66\u207c\u208c\ua78a", "="))
_FOLD.update(dict.fromkeys("\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008"
                           "\u2009\u200a\u202f\u205f\u3000", " "))
_FOLD.update({chr(k): chr(v) for k, v in _CONFUSABLES.items()})
# A JSON "\\uXXXX" escape in text that is not valid JSON is read as its character.
_SPECIAL = re.compile(r"\\u([0-9A-Fa-f]{4})|" + _INVISIBLE.pattern[:-1]
                      + "".join(re.escape(ch) for ch in _FOLD) + "]")


def _detection_view(text: str):
    """``(view, where)``: the text to match on and, per view character, its ``(start,
    end)`` in ``text`` (one more entry for the end). ``where`` is None when the view is
    the text itself, as it is for ASCII text without escapes."""
    if (text.isascii() and "\\u" not in text) or not _SPECIAL.search(text):
        return text, None
    parts: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    last = 0
    for m in _SPECIAL.finditer(text):
        at, after = m.start(), m.end()
        if at > last:
            parts.append(text[last:at])
            starts.extend(range(last, at))
            ends.extend(range(last + 1, at + 1))
        ch = chr(int(m.group(1), 16)) if m.group(1) else m.group()
        if ch in _INVISIBLE_CHARS:
            pass  # dropped; a cut around it still covers it
        elif ch in _FOLD or ch.isalnum() or ch in "_-.:=":
            parts.append(_FOLD.get(ch, ch))
            starts.append(at)
            ends.append(after)
        else:  # an escape of anything else (a quote, a space) stays as written
            parts.append(text[at:after])
            starts.extend(range(at, after))
            ends.extend(range(at + 1, after + 1))
        last = after
    parts.append(text[last:])
    starts.extend(range(last, len(text) + 1))
    ends.extend(range(last + 1, len(text) + 2))
    return "".join(parts), (starts, ends)


def _splice(text: str, where, cuts) -> str:
    """Replace ``cuts`` (ascending, non-overlapping ``(start, end, replacement)`` in view
    positions) in ``text``; an invisible character inside a cut value goes with it."""
    parts, last = [], 0
    for start, end, replacement in (cuts if where is None else _in_text(where, cuts)):
        parts += [text[last:start], replacement]
        last = end
    parts.append(text[last:])
    return "".join(parts)


def _in_text(where, cuts) -> list:
    """``cuts`` in view positions moved to positions in the text."""
    starts, ends = where
    return [(starts[start], ends[end - 1] if end > start else starts[start], replacement)
            for start, end, replacement in cuts]


def _merged(cuts) -> list:
    """Cuts in text positions, ascending; overlapping cuts become one."""
    out: list = []
    for start, end, replacement in sorted(cuts, key=lambda cut: (cut[0], -cut[1])):
        if out and start < out[-1][1]:
            if end > out[-1][1]:
                out[-1] = (out[-1][0], end, out[-1][2])
            continue
        out.append((start, end, replacement))
    return out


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


def _secret_number_key(key) -> bool:
    """A number under a credential name is a credential unless the name says it is metadata."""
    if not _secret_key(key):
        return False
    if _secret_key(key, exact=True):
        return True
    # A key with spaces is observed text mapped to a count ({"snmp-server community …": 1}),
    # not a field name; its own text is redacted separately.
    return not re.search(r"\s", key) and not _NUMERIC_METADATA.search(_norm_key(key))


def _secret_pair_values(value: dict) -> bool:
    """``{"name": "password", "value": ...}``: the label names a credential, so the value is one.

    ``name`` and ``id`` usually name an object (``secret-server``), so they count only
    on an exact credential name; the other labels exist to name a field and match broadly.
    Any label that names a credential is enough (fail closed), and the label's text is
    matched on the same skeleton as field names (lookalike letters, zero-width characters).
    """
    # Every key is normalised the same way as the value-field checks, and every
    # matching label is inspected, so "Name", "NAME" and "name" in one mapping
    # cannot hide one another (review of PR #102).
    for key, named in value.items():
        label = _norm_key(key) if isinstance(key, str) else None
        if (label in _PAIR_LABELS and isinstance(named, str)
                and _secret_key(named, exact=(label in _PAIR_EXACT_LABELS))
                and not _LABEL_METADATA.search(_norm_key(named))):
            return True
    return False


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
        sep = m.group(2)
        # Every scan before a cut is bounded, so many names on one line stay linear.
        near = text.find("\n", start, start + _QUOTED_MAX)
        near = min(len(text), start + _QUOTED_MAX) if near < 0 else near
        span = None
        if norm in _HEADER_NAMES:
            # #110: "Authorization= Basic X" is a header too; when the header rule reads
            # prose after "=", or after a separator without an ASCII ":" (as on main),
            # the field-name rule below still applies.
            span = _header_span(text, start, near, norm)
            if span is None and ":" in sep and "=" not in sep and "＝" not in sep:
                continue
        if span is None:
            if not _secret_key(m.group(1)):
                continue
            span = _field_span(text, start, near, norm, sep)
            if span is None:
                continue
        cuts.append(span)
        covered = span[1]
    return cuts


def _header_span(text: str, start: int, near: int, norm: str):
    """The credential after a header name and its separator, or None for prose."""
    scheme = _AUTH_SCHEME.match(text, start, near) if norm.endswith("authorization") else None
    if scheme:
        start = scheme.end()
    words = text[start:min(near, start + 256)].split(None, 2)
    # A first word already cut ("Bearer <secret> rest", or a second pass) is still the
    # credential: the rest of the line goes with it (second review of PR #140).
    if not words or (_not_a_value(words[0]) and not words[0].startswith(SECRET)):
        return None
    # A credential: after a scheme, a cookie pair, or one token (two with a long
    # second one); "Authorization: pending review by the board" is prose.
    if not (scheme or "=" in words[0] or len(words) == 1
            or (len(words) == 2 and len(words[1]) >= 12)):
        return None
    line_end = text.find("\n", start)
    line_end = len(text) if line_end < 0 else line_end
    return start, start + len(text[start:line_end].rstrip())


def _field_span(text: str, start: int, near: int, norm: str, sep: str):
    """The value after a credential name and its separator, or None when it is not one."""
    quote = text[start:start + 1]
    # "=" or a quoted name ('"x": ...', JSON or a repr) keeps the field-name rule.
    # A bare "name: value" needs a specific credential name; a quoted value
    # also allows the exact generic names ('key: "X"', 'credential: "X"').
    if not any(ch in sep for ch in "=＝\"'") and not (
            _colon_secret_name(norm)
            or (quote in ("\"", "'") and norm in _SECRET_KEY_EXACT)):
        return None
    close = -1
    if quote in ("\"", "'"):
        close = text.find(quote, start + 1, near)
    if close > 0:
        if _not_a_value(text[start:close + 1]):
            return None
        return start + 1, close  # keep the quotes, cut what is inside
    token = _NON_SPACE.match(text, start)
    if quote in ("[", "{"):
        # #110: a list or mapping under a credential name in text that is not JSON
        # (truncated, a trailing comma, two documents) is cut whole, across lines,
        # and never short of its whole token ("password=[a]V", review of PR #140).
        limit = min(len(text), start + _QUOTED_MAX)
        end = _bracket_end(text, start, limit)
        if end == limit < len(text) and text[limit - 1] != "\n":
            # Unclosed at the bound: the cut runs to the end of that line, never into
            # the middle of a later name (second review of PR #140).
            line_end = text.find("\n", limit)
            end = len(text) if line_end < 0 else line_end
        return start, max(end, token.end() if token else end)
    end = token.end() if token else start
    value = text[start:end]
    if _not_a_value(value) or (value.isdigit() and _NUMERIC_METADATA.search(norm)):
        return None  # status words; numeric metadata such as password_length: 12
    return start, end


def _bracket_end(text: str, start: int, limit: int) -> int:
    """The end of the bracketed value at ``start``; ``limit`` when it does not close
    before it (fail closed: the rest up to the bound is cut)."""
    depth, quote, at = 0, "", start
    while at < limit:
        ch = text[at]
        if quote:
            if ch == "\\":
                at += 1
            elif ch == quote or ch == "\n":  # an apostrophe in prose does not open a string
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
            if depth == 0:
                return at + 1
        at += 1
    return limit


def _crypt_cuts(view):
    return [(m.start(), m.end(), SECRET) for m in _CRYPT.finditer(view)]


def _http_auth_cuts(view):
    return [(m.end(2), m.end(), SECRET) for m in _HTTP_AUTH.finditer(view)]


def _panos_cuts(view):
    return [(m.start(), m.end(), SECRET) for m in _PANOS_ENC.finditer(view)]


def _fortinet_cuts(view):
    return [(m.end(1), m.end(), f" {SECRET}") for m in _FORTINET_ENC.finditer(view)]


def _assignment_rule(view):
    return [(start, end, SECRET) for start, end in _assignment_cuts(view)]


def _keyword_cuts(view):
    cuts = []
    for m in _KEYWORD_VALUE.finditer(view):
        value = m.group(3)
        if value.strip("\"'").lower() in _NOT_A_VALUE or value[:1] in ("=", ":"):
            continue
        cuts.append((m.start(3), m.end(3), SECRET))
    return cuts


# Every rule reads the same text (as written and, when it differs, the detection view),
# and the cuts are merged and applied together, so no rule's cut hides a name or a value
# from another rule. A cut that ends against a name character can expose a name
# ("ENC <v>--key = V"), so then the pass is repeated on its own output, at most
# _TEXT_PASSES times; nothing else can change on a second pass (second review of PR #140).
_TEXT_RULES = (_crypt_cuts, _http_auth_cuts, _panos_cuts, _fortinet_cuts, _assignment_rule, _keyword_cuts)
_TEXT_PASSES = 3
_NAME_CHAR = re.compile(rf"[{_NAME_CHARS}]")


def _text_pass(text: str, floor: bool = False):
    """``(text, again)``: every rule's cuts applied at once; ``again`` when a cut ends
    against a name character. With ``floor`` (the first pass, on the text as served),
    every span the frozen 0.8.9 rules cut is cut too, so no rule here can return a
    credential release 0.8.9 removed (``_text_rules_089``)."""
    view, where = _detection_view(text)
    cuts = [cut for rule in _TEXT_RULES for cut in rule(text)]
    if where is not None:
        cuts += _in_text(where, [cut for rule in _TEXT_RULES for cut in rule(view)])
    if floor:
        cuts += [(start, end, SECRET) for start, end in _text_rules_089.cuts(text)]
    if not cuts:
        return text, False
    cuts = _merged(cuts)
    again = any(_NAME_CHAR.match(text, end) for _, end, _ in cuts)
    return _splice(text, None, cuts), again


# Text still changing after the last pass is withheld, never returned partly cut.
TEXT_UNFILTERABLE = "[withheld: the server sent text the bridge cannot filter safely]"


def _strip_text(text: str) -> str:
    for done in range(_TEXT_PASSES):
        text, again = _text_pass(text, floor=not done)
        if not again:
            return text
    # Still cutting against a name at the limit: one more pass must change nothing.
    return text if _text_pass(text)[0] == text else TEXT_UNFILTERABLE


# #110: a JSON text the bridge cannot project is never returned as served.
UNFILTERABLE = ("[withheld: the server sent JSON text the bridge cannot filter safely "
                "(a repeated field name, nesting too deep, or a number too long)]")
NOT_JSON = object()
UNSAFE_JSON = object()


class _RepeatedName(ValueError):
    pass


def _unique_pairs(pairs):
    """``json.loads`` keeps the last of two equal keys; a projection of that would not
    see the first value, so a document with a repeated key is not projected."""
    out = dict(pairs)
    if len(out) != len(pairs):
        raise _RepeatedName("duplicate key")
    return out


def parse_json_text(text: str):
    """JSON text parsed for filtering: the value, ``NOT_JSON`` (filter it as text) or
    ``UNSAFE_JSON`` (a repeated key at any depth, nesting past the parser's limit, a
    number it refuses: a projection could not see every value, so withhold it)."""
    try:
        return json.loads(text, object_pairs_hook=_unique_pairs)
    except json.JSONDecodeError:
        return NOT_JSON
    except (ValueError, RecursionError):
        return UNSAFE_JSON


def filter_text(text: str, exposure: "Exposure") -> str:
    """One text item of a tool result at ``exposure``: JSON is filtered as data, other
    text is secret-stripped (withheld under ``none``); unsafe JSON is withheld."""
    parsed = parse_json_text(text)
    if parsed is UNSAFE_JSON:
        return WITHHELD if exposure.level == "none" else UNFILTERABLE
    if parsed is NOT_JSON:
        return WITHHELD if exposure.level == "none" else _strip_text(text)
    projected = project(parsed, exposure)
    return text if projected == parsed else json.dumps(projected)


def _strip_string(text: str, depth: int) -> str:
    """A JSON object or array encoded as a string is projected as data; other text by syntax."""
    if len(text) <= _JSON_TEXT_MAX and _JSON_START.match(text):
        parsed = parse_json_text(text)
        if parsed is UNSAFE_JSON:
            return UNFILTERABLE
        if isinstance(parsed, (dict, list)):
            projected = strip_secrets(parsed, depth + 1)
            return text if projected == parsed else json.dumps(projected)
    return _strip_text(text)


def _schema_type(kind) -> bool:
    if isinstance(kind, list):
        return bool(kind) and all(isinstance(k, str) and k in _SCHEMA_TYPES for k in kind)
    return isinstance(kind, str) and kind in _SCHEMA_TYPES


def _credential_property_schema(item):
    """A schema descriptor under a credential-named property, reduced to fields that hold no value.

    None when anything else is present (default, const, enum, examples, nested schemas):
    the caller then redacts the whole property.
    """
    if not isinstance(item, dict) or not _schema_type(item.get("type")):
        return None
    out = {}
    for field, value in item.items():
        if field == "type":
            out[field] = list(value) if isinstance(value, list) else value
        elif field in _SCHEMA_BOUNDS and type(value) in (int, float):
            out[field] = value
        elif field in _SCHEMA_FLAGS and type(value) is bool:
            out[field] = value
        elif field in _SCHEMA_TEXT:
            out[field] = SECRET
        else:
            return None
    return out


def _kept_label(key, item, row: dict) -> bool:
    """A value under a credential name that is known not to be one (review of PR #102)."""
    return (isinstance(key, str) and _norm_key(key) == "credential" and "tool_calls" in row
            and isinstance(item, str) and _ACCOUNT_CREDENTIAL_LABEL.fullmatch(item) is not None)


def strip_secrets(value, depth: int = 0, _properties: bool = False):
    """Secret values out of any JSON-like value: by key name and by configuration syntax.

    ``_properties``: ``value`` is the ``properties`` map of a ``"type": "object"`` JSON
    Schema; a credential-named property keeps only its type, bounds and flags.
    """
    if depth > 40:
        return "[nested data withheld at depth limit]"
    if isinstance(value, str):
        return _strip_string(value, depth)
    if isinstance(value, list):
        return [strip_secrets(v, depth + 1) for v in value]
    if isinstance(value, dict):
        out = {}
        key_counts = {}
        pair_secret = _secret_pair_values(value)
        has_pair_value = any(isinstance(k, str) and _norm_key(k) in _PAIR_EXPLICIT_VALUES for k in value)
        for key, item in value.items():
            safe_key = _strip_text(key) if isinstance(key, str) else key
            if safe_key != key:
                # A neutral marker must not become a new credential field on
                # a second pass (e.g. a crypt hash used as a mapping key).
                safe_key = safe_key.replace(SECRET, "[redacted]")
            if safe_key != key:
                # Known configuration syntax can appear as a map key too.
                # Never merge distinct entries or overwrite an existing key.
                base = safe_key
                number = key_counts.get(base, 0)
                while safe_key in value or safe_key in out:
                    number += 1
                    safe_key = f"{base} [redacted key {number}]"
                key_counts[base] = number
            # A "key" field beside a value field labels a name/value pair; the pair
            # rule then decides whether the value is a credential.
            label = (has_pair_value and isinstance(key, str) and _norm_key(key) in _PAIR_LABELS)
            pair_value = pair_secret and isinstance(key, str) and _norm_key(key) in _PAIR_VALUES
            if pair_value and item not in (None, "", [], {}) and type(item) is not bool:
                out[safe_key] = SECRET
            elif (_properties and _secret_key(key)
                    and (schema := _credential_property_schema(item)) is not None):
                out[safe_key] = schema
            elif not label and not _kept_label(key, item, value) and (
                    (type(item) in (int, float) and _secret_number_key(key))
                    or (_secret_key(key) and item and isinstance(item, (str, list, dict)))):
                # A structured value must retain the secrecy of its parent key.
                # Numeric credentials are secrets too; booleans and numeric
                # metadata such as password_length remain useful.
                out[safe_key] = [SECRET for _ in item] if isinstance(item, list) else SECRET
            else:
                # Schema context only where the parent is itself an object schema.
                out[safe_key] = strip_secrets(item, depth + 1, isinstance(key, str) and key == "properties"
                                              and value.get("type") == "object")
        return out
    return value


# Keys whose short, token-shaped string values are verdicts, ids or categories.
_SUMMARY_KEYS = frozenset({
    "status", "verdict", "translation_status", "data_quality", "severity", "stage", "stage_key",
    "tool", "job_id", "configuration_id", "query_id", "source_vendor", "target_vendor", "vendor",
    "job_type", "view_mode", "view_mode_grant", "view_level_requested", "tier", "category", "risk",
    "readiness", "result", "outcome", "state", "kind", "code", "error", "decision", "level",
    "schema_version", "profile",
})
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}\Z")
WITHHELD = "[withheld at exposure level none: only verdicts, statuses, counts and ids are shown]"


def summaries_only(value, depth: int = 0, key=None):
    """The ``none`` projection: booleans, numbers, nulls and allowlisted verdict/id tokens."""
    if depth > 40:
        return None
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value if key in _SUMMARY_KEYS and _TOKEN.match(value) else _DROP
    if isinstance(value, list):
        items = [summaries_only(v, depth + 1) for v in value]
        items = [v for v in items if v is not _DROP and v != {}]
        return items if items or not value else _DROP
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            projected = summaries_only(v, depth + 1, k)
            if projected is not _DROP:
                out[k] = projected
        return out if out or not value else _DROP
    return _DROP


class _Drop:
    def __repr__(self):
        return "<dropped>"


_DROP = _Drop()


def project(value, exposure: Exposure):
    """Secrets out at every level; ``none`` also reduces to verdicts and counts."""
    value = strip_secrets(value)
    if exposure.level == "none":
        value = summaries_only(value)
        return {} if value is _DROP else value
    return value
