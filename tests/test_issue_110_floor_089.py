"""#110 (frozen): the text filter never returns a credential release 0.8.9 removed.

``netconverter_cli._text_rules_089`` is the 0.8.9 text pipeline copied verbatim, plus
``cuts``: the spans of the original text that pipeline replaces, tracked through its
six sequential steps. ``exposure._strip_text`` cuts every one of those spans on its
first pass, so its output keeps only original text that 0.8.9 kept as well.

Three independent fuzzers found inputs where the rewritten rules returned a value 0.8.9
cut (the last one, finding 6 of the second review of PR #140, is pinned below). These
tests check the span tracking against the verbatim function on a fixed corpus, that
the floor reaches the bridge, and that the frozen rules are not edited.

Values are synthetic markers assembled at runtime.
"""
import hashlib
import json
import random
import re
from pathlib import Path

import pytest

from netconverter_cli import _text_rules_089 as floor
from netconverter_cli import exposure
from netconverter_cli.mcp_server import apply_exposure
from tests import (test_issue_51_generic_credentials, test_issue_51_residual_leak_shapes,
                   test_issue_51_response_secrets, test_issue_110_secret_filter_fail_closed)

SECRET = "<secret>"
V1 = "QZ" + "00001"
V2 = "QZ" + "00002"
MARKERS = re.compile(r"QZ\d{5}|SYNTHETIC_[A-Z0-9_]+")

# Finding 6 of the second review of PR #140 (seed 9204 of its fuzzer): 0.8.9 left the
# API-key name unread, its PAN-OS rule stopped before the fullwidth "Ｃ", and so the
# cookie name was read and V2 was cut. The rewritten rules read the API-key name and
# cut its whole token, glued cookie name included, so V2 lost its name and stayed.
FINDING_6 = ("x​\U000e0100ap‮i᠎_k؜ey:=-AQ==" + V1
             + "AAAAxＣoｏkｉｅ\t=\t\"" + V2 + "\"")
FINDING_6_IN_CONTEXT = ("́access_token==\"esc\\\"QZ05757\\\"q\"\n名前：値\n\n"
                        "x​\U000e0100ap‮i᠎_k؜ey:=-AQ==QZ05759AAAAxＣoｏk"
                        "ｉｅ\t=\t\\u0022QZ05760\\u0022\n\n")


def _rendered(text: str, spans) -> str:
    parts, last = [], 0
    for start, end in spans:
        parts += [text[last:start], SECRET]
        last = end
    parts.append(text[last:])
    return "".join(parts)


def _kept_runs(text: str, spans):
    last = 0
    for start, end in spans:
        yield text[last:start]
        last = end
    yield text[last:]


def _strings(value, out):
    if isinstance(value, str):
        out.add(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            _strings(key, out)
            _strings(item, out)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _strings(item, out)


def _test_corpus() -> list[str]:
    """Every string held at module level by the #110 and #51 tests."""
    out: set[str] = set()
    for module in (test_issue_110_secret_filter_fail_closed, test_issue_51_generic_credentials,
                   test_issue_51_residual_leak_shapes, test_issue_51_response_secrets):
        for name, value in vars(module).items():
            if not name.startswith("_") or name.startswith("_NOT_NAME"):
                _strings(value, out)
    return sorted(out)


INVISIBLE = ["​", "‍", "⁠", "﻿", "­", "‮", "⁦", "؜", "᠎",
             "\U000e0041", "́", "️", "\U000e0100"]
SPACES = [" ", "\t", " ", "　", "  ", " \t", "\n", "\t\t"]
SEPARATORS = ["=", ": ", ":", " = ", "\t=\t", "：", "＝", ":=", "=>", "==", "\": \"", "' : '", " :"]
NAMES = ["password", "passwd", "secret", "api_key", "apiKey", "token", "access_token", "Authorization",
         "Proxy-Authorization", "Cookie", "Set-Cookie", "pre-shared-key", "psk", "community", "auth-key",
         "private_key", "client_secret", "key", "pwd", "credential", "x-api-key", "session_token", "ENC",
         "bearer", "Bearer", "passphrase", "md5-key", "key-string"]
KEYWORDS = ["enable secret 5 {v}", "enable password {v}", "username admin password 0 {v}", "set password {v}",
            "set psksecret ENC {v}", "pre-shared-key {v}", "snmp-server community {v} RO", "key-string {v}",
            "authentication-key {v}", "set password ENC{s}{v}", "md5-key 1 {v}", "secret {v}",
            "passphrase \"{v}\"", "community '{v}'", "Authorization: Bearer {v}", "Bearer{s}{v}"]
BENIGN_WORDS = ["interface Gi0/1", "zone trust", "the password is required", "token expired",
                "Missing key: ike-gw-1", "description \"secret garden\"", "名前：値", "END",
                "a END", "set ENC", "value", "<secret>", "status: ok", "x", "--", "\"", "'", "[", "]", "{", "}"]


def _generated(seed: int, count: int) -> list[str]:
    """Texts that chain the six 0.8.9 steps: each value is something an earlier step
    cuts (a crypt hash, a bearer token, a PAN-OS or Fortinet blob) or holds ``<secret>``
    or text that also occurs inside it, so the steps see one another's markers."""
    rnd = random.Random(seed)
    serial = [0]

    def mark():
        serial[0] += 1
        return f"QZ{serial[0]:05d}"

    def value():
        m = mark()
        return rnd.choice([
            m, m + "abcDEF123", f"\"{m} with space\"", f"'{m}x'", f"$6$salt${m}", f"$1$ab${m}",
            f"-AQ=={m}AAAA", f"ENC{rnd.choice(SPACES)}{m}AAAAAAAA", f"Bearer{rnd.choice(SPACES)}{m}AAAAAAAAAAAAAAAA",
            f"<secret>{m}", f"{m}<secret>", f"\"a {m}\" {m}", f"[{m}a, {m}b]", f"{m},tail", f"{m};x",
            f"{m}{rnd.choice(INVISIBLE)}zz", "ＡＢ" + m, f"\"{m} END\" END", f"{m}=", f"={m}",
        ])

    def name():
        n = rnd.choice(NAMES)
        if rnd.random() < 0.25:
            n = "".join(ch + (rnd.choice(INVISIBLE) if rnd.random() < 0.2 else "") for ch in n)
        if rnd.random() < 0.1:
            n = "".join(chr(ord(ch) + 0xFEE0) if "!" <= ch <= "~" and rnd.random() < 0.5 else ch for ch in n)
        return rnd.choice(["", "", "--", "x", "\"", "set ", "-AQ==AA", "ENC ", rnd.choice(INVISIBLE)]) + n

    def piece():
        r = rnd.random()
        if r < 0.45:
            return name() + rnd.choice(SEPARATORS) + value()
        if r < 0.75:
            return rnd.choice(KEYWORDS).format(v=value(), s=rnd.choice(SPACES))
        return rnd.choice(BENIGN_WORDS)

    joins = ["\n", " ", "\t", ", ", "; ", "", "\r\n", " | "]
    return ["".join(piece() + rnd.choice(joins) for _ in range(rnd.randint(1, 6))) for _ in range(count)]


HAND_PICKED = [
    FINDING_6,
    FINDING_6_IN_CONTEXT,
    "password=\"a END\" END",                         # a kept run that also occurs inside the cut value
    f"password=\"{V1} END\" END {V2}",
    f"password={SECRET}{V1} token: <secret> {V2}",    # values that hold the literal marker text
    f"password=\"<secret>\" key=<secret>{V1}",
    f"secret {SECRET} password {V1}",
    f"set password ENC\t\t{V1}AAAAAAAA",              # 0.8.9 rewrote the whitespace after ENC
    f"set password ENC {V1}AAAAAAAA--key = {V2}",
    f"Authorization: Bearer {V1}AAAAAAAAAAAAAAAA {V2}",
    f"enable secret 5 $1$ab${V1} password {V2}",
    f"x-api-key: -AQ=={V1}AAAA password={V2}",
    f"Cookie: a=1; session={V1}; csrftoken={V2}",
]
CORPUS = HAND_PICKED + _test_corpus() + _generated(seed=110089, count=4000)


def test_corpus_has_the_shapes_it_is_meant_to_have():
    assert len(CORPUS) > 4500
    assert sum(1 for text in CORPUS if MARKERS.search(text)) > 3500
    assert sum(1 for text in CORPUS if floor.strip_text(text) != text) > 3500


def test_the_tracked_steps_build_exactly_the_0_8_9_output():
    for text in CORPUS:
        assert floor._tracked(text)[0] == floor.strip_text(text), repr(text)


def test_the_tracked_spans_rebuild_the_0_8_9_output_from_the_original_text():
    """Each replacement left in the 0.8.9 output, put back over its span of the original,
    gives the 0.8.9 output exactly: the spans are where 0.8.9 cut, not a guess."""
    for text in CORPUS:
        out, segments = floor._tracked(text)
        parts, last = [], 0
        for start, end, o_start, o_end in segments:
            assert last <= o_start <= o_end, repr(text)
            parts += [text[last:o_start], out[start:end]]
            last = o_end
        parts.append(text[last:])
        assert "".join(parts) == out, repr(text)


def test_an_edit_that_starts_or_ends_inside_an_earlier_marker_covers_what_it_replaced(monkeypatch):
    # No 0.8.9 step does this today; the tracking still maps such an edit to the whole
    # original span of the marker it touches.
    steps = (lambda text: [(2, 6, SECRET)] if text == "ab0123cdef" else [],
             lambda text: [(5, 10, SECRET), (11, 12, SECRET)] if text == "ab<secret>cdef" else [],
             lambda text: [(1, 3, SECRET)] if text.startswith("ab<se") else [])
    monkeypatch.setattr(floor, "_STEPS", steps)
    out, segments = floor._tracked("ab0123cdef")
    assert out == "a<secret>se<secret>c<secret>ef"
    assert floor.cuts("ab0123cdef") == [(1, 2), (2, 6), (7, 8)]  # "b", "0123", "d"
    parts, last = [], 0
    for start, end, o_start, o_end in segments:
        parts += ["ab0123cdef"[last:o_start], out[start:end]]
        last = o_end
    assert "".join(parts) + "ab0123cdef"[last:] == out


def test_cuts_are_sorted_spans_of_the_original_text():
    for text in CORPUS:
        last = 0
        for start, end in floor.cuts(text):
            assert last <= start < end <= len(text), repr(text)
            last = end


def test_text_kept_by_the_spans_is_text_0_8_9_kept():
    for text in CORPUS:
        verbatim = floor.strip_text(text)
        for run in _kept_runs(text, floor.cuts(text)):
            assert run in verbatim, (text, run)
        for marker in set(MARKERS.findall(text)):
            if marker not in verbatim:
                assert marker not in _rendered(text, floor.cuts(text)), (text, marker)


def test_no_credential_0_8_9_removed_comes_back_from_the_bridge_filter():
    for text in CORPUS:
        verbatim = floor.strip_text(text)
        gone = {marker for marker in MARKERS.findall(text) if marker not in verbatim}
        if not gone:
            continue
        outputs = [exposure._strip_text(text), exposure.strip_secrets(text)]
        if exposure.parse_json_text(text) is exposure.NOT_JSON:
            outputs.append(exposure.filter_text(text, exposure.Exposure("full")))
        for output in outputs:
            assert not gone & set(MARKERS.findall(output)), (text, output)


def test_the_ambiguous_alignment_shape_cuts_the_value_and_keeps_the_rest():
    text = "password=\"a END\" END"
    assert floor.strip_text(text) == "password=\"<secret>\" END"
    assert floor.cuts(text) == [(10, 15)]
    assert exposure._strip_text(text) == "password=\"<secret>\" END"


def test_a_value_holding_the_marker_text_is_cut_with_its_marker():
    text = f"password={SECRET}{V1} next"
    assert floor.cuts(text) == [(9, 9 + len(SECRET) + len(V1))]
    assert V1 not in exposure._strip_text(text)


@pytest.mark.parametrize("level", ("full", "masked", "selected"))
def test_finding_6_does_not_return_the_cookie_value(level):
    assert V2 not in floor.strip_text(FINDING_6)
    assert V2 not in exposure._strip_text(FINDING_6)
    assert V2 not in exposure.strip_secrets(FINDING_6)
    result = apply_exposure({"content": [{"type": "text", "text": FINDING_6}]}, exposure.Exposure(level))
    assert V2 not in json.dumps(result, ensure_ascii=False)
    assert "QZ05760" not in exposure._strip_text(FINDING_6_IN_CONTEXT)


BENIGN = test_issue_110_secret_filter_fail_closed.BENIGN + [
    "interface GigabitEthernet0/1\n description uplink to core\n ip address 192.0.2.1 255.255.255.0",
    "router ospf 1\n passive-interface default\n! password policy is enforced",
    "the token field is required; secret is not set",
    "set ENC", "Bearer token authentication", "a END", "名前：値、設定",
]


@pytest.mark.parametrize("text", BENIGN)
def test_text_with_no_credential_comes_back_byte_identical(text):
    assert floor.cuts(text) == []
    assert exposure._strip_text(text) == text
    assert exposure.strip_secrets(text) == text


def test_the_floor_is_applied_on_the_first_pass_only(monkeypatch):
    seen = []
    real = floor.cuts
    monkeypatch.setattr(floor, "cuts", lambda text: seen.append(text) or real(text))
    text = f"set password ENC {V1}AAAAAAAA--key = {V2}"
    exposure._strip_text(text)
    assert seen == [text]


# -- the frozen rules stay frozen ----------------------------------------------------

FROZEN_BEGIN = "# ---- frozen: release 0.8.9 (a650af9) exposure.py text rules, verbatim. Do not edit. ----\n"
FROZEN_END = "# ---- end of the frozen 0.8.9 rules ----\n"
FROZEN_SHA256 = "db1a190752b32e08fdeef5301da89f56e513835911a47da3d12ff00a936ab12e"


def test_the_copied_0_8_9_rules_are_unchanged():
    source = Path(floor.__file__).read_text(encoding="utf-8")
    assert source.count(FROZEN_BEGIN) == 1 and source.count(FROZEN_END) == 1
    block = source.split(FROZEN_BEGIN, 1)[1].split(FROZEN_END, 1)[0]
    digest = hashlib.sha256(block.rstrip("\n").encode("utf-8")).hexdigest()
    assert digest == FROZEN_SHA256, (
        "the frozen 0.8.9 text rules in _text_rules_089.py were edited. They are the floor that "
        "keeps every credential release 0.8.9 removed out of the bridge's output; change detection "
        "in exposure.py instead and restore the copy from a650af9.")
