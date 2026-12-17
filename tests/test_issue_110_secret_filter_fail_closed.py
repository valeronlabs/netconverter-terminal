"""#110 (frozen): the bridge's secret filter fails closed on three residual shapes.

1. A header name followed by a fullwidth or other compatibility separator
   (``Authorization： Basic <value>``): the credential after the scheme is cut, the
   scheme and the original separator stay as written.
2. A format (Cf) character inside, before or after a credential name in free text
   (``pass<U+202E>word=<value>``): the name is matched with its format characters
   removed, as a mapping key already is; the returned text keeps them.
3. Content text that is JSON the bridge cannot project safely: a repeated key at any
   depth (``{"password": "V", "password": ""}``: ``json.loads`` keeps the last value),
   nesting deep enough to raise ``RecursionError``, or a number the parser refuses.
   The original text is never returned unchanged; the item is replaced by a fixed
   marker (``none`` keeps its own marker). Malformed JSON takes the text rules, which
   now cut a bracketed value under a credential name as a whole.

Values are synthetic markers assembled at runtime. Benign text, including non-ASCII
text with the same characters, must come out unchanged.
"""
import json
import logging
import unicodedata

import httpx
import pytest

from netconverter_cli import exposure
from netconverter_cli.api import StaticCredential
from netconverter_cli.mcp_server import Bridge, apply_exposure
from netconverter_cli.remote_mcp import RemoteMCP
from tests.test_mcp import QuickServer

MARKER = "SYNTHETIC_" + "SECRET_" + "1234567890"
OTHER = "SYNTHETIC_" + "SECOND_" + "110"
SECRETS = (MARKER, OTHER)
LEVELS = ("full", "masked", "selected")


def _visible(value) -> bool:
    wire = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return any(secret in wire for secret in SECRETS)


def _text_through_bridge(text: str, level: str) -> str:
    result = apply_exposure({"content": [{"type": "text", "text": text}]}, exposure.Exposure(level))
    assert len(result["content"]) == 1
    return result["content"][0]["text"]


# -- 1. compatibility separators after header names -----------------------------

HEADER_NAMES = ["Authorization", "authorization", "Proxy-Authorization", "ＡＵＴＨＯＲＩＺＡＴＩＯＮ"]
SEPARATORS = {
    "fullwidth colon": "：",
    "small colon": "﹕",
    "vertical colon": "︓",
    "modifier colon": "꞉",
    "ratio": "∶",
    "fullwidth equals": "＝",
    "small equals": "﹦",
    "ascii equals": "=",
    "space then fullwidth colon": " ：",
    "nbsp then colon": "\u00a0:",
    "fullwidth colon then ideographic space": "：\u3000",
}
SCHEMES = ["Basic ", "Bearer ", "Digest ", "Token ", "NTLM ", "Ｂａｓｉｃ ", ""]


@pytest.mark.parametrize("scheme", SCHEMES, ids=lambda s: s.strip() or "no-scheme")
@pytest.mark.parametrize("separator", SEPARATORS.values(), ids=list(SEPARATORS))
@pytest.mark.parametrize("name", HEADER_NAMES)
def test_authorization_header_with_compatibility_separator_loses_its_credential(name, separator, scheme):
    text = f"{name}{separator} {scheme}{MARKER}"
    assert not _visible(exposure.strip_secrets(text))
    for level in LEVELS:
        assert not _visible(_text_through_bridge(text, level))


@pytest.mark.parametrize("separator", SEPARATORS.values(), ids=list(SEPARATORS))
@pytest.mark.parametrize("name", ["Cookie", "Set-Cookie", "cookie"])
def test_cookie_header_with_compatibility_separator_loses_every_pair(name, separator):
    text = f"{name}{separator} theme=dark; session={MARKER}; other={OTHER}"
    assert not _visible(exposure.strip_secrets(text))


def test_fullwidth_header_keeps_its_name_separator_and_scheme_as_written():
    # Normalisation is for detection only: the returned text is the original
    # text with the credential cut, not a normalised copy of it.
    assert exposure.strip_secrets(f"Authorization： Basic {MARKER}") == "Authorization： Basic <secret>"
    assert exposure.strip_secrets(f"ＡＵＴＨＯＲＩＺＡＴＩＯＮ﹕ Ｂａｓｉｃ {MARKER}") == \
        "ＡＵＴＨＯＲＩＺＡＴＩＯＮ﹕ Ｂａｓｉｃ <secret>"
    # After "＝" release 0.8.9 read the scheme word as the field value and cut it; the
    # 0.8.9 floor (#110, _text_rules_089) keeps every cut 0.8.9 made, so it is cut here too.
    assert exposure.strip_secrets(f"curl -H 'Authorization＝Basic {MARKER}'\nnext line") == \
        "curl -H 'Authorization＝<secret> <secret>\nnext line"


def test_header_assignment_that_reads_as_prose_still_cuts_its_first_word():
    # "=" after a header name keeps the field-name rule when the header rule reads prose.
    out = exposure.strip_secrets(f"authorization={MARKER} granted by the board")
    assert not _visible(out)


# -- 2. format characters in a credential name in free text ----------------------

FORMAT_CHARACTERS = {
    "right-to-left override": "\u202e",
    "left-to-right embedding": "\u202a",
    "left-to-right override": "\u202d",
    "first strong isolate": "\u2068",
    "pop directional isolate": "\u2069",
    "arabic letter mark": "\u061c",
    "mongolian vowel separator": "\u180e",
    "tag latin capital a": "\U000e0041",
    "inhibit symmetric swapping": "\u206a",
    "interlinear annotation anchor": "\ufff9",
    "zero-width space": "\u200b",
    "soft hyphen": "\u00ad",
    "word joiner": "\u2060",
    "byte order mark": "\ufeff",
    "zero-width joiner": "\u200d",
}
CREDENTIAL_NAMES = ["password", "client_secret", "api_key", "apiKey", "passphrase", "community",
                    "pre_shared_key", "private_key", "token", "secret"]


def _placements(name: str, mark: str) -> dict:
    half = len(name) // 2
    return {"inside": name[:half] + mark + name[half:], "before": mark + name, "after": name + mark,
            "twice": name[:2] + mark + name[2:4] + mark + name[4:], "run": name[:half] + mark * 3 + name[half:]}


@pytest.mark.parametrize("separator", ["=", ": ", " = ", "\": \"", "=\u202e"],
                         ids=["equals", "colon", "spaced-equals", "quoted-name", "mark-after-separator"])
@pytest.mark.parametrize("mark", FORMAT_CHARACTERS.values(), ids=list(FORMAT_CHARACTERS))
def test_format_character_in_a_text_name_does_not_hide_its_value(mark, separator):
    for credential in CREDENTIAL_NAMES:
        for where, name in _placements(credential, mark).items():
            text = f'"{name}{separator}{MARKER}"' if separator == "\": \"" else f"{name}{separator}{MARKER}"
            out = exposure.strip_secrets(text)
            assert not _visible(out), (credential, where, text)


@pytest.mark.parametrize("mark", FORMAT_CHARACTERS.values(), ids=list(FORMAT_CHARACTERS))
def test_format_character_in_a_configuration_keyword_does_not_hide_its_value(mark):
    for keyword in ("password", "pre-shared-key", "community", "secret", "passphrase"):
        for where, name in _placements(keyword, mark).items():
            text = f"username admin {name} {MARKER}"
            assert not _visible(exposure.strip_secrets(text)), (keyword, where)


@pytest.mark.parametrize("level", LEVELS)
def test_format_character_name_through_the_bridge(level):
    text = f"note: pass\u202eword={MARKER} and api\u2066_key: {OTHER}"
    assert not _visible(_text_through_bridge(text, level))


def test_format_characters_stay_in_the_returned_text():
    assert exposure.strip_secrets(f"pass\u202eword={MARKER}") == "pass\u202eword=<secret>"
    assert exposure.strip_secrets(f"\u2066api_key\u2069 = {MARKER} done") == "\u2066api_key\u2069 = <secret> done"


def test_name_matching_uses_the_same_skeleton_in_text_and_in_mapping_keys():
    for mark in FORMAT_CHARACTERS.values():
        name = "pass" + mark + "word"
        assert exposure.strip_secrets({name: MARKER}) == {name: exposure.SECRET}
        assert not _visible(exposure.strip_secrets(f"{name}={MARKER}"))


def test_format_character_table_matches_this_python():
    expected = {chr(c) for c in range(0x110000) if unicodedata.category(chr(c)) == "Cf"}
    assert expected <= exposure._INVISIBLE_CHARS
    assert all(exposure._INVISIBLE.fullmatch(ch) for ch in expected)


# -- 3. JSON content text the bridge cannot project ------------------------------

def _escaped(name: str) -> str:
    """A JSON key written with \\u escapes: the same key after parsing."""
    return "".join(f"\\u{ord(ch):04x}" for ch in name)


DUPLICATES = {
    "top level": '{"password":"%s","password":""}' % MARKER,
    "top level, spaced": '{"password": "%s", "password": null}' % MARKER,
    "nested object": '{"a":{"token":"%s","token":""}}' % MARKER,
    "inside an array": '{"items":[{"x":1},{"psk":"%s","psk":null}]}' % MARKER,
    "depth five": '{"a":{"b":{"c":{"d":{"secret":"%s","secret":""}}}}}' % MARKER,
    "escaped first key": '{"%s":"%s","password":""}' % (_escaped("password"), MARKER),
    "escaped second key": '{"password":"%s","%s":""}' % (MARKER, _escaped("password")),
    "credential list": '{"secret_list": ["%s", "%s"], "secret_list": []}' % (MARKER, OTHER),
    "pair labels": '{"name": "password", "value": "%s", "name": "description"}' % MARKER,
    "duplicate of a benign key": '{"note": "x", "note": "y", "psk": "%s"}' % MARKER,
    "array at top": '[{"api_key": "%s", "api_key": ""}]' % MARKER,
}


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("text", DUPLICATES.values(), ids=list(DUPLICATES))
def test_duplicate_keys_in_content_text_never_return_the_original_text(text, level):
    out = _text_through_bridge(text, level)
    assert out != text
    assert not _visible(out)
    assert out == exposure.UNFILTERABLE


@pytest.mark.parametrize("text", DUPLICATES.values(), ids=list(DUPLICATES))
def test_duplicate_keys_at_level_none_are_withheld(text):
    assert _text_through_bridge(text, "none") == exposure.WITHHELD


@pytest.mark.parametrize("text", DUPLICATES.values(), ids=list(DUPLICATES))
def test_duplicate_keys_in_a_json_string_field_are_withheld(text):
    out = exposure.strip_secrets({"note": text, "status": "ok"})
    assert not _visible(out)
    assert out == {"note": exposure.UNFILTERABLE, "status": "ok"}


def test_text_rules_alone_remove_the_simple_duplicate_but_not_every_shape():
    # Why a duplicate-key document is withheld rather than text-stripped: the text
    # rules cut a credential named in the text, but not a value whose name sits in a
    # sibling field (the pair rule needs the parsed mapping).
    assert not _visible(exposure._strip_text('{"password":"%s","password":""}' % MARKER))
    assert not _visible(exposure._strip_text(DUPLICATES["credential list"]))
    assert _visible(exposure._strip_text(DUPLICATES["pair labels"]))


def _deep(depth: int, inner: str) -> str:
    return "[" * depth + inner + "]" * depth


DEEP = {
    "deep array": _deep(20_000, '{"password":"%s"}' % MARKER),
    "deep object": '{"a":' * 20_000 + '{"token":"%s"}' % MARKER + "}" * 20_000,
    "deep and unclosed": "[" * 20_000 + '{"psk":"%s"}' % MARKER,
    "deep, secret beside it": '{"psk":"%s","nest":%s}' % (MARKER, _deep(20_000, "1")),
}


@pytest.mark.parametrize("level", (*LEVELS, "none"))
@pytest.mark.parametrize("text", DEEP.values(), ids=list(DEEP))
def test_deep_json_text_does_not_raise_and_does_not_leak(text, level, caplog, capsys):
    with pytest.raises(RecursionError):
        json.loads(text)  # the shape really is past the parser's depth
    caplog.set_level(logging.DEBUG)
    out = _text_through_bridge(text, level)
    assert not _visible(out)
    assert out == (exposure.WITHHELD if level == "none" else exposure.UNFILTERABLE)
    captured = capsys.readouterr()
    assert not _visible(caplog.text + captured.out + captured.err)


@pytest.mark.parametrize("text", DEEP.values(), ids=list(DEEP))
def test_deep_json_in_a_string_field_does_not_raise_and_does_not_leak(text):
    out = exposure.strip_secrets({"details": text})
    assert out == {"details": exposure.UNFILTERABLE}


def test_number_the_parser_refuses_is_not_a_reason_to_return_the_text():
    text = '{"secret_list": ["%s", "%s"], "n": %s}' % (MARKER, OTHER, "9" * 5000)
    with pytest.raises(ValueError):
        json.loads(text)
    for level in LEVELS:
        out = _text_through_bridge(text, level)
        assert not _visible(out)
        assert out == exposure.UNFILTERABLE


MALFORMED = {
    "truncated object": '{"password": "%s", "host": "edge-a"' % MARKER,
    "truncated list": '{"secret_list": ["%s", "%s"]' % (MARKER, OTHER),
    "trailing comma": '{"secrets": ["%s", "%s"],}' % (MARKER, OTHER),
    "nested under a credential, trailing comma": '{"password": {"current": "%s", "old": "%s"},}' % (MARKER, OTHER),
    "two documents": '{"a": 1}\n{"token": "%s"}' % MARKER,
    "single quotes": "{'password': '%s'}" % MARKER,
    "unclosed list under a credential": '{"psk": ["%s", "%s"' % (MARKER, OTHER),
}


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("text", MALFORMED.values(), ids=list(MALFORMED))
def test_malformed_json_takes_the_text_rules_and_loses_every_value(text, level):
    out = _text_through_bridge(text, level)
    assert not _visible(out)
    assert out != exposure.UNFILTERABLE  # malformed text is filtered, not withheld


ESCAPED_TEXT = {
    "one escaped letter, truncated": '{"pass%sord": "%s", ' % (_escaped("w"), MARKER),
    "every letter escaped, trailing comma": '{"%s": "%s",}' % (_escaped("password"), MARKER),
    "escaped underscore in free text": "api%skey=%s" % (_escaped("_"), MARKER),
    "escaped fullwidth colon after a header": "Authorization%s Basic %s" % (_escaped("："), MARKER),
    "escaped format character in a name": "pass%sword=%s" % (_escaped("\u202e"), MARKER),
    "escaped value": '{"password": "%s%s", ' % (_escaped("S"), MARKER),
}


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("text", ESCAPED_TEXT.values(), ids=list(ESCAPED_TEXT))
def test_json_escapes_in_text_that_is_not_json_are_read_as_their_characters(text, level):
    out = _text_through_bridge(text, level)
    assert not _visible(out)


def test_escapes_are_kept_as_written():
    text = "api%skey=%s note%s%s" % (_escaped("_"), MARKER, _escaped('"'), _escaped("x"))
    assert exposure.strip_secrets(text) == "api%skey=<secret> note%s%s" % (_escaped("_"), _escaped('"'), _escaped("x"))


@pytest.mark.parametrize("text", MALFORMED.values(), ids=list(MALFORMED))
def test_malformed_json_at_level_none_is_withheld(text):
    assert _text_through_bridge(text, "none") == exposure.WITHHELD


# -- nothing else changes ---------------------------------------------------------

BENIGN = [
    '{"job_id": "tra_0123456789abcdef", "status": "PASSED", "counts": {"rules": 12}}',
    '{"items": [{"name": "edge-a", "zone": "trust"}, {"name": "edge-b", "zone": "untrust"}]}',
    "Interface Gi0/1： up",
    "設定：完了 (status＝ok)",
    "النطاق\u200f: trust",
    "Authorization： pending review by the board",
    "👩\u200d💻 operator: jsmith",
    "[1] Interface down",
    "{} placeholders are filled in later",
    "key_chain_name: kc-1",
    "Missing key: ike-gw-1",
    "password_policy: strict",
    "password_length: 12",
    "snmp-community-acl-not-carried:acl-1",
    "zone ＝ dmz, policy ＝ allow-web",
    "ratio 3∶2 and time 10꞉30",
    "the token field is required",
    "café\u0301 menu: open",
    "",
]


@pytest.mark.parametrize("text", BENIGN)
def test_benign_text_comes_out_unchanged(text):
    assert exposure.strip_secrets(text) == text
    for level in LEVELS:
        assert _text_through_bridge(text, level) == text


def test_duplicate_free_json_text_is_still_returned_as_served():
    text = '{"data": {"psk_configured": true, "rules": [1, 2]}, "status": "ok"}'
    for level in LEVELS:
        assert _text_through_bridge(text, level) == text


# -- end to end: bridge result, exception text, logs and bridge.jsonl -------------

LEAKY_TEXTS = [DUPLICATES["top level"], DUPLICATES["nested object"], DUPLICATES["pair labels"],
               DEEP["deep array"], f"Authorization： Basic {MARKER}", f"pass\u202eword={MARKER}"]


class LeakyServer:
    """A remote MCP server whose get_report answer is one text item only."""

    def __init__(self, text: str):
        self.text = text

    def __call__(self, request):
        message = json.loads(request.content)
        if "id" not in message:
            return httpx.Response(202)
        method, params = message["method"], message.get("params") or {}
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "r"}}
        elif method == "tools/list":
            result = {"tools": [{"name": n, "description": "d", "inputSchema": {"type": "object"}}
                                for n in ("get_account", "get_report")]}
        elif params.get("name") == "get_account":
            payload = {"tool": "get_account", "success": True, "data": {"view_mode": "default"}}
            result = {"content": [{"type": "text", "text": json.dumps(payload)}], "isError": False}
        else:
            result = {"content": [{"type": "text", "text": self.text}], "isError": False}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})


@pytest.mark.parametrize("level", (*LEVELS, "none"))
@pytest.mark.parametrize("text", LEAKY_TEXTS, ids=["dup", "dup-nested", "dup-pair", "deep", "fullwidth", "cf"])
def test_bridge_call_never_shows_the_secret_anywhere(tmp_path, level, text, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    remote = RemoteMCP("https://api.example/mcp/v1/", StaticCredential("REMOTE_TOKEN"),
                       transport=httpx.MockTransport(LeakyServer(text)), view_mode=level)
    bridge = Bridge(tmp_path, "https://api.example/external/v1", StaticCredential("nck_synthetic"), remote,
                    transport=httpx.MockTransport(QuickServer()), level=level)
    result = bridge.call("get_report", {"job_id": "tra_0123456789abcdef"})
    assert not _visible(result)
    captured = capsys.readouterr()
    assert not _visible(caplog.text + captured.out + captured.err)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert not _visible(path.read_text(encoding="utf-8", errors="replace")), path.name


# -- remote_mcp reads get_account text the same way --------------------------------

def test_account_view_ignores_ambiguous_or_deep_text():
    from netconverter_cli import remote_mcp

    dup = {"content": [{"type": "text", "text": '{"data": {"view_mode": "strict", "view_mode": "default"}}'}]}
    assert remote_mcp._view_mode_of(dup) is None
    deep = {"content": [{"type": "text", "text": _deep(20_000, "1")}]}
    assert remote_mcp._view_mode_of(deep) is None
    assert remote_mcp._account_data(deep) == []


# -- review of PR #140: nothing main a650af9 cut may come out of the view intact -----
# A differential run of main against acbd97b over 2.8 million generated strings found
# two classes main cut and the view did not. The text as written is read too, and a
# bracketed value ends no earlier than its whole token.

# Main read the name after an invisible character that is not a name character as its
# own word ("x<U+202E>key" -> "key"); the view joins it to the word before ("xkey").
# For a configuration keyword ("x<ZWSP>auth-key V") any invisible character ended the
# word before it. Every case below was cut on main.
_NOT_NAME_CHARS = ("‮", "⁦", "؜", "́", "️", "\U000e0041")
SPLIT_FROM_PREVIOUS_WORD = {
    f"{name} after {unicodedata.name(ch, hex(ord(ch)))}": f"x{ch}{name}{sep}{MARKER}"
    for name, sep, chars in (
        ("key", "=", _NOT_NAME_CHARS), ("credential", "=", _NOT_NAME_CHARS), ("pwd", ": ", _NOT_NAME_CHARS),
        ("cookie", "=", _NOT_NAME_CHARS), ("AUTHORIZATION", "=", _NOT_NAME_CHARS),
        ("Authorization", ": Basic ", _NOT_NAME_CHARS),
        ("auth-key", " ", _NOT_NAME_CHARS + ("​", "­")),
        ("password", " ", _NOT_NAME_CHARS + ("​", "­")),
        ("community", " ", _NOT_NAME_CHARS + ("​", "­")))
    for ch in chars
}


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("text", SPLIT_FROM_PREVIOUS_WORD.values(), ids=list(SPLIT_FROM_PREVIOUS_WORD))
def test_a_name_split_from_the_word_before_it_is_still_cut(text, level):
    assert not _visible(exposure.strip_secrets(text))
    out = _text_through_bridge(text, level)
    assert not _visible(out)
    assert out.startswith(text[:2])  # the word and the invisible character stay as written


BRACKET_THEN_MORE = {
    "list then tail": f"password=[a]{MARKER}",
    "mapping then tail": f"api_key = {{a}}{MARKER}",
    "empty list then tail": f"token=[]{MARKER}",
    "empty mapping then tail": f"secret：{{}}{MARKER}",
    "numbers then tail": f"--client-secret=[1,2]{MARKER} next",
}


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("text", BRACKET_THEN_MORE.values(), ids=list(BRACKET_THEN_MORE))
def test_a_bracketed_value_is_cut_to_the_end_of_its_token(text, level):
    assert not _visible(exposure.strip_secrets(text))
    assert not _visible(_text_through_bridge(text, level))


def test_text_after_a_split_name_or_a_bracketed_value_stays():
    assert exposure.strip_secrets(f"x‮key={MARKER} zone inside") == f"x‮key={exposure.SECRET} zone inside"
    assert exposure.strip_secrets(f"password=[a]{MARKER} zone inside") == f"password={exposure.SECRET} zone inside"


# A header name with a fullwidth "=" whose value reads as prose to the header rule
# still gets the field rule (main did), also when the view joins it to the word before.
FULLWIDTH_EQUALS_HEADER = {
    "set-cookie": f"xset－cookie＝ {MARKER} and more words",
    "authorization": f"x－Authorization＝ {MARKER} is the value here",
    "cookies": f"x－cookies ＝ {MARKER} two words",
}


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("text", FULLWIDTH_EQUALS_HEADER.values(), ids=list(FULLWIDTH_EQUALS_HEADER))
def test_a_header_name_with_fullwidth_equals_keeps_the_field_rule(text, level):
    assert not _visible(exposure.strip_secrets(text))
    assert not _visible(_text_through_bridge(text, level))


# -- review of PR #140: a client line nested past the parser is a parse error ---------
# Both stdin readers caught only ValueError; a deep line raised RecursionError and the
# process stopped. It is now answered with -32700 and the next message is served.

def _deep_then_ping() -> str:
    return _deep(100_000, "1") + "\n" + json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}) + "\n"


def _replies(out) -> list:
    return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]


def test_bridge_answers_a_too_deep_client_line_with_a_parse_error(tmp_path):
    import io

    from netconverter_cli.mcp_server import StdioServer

    remote = RemoteMCP("https://api.example/mcp/v1/", StaticCredential("REMOTE_TOKEN"),
                       transport=httpx.MockTransport(LeakyServer("x")), view_mode="full")
    bridge = Bridge(tmp_path, "https://api.example/external/v1", StaticCredential("nck_synthetic"), remote,
                    transport=httpx.MockTransport(QuickServer()), level="full")
    out = io.StringIO()
    StdioServer(bridge).serve(io.StringIO(_deep_then_ping()), out)
    replies = _replies(out)
    assert replies[0]["error"]["code"] == -32700
    assert replies[-1]["id"] == 7 and "result" in replies[-1]


def test_unlicensed_bridge_answers_a_too_deep_client_line_with_a_parse_error():
    import io

    from netconverter_cli import license

    out = io.StringIO()
    license.serve_blocked_mcp(io.StringIO(_deep_then_ping()), out)
    replies = _replies(out)
    assert replies[0]["error"]["code"] == -32700
    assert replies[-1]["id"] == 7


# -- second review of PR #140: one rule's cut never hides another rule's credential ----
# Each case below is cut on main (a650af9). At 748255c the rules ran one after another
# on spliced text, and a cut that main did not make (on the detection view, or a list
# cut at its 4,096-character bound) could end inside a later name or leave "<secret>"
# where the header rule expects the credential; the header rule also skipped the field
# rule after a compatibility colon, which main applied.

def _bound_split(offset: int) -> str:
    return "password=[" + "x" * (4095 - offset) + " password=" + MARKER + " tail"


def _bound_split_keyword(offset: int) -> str:
    return "token={" + "y" * (4095 - offset) + "\nenable secret " + MARKER + "\n"


SECOND_REVIEW = {
    **{f"list bound splits a later name {n}": _bound_split(n) for n in range(2, 11)},
    **{f"list bound splits a later keyword {n}": _bound_split_keyword(n) for n in range(9, 12)},
    "fullwidth colon, quoted value with a space": "Set-Cookie：\"" + MARKER + " with space\"",
    "fullwidth colon, quoted authorization": "Authorization：\"" + MARKER + " with space\"",
    "fullwidth colon, line separator after": "Cookie：'" + MARKER + "' more words follow here",
    "bearer read only on the view, then more": "Authorization: Bearer AAAAAAAA​BBBBBBBBBB " + MARKER,
    "fullwidth bearer token, then more": "Authorization: Bearer ＡＡＡＡＡＡＡＡＢＢＢＢＢＢＢＢＢ " + MARKER,
    "bearer on the view runs into a name": "Bearer aB0-0aBB_0⁦xx--x-api-key: " + MARKER + ";tail",
    "a cut exposes the next name": "set password ENC QZ73494kw--key = " + MARKER + " ",
}


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("text", SECOND_REVIEW.values(), ids=list(SECOND_REVIEW))
def test_no_cut_hides_a_credential_main_cut(text, level):
    assert not _visible(_text_through_bridge(text, level))


def test_text_after_an_unclosed_list_line_stays():
    text = "password=[" + "x " * 2100 + "\nInterface Gi0/1 up\n"
    out = exposure._strip_text(text)
    assert out.endswith("\nInterface Gi0/1 up\n") and "x x" not in out


# -- second review of PR #140: passes that do not settle fail closed ------------------
# A pass repeats only when a cut ends against a name character, at most _TEXT_PASSES
# times. Random search (400,000 strings) needed at most 3 passes, but no proof bounds
# it, so text still changing after the last pass is withheld, never returned partly cut.

# Fullwidth "ＥＮＣ" is read only on the detection view; with ASCII "ENC" the 0.8.9 floor
# (#110, _text_rules_089) already cuts the whole line on the first pass.
TWO_PASS = "set password ＥＮＣ QZ73494kw--key = " + MARKER + " "
THREE_PASS = ("é'ENC ＥＮＣ ​key.Ｂｅａｒｅｒ =‮xＥＮＣ =password‮=[$1$ -AQ==-ＥＮＣ ENC VENC ]key-​")


def test_text_that_has_not_settled_at_the_pass_limit_is_withheld(monkeypatch):
    monkeypatch.setattr(exposure, "_TEXT_PASSES", 1)
    out = exposure._strip_text(TWO_PASS)
    assert not _visible(out)
    assert out == exposure.TEXT_UNFILTERABLE


def test_text_that_settles_within_the_pass_limit_is_returned_filtered():
    assert exposure._strip_text(TWO_PASS) == "set password <secret> <secret>--key = <secret> "
    out = exposure._strip_text(THREE_PASS)
    assert out != exposure.TEXT_UNFILTERABLE and "<secret>" in out
