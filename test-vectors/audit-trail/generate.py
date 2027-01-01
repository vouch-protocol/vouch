"""
Generate the shared audit trail vectors.

Python is the source of truth. Every language that writes or reads an audit
trail (the Rust core and every SDK over it) must give the same answers.

  lines.json   an entry in, the exact line and hash out; entries a writer refuses
  trail.jsonl  every line of lines.json in order, as one file: compare byte for byte
  checks.json  a trail's text in, what a reader answers, with and without a signed
               head; and what a writer answers when the file changed under it
  signed.json  signed heads, signed exports and oversight records: built and checked

Every key comes from a fixed seed and every time is fixed, so a rerun gives no
diff. The seeds are test material only.

Run from the repo root:  python test-vectors/audit-trail/generate.py
"""

from __future__ import annotations

import argparse
import base64
import json
import re
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.accountability import audit_trail
from vouch.crypto import data_integrity, multikey

HERE = Path(__file__).resolve().parent
GENESIS = audit_trail.GENESIS_HASH
WHEN = datetime(2026, 12, 24, 9, 30, 0, tzinfo=timezone.utc)
WHEN_TEXT = "2026-12-24T09:30:00Z"
AGENT = "did:web:agent.example.com"


class Key:
    """A signer from a fixed seed, shaped like the library's Signer."""

    def __init__(self, seed: bytes) -> None:
        self.seed = seed
        self._raw_priv = Ed25519PrivateKey.from_private_bytes(seed)
        raw = self._raw_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.public_key = multikey.encode_ed25519_public(raw)
        self.did = "did:key:" + self.public_key

    def get_did(self) -> str:
        return self.did

    def verification_method_id(self) -> str:
        return data_integrity.signer_verification_method(self.did)

    def signer(self) -> Dict[str, Any]:
        """How a vector names this signer: the core's signer shape."""
        return {
            "did": self.did,
            "verificationMethod": self.verification_method_id(),
            "created": WHEN_TEXT,
            "seed": base64.b64encode(self.seed).decode("ascii"),
        }


KEEPER = Key(bytes([0x11] * 32))
STRANGER = Key(bytes([0x22] * 32))


@contextmanager
def fixed_clock() -> Iterator[None]:
    """Every time the trail module reads is WHEN."""
    saved_now, saved_build = audit_trail._now_iso, data_integrity.build_proof

    def build(credential, key, method, proof_purpose="assertionMethod", created=None):
        return saved_build(credential, key, method, proof_purpose, created or WHEN)

    audit_trail._now_iso = lambda: WHEN_TEXT
    data_integrity.build_proof = build
    try:
        yield
    finally:
        audit_trail._now_iso, data_integrity.build_proof = saved_now, saved_build


def state(entries: List[Any]) -> Dict[str, Any]:
    return {"count": len(entries), "head": entries[-1].entry_hash if entries else GENESIS}


def text_of(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def nest(levels: int, kind: str = "object") -> Any:
    """Objects (or arrays) ``levels`` deep around one number."""
    value: Any = 1
    for _ in range(levels):
        value = {"a": value} if kind == "object" else [value]
    return value


def entry(action: str, n: int, **fields: Any) -> str:
    return text_of({"timestamp": f"2026-12-24T09:00:{n:02d}Z", "action": action, **fields})


# (name, note, entry as JSON text). The texts are read with an order-keeping
# reader that tells 1 from 1.0, as Python's json.loads does.
LINE_CASES = [
    ("minimal", "Only the two members every entry has.", entry("start", 0)),
    (
        "all_fields",
        "Every member, in the line's fixed order.",
        entry(
            "charge",
            1,
            actor=AGENT,
            resource="invoices/42",
            decision="allowed",
            metadata={"amount": 1250, "currency": "EUR"},
        ),
    ),
    (
        "null_fields_left_out",
        "A member given as null is left out of the line and the hash.",
        entry("noop", 2, actor=None, resource=None, decision=None, metadata=None),
    ),
    (
        "empty_texts_kept",
        "An empty text is a value and stays.",
        text_of(
            {
                "timestamp": "2026-12-24T09:00:03Z",
                "action": "",
                "actor": "",
                "resource": "",
                "decision": "",
            }
        ),
    ),
    ("empty_metadata_kept", "An empty object stays.", entry("tag", 4, metadata={})),
    (
        "metadata_order_kept",
        "The line keeps the caller's order; the hash sorts the members.",
        entry("order", 5, metadata={"zeta": 1, "alpha": 2, "Mid": 3, "_": 4, "10": 5, "9": 6}),
    ),
    (
        "nested_order_kept",
        "Order is kept at every level.",
        entry("order", 6, metadata={"b": {"d": 1, "c": 2}, "a": [{"y": 1, "x": 2}]}),
    ),
    (
        "hash_sorts_by_utf16",
        "The hash sorts names by UTF-16 code units, so the emoji sorts before U+E000.",
        entry("sort", 7, metadata={"\ue000": 1, "\U0001f600": 2, "a": 3, "\u00e9": 4}),
    ),
    ("null_true_false", "", entry("literals", 8, metadata={"n": None, "t": True, "f": False})),
    (
        "lists",
        "",
        entry("lists", 9, metadata={"empty": [], "mixed": [1, "two", 3.5, None, True, [], {}]}),
    ),
    ("small_whole_numbers", "", entry("ints", 10, metadata={"zero": 0, "neg": -1, "one": 1})),
    (
        "minus_zero_whole",
        "-0 in the text is the whole number 0.",
        '{"timestamp": "t", "action": "z", "metadata": {"z": -0}}',
    ),
    (
        "whole_2_53",
        "Whole numbers are written exactly in the line and in the hash.",
        entry("ints", 12, metadata={"a": 9007199254740992, "b": 9007199254740993}),
    ),
    (
        "whole_64_bit_edges",
        "The largest and smallest whole numbers an entry may hold.",
        entry(
            "ints",
            13,
            metadata={
                "i64max": 9223372036854775807,
                "i64min": -9223372036854775808,
                "two63": 9223372036854775808,
                "u64max": 18446744073709551615,
            },
        ),
    ),
    (
        "float_one_point_zero",
        "The line writes 1.0, the hash writes 1.",
        entry("f", 14, metadata={"x": 1.0}),
    ),
    (
        "float_minus_zero",
        "The line writes -0.0, the hash writes 0.",
        entry("f", 15, metadata={"x": -0.0}),
    ),
    (
        "float_tenths",
        "",
        entry("f", 16, metadata={"a": 0.1, "b": 0.2, "c": 0.30000000000000004}),
    ),
    (
        "float_small",
        "Below 1e-4 the line uses an exponent of two or more digits.",
        entry("f", 17, metadata={"a": 1e-07, "b": 1e-05, "c": 0.0001, "d": 1e-06, "e": 0.00012}),
    ),
    (
        "float_large",
        "From 1e16 the line uses an exponent; the hash writes digits up to 1e21.",
        entry(
            "f",
            18,
            metadata={"a": 1e15, "b": 1e16, "c": 1e18, "d": 1e21, "e": 1e22, "f": 1.5e300},
        ),
    ),
    (
        "float_extremes",
        "",
        entry(
            "f",
            19,
            metadata={
                "min": 5e-324,
                "normal": 2.2250738585072014e-308,
                "max": 1.7976931348623157e308,
            },
        ),
    ),
    (
        "float_whole_valued",
        "A float keeps its float form even when it is whole.",
        entry(
            "f",
            20,
            metadata={"a": 9007199254740993.0, "b": 123456789012345678.0, "c": 100.0, "d": 12345.0},
        ),
    ),
    (
        "float_input_forms",
        "How the number is spelled in the input does not matter; a float is written one way.",
        '{"timestamp": "t", "action": "f", "metadata": {"a": 1E16, "b": 1e+16, "c": 10000000000000000.0, "d": 100e-2, "e": 0.5E1, "f": 1E-7}}',
    ),
    (
        "float_negative",
        "",
        entry("f", 22, metadata={"a": -2.5, "b": -1e-07, "c": -1e16, "d": -0.5}),
    ),
    (
        "text_quote_backslash_slash",
        "A slash is not escaped.",
        entry("text", 23, metadata={"t": '"quote" \\back\\ /slash/'}),
    ),
    (
        "text_short_escapes",
        "Five control characters have short escapes.",
        entry("text", 24, metadata={"t": "\b\f\n\r\t"}),
    ),
    (
        "text_control_characters",
        "The others, and DEL, are \\u00XX with lowercase hex.",
        entry("text", 25, metadata={"t": "\u0000\u0001\u001f\u007f"}),
    ),
    (
        "text_latin",
        "Every character outside ASCII is escaped in the line.",
        entry("text", 26, metadata={"t": "café naïve"}),
    ),
    ("text_line_separators", "", entry("text", 27, metadata={"t": "\u2028\u2029"})),
    (
        "text_emoji",
        "Outside the first 65,536 code points: two escapes, a surrogate pair.",
        entry("text", 28, metadata={"t": "\U0001f600 \U0001f9d1\U0001f3fd\u200d\U0001f4bb"}),
    ),
    ("text_bmp_edges", "", entry("text", 29, metadata={"t": "\uffff\ufeff\ue000"})),
    ("text_astral_edges", "", entry("text", 30, metadata={"t": "\U00010000\U0010ffff"})),
    ("text_html", "", entry("text", 31, metadata={"t": "<script>&amp;</script>"})),
    (
        "non_ascii_fields",
        "",
        entry("lire", 32, actor="did:web:agént.example", resource="файл/42", decision="許可"),
    ),
    ("non_ascii_names", "", entry("names", 33, metadata={"clé": 1, "ключ": 2, "\U0001f600": 3})),
    (
        "timestamp_with_fraction_and_offset",
        "The timestamp is text the writer gives. It is not read as a time.",
        text_of({"timestamp": "2026-12-24T14:30:00.123456+05:30", "action": "t"}),
    ),
    ("timestamp_free_text", "", text_of({"timestamp": "not a time", "action": "t"})),
    ("long_text", "", entry("long", 36, metadata={"t": "abcé\U0001f600" * 400})),
    (
        "deep_metadata_124_objects",
        "The deepest metadata a writer takes: 124 levels of objects.",
        entry("deep", 37, metadata=nest(123)),
    ),
    (
        "deep_metadata_arrays",
        "One object around 123 levels of arrays.",
        entry("deep", 38, metadata={"a": nest(123, "array")}),
    ),
    (
        "wide_metadata",
        "",
        entry("wide", 39, metadata={f"k{i:03d}": i for i in range(200, 0, -1)}),
    ),
    (
        "number_like_names",
        "",
        entry("names", 40, metadata={"1": 1, "01": 2, "1.0": 3, "-1": 4, "": 5}),
    ),
    (
        "names_with_escapes",
        "",
        entry("names", 41, metadata={'a"b': 1, "c\\d": 2, "e\nf": 3}),
    ),
    (
        "spaces_kept",
        "",
        entry("text", 42, metadata={"t": "  two spaces  ", "nbsp": "\u00a0"}),
    ),
    (
        "surrogate_escapes_in_input",
        "An escaped surrogate pair in the input is one character.",
        '{"timestamp": "t", "action": "e", "metadata": {"t": "\\ud83d\\ude00"}}',
    ),
    ("decision_only", "", entry("check", 44, decision="denied")),
    ("resource_only", "", entry("check", 45, resource="db/users")),
    (
        "mixed_nesting",
        "",
        entry("mix", 46, metadata={"a": [{"b": [1, {"c": [None, 2.5]}]}], "d": {"e": []}}),
    ),
    (
        "floats_in_lists",
        "",
        entry("f", 47, metadata={"l": [1.0, 2.5, 1e16, -0.0, 1e-07, 3]}),
    ),
    (
        "ascii_printable",
        "",
        entry("text", 48, metadata={"t": "".join(chr(c) for c in range(32, 127))}),
    ),
    ("event_name_from_recorder", "", entry("ALLOWED", 49, actor=AGENT, resource="read_file")),
]

# Entries a writer refuses, before anything is written.
REFUSED_CASES = [
    (
        "nan",
        "NaN is not a JSON number.",
        '{"timestamp": "t", "action": "x", "metadata": {"v": NaN}}',
    ),
    ("infinity", "", '{"timestamp": "t", "action": "x", "metadata": {"v": Infinity}}'),
    (
        "float_overflow",
        "1e400 has no double.",
        '{"timestamp": "t", "action": "x", "metadata": {"v": 1e400}}',
    ),
    ("lone_surrogate_value", "", '{"timestamp": "t", "action": "x", "metadata": {"v": "\\ud800"}}'),
    ("lone_surrogate_name", "", '{"timestamp": "t", "action": "x", "metadata": {"\\udc00": 1}}'),
    ("lone_surrogate_action", "", '{"timestamp": "t", "action": "\\ud800"}'),
    ("unknown_member", "", '{"timestamp": "t", "action": "x", "note": "n"}'),
    ("no_action", "", '{"timestamp": "t", "actor": "a"}'),
    ("seq_given", "The writer sets seq.", '{"timestamp": "t", "action": "x", "seq": 0}'),
    (
        "prev_hash_given",
        "The writer sets prev_hash.",
        '{"timestamp": "t", "action": "x", "prev_hash": "%s"}' % GENESIS,
    ),
    ("not_an_object", "", "[1]"),
    (
        "float_1e20",
        "RFC 8785 writes 1e20 with every digit, a whole number outside the 64-bit range.",
        '{"timestamp": "t", "action": "x", "metadata": {"v": 1e20}}',
    ),
    (
        "float_minus_2_64",
        "",
        '{"timestamp": "t", "action": "x", "metadata": {"v": [-1.8446744073709552e19]}}',
    ),
    (
        "float_not_its_digits",
        "From 2^53 up a whole float's shortest digits may not be its exact value.",
        '{"timestamp": "t", "action": "x", "metadata": {"v": {"w": 1.2345678901234567e19}}}',
    ),
]


def recorder_records() -> List[Dict[str, Any]]:
    """Flight recorder entries, as dicts, for AuditTrail.from_flight_recorder."""
    return [
        {
            "timestamp": "2026-12-24T08:00:00Z",
            "event": "SESSION_START",
            "metadata": {"session": "s1"},
        },
        {
            "timestamp": "2026-12-24T08:00:01Z",
            "event": "ALLOWED",
            "did": AGENT,
            "tool": "read_file",
            "args": {"path": "/data"},
        },
        {
            "timestamp": "2026-12-24T08:00:02Z",
            "event": "BLOCKED",
            "did": AGENT,
            "tool": "run_command",
            "reason": "DID not trusted",
            "args": {"cmd": "rm"},
        },
        {
            "timestamp": "2026-12-24T08:00:03Z",
            "event": "ERROR",
            "reason": "disk full",
            "metadata": {"code": 28},
        },
        {
            "timestamp": "2026-12-24T08:00:04Z",
            "action": "custom",
            "actor": "did:web:b.example",
            "resource": "r",
            "did": "",
        },
        {"timestamp": "2026-12-24T08:00:05Z", "event": "SESSION_END"},
    ]


def build_lines() -> Dict[str, Any]:
    trail = audit_trail.AuditTrail()
    cases = []
    for name, note, text in LINE_CASES:
        before = state(trail.entries)
        made = trail.append(**json.loads(text))
        cases.append(
            {
                "name": name,
                "note": note,
                "state": before,
                "entry": text,
                "expected": {
                    "line": audit_trail._serialise(made),
                    "entryHash": made.entry_hash,
                    "state": state(trail.entries),
                },
            }
        )
    refused = []
    for name, note, text in REFUSED_CASES:
        try:
            audit_trail.AuditTrail().append(**json.loads(text))
        except (TypeError, ValueError, UnicodeError, RecursionError):
            refused.append({"name": name, "note": note, "state": state([]), "entry": text})
        else:
            raise SystemExit(f"refused case {name}: Python wrote it")
    records = recorder_records()
    from_recorder = audit_trail.AuditTrail.from_flight_recorder(records)
    return {
        "description": (
            "Audit trail lines. Each case gives where the chain stands (state: count and head), "
            "one entry as JSON text, and the exact line a writer writes (no newline), its "
            "entry_hash and the state after it. The cases chain one after another, and "
            "trail.jsonl holds every line, each followed by a newline. Read each entry with a "
            "reader that keeps member order and tells 1 from 1.0."
        ),
        "rules": [
            "The line holds seq, timestamp, action, actor, resource, decision, metadata, prev_hash, entry_hash in that order; a member that is null or not given is left out.",
            "seq is the state's count, prev_hash the state's head (64 zeros at the start).",
            "entry_hash is the lowercase hex SHA-256 of the RFC 8785 canonical JSON of every member but entry_hash; whole numbers are written exactly.",
            "The line is JSON with ', ' between members and items and ': ' after a name, no other space.",
            "metadata keeps the caller's member order at every level.",
            'Text escapes " and \\, writes \\b \\f \\n \\r \\t, writes every other character below U+0020 and every character above U+007E as \\u with four lowercase hex digits (a surrogate pair above U+FFFF). Nothing else is escaped.',
            "A whole number is written in digits. A float is written as Python's repr writes it: the shortest digits that read back to the same double; an exponent when the decimal exponent is below -4 or 16 and above, written e-05, e+16 (sign, at least two digits); otherwise plain digits, with .0 when the value is whole.",
        ],
        "genesis": GENESIS,
        "cases": cases,
        "refused": refused,
        "fromFlightRecorder": {
            "note": (
                "AuditTrail.from_flight_recorder: action is event (else action), actor is did "
                "(else actor, when did is empty or missing), resource is tool (else resource), "
                "decision is reason, metadata and timestamp are copied, args are dropped."
            ),
            "records": text_of(records),
            "expected": {
                "lines": [audit_trail._serialise(e) for e in from_recorder.entries],
                "state": state(from_recorder.entries),
            },
        },
    }


# ---------------------------------------------------------------------------
# checks.json
# ---------------------------------------------------------------------------

BASE = [
    {"timestamp": "2026-12-24T09:00:00Z", "action": "session_start", "actor": AGENT},
    {
        "timestamp": "2026-12-24T09:00:01Z",
        "action": "charge",
        "actor": AGENT,
        "resource": "invoices/42",
        "decision": "allowed",
        "metadata": {"amount": 1250, "currency": "EUR"},
    },
    {
        "timestamp": "2026-12-24T09:00:02Z",
        "action": "refund",
        "actor": AGENT,
        "resource": "invoices/42",
        "decision": "denied",
        "metadata": {"limit": 1000.5},
    },
    {
        "timestamp": "2026-12-24T09:00:03Z",
        "action": "read",
        "actor": AGENT,
        "resource": "files/report café.pdf",
        "decision": "allowed",
    },
    {
        "timestamp": "2026-12-24T09:00:04Z",
        "action": "session_end",
        "actor": AGENT,
        "metadata": {"entries": 5},
    },
]
FORK = BASE[:3] + [
    {
        "timestamp": "2026-12-24T09:00:03Z",
        "action": "delete",
        "actor": AGENT,
        "resource": "files/report café.pdf",
        "decision": "allowed",
    },
    {"timestamp": "2026-12-24T09:00:04Z", "action": "session_end", "actor": AGENT},
]


def trail_of(entries: List[Dict[str, Any]]) -> audit_trail.AuditTrail:
    trail = audit_trail.AuditTrail()
    for e in entries:
        trail.append(**e)
    return trail


def lines_of(trail: audit_trail.AuditTrail) -> List[str]:
    return [audit_trail._serialise(e) for e in trail.entries]


def joined(lines: List[str]) -> str:
    return "".join(line + "\n" for line in lines)


def rehashed(lines: List[str]) -> List[str]:
    """The lines with every seq, prev_hash and entry_hash made right again."""
    trail = audit_trail.AuditTrail()
    for line in lines:
        d = json.loads(line)
        trail.append(
            **{
                k: d[k]
                for k in ("timestamp", "action", "actor", "resource", "decision", "metadata")
                if k in d
            }
        )
    return lines_of(trail)


def edited(line: str, **changes: Any) -> str:
    """The line with members changed (or dropped), written as the writer writes it."""
    d = json.loads(line)
    for name, value in changes.items():
        if value is _DROP:
            d.pop(name, None)
        else:
            d[name] = value
    return json.dumps(d)


def head_text(trail: audit_trail.AuditTrail, key: Key = KEEPER) -> str:
    with fixed_clock():
        return json.dumps(audit_trail.signed_head(trail, key, post_quantum=False))


_DROP = object()
head_changed = edited
_LINE = re.compile(r"^(?:appended )?line (\d+): ")


def answer(
    data: bytes,
    head: Optional[str] = None,
    public_key: Optional[str] = None,
    after: Optional[Dict[str, Any]] = None,
    must_hold: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """What Python answers for one read. See the description in checks.json."""
    out: Dict[str, Any] = {
        "ok": False,
        "malformedLine": None,
        "brokenAt": None,
        "reasons": [],
        "state": None,
        "provenCount": 0,
    }
    label = "appended line" if after is not None else "line"
    try:
        entries = audit_trail._parse_entries(data, label=label)
    except ValueError as exc:
        found = _LINE.match(str(exc))
        out["malformedLine"] = int(found.group(1)) if found else 0
        out["reasons"] = ["line_malformed:%d" % out["malformedLine"]]
        return out
    if after is not None:
        ok, broken = audit_trail._verify_continuation(entries, after["count"], after["head"])
        reached = {
            "count": after["count"] + len(entries),
            "head": entries[-1].entry_hash if entries else after["head"],
        }
    else:
        ok, broken = audit_trail.verify_entries(entries)
        reached = state(entries)
    out["brokenAt"] = broken
    if ok:
        out["state"] = reached
    if head is not None:
        out["reasons"] = audit_trail.verify_against_head(
            entries, json.loads(head), public_key, require_post_quantum=False
        )[1]
    elif not ok:
        out["reasons"] = [f"chain_broken_at_seq:{broken}"]
    elif must_hold:
        for held in must_hold:
            if len(entries) < held["count"]:
                out["reasons"].append("truncated")
            elif held["count"] and entries[held["count"] - 1].entry_hash != held["head"]:
                out["reasons"].append("head_mismatch")
    out["ok"] = not out["reasons"]
    if out["ok"] and head is not None:
        out["provenCount"] = json.loads(head)["count"]
    return out


def build_checks() -> Dict[str, Any]:
    full = trail_of(BASE)
    lines = lines_of(full)
    text = joined(lines)
    three = trail_of(BASE[:3])
    fork = lines_of(trail_of(FORK))
    head5, head3, head0 = head_text(full), head_text(three), head_text(audit_trail.AuditTrail())
    stranger5 = head_text(full, STRANGER)
    other = trail_of([{"timestamp": "t", "action": f"other{i}"} for i in range(5)])
    other_trail, other_lines = head_text(other), lines_of(other)
    key = KEEPER.public_key
    edit2 = lines[:2] + [edited(lines[2], action="refund_approved")] + lines[3:]
    reads = [
        ("empty_text", "An empty trail.", "", None),
        ("whole_trail", "", text, None),
        ("no_final_newline", "The last line may lack its newline.", text[:-1], None),
        (
            "blank_lines_skipped",
            "Empty lines are skipped, and still counted for line numbers.",
            "\n" + joined(lines[:2]) + "\n" + joined(lines[2:]) + "\n",
            None,
        ),
        (
            "cut_whole_lines_at_end",
            "Without a signed head a trail cut at the end still reads: provenCount stays 0.",
            joined(lines[:3]),
            None,
        ),
        ("torn_last_line", "A crash in the middle of the last line.", text[: len(text) - 40], None),
        ("torn_to_one_brace", "", joined(lines[:4]) + "{", None),
        ("entry_edited", "Broken at the edited entry.", joined(edit2), None),
        (
            "entry_edited_and_rehashed",
            "Every later hash redone: without a signed head this is not seen.",
            joined(rehashed(edit2)),
            None,
        ),
        ("two_swapped", "", joined([lines[0], lines[2], lines[1], lines[3], lines[4]]), None),
        ("middle_removed", "", joined(lines[:2] + lines[3:]), None),
        ("first_removed", "", joined(lines[1:]), None),
        ("line_repeated", "", joined(lines + [lines[4]]), None),
        ("second_trail_appended", "", joined(lines + lines[:2]), None),
        (
            "spacing_changed",
            "Not the exact line.",
            joined(
                lines[:2] + [json.dumps(json.loads(lines[2]), separators=(",", ":"))] + lines[3:]
            ),
            None,
        ),
        (
            "member_added",
            "",
            joined(lines[:1] + [lines[1][:-1] + ', "extra": 1}'] + lines[2:]),
            None,
        ),
        (
            "members_reordered",
            "",
            joined([json.dumps(dict(reversed(list(json.loads(lines[0]).items()))))] + lines[1:]),
            None,
        ),
        (
            "null_member_added",
            "",
            joined(
                [
                    lines[0].replace(
                        '"action": "session_start", ',
                        '"action": "session_start", "resource": null, ',
                    )
                ]
                + lines[1:]
            ),
            None,
        ),
        (
            "raw_non_ascii",
            "The writer escapes é; a raw é is not the exact line.",
            joined(lines[:3] + [lines[3].replace("\\u00e9", "\u00e9")] + lines[4:]),
            None,
        ),
        (
            "uppercase_hex_escape",
            "",
            joined(lines[:3] + [lines[3].replace("\\u00e9", "\\u00E9")] + lines[4:]),
            None,
        ),
        (
            "escaped_slash",
            "",
            joined(lines[:1] + [lines[1].replace("invoices/42", "invoices\\/42")] + lines[2:]),
            None,
        ),
        (
            "duplicate_member",
            "",
            joined([lines[0].replace('{"seq": 0, ', '{"seq": 0, "seq": 0, ')] + lines[1:]),
            None,
        ),
        (
            "float_spelled_differently",
            "1000.5 written as 1.0005e3 is not the exact line.",
            joined(lines[:2] + [lines[2].replace("1000.5", "1.0005e3")] + lines[3:]),
            None,
        ),
        (
            "whole_float_written_as_whole",
            "A line is checked against its own reading: 1000.5 is a float, but 5.0 written as 5 is the whole number 5, whose line is exact and whose hash is the same.",
            joined(
                lines_of(
                    trail_of(BASE[:1] + [{"timestamp": "t", "action": "f", "metadata": {"x": 5.0}}])
                )
            ).replace("5.0}", "5}"),
            None,
        ),
        ("byte_order_mark", "", "\ufeff" + text, None),
        ("whitespace_line", "", joined(lines[:2]) + " \n" + joined(lines[2:]), None),
        ("trailing_garbage", "", joined(lines[:1] + [lines[1] + "x"] + lines[2:]), None),
        ("line_not_object", "", joined(lines[:1] + ["[]"] + lines[1:]), None),
        ("seq_as_text", "", joined([lines[0].replace('"seq": 0', '"seq": "0"')] + lines[1:]), None),
        (
            "seq_true",
            "",
            joined(lines[:1] + [lines[1].replace('"seq": 1', '"seq": true')] + lines[2:]),
            None,
        ),
        ("seq_float", "", joined([lines[0].replace('"seq": 0', '"seq": 0.0')] + lines[1:]), None),
        (
            "timestamp_number",
            "",
            joined(
                [lines[0].replace('"timestamp": "2026-12-24T09:00:00Z"', '"timestamp": 5')]
                + lines[1:]
            ),
            None,
        ),
        (
            "metadata_list",
            "",
            joined(lines[:1] + [edited(lines[1], metadata=[1])] + lines[2:]),
            None,
        ),
        ("entry_hash_missing", "", joined([edited(lines[0], entry_hash=_DROP)] + lines[1:]), None),
        (
            "entry_hash_uppercase",
            "",
            joined(
                [edited(lines[0], entry_hash=json.loads(lines[0])["entry_hash"].upper())]
                + lines[1:]
            ),
            None,
        ),
        ("genesis_wrong", "", joined(rehashed_from(lines, "1" * 64)), None),
        ("seq_negative", "", joined([edited(lines[0], seq=-1)] + lines[1:]), None),
        ("head_full_trail", "", text, head5),
        (
            "head_then_more_entries",
            "Entries after the head are fine; only the head's count is proven.",
            text,
            head3,
        ),
        ("head_of_empty_trail_empty_text", "", "", head0),
        ("head_of_empty_trail", "", text, head0),
        ("head_cut_at_end", "", joined(lines[:3]), head5),
        ("head_file_gone", "", "", head5),
        ("head_entry_edited_and_rehashed", "", joined(rehashed(edit2)), head5),
        ("head_entry_edited", "", joined(edit2), head5),
        (
            "head_older_copy",
            "An older head passes with an older copy: keep the newest head.",
            joined(lines[:3]),
            head3,
        ),
        ("head_wrong_key", "", text, head5, STRANGER.public_key),
        (
            "head_by_another_signer",
            "A head checks under the key the caller gives: here the stranger's own.",
            text,
            stranger5,
            STRANGER.public_key,
        ),
        ("head_count_changed", "", text, head_changed(head5, count=4)),
        ("head_hash_changed", "", text, head_changed(head5, head=json.loads(head3)["head"])),
        ("head_count_raised", "", text, head_changed(head5, count=1000000)),
        ("head_no_key", "A head with no key never passes.", text, head5, None),
        ("head_key_not_a_key", "", text, head5, "zNotAKey"),
        ("head_type_missing", "", text, head_changed(head5, type=_DROP)),
        ("head_type_list", "", text, head_changed(head5, type=["VouchAuditTrailHead"])),
        ("head_type_other", "", text, head_changed(head5, type="VouchAuditTrailExport")),
        ("head_count_negative", "", text, head_changed(head5, count=-1)),
        ("head_count_true", "", text, head_changed(head5, count=True)),
        ("head_count_float", "", text, head_changed(head5, count=5.0)),
        ("head_count_text", "", text, head_changed(head5, count="5")),
        ("head_hash_missing", "", text, head_changed(head5, head=_DROP)),
        ("head_hash_number", "", text, head_changed(head5, head=5)),
        ("head_not_object", "", text, "[]"),
        ("head_forked_copy", "Two copies grew apart after entry 2.", joined(fork), head5),
        ("head_forked_copy_shorter", "", joined(fork[:4]), head5),
        ("head_of_another_trail", "", text, other_trail),
        (
            "head_with_malformed_text",
            "A line that does not read stops before the head is looked at.",
            joined(lines[:2] + ["{"]),
            head5,
        ),
        (
            "head_with_swapped_entries",
            "",
            joined([lines[0], lines[2], lines[1], lines[3], lines[4]]),
            head5,
        ),
    ]
    read_cases = []
    for item in reads:
        name, note, body, head = item[:4]
        public_key = item[4] if len(item) > 4 else (key if head is not None else None)
        read_cases.append(
            {
                "name": name,
                "note": note,
                "text": body,
                "signedHead": head,
                "publicKey": public_key,
                "expected": answer(body.encode("utf-8"), head, public_key),
            }
        )
    for name, raw in (
        ("not_utf8", text.encode("utf-8")[:10] + b"\xff" + text.encode("utf-8")[10:]),
        ("utf8_bytes_ok", text.encode("utf-8")),
    ):
        read_cases.append(
            {
                "name": name,
                "note": "Bytes, for a reader of files. malformedLine 0 means the bytes are not UTF-8 text.",
                "textB64": base64.b64encode(raw).decode("ascii"),
                "signedHead": None,
                "publicKey": None,
                "expected": answer(raw),
            }
        )

    at3, at5 = state(three.entries), state(full.entries)
    writer = [
        (
            "after_two_more",
            "Another writer added two entries after ours.",
            joined(lines[3:]),
            at3,
            None,
        ),
        ("after_nothing_new", "", "", at3, None),
        ("after_wrong_seq", "", joined(lines[2:]), at3, None),
        ("after_wrong_prev_hash", "", joined(other_lines[3:]), at3, None),
        ("after_malformed", "", joined(lines[3:4]) + "{\n", at3, None),
        ("hold_grew", "The file still holds our chain, and more.", text, None, [at3]),
        ("hold_same", "", joined(lines[:3]), None, [at3]),
        ("hold_cut", "", joined(lines[:2]), None, [at3]),
        ("hold_file_gone", "", "", None, [at5]),
        (
            "hold_rewritten",
            "Rewritten from entry 1 on, with every hash redone.",
            joined(rehashed(lines[:1] + [edited(lines[1], action="charge_more")] + lines[2:])),
            None,
            [at3],
        ),
        ("hold_forked", "", joined(fork), None, [at5]),
        ("hold_broken", "", joined(edit2), None, [at3]),
        (
            "hold_open_and_last",
            "Where it stood at open, and where we last left it.",
            text,
            None,
            [state(full.entries[:1]), at3],
        ),
    ]
    writer_cases = []
    for name, note, body, after, must_hold in writer:
        writer_cases.append(
            {
                "name": name,
                "note": note,
                "text": body,
                "after": after,
                "mustHold": must_hold,
                "expected": answer(body.encode("utf-8"), after=after, must_hold=must_hold),
            }
        )
    return {
        "description": (
            "What a reader answers for a trail's text. ok is true when every line reads, the "
            "chain holds and every reason is absent. malformedLine is the first line (counted "
            "from 1, empty lines too) that is not exactly the line a writer writes for its own "
            "reading, or 0 when the bytes are not UTF-8 text; its one reason is then "
            "line_malformed:N, and nothing else is answered. "
            "Empty lines are skipped. brokenAt is the seq of the first entry "
            "whose seq, prev_hash or entry_hash is wrong. state is where the chain stands when "
            "it holds. reasons: with a signed head, the head check's reasons; without one, "
            "chain_broken_at_seq:N when the chain breaks. provenCount is the head's count when "
            "everything passes, and 0 otherwise. Every signedHead is given as text, and "
            "publicKey is the keeper's Multikey unless a case says otherwise. Reasons come in the "
            "order given."
        ),
        "writerDescription": (
            "What a writer answers when the file changed since it last wrote. With after (the "
            "state it left the file in), text is only what was added since, and must continue "
            "that chain; malformedLine counts lines of that text. With mustHold, text is the "
            "whole file, which must verify and still hold each state: truncated when it has "
            "fewer entries, head_mismatch when the entry at that count has another hash. A "
            "writer that gets ok false writes nothing."
        ),
        "keeper": {"did": KEEPER.did, "publicKey": KEEPER.public_key},
        "stranger": {"did": STRANGER.did, "publicKey": STRANGER.public_key},
        "reads": read_cases,
        "writer": writer_cases,
    }


def rehashed_from(lines: List[str], genesis: str) -> List[str]:
    """The lines chained again from another first prev_hash."""
    out, prev = [], genesis
    for i, line in enumerate(lines):
        made = audit_trail.AuditEntry.from_dict({**json.loads(line), "seq": i, "prev_hash": prev})
        made.entry_hash = made.compute_hash()
        out.append(audit_trail._serialise(made))
        prev = made.entry_hash
    return out


# ---------------------------------------------------------------------------
# signed.json
# ---------------------------------------------------------------------------


def export_text(trail: audit_trail.AuditTrail, key: Key = KEEPER) -> str:
    with fixed_clock():
        return json.dumps(audit_trail.signed_export(trail, key, post_quantum=False))


def oversight_text(key: Key = KEEPER, **fields: Any) -> str:
    with fixed_clock():
        return json.dumps(
            audit_trail.build_human_oversight_attestation(key, post_quantum=False, **fields)
        )


def resigned(doc_text: str, key: Key = KEEPER, **changes: Any) -> str:
    """The document changed, then signed again by ``key``."""
    doc = json.loads(doc_text)
    doc.pop("proof")
    doc.update(changes)
    with fixed_clock():
        doc["proof"] = data_integrity.build_proof(doc, key._raw_priv, key.verification_method_id())
    return json.dumps(doc)


def build_signed() -> Dict[str, Any]:
    full = trail_of(BASE)
    lines = lines_of(full)
    heads = []
    for name, entries in (
        ("head_of_five", BASE),
        ("head_of_three", BASE[:3]),
        ("head_of_empty", []),
    ):
        trail = trail_of(entries)
        heads.append(
            {
                "name": name,
                "state": state(trail.entries),
                "signer": KEEPER.signer(),
                "expected": head_text(trail),
            }
        )
    exports = []
    for name, entries in (("export_of_five", BASE), ("export_of_empty", [])):
        trail = trail_of(entries)
        exports.append(
            {
                "name": name,
                "text": joined(lines_of(trail)),
                "signer": KEEPER.signer(),
                "expected": export_text(trail),
            }
        )
    good = export_text(full)
    doc = json.loads(good)
    entries = doc["entries"]
    swapped = [entries[0], entries[2], entries[1], entries[3], entries[4]]
    export_checks = [
        ("whole", "", good, KEEPER.public_key),
        ("empty", "", export_text(audit_trail.AuditTrail()), KEEPER.public_key),
        ("wrong_key", "", good, STRANGER.public_key),
        ("no_key", "", good, None),
        ("key_not_a_key", "", good, "zNotAKey"),
        (
            "entry_edited",
            "",
            json.dumps(
                {
                    **doc,
                    "entries": entries[:1]
                    + [{**entries[1], "action": "charge_more"}]
                    + entries[2:],
                }
            ),
            KEEPER.public_key,
        ),
        (
            "entry_edited_then_signed",
            "The signature holds and the chain does not.",
            resigned(
                good, entries=entries[:1] + [{**entries[1], "action": "charge_more"}] + entries[2:]
            ),
            KEEPER.public_key,
        ),
        ("head_changed", "", json.dumps({**doc, "head": GENESIS}), KEEPER.public_key),
        (
            "head_changed_then_signed",
            "",
            resigned(good, head=entries[3]["entry_hash"]),
            KEEPER.public_key,
        ),
        ("count_changed", "", json.dumps({**doc, "count": 4}), KEEPER.public_key),
        ("count_changed_then_signed", "", resigned(good, count=6), KEEPER.public_key),
        ("entries_swapped_then_signed", "", resigned(good, entries=swapped), KEEPER.public_key),
        (
            "entry_not_object_then_signed",
            "",
            resigned(good, entries=entries[:2] + ["x"] + entries[3:]),
            KEEPER.public_key,
        ),
        (
            "entry_seq_true_then_signed",
            "",
            resigned(good, entries=[{**entries[0], "seq": True}] + entries[1:]),
            KEEPER.public_key,
        ),
        (
            "entry_hash_missing_then_signed",
            "",
            resigned(
                good,
                entries=[{k: v for k, v in entries[0].items() if k != "entry_hash"}] + entries[1:],
            ),
            KEEPER.public_key,
        ),
        (
            "last_entry_dropped_then_signed",
            "A shorter export, signed again with its own count and head, is a whole export.",
            resigned(good, entries=entries[:4], count=4, head=entries[3]["entry_hash"]),
            KEEPER.public_key,
        ),
        ("entries_not_list", "", json.dumps({**doc, "entries": {}}), KEEPER.public_key),
        ("not_object", "", "[]", KEEPER.public_key),
    ]
    oversight_good = oversight_text(
        reviewer="did:web:alice.example",
        action_ref=json.loads(lines[1])["entry_hash"],
        decision="approved",
        note="Checked the invoice.",
        reviewed_at="2026-12-24T09:10:00Z",
    )
    oversight = [
        {
            "name": "with_note",
            "signer": KEEPER.signer(),
            "reviewer": "did:web:alice.example",
            "actionRef": json.loads(lines[1])["entry_hash"],
            "decision": "approved",
            "note": "Checked the invoice.",
            "reviewedAt": "2026-12-24T09:10:00Z",
            "expected": oversight_good,
        },
        {
            "name": "no_note",
            "signer": KEEPER.signer(),
            "reviewer": "did:web:bob.example",
            "actionRef": "urn:uuid:00000000-0000-4000-8000-000000000042",
            "decision": "rejected",
            "note": None,
            "reviewedAt": "2026-12-24T09:11:00Z",
            "expected": oversight_text(
                reviewer="did:web:bob.example",
                action_ref="urn:uuid:00000000-0000-4000-8000-000000000042",
                decision="rejected",
                reviewed_at="2026-12-24T09:11:00Z",
            ),
        },
    ]
    odoc = json.loads(oversight_good)
    oversight_checks = [
        ("signed", oversight_good, KEEPER.public_key),
        ("wrong_key", oversight_good, STRANGER.public_key),
        ("no_key", oversight_good, None),
        (
            "decision_changed",
            json.dumps(
                {**odoc, "credentialSubject": {**odoc["credentialSubject"], "decision": "rejected"}}
            ),
            KEEPER.public_key,
        ),
        (
            "proof_removed",
            json.dumps({k: v for k, v in odoc.items() if k != "proof"}),
            KEEPER.public_key,
        ),
    ]
    return {
        "description": (
            "Signed audit records, all Ed25519 (eddsa-jcs-2022). Builds: the signer's seed, DID, "
            "verificationMethod and time in, the document out (compare as JSON values). The "
            "head's signedAt, the export's exportedAt and every proof's created are the signer's "
            "created time. Checks: a document as text and a Multikey (or null) in, Python's "
            "answer out."
        ),
        "heads": heads,
        "exports": exports,
        "exportChecks": [
            {
                "name": n,
                "note": note,
                "document": d,
                "publicKey": k,
                "expected": _export_answer(d, k),
            }
            for n, note, d, k in export_checks
        ],
        "oversight": oversight,
        "oversightChecks": [
            {
                "name": n,
                "document": d,
                "publicKey": k,
                "expected": {
                    "ok": audit_trail.verify_human_oversight_attestation(
                        json.loads(d), k, require_post_quantum=False
                    )
                },
            }
            for n, d, k in oversight_checks
        ],
    }


def _export_answer(document: str, public_key: Optional[str]) -> Dict[str, Any]:
    ok, reasons = audit_trail.verify_export(
        json.loads(document), public_key, require_post_quantum=False
    )
    return {"ok": ok, "reasons": reasons}


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    lines = build_lines()
    files = {
        "lines.json": lines,
        "checks.json": build_checks(),
        "signed.json": build_signed(),
    }
    for name, value in files.items():
        (out / name).write_text(json.dumps(value, indent=2) + "\n", encoding="ascii")
    trail = "".join(case["expected"]["line"] + "\n" for case in lines["cases"])
    (out / "trail.jsonl").write_bytes(trail.encode("ascii"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--out", type=Path, default=HERE, help="folder to write to")
    write(parser.parse_args().out)
