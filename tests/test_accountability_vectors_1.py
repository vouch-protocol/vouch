"""Python runs the shared audit trail, public log and flight recorder vectors.

The other languages run the same files. Here every answer is worked out again
through the library's own calls, the generators must write the same bytes,
and random entries and trees must follow the rules the vectors state.
"""

import base64
import hashlib
import importlib.util
import json
import os
import random
import re
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch._corecall import _first_wide_int
from vouch.accountability import audit_trail as at
from vouch.accountability import flight_recorder as fr
from vouch.accountability import transparency as tl
from vouch.crypto import data_integrity, jcs
from vouch.crypto.merkle import MerkleTree

VECTORS = Path(__file__).resolve().parent.parent / "test-vectors"


def _load(folder: str, name: str):
    return json.loads((VECTORS / folder / name).read_text(encoding="ascii"))


LINES = _load("audit-trail", "lines.json")
CHECKS = _load("audit-trail", "checks.json")
SIGNED = _load("audit-trail", "signed.json")
LOG = _load("transparency", "vector.json")
RECORDER = _load("flight-recorder", "lines.json")


def _generator(folder: str):
    spec = importlib.util.spec_from_file_location(
        "gen_" + folder.replace("-", "_"), VECTORS / folder / "generate.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("folder", ["audit-trail", "transparency", "flight-recorder"])
def test_generator_writes_the_same_files(folder, tmp_path):
    _generator(folder).write(tmp_path)
    written = sorted(p.name for p in tmp_path.iterdir())
    assert written
    for name in written:
        assert (tmp_path / name).read_bytes() == (VECTORS / folder / name).read_bytes(), name


def test_deliberation_generator_writes_the_same_vector():
    """The deliberation vector is the text its generator builds, byte for byte."""
    from vouch.profiles.reasoning import deliberation

    if not hasattr(deliberation, "REQUIRE_WITNESS_BY_DEFAULT"):
        pytest.skip("the deliberation vector is built by the checker that needs a witness")
    built = json.dumps(_generator("deliberation").build(), indent=2) + "\n"
    assert built.encode("utf-8") == (VECTORS / "deliberation" / "vector.json").read_bytes()


# ---------------------------------------------------------------------------
# Lines
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", LINES["cases"], ids=lambda c: c["name"])
def test_line(case):
    entry = at.AuditEntry(
        seq=case["state"]["count"], prev_hash=case["state"]["head"], **json.loads(case["entry"])
    )
    entry.entry_hash = entry.compute_hash()
    want = case["expected"]
    assert at._serialise(entry) == want["line"]
    assert entry.entry_hash == want["entryHash"]
    assert hashlib.sha256(jcs.canonicalize(entry.content())).hexdigest() == want["entryHash"]
    assert want["state"] == {"count": case["state"]["count"] + 1, "head": want["entryHash"]}
    assert at._parse_line(want["line"]).to_dict() == entry.to_dict()
    assert want["line"] == _py_line(json.loads(want["line"]))


def test_lines_chain_into_the_trail_file(tmp_path):
    path = str(tmp_path / "trail.jsonl")
    trail = at.AuditTrail(path)
    for case in LINES["cases"]:
        assert {"count": len(trail), "head": trail.head} == case["state"]
        trail.append(**json.loads(case["entry"]))
    assert Path(path).read_bytes() == (VECTORS / "audit-trail" / "trail.jsonl").read_bytes()
    again = at.AuditTrail(path)
    assert (len(again), again.head) == (len(trail), trail.head)


@pytest.mark.parametrize("case", LINES["refused"], ids=lambda c: c["name"])
def test_refused_entry_writes_nothing(case, tmp_path):
    path = tmp_path / "trail.jsonl"
    trail = at.AuditTrail(str(path))
    trail.append("first", timestamp="2026-12-24T09:00:00Z")
    before = path.read_bytes()
    with pytest.raises((TypeError, ValueError, UnicodeError)):
        trail.append(**json.loads(case["entry"]))
    assert path.read_bytes() == before
    assert len(trail) == 1


def test_from_flight_recorder():
    case = LINES["fromFlightRecorder"]
    trail = at.AuditTrail.from_flight_recorder(json.loads(case["records"]))
    assert [at._serialise(e) for e in trail.entries] == case["expected"]["lines"]
    assert {"count": len(trail), "head": trail.head} == case["expected"]["state"]


# ---------------------------------------------------------------------------
# Reading a trail
# ---------------------------------------------------------------------------


def _bytes(case) -> bytes:
    if "textB64" in case:
        return base64.b64decode(case["textB64"])
    return case["text"].encode("utf-8")


@pytest.mark.parametrize("case", CHECKS["reads"], ids=lambda c: c["name"])
def test_read(case, tmp_path):
    want = case["expected"]
    data = _bytes(case)
    head = json.loads(case["signedHead"]) if case["signedHead"] is not None else None
    # The fields, from the library's own parts.
    try:
        entries = at._parse_entries(data)
    except ValueError as exc:
        found = re.match(r"line (\d+): ", str(exc))
        assert want["malformedLine"] == (int(found.group(1)) if found else 0)
        assert (want["ok"], want["brokenAt"], want["state"], want["reasons"]) == (
            False,
            None,
            None,
            ["line_malformed:%d" % want["malformedLine"]],
        )
    else:
        assert want["malformedLine"] is None
        ok, broken = at.verify_entries(entries)
        assert want["brokenAt"] == broken
        if ok:
            last = entries[-1].entry_hash if entries else at.GENESIS_HASH
            assert want["state"] == {"count": len(entries), "head": last}
        else:
            assert want["state"] is None
        if head is not None:
            assert want["reasons"] == at.verify_against_head(entries, head, case["publicKey"])[1]
        else:
            assert want["reasons"] == ([] if ok else [f"chain_broken_at_seq:{broken}"])
    assert want["ok"] == (want["malformedLine"] is None and not want["reasons"])
    assert want["provenCount"] == (head["count"] if want["ok"] and head is not None else 0)
    # The same answer from opening the file.
    path = tmp_path / "trail.jsonl"
    path.write_bytes(data)
    if want["ok"]:
        trail = at.AuditTrail(str(path), head=head, head_public_key=case["publicKey"])
        assert {"count": len(trail), "head": trail.head} == want["state"]
    else:
        with pytest.raises(ValueError):
            at.AuditTrail(str(path), head=head, head_public_key=case["publicKey"])


def _base_writer(path, count, opened=0):
    """A writer that wrote the first ``count`` base entries, after another wrote ``opened``."""
    base = _generator("audit-trail").BASE
    if opened:
        other = at.AuditTrail(str(path))
        for e in base[:opened]:
            other.append(**e)
    writer = at.AuditTrail(str(path))
    for e in base[opened:count]:
        writer.append(**e)
    return writer


@pytest.mark.parametrize("case", CHECKS["writer"], ids=lambda c: c["name"])
def test_writer(case, tmp_path):
    want = case["expected"]
    path = tmp_path / "trail.jsonl"
    if case["after"] is not None:
        writer = _base_writer(path, case["after"]["count"])
        assert {"count": len(writer), "head": writer.head} == case["after"]
        with open(path, "ab") as fh:
            fh.write(case["text"].encode("utf-8"))
    else:
        held = case["mustHold"]
        opened = held[0]["count"] if len(held) > 1 else 0
        writer = _base_writer(path, held[-1]["count"], opened)
        assert {"count": len(writer), "head": writer.head} == held[-1]
        assert writer.opened_head[0] == opened
        with open(path, "r+b") as fh:  # the same file, changed in place
            fh.write(case["text"].encode("utf-8"))
            fh.truncate()
    before = path.read_bytes()
    if want["ok"]:
        writer.append("next", timestamp="2026-12-24T10:00:00Z")
        assert len(writer) == want["state"]["count"] + 1
        assert at.AuditTrail(str(path)).head == writer.head
    else:
        with pytest.raises(ValueError):
            writer.append("next", timestamp="2026-12-24T10:00:00Z")
        assert path.read_bytes() == before


# ---------------------------------------------------------------------------
# Signed records
# ---------------------------------------------------------------------------


class _Signer:
    """The signer a vector describes."""

    def __init__(self, given):
        self._raw_priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(given["seed"]))
        self._did, self._method = given["did"], given["verificationMethod"]
        self.created = given["created"]

    def get_did(self):
        return self._did

    def verification_method_id(self):
        return self._method


@pytest.fixture
def at_time(monkeypatch):
    def stop(module, text):
        when = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        build = data_integrity.build_proof

        def fixed(credential, key, method, proof_purpose="assertionMethod", created=None):
            return build(credential, key, method, proof_purpose, created or when)

        monkeypatch.setattr(data_integrity, "build_proof", fixed)
        if module is not None:
            monkeypatch.setattr(module, "_now_iso", lambda: text)

    return stop


def _trail(text: str) -> at.AuditTrail:
    trail = at.AuditTrail()
    trail._entries = at._parse_entries(text.encode("utf-8"))
    return trail


@pytest.mark.parametrize("case", SIGNED["heads"], ids=lambda c: c["name"])
def test_signed_head(case, at_time):
    signer = _Signer(case["signer"])
    at_time(at, signer.created)
    trail = _trail(CHECKS_TEXT[: _cut(case["state"]["count"])])
    assert {"count": len(trail), "head": trail.head} == case["state"]
    assert at.signed_head(trail, signer) == json.loads(case["expected"])
    ok, reasons = at.verify_against_head(
        trail.entries, json.loads(case["expected"]), CHECKS["keeper"]["publicKey"]
    )
    assert (ok, reasons) == (True, [])


@pytest.mark.parametrize("case", SIGNED["exports"], ids=lambda c: c["name"])
def test_signed_export(case, at_time):
    signer = _Signer(case["signer"])
    at_time(at, signer.created)
    document = at.signed_export(_trail(case["text"]), signer)
    assert document == json.loads(case["expected"])
    assert at.verify_export(document, CHECKS["keeper"]["publicKey"]) == (True, [])


@pytest.mark.parametrize("case", SIGNED["exportChecks"], ids=lambda c: c["name"])
def test_export_check(case):
    ok, reasons = at.verify_export(json.loads(case["document"]), case["publicKey"])
    assert {"ok": ok, "reasons": reasons} == case["expected"]


@pytest.mark.parametrize("case", SIGNED["oversight"], ids=lambda c: c["name"])
def test_oversight(case, at_time):
    signer = _Signer(case["signer"])
    at_time(at, signer.created)
    document = at.build_human_oversight_attestation(
        signer,
        reviewer=case["reviewer"],
        action_ref=case["actionRef"],
        decision=case["decision"],
        note=case["note"],
        reviewed_at=case["reviewedAt"],
    )
    assert document == json.loads(case["expected"])
    assert at.verify_human_oversight_attestation(document, CHECKS["keeper"]["publicKey"])


@pytest.mark.parametrize("case", SIGNED["oversightChecks"], ids=lambda c: c["name"])
def test_oversight_check(case):
    got = at.verify_human_oversight_attestation(json.loads(case["document"]), case["publicKey"])
    assert {"ok": got} == case["expected"]


CHECKS_TEXT = next(c["text"] for c in CHECKS["reads"] if c["name"] == "whole_trail")


def _cut(count: int) -> int:
    """Where the first ``count`` lines of the base trail end."""
    return sum(len(line) + 1 for line in CHECKS_TEXT.split("\n")[:count])


# ---------------------------------------------------------------------------
# The public log
# ---------------------------------------------------------------------------


def _unmb(text: str) -> bytes:
    return base64.urlsafe_b64decode(text[1:] + "=" * (-len(text[1:]) % 4))


def _entry(entry):
    if "json" in entry:
        return json.loads(entry["json"])
    if "text" in entry:
        return entry["text"]
    if "digest" in entry:
        return _unmb(entry["digest"])
    return base64.b64decode(entry["bytesB64"])


LEAVES = [bytes.fromhex(h) for h in LOG["leaves"]]


def test_leaves_are_entry_digests():
    assert [tl.entry_digest(json.loads(e)) for e in LOG["leafEntries"]] == LEAVES


@pytest.mark.parametrize("case", LOG["digests"], ids=lambda c: c["name"])
def test_digest(case):
    assert tl.entry_digest(_entry(case["entry"])).hex() == case["expected"]


@pytest.mark.parametrize("tree", LOG["trees"], ids=lambda t: f"size_{t['size']}")
def test_tree(tree):
    n = tree["size"]
    log = tl.TransparencyLog(LEAVES[:n])
    root = _unmb(tree["root"])
    assert log.root_multibase() == tree["root"]
    if n:
        assert MerkleTree(LEAVES[:n]).root() == root
    else:
        assert root == hashlib.sha256(b"").digest()
    assert [p["index"] for p in tree["inclusion"]] == list(range(n))
    for p in tree["inclusion"]:
        assert log.inclusion_proof(p["index"]) == p["proof"]
        steps = [_unmb(s) for s in p["proof"]]
        assert tl.verify_inclusion(LEAVES[p["index"]], p["index"], n, steps, root)
    assert [p["oldSize"] for p in tree["consistency"]] == list(range(1, n + 1))
    for p in tree["consistency"]:
        assert log.consistency_proof(p["oldSize"]) == p["proof"]
        old = tl.merkle_tree_hash(LEAVES[: p["oldSize"]])
        assert tl.verify_consistency(p["oldSize"], n, [_unmb(s) for s in p["proof"]], old, root)


@pytest.mark.parametrize("case", LOG["heads"], ids=lambda c: c["name"])
def test_tree_head(case, at_time):
    signer = _Signer(case["signer"])
    at_time(None, signer.created)
    signed = LOG["signedLog"]
    values = [_entry(e) for e in signed["entries"]]
    if case["name"] == "fork_7":
        values[1] = _entry(signed["forkEntry1"])
    log = tl.TransparencyLog()
    for v in values[: case["size"]]:
        log.append(v)
    when = datetime.strptime(signed["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    document = tl.sign_tree_head(
        signer, log, log_id=signed["logId"], timestamp=when, credential_id=case["credentialId"]
    )
    assert document == json.loads(case["expected"])


@pytest.mark.parametrize("case", LOG["inclusionChecks"], ids=lambda c: c["name"])
def test_inclusion_check(case):
    got = tl.check_inclusion(
        _entry(case["entry"]),
        case["index"],
        json.loads(case["treeHead"]),
        case["proof"],
        log_public_key=case["publicKey"],
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", LOG["consistencyChecks"], ids=lambda c: c["name"])
def test_consistency_check(case):
    got = tl.check_consistency(
        json.loads(case["oldHead"]),
        json.loads(case["newHead"]),
        case["proof"],
        log_public_key=case["publicKey"],
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", LOG["treeHeadChecks"], ids=lambda c: c["name"])
def test_tree_head_check(case):
    ok, subject = tl.verify_tree_head(json.loads(case["treeHead"]), case["publicKey"])
    assert {"ok": ok, "subject": subject if ok else None} == case["expected"]


@pytest.mark.parametrize("case", LOG["builderRefusals"], ids=lambda c: c["name"])
def test_builder_refusal(case):
    request = case["request"]
    log = tl.TransparencyLog(LEAVES[: request["size"]])
    with pytest.raises(tl.TransparencyError):
        if case["fn"] == "inclusionProof":
            log.inclusion_proof(request["index"], request.get("treeSize"))
        elif case["fn"] == "consistencyProof":
            log.consistency_proof(request["oldSize"])
        else:
            tl.sign_tree_head(_Signer(SIGNED["heads"][0]["signer"]), log, log_id=request["logId"])


# ---------------------------------------------------------------------------
# The flight recorder
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", RECORDER["cases"], ids=lambda c: c["name"])
def test_recorder_line(case):
    line = fr.LogEntry(**json.loads(case["event"])).to_json()
    assert line == case["expected"]
    assert line == _py_line(json.loads(line))


def test_recorder_calls(tmp_path, monkeypatch):
    class Clock(datetime):
        moment = datetime(1970, 1, 1)

        @classmethod
        def utcnow(cls):
            return cls.moment

        @classmethod
        def now(cls, tz=None):
            # The recorder reads the time in UTC; the moment is in UTC too.
            return cls.moment if tz is None else cls.moment.replace(tzinfo=tz)

    monkeypatch.setattr(fr, "datetime", Clock)
    path = tmp_path / "recorder.log"
    recorder = fr.FlightRecorder(log_path=str(path))
    for case in RECORDER["calls"]:
        Clock.moment = datetime(1970, 1, 1) + timedelta(
            seconds=case["unixSeconds"], microseconds=case["microseconds"]
        )
        getattr(recorder, case["call"])(**case["arguments"])
        recorder.flush()
    want = "".join(case["expected"] + "\n" for case in RECORDER["calls"])
    assert path.read_text(encoding="ascii") == want


# ---------------------------------------------------------------------------
# The written rules, over random entries and trees
# ---------------------------------------------------------------------------

_SHORT = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _py_text(text: str) -> str:
    out = []
    for ch in text:
        code = ord(ch)
        if ch in _SHORT:
            out.append(_SHORT[ch])
        elif 0x20 <= code <= 0x7E:
            out.append(ch)
        elif code > 0xFFFF:
            code -= 0x10000
            out.append("\\u%04x\\u%04x" % (0xD800 + (code >> 10), 0xDC00 + (code & 0x3FF)))
        else:
            out.append("\\u%04x" % code)
    return '"' + "".join(out) + '"'


def _py_float(value: float) -> str:
    """The rule in lines.json, written out; only the shortest digits come from repr."""
    sign = "-" if str(value).startswith("-") else ""
    found = re.fullmatch(r"-?(\d+)(?:\.(\d+))?(?:e([+-]\d+))?", repr(value))
    whole, part, exponent = found.group(1), found.group(2) or "", int(found.group(3) or 0)
    digits = (whole + part).lstrip("0")
    if not digits:
        return sign + "0.0"
    point = len(whole) + exponent - (len(whole + part) - len((whole + part).lstrip("0")))
    digits = digits.rstrip("0")
    e = point - 1  # the decimal exponent of the first digit
    if -4 <= e < 16:
        if e >= len(digits) - 1:
            return sign + digits + "0" * (e - len(digits) + 1) + ".0"
        if e >= 0:
            return sign + digits[: e + 1] + "." + digits[e + 1 :]
        return sign + "0." + "0" * (-e - 1) + digits
    mantissa = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
    return sign + mantissa + "e" + ("-" if e < 0 else "+") + "%02d" % abs(e)


def _py_line(value) -> str:
    if value is None:
        return "null"
    if value is True or value is False:
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _py_float(value)
    if isinstance(value, str):
        return _py_text(value)
    if isinstance(value, list):
        return "[" + ", ".join(_py_line(v) for v in value) + "]"
    return "{" + ", ".join(_py_text(k) + ": " + _py_line(v) for k, v in value.items()) + "}"


_CHARS = (
    [chr(c) for c in range(0x20, 0x7F)] * 3
    + [chr(c) for c in range(0x20)]
    + ["\x7f", "\u00e9", "\u2028", "\ufeff", "\uffff", "\ue000", "\U0001f600", "\U0010ffff"]
)


def _random_float(rng: random.Random) -> float:
    pick = rng.random()
    if pick < 0.3:
        return rng.choice(
            [0.0, -0.0, 1.0, 0.1, 1e16, 1e15, 1e-5, 1e-4, 5e-324, 1.7976931348623157e308]
        )
    if pick < 0.6:
        return rng.uniform(-1e6, 1e6) * 10 ** rng.randint(-30, 30)
    while True:
        value = struct.unpack("<d", rng.getrandbits(64).to_bytes(8, "little"))[0]
        if value == value and abs(value) != float("inf"):
            return value


def _random_value(rng: random.Random, depth: int = 0):
    pick = rng.random()
    if depth > 4 or pick < 0.45:
        return rng.choice(
            [
                lambda: None,
                lambda: rng.random() < 0.5,
                lambda: rng.randint(-(2**63), 2**64 - 1),
                lambda: rng.randint(-1000, 1000),
                lambda: _random_float(rng),
                lambda: "".join(rng.choice(_CHARS) for _ in range(rng.randint(0, 12))),
            ]
        )()
    if pick < 0.7:
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {
        "".join(rng.choice(_CHARS) for _ in range(rng.randint(0, 6))): _random_value(rng, depth + 1)
        for _ in range(rng.randint(0, 5))
    }


def test_random_entries_follow_the_line_rules():
    rng = random.Random(20261224)
    trail = at.AuditTrail()
    for _ in range(2000):
        metadata = _random_value(rng, 1)
        given = {
            "action": "".join(rng.choice(_CHARS) for _ in range(rng.randint(0, 8))),
            "timestamp": "2026-12-24T09:00:00Z",
            "metadata": metadata if isinstance(metadata, dict) else {"v": metadata},
        }
        if rng.random() < 0.5:
            given["actor"] = "".join(rng.choice(_CHARS) for _ in range(rng.randint(0, 8)))
        if _first_wide_int(given["metadata"], floats=True) is not None:
            # A float RFC 8785 writes as a whole number it is not, such as 1e20.
            with pytest.raises(ValueError, match="^entry_malformed: the (whole number|float) "):
                trail.append(**given)
            continue
        made = trail.append(**given)
        line = at._serialise(made)
        assert line == _py_line(made.to_dict())
        assert at._parse_line(line).entry_hash == made.entry_hash
        assert made.entry_hash == hashlib.sha256(jcs.canonicalize(made.content())).hexdigest()
    assert trail.verify() == (True, None)


def test_random_trees_agree_and_refuse_a_changed_step():
    rng = random.Random(6962)
    for _ in range(60):
        n = rng.randint(1, 70)
        leaves = [os.urandom(32) for _ in range(n)]
        log = tl.TransparencyLog(leaves)
        root = log.root()
        assert MerkleTree(leaves).root() == root
        i = rng.randrange(n)
        steps = [_unmb(s) for s in log.inclusion_proof(i)]
        assert tl.verify_inclusion(leaves[i], i, n, steps, root)
        if steps:
            j = rng.randrange(len(steps))
            bad = steps[:j] + [bytes([steps[j][0] ^ 1]) + steps[j][1:]] + steps[j + 1 :]
            assert not tl.verify_inclusion(leaves[i], i, n, bad, root)
        if n > 1:
            assert not tl.verify_inclusion(leaves[i], (i + 1) % n, n, steps, root)
        m = rng.randint(1, n)
        proof = [_unmb(s) for s in log.consistency_proof(m)]
        old = tl.merkle_tree_hash(leaves[:m])
        assert tl.verify_consistency(m, n, proof, old, root)
        if proof:
            assert not tl.verify_consistency(m, n, proof[1:], old, root)
