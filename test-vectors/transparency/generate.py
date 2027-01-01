"""
Generate the shared public log (transparency) vectors.

Python is the source of truth: ``vouch.accountability.transparency``. Every
language must give the same digests, roots and proofs, the same signed tree
heads, and the same answer for every check.

  vector.json  entry digests; roots and every proof for logs of 0 to 33 entries;
               signed tree heads; the checks a reader makes, and their answers

The tree is the one of RFC 6962: a leaf is SHA-256 of 0x00 and the entry's
32-byte digest, a node SHA-256 of 0x01 and its two children, and the root of
an empty log is SHA-256 of nothing. Hashes on the wire are "u" and base64url
without padding.

Every key comes from a fixed seed and every time is fixed, so a rerun gives no
diff. The seeds are test material only.

Run from the repo root:  python test-vectors/transparency/generate.py
"""

from __future__ import annotations

import argparse
import base64
import json
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.accountability import transparency as tl
from vouch.crypto import data_integrity, multikey

HERE = Path(__file__).resolve().parent
WHEN = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
WHEN_TEXT = "2026-12-24T10:00:00Z"
LOG_ID = "https://log.example.com/agents/v1"
SIZES = 34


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
        return {
            "did": self.did,
            "verificationMethod": self.verification_method_id(),
            "created": WHEN_TEXT,
            "seed": base64.b64encode(self.seed).decode("ascii"),
        }


LOG_KEY = Key(bytes([0x33] * 32))
STRANGER = Key(bytes([0x44] * 32))


@contextmanager
def fixed_clock() -> Iterator[None]:
    """Every proof is created at WHEN."""
    saved = data_integrity.build_proof

    def build(credential, key, method, proof_purpose="assertionMethod", created=None):
        return saved(credential, key, method, proof_purpose, created or WHEN)

    data_integrity.build_proof = build
    try:
        yield
    finally:
        data_integrity.build_proof = saved


def mb(raw: bytes) -> str:
    return "u" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def entry_value(entry: Dict[str, str]) -> Any:
    """The Python value for a vector's entry: a JSON object, a text, or bytes."""
    if "json" in entry:
        return json.loads(entry["json"])
    if "text" in entry:
        return entry["text"]
    if "digest" in entry:
        return tl._unmb(entry["digest"])
    return base64.b64decode(entry["bytesB64"])


DIGESTS = [
    (
        "object",
        "SHA-256 of the RFC 8785 form of the object.",
        {"json": '{"action": "charge", "amount": 1250}'},
    ),
    (
        "object_member_order",
        "Members are sorted, so the order given does not matter.",
        {"json": '{"amount": 1250, "action": "charge"}'},
    ),
    ("object_utf16_order", "", {"json": '{"\\ue000": 1, "\\ud83d\\ude00": 2, "a": 3}'}),
    (
        "object_numbers",
        "",
        {
            "json": '{"f": 1.0, "g": 1e21, "h": 1e-7, "i": 18446744073709551615, "j": -9223372036854775808}'
        },
    ),
    ("object_nested", "", {"json": '{"a": [1, {"b": null, "c": true}], "d": "caf\\u00e9"}'}),
    ("object_empty", "", {"json": "{}"}),
    (
        "text",
        "SHA-256 of the UTF-8 bytes of the text, as given: it is not read as JSON.",
        {"text": "plain entry"},
    ),
    ("text_of_json", "", {"text": '{"amount": 1250, "action": "charge"}'}),
    ("text_unicode", "", {"text": "caf\u00e9 \U0001f600"}),
    ("text_empty", "", {"text": ""}),
    (
        "bytes",
        "SHA-256 of the bytes.",
        {"bytesB64": base64.b64encode(bytes(range(16))).decode("ascii")},
    ),
    ("bytes_empty", "", {"bytesB64": ""}),
]


def leaf_entry(i: int) -> str:
    return json.dumps({"action": "call", "n": i})


def log_entries() -> List[Any]:
    """The seven entries of the signed log: six objects and one text."""
    values: List[Any] = [{"type": "action", "n": i, "tool": f"tool-{i}"} for i in range(6)]
    values.insert(4, "a text entry")
    return values


def head(log: tl.TransparencyLog, key: Key, n: int) -> str:
    with fixed_clock():
        return json.dumps(
            tl.sign_tree_head(
                key,
                log,
                log_id=LOG_ID,
                timestamp=WHEN,
                credential_id=f"urn:uuid:00000000-0000-4000-8000-0000000000{n:02d}",
                post_quantum=False,
            )
        )


def changed(doc_text: str, **changes: Any) -> str:
    doc = json.loads(doc_text)
    for name, value in changes.items():
        if value is None:
            doc.pop(name, None)
        else:
            doc[name] = value
    return json.dumps(doc)


def subject_changed(doc_text: str, **changes: Any) -> str:
    doc = json.loads(doc_text)
    doc["credentialSubject"] = {**doc["credentialSubject"], **changes}
    return json.dumps(doc)


def flipped(step: str) -> str:
    """Another 32-byte hash, written in the same strict form."""
    raw = bytearray(tl._unmb(step))
    raw[0] ^= 1
    return mb(bytes(raw))


def build() -> Dict[str, Any]:
    leaves = [tl.entry_digest(json.loads(leaf_entry(i))) for i in range(SIZES - 1)]
    trees = []
    for size in range(SIZES):
        log = tl.TransparencyLog(leaves[:size])
        trees.append(
            {
                "size": size,
                "root": log.root_multibase(),
                "inclusion": [{"index": i, "proof": log.inclusion_proof(i)} for i in range(size)],
                "consistency": [
                    {"oldSize": m, "proof": log.consistency_proof(m)} for m in range(1, size + 1)
                ],
            }
        )

    values = log_entries()
    log = tl.TransparencyLog()
    for v in values:
        log.append(v)
    fork_values = list(values)
    fork_values[1] = {"type": "action", "n": 1, "tool": "tool-x"}
    fork = tl.TransparencyLog([tl.entry_digest(v) for v in fork_values])
    prefix = {n: tl.TransparencyLog(log._entries[:n]) for n in (0, 1, 3, 4, 7)}
    heads = {f"size_{n}": head(prefix[n], LOG_KEY, n) for n in prefix}
    heads["fork_7"] = head(fork, LOG_KEY, 70)
    heads["stranger_7"] = head(log, STRANGER, 71)
    h7, h4, h3, h0 = heads["size_7"], heads["size_4"], heads["size_3"], heads["size_0"]
    key = LOG_KEY.public_key

    def entry_of(i: int) -> Dict[str, str]:
        v = values[i]
        return {"text": v} if isinstance(v, str) else {"json": json.dumps(v)}

    p3 = log.inclusion_proof(3)
    inclusion = [
        ("first", "", entry_of(0), 0, h7, log.inclusion_proof(0)),
        ("middle", "", entry_of(3), 3, h7, p3),
        ("text_entry", "", entry_of(4), 4, h7, log.inclusion_proof(4)),
        ("last", "", entry_of(6), 6, h7, log.inclusion_proof(6)),
        (
            "digest_given",
            "The entry's 32-byte digest instead of the entry.",
            {"digest": mb(log._entries[3])},
            3,
            h7,
            p3,
        ),
        (
            "older_head",
            "A proof against the first 3 entries, for the head of size 3.",
            entry_of(2),
            2,
            h3,
            log.inclusion_proof(2, 3),
        ),
        ("one_entry_log", "", entry_of(0), 0, heads["size_1"], []),
        ("wrong_index", "", entry_of(3), 2, h7, p3),
        ("index_negative", "", entry_of(3), -1, h7, p3),
        ("index_is_size", "", entry_of(6), 7, h7, log.inclusion_proof(6)),
        ("index_far", "", entry_of(3), 1000, h7, p3),
        ("wrong_entry", "", {"json": json.dumps({**values[3], "n": 99})}, 3, h7, p3),
        (
            "object_given_as_text",
            "Text is hashed as given, not read as JSON.",
            {"text": json.dumps(values[3])},
            3,
            h7,
            p3,
        ),
        ("step_missing", "", entry_of(3), 3, h7, p3[:-1]),
        ("step_extra", "", entry_of(3), 3, h7, p3 + [p3[0]]),
        ("steps_swapped", "", entry_of(3), 3, h7, [p3[1], p3[0]] + p3[2:]),
        ("step_changed", "", entry_of(3), 3, h7, [flipped(p3[0])] + p3[1:]),
        ("proof_empty", "", entry_of(3), 3, h7, []),
        ("proof_of_another_index", "", entry_of(3), 3, h7, log.inclusion_proof(2)),
        ("proof_for_another_size", "", entry_of(2), 2, h4, log.inclusion_proof(2)),
        ("step_without_prefix", "", entry_of(3), 3, h7, [p3[0][1:]] + p3[1:]),
        ("empty_log", "", entry_of(0), 0, h0, []),
        ("head_wrong_key", "", entry_of(3), 3, h7, p3, STRANGER.public_key),
        ("head_key_not_a_key", "", entry_of(3), 3, h7, p3, "zNotAKey"),
        ("head_size_changed", "", entry_of(3), 3, subject_changed(h7, treeSize=6), p3),
        (
            "head_root_changed",
            "",
            entry_of(3),
            3,
            subject_changed(h7, rootHash=json.loads(h4)["credentialSubject"]["rootHash"]),
            p3,
        ),
        ("head_type_missing", "", entry_of(3), 3, changed(h7, type=None), p3),
        ("head_proof_removed", "", entry_of(3), 3, changed(h7, proof=None), p3),
    ]
    c37 = log.consistency_proof(3)
    consistency = [
        ("three_to_seven", "", h3, h7, c37),
        ("four_to_seven", "", h4, h7, log.consistency_proof(4)),
        ("one_to_seven", "", heads["size_1"], h7, log.consistency_proof(1)),
        ("three_to_four", "", h3, h4, tl.TransparencyLog(log._entries[:4]).consistency_proof(3)),
        ("same_head", "", h7, h7, []),
        ("empty_to_seven", "An empty log is a prefix of every log.", h0, h7, []),
        ("empty_to_seven_with_steps", "", h0, h7, c37),
        ("shrank", "", h7, h3, c37),
        ("step_changed", "", h3, h7, [flipped(c37[0])] + c37[1:]),
        ("step_missing", "", h3, h7, c37[:-1]),
        ("step_extra", "", h3, h7, c37 + [c37[0]]),
        ("proof_empty", "", h3, h7, []),
        ("proof_for_another_old_size", "", h3, h7, log.consistency_proof(4)),
        (
            "same_size_two_roots",
            "Two signed heads of one size with different roots: the log showed two trees.",
            h7,
            heads["fork_7"],
            [],
        ),
        (
            "fork",
            "The forked log's own proof does not join our older head to it.",
            h3,
            heads["fork_7"],
            fork.consistency_proof(3),
        ),
        ("step_without_prefix", "", h3, h7, [c37[0][1:]] + c37[1:]),
        ("old_head_wrong_key", "", heads["stranger_7"], h7, []),
        ("new_head_changed", "", h3, subject_changed(h7, treeSize=8), c37),
    ]
    tree_head_checks = [
        ("signed", h7, key),
        ("empty_log", h0, key),
        ("wrong_key", h7, STRANGER.public_key),
        ("key_not_a_key", h7, "zNotAKey"),
        ("size_changed", subject_changed(h7, treeSize=6), key),
        ("type_missing", changed(h7, type=None), key),
        ("type_text", changed(h7, type="SignedTreeHead"), key),
        ("proof_removed", changed(h7, proof=None), key),
        ("root_empty_signed", resigned(subject_changed(h7, rootHash="")), key),
        ("size_text_signed", resigned(subject_changed(h7, treeSize="7")), key),
        ("size_float_signed", resigned(subject_changed(h7, treeSize=7.5)), key),
        ("size_missing_signed", resigned(changed_subject_drop(h7, "treeSize")), key),
    ]
    refusals = [
        ("inclusion_index_is_size", "inclusionProof", {"size": 7, "index": 7}),
        ("inclusion_index_negative", "inclusionProof", {"size": 7, "index": -1}),
        ("inclusion_empty_log", "inclusionProof", {"size": 0, "index": 0}),
        ("inclusion_tree_size_zero", "inclusionProof", {"size": 7, "index": 0, "treeSize": 0}),
        ("inclusion_tree_size_past_log", "inclusionProof", {"size": 7, "index": 0, "treeSize": 8}),
        (
            "inclusion_index_past_tree_size",
            "inclusionProof",
            {"size": 7, "index": 5, "treeSize": 4},
        ),
        ("consistency_old_size_zero", "consistencyProof", {"size": 7, "oldSize": 0}),
        ("consistency_old_size_past_log", "consistencyProof", {"size": 7, "oldSize": 8}),
        ("consistency_old_size_negative", "consistencyProof", {"size": 7, "oldSize": -1}),
        ("head_without_log_id", "signTreeHead", {"size": 7, "logId": ""}),
    ]
    return {
        "description": (
            "The public log. digests: an entry in, its 32-byte digest out. An entry is given as "
            "json (SHA-256 of its RFC 8785 form), text (SHA-256 of its UTF-8 bytes, not read as "
            "JSON), bytesB64 (SHA-256 of the bytes) or digest (the 32-byte digest itself). trees: the log's "
            "entries are leafEntries[0:size] (each an object whose digest is in leaves); its "
            "root, the inclusion proof of every index, and the consistency proof from every "
            "older size. heads: signed tree heads of a seven-entry log, built from the log, the "
            "signer, the logId, the time and the id. inclusionChecks and consistencyChecks: what "
            "check_inclusion and check_consistency answer, null when the check passes, else the "
            "reason. Every head is given as text, and publicKey is the log's Multikey unless a "
            "case says otherwise. builderRefusals: requests a log refuses to answer."
        ),
        "leafEntries": [leaf_entry(i) for i in range(SIZES - 1)],
        "leaves": [d.hex() for d in leaves],
        "digests": [
            {"name": n, "note": note, "entry": e, "expected": tl.entry_digest(entry_value(e)).hex()}
            for n, note, e in DIGESTS
        ],
        "trees": trees,
        "logKey": {"did": LOG_KEY.did, "publicKey": LOG_KEY.public_key},
        "stranger": {"did": STRANGER.did, "publicKey": STRANGER.public_key},
        "signedLog": {
            "logId": LOG_ID,
            "timestamp": WHEN_TEXT,
            "entries": [entry_of(i) for i in range(len(values))],
            "forkEntry1": {"json": json.dumps(fork_values[1])},
        },
        "heads": [
            {
                "name": name,
                "size": json.loads(text)["credentialSubject"]["treeSize"],
                "credentialId": json.loads(text)["id"],
                "signer": (STRANGER if name.startswith("stranger") else LOG_KEY).signer(),
                "expected": text,
            }
            for name, text in heads.items()
        ],
        "inclusionChecks": [_inclusion(c, key) for c in inclusion],
        "consistencyChecks": [_consistency(c, key) for c in consistency],
        "treeHeadChecks": [
            {"name": n, "treeHead": t, "publicKey": k, "expected": _tree_head(t, k)}
            for n, t, k in tree_head_checks
        ],
        "builderRefusals": [_refusal(log, n, fn, args) for n, fn, args in refusals],
    }


def resigned(doc_text: str, key: Key = LOG_KEY) -> str:
    doc = json.loads(doc_text)
    doc.pop("proof")
    with fixed_clock():
        doc["proof"] = data_integrity.build_proof(doc, key._raw_priv, key.verification_method_id())
    return json.dumps(doc)


def changed_subject_drop(doc_text: str, name: str) -> str:
    doc = json.loads(doc_text)
    doc["credentialSubject"].pop(name)
    return json.dumps(doc)


def _inclusion(case: tuple, key: str) -> Dict[str, Any]:
    name, note, entry, index, head_doc, proof = case[:6]
    public_key = case[6] if len(case) > 6 else key
    reason = tl.check_inclusion(
        entry_value(entry),
        index,
        json.loads(head_doc),
        proof,
        log_public_key=public_key,
        require_post_quantum=False,
    )
    return {
        "name": name,
        "note": note,
        "entry": entry,
        "index": index,
        "treeHead": head_doc,
        "proof": proof,
        "publicKey": public_key,
        "expected": reason,
    }


def _consistency(case: tuple, key: str) -> Dict[str, Any]:
    name, note, old, new, proof = case
    reason = tl.check_consistency(
        json.loads(old), json.loads(new), proof, log_public_key=key, require_post_quantum=False
    )
    return {
        "name": name,
        "note": note,
        "oldHead": old,
        "newHead": new,
        "proof": proof,
        "publicKey": key,
        "expected": reason,
    }


def _tree_head(text: str, key: Optional[str]) -> Dict[str, Any]:
    ok, subject = tl.verify_tree_head(json.loads(text), key, require_post_quantum=False)
    return {"ok": ok, "subject": subject if ok else None}


def _refusal(log: tl.TransparencyLog, name: str, fn: str, args: Dict[str, Any]) -> Dict[str, Any]:
    part = tl.TransparencyLog(log._entries[: args["size"]])
    try:
        if fn == "inclusionProof":
            part.inclusion_proof(args["index"], args.get("treeSize"))
        elif fn == "consistencyProof":
            part.consistency_proof(args["oldSize"])
        else:
            tl.sign_tree_head(
                LOG_KEY, part, log_id=args["logId"], timestamp=WHEN, post_quantum=False
            )
    except tl.TransparencyError:
        return {"name": name, "fn": fn, "request": args, "expected": "refused"}
    raise SystemExit(f"builder refusal {name}: Python answered")


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "vector.json").write_text(json.dumps(build(), indent=1) + "\n", encoding="ascii")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--out", type=Path, default=HERE, help="folder to write to")
    write(parser.parse_args().out)
