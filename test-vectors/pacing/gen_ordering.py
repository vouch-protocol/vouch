#!/usr/bin/env python3
"""
Generate the shared proven ordering vectors (``ordering.json``).

Python is the reference. Each case is one ``pacing.ordering.*`` request and
either the answer Python gives, or the words of its refusal.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_ordering.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_ordering.py --check  # compare
"""

# Each lambda below runs inside the loop turn that makes it.
# ruff: noqa: B023
import copy
import json
import sys
import uuid
from pathlib import Path

from generate import SIGNED_AT, _Signer, _sign

from vouch.accountability import transparency
from vouch.crypto import data_integrity
from vouch.profiles.pacing import _common
from vouch.profiles.pacing import ordering as o

OUT = Path(__file__).resolve().parent / "ordering.json"

LOG = _Signer("did:web:log.example", 61)
OTHER = _Signer("did:web:other.example", 62)
AUTHOR = _Signer("did:web:author.example", 63)
LOG_ID = "log-1"

CASES = []


def case(name: str, request: dict, run) -> None:
    """One request, and what Python answers or raises."""
    entry = {"name": name, "request": copy.deepcopy(request)}
    try:
        entry["answer"] = json.loads(json.dumps(run(), allow_nan=False))
    except _common.PacingError as exc:
        entry["error"] = str(exc)
    except (TypeError, ValueError, AttributeError, transparency.TransparencyError):
        entry["error"] = ""
    CASES.append(entry)


def tree_log(entries) -> transparency.TransparencyLog:
    return transparency.TransparencyLog([o._leaf(e) for e in entries])


def digests(log: transparency.TransparencyLog) -> list:
    return [_common.mb64(d) for d in log._entries]


def head(
    log: transparency.TransparencyLog,
    size: int,
    second: str,
    *,
    signer=LOG,
    log_id=LOG_ID,
    **change,
) -> dict:
    """A signed tree head over the first ``size`` entries, the same on every run."""
    subject = {
        "logId": log_id,
        "treeSize": size,
        "rootHash": _common.mb64(transparency.merkle_tree_hash(log._entries[:size])),
    }
    subject.update({k: v for k, v in change.items() if k in ("treeSize", "rootHash", "logId")})
    credential = {
        "@context": [_common.VC_CONTEXT_V2, _common.VOUCH_CONTEXT_V1],
        "type": change.get("type", ["VerifiableCredential", "SignedTreeHead"]),
        "id": f"urn:uuid:{uuid.UUID(int=700 + size)}",
        "issuer": change.get("issuer", signer.did),
        "validFrom": f"2026-01-01T00:00:{second}Z",
        "credentialSubject": subject,
    }
    credential["proof"] = data_integrity.build_proof(
        credential,
        signer._raw_priv,
        signer.verification_method_id(),
        created=SIGNED_AT,
        proof_purpose=change.get("purpose", "assertionMethod"),
    )
    return credential


def trusted(log_head, *, key=LOG.jwk, log_id=LOG_ID) -> dict:
    return {"publicKey": key, "logId": log_id, "head": log_head}


def log_of(spec: dict) -> o.TrustedLog:
    return o.TrustedLog(
        public_key=spec["publicKey"],
        log_id=spec["logId"],
        head=spec.get("head"),
        require_post_quantum=False,
    )


def positions_json(positions, evidence) -> list:
    """Python keeps a time; the core keeps the head's text for it."""
    items = evidence if isinstance(evidence, list) else [evidence]
    texts = {}
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("treeHead"), dict):
            text = item["treeHead"].get("validFrom")
            try:
                texts.setdefault((item.get("index"), _common.parse_iso(text)), text)
            except _common.PacingError:
                pass
    return [
        {
            "index": p.index,
            "treeSize": p.tree_size,
            "loggedBy": texts[(p.index, p.logged_by)],
        }
        for p in positions
    ]


# Records and a log that holds them.

A = _sign(AUTHOR, "VouchExampleCredential", {"id": "a", "logIndex": 0}, 1)
B = _sign(AUTHOR, "VouchExampleCredential", {"id": "b"}, 2)
C = _sign(AUTHOR, "VouchExampleCredential", {"id": "c"}, 3)
A_CONTEXT = dict(A, proof=dict(A["proof"], **{"@context": A["@context"]}))
A_OTHER_CONTEXT = dict(A, proof=dict(A["proof"], **{"@context": ["https://example.org"]}))
A_DRAFT = {k: v for k, v in A.items() if k != "proof"}
A_TEXT = _common._exact_bytes(A).decode()
SPACED = json.dumps(B)
ENTRIES = [A, "a plain entry", SPACED, B, A_CONTEXT, A_TEXT, "{not json", C]
TREE = tree_log(ENTRIES)
NOW = head(TREE, 8, "30")
OLD = head(TREE, 4, "10")
MID = head(TREE, 6, "20")
EMPTY = head(TREE, 0, "01")
TRUSTED = trusted(NOW)


def _heads() -> None:
    variants = [
        ("a good head", NOW),
        ("an older head", OLD),
        ("an empty log", EMPTY),
        ("no head", None),
        ("a head that is text", "head"),
        ("another signer", head(TREE, 8, "30", signer=OTHER)),
        ("another log id", head(TREE, 8, "30", log_id="log-2")),
        ("a changed head", dict(NOW, validFrom="2026-01-01T00:00:31Z")),
        ("another type", head(TREE, 8, "30", type=["VerifiableCredential"])),
        ("a type as one string", head(TREE, 8, "30", type="SignedTreeHead")),
        ("an issuer object", head(TREE, 8, "30", issuer={"id": LOG.did})),
        ("an issuer the proof does not name", head(TREE, 8, "30", issuer=OTHER.did)),
        ("another proof purpose", head(TREE, 8, "30", purpose="authentication")),
        ("a size below zero", head(TREE, 8, "30", treeSize=-1)),
        ("a size that is a float", head(TREE, 8, "30", treeSize=8.5)),
        ("a size that is true", head(TREE, 8, "30", treeSize=True)),
        ("a root that is empty", head(TREE, 8, "30", rootHash="")),
        ("a root that is not a hash", head(TREE, 8, "30", rootHash="nonsense")),
        ("a root that is a number", head(TREE, 8, "30", rootHash=5)),
        ("no proof", {k: v for k, v in NOW.items() if k != "proof"}),
    ]
    for name, one in variants:
        spec = trusted(one)
        case(
            f"head failure: {name}",
            {"fn": "pacing.ordering.headFailure", "log": spec},
            lambda: {"reason": log_of(spec).head_failure()},
        )
        case(
            f"current size: {name}",
            {"fn": "pacing.ordering.currentSize", "log": spec},
            lambda: {"size": log_of(spec).current_size()},
        )
        case(
            f"verified head: {name}",
            {"fn": "pacing.ordering.verifiedHead", "log": TRUSTED, "treeHead": one},
            lambda: {"subject": log_of(TRUSTED).verified_head(one)},
        )
    for name, spec in (
        ("no key", trusted(NOW, key=None)),
        ("a key that cannot be read", trusted(NOW, key="nonsense")),
        ("another key", trusted(NOW, key=OTHER.jwk)),
        ("an empty log id", trusted(NOW, log_id="")),
        ("a log id that is a number", trusted(NOW, log_id=1)),
    ):
        case(
            f"head failure: {name}",
            {"fn": "pacing.ordering.headFailure", "log": spec},
            lambda: {"reason": log_of(spec).head_failure()},
        )


def _consistency() -> None:
    good = o.log_evidence(TREE, 0, OLD, trusted_head=NOW)["consistencyProof"]
    mid = o.log_evidence(TREE, 0, MID, trusted_head=NOW)["consistencyProof"]
    forked = tree_log([B] + ENTRIES[1:])
    for name, spec, one, proof in (
        ("the same head", TRUSTED, NOW, None),
        ("a prefix", TRUSTED, OLD, good),
        ("another prefix", TRUSTED, MID, mid),
        ("the proof of another size", TRUSTED, OLD, mid),
        ("no proof", TRUSTED, OLD, None),
        ("a proof with a number", TRUSTED, OLD, good + [1]),
        ("a proof with a bad hash", TRUSTED, OLD, ["u"] + good[1:]),
        ("a forked history", TRUSTED, head(forked, 4, "10"), good),
        ("another root at the same size", TRUSTED, head(forked, 8, "30"), None),
        ("a larger head", trusted(OLD), NOW, good),
        ("no head of the verifier", trusted(None), NOW, None),
        ("an empty prefix", TRUSTED, EMPTY, []),
    ):
        case(
            f"consistent: {name}",
            {
                "fn": "pacing.ordering.consistentWithHead",
                "log": spec,
                "treeHead": one,
                "proof": proof,
            },
            lambda: {"consistent": log_of(spec).consistent_with_head(one, proof)},
        )


def _evidence() -> None:
    logged = digests(TREE)
    for name, extra in (
        ("the first entry", {"index": 0, "treeHead": NOW}),
        ("an older head", {"index": 3, "treeHead": OLD, "trustedHead": NOW, "entry": B}),
        ("the same head as the trusted one", {"index": 1, "treeHead": NOW, "trustedHead": NOW}),
        ("a trusted head that is older", {"index": 0, "treeHead": NOW, "trustedHead": OLD}),
        ("an index past the head", {"index": 4, "treeHead": OLD}),
        ("a head past the log", {"index": 0, "treeHead": head(TREE, 8, "30", treeSize=9)}),
        ("a head with no size", {"index": 0, "treeHead": {}}),
        (
            "a trusted head past the log",
            {"index": 0, "treeHead": NOW, "trustedHead": head(TREE, 8, "30", treeSize=9)},
        ),
        ("a trusted head of nothing", {"index": 0, "treeHead": NOW, "trustedHead": EMPTY}),
    ):
        request = {"fn": "pacing.ordering.logEvidence", "logDigests": logged, **extra}
        case(
            f"evidence: {name}",
            request,
            lambda: {
                "evidence": o.log_evidence(
                    TREE,
                    extra["index"],
                    extra["treeHead"],
                    trusted_head=extra.get("trustedHead"),
                    entry=extra.get("entry"),
                )
            },
        )
    for name, tree_head, trusted_head, every in (
        ("first index of each", NOW, None, False),
        ("every index", NOW, None, True),
        ("an older head", OLD, NOW, False),
        ("a head with no size", {"credentialSubject": {}}, None, False),
    ):
        request = {
            "fn": "pacing.ordering.scanEvidence",
            "logDigests": logged,
            "entries": ENTRIES,
            "treeHead": tree_head,
            "trustedHead": trusted_head,
            "everyIndex": every,
        }
        case(
            f"scan evidence: {name}",
            request,
            lambda: {
                "evidence": o.scan_evidence(
                    TREE, ENTRIES, tree_head, trusted_head=trusted_head, every_index=every
                )
            },
        )


def _positions() -> None:
    at = {i: o.log_evidence(TREE, i, NOW, entry=ENTRIES[i]) for i in range(len(ENTRIES))}
    old = o.log_evidence(TREE, 0, OLD, trusted_head=NOW)
    bare = {k: v for k, v in at[0].items() if k != "entry"}
    every = [at[5], at[4], at[0], old]
    variants = [
        ("one piece", A, bare),
        ("with the logged entry", A, at[0]),
        ("the form with the proof context", A, at[4]),
        ("the canonical text", A, at[5]),
        ("asked in the other form", A_CONTEXT, at[0]),
        ("asked as text", A_TEXT, at[0]),
        ("several pieces, the earliest time wins", A, every),
        ("the same index twice", A, [at[0], old, 7, "x"]),
        ("an unsigned draft", A_DRAFT, at[0]),
        ("another proof context", A_OTHER_CONTEXT, at[0]),
        ("another record", B, at[0]),
        ("a plain entry", "a plain entry", at[1]),
        ("an older head with its proof", A, old),
        ("an older head without one", A, {**old, "consistencyProof": None}),
        ("an index that is true", A, {**bare, "index": True}),
        ("an index below zero", A, {**bare, "index": -1}),
        ("an index past the head", A, {**bare, "index": 8}),
        ("the wrong index", A, {**bare, "index": 1}),
        ("a path with a number", A, {**bare, "inclusionProof": [1]}),
        ("a path that is text", A, {**bare, "inclusionProof": "u"}),
        ("no tree head", A, {**bare, "treeHead": None}),
        ("an entry that is null", A, {**bare, "entry": None}),
        ("evidence that is text", A, "evidence"),
        ("an entry that is a number", 5, bare),
    ]
    for name, entry, evidence in variants:
        case(
            f"positions: {name}",
            {
                "fn": "pacing.ordering.provenPositions",
                "log": TRUSTED,
                "entry": entry,
                "evidence": evidence,
            },
            lambda: {
                "positions": positions_json(
                    o.proven_positions(entry, evidence, log_of(TRUSTED)), evidence
                )
            },
        )
        case(
            f"position: {name}",
            {
                "fn": "pacing.ordering.provePosition",
                "log": TRUSTED,
                "record": entry,
                "evidence": evidence,
            },
            lambda: {
                "position": (
                    positions_json([o.prove_position(entry, evidence, log_of(TRUSTED))], evidence)[
                        0
                    ]
                    if o.prove_position(entry, evidence, log_of(TRUSTED)) is not None
                    else None
                )
            },
        )


def _forms() -> None:
    proofs = dict(A, proof=[A_CONTEXT["proof"], A_OTHER_CONTEXT["proof"], 3])
    numbers = {"@context": [1], "proof": {"@context": [True], "v": 1.0}}
    forms = [
        ("a signed record", A),
        ("with the proof context", A_CONTEXT),
        ("with another proof context", A_OTHER_CONTEXT),
        ("a draft", A_DRAFT),
        ("a proof set", proofs),
        ("numbers equal as Python counts them", numbers),
        ("a null context and none", {"a": 1, "proof": {"@context": None}}),
        ("floats", {"a": 1.0, "b": 1e30, "c": -0.0}),
        ("a float written in full digits", {"a": 1e20, "proof": {}}),
        ("canonical text", A_TEXT),
        ("canonical text with the proof context", _common._exact_bytes(A_CONTEXT).decode()),
        ("spaced text", SPACED),
        ("text that is not JSON", "{not json"),
        ("plain text", "a plain entry"),
        ("an empty string", ""),
        ("text of a list", "[1]"),
        ("text with space first", ' \t{"a":1}'),
        ("text with NaN", '{"a":NaN}'),
        ("text with Infinity", '{"a":-Infinity,"b":[Infinity,{}]}'),
        ("text with a name twice", '{"a":1,"a":2}'),
        ("text with half a surrogate", '{"a":"\\ud800"}'),
        ("text with a bad escape", '{"a":"\\x"}'),
        ("text with a control character", '{"a":"\n"}'),
        ("text with a leading zero", '{"a":01}'),
        ("text with a bare point", '{"a":1.}'),
        ("text with a trailing comma", '{"a":1,}'),
        ("text with more after it", '{"a":1} x'),
        ("deep canonical text", '{"a":' + "[" * 127 + "]" * 127 + "}"),
        ("text too deep", '{"a":' + "[" * 200 + "]" * 200 + "}"),
        ("deep spaced text", '{"a": ' + "[" * 200 + "]" * 200 + "}"),
        ("a number", 4),
        ("null", None),
        ("a list", [1]),
    ]
    for name, value in forms:
        case(
            f"as record: {name}",
            {"fn": "pacing.ordering.asRecord", "entry": value},
            lambda: {"record": o.as_record(value)},
        )
        case(
            f"is opaque: {name}",
            {"fn": "pacing.ordering.isOpaque", "entry": value},
            lambda: {"opaque": o.is_opaque(value)},
        )
        case(
            f"signed form: {name}",
            {"fn": "pacing.ordering.signedForm", "record": value},
            lambda: {"record": o.signed_form(value)},
        )
        case(
            f"position key: {name}",
            {"fn": "pacing.ordering.positionKey", "record": value},
            lambda: {"key": o.position_key(value)},
        )
        case(
            f"content key: {name}",
            {"fn": "pacing.ordering.contentKey", "record": value},
            lambda: {"key": o.content_key(value)},
        )


def digest_held(entry) -> bytes:
    """What Python holds for an entry a request marks as a digest; text that
    is not one stands in as bytes of the wrong length."""
    try:
        return transparency._unmb(entry)
    except transparency.TransparencyError:
        return b"not a digest"


def _scans() -> None:
    held = _common.mb64(o._leaf(C))
    by_digest = ENTRIES[:7] + [held]
    for name, spec, entries, marked in (
        ("the whole log", TRUSTED, ENTRIES, []),
        ("more entries than the head", trusted(OLD), ENTRIES, []),
        ("one held by digest", TRUSTED, by_digest, [7]),
        ("a digest not marked", TRUSTED, by_digest, []),
        ("a digest that is not one", TRUSTED, ENTRIES, [1]),
        ("no entries", TRUSTED, None, []),
        ("no entries and no head", trusted(None), None, []),
        ("an empty log", trusted(EMPTY), [], []),
        ("entries that are text", TRUSTED, "entries", []),
        ("entries that are an object", TRUSTED, {"a": 1}, []),
        ("too few entries", TRUSTED, ENTRIES[:7], []),
        ("an entry changed", TRUSTED, [B] + ENTRIES[1:], []),
        ("an entry that is a number", TRUSTED, [A, 5] + ENTRIES[2:], []),
        ("a root that is not a hash", trusted(head(TREE, 8, "30", rootHash="x")), ENTRIES, []),
        (
            "a root written with padding",
            trusted(head(TREE, 8, "30", rootHash=_common.mb64(TREE.root()) + "=")),
            ENTRIES,
            [],
        ),
    ):

        def run():
            given = entries
            if isinstance(entries, list):
                given = [digest_held(e) if i in marked else e for i, e in enumerate(entries)]
            log = log_of(spec)
            index = None
            if given is None:
                reason = o.read_log(log, None)[1]
            else:
                try:
                    scan = o.LogScan(log, given)
                    reason = None
                except o.LogScanError as exc:
                    reason, index = exc.reason, exc.index
            if reason is not None:
                return {
                    "reason": reason,
                    "index": index,
                    "size": None,
                    "loggedBy": None,
                    "opaque": None,
                    "firstIndexes": None,
                }
            return {
                "reason": None,
                "index": None,
                "size": scan.size,
                "loggedBy": spec["head"]["validFrom"],
                "opaque": list(scan.opaque),
                "firstIndexes": scan._first,
            }

        case(
            f"read log: {name}",
            {
                "fn": "pacing.ordering.readLog",
                "log": spec,
                "entries": entries,
                "digestEntries": marked,
            },
            run,
        )


def _indexes() -> None:
    subjects = [
        {"logIndex": 3},
        {"logIndex": 0},
        {"logIndex": -1},
        {"logIndex": True},
        {"logIndex": 3.0},
        {"logIndex": "3"},
        {"logIndex": None},
        {"other": 3},
        "text",
        None,
    ]
    for number, subject in enumerate(subjects):
        case(
            f"asserted index {number}",
            {"fn": "pacing.ordering.assertedIndex", "subject": subject},
            lambda: {"index": o.asserted_index(subject)},
        )
        case(
            f"claimed index {number}",
            {"fn": "pacing.ordering.claimedIndexConflicts", "subject": subject, "proven": 3},
            lambda: {"conflicts": o.claimed_index_conflicts(subject, 3)},
        )
    case(
        "claimed index in another field",
        {
            "fn": "pacing.ordering.claimedIndexConflicts",
            "subject": {"at": 2},
            "proven": 3,
            "field": "at",
        },
        lambda: {"conflicts": o.claimed_index_conflicts({"at": 2}, 3, "at")},
    )
    filed = {o.position_key(A): {"index": 0}}
    for name, evidence, record in (
        ("the record", filed, A),
        ("its other form", filed, A_CONTEXT),
        ("another record", filed, B),
        ("a record that is a number", filed, 1),
        ("evidence that is a list", [], A),
    ):
        case(
            f"evidence for: {name}",
            {"fn": "pacing.ordering.evidenceFor", "evidence": evidence, "record": record},
            lambda: {"evidence": o.evidence_for(evidence, record)},
        )


def build() -> str:
    CASES.clear()
    _heads()
    _consistency()
    _evidence()
    _positions()
    _forms()
    _scans()
    _indexes()
    return json.dumps({"cases": CASES}, indent=1) + "\n"


def main() -> int:
    text = build()
    if "--check" in sys.argv[1:]:
        if OUT.read_text() != text:
            print(f"{OUT} is out of date. Run {__file__}")
            return 1
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
