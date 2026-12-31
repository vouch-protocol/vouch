#!/usr/bin/env python3
"""
Generate the vectors of ``pacing.dissent`` from Python, the reference.

Each case is one request of the core and the answer Python gives for the same
input, or ``"error": true`` where Python raises. Sealing uses fresh random
keys, so the sealed objects here are made with fixed test keys, and a case of
a rule that seals carries ``"opens"``: the concern its sealed object must give
back with the escrow key of the file.

Run:

    PYTHONPATH=. python test-vectors/pacing/gen_dissent.py          # write
    PYTHONPATH=. python test-vectors/pacing/gen_dissent.py --check  # compare
"""

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from generate import OTHER_DIGITS

from vouch.profiles.pacing import _common, dissent

OUT = Path(__file__).resolve().parent / "dissent.json"
b = _common.mb64

ESCROW_PRIVATE = bytes([71] * 32)
ESCROW_PUBLIC = (
    X25519PrivateKey.from_private_bytes(ESCROW_PRIVATE)
    .public_key()
    .public_bytes(Encoding.Raw, PublicFormat.Raw)
)
SALT = bytes([72] * 16)
BLINDING = bytes([73] * 32)
NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)

CASES = []


def case(name, fn, request, run, **more):
    """One request and what Python answers for it."""
    entry = {"name": name, "request": {"fn": f"pacing.dissent.{fn}", **request}, **more}
    try:
        entry["answer"] = run()
    except Exception:
        entry["error"] = True
    CASES.append(entry)


def text(moment):
    out = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if moment.microsecond:
        out += f".{moment.microsecond:06d}"
    return out + "Z"


def seal(value):
    """``seal_concern`` with a fixed ephemeral key and nonce, so the file repeats."""
    key = X25519PrivateKey.from_private_bytes(bytes([74] * 32))
    with mock.patch.object(dissent.X25519PrivateKey, "generate", return_value=key):
        with mock.patch.object(dissent.secrets, "token_bytes", return_value=bytes([75] * 12)):
            return dissent.seal_concern(value, ESCROW_PUBLIC)


def concern_case(name, **request):
    names = {
        "subjectDescriptor": "subject_descriptor",
        "statement": "statement",
        "evidenceAnchors": "evidence_anchors",
        "releaseConditions": "release_conditions",
        "corroborationThreshold": "corroboration_threshold",
        "maxGapSeconds": "max_gap_seconds",
    }

    def run():
        kwargs = {names[k]: v for k, v in request.items() if k in names}
        if "timeLock" in request:
            kwargs["time_lock"] = _common.parse_iso(request["timeLock"])
        return {"concern": dissent.concern_object(**kwargs)}

    case(name, "concernObject", request, run)


def _concerns():
    base = {"subjectDescriptor": "model-x eval", "statement": "the numbers were changed"}
    concern_case("the least a concern holds", **base)
    concern_case(
        "everything given",
        **base,
        evidenceAnchors={"report": "uAbc", "count": 3, "flag": True, "none": None, "list": [1]},
        releaseConditions=[
            "time-lock-expiry",
            "author-liveness-lapse",
            "corroboration-threshold",
            "author-release",
            "author-release",
        ],
        timeLock="2026-02-01T10:20:30.5Z",
        corroborationThreshold=3,
        maxGapSeconds=86400,
    )
    concern_case("conditions given as an object", **base, releaseConditions={"author-release": 1})
    concern_case("conditions that are empty text", **base, releaseConditions="")
    concern_case("conditions that are text", **base, releaseConditions="author-release")
    concern_case("conditions that are a number", **base, releaseConditions=5)
    concern_case("an unknown condition", **base, releaseConditions=["whim"])
    concern_case("a condition that is a list", **base, releaseConditions=[["author-release"]])
    concern_case("no statement", subjectDescriptor="x", statement="")
    concern_case("a subject that is zero", subjectDescriptor=0, statement="x")
    concern_case("liveness with no gap", **base, releaseConditions=["author-liveness-lapse"])
    concern_case(
        "a gap that is true",
        **base,
        releaseConditions=["author-liveness-lapse"],
        maxGapSeconds=True,
    )
    concern_case(
        "a threshold of one",
        **base,
        releaseConditions=["corroboration-threshold"],
        corroborationThreshold=1,
    )
    concern_case("a threshold nothing declares", **base, corroborationThreshold="4")
    concern_case("a threshold that is a float", **base, corroborationThreshold=2.9)
    for label, text in OTHER_DIGITS:
        concern_case(f"a threshold in {label}", **base, corroborationThreshold=text)
    concern_case("a gap that is not a number", **base, maxGapSeconds="soon")
    concern_case("evidence that is a list", **base, evidenceAnchors=[1])
    concern_case("empty evidence", **base, evidenceAnchors={})


def concern_of(**extra):
    return {"subjectDescriptor": "model-x eval", "statement": "s", **extra}


def _seals():
    for name, descriptor, salt in (
        ("a tag", "model-x eval", SALT),
        ("an empty descriptor", "", SALT),
        ("a long salt", "é", bytes([9] * 80)),
        ("a short salt", "x", bytes([1] * 15)),
    ):
        case(
            name,
            "subjectTag",
            {"subjectDescriptor": descriptor, "registrySalt": b(salt)},
            lambda d=descriptor, s=salt: {"subjectTag": dissent.subject_tag(d, s)},
        )

    concern = concern_of(releaseConditions=["author-release"], count=2.5)
    sealed = seal(concern)

    def unseal(name, value, key=ESCROW_PRIVATE):
        case(
            name,
            "unsealConcern",
            {"sealed": value, "escrowPrivateKey": b(key)},
            lambda: {"concern": dissent.unseal_concern(value, key)},
        )

    unseal("a sealed concern", sealed)
    unseal("letters that are skipped", {**sealed, "nonce": sealed["nonce"] + " !"})
    unseal("another key", sealed, bytes([70] * 32))
    unseal("a short key", sealed, bytes([71] * 31))
    unseal("another algorithm", {**sealed, "algorithm": "none"})
    unseal("no nonce", {k: v for k, v in sealed.items() if k != "nonce"})
    unseal("a changed ciphertext", {**sealed, "ciphertext": sealed["ciphertext"][:-4] + "AAAA"})
    unseal("a public key of zeros", {**sealed, "ephemeralPublicKey": b(bytes(32))})
    unseal("a sealed object that is text", "sealed")

    for name, key in (("a short public key", bytes(31)), ("a public key of zeros", bytes(32))):
        case(
            name,
            "sealConcern",
            {"concern": concern, "escrowPublicKey": b(key)},
            lambda k=key: {"sealed": dissent.seal_concern(concern, k)},
        )
    case(
        "sealing",
        "sealConcern",
        {"concern": concern, "escrowPublicKey": b(ESCROW_PUBLIC)},
        lambda: {"sealed": sealed},
        opens=concern,
    )

    def register(name, value, blinding=BLINDING, salt=SALT, **more):
        request = {
            "concern": value,
            "escrowPublicKey": b(ESCROW_PUBLIC),
            "registrySalt": b(salt),
            "blinding": b(blinding),
        }

        def run():
            made = dissent.register_concern(
                value,
                escrow_public_key=ESCROW_PUBLIC,
                registry_salt=salt,
                blinding=blinding,
            )
            entry = {
                "commitment": made.commitment,
                "sealed": seal(value),
                "subjectTag": made.subject_tag,
            }
            return {
                **entry,
                "blinding": b(made.blinding),
                "entryDigest": b(_common.digest_bytes(entry)),
            }

        case(name, "registerConcern", request, run, **more)

    register("a registration", concern, opens=concern)
    register("no descriptor", {"statement": "s"}, opens={"statement": "s"})
    register("a short blinding", concern, blinding=bytes(15))
    register("a short salt for a registration", concern, salt=bytes(15))
    register("a concern that is a list", [1])
    register("a float with no exact text", {"statement": "s", "n": 1e20})


def entry(commitment, tag="uTag", **extra):
    return {"commitment": commitment, "subjectTag": tag, **extra}


ENTRIES = [
    entry("a"),
    entry("a"),
    entry("a", note=1),
    entry("b"),
    entry("c", tag="uOther"),
    entry("d"),
    entry(5),
    {"subjectTag": "uTag"},
    "not an entry",
    entry("e", tag=None),
]


def _counts():
    for name, tag, authors in (
        ("distinct commitments", "uTag", None),
        ("the word None", "None", None),
        ("by author", "uTag", {"a": "ann", "b": "ann", "d": "dee"}),
        ("authors that are empty or unknown", "uTag", {"a": "", "b": 5}),
        ("no known authors", "uTag", {}),
    ):
        request = {"entries": ENTRIES, "tag": tag}
        if authors is not None:
            request["authors"] = authors
        case(
            name,
            "corroborationCount",
            request,
            lambda t=tag, a=authors: {"count": dissent.corroboration_count(ENTRIES, t, authors=a)},
        )


def chain_json(chain):
    return {
        "commitment": chain.commitment,
        "lastSeen": None if chain.last_seen is None else text(chain.last_seen),
    }


def saved(commitment=None, last_seen=None):
    return {"commitment": commitment, "lastSeen": last_seen}


def load(state, now):
    with mock.patch.object(dissent, "now_utc", return_value=now):
        return dissent.LivenessChain(
            commitment=state.get("commitment"), last_seen=state.get("lastSeen")
        )


def _liveness():
    soon = text(NOW + timedelta(seconds=120))
    late = text(NOW + timedelta(seconds=121))
    for name, state in (
        ("a new chain", {}),
        ("a saved chain", saved("uC", "2026-01-01T00:00:00.000001+00:00")),
        ("an offset", saved(None, "2026-01-01T05:30:00+05:30")),
        ("two minutes ahead", saved(None, soon)),
        ("too far ahead", saved(None, late)),
        ("no timezone", saved(None, "2026-01-01T00:00:00")),
        ("a commitment that is a number", saved(5)),
    ):
        case(
            name,
            "livenessChain",
            {**state, "now": text(NOW)},
            lambda s=state: {"chain": chain_json(load(s, NOW))},
        )

    first, second, third = b"first secret", b"second", b"third"
    started = saved(
        b(dissent.hashlib.sha256(first).digest()),
        "2026-01-05T00:00:00Z",
    )

    def pulse(name, state, secret, next_secret, at_time=None):
        request = {
            "chain": state,
            "secret": b(secret),
            "nextSecret": b(next_secret),
            "now": text(NOW),
        }
        if at_time is not None:
            request["atTime"] = at_time

        def run():
            chain = load(state, NOW)
            moment = None if at_time is None else _common.parse_iso(at_time)
            with mock.patch.object(dissent, "now_utc", return_value=NOW):
                ok = chain.pulse(secret, next_secret, at_time=moment)
            return {"ok": ok, "chain": chain_json(chain)}

        case(name, "pulse", request, run)

    pulse("the first sign of life", saved(), first, second)
    pulse("the next one", started, first, second)
    pulse("a clock moved back", started, first, second, "2026-01-01T00:00:00Z")
    pulse("the wrong secret", started, third, second)
    pulse("dated ahead", started, first, second, late)
    pulse("an empty first secret", saved(), b"", second)
    pulse("an empty secret against a commitment", started, b"", second)
    pulse("an empty next secret", started, first, b"")
    pulse("an empty commitment", saved(""), first, second)

    def lapsed(name, state, gap, at_time):
        case(
            name,
            "lapsed",
            {"chain": state, "maxGapSeconds": gap, "atTime": at_time},
            lambda: {"lapsed": load(state, NOW).lapsed(gap, at_time=_common.parse_iso(at_time))},
        )

    lapsed("within the gap", started, 86400, "2026-01-06T00:00:00Z")
    lapsed("past the gap", started, 86400, "2026-01-06T00:00:00.000001Z")
    lapsed("never seen", saved("uC"), 0, "2027-01-01T00:00:00Z")
    lapsed("a gap that is text", started, "9", "2027-01-01T00:00:00Z")


def _releases():
    everything = concern_of(
        releaseConditions=sorted(dissent.KNOWN_RELEASE_CONDITIONS),
        timeLock="2026-02-01T00:00:00Z",
        corroborationThreshold=3,
        maxGapSeconds=86400,
    )
    quiet = saved("uC", "2026-01-05T00:00:00Z")
    entries = [entry("a"), entry("b"), entry("d")]
    names = {
        "authorReleased": "author_released",
        "escrowQuorumReleased": "escrow_quorum_released",
        "registryEntries": "registry_entries",
        "tag": "tag",
        "maxGapSeconds": "max_gap_seconds",
        "registryAuthors": "registry_authors",
    }

    def release(name, concern, at_time="2026-01-05T12:00:00Z", **extra):
        def run():
            kwargs = {names[k]: v for k, v in extra.items() if k in names}
            if "liveness" in extra:
                kwargs["liveness"] = load(extra["liveness"], NOW)
            released, met = dissent.evaluate_release(
                concern, at_time=_common.parse_iso(at_time), **kwargs
            )
            return {"released": released, "conditionsMet": met}

        case(name, "evaluateRelease", {"concern": concern, "atTime": at_time, **extra}, run)

    release("nothing met", everything)
    release(
        "every condition",
        everything,
        at_time="2026-02-01T00:00:00Z",
        authorReleased=True,
        escrowQuorumReleased=True,
        registryEntries=entries,
        tag="uTag",
        liveness=quiet,
    )
    release("a condition not declared", concern_of(releaseConditions=[]), authorReleased=True)
    release(
        "a longer gap", everything, "2026-01-07T00:00:00Z", liveness=quiet, maxGapSeconds=999999
    )
    release("a shorter gap", everything, liveness=quiet, maxGapSeconds=1)
    release(
        "liveness with no committed gap",
        concern_of(releaseConditions=["author-liveness-lapse"]),
        "2027-01-01T00:00:00Z",
        liveness=quiet,
    )
    release("too few registrations", everything, registryEntries=entries[:2], tag="uTag")
    release(
        "one author",
        everything,
        registryEntries=entries,
        tag="uTag",
        registryAuthors={"a": "ann", "b": "ann", "d": "ann"},
    )
    release("no entries", everything, tag="uTag")
    release(
        "a bad time lock",
        concern_of(releaseConditions=["time-lock-expiry"], timeLock="tomorrow"),
    )
    release("conditions that are a number", concern_of(releaseConditions=4))
    release("a concern that is a list", [1])

    revealed = concern_of(releaseConditions=["author-release"])
    commitment = _common.blinded_commitment(revealed, BLINDING)

    def verify(name, concern, blinding, registration):
        case(
            name,
            "verifyRelease",
            {
                "revealedConcern": concern,
                "blinding": b(blinding),
                "registrationEntry": registration,
            },
            lambda: {"reasons": dissent.verify_release(concern, blinding, registration)},
        )

    good = {"commitment": commitment}
    verify("the concern that was registered", revealed, BLINDING, good)
    verify("a changed concern", {**revealed, "statement": "t"}, BLINDING, good)
    verify("another blinding", revealed, bytes(32), good)
    verify("a short blinding", revealed, bytes(15), good)
    verify("no commitment", revealed, BLINDING, {})
    verify("an entry that is a list", revealed, BLINDING, [1])


def build() -> str:
    CASES.clear()
    _concerns()
    _seals()
    _counts()
    _liveness()
    _releases()
    data = {"escrowPrivateKey": b(ESCROW_PRIVATE), "cases": CASES}
    return json.dumps(data, indent=1, sort_keys=True) + "\n"


def main() -> int:
    text_ = build()
    if "--check" in sys.argv:
        if OUT.read_text() != text_:
            print(f"{OUT} is out of date")
            return 1
        return 0
    OUT.write_text(text_)
    return 0


if __name__ == "__main__":
    sys.exit(main())
