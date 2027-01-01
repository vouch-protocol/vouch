#!/usr/bin/env python3
"""
A signed record is accepted only when its signature was checked
(test-vectors/record-keys/vector.json).

A log's tree head and an outcome commitment each name the party that signed
them. A did:key party holds its one key, so a check with no key uses the key
in the DID. For any other party, such as a did:web, only the caller knows the
key. A check with no key for such a party is never a yes: it answers
``log_public_key_required`` (a tree head) or ``committer_public_key_required``
(a commitment), once everything else holds. A check that fails for another
reason gives that reason first.

``keys`` holds each public key twice: as Multikey text and as the 32 raw bytes
in standard base64. A case names the key it passes, or null for none.

- ``inclusion``: ``checkInclusion(entry, index, treeHead, proof, key)``, the
  answer is a reason or null.
- ``consistency``: ``checkConsistency(oldTreeHead, newTreeHead, proof, key)``,
  the answer is a reason or null.
- ``attestation``: ``verifyAttestation(attestation, settlerKey,
  commitment=commitment, committerKey=key)``, the answer is the list of
  reasons (empty when it holds).

A port may be stricter and require the key in every case, did:key or not.
It must never say yes where this file refuses.

Keys and records come from fixed seeds and times, so the file is the same each
time it is made. The seeds are published test keys: never use them for anything
else.

    python test-vectors/record-keys/generate.py          # rewrite
    python test-vectors/record-keys/generate.py --check  # compare
"""

import base64
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from vouch import Signer  # noqa: E402
from vouch.accountability import outcomes as oc  # noqa: E402
from vouch.accountability import transparency as tl  # noqa: E402
from vouch.crypto import data_integrity, multikey  # noqa: E402
from vouch.keys import _did_key_of_public_jwk, _ed25519_jwk_pair  # noqa: E402

OUT = Path(__file__).with_name("vector.json")
AT = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
LATER = datetime(2026, 12, 15, 9, 0, tzinfo=timezone.utc)
TERMS = {"method": "market-settlement", "resolutionCriteria": "price at expiry"}


def party(seed_byte, did=None):
    private, public = _ed25519_jwk_pair(bytes([seed_byte]) * 32)
    signer = Signer(private_key=private, did=did or _did_key_of_public_jwk(public))
    raw = signer._raw_priv.public_key().public_bytes_raw()
    return signer, {
        "multikey": multikey.encode_ed25519_public(raw),
        "base64": base64.b64encode(raw).decode("ascii"),
    }


def resign(record, signer, when):
    """The record with a proof made at a fixed time, so the file is stable."""
    record = {k: v for k, v in record.items() if k != "proof"}
    record["proof"] = data_integrity.build_proof(
        record, signer._raw_priv, signer.verification_method_id(), created=when
    )
    return record


PARTIES = {
    "webLog": party(0x51, "did:web:log.example.com"),
    "keyLog": party(0x52),
    "webCommitter": party(0x53, "did:web:forecaster.example.com"),
    "keyCommitter": party(0x54),
    "settler": party(0x55),
    "stranger": party(0x56, "did:web:stranger.example.com"),
}
ENTRIES = [{"action": "transfer_funds", "amount": "usd:%d" % (100 * i)} for i in range(5)]


def heads(signer):
    log = tl.TransparencyLog()
    old = None
    for i, entry in enumerate(ENTRIES):
        log.append(entry)
        if i == 2:
            old = tl.sign_tree_head(
                signer,
                log,
                log_id="https://log.example.com/actions",
                timestamp=AT,
                credential_id="urn:uuid:00000000-0000-4000-8000-000000000001",
                post_quantum=False,
            )
    new = tl.sign_tree_head(
        signer,
        log,
        log_id="https://log.example.com/actions",
        timestamp=LATER,
        credential_id="urn:uuid:00000000-0000-4000-8000-000000000002",
        post_quantum=False,
    )
    return resign(old, signer, AT), resign(new, signer, LATER), log


def edited(record, path, value):
    record = copy.deepcopy(record)
    target = record
    for name in path[:-1]:
        target = target[name]
    target[path[-1]] = value
    return record


def log_cases():
    inclusion, consistency = [], []
    for log_name, other in (("webLog", "stranger"), ("keyLog", "stranger")):
        signer, _ = PARTIES[log_name]
        old, new, log = heads(signer)
        proof, steps = log.inclusion_proof(1), log.consistency_proof(3)
        later = edited(new, ["validFrom"], "2027-01-01T00:00:00Z")
        wrong_index = 3
        for label, head, index, key in (
            ("no_key", new, 1, None),
            ("its_key", new, 1, log_name),
            ("wrong_key", new, 1, other),
            ("signed_fields_changed_no_key", later, 1, None),
            ("signed_fields_changed_its_key", later, 1, log_name),
            ("entry_not_at_index_no_key", new, wrong_index, None),
            ("unsigned_no_key", {k: v for k, v in new.items() if k != "proof"}, 1, None),
        ):
            inclusion.append(
                {
                    "name": f"{log_name}_{label}",
                    "entry": ENTRIES[1],
                    "index": index,
                    "treeHead": head,
                    "proof": proof,
                    "key": key,
                }
            )
        for label, a, b, key in (
            ("no_key", old, new, None),
            ("its_key", old, new, log_name),
            ("wrong_key", old, new, other),
            ("signed_fields_changed_no_key", old, later, None),
            ("signed_fields_changed_its_key", old, later, log_name),
            ("newer_head_first_no_key", new, old, None),
        ):
            consistency.append(
                {
                    "name": f"{log_name}_{label}",
                    "oldTreeHead": a,
                    "newTreeHead": b,
                    "proof": steps,
                    "key": key,
                }
            )
    return inclusion, consistency


def attestation_cases():
    settler, _ = PARTIES["settler"]
    cases = []
    for committer_name in ("webCommitter", "keyCommitter"):
        committer, _ = PARTIES[committer_name]
        commitment, secret = oc.commit_outcome(
            committer,
            claim={"asset": "XYZ", "direction": "up"},
            settlement=TERMS,
            private=True,
            salt=bytes([0x77]) * 16,
            valid_from=AT,
            credential_id=f"urn:uuid:00000000-0000-4000-8000-0000000001{len(cases):02d}",
            post_quantum=False,
        )
        commitment = resign(commitment, committer, AT)
        attestation = oc.attest_outcome(
            settler,
            commitment=commitment,
            outcome={"result": "up"},
            secret=secret,
            matches=True,
            valid_from=LATER,
            credential_id=f"urn:uuid:00000000-0000-4000-8000-0000000002{len(cases):02d}",
            post_quantum=False,
        )
        attestation = resign(attestation, settler, LATER)
        changed = edited(commitment, ["credentialSubject", "settlement", "method"], "coin toss")
        other_subject = edited(commitment, ["credentialSubject", "id"], "did:web:other.example")
        for label, given, key in (
            ("no_key", commitment, None),
            ("its_key", commitment, committer_name),
            ("wrong_key", commitment, "stranger"),
            ("signed_fields_changed_no_key", changed, None),
            ("signed_fields_changed_its_key", changed, committer_name),
            ("other_subject_no_key", other_subject, None),
            ("unsigned_no_key", {k: v for k, v in commitment.items() if k != "proof"}, None),
        ):
            cases.append(
                {
                    "name": f"{committer_name}_{label}",
                    "attestation": attestation,
                    "settlerKey": "settler",
                    "commitment": given,
                    "key": key,
                }
            )
    return cases


def key_text(name):
    return None if name is None else PARTIES[name][1]["multikey"]


def build():
    inclusion, consistency = log_cases()
    attestation = attestation_cases()
    for case in inclusion:
        case["expected"] = tl.check_inclusion(
            case["entry"],
            case["index"],
            case["treeHead"],
            case["proof"],
            log_public_key=key_text(case["key"]),
            require_post_quantum=False,
        )
    for case in consistency:
        case["expected"] = tl.check_consistency(
            case["oldTreeHead"],
            case["newTreeHead"],
            case["proof"],
            log_public_key=key_text(case["key"]),
            require_post_quantum=False,
        )
    for case in attestation:
        case["expected"] = oc.verify_attestation_reasons(
            case["attestation"],
            key_text(case["settlerKey"]),
            commitment=case["commitment"],
            committer_public_key=key_text(case["key"]),
            require_post_quantum=False,
        )[2]
    return {
        "description": __doc__.strip().split("\n\n")[0].replace("\n", " "),
        "keys": {name: {"did": signer.did, **forms} for name, (signer, forms) in PARTIES.items()},
        "inclusion": inclusion,
        "consistency": consistency,
        "attestation": attestation,
    }


def main():
    text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT} is out of date: run {Path(__file__).name}")
            return 1
        print(f"{OUT} is up to date")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
