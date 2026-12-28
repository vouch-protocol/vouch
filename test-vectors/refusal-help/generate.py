"""
Generate the shared fleet code cases (test-vectors/refusal-help/fleet-codes.json).

A fleet chain is a list of credentials presented one by one, the root grant
first and the action last. When such a chain is refused, the answer carries one
fixed code, spelled the same in every language. Python is the source of truth.
Every other language must refuse every case with the same code (null: no code).

The Rust core (and so Go, C, C++, .NET, JVM and Swift) verifies every
credential before it walks the links, and Python and TypeScript check each
link before they verify the credential below it. So a chain with two faults
can get another reason and code from the core. Such a case also carries
coreReason and coreCode, the core's answer, and those languages check that.

Every identity is a did:key from a fixed seed and every time is fixed, so the
file is byte-for-byte reproducible. Windows that must be open run from 2025 to
2099, and windows that must be over are in 2020.

Run from the repo root:  PYTHONPATH=. python test-vectors/refusal-help/generate.py
"""

import copy
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch import credential as vc
from vouch.crypto import data_integrity, multikey
from vouch.delegation.grants import PARENT_GRANT_DIGEST, grant_digest
from vouch.identity.fleet import verify_delegated_chain

OPEN = (datetime(2025, 1, 1, tzinfo=timezone.utc), datetime(2099, 1, 1, tzinfo=timezone.utc))
LONGER = (OPEN[0], datetime(2099, 6, 1, tzinfo=timezone.utc))
OVER = (datetime(2020, 1, 1, tzinfo=timezone.utc), datetime(2020, 1, 2, tzinfo=timezone.utc))
LATER = (datetime(2098, 1, 1, tzinfo=timezone.utc), datetime(2099, 1, 1, tzinfo=timezone.utc))
ACTION, TARGET, RESOURCE = "read", "reports-api", "https://reports.example/2026"


class _Key:
    def __init__(self, name: str) -> None:
        seed = hashlib.sha256(f"vouch-fleet-code-vector:{name}".encode()).digest()
        self.private = Ed25519PrivateKey.from_private_bytes(seed)
        raw = self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.multikey = multikey.encode_ed25519_public(raw)
        self.did = "did:key:" + self.multikey


ROOT, A, B, OTHER = (_Key(name) for name in ("root", "a", "b", "other"))
_count = 0


def _credential(issuer, to=None, window=OPEN, parent=None, resource=RESOURCE, key=None, edit=None):
    """A signed grant (``to`` names who gets it) or, without ``to``, an action."""
    global _count
    _count += 1
    intent = {"action": ACTION, "target": TARGET, "resource": resource}
    if to is not None:
        intent["delegatee"] = to.did
    cred = vc.build_vouch_credential(
        issuer_did=issuer.did,
        intent=intent,
        valid_seconds=int((window[1] - window[0]).total_seconds()),
        credential_id=f"urn:uuid:00000000-0000-4000-c000-{_count:012d}",
        valid_from=window[0],
    )
    if parent is not None:
        cred["credentialSubject"][PARENT_GRANT_DIGEST] = grant_digest(parent)
    if edit is not None:
        edit(cred)
    cred["proof"] = data_integrity.build_proof(
        cred,
        (key or issuer).private,
        f"{issuer.did}#{issuer.multikey}",
        created=window[0],
    )
    return cred


def _changed(cred):
    """The credential with its resource changed after it was signed."""
    cred = copy.deepcopy(cred)
    cred["credentialSubject"]["intent"]["resource"] = RESOURCE + "/changed"
    return cred


def _without_proof(cred):
    return {k: v for k, v in cred.items() if k != "proof"}


def _drop_vouch_context(cred):
    cred["@context"] = cred["@context"][:1]


def _specs():
    grant = _credential(ROOT, A)
    action = _credential(A)
    to_root = _credential(A, ROOT, parent=grant)
    return (
        [
            ("grant_tampered", [_changed(grant), action], "link_signature_invalid"),
            (
                "grant_signed_by_another_key",
                [_credential(ROOT, A, key=OTHER), action],
                "link_signature_invalid",
            ),
            ("grant_without_proof", [_without_proof(grant), action], "link_signature_invalid"),
            ("grant_expired", [_credential(ROOT, A, OVER), action], "outside_validity_window"),
            (
                "grant_not_yet_valid",
                [_credential(ROOT, A, LATER), action],
                "outside_validity_window",
            ),
            (
                "grant_expired_and_tampered",
                [_changed(_credential(ROOT, A, OVER)), action],
                "outside_validity_window",
            ),
            (
                "grant_without_context",
                [_credential(ROOT, A, edit=_drop_vouch_context), action],
                "malformed_delegation",
            ),
            ("grant_without_delegatee", [_credential(ROOT), action], "malformed_delegation"),
            ("empty_chain", [], "malformed_delegation"),
            ("leaf_tampered", [grant, _changed(action)], None),
            ("leaf_expired", [grant, _credential(A, window=OVER)], None),
            ("root_not_trusted", [_credential(OTHER, A), action], "untrusted_principal"),
            ("wrong_holder", [grant, _credential(B)], "subject_issuer_mismatch"),
            (
                "wider_leaf",
                [grant, _credential(A, resource="https://reports.example/2025")],
                "scope_exceeds_parent",
            ),
            ("longer_leaf", [grant, _credential(A, window=LONGER)], "scope_exceeds_parent"),
            ("cycle", [grant, to_root, _credential(ROOT)], "delegation_cycle"),
            (
                "first_grant_names_a_parent",
                [_credential(ROOT, A, parent=_credential(OTHER, ROOT)), action],
                "delegation_parent_mismatch",
            ),
        ]
        + _two_faults(grant)
        + _long_values(grant)
    )


def _set(path, value):
    """An edit that puts ``value`` at ``path`` inside the credential."""

    def edit(cred):
        *above, last = path
        here = cred
        for name in above:
            here = here[name]
        here[last] = value

    return edit


def _core(reason, code):
    """The core's own answer for a case where its order gives another one."""
    return {"coreReason": reason, "coreCode": code}


def _two_faults(grant):
    """Chains with two faults. Python and TypeScript check the link to the
    grant above before the credential below it, so they name the broken link.
    The core verifies every credential first, so it names the first credential
    that does not verify, or the first link that fails after that."""
    sub_by_b = _credential(B, OTHER, OVER, parent=grant)
    wider_sub = _credential(A, B, parent=grant, resource="https://reports.example")
    failed = "credential 1 failed verification"
    wider = f"link 0: resource {'https://reports.example'!r} is not within the granted {RESOURCE!r}"
    return [
        (
            "stranger_leaf_also_expired",
            [grant, _credential(B, window=OVER)],
            "subject_issuer_mismatch",
            None,
            _core(failed, None),
        ),
        (
            "stranger_sub_grant_also_expired",
            [grant, sub_by_b, _credential(OTHER)],
            "subject_issuer_mismatch",
            None,
            _core(failed, "outside_validity_window"),
        ),
        (
            "stranger_sub_grant_also_changed",
            [grant, _changed(sub_by_b), _credential(OTHER)],
            "subject_issuer_mismatch",
            None,
            # Expired and changed: the window is checked first.
            _core(failed, "outside_validity_window"),
        ),
        (
            "wider_sub_grant_then_stranger_leaf",
            [grant, wider_sub, _credential(OTHER)],
            "subject_issuer_mismatch",
            None,
            _core(wider, "scope_exceeds_parent"),
        ),
        (
            "no_delegatee_and_expired_leaf",
            [_credential(ROOT), _credential(A, window=OVER)],
            "malformed_delegation",
            None,
            _core(failed, None),
        ),
        (
            "revoked_delegatee_and_changed_leaf",
            [grant, _changed(_credential(A))],
            "delegation_revoked",
            [A.did],
            _core(failed, None),
        ),
    ]


def _long_values(grant):
    """A value of 9,000 characters inside the reason keeps the code."""
    long = "x" * 9000
    long_id = "urn:uuid:" + long
    return [
        (
            "long_resource",
            [grant, _credential(A, resource="https://reports.example/2025/" + long)],
            "scope_exceeds_parent",
        ),
        (
            "long_root_did",
            [_credential(ROOT, A, edit=_set(["issuer"], "did:example:" + long)), _credential(A)],
            "untrusted_principal",
        ),
        (
            "long_delegatee",
            [
                _credential(
                    ROOT,
                    edit=_set(["credentialSubject", "intent", "delegatee"], "did:key:z" + long),
                ),
                _credential(A),
            ],
            "subject_issuer_mismatch",
        ),
        (
            "long_leaf_issuer",
            [grant, _credential(A, edit=_set(["issuer"], "did:key:z" + long))],
            "subject_issuer_mismatch",
            None,
            # The core finds no key for that issuer before it walks the links.
            _core("credential 1 failed verification", None),
        ),
        (
            "long_revoked_id",
            [grant, _credential(A, edit=_set(["id"], long_id))],
            "delegation_revoked",
            [long_id],
        ),
    ]


def build():
    """Every case, with the answer Python gives it."""
    global _count
    _count = 0  # the same credential ids each time
    roots = {ROOT.did: ROOT.multikey}
    cases = []
    for name, credentials, code, *more in _specs():
        revoked = more[0] if more else None
        core = more[1] if len(more) > 1 else None
        result = verify_delegated_chain(
            credentials,
            trusted_root=roots,
            allow_did_resolution=False,
            replay_store=False,
            revoked=revoked,
            # The chains are signed with the Ed25519 proof alone: each code
            # is the one of the fault itself, under the opt-out.
            require_post_quantum=False,
        )
        assert not result.ok, name
        assert result.code == code, (name, result.reason, result.code)
        case = {
            "name": name,
            "trustedRoots": roots,
            "requirePostQuantum": False,
            "credentials": credentials,
        }
        if revoked is not None:
            case["revoked"] = revoked
        case.update({"reason": result.reason, "code": result.code})
        if core is not None:
            case.update(core)
        cases.append(case)
    return {
        "about": (
            "Shared cases for the code of a refused fleet chain (credentials presented one by "
            "one, the root grant first). Every language must refuse each case and give this "
            "code. null means no code. revoked, when present, lists the revoked identifiers. "
            "requirePostQuantum is false on every case: the chains carry the Ed25519 proof "
            "alone, so a verifier checks them with the post-quantum opt-out. The "
            "reason is the Python text; another language may word it differently. A chain "
            "with two faults can get another reason and code from the Rust core, which "
            "verifies every credential before it walks the links: coreReason and coreCode, "
            "when present, are its answer, for Rust, Go, C, C++, .NET, JVM and Swift. Made by "
            "test-vectors/refusal-help/generate.py."
        ),
        "cases": cases,
    }


def main() -> None:
    out = Path(__file__).resolve().parent / "fleet-codes.json"
    out.write_text(json.dumps(build(), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
