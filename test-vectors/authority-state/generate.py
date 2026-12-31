"""
Generate the shared Authority Freshness interop vector.

Python is the source of truth. The Rust core, the TypeScript SDK, and the Go
sidecar MUST:

  1. Reproduce `proofValue` exactly from (ed25519.seed_b64, unsigned_credential,
     verificationMethod, created). Ed25519, JCS, and SHA-256 are deterministic,
     so the AuthorityState proof is reproducible byte-for-byte.
  2. Verify `signed_credential` against ed25519.public_key_b64.
  3. Run `evaluate_authority_freshness` for each freshness case and match the
     expected allow/reason, proving the collapse rule is identical across
     languages.
  4. Give the expected verdict for every `verify_cases` entry (issuer and
     purpose binding, validity window shape, status and epoch shape). A
     refusal by error counts as false.

Run from the repo root:  python test-vectors/authority-state/generate.py
"""

import base64
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.crypto import data_integrity
from vouch.status.authority import build_authority_state

# Fixed 32-byte Ed25519 seed (test material only, never for production): the
# same all-zero-but-last-byte seed the eddsa-jcs-2022 vector uses.
SEED = bytes([0] * 31 + [1])

ISSUER_DID = "did:web:treasury.example.com"
VERIFICATION_METHOD = f"{ISSUER_DID}#key-1"
CREATED = "2026-07-26T10:00:00Z"
VALID_FROM = "2026-07-26T10:00:00Z"
VALID_UNTIL = "2026-07-26T10:05:00Z"
CREDENTIAL_ID = "urn:uuid:11111111-1111-4111-8111-111111111111"
AUTHORITY_EPOCH = 5


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _verify_cases(priv: Ed25519PrivateKey, unsigned: dict) -> list:
    """Negative (and a few positive-edge) cases for AuthorityState verify.

    Python is the reference: the cases are signed here and the expected verdict
    is checked against ``verify_authority_state`` before the vector is written.
    """
    import copy

    from vouch.status.authority import verify_authority_state

    created = datetime.fromisoformat(CREATED.replace("Z", "+00:00")).astimezone(timezone.utc)
    now = datetime(2026, 7, 26, 10, 2, 0, tzinfo=timezone.utc)

    def make(mutate=None, vm=VERIFICATION_METHOD, purpose="assertionMethod", splice=None):
        cred = copy.deepcopy(unsigned)
        if mutate:
            mutate(cred)
        cred["proof"] = data_integrity.build_proof(
            cred, priv, vm, proof_purpose=purpose, created=created
        )
        text = json.dumps(cred, separators=(",", ":"), ensure_ascii=False)
        if splice:
            old, new = splice
            assert old in text
            text = text.replace(old, new, 1)
        return text

    def subject(**kw):
        def fn(c):
            for k, v in kw.items():
                if v is _DELETE:
                    del c["credentialSubject"][k]
                else:
                    c["credentialSubject"][k] = v

        return fn

    def top(**kw):
        def fn(c):
            for k, v in kw.items():
                if v is _DELETE:
                    del c[k]
                else:
                    c[k] = v

        return fn

    specs = [
        ("valid", make(), True),
        ("proof_purpose_authentication", make(purpose="authentication"), False),
        ("proof_purpose_missing_value", make(purpose=""), False),
        ("verification_method_of_another_did", make(vm="did:web:evil.example#key-1"), False),
        ("verification_method_prefix_collision", make(vm=ISSUER_DID + ".evil#key-1"), False),
        ("issuer_is_an_object", make(top(issuer={"id": ISSUER_DID})), False),
        ("issuer_is_a_number", make(top(issuer=7)), False),
        ("issuer_is_empty", make(top(issuer=""), vm="#key-1"), False),
        ("issuer_is_a_one_entry_list", make(top(issuer=[ISSUER_DID])), True),
        ("valid_from_null", make(top(validFrom=None)), False),
        ("valid_until_null", make(top(validUntil=None)), False),
        ("valid_until_number", make(top(validUntil=1785060300)), False),
        ("valid_from_missing", make(top(validFrom=_DELETE)), False),
        ("valid_until_missing", make(top(validUntil=_DELETE)), False),
        ("type_as_a_string", make(top(type="AuthorityState")), True),
        ("type_with_a_non_string_entry", make(top(type=[1, "AuthorityState"])), False),
        ("type_with_a_null_entry", make(top(type=["AuthorityState", None])), False),
        ("type_without_authority_state", make(top(type=["VerifiableCredential"])), False),
        ("subject_is_a_list", make(top(credentialSubject=[])), False),
        ("status_missing", make(subject(status=_DELETE)), False),
        ("status_unknown", make(subject(status="bogus")), False),
        ("status_empty", make(subject(status="")), False),
        ("status_number", make(subject(status=5)), False),
        ("status_null", make(subject(status=None)), False),
        ("status_revoked_still_verifies", make(subject(status="revoked")), True),
        ("epoch_missing", make(subject(authorityEpoch=_DELETE)), False),
        ("epoch_negative", make(subject(authorityEpoch=-1)), False),
        ("epoch_string", make(subject(authorityEpoch="5")), False),
        ("epoch_boolean", make(subject(authorityEpoch=True)), False),
        ("epoch_null", make(subject(authorityEpoch=None)), False),
        ("epoch_fraction", make(subject(authorityEpoch=5.5)), False),
        ("epoch_float_with_point_zero", make(subject(authorityEpoch=5.0)), False),
        (
            "epoch_exponent_form",
            make(
                subject(authorityEpoch=100.0),
                splice=('"authorityEpoch":100.0', '"authorityEpoch":1e2'),
            ),
            False,
        ),
        (
            "epoch_minus_zero",
            make(subject(authorityEpoch=0), splice=('"authorityEpoch":0', '"authorityEpoch":-0')),
            True,
        ),
        (
            "epoch_minus_zero_point_zero",
            make(
                subject(authorityEpoch=0.0),
                splice=('"authorityEpoch":0.0', '"authorityEpoch":-0.0'),
            ),
            False,
        ),
        ("epoch_two_pow_53", make(subject(authorityEpoch=9007199254740992)), False),
        ("epoch_max_safe_integer", make(subject(authorityEpoch=9007199254740991)), True),
    ]
    cases = []
    for name, text, expected in specs:
        json.loads(text)  # every case is well-formed JSON text
        ok, _ = verify_authority_state(
            text, priv.public_key(), clock_skew_seconds=30, at_time=now, require_post_quantum=False
        )
        assert ok == expected, f"reference disagrees with the expected verdict for {name}"
        cases.append({"name": name, "credential_text": text, "expected_valid": expected})
    return cases


_DELETE = object()

# A second trusted authority (test material only).
SECOND_SEED = bytes([0] * 31 + [2])
SECOND_DID = "did:web:audit.example.com"


def _issuer_binding_cases(unsigned: dict) -> dict:
    """States checked against two trusted authorities. Python is the
    reference: each verdict is checked before the vector is written."""
    import copy

    from vouch.status.authority import verify_authority_state

    first = Ed25519PrivateKey.from_private_bytes(SEED)
    second = Ed25519PrivateKey.from_private_bytes(SECOND_SEED)
    created = datetime.fromisoformat(CREATED.replace("Z", "+00:00")).astimezone(timezone.utc)
    now = datetime(2026, 7, 26, 10, 2, 0, tzinfo=timezone.utc)

    def raw(key):
        return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    trusted = {ISSUER_DID: _b64(raw(first)), SECOND_DID: _b64(raw(second))}

    def make(key, issuer, vm_did):
        cred = copy.deepcopy(unsigned)
        cred["issuer"] = issuer
        cred["proof"] = data_integrity.build_proof(cred, key, vm_did + "#key-1", created=created)
        return json.dumps(cred, separators=(",", ":"), ensure_ascii=False)

    specs = [
        ("own_issuer_own_key", make(first, ISSUER_DID, ISSUER_DID), True),
        ("second_authority_own_key", make(second, SECOND_DID, SECOND_DID), True),
        ("signed_by_another_trusted_authority", make(second, ISSUER_DID, ISSUER_DID), False),
        (
            "untrusted_issuer",
            make(first, "did:web:rogue.example.com", "did:web:rogue.example.com"),
            False,
        ),
    ]
    keys = {
        did: first.public_key() if did == ISSUER_DID else second.public_key() for did in trusted
    }
    cases = []
    for name, text, expected in specs:
        ok, _ = verify_authority_state(
            text,
            trusted_authorities=keys,
            clock_skew_seconds=30,
            at_time=now,
            require_post_quantum=False,
        )
        assert ok == expected, f"reference disagrees with the expected verdict for {name}"
        cases.append({"name": name, "credential_text": text, "expected_valid": expected})
    # An empty trusted-authority map or list is a configuration error in
    # every language: it is raised (thrown, returned as an error), never
    # read as "trust no one" or "trust anyone".
    empty_cases = []
    for name, empty in (("empty_map", {}), ("empty_list", [])):
        try:
            verify_authority_state(
                specs[0][1],
                trusted_authorities=empty,
                clock_skew_seconds=30,
                at_time=now,
                require_post_quantum=False,
            )
        except ValueError:
            pass
        else:
            raise AssertionError(f"the reference took an empty trusted-authority {name}")
        empty_cases.append(
            {
                "name": name,
                "credential_text": specs[0][1],
                "trusted_authorities": empty,
                "expected_error": True,
            }
        )
    return {"trusted": trusted, "cases": cases, "empty": empty_cases}


def _digest_cases(signed: dict) -> list:
    from vouch.status.authority import AuthorityStateError, authority_state_digest

    text = json.dumps(signed, separators=(",", ":"), ensure_ascii=False)
    unsigned_text = json.dumps(
        {k: v for k, v in signed.items() if k != "proof"}, separators=(",", ":")
    )
    reordered = json.dumps(dict(reversed(list(signed.items()))), indent=1)
    doubled = text[:-1] + ',"issuer":"did:web:evil.example"}'
    cases = []
    for name, value in (
        ("signed", text),
        ("proof_left_out", unsigned_text),
        ("key_order_and_spacing_ignored", reordered),
    ):
        cases.append(
            {
                "name": name,
                "credential_text": value,
                "expected_digest": authority_state_digest(value),
            }
        )
    assert len({c["expected_digest"] for c in cases}) == 1
    try:
        authority_state_digest(doubled)
    except AuthorityStateError:
        pass
    else:
        raise AssertionError("the reference took a key named twice")
    cases.append(
        {"name": "duplicate_key_refused", "credential_text": doubled, "expected_error": True}
    )
    return cases


def main() -> None:
    priv = Ed25519PrivateKey.from_private_bytes(SEED)
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    unsigned = build_authority_state(
        ISSUER_DID,
        AUTHORITY_EPOCH,
        status="active",
        valid_from=datetime.fromisoformat(VALID_FROM.replace("Z", "+00:00")),
        credential_id=CREDENTIAL_ID,
    )
    # Pin validUntil so the vector is fully deterministic.
    unsigned["validUntil"] = VALID_UNTIL

    created_dt = datetime.fromisoformat(CREATED.replace("Z", "+00:00")).astimezone(timezone.utc)
    proof = data_integrity.build_proof(unsigned, priv, VERIFICATION_METHOD, created=created_dt)
    signed = dict(unsigned)
    signed["proof"] = proof

    # The collapse rule. Each case is (tier, live_pass_epoch, last_seen_epoch,
    # current_status, live_cosign_ok) -> (allow, reason). A verifier in any
    # language must reach the same verdict.
    freshness_cases = [
        {
            "name": "routine_ignores_stale_epoch",
            "tier": "routine",
            "live_pass_epoch": 5,
            "last_seen_epoch": 9,
            "current_status": None,
            "live_cosign_ok": None,
            "expected_allow": True,
        },
        {
            "name": "sensitive_allows_current_epoch",
            "tier": "sensitive",
            "live_pass_epoch": 9,
            "last_seen_epoch": 9,
            "current_status": None,
            "live_cosign_ok": None,
            "expected_allow": True,
        },
        {
            "name": "sensitive_rejects_stale_epoch",
            "tier": "sensitive",
            "live_pass_epoch": 5,
            "last_seen_epoch": 9,
            "current_status": None,
            "live_cosign_ok": None,
            "expected_allow": False,
            "expected_reason": "authority_epoch_stale:seen=9,live_pass=5",
        },
        {
            "name": "suspended_status_fails_closed",
            "tier": "sensitive",
            "live_pass_epoch": 9,
            "last_seen_epoch": 9,
            "current_status": "suspended",
            "live_cosign_ok": None,
            "expected_allow": False,
            "expected_reason": "authority_status_not_active:status=suspended",
        },
        {
            # An absent epoch renders as "?" in every language, so this reason
            # code is byte-identical across Python, Rust, TypeScript, and Go.
            "name": "sensitive_rejects_unknown_live_pass_epoch",
            "tier": "sensitive",
            "live_pass_epoch": None,
            "last_seen_epoch": 9,
            "current_status": None,
            "live_cosign_ok": None,
            "expected_allow": False,
            "expected_reason": "authority_epoch_unknown:live_pass=?,seen=9",
        },
        {
            "name": "sensitive_rejects_unknown_last_seen_epoch",
            "tier": "sensitive",
            "live_pass_epoch": 5,
            "last_seen_epoch": None,
            "current_status": None,
            "live_cosign_ok": None,
            "expected_allow": False,
            "expected_reason": "authority_epoch_unknown:live_pass=5,seen=?",
        },
        {
            "name": "critical_requires_live_cosign",
            "tier": "critical",
            "live_pass_epoch": 9,
            "last_seen_epoch": 9,
            "current_status": None,
            "live_cosign_ok": None,
            "expected_allow": False,
            "expected_reason": "live_cosign_required:tier=critical",
        },
        {
            "name": "critical_allows_with_live_cosign",
            "tier": "critical",
            "live_pass_epoch": 9,
            "last_seen_epoch": 9,
            "current_status": None,
            "live_cosign_ok": True,
            "expected_allow": True,
        },
    ]

    # Out-of-range epochs: the reference raises ValueError (even on the routine
    # tier), and every binding must refuse with an error rather than return a
    # verdict. NaN and Infinity cannot be written in JSON; the TypeScript and
    # WASM bindings refuse them in their own tests.
    from vouch.status.authority import evaluate_authority_freshness

    for name, tier, live_pass, seen in [
        ("live_pass_epoch_negative", "sensitive", -1, 5),
        ("last_seen_epoch_negative", "sensitive", 5, -1),
        ("live_pass_epoch_two_pow_53", "sensitive", 9007199254740992, 5),
        ("last_seen_epoch_two_pow_53", "critical", 5, 9007199254740992),
        ("routine_live_pass_epoch_negative", "routine", -1, 5),
        ("routine_last_seen_epoch_two_pow_53", "routine", 5, 9007199254740992),
    ]:
        try:
            evaluate_authority_freshness(tier=tier, live_pass_epoch=live_pass, last_seen_epoch=seen)
        except ValueError:
            pass
        else:
            raise AssertionError(f"reference accepted out-of-range epochs for {name}")
        freshness_cases.append(
            {
                "name": f"out_of_range_{name}",
                "tier": tier,
                "live_pass_epoch": live_pass,
                "last_seen_epoch": seen,
                "current_status": None,
                "live_cosign_ok": None,
                "expected_error": True,
            }
        )

    verify_cases = _verify_cases(priv, unsigned)
    binding_cases = _issuer_binding_cases(unsigned)
    digest_cases = _digest_cases(signed)

    vector = {
        "description": (
            "Shared Authority Freshness interop vector. Reproduce proofValue "
            "byte-for-byte from (ed25519.seed_b64, unsigned_credential, "
            "verificationMethod, created); verify signed_credential against "
            "ed25519.public_key_b64; and evaluate every freshness case to the "
            "same allow/reason. This proves the AuthorityState credential and "
            "the epoch-collapse rule are identical across the Rust core, the "
            "TypeScript SDK, the Go sidecar, and Python."
        ),
        "cryptosuite": "eddsa-jcs-2022",
        "ed25519": {"seed_b64": _b64(SEED), "public_key_b64": _b64(pub)},
        "verificationMethod": VERIFICATION_METHOD,
        "created": CREATED,
        "unsigned_credential": unsigned,
        "signed_credential": signed,
        "proofValue": proof["proofValue"],
        "verify_cases": {
            "description": (
                "verify_authority_state(credential_text, public_key, now, "
                "skew) -> valid. Each credential_text is parsed by the "
                "consumer; every case is signed by the same key, so a false "
                "verdict comes from the binding, window, epoch or status "
                "checks and not from the signature. An implementation that "
                "refuses with an error counts as false."
            ),
            "now": "2026-07-26T10:02:00Z",
            "skew": 30,
            "cases": verify_cases,
        },
        "issuer_binding_cases": {
            "description": (
                "verify_authority_state(credential_text, trusted_authorities, now, skew) "
                "-> valid, where trusted_authorities maps each trusted authority DID to "
                "its public key (base64). A state verifies only under the key of the "
                "DID it names as its issuer: one signed with another trusted "
                "authority's key is refused."
            ),
            "now": "2026-07-26T10:02:00Z",
            "skew": 30,
            "trusted_authorities": binding_cases["trusted"],
            "cases": binding_cases["cases"],
            "empty_trusted_cases": binding_cases["empty"],
            "empty_trusted_description": (
                "An empty trusted_authorities map or list is a configuration error: "
                "verify_authority_state must raise, throw or return an error with a "
                "plain message, never a verdict (expected_error)."
            ),
        },
        "digest_cases": {
            "description": (
                "authority_state_digest(credential_text) -> digest: 'u' + "
                "base64url_nopad(0x12 0x20 || SHA-256(JCS(credential without proof))). "
                "Text with a key named twice in one object is refused (expected_error)."
            ),
            "cases": digest_cases,
        },
        "freshness": {
            "description": (
                "evaluate_authority_freshness(tier, live_pass_epoch, "
                "last_seen_epoch, current_status, live_cosign_ok) -> "
                "(allow, reason); a case with expected_error true must be refused "
                "with an error, not given a verdict"
            ),
            "cases": freshness_cases,
        },
    }

    out = Path(__file__).resolve().parent / "vector.json"
    out.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
