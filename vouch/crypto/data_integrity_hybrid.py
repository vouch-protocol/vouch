"""
Post-quantum credentials: a Data Integrity proof set.

The credential carries a `proof` ARRAY of independent proofs (per Manu
Sporny's review of the W3C CG Report, entries 9-10 of the Editor Review Queue
at the top of docs/specs/w3c-cg-report.md): exactly one `eddsa-jcs-2022`
proof, and one proof for each post-quantum suite the issuer signs with,
`mldsa44-jcs-2024` (ML-DSA-44, FIPS 204) and/or `slhdsa128-jcs-2024`
(SLH-DSA-SHA2-128s, FIPS 205). Each proof is computed over the same unsecured
document with only its own proof configuration, and each verifies on its own,
so a verifier that understands only some of the cryptosuites can still check
those proofs. The Ed25519 proof is always required. See PAD-040 §3.3a for the
proof-set carrier embodiment.

The v1.6.x composite proof (`hybrid-eddsa-mldsa44-jcs-2026`, one proof whose
proofValue held both signatures) is refused by every verifier as of 4.0, and
nothing here builds or reads it. Issue such credentials again as a proof set.

Signing input: the 64-byte W3C Data Integrity hashData,
SHA-256(canonical proof configuration) || SHA-256(canonical document). See
:func:`vouch.crypto.data_integrity.hash_data`.

Encodings:
  - `eddsa-jcs-2022` proofValue is "z" + base58btc(signature).
  - `mldsa44-jcs-2024` and `slhdsa128-jcs-2024` proofValues are
    "u" + base64url-nopad(signature), the Multibase encoding the
    Quantum-Resistant Cryptosuites specification uses, and nothing else.
    Verification also accepts the pre-alignment `mldsa44-jcs-2026`
    identifier.

SLH-DSA runs on the Rust core (`vouch._core`); ML-DSA-44 uses `pqcrypto`.

Mirrors core/vouch-core/src/hybrid.rs.

DID Document layout:
  verificationMethod[]:
    - id: did:..#key-1, type: Multikey, publicKeyMultibase: z<Ed25519>
    - id: did:..#key-2, type: Multikey, publicKeyMultibase: z<ML-DSA-44>
    - id: did:..#key-3, type: Multikey, publicKeyMultibase: u<SLH-DSA-SHA2-128s>
"""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from vouch.crypto import data_integrity


# The classical cryptosuite carried alongside the post-quantum one.
CRYPTOSUITE_EDDSA = data_integrity.CRYPTOSUITE_ID
# The W3C Quantum-Resistant Cryptosuites identifier for ML-DSA-44 over JCS.
CRYPTOSUITE_MLDSA44 = "mldsa44-jcs-2024"
# Pre-alignment identifier, accepted on verification only.
CRYPTOSUITE_MLDSA44_LEGACY = "mldsa44-jcs-2026"
# The W3C Quantum-Resistant Cryptosuites identifier for SLH-DSA-SHA2-128s
# (FIPS 205) over JCS.
CRYPTOSUITE_SLHDSA128 = "slhdsa128-jcs-2024"
PROOF_TYPE = "DataIntegrityProof"

# Why a proof whose cryptosuite no verifier accepts is refused. The v1.6.x
# composite `hybrid-eddsa-mldsa44-jcs-2026` proof gets this answer.
REASON_UNSUPPORTED_CRYPTOSUITE = "a proof uses an unsupported cryptosuite"
# Why a credential whose proofs lack a cryptosuite the verifier requires is
# refused.
REASON_REQUIRED_SUITE_MISSING = "the credential's proofs do not include a required cryptosuite"

# The cryptosuites a proof set can carry, in the order they are written.
PROOF_SET_SUITES = (CRYPTOSUITE_EDDSA, CRYPTOSUITE_MLDSA44, CRYPTOSUITE_SLHDSA128)

ED25519_SIGNATURE_SIZE = 64
MLDSA44_SIGNATURE_SIZE = 2420
MLDSA44_PUBLIC_KEY_SIZE = 1312
SLHDSA128_SIGNATURE_SIZE = 7856
SLHDSA128_PUBLIC_KEY_SIZE = 32
SLHDSA128_SECRET_KEY_SIZE = 64
# 2420 bytes in base64url with no padding: 806 full groups and 2 bytes left.
_MLDSA44_B64U_LENGTH = (MLDSA44_SIGNATURE_SIZE * 4 + 2) // 3
# 7856 bytes in base64url with no padding.
_SLHDSA128_B64U_LENGTH = (SLHDSA128_SIGNATURE_SIZE * 4 + 2) // 3
_B64U_ALPHABET = re.compile(r"[A-Za-z0-9_-]*", re.ASCII)


def _import_pqcrypto():
    """Import pqcrypto.sign.ml_dsa_44 lazily so the rest of the package
    keeps working when the optional dependency is missing."""
    try:
        from pqcrypto.sign import ml_dsa_44  # type: ignore[import-untyped]

        return ml_dsa_44
    except ImportError as e:
        raise ImportError(
            "Hybrid post-quantum cryptosuite requires the 'pqcrypto' package. "
            "Install it with: pip install pqcrypto"
        ) from e


def generate_mldsa44_keypair() -> Tuple[bytes, bytes]:
    """Generate a fresh ML-DSA-44 keypair. Returns (public_key, secret_key)."""
    ml_dsa_44 = _import_pqcrypto()
    return _mldsa44_keygen(ml_dsa_44)


def generate_slhdsa128_keypair() -> Tuple[bytes, bytes]:
    """Generate a fresh SLH-DSA-SHA2-128s keypair. Returns (public_key,
    secret_key): 32 and 64 bytes. The secret key holds the public key (its
    last 32 bytes)."""
    from vouch import _core

    made = json.loads(_core.slhdsa128_generate())
    return base64.b64decode(made["publicKey"]), base64.b64decode(made["secretKey"])


def slhdsa128_public_key(secret_key: bytes) -> bytes:
    """The 32-byte public key of an SLH-DSA-SHA2-128s secret key.

    Raises:
      ValueError: the secret key is not 64 bytes, or does not hold the public
        key that belongs to it.
    """
    from vouch._corecall import call

    answer = call("slhdsa128_public_key", {"secretKey": _b64(secret_key)})
    return base64.b64decode(answer["publicKey"])


def slhdsa128_sign(secret_key: bytes, message: bytes) -> bytes:
    """Sign ``message`` with SLH-DSA-SHA2-128s (pure, empty context, hedged).
    Returns the 7856-byte signature."""
    from vouch import _core

    request = json.dumps({"secretKey": _b64(secret_key), "message": _b64(message)})
    return base64.b64decode(json.loads(_core.slhdsa128_sign(request))["signature"])


def slhdsa128_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True when ``signature`` is the SLH-DSA-SHA2-128s signature of
    ``message`` under ``public_key``. A key or a signature of the wrong length
    is False."""
    from vouch._corecall import call

    answer = call(
        "slhdsa128_verify",
        {
            "publicKey": _b64(public_key),
            "message": _b64(message),
            "signature": _b64(signature),
        },
    )
    return answer["valid"] is True


def _b64(raw: bytes) -> str:
    return base64.b64encode(bytes(raw)).decode("ascii")


def build_proof_set(
    credential: Dict[str, Any],
    *,
    ed25519_private_key: Ed25519PrivateKey,
    ed25519_verification_method: str,
    mldsa44_secret_key: Optional[bytes] = None,
    slhdsa128_secret_key: Optional[bytes] = None,
    mldsa44_verification_method: Optional[str] = None,
    slhdsa128_verification_method: Optional[str] = None,
    proof_purpose: str = "assertionMethod",
    created: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Build a proof set for `credential`: the `eddsa-jcs-2022` proof first,
    then an `mldsa44-jcs-2024` proof and an `slhdsa128-jcs-2024` proof for
    each post-quantum key given.

    Each proof is computed over the same unsecured document with only its own
    proof configuration, so each can be checked on its own. A post-quantum
    verification method that is omitted is derived from the Ed25519 one: the
    ML-DSA-44 key sits at `#key-2`, the SLH-DSA key at `#key-3`.

    Raises:
      ValueError: no post-quantum key was given (one proof is not a set).
    """
    if mldsa44_secret_key is None and slhdsa128_secret_key is None:
        raise ValueError("a proof set needs at least one post-quantum key")

    base = data_integrity.unsecured_document(credential)
    created_at = created or datetime.now(timezone.utc)

    proofs: List[Dict[str, Any]] = [
        data_integrity.build_proof(
            base,
            ed25519_private_key,
            verification_method=ed25519_verification_method,
            proof_purpose=proof_purpose,
            created=created_at,
        )
    ]

    def unsigned(cryptosuite: str, verification_method: str) -> Dict[str, Any]:
        return {
            "type": PROOF_TYPE,
            "cryptosuite": cryptosuite,
            "created": _format_iso8601(created_at),
            "verificationMethod": verification_method,
            "proofPurpose": proof_purpose,
        }

    # The Quantum-Resistant Cryptosuites specification encodes proofValue as a
    # base64url-nopad Multibase value ("u"). The classical eddsa-jcs-2022 suite
    # is specified separately and keeps base58btc ("z").
    if mldsa44_secret_key is not None:
        ml_dsa_44 = _import_pqcrypto()
        if mldsa44_verification_method is None:
            _, mldsa44_verification_method = hybrid_verification_method_pair(
                ed25519_verification_method
            )
        ml_proof = unsigned(CRYPTOSUITE_MLDSA44, mldsa44_verification_method)
        ml_sig = ml_dsa_44.sign(mldsa44_secret_key, data_integrity.hash_data(base, ml_proof))
        if len(ml_sig) != MLDSA44_SIGNATURE_SIZE:
            raise RuntimeError(
                f"unexpected ML-DSA-44 sig size {len(ml_sig)}, want {MLDSA44_SIGNATURE_SIZE}"
            )
        ml_proof["proofValue"] = "u" + _b64u_encode(ml_sig)
        proofs.append(ml_proof)

    if slhdsa128_secret_key is not None:
        if slhdsa128_verification_method is None:
            slhdsa128_verification_method = slhdsa128_verification_method_for(
                ed25519_verification_method
            )
        slh_proof = unsigned(CRYPTOSUITE_SLHDSA128, slhdsa128_verification_method)
        slh_sig = slhdsa128_sign(slhdsa128_secret_key, data_integrity.hash_data(base, slh_proof))
        if len(slh_sig) != SLHDSA128_SIGNATURE_SIZE:
            raise RuntimeError(
                f"unexpected SLH-DSA sig size {len(slh_sig)}, want {SLHDSA128_SIGNATURE_SIZE}"
            )
        slh_proof["proofValue"] = "u" + _b64u_encode(slh_sig)
        proofs.append(slh_proof)

    return proofs


def sign_proof_set(credential: Dict[str, Any], **keys: Any) -> Dict[str, Any]:
    """Build a proof set (:func:`build_proof_set`, same keyword arguments) and
    return the credential with it attached under `proof`, replacing any
    existing proof."""
    proofs = build_proof_set(credential, **keys)
    signed = data_integrity.unsecured_document(credential)
    signed["proof"] = proofs
    return signed


def build_dual_proof(
    credential: Dict[str, Any],
    *,
    ed25519_private_key: Ed25519PrivateKey,
    mldsa44_secret_key: bytes,
    ed25519_verification_method: str,
    mldsa44_verification_method: Optional[str] = None,
    proof_purpose: str = "assertionMethod",
    created: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Build a proof set for `credential`: a list of two independent Data
    Integrity proofs, one `eddsa-jcs-2022` and one `mldsa44-jcs-2024`.

    Each proof is computed over the same unsecured document with only its own
    proof configuration, so either can be checked on its own. When
    `mldsa44_verification_method` is omitted it is derived from the Ed25519
    identifier by :func:`hybrid_verification_method_pair`.
    """
    return build_proof_set(
        credential,
        ed25519_private_key=ed25519_private_key,
        ed25519_verification_method=ed25519_verification_method,
        mldsa44_secret_key=mldsa44_secret_key,
        mldsa44_verification_method=mldsa44_verification_method,
        proof_purpose=proof_purpose,
        created=created,
    )


def sign_dual(
    credential: Dict[str, Any],
    *,
    ed25519_private_key: Ed25519PrivateKey,
    mldsa44_secret_key: bytes,
    ed25519_verification_method: str,
    mldsa44_verification_method: Optional[str] = None,
    proof_purpose: str = "assertionMethod",
    created: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Build a proof set and return the credential with it attached under
    `proof`, replacing any existing proof."""
    proofs = build_dual_proof(
        credential,
        ed25519_private_key=ed25519_private_key,
        mldsa44_secret_key=mldsa44_secret_key,
        ed25519_verification_method=ed25519_verification_method,
        mldsa44_verification_method=mldsa44_verification_method,
        proof_purpose=proof_purpose,
        created=created,
    )
    signed = data_integrity.unsecured_document(credential)
    signed["proof"] = proofs
    return signed


def _verify_members(
    credential: Dict[str, Any],
    ed25519_public_key: Ed25519PublicKey,
    mldsa44_public_key: Optional[bytes],
    slhdsa128_public_key: Optional[bytes],
) -> Optional[Dict[str, bool]]:
    """Check every member of a proof set. Returns which suites verified, or
    None when the array is not a proof set, a member did not verify, or its
    key is not known."""
    proofs = credential.get("proof")
    if not isinstance(proofs, list):
        raise ValueError("A dual proof requires a proof array")
    # The array must be a proof set and nothing else: exactly one
    # eddsa-jcs-2022 proof, at least one post-quantum proof, at most one of
    # each post-quantum suite, and no member of any other suite (the v1.6.x
    # composite included). Anything else is refused before a signature is
    # checked, so no member is ever left out of the answer.
    if len(proof_suites(credential)) < 2:
        return None
    base = data_integrity.unsecured_document(credential)

    # Every recognized proof in the set must verify, so a set carrying a good
    # proof next to a bad one of the same kind is rejected.
    seen = {CRYPTOSUITE_EDDSA: False, CRYPTOSUITE_MLDSA44: False, CRYPTOSUITE_SLHDSA128: False}
    for proof in proofs:
        if not isinstance(proof, dict):
            continue
        cryptosuite = proof.get("cryptosuite")
        if cryptosuite == CRYPTOSUITE_EDDSA:
            candidate = dict(base)
            candidate["proof"] = proof
            if not data_integrity.verify_proof(candidate, ed25519_public_key):
                return None
            seen[CRYPTOSUITE_EDDSA] = True
        elif cryptosuite in (CRYPTOSUITE_MLDSA44, CRYPTOSUITE_MLDSA44_LEGACY):
            # A post-quantum member with no key to check it with fails the
            # set: a proof this verifier knows is never skipped.
            if mldsa44_public_key is None:
                return None
            # The type and the cryptosuite are matched exactly: a proof that
            # names the suite under another type is not an ML-DSA-44 proof.
            if proof.get("type") != PROOF_TYPE:
                raise ValueError(f"Unexpected proof type: {proof.get('type')}")
            if (
                not isinstance(mldsa44_public_key, (bytes, bytearray))
                or len(mldsa44_public_key) != MLDSA44_PUBLIC_KEY_SIZE
            ):
                raise ValueError(f"ML-DSA-44 public key must be {MLDSA44_PUBLIC_KEY_SIZE} bytes")
            ml_dsa_44 = _import_pqcrypto()
            ml_sig = decode_mldsa44_proof_value(proof.get("proofValue"))
            unsigned = {k: v for k, v in proof.items() if k != "proofValue"}
            # A proof @context that is not the document's is refused.
            data_integrity.proof_configuration(base, unsigned)
            verified = _mldsa44_verify(
                ml_dsa_44,
                mldsa44_public_key,
                data_integrity.hash_data(base, unsigned),
                ml_sig,
            )
            if not verified:
                # Fall back to the pre-alignment signing input.
                verified = _mldsa44_verify(
                    ml_dsa_44,
                    mldsa44_public_key,
                    data_integrity.legacy_proof_digest(base, unsigned),
                    ml_sig,
                )
            if not verified:
                return None
            seen[CRYPTOSUITE_MLDSA44] = True
        elif cryptosuite == CRYPTOSUITE_SLHDSA128:
            if slhdsa128_public_key is None:
                return None
            if proof.get("type") != PROOF_TYPE:
                raise ValueError(f"Unexpected proof type: {proof.get('type')}")
            if (
                not isinstance(slhdsa128_public_key, (bytes, bytearray))
                or len(slhdsa128_public_key) != SLHDSA128_PUBLIC_KEY_SIZE
            ):
                raise ValueError(
                    f"SLH-DSA-SHA2-128s public key must be {SLHDSA128_PUBLIC_KEY_SIZE} bytes"
                )
            slh_sig = decode_slhdsa128_proof_value(proof.get("proofValue"))
            unsigned = {k: v for k, v in proof.items() if k != "proofValue"}
            data_integrity.proof_configuration(base, unsigned)
            if not slhdsa128_verify(
                bytes(slhdsa128_public_key), data_integrity.hash_data(base, unsigned), slh_sig
            ):
                return None
            seen[CRYPTOSUITE_SLHDSA128] = True
    return seen


def verify_proof_set(
    credential: Dict[str, Any],
    *,
    ed25519_public_key: Ed25519PublicKey,
    mldsa44_public_key: Optional[bytes] = None,
    slhdsa128_public_key: Optional[bytes] = None,
) -> bool:
    """Verify a proof set with the issuer's keys: the Ed25519 proof and every
    post-quantum proof in the `proof` array MUST validate. Returns True only
    when the array is a proof set and every proof in it verified. A
    post-quantum proof whose key is not given fails the set.

    The array must be a proof set: exactly one `eddsa-jcs-2022` proof, at
    least one post-quantum proof, and at most one proof of each post-quantum
    suite. A member of any other cryptosuite (the v1.6.x composite included),
    a missing or second `eddsa-jcs-2022` proof, or two proofs of one
    post-quantum suite makes the answer False.

    Each member is checked exactly: type `DataIntegrityProof`, its
    cryptosuite, and a strict proofValue (64 bytes for Ed25519, 2420 for
    ML-DSA-44, 7856 for SLH-DSA-SHA2-128s).

    Raises ValueError on a malformed proof structure."""
    seen = _verify_members(credential, ed25519_public_key, mldsa44_public_key, slhdsa128_public_key)
    if seen is None:
        return False
    return seen[CRYPTOSUITE_EDDSA] and (seen[CRYPTOSUITE_MLDSA44] or seen[CRYPTOSUITE_SLHDSA128])


def verify_dual(
    credential: Dict[str, Any],
    *,
    ed25519_public_key: Ed25519PublicKey,
    mldsa44_public_key: bytes,
) -> bool:
    """Verify a proof set: both the Ed25519 and the ML-DSA-44 proof in the
    `proof` array MUST validate. Returns True only if the array is a proof
    set of those two proofs and both are valid. A set that also carries an SLH-DSA proof fails here, because this
    call has no key to check it with; use :func:`verify_proof_set` for one.

    Raises ValueError on a malformed proof structure."""
    # The ML-DSA-44 library is needed whatever the set holds, as before.
    _import_pqcrypto()
    seen = _verify_members(credential, ed25519_public_key, mldsa44_public_key, None)
    # Both members must be PRESENT: a set carrying only the classical proof does
    # not verify, so a credential cannot silently drop the post-quantum proof.
    return seen is not None and seen[CRYPTOSUITE_EDDSA] and seen[CRYPTOSUITE_MLDSA44]


def proof_suites(credential: Dict[str, Any]) -> List[str]:
    """The cryptosuites of a credential's proof as a verifier counts them: one
    `eddsa-jcs-2022` proof object is that one suite; a proof set (exactly one
    `eddsa-jcs-2022` proof, at least one post-quantum proof, at most one of
    each) is its members' suites, in the order of PROOF_SET_SUITES; anything
    else is none."""
    proof = credential.get("proof") if isinstance(credential, dict) else None
    if isinstance(proof, dict):
        return [CRYPTOSUITE_EDDSA] if proof.get("cryptosuite") == CRYPTOSUITE_EDDSA else []
    if not isinstance(proof, list):
        return []
    found: List[str] = []
    for member in proof:
        suite = member.get("cryptosuite") if isinstance(member, dict) else None
        if suite == CRYPTOSUITE_MLDSA44_LEGACY:
            suite = CRYPTOSUITE_MLDSA44
        if suite not in PROOF_SET_SUITES or suite in found:
            return []
        found.append(suite)
    if CRYPTOSUITE_EDDSA not in found or len(found) < 2:
        return []
    return [suite for suite in PROOF_SET_SUITES if suite in found]


def hybrid_verification_method_pair(verification_method: str) -> Tuple[str, str]:
    """Derive the (Ed25519, ML-DSA-44) verificationMethod URL pair from a
    single identifier. The convention is that the proof's verificationMethod
    points at the Ed25519 key (#key-1) and the ML-DSA-44 key sits at the
    parallel slot (#key-2) on the same DID."""
    if verification_method.endswith("#key-1"):
        base = verification_method[: -len("#key-1")]
        return verification_method, base + "#key-2"
    if "#" in verification_method:
        idx = verification_method.index("#")
        return verification_method, verification_method[:idx] + "#key-2"
    return verification_method, verification_method + "#key-2"


def slhdsa128_verification_method_for(verification_method: str) -> str:
    """The SLH-DSA verificationMethod that pairs with an Ed25519 one: the
    `#key-3` slot of the same DID."""
    if verification_method.endswith("#key-1"):
        return verification_method[: -len("#key-1")] + "#key-3"
    if "#" in verification_method:
        return verification_method[: verification_method.index("#")] + "#key-3"
    return verification_method + "#key-3"


def decode_slhdsa128_proof_value(proof_value: Any) -> bytes:
    """The 7856-byte SLH-DSA-SHA2-128s signature in an slhdsa128-jcs-2024
    proofValue: multibase base64url with no padding ("u"), with one spelling
    per signature.

    Raises:
      ValueError: for anything else.
    """
    if not isinstance(proof_value, str) or not proof_value:
        raise ValueError("SLH-DSA proof missing proofValue")
    if not proof_value.startswith("u"):
        raise ValueError("an SLH-DSA proofValue is multibase base64url (u)")
    body = proof_value[1:]
    if len(body) != _SLHDSA128_B64U_LENGTH or not _B64U_ALPHABET.fullmatch(body):
        raise ValueError("SLH-DSA proofValue is not a 7856-byte base64url value")
    signature = _b64u_decode(body)
    if _b64u_encode(signature) != body or len(signature) != SLHDSA128_SIGNATURE_SIZE:
        raise ValueError("SLH-DSA proofValue is not canonical base64url")
    return signature


def decode_mldsa44_proof_value(proof_value: Any) -> bytes:
    """The 2420-byte ML-DSA-44 signature in an mldsa44-jcs-2024 proofValue.

    The only form is multibase base64url with no padding ("u"): only the
    base64url alphabet, exactly the length 2420 bytes encode to, and unused
    trailing bits set to zero, so each signature has one spelling.

    Raises:
      ValueError: for anything else.
    """
    if not isinstance(proof_value, str) or not proof_value:
        raise ValueError("ML-DSA proof missing proofValue")
    if not proof_value.startswith("u"):
        raise ValueError("an ML-DSA-44 proofValue is multibase base64url (u)")
    body = proof_value[1:]
    if len(body) != _MLDSA44_B64U_LENGTH or not _B64U_ALPHABET.fullmatch(body):
        raise ValueError("ML-DSA-44 proofValue is not a 2420-byte base64url value")
    signature = _b64u_decode(body)
    if _b64u_encode(signature) != body or len(signature) != MLDSA44_SIGNATURE_SIZE:
        raise ValueError("ML-DSA-44 proofValue is not canonical base64url")
    return signature


def _b64u_encode(raw: bytes) -> str:
    """Multibase base64url-nopad body."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(body: str) -> bytes:
    padding = "=" * (-len(body) % 4)
    try:
        return base64.urlsafe_b64decode(body + padding)
    except Exception as exc:
        raise ValueError(f"bad base64url proofValue: {exc}") from exc


def _mldsa44_keygen(ml_dsa_44: Any) -> Tuple[bytes, bytes]:
    """Generate an ML-DSA-44 keypair across pqcrypto's two entry point names.

    pqcrypto 1.0.0 renamed `generate_keypair()` to `keygen()`. Both return
    (public_key, secret_key) of the same FIPS 204 sizes, so either name gives
    keys that the other release can use.
    """
    keygen = getattr(ml_dsa_44, "keygen", None)
    if keygen is None:
        keygen = getattr(ml_dsa_44, "generate_keypair", None)
    if keygen is None:
        raise RuntimeError(
            "The installed pqcrypto exposes no ML-DSA-44 key generation entry point "
            "(expected keygen or generate_keypair)"
        )
    public_key, secret_key = keygen()
    return bytes(public_key), bytes(secret_key)


def _mldsa44_verify(ml_dsa_44: Any, public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an ML-DSA-44 signature across pqcrypto's two verify contracts.

    pqcrypto 0.4.x returns a bool. pqcrypto 1.0.0 returns None on success and
    signals failure by raising. Reading the 1.0.0 return value as a bool would
    call every valid signature invalid, so a None return is read as the success
    that release defines it to be, and only an exception or a falsy bool is a
    rejection.
    """
    try:
        result = ml_dsa_44.verify(public_key, message, signature)
    except Exception:
        return False
    if result is None:
        return True
    return bool(result)


def _format_iso8601(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % dt.astimezone(timezone.utc).timetuple()[:6]
