"""
Post-quantum credentials: a Data Integrity proof set.

The credential carries a `proof` ARRAY of independent proofs (per Manu
Sporny's review of the W3C CG Report, entries 9-10 of the Editor Review Queue
at the top of docs/specs/w3c-cg-report.md): exactly one `eddsa-jcs-2022`
proof, and one proof for each post-quantum suite the issuer signs with,
`mldsa44-jcs-2024` (ML-DSA-44, FIPS 204, the default) or `mldsa65-jcs-2024`
(ML-DSA-65), and/or `slhdsa128-jcs-2024` (SLH-DSA-SHA2-128s, FIPS 205).
`mldsa87-jcs-2024` (ML-DSA-87) is switched off: the W3C draft does not define
it yet, so it is refused with REASON_SUITE_NOT_DEFINED. Each proof is computed over the same unsecured
document with only its own proof configuration, and each verifies on its own,
so a verifier that understands only some of the cryptosuites can still check
those proofs. The Ed25519 proof is always required. See PAD-040 §3.3a for the
proof-set carrier embodiment.

The v1.6.x composite proof (`hybrid-eddsa-mldsa44-jcs-2026`, one proof whose
proofValue held both signatures) is refused by every verifier as of 4.0, and
nothing here builds or reads it. Issue such credentials again as a proof set.

Signing input: the W3C Data Integrity hashData,
H(canonical proof configuration) || H(canonical document), where H is the
suite's hash: SHA-256 for eddsa-jcs-2022, mldsa44-jcs-2024 and
slhdsa128-jcs-2024, SHA-384 for mldsa65-jcs-2024, SHA-512 for
mldsa87-jcs-2024. The Rust core picks the hash, in one place
(``hybrid::Suite::hash``).

Encodings:
  - `eddsa-jcs-2022` proofValue is "z" + base58btc(signature).
  - the ML-DSA and `slhdsa128-jcs-2024` proofValues are
    "u" + base64url-nopad(signature), the Multibase encoding the
    Quantum-Resistant Cryptosuites specification uses, and nothing else.
    Verification also accepts the pre-alignment `mldsa44-jcs-2026`
    identifier.

The proof shapes, the encodings and every verification run in the Rust core
(``proof_rules``). Signing stays with the key: SLH-DSA on the Rust core
(`vouch._core`), ML-DSA with `pqcrypto` at the key's level, Ed25519 in
process or through a callable.

DID Document layout:
  verificationMethod[]:
    - id: did:..#key-1, type: Multikey, publicKeyMultibase: z<Ed25519>
    - id: did:..#key-2, type: Multikey, publicKeyMultibase: u<ML-DSA, any level>
    - id: did:..#key-3, type: Multikey, publicKeyMultibase: u<SLH-DSA-SHA2-128s>
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from vouch.crypto import data_integrity
from vouch.crypto._proofcore import b64, proof_rules, unb64


# The classical cryptosuite carried alongside the post-quantum one.
CRYPTOSUITE_EDDSA = data_integrity.CRYPTOSUITE_ID
# The W3C Quantum-Resistant Cryptosuites identifier for ML-DSA-44 over JCS.
CRYPTOSUITE_MLDSA44 = "mldsa44-jcs-2024"
# Pre-alignment identifier, accepted on verification only.
CRYPTOSUITE_MLDSA44_LEGACY = "mldsa44-jcs-2026"
# ML-DSA-65 over JCS, with SHA-384, as the W3C draft defines it.
CRYPTOSUITE_MLDSA65 = "mldsa65-jcs-2024"
# ML-DSA-87 over JCS, with SHA-512. Built, but switched off until the W3C
# draft defines it: the core refuses it with REASON_SUITE_NOT_DEFINED.
CRYPTOSUITE_MLDSA87 = "mldsa87-jcs-2024"
# The ML-DSA suite of each level, and the level of each suite.
MLDSA_SUITE_OF_LEVEL = {44: CRYPTOSUITE_MLDSA44, 65: CRYPTOSUITE_MLDSA65, 87: CRYPTOSUITE_MLDSA87}
MLDSA_LEVEL_OF_SUITE = {
    CRYPTOSUITE_MLDSA44: 44,
    CRYPTOSUITE_MLDSA44_LEGACY: 44,
    CRYPTOSUITE_MLDSA65: 65,
    CRYPTOSUITE_MLDSA87: 87,
}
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
# Why ML-DSA-87 is refused while it is switched off (the Rust core's
# hybrid::REASON_SUITE_NOT_DEFINED).
REASON_SUITE_NOT_DEFINED = "a proof uses mldsa87-jcs-2024, which the W3C draft does not define yet"

# The cryptosuites a proof set can carry, in the order they are written.
PROOF_SET_SUITES = (
    CRYPTOSUITE_EDDSA,
    CRYPTOSUITE_MLDSA44,
    CRYPTOSUITE_MLDSA65,
    CRYPTOSUITE_MLDSA87,
    CRYPTOSUITE_SLHDSA128,
)

ED25519_SIGNATURE_SIZE = 64
MLDSA44_SIGNATURE_SIZE = 2420
MLDSA44_PUBLIC_KEY_SIZE = 1312
# The (public key, secret key, signature) sizes of each ML-DSA level (FIPS 204).
MLDSA_SIZES = {44: (1312, 2560, 2420), 65: (1952, 4032, 3309), 87: (2592, 4896, 4627)}
SLHDSA128_SIGNATURE_SIZE = 7856
SLHDSA128_PUBLIC_KEY_SIZE = 32
SLHDSA128_SECRET_KEY_SIZE = 64


def _import_pqcrypto(level: int = 44):
    """Import pqcrypto's ML-DSA module of ``level`` lazily so the rest of the
    package keeps working when the optional dependency is missing."""
    try:
        from pqcrypto import sign  # type: ignore[import-untyped]
        import importlib

        return importlib.import_module(f"{sign.__name__}.ml_dsa_{level}")
    except ImportError as e:
        raise ImportError(
            "Hybrid post-quantum cryptosuite requires the 'pqcrypto' package. "
            "Install it with: pip install pqcrypto"
        ) from e


_MLDSA87_ON: List[bool] = []


def mldsa87_on() -> bool:
    """Whether this build of the Rust core makes and checks ML-DSA-87
    proofs. A release build does not: the W3C draft does not define
    mldsa87-jcs-2024 yet. The core decides."""
    if not _MLDSA87_ON:
        try:
            proof_rules("decodeProofValue", cryptosuite=CRYPTOSUITE_MLDSA87, proofValue="u")
            on = True
        except ValueError as e:
            on = str(e) != REASON_SUITE_NOT_DEFINED
        _MLDSA87_ON.append(on)
    return _MLDSA87_ON[0]


def mldsa_level_of_suite(suite: str) -> int:
    """The ML-DSA level a suite names: 44 (mldsa44-jcs-2024), 65
    (mldsa65-jcs-2024) or 87 (mldsa87-jcs-2024, while it is switched on).

    Raises:
      ValueError: ``suite`` is not an ML-DSA suite, or it is mldsa87-jcs-2024
        while switched off (REASON_SUITE_NOT_DEFINED).
    """
    level = MLDSA_LEVEL_OF_SUITE.get(suite) if isinstance(suite, str) else None
    if level is None or suite == CRYPTOSUITE_MLDSA44_LEGACY:
        raise ValueError(
            f"the ML-DSA suite is {CRYPTOSUITE_MLDSA44} (the default) or {CRYPTOSUITE_MLDSA65}"
        )
    if level == 87 and not mldsa87_on():
        raise ValueError(REASON_SUITE_NOT_DEFINED)
    return level


def mldsa_level_of_secret(secret_key: bytes) -> int:
    """The ML-DSA level of a raw secret key, by its length.

    Raises:
      ValueError: the length is no level's.
    """
    for level, (_, secret, _) in MLDSA_SIZES.items():
        if isinstance(secret_key, (bytes, bytearray)) and len(secret_key) == secret:
            return level
    raise ValueError("the ML-DSA secret key is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key")


def mldsa_suite_of_public(public_key: bytes) -> str:
    """The ML-DSA suite a raw public key signs with, by its length.

    Raises:
      ValueError: the length is no level's.
    """
    for level, (public, _, _) in MLDSA_SIZES.items():
        if isinstance(public_key, (bytes, bytearray)) and len(public_key) == public:
            return MLDSA_SUITE_OF_LEVEL[level]
    raise ValueError("the ML-DSA public key given is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key")


def generate_mldsa_keypair(level: int = 44) -> Tuple[bytes, bytes]:
    """Generate a fresh ML-DSA keypair of ``level`` (44, the default, or 65).
    Returns (public_key, secret_key).

    Raises:
      ValueError: ``level`` is not 44 or 65 (87 is refused while it is
        switched off, with REASON_SUITE_NOT_DEFINED).
    """
    if level not in MLDSA_SUITE_OF_LEVEL:
        raise ValueError("the ML-DSA level is 44 (the default) or 65")
    mldsa_level_of_suite(MLDSA_SUITE_OF_LEVEL[level])
    return _mldsa_keygen(_import_pqcrypto(level), level)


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
    mldsa_secret_key: Optional[bytes] = None,
    slhdsa128_secret_key: Optional[bytes] = None,
    mldsa_verification_method: Optional[str] = None,
    slhdsa128_verification_method: Optional[str] = None,
    proof_purpose: str = "assertionMethod",
    created: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Build a proof set for `credential`: the `eddsa-jcs-2022` proof first,
    then an ML-DSA proof (of the key's level: `mldsa44-jcs-2024` or
    `mldsa65-jcs-2024`) and an `slhdsa128-jcs-2024` proof for each
    post-quantum key given.

    Each proof is computed over the same unsecured document with only its own
    proof configuration, so each can be checked on its own. A post-quantum
    verification method that is omitted is derived from the Ed25519 one: the
    ML-DSA key sits at `#key-2`, the SLH-DSA key at `#key-3`.

    Raises:
      ValueError: no post-quantum key was given (one proof is not a set).
    """
    if mldsa_secret_key is None and slhdsa128_secret_key is None:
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

    def prepare(cryptosuite: str, verification_method: str) -> Tuple[Dict[str, Any], bytes]:
        """The unsigned proof of a suite and the signing input to sign."""
        out = proof_rules(
            "prepare",
            document=base,
            cryptosuite=cryptosuite,
            verificationMethod=verification_method,
            proofPurpose=proof_purpose,
            created=_format_iso8601(created_at),
        )
        return out["proof"], unb64(out["signingInput"])

    # The Quantum-Resistant Cryptosuites specification encodes proofValue as a
    # base64url-nopad Multibase value ("u"). The classical eddsa-jcs-2022 suite
    # is specified separately and keeps base58btc ("z").
    if mldsa_secret_key is not None:
        level = mldsa_level_of_secret(mldsa_secret_key)
        ml_dsa = _import_pqcrypto(level)
        if mldsa_verification_method is None:
            _, mldsa_verification_method = hybrid_verification_method_pair(
                ed25519_verification_method
            )
        # The core makes the signing input with the suite's own hash.
        ml_proof, ml_input = prepare(MLDSA_SUITE_OF_LEVEL[level], mldsa_verification_method)
        ml_sig = ml_dsa.sign(bytes(mldsa_secret_key), ml_input)
        want = MLDSA_SIZES[level][2]
        if len(ml_sig) != want:
            raise RuntimeError(f"unexpected ML-DSA-{level} sig size {len(ml_sig)}, want {want}")
        proofs.append(proof_rules("attach", proof=ml_proof, signature=b64(ml_sig))["proof"])

    if slhdsa128_secret_key is not None:
        if slhdsa128_verification_method is None:
            slhdsa128_verification_method = slhdsa128_verification_method_for(
                ed25519_verification_method
            )
        slh_proof, slh_input = prepare(CRYPTOSUITE_SLHDSA128, slhdsa128_verification_method)
        slh_sig = slhdsa128_sign(slhdsa128_secret_key, slh_input)
        if len(slh_sig) != SLHDSA128_SIGNATURE_SIZE:
            raise RuntimeError(
                f"unexpected SLH-DSA sig size {len(slh_sig)}, want {SLHDSA128_SIGNATURE_SIZE}"
            )
        proofs.append(proof_rules("attach", proof=slh_proof, signature=b64(slh_sig))["proof"])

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
    mldsa_secret_key: bytes,
    ed25519_verification_method: str,
    mldsa_verification_method: Optional[str] = None,
    proof_purpose: str = "assertionMethod",
    created: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Build a proof set for `credential`: a list of two independent Data
    Integrity proofs, one `eddsa-jcs-2022` and one ML-DSA proof of the key's
    level (`mldsa44-jcs-2024` or `mldsa65-jcs-2024`).

    Each proof is computed over the same unsecured document with only its own
    proof configuration, so either can be checked on its own. When
    `mldsa_verification_method` is omitted it is derived from the Ed25519
    identifier by :func:`hybrid_verification_method_pair`.
    """
    return build_proof_set(
        credential,
        ed25519_private_key=ed25519_private_key,
        ed25519_verification_method=ed25519_verification_method,
        mldsa_secret_key=mldsa_secret_key,
        mldsa_verification_method=mldsa_verification_method,
        proof_purpose=proof_purpose,
        created=created,
    )


def sign_dual(
    credential: Dict[str, Any],
    *,
    ed25519_private_key: Ed25519PrivateKey,
    mldsa_secret_key: bytes,
    ed25519_verification_method: str,
    mldsa_verification_method: Optional[str] = None,
    proof_purpose: str = "assertionMethod",
    created: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Build a proof set and return the credential with it attached under
    `proof`, replacing any existing proof."""
    proofs = build_dual_proof(
        credential,
        ed25519_private_key=ed25519_private_key,
        mldsa_secret_key=mldsa_secret_key,
        ed25519_verification_method=ed25519_verification_method,
        mldsa_verification_method=mldsa_verification_method,
        proof_purpose=proof_purpose,
        created=created,
    )
    signed = data_integrity.unsecured_document(credential)
    signed["proof"] = proofs
    return signed


def _verify_set(
    credential: Dict[str, Any],
    ed25519_public_key: Ed25519PublicKey,
    mldsa_public_key: Optional[bytes],
    slhdsa128_public_key: Optional[bytes],
    dual: bool,
) -> bool:
    """Check every member of a proof set in the core. A post-quantum member
    with no key to check it with fails the set."""
    from vouch.crypto.ed25519_check import raw_public_key

    request: Dict[str, Any] = {
        "document": credential,
        "ed25519Key": b64(raw_public_key(ed25519_public_key)),
        "dual": dual,
    }
    for name, key in (("mldsaKey", mldsa_public_key), ("slhdsa128Key", slhdsa128_public_key)):
        if key is None:
            continue
        # A key that is not bytes is refused, as one of the wrong length is,
        # when the set has a member for it.
        request[name] = b64(key if isinstance(key, (bytes, bytearray)) else b"")
    return bool(proof_rules("verifySet", **request)["valid"])


def verify_proof_set(
    credential: Dict[str, Any],
    *,
    ed25519_public_key: Ed25519PublicKey,
    mldsa_public_key: Optional[bytes] = None,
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

    A proof set speaks for the credential's `issuer`, which is a DID: every
    proof in it has `proofPurpose` `assertionMethod` and a
    `verificationMethod` that names a key of the issuer (the naming rule of
    :func:`vouch.crypto.data_integrity.proof_names_issuer`), as in the full
    check (`vouch.verify`). Anything else makes the answer False. For a
    document that someone other than its issuer signed, check its Ed25519
    proof with :func:`vouch.crypto.data_integrity.verify_proof`.

    Each member is checked exactly: type `DataIntegrityProof`, its
    cryptosuite, and a strict proofValue (64 bytes for Ed25519, 2420 for
    ML-DSA-44, 3309 for ML-DSA-65, 7856 for SLH-DSA-SHA2-128s). An ML-DSA
    proof is checked only with a key of its own level.

    Raises ValueError on a malformed proof structure."""
    return _verify_set(
        credential, ed25519_public_key, mldsa_public_key, slhdsa128_public_key, False
    )


def verify_dual(
    credential: Dict[str, Any],
    *,
    ed25519_public_key: Ed25519PublicKey,
    mldsa_public_key: bytes,
) -> bool:
    """Verify a proof set: both the Ed25519 and the ML-DSA proof in the
    `proof` array MUST validate, and both name a key of the credential's
    issuer (see :func:`verify_proof_set`). Returns True only if the array is a
    proof set of those two proofs and both are valid. A set that also carries
    an SLH-DSA proof fails here, because this call has no key to check it
    with; use :func:`verify_proof_set` for one.

    Raises ValueError on a malformed proof structure."""
    # Both members must be PRESENT: a set carrying only the classical proof does
    # not verify, so a credential cannot silently drop the post-quantum proof.
    return _verify_set(credential, ed25519_public_key, mldsa_public_key, None, True)


def proof_suites(credential: Dict[str, Any]) -> List[str]:
    """The cryptosuites of a credential's proof as a verifier counts them: one
    `eddsa-jcs-2022` proof object is that one suite; a proof set (exactly one
    `eddsa-jcs-2022` proof, at least one post-quantum proof, at most one of
    each) is its members' suites, in the order of PROOF_SET_SUITES; anything
    else is none."""
    if not isinstance(credential, dict):
        return []
    from vouch import _corecall

    # The suites are read from the proof alone: a value with no JSON form
    # elsewhere in the credential does not change them.
    return list(proof_rules("proofSuites", document=_corecall.json_view(credential))["suites"])


def hybrid_verification_method_pair(verification_method: str) -> Tuple[str, str]:
    """Derive the (Ed25519, ML-DSA) verificationMethod URL pair from a
    single identifier. The convention is that the proof's verificationMethod
    points at the Ed25519 key (#key-1) and the ML-DSA key sits at the
    parallel slot (#key-2) on the same DID."""
    return verification_method, _paired(verification_method, "mldsa")


def slhdsa128_verification_method_for(verification_method: str) -> str:
    """The SLH-DSA verificationMethod that pairs with an Ed25519 one: the
    `#key-3` slot of the same DID."""
    return _paired(verification_method, "slhdsa128")


def _paired(verification_method: str, slot: str) -> str:
    """The core's paired method, keeping the caller's own text for the DID
    part (the core reads lone surrogates as U+FFFD; the answer is a prefix of
    the input with the slot's fragment)."""
    if not isinstance(verification_method, str) or verification_method.isascii():
        return proof_rules("pairedMethods", verificationMethod=verification_method)[slot]
    readable = "".join("\ufffd" if "\ud800" <= c <= "\udfff" else c for c in verification_method)
    answer = proof_rules("pairedMethods", verificationMethod=readable)[slot]
    fragment = answer[answer.rindex("#") :]
    return verification_method[: len(answer) - len(fragment)] + fragment


def decode_slhdsa128_proof_value(proof_value: Any) -> bytes:
    """The 7856-byte SLH-DSA-SHA2-128s signature in an slhdsa128-jcs-2024
    proofValue: multibase base64url with no padding ("u"), with one spelling
    per signature.

    Raises:
      ValueError: for anything else.
    """
    return unb64(
        proof_rules("decodeProofValue", cryptosuite=CRYPTOSUITE_SLHDSA128, proofValue=proof_value)[
            "signature"
        ]
    )


def decode_mldsa_proof_value(proof_value: Any, cryptosuite: str = CRYPTOSUITE_MLDSA44) -> bytes:
    """The ML-DSA signature in a proofValue of an ML-DSA ``cryptosuite``:
    2420 bytes for mldsa44-jcs-2024 (the default), 3309 for
    mldsa65-jcs-2024.

    The only form is multibase base64url with no padding ("u"): only the
    base64url alphabet, exactly the length the signature encodes to, and
    unused trailing bits set to zero, so each signature has one spelling.

    Raises:
      ValueError: for anything else, and for mldsa87-jcs-2024 while it is
        switched off.
    """
    return unb64(
        proof_rules("decodeProofValue", cryptosuite=cryptosuite, proofValue=proof_value)[
            "signature"
        ]
    )


def _b64u_encode(raw: bytes) -> str:
    """Multibase base64url-nopad body."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(body: str) -> bytes:
    padding = "=" * (-len(body) % 4)
    try:
        return base64.urlsafe_b64decode(body + padding)
    except Exception as exc:
        raise ValueError(f"bad base64url proofValue: {exc}") from exc


def _mldsa_keygen(ml_dsa: Any, level: int = 44) -> Tuple[bytes, bytes]:
    """Generate an ML-DSA keypair across pqcrypto's two entry point names.

    pqcrypto 1.0.0 renamed `generate_keypair()` to `keygen()`. Both return
    (public_key, secret_key) of the same FIPS 204 sizes, so either name gives
    keys that the other release can use.
    """
    keygen = getattr(ml_dsa, "keygen", None)
    if keygen is None:
        keygen = getattr(ml_dsa, "generate_keypair", None)
    if keygen is None:
        raise RuntimeError(
            f"The installed pqcrypto exposes no ML-DSA-{level} key generation entry point "
            "(expected keygen or generate_keypair)"
        )
    public_key, secret_key = keygen()
    return bytes(public_key), bytes(secret_key)


def _mldsa_verify(ml_dsa: Any, public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an ML-DSA signature across pqcrypto's two verify contracts.

    pqcrypto 0.4.x returns a bool. pqcrypto 1.0.0 returns None on success and
    signals failure by raising. Reading the 1.0.0 return value as a bool would
    call every valid signature invalid, so a None return is read as the success
    that release defines it to be, and only an exception or a falsy bool is a
    rejection.
    """
    try:
        result = ml_dsa.verify(public_key, message, signature)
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
