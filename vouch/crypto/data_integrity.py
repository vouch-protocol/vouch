"""
Data Integrity proof builder and verifier, `eddsa-jcs-2022` cryptosuite.

Implements §3.1 of [VC-DI-EDDSA]:
 https://www.w3.org/TR/vc-di-eddsa/#eddsa-jcs-2022

The cryptosuite produces a `DataIntegrityProof` object that attaches alongside
the credential payload as a sibling `proof` property. No JWS, no JOSE, no Base64
wrapping of the payload, so the credential remains human-readable JSON.

Signing flow (the W3C Data Integrity hashing algorithm, so proofs issued here
verify under any conformant `eddsa-jcs-2022` implementation):
  1. Build the proof configuration: the unsigned proof (no proofValue) plus the
     document's `@context`, and JCS-canonicalize it (RFC 8785).
  2. JCS-canonicalize the unsecured document (the credential with no proof).
  3. hashData = SHA-256(canonical proof configuration)
                || SHA-256(canonical document)   (64 bytes, config first).
  4. Ed25519-sign hashData.
  5. proofValue = "z" + base58btc(signature).

Verification recomputes hashData, and also accepts the pre-alignment signing
input (a single SHA-256 over the JCS form of the credential with the unsigned
proof attached) so credentials issued before this alignment keep verifying.
See :func:`legacy_proof_digest`.

A document holds only whole numbers inside the 64-bit range (from -2**63 to
2**64 - 1). Signing and verifying refuse any other whole number, wherever it
sits, with ``ValueError``: it has no exact JSON reading. Write an amount that
large as text. A float is a double in every language, and is written as RFC
8785 says.

Every step except the signature itself runs in the Rust core
(``proof_rules``): the signing input, the proof's shape, the proofValue
encoding and the whole verification. Python keeps the key: an Ed25519 private
key signs here, or a callable signs wherever the key lives.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Dict, Tuple, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from vouch.crypto._proofcore import b64, proof_rules, unb64
from vouch.crypto.multikey import _b58encode  # noqa: F401 - imported from here by callers


CRYPTOSUITE_ID = "eddsa-jcs-2022"
PROOF_TYPE = "DataIntegrityProof"

# A signer is either a raw Ed25519 private key (signs in process) or any callable
# that takes the signing input bytes and returns the 64-byte Ed25519 signature.
# The callable form lets the actual key live somewhere the process cannot read
# it: an OS secure element, a sidecar, a cloud KMS/HSM, or an MPC quorum.
Signer = Union[Ed25519PrivateKey, Callable[[bytes], bytes]]


def unsecured_document(credential: Dict[str, Any]) -> Dict[str, Any]:
    """Strip any `proof` member, yielding the unsecured document."""
    if not isinstance(credential, dict):
        raise ValueError("credential must be a JSON object")
    return {k: v for k, v in credential.items() if k != "proof"}


def content_digest(credential: Dict[str, Any]) -> bytes:
    """SHA-256 over the JCS form of the unsecured document (the credential
    without its `proof`).

    This is the document half of the signing input (:func:`hash_data`). A proof
    may carry the document's `@context` or leave it out without changing what
    is signed, so two copies of one signed credential can differ in their bytes.
    They share this digest, which makes it the value to tell signed records
    apart by: identity, duplicate and single-use keys. Proving that exact bytes
    were logged still uses the bytes themselves.

    Raises:
      ValueError: the credential is not a JSON object.
      TypeError / ValueError: it has no JCS form (see `vouch.crypto.jcs`), or
        holds a whole number outside the 64-bit range.
    """
    return unb64(proof_rules("contentDigest", document=unsecured_document(credential))["digest"])


def _context_values(context: Any) -> Any:
    """The values of an ``@context``: an array's members, any other value as
    one value. None for a context that names nothing (null or an empty array)."""
    if context is None or context == []:
        return None
    return list(context) if isinstance(context, list) else [context]


def proof_context_matches(document: Dict[str, Any], unsigned_proof: Dict[str, Any]) -> bool:
    """True when the proof carries no ``@context``, or when the document's
    ``@context`` starts with every value of the proof's, in the same order
    (the eddsa-jcs-2022 rule)."""
    if "@context" not in unsigned_proof:
        return True
    want = _context_values(unsigned_proof["@context"])
    have = _context_values(document.get("@context"))
    return want is not None and have is not None and have[: len(want)] == want


def proof_configuration(document: Dict[str, Any], unsigned_proof: Dict[str, Any]) -> Dict[str, Any]:
    """Build the proof configuration, per the Data Integrity proof
    configuration algorithm: the unsigned proof with its own ``@context`` when
    it carries one, otherwise the document's.

    Raises:
      ValueError: the proof carries an ``@context`` the document's ``@context``
        does not start with (every value, in the same order).
    """
    if not proof_context_matches(document, unsigned_proof):
        raise ValueError("the proof's @context is not the document's @context")
    config = {k: v for k, v in unsigned_proof.items() if k != "proofValue"}
    if "@context" not in config and "@context" in document:
        config["@context"] = document["@context"]
    return config


def signer_verification_method(did: str) -> str:
    """The verificationMethod an Ed25519 proof by ``did`` names.

    A did:key names its key the way the did:key method does, with the key
    value as the fragment (``did:key:<mb>#<mb>``). Any other DID names the
    ``#key-1`` entry of its DID document.
    """
    return proof_rules("signerMethod", did=did)["verificationMethod"]


def proof_names_issuer(proof: Any, issuer: Any) -> bool:
    """True when ``proof``'s verificationMethod names a key of ``issuer``.

    An Ed25519 proof by a did:key issuer names exactly ``<did>#<mb>`` (the
    key value) or ``<did>#key-1``. Any other DID, and every post-quantum
    proof, needs the part before ``#`` to be the issuer.
    """
    return _issuer_rule(
        "proofNamesIssuer", "names", ("cryptosuite", "verificationMethod"), proof, issuer
    )


def _proof_bound_to_issuer(proof: Any, issuer: Any) -> bool:
    """True when ``issuer`` is a DID, ``proof`` is for assertionMethod and it
    names a key of ``issuer`` (:func:`proof_names_issuer`).

    This is the rule the full check gives every proof of a credential. It is
    for use inside the SDK.
    """
    return _issuer_rule(
        "proofBoundToIssuer",
        "bound",
        ("cryptosuite", "verificationMethod", "proofPurpose"),
        proof,
        issuer,
    )


def _issuer_rule(
    op: str, answer_key: str, fields: Tuple[str, ...], proof: Any, issuer: Any
) -> bool:
    """Ask the core one yes-or-no question about a proof and an issuer.

    Only the named text members of the proof go to the core. Anything the
    core refuses (such as text that is not valid Unicode) is a no.
    """
    if not isinstance(proof, dict) or not isinstance(issuer, str):
        return False
    named = {k: proof[k] for k in fields if isinstance(proof.get(k), str)}
    try:
        return bool(proof_rules(op, proof=named, issuer=issuer)[answer_key])
    except (TypeError, ValueError):
        return False


def decode_proof_value(proof_value: Any) -> bytes:
    """The 64-byte Ed25519 signature in an eddsa-jcs-2022 proofValue.

    The value must be multibase base58btc ("z"), no longer than the shared
    base58 limit, and decode to exactly 64 bytes; R must be a canonical
    encoding that is not of small order and S must be below the group order
    (vouch.crypto.ed25519_check).

    Raises:
      ValueError: for anything else.
    """
    return unb64(
        proof_rules("decodeProofValue", cryptosuite=CRYPTOSUITE_ID, proofValue=proof_value)[
            "signature"
        ]
    )


def hash_data(credential: Dict[str, Any], unsigned_proof: Dict[str, Any]) -> bytes:
    """Compute the 64-byte W3C Data Integrity signing input for a JCS
    cryptosuite: SHA-256 of the canonical proof configuration, joined with
    SHA-256 of the canonical unsecured document. This is the value that gets
    signed."""
    unsecured_document(credential)
    return unb64(proof_rules("hashData", document=credential, proof=unsigned_proof)["hashData"])


def legacy_proof_digest(credential: Dict[str, Any], unsigned_proof: Dict[str, Any]) -> bytes:
    """The pre-alignment signing input: a single SHA-256 over the JCS canonical
    form of the credential with the unsigned proof attached. Retained so
    credentials issued before the Data Integrity alignment continue to verify.
    Never used for new proofs."""
    if not isinstance(credential, dict):
        raise ValueError("credential must be a JSON object")
    return unb64(proof_rules("legacyDigest", document=credential, proof=unsigned_proof)["digest"])


def build_proof(
    credential: Dict[str, Any],
    private_key: Signer,
    verification_method: str,
    proof_purpose: str = "assertionMethod",
    created: datetime | None = None,
) -> Dict[str, Any]:
    """
    Generate a Data Integrity proof object for `credential`.

    `private_key` is either an Ed25519 private key (signed in process) or a
    callable `sign(signing_input: bytes) -> bytes` that produces the Ed25519
    signature over the signing input without exposing the key to this process.
    Returns the proof dict (caller attaches it to the credential).

    Conforms to eddsa-jcs-2022 §3.1.

    Raises:
      ValueError: the document has no JSON form, or holds a whole number
        outside the 64-bit range (write such an amount as text).
    """
    prepared = proof_rules(
        "prepare",
        document=credential,
        verificationMethod=verification_method,
        proofPurpose=proof_purpose,
        created=_format_iso8601(created or datetime.now(timezone.utc)),
    )
    signing_input = unb64(prepared["signingInput"])

    if isinstance(private_key, Ed25519PrivateKey):
        signature = private_key.sign(signing_input)
    elif callable(private_key):
        signature = private_key(signing_input)
        # A backend that failed hands back nothing usable. Never emit a proof
        # without a signature.
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            raise ValueError("the signing backend returned no valid Ed25519 signature")
    else:
        raise TypeError(
            "private_key must be an Ed25519PrivateKey or a sign(signing_input) callable"
        )
    return proof_rules("attach", proof=prepared["proof"], signature=b64(signature))["proof"]


def verify_proof(credential: Dict[str, Any], public_key: Ed25519PublicKey) -> bool:
    """
    Verify a Data Integrity proof attached to `credential`.

    Checks the signature against the 64-byte Data Integrity signing input, and
    falls back to the pre-alignment 32-byte digest so credentials issued before
    the alignment still verify.

    The answer is about the signature and the key you pass. Someone other than
    the issuer may sign a document (an endorsement, a co-signature), so this
    call does not compare the names: use :func:`proof_names_issuer` for that,
    or `vouch.verify`, which checks everything.

    Returns True on success, False on signature failure.
    Raises ValueError on malformed proof structure, including a proofValue
    that is not exactly one strict Ed25519 signature (see
    :func:`decode_proof_value`) and a public key the strict Ed25519 rules
    refuse, and on a document that holds a whole number outside the 64-bit
    range.

    This checks the signature against the key you pass. That the key belongs
    to the party the document names is the caller's check:
    :func:`proof_names_issuer`.
    """
    from vouch.crypto.ed25519_check import raw_public_key

    credential.get("proof")  # a credential that is not a mapping fails here, as before
    return bool(
        proof_rules("verify", document=credential, publicKey=b64(raw_public_key(public_key)))[
            "valid"
        ]
    )


def _format_iso8601(dt: datetime) -> str:
    # VC requires XML Schema dateTime, and RFC 3339 with a `Z` suffix is acceptable.
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % dt.astimezone(timezone.utc).timetuple()[:6]
