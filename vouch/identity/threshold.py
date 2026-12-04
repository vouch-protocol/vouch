"""
FROST(Ed25519, SHA-512) threshold signing (RFC 9591).

A key is split among ``max_signers`` participants so that any ``min_signers``
of them can produce a signature together, WITHOUT the full private key ever
being reconstructed at any point, not even during signing. This is distinct
from :mod:`vouch.identity.recovery` (Shamir secret sharing), where the secret IS
reconstructed at recovery time; FROST is for live, repeated signing across a
threshold of custodians, and the key never exists whole anywhere.

The critical property that makes this a drop-in fit for Vouch: the aggregated
signature is a STANDARD Ed25519 signature, so it verifies with the existing
:meth:`vouch.verifier.Verifier.verify` and needs no new proof type
or verifier. Combine it with :meth:`vouch.signer.Signer.from_backend` to get a
``Signer`` whose "sign callback" runs a threshold-signing ceremony instead of
holding a raw key::

    generated = generate_key(min_signers=2, max_signers=3)
    threshold_signer = ThresholdSigner(generated.shares[:2], generated.group_public_key)
    signer = Signer.from_backend(
        did="did:web:agent.example",
        public_key=generated.group_public_key.public_key_jwk,
        sign=threshold_signer.sign,
    )
    credential = signer.sign(action="read", target="t", resource="https://x/y")

The cryptography is not implemented here: this module is a thin binding
over the same audited Rust core (`frost-ed25519`, the Zcash Foundation crate,
RFC 9591) that backs the Go, JVM, .NET, C++, and Swift SDKs, so every language
produces byte-identical results from one implementation. It runs on the core
built into the installed package (``vouch._core``): no library is loaded from
an environment variable, the working folder or a system path.

There is deliberately no "reconstruct" function here. Nothing in this module
takes key shares and returns a seed or a private scalar.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from vouch.crypto import multikey


class ThresholdError(RuntimeError):
    """Raised when the native FROST core is unavailable or a call fails."""


def _call(op: str, request: Dict[str, Any]) -> Dict[str, Any]:
    """Run one threshold operation on the installed package's core."""
    from vouch import _core

    try:
        return json.loads(_core.threshold(op, json.dumps(request)))
    except ValueError as exc:
        raise ThresholdError(str(exc)) from None


@dataclass
class KeyShare:
    """One participant's share of a threshold key. Secret; keep it only on the
    participant it was issued to."""

    identifier: str  # base64
    key_package: str  # base64, SECRET

    def to_json(self) -> str:
        return json.dumps({"identifier": self.identifier, "key_package": self.key_package})

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "KeyShare":
        return cls(identifier=d["identifier"], key_package=d["key_package"])


@dataclass
class GroupPublicKey:
    """The threshold group's public identity."""

    verifying_key: str  # base64, 32 bytes: a standard Ed25519 public key
    public_key_package: str  # base64, needed to aggregate

    @property
    def public_key_jwk(self) -> str:
        """The group public key as a JWK JSON string, for
        :meth:`vouch.signer.Signer.from_backend` or any other Vouch API that
        takes a public key."""
        raw = base64.standard_b64decode(self.verifying_key)
        x = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        return json.dumps({"kty": "OKP", "crv": "Ed25519", "x": x})

    @property
    def public_key_multikey(self) -> str:
        """The group public key as a Multikey (z-prefixed) string."""
        raw = base64.standard_b64decode(self.verifying_key)
        return multikey.encode_ed25519_public(raw)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "GroupPublicKey":
        return cls(verifying_key=d["verifying_key"], public_key_package=d["public_key_package"])


@dataclass
class GenerateKeyResult:
    shares: List[KeyShare]
    group_public_key: GroupPublicKey


def generate_key(min_signers: int, max_signers: int) -> GenerateKeyResult:
    """Mint a fresh threshold-native Ed25519 identity.

    Returns ``max_signers`` key shares, any ``min_signers`` of which can sign
    together, and the group's public key. This mints a NEW identity; it does
    not convert an existing single-key Ed25519 identity (see
    :mod:`vouch.identity.threshold`'s module docstring for why).
    """
    data = _call("generate_key", {"minSigners": min_signers, "maxSigners": max_signers})
    return GenerateKeyResult(
        shares=[KeyShare.from_dict(s) for s in data["shares"]],
        group_public_key=GroupPublicKey.from_dict(data["group_public_key"]),
    )


@dataclass
class Round1:
    nonces: str  # base64, SECRET, single-use
    commitments: str  # base64, public


def commit(key_share: KeyShare) -> Round1:
    """Round 1: a signer generates its single-use nonces and public
    commitment. ``nonces`` MUST be used for exactly one :func:`sign_share` call
    and then discarded; reusing them leaks the signer's key share."""
    data = _call("commit", {"keyShare": json.loads(key_share.to_json())})
    return Round1(nonces=data["nonces"], commitments=data["commitments"])


def sign_share(
    message: bytes,
    key_share: KeyShare,
    nonces: str,
    commitments_by_participant: Dict[str, str],
) -> str:
    """Round 2: given the message and every participating signer's
    commitment, this signer produces its signature share (base64) using its
    own key share and its own (single-use) nonces from :func:`commit`.
    ``commitments_by_participant`` maps each participant's base64 identifier to
    its base64 commitment, including this signer's own."""
    return _call(
        "sign_share",
        {
            "message": base64.standard_b64encode(message).decode("ascii"),
            "keyShare": json.loads(key_share.to_json()),
            "nonces": nonces,
            "commitments": commitments_by_participant,
        },
    )["signatureShare"]


def aggregate(
    message: bytes,
    commitments_by_participant: Dict[str, str],
    shares_by_participant: Dict[str, str],
    group_public_key: GroupPublicKey,
) -> bytes:
    """Combine ``min_signers`` (or more) signature shares into the final,
    standard Ed25519 signature. Verify the result with
    ``Verifier.verify`` against ``group_public_key.public_key_jwk``,
    exactly like any other Vouch credential."""
    sig_b64 = _call(
        "aggregate",
        {
            "message": base64.standard_b64encode(message).decode("ascii"),
            "commitments": commitments_by_participant,
            "shares": shares_by_participant,
            "groupPublicKey": {
                "verifying_key": group_public_key.verifying_key,
                "public_key_package": group_public_key.public_key_package,
            },
        },
    )["signature"]
    return base64.standard_b64decode(sig_b64)


@dataclass
class ThresholdSigner:
    """Convenience: run a full commit/sign/aggregate ceremony in one call.

    Holds ``min_signers`` (or more) key shares locally and produces a signature
    over any message with a single :meth:`sign` call, running round 1, round 2,
    and aggregation across the shares it holds. This fits a coordinator process
    that has access to enough shares to sign (for example, a service with
    several custodian shares mounted, or a test harness); a true multi-device
    ceremony instead calls :func:`commit` / :func:`sign_share` / :func:`aggregate`
    directly across devices, passing commitments and shares over the network.

    Pass :attr:`sign` to :meth:`vouch.signer.Signer.from_backend` to get a
    ``Signer`` backed by threshold signing.
    """

    shares: List[KeyShare]
    group_public_key: GroupPublicKey

    def __post_init__(self) -> None:
        if len(self.shares) < 2:
            raise ValueError("ThresholdSigner needs at least 2 key shares")

    def sign(self, digest: bytes) -> bytes:
        nonces_by_id: Dict[str, str] = {}
        commitments: Dict[str, str] = {}
        for share in self.shares:
            round1 = commit(share)
            commitments[share.identifier] = round1.commitments
            nonces_by_id[share.identifier] = round1.nonces

        shares_out: Dict[str, str] = {}
        for share in self.shares:
            shares_out[share.identifier] = sign_share(
                digest, share, nonces_by_id[share.identifier], commitments
            )

        return aggregate(digest, commitments, shares_out, self.group_public_key)


__all__ = [
    "ThresholdError",
    "KeyShare",
    "GroupPublicKey",
    "GenerateKeyResult",
    "Round1",
    "ThresholdSigner",
    "generate_key",
    "commit",
    "sign_share",
    "aggregate",
]
