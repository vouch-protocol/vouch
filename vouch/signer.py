"""
Vouch Protocol Signer.

Issues Verifiable Credentials with Data Integrity proofs (eddsa-jcs-2022),
the v1.0 format, via ``Signer.sign()``. A JSON-serialized form is available
through ``Signer.sign_json()``, and the post-quantum profile (a proof set
holding an eddsa-jcs-2022 proof and an mldsa44-jcs-2024 proof) through
``Signer.sign_hybrid()``.
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwcrypto import jwk, jws
from jwcrypto.common import json_encode

from vouch.crypto import data_integrity, data_integrity_hybrid, multikey
from vouch import credential as vc
from vouch._lifetime import INVALID_VALID_SECONDS, check_valid_seconds  # noqa: F401 (re-exported)

#: A parent for signing: one grant, or a grant chain (a list of grants, root first).
ParentCredential = Union[Dict[str, Any], List[Dict[str, Any]]]


#: The refusal for a signer whose DID is not a DID.
NOT_A_DID = "Vouch Signer requires 'did' to be a DID (did:<method>:...)"


def _check_did(did: Any) -> None:
    """Refuse a signer DID that does not start "did:" and name a method."""
    if not (isinstance(did, str) and did.startswith("did:") and len(did) > 4):
        raise ValueError(NOT_A_DID)


def did_key_mismatch(did: str, public_key: Union[bytes, str]) -> Optional[str]:
    """For a did:key DID, the refusal when ``public_key`` is not the key the
    DID names; None when it is, or when the DID is not a did:key.

    A did:key names its own key, so a credential signed with any other key
    fails to verify everywhere. ``public_key`` is the raw 32-byte Ed25519
    public key or its Multikey.
    """
    if not did.startswith("did:key:"):
        return None
    own = "did:key:" + (
        public_key if isinstance(public_key, str) else multikey.encode_ed25519_public(public_key)
    )
    if own == did:
        return None
    return f"{did} is the did:key of a different key; this key's did:key is {own}"


class Signer:
    """
    Issues Vouch Credentials using Ed25519 keys.

    Sign an intent to get a Verifiable Credential with a Data Integrity proof:

      cred = signer.sign(intent={
        "action": "read",
        "target": "inbox",
        "resource": "https://mail.example.com/api/inbox",
      })

    Example:
      >>> signer = Signer(private_key='{"kty":"OKP",...}', did='did:web:example.com')
      >>> cred = signer.sign(intent={
      ...   'action': 'read_email',
      ...   'target': 'inbox',
      ...   'resource': 'https://mail.example.com/api/inbox',
      ... })
    """

    def __init__(
        self,
        private_key: str,
        did: str,
        default_expiry_seconds: int = 300,
        mldsa44_keypair: Optional[Tuple[bytes, bytes]] = None,
        mldsa44_provider: Optional[Callable[[], Tuple[bytes, bytes]]] = None,
    ):
        """
        Initialize the Signer with credentials.

        Args:
          private_key: JWK JSON string containing the Ed25519 private key.
          did: The Decentralized Identifier (DID) of the signing agent.
          default_expiry_seconds: Token validity period (default: 5 minutes).
          mldsa44_keypair: The identity's saved ML-DSA-44 key as raw
            (public, secret) bytes, used for post-quantum proofs.
          mldsa44_provider: Called once, the first time a post-quantum proof
            is needed, to fetch (and if need be create and save) that key.
            With neither, a key is generated that lasts for this process only.

        Raises:
          ValueError: If private_key or did is missing or invalid, the DID is
            a did:key of a different key, or the ML-DSA-44 key is the wrong
            size.
        """
        if not private_key:
            raise ValueError("Vouch Signer requires 'private_key' (JWK JSON string)")
        if not did:
            raise ValueError("Vouch Signer requires 'did' (Decentralized Identifier)")
        _check_did(did)

        self.did = did
        check_valid_seconds(default_expiry_seconds)
        self.default_expiry = default_expiry_seconds

        try:
            self._key = jwk.JWK.from_json(private_key)
            if self._key["kty"] != "OKP" or self._key.get("crv") != "Ed25519":
                raise ValueError("Key must be an Ed25519 key (OKP with crv=Ed25519)")
        except Exception as e:
            raise ValueError(f"Invalid JWK private key: {e}")

        # Derive raw Ed25519 bytes for the modern Data Integrity path.
        # The JWK 'd' parameter is the base64url-encoded 32-byte private seed.
        self._raw_priv: Optional[Ed25519PrivateKey] = None
        try:
            seed_b64 = self._key.get("d")
            if seed_b64:
                from jwcrypto.common import base64url_decode

                seed = base64url_decode(seed_b64)
                self._raw_priv = Ed25519PrivateKey.from_private_bytes(seed)
        except Exception:  # pragma: no cover - defensive
            self._raw_priv = None

        # A did:key names its own key: signing as one with another key would
        # make every credential fail to verify.
        if did.startswith("did:key:"):
            from cryptography.hazmat.primitives import serialization
            from jwcrypto.common import base64url_decode

            if self._raw_priv is not None:
                public_raw = self._raw_priv.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw
                )
            else:
                public_raw = base64url_decode(self._key.get("x") or "")
            problem = did_key_mismatch(did, public_raw)
            if problem:
                raise ValueError(problem)

        # A backend-signed Signer (see from_backend) leaves these set instead of
        # holding the raw key. None here means "this Signer holds the key".
        self._sign_func: Optional[Callable[[bytes], bytes]] = None
        self._public_jwk_str: Optional[str] = None
        self._public_multikey: Optional[str] = None

        self._mldsa44_provider = mldsa44_provider
        self._mldsa44_saved = False
        if mldsa44_keypair is not None:
            self._set_mldsa44_keypair(mldsa44_keypair)
            self._mldsa44_saved = True

    @classmethod
    def from_backend(
        cls,
        did: str,
        public_key: str,
        sign: Callable[[bytes], bytes],
        default_expiry_seconds: int = 300,
    ) -> "Signer":
        """Construct a Signer whose private key lives outside this process.

        Instead of a private JWK, you supply the agent's public key and a
        callable ``sign(signing_input: bytes) -> bytes`` that returns the Ed25519
        signature over the 64-byte Data Integrity signing input. The raw key never enters this process, so it
        can live in an OS secure element, a sidecar, a cloud KMS/HSM, or an MPC
        quorum. This Signer issues Data Integrity credentials (the modern path);
        the legacy JWS ``sign()`` is not available without the private key.

        Args:
          did: the agent's DID.
          public_key: the agent's public key as a JWK JSON string or a Multikey
            (z-prefixed) string.
          sign: callable that signs the 64-byte signing input and returns the
            64-byte Ed25519 signature.
          default_expiry_seconds: token validity period (default 5 minutes).
        """
        if not did:
            raise ValueError("Signer.from_backend requires a 'did'")
        _check_did(did)
        if not public_key:
            raise ValueError("Signer.from_backend requires the agent 'public_key'")
        if not callable(sign):
            raise ValueError("Signer.from_backend requires a callable 'sign'")

        self = cls.__new__(cls)
        self.did = did
        check_valid_seconds(default_expiry_seconds)
        self.default_expiry = default_expiry_seconds
        self._key = None
        self._raw_priv = None
        self._sign_func = sign
        self._public_jwk_str, self._public_multikey = _normalize_public_key(public_key)
        problem = did_key_mismatch(did, self._public_multikey)
        if problem:
            raise ValueError(problem)
        return self

    @classmethod
    def from_keypair(cls, keypair: Any, default_expiry_seconds: int = 300) -> "Signer":
        """Construct a Signer directly from a :class:`~vouch.keys.KeyPair`.

        Saves unpacking ``keypair.private_key_jwk`` and ``keypair.did`` by hand::

            keys = generate_identity("agent.example")
            signer = Signer.from_keypair(keys)

        Args:
          keypair: a KeyPair (or any object exposing ``private_key_jwk`` and
            ``did`` attributes).
          default_expiry_seconds: token validity period (default 5 minutes).

        Raises:
          ValueError: if the keypair has no DID.
        """
        did = getattr(keypair, "did", None)
        if not did:
            raise ValueError(
                "Signer.from_keypair requires a keypair with a DID; generate_identity() "
                "makes one (a did:key, or a did:web when given a domain)"
            )
        saved = getattr(keypair, "mldsa44_keypair", None)
        return cls(
            private_key=keypair.private_key_jwk,
            did=did,
            default_expiry_seconds=default_expiry_seconds,
            mldsa44_keypair=saved() if callable(saved) else None,
        )

    # ------------------------------------------------------------------
    # VC + Data Integrity (eddsa-jcs-2022).
    # ------------------------------------------------------------------

    def sign(
        self,
        intent: Optional[Dict[str, Any]] = None,
        *,
        action: Optional[str] = None,
        target: Optional[str] = None,
        resource: Optional[str] = None,
        valid_seconds: Optional[int] = None,
        reputation_score: Optional[int] = None,
        delegation_chain: Optional[List[Dict[str, Any]]] = None,
        parent_credential: Optional[ParentCredential] = None,
        valid_from: Optional[datetime] = None,
        credential_id: Optional[str] = None,
        credential_status: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Issue a Verifiable Credential with a Data Integrity proof.

        This is the v1.0 issuance path per Specification §5 and §7.1. The
        returned credential is a dict that can be JSON-serialized and
        transmitted in an HTTP body or header.

        The intent can be passed either as a dict (the original form) or as the
        named keyword arguments `action`, `target`, and `resource`. The two
        styles are equivalent and may be combined; named arguments override the
        matching keys in the `intent` dict::

            signer.sign(action="read", target="inbox",
                                   resource="https://mail/api/inbox")
            signer.sign(intent={"action": "read", "target": "inbox",
                                           "resource": "https://mail/api/inbox"})

        Args:
          intent: Intent payload dict. MUST contain `action`, `target`,
            `resource` once merged with any named arguments.
          action: Optional intent action (alternative to `intent["action"]`).
          target: Optional intent target (alternative to `intent["target"]`).
          resource: Optional intent resource (alternative to
            `intent["resource"]`).
          valid_seconds: Optional validity window override, a whole number of
            seconds above zero (zero, negative or fractional is refused).
          reputation_score: Optional self-reported score in [0, 100].
          delegation_chain: Pre-built delegation chain to attach (advanced).
          parent_credential: The grant this credential is signed under, naming
            this Signer as its delegatee: a root grant (a dict), or a grant
            chain (a list of grants, root first, as :func:`vouch.delegation.grants`
            returns). A credential gets one delegation link per grant. A new
            grant (its intent names a delegatee) is a sub-grant instead: it
            carries no links, only `parentGrantDigest`, the digest of the
            last grant; hand its delegatee ``vouch.grant_chain(parent, grant)``.
          valid_from: Optional override for the credential's `validFrom`.
          credential_id: Optional credential ID. Defaults to a fresh UUID URN.
          credential_status: Optional W3C `credentialStatus` entry (typically
            from `vouch.status.list.build_status_list_entry`) so a credential
            can be revoked later. The proof covers it, so it must be set at
            signing time.

        Returns:
          A signed Vouch Credential dict conforming to VC Data Model 2.0
          with a `proof` object (eddsa-jcs-2022).

        Raises:
          ValueError: If the merged intent is missing required fields, the
            parent is refused (see :meth:`_extend_delegation_chain_from_parent`),
            or no signing key/backend is available.
        """
        check_valid_seconds(valid_seconds)
        signer = self._credential_signer()

        intent = _merge_intent(intent, action=action, target=target, resource=resource)

        chain = delegation_chain or []
        parent_digest: Optional[str] = None
        valid_seconds = self.default_expiry if valid_seconds is None else valid_seconds
        if parent_credential is not None:
            chain, parent_digest, valid_from, valid_seconds = self._delegation_from_parent(
                parent_credential, intent, valid_from, valid_seconds
            )

        credential = vc.build_vouch_credential(
            issuer_did=self.did,
            intent=intent,
            valid_seconds=valid_seconds,
            reputation_score=reputation_score,
            delegation_chain=chain or None,
            credential_id=credential_id,
            valid_from=valid_from,
            credential_status=credential_status,
            parent_grant_digest=parent_digest,
        )

        proof = data_integrity.build_proof(
            credential,
            private_key=signer,
            verification_method=self.verification_method_id(),
        )
        credential["proof"] = proof
        return credential

    def _credential_signer(self):
        """Return the signer for the Data Integrity path: the raw key if this
        Signer holds it, otherwise the backend sign callback."""
        if self._raw_priv is not None:
            return self._raw_priv
        if self._sign_func is not None:
            return self._sign_func
        raise ValueError(
            "Cannot issue Data Integrity credentials: no signing key is available "
            "(construct the Signer with a private key or via Signer.from_backend)"
        )

    def sign_hybrid(
        self,
        intent: Optional[Dict[str, Any]] = None,
        *,
        action: Optional[str] = None,
        target: Optional[str] = None,
        resource: Optional[str] = None,
        valid_seconds: Optional[int] = None,
        reputation_score: Optional[int] = None,
        delegation_chain: Optional[List[Dict[str, Any]]] = None,
        parent_credential: Optional[ParentCredential] = None,
        valid_from: Optional[datetime] = None,
        credential_id: Optional[str] = None,
        credential_status: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Issue a Vouch Credential under the post-quantum profile
        (Specification §13.2).

        The credential carries a `proof` ARRAY of two independent Data
        Integrity proofs, an eddsa-jcs-2022 proof and an mldsa44-jcs-2024
        proof, over the same unsecured document. Verification REQUIRES both
        signatures to validate, providing safety against compromise of either
        algorithm, and a verifier that understands only one of the two
        cryptosuites can still check that proof on its own.

        Accepts the intent either as a dict or as the named `action`/`target`/
        `resource` arguments, exactly like :meth:`sign`.

        Note: this profile produces credentials roughly 2.5 KB larger than
        the eddsa-jcs-2022 default. Implementations using this profile
        SHOULD transmit credentials in the HTTP request body (§5.6).

        `credential_status` is a W3C `credentialStatus` entry, as for
        :meth:`sign`; both proofs cover it. `parent_credential` is a grant or a
        grant chain, exactly as for :meth:`sign`.

        Lazily generates the agent's ML-DSA-44 keypair on first call.
        Requires the `pqcrypto` package to be installed.
        """
        check_valid_seconds(valid_seconds)
        if self._raw_priv is None:
            # The hybrid profile needs both an Ed25519 and an ML-DSA-44 signature.
            # A backend Signer only exposes the Ed25519 sign callback, so the
            # hybrid path is not available there yet.
            if self._sign_func is not None:
                raise NotImplementedError(
                    "sign_hybrid is not supported for a backend Signer "
                    "(from_backend); use the eddsa-jcs-2022 path or hold the key locally"
                )
            raise ValueError(
                "Cannot issue Data Integrity credentials: private key bytes "
                "could not be derived from the JWK"
            )

        intent = _merge_intent(intent, action=action, target=target, resource=resource)

        chain = delegation_chain or []
        parent_digest: Optional[str] = None
        valid_seconds = self.default_expiry if valid_seconds is None else valid_seconds
        if parent_credential is not None:
            chain, parent_digest, valid_from, valid_seconds = self._delegation_from_parent(
                parent_credential, intent, valid_from, valid_seconds
            )

        credential = vc.build_vouch_credential(
            issuer_did=self.did,
            intent=intent,
            valid_seconds=valid_seconds,
            reputation_score=reputation_score,
            delegation_chain=chain or None,
            credential_id=credential_id,
            valid_from=valid_from,
            credential_status=credential_status,
            parent_grant_digest=parent_digest,
        )

        self._ensure_mldsa44_keypair()
        credential["proof"] = data_integrity_hybrid.build_dual_proof(
            credential,
            ed25519_private_key=self._raw_priv,
            mldsa44_secret_key=self._mldsa44_secret,
            ed25519_verification_method=self.verification_method_id(),
            mldsa44_verification_method=self.mldsa44_verification_method_id(),
        )
        return credential

    def public_key_mldsa44(self) -> bytes:
        """Return the ML-DSA-44 public key bytes (1312 bytes).

        Used by callers that want to publish a second Multikey verification
        method in the DID Document for hybrid verification.
        """
        self._ensure_mldsa44_keypair()
        return self._mldsa44_public

    def public_key_mldsa44_multikey(self) -> str:
        """Return the ML-DSA-44 public key in Multikey format."""
        return multikey.encode_mldsa44_public(self.public_key_mldsa44())

    def mldsa44_verification_method_id(self) -> str:
        """Return the verification method ID of this signer's ML-DSA-44 key,
        the #key-2 slot alongside the Ed25519 #key-1 entry."""
        _, mldsa_vm = data_integrity_hybrid.hybrid_verification_method_pair(
            self.verification_method_id()
        )
        return mldsa_vm

    def sign_status_list(
        self,
        status_list: Any,
        *,
        valid_seconds: int = 30 * 24 * 60 * 60,
        valid_from: Optional[datetime] = None,
        credential_id: Optional[str] = None,
        post_quantum: bool = False,
    ) -> Dict[str, Any]:
        """Sign a status list as a BitstringStatusListCredential issued by
        this signer, ready to publish at the URL credentials point at.

        Verifiers check a credential's status against a list signed by the
        credential's own issuer, for assertionMethod, so this is the one call
        an issuer needs::

            lst = StatusList(status_list_id="https://issuer.example/status/1")
            lst.revoke(index)
            published = signer.sign_status_list(lst)

        Args:
          status_list: a :class:`vouch.status.list.StatusList`.
          valid_seconds: how long the list stays valid (default 30 days).
          valid_from: start of its validity (default: now, UTC).
          credential_id: the list credential's ``id`` (default: the list's URL).
          post_quantum: sign with a proof set (Ed25519 and ML-DSA-44) instead of
            the Ed25519 proof alone. Needs the raw keys in this process. A
            verifier checks a proof-set list with the issuer's ML-DSA-44 key.
            A did:key cannot publish one, so for a did:key issuer the key is
            known only when the verifier is checking one of that issuer's
            dual-proof credentials (with its ML-DSA-44 key supplied): those
            verify, but the issuer's single-proof (classical-only) credentials
            pointing at the list read as status_unavailable. Sign a did:key
            issuer's lists without it if it issues classical credentials.

        Returns:
          The signed status list credential.
        """
        from vouch.status import list as status_list_module

        unsigned = status_list_module.build_status_list_credential(
            issuer_did=self.did,
            status_list=status_list,
            credential_id=credential_id,
            valid_seconds=valid_seconds,
            valid_from=valid_from,
        )
        if post_quantum:
            return self.attach_hybrid_proof(unsigned)
        signed = dict(unsigned)
        signed["proof"] = data_integrity.build_proof(
            unsigned, self._credential_signer(), self.verification_method_id()
        )
        return signed

    def attach_hybrid_proof(self, credential: Dict[str, Any]) -> Dict[str, Any]:
        """Attach a post-quantum proof set (an eddsa-jcs-2022 proof alongside an
        mldsa44-jcs-2024 proof) to a pre-built credential, for custom credential
        types the caller assembles directly rather than from an intent. Any
        existing proof is replaced. Both keys live in this process, so this is
        not available for a backend Signer."""
        if self._raw_priv is None:
            raise NotImplementedError(
                "attach_hybrid_proof needs the raw keys and is not available for a backend Signer"
            )
        self._ensure_mldsa44_keypair()
        return data_integrity_hybrid.sign_dual(
            credential,
            ed25519_private_key=self._raw_priv,
            mldsa44_secret_key=self._mldsa44_secret,
            ed25519_verification_method=self.verification_method_id(),
            mldsa44_verification_method=self.mldsa44_verification_method_id(),
        )

    def _set_mldsa44_keypair(self, keypair: Tuple[bytes, bytes]) -> None:
        public, secret = keypair
        if len(public) != 1312 or len(secret) != 2560:
            raise ValueError("ML-DSA-44 key must be a 1312-byte public and 2560-byte secret key")
        self._mldsa44_public = bytes(public)
        self._mldsa44_secret = bytes(secret)

    def has_saved_mldsa44_key(self) -> bool:
        """True when this signer's ML-DSA-44 key was supplied, or can be
        fetched, from saved storage, so it is the same key on every run."""
        return bool(getattr(self, "_mldsa44_saved", False)) or (
            getattr(self, "_mldsa44_provider", None) is not None
        )

    def _ensure_mldsa44_keypair(self) -> None:
        """Make the ML-DSA-44 key ready: the saved one when the signer has it,
        otherwise one generated on first use that lasts for this process."""
        if getattr(self, "_mldsa44_secret", None) is not None:
            return
        provider = getattr(self, "_mldsa44_provider", None)
        if provider is not None:
            self._set_mldsa44_keypair(provider())
            self._mldsa44_saved = True
            return
        pub, sec = data_integrity_hybrid.generate_mldsa44_keypair()
        self._mldsa44_public = pub
        self._mldsa44_secret = sec

    def sign_json(self, intent: Dict[str, Any], **kwargs: Any) -> str:
        """JSON-serialized form of :meth:`sign` for HTTP transport."""
        cred = self.sign(intent, **kwargs)
        return json.dumps(cred, separators=(",", ":"))

    def _delegation_from_parent(
        self,
        parent_credential: ParentCredential,
        intent: Dict[str, Any],
        valid_from: Optional[datetime],
        valid_seconds: int,
    ) -> Tuple[List[Dict[str, Any]], Optional[str], datetime, int]:
        """What signing under `parent_credential` adds to a new credential:
        (delegation links, parent grant digest, valid_from, valid_seconds).

        A new grant (its intent names a delegatee) is a bare sub-grant: no
        links, and the digest of its direct parent grant. Anything else gets
        one link per grant of the chain and no digest. Either way the window
        is clamped to the direct parent grant, which sits inside every grant
        above it (the chain check refuses a grant that outlives, or starts
        before, a grant above it).

        A parent grant with no JCS form (a NaN or infinite number, a lone
        surrogate, or a type JSON cannot carry) has no digest, so a sub-grant
        cannot name it: "Delegation refused: the parent grant is not plain
        JSON, so it has no digest".
        """
        from vouch.delegation.grants import (
            PARENT_NOT_PLAIN_JSON,
            GrantDigestError,
            grant_digest,
            is_grant_intent,
        )

        try:
            links = self._extend_delegation_chain_from_parent(parent_credential, intent)
            direct_parent = links[-1]["parentCredential"]
            # A child can never outlive, or start before, the grant it acts
            # under (the time dimension of the non-expansion rule).
            valid_from, valid_seconds = _clamp_to_parent_window(
                direct_parent, valid_from, valid_seconds
            )
            if is_grant_intent(intent):
                return [], grant_digest(direct_parent), valid_from, valid_seconds
        except GrantDigestError:
            raise ValueError(PARENT_NOT_PLAIN_JSON) from None
        return links, None, valid_from, valid_seconds

    def _extend_delegation_chain_from_parent(
        self,
        parent_credential: ParentCredential,
        current_intent: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """The delegation links for `current_intent` signed by this signer
        under `parent_credential` (see `_delegation_links`)."""
        return _delegation_links(self.did, parent_credential, current_intent)

    # ------------------------------------------------------------------
    # Key/identity helpers
    # ------------------------------------------------------------------

    def get_public_key_jwk(self) -> str:
        """Return the public key in JWK format (legacy DID Documents)."""
        if self._key is not None:
            return self._key.export_public()
        if self._public_jwk_str is not None:
            return self._public_jwk_str
        raise ValueError("No public key available for this Signer")

    def get_public_key_multikey(self) -> str:
        """
        Return the public key in Multikey format (z-prefixed base58btc).

        This is the verification-method format used in modern DID Documents,
        per Specification §4.3.
        """
        from jwcrypto.common import base64url_decode

        if self._key is None:
            if self._public_multikey is not None:
                return self._public_multikey
            raise ValueError("No public key available for this Signer")
        pub_b64 = self._key.get("x")
        if not pub_b64:
            raise ValueError("JWK does not expose the Ed25519 public component")
        raw = base64url_decode(pub_b64)
        return multikey.encode_ed25519_public(raw)

    def verification_method_id(self) -> str:
        """Return the canonical verification method ID for this signer."""
        return f"{self.did}#key-1"

    def get_did(self) -> str:
        """Returns the DID of this signer."""
        return self.did


def _delegation_links(
    agent_did: Optional[str],
    parent_credential: ParentCredential,
    current_intent: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """
    Check `parent_credential` and build the delegation links for
    `current_intent` signed under it by `agent_did`.

    Implements Specification §9.2 link structure and enforces the v1.7
    non-expansion rule (§9.3-9.5): the new step must not broaden the chain
    on any dimension. The fixed depth limit is removed; verifiers bound
    chain cost with their own budgets.

    The parent is a signed grant that names this signer as its
    `delegatee` (a root grant, or an older grant that embeds its chain),
    or a grant chain: a list of grants, root first, whose last grant names
    this signer. Each link embeds its grant (`parentCredential`) so a
    verifier can check the grant's signature, the linkage, and narrowing
    from the credential alone (`verifier.verify_delegation_chain`).

    Raises:
      ValueError: the parent is unsigned, names no delegatee or a different
        one, is a grant that names a parent grant without its ancestors, is
        a chain whose grants do not follow on from each other, are not
        bound to each other, are not issued by a DID string, or widen on
        any dimension (time included) from one grant to the next, embeds
        an older nested link that names another issuer or subject than its
        grant, or the child would broaden it on any dimension
        (`check_grant_chain` in the `vouch.delegation.grants` module).
    """
    from vouch.delegation.attenuation import capability_view, non_expansion
    from vouch.delegation.grants import chain_capability, check_grant_chain, parent_grants

    grants = parent_grants(parent_credential)
    parent_credential = grants[-1]
    parent_subject = parent_credential.get("credentialSubject")
    parent_intent = parent_subject.get("intent") if isinstance(parent_subject, dict) else None
    if not isinstance(parent_intent, dict):
        raise ValueError("Delegation refused: the parent grant carries no intent object")

    # Resource first, so the long-standing error message is unchanged.
    parent_resource = parent_intent.get("resource", "")
    child_resource = current_intent.get("resource", "")
    if (
        isinstance(parent_resource, str)
        and isinstance(child_resource, str)
        and parent_resource
        and child_resource
        and not _is_sub_resource(child_resource, parent_resource)
    ):
        raise ValueError(
            "Delegation violates resource-narrowing rule: child resource "
            f"{child_resource!r} is not a sub-resource of parent "
            f"{parent_resource!r}"
        )

    if not parent_credential.get("issuer") or not isinstance(
        parent_credential.get("proof"), (dict, list)
    ):
        raise ValueError("Delegation refused: the parent grant is not a signed credential")

    delegatee = parent_intent.get("delegatee")
    if not delegatee:
        raise ValueError(
            "Delegation refused: the parent grant names no delegatee; issue it "
            "with the delegatee's DID (for example vouch.delegate(..., to=did))"
        )
    if delegatee != agent_did:
        raise ValueError(
            f"Delegation refused: the parent grant names delegatee {delegatee!r}, "
            f"not this signer {agent_did!r}"
        )

    # The chain from its link fields: every grant signed by a DID, each
    # delegatee the next grant's issuer, every grant bound to the one
    # before it and no broader than it. The links are deep copies.
    links = check_grant_chain(grants, current_intent)

    child_view = capability_view(
        {"credentialSubject": {"intent": current_intent}}, include_time=False
    )
    dimension = non_expansion(chain_capability(grants, include_time=False), child_view)
    if dimension is not None:
        raise ValueError(
            "Delegation violates the non-expansion rule: the child is broader "
            f"than the parent grant on {dimension!r}"
        )
    return links


def _parse_vc_time(value: Any) -> Optional[datetime]:
    """A grant's protocol time (`vouch.timefmt`), or None when malformed."""
    from vouch.timefmt import ProtocolTimeError, parse_protocol_time

    try:
        return parse_protocol_time(value)
    except ProtocolTimeError:
        return None


def _clamp_to_parent_window(
    parent_credential: Dict[str, Any],
    valid_from: Optional[datetime],
    valid_seconds: int,
) -> "tuple[datetime, int]":
    """Fit a child credential's window inside its parent grant's window.

    The child starts no earlier than the grant and ends no later than it.
    Raises ValueError if the grant has no usable window or has expired, or if
    `valid_from` has no timezone.
    """
    from vouch.timefmt import resolve_now

    parent_from = _parse_vc_time(parent_credential.get("validFrom"))
    parent_until = _parse_vc_time(parent_credential.get("validUntil"))
    if parent_from is None or parent_until is None:
        raise ValueError("Delegation refused: the parent grant has no validity window")
    start = resolve_now(valid_from, "valid_from")
    start = max(start, parent_from)
    remaining = int((parent_until - start).total_seconds())
    if remaining <= 0:
        raise ValueError("Delegation refused: the parent grant has expired")
    return start, min(int(valid_seconds), remaining)


def _parent_proof_binding_value(parent_credential: dict) -> str:
    """
    The proof value a delegation link binds to its parent. When the parent
    carries a proof set (a `proof` array), bind to the classical
    `eddsa-jcs-2022` member, whose value is deterministic, falling back to the
    first proof with a non-empty proof value. For a single proof object, use
    its proof value.

    Always a string: a `proofValue` that is not one (a number, null, a
    boolean, an object or a list), a missing one, or a parent that is not an
    object reads as ``""``, the same as in every other language.
    """

    def text(value: Any) -> str:
        return value if isinstance(value, str) else ""

    proof = parent_credential.get("proof") if isinstance(parent_credential, dict) else None
    if isinstance(proof, list):
        for entry in proof:
            if (
                isinstance(entry, dict)
                and entry.get("cryptosuite") == data_integrity.CRYPTOSUITE_ID
            ):
                return text(entry.get("proofValue"))
        for entry in proof:
            if isinstance(entry, dict) and text(entry.get("proofValue")):
                return entry["proofValue"]
        return ""
    if isinstance(proof, dict):
        return text(proof.get("proofValue"))
    return ""


def _is_sub_resource(child: str, parent: str) -> bool:
    """
    True if `child` is a sub-resource of `parent`: the same rule the verifier
    applies (`vouch.delegation.attenuation.resource_within`). The child must equal the
    parent or extend it after a path separator, trailing slashes are ignored,
    and a child with a dot segment, a backslash, %2F or %5C is refused.
    """
    from vouch.delegation.attenuation import resource_within

    return resource_within(child, parent)


def _normalize_public_key(public_key: str) -> tuple:
    """Accept a JWK JSON string or a Multikey (z...) string and return
    (jwk_json_str, multikey_str) for both export formats."""
    from jwcrypto.common import base64url_decode

    if public_key.startswith("z"):
        alg, raw = multikey.decode(public_key)
        if alg != "Ed25519":
            raise ValueError(f"Expected an Ed25519 public key, got {alg}")
        key = jwk.JWK.from_json(
            json.dumps(
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": _b64url_nopad(raw),
                }
            )
        )
        return key.export_public(), public_key

    # Otherwise treat it as a JWK JSON string.
    key = jwk.JWK.from_json(public_key)
    if key.get("kty") != "OKP" or key.get("crv") != "Ed25519":
        raise ValueError("Public key JWK must be an Ed25519 key (OKP, crv=Ed25519)")
    raw = base64url_decode(key.get("x"))
    return key.export_public(), multikey.encode_ed25519_public(raw)


def _b64url_nopad(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _merge_intent(
    intent: Optional[Dict[str, Any]],
    *,
    action: Optional[str] = None,
    target: Optional[str] = None,
    resource: Optional[str] = None,
) -> Dict[str, Any]:
    """Combine a dict intent with the named action/target/resource arguments.

    Named arguments override the matching keys in `intent`. The original dict is
    never mutated. Required-field validation is left to `vc.build_vouch_credential`
    so the error message stays in one place.
    """
    merged: Dict[str, Any] = dict(intent) if intent else {}
    if action is not None:
        merged["action"] = action
    if target is not None:
        merged["target"] = target
    if resource is not None:
        merged["resource"] = resource
    return merged


# ---------------------------------------------------------------------------
# One-line signing (the sending-side counterpart to vouch.verify)
# ---------------------------------------------------------------------------


def sign(
    keypair: Any,
    intent: Optional[Dict[str, Any]] = None,
    *,
    action: Optional[str] = None,
    target: Optional[str] = None,
    resource: Optional[str] = None,
    valid_seconds: Optional[int] = None,
    reputation_score: Optional[int] = None,
    parent_credential: Optional[ParentCredential] = None,
) -> Dict[str, Any]:
    """Sign an intent as a Vouch Credential in one line, no Signer to construct.

    The no-class counterpart to :func:`vouch.verify`::

        keys = vouch.generate_identity("agent.example")
        signed = vouch.sign(keys, action="read", target="did:web:files",
                            resource="https://files/x")
        ok, who = vouch.verify(signed, keys.public_key_jwk)

    Args:
      keypair: a :class:`~vouch.keys.KeyPair` (must carry a DID).
      intent: optional intent dict; alternatively pass `action`/`target`/
        `resource` as named arguments. The two styles may be combined.
      action / target / resource: named intent fields.
      valid_seconds: optional validity window override.
      reputation_score: optional self-reported score in [0, 100].
      parent_credential: optional grant, or grant chain (a list of grants,
        root first), to chain this credential under.

    Returns:
      A signed Vouch Credential dict, identical to what
      ``Signer.from_keypair(keypair).sign(...)`` returns.
    """
    signer = Signer.from_keypair(keypair)
    return signer.sign(
        intent,
        action=action,
        target=target,
        resource=resource,
        valid_seconds=valid_seconds,
        reputation_score=reputation_score,
        parent_credential=parent_credential,
    )
