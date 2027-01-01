"""
Vouch Protocol Signer.

Issues Verifiable Credentials with Data Integrity proofs via
``Signer.sign()``. By default a credential carries a proof set: an Ed25519
proof (eddsa-jcs-2022) and an ML-DSA proof (mldsa44-jcs-2024, or
mldsa65-jcs-2024 for an ML-DSA-65 key), two separate proofs over the same
document. ``post_quantum=False`` signs with the Ed25519 proof alone. A
JSON-serialized form is available through ``Signer.sign_json()``, and
``Signer.sign_post_quantum()`` picks which post-quantum proofs to add (an
SLH-DSA proof too, say).
"""

from __future__ import annotations

import base64
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Set, Tuple, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwcrypto import jwk

from vouch.crypto import data_integrity, data_integrity_hybrid, multikey
from vouch._template import plain_number
from vouch._lifetime import INVALID_VALID_SECONDS, check_valid_seconds  # noqa: F401 (re-exported)
from vouch.delegation.grants import GrantKeyResolver, known_grant_keys, unchecked_grant_note

#: A parent for signing: one grant, or a grant chain (a list of grants, root first).
ParentCredential = Union[Dict[str, Any], List[Dict[str, Any]]]

logger = logging.getLogger(__name__)


#: The refusal for a signer whose DID is not a DID.
NOT_A_DID = "Vouch Signer requires 'did' to be a DID (did:<method>:...)"


def no_post_quantum_key(did: str) -> str:
    """Why a signer with no post-quantum key cannot sign with one, and what to
    do. The core's words, then this language's calls."""
    from vouch.verifier import shown_did

    return (
        f"{shown_did(did)} holds no post-quantum key, so it cannot sign with one. Add one "
        "with `vouch init --add-post-quantum-key` (or add_post_quantum_key()), or sign "
        "with post_quantum=False."
    )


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


#: The refusal for a locked identity file given as the key.
LOCKED_KEY_FILE = (
    "private_key is a locked identity file. Open it with its passphrase: "
    "from vouch.keys import load_identity_file, then "
    "Signer.from_keypair(load_identity_file(path, passphrase))"
)

#: The most a key file read from a path may hold.
_KEY_FILE_LIMIT = 1024 * 1024


def _read_key_path(path: "os.PathLike[str]") -> str:
    """The text of the key file at ``path`` (``~`` expanded), read under the
    owner-only rule: a file other users can read or change is refused, as
    everywhere else a key file is read.

    Raises:
      ValueError: the file breaks the owner-only rule, is too large, or is
        not UTF-8 text.
      OSError: it cannot be opened or read.
    """
    from vouch.keys.keyfile import KeyFileError, read_private_file, said_of

    where = os.path.expanduser(os.fspath(path))
    try:
        raw = read_private_file(where, _KEY_FILE_LIMIT)
    except KeyFileError as e:
        raise ValueError(f"private_key: {said_of('the key file', where, str(e))}") from None
    if len(raw) > _KEY_FILE_LIMIT:
        raise ValueError(f"private_key: the key file {where} is too large to be a key file")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"private_key: the key file {where} is not text") from None


#: The refusal for an identity file whose lock the OS vault keeps, given as the key.
VAULT_KEY_FILE = (
    "private_key is an identity file whose lock the OS vault keeps. Open it from its "
    "path: Signer.from_keypair(vouch.keys.load_identity_file(path))"
)


def _read_key_file(text: Any) -> Optional[Tuple[str, Any]]:
    """Read ``private_key`` when it is the text of a key file or a private
    Multikey: ``(private JWK, key file)``, the key file None for a Multikey.
    None for anything else, which is then read as a JWK, as before.

    Raises:
      ValueError: it is a key file that cannot be used, or a locked identity
        file. The message never quotes the text.
    """
    if not isinstance(text, str):
        return None
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except ValueError:
            if '"kty"' not in stripped and (
                '"verificationMethod"' in stripped or '"did:' in stripped
            ):
                raise ValueError(
                    "private_key looks like a key file but is not valid JSON (was it cut short?)"
                ) from None
            return None
        if not isinstance(data, dict) or "kty" in data:
            return None
        if data.get("encrypted") is True:
            from vouch.keys import vault

            raise ValueError(VAULT_KEY_FILE if vault.is_vault_locked(data) else LOCKED_KEY_FILE)
        if "verificationMethod" not in data and "private_key" not in data:
            return None
    elif not stripped.startswith("z"):
        return None

    from vouch.keys.source import _from_key_file_text

    return _from_key_file_text(stripped, "the text", "private_key")


def _file_key(name: str, given: Any, held: Any) -> Any:
    """The post-quantum key to sign with: the key file's, which a different
    ``given`` key may not replace, since both proofs must come from one
    identity."""
    if held is None or given is None:
        return held if given is None else given
    try:
        same = tuple(given) == tuple(held)
    except TypeError:
        same = False
    if not same:
        raise ValueError(
            f"{name} is not the key file's own key. Leave {name} out: the key file holds it"
        )
    return held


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
      ```python
      from vouch import Signer, generate_identity

      keys = generate_identity(domain="agent.example.com")
      signer = Signer.from_keypair(keys)
      credential = signer.sign(intent={"action": "read", "target": "inbox", "resource": "mail/inbox"})
      print(credential["issuer"])  # did:web:agent.example.com
      ```
    """

    def __init__(
        self,
        private_key: Union[str, "os.PathLike[str]"],
        did: Optional[str] = None,
        default_expiry_seconds: int = 300,
        mldsa_keypair: Optional[Tuple[bytes, bytes]] = None,
        mldsa_provider: Optional[Callable[[], Tuple[bytes, bytes]]] = None,
        slhdsa128_keypair: Optional[Tuple[bytes, bytes]] = None,
    ):
        """
        Initialize the Signer with credentials.

        Args:
          private_key: The Ed25519 private key, as a JWK JSON string, the
            text of a key file (what `vouch init` and `vouch keys convert`
            write) or a private Multikey (z...). A key file's post-quantum
            keys are used too. A path (``pathlib.Path``) reads that file,
            and refuses it when other users can read or change it
            (``chmod 600`` fixes that).
          did: The Decentralized Identifier (DID) of the signing agent. It can
            be left out for a key file, which names its own.
          default_expiry_seconds: Token validity period (default: 5 minutes).
          mldsa_keypair: The identity's saved ML-DSA key (ML-DSA-44 or
            ML-DSA-65) as raw (public, secret) bytes, used for post-quantum
            proofs.
          mldsa_provider: Called once, the first time a post-quantum proof
            is needed, to fetch (and if need be create and save) that key.
            With neither, the signer holds no post-quantum key: it signs only
            with ``post_quantum=False``, and refuses otherwise. A key is never
            made up on the spot, because no verifier could know it.
          slhdsa128_keypair: The identity's saved SLH-DSA-SHA2-128s key as raw
            (public, secret) bytes. A signer that holds one adds an
            slhdsa128-jcs-2024 proof to its post-quantum proof sets.

        Raises:
          ValueError: If private_key or did is missing or invalid, a key file
            names a different DID, is locked or damaged, or (given as a path)
            other users can read or change it, the DID is a
            did:key of a different key, or the ML-DSA key is the wrong
            size.
          OSError: private_key is a path that cannot be read.
        """
        if isinstance(private_key, os.PathLike):
            private_key = _read_key_path(private_key)
        if not private_key:
            raise ValueError("Vouch Signer requires 'private_key' (JWK JSON string)")
        key_file = _read_key_file(private_key)
        if key_file is not None:
            private_key, keys = key_file
            if keys is not None:
                if did and did != keys.did:
                    from vouch.verifier import shown_did

                    raise ValueError(
                        f"the key file is for {shown_did(keys.did)}, not {shown_did(did)}. "
                        "Leave did out, or give the key file for that DID"
                    )
                did = keys.did
                mldsa_keypair = _file_key("mldsa_keypair", mldsa_keypair, keys.mldsa)
                slhdsa128_keypair = _file_key(
                    "slhdsa128_keypair", slhdsa128_keypair, keys.slhdsa128
                )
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

        self._mldsa_provider = mldsa_provider
        # Set on an AgentIdentity's signer: called when it would sign
        # post-quantum and holds no ML-DSA key, it raises and says how to add
        # one in the AgentIdentity's words.
        self._no_key_of_its_own: Optional[Callable[[], None]] = None
        self._mldsa_saved = False
        if mldsa_keypair is not None:
            self._set_mldsa_keypair(mldsa_keypair)
            self._mldsa_saved = True
        self._slhdsa128_public: Optional[bytes] = None
        self._slhdsa128_secret: Optional[bytes] = None
        if slhdsa128_keypair is not None:
            self._set_slhdsa128_keypair(slhdsa128_keypair)

    @classmethod
    def from_backend(
        cls,
        did: str,
        public_key: Union[str, bytes],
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
          public_key: the agent's Ed25519 public key: a JWK (JSON text), a
            Multikey (z-prefixed) or the 32 raw bytes. A JWK that holds the
            private key is refused.
          sign: callable that signs the 64-byte signing input and returns the
            64-byte Ed25519 signature.
          default_expiry_seconds: token validity period (default 5 minutes).

        Example::

            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from vouch import Signer
            from vouch.did.key import did_key_from_ed25519_public

            key = Ed25519PrivateKey.generate()  # stands in for your key service
            public = key.public_key().public_bytes_raw()
            signer = Signer.from_backend(did_key_from_ed25519_public(public), public, key.sign)
            credential = signer.sign(action="read", target="crm", resource="customers/1")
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
        saved = getattr(keypair, "mldsa_keypair", None)
        saved_slh = getattr(keypair, "slhdsa128_keypair", None)
        return cls(
            private_key=keypair.private_key_jwk,
            did=did,
            default_expiry_seconds=default_expiry_seconds,
            mldsa_keypair=saved() if callable(saved) else None,
            slhdsa128_keypair=saved_slh() if callable(saved_slh) else None,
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
        amount: Optional[Union[int, float]] = None,
        valid_seconds: Optional[int] = None,
        reputation_score: Optional[int] = None,
        delegation_chain: Optional[List[Dict[str, Any]]] = None,
        parent_credential: Optional[ParentCredential] = None,
        valid_from: Optional[datetime] = None,
        credential_id: Optional[str] = None,
        credential_status: Optional[Dict[str, Any]] = None,
        key_resolver: Optional[GrantKeyResolver] = None,
        documents: Optional[Mapping[str, Dict[str, Any]]] = None,
        post_quantum: bool = True,
    ) -> Dict[str, Any]:
        """
        Issue a Verifiable Credential with Data Integrity proofs.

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
          amount: Optional `intent["amount"]`: what the action spends, for a
            grant that caps spending. 0 for an action that spends nothing.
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
          key_resolver: Optional function from a grant issuer's DID to its
            key, to check the parent grants' signatures with (a did:key needs
            none). A grant that does not verify is refused. One whose key is
            not at hand is signed under, and a log line says so: signing
            fetches nothing.
          documents: Optional DID documents of grant issuers, by DID, for the
            same check.
          post_quantum: True (the default) signs a proof set: the Ed25519
            proof and one proof for each post-quantum key this signer holds
            (its ML-DSA key, and its SLH-DSA key when it holds one). False
            signs with the Ed25519 proof alone. A signer with no
            post-quantum key, or whose key is held elsewhere
            (:meth:`from_backend`), refuses unless ``post_quantum=False``.

        Returns:
          A signed Vouch Credential dict conforming to VC Data Model 2.0,
          with a `proof` array (the proof set) or, with
          ``post_quantum=False``, one `proof` object (eddsa-jcs-2022).

        Raises:
          ValueError: If the merged intent is missing required fields, the
            parent is refused (see :meth:`_extend_delegation_chain_from_parent`),
            no signing key/backend is available, or a post-quantum proof is
            asked for and this signer holds no post-quantum key.
        """
        if post_quantum is not False and post_quantum is not True:
            raise ValueError("post_quantum is True or False")
        if post_quantum:
            return self.sign_post_quantum(
                intent,
                action=action,
                target=target,
                resource=resource,
                amount=amount,
                valid_seconds=valid_seconds,
                reputation_score=reputation_score,
                delegation_chain=delegation_chain,
                parent_credential=parent_credential,
                valid_from=valid_from,
                credential_id=credential_id,
                credential_status=credential_status,
                key_resolver=key_resolver,
                documents=documents,
            )
        return self._issue(
            intent,
            action=action,
            target=target,
            resource=resource,
            amount=amount,
            valid_seconds=valid_seconds,
            reputation_score=reputation_score,
            delegation_chain=delegation_chain,
            parent_credential=parent_credential,
            valid_from=valid_from,
            credential_id=credential_id,
            credential_status=credential_status,
            key_resolver=key_resolver,
            documents=documents,
            post_quantum=False,
        )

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

    def sign_post_quantum(
        self,
        intent: Optional[Dict[str, Any]] = None,
        *,
        action: Optional[str] = None,
        target: Optional[str] = None,
        resource: Optional[str] = None,
        amount: Optional[Union[int, float]] = None,
        valid_seconds: Optional[int] = None,
        reputation_score: Optional[int] = None,
        delegation_chain: Optional[List[Dict[str, Any]]] = None,
        parent_credential: Optional[ParentCredential] = None,
        valid_from: Optional[datetime] = None,
        credential_id: Optional[str] = None,
        credential_status: Optional[Dict[str, Any]] = None,
        key_resolver: Optional[GrantKeyResolver] = None,
        documents: Optional[Mapping[str, Dict[str, Any]]] = None,
        post_quantum_suites: Optional[Iterable[str]] = None,
    ) -> Dict[str, Any]:
        """Sign an intent with post-quantum signatures too (Specification
        §13.2).

        The credential carries a proof set: a `proof` ARRAY of independent
        Data Integrity proofs over the same unsecured document. There are
        three signatures it can hold:

          - Ed25519 (an eddsa-jcs-2022 proof), always;
          - ML-DSA (an mldsa44-jcs-2024 proof, or mldsa65-jcs-2024 for an
            ML-DSA-65 key);
          - SLH-DSA (an slhdsa128-jcs-2024 proof), when this signer holds an
            SLH-DSA-SHA2-128s key (`slhdsa128_keypair`).

        So a signer without an SLH-DSA key makes Ed25519 and ML-DSA, and a
        signer with one makes all three. This is what :meth:`sign` makes by
        default. `post_quantum_suites` chooses the post-quantum proofs by
        name instead: the ML-DSA suite of the key held
        (`["mldsa44-jcs-2024"]`), `["slhdsa128-jcs-2024"]` or both. Verification REQUIRES every
        signature in the set to validate, providing safety against compromise
        of any one algorithm, and a verifier that understands only one of the
        cryptosuites can still check that proof on its own.

        Accepts the intent either as a dict or as the named `action`/`target`/
        `resource`/`amount` arguments, exactly like :meth:`sign`.

        Note: this profile produces credentials roughly 3.5 KB larger than
        one eddsa-jcs-2022 proof alone. Implementations using this profile
        SHOULD transmit credentials in the HTTP request body (§5.6).

        `credential_status` is a W3C `credentialStatus` entry, as for
        :meth:`sign`; every proof covers it. `parent_credential` is a grant or a
        grant chain, and `key_resolver` and `documents` check its signatures,
        exactly as for :meth:`sign`.

        An empty list of suites, or a name given twice, is refused.

        It signs only with keys this signer holds (or its ``mldsa_provider``
        fetches), never with one made up on the spot: no verifier could know
        it. A signer with no ML-DSA key refuses and says how to add one, or
        to sign with ``post_quantum=False``. Hand the public key to whoever
        verifies (:meth:`public_key_mldsa`), or publish it in the DID
        document.
        """
        check_valid_seconds(valid_seconds)
        if self._raw_priv is None:
            # The post-quantum profile needs an Ed25519 signature and at least
            # one of ML-DSA and SLH-DSA. A backend Signer only exposes the
            # Ed25519 sign callback.
            if self._sign_func is not None:
                raise ValueError(
                    f"the key of {self.did} is held elsewhere, so this identity signs with the "
                    "Ed25519 key alone: sign with post_quantum=False"
                )
            raise ValueError(
                "Cannot issue Data Integrity credentials: private key bytes "
                "could not be derived from the JWK"
            )

        chosen = self._post_quantum_suites(post_quantum_suites)
        return self._issue(
            intent,
            action=action,
            target=target,
            resource=resource,
            amount=amount,
            valid_seconds=valid_seconds,
            reputation_score=reputation_score,
            delegation_chain=delegation_chain,
            parent_credential=parent_credential,
            valid_from=valid_from,
            credential_id=credential_id,
            credential_status=credential_status,
            key_resolver=key_resolver,
            documents=documents,
            post_quantum=True,
            post_quantum_suites=chosen,
        )

    def _issue(self, intent: Optional[Dict[str, Any]], **options: Any) -> Dict[str, Any]:
        """:meth:`_issue_core`, inside a ``vouch.sign`` (or, for a grant,
        ``vouch.delegate``) span when telemetry is on (vouch.telemetry)."""
        from vouch import telemetry

        if not telemetry.enabled():
            return self._issue_core(intent, **options)
        merged = dict(intent) if isinstance(intent, dict) else {}
        for name in ("action", "target", "resource"):
            if options.get(name) is not None:
                merged[name] = options[name]
        delegatee = merged.get("delegatee")
        action = merged.get("action")
        kind = "delegate" if isinstance(delegatee, str) else "sign"
        with telemetry.operation(
            f"vouch.{kind}",
            kind,
            **{
                telemetry.ATTR_DID: telemetry.showable_text(self.did or None, "<did>"),
                telemetry.ATTR_ACTION: telemetry.showable_action(action)
                if isinstance(action, str)
                else None,
                telemetry.ATTR_DELEGATEE: telemetry.showable_text(delegatee, "<did>")
                if isinstance(delegatee, str)
                else None,
            },
        ) as op:
            try:
                credential = self._issue_core(intent, **options)
            except BaseException:
                # A refused signing shows no text the caller chose, as the Go
                # sidecar's refused request does.
                if isinstance(action, str):
                    op.set(telemetry.ATTR_ACTION, telemetry.ACTION_STAND_IN)
                if isinstance(delegatee, str):
                    op.set(telemetry.ATTR_DELEGATEE, "<did>")
                raise
            op.set(
                telemetry.ATTR_CREDENTIAL_ID,
                telemetry.showable_text(credential.get("id"), "<credential>"),
            )
            op.set(telemetry.ATTR_PROOF, telemetry.proof_suite(credential))
            return credential

    def _issue_core(
        self,
        intent: Optional[Dict[str, Any]],
        *,
        action: Optional[str],
        target: Optional[str],
        resource: Optional[str],
        amount: Optional[Union[int, float]],
        valid_seconds: Optional[int],
        reputation_score: Optional[int],
        delegation_chain: Optional[List[Dict[str, Any]]],
        parent_credential: Optional[ParentCredential],
        valid_from: Optional[datetime],
        credential_id: Optional[str],
        credential_status: Optional[Dict[str, Any]],
        post_quantum: bool,
        post_quantum_suites: Optional[Tuple[str, ...]] = None,
        key_resolver: Optional[GrantKeyResolver] = None,
        documents: Optional[Mapping[str, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Issue one credential through the Rust core.

        The core applies every issuance rule, in the reference's words: the
        intent must name an action, a target (a grant may leave it out) and a
        resource string; the lifetime is whole seconds above zero; under a
        parent grant or grant chain it checks the chain, builds one
        delegation link per grant (or, for a new grant, names the direct
        parent grant by digest instead) and clamps the window to the parent
        grant; then it signs. This process only supplies the time now and the
        key. A backend Signer gets the 64-byte signing input from the core
        and signs it itself, so its key never enters this process.
        """
        from vouch._corecall import CoreError, check_whole_numbers, json_text, message
        from vouch import _core
        from vouch.delegation.grants import PARENT_NOT_PLAIN_JSON
        from vouch.timefmt import resolve_now

        check_valid_seconds(valid_seconds)
        if intent is not None and not isinstance(intent, dict):
            raise TypeError("intent must be a dict")
        merged = _merge_intent(
            intent, action=action, target=target, resource=resource, amount=amount
        )
        # The new parts of the credential may not hold a float that is a
        # whole number outside the 64-bit range, such as 1e20, as in
        # JavaScript and Go: RFC 8785 writes it with every digit. A parent
        # grant made before keeps its own numbers.
        check_whole_numbers([merged, credential_status], floats=True)
        request: Dict[str, Any] = {
            "issuer": self.did,
            "intent": merged,
            "now": _micro_time(resolve_now()),
            "validSeconds": self.default_expiry if valid_seconds is None else valid_seconds,
            "verificationMethod": self.verification_method_id(),
        }
        if valid_from is not None:
            request["validFrom"] = _micro_time(resolve_now(valid_from, "valid_from"))
        if reputation_score is not None:
            request["reputationScore"] = max(0, min(100, int(reputation_score)))
        if delegation_chain:
            request["delegationChain"] = delegation_chain
        if parent_credential is not None:
            if isinstance(parent_credential, tuple):
                parent_credential = list(parent_credential)
            if not isinstance(parent_credential, (dict, list)):
                raise TypeError(
                    "parent_credential must be a grant (a dict) or a grant chain "
                    "(a list of grants, root first)"
                )
            try:
                json_text(parent_credential).encode("utf-8")
            except (TypeError, ValueError, RecursionError):
                raise ValueError(PARENT_NOT_PLAIN_JSON) from None
            request["parentCredential"] = parent_credential
            request.update(
                known_grant_keys(
                    parent_credential, key_resolver or self._grant_key_resolver, documents
                )
            )
            if getattr(self, "_mldsa_public", None) is not None:
                # A grant that names another key for this signer is no use to
                # it: said here, before any server has to refuse the call.
                own = multikey.encode_mldsa_public(self._mldsa_public)
                request["mldsaKeys"] = {**request.get("mldsaKeys", {}), self.did: own}
        if credential_id:
            request["credentialId"] = credential_id
        if credential_status is not None:
            request["credentialStatus"] = credential_status

        if self._raw_priv is not None:
            from cryptography.hazmat.primitives import serialization

            seed = self._raw_priv.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
            request["ed25519Seed"] = base64.b64encode(seed).decode("ascii")
            if post_quantum:
                request["postQuantum"] = True
                chosen = post_quantum_suites or (self._mldsa_suite(),)
                if any(s in data_integrity_hybrid.MLDSA_LEVEL_OF_SUITE for s in chosen):
                    request["mldsaSecretKey"] = base64.b64encode(self._mldsa_secret).decode()
                    request["mldsaPublicKey"] = base64.b64encode(self._mldsa_public).decode()
                if data_integrity_hybrid.CRYPTOSUITE_SLHDSA128 in chosen:
                    request["slhdsa128SecretKey"] = base64.b64encode(
                        self._slhdsa128_secret
                    ).decode()
            try:
                credential = json.loads(_core.issue_credential(json_text(request)))
            except CoreError as e:
                raise ValueError(message(e)) from None
            self._say_unchecked(request)
            return credential

        signer = self._credential_signer()
        request["prepare"] = True
        try:
            prepared = json.loads(_core.issue_credential(json_text(request)))
        except CoreError as e:
            raise ValueError(message(e)) from None
        signature = signer(base64.b64decode(prepared["signingInput"]))
        # A backend that failed hands back nothing usable. Never emit a proof
        # without a signature.
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            raise ValueError("the signing backend returned no valid Ed25519 signature")
        proof = prepared["proof"]
        proof["proofValue"] = "z" + data_integrity._b58encode(bytes(signature))
        credential = prepared["credential"]
        credential["proof"] = proof
        self._say_unchecked(request)
        return credential

    #: The key resolver used when `sign` is given none (the command line and
    #: the signer server: the keys their policy pins).
    _grant_key_resolver: Optional[GrantKeyResolver] = None
    #: Told what could not be checked about a parent grant (the command line
    #: prints it). None: one log line for each grant.
    _on_unchecked_grant: Optional[Callable[[Dict[str, Any]], None]] = None

    def _say_unchecked(self, request: Dict[str, Any]) -> None:
        """Say what signing could not check about the parent grants, because
        an issuer's key is not at hand."""
        parent = request.get("parentCredential")
        if parent is None or _all_checked(parent):
            return
        from vouch._corecall import call

        members = ("parentCredential", "now", "documents", "resolvedKeys")
        members += ("mldsaKeys", "slhdsa128Keys")
        answer = call("check_parent_grants", {m: request[m] for m in members if m in request})
        for unchecked in answer["unchecked"]:
            if self._on_unchecked_grant is not None:
                self._on_unchecked_grant(unchecked)
                continue
            told = (unchecked["grantDigest"], unchecked["what"])
            if told in _told_unchecked:
                continue
            if len(_told_unchecked) >= 1024:
                _told_unchecked.clear()
            _told_unchecked.add(told)
            logger.warning(
                "Vouch Protocol: %s, because that issuer's key is not at hand. Whoever receives "
                "the call checks it.",
                unchecked_grant_note(unchecked),
            )

    def public_key_mldsa(self) -> bytes:
        """Return the ML-DSA public key bytes (1312 for ML-DSA-44, 1952 for
        ML-DSA-65).

        Used by callers that want to publish a second Multikey verification
        method in the DID Document for hybrid verification.

        Raises:
          ValueError: this signer holds no ML-DSA key.
        """
        self._ensure_mldsa_keypair()
        return self._mldsa_public

    def public_key_mldsa_multikey(self) -> str:
        """Return the ML-DSA public key in Multikey format ("u", base64url)."""
        return multikey.encode_mldsa_public(self.public_key_mldsa())

    def _mldsa_suite(self) -> str:
        """The ML-DSA suite this signer's key signs with: mldsa44-jcs-2024 or
        mldsa65-jcs-2024, by the key's level.

        Raises:
          ValueError: this signer holds no ML-DSA key.
        """
        return data_integrity_hybrid.mldsa_suite_of_public(self.public_key_mldsa())

    def mldsa_verification_method_id(self) -> str:
        """Return the verification method ID of this signer's ML-DSA key,
        the #key-2 slot of the same DID as the Ed25519 key."""
        _, mldsa_vm = data_integrity_hybrid.hybrid_verification_method_pair(
            self.verification_method_id()
        )
        return mldsa_vm

    def has_slhdsa128_key(self) -> bool:
        """True when this signer holds an SLH-DSA-SHA2-128s key."""
        return self._slhdsa128_secret is not None

    def public_key_slhdsa128(self) -> bytes:
        """Return the SLH-DSA-SHA2-128s public key bytes (32 bytes).

        Raises:
          ValueError: this signer holds no SLH-DSA key.
        """
        if self._slhdsa128_public is None:
            raise ValueError("this signer holds no SLH-DSA-SHA2-128s key")
        return self._slhdsa128_public

    def public_key_slhdsa128_multikey(self) -> str:
        """Return the SLH-DSA-SHA2-128s public key in Multikey format ("u",
        base64url)."""
        return multikey.encode_slhdsa128_public(self.public_key_slhdsa128())

    def slhdsa128_verification_method_id(self) -> str:
        """Return the verification method ID of this signer's SLH-DSA key,
        the #key-3 slot of the same DID as the Ed25519 key."""
        return data_integrity_hybrid.slhdsa128_verification_method_for(
            self.verification_method_id()
        )

    def _post_quantum_suites(self, suites: Optional[Iterable[str]]) -> Tuple[str, ...]:
        """The post-quantum proofs a proof set gets: the ones named, else
        the ML-DSA proof of the key held, plus SLH-DSA when this signer holds
        that key.

        Raises:
          ValueError: a name is not a post-quantum suite, none is named, the
            ML-DSA suite named is not the level of the key held, this signer
            holds no ML-DSA key, or SLH-DSA is named and this signer holds no
            SLH-DSA key.
        """
        slh = data_integrity_hybrid.CRYPTOSUITE_SLHDSA128
        mldsa_suites = (
            data_integrity_hybrid.CRYPTOSUITE_MLDSA44,
            data_integrity_hybrid.CRYPTOSUITE_MLDSA65,
            data_integrity_hybrid.CRYPTOSUITE_MLDSA87,
        )
        if suites is None:
            ml = self._mldsa_suite()
            return (ml, slh) if self.has_slhdsa128_key() else (ml,)
        if isinstance(suites, (str, bytes)):
            raise ValueError("suites is a list of cryptosuite names")
        named = list(suites)
        if (
            not named
            or any(not isinstance(s, str) or s not in (*mldsa_suites, slh) for s in named)
            or len(set(named)) != len(named)
            or sum(1 for s in named if s in mldsa_suites) > 1
        ):
            raise ValueError(
                "suites names the post-quantum proofs: one ML-DSA suite (mldsa44-jcs-2024, "
                "mldsa65-jcs-2024), slhdsa128-jcs-2024, or one of each"
            )
        if data_integrity_hybrid.CRYPTOSUITE_MLDSA87 in named:
            raise ValueError(data_integrity_hybrid.REASON_SUITE_NOT_DEFINED)
        ml_named = [s for s in named if s in mldsa_suites]
        if slh in named and not self.has_slhdsa128_key():
            raise ValueError(
                "this signer holds no SLH-DSA-SHA2-128s key; add one with "
                "`vouch init --add-post-quantum-key --slh-dsa`"
            )
        if ml_named:
            held = self._mldsa_suite()
            if ml_named[0] != held:
                raise ValueError(
                    f"{self.did} holds an ML-DSA key for {held}, so it cannot sign with "
                    f"{ml_named[0]}"
                )
        return tuple(s for s in (*mldsa_suites, slh) if s in named)

    def _status_list_suites(self, suites: Optional[Iterable[str]]) -> Tuple[str, ...]:
        """The post-quantum proofs of a status list: the ones named, else one
        for every post-quantum key this signer holds. Never for a key made up
        on the spot, which no verifier could know.

        Raises:
          ValueError: no such key is held.
        """
        slh = data_integrity_hybrid.CRYPTOSUITE_SLHDSA128
        has_ml = self.has_saved_mldsa_key() or getattr(self, "_mldsa_secret", None) is not None
        if not has_ml:
            raise ValueError(
                "this signer holds no ML-DSA key to sign the list with; add one with "
                "`vouch init --add-post-quantum-key`, or sign with post_quantum=False"
            )
        if suites is None:
            held = ((self._mldsa_suite(), True), (slh, self.has_slhdsa128_key()))
            return tuple(name for name, has in held if has)
        return self._post_quantum_suites(suites)

    def sign_status_list(
        self,
        status_list: Any,
        *,
        valid_seconds: int = 30 * 24 * 60 * 60,
        valid_from: Optional[datetime] = None,
        credential_id: Optional[str] = None,
        post_quantum: bool = True,
        suites: Optional[Iterable[str]] = None,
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
          post_quantum: True (the default) signs a proof set: Ed25519 plus
            one proof for every post-quantum key this signer holds. False
            signs with the Ed25519 proof alone. Every proof on a list must
            verify, so the list carries exactly the post-quantum proofs whose
            keys its verifiers know for this issuer (published in its DID
            document, pinned, or looked up) or require. A verifier refuses a
            list with one missing, and a list with one whose key it does not
            know. Needs the raw keys in this process.
          suites: with ``post_quantum=True``, the post-quantum proofs to make
            (the ML-DSA suite of the key held, ``slhdsa128-jcs-2024`` or both)
            instead of one for every key held.

        Returns:
          The signed status list credential.

        Raises:
          ValueError: a proof is asked for and this signer does not hold its
            key, or ``suites`` is given without ``post_quantum=True``.
        """
        from vouch.status import list as status_list_module

        unsigned = status_list_module.build_status_list_credential(
            issuer_did=self.did,
            status_list=status_list,
            credential_id=credential_id,
            valid_seconds=valid_seconds,
            valid_from=valid_from,
        )
        if suites is not None and not post_quantum:
            raise ValueError("suites chooses post-quantum proofs; leave post_quantum True with it")
        if post_quantum:
            return self.attach_proof_set(unsigned, suites=self._status_list_suites(suites))
        signed = dict(unsigned)
        signed["proof"] = data_integrity.build_proof(
            unsigned, self._credential_signer(), self.verification_method_id()
        )
        return signed

    def attach_proof_set(
        self, credential: Dict[str, Any], *, suites: Optional[Iterable[str]] = None
    ) -> Dict[str, Any]:
        """Attach a post-quantum proof set to a pre-built credential, for
        custom credential types the caller assembles directly rather than
        from an intent.

        The set holds the same signatures :meth:`sign_post_quantum` makes: an
        Ed25519 proof (eddsa-jcs-2022) with an ML-DSA proof
        (mldsa44-jcs-2024 or mldsa65-jcs-2024), and an SLH-DSA proof (slhdsa128-jcs-2024) too
        when this signer holds that key. Any existing proof is replaced.
        `suites` chooses the post-quantum proofs, as `post_quantum_suites`
        does for :meth:`sign_post_quantum`. The keys live in this process, so
        this is not available for a backend Signer."""
        if self._raw_priv is None:
            raise NotImplementedError(
                "attach_proof_set needs the raw keys and is not available for a backend Signer"
            )
        chosen = self._post_quantum_suites(suites)
        keys: Dict[str, Any] = {}
        if any(s in data_integrity_hybrid.MLDSA_LEVEL_OF_SUITE for s in chosen):
            self._ensure_mldsa_keypair()
            keys["mldsa_secret_key"] = self._mldsa_secret
            keys["mldsa_verification_method"] = self.mldsa_verification_method_id()
        if data_integrity_hybrid.CRYPTOSUITE_SLHDSA128 in chosen:
            keys["slhdsa128_secret_key"] = self._slhdsa128_secret
            keys["slhdsa128_verification_method"] = self.slhdsa128_verification_method_id()
        return data_integrity_hybrid.sign_proof_set(
            credential,
            ed25519_private_key=self._raw_priv,
            ed25519_verification_method=self.verification_method_id(),
            **keys,
        )

    def _set_slhdsa128_keypair(self, keypair: Tuple[bytes, bytes]) -> None:
        public, secret = keypair
        if len(public) != 32 or len(secret) != 64:
            raise ValueError(
                "SLH-DSA-SHA2-128s key must be a 32-byte public and 64-byte secret key"
            )
        if data_integrity_hybrid.slhdsa128_public_key(bytes(secret)) != bytes(public):
            raise ValueError("the SLH-DSA-SHA2-128s public key does not match its secret key")
        self._slhdsa128_public = bytes(public)
        self._slhdsa128_secret = bytes(secret)

    def _set_mldsa_keypair(self, keypair: Tuple[bytes, bytes]) -> None:
        public, secret = keypair
        sizes = [size[:2] for size in data_integrity_hybrid.MLDSA_SIZES.values()]
        if (len(public), len(secret)) not in sizes:
            raise ValueError(
                "the ML-DSA key must be an ML-DSA-44 key (a 1312-byte public and 2560-byte "
                "secret key) or an ML-DSA-65 key (1952 and 4032 bytes)"
            )
        if len(public) == data_integrity_hybrid.MLDSA_SIZES[87][0]:
            data_integrity_hybrid.mldsa_level_of_suite(data_integrity_hybrid.CRYPTOSUITE_MLDSA87)
        self._mldsa_public = bytes(public)
        self._mldsa_secret = bytes(secret)

    def has_saved_mldsa_key(self) -> bool:
        """True when this signer's ML-DSA key was supplied, or can be
        fetched, from saved storage, so it is the same key on every run."""
        return bool(getattr(self, "_mldsa_saved", False)) or (
            getattr(self, "_mldsa_provider", None) is not None
        )

    def _ensure_mldsa_keypair(self) -> None:
        """Make the ML-DSA key ready: the saved one when the signer has it,
        else the one its provider fetches. A key is never made up on the
        spot: no verifier could know it.

        Raises:
          ValueError: this signer holds no ML-DSA key, saying how to add one
            or to sign with post_quantum=False.
        """
        if getattr(self, "_mldsa_secret", None) is not None:
            return
        provider = getattr(self, "_mldsa_provider", None)
        if provider is not None:
            self._set_mldsa_keypair(provider())
            self._mldsa_saved = True
            return
        refuse = getattr(self, "_no_key_of_its_own", None)
        if refuse is not None:
            refuse()
        raise ValueError(no_post_quantum_key(self.did))

    def sign_json(self, intent: Dict[str, Any], **kwargs: Any) -> str:
        """JSON-serialized form of :meth:`sign` for HTTP transport."""
        cred = self.sign(intent, **kwargs)
        return json.dumps(cred, separators=(",", ":"))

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
        """Return the verification method ID this signer's Ed25519 proofs name.

        A did:key names its key the way the did:key method does, with the key
        value as the fragment (``did:key:<mb>#<mb>``); any other DID names
        ``<did>#key-1``.
        """
        return data_integrity.signer_verification_method(self.did)

    def get_did(self) -> str:
        """Returns the DID of this signer."""
        return self.did


def _micro_time(moment: datetime) -> str:
    """A protocol time to the microsecond, as a datetime holds it."""
    t = moment.astimezone(timezone.utc)
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02d.%06dZ" % (
        t.year,
        t.month,
        t.day,
        t.hour,
        t.minute,
        t.second,
        t.microsecond,
    )


#: The (grant digest, what) pairs a log line was written for.
_told_unchecked: Set[Tuple[str, str]] = set()


def _all_checked(parent: Any) -> bool:
    """True when nothing can be left unchecked about a parent: every grant is
    from a did:key, which is its own key, and carries one proof."""
    grants = parent if isinstance(parent, list) else [parent]
    return all(
        isinstance(g, dict)
        and isinstance(g.get("issuer"), str)
        and g["issuer"].startswith("did:key:")
        and isinstance(g.get("proof"), dict)
        and not (g.get("credentialSubject") or {}).get("delegationChain")
        for g in grants
    )


def _delegation_links(
    agent_did: Optional[str],
    parent_credential: ParentCredential,
    current_intent: Dict[str, Any],
    known_keys: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """The delegation links for ``current_intent`` signed by ``agent_did``
    under ``parent_credential`` (a grant naming ``agent_did`` as its
    delegatee, or a grant chain, root first), from the Rust core.

    The core applies the signing checks, in the reference's words: the
    child's resource sits inside the parent's ("Delegation violates
    resource-narrowing rule ..."), the parent is signed and names this signer
    as its delegatee, the grants follow on from and are bound to each other
    and never widen (`check_grant_chain` in the `vouch.delegation.grants`
    module), the child is no broader than the chain on any dimension
    ("Delegation violates the non-expansion rule ..."), and every grant's
    proofs verify with the keys at hand (``known_keys``, from
    `known_grant_keys` in that module).

    Raises:
      ValueError: the first check the parent or the intent breaks.
      TypeError: the parent is neither a grant nor a grant chain.
    """
    from vouch._corecall import CoreError, call, message
    from vouch.delegation.grants import PARENT_NOT_PLAIN_JSON, parent_grants
    from vouch.timefmt import resolve_now

    if isinstance(parent_credential, tuple):
        parent_credential = list(parent_credential)
    if not isinstance(parent_credential, (dict, list)):
        parent_grants(parent_credential)  # raises the reference's TypeError
    request = {
        "parentCredential": parent_credential,
        "intent": current_intent,
        "signerDid": agent_did or "",
        "now": _micro_time(resolve_now()),
        **(known_keys or {}),
    }
    try:
        return call("delegation_links", request)
    except CoreError as e:
        raise ValueError(message(e)) from None
    except (TypeError, ValueError, RecursionError):
        raise ValueError(PARENT_NOT_PLAIN_JSON) from None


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


def _normalize_public_key(public_key: Union[str, bytes]) -> tuple:
    """Read an Ed25519 public key given as a JWK (JSON text), a Multikey
    (``z...``) or the 32 raw bytes, with the strict checks every verifier
    makes, and give back (jwk_json_str, multikey_str). The key itself is
    never put in an error.

    Raises:
      ValueError: it is none of those, it is another kind of key, a JWK that
        holds a private key, or a point signatures cannot be checked with.
    """
    from vouch.crypto.ed25519_check import check_public_key
    from vouch.keys import _strict_b64url

    what = "public_key is an Ed25519 public key: a JWK, a Multikey or the 32 raw bytes"
    if isinstance(public_key, (bytes, bytearray)):
        raw = bytes(public_key)
    elif isinstance(public_key, str) and public_key.startswith("z"):
        try:
            kind, raw = multikey.decode(public_key)
        except ValueError:
            raise ValueError(what) from None
        if kind != "Ed25519":
            raise ValueError(what)
    elif isinstance(public_key, str):
        try:
            data = json.loads(public_key)
        except (ValueError, RecursionError):
            raise ValueError(what) from None
        if not (
            isinstance(data, dict)
            and data.get("kty") == "OKP"
            and data.get("crv") == "Ed25519"
            and isinstance(data.get("x"), str)
        ):
            raise ValueError(what)
        if "d" in data:
            raise ValueError("public_key holds a private key: give the public key alone")
        try:
            raw = _strict_b64url(data["x"])
        except ValueError:
            raise ValueError(what) from None
    else:
        raise ValueError(what)
    check_public_key(raw)
    public_jwk = json.dumps({"kty": "OKP", "crv": "Ed25519", "x": _b64url_nopad(raw)})
    return jwk.JWK.from_json(public_jwk).export_public(), multikey.encode_ed25519_public(raw)


def _b64url_nopad(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _merge_intent(
    intent: Optional[Dict[str, Any]],
    *,
    action: Optional[str] = None,
    target: Optional[str] = None,
    resource: Optional[str] = None,
    amount: Optional[Union[int, float]] = None,
) -> Dict[str, Any]:
    """Combine a dict intent with the named action/target/resource/amount arguments.

    Named arguments override the matching keys in `intent`. The original dict is
    never mutated. Required-field validation is the core's, so the error
    message stays in one place.
    """
    merged: Dict[str, Any] = dict(intent) if intent else {}
    if action is not None:
        merged["action"] = action
    if target is not None:
        merged["target"] = target
    if resource is not None:
        merged["resource"] = resource
    if amount is not None:
        merged["amount"] = plain_number(amount)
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
    amount: Optional[Union[int, float]] = None,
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
      amount: what the action spends, for a grant that caps spending.
      valid_seconds: optional validity window override.
      reputation_score: optional self-reported score in [0, 100].
      parent_credential: optional grant, or grant chain (a list of grants,
        root first), to chain this credential under. Left out, it is the
        grant the environment variable ``VOUCH_GRANT`` names, when there is
        one.

    Returns:
      A signed Vouch Credential dict, as ``Signer.sign`` returns it.

    Example:
      ```python
      import vouch

      keys = vouch.generate_identity()
      credential = vouch.sign(keys, action="read", target="reports-api", resource="reports/q3")
      ok, passport = vouch.verify(
          credential, keys.public_key_jwk, mldsa_public_key=keys.mldsa_keypair()[0]
      )
      print(ok)  # True
      ```
    """
    from vouch._operator_grant import signer_grant

    signer = Signer.from_keypair(keypair)
    return signer_grant(signer, parent_credential).sign(
        signer,
        _merge_intent(intent, action=action, target=target, resource=resource, amount=amount),
        valid_seconds=valid_seconds,
        reputation_score=reputation_score,
    )
