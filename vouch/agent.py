"""
The ``AgentIdentity`` wrapper: one object that holds an identity and signs/verifies.

``AgentIdentity`` and ``Agent`` are two names for the same class. ``Agent`` is
the older name and keeps working everywhere, with no warning.

The minimal flow mints keys, builds a Signer from two unpacked fields, then
carries the public key around separately to verify. ``AgentIdentity`` collapses that
into a single object you pass around::

    agent = vouch.AgentIdentity("agent.example")  # mints identity, holds signer
    signed = agent.sign(action="read", target="did:web:files",
                        resource="https://files/x")
    ok, who = agent.verify(signed)                 # knows its own key
    agent.did, agent.public_key_jwk               # plain attributes

    # rehydrate from stored keys / env, no new identity minted:
    agent2 = vouch.AgentIdentity.load(private_key_jwk, did)

``AgentIdentity`` is sugar over the existing :class:`~vouch.signer.Signer`,
:class:`~vouch.verifier.Verifier`, and :func:`~vouch.keys.generate_identity`.
The credential it signs is the same dict those produce; nothing about the wire
format changes.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from vouch._operator_grant import signer_grant
from vouch.keys import (
    IdentityError,
    KeyPair,
    generate_identity,
    new_post_quantum_key,
    passphrase_from_env,
)
from vouch.keys.store import KeyStore, MemoryKeyStore, open_keystore
from vouch.signer import ParentCredential, Signer, _merge_intent
from vouch.verifier import (
    CredentialPassport,
    MissingMLDSA44KeyError,
    Verifier,
    VerifyOutcome,
    verify,
)

logger = logging.getLogger(__name__)

#: Held while a new identity in memory gets its post-quantum key.
_making_key = threading.Lock()


class Agent:
    """An agent identity bundled with its signer.

    Construct it to mint a fresh identity, or use :meth:`load` /
    :meth:`from_keypair` / :meth:`from_store` to rehydrate an existing one. With
    a ``domain`` the identity is ``did:web:<domain>``; without one it is a
    self-certifying ``did:key`` (verifiable offline, no DID document to host).

    Storage (secure by default): a freshly minted identity is persisted to the
    most secure store available (OS keyring, else an encrypted file when a
    password is set) so it is not lost when the process exits. Pass ``store=`` to
    choose one explicitly, or ``persist=False`` to keep it in memory (logged
    clearly, since an unsaved identity disappears on exit). See
    :mod:`vouch.keys.store`.

    The private key is not handed back by default. ``private_key_jwk`` and
    ``keypair`` raise unless the Agent was created with ``allow_key_export=True``,
    so an end user does not accidentally pass the raw key around. Signing always
    works regardless, through :meth:`sign`.

    Post-quantum proofs (``agent.signer.sign_hybrid``) are made with the
    ML-DSA-44 key the identity holds, so verifiers that know the identity can
    check them. A saved or loaded identity without one says how to add it:
    ``vouch init --did <did> --add-post-quantum-key``. A new identity that is
    only in memory gets its key when it first needs one, and keeps it.

    ``AgentIdentity`` is another name for this class: ``AgentIdentity is Agent``.
    Use either one.

    Example:
      ```python
      from vouch import AgentIdentity

      agent = AgentIdentity(persist=False)  # a did:key identity, kept in memory only
      credential = agent.sign(action="read", target="reports-api", resource="reports/q3")
      ok, passport = agent.verify(credential)
      print(ok, passport.iss == agent.did)  # True True
      ```
    """

    #: This identity was made here, so it is in memory only until it is saved.
    _made_here = False

    def __init__(
        self,
        domain: Optional[str] = None,
        *,
        default_expiry_seconds: int = 300,
        store: Optional[KeyStore] = None,
        persist: bool = True,
        password: Optional[str] = None,
        allow_key_export: bool = False,
    ) -> None:
        # With no domain, generate_identity makes a did:key.
        keypair = generate_identity(domain=domain)
        is_did_key = keypair.did.startswith("did:key:")
        self._keypair = keypair
        self._allow_key_export = allow_key_export
        self._store: Optional[KeyStore] = None
        self._made_here = True
        self._signer = self._signer_of(keypair, default_expiry_seconds)

        # Secure by default: persist the new identity somewhere durable, or say
        # plainly that it is memory-only so it is not silently lost.
        resolved = store if store is not None else (open_keystore(password) if persist else None)
        if persist and resolved is not None:
            try:
                location = resolved.save(keypair)
                self._store = resolved
                logger.info(
                    "vouch.Agent saved identity %s to %s. You can also save it "
                    "elsewhere (the CLI or another SDK) from the same keys.",
                    keypair.did,
                    location,
                )
            except Exception as e:  # never let a storage failure break minting
                problem: Exception = e
                fallback = (
                    _file_store_after_keyring_failure(resolved, password) if store is None else None
                )
                if fallback is not None:
                    # The OS keyring came first but cannot be used here (for
                    # example, no keyring service runs). With a password set,
                    # the encrypted file store is the next choice.
                    try:
                        location = fallback.save(keypair)
                        self._store = fallback
                        logger.info(
                            "vouch.Agent saved identity %s to %s, as the OS keyring "
                            "cannot be used here (%s).",
                            keypair.did,
                            location,
                            e,
                        )
                    except Exception as file_error:
                        problem = file_error
                if self._store is None:
                    logger.warning(
                        "vouch.Agent could not persist identity %s (%s); it is held "
                        "in memory only. Call agent.save(...) to store it.",
                        keypair.did,
                        problem,
                    )
        else:
            note = "did:key, " if is_did_key else ""
            logger.warning(
                "vouch.Agent minted identity %s (%sin memory only, not persisted). "
                "It is lost when this process exits; call agent.save(...) or set a "
                "store/password to keep it.",
                keypair.did,
                note,
            )

    # -- constructors ---------------------------------------------------------

    @classmethod
    def load(
        cls,
        private_key_jwk: str,
        did: str,
        *,
        public_key_jwk: Optional[str] = None,
        default_expiry_seconds: int = 300,
        allow_key_export: bool = True,
    ) -> "Agent":
        """Rehydrate an Agent from stored keys (no new identity is minted).

        The public key is derived from the private key when not supplied. The
        caller already holds the raw key here, so ``allow_key_export`` defaults
        to True; pass False to still gate it.

        The key and the DID must belong together: a supplied public key must
        be the private key's own, and a ``did:key`` must be the one the key
        makes (a did:web DID's key is published in its DID document, which
        verifiers check when they resolve it).

        Raises:
          ValueError: the public key is not the private key's, or the did:key
            is another key's.
        """
        derived = _public_jwk_from_private(private_key_jwk)
        if public_key_jwk is None:
            public_key_jwk = derived
        elif _jwk_x(public_key_jwk) != _jwk_x(derived):
            raise ValueError("public_key_jwk is not the public half of private_key_jwk")
        if did.startswith("did:key:") and did != _did_key_from_pub_jwk(derived):
            raise ValueError("the did:key does not belong to this private key")
        keypair = KeyPair(
            private_key_jwk=private_key_jwk,
            public_key_jwk=public_key_jwk,
            did=did,
        )
        return cls.from_keypair(
            keypair,
            default_expiry_seconds=default_expiry_seconds,
            allow_key_export=allow_key_export,
        )

    @classmethod
    def from_keypair(
        cls,
        keypair: KeyPair,
        *,
        default_expiry_seconds: int = 300,
        allow_key_export: bool = True,
    ) -> "Agent":
        """Build an Agent from an existing :class:`~vouch.keys.KeyPair`."""
        if not keypair.did:
            raise ValueError("Agent.from_keypair requires a keypair with a DID")
        agent = cls.__new__(cls)
        agent._keypair = keypair
        agent._allow_key_export = allow_key_export
        agent._store = None
        agent._signer = agent._signer_of(keypair, default_expiry_seconds)
        return agent

    def _signer_of(self, keypair: KeyPair, default_expiry_seconds: int) -> Signer:
        """The signer of this identity. It signs with the keys the identity
        holds, and makes none of its own."""
        signer = Signer.from_keypair(keypair, default_expiry_seconds=default_expiry_seconds)
        signer._mldsa44_of_identity = self._own_mldsa44_keypair
        return signer

    def _own_mldsa44_keypair(self) -> Tuple[bytes, bytes]:
        """The identity's ML-DSA-44 key, asked for by its signer. An identity
        made here that is saved nowhere yet gets one now, and keeps it.

        Raises:
          ValueError: the identity holds none.
        """
        in_memory = self._store is None or isinstance(self._store, MemoryKeyStore)
        with _making_key:
            held = self._keypair.mldsa44_keypair()
            if held is None and self._made_here and in_memory:
                self._keypair.additional_keys.append(new_post_quantum_key())
                held = self._keypair.mldsa44_keypair()
        if held is None:
            raise ValueError(
                f"{self.did} holds no post-quantum key, so it cannot sign with one. Add it to the "
                f"saved identity with `vouch init --did {self.did} --add-post-quantum-key`, then "
                "open the identity with Agent.from_store. For a new identity, use "
                "Agent.from_keypair(generate_identity(post_quantum=True))"
            )
        return held

    @classmethod
    def from_store(
        cls,
        did: str,
        store: KeyStore,
        *,
        default_expiry_seconds: int = 300,
        allow_key_export: bool = False,
    ) -> "Agent":
        """Load a previously persisted identity from a :class:`KeyStore`.

        The raw key stays gated by default (``allow_key_export=False``): the
        Agent can sign, but does not hand the key back.

        Raises:
          IdentityError: the store gave back the identity of another DID.
        """
        keypair = store.load(did)
        if keypair.did != did:
            raise IdentityError(f"the store's entry for {did} names a different identity")
        agent = cls.from_keypair(
            keypair,
            default_expiry_seconds=default_expiry_seconds,
            allow_key_export=allow_key_export,
        )
        agent._store = store
        return agent

    # -- identity -------------------------------------------------------------

    @property
    def did(self) -> str:
        """This agent's DID."""
        return self._keypair.did or ""

    @property
    def public_key_jwk(self) -> str:
        """This agent's Ed25519 public key, as a JWK in JSON text."""
        return self._keypair.public_key_jwk

    @property
    def private_key_jwk(self) -> str:
        """The raw private key. Gated: requires ``allow_key_export=True``.

        The whole point of an Agent is that signing happens through it without
        the caller touching the key. Reading the raw key is an explicit,
        opt-in action so it does not leak by accident.
        """
        self._require_export("private_key_jwk")
        return self._keypair.private_key_jwk

    @property
    def keypair(self) -> KeyPair:
        """The full KeyPair (includes the private key). Gated like
        :attr:`private_key_jwk`."""
        self._require_export("keypair")
        return self._keypair

    def _require_export(self, what: str) -> None:
        if not self._allow_key_export:
            raise PermissionError(
                f"Access to {what} is disabled for this Agent. The private key is "
                "meant to stay inside the Agent and sign on your behalf. If you "
                "really need the raw key, create the Agent with allow_key_export=True."
            )

    @property
    def signer(self) -> Signer:
        """The Signer behind this agent, for the functions that take one."""
        return self._signer

    # -- signing --------------------------------------------------------------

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
        parent_credential: Optional[ParentCredential] = None,
    ) -> Dict[str, Any]:
        """Sign an intent as a Vouch Credential. Same return as
        :meth:`Signer.sign`; ``parent_credential`` is a grant or a grant chain
        (a list of grants, root first). Left out, it is the grant the
        environment variable ``VOUCH_GRANT`` names, when there is one. What
        comes back is checked as the tool helpers check it: a credential for
        this very intent, signed with this agent's key, valid now and never
        given before.
        """
        return signer_grant(self._signer, parent_credential).sign(
            self._signer,
            _merge_intent(intent, action=action, target=target, resource=resource, amount=amount),
            valid_seconds=valid_seconds,
            reputation_score=reputation_score,
        )

    def delegate(
        self,
        *,
        action: str,
        target: str,
        resource: str,
        to: Optional[str] = None,
        max_spend: Optional[Union[int, float]] = None,
        valid_seconds: Optional[int] = None,
        reputation_score: Optional[int] = None,
        parent_credential: Optional[ParentCredential] = None,
    ) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
        """Issue a delegation grant from this agent (the principal side).

        Hand the returned grant to a delegatee and pass it as
        ``parent_credential=`` to its :meth:`sign` calls; the resource-narrowing
        rule (Specification §9.3) then constrains what it can sign.

        ``max_spend`` caps what each action under the grant may spend. The
        delegatee then states it: ``sign(..., amount=50)``.

        To pass on part of a grant this agent holds, give that grant (or the
        grant chain it was handed) as ``parent_credential``. The result is a
        sub-grant that names its parent grant by digest; hand the delegatee
        ``vouch.grant_chain(parent_credential, sub_grant)``.

        When the environment variable ``VOUCH_GRANT`` names the grant this
        agent holds, leave ``parent_credential`` out: what comes back is then
        the whole chain (a list), ready to hand to the delegatee.
        """
        intent: Dict[str, Any] = {"action": action, "target": target, "resource": resource}
        if to:
            intent["delegatee"] = to
        if max_spend is not None:
            from vouch.autosign import check_amount

            intent["policy"] = {"maxSpend": check_amount(max_spend, "max_spend")}
        return signer_grant(self._signer, parent_credential).grant(
            self._signer, intent, valid_seconds=valid_seconds, reputation_score=reputation_score
        )

    # -- verification ---------------------------------------------------------

    def verify(
        self,
        credential: Any,
        *,
        public_key: Optional[Any] = None,
        allow_did_resolution: bool = True,
        trusted_roots: Optional[Any] = None,
    ) -> Tuple[bool, Optional[CredentialPassport]]:
        """Verify a credential.

        A credential that carries a delegation chain needs its trusted
        starting points: ``trusted_roots`` (from the policy's ``trust.roots``,
        say).

        If it was issued by this agent (issuer matches :attr:`did`), it is
        verified offline against this agent's own public key, and a
        post-quantum proof it carries against the post-quantum key this agent
        holds. Otherwise the issuer key is resolved by DID (``did:web`` /
        ``did:key`` / trusted roots), exactly like :func:`vouch.verify`. An
        explicit ``public_key`` always overrides and forces offline
        verification.
        """
        if public_key is None and _issuer_of(credential) == self.did:
            try:
                return Verifier.verify(
                    credential,
                    public_key=self.public_key_jwk,
                    allow_did_resolution=allow_did_resolution,
                    trusted_roots=trusted_roots,
                    **self._own_keys_for(credential),
                )
            except MissingMLDSA44KeyError:
                return VerifyOutcome(
                    False, None, "no ML-DSA-44 key to check the post-quantum proof with"
                )
        return verify(
            credential,
            public_key=public_key,
            allow_did_resolution=allow_did_resolution,
            trusted_roots=trusted_roots,
        )

    def _own_keys_for(self, credential: Any) -> Dict[str, bytes]:
        """This agent's own post-quantum public keys, for the proofs
        ``credential`` carries. A key that is handed over makes its proof
        required, so a credential signed with the Ed25519 key alone gets none."""
        from vouch.crypto import data_integrity_hybrid as hybrid

        carried = _suites_of(credential)
        held: Dict[str, Optional[Tuple[bytes, bytes]]] = {}
        if carried & {hybrid.CRYPTOSUITE_MLDSA44, hybrid.CRYPTOSUITE_MLDSA44_LEGACY}:
            held["mldsa44_public_key"] = self._keypair.mldsa44_keypair()
        if hybrid.CRYPTOSUITE_SLHDSA128 in carried:
            held["slhdsa128_public_key"] = self._keypair.slhdsa128_keypair()
        return {name: pair[0] for name, pair in held.items() if pair is not None}

    async def call(
        self,
        session: Any,
        tool: str,
        arguments: Optional[Dict[str, Any]] = None,
        /,
        *,
        target: Optional[str] = None,
        parent_credential: Optional[ParentCredential] = None,
        **more_arguments: Any,
    ) -> Any:
        """Call a tool on a guarded MCP server: signed, then sent, in one line.

        ``await agent_id.call(session, "read_customer", id=1, target="crm")``.
        The arguments go by name, or in a dict (``{"id": 1}``) for any name,
        ``target`` included. ``session`` is an MCP ``ClientSession``, or on
        MCP 2.x a ``Client``.

        What is signed is what the server publishes for the tool: a resource
        template filled from the arguments, or all the arguments. The target
        is ``target=``, or the one the agent's grant is for, and never what
        the server says. Each call (and on MCP 2.x each round of one, up to
        three rounds for one call) gets a credential of its own, valid for 60
        seconds, sent in the call's ``_meta``.

        Returns what ``session.call_tool`` returns; a refusal by the server
        comes back the same way, as an error result.

        Raises:
          vouch.exceptions.CallNotSent: the call was not sent, because the
            server says nothing clear about what to sign for the tool, the
            arguments do not fit it, or the call is outside the grant. Or a
            later round was not sent, because the server asked for more
            rounds than one call may take.
        """
        from vouch._mcp_call import call_tool

        return await call_tool(
            self,
            session,
            tool,
            arguments,
            target=target,
            parent_credential=parent_credential,
            more=more_arguments,
        )

    # -- persistence ----------------------------------------------------------

    def save(
        self,
        store: Optional[KeyStore] = None,
        *,
        password: Optional[str] = None,
        key_dir: Optional[str] = None,
    ) -> str:
        """Persist this identity and return where it was saved.

        Pass a :class:`KeyStore` to choose the backend. With no store, this saves
        to the on-disk encrypted keystore (``~/.vouch/keys``); pass a
        ``password`` to encrypt the private key at rest (strongly recommended).
        """
        if store is None:
            from vouch.keys.store import EncryptedFileKeyStore

            store = EncryptedFileKeyStore(key_dir=key_dir, password=password)
        location = store.save(self._keypair)
        self._store = store
        logger.info("vouch.Agent saved identity %s to %s.", self.did, location)
        return location

    def __repr__(self) -> str:
        return f"Agent(did={self.did!r})"


def _file_store_after_keyring_failure(
    failed: KeyStore, password: Optional[str]
) -> Optional[KeyStore]:
    """The encrypted file store to save to when the default OS keyring could
    not save, or None.

    It applies only when the keyring was picked by default (VOUCH_KEY does not
    name keyring:<did>) and a password is set, as the Agent docstring promises: the
    OS keyring, else an encrypted file when a password is set.
    """
    from vouch.keys.store import EncryptedFileKeyStore, KeyringKeyStore

    if not isinstance(failed, KeyringKeyStore):
        return None
    from vouch.keys.source import key_spec

    spec = key_spec()
    if spec is not None and spec.kind == "keyring":
        return None
    password = password or passphrase_from_env()
    if not password:
        return None
    return EncryptedFileKeyStore(password=password)


def _issuer_of(credential: Any) -> Optional[str]:
    """Best-effort extraction of the issuer DID from a credential dict/JSON."""
    try:
        cred = json.loads(credential) if isinstance(credential, str) else credential
        if not isinstance(cred, dict):
            return None
        issuer = cred.get("issuer")
        if isinstance(issuer, dict):
            issuer = issuer.get("id")
        return issuer if isinstance(issuer, str) else None
    except (ValueError, TypeError, RecursionError):
        return None


def _suites_of(credential: Any) -> Set[str]:
    """The cryptosuites the proofs of a credential name, as far as it can be
    read. The verifier judges the proofs themselves."""
    try:
        cred = json.loads(credential) if isinstance(credential, str) else credential
        proof = cred.get("proof") if isinstance(cred, dict) else None
    except (ValueError, TypeError, RecursionError):
        return set()
    proofs = proof if isinstance(proof, list) else [proof]
    named = [p.get("cryptosuite") for p in proofs if isinstance(p, dict)]
    return {suite for suite in named if isinstance(suite, str)}


def _did_key_from_pub_jwk(jwk_json: str) -> str:
    """Derive a did:key from an Ed25519 public-key JWK."""
    from jwcrypto.common import base64url_decode

    from vouch.crypto import multikey

    data = json.loads(jwk_json)
    raw = base64url_decode(data["x"])
    return "did:key:" + multikey.encode_ed25519_public(raw)


def _jwk_x(jwk_json: str) -> str:
    data = json.loads(jwk_json)
    if not isinstance(data, dict) or not isinstance(data.get("x"), str):
        raise ValueError("not an Ed25519 public JWK")
    return data["x"].rstrip("=")


def _public_jwk_from_private(private_key_jwk: str) -> str:
    """Derive the public JWK string from a private JWK string."""
    from jwcrypto import jwk

    key = jwk.JWK.from_json(private_key_jwk)
    return key.export_public()


#: Another name for :class:`Agent`, and the clearer one: it holds an identity
#: and signs with it. It is the same class, not a copy, so ``isinstance``,
#: saved keys and every method and argument are the same under both names.
AgentIdentity = Agent

__all__ = ["Agent", "AgentIdentity"]
