"""
The ``AgentIdentity`` wrapper: one object that holds an identity and signs/verifies.

The minimal flow mints keys, builds a Signer from two unpacked fields, then
carries the public key around separately to verify. ``AgentIdentity`` collapses that
into a single object you pass around::

    agent = vouch.AgentIdentity("agent.example")  # mints identity, holds signer
    signed = agent.sign(action="read", target="did:web:files",
                        resource="https://files/x")
    ok, who = agent.verify(signed)                 # knows its own key
    agent.did, agent.public_key_jwk               # plain attributes

    # open the identity `vouch init` saved, no new identity minted:
    agent2 = vouch.AgentIdentity.load()
    # or open a key you hold:
    agent3 = vouch.AgentIdentity.load(private_key_jwk, did)

``AgentIdentity`` is sugar over the existing :class:`~vouch.signer.Signer`,
:class:`~vouch.verifier.Verifier`, and :func:`~vouch.keys.generate_identity`.
The credential it signs is the same dict those produce; nothing about the wire
format changes.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import threading
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from vouch._operator_grant import NOT_SIGNED, NoCredentialError, signer_grant
from vouch.keys import (
    MLDSA,
    MLDSA44,
    MLDSA65,
    SLHDSA128,
    IdentityError,
    KeyPair,
    generate_identity,
    new_post_quantum_key,
    new_slhdsa128_key,
    passphrase_from_env,
)
from vouch.keys.store import KeyStore, open_keystore
from vouch.crypto import data_integrity_hybrid as hybrid
from vouch.signer import ParentCredential, Signer, _merge_intent
from vouch.verifier import (
    CredentialPassport,
    MissingMLDSAKeyError,
    Verifier,
    VerifyOutcome,
    verify,
)
from vouch._renamed import renamed

logger = logging.getLogger(__name__)

#: Held while add_post_quantum_key gives an identity a key.
_making_key = threading.Lock()

#: The post-quantum proofs an identity can sign with, and the key each needs.
_ML_DSA = hybrid.CRYPTOSUITE_MLDSA44
_ML_DSA_65 = hybrid.CRYPTOSUITE_MLDSA65
_SLH_DSA = hybrid.CRYPTOSUITE_SLHDSA128
_KEY_OF_SUITE = {_ML_DSA: MLDSA44, _ML_DSA_65: MLDSA65, _SLH_DSA: SLHDSA128}
#: The ML-DSA suites an identity can hold a key for (one at a time).
_ML_DSA_SUITES = (_ML_DSA, _ML_DSA_65)
#: The suites an identity can sign with, in the order a proof set lists them.
_SUITE_ORDER = (_ML_DSA, _ML_DSA_65, _SLH_DSA)

#: Said when an identity whose key is held elsewhere is asked for more.
_HELD_ELSEWHERE = (
    "the key of {did} is held elsewhere, so this identity signs with the Ed25519 key "
    "alone: a post-quantum proof set needs every key in this process. Sign with "
    "post_quantum=False"
)


class AgentIdentity:
    """An agent identity bundled with its signer.

    Construct it to mint a fresh identity. ``AgentIdentity.load()`` opens the identity
    this computer saved (the one ``vouch init`` made), and :meth:`load` with a
    key, :meth:`from_keypair` and :meth:`from_store` open any other one. With
    a ``domain`` the identity is ``did:web:<domain>``; without one it is a
    self-certifying ``did:key`` (verifiable offline, no DID document to host).

    Storage (secure by default): a freshly minted identity is saved in a
    sealed file in ``~/.vouch/keys`` whose lock the OS vault keeps (the macOS
    Keychain, Windows DPAPI, or the TPM or Secret Service on Linux), or a
    passphrase when one is given, so it is not lost when the process exits. Pass ``store=`` to
    choose one explicitly, or ``persist=False`` to keep it in memory (logged
    clearly, since an unsaved identity disappears on exit). See
    :mod:`vouch.keys.store`.

    The private key is not handed back by default. ``private_key_jwk`` and
    ``keypair`` raise unless the identity was created with ``allow_key_export=True``,
    so an end user does not accidentally pass the raw key around. Signing always
    works regardless, through :meth:`sign`.

    Post-quantum by default: a new identity holds an ML-DSA key (ML-DSA-44,
    or ML-DSA-65 with ``post_quantum_suite="mldsa65-jcs-2024"``) from the
    start, saved with the identity, and :meth:`sign` and :meth:`delegate`
    add an ML-DSA proof next to the Ed25519 proof: two separate proofs in a
    ``proof`` array. ``post_quantum=False`` signs with Ed25519 alone. An
    identity with no post-quantum key refuses to sign by default and says
    how to add one. :meth:`verify` refuses a credential with the Ed25519
    proof alone unless asked not to (``require_post_quantum=False``).

    Every post-quantum proof is made with a key the identity holds, never
    with a key made up on the spot. :meth:`add_post_quantum_key` gives the
    identity such a key, and saves it where the identity is saved.

    :meth:`from_backend` makes an identity whose Ed25519 key is held
    elsewhere, such as a cloud key service: you give a function that signs.

    Example:
      ```python
      from vouch import AgentIdentity

      agent = AgentIdentity(persist=False)  # a did:key identity, kept in memory only
      credential = agent.sign(action="read", target="reports-api", resource="reports/q3")
      ok, passport = agent.verify(credential)
      print(ok, passport.issuer == agent.did)  # True True
      ```
    """

    #: The Ed25519 key is held elsewhere (see from_backend), never here.
    _key_elsewhere = False
    #: The identity was made by this process (so its history starts here).
    _minted_here = False
    #: The grant chain this identity works under (root first): the one it was
    #: made with (:meth:`helper`), or the job card given once; else None.
    _held: Optional[List[Dict[str, Any]]] = None
    #: It was made with that chain, and did not only keep a card it was given.
    _made_with_grant = False

    def __init__(
        self,
        domain: Optional[str] = None,
        *,
        default_expiry_seconds: int = 300,
        store: Optional[KeyStore] = None,
        persist: bool = True,
        password: Optional[str] = None,
        allow_key_export: bool = False,
        post_quantum_suite: str = _ML_DSA,
    ) -> None:
        # With no domain, generate_identity makes a did:key. The identity holds
        # its post-quantum key from the start, so it is saved with it.
        # post_quantum_suite picks its level: mldsa44-jcs-2024 (the default)
        # or mldsa65-jcs-2024 (mldsa87-jcs-2024 is refused while it is off).
        keypair = generate_identity(domain=domain, post_quantum_suite=post_quantum_suite)
        is_did_key = keypair.did.startswith("did:key:")
        self._keypair = keypair
        self._minted_here = True
        self._allow_key_export = allow_key_export
        self._store: Optional[KeyStore] = None
        self._signer = self._signer_of(keypair, default_expiry_seconds)

        # Secure by default: persist the new identity somewhere durable, or say
        # plainly that it is memory-only so it is not silently lost.
        resolved = store if store is not None else (open_keystore(password) if persist else None)
        if persist and resolved is not None:
            try:
                location = resolved.save(keypair)
                self._store = resolved
                logger.info(
                    "vouch.AgentIdentity saved identity %s to %s. You can also save it "
                    "elsewhere (the CLI or another SDK) from the same keys.",
                    keypair.did,
                    location,
                )
            except Exception as e:  # never let a storage failure break minting
                logger.warning(
                    "vouch.AgentIdentity could not persist identity %s (%s); it is held "
                    "in memory only. Call agent.save(...) to store it.",
                    keypair.did,
                    e,
                )
        elif not persist:
            _minted_in_memory(keypair.did, is_did_key)
        else:
            note = "did:key, " if is_did_key else ""
            logger.warning(
                "AgentIdentity minted identity %s (%sin memory only, not persisted). "
                "It is lost when this process exits; call agent.save(...) or set a "
                "store/password to keep it.",
                keypair.did,
                note,
            )

    # -- constructors ---------------------------------------------------------

    @classmethod
    def load(
        cls,
        private_key_jwk: Optional[str] = None,
        did: Optional[str] = None,
        *,
        public_key_jwk: Optional[str] = None,
        default_expiry_seconds: int = 300,
        allow_key_export: Optional[bool] = None,
    ) -> "AgentIdentity":
        """Open an existing identity (no new identity is minted).

        With no key, it opens the identity this computer saved, the one
        ``vouch init`` made and ``sign_tools`` signs as: the key ``VOUCH_KEY``
        names, else the identity ``did`` (or ``VOUCH_DID``) names in the
        keystore, else the only one saved there. A locked identity opens with
        ``VOUCH_KEY_PASSPHRASE``. The raw key then stays gated
        (``allow_key_export`` defaults to False).

        With a key, it opens that key as ``did``. The public key is derived
        from the private key when not supplied. The caller already holds the
        raw key here, so ``allow_key_export`` defaults to True; pass False to
        still gate it.

        The key and the DID must belong together: a supplied public key must
        be the private key's own, and a ``did:key`` must be the one the key
        makes (a did:web DID's key is published in its DID document, which
        verifiers check when they resolve it).

        Example:
          ```python
          from vouch import AgentIdentity

          agent = AgentIdentity.load()  # the identity `vouch init` saved
          print(agent.did)
          ```

        Raises:
          IdentityError: with no key, no saved identity can be used; the
            message says why and what to run.
          ValueError: the public key is not the private key's, or the did:key
            is another key's.
          TypeError: a key was given without its DID.
        """
        if private_key_jwk is None:
            if public_key_jwk is not None:
                raise TypeError("AgentIdentity.load: public_key_jwk needs private_key_jwk with it")
            return cls._saved(did, default_expiry_seconds, bool(allow_key_export))
        if did is None:
            raise TypeError("AgentIdentity.load: a private key needs its DID (did=...)")
        export = True if allow_key_export is None else allow_key_export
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
            allow_key_export=export,
        )

    @classmethod
    def _saved(
        cls, did: Optional[str], default_expiry_seconds: int, allow_key_export: bool
    ) -> "AgentIdentity":
        """The identity this computer saved (see :meth:`load`).

        Raises:
          IdentityError: none can be used, saying why.
        """
        from vouch.autosign import attach_saved_post_quantum_key, open_saved_identity
        from vouch.keys import KeyManager, keystore_problem, with_key_advice
        from vouch.keys.keyfile import further_keys
        from vouch.keys.source import KeySourceError, check_private_half, did_key_for
        from vouch.keys.source import key_spec, load_keys
        from vouch.keys.store import EncryptedFileKeyStore

        try:
            spec = key_spec()
        except KeySourceError as e:
            raise IdentityError(str(e)) from None
        if spec is not None and spec.kind == "ephemeral":
            if did is None:
                raise IdentityError(
                    "VOUCH_KEY is 'ephemeral', which makes a new key on every run, so there "
                    "is no saved identity to load. Unset VOUCH_KEY to load the one `vouch "
                    "init` saved, or use AgentIdentity(persist=False) for a throwaway one"
                )
        elif spec is not None and spec.kind == "kms":
            if did is None:
                raise IdentityError(
                    "VOUCH_KEY names a cloud key (kms:), which only `vouch sidecar` signs "
                    "with, so it cannot be loaded here. Sign through the sidecar"
                )
        elif spec is not None:
            # The key VOUCH_KEY names: the one this process signs as.
            try:
                private_key, file_did, *post_quantum = load_keys(spec, passphrase_from_env())
                check_private_half(private_key, spec)
                named = os.getenv("VOUCH_DID") or file_did or did_key_for(private_key, spec)
            except KeySourceError as e:
                raise IdentityError(str(e)) from None
            if did is None or did == named:
                try:
                    agent = cls.load(
                        private_key,
                        named,
                        default_expiry_seconds=default_expiry_seconds,
                        allow_key_export=allow_key_export,
                    )
                except ValueError as e:
                    # Never another identity: the environment names this one,
                    # as it does for sign_tools (for example a VOUCH_DID that
                    # is a did:key of a different key).
                    both = "VOUCH_KEY and VOUCH_DID" if os.getenv("VOUCH_DID") else "VOUCH_KEY"
                    raise IdentityError(f"{both} cannot sign: {e}") from None
                if any(post_quantum):
                    # The key file's other keys come with it, so the agent
                    # goes on signing with both.
                    agent = cls.from_keypair(
                        dataclasses.replace(
                            agent._keypair, additional_keys=further_keys(*post_quantum)
                        ),
                        default_expiry_seconds=default_expiry_seconds,
                        allow_key_export=allow_key_export,
                    )
                # The same post-quantum key sign_tools uses for this identity.
                try:
                    attach_saved_post_quantum_key(agent.signer, named)
                except Exception as e:  # noqa: BLE001 - a locked or damaged entry
                    logger.debug("No saved post-quantum key for %s: %s", named, e)
                return agent
        try:
            km = KeyManager()
        except OSError as e:
            raise IdentityError(
                keystore_problem() or f"the keystore cannot be opened ({e.strerror or e})"
            ) from None
        keypair, passphrase, problem = open_saved_identity(km, did)
        if problem is not None:
            raise IdentityError(with_key_advice(problem))
        if keypair is None:
            raise IdentityError(
                f"no identity is saved in {km.key_dir}. Run `vouch init` once to make one, "
                "and AgentIdentity.load() opens it on every run after that."
            )
        try:
            agent = cls.from_keypair(
                keypair,
                default_expiry_seconds=default_expiry_seconds,
                allow_key_export=allow_key_export,
            )
        except ValueError as e:
            raise IdentityError(
                f"the identity in {km._get_filename(keypair.did)} is damaged ({e}). Restore "
                "it from a backup"
            ) from None
        agent._store = EncryptedFileKeyStore(km.key_dir, passphrase)
        return agent

    @classmethod
    def from_keypair(
        cls,
        keypair: KeyPair,
        *,
        default_expiry_seconds: int = 300,
        allow_key_export: bool = True,
    ) -> "AgentIdentity":
        """Build an AgentIdentity from an existing :class:`~vouch.keys.KeyPair`."""
        if not keypair.did:
            raise ValueError("AgentIdentity.from_keypair requires a keypair with a DID")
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
        signer._no_key_of_its_own = self._no_mldsa_key
        return signer

    def _no_mldsa_key(self) -> None:
        """Called by its signer when it would sign post-quantum, and the
        identity holds no ML-DSA key.

        Raises:
          IdentityError: always, saying how to add one.
        """
        raise IdentityError(_no_post_quantum_key(self.did, self._store))

    @classmethod
    def from_store(
        cls,
        did: str,
        store: KeyStore,
        *,
        default_expiry_seconds: int = 300,
        allow_key_export: bool = False,
    ) -> "AgentIdentity":
        """Load a previously persisted identity from a :class:`KeyStore`.

        The raw key stays gated by default (``allow_key_export=False``): the
        AgentIdentity can sign, but does not hand the key back.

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

    @classmethod
    def from_backend(
        cls,
        did: str,
        public_key: Union[str, bytes],
        sign: Callable[[bytes], bytes],
        *,
        default_expiry_seconds: int = 300,
    ) -> "AgentIdentity":
        """An identity whose Ed25519 key is held elsewhere and never comes here:
        a cloud key service, a hardware key, another process.

        ``sign`` gets the 64 bytes to sign and gives back the 64-byte Ed25519
        signature. Every credential is checked against ``public_key`` before
        it is handed out, so a service that signs with another key, or with
        another algorithm, is refused at once.

        For example, with a key service that signs Ed25519::

            agent = AgentIdentity.from_backend("did:web:agent.example", public_key, service.sign)
            credential = agent.sign(
                action="read", target="crm", resource="customers/1", post_quantum=False
            )

        Such an identity signs, delegates and verifies like any other, with
        the Ed25519 key alone, so it needs ``post_quantum=False`` on
        :meth:`sign` and :meth:`delegate`. It cannot sign post-quantum, save
        itself or hand out its key, because the key is not here.

        Args:
          did: the identity's DID. A did:key must be the key's own.
          public_key: the Ed25519 public key: a JWK (JSON text), a Multikey
            (``z...``), or the 32 raw bytes.
          sign: the function that signs.
          default_expiry_seconds: how long a credential lasts by default.

        Raises:
          ValueError: the DID is missing or is another key's did:key, the
            public key is not an Ed25519 key, or ``sign`` is not a function.
        """
        signer = Signer.from_backend(
            did, public_key, sign, default_expiry_seconds=default_expiry_seconds
        )
        agent = cls.__new__(cls)
        agent._keypair = KeyPair(
            private_key_jwk="", public_key_jwk=signer.get_public_key_jwk(), did=did
        )
        agent._allow_key_export = False
        agent._store = None
        agent._key_elsewhere = True
        agent._signer = signer
        return agent

    # -- identity -------------------------------------------------------------

    @property
    def did(self) -> str:
        """This agent's DID."""
        return self._keypair.did or ""

    @property
    def agent_line(self) -> str:
        """What this agent hands to whoever gives it permission: its DID and,
        for a ``did:key``, every post-quantum key it signs with, as public
        text (``did:key:z6Mk...=uZg...``). ``vouch whoami --keys`` prints the
        same line. Whoever gives a grant passes it on as it is::

            grant = owner.delegate(to=agent.agent_line, action="read", resource="reports")

        A server that trusts the owner then needs to be told nothing about
        this agent. New in 5.1.0."""
        from vouch.delegation.grants import agent_line

        held = {alg: self._keypair.key_for(alg) for alg in (MLDSA, SLHDSA128)}
        mldsa, slhdsa128 = (key.public_key if key else None for key in held.values())
        return agent_line(self.did, mldsa, slhdsa128)

    @property
    def public_key_jwk(self) -> str:
        """This agent's Ed25519 public key, as a JWK in JSON text."""
        return self._keypair.public_key_jwk

    @property
    def private_key_jwk(self) -> str:
        """The raw private key. Gated: requires ``allow_key_export=True``.

        The whole point of an AgentIdentity is that signing happens through it without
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
        if self._key_elsewhere:
            raise PermissionError(
                f"The private key of {self.did} is held elsewhere and never comes here, "
                f"so there is no {what} to hand out."
            )
        if not self._allow_key_export:
            raise PermissionError(
                f"Access to {what} is disabled for this AgentIdentity. The private key is "
                "meant to stay inside the AgentIdentity and sign on your behalf. If you "
                "really need the raw key, create the AgentIdentity with allow_key_export=True."
            )

    @property
    def signer(self) -> Signer:
        """The Signer behind this agent, for the functions that take one."""
        return self._signer

    # -- signing --------------------------------------------------------------

    @renamed(parent="parent_credential")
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
        post_quantum: bool = True,
    ) -> Dict[str, Any]:
        """Sign an intent as a Vouch Credential. Same return as
        :meth:`Signer.sign`: by default a proof set of two separate proofs,
        Ed25519 (eddsa-jcs-2022) and ML-DSA (mldsa44-jcs-2024, or
        mldsa65-jcs-2024 for an ML-DSA-65 key), plus SLH-DSA when the
        identity holds that key. ``post_quantum=False`` signs with the
        Ed25519 proof alone. An identity with no post-quantum key refuses
        unless ``post_quantum=False``. ``parent_credential`` is a grant or a grant chain
        (a list of grants, root first). Left out, it is the grant the
        environment variable ``VOUCH_GRANT`` names, when there is one. What
        comes back is checked as the tool helpers check it: a credential for
        this very intent, signed with this agent's key, valid now and never
        given before.

        An ``amount`` must be a number from 0 to 2**53 - 1, never True or
        False, as a grant that caps spending needs.
        """
        under = signer_grant(self._signer, self._under(parent_credential))
        merged = _merge_intent(
            intent, action=action, target=target, resource=resource, amount=amount
        )
        _check_amount_without_cap(merged, under)
        return under.sign(
            self._signer,
            merged,
            valid_seconds=valid_seconds,
            reputation_score=reputation_score,
            post_quantum=_bool_option(post_quantum, "post_quantum"),
        )

    def job_card(
        self,
        prompt: str,
        *,
        to: Union[str, "AgentIdentity"],
        tools: Sequence[Any] = (),
        target: str,
        limits: Optional[Any] = None,
        policy: Optional[Any] = None,
        approve: Optional[Callable[[str, Dict[str, Any]], bool]] = None,
        suggest: Optional[Callable[..., Any]] = None,
        contacts: Optional[Sequence[Any]] = None,
        ends_in: Optional[int] = None,
        workspace: Optional[str] = None,
        store: Any = None,
        vitals: Optional[str] = None,
        vitals_did: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Sign a job card for the agent ``to``, with this identity as the
        owner: one grant for a whole job, which the agent and every helper it
        makes work under, with one set of limits counted in one place.

        ``to`` is the agent itself when it is in this program, else its
        :attr:`agent_line` (what ``vouch whoami --keys`` prints there). The
        card then names the agent's post-quantum key, which a guard needs to
        check the agent's calls. A DID alone works too: each guard must then
        have the agent's ML-DSA key in its policy.

        The main way is to write the limits yourself, as ``limits``. The
        card's screen goes to ``approve(screen, body)``, and only True signs;
        with no ``approve``, a person at a terminal is asked. See
        :func:`vouch.job.job_card` for every option::

            store = MemoryJobStore()  # or FileJobStore(store_id, folder=..., create=True)
            card = owner.job_card(
                "Look up 20 customers and email Asha",
                to=agent, target="acme-dev", store=store,
                limits='''
                limited:
                  - crm_lookup: { different: customer_id, max: 20 }
                  - send_email: { max: 1, to: asha@acme.com }
                ''',
                approve=lambda screen, body: show_and_ask(screen),
            )
            guard = Guard(rules, job_store=store)

        Without ``limits``, give ``tools=`` and the prompt gives a draft card
        for you to check: word rules, no model, and it does not understand
        the prompt. It only ever narrows your own rules.

        Without ``store``, the counts go in a new folder under
        ``$VOUCH_DIR/jobs`` (default ``~/.vouch/jobs``), where ``vouch job``
        finds them. Pass the same store to the guard as ``job_store``.

        For guards on several servers, count the card at a vitals service:
        ``vitals="http://127.0.0.1:8088", vitals_did=vitals.did``. Each guard
        then counts with ``VitalsJobStore.of(vitals_url, card)``.

        Raises:
          ValueError: nobody said yes, or the card is not one the core takes.
        """
        from vouch.job import job_card

        return job_card(
            self._signer,
            prompt,
            to=to,
            tools=tools,
            target=target,
            limits=limits,
            policy=policy,
            approve=approve,
            suggest=suggest,
            contacts=contacts,
            ends_in=ends_in,
            workspace=workspace,
            store=store,
            vitals=vitals,
            vitals_did=vitals_did,
        )

    def sign_job_approval(
        self,
        card: Mapping[str, Any],
        request: Mapping[str, Any],
        *,
        seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Sign your yes, as the card's owner, to one request a job counter
        filed (``store.read()["requests"]``)::

            yes = owner.sign_job_approval(card, request)
            store.approve(request["n"], yes, card)

        A yes to a request a device filed on its own (it names its
        ``store``) names that store, so only that device may spend it, and it
        lasts until the card ends by default. Any other yes lasts 300 seconds
        by default and at most 900.

        Raises:
          ValueError: this identity is not the card's owner, or the request is
            not one the core takes.
        """
        from vouch.job import sign_approval

        return sign_approval(self._signer, card, request, seconds=seconds)

    def sign_job_stop(self, card: Mapping[str, Any]) -> Dict[str, Any]:
        """Sign your stop of a card, as its owner: a file every counter of
        that card honours (``store.stop(stop, card)``), for the card's whole
        window. It stops that card and no other.

        Raises:
          ValueError: this identity is not the card's owner.
        """
        from vouch.job import sign_stop

        return sign_stop(self._signer, card)

    def delegate(
        self,
        *,
        action: Union[str, Sequence[str]],
        target: Optional[str] = None,
        resource: Optional[str] = None,
        to: Union[None, str, "AgentIdentity"] = None,
        max_spend: Optional[Union[int, float]] = None,
        valid_seconds: Optional[int] = None,
        reputation_score: Optional[int] = None,
        parent_credential: Optional[ParentCredential] = None,
        post_quantum: bool = True,
    ) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
        """Issue a delegation grant from this agent (the principal side).

        The grant carries the Ed25519 proof and the ML-DSA proof by default,
        like :meth:`sign`; ``post_quantum=False`` signs it with Ed25519
        alone (a verifier then needs ``require_post_quantum=False``).

        Hand the returned grant to a delegatee and pass it as
        ``parent_credential=`` to its :meth:`sign` calls; the resource-narrowing
        rule (Specification §9.3) then constrains what it can sign.

        ``to`` is the agent the grant is for: its :attr:`agent_line` (what
        ``vouch whoami --keys`` prints there), or the agent itself when it is
        in this program. The grant then names its post-quantum key, and a
        server that trusts this owner takes the agent's calls with nothing
        more to set up. A DID alone works too: a server must then have the
        agent's ML-DSA key in its policy.

        ``max_spend`` caps what each action under the grant may spend. The
        delegatee then states it: ``sign(..., amount=50)``.

        To pass on part of a grant this agent holds, give that grant (or the
        grant chain it was handed) as ``parent_credential``. The result is a
        sub-grant that names its parent grant by digest; hand the delegatee
        ``vouch.grant_chain(parent_credential, sub_grant)``.

        When the environment variable ``VOUCH_GRANT`` names the grant this
        agent holds, leave ``parent_credential`` out: what comes back is then
        the whole chain (a list), ready to hand to the delegatee.

        ``action`` may be a list of actions. ``target`` and ``resource`` left
        out are the ones of the grant this agent holds, so a helper under a
        job card needs only ``to`` and ``action``::

            helper = AgentIdentity(persist=False)
            grant = agent.delegate(to=helper, action=["crm_lookup"])
        """
        under = signer_grant(self._signer, self._under(parent_credential))
        intent: Dict[str, Any] = {
            "action": _action_value(action),
            "target": _inherited(target, "target", under.parent),
            "resource": _inherited(resource, "resource", under.parent),
        }
        if to:
            from vouch.delegation.grants import delegatee_members

            intent.update(delegatee_members(to))
        if max_spend is not None:
            from vouch.autosign import check_amount

            intent["policy"] = {"maxSpend": check_amount(max_spend, "max_spend")}
        return under.grant(
            self._signer,
            intent,
            valid_seconds=valid_seconds,
            reputation_score=reputation_score,
            post_quantum=_bool_option(post_quantum, "post_quantum"),
        )

    def _under(self, parent_credential: Optional[ParentCredential]) -> Any:
        """The grant (chain) a call is signed under: the one given, else the
        chain this identity was made with (:meth:`helper`), else None (then
        ``VOUCH_GRANT``)."""
        return parent_credential if parent_credential is not None else self._held

    def _held_chain(self, parent_credential: Optional[ParentCredential]) -> List[Dict[str, Any]]:
        """The whole chain this identity works under, root first: the one
        given, the one it was made with, or the one ``VOUCH_GRANT`` names.

        Raises:
          ValueError: it holds none.
        """
        held = signer_grant(self._signer, self._under(parent_credential)).parent
        if held is None:
            raise ValueError(
                "this agent holds no job card. Give the card the owner signed for it once, as "
                "parent_credential=card, or run it under: vouch job"
            )
        if isinstance(held, Mapping):
            return [dict(held)]
        return [dict(g) for g in held]

    def helper(
        self,
        *,
        actions: Sequence[str],
        parent_credential: Optional[ParentCredential] = None,
        post_quantum: bool = True,
    ) -> "AgentIdentity":
        """Make a helper: a new identity, kept in memory, with a grant from
        this agent for ``actions`` under the job card this agent holds::

            helper = lead.helper(actions=["crm_lookup"])
            request = helper.sign_call("crm_lookup", customer_id="C1")

        The helper's calls count against the card's limits with the whole
        family's. It may do only what this agent may, and only the actions
        named; a helper may make helpers of its own the same way.

        The card is the one this agent was made with, or the one
        ``VOUCH_GRANT`` names (``vouch job`` sets it). In one program where you
        signed the card yourself, give it once: ``parent_credential=card``.
        This agent keeps it, so later calls need no ``parent_credential``.

        The helper has an Ed25519 key and an ML-DSA key. Its grant is signed
        with both of this agent's keys and names the helper's ML-DSA key, so no
        guard has to be told of it. ``post_quantum=False`` signs the grant
        with Ed25519 alone and names no second key. Only a guard with
        ``requirePostQuantum: false`` takes that helper's calls, and they are
        signed with ``post_quantum=False`` too.

        Raises:
          ValueError: this agent holds no job card, the actions are not ones
            it may hand on, or ``post_quantum`` is not True or False.
        """
        if isinstance(actions, str):
            raise ValueError('actions must be a list of tool names, such as ["crm_lookup"]')
        post_quantum = _bool_option(post_quantum, "post_quantum")
        chain = self._held_chain(parent_credential)
        root = chain[0].get("credentialSubject", {}).get("intent", {})
        if not isinstance(root.get("policy"), Mapping) or "job" not in root["policy"]:
            raise ValueError(
                "this agent holds no job card: the first grant of its chain is not one. "
                "A helper is made under a job card (vouch job, or owner.job_card(...))"
            )
        made = AgentIdentity(persist=False)
        from vouch.delegation.grants import grant_chain

        grant = self.delegate(
            to=made if post_quantum else made.did,
            action=list(actions),
            parent_credential=chain,
            post_quantum=post_quantum,
        )
        made._held = grant if isinstance(grant, list) else grant_chain(chain, grant)
        made._made_with_grant = True
        self._keep(chain, parent_credential)
        return made

    def _keep(self, chain: List[Dict[str, Any]], given: Optional[ParentCredential]) -> None:
        """Remember the card given once, so later calls need no
        ``parent_credential``. A chain this identity already holds is kept."""
        if given is not None and self._held is None:
            self._held = chain

    def sign_call(
        self,
        action: str,
        /,
        *,
        target: Optional[str] = None,
        parent_credential: Optional[ParentCredential] = None,
        post_quantum: bool = True,
        **arguments: Any,
    ) -> Dict[str, Any]:
        """Sign one tool call under the job card this agent holds::

            request = helper.sign_call("look_up_customer", customer_id="C1")
            decision = guard.check_call(request)

        The keyword arguments are the tool's arguments. ``target`` is the
        guard's target; left out, it is the card's. What comes back is the
        signed call, ``{"action", "arguments", "credential"}``: send it to the
        tool's server as it is, which checks it with
        :meth:`vouch.Guard.check_call` and then runs the tool with exactly
        these arguments. A tool argument may not be called ``target``,
        ``parent_credential``, ``post_quantum`` or ``credential``.

        The card is found as :meth:`helper` finds it. The call is signed
        with both keys, Ed25519 and ML-DSA. ``post_quantum=False`` signs with
        Ed25519 alone, which only a guard with ``requirePostQuantum: false``
        takes, and only for an agent whose ML-DSA key no grant names and no
        policy pins.

        Raises:
          ValueError: this agent holds no job card, the action is not on the
            card or not in this agent's grant, an argument has no JSON form,
            or ``post_quantum`` is not True or False.
        """
        from vouch.guard._resource import json_ready
        from vouch.job._rules import rule

        post_quantum = _bool_option(post_quantum, "post_quantum")
        chain = self._held_chain(parent_credential)
        given = json_ready(dict(arguments))
        try:
            made = rule(
                "job.callIntent", chain=chain, action=action, arguments=given, target=target
            )
        except ValueError as e:
            raise ValueError(f"cannot sign {action!r}: {e}") from None
        credential = self.sign(
            intent=made["intent"], parent_credential=chain, post_quantum=post_quantum
        )
        self._keep(chain, parent_credential)
        return {"action": action, "arguments": given, "credential": credential}

    # -- post-quantum ---------------------------------------------------------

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
        parent_credential: Optional[ParentCredential] = None,
        suites: Optional[Iterable[str]] = None,
    ) -> Dict[str, Any]:
        """Sign an intent as :meth:`sign` does, with a post-quantum proof set:
        the Ed25519 proof, and one more proof for each post-quantum key this
        identity holds (ML-DSA, SLH-DSA-SHA2-128s), or for the ones
        ``suites`` names. A verifier checks every proof, so the credential
        stays safe if one of the algorithms is broken. :meth:`sign` makes the
        same set by default; this call picks the proofs by name.

        It signs only with keys the identity holds, never with one made up
        for the call: nobody could check that one. An identity with none
        refuses and says to add one with :meth:`add_post_quantum_key`.

        Args:
          suites: the post-quantum proofs to make, by name: the ML-DSA
            suite of the key held (``["mldsa44-jcs-2024"]``, or
            ``["mldsa65-jcs-2024"]`` for an ML-DSA-65 key),
            ``["slhdsa128-jcs-2024"]`` or both. Default: one for each
            post-quantum key held.

        The other arguments are those of :meth:`sign`, and what comes back is
        checked the same way, every proof included.

        Raises:
          IdentityError: the identity holds no post-quantum key, or not the
            one ``suites`` names. It is a ValueError.
          ValueError: ``suites`` names something else; the key is held
            elsewhere; or what :meth:`sign` refuses.

        Example::

            from vouch import AgentIdentity

            agent = AgentIdentity(persist=False)
            credential = agent.sign_post_quantum(action="read", target="crm", resource="customers/1")
            print(len(credential["proof"]))  # 2
        """
        chosen = self._held_suites(suites)
        under = signer_grant(self._signer, self._under(parent_credential))
        merged = _merge_intent(
            intent, action=action, target=target, resource=resource, amount=amount
        )
        _check_amount_without_cap(merged, under)
        ours = under.sign(
            self._signer,
            merged,
            suites=chosen,
            valid_seconds=valid_seconds,
            reputation_score=reputation_score,
        )
        # Every proof asked for, once each: a set without one is a plain
        # credential, or a weaker one, and is not handed out as this.
        proofs = ours["proof"] if isinstance(ours["proof"], list) else [ours["proof"]]
        got = [p.get("cryptosuite") for p in proofs]
        if not all(isinstance(s, str) for s in got) or sorted(got) != sorted(
            ("eddsa-jcs-2022", *chosen)
        ):
            under.refuse(NoCredentialError(NOT_SIGNED))
        return ours

    def add_post_quantum_key(self, suite: str = _ML_DSA) -> str:
        """Give this identity a post-quantum key, and return its public key
        as a Multikey.

        ``suite`` is ``"mldsa44-jcs-2024"`` (ML-DSA-44, the default),
        ``"mldsa65-jcs-2024"`` (ML-DSA-65) or ``"slhdsa128-jcs-2024"``
        (SLH-DSA-SHA2-128s, a second one, added after the ML-DSA key). An
        identity holds one ML-DSA key, of one level. A key is never
        replaced: an identity that holds one for ``suite`` refuses.

        The key is saved where this identity is saved (its store), before it
        is used, so the next run signs with the same key. When the saved
        identity is no longer the one held here (another key, or other keys
        added or removed since), nothing is changed.

        Then make it known. For a did:web, publish it in the DID document,
        and from then on every credential carries its proof (:meth:`sign`
        adds it by default): verifiers that read the document refuse a
        credential without it. For a did:key, hand it to whoever verifies
        (``mldsa_public_key=`` or ``slhdsa128_public_key=``, or a pin in the
        policy file's ``trust.keys``). A grant names the keys its agent had
        when it was made, so have the grants this agent holds made again, with
        the new :attr:`agent_line`.

        Raises:
          ValueError: ``suite`` is not one of the three; the identity already
            holds that key (or another ML-DSA key), or holds no ML-DSA key
            yet for an SLH-DSA one; the key is held elsewhere.
          IdentityError: the saved identity is not the one held here, or
            cannot be read (locked, damaged).
          OSError: the store cannot be written.

        Example::

            from vouch import AgentIdentity

            agent = AgentIdentity(persist=False)
            public_multikey = agent.add_post_quantum_key("slhdsa128-jcs-2024")  # a second key, next to ML-DSA-44
            print(public_multikey)
        """
        if isinstance(suite, str) and suite == hybrid.CRYPTOSUITE_MLDSA87:
            raise ValueError(hybrid.REASON_SUITE_NOT_DEFINED)
        alg = _KEY_OF_SUITE.get(suite) if isinstance(suite, str) else None
        if alg is None:
            raise ValueError(f"suite is {_ML_DSA}, {_ML_DSA_65} or {_SLH_DSA}")
        if self._key_elsewhere:
            raise ValueError(_HELD_ELSEWHERE.format(did=self.did))
        with _making_key:
            if self._keypair.key_for(alg) is not None:
                raise ValueError(
                    f"{self.did} already holds an {alg} key. A key is never replaced, "
                    "because what was signed with it must still verify"
                )
            if alg != SLHDSA128 and self._keypair.key_for(MLDSA) is not None:
                raise ValueError(
                    f"{self.did} already holds an ML-DSA key. A key is never replaced, "
                    "because what was signed with it must still verify"
                )
            if alg == SLHDSA128 and self._keypair.key_for(MLDSA) is None:
                raise ValueError(
                    f"{self.did} holds no ML-DSA key yet. Add that one first: "
                    "agent.add_post_quantum_key()"
                )
            key = self._saved_with_new_key(suite)
            self._keypair.additional_keys.append(key)
            # A new signer, built from the identity as it is now, so it signs
            # with the new key and with no other.
            self._signer = self._signer_of(self._keypair, self._signer.default_expiry)
        if self.did.startswith("did:key:"):
            then = (
                "A did:key cannot publish it: hand this public key to whoever checks what it "
                "signs. The grants this agent already holds do not name the new key, so ask "
                "for each of them again, with the line vouch whoami --keys now prints"
            )
        else:
            then = (
                "Publish it in the DID document. From then on, verifiers that read "
                "the document refuse a credential without its proof"
            )
        logger.warning("Added an %s key (%s) to %s. %s.", alg, key.id, self.did, then)
        return key.public_key

    def _held_suites(self, suites: Optional[Iterable[str]]) -> Tuple[str, ...]:
        """The post-quantum proofs to sign with: those named, else one for
        each post-quantum key held. Each one needs its key held here.

        Raises:
          ValueError: a name is not a post-quantum suite, none is named, a
            name is given twice, its key is not held, or the key is held
            elsewhere.
        """
        if self._key_elsewhere:
            raise ValueError(_HELD_ELSEWHERE.format(did=self.did))
        held = [s for s in _SUITE_ORDER if self._keypair.key_for(_KEY_OF_SUITE[s])]
        if suites is None:
            named = held
        else:
            if isinstance(suites, (str, bytes, dict)):
                raise ValueError("suites is a list of cryptosuite names")
            try:
                named = list(suites)
            except TypeError:
                raise ValueError("suites is a list of cryptosuite names") from None
            if any(s == hybrid.CRYPTOSUITE_MLDSA87 for s in named):
                raise ValueError(hybrid.REASON_SUITE_NOT_DEFINED)
            if (
                not named
                or any(not isinstance(s, str) or s not in _KEY_OF_SUITE for s in named)
                or len(set(named)) != len(named)
                or sum(1 for s in named if s in _ML_DSA_SUITES) > 1
            ):
                raise ValueError(
                    f"suites names the post-quantum proofs: one ML-DSA suite ({_ML_DSA}, "
                    f"{_ML_DSA_65}), {_SLH_DSA}, or one of each"
                )
        missing = [s for s in named if s not in held]
        if not named or missing:
            raise IdentityError(
                _no_post_quantum_key(
                    self.did,
                    self._store,
                    # Named when it holds another post-quantum key.
                    suite=missing[0] if missing and held else None,
                )
            )
        return tuple(s for s in _SUITE_ORDER if s in named)

    def _saved_with_new_key(self, suite: str) -> Any:
        """A new key for ``suite``, saved first where this identity is saved.

        The saved identity must be the one held here: the same DID, the same
        Ed25519 key and the same further keys. Otherwise nothing is written.

        Raises:
          IdentityError: the saved identity is another one, or changed.
        """
        from vouch.keys.store import EncryptedFileKeyStore

        alg = _KEY_OF_SUITE[suite]
        is_mldsa = alg != SLHDSA128

        def new_key() -> Any:
            return new_post_quantum_key(suite) if is_mldsa else new_slhdsa128_key()

        store = self._store
        if store is None:
            return new_key()
        saved = store.load(self.did)
        self._check_saved_is_mine(saved)
        if isinstance(store, EncryptedFileKeyStore):
            # Under the identity file's lock, with the same rules as
            # `vouch init --add-post-quantum-key`. Two programs that add the
            # same key at once end up with the same one.
            manager, password = store._manager, store._password
            if is_mldsa:
                saved = manager.ensure_post_quantum_key(self.did, password, suite=suite)
            else:
                saved = manager.ensure_slhdsa128_key(self.did, password)
            self._check_saved_is_mine(saved, also=alg)
            key = saved.key_for(alg)
            if key is None:  # pragma: no cover - ensure_* saves one or raises
                raise IdentityError(f"the saved identity for {self.did} holds no {alg} key")
            return key
        key = new_key()
        if saved is not self._keypair:
            saved = dataclasses.replace(
                saved,
                additional_keys=[*saved.additional_keys, key],
                other_keys=list(saved.other_keys),
            )
            store.save(saved)
        return key

    def _check_saved_is_mine(self, saved: Any, also: Optional[str] = None) -> None:
        """Refuse a saved identity that is not the one held here: another
        DID, another Ed25519 key, or other further keys (``also``: one more
        key, for that algorithm, may be there).

        Raises:
          IdentityError: it is another one, or it changed.
        """

        def rows(pair: Any) -> Set[Tuple[str, str, str]]:
            return {(k.id, k.alg, k.public_key) for k in pair.additional_keys if k.alg != also}

        if (
            not isinstance(saved, KeyPair)
            or saved.did != self.did
            or _jwk_x(saved.public_key_jwk) != _jwk_x(self._keypair.public_key_jwk)
            or rows(saved) != rows(self._keypair)
        ):
            raise IdentityError(
                f"the identity saved for {self.did} is not the one held here: it has "
                "another key, or keys were added or removed since it was opened. Nothing "
                "was changed. Open it again with AgentIdentity.from_store"
            )

    # -- heartbeats -----------------------------------------------------------

    def heartbeat(
        self, to: Any = None, *, retry: bool = False, post_quantum: Optional[bool] = None
    ) -> Dict[str, Any]:
        """Make and sign this agent's next heartbeat, for a vitals service to check.

        A heartbeat tells a vitals service "I am still here". The vitals service answers
        with a live pass, which a guard asks for before it lets a call
        through::

            vitals = Vitals(vitals_identity, agent_keys=[agent])
            live_pass = vitals.check(agent.heartbeat(to=vitals.did))

        It is signed with both of this agent's keys, Ed25519 and ML-DSA. The
        vitals service checks the second signature with the ML-DSA key it was
        given for this agent (``vouch whoami --mldsa-key`` prints it).

        The agent keeps its heartbeat session between calls, so each
        heartbeat follows the one before it. There is one session per agent:
        name every vitals service in the first call (``to=[did_a, did_b]``). A later
        call may leave ``to`` out. To move to another vitals service, call
        :meth:`stop_heartbeats` first.

        For anything that runs longer than a test, use
        :meth:`start_heartbeats`: it sends on a timer and also handles a lost
        answer, a lapsed session and a restart.

        Args:
          to: the vitals service's DID, the :class:`~vouch.heartbeat.vitals.Vitals`,
            or a list of them. Needed on the first call.
          retry: send the last heartbeat again, signed with a later time, when
            the send failed or the answer was lost.
          post_quantum: False signs this session's heartbeats with the Ed25519
            key alone, for a vitals service on an older version. Said once, on
            the call that opens the session.

        Returns:
          The signed heartbeat, as the dict that goes on the wire.

        Raises:
          HeartbeatError: ``to`` names this agent itself, or other vitals services
            than the session's, or the heartbeats run on a timer.
        """
        from vouch.heartbeat import _beats as beats

        return beats.heartbeat(self, to, retry, post_quantum)

    def start_heartbeats(
        self,
        to: Any,
        *,
        every: float = 60,
        on_problem: Optional[Callable[[Exception], Any]] = None,
        vitals_did: Any = None,
        card: Any = None,
        vitals_keys: Optional[Mapping[str, str]] = None,
        post_quantum: Optional[bool] = None,
    ) -> None:
        """Keep sending heartbeats on a timer, until :meth:`stop_heartbeats`.

        The latest live pass is in :attr:`live_pass`; send it with each
        call. The timer runs on a thread of its own, so this works the same
        in a plain program and in an asyncio one. It resends after a lost
        answer, opens a new session after a lapse, and reports a second copy
        of the key (``HeartbeatScheduler`` does all of this).

        Args:
          to: a vitals service's address (``https://...``, the ``vouch vitals``
            service), a :class:`~vouch.heartbeat.vitals.Vitals` in this
            program, or a list of them.
          every: seconds between heartbeats; the same as the vitals service's.
          on_problem: called with each problem the timer meets (a refused
            heartbeat, a vitals service out of reach). By default it is logged.
          vitals_did: for an address in ``to``, the vitals service's DID (the
            did:key ``vouch vitals`` prints when it starts), or one per
            address. The service is never asked who it is: something on the
            way could name its own key.
          card: instead of ``vitals_did``, a job card that names its vitals
            service (``countedAt.vitals``). Left out, it is the card this
            identity holds (from :meth:`helper`, or the one given once),
            when that card names one.
          vitals_keys: the ML-DSA key of each vitals service at an address,
            ``{DID: "u..."}`` (``vouch whoami --mldsa-key`` prints it there).
            It checks the second signature of what the service signs for this
            agent, such as its note that a job is paused. Without it the note
            does not count, and this agent keeps to its own timer. A card that
            names the key beside its vitals service (``countedAt.vitalsKeys``,
            made with ``vitals_did="DID=KEY"``) gives it too.
          post_quantum: False signs the heartbeats, and the session proofs of
            calls, with the Ed25519 key alone, for a vitals service or a guard
            on an older version.

        Raises:
          HeartbeatError: the timer already runs, ``to`` cannot be used, or an
            address in ``to`` has no DID from ``vitals_did`` or ``card``.
        """
        from vouch.heartbeat import _beats as beats

        if card is None and vitals_did is None and self._held:
            from vouch.job._rules import job_of

            counted = (job_of(dict(self._held[0])) or {}).get("countedAt") or {}
            if counted.get("vitals"):
                card = self._held[0]
        keys = None if vitals_keys is None else dict(vitals_keys)
        beats.start(self, to, every, on_problem, vitals_did, card, keys, post_quantum)

    def stop_heartbeats(self) -> None:
        """Stop the heartbeats and end the session. It waits for the send in
        flight. The next heartbeat starts a new session that follows this
        one. Calling it when nothing runs does nothing."""
        from vouch.heartbeat import _beats as beats

        beats.stop(self)

    @property
    def live_pass(self) -> Optional[Dict[str, Any]]:
        """The latest live pass from :meth:`start_heartbeats`, or None when
        there is none or it has run out. Send it with each call:
        ``Call(..., live_pass=agent.live_pass)``, the ``Vouch-Live-Pass``
        header, or the MCP ``_meta`` key ``com.vouch-protocol/live-pass``."""
        from vouch.heartbeat import _beats as beats

        return beats.live_pass(self)

    @property
    def job_pass(self) -> Optional[Dict[str, Any]]:
        """The job pass for the card given to :meth:`start_heartbeats`, when
        that card is counted at a vitals service (``countedAt.vitals``), or
        None. It is asked for when there is none or it has less than 10
        seconds left, so each read may wait for the vitals service. A job
        pass names this agent's session key, which lives in memory only, and
        lasts 30 seconds at most. Send it with each call under the card in
        place of :attr:`live_pass`, together with :meth:`session_proof`::

            Call(..., live_pass=agent.job_pass,
                 session_proof=agent.session_proof(credential))
        """
        from vouch.heartbeat import _beats as beats

        return beats.job_pass(self)

    def session_proof(self, credential: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """The session proof of a signed call ``credential``: a proof by this
        agent's session key, which a call under a card counted at a vitals
        service needs beside its job pass (:attr:`job_pass`). Send it as
        ``Call(session_proof=...)``, the ``Vouch-Session-Proof`` header, or
        the MCP ``_meta`` key ``com.vouch-protocol/session-proof``. A signed
        call from :meth:`sign_call` may be given whole::

            guard.check_call(request, live_pass=agent.job_pass,
                             session_proof=agent.session_proof(request))

        None before :meth:`start_heartbeats`."""
        from vouch.heartbeat import _beats as beats

        if isinstance(credential, Mapping) and set(credential) == {
            "action",
            "arguments",
            "credential",
        }:
            credential = credential["credential"]
        return beats.session_proof(self, credential)

    @property
    def heartbeat_session(self) -> Any:
        """The :class:`~vouch.heartbeat.session.HeartbeatSession` under
        :meth:`heartbeat`, for ``record_action`` and other advanced use, or
        None before the first heartbeat."""
        from vouch.heartbeat import _beats as beats

        return beats.session_of(self)

    # -- verification ---------------------------------------------------------

    @renamed(trusted_roots="trusted_root")
    def verify(
        self,
        credential: Any,
        *,
        public_key: Optional[Any] = None,
        allow_did_resolution: bool = True,
        mldsa_public_key: Optional[Union[bytes, str]] = None,
        slhdsa128_public_key: Optional[Union[bytes, str]] = None,
        require_post_quantum: bool = True,
        require_suites: Optional[Iterable[str]] = None,
        trusted_root: Optional[Any] = None,
    ) -> Tuple[bool, Optional[CredentialPassport]]:
        """Verify a credential.

        A credential that carries a delegation chain needs to know who you
        trust to start it: ``trusted_root``, which is one DID, a list of
        DIDs, or a ``{did: key}`` map (from the policy's ``trust.roots``,
        say). An empty list trusts nobody.

        If it was issued by this agent (issuer matches :attr:`did`), it is
        verified offline against this agent's own public key, and a
        post-quantum proof it carries against the post-quantum key this agent
        holds. Otherwise the issuer key is resolved by DID (``did:web`` /
        ``did:key`` / trusted roots), exactly like :func:`vouch.verify`. A
        grant in its chain that this agent issued has its post-quantum proofs
        checked against the keys this agent holds. An explicit ``public_key``
        always overrides and forces offline verification.

        Post-quantum by default: a credential, or a grant above it, with the
        Ed25519 proof alone is refused. ``require_post_quantum=False`` accepts
        one, unless the issuer's ML-DSA key is known (given here, held by
        this agent, looked up, or published in its DID document): a known key
        always requires its proof. A post-quantum proof the credential carries
        is checked with its key, and refused when no key is known. A
        did:key names only its Ed25519 key, so pass a did:key issuer's
        ML-DSA key here (``mldsa_public_key=``) or pin it in the policy file.

        Args:
          mldsa_public_key: the issuer's ML-DSA public key (raw bytes or
            a "u" Multikey). For this agent's own credentials, the one it holds
            is used when none is given.
          slhdsa128_public_key: the same, for SLH-DSA-SHA2-128s.
          require_post_quantum: refuse a credential, or a grant above it,
            without a post-quantum proof (default True).
          require_suites: the proofs the credential must carry, by name
            (``eddsa-jcs-2022``, ``mldsa44-jcs-2024``, ``mldsa65-jcs-2024``,
            ``slhdsa128-jcs-2024``).
        """
        given: Dict[str, Any] = {
            name: key
            for name, key in (
                ("mldsa_public_key", mldsa_public_key),
                ("slhdsa128_public_key", slhdsa128_public_key),
            )
            if key is not None
        }
        required = {"require_post_quantum": require_post_quantum, "require_suites": require_suites}
        try:
            if public_key is None and _issuer_of(credential) == self.did:
                return Verifier.verify(
                    credential,
                    public_key=self.public_key_jwk,
                    allow_did_resolution=allow_did_resolution,
                    trusted_root=trusted_root,
                    **{**self._own_keys_for(credential), **given},
                    **required,
                )
            return verify(
                credential,
                public_key=public_key,
                allow_did_resolution=allow_did_resolution,
                trusted_root=trusted_root,
                **(self._own_grant_keys(credential) if public_key is None else {}),
                **given,
                **required,
            )
        except MissingMLDSAKeyError:
            return VerifyOutcome(False, None, "no ML-DSA key to check the post-quantum proof with")

    def _own_keys_for(self, credential: Any) -> Dict[str, bytes]:
        """This agent's own post-quantum public keys. Each is known, so its
        proof is required: a credential of its own with the Ed25519 proof
        alone is refused, even with ``require_post_quantum=False``."""
        return self._own_keys_carried(set(_KEY_OF_SUITE))

    def _own_grant_keys(self, credential: Any) -> Dict[str, Callable[[str], Optional[bytes]]]:
        """Look-ups that give this agent's own post-quantum public keys for
        the grants in the credential's chain that this agent issued. So a
        root checks work done under its own grant with the keys it holds, and
        a grant of its own cut down to the Ed25519 proof is refused."""
        try:
            cred = _parsed(credential)
        except (ValueError, TypeError, RecursionError):
            return {}
        subject = cred.get("credentialSubject") if isinstance(cred, dict) else None
        chain = subject.get("delegationChain") if isinstance(subject, dict) else None
        if not isinstance(chain, list):
            return {}
        mine = [
            link.get("parentCredential")
            for link in chain
            if isinstance(link, dict) and _issuer_of(link.get("parentCredential")) == self.did
        ]
        if not mine:
            return {}
        did = self.did

        def answer(key: bytes) -> Callable[[str], Optional[bytes]]:
            return lambda asked: key if asked == did else None

        return {
            name.replace("_public_key", "_key_resolver"): answer(key)
            for name, key in self._own_keys_carried(set(_KEY_OF_SUITE)).items()
        }

    def _own_keys_carried(self, carried: Set[str]) -> Dict[str, bytes]:
        """This agent's own post-quantum public keys, for the suites named in
        ``carried``."""
        held: Dict[str, Optional[Tuple[bytes, bytes]]] = {}
        if carried & set(hybrid.MLDSA_LEVEL_OF_SUITE):
            held["mldsa_public_key"] = self._keypair.mldsa_keypair()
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
        post_quantum: Optional[bool] = None,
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
        seconds, sent in the call's ``_meta``. Each credential carries both
        proofs, Ed25519 and ML-DSA; ``post_quantum=False`` signs with the
        Ed25519 key alone. A tool argument named ``target``,
        ``parent_credential`` or ``post_quantum`` goes in the dict.

        An agent that holds a grant signs under it. For a :meth:`helper`, the
        call is signed under its job card as :meth:`sign_call` signs one: for
        the hash of its arguments, with the Ed25519 proof alone unless you
        pass ``post_quantum=True``. A lead's call under its card carries both
        proofs. Under a card that a vitals service counts,
        the agent's job pass and session proof go with the call.

        Returns what ``session.call_tool`` returns; a refusal by the server
        comes back the same way, as an error result.

        Raises:
          vouch.exceptions.CallNotSent: the call was not sent, because the
            server says nothing clear about what to sign for the tool, the
            arguments do not fit it, or the call is outside the grant. Or a
            later round was not sent, because the server asked for more
            rounds than one call may take.

        Example::

            from vouch import AgentIdentity

            async def read_one(session):
                agent = AgentIdentity(persist=False)
                return await agent.call(session, "read_customer", id=1, target="crm")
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
            post_quantum=post_quantum,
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
        a sealed file in the keystore (``~/.vouch/keys``), locked with
        ``password`` when one is given, else with a lock the OS vault keeps.

        Raises:
          ValueError: the key is held elsewhere (:meth:`from_backend`), so
            there is nothing here to save.
        """
        if self._key_elsewhere:
            raise ValueError(
                f"the key of {self.did} is held elsewhere, so there is nothing here to save"
            )
        from vouch.keys.store import EncryptedFileKeyStore

        if store is None:
            store = EncryptedFileKeyStore(key_dir=key_dir, password=password)
        location = store.save(self._keypair)
        self._store = store
        logger.info("vouch.AgentIdentity saved identity %s to %s.", self.did, location)
        return location

    def __repr__(self) -> str:
        return f"AgentIdentity(did={self.did!r})"


def _bool_option(value: Any, name: str) -> bool:
    """A True or False option, refused when it is anything else.

    Raises:
      ValueError: ``value`` is not True or False.
    """
    if value is not True and value is not False:
        raise ValueError(f"{name} is True or False")
    return value


_minted_lock = threading.Lock()
_minted_count = 0


def _minted_in_memory(did: str, is_did_key: bool) -> None:
    """Say once that identities made with ``persist=False`` are not saved,
    and count the rest: a lead with 20 helpers prints one line, and one
    summary when the program ends. The logger at DEBUG lists each one."""
    import atexit

    global _minted_count
    with _minted_lock:
        _minted_count += 1
        first = _minted_count == 1
    if first:
        logger.warning(
            "AgentIdentity minted identity %s (%sin memory only, not persisted). It is lost "
            "when this process exits; call agent.save(...) or set a store/password to keep "
            "it. More identities made in memory are counted, not listed (set the vouch "
            "logger to DEBUG to list each).",
            did,
            "did:key, " if is_did_key else "",
        )
        atexit.register(_say_minted)
    else:
        logger.debug("AgentIdentity minted identity %s (in memory only)", did)


def _say_minted() -> None:
    """The one summary line at exit, when more than one was made."""
    if _minted_count > 1:
        logger.warning(
            "AgentIdentity: %d identities made in memory only in this run; none were saved.",
            _minted_count,
        )


def _action_value(action: Union[str, Sequence[str]]) -> Union[str, List[str]]:
    """One action, or a list of actions (sorted, each once)."""
    if isinstance(action, str):
        return action
    actions = list(action)
    if not actions or not all(isinstance(a, str) and a for a in actions):
        raise ValueError("action must be an action name, or a list of action names")
    return sorted(set(actions))


def _inherited(value: Optional[str], name: str, parent: Any) -> str:
    """``value``, else the same field of the grant held (``parent``)."""
    if value is not None:
        return value
    from vouch.autosign import _parent_intent

    held = _parent_intent(parent).get(name)
    if isinstance(held, str) and held:
        return held
    raise ValueError(
        f"give {name}=, or delegate under a grant you hold (parent_credential= or "
        f"VOUCH_GRANT), whose {name} is used"
    )


def _check_amount_without_cap(intent: Dict[str, Any], under: Any) -> None:
    """Refuse an amount no spending cap could hold: not a number, below 0,
    above 2**53 - 1, or True or False. Under a grant that caps spending, the
    grant's own rules refuse it, in their own words.

    Raises:
      ValueError: the amount is not one a cap could hold.
    """
    from vouch.autosign import check_amount, granted_max_spend

    if "amount" in intent and granted_max_spend(under.parent) is None:
        try:
            check_amount(intent["amount"])
        except ValueError as e:
            under.refuse(e)


def _no_post_quantum_key(did: str, store: Optional[KeyStore], suite: Optional[str] = None) -> str:
    """Why an identity cannot sign post-quantum, and what to do. Both ways to
    sign post-quantum (sign_post_quantum and signer.sign_post_quantum) give these
    words. ``suite`` names the one key missing, when only that one is."""
    what, call = "post-quantum", "agent.add_post_quantum_key()"
    if suite == _SLH_DSA:
        what, call = SLHDSA128, f'agent.add_post_quantum_key("{_SLH_DSA}")'
    elif suite in _ML_DSA_SUITES:
        what = _KEY_OF_SUITE[suite]
    new = "A new identity made with AgentIdentity() holds one from the start"
    if store is None:
        add = (
            f"Add one with {call}, then save the identity with agent.save() so the "
            "next run has the same key."
        )
    else:
        add = f"Add one with {call}: it is saved where the identity is saved."
    return (
        f"{did} holds no {what} key, so it cannot sign with one. {add} {new}. Or sign with "
        "post_quantum=False."
    )


def _parsed(credential: Any) -> Any:
    """A credential given as JSON text or bytes, read; any other value as it is.

    Raises:
      ValueError: the text is not UTF-8 JSON.
    """
    if isinstance(credential, (bytes, bytearray)):
        credential = bytes(credential).decode("utf-8")
    return json.loads(credential) if isinstance(credential, str) else credential


def _issuer_of(credential: Any) -> Optional[str]:
    """Best-effort extraction of the issuer DID from a credential dict/JSON."""
    try:
        cred = _parsed(credential)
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
        cred = _parsed(credential)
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


__all__ = ["AgentIdentity"]
