"""The job card rules of the Rust core, as Python calls.

Every decision about a job card is made by the core (``job_rules``): reading
a card, the call resource, the guard's job step, the counter's take and the
words of a refusal. This module only turns Python values into its requests.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set

from vouch import _corecall

#: What every job resource starts with.
RESOURCE_PREFIX = "job:"
#: The argument name a guard adapter uses for the credential; never part of a
#: call's arguments.
CREDENTIAL_ARG = "credential"


def rule(name: str, **request: Any) -> Any:
    """Run the core's job rule ``name`` (such as ``job.check``) on
    ``request`` and return its answer.

    Raises:
      ValueError: the core refused the request, with its reason.
    """
    try:
        return _corecall.call_secret("job_rules", {"fn": name, **request})
    except _corecall.CoreError as e:
        raise ValueError(_corecall.message(e)) from None


def now_text(moment: Optional[datetime] = None) -> str:
    """A protocol time (``YYYY-MM-DDTHH:MM:SSZ``) for now or ``moment``."""
    when = moment if moment is not None else datetime.now(timezone.utc)
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_ids() -> Dict[str, str]:
    """A fresh ``cardId`` and ``storeId``, 16 random bytes each."""
    return rule("job.newIds")


def card_id_of(resource: Any) -> Optional[str]:
    """The card id in a job resource (``job:<card id>`` or
    ``job:<card id>/sha256:<hex>``), else None."""
    if not isinstance(resource, str) or not resource.startswith(RESOURCE_PREFIX):
        return None
    card_id = resource[len(RESOURCE_PREFIX) :].split("/", 1)[0]
    return card_id or None


def call_resource(card_id: str, arguments: Mapping[str, Any]) -> str:
    """The resource a call under a card signs: ``job:<card id>/sha256:<hex>``,
    the hex being SHA-256 of the JCS of the call's arguments.

    Raises:
      ValueError: the arguments hold the reserved name ``credential``, a whole
        number past 64 bits, or something with no JSON form.
    """
    from vouch.guard._resource import json_ready

    return rule("job.callResource", cardId=card_id, arguments=json_ready(dict(arguments)))[
        "resource"
    ]


def issue(
    body: Mapping[str, Any],
    *,
    card_id: str,
    store_id: str,
    now: str,
    owner_did: str,
    agent: Any,
    target: str,
    mldsa_public_key: Optional[str] = None,
) -> Dict[str, Any]:
    """The intent the owner signs for a card body, and its window:
    ``{intent, validFrom, validUntil, validSeconds}``. With
    ``mldsa_public_key`` (the owner's ML-DSA key, as a Multikey) the card
    names that key, and the owner signs it with both proofs. ``agent`` is an
    AgentIdentity, its line or its DID; the card names the post-quantum keys
    the first two tell."""
    from vouch.delegation.grants import delegatee_members

    whom = delegatee_members(agent)
    extra: Dict[str, Any] = {}
    if mldsa_public_key is not None:
        extra["mldsaPublicKey"] = mldsa_public_key
    issued = rule(
        "job.issue",
        body=dict(body),
        cardId=card_id,
        storeId=store_id,
        nowIso=now,
        ownerDid=owner_did,
        agentDid=whom["delegatee"],
        target=target,
        **extra,
    )
    issued["intent"].update(whom)
    return issued


def owner_mldsa(owner: Any) -> Optional[str]:
    """The owner's ML-DSA public key as a Multikey, when the owner holds
    one it keeps (the same key on every run, so its yes and its stop can be
    signed later), else None. A key held elsewhere signs Ed25519 alone."""
    signer = getattr(owner, "_signer", owner)
    if getattr(signer, "_raw_priv", None) is None:
        return None
    held = getattr(signer, "has_saved_mldsa_key", None)
    if held is None or not held():
        return None
    return signer.public_key_mldsa_multikey()


def check(
    credential: Mapping[str, Any],
    *,
    action: str,
    target: str,
    resource: str,
    arguments: Optional[Mapping[str, Any]],
    store_id: Optional[str],
    chain: Optional[Sequence[Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """The guard's job step for a verified credential (see the core's
    ``job.check``)."""
    from vouch.guard._resource import json_ready

    request: Dict[str, Any] = {
        "credential": dict(credential),
        "call": {
            "action": action,
            "target": target,
            "resource": resource,
            "arguments": json_ready(dict(arguments or {})),
        },
        "storeId": store_id,
    }
    if chain is not None:
        request["chain"] = [dict(g) for g in chain]
    return rule("job.check", **request)


def guard_step(
    credential: Mapping[str, Any],
    *,
    action: str,
    target: str,
    resource: str,
    arguments: Optional[Mapping[str, Any]],
    store_id: Optional[str],
    consume: bool,
    done: Mapping[str, Any],
    pinned_owners: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """The guard's next job step for a verified credential (see the core's
    ``job.guard``): ``mark``, ``late``, ``take`` or ``done``. The core keeps
    the order; the guard only does what it is told and says what it did.
    ``pinned_owners`` (for ``credential.requirePostQuantumJobCards``) maps
    each DID pinned with an ML-DSA key to that key: a card whose owner is
    not one of them, or that names another key, is refused."""
    from vouch.guard._resource import json_ready

    extra: Dict[str, Any] = {}
    if pinned_owners is not None:
        extra["pinnedOwners"] = dict(pinned_owners)
    return rule(
        "job.guard",
        credential=dict(credential),
        call={
            "action": action,
            "target": target,
            "resource": resource,
            "arguments": json_ready(dict(arguments or {})),
        },
        storeId=store_id,
        consume=consume,
        done=dict(done),
        **extra,
    )


def job_of(grant: Any) -> Optional[Dict[str, Any]]:
    """``policy.job`` of a grant, when it is a card."""
    if not isinstance(grant, Mapping):
        return None
    intent = (grant.get("credentialSubject") or {}).get("intent")
    policy = intent.get("policy") if isinstance(intent, Mapping) else None
    job = policy.get("job") if isinstance(policy, Mapping) else None
    return job if isinstance(job, dict) else None


def arguments_named(card: Any, action: str) -> Set[str]:
    """The arguments the card's lines for ``action`` go by: the ones they
    rule on, count or add up."""
    out: Set[str] = set()
    for line in (job_of(card) or {}).get("lines") or ():
        if line.get("action") == action:
            out.update(line.get("where") or ())
            out.update(n for n in (line.get("different"),) if n is not None)
            out.update(n for n in ((line.get("total") or {}).get("argument"),) if n is not None)
    return out


def issue_card(
    owner: Any,
    agent: Any,
    body: Mapping[str, Any],
    *,
    store_id: str,
    target: str,
    card_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Sign a job card for ``agent`` with ``owner`` (an ``AgentIdentity`` or a
    ``Signer``). ``agent`` is the agent's ``AgentIdentity`` or its line, whose
    post-quantum key the card then names, or its DID alone. ``body`` is
    ``{title, endsIn, lines}``; the core numbers the lines and sorts the
    actions, so the same body gives the same card.

    The owner signs the card as a root grant: never sign one under a grant
    you hold. The signer refuses a card below the first grant of a chain.

    An owner that holds an ML-DSA key signs the card with two proofs,
    Ed25519 and ML-DSA, and the card names that key, so every yes and stop
    for it carries both proofs too.

    Raises:
      ValueError: the body is not a card the core reads, or the owner and the
        agent are one identity.
    """
    signer = getattr(owner, "_signer", owner)
    owner_did = signer.get_did()
    mldsa = owner_mldsa(signer)
    issued = issue(
        body,
        card_id=card_id or new_ids()["cardId"],
        store_id=store_id,
        now=now_text(),
        owner_did=owner_did,
        agent=agent,
        target=target,
        mldsa_public_key=mldsa,
    )
    from vouch._operator_grant import NO_GRANT

    # An owner with an ML-DSA key signs the card with two proofs, Ed25519
    # then ML-DSA (of its key's own level), and the card names the key. No
    # other key it holds adds a proof.
    suites = None if mldsa is None else [signer._mldsa_suite()]
    made = NO_GRANT.grant(
        signer, issued["intent"], valid_seconds=issued["validSeconds"], suites=suites
    )
    return made if isinstance(made, dict) else made[-1]


def jobs_folder() -> str:
    """Where job counters live: ``$VOUCH_DIR/jobs`` (default ``~/.vouch/jobs``),
    read each time, so a test's ``VOUCH_DIR`` counts."""
    base = (os.environ.get("VOUCH_DIR") or "").strip() or "~/.vouch"
    return os.path.join(os.path.expanduser(base), "jobs")


__all__: List[str] = [
    "RESOURCE_PREFIX",
    "issue_card",
    "call_resource",
    "card_id_of",
    "check",
    "guard_step",
    "issue",
    "job_of",
    "jobs_folder",
    "new_ids",
    "now_text",
    "rule",
]


def pass_context(credential: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """What the guard's session step needs of a call under a card counted at
    a vitals service: ``{vitals, cardDigest, cardUntil}``. None for any other
    call (see the core's ``job.passContext``)."""
    return rule("job.passContext", credential=dict(credential))["job"]


def vitals_keys(
    card: Mapping[str, Any],
    *,
    owner_mldsa: Optional[str] = None,
    given: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """The post-quantum keys of the vitals service that ``card`` is counted at.

    Give it a job card that you have verified. A key you give stands first. A
    key the card names counts only when its owner signed the card with an
    ML-DSA key you already had. Take no key for the service from anywhere
    else: not from a pass, not from its own answers.

    Args:
      card: the verified job card.
      owner_mldsa: the ML-DSA key you have for the card's owner, as a Multikey.
      given: the keys you have for the service itself: ``mldsa``,
        ``slhdsa128`` or both, as Multikeys.

    Returns:
      ``{"vitals", "keys", "namedBy"}``: the service's DID (None for a card
      counted elsewhere), its keys (None when nobody named any), and the
      card's owner when one of the keys comes from the card alone. Or ``{"problem":
      "job_vitals_key_mismatch"}`` when the card names another key than the
      one you gave: refuse the call.
    """
    return rule(
        "job.vitalsKeys",
        card=dict(card),
        ownerMldsaPublicKey=owner_mldsa,
        given=None if given is None else dict(given),
    )


def session_proof(
    call: Mapping[str, Any],
    session_seed: bytes,
    created: str,
    *,
    mldsa_keypair: Any = None,
    post_quantum: bool = True,
) -> Any:
    """The session proof of ``call``, the signed call credential, by the
    session key with this 32-byte Ed25519 seed and the session's ML-DSA key
    (``mldsa_keypair``), made at ``created`` (a protocol time): a list of two
    proofs. With ``post_quantum=False`` it is the Ed25519 proof alone. It travels beside the call: as
    ``_meta["com.vouch-protocol/session-proof"]`` in MCP and as the
    ``Vouch-Session-Proof`` header in HTTP.

    Raises:
      ValueError: the seed is not 32 bytes, the call is not an object, or
        there is no ML-DSA key and ``post_quantum`` is not False.
    """
    if not isinstance(session_seed, (bytes, bytearray)) or len(session_seed) != 32:
        raise ValueError("the session seed must be 32 bytes")
    return rule(
        "job.sessionProofBuild",
        call=dict(call),
        sessionSeed=bytes(session_seed).hex(),
        created=created,
        postQuantum=post_quantum,
        **_mldsa_members(mldsa_keypair),
    )["sessionProof"]


def _mldsa_members(keypair: Any) -> Dict[str, str]:
    """An ML-DSA key pair (public key, secret key) as the core's rules take
    it."""
    if keypair is None:
        return {}
    from vouch.crypto._proofcore import b64

    public, secret = keypair
    return {"mldsaPublicKey": b64(public), "mldsaSecretKey": b64(secret)}


def signer_members(signer: Any) -> Dict[str, str]:
    """``signer``'s ML-DSA key pair, as the core's rules take it."""
    signer._ensure_mldsa_keypair()
    return _mldsa_members((signer._mldsa_public, signer._mldsa_secret))


def session_key(session_seed: bytes) -> str:
    """The session key (an Ed25519 Multikey) of a 32-byte session seed."""
    if not isinstance(session_seed, (bytes, bytearray)) or len(session_seed) != 32:
        raise ValueError("the session seed must be 32 bytes")
    return rule(
        "job.sessionProofBuild",
        call={},
        sessionSeed=bytes(session_seed).hex(),
        created="1970-01-01T00:00:00Z",
        postQuantum=False,
    )["sessionKey"]


def session_proof_problem(
    proof: Any,
    call: Mapping[str, Any],
    session_key_text: str,
    now: str,
    *,
    session_mldsa_key: Optional[str] = None,
    require_post_quantum: bool = True,
) -> Optional[str]:
    """Why ``proof`` is not the session's proof of ``call`` at ``now``, or None
    when it holds. ``session_mldsa_key`` is the ``sessionMldsaKey`` of the
    verified pass. ``require_post_quantum=False`` checks the Ed25519 proof
    alone."""
    return rule(
        "job.sessionProofVerify",
        sessionProof=proof,
        call=dict(call),
        sessionKey=session_key_text,
        sessionMldsaKey=session_mldsa_key,
        requirePostQuantum=require_post_quantum,
        now=now,
    )["problem"]
