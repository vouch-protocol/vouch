"""
Zero-prompt, deterministic signing for agent tool calls.

Historically every Vouch framework integration shipped a *"make a token"* tool
that the model had to remember to call, in prose, on every action. That is
fragile: security that depends on a well-worded prompt and a cooperative LLM is
not security. If the model forgets, paraphrases, or hallucinates a token,
nothing is signed and nothing fails loudly.

This module flips it. You wrap the real tool **once**; every invocation is
signed in Python, deterministically, *before* the tool body runs. The signed
credential is published on a context variable so the outbound request (or the
receiving verifier) can pick it up. No prompt, no LLM compliance, no per-call
effort.

Three tiers of effort, smallest first::

    sign_tools([charge_invoice, send_email])   # one line: wrap a list of tools
    @signed                                  # one decorator: annotate one tool
    <framework>.autosign()                   # near-zero: sign every tool, framework-wide

Identity resolves the same way ``vouch init`` set it up - environment variables
first, then the on-disk keystore (``~/.vouch/keys``), then (opt-in) an ephemeral
key. Configure it once and forget it, exactly like ``vouch git init``.

This is the issuance (signing) half. The verification half already exists:
``vouch.guard.Guard`` and ``vouch.verify`` consume the
credentials produced here.
"""

from __future__ import annotations

import functools
import glob
import inspect
import math
import json
import logging
import os
import sys
import warnings
from contextvars import ContextVar
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from vouch import _wrapped
from vouch._operator_grant import OperatorGrantError, Under, signer_grant
from vouch._template import TemplateError, field_names, fill_template, plain_number
from vouch.keys import (
    IdentityDamagedError,
    IdentityError,
    KeyManager,
    WrongPasswordError,
    passphrase_from_env,
)
from vouch.signer import ParentCredential, Signer

logger = logging.getLogger(__name__)

# The most recently signed credential for the current execution context. An
# outbound HTTP layer (or a test) reads this to attach the token to the real
# request without the tool body having to thread it through by hand.
_current_credential: ContextVar[Optional[Dict[str, Any]]] = ContextVar(
    "vouch_current_credential", default=None
)

# Cache the auto-resolved signer so we do not re-read keys on every call.
_DEFAULT_SIGNER: Optional[Signer] = None
_DEFAULT_RESOLVED = False
# Why no signer was resolved: no identity saved, or the keystore holds
# identities but none can be used (several and none named, a locked one with
# no passphrase, a damaged one). None when a signer was found.
_IDENTITY_PROBLEM: Optional[str] = None

#: What identity_problem() says when no identity is saved at all.
NO_IDENTITY_PROBLEM = "no identity is saved: run `vouch init`"

# Sentinel kwargs the wrapper will populate if (and only if) the wrapped tool
# declares them, so a tool body can opt in to seeing its own credential.
INJECT_CREDENTIAL_KW = "vouch_credential"

#: What ``on_signed=`` receives: the credential signed for one call.
OnSigned = Callable[[Dict[str, Any]], Any]

#: How an intent field (``target`` or ``resource``) can be given: a fixed
#: string, a template such as ``"invoices/{invoice_id}"`` filled from the
#: call's arguments, or a function of the call's arguments.
IntentField = Union[str, Callable[[Dict[str, Any]], str]]

#: How a wrapper finds a call's amount (``intent.amount``, checked against a
#: grant's ``maxSpend``): the name of the argument that holds it, or a
#: function of the call's arguments (a dict) that returns it.
AmountField = Union[str, Callable[[Dict[str, Any]], Any]]


class SigningRefusedError(PermissionError):
    """A call made under a delegation grant could not be signed under it.

    The call is not run. This happens when the call reaches outside the grant
    (another action, target or resource than the grant allows), or when no
    identity is available to sign it.
    """


def reset_default_signer() -> None:
    """Forget the cached auto-resolved signer (mainly for tests)."""
    global _DEFAULT_SIGNER, _DEFAULT_RESOLVED, _IDENTITY_PROBLEM
    _DEFAULT_SIGNER = None
    _DEFAULT_RESOLVED = False
    _IDENTITY_PROBLEM = None


def identity_problem() -> Optional[str]:
    """Why no identity could be used for signing, as a sentence to show the
    person running the agent, or None.

    It is set when no identity can be used: none is saved ("no identity is
    saved: run `vouch init`"), several are saved and VOUCH_DID names none of
    them, VOUCH_DID names one that is not saved, the identity is locked and no
    passphrase is set, it is damaged, VOUCH_KEY names no usable key, or the
    key VOUCH_KEY names and VOUCH_DID cannot sign together (a did:key of a
    different key).
    """
    resolve_signer()
    return _IDENTITY_PROBLEM


def _refuse_identity(problem: str) -> None:
    """Record and log why no saved identity is used."""
    global _IDENTITY_PROBLEM
    _IDENTITY_PROBLEM = problem
    logger.error("Vouch autosign: %s. Tool calls are not signed until then.", problem)


def resolve_signer(signer: Optional[Signer] = None) -> Optional[Signer]:
    """Resolve the Signer to use, cheapest source first.

    Resolution order, mirroring how ``vouch init`` / ``vouch git init`` already
    provision identity:

      1. An explicit ``signer`` argument (a Signer or an Agent).
      2. ``VOUCH_KEY``: a key inline, in a key file or in the OS keyring
         (``keyring:<did>``), with ``VOUCH_DID``, or the DID the key file
         names, or the key's did:key; or ``ephemeral[:<domain>]`` (a freshly generated
         key, logged loudly, because ephemeral identities are not auditable
         across restarts). See :mod:`vouch.keys.source`.
      3. The on-disk keystore at ``$VOUCH_DIR/keys``: the identity
         ``VOUCH_DID`` names, else the only one saved. With several saved and
         no ``VOUCH_DID``, none is picked (see :func:`identity_problem`). A
         locked identity opens with ``VOUCH_KEY_PASSPHRASE``.

    Returns ``None`` if no identity can be resolved and auto-provisioning is
    off, so callers can degrade gracefully rather than crash a whole agent run.
    """
    if signer is not None:
        # An Agent signs with the signer it holds.
        return getattr(signer, "signer", signer)

    global _DEFAULT_SIGNER, _DEFAULT_RESOLVED
    if _DEFAULT_RESOLVED:
        return _DEFAULT_SIGNER

    _DEFAULT_RESOLVED = True
    _DEFAULT_SIGNER = _build_default_signer()
    return _DEFAULT_SIGNER


def _saved_post_quantum_provider(
    km: KeyManager, did: str, passphrase: Optional[str] = None
) -> Callable[[], Tuple[bytes, bytes]]:
    """Fetch the identity's saved ML-DSA-44 key on first use, creating and
    saving it if it has none yet, so the same key signs on every run."""

    def provide() -> Tuple[bytes, bytes]:
        try:
            keypair = km.ensure_post_quantum_key(did, passphrase).mldsa44_keypair()
        except OSError as e:
            raise ValueError(
                f"cannot save the post-quantum key for {did}: {e.strerror or e}"
            ) from None
        if keypair is None:  # pragma: no cover - ensure always adds one
            raise ValueError(f"no post-quantum key could be saved for {did}")
        return keypair

    return provide


def _public_x(jwk_json: str) -> Optional[str]:
    try:
        value = json.loads(jwk_json).get("x")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, str) else None


def _keystore_damaged(paths: List[str]) -> bool:
    """True when an identity file in the keystore does not even parse (for
    example, cut short). That is a damaged identity too, which
    list_identities would pass over in silence."""
    damaged = False
    for path in paths:
        try:
            with open(path, "r") as f:
                json.load(f)
        except OSError:
            continue
        except ValueError:
            logger.error(
                "Vouch autosign: the identity file %s cannot be read. Restore it from a "
                "backup; tool calls are not signed until then.",
                path,
            )
            damaged = True
    return damaged


def _signer_from_keystore(
    km: KeyManager, paths: List[str], wanted_did: Optional[str] = None
) -> Tuple[Optional[Signer], bool]:
    """The saved identity to sign as, and whether to stop looking.

    That is the identity VOUCH_DID names, else the only one in the keystore.
    When several are saved and none is named, when the named one is not saved,
    when it is locked with no passphrase set, or when a saved identity is
    damaged, no signer is returned and the search stops: never another
    identity, and never a throwaway one.
    """
    global _IDENTITY_PROBLEM
    if _keystore_damaged(paths):
        _IDENTITY_PROBLEM = (
            f"an identity file in {km.key_dir} cannot be read. Restore it from a backup"
        )
        return None, True
    saved = sorted({entry["did"] for entry in km.list_identities()})
    wanted = wanted_did or os.getenv("VOUCH_DID") or None
    if wanted and not saved:
        # Nothing is saved at all: the usual "no identity" path applies.
        return None, False
    if wanted:
        if wanted not in saved:
            _refuse_identity(
                f"VOUCH_DID is {wanted}, but no identity is saved for it in {km.key_dir}. "
                "Set VOUCH_DID to a saved identity (`vouch whoami` prints it), or unset it"
            )
            return None, True
        did = wanted
    elif not saved:
        return None, False
    elif len(saved) > 1:
        _refuse_identity(
            f"several identities are saved ({', '.join(saved)}): set VOUCH_DID to the one "
            "to sign as"
        )
        return None, True
    else:
        did = saved[0]

    locked = km.is_locked(did)
    passphrase = passphrase_from_env() if locked else None
    if locked and not passphrase:
        _refuse_identity(
            f"the identity {did} is locked with a passphrase: set VOUCH_KEY_PASSPHRASE to it"
        )
        return None, True
    try:
        kp = km.load_identity(did, passphrase)
    except IdentityDamagedError as e:
        # Never sign as someone else, or as a throwaway identity, because a
        # real identity is broken. Say so plainly instead.
        _refuse_identity(
            f"the identity in {km._get_filename(did)} is damaged ({e}). Restore it from a backup"
        )
        return None, True
    except WrongPasswordError:
        _refuse_identity(f"VOUCH_KEY_PASSPHRASE is not the passphrase of {did}")
        return None, True
    except (IdentityError, OSError) as e:
        _refuse_identity(f"the identity {did} cannot be read ({e})")
        return None, True
    try:
        signer = Signer(
            private_key=kp.private_key_jwk,
            did=kp.did,
            mldsa44_keypair=kp.mldsa44_keypair(),
            slhdsa128_keypair=kp.slhdsa128_keypair(),
            mldsa44_provider=_saved_post_quantum_provider(km, kp.did, passphrase),
        )
    except ValueError as e:
        # For example a did:key file whose key is not the one its DID names.
        _refuse_identity(
            f"the identity in {km._get_filename(did)} is damaged ({e}). Restore it from a backup"
        )
        return None, True
    logger.info("Vouch autosign using keystore identity %s", kp.did)
    return signer, False


def _build_default_signer() -> Optional[Signer]:
    global _IDENTITY_PROBLEM
    from vouch.keys.source import KeySourceError, did_key_for, key_spec, load_private_key

    # 2. VOUCH_KEY: where the key is.
    try:
        spec = key_spec()
    except KeySourceError as e:
        _refuse_identity(str(e))
        return None
    wanted_did: Optional[str] = None
    if spec is not None and spec.kind == "ephemeral":
        from vouch.keys import generate_identity

        kp = generate_identity(domain=spec.value or "ephemeral.agent.local")
        logger.warning(
            "Vouch autosign generated an EPHEMERAL identity (%s). It is not "
            "persisted; run `vouch init` for a stable, auditable identity.",
            kp.did,
        )
        return Signer(private_key=kp.private_key_jwk, did=kp.did)
    if spec is not None and spec.kind == "kms":
        _refuse_identity(
            "VOUCH_KEY names a cloud key (kms:), which only `vouch sidecar` signs with; "
            "run the sidecar and sign through it"
        )
        return None
    if spec is not None:
        try:
            private_key, file_did = load_private_key(spec, passphrase_from_env())
        except KeySourceError as e:
            _refuse_identity(str(e))
            return None
        did = os.getenv("VOUCH_DID") or file_did or did_key_for(private_key)
        try:
            signer = Signer(private_key=private_key, did=did)
        except ValueError as e:
            # Never fall back to another identity: the environment names the
            # one to sign as (for example a did:key of a different key).
            _refuse_identity(f"VOUCH_KEY and VOUCH_DID cannot sign: {e}")
            return None
        else:
            # VOUCH_KEY holds the Ed25519 key only. When the keystore holds
            # the same identity, unlocked, its saved post-quantum key is used,
            # so post-quantum proofs carry the same key on every run.
            try:
                km = KeyManager()
                stored = km.get_public_key(did)
                same = stored is not None and _public_x(stored) == _public_x(
                    signer.get_public_key_jwk()
                )
                passphrase = passphrase_from_env() if same and km.is_locked(did) else None
                if same and km.load_identity(did, passphrase) is not None:
                    signer._mldsa44_provider = _saved_post_quantum_provider(km, did, passphrase)
            except Exception as e:  # a locked or damaged keystore entry
                logger.debug("No saved post-quantum key for %s: %s", did, e)
            if not signer.has_saved_mldsa44_key():
                logger.info(
                    "Vouch autosign: %s comes from VOUCH_KEY, which carries no "
                    "post-quantum key. A post-quantum proof would use a key made for this "
                    "process only, so use the identity `vouch init` saved for those.",
                    did,
                )
            return signer

    # 3. On-disk keystore: whatever `vouch init` saved. A locked identity needs
    #    its passphrase in the environment, as nobody can be asked for it here.
    try:
        km = KeyManager()
        paths = glob.glob(os.path.join(glob.escape(km.key_dir), "*.json"))
    except OSError as e:
        # No usable keystore folder (for example, a home folder that cannot be
        # written). There is no saved identity to sign as.
        logger.debug("Keystore unavailable: %s", e)
    else:
        signer, damaged = _signer_from_keystore(km, paths, wanted_did)
        if signer is not None or damaged:
            return signer

    _IDENTITY_PROBLEM = NO_IDENTITY_PROBLEM
    logger.warning(
        "Vouch Protocol autosign found no identity (no VOUCH_KEY, no keystore identity). "
        "Calls under a grant and calls through a framework integration are refused; "
        "a call wrapped with @signed and no grant runs unsigned. "
        "Run `vouch init` to fix, or set VOUCH_KEY."
    )
    return None


def _truthy(value: Optional[str]) -> bool:
    return bool(value) and value.strip().lower() not in {"0", "false", "no", "off", ""}


def current_credential() -> Optional[Dict[str, Any]]:
    """The credential signed for the most recent protected call, or None when
    that call could not be signed (no identity to sign as).

    Example:
      ```python
      from vouch import Agent, current_credential, sign_intent

      agent = Agent(persist=False)
      sign_intent("read", target="reports-api", resource="reports/q3", signer=agent.signer)
      print(current_credential()["issuer"] == agent.did)  # True
      ```
    """
    return _current_credential.get()


def current_token_header(header: str = "Vouch-Credential") -> Dict[str, str]:
    """A ready-to-attach HTTP header dict for the current credential.

    Empty if nothing has been signed in this context yet. Lets a tool body do::

        requests.post(url, json=body, headers=current_token_header())
    """
    import json

    cred = _current_credential.get()
    if cred is None:
        return {}
    return {header: json.dumps(cred)}


def sign_intent(
    action: str,
    *,
    target: str = "unspecified",
    resource: str = "unspecified",
    amount: Optional[Union[int, float]] = None,
    signer: Optional[Signer] = None,
    extra: Optional[Dict[str, Any]] = None,
    parent: Optional[ParentCredential] = None,
    publish: bool = True,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = False,
) -> Optional[Dict[str, Any]]:
    """Sign a single intent and (by default) publish it as the current credential.

    This is the one place signing happens for the whole autosign layer. All
    three intent fields required by Specification §5.4.1 (``action``,
    ``target``, ``resource``) are always populated, defaulting to sensible
    placeholders so a caller can sign with just an action.

    ``amount`` states what the action spends (``intent.amount``), for a grant
    that caps spending. Give 0 for an action that spends nothing.

    Pass ``parent`` (a delegation grant credential from :func:`delegate`, or
    the grant chain a delegatee was handed) to chain this credential under it;
    the protocol's resource-narrowing rule (§9.3) is enforced - a child can
    only narrow the granted authority. Without it, the grant the environment
    variable ``VOUCH_GRANT`` names is used, when there is one.

    With ``post_quantum`` the credential carries the post-quantum proof set
    (:meth:`Signer.sign_hybrid`), for a verifier that pins the agent's
    post-quantum key or requires one.

    With ``publish`` on, the current credential is cleared first, so when
    signing fails (no identity, or a call outside the grant) no earlier
    credential is left looking like this call's.

    Returns the signed Verifiable Credential dict, or ``None`` if no identity
    could be resolved (the call still proceeds - unsigned, loudly logged).

    Raises:
      ValueError: the intent reaches outside the grant (the narrowing rule), or
        ``VOUCH_GRANT`` names no usable grant.

    Example:
      ```python
      from vouch import Agent, sign_intent

      agent = Agent(persist=False)
      credential = sign_intent("read", target="reports-api", resource="reports/q3", signer=agent.signer)
      print(credential["credentialSubject"]["intent"]["action"])  # read
      ```
    """
    if publish:
        _current_credential.set(None)
    return _sign_under(
        signer_grant(signer, parent),
        action,
        target=target,
        resource=resource,
        amount=amount,
        signer=signer,
        extra=extra,
        publish=publish,
        valid_seconds=valid_seconds,
        post_quantum=post_quantum,
    )


def _sign_under(
    under: Under,
    action: str,
    *,
    target: str,
    resource: str,
    amount: Optional[Union[int, float]] = None,
    signer: Optional[Signer] = None,
    extra: Optional[Dict[str, Any]] = None,
    publish: bool = True,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = False,
) -> Optional[Dict[str, Any]]:
    """:func:`sign_intent`, once it is known what the credential is signed under."""
    if publish:
        _current_credential.set(None)
    resolved = resolve_signer(signer)
    if resolved is None:
        return None

    intent: Dict[str, Any] = {
        "action": action,
        "target": target,
        "resource": resource,
    }
    if amount is not None:
        intent["amount"] = plain_number(amount)
    if extra:
        # Keep the named fields authoritative; fold in extras alongside.
        for k, v in extra.items():
            intent.setdefault(k, v)

    under.check(intent)
    issue = resolved.sign_hybrid if post_quantum else resolved.sign
    try:
        credential = issue(intent, parent_credential=under.parent, valid_seconds=valid_seconds)
    except ValueError as e:
        under.refuse(e)
    if publish:
        _current_credential.set(credential)
    return credential


def _parent_intent(parent: Optional[ParentCredential]) -> Dict[str, Any]:
    """The granted intent inside a delegation grant credential (the last
    grant of a grant chain), or {} (also for something that is not shaped like a
    grant, which signing refuses)."""
    if isinstance(parent, (list, tuple)):
        parent = parent[-1] if parent else None
    subject = parent.get("credentialSubject") if isinstance(parent, dict) else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    return intent if isinstance(intent, dict) else {}


def delegate(
    *,
    action: str,
    target: str,
    resource: str,
    to: Optional[str] = None,
    signer: Optional[Signer] = None,
    valid_seconds: Optional[int] = None,
    reputation_score: Optional[int] = None,
    parent: Optional[ParentCredential] = None,
    max_spend: Optional[Union[int, float]] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> Optional[Union[Dict[str, Any], List[Dict[str, Any]]]]:
    """Issue a delegation grant in one call (the principal/supervisor side).

    The principal (resolved signer) authorizes ``action`` on ``target`` /
    ``resource`` for the agent named by ``to``. Hand the returned grant to that
    agent and pass it as ``parent=`` to :func:`sign_tools` / :func:`signed` /
    :func:`sign_intent`; every action the agent signs is then chained under
    this grant and can only *narrow* the authority, never widen it, on action,
    target, resource, time, rate and policy (Specification §9.3)::

        grant = vouch.delegate(action="charge", target="api.bank",
                               resource="https://api.bank/invoices",
                               to=agent.get_did(), signer=principal)
        agent_tools = sign_tools([charge_invoice], parent=grant, action="charge",
                              resource="https://api.bank/invoices/{invoice_id}")

    Each call is signed for its own resource (here filled from its
    ``invoice_id`` argument). A call outside the grant is refused with
    :class:`SigningRefusedError` and does not run.

    ``to`` is the delegatee's DID, and an agent can only chain under a grant
    that names it. The grant records it as ``intent.delegatee``; the agent's
    signer refuses a grant that names no delegatee or someone else, and a
    verifier refuses a chain whose link does not match it. A grant issued
    without ``to`` is a plain credential that nobody can delegate under.

    To pass on part of a grant you hold, give it (or the grant chain you were
    handed, a list with the root first) as ``parent``. The result is a
    sub-grant that names its parent grant by digest; hand the delegatee
    ``vouch.grant_chain(parent, sub_grant)``.

    When the environment variable ``VOUCH_GRANT`` names the grant this agent
    holds, leave ``parent`` out: the sub-grant is made under that grant, and
    what comes back is the whole chain (a list), ready to hand to ``to``.

    ``max_spend`` caps what each action under the grant may spend: it becomes
    ``policy.maxSpend``, and an action signed under the grant then states its
    ``amount``, which must be at most the cap (pass ``amount=`` to
    :func:`signed` or :func:`sign_tools`). ``policy`` sets the grant's other
    policy keys; a sub-grant may only make them stricter.

    Returns the signed grant credential (under ``VOUCH_GRANT``, the grant
    chain), or ``None`` if no identity resolved.

    Raises:
      ValueError: ``max_spend`` is not a finite number of zero or more,
        ``policy`` is not a dict, the grant reaches outside the one it is made
        under, or ``VOUCH_GRANT`` names no usable grant.

    Example:
      ```python
      from vouch import Agent, delegate

      boss = Agent(persist=False)
      helper = Agent(persist=False)
      grant = delegate(action="read", target="reports-api", resource="reports",
                       to=helper.did, signer=boss.signer, valid_seconds=3600)
      print(grant["credentialSubject"]["intent"]["delegatee"] == helper.did)  # True
      ```
    """
    grant_policy: Optional[Dict[str, Any]] = None
    if policy is not None:
        if not isinstance(policy, dict):
            raise ValueError("policy must be a dict, for example {'maxSpend': 100}")
        grant_policy = dict(policy)
    if max_spend is not None:
        grant_policy = dict(grant_policy or {})
        grant_policy["maxSpend"] = check_amount(max_spend, "max_spend")

    under = signer_grant(signer, parent)
    resolved = resolve_signer(signer)
    if resolved is None:
        return None

    intent: Dict[str, Any] = {"action": action, "target": target, "resource": resource}
    if to:
        intent["delegatee"] = to
    if grant_policy is not None:
        intent["policy"] = grant_policy
    return under.grant(
        resolved, intent, valid_seconds=valid_seconds, reputation_score=reputation_score
    )


#: The largest whole number every language reads exactly. A guard refuses more.
MAX_AMOUNT = 2**53 - 1


def check_amount(value: Any, what: str = "amount") -> Union[int, float]:
    """``value`` as an amount: a finite number of zero or more (not a bool), and
    at most 2**53 - 1, the largest whole number every language reads exactly.

    Raises:
      ValueError: it is not one.
    """
    value = plain_number(value)
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or (isinstance(value, float) and not math.isfinite(value))
        or value < 0
    ):
        raise ValueError(f"{what} must be a finite number of zero or more, not {value!r}")
    if value > MAX_AMOUNT:
        raise ValueError(f"{what} must be at most {MAX_AMOUNT}, not {value!r}")
    return value


def granted_max_spend(parent: Optional[ParentCredential]) -> Optional[Any]:
    """The ``maxSpend`` a grant (or the last grant of a grant chain) caps each
    action at, or None."""
    policy = _parent_intent(parent).get("policy")
    if isinstance(policy, dict):
        return policy.get("maxSpend")
    return None


def call_amount(
    spec: Optional[AmountField],
    arguments: Dict[str, Any],
    parent: Optional[ParentCredential] = None,
) -> Optional[Union[int, float]]:
    """The ``intent.amount`` of one call, or None when there is none.

    ``spec`` names the argument that holds the amount, or is a function of the
    arguments that returns it. Under a grant that caps spend (``maxSpend``) an
    amount is required, so a call can never get past the cap by not stating
    one.

    Raises:
      ValueError: the amount is missing (when ``spec`` names it, or the grant
        caps spend) or is not a finite number of zero or more.
    """
    if spec is None:
        if granted_max_spend(parent) is not None:
            raise ValueError(
                "the grant caps spend (maxSpend), so each call must state its amount: pass "
                "amount= (the argument that holds it, or a function of the arguments)"
            )
        return None
    if callable(spec):
        value = spec(dict(arguments))
    else:
        if spec not in arguments:
            raise ValueError(f"amount={spec!r} names an argument this call does not pass")
        value = arguments[spec]
    return check_amount(value)


def _parameters(
    func: Callable[..., Any], skip: Iterable[str]
) -> Optional[Dict[str, inspect.Parameter]]:
    """The arguments of ``func`` that are signed for, by name. None when Python
    cannot say what it takes."""
    try:
        parameters = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return None
    return {n: p for n, p in parameters.items() if n not in {*skip, INJECT_CREDENTIAL_KW}}


def _check_names(
    template: Optional[str],
    amount: Optional[AmountField],
    func: Callable[..., Any],
    skip: Iterable[str],
    name: str,
) -> None:
    """Say, when a function is made to sign, what none of its calls could ever
    fill: a name it has no argument for, or two fields with nothing between
    them.

    Raises:
      ValueError: ``template`` or ``amount`` is such a one.
    """
    named = {}
    if template is not None:
        fields = field_names(template)
        fill_template(template, dict.fromkeys(fields, "\ue000"))
        named = {field: f"the template {template!r} names {{{field}}}" for field in fields}
    if isinstance(amount, str):
        named[amount] = f"amount={amount!r} names an argument"
    takes = _parameters(func, skip)
    if takes is None or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in takes.values()):
        return
    for field, says in named.items():
        if field not in takes:
            raise ValueError(
                f"{name}: {says}, which is not one of the arguments "
                f"({', '.join(takes) or 'there are none'})"
            )


def with_own_defaults(
    func: Callable[..., Any], arguments: Dict[str, Any], skip: Iterable[str] = ()
) -> Dict[str, Any]:
    """``arguments`` and the default of each one the call leaves out, which is
    what ``func`` runs with."""
    left_out = {*arguments, *skip, INJECT_CREDENTIAL_KW}
    defaults = _wrapped.own_defaults(func).items()
    return {**arguments, **{name: value for name, value in defaults if name not in left_out}}


def call_arguments(
    func: Callable[..., Any],
    args: Sequence[Any],
    kwargs: Dict[str, Any],
    *,
    skip: Iterable[str] = (),
) -> Dict[str, Any]:
    """Name every argument of one call by its parameter.

    ``f("Paris")`` and ``f(city="Paris")`` both give ``{"city": "Paris"}``, so
    a positional call binds the same intent as a keyword call. Defaults the
    call did not pass are left out, ``**kwargs`` are spread into the result,
    ``*args`` stay a list under their parameter name, and the names in
    ``skip`` (plus ``vouch_credential``) are dropped. When the call does not
    fit the signature, the keyword arguments are kept as given and the
    positional ones go under ``"args"``; the call itself then fails as usual.

    Raises:
      ValueError: one name has two values, by position and in ``**kwargs``.
    """
    dropped = set(skip)
    dropped.add(INJECT_CREDENTIAL_KW)
    bound = None
    params: Dict[str, inspect.Parameter] = {}
    try:
        sig = inspect.signature(func)
        params = dict(sig.parameters)
        bound = sig.bind_partial(*args, **kwargs)
    except (TypeError, ValueError):
        bound = None
    out: Dict[str, Any] = {}
    if bound is None:
        out.update(kwargs)
        if args:
            out["args"] = list(args)
    else:
        for name, value in bound.arguments.items():
            kind = params[name].kind
            if kind == inspect.Parameter.VAR_KEYWORD:
                twice = [k for k in value if k in out]
                if twice:
                    raise ValueError(f"the call passes {twice[0]!r} by position and by keyword")
                out.update(value)
            elif kind == inspect.Parameter.VAR_POSITIONAL:
                if value:
                    out[name] = list(value)
            else:
                out[name] = value
    for name in dropped:
        out.pop(name, None)
    return out


def _intent_field(spec: Optional[IntentField], arguments: Dict[str, Any]) -> Optional[str]:
    """The value of an intent field given as a string, template or function."""
    if spec is None:
        return None
    if callable(spec):
        value = spec(dict(arguments))
        if not isinstance(value, str) or not value:
            raise ValueError("a target= or resource= function must return a non-empty string")
        return value
    return fill_template(spec, arguments)


def _derive_target(arguments: Dict[str, Any]) -> Optional[str]:
    for key in ("target", "url", "endpoint", "to", "host", "service"):
        if isinstance(arguments.get(key), str):
            return arguments[key]
    return None


def _derive_resource(arguments: Dict[str, Any], action: str) -> str:
    for key in ("resource", "path", "id", "invoice_id", "query", "table"):
        if arguments.get(key) is not None:
            return str(arguments[key])
    return action


def _resource_hint(parent: Optional[ParentCredential], arguments: Mapping[str, Any]) -> str:
    """For a refusal under a grant of a tool that does not say what it acts on:
    what to write, from the granted resource and the call's own arguments."""
    granted = _parent_intent(parent).get("resource")
    if parent is None:
        return ""
    example = "'invoices/{invoice_id}'"
    plain = [n for kind in (str, int) for n, v in arguments.items() if isinstance(v, kind)]
    if isinstance(granted, str) and granted.isprintable() and "{" not in granted and plain:
        base = granted.rstrip("/")
        whole = [n for n in plain if str(arguments[n]).startswith(f"{base}/")]
        example = f"'{{{whole[0]}}}'" if whole else f"'{base}/{{{plain[0]}}}'"
    return f". Pass resource= (for example {example}) to say which resource this call acts on"


def is_async_callable(func: Any) -> bool:
    """True when calling ``func`` gives a coroutine to await."""
    if inspect.iscoroutinefunction(func):
        return True
    if inspect.isroutine(func) or inspect.isclass(func):
        return False
    call = type(func).__dict__.get("__call__") if callable(func) else None
    return inspect.iscoroutinefunction(call)


def _set_injected(
    func: Callable[..., Any], args: tuple, kwargs: Dict[str, Any], credential: Any
) -> Tuple[tuple, Dict[str, Any]]:
    """Put ``credential`` in the call's ``vouch_credential`` argument.

    Whatever the caller put there is replaced: the body only ever sees the
    credential signed for this call, never one a caller (or a model) chose.
    """
    try:
        sig = inspect.signature(func)
        bound = sig.bind_partial(*args, **kwargs)
    except (TypeError, ValueError):
        kwargs = dict(kwargs)
        kwargs[INJECT_CREDENTIAL_KW] = credential
        return args, kwargs
    if INJECT_CREDENTIAL_KW in sig.parameters:
        bound.arguments[INJECT_CREDENTIAL_KW] = credential
        return tuple(bound.args), dict(bound.kwargs)
    kwargs = dict(kwargs)
    kwargs[INJECT_CREDENTIAL_KW] = credential
    return args, kwargs


def signed(
    fn: Optional[Callable] = None,
    *,
    action: Optional[str] = None,
    target: Optional[IntentField] = None,
    resource: Optional[IntentField] = None,
    signer: Optional[Signer] = None,
    parent: Optional[ParentCredential] = None,
    on_signed: Optional[OnSigned] = None,
    valid_seconds: Optional[int] = None,
    skip_arguments: Iterable[str] = (),
    amount: Optional[AmountField] = None,
):
    """Wrap a callable so every invocation is signed before it runs.

    Usable as a bare decorator or with arguments::

        @signed
        def charge_invoice(invoice_id, amount): ...

        @signed(action="charge", target="api.payments.example.com")
        def charge_invoice(invoice_id, amount): ...

    On each call it names the call's arguments by parameter (so positional and
    keyword calls bind alike), then signs an intent:

    * ``action``: explicit, else the function name.
    * ``target``: explicit, else the granted target when ``parent`` is given,
      else a ``target`` / ``url`` / ``endpoint`` / ``to`` / ``host`` /
      ``service`` argument, else ``"agent:tool-call"``.
    * ``resource``: explicit, else a ``resource`` / ``path`` / ``id`` /
      ``invoice_id`` / ``query`` / ``table`` argument, else the action. It is
      always this call's own resource, never the grant's.

    ``target`` and ``resource`` take a fixed string, a template such as
    ``"invoices/{invoice_id}"`` filled from the call's arguments, or a
    function of the call's arguments (a dict) that returns the string.

    ``amount`` names the argument that holds what the call spends (or is a
    function of the arguments that returns it). It is signed as
    ``intent.amount``, which a grant's ``maxSpend`` caps. Under a grant with
    ``maxSpend`` it is required, and a call over the cap is not run.

    The credential is published via :func:`current_credential`, passed to
    ``on_signed`` (a function of one argument, the credential), and given to
    the body as ``vouch_credential`` when the function declares that
    parameter. Then the function runs unchanged. An ``async def`` stays a
    coroutine function: it is signed when awaited.

    Without a grant, a signing failure is logged and the call runs unsigned.
    With one (``parent``, or the file the environment variable ``VOUCH_GRANT``
    names), a call that cannot be signed under it is not run:
    :class:`SigningRefusedError` is raised.

    Each call is signed once. Signing a signed function again changes the
    settings you give and keeps every other one, the grant and the signer
    included. Only a signed function inside another decorator is refused new
    settings (``ValueError``): sign it once, on the outside.

    Example:
      ```python
      from vouch import Agent, current_credential, signed

      agent = Agent(persist=False)

      @signed(action="charge", target="billing-api", signer=agent.signer)
      def charge(invoice_id: str, amount: int) -> str:
          return f"charged {amount} on {invoice_id}"

      print(charge("inv-42", 10))  # charged 10 on inv-42
      print(current_credential()["issuer"] == agent.did)  # True
      ```
    """

    given = {
        "action": action,
        "target": target,
        "resource": resource,
        "signer": signer,
        "parent": parent,
        "on_signed": on_signed,
        "valid_seconds": valid_seconds,
        "skip_arguments": tuple(skip_arguments),
        "amount": amount,
    }

    def decorate(func: Callable) -> Callable:
        return sign_function(func, given)

    # Support both @signed and @signed(...)
    if fn is not None and callable(fn):
        return decorate(fn)
    return decorate


#: The settings of one signing wrapper: the keywords of :func:`signed`.
_SETTINGS = (
    "action",
    "target",
    "resource",
    "signer",
    "parent",
    "on_signed",
    "valid_seconds",
    "skip_arguments",
    "amount",
)


def with_earlier(given: Mapping[str, Any], earlier: Mapping[str, Any]) -> Dict[str, Any]:
    """The settings to sign a tool with: the ones ``given`` now and, for every
    other one, what it was signed with before. A grant, a signer or a spending
    cap that is already on a tool is never dropped by giving another setting."""
    return {**earlier, **{name: v for name, v in given.items() if has_options(v)}}


def settings_action(settings: Mapping[str, Any], tool_name: str) -> str:
    """The intent's action under ``settings``: what they name (a string, or a
    function of the tool's name), else ``tool_name``."""
    action = settings.get("action")
    if not action:
        return tool_name
    return action if isinstance(action, str) else action(settings.get("tool_name") or tool_name)


def sign_function(
    func: Callable,
    given: Mapping[str, Any],
    *,
    options: Optional[bool] = None,
    default_action: Optional[str] = None,
    also_skip: Iterable[str] = (),
) -> Callable:
    """What :func:`signed` does with one function and the settings ``given``.

    ``options`` says whether any of them counts as a new setting (default:
    any that is given), ``default_action`` is the action when neither they nor
    an earlier signature name one, and ``also_skip`` names arguments the
    framework itself passes."""
    for name in given:
        if name not in _SETTINGS:
            raise TypeError(f"signing got an unexpected keyword argument {name!r}")
    if options is None:
        options = has_options(*given.values())
    settings = with_earlier(given, _wrapped.settings_of(func))
    kept, func = func, to_wrap(func, options)
    if func is None:
        return kept  # signed already, and nothing new to sign it with
    wants_injection = _accepts_kwarg(func, INJECT_CREDENTIAL_KW)
    own_name = default_action or getattr(func, "__name__", None) or "tool_call"
    resolved_action = settings_action(settings, own_name)
    target, resource = settings.get("target"), settings.get("resource")
    signer = settings.get("signer")
    on_signed, amount = settings.get("on_signed"), settings.get("amount")
    valid_seconds = settings.get("valid_seconds")
    skipped = tuple(dict.fromkeys((*settings.get("skip_arguments", ()), *also_skip)))

    def default_target(arguments: Dict[str, Any]) -> str:
        return _derive_target(arguments) or "agent:tool-call"

    def default_resource(arguments: Dict[str, Any]) -> str:
        return _derive_resource(arguments, resolved_action)

    default_target = settings.get("default_target", default_target)
    default_resource = settings.get("default_resource", default_resource)
    for template in (target, resource):
        _check_names(
            template if isinstance(template, str) else None, amount, func, skipped, resolved_action
        )

    def field(spec: Optional[IntentField], filled: Dict[str, Any], required: bool) -> Optional[str]:
        try:
            return _intent_field(spec, filled)
        except TemplateError as exc:
            if required:
                raise
            # No grant to stay inside, and the function runs either way: sign
            # the call as it would be signed with no template.
            logger.warning("Vouch: %s is signed without its template: %s", resolved_action, exc)
            return None

    def sign_call(args: tuple, kwargs: Dict[str, Any]) -> Tuple[tuple, Dict[str, Any]]:
        if _wrapped.signed_outside(wrapper):  # by the tool made from this function
            if wants_injection:
                return _set_injected(func, args, kwargs, _current_credential.get())
            return args, kwargs
        # Nothing signed yet for this call: no earlier credential may stand in for it.
        _current_credential.set(None)
        cred: Optional[Dict[str, Any]] = None
        try:
            parent, under, _ = signer_grant(signer, settings.get("parent"))
        except OperatorGrantError as e:
            raise SigningRefusedError(f"{resolved_action} was not run: {e}") from e
        required = parent is not None or bool(settings.get("required"))
        arguments: Dict[str, Any] = {}
        try:
            arguments = call_arguments(func, args, kwargs, skip=skipped)
            filled = with_own_defaults(func, arguments, skipped)
            eff_target = (
                field(target, filled, required)
                or _parent_intent(parent).get("target")
                or default_target(arguments)
            )
            eff_resource = field(resource, filled, required) or default_resource(arguments)
            spend = call_amount(amount, filled, parent)
            cred = sign_intent(
                resolved_action,
                target=eff_target,
                resource=eff_resource,
                signer=signer,
                parent=parent,
                valid_seconds=valid_seconds,
                extra=None if spend is None else {"amount": spend},
                post_quantum=bool(settings.get("post_quantum")),
            )
        except Exception as e:
            if required:
                hint = "" if resource is not None else _resource_hint(parent, arguments)
                raise SigningRefusedError(
                    f"{resolved_action} was not run: it cannot be signed{under} ({e}){hint}"
                ) from e
            # One line, whatever the error quotes.
            why = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(e)[:1000])
            logger.warning("Vouch autosign failed for %s: %s", resolved_action, why)
            cred = None
        if cred is None and required:
            raise SigningRefusedError(
                f"{resolved_action} was not run: there is no identity to sign it{under} "
                f"({identity_problem() or NO_IDENTITY_PROBLEM})"
            )
        if cred is not None and on_signed is not None:
            on_signed(cred)
        if wants_injection:
            return _set_injected(func, args, kwargs, cred)
        return args, kwargs

    if is_async_callable(func):

        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs):
            args, kwargs = sign_call(args, kwargs)
            return await func(*args, **kwargs)

        wrapper: Callable = async_wrapper
    else:

        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs):
            args, kwargs = sign_call(args, kwargs)
            return func(*args, **kwargs)

        wrapper = sync_wrapper

    settings.update(
        action=resolved_action,
        skip_arguments=skipped,
        default_target=default_target,
        default_resource=default_resource,
    )
    mark_signed(wrapper, func, gives_way=True, settings=settings)
    return wrapper


def mark_signed(
    wrapper: Any,
    original: Any,
    gives_way: bool = False,
    settings: Optional[Mapping[str, Any]] = None,
) -> None:
    """Mark ``wrapper`` as a Vouch Protocol signing wrapper of ``original``
    (None: one that another signing call must not take off). ``gives_way``:
    it asks :func:`vouch._wrapped.signed_outside` before it signs.
    ``settings``: what it signs with (see :func:`vouch._wrapped.settings_of`)."""
    _wrapped.mark(
        wrapper, _wrapped.SIGNED, original, gives_way=gives_way, settings=dict(settings or {})
    )
    wrapper.__vouch_signed__ = True
    if original is not None:
        wrapper.__wrapped__ = original


def has_options(*values: Any, **named: Any) -> bool:
    """True when any signing option was actually given (not None or empty)."""
    return any(v not in (None, "", (), []) for v in list(values) + list(named.values()))


to_wrap = _wrapped.to_sign


def _accepts_kwarg(func: Callable, name: str) -> bool:
    try:
        sig = inspect.signature(func)
    except (TypeError, ValueError):
        return False
    for p in sig.parameters.values():
        if p.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if p.name == name:
            return True
    return False


def _rebind_decorator(original: Any, patched: Any, family: Sequence[str], what: str) -> List[str]:
    """Point the framework's own aliases of a tool decorator at the patched one.

    A framework often re-exports its decorator from several modules. Every
    module whose name starts with one of ``family`` is switched to the patched
    decorator. Any other module still holding the original was imported before
    autosign() ran; those are returned and warned about, because tools made
    there are not signed.
    """
    stale: List[str] = []
    for mod_name, mod in list(sys.modules.items()):
        namespace = getattr(mod, "__dict__", None)
        if not isinstance(namespace, dict):
            continue
        for key, value in list(namespace.items()):
            if value is not original:
                continue
            if any(mod_name == f or mod_name.startswith(f + ".") for f in family):
                setattr(mod, key, patched)
            else:
                stale.append(f"{mod_name}.{key}")
    if stale:
        message = (
            f"Vouch autosign(): {', '.join(sorted(stale))} took {what} before autosign() "
            "ran, so tools made with it there are NOT signed. Call autosign() before that "
            "import, or wrap those tools with sign_tools([...])."
        )
        logger.warning(message)
        warnings.warn(message, RuntimeWarning, stacklevel=3)
    return stale


def install_decorator_autosign(
    module: Any,
    attr: str,
    *,
    signer: Optional[Signer] = None,
    wrap_tool: Optional[Callable[[Any], Any]] = None,
    is_tool: Optional[Callable[[Any], bool]] = None,
    family: Sequence[str] = (),
) -> bool:
    """Monkeypatch a framework's tool-*decorator* so every tool it produces is
    sign-wrapped.

    This is the engine behind each framework's ``autosign()``. It handles both
    decorator styles:

      * bare        ``@tool`` applied straight to a function, and
      * factory     ``@tool("name", ...)`` that returns a decorator.

    With ``wrap_tool`` and ``is_tool``, the tool object the decorator makes is
    handed to ``wrap_tool`` (the framework's ``sign_tools``), so the action is the
    tool's own name and async tools stay async. Without them, the function is
    sign-wrapped before the decorator sees it.

    Modules named by ``family`` (the framework's own packages) that re-export
    the decorator are switched too. Any other module that already imported
    the decorator is named in a warning: tools made there are not signed.

    Idempotent: patching an already-patched decorator is a no-op. Returns
    ``True`` if it patched, ``False`` if it was already patched.

    Only frameworks that expose a single global tool-decorator (CrewAI,
    LangChain, AutoGPT) can use this. AutoGen has no decorator but registers
    tools through a call, so it uses :func:`install_callable_arg_autosign`
    instead. Frameworks whose tools are plain functions with no global hook
    (Vertex AI, Google, ADK) use ``sign_tools([...])`` - the one-line equivalent.
    """
    original = getattr(module, attr)
    if getattr(original, "__vouch_autosign__", False):
        return False

    if wrap_tool is not None and is_tool is not None:

        def finish(result: Any) -> Any:
            if is_tool(result):
                # A tool made from a signed function keeps its own signer and
                # grant: what is given here is for the tools nobody signed.
                made_from = (getattr(result, name, None) for name in ("func", "coroutine"))
                if any(_wrapped.is_signed(fn) for fn in made_from if fn is not None):
                    return result
                return wrap_tool(result)
            if callable(result) and not inspect.isclass(result):
                # A factory call: the result is the real decorator.
                @functools.wraps(result)
                def decorator(*args: Any, **kwargs: Any) -> Any:
                    return finish(result(*args, **kwargs))

                return decorator
            return result

        @functools.wraps(original)
        def patched(*args, **kwargs):
            return finish(original(*args, **kwargs))

    else:

        def signed_once(func: Callable) -> Callable:
            return func if _wrapped.is_signed(func) else signed(func, signer=signer)

        @functools.wraps(original)
        def patched(*args, **kwargs):
            # Bare use: the decorator is applied directly to the function.
            if len(args) == 1 and not kwargs and callable(args[0]):
                return original(signed_once(args[0]))

            # Factory use: calling the decorator returns the real decorator, which
            # we wrap so it sign-wraps the function it receives.
            decorator = original(*args, **kwargs)

            def wrapping(func):
                return decorator(signed_once(func))

            return wrapping

    patched.__vouch_autosign__ = True  # type: ignore[attr-defined]
    setattr(module, attr, patched)
    _rebind_decorator(original, patched, tuple(family), f"`{attr}`")
    return True


def install_callable_arg_autosign(
    module: Any,
    attr: str,
    *,
    signer: Optional[Signer] = None,
    arg_index: int = 0,
    action_kwarg: Optional[str] = None,
) -> bool:
    """Monkeypatch a module-level function that *takes a tool function as an
    argument* so the tool is sign-wrapped before it is used.

    This is the engine behind frameworks that register tools through a call
    rather than a decorator - e.g. ``autogen.register_function(fn, caller=...,
    executor=...)``. The function at ``arg_index`` (positional) is wrapped with
    :func:`signed`; everything else is passed through untouched. When
    ``action_kwarg`` names a keyword (``name`` for AutoGen) and the call passes
    it, that is the action signed, as it is the name the tool is called by.

    Idempotent; returns ``True`` if it patched, ``False`` if already patched.
    """
    original = getattr(module, attr)
    if getattr(original, "__vouch_autosign__", False):
        return False

    @functools.wraps(original)
    def patched(*args, **kwargs):
        args_list = list(args)
        if (
            len(args_list) > arg_index
            and callable(args_list[arg_index])
            and not _wrapped.is_signed(args_list[arg_index])
        ):
            name = kwargs.get(action_kwarg) if action_kwarg else None
            args_list[arg_index] = signed(
                args_list[arg_index],
                signer=signer,
                action=name if isinstance(name, str) and name else None,
            )
        return original(*args_list, **kwargs)

    patched.__vouch_autosign__ = True  # type: ignore[attr-defined]
    setattr(module, attr, patched)
    _rebind_decorator(original, patched, (), f"`{attr}`")
    return True


def _framework_protect(tool: Any) -> Optional[Callable[..., List[Any]]]:
    """The framework adapter's ``sign_tools`` for a framework tool object, or None
    for a plain function (or anything else)."""
    if inspect.isroutine(tool) or isinstance(tool, functools.partial):
        return None
    roots = {(cls.__module__ or "").split(".")[0] for cls in type(tool).__mro__}
    names = {cls.__name__ for cls in type(tool).__mro__}
    if roots & {"langchain_core", "langchain", "langchain_community"} and "BaseTool" in names:
        from vouch.integrations.langchain import sign_tools as lc_protect

        return lc_protect
    if "crewai" in roots and "BaseTool" in names:
        from vouch.integrations.crewai import sign_tools as crew_protect

        return crew_protect
    if "agents" in roots and "FunctionTool" in names:
        from vouch.integrations.openai import sign_tools as openai_protect

        return openai_protect
    if roots & {"autogen_core", "autogen_ext", "autogen_agentchat"} and hasattr(tool, "run_json"):
        from vouch.integrations.autogen import sign_tools as autogen_protect

        return autogen_protect
    return None


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    parent: Optional[ParentCredential] = None,
    **signed_kwargs: Any,
) -> List[Any]:
    """Sign-wrap a list of tools, preserving their signatures.

    The framework-agnostic counterpart to the per-framework ``sign_tools``
    adapters. Plain functions (sync or ``async def``) are wrapped with
    :func:`signed`. Tool objects from LangChain, CrewAI, the OpenAI Agents SDK
    and AutoGen are handed to that framework's ``sign_tools``, which signs them in
    place. Anything else raises ``TypeError``: a tool is never passed through
    unsigned::

        agent.tools = sign_tools([search_db, send_email])

    Pass ``parent`` (a grant from :func:`delegate`) to chain every call under a
    delegation, narrowing-enforced; a call outside the grant raises
    :class:`SigningRefusedError` and does not run::

        agent.tools = sign_tools([charge_invoice], parent=grant,
                              resource="invoices/{invoice_id}")

    Pass ``on_signed=`` (a function of one argument) to receive each
    credential, for example ``on_signed=seen.append``. It reaches you even
    where :func:`current_credential` cannot, such as after a LangChain or
    LangGraph tool call, which runs in a copied context.

    Example:
      ```python
      from vouch import Agent, current_credential, sign_tools

      agent = Agent(persist=False)

      def read_report(name: str) -> str:
          return f"contents of {name}"

      (read_report,) = sign_tools([read_report], signer=agent.signer, target="reports-api")
      print(read_report("q3"))  # contents of q3
      print(current_credential()["credentialSubject"]["intent"]["action"])  # read_report
      ```
    """
    out: List[Any] = []
    for tool in tools:
        adapter = _framework_protect(tool)
        if adapter is not None:
            out.append(adapter([tool], signer=signer, parent=parent, **signed_kwargs)[0])
        elif callable(tool):
            out.append(signed(tool, signer=signer, parent=parent, **signed_kwargs))
        else:
            raise TypeError(
                f"vouch sign_tools() cannot sign a {type(tool).__name__}: it is not a function "
                "or a tool object it knows. Pass the tool's function instead."
            )
    return out


__all__ = [
    "signed",
    "sign_tools",
    "SigningRefusedError",
    "call_arguments",
    "fill_template",
    "check_amount",
    "call_amount",
    "AmountField",
    "is_async_callable",
    "delegate",
    "install_decorator_autosign",
    "install_callable_arg_autosign",
    "sign_intent",
    "resolve_signer",
    "reset_default_signer",
    "identity_problem",
    "current_credential",
    "current_token_header",
    "INJECT_CREDENTIAL_KW",
]
