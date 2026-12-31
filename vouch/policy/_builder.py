"""Rules written in Python: :class:`Rules`.

A policy file says who may call, and what they may do::

    {"version": 1, "target": "crm", "trust": {"roots": ["did:key:z6Mk..."]},
     "rules": [{"did": "*", "allow": [{"action": "read_customer", "resource": "customers/**"}]}]}

The same, in Python::

    Rules(target="crm", roots=["did:key:z6Mk..."]).allow("read_customer", resource="customers/**")

``Rules`` writes that very document and reads it with the loader the file goes
through (:meth:`vouch.policy.Policy.from_dict`), so it is checked the same way
and a mistake fails with the same message. Nothing is allowed by default.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vouch.exceptions import PolicyError
from vouch.policy import ANY, Policy
from vouch.policy._file import parse_policy_text

__all__ = ["Rules"]

#: Where an error in a ``Rules`` says it was found, as a file's name would.
SOURCE = "<rules>"


class Rules:
    """Allow rules written in Python, checked exactly as ``vouch-policy.json`` is.

    Each :meth:`allow` adds one rule and gives back a new ``Rules``; the one
    it was called on does not change. Use it wherever a policy is taken:
    ``FastMCP(policy=rules)``, ``Guard(rules)``, ``guard_server(...)``, the
    MCP signer, ``vouch.verify(..., policy=rules)`` (which then checks the
    credential's action, target and resource against the rules too).

    Nothing is allowed by default. ``Rules()`` allows nothing. A rule needs a
    resource (it never means "everything"), and a target, its own or the one
    given here. ``did`` says whose calls a rule is for: ``"*"`` (the default)
    is every caller the trust section accepts, and an empty trust section
    accepts nobody.

    Every rule is checked as it is added, by the loader the policy file goes
    through, so a mistake fails at the line that made it, with the file's
    message: ``<rules>: /rules/0/allow/1/resource: must be a non-empty string``.

    Args:
      target: the target a rule is for when it names none (a policy's
        ``target``). An MCP server's is its name.
      roots: ``trust.roots``: whose grants a caller may act under.
      issuers: ``trust.issuers``: who may call on their own.
      **sections: any other part of a policy file (``credential``,
        ``checks``, ``trust``...), as the file writes it.

    Raises:
      PolicyError: what is given is not part of a usable policy.
      ValueError: ``rules`` is given here (add rules with :meth:`allow`), or
        ``roots`` or ``issuers`` is given here and in ``trust`` too.

    Example:
      ```python
      from vouch.keys import generate_identity
      from vouch.policy import Rules

      boss = generate_identity().did
      rules = (
          Rules(target="crm", roots=[boss])
          .allow("read_customer", resource="customers/**")
          .allow("send_email", resource="mail/**", tier="sensitive")
      )
      decision = rules.policy().rules.check(boss, "read_customer", "crm", "customers/7")
      print(decision.allow, decision.reason)  # True allowed
      print(Rules().policy().rules.check(boss, "read_customer", "crm", "x").allow)  # False
      ```
    """

    __slots__ = ("_top", "_entries", "_policy")

    def __init__(
        self,
        *,
        target: Optional[str] = None,
        roots: Any = None,
        issuers: Any = None,
        **sections: Any,
    ) -> None:
        if "rules" in sections:
            raise ValueError("add rules with .allow(...), one at a time")
        top: Dict[str, Any] = {"version": sections.pop("version", 1)}
        if target is not None:
            top["target"] = target
        top.update(sections)
        for key, value in (("roots", roots), ("issuers", issuers)):
            if value is None:
                continue
            trust = top.get("trust")
            if isinstance(trust, Mapping):
                if key in trust:
                    raise ValueError(f"{key} is given twice: as {key}= and in trust=")
                top["trust"] = {**trust, key: _as_list(value)}
            elif "trust" not in top:
                top["trust"] = {key: _as_list(value)}
            # A trust= that is not an object is refused by the loader.
        self._top = _copy(top)
        self._entries: Tuple[Tuple[str, Dict[str, Any]], ...] = ()
        self._policy = self._read()

    def allow(
        self,
        action: str,
        *,
        resource: Optional[str] = None,
        target: Optional[str] = None,
        did: str = ANY,
        tier: Optional[str] = None,
        id: Optional[str] = None,  # noqa: A002
        **more: Any,
    ) -> "Rules":
        """A new ``Rules`` that also allows ``action`` on ``resource``.

        Args:
          action: the tool or action name, or ``"*"`` for any.
          resource: what it may act on: a pattern such as ``"reports/**"``
            (any depth) or ``"reports/*"`` (one level). Required.
          target: the target, when it is not the one ``Rules`` was given.
          did: whose calls the rule is for. Default ``"*"``: every caller the
            trust section accepts.
          tier: ``"routine"``, ``"sensitive"`` or ``"critical"``.
          id: a name for the rule, shown in each decision it makes.
          **more: anything else is written into the rule as it is given, and
            refused as the file refuses an unknown key.

        Raises:
          PolicyError: the rule is not one the policy file would load, with
            the file's message.

        Example::

            from vouch.policy import Rules

            rules = Rules(target="crm", issuers=["did:key:z6MkExample"])
            rules = rules.allow("read_customer", resource="customers/**")
        """
        entry: Dict[str, Any] = {"action": action}
        for key, value in (("target", target), ("resource", resource), ("tier", tier), ("id", id)):
            if value is not None:
                entry[key] = value
        entry.update(_copy(more))
        made = Rules.__new__(Rules)
        made._top = self._top
        made._entries = self._entries + ((did, entry),)
        made._policy = made._read()
        return made

    def trust_key(
        self, did: Any, ed25519: Optional[str] = None, mldsa: Optional[str] = None
    ) -> "Rules":
        """A new ``Rules`` that also pins an issuer's keys (the policy's
        ``trust.keys``): its Ed25519 Multikey (``z...``), and its ML-DSA
        Multikey (``u...``) for its post-quantum proof.

        A did:key names only its Ed25519 key, so pin its ML-DSA key here:
        without it, its post-quantum credentials and grants are refused. Once
        pinned, its ML-DSA proof is always required. Pinning a key lets nobody
        new call: with trusted roots, the DID still needs a grant from one.

        Args:
          did: the DID, or an identity you hold (an :class:`~vouch.AgentIdentity`
            or a :class:`~vouch.Signer`): then its DID, its Ed25519 key and its
            ML-DSA key when it has one are pinned.
          ed25519: the Ed25519 Multikey, with a DID.
          mldsa: the ML-DSA Multikey, with a DID.

        Raises:
          PolicyError: the keys of ``did`` are pinned already, or a key is not
            one the policy file would load, with the file's message.
          TypeError: a DID without its Ed25519 key, or an identity with keys
            given beside it.

        Example::

            from vouch import AgentIdentity
            from vouch.policy import Rules

            boss = AgentIdentity(persist=False)
            rules = Rules(target="crm", roots=[boss.did]).trust_key(boss)
            print(rules.policy().trust.keys[boss.did].mldsa.startswith("u"))  # True
        """
        if not isinstance(did, str):
            if ed25519 is not None or mldsa is not None:
                raise TypeError("trust_key takes an identity alone, or a DID and its keys")
            did, ed25519, mldsa = _keys_of(did)
        elif not did or not isinstance(ed25519, str):
            raise TypeError("trust_key takes the DID and its Ed25519 Multikey as text")
        top = _copy(self._top)
        trust = top.get("trust")
        trust = dict(trust) if isinstance(trust, Mapping) else {}
        keys = trust.get("keys")
        keys = dict(keys) if isinstance(keys, Mapping) else {}
        if did in keys:
            raise PolicyError(f"the keys of {did} are pinned twice: pin them once")
        pin: Dict[str, Any] = {"ed25519": ed25519}
        if mldsa is not None:
            pin["mldsa"] = mldsa
        keys[did] = pin
        trust["keys"] = keys
        top["trust"] = trust
        made = Rules.__new__(Rules)
        made._top = top
        made._entries = self._entries
        made._policy = made._read()
        return made

    def to_dict(self) -> Dict[str, Any]:
        """The policy document these rules are, as ``vouch-policy.json``
        holds it. Save it with ``json.dump`` when the rules outgrow the code."""
        blocks: List[Dict[str, Any]] = []
        for did, entry in self._entries:
            if not blocks or blocks[-1]["did"] != did:
                blocks.append({"did": did, "allow": []})
            blocks[-1]["allow"].append(dict(entry))
        return {**_copy(self._top), "rules": blocks}

    def policy(self, *, env: Optional[Mapping[str, str]] = None) -> Policy:
        """The :class:`~vouch.policy.Policy`, read by the loader the file goes
        through. ``env`` is the environment the loader reads
        (``VOUCH_REPLAY_STORE``); default ``os.environ``, as for a file.

        Raises:
          PolicyError: the environment makes it unusable (a bad replay store).
        """
        if env is not None and not env:
            return self._policy
        return Policy.from_dict(_as_file(self.to_dict()), source=SOURCE, env=env)

    def __len__(self) -> int:
        return len(self._entries)

    def __bool__(self) -> bool:
        """Always True, even with no rule: ``Rules()`` is a policy that allows
        nothing, never "no policy"."""
        return True

    def __repr__(self) -> str:
        target = self._top.get("target")
        named = f"target={target!r}, " if target is not None else ""
        return f"Rules({named}{len(self._entries)} rule{'' if len(self._entries) == 1 else 's'})"

    def _read(self) -> Policy:
        """The document, through the file's loader. Raises its PolicyError."""
        return Policy.from_dict(_as_file(self.to_dict()), source=SOURCE, env={})


def _keys_of(identity: Any) -> Tuple[str, str, Optional[str]]:
    """The DID, the Ed25519 Multikey and the ML-DSA Multikey (or None) of an
    identity: an AgentIdentity or a Signer.

    Raises:
      TypeError: it is neither.
    """
    signer = getattr(identity, "signer", identity)
    did = getattr(signer, "did", None)
    multikey = getattr(signer, "get_public_key_multikey", None)
    if not isinstance(did, str) or not callable(multikey):
        raise TypeError("trust_key takes a DID, an AgentIdentity or a Signer")
    has_mldsa = getattr(signer, "_mldsa_public", None) is not None or signer.has_saved_mldsa_key()
    mldsa = signer.public_key_mldsa_multikey() if has_mldsa else None
    return did, multikey(), mldsa


def _as_file(document: Dict[str, Any]) -> Dict[str, Any]:
    """``document`` as a policy file holding it reads back: written as JSON
    text and read by the file's own parser. A value JSON cannot hold
    (``NaN``, infinity, a set, an object), half of a Unicode character (a lone
    surrogate) or a key that is not text is refused, as the file could not
    hold it."""
    try:
        text = json.dumps(document, allow_nan=False, ensure_ascii=False)
    except (TypeError, ValueError) as e:
        raise PolicyError(f"{SOURCE}: holds a value a policy file cannot hold ({e})") from e
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError:
        raise PolicyError(
            f"{SOURCE}: holds half of a Unicode character (a lone surrogate), which a policy "
            "file cannot hold"
        ) from None
    read, problems = parse_policy_text(raw, SOURCE)
    if problems:
        pointer, message = problems[0]
        raise PolicyError(f"{SOURCE}: {pointer or '/'}: {message}")
    if read != document:
        raise PolicyError(
            f"{SOURCE}: holds a key that is not text, which a policy file cannot hold. "
            "Write each key as text"
        )
    return read


def _as_list(value: Any) -> Any:
    """A list or tuple as the JSON array it stands for. Anything else stays
    as it is, for the loader to refuse as the file's loader would."""
    return list(value) if isinstance(value, (list, tuple)) else value


def _copy(value: Any) -> Any:
    """A deep copy of plain JSON values, so a document handed out cannot
    change these rules."""
    if isinstance(value, Mapping):
        return {k: _copy(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_copy(v) for v in value]
    return value
