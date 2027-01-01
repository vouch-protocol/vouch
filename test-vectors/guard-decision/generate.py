"""
Generate the guard's vectors, from the Python guard.

    PYTHONPATH=. python test-vectors/guard-decision/generate.py [--check]

``vector.json`` holds whole decisions: a policy, a credential, a call, the time,
what the host fetched and what the replay store said, and the decision that
follows. ``steps.json`` holds the same work cut into rounds, for a guard that
asks its host for one thing after another. README.md says what each member is.

Every key comes from a fixed seed and the clock stands still, so the files come
out the same each time. The post-quantum credentials are taken from
``../require-suites/vector.json``, since a new post-quantum signature differs
each time.

``decide`` and ``step`` below are also what tests/test_guard_decision_vector.py
runs, so the stored files are checked against the guard on every test run.
"""

import base64
import copy
import importlib.util
import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from unittest import mock

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parent

CLOCK = datetime(2026, 12, 1, 10, 1, 0, tzinfo=timezone.utc)
CONTEXTS = ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"]

#: What a host can be asked for, in the order the guard asks.
KINDS = ("documents", "logs", "statusLists", "authority", "lastPulse", "epochs")
#: A status list the host had kept, fetched again. Nobody names it in ``can``.
AGAIN = "freshStatusLists"

#: The steps of the guard, as vouch/guard/_engine.py numbers them.
STEPS = {
    1: "read the credential",
    2: "is the issuer trusted",
    3: "is the credential for this call",
    4: "how long it lasts, and does it need a chain",
    5: "the rules",
    6: "verify it",
    8: "freshness, and who is calling",
    9: "mark it used",
    10: "allow",
}

#: Reasons a check of one call cannot give, and who gives them.
REASONS_ELSEWHERE = {
    "request body too large": "the web guard gives it before it asks for a decision",
    "tool is not protected": "the MCP guard gives it before it asks for a decision",
    "too many credential checks in progress": "depends on how many checks run at one time",
    "too many credential checks in progress for this issuer": (
        "depends on how many checks run at one time"
    ),
    "malformed rules": "a guard with rules that do not load is never made: see start",
    "audit not written": (
        "the guard gives it after the decision, when the policy requires an audit entry and it "
        "could not be written: see test-vectors/guard-audit"
    ),
}

ONLY_THE_THREE = "Only these SDKs check the caller's SPIFFE ID so far."
NO_AUTHORITY_IN_GO = (
    "The Go guard has no authority source, so it refuses such a policy at the start."
)
NO_TEMPLATE_IN_GO = "The Go guard takes the finished resource, so nothing there can fail to fit."
NO_DOCUMENT_IN_GO = "The Go guard asks its host for a key, and does not see the DID document."
ALL = ("python", "typescript", "go", "rust", "cpp", "dotnet", "java", "swift")
NOT_GO = [name for name in ALL if name != "go"]
KEEPS_LISTS = [name for name in ALL if name not in ("typescript", "go")]
KEEPS_NONE = "The TypeScript and Go guards ask their host for a status list one time only."


#: The largest clock skew a guard may allow, in seconds. A used credential is
#: remembered until its end and this long after it, whatever the skew of the
#: guard that marks it, so that every guard on one store can rely on it.
LARGEST_SKEW = 120

#: What an SDK does not do yet, and the branch that brings it. ``build`` stops
#: when Python does it, so that nobody forgets to take it away.
WAITING: Dict[str, Any] = {}


def kept_until(credential: str) -> float:
    """When a store may forget a used credential, in seconds since 1970."""
    from vouch.timefmt import parse_protocol_time

    until = parse_protocol_time(json.loads(credential)["validUntil"])
    return until.timestamp() + LARGEST_SKEW


def text_of(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


NOW = text_of(CLOCK)


def at(seconds: int) -> str:
    """The time so many seconds after the vector's clock."""
    return text_of(CLOCK + timedelta(seconds=seconds))


# ---------------------------------------------------------------------------
# The guard, with everything it needs handed over
# ---------------------------------------------------------------------------


class Missing(Exception):
    """Something the host was not asked for yet."""


class Host:
    """What one check may ask for. It writes down what was asked."""

    def __init__(self, case: Dict[str, Any], store: str) -> None:
        self.credential = case.get("credential")
        self.can = case.get("can", list(KINDS))
        self.answers = case.get("answers", {})
        self.store = store
        self.asked: Dict[str, List[str]] = {}
        self.missing: Dict[str, List[str]] = {}
        self.seen: Dict[str, str] = {}
        self.replay: Optional[Dict[str, Any]] = None

    def get(self, kind: str, name: str) -> Any:
        """The answer for ``name``, or an error when there is none."""
        if kind not in self.can and kind != AGAIN:
            raise LookupError(f"{kind} cannot be asked for here")
        asked = self.asked.setdefault(kind, [])
        if name not in asked:
            asked.append(name)
        given = self.answers.get(kind, {})
        if name not in given:
            missing = self.missing.setdefault(kind, [])
            if name not in missing:
                missing.append(name)
            raise Missing(name)
        if given[name] is None:
            raise LookupError(f"{name} could not be fetched")
        return copy.deepcopy(given[name])

    def keeps_lists(self) -> bool:
        lists = self.answers.get("statusLists", {}).values()
        return any("kept" in given for given in lists if given is not None)

    def status_list(self, url: str, usable: Any = None, **options: Any) -> Any:
        """The status list at ``url``, as the SDK's own fetcher gives it: a list
        it had kept is used while ``usable`` says so, and else fetched again."""
        given = self.get("statusLists", url)
        if "kept" not in given:
            return given
        if usable is None or usable(given["list"]):
            return given["list"]
        return self.get(AGAIN, url)

    def document(self, did: str) -> Any:
        from vouch.did import web, webvh

        if did.startswith("did:webvh:"):
            log = self.get("logs", did)
            resolved = webvh._resolve_for_verifier(
                did,
                timeout=5,
                record=Record(log["seen"], self.seen),
                fetch=lambda url: log["text"].encode("utf-8"),
            )
            return resolved.document
        return web.DIDDocument.from_json(self.get("documents", did))

    def check_and_mark_sync(self, key: str, expires_at: float, now: float) -> bool:
        # What the guard itself gave the store, so the vector holds the real end.
        self.replay = {"key": key, "expiresAt": expires_at}
        if self.store == "error":
            raise ConnectionError("the replay store did not answer")
        return self.store == "first"


class Listed:
    """This server's revoked list, as one text."""

    problem = None

    def __init__(self, text: str) -> None:
        self._text = text

    def text(self) -> str:
        return self._text


class Record:
    """The did:webvh versions a host has seen: one of them, and those it is
    told to keep."""

    def __init__(self, seen: Optional[str], kept: Dict[str, str]) -> None:
        self._seen = seen
        self._kept = kept

    def get(self, did: str) -> Optional[str]:
        return self._seen

    def put(self, did: str, version: str) -> None:
        self._kept[did] = version


def epoch_from(did: str, given: Dict[str, Any]) -> Any:
    """The epoch that counts, of what each authority said. The guard says which
    authorities do not count while it asks."""
    from vouch.status.authority import AuthorityEpochs

    if "by" not in given:
        return given["epoch"]
    said = AuthorityEpochs({Party(40).did: None})
    said._highest[did] = dict(given["by"])
    return said.epoch(did)


class EpochSource:
    def __init__(self, host: Host) -> None:
        self._host = host

    def epoch(self, did: str) -> Any:
        return epoch_from(did, self._host.get("epochs", did))


def facts_of(did: str, given: Dict[str, Any]) -> Any:
    from vouch.guard import AuthorityFacts

    if isinstance(given.get("lastSeenEpoch"), dict):
        given = dict(given, lastSeenEpoch=epoch_from(did, given["lastSeenEpoch"]))

    names = {
        "lastSeenEpoch": "last_seen_epoch",
        "currentStatus": "current_status",
        "liveCosignOk": "live_cosign_ok",
        "state": "state",
        "trustedAuthorities": "trusted_authorities",
        "livePassEpoch": "live_pass_epoch",
        "equivocations": "equivocations",
        "equivocationKeys": "equivocation_keys",
    }
    return AuthorityFacts(**{names[key]: value for key, value in given.items()})


def policy_from(text: str) -> Any:
    from vouch.policy import Policy
    from vouch.policy._file import parse_policy_text

    document, problems = parse_policy_text(text.encode("utf-8"), "<vector>")
    return Policy.from_dict(document, source="<vector>", env={}, _problems=problems)


def guard_for(case: Dict[str, Any], host: Host) -> Any:
    from vouch.guard import Guard
    from vouch.timefmt import parse_protocol_time

    options: Dict[str, Any] = {}
    if "authority" in host.can:
        options["authority_source"] = lambda did, live_pass: facts_of(
            did, host.get("authority", did)
        )
    if "epochs" in host.can:
        options["epochs"] = EpochSource(host)
    if "lastPulse" in host.can:
        options["last_pulse"] = lambda did: host.get("lastPulse", did)["at"]
    if case.get("escrowKey") is not None:
        options["escrow_key"] = case["escrowKey"]
    if case.get("spiffe") is not None:
        from vouch.identity.spiffe import SpiffeBindings

        options["spiffe"] = SpiffeBindings(
            case["spiffe"]["bindings"],
            trust_domains=case["spiffe"].get("trustDomains"),
            accept_presented=case["spiffe"].get("acceptPresented", False),
        )
    guard = Guard(
        policy_from(case["policy"]),
        replay_store=host,
        # Without one, the guard uses the SDK's own fetcher, which keeps lists.
        # ``run`` puts the host in its place.
        status_fetch=None if host.keeps_lists() else host.status_list,
        clock=lambda: parse_protocol_time(case["now"]),
        **options,
    )
    if case.get("revokedList") is not None:
        guard._revoked = Listed(case["revokedList"])
    return guard


def call_for(given: Dict[str, Any]) -> Any:
    from vouch.guard import Call

    names = {
        "action": "action",
        "resource": "resource",
        "resourceAsSent": "resource_as_sent",
        "resourceError": "resource_error",
        "target": "target",
        "tier": "tier",
        "amount": "amount",
        "consume": "consume",
        "livePass": "live_pass",
        "peerSpiffeId": "peer_spiffe_id",
        "spiffeBinding": "spiffe_binding",
    }
    return Call(**{names[key]: copy.deepcopy(value) for key, value in given.items()})


def passport_of(p: Any) -> Optional[Dict[str, Any]]:
    """A verified credential, in the shape of the core's passport."""
    if p is None:
        return None
    return {
        "sub": p.sub,
        "issuer": p.issuer,
        "validFrom": p.valid_from,
        "validUntil": p.valid_until,
        "credentialId": p.credential_id,
        "intent": p.intent,
        "reputationScore": p.reputation_score,
        "delegationChain": [
            {
                "issuer": link.issuer,
                "subject": link.subject,
                "intent": link.intent,
                "validFrom": link.valid_from,
                "validUntil": link.valid_until,
                "parentProofValue": link.parent_proof_value,
            }
            for link in p.delegation_chain
        ],
        "parentGrantDigest": p.parent_grant_digest,
        # As the core says it: only when a grant alone names the key.
        **({"keyNamedBy": p.key_named_by} if p.key_named_by is not None else {}),
    }


class Lines(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        line = record.getMessage()
        if line.startswith(("ALLOW", "DENY")):
            self.lines.append(line.rstrip())


def run(case: Dict[str, Any], store: Optional[str] = None) -> Any:
    """``(decision, host)`` for one case."""
    from vouch import verifier
    from vouch.guard import _engine

    host = Host(case, store or case.get("store", "first"))
    guard = guard_for(case, host)
    tiers: List[str] = []
    fresh = _engine.freshness_refusal

    def noted(**given: Any) -> Any:
        tiers.append(given["tier_name"])
        return fresh(**given)

    seen = Lines()
    logger = logging.getLogger("vouch.guard")
    level, passed_on = logger.level, logger.propagate
    logger.addHandler(seen)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        with (
            mock.patch.object(_engine, "freshness_refusal", noted),
            mock.patch.object(
                _engine.DidDocumentCache, "load", lambda self, did, timeout: host.document(did)
            ),
            mock.patch("vouch.status.list._default_fetch", host.status_list),
            mock.patch.object(
                verifier, "_fetch_document", lambda did, *given, **named: host.document(did)
            ),
        ):
            decision = guard.check(case["credential"], call_for(case["call"]))
    finally:
        logger.removeHandler(seen)
        logger.setLevel(level)
        logger.propagate = passed_on
    out = {
        "allowed": decision.allowed,
        "reason": decision.reason,
        "detail": decision.detail,
        "issuer": decision.issuer,
        "ruleId": decision.rule_id,
        "tier": tiers[-1] if tiers else None,
        "note": decision.note,
        "log": seen.lines[-1],
        "code": getattr(decision, "code", None),
        "passport": passport_of(decision.passport),
    }
    return out, host


def decide(case: Dict[str, Any]) -> Dict[str, Any]:
    """What the guard says to one case: the decision, what it asked the replay
    store, and what it asked the host to fetch."""
    decision, host = run(case)
    if host.missing:
        raise AssertionError(f"{case['name']}: no answer in the case for {host.missing}")
    return {
        "expect": decision,
        "replay": host.replay,
        "seen": host.seen,
        "asked": host.asked,
    }


#: These three are asked for in one round, the last one.
TOGETHER = ("authority", "lastPulse", "epochs")


def keeps_long_enough(case: Dict[str, Any]) -> bool:
    """Whether the Python guard gives the store validUntil plus the largest
    skew, so every guard on one store can rely on it."""
    host = run(case)[1]
    return host.replay is not None and host.replay["expiresAt"] == kept_until(case["credential"])


def step(case: Dict[str, Any], answers: Dict[str, Any]) -> Dict[str, Any]:
    """One round: what the guard does with the answers it has so far."""
    given = dict(case, answers=answers)
    decision, host = run(given, "first")
    if set(host.missing) & set(TOGETHER):
        return {"next": "fetch", "fetch": asked_together(case, answers, host)}
    if host.missing:
        return {"next": "fetch", "fetch": host.missing}
    if host.replay is None:
        return {"next": "done", "decision": decision, "seen": host.seen}
    return {
        "next": "mark",
        "replay": host.replay,
        "seen": host.seen,
        "ifFirst": decision,
        "ifUsed": run(given, "used")[0],
        "ifFailed": without_error_name(run(given, "error")[0]),
    }


def asked_together(case: Dict[str, Any], answers: Dict[str, Any], host: Host) -> Dict[str, Any]:
    """Everything the guard still wants to ask an authority. The Python guard
    asks for one thing at a time, so go on with answers it is content with, to
    see what it asks next."""
    seen = copy.deepcopy(answers)
    fetch: Dict[str, List[str]] = {}
    while host.missing:
        for kind, names in host.missing.items():
            for name in names:
                epoch = recorded_epoch(case, name)
                seen.setdefault(kind, {})[name] = {
                    "authority": {
                        "lastSeenEpoch": epoch or 1,
                        "livePassEpoch": epoch or 1,
                        "liveCosignOk": True,
                    },
                    "lastPulse": {"at": None},
                    "epochs": {"epoch": epoch},
                }[kind]
                fetch.setdefault(kind, []).append(name)
        host = run(dict(case, answers=seen), "first")[1]
    return {kind: fetch[kind] for kind in TOGETHER if kind in fetch}


def recorded_epoch(case: Dict[str, Any], did: str) -> Any:
    """The epoch the credential's grant to ``did`` was made in, or None."""
    subject = json.loads(case["credential"])["credentialSubject"]
    for link in subject.get("delegationChain", []):
        wants = link["parentCredential"]["credentialSubject"]["intent"]
        if wants["delegatee"] == did:
            return wants.get("delegateeEpoch")
    return None


def without_error_name(decision: Dict[str, Any]) -> Dict[str, Any]:
    """``decision`` without the name of the store's error, which only the host
    knows."""
    if decision["note"] is None:
        return decision
    log = decision["log"].replace(f" [{decision['note']}]", "", 1)
    return dict(decision, note=None, log=log)


def start(policy: str, can: Iterable[str]) -> Optional[str]:
    """Why a guard is not made for a policy, or None when it is."""
    from vouch.exceptions import PolicyError

    try:
        guard_for({"policy": policy}, Host({"can": list(can)}, "first"))
    except PolicyError as problem:
        return str(problem)
    return None


# ---------------------------------------------------------------------------
# Who is who
# ---------------------------------------------------------------------------


class Party:
    """Somebody who signs, with a key from a fixed seed."""

    def __init__(self, seed: int, did: Optional[str] = None, raw: Optional[bytes] = None) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from vouch.crypto.multikey import encode_ed25519_public

        self.key = Ed25519PrivateKey.from_private_bytes(raw or bytes([seed]) * 32)
        public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.raw = public
        self.multikey = encode_ed25519_public(public)
        self.did = did or f"did:key:{self.multikey}"

    def sign(self, document: Dict[str, Any], created: Optional[datetime] = None) -> Dict[str, Any]:
        """``document`` with one proof (an earlier one is left out)."""
        from vouch.crypto import data_integrity

        body = {key: value for key, value in document.items() if key != "proof"}
        method = data_integrity.signer_verification_method(self.did)
        return dict(
            body,
            proof=data_integrity.build_proof(body, self.key, method, created=created or CLOCK),
        )

    def document(self, **changes: Any) -> Dict[str, Any]:
        """Its DID document."""
        method = f"{self.did}#key-1"
        out = {
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1",
            ],
            "id": self.did,
            "verificationMethod": [
                {
                    "id": method,
                    "type": "Multikey",
                    "controller": self.did,
                    "publicKeyMultibase": self.multikey,
                }
            ],
            "assertionMethod": [method],
        }
        out.update(changes)
        return out


COUNT = {"ids": 0}


def credential(
    party: Party,
    intent: Any,
    *,
    start: int = -60,
    seconds: int = 300,
    status: Any = None,
    subject: Optional[Dict[str, Any]] = None,
    **changes: Any,
) -> Dict[str, Any]:
    """A signed credential. ``start`` is counted from the vector's clock."""
    COUNT["ids"] += 1
    body: Dict[str, Any] = {
        "@context": CONTEXTS,
        "id": f"urn:uuid:00000000-0000-4000-8000-{COUNT['ids']:012x}",
        "type": ["VerifiableCredential", "VouchCredential"],
        "issuer": party.did,
        "validFrom": at(start),
        "validUntil": at(start + seconds),
        "credentialSubject": {
            "id": party.did,
            "vouchVersion": "1.0",
            **({} if intent is ... else {"intent": intent}),
            **(subject or {}),
        },
    }
    if status is not None:
        body["credentialStatus"] = status
    body.update(changes)
    return party.sign({key: value for key, value in body.items() if value is not ...})


def under(grants: List[Dict[str, Any]], intent: Dict[str, Any]) -> Dict[str, Any]:
    """The part of a credential that shows whose grants it is signed under."""
    from vouch.delegation.grants import chain_links

    return {"delegationChain": chain_links(grants, intent)}


def sub_grant(
    party: Party, parent: Dict[str, Any], intent: Dict[str, Any], **more: Any
) -> Dict[str, Any]:
    from vouch.delegation.grants import grant_digest

    return credential(party, intent, subject={"parentGrantDigest": grant_digest(parent)}, **more)


#: A status list with nothing set, and one with only its first entry set. Kept as
#: text, since two zlib versions may pack the same bits in two ways.
NONE_SET = "uH4sIAAAAAAAC_-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
FIRST_SET = "uH4sIAAAAAAAC_-3BIQEAAAACIKc73RkWoAEAAAAAAAAAAAAAAAAAAADeBuRZQ2cAQAAA"


def status_list(
    party: Party, url: str, bits: str, *, purpose: str = "revocation", start: int = -60, **changes
) -> Dict[str, Any]:
    body = {
        "@context": CONTEXTS[:1],
        "id": url,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": party.did,
        "validFrom": at(start),
        "validUntil": at(start + 30 * 86400),
        "credentialSubject": {
            "id": f"{url}#list",
            "type": "BitstringStatusList",
            "statusPurpose": purpose,
            "encodedList": bits,
        },
    }
    body.update(changes)
    return party.sign({key: value for key, value in body.items() if value is not ...})


def entry(url: str, purpose: str = "revocation") -> Dict[str, Any]:
    return {
        "id": f"{url}#0",
        "type": "BitstringStatusListEntry",
        "statusPurpose": purpose,
        "statusListIndex": "0",
        "statusListCredential": url,
    }


def live_pass(
    party: Party,
    subject: str,
    *,
    start: int = -60,
    seconds: int = 600,
    issuers: Any = None,
    **more: Any,
) -> Dict[str, Any]:
    """A live pass from a heartbeat vitals service, or from several."""
    return party.sign(
        {
            "@context": CONTEXTS[:1],
            "type": ["VerifiableCredential", "LivePass"],
            "issuer": party.did if issuers is None else [each.did for each in issuers],
            "validFrom": at(start),
            "validUntil": at(start + seconds),
            "credentialSubject": {
                "id": subject,
                "initialTrust": 1.0,
                "decayLambda": 0.0001,
                **more,
            },
        }
    )


class SignerOf:
    """A Party, as the SDK's builders take a signer."""

    def __init__(self, party: Party) -> None:
        self.did = party.did
        self._raw_priv = party.key
        self._sign_func = None

    def get_did(self) -> str:
        return self.did

    def verification_method_id(self) -> str:
        from vouch.crypto import data_integrity

        return data_integrity.signer_verification_method(self.did)


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------

TARGET = "files"
CARDS = "https://company.example/status/agents"
GRANTS = "https://company.example/status/grants"
FETCHES = ["documents", "logs", "statusLists"]
WHO_READS = [
    {"did": "*", "allow": [{"id": "read-reports", "action": "read", "resource": "reports/**"}]}
]


def compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def policy(trust: Dict[str, Any], **sections: Any) -> str:
    """A policy file's text. A section given as ``...`` is left out.

    Most cases are about another rule and use credentials with the Ed25519
    proof alone, so their policy opts out of the post-quantum default
    (``"credential": {"requirePostQuantum": false}``) unless the case says
    otherwise. ``credential=...`` leaves the section out: the real default."""
    document: Dict[str, Any] = {
        "version": 1,
        "target": TARGET,
        "trust": trust,
        "rules": WHO_READS,
    }
    document.update(sections)
    if "credential" not in sections:
        document["credential"] = {"requirePostQuantum": False}
    elif isinstance(sections["credential"], dict):
        document["credential"] = {"requirePostQuantum": False, **sections["credential"]}
    return compact({key: value for key, value in document.items() if value is not ...})


def intent(action: Any = "read", resource: Any = "reports/q3", **more: Any) -> Dict[str, Any]:
    out = {"action": action, "target": TARGET, "resource": resource}
    out.update(more)
    return {key: value for key, value in out.items() if value is not ...}


class Cases:
    def __init__(self) -> None:
        self.made: List[Dict[str, Any]] = []

    def add(
        self,
        name: str,
        step: int,
        policy_text: str,
        shown: Any,
        call: Optional[Dict[str, Any]] = None,
        *,
        note: str = "",
        languages: Optional[List[str]] = None,
        why: str = "",
        free_note: bool = False,
        **more: Any,
    ) -> Dict[str, Any]:
        """One case. ``shown`` is the credential: text, or an object."""
        case: Dict[str, Any] = {"name": name, "step": step}
        if note:
            case["note"] = note
        if languages is not None:
            case["languages"], case["why"] = languages, why
        case.update(
            {
                "policy": policy_text,
                "credential": shown if shown is None or isinstance(shown, str) else compact(shown),
                "call": call or {"action": "read", "resource": "reports/q3"},
                "now": more.pop("now", NOW),
                "revokedList": more.pop("revokedList", None),
                "can": more.pop("can", FETCHES),
                "answers": more.pop("answers", {}),
                "store": more.pop("store", "first"),
            }
        )
        case.update(more)
        if any(case["name"] == made["name"] for made in self.made):
            raise AssertionError(f"two cases are named {name!r}")
        case.update(decide(case))
        if case["expect"]["allowed"] != (step == 10):
            raise AssertionError(f"{name}: {case['expect']}")
        if free_note:
            case["freeNote"] = True
        self.made.append(case)
        return case

    def first(
        self, name: str, step: int, later: int, given: Dict[str, Any], mended: Dict[str, Any]
    ):
        """A case that fails twice, at ``step`` and at ``later``. ``mended``
        takes the first failure away, which shows that the second is real."""
        case = self.add(f"order: {name}", step, **given, beats=later)
        other = Cases().add(name, later, **{**given, **mended})
        for found in (case["expect"], other["expect"]):
            if found["allowed"]:
                raise AssertionError(f"{name}: allowed")
        if (case["expect"]["reason"], case["expect"]["detail"]) == (
            other["expect"]["reason"],
            other["expect"]["detail"],
        ):
            raise AssertionError(f"{name}: both failures read the same")


class History:
    """A did:webvh DID whose key was changed once, and that was then given up."""

    def __init__(self) -> None:
        script = VECTORS / "did-webvh" / "generate.py"
        spec = importlib.util.spec_from_file_location("vectors_did_webvh_logs", script)
        logs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(logs)

        place = "history.example"
        first = Party(8, f"did:webvh:{{SCID}}:{place}")
        log = logs.Log(place).create([1], at(-3 * 86400), logs.genesis([1]), first.document())
        self.did = log.did
        self.old, self.new = Party(8, self.did), Party(9, self.did)
        # The same first entry, and another second one.
        other = copy.deepcopy(log).update([1], at(-2 * 86400), {}, Party(7, self.did).document())
        self.other = other.entries[-1]["versionId"]
        log.update([1], at(-2 * 86400), {}, self.new.document())
        log.update([1], at(-86400), {"updateKeys": [], "deactivated": True})
        self.versions = [entry["versionId"] for entry in log.entries]
        self._log = log

    def text(self, entries: int) -> str:
        return self._log.truncated(entries).decode("utf-8")


def add_logs(add: Any) -> None:
    """The cases about did:webvh logs, and the version a host has seen."""
    history = History()
    trusted = policy({"issuers": [history.did]})
    v1, v2, v3 = history.versions
    old, new = (credential(party, intent()) for party in (history.old, history.new))
    for name, shown, entries, seen, step in (
        ("the key is in the DID's log, which is seen for the first time", old, 1, None, 10),
        ("the log is the one seen before", old, 1, v1, 10),
        ("the log has grown, and holds a new key", new, 2, v1, 10),
        ("the log has grown, and the old key signed the credential", old, 2, v1, 6),
        ("the log is older than the one seen, and the old key is still in it", old, 1, v2, 6),
        ("the version seen is not in the log", new, 2, history.other, 6),
        ("the DID was given up", new, 3, None, 6),
        ("the DID was given up since its log was seen", new, 3, v2, 6),
        ("the log is from before the DID was given up", new, 2, v3, 6),
    ):
        answer = {"text": history.text(entries), "seen": seen}
        add(f"logs: {name}", step, trusted, shown, answers={"logs": {history.did: answer}})
    changed = history.text(1).replace("history.example", "other.example")
    for name, answer in (
        ("could not be fetched", None),
        ("has a changed line", {"text": changed, "seen": None}),
        ("is empty", {"text": "", "seen": None}),
    ):
        add(f"logs: the DID's log {name}", 6, trusted, old, answers={"logs": {history.did: answer}})
    first_seen = {"text": history.text(1), "seen": None}
    add(
        "logs: an issuer that is not trusted is not looked up",
        2,
        policy({"issuers": [Party(2).did]}),
        old,
        answers={"logs": {history.did: first_seen}},
    )


def build_cases() -> List[Dict[str, Any]]:
    from vouch.guard._resource import STAR_FROM_FUNCTION

    COUNT["ids"] = 0
    out = Cases()
    add, first = out.add, out.first
    company, agent, helper, stranger = Party(1), Party(2), Party(3), Party(4)
    web = Party(5, "did:web:agent.example")
    web_company = Party(6, "did:web:company.example")

    only_agent = policy({"issuers": [agent.did]})
    roots = policy({"roots": [company.did]})
    good = credential(agent, intent())

    # -- 10 and 9: allowed, once --------------------------------------------
    add("a good credential", 10, only_agent, good)
    add("a good credential, used before", 9, only_agent, good, store="used")
    add(
        "a good credential, and the replay store does not answer",
        9,
        only_agent,
        good,
        store="error",
        free_note=True,
    )
    add(
        "a presentation is not marked as used",
        10,
        only_agent,
        good,
        {"action": "read", "resource": "reports/q3", "consume": False},
        store="error",
    )
    add(
        "the rule that allowed it has no name of its own",
        10,
        policy(
            {"issuers": [agent.did]},
            rules=[
                {
                    "did": agent.did,
                    "allow": [
                        {"action": "write", "resource": "reports/**"},
                        {"action": "read", "resource": "reports/*"},
                    ],
                }
            ],
        ),
        good,
    )

    # -- 1: read the credential ------------------------------------------------
    small = policy({"issuers": [agent.did]}, credential={"maxBytes": 1024})
    for name, shown in (
        ("no credential", None),
        ("an empty text", ""),
        ("text that is not JSON", "{nope"),
        ("only a space", " "),
        ("JSON with more after it", "{}{}"),
        ("NaN is not JSON", '{"issuer":NaN}'),
        ("a number too large for JSON readers", '{"issuer":1e999}'),
        ("a byte-order mark before the credential", "\ufeff" + compact(good)),
        ("a list", "[1]"),
        ("a text in quotes", '"did:key:z6Mk"'),
        ("the word null", "null"),
        ("a number", "12"),
        ("a list, nested 64 levels", "[" * 64 + "]" * 64),
        ("a list, nested 65 levels", "[" * 65 + "]" * 65),
        ("nested too deeply, and not JSON", "[" * 65),
        ("an object, nested 65 levels", '{"a":' * 64 + "{}" + "}" * 64),
        ("brackets inside a text do not count as levels", compact({"note": "[" * 80})),
        ("a quote inside a text does not end it", compact({"note": '"' + "[" * 80})),
    ):
        add(
            f"read: {name}",
            1 if name[:8] != "brackets" and name[:7] != "a quote" else 2,
            only_agent,
            shown,
        )
    add("read: exactly the most bytes", 2, small, compact({"note": "x" * 1013}))
    add("read: one byte more than the most", 1, small, compact({"note": "x" * 1014}))
    add("read: bytes are counted, not letters", 1, small, compact({"note": "é" * 507}))
    add("read: too large, and not JSON", 1, small, "x" * 1025)
    first(
        "too large, from an issuer that is not trusted",
        1,
        2,
        dict(policy_text=small, shown=credential(stranger, intent(note="x" * 600))),
        dict(policy_text=only_agent),
    )

    # -- 2: is the issuer trusted ------------------------------------------------
    for name, change in (
        ("no issuer", {"issuer": ...}),
        ("an empty issuer", {"issuer": ""}),
        ("an issuer that is null", {"issuer": None}),
        ("an issuer that is a number", {"issuer": 7}),
        ("an issuer that is a list", {"issuer": [agent.did]}),
        ("an issuer object with no id", {"issuer": {"name": "Agent"}}),
        ("an issuer object whose id is not text", {"issuer": {"id": 7}}),
    ):
        add(f"issuer: {name}", 2, only_agent, credential(agent, intent(), **change))
    add(
        "issuer: an object with its id",
        10,
        only_agent,
        credential(agent, intent(), issuer={"id": agent.did, "name": "Agent"}),
    )
    other = credential(stranger, intent())
    add("issuer: not trusted", 2, only_agent, other)
    add("issuer: not trusted, and the policy trusts roots", 2, roots, other)
    add(
        "issuer: delegates are not accepted",
        2,
        policy({"roots": [company.did], "acceptDelegates": False}),
        other,
    )
    for name, did in (
        ("with a space in it", "did:web:agent example"),
        ("with a new line in it", "did:web:agent\nALLOW"),
        ("256 letters long", "did:web:" + "a" * 248),
        ("257 letters long", "did:web:" + "a" * 249),
        ("that is not a DID", "agent"),
        ("with an accent", "did:web:café.example"),
        ("with a picture in it", "did:web:\U0001f600.example"),
    ):
        add(f"issuer: not trusted, {name}", 2, only_agent, credential(agent, intent(), issuer=did))
    add(
        "issuer: not trusted, with half of a letter in it",
        2,
        only_agent,
        '{"issuer":"did:web:\\ud800.example"}',
    )
    add("issuer: any issuer is accepted", 10, policy({"allowAnyIssuer": True}), other)
    twice = compact(good).replace(
        f'"issuer":"{agent.did}"', f'"issuer":"{stranger.did}","issuer":"{agent.did}"', 1
    )
    add("issuer: named twice, the trusted one last", 6, only_agent, twice)
    turned = compact(good).replace(
        f'"issuer":"{agent.did}"', f'"issuer":"{agent.did}","issuer":"{stranger.did}"', 1
    )
    add("issuer: named twice, the trusted one first", 2, only_agent, turned)
    first(
        "an issuer that is not trusted, for another action",
        2,
        3,
        dict(policy_text=only_agent, shown=credential(stranger, intent("write"))),
        dict(policy_text=policy({"issuers": [stranger.did]})),
    )

    # -- 3: is the credential for this call --------------------------------------
    for name, action in (
        ("another action", "write"),
        ("no action", ...),
        ("an action that is null", None),
        ("an action that is a number", 5),
        ("an action that is true", True),
        ("an action that is false", False),
        ("an action that is a list", ["read"]),
        ("an action in other letters", "Read"),
        ("an action with a quote in it", "it's"),
        ("an action with both quotes in it", 'it\'s "read"'),
        ("an action with a backslash in it", "a\\b"),
        ("an action with a new line in it", "read\nALLOW"),
        ("an action with a tab in it", "a\tb"),
        ("an action that is an object", {"b": 1, "a": 2}),
        ("a long action of letters with accents", "é" * 79),
        ("a long action of pictures", "\U0001f600" * 79),
        ("an action with spaces that do not show", "a\u00a0b\u200bc"),
        ("an action that is 1.0", 1.0),
        ("an action that is a very small number", 1e-7),
        ("an action that is a very large number", 1e21),
        ("an action that is more than a double can hold exactly", 2**53 + 1),
        ("an action of 78 letters", "x" * 78),
        ("an action of 79 letters", "x" * 79),
    ):
        add(f"call: {name}", 3, only_agent, credential(agent, intent(action)))
    add("call: no intent", 3, only_agent, credential(agent, ...))
    add("call: an intent that is text", 3, only_agent, credential(agent, "read"))
    add("call: another target", 3, only_agent, credential(agent, intent(target="mail")))
    add("call: no target in the credential", 3, only_agent, credential(agent, intent(target=...)))
    named = {"action": "read", "resource": "reports/q3", "target": "mail"}
    add("call: the call names another target", 3, only_agent, good, named)
    add(
        "call: the call names its own target, and so does the credential",
        10,
        policy(
            {"issuers": [agent.did]},
            rules=[
                {
                    "did": "*",
                    "allow": [{"action": "read", "target": "mail", "resource": "reports/**"}],
                }
            ],
        ),
        credential(agent, intent(target="mail")),
        named,
    )
    add(
        "call: the call names an empty target, and so does the credential",
        6,
        only_agent,
        credential(agent, intent(target="")),
        {"action": "read", "resource": "reports/q3", "target": ""},
    )
    no_target = policy(
        {"issuers": [agent.did]},
        target=...,
        rules=[
            {"did": "*", "allow": [{"action": "read", "target": "*", "resource": "reports/**"}]}
        ],
    )
    add("call: nobody names a target", 3, no_target, good)
    for name, resource in (
        ("another resource", "reports/q4"),
        ("no resource", ...),
        ("a resource that is a list", ["reports/q3"]),
        ("the same place written in another way", "reports//q3"),
    ):
        add(f"call: {name}", 3, only_agent, credential(agent, intent(resource=resource)))
    grant = credential(company, intent(resource="reports", delegatee=agent.did), seconds=3600)
    add(
        "call: a grant is not a credential for a call", 3, policy({"issuers": [company.did]}), grant
    )
    add(
        "call: a delegatee that is null still makes a grant",
        3,
        only_agent,
        credential(agent, intent(delegatee=None)),
    )

    # -- the amount
    pays = credential(agent, intent(amount=12))
    for name, spends, shown, step in (
        ("the same amount", 12, pays, 10),
        ("the same amount, written 12.0", 12.0, compact(pays).replace(":12}", ":12.0}"), 10),
        ("half a unit", 0.5, credential(agent, intent(amount=0.5)), 10),
        ("minus zero and zero", 0, credential(agent, intent(amount=-0.0)), 10),
        ("another amount", 50, pays, 3),
        ("the credential states none", 50, good, 3),
        ("the credential states it as text", 12, credential(agent, intent(amount="12")), 3),
        ("the credential states true for 1", 1, credential(agent, intent(amount=True)), 3),
        ("the largest amount", 2**53 - 1, credential(agent, intent(amount=2**53 - 1)), 10),
        ("the call spends more than can be compared", 2**53, pays, 3),
        ("the call spends far too much", 1e300, pays, 3),
    ):
        add(
            f"amount: {name}",
            step,
            only_agent,
            shown,
            {"action": "read", "resource": "reports/q3", "amount": spends},
        )
    add("amount: the call does not say, and the credential does", 10, only_agent, pays)

    # -- a resource made from a template
    failed: Dict[str, Any] = {"action": "read", "resource": None}
    for name, error in (
        ("why the template does not fit is told", "TemplateError: {path} is a list"),
        ("the template does not fit", "TemplateError"),
        ("the arguments have no one JSON form", "CanonicalizationError"),
        ("a resource function gave a name with a *", f"TemplateError: {STAR_FROM_FUNCTION}"),
    ):
        add(
            f"resource: {name}",
            3,
            only_agent,
            good,
            dict(failed, resourceError=error),
            languages=NOT_GO,
            why=NO_TEMPLATE_IN_GO,
        )
    sent = {"action": "read", "resource": "reports/q3/all", "resourceAsSent": "reports/q3"}
    for name, shown, step in (
        ("signed for the arguments as they were sent", good, 10),
        (
            "signed for the arguments with the defaults",
            credential(agent, intent(resource="reports/q3/all")),
            10,
        ),
        ("signed for neither", credential(agent, intent(resource="reports/q4")), 3),
    ):
        add(
            f"resource: {name}",
            step,
            only_agent,
            shown,
            sent,
            languages=NOT_GO,
            why=NO_TEMPLATE_IN_GO,
        )
    add(
        "order: a resource that cannot be made, for a grant",
        3,
        policy({"issuers": [company.did]}),
        grant,
        dict(failed, resourceError="TemplateError"),
        languages=NOT_GO,
        why=NO_TEMPLATE_IN_GO,
        beats=3,
    )

    q4 = {"action": "read", "resource": "reports/q4"}
    first(
        "a grant, for another action",
        3,
        3,
        dict(policy_text=only_agent, shown=credential(agent, intent("write", delegatee="x"))),
        dict(shown=credential(agent, intent("write"))),
    )
    first(
        "another action, and another target",
        3,
        3,
        dict(policy_text=only_agent, shown=credential(agent, intent("write", target="mail"))),
        dict(shown=credential(agent, intent(target="mail"))),
    )
    first(
        "another target, and another resource",
        3,
        3,
        dict(policy_text=only_agent, shown=credential(agent, intent(target="mail")), call=q4),
        dict(shown=good),
    )
    first(
        "another resource, and another amount",
        3,
        3,
        dict(policy_text=only_agent, shown=pays, call=dict(q4, amount=50)),
        dict(call={"action": "read", "resource": "reports/q3", "amount": 50}),
    )
    long = credential(agent, intent(), seconds=3601)
    first(
        "another resource, in a credential that lasts too long",
        3,
        4,
        dict(policy_text=only_agent, shown=long, call=q4),
        dict(call={"action": "read", "resource": "reports/q3"}),
    )

    # -- 4: how long it lasts, and does it need a chain -----------------------------
    add("lasts: exactly the most", 10, only_agent, credential(agent, intent(), seconds=3600))
    add("lasts: one second more than the most", 4, only_agent, long)
    minute = policy({"issuers": [agent.did]}, credential={"maxLifetime": "60s"})
    add("lasts: longer than this policy allows", 4, minute, good)
    showing = {"action": "read", "resource": "reports/q3", "consume": False}
    month = credential(agent, intent(), seconds=30 * 86400)
    add("lasts: a presentation may last longer", 10, only_agent, month, showing)
    add(
        "lasts: a presentation that lasts too long",
        4,
        only_agent,
        credential(agent, intent(), seconds=30 * 86400 + 1),
        showing,
    )
    add("lasts: a presentation used for a call", 4, only_agent, month)
    for name, change in (
        ("no end", {"validUntil": ...}),
        ("an end that is not a time", {"validUntil": "tomorrow"}),
        ("a start that is not a time", {"validFrom": "2026-12-01 10:00:00"}),
        ("an end before its start", {"validUntil": at(-120)}),
    ):
        add(f"lasts: {name}", 6, only_agent, credential(agent, intent(), **change))
    listed_too = policy({"issuers": [agent.did], "roots": [company.did]})
    add("chain: roots are set, and a listed issuer shows no grant", 4, listed_too, good)
    add("chain: a root signs a call itself", 10, roots, credential(company, intent()))
    needs_chain = policy({"roots": [company.did]}, checks={"chain": "required"})
    add("chain: every call needs one, a root's too", 4, needs_chain, credential(company, intent()))
    first(
        "a credential that lasts too long, with no chain",
        4,
        4,
        dict(policy_text=listed_too, shown=long),
        dict(shown=good),
    )
    never = [{"did": "*", "allow": [{"action": "read", "resource": "plans/**"}]}]
    first(
        "a credential that lasts too long, and the rules refuse the call",
        4,
        5,
        dict(policy_text=policy({"issuers": [agent.did]}, rules=never), shown=long),
        dict(shown=good),
    )

    # -- which hosts may be asked
    by_web = credential(web, intent())
    fetched = {"documents": {web.did: web.document()}}
    hosts = {"fetchHosts": ["agent.example"]}
    add(
        "hosts: the issuer's host is not on the list",
        4,
        policy({"issuers": [web.did]}, network={"fetchHosts": ["other.example"]}),
        by_web,
    )
    add(
        "hosts: the issuer's host is on the list",
        10,
        policy({"issuers": [web.did]}, network=hosts),
        by_web,
        answers=fetched,
    )
    add(
        "hosts: port 443 is the same host",
        10,
        policy({"issuers": [web.did]}, network={"fetchHosts": ["agent.example:443"]}),
        by_web,
        answers=fetched,
    )
    add(
        "hosts: another port is another host",
        4,
        policy({"issuers": [web.did]}, network={"fetchHosts": ["agent.example:8443"]}),
        by_web,
    )
    add(
        "hosts: a host under a listed one is another host",
        4,
        policy({"issuers": [web.did]}, network={"fetchHosts": ["example"]}),
        by_web,
    )
    add(
        "hosts: a pinned key is not fetched, so its host does not matter",
        10,
        policy({"keys": {web.did: web.multikey}}, network={"fetchHosts": ["other.example"]}),
        by_web,
    )

    # -- 5: the rules ---------------------------------------------------------------
    for name, rules, call in (
        (
            "nobody named this caller",
            [{"did": company.did, "allow": [{"action": "read", "resource": "**"}]}],
            {},
        ),
        ("no rule for this action", WHO_READS, {"action": "write"}),
        ("a rule for the action, for other places", WHO_READS, {"resource": "plans/a"}),
        ("a place that climbs out", WHO_READS, {"resource": "reports/../../plans"}),
        ("a place that climbs into another", WHO_READS, {"resource": "reports/../plans"}),
        ("a place that is only a slash", WHO_READS, {"resource": "/"}),
        ("an empty allow list", [{"did": "*", "allow": []}, *never], {}),
    ):
        wants = {"action": "read", "resource": "reports/q3", **call}
        add(
            f"rules: {name}",
            5,
            policy({"issuers": [agent.did]}, rules=rules),
            credential(agent, intent(wants["action"], wants["resource"])),
            wants,
        )
    tampered = copy.deepcopy(good)
    tampered["credentialSubject"]["intent"]["resource"] = "plans/a"
    plans = {"action": "read", "resource": "plans/a"}
    first(
        "a changed credential that the rules refuse does not hear the rules' reason",
        6,
        5,
        dict(policy_text=only_agent, shown=tampered, call=plans),
        dict(shown=credential(agent, intent(resource="plans/a"))),
    )

    # -- 6: verify it ------------------------------------------------------------------
    changed = copy.deepcopy(good)
    changed["credentialSubject"]["intent"]["note"] = "changed"
    forged = dict(credential(stranger, intent()), issuer=agent.did)
    signed_for = agent.sign(good, created=CLOCK)
    for name, shown in (
        ("changed after it was signed", changed),
        ("signed by somebody else", forged),
        ("no proof", {key: value for key, value in good.items() if key != "proof"}),
        ("a proof with no value", dict(good, proof=dict(good["proof"], proofValue=""))),
        ("a proof of another kind", dict(good, proof=dict(good["proof"], type="Other"))),
        (
            "a proof made for something else",
            dict(good, proof=dict(good["proof"], proofPurpose="authentication")),
        ),
        (
            "a proof that names another key",
            dict(
                good,
                proof=dict(
                    good["proof"],
                    verificationMethod=f"{stranger.did}#{stranger.multikey}",
                ),
            ),
        ),
        ("an unknown cryptosuite", dict(good, proof=dict(good["proof"], cryptosuite="other"))),
        ("a proof set of one", dict(good, proof=[good["proof"]])),
        ("an empty proof set", dict(good, proof=[])),
        ("the subject is a list", credential(agent, intent(), credentialSubject=[])),
        ("another type", credential(agent, intent(), type=["VerifiableCredential"])),
        ("it has ended", credential(agent, intent(), start=-400, seconds=300)),
        ("it has not started", credential(agent, intent(), start=60)),
    ):
        step = 3 if name == "the subject is a list" else 6
        add(f"verify: {name}", step, only_agent, shown)
    add("verify: signed again in the same way", 10, only_agent, signed_for)
    add(
        "verify: it ended within the clock skew",
        10,
        only_agent,
        credential(agent, intent(), start=-320, seconds=300),
    )
    no_skew = policy({"issuers": [agent.did]}, credential={"clockSkew": "0s"})
    add(
        "verify: it ended, and the policy allows no clock skew",
        6,
        no_skew,
        credential(agent, intent(), start=-320, seconds=300),
    )
    add(
        "verify: half of a letter in the text",
        6,
        only_agent,
        compact(good).replace('"action":"read"', '"action":"read","x":"\\ud800"', 1),
    )
    add(
        "verify: a member named twice",
        6,
        only_agent,
        compact(good).replace('"action":"read"', '"action":"write","action":"read"', 1),
    )

    # -- did:web and did:webvh
    trust_web = policy({"issuers": [web.did]})
    add("documents: the key is in the DID document", 10, trust_web, by_web, answers=fetched)
    for name, document in (
        ("could not be fetched", None),
        ("belongs to somebody else", web.document(id=stranger.did)),
        ("lists no key for signing", web.document(assertionMethod=[])),
        ("holds another key", dict(Party(7, web.did).document())),
        ("is empty", {}),
    ):
        add(
            f"documents: the DID document {name}",
            6,
            trust_web,
            by_web,
            answers={"documents": {web.did: document}},
        )
    add("documents: this host fetches none", 6, trust_web, by_web, can=["statusLists"])
    add(
        "documents: the policy fetches none",
        6,
        policy({"issuers": [web.did]}, network={"didResolution": False}),
        by_web,
    )
    pinned = policy({"keys": {web.did: web.multikey}})
    no_document = {"documents": {web.did: None}}
    add("documents: a pinned key needs no document", 10, pinned, by_web, answers=no_document)
    add(
        "documents: signed with another key than the pinned one",
        6,
        pinned,
        credential(Party(7, web.did), intent()),
        answers=no_document,
    )
    kept = json.loads((VECTORS / "require-suites" / "vector.json").read_text(encoding="utf-8"))
    both_keys = web.document()
    both_keys["verificationMethod"].append(
        {
            "id": f"{web.did}#key-2",
            "type": "Multikey",
            "controller": web.did,
            "publicKeyMultibase": kept["mldsaPublicKey"],
        }
    )
    both_keys["assertionMethod"].append(f"{web.did}#key-2")
    for name, text in (("a listed issuer", trust_web), ("a pinned issuer", pinned)):
        add(
            f"documents: {name} has a post-quantum key, and signs without it",
            6,
            text,
            by_web,
            answers={"documents": {web.did: both_keys}},
            languages=NOT_GO,
            why=NO_DOCUMENT_IN_GO,
        )
    add(
        "documents: an issuer that is not trusted is not looked up",
        2,
        only_agent,
        by_web,
    )
    add_logs(add)

    # -- grants
    def acting(
        who: Party, grants: List[Dict[str, Any]], wants: Optional[Dict[str, Any]] = None, **more
    ) -> Dict[str, Any]:
        wants = wants or intent()
        return credential(who, wants, subject=under(grants, wants), **more)

    by_grant = acting(agent, [grant])
    add("grants: a call under a root's grant", 10, roots, by_grant)
    add(
        "grants: a call under a listed issuer's grant",
        10,
        policy({"issuers": [company.did, agent.did]}),
        by_grant,
    )
    passed_on = sub_grant(agent, grant, intent(resource="reports", delegatee=helper.did))
    by_helper = acting(helper, [grant, passed_on])
    add("grants: a call under a grant that was passed on", 10, roots, by_helper)
    add(
        "grants: a grant lasts longer than the policy's maxGrantLifetime",
        6,
        policy({"roots": [company.did]}, credential={"maxGrantLifetime": "1m"}),
        by_grant,
    )
    add(
        "grants: a grant that lasts exactly the policy's maxGrantLifetime",
        10,
        policy({"roots": [company.did]}, credential={"maxGrantLifetime": "1h"}),
        by_grant,
    )
    self_made = credential(stranger, intent(resource="reports", delegatee=agent.did), seconds=3600)
    add(
        "grants: the chain starts with somebody who is no root",
        6,
        roots,
        acting(agent, [self_made]),
    )
    add(
        "grants: the grant was changed",
        6,
        roots,
        acting(agent, [dict(grant, validUntil=at(7200))], seconds=300),
    )
    add(
        "grants: delegates are not accepted",
        2,
        policy({"roots": [company.did], "acceptDelegates": False}),
        by_grant,
    )
    for name, wants, call in (
        ("another action", intent("write"), {"action": "write", "resource": "reports/q3"}),
        ("another place", intent(resource="plans/a"), plans),
    ):
        everything = [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}]
        add(
            f"grants: the call goes past its grant, {name}",
            6,
            policy({"roots": [company.did]}, rules=everything),
            acting(agent, [grant], wants),
            call,
        )
    capped = credential(
        company,
        intent(
            resource="reports",
            delegatee=agent.did,
            policy={"maxSpend": 100},
        ),
        seconds=3600,
    )
    for name, amount, step in (("within", 40, 10), ("over", 400, 6)):
        add(
            f"grants: the call spends {name} the grant's cap",
            step,
            roots,
            acting(agent, [capped], intent(amount=amount)),
            {"action": "read", "resource": "reports/q3", "amount": amount},
        )
    add(
        "grants: the grant has ended",
        6,
        roots,
        acting(
            agent,
            [credential(company, intent(delegatee=agent.did), start=-7200, seconds=3600)],
        ),
    )
    add(
        "grants: the grant has not started",
        6,
        roots,
        acting(agent, [credential(company, intent(delegatee=agent.did), start=600)]),
    )
    add(
        "grants: the credential lasts longer than its grant",
        6,
        roots,
        acting(agent, [credential(company, intent(delegatee=agent.did), seconds=120)], seconds=600),
    )
    copy_of = credential(
        agent, intent(resource="reports", delegatee=helper.did, replicaOf=agent.did), seconds=3600
    )
    more_copies = sub_grant(helper, copy_of, intent(resource="reports", delegatee=stranger.did))
    add(
        "grants: a running copy passes its grant on",
        6,
        policy({"roots": [agent.did]}),
        acting(stranger, [copy_of, more_copies]),
    )
    web_grant = credential(web_company, intent(resource="reports", delegatee=web.did), seconds=3600)
    by_both = acting(web, [web_grant])
    trust_company = policy({"roots": [web_company.did]})
    add(
        "grants: both keys are fetched, the root's first",
        10,
        trust_company,
        by_both,
        answers={"documents": {web_company.did: web_company.document(), web.did: web.document()}},
    )
    add(
        "grants: the root's key cannot be fetched, so the agent's is not asked for",
        6,
        trust_company,
        by_both,
        answers={"documents": {web_company.did: None}},
    )
    add(
        "grants: the grant is not genuine, so the agent's key is not asked for",
        6,
        trust_company,
        by_both,
        answers={"documents": {web_company.did: Party(7, web_company.did).document()}},
    )

    # -- status lists
    listed_card = credential(company, intent(), status=entry(CARDS))
    trust_co = policy({"issuers": [company.did]})
    none_set, first_set = (status_list(company, CARDS, bits) for bits in (NONE_SET, FIRST_SET))

    def told(published: Any, url: str = CARDS) -> Dict[str, Any]:
        return {"answers": {"statusLists": {url: published}}}

    add("status: not revoked", 10, trust_co, listed_card, **told(none_set))
    add("status: revoked", 6, trust_co, listed_card, **told(first_set))
    add(
        "status: suspended",
        6,
        trust_co,
        credential(company, intent(), status=entry(CARDS, "suspension")),
        **told(status_list(company, CARDS, FIRST_SET, purpose="suspension")),
    )
    add("status: the list could not be fetched", 6, trust_co, listed_card, **told(None))
    for name, published in (
        ("signed by somebody else", dict(status_list(stranger, CARDS, NONE_SET))),
        ("changed", dict(none_set, validUntil=at(40 * 86400))),
        ("another list", status_list(company, GRANTS, NONE_SET)),
        ("ended", status_list(company, CARDS, NONE_SET, start=-86400, validUntil=at(-3600))),
        ("with no start", status_list(company, CARDS, NONE_SET, validFrom=...)),
        (
            "31 days old",
            status_list(company, CARDS, NONE_SET, start=-31 * 86400, validUntil=at(60)),
        ),
    ):
        add(f"status: the list is no good, {name}", 6, trust_co, listed_card, **told(published))
    add(
        "status: this host fetches none",
        6,
        trust_co,
        listed_card,
        can=["documents"],
    )
    add(
        "status: the policy does not ask for it",
        10,
        policy({"issuers": [company.did]}, checks={"revocation": False}),
        listed_card,
    )
    for name, url in (
        ("http", "http://company.example/status/agents"),
        ("a user name", "https://me@company.example/status/agents"),
    ):
        add(
            f"status: the list's address has {name}",
            6,
            trust_co,
            credential(company, intent(), status=entry(url)),
        )
    add(
        "status: the list's host is not on the list of hosts",
        6,
        policy({"issuers": [company.did]}, network={"fetchHosts": ["other.example"]}),
        listed_card,
    )
    hour_old = status_list(company, CARDS, NONE_SET, start=-3700)
    for tier, step in (("sensitive", 10), ("critical", 6)):
        add(
            f"status: a list more than an hour old, for a {tier} call",
            step,
            trust_co,
            listed_card,
            {"action": "read", "resource": "reports/q3", "tier": tier},
            **told(hour_old),
        )

    # -- a list this host had kept
    def had_kept(published: Any) -> Dict[str, Any]:
        return {"kept": True, "list": published}

    once_more = {"languages": KEEPS_LISTS, "why": KEEPS_NONE}
    month_old = status_list(company, CARDS, NONE_SET, start=-31 * 86400, validUntil=at(60))
    not_its_own = status_list(stranger, CARDS, NONE_SET)
    for name, old_one, new_one, step in (
        ("it is still good, so it is not fetched again", none_set, ..., 10),
        ("it says revoked, so it is not fetched again", first_set, ..., 6),
        ("it is too old, and the new one is good", month_old, none_set, 10),
        ("it is too old, and the new one says revoked", month_old, first_set, 6),
        ("it is too old, and no new one can be fetched", month_old, None, 6),
        ("it is too old, and so is the new one", month_old, month_old, 6),
        ("another key signed it, and the new one is good", not_its_own, none_set, 10),
        ("another key signed both", not_its_own, not_its_own, 6),
    ):
        lists = {"statusLists": {CARDS: had_kept(old_one)}}
        if new_one is not ...:
            lists[AGAIN] = {CARDS: new_one}
        add(f"kept list: {name}", step, trust_co, listed_card, answers=lists, **once_more)
    add(
        "kept list: it is too old for a critical call only, and the new one is good",
        10,
        trust_co,
        listed_card,
        {"action": "read", "resource": "reports/q3", "tier": "critical"},
        answers={"statusLists": {CARDS: had_kept(hour_old)}, AGAIN: {CARDS: none_set}},
        **once_more,
    )

    listed_grant = credential(
        company,
        intent(resource="reports", delegatee=agent.did),
        seconds=3600,
        status=entry(GRANTS),
    )
    by_listed = acting(agent, [listed_grant])
    grants_none, grants_first = (
        status_list(company, GRANTS, bits) for bits in (NONE_SET, FIRST_SET)
    )
    add("status: the grant is not revoked", 10, roots, by_listed, **told(grants_none, GRANTS))
    add("status: the grant is revoked", 6, roots, by_listed, **told(grants_first, GRANTS))
    add("status: the grant's list could not be fetched", 6, roots, by_listed, **told(None, GRANTS))
    held = credential(
        company,
        intent(resource="reports", delegatee=agent.did),
        seconds=3600,
        status=entry(GRANTS, "suspension"),
    )
    add(
        "status: the grant is suspended",
        6,
        roots,
        acting(agent, [held]),
        **told(status_list(company, GRANTS, FIRST_SET, purpose="suspension"), GRANTS),
    )
    agent_list = "https://agent.example/status/calls"
    both_listed = acting(agent, [listed_grant], status=entry(agent_list))
    first(
        "the credential and its grant are both revoked",
        6,
        6,
        dict(
            policy_text=roots,
            shown=both_listed,
            answers={
                "statusLists": {
                    agent_list: status_list(agent, agent_list, FIRST_SET),
                    GRANTS: grants_first,
                }
            },
        ),
        dict(
            answers={
                "statusLists": {
                    agent_list: status_list(agent, agent_list, NONE_SET),
                    GRANTS: grants_first,
                }
            }
        ),
    )

    old_grants = status_list(company, GRANTS, NONE_SET, start=-31 * 86400, validUntil=at(60))
    add(
        "kept list: of two, only the one that is too old is fetched again",
        10,
        roots,
        both_listed,
        answers={
            "statusLists": {
                agent_list: had_kept(status_list(agent, agent_list, NONE_SET)),
                GRANTS: had_kept(old_grants),
            },
            AGAIN: {GRANTS: grants_none},
        },
        **once_more,
    )

    # -- this server's own revoked list
    from vouch.delegation.grants import _rule

    def content_digest(signed: Dict[str, Any]) -> str:
        """How a revoked list names a grant: whatever its proof says."""
        return _rule("contentDigest", grant=signed)

    def revoked(*entries: Dict[str, str]) -> str:
        return compact({"version": 1, "revoked": list(entries)})

    by_name = revoked({"did": agent.did})
    add(
        "revoked here: a list that names somebody else",
        10,
        only_agent,
        good,
        revokedList=revoked({"did": stranger.did}),
    )
    add("revoked here: an empty list", 10, only_agent, good, revokedList=revoked())
    add("revoked here: the agent", 6, only_agent, good, revokedList=by_name)
    add("revoked here: the agent who passed the grant on", 6, roots, by_helper, revokedList=by_name)
    add(
        "revoked here: the company at the top",
        6,
        roots,
        by_grant,
        revokedList=revoked({"did": company.did}),
    )
    add(
        "revoked here: the grant",
        6,
        roots,
        by_grant,
        revokedList=revoked({"grant": content_digest(grant)}),
    )
    add(
        "revoked here: the grant above the last one",
        6,
        roots,
        by_helper,
        revokedList=revoked({"grant": content_digest(grant)}),
    )
    add(
        "revoked here: the list cannot be read", 6, only_agent, good, revokedList="", free_note=True
    )
    add("revoked here: the list is damaged", 6, only_agent, good, revokedList="{", free_note=True)
    add(
        "revoked here: the list says more than this reader knows",
        6,
        only_agent,
        good,
        revokedList='{"version":1,"revoked":[],"strict":true}',
        free_note=True,
    )
    first(
        "a changed credential from an agent this server revoked",
        6,
        6,
        dict(policy_text=only_agent, shown=changed, revokedList=by_name),
        dict(shown=good),
    )
    first(
        "revoked here, and on its issuer's list",
        6,
        6,
        dict(
            policy_text=trust_co,
            shown=listed_card,
            revokedList=revoked({"did": company.did}),
            answers={"statusLists": {CARDS: first_set}},
        ),
        dict(revokedList=None),
    )

    # -- post-quantum proofs
    users = {"action": "read", "resource": "https://api.example.com/v1/users"}
    ed, ml, slh = (kept[key] for key in ("publicKey", "mldsaPublicKey", "slhdsa128PublicKey"))
    pq_did = kept["credentials"]["classical"]["issuer"]
    any_place = [{"did": "*", "allow": [{"id": "all", "action": "read", "resource": "**"}]}]

    def pq(key: Any, **settings: Any) -> str:
        return policy(
            {"keys": {pq_did: key}},
            target="users",
            rules=any_place,
            **({"credential": settings} if settings else {}),
        )

    by_default = policy({"keys": {pq_did: ed}}, target="users", rules=any_place, credential=...)
    for name, text, which, step in (
        ("one proof is refused by default", by_default, "classical", 6),
        (
            "the default takes the proof set",
            pq({"ed25519": ed, "mldsa": ml}),
            "Ed25519 and ML-DSA-44",
            10,
        ),
        ("one proof is enough when the policy opts out", pq(ed), "classical", 10),
        (
            "the policy asks for a post-quantum proof",
            pq(ed, requirePostQuantum=True),
            "classical",
            6,
        ),
        (
            "the policy asks for a post-quantum proof, and it is there",
            pq({"ed25519": ed, "mldsa": ml}, requirePostQuantum=True),
            "Ed25519 and ML-DSA-44",
            10,
        ),
        (
            "a pinned ML-DSA-44 key asks for its proof, even when the policy opts out",
            pq({"ed25519": ed, "mldsa": ml}),
            "classical",
            6,
        ),
        (
            "a pinned SLH-DSA key asks for its proof",
            pq({"ed25519": ed, "slhdsa128": slh}),
            "classical",
            6,
        ),
        (
            "a pinned SLH-DSA key, and its proof",
            pq({"ed25519": ed, "slhdsa128": slh}),
            "Ed25519 and SLH-DSA",
            10,
        ),
        (
            "the policy names all three suites, and one is not there",
            pq(
                {"ed25519": ed, "mldsa": ml},
                requireSuites=["eddsa-jcs-2022", "mldsa44-jcs-2024", "slhdsa128-jcs-2024"],
            ),
            "Ed25519 and ML-DSA-44",
            6,
        ),
        (
            "the policy names all three suites, and all are there",
            pq(
                {"ed25519": ed, "mldsa": ml, "slhdsa128": slh},
                requireSuites=["eddsa-jcs-2022", "mldsa44-jcs-2024", "slhdsa128-jcs-2024"],
            ),
            "all three",
            10,
        ),
    ):
        add(
            f"suites: {name}",
            step,
            text,
            kept["credentials"][which],
            users,
            answers={"documents": {pq_did: None}},
        )

    # -- 8: freshness ------------------------------------------------------------------
    vitals, second, third = Party(20), Party(21), Party(22)
    plain = {"action": "read", "resource": "reports/q3"}

    def fresh(tier: Dict[str, Any], who: Iterable[Party] = (vitals,), quorum: int = 1, **more):
        return policy(
            {"issuers": [agent.did, company.did]},
            freshness={"tiers": {"routine": tier}},
            heartbeat={"vitals": [p.did for p in who], "quorum": quorum},
            **more,
        )

    live = fresh({"requireSession": True})
    seen = live_pass(vitals, agent.did)
    faded = live_pass(vitals, agent.did, start=-3600, seconds=7200, decayLambda=0.01)
    add("session: none came", 8, live, good)
    add("session: a live one", 10, live, good, dict(plain, livePass=seen))
    add("session: a list with one", 10, live, good, dict(plain, livePass=[seen]))
    for name, shown in (
        ("about another agent", live_pass(vitals, helper.did)),
        ("from a vitals service the policy does not name", live_pass(second, agent.did)),
        ("made by the agent itself", live_pass(agent, agent.did)),
        ("that has ended", live_pass(vitals, agent.did, start=-900, seconds=600)),
        ("that starts later", live_pass(vitals, agent.did, start=900, seconds=600)),
        ("changed", dict(seen, validUntil=at(86400))),
        ("with no proof", {key: value for key, value in seen.items() if key != "proof"}),
        ("that is text", "live"),
        ("that is an empty object", {}),
        ("that is an empty list", []),
    ):
        add(f"session: one {name}", 8, live, good, dict(plain, livePass=shown))
    add("session: the trust has faded", 8, live, good, dict(plain, livePass=faded))
    add(
        "session: the trust has faded, and the tier asks for less",
        10,
        fresh({"requireSession": True, "trustThreshold": 0}),
        good,
        dict(plain, livePass=faded),
    )
    add(
        "session: none is needed, and a bad one came",
        8,
        fresh({"requireSession": False}),
        good,
        dict(plain, livePass=live_pass(second, agent.did)),
    )
    two = fresh({"requireSession": True}, (vitals, second, third), 2)
    each = [live_pass(party, agent.did, issuers=(vitals, second)) for party in (vitals, second)]
    together = dict(each[0], proof=[one["proof"] for one in each])
    for name, shown, step in (
        ("one vitals service where two are needed", seen, 8),
        ("two vitals services, on one live pass", together, 10),
        ("two vitals services, on a copy each", each, 10),
        ("two vitals services named, and one signed", each[0], 8),
        ("the same vitals service twice", [each[0], each[0]], 8),
        ("two live passes that are not the same", [seen, live_pass(second, agent.did)], 8),
    ):
        add(f"session: {name}", step, two, good, dict(plain, livePass=shown))
    add(
        "session: from a vitals service this server revoked",
        8,
        live,
        good,
        dict(plain, livePass=seen),
        revokedList=revoked({"did": vitals.did}),
    )

    # -- which tier counts
    strict_last = policy(
        {"issuers": [agent.did]},
        rules=[
            {
                "did": "*",
                "allow": [
                    {"id": "secret", "action": "read", "resource": "reports/x", "tier": "critical"},
                    {"id": "rest", "action": "read", "resource": "reports/**"},
                ],
            }
        ],
        freshness={
            "defaultTier": "sensitive",
            "tiers": {
                "routine": {"requireSession": False},
                "sensitive": {"requireSession": False},
                "critical": {"requireSession": True},
            },
        },
        heartbeat={"vitals": [vitals.did]},
    )
    secret = {"action": "read", "resource": "reports/x"}
    by_secret = credential(agent, intent(resource="reports/x"))
    add("tier: the policy's own for every call", 10, strict_last, good)
    add("tier: the rule's", 8, strict_last, by_secret, secret)
    add(
        "tier: the call's, over the rule's",
        10,
        strict_last,
        by_secret,
        dict(secret, tier="routine"),
    )
    add("tier: the call's, over the policy's", 8, strict_last, good, dict(plain, tier="critical"))
    add("tier: a name nobody knows is the strictest", 8, strict_last, good, dict(plain, tier="low"))

    # -- a session the server's authority still stands behind
    def authority(facts: Any, who: Party = agent) -> Dict[str, Any]:
        return {
            "can": [*FETCHES, "authority"],
            "answers": {"authority": {who.did: facts}},
            "languages": NOT_GO,
            "why": NO_AUTHORITY_IN_GO,
        }

    for name, tier, facts, step in (
        ("nothing is known, for a routine call", "routine", {}, 10),
        ("nothing is known, for a sensitive call", "sensitive", {}, 8),
        ("the epoch is the current one", "sensitive", {"lastSeenEpoch": 4, "livePassEpoch": 4}, 10),
        ("the epoch is an old one", "sensitive", {"lastSeenEpoch": 5, "livePassEpoch": 4}, 8),
        (
            "a critical call with no live co-signature",
            "critical",
            {"lastSeenEpoch": 4, "livePassEpoch": 4},
            8,
        ),
        (
            "a critical call with a live co-signature",
            "critical",
            {"lastSeenEpoch": 4, "livePassEpoch": 4, "liveCosignOk": True},
            10,
        ),
        (
            "the authority was suspended",
            "sensitive",
            {"lastSeenEpoch": 4, "livePassEpoch": 4, "currentStatus": "suspended"},
            8,
        ),
    ):
        add(
            f"authority: {name}", step, only_agent, good, dict(plain, tier=tier), **authority(facts)
        )
    add(
        "authority: it could not be asked",
        8,
        only_agent,
        good,
        free_note=True,
        **authority(None),
    )
    lineage = json.loads(
        (VECTORS / "heartbeat-equivocation" / "vector.json").read_text(encoding="utf-8")
    )
    copied = Party(0, raw=base64.b64decode(lineage["ed25519"]["seed_b64"]))
    proof = lineage["cases"][0]["proof"]
    add(
        "authority: the agent's key is held twice",
        8,
        policy({"issuers": [copied.did]}),
        credential(copied, intent()),
        **authority({"equivocations": [proof]}, copied),
    )

    # -- what was meant, sealed before it was done
    from vouch.heartbeat.intent import strict_rules
    from vouch.profiles.reasoning import build_justification, justification_digest

    witness = Party(30)
    sealed_tier = policy(
        {"issuers": [agent.did, company.did]},
        freshness={"tiers": {"routine": {"intentSealMaxAge": "60s"}}},
    )
    wants = intent()
    reasons = build_justification(
        wants, [{"type": "note", "text": "the user asked"}], commitment_level=4
    )
    signer = SignerOf(witness)

    def sealed(seconds_ago: Optional[int], who: Party = agent) -> Dict[str, Any]:
        receipt = None
        if seconds_ago is not None:
            receipt = witness.sign(
                strict_rules(
                    {
                        "fn": "buildEscrowReceipt",
                        "escrowDid": signer.did,
                        "escrowVerificationMethod": signer.verification_method_id(),
                        "agentDid": who.did,
                        "committedDigest": justification_digest(reasons),
                        "depositedAt": at(-seconds_ago),
                        "credentialId": "urn:uuid:00000000-0000-4000-9000-000000000001",
                    }
                ),
                created=CLOCK - timedelta(seconds=seconds_ago),
            )
        acted = strict_rules(
            {
                "fn": "signReasonedAction",
                "issuerDid": who.did,
                "verificationMethod": SignerOf(who).verification_method_id(),
                "intent": wants,
                "justification": reasons,
                "validFrom": at(-5),
                "credentialId": "urn:uuid:00000000-0000-4000-9000-000000000002",
                "includeReasoning": True,
                "escrowReceipt": receipt,
                **({} if seconds_ago is None else {"sealedAt": at(-seconds_ago)}),
            }
        )
        return credential(
            who,
            wants,
            start=-5,
            subject={"justification": acted["credentialSubject"]["justification"]},
        )

    with_key = {"escrowKey": witness.multikey}
    add("seal: fresh", 10, sealed_tier, sealed(10), **with_key)
    add("seal: none came", 8, sealed_tier, good, **with_key)
    add("seal: nobody witnessed it", 8, sealed_tier, sealed(None), **with_key)
    add("seal: too old", 8, sealed_tier, sealed(120), **with_key)
    add("seal: this guard has no key for the witness", 8, sealed_tier, sealed(10))
    add("seal: another witness", 8, sealed_tier, sealed(10), escrowKey=Party(31).multikey)
    add("seal: no tier asks for it", 10, only_agent, sealed(120))
    pulse = [*FETCHES, "lastPulse"]
    for name, answer, step in (
        ("before the seal", {"at": at(-30)}, 10),
        ("after the seal", {"at": at(-7)}, 8),
        ("not known", {"at": None}, 10),
    ):
        add(
            f"seal: the last pulse was {name}",
            step,
            sealed_tier,
            sealed(10),
            can=pulse,
            answers={"lastPulse": {agent.did: answer}},
            **with_key,
        )
    add(
        "seal: the last pulse could not be asked",
        8,
        sealed_tier,
        sealed(10),
        can=pulse,
        answers={"lastPulse": {agent.did: None}},
        free_note=True,
        **with_key,
    )
    add(
        "seal: the witness was revoked here",
        8,
        sealed_tier,
        sealed(10),
        revokedList=revoked({"did": witness.did}),
        **with_key,
    )

    # -- the epoch a grant was made in
    def in_epoch(epoch: Any) -> Dict[str, Any]:
        more = {} if epoch is ... else {"delegateeEpoch": epoch}
        return acting(
            agent,
            [
                credential(
                    company, intent(resource="reports", delegatee=agent.did, **more), seconds=3600
                )
            ],
        )

    counting = [*FETCHES, "epochs"]
    first_authority, second_authority = Party(40), Party(41)

    def said(*by: Any) -> Dict[str, Any]:
        """What the first authority said, and the second one."""
        both = (first_authority.did, second_authority.did)
        return {"by": {did: epoch for did, epoch in zip(both, by) if epoch is not None}}

    for name, recorded, answer, step in (
        ("the current one", 3, said(3), 10),
        ("an old one", 2, said(3), 8),
        ("one this guard has not seen", 4, said(3), 8),
        ("not written down", ..., said(3), 8),
        ("written as text", "3", said(3), 8),
        ("one no authority spoke of", 3, said(), 8),
        ("the current one, from a host that names no authority", 3, {"epoch": 3}, 10),
        ("one a host that names no authority knows nothing of", 3, {"epoch": None}, 8),
        ("two authorities disagree, and the higher one fits", 3, said(3, 2), 10),
        ("two authorities disagree, and the higher one does not fit", 3, said(3, 4), 8),
    ):
        asked = {} if recorded in (..., "3") else {"epochs": {agent.did: answer}}
        add(f"epoch: {name}", step, roots, in_epoch(recorded), can=counting, answers=asked)
    add(
        "epoch: it could not be asked",
        8,
        roots,
        in_epoch(3),
        can=counting,
        answers={"epochs": {agent.did: None}},
        free_note=True,
    )

    def state(party: Party, about: Party, epoch: int) -> Dict[str, Any]:
        """An authority's own signed word, for an SDK that keeps these itself."""
        return party.sign(
            {
                "@context": CONTEXTS,
                "id": f"urn:uuid:00000000-0000-4000-b000-{epoch:012x}",
                "type": ["VerifiableCredential", "AuthorityState"],
                "issuer": party.did,
                "validFrom": NOW,
                "validUntil": "2126-12-01T10:01:00Z",
                "credentialSubject": {
                    "id": about.did,
                    "authorityEpoch": epoch,
                    "status": "active",
                },
            }
        )

    off = {"revokedList": revoked({"did": second_authority.did})}
    for name, by, step in (
        ("only an authority this server revoked spoke of it", (None, 3), 8),
        ("the current one, and an authority this server revoked says a later one", (3, 9), 10),
    ):
        both = zip((first_authority, second_authority), by)
        add(
            f"epoch: {name}",
            step,
            roots,
            in_epoch(3),
            can=counting,
            answers={"epochs": {agent.did: said(*by)}},
            authorityStates=[state(who, agent, epoch) for who, epoch in both if epoch is not None],
            **off,
        )
    for name, by, list_of, step in (
        ("the higher of two epochs counts", (4, 9), {}, 8),
        ("an epoch from an authority this server revoked does not count", (4, 9), off, 10),
        ("only an authority this server revoked said an epoch", (None, 4), off, 8),
    ):
        add(
            f"authority: {name}",
            step,
            only_agent,
            good,
            dict(plain, tier="sensitive"),
            **authority({"lastSeenEpoch": said(*by), "livePassEpoch": 4}),
            **list_of,
        )
    add("epoch: a call under no grant is not asked about", 10, only_agent, good, can=counting)

    by_epoch = policy(
        {"roots": [company.did]},
        freshness={"tiers": {"sensitive": {"authority": {"enforceEpoch": True}}}},
    )
    for name, known, step in (("the current one", 3, 10), ("an old one", 4, 8)):
        add(
            f"epoch: {name}, as the authority says, since a tier of this policy checks it",
            step,
            by_epoch,
            in_epoch(3),
            **authority({"lastSeenEpoch": known}),
        )

    # -- which workspace is calling
    home, away = "spiffe://example.org/agent", "spiffe://example.org/other"
    add(
        "workspace: this guard does not check it",
        8,
        only_agent,
        good,
        dict(plain, peerSpiffeId=home),
        free_note=True,
    )

    def binding(who: Party, name: str, start: int = -60, seconds: int = 86400) -> Dict[str, Any]:
        return who.sign(
            {
                "@context": CONTEXTS,
                "type": ["VerifiableCredential", "VouchSpiffeBinding"],
                "id": f"urn:uuid:00000000-0000-4000-a000-{abs(start):012x}",
                "issuer": who.did,
                "validFrom": at(start),
                "validUntil": at(start + seconds),
                "credentialSubject": {
                    "id": who.did,
                    "spiffeId": name,
                    "trustDomain": name.split("/")[2],
                },
            }
        )

    bound = {"bindings": [binding(agent, home)], "trustDomains": ["example.org"]}
    three = {"languages": ["python", "typescript", "go"], "why": ONLY_THE_THREE}
    for name, peer, given, step in (
        ("the one it is bound to", home, bound, 10),
        ("none was read", ..., bound, 8),
        ("a name that is not a SPIFFE ID", "agent", bound, 8),
        ("from another trust domain", "spiffe://other.example/agent", bound, 8),
        ("another one", away, bound, 8),
        ("nobody bound the agent to one", home, {"bindings": [binding(helper, home)]}, 8),
        (
            "the binding has ended",
            home,
            {"bindings": [binding(agent, home, start=-7200, seconds=3600)]},
            8,
        ),
    ):
        caller = plain if peer is ... else dict(plain, peerSpiffeId=peer)
        add(f"workspace: {name}", step, only_agent, good, caller, spiffe=given, **three)

    # -- all of it at one time
    counted = credential(
        web_company,
        intent(resource="reports", delegatee=web.did, delegateeEpoch=1),
        seconds=3600,
        status=entry(GRANTS),
    )
    handed = sub_grant(
        web,
        counted,
        intent(resource="reports", delegatee=helper.did, delegateeEpoch=3),
        seconds=1800,
    )
    acted = sealed(10, helper)["credentialSubject"]["justification"]
    everything = credential(
        helper,
        wants,
        start=-5,
        subject={"justification": acted, **under([counted, handed], wants)},
    )
    add(
        "everything a host can be asked for",
        10,
        policy(
            {"roots": [web_company.did]},
            freshness={"tiers": {"routine": {"intentSealMaxAge": "60s"}}},
        ),
        everything,
        can=[*pulse, "authority", "epochs"],
        languages=NOT_GO,
        why=NO_AUTHORITY_IN_GO,
        answers={
            "authority": {helper.did: {"lastSeenEpoch": 3}},
            "documents": {web_company.did: web_company.document(), web.did: web.document()},
            "statusLists": {GRANTS: status_list(web_company, GRANTS, NONE_SET)},
            "lastPulse": {helper.did: {"at": at(-30)}},
            "epochs": {helper.did: said(3), web.did: said(1)},
        },
        **with_key,
    )

    # -- step 8 comes after 5 and 6, and before 9
    first(
        "the rules refuse a call that has no session",
        5,
        8,
        dict(policy_text=fresh({"requireSession": True}, rules=never), shown=good),
        dict(policy_text=live),
    )
    first(
        "a revoked credential with no session",
        6,
        8,
        dict(
            policy_text=fresh({"requireSession": True}),
            shown=listed_card,
            answers={"statusLists": {CARDS: first_set}},
        ),
        dict(answers={"statusLists": {CARDS: none_set}}),
    )
    sealed_live = fresh({"requireSession": True, "intentSealMaxAge": "60s"})
    first(
        "no session, and no seal",
        8,
        8,
        dict(policy_text=sealed_live, shown=good, **with_key),
        dict(call=dict(plain, livePass=seen)),
    )
    sensitive = policy(
        {"issuers": [agent.did]},
        freshness={"defaultTier": "sensitive", "tiers": {"sensitive": {"requireSession": True}}},
        heartbeat={"vitals": [vitals.did]},
    )
    first(
        "no session, so the authority is not asked",
        8,
        8,
        dict(
            policy_text=sensitive,
            shown=good,
            can=[*FETCHES, "authority"],
            languages=NOT_GO,
            why=NO_AUTHORITY_IN_GO,
        ),
        dict(call=dict(plain, livePass=seen), answers={"authority": {agent.did: {}}}),
    )
    seal_and_roots = policy(
        {"roots": [company.did]}, freshness={"tiers": {"routine": {"intentSealMaxAge": "60s"}}}
    )
    first(
        "no seal, and the grant is from an old epoch",
        8,
        8,
        dict(policy_text=seal_and_roots, shown=in_epoch(2), can=counting),
        dict(policy_text=roots, answers={"epochs": {agent.did: said(3)}}),
    )
    first(
        "a grant from an old epoch, and a workspace nobody checks",
        8,
        8,
        dict(
            policy_text=roots,
            shown=in_epoch(2),
            call=dict(plain, peerSpiffeId=home),
            can=counting,
            answers={"epochs": {agent.did: said(3)}},
        ),
        dict(answers={"epochs": {agent.did: said(2)}}),
    )
    first(
        "no session, for a credential used before",
        8,
        9,
        dict(policy_text=live, shown=good, store="used"),
        dict(call=dict(plain, livePass=seen)),
    )
    first(
        "a workspace nobody checks, for a credential used before",
        8,
        9,
        dict(
            policy_text=only_agent,
            shown=good,
            call=dict(plain, peerSpiffeId=home),
            store="used",
            free_note=True,
        ),
        dict(call=plain, free_note=False),
    )
    # -- how long a used credential is remembered
    for name, skew in (("no clock skew", "0s"), ("the largest clock skew", "120s")):
        add(
            f"a guard with {name} has a used credential remembered as long as any other",
            10,
            policy({"issuers": [agent.did]}, credential={"clockSkew": skew}),
            good,
        )
    return out.made


# ---------------------------------------------------------------------------
# A policy a guard is not made for
# ---------------------------------------------------------------------------


def build_start() -> List[Dict[str, Any]]:
    agent, vitals = Party(2), Party(20)
    trust = {"issuers": [agent.did]}
    session = {"freshness": {"tiers": {"critical": {"requireSession": True}}}}
    epoch = {"freshness": {"tiers": {"sensitive": {"authority": {"enforceEpoch": True}}}}}
    out = []
    for name, text, can in (
        ("a good policy", policy(trust), FETCHES),
        ("nobody is trusted", policy({}), FETCHES),
        ("anybody is trusted, on purpose", policy({"allowAnyIssuer": True}), FETCHES),
        ("there are no rules", policy(trust, rules=...), FETCHES),
        ("the list of rules is empty", policy(trust, rules=[]), FETCHES),
        (
            "a rule has a member nobody knows",
            policy(trust, rules=[{"did": "*", "allows": []}]),
            FETCHES,
        ),
        ("the policy has a member nobody knows", policy(trust, trusts={}), FETCHES),
        (
            "a chain is asked for, and there is no root",
            policy(trust, checks={"chain": "required"}),
            FETCHES,
        ),
        ("a tier asks for a session, and nobody gives one", policy(trust, **session), FETCHES),
        (
            "a tier asks for a session, and a vitals service gives one",
            policy(trust, **session, heartbeat={"vitals": [vitals.did]}),
            FETCHES,
        ),
        (
            "a vitals service has no key",
            policy(trust, heartbeat={"vitals": ["did:web:vitals.example"]}),
            FETCHES,
        ),
        ("a tier asks an authority, and nothing here can ask one", policy(trust, **epoch), FETCHES),
        (
            "a tier asks an authority, and this host can",
            policy(trust, **epoch),
            [*FETCHES, "authority"],
        ),
        (
            "a credential may last longer than it is remembered",
            policy(trust, credential={"maxLifetime": "13h"}),
            FETCHES,
        ),
    ):
        case: Dict[str, Any] = {"name": name, "policy": text, "can": can}
        if "authority" in can:
            case["languages"], case["why"] = NOT_GO, NO_AUTHORITY_IN_GO
        out.append(dict(case, error=start(text, can)))
    return out


# ---------------------------------------------------------------------------
# One round after another
# ---------------------------------------------------------------------------

#: The cases of vector.json that steps.json cuts into rounds.
IN_ROUNDS = (
    "a good credential",
    "a good credential, used before",
    "a good credential, and the replay store does not answer",
    "a presentation is not marked as used",
    "read: no credential",
    "issuer: not trusted",
    "documents: the key is in the DID document",
    "documents: the DID document could not be fetched",
    "documents: this host fetches none",
    "documents: an issuer that is not trusted is not looked up",
    "logs: the key is in the DID's log, which is seen for the first time",
    "logs: the log has grown, and holds a new key",
    "logs: the log is older than the one seen, and the old key is still in it",
    "logs: the DID was given up",
    "grants: both keys are fetched, the root's first",
    "grants: the root's key cannot be fetched, so the agent's is not asked for",
    "grants: the grant is not genuine, so the agent's key is not asked for",
    "status: not revoked",
    "status: revoked",
    "status: the list could not be fetched",
    "kept list: it is still good, so it is not fetched again",
    "kept list: it is too old, and the new one is good",
    "kept list: it is too old, and no new one can be fetched",
    "kept list: another key signed it, and the new one is good",
    "kept list: of two, only the one that is too old is fetched again",
    "order: the credential and its grant are both revoked",
    "authority: the epoch is the current one",
    "authority: it could not be asked",
    "seal: the last pulse was before the seal",
    "epoch: the current one",
    "epoch: an old one",
    "epoch: it could not be asked",
    "epoch: only an authority this server revoked spoke of it",
    "epoch: two authorities disagree, and the higher one does not fit",
    "epoch: an old one, as the authority says, since a tier of this policy checks it",
    "everything a host can be asked for",
)

#: What a guard says when an answer of its core cannot be used.
NOT_USABLE = {
    "allowed": False,
    "reason": "credential did not verify",
    "detail": "signature, issuer binding, or validity window failed",
}


def rounds_of(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Each round for a case: the answers so far, and what the guard says."""
    out: List[Dict[str, Any]] = []
    answers: Dict[str, Dict[str, Any]] = {}
    while True:
        reply = step(case, answers)
        out.append({"answers": copy.deepcopy(answers), "reply": reply})
        if reply["next"] != "fetch":
            break
        for kind, names in reply["fetch"].items():
            given = case["answers"].get(kind, {})
            answers.setdefault(kind, {}).update({name: given[name] for name in names})
    last = out[-1]["reply"]
    picked = {"first": "ifFirst", "used": "ifUsed", "error": "ifFailed"}[case["store"]]
    decision = last["decision"] if last["next"] == "done" else last[picked]
    wanted = case["expect"]
    if case["store"] == "error" and last["next"] == "mark":
        wanted = without_error_name(wanted)
    if decision != wanted:
        raise AssertionError(f"{case['name']}: the rounds end in another decision")
    return out


def bad_replies(good: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Answers of a core that a guard must not take for a yes. ``reply`` is the
    text the core gave."""
    allowed = good["ifFirst"]

    def done(decision: Any) -> str:
        return compact({"next": "done", "decision": decision})

    bare = {key: value for key, value in allowed.items() if key != "allowed"}
    marks = {key: value for key, value in good.items() if key != "ifFirst"}
    return [
        {"name": name, "reply": reply}
        for name, reply in (
            ("no text", ""),
            ("not JSON", "{"),
            ("the word null", "null"),
            ("a list", "[]"),
            ("an empty object", "{}"),
            ("a next that nobody knows", '{"next":"allow"}'),
            ("a next that is not text", '{"next":true}'),
            ("done, with no decision", '{"next":"done"}'),
            ("done, with a decision that is null", done(None)),
            ("done, with a decision that is true", done(True)),
            ("a decision that does not say allowed", done(bare)),
            ("allowed is the text true", done(dict(allowed, allowed="true"))),
            ("allowed is the number 1", done(dict(allowed, allowed=1))),
            ("allowed is null", done(dict(allowed, allowed=None))),
            ("mark, with no decision for the first use", compact(marks)),
            ("mark, with no key", compact(dict(good, replay={"expiresAt": 1}))),
            ("mark, with no time", compact(dict(good, replay={"key": "a"}))),
            ("mark, with nothing to mark", compact(dict(good, replay=None))),
            ("fetch, with nothing to fetch", '{"next":"fetch","fetch":{}}'),
            ("fetch, of a kind nobody knows", '{"next":"fetch","fetch":{"secrets":["a"]}}'),
            ("an error", '{"error":"the core stopped"}'),
        )
    ]


# ---------------------------------------------------------------------------
# The files
# ---------------------------------------------------------------------------


def fixed_details() -> List[str]:
    from vouch.guard import _engine
    from vouch.identity.spiffe import DETAILS

    own = [value for name, value in vars(_engine).items() if name.startswith("DETAIL_")]
    return [*own, *DETAILS]


def build() -> Dict[str, Dict[str, Any]]:
    from vouch.guard import _engine

    cases = build_cases()
    given = [case["expect"] for case in cases]
    details_elsewhere = {
        _engine.DETAIL_OWN_CREDENTIAL: "the MCP guard gives it before it asks for a decision",
        _engine.DETAIL_SIGNED_CALL: "check_call gives it before it asks for a decision",
    }
    reasons = {one["reason"] for one in given} - {None}
    details = {one["detail"] for one in given}
    left = (set(_engine.REASONS) - reasons).symmetric_difference(REASONS_ELSEWHERE)
    left |= (set(fixed_details()) - details).symmetric_difference(details_elsewhere)
    if left:
        raise AssertionError(f"no case gives these, or a case gives one it should not: {left}")
    by_name = {case["name"]: case for case in cases}
    if not keeps_long_enough(by_name["a good credential"]):
        raise AssertionError("Python must keep a used credential until validUntil + 120 seconds")
    return {
        "vector.json": {
            "description": (
                "The whole decision of a guard, from the Python guard. README.md says what each "
                "member is."
            ),
            "version": "1.0",
            "now": NOW,
            "steps": {str(number): text for number, text in STEPS.items()},
            "waiting": WAITING,
            "reasons": list(_engine.REASONS),
            "reasonsElsewhere": REASONS_ELSEWHERE,
            "details": fixed_details(),
            "detailsElsewhere": details_elsewhere,
            "start": build_start(),
            "cases": cases,
        },
        "steps.json": {
            "description": (
                "The same decisions, one round after another: the answers a host has so far, and "
                "what the guard says. README.md says how to run them."
            ),
            "version": "1.0",
            "cases": [{"case": name, "rounds": rounds_of(by_name[name])} for name in IN_ROUNDS],
            "maxRounds": 64,
            "notUsable": NOT_USABLE,
            "badReplies": bad_replies(rounds_of(by_name["a good credential"])[-1]["reply"]),
        },
    }


def write(files: Dict[Path, Dict[str, Any]], check: bool) -> None:
    """Write the files, or with ``check`` say whether they are as they should be."""
    for path, content in files.items():
        text = json.dumps(content, indent=1, ensure_ascii=False) + "\n"
        if check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                raise SystemExit(f"{path} is out of date: run this script without --check")
            print(f"{path}: up to date")
        else:
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path}")


def main() -> None:
    write({HERE / name: content for name, content in build().items()}, "--check" in sys.argv)


if __name__ == "__main__":
    main()
