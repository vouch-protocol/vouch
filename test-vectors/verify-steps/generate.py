"""
Make the verify-steps vectors (test-vectors/verify-steps/vector.json and
steps.json) from the Python reference.

    PYTHONPATH=. python test-vectors/verify-steps/generate.py            # write them
    PYTHONPATH=. python test-vectors/verify-steps/generate.py --check    # are they up to date?
    PYTHONPATH=. python test-vectors/verify-steps/generate.py --new-keys # new post-quantum keys

``verifyStep`` checks a credential for an identity, one round at a time: it
asks the host for what it needs, the host fetches it and asks again, and at
the end the host marks the credential used in the replay store it shares
with the guards. ``vector.json`` holds each whole check and its outcome;
``steps.json`` holds the rounds. README.md says what each member is.

The reference is the Python verifier (``vouch.verifier``), with the one rule
``verifyStep`` adds in front: only an issuer the caller named (the identity
itself, a trusted key, a trusted root) or a credential with a delegation
chain gets as far as anything being fetched.

The Ed25519 keys come from fixed seeds. The post-quantum keys, and the
credentials signed with them, are kept in the vector and made again only
with ``--new-keys``.

``run``, ``outcome_of`` and ``rounds_of`` below are also what
tests/test_identity_vectors.py runs.
"""

import base64
import copy
import importlib.util
import json
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parent

#: What a host may be asked for, in the order the rounds ask for them.
KINDS = ("documents", "statusLists")
#: The largest clock skew any verifier or guard may allow. A used credential
#: is kept in the shared store until it ends and this long after.
LARGEST_SKEW = 120
ML = "mldsa44-jcs-2024"
ML_OLD = "mldsa44-jcs-2026"  # the older name of the same suite
SLH = "slhdsa128-jcs-2024"


def _load(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


decision = _load(VECTORS / "verify-decision" / "generate.py", "vectors_verify_decision_generate")
issuance = _load(VECTORS / "issuance" / "generate.py", "vectors_issuance_generate")
NOW = decision.NOW


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


# ---------------------------------------------------------------------------
# The reference
# ---------------------------------------------------------------------------


class Missing(Exception):
    """Something the host was not asked for yet."""


class Host:
    """What one check may ask for. It writes down what was asked."""

    def __init__(self, case: Dict[str, Any], store: str) -> None:
        self.credential = case["credential"]
        self.can = case.get("can", list(KINDS))
        self.answers = case.get("answers", {})
        self.store = store
        self.asked: Dict[str, List[str]] = {}
        self.missing: Dict[str, List[str]] = {}
        self.replay: Optional[Dict[str, Any]] = None
        self.unreadable = False

    def get(self, kind: str, name: str) -> Any:
        if kind not in self.can:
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
        value = copy.deepcopy(given[name])
        return json.loads(value) if isinstance(value, str) else value

    def document(self, did: str, timeout: float) -> Any:
        from vouch.did import web

        given = self.answers.get("documents", {}).get(did)
        if given is not None and not _strictly_one_object(given):
            # The core refuses a document it cannot read. The reference reads
            # more, so the case says so, and the outcome is the core's words.
            self.unreadable = True
        return web.DIDDocument.from_json(self.get("documents", did))

    def status_list(self, url: str) -> Any:
        return self.get("statusLists", url)

    def check_and_mark_sync(self, key: str, expires_at: float, now: float) -> bool:
        """The shared store: it keeps a used credential until it ends, and
        the largest skew after that."""
        from vouch import timefmt
        from vouch.replay import ReplayStoreError

        until = timefmt.parse_protocol_time(json.loads(self.credential)["validUntil"])
        self.replay = {
            "key": key,
            "expiresAt": (until + timedelta(seconds=LARGEST_SKEW)).timestamp(),
        }
        if self.store == "error":
            raise ReplayStoreError("the replay store did not answer")
        return self.store == "first"


#: What verifyStep says when a DID document was handed over that is not one
#: JSON object under the core's strict reading.
DOCUMENT_NOT_READ = "the DID document could not be read"
#: The deepest the core reads JSON.
MAX_NESTING = 128


def _strictly_one_object(given: Any) -> bool:
    """Whether a document answer is one JSON object as the core reads one: no
    member named twice, no NaN or Infinity, no whole number outside 64 bits,
    no half of a letter, and at most 128 levels deep."""
    if isinstance(given, dict):
        given = json.dumps(given)
    if not isinstance(given, str):
        return False

    def unique(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        names = [name for name, _ in pairs]
        if len(set(names)) != len(names):
            raise ValueError("a member named twice")
        return dict(pairs)

    def whole(text: str) -> int:
        value = int(text)
        if not -(2**63) <= value < 2**64:
            raise ValueError("outside 64 bits")
        return value

    def no_constant(text: str) -> Any:
        raise ValueError(text)

    try:
        value = json.loads(
            given, object_pairs_hook=unique, parse_int=whole, parse_constant=no_constant
        )
    except (ValueError, RecursionError):
        return False

    def fits(item: Any, depth: int) -> bool:
        if isinstance(item, str):
            return not any(0xD800 <= ord(c) <= 0xDFFF for c in item)
        if isinstance(item, (dict, list)):
            if depth >= MAX_NESTING:
                return False
            members = item.items() if isinstance(item, dict) else enumerate(item)
            return all(fits(k, depth) and fits(v, depth + 1) for k, v in members)
        return True

    return isinstance(value, dict) and fits(value, 0)


def _multikey(b64: str) -> str:
    from vouch.crypto import multikey

    return multikey.encode_ed25519_public(base64.b64decode(b64))


def _suites(cred: Dict[str, Any]) -> List[str]:
    proof = cred.get("proof")
    proofs = proof if isinstance(proof, list) else [proof]
    return [p.get("cryptosuite") for p in proofs if isinstance(p, dict)]


def _roots(given: Any) -> Any:
    """``trustedRoot`` as the Python verifier takes it: a DID, a list of
    DIDs, or a map of DID to its Ed25519 key."""
    if isinstance(given, dict):
        return {did: _multikey(key) for did, key in given.items()}
    return given


def _request(case: Dict[str, Any]) -> Dict[str, Any]:
    """The settings of one check, as the core's decision reads them."""
    from vouch import verifier

    out: Dict[str, Any] = {
        "credential": case["credential"],
        "now": NOW if "now" not in case else case["now"],
        "clockSkewSeconds": case.get("clockSkewSeconds", 30),
        "requirePostQuantum": case.get("requirePostQuantum", False),
        "checkStatus": case["checkStatus"],
        "maxReplayWindowSeconds": verifier.DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
    }
    for name in ("expectedResource", "requireSuites"):
        if name in case:
            out[name] = case[name]
    return out


def _keys(case: Dict[str, Any]) -> Dict[str, str]:
    """The Ed25519 keys the caller named, by DID: the identity's own, then
    the trusted ones."""
    keys: Dict[str, str] = {}
    own = case.get("own")
    if own is not None:
        keys[own["did"]] = _multikey(own["ed25519PublicKey"])
    for did, given in case.get("trusted", {}).items():
        keys.setdefault(did, _multikey(given["ed25519"]))
    return keys


def run(case: Dict[str, Any], store: str) -> Tuple[Any, Host]:
    """``(VerifyOutcome, host)`` for one case, with the replay store
    answering ``store``."""
    from vouch import timefmt, verifier

    host = Host(case, store)
    text = case["credential"]
    cred = verifier._parse_credential(text) or {}
    issuer = verifier._issuer_did(cred) if cred else None
    own = case.get("own")
    trusted = case.get("trusted", {})
    keys = _keys(case)
    roots = _roots(case.get("trustedRoot"))
    root_dids = verifier._normalize_trusted_roots(roots)[1]
    chained = bool(cred) and verifier._chain_of(cred) is not None

    if not chained and issuer not in set(keys) | set(root_dids or []):
        # Nobody the caller named: refused before anything is fetched, after
        # the checks of the credential's own shape.
        plan = verifier._ask(
            "verify_inputs_needed",
            dict(_request(case), phase="documents", trustedKeys={}, requireTrustedIssuer=True),
        )
        reason = plan if isinstance(plan, str) else plan["refusal"]
        assert reason is not None, case["name"]
        return verifier._refuse(reason), host

    # The credentials the identity itself made here: the credential when it
    # is the issuer, else the grants in the chain that it issued.
    if own is None or not cred:
        made: List[Dict[str, Any]] = []
    elif issuer == own["did"]:
        made = [cred]
    else:
        links = verifier._chain_of(cred) or []
        grants = [link.get("parentCredential") for link in links if isinstance(link, dict)]
        made = [g for g in grants if isinstance(g, dict) and verifier._issuer_did(g) == own["did"]]

    def held(suites: Tuple[str, ...], member: str) -> Any:
        def lookup(did: str) -> Any:
            if own is not None and did == own["did"]:
                # The identity knows its own keys, so each asks for its proof
                # on what it made here, even when the caller opts out.
                key = own.get(member)
                return base64.b64decode(key) if made and key else None
            key = trusted.get(did, {}).get(member.replace("PublicKey", ""))
            return base64.b64decode(key) if key else None

        return lookup

    source = verifier._KeySource(
        trusted_keys=keys,
        mldsa_key_resolver=held((ML,), "mldsaPublicKey"),
        slhdsa128_key_resolver=held((SLH,), "slhdsa128PublicKey"),
        allow_did_resolution=True,
        document_loader=host.document,
        fetch_hosts=case.get("fetchHosts", ()),
    )
    if roots is None and keys:
        roots = list(keys)
    outcome = verifier._verify_core(
        text,
        explicit_key=None,
        explicit_ml_key=None,
        source=source,
        trusted_root=roots,
        moment=timefmt.parse_protocol_time(case.get("now", NOW)),
        skew=case.get("clockSkewSeconds", 30),
        require_post_quantum=case.get("requirePostQuantum", False),
        require_suites=case.get("requireSuites"),
        expected_resource=case.get("expectedResource"),
        check_status=case["checkStatus"],
        status_fetch=host.status_list,
        replay_store=host,
        max_depth=None,
        pin_did_key=True,
        callers_by_name=(),
    )
    if host.unreadable:
        # The core is stricter here on purpose: the reference may read such a
        # document, or take text that is not JSON as a failed fetch. Nothing
        # is marked.
        host.replay = None
        return verifier._refuse(DOCUMENT_NOT_READ), host
    return outcome, host


#: What an identity says for a chain from a starting point nobody named. An
#: identity reads no policy file, so it names its trustedRoot option, where
#: the reference names the `vouch trust` command that writes the policy.
START_NOT_NAMED = "the chain's starting point is not trusted: name it in trustedRoot"
#: The same, for a starting point that is not one of the roots given.
START_NOT_IN_ROOTS = (
    "the chain's starting point is not trusted: it is not one of the DIDs in trustedRoot"
)


#: The reference's refusal for a chain checked with no trusted root.
ROOTS_REQUIRED = "the chain's starting point is not trusted: pass trusted roots"


def _is_start_reason(reason: str, template: str) -> bool:
    head, _, tail = template.partition("<root DID>")
    return (
        len(reason) >= len(head) + len(tail) and reason.startswith(head) and reason.endswith(tail)
    )


def _start_hidden(reason: Optional[str], roots_named: bool) -> Optional[str]:
    """The refusal an identity gives for a chain from an unknown starting
    point: it names trustedRoot, and leaves out the DID, which the sender of
    the credential chose. With no trustedRoot given, it says to name one."""
    from vouch import verifier

    if reason is None:
        return reason
    if _is_start_reason(reason, verifier.REASON_START_NOT_LISTED):
        return START_NOT_IN_ROOTS if roots_named else START_NOT_NAMED
    if _is_start_reason(reason, verifier.REASON_UNTRUSTED_START) or reason == ROOTS_REQUIRED:
        return START_NOT_NAMED
    return reason


def outcome_of(outcome: Any, kept: List[str], case: Dict[str, Any]) -> Dict[str, Any]:
    """An outcome in the shape ``verifyStep`` answers with, without its help:
    help lives in test-vectors/refusal-help only."""
    passport = decision._passport(outcome.passport)
    return {
        "valid": outcome.valid,
        "reason": _start_hidden(outcome.reason, "trustedRoot" in case),
        "code": None,
        "issuer": passport["issuer"] if outcome.valid else None,
        "passport": passport,
        "keep": kept,
    }


def kept_lists(case: Dict[str, Any], host: Host) -> List[str]:
    """The status lists that were fetched and pass every check of a list, in
    the order they were asked for: a host may keep these for a while."""
    from vouch import timefmt, verifier

    out: List[str] = []
    if not host.asked.get("statusLists"):
        return out
    cred = json.loads(case["credential"])
    signers = [verifier._issuer_did(cred)] + verifier._signers(cred)
    for url in host.asked.get("statusLists", []):
        given = case.get("answers", {}).get("statusLists", {}).get(url)
        if given is None:
            continue
        keys = _keys(case)
        roots = _roots(case.get("trustedRoot"))
        for did, key in roots.items() if isinstance(roots, dict) else ():
            keys.setdefault(did, key)
        source = verifier._KeySource(
            trusted_keys=keys,
            allow_did_resolution=True,
            document_loader=Host(case, "first").document,
            fetch_hosts=case.get("fetchHosts", ()),
        )
        if verifier._status_list_passes(
            json.loads(given) if isinstance(given, str) else copy.deepcopy(given),
            source,
            signers,
            timefmt.parse_protocol_time(case.get("now", NOW)),
            case.get("clockSkewSeconds", 30),
            case.get("requirePostQuantum", False),
            case.get("requireSuites"),
        ):
            out.append(url)
    return out


def decide(case: Dict[str, Any]) -> Dict[str, Any]:
    """The whole check: the outcome for the store's answer, what the store
    was asked to mark, and everything the host was asked for."""
    outcome, host = run(case, case.get("store", "first"))
    if host.missing:
        raise AssertionError(f"{case['name']}: no answer in the case for {host.missing}")
    return {
        "expect": outcome_of(outcome, kept_lists(case, host), case),
        "replay": host.replay,
        "asked": host.asked,
    }


def step(case: Dict[str, Any], answers: Dict[str, Any]) -> Dict[str, Any]:
    """One round: what ``verifyStep`` answers with the answers so far."""
    given = dict(case, answers=answers)
    outcome, host = run(given, "first")
    if host.missing.get("documents"):
        return {"next": "fetch", "fetch": {"documents": host.missing["documents"][:1]}}
    if host.missing.get("statusLists"):
        return {"next": "fetch", "fetch": {"statusLists": host.missing["statusLists"]}}
    kept = kept_lists(given, host)
    if host.replay is None:
        return {"next": "done", "outcome": outcome_of(outcome, kept, case), "seen": {}}
    used = run(given, "used")[0]
    failed = run(given, "error")[0]
    return {
        "next": "mark",
        "replay": host.replay,
        "seen": {},
        "ifFirst": outcome_of(outcome, kept, case),
        "ifUsed": outcome_of(used, kept, case),
        "ifFailed": outcome_of(failed, kept, case),
    }


def rounds_of(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Each round of a case: the answers so far, and the reply."""
    out: List[Dict[str, Any]] = []
    answers: Dict[str, Dict[str, Any]] = {}
    while True:
        reply = step(case, answers)
        out.append({"answers": copy.deepcopy(answers), "reply": reply})
        if reply["next"] != "fetch":
            break
        if len(out) > 64:
            raise AssertionError(f"{case['name']}: more than 64 rounds")
        for kind, names in reply["fetch"].items():
            for name in names:
                if name in answers.get(kind, {}):
                    raise AssertionError(f"{case['name']}: {name} asked for twice")
                answers.setdefault(kind, {})[name] = case["answers"][kind][name]
    last = out[-1]["reply"]
    picked = {"first": "ifFirst", "used": "ifUsed", "error": "ifFailed"}[case.get("store", "first")]
    ended = last["outcome"] if last["next"] == "done" else last[picked]
    if ended != case["expect"]:
        raise AssertionError(f"{case['name']}: the rounds end in another outcome")
    return out


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------


def text(credential: Any) -> str:
    return json.dumps(credential, separators=(",", ":"))


def forged(cred: Dict[str, Any], signer: Any, named: Any) -> Dict[str, Any]:
    """``cred`` signed with ``signer``'s key, in a proof that names ``named``'s."""
    from vouch.crypto import data_integrity

    unsigned = {k: v for k, v in cred.items() if k != "proof"}
    proof = data_integrity.build_proof(unsigned, signer.priv, named.vm, created=decision._start())
    return dict(unsigned, proof=proof)


def own_of(party: Any, ml: bool = False, slh: bool = False) -> Dict[str, Any]:
    """An identity's keys without the secret halves."""
    out = {"did": party.did, "ed25519PublicKey": _b64(party.pub)}
    if ml and party.ml:
        out["mldsaPublicKey"] = _b64(party.ml[0])
    if slh and party.slh:
        out["slhdsa128PublicKey"] = _b64(party.slh[0])
    return out


def trusted_of(party: Any, ml: bool = False, slh: bool = False) -> Dict[str, Any]:
    out = {"ed25519": _b64(party.pub)}
    if ml and party.ml:
        out["mldsa"] = _b64(party.ml[0])
    if slh and party.slh:
        out["slhdsa128"] = _b64(party.slh[0])
    return out


def pq_material(new: bool, out: Path) -> Dict[str, Any]:
    """The post-quantum keys and credentials, kept from the last run."""
    if out.exists() and not new:
        return json.loads(out.read_text())["postQuantum"]
    from vouch.crypto import data_integrity_hybrid as hybrid

    made: Dict[str, Any] = {}
    for name in ("agentMl", "otherMl"):
        pub, sec = hybrid.generate_mldsa_keypair()
        made[name] = [_b64(pub), _b64(sec)]
    for name in ("agentSlh", "otherSlh"):
        pub, sec = hybrid.generate_slhdsa128_keypair()
        made[name] = [_b64(pub), _b64(sec)]
    made["credentials"] = {}
    return made


def build_cases(pq: Dict[str, Any], new: bool) -> List[Dict[str, Any]]:
    from vouch.delegation import grants as grant_chain
    from vouch.status import list as status_list

    Party = decision.Party
    sign = decision.sign

    def pair(name: str) -> Tuple[bytes, bytes]:
        return tuple(base64.b64decode(v) for v in pq[name])  # type: ignore[return-value]

    agent = Party(1)
    boss = Party(2)
    mid = Party(3)
    stranger = Party(5)
    web = Party(4, did="did:web:agent.example", ml=pair("agentMl"), slh=pair("agentSlh"))
    root = Party(7, did="did:web:root.example")
    web_mid = Party(8, did="did:web:mid.example")
    web_stranger = Party(9, did="did:web:stranger.example")
    other_ml, other_slh = pair("otherMl"), pair("otherSlh")

    cases: List[Dict[str, Any]] = []
    stored = pq.setdefault("credentials", {})

    def add(name: str, credential: Any, **case: Any) -> None:
        one = {
            "name": name,
            "credential": credential if isinstance(credential, str) else text(credential),
            "now": case.pop("now", NOW),
            "own": case.pop("own", None),
            "trusted": case.pop("trusted", {}),
            "checkStatus": case.pop("checkStatus", True),
            "can": case.pop("can", list(KINDS)),
            "answers": case.pop("answers", {}),
            "store": case.pop("store", "first"),
            # Every case says whether the post-quantum proof is required:
            # the core requires it when this is left out.
            "requirePostQuantum": case.pop("requirePostQuantum", False),
        }
        one.update(case)
        one.update(decide(one))
        cases.append(one)

    def pq_sign(label: str, party: Any, **kw: Any) -> str:
        """A post-quantum credential, kept from the last run."""
        if label not in stored:
            stored[label] = text(sign(party, hybrid=True, **kw))
        return stored[label]

    good = sign(agent)
    me = own_of(agent)

    # The identity's own credentials.
    add("its own credential", good, own=me)
    add("its own credential, used before", good, own=me, store="used")
    add("its own credential, the store does not answer", good, own=me, store="error")
    add("its own credential, ended", good, own=me, now="2026-05-01T12:05:31Z")
    add("its own credential, not yet valid", good, own=me, now="2026-05-01T11:58:00Z")
    add(
        "its own credential, a little early within the skew",
        good,
        own=me,
        now="2026-05-01T11:58:40Z",
    )
    add(
        "its own credential, a little early with no skew",
        good,
        own=me,
        now="2026-05-01T11:58:40Z",
        clockSkewSeconds=0,
    )
    tampered = copy.deepcopy(good)
    tampered["credentialSubject"]["intent"]["resource"] = "https://files.example/q4"
    add("its own credential, changed", tampered, own=me)
    add(
        "its own credential, the resource expected",
        good,
        own=me,
        expectedResource=decision.INTENT["resource"],
    )
    add(
        "its own credential, another resource expected",
        good,
        own=me,
        expectedResource="https://files.example/q4",
    )
    add(
        "its own credential, valid for 13 hours, is not marked",
        sign(agent, seconds=13 * 3600),
        own=me,
    )
    add(
        "its own credential, as the issuer object",
        decision.resign(agent, dict(good, issuer={"id": agent.did})),
        own=me,
    )
    add("not JSON", "{", own=me)
    add("a list", "[]", own=me)
    add("a member named twice", text(good)[:-1] + ',"id":"x"}', own=me)
    add("signed with another key, in its name", forged(good, stranger, agent), own=me)

    # Strangers.
    add("a did:key nobody named", sign(stranger), own=me)
    add(
        "a did:web nobody named: nothing is fetched",
        sign(web_stranger),
        own=me,
        answers={"documents": {web_stranger.did: web_stranger.document()}},
    )
    # A stranger's credential whose proofs are not a set anyone takes: the
    # issuer is judged before the proofs are.
    from_stranger = sign(stranger)
    add(
        "a did:key nobody named, its proof twice",
        dict(from_stranger, proof=[from_stranger["proof"], from_stranger["proof"]]),
        own=me,
    )
    add(
        "a did:key nobody named, with a proof of a suite nobody takes",
        dict(
            from_stranger,
            proof=[
                from_stranger["proof"],
                dict(from_stranger["proof"], cryptosuite="ecdsa-rdfc-2019"),
            ],
        ),
        own=me,
    )
    add(
        "a did:key nobody named, with no proof",
        {k: v for k, v in from_stranger.items() if k != "proof"},
        own=me,
    )
    no_resource = copy.deepcopy(sign(stranger))
    no_resource["credentialSubject"]["intent"].pop("resource")
    add(
        "a stranger's credential without a resource: its shape is judged first",
        decision.resign(stranger, no_resource),
        own=me,
    )
    add("no identity and nobody trusted", good)

    # Trusted keys.
    add("a trusted did:key", sign(boss), own=me, trusted={boss.did: trusted_of(boss)})
    add(
        "a trusted did:key, another key given for it",
        sign(boss),
        own=me,
        trusted={boss.did: trusted_of(stranger)},
    )
    add(
        "a trusted did:web",
        sign(root),
        own=me,
        trusted={root.did: trusted_of(root)},
        answers={"documents": {root.did: root.document()}},
    )
    add(
        "a trusted did:web whose document cannot be fetched",
        sign(root),
        own=me,
        trusted={root.did: trusted_of(root)},
        answers={"documents": {root.did: None}},
    )
    add(
        "a trusted did:web, documents cannot be asked for",
        sign(root),
        own=me,
        trusted={root.did: trusted_of(root)},
        can=["statusLists"],
    )

    # Trusted roots.
    add(
        "a root named by its DID",
        sign(root),
        own=me,
        trustedRoot=root.did,
        answers={"documents": {root.did: root.document()}},
    )
    add(
        "a root named in a list",
        sign(root),
        own=me,
        trustedRoot=[boss.did, root.did],
        answers={"documents": {root.did: root.document()}},
    )
    add(
        "a root with its key",
        sign(root),
        own=me,
        trustedRoot={root.did: _b64(root.pub)},
        answers={"documents": {root.did: root.document()}},
    )
    add(
        "a root whose document cannot be fetched",
        sign(root),
        own=me,
        trustedRoot=root.did,
        answers={"documents": {root.did: None}},
    )
    add(
        "a root, documents cannot be asked for",
        sign(root),
        own=me,
        trustedRoot=root.did,
        can=["statusLists"],
    )
    add(
        "a root whose document names another key",
        sign(root),
        own=me,
        trustedRoot=root.did,
        answers={"documents": {root.did: Party(10, did=root.did).document()}},
    )
    add(
        "a root's document as text",
        sign(root),
        own=me,
        trustedRoot=root.did,
        answers={"documents": {root.did: json.dumps(root.document())}},
    )
    add(
        "a root outside the hosts allowed",
        sign(root),
        own=me,
        trustedRoot=root.did,
        fetchHosts=["other.example"],
        answers={"documents": {root.did: root.document()}},
    )
    add(
        "a root inside the hosts allowed",
        sign(root),
        own=me,
        trustedRoot=root.did,
        fetchHosts=["root.example"],
        answers={"documents": {root.did: root.document()}},
    )
    add(
        "its own credential, with a root named that is not itself",
        good,
        own=me,
        trustedRoot=boss.did,
    )

    # Chains of grants.
    grant_intent = dict(decision.INTENT, resource="https://files.example/", delegatee=agent.did)
    grant = sign(boss, grant_intent, seconds=3600, offset=-60)
    chained = sign(agent, parent_credential=grant)
    add("under a grant from a root", chained, trustedRoot=boss.did)
    add(
        "under a grant from a root, the agent unknown to the verifier",
        chained,
        own=own_of(mid),
        trustedRoot=boss.did,
    )
    add(
        "under a grant from a trusted key, no root named",
        chained,
        trusted={boss.did: trusted_of(boss)},
    )
    add("under a grant from somebody not trusted", chained, own=me, trustedRoot=mid.did)
    add("under a grant, no root and nobody trusted", chained)
    add("under a grant from somebody not trusted, no trustedRoot given", chained, own=me)
    web_grant = sign(root, grant_intent, seconds=3600, offset=-60)
    add(
        "under a grant from a did:web root",
        sign(agent, parent_credential=web_grant),
        trustedRoot=root.did,
        answers={"documents": {root.did: root.document()}},
    )
    add(
        "under a grant from a did:web root whose document cannot be fetched",
        sign(agent, parent_credential=web_grant),
        trustedRoot=root.did,
        answers={"documents": {root.did: None}},
    )
    g1 = sign(root, dict(grant_intent, delegatee=web_mid.did), seconds=3600, offset=-60)
    g2 = sign(
        web_mid,
        dict(grant_intent, resource="https://files.example/q3", delegatee=web_stranger.did),
        parent_credential=g1,
        seconds=1800,
    )
    two = sign(web_stranger, parent_credential=grant_chain.grant_chain(g1, g2))
    docs = {party.did: party.document() for party in (root, web_mid, web_stranger)}
    add(
        "two grants, every DID a did:web: one document a round, from the root down",
        two,
        trustedRoot=root.did,
        answers={"documents": docs},
    )
    add(
        "two grants, the middle document cannot be fetched",
        two,
        trustedRoot=root.did,
        answers={"documents": dict(docs, **{web_mid.did: None})},
    )
    bad = copy.deepcopy(two)
    bad["credentialSubject"]["delegationChain"][0]["parentCredential"]["credentialSubject"][
        "intent"
    ]["resource"] = "https://"
    add(
        "two grants, the first one changed: nothing below it is fetched",
        decision.resign(web_stranger, bad),
        trustedRoot=root.did,
        answers={"documents": docs},
    )

    # Status lists.
    url = "https://agent.example/status/1"
    url2 = "https://boss.example/status/2"
    entry = status_list.build_status_list_entry(status_list_credential=url, status_list_index=7)
    active = status_list.StatusList(status_list_id=url)
    revoked = status_list.StatusList(status_list_id=url)
    revoked.revoke(7)
    with decision.frozen_clock():
        signed_active = agent.signer().sign_status_list(
            active, valid_from=decision._start(-3600), post_quantum=False
        )
        signed_revoked = agent.signer().sign_status_list(
            revoked, valid_from=decision._start(-3600), post_quantum=False
        )
        by_stranger = stranger.signer().sign_status_list(
            active, valid_from=decision._start(-3600), post_quantum=False
        )
        boss_list = status_list.StatusList(status_list_id=url2)
        boss_signed = boss.signer().sign_status_list(
            boss_list, valid_from=decision._start(-3600), post_quantum=False
        )
    with_status = sign(agent, credential_status=entry)
    add(
        "a status list that says active",
        with_status,
        own=me,
        answers={"statusLists": {url: signed_active}},
    )
    add(
        "a status list that says active, used before",
        with_status,
        own=me,
        store="used",
        answers={"statusLists": {url: signed_active}},
    )
    add(
        "a status list that says revoked",
        with_status,
        own=me,
        answers={"statusLists": {url: signed_revoked}},
    )
    add(
        "a status list that cannot be fetched",
        with_status,
        own=me,
        answers={"statusLists": {url: None}},
    )
    add("status lists cannot be asked for", with_status, own=me, can=["documents"])
    add(
        "a status list signed by somebody else",
        with_status,
        own=me,
        answers={"statusLists": {url: by_stranger}},
    )
    add(
        "a status list as text",
        with_status,
        own=me,
        answers={"statusLists": {url: json.dumps(signed_active)}},
    )
    add("status not checked", with_status, own=me, checkStatus=False)
    changed_status = copy.deepcopy(with_status)
    changed_status["credentialSubject"]["intent"]["resource"] = "https://files.example/q4"
    add(
        "a changed credential with a status entry: no list is fetched",
        changed_status,
        own=me,
        answers={"statusLists": {url: signed_active}},
    )
    grant_entry = status_list.build_status_list_entry(
        status_list_credential=url2, status_list_index=3
    )
    listed_grant = sign(boss, grant_intent, seconds=3600, offset=-60, credential_status=grant_entry)
    both = sign(agent, parent_credential=listed_grant, credential_status=entry)
    add(
        "a grant and its credential each with a list: both in one round",
        both,
        trustedRoot=boss.did,
        answers={"statusLists": {url: signed_active, url2: boss_signed}},
    )
    add(
        "a grant's list cannot be fetched",
        both,
        trustedRoot=boss.did,
        answers={"statusLists": {url: signed_active, url2: None}},
    )
    with decision.frozen_clock():
        root_list = root.signer().sign_status_list(
            active, valid_from=decision._start(-3600), post_quantum=False
        )
    add(
        "a trusted did:web's list: its document is read too",
        sign(root, credential_status=entry),
        own=me,
        trusted={root.did: trusted_of(root)},
        answers={"statusLists": {url: root_list}, "documents": {root.did: root.document()}},
    )

    # Post-quantum: what the identity holds, against what its credential
    # carries. Only a proof it carries is checked with its own key.
    def carrying(ml: bool, slh: bool) -> str:
        if not ml and not slh:
            return text(sign(web))
        suites = [s for s, on in ((ML, ml), (SLH, slh)) if on]
        return pq_sign(f"own carries {suites}", web, post_quantum_suites=suites)

    names = {
        (False, False): "nothing",
        (True, False): "ML-DSA-44",
        (False, True): "SLH-DSA",
        (True, True): "both",
    }
    web_doc = web.document(with_ml=False, with_slh=False)
    for holds in names:
        for carries in names:
            add(
                f"post-quantum: it holds {names[holds]}, its credential carries {names[carries]}",
                carrying(*carries),
                own=own_of(web, *holds),
                answers={"documents": {web.did: web_doc}},
            )
    # A key named with trust is always required.
    for holds in names:
        for carries in names:
            add(
                f"post-quantum: trusted with {names[holds]}, the credential carries {names[carries]}",
                carrying(*carries),
                own=me,
                trusted={web.did: trusted_of(web, *holds)},
                answers={"documents": {web.did: web_doc}},
            )
    other = Party(4, did=web.did, ml=other_ml, slh=other_slh)
    add(
        "post-quantum: its credential carries another ML-DSA-44 key's proof",
        pq_sign("own with another ML-DSA-44 key", other, post_quantum_suites=[ML]),
        own=own_of(web, True, True),
        answers={"documents": {web.did: web_doc}},
    )
    add(
        "post-quantum: required, and its credential has none",
        sign(web),
        own=own_of(web, True, True),
        requirePostQuantum=True,
        answers={"documents": {web.did: web_doc}},
    )
    add(
        "post-quantum: required, and its credential has one",
        carrying(True, False),
        own=own_of(web, True, True),
        requirePostQuantum=True,
        answers={"documents": {web.did: web_doc}},
    )
    add(
        "post-quantum: SLH-DSA required, the credential carries ML-DSA-44",
        carrying(True, False),
        own=own_of(web, True, True),
        requireSuites=[SLH],
        answers={"documents": {web.did: web_doc}},
    )
    add(
        "post-quantum: its document publishes ML-DSA-44, its credential has none",
        sign(web),
        own=own_of(web, True, True),
        answers={"documents": {web.did: web.document(with_slh=False)}},
    )
    # A document that is there but cannot be read refuses. It never counts as
    # one not fetched, which would drop the key it publishes.
    published = json.dumps(web.document(with_slh=False))[:-1]
    for label, odd in (
        ("a member named twice", published + ', "x": 1, "x": 2}'),
        ("NaN in it", published + ', "x": NaN}'),
        ("a whole number past 64 bits", published + ', "x": ' + "9" * 400 + "}"),
        ("130 levels of lists", published + ', "x": ' + "[" * 130 + "]" * 130 + "}"),
        ("half of a letter in it", published + ', "x": "\\ud800"}'),
        ("text that is not JSON", published),
        ("a list in place of an object", "[]"),
    ):
        add(
            f"post-quantum: its document publishes ML-DSA-44 and has {label}",
            sign(web),
            own=own_of(web, True, True),
            answers={"documents": {web.did: odd}},
        )
    add(
        "post-quantum: a trusted document publishes ML-DSA-44 and names a member twice",
        sign(web),
        own=me,
        trusted={web.did: trusted_of(web)},
        answers={"documents": {web.did: published + ', "x": 1, "x": 2}'}},
    )

    # The older name of the ML-DSA-44 suite is refused since 5.0.
    if "own carries ML-DSA-44 under its older name" not in stored:
        stored["own carries ML-DSA-44 under its older name"] = text(
            older_name(json.loads(carrying(True, False)), web)
        )
    add(
        "post-quantum: it holds ML-DSA-44, its credential carries ML-DSA-44 under its older name (refused)",
        stored["own carries ML-DSA-44 under its older name"],
        own=own_of(web, True, False),
        answers={"documents": {web.did: web_doc}},
    )
    relabelled = json.loads(carrying(True, False))
    relabelled["proof"][1]["cryptosuite"] = ML_OLD
    add(
        "post-quantum: it holds ML-DSA-44, its credential's proof is given the older name (refused)",
        relabelled,
        own=own_of(web, True, False),
        answers={"documents": {web.did: web_doc}},
    )

    # A root that holds ML-DSA-44 checks work done under its own
    # post-quantum grant with the key it holds.
    pq_root = Party(10, ml=pair("otherMl"))
    root_grant = json.loads(
        pq_sign(
            "a root's post-quantum grant",
            pq_root,
            intent=dict(decision.INTENT, resource="https://files.example/", delegatee=agent.did),
            seconds=3600,
            offset=-60,
            post_quantum_suites=[ML],
        )
    )
    add(
        "under its own post-quantum grant, holding ML-DSA-44",
        sign(agent, parent_credential=root_grant),
        own=own_of(pq_root, True),
    )
    add(
        "under its own post-quantum grant, holding no ML-DSA-44 key",
        sign(agent, parent_credential=root_grant),
        own=own_of(pq_root),
    )
    changed_grant = copy.deepcopy(root_grant)
    value = changed_grant["proof"][1]["proofValue"]
    changed_grant["proof"][1]["proofValue"] = value[:-2] + ("AA" if value[-2:] != "AA" else "BB")
    add(
        "under its own post-quantum grant, its ML-DSA-44 proof changed",
        sign(agent, parent_credential=changed_grant),
        own=own_of(pq_root, True),
    )
    add(
        "under its own post-quantum grant, its ML-DSA-44 proof cut off",
        sign(agent, parent_credential=dict(root_grant, proof=root_grant["proof"][0])),
        own=own_of(pq_root, True),
    )
    return cases


def older_name(cred: Dict[str, Any], party: Any) -> Dict[str, Any]:
    """``cred`` with its ML-DSA-44 proof made again under the suite's older
    name, ``mldsa44-jcs-2026``, which verifiers refuse since 5.0."""
    import hashlib

    from vouch.crypto import data_integrity
    from vouch.crypto import data_integrity_hybrid as hybrid
    from vouch.crypto.jcs import canonicalize

    ed_proof, ml_proof = cred["proof"]
    base = data_integrity.unsecured_document(cred)
    unsigned = {k: v for k, v in ml_proof.items() if k != "proofValue"}
    unsigned["cryptosuite"] = ML_OLD
    config = dict(unsigned, **{"@context": base["@context"]})
    signing_input = (
        hashlib.sha256(canonicalize(config)).digest() + hashlib.sha256(canonicalize(base)).digest()
    )
    from vouch import _core

    signature = bytes(_core.mldsa_sign_proof(bytes(party.ml[1]), signing_input))
    made = dict(unsigned, proofValue="u" + hybrid._b64u_encode(signature))
    return dict(base, proof=[ed_proof, made])


def bad_replies(good: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Answers of a core that no wrapper may take for a valid credential."""

    def compact(value: Any) -> str:
        return json.dumps(value, separators=(",", ":"))

    valid = good["ifFirst"]
    marks = {k: v for k, v in good.items() if k != "ifFirst"}
    done = lambda outcome: compact({"next": "done", "outcome": outcome, "seen": {}})  # noqa: E731
    return [
        {"name": name, "reply": reply}
        for name, reply in (
            ("no text", ""),
            ("not JSON", "{"),
            ("the word null", "null"),
            ("a list", "[]"),
            ("an empty object", "{}"),
            ("a next that nobody knows", '{"next":"accept"}'),
            ("done, with no outcome", '{"next":"done"}'),
            ("done, with an outcome that is null", done(None)),
            (
                "an outcome that does not say valid",
                done({k: v for k, v in valid.items() if k != "valid"}),
            ),
            ("valid is the text true", done(dict(valid, valid="true"))),
            ("valid is the number 1", done(dict(valid, valid=1))),
            ("valid is null", done(dict(valid, valid=None))),
            ("mark, with no outcome for the first use", compact(marks)),
            ("mark, with no key", compact(dict(good, replay={"expiresAt": 1}))),
            ("mark, with no time", compact(dict(good, replay={"key": "a"}))),
            ("mark, with nothing to mark", compact(dict(good, replay=None))),
            ("fetch, with nothing to fetch", '{"next":"fetch","fetch":{}}'),
            ("fetch, of a kind nobody knows", '{"next":"fetch","fetch":{"secrets":["a"]}}'),
            ("an error", '{"error":"the core stopped"}'),
        )
    ]


def build(new: bool) -> Dict[Path, Dict[str, Any]]:
    out = HERE / "vector.json"
    pq = pq_material(new, out)
    # Every proof is made at the same moment, so a run changes nothing.
    with issuance.frozen_clock(decision._start()):
        cases = build_cases(pq, new)
    names = [case["name"] for case in cases]
    if len(set(names)) != len(names):
        raise AssertionError("two cases have one name")
    by_name = {case["name"]: case for case in cases}
    first = rounds_of(by_name["its own credential"])[-1]["reply"]
    return {
        out: {
            "description": (
                "Checking a credential for an identity, from the Python verifier with the "
                "issuer rule of verifyStep in front. README.md says what each member is."
            ),
            "version": "1.0",
            "now": NOW,
            "largestSkew": LARGEST_SKEW,
            "postQuantum": pq,
            "cases": cases,
        },
        HERE / "steps.json": {
            "description": (
                "The same checks, one round after another: the answers a host has so far, and "
                "what verifyStep says. README.md says how to run them."
            ),
            "version": "1.0",
            "maxRounds": 64,
            "cases": [{"case": case["name"], "rounds": rounds_of(case)} for case in cases],
            "badReplies": bad_replies(first),
        },
    }


def main() -> None:
    files = build("--new-keys" in sys.argv)
    for path, content in files.items():
        body = json.dumps(content, indent=1, ensure_ascii=False) + "\n"
        if "--check" in sys.argv:
            if not path.exists() or path.read_text(encoding="utf-8") != body:
                raise SystemExit(f"{path} is out of date: run this script without --check")
            print(f"{path}: up to date")
        else:
            path.write_text(body, encoding="utf-8")
            print(f"wrote {path}")


if __name__ == "__main__":
    main()
