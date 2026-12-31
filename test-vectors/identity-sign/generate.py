"""
Make the identity-sign vectors (test-vectors/identity-sign/vector.json) from
the Python reference.

    PYTHONPATH=. python test-vectors/identity-sign/generate.py            # write it
    PYTHONPATH=. python test-vectors/identity-sign/generate.py --check    # is it up to date?
    PYTHONPATH=. python test-vectors/identity-sign/generate.py --new-keys # new post-quantum keys too

Each case is one call of ``vouch_identity_rules``: ``sign``, ``prepare``,
``attach``, ``operatorGrant`` or ``load``. The answer is what an
``AgentIdentity`` in Python gives for the same call, with the clock fixed.
README.md says what each member is.

The Ed25519 keys come from fixed seeds. The post-quantum keys are kept in
the vector and made again only with ``--new-keys``.

``sign``, ``prepare``, ``attach``, ``operator_grant`` and ``load`` below
are also what tests/test_identity_vectors.py runs.
"""

import base64
import copy
import functools
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
VECTORS = HERE.parent
OUT = HERE / "vector.json"
NOW = "2026-05-01T12:00:00Z"

ML = "mldsa44-jcs-2024"
SLH = "slhdsa128-jcs-2024"

#: The first words of the refusal when an identity that holds no ML-DSA-44
#: key is asked for a post-quantum proof. The advice on how to add a key comes
#: after them and is each language's own.
NO_PQ_KEY = "{did} holds no post-quantum key, so it cannot sign with one"
#: The first words when the SLH-DSA key a proof set names is not held, as
#: AgentIdentity.sign_post_quantum says them.
NO_SLH_KEY = "{did} holds no SLH-DSA-SHA2-128s key, so it cannot sign with one"


def _load(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


issuance = _load(VECTORS / "issuance" / "generate.py", "vectors_issuance_generate")
files = _load(VECTORS / "identity-file" / "generate.py", "vectors_identity_file_generate")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _now() -> Any:
    from vouch import timefmt

    return timefmt.parse_protocol_time(NOW)


# ---------------------------------------------------------------------------
# The reference
# ---------------------------------------------------------------------------


#: The DID syntax a credential's subject must have: "did:", a method of
#: lower-case letters and digits, ":", and an id of letters, digits, ".",
#: "-", "_", "%XX" and ":" that does not end with ":".
_DID_SYNTAX = re.compile(r"did:[a-z0-9]+:(?:[A-Za-z0-9._:-]|%[0-9A-Fa-f]{2})*", re.ASCII)


def not_a_did_to_sign_with(did: Any) -> bool:
    """Whether a verifier would refuse ``did`` as a trusted name, or as a
    credential's subject: then nothing is signed under it, as nobody could
    accept what was signed. A DID holds no space, ``#`` or ``?``, its method
    is lower-case letters and digits, and a did:web DID names a plain host."""
    from vouch import verifier

    if not isinstance(did, str) or not _DID_SYNTAX.fullmatch(did) or did.endswith(":"):
        return True
    try:
        verifier._normalize_trusted_roots([did])
    except ValueError:
        return True
    return False


def keys_problem(keys: Dict[str, Any]) -> bool:
    """Whether the parts of K do not belong together, or its DID is one no
    verifier takes: what ``load`` refuses."""
    from vouch.agent import AgentIdentity
    from vouch.keys import IdentityError, _check_stored_key, _ed25519_jwk_pair

    if not_a_did_to_sign_with(keys.get("did")):
        return True
    try:
        seed = base64.b64decode(keys["ed25519Seed"], validate=True)
        public = base64.b64decode(keys["ed25519PublicKey"], validate=True)
        private_jwk, public_jwk = _ed25519_jwk_pair(seed)
        if json.loads(public_jwk)["x"] != base64.urlsafe_b64encode(public).rstrip(b"=").decode():
            return True
        AgentIdentity.load(private_jwk, keys["did"])
        for key in files.pair_of(keys).additional_keys:
            _check_stored_key(key)
    except (ValueError, TypeError, KeyError, IdentityError):
        return True
    return False


def blank(made: Any) -> Any:
    """What was just signed, with its id and every proof value set to null:
    both are new each time. In a chain, only the last grant is new."""
    if isinstance(made, list):
        return made[:-1] + [blank(made[-1])]
    out = copy.deepcopy(made)
    out["id"] = None
    proofs = out["proof"] if isinstance(out["proof"], list) else [out["proof"]]
    for proof in proofs:
        proof["proofValue"] = None
    return out


def _options(given: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "valid_seconds": given.get("validSeconds"),
        "reputation_score": given.get("reputationScore"),
    }
    if "credentialStatus" in given:
        out["credential_status"] = given["credentialStatus"]
    if "documents" in given:
        out["documents"] = given["documents"]
    return out


def _make(signer: Any, given: Dict[str, Any]) -> Any:
    """What an identity signs for ``given`` (S), as ``AgentIdentity.sign`` or,
    for a grant, ``AgentIdentity.delegate`` does it. A grant made under a
    grant comes back as the whole chain, root first."""
    from vouch._operator_grant import signer_grant
    from vouch.autosign import check_amount
    from vouch.delegation.grants import grant_chain
    from vouch.signer import _merge_intent

    parent = given.get("parentCredential")
    under = signer_grant(signer, parent)
    options = _options(given)
    if "delegatee" in given or "maxSpend" in given:
        intent = {name: given[name] for name in ("action", "target", "resource") if name in given}
        if given.get("delegatee"):
            intent["delegatee"] = given["delegatee"]
        if given.get("maxSpend") is not None:
            intent["policy"] = {"maxSpend": check_amount(given["maxSpend"], "max_spend")}
        made = under.grant(signer, intent, **options)
        return made if parent is None else grant_chain(parent, made)
    intent = _merge_intent(
        None,
        action=given.get("action"),
        target=given.get("target"),
        resource=given.get("resource"),
        amount=given.get("amount"),
    )
    return under.sign(signer, intent, **options)


def _post_quantum(signer: Any, keys: Dict[str, Any], asked: Any) -> None:
    """Make ``signer`` sign the proof set ``asked`` names, with the keys the
    identity holds and never with one made up."""
    from vouch.crypto import data_integrity_hybrid as hybrid

    if (
        isinstance(asked, list)
        and hybrid.CRYPTOSUITE_SLHDSA128 in asked
        and "slhdsa128SecretKey" not in keys
    ):
        raise ValueError(NO_SLH_KEY.format(did=keys["did"]))
    chosen = signer._post_quantum_suites(None if asked is True else asked)
    if hybrid.CRYPTOSUITE_MLDSA44 in chosen and "mldsaSecretKey" not in keys:
        raise ValueError(NO_PQ_KEY.format(did=keys["did"]))
    signer.sign = functools.partial(signer.sign_post_quantum, post_quantum_suites=list(chosen))


def sign(request: Dict[str, Any], raw: bool = False) -> Dict[str, Any]:
    """``{"fn": "sign", "keys", "now", "sign", "postQuantum"}``. With ``raw``,
    the credential keeps its id and proof values."""
    from vouch._lifetime import check_valid_seconds
    from vouch.agent import AgentIdentity

    keys, given = request["keys"], request["sign"]
    if keys_problem(keys):
        return {"refused": True}
    # The core's default is both proofs; every case says which it asks for.
    asked = request.get("postQuantum", True)
    with issuance.frozen_clock(_now()):
        try:
            agent = AgentIdentity.from_keypair(
                files.pair_of(keys),
                default_expiry_seconds=given.get("defaultValidSeconds", 300),
            )
            signer = agent.signer
            if asked is not False:
                check_valid_seconds(given.get("validSeconds"))
                _post_quantum(signer, keys, asked)
            else:
                signer.sign = functools.partial(signer.sign, post_quantum=False)
            made = _make(signer, given)
        except (ValueError, TypeError) as e:
            text = str(e)
            for words in (NO_PQ_KEY, NO_SLH_KEY):
                if text.startswith(words.format(did=keys["did"])):
                    return {"errorStarts": words.format(did=keys["did"])}
            if text.startswith("max_spend must be"):
                return {"refused": True}
            return {"error": text}
    if "amount" in given and not _good_amount(given["amount"]):
        return {"refused": True}
    return {"credential": made if raw else blank(made)}


def _good_amount(amount: Any) -> bool:
    """Whether an amount is one a cap could be held to. The vector refuses
    the others, with or without a grant."""
    from vouch.autosign import check_amount

    try:
        check_amount(amount)
    except ValueError:
        return False
    return True


class _Prepared(Exception):
    """Signing stopped where a key held elsewhere would sign."""


def _signing(did: str, public_key: str, given: Dict[str, Any], sign: Any) -> Any:
    from vouch.crypto import multikey
    from vouch.signer import Signer

    signer = Signer.from_backend(
        did,
        multikey.encode_ed25519_public(base64.b64decode(public_key)),
        sign,
        default_expiry_seconds=given.get("defaultValidSeconds", 300),
    )
    # A key held elsewhere signs the Ed25519 proof alone.
    signer.sign = functools.partial(signer.sign, post_quantum=False)
    return _make(signer, given)


def prepare(request: Dict[str, Any]) -> Dict[str, Any]:
    """``{"fn": "prepare", "did", "publicKey", "now", "sign"}``: the credential
    and the proof without its value, as a key held elsewhere would sign them."""
    from vouch import _core

    seen: List[Any] = []
    real = _core.issue_credential

    def keep(text: str) -> str:
        answer = real(text)
        seen.append(json.loads(answer))
        return answer

    def stop(signing_input: bytes) -> bytes:
        raise _Prepared()

    if not_a_did_to_sign_with(request["did"]):
        return {"refused": True}
    with issuance.frozen_clock(_now()), mock.patch.object(_core, "issue_credential", keep):
        try:
            _signing(request["did"], request["publicKey"], request["sign"], stop)
        except _Prepared:
            prepared = {"credential": seen[-1]["credential"], "proof": seen[-1]["proof"]}
            prepared["credential"]["id"] = None
            return {"prepared": prepared}
        except (ValueError, TypeError) as e:
            return {"error": str(e)}
    raise AssertionError("signing went on without a signature")


#: Python's words when a key held elsewhere gives back something that is not
#: a 64-byte signature, and when its signature does not verify.
NO_SIGNATURE = "the signing backend returned no valid Ed25519 signature"
NOT_SIGNED = "the signer gave back a credential it did not sign"


def attach(request: Dict[str, Any]) -> Dict[str, Any]:
    """``{"fn": "attach", "prepared", "publicKey", "signature"}``."""
    from vouch.crypto import data_integrity, multikey
    from vouch.crypto.ed25519_check import public_key_from_bytes
    from vouch.signer import did_key_mismatch

    prepared = request["prepared"]
    try:
        public = base64.b64decode(request["publicKey"], validate=True)
        signature = base64.b64decode(request["signature"], validate=True)
    except ValueError:
        return {"refused": True}
    issuer = prepared["credential"].get("issuer")
    if len(public) != 32 or (
        isinstance(issuer, str) and did_key_mismatch(issuer, multikey.encode_ed25519_public(public))
    ):
        return {"refused": True}
    if len(signature) != 64:
        return {"error": NO_SIGNATURE}
    made = copy.deepcopy(prepared["credential"])
    made["proof"] = dict(prepared["proof"], proofValue="z" + data_integrity._b58encode(signature))
    try:
        good = data_integrity.proof_names_issuer(
            made["proof"], issuer
        ) and data_integrity.verify_proof(made, public_key_from_bytes(public))
    except ValueError:
        good = False
    return {"credential": made} if good else {"error": NOT_SIGNED}


def operator_grant(request: Dict[str, Any]) -> Dict[str, Any]:
    """``{"fn": "operatorGrant", "textB64", "did"}``: the grant an operator
    hands over in a file, judged for the agent ``did``."""
    from vouch._operator_grant import GRANT_ENV, _delegatee, _same, parse_grant_text
    from vouch.verifier import shown_did

    raw = base64.b64decode(request["textB64"])
    try:
        grant = parse_grant_text(raw.decode("utf-8"))
    except UnicodeDecodeError:
        why = "it is not UTF-8 text"
    except ValueError as e:
        why = str(e)
        if why.startswith("it is not JSON ("):
            return {"refusalStarts": f"the grant {GRANT_ENV} names cannot be used: it is not JSON"}
    else:
        named = _delegatee(grant)
        did = request["did"]
        if named is not None and not _same(named, did):
            return {
                "refusal": f"the grant {GRANT_ENV} names is for {shown_did(named)}, and this "
                f"signs as {shown_did(did)}"
            }
        return {"parentCredential": grant}
    return {"refusal": f"the grant {GRANT_ENV} names cannot be used: {why}"}


def load(request: Dict[str, Any]) -> Dict[str, Any]:
    """``{"fn": "load", "keys"}``: the same keys, when they belong together."""
    keys = request["keys"]
    return {"refused": True} if keys_problem(keys) else {"keys": keys}


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------


#: DIDs a verifier refuses as a trusted name, so nothing is signed under them.
ODD_DIDS = (
    ("a fragment", "did:web:a.example#frag"),
    ("a space at the end", "did:web:a.example "),
    ("a query", "did:web:a.example?x=1"),
    ("a path after the host", "did:web:a.example/p"),
    ("a fragment in a DID of another method", "did:example:agent#x"),
    ("a method in capitals", "did:Example:abc"),
)


class Party:
    def __init__(self, seed_byte: int, did: Optional[str] = None) -> None:
        from vouch.crypto import multikey

        self.seed = bytes([seed_byte]) * 32
        self.public = (
            Ed25519PrivateKey.from_private_bytes(self.seed)
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        self.did = did or "did:key:" + multikey.encode_ed25519_public(self.public)

    def keys(self, pq: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        out = {
            "did": self.did,
            "ed25519Seed": _b64(self.seed),
            "ed25519PublicKey": _b64(self.public),
        }
        out.update(pq or {})
        return out

    def sign_bytes(self, data: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(self.seed).sign(data)


def post_quantum_keys(new: bool) -> Dict[str, str]:
    old = json.loads(OUT.read_text())["postQuantumKeys"] if OUT.exists() and not new else None
    if old is not None:
        return old
    from vouch.crypto import data_integrity_hybrid as hybrid

    ml_pub, ml_sec = hybrid.generate_mldsa_keypair()
    slh_pub, slh_sec = hybrid.generate_slhdsa128_keypair()
    return {
        "mldsaSecretKey": _b64(ml_sec),
        "mldsaPublicKey": _b64(ml_pub),
        "slhdsa128SecretKey": _b64(slh_sec),
        "slhdsa128PublicKey": _b64(slh_pub),
    }


S = {"action": "read", "target": "did:web:files.example", "resource": "https://files.example/q3"}


def grant_by(
    party: Party,
    to: str,
    valid_from: str = "2026-05-01T11:30:00Z",
    seconds: int = 3600,
    **more: Any,
) -> Dict[str, Any]:
    """A grant from ``party`` to ``to``, with a fixed id."""
    intent = {
        "action": "read",
        "target": "did:web:files.example",
        "resource": "https://files.example/",
        "delegatee": to,
        **more,
    }
    return issuance.issue(
        {
            "issuer": party.did,
            "intent": intent,
            "now": NOW,
            "credentialId": "urn:uuid:00000000-0000-4000-8000-"
            + hashlib.sha256(
                json.dumps([party.did, intent, valid_from, seconds]).encode()
            ).hexdigest()[:12],
            "ed25519Seed": _b64(party.seed),
            "validFrom": valid_from,
            "validSeconds": seconds,
        }
    )["credential"]


def build_sign(pq: Dict[str, str]) -> List[Dict[str, Any]]:
    from vouch.status import list as status_list

    agent, boss, mid = Party(1), Party(2), Party(3)
    web = Party(4, did="did:web:agent.example")
    plain = agent.keys()
    full = web.keys(pq)
    ml_only = web.keys({k: v for k, v in pq.items() if k.startswith("mldsa")})
    slh_only = web.keys({k: v for k, v in pq.items() if k.startswith("slhdsa128")})
    grant = grant_by(boss, agent.did)
    cases: List[Dict[str, Any]] = []

    def add(name: str, keys: Dict[str, Any], post_quantum: Any = False, **given: Any) -> None:
        request = {"keys": keys, "now": NOW, "sign": {**S, **given}, "postQuantum": post_quantum}
        for name_, value in list(request["sign"].items()):
            if value is None:
                del request["sign"][name_]
        cases.append({"name": name, "request": request, "expect": sign(request)})

    add("a did:key identity", plain)
    add("a did:web identity", web.keys())
    for name, did in ODD_DIDS:
        add(f"a DID no verifier takes: {name}", Party(4, did=did).keys())
    add("a lifetime", plain, validSeconds=60)
    add("a lifetime of one second", plain, validSeconds=1)
    add("a lifetime of zero is refused", plain, validSeconds=0)
    add("a negative lifetime is refused", plain, validSeconds=-60)
    add("a fractional lifetime is refused", plain, validSeconds=1.5)
    add("a lifetime as text is refused", plain, validSeconds="60")
    add("the default lifetime", plain, defaultValidSeconds=600)
    add("a lifetime wins over the default", plain, defaultValidSeconds=600, validSeconds=60)
    add("a default lifetime of zero is refused", plain, defaultValidSeconds=0)
    add("a score", plain, reputationScore=50)
    add("a score above 100 becomes 100", plain, reputationScore=150)
    add("a score below 0 becomes 0", plain, reputationScore=-3)
    add("a score with a fraction is cut", plain, reputationScore=42.9)
    for amount in (0, 20, 20.5, 2**53 - 1):
        add(f"an amount of {amount}", plain, amount=amount)
    for name, amount in (
        ("a negative amount", -1),
        ("an amount as text", "20"),
        ("an amount that is true", True),
        ("an amount over 2^53 - 1", 2**53),
        ("an amount of 1e308", 1e308),
    ):
        add(f"{name} is refused", plain, amount=amount)
    add("no action", plain, action=None)
    add("no target", plain, target=None)
    add("no resource", plain, resource=None)
    add("an empty action", plain, action="")
    add("an empty resource", plain, resource="")
    add("a resource that is not text", plain, resource=5)
    add(
        "a status entry",
        plain,
        credentialStatus=status_list.build_status_list_entry(
            status_list_credential="https://agent.example/status/1", status_list_index=9
        ),
    )

    # Grants.
    add("a grant", plain, delegatee=mid.did)
    add("a grant with a spending cap", plain, delegatee=mid.did, maxSpend=50)
    add("a grant with a cap of zero", plain, delegatee=mid.did, maxSpend=0)
    add("a negative cap is refused", plain, delegatee=mid.did, maxSpend=-1)
    add("a cap as text is refused", plain, delegatee=mid.did, maxSpend="50")
    add("a cap that is true is refused", plain, delegatee=mid.did, maxSpend=True)
    add("a cap over 2^53 - 1 is refused", plain, delegatee=mid.did, maxSpend=2**53)
    add("a grant that leaves the target out", plain, delegatee=mid.did, target=None)

    # Under a grant.
    add("under a grant", plain, parentCredential=grant)
    add(
        "under a grant, outside its resource",
        plain,
        parentCredential=grant,
        resource="https://other.example/x",
    )
    add("under a grant, another action", plain, parentCredential=grant, action="write")
    add("under a grant for somebody else", Party(5).keys(), parentCredential=grant)
    add(
        "under a grant that ended",
        plain,
        parentCredential=grant_by(boss, agent.did, "2026-05-01T10:00:00Z", 600),
    )
    add(
        "under a grant that starts later",
        plain,
        parentCredential=grant_by(boss, agent.did, "2026-05-01T13:00:00Z", 600),
    )
    add(
        "under a grant, a long lifetime is cut to the grant's end",
        plain,
        parentCredential=grant,
        validSeconds=86400,
    )
    add(
        "under a grant that is not signed",
        plain,
        parentCredential={k: v for k, v in grant.items() if k != "proof"},
    )
    changed = copy.deepcopy(grant)
    changed["credentialSubject"]["intent"]["resource"] = "https://"
    add("under a grant that was changed", plain, parentCredential=changed)
    add("under an empty chain", plain, parentCredential=[])
    add("under a parent that is text", plain, parentCredential="grant")
    capped_grant = grant_by(boss, agent.did, policy={"maxSpend": 50})
    add("under a cap, an amount within it", plain, parentCredential=capped_grant, amount=20)
    add("under a cap, an amount over it", plain, parentCredential=capped_grant, amount=51)
    add("under a cap, no amount", plain, parentCredential=capped_grant)
    add("under a cap, a negative amount", plain, parentCredential=capped_grant, amount=-1)
    add("under a cap, an amount as text", plain, parentCredential=capped_grant, amount="20")
    first = grant_by(boss, mid.did)
    second = sign(
        {
            "keys": mid.keys(),
            "now": NOW,
            "postQuantum": False,
            "sign": {
                **S,
                "resource": "https://files.example/q3",
                "delegatee": agent.did,
                "parentCredential": first,
            },
        }
    )
    assert "credential" in second, second
    chain = second["credential"]
    chain[-1] = _fixed(mid, chain[-1])
    add("under a chain of two grants", plain, parentCredential=chain)
    add("under the second grant alone", plain, parentCredential=chain[-1])
    add("under a chain in the wrong order", plain, parentCredential=chain[::-1])
    add(
        "a grant under a grant comes back as the chain",
        plain,
        parentCredential=grant,
        delegatee=Party(6).did,
    )
    add(
        "a grant under a chain comes back as the longer chain",
        plain,
        parentCredential=chain,
        delegatee=Party(6).did,
        resource="https://files.example/q3",
    )
    add(
        "a grant under a grant, wider than it",
        plain,
        parentCredential=grant,
        delegatee=Party(6).did,
        resource="https://other.example/",
    )

    # Post-quantum.
    add("post-quantum with all three keys", full, True)
    add("post-quantum with the ML-DSA-44 key", ml_only, True)
    add("post-quantum, ML-DSA-44 named", full, [ML])
    add("post-quantum, SLH-DSA named", full, [SLH])
    add("post-quantum, both named", full, [ML, SLH])
    add("post-quantum, SLH-DSA named with only that key", slh_only, [SLH])
    add("post-quantum with no post-quantum key", web.keys(), True)
    add("post-quantum with only the SLH-DSA key", slh_only, True)
    add("post-quantum, SLH-DSA named without its key", ml_only, [SLH])
    add("post-quantum, ML-DSA-44 named without its key", slh_only, [ML])
    add("post-quantum, an unknown suite", full, ["eddsa-jcs-2022"])
    add("post-quantum, an empty list", full, [])
    add("post-quantum, a suite twice", full, [ML, ML])
    add("post-quantum under a grant", full, True, parentCredential=grant_by(boss, web.did))
    add("post-quantum with a zero lifetime", full, True, validSeconds=0)

    # Keys that do not belong together.
    add("a did:key of another key", dict(plain, did=boss.did))
    add("a public key of another key", dict(plain, ed25519PublicKey=_b64(boss.public)))
    swapped = dict(full, mldsaPublicKey=pq["mldsaPublicKey"][:-8] + "AAAAAAA=")
    add("an ML-DSA-44 public key of another key", swapped, True)
    add("a seed of 31 bytes", dict(plain, ed25519Seed=_b64(agent.seed[:31])))
    return cases


def _fixed(party: Party, made: Dict[str, Any]) -> Dict[str, Any]:
    """``made`` (blanked) signed again by ``party`` with a fixed id."""
    from vouch.crypto import data_integrity

    out = copy.deepcopy(made)
    out["id"] = "urn:uuid:00000000-0000-4000-8000-00000000c0de"
    proof = {k: v for k, v in out.pop("proof").items() if k != "proofValue"}
    signature = party.sign_bytes(data_integrity.hash_data(out, proof))
    out["proof"] = dict(proof, proofValue="z" + data_integrity._b58encode(signature))
    return out


def build_prepare() -> List[Dict[str, Any]]:
    agent, boss = Party(1), Party(2)
    web = Party(4, did="did:web:agent.example")
    grant = grant_by(boss, agent.did)
    out = []
    for name, party, given in (
        ("a did:key identity", agent, S),
        ("a did:web identity", web, S),
        ("a lifetime and a score", agent, dict(S, validSeconds=60, reputationScore=7)),
        ("a grant", agent, dict(S, delegatee=boss.did, maxSpend=5)),
        ("under a grant", agent, dict(S, parentCredential=grant)),
        (
            "under a grant, outside it",
            agent,
            dict(S, parentCredential=grant, resource="https://x.example/"),
        ),
        ("no resource", agent, {k: v for k, v in S.items() if k != "resource"}),
        ("a did:key of another key", Party(9, did=agent.did), S),
        *((f"a DID no verifier takes: {n}", Party(4, did=d), S) for n, d in ODD_DIDS),
    ):
        request = {"did": party.did, "publicKey": _b64(party.public), "now": NOW, "sign": given}
        out.append({"name": name, "request": request, "expect": prepare(request)})
    return out


def build_attach() -> List[Dict[str, Any]]:
    from vouch.crypto import data_integrity

    agent, other = Party(1), Party(2)
    web = Party(4, did="did:web:agent.example")

    def prepared_for(party: Party) -> Dict[str, Any]:
        made = prepare({"did": party.did, "publicKey": _b64(party.public), "now": NOW, "sign": S})
        made = made["prepared"]
        made["credential"]["id"] = "urn:uuid:00000000-0000-4000-8000-0000000a77ac"
        return made

    out = []

    def add(name: str, prepared: Dict[str, Any], public: bytes, signature: Any) -> None:
        request = {
            "prepared": prepared,
            "publicKey": _b64(public),
            "signature": signature if isinstance(signature, str) else _b64(signature),
        }
        out.append({"name": name, "request": request, "expect": attach(request)})

    for party in (agent, web):
        prepared = prepared_for(party)
        signing_input = data_integrity.hash_data(prepared["credential"], prepared["proof"])
        good = party.sign_bytes(signing_input)
        kind = party.did.split(":")[1]
        add(f"{kind}: a good signature", prepared, party.public, good)
        add(
            f"{kind}: signed by another key",
            prepared,
            party.public,
            other.sign_bytes(signing_input),
        )
        add(
            f"{kind}: another key, and its own signature",
            prepared,
            other.public,
            other.sign_bytes(signing_input),
        )
        add(
            f"{kind}: a signature of other bytes",
            prepared,
            party.public,
            party.sign_bytes(signing_input[::-1]),
        )
        add(
            f"{kind}: a signature of the credential alone",
            prepared,
            party.public,
            party.sign_bytes(signing_input[32:]),
        )
        add(f"{kind}: 63 bytes", prepared, party.public, good[:63])
        add(f"{kind}: 65 bytes", prepared, party.public, good + b"\x00")
        add(f"{kind}: no bytes", prepared, party.public, b"")
        add(f"{kind}: a signature that is not base64", prepared, party.public, "not base64!")
        add(f"{kind}: a public key of 31 bytes", prepared, party.public[:31], good)
        changed = copy.deepcopy(prepared)
        changed["credential"]["credentialSubject"]["intent"]["resource"] = "https://files.example/"
        add(f"{kind}: the credential changed after it was signed", changed, party.public, good)
        later = copy.deepcopy(prepared)
        later["proof"]["created"] = "2026-05-01T12:00:01Z"
        add(f"{kind}: the proof changed after it was signed", later, party.public, good)
        resigned = party.sign_bytes(
            data_integrity.hash_data(changed["credential"], changed["proof"])
        )
        add(f"{kind}: a changed credential, signed as changed", changed, party.public, resigned)

        # The proof, or the issuer, names someone else, and this key signed it.
        mb = other.did[len("did:key:") :]
        for name, place, value in (
            ("the proof names another did:key", "proof", f"{other.did}#{mb}"),
            ("the proof names another did:web", "proof", "did:web:other.example#key-1"),
            ("the issuer is an object that names another did:key", "issuer", {"id": other.did}),
            ("the issuer is an object that names itself", "issuer", {"id": party.did}),
        ):
            made = copy.deepcopy(prepared)
            if place == "proof":
                made["proof"]["verificationMethod"] = value
            else:
                made["credential"]["issuer"] = value
            signature = party.sign_bytes(
                data_integrity.hash_data(made["credential"], made["proof"])
            )
            add(f"{kind}: {name}", made, party.public, signature)
    return out


def build_operator_grant() -> List[Dict[str, Any]]:
    agent, boss, mid = Party(1), Party(2), Party(3)
    grant = grant_by(boss, agent.did)
    to_mid = grant_by(boss, mid.did)
    plain = issuance.issue(
        {
            "issuer": boss.did,
            "intent": S,
            "now": NOW,
            "credentialId": "urn:uuid:00000000-0000-4000-8000-00000000beef",
            "ed25519Seed": _b64(boss.seed),
        }
    )["credential"]

    def text(value: Any) -> bytes:
        return json.dumps(value, indent=2).encode("utf-8")

    out = []
    for name, raw, did in (
        ("a grant for this agent", text(grant), agent.did),
        ("a grant chain for this agent", text([to_mid, grant]), agent.did),
        ("a grant for another agent", text(grant), mid.did),
        ("the DID in other letter case", text(grant), agent.did.upper()),
        ("a byte order mark first", "\ufeff".encode() + text(grant), agent.did),
        ("a credential that names no delegatee", text(plain), agent.did),
        ("an empty object", b"{}", agent.did),
        ("an empty list", b"[]", agent.did),
        ("a string", b'"grant"', agent.did),
        ("a number", b"5", agent.did),
        ("not JSON", b"{", agent.did),
        ("empty", b"", agent.did),
        ("not UTF-8", b'{"a": "\xff"}', agent.did),
    ):
        request = {"textB64": _b64(raw), "did": did}
        out.append({"name": name, "request": request, "expect": operator_grant(request)})
    return out


def build_load(pq: Dict[str, str]) -> List[Dict[str, Any]]:
    agent, boss = Party(1), Party(2)
    web = Party(4, did="did:web:agent.example")
    full = web.keys(pq)
    out = []
    for name, keys in (
        ("a did:key", agent.keys()),
        ("all three keys", full),
        ("a did:key of another key", dict(agent.keys(), did=boss.did)),
        ("a public key of another key", dict(agent.keys(), ed25519PublicKey=_b64(boss.public))),
        ("a seed of 33 bytes", dict(agent.keys(), ed25519Seed=_b64(agent.seed + b"\x00"))),
        ("a seed that is not base64", dict(agent.keys(), ed25519Seed="not base64!")),
        ("an ML-DSA-44 key cut short", dict(full, mldsaSecretKey=pq["mldsaSecretKey"][:-4])),
        (
            "the ML-DSA-44 halves of two keys",
            dict(full, mldsaPublicKey=_b64(base64.b64decode(pq["mldsaPublicKey"])[:-1] + b"\x00")),
        ),
        ("the SLH-DSA halves of two keys", dict(full, slhdsa128PublicKey=_b64(bytes(32)))),
        *((f"a DID no verifier takes: {n}", Party(4, did=d).keys()) for n, d in ODD_DIDS),
    ):
        request = {"keys": keys}
        out.append({"name": name, "request": request, "expect": load(request)})
    return out


def build(new: bool) -> Dict[str, Any]:
    pq = post_quantum_keys(new)
    return {
        "description": (
            "What an identity signs, the bytes a key held elsewhere signs, and the grant an "
            "operator hands over, from the Python reference. README.md says what each member is."
        ),
        "version": "1.0",
        "now": NOW,
        "postQuantumKeys": pq,
        "sign": build_sign(pq),
        "prepare": build_prepare(),
        "attach": build_attach(),
        "operatorGrant": build_operator_grant(),
        "load": build_load(pq),
    }


def main() -> None:
    made = build("--new-keys" in sys.argv)
    text = json.dumps(made, indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if OUT.read_text(encoding="utf-8") != text:
            raise SystemExit(f"{OUT} is out of date: run this script without --check")
        print(f"{OUT}: up to date")
        return
    OUT.write_text(text, encoding="utf-8")
    print(
        f"wrote {OUT}: "
        + ", ".join(
            f"{len(made[k])} {k}" for k in ("sign", "prepare", "attach", "operatorGrant", "load")
        )
    )


if __name__ == "__main__":
    main()
