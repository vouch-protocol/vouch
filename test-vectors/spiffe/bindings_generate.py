"""
Generate bindings.json: SPIFFE IDs, bindings, and files of bindings.

    PYTHONPATH=. python test-vectors/spiffe/bindings_generate.py [--check]

The answers come from ``vouch/identity/spiffe.py``. README.md says what each
member is. (``generate.py`` makes the other two files in this folder.)
"""

import base64
import copy
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "guard-late"))

from extras_kit import guard as kit, write  # noqa: E402

AGENT, HELPER = kit.Party(2), kit.Party(3)
WEB = kit.Party(5, "did:web:agent.company.example")


def _stored() -> Dict[str, Any]:
    path = HERE / "bindings.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _new_mldsa_public() -> str:
    from vouch.crypto import data_integrity_hybrid, multikey

    return multikey.encode_mldsa_public(data_integrity_hybrid.generate_mldsa_keypair(44)[0])


def _agent_mldsa() -> Dict[str, str]:
    """AGENT's ML-DSA-44 key pair: the one in bindings.json, else a new one.
    An ML-DSA signature is new each time, so the bindings it signed are kept
    too (:func:`both`)."""
    kept = _stored().get("mldsa")
    if kept:
        return kept
    from vouch.crypto import data_integrity_hybrid, multikey

    public, secret = data_integrity_hybrid.generate_mldsa_keypair(44)
    return {
        "publicKey": multikey.encode_mldsa_public(public),
        "secretKey": base64.b64encode(secret).decode("ascii"),
    }


AGENT_MLDSA = _agent_mldsa()
#: Another ML-DSA-44 public key, that signed nothing here.
OTHER_MLDSA: str = _stored().get("otherMldsa") or _new_mldsa_public()


def both(body: Dict[str, Any], who: Any = AGENT) -> Dict[str, Any]:
    """``body`` signed by ``who`` with both proofs, Ed25519 and ML-DSA-44: the
    one bindings.json holds for this body, else a new one."""
    from vouch.crypto import data_integrity, data_integrity_hybrid

    body = {key: value for key, value in body.items() if key != "proof"}
    for case in _stored().get("checks", []):
        given = case.get("binding")
        suites = (
            [p.get("cryptosuite") for p in (given or {}).get("proof", []) if isinstance(p, dict)]
            if isinstance(given, dict) and isinstance(given.get("proof"), list)
            else []
        )
        if suites == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]:
            if {key: value for key, value in given.items() if key != "proof"} == body:
                return given
    method = data_integrity.signer_verification_method(who.did)
    return data_integrity_hybrid.sign_proof_set(
        body,
        ed25519_private_key=who.key,
        ed25519_verification_method=method,
        mldsa_secret_key=base64.b64decode(AGENT_MLDSA["secretKey"]),
        mldsa_verification_method=data_integrity_hybrid.hybrid_verification_method_pair(method)[1],
        created=kit.CLOCK,
    )


HOME, AWAY = "spiffe://example.org/agent", "spiffe://example.org/other"
DAY = 86400


# ---------------------------------------------------------------------------
# What Python answers
# ---------------------------------------------------------------------------


def id_of(value: Any) -> Dict[str, Any]:
    from vouch.identity.spiffe import SpiffeError, parse_spiffe_id

    try:
        parsed = parse_spiffe_id(value)
    except SpiffeError:
        return {"trustDomain": None, "path": None}
    return {"trustDomain": parsed.trust_domain, "path": parsed.path}


def draft_of(case: Dict[str, Any]) -> Dict[str, Any]:
    """The binding before it is signed, or why there is none."""
    from vouch.identity.spiffe import SpiffeError, issue_binding
    from vouch.timefmt import parse_protocol_time

    signer = SimpleNamespace(
        did=case["did"], _raw_priv=AGENT.key, verification_method_id=lambda: f"{case['did']}#key-1"
    )
    try:
        made = issue_binding(
            signer,
            case["spiffeId"],
            now=parse_protocol_time(case["now"]),
            valid_seconds=case["validSeconds"],
            credential_id=case["credentialId"],
            # The proofs are taken off: this is about what is signed.
            post_quantum=False,
        )
    except SpiffeError as refused:
        return {"draft": None, "reason": refused.reason}
    except ValueError:
        return {"draft": None, "reason": None}
    del made["proof"]
    return {"draft": made, "reason": None}


def check_of(case: Dict[str, Any]) -> Dict[str, Any]:
    from vouch.identity.spiffe import verify_binding
    from vouch.timefmt import parse_protocol_time

    said = verify_binding(
        case["binding"],
        public_key=case["publicKey"],
        trust_domains=case["trustDomains"],
        now=parse_protocol_time(case["now"]),
        clock_skew_seconds=case["clockSkewSeconds"],
        max_lifetime_seconds=case["maxLifetimeSeconds"],
        check_window=case["checkWindow"],
        mldsa_public_key=case["mldsaPublicKey"],
        require_post_quantum=case["requirePostQuantum"],
    )
    return {
        "valid": said.valid,
        "reason": said.reason,
        "did": said.did,
        "spiffeId": said.spiffe_id,
        "validUntil": said.valid_until,
    }


def file_of(case: Dict[str, Any]) -> Dict[str, Any]:
    """What a file of bindings holds: who is bound to what, and which of its
    bindings do not count. ``usable`` is false when it is no such file."""
    from vouch.identity import spiffe

    text = case["file"]
    raw = base64.b64decode(text["b64"]) if "b64" in text else text["text"].encode("utf-8")
    bindings = spiffe.SpiffeBindings((), trust_domains=case["trustDomains"])
    try:
        kept, wrong = bindings._verified(spiffe._bindings_in(raw))
    except ValueError:
        return {"usable": False, "bound": {}, "wrong": []}
    numbers = [int(re.search(r"\(number (\d+) in ", str(one)).group(1)) for one in wrong]  # type: ignore[union-attr]
    return {
        "usable": True,
        "bound": {did: [held.spiffe_id for held in each] for did, each in kept.items()},
        "wrong": [{"number": n, "reason": one.reason} for n, one in zip(numbers, wrong)],
    }


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------


def binding(who: Any = AGENT, spiffe_id: Any = HOME, start: int = -60, seconds: int = DAY) -> Any:
    """A binding, before it is signed."""
    return {
        "@context": kit.CONTEXTS,
        "type": ["VerifiableCredential", "VouchSpiffeBinding"],
        "id": "urn:uuid:00000000-0000-4000-a000-000000000001",
        "issuer": who.did,
        "validFrom": kit.at(start),
        "validUntil": kit.at(start + seconds),
        "credentialSubject": {
            "id": who.did,
            "spiffeId": spiffe_id,
            "trustDomain": str(spiffe_id).partition("spiffe://")[2].split("/")[0],
        },
    }


def ids() -> List[Dict[str, Any]]:
    given = (
        ("a workload", HOME),
        ("a workload further down", "spiffe://example.org/ns/prod/sa/agent"),
        ("every letter a path may have", "spiffe://example.org/Az09._-/..."),
        ("every letter a domain may have", "spiffe://a_b-c.9/x"),
        ("a trust domain alone", "spiffe://example.org"),
        ("a trust domain of 255 letters", f"spiffe://{'a' * 255}/x"),
        ("a trust domain of 256 letters", f"spiffe://{'a' * 256}/x"),
        ("2048 letters", "spiffe://example.org/".ljust(2048, "a")),
        ("2049 letters", "spiffe://example.org/".ljust(2049, "a")),
        ("a slash at the end", "spiffe://example.org/agent/"),
        ("nothing after the slash", "spiffe://example.org/"),
        ("two slashes", "spiffe://example.org//agent"),
        ("a dot in its path", "spiffe://example.org/./agent"),
        ("two dots in its path", "spiffe://example.org/other/../agent"),
        ("an escape in its path", "spiffe://example.org/a%67ent"),
        ("a space in its path", "spiffe://example.org/agent one"),
        ("a new line at the end", HOME + "\n"),
        ("a letter in its path that is not ASCII", "spiffe://example.org/ag\u00e9nt"),
        ("capital letters in the domain", "spiffe://Example.org/agent"),
        ("a scheme in capital letters", "SPIFFE://example.org/agent"),
        ("another scheme", "https://example.org/agent"),
        ("a port", "spiffe://example.org:8443/agent"),
        ("a user name", "spiffe://me@example.org/agent"),
        ("a question mark", "spiffe://example.org/agent?x=1"),
        ("a hash", "spiffe://example.org/agent#x"),
        ("no domain", "spiffe:///agent"),
        ("a scheme and nothing else", "spiffe://"),
        ("an empty text", ""),
        ("a number", 7),
        ("null", None),
        ("a list", [HOME]),
    )
    longer = {"languages": kit.NOT_GO, "why": "go-spiffe takes a longer trust domain too."}
    return [
        {
            "name": name,
            **(longer if name == "a trust domain of 256 letters" else {}),
            "id": value,
            **id_of(value),
        }
        for name, value in given
    ]


def drafts() -> List[Dict[str, Any]]:
    out = []
    for name, changes in (
        ("a binding for a day", {}),
        ("a binding for a second", {"validSeconds": 1}),
        ("a binding for 30 days", {"validSeconds": 30 * DAY}),
        ("a part of a second does not count", {"now": "2026-12-01T10:01:00.9Z"}),
        ("a binding for a did:web", {"did": WEB.did}),
        ("a trust domain is no workload", {"spiffeId": "spiffe://example.org"}),
        ("not a SPIFFE ID", {"spiffeId": "example.org/agent"}),
        (
            "a binding for no time",
            {
                "validSeconds": 0,
                "languages": kit.NOT_GO,
                "why": "In the Go options 0 means the usual lifetime.",
            },
        ),
        ("a binding for less than no time", {"validSeconds": -1}),
        ("a binding for more than 30 days", {"validSeconds": 30 * DAY + 1}),
    ):
        case: Dict[str, Any] = {
            "name": name,
            "did": AGENT.did,
            "spiffeId": HOME,
            "now": kit.NOW,
            "validSeconds": DAY,
            "credentialId": "urn:uuid:00000000-0000-4000-a000-000000000001",
            **changes,
        }
        out.append({**case, **draft_of(case)})
    return out


def checks() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add(name: str, given: Any, **more: Any) -> None:
        case: Dict[str, Any] = {
            "name": name,
            "binding": given,
            "publicKey": None,
            "trustDomains": None,
            "now": kit.NOW,
            "clockSkewSeconds": 30,
            "maxLifetimeSeconds": 30 * DAY,
            "checkWindow": True,
            "mldsaPublicKey": None,
            "requirePostQuantum": False,
            **more,
        }
        out.append({**case, "expect": check_of(case)})

    def changed(
        name: str, change: Callable[[Dict[str, Any]], Any], who: Any = AGENT, **more: Any
    ) -> None:
        """A binding that was changed first, and signed after that."""
        given = binding(who)
        change(given)
        add(name, who.sign(given), **more)

    good = AGENT.sign(binding())
    add("a good binding", good)
    changed(
        "the issuer as an object", lambda b: b.update(issuer={"id": AGENT.did, "name": "Agent"})
    )
    changed("a member nobody knows", lambda b: b.update(note="x"))
    add("the trust domain is accepted", good, trustDomains=["other.example", "example.org"])
    add("a did:web, with its key", WEB.sign(binding(WEB)), publicKey=WEB.multikey)
    add("a did:key, with its own key given too", good, publicKey=AGENT.multikey)

    # -- what it looks like
    for name, given in (
        ("null", None),
        ("a text", "x"),
        ("a list", [good]),
        ("an empty object", {}),
    ):
        add(f"not a binding: {name}", given)
    for name, change in (
        ("it is a credential of another type", lambda b: b.update(type=["VerifiableCredential"])),
        ("it is no credential", lambda b: b.update(type=["VouchSpiffeBinding"])),
        ("its type is a text", lambda b: b.update(type="VouchSpiffeBinding")),
        ("no issuer", lambda b: b.pop("issuer")),
        ("an issuer that is no DID", lambda b: b.update(issuer="agent")),
        ("nothing about the agent", lambda b: b.pop("credentialSubject")),
        ("about another agent", lambda b: b["credentialSubject"].update(id=HELPER.did)),
        ("about nobody", lambda b: b["credentialSubject"].pop("id")),
        ("no SPIFFE ID", lambda b: b["credentialSubject"].pop("spiffeId")),
        ("a SPIFFE ID with no path", lambda b: b["credentialSubject"].update(spiffeId=HOME[:20])),
        ("no trust domain", lambda b: b["credentialSubject"].pop("trustDomain")),
        ("another trust domain", lambda b: b["credentialSubject"].update(trustDomain="x.example")),
        ("no start", lambda b: b.pop("validFrom")),
        ("a start that is no time", lambda b: b.update(validFrom="yesterday")),
        ("an end with no time zone", lambda b: b.update(validUntil="2026-12-02T10:00:00")),
    ):
        changed(name, change)

    def with_proof(name: str, change: Callable[[Dict[str, Any]], Any], **more: Any) -> None:
        given = copy.deepcopy(good)
        change(given["proof"])
        add(name, given, **more)

    add("no proof", binding())
    add("a list of proofs", {**good, "proof": [good["proof"]]})
    with_proof("a proof for another purpose", lambda p: p.update(proofPurpose="authentication"))
    with_proof(
        "a proof by another DID", lambda p: p.update(verificationMethod=f"{HELPER.did}#key-1")
    )
    with_proof("a proof by nobody", lambda p: p.pop("verificationMethod"))

    # -- its key and its signature
    add("a did:web, and no key", WEB.sign(binding(WEB)))
    add("a did:web, and something that is no key", WEB.sign(binding(WEB)), publicKey="z6MkNoKey")
    add("a did:key that holds no key", keyless())
    add("a did:web, and another key", WEB.sign(binding(WEB)), publicKey=AGENT.multikey)
    add("a did:key, and another key", good, publicKey=HELPER.multikey)
    add(
        "signed by another key",
        dict(
            good,
            proof=dict(
                HELPER.sign(binding())["proof"],
                verificationMethod=good["proof"]["verificationMethod"],
            ),
        ),
    )
    moved = copy.deepcopy(good)
    moved["credentialSubject"]["spiffeId"] = AWAY
    add("another SPIFFE ID after it was signed", moved)
    add("a member more after it was signed", dict(good, note="x"))
    with_proof(
        "a proof with a letter changed", lambda p: p.update(proofValue=p["proofValue"][:-1] + "2")
    )
    with_proof("a proof with no value", lambda p: p.pop("proofValue"))
    with_proof("a proof of a kind nobody knows", lambda p: p.update(cryptosuite="none-2026"))

    # -- how long it lasts
    for name, start, seconds, more in (
        ("it lasts 30 days", -60, 30 * DAY, {}),
        ("it lasts a second more than 30 days", -60, 30 * DAY + 1, {}),
        ("it lasts longer than this server takes", -60, DAY, {"maxLifetimeSeconds": 3600}),
        ("it lasts no time", 0, 0, {}),
        ("it ends before it starts", 0, -60, {}),
        ("it has ended", -7200, 3600, {}),
        ("it ended 30 seconds ago", -3600, 3570, {}),
        ("it ended 31 seconds ago", -3600, 3569, {}),
        ("it starts in 30 seconds", 30, 3600, {}),
        ("it starts in 31 seconds", 31, 3600, {}),
        (
            "it ended two minutes ago, and this server takes that",
            -3600,
            3480,
            {"clockSkewSeconds": 120},
        ),
        ("it has ended, and nobody asks about the time", -7200, 3600, {"checkWindow": False}),
    ):
        add(name, AGENT.sign(binding(start=start, seconds=seconds)), **more)
    add("another trust domain than this server takes", good, trustDomains=["other.example"])
    add("a longer name than this server takes", good, trustDomains=["ple.org", "a.example.org"])

    add(
        "this server takes no trust domain at all",
        good,
        trustDomains=[],
        languages=kit.NOT_GO,
        why="In the Go options an empty list means that any trust domain counts.",
    )

    # -- the first problem is the one it says
    late = dict(start=-7200, seconds=3600)
    broken = AGENT.sign(binding(**late))
    broken["credentialSubject"]["spiffeId"] = AWAY
    add("a changed binding that has ended", broken)
    add(
        "a binding for too long, that has ended",
        AGENT.sign(binding(start=-60 * DAY, seconds=40 * DAY)),
    )
    add(
        "a binding that has ended, for another domain",
        AGENT.sign(binding(**late)),
        trustDomains=["x.example"],
    )
    changed(
        "about another agent, with no SPIFFE ID",
        lambda b: b["credentialSubject"].update(id="x", spiffeId="x"),
    )

    # -- two proofs, Ed25519 and ML-DSA
    ml, other_ml = AGENT_MLDSA["publicKey"], OTHER_MLDSA
    two = both(binding())
    alone = AGENT.sign(binding())
    cut = {**two, "proof": [p for p in two["proof"] if p["cryptosuite"] == "eddsa-jcs-2022"]}
    ml_only = {**two, "proof": [p for p in two["proof"] if p["cryptosuite"] != "eddsa-jcs-2022"]}
    swapped = copy.deepcopy(two)
    for p in swapped["proof"]:
        if p["cryptosuite"] != "eddsa-jcs-2022":
            p["proofValue"] = p["proofValue"][:-8] + "AAAAAAAA"
    by_default = {"mldsaPublicKey": ml, "requirePostQuantum": True}
    add("two proofs, with the agent's ML-DSA key", two, **by_default)
    add("two proofs, and no ML-DSA key to check one", two, requirePostQuantum=True)
    add("two proofs, opted out, and no ML-DSA key: its Ed25519 proof counts", two)
    add("two proofs, opted out, and the ML-DSA key known", two, mldsaPublicKey=ml)
    add("two proofs, checked with another ML-DSA key", two, mldsaPublicKey=other_ml)
    add("two proofs, the ML-DSA one changed", swapped, **by_default)
    add("the Ed25519 proof alone, when post-quantum is asked", alone, requirePostQuantum=True)
    add("the Ed25519 proof alone, when the ML-DSA key is known", alone, mldsaPublicKey=ml)
    add("a set with its ML-DSA proof cut", cut, **by_default)
    add("a set of the ML-DSA proof alone", ml_only, **by_default)
    add("two Ed25519 proofs", {**two, "proof": [alone["proof"], alone["proof"]]}, **by_default)
    return out


def keyless() -> Dict[str, Any]:
    """A binding of a did:key that holds no key."""
    given = binding()
    given["issuer"] = given["credentialSubject"]["id"] = "did:key:z6MkNoKey"
    given = AGENT.sign(given)
    given["proof"]["verificationMethod"] = "did:key:z6MkNoKey#z6MkNoKey"
    return given


def files() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []

    def add(name: str, given: Any, trust_domains: Optional[List[str]] = None) -> None:
        held = given if isinstance(given, dict) and set(given) == {"b64"} else None
        text = {"text": given if isinstance(given, str) else kit.compact(given)}
        case: Dict[str, Any] = {"name": name, "file": held or text, "trustDomains": trust_domains}
        out.append({**case, **file_of(case)})

    one, two = AGENT.sign(binding()), AGENT.sign(binding(spiffe_id=AWAY))
    helper, web = HELPER.sign(binding(HELPER)), WEB.sign(binding(WEB))
    add("one binding", one)
    add("a list of one", [one])
    add("an empty list", [])
    add("two for one agent, in order", [two, one])
    add("three agents", [one, helper, web])
    add("the same one twice", [one, one])
    add("one that has ended still counts here", [AGENT.sign(binding(start=-7200, seconds=3600))])
    add("one that starts later still counts here", [AGENT.sign(binding(start=7200))])
    add("a byte order mark", "\ufeff" + kit.compact([one]))

    broken = dict(one, note="x")
    add("one that was changed, among good ones", [one, broken, helper])
    long = AGENT.sign(binding(seconds=31 * DAY))
    wrong = [keyless(), broken, 7, None, "x", [], {}, long, HELPER.sign(binding(AGENT)), one]
    add("many that do not count, and a good one last", wrong)
    add("one from another trust domain", [one, helper], ["other.example"])
    add("a did:web signed by another key counts until it calls", [dict(web, note="x")])
    add("a did:web for too long", [WEB.sign(binding(WEB, seconds=31 * DAY)), web])
    add("a did:web from another trust domain", [web], ["other.example"])

    for name, text in (
        ("an empty file", ""),
        ("not JSON", "{"),
        ("the word null", "null"),
        ("a number", "7"),
        ("a text", '"x"'),
        ("text after the end", kit.compact([one]) + "x"),
    ):
        add(name, text)
    raw = kit.compact([one]).encode("utf-8").replace(b"example.org/agent", b"example.org/ag\xffnt")
    add("a byte in it that is not UTF-8", {"b64": base64.b64encode(raw).decode("ascii")})
    return out


def build() -> Dict[str, Any]:
    from vouch.identity import spiffe

    made = checks()
    reasons = {case["expect"]["reason"] for case in made} - {None}
    wanted = {value for name, value in vars(spiffe).items() if name.startswith("REASON_BINDING_")}
    if (wanted | {spiffe.REASON_TRUST_DOMAIN}) != reasons:
        raise AssertionError(f"no case gives these: {wanted - reasons}")
    return {
        "description": (
            "SPIFFE IDs, bindings between an agent and its workload, and files of them. README.md "
            "says what each member is."
        ),
        "version": "1.0",
        "ids": ids(),
        "drafts": drafts(),
        "checks": made,
        "files": files(),
        "mldsa": AGENT_MLDSA,
        "otherMldsa": OTHER_MLDSA,
    }


if __name__ == "__main__":
    write(HERE / "bindings.json", build())
