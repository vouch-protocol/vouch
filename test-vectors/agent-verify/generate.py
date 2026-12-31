"""
Generate the agent-verify vector (test-vectors/agent-verify/vector.json): what
the agent class in the C++, .NET, Java and Swift SDKs answers.

- ``load``: a DID, a seed and a public key, and whether they make an identity.
  The three must belong together.
- ``status``: a credential, what the caller says about its status list, and the
  answer of ``verify``. The agent trusts the issuers in ``trusted``. ``check``
  is ``none`` (verify is called with the credential alone), ``lists`` (the
  caller hands over ``statusLists``, URL to the text it fetched) or
  ``byCaller`` (the caller checks the status itself). ``requirePostQuantum``
  is what the agent's verify is told: false, because these credentials carry
  the Ed25519 proof alone.
- ``answers``: an answer from the core, as text, and whether the agent may say
  yes to it. An answer with a part missing, or of the wrong kind, is a no.

The answers of ``load`` and ``status`` come from the Python reference. The
credentials last until the end of 2099, so the cases run on the real clock. Keys
come from fixed seeds and every time is fixed: a rerun gives no diff.

Run from the repository root:

    PYTHONPATH=. python test-vectors/agent-verify/generate.py
"""

import base64
import importlib.util
import json
from pathlib import Path
from typing import Any, Dict, List

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
OUT = HERE / "vector.json"

#: The moment the reference is asked about. Any time before 2100 gives the same.
NOW = "2030-01-01T00:00:00Z"
#: From 1 May 2026 to the last days of 2099.
UNTIL_2099 = 2_324_635_260

_spec = importlib.util.spec_from_file_location(
    "verify_decision_generate", HERE.parent / "verify-decision" / "generate.py"
)
_decision = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_decision)
Party = _decision.Party


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _text(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _no_repeats(pairs):
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("a key is named twice")
        out[key] = value
    return out


def readable(lists: Dict[str, str]) -> Dict[str, Any]:
    """The lists that are one JSON object with no key named twice."""
    out = {}
    for url, text in lists.items():
        try:
            value = json.loads(text, object_pairs_hook=_no_repeats)
        except ValueError:
            continue
        if isinstance(value, dict):
            out[url] = value
    return out


def expect_status(trusted: Dict[str, str], case: Dict[str, Any]) -> Dict[str, Any]:
    """The reference's answer to one ``status`` case."""
    keys = {}
    for did, public_b64 in trusted.items():
        x = public_b64.replace("+", "-").replace("/", "_").rstrip("=")
        keys[did] = _text({"kty": "OKP", "crv": "Ed25519", "x": x})
    verdict = _decision.decide(
        {
            "credential": case["credential"],
            "now": NOW,
            "trustedKeys": keys,
            "requireTrustedIssuer": True,
            "checkStatus": case["check"] != "byCaller",
            "statusLists": readable(case.get("statusLists", {})),
            "requirePostQuantum": case["requirePostQuantum"],
        }
    )
    return {"valid": verdict["valid"], "reason": verdict["reason"]}


def expect_load(case: Dict[str, Any]) -> bool:
    """Whether the reference makes an identity of one ``load`` case."""
    from vouch import AgentIdentity

    def jwk(**members):
        return _text({"kty": "OKP", "crv": "Ed25519", **members})

    def url(b64):
        return b64.replace("+", "-").replace("/", "_").rstrip("=")

    try:
        seed = base64.b64decode(case["seedB64"], validate=True)
        own_public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
        agent = AgentIdentity.load(
            jwk(d=url(case["seedB64"]), x=url(_b64(own_public))),
            case["did"],
            public_key_jwk=jwk(x=url(case["publicKeyB64"])),
        )
        # An identity must be able to check what it signs.
        credential = agent.signer.sign(
            {"action": "check", "target": "self", "resource": "self"}, post_quantum=False
        )
        return bool(agent.verify(credential, require_post_quantum=False)[0])
    except Exception:
        return False


def load_cases() -> List[Dict[str, Any]]:
    a, b = Party(1), Party(2)
    web = "did:web:agent.example"

    def case(name, did, seed, public):
        entry = {"name": name, "did": did, "seedB64": seed, "publicKeyB64": public}
        return {**entry, "loads": expect_load(entry)}

    seed_a, seed_b, pub_a, pub_b = _b64(a.seed), _b64(b.seed), _b64(a.pub), _b64(b.pub)
    # The same 32 bytes, with bits set in the last letter that no key has. Each
    # key has one text.
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    odd_a = pub_a[:42] + letters[letters.index(pub_a[42]) + 1] + pub_a[43:]
    return [
        case("did:key with its own seed and public key", a.did, seed_a, pub_a),
        case("did:web with a seed and its public key", web, seed_a, pub_a),
        case("another did:key", b.did, seed_a, pub_a),
        case("did:key with another seed", a.did, seed_b, pub_a),
        case("did:key with another public key", a.did, seed_a, pub_b),
        case("did:key with the seed and public key of another", a.did, seed_b, pub_b),
        case("did:web with another public key", web, seed_a, pub_b),
        case("did:web with another seed", web, seed_b, pub_a),
        case("no public key", web, seed_a, ""),
        case("a public key that is too short", web, seed_a, "AAAA"),
        case("a public key of all zeros", web, seed_a, _b64(bytes(32))),
        case("the seed given as the public key", web, seed_a, seed_a),
        case("no seed", web, "", pub_a),
        case("a seed that is too short", web, "AAAA", pub_a),
        case(
            "a seed and public key in one, as some tools save it", web, _b64(a.seed + a.pub), pub_a
        ),
        case("no DID", "", seed_a, pub_a),
        case("a name that is not a DID", "agent.example", seed_a, pub_a),
        case("a did:key with no key in it", "did:key:", seed_a, pub_a),
        case("a did:key with a fragment", a.did + "#" + a.multikey, seed_a, pub_a),
        case("did:web on an IP address", "did:web:127.0.0.1", seed_a, pub_a),
        case("did:web with an underscore", "did:web:agent_1.example", seed_a, pub_a),
        case("did:web with a slash", "did:web:agent.example/x", seed_a, pub_a),
        case("a public key with more JWK members after it", web, seed_a, pub_a + '","use":"sig'),
        case("did:web with extra bits in the last letter of the public key", web, seed_a, odd_a),
        case("did:key with extra bits in the last letter of the public key", a.did, seed_a, odd_a),
        case(
            "base64url with extra bits in the last letter of the public key",
            web,
            seed_a,
            odd_a.replace("+", "-").replace("/", "_").rstrip("="),
        ),
    ]


def status_cases(trusted: Dict[str, str], issuer, root, stranger) -> List[Dict[str, Any]]:
    from vouch.status import list as status_list

    url = "https://issuer.example/status/1"
    other_url = "https://issuer.example/status/2"
    root_url = "https://root.example/status/1"

    def published(party, at, *, cancelled=False, purpose="revocation", seconds=UNTIL_2099):
        lst = status_list.StatusList(status_list_id=at, status_purpose=purpose)
        if cancelled:
            lst.revoke(7)
        with _decision.frozen_clock():
            return party.signer().sign_status_list(
                lst, valid_from=_decision._start(), valid_seconds=seconds, post_quantum=False
            )

    def entry(at, purpose="revocation"):
        return status_list.build_status_list_entry(
            status_list_credential=at, status_list_index=7, status_purpose=purpose
        )

    def signed(party=issuer, **kw):
        # Signed a second time, so that the proof's own date is fixed too.
        return _decision.resign(party, _decision.sign(party, seconds=UNTIL_2099, **kw))

    plain = signed()
    named = signed(credential_status=entry(url))
    paused = signed(credential_status=entry(url, "suspension"))
    both = signed(credential_status=[entry(url), entry(other_url)])

    good = _text(published(issuer, url))
    cancelled = _text(published(issuer, url, cancelled=True))
    changed = json.loads(cancelled)
    changed["credentialSubject"]["encodedList"] = json.loads(good)["credentialSubject"][
        "encodedList"
    ]

    grant_intent = {
        "action": "read",
        "target": "did:web:files.example",
        "resource": "https://files.example",
        "delegatee": issuer.did,
    }
    under_grant = signed(parent_credential=signed(root, intent=grant_intent))
    under_named = signed(
        parent_credential=signed(root, intent=grant_intent, credential_status=entry(root_url))
    )

    cases = []

    def add(name, credential, check, lists=None):
        # The credentials carry the Ed25519 proof alone: each case says the
        # agent verifies with requirePostQuantum false.
        case = {
            "name": name,
            "credential": _text(credential),
            "check": check,
            "requirePostQuantum": False,
        }
        if check == "lists":
            case["statusLists"] = lists
        cases.append({**case, "expect": expect_status(trusted, case)})

    add("no status list, credential alone", plain, "none")
    add("no status list, the caller checks", plain, "byCaller")
    add("no status list, no lists handed over", plain, "lists", {})
    add("no status list, an unrelated page handed over", plain, "lists", {url: "not a list"})
    for depth in (125, 126, 127):
        add(
            f"no status list, a page nested {depth} levels deep handed over",
            plain,
            "lists",
            {url: '{"a":' * (depth - 1) + "{}" + "}" * (depth - 1)},
        )
    add("names a list, credential alone", named, "none")
    add("names a list, the caller checks", named, "byCaller")
    add("names a list, no lists handed over", named, "lists", {})
    add("names a list, not cancelled", named, "lists", {url: good})
    add("names a list, cancelled", named, "lists", {url: cancelled})
    # A good list with one more member, nested 70 levels deep, signed again.
    deep = json.loads(good)
    deep["evidence"] = json.loads('{"a":' * 69 + "{}" + "}" * 69)
    add(
        "names a list, not cancelled, one member nested 70 levels deep",
        named,
        "lists",
        {url: _text(_decision.resign(issuer, deep))},
    )
    add(
        "names a list, not suspended",
        paused,
        "lists",
        {url: _text(published(issuer, url, purpose="suspension"))},
    )
    add(
        "names a list, suspended",
        paused,
        "lists",
        {url: _text(published(issuer, url, cancelled=True, purpose="suspension"))},
    )
    add("the list handed over is for another purpose", paused, "lists", {url: good})
    add("the list is handed over under another address", named, "lists", {other_url: good})
    add("the list was changed after it was signed", named, "lists", {url: _text(changed)})
    add(
        "the list is signed by someone else", named, "lists", {url: _text(published(stranger, url))}
    )
    add(
        "the list is signed by another trusted issuer",
        named,
        "lists",
        {url: _text(published(root, url))},
    )
    add("the list has ended", named, "lists", {url: _text(published(issuer, url, seconds=3600))})
    add("the page is not JSON", named, "lists", {url: "<html>Not found</html>"})
    add("the page is empty", named, "lists", {url: ""})
    add("the page is null", named, "lists", {url: "null"})
    add("the page is an array", named, "lists", {url: "[" + good + "]"})
    add("the page is an empty object", named, "lists", {url: "{}"})
    add("the list is cut short", named, "lists", {url: good[:-1]})
    add("the list has text after it", named, "lists", {url: good + "x"})
    add("the list has a zero byte and text after it", named, "lists", {url: good + "\0x"})
    add("the list names a key twice", named, "lists", {url: '{"id":"x",' + good[1:]})
    add(
        "the page tries to end the request early",
        named,
        "lists",
        {url: '{}},"checkStatus":false,"statusLists":{"x":{}'},
    )
    add(
        "one page tries to stand in for another",
        named,
        "lists",
        {other_url: '{},"' + url + '":' + good},
    )
    add("names two lists, one handed over", both, "lists", {url: good})
    add(
        "names two lists, both handed over",
        both,
        "lists",
        {url: good, other_url: _text(published(issuer, other_url))},
    )
    add(
        "names two lists, cancelled in the second",
        both,
        "lists",
        {url: good, other_url: _text(published(issuer, other_url, cancelled=True))},
    )
    for name, odd in [
        ("the entry is empty", {}),
        ("the entry is null", None),
        ("the entry is an empty array", []),
        (
            "the entry names no address",
            {k: v for k, v in entry(url).items() if k != "statusListCredential"},
        ),
        ("the entry is of an unknown type", {**entry(url), "type": "SomethingElse"}),
    ]:
        broken = _decision.resign(issuer, {**plain, "credentialStatus": odd})
        add(name + ", credential alone", broken, "none")
        add(name + ", list handed over", broken, "lists", {url: good})
    removed = {k: v for k, v in named.items() if k != "credentialStatus"}
    add("the entry was taken out after signing", removed, "none")
    add("the entry was taken out after signing, the caller checks", removed, "byCaller")
    add("an issuer that is not trusted, the caller checks", signed(stranger), "byCaller")
    add("under a grant with no status list", under_grant, "none")
    add("under a grant that names a list, credential alone", under_named, "none")
    add("under a grant that names a list, the caller checks", under_named, "byCaller")
    add(
        "under a grant that names a list, not cancelled",
        under_named,
        "lists",
        {root_url: _text(published(root, root_url))},
    )
    add(
        "under a grant that names a list, cancelled",
        under_named,
        "lists",
        {root_url: _text(published(root, root_url, cancelled=True))},
    )
    return cases


def answer_cases() -> List[Dict[str, Any]]:
    key = "ab" * 32
    replay = {"key": key, "expiresAt": 4102444800.0, "singleUse": True}
    good = {"valid": True, "reason": None, "replay": replay}

    def without(member):
        return {**good, "replay": {k: v for k, v in replay.items() if k != member}}

    def with_(member, value):
        return {**good, "replay": {**replay, member: value}}

    def case(name, answer, valid, reason=None):
        text = answer if isinstance(answer, str) else _text(answer)
        entry = {"name": name, "answer": text, "valid": valid}
        return {**entry, "reason": reason} if reason else entry

    return [
        case("a whole answer, for one use", good, True),
        case("a whole answer, for many uses", with_("singleUse", False), True),
        case("a whole answer, a time with a fraction", with_("expiresAt", 4102444800.5), True),
        case("a whole answer, with a part this release does not know", {**good, "new": [1]}, True),
        case(
            "a refusal with its reason",
            {"valid": False, "reason": "revoked", "replay": None},
            False,
            "revoked",
        ),
        case("a refusal with no reason", {"valid": False}, False),
        case("a refusal with a whole replay part", {**good, "valid": False}, False),
        case("no replay", {"valid": True, "reason": None}, False),
        case("replay is null", {**good, "replay": None}, False),
        case("replay is an array", {**good, "replay": [replay]}, False),
        case("replay is text", {**good, "replay": "singleUse"}, False),
        case("replay is empty", {**good, "replay": {}}, False),
        case("no key", without("key"), False),
        case("key is null", with_("key", None), False),
        case("key is a number", with_("key", 7), False),
        case("key is empty", with_("key", ""), False),
        case("no expiresAt", without("expiresAt"), False),
        case("expiresAt is null", with_("expiresAt", None), False),
        case("expiresAt is text", with_("expiresAt", "4102444800"), False),
        case("expiresAt is true", with_("expiresAt", True), False),
        case("expiresAt is an object", with_("expiresAt", {}), False),
        case("expiresAt is in the past", with_("expiresAt", 1.0), False),
        case("expiresAt is below zero", with_("expiresAt", -4102444800.0), False),
        case("expiresAt is too large to hold", _text(good).replace("4102444800.0", "1e999"), False),
        case("no singleUse", without("singleUse"), False),
        case("singleUse is null", with_("singleUse", None), False),
        case("singleUse is text", with_("singleUse", "true"), False),
        case("singleUse is a number", with_("singleUse", 1), False),
        case("singleUse is zero", with_("singleUse", 0), False),
        case(
            "many uses, no key",
            {**good, "replay": {"expiresAt": 4102444800.0, "singleUse": False}},
            False,
        ),
        case(
            "many uses, no expiresAt", {**good, "replay": {"key": key, "singleUse": False}}, False
        ),
        case("no valid", {"reason": None, "replay": replay}, False),
        case("valid is null", {**good, "valid": None}, False),
        case("valid is text", {**good, "valid": "true"}, False),
        case("valid is a number", {**good, "valid": 1}, False),
        case(
            "valid sits inside another part", {"replay": replay, "passport": {"valid": True}}, False
        ),
        case("nothing", "", False),
        case("null", "null", False),
        case("true", "true", False),
        case("an array", _text([good]), False),
        case("text that is not JSON", "valid", False),
        case("cut short", _text(good)[:-1], False),
        case("cut short inside replay", _text(good)[:-2], False),
        case("text after the answer", _text(good) + "x", False),
        case("two answers", _text(good) + _text(good), False),
        case(
            "expiresAt with a plus sign", _text(good).replace("4102444800.0", "+4102444800"), False
        ),
        case(
            "expiresAt with a zero in front",
            _text(good).replace("4102444800.0", "04102444800"),
            False,
        ),
        case("expiresAt ends in a dot", _text(good).replace("4102444800.0", "4102444800."), False),
        case("valid named twice", '{"valid":false,' + _text(good)[1:], False),
        case("key named twice", _text(good).replace('"replay":{', '"replay":{"key":"",'), False),
        case(
            "singleUse named twice",
            _text(good).replace('"replay":{', '"replay":{"singleUse":false,'),
            False,
        ),
    ]


def build() -> Dict[str, Any]:
    issuer, root, stranger = Party(11), Party(12, did="did:web:root.example"), Party(13)
    trusted = {issuer.did: _b64(issuer.pub), root.did: _b64(root.pub)}
    return {
        "description": "What the agent class in the C++, .NET, Java and Swift SDKs answers: "
        "which DID, seed and public key make an identity (load), what verify says about a "
        "credential that names a status list (status), and which answers of the core count "
        "as a yes (answers). See generate.py for the members of each case.",
        "version": "1.0",
        "trusted": trusted,
        "load": load_cases(),
        "status": status_cases(trusted, issuer, root, stranger),
        "answers": answer_cases(),
    }


def main() -> None:
    OUT.write_text(json.dumps(build(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
