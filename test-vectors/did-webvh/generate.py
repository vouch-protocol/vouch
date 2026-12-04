"""Write test-vectors/did-webvh/vector.json (and example.jsonl, the example
log the docs use) from the Python reference.

Run from the repository root:  python3 test-vectors/did-webvh/generate.py

Every did:webvh port (TypeScript, Go, Rust) must give the same answers as
vouch.did.webvh for every case here: the same parts and URL for each DID, and
for each log either the same resolution or the same error code, text and
entry number.

Nothing is typed in by hand except each case's intent (the code it must
end with). Keys come from fixed seeds (the 32-byte big-endian number n, the
same seeds the did:webvh test suite uses), every time is fixed, and the
logs are built here by the did:webvh creation steps (spec 3.6.1 and 3.6.3),
then verified by vouch.did.webvh. A re-run writes the same files.

The logs imported from the did:webvh test suite are in suite/, with their
provenance and licence in README.md.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, ROOT)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from vouch.crypto import data_integrity, jcs, multikey
from vouch.did import webvh as did_webvh
from vouch.crypto.ed25519_check import raw_public_key  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SUITE_COMMIT = "435139032d93903859fc090cbf2ee2100a2e45ff"
NOW = datetime(2026, 11, 30, 0, 0, 0, tzinfo=timezone.utc)
NOW_TEXT = "2026-11-30T00:00:00Z"
T0 = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
CONTEXT = ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"]
TEMPLATE = "did:webvh:{SCID}:example.com"
# The seed of the key a DID publishes for its credentials (assertionMethod).
ASSERTION_SEED = 100


def at(days: float = 0, seconds: float = 0) -> str:
    """A versionTime: T0 plus the given days and seconds, whole seconds, Z."""
    moment = T0 + timedelta(days=days, seconds=seconds)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


# -- keys ---------------------------------------------------------------------


def private_key(seed: int) -> Ed25519PrivateKey:
    """The Ed25519 key whose 32-byte seed is the big-endian number ``seed``."""
    return Ed25519PrivateKey.from_private_bytes(seed.to_bytes(32, "big"))


def mk(seed: int) -> str:
    """The Multikey of seed ``seed``'s public key."""
    return multikey.encode_ed25519_public(raw_public_key(private_key(seed).public_key()))


def did_key_vm(seed: int) -> str:
    return f"did:key:{mk(seed)}#{mk(seed)}"


def key_hash(seed: int) -> str:
    """The pre-rotation hash of seed ``seed``'s Multikey (spec 3.7.6)."""
    return multikey._b58encode(b"\x12\x20" + hashlib.sha256(mk(seed).encode()).digest())


def mldsa44_multikey() -> str:
    """The ML-DSA-44 public key of the hybrid-eddsa-mldsa44 vector."""
    with open(os.path.join(ROOT, "test-vectors", "hybrid-eddsa-mldsa44", "vector.json")) as f:
        vector = json.load(f)
    return multikey.encode_mldsa44_public(base64.b64decode(vector["mldsa44"]["public_key_b64"]))


def multihash(value: Any) -> str:
    return multikey._b58encode(b"\x12\x20" + hashlib.sha256(jcs.canonicalize(value)).digest())


# -- documents ----------------------------------------------------------------


def document(did: str, *, mldsa: bool = False, extra: Optional[Dict[str, Any]] = None) -> Dict:
    """A DID document that lists the assertion key (seed 100) for credentials,
    and with ``mldsa`` the ML-DSA-44 key too."""
    methods = [
        {
            "id": did + "#key-1",
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": mk(ASSERTION_SEED),
        }
    ]
    assertion = [did + "#key-1"]
    if mldsa:
        methods.append(
            {
                "id": did + "#key-pq",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": mldsa44_multikey(),
            }
        )
        assertion.append(did + "#key-pq")
    doc = {
        "@context": list(CONTEXT),
        "id": did,
        "verificationMethod": methods,
        "authentication": [did + "#key-1"],
        "assertionMethod": assertion,
    }
    doc.update(extra or {})
    return doc


def genesis(update_keys: List[int], **params: Any) -> Dict[str, Any]:
    """First-entry parameters: method, scid placeholder and updateKeys."""
    out: Dict[str, Any] = {
        "method": did_webvh.METHOD,
        "scid": "{SCID}",
        "updateKeys": [mk(s) for s in update_keys],
    }
    out.update(params)
    return out


# -- proofs -------------------------------------------------------------------

Hook = Optional[Callable[[Dict[str, Any]], None]]


def make_proof(
    entry: Dict[str, Any],
    seed: int,
    *,
    created: Any = "",
    vm: Optional[str] = None,
    sign_with: Optional[int] = None,
    **fields: Any,
) -> Dict[str, Any]:
    """An eddsa-jcs-2022 proof on ``entry`` (without its proof) by seed
    ``seed``: the signing input is data_integrity.hash_data. ``created``
    defaults to the entry's versionTime (None leaves it out); ``fields``
    replace or add proof members (a value of None removes one);
    ``sign_with`` signs with another seed than the one the proof names."""
    proof: Dict[str, Any] = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": vm or did_key_vm(seed),
        "created": created or entry["versionTime"],
        "proofPurpose": "assertionMethod",
    }
    if created is None:
        del proof["created"]
    for name, value in fields.items():
        if value is None:
            proof.pop(name, None)
        else:
            proof[name] = value
    body = {k: v for k, v in entry.items() if k != "proof"}
    signature = private_key(sign_with or seed).sign(data_integrity.hash_data(body, proof))
    proof["proofValue"] = "z" + multikey._b58encode(signature)
    return proof


# -- logs ---------------------------------------------------------------------


class Log:
    """Builds a did:webvh log the way a controller does (spec 3.6.1, 3.6.3).

    The hooks let a case break one step on purpose: ``before_hash`` edits
    the entry before its entry hash (for the first entry, after the SCID),
    ``before_sign`` after its versionId is set, ``after_sign`` after its
    proofs; ``predecessor`` replaces the versionId the entry hash chains to;
    ``number`` replaces the version number; ``proofs`` builds the proof list.
    """

    def __init__(self, domain: str = "example.com") -> None:
        self.domain = domain
        self.entries: List[Dict[str, Any]] = []
        self.scid = ""
        self.did = ""

    def create(
        self,
        signers: List[int],
        time: str,
        params: Dict[str, Any],
        state: Optional[Dict[str, Any]] = None,
        *,
        mldsa: bool = False,
        before_hash: Hook = None,
        before_sign: Hook = None,
        after_sign: Hook = None,
        predecessor: Optional[str] = None,
        number: int = 1,
        proofs: Optional[Callable[[Dict[str, Any]], List[Dict[str, Any]]]] = None,
    ) -> "Log":
        template = f"did:webvh:{{SCID}}:{self.domain}"
        prelim = {
            "versionId": "{SCID}",
            "versionTime": time,
            "parameters": params,
            "state": state if state is not None else document(template, mldsa=mldsa),
        }
        scid = multihash(prelim)
        # The placeholder is replaced as text, everywhere (spec 3.6.1 step 5.2).
        entry = json.loads(json.dumps(prelim).replace("{SCID}", scid))
        self.scid = scid
        self.did = f"did:webvh:{scid}:{self.domain}"
        if before_hash:
            before_hash(entry)
        entry["versionId"] = predecessor or scid
        entry["versionId"] = f"{number}-{multihash(entry)}"
        return self._finish(entry, signers, before_sign, after_sign, proofs)

    def update(
        self,
        signers: List[int],
        time: str,
        params: Dict[str, Any],
        state: Optional[Dict[str, Any]] = None,
        *,
        before_hash: Hook = None,
        before_sign: Hook = None,
        after_sign: Hook = None,
        predecessor: Optional[str] = None,
        number: Optional[int] = None,
        proofs: Optional[Callable[[Dict[str, Any]], List[Dict[str, Any]]]] = None,
    ) -> "Log":
        previous = self.entries[-1]
        entry = {
            "versionId": predecessor or previous["versionId"],
            "versionTime": time,
            "parameters": params,
            "state": state if state is not None else copy.deepcopy(previous["state"]),
        }
        if before_hash:
            before_hash(entry)
        n = number if number is not None else len(self.entries) + 1
        entry["versionId"] = f"{n}-{multihash(entry)}"
        return self._finish(entry, signers, before_sign, after_sign, proofs)

    def _finish(self, entry, signers, before_sign, after_sign, proofs) -> "Log":
        if before_sign:
            before_sign(entry)
        entry["proof"] = proofs(entry) if proofs else [make_proof(entry, s) for s in signers]
        if after_sign:
            after_sign(entry)
        self.entries.append(entry)
        return self

    def lines(self) -> List[str]:
        return [json.dumps(e, separators=(",", ":"), ensure_ascii=False) for e in self.entries]

    def text(self) -> str:
        return "".join(line + "\n" for line in self.lines())

    def bytes(self) -> bytes:
        return self.text().encode("utf-8")

    def truncated(self, count: int) -> bytes:
        return "".join(line + "\n" for line in self.lines()[:count]).encode("utf-8")


def basic(domain: str = "example.com", *, mldsa: bool = False, **params: Any) -> Log:
    """One entry, update key seed 1."""
    return Log(domain).create([1], at(0), genesis([1], **params), mldsa=mldsa)


def multi() -> Log:
    """Three entries by update key seed 1; the second adds a service."""
    log = basic()
    state = copy.deepcopy(log.entries[0]["state"])
    state["service"] = [
        {
            "id": log.did + "#site",
            "type": "LinkedDomains",
            "serviceEndpoint": "https://example.com/",
        }
    ]
    log.update([1], at(1), {}, state)
    log.update([1], at(2), {})
    return log


def pre_rotated() -> Log:
    """Pre-rotation: each entry commits to the next entry's key."""
    log = Log().create([1], at(0), genesis([1], nextKeyHashes=[key_hash(2)]))
    log.update([2], at(1), {"updateKeys": [mk(2)], "nextKeyHashes": [key_hash(3)]})
    log.update([3], at(2), {"updateKeys": [mk(3)], "nextKeyHashes": [key_hash(4)]})
    return log


def deactivated() -> Log:
    log = basic()
    log.update([1], at(1), {"updateKeys": [], "deactivated": True})
    return log


# -- cases --------------------------------------------------------------------

S = "QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ"  # the suite's parser SCID


def parse_cases() -> List[Tuple[str, str, str, str]]:
    """(name, did, intent, note): intent is "ok" or the error code."""
    suite = "from the did:webvh test suite"
    return [
        ("domain", f"did:webvh:{S}:example.com", "ok", "the /.well-known form"),
        ("subdomain", f"did:webvh:{S}:issuer.example.com", "ok", ""),
        ("path", f"did:webvh:{S}:example.com:dids:issuer", "ok", ""),
        ("port-and-path", f"did:webvh:{S}:example.com%3A3000:dids:issuer", "ok", ""),
        ("port-lowercase-escape", f"did:webvh:{S}:example.com%3a3000", "ok", "%3a is %3A"),
        ("port-min", f"did:webvh:{S}:example.com%3A1", "ok", ""),
        ("port-max", f"did:webvh:{S}:example.com%3A65535", "ok", ""),
        ("a-label", f"did:webvh:{S}:xn--jp-cd2fp15c.xn--fsq.jp", "ok", suite),
        (
            "a-label-utf8-path",
            f"did:webvh:{S}:xn--jp-cd2fp15c.xn--fsq.jp:%E7%94%A8%E6%88%B7",
            "ok",
            suite,
        ),
        (
            "a-label-utf8-path-lowercase-hex",
            f"did:webvh:{S}:xn--jp-cd2fp15c.xn--fsq.jp:%e7%94%a8%e6%88%b7",
            "ok",
            suite + "; the URL uses uppercase hex",
        ),
        ("single-char-label", f"did:webvh:{S}:x.example.com", "ok", suite),
        ("digit-first-label", f"did:webvh:{S}:3m.example.com", "ok", suite),
        ("path-tilde-escape", f"did:webvh:{S}:example.com:a%7Eb", "ok", suite),
        ("path-tilde-escape-lowercase", f"did:webvh:{S}:example.com:a%7eb", "ok", suite),
        ("path-unreserved-escapes", f"did:webvh:{S}:example.com:%41b%2Dc%5Fd%2Ee", "ok", suite),
        ("path-space-inside", f"did:webvh:{S}:example.com:a%20b", "ok", ""),
        ("path-three-dots", f"did:webvh:{S}:example.com:...", "ok", "only . and .. are refused"),
        (
            "path-sub-delims-encoded",
            f"did:webvh:{S}:example.com:a%3Fb%23c",
            "ok",
            "? and # stay encoded",
        ),
        ("uppercase-domain", f"did:webvh:{S}:EXAMPLE.COM", "ok", "the host is lower-cased"),
        ("escaped-ascii-domain", f"did:webvh:{S}:ex%61mple.com", "ok", "decoded once"),
        ("hyphen-inside-label", f"did:webvh:{S}:a-b.example.com", "ok", ""),
        ("label-63", f"did:webvh:{S}:{'a' * 63}.example.com", "ok", ""),
        (
            "domain-253",
            f"did:webvh:{S}:" + ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61]),
            "ok",
            "",
        ),
        # Refused: invalidDid.
        ("did-web", "did:web:example.com", "invalidDid", "another method"),
        ("uppercase-method", f"DID:WEBVH:{S}:example.com", "invalidDid", ""),
        ("method-only", "did:webvh", "invalidDid", ""),
        ("placeholder-scid", "did:webvh:{SCID}:example.com", "invalidDid", "{SCID} never parses"),
        ("scid-45", f"did:webvh:{S[:-1]}:example.com", "invalidDid", ""),
        ("scid-47", f"did:webvh:{S}1:example.com", "invalidDid", ""),
        ("scid-not-base58", f"did:webvh:{S[:-1]}0:example.com", "invalidDid", ""),
        ("no-domain", f"did:webvh:{S}", "invalidDid", ""),
        ("single-label", f"did:webvh:{S}:example", "invalidDid", ""),
        ("localhost", f"did:webvh:{S}:localhost", "invalidDid", ""),
        ("under-localhost", f"did:webvh:{S}:app.localhost", "invalidDid", ""),
        ("ipv4", f"did:webvh:{S}:127.0.0.1", "invalidDid", ""),
        ("ipv4-escaped-dots", f"did:webvh:{S}:127%2E0%2E0%2E1", "invalidDid", suite),
        ("ipv4-escaped-dots-lowercase", f"did:webvh:{S}:127%2e0%2e0%2e1", "invalidDid", suite),
        ("metadata-address", f"did:webvh:{S}:169%2E254%2E169%2E254", "invalidDid", suite),
        ("ipv4-short", f"did:webvh:{S}:127.1", "invalidDid", "inet_aton form"),
        ("ipv4-hex", f"did:webvh:{S}:0x7f.0.0.1", "invalidDid", "inet_aton form"),
        ("hex-last-label", f"did:webvh:{S}:a.0x7f", "invalidDid", "a URL parser reads it as IPv4"),
        ("digit-last-label", f"did:webvh:{S}:example.123", "invalidDid", ""),
        ("ipv4-with-port", f"did:webvh:{S}:127.0.0.1%3a8080", "invalidDid", suite),
        ("ipv6", f"did:webvh:{S}:[::1]", "invalidDid", ""),
        ("port-zero", f"did:webvh:{S}:example.com%3A0", "invalidDid", ""),
        ("port-too-big", f"did:webvh:{S}:example.com%3A65536", "invalidDid", ""),
        ("port-leading-zero", f"did:webvh:{S}:example.com%3A080", "invalidDid", ""),
        ("port-six-digits", f"did:webvh:{S}:example.com%3A123456", "invalidDid", ""),
        ("port-empty", f"did:webvh:{S}:example.com%3A", "invalidDid", ""),
        ("two-port-separators", f"did:webvh:{S}:example.com%3A1%3A2", "invalidDid", ""),
        ("colon-inside-domain", f"did:webvh:{S}:exa%3Ample.com", "invalidDid", ""),
        ("leading-dot", f"did:webvh:{S}:.example.com", "invalidDid", ""),
        ("double-dot", f"did:webvh:{S}:example..com", "invalidDid", ""),
        ("trailing-dot", f"did:webvh:{S}:example.com.", "invalidDid", ""),
        ("escaped-empty-label", f"did:webvh:{S}:a%2E.example.com", "invalidDid", ""),
        ("label-leading-hyphen", f"did:webvh:{S}:-a.example.com", "invalidDid", ""),
        ("label-trailing-hyphen", f"did:webvh:{S}:a-.example.com", "invalidDid", ""),
        ("label-64", f"did:webvh:{S}:{'a' * 64}.example.com", "invalidDid", suite),
        (
            "domain-254",
            f"did:webvh:{S}:" + ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 62]),
            "invalidDid",
            "",
        ),
        ("underscore", f"did:webvh:{S}:_a.example.com", "invalidDid", ""),
        ("escaped-underscore", f"did:webvh:{S}:%5Fa.example.com", "invalidDid", ""),
        ("raw-unicode-domain", f"did:webvh:{S}:bücher.example.com", "invalidDid", suite),
        ("raw-unicode-domain-cjk", f"did:webvh:{S}:jp納豆.例.jp", "invalidDid", suite),
        ("escaped-not-utf8", f"did:webvh:{S}:b%FFcher.example.com", "invalidDid", ""),
        ("broken-escape", f"did:webvh:{S}:exa%2mple.com", "invalidDid", ""),
        ("empty-segment", f"did:webvh:{S}:example.com::x", "invalidDid", ""),
        ("trailing-colon", f"did:webvh:{S}:example.com:", "invalidDid", ""),
        ("dot-dot-segments", f"did:webvh:{S}:example.com:..:..:admin", "invalidDid", suite),
        ("dot-segment", f"did:webvh:{S}:example.com:.", "invalidDid", ""),
        ("escaped-dot-dot", f"did:webvh:{S}:example.com:%2E%2E:admin", "invalidDid", suite),
        (
            "escaped-dot-dot-lowercase",
            f"did:webvh:{S}:example.com:%2e%2e:admin",
            "invalidDid",
            suite,
        ),
        ("escaped-slash", f"did:webvh:{S}:example.com:a%2Fb", "invalidDid", suite),
        ("escaped-backslash", f"did:webvh:{S}:example.com:a%5Cb", "invalidDid", ""),
        ("escaped-nul", f"did:webvh:{S}:example.com:a%00b", "invalidDid", ""),
        ("escaped-tab", f"did:webvh:{S}:example.com:a%09b", "invalidDid", "a control character"),
        ("leading-space", f"did:webvh:{S}:example.com:%20a", "invalidDid", ""),
        ("trailing-space", f"did:webvh:{S}:example.com:a%20", "invalidDid", ""),
        (
            "trailing-nbsp",
            f"did:webvh:{S}:example.com:a%C2%A0",
            "invalidDid",
            "U+00A0 is whitespace",
        ),
        ("segment-not-utf8", f"did:webvh:{S}:example.com:%FF", "invalidDid", ""),
        ("raw-tilde", f"did:webvh:{S}:example.com:a~b", "invalidDid", "~ is not a DID character"),
        ("segment-broken-escape", f"did:webvh:{S}:example.com:a%zz", "invalidDid", ""),
        ("ip-before-fragment", f"did:webvh:{S}:127.0.0.1#x", "invalidDid", suite),
        # Refused: unsupported.
        (
            "escaped-u-label",
            f"did:webvh:{S}:b%C3%BCcher.example.com",
            "unsupported",
            "IDNA is not supported",
        ),
        ("did-url-path", f"did:webvh:{S}:example.com/whois", "unsupported", ""),
        ("did-url-query", f"did:webvh:{S}:example.com?versionId=1", "unsupported", ""),
        ("did-url-fragment", f"did:webvh:{S}:example.com#key-1", "unsupported", ""),
    ]


def _parse_expected(did: str) -> Dict[str, Any]:
    try:
        parsed = did_webvh.parse_did_webvh(did)
    except did_webvh.DIDWebVHError as e:
        return {"error": {"code": e.code, "text": e.text}}
    return {
        "scid": parsed.scid,
        "host": parsed.host,
        "port": parsed.port,
        "path": list(parsed.path),
        "url": did_webvh.did_webvh_to_url(did),
    }


Case = Dict[str, Any]


def case(
    name: str,
    intent: str,
    note: str,
    did: str,
    log: bytes,
    *,
    options: Optional[Dict[str, Any]] = None,
    now: str = NOW_TEXT,
    source: str = "vouch",
) -> Case:
    out: Case = {"name": name, "intent": intent, "note": note, "source": source, "did": did}
    try:
        out["log"] = log.decode("utf-8")
    except UnicodeDecodeError:
        out["log_b64"] = base64.b64encode(log).decode("ascii")
    out["now"] = now
    out["options"] = options or {}
    return out


def _edit(log: Log, index: int, change: Callable[[Dict[str, Any]], None]) -> bytes:
    """The log with entry ``index`` changed after it was signed."""
    entries = copy.deepcopy(log.entries)
    change(entries[index])
    return "".join(
        json.dumps(e, separators=(",", ":"), ensure_ascii=False) + "\n" for e in entries
    ).encode("utf-8")


def _set(path: List[Any], value: Any) -> Callable[[Dict[str, Any]], None]:
    def change(entry: Dict[str, Any]) -> None:
        target = entry
        for step in path[:-1]:
            target = target[step]
        if value is _DROP:
            del target[path[-1]]
        else:
            target[path[-1]] = value

    return change


_DROP = object()


def own_cases() -> List[Case]:
    """Logs built here, one per rule."""
    cases: List[Case] = []
    add = cases.append

    # ---- accepted -----------------------------------------------------------
    log = basic()
    add(
        case(
            "create",
            "ok",
            "one entry; the state lists seed 100 for assertions",
            log.did,
            log.bytes(),
        )
    )
    log = multi()
    add(case("update", "ok", "three entries by the same update key", log.did, log.bytes()))

    log = basic()
    log.update([1], at(1), {"updateKeys": [mk(2)]})
    log.update([2], at(2), {})
    add(
        case(
            "rotation-signed-by-previous-keys",
            "ok",
            "entry 2 sets seed 2 as the update key and is signed by seed 1; entry 3 by seed 2",
            log.did,
            log.bytes(),
        )
    )

    log = Log().create([1, 2], at(0), genesis([1, 2]))
    log.update([2, 1], at(1), {})
    add(case("two-update-keys-two-proofs", "ok", "every proof verifies", log.did, log.bytes()))

    log = pre_rotated()
    add(
        case(
            "pre-rotation",
            "ok",
            "each entry is signed by the key the one before committed to",
            log.did,
            log.bytes(),
        )
    )

    log = Log().create(
        [1], at(0), genesis([1], nextKeyHashes=[key_hash(2), "an extra random hash"])
    )
    log.update([2], at(1), {"updateKeys": [mk(2)], "nextKeyHashes": [key_hash(3)]})
    add(
        case(
            "pre-rotation-extra-hash",
            "ok",
            "an unused string in nextKeyHashes is ignored",
            log.did,
            log.bytes(),
        )
    )

    log = Log().create([1], at(0), genesis([1], nextKeyHashes=[key_hash(2)]))
    log.update([2], at(1), {"updateKeys": [mk(2)], "nextKeyHashes": []})
    log.update([2], at(2), {})
    add(
        case(
            "pre-rotation-switched-off",
            "ok",
            "entry 2 sets nextKeyHashes to [] under pre-rotation; entry 3 is signed by entry 2's key",
            log.did,
            log.bytes(),
        )
    )

    log = basic()
    log.update([1], at(1), {"nextKeyHashes": [key_hash(2)]})
    log.update([2], at(2), {"updateKeys": [mk(2)], "nextKeyHashes": [key_hash(3)]})
    add(
        case(
            "pre-rotation-switched-on-later",
            "ok",
            "entry 2 turns pre-rotation on under the normal rules (signed by seed 1)",
            log.did,
            log.bytes(),
        )
    )

    log = basic("example.com%3A8443:dids:issuer")
    add(
        case(
            "did-with-port-and-path",
            "ok",
            "the DID carries a port and a path",
            log.did,
            log.bytes(),
        )
    )

    log = basic(mldsa=True)
    add(
        case(
            "ed25519-and-mldsa44-assertion-keys",
            "ok",
            "the state lists an Ed25519 and an ML-DSA-44 key for assertions",
            log.did,
            log.bytes(),
        )
    )

    log = Log().create(
        [1], at(0), genesis([1]), document(TEMPLATE, extra={"limit": 9007199254740991})
    )
    add(
        case(
            "number-at-the-safe-limit",
            "ok",
            "2^53 - 1 reads the same everywhere",
            log.did,
            log.bytes(),
        )
    )

    log = Log().create([1], "2026-01-01T00:00:00.1Z", genesis([1]))
    log.update([1], "2026-01-01T00:00:00.2Z", {})
    log.update([1], "2026-01-01T00:00:01+00:00", {})
    add(
        case(
            "version-times-fractions-and-offset",
            "ok",
            "fractions and +00:00 are UTC times",
            log.did,
            log.bytes(),
        )
    )

    edge = (NOW + timedelta(seconds=300)).strftime("%Y-%m-%dT%H:%M:%SZ")
    log = basic()
    log.update([1], edge, {})
    add(
        case(
            "version-time-at-the-tolerance",
            "ok",
            "exactly five minutes after now",
            log.did,
            log.bytes(),
        )
    )

    log = basic(portable=True)
    add(
        case(
            "portable-not-moved",
            "ok",
            "portable is reported; the DID stays put",
            log.did,
            log.bytes(),
        )
    )

    log = basic(
        nextKeyHashes=[],
        witness={},
        watchers=["https://watcher.example.org/"],
        portable=False,
        deactivated=False,
        ttl=60,
    )
    add(
        case(
            "every-parameter", "ok", "watchers are reported, never contacted", log.did, log.bytes()
        )
    )

    log = basic(ttl=60.0)
    add(
        case(
            "ttl-written-as-a-float",
            "ok",
            "60.0 is the whole number 60 in every reader",
            log.did,
            log.bytes(),
        )
    )

    log = basic()
    log.update([1], at(1), {"updateKeys": []})
    add(
        case(
            "frozen",
            "ok",
            "updateKeys [] freezes the DID; its last state resolves",
            log.did,
            log.bytes(),
        )
    )

    # ---- version queries ----------------------------------------------------
    log = multi()
    second = log.entries[1]["versionId"]
    add(case("query-version-id", "ok", "", log.did, log.bytes(), options={"versionId": second}))
    add(case("query-version-number", "ok", "", log.did, log.bytes(), options={"versionNumber": 1}))
    add(
        case(
            "query-version-time-between",
            "ok",
            "the entry active then",
            log.did,
            log.bytes(),
            options={"versionTime": at(1, 3600)},
        )
    )
    add(
        case(
            "query-version-time-exact",
            "ok",
            "",
            log.did,
            log.bytes(),
            options={"versionTime": at(2)},
        )
    )
    add(
        case(
            "query-version-time-other-offset",
            "ok",
            "a query time may have any offset",
            log.did,
            log.bytes(),
            options={"versionTime": "2026-01-02T05:30:00+05:30"},
        )
    )
    add(
        case(
            "query-version-time-before",
            "notFound",
            "",
            log.did,
            log.bytes(),
            options={"versionTime": at(-1)},
        )
    )
    add(
        case(
            "query-version-time-malformed",
            "invalidDid",
            "",
            log.did,
            log.bytes(),
            options={"versionTime": "yesterday"},
        )
    )
    add(
        case(
            "query-version-id-unknown",
            "notFound",
            "",
            log.did,
            log.bytes(),
            options={"versionId": "2-" + log.scid},
        )
    )
    add(
        case(
            "query-version-number-too-high",
            "notFound",
            "",
            log.did,
            log.bytes(),
            options={"versionNumber": 4},
        )
    )
    add(
        case(
            "query-version-number-zero",
            "notFound",
            "",
            log.did,
            log.bytes(),
            options={"versionNumber": 0},
        )
    )

    # ---- truncation and forks -----------------------------------------------
    log = multi()
    latest = log.entries[2]["versionId"]
    add(
        case(
            "truncated",
            "ok",
            "a valid prefix verifies and gives the older state",
            log.did,
            log.truncated(2),
        )
    )
    add(
        case(
            "truncated-after-seen",
            "invalidDid",
            "the caller saw version 3 before",
            log.did,
            log.truncated(2),
            options={"seenVersionId": latest},
        )
    )
    add(
        case(
            "seen-version-present",
            "ok",
            "",
            log.did,
            log.bytes(),
            options={"seenVersionId": log.entries[1]["versionId"]},
        )
    )
    fork = copy.deepcopy(log)
    fork.entries.pop()
    fork.update([1], at(3), {})
    add(
        case(
            "forked-after-seen",
            "invalidDid",
            "a different version 3 than the one seen",
            fork.did,
            fork.bytes(),
            options={"seenVersionId": latest},
        )
    )

    # ---- deactivation -------------------------------------------------------
    log = deactivated()
    add(
        case("deactivated", "deactivated", "the latest state is not returned", log.did, log.bytes())
    )
    add(
        case(
            "deactivated-earlier-version",
            "ok",
            "metadata says deactivated",
            log.did,
            log.bytes(),
            options={"versionNumber": 1},
        )
    )
    add(
        case(
            "deactivated-version-itself",
            "deactivated",
            "",
            log.did,
            log.bytes(),
            options={"versionNumber": 2},
        )
    )
    log = deactivated()
    log.update([1], at(2), {})
    add(case("entry-after-deactivation", "invalidDid", "", log.did, log.bytes()))
    log = basic()
    log.update([1], at(1), {"updateKeys": []})
    log.update([1], at(2), {})
    add(case("entry-after-updatekeys-emptied", "invalidDid", "", log.did, log.bytes()))

    # ---- bytes and JSON -----------------------------------------------------
    log = multi()
    text = log.text()
    lines = log.lines()
    add(case("empty-log", "invalidDid", "", log.did, b""))
    add(case("only-a-newline", "invalidDid", "a blank line", log.did, b"\n"))
    add(
        case("no-final-newline", "ok", "the final newline is optional", log.did, text[:-1].encode())
    )
    add(case("byte-order-mark", "invalidDid", "", log.did, b"\xef\xbb\xbf" + text.encode()))
    add(case("not-utf8", "invalidDid", "", log.did, text.encode()[:-2] + b"\xff}\n"))
    add(case("crlf", "invalidDid", "", log.did, text.replace("\n", "\r\n").encode()))
    add(
        case(
            "blank-line-between",
            "invalidDid",
            "",
            log.did,
            (lines[0] + "\n\n" + "\n".join(lines[1:]) + "\n").encode(),
        )
    )
    add(case("two-final-newlines", "invalidDid", "", log.did, (text + "\n").encode()))
    add(case("leading-space", "invalidDid", "", log.did, (" " + text).encode()))
    add(case("array-line", "invalidDid", "", log.did, ("[" + lines[0] + "]\n").encode()))
    add(case("trailing-data", "invalidDid", "", log.did, (lines[0][:-1] + "} {}\n").encode()))
    add(
        case(
            "cut-short",
            "invalidDid",
            "a closing bracket is missing",
            log.did,
            (lines[0][:-2] + "}\n").encode(),
        )
    )
    add(
        case(
            "repeated-member",
            "invalidDid",
            "",
            log.did,
            ('{"versionId":"x",' + lines[0][1:] + "\n").encode(),
        )
    )
    nested = lines[0].replace('"id":', '"id":"x","id":', 1)
    add(case("repeated-member-in-state", "invalidDid", "", log.did, (nested + "\n").encode()))
    surrogate = lines[0].replace('"authentication":', '"note":"\\ud800","authentication":', 1)
    add(case("lone-surrogate", "invalidDid", "", log.did, (surrogate + "\n").encode()))
    pair = Log().create([1], at(0), genesis([1]), document(TEMPLATE, extra={"note": "\U0001f600"}))
    add(case("character-outside-the-bmp", "ok", "written as UTF-8", pair.did, pair.bytes()))
    escaped = pair.text().replace("\U0001f600", "\\ud83d\\ude00")
    add(
        case(
            "surrogate-pair-escape",
            "ok",
            "the same text, escaped as a surrogate pair",
            pair.did,
            escaped.encode(),
        )
    )
    big = lines[0].replace('"authentication":', '"n":9007199254740993,"authentication":', 1)
    add(case("integer-beyond-2^53", "invalidDid", "", log.did, (big + "\n").encode()))
    huge = lines[0].replace('"authentication":', '"n":1e400,"authentication":', 1)
    add(case("number-too-large-for-a-double", "invalidDid", "", log.did, (huge + "\n").encode()))
    nan = lines[0].replace('"authentication":', '"n":NaN,"authentication":', 1)
    add(case("nan", "invalidDid", "", log.did, (nan + "\n").encode()))
    deep = lines[0].replace(
        '"authentication":', '"deep":' + "[" * 63 + "]" * 63 + ',"authentication":', 1
    )
    add(
        case("nested-too-deeply", "invalidDid", "65 levels in all", log.did, (deep + "\n").encode())
    )
    deepest = Log().create(
        [1],
        at(0),
        genesis([1]),
        document(TEMPLATE, extra={"deep": json.loads("[" * 62 + "]" * 62)}),
    )
    add(case("nested-64-levels", "ok", "64 levels in all", deepest.did, deepest.bytes()))
    add(
        case(
            "too-many-entries",
            "tooLarge",
            "1001 lines; counted before any is read",
            log.did,
            b"{}\n" * 1001,
        )
    )
    add(
        case(
            "log-larger-than-limit",
            "tooLarge",
            "",
            log.did,
            log.bytes(),
            options={"limits": {"maxBytes": 1000}},
        )
    )
    add(
        case(
            "line-longer-than-limit",
            "tooLarge",
            "",
            log.did,
            log.bytes(),
            options={"limits": {"maxLineBytes": 1000}},
        )
    )
    add(
        case(
            "entries-over-a-lowered-limit",
            "tooLarge",
            "",
            log.did,
            log.bytes(),
            options={"limits": {"maxEntries": 2}},
        )
    )
    add(case("extra-entry-member", "invalidDid", "", log.did, _edit(log, 0, _set(["extra"], 1))))
    add(
        case(
            "missing-entry-member", "invalidDid", "", log.did, _edit(log, 1, _set(["proof"], _DROP))
        )
    )
    add(
        case(
            "version-time-not-a-string",
            "invalidDid",
            "",
            log.did,
            _edit(log, 0, _set(["versionTime"], 1)),
        )
    )
    add(
        case(
            "parameters-not-an-object",
            "invalidDid",
            "",
            log.did,
            _edit(log, 1, _set(["parameters"], [])),
        )
    )
    add(case("state-not-an-object", "invalidDid", "", log.did, _edit(log, 1, _set(["state"], "x"))))
    add(
        case(
            "proof-an-object",
            "invalidDid",
            "the schema allows one object; the text says a list, and a list is required",
            log.did,
            _edit(log, 0, lambda e: e.__setitem__("proof", e["proof"][0])),
        )
    )
    add(case("proof-empty", "invalidDid", "", log.did, _edit(log, 0, _set(["proof"], []))))
    add(case("proof-not-objects", "invalidDid", "", log.did, _edit(log, 0, _set(["proof"], ["x"]))))
    add(
        case(
            "five-proofs",
            "tooLarge",
            "",
            log.did,
            _edit(log, 0, lambda e: e.__setitem__("proof", e["proof"] * 5)),
        )
    )

    # ---- versionId ----------------------------------------------------------
    log = Log().create([1], at(0), genesis([1]), number=1)
    entry_hash = log.entries[0]["versionId"].split("-", 1)[1]
    add(
        case(
            "version-id-leading-zero",
            "invalidDid",
            "",
            log.did,
            _edit(log, 0, _set(["versionId"], "01-" + entry_hash)),
        )
    )
    add(
        case(
            "version-id-two-dashes",
            "invalidDid",
            "",
            log.did,
            _edit(log, 0, _set(["versionId"], "1--" + entry_hash)),
        )
    )
    add(
        case(
            "version-id-no-dash",
            "invalidDid",
            "",
            log.did,
            _edit(log, 0, _set(["versionId"], "1" + entry_hash)),
        )
    )
    add(
        case(
            "version-id-hash-not-multihash",
            "invalidDid",
            "",
            log.did,
            _edit(log, 0, _set(["versionId"], "1-abc")),
        )
    )
    log = Log().create([1], at(0), genesis([1]), number=2)
    add(case("version-id-first-is-2", "invalidDid", "", log.did, log.bytes()))
    log = basic()
    log.update([1], at(1), {}, number=3)
    add(case("version-id-gap", "invalidDid", "", log.did, log.bytes()))

    # ---- versionTime --------------------------------------------------------
    for name, value in (
        ("version-time-no-zone", "2026-01-02T00:00:00"),
        ("version-time-other-offset", "2026-01-02T01:00:00+01:00"),
        ("version-time-minus-zero", "2026-01-02T00:00:00-00:00"),
        ("version-time-lowercase-z", "2026-01-02T00:00:00z"),
        ("version-time-no-such-day", "2026-02-30T00:00:00Z"),
        ("version-time-not-a-time", "yesterday"),
        ("version-time-equal", at(0)),
        ("version-time-earlier", at(-1)),
        ("version-time-future", (NOW + timedelta(seconds=301)).strftime("%Y-%m-%dT%H:%M:%SZ")),
    ):
        log = basic()
        log.update([1], value, {})
        add(case(name, "invalidDid", "entry 2", log.did, log.bytes()))

    # ---- parameters ---------------------------------------------------------
    def update_case(name: str, intent: str, params: Dict[str, Any], note: str = "") -> None:
        log = basic()
        log.update([1], at(1), params)
        add(case(name, intent, note, log.did, log.bytes()))

    def create_case(name: str, intent: str, params: Dict[str, Any], note: str = "") -> None:
        log = Log().create([1], at(0), params)
        add(case(name, intent, note, log.did, log.bytes()))

    update_case("unknown-parameter", "invalidDid", {"colour": "blue"})
    update_case("null-parameter", "invalidDid", {"ttl": None}, "v0.5 logs used null")
    create_case("null-parameter-first-entry", "invalidDid", genesis([1], nextKeyHashes=None))
    create_case("no-method", "invalidDid", {"scid": "{SCID}", "updateKeys": [mk(1)]})
    create_case("method-0.5", "unsupported", genesis([1], method="did:webvh:0.5"))
    create_case("method-2.0", "unsupported", genesis([1], method="did:webvh:2.0"))
    create_case("method-not-a-version", "invalidDid", genesis([1], method="did:webvh:1.0-rc1"))
    create_case("method-another-name", "invalidDid", genesis([1], method="didwebvh:1.0"))
    update_case("method-lowered", "invalidDid", {"method": "did:webvh:0.5"})
    update_case("method-raised", "unsupported", {"method": "did:webvh:1.1"})
    create_case("no-scid", "invalidDid", {"method": did_webvh.METHOD, "updateKeys": [mk(1)]})
    update_case("scid-in-a-later-entry", "invalidDid", {"scid": basic().scid})
    create_case("no-update-keys", "invalidDid", {"method": did_webvh.METHOD, "scid": "{SCID}"})
    create_case("update-keys-not-a-list", "invalidDid", genesis([1], updateKeys=mk(1)))
    create_case(
        "update-key-mldsa44", "invalidDid", genesis([1], updateKeys=[mk(1), mldsa44_multikey()])
    )
    create_case("update-key-malformed", "invalidDid", genesis([1], updateKeys=[mk(1), "z6Mk"]))
    create_case("update-key-repeated", "invalidDid", genesis([1], updateKeys=[mk(1), mk(1)]))
    create_case(
        "update-keys-33", "tooLarge", genesis([1], updateKeys=[mk(s) for s in range(1, 34)])
    )
    create_case("update-keys-32", "ok", genesis([1], updateKeys=[mk(s) for s in range(1, 33)]))
    create_case(
        "next-key-hashes-33",
        "tooLarge",
        genesis([1], nextKeyHashes=[key_hash(s) for s in range(2, 35)]),
    )
    create_case(
        "next-key-hashes-repeated",
        "invalidDid",
        genesis([1], nextKeyHashes=[key_hash(2), key_hash(2)]),
    )
    create_case("next-key-hashes-not-strings", "invalidDid", genesis([1], nextKeyHashes=[1]))
    create_case(
        "witnesses",
        "unsupported",
        genesis([1], witness={"threshold": 1, "witnesses": [{"id": "did:key:" + mk(10)}]}),
    )
    create_case("witness-not-an-object", "invalidDid", genesis([1], witness=[]))
    create_case(
        "watchers-not-a-list", "invalidDid", genesis([1], watchers="https://w.example.org/")
    )
    create_case(
        "watchers-repeated", "invalidDid", genesis([1], watchers=["https://w.example.org/"] * 2)
    )
    update_case("portable-true-later", "invalidDid", {"portable": True})
    create_case("portable-not-a-boolean", "invalidDid", genesis([1], portable="yes"))
    create_case("deactivated-not-a-boolean", "invalidDid", genesis([1], deactivated="true"))
    create_case("ttl-negative", "invalidDid", genesis([1], ttl=-1))
    create_case("ttl-too-big", "invalidDid", genesis([1], ttl=2**31 + 1))
    create_case("ttl-max", "ok", genesis([1], ttl=2**31))
    create_case("ttl-fraction", "invalidDid", genesis([1], ttl=1.5))
    create_case("ttl-boolean", "invalidDid", genesis([1], ttl=True))

    # ---- pre-rotation -------------------------------------------------------
    def pre_case(name: str, signers: List[int], params: Dict[str, Any], note: str = "") -> None:
        log = Log().create([1], at(0), genesis([1], nextKeyHashes=[key_hash(2)]))
        log.update(signers, at(1), params)
        add(case(name, "invalidDid", note, log.did, log.bytes()))

    pre_case(
        "pre-rotation-omits-update-keys",
        [1],
        {"nextKeyHashes": [key_hash(3)]},
        "inheritance is not allowed",
    )
    pre_case(
        "pre-rotation-key-not-committed",
        [3],
        {"updateKeys": [mk(3)], "nextKeyHashes": [key_hash(4)]},
    )
    pre_case(
        "pre-rotation-one-key-not-committed",
        [2],
        {"updateKeys": [mk(2), mk(1)], "nextKeyHashes": [key_hash(4)]},
        "every key in updateKeys, old or new",
    )
    pre_case("pre-rotation-omits-next-key-hashes", [2], {"updateKeys": [mk(2)]})
    pre_case(
        "pre-rotation-signed-by-previous-key",
        [1],
        {"updateKeys": [mk(2)], "nextKeyHashes": [key_hash(3)]},
        "under pre-rotation the entry's own keys sign it",
    )

    # ---- SCID and entry hash ------------------------------------------------
    def change_state(entry: Dict[str, Any]) -> None:
        entry["state"]["service"] = []

    log = Log().create([1], at(0), genesis([1]), before_hash=change_state)
    add(
        case(
            "scid-not-the-hash",
            "invalidDid",
            "the state changed after the SCID",
            log.did,
            log.bytes(),
        )
    )
    log = basic()
    other = basic("example.org")
    add(
        case(
            "scid-of-another-log",
            "invalidDid",
            "the DID's SCID is another log's",
            other.did.replace("example.org", "example.com"),
            log.bytes(),
        )
    )

    def literal_placeholder(entry: Dict[str, Any]) -> None:
        entry["state"]["note"] = "{SCID}"

    log = Log().create([1], at(0), genesis([1]), before_hash=literal_placeholder)
    add(case("first-entry-holds-the-placeholder", "invalidDid", "", log.did, log.bytes()))
    log = Log().create([1], at(0), genesis([1]), document(TEMPLATE, extra={"x-{SCID}": "named"}))
    add(case("scid-in-a-member-name", "invalidDid", "", log.did, log.bytes()))

    def other_hash(entry: Dict[str, Any]) -> None:
        entry["versionId"] = "1-" + multihash("another entry")

    log = Log().create([1], at(0), genesis([1]), before_sign=other_hash)
    add(
        case(
            "entry-hash-mismatch",
            "invalidDid",
            "a valid multihash of something else, signed",
            log.did,
            log.bytes(),
        )
    )
    log = basic()
    log.update([1], at(1), {}, before_sign=change_state)
    add(
        case(
            "later-entry-hash-mismatch",
            "invalidDid",
            "the state changed after the hash, then signed",
            log.did,
            log.bytes(),
        )
    )
    log = Log().create([1], at(0), genesis([1]), predecessor="{SCID}")
    add(
        case(
            "chained-to-the-placeholder",
            "invalidDid",
            'entry 1 hashed with versionId "{SCID}" (old didwebvh-ts, didwebvh-rs plain_rotation_no_prerotation.jsonl)',
            log.did,
            log.bytes(),
        )
    )
    log = basic()
    log.update([1], at(1), {}, predecessor="{SCID}")
    add(case("later-entry-chained-to-the-placeholder", "invalidDid", "", log.did, log.bytes()))

    # ---- proofs -------------------------------------------------------------
    def proof_case(name: str, note: str = "", **fields: Any) -> None:
        log = Log().create([1], at(0), genesis([1]), proofs=lambda e: [make_proof(e, 1, **fields)])
        add(case(name, "invalidDid", note, log.did, log.bytes()))

    proof_case("cryptosuite-eddsa-rdfc-2022", cryptosuite="eddsa-rdfc-2022")
    proof_case("cryptosuite-ecdsa-jcs-2019", cryptosuite="ecdsa-jcs-2019")
    proof_case("cryptosuite-missing", cryptosuite=None)
    proof_case("purpose-authentication", proofPurpose="authentication")
    proof_case("type-not-data-integrity", type="Ed25519Signature2020")
    proof_case("proof-extra-member", challenge="abc")
    proof_case("proof-created-malformed", created="2026-01-01")
    proof_case("did-key-body-not-fragment", vm=f"did:key:{mk(1)}#{mk(2)}")
    proof_case("did-key-no-fragment", vm=f"did:key:{mk(1)}")
    proof_case("verification-method-not-did-key", vm="did:web:example.com#key-1")
    proof_case("did-key-mldsa44", vm=f"did:key:{mldsa44_multikey()}#{mldsa44_multikey()}")
    proof_case("key-not-in-update-keys", vm=did_key_vm(2), sign_with=2)
    proof_case("signed-by-another-key", "names seed 1, signed by seed 2", sign_with=2)

    log = Log().create(
        [1], at(0), genesis([1]), after_sign=lambda e: e["proof"][0].pop("proofValue")
    )
    add(case("proof-value-missing", "invalidDid", "", log.did, log.bytes()))
    log = Log().create(
        [1],
        at(0),
        genesis([1]),
        after_sign=lambda e: e["proof"][0].__setitem__("proofValue", "z1111"),
    )
    add(case("proof-value-malformed", "invalidDid", "", log.did, log.bytes()))
    log = Log().create(
        [1],
        at(0),
        genesis([1]),
        after_sign=lambda e: e["proof"][0].__setitem__("created", at(0, 1)),
    )
    add(case("proof-changed-after-signing", "invalidDid", "created changed", log.did, log.bytes()))
    log = Log().create(
        [1, 2],
        at(0),
        genesis([1, 2]),
        proofs=lambda e: [make_proof(e, 1), make_proof(e, 2, sign_with=3)],
    )
    add(
        case("one-of-two-proofs-bad", "invalidDid", "every proof must verify", log.did, log.bytes())
    )
    log = basic()
    log.update([2], at(1), {"updateKeys": [mk(2)]})
    add(
        case(
            "rotation-signed-by-the-new-key",
            "invalidDid",
            "without pre-rotation an entry is signed by the keys before it",
            log.did,
            log.bytes(),
        )
    )

    # ---- the state's id -----------------------------------------------------
    def state_case(
        name: str,
        intent: str,
        change: Callable[[Dict[str, Any]], None],
        note: str = "",
        portable: bool = False,
    ) -> None:
        log = basic(portable=True) if portable else basic()
        state = copy.deepcopy(log.entries[0]["state"])
        change(state)
        log.update([1], at(1), {}, state)
        add(case(name, intent, note, log.did, log.bytes()))

    state_case("state-without-id", "invalidDid", lambda s: s.pop("id"))
    state_case("state-id-not-a-string", "invalidDid", lambda s: s.__setitem__("id", 7))
    state_case(
        "state-id-did-web", "invalidDid", lambda s: s.__setitem__("id", "did:web:example.com")
    )
    state_case(
        "state-id-with-fragment", "invalidDid", lambda s: s.__setitem__("id", s["id"] + "#x")
    )
    state_case(
        "state-id-another-scid",
        "invalidDid",
        lambda s: s.__setitem__(
            "id", basic("example.org").did.replace("example.org", "example.com")
        ),
    )
    state_case(
        "state-id-moves-not-portable",
        "invalidDid",
        lambda s: s.__setitem__("id", s["id"].replace("example.com", "example.org")),
    )
    state_case(
        "state-id-moves-portable",
        "unsupported",
        lambda s: s.__setitem__("id", s["id"].replace("example.com", "example.org")),
        "portability moves are not supported",
        portable=True,
    )
    log = basic()
    add(
        case(
            "log-of-another-domain",
            "invalidDid",
            "the DID names example.net; every state id names example.com",
            log.did.replace("example.com", "example.net"),
            log.bytes(),
        )
    )
    return cases


# -- suite logs ---------------------------------------------------------------

# (scenario/implementation, intent, note, which state id to resolve).
SUITE_LOGS = [
    ("basic-create/python", "ok", "", "first"),
    ("basic-create/ts", "ok", "", "first"),
    ("basic-update/rust", "ok", "", "first"),
    ("key-rotation/python", "ok", "", "first"),
    ("multi-update/java", "ok", "", "first"),
    ("multiple-update-keys/ts", "ok", "", "first"),
    ("pre-rotation/python", "ok", "", "first"),
    ("pre-rotation-consume/python", "ok", "", "first"),
    ("pre-rotation-consume/dart", "ok", "", "first"),
    ("services/java-eecc", "ok", "", "first"),
    ("idn-alabel-create/ts", "ok", "", "first"),
    ("portable/rust", "ok", "", "first"),
    ("deactivate/ts", "deactivated", "", "first"),
    ("portable-move/ts", "unsupported", "a move to example.org", "first"),
    ("witness-threshold/python", "unsupported", "", "first"),
    ("witness-update/rust", "unsupported", "", "first"),
    ("negative-did-key-body-fragment-mismatch/ts", "invalidDid", "suite: invalidProof", "first"),
    ("negative-wrong-cryptosuite/ts", "invalidDid", "suite: invalidProof", "first"),
    (
        "negative-unknown-method-version/ts",
        "unsupported",
        "suite: invalidDid; did:webvh:99.0 reads as another version",
        "first",
    ),
    ("negative-versiontime-future/ts", "invalidDid", "", "first"),
    ("negative-versiontime-non-monotonic/ts", "invalidDid", "", "first"),
    ("negative-pre-rotation-omit-updatekeys/ts", "invalidDid", "suite: invalidParameters", "first"),
    ("negative-portable-scid-swap/ts", "invalidDid", "", "first"),
    ("negative-scid-mismatch-genesis/ts", "invalidDid", "the DID itself does not parse", "first"),
    ("negative-duplicate-witness-ids/ts", "unsupported", "suite: invalidParameters", "first"),
    ("negative-zero-witness-threshold/ts", "unsupported", "suite: invalidParameters", "first"),
]


def suite_file(name: str) -> str:
    return os.path.join(HERE, "suite", name.replace("/", "--") + ".jsonl")


def suite_cases() -> List[Case]:
    cases = []
    for name, intent, note, _which in SUITE_LOGS:
        with open(suite_file(name), "rb") as f:
            body = f.read()
        first = json.loads(body.split(b"\n", 1)[0])
        cases.append(
            case(
                "suite-" + name.replace("/", "-"),
                intent,
                note,
                first["state"]["id"],
                body,
                source=f"didwebvh-test-suite@{SUITE_COMMIT[:7]} vectors/{name}/did.jsonl",
            )
        )
    return cases


# -- creating a DID -----------------------------------------------------------

# The log the docs use as their example: one entry made by
# did_webvh.create_log for the assertion key (seed 100), at T0, on example.com.
EXAMPLE_FILE = "example.jsonl"


def create_cases() -> List[Dict[str, Any]]:
    """Inputs for did_webvh.create_log: the same key, domain, path and time
    give the same DID and the same bytes in every language."""
    when = at(0)
    return [
        {
            "name": "example",
            "seed": ASSERTION_SEED,
            "domain": "example.com",
            "path": [],
            "now": when,
        },
        {
            "name": "port-and-path",
            "seed": ASSERTION_SEED,
            "domain": "example.com:8443",
            "path": ["dids", "issuer"],
            "now": when,
        },
        {
            "name": "path-escapes",
            "seed": 1,
            "domain": "Issuer.Example.com",
            "path": ["ana maria", "用户"],
            "now": at(1, 1),
        },
    ]


def run_create(c: Dict[str, Any]) -> Dict[str, Any]:
    """What did_webvh.create_log makes for a case: the DID, its log URL and
    the log (UTF-8 text). The log must verify, and the generator's own
    construction (replacing {SCID} in the JSON text) must give the same bytes
    when the domain is already in lower case."""
    from vouch import timefmt

    did, log_bytes = did_webvh.create_log(
        private_key(c["seed"]), c["domain"], c["path"], timefmt.parse_protocol_time(c["now"])
    )
    did_webvh.verify_did_webvh_log(did, log_bytes, now=NOW)
    if c["domain"] == "example.com" and not c["path"]:
        built = Log().create([c["seed"]], c["now"], genesis([c["seed"]], portable=False))
        if (built.did, built.bytes()) != (did, log_bytes):
            raise AssertionError(f"create case {c['name']}: create_log differs from the steps")
    return {"did": did, "url": did_webvh.did_webvh_to_url(did), "log": log_bytes.decode("utf-8")}


def example_log() -> bytes:
    return run_create(create_cases()[0])["log"].encode("utf-8")


# -- expected outcomes --------------------------------------------------------

_LIMIT_NAMES = {
    "maxBytes": "max_bytes",
    "maxEntries": "max_entries",
    "maxLineBytes": "max_line_bytes",
    "maxProofs": "max_proofs",
    "maxUpdateKeys": "max_update_keys",
    "maxNextKeyHashes": "max_next_key_hashes",
}


def run_case(c: Case) -> Dict[str, Any]:
    """What vouch.did.webvh answers for a case: the shape every port matches."""
    from vouch import timefmt

    log = c["log"].encode("utf-8") if "log" in c else base64.b64decode(c["log_b64"])
    options = c["options"]
    limits = None
    if "limits" in options:
        limits = did_webvh.WebvhLimits(**{_LIMIT_NAMES[k]: v for k, v in options["limits"].items()})
    try:
        result = did_webvh.verify_did_webvh_log(
            c["did"],
            log,
            now=timefmt.parse_protocol_time(c["now"]),
            version_id=options.get("versionId"),
            version_time=options.get("versionTime"),
            version_number=options.get("versionNumber"),
            seen_version_id=options.get("seenVersionId"),
            limits=limits,
        )
    except did_webvh.DIDWebVHError as e:
        return {"error": {"code": e.code, "text": e.text, "entry": e.entry}}
    return {
        "document": result.document.raw,
        "metadata": result.metadata,
        "versionNumber": result.version_number,
        "latestVersionId": result.latest_version_id,
    }


def build() -> Dict[str, Any]:
    parse = []
    for name, did, intent, note in parse_cases():
        expected = _parse_expected(did)
        got = expected["error"]["code"] if "error" in expected else "ok"
        if got != intent:
            raise AssertionError(f"parse case {name}: intent {intent}, got {got}: {expected}")
        parse.append(
            {"name": name, "intent": intent, "note": note, "did": did, "expected": expected}
        )
    logs = []
    for c in own_cases() + suite_cases():
        expected = run_case(c)
        got = expected["error"]["code"] if "error" in expected else "ok"
        if got != c["intent"]:
            raise AssertionError(f"log case {c['name']}: intent {c['intent']}, got {expected}")
        c["expected"] = expected
        logs.append(c)
    create = []
    for c in create_cases():
        create.append(dict(c, expected=run_create(c)))
    for group in (parse, logs, create):
        names = [c["name"] for c in group]
        if len(set(names)) != len(names):
            raise AssertionError("two cases share a name")
    return {
        "description": (
            "did:webvh v1.0 resolution (vouch.did.webvh). `parse`: run parse_did_webvh and "
            "did_webvh_to_url on `did`; `expected` holds the parts and URL, or the error code "
            "and text. `logs`: run verify_did_webvh_log(did, log bytes, now, options); the log "
            "bytes are `log` encoded as UTF-8, or `log_b64` decoded. `expected` holds the "
            "resolved document (the selected state, as JSON), metadata, versionNumber and "
            "latestVersionId, or the error code, text and entry (1-based, or null). Options: "
            "versionId, versionTime, versionNumber, seenVersionId, limits (maxBytes, "
            "maxEntries, maxLineBytes, maxProofs, maxUpdateKeys, maxNextKeyHashes; the rest "
            "stay at their defaults). `intent` is the code each case was written to end with. "
            "`create`: run create_log(Ed25519 key of `seed`, domain, path, now); `expected` "
            "holds the DID, its log URL and the log, byte for byte."
        ),
        "module": "vouch.did.webvh",
        "spec_reference": "did:webvh v1.0 (DIF), https://identity.foundation/didwebvh/v1.0/",
        "version": "1.0",
        "pinned": {"now": NOW_TEXT, "seeds": "Ed25519 seed n = n as 32 big-endian bytes"},
        "defaults": {
            "maxBytes": 1024 * 1024,
            "maxEntries": 1000,
            "maxLineBytes": 128 * 1024,
            "maxProofs": 4,
            "maxUpdateKeys": 32,
            "maxNextKeyHashes": 32,
            "maxDepth": did_webvh.MAX_LOG_DEPTH,
            "maxFutureSeconds": did_webvh.MAX_FUTURE_SECONDS,
        },
        "parse": parse,
        "logs": logs,
        "create": create,
    }


def render() -> str:
    return json.dumps(build(), indent=2, ensure_ascii=True) + "\n"


def main() -> None:
    with open(os.path.join(HERE, "vector.json"), "w", encoding="utf-8") as f:
        f.write(render())
    with open(os.path.join(HERE, EXAMPLE_FILE), "wb") as f:
        f.write(example_log())


if __name__ == "__main__":
    main()
