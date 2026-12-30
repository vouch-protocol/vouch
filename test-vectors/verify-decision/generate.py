"""
Generate the verify-decision vector (test-vectors/verify-decision/vector.json).

Each case is one verification request, in the JSON shape the Rust core's
decision function reads (core/vouch-core/src/decision.rs), and the verdict the
Python reference gives for it: ``vouch.verifier.Verifier.verify`` (or a
``Verifier`` object, for the cases that use its trusted keys), with every DID
document and status list served from the request instead of the network, and
replay tracking left to the host.

The verdict is ``{"valid", "reason", "passport", "replay"}``, or
``{"error": "missing_mldsa_key"}`` where the reference raises
MissingMLDSAKeyError, or ``{"error": "invalid_request"}`` where it raises on
a setting (a trusted root that is not a DID or domain, for example).

The verdicts follow the 4.0 rules: the earlier composite post-quantum proof
(hybrid-eddsa-mldsa44-jcs-2026) is refused like any unsupported cryptosuite.
The post-quantum profile is a proof set of separate proofs: one
eddsa-jcs-2022 proof with an mldsa44-jcs-2024 proof, an slhdsa128-jcs-2024
proof, or both. The composite credentials in the cases carry valid
signatures; they are built by test-vectors/hybrid-eddsa-mldsa44/composite.py,
since no SDK builds that proof.

``replay`` is the key and keep-until the host's replay
store uses, and whether the credential is single use.

Run from the repository root:

    PYTHONPATH=. python test-vectors/verify-decision/generate.py

``decide`` below is also what tests/test_verify_decision_vector.py runs, so the
reference is checked against the stored vector on every test run.
"""

import base64
import copy
import functools
import importlib.util
import json
import os
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

OUT = Path(__file__).resolve().parent / "vector.json"

NOW = "2026-05-01T12:00:00Z"
START = "2026-05-01T11:59:00Z"


# ---------------------------------------------------------------------------
# The reference, with fetched data served from the request
# ---------------------------------------------------------------------------


def _passport(p: Any) -> Optional[Dict[str, Any]]:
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
    }


def _composite_builder():
    """The composite proof builder for refusal cases (no SDK builds it)."""
    path = Path(__file__).resolve().parents[1] / "hybrid-eddsa-mldsa44" / "composite.py"
    spec = importlib.util.spec_from_file_location("vouch_composite_refusal", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_composite_proof


def decide(request: Dict[str, Any]) -> Dict[str, Any]:
    """The reference's verdict for one decision request."""
    from vouch import verifier, timefmt
    from vouch.did import web as did_web

    req = copy.deepcopy(request)
    docs = req.get("documents") or {}
    lists = req.get("statusLists") or {}
    resolved = req.get("resolvedKeys")
    ml_keys = req.get("mldsaKeys")
    now = timefmt.parse_protocol_time(req["now"])
    skew = req.get("clockSkewSeconds", 30)
    window = req.get("maxReplayWindowSeconds", verifier.DEFAULT_MAX_REPLAY_WINDOW_SECONDS)

    logs = req.get("didLogs") or {}

    def fetch_document(did, timeout, record=None, fetcher=None):
        from vouch.did import webvh as did_webvh

        if did in logs:
            log = logs[did].encode("utf-8")
            return did_webvh._resolve_for_verifier(
                did, timeout=timeout, record=None, fetch=lambda url: log
            ).document
        return did_web.DIDDocument.from_json(copy.deepcopy(docs[did]))

    def status_fetch(url):
        return copy.deepcopy(lists[url])

    def ml_resolver(did):
        return ml_keys.get(did)

    def key_resolver(did):
        return resolved.get(did)

    try:
        with mock.patch.object(verifier, "_fetch_document", fetch_document):
            if "trustedKeys" in req or "requireTrustedIssuer" in req:
                v = verifier.Verifier(
                    trusted_root=req.get("trustedKeys"),
                    clock_skew_seconds=skew,
                    replay_store=False,
                    check_status=req.get("checkStatus", True),
                    status_fetch=status_fetch,
                    require_post_quantum=req.get("requirePostQuantum", True),
                    max_replay_window=window,
                    require_trusted_issuer=req.get("requireTrustedIssuer", False),
                    require_suites=req.get("requireSuites"),
                )
                # The object's own path, which also takes a key handed over.
                outcome = v._check(
                    req["credential"],
                    public_key=req.get("publicKey"),
                    key_resolver=key_resolver if resolved is not None else None,
                    trusted_root=req.get("trustedRoot"),
                    mldsa_public_key=req.get("mldsaPublicKey"),
                    slhdsa128_public_key=req.get("slhdsa128PublicKey"),
                    now=now,
                    expected_resource=req.get("expectedResource"),
                    max_depth=req.get("maxDepth"),
                    # The vector is the core's decision; the did:key pin
                    # rule is the host's, tested on its own.
                    require_pinned_did_key=False,
                )
            else:
                outcome = verifier.Verifier.verify(
                    req["credential"],
                    public_key=req.get("publicKey"),
                    clock_skew_seconds=skew,
                    key_resolver=key_resolver if resolved is not None else None,
                    trusted_root=req.get("trustedRoot"),
                    now=now,
                    mldsa_public_key=req.get("mldsaPublicKey"),
                    allow_did_resolution=True,
                    require_post_quantum=req.get("requirePostQuantum", True),
                    expected_resource=req.get("expectedResource"),
                    check_status=req.get("checkStatus", True),
                    status_fetch=status_fetch,
                    replay_store=False,
                    max_depth=req.get("maxDepth"),
                    mldsa_key_resolver=ml_resolver if ml_keys is not None else None,
                    max_replay_window=window,
                    require_pinned_did_key=False,
                    slhdsa128_public_key=req.get("slhdsa128PublicKey"),
                    require_suites=req.get("requireSuites"),
                )
    except verifier.MissingMLDSAKeyError:
        return {"error": "missing_mldsa_key"}
    except (ValueError, TypeError):
        return {"error": "invalid_request"}
    replay = None
    if outcome.valid:
        cred = req["credential"]
        if isinstance(cred, str):
            cred = json.loads(cred)
        key, expires_at = verifier.replay_identity(cred, skew, now)
        replay = {
            "key": key,
            "expiresAt": expires_at,
            "singleUse": not verifier.replay_window_too_long(cred, window),
        }
    return {
        "valid": outcome.valid,
        "reason": outcome.reason,
        # For a host's log: which proof a grant or a status list was refused
        # over, or whether the signature of a credential refused for its time
        # window holds.
        **({"cause": outcome.cause} if outcome.cause else {}),
        # The signed time, only when that signature holds.
        **({"windowTime": outcome.window_time} if outcome.window_time else {}),
        "passport": _passport(outcome.passport),
        "replay": replay,
    }


# ---------------------------------------------------------------------------
# Building the cases
# ---------------------------------------------------------------------------


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class FrozenDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime(2026, 5, 1, 11, 59, 0, tzinfo=timezone.utc)


@contextmanager
def frozen_clock():
    from vouch.crypto import data_integrity, data_integrity_hybrid
    from vouch import credential as vc

    with (
        mock.patch.object(data_integrity, "datetime", FrozenDatetime),
        mock.patch.object(data_integrity_hybrid, "datetime", FrozenDatetime),
        mock.patch.object(vc, "datetime", FrozenDatetime),
    ):
        yield


class Party:
    def __init__(self, seed_byte: int, did: Optional[str] = None, ml=None, slh=None):
        from vouch.crypto import multikey

        self.seed = bytes([seed_byte]) * 32
        self.priv = Ed25519PrivateKey.from_private_bytes(self.seed)
        self.pub = self.priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.multikey = multikey.encode_ed25519_public(self.pub)
        self.did = did or f"did:key:{self.multikey}"
        self.ml = ml  # (public, secret) or None
        self.slh = slh  # (public, secret) or None
        self.jwk_private = json.dumps(
            {"kty": "OKP", "crv": "Ed25519", "d": _b64u(self.seed), "x": _b64u(self.pub)}
        )
        self.jwk_public = json.dumps({"kty": "OKP", "crv": "Ed25519", "x": _b64u(self.pub)})

    @property
    def vm(self) -> str:
        from vouch.crypto import data_integrity

        return data_integrity.signer_verification_method(self.did)

    def signer(self):
        from vouch.signer import Signer

        return Signer(
            private_key=self.jwk_private,
            did=self.did,
            mldsa_keypair=self.ml,
            slhdsa128_keypair=self.slh,
        )

    def document(self, with_ml: bool = True, with_slh: bool = True) -> Dict[str, Any]:
        from vouch.crypto import multikey

        methods = [
            {
                "id": f"{self.did}#key-1",
                "type": "Multikey",
                "controller": self.did,
                "publicKeyMultibase": self.multikey,
            }
        ]
        assertion = [f"{self.did}#key-1"]
        if self.ml and with_ml:
            methods.append(
                {
                    "id": f"{self.did}#key-2",
                    "type": "Multikey",
                    "controller": self.did,
                    "publicKeyMultibase": multikey.encode_mldsa_public(self.ml[0]),
                }
            )
            assertion.append(f"{self.did}#key-2")
        if self.slh and with_slh:
            methods.append(
                {
                    "id": f"{self.did}#key-3",
                    "type": "Multikey",
                    "controller": self.did,
                    "publicKeyMultibase": multikey.encode_slhdsa128_public(self.slh[0]),
                }
            )
            assertion.append(f"{self.did}#key-3")
        return {
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": self.did,
            "verificationMethod": methods,
            "assertionMethod": assertion,
        }

    def ml_multikey(self) -> str:
        from vouch.crypto import multikey

        return multikey.encode_mldsa_public(self.ml[0])

    def slh_multikey(self) -> str:
        from vouch.crypto import multikey

        return multikey.encode_slhdsa128_public(self.slh[0])


def _start(offset_seconds: int = 0) -> datetime:
    return datetime(2026, 5, 1, 11, 59, 0, tzinfo=timezone.utc) + timedelta(seconds=offset_seconds)


INTENT = {
    "action": "read",
    "target": "did:web:files.example",
    "resource": "https://files.example/q3",
}


def sign(party: Party, intent=None, *, hybrid=False, offset=0, seconds=300, **kw) -> Dict[str, Any]:
    with frozen_clock():
        s = party.signer()
        fn = s.sign_post_quantum if hybrid else functools.partial(s.sign, post_quantum=False)
        return fn(
            dict(intent or INTENT),
            valid_from=_start(offset),
            valid_seconds=seconds,
            credential_id=kw.pop("credential_id", "urn:uuid:00000000-0000-4000-8000-000000000001"),
            **kw,
        )


def resign(party: Party, cred: Dict[str, Any]) -> Dict[str, Any]:
    """Sign an edited credential again with one eddsa-jcs-2022 proof."""
    from vouch.crypto import data_integrity

    unsigned = {k: v for k, v in cred.items() if k != "proof"}
    unsigned["proof"] = data_integrity.build_proof(unsigned, party.priv, party.vm, created=_start())
    return unsigned


def with_proof(cred: Dict[str, Any], **changes) -> Dict[str, Any]:
    out = copy.deepcopy(cred)
    for k, v in changes.items():
        if v is None:
            out["proof"].pop(k, None)
        else:
            out["proof"][k] = v
    return out


def b58(raw: bytes) -> str:
    from vouch.crypto.data_integrity import _b58encode

    return "z" + _b58encode(raw)


def build_cases():
    import importlib

    from vouch.crypto import data_integrity, data_integrity_hybrid
    from vouch.status import list as status_list
    from vouch import credential as vc

    grant_chain = importlib.import_module("vouch.delegation.grants")

    ml_agent = data_integrity_hybrid.generate_mldsa_keypair()
    ml_web = data_integrity_hybrid.generate_mldsa_keypair()

    agent = Party(1, ml=ml_agent)
    root = Party(2)
    mid = Party(3)
    other = Party(5)
    web = Party(4, did="did:web:agent.example")
    pq_web = Party(6, did="did:web:pq.example", ml=ml_web)
    grantor = Party(7, did="did:web:grantor.example")
    # The same keys as root and other, plus an ML-DSA key, so their status
    # lists carry a post-quantum proof set. Only their status lists are signed
    # with these; their grants stay Ed25519.
    root_lists = Party(2, ml=data_integrity_hybrid.generate_mldsa_keypair())
    other_lists = Party(5, ml=data_integrity_hybrid.generate_mldsa_keypair())

    cases = []

    def add(name, credential, **request):
        req = {"credential": credential, "now": NOW}
        req.update(request)
        # The cases are about other rules, so each says whether it asks for
        # the post-quantum proof (the verifier's default is to ask).
        req.setdefault("requirePostQuantum", False)
        cases.append({"name": name, "request": req})

    good = sign(agent)
    add("valid did:key credential, key from the DID", good)
    add("valid with the issuer's key handed over", good, publicKey=agent.multikey)
    add("valid with the issuer's key as a JWK", good, publicKey=json.loads(agent.jwk_public))
    add("key handed over is another did:key's key", good, publicKey=other.multikey)
    add("key handed over is not a key", good, publicKey="zNotAKey")
    add("credential is not a JSON object", "[1, 2]")
    add("skew of zero", good, clockSkewSeconds=0)

    tampered = copy.deepcopy(good)
    tampered["credentialSubject"]["intent"]["resource"] = "https://files.example/q4"
    add("tampered intent", tampered)
    add("expired", good, now="2026-05-01T12:05:31Z")
    add("expired within the skew", good, now="2026-05-01T12:04:29Z")
    add("not yet valid", good, now="2026-05-01T11:58:00Z")

    def edited(change, party=agent):
        c = copy.deepcopy(good)
        change(c)
        return resign(party, c)

    add("inverted window", edited(lambda c: c.update(validUntil="2026-05-01T11:00:00Z")))
    add("malformed validFrom", edited(lambda c: c.update(validFrom="yesterday")))
    add("missing validUntil", edited(lambda c: c.pop("validUntil")))
    add("context not VC 2.0 first", edited(lambda c: c.update({"@context": ["https://x"]})))
    add("type missing VouchCredential", edited(lambda c: c.update(type=["VerifiableCredential"])))
    add("issuer not a DID", edited(lambda c: c.update(issuer="agent.example")))
    add("credentialSubject not an object", edited(lambda c: c.update(credentialSubject=[])))
    add(
        "vouchVersion unsupported",
        edited(lambda c: c["credentialSubject"].update(vouchVersion="2.0")),
    )
    add("intent not an object", edited(lambda c: c["credentialSubject"].update(intent="read")))
    add(
        "resource empty",
        edited(lambda c: c["credentialSubject"]["intent"].update(resource="")),
    )
    add("expected resource differs", good, expectedResource="https://files.example/other")
    add("expected resource matches", good, expectedResource=INTENT["resource"])
    add(
        "parentGrantDigest null is malformed",
        edited(lambda c: c["credentialSubject"].update(parentGrantDigest=None)),
    )
    add(
        "delegationChain not a list",
        edited(lambda c: c["credentialSubject"].update(delegationChain={})),
    )

    # Proofs.
    no_proof = {k: v for k, v in good.items() if k != "proof"}
    add("no proof", no_proof)
    add("proof is text", dict(no_proof, proof="zSig"))
    add("proof type wrong", with_proof(good, type="Ed25519Signature2020"))
    add("unsupported cryptosuite", with_proof(good, cryptosuite="ecdsa-jcs-2019"))
    add("proof purpose authentication", with_proof(good, proofPurpose="authentication"))
    add("verificationMethod of another DID", with_proof(good, verificationMethod=root.vm))
    add("empty proofValue", with_proof(good, proofValue=""))
    add("created not a time", with_proof(good, created="soon"))
    add("expires not a time", with_proof(good, expires=5))
    add("proof expired", with_proof(good, expires="2026-05-01T11:59:10Z"))
    add("ML-DSA-44 proof alone", with_proof(good, cryptosuite="mldsa44-jcs-2024"))
    add("proofValue not base58btc", with_proof(good, proofValue="u" + "A" * 86))
    add("proofValue wrong length", with_proof(good, proofValue=b58(b"\x01" * 63)))
    add(
        "proofValue R of small order",
        with_proof(good, proofValue=b58(b"\x01" + b"\x00" * 31 + b"\x01" * 32)),
    )
    good_sig = data_integrity.decode_proof_value(good["proof"]["proofValue"])
    add("proofValue S not below L", with_proof(good, proofValue=b58(good_sig[:32] + b"\xff" * 32)))
    add("proof @context differs", with_proof(good, **{"@context": ["https://other.example"]}))
    add("proof @context equal", with_proof(good, **{"@context": good["@context"]}))

    # did:key key names: the key value as the fragment (what a signer writes),
    # or the earlier #key-1. Any other fragment, or none, is refused.
    def named(vm, party=agent, cred=None, drop_context=False):
        unsigned = {k: v for k, v in (cred or good).items() if k != "proof"}
        proof = data_integrity.build_proof(unsigned, party.priv, vm, created=_start())
        if drop_context:
            proof.pop("@context", None)
        return dict(unsigned, proof=proof)

    add("did:key proof names its key by its value", named(f"{agent.did}#{agent.multikey}"))
    add("did:key proof names #key-1", named(f"{agent.did}#key-1"))
    add(
        "did:key credential in the earlier form (#key-1, no proof @context)",
        named(f"{agent.did}#key-1", drop_context=True),
    )
    add("did:key proof names another key's value", named(f"{agent.did}#{other.multikey}"))
    add("did:key proof names an unknown label", named(f"{agent.did}#primary"))
    add("did:key proof names the post-quantum slot", named(f"{agent.did}#key-2"))
    add("did:key proof names no fragment", named(agent.did))

    # Proof @context: a signer copies the document's @context into the proof.
    # A proof without one verifies as before; a proof @context the document's
    # does not start with is refused; one the document's starts with, signed
    # over it, verifies.
    assert good["proof"]["@context"] == good["@context"]
    add("proof without @context", with_proof(good, **{"@context": None}))
    add(
        "proof @context out of order",
        with_proof(good, **{"@context": list(reversed(good["@context"]))}),
    )
    add(
        "proof @context longer than the document's",
        with_proof(good, **{"@context": good["@context"] + ["https://other.example"]}),
    )
    add("proof @context is text", with_proof(good, **{"@context": good["@context"][0]}))

    def prefix_signed(cred, party=agent):
        unsigned = {k: v for k, v in cred.items() if k != "proof"}
        proof = {k: v for k, v in cred["proof"].items() if k != "proofValue"}
        proof["@context"] = cred["@context"][:1]
        signature = party.priv.sign(data_integrity.hash_data(unsigned, proof))
        proof["proofValue"] = b58(signature)
        return dict(unsigned, proof=proof)

    prefixed = prefix_signed(good)
    add("proof @context the document's starts with, signed over it", prefixed)
    add(
        "proof @context the document's starts with, signature over the full context",
        with_proof(good, **{"@context": good["@context"][:1]}),
    )
    add(
        "allowed issuer refused",
        good,
        trustedKeys={root.did: root.jwk_public},
        requireTrustedIssuer=True,
    )
    add(
        "allowed issuer accepted",
        good,
        trustedKeys={agent.did: agent.jwk_public},
        requireTrustedIssuer=True,
    )
    add(
        "trusted key for a did:key that is another key",
        good,
        trustedKeys={agent.did: other.jwk_public},
    )

    # did:web issuers, keys from their documents.
    web_cred = sign(web)
    add("did:web issuer, key from its document", web_cred, documents={web.did: web.document()})
    add("did:web issuer, no document", web_cred)
    doc_bad_id = dict(web.document(), id="did:web:someone.example")
    add("did:web document of another DID", web_cred, documents={web.did: doc_bad_id})
    # Handing over the issuer's key does not make up for a document that
    # names another DID; a document that is not at hand changes nothing.
    doc_no_id = {k: v for k, v in web.document().items() if k != "id"}
    for what, documents in (
        ("a document of another DID", {web.did: doc_bad_id}),
        ("a document with no id", {web.did: doc_no_id}),
        ("a document whose id is not text", {web.did: dict(web.document(), id=[web.did])}),
        ("no document", {}),
    ):
        add(
            f"did:web issuer, its key handed over, {what}",
            web_cred,
            publicKey=web.multikey,
            documents=documents,
        )
    doc_no_assert = dict(web.document(), assertionMethod=[])
    add("did:web key not listed for assertions", web_cred, documents={web.did: doc_no_assert})
    add("did:web issuer, resolver answers", web_cred, resolvedKeys={web.did: web.multikey})
    add(
        "did:web issuer, resolver answers an unusable key",
        web_cred,
        resolvedKeys={web.did: "z111"},
        documents={web.did: web.document()},
    )
    add(
        "did:web issuer, resolver answers nothing",
        web_cred,
        resolvedKeys={web.did: None},
        documents={web.did: web.document()},
    )

    # Post-quantum.
    pq_single = sign(pq_web)
    pq_dual = sign(pq_web, hybrid=True)
    add(
        "document publishes ML-DSA-44, single proof",
        pq_single,
        documents={pq_web.did: pq_web.document()},
    )
    add(
        "document publishes ML-DSA-44, proof set",
        pq_dual,
        documents={pq_web.did: pq_web.document()},
    )
    add(
        "proof set, document without ML-DSA-44 key",
        pq_dual,
        documents={pq_web.did: pq_web.document(with_ml=False)},
    )
    add("require post-quantum, single proof", good, requirePostQuantum=True)
    add("ML-DSA-44 key handed over, single proof", good, mldsaPublicKey=agent.ml_multikey())
    dual = sign(agent, hybrid=True)
    add(
        "did:key proof set, ML-DSA-44 key from the resolver",
        dual,
        mldsaKeys={agent.did: agent.ml_multikey()},
    )
    add("did:key proof set, no ML-DSA-44 key", dual)
    add(
        "did:key proof set, Ed25519 key handed over and no ML-DSA-44 key",
        dual,
        publicKey=agent.multikey,
    )
    add(
        "did:key proof set, both keys handed over",
        dual,
        publicKey=agent.multikey,
        mldsaPublicKey=agent.ml_multikey(),
    )
    add(
        "ML-DSA-44 key handed over is not one",
        dual,
        publicKey=agent.multikey,
        mldsaPublicKey=agent.multikey,
    )
    add(
        "proof set, ML-DSA-44 key of someone else",
        dual,
        mldsaKeys={agent.did: pq_web.ml_multikey()},
    )
    assert all(p["@context"] == dual["@context"] for p in dual["proof"])
    dual_no_ctx = copy.deepcopy(dual)
    for member in dual_no_ctx["proof"]:
        member.pop("@context")
    add(
        "did:key proof set without proof @context",
        dual_no_ctx,
        mldsaKeys={agent.did: agent.ml_multikey()},
    )
    for index, suite in ((0, "Ed25519"), (1, "ML-DSA-44")):
        changed = copy.deepcopy(dual)
        changed["proof"][index]["@context"] = ["https://other.example"]
        add(
            f"did:key proof set, {suite} proof @context tampered",
            changed,
            mldsaKeys={agent.did: agent.ml_multikey()},
        )
    dual_tampered = copy.deepcopy(dual)
    dual_tampered["credentialSubject"]["intent"]["action"] = "write"
    add("proof set, tampered", dual_tampered, mldsaKeys={agent.did: agent.ml_multikey()})
    dual_bad_ml = copy.deepcopy(dual)
    dual_bad_ml["proof"][1]["proofValue"] = "u" + "A" * 10
    add(
        "proof set, ML-DSA-44 proofValue malformed",
        dual_bad_ml,
        mldsaKeys={agent.did: agent.ml_multikey()},
    )
    dual_three = copy.deepcopy(dual)
    dual_three["proof"].append(copy.deepcopy(dual["proof"][0]))
    add("proof set of three", dual_three, mldsaKeys={agent.did: agent.ml_multikey()})

    with frozen_clock():
        unsigned = {k: v for k, v in good.items() if k != "proof"}
        composite = dict(unsigned)
        composite["proof"] = _composite_builder()(
            unsigned,
            ed25519_private_key=agent.priv,
            mldsa_secret_key=agent.ml[1],
            verification_method=agent.vm,
            created=_start(),
        )
    add("composite proof", composite, mldsaKeys={agent.did: agent.ml_multikey()})
    add("composite proof, no ML-DSA-44 key", composite)

    # Delegation chains.
    grant_intent = dict(INTENT, resource="https://files.example/", delegatee=agent.did)
    grant = sign(root, grant_intent, seconds=3600, offset=-60)
    chained = sign(agent, parent_credential=grant)
    add("chain from a trusted root", chained, trustedRoot=[root.did])
    # A sub-grant names its parent grant by digest. The digest is not looked
    # up, so from a non-root with roots named it is refused for having no
    # chain, as any credential without one is.
    add(
        "parentGrantDigest from a non-root, roots named, no chain",
        resign(
            other,
            dict(
                copy.deepcopy(good),
                issuer=other.did,
                credentialSubject=dict(
                    copy.deepcopy(good["credentialSubject"]),
                    id=other.did,
                    parentGrantDigest="sha256:" + "0" * 64,
                ),
            ),
        ),
        trustedRoot=[root.did],
    )
    # requireSuites covers every grant, and a post-quantum key the resolver
    # knows for a grant issuer makes that proof required on its grants.
    pq_chained = sign(agent, parent_credential=grant, hybrid=True)
    add(
        "requireSuites refuses a classical grant",
        pq_chained,
        trustedRoot=[root.did],
        mldsaKeys={agent.did: agent.ml_multikey()},
        requireSuites=["mldsa44-jcs-2024"],
    )
    add(
        "a resolver's ML-DSA-44 key for the grant issuer requires its proof",
        pq_chained,
        trustedRoot=[root.did],
        mldsaKeys={agent.did: agent.ml_multikey(), root.did: pq_web.ml_multikey()},
    )
    add("chain with no trusted roots", chained)
    add("chain from a root not listed", chained, trustedRoot=[mid.did])
    add("chain over the depth budget", chained, trustedRoot=[root.did], maxDepth=0)
    add("chain within the depth budget", chained, trustedRoot=[root.did], maxDepth=1)
    bad_link = copy.deepcopy(chained)
    bad_link["credentialSubject"]["delegationChain"][0]["subject"] = mid.did
    add("chain link subject is not the issuer", bad_link, trustedRoot=[root.did])
    bad_grant = copy.deepcopy(chained)
    bad_grant["credentialSubject"]["delegationChain"][0]["parentCredential"]["credentialSubject"][
        "intent"
    ]["action"] = "write"
    add("chain grant tampered, outer signature stale", bad_grant, trustedRoot=[root.did])
    add("chain grant tampered", resign(agent, bad_grant), trustedRoot=[root.did])
    no_grant = copy.deepcopy(chained)
    del no_grant["credentialSubject"]["delegationChain"][0]["parentCredential"]
    add("chain link without its grant", resign(agent, no_grant), trustedRoot=[root.did])
    bad_bound = copy.deepcopy(chained)
    bad_bound["credentialSubject"]["delegationChain"][0]["parentProofValue"] = "zNotTheGrant"
    add("chain link bound to another grant", resign(agent, bad_bound), trustedRoot=[root.did])

    web_grant = sign(grantor, grant_intent, seconds=3600, offset=-60)
    web_chained = sign(agent, parent_credential=web_grant)
    add("chain from a did:web root, no document", web_chained, trustedRoot=[grantor.did])
    add(
        "chain from a did:web root, key from its document",
        web_chained,
        trustedRoot=[grantor.did],
        documents={grantor.did: grantor.document()},
    )
    add(
        "chain from a did:web root, written as a domain",
        web_chained,
        trustedRoot=["grantor.example"],
        documents={grantor.did: grantor.document()},
    )
    add(
        "chain from a did:web root, key in the trusted roots map",
        web_chained,
        trustedRoot={grantor.did: grantor.multikey},
    )
    add(
        "chain from a did:web root, resolver answers",
        web_chained,
        trustedRoot=[grantor.did],
        resolvedKeys={grantor.did: grantor.multikey},
    )
    add(
        "chain from a did:web root, resolver answers an unusable key",
        web_chained,
        trustedRoot=[grantor.did],
        resolvedKeys={grantor.did: "zBad"},
        documents={grantor.did: grantor.document()},
    )
    add(
        "chain from a did:web root, resolver answers another key",
        web_chained,
        trustedRoot=[grantor.did],
        resolvedKeys={grantor.did: other.multikey},
    )

    # A child broader than its grant, built by hand (the signer refuses it).
    broad_intent = dict(INTENT, resource="https://other.example/x")
    links = grant_chain.check_grant_chain([grant], broad_intent)
    with frozen_clock():
        broad = vc.build_vouch_credential(
            agent.did,
            broad_intent,
            valid_seconds=300,
            delegation_chain=links,
            credential_id="urn:uuid:00000000-0000-4000-8000-000000000002",
            valid_from=_start(),
        )
    broad = resign(agent, broad)
    add("chain child broader than its grant", broad, trustedRoot=[root.did])

    # A grant that has expired, under a child signed by hand.
    short = sign(root, grant_intent, seconds=60, offset=-600)
    with frozen_clock():
        late = vc.build_vouch_credential(
            agent.did,
            dict(INTENT),
            valid_seconds=300,
            delegation_chain=grant_chain.check_grant_chain([short], dict(INTENT)),
            credential_id="urn:uuid:00000000-0000-4000-8000-000000000003",
            valid_from=_start(),
        )
    add("chain grant expired", resign(agent, late), trustedRoot=[root.did])

    # did:webvh: the issuer's and a root's keys from their verified logs.
    from vouch.did import webvh as did_webvh

    vh_issuer = Party(8)
    vh_did, vh_log = did_webvh.create_log(vh_issuer.priv, "issuer.example", now=_start(-86400))
    vh_issuer.did = vh_did
    vh_cred = sign(vh_issuer)
    add("did:webvh issuer, key from its log", vh_cred, didLogs={vh_did: vh_log.decode()})
    add("did:webvh issuer, no log", vh_cred)
    vh_root = Party(9)
    vr_did, vr_log = did_webvh.create_log(vh_root.priv, "root.example", now=_start(-86400))
    vh_root.did = vr_did
    vh_grant = sign(vh_root, grant_intent, seconds=3600, offset=-60)
    add(
        "chain from a did:webvh root, key from its log",
        sign(agent, parent_credential=vh_grant),
        trustedRoot=[vr_did],
        didLogs={vr_did: vr_log.decode()},
    )

    # Two grants: root to mid, mid to agent.
    g1 = sign(root, dict(grant_intent, delegatee=mid.did), seconds=3600, offset=-60)
    g2 = sign(
        mid,
        dict(grant_intent, resource="https://files.example/q3", delegatee=agent.did),
        parent_credential=g1,
        seconds=1800,
        offset=-30,
    )
    two = sign(agent, parent_credential=grant_chain.grant_chain(g1, g2))
    add("two-grant chain", two, trustedRoot=[root.did])
    add("two-grant chain, mid is not a root", two, trustedRoot=[mid.did])
    add("sub-grant on its own", g2)

    # Status.
    url = "https://agent.example/status/1"
    lst = status_list.StatusList(status_list_id=url)
    revoked_list = status_list.StatusList(status_list_id=url)
    revoked_list.revoke(7)
    suspended = status_list.StatusList(status_list_id=url, status_purpose="suspension")
    suspended.revoke(7)
    entry = status_list.build_status_list_entry(status_list_credential=url, status_list_index=7)
    sus_entry = status_list.build_status_list_entry(
        status_list_credential=url, status_list_index=7, status_purpose="suspension"
    )
    with frozen_clock():
        signed_active = agent.signer().sign_status_list(
            lst, valid_from=_start(-3600), post_quantum=True
        )
        signed_revoked = agent.signer().sign_status_list(
            revoked_list, valid_from=_start(-3600), post_quantum=True
        )
        signed_suspended = agent.signer().sign_status_list(
            suspended, valid_from=_start(-3600), post_quantum=True
        )
        signed_by_other = other_lists.signer().sign_status_list(
            lst, valid_from=_start(-3600), post_quantum=True
        )
    with_status = sign(agent, credential_status=entry)
    add("status active", with_status, statusLists={url: signed_active})
    add("status revoked", with_status, statusLists={url: signed_revoked})
    add(
        "status revoked, status not checked",
        with_status,
        statusLists={url: signed_revoked},
        checkStatus=False,
    )
    add("status list not fetched", with_status)
    add("status list signed by someone else", with_status, statusLists={url: signed_by_other})
    add(
        "status suspended",
        sign(agent, credential_status=sus_entry),
        statusLists={url: signed_suspended},
    )
    add(
        "status active, key handed over",
        with_status,
        statusLists={url: signed_active},
        publicKey=agent.multikey,
    )
    # A status list signed with Ed25519 alone does not decide revocation for
    # an issuer whose post-quantum key is known (here, from a lookup).
    with frozen_clock():
        classical_active = agent.signer().sign_status_list(
            lst, valid_from=_start(-3600), post_quantum=False
        )
    add(
        "a classical status list for an issuer whose ML-DSA-44 key a lookup answers",
        sign(agent, hybrid=True, credential_status=entry),
        statusLists={url: classical_active},
        mldsaKeys={agent.did: agent.ml_multikey()},
    )
    # A handed-over Ed25519 key keeps what the lookups require; an answer that
    # is not a key keeps the requirement and checks nothing.
    add(
        "a lookup's ML-DSA-44 key stays required with the Ed25519 key handed over",
        good,
        publicKey=agent.multikey,
        mldsaKeys={agent.did: agent.ml_multikey()},
    )
    add(
        "a lookup's unusable ML-DSA-44 answer refuses",
        good,
        mldsaKeys={agent.did: "unusable"},
    )
    # A whole number outside the 64-bit range has no exact reading.
    big_text = json.dumps(sign(agent, dict(INTENT, amount=1)), separators=(",", ":")).replace(
        '"amount":1', '"amount":18446744073709551616'
    )
    add("a whole number outside the 64-bit range", big_text)
    rurl = "https://root.example/status/1"
    with frozen_clock():
        root_list_c = root_lists.signer().sign_status_list(
            status_list.StatusList(status_list_id=rurl),
            valid_from=_start(-3600),
            post_quantum=True,
        )
        revoked_root = status_list.StatusList(status_list_id=rurl)
        revoked_root.revoke(3)
        root_list_revoked = root_lists.signer().sign_status_list(
            revoked_root, valid_from=_start(-3600), post_quantum=True
        )
    grant_with_status = sign(
        root_lists,
        grant_intent,
        hybrid=True,
        seconds=3600,
        offset=-60,
        credential_status=status_list.build_status_list_entry(
            status_list_credential=rurl, status_list_index=3
        ),
    )
    chained_status = sign(agent, parent_credential=grant_with_status)
    root_pq = {root.did: root_lists.ml_multikey()}
    add(
        "grant status active",
        chained_status,
        trustedRoot=[root.did],
        statusLists={rurl: root_list_c},
        mldsaKeys=root_pq,
    )
    add(
        "grant revoked",
        chained_status,
        trustedRoot=[root.did],
        statusLists={rurl: root_list_revoked},
        mldsaKeys=root_pq,
    )
    add(
        "grant status not fetched",
        chained_status,
        trustedRoot=[root.did],
        mldsaKeys=root_pq,
    )
    # The same checks for a grant and status lists signed with Ed25519 alone.
    with frozen_clock():
        root_list_ed = root.signer().sign_status_list(
            status_list.StatusList(status_list_id=rurl),
            valid_from=_start(-3600),
            post_quantum=False,
        )
        root_list_ed_revoked = root.signer().sign_status_list(
            revoked_root, valid_from=_start(-3600), post_quantum=False
        )
    ed_grant_with_status = sign(
        root,
        grant_intent,
        seconds=3600,
        offset=-60,
        credential_status=status_list.build_status_list_entry(
            status_list_credential=rurl, status_list_index=3
        ),
    )
    ed_chained_status = sign(agent, parent_credential=ed_grant_with_status)
    add(
        "grant status active, Ed25519 only",
        ed_chained_status,
        trustedRoot=[root.did],
        statusLists={rurl: root_list_ed},
    )
    add(
        "grant revoked, Ed25519 only",
        ed_chained_status,
        trustedRoot=[root.did],
        statusLists={rurl: root_list_ed_revoked},
    )
    add(
        "grant status not fetched, Ed25519 only",
        ed_chained_status,
        trustedRoot=[root.did],
    )

    # Replay.
    long_lived = sign(agent, seconds=2 * 24 * 3600)
    add("long-lived credential is not single use", long_lived)
    add("replay window set to a day", long_lived, maxReplayWindowSeconds=3 * 24 * 3600)
    add("reputation score in the passport", sign(agent, reputation_score=42))

    # Review additions (each list's own key, the clock to the microsecond,
    # JWK padding, trusted keys read as the reference's Verifier reads them,
    # Python's whitespace in trusted roots, a composite grant).
    web2 = Party(11, did="did:web:issuer2.example")
    web2_other = Party(12, did=web2.did)
    doc2 = web2.document()
    doc2["verificationMethod"].append(
        {
            "id": f"{web2.did}#key-3",
            "type": "Multikey",
            "controller": web2.did,
            "publicKeyMultibase": web2_other.multikey,
        }
    )
    doc2["assertionMethod"].append(f"{web2.did}#key-3")
    url_a, url_b = "https://issuer2.example/status/a", "https://issuer2.example/status/b"

    def list_signed_by(party, vm, lst):
        unsigned = status_list.build_status_list_credential(
            issuer_did=web2.did, status_list=lst, valid_from=_start(-3600)
        )
        signed = dict(unsigned)
        signed["proof"] = data_integrity.build_proof(unsigned, party.priv, vm, created=_start(-60))
        return signed

    list_a = list_signed_by(web2, f"{web2.did}#key-1", status_list.StatusList(status_list_id=url_a))
    list_b = list_signed_by(
        web2_other, f"{web2.did}#key-3", status_list.StatusList(status_list_id=url_b)
    )
    revoked_b_list = status_list.StatusList(status_list_id=url_b)
    revoked_b_list.revoke(4)
    list_b_revoked = list_signed_by(web2_other, f"{web2.did}#key-3", revoked_b_list)
    two_entries = [
        status_list.build_status_list_entry(status_list_credential=url_a, status_list_index=4),
        status_list.build_status_list_entry(status_list_credential=url_b, status_list_index=4),
    ]
    two_status = sign(web2, credential_status=two_entries)
    add(
        "two status lists signed with different keys of the issuer",
        two_status,
        documents={web2.did: doc2},
        statusLists={url_a: list_a, url_b: list_b},
    )
    add(
        "second status list, signed with another key, revoked",
        two_status,
        documents={web2.did: doc2},
        statusLists={url_a: list_a, url_b: list_b_revoked},
    )
    add(
        "status list signed with the issuer's other key, key handed over",
        sign(web2, credential_status=two_entries[1]),
        publicKey=web2.multikey,
        documents={web2.did: doc2},
        statusLists={url_b: list_b},
    )

    add(
        "now past validUntil by less than a microsecond",
        good,
        now="2026-05-01T12:04:00.0000009Z",
        clockSkewSeconds=0,
    )
    add(
        "now past validUntil by a microsecond",
        good,
        now="2026-05-01T12:04:00.000001Z",
        clockSkewSeconds=0,
    )
    add(
        "now before validFrom by less than a microsecond",
        good,
        now="2026-05-01T11:58:59.9999999Z",
        clockSkewSeconds=0,
    )
    padded = json.loads(agent.jwk_public)
    padded["x"] += "="
    add("JWK x with padding", good, publicKey=padded)
    over_padded = json.loads(agent.jwk_public)
    over_padded["x"] += "=="
    add("JWK x with too much padding", good, publicKey=over_padded)
    three_padded = json.loads(agent.jwk_public)
    three_padded["x"] += "==="
    add("JWK x with three padding signs", good, publicKey=three_padded)
    standard_alphabet = json.loads(agent.jwk_public)
    standard_alphabet["x"] = "+/" + standard_alphabet["x"][2:]
    add("JWK x in the standard base64 alphabet", good, publicKey=standard_alphabet)
    add(
        "trusted key that is not JWK text is dropped", good, trustedKeys={agent.did: agent.multikey}
    )
    add(
        "trusted key that is not an Ed25519 JWK",
        good,
        trustedKeys={agent.did: json.dumps({"kty": "OKP", "crv": "X25519", "x": "AAAA"})},
    )
    add(
        "trusted key named by domain",
        web_cred,
        trustedKeys={"agent.example": web.jwk_public},
    )
    add(
        "trusted key named by something that is not a DID or a domain is refused",
        web_cred,
        trustedKeys={"https://agent.example": web.jwk_public},
        documents={web.did: web.document()},
    )
    add(
        "trusted keys are the chain's roots when none are given",
        chained,
        trustedKeys={root.did: root.jwk_public},
    )
    add(
        "trusted root ends in an information separator",
        chained,
        trustedRoot=[root.did + "\x1f"],
    )
    add(
        "trusted root starts with an information separator",
        chained,
        trustedRoot=["\x1cgrantor.example"],
    )
    with frozen_clock():
        g_unsigned = {k: v for k, v in grant.items() if k != "proof"}
        comp_grant = dict(g_unsigned)
        comp_grant["proof"] = _composite_builder()(
            g_unsigned,
            ed25519_private_key=root.priv,
            mldsa_secret_key=agent.ml[1],
            verification_method=root.vm,
            created=_start(),
        )
    comp_links = grant_chain.check_grant_chain([comp_grant], dict(INTENT))
    with frozen_clock():
        comp_child = vc.build_vouch_credential(
            agent.did,
            dict(INTENT),
            valid_seconds=300,
            delegation_chain=comp_links,
            credential_id="urn:uuid:00000000-0000-4000-8000-000000000004",
            valid_from=_start(),
        )
    add(
        "chain grant with the composite proof, ML-DSA-44 key known",
        resign(agent, comp_child),
        trustedRoot=[root.did],
        mldsaKeys={root.did: agent.ml_multikey()},
    )
    add(
        "composite proof, both keys handed over",
        composite,
        publicKey=agent.multikey,
        mldsaPublicKey=agent.ml_multikey(),
    )

    add("no chain, roots named, issuer not a root", good, trustedRoot=[root.did])
    add("no chain, roots named, issuer is a root", good, trustedRoot=[agent.did])
    add(
        "no chain, trusted keys as roots, issuer not one",
        web_cred,
        trustedKeys={root.did: root.jwk_public},
        documents={web.did: web.document()},
    )

    # SLH-DSA-SHA2-128s (slhdsa128-jcs-2024) in the proof set, and the
    # verifier's requireSuites setting.
    slh_keys = data_integrity_hybrid.generate_slhdsa128_keypair()
    slh_web = Party(9, "did:web:slh.example", ml=agent.ml, slh=slh_keys)
    slh_doc = {slh_web.did: slh_web.document()}
    triple = sign(slh_web, hybrid=True)
    add("proof set of three suites, keys from the document", triple, documents=slh_doc)
    add(
        "proof set of three suites, all keys handed over",
        triple,
        publicKey=slh_web.multikey,
        mldsaPublicKey=slh_web.ml_multikey(),
        slhdsa128PublicKey=slh_web.slh_multikey(),
    )
    add(
        "proof set of three suites, no SLH-DSA key",
        triple,
        publicKey=slh_web.multikey,
        mldsaPublicKey=slh_web.ml_multikey(),
    )
    add(
        "proof set of three suites, document without the SLH-DSA key",
        triple,
        documents={slh_web.did: slh_web.document(with_slh=False)},
    )
    ed_slh = sign(slh_web, hybrid=True, post_quantum_suites=["slhdsa128-jcs-2024"])
    add(
        "Ed25519 and SLH-DSA proof set, keys handed over",
        ed_slh,
        publicKey=slh_web.multikey,
        slhdsa128PublicKey=slh_web.slh_multikey(),
    )
    add(
        "document publishes the SLH-DSA key, proof set without the SLH-DSA proof",
        sign(slh_web, hybrid=True, post_quantum_suites=["mldsa44-jcs-2024"]),
        documents=slh_doc,
    )
    add("document publishes the SLH-DSA key, single proof", sign(slh_web), documents=slh_doc)
    slh_tampered = copy.deepcopy(triple)
    slh_tampered["credentialSubject"]["intent"]["action"] = "write"
    add("proof set of three suites, tampered", slh_tampered, documents=slh_doc)
    slh_short = copy.deepcopy(triple)
    slh_short["proof"][2]["proofValue"] = "u" + "A" * 10
    add("proof set of three suites, SLH-DSA proofValue malformed", slh_short, documents=slh_doc)
    add("SLH-DSA proof on its own", dict(triple, proof=triple["proof"][2]), documents=slh_doc)
    add(
        "SLH-DSA key handed over is not one",
        ed_slh,
        publicKey=slh_web.multikey,
        slhdsa128PublicKey=slh_web.multikey,
    )
    add("requireSuites met by a single proof", good, requireSuites=["eddsa-jcs-2022"])
    add(
        "requireSuites not met by a single proof",
        good,
        requireSuites=["eddsa-jcs-2022", "mldsa44-jcs-2024"],
    )
    add(
        "requireSuites met by a proof set of three suites",
        triple,
        documents=slh_doc,
        requireSuites=["eddsa-jcs-2022", "mldsa44-jcs-2024", "slhdsa128-jcs-2024"],
    )
    add(
        "requireSuites not met by an Ed25519 and ML-DSA-44 proof set",
        dual,
        mldsaKeys={agent.did: agent.ml_multikey()},
        requireSuites=["slhdsa128-jcs-2024"],
    )
    add("requireSuites names an unknown suite", good, requireSuites=["rsa-jcs-2099"])

    for case in cases:
        case["expect"] = decide(case["request"])
    return cases


def main() -> None:
    cases = build_cases()
    names = [c["name"] for c in cases]
    if len(set(names)) != len(names):
        raise SystemExit("two cases share a name")
    vector = {
        "description": (
            "The verifier's decision, I/O-free: for each request (the credential, the keys "
            "and documents the host already resolved, the status lists it fetched, the trust "
            "settings and the clock), the verdict and refusal text of the Python reference "
            "vouch.verifier.Verifier.verify. expect.replay is the key and keep-until a host's "
            "replay store uses for an accepted credential."
        ),
        "version": "1.0",
        "cases": cases,
    }
    OUT.write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} cases to {OUT}")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    main()
