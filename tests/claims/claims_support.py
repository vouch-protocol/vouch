"""
The inputs behind the claim tests, and the checks they share.

``build_cases()`` makes every case once (fixed seeds, fixed clock, except the
replay cases, which need the wall clock because replay stores expire entries
by it). ``conftest.py`` runs them all through every language in one batch.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import xlang
from xlang import builders as b

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def outcomes(results: Dict[str, Any], cid: str) -> Dict[str, Dict[str, Any]]:
    """Every implementation's answer for one case, without the ones that
    could not express it. Python and the Rust core must have answered, and
    each other language that runs here must have answered through at least
    one of its paths."""
    every = results[cid]
    langs = xlang.languages()
    for runner in ("ts_runner", "go_runner"):
        assert runner not in every, f"{cid}: {runner} failed: {every[runner]}"
    # A language may answer that it cannot express the case (a JavaScript
    # Date has no "no time zone"); it must still have been asked.
    if "ts" in langs:
        assert any(k.startswith("ts_") for k in every), f"{cid}: TypeScript did not answer"
    if "go" in langs:
        assert any(k.startswith("go_") for k in every), f"{cid}: Go did not answer"
    got = {k: v for k, v in every.items() if not v.get("unexpressible")}
    assert got, f"{cid}: no implementation answered"
    return got


def _refused(o: Dict[str, Any]) -> bool:
    if "valid" in o:
        return o["valid"] is False
    if "ok" in o and isinstance(o["ok"], bool):
        return o["ok"] is False
    if "refused" in o:
        return o["refused"] is True
    if "accepted" in o:
        return o["accepted"] is False
    return "error" in o


def assert_refused(results, cid: str, reason: Optional[str] = None, contains: Optional[str] = None):
    """Refused by every implementation, for the same reason."""
    got = outcomes(results, cid)
    accepted = {k: v for k, v in got.items() if not _refused(v)}
    assert not accepted, f"{cid}: accepted by {sorted(accepted)}: {accepted}"
    reasons = {k: v.get("reason") for k, v in got.items() if v.get("reason") is not None}
    if reasons:
        assert len(set(reasons.values())) == 1, f"{cid}: reasons differ: {reasons}"
        text = next(iter(reasons.values()))
        if reason is not None:
            assert text == reason, f"{cid}: reason {text!r}, want {reason!r}"
        if contains is not None:
            assert contains in text, f"{cid}: reason {text!r} lacks {contains!r}"
    return got


def assert_accepted(results, cid: str):
    """Accepted by every implementation."""
    got = outcomes(results, cid)
    refused = {k: v for k, v in got.items() if _refused(v)}
    assert not refused, f"{cid}: refused by {sorted(refused)}: {refused}"
    return got


def assert_same(results, cid: str, keys=None):
    """Every implementation gives the same answer (on ``keys``)."""
    got = outcomes(results, cid)
    view = {
        impl: json.dumps({k: v for k, v in o.items() if keys is None or k in keys}, sort_keys=True)
        for impl, o in got.items()
    }
    assert len(set(view.values())) == 1, f"{cid}: answers differ: {view}"
    return got


# ---------------------------------------------------------------------------
# Parties
# ---------------------------------------------------------------------------

AGENT = b.Party(1, ml=b.mldsa_pair(0))
ROOT = b.Party(2)
MID = b.Party(3)
WEB = b.Party(4, did="did:web:agent.example")
OTHER = b.Party(5)
PQ_WEB = b.Party(6, did="did:web:pq.example", ml=b.mldsa_pair(1))
AUTH_A = b.Party(8, did="did:web:authority-a.example")
AUTH_B = b.Party(9, did="did:web:authority-b.example")
VITALS = [b.Party(10 + i) for i in range(3)]

MARK = "INJECTED-MARK-7f3a"
# The Ed25519 group order L.
L = 2**252 + 27742317777372353535851937790883648493


def _small_order_key_forgery() -> Dict[str, Any]:
    """A credential from the did:key of the identity point, with R the
    identity and S = 0: [S]B = R + [h]A holds for every message, so a
    verifier that skips the small-order checks accepts it."""
    from vouch.crypto import multikey

    identity = bytes([1]) + bytes(31)
    mk = multikey.encode_ed25519_public(identity)
    did = f"did:key:{mk}"
    cred = copy.deepcopy(_GOOD)
    cred["issuer"] = did
    cred["credentialSubject"]["id"] = did
    cred["proof"]["verificationMethod"] = f"{did}#{mk}"
    cred["proof"]["proofValue"] = b.b58(identity + bytes(32))
    return cred


def _malleable(cred: Dict[str, Any]) -> Dict[str, Any]:
    """The same signature with S + L in place of S (it still satisfies the
    group equation; a strict verifier refuses S >= L)."""
    raw = b.b58decode(cred["proof"]["proofValue"])
    s = int.from_bytes(raw[32:], "little") + L
    return b.with_proof(cred, proofValue=b.b58(raw[:32] + s.to_bytes(32, "little")))


_GOOD: Dict[str, Any] = {}


def _signed_without_created(cred: Dict[str, Any]) -> Dict[str, Any]:
    """``cred`` signed again with an eddsa-jcs-2022 proof that has no
    ``created``: the signature is good, so only the missing member can refuse
    it."""
    import hashlib

    from vouch.crypto import jcs

    unsigned = {k: v for k, v in cred.items() if k != "proof"}
    config = {
        "@context": unsigned["@context"],
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": AGENT.vm,
        "proofPurpose": "assertionMethod",
    }
    signing_input = (
        hashlib.sha256(jcs.canonicalize(config)).digest()
        + hashlib.sha256(jcs.canonicalize(unsigned)).digest()
    )
    proof = dict(config, proofValue=b.b58(AGENT.priv.sign(signing_input)))
    return dict(unsigned, proof=proof)


def _decision(cid: str, credential: Any, **request: Any) -> Dict[str, Any]:
    # A case about another rule says it accepts the Ed25519 proof alone, so
    # every language answers it the same with its own defaults.
    req: Dict[str, Any] = {"credential": credential, "now": b.NOW, "requirePostQuantum": False}
    req.update(request)
    return {"id": cid, "op": "decision", "input": req}


def _status_cases(add) -> None:
    from vouch.crypto import data_integrity
    from vouch.status import list as status_list
    from vouch import timefmt

    url = "https://agent.example/status/1"
    entry = status_list.build_status_list_entry(status_list_credential=url, status_list_index=7)
    cred = b.issue(WEB, credentialStatus=entry)
    doc = WEB.document()

    def signed_list(party, revoked=False):
        lst = status_list.StatusList(status_list_id=url)
        if revoked:
            lst.revoke(7)
        unsigned = status_list.build_status_list_credential(
            issuer_did=WEB.did,
            status_list=lst,
            valid_from=timefmt.parse_protocol_time("2026-05-01T11:00:00Z"),
        )
        out = dict(unsigned)
        out["proof"] = data_integrity.build_proof(
            unsigned,
            party.priv,
            f"{WEB.did}#key-1",
            created=timefmt.parse_protocol_time("2026-05-01T11:00:00Z"),
        )
        return out

    docs = {WEB.did: doc}
    add(_decision("status.clear", cred, documents=docs, statusLists={url: signed_list(WEB)}))
    add(
        _decision("status.revoked", cred, documents=docs, statusLists={url: signed_list(WEB, True)})
    )
    add(_decision("status.unavailable", cred, documents=docs))
    add(_decision("status.turned_off", cred, documents=docs, checkStatus=False))
    add(
        _decision(
            "status.list_signed_by_another_key",
            cred,
            documents=docs,
            statusLists={url: signed_list(OTHER)},
        )
    )


def build_cases() -> List[Dict[str, Any]]:
    from vouch.crypto import data_integrity_hybrid

    cases: List[Dict[str, Any]] = []
    add = cases.append

    good = b.issue(AGENT)
    _GOOD.clear()
    _GOOD.update(good)

    # -- Verifying a credential: shape, time, proof ---------------------------
    add(_decision("verify.valid", good))
    add(_decision("verify.valid_multikey_key", good, publicKey=AGENT.multikey))
    tampered = copy.deepcopy(good)
    tampered["credentialSubject"]["intent"]["resource"] = "https://files.example/q4"
    add(_decision("verify.tampered_intent", tampered))
    add(_decision("verify.signature_other_key", good, publicKey=OTHER.multikey))

    # did:key key names: the key value (what signers write) or the earlier
    # #key-1; any other fragment, or none, is refused.
    def named(vm: str, drop_context: bool = False) -> Dict[str, Any]:
        from vouch import timefmt
        from vouch.crypto import data_integrity

        unsigned = {k: v for k, v in good.items() if k != "proof"}
        proof = data_integrity.build_proof(
            unsigned, AGENT.priv, vm, created=timefmt.parse_protocol_time(b.START)
        )
        if drop_context:
            proof.pop("@context")
        return dict(unsigned, proof=proof)

    mb = AGENT.did[len("did:key:") :]
    add(_decision("verify.did_key_names_key_value", named(f"{AGENT.did}#{mb}")))
    add(_decision("verify.did_key_names_key_1", named(f"{AGENT.did}#key-1")))
    add(_decision("verify.did_key_earlier_form", named(f"{AGENT.did}#key-1", drop_context=True)))
    add(_decision("verify.did_key_names_other_key", named(f"{AGENT.did}#{OTHER.multikey}")))
    add(_decision("verify.did_key_names_unknown_label", named(f"{AGENT.did}#primary")))
    add(_decision("verify.did_key_names_no_fragment", named(AGENT.did)))
    # Proof @context: a copy of the document's; without one the proof is
    # checked as before; one the document's does not start with is refused.
    add(_decision("verify.proof_context_copy", good))
    add(_decision("verify.proof_context_absent", b.with_proof(good, **{"@context": None})))
    add(
        _decision(
            "verify.proof_context_reordered",
            b.with_proof(good, **{"@context": list(reversed(good["@context"]))}),
        )
    )
    add(
        _decision(
            "verify.proof_context_other",
            b.with_proof(good, **{"@context": ["https://other.example"]}),
        )
    )
    add(_decision("verify.expired", good, now="2026-05-01T12:05:31Z"))
    add(_decision("verify.not_yet_valid", good, now="2026-05-01T11:58:00Z"))
    add(
        _decision(
            "verify.inverted_window",
            b.edited(AGENT, good, lambda c: c.update(validUntil="2026-05-01T11:00:00Z")),
        )
    )
    add(
        _decision(
            "verify.type_missing_vouch",
            b.edited(AGENT, good, lambda c: c.update(type=["VerifiableCredential"])),
        )
    )
    add(
        _decision(
            "verify.vouch_version_missing",
            b.edited(AGENT, good, lambda c: c["credentialSubject"].pop("vouchVersion")),
        )
    )
    add(
        _decision(
            "verify.vouch_version_unsupported",
            b.edited(AGENT, good, lambda c: c["credentialSubject"].update(vouchVersion="9.9")),
        )
    )
    add(
        _decision(
            "verify.resource_missing",
            b.edited(AGENT, good, lambda c: c["credentialSubject"]["intent"].pop("resource")),
        )
    )
    add(
        _decision(
            "verify.resource_empty",
            b.edited(AGENT, good, lambda c: c["credentialSubject"]["intent"].update(resource="")),
        )
    )
    add(
        _decision(
            "verify.resource_not_text",
            b.edited(AGENT, good, lambda c: c["credentialSubject"]["intent"].update(resource=7)),
        )
    )
    # Every REQUIRED member of Section 5: a credential signed without one is
    # refused, so a check other than the signature is what refuses it.
    for cid, change in (
        ("verify.issuer_missing", lambda c: c.pop("issuer")),
        ("verify.valid_from_missing", lambda c: c.pop("validFrom")),
        ("verify.valid_until_missing", lambda c: c.pop("validUntil")),
        ("verify.subject_missing", lambda c: c.pop("credentialSubject")),
        ("verify.intent_missing", lambda c: c["credentialSubject"].pop("intent")),
        (
            "verify.vouch_context_missing",
            lambda c: c.update({"@context": ["https://www.w3.org/ns/credentials/v2"]}),
        ),
        ("verify.subject_id_missing", lambda c: c["credentialSubject"].pop("id")),
        ("verify.action_missing", lambda c: c["credentialSubject"]["intent"].pop("action")),
        ("verify.target_missing", lambda c: c["credentialSubject"]["intent"].pop("target")),
    ):
        add(_decision(cid, b.edited(AGENT, good, change)))
    add(_decision("verify.proof_value_missing", b.with_proof(good, proofValue=None)))
    add(_decision("verify.proof_value_not_multibase", b.with_proof(good, proofValue="AAAA")))
    add(_decision("verify.proof_created_missing", _signed_without_created(good)))
    add(
        _decision(
            "verify.expected_resource_differs", good, expectedResource="https://files.example/other"
        )
    )
    add(_decision("verify.expected_resource_matches", good, expectedResource=b.INTENT["resource"]))
    add(_decision("verify.proof_type_wrong", b.with_proof(good, type="Ed25519Signature2020")))
    add(_decision("verify.proof_purpose_wrong", b.with_proof(good, proofPurpose="authentication")))
    add(_decision("verify.proof_method_other_did", b.with_proof(good, verificationMethod=OTHER.vm)))
    add(
        _decision(
            "verify.proof_cryptosuite_unknown", b.with_proof(good, cryptosuite="ecdsa-jcs-2019")
        )
    )
    add(_decision("verify.no_proof", {k: v for k, v in good.items() if k != "proof"}))
    add(_decision("verify.signature_s_not_below_order", _malleable(good)))
    add(_decision("verify.small_order_key_forgery", _small_order_key_forgery()))
    add(_decision("verify.now_without_zone", good, now="2026-05-01T12:00:00"))
    add(
        _decision(
            "verify.time_lowercase_t",
            b.edited(AGENT, good, lambda c: c.update(validFrom="2026-05-01t11:59:00Z")),
        )
    )
    add(_decision("verify.skew_121", good, clockSkewSeconds=121))
    add(_decision("verify.skew_negative", good, clockSkewSeconds=-1))
    add(_decision("verify.skew_120", good, clockSkewSeconds=120))
    add(_decision("verify.key_base58_too_long", good, publicKey="z" + "2" * 9000))

    # -- DID resolution --------------------------------------------------------
    web_cred = b.issue(WEB)
    add(_decision("did.web_resolved", web_cred, documents={WEB.did: WEB.document()}))
    add(
        _decision(
            "did.web_not_assertion_method",
            web_cred,
            documents={WEB.did: WEB.document(assertion=[])},
        )
    )
    bad_controller = WEB.document()
    bad_controller["verificationMethod"][0]["controller"] = "did:web:elsewhere.example"
    add(_decision("did.web_controller_other", web_cred, documents={WEB.did: bad_controller}))
    other_id = WEB.document()
    other_id["id"] = "did:web:elsewhere.example"
    add(_decision("did.web_document_id_other", web_cred, documents={WEB.did: other_id}))
    rotated = WEB.document()
    rotated["verificationMethod"][0]["publicKeyMultibase"] = OTHER.multikey
    add(_decision("did.web_key_rotated_away", web_cred, documents={WEB.did: rotated}))

    # -- Status lists ------------------------------------------------------------
    _status_cases(add)

    # -- Post-quantum: the proof set, and the composite proof refused -----------
    dual = b.issue(AGENT, post_quantum=True)
    ml_key = AGENT.ml_multikey()
    add(_decision("pq.dual_valid", dual, mldsaPublicKey=ml_key, requirePostQuantum=True))
    add(
        _decision(
            "pq.classical_only_required", good, mldsaPublicKey=ml_key, requirePostQuantum=True
        )
    )
    eddsa_only = copy.deepcopy(dual)
    eddsa_only["proof"] = [p for p in dual["proof"] if p["cryptosuite"] == "mldsa44-jcs-2024"]
    add(_decision("pq.set_without_ed25519", eddsa_only, mldsaPublicKey=ml_key))
    ml_tampered = copy.deepcopy(dual)
    for p in ml_tampered["proof"]:
        if p["cryptosuite"] == "mldsa44-jcs-2024":
            p["proofValue"] = b.flip_multibase(p["proofValue"], 10)
    add(
        _decision(
            "pq.mldsa_proof_tampered", ml_tampered, mldsaPublicKey=ml_key, requirePostQuantum=True
        )
    )
    add(_decision("pq.required_no_mldsa_key", dual, requirePostQuantum=True))

    unsigned = {k: v for k, v in good.items() if k != "proof"}
    composite = copy.deepcopy(unsigned)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from vouch import timefmt

    # No SDK builds the composite proof any more: the test-only builder makes
    # one with two valid signatures, so only the cryptosuite refuses it.
    from tests._composite import build_composite_proof

    composite["proof"] = build_composite_proof(
        unsigned,
        ed25519_private_key=Ed25519PrivateKey.from_private_bytes(AGENT.seed),
        mldsa_secret_key=AGENT.ml[1],
        verification_method=AGENT.vm,
        created=timefmt.parse_protocol_time(b.START),
    )
    add(_decision("pq.composite_with_ml_key", composite, mldsaPublicKey=ml_key))
    add(
        _decision(
            "pq.composite_required", composite, mldsaPublicKey=ml_key, requirePostQuantum=True
        )
    )
    import base64

    add(
        {
            "id": "pq.composite_standalone",
            "op": "composite_proof",
            "input": {
                "credential": composite,
                # A valid proof set with the composite proof added as a third
                # member: the set helpers must refuse the whole array.
                "credentialSet": dict(dual, proof=list(dual["proof"]) + [composite["proof"]]),
                "ed25519PublicB64": AGENT.pub_b64,
                "mldsaPublicB64": base64.b64encode(AGENT.ml[0]).decode(),
            },
        }
    )

    # -- Trusted roots and delegation -----------------------------------------
    root_cred = b.issue(ROOT)
    add(_decision("roots.root_signs_itself", root_cred, trustedRoot=[ROOT.did]))
    add(_decision("roots.outside_no_chain", good, trustedRoot=[ROOT.did]))
    web_outside = b.issue(b.Party(12, did="did:web:untrusted.example"))
    add(
        _decision(
            "roots.untrusted_did_never_fetched",
            web_outside,
            trustedRoot=[ROOT.did],
            documents={
                "did:web:untrusted.example": b.Party(12, did="did:web:untrusted.example").document()
            },
        )
    )
    add(
        _decision(
            "roots.domain_names_domain",
            web_cred,
            trustedRoot=["agent.example"],
            documents={WEB.did: WEB.document()},
        )
    )
    sub = b.Party(13, did="did:web:x.agent.example")
    add(
        _decision(
            "roots.domain_not_subdomain",
            b.issue(sub),
            trustedRoot=["agent.example"],
            documents={sub.did: sub.document()},
        )
    )
    look = b.Party(14, did="did:web:agent.example.evil")
    add(
        _decision(
            "roots.domain_not_suffix",
            b.issue(look),
            trustedRoot=["agent.example"],
            documents={look.did: look.document()},
        )
    )
    add(_decision("roots.root_compared_exactly", good, trustedRoot=[AGENT.did + "x"]))

    grant = b.issue(
        ROOT,
        {
            "action": "read",
            "target": "did:web:files.example",
            "resource": "https://files.example/",
            "delegatee": AGENT.did,
        },
        now="2026-05-01T11:30:00Z",
        seconds=3600,
        credential_id="urn:uuid:00000000-0000-4000-8000-0000000000g1",
    )
    under = b.issue(AGENT, parentCredential=grant, now=b.START)
    add(_decision("chain.valid_under_grant", under, trustedRoot=[ROOT.did]))
    wider = b.edited(
        AGENT, under, lambda c: c["credentialSubject"]["intent"].update(action="write")
    )
    add(_decision("chain.leaf_broader_than_grant", wider, trustedRoot=[ROOT.did]))
    outside = b.edited(
        AGENT,
        under,
        lambda c: c["credentialSubject"]["intent"].update(resource="https://other.example/x"),
    )
    add(_decision("chain.leaf_resource_outside", outside, trustedRoot=[ROOT.did]))

    def break_link(c):
        link = c["credentialSubject"]["delegationChain"][0]
        link["parentProofValue"] = b.flip_multibase(link["parentProofValue"], 5)

    add(
        _decision(
            "chain.chain_broken_only", b.edited(AGENT, under, break_link), trustedRoot=[ROOT.did]
        )
    )
    broken_both = copy.deepcopy(under)
    break_link(broken_both)
    add(_decision("chain.chain_and_proof_broken", broken_both, trustedRoot=[ROOT.did]))
    add(_decision("chain.grant_from_untrusted_root", under, trustedRoot=[OTHER.did]))

    # -- Fixed refusal reasons ---------------------------------------------------
    add(
        _decision(
            "reason.marked_version",
            b.edited(AGENT, good, lambda c: c["credentialSubject"].update(vouchVersion=MARK)),
        )
    )
    add(_decision("reason.marked_suite", b.with_proof(good, cryptosuite=MARK)))
    add(_decision("reason.marked_purpose", b.with_proof(good, proofPurpose=MARK)))
    add(_decision("reason.marked_resource", good, expectedResource="https://files.example/" + MARK))
    add(
        _decision(
            "reason.marked_type",
            b.edited(AGENT, good, lambda c: c.update(type=["VerifiableCredential", MARK])),
        )
    )
    add(
        _decision(
            "reason.marked_issuer",
            b.edited(
                AGENT, good, lambda c: c.update(issuer="did:web:" + MARK.lower() + ".example")
            ),
        )
    )
    add(_decision("reason.marked_root", good, trustedRoot=["did:web:" + MARK.lower() + ".example"]))

    # -- Structure-only check and the fetch plan ----------------------------------
    add(
        {
            "id": "shape.structure_only",
            "op": "structure_only",
            "input": {"credential": good, "now": b.NOW},
        }
    )
    add(
        {
            "id": "shape.structure_only_bad_sig",
            "op": "structure_only",
            "input": {"credential": tampered, "now": b.NOW},
        }
    )
    add(
        {
            "id": "plan.expired_web",
            "op": "inputs_needed",
            "input": {"credential": b.issue(WEB), "now": "2026-05-02T00:00:00Z"},
        }
    )
    add(
        {
            "id": "plan.untrusted_web",
            "op": "inputs_needed",
            "input": {"credential": web_outside, "now": b.NOW, "trustedRoot": [ROOT.did]},
        }
    )

    # -- Roots as policy names them --------------------------------------------------
    for i, root in enumerate(
        [
            "agent.example",
            "did:web:agent.example",
            "did:webvh:QmaExample:agent.example",
            "http://agent.example",
            "agent.example/path",
        ]
    ):
        add({"id": f"rootname.{i}", "op": "normalize_root", "input": {"root": root}})

    # -- Replay (wall clock: replay stores expire entries by it) -------------------
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    start = b.protocol_time(now_dt - timedelta(seconds=30))
    fresh = b.issue(
        AGENT, now=start, seconds=300, credential_id="urn:uuid:00000000-0000-4000-8000-0000000000r1"
    )
    now_text = b.protocol_time(now_dt)
    right = {
        "credential": fresh,
        "now": now_text,
        "expectedResource": b.INTENT["resource"],
        "requirePostQuantum": False,
    }
    wrong = dict(right, expectedResource="https://files.example/other")
    add(
        {"id": "replay.once", "op": "replay_sequence", "input": {"requests": [wrong, right, right]}}
    )
    bad_sig = dict(right, credential=b.with_proof(fresh, proofValue=good["proof"]["proofValue"]))
    add(
        {
            "id": "replay.refusal_uses_nothing",
            "op": "replay_sequence",
            "input": {"requests": [bad_sig, right, right]},
        }
    )
    add(
        {
            "id": "replay.store_down",
            "op": "replay_sequence",
            "input": {"requests": [right], "storeFails": True},
        }
    )

    # -- Signing ---------------------------------------------------------------------
    def sign_case(cid, **inp):
        base = {
            "seed": AGENT.seed_hex,
            "did": AGENT.did,
            "intent": dict(b.INTENT),
            "credentialId": "urn:uuid:00000000-0000-4000-8000-0000000000s1",
            # AGENT holds an Ed25519 key alone.
            "postQuantum": False,
        }
        base.update(inp)
        add({"id": cid, "op": "sign", "input": base})

    sign_case("sign.basic")
    sign_case("sign.lifetime_zero", validSeconds=0)
    sign_case("sign.lifetime_negative", validSeconds=-5)
    sign_case("sign.lifetime_fraction", validSeconds=1.5)
    sign_case("sign.valid_from_naive", validFrom="2026-05-01T11:59:00")
    sign_case("sign.did_key_other_key", did=OTHER.did)
    sign_case("sign.nan_in_intent", nanField="amount")

    # -- Live passes, trust, authority ---------------------------------------
    _live_pass_cases(add)
    for i, text in enumerate(['{"a":1,"a":2}', '{"a":1,"\\u0061":2}', '{"x":{"k":[1],"k":[2]}}']):
        add({"id": f"dupkeys.{i}", "op": "json_no_duplicates", "input": {"text": text}})
    add(
        {
            "id": "dupkeys.clean",
            "op": "json_no_duplicates",
            "input": {"text": '{"a":1,"b":{"a":2}}'},
        }
    )

    # -- Delegation attenuation (non-expansion) and equivocation vectors ----------
    _vector_cases(add)
    return cases


def _live_pass_cases(add) -> None:
    from vouch import timefmt
    from vouch.credential import build_live_pass, sign_live_pass
    from vouch.signer import Signer

    issued = timefmt.parse_protocol_time("2026-05-01T11:59:30Z")
    vdids = [v.did for v in VITALS]

    def signer(p):
        return Signer(private_key=xlang._jwk(p.seed_hex), did=p.did)

    def live_pass(vitals_services, signed_by, **kw):
        v = build_live_pass(
            AGENT.did,
            [p.did for p in vitals_services],
            decay_lambda=kw.pop("decay_lambda", 0.001),
            initial_trust=kw.pop("initial_trust", 1.0),
            max_ttl_seconds=300,
            scope=["x"],
            valid_seconds=300,
            issued_at=issued,
            live_pass_id=kw.pop("live_pass_id", "urn:uuid:00000000-0000-4000-8000-0000000000v1"),
            **kw,
        )
        for i, p in enumerate(signed_by):
            v = sign_live_pass(v, signer(p), co_sign=i > 0, post_quantum=False)
        return v

    one = live_pass(VITALS[:1], VITALS[:1])
    three_one_signed = live_pass(VITALS, VITALS[:1])
    three_two_signed = live_pass(VITALS, VITALS[:2])

    def sv(cid, v, vitals_services, threshold=1, now=b.NOW, **extra):
        inp = {
            "livePass": v,
            "vitals": vitals_services,
            "threshold": threshold,
            "now": now,
            "clockSkewSeconds": 30,
            # The live passes here have the Ed25519 signature alone.
            "requirePostQuantum": False,
        }
        inp.update(extra)
        add({"id": cid, "op": "live_pass", "input": inp})

    sv("live_pass.single_valid", one, VITALS[0].did)
    sv("live_pass.quorum_met", three_two_signed, vdids, threshold=2)
    sv("live_pass.quorum_not_met", three_one_signed, vdids, threshold=2)
    twice = sign_live_pass(three_one_signed, signer(VITALS[0]), co_sign=True, post_quantum=False)
    sv("live_pass.one_key_counts_once", twice, vdids, threshold=2)
    copy_a = live_pass(VITALS, VITALS[:1])
    copy_b = live_pass(
        VITALS, [VITALS[1]], live_pass_id="urn:uuid:00000000-0000-4000-8000-0000000000v2"
    )
    sv("live_pass.copies_differ", [copy_a, copy_b], vdids, threshold=2)
    sv("live_pass.expired", one, VITALS[0].did, now="2026-05-01T13:00:00Z")
    sv("live_pass.threshold_as_text", three_two_signed, vdids, threshold="2")
    sv("live_pass.unsigned_by_named", one, VITALS[1].did)

    add(
        {
            "id": "trust.decay",
            "op": "evaluate_trust",
            "input": {"livePass": one, "threshold": 0.5, "now": b.NOW},
        }
    )
    for t in ("NaN", "Infinity"):
        add(
            {
                "id": f"trust.threshold_{t}",
                "op": "evaluate_trust",
                "input": {"livePass": one, "threshold": t, "now": b.NOW},
            }
        )

    lone = copy.deepcopy(one)
    lone["credentialSubject"]["authorityEpoch"] = 5
    add({"id": "authority.lone_epoch", "op": "live_pass_authority", "input": {"livePass": lone}})
    add({"id": "authority.none", "op": "live_pass_authority", "input": {"livePass": one}})

    # A session check that names vitals services needs trustThreshold and quorum.
    base = {
        "requireSession": True,
        "livePass": one,
        "issuer": AGENT.did,
        "now": b.NOW,
        "clockSkewSeconds": 30,
        "requirePostQuantum": False,
    }
    add(
        {
            "id": "session.live_pass_missing",
            "op": "guard_session_refusal",
            "input": dict(
                base, livePass=None, vitals=[VITALS[0].did], trustThreshold=0.5, quorum=1
            ),
        }
    )
    add(
        {
            "id": "session.threshold_required",
            "op": "guard_session_refusal",
            "input": dict(base, vitals=[VITALS[0].did], quorum=1),
        }
    )
    add(
        {
            "id": "session.quorum_required",
            "op": "guard_session_refusal",
            "input": dict(base, vitals=[VITALS[0].did], trustThreshold=0.5),
        }
    )
    add(
        {
            "id": "session.threshold_wrong_type",
            "op": "guard_session_refusal",
            "input": dict(base, vitals=[VITALS[0].did], trustThreshold="0.5", quorum=1),
        }
    )
    add(
        {
            "id": "session.ok",
            "op": "guard_session_refusal",
            "input": dict(base, vitals=[VITALS[0].did], trustThreshold=0.5, quorum=1),
        }
    )

    _authority_state_cases(add, one)


def _authority_state_cases(add, live_pass: Dict[str, Any]) -> None:
    import base64

    from vouch import timefmt
    from vouch.crypto import data_integrity
    from vouch.status import authority

    def state(issuer, signed_by, vm_party=None):
        unsigned = authority.build_authority_state(
            issuer.did,
            3,
            subject_did=AGENT.did,
            valid_from=timefmt.parse_protocol_time("2026-05-01T11:58:00Z"),
            valid_seconds=600,
            credential_id="urn:uuid:00000000-0000-4000-8000-0000000000a1",
        )
        out = dict(unsigned)
        out["proof"] = data_integrity.build_proof(
            unsigned,
            signed_by.priv,
            (vm_party or issuer).vm,
            created=timefmt.parse_protocol_time("2026-05-01T11:58:00Z"),
        )
        return out

    trusted = {AUTH_A.did: AUTH_A.pub_b64, AUTH_B.did: AUTH_B.pub_b64}
    good_state = state(AUTH_A, AUTH_A)
    digest = authority.authority_state_digest(good_state)
    carrying = copy.deepcopy(live_pass)
    carrying["credentialSubject"].update(
        authorityStateDigest=digest,
        authorityEpoch=3,
        authorityStatus="active",
        authorityIssuer=AUTH_A.did,
    )

    def attached(cid, st, v):
        add(
            {
                "id": cid,
                "op": "attached_authority_state",
                "input": {
                    "state": None if st is None else json.dumps(st),
                    "trustedAuthorities": trusted,
                    # The states here have the Ed25519 signature alone.
                    "requirePostQuantum": False,
                    "livePass": v,
                    "caller": AGENT.did,
                    "nowIso": b.NOW,
                    "clockSkewSeconds": 30,
                },
            }
        )

    attached("astate.valid", good_state, carrying)
    attached("astate.signed_by_other_authority", state(AUTH_A, AUTH_B), carrying)
    attached("astate.other_authority_method", state(AUTH_A, AUTH_B, AUTH_B), carrying)
    attached("astate.digest_not_carried", good_state, live_pass)
    attached("astate.none", None, carrying)
    untrusted = b.Party(15, did="did:web:authority-x.example")
    attached("astate.untrusted_authority", state(untrusted, untrusted), carrying)


def _vector_cases(add) -> None:
    vectors = xlang.ROOT / "test-vectors"
    att = json.loads((vectors / "delegation-attenuation" / "vector.json").read_text())
    for c in att["cases"]:
        if "inflate" in c:
            continue  # sized by the runner of that vector, not here
        text = c["requestJson"] if "requestJson" in c else json.dumps(c["request"])
        add(
            {
                "id": f"attenuation.{c['name']}",
                "op": "validate_chain",
                "input": {"text": text, "expect": c["expect"]},
            }
        )
    eq = json.loads((vectors / "heartbeat-equivocation" / "vector.json").read_text())
    import base64

    from vouch.crypto import multikey

    pub = base64.b64decode(eq["ed25519"]["public_key_b64"])
    did = "did:key:" + multikey.encode_ed25519_public(pub)
    for c in eq["cases"]:
        add(
            {
                "id": f"equivocation.{c['name']}",
                "op": "equivocation_proof",
                "input": {
                    "proof": c["proof"],
                    "publicKey": did,
                    "expect": {"valid": c["expected_valid"], "reason": c["expected_reason"]},
                },
            }
        )


def attenuation_ids(results, pred) -> List[str]:
    return [cid for cid in results if cid.startswith("attenuation.") and pred(cid)]
