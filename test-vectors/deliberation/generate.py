#!/usr/bin/env python3
"""
Generate the shared vector for checking a deliberated action.

An agent announces a risky action, waits, and then carries it out. The checker
asks: did the wait really happen, and did anybody who may object say no? This
vector pins the answers every language must give for the same input.

Each case is one ``checkExecution`` call, written in the shape the Rust core
reads: camelCase members, keys as standard base64 of the raw 32 bytes, times as
protocol time text. ``expected`` is the reason, or null when the action is
accepted.

The cases pin:

- the default for ``requireWitness`` when the call leaves it out: a risky action
  whose start nobody but the agent saw is refused, even when the agent dates its
  announcement days back;
- a veto signed with a newer key of a person who may object, while the checker
  holds the older key: refused with the person's DID, never accepted. The same
  for a veto in that person's name signed by somebody else, or naming a key
  under another DID;
- a veto with a proof set (a list of proofs, such as Ed25519 next to
  ML-DSA-44) and no ML-DSA key given: it counts when one of its ``eddsa-jcs-2022`` proofs verifies;
- a veto already filed still counts when the same action is announced again
  without that person, as long as the checker gave that person's key;
- a kept announcement the agent's key given does not verify, also one under
  the same key id after a key change: ``other_intent_not_checked``;
- the checker's clock: a closing time of tomorrow is ``closed_in_future``;
- a risky class with a wait of 0, no wait, or a wait below 0: ``window_missing``;
- an execution that names another announcement, and an announcement the key
  given did not sign;
- a listed person's veto with no key, a veto with a broken signature under the
  person's current key, and a listed name that is not a plain DID or is
  longer than 256 characters;
- each kind of witness (``seenAt``, an escrow receipt, a transparency log
  receipt), and an escrow or log that is the agent itself;
- the escrow receipt's two proofs: a receipt with both (Ed25519 and
  ML-DSA-44) holds under the escrow's ML-DSA key (``escrowMldsaPublicKey``);
  the same receipt with its ML-DSA proof taken off, with no ML-DSA key, or
  with the wrong one, is ``escrow_receipt_invalid``; a receipt with the
  Ed25519 proof alone holds only with ``requirePostQuantum`` false and no
  ML-DSA key given. ``requirePostQuantum`` is for every record of the call, so
  the cases about its default give an announcement and an execution with both
  proofs, and every other case says ``requirePostQuantum`` false;
- a costly action with a wait: it needs a witness when one is asked for;
- the caller's own class rule (``minClass``): a safer-looking class is
  ``class_below_minimum``.

ML-DSA signatures are randomized, so the ML-DSA keys and proofs of the last
file written are kept while every record they sign stays the same: then the
file is the same on every run. When a record changes, new ML-DSA keys are made
and every ML-DSA proof is signed again.

Run: ``PYTHONPATH=. python3 test-vectors/deliberation/generate.py``
"""

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vouch.accountability.transparency import TransparencyLog, sign_tree_head
from vouch.crypto import data_integrity, multikey
from vouch.crypto.data_integrity_hybrid import build_proof_set, generate_mldsa_keypair
from vouch.crypto.record_proofs import issuer_problem
from vouch.profiles.reasoning import build_escrow_receipt
from vouch.profiles.reasoning import deliberation as d

# Fixed seeds (test material only, never for real use).
SEEDS = {"agent": 31, "agent_2": 32, "boss": 33, "boss_2": 34, "escrow": 35}
AGENT = "did:web:agent.example"
BOSS = "did:web:boss.example"
ESCROW = "did:web:escrow.example"
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
DAY = 86400
WIRE = {"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"}


def _key(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([SEEDS[name]] * 32))


def _public_b64(name: str) -> str:
    raw = _key(name).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


class _Party:
    """Just enough of a Signer for the deliberation calls, with a fixed key."""

    def __init__(self, did: str, key: str, method: str) -> None:
        self._did, self._raw_priv, self._method = did, _key(key), method

    def get_did(self) -> str:
        return self._did

    def verification_method_id(self) -> str:
        return self._method


def _fixed(credential: Dict[str, Any], party: _Party, at: datetime) -> Dict[str, Any]:
    """Sign again with a fixed time, so the file is the same on every run."""
    body = {k: v for k, v in credential.items() if k != "proof"}
    body["validFrom"] = d._iso(at)
    body["proof"] = data_integrity.build_proof(
        body, party._raw_priv, party.verification_method_id(), created=at
    )
    return body


def _iso(at: datetime) -> str:
    return d._iso(at)


VECTOR = Path(__file__).resolve().parent / "vector.json"
#: The parties with an ML-DSA key: the escrow, the agent (for an escrow that
#: is the agent), one more whose key is the wrong one, and the agent's key for
#: the records it signs with both proofs.
MLDSA_PARTIES = ("escrow", "agent", "other", "executor")


class _Fresh(Exception):
    """A record changed since the last file, so its ML-DSA proof cannot be kept."""


class _Mldsa:
    """The ML-DSA keys of the vector, and how each ML-DSA proof is made.

    Kept from the last file (``previous``): its public keys, and its ML-DSA
    proof of each receipt, used again only for the very same receipt and only
    when it still verifies. Fresh: new key pairs, and each receipt signed."""

    def __init__(self, previous: Optional[Dict[str, Any]]) -> None:
        self.secrets: Dict[str, bytes] = {}
        self.proofs: Dict[str, Dict[str, Any]] = {}
        if previous is None:
            self.public: Dict[str, str] = {}
            for name in MLDSA_PARTIES:
                public, secret = generate_mldsa_keypair()
                self.public[name] = multikey.encode_mldsa_public(public)
                self.secrets[name] = secret
            return
        self.public = dict(previous.get("mldsaKeys") or {})
        # A party added since the last file gets its key now. The keys and
        # proofs of the others stay.
        for name in MLDSA_PARTIES:
            if name not in self.public:
                public, self.secrets[name] = generate_mldsa_keypair()
                self.public[name] = multikey.encode_mldsa_public(public)
        for case in previous.get("cases", []):
            for member in ("escrowReceipt", "executeCredential", "intentCredential"):
                record = case["request"].get(member)
                proof = record.get("proof") if isinstance(record, dict) else None
                for one in proof if isinstance(proof, list) else []:
                    if one.get("cryptosuite") != "eddsa-jcs-2022":
                        self.proofs[record["id"]] = one

    def sign(self, body: Dict[str, Any], by: "_Party", key: str, at: datetime) -> Dict[str, Any]:
        """``body`` with both proofs: Ed25519 and ML-DSA-44."""
        if key in self.secrets:
            proofs = build_proof_set(
                body,
                ed25519_private_key=by._raw_priv,
                ed25519_verification_method=by.verification_method_id(),
                mldsa_secret_key=self.secrets[key],
                created=at,
            )
            return dict(body, proof=proofs)
        kept = self.proofs.get(body["id"])
        if kept is None:
            raise _Fresh()
        ed = data_integrity.build_proof(body, by._raw_priv, by.verification_method_id(), created=at)
        signed = dict(body, proof=[ed, kept])
        if issuer_problem(signed, by._raw_priv.public_key(), mldsa_public_key=self.public[key]):
            raise _Fresh()
        return signed


def _unsigned(record: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in record.items() if k != "proof"}


def _executed(agent: "_Party", intent: Dict[str, Any], tag: str) -> Dict[str, Any]:
    """The agent's execution of ``intent``, closed at NOW."""
    execution = d.execute(
        agent,
        intent_credential=intent,
        closed_at=NOW,
        credential_id=f"urn:uuid:00000000-0000-4000-8000-0000000000{tag}",
        post_quantum=False,
    )
    return _fixed(execution, agent, NOW)


def build(previous: Any = "last file") -> Dict[str, Any]:
    """The vector. ``previous`` is the last file written (read from disk by
    default), whose ML-DSA keys and proofs are kept when nothing they sign
    changed; None makes new ones."""
    if previous == "last file":
        previous = json.loads(VECTOR.read_text(encoding="utf-8")) if VECTOR.exists() else None
    if previous is not None:
        try:
            return _build(_Mldsa(previous))
        except _Fresh:
            pass
    return _build(_Mldsa(None))


def _build(mldsa: _Mldsa) -> Dict[str, Any]:
    agent = _Party(AGENT, "agent", AGENT + "#key-1")
    agent_2 = _Party(AGENT, "agent_2", AGENT + "#key-2")
    boss = _Party(BOSS, "boss", BOSS + "#key-1")
    boss_2 = _Party(BOSS, "boss_2", BOSS + "#key-2")

    opened = NOW - timedelta(days=2)
    risky = d.commit_intent(
        agent,
        intent=WIRE,
        reversibility_class=d.CLASS_IRREVERSIBLE_FINANCIAL,
        min_seconds=DAY,
        veto_authorities=[BOSS],
        opens_at=opened,
        credential_id="urn:uuid:00000000-0000-4000-8000-000000000001",
        post_quantum=False,
    )
    risky = _fixed(risky, agent, opened)
    done = _fixed(
        d.execute(
            agent,
            intent_credential=risky,
            closed_at=NOW,
            credential_id="urn:uuid:00000000-0000-4000-8000-000000000002",
            post_quantum=False,
        ),
        agent,
        NOW,
    )

    again = d.commit_intent(
        agent,
        intent=WIRE,
        reversibility_class=d.CLASS_REVERSIBLE,
        min_seconds=0,
        veto_authorities=[],
        opens_at=NOW,
        credential_id="urn:uuid:00000000-0000-4000-8000-000000000003",
        post_quantum=False,
    )
    again = _fixed(again, agent, NOW)
    done_again = _fixed(
        d.execute(
            agent,
            intent_credential=again,
            closed_at=NOW,
            credential_id="urn:uuid:00000000-0000-4000-8000-000000000004",
            post_quantum=False,
        ),
        agent,
        NOW,
    )

    veto_at = opened + timedelta(hours=1)
    veto_old = _fixed(
        d.veto_intent(
            boss,
            intent_credential=risky,
            credential_id="urn:uuid:00000000-0000-4000-8000-0000000000a1",
            post_quantum=False,
        ),
        boss,
        veto_at,
    )
    veto_new = _fixed(
        d.veto_intent(
            boss_2,
            intent_credential=risky,
            credential_id="urn:uuid:00000000-0000-4000-8000-0000000000a2",
            post_quantum=False,
        ),
        boss_2,
        veto_at,
    )
    kept_other_key = _fixed(risky, agent_2, opened)

    def call(execution, intent, **extra) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "fn": "checkExecution",
            "executeCredential": execution,
            "intentCredential": intent,
            "executorPublicKey": _public_b64("agent"),
            "now": _iso(NOW),
            # These records carry the Ed25519 proof alone. The escrow cases
            # that are about the default give records with both proofs.
            "requirePostQuantum": False,
        }
        out.update(extra)
        return out

    seen_long_ago = _iso(opened)
    cases: List[Dict[str, Any]] = []

    def add(name: str, request: Dict[str, Any], expected: Any) -> None:
        cases.append({"name": name, "request": request, "expected": expected})

    add(
        "backdated_risky_no_witness_default",
        call(done, risky),
        "window_not_witnessed" if d.REQUIRE_WITNESS_BY_DEFAULT else None,
    )
    add(
        "backdated_risky_no_witness_asked",
        call(done, risky, requireWitness=True),
        "window_not_witnessed",
    )
    add("backdated_risky_agents_word_taken", call(done, risky, requireWitness=False), None)
    add(
        "backdated_risky_seen_an_hour_ago",
        call(done, risky, seenAt=_iso(NOW - timedelta(hours=1))),
        "challenge_window_not_elapsed",
    )
    add("risky_seen_two_days_ago", call(done, risky, seenAt=seen_long_ago), None)
    add("reversible_no_witness_default", call(done_again, again), None)
    add(
        "veto_newer_key_checker_holds_older",
        call(
            done,
            risky,
            seenAt=seen_long_ago,
            vetoes=[veto_new],
            vetoPublicKeys={BOSS: _public_b64("boss")},
        ),
        "veto_not_checked:issuer=" + BOSS,
    )
    add(
        "veto_newer_key_checker_holds_newer",
        call(
            done,
            risky,
            seenAt=seen_long_ago,
            vetoes=[veto_new],
            vetoPublicKeys={BOSS: _public_b64("boss_2")},
        ),
        "vetoed",
    )
    add(
        "veto_kept_after_reannounce_with_key",
        call(done_again, again, vetoes=[veto_old], vetoPublicKeys={BOSS: _public_b64("boss")}),
        "vetoed",
    )
    add(
        "veto_kept_after_reannounce_no_key",
        call(done_again, again, vetoes=[veto_old]),
        None,
    )
    add(
        "reannounce_with_first_kept",
        call(done_again, again, otherIntents=[risky]),
        "intent_weakened",
    )
    add(
        "kept_announcement_other_agent_key",
        call(done_again, again, otherIntents=[kept_other_key]),
        "other_intent_not_checked",
    )
    # The agent changed the key behind the same key id.
    kept_same_id_old_key = _fixed(risky, _Party(AGENT, "agent_2", AGENT + "#key-1"), opened)
    add(
        "kept_announcement_same_key_id_after_key_change",
        call(done_again, again, otherIntents=[kept_same_id_old_key]),
        "other_intent_not_checked",
    )
    add(
        "kept_announcement_proof_set",
        call(done_again, again, otherIntents=[dict(risky, proof=[risky["proof"]])]),
        "intent_weakened",
    )
    # A kept announcement whose wait or people cannot be read takes more care.
    # Apart from that one member it takes the same care as the one executed.
    for label, change in (
        ("wait_as_text", {"minSeconds": "86400"}),
        ("wait_with_a_fraction", {"minSeconds": 86400.5}),
        ("people_as_text", {"vetoAuthorities": BOSS}),
    ):
        unreadable = json.loads(json.dumps(again))
        unreadable["id"] = "urn:uuid:00000000-0000-4000-8000-0000000000e1"
        unreadable["credentialSubject"]["challengeWindow"].update(change)
        add(
            f"kept_announcement_{label}",
            call(done_again, again, otherIntents=[_fixed(unreadable, agent, NOW)]),
            "intent_weakened",
        )
        add(
            f"kept_announcement_{label}_after_signing",
            call(done_again, again, otherIntents=[unreadable]),
            "other_intent_not_checked",
        )
    # -- the checker's clock, the wait and the announcement --------------------
    tomorrow = _fixed(
        d.execute(
            agent,
            intent_credential=risky,
            closed_at=NOW + timedelta(days=1),
            credential_id="urn:uuid:00000000-0000-4000-8000-000000000005",
            post_quantum=False,
        ),
        agent,
        NOW + timedelta(days=1),
    )
    add("closed_tomorrow", call(tomorrow, risky, seenAt=seen_long_ago), "closed_in_future")

    for label, edit in (
        ("wait_zero", lambda w: w.update(minSeconds=0)),
        ("wait_absent", lambda w: w.pop("minSeconds")),
        ("wait_negative", lambda w: w.update(minSeconds=-1)),
    ):
        body = json.loads(json.dumps(risky))
        edit(body["credentialSubject"]["challengeWindow"])
        no_wait = _fixed(body, agent, opened)
        add(
            f"risky_{label}",
            call(_executed(agent, no_wait, "06"), no_wait, seenAt=seen_long_ago),
            "window_missing",
        )

    other_ref = json.loads(json.dumps(done))
    other_ref["credentialSubject"]["intentRef"] = "urn:uuid:00000000-0000-4000-8000-0000000000ff"
    other_ref = _fixed(other_ref, agent, NOW)
    add("intent_ref_other", call(other_ref, risky, seenAt=seen_long_ago), "intent_mismatch")
    signed_by_other_key = _fixed(risky, agent_2, opened)
    add(
        "announcement_other_key_not_given",
        call(_executed(agent, signed_by_other_key, "07"), signed_by_other_key),
        "intent_not_checked",
    )
    add(
        "announcement_other_key_given",
        call(
            _executed(agent, signed_by_other_key, "07"),
            signed_by_other_key,
            intentPublicKey=_public_b64("agent_2"),
            seenAt=seen_long_ago,
        ),
        None,
    )

    # -- vetoes ----------------------------------------------------------------
    add(
        "veto_listed_no_key",
        call(done, risky, seenAt=seen_long_ago, vetoes=[veto_old]),
        "veto_not_checked:issuer=" + BOSS,
    )
    broken = json.loads(json.dumps(veto_old))
    broken["proof"]["proofValue"] = "z" + "1" * 80
    add(
        "veto_broken_signature_current_key",
        call(
            done,
            risky,
            seenAt=seen_long_ago,
            vetoes=[broken],
            vetoPublicKeys={BOSS: _public_b64("boss")},
        ),
        "veto_not_checked:issuer=" + BOSS,
    )
    odd_name = "did:web:x\nvetoed"
    odd = json.loads(json.dumps(risky))
    odd["id"] = "urn:uuid:00000000-0000-4000-8000-000000000008"
    odd["credentialSubject"]["challengeWindow"]["vetoAuthorities"] = [odd_name]
    odd = _fixed(odd, agent, opened)
    odd_veto = json.loads(json.dumps(veto_old))
    odd_veto["issuer"] = odd_name
    add(
        "veto_listed_name_not_plain_did",
        call(_executed(agent, odd, "08"), odd, seenAt=seen_long_ago, vetoes=[odd_veto]),
        "veto_not_checked",
    )
    long_name = "did:web:" + "a" * 249
    long = json.loads(json.dumps(risky))
    long["id"] = "urn:uuid:00000000-0000-4000-8000-00000000000b"
    long["credentialSubject"]["challengeWindow"]["vetoAuthorities"] = [long_name]
    long = _fixed(long, agent, opened)
    long_veto = json.loads(json.dumps(veto_old))
    long_veto["issuer"] = long_name
    add(
        "veto_listed_name_too_long",
        call(_executed(agent, long, "0b"), long, seenAt=seen_long_ago, vetoes=[long_veto]),
        "veto_not_checked",
    )
    forger = _Party(BOSS, "escrow", ESCROW + "#key-1")
    forged = _fixed(veto_old, forger, veto_at)
    add(
        "veto_in_persons_name_signed_by_somebody_else",
        call(
            done,
            risky,
            seenAt=seen_long_ago,
            vetoes=[forged],
            vetoPublicKeys={BOSS: _public_b64("boss")},
        ),
        "veto_not_checked:issuer=" + BOSS,
    )
    controller = _Party(BOSS, "boss", "did:web:org.example#key-1")
    by_controller_method = _fixed(veto_old, controller, veto_at)
    add(
        "veto_method_under_another_did_stale_key",
        call(
            done,
            risky,
            seenAt=seen_long_ago,
            vetoes=[by_controller_method],
            vetoPublicKeys={BOSS: _public_b64("boss_2")},
        ),
        "veto_not_checked:issuer=" + BOSS,
    )
    add(
        "veto_method_under_another_did_current_key",
        call(
            done,
            risky,
            seenAt=seen_long_ago,
            vetoes=[by_controller_method],
            vetoPublicKeys={BOSS: _public_b64("boss")},
        ),
        "vetoed",
    )

    # A veto changed after signing, in its type or its decision.
    for label, edit in (
        ("decision_allow", lambda v: v["credentialSubject"].update(decision="allow")),
        ("decision_gone", lambda v: v["credentialSubject"].pop("decision")),
        ("type_changed", lambda v: v.update(type=["VerifiableCredential", "VouchVetoCredentialX"])),
        ("subject_in_a_list", lambda v: v.update(credentialSubject=[v["credentialSubject"]])),
    ):
        edited = json.loads(json.dumps(veto_old))
        edit(edited)
        add(
            f"veto_{label}_after_signing",
            call(
                done,
                risky,
                seenAt=seen_long_ago,
                vetoes=[edited],
                vetoPublicKeys={BOSS: _public_b64("boss")},
            ),
            "veto_not_checked:issuer=" + BOSS,
        )
    allowed = json.loads(json.dumps(veto_old))
    allowed["credentialSubject"]["decision"] = "allow"
    add(
        "veto_signed_saying_allow",
        call(
            done,
            risky,
            seenAt=seen_long_ago,
            vetoes=[_fixed(allowed, boss, veto_at)],
            vetoPublicKeys={BOSS: _public_b64("boss")},
        ),
        None,
    )

    # A proof set: the good Ed25519 proof, a broken copy of it, and an entry of
    # another suite (fixed bytes standing in for an ML-DSA-44 proof).
    good_proof = veto_old["proof"]
    broken_proof = dict(good_proof, proofValue="z" + "1" * 80)
    pq_entry = dict(
        good_proof,
        cryptosuite="mldsa44-jcs-2024",
        verificationMethod=BOSS + "#key-1-mldsa44",
        proofValue="u" + "A" * 40,
    )
    for label, proofs, key, expected in (
        ("one_good", [good_proof], "boss", "vetoed"),
        ("ed25519_and_pq", [good_proof, pq_entry], "boss", "vetoed"),
        ("broken_then_good", [broken_proof, good_proof], "boss", "vetoed"),
        (
            "ed25519_and_pq_stale_key",
            [good_proof, pq_entry],
            "boss_2",
            "veto_not_checked:issuer=" + BOSS,
        ),
        ("only_pq", [pq_entry], "boss", "veto_not_checked:issuer=" + BOSS),
        ("empty", [], "boss", "veto_not_checked:issuer=" + BOSS),
    ):
        add(
            f"veto_proof_set_{label}",
            call(
                done,
                risky,
                seenAt=seen_long_ago,
                vetoes=[dict(veto_old, proof=proofs)],
                vetoPublicKeys={BOSS: _public_b64(key)},
            ),
            expected,
        )

    # -- witnesses -------------------------------------------------------------
    escrow = _Party(ESCROW, "escrow", ESCROW + "#key-1")
    deposited = NOW - timedelta(days=2)

    def escrow_receipt(
        by: _Party,
        at: datetime,
        tag: str,
        announcement: Any = None,
        key: Optional[str] = "escrow",
    ) -> Dict[str, Any]:
        """A receipt from ``by``, with both proofs (its ML-DSA key is the one
        named ``key``), or with the Ed25519 proof alone when ``key`` is None."""
        receipt = build_escrow_receipt(
            by,
            agent_did=AGENT,
            committed_digest=d.announcement_digest(announcement or risky),
            deposited_at=at,
            credential_id=f"urn:uuid:00000000-0000-4000-8000-0000000000{tag}",
            post_quantum=False,
        )
        if key is None:
            return _fixed(receipt, by, at)
        body = {k: v for k, v in receipt.items() if k != "proof"}
        body["validFrom"] = d._iso(at)
        return mldsa.sign(body, by, key, at)

    def log_receipt(by: _Party, at: datetime, tag: str) -> Dict[str, Any]:
        log = TransparencyLog()
        for n in range(3):
            log.append({"note": n})
        index = log.append(risky)
        log.append({"note": "later"})
        head = sign_tree_head(
            by,
            log,
            log_id="log-1",
            timestamp=at,
            credential_id=f"urn:uuid:00000000-0000-4000-8000-0000000000{tag}",
            post_quantum=False,
        )
        return {"index": index, "proof": log.inclusion_proof(index), "sth": _fixed(head, by, at)}

    add(
        "witness_escrow_two_days_ago",
        call(
            done,
            risky,
            escrowReceipt=escrow_receipt(escrow, deposited, "b1"),
            escrowPublicKey=_public_b64("escrow"),
            escrowMldsaPublicKey=mldsa.public["escrow"],
        ),
        None,
    )
    add(
        "witness_escrow_an_hour_ago",
        call(
            done,
            risky,
            escrowReceipt=escrow_receipt(escrow, NOW - timedelta(hours=1), "b2"),
            escrowPublicKey=_public_b64("escrow"),
            escrowMldsaPublicKey=mldsa.public["escrow"],
        ),
        "challenge_window_not_elapsed",
    )
    add(
        "witness_escrow_is_the_agent",
        call(
            done,
            risky,
            escrowReceipt=escrow_receipt(agent, deposited, "b3", key="agent"),
            escrowPublicKey=_public_b64("agent"),
            escrowMldsaPublicKey=mldsa.public["agent"],
        ),
        "window_not_witnessed",
    )

    # The escrow's receipt carries both proofs, and both are checked: the
    # ML-DSA one under the escrow's ML-DSA key. A receipt with the Ed25519
    # proof alone is taken only with requirePostQuantum false and no ML-DSA
    # key given.
    risky_both = mldsa.sign(_unsigned(risky), agent, "executor", opened)
    done_both = mldsa.sign(_unsigned(done), agent, "executor", NOW)
    dual = escrow_receipt(escrow, deposited, "b5")
    stripped = dict(dual, proof=dual["proof"][0])
    ed25519_only = escrow_receipt(escrow, deposited, "b6", key=None)
    for name, receipt, extra, expected in (
        ("escrow_both_proofs_key_given", dual, {"mldsa": "escrow"}, None),
        (
            "escrow_both_proofs_key_given_opt_out",
            dual,
            {"mldsa": "escrow", "requirePostQuantum": False},
            None,
        ),
        ("escrow_ml_dsa_proof_taken_off", stripped, {}, "escrow_receipt_invalid"),
        (
            "escrow_ml_dsa_proof_taken_off_key_given",
            stripped,
            {"mldsa": "escrow"},
            "escrow_receipt_invalid",
        ),
        (
            "escrow_ml_dsa_proof_taken_off_key_given_opt_out",
            stripped,
            {"mldsa": "escrow", "requirePostQuantum": False},
            "escrow_receipt_invalid",
        ),
        (
            "escrow_ml_dsa_proof_taken_off_opt_out",
            stripped,
            {"requirePostQuantum": False},
            None,
        ),
        ("escrow_ed25519_alone_default", ed25519_only, {}, "escrow_receipt_invalid"),
        (
            "escrow_ed25519_alone_require_post_quantum",
            ed25519_only,
            {"requirePostQuantum": True},
            "escrow_receipt_invalid",
        ),
        ("escrow_ed25519_alone_opt_out", ed25519_only, {"requirePostQuantum": False}, None),
        ("escrow_both_proofs_no_key", dual, {}, "escrow_receipt_invalid"),
        (
            "escrow_both_proofs_no_key_opt_out",
            dual,
            {"requirePostQuantum": False},
            "escrow_receipt_invalid",
        ),
        ("escrow_both_proofs_wrong_key", dual, {"mldsa": "other"}, "escrow_receipt_invalid"),
    ):
        members = {k: v for k, v in extra.items() if k != "mldsa"}
        if "mldsa" in extra:
            members["escrowMldsaPublicKey"] = mldsa.public[extra["mldsa"]]
        execution, intent = done, risky
        if members.get("requirePostQuantum") is not False:
            execution, intent = done_both, risky_both
            members["executorMldsaPublicKey"] = mldsa.public["executor"]
        request = call(
            execution,
            intent,
            escrowReceipt=receipt,
            escrowPublicKey=_public_b64("escrow"),
            **members,
        )
        if "requirePostQuantum" not in extra:
            del request["requirePostQuantum"]  # the default, true
        add(name, request, expected)

    add(
        "witness_log_two_days_ago",
        call(
            done,
            risky,
            logReceipt=log_receipt(escrow, deposited, "c1"),
            logPublicKey=_public_b64("escrow"),
        ),
        None,
    )
    add(
        "witness_log_an_hour_ago",
        call(
            done,
            risky,
            logReceipt=log_receipt(escrow, NOW - timedelta(hours=1), "c2"),
            logPublicKey=_public_b64("escrow"),
        ),
        "challenge_window_not_elapsed",
    )
    add(
        "witness_log_is_the_agent",
        call(
            done,
            risky,
            logReceipt=log_receipt(agent, deposited, "c3"),
            logPublicKey=_public_b64("agent"),
        ),
        "window_not_witnessed",
    )

    # A witness comes a little after the announcement. The wait starts at the
    # witness, so a closing time a full wait after the agent's own opening time
    # is short of it, whatever the clock skew. A full wait after the witness is
    # accepted.
    on_time_opened = NOW - timedelta(days=1)
    on_time = _fixed(
        d.commit_intent(
            agent,
            intent=WIRE,
            reversibility_class=d.CLASS_IRREVERSIBLE_FINANCIAL,
            min_seconds=900,
            veto_authorities=[BOSS],
            opens_at=on_time_opened,
            credential_id="urn:uuid:00000000-0000-4000-8000-00000000000c",
            post_quantum=False,
        ),
        agent,
        on_time_opened,
    )

    def closed_at(at: datetime, tag: str) -> Dict[str, Any]:
        execution = d.execute(
            agent,
            intent_credential=on_time,
            closed_at=at,
            credential_id=f"urn:uuid:00000000-0000-4000-8000-0000000000{tag}",
            post_quantum=False,
        )
        return _fixed(execution, agent, at)

    two_seconds_late = on_time_opened + timedelta(seconds=2)
    done_on_time = closed_at(on_time_opened + timedelta(seconds=900), "0d")
    done_after_witness = closed_at(two_seconds_late + timedelta(seconds=900), "0e")
    add(
        "closed_short_of_the_witness",
        call(done_on_time, on_time, seenAt=_iso(two_seconds_late)),
        "challenge_window_not_elapsed",
    )
    add(
        "closed_short_of_the_witness_most_skew",
        call(done_on_time, on_time, seenAt=_iso(two_seconds_late), clockSkewSeconds=120),
        "challenge_window_not_elapsed",
    )
    add(
        "closed_short_of_the_witness_no_skew",
        call(done_on_time, on_time, seenAt=_iso(two_seconds_late), clockSkewSeconds=0),
        "challenge_window_not_elapsed",
    )
    add(
        "closed_a_full_wait_after_the_witness",
        call(done_after_witness, on_time, seenAt=_iso(two_seconds_late)),
        None,
    )
    add(
        "closed_a_full_wait_after_the_witness_no_skew",
        call(done_after_witness, on_time, seenAt=_iso(two_seconds_late), clockSkewSeconds=0),
        None,
    )
    # Closing times are whole seconds: a witness half a second into a second
    # lets the agent close in that second's place a full wait later.
    inside_a_second = on_time_opened.strftime("%Y-%m-%dT%H:%M:02.5Z")
    add(
        "witness_inside_a_second_closed_in_its_place",
        call(done_after_witness, on_time, seenAt=inside_a_second),
        None,
    )
    add(
        "witness_inside_a_second_closed_a_second_short",
        call(
            closed_at(on_time_opened + timedelta(seconds=901), "10"),
            on_time,
            seenAt=inside_a_second,
        ),
        "challenge_window_not_elapsed",
    )
    deposited_late = escrow_receipt(escrow, two_seconds_late, "b4", on_time)
    add(
        "escrow_deposit_after_open_closed_short",
        call(
            done_on_time,
            on_time,
            escrowReceipt=deposited_late,
            escrowPublicKey=_public_b64("escrow"),
            escrowMldsaPublicKey=mldsa.public["escrow"],
        ),
        "challenge_window_not_elapsed",
    )
    add(
        "escrow_deposit_after_open_closed_after_it",
        call(
            done_after_witness,
            on_time,
            escrowReceipt=deposited_late,
            escrowPublicKey=_public_b64("escrow"),
            escrowMldsaPublicKey=mldsa.public["escrow"],
        ),
        None,
    )

    # Seen early, but the announcement said its wait starts later. The wait is
    # over on the checker's clock only a full wait after that opening time, even
    # when the closing time the agent wrote is ahead within the skew.
    later_opened = NOW - timedelta(seconds=86400 - 10)
    later = _fixed(
        d.commit_intent(
            agent,
            intent=WIRE,
            reversibility_class=d.CLASS_IRREVERSIBLE_FINANCIAL,
            min_seconds=86400,
            veto_authorities=[BOSS],
            opens_at=later_opened,
            credential_id="urn:uuid:00000000-0000-4000-8000-00000000000f",
            post_quantum=False,
        ),
        agent,
        later_opened,
    )
    later_closed = later_opened + timedelta(seconds=86400)
    done_later = _fixed(
        d.execute(
            agent,
            intent_credential=later,
            closed_at=later_closed,
            credential_id="urn:uuid:00000000-0000-4000-8000-0000000000f1",
            post_quantum=False,
        ),
        agent,
        later_closed,
    )
    add(
        "opening_after_the_witness_counts_on_the_checkers_clock",
        call(done_later, later, seenAt=seen_long_ago),
        "challenge_window_not_elapsed",
    )
    add(
        "opening_after_the_witness_checked_a_full_wait_later",
        call(done_later, later, seenAt=seen_long_ago, now=_iso(later_closed)),
        None,
    )

    # -- a costly action that sets a wait --------------------------------------
    costly = _fixed(
        d.commit_intent(
            agent,
            intent=WIRE,
            reversibility_class=d.CLASS_REVERSIBLE_COSTLY,
            min_seconds=DAY,
            veto_authorities=[BOSS],
            opens_at=opened,
            credential_id="urn:uuid:00000000-0000-4000-8000-000000000009",
            post_quantum=False,
        ),
        agent,
        opened,
    )
    done_costly = _executed(agent, costly, "0a")
    add(
        "costly_wait_no_witness_asked",
        call(done_costly, costly, requireWitness=True),
        "window_not_witnessed",
    )
    add("costly_wait_agents_word_taken", call(done_costly, costly, requireWitness=False), None)
    add(
        "costly_wait_seen_an_hour_ago",
        call(done_costly, costly, seenAt=_iso(NOW - timedelta(hours=1))),
        "challenge_window_not_elapsed",
    )

    # -- the caller's own class rule -------------------------------------------
    add(
        "relabelled_reversible_below_rule",
        call(done_again, again, minClass=d.CLASS_IRREVERSIBLE_FINANCIAL),
        "class_below_minimum",
    )
    add(
        "costly_below_rule",
        call(done_costly, costly, seenAt=seen_long_ago, minClass=d.CLASS_IRREVERSIBLE_EXTERNAL),
        "class_below_minimum",
    )
    add(
        "risky_meets_rule",
        call(done, risky, seenAt=seen_long_ago, minClass=d.CLASS_IRREVERSIBLE_DESTRUCTIVE),
        None,
    )
    return {
        "description": (
            "checkExecution answers for deliberated actions: the default witness rule,"
            " the checker's clock, the wait, the announcement, vetoes, each kind of"
            " witness, kept announcements and the caller's own class rule."
            " Made by generate.py."
        ),
        "requireWitnessByDefault": d.REQUIRE_WITNESS_BY_DEFAULT,
        "mldsaKeys": dict(mldsa.public),
        "cases": cases,
    }


def main() -> None:
    VECTOR.write_text(json.dumps(build(), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {VECTOR}")


if __name__ == "__main__":
    main()
