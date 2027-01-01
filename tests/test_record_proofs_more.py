"""The records test-vectors/record-proofs does not hold as one case each: an
execution and a veto, the AI's own attestations inside a manifest, a history's
signed heads, a policy's snapshot, Amnesia's attestations and a trusted
authority's pin."""

from __future__ import annotations

import argparse
import copy
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch import Signer, generate_identity
from vouch.accountability import history as h
from vouch.accountability.audit_trail import AuditTrail, signed_head
from vouch.accountability.transparency import (
    TransparencyLog,
    check_consistency,
    check_inclusion,
    sign_tree_head,
)
from vouch.crypto.record_proofs import issuer_problem, sign_record
from vouch.heartbeat.vitals import HeartbeatVitals
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.integrations.amnesia import attest_decision, attest_decision_from_log
from vouch.profiles.media import attribution as attr
from vouch.profiles.media import attribution_cli
from vouch.profiles.reasoning import LocalEscrow
from vouch.profiles.reasoning import deliberation as d
from vouch.profiles.reasoning.caveats import build_capability, verify_capability
from vouch.profiles.reputation.ledger import LedgerError, ReputationLedger
from vouch.profiles.reputation.policy import ReputationPolicy, evaluate_reputation
from vouch.profiles.reputation.receipts import build_state_receipt
from vouch.servers.vitals import server as vitals_server
from vouch.status import authority as au

pytestmark = pytest.mark.post_quantum_default

ED, PQ = "eddsa-jcs-2022", "mldsa44-jcs-2024"


@pytest.fixture(autouse=True)
def _own_folders(tmp_path, monkeypatch):
    monkeypatch.delenv("VOUCH_ATTRIBUTION_KEY_DIR", raising=False)
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "vouch-dir"))


def party(domain: str) -> Signer:
    return Signer.from_keypair(generate_identity(domain=domain))


def keys(signer: Signer) -> Dict[str, str]:
    return {
        "ed25519": signer.get_public_key_multikey(),
        "mldsa": signer.public_key_mldsa_multikey(),
    }


def cut(record: Dict[str, Any], keep: int = 0) -> Dict[str, Any]:
    """The record with one of its two proofs taken off."""
    return dict(record, proof=record["proof"][keep])


def swapped(record: Dict[str, Any], stranger: Signer) -> Dict[str, Any]:
    """The record with the second proof made by another key, under the name of
    the right one."""
    body = {k: v for k, v in record.items() if k != "proof"}
    other = sign_record(stranger, body)["proof"][1]
    other["verificationMethod"] = record["proof"][1]["verificationMethod"]
    return dict(record, proof=[record["proof"][0], other])


# --- executions and vetoes ---------------------------------------------------

OPENED = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=2)


@pytest.fixture(scope="module")
def deed() -> Dict[str, Any]:
    agent, boss = party("agent.example.com"), party("boss.example.com")
    intent = d.commit_intent(
        agent,
        intent={"action": "pay", "target": "account:1"},
        reversibility_class=d.CLASS_IRREVERSIBLE_FINANCIAL,
        min_seconds=60,
        veto_authorities=[boss.get_did()],
        opens_at=OPENED,
    )
    return {
        "agent": agent,
        "boss": boss,
        "stranger": party("stranger.example.com"),
        "intent": intent,
        "execution": d.execute(agent, intent_credential=intent),
        "veto": d.veto_intent(boss, intent_credential=intent, reason="no"),
    }


def run(deed: Dict[str, Any], execution: Any = None, intent: Any = None, **more: Any) -> Any:
    options: Dict[str, Any] = {
        "executor_mldsa_public_key": deed["agent"].public_key_mldsa_multikey(),
        "seen_at": OPENED,
    }
    options.update(more)
    return d.check_execution(
        execution or deed["execution"],
        intent or deed["intent"],
        deed["agent"].get_public_key_multikey(),
        **options,
    )


def test_an_execution_with_the_executors_ml_dsa_key_needs_both_proofs(deed) -> None:
    assert run(deed) is None
    for bad in (
        cut(deed["execution"]),
        cut(deed["execution"], keep=1),
        swapped(deed["execution"], deed["stranger"]),
    ):
        assert run(deed, execution=bad) is not None
        # False takes the Ed25519 proof alone, but an ML-DSA proof that is
        # there must hold under the executor's key: a swapped one is refused.
        lone = isinstance(bad["proof"], dict) and bad["proof"]["cryptosuite"] == ED
        alone = run(deed, execution=bad, require_post_quantum=False)
        assert (alone is None) is lone
    assert run(deed, intent=cut(deed["intent"])) is not None
    # No key for the second proof, or another's: no. The agent's identity has both.
    mine = {"executor_public_key": deed["agent"], "executor_mldsa_public_key": None}
    assert d.check_execution(deed["execution"], deed["intent"], seen_at=OPENED, **mine) is None
    assert run(deed, executor_mldsa_public_key=None) is not None
    other = deed["stranger"].public_key_mldsa_multikey()
    assert run(deed, executor_mldsa_public_key=other) is not None


def test_an_older_execution_is_read_with_the_opt_out(deed) -> None:
    older = {"execution": cut(deed["execution"]), "intent": cut(deed["intent"])}
    for more in ({}, {"executor_mldsa_public_key": None}):
        assert run(deed, **older, **more) is not None
        # None is the default here, as in 5.0.0.
        assert run(deed, require_post_quantum=None, **older, **more) is not None
        assert run(deed, require_post_quantum=False, **older, **more) is None


def test_a_veto_that_does_not_check_never_lets_the_action_through(deed) -> None:
    boss = deed["boss"]
    did = boss.get_did()
    given = {
        "veto_public_keys": {did: boss.get_public_key_multikey()},
        "veto_mldsa_public_keys": {did: boss.public_key_mldsa_multikey()},
    }
    assert run(deed, vetoes=[deed["veto"]], **given) == d.REASON_VETOED
    for bad in (cut(deed["veto"]), swapped(deed["veto"], deed["stranger"])):
        assert run(deed, vetoes=[bad], **given) is not None
    only_first = {"veto_public_keys": given["veto_public_keys"]}
    older = {"require_post_quantum": False}
    for veto in (deed["veto"], cut(deed["veto"])):
        assert run(deed, vetoes=[veto], **only_first) is not None
        assert run(deed, vetoes=[veto], **only_first, **older) == d.REASON_VETOED
    whole = {"veto_public_keys": {did: boss}}
    assert run(deed, vetoes=[deed["veto"]], **whole) == d.REASON_VETOED


def test_an_agent_is_no_witness_of_its_own_whatever_form_its_key_has(deed) -> None:
    """The escrow's key is compared with the agent's, also when either is given
    as an identity."""
    agent = deed["agent"]
    witness = deed["stranger"]
    renamed = Signer(
        private_key=json.dumps(json.loads(agent._key.export_private())),
        did="did:web:other.example.com",
        mldsa_keypair=(agent.public_key_mldsa(), agent._mldsa_secret),
    )

    def seen_by(escrow: Signer, executor: Any, key: Any, mldsa: Any = None) -> Any:
        receipt = LocalEscrow(escrow).deposit(
            agent_did=agent.get_did(),
            committed_digest=d.announcement_digest(deed["intent"]),
            deposited_at=OPENED,
        )
        return d.check_execution(
            deed["execution"],
            deed["intent"],
            executor,
            escrow_receipt=receipt,
            escrow_public_key=key,
            escrow_mldsa_public_key=mldsa,
        )

    assert seen_by(witness, agent, witness) is None
    bare = (renamed.get_public_key_multikey(), renamed.public_key_mldsa_multikey())
    assert seen_by(renamed, agent, *bare) == d.REASON_WINDOW_NOT_WITNESSED
    assert seen_by(renamed, agent, renamed) == d.REASON_WINDOW_NOT_WITNESSED


# --- the AI's attestations inside a manifest ---------------------------------


@pytest.fixture
def written(tmp_path) -> Dict[str, Any]:
    person = party("dev.example.com")
    session = attr.AttributionSession(tmp_path / "session", model="m")
    session.record_edit("a.py", "x = 1\n")
    manifest = session.finalize({"a.py": "x = 1\ny = 2\n"}, person)
    return {"person": person, "session": session, "manifest": manifest}


def check_manifest(written: Dict[str, Any], manifest: Any = None, **more: Any) -> Any:
    options: Dict[str, Any] = {
        "ai_public_key_jwk": written["session"].ai_public_key_jwk,
        "human_mldsa_public_key": written["person"].public_key_mldsa_multikey(),
        "ai_mldsa_public_key": written["session"].ai_mldsa_public_key,
    }
    options.update(more)
    return attr.verify_manifest(
        manifest or written["manifest"], written["person"].get_public_key_jwk(), **options
    )


def test_the_ais_attestations_carry_two_proofs_too(written) -> None:
    (attestation,) = written["manifest"]["aiAttestations"]
    assert [p["cryptosuite"] for p in attestation["proof"]] == [ED, PQ]
    good = check_manifest(written)
    assert good.ok, good.reasons
    # The person's identity has both their keys.
    known = {
        "ai_public_key_jwk": written["session"].ai_public_key_jwk,
        "ai_mldsa_public_key": written["session"].ai_mldsa_public_key,
    }
    assert attr.verify_manifest(written["manifest"], written["person"], **known).ok
    # The key the manifest names for the AI's second proof is only a claim.
    assert not check_manifest(written, ai_mldsa_public_key=None).ok
    other = party("other.example.com").public_key_mldsa_multikey()
    assert not check_manifest(written, ai_mldsa_public_key=other).ok


def test_an_ai_attestation_with_a_proof_taken_off_is_refused(written) -> None:
    manifest = {k: v for k, v in written["manifest"].items() if k != "proof"}
    manifest = copy.deepcopy(manifest)
    manifest["aiAttestations"][0] = cut(manifest["aiAttestations"][0])
    # The person signs the cut manifest, so only the AI's part is wrong.
    signed = sign_record(written["person"], manifest)
    assert not check_manifest(written, signed).ok


def test_an_older_session_gets_its_second_key(tmp_path) -> None:
    folder = tmp_path / "older"
    attr.AttributionSession(folder, model="m")
    path = attr.ai_key_path(folder)
    saved = json.loads(path.read_text(encoding="utf-8"))
    for name in ("mldsaPublicKey", "mldsaPrivateKey"):
        saved.pop(name, None)
    path.write_text(json.dumps(saved), encoding="utf-8")
    one = attr.AttributionSession(folder, model="m", post_quantum=False)
    assert one.ai_public_key_jwk == saved["publicKeyJwk"] and one.ai_mldsa_public_key is None
    again = attr.AttributionSession(folder, model="m")
    assert again.ai_mldsa_public_key.startswith("u")
    kept = json.loads(path.read_text(encoding="utf-8"))
    assert kept["publicKeyJwk"] == saved["publicKeyJwk"]
    # And it is the same one the next time.
    assert attr.AttributionSession(folder).ai_mldsa_public_key == again.ai_mldsa_public_key


def test_the_key_a_manifest_names_for_the_ai_asks_for_both(written) -> None:
    """With ``trust_manifest_ai_key`` the manifest's own keys are used, for both
    proofs."""
    trusting = {
        "ai_public_key_jwk": None,
        "ai_mldsa_public_key": None,
        "trust_manifest_ai_key": True,
    }
    assert check_manifest(written, **trusting).ok
    bare = {k: v for k, v in written["manifest"].items() if k != "proof"}
    # With one signature enough, a second one that is there still has to hold.
    for change, alone in ((cut, True), (lambda a: swapped(a, party("o.example.com")), False)):
        manifest = copy.deepcopy(bare)
        manifest["aiAttestations"][0] = change(manifest["aiAttestations"][0])
        signed = sign_record(written["person"], manifest)
        assert not check_manifest(written, signed, **trusting).ok
        older = check_manifest(written, signed, require_post_quantum=False, **trusting)
        assert older.ok is alone, older.reasons


# --- a history's signed heads ------------------------------------------------


def _history(trail: str, head: Dict[str, Any], boss: Signer, **more: Any) -> List[Any]:
    options = {"audit_head_key": boss.get_public_key_multikey(), **more}
    records = h.build_history(
        "did:web:agent.example.com",
        audit_trails=[trail],
        audit_heads=[head],
        audit_head_signers=[boss.get_did()],
        **options,
    )
    return sorted({(r.status, r.reason) for r in records}, key=str)


def test_a_history_checks_both_proofs_of_an_audit_head(tmp_path, caplog) -> None:
    boss, stranger = party("boss.example.com"), party("stranger.example.com")
    path = str(tmp_path / "trail.jsonl")
    trail = AuditTrail(path)
    trail.append("read", "did:web:agent.example.com", "file")
    head = signed_head(trail, boss)
    pinned = {"mldsa_keys": {boss.get_did(): boss.public_key_mldsa_multikey()}}
    good, alone = [(h.VERIFIED, None)], cut(head)
    assert _history(path, head, boss, **pinned) == good
    unchecked = (h.UNVERIFIABLE, "post_quantum_proof_not_checked")
    assert _history(path, head, boss) == [unchecked]
    ((status, _),) = _history(path, swapped(head, stranger), boss, **pinned)
    assert status == h.FAILED
    # The signer's own identity brings both keys.
    whole = {"audit_head_key": None, "keys": {boss.get_did(): boss}}
    assert _history(path, head, boss, **whole) == good
    assert _history(path, head, boss, audit_head_key=boss) == good
    # One signature is never enough unless the caller says so.
    missing = "post_quantum_proof_missing"
    assert _history(path, alone, boss, **pinned) == [(h.FAILED, missing)]
    assert _history(path, alone, boss) == [(h.UNVERIFIABLE, missing)]
    assert "vouch history --no-require-post-quantum" in caplog.text
    for asked in ({}, pinned):
        assert _history(path, alone, boss, require_post_quantum=False, **asked) == good
        assert _history(path, head, boss, require_post_quantum=False, **asked) == good


# --- reputation under a policy ----------------------------------------------


def test_a_policy_reads_a_snapshot_with_both_keys() -> None:
    bank, judge = party("bank.example.com"), party("judge.example.com")
    agent = "did:web:agent.example.com"
    receipt = build_state_receipt(
        bank, agent=agent, interaction_id="1", action="pay", result="success"
    )
    known = {bank.get_did(): keys(bank)}

    def ledger(**more: Any) -> ReputationLedger:
        return ReputationLedger(resolver=lambda did: known[did]["ed25519"], **more)

    both = ledger(mldsa_key_resolver=lambda did: known[did]["mldsa"])
    assert both.append(receipt)
    second_key = {"mldsa_key_resolver": lambda did: known[did]["mldsa"]}

    def fails(did: str) -> str:
        raise OSError("the network is down")

    for book, bad, why in (
        (ledger(), receipt, "mldsa_key_missing"),
        (ledger(**second_key), cut(receipt), "post_quantum_required"),
        (ledger(), cut(receipt), "post_quantum_required"),
        (ledger(mldsa_key_resolver=lambda did: None), receipt, "mldsa_key_missing"),
        # A lookup that fails is never a step down to one signature.
        (ledger(mldsa_key_resolver=fails), cut(receipt), "looked up"),
        (ledger(mldsa_key_resolver=lambda did: "junk"), cut(receipt), "looked up"),
    ):
        with pytest.raises(LedgerError, match=why):
            book.append(bad)
    assert ledger(require_post_quantum=False).append(cut(receipt))
    assert ledger(mldsa_key_resolver=fails, require_post_quantum=False).append(cut(receipt))

    snapshot = both.snapshot(judge, agent)

    def judged(value: Dict[str, Any], **more: Any) -> bool:
        return evaluate_reputation(
            value,
            ReputationPolicy(min_composite=0.0),
            subject=agent,
            public_key=judge.get_public_key_multikey(),
            **more,
        ).allowed

    second = {"mldsa_public_key": judge.public_key_mldsa_multikey()}
    assert judged(snapshot, **second)
    assert not judged(snapshot)
    assert not judged(cut(snapshot), **second)
    assert not judged(cut(snapshot))
    assert judged(cut(snapshot), require_post_quantum=False)


# --- Amnesia -----------------------------------------------------------------

DECISION = {
    "workspace": "w",
    "decided_at": "2026-12-01T00:00:00Z",
    "diff_hash": "d",
    "policy_hash": "p",
    "overall": "block",
    "rule_decisions": [],
}


def test_an_amnesia_attestation_is_signed_with_both_keys(tmp_path) -> None:
    signer = party("agent.example.com")
    credential = attest_decision(DECISION, signer).credential
    assert [p["cryptosuite"] for p in credential["proof"]] == [ED, PQ]
    public, mldsa = signer.get_public_key_multikey(), signer.public_key_mldsa_multikey()
    assert issuer_problem(credential, public, mldsa_public_key=mldsa) is None
    assert issuer_problem(credential, public) == "mldsa_key_missing"

    ident = generate_identity(domain="old.example.com")
    alone = Signer(private_key=ident.private_key_jwk, did=ident.did)
    with pytest.raises(ValueError, match="post_quantum=False"):
        attest_decision(DECISION, alone)
    log = tmp_path / "blocks.log"
    log.write_text(json.dumps({"ts": "t", "decision": DECISION}) + "\n", encoding="utf-8")
    # A log of decisions says it too, and never answers an empty list.
    with pytest.raises(ValueError, match="post_quantum=False"):
        attest_decision_from_log(str(log), alone)
    (one,) = attest_decision_from_log(str(log), alone, post_quantum=False)
    assert one.credential["proof"]["cryptosuite"] == ED


# --- trusted authorities -----------------------------------------------------


def test_a_trusted_authority_is_pinned_with_both_keys() -> None:
    boss, stranger = party("boss.example.com"), party("stranger.example.com")
    state = au.sign_authority_state(boss, 3, subject_did="did:web:agent.example.com")
    did = boss.get_did()

    def holds(pin: Any, value: Any = state, **more: Any) -> bool:
        return au.verify_authority_state(value, trusted_authorities={did: pin}, **more)[0]

    assert holds(keys(boss))
    assert not holds(boss.get_public_key_multikey())
    assert not holds(dict(keys(boss), mldsa=stranger.public_key_mldsa_multikey()))
    assert not holds(keys(boss), cut(state))
    assert not holds(boss.get_public_key_multikey(), cut(state))
    for pin in (keys(boss), boss.get_public_key_multikey()):
        assert holds(pin, cut(state), require_post_quantum=False)
    assert holds(boss)
    with pytest.raises(ValueError, match="no usable Ed25519 key"):
        holds(stranger)

    epochs = au.AuthorityEpochs({did: keys(boss)})
    assert epochs.publish(state) == 3
    with pytest.raises(ValueError):
        au.AuthorityEpochs({did: keys(boss)}).publish(cut(state))
    # 5.0.0's answer is Ed25519 keys, whatever the pin; the ML-DSA key is beside it.
    raw = au.trusted_authority_keys({did: keys(boss)})
    assert raw == au.trusted_authority_keys({did: boss.get_public_key_multikey()})
    assert all(isinstance(key, Ed25519PublicKey) for key in raw.values())
    pins = au.trusted_authority_pins({did: keys(boss)})
    assert pins[did].ed25519 == raw[did]
    assert pins[did].mldsa == boss.public_key_mldsa_multikey()


def test_a_vitals_service_takes_a_state_with_both_proofs(caplog) -> None:
    boss, stranger = party("boss.example.com"), party("stranger.example.com")
    state = au.sign_authority_state(boss, 3, subject_did="did:web:agent.example.com")
    did = boss.get_did()

    def push(pin: Any, value: Any = state, **more: Any) -> bool:
        service = HeartbeatVitals(
            vitals_did="did:web:vitals.example.com",
            key_resolver=lambda _: None,
            session_lineage="report",
            trusted_authorities={did: pin},
            **more,
        )
        return service.push_authority_state(value)[0]

    older = {"require_post_quantum_authority_states": False}
    assert push(keys(boss))
    assert not push(boss.get_public_key_multikey())
    assert not push(dict(keys(boss), mldsa=stranger.public_key_mldsa_multikey()))
    assert not push(keys(boss), cut(state))
    assert "vouch vitals --no-require-post-quantum-states" in caplog.text
    assert not push(keys(boss), cut(state, keep=1))
    assert not push(keys(boss), swapped(state, stranger))
    assert not push(boss.get_public_key_multikey(), cut(state))
    for pin in (keys(boss), boss.get_public_key_multikey()):
        assert push(pin, cut(state), **older)


def test_content_no_signature_can_cover_is_a_value_error() -> None:
    """The caller's mistake in the record keeps its own class, as in 5.0.0."""
    signer = party("agent.example.com")
    for post_quantum in (True, False):
        with pytest.raises(ValueError, match="64-bit range"):
            sign_record(signer, {"n": 2**70}, post_quantum=post_quantum, error=LedgerError)
    with pytest.raises(LedgerError, match="post_quantum is True or False"):
        sign_record(signer, {"n": 1}, post_quantum=None, error=LedgerError)


def test_the_command_line_pins_both_keys_this_machine_kept(tmp_path, monkeypatch) -> None:
    person = party("person.example.com")
    folder = tmp_path / "session"
    attr.AttributionSession(folder).record_edit("a.py", "x = 1\n")
    manifest = attr.AttributionSession(folder, signing=False).finalize({"a.py": "x = 1\n"}, person)
    monkeypatch.setattr(attribution_cli, "_session_dir", lambda session=None: folder)
    ai_key, ai_mldsa = attribution_cli._pinned_ai_key(argparse.Namespace())
    assert ai_mldsa is not None

    def ok(mldsa: Any) -> bool:
        return attr.verify_manifest(
            manifest,
            person.get_public_key_jwk(),
            ai_key,
            human_mldsa_public_key=person.public_key_mldsa_multikey(),
            ai_mldsa_public_key=mldsa,
        ).ok

    assert ok(ai_mldsa)
    assert not ok(None)
    assert not ok(person.public_key_mldsa_multikey())


def test_a_session_with_a_key_of_its_own_takes_both_keys(tmp_path) -> None:
    ai, person = generate_did_key_identity(), party("person.example.com")
    own = (ai.did, ai.private_key_jwk, ai.public_key_jwk)
    with pytest.raises(attr.AttributionStateError, match="ai_mldsa_keypair=.*post_quantum=False"):
        attr.AttributionSession(tmp_path / "one", *own).record_edit("a.py", "x = 1\n")
    session = attr.AttributionSession(tmp_path / "two", *own, ai_mldsa_keypair=ai.mldsa_keypair())
    session.record_edit("a.py", "x = 1\n")
    manifest = session.finalize({"a.py": "x = 1\n"}, person)
    assert attr.verify_manifest(manifest, person, Signer.from_keypair(ai)).ok
    assert not attr.verify_manifest(
        manifest, person, Signer.from_keypair(generate_did_key_identity())
    ).ok


def test_the_attribute_commands_sign_and_check_both_signatures(tmp_path) -> None:
    home, code = tmp_path / "home", tmp_path / "code"
    home.mkdir()
    code.mkdir()
    env = {k: v for k, v in os.environ.items() if k == "VOUCH_VAULT" or k[:6] != "VOUCH_"}
    root = str(Path(__file__).resolve().parents[1])
    env.update(HOME=str(home), USERPROFILE=str(home), PYTHONPATH=root)

    def run(*argv: str) -> Any:
        done = subprocess.run(argv, cwd=code, env=env, capture_output=True, text=True, timeout=120)
        return done.returncode, done.stdout + done.stderr

    def vouch(*argv: str) -> Any:
        return run(sys.executable, "-m", "vouch.cli", *argv)

    did = "did:web:person.example.com"
    assert vouch("init", "--domain", "person.example.com", "--yes")[0] == 0
    assert run("git", "init", "-q")[0] == 0 and run("git", "config", "vouch.did", did)[0] == 0
    (code / "a.py").write_text("x = 1\n")
    for signed_with, first in (("--post-quantum", 0), ("--no-post-quantum", 1)):
        session = ("--session", signed_with.strip("-"))
        edit = ("a.py", "--after", "x = 1\n", "--model", "m")
        done = vouch("attribute", "record", *edit, *session, signed_with)
        assert done[0] == 0, done[1]
        done = vouch("attribute", "finalize", *session, signed_with)
        assert done[0] == 0, done[1]
        got, said = vouch("attribute", "verify", *session)
        assert got == first, said
        # The way out is a line to copy.
        assert ("use: vouch attribute verify --no-require-post-quantum\n" in said) is bool(first)
        got, said = vouch("attribute", "verify", *session, "--no-require-post-quantum")
        assert got == 0, said


def test_the_vitals_flag_reads_states_with_one_signature() -> None:
    parser = argparse.ArgumentParser()
    vitals_server.add_arguments(parser)
    flag = "--no-require-post-quantum-states"
    assert parser.parse_args([]).require_post_quantum_states is True
    assert parser.parse_args([flag]).require_post_quantum_states is False


def test_a_check_that_gives_a_reason_says_what_the_second_signature_lacks() -> None:
    signer = party("agent.example.com")
    did, key, mldsa = signer.get_did(), keys(signer)["ed25519"], keys(signer)["mldsa"]
    now = datetime.now(timezone.utc)

    log = TransparencyLog()
    log.append({"n": 1})
    head = sign_tree_head(signer, log, log_id="https://log.example.com")
    proof = log.inclusion_proof(0)

    link = build_capability(signer, to="did:web:b.example.com", attenuation={"action": "read"})

    action = {"action": "read", "target": "files"}
    intent = d.commit_intent(signer, intent=action, reversibility_class=d.CLASS_REVERSIBLE)
    done = d.execute(signer, intent_credential=intent)

    def execution(record: Any, announced: Any, executor: Any, more: Any) -> Any:
        return d.check_execution(record, announced, executor, now=now, **more)

    checks = {
        "inclusion": lambda cut_, more: check_inclusion(
            {"n": 1}, 0, cut_(head), proof, log_public_key=key, **_named(more, "log_mldsa")
        ),
        "consistency": lambda cut_, more: check_consistency(
            head, cut_(head), [], log_public_key=key, **_named(more, "log_mldsa")
        ),
        "capability": lambda cut_, more: verify_capability(
            [cut_(link)],
            lambda _: key,
            {"action": "read"},
            root_issuer=did,
            mldsa_key_resolver=lambda _: more.get("mldsa"),
        ),
        "execution": lambda cut_, more: execution(
            cut_(done), intent, key, _named(more, "executor_mldsa")
        ),
        "announcement": lambda cut_, more: execution(
            done, cut_(intent), signer, dict(_named(more, "intent_mldsa"), intent_public_key=key)
        ),
    }
    for name, check in checks.items():
        assert check(copy.deepcopy, {"mldsa": mldsa}) is None, name
        assert check(cut, {"mldsa": mldsa}) == "post_quantum_required", name
        assert check(copy.deepcopy, {}) == "mldsa_key_missing", name


def _named(more: Dict[str, Any], name: str) -> Dict[str, Any]:
    return {f"{name}_public_key": more["mldsa"]} if more else {}
