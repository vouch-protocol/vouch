"""Post-quantum by default (Vouch Protocol 5.0), through the public API.

A new identity holds an Ed25519 key and an ML-DSA key, and signs with both
(two separate proofs in a ``proof`` array). Verifiers refuse a credential
with the Ed25519 proof alone unless they opt out, and a known ML-DSA key
always needs its proof. Each test here tries to get a credential past a
verifier that should refuse it.
"""

from __future__ import annotations

import copy
import re
import types
from typing import Any, Dict

import pytest

from vouch import AgentIdentity, cli
from vouch.crypto import data_integrity_hybrid as hybrid
from vouch.crypto import multikey
from vouch.keys import KeyManager, generate_identity
from vouch.signer import Signer
from vouch.verifier import verify

import _classical

pytestmark = pytest.mark.post_quantum_default

EDDSA = "eddsa-jcs-2022"
ML44 = hybrid.CRYPTOSUITE_MLDSA44
ML65 = hybrid.CRYPTOSUITE_MLDSA65
ML87 = hybrid.CRYPTOSUITE_MLDSA87
COMPOSITE = "hybrid-eddsa-mldsa44-jcs-2026"
NOT_DEFINED = "a proof uses mldsa87-jcs-2024, which the W3C draft does not define yet"
NOT_BASE64URL = "ML-DSA and SLH-DSA keys are now written in base64url (u), as in the W3C draft"
NOT_BASE64URL_RE = re.escape(NOT_BASE64URL)


def _agent(suite: str = ML44) -> AgentIdentity:
    return AgentIdentity(persist=False, post_quantum_suite=suite)


def _sign(agent: AgentIdentity, **options: Any) -> Dict[str, Any]:
    return agent.sign(action="read", target="crm", resource="customers/1", **options)


def _mldsa_public(agent: AgentIdentity) -> bytes:
    pair = agent._keypair.mldsa_keypair()
    assert pair is not None
    return pair[0]


def _check(credential: Any, agent: AgentIdentity, **options: Any) -> Any:
    """What a verifier that knows the agent's Ed25519 key answers. Each test
    checks one credential more than once, so nothing is marked used."""
    return verify(credential, public_key=agent.public_key_jwk, replay_store=False, **options)


def _suites(credential: Dict[str, Any]) -> list:
    return [proof["cryptosuite"] for proof in credential["proof"]]


def _z_multikey(raw: bytes) -> str:
    """The ML-DSA-44 public key as the retired base58btc ("z") Multikey."""
    return "z" + multikey._b58encode(bytes([0x90, 0x24]) + raw)


# --- signing ---------------------------------------------------------------


def test_a_new_identity_signs_two_separate_proofs():
    agent = _agent()
    credential = _sign(agent)
    assert isinstance(credential["proof"], list)
    assert _suites(credential) == [EDDSA, ML44]
    assert agent.verify(credential)[0]
    assert _check(credential, agent, mldsa_public_key=_mldsa_public(agent))[0]


def test_post_quantum_false_signs_one_proof():
    agent = _agent()
    credential = _sign(agent, post_quantum=False)
    assert isinstance(credential["proof"], dict)
    assert credential["proof"]["cryptosuite"] == EDDSA


def test_delegate_carries_both_proofs_by_default():
    root, helper = _agent(), _agent()
    grant = root.delegate(to=helper.did, action="read", target="crm", resource="customers")
    assert _suites(grant) == [EDDSA, ML44]
    one = root.delegate(
        to=helper.did, action="read", target="crm", resource="customers", post_quantum=False
    )
    assert isinstance(one["proof"], dict)


def test_post_quantum_takes_only_true_or_false():
    with pytest.raises(ValueError, match="post_quantum is True or False"):
        _sign(_agent(), post_quantum="yes")


def test_a_signer_without_a_post_quantum_key_refuses_by_default():
    keys = generate_identity(post_quantum=False)
    signer = Signer(private_key=keys.private_key_jwk, did=keys.did)
    intent = {"action": "read", "target": "crm", "resource": "customers/1"}
    with pytest.raises(ValueError) as refused:
        signer.sign(intent)
    text = str(refused.value)
    assert "holds no post-quantum key, so it cannot sign with one" in text
    assert "vouch init --add-post-quantum-key" in text
    assert "post_quantum=False" in text
    # The opt-out still signs, with the Ed25519 proof alone.
    assert isinstance(signer.sign(intent, post_quantum=False)["proof"], dict)


def test_a_key_held_elsewhere_needs_post_quantum_false():
    keys = generate_identity(post_quantum=False)
    inner = Signer(private_key=keys.private_key_jwk, did=keys.did)
    backend = AgentIdentity.from_backend(
        keys.did, inner.get_public_key_jwk(), inner._credential_signer().sign
    )
    with pytest.raises(ValueError):
        _sign(backend)
    assert isinstance(_sign(backend, post_quantum=False)["proof"], dict)


# --- the default verifier ---------------------------------------------------


def test_the_default_verifier_refuses_an_ed25519_only_credential():
    agent = _agent()
    credential = _sign(agent, post_quantum=False)
    ok, passport = _check(credential, agent)
    assert not ok and passport is None
    assert _check(credential, agent).reason == "a post-quantum proof is required"
    assert not agent.verify(credential)[0]


def test_the_opt_out_accepts_ed25519_only_when_no_ml_dsa_key_is_known():
    agent = _agent()
    credential = _sign(agent, post_quantum=False)
    assert _check(credential, agent, require_post_quantum=False)[0]


def test_a_known_ml_dsa_key_needs_its_proof_even_on_the_opt_out():
    agent = _agent()
    credential = _sign(agent, post_quantum=False)
    handed = _check(
        credential, agent, require_post_quantum=False, mldsa_public_key=_mldsa_public(agent)
    )
    assert not handed[0]
    # The identity's own key is known to it.
    assert not agent.verify(credential, require_post_quantum=False)[0]


def test_a_stripped_ml_dsa_proof_is_refused():
    agent = _agent()
    credential = _sign(agent)
    stripped = dict(credential, proof=[credential["proof"][0]])
    assert not _check(stripped, agent)[0]
    single = dict(credential, proof=credential["proof"][0])
    assert not _check(single, agent)[0]
    known = _mldsa_public(agent)
    assert not _check(single, agent, require_post_quantum=False, mldsa_public_key=known)[0]


def test_a_stripped_ed25519_proof_is_refused():
    agent = _agent()
    credential = _sign(agent)
    only_pq = dict(credential, proof=[credential["proof"][1]])
    known = _mldsa_public(agent)
    assert not _check(only_pq, agent, mldsa_public_key=known)[0]
    assert not _check(only_pq, agent, require_post_quantum=False, mldsa_public_key=known)[0]


def test_proofs_swapped_between_two_credentials_are_refused():
    agent = _agent()
    first = _sign(agent)
    second = agent.sign(action="write", target="crm", resource="customers/2")
    swapped = dict(first, proof=[first["proof"][0], second["proof"][1]])
    assert not _check(swapped, agent, mldsa_public_key=_mldsa_public(agent))[0]
    swapped = dict(first, proof=[second["proof"][0], first["proof"][1]])
    assert not _check(swapped, agent, mldsa_public_key=_mldsa_public(agent))[0]


def test_a_wrong_ml_dsa_key_is_refused():
    agent, other = _agent(), _agent()
    credential = _sign(agent)
    assert not _check(credential, agent, mldsa_public_key=_mldsa_public(other))[0]


def test_a_tampered_byte_is_refused():
    agent = _agent()
    credential = _sign(agent)
    key = _mldsa_public(agent)
    value = credential["proof"][1]["proofValue"]
    flipped = value[:40] + ("A" if value[40] != "A" else "B") + value[41:]
    tampered = copy.deepcopy(credential)
    tampered["proof"][1]["proofValue"] = flipped
    assert not _check(tampered, agent, mldsa_public_key=key)[0]
    body = copy.deepcopy(credential)
    body["credentialSubject"]["intent"]["resource"] = "customers/2"
    assert not _check(body, agent, mldsa_public_key=key)[0]


def test_the_old_composite_suite_is_refused():
    agent = _agent()
    credential = _sign(agent)
    composite = copy.deepcopy(credential)
    composite["proof"][1]["cryptosuite"] = COMPOSITE
    assert not _check(composite, agent, mldsa_public_key=_mldsa_public(agent))[0]
    one = dict(credential, proof=dict(credential["proof"][0], cryptosuite=COMPOSITE))
    assert not _check(one, agent, require_post_quantum=False)[0]


# --- levels -------------------------------------------------------------------


def test_ml_dsa_65_signs_and_verifies():
    agent = _agent(ML65)
    assert len(_mldsa_public(agent)) == 1952
    credential = _sign(agent)
    assert _suites(credential) == [EDDSA, ML65]
    assert agent.verify(credential)[0]
    assert _check(credential, agent, mldsa_public_key=_mldsa_public(agent))[0]
    assert multikey.encode_mldsa_public(_mldsa_public(agent)).startswith("u")


@pytest.mark.parametrize("signed_with, labelled", [(ML44, ML65), (ML65, ML44)])
def test_a_level_mismatch_is_refused(signed_with, labelled):
    agent = _agent(signed_with)
    credential = _sign(agent)
    relabelled = copy.deepcopy(credential)
    relabelled["proof"][1]["cryptosuite"] = labelled
    assert not _check(relabelled, agent, mldsa_public_key=_mldsa_public(agent))[0]


def test_a_key_of_the_other_level_is_refused():
    agent44, agent65 = _agent(ML44), _agent(ML65)
    credential = _sign(agent44)
    assert not _check(credential, agent44, mldsa_public_key=_mldsa_public(agent65))[0]


def test_ml_dsa_87_is_refused_while_it_is_off():
    with pytest.raises(ValueError, match=NOT_DEFINED):
        _agent(ML87)
    with pytest.raises(ValueError, match=NOT_DEFINED):
        _agent().sign_post_quantum(
            action="read", target="crm", resource="customers/1", suites=[ML87]
        )
    agent = _agent()
    credential = _sign(agent)
    relabelled = copy.deepcopy(credential)
    relabelled["proof"][1]["cryptosuite"] = ML87
    assert not _check(relabelled, agent, mldsa_public_key=_mldsa_public(agent))[0]


def test_a_z_ml_dsa_key_is_refused():
    agent = _agent()
    raw = _mldsa_public(agent)
    with pytest.raises(ValueError, match=NOT_BASE64URL_RE):
        multikey.decode(_z_multikey(raw))
    credential = _sign(agent)
    assert not _check(credential, agent, mldsa_public_key=_z_multikey(raw))[0]
    # The same key written with "u" verifies.
    assert _check(credential, agent, mldsa_public_key=multikey.encode_mldsa_public(raw))[0]


# --- the command line -----------------------------------------------------------


def _init(**extra: Any) -> int:
    args = {"domain": None, "env": False, "yes": True, "did": None, "no_passphrase": True}
    args.update(extra)
    return cli.cmd_init(types.SimpleNamespace(**args))


def test_vouch_init_refuses_ml_dsa_87_with_the_core_text(capsys):
    assert _init(post_quantum_suite=ML87) == 1
    assert NOT_DEFINED in capsys.readouterr().err
    assert KeyManager().list_identities() == []


def test_vouch_init_makes_an_ml_dsa_65_key(capsys):
    assert _init(domain="agent.example.org", post_quantum_suite=ML65) == 0
    keys = KeyManager().load_identity("did:web:agent.example.org")
    assert len(keys.mldsa_keypair()[0]) == 1952


def test_did_document_lists_the_ml_dsa_key_by_default(capsys):
    assert _init(domain="agent.example.org") == 0
    capsys.readouterr()
    assert cli.main(["did-document", "--did", "did:web:agent.example.org"]) == 0
    listed = capsys.readouterr().out
    assert "#key-2" in listed and '"u' in listed
    assert (
        cli.main(["did-document", "--did", "did:web:agent.example.org", "--no-post-quantum"]) == 0
    )
    assert "#key-2" not in capsys.readouterr().out


def test_vouch_sign_signs_both_proofs_and_no_post_quantum_one(capsys):
    import json

    assert _init(domain="agent.example.org") == 0
    capsys.readouterr()
    assert cli.main(["sign", "read", "--did", "did:web:agent.example.org"]) == 0
    both = json.loads(capsys.readouterr().out)
    assert _suites(both) == [EDDSA, ML44]
    assert (
        cli.main(["sign", "read", "--did", "did:web:agent.example.org", "--no-post-quantum"]) == 0
    )
    one = json.loads(capsys.readouterr().out)
    assert isinstance(one["proof"], dict)


# --- the test suite's own opt-out ---------------------------------------------


def test_the_suite_opt_out_names_every_post_quantum_default():
    """tests/_classical.py turns off every default that signs or requires the
    post-quantum proofs, for tests about something else. A default it does
    not name would leave those tests on the real one, and a name that is gone
    would hide nothing: both fail here."""
    import ast
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[1] / "vouch"
    found = set()
    for path in root.rglob("*.py"):
        parts = path.relative_to(root.parent).with_suffix("").parts
        module = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        item.qualname = f"{node.name}.{item.name}"  # type: ignore[attr-defined]
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            args = node.args
            positional = args.posonlyargs + args.args
            defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
            pairs = list(zip(positional, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
            for arg, default in pairs:
                if arg.arg.replace("_logs", "") in ("post_quantum", "require_post_quantum") and (
                    isinstance(default, ast.Constant) and default.value is True
                ):
                    found.add((module, getattr(node, "qualname", node.name), arg.arg))
    fields = {
        ("vouch.policy", "CredentialPolicy.__init__", "require_post_quantum"),
        ("vouch.profiles.pacing.ordering", "TrustedLog.__init__", "require_post_quantum"),
        ("vouch.guard._freshness", "AuthorityFacts.__init__", "require_post_quantum"),
        (
            "vouch.heartbeat.vitals",
            "HeartbeatVitals.__init__",
            "require_post_quantum_authority_states",
        ),
        ("vouch.heartbeat.vitals", "HeartbeatVitals.__init__", "require_post_quantum"),
        ("vouch.heartbeat.scheduler", "HeartbeatScheduler.__init__", "require_post_quantum"),
        ("vouch.heartbeat.session", "HeartbeatSession.__init__", "post_quantum"),
    }
    assert fields <= set(_classical.DEFAULTS)
    assert found == (set(_classical.DEFAULTS) - fields) | set(_classical.KEPT)
    # Policy defaults are dataclass fields, read through CredentialPolicy().
    from vouch.policy import CredentialPolicy, SigningPolicy

    assert CredentialPolicy().require_post_quantum is True
    assert SigningPolicy().hybrid is True


def _policy(tmp_path: Any, did: str, ed25519: str, credential: str = "") -> Any:
    from vouch.policy import load_policy

    path = tmp_path / "vouch-policy.json"
    trust = '{"allowAnyIssuer": true, "keys": {"%s": "%s"}}' % (did, ed25519)
    path.write_text('{"version": 1, "trust": ' + trust + credential + "}\n")
    return load_policy(str(path), env={})


def test_revoking_a_grant_checks_it_as_the_policy_does(tmp_path: Any) -> None:
    from vouch.delegation.grants import _rule
    from vouch.policy.revoking import signed_problem

    company = _agent()
    worker = _agent()
    grant = company.delegate(
        to=worker.did, action="read", target="crm", resource="reports", post_quantum=False
    )
    ed25519 = company.did.split(":")[-1]
    strict = _policy(tmp_path, company.did, ed25519)
    assert signed_problem(grant, strict) == "a post-quantum proof is required"
    assert signed_problem(grant, None) == "a post-quantum proof is required"
    relaxed = _policy(
        tmp_path, company.did, ed25519, ', "credential": {"requirePostQuantum": false}'
    )
    assert signed_problem(grant, relaxed) is None
    # The core reads the same answer from the policy's text.
    for text, refused in (
        ((tmp_path / "vouch-policy.json").read_text(), False),
        (
            '{"version": 1, "trust": {"allowAnyIssuer": true, "keys": {"%s": "%s"}}}\n'
            % (company.did, ed25519),
            True,
        ),
    ):
        try:
            _rule("revokedEntry", what=grant, now=grant["validFrom"], policyText=text)
            said = ""
        except ValueError as e:
            said = str(e)
        assert ("a post-quantum proof is required" in said) is refused, said
    # Both proofs pass either way, and a stripped ML-DSA proof never does.
    both = company.delegate(to=worker.did, action="read", target="crm", resource="reports")
    assert signed_problem(both, strict) is not None  # its ML-DSA key is not pinned
    pinned = (
        '{"version": 1, "trust": {"allowAnyIssuer": true, "keys": {"%s": {"ed25519": "%s", '
        '"mldsa": "%s"}}}}\n'
        % (company.did, ed25519, multikey.encode_mldsa_public(_mldsa_public(company)))
    )
    (tmp_path / "vouch-policy.json").write_text(pinned)
    from vouch.policy import load_policy

    held = load_policy(str(tmp_path / "vouch-policy.json"), env={})
    assert signed_problem(both, held) is None
    stripped = copy.deepcopy(both)
    stripped["proof"] = [p for p in both["proof"] if p["cryptosuite"] == EDDSA]
    assert signed_problem(stripped, held) is not None
