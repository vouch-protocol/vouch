"""Post-quantum by default where it was still missing in Python.

Tool and MCP calls, fleet chains, roots of trust, robot identities, C2PA
identities, did:webvh logs, the onboard verifier templates and the command
line all sign with two proofs (Ed25519 and ML-DSA) by default, and their
verifiers require the ML-DSA proof. Each test tries to get something past a
check: a stripped proof, a missing or wrong ML-DSA key, or an Ed25519-only
credential with and without the opt-out.
"""

import asyncio
import functools
import json
from typing import Any, Dict

import pytest

from vouch import AgentIdentity, Signer
from vouch.crypto import multikey

pytestmark = pytest.mark.post_quantum_default

ROOT = str(__import__("pathlib").Path(__file__).resolve().parents[1])


def _agent() -> AgentIdentity:
    return AgentIdentity(persist=False)


def _mldsa(agent: AgentIdentity) -> str:
    return agent.signer.public_key_mldsa_multikey()


def _suites(credential: Dict[str, Any]) -> list:
    proof = credential["proof"]
    return [p["cryptosuite"] for p in (proof if isinstance(proof, list) else [proof])]


def _ed25519_only(credential: Dict[str, Any]) -> Dict[str, Any]:
    """The credential with its ML-DSA proof taken off."""
    stripped = json.loads(json.dumps(credential))
    stripped["proof"] = [p for p in credential["proof"] if p["cryptosuite"] == "eddsa-jcs-2022"][0]
    return stripped


def _held_elsewhere(agent: AgentIdentity) -> Signer:
    """A signer whose Ed25519 key lives in a key service (no ML-DSA key)."""
    inner = agent.signer
    return Signer.from_backend(
        did=inner.did, public_key=inner.get_public_key_jwk(), sign=inner._raw_priv.sign
    )


# --- tool calls and MCP calls --------------------------------------------------


def _tool(user: str) -> str:
    return "ok " + user


def test_a_wrapped_tool_signs_two_proofs_by_default_and_one_with_the_opt_out():
    from vouch.autosign import current_credential
    from vouch.integrations._toolsign import CallSigner, wrap_callable

    agent = _agent()
    wrapped = wrap_callable(_tool, "tool", CallSigner("api", signer=agent.signer))
    assert wrapped("bob") == "ok bob"
    assert _suites(current_credential()) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    plain = wrap_callable(_tool, "tool", CallSigner("api", signer=agent.signer, post_quantum=False))
    plain("bob")
    assert _suites(current_credential()) == ["eddsa-jcs-2022"]


def test_signed_signs_two_proofs_and_takes_only_true_or_false():
    from vouch.autosign import current_credential, signed

    agent = _agent()

    @signed(signer=agent.signer)
    def both(user: str) -> str:
        return user

    @signed(signer=agent.signer, post_quantum=False)
    def one(user: str) -> str:
        return user

    both("a")
    assert len(_suites(current_credential())) == 2
    one("a")
    assert _suites(current_credential()) == ["eddsa-jcs-2022"]
    with pytest.raises(ValueError, match="post_quantum is True or False"):
        signed(signer=agent.signer, post_quantum="no")


def test_a_partial_of_a_tool_signed_with_the_opt_out_keeps_its_settings():
    """Wrapping a partial of a signed tool with the same opt-out is no new
    setting, so it is kept as it is. A setting that differs still refuses."""
    from vouch.autosign import current_credential, signed
    from vouch.integrations._toolsign import CallSigner, wrap_callable

    agent = _agent()

    @signed(signer=agent.signer, post_quantum=False)
    def tool(user: str) -> str:
        return "ok " + user

    part = functools.partial(tool)
    kept = wrap_callable(part, "tool", CallSigner("api", signer=agent.signer, post_quantum=False))
    assert kept("bob") == "ok bob"
    assert _suites(current_credential()) == ["eddsa-jcs-2022"]
    with pytest.raises(Exception, match="signed already"):
        wrap_callable(part, "tool", CallSigner("api", signer=agent.signer, valid_seconds=30))


def test_a_partial_of_a_tool_with_two_proofs_refuses_a_new_opt_out():
    from vouch.autosign import signed
    from vouch.integrations._toolsign import CallSigner, wrap_callable

    agent = _agent()

    @signed(signer=agent.signer)
    def tool(user: str) -> str:
        return user

    with pytest.raises(Exception, match="signed already"):
        wrap_callable(
            functools.partial(tool),
            "tool",
            CallSigner("api", signer=agent.signer, post_quantum=False),
        )


def test_an_mcp_call_signs_two_proofs_by_default_and_one_with_the_opt_out():
    from vouch._mcp_sign import CallSigning
    from vouch.guard._resource import CREDENTIAL_META_KEY

    agent = _agent()
    meta = asyncio.run(CallSigning(signer=agent.signer).meta_for("read", {}, "files"))
    assert _suites(meta[CREDENTIAL_META_KEY]) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    plain = CallSigning(signer=agent.signer, post_quantum=False)
    meta = asyncio.run(plain.meta_for("read", {}, "files"))
    assert _suites(meta[CREDENTIAL_META_KEY]) == ["eddsa-jcs-2022"]
    with pytest.raises(ValueError, match="post_quantum is True or False"):
        CallSigning(signer=agent.signer, post_quantum=1)


def test_a_key_held_elsewhere_signs_a_call_only_with_the_opt_out():
    from vouch._mcp_sign import CallSigning
    from vouch.guard._resource import CREDENTIAL_META_KEY

    signer = _held_elsewhere(_agent())
    with pytest.raises(Exception, match="post_quantum=False"):
        asyncio.run(CallSigning(signer=signer, strict=True).meta_for("read", {}, "files"))
    meta = asyncio.run(CallSigning(signer=signer, post_quantum=False).meta_for("read", {}, "files"))
    assert _suites(meta[CREDENTIAL_META_KEY]) == ["eddsa-jcs-2022"]


def test_delegate_signs_two_proofs_and_a_key_held_elsewhere_needs_the_opt_out():
    import vouch

    boss, helper = _agent(), _agent()
    grant = vouch.delegate(
        action="read", target="files", resource="reports", to=helper.did, signer=boss.signer
    )
    assert len(_suites(grant)) == 2
    signer = _held_elsewhere(boss)
    with pytest.raises(Exception, match="post_quantum=False"):
        vouch.delegate(
            action="read", target="files", resource="reports", to=helper.did, signer=signer
        )
    grant = vouch.delegate(
        action="read",
        target="files",
        resource="reports",
        to=helper.did,
        signer=signer,
        post_quantum=False,
    )
    assert _suites(grant) == ["eddsa-jcs-2022"]


# --- fleet chains --------------------------------------------------------------


def _fleet(post_quantum: bool = True):
    from vouch.identity.fleet import enroll_device

    root, phone = _agent(), _agent()
    grant = enroll_device(
        root,
        device_did=phone.did,
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices",
        post_quantum=post_quantum,
    )
    action = phone.sign(
        action="charge",
        target="api.bank",
        resource="https://api.bank/invoices/42",
        parent_credential=grant,
        post_quantum=post_quantum,
    )
    return root, phone, grant, action


def test_a_fleet_chain_passes_with_both_keys_pinned():
    from vouch.identity.fleet import verify_delegated_chain

    root, phone, grant, action = _fleet()
    pins = {root.did: _mldsa(root), phone.did: _mldsa(phone)}
    trusted = {root.did: root.public_key_jwk}
    result = verify_delegated_chain(
        [grant, action], trusted_root=trusted, mldsa_key_resolver=pins.get
    )
    assert result.ok, result.reason


def test_a_fleet_chain_without_a_pin_names_the_credential_that_needs_one():
    from vouch.identity.fleet import verify_delegated_chain

    root, phone, grant, action = _fleet()
    trusted = {root.did: root.public_key_jwk}
    result = verify_delegated_chain([grant, action], trusted_root=trusted)
    assert not result.ok
    assert "credential 0 needs an ML-DSA key" in str(result.reason)


def test_a_fleet_chain_with_a_wrong_pin_is_refused():
    from vouch.identity.fleet import verify_delegated_chain

    root, phone, grant, action = _fleet()
    stranger = _agent()
    pins = {root.did: _mldsa(stranger), phone.did: _mldsa(phone)}
    result = verify_delegated_chain(
        [grant, action], trusted_root={root.did: root.public_key_jwk}, mldsa_key_resolver=pins.get
    )
    assert not result.ok


def test_an_ed25519_only_fleet_chain_needs_the_opt_out():
    from vouch.identity.fleet import verify_delegated_chain

    root, _phone, grant, action = _fleet(post_quantum=False)
    assert _suites(grant) == ["eddsa-jcs-2022"] == _suites(action)
    trusted = {root.did: root.public_key_jwk}
    assert not verify_delegated_chain([grant, action], trusted_root=trusted).ok
    result = verify_delegated_chain(
        [grant, action], trusted_root=trusted, require_post_quantum=False
    )
    assert result.ok, result.reason


def test_a_fleet_root_held_elsewhere_enrolls_only_with_the_opt_out():
    from vouch.identity.fleet import enroll_device

    root, phone = _agent(), _agent()
    signer = _held_elsewhere(root)
    scope = {"action": "charge", "target": "api.bank", "resource": "https://api.bank/x"}
    with pytest.raises(Exception, match="post_quantum=False"):
        enroll_device(signer, device_did=phone.did, **scope)
    grant = enroll_device(signer, device_did=phone.did, post_quantum=False, **scope)
    assert _suites(grant) == ["eddsa-jcs-2022"]


def test_a_fleet_chain_with_a_stripped_proof_is_refused_even_on_the_opt_out():
    from vouch.identity.fleet import verify_delegated_chain

    root, phone, grant, action = _fleet()
    pins = {root.did: _mldsa(root), phone.did: _mldsa(phone)}
    for opt_out in (True, False):
        result = verify_delegated_chain(
            [grant, _ed25519_only(action)],
            trusted_root={root.did: root.public_key_jwk},
            mldsa_key_resolver=pins.get,
            require_post_quantum=opt_out,
        )
        assert not result.ok


# --- roots of trust ------------------------------------------------------------


def _root_chain(post_quantum: bool = True):
    from vouch.identity.root_of_trust import (
        build_agent_identity_credential,
        build_recognized_issuer,
    )

    root, issuer, agent = _agent(), _agent(), _agent()
    recognition = build_recognized_issuer(
        root.signer, issuer_did=issuer.did, post_quantum=post_quantum
    )
    identity = build_agent_identity_credential(
        issuer.signer,
        subject_did=agent.did,
        attributes={"owner": "did:web:acme.example"},
        post_quantum=post_quantum,
    )
    action = agent.sign(
        action="read", target="payments", resource="invoices/42", post_quantum=post_quantum
    )
    pins = {who.did: _mldsa(who) for who in (root, issuer, agent)}
    return root, identity, recognition, action, pins


def test_a_root_of_trust_chain_signs_two_proofs_and_passes_with_pins():
    from vouch.identity.root_of_trust import verify_identity_chain

    root, identity, recognition, action, pins = _root_chain()
    assert len(_suites(identity)) == 2 and len(_suites(recognition)) == 2
    result = verify_identity_chain(
        identity, recognition, trusted_root=root.did, action_credential=action, mldsa_keys=pins
    )
    assert result.ok, result.reason


def test_a_root_of_trust_chain_without_pins_needs_the_keys():
    from vouch.identity.root_of_trust import verify_identity_chain

    root, identity, recognition, _action, _pins = _root_chain()
    result = verify_identity_chain(identity, recognition, trusted_root=root.did)
    assert not result.ok
    assert result.reason.endswith("mldsa_key_missing")


def test_a_root_of_trust_action_is_checked_with_the_agent_pin():
    from vouch.identity.root_of_trust import verify_identity_chain

    root, identity, recognition, action, pins = _root_chain()
    stripped = _ed25519_only(action)
    result = verify_identity_chain(
        identity, recognition, trusted_root=root.did, action_credential=stripped, mldsa_keys=pins
    )
    assert not result.ok
    wrong = {**pins, action["issuer"] if isinstance(action["issuer"], str) else "": _mldsa(root)}
    result = verify_identity_chain(
        identity, recognition, trusted_root=root.did, action_credential=action, mldsa_keys=wrong
    )
    assert not result.ok


def test_an_ed25519_only_root_of_trust_chain_needs_the_opt_out():
    from vouch.identity.root_of_trust import verify_identity_chain

    root, identity, recognition, _action, _pins = _root_chain(post_quantum=False)
    assert _suites(identity) == ["eddsa-jcs-2022"]
    refused = verify_identity_chain(identity, recognition, trusted_root=root.did)
    assert not refused.ok
    assert refused.reason.endswith("post_quantum_required")
    accepted = verify_identity_chain(
        identity, recognition, trusted_root=root.did, require_post_quantum=False
    )
    assert accepted.ok, accepted.reason


def test_a_stripped_root_of_trust_link_is_refused_when_its_key_is_pinned():
    from vouch.identity.root_of_trust import verify_identity_chain

    root, identity, recognition, _action, pins = _root_chain()
    for opt_out in (True, False):
        result = verify_identity_chain(
            _ed25519_only(identity),
            recognition,
            trusted_root=root.did,
            mldsa_keys=pins,
            require_post_quantum=opt_out,
        )
        assert not result.ok


def test_a_root_of_trust_pin_must_be_an_ml_dsa_u_multikey():
    from vouch.identity.root_of_trust import verify_identity_chain

    root, identity, recognition, _action, pins = _root_chain()
    ed25519 = {did: did[len("did:key:") :] for did in pins}
    with pytest.raises(ValueError):
        verify_identity_chain(identity, recognition, trusted_root=root.did, mldsa_keys=ed25519)


def test_a_root_of_trust_held_elsewhere_signs_only_with_the_opt_out():
    from vouch.identity.root_of_trust import build_recognized_issuer

    root, issuer = _agent(), _agent()
    signer = _held_elsewhere(root)
    with pytest.raises(ValueError, match="post_quantum=False"):
        build_recognized_issuer(signer, issuer_did=issuer.did)
    made = build_recognized_issuer(signer, issuer_did=issuer.did, post_quantum=False)
    assert _suites(made) == ["eddsa-jcs-2022"]


def test_a_root_of_trust_bundle_takes_the_same_pins():
    from vouch.identity.root_of_trust import build_identity_bundle, verify_bundle

    root, identity, recognition, action, pins = _root_chain()
    bundle = build_identity_bundle(identity=identity, recognition=recognition, action=action)
    assert not verify_bundle(bundle, trusted_root=root.did).ok
    assert verify_bundle(bundle, trusted_root=root.did, mldsa_keys=pins).ok


# --- robot identities ----------------------------------------------------------


def _robot(post_quantum: bool = True):
    from vouch.identity.root_of_trust import build_recognized_issuer
    from vouch.profiles.robotics import (
        ACTION_ISSUE_ROBOT_IDENTITY,
        SoftwareRootOfTrust,
        build_robot_identity_credential,
        mint_robot_identity,
    )

    root, maker, robot = _agent(), _agent(), _agent()
    recognized = build_recognized_issuer(
        root.signer,
        issuer_did=maker.did,
        recognized_actions=[ACTION_ISSUE_ROBOT_IDENTITY],
        post_quantum=post_quantum,
    )
    hw_root = SoftwareRootOfTrust(seed=bytes([7] * 32), kind="TPM")
    hardware = mint_robot_identity(
        robot.signer, hw_root, make="Acme", model="AR-7", serial="1", post_quantum=post_quantum
    )
    authority = build_robot_identity_credential(
        maker.signer,
        robot_did=robot.did,
        hardware_key_multibase=robot.signer.get_public_key_multikey(),
        attributes={"make": "Acme", "model": "AR-7", "serial": "1"},
        hardware_root_key_multibase=hw_root.public_key_multibase(),
        post_quantum=post_quantum,
    )
    pins = {who.did: _mldsa(who) for who in (root, maker, robot)}
    return root, robot, recognized, hardware, authority, pins


def _robot_check(root, robot, recognized, hardware, authority, **options):
    from vouch.profiles.robotics import verify_robot_identity_chain

    return verify_robot_identity_chain(
        authority,
        recognized,
        hardware,
        trusted_root=root.did,
        robot_public_key=robot.public_key_jwk,
        **options,
    )


def test_a_robot_identity_signs_two_proofs_and_passes_with_pins():
    root, robot, recognized, hardware, authority, pins = _robot()
    assert len(_suites(authority)) == 2
    result = _robot_check(root, robot, recognized, hardware, authority, mldsa_keys=pins)
    assert result.ok, result.reason
    missing = _robot_check(root, robot, recognized, hardware, authority)
    assert not missing.ok and missing.reason.endswith("mldsa_key_missing")
    stripped = _robot_check(
        root, robot, recognized, hardware, _ed25519_only(authority), mldsa_keys=pins
    )
    assert not stripped.ok


def test_an_ed25519_only_robot_identity_needs_the_opt_out():
    root, robot, recognized, hardware, authority, _pins = _robot(post_quantum=False)
    refused = _robot_check(root, robot, recognized, hardware, authority)
    assert not refused.ok and refused.reason.endswith("post_quantum_required")
    accepted = _robot_check(
        root, robot, recognized, hardware, authority, require_post_quantum=False
    )
    assert accepted.ok, accepted.reason


# --- C2PA identities -------------------------------------------------------------


def _signed_image(tmp_path, post_quantum: bool = True, held_elsewhere: bool = False):
    pytest.importorskip("c2pa")
    image = pytest.importorskip("PIL.Image")
    from vouch.profiles.media.c2pa import (
        MediaSigner,
        VouchIdentity,
        generate_self_signed_certificate,
    )

    agent = _agent()
    priv = agent.signer._raw_priv
    chain = generate_self_signed_certificate(priv, "pq")
    src, out = tmp_path / "src.png", tmp_path / "signed.png"
    image.new("RGB", (32, 24), (30, 120, 200)).save(str(src))
    signer = _held_elsewhere(agent) if held_elsewhere else agent.signer
    result = MediaSigner(
        priv,
        chain,
        VouchIdentity(did=agent.did, display_name="Desk"),
        vouch_signer=signer,
        tsa_url=None,
        post_quantum=post_quantum,
    ).sign_image(src, out, title="pq.png")
    return agent, chain, out, result


def _check_image(chain, out, **options):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    from vouch.profiles.media.c2pa import MediaVerifier

    anchor = x509.load_pem_x509_certificates(chain)[-1].public_bytes(serialization.Encoding.PEM)
    return MediaVerifier(check_status=False, trust_anchors=anchor, **options).verify_image(out)


def test_a_c2pa_identity_needs_its_ml_dsa_key(tmp_path):
    agent, chain, out, result = _signed_image(tmp_path)
    assert result.success, result.error
    missing = _check_image(chain, out)
    assert missing.is_valid and not missing.identity_verified
    pinned = _check_image(chain, out, mldsa_keys={agent.did: _mldsa(agent)})
    assert pinned.identity_verified, pinned.identity_error
    other = _agent()
    wrong = _check_image(chain, out, mldsa_keys={agent.did: _mldsa(other)})
    assert not wrong.identity_verified


def test_an_ed25519_only_c2pa_identity_needs_the_opt_out(tmp_path):
    _agent_, chain, out, result = _signed_image(tmp_path, post_quantum=False)
    assert result.success, result.error
    assert not _check_image(chain, out).identity_verified
    accepted = _check_image(chain, out, require_post_quantum=False)
    assert accepted.identity_verified, accepted.identity_error


def test_a_c2pa_key_held_elsewhere_signs_only_with_the_opt_out(tmp_path):
    _a, _c, _o, refused = _signed_image(tmp_path, held_elsewhere=True)
    assert not refused.success
    assert "post_quantum=False" in str(refused.error)
    _a, _c, _o, signed = _signed_image(tmp_path, post_quantum=False, held_elsewhere=True)
    assert signed.success, signed.error


# --- did:webvh -----------------------------------------------------------------


def test_a_did_webvh_log_lists_the_identity_ml_dsa_key_by_default():
    from vouch.did import webvh
    from vouch.keys import generate_identity

    keys = generate_identity()
    did, log = webvh.create_log(keys, "example.com")
    state = json.loads(log.decode().splitlines()[0])["state"]
    methods = {m["id"]: m for m in state["verificationMethod"]}
    assert methods[did + "#key-2"]["publicKeyMultibase"] == multikey.encode_mldsa_public(
        keys.mldsa_keypair()[0]
    )
    _, plain = webvh.create_log(keys, "example.com", post_quantum=False)
    state = json.loads(plain.decode().splitlines()[0])["state"]
    assert [m["id"].split("#")[1] for m in state["verificationMethod"]] == ["key-1"]


# --- the onboard verifier templates --------------------------------------------


def test_the_onboard_verifiers_of_an_ed25519_only_issuer_opt_out_on_purpose():
    from vouch.tools.onboard import _verifier_post_quantum_values

    assert (
        "require_post_quantum=False" in _verifier_post_quantum_values("python", None)["GATE_CALL"]
    )
    assert (
        "requirePostQuantum: false"
        in _verifier_post_quantum_values("typescript", None)["PQ_VERIFY_ARG"]
    )
    assert (
        "signer.WithRequirePostQuantum(false)"
        in _verifier_post_quantum_values("go", None)["PQ_VERIFY_OPTION"]
    )
    # An issuer with both keys gets the ML-DSA key pinned, never the opt-out.
    key = multikey.encode_mldsa_public(_agent().signer.public_key_mldsa())
    both = json.dumps(_verifier_post_quantum_values("python", key))
    assert "require_post_quantum=False" not in both and "ISSUER_MLDSA_KEY" in both


# --- the command line ----------------------------------------------------------
#
# Each command runs in its own process, with its own HOME and VOUCH_DIR, as a
# person runs it: never the real keystore.


@pytest.fixture()
def home(tmp_path):
    (tmp_path / "work").mkdir()
    return tmp_path


def _run(home, folder, *argv):
    import os
    import subprocess
    import sys

    env = {k: v for k, v in os.environ.items() if not k.startswith("VOUCH_")}
    env.update(
        HOME=str(home),
        VOUCH_DIR=str(home / folder),
        PYTHONPATH=os.pathsep.join(filter(None, [ROOT, env.get("PYTHONPATH")])),
    )
    done = subprocess.run(
        [sys.executable, "-m", "vouch.cli", *argv],
        cwd=str(home / "work"),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return done.returncode, done.stdout, done.stderr


def _init(home, folder):
    assert _run(home, folder, "init", "--yes")[0] == 0
    did = _run(home, folder, "whoami")[1].strip()
    code, key, err = _run(home, folder, "whoami", "--mldsa-key")
    assert code == 0, err
    return did, key.strip()


def test_whoami_prints_the_ml_dsa_key_and_verify_pins_it(home):
    did, key = _init(home, "alice")
    assert key.startswith("u")
    assert multikey.decode(key)[0] == "ML-DSA-44"
    intent = '{"action": "read", "target": "t", "resource": "r"}'
    code, out, err = _run(home, "alice", "sign", intent, "--json")
    assert code == 0, err
    (home / "work" / "c.json").write_text(out.strip())
    ed25519 = did[len("did:key:") :]
    code, _, err = _run(home, "verifier", "verify", "c.json", "--key", ed25519)
    assert code == 1 and "no ML-DSA key" in err + _
    code, _, err = _run(
        home, "verifier", "verify", "c.json", "--key", ed25519, "--mldsa-key", f"{did}={key}"
    )
    assert code == 0, err
    other = multikey.encode_mldsa_public(_agent().signer.public_key_mldsa())
    code, _, _ = _run(
        home, "verifier", "verify", "c.json", "--key", ed25519, "--mldsa-key", f"{did}={other}"
    )
    assert code == 1


@pytest.mark.parametrize(
    "pin",
    [
        "no-equals",
        "did:key:z6Mk=",
        "did:key:z6Mkx=z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    ],
)
def test_a_bad_ml_dsa_pin_is_refused(home, pin):
    (home / "work" / "c.json").write_text("{}")
    code, _, err = _run(home, "verifier", "verify", "c.json", "--mldsa-key", pin)
    assert code == 1
    assert err.startswith("Error: --mldsa-key ")


def test_trust_pins_an_ml_dsa_key_under_a_root(home):
    root, root_key = _init(home, "root")
    agent, agent_key = _init(home, "agent")
    assert root != agent
    code, out, _ = _run(home, "server", "policy", "init", "--root", root)
    assert code == 0 and f"vouch trust --mldsa-key {root}=KEY" in out
    code, out, err = _run(home, "server", "trust", root, "--mldsa-key", f"{root}={root_key}")
    assert code == 0, err
    assert "stay refused" not in out
    code, out, err = _run(home, "server", "trust", "--mldsa-key", f"{agent}={agent_key}")
    assert code == 0, err
    assert out.startswith("Pinned: the ML-DSA key of")
    policy = json.loads((home / "work" / "vouch-policy.json").read_text())
    keys = policy["trust"]["keys"]
    assert keys[agent] == {"ed25519": agent[len("did:key:") :], "mldsa": agent_key}
    assert keys[root]["mldsa"] == root_key
    code, out, _ = _run(home, "server", "trust", "--mldsa-key", f"{agent}={agent_key}")
    assert code == 0 and out.startswith("Already pinned")


def test_trust_refuses_a_pin_that_would_let_someone_call_on_their_own(home):
    agent, agent_key = _init(home, "agent")
    code, _, err = _run(home, "server", "trust", "--mldsa-key", f"{agent}={agent_key}")
    assert code == 1
    assert "would let it call on its own" in err
    code, _, err = _run(home, "server", "trust", "--mldsa-key", f"did:web:acme.example={agent_key}")
    assert code == 1
    assert "is not a did:key" in err


# --- policy rules in code --------------------------------------------------------


def test_rules_pin_an_identity_ml_dsa_key_and_a_verifier_needs_its_proof():
    from vouch.exceptions import PolicyError
    from vouch.policy import Rules

    boss = _agent()
    rules = Rules(target="crm", roots=[boss.did]).trust_key(boss)
    pinned = rules.policy().trust.keys[boss.did]
    assert pinned.mldsa == _mldsa(boss)
    assert pinned.ed25519 == boss.signer.get_public_key_multikey()
    with pytest.raises(PolicyError, match="pinned twice"):
        rules.trust_key(boss)
    with pytest.raises(PolicyError):
        Rules(target="crm").trust_key(boss.did, boss.signer.get_public_key_multikey(), "z6Mk")
    with pytest.raises(TypeError):
        Rules(target="crm").trust_key(boss.did)
    # The pinned key checks the post-quantum proof, and a stripped one is refused.
    from vouch.verifier import Verifier

    resolver = {boss.did: pinned.mldsa}.get
    signed = boss.sign(action="read", target="crm", resource="customers/7")
    ok = Verifier.verify(signed, boss.public_key_jwk, mldsa_key_resolver=resolver)
    assert ok.valid, ok.reason
    stripped = Verifier.verify(
        _ed25519_only(signed),
        boss.public_key_jwk,
        mldsa_key_resolver=resolver,
        require_post_quantum=False,
    )
    assert not stripped.valid


def test_a_chain_with_an_unknown_ml_dsa_key_is_refused_as_missing_mldsa_key():
    """The refusal code is missing_mldsa_key, for every ML-DSA level (it was
    missing_mldsa44_key)."""
    from vouch.verifier import Verifier

    root, phone, _grant, action = _fleet()
    pins = {phone.did: _mldsa(phone)}
    outcome = Verifier.verify(
        action, phone.public_key_jwk, trusted_root=[root.did], mldsa_key_resolver=pins.get
    )
    assert not outcome.valid
    assert outcome.reason == "missing_mldsa_key"
