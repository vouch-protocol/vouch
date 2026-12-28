"""Verifier rules that close ways around the trust settings.

Each test is an attack that used to be accepted:

* a credential that names a parent grant by digest, with no chain, from a
  stranger's did:key, while trusted roots are named;
* ``require_suites`` checked on the credential but not on the grants above it;
* a post-quantum key a resolver knows, whose proof was stripped from the
  credential or from a grant;
* a status list signed with Ed25519 alone deciding revocation for a verifier
  that requires post-quantum proofs;
* a credential text that differs from what was signed only in a member named
  twice;
* a decision request that writes a tightening setting as null.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

import vouch
from vouch import _corecall
from vouch.credential import build_vouch_credential
from vouch.crypto import data_integrity
from vouch.verifier import REASON_UNPINNED_DID_KEY

INTENT = {"action": "read", "target": "t", "resource": "https://api.example/x"}
DIGEST = "sha256:" + "0" * 64


def _signer(post_quantum: bool = False) -> vouch.Signer:
    return vouch.Signer.from_keypair(vouch.generate_identity(post_quantum=post_quantum))


def _hand_signed(signer: vouch.Signer, **extra) -> dict:
    cred = build_vouch_credential(signer.did, dict(INTENT), valid_seconds=300, **extra)
    cred["proof"] = data_integrity.build_proof(
        cred, signer._raw_priv, signer.verification_method_id()
    )
    return cred


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# -- a parent grant named by digest is not a chain ---------------------------


def test_a_stranger_naming_a_parent_grant_is_refused_with_roots_named():
    root, stranger = _signer(), _signer()
    forged = _hand_signed(stranger, parent_grant_digest=DIGEST)
    for outcome in (
        vouch.verify(forged, replay_store=False),
        vouch.verify(forged, trusted_root=[root.did], replay_store=False),
    ):
        assert outcome.valid is False
    # Without the host saying it checked the grant chain apart, the core
    # refuses a sub-grant from a non-root for having no chain.
    answer = _corecall.call(
        "verify_decision",
        {"credential": forged, "now": _now(), "trustedRoots": [root.did]},
    )
    assert answer["valid"] is False
    assert answer["reason"] == "delegation_chain_required"


def test_the_pin_rule_holds_with_roots_named_for_a_non_root_without_a_chain():
    root, stranger = _signer(), _signer()
    plain = stranger.sign(INTENT)
    outcome = vouch.verify(
        plain, trusted_root=[root.did], replay_store=False, require_pinned_did_key=True
    )
    assert outcome.valid is False


def test_a_root_and_a_chained_issuer_still_verify():
    root, agent = _signer(), _signer()
    assert vouch.verify(root.sign(INTENT), trusted_root=[root.did], replay_store=False).valid
    grant = root.sign(dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    leaf = agent.sign(INTENT, parent_credential=grant)
    assert vouch.verify(leaf, trusted_root=[root.did], replay_store=False).valid


def test_a_host_that_checked_the_grant_chain_apart_can_say_so():
    root, stranger = _signer(), _signer()
    forged = _hand_signed(stranger, parent_grant_digest=DIGEST)
    answer = _corecall.call(
        "verify_decision",
        {
            "credential": forged,
            "now": _now(),
            "trustedRoots": [root.did],
            "grantChainCheckedApart": True,
            "requirePostQuantum": False,  # signed with Ed25519 alone
        },
    )
    assert answer["valid"] is True


def test_the_unpinned_reason_is_unchanged():
    assert "pass its key" in REASON_UNPINNED_DID_KEY


# -- requireSuites covers every grant ----------------------------------------


@pytest.fixture
def pq_pair():
    rootk = vouch.generate_identity(post_quantum=True)
    agentk = vouch.generate_identity(post_quantum=True)
    root, agent = vouch.Signer.from_keypair(rootk), vouch.Signer.from_keypair(agentk)
    keys = {rootk.did: rootk.mldsa_keypair()[0], agentk.did: agentk.mldsa_keypair()[0]}
    return root, agent, keys


def test_require_suites_refuses_a_classical_grant(pq_pair):
    root, agent, keys = pq_pair
    grant = root.sign(dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    leaf = agent.sign_post_quantum(INTENT, parent_credential=grant)
    outcome = vouch.verify(
        leaf,
        trusted_root=[root.did],
        require_suites=["mldsa44-jcs-2024"],
        mldsa_key_resolver=keys.get,
        replay_store=False,
    )
    assert outcome.valid is False
    assert outcome.reason == "delegation_signature_invalid"


def test_require_suites_accepts_a_post_quantum_grant(pq_pair):
    root, agent, keys = pq_pair
    grant = root.sign_post_quantum(dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    leaf = agent.sign_post_quantum(INTENT, parent_credential=grant)
    outcome = vouch.verify(
        leaf,
        trusted_root=[root.did],
        require_suites=["mldsa44-jcs-2024"],
        mldsa_key_resolver=keys.get,
        replay_store=False,
    )
    assert outcome.valid is True, outcome.reason


# -- a resolver's post-quantum key makes its proof required -------------------


def test_a_resolver_key_requires_the_proof_on_the_issuers_credential():
    k = vouch.generate_identity(post_quantum=True)
    signer = vouch.Signer.from_keypair(k)
    ml = k.mldsa_keypair()[0]
    classical = signer.sign(INTENT)
    outcome = vouch.verify(
        classical,
        trusted_root=[signer.did],
        mldsa_key_resolver=lambda did: ml if did == signer.did else None,
        replay_store=False,
    )
    assert outcome.valid is False
    proof_set = signer.sign_post_quantum(INTENT)
    stripped = dict(
        proof_set, proof=[p for p in proof_set["proof"] if "eddsa" in p["cryptosuite"]][0]
    )
    outcome = vouch.verify(
        stripped,
        trusted_root=[signer.did],
        mldsa_key_resolver=lambda did: ml if did == signer.did else None,
        replay_store=False,
    )
    assert outcome.valid is False
    assert vouch.verify(
        proof_set,
        trusted_root=[signer.did],
        mldsa_key_resolver=lambda did: ml if did == signer.did else None,
        replay_store=False,
    ).valid


def test_a_resolver_key_requires_the_proof_on_every_grant_that_did_issues(pq_pair):
    root, agent, keys = pq_pair
    classical_grant = root.sign(dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    leaf = agent.sign_post_quantum(INTENT, parent_credential=classical_grant)
    outcome = vouch.verify(
        leaf, trusted_root=[root.did], mldsa_key_resolver=keys.get, replay_store=False
    )
    assert outcome.valid is False
    assert outcome.reason == "delegation_signature_invalid"


def test_a_guard_refuses_a_classical_grant_from_a_pinned_root():
    from _guard_kit import TARGET, guard

    from vouch.delegation.grants import chain_links
    from vouch.guard import Call

    rootk = vouch.generate_identity(post_quantum=True)
    agentk = vouch.generate_identity()
    root, agent = vouch.Signer.from_keypair(rootk), vouch.Signer.from_keypair(agentk)
    intent = {"action": "read", "target": TARGET, "resource": "reports/q3"}
    pin = {"ed25519": root.get_public_key_multikey(), "mldsa": root.public_key_mldsa_multikey()}
    g = guard({"keys": {rootk.did: pin}, "roots": [rootk.did], "issuers": [agentk.did]})

    def chained(grant):
        return json.dumps(
            agent.sign(intent, delegation_chain=chain_links([grant], intent), valid_seconds=60)
        )

    gi = dict(intent, delegatee=agentk.did)
    classical = chained(root.sign(gi, valid_seconds=3600))
    assert g.check(classical, Call("read", "reports/q3")).allowed is False
    proof_set = chained(root.sign_post_quantum(gi, valid_seconds=3600))
    assert g.check(proof_set, Call("read", "reports/q3")).allowed is True


# -- status lists meet the post-quantum requirement --------------------------


def test_a_classical_status_list_does_not_decide_for_a_post_quantum_verifier():
    from vouch.status.list import StatusList, build_status_list_entry

    url = "https://company.example/status/1"
    k = vouch.generate_identity(post_quantum=True)
    s = vouch.Signer.from_keypair(k)
    sl = StatusList(status_list_id=url)
    idx = sl.allocate_index()
    cred = s.sign_post_quantum(
        INTENT,
        credential_status=build_status_list_entry(
            status_list_credential=url, status_list_index=idx
        ),
    )
    sl.revoke(idx)
    revoked = s.sign_status_list(sl, post_quantum=True)
    assert isinstance(revoked["proof"], list)
    clean = StatusList(status_list_id=url)
    clean.allocate_index()
    classical = vouch.Signer(private_key=k.private_key_jwk, did=k.did).sign_status_list(clean)
    assert isinstance(classical["proof"], dict)

    def run(listed, **settings):
        return vouch.verify(
            cred,
            trusted_root=[k.did],
            mldsa_public_key=k.mldsa_keypair()[0],
            status_fetch=lambda url: listed,
            replay_store=False,
            **settings,
        )

    assert run(revoked, require_post_quantum=True).reason == "revoked"
    for settings in (
        {"require_post_quantum": True},
        {"require_suites": ["mldsa44-jcs-2024"]},
    ):
        outcome = run(classical, **settings)
        assert outcome.valid is False
        assert outcome.reason == "status_unavailable"
    # The issuer's ML-DSA-44 key is handed over, so its post-quantum proof is
    # required of its lists too: the classical list does not decide.
    assert run(classical).reason == "status_unavailable"
    assert run(revoked).reason == "revoked"


def test_a_proof_set_list_needs_the_issuers_ml_key_to_be_read():
    from vouch.status.list import StatusList, build_status_list_entry

    url = "https://company.example/status/2"
    k = vouch.generate_identity(post_quantum=True)
    s = vouch.Signer.from_keypair(k)
    sl = StatusList(status_list_id=url)
    idx = sl.allocate_index()
    cred = s.sign(
        INTENT,
        credential_status=build_status_list_entry(
            status_list_credential=url, status_list_index=idx
        ),
    )
    listed = s.sign_status_list(sl, post_quantum=True)
    assert isinstance(listed["proof"], list)
    # Every proof on a status list verifies with a key the verifier knows: a
    # did:key cannot carry the ML-DSA-44 key, so without it the list is refused.
    outcome = vouch.verify(
        cred, trusted_root=[k.did], status_fetch=lambda url: listed, replay_store=False
    )
    assert outcome.valid is False
    assert outcome.reason == "status_unavailable"
    ml_public = next(part for part in k.mldsa_keypair() if len(part) == 1312)
    # With the key known, the credential's own post-quantum proof is required too.
    hybrid = s.sign_post_quantum(
        INTENT,
        credential_status=build_status_list_entry(
            status_list_credential=url, status_list_index=idx
        ),
    )
    outcome = vouch.verify(
        hybrid,
        trusted_root=[k.did],
        status_fetch=lambda url: listed,
        mldsa_key_resolver=lambda did: ml_public if did == k.did else None,
        replay_store=False,
    )
    assert outcome.valid is True, outcome.reason


# -- the core reads the credential text --------------------------------------


def test_a_member_named_twice_is_refused():
    signer = _signer()
    cred = signer.sign(INTENT)
    text = json.dumps(cred)
    doubled = text.replace('"action": "read"', '"action": "write", "action": "read"', 1)
    assert doubled != text
    assert vouch.verify(text, trusted_root=[signer.did], replay_store=False).valid
    assert vouch.verify(doubled, trusted_root=[signer.did], replay_store=False).valid is False


def test_a_rounded_number_does_not_verify():
    signer = _signer()
    cred = signer.sign(dict(INTENT, amount=9007199254740992))
    text = json.dumps(cred)
    changed = text.replace("9007199254740992", "9007199254740993")
    assert vouch.verify(text, trusted_root=[signer.did], replay_store=False).valid
    assert vouch.verify(changed, trusted_root=[signer.did], replay_store=False).valid is False


# -- null is not "not set" ---------------------------------------------------


@pytest.mark.parametrize(
    "member",
    [
        "requirePostQuantum",
        "requireSuites",
        "requireTrustedIssuer",
        "expectedResource",
        "checkStatus",
        "chainRequiredOutsideRoots",
        "grantChainCheckedApart",
        "mldsaPublicKey",
        "slhdsa128PublicKey",
        "maxDepth",
    ],
)
def test_a_tightening_setting_written_as_null_is_an_error(member):
    signer = _signer()
    request = {
        "credential": signer.sign(INTENT),
        "now": _now(),
        "trustedRoots": [signer.did],
        "requirePostQuantum": False,  # signed with Ed25519 alone
        member: None,
    }
    with pytest.raises(Exception) as info:
        _corecall.call("verify_decision", request)
    assert "must not be null" in str(info.value)
    del request[member]
    if member == "requirePostQuantum":
        # Left out, it is on: the credential has the Ed25519 proof alone.
        assert _corecall.call("verify_decision", request)["valid"] is False
        request[member] = False
    assert _corecall.call("verify_decision", request)["valid"] is True


@pytest.mark.parametrize(
    "padding, usable", [(0, True), (1, True), (2, False), (3, False), (4, False)]
)
def test_a_jwk_x_takes_only_its_own_padding(padding, usable):
    """A 43-character x reads with no padding or exactly one "=", in the
    reference and in the core the decision runs on."""
    from vouch.verifier import _coerce_ed25519_public_key

    signer = _signer()
    x = json.loads(signer.get_public_key_jwk())["x"].rstrip("=")
    assert len(x) == 43
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": x + "=" * padding}
    assert (_coerce_ed25519_public_key(jwk) is not None) is usable
    answer = _corecall.call(
        "verify_decision",
        {
            "credential": signer.sign(INTENT),
            "now": _now(),
            "publicKey": jwk,
            "requirePostQuantum": False,
        },
    )
    assert answer["valid"] is usable


def test_a_jwk_x_in_the_standard_base64_alphabet_is_refused():
    """x is base64url: "+" and "/" are refused by the reference, by
    did_key_from_public_jwk and by the core the decision runs on."""
    from vouch.did.key import did_key_from_public_jwk
    from vouch.verifier import _coerce_ed25519_public_key

    for _ in range(64):
        signer = _signer()
        x = json.loads(signer.get_public_key_jwk())["x"].rstrip("=")
        if "-" in x or "_" in x:
            break
    standard = x.replace("-", "+").replace("_", "/")
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": standard}
    assert _coerce_ed25519_public_key(jwk) is None
    with pytest.raises(ValueError):
        did_key_from_public_jwk(json.dumps(jwk))
    answer = _corecall.call(
        "verify_decision",
        {
            "credential": signer.sign(INTENT),
            "now": _now(),
            "publicKey": jwk,
            "requirePostQuantum": False,
        },
    )
    assert answer["valid"] is False


@pytest.mark.parametrize(
    "padding, usable", [(0, True), (1, True), (2, False), (3, False), (4, False)]
)
def test_did_key_from_public_jwk_takes_the_padding_the_verifier_takes(padding, usable):
    """did_key_from_public_jwk reads x as vouch.verify and the core do: no
    padding or exactly one "=" on a 43-character x."""
    from vouch.did.key import did_key_from_public_jwk
    from vouch.verifier import _coerce_ed25519_public_key

    signer = _signer()
    x = json.loads(signer.get_public_key_jwk())["x"].rstrip("=")
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": x + "=" * padding}
    assert (_coerce_ed25519_public_key(jwk) is not None) is usable
    if usable:
        assert did_key_from_public_jwk(json.dumps(jwk)) == signer.did
    else:
        with pytest.raises(ValueError):
            did_key_from_public_jwk(json.dumps(jwk))


@pytest.mark.parametrize("x_of", [lambda x: x[:42], lambda x: x[:10] + " " + x[10:], lambda x: ""])
def test_did_key_from_public_jwk_refuses_a_damaged_x(x_of):
    from vouch.did.key import did_key_from_public_jwk

    x = json.loads(_signer().get_public_key_jwk())["x"].rstrip("=")
    with pytest.raises(ValueError):
        did_key_from_public_jwk(json.dumps({"kty": "OKP", "crv": "Ed25519", "x": x_of(x)}))
