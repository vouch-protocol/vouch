"""More ways around the verifier's rules, each refused.

* a handed-over Ed25519 key, a failed or junk post-quantum lookup, or a
  caller's key that is not the pinned one, never turns a post-quantum
  requirement off;
* a status list signed with Ed25519 alone does not decide revocation for an
  issuer whose post-quantum key is pinned or looked up;
* a credential given as bytes or as text to a guard is read by the core, and
  bytes are UTF-8 only;
* a setting written as null, or a trusted key that is not a usable key, is
  never read as "not set";
* a whole number outside the 64-bit range has no exact reading and is refused;
* a status list with no validFrom cannot meet a tier's statusMaxAge.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone

import pytest

import vouch
from vouch import _corecall
from vouch.credential import build_vouch_credential
from vouch.crypto import data_integrity

INTENT = {"action": "read", "target": "t", "resource": "https://api.example/x"}


def _pq():
    k = vouch.generate_identity(post_quantum=True)
    return vouch.Signer.from_keypair(k), k


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# -- R2-1, R2-7: the post-quantum requirement stays ---------------------------


def test_a_handed_over_ed25519_key_keeps_the_lookup_requirement():
    s, k = _pq()
    ml = k.mldsa44_keypair()[0]
    res = {k.did: ml}.get
    classical, proof_set = s.sign(INTENT), s.sign_post_quantum(INTENT)
    ed = s.get_public_key_multikey()
    out = vouch.verify(classical, public_key=ed, mldsa44_key_resolver=res, replay_store=False)
    assert out.valid is False and out.reason == "a post-quantum proof is required"
    assert vouch.verify(
        proof_set, public_key=ed, mldsa44_key_resolver=res, replay_store=False
    ).valid


@pytest.mark.parametrize("answer", ["raises", "junk"])
def test_a_failed_or_junk_lookup_refuses(answer):
    s, k = _pq()

    def res(did):
        if answer == "raises":
            raise RuntimeError("kms down")
        return b"x" * 10

    out = vouch.verify(
        s.sign(INTENT), trusted_root=[k.did], mldsa44_key_resolver=res, replay_store=False
    )
    assert out.valid is False
    # A lookup that answers nothing requires nothing.
    assert vouch.verify(
        s.sign(INTENT),
        trusted_root=[k.did],
        mldsa44_key_resolver=lambda d: None,
        replay_store=False,
    ).valid


def test_a_policy_pin_holds_against_a_callers_key():
    s, k = _pq()
    other, _ = _pq()
    pin = {"ed25519": s.get_public_key_multikey(), "mldsa44": s.public_key_mldsa44_multikey()}
    pol = {"version": 1, "trust": {"keys": {k.did: pin}}}
    out = vouch.verify(
        s.sign(INTENT), policy=pol, public_key=s.get_public_key_multikey(), replay_store=False
    )
    assert out.valid is False and out.reason == "a post-quantum proof is required"
    out = vouch.verify(
        s.sign(INTENT), policy=pol, public_key=other.get_public_key_multikey(), replay_store=False
    )
    assert out.valid is False
    assert out.reason == "the public key given is not the key the policy pins for this issuer"


def test_explicit_key_with_a_lookup_key_is_a_vector_case():
    vector = json.load(open("test-vectors/verify-decision/vector.json", encoding="utf-8"))
    names = {c["name"] for c in vector["cases"]}
    assert "a lookup's ML-DSA-44 key stays required with the Ed25519 key handed over" in names
    assert "a lookup's unusable ML-DSA-44 answer refuses" in names


# -- R2-6: status lists for an issuer whose post-quantum key is known --------


def test_a_classical_list_does_not_decide_for_a_pinned_or_looked_up_issuer():
    from vouch.status.list import StatusList, build_status_list_entry

    url = "https://company.example/status/1"
    s, k = _pq()
    ml = k.mldsa44_keypair()[0]
    sl = StatusList(status_list_id=url)
    idx = sl.allocate_index()
    entry = build_status_list_entry(status_list_credential=url, status_list_index=idx)
    cred = s.sign_post_quantum(INTENT, credential_status=entry)
    clean = StatusList(status_list_id=url)
    clean.allocate_index()
    classical = vouch.Signer(private_key=k.private_key_jwk, did=k.did).sign_status_list(clean)
    for settings in (
        {"mldsa44_public_key": ml},
        {"mldsa44_key_resolver": {k.did: ml}.get},
    ):
        out = vouch.verify(
            cred,
            trusted_root=[k.did],
            status_fetch=lambda u: classical,
            replay_store=False,
            **settings,
        )
        assert out.valid is False and out.reason == "status_unavailable"


# -- R2-4, R2-5: text and bytes reach the core as received --------------------


def test_a_guard_reads_a_member_named_twice_as_the_core_does():
    from _guard_kit import TARGET, guard

    from vouch.guard import Call

    s = vouch.Signer.from_keypair(vouch.generate_identity())
    text = json.dumps(
        s.sign({"action": "read", "target": TARGET, "resource": "reports/q3"}),
        separators=(",", ":"),
    )
    doubled = text.replace(
        '"resource":"reports/q3"', '"resource":"admin/all","resource":"reports/q3"'
    )
    assert doubled != text
    g = guard({"issuers": [s.did]})
    assert g.check(text, Call("read", "reports/q3")).allowed is True
    assert guard({"issuers": [s.did]}).check(doubled, Call("read", "reports/q3")).allowed is False


def test_bytes_are_utf8_only_and_read_by_the_core():
    s = vouch.Signer.from_keypair(vouch.generate_identity())
    text = json.dumps(s.sign(INTENT), separators=(",", ":"))
    doubled = text.replace(
        '"resource":"https://api.example/x"',
        '"resource":"https://api.example/admin","resource":"https://api.example/x"',
    )
    opts = {"trusted_root": [s.did], "replay_store": False}
    assert vouch.verify(text.encode(), **opts).valid
    for bad in (
        doubled.encode(),
        bytearray(doubled.encode()),
        text.encode("utf-16"),
        b"\xef\xbb\xbf" + text.encode(),
    ):
        assert vouch.verify(bad, **opts).valid is False


def test_max_bytes_applies_to_bytes():
    s = vouch.Signer.from_keypair(vouch.generate_identity())
    big = json.dumps(s.sign(dict(INTENT, note="A" * 5000)))
    pol = {"version": 1, "trust": {"issuers": [s.did]}, "credential": {"maxBytes": 1024}}
    for given in (big, big.encode(), bytearray(big.encode())):
        assert vouch.verify(given, policy=pol, replay_store=False).reason == "credential too large"


# -- R2-8: null and unusable values are never "not set" -----------------------


@pytest.mark.parametrize(
    "member", ["trustedRoots", "trustedKeys", "publicKey", "mldsa44Keys", "slhdsa128Keys"]
)
def test_these_members_written_as_null_are_errors(member):
    s = vouch.Signer.from_keypair(vouch.generate_identity())
    with pytest.raises(Exception, match="must not be null"):
        _corecall.call(
            "verify_decision",
            {"credential": s.sign(INTENT), "now": _now(), "checkStatus": False, member: None},
        )


@pytest.mark.parametrize("form", ["multikey", "jwk text", "jwk object", "junk", "false"])
def test_every_trusted_key_value_is_the_dids_only_key(form):
    from vouch.verifier import _jwk_text

    s = vouch.Signer.from_keypair(vouch.generate_identity())
    other = vouch.Signer.from_keypair(vouch.generate_identity())
    mk = other.get_public_key_multikey()
    value = {
        "multikey": mk,
        "jwk text": _jwk_text(mk),
        "jwk object": json.loads(_jwk_text(mk)),
        "junk": "junk",
        "false": False,
    }[form]
    answer = _corecall.call(
        "verify_decision",
        {
            "credential": s.sign(INTENT),
            "now": _now(),
            "checkStatus": False,
            "trustedKeys": {s.did: value},
        },
    )
    assert answer["valid"] is False


def test_a_history_id_written_as_null_is_an_error():
    with pytest.raises(Exception, match="historyId"):
        _corecall.robotics("check_no_fork_segment", {"embodiments": [], "historyId": None})


# -- R2-14: whole numbers outside the 64-bit range ----------------------------


@pytest.mark.parametrize(
    "literal", ["18446744073709551616", "18446744073709551617", "-9223372036854775809"]
)
def test_a_whole_number_outside_64_bits_is_refused(literal):
    s = vouch.Signer.from_keypair(vouch.generate_identity())
    cred = build_vouch_credential(s.did, dict(INTENT, amount=1), valid_seconds=300)
    cred["proof"] = data_integrity.build_proof(cred, s._raw_priv, s.verification_method_id())
    text = json.dumps(cred, separators=(",", ":")).replace('"amount":1', f'"amount":{literal}')
    assert vouch.verify(text, trusted_root=[s.did], replay_store=False).valid is False


def test_the_passport_of_a_text_credential_is_the_cores_reading():
    s = vouch.Signer.from_keypair(vouch.generate_identity())
    text = json.dumps(s.sign(dict(INTENT, amount=100)), separators=(",", ":"))
    out = vouch.verify(
        text.replace('"amount":100', '"amount":1e2'), trusted_root=[s.did], replay_store=False
    )
    assert out.valid is True
    assert out.passport.intent["amount"] == 100


# -- R2-9: a status list with no validFrom ------------------------------------


def test_a_list_with_no_valid_from_cannot_meet_a_tiers_status_max_age():
    from _guard_kit import TARGET, guard

    from vouch.guard import Call
    from vouch.status.list import StatusList, build_status_list_entry

    url = "https://company.example/status/1"
    s = vouch.Signer.from_keypair(vouch.generate_identity())
    sl = StatusList(status_list_id=url)
    idx = sl.allocate_index()
    entry = build_status_list_entry(status_list_credential=url, status_list_index=idx)
    lst = s.sign_status_list(sl)
    nofrom = copy.deepcopy(lst)
    for member in ("validFrom", "validUntil", "proof"):
        nofrom.pop(member, None)
    nofrom["proof"] = data_integrity.build_proof(nofrom, s._raw_priv, s.verification_method_id())
    intent = {"action": "read", "target": TARGET, "resource": "reports/q3"}
    for listed, allowed in ((lst, True), (nofrom, False)):
        g = guard(
            {"issuers": [s.did]},
            status_fetch=lambda u, listed=listed: listed,
            checks={"revocation": True},
        )
        cred = json.dumps(s.sign(intent, credential_status=entry))
        assert g.check(cred, Call("read", "reports/q3", tier="critical")).allowed is allowed


# -- R2-11: a key file others can change ----------------------------------------


def test_a_key_file_the_shared_rule_flags_is_refused(tmp_path, monkeypatch):
    from vouch.keys import keyfile
    from vouch.keys.source import KeySourceError, load_private_key, parse_key_spec
    from vouch.policy import _file

    path = str(tmp_path / "agent.key.json")
    keyfile.save(path, keyfile.from_key_pair(vouch.generate_identity()))
    load_private_key(parse_key_spec(path))
    # A group-writable file on a group other users share is flagged by the
    # policy file's rule, and the key file is held to it.
    monkeypatch.setattr(_file, "_others_can_write", lambda st: True)
    with pytest.raises(KeySourceError, match="changed by other users"):
        load_private_key(parse_key_spec(path))


# -- R2-2: a partly written authority section keeps the tier defaults ---------


@pytest.mark.parametrize(
    "authority, refused",
    [
        ({}, True),
        ({"enforceEpoch": False}, True),
        ({"requireLiveCosign": False}, True),
        ({"enforceEpoch": False, "requireLiveCosign": False}, False),
    ],
)
def test_a_partly_written_authority_section_keeps_the_tier_defaults(authority, refused):
    from vouch.exceptions import PolicyError
    from vouch.guard import Guard
    from vouch.policy import Policy

    did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    doc = {
        "version": 1,
        "target": "api.example",
        "trust": {"issuers": [did]},
        "rules": [
            {
                "did": did,
                "allow": [
                    {
                        "action": "read",
                        "target": "api.example",
                        "resource": "db/**",
                        "tier": "critical",
                    }
                ],
            }
        ],
        "freshness": {"tiers": {"critical": {"authority": authority}}},
    }
    if refused:
        with pytest.raises(PolicyError, match="checks authority state"):
            Guard(Policy.from_dict(doc, env={}))
    else:
        Guard(Policy.from_dict(doc, env={}))


# -- R2-13: the nightly seed needs its salt ----------------------------------------


def test_the_nightly_run_refuses_to_start_without_the_seed_salt():
    text = open(".github/workflows/robustness.yml", encoding="utf-8").read()
    assert 'if [ -z "$SEED_SALT" ]; then' in text
    assert "exit 1" in text.split('if [ -z "$SEED_SALT" ]; then', 1)[1].split("fi", 1)[0]


# -- recovery: a did:key checks what the shares cannot -----------------------------


def test_recovery_refuses_a_did_key_the_recovered_key_is_not():
    import base64

    from vouch.identity.recovery import recover_identity, split_secret

    ident = vouch.generate_identity()
    other = vouch.generate_identity()
    seed = base64.urlsafe_b64decode(json.loads(ident.private_key_jwk)["d"] + "==")
    shares = [base64.b64encode(s).decode() for s in split_secret(seed, threshold=2, shares=3)]
    assert recover_identity(shares[:2], did=ident.did).did == ident.did
    with pytest.raises(ValueError, match="not the key of"):
        recover_identity(shares[:2], did=other.did)
