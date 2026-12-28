"""The robotics names every Vouch Protocol SDK shares.

Each shared name is either the same function as an earlier name, or a check
that is stricter than the earlier one (it always checks a signature). The
tests run both names on the shared vectors, one case that passes and one that
fails at least, and attack the two checks that are new.
"""

import copy
import json
import os
import random
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vouch import Signer, generate_identity
from vouch.identity.root_of_trust import build_recognized_issuer, generate_did_key_identity
from vouch.profiles import robotics as r
from vouch.profiles.robotics import bundle, capability, lifecycle, perception, pq, revocation
from vouch.profiles.robotics import root_identity
from vouch.profiles.robotics.capability import SCOPE_NOT_VERIFIED, PhysicalAction
from vouch.profiles.robotics.identity import RoboticsError
from vouch.status.list import StatusListError

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "test-vectors", "robotics")
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
NOW = T0 + timedelta(minutes=5)
ROBOT = "did:web:robot.example.com"


def _load(name):
    with open(os.path.join(VECTORS, name), encoding="utf-8") as f:
        return json.load(f)


def _jwk(x):
    return {"kty": "OKP", "crv": "Ed25519", "x": x}


def _jwk_map(keys):
    return {did: _jwk(x) for did, x in keys.items()}


def _resolver(keys):
    """A status-list key resolver over a vector's {did: base64url key} map."""
    import base64

    def resolve(issuer, vm):
        x = keys.get(issuer)
        if x is None:
            return None
        raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
        return Ed25519PublicKey.from_public_bytes(raw)

    return resolve


def _party(domain=None):
    kp = generate_identity(domain=domain) if domain else generate_did_key_identity()
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def _when(case):
    return datetime.strptime(case["now"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# One function, two names
# ---------------------------------------------------------------------------

SAME = [
    (lifecycle.build_ownership_head, lifecycle.build_custody_head),
    (lifecycle.verify_ownership_chain, lifecycle.verify_custody_chain),
    (bundle.build_bundle_custody_transfer, bundle.build_custody_transfer),
    (bundle.verify_bundle_custody_transfer, bundle.verify_custody_transfer),
    (bundle.bundle_custody_chain_ok, bundle.custody_chain_ok),
    (pq.sign_robot_post_quantum, pq.sign_pq),
    (pq.verify_robot_post_quantum, pq.verify_pq),
    (pq.is_post_quantum, pq.is_pq),
    (pq.migrate_to_post_quantum, pq.migrate_to_pq),
    (root_identity.build_robot_identity_credential, root_identity.build_robot_identity),
]


@pytest.mark.parametrize("new, old", SAME, ids=lambda f: f.__name__)
def test_a_shared_name_is_the_earlier_function(new, old):
    assert new is old


def test_the_package_exports_every_shared_name():
    names = [
        "check_signed_physical_action",
        "check_robot_credential_status",
        "build_ownership_head",
        "verify_ownership_chain",
        "build_bundle_custody_transfer",
        "verify_bundle_custody_transfer",
        "bundle_custody_chain_ok",
        "sign_robot_post_quantum",
        "verify_robot_post_quantum",
        "is_post_quantum",
        "migrate_to_post_quantum",
        "build_robot_identity_credential",
    ]
    for name in names:
        assert name in r.__all__, name
        assert callable(getattr(r, name)), name


# ---------------------------------------------------------------------------
# The shared vectors, under both names
# ---------------------------------------------------------------------------

BINDING = _load("binding_vector.json")["cases"]
PARITY = _load("parity_vector.json")["cases"]
MAIN = _load("vector.json")


@pytest.mark.parametrize(
    "case", [c for c in BINDING if c["kind"] == "ownership_chain"], ids=lambda c: c["name"]
)
def test_ownership_chain_vectors_under_both_names(case):
    answers = []
    for fn in (lifecycle.verify_custody_chain, lifecycle.verify_ownership_chain):
        answers.append(
            fn(
                case["transfers"],
                _jwk_map(case["keys"]),
                robot_did=case["robotDid"],
                origin_owner=case["originOwner"],
                custody_head=case["custodyHead"],
                history_only=case["historyOnly"],
                now=_when(case),
            )
        )
    assert answers[0] == answers[1]
    assert answers[1][0] is case["expect"]["ok"]
    if case["expect"]["ok"] and not case["historyOnly"]:
        assert answers[1][1] == case["expect"]["currentOwner"]


def test_ownership_vectors_hold_a_pass_and_a_refusal():
    oks = {c["expect"]["ok"] for c in BINDING if c["kind"] == "ownership_chain"}
    assert oks == {True, False}


@pytest.mark.parametrize(
    "case", [c for c in BINDING if c["kind"] == "bundle_custody"], ids=lambda c: c["name"]
)
def test_bundle_custody_vectors_under_both_names(case):
    trusted = case.get("trustedIssuers")
    answers = [
        fn(
            case["transfers"],
            bundle_id=case["bundleId"],
            originator=case["originator"],
            public_keys=_jwk_map(case["keys"]),
            trusted_issuers=set(trusted) if trusted is not None else None,
            now=_when(case),
        )
        for fn in (bundle.custody_chain_ok, bundle.bundle_custody_chain_ok)
    ]
    assert answers == [case["expect"]["ok"]] * 2


def test_post_quantum_vector_under_both_names():
    cred = MAIN["pq_robot_identity_credential"]
    ed = MAIN["robot_public_key_jwk"]
    ml = MAIN["robot_mldsa44_public_multikey"]
    assert pq.is_pq(cred) is pq.is_post_quantum(cred) is True
    assert pq.verify_pq(cred, ed, ml) is pq.verify_robot_post_quantum(cred, ed, ml) is True
    tampered = copy.deepcopy(cred)
    tampered["credentialSubject"]["serial"] = "SN-FORGED"
    assert pq.verify_pq(tampered, ed, ml) is pq.verify_robot_post_quantum(tampered, ed, ml) is False
    classical = MAIN["robot_identity_credential"]
    assert pq.is_pq(classical) is pq.is_post_quantum(classical) is False


# ---------------------------------------------------------------------------
# Builders under the shared names
# ---------------------------------------------------------------------------


def test_sign_robot_post_quantum_makes_two_signatures_that_verify():
    kp, robot = _party("robot.example.com")
    body = {k: v for k, v in MAIN["robot_identity_credential"].items() if k != "proof"}
    body["issuer"] = robot.did
    signed = pq.sign_robot_post_quantum(body, robot)
    assert [p["cryptosuite"] for p in signed["proof"]] == [
        pq.CLASSICAL_CRYPTOSUITE,
        pq.POST_QUANTUM_CRYPTOSUITE,
    ]
    ml = robot.public_key_mldsa44()
    assert pq.verify_robot_post_quantum(signed, kp.public_key_jwk, ml) is True
    other_kp, _ = _party("other.example.com")
    assert pq.verify_robot_post_quantum(signed, other_kp.public_key_jwk, ml) is False
    migrated = pq.migrate_to_post_quantum(body, robot)
    assert pq.is_post_quantum(migrated) is True


def test_bundle_custody_transfer_builds_and_verifies_under_the_shared_names():
    kp, relay = _party("relay.example.com")
    t = bundle.build_bundle_custody_transfer(
        relay, bundle_id="bundle-9", previous_custodian="did:web:origin.example.com", epoch=1
    )
    ok, subject = bundle.verify_bundle_custody_transfer(t, {kp.did: kp.public_key_jwk})
    assert ok is True and subject["id"] == "bundle-9"
    assert subject["custodian"] == relay.did
    other_kp, _ = _party("other.example.com")
    assert bundle.verify_bundle_custody_transfer(t, {kp.did: other_kp.public_key_jwk}) == (
        False,
        None,
    )


def test_ownership_head_confirms_the_owner_under_the_shared_names():
    fleet_kp, fleet = _party("fleet.example.com")
    buyer_kp, buyer = _party("buyer.example.com")
    car_kp, car = _party("car.example.com")
    sale = r.build_ownership_transfer(fleet, robot_did=car.did, to_owner=buyer.did)
    head = lifecycle.build_ownership_head(
        car, robot_did=car.did, owner=buyer.did, head_transfer_id=sale["id"], challenge="c-1"
    )
    keys = {
        fleet.did: fleet_kp.public_key_jwk,
        car.did: car_kp.public_key_jwk,
    }
    ok, owner = lifecycle.verify_ownership_chain(
        [sale], keys, robot_did=car.did, origin_owner=fleet.did, custody_head=head, challenge="c-1"
    )
    assert ok is True and owner == buyer.did
    # A head the former owner signs is refused.
    forged = lifecycle.build_ownership_head(
        fleet, robot_did=car.did, owner=fleet.did, head_transfer_id=sale["id"], challenge="c-1"
    )
    assert lifecycle.verify_ownership_chain(
        [sale], keys, robot_did=car.did, origin_owner=fleet.did, custody_head=forged
    ) == (False, None)


def test_perception_append_gives_the_entry_record_gives():
    a, b = perception.PerceptionLog(), perception.PerceptionLog()
    for i in range(3):
        stamp = f"2026-01-01T00:00:0{i}Z"
        ea = a.record(sensor_id="cam-1", modality="camera", frame=b"f%d" % i, timestamp=stamp)
        eb = b.append(sensor_id="cam-1", modality="camera", frame=b"f%d" % i, timestamp=stamp)
        assert ea == eb
    assert a.head() == b.head() and b.count() == 3
    assert perception.verify_perception_log(b.entries()) == (True, None)


def test_perception_append_refuses_what_record_refuses():
    log = perception.PerceptionLog()
    with pytest.raises(RoboticsError):
        log.append(sensor_id="cam-1", modality="smell", frame=b"x")
    with pytest.raises(RoboticsError):
        log.append(sensor_id="", modality="camera", frame=b"x")
    with pytest.raises(RoboticsError):
        log.append(sensor_id="cam-1", modality="camera", frame=b"x", frame_hash="uAAAA")
    assert log.count() == 0


def test_perception_append_goes_through_record():
    seen = []

    class Watched(perception.PerceptionLog):
        def record(self, **kwargs):
            seen.append(kwargs["sensor_id"])
            return super().record(**kwargs)

    Watched().append(sensor_id="cam-7", modality="camera", frame=b"x")
    assert seen == ["cam-7"]


# ---------------------------------------------------------------------------
# The robot identity chain: pinned_keys and its earlier name
# ---------------------------------------------------------------------------


def _chain_scenario():
    root = Signer.from_keypair(generate_did_key_identity())
    maker_kp, maker = _party("maker.example.com")
    robot_kp = generate_did_key_identity()
    robot = Signer.from_keypair(robot_kp)
    recognized = build_recognized_issuer(
        root, issuer_did=maker.did, recognized_actions=[r.ACTION_ISSUE_ROBOT_IDENTITY]
    )
    hw = r.SoftwareRootOfTrust(seed=bytes([7] * 32), kind="TPM")
    hw_cred = r.mint_robot_identity(robot, hw, make="Acme", model="AR-7", serial="SN-1")
    authority = root_identity.build_robot_identity_credential(
        maker,
        robot_did=robot.did,
        hardware_key_multibase=robot.get_public_key_multikey(),
        attributes={"make": "Acme", "model": "AR-7", "serial": "SN-1"},
        hardware_root_key_multibase=hw.public_key_multibase(),
    )
    keys = {maker.did: maker_kp.public_key_jwk}
    return root, robot_kp, recognized, hw_cred, authority, keys


def _chain(s, **kw):
    root, robot_kp, recognized, hw_cred, authority, _ = s
    return root_identity.verify_robot_identity_chain(
        authority,
        recognized,
        hw_cred,
        trusted_root=root.did,
        robot_public_key=robot_kp.public_key_jwk,
        **kw,
    )


def test_pinned_keys_verify_a_did_web_maker_as_trusted_roots_does():
    s = _chain_scenario()
    keys = s[5]
    by_new = _chain(s, pinned_keys=keys)
    by_old = _chain(s, trusted_roots=keys)
    assert by_new == by_old
    assert by_new.ok is True and by_new.hardware_rooted is True


def test_without_the_makers_key_the_chain_is_refused_under_both_names():
    s = _chain_scenario()
    stranger_kp, _ = _party("maker.example.com")
    wrong = {next(iter(s[5])): stranger_kp.public_key_jwk}
    for kw in ({}, {"pinned_keys": wrong}, {"trusted_roots": wrong}):
        assert _chain(s, **kw).ok is False, kw


def test_pinned_keys_and_trusted_roots_together_are_refused_before_reading():
    with pytest.raises(TypeError, match="pinned_keys or trusted_roots"):
        root_identity.verify_robot_identity_chain(
            "not a credential",
            None,
            42,
            trusted_root="did:key:z6MkfakefakefakefakefakefakefakefakefakefakefakeF",
            robot_public_key=None,
            pinned_keys={},
            trusted_roots={},
        )


# ---------------------------------------------------------------------------
# check_signed_physical_action: the scope comes only from a signed credential
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def scope_setup():
    kp, maker = _party("maker.example.com")
    cred = r.build_physical_scope_credential(
        maker,
        subject_did=ROBOT,
        max_force_n=50.0,
        max_speed_mps=2.0,
        max_speed_near_humans_mps=0.5,
        allowed_zones=["cell-1", "cell-2"],
        shift_windows=[{"start": "06:00", "end": "18:00"}],
        valid_from=T0,
        valid_seconds=3600,
    )
    return kp, maker, cred, {kp.did: kp.public_key_jwk}


def _signed(cred, action, keys, **kw):
    kw.setdefault("now", NOW)
    return capability.check_signed_physical_action(cred, action, keys, **kw)


def test_an_action_inside_the_signed_scope_is_allowed(scope_setup):
    _, _, cred, keys = scope_setup
    act = PhysicalAction(
        force_n=10, speed_mps=1.0, near_humans=False, zone="cell-1", time_hm="07:30"
    )
    assert _signed(cred, act, keys) == capability.CheckResult(ok=True, reasons=[])


def test_an_action_outside_gives_the_plain_checks_reasons(scope_setup):
    _, _, cred, keys = scope_setup
    act = PhysicalAction(
        force_n=60, speed_mps=1.0, near_humans=True, zone="cell-9", time_hm="23:00"
    )
    scope = cred["credentialSubject"]["physicalScope"]
    got = _signed(cred, act, keys)
    assert got.ok is False
    assert got == capability.check_physical_action(scope, act)


def test_a_changed_scope_is_refused(scope_setup):
    _, _, cred, keys = scope_setup
    bad = copy.deepcopy(cred)
    bad["credentialSubject"]["physicalScope"]["maxForceN"] = 5000.0
    assert _signed(bad, PhysicalAction(force_n=60), keys).reasons == [SCOPE_NOT_VERIFIED]


def test_a_scope_signed_by_someone_else_is_refused(scope_setup):
    _, _, cred, keys = scope_setup
    _, forger = _party("maker.example.com")
    forged = r.build_physical_scope_credential(
        forger, subject_did=ROBOT, max_force_n=5000.0, valid_from=T0, valid_seconds=3600
    )
    assert forged["issuer"] == cred["issuer"]
    assert _signed(forged, PhysicalAction(force_n=60), keys).reasons == [SCOPE_NOT_VERIFIED]


@pytest.mark.parametrize(
    "keys",
    [
        None,
        {},
        "not a key",
        {"did:web:someone-else.example.com": None},
        lambda did: (_ for _ in ()).throw(RuntimeError("resolver down")),
    ],
    ids=["none", "empty", "text", "other did", "resolver raises"],
)
def test_no_usable_key_is_a_refusal(scope_setup, keys):
    _, _, cred, _ = scope_setup
    assert _signed(cred, PhysicalAction(force_n=1), keys).reasons == [SCOPE_NOT_VERIFIED]


def test_a_bare_key_for_a_did_web_maker_is_refused(scope_setup):
    kp, _, cred, _ = scope_setup
    assert _signed(cred, PhysicalAction(force_n=1), kp.public_key_jwk).ok is False


def test_a_did_key_maker_verifies_under_its_own_bare_key():
    kp, maker = _party()
    cred = r.build_physical_scope_credential(
        maker, subject_did=ROBOT, max_force_n=50.0, valid_from=T0, valid_seconds=3600
    )
    assert _signed(cred, PhysicalAction(force_n=1), kp.public_key_jwk).ok is True
    other_kp, _ = _party()
    assert _signed(cred, PhysicalAction(force_n=1), other_kp.public_key_jwk).ok is False


@pytest.mark.parametrize(
    "now", [T0 - timedelta(minutes=5), T0 + timedelta(hours=2)], ids=["early", "late"]
)
def test_outside_the_window_is_refused(scope_setup, now):
    _, _, cred, keys = scope_setup
    assert _signed(cred, PhysicalAction(force_n=1), keys, now=now).reasons == [SCOPE_NOT_VERIFIED]


def test_a_naive_clock_is_refused(scope_setup):
    _, _, cred, keys = scope_setup
    naive = datetime(2026, 1, 1, 0, 5)
    assert _signed(cred, PhysicalAction(force_n=1), keys, now=naive).ok is False


def test_the_wrong_robot_is_refused(scope_setup):
    _, _, cred, keys = scope_setup
    act = PhysicalAction(force_n=1, speed_mps=0.1, zone="cell-1", time_hm="07:30")
    assert _signed(cred, act, keys, subject_did=ROBOT).ok is True
    assert _signed(cred, act, keys, subject_did="did:web:other.example.com").ok is False


def test_an_unknown_scope_member_is_refused_even_when_signed(scope_setup):
    from vouch.crypto import data_integrity

    kp, maker, cred, keys = scope_setup
    extra = copy.deepcopy(cred)
    extra.pop("proof")
    extra["credentialSubject"]["physicalScope"]["maxForceKn"] = 1.0
    extra["proof"] = data_integrity.build_proof(
        extra, maker._raw_priv, verification_method=maker.verification_method_id()
    )
    assert _signed(extra, PhysicalAction(force_n=60), keys).ok is False


@pytest.mark.parametrize(
    "mangle",
    [
        lambda c: c.pop("proof"),
        lambda c: c["proof"].update(proofPurpose="authentication"),
        lambda c: c.update(type=["VerifiableCredential"]),
        lambda c: c["credentialSubject"].pop("physicalScope"),
    ],
    ids=["no proof", "wrong purpose", "wrong type", "no scope"],
)
def test_a_broken_credential_is_refused(scope_setup, mangle):
    _, _, cred, keys = scope_setup
    bad = copy.deepcopy(cred)
    mangle(bad)
    assert _signed(bad, PhysicalAction(force_n=1), keys).ok is False


@pytest.mark.parametrize("cred", [None, [], "text", 7, {}])
def test_something_that_is_not_a_credential_is_refused(scope_setup, cred):
    _, _, _, keys = scope_setup
    assert _signed(cred, PhysicalAction(force_n=1), keys).reasons == [SCOPE_NOT_VERIFIED]


@pytest.mark.parametrize(
    "act",
    [
        PhysicalAction(force_n=float("nan")),
        PhysicalAction(speed_mps=float("inf")),
        PhysicalAction(force_n=-1),
        PhysicalAction(near_humans="yes"),
        PhysicalAction(time_hm=730),
    ],
    ids=["nan", "inf", "negative", "not a bool", "time not text"],
)
def test_an_unreadable_action_gives_the_plain_checks_answer(scope_setup, act):
    _, _, cred, keys = scope_setup
    got = _signed(cred, act, keys)
    assert got.ok is False
    scope = cred["credentialSubject"]["physicalScope"]
    assert got == capability.check_physical_action(scope, act)


def test_the_answer_matches_verify_then_check_on_random_inputs(scope_setup):
    kp, maker, cred, keys = scope_setup
    rng = random.Random(20261224)
    other_kp, _ = _party("other.example.com")
    for _ in range(300):
        c = copy.deepcopy(cred)
        roll = rng.random()
        if roll < 0.15:
            c["credentialSubject"]["physicalScope"]["maxForceN"] = rng.choice([5.0, 500.0])
        elif roll < 0.2:
            c["credentialSubject"]["id"] = "did:web:other.example.com"
        k = keys if rng.random() < 0.85 else {kp.did: other_kp.public_key_jwk}
        now = NOW + timedelta(minutes=rng.choice([-30, 0, 20, 90]))
        act = PhysicalAction(
            force_n=rng.choice([None, 0, 10, 49.99, 50, 50.01, 80]),
            speed_mps=rng.choice([None, 0.3, 0.5, 1.0, 2.0, 2.5]),
            near_humans=rng.random() < 0.5,
            zone=rng.choice([None, "cell-1", "cell-2", "cell-3", ""]),
            time_hm=rng.choice([None, "05:59", "06:00", "12:00", "18:00", "18:01", "25:00"]),
        )
        subject = rng.choice([None, ROBOT, "did:web:other.example.com"])
        got = capability.check_signed_physical_action(c, act, k, subject_did=subject, now=now)
        ok, scope = capability.verify_physical_scope_credential(c, k, subject_did=subject, now=now)
        if not ok:
            want = capability.CheckResult(ok=False, reasons=[SCOPE_NOT_VERIFIED])
        else:
            want = capability.check_physical_action(scope, act)
        assert got == want, (act, subject, now)


# ---------------------------------------------------------------------------
# check_robot_credential_status: the list's signature is always checked
# ---------------------------------------------------------------------------

STATUS = [c for c in PARITY if c["kind"] == "status_check"]


@pytest.mark.parametrize("case", [c for c in STATUS if c["keys"]], ids=lambda c: c["name"])
def test_status_vectors_with_keys_under_both_names(case):
    resolver = _resolver(case["keys"])
    answers = []
    for check in (
        lambda: revocation.check_credential_status(
            case["credential"], case["statusList"], key_resolver=resolver
        ),
        lambda: revocation.check_robot_credential_status(
            case["credential"], case["statusList"], key_resolver=resolver
        ),
    ):
        try:
            answers.append({"result": check(), "error": False})
        except StatusListError:
            answers.append({"result": None, "error": True})
    assert answers == [case["expect"]] * 2


def test_status_vectors_hold_revoked_clear_and_an_error():
    seen = {json.dumps(c["expect"], sort_keys=True) for c in STATUS if c["keys"]}
    assert len(seen) >= 3


def test_an_edited_list_is_never_read_by_the_signed_check():
    case = next(c for c in STATUS if c["keys"] is None)
    # The earlier name reads it when it is given no keys.
    assert revocation.check_credential_status(case["credential"], case["statusList"]) is True
    with pytest.raises(TypeError, match="key_resolver"):
        revocation.check_robot_credential_status(
            case["credential"], case["statusList"], key_resolver=None
        )
    keys = next(c["keys"] for c in STATUS if c["keys"])
    with pytest.raises(StatusListError):
        revocation.check_robot_credential_status(
            case["credential"], case["statusList"], key_resolver=_resolver(keys)
        )


def test_the_key_resolver_must_be_given():
    case = STATUS[0]
    with pytest.raises(TypeError):
        revocation.check_robot_credential_status(case["credential"], case["statusList"])


def _signed_case():
    return next(c for c in STATUS if c["keys"] and c["expect"] == {"result": True, "error": False})


@pytest.mark.parametrize(
    "resolver",
    [
        lambda issuer, vm: None,
        lambda issuer, vm: Ed25519PublicKey.from_public_bytes(bytes(32)),
        lambda issuer, vm: (_ for _ in ()).throw(RuntimeError("resolver down")),
        lambda issuer, vm: "not a key",
    ],
    ids=["no key", "wrong key", "raises", "not a key"],
)
def test_a_list_that_does_not_verify_is_an_error(resolver):
    case = _signed_case()
    with pytest.raises(StatusListError):
        revocation.check_robot_credential_status(
            case["credential"], case["statusList"], key_resolver=resolver
        )


def test_the_lists_proof_dates_are_checked_at_now():
    case = _signed_case()
    resolver = _resolver(case["keys"])
    at_t0 = datetime(2026, 1, 1, 0, 2, tzinfo=timezone.utc)
    assert (
        revocation.check_robot_credential_status(
            case["credential"], case["statusList"], key_resolver=resolver, now=at_t0
        )
        is True
    )
    before = at_t0 - timedelta(days=1)
    with pytest.raises(StatusListError):
        revocation.check_robot_credential_status(
            case["credential"], case["statusList"], key_resolver=resolver, now=before
        )


def test_the_signed_check_reads_its_own_copy():
    """A resolver that rewrites the caller's list while it is asked cannot
    change the answer: the check works on its own copy."""
    case = _signed_case()
    status_list = copy.deepcopy(case["statusList"])
    inner = _resolver(case["keys"])

    def meddling(issuer, vm):
        status_list["credentialSubject"]["encodedList"] = (
            "uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
        )
        return inner(issuer, vm)

    assert (
        revocation.check_robot_credential_status(
            case["credential"], status_list, key_resolver=meddling
        )
        is True
    )


def test_no_entry_for_the_purpose_is_not_revoked_under_the_signed_check():
    case = next(c for c in STATUS if c["name"] == "no entry for the purpose is not revoked")
    assert (
        revocation.check_robot_credential_status(
            case["credential"], case["statusList"], key_resolver=_resolver(case["keys"])
        )
        is False
    )
