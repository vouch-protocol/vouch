"""The proofs ``sign_status_list`` puts on a list are the ones its verifiers
can check, for every kind of signer."""

import pytest

from vouch import AgentIdentity, Call, Guard, Policy, Signer, generate_identity
from vouch.keys import new_slhdsa128_key
from vouch.status.list import StatusList, build_status_list_entry
from vouch.tools.onboard import build_did_document

ML = "mldsa44-jcs-2024"
SLH = "slhdsa128-jcs-2024"
URL = "https://issuer.example/status/1"
INTENT = {"action": "read", "target": "files", "resource": "r/x"}
RULES = [{"did": "*", "allow": [{"action": "read", "resource": "**"}]}]


def _suites(signed):
    proofs = signed["proof"]
    return [p["cryptosuite"] for p in (proofs if isinstance(proofs, list) else [proofs])]


class Issuer:
    """An identity that hands an agent a grant with a place on its list."""

    def __init__(self, domain=None, post_quantum=False, slh=False):
        self.keys = generate_identity(domain, post_quantum=post_quantum)
        if slh:
            self.keys.additional_keys.append(new_slhdsa128_key())
        self.signer = Signer.from_keypair(self.keys)
        self.agent = AgentIdentity(persist=False)
        self.list = StatusList(status_list_id=URL)
        self.index = self.list.allocate_index()

    def document(self, *keys):
        extra = {"ml": "public_key_mldsa_multikey", "slh": "public_key_slhdsa128_multikey"}
        return build_did_document(
            self.signer.did,
            self.keys.public_key_jwk,
            *(getattr(self.signer, extra[k])() for k in keys),
        )

    def decision(self, *, document=None, pin=None, grant_suites=None, **list_options):
        intent = dict(INTENT, resource="r", delegatee=self.agent.did)
        options = {
            "valid_seconds": 600,
            "credential_status": build_status_list_entry(
                status_list_credential=URL, status_list_index=self.index
            ),
        }
        if grant_suites:
            grant = self.signer.sign_post_quantum(
                intent, post_quantum_suites=grant_suites, **options
            )
        else:
            grant = self.signer.sign(intent, **options)
        published = self.signer.sign_status_list(self.list, **list_options)
        trust = {"roots": [self.signer.did]}
        if pin:
            trust["keys"] = {self.signer.did: pin}
        guard = Guard(
            Policy.from_dict(
                {
                    "version": 1,
                    "target": "files",
                    "trust": trust,
                    "network": {"didResolution": document is not None},
                    "rules": RULES,
                }
            ),
            status_fetch=lambda url: published,
            did_fetch=lambda did: document,
        )
        credential = self.agent.signer.sign(INTENT, parent_credential=grant)
        return guard.check(credential, Call(action="read", resource="r/x"))

    def pin(self):
        return {
            "ed25519": self.signer.get_public_key_multikey(),
            "mldsa": self.signer.public_key_mldsa_multikey(),
        }


def _expect(issuer, allowed, **options):
    """The grant works or not with this list, and never once it is cancelled."""
    before = issuer.decision(**options)
    assert before.allowed is allowed, before
    if allowed:
        issuer.list.revoke(issuer.index)
        after = issuer.decision(**options)
        assert (after.allowed, after.reason) == (False, "grant revoked")
    else:
        assert before.reason == "grant status unavailable"


@pytest.mark.parametrize("post_quantum", [False, True])
def test_the_default_list_works_for_a_did_key_issuer(post_quantum):
    issuer = Issuer(post_quantum=post_quantum)
    assert _suites(issuer.signer.sign_status_list(issuer.list)) == ["eddsa-jcs-2022"]
    _expect(issuer, True)


def test_a_list_signed_with_a_key_nobody_published_has_to_be_signed_again():
    """`vouch init` saves a post-quantum key, and 4.3.0 used it for every list."""
    issuer = Issuer(post_quantum=True)
    _expect(issuer, False, post_quantum=True)
    _expect(issuer, True, post_quantum=False)


def test_the_default_list_works_for_a_did_web_whose_document_has_one_key():
    issuer = Issuer("issuer.example", post_quantum=True)
    _expect(issuer, True, document=issuer.document())


@pytest.mark.parametrize("post_quantum, allowed", [(True, True), (False, False)])
def test_a_published_ml_dsa_key_needs_the_proof_set(post_quantum, allowed):
    issuer = Issuer("issuer.example", post_quantum=True)
    _expect(
        issuer,
        allowed,
        document=issuer.document("ml"),
        grant_suites=[ML],
        post_quantum=post_quantum,
    )


@pytest.mark.parametrize("domain", [None, "issuer.example"])
@pytest.mark.parametrize("post_quantum, allowed", [(True, True), (False, False)])
def test_a_pinned_ml_dsa_key_needs_the_proof_set(domain, post_quantum, allowed):
    issuer = Issuer(domain, post_quantum=True)
    _expect(issuer, allowed, pin=issuer.pin(), grant_suites=[ML], post_quantum=post_quantum)


def test_an_issuer_with_three_published_keys_signs_a_list_with_all_three():
    issuer = Issuer("issuer.example", post_quantum=True, slh=True)
    listed = issuer.signer.sign_status_list(issuer.list, post_quantum=True)
    assert _suites(listed) == ["eddsa-jcs-2022", ML, SLH]
    document = issuer.document("ml", "slh")
    _expect(issuer, False, document=document, grant_suites=[ML, SLH], post_quantum=False)
    _expect(
        issuer, False, document=document, grant_suites=[ML, SLH], post_quantum=True, suites=[ML]
    )
    _expect(issuer, True, document=document, grant_suites=[ML, SLH], post_quantum=True)


def test_suites_chooses_the_proofs():
    issuer = Issuer("issuer.example", post_quantum=True, slh=True)
    listed = issuer.signer.sign_status_list(issuer.list, post_quantum=True, suites=[ML])
    assert _suites(listed) == ["eddsa-jcs-2022", ML]
    _expect(
        issuer,
        True,
        document=issuer.document("ml"),
        grant_suites=[ML],
        post_quantum=True,
        suites=[ML],
    )


def test_a_proof_for_a_key_the_signer_does_not_hold_is_refused():
    plain = Issuer()
    with pytest.raises(ValueError, match="vouch init --add-post-quantum-key"):
        plain.signer.sign_status_list(plain.list, post_quantum=True)
    with pytest.raises(ValueError, match="holds no ML-DSA key"):
        plain.signer.sign_status_list(plain.list, post_quantum=True, suites=[ML])
    with pytest.raises(ValueError, match="holds no ML-DSA key"):
        plain.signer.sign_status_list(plain.list, post_quantum=True, suites=[SLH])
    # A signer with its ML-DSA key and no SLH-DSA key is refused an SLH-DSA proof.
    ml_only = Issuer(post_quantum=True)
    with pytest.raises(ValueError, match="slh-dsa"):
        ml_only.signer.sign_status_list(ml_only.list, post_quantum=True, suites=[SLH])
    with pytest.raises(ValueError, match="leave post_quantum True with it"):
        plain.signer.sign_status_list(plain.list, suites=[ML])


# -- the checks of vouch.status that find the issuer's keys themselves --------


def _published(monkeypatch, issuer, *keys, fail_first=0):
    """The issuer's website, with a document that lists these keys. The first
    ``fail_first`` reads of it fail. Returns the reads made."""
    from vouch.did import web as did_web

    document = issuer.document(*keys)
    reads = []

    def read(did, *args, **kwargs):
        reads.append(did)
        if len(reads) <= fail_first:
            raise OSError("not now")
        return did_web.DIDDocument.from_json(document)

    monkeypatch.setattr(did_web, "resolve_did_web_sync", read)
    return reads


def _with_status(issuer):
    return issuer.signer.sign(
        dict(INTENT, resource="r"),
        credential_status=build_status_list_entry(
            status_list_credential=URL, status_list_index=issuer.index
        ),
    )


@pytest.mark.parametrize(
    "keys, shorts, full",
    [(("ml",), [], [ML]), (("ml", "slh"), [[ML], [SLH]], [ML, SLH])],
)
def test_every_check_asks_for_the_proofs_the_document_lists_keys_for(
    monkeypatch, keys, shorts, full
):
    from vouch.status.list import (
        check_credential_status,
        evaluate_snapshot_freshness,
        verify_status_list_signature,
    )

    issuer = Issuer("issuer.example", post_quantum=True, slh=True)
    _published(monkeypatch, issuer, *keys)
    credential = _with_status(issuer)

    def answers(suites):
        listed = issuer.signer.sign_status_list(
            issuer.list, post_quantum=bool(suites), **({"suites": suites} if suites else {})
        )
        fresh = evaluate_snapshot_freshness(
            tier="critical",
            credential_status=credential["credentialStatus"],
            snapshot=listed,
            credential_issuer=issuer.signer.did,
        )
        return (
            check_credential_status(credential, fetch=lambda url: listed).ok,
            verify_status_list_signature(listed),
            fresh.allow,
        )

    assert answers(None) == (False, False, False)
    # A proof for one of the keys does not stand in for the other's.
    for short in shorts:
        assert answers(short) == (False, False, False)
    assert answers(full) == (True, True, True)


@pytest.mark.parametrize(
    "keys, shorts, full",
    [(("ml",), [], [ML]), (("ml", "slh"), [[ML], [SLH]], [ML, SLH])],
)
def test_the_verifiers_own_list_check_asks_for_each_listed_key(monkeypatch, keys, shorts, full):
    from datetime import datetime, timezone

    from vouch.did import web as did_web
    from vouch.verifier import _KeySource, _status_list_passes

    issuer = Issuer("issuer.example", post_quantum=True, slh=True)
    document = did_web.DIDDocument.from_json(issuer.document(*keys))

    def passes(suites, any_window=False):
        listed = issuer.signer.sign_status_list(
            issuer.list, post_quantum=bool(suites), **({"suites": suites} if suites else {})
        )
        source = _KeySource(allow_did_resolution=True, document_loader=lambda did, t: document)
        # Read the clock after signing: SLH-DSA is slow enough on a busy machine
        # that a list can be newer than a time taken before it was signed.
        now = datetime.now(timezone.utc)
        return _status_list_passes(
            listed, source, [issuer.signer.did], now, 30, any_window=any_window
        )

    for any_window in (False, True):
        assert passes(None, any_window) is False
        for short in shorts:
            assert passes(short, any_window) is False
        assert passes(full, any_window) is True


def test_a_document_with_one_key_asks_for_one_proof(monkeypatch):
    from vouch.status.list import check_credential_status, verify_status_list_signature

    issuer = Issuer("issuer.example", post_quantum=True)
    _published(monkeypatch, issuer)
    one = issuer.signer.sign_status_list(issuer.list, post_quantum=False)
    assert check_credential_status(_with_status(issuer), fetch=lambda url: one).ok
    assert verify_status_list_signature(one)


def test_one_check_goes_by_one_reading_of_the_document(monkeypatch):
    from vouch.status.list import check_credential_status, verify_status_list_signature

    issuer = Issuer("issuer.example", post_quantum=True)
    credential = _with_status(issuer)
    one = issuer.signer.sign_status_list(issuer.list, post_quantum=False)
    full = issuer.signer.sign_status_list(issuer.list, post_quantum=True, suites=[ML])
    for listed in (one, full):
        # A document that could not be read is not read again halfway.
        reads = _published(monkeypatch, issuer, "ml", fail_first=1)
        assert not check_credential_status(credential, fetch=lambda url, it=listed: it).ok
        assert len(reads) == 1
        reads = _published(monkeypatch, issuer, "ml", fail_first=1)
        assert not verify_status_list_signature(listed)
        assert len(reads) == 1
    reads = _published(monkeypatch, issuer, "ml")
    assert check_credential_status(credential, fetch=lambda url: full).ok
    assert len(reads) == 1


def test_a_key_resolver_of_your_own_decides_the_keys_alone(monkeypatch):
    from vouch.status.list import check_credential_status, verify_status_list_signature

    issuer = Issuer("issuer.example", post_quantum=True)
    reads = _published(monkeypatch, issuer, "ml")
    one = issuer.signer.sign_status_list(issuer.list, post_quantum=False)
    key = issuer.signer.get_public_key_multikey()
    assert verify_status_list_signature(one, key_resolver=lambda did, method: key)
    assert check_credential_status(
        _with_status(issuer), fetch=lambda url: one, key_resolver=lambda did, method: key
    ).ok
    assert reads == []
