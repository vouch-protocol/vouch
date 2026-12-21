"""The proofs ``sign_status_list`` puts on a list are the ones its verifiers
can check, for every kind of signer."""

import pytest

from vouch import Agent, Call, Guard, Policy, Signer, generate_identity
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
        self.agent = Agent(persist=False)
        self.list = StatusList(status_list_id=URL)
        self.index = self.list.allocate_index()

    def document(self, *keys):
        extra = {"ml": "public_key_mldsa44_multikey", "slh": "public_key_slhdsa128_multikey"}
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
            grant = self.signer.sign_hybrid(intent, suites=grant_suites, **options)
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
            "mldsa44": self.signer.public_key_mldsa44_multikey(),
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
    with pytest.raises(ValueError, match="holds no ML-DSA-44 key"):
        plain.signer.sign_status_list(plain.list, post_quantum=True, suites=[ML])
    with pytest.raises(ValueError, match="slh-dsa"):
        plain.signer.sign_status_list(plain.list, post_quantum=True, suites=[SLH])
    with pytest.raises(ValueError, match="pass post_quantum=True"):
        plain.signer.sign_status_list(plain.list, suites=[ML])
