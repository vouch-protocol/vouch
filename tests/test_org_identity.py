"""did:web:vouch-protocol.org and its earlier name did:web:vouch-protocol.com.

The root and its three badge issuers each have two DID documents with the same
Ed25519 key: the .org one, which everything is signed as from now on, and the
.com one, which everything signed before the move to .org names. These tests
check that the two stay twins, that a badge under either root verifies, that
the shared key never lets a signature made as one DID pass as the other, and
that no .org signer can drop its post-quantum key. Every key here is a
throwaway; nothing touches the network or a real keystore.
"""

import copy
import importlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

checks = importlib.import_module("verify_root_chain")
remint = importlib.import_module("remint_root_grants")

from vouch import Signer, generate_identity  # noqa: E402
from vouch.crypto import data_integrity, multikey  # noqa: E402
from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair  # noqa: E402
from vouch.did import web as did_web  # noqa: E402

ORG = checks.ROOT_DID
COM = checks.EARLIER_ROOT_DID
NAMES = checks.ISSUER_KINDS
PRE_MOVE_BADGE = ROOT / "tests" / "data" / "contributor-badge-pr-110.json"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """No key from the environment, and a home of our own."""
    for name in (
        "VOUCH_KEY",
        "VOUCH_DID",
        "VOUCH_CONTRIBUTOR_MLDSA_SECRET",
        remint.MLDSA_SECRET_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write(path, value):
    Path(path).write_text(json.dumps(value, indent=2), encoding="utf-8")


def _to_org(value):
    if isinstance(value, str):
        return ORG + value[len(COM) :] if value.startswith(COM) else value
    if isinstance(value, list):
        return [_to_org(v) for v in value]
    if isinstance(value, dict):
        return {k: _to_org(v) for k, v in value.items()}
    return value


def _doc(repo, did):
    return checks.did_document_path(str(repo), did)


# ---------------------------------------------------------------------------
# The published documents
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ("",) + NAMES)
def test_each_org_document_holds_everything_its_com_twin_holds(name):
    com_did = COM + (":" + name if name else "")
    org_did = ORG + (":" + name if name else "")
    com = _load(_doc(ROOT, com_did))
    org = _load(_doc(ROOT, org_did))
    assert com["id"] == com_did and org["id"] == org_did
    assert com["alsoKnownAs"] == [org_did]
    assert org["alsoKnownAs"] == [com_did]
    # Every key and relationship of the .com document is in the .org one,
    # under the .org name. The .org one may add its post-quantum key.
    for field in ("verificationMethod", "assertionMethod", "authentication"):
        for entry in _to_org(com.get(field, [])):
            assert entry in org.get(field, []), (field, entry)
    assert "proof" not in com and "proof" not in org
    # Nothing in the .com document names .org, except its twin.
    assert ORG not in json.dumps({k: v for k, v in com.items() if k != "alsoKnownAs"})


def test_only_the_org_root_names_a_status_list():
    com = _load(_doc(ROOT, COM))
    org = _load(_doc(ROOT, ORG))
    assert "service" not in com
    assert [s["serviceEndpoint"] for s in org["service"]] == [checks.STATUS_LIST_URL]


def test_the_published_root_files_check_out():
    """Passes once the root has signed the .org grants and status list, and
    the contributor and adopter issuers list their ML-DSA-44 keys."""
    report = checks.check_root_files(str(ROOT))
    assert report.ok, report.problems


def test_each_project_did_has_one_place_in_the_repository():
    for did in (ORG, COM) + tuple(f"{r}:{n}" for r in (ORG, COM) for n in NAMES):
        assert Path(checks.did_document_path(str(ROOT), did)).is_file(), did
    for did in ("did:web:vouch-protocol.net", ORG + ":..", ORG + ":a%2F", COM + "x", ORG + "::"):
        with pytest.raises(checks.CheckError):
            checks.did_document_path(str(ROOT), did)


# ---------------------------------------------------------------------------
# The issuer DID comes from the grant, and only a project DID is accepted
# ---------------------------------------------------------------------------


def _grant(delegatee):
    return {"credentialSubject": {"intent": {"delegatee": delegatee}}}


@pytest.mark.parametrize("kind", NAMES)
def test_the_issuer_is_the_project_did_the_grant_names(kind):
    assert checks.badge_issuer(None, kind) == f"{ORG}:{kind}"
    for root in (ORG, COM):
        assert checks.badge_issuer(_grant(f"{root}:{kind}"), kind) == f"{root}:{kind}"
    # A chain file: the last grant names the issuer.
    chain = [_grant(ORG + ":x"), _grant(f"{ORG}:{kind}")]
    assert checks.badge_issuer(chain, kind) == f"{ORG}:{kind}"


@pytest.mark.parametrize(
    "delegatee",
    [
        "did:web:evil.example:contributors",
        "did:web:vouch-protocol.org.evil.example:contributors",
        ORG,
        ORG + ":adopters",
        ORG + ":contributors:extra",
        None,
        "",
    ],
)
def test_any_other_delegatee_is_refused(delegatee):
    with pytest.raises(ValueError, match="delegatee"):
        checks.badge_issuer(_grant(delegatee), "contributors")


def test_an_unknown_kind_is_refused():
    with pytest.raises(ValueError):
        checks.badge_issuer(None, "robots")


def test_a_mint_script_refuses_a_grant_to_anyone_else(tmp_path, monkeypatch, capsys):
    mint = importlib.import_module("mint_contributor_credential")
    parent = tmp_path / "grant.json"
    _write(parent, _grant("did:web:evil.example:contributors"))
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    out = tmp_path / "badge.json"
    args = ["--subject", "someone", "--pr-url", "https://github.com/vouch-protocol/vouch/pull/1"]
    code = mint.main(args + ["--parent", str(parent), "--out", str(out)])
    assert code == 2 and not out.exists()
    assert "delegatee" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# A repository of throwaway keys, signed the way the real one will be
# ---------------------------------------------------------------------------


def _set_key_1(path, did, public_jwk):
    document = _load(path)
    x = json.loads(public_jwk)["x"]
    for vm in document["verificationMethod"]:
        if vm["id"] == did + "#key-1":
            vm.pop("publicKeyMultibase", None)
            vm["type"] = "JsonWebKey2020"
            vm["publicKeyJwk"] = {"kty": "OKP", "crv": "Ed25519", "x": x}
    _write(path, document)


def _set_key_2(path, did, public):
    document = _load(path)
    for vm in document["verificationMethod"]:
        if vm["id"] == did + "#key-2":
            vm["publicKeyMultibase"] = multikey.encode_mldsa_public(public)
            break
    else:
        document = importlib.import_module("add_issuer_mldsa_key").add_key(document, did, public)
    _write(path, document)


@pytest.fixture
def repo(tmp_path):
    """Every project DID document under both names, with a throwaway root
    and a throwaway contributor issuer; the .org grants and status list
    signed by the re-mint, and a .com grant to the contributor issuer signed
    as the root's earlier name."""
    folder = tmp_path / "repo"
    folder.mkdir()
    remint._dry_run_tree(str(ROOT), str(folder))
    root = generate_identity(checks.ROOT_HOST)
    root_pq = generate_mldsa_keypair()
    issuer = generate_identity()
    issuer_pq = generate_mldsa_keypair()
    remint._swap_root_key(str(folder), root.public_key_jwk)
    _set_key_2(_doc(folder, COM), COM, root_pq[0])
    for did in (ORG + ":contributors", COM + ":contributors"):
        _set_key_1(_doc(folder, did), did, issuer.public_key_jwk)
    _set_key_2(_doc(folder, ORG + ":contributors"), ORG + ":contributors", issuer_pq[0])
    _set_key_2(_doc(folder, ORG + ":adopters"), ORG + ":adopters", generate_mldsa_keypair()[0])

    key = remint.load_root_key_from_jwk(root.private_key_jwk)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    remint.write_plan(str(folder), remint.plan_remint(str(folder), key, root_pq, now))

    com_intent = dict(checks.GRANTS[0].intent(), delegatee=COM + ":contributors")
    com_grant = Signer(
        private_key=root.private_key_jwk, did=COM, mldsa_keypair=root_pq
    ).sign_post_quantum(intent=com_intent, valid_seconds=86400)
    return {
        "dir": folder,
        "root": root,
        "issuer": issuer,
        "issuer_pq": issuer_pq,
        "com_grant": com_grant,
    }


def _badge(repo, root, post_quantum=None):
    """A contributor badge minted by the real mint script under ``root``'s
    grant. .org badges carry both proofs and .com ones the Ed25519 proof,
    unless ``post_quantum`` says otherwise."""
    mint = importlib.import_module("mint_contributor_credential")
    parent = _load(repo["dir"] / checks.GRANTS[0].path) if root == ORG else repo["com_grant"]
    pq = (root == ORG) if post_quantum is None else post_quantum
    return mint.mint_credential(
        subject="someone",
        pr_url="https://github.com/vouch-protocol/vouch/pull/1",
        pr_number="1",
        repo="vouch-protocol/vouch",
        private_key=repo["issuer"].private_key_jwk,
        did=root + ":contributors",
        parent_credential=parent,
        mldsa_keypair=repo["issuer_pq"] if pq else None,
    )


def _problems(repo, badge):
    documents = checks.LocalDocuments(str(repo["dir"]))
    return checks.badge_problems(badge, documents, datetime.now(timezone.utc))


def test_the_signed_repository_checks_out(repo):
    report = checks.check_root_files(str(repo["dir"]))
    assert report.ok, report.problems


def test_a_new_org_badge_carries_both_proofs_and_verifies(repo):
    badge = _badge(repo, ORG)
    assert badge["issuer"] == ORG + ":contributors"
    assert checks.is_post_quantum(badge)
    assert _problems(repo, badge) == []


def test_an_org_badge_with_the_ed25519_proof_alone_is_refused(repo):
    """The .org contributor document lists #key-2, so a verifier requires the
    post-quantum proof on everything that issuer signs."""
    assert _problems(repo, _badge(repo, ORG, post_quantum=False))


def test_a_com_badge_signed_before_the_move_still_verifies(repo):
    badge = _badge(repo, COM)
    assert badge["issuer"] == COM + ":contributors"
    assert not checks.is_post_quantum(badge)
    assert _problems(repo, badge) == []


@pytest.mark.parametrize("did", checks.PINNED_POST_QUANTUM)
def test_dropping_a_pinned_post_quantum_key_fails_the_check(repo, did):
    path = _doc(repo["dir"], did)
    document = _load(path)
    document["assertionMethod"] = [
        ref for ref in document["assertionMethod"] if not str(ref).endswith("#key-2")
    ]
    _write(path, document)
    report = checks.check_root_files(str(repo["dir"]))
    assert any(did + " lists no ML-DSA-44 key" in p for p in report.problems), report.problems


def test_a_twin_with_another_ed25519_key_fails_the_check(repo):
    other = generate_identity().public_key_jwk
    _set_key_1(_doc(repo["dir"], COM + ":adopters"), COM + ":adopters", other)
    report = checks.check_root_files(str(repo["dir"]))
    assert any("list different Ed25519 keys" in p for p in report.problems), report.problems


def _resign_naming(credential, key_jwk, verification_method):
    """The credential with its Ed25519 proof made again by the same key, but
    naming ``verification_method``: a valid signature under another DID's
    name."""
    signer = Signer(private_key=key_jwk, did="did:web:unused.example")
    bare = copy.deepcopy(credential)
    bare.pop("proof", None)
    bare["proof"] = data_integrity.build_proof(bare, signer._raw_priv, verification_method)
    return bare


@pytest.mark.parametrize("issuer_root, method_root", [(ORG, COM), (COM, ORG)])
def test_a_badge_whose_issuer_and_key_name_different_dids_is_refused(
    repo, issuer_root, method_root
):
    badge = _badge(repo, issuer_root, post_quantum=False)
    swapped = _resign_naming(
        badge, repo["issuer"].private_key_jwk, method_root + ":contributors#key-1"
    )
    assert _problems(repo, swapped)


def test_a_root_grant_whose_key_names_the_other_root_is_refused(repo):
    spec = checks.GRANTS[0]
    grant = _load(repo["dir"] / spec.path)
    swapped = _resign_naming(grant, repo["root"].private_key_jwk, COM + "#key-1")
    documents = checks.LocalDocuments(str(repo["dir"]))
    found = checks.grant_problems(swapped, spec, documents, datetime.now(timezone.utc))
    assert any("does not verify" in p for p in found), found


def test_a_badge_relabelled_to_the_other_name_is_refused(repo):
    """Changing only the issuer to the twin breaks the signature: the issuer
    is part of the signed bytes."""
    badge = _badge(repo, COM)
    badge["issuer"] = ORG + ":contributors"
    assert _problems(repo, badge)


def test_a_badge_from_any_other_root_is_refused(repo):
    import vouch

    badge = _badge(repo, ORG)
    with checks.offline_resolution(checks.LocalDocuments(str(repo["dir"]))):
        ok, _ = vouch.verify(badge, trusted_root=["other.example"], replay_store=False)
    assert ok is False


# ---------------------------------------------------------------------------
# A real badge published before the move to .org
# ---------------------------------------------------------------------------


def _assertion_key(document, did, method):
    raw = did_web.DIDDocument.from_json(document).assertion_key(did, method, "Ed25519")
    return Ed25519PublicKey.from_public_bytes(raw)


def test_a_real_pre_move_badge_is_still_signed_by_the_published_com_key():
    """The contributor badge posted on pull request 110 in June 2026. Its own
    signature still verifies against the .com contributor document, served
    from its new place in the repository. Its chain uses the older
    parentProofValue form, which the verifier on main refuses as well; the
    move to .org does not change that."""
    badge = _load(PRE_MOVE_BADGE)
    issuer = badge["issuer"]
    method = badge["proof"]["verificationMethod"]
    assert issuer == COM + ":contributors"
    public = _assertion_key(_load(_doc(ROOT, issuer)), issuer, method)
    assert data_integrity.verify_proof(badge, public)
    tampered = copy.deepcopy(badge)
    tampered["credentialSubject"]["intent"]["pullRequest"] = 111
    assert not data_integrity.verify_proof(tampered, public)
    # The .org document does not answer for the .com name.
    with pytest.raises(ValueError):
        _assertion_key(_load(_doc(ROOT, ORG + ":contributors")), issuer, method)


# ---------------------------------------------------------------------------
# The badge check pins the post-quantum rule on its own
# ---------------------------------------------------------------------------


def _strip_key_2(repo, did):
    path = _doc(repo["dir"], did)
    document = _load(path)
    document["verificationMethod"] = [
        vm for vm in document["verificationMethod"] if not vm["id"].endswith("#key-2")
    ]
    document["assertionMethod"] = [
        ref for ref in document["assertionMethod"] if not str(ref).endswith("#key-2")
    ]
    _write(path, document)


def test_a_one_signature_org_badge_is_refused_when_its_document_lost_key_2(repo):
    """With #key-2 gone from the checked-out document, the library alone would
    accept an Ed25519-only badge. The badge check still refuses it."""
    _strip_key_2(repo, ORG + ":contributors")
    badge = _badge(repo, ORG, post_quantum=False)
    found = _problems(repo, badge)
    assert any("lists no ML-DSA-44 key" in p for p in found), found
    assert any("carries no ML-DSA-44 proof" in p for p in found), found


def test_a_two_signature_org_badge_passes_the_badge_check(repo, tmp_path, capsys):
    path = tmp_path / "badge.json"
    _write(path, _badge(repo, ORG))
    assert checks.main(["--repo", str(repo["dir"]), "--badge", str(path)]) == 0
    assert "verifies" in capsys.readouterr().out


def test_a_com_badge_passes_the_badge_check(repo, tmp_path):
    """The .com issuers are not pinned: their badges carry one signature."""
    assert COM + ":contributors" not in checks.PINNED_POST_QUANTUM
    path = tmp_path / "badge.json"
    _write(path, _badge(repo, COM))
    assert checks.main(["--repo", str(repo["dir"]), "--badge", str(path)]) == 0


def test_the_badge_check_refuses_a_stripped_document_even_with_both_proofs(repo, tmp_path):
    _strip_key_2(repo, ORG + ":contributors")
    path = tmp_path / "badge.json"
    _write(path, _badge(repo, ORG))
    assert checks.main(["--repo", str(repo["dir"]), "--badge", str(path)]) == 1


def _reissue_as(repo, badge, issuer, method):
    """The badge with its issuer field replaced and its Ed25519 proof made
    again by the same key over the new bytes."""
    signer = Signer(private_key=repo["issuer"].private_key_jwk, did="did:web:unused.example")
    again = copy.deepcopy(badge)
    again.pop("proof", None)
    again["issuer"] = issuer
    again["proof"] = data_integrity.build_proof(again, signer._raw_priv, method)
    return again


@pytest.mark.parametrize(
    "issuer",
    [
        {"id": ORG + ":contributors"},
        {"id": ORG + ":contributors", "name": "Vouch Protocol contributors"},
    ],
    ids=["object", "object with name"],
)
def test_an_object_issuer_is_still_pinned(repo, issuer):
    _strip_key_2(repo, ORG + ":contributors")
    badge = _reissue_as(
        repo, _badge(repo, ORG, post_quantum=False), issuer, ORG + ":contributors#key-1"
    )
    found = _problems(repo, badge)
    assert any("carries no ML-DSA-44 proof" in p for p in found), found


@pytest.mark.parametrize("issuer", [[ORG + ":contributors"], {"name": "x"}, {"id": 7}, 7, ""])
def test_an_issuer_that_is_not_a_did_is_refused(repo, issuer):
    badge = _badge(repo, ORG)
    badge["issuer"] = issuer
    found = _problems(repo, badge)
    assert found == ["its issuer is neither a DID nor an object with a DID as its id"]
