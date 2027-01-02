"""scripts/remint_root_grants.py and its companions: the root re-mints its
grants, re-signs its status list and keeps its DID document consistent with
what it signed. Every key here is a throwaway; nothing reads a real key and
nothing touches the network (DID documents come from the files on disk)."""

import base64
import copy
import hashlib
import importlib
import json
import os
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

remint = importlib.import_module("remint_root_grants")
checks = importlib.import_module("verify_root_chain")
status_tool = importlib.import_module("sign_root_status_list")
reissue = importlib.import_module("reissue_badges")

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair  # noqa: E402
from vouch.status.list import StatusList  # noqa: E402


ENV = (
    "VOUCH_KEY",
    "VOUCH_DID",
    "VOUCH_MLDSA_SECRET_KEY",
    "VOUCH_KEY_PASSPHRASE",
    "VOUCH_TRUSTED_ROOTS",
)
BITS = [1, 99, 4242, 131071]


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """No key or trusted root from the environment, and a home of our own."""
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))


def _write(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def _signed_list(root, bits, mldsa=None, days_ago=10, days=90):
    lst = StatusList(status_list_id=checks.STATUS_LIST_URL)
    for index in bits:
        lst.revoke(index)
    signer = Signer(private_key=root.private_key_jwk, did=checks.ROOT_DID, mldsa_keypair=mldsa)
    return signer.sign_status_list(
        lst,
        valid_seconds=days * 86400,
        valid_from=datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=days_ago),
        credential_id=checks.STATUS_LIST_URL,
        post_quantum=mldsa is not None,
    )


def _old_grant(root, spec):
    """A grant in the format published before the re-mint: the issuer named
    as the target, no delegatee."""
    signer = Signer(private_key=root.private_key_jwk, did=checks.ROOT_DID)
    intent = {
        "action": "delegate",
        "target": spec.delegatee,
        "resource": spec.resource,
        "role": spec.role,
    }
    return signer.sign(intent=intent, valid_seconds=10 * 365 * 86400, post_quantum=False)


@pytest.fixture
def repo(tmp_path):
    """The files a re-mint reads, as they were before its first run: every
    project DID document (a throwaway key at the root's #key-1 under both
    names, and no #key-2 in the .org root document yet), grants in the older
    format and a status list with bits set, all signed by the throwaway root.
    The .org contributor and adopter documents list a throwaway #key-2, as
    scripts/add_issuer_mldsa_key.py leaves them."""
    folder = tmp_path / "repo"
    folder.mkdir()
    remint._dry_run_tree(str(ROOT), str(folder))
    root = generate_identity(checks.ROOT_HOST)
    remint._swap_root_key(str(folder), root.public_key_jwk)
    remint._add_missing_issuer_keys(str(folder))
    for spec in checks.GRANTS:
        _write(folder / spec.path, _old_grant(root, spec))
    _write(folder / checks.STATUS_LIST, _signed_list(root, BITS))
    key_file = tmp_path / "root-key.json"
    key_file.write_text(root.private_key_jwk, encoding="utf-8")
    os.chmod(key_file, 0o600)
    public, secret = _secret_file(tmp_path)
    return {"dir": folder, "root": root, "key": str(key_file), "secret": secret, "pq": public}


def _hashes(folder: Path):
    return {
        str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }


def _load(folder: Path, path: str):
    return json.loads((folder / path).read_text(encoding="utf-8"))


def _now():
    return datetime.now(timezone.utc)


def _remint(repo, *extra):
    """A run with the root's two keys, the way Ram runs it."""
    return remint.main(
        ["--key-file", repo["key"], "--mldsa-secret", repo["secret"], "--repo", str(repo["dir"])]
        + list(extra)
    )


def _secret_file(tmp_path, name="root-mldsa.key"):
    public, secret = generate_mldsa_keypair()
    path = tmp_path / name
    path.write_text(base64.b64encode(secret).decode("ascii") + "\n", encoding="ascii")
    return public, str(path)


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


def test_a_key_that_is_not_the_root_key_is_refused_and_nothing_is_written(
    repo, tmp_path, capsys, monkeypatch
):
    before = _hashes(repo["dir"])
    other = tmp_path / "other-key.json"
    other.write_text(generate_identity().private_key_jwk, encoding="utf-8")
    os.chmod(other, 0o600)
    secret = ["--mldsa-secret", repo["secret"]]
    assert remint.main(["--key-file", str(other), "--repo", str(repo["dir"])] + secret) == 1
    assert "not the root key" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before
    # The same from the environment.
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    assert remint.main(["--repo", str(repo["dir"])] + secret) == 1
    # A JWK whose "x" claims the root's public key but whose private half is
    # another key: the public key is derived from the private half.
    forged = json.loads(generate_identity().private_key_jwk)
    forged["x"] = json.loads(repo["root"].public_key_jwk)["x"]
    monkeypatch.setenv("VOUCH_KEY", json.dumps(forged))
    assert remint.main(["--repo", str(repo["dir"])] + secret) == 1
    assert "not the root key" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before


def test_the_environment_key_must_sign_as_the_root(repo, monkeypatch, capsys):
    monkeypatch.setenv("VOUCH_KEY", repo["root"].private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", checks.ROOT_DID + ":contributors")
    before = _hashes(repo["dir"])
    assert remint.main(["--repo", str(repo["dir"]), "--mldsa-secret", repo["secret"]]) == 1
    assert f"signs only as {checks.ROOT_DID}" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before


def test_no_key_at_all_is_refused_with_the_command_to_run(repo, capsys):
    assert remint.main(["--repo", str(repo["dir"])]) == 1
    err = capsys.readouterr().err
    assert "No root key given" in err and remint.COMMAND in err


def test_a_run_without_the_mldsa_secret_is_refused_with_the_command_to_run(repo, capsys):
    before = _hashes(repo["dir"])
    assert remint.main(["--key-file", repo["key"], "--repo", str(repo["dir"])]) == 1
    err = capsys.readouterr().err
    assert "ML-DSA-44 secret is needed" in err and remint.COMMAND in err
    assert _hashes(repo["dir"]) == before


def test_a_secret_that_is_not_an_mldsa_key_is_refused(repo, tmp_path, capsys):
    before = _hashes(repo["dir"])
    junk = tmp_path / "junk.key"
    junk.write_text(base64.b64encode(b"\x00" * 2560).decode(), encoding="ascii")
    args = ["--key-file", repo["key"], "--mldsa-secret", str(junk), "--repo", str(repo["dir"])]
    assert remint.main(args) == 1
    assert "not an ML-DSA-44 secret key" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before


def test_a_secret_that_is_not_the_published_key_2_is_refused(repo, tmp_path, capsys):
    published, _ = generate_mldsa_keypair()
    doc_path = repo["dir"] / checks.ROOT_DID_DOCUMENT
    doc = _load(repo["dir"], checks.ROOT_DID_DOCUMENT)
    doc["verificationMethod"].append(
        {
            "id": checks.ROOT_KEY_2,
            "type": "Multikey",
            "controller": checks.ROOT_DID,
            "publicKeyMultibase": multikey.encode_mldsa_public(published),
        }
    )
    _write(doc_path, doc)
    before = _hashes(repo["dir"])
    assert _remint(repo) == 1
    assert "another ML-DSA-44 key" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before


def test_a_grant_without_a_delegatee_is_refused(repo, capsys):
    # The grants published before the re-mint name no delegatee: the check says so.
    assert checks.main(["--repo", str(repo["dir"])]) == 1
    assert "names no delegatee" in capsys.readouterr().out

    # The re-mint refuses to sign one.
    spec = checks.GRANTS[0]
    bare = checks.GrantSpec(
        spec.name,
        spec.path,
        "",
        spec.resource,
        spec.role,
        spec.did_document,
        spec.workflows,
        spec.root,
    )
    signer = Signer(private_key=repo["root"].private_key_jwk, did=checks.ROOT_DID)
    with pytest.raises(remint.RemintError, match="names no delegatee"):
        remint.mint_grant(signer, bare, _now())

    # A correctly signed root grant without one fails the check too, and no
    # badge can be signed under it.
    grant = _old_grant(repo["root"], spec)
    problems = checks.grant_problems(grant, spec, checks.LocalDocuments(str(repo["dir"])), _now())
    assert not any("against the root DID document" in p for p in problems)  # signature is fine
    assert any("names no delegatee" in p for p in problems)
    with pytest.raises(ValueError, match="names no delegatee"):
        remint.mint_test_badge(spec, grant, checks.LocalDocuments(str(repo["dir"])))


def test_a_status_list_whose_bits_were_changed_is_refused(repo, capsys):
    published = _load(repo["dir"], checks.STATUS_LIST)
    cleared = StatusList(status_list_id=checks.STATUS_LIST_URL)
    for index in BITS[1:]:
        cleared.revoke(index)
    published["credentialSubject"]["encodedList"] = cleared.encode()  # bit 1 quietly cleared
    _write(repo["dir"] / checks.STATUS_LIST, published)
    before = _hashes(repo["dir"])
    assert _remint(repo) == 1
    assert "cannot be trusted" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before


def test_dry_run_refuses_key_options(repo, capsys):
    assert remint.main(["--dry-run", "--key-file", repo["key"], "--repo", str(repo["dir"])]) == 1
    assert "throwaway keys" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# A run
# ---------------------------------------------------------------------------


def _stand_in_issuer(folder: Path, spec):
    """Replace an issuer's DID document with one for throwaway keys (both,
    as the .org issuers list)."""
    issuer = generate_identity()
    pair = generate_mldsa_keypair()
    _write(
        folder / spec.did_document,
        remint._issuer_document(spec.delegatee, issuer.public_key_jwk, pair[0]),
    )
    return issuer, pair


def test_a_run_end_to_end(repo, tmp_path, capsys):
    assert _remint(repo) == 0
    out = capsys.readouterr().out
    assert "checked once more from disk" in out
    assert "keeps verifying" in out
    assert f"--key-file {repo['key']} --mldsa-secret {repo['secret']}" in out

    for spec in checks.GRANTS:
        grant = _load(repo["dir"], spec.path)
        intent = grant["credentialSubject"]["intent"]
        assert intent == spec.intent()
        assert intent["delegatee"] == spec.delegatee and intent["action"] == ["attest"]
        assert "target" not in intent
        suites = sorted((p["cryptosuite"], p["verificationMethod"]) for p in grant["proof"])
        assert suites == [
            ("eddsa-jcs-2022", checks.ROOT_KEY_1),
            ("mldsa44-jcs-2024", checks.ROOT_KEY_2),
        ]

    # The DID document lists #key-2, the key the run signed with.
    doc = _load(repo["dir"], checks.ROOT_DID_DOCUMENT)
    assert checks.ROOT_KEY_2 in doc["assertionMethod"]
    key_2 = [vm for vm in doc["verificationMethod"] if vm["id"] == checks.ROOT_KEY_2]
    assert len(key_2) == 1 and multikey.decode(key_2[0]["publicKeyMultibase"])[1] == repo["pq"]
    assert doc["authentication"] == [checks.ROOT_KEY_1]

    lst = _load(repo["dir"], checks.STATUS_LIST)
    assert checks.is_post_quantum(lst)
    assert checks.revoked_indexes(lst) == BITS
    start = datetime.strptime(lst["validFrom"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    end = datetime.strptime(lst["validUntil"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert abs((start - _now()).total_seconds()) < 120 and end - start == timedelta(days=90)

    # The verification command passes.
    assert checks.main(["--repo", str(repo["dir"])]) == 0

    # The downgrade rule holds: an Ed25519-only grant from the root fails.
    signer = Signer(private_key=repo["root"].private_key_jwk, did=checks.ROOT_DID)
    classical = signer.sign(
        intent=checks.GRANTS[0].intent(), valid_seconds=86400, post_quantum=False
    )
    problems = checks.grant_problems(
        classical, checks.GRANTS[0], checks.LocalDocuments(str(repo["dir"])), _now()
    )
    assert any("post-quantum proof is required" in p for p in problems)

    # A badge minted by each real mint script under its new grant verifies to
    # the root, through the same command the workflows run.
    contributors = _load_script("mint_contributor_credential")
    adopters = _load_script("mint_adopter_credential")
    conformance = _load_script("mint_conformance_credential")
    badges = []
    issuer, pair = _stand_in_issuer(repo["dir"], checks.GRANTS[0])
    badges.append(
        contributors.mint_credential(
            subject="someone",
            pr_url="https://github.com/vouch-protocol/vouch/pull/7",
            pr_number="7",
            repo="vouch-protocol/vouch",
            private_key=issuer.private_key_jwk,
            did=checks.GRANTS[0].delegatee,
            parent_credential=_load(repo["dir"], checks.GRANTS[0].path),
            mldsa_keypair=pair,
        )
    )
    issuer, pair = _stand_in_issuer(repo["dir"], checks.GRANTS[1])
    badges.append(
        adopters.mint_credential(
            slug="example",
            name="Example",
            by="",
            focus="Outcome Evidence",
            live_surface="",
            discussion="",
            private_key=issuer.private_key_jwk,
            did=checks.GRANTS[1].delegatee,
            parent_credential=_load(repo["dir"], checks.GRANTS[1].path),
            mldsa_keypair=pair,
        )
    )
    issuer, pair = _stand_in_issuer(repo["dir"], checks.GRANTS[2])
    badges.append(
        conformance.mint_credential(
            subject="vouch-protocol/vouch",
            profile="core",
            level="L2",
            commit="a" * 40,
            transcript_hash="",
            private_key=issuer.private_key_jwk,
            did=checks.GRANTS[2].delegatee,
            parent_credential=_load(repo["dir"], checks.GRANTS[2].path),
            mldsa_keypair=pair,
        )
    )
    paths = []
    for number, badge in enumerate(badges):
        path = tmp_path / f"badge-{number}.json"
        _write(path, badge)
        paths.append(str(path))
    args = ["--repo", str(repo["dir"])]
    for path in paths:
        args += ["--badge", path]
    assert checks.main(args) == 0

    # The badge check fails closed: an unchained badge, an Ed25519-only badge
    # from an issuer that lists a post-quantum key, a badge from another key.
    capsys.readouterr()
    issuer, pair = _stand_in_issuer(repo["dir"], checks.GRANTS[0])
    unchained = contributors.mint_credential(
        subject="someone",
        pr_url="https://github.com/vouch-protocol/vouch/pull/7",
        pr_number="7",
        repo="vouch-protocol/vouch",
        private_key=issuer.private_key_jwk,
        did=checks.GRANTS[0].delegatee,
        mldsa_keypair=pair,
    )
    _write(tmp_path / "unchained.json", unchained)
    assert (
        checks.main(["--repo", str(repo["dir"]), "--badge", str(tmp_path / "unchained.json")]) == 1
    )
    assert "no delegation chain" in capsys.readouterr().out
    for spec, script in ((checks.GRANTS[0], contributors), (checks.GRANTS[2], conformance)):
        issuer, _ = _stand_in_issuer(repo["dir"], spec)
        if script is contributors:
            classical = contributors.mint_credential(
                subject="someone",
                pr_url="https://github.com/vouch-protocol/vouch/pull/7",
                pr_number="7",
                repo="vouch-protocol/vouch",
                private_key=issuer.private_key_jwk,
                did=spec.delegatee,
                parent_credential=_load(repo["dir"], spec.path),
            )
        else:
            classical = conformance.mint_credential(
                subject="vouch-protocol/vouch",
                profile="core",
                level="L2",
                commit="a" * 40,
                transcript_hash="",
                private_key=issuer.private_key_jwk,
                did=spec.delegatee,
                parent_credential=_load(repo["dir"], spec.path),
            )
        documents = checks.LocalDocuments(str(repo["dir"]))
        assert any(
            "carries no ML-DSA-44 proof" in p
            for p in checks.badge_problems(classical, documents, _now())
        )
    _stand_in_issuer(repo["dir"], checks.GRANTS[1])  # the earlier badge's key is gone
    assert checks.badge_problems(badges[1], checks.LocalDocuments(str(repo["dir"])), _now())


def _load_script(name):
    return remint._load_script(name)


def test_a_second_run_changes_only_what_it_signs_and_keeps_key_2(repo):
    assert _remint(repo) == 0
    did_after_first = (repo["dir"] / checks.ROOT_DID_DOCUMENT).read_bytes()
    assert _remint(repo) == 0
    assert (repo["dir"] / checks.ROOT_DID_DOCUMENT).read_bytes() == did_after_first
    assert checks.ROOT_KEY_2 in _load(repo["dir"], checks.ROOT_DID_DOCUMENT)["assertionMethod"]
    assert checks.revoked_indexes(_load(repo["dir"], checks.STATUS_LIST)) == BITS


def test_the_secret_may_come_from_the_environment(repo, monkeypatch):
    monkeypatch.setenv("VOUCH_MLDSA_SECRET_KEY", Path(repo["secret"]).read_text().strip())
    assert remint.main(["--key-file", repo["key"], "--repo", str(repo["dir"])]) == 0
    assert checks.main(["--repo", str(repo["dir"])]) == 0


def test_a_run_refuses_while_an_issuer_lists_no_post_quantum_key(repo, capsys):
    """The .org contributor and adopter documents must list #key-2 first
    (scripts/add_issuer_mldsa_key.py), or nothing is written."""
    path = repo["dir"] / "website/public/adopters/did.json"
    doc = _load(repo["dir"], "website/public/adopters/did.json")
    doc["assertionMethod"] = [ref for ref in doc["assertionMethod"] if not ref.endswith("#key-2")]
    _write(path, doc)
    before = _hashes(repo["dir"])
    assert _remint(repo) == 1
    assert "did:web:vouch-protocol.org:adopters lists no ML-DSA-44 key" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before


# ---------------------------------------------------------------------------
# The status list generator
# ---------------------------------------------------------------------------


def test_status_list_bits_are_kept_and_new_ones_added(repo, capsys):
    assert _remint(repo) == 0
    before = _load(repo["dir"], checks.STATUS_LIST)
    args = ["--key-file", repo["key"], "--mldsa-secret", repo["secret"], "--repo", str(repo["dir"])]
    assert status_tool.main(args + ["--revoke", "5", "--revoke", "131071"]) == 0
    after = _load(repo["dir"], checks.STATUS_LIST)
    assert checks.revoked_indexes(after) == sorted(set(BITS) | {5})
    assert after["validFrom"] >= before["validFrom"]
    assert after["proof"] != before["proof"]
    assert not checks.status_list_problems(
        after, _load(repo["dir"], checks.ROOT_DID_DOCUMENT), _now()
    )

    # An index outside the list is refused, and nothing is written.
    snapshot = _hashes(repo["dir"])
    assert status_tool.main(args + ["--revoke", "131072"]) == 1
    assert "cannot revoke index 131072" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == snapshot


def test_resigning_keeps_exactly_the_same_bits(repo):
    assert _remint(repo) == 0
    root = repo["root"]
    pair, _ = remint.load_mldsa(repo["secret"])
    old = _signed_list(root, BITS, mldsa=pair, days_ago=200, days=90)  # long expired: re-signable
    document = _load(repo["dir"], checks.ROOT_DID_DOCUMENT)
    assert remint.verify_existing_status_list(old, document) == BITS
    signer = Signer(private_key=root.private_key_jwk, did=checks.ROOT_DID, mldsa_keypair=pair)
    new = remint.resign_status_list(old, signer, _now().replace(microsecond=0))
    assert checks.revoked_indexes(new) == BITS
    assert (
        new["id"] == old["id"] and new["credentialSubject"]["id"] == old["credentialSubject"]["id"]
    )
    assert not checks.status_list_problems(new, document, _now())


def test_the_status_list_generator_needs_the_listed_mldsa_key(repo, tmp_path, capsys):
    assert _remint(repo) == 0
    args = ["--key-file", repo["key"], "--repo", str(repo["dir"])]
    snapshot = _hashes(repo["dir"])
    assert status_tool.main(args) == 1
    assert "ML-DSA-44 secret is needed" in capsys.readouterr().err
    _, other = _secret_file(tmp_path, "other-mldsa.key")
    assert status_tool.main(args + ["--mldsa-secret", other]) == 1
    assert "is not the key the root DID document lists" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == snapshot
    assert status_tool.main(args + ["--mldsa-secret", repo["secret"]]) == 0
    assert checks.is_post_quantum(_load(repo["dir"], checks.STATUS_LIST))
    assert checks.main(["--repo", str(repo["dir"])]) == 0


def test_the_status_list_generator_refuses_a_key_that_is_not_the_root(repo, tmp_path, capsys):
    other = tmp_path / "other.json"
    other.write_text(generate_identity().private_key_jwk, encoding="utf-8")
    os.chmod(other, 0o600)
    snapshot = _hashes(repo["dir"])
    args = ["--key-file", str(other), "--mldsa-secret", repo["secret"], "--repo", str(repo["dir"])]
    assert status_tool.main(args) == 1
    assert "not the root key" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == snapshot


# ---------------------------------------------------------------------------
# Key sources
# ---------------------------------------------------------------------------


def test_a_locked_saved_identity_opens_with_the_passphrase(repo, tmp_path, monkeypatch):
    from vouch import keys

    store = tmp_path / "keystore"

    class TempKeyManager(keys.KeyManager):
        def __init__(self, key_dir=str(store)):
            super().__init__(key_dir)

    monkeypatch.setattr(keys, "KeyManager", TempKeyManager)
    identity = copy.deepcopy(repo["root"])
    identity.did = checks.ROOT_DID
    TempKeyManager().create_identity(identity, password="correct horse")

    rest = ["--mldsa-secret", repo["secret"], "--repo", str(repo["dir"])]
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "wrong")
    assert remint.main(["--identity"] + rest) == 1
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse")
    assert remint.main(["--identity"] + rest) == 0
    assert checks.main(["--repo", str(repo["dir"])]) == 0
    # The saved file itself works as a key file too.
    saved = store / "did-web-vouch-protocol.org.json"
    assert remint.main(["--key-file", str(saved)] + rest) == 0


# ---------------------------------------------------------------------------
# Dry run
# ---------------------------------------------------------------------------


def test_dry_run_passes_and_never_touches_the_repository(repo, capsys):
    before = _hashes(repo["dir"])
    assert remint.main(["--dry-run", "--repo", str(repo["dir"])]) == 0
    out = capsys.readouterr().out
    assert "Dry run passed." in out
    assert "refused as it should be: a key that is not the root's" in out
    assert "refused as it should be: a run without the ML-DSA-44 secret" in out
    assert "keeps exactly them after a re-sign" in out
    assert "the downgrade rule" in out
    assert _hashes(repo["dir"]) == before


# ---------------------------------------------------------------------------
# The table, the published files and the workflows agree
# ---------------------------------------------------------------------------


def test_the_grant_table_matches_the_published_grants_and_workflows():
    """Passes once the root has signed the .org grants."""
    for spec in checks.GRANTS:
        assert spec.root == checks.ROOT_DID
        published = checks.intent_of(json.loads((ROOT / spec.path).read_text()))
        assert published == spec.intent()
        assert json.loads((ROOT / spec.did_document).read_text())["id"] == spec.delegatee
        for workflow in spec.workflows:
            text = (ROOT / ".github" / "workflows" / workflow).read_text()
            assert f"--parent {spec.path}" in text
            assert "scripts/verify_root_chain.py --badge credential.json" in text


def test_the_older_scripts_sign_the_same_grants():
    mint = _load_script("mint_delegation")
    assert mint.INTENT == checks.GRANTS[0].intent()
    bootstrap = _load_script("bootstrap_adopter_authority")
    root = generate_identity(checks.ROOT_HOST)
    grant = bootstrap.sign_delegation(root.private_key_jwk, checks.ROOT_DID)
    assert grant["credentialSubject"]["intent"] == checks.GRANTS[1].intent()


# ---------------------------------------------------------------------------
# Re-issuing the badges
# ---------------------------------------------------------------------------


def test_reissue_plan_covers_every_published_badge():
    jobs = reissue.plan(str(ROOT))
    contributors = json.loads((ROOT / reissue.CONTRIBUTORS).read_text())
    adopters = json.loads((ROOT / reissue.ADOPTERS).read_text())
    assert jobs[0].workflow == "verified-conformance.yml"
    assert [j.workflow for j in jobs[1:]].count("issue-contributor-cert.yml") == len(contributors)
    assert [j.workflow for j in jobs].count("issue-adopter-cert.yml") == len(adopters)
    first = jobs[1].dispatch("main")
    entry = contributors[0]
    assert first[:6] == ["gh", "workflow", "run", "issue-contributor-cert.yml", "--ref", "main"]
    assert f"login={entry['login']}" in first and f"pr={entry['pr']}" in first
    adopter = [j for j in jobs if j.workflow == "issue-adopter-cert.yml"][0].dispatch("main")
    assert f"live_surface={adopters[0]['liveSurface']}" in adopter


class FakeGh:
    """Answers gh calls: dispatch, run list, run watch."""

    def __init__(self, clock, fail_watch_at=None):
        self.calls = []
        self.clock = clock
        self.fail_watch_at = fail_watch_at
        self.dispatched = 0

    def __call__(self, command):
        self.calls.append(list(command))
        if command[:3] == ["gh", "workflow", "run"]:
            self.dispatched += 1
            return 0, ""
        if command[:3] == ["gh", "run", "list"]:
            created = self.clock().strftime("%Y-%m-%dT%H:%M:%SZ")
            old = (self.clock() - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            runs = [
                {"databaseId": 1, "createdAt": old},
                {"databaseId": 1000 + self.dispatched, "createdAt": created},
            ]
            return 0, json.dumps(runs)
        if command[:3] == ["gh", "run", "watch"]:
            failed = self.fail_watch_at is not None and self.dispatched == self.fail_watch_at
            return (1 if failed else 0), ""
        raise AssertionError(command)


def test_reissue_runs_one_at_a_time_and_stops_at_the_first_failure(capsys):
    moment = [datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)]

    def clock():
        moment[0] += timedelta(seconds=30)
        return moment[0]

    jobs = reissue.plan(str(ROOT))
    gh = FakeGh(clock)
    assert reissue.run_all(jobs, "main", runner=gh, sleep=lambda s: None, clock=clock) == 0
    order = [c[2] for c in gh.calls]
    # List the runs there are, dispatch, find the new run by id, watch it.
    assert order == ["list", "run", "list", "watch"] * len(jobs)
    watched = [c[3] for c in gh.calls if c[:3] == ["gh", "run", "watch"]]
    assert watched == [str(1000 + n) for n in range(1, len(jobs) + 1)]

    gh = FakeGh(clock, fail_watch_at=2)
    assert reissue.run_all(jobs, "main", runner=gh, sleep=lambda s: None, clock=clock) == 1
    err = capsys.readouterr().err
    assert f"Stopped at 2/{len(jobs)}" in err
    assert gh.dispatched == 2


def test_reissue_without_run_only_lists(capsys):
    assert reissue.main(["--repo", str(ROOT)]) == 0
    out = capsys.readouterr().out
    assert "add --run to start them" in out and "gh workflow run issue-adopter-cert.yml" in out
