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
from vouch.crypto.data_integrity_hybrid import generate_mldsa44_keypair  # noqa: E402
from vouch.status.list import StatusList  # noqa: E402

pytest.importorskip("pqcrypto.sign.ml_dsa_44", reason="post-quantum package not installed")

ENV = (
    "VOUCH_KEY",
    "VOUCH_DID",
    "VOUCH_MLDSA44_SECRET_KEY",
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
    signer = Signer(private_key=root.private_key_jwk, did=checks.ROOT_DID, mldsa44_keypair=mldsa)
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
    return signer.sign(intent=intent, valid_seconds=10 * 365 * 86400)


@pytest.fixture
def repo(tmp_path):
    """The files a re-mint reads, as they were before it: the published root
    and issuer DID documents (with a throwaway key at the root's #key-1),
    grants in the older format and a status list with bits set, all signed by
    the throwaway root."""
    folder = tmp_path / "repo"
    for path in [checks.ROOT_DID_DOCUMENT] + [s.did_document for s in checks.GRANTS]:
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, target)
    root = generate_identity("vouch-protocol.com")
    remint._swap_root_key(str(folder), root.public_key_jwk)
    doc = _load(folder, checks.ROOT_DID_DOCUMENT)
    doc["assertionMethod"] = [checks.ROOT_KEY_1]  # as published: Ed25519 only
    _write(folder / checks.ROOT_DID_DOCUMENT, doc)
    for spec in checks.GRANTS:
        _write(folder / spec.path, _old_grant(root, spec))
    _write(folder / checks.STATUS_LIST, _signed_list(root, BITS))
    key_file = tmp_path / "root-key.json"
    key_file.write_text(root.private_key_jwk, encoding="utf-8")
    os.chmod(key_file, 0o600)
    return {"dir": folder, "root": root, "key": str(key_file)}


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
    return remint.main(["--key-file", repo["key"], "--repo", str(repo["dir"]), *extra])


def _secret_file(tmp_path, name="root-mldsa44.key"):
    public, secret = generate_mldsa44_keypair()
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
    assert remint.main(["--key-file", str(other), "--repo", str(repo["dir"])]) == 1
    assert "not the root key" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before
    # The same from the environment, and with --post-quantum: the key is
    # refused before any ML-DSA-44 key is made.
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    assert remint.main(["--repo", str(repo["dir"])]) == 1
    # A JWK whose "x" claims the root's public key but whose private half is
    # another key: the public key is derived from the private half.
    forged = json.loads(generate_identity().private_key_jwk)
    forged["x"] = json.loads(repo["root"].public_key_jwk)["x"]
    monkeypatch.setenv("VOUCH_KEY", json.dumps(forged))
    assert remint.main(["--repo", str(repo["dir"])]) == 1
    assert "not the root key" in capsys.readouterr().err
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    out = tmp_path / "never-made.key"
    args = ["--repo", str(repo["dir"]), "--post-quantum", "--mldsa44-secret-out", str(out)]
    assert remint.main(args) == 1
    assert not out.exists()
    assert _hashes(repo["dir"]) == before


def test_the_environment_key_must_sign_as_the_root(repo, monkeypatch, capsys):
    monkeypatch.setenv("VOUCH_KEY", repo["root"].private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", "did:web:vouch-protocol.com:contributors")
    before = _hashes(repo["dir"])
    assert remint.main(["--repo", str(repo["dir"])]) == 1
    assert "signs only as did:web:vouch-protocol.com" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before


def test_no_key_at_all_is_refused(repo, capsys):
    assert remint.main(["--repo", str(repo["dir"])]) == 1
    assert "No root key given" in capsys.readouterr().err


def test_hybrid_without_the_mldsa_secret_is_refused(repo, capsys):
    before = _hashes(repo["dir"])
    assert _remint(repo, "--post-quantum") == 1
    assert "needs the root's ML-DSA-44 secret" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before


def test_hybrid_with_a_secret_that_is_not_an_mldsa_key_is_refused(repo, tmp_path, capsys):
    before = _hashes(repo["dir"])
    junk = tmp_path / "junk.key"
    junk.write_text(base64.b64encode(b"\x00" * 2560).decode(), encoding="ascii")
    assert _remint(repo, "--post-quantum", "--mldsa44-secret", str(junk)) == 1
    assert "not an ML-DSA-44 secret key" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before


def test_hybrid_with_a_secret_that_is_not_the_published_key_2_is_refused(repo, tmp_path, capsys):
    published, _ = generate_mldsa44_keypair()
    doc_path = repo["dir"] / checks.ROOT_DID_DOCUMENT
    doc = _load(repo["dir"], checks.ROOT_DID_DOCUMENT)
    doc["verificationMethod"].append(
        {
            "id": checks.ROOT_KEY_2,
            "type": "Multikey",
            "controller": checks.ROOT_DID,
            "publicKeyMultibase": multikey.encode_mldsa44_public(published),
        }
    )
    _write(doc_path, doc)
    before = _hashes(repo["dir"])
    _, secret = _secret_file(tmp_path)
    assert _remint(repo, "--post-quantum", "--mldsa44-secret", secret) == 1
    assert "another ML-DSA-44 key" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == before


def test_a_grant_without_a_delegatee_is_refused(repo, capsys):
    # The grants published before the re-mint name no delegatee: the check says so.
    assert checks.main(["--repo", str(repo["dir"])]) == 1
    assert "names no delegatee" in capsys.readouterr().out

    # The re-mint refuses to sign one.
    spec = checks.GRANTS[0]
    bare = checks.GrantSpec(
        spec.name, spec.path, "", spec.resource, spec.role, spec.did_document, spec.workflows
    )
    signer = Signer(private_key=repo["root"].private_key_jwk, did=checks.ROOT_DID)
    with pytest.raises(remint.RemintError, match="names no delegatee"):
        remint.mint_grant(signer, bare, False, _now())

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
    assert "throwaway key" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Classical run
# ---------------------------------------------------------------------------


def _stand_in_issuer(folder: Path, spec, mldsa=False):
    """Replace an issuer's DID document with one for a throwaway key."""
    issuer = generate_identity()
    pair = generate_mldsa44_keypair() if mldsa else None
    _write(
        folder / spec.did_document,
        remint._issuer_document(spec.delegatee, issuer.public_key_jwk, pair and pair[0]),
    )
    return issuer, pair


def test_classical_run_end_to_end(repo, tmp_path, capsys):
    did_before = (repo["dir"] / checks.ROOT_DID_DOCUMENT).read_bytes()
    assert _remint(repo) == 0
    out = capsys.readouterr().out
    assert "python scripts/verify_root_chain.py" in out
    assert "python scripts/reissue_badges.py --run" in out
    assert f"--key-file {repo['key']}" in out

    for spec in checks.GRANTS:
        grant = _load(repo["dir"], spec.path)
        intent = grant["credentialSubject"]["intent"]
        assert intent == spec.intent()
        assert intent["delegatee"] == spec.delegatee and intent["action"] == ["attest"]
        assert "target" not in intent
        assert (
            isinstance(grant["proof"], dict) and grant["proof"]["cryptosuite"] == "eddsa-jcs-2022"
        )
        assert grant["proof"]["verificationMethod"] == checks.ROOT_KEY_1

    # The DID document is untouched: #key-2 stays out of assertionMethod.
    assert (repo["dir"] / checks.ROOT_DID_DOCUMENT).read_bytes() == did_before
    assert "stays out of assertionMethod" in out

    lst = _load(repo["dir"], checks.STATUS_LIST)
    assert checks.revoked_indexes(lst) == BITS
    start = datetime.strptime(lst["validFrom"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    end = datetime.strptime(lst["validUntil"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert abs((start - _now()).total_seconds()) < 120 and end - start == timedelta(days=90)

    # The verification command passes.
    assert checks.main(["--repo", str(repo["dir"])]) == 0

    # A badge minted by each real mint script under its new grant verifies to
    # the root, through the same command the workflows run.
    contributors = _load_script("mint_contributor_credential")
    adopters = _load_script("mint_adopter_credential")
    conformance = _load_script("mint_conformance_credential")
    badges = []
    issuer, _ = _stand_in_issuer(repo["dir"], checks.GRANTS[0])
    badges.append(
        contributors.mint_credential(
            subject="someone",
            pr_url="https://github.com/vouch-protocol/vouch/pull/7",
            pr_number="7",
            repo="vouch-protocol/vouch",
            private_key=issuer.private_key_jwk,
            did=checks.GRANTS[0].delegatee,
            parent_credential=_load(repo["dir"], checks.GRANTS[0].path),
        )
    )
    issuer, _ = _stand_in_issuer(repo["dir"], checks.GRANTS[1])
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
        )
    )
    issuer, pair = _stand_in_issuer(repo["dir"], checks.GRANTS[2], mldsa=True)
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
            mldsa_secret=pair[1],
            mldsa_public=pair[0],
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

    # The badge check fails closed: an unchained badge, a classical badge from
    # an issuer that publishes a post-quantum key, a badge from another key.
    capsys.readouterr()
    issuer, _ = _stand_in_issuer(repo["dir"], checks.GRANTS[0])
    unchained = contributors.mint_credential(
        subject="someone",
        pr_url="https://github.com/vouch-protocol/vouch/pull/7",
        pr_number="7",
        repo="vouch-protocol/vouch",
        private_key=issuer.private_key_jwk,
        did=checks.GRANTS[0].delegatee,
    )
    _write(tmp_path / "unchained.json", unchained)
    assert (
        checks.main(["--repo", str(repo["dir"]), "--badge", str(tmp_path / "unchained.json")]) == 1
    )
    assert "no delegation chain" in capsys.readouterr().out
    classical = conformance.mint_credential(
        subject="vouch-protocol/vouch",
        profile="core",
        level="L2",
        commit="a" * 40,
        transcript_hash="",
        private_key=_load_issuer_key_for_conformance(repo, tmp_path),
        did=checks.GRANTS[2].delegatee,
        parent_credential=_load(repo["dir"], checks.GRANTS[2].path),
    )
    documents = checks.LocalDocuments(str(repo["dir"]))
    assert any(
        "post-quantum proof is required" in p
        for p in checks.badge_problems(classical, documents, _now())
    )
    _stand_in_issuer(repo["dir"], checks.GRANTS[0])  # the earlier badge's key is gone
    assert checks.badge_problems(badges[0], checks.LocalDocuments(str(repo["dir"])), _now())


def _load_issuer_key_for_conformance(repo, tmp_path):
    """A conformance issuer key whose DID document lists a post-quantum key."""
    issuer, _ = _stand_in_issuer(repo["dir"], checks.GRANTS[2], mldsa=True)
    return issuer.private_key_jwk


def _load_script(name):
    return remint._load_script(name)


def test_a_second_classical_run_changes_only_what_it_signs(repo):
    assert _remint(repo) == 0
    did_after_first = (repo["dir"] / checks.ROOT_DID_DOCUMENT).read_bytes()
    assert _remint(repo) == 0
    assert (repo["dir"] / checks.ROOT_DID_DOCUMENT).read_bytes() == did_after_first
    assert checks.revoked_indexes(_load(repo["dir"], checks.STATUS_LIST)) == BITS


# ---------------------------------------------------------------------------
# Post-quantum run
# ---------------------------------------------------------------------------


def test_post_quantum_run_lists_key_2_and_signs_everything_with_a_proof_set(repo, tmp_path, capsys):
    public, secret = _secret_file(tmp_path)
    assert _remint(repo, "--post-quantum", "--mldsa44-secret", secret) == 0
    out = capsys.readouterr().out
    assert f"--mldsa44-secret {secret}" in out

    for spec in checks.GRANTS:
        grant = _load(repo["dir"], spec.path)
        suites = sorted((p["cryptosuite"], p["verificationMethod"]) for p in grant["proof"])
        assert suites == [
            ("eddsa-jcs-2022", checks.ROOT_KEY_1),
            ("mldsa44-jcs-2024", checks.ROOT_KEY_2),
        ]
    assert checks.is_post_quantum(_load(repo["dir"], checks.STATUS_LIST))
    assert checks.revoked_indexes(_load(repo["dir"], checks.STATUS_LIST)) == BITS

    doc = _load(repo["dir"], checks.ROOT_DID_DOCUMENT)
    assert checks.ROOT_KEY_2 in doc["assertionMethod"]
    key_2 = [vm for vm in doc["verificationMethod"] if vm["id"] == checks.ROOT_KEY_2]
    assert len(key_2) == 1 and multikey.decode(key_2[0]["publicKeyMultibase"])[1] == public
    assert doc["authentication"] == [checks.ROOT_KEY_1]
    assert checks.main(["--repo", str(repo["dir"])]) == 0

    # The downgrade rule now holds: an Ed25519-only grant from the root fails.
    signer = Signer(private_key=repo["root"].private_key_jwk, did=checks.ROOT_DID)
    classical = signer.sign(intent=checks.GRANTS[0].intent(), valid_seconds=86400)
    problems = checks.grant_problems(
        classical, checks.GRANTS[0], checks.LocalDocuments(str(repo["dir"])), _now()
    )
    assert any("post-quantum proof is required" in p for p in problems)

    # A classical re-mint afterwards takes #key-2 out of assertionMethod again.
    capsys.readouterr()
    assert _remint(repo) == 0
    doc = _load(repo["dir"], checks.ROOT_DID_DOCUMENT)
    assert checks.ROOT_KEY_2 not in doc["assertionMethod"]
    assert any(vm["id"] == checks.ROOT_KEY_2 for vm in doc["verificationMethod"])
    assert "took the ML-DSA-44 key out of assertionMethod" in capsys.readouterr().out
    assert checks.main(["--repo", str(repo["dir"])]) == 0


def test_post_quantum_secret_from_the_environment_and_a_new_one_on_request(
    repo, tmp_path, monkeypatch
):
    untouched = tmp_path / "untouched"
    shutil.copytree(repo["dir"], untouched)

    _, secret = _secret_file(tmp_path)
    monkeypatch.setenv("VOUCH_MLDSA44_SECRET_KEY", Path(secret).read_text().strip())
    assert _remint(repo, "--post-quantum") == 0
    monkeypatch.delenv("VOUCH_MLDSA44_SECRET_KEY")
    assert checks.main(["--repo", str(repo["dir"])]) == 0

    # A new key is made on request, into a file that does not exist yet.
    out = tmp_path / "new-mldsa44.key"
    args = ["--key-file", repo["key"], "--repo", str(untouched), "--post-quantum"]
    assert remint.main(args + ["--mldsa44-secret-out", str(out)]) == 0
    if os.name == "posix":
        assert oct(out.stat().st_mode & 0o777) == "0o600"
    assert checks.main(["--repo", str(untouched)]) == 0
    assert remint.main(args + ["--mldsa44-secret-out", str(out)]) == 1  # never overwritten


# ---------------------------------------------------------------------------
# The status list generator
# ---------------------------------------------------------------------------


def test_status_list_bits_are_kept_and_new_ones_added(repo, capsys):
    before = _load(repo["dir"], checks.STATUS_LIST)
    args = ["--key-file", repo["key"], "--repo", str(repo["dir"])]
    assert status_tool.main(args + ["--revoke", "5", "--revoke", "131071"]) == 0
    after = _load(repo["dir"], checks.STATUS_LIST)
    assert checks.revoked_indexes(after) == sorted(set(BITS) | {5})
    assert after["validFrom"] > before["validFrom"]
    assert not checks.status_list_problems(
        after, _load(repo["dir"], checks.ROOT_DID_DOCUMENT), _now()
    )

    # An index outside the list is refused, and nothing is written.
    snapshot = _hashes(repo["dir"])
    assert status_tool.main(args + ["--revoke", "131072"]) == 1
    assert "cannot revoke index 131072" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == snapshot


def test_resigning_keeps_exactly_the_same_bits(repo):
    root = repo["root"]
    old = _signed_list(root, BITS, days_ago=200, days=90)  # long expired: still re-signable
    document = _load(repo["dir"], checks.ROOT_DID_DOCUMENT)
    assert remint.verify_existing_status_list(old, document) == BITS
    signer = Signer(private_key=root.private_key_jwk, did=checks.ROOT_DID)
    new = remint.resign_status_list(old, signer, False, _now().replace(microsecond=0))
    assert checks.revoked_indexes(new) == BITS
    assert (
        new["id"] == old["id"] and new["credentialSubject"]["id"] == old["credentialSubject"]["id"]
    )
    assert not checks.status_list_problems(new, document, _now())


def test_status_list_generator_follows_the_did_document(repo, tmp_path, capsys):
    _, secret = _secret_file(tmp_path)
    assert _remint(repo, "--post-quantum", "--mldsa44-secret", secret) == 0
    args = ["--key-file", repo["key"], "--repo", str(repo["dir"])]
    snapshot = _hashes(repo["dir"])
    assert status_tool.main(args) == 1  # the document lists #key-2: the secret is needed
    assert "ML-DSA-44 secret" in capsys.readouterr().err
    assert _hashes(repo["dir"]) == snapshot
    assert status_tool.main(args + ["--mldsa44-secret", secret]) == 0
    assert checks.is_post_quantum(_load(repo["dir"], checks.STATUS_LIST))
    assert checks.main(["--repo", str(repo["dir"])]) == 0


def test_the_status_list_generator_refuses_a_key_that_is_not_the_root(repo, tmp_path, capsys):
    other = tmp_path / "other.json"
    other.write_text(generate_identity().private_key_jwk, encoding="utf-8")
    os.chmod(other, 0o600)
    snapshot = _hashes(repo["dir"])
    assert status_tool.main(["--key-file", str(other), "--repo", str(repo["dir"])]) == 1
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

    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "wrong")
    assert remint.main(["--identity", "--repo", str(repo["dir"])]) == 1
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse")
    assert remint.main(["--identity", "--repo", str(repo["dir"])]) == 0
    assert checks.main(["--repo", str(repo["dir"])]) == 0
    # The saved file itself works as a key file too.
    saved = store / "did-web-vouch-protocol.com.json"
    assert remint.main(["--key-file", str(saved), "--repo", str(repo["dir"])]) == 0


# ---------------------------------------------------------------------------
# Dry run
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("post_quantum", [False, True])
def test_dry_run_passes_and_never_touches_the_repository(repo, post_quantum, capsys):
    before = _hashes(repo["dir"])
    args = ["--dry-run", "--repo", str(repo["dir"])] + (["--post-quantum"] if post_quantum else [])
    assert remint.main(args) == 0
    out = capsys.readouterr().out
    assert "Dry run passed." in out
    assert "refused as it should be: a key that is not the root's" in out
    assert "keeps exactly them after a re-sign" in out
    if post_quantum:
        assert "the downgrade rule" in out
    assert _hashes(repo["dir"]) == before


# ---------------------------------------------------------------------------
# The table, the published files and the workflows agree
# ---------------------------------------------------------------------------


def test_the_grant_table_matches_the_published_grants_and_workflows():
    for spec in checks.GRANTS:
        published = checks.intent_of(json.loads((ROOT / spec.path).read_text()))
        # Before the re-mint the issuer was the target; after, the delegatee.
        assert (published.get("delegatee") or published.get("target")) == spec.delegatee
        assert published.get("resource") == spec.resource
        assert published.get("role") == spec.role
        assert json.loads((ROOT / spec.did_document).read_text())["id"] == spec.delegatee
        for workflow in spec.workflows:
            text = (ROOT / ".github" / "workflows" / workflow).read_text()
            assert f"--parent {spec.path}" in text
            assert "scripts/verify_root_chain.py --badge credential.json" in text


def test_the_older_scripts_sign_the_same_grants():
    mint = _load_script("mint_delegation")
    assert mint.INTENT == checks.GRANTS[0].intent()
    bootstrap = _load_script("bootstrap_adopter_authority")
    root = generate_identity("vouch-protocol.com")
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
