"""The contributor and adopter certificate pages, rendered the way the publish
jobs render them (`python3 -I`, no vouch package needed), for a badge with
both signatures and for an older badge with one."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from vouch import generate_identity
from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
OLD_BADGE = ROOT / "tests" / "data" / "contributor-badge-pr-110.json"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """A home of our own, so nothing reads or writes the real one."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _contributor_badge():
    return _load("mint_contributor_credential").mint_credential(
        subject="someone",
        pr_url="https://github.com/vouch-protocol/vouch/pull/7",
        pr_number="7",
        repo="vouch-protocol/vouch",
        private_key=generate_identity().private_key_jwk,
        did="did:web:vouch-protocol.org:contributors",
        mldsa_keypair=generate_mldsa_keypair(),
    )


def _adopter_badge():
    return _load("mint_adopter_credential").mint_credential(
        slug="example",
        name="Example",
        by="",
        focus="Outcome Evidence",
        live_surface="",
        discussion="",
        private_key=generate_identity().private_key_jwk,
        did="did:web:vouch-protocol.org:adopters",
        mldsa_keypair=generate_mldsa_keypair(),
    )


def _render(tmp_path, script, credential, *args):
    source = tmp_path / "credential.json"
    source.write_text(json.dumps(credential), encoding="utf-8")
    out = tmp_path / "page.html"
    subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPTS / script),
            "--credential",
            str(source),
            "--out",
            str(out),
            *args,
        ],
        check=True,
        capture_output=True,
        cwd=tmp_path,
    )
    return out.read_text(encoding="utf-8")


PLAIN_CALL = "vouch.verify(cred, trusted_root=[&quot;vouch-protocol.org&quot;, &quot;vouch-protocol.com&quot;])"
ONE_SIGNATURE_CALL = (
    "vouch.verify(cred, trusted_root=[&quot;vouch-protocol.org&quot;, &quot;vouch-protocol.com&quot;]"
    ", require_post_quantum=False)"
)

PAGES = [
    ("render_contributor_cert.py", _contributor_badge, ["--login", "someone", "--pr", "7"]),
    ("render_adopter_cert.py", _adopter_badge, ["--slug", "example"]),
]


@pytest.mark.parametrize("script, mint, args", PAGES, ids=["contributor", "adopter"])
def test_a_badge_with_both_signatures_shows_both(tmp_path, script, mint, args):
    badge = mint()
    assert isinstance(badge["proof"], list) and len(badge["proof"]) == 2
    page = _render(tmp_path, script, badge, *args)
    for proof in badge["proof"]:
        assert proof["cryptosuite"] in page
        assert proof["proofValue"] in page
    assert "Ed25519 over RFC 8785 JCS" in page and "ML-DSA-44 over RFC 8785 JCS" in page
    assert "Signatures" in page
    assert "Verifier.verify" not in page
    assert PLAIN_CALL in page and "require_post_quantum" not in page
    assert "https://vouch-protocol.org/" in page


def test_an_older_badge_with_one_signature_still_renders(tmp_path):
    badge = json.loads(OLD_BADGE.read_text(encoding="utf-8"))
    page = _render(
        tmp_path, "render_contributor_cert.py", badge, "--login", "Franflorio", "--pr", "110"
    )
    assert badge["proof"]["proofValue"] in page
    assert "eddsa-jcs-2022" in page and "mldsa44" not in page
    assert "https://vouch-protocol.com/contributors/did.json" in page
    # A one-signature .com badge checks out only with the second signature
    # not required, so the page says so.
    assert ONE_SIGNATURE_CALL in page


def test_the_page_call_for_an_older_adopter_badge_drops_the_second_signature(tmp_path):
    badge = _adopter_badge()
    badge["issuer"] = "did:web:vouch-protocol.com:adopters"
    page = _render(tmp_path, "render_adopter_cert.py", badge, "--slug", "example")
    assert ONE_SIGNATURE_CALL in page
