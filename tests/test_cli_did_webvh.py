"""`vouch init --webvh` and `vouch did-log`, run through the `vouch` console
entry point in a fresh home folder each time: create a did:webvh identity,
write its log, sign with it, and verify what was signed.

Nothing here touches the network: the credential is verified with a log
fetcher, or with the built-in fetch stubbed.
"""

from __future__ import annotations

import json
import os
import re
import site
import subprocess
import sys
from pathlib import Path

import pytest

import vouch
from vouch.did import webvh as did_webvh
from vouch.net import ssrf
from vouch.verifier import REASON_NO_KEY, Verifier

ROOT = Path(__file__).resolve().parent.parent


def _entry_point() -> str:
    """The `vouch` console script as pyproject.toml declares it."""
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^vouch = "([\w.]+):(\w+)"$', text, re.MULTILINE)
    assert match, "pyproject.toml declares the vouch console script"
    return (
        f"import sys; from {match.group(1)} import {match.group(2)}; sys.exit({match.group(2)}())"
    )


ENTRY = _entry_point()


def _vouch(home: Path, *args: str, cwd: Path = None) -> subprocess.CompletedProcess:
    env = {
        key: value
        for key, value in os.environ.items()
        if not (key.startswith("VOUCH_") and key != "VOUCH_VAULT")
        and key not in ("PYTHONPATH", "HOME")
    }
    env.update(
        HOME=str(home),
        PYTHONPATH=str(ROOT),
        # Packages installed for the user stay importable under another HOME.
        PYTHONUSERBASE=site.getuserbase(),
    )
    return subprocess.run(
        [sys.executable, "-c", ENTRY, *args],
        cwd=str(cwd or home),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _did_of(output: str) -> str:
    match = re.search(r"^DID: (did:webvh:\S+)$", output, re.MULTILINE)
    assert match, output
    return match.group(1)


@pytest.fixture
def home(tmp_path):
    folder = tmp_path / "home"
    folder.mkdir()
    return folder


@pytest.mark.post_quantum_default
def test_init_webvh_then_sign_and_verify(home):
    made = _vouch(home, "init", "--webvh", "example.com", "--yes")
    assert made.returncode == 0, made.stderr
    did = _did_of(made.stdout)
    assert did.startswith("did:webvh:") and did.endswith(":example.com")
    assert "https://example.com/.well-known/did.jsonl" in made.stdout
    assert f"vouch did-log --did {did} --out did.jsonl" in made.stdout

    written = _vouch(home, "did-log", "--out", "did.jsonl")
    assert written.returncode == 0, written.stderr
    assert "Host it at: https://example.com/.well-known/did.jsonl" in written.stdout
    log = (home / "did.jsonl").read_bytes()
    printed = _vouch(home, "did-log", "--did", did)
    assert printed.returncode == 0 and printed.stdout.encode() == log

    result = did_webvh.verify_did_webvh_log(did, log)
    assert result.document.id == did and result.version_number == 1
    entry = json.loads(log)
    assert entry["parameters"]["portable"] is False
    # The log publishes the ML-DSA key too, so sign adds both proofs.
    assert entry["state"]["assertionMethod"] == [did + "#key-1", did + "#key-2"]

    signed = _vouch(home, "sign", "read")
    assert signed.returncode == 0, signed.stderr
    credential = json.loads(signed.stdout)
    assert credential["issuer"] == did
    assert [(p["cryptosuite"], p["verificationMethod"]) for p in credential["proof"]] == [
        ("eddsa-jcs-2022", did + "#key-1"),
        ("mldsa44-jcs-2024", did + "#key-2"),
    ]

    asked = []

    def fetch(url):
        asked.append(url)
        return log

    ok, passport = vouch.verify(credential, replay_store=False, did_log_fetcher=fetch)
    assert ok is True and passport.issuer == did
    assert asked == ["https://example.com/.well-known/did.jsonl"]
    # The ML-DSA proof cut off: the log publishes that key, so it is
    # required even on the opt-out.
    stripped = dict(credential, proof=credential["proof"][0])
    for options in ({}, {"require_post_quantum": False}):
        outcome = vouch.verify(stripped, replay_store=False, did_log_fetcher=fetch, **options)
        assert outcome.valid is False, options


def test_a_credential_is_refused_when_the_log_is_not_served(home, monkeypatch):
    made = _vouch(home, "init", "--webvh", "issuer.example.com:8443/agents/billing", "--yes")
    assert made.returncode == 0, made.stderr
    did = _did_of(made.stdout)
    url = "https://issuer.example.com:8443/agents/billing/did.jsonl"
    assert did_webvh.did_webvh_to_url(did) == url and url in made.stdout
    assert _vouch(home, "did-log", "--out", "did.jsonl").returncode == 0
    log = (home / "did.jsonl").read_bytes()
    credential = json.loads(_vouch(home, "sign", "read").stdout)

    served = {}
    fetched = []

    def fake_fetch(target, **kwargs):
        fetched.append(target)
        if target not in served:
            raise ssrf.FetchError(f"HTTP 404 from {target}")
        return served[target]

    monkeypatch.setattr(ssrf, "_fetch", fake_fetch)
    verifier = Verifier(allow_did_resolution=True, replay_store=False)
    outcome = verifier.check_vouch_credential(credential)
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)
    assert fetched == [url]

    served[url] = log
    assert verifier.check_vouch_credential(credential).valid is True

    def missing(target):
        raise did_webvh.DIDWebVHError("notFound", "the DID log was not found")

    outcome = vouch.verify(credential, replay_store=False, did_log_fetcher=missing)
    assert (outcome.valid, outcome.reason) == (False, REASON_NO_KEY)


def test_init_webvh_keeps_the_identity_already_made_for_a_location(home):
    first = _vouch(home, "init", "--webvh", "example.com", "--yes")
    again = _vouch(home, "init", "--webvh", "example.com", "--yes")
    assert again.returncode == 0, again.stderr
    assert "already exists. Its key is kept." in again.stdout
    assert _did_of(again.stdout) == _did_of(first.stdout)
    other = _vouch(home, "init", "--webvh", "example.com/dids/two", "--yes")
    assert other.returncode == 0 and _did_of(other.stdout) != _did_of(first.stdout)
    # Two did:webvh identities now: did-log needs --did.
    unnamed = _vouch(home, "did-log")
    assert unnamed.returncode == 1 and "more than one did:webvh identity" in unnamed.stderr
    named = _vouch(home, "did-log", "--did", _did_of(other.stdout))
    assert named.returncode == 0
    assert did_webvh.verify_did_webvh_log(_did_of(other.stdout), named.stdout.encode())


@pytest.mark.parametrize(
    "location, text",
    [
        ("localhost", "a did:webvh domain needs at least two labels"),
        ("example", "a did:webvh domain needs at least two labels"),
        ("127.0.0.1", "the domain is an IP address, not a domain name"),
        ("example.com:0", "the port must be 1 to 65535, with no leading zero"),
        ("https://example.com", "without https://"),
        ("exa_mple.com", "the domain holds a character a did:webvh domain cannot"),
        ("example.com/a/../b", "a did:webvh path segment is . or .."),
        (
            "b%C3%BCcher.example.com",
            "internationalized domains must be written in their A-label (xn--) form",
        ),
    ],
)
def test_init_webvh_refuses_a_location_a_did_webvh_did_cannot_name(home, location, text):
    refused = _vouch(home, "init", "--webvh", location, "--yes")
    assert refused.returncode == 1
    assert text in refused.stderr
    assert not (home / ".vouch" / "keys").exists() or not list((home / ".vouch" / "keys").iterdir())


def test_init_webvh_does_not_mix_with_the_other_init_options(home):
    for extra in (["--domain", "example.org"], ["--env"], ["--add-post-quantum-key"]):
        refused = _vouch(home, "init", "--webvh", "example.com", "--yes", *extra)
        assert refused.returncode == 1, extra
        assert "--webvh" in refused.stderr


def test_did_log_needs_a_saved_did_webvh_identity(home):
    nothing = _vouch(home, "did-log")
    assert nothing.returncode == 1
    assert "vouch init --webvh your.domain" in nothing.stderr
    web = _vouch(home, "init", "--domain", "example.com", "--yes")
    assert web.returncode == 0
    assert _vouch(home, "did-log", "--did", "did:web:example.com").returncode == 1
    unknown = _vouch(home, "did-log", "--did", f"did:webvh:{'Q' * 46}:example.com")
    assert unknown.returncode == 1 and "no identity is saved" in unknown.stderr


def test_did_log_refuses_a_saved_log_that_was_changed(home):
    made = _vouch(home, "init", "--webvh", "example.com", "--yes")
    did = _did_of(made.stdout)
    saved = next((home / ".vouch" / "keys").glob("*.did.jsonl"))
    saved.write_bytes(saved.read_bytes().replace(b"example.com", b"example.org"))
    refused = _vouch(home, "did-log")
    assert refused.returncode == 1
    assert f"the saved DID log for {did} does not verify" in refused.stderr
    saved.unlink()
    missing = _vouch(home, "did-log")
    assert missing.returncode == 1 and "no DID log is saved" in missing.stderr


# ---------------------------------------------------------------------------
# `vouch verify` and did:webvh: the saved log, --did-log, and the refusals.
# The domain is .invalid, so a log that is not read here is never found.
# ---------------------------------------------------------------------------

WEBVH_HOST = "agent.invalid"
WEBVH_URL = f"https://{WEBVH_HOST}/.well-known/did.jsonl"


def _signed_by_new_webvh(home: Path):
    made = _vouch(home, "init", "--webvh", WEBVH_HOST, "--yes")
    assert made.returncode == 0, made.stderr
    did = _did_of(made.stdout)
    signed = _vouch(home, "sign", "read")
    assert signed.returncode == 0, signed.stderr
    (home / "cred.json").write_text(signed.stdout, encoding="utf-8")
    return did


def test_vouch_verify_reads_the_log_saved_beside_the_identity(home):
    did = _signed_by_new_webvh(home)
    checked = _vouch(home, "verify", "cred.json")
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert "✅ VALID" in checked.stdout
    assert (
        f"DID log for {did} read from your local keystore; other machines fetch it from {WEBVH_URL}"
        in checked.stdout
    )


def test_vouch_verify_elsewhere_says_where_the_log_goes_and_takes_a_log_file(home, tmp_path):
    did = _signed_by_new_webvh(home)
    assert _vouch(home, "did-log", "--out", "did.jsonl").returncode == 0
    other = tmp_path / "other"
    other.mkdir()
    credential = str(home / "cred.json")

    refused = _vouch(other, "verify", credential)
    assert refused.returncode == 1
    assert f"no key was found for {did}" in refused.stdout
    assert f"Its key is read from its DID log at {WEBVH_URL}" in refused.stdout
    assert "--did-log did.jsonl" in refused.stdout
    assert "Only did:key" not in refused.stdout

    log_file = str(home / "did.jsonl")
    checked = _vouch(other, "verify", credential, "--did-log", log_file)
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert f"DID log for {did} read from {log_file}" in checked.stdout


def test_vouch_verify_says_why_a_given_log_does_not_verify(home, tmp_path):
    did = _signed_by_new_webvh(home)
    assert _vouch(home, "did-log", "--out", "did.jsonl").returncode == 0
    entry = json.loads((home / "did.jsonl").read_text(encoding="utf-8"))
    entry["versionTime"] = "2020-01-01T00:00:00Z"
    edited = tmp_path / "edited.jsonl"
    edited.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    other = tmp_path / "other"
    other.mkdir()

    refused = _vouch(other, "verify", str(home / "cred.json"), "--did-log", str(edited))
    assert refused.returncode == 1
    assert f"The DID log for {did} from {edited} does not verify:" in refused.stdout


def test_vouch_verify_refuses_a_did_log_that_is_not_one(home, tmp_path):
    _signed_by_new_webvh(home)
    missing = _vouch(home, "verify", "cred.json", "--did-log", str(tmp_path / "missing.jsonl"))
    assert missing.returncode == 1 and "cannot use --did-log" in missing.stderr
    other = tmp_path / "other.jsonl"
    other.write_text('{"state": {"id": "did:web:example.com"}}\n', encoding="utf-8")
    not_a_log = _vouch(home, "verify", "cred.json", "--did-log", str(other))
    assert not_a_log.returncode == 1 and "is not a did:webvh log" in not_a_log.stderr


def test_init_webvh_spelled_another_way_keeps_the_same_identity(home):
    """The log URL decides the place: :443 is the https default, and %XX
    escapes are refused, so no second identity is made for the same URL."""
    first = _vouch(home, "init", "--webvh", "example.com", "--yes")
    assert first.returncode == 0, first.stderr
    for spelling in ("example.com:443", "EXAMPLE.com", "example.com/"):
        again = _vouch(home, "init", "--webvh", spelling, "--yes")
        assert again.returncode == 0, again.stderr
        assert _did_of(again.stdout) == _did_of(first.stdout), spelling
        assert "https://example.com/.well-known/did.jsonl already exists" in again.stdout
    escaped = _vouch(home, "init", "--webvh", "exa%6Dple.com", "--yes")
    assert escaped.returncode == 1 and "without %XX escapes" in escaped.stderr


def test_init_webvh_saves_the_post_quantum_key_its_log_publishes(home):
    made = _vouch(home, "init", "--webvh", WEBVH_HOST, "--yes")
    assert made.returncode == 0, made.stderr
    saved = list((home / ".vouch" / "keys").glob("*.json"))
    assert len(saved) == 1
    (row,) = [k for k in json.loads(saved[0].read_text(encoding="utf-8"))["keys"]]
    assert row["alg"] == "ML-DSA-44" and row["public_key"].startswith("u")
    assert _vouch(home, "did-log", "--out", "did.jsonl").returncode == 0
    entry = json.loads((home / "did.jsonl").read_text(encoding="utf-8").splitlines()[0])
    published = {m["id"].rsplit("#", 1)[1]: m for m in entry["state"]["verificationMethod"]}
    assert published["key-2"]["publicKeyMultibase"] == row["public_key"]


def test_init_webvh_says_how_to_write_an_internationalized_domain(home):
    refused = _vouch(home, "init", "--webvh", "münchen.de", "--yes")
    assert refused.returncode == 1
    assert "xn--mnchen-3ya.de" in refused.stderr


def test_trust_with_a_bare_domain_says_a_did_webvh_needs_its_exact_did(home):
    trusted = _vouch(home, "trust", "example.com")
    assert trusted.returncode == 0, trusted.stderr
    assert "Trusted: did:web:example.com" in trusted.stdout
    assert "trusted by its exact DID" in trusted.stdout


def test_a_log_given_here_is_read_whatever_the_policy_says_about_look_ups(home):
    made = _vouch(home, "init", "--webvh", "example.com", "--yes")
    did = _did_of(made.stdout)
    assert _vouch(home, "did-log", "--out", "did.jsonl").returncode == 0
    allow = [{"action": "read", "target": "files", "resource": "**"}]
    rules = {"version": 1, "target": "files", "rules": [{"did": did, "allow": allow}]}
    for name, network in (
        ("off.json", {"didResolution": False}),
        ("else.json", {"fetchHosts": ["another.example"]}),
    ):
        document = {**rules, "trust": {"roots": [did]}, "network": network}
        (home / name).write_text(json.dumps(document))
    scope = ["--action", "read", "--target", "files", "--resource", "reports"]
    to = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    given = _vouch(home, "delegate", "--to", to, *scope, "--out", "grant.json")
    assert given.returncode == 0, given.stderr
    grant = json.loads((home / "grant.json").read_text())
    (home / "chain.json").write_text(json.dumps([grant]))
    away = home.parent / "away"
    away.mkdir()
    for name in ("off.json", "else.json", "grant.json", "chain.json", "did.jsonl"):
        (away / name).write_bytes((home / name).read_bytes())
    for policy in ("off.json", "else.json"):
        for file in ("grant.json", "chain.json"):
            checked = ("verify", file, "--policy", policy)
            # With the log file, and on the machine where the identity is.
            assert _vouch(away, *checked, "--did-log", "did.jsonl").returncode == 0
            assert _vouch(home, *checked).returncode == 0
            without = _vouch(away, *checked)
            assert without.returncode == 1 and "nothing is fetched" in without.stdout


def test_init_webvh_beside_another_identity_says_to_name_it(home):
    """The same note as `vouch init` prints with several identities saved:
    set VOUCH_DID first. With it set, the printed example runs."""
    assert _vouch(home, "init", "--yes").returncode == 0
    made = _vouch(home, "init", "--webvh", "example.com", "--yes")
    assert made.returncode == 0, made.stderr
    did = _did_of(made.stdout)
    assert f"set VOUCH_DID={did} first" in made.stdout
    assert f"vouch whoami --did {did}" in made.stdout
    assert "no wiring needed" not in made.stdout
    lines = made.stdout.splitlines()
    start = next(i for i, line in enumerate(lines) if "from vouch import sign_tools" in line)
    code = []
    for line in lines[start:]:
        if line and not line.startswith("    "):
            break
        code.append(line[4:])
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update(HOME=str(home), PYTHONPATH=str(ROOT), VOUCH_DID=did)
    ran = subprocess.run(
        [sys.executable, "-c", "\n".join(code)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert ran.returncode == 0, ran.stderr
    assert ran.stdout.strip() == did
