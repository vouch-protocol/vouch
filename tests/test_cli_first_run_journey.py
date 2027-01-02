"""
The first-run journey, through the installed ``vouch`` command.

Each party gets a brand-new, empty home folder and runs the real console
entry point in its own process, exactly as a new user would after
``pip install vouch-protocol``: ``vouch init -y``, ``vouch whoami``,
``vouch sign`` and ``vouch verify`` with no extra flags, then a company, an
agent and a sub-agent passing on a calendar grant, a verifier that trusts the
company, and the refusals (an untrusted chain, a widened action).

It also covers a did:web identity (its DID document, and verifying with the
key saved on the same machine), ``vouch init --env``, a machine with several
identities, a locked identity opened from the environment, and a
``--domain`` that is not a domain.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import site
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

import pytest

REPO = Path(__file__).resolve().parent.parent


def _console_entry() -> List[str]:
    """The ``vouch`` command of this Python: the script installed beside it,
    else ``python -m vouch.cli``. Never another ``vouch`` that happens to be
    first on PATH, which may run another Python."""
    here = Path(sys.executable).parent
    for name in ("vouch", "vouch.exe"):
        candidate = here / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return [str(candidate)]
    return [sys.executable, "-m", "vouch.cli"]


@pytest.fixture(scope="module")
def vouch_command() -> List[str]:
    return _console_entry()


class Party:
    """One person's machine: an empty home folder and the ``vouch`` command."""

    def __init__(self, command: List[str], home: Path, work: Path) -> None:
        self.command = command
        self.home = home
        self.work = work
        home.mkdir(parents=True)

    def env(self, extra: Optional[dict] = None) -> dict:
        env = {
            k: v
            for k, v in os.environ.items()
            if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
        }
        env["HOME"] = str(self.home)
        env["USERPROFILE"] = str(self.home)
        # This checkout's code, and the packages installed for this user even
        # though HOME points elsewhere.
        env["PYTHONPATH"] = os.pathsep.join(
            [str(REPO)] + ([os.environ["PYTHONPATH"]] if os.environ.get("PYTHONPATH") else [])
        )
        env.setdefault("PYTHONUSERBASE", site.getuserbase())
        env.update(extra or {})
        return env

    def run(
        self, *args: str, stdout_to: Optional[str] = None, env: Optional[dict] = None
    ) -> subprocess.CompletedProcess:
        argv: List[str] = [*self.command, *args]
        result = subprocess.run(
            argv,
            cwd=str(self.work),
            env=self.env(env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if stdout_to:
            (self.work / stdout_to).write_text(result.stdout)
        # No command in this journey may end in a traceback, whatever it says.
        assert "Traceback" not in result.stderr, result.stderr
        return result

    def keystore(self):
        from vouch.keys import KeyManager

        return KeyManager(str(self.home / ".vouch" / "keys"))


@pytest.fixture
def journey(tmp_path, vouch_command):
    work = tmp_path / "work"
    work.mkdir()

    def party(name: str) -> Party:
        return Party(vouch_command, tmp_path / name, work)

    return party, work


def _ok(result: subprocess.CompletedProcess) -> subprocess.CompletedProcess:
    assert result.returncode == 0, f"exit {result.returncode}\n{result.stdout}\n{result.stderr}"
    return result


def _init(party: Party) -> str:
    out = _ok(party.run("init", "-y")).stdout
    assert "DID: did:key:" in out
    assert "needs nothing hosted" in out
    assert "example.com" not in out
    did = _ok(party.run("whoami")).stdout
    assert did.count("\n") == 1 and did.startswith("did:key:z6Mk")
    did = did.strip()
    assert f"DID: {did}" in out
    return did


def test_new_user_signs_and_anyone_verifies(journey):
    party, work = journey
    me = party("me")
    did = _init(me)

    # Running init again keeps the same identity.
    again = _ok(me.run("init", "-y")).stdout
    assert "already exists. Its key is kept." in again
    assert _ok(me.run("whoami")).stdout.strip() == did

    _ok(
        me.run(
            "sign",
            "--json",
            '{"action":"read","target":"calendar","resource":"calendar/alice"}',
            stdout_to="credential.json",
        )
    )
    assert json.loads((work / "credential.json").read_text())["issuer"] == did

    # Someone else, with nothing saved, trusts a did:key only once they name
    # it: anyone can make one. A did:key names its Ed25519 key alone, so they
    # pin the ML-DSA key the signer hands them too. Then it verifies.
    stranger = party("stranger")
    refused = stranger.run("verify", "credential.json")
    assert refused.returncode == 1
    # The command to run next takes a file, not a 1.7 KB key to paste.
    assert "vouch whoami --keys > agent.txt" in refused.stdout
    assert "vouch verify credential.json --trust agent.txt" in refused.stdout
    assert "=KEY" not in refused.stdout
    _ok(me.run("whoami", "--keys", stdout_to="agent.txt"))
    out = _ok(stranger.run("verify", "credential.json", "--trust", "agent.txt")).stdout
    assert out.startswith("✅ VALID")
    assert f"Issuer:  {did}" in out
    # The key itself still works too.
    key = _ok(me.run("whoami", "--mldsa-key")).stdout.strip()
    assert key.startswith("u")
    pin = f"{did}={key}"
    out = _ok(stranger.run("verify", "--trust", did, "--mldsa-key", pin, "credential.json")).stdout
    assert out.startswith("✅ VALID")
    assert f"Issuer:  {did}" in out
    assert "checked against the issuer's DID" in out


def test_a_keys_file_for_someone_else_or_a_changed_key_never_verifies(journey):
    """--trust agent.txt trusts the DID in the file with the keys in the file.
    Another identity's file, a file whose ML-DSA key was swapped, a key given
    twice with two values, and a file with no DID are all refused."""
    party, work = journey
    me, other, stranger = party("me"), party("other"), party("stranger")
    did, other_did = _init(me), _init(other)
    _ok(
        me.run(
            "sign",
            "--json",
            '{"action":"read","target":"calendar","resource":"calendar/alice"}',
            stdout_to="credential.json",
        )
    )
    _ok(me.run("whoami", "--keys", stdout_to="agent.txt"))
    _ok(other.run("whoami", "--keys", stdout_to="other.txt"))

    # Someone else's file: its DID is not the issuer, so nothing is trusted.
    wrong = stranger.run("verify", "credential.json", "--trust", "other.txt")
    assert wrong.returncode == 1 and "VALID" not in wrong.stdout.replace("INVALID", "")

    # The right DID with another identity's ML-DSA key: the second proof fails.
    other_key = (work / "other.txt").read_text().strip().split("=", 1)[1]
    (work / "swapped.txt").write_text(f"{did}={other_key}\n")
    swapped = stranger.run("verify", "credential.json", "--trust", "swapped.txt")
    assert swapped.returncode == 1, swapped.stdout
    assert "INVALID" in swapped.stdout

    # One DID, two different keys: refused before anything is checked.
    clash = stranger.run(
        "verify", "credential.json", "--trust", "agent.txt", "--mldsa-key", f"{did}={other_key}"
    )
    assert clash.returncode == 1
    assert "two different ML-DSA keys" in clash.stderr
    assert "vouch whoami --keys > agent.txt" in clash.stderr
    assert "Something unexpected went wrong" not in clash.stderr

    # The same ML-DSA key, with two different SLH-DSA keys: refused too, never
    # one of them dropped.
    from vouch.crypto import multikey
    from vouch.crypto.data_integrity_hybrid import generate_slhdsa128_keypair

    mine = (work / "agent.txt").read_text().strip().split("=", 1)[1].split(",")[0]
    slh = [multikey.encode_slhdsa128_public(generate_slhdsa128_keypair()[0]) for _ in "ab"]
    slh_clash = stranger.run(
        "verify",
        "credential.json",
        "--trust",
        f"{did}={mine},{slh[0]}",
        "--mldsa-key",
        f"{did}={mine},{slh[1]}",
    )
    assert slh_clash.returncode == 1
    assert "two different SLH-DSA keys" in slh_clash.stderr, slh_clash.stderr

    # A line with two keys of one kind says how to make a good one.
    (work / "two-keys.txt").write_text(f"{did}={mine},{other_key}\n")
    two = stranger.run("verify", "credential.json", "--trust", "two-keys.txt")
    assert two.returncode == 1
    assert "vouch whoami --keys > agent.txt" in two.stderr, two.stderr
    assert "Something unexpected went wrong" not in two.stderr

    # A file that holds no DID, and a file that is not there.
    (work / "empty.txt").write_text("hello\n")
    empty = stranger.run("verify", "credential.json", "--trust", "empty.txt")
    assert empty.returncode == 1 and "does not hold one identity's line" in empty.stderr
    missing = stranger.run("verify", "credential.json", "--trust", "nobody.txt")
    assert missing.returncode == 1 and "there is no file nobody.txt" in missing.stderr
    assert other_did != did

    # A domain stays a domain, even beside a file of that name.
    # The file holds the signer's real keys line: read as a file it would
    # trust the signer, read as the domain it names it trusts acme.com alone.
    (work / "acme.com").write_text((work / "agent.txt").read_text())
    domain = stranger.run("verify", "credential.json", "--trust", "acme.com")
    assert domain.returncode == 1, domain.stdout
    assert "VALID" not in domain.stdout.replace("INVALID", "")


def test_company_agent_and_sub_agent_delegation(journey):
    party, work = journey
    company, agent, sub, verifier = (party(n) for n in ("company", "agent", "sub", "verifier"))
    company_did, agent_did, sub_did = _init(company), _init(agent), _init(sub)
    assert len({company_did, agent_did, sub_did}) == 3

    out = _ok(
        company.run(
            "delegate",
            "--to",
            agent_did,
            "--action",
            "read,update",
            "--target",
            "calendar",
            "--resource",
            "calendar/alice",
            "--valid-for",
            "8h",
            "--out",
            "grant.json",
        )
    ).stdout
    assert f"Grant for {agent_did} written to: grant.json" in out

    out = _ok(
        agent.run(
            "delegate",
            "--to",
            sub_did,
            "--action",
            "read",
            "--target",
            "calendar",
            "--resource",
            "calendar/alice/work",
            "--parent",
            "grant.json",
            "--out",
            "sub-chain.json",
        )
    ).stdout
    assert f"Grant chain for {sub_did} written to: sub-chain.json" in out

    _ok(
        sub.run(
            "sign",
            "--json",
            '{"action":"read","target":"calendar","resource":"calendar/alice/work/today"}',
            "--parent",
            "sub-chain.json",
            stdout_to="action.json",
        )
    )

    # Each did:key names its Ed25519 key alone: the verifier pins the ML-DSA
    # key each party hands it.
    pins: List[str] = []
    for who, did in ((company, company_did), (agent, agent_did), (sub, sub_did)):
        pins += ["--mldsa-key", f"{did}={_ok(who.run('whoami', '--mldsa-key')).stdout.strip()}"]

    # Without trusting the company, the chain is refused, and the refusal
    # names the company as the starting point to trust.
    untrusted = verifier.run("verify", "action.json", *pins)
    assert untrusted.returncode == 1
    assert "INVALID" in untrusted.stdout and "not trusted" in untrusted.stdout
    assert f"run `vouch trust {company_did}`" in untrusted.stdout
    assert "yourcompany.com" not in untrusted.stdout

    assert f"Trusted: {company_did}" in _ok(verifier.run("trust", company_did, *pins)).stdout
    out = _ok(verifier.run("verify", "action.json")).stdout
    assert out.startswith("✅ VALID")
    assert f"Subject: {sub_did}" in out
    assert f"Chain:   starts at {company_did}" in out

    # The sub-agent cannot sign for more than it was given.
    widened = sub.run(
        "sign",
        "--json",
        '{"action":"update","target":"calendar","resource":"calendar/alice/work/today"}',
        "--parent",
        "sub-chain.json",
    )
    assert widened.returncode == 1 and widened.stdout == ""
    assert "broader than the parent grant on 'action'" in widened.stderr

    # Nor can the agent pass on more than it holds.
    wider_grant = agent.run(
        "delegate",
        "--to",
        sub_did,
        "--action",
        "read",
        "--target",
        "calendar",
        "--resource",
        "calendar/bob",
        "--parent",
        "grant.json",
    )
    assert wider_grant.returncode == 1
    assert "is not a sub-resource of parent 'calendar/alice'" in wider_grant.stderr

    # A widened credential made by hand, with the sub-agent's own key, is
    # refused by the verifier.
    from vouch.signer import Signer

    keys = sub.keystore().load_identity(sub_did)
    credential = json.loads((work / "action.json").read_text())
    chain = credential["credentialSubject"]["delegationChain"]
    wide = {"action": "update", "target": "calendar", "resource": "calendar/alice/work/today"}
    chain[-1]["intent"] = wide
    forged = Signer.from_keypair(keys).sign(intent=wide, delegation_chain=chain, post_quantum=True)
    (work / "forged.json").write_text(json.dumps(forged))
    refused = verifier.run("verify", "forged.json")
    assert refused.returncode == 1
    assert "INVALID" in refused.stdout and "scope_exceeds_parent:action" in refused.stdout


INTENT = '{"action":"read","target":"calendar","resource":"calendar/alice"}'


def _keystore_note(did: str, url: str) -> str:
    return f"Key from your local keystore for {did}; other machines resolve it from {url}"


def test_domain_identity_explains_its_did_document(journey):
    party, work = journey
    me = party("me")
    out = _ok(me.run("init", "-y", "--domain", "agent.example.org")).stdout
    assert "DID: did:web:agent.example.org" in out
    assert "Before anyone can verify what did:web:agent.example.org signs" in out
    assert "https://agent.example.org/.well-known/did.json" in out
    assert "vouch did-document --out did.json" in out
    assert _ok(me.run("whoami")).stdout == "did:web:agent.example.org\n"

    out = _ok(me.run("did-document", "--out", "did.json")).stdout
    assert "Host it at: https://agent.example.org/.well-known/did.json" in out
    document = json.loads((work / "did.json").read_text())
    assert document["id"] == "did:web:agent.example.org"
    # Both keys: #key-2 is the ML-DSA key every credential's second proof needs.
    assert [vm["id"] for vm in document["verificationMethod"]] == [
        "did:web:agent.example.org#key-1",
        "did:web:agent.example.org#key-2",
    ]

    # On the machine that holds the identity, verify uses its saved key and
    # says where everyone else finds it.
    _ok(me.run("sign", "--json", INTENT, stdout_to="credential.json"))
    out = _ok(me.run("verify", "credential.json")).stdout
    assert out.startswith("✅ VALID")
    assert "Signature checked against your local keystore" in out
    assert (
        _keystore_note(
            "did:web:agent.example.org", "https://agent.example.org/.well-known/did.json"
        )
        in out
    )

    # Anyone else needs the DID document hosted. Until it is, the refusal
    # names the DID, where its key is read from, and the ways to fix it.
    stranger = party("stranger")
    refused = stranger.run("verify", "credential.json")
    assert refused.returncode == 1
    assert refused.stdout.startswith("❌ INVALID")
    assert (
        "Reason: no key was found for did:web:agent.example.org, which signed this credential"
        in refused.stdout
    )
    assert (
        "Its key is read from its DID document at "
        "https://agent.example.org/.well-known/did.json" in refused.stdout
    )
    assert "`vouch did-document --out did.json`" in refused.stdout
    assert "or use did:key identities, which need nothing hosted: `vouch init`" in refused.stdout
    assert "or pass the issuer's public key with --key" in refused.stdout

    # The Ed25519 key passed by hand is not enough: the credential carries an
    # ML-DSA proof too, and that needs its own key.
    public_key = me.keystore().get_public_key("did:web:agent.example.org")
    half = stranger.run("verify", "credential.json", "--key", public_key)
    assert half.returncode == 1 and half.stdout.startswith("❌ INVALID")
    assert "no ML-DSA key to check the post-quantum proof with" in half.stdout
    # With both keys pinned by hand, in a policy, the stranger can check it.
    web = "did:web:agent.example.org"
    from vouch.crypto import multikey

    x = json.loads(public_key)["x"]
    raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    pin = {
        "ed25519": multikey.encode_ed25519_public(raw),
        "mldsa": me.keystore().post_quantum_public_key(web),
    }
    policy = {"version": 1, "trust": {"issuers": [web], "keys": {web: pin}}}
    (work / "pins.json").write_text(json.dumps(policy))
    out = _ok(stranger.run("verify", "credential.json", "--policy", "pins.json")).stdout
    assert out.startswith("✅ VALID")
    assert "Signature checked against the key your policy pins" in out


def test_domain_identities_delegate_and_verify_on_one_machine(journey):
    """A company, an agent and a sub-agent, all did:web identities saved on one
    machine: nothing is hosted, and the chain verifies with the saved keys."""
    party, work = journey
    office = party("office")
    company, agent, sub = (
        "did:web:company.example.org",
        "did:web:agent.example.org",
        "did:web:sub.example.org",
    )
    for did in (company, agent, sub):
        _ok(office.run("init", "-y", "--domain", did[len("did:web:") :]))

    _ok(
        office.run(
            "delegate",
            "--did",
            company,
            "--to",
            agent,
            "--action",
            "read",
            "--target",
            "calendar",
            "--resource",
            "calendar/alice",
            "--out",
            "grant.json",
        )
    )
    _ok(
        office.run(
            "delegate",
            "--to",
            sub,
            "--action",
            "read",
            "--target",
            "calendar",
            "--resource",
            "calendar/alice/work",
            "--parent",
            "grant.json",
            "--out",
            "sub-chain.json",
            env={"VOUCH_DID": agent},
        )
    )
    _ok(
        office.run(
            "sign",
            "--did",
            sub,
            "--json",
            '{"action":"read","target":"calendar","resource":"calendar/alice/work/today"}',
            "--parent",
            "sub-chain.json",
            stdout_to="action.json",
        )
    )

    untrusted = office.run("verify", "action.json")
    assert untrusted.returncode == 1
    assert f"run `vouch trust {company}`" in untrusted.stdout

    _ok(office.run("trust", company))
    out = _ok(office.run("verify", "action.json")).stdout
    assert out.startswith("✅ VALID")
    assert f"Chain:   starts at {company}" in out
    for did, host in ((sub, "sub"), (company, "company"), (agent, "agent")):
        url = f"https://{host}.example.org/.well-known/did.json"
        assert _keystore_note(did, url) in out

    # Another machine that trusts the company has none of these keys: the
    # refusal names the grant issuer with no key and how to fix it.
    elsewhere = party("elsewhere")
    _ok(elsewhere.run("trust", company))
    refused = elsewhere.run("verify", "action.json", "--key", office.keystore().get_public_key(sub))
    assert refused.returncode == 1
    assert (
        f"Reason: no key was found for {company}, which signed a grant in the chain"
        in refused.stdout
    )
    assert "https://company.example.org/.well-known/did.json" in refused.stdout
    assert "`vouch did-document --out did.json`" in refused.stdout
    # --key is for the credential's own issuer, so it is not offered for a grant.
    assert "--key" not in refused.stdout
    assert "delegation_issuer_key_unresolved" not in refused.stdout


def test_init_env_exports_the_saved_identity(journey):
    party, work = journey
    me = party("me")

    first = _ok(me.run("init", "--env"))
    lines = first.stdout.splitlines()
    assert len(lines) == 2 and lines[0].startswith("export VOUCH_DID='did:key:z6Mk")
    did = lines[0][len("export VOUCH_DID='") : -1]
    private_key = lines[1][len("export VOUCH_KEY='") : -1]
    assert f"# New identity {did}, saved to" in first.stderr
    # It is saved, so the CLI signs as the same identity with or without the
    # exported variables, and a second run prints the same key.
    assert _ok(me.run("whoami")).stdout.strip() == did
    again = _ok(me.run("init", "--env"))
    assert again.stdout == first.stdout
    assert f"# Your saved identity {did}" in again.stderr

    exported = {"VOUCH_DID": did, "VOUCH_KEY": private_key}
    signed = _ok(me.run("sign", "--json", INTENT, stdout_to="credential.json", env=exported))
    assert "Warning" not in signed.stderr
    out = _ok(me.run("verify", "credential.json")).stdout
    assert out.startswith("✅ VALID") and f"Issuer:  {did}" in out

    # The same for a did:web identity: the exported key is the saved key, so
    # verifying with the keystore accepts what the exported key signs.
    out = _ok(me.run("init", "--env", "--domain", "agent.example.org")).stdout
    web_key = out.splitlines()[1][len("export VOUCH_KEY='") : -1]
    web_env = {"VOUCH_DID": "did:web:agent.example.org", "VOUCH_KEY": web_key}
    _ok(me.run("sign", "--json", INTENT, stdout_to="web.json", env=web_env))
    out = _ok(me.run("verify", "web.json")).stdout
    assert "Signature checked against your local keystore" in out

    # A key that is not the saved one is called out when it signs.
    from vouch.keys import generate_identity

    other = generate_identity("agent.example.org").private_key_jwk
    # That key has no ML-DSA key saved with it, so it signs with Ed25519 alone.
    alone = ("sign", "--json", INTENT, "--no-post-quantum")
    warned = _ok(me.run(*alone, env={**web_env, "VOUCH_KEY": other})).stderr
    assert (
        "Warning: the key in VOUCH_KEY is not the key saved for "
        "did:web:agent.example.org in your keystore" in warned
    )


def test_several_identities_are_never_picked_silently(journey):
    party, work = journey
    me = party("me")
    did_key = _init(me)
    _ok(me.run("init", "-y", "--domain", "agent.example.org"))
    web = "did:web:agent.example.org"

    for command in (
        ("whoami",),
        ("sign", "--json", INTENT),
        ("delegate", "--to", did_key, "--action", "read", "--resource", "calendar/alice"),
        ("did-document",),
    ):
        refused = me.run(*command)
        assert refused.returncode == 1, command
        assert refused.stdout == "", command
        assert (
            "Error: several identities are saved; choose one with --did or VOUCH_DID:"
            in refused.stderr
        ), command
        assert f"   {did_key}" in refused.stderr and f"   {web}" in refused.stderr

    exported = me.run("init", "--env")
    assert exported.returncode == 1 and exported.stdout == ""
    assert "several identities are saved; choose the one to export with --did" in exported.stderr

    out = _ok(me.run("sign", "--did", web, "--json", INTENT)).stdout
    assert json.loads(out)["issuer"] == web
    out = _ok(me.run("sign", "--json", INTENT, env={"VOUCH_DID": did_key})).stdout
    assert json.loads(out)["issuer"] == did_key
    assert _ok(me.run("whoami", env={"VOUCH_DID": web})).stdout == web + "\n"


def test_a_locked_identity_opens_with_either_passphrase_variable(journey):
    party, work = journey
    me = party("me")
    from vouch.keys import generate_identity

    keys = generate_identity(None, post_quantum=True)
    me.keystore().save_identity(keys, password="correct horse")

    refused = me.run("sign", "--json", INTENT)
    assert refused.returncode == 1 and refused.stdout == ""
    assert (
        f"Error: the identity {keys.did} is locked with a passphrase. Set "
        "VOUCH_KEY_PASSPHRASE to it, or run this in a terminal to be asked for it."
    ) in refused.stderr

    for name in ("VOUCH_KEY_PASSPHRASE",):
        out = _ok(me.run("sign", "--json", INTENT, env={name: "correct horse"})).stdout
        assert json.loads(out)["issuer"] == keys.did
        _ok(
            me.run(
                "delegate",
                "--to",
                "did:key:z6Mkx",
                "--action",
                "read",
                "--resource",
                "calendar/alice",
                env={name: "correct horse"},
            )
        )
    wrong = me.run("sign", "--json", INTENT, env={"VOUCH_KEY_PASSPHRASE": "wrong"})
    assert wrong.returncode == 1 and f"Error: wrong passphrase for {keys.did}" in wrong.stderr


@pytest.mark.parametrize(
    "domain, says",
    [
        (
            "https://agent.example.org",
            "--domain takes a domain name with no scheme or slashes, for example agent.example.org",
        ),
        (
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "--domain takes a domain name, not a DID",
        ),
        ("Agent.Example.org", "--domain is written in lower case: agent.example.org"),
        (
            "localhost",
            "--domain localhost names this machine only, so verifiers elsewhere cannot fetch "
            "its DID document",
        ),
    ],
)
def test_a_domain_that_is_not_one_is_refused(journey, domain, says):
    party, work = journey
    me = party("me")
    refused = me.run("init", "-y", "--domain", domain)
    assert refused.returncode == 1 and refused.stdout == ""
    assert f"❌ Error: {says}" in refused.stderr
    # Nothing was saved.
    assert me.run("whoami").returncode == 1


def test_init_and_trust_agree_on_a_domain_with_a_port(journey):
    party, work = journey
    me = party("me")
    made = me.run("init", "-y", "--domain", "agent.example.org:8443")
    assert made.returncode == 0, made.stderr
    assert "DID: did:web:agent.example.org%3A8443" in made.stdout
    assert "https://agent.example.org:8443/.well-known/did.json" in made.stdout
    trusted = me.run("trust", "agent.example.org:8443")
    assert "Trusted: did:web:agent.example.org%3A8443" in trusted.stdout
    assert me.run("whoami").stdout.strip() == "did:web:agent.example.org%3A8443"
